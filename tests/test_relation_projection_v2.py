"""Rank-2 acceptance: network-free wire fixture plus disposable PostgreSQL/pgvector."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email import message_from_bytes
import json
import os
import time
from typing import Any
import unittest
from unittest.mock import patch
from uuid import uuid4

import psycopg2
from psycopg2.extras import Json, RealDictCursor

from dokimasia import relation_embeddings as E, relation_facts as F, relation_live as L
from dokimasia import relation_projection as P, relation_worker as W, taxonomy
from dokimasia.decision_pages import _decision_context, _relation_context
from dokimasia.integrity import NONRUNTIME, PLUMBING, SCHEDULED
from dokimasia.ops import jobs
from dokimasia.store import Store
from scripts import baseline_update as U
from scripts.baseline_harvest import BaselineWriter, ImapSource
from tests.gap_fixtures import OLD_IBAN, NEW_IBAN, SENDER, invoice
from tests import test_profile_relation_projection as p2

PEER = 'peer@example.test'


def now():
    return datetime.now(timezone.utc)


def header(uid, *, subject='Bestelling', out=False, suffix=''):
    sender, recipient = ((F.PILOT or 'robin@example.com'),PEER) if out else (PEER,(F.PILOT or 'robin@example.com'))
    return (f'From: {sender}\r\nTo: {recipient}\r\nMessage-ID: <{uid}@example.test>\r\n'
            f'Subject: {subject}\r\nDate: Sun, 1 Jan 2000 00:00:00 +0000\r\n{suffix}\r\n').encode()


class Wire:
    def __init__(self):
        self.untagged_responses = {}
        self.calls = []
        self.fixtures = {'INBOX':{}, 'Sent':{}}
        self.generations = dict(INBOX=55,Sent=56)
        self.vanish = set()
        self.selected = None

    def select(self, folder, *, readonly):
        assert readonly
        self.calls.append(('EXAMINE',folder))
        self.selected = folder.strip('"')
        rows = self.fixtures[self.selected]
        self.untagged_responses = {'UIDVALIDITY':[str(self.generations[self.selected]).encode()],
                                   'UIDNEXT':[str(max(rows,default=0)+1).encode()], 'EXISTS':[str(len(rows)).encode()]}
        return 'OK',[b'0']

    def uid(self, cmd, *args):
        self.calls.append((cmd,*args))
        rows = self.fixtures[self.selected]
        if cmd=='SEARCH':
            # Cover reversed ranges and rely on the caller to enforce strict bounds.
            return 'OK',[' '.join(map(str,rows)).encode()]
        assert cmd=='FETCH' and 'BODY.PEEK[HEADER.FIELDS' in args[-1] and 'BODY[]' not in args[-1]
        out = []
        for uid in map(int,args[0].split(',')):
            if (self.selected,uid) in self.vanish:
                continue
            stamp,raw,flags = rows[uid]
            out += [(f'{uid} (BODY[HEADER.FIELDS (FROM SUBJECT)] {{{len(raw)}}}'.encode(),raw),
                     f' UID {uid} RFC822.SIZE {len(raw)} INTERNALDATE "{stamp:%d-%b-%Y %H:%M:%S %z}" FLAGS ({flags}))'.encode()]
        return 'OK',out

    def logout(self):
        return 'BYE',[b'fixture']


class Projection(unittest.TestCase):
    def test_hand_counted_threads_and_latency(self):
        end=now()
        start=end-timedelta(days=14)
        sources={k:(1,1,end,start,'complete') for k in ('inbox','sent')}
        def fact(n,source,stamp,parent=None,root=True):
            return dict(mid=str(n),parent=str(parent) if parent is not None else None,peer=PEER,
                         source=source,copy_at=stamp,root=root,failure=None,conflict=False,
                         label_state='labeled',shape='vorm')
        rows=[]
        for n in range(10):
            stamp=start+timedelta(hours=n)
            rows.append(fact(n,'inbox',stamp))
            if n<5:
                rows.append(fact(n+50,'sent',stamp+timedelta(hours=n+1),n,False))
        rows += [fact(100,'sent',start+timedelta(days=3)),fact(101,'inbox',end-timedelta(days=6))]
        claims,_=P.derive(sorted(rows,key=lambda r:r['copy_at']),sources,end)
        self.assertEqual(claims['reply_rate']['value'],dict(aantal=5,basis=10,percentage=50.0))
        self.assertEqual(claims['reply_latency_h']['value'],dict(uren=3,paren=5))
        self.assertEqual(claims['initiations']['value'],dict(aantal=1,basis=12))
        self.assertEqual(claims['shape_seen']['window_start'],P.iso(start))
        for d,status in ((timedelta(hours=2),None),(timedelta(hours=2,microseconds=1),'verouderd'),
                         (timedelta(microseconds=-1),'niet_beschikbaar')):
            self.assertEqual(P.bounds(sources,('inbox',),end+d)[2],status)

    def test_input_allowlist_and_runtime_registry(self):
        features,_=F.header_form('RE: RobinPrivate delivery Invoice@example.test update.example',PEER,
            'example.test','text/plain',False,False,'i')
        value,_=E.embedding_input('invoice',features)
        self.assertEqual(value,'invoice|a0l0|txt|in delivery')
        with self.assertRaises(ValueError):
            E.vector([0]*1024)
        with self.assertRaises(ValueError):
            E.vector([float('nan')]*1024)
        self.assertEqual(jobs()['baseline-relation']['interval'],300)
        self.assertIn('scripts/baseline_relation_tick.py',SCHEDULED)
        self.assertTrue({'scripts/'+p+'.py' for p in ('label_messages','embed_shapes','rebuild_relation')} <= NONRUNTIME.keys())
        self.assertFalse(set(PLUMBING) & NONRUNTIME.keys())


@unittest.skipUnless(os.getenv('DOKIMASIA_DSN'),'requires disposable PostgreSQL with pgvector')
class Loop(unittest.TestCase):
    def setUp(self):
        self.base=os.environ['DOKIMASIA_DSN']
        self.schema='t_'+uuid4().hex
        self.dsn=self.base+f" options='-c search_path={self.schema},public'"
        with closing(psycopg2.connect(self.base)) as db,db,db.cursor() as cur:
            cur.execute('CREATE SCHEMA '+self.schema)
        self.addCleanup(self.cleanup_schema)
        self.writer=BaselineWriter(self.dsn,self.schema)
        self.addCleanup(self.writer.close)
        self.db=self.writer.db
        self.exec("INSERT INTO relation_scope_v2(mailbox,sent_folder,collect,shapes,replies,starts,live_nn) VALUES(%s,'Sent',true,true,true,true,true)",((F.PILOT or 'robin@example.com'),))
        self.wire=Wire()
        self.source=ImapSource('not-used',993,'test','test')
        self.source.conn=self.wire
        self.calls=[]

    def cleanup_schema(self):
        with closing(psycopg2.connect(self.base)) as db,db,db.cursor() as cur:
            cur.execute(f'DROP SCHEMA {self.schema} CASCADE')  # private fixture only

    def exec(self, sql, params=()):
        with self.db,self.db.cursor() as cur:
            cur.execute(sql,params)
            return cur.fetchall() if cur.description else []

    def scan(self, folder, **extra):
        today=now().date()
        return U.update_folder(self.source,(F.PILOT or 'robin@example.com'),folder,self.writer,window=today-timedelta(days=90),today=today,
                                rate=0,relation_source=folder.lower(),**extra)

    def fake_transport(self,url,key,payload,timeout):
        self.assertEqual(self.db.get_transaction_status(),psycopg2.extensions.TRANSACTION_STATUS_IDLE)
        self.calls.append((url,payload))
        if 'input' in payload:
            return dict(data=[dict(index=i,embedding=[1.0]+[0.0]*1023) for i in range(len(payload['input']))])
        rows=json.loads(payload['messages'][1]['content'].split(': ')[-1])
        return dict(usage=dict(prompt_tokens=400,completion_tokens=20),choices=[dict(finish_reason='stop',
            message=dict(content=json.dumps(dict(items=[[r[0],taxonomy.INTENTS.index('personal'),.95] for r in rows]))) )])

    def get_claims(self, addr=PEER):
        with self.db,self.db.cursor(cursor_factory=RealDictCursor) as cur:
            return P.current(cur,(F.PILOT or 'robin@example.com'),addr,now())

    def _generation_baseline(self):
        peers = ('old-sender', 'old-recipient', 'new-sender', 'new-recipient', 'peer')
        self.scan('INBOX'); self.scan('Sent')
        time.sleep(1.05)  # INTERNALDATE is only second-precise.
        for uid, peer in enumerate((*peers[:4], *[peers[4]]*6), 1):
            raw = header(uid).replace(f'From: {PEER}'.encode(), f'From: {peer}@example.test'.encode())
            self.wire.fixtures['INBOX'][uid] = (now(), raw, '')
        self.scan('INBOX'); self.scan('Sent')
        self.scan('INBOX'); self.scan('Sent')
        first = W.tick(self.db,embed_key='fixture',transport=self.fake_transport)
        self.assertEqual((first['recompute'],first['embed'],first['published']),(5,10,True))
        self.assertEqual(self.get_claims()['shape_seen']['value'][0]['aantal'],6)

    def _work(self, mailbox=(F.PILOT or 'robin@example.com')):
        return self.exec('''SELECT lane,item,revision,done_revision, due,reason,lease_token,lease_until
            FROM relation_work_v2 WHERE mailbox=%s ORDER BY lane,item''',(mailbox,))

    def test_uidvalidity_reset_recomputes_only_the_mailbox_and_retires_old_corpus(self):
        # Independent observer: no open transaction/advisory/table/row lock at IMAP or provider IO.
        with closing(psycopg2.connect(self.dsn)) as observer:
            observer.autocommit = True
            external = []
            def check(kind):
                with observer.cursor() as cur:
                    cur.execute('''SELECT state,xact_start IS NOT NULL,
                        (SELECT count(*) FROM pg_locks l WHERE l.pid=a.pid)
                        FROM pg_stat_activity a WHERE a.pid=%s''',(self.db.get_backend_pid(),))
                    state = cur.fetchone()
                self.assertEqual(state,('idle',False,0))
                external.append((kind,state))

            original_select,original_uid = self.wire.select,self.wire.uid
            def select(*args,**kw):
                check('IMAP EXAMINE')
                return original_select(*args,**kw)
            def uid(*args,**kw):
                check('IMAP '+args[0])
                return original_uid(*args,**kw)
            def transport(*args):
                check('model HTTP')
                return Loop.fake_transport(self,*args)
            with patch.object(self.wire,'select',side_effect=select), patch.object(self.wire,'uid',side_effect=uid), \
                 patch.object(self,'fake_transport',side_effect=transport):
                self._prove_generation_reset()
            print('RESET IO',len(external),sorted(set(external)),flush=True)

    def _prove_generation_reset(self):
        self._generation_baseline()
        corpus = self.exec('SELECT max(run_id) FROM relation_corpus_v2')[0][0]
        old = self.get_claims()['shape_seen']
        case = P.claim('inbox',datetime.fromisoformat(old['window_start']),datetime.fromisoformat(old['as_of']),
                       status='actueel',value='fixture-neighbour')
        self.exec('INSERT INTO relation_case_v2 VALUES(%s,55,99,%s,%s,%s)',((F.PILOT or 'robin@example.com'),F.DEFINITION,'TEST',Json(case)))
        b = 'second@example.test'
        # Rank 2 remains pilot-only. In the disposable schema only, permit and seed
        # a second scope in the same tables to test the UPDATE's row isolation.
        self.exec('ALTER TABLE relation_scope_v2 DROP CONSTRAINT IF EXISTS relation_scope_v2_mailbox_check')
        self.exec("INSERT INTO relation_scope_v2(mailbox,sent_folder,collect) VALUES(%s,'Sent',true)",(b,))
        self.exec('''INSERT INTO relation_work_v2(mailbox,lane,item,revision,done_revision)
            SELECT %s,lane,item,revision,done_revision FROM relation_work_v2 WHERE mailbox=%s''',(b,(F.PILOT or 'robin@example.com')))
        self.exec('''INSERT INTO relation_snapshot_v2(mailbox,addr,definition_version,revision,sources,claims)
            SELECT %s,addr,definition_version,revision,sources,claims FROM relation_snapshot_v2 WHERE mailbox=%s''',(b,(F.PILOT or 'robin@example.com')))
        def rows_b():
            return (self._work(b),self.exec('SELECT to_jsonb(s) FROM relation_snapshot_v2 s WHERE mailbox=%s ORDER BY addr',(b,)))
        other_before = rows_b()
        before = self._work()
        self.scan('INBOX')
        quiet = W.tick(self.db,embed_key='fixture',transport=self.fake_transport)
        self.assertEqual((quiet['recompute'],quiet['embed'],self._work()),(0,0,before))
        print('UNCHANGED',quiet['recompute'],'work_identical',True,flush=True)
        old_runs = self.exec("SELECT to_jsonb(r) FROM relation_run_v2 r WHERE folder='INBOX' ORDER BY id")
        hist = self.exec('SELECT to_jsonb(s) FROM relation_snapshot_v2 s WHERE mailbox=%s ORDER BY addr',((F.PILOT or 'robin@example.com'),))
        vectors = self.exec('SELECT to_jsonb(v) FROM shape_vec_v2 v ORDER BY mid')

        self.wire.generations['INBOX'] = 57
        # The reset scan sees an empty replacement UID space, not old UID aliases.
        self.wire.fixtures['INBOX'].clear()
        self.scan('INBOX')
        dirty = self._work()
        affected = [(lane,item,rev,done) for lane,item,rev,done,*_ in dirty if rev!=done]
        self.assertEqual({k:sum(lane==k for lane,*_ in affected) for k in ('recompute','embed')},
                         {'recompute':5,'embed':10})
        self.assertEqual([(r[0],r[1],r[2]+1,r[3]) for r in before], [r[:4] for r in dirty])
        reason = self.get_claims()['shape_seen']
        self.assertEqual((reason['status'],reason['reason']),('niet_beschikbaar','geen_voltooide_bronronde'))
        self.assertNotIn('value',reason)
        with self.db,self.db.cursor() as cur:
            self.assertIsNone(L.match(cur,corpus,(F.PILOT or 'robin@example.com'),E.vector([1.]+[0.]*1023),'not-self'))
            visible = L.case(cur,(F.PILOT or 'robin@example.com'),55,99,'TEST',now())
        self.assertEqual((visible['status'],visible['reason']),('niet_beschikbaar','bronbinding_onzeker'))
        self.assertNotIn('value',visible)
        self.assertEqual(self.exec('SELECT claim FROM relation_case_v2'),[(case,)])
        report = W.tick(self.db,embed_key='fixture',transport=self.fake_transport)
        self.assertEqual((report['recompute'],report['embed'],report['published']),(5,0,False))
        self.assertEqual((report['sources']['inbox']['period'],report['sources']['inbox']['state']),(2,'anchor'))
        snapshot_after = self.exec('''SELECT sources->'inbox'->>0,claims->'shape_seen'->>'status',count(*)
            FROM relation_snapshot_v2 WHERE mailbox=%s GROUP BY 1,2 ORDER BY 1,2''',((F.PILOT or 'robin@example.com'),))
        self.assertIn(('2','niet_beschikbaar',5),snapshot_after)
        self.assertEqual(self.exec("SELECT to_jsonb(r) FROM relation_run_v2 r WHERE folder='INBOX' AND period=1 ORDER BY id"),old_runs)
        self.assertEqual(self.exec("SELECT to_jsonb(s) FROM relation_snapshot_v2 s WHERE mailbox=%s AND sources->'inbox'->>0='1' ORDER BY addr",((F.PILOT or 'robin@example.com'),)),hist)
        self.assertEqual(self.exec('SELECT to_jsonb(v) FROM shape_vec_v2 v ORDER BY mid'),vectors)
        self.assertEqual(self.exec('SELECT count(*) FROM relation_corpus_item_v2 WHERE run_id=%s',(corpus,)),[(10,)])
        self.assertEqual(rows_b(),other_before)
        self.assertEqual(sum(r[2]==r[3] for r in self._work() if r[0]=='recompute'),5)
        print('RESET 55 -> 57',{'dirty_recompute':5,'dirty_embed':10,'recompute':report['recompute'],
            'sources':report['sources'],'snapshots':snapshot_after,'unknown':reason['reason'],
            'old_runs_snapshots_vectors_unchanged':True,'old_corpus_candidates_visible':0},flush=True)
        print('HALF-RESET',b,'unchanged work/snapshots',len(other_before[0]),len(other_before[1]),flush=True)

    def test_uidvalidity_retry_rolls_back_invalidation_and_does_not_repeat_committed_work(self):
        self._generation_baseline()
        item = F.mid('<1@example.test>')
        self.exec("UPDATE relation_work_v2 SET due=clock_timestamp() WHERE mailbox=%s AND lane='embed' AND item=%s",
                  ((F.PILOT or 'robin@example.com'),item))
        mailbox = F.PILOT or 'robin@example.com'
        with self.db,self.db.cursor() as cur:
            token, borrowed = W.take(cur,'embed',1,mailbox=mailbox)
        self.assertEqual([r[0] for r in borrowed],[item])
        rev = borrowed[0][1]
        before = self._work()
        self.wire.generations['INBOX'] = 57
        self.wire.fixtures['INBOX'].clear()
        original = F.invalidate_generation
        def crash(*args):
            original(*args)
            raise RuntimeError('before anchor commit')
        with patch.object(F,'invalidate_generation',side_effect=crash),self.assertRaisesRegex(RuntimeError,'before anchor commit'):
            self.scan('INBOX')
        self.assertEqual(self._work(),before)
        self.assertEqual(self.exec("SELECT max(period) FROM relation_run_v2 WHERE folder='INBOX'"),[(1,)])
        with patch.object(self.source,'search_since',side_effect=RuntimeError('after anchor commit')), \
             self.assertRaisesRegex(RuntimeError,'after anchor commit'):
            self.scan('INBOX')
        self.assertEqual(self.exec("SELECT period,state FROM relation_run_v2 WHERE folder='INBOX' ORDER BY id DESC LIMIT 1"),
                         [(2,'anchor')])
        after_reset = self._work()
        with self.db,self.db.cursor() as cur:
            self.assertFalse(W.owned(cur,'embed',item,rev,token,mailbox=mailbox))
            W.finish(cur,'embed',item,rev,token,mailbox=mailbox)  # late callback cannot acknowledge the new revision
        self.assertEqual(self._work(),after_reset)
        with patch.object(W,'publish',side_effect=RuntimeError('after contact commits')), \
             patch.object(W,'contacts',wraps=W.contacts) as contacts, self.assertRaisesRegex(RuntimeError,'after contact commits'):
            W.tick(self.db,transport=self.fake_transport)
        contacts.assert_called_once_with(self.db, mailbox=mailbox)
        after = self._work()
        self.assertTrue(all(rev==done for _,_,rev,done,*_ in after))
        self.assertEqual([(r[0],r[1],r[2]+1) for r in before], [r[:3] for r in after])
        counts = self.exec('SELECT count(*) FROM relation_snapshot_v2 UNION ALL SELECT count(*) FROM relation_call_v2')
        self.scan('INBOX')  # complete, same 57, following the already committed anchor
        retry = W.tick(self.db,embed_key='fixture',transport=self.fake_transport)
        self.assertEqual((retry['recompute'],retry['embed'],self._work()),(0,0,after))
        self.assertEqual(self.exec('SELECT count(*) FROM relation_snapshot_v2 UNION ALL SELECT count(*) FROM relation_call_v2'),counts)
        self.assertEqual(self.exec("SELECT period,state,uidvalidity FROM relation_run_v2 WHERE folder='INBOX' AND period>1 ORDER BY id"),
                         [(2,'anchor',57),(2,'complete',57)])
        print('RETRY',{'precommit_rollback':True,'anchor_survived_failed_search':True,'old_vector_lease_fenced':True,
                       'committed_contacts':5,'retry_recompute':retry['recompute'],
                       'snapshots_and_provider_calls':counts,'second_anchor':False},flush=True)

    def test_wire_delta_empty_round_model_vector_and_replay(self):
        self.wire.fixtures['INBOX'][1]=(now()-timedelta(days=1),header(1),'')
        self.scan('INBOX'); self.scan('Sent')
        self.assertEqual(self.exec('SELECT count(*) FROM relation_msg_v2'),[(0,)])
        time.sleep(1.05)
        stamp=now()
        for uid in range(2,8):
            self.wire.fixtures['INBOX'][uid]=(stamp,header(uid,subject='Glimmer' if uid==7 else 'Bestelling'),'')
        for n,suffix,flags in [(31,'In-Reply-To: <2@example.test>\r\n',''),
                               (32,'References: <2@example.test>\r\n',''),
                               (33,'In-Reply-To: <2@example.test>\r\n','\\Draft')]:
            self.wire.fixtures['Sent'][n]=(stamp,header(n,out=True,suffix=suffix),flags)
        self.scan('INBOX'); self.scan('Sent')
        self.assertEqual(self.exec('SELECT uid,parent,failure FROM relation_msg_v2 WHERE folder=%s ORDER BY uid',('Sent',)),
                         [(31,F.mid('<2@example.test>'),None),(32,None,None),(33,F.mid('<2@example.test>'),'niet_in_meetbereik')])
        self.assertEqual(self.exec("SELECT label_state,count(*) FROM relation_msg_v2 WHERE folder='INBOX' GROUP BY label_state ORDER BY 1"),
                         [('labeled',5),('pending',1)])
        self.assertEqual(self.exec("SELECT count(*) FROM msg WHERE intent IS NOT NULL OR shape IS NOT NULL"),[(0,)])
        report=W.tick(self.db,label_key='fixture',label_url='fixture',embed_key='fixture',transport=self.fake_transport)
        self.assertEqual((report['label'],report['embed'],report['published']),(1,6,True))
        self.assertEqual(report['usage_today']['label'],dict(reserved=1,input_tokens=400,output_tokens=20,timeouts=0))
        shape=self.get_claims()['shape_seen']
        self.assertEqual((shape['status'],shape['value'][0]['aantal']),('actueel',5))
        first=shape['as_of']
        self.scan('INBOX'); self.scan('Sent')
        self.assertEqual(self.get_claims()['shape_seen']['reason'],'bronronde_niet_verwerkt')
        self.assertNotIn('value',self.get_claims()['shape_seen'])
        self.assertEqual(W.tick(self.db,transport=self.fake_transport)['recompute'],0)
        self.assertGreater(self.get_claims()['shape_seen']['as_of'],first)
        self.assertEqual(self.exec('SELECT count(*) FROM shape_vec_v2'),[(6,)])
        self.assertEqual(len(self.calls),2)
        self.assertFalse(any(c[0] not in ('EXAMINE','SEARCH','FETCH') for c in self.wire.calls))
        with self.db,self.db.cursor() as cur:
            corpus,*_ = L.prepare(cur,(F.PILOT or 'robin@example.com'),55,99,F.mid('<99@example.test>'),now())[0]
            shape,count=L.match(cur,corpus,(F.PILOT or 'robin@example.com'),E.vector([1.0]+[0.0]*1023),F.mid('<99@example.test>'))
            self.assertEqual(count,6)
            self.assertTrue(shape.endswith('|txt|in'))
        self.assertIn('as of',_relation_context(self.get_claims()))
        self.assertTrue(all('header.fields' in c[-1].lower() for c in self.wire.calls if c[0]=='FETCH'))
        self.assertTrue(any(' FLAGS ' in c[-1] for c in self.wire.calls if c[0]=='FETCH'))

    def test_fetch_gap_then_new_anchor_and_empty_round(self):
        self.scan('INBOX')
        self.wire.fixtures['INBOX'][2]=(now(),header(2),'')
        self.wire.vanish.add(('INBOX',2))
        self.scan('INBOX')
        self.assertEqual(self.exec('SELECT state,period FROM relation_run_v2 ORDER BY id'),[('anchor',1),('gap',1)])
        self.assertEqual(self.get_claims()['shape_seen']['status'],'verouderd')
        self.scan('INBOX'); self.scan('INBOX')
        self.assertEqual(self.exec('SELECT state,period FROM relation_run_v2 ORDER BY id'),
                         [('anchor',1),('gap',1),('anchor',2),('complete',2)])
        self.assertEqual(self.exec('SELECT count(*) FROM relation_msg_v2'),[(0,)])

    def test_failed_write_keeps_cursor_facts_and_work_atomic(self):
        self.scan('INBOX')
        self.wire.fixtures['INBOX'][1]=(now(),header(1),'')
        original=F.record
        def crash(*args):
            original(*args)
            raise RuntimeError('TEST crash before commit')
        with patch.object(F,'record',side_effect=crash), self.assertRaisesRegex(RuntimeError,'TEST crash'):
            self.scan('INBOX')
        self.assertEqual(self.exec('SELECT last_uid FROM cursor WHERE folder=%s',('INBOX',)),[(0,)])
        self.assertEqual(self.exec('SELECT count(*) FROM relation_msg_v2'),[(0,)])
        self.assertEqual(self.exec('SELECT count(*) FROM relation_work_v2'),[(0,)])
        self.assertEqual(self.exec('SELECT state FROM relation_run_v2 ORDER BY id DESC LIMIT 1'),[('open',)])
        self.scan('INBOX')
        self.assertEqual(self.exec('SELECT state,period FROM relation_run_v2 ORDER BY id'),[('anchor',1),('complete',1)])
        self.assertEqual(self.exec('SELECT count(*) FROM relation_msg_v2'),[(1,)])

    def test_crash_after_committed_batch_resumes_same_round(self):
        self.scan('INBOX')
        stamp=now()
        for uid in (1,2):
            self.wire.fixtures['INBOX'][uid]=(stamp,header(uid),'')
        original=self.writer.write_batch
        def crash(**kwargs):
            original(**kwargs)
            raise RuntimeError('TEST crash after commit')
        with patch.object(self.writer,'write_batch',side_effect=crash), self.assertRaisesRegex(RuntimeError,'TEST crash'):
            self.scan('INBOX',batch_size=1)
        self.assertEqual(self.exec('SELECT last_uid FROM cursor WHERE folder=%s',('INBOX',)),[(1,)])
        self.assertEqual(self.exec('SELECT uid FROM relation_msg_v2'),[(1,)])
        self.wire.calls.clear()
        self.scan('INBOX')
        self.assertEqual(self.exec('SELECT state,period FROM relation_run_v2 ORDER BY id'),[('anchor',1),('complete',1)])
        self.assertEqual(self.exec('SELECT uid FROM relation_msg_v2 ORDER BY uid'),[(1,),(2,)])
        self.assertEqual([call[1] for call in self.wire.calls if call[0]=='FETCH'],['2'])
        self.assertEqual(self.exec("SELECT count(*) FROM relation_work_v2 WHERE lane='embed'"),[(2,)])

    def test_quota_uses_committed_reservations(self):
        for _ in range(4):
            with self.db,self.db.cursor() as cur:
                self.assertIsNone(E.reserve(cur,'live',str(uuid4())))
        with self.db,self.db.cursor() as cur:
            self.assertEqual(E.reserve(cur,'live','blocked'),'embeddingbudget_op')
            self.assertIsNone(E.reserve(cur,'embed'))
        self.assertEqual(self.exec('SELECT lane,count(*) FROM relation_call_v2 GROUP BY lane ORDER BY lane'),
                         [('embed',1),('live',4)])

    def test_dirty_revision_cannot_be_acked_by_old_lease(self):
        mailbox = F.PILOT or 'robin@example.com'
        with self.db,self.db.cursor() as cur:
            F.enqueue(cur,mailbox,'recompute',PEER)
        with self.db,self.db.cursor() as cur:
            token,work=W.take(cur,'recompute',200,mailbox=mailbox)
        self.assertEqual(work,[(PEER,1)])
        with self.db,self.db.cursor() as cur:
            F.enqueue(cur,mailbox,'recompute',PEER)
            self.assertFalse(W.owned(cur,'recompute',PEER,1,token,mailbox=mailbox))
            W.finish(cur,'recompute',PEER,1,token,mailbox=mailbox)
        self.assertEqual(self.exec('SELECT revision,done_revision,lease_token FROM relation_work_v2'),[(2,0,None)])
        self.assertEqual(W.contacts(self.db,mailbox=mailbox),1)
        self.assertEqual(self.exec('SELECT revision,done_revision FROM relation_work_v2'),[(2,2)])

    def test_hard_wall_budget_when_worker_is_stuck(self):
        msg=message_from_bytes(header(500))
        facts=dict(from_addr=PEER,registrable_domain='example.test')
        with patch.object(L,'_context',side_effect=lambda *a:(time.sleep(1.65),None)[1]):
            t=time.monotonic()
            self.assertIsNone(L.capture(self.dsn,(F.PILOT or 'robin@example.com'),55,500,'<500@example.test>',now(),msg,facts))
            self.assertLess(time.monotonic()-t,1.5)
        time.sleep(.2)


@unittest.skipUnless(p2.SOCKET,'requires disposable decision socket')
class Daemon(p2.pg.ProfileFixture, unittest.TestCase):
    intake = p2.RelationPg.intake

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        p2.run_schema_startup(cls.admin,lambda cur: cur.execute(p2.p1.SQL))
        with closing(BaselineWriter(cls.admin.dsn).db):
            pass  # Install rank 2 through the actual writer before per-test resets.

    def setUp(self):
        p2.p1.OutboxPg.setUp(self)
        self.query('TRUNCATE relation_scope_v2,relation_call_v2 CASCADE')
        pilot = (F.PILOT or 'robin@example.com').lower()
        p = patch.object(p2.baseline, 'relation_pilot', side_effect=lambda mb: (mb or '').strip().lower() == pilot)
        p.start()
        self.addCleanup(p.stop)

    def _seed_corpus(self):
        with closing(BaselineWriter(self.dsn).db) as conn:
            with conn,conn.cursor() as cur:
                cur.execute("INSERT INTO relation_scope_v2(mailbox,sent_folder,collect,shapes,live_nn) VALUES(%s,'Sent',true,true,true)",((F.PILOT or 'robin@example.com'),))
            wire=Wire()
            wire.generations['INBOX']=p2.pg.UV
            source=ImapSource('not-used',993,'test','test')
            source.conn=wire
            writer=object.__new__(BaselineWriter)
            writer.db,writer.schema,writer._t,writer.profile_collector = conn,'dokimasia',lambda n:'dokimasia.'+n,None
            writer._extras=psycopg2.extras
            def scan():
                today=now().date()
                U.update_folder(source,(F.PILOT or 'robin@example.com'),'INBOX',writer,window=today-timedelta(days=90),today=today,
                                rate=0,relation_source='inbox')
            scan()
            time.sleep(1.05)
            stamp=now()
            for n in range(2,8):
                wire.fixtures['INBOX'][n]=(stamp,header(n),'')
            scan()
            calls=[]
            def transport(url,key,payload,timeout):
                calls.append(payload)
                return dict(data=[dict(index=i,embedding=[1.0]+[0.0]*1023) for i in range(len(payload['input']))])
            self.assertEqual(W.tick(conn,embed_key='TEST',transport=transport)['embed'],6)
        return calls, transport

    def test_new_cold_review_case_consumes_only_prior_corpus_and_renders(self):
        self.cfg = p2.p1.config(p2.pg.BOX)
        self.query("INSERT INTO profile_action_policy(mailbox,mode,actor,reason) VALUES(%s,'flag_only','TEST','TEST')",((F.PILOT or 'robin@example.com'),))
        calls,transport = self._seed_corpus()
        self.assertEqual(self.query('SELECT count(*) FROM relation_msg_v2 WHERE uid=99'),[(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM contact WHERE addr=%s',(p2.SENDER,)),[(0,)])
        raw=p2.message(99,'<a href="https://evil.example.net/x">https://example.org</a>',html=True)
        # Capture opens its own connection. Carry the restricted role through the DSN.
        self.dsn = psycopg2.extensions.make_dsn(
            self.dsn, options='-c search_path=dokimasia,public -c role=dokimasia_worker')
        with closing(psycopg2.connect(self.dsn)) as conn, conn.cursor() as cur:
            cur.execute("SELECT current_user, rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user")
            self.assertEqual(cur.fetchone(), ('dokimasia_worker', False, False))
        original=L.capture
        with patch.dict(os.environ,{'DOKIMASIA_RELATION_LIVE_ENABLED':'1'}), \
                patch.object(L,'capture',side_effect=lambda *a:original(*a,key='TEST',transport=transport)) as run:
            _,box,evidence,prompt=self.intake(99,raw)
        run.assert_called_once()
        self.assertFalse(box.writes)
        self.assertNotIn('relation_context_v2',evidence)
        self.assertNotIn('Meest vergelijkbare kopvorm',prompt)
        cases = self.query('SELECT claim FROM relation_case_v2 WHERE uid=99')
        self.assertEqual(len(cases), 1, "restricted worker failed to persist live context")
        outcome = cases[0][0]
        self.assertEqual(self.query("SELECT result FROM relation_call_v2 WHERE lane='live'"), [('ok',)])
        # A retry must see the stored case through the worker's separate connection.
        self.assertIsNone(original(*run.call_args.args, key='TEST', transport=transport))
        self.assertEqual((outcome['status'],outcome['value']),('actueel','order/delivery|a0l0|txt|in'))
        self.assertEqual(len(calls),2)
        self.assertEqual(len(calls[-1]['input']),1)
        ident=self.query('SELECT id FROM decision WHERE source_id=%s',(f'{p2.pg.UV}:99',))[0][0]
        with closing(p2.db('dokimasia_cards')) as conn:
            detail=p2.decision_read.detail(conn,p2.ACL,p2.ROBIN,ident)
            self.assertIsNone(p2.decision_read.detail(conn,p2.ACL,p2.PARTNER,ident))
        html=_decision_context(detail)
        self.assertIn('Most similar format in measured set',html)
        self.assertIn('Current</span>',html)
        self.assertIn('as of <time ',html)
        self.assertNotIn('&lt;time',html)
        self.assertIn(outcome['value'],html)
        from dokimasia import i18n as _i18n
        with _i18n.use_language('nl'):
            html_nl=_decision_context(detail)
            self.assertIn('Meest vergelijkbare kopvorm in de gemeten set',html_nl)
            self.assertIn('Actueel</span>',html_nl)
            self.assertIn('peildatum <time ',html_nl)
            self.assertNotIn('&lt;time',html_nl)

    def test_safety_floor_and_payment_ab_with_live_vector_budget(self):
        _,fast = self._seed_corpus()
        original = L.capture
        def run(raw, enabled, slow, uid):
            p2.p1.OutboxPg.setUp(self)  # reset only the isolated decision fixtures
            self.query('TRUNCATE payment_anchors,campaign_observations,shared_campaigns,ledger_correspondents,ledger_own_domain_floor')
            self.cfg = p2.p1.config(p2.pg.BOX, mode='flag_only')
            with closing(Store(self.dsn)) as store:
                store.mailbox = (F.PILOT or 'robin@example.com')
                store.verify_payment_anchor(SENDER,OLD_IBAN,verified_by='TEST explicit fixture',
                                            source_message_id='<TEST-verified@example.test>')
            transport_calls, wall = [], []
            def transport(*args):
                transport_calls.append(args[2]['model'])
                if slow:
                    # Real deadline enforcement in the caller, not a transport TimeoutError.
                    time.sleep(1.6)
                return fast(*args)
            def capture(*args):
                start = time.monotonic()
                try:
                    return original(*args,key='TEST',transport=transport)
                finally:
                    wall.append(time.monotonic()-start)
            with patch.dict(os.environ,{'DOKIMASIA_RELATION_LIVE_ENABLED':str(int(enabled))}), \
                 patch.object(L,'capture',side_effect=capture) as live:
                action,box,evidence,prompt = self.intake(uid,raw,card_guard=False)
            self.assertEqual(live.call_count,int(enabled))
            self.assertEqual(len(transport_calls),int(enabled))
            self.assertTrue(all(seconds < 1.5 for seconds in wall))
            self.assertNotIn('Meest vergelijkbare kopvorm',prompt)
            self.assertFalse(any(c[0] in ('COPY','MOVE','GUARDED_EXPUNGE') for c in box.calls))
            self.assertIn(('FLAG',uid,r'\Flagged'),box.calls)
            decision_id,status = self.query('SELECT id,status FROM decision')[0]
            self.assertEqual(status,'open')
            with closing(p2.db('dokimasia_cards')) as conn:
                detail = p2.decision_read.detail(conn,p2.ACL,p2.ROBIN,decision_id)
            self.assertTrue(evidence['investigation']['completed'])
            # Compare the full ordinary dossier/evidence except known runtime stamps and IDs.
            def normalise(value: Any) -> Any:
                if isinstance(value,dict):
                    return {k:normalise(v) for k,v in value.items() if k not in
                            ('id','at','anchored_at','updated_at','completed_at','created_at','shared_dossier_ref')}
                if isinstance(value,list):
                    return [normalise(v) for v in value]
                return value
            return (action,box.calls,normalise(evidence),tuple(sorted(detail['choices']))), wall

        hard = p2.message(99,'<a href="https://xn--abnamro-9ya.nl/x">https://abnamro.nl</a>',html=True)
        for kind,raw,uid,floor in (('floor',hard,99,'suspicious'),('payment',invoice(NEW_IBAN),100,'review')):
            with self.subTest(kind=kind):
                off,_ = run(raw,False,False,uid)
                on,wall = run(raw,True,kind=='payment',uid)
                self.assertEqual(off,on)
                action,imap,evidence,_ = on
                self.assertEqual((action,evidence['floor']),('flag_only',floor))
                if kind=='floor':
                    self.assertGreaterEqual(len(evidence['hard_hits']),2)
                    self.assertEqual(self.query('SELECT claim->>\'status\' FROM relation_case_v2 WHERE uid=99'),[('actueel',)])
                else:
                    self.assertTrue(evidence['payment']['changed'])
                    self.assertEqual(evidence['payment']['anchor_status'],'verified')
                print('SAFETY AB',kind,{'action':action,'floor':evidence['floor'],'imap':imap,
                      'dossier_and_action_diffs':0,'ordinary_model_calls_per_arm':1,
                      'extra_live_calls_off_on':[0,1],'live_wall_s':wall[0]},flush=True)
        # The simulated provider can finish after caller cutoff; drain before dropping fixture tables.
        if L.SINGLE.acquire(timeout=2):
            L.SINGLE.release()
        else:
            self.fail('live fixture worker did not drain')

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
