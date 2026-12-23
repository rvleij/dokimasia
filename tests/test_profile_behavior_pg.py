"""Exercise the real append/qualification/score SQL against a disposable PG socket."""
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
import unittest

import dokimasia.classify as classify
from dokimasia import profile_actions, profile_behavior as b, profile_observation as obs
from dokimasia.store import Store, run_schema_startup
from unittest.mock import patch
from tests import test_profile_observation_pg as base
from tests import test_profile_learning_pg as pg_learning
from tests.test_profile_behavior_shadow import CURRENT, FOLDERS, FORM, H, Imap, M

BOX = base.BOX
SQL = Path(__file__).resolve().parents[1] / 'deploy/sql'


@unittest.skipUnless(base.SOCKET, 'requires disposable decision socket')
class BehaviorPg(base.ProfileFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        pass  # 001-baseline.sql already installed by DecisionFixture

    def setUp(self):
        self.query('''TRUNCATE profile_scope,profile_behavior_pilot,profile_behavior_poll,profile_behavior_event,
                       decision,alerts,mail,card_action,contact,meta,
                       escalations,ledger_reputation,ledger_novelty_ok,flag_deepening RESTART IDENTITY CASCADE''')
        self.cutoff = base.now()-timedelta(days=8)
        self.query('INSERT INTO mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('''INSERT INTO profile_scope(mailbox,cutoff,delivery_namespace,submission_namespace)
                       VALUES (%s,%s,%s,%s)''',(BOX,self.cutoff,base.SOURCE,base.SENT))
        with base.closing(base.db()) as conn:
            self.dsn = conn.dsn
        self.query('INSERT INTO profile_behavior_pilot(mailbox,cutoff,archive_qualified) VALUES (%s,%s,true)',
                   (BOX,self.cutoff))
        self.t = base.now() - 125*H
        self.expected = None

    def delivery(self, n, at, aliases, *, full=True, veto=None):
        self.ingest([self.event(n,at=at,aliases=aliases)])
        folder, uv, uid = aliases[0]
        ident = self.alias_for(uid,folder,uv)
        if full:
            # Fixture-qualified snapshot, never derived from Junk/Trash MIME.
            with obs.transaction(self.dsn) as cur:
                snap = obs.snapshot(cur,BOX,ident,'vergelijkbaar','complete',sender=CURRENT['sender_digest'],
                             recipient=CURRENT['sender_digest'],subject=CURRENT['subject_class'],comparison=FORM,
                             mid=obs.mid_digest(f'<test-{n}@example.test>'),action='none',veto=veto)
            self.query('UPDATE profile_observation SET recorded_at=%s WHERE snapshot_id=%s',(at+timedelta(seconds=1),snap))
        return ident

    def round(self, at, expected, shape, *, again=False, generation=1):
        box = Imap(shape,generation=generation)
        with obs.transaction(self.dsn,readonly=True) as cur:
            aliases = b._aliases(cur,BOX)
        known = {(f,v):[u for ff,vv,u in aliases if (f,v)==(ff,vv)] for f,v,_ in aliases}
        start,end,maps = b.scan(box,FOLDERS,known,clock=lambda: at)
        with obs.transaction(self.dsn) as cur:
            state = b.apply_round(cur, BOX, self.expected, start, end, maps, aliases)
        self.assertEqual(state,expected)
        if again:
            with obs.transaction(self.dsn) as cur:
                self.assertIsNone(b.apply_round(cur, BOX, self.expected, start, end, maps, aliases))
        self.expected = self.query('SELECT max(poll_id) FROM profile_behavior_poll')[0][0]
        return box.calls

    def test_five_proven_junk_then_exact_inbox_output_chain(self):
        for n in range(1,6):
            current = self.t + (n-1)*30*H
            self.round(current,'anchor',{})
            self.delivery(n,current+M,[('Junk',1,n)])
            self.round(current+5*M,'complete',{'junk':[n]})
            self.round(current+10*M,'complete',{'junk':[n]},again=True)
            self.round(current+15*M,'complete',{'junk':[n]})
        now = base.now()+M
        self.round(now,'anchor',{})
        self.round(now+5*M,'complete',{})
        ident = self.delivery(42,now+6*M,[('INBOX',1,42)])
        self.round(now+10*M,'complete',{'inbox':[42]},again=True)
        rows = self.query('SELECT result,veto,projection,evidence_ids,hypothetical_destination,detail FROM profile_behavior_shadow WHERE observation_id=%s',(ident,))
        result,veto,projection,ids,destination,detail = rows[0]
        self.assertEqual((result,veto,projection,destination),('would_flag_spam',None,'sender','AI Reviewed'))
        self.assertEqual((len(ids),detail['threshold']['N'],detail['projections']['sender']['N']),(5,5,5))
        self.assertEqual(self.query('SELECT kind,weight,count(*) FROM profile_behavior_event GROUP BY kind,weight'),
                         [('junk_first_seen',-1,5)])
        self.assertEqual(self.query('SELECT (SELECT count(*) FROM decision),(SELECT count(*) FROM alerts),'
                                     '(SELECT count(*) FROM profile_action_outbox)'),[(0,0,0)])
        blocked = self.delivery(43,now+11*M,[('INBOX',1,43)],veto='hard_or_covered_signal')
        self.round(now+15*M,'complete',{'inbox':[42,43]})
        self.assertEqual(self.query('SELECT result,veto FROM profile_behavior_shadow WHERE observation_id=%s',(blocked,)),
                         [('veto','hard_or_covered_signal')])
        # Append-only withdrawal, not a rewrite of the existing shadow row.
        self.query('''INSERT INTO profile_behavior_event(mailbox,poll_id,event_key,kind,reason,
                      starts_at,ends_at,weight,refers_to)
                      VALUES (%s,%s,'TEST-withdraw','withdraw','TEST-authorized',%s,%s,0,%s)''',
                   (BOX,self.expected,now+16*M,now+16*M,ids[0]))
        following = self.delivery(44,now+17*M,[('INBOX',1,44)])
        self.round(now+20*M,'complete',{'inbox':[42,43,44]})
        self.assertEqual(self.query('SELECT result,projection,evidence_ids,hypothetical_destination '
                                    'FROM profile_behavior_shadow WHERE observation_id IN (%s,%s) ORDER BY observation_id',
                                    (ident,following)),[('would_flag_spam','sender',ids,'AI Reviewed'),('no_match',None,[],None)])

    def test_transition_with_own_pending_legacy_and_partial_control(self):
        a = self.t
        self.round(a,'anchor',{})
        self.delivery(1,a+M,[('INBOX',1,1),('Junk',1,21)])
        self.delivery(2,a+2*M,[('Trash',1,2),('Junk',1,22)])
        self.delivery(3,a+2*M+timedelta(seconds=1),[('INBOX',1,3),('Junk',1,23)])
        self.delivery(4,a+3*M,[('Junk',1,24)],full=False)
        self.delivery(5,a+3*M+timedelta(seconds=1),[('INBOX',1,5),('Archive',1,25)])
        self.delivery(6,a+4*M,[('INBOX',1,6),('Junk',1,26)])
        # Import a synthetic pre-retirement intent into this disposable fixture only.
        self.query('''ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim;
                      INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,result,
                      source_folder,uidvalidity,uid) VALUES ('TEST-own','junk',%s,'test@example.test',null,%s,%s,'wacht','INBOX',1,3);
                      INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result,
                      source_folder,uidvalidity,uid) VALUES ('TEST-own-executed','junk',%s,'test@example.test',null,%s,%s,%s,'junked','INBOX',1,6);
                      ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim''',
                   (BOX,a+M,a+6*M,BOX,a+M,a+6*M,a+7*M))
        self.query('''INSERT INTO profile_action_policy(mailbox,mode,actor,reason,recorded_at)
                      VALUES (%s,'card_only','TEST','TEST',%s)''',(BOX,a+M))
        self.query("INSERT INTO mail(mailbox,uidvalidity,uid,first_seen,status) VALUES (%s,1,1,%s,'classified')",
                   (BOX,(a+3*M).timestamp()))
        calls = self.round(a+5*M,'complete',{'inbox':[1,3,5,6],'trash':[2]})
        self.assertNotIn(('EXAMINE', 'Trash'), calls)
        self.assertFalse(any(c[0] == 'UID SEARCH' and c[1] == 'Trash' for c in calls))
        for offset in (10,15,20):
            c = self.round(a+offset*M,'complete',{'junk':[21,22,23,24,26],'archive':[25]},again=True)
            self.assertNotIn(('EXAMINE', 'Trash'), c)
        rows=self.query('SELECT target_alias->>2,kind,weight,reason,inbox_audit FROM profile_behavior_event ORDER BY target_alias->>2')
        self.assertEqual(rows,[('21','junk_transition',-3,'junk_transition','missed_flag'),
                               ('22','unknown',0,'source_route_unproven',None),
                               ('23','unknown',0,'own_or_uncertain_execution',None),
                               ('24','unknown',0,'incoming_identity_or_form_unqualified',None),
                               ('25','archive_kept',3,'archive_kept',None),
                               ('26','unknown',0,'own_or_uncertain_execution',None)])
        self.assertEqual(self.query("SELECT count(*) FROM profile_behavior_shadow WHERE result='would_flag_spam'"),[(0,)])

    def test_same_message_id_is_not_a_move_even_with_complete_independent_forms(self):
        a = self.t
        self.round(a,'anchor',{})
        first = self.delivery(1,a+M,[('INBOX',1,1)])
        self.round(a+5*M,'complete',{'inbox':[1]})
        second = self.delivery(2,a+6*M,[('Junk',1,2)])
        self.assertNotEqual(first, second)
        self.query('UPDATE profile_observation SET mid_digest=%s', (obs.mid_digest('<same@example.test>'),))
        self.round(a+10*M,'complete',{'junk':[2]})
        self.round(a+15*M,'complete',{'junk':[2]},again=True)
        self.assertEqual(self.query('SELECT observation_id,source_alias,kind,weight FROM profile_behavior_event'),
                         [(second,None,'junk_first_seen',-1)])

    def test_uidvalidity_gap_does_not_generate_votes(self):
        a = self.t
        self.round(a,'anchor',{})
        self.delivery(1,a+M,[('Junk',1,1)])
        self.round(a+5*M,'complete',{'junk':[1]})
        self.round(a+10*M,'anchor',{'junk':[1]},generation=2)
        self.round(a+15*M,'complete',{'junk':[1]},generation=2)
        self.assertEqual(self.query('SELECT count(*) FROM profile_behavior_event'),[(0,)])

    def test_worker_off_on_and_storage_failure_leave_ordinary_warning_unchanged(self):
        class Transport(Imap):
            def connect(self):
                self.calls.append('LOGIN')

            def close(self):
                self.calls.append('LOGOUT')

        cfg = pg_learning.config(BOX)
        warning = replace(pg_learning.model(), verdict='phishing', reasons=['TEST independent warning'])
        ordinary = []
        self.enterContext(patch.object(Store,'campaign_metadata',return_value={'prior':0,'cross_mailbox':False}))
        self.enterContext(patch.object(Store,'correspondent_anomalies',return_value={'hits':[],'floor':'safe'}))
        self.enterContext(patch.object(pg_learning.virustotal,'lookup',return_value=[]))
        self.enterContext(patch('dokimasia.flag_investigation.dns_address',return_value=False))
        for n,state in enumerate(('off','on','storage_failure'),start=31):
            self.query('UPDATE profile_behavior_pilot SET active=%s',(state != 'off',))
            transport = Transport({})
            db_failure = RuntimeError('TEST shadow write outage') if state == 'storage_failure' else None
            with (patch.object(b.threading,'Thread') as thread, patch.object(b.threading,'Event') as stop,
                  patch.object(b,'Mailbox',return_value=transport) as connect,
                  patch.object(b,'apply_round',wraps=b.apply_round,side_effect=db_failure) as apply,
                  patch.object(classify,'call') as extra_model):
                stop.return_value.is_set.side_effect = [False, True]
                self.assertIs(b.start(self.dsn,cfg.imap,'AI Reviewed'),stop.return_value)
                thread.call_args.kwargs['target']()  # one real worker iteration, scheduled deterministically
                self.assertEqual(connect.call_count,state != 'off')
                self.assertEqual(apply.call_count,state != 'off')
                extra_model.assert_not_called()
                if state != 'off':
                    self.assertEqual((transport.calls[0],transport.calls[-1]),('LOGIN','LOGOUT'))
                    self.assertTrue(all(op in {'CAPABILITY','LIST','EXAMINE','UID SEARCH','LOGIN','LOGOUT'}
                                       for op in (c[0] if isinstance(c,tuple) else c for c in transport.calls)))
            self.assertEqual(self.query('SELECT count(*) FROM profile_behavior_poll'),[(int(state != 'off'),)])
            def counts():
                return self.query('SELECT (SELECT count(*) FROM decision),(SELECT count(*) FROM alerts)')[0]
            before = counts()
            with base.closing(Store(self.dsn)) as store, patch.object(store,'review_feedback_get',return_value=None):
                out = pg_learning.run(store,cfg,pg_learning.message(n,'TEST warning'),uid=n,verdict=warning)
            delta = tuple(a-z for a,z in zip(counts(),before))
            self.assertEqual(delta,(1,1))
            self.assertEqual(out['modelcalls'],1)
            ordinary.append((out['action'],out['modelcalls'],[call[0] for call in out['imap']],delta))
        self.assertEqual(ordinary,[ordinary[0]]*3)

    def test_real_restricted_review_receipt_and_p0_bound_sent_only(self):
        self.collector = obs.Collector(self.dsn, BOX)
        a = base.now()-16*M
        self.round(a,'anchor',{})
        self.ingest([self.event(1,at=a+M,aliases=[('INBOX',1,1),('Junk',1,21)])])
        raw = pg_learning.message(1,'TEST issue')
        with base.closing(Store(self.dsn)) as store, patch.object(pg_learning.virustotal,'lookup',return_value=[]):
            pg_learning.run(store,pg_learning.config(BOX),raw,uid=1,verdict=pg_learning.model())
        self.see(1, alias=('INBOX', 1, 1))
        ident = self.alias_for(1)
        self.query('UPDATE profile_observation SET recorded_at=%s WHERE observation_id=%s',(a+2*M,ident))
        self.round(a+5*M,'complete',{'inbox':[1]})
        self.round(a+10*M,'complete',{'junk':[21]})
        self.round(a+15*M,'complete',{'junk':[21]})
        self.assertEqual(self.query('SELECT kind,weight FROM profile_behavior_event'),[('junk_transition',-3)])
        with obs.transaction(self.dsn) as cur:
            decision = profile_actions.intake(cur,mailbox=BOX,uv=1,uid=1,ident=self.alias_for(1),
                snapshot=obs.digest(['TEST',1]),dossier=dict(version=1,sender_unique=True),
                action='none',colour='blue',weak=True,delta=False,want_card=True,may_flag=False)
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        self.start_portal()
        data,cookie,_ = self.form(decision,'review_spam')
        self.assertEqual(self.submit(decision,data,cookie)[0],303)
        self.query("UPDATE profile_action_outbox SET status='succeeded' WHERE decision_id=%s", (decision,))
        self.query("""INSERT INTO profile_action_receipt(action_id,status,reason,proof)
                      SELECT action_id,'succeeded','TEST_moved',
                             '{"destination":"Junk","source_state":"absent","target_present":true}'::jsonb
                      FROM profile_action_outbox WHERE decision_id=%s""", (decision,))
        self.project()
        self.assertEqual(self.query('SELECT decision_id,support FROM profile_evidence'),[(decision,'explicit')])
        untrusted = self.sent(2, manual=False)
        self.assertEqual(self.bind(*untrusted),'sent_provenance_unverified')
        self.assertEqual(self.bind(*self.sent(3)),'sent_reply')
        self.round(a+20*M,'complete',{'junk':[21]},again=True)
        self.round(a+25*M,'complete',{'junk':[21]})
        self.assertEqual(self.query('SELECT b.kind,b.weight,e.support FROM profile_behavior_event b '
                                    'JOIN profile_evidence e USING (mailbox,evidence_id) ORDER BY b.event_id'),
                         [('review_spam',-5,'explicit'),('sent_reply',1,'sent_reply')])
        with obs.transaction(self.dsn,readonly=True) as cur:
            cur.execute('SELECT * FROM profile_behavior_event WHERE weight<0 ORDER BY event_id')
            counted = b.cap(cur.fetchall(),by_poll=True)
        self.assertEqual([(e['observation_id'],e['kind'],e['weight']) for e in counted],[(ident,'review_spam',-5)])

    def test_apply_round_without_review_role_records_archive_and_junk_transitions(self):
        no_review = {k: v for k, v in FOLDERS.items() if k != 'review'}

        class ImapNoReview(Imap):
            def list(self):
                self.calls.append('LIST')
                return 'OK', [f'({chr(92)+k.title() if k in b.ROLE_FLAGS else ""}) "." "{v}"'.encode()
                              for k, v in no_review.items()]

        def round_no_review(at, expected, shape):
            box = ImapNoReview(shape)
            with obs.transaction(self.dsn, readonly=True) as cur:
                aliases = b._aliases(cur, BOX)
            known = {(f, v): [u for ff, vv, u in aliases if (f, v) == (ff, vv)] for f, v, _ in aliases}
            start, end, maps = b.scan(box, FOLDERS, known, clock=lambda: at)
            self.assertNotIn('review', maps)
            with obs.transaction(self.dsn) as cur:
                state = b.apply_round(cur, BOX, self.expected, start, end, maps, aliases)
            self.assertEqual(state, expected)
            self.expected = self.query('SELECT max(poll_id) FROM profile_behavior_poll')[0][0]

        a = self.t
        round_no_review(a, 'anchor', {})
        self.delivery(1, a + M, [('INBOX', 1, 1), ('Archive', 1, 21)])
        self.delivery(2, a + 2 * M, [('INBOX', 1, 2), ('Junk', 1, 22)])
        round_no_review(a + 5 * M, 'complete', {'inbox': [1, 2]})
        round_no_review(a + 10 * M, 'complete', {'archive': [21], 'junk': [22]})
        round_no_review(a + 15 * M, 'complete', {'archive': [21], 'junk': [22]})

        rows = self.query(
            'SELECT target_alias->>2, kind, weight, reason FROM profile_behavior_event ORDER BY target_alias->>2'
        )
        self.assertEqual(
            rows,
            [
                ('21', 'archive_kept', 3, 'archive_kept'),
                ('22', 'junk_transition', -3, 'junk_transition'),
            ],
        )

    request = pg_learning.LearningPg.request
    form = pg_learning.LearningPg.form
    submit = pg_learning.LearningPg.submit
    start_portal = pg_learning.LearningPg.start_portal
    sent = pg_learning.LearningPg.sent
    bind = pg_learning.LearningPg.bind
    project = pg_learning.LearningPg.project

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
