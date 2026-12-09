"""PG card/action lifecycle with a synthetic mailbox and real daemon intake."""
from contextlib import closing, redirect_stdout
from dataclasses import replace
from datetime import timedelta
from hashlib import sha256
import io
from concurrent.futures import ThreadPoolExecutor
from threading import Event
import unittest
from unittest.mock import patch

from psycopg2.extras import RealDictCursor
from dokimasia import classify, decision_read, decisions, escalation, main, profile_actions as actions, profile_observation
from dokimasia.imap_client import ProfileProbe
from dokimasia.store import Store, run_schema_startup
from tests.gap_fixtures import Box, config
from tests.test_decisions_pg import ACL, ROBIN, PARTNER, SECRET, SOCKET, ROOT, DecisionFixture, db
from tests.test_profile_observation_pg import ProfileFixture, BOX, now

SQL = 'SELECT 1'  # 001-baseline.sql already installed by DecisionFixture


class Transport(Box):
    def __init__(self, raw):
        super().__init__(raw)
        self.flags = {r'\Seen', 'test-keyword'}
        self.writes = []
        self.generation = 1
        self.lost = False
        self.human_race = False
        self.on_write = lambda: None

    def select(self, folder, readonly=False):
        return self.generation

    def profile_probe(self, folder, validity, uid, *, readonly):
        self.calls.append(('PROBE', folder, validity, uid, readonly))
        if self.generation == validity:
            return ProfileProbe(sha256(self.raw).hexdigest(), tuple(self.flags), 31, not readonly)

    def profile_flag(self, uid, modseq, flags):
        self.on_write()
        self.writes.append((uid, modseq, tuple(flags)))
        if self.human_race:
            self.flags.update([r'\Flagged', '$MailFlagBit0'])
            return 'modified'
        self.flags.update(flags)
        if self.lost:
            raise TimeoutError('TEST lost ACK')
        return 'accepted'


class MoveTransport(Transport):
    def __init__(self, raw):
        super().__init__(raw)
        self.source_present = True
        self.mapping = (8, 99)
        self.dest = {73: raw}  # existing exact duplicate cannot prove our COPY
        self.other_uid_flags = {r'\Deleted',r'\Seen'}
        self.lose_copy = False
        self.lose_expunge = False
        self.wrong_digest = False

    def profile_probe(self, folder, validity, uid, *, readonly):
        if folder in ('AI Quarantine', 'AI Reviewed'):
            if validity != 8:
                raise RuntimeError('TEST: destination generation changed')
            if uid in self.dest:
                return ProfileProbe(sha256(self.dest[uid]).hexdigest(), (), None, False)
            return None
        if self.generation != validity:
            raise RuntimeError('TEST: source generation changed')
        return super().profile_probe(folder,validity,uid,readonly=readonly) if self.source_present else None

    def profile_copy(self, uid):
        self.writes.append(('COPY',uid))
        self.dest[99] = self.raw + (b'WRONG' if self.wrong_digest else b'')
        if self.lose_copy:
            raise TimeoutError('TEST lost COPY acknowledgement')
        return self.mapping

    def profile_uid_expunge(self, uid):
        assert r'\Deleted' in self.flags
        self.writes.append(('UID EXPUNGE',uid))
        self.source_present = False
        if self.lose_expunge:
            raise TimeoutError('TEST lost UID EXPUNGE acknowledgement')
        return True


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class OutboxPg(ProfileFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for _ in range(2):
            pass  # 001-baseline.sql already installed by DecisionFixture

    def setUp(self):
        self.query('''TRUNCATE profile_scope,decision,alerts,mail,card_action,contact,meta,
                   escalations,ledger_reputation,ledger_novelty_ok,flag_deepening RESTART IDENTITY CASCADE''')
        self.query('INSERT INTO mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('INSERT INTO profile_scope(mailbox,cutoff) VALUES (%s,%s)', (BOX, now()-timedelta(days=1)))
        with closing(db()) as conn:
            self.dsn = conn.dsn
        self.collector = profile_observation.Collector(self.dsn, BOX)
        self.cfg = config()

    def mode(self, mode='flag_only'):
        self.query('INSERT INTO profile_action_policy(mailbox,mode,actor,reason) VALUES(%s,%s,%s,%s)',
                   (BOX,mode,'TEST operator','TEST phase'))

    def classify(self, *, uid=1, mid=True, weak=False, sender='sender@example.test', fail=False):
        raw = (f'From: Test <{sender}>\r\nTo: Test <{BOX}>\r\nSubject: TEST\r\n'
               + (f'Message-ID: <TEST-{uid}@example.test>\r\n' if mid else '')
               + '\r\nTEST local fixture \r\n').encode()
        box = Transport(raw)
        verdict = classify.Verdict(verdict='safe' if weak else 'phishing', confidence=1,
                                  category='other', bill={}, reasons=['TEST'])
        impl = escalation.contact_decision
        def assess(verdict, sig, contact):
            sig, decision = impl(verdict,sig,contact)
            if weak:
                sig['shape_mark'] = True
                decision = replace(decision, action='none', level=0, alert=False, route='')
            return sig, decision
        with closing(Store(self.dsn)) as store, patch.object(classify,'call',return_value=verdict), \
                patch.object(classify, 'api_key_from_env', return_value='TEST'), \
                patch.object(escalation,'contact_decision',side_effect=assess), \
                patch.object(escalation,'should_escalate',return_value=(False,[])), \
                patch.object(escalation,'auto_reason',return_value=None), redirect_stdout(io.StringIO()):
            store.set_uidvalidity(BOX,1)
            if fail:
                original = store._write
                def write(sql,*args,**kwargs):
                    if sql == 'COMMIT':
                        raise RuntimeError('TEST rejected commit')
                    return original(sql,*args,**kwargs)
                with patch.object(store,'_write',side_effect=write), self.assertRaisesRegex(RuntimeError,'rejected commit'):
                    main.process_uid(self.cfg,store,box,uid,dry_run=False,card_guard=True)
            else:
                main.process_uid(self.cfg,store,box,uid,dry_run=False,card_guard=True)
        return box

    def get(self, ident, principal=ROBIN):
        with closing(db('dokimasia_cards')) as conn:
            return decision_read.detail(conn, ACL, principal, ident)

    def answer(self, ident, basis, action='review_spam'):
        with closing(db('dokimasia_cards')) as conn:
            return decisions.answer(conn, acl=ACL, principal=ROBIN, key=SECRET, decision_id=ident,
                                    version=1, action=action, review_basis=basis)

    def test_card_only_and_weak_shape_and_unbound_source(self):
        box = self.classify()
        actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        self.mode()
        weak = self.classify(uid=2,weak=True)
        self.assertEqual(self.query('SELECT reason FROM profile_decision_source WHERE uid=2'), [('shape_only',)])
        self.assertEqual(self.query("SELECT alert_id FROM decision WHERE source_id='1:2'"), [(None,)])
        self.assertFalse(weak.writes)
        self.assertTrue(self.get(2)['review_ready'])
        with patch.object(main,'_profile_alias', return_value=None):
            self.classify(uid=3)
        self.assertEqual(self.get(3)['profile_source']['reason'],'source_unbound')
        self.assertFalse(self.get(3)['source_current'])
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])

    def test_missing_mid_answer_and_policy_stale(self):
        self.mode()
        box = self.classify(uid=17574,mid=False)
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        d = self.get(1)
        self.assertIsNone(self.get(1, PARTNER))
        self.assertTrue(d['review_ready'])
        self.assertEqual(d['choices']['review_self']['outcome'],'no_learning')
        actor = decisions.actor_for(ROBIN, SECRET)
        old = decisions.review_feedback.basis(SECRET,d,'review_self',actor=actor)
        self.mode('card_only')
        self.assertEqual(self.answer(1,old,'review_self')['state'],'stale')
        current = decisions.review_feedback.basis(SECRET,self.get(1),'review_self',actor=actor)
        self.assertEqual(self.answer(1,current,'review_self')['state'],'accepted')
        self.assertEqual(self.query('SELECT mid FROM card_action'), [(None,)])
        self.assertEqual(self.query("SELECT context->>'version' FROM profile_answer_context"), [('profile_action_v1',)])
        self.assertFalse(box.writes)

    def test_failed_commit_zero_transport_and_restart_reconciliation(self):
        self.mode()
        failed = self.classify(fail=True)
        actions.drain(self.dsn,self.cfg,failed)
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(0,)])
        self.assertFalse(failed.writes)
        box = self.classify()
        self.assertFalse(box.writes)
        # The failed transaction may have consumed sequence values.
        def confirmed_before_write():
            rows = self.query('SELECT d.profile_source_key,o.status FROM decision d JOIN profile_action_outbox o ON d.id=o.decision_id')
            self.assertEqual(len(rows),1)
            self.assertEqual(rows[0][1],'applying')
        box.on_write = confirmed_before_write
        box.lost = True
        for _ in range(3):
            actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(len(box.writes),1)
        self.assertEqual(self.query('SELECT status,reason FROM profile_action_receipt'), [('succeeded','flag_verified')])
        self.assertTrue({r'\Seen','test-keyword'} <= box.flags)
        self.assertNotIn('COPY',[call[0] for call in box.calls])

    def test_second_executor_and_pilot_stop_cannot_overtake_inflight_store(self):
        self.mode()
        box = self.classify()
        sent, done = Event(), Event()
        def hold_roundtrip():
            sent.set()
            if not done.wait(5):
                raise AssertionError('TEST timed out waiting for second executor')
        box.on_write = hold_roundtrip
        second = Transport(box.raw)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(actions.drain,self.dsn,self.cfg,box)
            try:
                self.assertTrue(sent.wait(3))
                pool.submit(actions.drain,self.dsn,self.cfg,second).result(timeout=3)
                with self.assertRaisesRegex(RuntimeError,'executor busy'), profile_observation.transaction(self.dsn) as cur:
                    actions.set_phase(cur,BOX,'card_only','TEST','stop')
            finally:
                done.set()
            first.result(timeout=3)
        with profile_observation.transaction(self.dsn) as cur:
            stopped = actions.set_phase(cur,BOX,'card_only','TEST','stop')
            self.assertEqual(stopped['mode'],'card_only')
        self.assertFalse(second.writes)
        self.assertEqual(len(box.writes),1)
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_receipt'),[(1,)])

    def test_human_flag_between_probe_and_store_and_changed_generation(self):
        self.mode()
        box = self.classify()
        box.human_race = True
        actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(box.flags, {r'\Seen',r'\Flagged','$MailFlagBit0','test-keyword'})
        self.assertEqual(self.query('SELECT status,reason FROM profile_action_receipt'), [('no_effect','flags_changed')])
        second = self.classify(uid=2)
        second.generation = 2
        actions.drain(self.dsn,self.cfg,second)
        self.assertFalse(second.writes)
        self.assertIn(('no_effect','source_not_verified'),self.query('SELECT status,reason FROM profile_action_receipt'))

    def prepare_move(self, *, dossier=None, expired=False, grant=True):
        self.mode()
        self.query("UPDATE profile_scope SET delivery_namespace='TEST-final' WHERE mailbox=%s", (BOX,))
        raw = b'From: sender@example.test\r\nMessage-ID: <TEST-move@example.test>\r\n\r\nTEST move'
        box = MoveTransport(raw)
        with closing(Store(self.dsn)) as store, store.db, store.db.cursor(cursor_factory=RealDictCursor) as cur:
            store.set_uidvalidity(BOX,1)
            store.mark_seen(BOX,17,'<TEST-move@example.test>',status='classified',from_addr='sender@example.test')
            old = profile_observation.observe_alias(cur,BOX,('INBOX',1,18))
            ident = profile_observation.observe_alias(cur,BOX,('INBOX',1,17))
            sender = profile_observation.address_digest('sender@example.test')
            cmp = {'TEST-comparison': True}
            ref, snap = (profile_observation.snapshot(cur,BOX,i,'vergelijkbaar','complete',sender=sender,
                recipient=sender,subject='TEST subject class',comparison=cmp) for i in (old,ident))
            cur.execute('''INSERT INTO profile_evidence(mailbox,source_contract,source_ref,source_at,actor_digest,
                observation_id,snapshot_id,verdict,support,reason)
                VALUES(%s,'review_v3','TEST',now()-interval '3 hours','TEST',%s,%s,'spam','explicit','TEST') RETURNING evidence_id''',
                (BOX,old,ref))
            evidence = cur.fetchone()['evidence_id']
            cur.execute('''UPDATE profile_delivery SET source_namespace='TEST-final',delivery_id='TEST-move',
                delivered_at=clock_timestamp()-interval '1 minute',disposition='stored' WHERE mailbox=%s AND observation_id=%s''',
                (BOX,ident))
            if grant:
                cur.execute('''INSERT INTO profile_action_grant(mailbox,effect,sender_digest,comparison_version,
                    comparison_digest,evidence_id,daemon_manifest,begins_at,ends_at,recorded_at,actor,authorization_ref)
                    VALUES(%s,'move',%s,'profile_match_v1',%s,%s,%s,now()-interval '2 hours',%s,
                        now()-interval '2 hours','TEST operator','TEST explicit consent')''',
                    (BOX,sender,profile_observation.comparison_key(cmp),evidence,'a'*64,
                     now()+timedelta(hours=-1 if expired else 1)))
            cur.execute('''INSERT INTO profile_match_shadow(snapshot_id,mailbox,observation_id,result,evidence_ids,reason,changed_fields)
                           VALUES(%s,%s,%s,'would_flag_spam',%s,'TEST','{}')''',(snap,BOX,ident,[evidence]))
            actions.intake(cur, mailbox=BOX,uv=1,uid=17,ident=ident,snapshot=sha256(raw).hexdigest(),
                           dossier={'sender_unique':True,**(dossier or {})},action='review',colour='orange',
                           weak=False,delta=False,want_card=True,may_flag=True,may_move=True)
        return box

    def test_move_with_exact_target_and_lost_expunge_ack(self):
        with patch.object(actions,'daemon_manifest',return_value='a'*64):
            box = self.prepare_move()
            self.assertEqual(self.query('SELECT effective_action FROM profile_action_outbox'), [('move',)])
            box.lose_expunge = True
            with self.assertRaises(TimeoutError):
                actions.drain(self.dsn,self.cfg,box)
            for _ in range(2):
                actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(box.writes, [('COPY',17),(17,31,(r'\Deleted',)),('UID EXPUNGE',17)])
        self.assertEqual(set(box.dest), {73,99})
        self.assertEqual(box.other_uid_flags,{r'\Deleted',r'\Seen'})
        self.assertEqual(self.query("SELECT status,reason,proof->>'dest_uid' FROM profile_action_receipt"),
                         [('succeeded','moved_verified','99')])

    def test_no_copyuid_same_existing_message_does_not_cleanup(self):
        with patch.object(actions,'daemon_manifest',return_value='a'*64):
            box = self.prepare_move()
            box.mapping = None
            for _ in range(3):
                actions.drain(self.dsn,self.cfg,box)
        self.assertTrue(box.source_present)
        self.assertEqual(box.writes,[('COPY',17)])
        self.assertEqual(self.query('SELECT status,reason FROM profile_action_receipt'), [('uncertain','copyuid_unverified')])
        self.assertEqual(self.query('SELECT mode FROM profile_action_policy ORDER BY policy_id'), [('flag_only',),('card_only',)])

    def test_invalid_target_digest_stops_before_cleanup(self):
        with patch.object(actions,'daemon_manifest',return_value='a'*64):
            box = self.prepare_move()
            box.wrong_digest = True
            actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(box.writes,[('COPY',17)])
        self.assertEqual(self.query('SELECT status,reason FROM profile_action_receipt'), [('uncertain','copy_not_verified')])

    def test_lost_copy_ack_reconciles_without_second_copy(self):
        with patch.object(actions,'daemon_manifest',return_value='a'*64):
            box = self.prepare_move()
            box.lose_copy = True
            for _ in range(3):
                actions.drain(self.dsn,self.cfg,box)
        self.assertEqual(box.writes,[('COPY',17)])
        self.assertTrue(box.source_present)
        self.assertEqual(self.query('SELECT status,reason FROM profile_action_receipt'), [('uncertain','copy_not_verified')])

    def test_expired_grant_and_hard_floor_remain_flag_only(self):
        for options in ({'expired':True},{'grant':False},{'dossier':{'hard':True}},
                        {'dossier':{'covered_hard':True}},{'dossier':{'payment_change':True}}):
            with self.subTest(options=options), patch.object(actions,'daemon_manifest',return_value='a'*64):
                self.setUp()
                box = self.prepare_move(**options)
                actions.drain(self.dsn,self.cfg,box)
                self.assertEqual(self.query('SELECT effective_action FROM profile_action_outbox'), [('flag',)])
                self.assertEqual(len(box.writes),1)
                self.assertEqual(box.writes[0][0],17)


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class Outbox011Pg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review(predecessor=True)
        p0 = ''  # 001-baseline.sql already installed
        pass

    def setUp(self):
        # Fresh class schema for this one migration-order fixture.
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(0,)])

    def test_profile_card_answers_v2_before_012_and_preserves_the_receipt(self):
        for _ in range(2):
            run_schema_startup(self.admin, lambda cur: cur.execute(SQL))
        self.query('INSERT INTO mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query("INSERT INTO profile_scope(mailbox,cutoff) VALUES (%s,now()-interval '1 day')", (BOX,))
        with closing(db()) as owner, owner, owner.cursor(cursor_factory=RealDictCursor) as cur:
            obs_id = profile_observation.observe_alias(cur,BOX,('INBOX',1,17574))
            cur.execute('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject)
                           VALUES(%s,1,17574,'sender@example.test',NULL,1,'classified','TEST')''',(BOX,))
            ident = actions.intake(cur,mailbox=BOX,uv=1,uid=17574,ident=obs_id,snapshot='a'*64,
                                   dossier={'sender_unique':True},action='review',colour='orange',weak=False,
                                   delta=False,want_card=True,may_flag=True)
        with closing(db('dokimasia_cards')) as conn:
            d = decision_read.detail(conn,ACL,ROBIN,ident)
            self.assertEqual(d['answer_contract'],'review_v4')
            self.assertEqual(set(d['choices']),{'review_valid','review_self'})
            action = 'review_self'
            actor = decisions.actor_for(ROBIN, SECRET)
            result = decisions.answer(conn,acl=ACL,principal=ROBIN,key=SECRET,decision_id=ident,version=1,
                                      action=action,review_basis=decisions.review_feedback.basis(SECRET,d,action,actor=actor))
            self.assertEqual(result['state'],'accepted')
        receipt = self.query('SELECT to_jsonb(r)::text FROM decision_review_result r')
        self.install_review_v3()
        run_schema_startup(self.admin, lambda cur: cur.execute(SQL))
        self.assertEqual(self.query('SELECT to_jsonb(r)::text FROM decision_review_result r'),receipt)
        self.assertEqual(self.query('SELECT mid FROM card_action'),[(None,)])
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'),[(0,)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
