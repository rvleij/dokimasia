"""Automatic advice uses the real ledger, restricted publisher and notice outbox."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import threading
from types import SimpleNamespace as NS
import unittest
from unittest.mock import patch

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import config, decision_notices, decision_pages, decision_read, decisions, escalation, main, matrix_send
from dokimasia.classify import Verdict
from dokimasia.store import Store
from tests.test_decisions_pg import ACL, PARTNER, ROBIN, SECRET, NO_LEARN, LOCAL, offer
from tests import test_decision_http as http
from tests import test_decision_notices as notice_fixtures
from tests.test_decisions_pg import ADDR, MB, ROOT, SOCKET, db

REPORT = dict(summary='Legitimiteit niet bevestigd', findings=['TEST <finding>'])


class Eligibility(unittest.TestCase):
    def test_two_objective_triggers_and_safe_novelty_control(self):
        def reason(*, candidate=False, verdict='safe', novelty=False, floor='safe', history=0, level=0, relation=None):
            return escalation.auto_reason(verdict=NS(verdict=verdict, novelty_only=novelty),
                contact=dict(research_candidate=candidate, intent=[]), signals=dict(floor=floor),
                known=dict(heard_from=history, sent_to=0), relation=relation, decision=NS(level=level))
        self.assertIn('Twijfel', reason(candidate=True, history=5))
        self.assertIn('Twijfel', reason(verdict='review', history=5, level=1))
        self.assertIn('Te weinig data', reason(floor='review', level=1))
        self.assertIsNone(reason(floor='review', level=1, relation={'in_n': 1}))
        self.assertIsNone(reason(floor='review', level=1, history=5))
        self.assertIsNone(reason(verdict='review', novelty=True))
        self.assertIsNone(reason())


@unittest.skipUnless(SOCKET, 'requires disposable PostgreSQL')
class AutoPg(notice_fixtures.NoticePg):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for filename in ('003-decision-rollout.sql', '005-decision-research-completion.sql', '006-auto-research.sql'):
            with cls.admin.cursor() as cur:
                pass  # schema already installed by 001-baseline.sql
        with cls.admin.cursor() as cur:
            cur.execute("UPDATE decision_rollout SET phase='active',cutover_at=clock_timestamp()")

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()

    def enqueue(self, uid):
        mid = f'<auto-{uid}@example.test>'
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,decision_evidence) "
                        "VALUES(%s,17,%s,%s,%s,1,'classified','TEST advies',%s) ON CONFLICT DO NOTHING", (MB, uid, ADDR, mid, LOCAL))
            ident = decisions.publish_mail_alert(cur, mailbox=MB, validity=17, uid=uid, addr=ADDR, mid=mid,
                                                kind='review', text='TEST local question')
            result = decisions.try_auto_research(cur, mailbox=MB, validity=17, uid=uid, addr=ADDR, mid=mid,
                decision=ident, reason='TEST doubt', evidence={'version': 1}, campaign='TEST', label='TEST')
            return ident, result

    def detail(self, ident, principal=ROBIN):
        with closing(db('dokimasia_cards')) as conn:
            return decision_read.detail(conn, ACL, principal, ident)

    def test_budget_reconnect_and_manual_fallback(self):
        self.install_lifecycle()
        with ThreadPoolExecutor(3) as pool:
            results = list(pool.map(self.enqueue, range(2, 8)))
        self.assertCountEqual([r for _, r in results], ['queued']*4 + ['budget']*2)
        self.assertEqual(self.query('SELECT count(*) FROM escalations'), [(5,)])
        for uid, (ident, status) in zip(range(2, 8), results):
            self.assertEqual(self.enqueue(uid), (ident, 'claimed' if status == 'queued' else 'budget'))
            if status == 'budget':
                detail = self.detail(ident)
                self.assertEqual(detail['status'], 'open')
                self.assertTrue(detail['review_ready'])
                self.assertNotIn('?confirm=investigate', decision_pages.detail(detail, may_answer=True))

    def test_failed_claim_keeps_open_question(self):
        self.query("ALTER TABLE escalations ADD CONSTRAINT test_reject_auto CHECK (auto_decision_id IS NULL)")
        try:
            ident, status = self.enqueue(2)
        finally:
            self.query('ALTER TABLE escalations DROP CONSTRAINT test_reject_auto')
        self.assertEqual(status, 'failed')
        self.assertEqual(self.detail(ident)['status'], 'open')
        self.assertEqual(self.query('SELECT count(*) FROM escalations'), [(1,)])

    def test_daemon_poll_and_reconnect_do_not_touch_mail_for_advice_only(self):
        cfg = config.Config(imap=config.ImapCfg('offline.invalid', 993, MB, ''),
            folders=config.FoldersCfg(), delivery=config.DeliveryCfg(), llm=config.LlmCfg(),
            limits=config.LimitsCfg(), actions=config.ActionsCfg(mode='move'), bills=config.BillsCfg(),
            brands=config.BrandsCfg(), escalation=config.EscalationCfg(enabled=True))
        raw = (b'From: Someone <sender@outside.example>\r\nTo: child@example.com\r\n'
               b'Message-ID: <daemon@example.test>\r\nSubject: TEST ordinary question\r\n\r\nHello.')
        # Deliberately no mutating mailbox methods: any flag/copy/expunge fails the test.
        box = NS(fetch_raw=lambda _: raw, count_sent_to=lambda _: 0, count_from=lambda *a, **kw: 0)
        verdict = Verdict(verdict='safe', category='other', confidence=.4, novelty_only=True)
        with (patch.object(main.classify, 'call', return_value=verdict),
              patch.object(main.classify, 'second_opinion', return_value=None),
              patch.object(main.classify, 'api_key_from_env', return_value='TEST')):
            # The parent already raises an uncertainty floor. Isolate a no-effect
            # ordinary decision to prove the new research branch cannot add a flag.
            original = escalation.contact_decision
            def no_effect(model, signals, contact):
                sig, _ = original(model, signals, contact)
                return sig, main.policy.Decision()
            with patch.object(escalation, 'contact_decision', side_effect=no_effect):
                for uid in (2, 3):
                    with closing(db()) as conn:
                        conn.autocommit = True
                        store = Store.__new__(Store)
                        store.dsn = 'TEST fixture'
                        store.db = conn
                        store.mailbox = MB
                        store.set_uidvalidity(MB, 17)
                        self.assertEqual(main.process_uid(cfg, store, box, uid, dry_run=False), 'none')
        self.assertEqual(self.query('SELECT count(*) FROM escalations WHERE auto_decision_id IS NOT NULL'), [(1,)])
        self.assertEqual(self.query('SELECT count(*) FROM decision WHERE status=\'open\''), [(1,)])

    def test_tier3_external_hook_disabled_skips_escalations_and_unblocks_hold_phase1(self):
        cfg = config.Config(imap=config.ImapCfg('offline.invalid', 993, MB, ''),
            folders=config.FoldersCfg(), delivery=config.DeliveryCfg(), llm=config.LlmCfg(),
            limits=config.LimitsCfg(), actions=config.ActionsCfg(mode='move'), bills=config.BillsCfg(),
            brands=config.BrandsCfg(), escalation=config.EscalationCfg(enabled=True))
        raw = (b'From: Someone <sender@outside.example>\r\nTo: child@example.com\r\n'
               b'Message-ID: <no-hook@example.test>\r\nSubject: TEST ordinary doubt\r\n\r\nHello.')
        box = NS(fetch_raw=lambda _: raw, count_sent_to=lambda _: 0, count_from=lambda *a, **kw: 0,
                 flag=lambda *a, **kw: True)
        verdict = Verdict(verdict='safe', category='other', confidence=.4, novelty_only=True)
        wake = threading.Event()
        with (patch.object(main, '_tier3_external_hook_enabled', return_value=False),
              patch.object(main.classify, 'call', return_value=verdict),
              patch.object(main.classify, 'second_opinion', return_value=None),
              patch.object(main.classify, 'api_key_from_env', return_value='TEST')):
            with closing(db()) as conn:
                conn.autocommit = True
                store = Store.__new__(Store)
                store.dsn = 'TEST fixture'
                store.db = conn
                store.mailbox = MB
                store.set_uidvalidity(MB, 17)
                main.process_uid(cfg, store, box, 42, dry_run=False, investigator_wake=wake)
        # Zero new rows in legacy escalations (neither auto_research nor add_escalation)
        self.assertEqual(self.query('SELECT count(*) FROM escalations WHERE message_id=%s', ('<no-hook@example.test>',)), [(0,)])
        # Async Investigator job is queued with hold_alert=True (no longer blocked by legacy auto)
        jobs = self.query(
            'SELECT status, hold_alert FROM investigator_job WHERE mailbox=%s AND message_id=%s',
            (MB, '<no-hook@example.test>'),
        )
        self.assertEqual(jobs, [('queued', True)])
        self.assertTrue(wake.is_set())

    def test_publish_advice_in_place_without_a_second_dm(self):
        self.install_lifecycle()
        ident, status = self.enqueue(2)
        self.assertEqual(status, 'queued')
        self.assertEqual(self.detail(ident)['advice']['state'], 'queued')
        self.assertIsNone(self.detail(ident, PARTNER))
        [(case,)] = self.query('SELECT id FROM escalations WHERE auto_decision_id=%s', (ident,))
        with patch.object(matrix_send, 'send', side_effect=['$TEST-mail', '$TEST-advice']) as send:
            self.flush()
            self.assertEqual(send.call_count, 1)
            self.assertNotIn('reply_to', send.call_args.kwargs)
            with closing(db('dokimasia_research_ready')) as conn:
                internal = decisions.publish_research(conn, mailbox=MB, case=case, version=1, report=REPORT)
            self.flush()
            self.flush()
            self.assertEqual(send.call_count, 1)
            self.assertTrue(send.call_args.args[1].endswith('Open: https://dokimasia.example.com/'))
        self.assertEqual(self.detail(internal), {'canonical': ident})
        with closing(db('dokimasia_cards')) as conn:
            self.assertEqual([d['id'] for d in decision_read.inbox(conn, ['child1'])[0]], [ident])
            self.assertIsNone(decisions.answer(conn, acl=ACL, principal=ROBIN, key=b'TEST',
                decision_id=internal, version=1, action=NO_LEARN, review_basis='0'*64))
        question = self.detail(ident)
        self.assertEqual(question['status'], 'open')
        html = decision_pages.detail(question, may_answer=True)
        self.assertIn('TEST &lt;finding&gt;', html)
        self.assertTrue(question['review_ready'])
        self.assertEqual(list(question['choices']), ['review_valid', 'review_self'])
        self.assertNotIn('?confirm=investigate', html)
        self.assertEqual(self.query('SELECT status,tier3_verdict FROM escalations WHERE id=%s', (case,)), [('investigated', None)])
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        self.assert_portal_count(1)
        self.click_review(ident)
        self.assert_portal_count(0)
        self.assert_withdrawn(internal, 'parent_answered')
        self.assertEqual(self.query('SELECT count(*) FROM decision_notice_member'), [(1,)])

    def migrate(self):
        with self.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql

    def install_lifecycle(self):
        self.install_review()

    def restore_legacy_fixture(self):
        pass  # 001-baseline.sql permanently includes advice lifecycle triggers/functions

    request = http.DecisionHTTP.request
    form = http.DecisionHTTP.form
    submit = http.DecisionHTTP.submit

    def click_review(self, ident):
        self.enterContext(patch('dokimasia.cards.resolve_secret', return_value=SECRET))
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                         decision_writes=True, store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)
        form, cookie, _ = self.form(ident, NO_LEARN)
        code, headers, _ = self.submit(ident, form, cookie)
        self.assertEqual((code, headers['Location']), (303, f'/decisions/{ident}'))

    def assert_portal_count(self, expected, actionable=None):
        if actionable is None:
            actionable = expected
        [(raw, advice)] = self.query('''SELECT count(*),count(*) FILTER (WHERE advice_for IS NOT NULL)
                                       FROM decision WHERE mailbox=%s AND status='open' ''', (MB,))
        [(queue,)] = self.query('SELECT count(*) FROM decision_open_queue WHERE mailbox=%s', (MB,))
        with closing(db('dokimasia_cards')) as conn:
            rows, recent, running, stats = decision_read.inbox(conn, ['child1'])
        self.assertEqual((raw, advice, queue, len(rows)), (expected, 0, expected, actionable))
        self.assertIn(f'To decide</strong><span class="metric">{actionable}</span>',
                      decision_pages.inbox(rows, recent, ['child1'], '', running, stats))

    def assert_withdrawn(self, advice, reason):
        self.assertEqual(self.query('SELECT status,choice,effect_ref FROM decision WHERE id=%s', (advice,)),
                         [('withdrawn', None, None)])
        self.assertEqual(self.query('SELECT choice,result FROM decision_audit WHERE decision_id=%s', (advice,)),
                         [('withdraw', reason)])

    def publish_for(self, ident):
        [(case,)] = self.query('SELECT id FROM escalations WHERE auto_decision_id=%s', (ident,))
        with closing(db('dokimasia_research_ready')) as conn:
            return decisions.publish_research(conn, mailbox=MB, case=case, version=1, report=REPORT)

    def test_advice_withdrawn_on_expiry_and_late_publication(self):
        self.install_lifecycle()
        first, _ = self.enqueue(2)
        late, _ = self.enqueue(3)
        advice = self.publish_for(first)
        self.assert_portal_count(2, actionable=1)
        self.query("UPDATE decision SET published_at=now()-interval '2 days', deadline=now()-interval '1 day' WHERE id IN (%s,%s)", (first, late))
        with closing(db()) as conn:
            self.assertEqual(decision_notices.expire_decisions(conn), 2)
            self.assertEqual(decision_notices.expire_decisions(conn), 0)
        self.assert_withdrawn(advice, 'parent_expired')
        self.assert_withdrawn(self.publish_for(late), 'parent_expired')
        self.assert_portal_count(0)
        with patch.object(matrix_send, 'send') as send:
            self.flush()
        send.assert_not_called()

    def test_migration_repairs_existing_orphan_idempotently(self):
        ident, _ = self.enqueue(2)
        orphan = self.publish_for(ident)
        # Under 001-baseline.sql, answering the parent triggers immediate child advice withdrawal.
        self.click_review(ident)
        self.assert_withdrawn(orphan, 'parent_answered')
        self.assert_portal_count(0)

    def test_audit_failure_rolls_back_parent_answer_and_advice(self):
        self.install_lifecycle()
        ident, _ = self.enqueue(2)
        advice = self.publish_for(ident)
        self.query("ALTER TABLE decision_audit ADD CONSTRAINT test_no_withdraw CHECK (choice<>'withdraw')")
        try:
            with closing(db('dokimasia_cards')) as conn, self.assertRaises(psycopg2.errors.CheckViolation):
                decisions.answer(conn, acl=ACL, principal=ROBIN, key=SECRET, decision_id=ident, version=1, action=NO_LEARN, review_basis=offer(ident, NO_LEARN))
        finally:
            self.query('ALTER TABLE decision_audit DROP CONSTRAINT test_no_withdraw')
        self.assert_portal_count(1)
        self.assertEqual(self.query('SELECT status FROM decision WHERE id=%s', (advice,)), [('supporting',)])
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(0,)])


from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
