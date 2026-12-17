"""Automatic flag investigation against only the disposable UNIX-socket fixture."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from email import policy
from email.parser import BytesParser
import json
import unittest
from unittest.mock import patch

from tests.test_decisions_pg import DecisionFixture, SOCKET, ROOT, db, ACL, ROBIN, PARTNER, SECRET
from tests import test_decision_http as http_fixture
from tests.test_shape_risk import model, message, FrozenBaseline, config, run
from dokimasia import decisions, decision_read, flag_investigation as investigation, virustotal
from dokimasia.store import Store


def fixture(uid, url='https://news.example.org/story', *, auth=True):
    msg = BytesParser(policy=policy.default).parsebytes(message(uid, f'See {url}'))
    if auth:
        msg.replace_header('Authentication-Results', 'mail.example.com; dmarc=pass; dkim=pass header.d=example.org header.b=ABCDeFgh; spf=pass')
        msg['DKIM-Signature'] = 'v=1; d=example.org; s=test; h=from:list-id:subject; b=ABCDeFgh1234567890=='
    return msg.as_bytes()


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class FlagPg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        # Replay the pre-P1 operator/ACL fixture through the still-supported legacy lane.
        self.enterContext(patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'))
        self.query('TRUNCATE flag_deepening')
        self.vt = patch.object(virustotal, 'lookup', return_value=[])
        self.vt.start()
        self.addCleanup(self.vt.stop)
        self.dns = patch.object(investigation, 'dns_address', return_value=True)
        self.dns_mock = self.dns.start()
        self.addCleanup(self.dns.stop)
        with closing(db()) as conn:
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = 'robin@example.com'
        cfg = config(self.store.mailbox)
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False))
        self.rel = dict(in_n=2, out_n=0, kind='nieuwsbrief', dev_kinds=['nieuwe_vorm'],
                        shapes_top=[('nieuwsbrief/marketing|a0l0|txt|in', 2)])

    def run_message(self, raw, uid=42, *, expect_move=False):
        out = run(self.store, self.cfg, raw, uid=uid, baseline=FrozenBaseline(self.rel), verdict=model())
        ev, = self.query('SELECT decision_evidence FROM mail WHERE mailbox=%s AND uid=%s', (self.store.mailbox, uid))[0]
        if expect_move:
            self.assertIn('COPY', [call[0] for call in out['imap']])
        else:
            self.assertNotIn('COPY', [call[0] for call in out['imap']])
        return out, json.loads(ev)

    def test_proven_lowering_keeps_visible_blue_and_one_audit_row(self):
        out, ev = self.run_message(fixture(42))
        self.assertEqual((ev['floor'], ev['first_floor'], ev['investigation']['outcome']), ('safe', 'review', 'verlaagd'))
        self.assertIn(('FLAG', 42, '$MailFlagBit2'), out['imap'])
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(0,)])
        audit_rows = self.query("SELECT result FROM decision_audit WHERE choice='lower_floor'")
        self.assertEqual(len(audit_rows), 1)
        audit = json.loads(audit_rows[0][0])
        self.assertEqual((audit['pattern_key'], audit['dossier_id']), ('nieuwe_vorm|linkdomein-eigen-domein', ev['investigation']['id']))
        self.assertEqual(self.query("SELECT mailbox,source_id,source_version FROM decision_audit WHERE choice='lower_floor'"),
                         [('robin@example.com','1:42',1)])
        with closing(db('dokimasia_cards')) as conn:
            rows, _ = decision_read.investigations(conn, ['robin'])
            self.assertEqual([r['outcome'] for r in rows], ['verlaagd'])
            self.assertEqual(decision_read.investigations(conn, ['partner'])[0], [])
        bad_list = fixture(43).replace(b'<news.example.org>',b'<news.other.example.test>')
        _, new_evidence = self.run_message(bad_list,uid=43)
        self.assertEqual((new_evidence['floor'],new_evidence['effective_level']),('review',1))
        self.assertEqual(self.query("SELECT mailbox,source_id FROM decision WHERE kind='mail'"),[('robin@example.com','1:43')])
        self.assertEqual(self.query("SELECT result FROM decision_audit WHERE choice='lower_floor'"),audit_rows)

    def test_positive_dns_for_lookalike_is_not_ownership_and_card_combines_both(self):
        _, ev = self.run_message(fixture(42, 'https://track.example.net/path?private=123'))
        self.dns_mock.assert_called_once_with('example.net')
        self.assertEqual(ev['floor'], 'review')
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(0,)])
        text, = self.query('SELECT text FROM alerts')[0]
        self.assertIn('first time this message format was seen from this sender', text)
        self.assertIn('AI investigation:', text)
        ident, = self.query('SELECT id FROM decision')[0]
        with closing(db('dokimasia_cards')) as conn:
            detail = decision_read.detail(conn, ACL, ROBIN, ident)
            self.assertIn('Dit bewijst geen eigendom', detail['flag_investigation']['summary'])
            args = dict(acl=ACL, principal=ROBIN, key=SECRET, decision_id=ident, version=1)
            with self.assertRaises(ValueError):
                decisions.answer(conn, action='junk', review_basis='0'*64, **args)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])

    def test_audit_fails_after_insert_then_rolls_back_without_lowering(self):
        real = investigation.audit
        def fail_after_insert(*args, **kwargs):
            real(*args, **kwargs)
            raise RuntimeError('TEST abort within the savepoint')
        with patch.object(investigation, 'audit', side_effect=fail_after_insert):
            _, ev = self.run_message(fixture(42))
        self.assertEqual(ev['floor'], 'review')
        self.assertEqual(ev['investigation']['outcome'], 'mens')
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(1,)])

    def test_budget_concurrent_exhaustion_and_mailbox_isolation(self):
        def try_claim(uid):
            with closing(db()) as conn:
                instance = type('StoreFacade', (), {'db': conn, 'mailbox': self.store.mailbox})()
                return investigation.reserve(instance, uid=uid, validity=1)
        with ThreadPoolExecutor(max_workers=12) as pool:
            states = list(pool.map(try_claim, range(100, 112)))
        self.assertEqual(states.count('claimed'), 10)
        self.assertEqual(states.count('limit'), 2)
        _, ev = self.run_message(fixture(42, 'https://example.net/news'))
        self.assertIn('dagbudget bereikt', ev['investigation']['summary'])
        self.dns_mock.assert_not_called()
        with closing(db()) as conn:
            other = type('StoreFacade', (), {'db': conn, 'mailbox': 'partner@example.com'})()
            self.assertEqual(investigation.reserve(other, uid=42, validity=1), 'claimed')
        daily = self.query((ROOT / 'deploy/sql/report-flag-daily.sql').read_text())
        counts = {name: tuple(numbers) for name, *numbers in daily}
        self.assertEqual(counts, {'child1@example.com': (0, 0, 0, 0), 'robin@example.com': (10, 1, 0, 1), 'partner@example.com': (1, 0, 0, 0)})

    def test_absence_never_lowers(self):
        _, ev = self.run_message(fixture(42, auth=False))
        self.assertEqual(ev['investigation']['outcome'], 'mens')
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(0,)])

    def test_each_hard_signal_blocks_matching_positive_evidence(self):
        # All sources of mark_hard() straddle the same second-pass guard; also
        # cover a hard path whose text is missing and the inverse mismatch.
        original = investigation.signals.rule_signals
        for uid, text in enumerate(('claimt een eigen adres', 'lijken-op-domein example.net',
                'linktekst a -> b (wrapper)', 'linktekst a -> b', 'virustotal: news.example.org 9/90 malicious',
                'geblokkeerd (kaart)', 'riskante bijlage', ''), start=100):
            with self.subTest(text=text):
                def hard(*args, **kwargs):
                    data = original(*args, **kwargs)
                    if text:
                        data['hard_hits'] = [text]
                    else:
                        data['hard'] = True
                    return data
                with patch.object(investigation.signals, 'rule_signals', side_effect=hard):
                    _, ev = self.run_message(fixture(uid), uid, expect_move=text.startswith('virustotal:'))
                self.assertTrue(ev['hard'] or ev['hard_hits'])
                self.assertEqual(ev['floor'], 'review')
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(0,)])

    def test_real_portal_filters_and_audit_only_choices(self):
        self.run_message(fixture(42, 'https://example.net/path'))
        self.run_message(fixture(43), uid=43)
        server = http_fixture._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                            decision_writes=True, store_factory=lambda: db('dokimasia_cards'))
        self.server = server
        import threading
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        self.enterContext(patch('dokimasia.cards.resolve_secret', return_value=SECRET))
        status, _, text = self.request('/?onderzoek=1&mailbox=robin&regel=nieuwe_vorm')
        self.assertEqual(status, 200)
        self.assertIn('Verlaagd · geen kaart', text)
        self.assertIn('<details><summary>', text)
        self.assertIn('(+1)', text)
        self.assertEqual(self.request('/?onderzoek=1&mailbox=robin', PARTNER)[0], 404)
        self.assertNotIn('November newsletter', self.request('/?onderzoek=1', PARTNER)[2])
        ident, = self.query('SELECT id FROM decision')[0]
        decision_html = self.request(f'/decisions/{ident}')[2]
        self.assertIn('class="panel hero', decision_html)
        self.assertIn('Volledig onderzoek &amp; technische details', decision_html)
        form, cookie, _ = self.form(ident, 'review_self')
        self.assertEqual(self.submit(ident, dict(form, action='flag_unneeded'), cookie)[0], 400)
        self.assertNotIn(f'/decisions/{ident}?onterecht=1', self.request('/?onderzoek=1&onterecht=1')[2])
        # Fixture import of an audit-only receipt from before the contract.
        self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
        try:
            self.query("UPDATE decision SET status='answered',choice='flag_unneeded',answered_at=now(),effect_ref='TEST-audit-reference' WHERE id=%s", (ident,))
        finally:
            self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        filtered = self.request('/?onderzoek=1&onterecht=1')[2]
        link = f'/decisions/{ident}?onterecht=1&amp;from=investigations'
        self.assertIn(f'href="{link}"', filtered)
        status, _, linked_receipt = self.request(link.replace('&amp;', '&'))
        self.assertEqual(status, 200)
        back = '/?onderzoek=1&onterecht=1#investigations'
        self.assertIn(f'href="{back.replace("&", "&amp;")}" aria-label="Terug naar Onderzoeken"', linked_receipt)
        self.assertEqual(self.request(back.split('#')[0])[0], 200)
        self.assertIn('Dit was onterecht', self.request(f'/decisions/{ident}')[2])
        self.assertNotIn('Verlaagd · geen kaart', filtered)

    def test_monthly_report_aggregates_previous_calendar_month_in_instance_timezone(self):
        self.query("UPDATE decision_notice_hours SET timezone = 'Europe/Amsterdam' WHERE singleton")
        self.addCleanup(self.query, "UPDATE decision_notice_hours SET timezone = 'UTC' WHERE singleton")

        def insert_audit(offset_expr: str, *, actor: str = 'dokimasia:flag-investigation',
                         choice: str = 'lower_floor', mailbox: str = 'robin@example.com',
                         source_id: str = '1:10', pattern_key: str = 'nieuwe_vorm|eigen',
                         reason: str = 'first seen shape', evidence: str = 'dkim=pass'):
            payload = json.dumps({'pattern_key': pattern_key, 'original_reason': reason, 'evidence': evidence})
            self.query(
                f"INSERT INTO decision_audit(occurred_at, actor, mailbox, kind, source_id, source_version, choice, result) "
                f"VALUES(((date_trunc('month', statement_timestamp() AT TIME ZONE 'Europe/Amsterdam'){offset_expr}) "
                f"AT TIME ZONE 'Europe/Amsterdam'), %s, %s, 'mail', %s, 1, %s, %s)",
                (actor, mailbox, source_id, choice, payload),
            )

        # Included: 00:30 local on 1st of previous month (still prior month in UTC),
        # plus 23:30 local on last day of previous month across three distinct mails
        # (two sharing identical reason/evidence to verify jsonb_agg(DISTINCT ...) dedupe).
        insert_audit("- interval '1 month' + interval '30 minutes'",
                     mailbox='robin@example.com', source_id='1:101',
                     pattern_key='nieuwe_vorm|eigen', reason='shape A', evidence='ev A')
        insert_audit("- interval '1 month' + interval '45 minutes'",
                     mailbox='robin@example.com', source_id='1:104',
                     pattern_key='nieuwe_vorm|eigen', reason='shape A', evidence='ev A')
        insert_audit("- interval '30 minutes'",
                     mailbox='child1@example.com', source_id='1:102',
                     pattern_key='nieuwe_vorm|eigen', reason='shape B', evidence='ev B')
        insert_audit("- interval '15 days'",
                     mailbox='robin@example.com', source_id='1:103',
                     pattern_key='afzender|andere', reason='shape C', evidence='ev C')

        # Excluded: 00:30 local on 1st of CURRENT month (even though UTC is still previous month!),
        # 2 months ago, wrong actor, and wrong choice.
        insert_audit("+ interval '30 minutes'",
                     mailbox='robin@example.com', source_id='1:201', pattern_key='current_month_leak')
        insert_audit("- interval '1 month' - interval '30 minutes'",
                     mailbox='robin@example.com', source_id='1:202', pattern_key='two_months_ago_leak')
        insert_audit("- interval '10 days'", actor='human',
                     mailbox='robin@example.com', source_id='1:203', pattern_key='wrong_actor_leak')
        insert_audit("- interval '10 days'", choice='trust',
                     mailbox='robin@example.com', source_id='1:204', pattern_key='wrong_choice_leak')

        rows = self.query((ROOT / 'deploy/sql/report-flag-monthly.sql').read_text())
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0][0], 'nieuwe_vorm|eigen')
        self.assertEqual(rows[0][1], 3)
        self.assertEqual(sorted(rows[0][2]), ['shape A', 'shape B'])
        self.assertEqual(sorted(rows[0][3]), ['ev A', 'ev B'])
        self.assertEqual(rows[1], ('afzender|andere', 1, ['shape C'], ['ev C']))

    def test_reserve_and_daily_report_align_across_divergent_timezones(self):
        from dokimasia import instance as inst_mod

        real_inst = inst_mod.current_instance()
        self.addCleanup(self.query, "INSERT INTO decision_notice_hours DEFAULT VALUES ON CONFLICT DO NOTHING")
        self.addCleanup(self.query, "UPDATE decision_notice_hours SET timezone = 'UTC' WHERE singleton")

        def run_split(*, inst_tz: str, db_tz: str, claims_n: int):
            self.query('TRUNCATE flag_deepening')
            self.query("UPDATE decision_notice_hours SET timezone = %s WHERE singleton", (db_tz,))
            fake_inst = replace(real_inst, instance=replace(real_inst.instance, timezone=inst_tz))
            with patch.object(inst_mod, 'has_explicit_instance', return_value=True), \
                    patch.object(inst_mod, 'current_instance', return_value=fake_inst):
                for uid in range(1, claims_n + 1):
                    with closing(db()) as conn:
                        facade = type('StoreFacade', (), {'db': conn, 'mailbox': self.store.mailbox})()
                        self.assertEqual(investigation.reserve(facade, uid=uid, validity=1), 'claimed')
            daily = self.query((ROOT / 'deploy/sql/report-flag-daily.sql').read_text())
            counts = {name: tuple(numbers) for name, *numbers in daily}
            self.assertEqual(counts[self.store.mailbox][0], claims_n)

        # UTC+14 vs UTC-11 is a 25-hour delta, guaranteeing distinct calendar dates at all hours.
        run_split(inst_tz='Pacific/Kiritimati', db_tz='Pacific/Pago_Pago', claims_n=3)
        run_split(inst_tz='Pacific/Pago_Pago', db_tz='Pacific/Kiritimati', claims_n=2)

        # Fallback to instance.timezone when decision_notice_hours has no singleton row.
        self.query('TRUNCATE flag_deepening')
        self.query('DELETE FROM decision_notice_hours')
        try:
            fake_inst = replace(real_inst, instance=replace(real_inst.instance, timezone='Pacific/Kiritimati'))
            with patch.object(inst_mod, 'has_explicit_instance', return_value=True), \
                    patch.object(inst_mod, 'current_instance', return_value=fake_inst):
                with closing(db()) as conn:
                    facade = type('StoreFacade', (), {'db': conn, 'mailbox': self.store.mailbox})()
                    self.assertEqual(investigation.reserve(facade, uid=77, validity=1), 'claimed')
            stored_day, expected_day = self.query(
                "SELECT f.day, (clock_timestamp() AT TIME ZONE 'Pacific/Kiritimati')::date "
                "FROM flag_deepening f WHERE f.mailbox=%s AND f.uid=77",
                (self.store.mailbox,),
            )[0]
            self.assertEqual(stored_day, expected_day)
        finally:
            self.query("INSERT INTO decision_notice_hours DEFAULT VALUES ON CONFLICT DO NOTHING")
            self.query("UPDATE decision_notice_hours SET timezone = 'UTC' WHERE singleton")

    request = http_fixture.DecisionHTTP.request
    form = http_fixture.DecisionHTTP.form
    submit = http_fixture.DecisionHTTP.submit

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
