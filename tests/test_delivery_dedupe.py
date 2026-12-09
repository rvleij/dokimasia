"""Synthetic redelivery probes: real daemon, ledger and card publisher, no external I/O."""
from contextlib import closing, redirect_stdout
from dataclasses import replace
import io
import json
import unittest
from unittest.mock import patch

from dokimasia import classify, main
from dokimasia.store import Store
from tests import gap_fixtures as fixtures
from tests import test_decisions_pg as pg
from tests import test_mailbox_isolation as parity

MID = '<delivery-dedupe@example.test>'


def raw(iban):
    return (f'From: Supplier <{fixtures.SENDER}>\r\n'
            'To: Accounts <fixture@example.test>\r\n'
            'Subject: TEST factuur november\r\n'
            f'Message-ID: {MID}\r\n'
            'Authentication-Results: mail.example.com; dmarc=pass; spf=pass; dkim=pass\r\n'
            '\r\n'
            f'Uw reguliere factuur voor november: EUR 100.00. Rekening: {iban}.\r\n').encode()


def poll(store, cfg, uid, message, *, verdict='safe'):
    box = fixtures.Box(message)
    model = classify.Verdict(verdict=verdict, confidence=1, category='bill', reasons=['TEST'])
    with (patch.object(classify, 'call', return_value=model) as call,
          patch.object(classify, 'api_key_from_env', return_value='TEST'),
          patch('dokimasia.virustotal.lookup', return_value=[]),
          patch('dokimasia.flag_investigation.dns_address', return_value=False),
          redirect_stdout(io.StringIO())):
        main._judge_backlog(cfg, store, box, [uid], None, dry_run=False)
    return call.call_count, box.calls


@unittest.skipUnless(pg.SOCKET, 'requires disposable decision PostgreSQL socket')
class DeliveryPg(pg.DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        cfg = fixtures.config(pg.MB)
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False))
        self.conn = pg.db()
        self.addCleanup(self.conn.close)
        self.conn.autocommit = True
        self.store = Store.__new__(Store)
        self.store.dsn = 'TEST fixture'
        self.store.db = self.conn
        self.store.mailbox = pg.MB
        self.store.set_uidvalidity(pg.MB, 17)
        self.store.verify_payment_anchor(fixtures.SENDER, fixtures.OLD_IBAN,
                                         verified_by='TEST', source_message_id='<verified@example.test>')

    def deliveries(self):
        return self.query('SELECT uid,status FROM mail WHERE mailbox=%s AND message_id=%s ORDER BY uid', (pg.MB, MID))

    def cards(self):
        return self.query("SELECT source_id, source_folder FROM decision WHERE kind='mail' ORDER BY id")

    def test_identical_redelivery_stays_silent(self):
        mime = raw(fixtures.NEW_IBAN)
        first, effects = poll(self.store, self.cfg, 2, mime)
        self.assertEqual(first, 1)
        self.assertIn(('FLAG', 2, r'\Flagged'), effects)
        self.assertEqual(self.cards(), [('17:2', 'INBOX')])
        self.assertEqual(poll(self.store, self.cfg, 3, mime), (0, [('FETCH', 3)]))
        self.assertEqual(self.deliveries(), [(2, 'classified'), (3, 'duplicate')])
        self.assertEqual(self.cards(), [('17:2', 'INBOX')])
        self.assertEqual(self.query('SELECT count(*) FROM alerts'), [(1,)])
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])

    def test_changed_iban_gets_own_warning_and_card(self):
        first = raw(fixtures.OLD_IBAN)
        changed = raw(fixtures.NEW_IBAN)
        self.assertEqual(first.replace(fixtures.OLD_IBAN.encode(), fixtures.NEW_IBAN.encode()), changed)
        self.assertEqual(poll(self.store, self.cfg, 2, first)[0], 1)
        self.assertEqual(self.cards(), [])
        # First warning and its exact source must survive a third, distinct delivery.
        self.assertEqual(poll(self.store, self.cfg, 3, changed)[0], 1)
        self.assertEqual(self.deliveries(), [(2, 'classified'), (3, 'classified')])
        self.assertEqual(self.cards(), [('17:3', 'INBOX')])
        [(text,)] = self.query('SELECT text FROM alerts')
        self.assertIn('IBAN', text)
        [(evidence,)] = self.query('SELECT decision_evidence FROM mail WHERE uid=3')
        self.assertTrue(json.loads(evidence)['payment']['changed'])
        self.assertEqual(poll(self.store, self.cfg, 4, first), (0, [('FETCH', 4)]))
        self.assertEqual(poll(self.store, self.cfg, 5, changed), (0, [('FETCH', 5)]))
        self.assertEqual(self.cards(), [('17:3', 'INBOX')])
        self.assertEqual(self.query('SELECT count(*) FROM alerts'), [(1,)])

    def test_historical_uid_keeps_old_judgement_and_card(self):
        # Existing v1 evidence and card, with no content fingerprint at all.
        self.query("UPDATE mail SET decision_evidence=%s,verdict='review' WHERE uid=1", (pg.LOCAL,))
        ident = self.mail()
        self.assertIsNotNone(ident)
        with closing(pg.db('dokimasia_cards')) as conn:
            from dokimasia import decision_read
            before = decision_read.detail(conn, pg.ACL, pg.ROBIN, ident)
            self.assertEqual(before['status'], 'open')
            row = self.query('SELECT * FROM mail WHERE uid=1')
            cols = self.query("SELECT attname FROM pg_attribute WHERE attrelid='mail'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum")
            self.assertEqual(poll(self.store, self.cfg, 1, raw(fixtures.NEW_IBAN)), (0, []))
            self.assertEqual(self.store.last_uid(pg.MB), 1)
            self.assertEqual(self.query('SELECT * FROM mail WHERE uid=1'), row)
            self.assertEqual(self.query("SELECT attname FROM pg_attribute WHERE attrelid='mail'::regclass AND attnum>0 AND NOT attisdropped ORDER BY attnum"), cols)
            self.assertEqual(decision_read.detail(conn, pg.ACL, pg.ROBIN, ident), before)

    def test_unknown_content_passes_through_to_judgement(self):
        # Old row with no digest, malformed JSON, header-only content and a recoverable
        # parser defect are all insufficient to suppress a new UID.
        mime = raw(fixtures.OLD_IBAN)
        self.store.mark_seen(pg.MB, 2, MID, status='classified', verdict='safe')
        self.assertEqual(poll(self.store, self.cfg, 3, mime)[0], 1)
        self.query("UPDATE mail SET decision_evidence='{' WHERE uid=3")
        self.assertEqual(poll(self.store, self.cfg, 4, mime)[0], 1)
        header_only = mime.split(b'\r\n\r\n', 1)[0] + b'\r\n\r\n'
        defective = mime.replace(b'\r\n\r\n', b'\r\nContent-Type: multipart/mixed; boundary=missing\r\n\r\n')
        for uid, payload in [(5, header_only), (6, header_only), (7, defective), (8, defective)]:
            with self.subTest(uid=uid):
                self.assertEqual(poll(self.store, self.cfg, uid, payload)[0], 1)


class DeliveryEffects(unittest.TestCase):
    # Legacy SQLite has a real immediate automatic move policy rather than the
    # PG portal's in-place second pass; use the actual move executor here.
    setUp = parity.SqliteIsolation.setUp
    tearDown = parity.SqliteIsolation.tearDown

    def test_effects_are_keyed_to_the_delivery(self):
        base = fixtures.config()
        cfg = replace(base, escalation=replace(base.escalation, enabled=False))
        self.s.set_uidvalidity(cfg.imap.mailbox, 17)
        first = raw(fixtures.OLD_IBAN)
        changed = raw(fixtures.NEW_IBAN)
        for uid, message in [(2, first), (4, changed)]:
            with self.subTest(uid=uid):
                calls, commands = poll(self.s, cfg, uid, message, verdict='phishing')
                self.assertEqual(calls, 1)
                self.assertEqual([c for c in commands if c[0] in {'COPY', 'GUARDED_EXPUNGE'}],
                                 [('COPY', cfg.folders.review, MID), ('GUARDED_EXPUNGE', uid)])
                self.assertEqual(poll(self.s, cfg, uid + 1, message, verdict='phishing'),
                                 (0, [('FETCH', uid + 1)]))
        self.assertEqual(len(self.s.pending_alerts()), 2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
