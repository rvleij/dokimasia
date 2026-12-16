from contextlib import closing
from datetime import datetime, timezone
import json
import os
import runpy
import time
import unittest
from unittest.mock import patch

from psycopg2.extras import RealDictCursor

from dokimasia import decision_notices as notices, matrix_send
from tests.test_decisions_pg import ADDR, ROOT, SOCKET, DecisionFixture, db
from tests.test_deploy_watch import w as watch


@unittest.skipUnless(SOCKET, 'requires task-owned PostgreSQL socket')
class UnifiedNotices(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            for name in ('002-decision-notice.sql', '003-decision-rollout.sql',
                         '007-decision-quiet-hours.sql', '009-unified-notices.sql'):
                pass  # schema already installed by 001-baseline.sql

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()

    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(
            sql.replace('TRUNCATE decision_audit', 'TRUNCATE decision_notice_member,decision_notice_batch,decision_audit'), params)
        super().setUp()
        self.floor = time.time() - 600
        self.after = datetime.fromtimestamp(self.floor, timezone.utc)
        self.query("UPDATE decision_rollout SET phase='active',cutover_at=%s", (self.after,))
        self.query('UPDATE decision_notice_hours SET enabled=false')
        for name, effect in (('room_for', lambda key: f'!{key}:test'), ('require_private_dm', None)):
            override = patch.object(matrix_send, name, side_effect=effect)
            override.start()
            self.addCleanup(override.stop)

    def warn(self, box, kind, text, *, stamp=None, printed=None):
        rows = self.query('INSERT INTO alerts(mailbox,kind,text,created_at,printed_at) '
                          'VALUES(%s,%s,%s,%s,%s) RETURNING id',
                          (box, kind, text, self.floor + 1 if stamp is None else stamp, printed))
        assert rows
        return rows[0][0]

    def flush(self, key):
        with closing(db()) as conn:
            notices.flush(conn, key, self.after, service_after=self.floor)

    def test_same_outbox_scoped_routes_and_historical_rows_not_replayed(self):
        before = self.warn('robin@example.com', 'high', 'before watermark', stamp=self.floor - 1)
        stamped = self.warn('robin@example.com', 'review', 'previously sent', printed=self.floor + 1)
        ownerless = self.warn('', 'high', 'not attributable')
        child = self.warn('child2@example.com', 'review', 'Amount changed EUR 123.45')
        owner = self.warn('partner@example.com', 'high', 'IBAN changed NL00TEST0123456789')
        health = self.warn('partner@example.com', 'health', 'Infrastructure health EUR 123.45')
        decision = self.mail()
        self.assertEqual(self.mail(), decision)  # Exact daemon-publisher retry.
        with patch.object(matrix_send, 'send', side_effect=['$owner', '$decision', '$child', '$health']) as send:
            self.flush('partner')
            self.flush('robin')
            self.flush('robin')
            self.flush('partner')
        self.assertEqual(send.call_count, 4)
        sent = {call.kwargs['txn_key']: call.args for call in send.call_args_list}
        for ident, room, label in [(owner, '!partner:test', 'Partner'),
                                   (child, '!robin:test', 'Child2'),
                                   (health, '!robin:test', 'Partner')]:
            delivered_room, body = sent[f'alert:{ident}']
            self.assertEqual(delivered_room, room)
            self.assertIn(label, body)
            self.assertNotIn('123.45', body)
            self.assertNotIn('NL00TEST0123456789', body)
            self.assertEqual(body.count(notices._link()), 1)
            self.assertTrue(body.endswith(notices._link()))
        question = next(args for key, args in sent.items() if key.startswith('decision-notice:'))
        self.assertEqual(question[0], '!robin:test')
        self.assertTrue(question[1].endswith('Open: '+notices._link()))
        self.assertEqual(self.query('SELECT decision_id FROM decision_notice_member'), [(decision,)])
        self.assertEqual(self.query('SELECT count(*) FROM meta'), [(0,)])
        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            rows = watch.read_alerts(cur, before, [ownerless])
        self.assertEqual({r['id'] for r in rows if r['service_notice']}, {health, child, owner})
        self.assertNotIn(stamped, {r['id'] for r in rows})

    def test_service_ops_pg_flush_includes_timestamp_and_parsed_event(self):
        stamp = self.floor + 5
        expected_ts = notices._format_ts(stamp)
        ident = self.warn(
            'robin@example.com',
            'health',
            '[dokimasia health] FAIL daemon: robin:probe_failed | partner:stale_successful_poll',
            stamp=stamp,
        )
        with patch.object(matrix_send, 'send', return_value='$svc-ts') as send:
            self.flush('robin')
        send.assert_called_once()
        room, body = send.call_args.args
        self.assertEqual(room, '!robin:test')
        self.assertIn(expected_ts, body)
        self.assertIn('robin: probe_failed', body)
        self.assertIn('partner: stale_successful_poll', body)
        self.assertTrue(body.endswith(notices._link()))
        self.assertEqual(self.query('SELECT state FROM decision_notice_batch WHERE source_alert=%s', (ident,)), [('sent',)])

    def test_retry_reuses_transport_identity_and_ambiguous_response_stays_uncertain(self):
        ident = self.warn('robin@example.com', 'health', 'Service check')

        calls = 0

        def transport(*args, **kwargs):
            nonlocal calls
            if calls:
                kwargs['receipt_hook']({'http_status': 200})
            calls += 1
            raise OSError('test transport')

        with patch.object(matrix_send, 'send', side_effect=transport) as send:
            self.flush('robin')
            self.assertEqual(self.query('SELECT state,attempts FROM decision_notice_batch'), [('pending', 1)])
            self.query("UPDATE decision_notice_batch SET retry_at=now() WHERE source_alert=%s", (ident,))
            self.flush('robin')
            self.flush('robin')
        self.assertEqual([c.kwargs['txn_key'] for c in send.call_args_list], [f'alert:{ident}']*2)
        self.assertEqual(self.query('SELECT state,event_id FROM decision_notice_batch'), [('uncertain', None)])
        self.assertEqual(self.query('SELECT printed_at FROM alerts WHERE id=%s', (ident,)), [(None,)])

    def test_payment_notice_validates_transmitted_body_for_all_mailboxes(self):
        for label in ('robin', 'partner', 'child1', 'child2'):
            for code in notices.PAYMENT_WARNINGS:
                warning = notices._payment_warning({'bill_warning_code': code})
                with self.subTest(label=label, code=code):
                    mailbox = label+'@example.com'
                    recipient = 'partner' if label == 'partner' else 'robin'
                    uid = 2 if code == 'iban_changed' else 3
                    mid = f'<{label}-{uid}@test.invalid>'
                    subject = 'NL00TEST0123456789 factuur € 123,45'
                    self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,decision_evidence) "
                               "VALUES(%s,17,%s,%s,%s,1,'classified',%s,%s)",
                               (mailbox, uid, ADDR, mid, subject, json.dumps({'bill_warning_code': code})))
                    ident = self.mail(mailbox=mailbox, uid=uid, mid=mid)
                    with patch.object(matrix_send, 'send', return_value='$payment-test') as send:
                        self.flush(recipient)
                        self.flush(recipient)
                    send.assert_called_once()
                    room, body = send.call_args.args
                    self.assertEqual(room, f'!{recipient}:test')
                    self.assertIn(label.capitalize(), body)
                    self.assertIn(warning, body)
                    self.assertNotIn('NL00TEST0123456789', body)
                    self.assertNotIn('123,45', body)
                    self.assertEqual(body.count(notices._link()), 1)
                    self.assertTrue(body.endswith(notices._link()))
                    self.assertEqual(self.query('SELECT recipient FROM decision_notice_member WHERE decision_id=%s', (ident,)), [(recipient,)])

    @unittest.skipUnless(os.getenv('DOKIMASIA_TEST_PREDECESSOR_WATCH') and os.getenv('DOKIMASIA_TEST_BRIDGE_WATCH'),
                         'requires frozen predecessor and rollback scripts')
    def test_rollback_watch_accepts_existing_batch_without_legacy_receipt(self):
        old = runpy.run_path(os.environ['DOKIMASIA_TEST_PREDECESSOR_WATCH'])
        bridge = runpy.run_path(os.environ['DOKIMASIA_TEST_BRIDGE_WATCH'])
        mailbox = 'robin@example.com'
        ident = self.warn(mailbox, 'health', 'TEST raw diagnostic deliberately different from DM')
        events = {}
        def fixture_send(room, body, **kwargs):
            key = kwargs['txn_key']
            lost = key not in events
            events.setdefault(key, {'event_id':'$health-test', 'room_id':room, 'type':'m.room.message',
                                    'origin_server_ts':int(time.time()*1000), 'sender':'@dokimasia:test',
                                    'content':{'body':body}})
            if lost:
                raise OSError('lost reply after accept')
            return events[key]['event_id']
        with patch.object(matrix_send, 'send', side_effect=fixture_send) as send:
            self.flush('robin')
            self.assertEqual(self.query('SELECT state FROM decision_notice_batch'), [('pending',)])
            self.query('UPDATE decision_notice_batch SET retry_at=now() WHERE source_alert=%s', (ident,))
            self.flush('robin')
            self.flush('robin')
        self.assertEqual([c.kwargs['txn_key'] for c in send.call_args_list], [f'alert:{ident}']*2)
        event, = events.values()
        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            new_rows = watch.read_alerts(cur, ident-1, [])
            old_rows = old['read_alerts'](cur, ident-1, [])
            bridge_rows = bridge['read_alerts'](cur, ident-1, [])
        def readback(method, path, **kwargs):
            self.assertEqual(method, 'GET')
            return 200, {'chunk':[event]} if '/messages?' in path else event
        with patch.object(matrix_send, '_request', side_effect=readback), \
             patch.object(matrix_send, 'credentials', return_value=('@dokimasia:test','fixture')):
            self.assertEqual(list(watch.receipt_failures(new_rows, {mailbox}, {}, time.time())), [])
            self.assertEqual(list(old['receipt_failures'](old_rows, {mailbox}, {}, time.time())),
                             [{'mailbox':mailbox, 'reason':'missing_Matrix_GET_receipt', 'alert_id':ident}])
            self.assertEqual(list(bridge['receipt_failures'](bridge_rows, {mailbox}, {}, time.time())), [])

    @unittest.skipUnless(os.getenv('DOKIMASIA_TEST_SAFE_ROLLBACK_WATCH'), 'requires final predecessor watcher')
    def test_rollback_watch_accepts_only_the_scoped_owner_dm(self):
        bridge = runpy.run_path(os.environ['DOKIMASIA_TEST_SAFE_ROLLBACK_WATCH'])
        original = runpy.run_path(os.environ['DOKIMASIA_TEST_BRIDGE_WATCH'])
        mailbox = 'partner@example.com'
        ident = self.warn(mailbox, 'high', 'TEST malformed mail without a decision')
        with patch.object(matrix_send, 'send', return_value='$owner') as send:
            self.flush('partner')
            self.flush('robin')
        send.assert_called_once()
        room, body = send.call_args.args
        self.assertEqual(room, '!partner:test')
        self.assertTrue(body.endswith(notices._link()))
        event = {'event_id':'$owner', 'room_id':room, 'type':'m.room.message',
                 'origin_server_ts':int(time.time()*1000), 'sender':'@dokimasia:test', 'content':{'body':body}}
        failure = {'mailbox':mailbox, 'reason':'missing_Matrix_GET_receipt', 'alert_id':ident}
        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            new_rows = watch.read_alerts(cur, ident-1, [])
            safe_rows = bridge['read_alerts'](cur, ident-1, [])
            original_rows = original['read_alerts'](cur, ident-1, [])
        with patch.object(matrix_send, '_request', return_value=(200,event)), \
             patch.object(matrix_send, 'credentials', return_value=('@dokimasia:test','fixture')):
            self.assertEqual(list(original['receipt_failures'](original_rows, {mailbox}, {}, time.time())), [failure])
            self.assertEqual(list(watch.receipt_failures(new_rows, {mailbox}, {}, time.time())), [])
            self.assertEqual(list(bridge['receipt_failures'](safe_rows, {mailbox}, {}, time.time())), [])
            event['room_id'] = '!robin:test'
            self.assertEqual(list(bridge['receipt_failures'](safe_rows, {mailbox}, {}, time.time())), [failure])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
