"""Offline receipt bridge tests: every external boundary is an injected fake."""
import importlib
import json
import socket
import unittest
from unittest.mock import MagicMock, patch

NONCE = 'a' * 32
MAILBOX = 'TEST@test'


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        try:
            self.api = importlib.import_module('dokimasia.tier3_delivery')
        except ModuleNotFoundError:
            self.api = None
        self.assertTrue(callable(getattr(self.api, 'flush', None)), 'receipt flush behavior absent')
        self.conn = MagicMock()
        self.cur = self.conn.cursor.return_value.__enter__.return_value
        self.receipt = dict(text='TEST receipt', mailbox=MAILBOX, case=17,
                            feedback=None, created_at=1, delivered_at=None, event_id=None)
        self.cur.fetchall.return_value = [{'k': 'tier3_receipt:' + NONCE,
                                          'v': json.dumps(self.receipt)}]
        self.queue = MagicMock()
        self.queue.get_status.return_value = None
        self.queue.enqueue.return_value = {'status': 'pending'}
        self.publish = MagicMock()
        self.guard = patch.object(socket, 'socket', side_effect=AssertionError('network forbidden'))
        self.guard.start()
        self.addCleanup(self.guard.stop)
        self.env_patch = patch.dict('os.environ', {'DOKIMASIA_TIER3_TARGET': 'matrix:!test-tier3:example.com'})
        self.env_patch.start()
        self.addCleanup(self.env_patch.stop)

    def flush(self):
        return self.api.flush(self.conn, reputation_paths={MAILBOX: '/TEST/feedback.jsonl'},
                              queue=self.queue, publish=self.publish, now=100)

    def updates(self):
        return [c for c in self.cur.execute.call_args_list if c.args[0].startswith('UPDATE')]

    def test_pending_is_not_acknowledged(self):
        self.assertEqual(self.flush()['pending'], 1)
        self.assertFalse(self.updates())
        args = self.queue.enqueue.call_args
        self.assertEqual(args.args[0], 'dokimasia-tier3-receipt:' + NONCE)
        self.assertEqual(args.args[1]['deliver'], self.api._delivery_target())
        self.assertTrue(args.args[1]['no_agent'])
        self.assertEqual(args.args[1]['skills'], [])
        self.assertEqual(args.args[1]['enabled_toolsets'], [])
        self.assertEqual(args.args[2], 'TEST receipt')

    def test_delivered_only_acknowledges_with_no_invented_event(self):
        self.queue.get_status.return_value = {'status': 'delivered', 'finished_at': 'TEST'}
        self.assertEqual(self.flush()['delivered'], 1)
        saved = json.loads(self.updates()[0].args[1][0])
        self.assertEqual(saved['delivered_at'], 100)
        self.assertIsNone(saved['event_id'])
        self.queue.enqueue.assert_not_called()

    def test_restart_after_enqueue_uses_same_id(self):
        self.flush()
        first = self.queue.enqueue.call_args.args[0]
        self.queue.get_status.return_value = {'status': 'pending'}
        self.flush()
        self.assertEqual(self.queue.enqueue.call_count, 1)
        self.assertEqual(self.queue.get_status.call_args.args[0], first)
        self.assertFalse(self.updates())

    def test_ambiguous_failed_and_suppressed_never_ack_or_requeue(self):
        for status in ('unknown', 'failed', 'suppressed'):
            with self.subTest(status=status):
                self.queue.get_status.return_value = {'status': status}
                with self.assertRaisesRegex(RuntimeError, status):
                    self.flush()
        self.assertFalse(self.updates())
        self.queue.enqueue.assert_not_called()

    def test_feedback_precedes_queue_and_is_republished_on_retry(self):
        self.receipt['feedback'] = {'feedback_id': 'TEST-feedback', 'mailbox': MAILBOX, 'escalation_id': 17}
        self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
        order = []
        self.publish.side_effect = lambda *a: order.append('publish')
        self.queue.enqueue.side_effect = lambda *a, **k: order.append('enqueue') or {'status': 'pending'}
        self.flush()
        self.flush()
        self.assertEqual(order, ['publish', 'enqueue', 'publish', 'enqueue'])

    def test_publication_failure_does_not_enqueue_or_ack(self):
        self.receipt['feedback'] = {'feedback_id': 'TEST', 'mailbox': MAILBOX, 'escalation_id': 17}
        self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
        self.publish.side_effect = OSError('TEST disk full')
        with self.assertRaises(OSError):
            self.flush()
        self.queue.enqueue.assert_not_called()
        self.assertFalse(self.updates())

    def test_unknown_mailbox_rejected_before_any_external_io(self):
        self.receipt['mailbox'] = 'OTHER@test'
        self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
        with self.assertRaises(ValueError):
            self.flush()
        self.publish.assert_not_called()
        self.queue.enqueue.assert_not_called()

    def test_feedback_identity_mismatch_rejected(self):
        self.receipt['feedback'] = {'feedback_id': 'TEST', 'mailbox': 'OTHER@test', 'escalation_id': 17}
        self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
        with self.assertRaises(ValueError):
            self.flush()
        self.publish.assert_not_called()

    def test_completed_receipt_never_requeued(self):
        self.receipt['delivered_at'] = 10
        self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
        self.flush()
        self.queue.enqueue.assert_not_called()

    def test_bad_nonce_rejected(self):
        self.cur.fetchall.return_value[0]['k'] = 'tier3_receipt:../../bad'
        with self.assertRaises(ValueError):
            self.flush()
        self.queue.enqueue.assert_not_called()


    def test_portal_and_partner_receipts_never_enqueue(self):
        for box, portal_only in ((MAILBOX, True), ('partner@example.com', False)):
            self.receipt.update(mailbox=box, feedback={'feedback_id': 'fixture', 'mailbox': box,
                                                      'escalation_id': 17})
            self.cur.fetchall.return_value[0]['v'] = json.dumps(self.receipt)
            self.api.flush(self.conn, reputation_paths={box: '/TEST/feedback.jsonl'},
                           queue=self.queue, publish=self.publish, portal_only=portal_only)
        self.assertEqual(self.publish.call_count, 2)
        self.queue.get_status.assert_not_called()
        self.queue.enqueue.assert_not_called()
        self.assertTrue(all(json.loads(c.args[1][0])['delivery_confirmation'] == 'internal_only'
                            for c in self.updates()))


class HostScriptTests(unittest.TestCase):
    def setUp(self):
        import runpy
        from pathlib import Path
        self.script = runpy.run_path(str(Path(__file__).resolve().parents[1] /
                                         'scripts/dokimasia-tier3-receipts.py'))

    def test_read_config_only_no_password_resolution(self):
        content = '[imap]\nmailbox="TEST@test"\npassword_file="/FORBIDDEN/secret"\n[escalation]\nreputation_path="/TEST/reputation.jsonl"\n'
        with patch('pathlib.Path.read_text', return_value=content) as read:
            result = self.script['reputation_paths']({MAILBOX: '/TEST/config.toml'})
        self.assertEqual(result, {MAILBOX: '/TEST/reputation.jsonl'})
        self.assertEqual(read.call_count, 1)

    def test_config_identity_and_relative_path_fail_closed(self):
        for content in ('[imap]\nmailbox="OTHER@test"\n',
                        '[imap]\nmailbox="TEST@test"\n[escalation]\nreputation_path="relative"\n'):
            with patch('pathlib.Path.read_text', return_value=content):
                with self.assertRaises(ValueError):
                    self.script['reputation_paths']({MAILBOX: '/TEST/config.toml'})


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
