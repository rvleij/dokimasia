"""The watch must not confuse P4 batch proof with a legacy alert stamp."""
from datetime import datetime, timezone
import unittest
from unittest.mock import patch
from urllib.parse import unquote

from dokimasia import matrix_send as ms
from tests.test_deploy_watch import w


def row(ident, user, recipient):
    return dict(id=ident, mailbox=user+'@example.com', created_at=100, printed_at=None,
                delivery_receipt=None, decision_candidate=True, decision_id=ident, batch_id=recipient,
                batch_event_id='$TEST-'+recipient, batch_recipient=recipient,
                batch_room='!TEST-'+recipient, batch_state='sent',
                batch_created_at=datetime.fromtimestamp(101, timezone.utc), batch_confirmed_at=True)


class BatchReceiptTests(unittest.TestCase):
    def setUp(self):
        self.rows = [row(1, 'robin', 'robin'), row(2, 'child1', 'robin'),
                     row(3, 'partner', 'partner')]
        self.events = {r['batch_event_id']: dict(event_id=r['batch_event_id'], room_id=r['batch_room'],
                       sender='@TEST', origin_server_ts=102000, type='m.room.message') for r in self.rows}
        self.gets = []

    def check(self, now=220, verified=None):
        def get(method, path, **kwargs):
            self.assertEqual(method, 'GET')
            room, _, eid = unquote(path).split('/')[-3:]
            self.gets.append((room, eid))
            return (200, self.events[eid]) if eid in self.events else (404, {})
        with (patch.object(ms, 'room_for', side_effect=lambda user: '!TEST-'+user),
              patch.object(ms, 'credentials', return_value=('@TEST', 'unused')),
              patch.object(ms, '_request', side_effect=get)):
            return list(w.receipt_failures(self.rows, {r['mailbox'] for r in self.rows},
                                           {} if verified is None else verified, now))

    def test_shared_batch_event_proves_each_member_with_one_get(self):
        self.assertEqual(self.check(), [])
        self.assertEqual(self.gets, [('!TEST-robin', '$TEST-robin'), ('!TEST-partner', '$TEST-partner')])
        samples = {r['mailbox']: {'cursor': '10', 'mail_stamp': [1, 219]} for r in self.rows}
        self.assertEqual(w.evaluate(samples, self.rows, {}, now=220)[1], [])

    def test_candidate_without_decision_never_uses_legacy_receipt(self):
        self.rows[-1].update(decision_id=None, batch_id=None, batch_event_id=None)
        self.assertEqual([f['alert_id'] for f in self.check()], [3])
        self.assertNotIn(('!TEST-partner', '$TEST-partner'), self.gets)

    def test_removed_matrix_batch_event_is_red_for_its_own_member(self):
        del self.events['$TEST-partner']
        self.assertEqual(self.check(now=219), [])
        self.assertEqual(self.check(), [{'mailbox': 'partner@example.com', 'alert_id': 3,
                                         'reason': 'missing_Matrix_GET_receipt'}])

    def test_reconciled_service_event_can_predate_batch_but_not_source(self):
        self.rows[-1].update(service_notice=True, kind='health', text='Infrastructure health',
                             batch_recipient='robin', batch_room='!TEST-robin',
                             batch_event_id='$TEST-service', batch_id='service',
                             batch_created_at=datetime.fromtimestamp(200, timezone.utc))
        self.events['$TEST-service'] = dict(self.events['$TEST-robin'], event_id='$TEST-service')
        self.assertEqual(self.check(), [])
        self.events['$TEST-service']['origin_server_ts'] = 80000
        self.assertEqual([f['alert_id'] for f in self.check()], [3])

    def test_absent_persisted_event_is_red_even_with_cached_proof(self):
        verified = {}
        self.assertEqual(self.check(verified=verified), [])
        self.rows[-1]['batch_event_id'] = None
        self.assertEqual([f['alert_id'] for f in self.check(verified=verified)], [3])

    def test_wrong_room_sender_or_recipient_cannot_prove_batch(self):
        for field, bad in [('sender','@OTHER'), ('room_id','!OTHER'), ('origin_server_ts',0)]:
            with self.subTest(field=field), patch.dict(self.events['$TEST-partner'], {field: bad}):
                self.assertEqual([f['alert_id'] for f in self.check()], [3])
        self.rows[-1]['batch_recipient'] = 'robin'
        self.assertEqual([f['alert_id'] for f in self.check()], [3])

    def test_absent_batch_red_even_if_a_legacy_stamp_exists(self):
        self.rows[0].update(batch_id=None, batch_state=None, batch_event_id=None)
        self.rows[1].update(decision_candidate=False, decision_id=None, printed_at=112,
                            batch_id=None, batch_state=None, batch_event_id=None)
        del self.events['$TEST-partner']
        self.assertEqual([f['alert_id'] for f in self.check()], [1, 2, 3])

    def test_instance_severity_suppression_non_matrix_and_multi_receipts(self):
        import tempfile
        from pathlib import Path
        toml = """
[instance]
name = "Test"
timezone = "UTC"
language = "en"

[mailboxes.robin]
address = "robin@example.com"
config = "/tmp/robin.toml"
alert_recipient = "robin"
role = "operator"

[mailboxes.partner]
address = "partner@example.com"
config = "/tmp/partner.toml"
alert_recipient = "partner"
role = "member"

[mailboxes.child1]
address = "child1@example.com"
config = "/tmp/child1.toml"
alert_recipient = "child1"
role = "member"

[notifications]
backend = "matrix"
push_min_severity = "suspicious"

[notifications.recipients.robin]
backends = ["matrix", "ntfy"]
push_min_severity = "suspicious"

[notifications.recipients.partner]
backends = ["ntfy"]
push_min_severity = "review"

[notifications.recipients.child1]
backends = ["none"]

[notifications.matrix]
homeserver = "https://matrix.example.com"
user_env = "DOKIMASIA_MATRIX_USER"
token_env = "DOKIMASIA_MATRIX_ACCESS_TOKEN"

[notifications.matrix.recipients.robin]
mxid = "@robin:matrix.example.com"
room_env = "DOKIMASIA_MATRIX_ROOM_ROBIN"

[notifications.ntfy]
base_url = "https://ntfy.example.com"
topic_prefix = "mg"
"""
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = Path(tmp) / "instance.toml"
            inst_path.write_text(toml)
            # 1) Soft review for robin (below suspicious threshold) -> suppressed, no failure even without batch
            r_review = row(10, 'robin', 'robin')
            r_review.update(kind='review', decision_urgent=False, batch_id=None, batch_state=None, batch_event_id=None)
            # 2) High alert for robin via MultiNotifier (matrix + ntfy) -> Matrix GET verifies $TEST-multi
            r_multi = row(11, 'robin', 'robin')
            r_multi.update(
                kind='high', decision_urgent=True,
                batch_room='multi:matrix=!TEST-robin|ntfy=https://ntfy.example.com/mg-robin',
                batch_event_id='matrix:$TEST-multi|ntfy:ntfy123',
            )
            self.events['$TEST-multi'] = dict(
                event_id='$TEST-multi', room_id='!TEST-robin',
                sender='@TEST', origin_server_ts=102000, type='m.room.message',
            )
            # 3) Review alert for partner via ntfy-only -> accepted without Matrix GET
            r_ntfy = row(12, 'partner', 'partner')
            r_ntfy.update(kind='review', decision_urgent=False,
                          batch_room='https://ntfy.example.com/mg-partner', batch_event_id='ntfy-abc')
            # 4) Alert for child1 (backend=none) -> skipped without failure
            r_none = row(13, 'child1', 'child1')
            r_none.update(kind='high', decision_urgent=True, batch_id=None, batch_state=None, batch_event_id=None)
            self.rows = [r_review, r_multi, r_ntfy, r_none]
            with patch.dict('os.environ', {'DOKIMASIA_INSTANCE_CONFIG': str(inst_path)}):
                self.assertEqual(self.check(), [])
                self.assertEqual(self.gets, [('!TEST-robin', '$TEST-multi')])

    @staticmethod
    def _matrix_webhook_toml(robin_backends: list[str]) -> str:
        backends_lit = ', '.join(f'"{b}"' for b in robin_backends)
        return f"""
[instance]
name = "Test"
timezone = "UTC"
language = "en"

[mailboxes.robin]
address = "robin@example.com"
config = "/tmp/robin.toml"
alert_recipient = "robin"
role = "operator"

[notifications]
backend = "matrix"
push_min_severity = "review"

[notifications.recipients.robin]
backends = [{backends_lit}]
push_min_severity = "review"

[notifications.matrix]
homeserver = "https://matrix.example.com"
user_env = "DOKIMASIA_MATRIX_USER"
token_env = "DOKIMASIA_MATRIX_ACCESS_TOKEN"

[notifications.matrix.recipients.robin]
mxid = "@robin:matrix.example.com"
room_env = "DOKIMASIA_MATRIX_ROOM_ROBIN"

[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.robin]
url_env = "DOKIMASIA_HA_WEBHOOK_ROBIN"
"""

    def test_single_to_multi_transition_verifies_historical_and_new_batches(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = Path(tmp) / "instance.toml"
            inst_path.write_text(self._matrix_webhook_toml(["matrix", "webhook"]))
            r_legacy = row(20, 'robin', 'robin')
            r_legacy.update(
                batch_id='legacy-1',
                batch_room='!TEST-robin',
                batch_event_id='$TEST-legacy',
            )
            r_multi = row(21, 'robin', 'robin')
            r_multi.update(
                batch_id='multi-1',
                batch_room='multi:matrix=!TEST-robin|webhook=webhook:0123456789abcdef01234567',
                batch_event_id='matrix:$TEST-multi|webhook:webhook:mg-0123456789abcdef0123456789abcdef',
            )
            self.events['$TEST-legacy'] = dict(
                event_id='$TEST-legacy', room_id='!TEST-robin',
                sender='@TEST', origin_server_ts=102000, type='m.room.message',
            )
            self.events['$TEST-multi'] = dict(
                event_id='$TEST-multi', room_id='!TEST-robin',
                sender='@TEST', origin_server_ts=102000, type='m.room.message',
            )
            self.rows = [r_legacy, r_multi]
            with patch.dict('os.environ', {'DOKIMASIA_INSTANCE_CONFIG': str(inst_path)}):
                self.assertEqual(self.check(), [])
                self.assertEqual(
                    self.gets,
                    [('!TEST-robin', '$TEST-legacy'), ('!TEST-robin', '$TEST-multi')],
                )

    def test_multi_to_single_transition_verifies_historical_and_new_batches(self):
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = Path(tmp) / "instance.toml"
            inst_path.write_text(self._matrix_webhook_toml(["matrix"]))
            r_multi = row(30, 'robin', 'robin')
            r_multi.update(
                batch_id='multi-old',
                batch_room='multi:matrix=!TEST-robin|webhook=webhook:0123456789abcdef01234567',
                batch_event_id='matrix:$TEST-multi|webhook:webhook:mg-0123456789abcdef0123456789abcdef',
            )
            r_single = row(31, 'robin', 'robin')
            r_single.update(
                batch_id='single-new',
                batch_room='!TEST-robin',
                batch_event_id='$TEST-single',
            )
            self.events['$TEST-multi'] = dict(
                event_id='$TEST-multi', room_id='!TEST-robin',
                sender='@TEST', origin_server_ts=102000, type='m.room.message',
            )
            self.events['$TEST-single'] = dict(
                event_id='$TEST-single', room_id='!TEST-robin',
                sender='@TEST', origin_server_ts=102000, type='m.room.message',
            )
            self.rows = [r_multi, r_single]
            with patch.dict('os.environ', {'DOKIMASIA_INSTANCE_CONFIG': str(inst_path)}):
                self.assertEqual(self.check(), [])
                self.assertEqual(
                    self.gets,
                    [('!TEST-robin', '$TEST-multi'), ('!TEST-robin', '$TEST-single')],
                )

    def test_multi_config_fails_closed_on_malformed_or_mismatched_batches(self):
        import tempfile
        from pathlib import Path
        cases = [
            (
                'missing_matrix_room',
                'multi:webhook=webhook:0123456789abcdef01234567',
                'matrix:$TEST-multi|webhook:webhook:mg-1',
            ),
            (
                'wrong_matrix_room',
                'multi:matrix=!WRONG-room|webhook=webhook:0123456789abcdef01234567',
                'matrix:$TEST-multi|webhook:webhook:mg-1',
            ),
            (
                'single_room_with_multi_event_id',
                '!TEST-robin',
                'matrix:$TEST-legacy|webhook:webhook:mg-1',
            ),
        ]
        self.events['$TEST-legacy'] = dict(
            event_id='$TEST-legacy', room_id='!TEST-robin',
            sender='@TEST', origin_server_ts=102000, type='m.room.message',
        )
        self.events['$TEST-multi'] = dict(
            event_id='$TEST-multi', room_id='!TEST-robin',
            sender='@TEST', origin_server_ts=102000, type='m.room.message',
        )
        with tempfile.TemporaryDirectory() as tmp:
            inst_path = Path(tmp) / "instance.toml"
            inst_path.write_text(self._matrix_webhook_toml(["matrix", "webhook"]))
            for label, bad_room, bad_eid in cases:
                with self.subTest(case=label):
                    self.gets = []
                    bad = row(40, 'robin', 'robin')
                    bad.update(batch_id='bad-' + label, batch_room=bad_room, batch_event_id=bad_eid)
                    self.rows = [bad]
                    with patch.dict('os.environ', {'DOKIMASIA_INSTANCE_CONFIG': str(inst_path)}):
                        self.assertEqual(
                            self.check(),
                            [{'mailbox': 'robin@example.com', 'alert_id': 40, 'reason': 'missing_Matrix_GET_receipt'}],
                        )
                        self.assertEqual(self.gets, [])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
