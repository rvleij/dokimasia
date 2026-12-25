"""Queued Stage 2 actions must retain their diagnostic reason."""
from dataclasses import replace
import unittest
from unittest import mock

from dokimasia import investigator_worker, profile_actions, telemetry
from dokimasia.store import Store
from tests.instance_fixture import module_hooks
from tests.test_investigator_unit import _make_cfg


setUpModule, tearDownModule = module_hooks()


class QueuedOutboxTraceTests(unittest.TestCase):
    def test_deferred_action_records_both_mailbox_and_investigation_events(self):
        cfg = _make_cfg()
        cfg = replace(cfg, actions=replace(cfg.actions, mode='move'))
        store = mock.Mock(spec=Store, db=mock.MagicMock(), dsn=None)
        row = dict(outbox_id=3, uidvalidity=11, uid=101, message_id='PRIVATE_ID',
                   outcome='upgrade', target_level=3, target_action='flag_only', phase1_level=2,
                   payload={'raw_sha256': 'a' * 64})
        initial = telemetry.dropped()
        with (
            telemetry.capture() as events,
            mock.patch.object(investigator_worker, '_profile_imap_blocked_reason', return_value=None),
            mock.patch.object(profile_actions, 'enqueue_stage2_action',
                              return_value={'decision_id': 3, 'action_id': 4}) as enqueue,
        ):
            result = investigator_worker._apply_outbox_row(
                store, cfg, mock.Mock(), 'PRIVATE_MAILBOX', row, 'PRIVATE_FOLDER', {},
            )
        enqueue.assert_called_once()
        self.assertEqual(result['detail'], 'outbox_queued')
        action, = [e for e in events if e['stage'] == 'mailbox_action']
        effect, = [e['metrics'] for e in events if e['metrics'].get('name') == 'investigation_effect']
        self.assertEqual(action['metrics']['action_reason'], 'outbox_queued')
        self.assertEqual((effect['reason'], effect['action']), ('outbox_queued', 'none'))
        self.assertEqual(telemetry.dropped(), initial)
        self.assertNotIn('PRIVATE_', str(events))
