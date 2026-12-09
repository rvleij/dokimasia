"""Offline tests for dokimasia-ops and deploy-watch IO/CPU optimizations & clean-reboot handling."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dokimasia import deployed as d, ops
from tests.test_deploy_watch import AUTH, OK, daemon_logs, w


class OpsIoOptimizationTests(unittest.TestCase):
    def test_deploy_watch_adaptive_interval_and_backoff(self):
        self.assertEqual(ops.jobs()['deploy-watch']['interval'], 300)
        self.assertEqual(ops.retry_delay('deploy-watch'), 300)
        with tempfile.TemporaryDirectory() as tmp:
            dep = Path(tmp) / 'deployed.json'
            dep.write_text('{}')
            now = 2_000_000.0
            # Within 10 minutes of deploy -> fast 60s burn-in
            os.utime(dep, (now - 120, now - 120))
            self.assertEqual(ops.deploy_watch_interval(now, deployed_path=dep), 60)
            # Older than 10 minutes -> steady-state 300s
            os.utime(dep, (now - 900, now - 900))
            self.assertEqual(ops.deploy_watch_interval(now, deployed_path=dep), 300)

    def test_quiet_idle_output_suppresses_only_unchanged_green_ticks(self):
        idle_notice = 'decision-notices: {"backlog": 0, "expired": 0, "failed": 0, "pending_effects": 0, "uncertain": 0}\n'
        busy_notice = 'decision-notices: {"backlog": 2, "expired": 0, "failed": 0, "pending_effects": 0, "uncertain": 0}\n'
        self.assertTrue(ops._quiet_idle_output('deploy-watch', '{"failures":[]}', 0, 0))
        self.assertFalse(ops._quiet_idle_output('deploy-watch', '{"failures":[]}', 1, 0))
        self.assertFalse(ops._quiet_idle_output('deploy-watch', '{"failures":["x"]}', 0, 1))
        self.assertFalse(ops._quiet_idle_output('deploy-watch', '{"failures":[]}', None, 0))
        self.assertTrue(ops._quiet_idle_output('decision-notices-robin', idle_notice, 0, 0))
        self.assertFalse(ops._quiet_idle_output('decision-notices-robin', busy_notice, 0, 0))
        self.assertFalse(ops._quiet_idle_output('baseline', 'ok', 0, 0))


class DeployWatchIoOptimizationTests(unittest.TestCase):
    def test_incremental_log_cursor_deduplicates_overlap_and_resets_on_new_container(self):
        lines = daemon_logs(
            "INFO dokimasia: uid=7 {'moved': True}",
            AUTH,
            'Traceback (most recent call last):',
            'RuntimeError: temp',
            OK,
        ).splitlines()
        # Tick 1: sees move + failure (still pending)
        c1 = w.update_log_cursor(None, '\n'.join(lines[:4]), container_id='cid-1', start_ts=100)
        self.assertEqual(w.cursor_log_failures(c1), [{'reason': 'daemon_exception'}])
        self.assertEqual(c1['moved_counts'], {'7': 1})

        # Tick 2: overlapping lines 0..3 plus new OK line 4 -> no double-counting of move uid=7, recovers failure
        c2 = w.update_log_cursor(c1, '\n'.join(lines), container_id='cid-1', start_ts=100)
        notes = []
        self.assertEqual(w.cursor_log_failures(c2, notes=notes), [])
        self.assertEqual(notes, [{'reason': 'recovered_cycle_failures', 'count': 1}])
        self.assertEqual(c2['moved_counts'], {'7': 1})
        self.assertIsNotNone(c2['last_poll_at'])

        # Tick 3: genuine duplicate move on uid=7 with newer timestamp is caught!
        dup_line = "2026-11-20T11:08:09.000000001Z 2026-11-20 11:08:09,000 INFO dokimasia: uid=7 {'moved': True}"
        c3 = w.update_log_cursor(c2, dup_line, container_id='cid-1', start_ts=100)
        self.assertEqual(w.cursor_log_failures(c3), [{'reason': 'duplicate_uid_move'}])

        # Tick 4: new container_id resets cursor cleanly
        c4 = w.update_log_cursor(c3, lines[4], container_id='cid-2', start_ts=100)
        self.assertEqual(w.cursor_log_failures(c4), [])
        self.assertEqual(c4['moved_counts'], {})

    def test_clean_host_reboot_does_not_fail_differences_but_real_drift_still_fails(self):
        img = 'sha256:' + 'a' * 64
        ext = 'sha256:' + 'b' * 64
        record = {
            'units': {
                u: {'container_id': f'cid-{u}', 'image_id': ext if u == d.EXTRACTOR else img,
                    'started': '2026-11-27T19:15:00Z'}
                for u in d.active_names()
            },
            'configs': dict.fromkeys(d.active_daemons(), 'cfg-ok'),
            'compose': {d.BASE: 'c1', d.OVERLAY: 'c2'},
        }
        actual = {
            u: {
                'Id': f'cid-{u}',
                'Image': ext if u == d.EXTRACTOR else img,
                'RestartCount': 0,
                'State': {'Running': True, 'StartedAt': '2026-11-29T08:33:00Z',
                          'Health': {'Status': 'healthy'}},
            }
            for u in d.active_names()
        }
        with (patch.object(d, 'config_proof', return_value='cfg-ok') as host_cfg,
              patch.object(d, 'mounted_config_proof', return_value='cfg-ok') as exec_cfg,
              patch.object(d, 'compose_proof', return_value={d.BASE: 'c1', d.OVERLAY: 'c2'})):
            # Clean reboot with skip_mounted_exec uses host config_proof, zero docker exec, zero failures!
            self.assertEqual(d.differences(record, actual, supervisor=True, skip_mounted_exec=d.active_daemons()), [])
            exec_cfg.assert_not_called()
            self.assertEqual(host_cfg.call_count, len(d.active_daemons()))
            self.assertEqual(len(d.rebooted_units(record, actual)), len(d.active_names()))

            # Real crash restart (RestartCount > 0) or image drift STILL fails!
            actual['daemon-robin']['RestartCount'] = 1
            reasons = {f['reason'] for f in d.differences(record, actual, supervisor=True)}
            self.assertIn('started_drift', reasons)
            self.assertIn('not_healthy', reasons)

    def test_history_rotation_trims_oversized_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            hist = Path(tmp) / 'watch-history.jsonl'
            hist.write_text('\n'.join(f'{{"i":{i},"pad":"{"x"*100}"}}' for i in range(1500)) + '\n')
            with patch.object(w, 'HISTORY_MAX_BYTES', 10_000), patch.object(w, 'HISTORY_KEEP_LINES', 50):
                w._rotate_history_if_needed(hist)
            lines = hist.read_text().splitlines()
            self.assertEqual(len(lines), 50)
            self.assertEqual(json.loads(lines[0])['i'], 1450)
            self.assertEqual(json.loads(lines[-1])['i'], 1499)


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
