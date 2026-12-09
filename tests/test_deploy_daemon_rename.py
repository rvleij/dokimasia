"""Daemon rename cutover guardrails: no live Docker invocation or production writes."""
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('deploy_daemon_rename', ROOT / 'scripts/dokimasia-deploy.py')
assert spec is not None and spec.loader is not None
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class DaemonRenameTests(unittest.TestCase):
    def setUp(self):
        self.names = {u: cli.d.NAMES[u] + '-dry' for u in cli.d.DAEMONS}
        self.actual = dict.fromkeys(cli.d.DAEMONS) | {'ops': object()}
        self.items = []
        self.record = {'units': {}}
        for n, (unit, service) in enumerate(cli.d.DAEMONS.items(), 1):
            item = {
                'Id': str(n) * 64,
                'Name': '/' + self.names[unit],
                'Config': {
                    'Labels': {
                        'com.docker.compose.project': 'dokimasia',
                        'com.docker.compose.service': service,
                    }
                },
                'Image': 'sha256:' + 'b' * 64,
                'State': {'StartedAt': '2026-12-02T10:00:00Z'},
            }
            self.record['units'][unit] = cli.d.identity(item)
            self.items.append(item)

    def resolve(self, drift=None):
        with patch.object(cli.d, 'command', return_value=json.dumps(self.items)) as cmd, \
                patch.object(cli.d, 'differences', return_value=drift or []) as differences:
            fleet, names = cli.daemon_rename_predecessor(self.record, self.actual)
        cmd.assert_called_once_with('docker', 'inspect', *(i['Id'] for i in self.items))
        differences.assert_called_once_with(self.record, fleet)
        return fleet, names

    def test_every_predecessor_is_bound_to_record_id_and_compose_service(self):
        fleet, names = self.resolve(drift=[{'unit': 'deploy/compose.yaml', 'reason': 'compose_drift'}])
        self.assertEqual(names, self.names)
        self.assertIs(fleet['ops'], self.actual['ops'])
        self.assertEqual([fleet[u] for u in cli.d.DAEMONS], self.items)

    def test_rejects_mismatching_image_or_compose_service(self):
        item = self.items[0]
        image = item['Image']
        item['Image'] = 'sha256:' + '1' * 64
        with self.assertRaisesRegex(ValueError, 'wrong rename predecessor'):
            self.resolve()
        item['Image'] = image
        item['Config']['Labels']['com.docker.compose.service'] = 'ops'
        with self.assertRaisesRegex(ValueError, 'wrong rename predecessor'):
            self.resolve()

    def test_rejects_partial_cutover_and_non_compose_drift(self):
        with self.assertRaisesRegex(ValueError, 'intact, healthy predecessor'):
            self.resolve(drift=[{'unit': 'ops', 'reason': 'not_healthy'}])
        self.actual[next(iter(self.names))] = self.items[0]
        with patch.object(cli.d, 'command') as cmd:
            with self.assertRaisesRegex(ValueError, 'all four canonical names'):
                cli.daemon_rename_predecessor(self.record, self.actual)
        cmd.assert_not_called()

    def test_poll_evidence_distinguishes_first_and_latest_current_move(self):
        lines = (
            '2026-12-02T09:59:59Z INFO dokimasia: ok new=0 last_uid=9 mode=move\n'
            '2026-12-02T10:00:01Z INFO dokimasia: ok new=0 last_uid=10 mode=move\n'
            '2026-12-02T10:00:02Z INFO dokimasia: ok new=1 last_uid=11 mode=move\n'
            '2026-12-02T10:00:03Z INFO dokimasia: ok new=1 last_uid=12 mode=flag_only\n'
        )
        with patch.object(cli.subprocess, 'run', return_value=SimpleNamespace(stdout='', stderr=lines)):
            self.assertEqual(
                cli.poll(self.items[0]),
                {'first_move_poll': '2026-12-02T10:00:01Z', 'new': 0, 'last_uid': 10, 'mode': 'move'},
            )
            self.assertEqual(
                cli.poll(self.items[0], latest=True),
                {'last_move_poll': '2026-12-02T10:00:02Z', 'new': 1, 'last_uid': 11, 'mode': 'move'},
            )


if __name__ == '__main__':
    unittest.main()
