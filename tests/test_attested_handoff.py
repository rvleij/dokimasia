"""Attested CLI regression tests for updaters installed before the Schema 2 bridge."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from dokimasia import deployed

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('handoff_cli', ROOT / 'scripts/dokimasia-deploy.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)


class AttestedHandoffTests(unittest.TestCase):
    def test_legacy_client_cannot_deploy_or_stage_even_with_owner_credentials(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {}, clear=True), \
                patch.object(cli, 'deploy') as deploy, patch.object(cli, 'migrate') as migrate, \
                patch('dokimasia.migrate.resolve_dsn') as dsn, patch('sys.stderr'):
            for schema in (None, '', '1', 'invalid'):
                if schema is not None:
                    os.environ['DOKIMASIA_COMPOSE_SCHEMA'] = schema
                for verb, arg, value in [('deploy', '--tag', 'dokimasia:verified'),
                                         ('migrate', '--commit', 'a'*40), ('install-017', '--commit', 'a'*40)]:
                    with self.subTest(schema=schema, verb=verb), patch('sys.argv', ['deploy.py', verb, arg, value]):
                        self.assertEqual(cli.main(), 75)
                with self.assertRaisesRegex(ValueError, 'Host Compose schema'):
                    cli._stage_job_owner_env(Path(tmp), 'legacy')
            deploy.assert_not_called()
            migrate.assert_not_called()
            dsn.assert_not_called()
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_only_detached_attested_parent_can_request_predecessor_verification(self):
        target = 'b' * 40
        with patch.dict(os.environ, {'DOKIMASIA_WATCH_ROOT': str(ROOT)}), \
                patch('dokimasia.host_upgrade.restore_attested_predecessor') as verify, \
                patch.object(Path, 'read_bytes') as cmd:
            for track in ('compose', 'attested'):
                cmd.return_value = b'\0'.join([b'python', b'-m', b'dokimasia.auto_update', b'--run-detached',
                                               b'--track', track.encode(), b'--target-sha', target.encode()])
                cli._recover_legacy_handoff()
                if track == 'compose':
                    verify.assert_not_called()
            verify.assert_called_once_with(deployed.ROOT, target)

    def test_managed_layout_requires_actual_fleet_and_migration_schema(self):
        with patch.object(deployed, 'active_services', return_value={'daemon-primary': 'primary',
                                                                   'cards': 'cards', 'extractor': deployed.EXTRACTOR}):
            services = {'portal': {}, 'dokimasia': {}, 'migrate': {}, deployed.EXTRACTOR: {}}
            with self.assertRaisesRegex(ValueError, 'cards, primary'):
                deployed.validate_attested_services(services)
            services.update(primary={}, cards={})
            with self.assertRaisesRegex(ValueError, 'Host Compose schema'):
                deployed.validate_attested_services(services)
            services['migrate']['environment'] = {'DOKIMASIA_COMPOSE_SCHEMA': '2'}
            deployed.validate_attested_services(services)

    def test_complete_managed_overlay_keeps_public_base_and_extractor_intact(self):
        base = (ROOT / 'compose.yaml').read_bytes()
        tags = {name: 'dokimasia:old' for name in deployed.active_services().values()
                if name != deployed.EXTRACTOR}
        extractor = b"  attachment-extractor:\n    image: dokimasia:extractor\n"
        declarations = ''.join(f'  {name}:\n    image: {tag}\n' for name, tag in tags.items()).encode()
        overlay = b'services:\n' + declarations + extractor
        unchanged, patched = cli.patch_application_images(base, overlay, tags, 'dokimasia:new')
        self.assertEqual(unchanged, base)
        self.assertEqual(patched, overlay.replace(b'dokimasia:old', b'dokimasia:new'))
        with self.assertRaises(ValueError):
            cli.patch_application_images(base, overlay.replace(b'dokimasia:old', b'dokimasia:drift', 1),
                                         tags, 'dokimasia:new')

    def test_compose_uses_configured_env_file_for_all_operations(self):
        with patch.dict(os.environ, {'DOKIMASIA_ENV_FILE': '/config/external.env'}):
            for operation in ('up', 'config', 'ps'):
                cmd = deployed.compose(operation)
                self.assertEqual(cmd.count('--env-file'), 1)
                self.assertEqual(cmd[cmd.index('--env-file')+1], '/config/external.env')
