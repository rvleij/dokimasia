"""Deployment transaction tests using isolated state and fake Docker only."""
import importlib.util
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tests.test_deploy_watch import FALLBACK, _tick, w
from dokimasia import deployed as d

spec = importlib.util.spec_from_file_location('simple_deploy', Path(__file__).resolve().parents[1] / 'scripts/dokimasia-deploy.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
OLD, NEW, EXT = ('sha256:' + c * 64 for c in '123')
COMMIT = 'a' * 40
TAG = 'dokimasia:deploy-test'
BUNDLE = {'components': {'daemon': {'sha': 'a' * 64}}}


class DeployTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(d, ROOT=self.root, CONFIG=self.root, RUN=self.root))
        self.compose = self.root / d.BASE
        self.compose.parent.mkdir(parents=True, exist_ok=True)
        (self.root / d.OVERLAY).parent.mkdir(parents=True, exist_ok=True)
        self.compose.write_text('services:\n' + ''.join(f'  {s}:\n    image: {TAG}\n' for s in d.active_services().values() if s != d.EXTRACTOR))
        (self.root / d.OVERLAY).write_text('TEST')
        self.images = dict.fromkeys(d.active_names(), NEW) | {d.EXTRACTOR: EXT}
        self.runtime = self.fleet(self.images, 'verified')
        self.record, _ = self.snapshot(TAG, COMMIT, self.images)
        self.record['previous_image_id'] = OLD
        cli.publish(self.record, {'image_id': OLD})
        self.built = {TAG: {'Id': NEW, 'Config': {'Labels': cli.labels(BUNDLE, COMMIT)}},
                      'dokimasia:extractor': {'Id': EXT}}
        self.enterContext(patch.multiple(cli, revision=lambda: COMMIT, manifest_at=lambda _: BUNDLE,
            build_manifest=lambda _: BUNDLE, image=self.built.__getitem__, observed_record=self.snapshot,
            compose_images=lambda: dict.fromkeys(d.active_units(), TAG) | {d.EXTRACTOR: 'dokimasia:extractor'}))
        self.enterContext(patch.object(d, 'observe', side_effect=lambda: self.runtime))
        self.enterContext(patch.object(d, 'config_proof', return_value='ok'))
        self.enterContext(patch.object(d, 'mounted_config_proof', return_value='ok'))
        self.up = self.enterContext(patch.object(cli, 'up', side_effect=self.cutover))
        self.phase = self.enterContext(patch.object(cli, 'review_v4_phase', return_value='pre-017'))

    def fleet(self, images, generation):
        return {u: {'Id': u + generation, 'Image': image,
                    'State': {'StartedAt': '2026-01-01T00:00:00Z', 'Running': True, 'Health': {'Status': 'healthy'}},
                    'Config': {'Env': ['DOKIMASIA_ATTACHMENT_EXTRACTION=1']}, 'RestartCount': 0}
                for u, image in images.items()}

    def cutover(self, images, *, restoring=False):
        self.runtime.update(self.fleet(images, 'recreated'))

    def snapshot(self, tag, commit, images, **kwargs):
        self.assertEqual({u: m['Image'] for u, m in self.runtime.items()}, images)
        return dict(at=123, tag=tag, commit=commit, image_id=images['ops'], mode='move',
                    configs=dict.fromkeys(d.active_daemons(), 'ok'), compose=d.compose_proof(),
                    units={k: d.identity(v) for k, v in self.runtime.items()}), {}

    def test_matching_runtime_is_noop(self):
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        cli.deploy(TAG)
        self.up.assert_not_called()
        self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)

    def test_mismatched_manifest_refuses_before_mutations(self):
        old = self.compose.read_bytes()
        self.built[TAG]['Config']['Labels']['org.dokimasia.manifest.daemon'] = 'wrong'
        with self.assertRaisesRegex(ValueError, 'label mismatch'):
            cli.deploy(TAG)
        self.up.assert_not_called()
        self.assertEqual(self.compose.read_bytes(), old)
        self.assertEqual(d.read_record(), self.record)

    def test_one_command_repairs_old_fleet_without_rewriting_history(self):
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        self.runtime = self.fleet(dict.fromkeys(d.active_names(), OLD) | {d.EXTRACTOR: EXT}, 'drift')
        self.assertTrue(d.differences(d.read_record(), self.runtime))
        cli.deploy(TAG)
        self.up.assert_called_once()
        self.assertEqual(d.differences(d.read_record(), self.runtime), [])
        self.assertTrue((self.root / 'deployed-history.jsonl').read_bytes().startswith(history))
        self.assertEqual(d.previous_image(d.read_record()), OLD)

    def test_missing_poll_restores_images_without_writing_records(self):
        old_runtime = dict.fromkeys(d.active_names(), OLD) | {d.EXTRACTOR: EXT}
        self.runtime = self.fleet(old_runtime, 'drift')
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        with patch.object(cli, 'observed_record', side_effect=TimeoutError('no move poll')):
            with self.assertRaisesRegex(RuntimeError, 'restored'):
                cli.deploy(TAG)
        self.assertEqual({u: m['Image'] for u, m in self.runtime.items()}, old_runtime)
        self.assertEqual(d.read_record(), self.record)
        self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)


    def test_missing_poll_after_017_or_unreadable_schema_holds_candidate_runtime(self):
        for phase in ('post-017', 'unknown'):
            with self.subTest(phase=phase):
                self.runtime = self.fleet(dict.fromkeys(d.active_names(), OLD) | {d.EXTRACTOR: EXT}, 'old')
                self.phase.return_value = phase
                self.phase.side_effect = OSError('TEST PG unavailable') if phase == 'unknown' else None
                self.up.reset_mock()
                history = (self.root / 'deployed-history.jsonl').read_bytes()
                with patch.object(cli, 'observed_record', side_effect=TimeoutError('no move poll')):
                    with self.assertRaisesRegex(RuntimeError, phase + r'\); no automatic restore'):
                        cli.deploy(TAG)
                self.up.assert_called_once()
                self.assertEqual({u: m['Image'] for u, m in self.runtime.items()}, self.images)
                self.assertEqual(d.read_record(), self.record)
                self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)

    def test_review_v3_portal_starts_only_after_new_daemon_polls(self):
        from unittest.mock import call
        old_commit = 'b' * 40
        old_runtime = dict.fromkeys(d.active_names(), OLD) | {d.EXTRACTOR: EXT}
        self.runtime = self.fleet(old_runtime, 'old')
        cli.publish(self.snapshot(TAG, old_commit, old_runtime)[0])
        v3 = {'components': {'daemon': {'sha': 'c' * 64, 'files': {cli.REVIEW_V3_MIGRATION: 'd' * 64}}}}
        self.built[TAG]['Config']['Labels'] = cli.labels(v3, COMMIT)
        rollout = []
        def wait(images):
            rollout.append(self.runtime['cards']['Image'])
            self.assertEqual({self.runtime[u]['Image'] for u in d.active_daemons()}, {NEW})
        with (patch.object(cli, 'manifest_at', side_effect=lambda rev: v3 if rev == COMMIT else BUNDLE),
              patch.object(cli, 'build_manifest', return_value=v3),
              patch.object(cli, 'wait_for_daemons', side_effect=wait)):
            cli.deploy(TAG)
        self.assertEqual(rollout, [OLD])
        self.assertEqual(self.up.call_args_list, [call({u: NEW for u in d.active_units() if u != 'cards'}),
                                                call({'cards': NEW})])


class ManifestArchiveTests(unittest.TestCase):
    @staticmethod
    def _has_commits(root: Path, *revs: str) -> bool:
        return all(
            cli.subprocess.run(
                ['git', 'cat-file', '-e', f'{rev}^{{commit}}'],
                cwd=root, stdout=cli.subprocess.DEVNULL, stderr=cli.subprocess.DEVNULL,
                check=False, timeout=10,
            ).returncode == 0
            for rev in revs
        )

    def test_w2_manifest_at_real_history_548ea56_equals_e114430_and_rejects_manifest_symlink(self):
        import io, tarfile
        from dokimasia.integrity import manifest_sha
        real_root = Path(__file__).resolve().parents[1]
        if self._has_commits(real_root, '548ea56', 'e114430', '188d0c3'):
            b_docs = cli.manifest_at('548ea56', root=real_root)
            b_prev = cli.manifest_at('e114430', root=real_root)
            self.assertEqual(b_docs, b_prev)
            self.assertEqual(manifest_sha(b_docs),
                             'a3485ff6412a2fc499c6bf8ef02ab0da5b8debb6b7521f823b711830349801cc')
            self.assertEqual(manifest_sha(cli.manifest_at('188d0c3', root=real_root)),
                             '76cef7115080a43bdf11726c337682f59ecc1ca3ce18f551964652a01cfaed8d')
        # Self-contained docs-only equality + code-change inequality check (works on squashed/CI/tarball repos too).
        import shutil
        raw_head = None
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            if (real_root / '.git').exists():
                raw_head = cli.subprocess.check_output(['git', 'archive', 'HEAD'], cwd=real_root, timeout=30)
                with tarfile.open(fileobj=io.BytesIO(raw_head)) as tf:
                    tf.extractall(repo, filter='data')
            else:
                for name in ('dokimasia', 'scripts', 'deploy'):
                    shutil.copytree(real_root / name, repo / name, ignore=shutil.ignore_patterns('__pycache__'))
                if (real_root / 'docs').is_dir():
                    shutil.copytree(real_root / 'docs', repo / 'docs')
            git = lambda *args: cli.subprocess.check_output(
                ['git', '-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
                 '-c', 'commit.gpgsign=false', *args],
                cwd=repo, stderr=cli.subprocess.DEVNULL, timeout=30,
            ).decode().strip()
            git('init')
            git('add', '-A')
            git('commit', '-m', 'base')
            if raw_head is None:
                raw_head = cli.subprocess.check_output(['git', 'archive', 'HEAD'], cwd=repo, timeout=30)
            rev_base = git('rev-parse', 'HEAD')
            (repo / 'docs').mkdir(exist_ok=True)
            (repo / 'docs' / '_manifest_test_note.md').write_text('docs-only change\n', encoding='utf-8')
            git('add', 'docs/_manifest_test_note.md')
            git('commit', '-m', 'docs only')
            rev_docs = git('rev-parse', 'HEAD')
            main_py = repo / 'dokimasia' / 'main.py'
            main_py.write_text(main_py.read_text(encoding='utf-8') + '\n# manifest test change\n', encoding='utf-8')
            git('add', 'dokimasia/main.py')
            git('commit', '-m', 'code change')
            rev_code = git('rev-parse', 'HEAD')
            b_base = cli.manifest_at(rev_base, root=repo)
            b_docs_tmp = cli.manifest_at(rev_docs, root=repo)
            b_code_tmp = cli.manifest_at(rev_code, root=repo)
            self.assertEqual(b_docs_tmp, b_base)
            self.assertEqual(manifest_sha(b_docs_tmp), manifest_sha(b_base))
            self.assertNotEqual(manifest_sha(b_code_tmp), manifest_sha(b_base))
        # A symlink at a manifest-relevant path must fail cleanly naming that path.
        buf = io.BytesIO()
        with tarfile.open(fileobj=io.BytesIO(raw_head)) as src, tarfile.open(fileobj=buf, mode='w') as dst:
            for member in src.getmembers():
                if member.name.lstrip('./') == 'dokimasia/main.py':
                    link = tarfile.TarInfo('dokimasia/main.py')
                    link.type = tarfile.SYMTYPE
                    link.linkname = '/etc/passwd'
                    dst.addfile(link)
                elif member.isreg():
                    dst.addfile(member, src.extractfile(member))
                else:
                    dst.addfile(member)
        real_check_output = cli.subprocess.check_output
        def fake_check_output(cmd, **kw):
            if cmd[:2] == ['git', 'archive']:
                return buf.getvalue()
            return real_check_output(cmd, **kw)
        with patch.object(cli.subprocess, 'check_output', side_effect=fake_check_output):
            with self.assertRaisesRegex(ValueError, r'dokimasia/main\.py'):
                cli.manifest_at('TEST-sym', root=real_root)


class WatchTests(unittest.TestCase):
    def test_mail_loss_before_017_uses_attested_previous_image(self):
        with tempfile.TemporaryDirectory() as path:
            failure = {'reason': 'copy_move_mismatch', 'mailbox': 'partner@example.com'}
            rc, restore, result, settings, _ = _tick(Path(path), {'partner': 100}, [failure])
            restore.assert_called_once_with('partner', FALLBACK)
            self.assertEqual((rc, result.get('rollback_phase'), settings['active']), (1, 'pre-017', {}))

    def test_mail_loss_after_017_keeps_runtime_policy_and_alarm_receipt(self):
        for phase in ('post-017', 'unknown'):
            with self.subTest(phase=phase), tempfile.TemporaryDirectory() as path:
                root = Path(path)
                failures = [{'reason': 'copy_move_mismatch', 'mailbox': u + '@example.com'}
                            for u in ('robin', 'partner')]
                sent = []

                def send(user, text, *, txn_key):
                    sent.append((user, text, txn_key))
                    return '$TEST'

                with patch('dokimasia.profile_actions.set_phase') as policy, \
                     patch('dokimasia.matrix_send.room_for', return_value='!TEST'), \
                     patch('dokimasia.matrix_send.credentials', return_value=('TEST', 'TEST')), \
                     patch('dokimasia.matrix_send.homeserver', return_value='http://TEST.invalid'), \
                     patch('dokimasia.matrix_send._request', side_effect=lambda *a, **kw:
                           (200, {'content': {'body': sent[0][1]}})):
                    rc, restore, result, settings, _ = _tick(root, {'robin': 100, 'partner': 100},
                                                           failures, send=send, phase=phase)
                restore.assert_not_called()
                policy.assert_not_called()
                self.assertEqual(result.get('rollback'), {})
                self.assertEqual((rc, result.get('rollback_phase')), (1, phase))
                self.assertEqual(result.get('rollback_held'), ['partner', 'robin'])
                self.assertEqual(settings['active'], {'robin': 100, 'partner': 100})
                self.assertEqual(json.loads((root / 'RED.json').read_text()), result)
                self.assertIn('geen automatische rollback', sent[0][1])
                self.assertTrue(result['operator_alarm']['matched'])

    def test_drift_alert_deduplicates_and_all_four_tomls_are_unchanged(self):
        sent = []
        def send(*args, **kwargs):
            sent.append(kwargs['txn_key'])
            return '$TEST'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / (u + '-pg.toml') for u in w._active_users()]
            for path in paths:
                path.write_text('[actions]\nmode = "move"\n[folders]\nspam = "Junk"\n')
            hashes = lambda: [hashlib.sha256(p.read_bytes()).hexdigest() for p in paths]
            before = hashes()
            drift = [{'unit': 'daemon-robin', 'reason': 'image_id_drift'}]
            with patch.object(w, 'CONFIG', root), patch.object(w, 'report_drift', wraps=w.report_drift) as report:
                for _ in range(2):
                    rc, rb, latest, _, _ = _tick(root, dict.fromkeys(w._active_users(), 100), [], drift=drift, send=send)
                    self.assertEqual(rc, 1)
                    rb.assert_not_called()
                self.assertEqual(report.call_count, 2)
            self.assertEqual(before, hashes())
            self.assertEqual(latest['drift_alarm']['event_id'], '$TEST')
            self.assertEqual(len(sent), 1)


class ApplyConfigTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.multiple(d, ROOT=self.root, CONFIG=self.root, RUN=self.root))
        self.compose = self.root / d.BASE
        self.compose.parent.mkdir(parents=True, exist_ok=True)
        (self.root / d.OVERLAY).parent.mkdir(parents=True, exist_ok=True)
        self.compose.write_text(
            'services:\n' + ''.join(f'  {s}:\n    image: {TAG}\n' for s in d.active_services().values() if s != d.EXTRACTOR)
        )
        (self.root / d.OVERLAY).write_text('TEST')
        self.images = dict.fromkeys(d.active_names(), NEW) | {d.EXTRACTOR: EXT}
        self.inst_sha = 'a' * 64
        self.mounted_inst_sha = {u: self.inst_sha for u in d.active_units()}
        self.host_configs = dict.fromkeys(d.active_daemons(), 'ok')
        self.mounted_configs = dict.fromkeys(d.active_daemons(), 'ok')
        self.runtime = self.fleet(self.images, 'verified')
        self.record, _ = self.snapshot(TAG, COMMIT, self.images, origin='deploy')
        self.record['previous_image_id'] = OLD
        cli.publish(self.record, {'image_id': OLD})
        self.built = {
            TAG: {'Id': NEW, 'Config': {'Labels': cli.labels(BUNDLE, COMMIT)}},
            'dokimasia:extractor': {'Id': EXT},
        }
        self.enterContext(patch.multiple(
            cli,
            image=self.built.__getitem__,
            observed_record=self.snapshot,
            compose_images=lambda: dict.fromkeys(d.active_units(), TAG) | {d.EXTRACTOR: 'dokimasia:extractor'},
            _mounted_instance_matches=self._mounted_instance_matches,
        ))
        self.enterContext(patch.object(d, 'observe', side_effect=lambda: self.runtime))
        self.enterContext(patch.object(d, 'instance_config_proof', side_effect=lambda: self.inst_sha))
        self.enterContext(patch.object(d, 'container_instance_proof', side_effect=lambda u, item: self.inst_sha))
        self.enterContext(patch.object(d, 'config_proof', side_effect=lambda u, item: self.host_configs[u]))
        self.enterContext(patch.object(d, 'mounted_config_proof', side_effect=self._mounted_config_proof))
        self.up = self.enterContext(patch.object(cli, 'up', side_effect=self.cutover))

    def fleet(self, images, generation):
        return {
            u: {
                'Id': u + generation,
                'Image': image,
                'State': {'StartedAt': '2026-01-01T00:00:00Z', 'Running': True, 'Health': {'Status': 'healthy'}},
                'Config': {'Env': ['DOKIMASIA_ATTACHMENT_EXTRACTION=1', 'DOKIMASIA_INSTANCE_CONFIG=/config/instance.toml']},
                'RestartCount': 0,
            }
            for u, image in images.items()
        }

    def _mounted_instance_matches(self, unit, item, expected_digest):
        return self.mounted_inst_sha.get(unit) == expected_digest

    def _mounted_config_proof(self, unit, item):
        if self.mounted_configs[unit] != self.host_configs[unit]:
            raise ValueError('mounted TOML bytes differ')
        return self.mounted_configs[unit]

    def cutover(self, images, *, restoring=False, force_recreate=False):
        self.runtime.update(self.fleet(images, 'recreated'))
        for u in images:
            if u in d.active_daemons():
                self.mounted_configs[u] = self.host_configs[u]
            if u in d.active_units():
                self.mounted_inst_sha[u] = self.inst_sha

    def snapshot(self, tag, commit, images, *, wait=False, origin='deploy'):
        self.assertEqual({u: m['Image'] for u, m in self.runtime.items()}, images)
        rec = dict(
            at=123, tag=tag, commit=commit, image_id=images['ops'], mode='move',
            configs=dict(self.mounted_configs), compose=d.compose_proof(),
            units={k: d.identity(v) for k, v in self.runtime.items()},
            origin=origin,
        )
        if self.inst_sha:
            rec['instance_config'] = self.inst_sha
        return rec, {}

    def test_apply_config_noop_when_nothing_changed(self):
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        res = cli.apply_config()
        self.assertTrue(res['noop'])
        self.up.assert_not_called()
        self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)

    def test_apply_config_inplace_instance_toml_updates_record_without_restarts(self):
        self.inst_sha = 'b' * 64
        for u in d.active_units():
            self.mounted_inst_sha[u] = self.inst_sha  # inode preserved by in-place edit
        res = cli.apply_config()
        self.assertTrue(res['applied'])
        self.assertTrue(res['instance_config_changed'])
        self.assertEqual(res['configs_changed'], [])
        self.assertEqual(res['recreated'], [])
        self.up.assert_not_called()
        rec = d.read_record()
        self.assertEqual(rec['instance_config'], self.inst_sha)
        self.assertEqual(rec['origin'], 'apply-config')
        self.assertEqual(d.previous_image(rec), OLD)

    def test_apply_config_detached_instance_inode_recreates_affected_units(self):
        self.inst_sha = 'c' * 64
        # Containers still see the old inode ('a'*64) after an atomic rename on host
        res = cli.apply_config()
        self.assertTrue(res['applied'])
        self.assertEqual(res['recreated'], sorted(d.active_units()))
        self.up.assert_called_once_with({u: NEW for u in sorted(d.active_units())}, force_recreate=True)
        self.assertEqual(d.read_record()['instance_config'], self.inst_sha)

    def test_apply_config_single_daemon_toml_recreates_only_that_daemon(self):
        self.host_configs['daemon-robin'] = 'new-robin-hash'
        # Simulate atomic rename (mounted still has 'ok', host has 'new-robin-hash')
        res = cli.apply_config()
        self.assertTrue(res['applied'])
        self.assertEqual(res['configs_changed'], ['daemon-robin'])
        self.assertEqual(res['recreated'], ['daemon-robin'])
        self.up.assert_called_once_with({'daemon-robin': NEW}, force_recreate=True)
        self.assertEqual(d.read_record()['configs']['daemon-robin'], 'new-robin-hash')
        self.assertEqual(d.read_record()['units']['daemon-partner']['container_id'], 'daemon-partnerverified')

    def test_apply_config_dry_run_does_not_mutate(self):
        self.host_configs['daemon-robin'] = 'new-robin-hash'
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        res = cli.apply_config(dry_run=True)
        self.assertTrue(res['dry_run'])
        self.assertEqual(res['would_recreate'], ['daemon-robin'])
        self.up.assert_not_called()
        self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)

    def test_apply_config_restart_daemons_recreates_all_daemons(self):
        self.inst_sha = 'd' * 64
        for u in d.active_units():
            self.mounted_inst_sha[u] = self.inst_sha
        res = cli.apply_config(restart_daemons=True)
        self.assertEqual(res['recreated'], sorted(d.active_daemons()))
        self.up.assert_called_once_with({u: NEW for u in sorted(d.active_daemons())}, force_recreate=True)

    def test_apply_config_refuses_non_config_drift_and_invalid_config(self):
        # Image drift refused
        self.runtime['ops']['Image'] = OLD
        with self.assertRaisesRegex(ValueError, 'running image drift'):
            cli.apply_config()
        self.runtime['ops']['Image'] = NEW

        # Compose drift refused
        self.compose.write_text(self.compose.read_text() + '# drift\n')
        with self.assertRaisesRegex(ValueError, 'compose declaration drifted'):
            cli.apply_config()
        self.compose.write_text(
            'services:\n' + ''.join(f'  {s}:\n    image: {TAG}\n' for s in d.active_services().values() if s != d.EXTRACTOR)
        )

        # Unexpected container_id drift refused
        self.runtime['cards']['Id'] = 'cards-rogue'
        with self.assertRaisesRegex(ValueError, 'non-config drift'):
            cli.apply_config()
        self.runtime['cards']['Id'] = 'cardsverified'

        # Invalid instance.toml refused fail-closed before touching containers
        with patch.object(d, 'instance_config_proof', side_effect=ValueError('inline secret key forbidden')):
            with self.assertRaisesRegex(ValueError, 'inline secret key forbidden'):
                cli.apply_config()
        self.up.assert_not_called()

    def test_apply_config_refuses_missing_instance_toml_when_attested(self):
        history = (self.root / 'deployed-history.jsonl').read_bytes()
        self.inst_sha = None
        with self.assertRaisesRegex(ValueError, 'instance.toml missing'):
            cli.apply_config()
        self.up.assert_not_called()
        self.assertEqual(d.read_record()['instance_config'], 'a' * 64)
        self.assertEqual((self.root / 'deployed-history.jsonl').read_bytes(), history)

    def test_apply_config_refuses_midflight_toml_or_identity_change(self):
        # 1. Mid-flight *-pg.toml edit after initial host_configs snapshot (TOCTOU)
        self.host_configs['daemon-robin'] = 'v2-hash'
        orig_snapshot = self.snapshot

        def mutating_snapshot(tag, commit, images, **kwargs):
            self.host_configs['daemon-partner'] = 'concurrent-edit-hash'
            self.mounted_configs['daemon-partner'] = 'concurrent-edit-hash'
            return orig_snapshot(tag, commit, images, **kwargs)

        with patch.object(cli, 'observed_record', side_effect=mutating_snapshot):
            with self.assertRaisesRegex(ValueError, 'changed during apply-config'):
                cli.apply_config()
        self.assertEqual(d.read_record()['configs']['daemon-partner'], 'ok')

        # 2. Mid-flight container identity swap between observed_record() and final observe()
        self.runtime = self.fleet(self.images, 'verified')
        self.host_configs['daemon-partner'] = 'ok'
        self.mounted_configs['daemon-partner'] = 'ok'
        self.host_configs['daemon-robin'] = 'v3-hash'
        self.mounted_configs['daemon-robin'] = 'ok'
        self.up.reset_mock()

        def identity_drift_snapshot(tag, commit, images, **kwargs):
            rec, polls = orig_snapshot(tag, commit, images, **kwargs)
            self.runtime['cards']['Id'] = 'cards-swapped-midflight'
            return rec, polls

        with patch.object(cli, 'observed_record', side_effect=identity_drift_snapshot):
            with self.assertRaisesRegex(ValueError, 'changed during apply-config'):
                cli.apply_config()
        self.assertNotEqual(d.read_record()['configs']['daemon-robin'], 'v3-hash')

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
