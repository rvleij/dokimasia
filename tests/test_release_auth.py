"""Offline, synthetic release authorization tests; no Docker, mail or databases."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dokimasia import release_auth as r

A = 'sha256:' + 'a' * 64
B = 'sha256:' + 'b' * 64
C = 'sha256:' + 'c' * 64


def container(image=A, token='1'):
    return {'Id': token * 64, 'Image': image, 'State': {'StartedAt': 'TEST-start', 'Running': True, 'Health': {'Status': 'healthy'}}, 'RestartCount': 0}


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.history = self.root / 'history.jsonl'
        self.history.touch()
        self.evidence = self.root / 'tests.json'
        self.evidence.write_text('{"TEST": "green"}')
        self.live = {u: container() for u in r._active_users()}
        self.plan = {'old_image': A, 'new_image': B, 'commit': 'd' * 40,
                     'tag': 'dokimasia:deploy-20261117-ddddddd',
                     'identities': {u: r.identity(c) for u, c in self.live.items()},
                     'preconditions': {'tests_green': True, 'built_by_task': 't_44569a7d', 'single_owner': True},
                     'evidence': str(self.evidence), 'owner': 'TEST', 'lock': str(self.root / 'watch.lock')}

    def inspect(self, user):
        return copy.deepcopy(self.live[user])

    def grant(self):
        return r.authorize(self.history, A, self.plan, self.inspect)

    def deploy(self, user, plan):
        self.live[user] = container(plan['new_image'], '2' if plan['new_image'] == B else '3')

    def apply(self, user='robin'):
        return r.apply(self.history, A, user, self.inspect, self.deploy, lambda *a: {'TEST': 'healthy mode=move'})


    def test_next_task_can_authorize_without_falsifying_builder(self):
        self.plan['preconditions']['built_by_task'] = 't_3f48d013'
        self.grant()
        self.apply()
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], B)

    def test_invalid_builder_or_relaxed_preconditions_are_rejected(self):
        for value in ('', 't_invalid', None, True):
            self.plan['preconditions']['built_by_task'] = value
            with self.assertRaises(ValueError): self.grant()
        self.plan['preconditions']['built_by_task'] = 't_3f48d013'
        self.plan['preconditions']['single_owner'] = False
        with self.assertRaises(ValueError): self.grant()

    def test_historical_replay_does_not_drive_supervisor(self):
        import os
        from tests.test_deploy_watch import _tick
        self.grant()
        self.apply()
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], B)
        for path in (self.history, self.root / 'missing'):
            with patch.dict(os.environ, {'DOKIMASIA_RELEASE_HISTORY': str(path)}):
                rc, rb, result, _, _ = _tick(self.root, {'robin': 100}, [], legacy=A)
                self.assertEqual(rc, 0)
                self.assertEqual(result['failures'], [])
                rb.assert_not_called()

    def test_no_authorization_unknown_image_stays_red(self):
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], A)
        self.assertNotEqual(r.replay(self.history, A)['expected']['robin'], B)
        with self.assertRaisesRegex(ValueError, 'unknown or exhausted'):
            self.apply()

    def test_preview_A_cutover_B_authorize_refuses(self):
        self.live['robin'] = container(C, '3')
        with self.assertRaisesRegex(ValueError, 'live-identity-changed'):
            self.grant()
        self.assertEqual(self.history.read_bytes(), b'')

    def test_grant_A_cutover_B_apply_refuses(self):
        self.grant()
        before = self.history.read_bytes()
        self.live['robin'] = container(C, '3')
        with patch.object(self, 'deploy', side_effect=AssertionError('must not deploy')):
            with self.assertRaisesRegex(ValueError, 'live-identity-changed'):
                self.apply()
        self.assertEqual(self.history.read_bytes(), before)

    def test_authorized_cutover_consumed_once_only_new_valid(self):
        self.grant()
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], A)
        self.apply()
        state = r.replay(self.history, A)
        self.assertEqual(state['expected']['robin'], B)
        self.assertNotEqual(state['expected']['robin'], A)
        with self.assertRaisesRegex(ValueError, 'exhausted'):
            self.apply()
        self.assertEqual(len(r.replay(self.history, A)['events']), 2)

    def test_all_four_exhaust_then_next_release_needs_new_grant(self):
        self.grant()
        for user in r._active_users():
            self.apply(user)
        self.assertEqual(set(r.replay(self.history, A)['expected'].values()), {B})
        with self.assertRaisesRegex(ValueError, 'exhausted'):
            self.apply('child2')
        self.plan.update(old_image=B, new_image=C, identities={u: r.identity(c) for u, c in self.live.items()})
        self.grant()
        self.apply()
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], C)

    def test_missing_journal_fails_closed(self):
        with self.assertRaises(FileNotFoundError):
            r.replay(self.root / 'missing', A)

    def test_unreadable_journal_fails_closed(self):
        with patch.object(Path, 'read_bytes', side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                r.replay(self.history, A)

    def test_truncated_journal_fails_closed(self):
        self.history.write_bytes(b'{"kind": "grant"}')
        with self.assertRaises(ValueError):
            r.replay(self.history, A)

    def test_new_image_verification_failure_never_consumes(self):
        self.grant()
        with self.assertRaises(RuntimeError):
            r.apply(self.history, A, 'robin', self.inspect, self.deploy,
                    lambda *a: (_ for _ in ()).throw(RuntimeError('unhealthy')))
        self.assertEqual(r.replay(self.history, A)['expected']['robin'], A)

    def test_replacement_during_evidence_refuses(self):
        self.grant()
        def verify(*args):
            self.live['robin'] = container(B, '3')
        with self.assertRaisesRegex(ValueError, 'live-identity-changed'):
            r.apply(self.history, A, 'robin', self.inspect, self.deploy, verify)
        self.assertEqual(r.replay(self.history, A)['consumed'], set())

    def test_preconditions_and_full_ids_required(self):
        for key, value in [('new_image', 'sha256:bcf4c43f'), ('preconditions', {}), ('commit', 'ddddddd')]:
            plan = dict(self.plan, **{key: value})
            with self.assertRaises(ValueError):
                r.authorize(self.history, A, plan, self.inspect)

    def test_health_loss_during_evidence_never_consumes(self):
        for field in ('running', 'healthy', 'restarted'):
            with self.subTest(field=field):
                self.history.write_bytes(b'')  # TEST-owned fixture, not a live journal
                self.live = {u: container() for u in r._active_users()}
                self.grant()
                def verify(*args):
                    if field == 'running':
                        self.live['robin']['State']['Running'] = False
                    elif field == 'healthy':
                        self.live['robin']['State']['Health']['Status'] = 'unhealthy'
                    else:
                        self.live['robin']['RestartCount'] = 1
                with self.assertRaisesRegex(ValueError, 'no longer healthy'):
                    r.apply(self.history, A, 'robin', self.inspect, self.deploy, verify)
                self.assertEqual(r.replay(self.history, A)['consumed'], set())

    def test_default_lock_matches_supervisor(self):
        import importlib.util
        import os
        import sys
        from tests.test_deploy_watch import w
        p = Path(__file__).resolve().parents[1] / 'scripts/dokimasia-release.py'
        spec = importlib.util.spec_from_file_location('release_cli', p)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        self.assertEqual(module.RUN, w.RUN)

    def test_second_grant_before_exhaustion_refused(self):
        self.grant()
        with self.assertRaisesRegex(ValueError, 'pending'):
            self.grant()

    def test_journal_is_append_only(self):
        self.grant()
        prefix = self.history.read_bytes()
        self.apply()
        self.assertTrue(self.history.read_bytes().startswith(prefix))
        events = [json.loads(s) for s in self.history.read_text().splitlines()]
        self.assertEqual([e['kind'] for e in events], ['grant', 'consume'])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
