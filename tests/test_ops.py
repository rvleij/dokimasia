"""Offline scheduler contract tests; no live configs, PG, IMAP or Matrix."""
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dokimasia import ops


class OpsTests(unittest.TestCase):
    def test_existing_cadences_and_routing(self):
        jobs = ops.jobs()
        self.assertEqual(set(jobs), {'telemetry-cleanup','health','baseline-relation','tactic-learn','public-intel-sync','weekly-calibration','deploy-watch','digest',
                                     'decision-notices-robin','decision-notices-partner'})
        self.assertEqual(jobs['health']['interval'], 600)
        self.assertEqual(jobs['baseline-relation']['interval'], 300)
        self.assertEqual(jobs['tactic-learn']['interval'], 900)
        self.assertEqual(jobs['public-intel-sync']['interval'], 21600)
        self.assertEqual(jobs['weekly-calibration']['interval'], 604800)

        for recipient in ('robin', 'partner'):
            spec = jobs['decision-notices-'+recipient]
            self.assertEqual(spec['interval'], 60)
            self.assertEqual(spec['command'][1:],
                             ['-m', 'dokimasia.decision_notices', '--recipient', recipient])

    def test_digest_and_flush_share_schema_serialization(self):
        serialized = ('digest', 'decision-notices-robin', 'decision-notices-partner')
        for job in serialized:
            for active in serialized:
                self.assertTrue(ops.ledger_busy(job, {active: object()}))
            self.assertFalse(ops.ledger_busy(job, {'baseline-relation': object()}))
            self.assertFalse(ops.ledger_busy(job, {}))
        self.assertFalse(ops.ledger_busy('health', {'digest': object()}))

    def test_interval_success_and_retry(self):
        spec = {'interval':60}
        self.assertFalse(ops.due('decision-notices-robin', spec, {'success_at':100}, 159))
        self.assertTrue(ops.due('decision-notices-robin', spec, {'success_at':100}, 160))
        self.assertFalse(ops.due('decision-notices-robin', spec, {'retry_at':200}, 199))

    def test_hourly_restart_catchup_in_worker_jobs(self):
        from dokimasia import worker_jobs
        spec = {'interval': 3600}
        self.assertFalse(worker_jobs.job_due('baseline', spec, {'slot': 2}, 7201))
        self.assertTrue(worker_jobs.job_due('baseline', spec, {'slot': 1}, 7201))

    def test_digest_amsterdam_daily(self):
        now = dt.datetime(2026,11,17,7,0,tzinfo=dt.timezone.utc).timestamp()
        self.assertTrue(ops.due('digest',{}, {}, now))
        self.assertFalse(ops.due('digest',{}, {'day':'2026-11-17'}, now))
        self.assertFalse(ops.due('digest',{}, {}, now-1))

    def test_weekly_calibration_monday_0815_amsterdam_and_outbox(self):
        # 2026-11-30 is Monday; 08:15 CET == 07:15 UTC (ISO week 2026-W49)
        mon_0815 = dt.datetime(2026, 11, 30, 7, 15, tzinfo=dt.timezone.utc).timestamp()
        mon_0814 = dt.datetime(2026, 11, 30, 7, 14, tzinfo=dt.timezone.utc).timestamp()
        tue_0900 = dt.datetime(2026, 12, 1, 8, 0, tzinfo=dt.timezone.utc).timestamp()
        self.assertTrue(ops.due('weekly-calibration', {}, {}, mon_0815))
        self.assertFalse(ops.due('weekly-calibration', {}, {'week': '2026-W49'}, mon_0815))
        self.assertFalse(ops.due('weekly-calibration', {}, {}, mon_0814))
        self.assertFalse(ops.due('weekly-calibration', {}, {}, tue_0900))

        summary = (
            '📊 **Dokimasia Weekoverzicht — week 2026-W49**\n'
            'Gezin (7d): 12 mails · safe 10 · review 2\n'
            'Besluiten (7d): nog geen menselijke beoordelingen\n'
            'Open: https://dokimasia.example.com/'
        )
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops, 'STATE', Path(tmp)):
            with patch('dokimasia.matrix_send.send_to', side_effect=RuntimeError('offline')):
                with self.assertRaises(RuntimeError):
                    ops.finish_weekly_calibration(summary, mon_0815)
            with patch('dokimasia.matrix_send.send_to', return_value='$wk1') as send:
                self.assertEqual(ops.finish_weekly_calibration('changed', mon_0815 + 60), '2026-W49')
                send.assert_called_once_with('robin', summary, txn_key='weekly-calibration:robin:2026-W49')

        # Privacy guard rejects leaked email or IBAN
        bad = summary.replace('safe 10', 'van bob@example.org')
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops, 'STATE', Path(tmp)):
            with patch('dokimasia.matrix_send.send_to') as send:
                with self.assertRaisesRegex(ValueError, 'privacy-safe'):
                    ops.finish_weekly_calibration(bad, mon_0815)
                send.assert_not_called()

    def test_digest_retries_original_outbox_same_key(self):
        summary = '📬 **Dokimasia — 1 mails in 24 uur**\nsafe: 1\nOpen: https://dokimasia.example.com/'
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops, 'STATE', Path(tmp)):
            with patch('dokimasia.matrix_send.send_to', side_effect=RuntimeError('offline')):
                with self.assertRaises(RuntimeError): ops.finish_digest(summary, 1794900000)
            stored = json.loads((Path(tmp)/'digest-outbox.json').read_text())
            with patch('dokimasia.matrix_send.send_to', return_value='TEST-only') as send:
                self.assertEqual(ops.finish_digest('changed', 1794901000), stored['day'])
                send.assert_called_once_with('robin',summary,txn_key='digest:robin:'+stored['day'])

    def test_legacy_digest_with_payment_details_is_preserved_but_not_sent(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops, 'STATE', Path(tmp)):
            old = Path(tmp)/'digest-outbox.json'
            old.write_text(json.dumps({'day':'2026-11-18', 'text':'factuur € 20,05 NL00TEST0123456789'}))
            before = old.read_bytes()
            with patch('dokimasia.matrix_send.send_to', return_value='$fixture') as send:
                with self.assertRaisesRegex(ValueError, 'privacy-safe'):
                    ops.finish_digest('replacement', 1794901000)
                send.assert_not_called()
            self.assertEqual(old.read_bytes(), before)

    def test_health_stale_or_failed_is_red(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(ops,'STATE',Path(tmp)), patch('time.time',return_value=100):
            path = Path(tmp)/'scheduler.json'
            state = {'heartbeat':100,'jobs':{n:{'returncode':0} for n in ops.jobs()}}
            ops.atomic(path,state)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(ops.healthcheck(),0)
            state['jobs']['decision-notices-robin']['returncode']=1
            ops.atomic(path,state)
            self.assertEqual(ops.healthcheck(),1)
            state['jobs']['decision-notices-robin']['returncode']=0
            state['heartbeat']=0
            ops.atomic(path,state)
            self.assertEqual(ops.healthcheck(),1)

    def test_trap1_release_reset_and_locked_health_backoff(self):
        # Outside a deployment lock, health failure keeps the 600s backoff.
        self.assertEqual(ops.retry_delay('health', locked=False), 600)
        # During a locked cutover, transient health failure retries in 15s (not 600s).
        self.assertEqual(ops.retry_delay('health', locked=True), 15)
        self.assertEqual(ops.retry_delay('digest', locked=True), 60)

        # Booting ops on a new baked manifest clears prior image's stale health backoff.
        state = {'baked_manifest_sha': 'a'*64, 'jobs': {'health': {'returncode': 1, 'retry_at': 999999, 'success_at': 100}}}
        self.assertFalse(ops.reset_stale_health_on_release(state, 'a'*64))
        self.assertEqual(state['jobs']['health']['returncode'], 1)
        self.assertTrue(ops.reset_stale_health_on_release(state, 'b'*64))
        self.assertEqual(state['baked_manifest_sha'], 'b'*64)
        self.assertNotIn('returncode', state['jobs']['health'])
        self.assertEqual(state['jobs']['health']['retry_at'], 0)
        self.assertEqual(state['jobs']['health']['success_at'], 0)

    @staticmethod
    def _missing_ops_env_mounts(compose_text: str) -> list[str]:
        """Stdlib-only check: every service env_file in Compose must be mounted :ro in ops.volumes."""
        in_services = False
        service = None
        section = None
        env_files: set[str] = set()
        ops_ro_mounts: set[str] = set()
        for raw in compose_text.splitlines():
            line = raw.split('#', 1)[0].rstrip()
            if not line.strip():
                continue
            indent = len(line) - len(line.lstrip(' '))
            stripped = line.strip()
            if indent == 0:
                in_services = stripped == 'services:'
                service = None
                section = None
                continue
            if not in_services:
                continue
            if indent == 2 and stripped.endswith(':'):
                service = stripped[:-1].strip()
                section = None
                continue
            if indent == 4 and stripped.endswith(':'):
                section = stripped[:-1].strip()
                continue
            if indent >= 6 and stripped.startswith('- '):
                item = stripped[2:].strip().strip('"\'')
                if section == 'env_file':
                    env_files.add(item)
                elif service == 'ops' and section == 'volumes':
                    parts = item.split(':')
                    if len(parts) == 3 and parts[0] == parts[1] and parts[2] == 'ro':
                        ops_ro_mounts.add(parts[0])
        return sorted(env_files - ops_ro_mounts)

    def test_ops_mounts_every_service_env_file_read_only(self):
        """B4: ops rollback `docker compose up` parses every service env_file; missing mounts break rollback."""
        synthetic = (
            "services:\n"
            "  primary:\n"
            "    env_file:\n"
            "      - /etc/dokimasia/secrets/dokimasia.env\n"
            "      - /etc/dokimasia/secrets/virustotal.env\n"
            "  ops:\n"
            "    volumes:\n"
            "      - /etc/dokimasia/secrets/dokimasia.env:/etc/dokimasia/secrets/dokimasia.env:ro\n"
            "      - /etc/dokimasia/secrets/virustotal.env:/etc/dokimasia/secrets/virustotal.env:ro\n"
        )
        self.assertEqual(self._missing_ops_env_mounts(synthetic), [])
        # Negative guard: adding an env_file without an ops :ro mount must fail.
        broken = synthetic.replace(
            '      - /etc/dokimasia/secrets/virustotal.env\n',
            '      - /etc/dokimasia/secrets/virustotal.env\n'
            '      - /etc/dokimasia/secrets/dokimasia-unmounted-test.env\n',
            1,
        )
        self.assertEqual(
            self._missing_ops_env_mounts(broken),
            ['/etc/dokimasia/secrets/dokimasia-unmounted-test.env'],
        )
        private_compose = Path(__file__).resolve().parents[1] / 'deploy' / 'compose.yaml'
        if private_compose.is_file():
            self.assertEqual(self._missing_ops_env_mounts(private_compose.read_text()), [])

    def test_jobs_respects_per_recipient_notification_overrides(self):
        toml = """
[instance]
name = "Test"
timezone = "UTC"
language = "de"

[mailboxes.alice]
address = "alice@example.com"
config = "/tmp/alice.toml"
alert_recipient = "alice"
role = "operator"

[mailboxes.bob]
address = "bob@example.com"
config = "/tmp/bob.toml"
alert_recipient = "bob"
role = "member"

[notifications]
backend = "none"

[notifications.recipients.alice]
backends = ["ntfy"]

[notifications.ntfy]
base_url = "https://ntfy.example.com"
topic_prefix = "mg"
"""
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'instance.toml'
            p.write_text(toml)
            with patch.dict('os.environ', {'DOKIMASIA_INSTANCE_CONFIG': str(p)}):
                spec = ops.jobs()
        self.assertIn('decision-notices-alice', spec)
        self.assertNotIn('decision-notices-bob', spec)
        self.assertNotIn('decision-expiry', spec)

    def test_finish_digest_and_weekly_accept_german_and_pass_recipient(self):
        from unittest.mock import MagicMock, call
        de_digest = (
            "📬 **Dokimasia — 4 E-Mails in 24 Stunden**\n"
            "review: 1 · safe: 3\n"
            "Rechnungen: 1\n"
            "IBAN-Verifikationen: 2\n"
            "Open: https://dokimasia.example.com/"
        )
        de_weekly = (
            "📊 **Dokimasia Wochenbericht — Woche 2026-W49**\n"
            "E-Mails: 10 geprüft\n"
            "Open: https://dokimasia.example.com/"
        )
        fake_notifier = MagicMock()
        fake_notifier.send.return_value = '$ev1'
        with tempfile.TemporaryDirectory() as tmp:
            with (patch.object(ops, 'STATE', Path(tmp)),
                  patch('dokimasia.notify.get_notifier', return_value=fake_notifier) as get_n):
                ops.finish_digest(de_digest, 1796685199.0)
                ops.finish_weekly_calibration(de_weekly, 1796685199.0)
        self.assertEqual(get_n.call_args_list, [call(recipient='robin'), call(recipient='robin')])
        self.assertEqual(fake_notifier.send.call_count, 2)

    def test_health_rampup_and_deployment_lock_deferral(self):
        spec = {'interval': 600}
        # During boot rampup (default 60s), health is deferred even with no prior run.
        self.assertFalse(ops.due('health', spec, {}, 1030, boot_at=1000, locked=False))
        # Once rampup window elapses and lock is free, health runs immediately.
        self.assertTrue(ops.due('health', spec, {}, 1060, boot_at=1000, locked=False))
        # While deployment lock is held, health stays deferred even after rampup.
        self.assertFalse(ops.due('health', spec, {}, 1200, boot_at=1000, locked=True))
        # Env override tunes rampup cleanly.
        with patch.dict('os.environ', {'DOKIMASIA_HEALTH_RAMPUP_S': '15'}):
            self.assertFalse(ops.due('health', spec, {}, 1014, boot_at=1000, locked=False))
            self.assertTrue(ops.due('health', spec, {}, 1015, boot_at=1000, locked=False))
        # Non-health jobs still run normally during boot_at.
        self.assertTrue(ops.due('baseline-relation', {'interval': 300}, {}, 1005, boot_at=1000, locked=True))

    def test_auto_update_job_cadence_outbox_wakeup_and_healthcheck(self):
        import os
        self.assertNotIn('auto-update', ops.jobs())
        with patch.dict(os.environ, {
            'DOKIMASIA_AUTO_UPDATE': '1',
            'DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES': '30',
        }):
            jobs = ops.jobs()
            self.assertIn('auto-update', jobs)
            self.assertEqual(jobs['auto-update']['interval'], 1800)
            self.assertEqual(Path(jobs['auto-update']['command'][-1]).name, 'dokimasia-auto-update.py')

            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with patch.object(ops, 'STATE', root):
                    spec = {'interval': 1800}
                    self.assertFalse(ops.due('auto-update', spec, {'success_at': 100}, 110))

                    outbox = root / 'auto-update-notify-outbox.json'
                    outbox.write_text('{"version":1,"items":[{"text":"x"}]}', encoding='utf-8')
                    self.assertTrue(ops.due('auto-update', spec, {'success_at': 100}, 110))
                    # Retry backoff still gates outbox wakeup
                    self.assertFalse(ops.due('auto-update', spec, {'success_at': 100, 'retry_at': 200}, 110))
                    outbox.unlink()

                    # Unnested /state/ops layout also wakes up immediately
                    (root / 'ops').mkdir()
                    (root / 'ops' / 'auto-update-notify-outbox.json').write_text('{"version":1,"items":[{"text":"x"}]}', encoding='utf-8')
                    self.assertTrue(ops.due('auto-update', spec, {'success_at': 100}, 110))

                    # Non-zero auto-update job exit never fails container healthcheck
                    job_rows = {n: {'returncode': 0, 'finished_at': 1000.0} for n in jobs}
                    job_rows['auto-update'] = {'returncode': 1, 'finished_at': 1000.0}
                    (root / 'scheduler.json').write_text(json.dumps({
                        'heartbeat': 1005.0,
                        'jobs': job_rows,
                    }), encoding='utf-8')
                    with patch('time.time', return_value=1005.0):
                        self.assertEqual(ops.healthcheck(), 0)

    def test_pre_cutover_deploy_watch_failure_masked_and_retriggered_after_attestation(self):
        import os
        from dokimasia import deployed
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg_dir = root / 'cfg'
            cfg_dir.mkdir()
            dep = cfg_dir / 'deployed.json'
            dep.write_text('{"at": 1030.0}', encoding='utf-8')
            os.utime(dep, (1030.0, 1030.0))

            state_dir = root / 'state'
            state_dir.mkdir()
            all_jobs = {n: {'returncode': 0, 'finished_at': 1000.0} for n in ops.jobs()}
            # Pre-cutover deploy-watch failure (finished at 1000.0 < deployed_at 1030.0)
            all_jobs['deploy-watch'] = {
                'returncode': 1,
                'finished_at': 1000.0,
                'retry_at': 1300.0,
                'success_at': 700.0,
            }
            (state_dir / 'scheduler.json').write_text(json.dumps({
                'heartbeat': 1040.0,
                'jobs': all_jobs,
            }), encoding='utf-8')

            with patch.object(ops, 'STATE', state_dir), \
                 patch.object(deployed, 'CONFIG', cfg_dir), \
                 patch.object(ops, 'deployment_locked', return_value=False), \
                 patch('time.time', return_value=1045.0):
                # 1. Stale pre-cutover failure must NOT flip ops unhealthy after watch.lock clears.
                self.assertEqual(ops.healthcheck(), 0)
                # 2. Scheduler immediately re-runs deploy-watch once watch.lock is free.
                self.assertTrue(ops.due('deploy-watch', {'interval': 300}, all_jobs['deploy-watch'], 1045.0, locked=False))
                # 3. While watch.lock is still held, do not bypass retry_at.
                self.assertFalse(ops.due('deploy-watch', {'interval': 300}, all_jobs['deploy-watch'], 1045.0, locked=True))
                # 4. Post-deploy rc=75 lock deferral (deferred_at >= dep_at) respects 5s retry_at backoff.
                deferred_row = dict(all_jobs['deploy-watch'], deferred_at=1041.0, retry_at=1046.0)
                self.assertFalse(ops.due('deploy-watch', {'interval': 300}, deferred_row, 1045.0, locked=False))
                self.assertTrue(ops.due('deploy-watch', {'interval': 300}, deferred_row, 1046.0, locked=False))

                # 5. A failure AT or AFTER deployed.json attestation MUST still fail healthcheck (fail-closed).
                all_jobs['deploy-watch'] = {
                    'returncode': 1,
                    'finished_at': 1035.0,
                    'retry_at': 1335.0,
                }
                (state_dir / 'scheduler.json').write_text(json.dumps({
                    'heartbeat': 1040.0,
                    'jobs': all_jobs,
                }), encoding='utf-8')
                self.assertEqual(ops.healthcheck(), 1)
                self.assertFalse(ops.due('deploy-watch', {'interval': 300}, all_jobs['deploy-watch'], 1045.0, locked=False))

                # 6. A failure missing finished_at stays fail-closed (never masked).
                all_jobs['deploy-watch'] = {'returncode': 1}
                (state_dir / 'scheduler.json').write_text(json.dumps({
                    'heartbeat': 1040.0,
                    'jobs': all_jobs,
                }), encoding='utf-8')
                self.assertEqual(ops.healthcheck(), 1)

            # 7. Dual-mount (deployed.json + DOKIMASIA_ADMIN_PUB_DIR): healthcheck masks immediately
            # on deployed.json update, while due() waits until admin-deploy-watch.json reflects the
            # new deployed_at so deploy-watch never runs against a still-pre-cutover snapshot.
            from dokimasia import admin_controller as ac
            pub_dir = root / 'admin-pub'
            pub_dir.mkdir()
            pre_fail = {'returncode': 1, 'finished_at': 1000.0, 'retry_at': 1300.0, 'success_at': 700.0}
            all_jobs['deploy-watch'] = pre_fail
            (state_dir / 'scheduler.json').write_text(json.dumps({
                'heartbeat': 1040.0,
                'jobs': all_jobs,
            }), encoding='utf-8')
            ac.publish_snapshot(
                'admin-deploy-watch.json',
                {'deployed_at': 900.0, 'drift': [], 'mailboxes': {}},
                pub_dir=pub_dir,
                seq=1,
                ttl_s=600.0,
                now=1000.0,
            )
            with patch.object(ops, 'STATE', state_dir), \
                 patch.object(deployed, 'CONFIG', cfg_dir), \
                 patch.object(ops, 'deployment_locked', return_value=False), \
                 patch.dict('os.environ', {'DOKIMASIA_ADMIN_PUB_DIR': str(pub_dir)}), \
                 patch('time.time', return_value=1045.0):
                # Healthcheck already sees deployed.json at 1030.0 -> healthy
                self.assertEqual(ops.healthcheck(), 0)
                # due() sees admin-deploy-watch.json still at 900.0 -> waits for admin refresh
                self.assertFalse(ops.due('deploy-watch', {'interval': 300}, pre_fail, 1045.0, locked=False))
                # Once admin refreshes admin-deploy-watch.json with deployed_at=1030.0 -> runs immediately
                ac.publish_snapshot(
                    'admin-deploy-watch.json',
                    {'deployed_at': 1030.0, 'drift': [], 'mailboxes': {}},
                    pub_dir=pub_dir,
                    seq=2,
                    ttl_s=600.0,
                    now=1044.0,
                )
                self.assertTrue(ops.due('deploy-watch', {'interval': 300}, pre_fail, 1045.0, locked=False))

                # Without local deployed.json and with a stale admin snapshot -> fail-closed
                dep.unlink()
                ac.publish_snapshot(
                    'admin-deploy-watch.json',
                    {'deployed_at': 1030.0, 'drift': [], 'mailboxes': {}},
                    pub_dir=pub_dir,
                    seq=3,
                    ttl_s=10.0,
                    now=1000.0,
                )
                self.assertEqual(ops.healthcheck(), 1)
                self.assertFalse(ops.due('deploy-watch', {'interval': 300}, pre_fail, 1045.0, locked=False))


if __name__ == '__main__': unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
