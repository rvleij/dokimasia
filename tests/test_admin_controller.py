"""Tests for Compose Schema 2 unified admin controller, socketless snapshots, host upgrade bridge, and schema guard."""
from __future__ import annotations

import datetime as dt
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from dokimasia import admin_controller as ac
from dokimasia import admin_snapshots as asn
from dokimasia import auto_update as au
from dokimasia import cluster_status as cs
from dokimasia import deployed
from dokimasia import host_upgrade as hu
from dokimasia import instance as inst
from dokimasia import migrate as mig
from dokimasia import watchdog as wd

ROOT = Path(__file__).resolve().parents[1]
HAS_DOCKER_COMPOSE = shutil.which("docker") is not None


class ComposeActivationMatrixTests(unittest.TestCase):
    @unittest.skipUnless(HAS_DOCKER_COMPOSE, "docker CLI not available")
    def test_admin_activation_matrix_and_zero_socket_ordinary_services(self):
        combos = [
            ("default", ["docker", "compose", "config", "--format", "json"], False, None),
            ("operator", ["docker", "compose", "--profile", "operator", "config", "--format", "json"], True, "0"),
            (
                "apply",
                ["docker", "compose", "-f", "compose.yaml", "-f", "deploy/compose.auto-update.yaml", "config", "--format", "json"],
                True,
                "1",
            ),
            (
                "operator+apply",
                [
                    "docker", "compose", "--profile", "operator",
                    "-f", "compose.yaml", "-f", "deploy/compose.auto-update.yaml",
                    "config", "--format", "json",
                ],
                True,
                "1",
            ),
            (
                "attachments+operator+apply",
                [
                    "docker", "compose", "--profile", "attachments", "--profile", "operator",
                    "-f", "compose.yaml", "-f", "deploy/compose.auto-update.yaml",
                    "config", "--format", "json",
                ],
                True,
                "1",
            ),
        ]
        for label, cmd, want_admin, want_apply in combos:
            with self.subTest(mode=label):
                proc = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, check=True, timeout=30)
                svcs = json.loads(proc.stdout)["services"]
                self.assertEqual("admin" in svcs, want_admin)
                if want_admin:
                    self.assertEqual(
                        (svcs["admin"].get("environment") or {}).get("DOKIMASIA_ADMIN_APPLY_OVERLAY"),
                        want_apply,
                    )
                for svc_name, spec in svcs.items():
                    if svc_name == "admin":
                        continue
                    vols = spec.get("volumes") or []
                    for v in vols:
                        src = v.get("source", "") if isinstance(v, dict) else str(v)
                        tgt = v.get("target", "") if isinstance(v, dict) else str(v)
                        self.assertNotIn("docker.sock", src, f"{label}:{svc_name}")
                        self.assertNotIn("docker.sock", tgt, f"{label}:{svc_name}")
                    self.assertFalse(spec.get("group_add"), f"{label}:{svc_name} has group_add")


class AdminControllerSnapshotAndLeaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dokimasia-admin-test-"))
        self.pub = self.tmp / "admin-pub"
        self.priv = self.tmp / "admin-private"
        self.ops = self.tmp / "state-ops"
        self.pub.mkdir()
        self.priv.mkdir()
        self.ops.mkdir()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _make_inst(self, *, au_enabled: bool, au_mode: str = "apply") -> inst.InstanceConfig:
        cfg_file = self.tmp / f"instance-{au_enabled}-{au_mode}.toml"
        cfg_file.write_text(
            '[instance]\nname = "test"\n'
            f'[auto_update]\nenabled = {"true" if au_enabled else "false"}\n'
            f'channel = "releases"\nmode = "{au_mode}"\n'
            '[mailboxes.primary]\naddress = "primary@example.test"\n'
            'config = "mailboxes/primary.toml"\nalert_recipient = "primary"\n',
            encoding="utf-8",
        )
        return inst.load_instance(cfg_file)

    def test_operator_monitoring_never_authorizes_apply_even_when_instance_says_apply(self):
        cfg = self._make_inst(au_enabled=True, au_mode="apply")
        self.assertFalse(ac.is_apply_authorized(inst=cfg, environ={"DOKIMASIA_ADMIN_APPLY_OVERLAY": "0"}))
        self.assertFalse(ac.is_apply_authorized(inst=cfg, environ={}))
        self.assertTrue(ac.is_apply_authorized(inst=cfg, environ={"DOKIMASIA_ADMIN_APPLY_OVERLAY": "1"}))
        cfg_notify = self._make_inst(au_enabled=True, au_mode="notify_only")
        self.assertFalse(ac.is_apply_authorized(inst=cfg_notify, environ={"DOKIMASIA_ADMIN_APPLY_OVERLAY": "1"}))

    def test_snapshot_staleness_and_socketless_watchdog_and_status_detection(self):
        now = 1_750_000_000.0
        started_iso = dt.datetime.fromtimestamp(now - 300, dt.timezone.utc).isoformat().replace("+00:00", "Z")
        poll_iso = dt.datetime.fromtimestamp(now - 20, dt.timezone.utc).isoformat().replace("+00:00", "Z")

        def fake_docker(cmd):
            if cmd[:2] == ["docker", "ps"]:
                return "a" * 64 + "\n"
            if cmd[:2] == ["docker", "inspect"] and cmd[2] == "dokimasia-primary":
                return json.dumps([{
                    "Id": "a" * 64,
                    "State": {"Running": True, "Health": {"Status": "healthy"}, "StartedAt": started_iso},
                }])
            if cmd[:2] == ["docker", "inspect"]:
                return json.dumps([{
                    "Id": "a" * 64,
                    "Name": "/dokimasia-primary",
                    "Image": "sha256:" + "1" * 64,
                    "RestartCount": 0,
                    "State": {"Running": True, "Status": "running", "ExitCode": 0, "Health": {"Status": "healthy"}, "StartedAt": started_iso},
                    "Config": {"Image": "ghcr.io/rvleij/dokimasia:latest", "Labels": {"com.docker.compose.service": "dokimasia"}},
                }])
            if cmd[:2] == ["docker", "logs"]:
                return f"{poll_iso} INFO dokimasia: ok new=1 last_uid=42 mode=move\n"
            raise AssertionError(cmd)

        cfg = self._make_inst(au_enabled=False, au_mode="notify_only")
        res = ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=cfg,
            seq=1,
            run_docker=fake_docker,
            now=now,
            environ={"DOKIMASIA_ADMIN_APPLY_OVERLAY": "0"},
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["mode"], "monitor")
        self.assertEqual(ac.healthcheck(pub_dir=self.pub, now=now + 10), 0)

        # Fresh socketless probe succeeds without Docker socket!
        probed = wd.probe("primary", now=now + 10, pub_dir=self.pub)
        self.assertTrue(probed["ok"], probed)
        self.assertEqual(probed["health"], "healthy")
        containers, docker_ok, stale, reason = cs.read_admin_fleet_snapshot(pub_dir=self.pub, now=now + 10)
        self.assertTrue(docker_ok)
        self.assertFalse(stale)
        self.assertIsNone(reason)
        self.assertEqual(len(containers), 1)

        # Stopped/stale admin (> ttl_s) MUST surface admin_snapshot_stale loudly!
        probed_stale = wd.probe("primary", now=now + 200, pub_dir=self.pub)
        self.assertFalse(probed_stale["ok"])
        self.assertIn("admin_snapshot_stale", probed_stale["reasons"])
        containers_s, docker_ok_s, stale_s, reason_s = cs.read_admin_fleet_snapshot(pub_dir=self.pub, now=now + 200)
        self.assertFalse(docker_ok_s)
        self.assertTrue(stale_s)
        self.assertEqual(reason_s, "admin_snapshot_stale")
        self.assertEqual(containers_s, [])
        self.assertEqual(ac.healthcheck(pub_dir=self.pub, now=now + 200), 1)

    def test_single_scheduler_lease_and_ro_event_ack_cursor_retry(self):
        now = 1_750_000_000.0
        ac.publish_snapshot(
            "admin-lease.json",
            {"owner": "admin", "mode": "apply", "apply_overlay": True},
            pub_dir=self.pub,
            seq=1,
            controller_image_id="sha256:" + "9" * 64,
            ttl_s=120.0,
            now=now,
        )
        self.assertTrue(asn.is_admin_apply_lease_active(pub_dir=self.pub, now=now + 10))
        self.assertFalse(asn.is_admin_apply_lease_active(pub_dir=self.pub, now=now + 200))

        ac.append_update_event(
            {
                "kind": "updated",
                "channel": "releases",
                "version": "2026.12.21",
                "sha": "a" * 40,
                "txn_key": "auto-update:updated:aaaaaaaaaaaa:2026-12-24",
            },
            pub_dir=self.pub,
            now=now,
        )

        # First delivery fails -> recorded in ops ack cursor with backoff; second attempt succeeds!
        ack_path = self.ops / "admin-events-acked.json"
        sent: list[dict] = []
        r1 = ac.consume_update_events(
            pub_dir=self.pub,
            ack_path=ack_path,
            deliver_fn=lambda _ev: (_ for _ in ()).throw(RuntimeError("matrix down")),
            now=now,
        )
        self.assertFalse(r1["ok"])
        self.assertEqual(r1["delivered"], 0)
        self.assertEqual(r1["pending"], 1)

        # During backoff window, skips retry; after backoff, delivers and records ack!
        r2 = ac.consume_update_events(pub_dir=self.pub, ack_path=ack_path, deliver_fn=sent.append, now=now + 5)
        self.assertEqual(r2["delivered"], 0)
        r3 = ac.consume_update_events(pub_dir=self.pub, ack_path=ack_path, deliver_fn=sent.append, now=now + 60)
        self.assertTrue(r3["ok"])
        self.assertEqual(r3["delivered"], 1)
        self.assertEqual(len(sent), 1)
        # Re-consuming is idempotent (already acked).
        r4 = ac.consume_update_events(pub_dir=self.pub, ack_path=ack_path, deliver_fn=sent.append, now=now + 120)
        self.assertTrue(r4["ok"])
        self.assertEqual(r4["delivered"], 0)
        self.assertEqual(len(sent), 1)

        # Verify auto_update.run_tick inside socketless ops delegates when admin lease is active.
        with mock.patch.dict(
            os.environ,
            {
                "DOKIMASIA_ADMIN_PUB_DIR": str(self.pub),
                "DOKIMASIA_OPS_STATE": str(self.ops),
                "DOKIMASIA_ADMIN_APPLY_OVERLAY": "0",
                "DOKIMASIA_AUTO_UPDATE": "1",
                "DOKIMASIA_AUTO_UPDATE_MODE": "apply",
            },
        ), mock.patch("dokimasia.auto_update.check_for_update") as mock_check:
            rc, out = au.run_tick(now=now + 10)
        self.assertEqual(rc, 0)
        self.assertEqual(out["status"], "delegated_to_admin")
        mock_check.assert_not_called()

    def test_reconcile_interrupted_recreating_admin_transaction(self):
        tx_path = self.priv / "update-tx.json"
        tx_path.write_text(json.dumps({"phase": "recreating_admin", "target_sha": "b" * 40}), encoding="utf-8")
        res = ac.reconcile_interrupted_update(
            private_dir=self.priv,
            pub_dir=self.pub,
            controller_image_id="sha256:" + "f" * 64,
            run_docker=lambda _cmd: "",
            now=1_750_000_100.0,
        )
        self.assertIsNotNone(res)
        self.assertEqual(res["phase"], "reconciled")
        saved = json.loads(tx_path.read_text(encoding="utf-8"))
        self.assertEqual(saved["phase"], "reconciled")


def _attested_render():
    services = {name: {} for name in ("primary", "ops", "cards", "status", "watchdog", "attachment-extractor")}
    services["attachment-extractor"] = {"network_mode": "none", "read_only": True}
    services["migrate"] = {"environment": {
        "DOKIMASIA_COMPOSE_SCHEMA": "2", "PGPASSWORD": "test-owner", "DOKIMASIA_WORKER_PGPASSWORD": "test-worker",
    }}
    return json.dumps({"services": services})


class AttestedBridgePreflightTests(unittest.TestCase):
    """Simulate the installed updater's handoff immediately after git merge --ff-only."""

    def setUp(self):
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.tmp / "main"
        self.cfg = self.root / "private-config"
        self.cfg.mkdir(parents=True)
        self.enterContext(mock.patch.dict(os.environ, {
            "DOKIMASIA_WATCH_ROOT": str(self.root), "DOKIMASIA_CONFIG_DIR": str(self.cfg),
            "DOKIMASIA_COMPOSE_BASE": "", "DOKIMASIA_COMPOSE_OVERLAY": "", "DOKIMASIA_BRIDGE_MODE": "1",
            "DOKIMASIA_ENV_FILE": str(self.tmp / "host.env"),
        }))
        self.enterContext(mock.patch.object(deployed, "ROOT", self.root))
        self.enterContext(mock.patch.object(deployed, "CONFIG", self.cfg))
        self.base = self.root / deployed.BASE
        self.overlay = self.root / deployed.OVERLAY
        self.overlay.parent.mkdir()
        self.overlay.write_text("# site overlay\n")
        self.env = self.tmp / "host.env"
        self.env.write_text("PGPASSWORD=previous\n")
        self.git("init", "-b", "main")
        self.base.write_text("# previous\n")
        self.git("add", "compose.yaml")
        self.git("commit", "-m", "previous")
        self.old = self.git("rev-parse", "HEAD")
        self.record = {"commit": self.old, "compose": deployed.compose_proof()}
        (self.cfg / "deployed.json").write_text(json.dumps(self.record))
        self.base.write_text("# new\n")
        self.git("commit", "-am", "candidate")
        self.target = self.git("rev-parse", "HEAD")
        self.git("reset", "--keep", self.old)
        self.git("merge", "--ff-only", self.target)
        self.enterContext(mock.patch.object(au, "_highest_migration_in_git", return_value=31))
        self.backup = self.enterContext(mock.patch.object(au, "backup_database_if_migrating",
                                                          side_effect=RuntimeError("private backup error")))
        self.render = _attested_render()
        self.verify_rc = 0
        self.verifies = 0

    def git(self, *args):
        return subprocess.run(["git", "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
                              cwd=self.root, text=True, capture_output=True, check=True).stdout.strip()

    def run_cmd(self, cmd, **kwargs):
        if cmd[0] == "git":
            self.assertNotIn("--hard", cmd)
            return hu._default_run_cmd(cmd, **kwargs)
        env = kwargs["env"]
        if cmd[:2] == ["docker", "compose"]:
            files = [cmd[i + 1] for i, part in enumerate(cmd) if part == "-f"]
            self.assertEqual(files, [str(self.base), str(self.overlay)])
            self.assertEqual(cmd[cmd.index("--project-name") + 1], "dokimasia")
            staged = Path(cmd[cmd.index("--env-file") + 1])
            self.assertNotEqual(staged, self.env)
            self.assertIn("DOKIMASIA_BACKUP_PGPASSWORD=", staged.read_text())
            self.assertEqual(self.env.read_text(), "PGPASSWORD=previous\n")
            return subprocess.CompletedProcess(cmd, 0, stdout=self.render)
        self.assertEqual(cmd[1:], [str(self.root / "scripts/dokimasia-deploy.py"), "verify"])
        self.assertEqual(self.git("rev-parse", "HEAD"), self.target)
        self.assertEqual(env["DOKIMASIA_CONFIG_DIR"], str(self.cfg))
        self.verifies += 1
        with mock.patch.dict(os.environ, env), mock.patch.object(deployed, "ROOT", Path(env["DOKIMASIA_WATCH_ROOT"])):
            failures = deployed.differences(self.record, {})
        return subprocess.CompletedProcess(cmd, 1 if failures else self.verify_rc)

    def bridge(self):
        return hu.run_host_upgrade(self.root, mode="attested-bridge", target_sha=self.target,
                                   tag="dokimasia:candidate", run_cmd=self.run_cmd)

    def _configured_site(self):
        shutil.copyfile(ROOT / "config/instance.example.toml", self.cfg / "instance.toml")
        (self.cfg / "mailboxes").mkdir()
        shutil.copyfile(ROOT / "config/mailbox.example.toml", self.cfg / "mailboxes/primary.toml")
        (self.cfg / ".ops-manifest.json").write_text("previous")

    def test_publish_failure_restores_previous_projections_and_removes_new_files(self):
        self._configured_site()
        self.backup.side_effect = None
        self.backup.return_value = ("pre.dump", 22)
        self.cfg.chmod(0o750)
        directory = self.cfg / ".service-env"
        directory.mkdir(mode=0o700)
        prior = directory / "ops"
        prior.write_text("OLD_OPS_KEY\n")
        prior.chmod(0o640)
        previous_inode = prior.stat().st_ino
        replace = Path.replace

        def fail_publication(path, target):
            if target == self.env:
                self.assertNotEqual(prior.read_text(), "OLD_OPS_KEY\n")
                self.assertTrue((directory / "dokimasia-primary").exists())
                raise PermissionError("test failed publish")
            return replace(path, target)

        with mock.patch.object(Path, "replace", fail_publication):
            rc, result = self.bridge()
        self.assertEqual((rc, result["code"]), (1, "attested_preflight_failed"))
        self.assertTrue(result["predecessor_restored"])
        self.assertEqual(self.env.read_text(), "PGPASSWORD=previous\n")
        self.assertEqual((self.cfg / ".ops-manifest.json").read_text(), "previous")
        self.assertFalse((self.cfg / ".portal-manifest.json").exists())
        self.assertFalse((self.cfg / ".egress-allowlist.json").exists())
        self.assertEqual(list(directory.iterdir()), [prior])
        self.assertEqual(prior.read_text(), "OLD_OPS_KEY\n")
        self.assertEqual(prior.stat().st_ino, previous_inode)
        self.assertEqual(prior.stat().st_mode & 0o777, 0o640)
        self.assertEqual(self.cfg.stat().st_mode & 0o777, 0o750)
        self.assertFalse(list(self.cfg.glob(".bridge-*")))

    def test_env_edit_during_final_validation_holds_and_preserves_operator_changes(self):
        self._configured_site()
        self.backup.side_effect = None
        self.backup.return_value = ("pre.dump", 22)
        validate = hu._service_env.validate_rendered

        def edit(config, *args, **kwargs):
            validate(config, *args, **kwargs)
            if config == self.cfg:
                self.env.write_text("OPERATOR_EDIT=1\n")
                (self.cfg / ".portal-manifest.json").write_text("operator edit")

        with mock.patch.object(hu._service_env, "validate_rendered", side_effect=edit):
            rc, result = self.bridge()
        self.assertEqual((rc, result["code"]), (76, "custom_edits_hold"))
        self.assertTrue(result["predecessor_restored"])
        self.assertEqual(self.env.read_text(), "OPERATOR_EDIT=1\n")
        self.assertEqual((self.cfg / ".portal-manifest.json").read_text(), "operator edit")
        self.assertEqual((self.cfg / ".ops-manifest.json").read_text(), "previous")
        self.assertFalse((self.cfg / ".service-env").exists())

    def test_backup_failure_restores_verified_predecessor_and_discards_staged_config(self):
        self._configured_site()
        self.assertEqual(deployed.differences(self.record, {})[0]["reason"], "compose_drift")
        with mock.patch.object(hu, "_quarantine_ops_volume") as quarantine:
            rc, result = self.bridge()
        quarantine.assert_not_called()
        self.assertEqual(rc, 1, result)
        self.assertEqual(result["code"], "attested_bridge_backup_failed", result)
        self.backup.assert_called_once()
        self.assertNotIn("private backup error", str(result))
        self.assertTrue(result["predecessor_restored"])
        self.assertEqual(self.verifies, 1)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.old)
        self.assertEqual(deployed.differences(self.record, {}), [])
        self.assertEqual(self.env.read_text(), "PGPASSWORD=previous\n")
        self.assertEqual((self.cfg / ".ops-manifest.json").read_text(), "previous")
        self.assertFalse((self.cfg / ".service-env").exists())
        self.assertFalse(list(self.tmp.glob(".bridge-*")))
        self.assertFalse((self.root / ".env").exists())

    def test_failed_live_verification_prevents_reset(self):
        self.verify_rc = 1
        rc, result = self.bridge()
        self.assertEqual(rc, 1)
        self.assertFalse(result["predecessor_restored"])
        self.assertEqual(self.verifies, 1)
        self.assertEqual(self.git("rev-parse", "HEAD"), self.target)

    def test_concurrent_tracked_edit_prevents_reset(self):
        def edit(**kwargs):
            self.base.write_text("# operator edit\n")
            raise RuntimeError

        self.backup.side_effect = edit
        rc, result = self.bridge()
        self.assertEqual(rc, 1)
        self.assertFalse(result["predecessor_restored"])
        self.assertEqual(self.git("rev-parse", "HEAD"), self.target)
        self.assertEqual(self.base.read_text(), "# operator edit\n")

    def test_incomplete_fleet_holds_before_backup(self):
        self.render = json.dumps({"services": {"dokimasia": {}, "portal": {}}})
        rc, result = self.bridge()
        self.assertEqual((rc, result["code"]), (76, "attested_services_hold"))
        self.assertTrue(result["predecessor_restored"])
        self.assertEqual(self.env.read_text(), "PGPASSWORD=previous\n")
        self.backup.assert_not_called()

    def test_private_base_or_overlay_holds_before_preparation(self):
        for key, name in (("DOKIMASIA_COMPOSE_BASE", "compose.prod.yaml"),
                          ("DOKIMASIA_COMPOSE_OVERLAY", "compose.attachments.yaml")):
            for override in ("", "private-config/" + name, str(self.tmp / name)):
                with self.subTest(key=key, override=override), mock.patch.dict(os.environ, {key: override}), \
                     mock.patch.object(hu, "ensure_missing_env_keys") as prepare:
                    path = (self.root / override) if override else (self.cfg / name)
                    path.write_text("# site file\n")
                    rc, result = self.bridge()
                    self.assertEqual((rc, result["code"]), (76, "attested_layout_hold"))
                    prepare.assert_not_called()
                    path.unlink()
        self.backup.assert_not_called()


class PreSqlComposeSchemaGuardAndHostUpgradeTests(unittest.TestCase):
    def test_migrate_exits_75_before_db_connect_when_compose_schema_legacy(self):
        err_buf = io.StringIO()
        with mock.patch.dict(
            os.environ,
            {"DOKIMASIA_ENFORCE_COMPOSE_SCHEMA": "1"},
            clear=False,
        ), mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": ""}), \
             mock.patch("dokimasia.migrate.resolve_dsn", side_effect=AssertionError("must not open DB")), \
             mock.patch("sys.stderr", err_buf):
            rc = mig.main([])
        self.assertEqual(rc, mig.EXIT_COMPOSE_SCHEMA_MISMATCH)
        payload = json.loads(err_buf.getvalue())
        self.assertEqual(payload["code"], "compose_schema_mismatch")
        self.assertEqual(payload["required_compose_schema"], 2)

        # Schema=2 passes guard (proceeds to resolve_dsn).
        ok, err = mig.check_compose_schema_guard({"DOKIMASIA_ENFORCE_COMPOSE_SCHEMA": "1", "DOKIMASIA_COMPOSE_SCHEMA": "2"})
        self.assertTrue(ok)
        self.assertIsNone(err)

    def test_omitted_or_stale_isolation_overlay_rejected_before_quarantine_and_migration(self):
        for name, reason in (("dokimasia", "isolated_overlay_omitted"),
                             ("dokimasia-primary", "regenerate_isolated_overlay")):
            with self.subTest(name=name), tempfile.TemporaryDirectory() as root:
                (Path(root) / "compose.isolated.yaml").write_text("services: {}")
                env = {} if name == "dokimasia" else {"DOKIMASIA_MAILBOX_LABEL": "primary"}
                doc = {"services": {"migrate": {}, name: {"environment": env}}}
                run = mock.Mock(return_value=subprocess.CompletedProcess([], 0, stdout=json.dumps(doc)))
                rc, result = hu.run_host_upgrade(Path(root), mode="apply", run_cmd=run)
                self.assertEqual((rc, result["code"]), (1, reason))
                run.assert_called_once()
                self.assertIn("config", run.call_args.args[0])

    def test_default_quarantine_and_isolation_transition_fail_closed(self):
        rendered = {"services": {
            "migrate": {"image": "fixture", "volumes": [
                {"type": "volume", "source": "dokimasia_ops_state", "target": "/state-ops"}],
                "environment": {"DOKIMASIA_VERIFY_MAILBOX_ROLES": "1", "PGPASSWORD": "owner-fixture"}},
            "dokimasia-primary": {"environment": {"DOKIMASIA_MAILBOX_LABEL": "primary"}}},
            "volumes": {"dokimasia_ops_state": {"name": "example_ops"}}}
        for failure in ("quarantine", "login", "stop", "running", None):
            seen = []
            def fake_run(cmd, **kwargs):
                seen.append(cmd)
                if "config" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(rendered))
                if cmd[:2] == ["docker", "run"]:
                    self.assertIn("type=volume,source=example_ops_legacy_untrusted,target=/state", cmd)
                    self.assertIn("none", cmd)
                    self.assertNotIn("owner-fixture", str(cmd))
                    self.assertNotIn("/admin-backups", str(cmd))
                    return subprocess.CompletedProcess(cmd, int(failure == "quarantine"), stdout='["old.dump"]')
                if "--services" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="postgres")
                if "--verify-logins" in cmd:
                    return subprocess.CompletedProcess(cmd, int(failure == "login"))
                if "stop" in cmd:
                    self.assertEqual(cmd[-1], "dokimasia")
                    return subprocess.CompletedProcess(cmd, int(failure == "stop"))
                if "ps" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="abc" if failure == "running" else "")
                return subprocess.CompletedProcess(cmd, 0, stdout="")
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as root:
                rc, result = hu.run_host_upgrade(Path(root), mode="apply", run_cmd=fake_run)
                self.assertEqual(rc == 0, failure is None, result)
                self.assertEqual(any("up" in cmd for cmd in seen), failure is None)
                if failure is None:
                    self.assertEqual(result["quarantined_legacy_backups"], ["old.dump"])
                    self.assertIn("ps", seen[-2])
                    self.assertIn("stop", seen[-3])
                if failure in ("quarantine", "login"):
                    self.assertFalse(any("stop" in cmd for cmd in seen))

    def test_host_upgrade_plan_apply_no_deps_quarantine_and_attested_bridge_hold(self):
        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-upgrade-test-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (tmp / "compose.override.yaml").write_text("# custom override\n", encoding="utf-8")
        env_path = tmp / ".env"
        env_path.write_text("PGPASSWORD=existing-owner-keep\nDOKIMASIA_CARD_SECRET=existing-card-keep\n", encoding="utf-8")
        legacy_bk = tmp / "legacy-backups"
        legacy_bk.mkdir()
        (legacy_bk / "old.dump").write_bytes(b"PGDMP-legacy")

        # 1. --attested-bridge refuses with exit 76 when managed files have custom edits.
        rc_hold, res_hold = hu.run_host_upgrade(
            tmp,
            mode="attested-bridge",
            expected_hashes={"compose.yaml": "0" * 64},
        )
        self.assertEqual(rc_hold, hu.EXIT_CUSTOM_EDITS_HOLD)
        self.assertEqual(res_hold["code"], "custom_edits_hold")

        # 2. --apply preserves existing secrets, adds missing ones, quarantines legacy backups,
        # and passes --no-deps to migrate / --verify / --verify-logins when postgres is running!
        commands: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            commands.append(list(cmd))
            if "config" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=json.dumps({
                        "services": {
                            "postgres": {},
                            "migrate": {},
                            "dokimasia": {},
                            "ops": {},
                            "portal": {},
                            "admin": {},
                        }
                    }),
                    stderr="",
                )
            if "ps" in cmd and "--services" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="postgres\ndokimasia\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        rc_ok, res_ok = hu.run_host_upgrade(
            tmp,
            mode="apply",
            legacy_backup_dir=legacy_bk,
            commit="v2026.12.20",
            run_cmd=fake_run,
        )
        self.assertEqual(rc_ok, 0, res_ok)
        self.assertTrue(res_ok["used_no_deps"])
        self.assertEqual(res_ok["quarantined_legacy_backups"], ["old.dump"])
        self.assertTrue((tmp / "backups-legacy-untrusted" / "old.dump").is_file())
        self.assertFalse((legacy_bk / "old.dump").exists())
        # Existing secrets preserved untouched; missing ones generated.
        env_text = env_path.read_text(encoding="utf-8")
        self.assertIn("PGPASSWORD=existing-owner-keep", env_text)
        self.assertIn("DOKIMASIA_CARD_SECRET=existing-card-keep", env_text)
        self.assertIn("DOKIMASIA_BACKUP_PGPASSWORD=", env_text)
        self.assertIn("DOKIMASIA_PORTAL_SESSION_SECRET=", env_text)
        self.assertEqual(os.stat(env_path).st_mode & 0o777, 0o600)

        mig_cmds = [c for c in commands if "run" in c and "migrate" in c]
        self.assertEqual(len(mig_cmds), 3, mig_cmds)
        for mc in mig_cmds:
            self.assertIn("--no-deps", mc)
        up_cmd = [c for c in commands if "up" in c][0]
        self.assertIn("--no-deps", up_cmd)
        self.assertNotIn("postgres", up_cmd)

        # 3. Unavailable DB during migrate aborts cleanly BEFORE `up -d`!
        commands_fail: list[list[str]] = []

        def fake_run_db_down(cmd, **kwargs):
            commands_fail.append(list(cmd))
            if "config" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps({"services": {"postgres": {}, "migrate": {}, "dokimasia": {}}}), stderr="")
            if "ps" in cmd and "--services" in cmd:
                return subprocess.CompletedProcess(cmd, 0, stdout="postgres\n", stderr="")
            if "run" in cmd and "migrate" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="connection refused")
            raise AssertionError(f"unexpected command after migrate failure: {cmd}")

        rc_fail, res_fail = hu.run_host_upgrade(tmp, mode="apply", run_cmd=fake_run_db_down)
        self.assertEqual(rc_fail, 1)
        self.assertEqual(res_fail["code"], "migrate_failed")
        self.assertFalse(any("up" in c for c in commands_fail))

    def test_host_upgrade_main_attested_bridge_exact_cli_contract_and_deploy_schema_env(self):
        import importlib.util

        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-attested-bridge-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "deploy").mkdir()
        (tmp / "deploy/compose.attachments.yaml").write_text("services: {}\n")
        (tmp / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (tmp / ".env").write_text("PGPASSWORD=owner-keep\n", encoding="utf-8")

        seen_cmds: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append(list(cmd))
            if "config" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=_attested_render(), stderr=""
                )
            env = kwargs.get("env") or {}
            if "migrate" in cmd:
                self.assertIn("test-owner@postgres:5432", env["DOKIMASIA_DSN"])
                self.assertEqual(env["DOKIMASIA_WORKER_PGPASSWORD"], "test-worker")
            else:
                self.assertNotIn("test-owner", env.get("DOKIMASIA_DSN", ""))
                self.assertNotEqual(env.get("DOKIMASIA_WORKER_PGPASSWORD"), "test-worker")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        out_buf = io.StringIO()
        with mock.patch("dokimasia.host_upgrade._default_run_cmd", side_effect=fake_run), \
             mock.patch("dokimasia.auto_update._highest_migration_in_git", return_value=24), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-1.dump", 22)), \
             mock.patch("sys.stdout", out_buf):
            rc = hu.main([
                "--install-dir", str(tmp),
                "--attested-bridge",
                "--target-sha", "a" * 40,
                "--tag", "dokimasia:2026.12.20",
                "--extractor-tag", "dokimasia-extractor:2026.12.20",
            ])
        self.assertEqual(rc, 0, out_buf.getvalue())
        res = json.loads(out_buf.getvalue())
        self.assertTrue(res["ok"])
        self.assertEqual(res["backup_name"], "pre-update-1.dump")
        # Verify exact deploy -> migrate -> verify -> integrity check sequence ran!
        joined = [" ".join(c) for c in seen_cmds]
        self.assertTrue(any("dokimasia-deploy.py deploy --tag dokimasia:2026.12.20 --extractor-tag dokimasia-extractor:2026.12.20" in s for s in joined), joined)
        self.assertTrue(any(f"dokimasia-deploy.py migrate --commit {'a' * 40}" in s for s in joined), joined)
        self.assertTrue(any("dokimasia-deploy.py verify" in s for s in joined), joined)
        self.assertTrue(any("dokimasia.integrity check" in s for s in joined), joined)

        # Verify scripts/dokimasia-deploy.py _stage_job_owner_env includes DOKIMASIA_COMPOSE_SCHEMA=2!
        spec = importlib.util.spec_from_file_location("dokimasia_deploy_mod", ROOT / "scripts" / "dokimasia-deploy.py")
        dep_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dep_mod)
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch("dokimasia.migrate.resolve_dsn", return_value="postgresql://dokimasia:pw@postgres:5432/dokimasia"):
            env_file = dep_mod._stage_job_owner_env(tmp, "deadbeef")
        env_lines = env_file.read_text(encoding="utf-8").splitlines()
        self.assertIn("DOKIMASIA_COMPOSE_SCHEMA=2", env_lines)
        ok_guard, err_guard = mig.check_compose_schema_guard(
            {"DOKIMASIA_ENFORCE_COMPOSE_SCHEMA": "1", "DOKIMASIA_COMPOSE_SCHEMA": "2"}
        )
        self.assertTrue(ok_guard)
        self.assertIsNone(err_guard)

    def test_host_upgrade_attested_bridge_retries_transient_migrate_failure(self):
        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-bridge-retry-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        (tmp / "deploy").mkdir()
        (tmp / "deploy/compose.attachments.yaml").write_text("services: {}\n")
        (tmp / "compose.yaml").write_text("services: {}\n", encoding="utf-8")
        (tmp / ".env").write_text("PGPASSWORD=owner-keep\n", encoding="utf-8")

        mig_attempts = 0

        def fake_run(cmd, **kwargs):
            nonlocal mig_attempts
            if "config" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=_attested_render(), stderr=""
                )
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "migrate":
                mig_attempts += 1
                return subprocess.CompletedProcess(cmd, 1 if mig_attempts == 1 else 0, stdout="ok", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with mock.patch("dokimasia.host_upgrade.BRIDGE_MIGRATE_RETRY_DELAY_S", 0.0), \
             mock.patch("dokimasia.auto_update._highest_migration_in_git", return_value=28), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update.dump", 23)):
            rc, res = hu.run_host_upgrade(
                tmp,
                mode="attested-bridge",
                target_sha="b" * 40,
                tag="dokimasia:2026.12.20",
                run_cmd=fake_run,
            )
        self.assertEqual(rc, 0, res)
        self.assertEqual(mig_attempts, 2)

        # Deterministic schema mismatch exit 75 does not waste a retry.
        mig_75_attempts = 0

        def fake_run_75(cmd, **kwargs):
            nonlocal mig_75_attempts
            if "config" in cmd and "--format" in cmd:
                return subprocess.CompletedProcess(
                    cmd, 0, stdout=_attested_render(), stderr=""
                )
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "migrate":
                mig_75_attempts += 1
                return subprocess.CompletedProcess(cmd, 75, stdout="", stderr="schema mismatch")
            return subprocess.CompletedProcess(cmd, 0, stdout="ok", stderr="")

        with mock.patch("dokimasia.host_upgrade.BRIDGE_MIGRATE_RETRY_DELAY_S", 0.0), \
             mock.patch("dokimasia.auto_update._highest_migration_in_git", return_value=28), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update.dump", 23)):
            rc75, res75 = hu.run_host_upgrade(
                tmp,
                mode="attested-bridge",
                target_sha="c" * 40,
                tag="dokimasia:2026.12.20",
                run_cmd=fake_run_75,
            )
        self.assertEqual(rc75, 1, res75)
        self.assertEqual(mig_75_attempts, 1)

    def test_stage_job_owner_env_rewrites_loopback_dsn_and_preserves_container_dsn(self):
        import importlib.util

        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-migrate-dsn-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)

        # 1. migrate.resolve_dsn(host_side=False) preserves container PGHOST/PGPORT, IPv6 brackets, and Unix sockets.
        sec = tmp / "dokimasia.env"
        sec.write_text(
            "PGHOST=dokimasia-postgres\nPGPORT=5432\nPGDATABASE=dokimasia\n"
            "PGUSER=dokimasia\nPGPASSWORD=secret@pw\n",
            encoding="utf-8",
        )
        env = {"DOKIMASIA_SECRETS_FILE": str(sec)}
        self.assertEqual(
            mig.resolve_dsn(env=env, host_side=True),
            "postgresql://dokimasia:secret%40pw@127.0.0.1:5433/dokimasia",
        )
        self.assertEqual(
            mig.resolve_dsn(env=env, host_side=False),
            "postgresql://dokimasia:secret%40pw@dokimasia-postgres:5432/dokimasia",
        )
        sec_v6 = tmp / "v6.env"
        sec_v6.write_text(
            "PGHOST=fd00::1\nPGPORT=5432\nPGDATABASE=dokimasia\nPGUSER=dokimasia\nPGPASSWORD=pw\n",
            encoding="utf-8",
        )
        self.assertEqual(
            mig.resolve_dsn(env={"DOKIMASIA_SECRETS_FILE": str(sec_v6)}, host_side=False),
            "postgresql://dokimasia:pw@[fd00::1]:5432/dokimasia",
        )
        sec_sock = tmp / "sock.env"
        sec_sock.write_text(
            "PGHOST=/var/run/postgresql\nPGPORT=5432\nPGDATABASE=dokimasia\nPGUSER=dokimasia\nPGPASSWORD=pw\n",
            encoding="utf-8",
        )
        self.assertEqual(
            mig.resolve_dsn(env={"DOKIMASIA_SECRETS_FILE": str(sec_sock)}, host_side=False),
            "postgresql://dokimasia:pw@/dokimasia?host=%2Fvar%2Frun%2Fpostgresql&port=5432",
        )

        # 2. _container_dsn_for_migrate / _stage_job_owner_env handles URI & libpq edge cases safely.
        spec = importlib.util.spec_from_file_location("dokimasia_deploy_mod2", ROOT / "scripts" / "dokimasia-deploy.py")
        dep_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dep_mod)

        # URI loopback rewrites preserve %20 query params and strip hostaddr.
        self.assertEqual(
            dep_mod._container_dsn_for_migrate(
                "postgresql://dokimasia:p%40w@127.0.0.1:5433/dokimasia?options=-c%20statement_timeout%3D5000&hostaddr=127.0.0.1"
            ),
            "postgresql://dokimasia:p%40w@postgres:5432/dokimasia?options=-c%20statement_timeout%3D5000",
        )
        self.assertEqual(
            dep_mod._container_dsn_for_migrate("postgresql://dokimasia:pw@localhost.:5433/dokimasia"),
            "postgresql://dokimasia:pw@postgres:5432/dokimasia",
        )
        self.assertEqual(
            dep_mod._container_dsn_for_migrate("postgresql://dokimasia:pw@127.0.1.1:5433/dokimasia"),
            "postgresql://dokimasia:pw@postgres:5432/dokimasia",
        )
        self.assertEqual(
            dep_mod._container_dsn_for_migrate("postgresql://dokimasia:pw@[::1]:5433/dokimasia"),
            "postgresql://dokimasia:pw@postgres:5432/dokimasia",
        )
        self.assertEqual(
            dep_mod._container_dsn_for_migrate("postgresql://dokimasia:pw@db.example.com:5432/dokimasia?hostaddr=127.0.0.1"),
            "postgresql://dokimasia:pw@postgres:5432/dokimasia",
        )
        self.assertEqual(
            dep_mod._container_dsn_for_migrate("postgresql://dokimasia:pw@postgres:5432/dokimasia"),
            "postgresql://dokimasia:pw@postgres:5432/dokimasia",
        )

        # libpq keyword=value DSNs with special password chars (://, \', \\) and spaces around '='.
        remote_kv = "host=db.example.com port=5432 user=dokimasia password='a://b' dbname=dokimasia"
        self.assertEqual(dep_mod._container_dsn_for_migrate(remote_kv), remote_kv)

        rewritten_kv = dep_mod._container_dsn_for_migrate(
            "host = 127.0.0.1 port = 5433 hostaddr=127.0.0.1 dbname=dokimasia user=dokimasia password='a\\'b\\\\c://d'"
        )
        self.assertEqual(
            rewritten_kv,
            "host=postgres port=5432 dbname=dokimasia user=dokimasia password='a\\'b\\\\c://d'",
        )
        # Verify round-trip parse of rewritten libpq DSN recovers exact password bytes.
        parsed_back = dict(dep_mod._parse_libpq_kv_dsn(rewritten_kv))
        self.assertEqual(parsed_back["host"], "postgres")
        self.assertEqual(parsed_back["port"], "5432")
        self.assertEqual(parsed_back["password"], "a'b\\c://d")
        self.assertNotIn("hostaddr", parsed_back)

        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch("dokimasia.migrate.resolve_dsn", return_value="postgresql://dokimasia:p%40w@127.0.0.1:5433/dokimasia"):
            env_file = dep_mod._stage_job_owner_env(tmp, "feedface", pg_host="postgres")
        self.assertIn(
            "DOKIMASIA_DSN=postgresql://dokimasia:p%40w@postgres:5432/dokimasia",
            env_file.read_text(encoding="utf-8").splitlines(),
        )

        # 3. _discover_postgres_target resolves canonical compose.yaml service alias dynamically.
        def fake_docker_cmd(*args, **kwargs):
            if args[:2] == ("docker", "ps"):
                return "abc123456789\n"
            if args[:2] == ("docker", "inspect"):
                return json.dumps([{
                    "Id": "abc123456789deadbeef",
                    "Name": "/dokimasia-postgres-1",
                    "Config": {"Labels": {"com.docker.compose.service": "postgres"}},
                    "NetworkSettings": {
                        "Networks": {
                            "dokimasia_db_worker_net": {"Aliases": ["dokimasia-postgres-1", "postgres", "abc123456789"]}
                        }
                    },
                }])
            raise AssertionError(f"unexpected docker call: {args}")

        with mock.patch.object(dep_mod.d, "command", side_effect=fake_docker_cmd):
            self.assertEqual(dep_mod._discover_postgres_target(), ("dokimasia_db_worker_net", "postgres"))

    def test_deploy_acquire_exclusive_lock_absorbs_brief_contention_and_times_out(self):
        import fcntl
        import importlib.util
        import threading
        import time

        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-lock-retry-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        lock_path = tmp / "watch.lock"
        lock_path.touch()

        spec = importlib.util.spec_from_file_location("dokimasia_deploy_mod3", ROOT / "scripts" / "dokimasia-deploy.py")
        dep_mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(dep_mod)

        # 1. Brief lock contention resolves cleanly within timeout (both host deploy.py & container migrate.py).
        for lock_fn in (
            lambda fh: dep_mod._acquire_exclusive_lock(fh, timeout_s=1.0, poll_s=0.01),
            lambda fh: mig._acquire_watch_lock(fh, timeout_s=1.0, poll_s=0.01),
        ):
            holder = lock_path.open("r+")
            fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)

            def release_soon(h=holder):
                time.sleep(0.05)
                fcntl.flock(h, fcntl.LOCK_UN)
                h.close()

            t = threading.Thread(target=release_soon)
            t.start()
            try:
                with lock_path.open("r+") as waiter:
                    lock_fn(waiter)
                    fcntl.flock(waiter, fcntl.LOCK_UN)
            finally:
                t.join()

        # 2. Persistent lock holder still fails closed with BlockingIOError.
        with lock_path.open("r+") as held:
            fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with lock_path.open("r+") as waiter:
                with self.assertRaises(BlockingIOError):
                    dep_mod._acquire_exclusive_lock(waiter, timeout_s=0.04, poll_s=0.01)
                with self.assertRaises(BlockingIOError):
                    mig._acquire_watch_lock(waiter, timeout_s=0.0, poll_s=0.01)
                with self.assertRaises(BlockingIOError):
                    mig._acquire_watch_lock(waiter, timeout_s=0.04, poll_s=0.01)

    def test_reconcile_clears_stale_updating_and_consume_events_enforces_operator_only(self):
        tmp = Path(tempfile.mkdtemp(prefix="dokimasia-reconcile-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        priv = tmp / "priv"
        pub = tmp / "pub"
        priv.mkdir()
        pub.mkdir()
        st_file = priv / "auto-update.json"
        st_file.write_text(json.dumps({"status": "updating", "checked_at": 1_750_000_000.0}), encoding="utf-8")
        rec = ac.reconcile_interrupted_update(
            private_dir=priv,
            pub_dir=pub,
            run_docker=lambda _cmd: "",
            now=1_750_001_500.0,
        )
        self.assertIsNotNone(rec)
        self.assertEqual(json.loads(st_file.read_text(encoding="utf-8"))["status"], "failed")

        # Verify default notifier path passes operator_only=True and message_kind="ops".
        ac.append_update_event(
            {"kind": "updated", "channel": "releases", "version": "2026.12.21", "sha": "b" * 40, "txn_key": "k1"},
            pub_dir=pub,
            now=1_750_001_500.0,
        )
        fake_notifier = mock.MagicMock()
        with mock.patch("dokimasia.auto_update._operator_recipient", return_value="primary"), \
             mock.patch("dokimasia.notify.backend_name", return_value="matrix"), \
             mock.patch("dokimasia.notify.notifications_ready", return_value=True), \
             mock.patch("dokimasia.notify.get_notifier", return_value=fake_notifier):
            out = ac.consume_update_events(pub_dir=pub, ack_path=tmp / "ack.json", now=1_750_001_510.0)
        self.assertTrue(out["ok"])
        self.assertEqual(out["delivered"], 1)
        fake_notifier.send.assert_called_once()
        self.assertTrue(fake_notifier.send.call_args.kwargs.get("operator_only"))
        self.assertEqual(fake_notifier.send.call_args.kwargs.get("message_kind"), "ops")


if __name__ == "__main__":
    unittest.main()
