"""Tests for Schema 2 socketless & IMAP-free operator_integrity (/admin-pub + worker review-verify)."""
from __future__ import annotations

import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import time
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_integrity_report(ts: float, verdict: str = "ok", reason_code: str = "current") -> dict:
    return {
        "version": 1,
        "generated_at": ts,
        "verdict": verdict,
        "units": {
            "ops": {
                "container": "dokimasia-ops",
                "image_id": "sha256:" + "a" * 64,
                "declared_image_id": "sha256:" + "a" * 64,
                "state": verdict,
                "components": {
                    "plumbing": {
                        "state": verdict,
                        "reasons": [{"code": reason_code}],
                    }
                },
            }
        },
    }


def _fake_instance(operator_integrity: bool = True):
    return types.SimpleNamespace(
        mailbox_labels=("primary",),
        operator_labels=("primary",),
        features=types.SimpleNamespace(operator_integrity=operator_integrity),
        auto_update=types.SimpleNamespace(
            enabled=False,
            mode="notify_only",
            channel="releases",
            check_interval_minutes=60,
        ),
    )


class TestIntegrityEgressProxyAndAdminReport(unittest.TestCase):
    def test_egress_proxy_attested_not_unregistered(self):
        from dokimasia import integrity as ig

        img_id = "sha256:" + "1" * 64
        captured_units: list[str] = []

        class _FakeTransport:
            def json(self, args):
                if args[0] == "ps":
                    return [
                        "dokimasia-primary",
                        "dokimasia-ops",
                        "dokimasia-cards",
                        "dokimasia-status",
                        "dokimasia-watchdog",
                        "dokimasia-admin",
                        "dokimasia-egress-proxy",
                        "dokimasia-postgres",
                    ]
                raise AssertionError(f"unexpected docker call: {args}")

        def _fake_collect_unit(unit, root, transport):
            captured_units.append(unit)
            spec = ig._active_units().get(unit)
            if spec is None and unit in ("admin", "egress-proxy"):
                spec = {"components": ["plumbing"]}
            return {
                c: {
                    "attachment_required": False,
                    "component": c,
                    "actual_image_id": img_id,
                    "declared_image_id": img_id,
                    "attested_sha": "a" * 64,
                    "baked_sha": "a" * 64,
                    "source_sha": "a" * 64,
                    "declared_sha": "a" * 64,
                    "files": 1,
                    "missing": 0,
                    "different": 0,
                    "legacy_limitation": False,
                }
                for c in spec["components"]
            }

        with tempfile.TemporaryDirectory() as tmp:
            exp = Path(tmp) / "expected.json"
            with mock.patch.object(ig, "collect_unit", side_effect=_fake_collect_unit), mock.patch.dict(
                os.environ, {}, clear=False
            ):
                os.environ.pop("DOKIMASIA_INSTANCE_CONFIG", None)
                rep = ig.check(root=str(ROOT), expected=str(exp), transport=_FakeTransport())

        self.assertEqual(rep["verdict"], "ok")
        self.assertIn("egress-proxy", captured_units)
        self.assertIn("admin", captured_units)
        self.assertIn("egress-proxy", rep["units"])
        self.assertNotIn("dokimasia-egress-proxy", rep["units"])
        self.assertEqual(rep["units"]["egress-proxy"]["state"], "ok")

    def test_read_admin_report_valid_and_fail_closed(self):
        from dokimasia import admin_controller as ac
        from dokimasia import integrity as ig

        now = 1_750_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp)
            # Missing snapshot fails closed.
            rep, stale, reason = ig.read_admin_report(pub_dir=pub, now=now)
            self.assertTrue(stale)
            self.assertEqual(rep["verdict"], "unproven")
            self.assertEqual(reason, "admin_snapshot_missing")

            # Valid fresh snapshot passes.
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 30.0, verdict="ok")},
                pub_dir=pub,
                seq=1,
                ttl_s=600.0,
                now=now - 30.0,
            )
            rep, stale, reason = ig.read_admin_report(pub_dir=pub, now=now)
            self.assertFalse(stale)
            self.assertIsNone(reason)
            self.assertEqual(rep["verdict"], "ok")

            # Stale snapshot fails closed.
            rep, stale, reason = ig.read_admin_report(pub_dir=pub, now=now + 700.0)
            self.assertTrue(stale)
            self.assertEqual(reason, "admin_snapshot_stale")

            # Malformed report inside fresh envelope fails closed.
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": {"verdict": "invalid_state", "units": {}}},
                pub_dir=pub,
                seq=2,
                ttl_s=600.0,
                now=now,
            )
            rep, stale, reason = ig.read_admin_report(pub_dir=pub, now=now)
            self.assertTrue(stale)
            self.assertEqual(rep["verdict"], "unproven")
            self.assertEqual(reason, "admin_snapshot_malformed")

            # Fresh outer envelope wrapping a stale inner report (>1800s) MUST return verdict='unproven'.
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 3600.0, verdict="ok")},
                pub_dir=pub,
                seq=3,
                ttl_s=600.0,
                now=now,
            )
            rep, stale, reason = ig.read_admin_report(pub_dir=pub, now=now)
            self.assertTrue(stale)
            self.assertEqual(rep["verdict"], "unproven")
            self.assertEqual(reason, "admin_snapshot_stale")

    def test_read_effective_report_fails_closed_when_admin_stale_or_malformed_even_with_green_local(self):
        from dokimasia import admin_controller as ac
        from dokimasia import integrity as ig

        now = 1_750_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            pub.mkdir()
            local_path = Path(tmp) / "integrity.json"
            # Local report is still within the 1800s read_report window (700s old), green.
            ig.atomic_json(local_path, _sample_integrity_report(now - 700.0, verdict="ok"))

            # When admin-integrity.json does NOT exist (operator_integrity = false), falls back to local.
            eff_missing = ig.read_effective_report(path=local_path, pub_dir=pub, now=now)
            self.assertEqual(eff_missing["verdict"], "ok")
            self.assertFalse(eff_missing["stale"])

            # When admin-integrity.json exists and is stale (>600s TTL), MUST fail closed to unproven (not stale green local!).
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 700.0, verdict="ok")},
                pub_dir=pub,
                seq=1,
                ttl_s=600.0,
                now=now - 700.0,
            )
            eff_stale = ig.read_effective_report(path=local_path, pub_dir=pub, now=now)
            self.assertEqual(eff_stale["verdict"], "unproven")
            self.assertTrue(eff_stale["stale"])

            # When admin-integrity.json is malformed, MUST fail closed to unproven.
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": {"verdict": "corrupt", "units": {}}},
                pub_dir=pub,
                seq=2,
                ttl_s=600.0,
                now=now,
            )
            eff_bad = ig.read_effective_report(path=local_path, pub_dir=pub, now=now)
            self.assertEqual(eff_bad["verdict"], "unproven")
            self.assertTrue(eff_bad["stale"])

    def test_check_accepts_explicit_egress_proxy_unit(self):
        from dokimasia import integrity as ig

        img_id = "sha256:" + "2" * 64

        class _FakeTransport:
            def json(self, args):
                if args[0] == "ps":
                    return ["dokimasia-egress-proxy"]
                raise AssertionError(f"unexpected docker call: {args}")

        def _fake_collect(unit, root, transport):
            self.assertEqual(unit, "egress-proxy")
            return {
                "plumbing": {
                    "attachment_required": False,
                    "component": "plumbing",
                    "actual_image_id": img_id,
                    "declared_image_id": img_id,
                    "attested_sha": "b" * 64,
                    "baked_sha": "b" * 64,
                    "source_sha": "b" * 64,
                    "declared_sha": "b" * 64,
                    "files": 1,
                    "missing": 0,
                    "different": 0,
                    "legacy_limitation": False,
                }
            }

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(ig, "collect_unit", side_effect=_fake_collect), mock.patch.dict(
                os.environ, {}, clear=False
            ):
                os.environ.pop("DOKIMASIA_INSTANCE_CONFIG", None)
                rep = ig.check(
                    root=str(ROOT),
                    expected=str(Path(tmp) / "expected.json"),
                    unit="egress-proxy",
                    transport=_FakeTransport(),
                )
        self.assertEqual(rep["verdict"], "ok")
        self.assertEqual(list(rep["units"].keys()), ["egress-proxy"])


class TestAdminControllerOperatorIntegritySnapshots(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dokimasia-opint-"))
        self.pub = self.tmp / "pub"
        self.priv = self.tmp / "priv"
        self.cfg = self.tmp / "config"
        self.run_dir = self.tmp / "run"
        self.pub.mkdir()
        self.priv.mkdir()
        self.cfg.mkdir()
        self.run_dir.mkdir()

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _fake_docker(self, args):
        if args[:2] == ["docker", "ps"]:
            return ""
        if args[:2] == ["docker", "inspect"]:
            return json.dumps([{"Id": "a" * 64, "Image": "sha256:" + "b" * 64, "State": {"Running": True, "StartedAt": "2026-12-25T10:00:00Z", "Health": {"Status": "healthy"}}}])
        if args[:2] == ["docker", "logs"]:
            return "2026-12-25T10:01:00Z 2026-12-25 10:01:00,000 INFO dokimasia: ok new=0 last_uid=10 mode=move\n"
        raise RuntimeError(f"unexpected docker call: {args}")

    def test_disabled_by_default_does_not_publish_integrity_or_deploy_watch(self):
        from dokimasia import admin_controller as ac

        now = 1_750_000_000.0
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=_fake_instance(operator_integrity=False),
            run_docker=self._fake_docker,
            now=now,
            environ={},
            config_dir=self.cfg,
        )
        self.assertTrue((self.pub / "admin-fleet.json").is_file())
        self.assertFalse((self.pub / "admin-integrity.json").is_file())
        self.assertFalse((self.pub / "admin-deploy-watch.json").is_file())

    def test_enabled_publishes_throttles_refreshes_on_deploy_and_defers_on_lock(self):
        from dokimasia import admin_controller as ac

        now = 1_750_000_000.0
        integ_calls = 0
        dw_calls = 0

        def _integ():
            nonlocal integ_calls
            integ_calls += 1
            return _sample_integrity_report(now, verdict="ok")

        def _dw():
            nonlocal dw_calls
            dw_calls += 1
            return {
                "record_error": None,
                "record_meta": {"commit": "a" * 40, "tag": "dokimasia:test", "image_id": "sha256:" + "b" * 64, "at": now},
                "deployed_at": now,
                "drift": [],
                "rebooted_units": [],
                "mailboxes": {"primary": {"present": True, "running": True, "config_safe": True, "review_folder": "AI Reviewed", "runtime_failures": [], "log_failures": [], "log_notes": [], "last_poll_at": now}},
            }

        inst = _fake_instance(operator_integrity=True)
        # While watch.lock is exclusively held, admin defers publishing.
        lock_file = self.run_dir / "watch.lock"
        lock_file.write_text("", encoding="utf-8")
        with lock_file.open("r+") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
            ac.run_once(
                pub_dir=self.pub,
                private_dir=self.priv,
                inst=inst,
                run_docker=self._fake_docker,
                now=now,
                environ={"DOKIMASIA_WATCH_RUN": str(self.run_dir)},
                config_dir=self.cfg,
                integrity_fn=_integ,
                deploy_watch_fn=_dw,
            )
            self.assertEqual(integ_calls, 0)
            self.assertEqual(dw_calls, 0)
            fcntl.flock(lf, fcntl.LOCK_UN)

        # Unlocked first tick publishes both snapshots.
        res = ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=self._fake_docker,
            now=now,
            environ={"DOKIMASIA_WATCH_RUN": str(self.run_dir)},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 1)
        self.assertEqual(dw_calls, 1)
        self.assertEqual(res["integrity_verdict"], "ok")
        self.assertTrue(res["deploy_watch_ok"])
        self.assertTrue((self.pub / "admin-integrity.json").is_file())
        self.assertTrue((self.pub / "admin-deploy-watch.json").is_file())

        # Second tick 15s later is throttled.
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=self._fake_docker,
            now=now + 15.0,
            environ={"DOKIMASIA_WATCH_RUN": str(self.run_dir)},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 1)
        self.assertEqual(dw_calls, 1)

        # Updating deployed.json mtime triggers immediate refresh.
        dep = self.cfg / "deployed.json"
        dep.write_text("{}", encoding="utf-8")
        os.utime(dep, (now + 20.0, now + 20.0))
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=self._fake_docker,
            now=now + 25.0,
            environ={"DOKIMASIA_WATCH_RUN": str(self.run_dir)},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 2)
        self.assertEqual(dw_calls, 2)

    def test_controller_image_id_change_invalidates_integrity_and_deploy_watch_cache(self):
        from dokimasia import admin_controller as ac
        from dokimasia import admin_snapshots as snaps

        now = 1_750_000_000.0
        img_old = "sha256:" + "1" * 64
        img_new = "sha256:" + "2" * 64
        current_ctrl_img = [img_old]
        integ_calls = 0
        dw_calls = 0

        def _fake_docker(args):
            if args[:2] == ["docker", "inspect"] and len(args) == 3 and not args[2].startswith("dokimasia-primary"):
                return json.dumps([{"Id": "a" * 64, "Image": current_ctrl_img[0], "State": {"Running": True, "StartedAt": "2026-12-29T10:00:00Z", "Health": {"Status": "healthy"}}}])
            return self._fake_docker(args)

        def _integ():
            nonlocal integ_calls
            integ_calls += 1
            verdict = "unproven" if current_ctrl_img[0] == img_old else "ok"
            return _sample_integrity_report(now, verdict=verdict)

        def _dw():
            nonlocal dw_calls
            dw_calls += 1
            return {
                "record_error": None,
                "record_meta": {"commit": "a" * 40, "tag": "dokimasia:test", "image_id": current_ctrl_img[0], "at": now},
                "deployed_at": now,
                "drift": [],
                "rebooted_units": [],
                "mailboxes": {"primary": {"present": True, "running": True, "config_safe": True, "review_folder": "AI Reviewed", "runtime_failures": [], "log_failures": [], "log_notes": [], "last_poll_at": now}},
            }

        inst = _fake_instance(operator_integrity=True)
        # 1. Old controller publishes unproven integrity snapshot; meta records old controller_image_id.
        res1 = ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=_fake_docker,
            now=now,
            environ={},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(res1["integrity_verdict"], "unproven")
        self.assertEqual(integ_calls, 1)
        self.assertEqual(dw_calls, 1)

        # 2. Same controller 15s later stays throttled.
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=_fake_docker,
            now=now + 15.0,
            environ={},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 1)
        self.assertEqual(dw_calls, 1)

        # 3. Admin is recreated on new image; without deployed.json changing or TTL expiring,
        # both snapshots MUST invalidate immediately and refresh to controller_image_id=img_new.
        current_ctrl_img[0] = img_new
        res3 = ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=_fake_docker,
            now=now + 20.0,
            environ={},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(res3["integrity_verdict"], "ok")
        self.assertEqual(integ_calls, 2)
        self.assertEqual(dw_calls, 2)
        integ_doc, stale, _ = snaps.read_admin_snapshot("admin-integrity.json", pub_dir=self.pub, now=now + 20.0)
        self.assertFalse(stale)
        self.assertEqual(integ_doc["controller_image_id"], img_new)
        self.assertEqual(integ_doc["report"]["verdict"], "ok")
        dw_doc, stale, _ = snaps.read_admin_snapshot("admin-deploy-watch.json", pub_dir=self.pub, now=now + 20.0)
        self.assertFalse(stale)
        self.assertEqual(dw_doc["controller_image_id"], img_new)

        # 4. Subsequent tick on the same new controller image is throttled again.
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=_fake_docker,
            now=now + 35.0,
            environ={},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 2)
        self.assertEqual(dw_calls, 2)

        # 5. Legacy meta file missing controller_image_id (upgrade from v2026.12.24.1) also invalidates immediately.
        (self.priv / "admin-integrity-meta.json").write_text(
            json.dumps({"at": now + 35.0, "deployed_mtime": None, "verdict": "unproven"}),
            encoding="utf-8",
        )
        ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=inst,
            run_docker=_fake_docker,
            now=now + 40.0,
            environ={},
            config_dir=self.cfg,
            integrity_fn=_integ,
            deploy_watch_fn=_dw,
        )
        self.assertEqual(integ_calls, 3)
        self.assertEqual(dw_calls, 2)

    def test_collector_errors_publish_fail_closed_snapshots(self):
        from dokimasia import admin_controller as ac
        from dokimasia import admin_snapshots as snaps

        now = 1_750_000_000.0
        res = ac.run_once(
            pub_dir=self.pub,
            private_dir=self.priv,
            inst=_fake_instance(operator_integrity=True),
            run_docker=self._fake_docker,
            now=now,
            environ={},
            config_dir=self.cfg,
            integrity_fn=lambda: (_ for _ in ()).throw(RuntimeError("boom")),
            deploy_watch_fn=lambda: (_ for _ in ()).throw(ValueError("bad")),
        )
        self.assertEqual(res["integrity_verdict"], "unproven")
        self.assertFalse(res["deploy_watch_ok"])
        integ_doc, stale, _ = snaps.read_admin_snapshot("admin-integrity.json", pub_dir=self.pub, now=now)
        self.assertFalse(stale)
        self.assertEqual(integ_doc["report"]["verdict"], "unproven")
        dw_doc, stale, _ = snaps.read_admin_snapshot("admin-deploy-watch.json", pub_dir=self.pub, now=now)
        self.assertFalse(stale)
        self.assertEqual(dw_doc["record_error"], "collector_error:ValueError")

    def test_collect_deploy_watch_snapshot_detects_log_and_runtime_signals(self):
        from dokimasia import admin_controller as ac
        from dokimasia import deployed as dep

        now = 1_750_000_000.0
        cid = "c" * 64
        img = "sha256:" + "d" * 64
        (self.cfg / "primary-pg.toml").write_text(
            '[actions]\nmode = "move"\n[folders]\nspam = "Junk"\nreview = "AI Quarantine"\n',
            encoding="utf-8",
        )
        approved = ac._dw_approved_hashes(ROOT)

        def _fake_docker(args):
            if args[:2] == ["docker", "ps"]:
                return cid + "\n"
            if args[:2] == ["docker", "inspect"]:
                return json.dumps([
                    {
                        "Id": cid,
                        "Name": "/dokimasia-primary",
                        "Image": img,
                        "State": {"Running": True, "StartedAt": "2026-12-25T10:00:00Z", "Health": {"Status": "healthy"}},
                        "RestartCount": 0,
                        "Mounts": [],
                        "Config": {"Env": []},
                    }
                ])
            if args[:2] == ["docker", "logs"]:
                return (
                    "2026-12-25T10:01:00Z 2026-12-25 10:01:00,000 ERROR dokimasia: cycle failed: timeout\n"
                    "2026-12-25T10:02:00Z 2026-12-25 10:02:00,000 INFO dokimasia: ok new=1 last_uid=42 mode=move\n"
                    "2026-12-25T10:02:01Z uid=42 {'moved': True}\n"
                    "2026-12-25T10:02:02Z uid=42 {'moved': True}\n"
                )
            if args[:2] == ["docker", "exec"]:
                return json.dumps({
                    "mode": "move",
                    "spam": "Junk",
                    "review": "AI Quarantine",
                    "source_hashes": {**approved, "policy": "0" * 64},
                })
            raise AssertionError(f"unexpected docker call: {args}")

        with mock.patch.object(dep, "CONFIG", self.cfg), mock.patch.object(
            dep, "active_names", return_value={"daemon-primary": "dokimasia-primary"}
        ), mock.patch.object(dep, "active_daemons", return_value={"daemon-primary": "primary"}):
            payload = ac.collect_deploy_watch_snapshot(
                ("primary",),
                private_dir=self.priv,
                run_docker=_fake_docker,
                config_dir=self.cfg,
                source_root=ROOT,
                now=now,
                environ={},
            )

        # deployed.json missing -> explicit record_error (fail-closed)
        self.assertEqual(payload["record_error"], "deployed_record_missing")
        mb = payload["mailboxes"]["primary"]
        self.assertTrue(mb["present"])
        self.assertTrue(mb["running"])
        self.assertTrue(mb["config_safe"])
        self.assertEqual(mb["review_folder"], "AI Quarantine")
        self.assertIn({"reason": "duplicate_uid_move"}, mb["log_failures"])
        self.assertIn({"reason": "recovered_cycle_failures", "count": 1}, mb["log_notes"])
        self.assertIn({"reason": "unsafe_container_code"}, mb["runtime_failures"])
        self.assertIsNotNone(mb["last_poll_at"])
        # Zero raw log text persisted in snapshot.
        self.assertNotIn("cycle failed: timeout", json.dumps(payload))


class TestHealthcheckSocketlessAdminPub(unittest.TestCase):
    def test_healthcheck_reads_admin_integrity_without_docker(self):
        from dokimasia import admin_controller as ac
        from dokimasia import healthcheck as hc
        from dokimasia import integrity as ig

        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            ops_state = Path(tmp) / "ops"
            pub.mkdir()
            ops_state.mkdir()
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 90.0, verdict="ok")},
                pub_dir=pub,
                seq=1,
                ttl_s=600.0,
                now=now - 90.0,
            )
            with mock.patch.dict(
                os.environ,
                {"DOKIMASIA_ADMIN_PUB_DIR": str(pub), "DOKIMASIA_OPS_STATE": str(ops_state)},
                clear=False,
            ), mock.patch.object(ig, "check", side_effect=AssertionError("docker integrity.check must not run")):
                passed, line = hc.check_deployment_integrity()

            self.assertTrue(passed)
            self.assertTrue(line.startswith("ok integrity: ok"))
            saved = ig.read_report(ops_state / "integrity.json")
            self.assertEqual(saved["verdict"], "ok")
            self.assertGreaterEqual(saved.get("observed_at", 0), now - 5.0)

    def test_healthcheck_fails_closed_on_missing_or_stale_admin_integrity(self):
        from dokimasia import healthcheck as hc
        from dokimasia import integrity as ig

        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            ops_state = Path(tmp) / "ops"
            pub.mkdir()
            ops_state.mkdir()
            with mock.patch.dict(
                os.environ,
                {"DOKIMASIA_ADMIN_PUB_DIR": str(pub), "DOKIMASIA_OPS_STATE": str(ops_state)},
                clear=False,
            ), mock.patch.object(ig, "check", side_effect=AssertionError("docker integrity.check must not run")):
                passed, line = hc.check_deployment_integrity()

            self.assertFalse(passed)
            self.assertIn("admin_snapshot_missing", line)
            saved = ig.read_report(ops_state / "integrity.json")
            self.assertEqual(saved["verdict"], "unproven")

    def test_healthcheck_cron_preserves_drift_details_from_admin_integrity_snapshot(self):
        from dokimasia import admin_controller as ac
        from dokimasia import healthcheck as hc
        from dokimasia import integrity as ig

        cron = _load_script("test_hc_cron_admin_pub", "scripts/dokimasia-healthcheck-cron.py")
        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            ops_state = Path(tmp) / "ops"
            pub.mkdir()
            ops_state.mkdir()
            # Admin generated the drift report 120s BEFORE cron started (still fresh within TTL=600s).
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 120.0, verdict="drift", reason_code="runtime-mismatch")},
                pub_dir=pub,
                seq=3,
                ttl_s=600.0,
                now=now - 120.0,
            )
            with mock.patch.dict(
                os.environ,
                {"DOKIMASIA_ADMIN_PUB_DIR": str(pub), "DOKIMASIA_OPS_STATE": str(ops_state)},
                clear=False,
            ):
                passed, line = hc.check_deployment_integrity()
                self.assertFalse(passed)
                self.assertIn("drift", line)
                # Verify cron's freshness check accepts observed_at >= started and preserves drift.
                report = ig.read_report(ops_state / "integrity.json")
                started = now - 2.0
                fresh_ts = max(float(report.get("generated_at", 0) or 0), float(report.get("observed_at", 0) or 0))
                self.assertFalse(report["stale"])
                self.assertGreaterEqual(fresh_ts, started)
                sent: list[str] = []
                errs = cron.deliver(ops_state / "health-alerts.json", report, [line], {"pg": sent.append}, now=now)
                self.assertEqual(errs, [])
                self.assertEqual(len(sent), 1)
                self.assertIn("runtime-mismatch", sent[0])


class TestDeployWatchSocketlessAdminPub(unittest.TestCase):
    def _run_socketless_tick(self, *, pub_dir: Path, run_dir: Path, mail_rows=(), review_verify_doc=None, rollback_phase="pre-017"):
        dw = _load_script("test_dw_admin_pub", "scripts/dokimasia-deploy-watch.py")
        dw.RUN = run_dir
        (run_dir / "watch-settings.json").write_text(
            json.dumps({"alert_boundary": 100, "active": {"primary": 100}, "new_image": "TEST"}),
            encoding="utf-8",
        )
        rv_json = json.dumps(review_verify_doc) if review_verify_doc is not None else None

        class _FakeCur:
            def __init__(self):
                self._next = []
                self._one = None

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                s = " ".join(sql.split())
                if "FROM dokimasia.meta WHERE k=%s" in s:
                    key = params[0] if params else ""
                    if key.startswith("last_uid:"):
                        self._one = {"v": "42"}
                    elif key.startswith("review_verify:"):
                        self._one = {"v": rv_json} if rv_json is not None else None
                    else:
                        self._one = None
                elif "count(*) AS n" in s:
                    self._one = {"n": len(mail_rows), "last": 200, "profile_guard": False}
                elif "FROM dokimasia.alerts" in s:
                    self._next = []
                elif "FROM dokimasia.mail WHERE mailbox=%s" in s:
                    self._next = list(mail_rows)
                else:
                    self._one = None
                    self._next = []

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._next

        class _FakeConn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def set_session(self, **kw):
                pass

            def cursor(self, **kw):
                return _FakeCur()

        fake_pg = types.SimpleNamespace(connect=lambda *a, **k: _FakeConn())
        fake_extras = types.SimpleNamespace(RealDictCursor=object)
        sent_alarms: list[str] = []
        fake_ms = types.SimpleNamespace(
            send_to=lambda target, text, **kw: (sent_alarms.append(text), "$ev1")[1],
            room_for=lambda target: "!room:example",
            credentials=lambda: ("@bot:example", "tok"),
            _request=lambda *a, **k: (200, {"content": {"body": sent_alarms[-1]}}),
            homeserver=lambda: "https://matrix.example",
        )
        import dokimasia as _dok_pkg
        with mock.patch.dict(
            os.environ,
            {"DOKIMASIA_ADMIN_PUB_DIR": str(pub_dir)},
            clear=False,
        ), mock.patch.dict(
            os.sys.modules,
            {"psycopg2": fake_pg, "psycopg2.extras": fake_extras, "dokimasia.matrix_send": fake_ms},
        ), mock.patch.object(
            _dok_pkg, "matrix_send", fake_ms, create=True
        ), mock.patch.object(
            dw.deployment, "observe", side_effect=AssertionError("docker observe must not run")
        ), mock.patch.object(
            dw.deployment, "read_record", side_effect=AssertionError("host deployed.json must not be read")
        ), mock.patch.object(
            dw.deployment, "read_rollback_phase", return_value=rollback_phase
        ), mock.patch.object(
            dw, "config", side_effect=AssertionError("ops must not read mailbox TOML or IMAP secrets")
        ), mock.patch.object(
            dw, "rollback", side_effect=AssertionError("socketless ops must never invoke docker rollback")
        ), mock.patch.object(
            dw, "evaluate", return_value=({}, [])
        ), mock.patch(
            "dokimasia.baseline.resolve_dsn", return_value="postgresql://ops@postgres/dokimasia"
        ):
            rc = dw.tick()
        latest = json.loads((run_dir / "watch-latest.json").read_text(encoding="utf-8"))
        return rc, latest, sent_alarms

    def test_socketless_deploy_watch_green_with_worker_review_verify(self):
        from dokimasia import admin_controller as ac

        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            run_dir = Path(tmp) / "run"
            pub.mkdir()
            run_dir.mkdir()
            ac.publish_snapshot(
                "admin-deploy-watch.json",
                {
                    "record_error": None,
                    "record_meta": {"commit": "a" * 40, "tag": "dokimasia:t", "image_id": "sha256:" + "b" * 64, "at": now},
                    "deployed_at": now,
                    "drift": [],
                    "rebooted_units": [],
                    "mailboxes": {
                        "primary": {
                            "present": True,
                            "running": True,
                            "config_safe": True,
                            "review_folder": "AI Reviewed",
                            "runtime_failures": [],
                            "log_failures": [],
                            "log_notes": [],
                            "last_poll_at": now - 10.0,
                        }
                    },
                },
                pub_dir=pub,
                seq=1,
                ttl_s=360.0,
                now=now,
            )
            moved_rows = [
                {
                    "uid": 101,
                    "uidvalidity": 7,
                    "message_id": "<m1@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": 200,
                },
                {
                    "uid": 102,
                    "uidvalidity": 7,
                    "message_id": "<m2@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": 201,
                },
                {
                    "uid": 103,
                    "uidvalidity": 7,
                    "message_id": "<m3@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": now - 60.0,
                },
            ]
            rv_doc = {
                "checked_at": now,
                "items": {
                    "7:101": {"outcome": "review_verified", "folder": "AI Reviewed", "found_uids": [501], "verified_at": now},
                    "7:102": {"outcome": "operator_relocated", "folder": "Junk", "found_uids": [99], "verified_at": now},
                },
            }
            rc, latest, alarms = self._run_socketless_tick(
                pub_dir=pub, run_dir=run_dir, mail_rows=moved_rows, review_verify_doc=rv_doc
            )
            self.assertEqual(rc, 0)
            self.assertEqual(latest["failures"], [])
            self.assertEqual(latest["mailboxes"]["primary"]["review_verified"], [101])
            self.assertEqual(latest["mailboxes"]["primary"]["operator_relocated"][0]["folder"], "Junk")
            self.assertEqual(latest["mailboxes"]["primary"]["review_verify_pending"], [103])
            self.assertEqual(alarms, [])

    def test_socketless_deploy_watch_fails_closed_on_stale_pending_corrupt_or_invalid_review_verify(self):
        from dokimasia import admin_controller as ac

        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            run_dir = Path(tmp) / "run"
            pub.mkdir()
            run_dir.mkdir()
            ac.publish_snapshot(
                "admin-deploy-watch.json",
                {
                    "record_error": None,
                    "record_meta": None,
                    "deployed_at": now,
                    "drift": [],
                    "rebooted_units": [],
                    "mailboxes": {
                        "primary": {
                            "present": True,
                            "running": True,
                            "config_safe": True,
                            "review_folder": "AI Reviewed",
                            "runtime_failures": [],
                            "log_failures": [],
                            "log_notes": [],
                            "last_poll_at": now - 10.0,
                        }
                    },
                },
                pub_dir=pub,
                seq=1,
                ttl_s=360.0,
                now=now,
            )
            stale_row = [
                {
                    "uid": 301,
                    "uidvalidity": 7,
                    "message_id": "<stale@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": now - 3600.0,
                },
                {
                    "uid": 302,
                    "uidvalidity": 7,
                    "message_id": "<bad@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": now - 60.0,
                },
            ]
            # 1. Stale unverified row (> 1200s) + unknown outcome both fail loudly without rollback.
            rv_doc = {
                "checked_at": now,
                "items": {"7:302": {"outcome": "bogus_status", "verified_at": now}},
            }
            rc, latest, _alarms = self._run_socketless_tick(
                pub_dir=pub, run_dir=run_dir, mail_rows=stale_row, review_verify_doc=rv_doc, rollback_phase="pre-017"
            )
            self.assertEqual(rc, 1)
            reasons = {f["reason"] for f in latest["failures"]}
            self.assertIn("review_verify_missing_or_stale", reasons)
            self.assertIn("review_verify_invalid_outcome", reasons)
            self.assertEqual(latest.get("rollback"), {})

            # 2. Corrupt review_verify JSON fails loudly.
            rc2, latest2, _ = self._run_socketless_tick(
                pub_dir=pub, run_dir=run_dir, mail_rows=stale_row[:1], review_verify_doc="not-a-dict", rollback_phase="pre-017"
            )
            self.assertEqual(rc2, 1)
            self.assertTrue(any(f["reason"] == "review_verify_corrupt" for f in latest2["failures"]))

    def test_socketless_deploy_watch_catches_missing_moved_mail_and_holds_rollback(self):
        from dokimasia import admin_controller as ac

        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            run_dir = Path(tmp) / "run"
            pub.mkdir()
            run_dir.mkdir()
            ac.publish_snapshot(
                "admin-deploy-watch.json",
                {
                    "record_error": None,
                    "record_meta": None,
                    "deployed_at": now,
                    "drift": [],
                    "rebooted_units": [],
                    "mailboxes": {
                        "primary": {
                            "present": True,
                            "running": True,
                            "config_safe": True,
                            "review_folder": "AI Reviewed",
                            "runtime_failures": [],
                            "log_failures": [],
                            "log_notes": [],
                            "last_poll_at": now - 10.0,
                        }
                    },
                },
                pub_dir=pub,
                seq=1,
                ttl_s=360.0,
                now=now,
            )
            moved_rows = [
                {
                    "uid": 555,
                    "uidvalidity": 7,
                    "message_id": "<lost@example.test>",
                    "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                    "status": "classified",
                    "first_seen": 200,
                }
            ]
            rv_doc = {
                "checked_at": now,
                "items": {"7:555": {"outcome": "moved_message_missing_in_review", "verified_at": now}},
            }
            rc, latest, alarms = self._run_socketless_tick(
                pub_dir=pub, run_dir=run_dir, mail_rows=moved_rows, review_verify_doc=rv_doc, rollback_phase="pre-017"
            )
            self.assertEqual(rc, 1)
            self.assertTrue(any(f["reason"] == "moved_message_missing_in_review" for f in latest["failures"]))
            # Socketless ops MUST hold rollback even on pre-017 and send the RED operator alarm.
            self.assertEqual(latest.get("rollback_held"), ["primary"])
            self.assertEqual(latest.get("rollback"), {})
            self.assertTrue(alarms)

    def test_socketless_deploy_watch_fails_closed_on_missing_admin_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            run_dir = Path(tmp) / "run"
            pub.mkdir()
            run_dir.mkdir()
            rc, latest, alarms = self._run_socketless_tick(pub_dir=pub, run_dir=run_dir)
            self.assertEqual(rc, 1)
            self.assertTrue(any(f.get("reason") == "admin_snapshot_missing" for f in latest["failures"]))
            self.assertTrue(alarms)


class TestOpsAndClusterStatusAdminPubFallbacks(unittest.TestCase):
    def test_ops_deploy_watch_interval_uses_admin_pub_deployed_at(self):
        from dokimasia import admin_controller as ac
        from dokimasia import ops

        now = 1_750_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            pub.mkdir()
            ac.publish_snapshot(
                "admin-deploy-watch.json",
                {"deployed_at": now - 60.0, "drift": [], "mailboxes": {}},
                pub_dir=pub,
                seq=1,
                ttl_s=360.0,
                now=now,
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub)}, clear=False):
                interval = ops.deploy_watch_interval(now, deployed_path=Path(tmp) / "missing-deployed.json")
            self.assertEqual(interval, ops.POST_DEPLOY_WATCH_INTERVAL_S)

    def test_cluster_status_reads_admin_integrity_when_local_missing(self):
        from dokimasia import admin_controller as ac
        from dokimasia import cluster_status as cs

        now = 1_750_000_000.0
        with tempfile.TemporaryDirectory() as tmp:
            pub = Path(tmp) / "pub"
            st = Path(tmp) / "state"
            pub.mkdir()
            st.mkdir()
            ac.publish_snapshot(
                "admin-integrity.json",
                {"report": _sample_integrity_report(now - 20.0, verdict="ok")},
                pub_dir=pub,
                seq=1,
                ttl_s=600.0,
                now=now - 20.0,
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub)}, clear=False):
                local = cs.read_local_state_fallback(state_dir=st, now=now)
            self.assertIsNotNone(local["integrity"])
            self.assertEqual(local["integrity"]["verdict"], "ok")
            self.assertFalse(local["integrity"]["stale"])


class TestWorkerReviewVerifyReadOnlyImap(unittest.TestCase):
    def test_verify_moved_reviews_once_uses_readonly_examine_and_redacts_message_ids(self):
        from dokimasia import worker_jobs as wj

        now = 1_750_000_000.0
        written_meta: dict[str, str] = {}
        selected_calls: list[tuple[str, bool]] = []

        class _FakeConn:
            def __init__(self, box):
                self._box = box

            def uid(self, cmd, _unused, _hdr, _field, mid):
                assert cmd == "SEARCH"
                folder = self._box.current_folder
                if mid == "<ok@example.test>" and folder == "AI Reviewed":
                    return "OK", [b"501"]
                if mid == "<reloc@example.test>" and folder == "Junk":
                    return "OK", [b"99"]
                return "OK", [b""]

        class _FakeBox:
            def __init__(self):
                self.current_folder = None
                self.conn = _FakeConn(self)
                self.closed = False

            def connect(self):
                pass

            def select(self, folder, readonly=False):
                selected_calls.append((folder, readonly))
                self.current_folder = folder

            def close(self):
                self.closed = True

        mail_rows = [
            {
                "uid": 10,
                "uidvalidity": 5,
                "message_id": "<ok@example.test>",
                "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                "first_seen": now - 60,
            },
            {
                "uid": 11,
                "uidvalidity": 5,
                "message_id": "<reloc@example.test>",
                "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                "first_seen": now - 50,
            },
            {
                "uid": 12,
                "uidvalidity": 5,
                "message_id": "<missing@example.test>",
                "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                "first_seen": now - 40,
            },
        ]

        class _FakeCur:
            def __init__(self):
                self._one = None
                self._all = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                s = " ".join(sql.split())
                if s.startswith("SELECT v FROM dokimasia.meta"):
                    self._one = {"v": written_meta[params[0]]} if params[0] in written_meta else None
                elif s.startswith("SELECT uid, uidvalidity"):
                    self._all = list(mail_rows)
                elif s.startswith("INSERT INTO dokimasia.meta"):
                    written_meta[params[0]] = params[1]

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._all

        class _FakePgConn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self, **kw):
                return _FakeCur()

            def commit(self):
                pass

        fake_pg = types.SimpleNamespace(connect=lambda *a, **k: _FakePgConn())
        fake_extras = types.SimpleNamespace(RealDictCursor=object)
        cfg = types.SimpleNamespace(
            imap=types.SimpleNamespace(host="imap.example", port=993, mailbox="user@example.test", password="secret"),
            folders=types.SimpleNamespace(review="AI Reviewed"),
        )
        fake_box = _FakeBox()
        with mock.patch.dict(os.sys.modules, {"psycopg2": fake_pg, "psycopg2.extras": fake_extras}):
            res = wj.verify_moved_reviews_once(
                cfg,
                "postgresql://worker@postgres/dokimasia",
                now=now,
                mailbox_factory=lambda _cfg: fake_box,
            )

        self.assertTrue(res["ok"])
        self.assertEqual(res["checked"], 3)
        self.assertTrue(fake_box.closed)
        # Every IMAP select MUST be readonly=True (EXAMINE — never sets \Seen).
        self.assertTrue(selected_calls)
        self.assertTrue(all(ro is True for _, ro in selected_calls))

        raw_meta = written_meta["review_verify:user@example.test"]
        # Zero Message-IDs or secrets leaked into dokimasia.meta.
        self.assertNotIn("<ok@example.test>", raw_meta)
        self.assertNotIn("<missing@example.test>", raw_meta)
        self.assertNotIn("secret", raw_meta)
        doc = json.loads(raw_meta)
        self.assertEqual(doc["items"]["5:10"]["outcome"], "review_verified")
        self.assertEqual(doc["items"]["5:11"]["outcome"], "operator_relocated")
        self.assertEqual(doc["items"]["5:11"]["folder"], "Junk")
        self.assertEqual(doc["items"]["5:12"]["outcome"], "moved_message_missing_in_review")

    def test_verify_moved_reviews_tolerates_missing_legacy_folder_and_respects_missing_ttl(self):
        import imaplib
        from dokimasia import worker_jobs as wj

        now = 1_750_000_000.0
        written_meta: dict[str, str] = {}
        connect_count = 0
        selected_calls: list[tuple[str, bool]] = []

        class _FakeConn:
            def __init__(self, box):
                self._box = box

            def uid(self, cmd, _unused, _hdr, _field, mid):
                assert cmd == "SEARCH"
                if mid == "<in-quar@example.test>" and self._box.current_folder == "AI Quarantine":
                    return "OK", [b"77"]
                return "OK", [b""]

        class _FakeBox:
            def __init__(self, *, missing_folders: set[str]):
                self.current_folder = None
                self.conn = _FakeConn(self)
                self.missing_folders = set(missing_folders)
                self.closed = False

            def connect(self):
                nonlocal connect_count
                connect_count += 1

            def select(self, folder, readonly=False):
                selected_calls.append((folder, readonly))
                if folder in self.missing_folders:
                    raise RuntimeError(f"SELECT {folder} failed: [b\"[NONEXISTENT] Mailbox doesn't exist: {folder}\"]")
                self.current_folder = folder

            def close(self):
                self.closed = True

        mail_rows = [
            {
                "uid": 20,
                "uidvalidity": 5,
                "message_id": "<in-quar@example.test>",
                "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                "first_seen": now - 1000,
            },
            {
                "uid": 21,
                "uidvalidity": 5,
                "message_id": "<gone@example.test>",
                "decision_evidence": json.dumps({"result": {"copied": True, "moved": True, "folder": "AI Reviewed"}}),
                "first_seen": now - 900,
            },
        ]

        class _FakeCur:
            def __init__(self):
                self._one = None
                self._all = []

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def execute(self, sql, params=None):
                s = " ".join(sql.split())
                if s.startswith("SELECT v FROM dokimasia.meta"):
                    self._one = {"v": written_meta[params[0]]} if params[0] in written_meta else None
                elif s.startswith("SELECT uid, uidvalidity"):
                    self._all = list(mail_rows)
                elif s.startswith("INSERT INTO dokimasia.meta"):
                    written_meta[params[0]] = params[1]

            def fetchone(self):
                return self._one

            def fetchall(self):
                return self._all

        class _FakePgConn:
            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def cursor(self, **kw):
                return _FakeCur()

            def commit(self):
                pass

        fake_pg = types.SimpleNamespace(connect=lambda *a, **k: _FakePgConn())
        fake_extras = types.SimpleNamespace(RealDictCursor=object)
        cfg = types.SimpleNamespace(
            imap=types.SimpleNamespace(host="imap.example", port=993, mailbox="user@example.test", password="secret"),
            folders=types.SimpleNamespace(review="AI Quarantine"),
        )

        # 1. Legacy "AI Reviewed" and "Trash" do not exist on IMAP -> must NOT raise RuntimeError!
        with mock.patch.dict(os.sys.modules, {"psycopg2": fake_pg, "psycopg2.extras": fake_extras}):
            res1 = wj.verify_moved_reviews_once(
                cfg,
                "postgresql://worker@postgres/dokimasia",
                now=now,
                mailbox_factory=lambda _cfg: _FakeBox(missing_folders={"AI Reviewed", "Trash"}),
            )
            self.assertTrue(res1["ok"])
            self.assertEqual(res1["checked"], 2)
            self.assertEqual(connect_count, 1)
            doc1 = json.loads(written_meta["review_verify:user@example.test"])
            self.assertEqual(doc1["checked_at"], round(now, 3))
            self.assertEqual(doc1["items"]["5:20"]["outcome"], "review_verified")
            self.assertEqual(doc1["items"]["5:20"]["folder"], "AI Quarantine")
            self.assertEqual(doc1["items"]["5:21"]["outcome"], "moved_message_missing_in_review")
            self.assertNotIn("folder_missing", doc1["items"]["5:21"])

            # 2. Second run 5 minutes later MUST reuse cached missing-item TTL without re-connecting to IMAP!
            res2 = wj.verify_moved_reviews_once(
                cfg,
                "postgresql://worker@postgres/dokimasia",
                now=now + 300.0,
                mailbox_factory=lambda _cfg: _FakeBox(missing_folders={"AI Reviewed", "Trash"}),
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["checked"], 0)
            self.assertEqual(connect_count, 1)
            doc2 = json.loads(written_meta["review_verify:user@example.test"])
            self.assertEqual(doc2["checked_at"], round(now + 300.0, 3))

            # 3. After REVIEW_VERIFY_MISSING_TTL_S expires, re-checks IMAP; when ALL quarantine folders are missing, sets folder_missing=True
            res3 = wj.verify_moved_reviews_once(
                cfg,
                "postgresql://worker@postgres/dokimasia",
                now=now + wj.REVIEW_VERIFY_MISSING_TTL_S + 10.0,
                mailbox_factory=lambda _cfg: _FakeBox(missing_folders={"AI Quarantine", "AI Reviewed", "Junk", "Trash"}),
            )
            self.assertTrue(res3["ok"])
            self.assertEqual(res3["checked"], 2)
            self.assertEqual(connect_count, 2)
            doc3 = json.loads(written_meta["review_verify:user@example.test"])
            self.assertEqual(doc3["items"]["5:21"]["outcome"], "moved_message_missing_in_review")
            self.assertTrue(doc3["items"]["5:21"].get("folder_missing"))

            # 4. If NO folders (not even INBOX) can be selected, MUST raise RuntimeError
            with self.assertRaises(RuntimeError) as ctx_none:
                wj._verify_review_location_ro(
                    _FakeBox(missing_folders={"AI Quarantine", "AI Reviewed", "Junk", "Trash", "INBOX"}),
                    "<any@example.test>",
                    review_folder="AI Reviewed",
                )
            self.assertEqual(str(ctx_none.exception), "review_verify_no_selectable_folders")
            self.assertEqual(wj._safe_review_verify_error_reason(ctx_none.exception), "no_selectable_folders")

        # 5. Genuine IMAP transport / auth errors still propagate cleanly and map to safe reason codes
        class _AbortBox:
            def select(self, folder, readonly=False):
                raise imaplib.IMAP4.abort("socket EOF with secret-token-12345")

        with self.assertRaises(imaplib.IMAP4.abort) as ctx_abort:
            wj._verify_review_location_ro(_AbortBox(), "<mid@example.test>", review_folder="AI Quarantine")
        reason = wj._safe_review_verify_error_reason(ctx_abort.exception)
        self.assertEqual(reason, "imap_abort")
        self.assertNotIn("secret-token-12345", reason)


if __name__ == "__main__":
    unittest.main()
