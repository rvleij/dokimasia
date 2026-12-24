"""Unit and HTTP-level tests for Issue #1: Version identifier & Cluster Status dashboard."""
from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import tempfile
import threading
import unittest
from unittest import mock
import urllib.error
import urllib.request

import dokimasia
from dokimasia import cards, cluster_status, decision_pages, i18n, portal_pages
from dokimasia.decision_access import DecisionAccess, Permission, PinnedProxyIdentity


class _DummyCursor:
    def __init__(self, *, fail_mig: bool = False):
        self.fail_mig = fail_mig
        self._last = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        s = " ".join(str(sql).split())
        if s.startswith("SELECT 1"):
            self._last = [{"ok": 1}]
        elif "FROM schema_migration" in s:
            if self.fail_mig:
                from psycopg2.errors import InsufficientPrivilege
                raise InsufficientPrivilege("permission denied")
            self._last = [{"max_v": 31, "applied_at": datetime(2026, 12, 8, 13, 0, tzinfo=timezone.utc)}]
        elif "FROM portal_mail_stream" in s:
            self._last = [{"mailbox": "alice@example.com", "count_24h": 42, "last_seen": 1796810000}]
        elif "FROM meta" in s:
            self._last = [{"k": "last_uid:alice@example.com", "v": "12345"}]
        else:
            self._last = []

    def fetchone(self):
        return self._last[0] if self._last else None

    def fetchall(self):
        return list(self._last)


class _DummyConn:
    def __init__(self, *, fail_mig: bool = False):
        self.fail_mig = fail_mig

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def cursor(self, cursor_factory=None):
        return _DummyCursor(fail_mig=self.fail_mig)

    def close(self):
        pass


class ClusterStatusUnitTests(unittest.TestCase):
    def test_validate_status_url_ssrf_allowlist_and_proxy_disabled(self):
        for good, expected in (
            ("http://status:8794", "http://status:8794"),
            ("http://dokimasia-status:8794/", "http://dokimasia-status:8794"),
            ("http://127.0.0.1:8794", "http://127.0.0.1:8794"),
            ("http://localhost:8794", "http://localhost:8794"),
            ("http://[::1]:8794", "http://[::1]:8794"),
        ):
            self.assertEqual(cluster_status.validate_status_url(good), expected)

        for bad in (
            "",
            "https://127.0.0.1:8794",
            "http://127.0.0.1:0",
            "http://169.254.169.254:80",
            "http://evil.example.com:8794",
            "http://user:pass@127.0.0.1:8794",
            "http://127.0.0.1:8794/cluster",
            "http://127.0.0.1:8794?x=1",
        ):
            with self.assertRaises(ValueError, msg=bad):
                cluster_status.validate_status_url(bad)

        # Loopback must be probed before bare `status` (avoids MagicDNS/LAN spoofing in host-network mode)
        self.assertEqual(cluster_status.DEFAULT_STATUS_CANDIDATES[0], "http://127.0.0.1:8794")
        # ProxyHandler({}) registers zero *_open methods so OpenerDirector has no active proxy handler
        proxy_handlers = [
            h for h in cluster_status._NO_REDIRECT_OPENER.handlers
            if isinstance(h, urllib.request.ProxyHandler) and getattr(h, "proxies", {})
        ]
        self.assertEqual(proxy_handlers, [])

    def test_completed_oneshot_migrate_is_healthy_and_failed_migrate_is_degraded(self):
        migrate_ok = {"name": "dokimasia-migrate-1", "service": "migrate", "status": "exited", "running": False, "exit_code": 0, "health": "none"}
        migrate_fail = {"name": "dokimasia-migrate-1", "service": "migrate", "status": "exited", "running": False, "exit_code": 1, "health": "none"}
        app_ok = {"name": "dokimasia-portal-1", "service": "portal", "status": "running", "running": True, "exit_code": 0, "health": "healthy"}

        self.assertTrue(cluster_status.is_completed_oneshot(migrate_ok))
        self.assertTrue(cluster_status.is_container_ok(migrate_ok))
        self.assertFalse(cluster_status.is_completed_oneshot(migrate_fail))
        self.assertFalse(cluster_status.is_container_ok(migrate_fail))

        with i18n.use_language("en"):
            self.assertIn("Completed", portal_pages._container_state_badge(migrate_ok))
            self.assertIn("badge-ok", portal_pages._container_state_badge(migrate_ok))
            self.assertIn("Stopped", portal_pages._container_state_badge(migrate_fail))
            self.assertIn("badge-risk", portal_pages._container_state_badge(migrate_fail))

        with mock.patch.object(
            cluster_status,
            "fetch_status_service",
            return_value={"containers": [app_ok, migrate_ok], "integrity": {"verdict": "ok", "stale": False}},
        ):
            snap = cluster_status.build_status_snapshot(_DummyConn(fail_mig=True), [])
        self.assertEqual(snap["overall"], "healthy")
        self.assertEqual(snap["containers_healthy"], 2)
        self.assertEqual(snap["containers_unhealthy"], 0)

        # Stale integrity report must degrade overall status
        with mock.patch.object(
            cluster_status,
            "fetch_status_service",
            return_value={"containers": [app_ok, migrate_ok], "integrity": {"verdict": "ok", "stale": True}},
        ):
            snap_stale = cluster_status.build_status_snapshot(_DummyConn(fail_mig=True), [])
        self.assertEqual(snap_stale["overall"], "degraded")

        # Bad/non-finite/bool timestamps must never raise
        for bad_ts in (True, False, float("nan"), float("inf"), -float("inf"), 1e30, -5):
            self.assertEqual(portal_pages._iso_or_epoch_stamp(bad_ts), "—")

    def test_collect_docker_stack_extracts_only_non_secret_fields(self):
        inspect_payload = [
            {
                "Name": "/dokimasia-postgres",
                "Image": "sha256:" + "a" * 64,
                "RestartCount": 0,
                "State": {"Status": "running", "Running": True, "ExitCode": 0, "StartedAt": "2026-12-01T00:00:00Z", "Health": {"Status": "healthy"}},
                "Config": {
                    "Image": "pgvector/pgvector:pg17",
                    "Env": ["POSTGRES_PASSWORD=SUPER_SECRET_VALUE"],
                    "Cmd": ["postgres", "-c", "max_connections=40"],
                    "Labels": {"com.docker.compose.service": "postgres"},
                },
                "Mounts": [{"Source": "/secret/host/path", "Destination": "/var/lib/postgresql/data"}],
            },
            {
                "Name": "/dokimasia-ops",
                "Image": "sha256:" + "b" * 64,
                "RestartCount": 2,
                "State": {"Status": "running", "Running": True, "ExitCode": 0, "StartedAt": "2026-12-09T09:00:00Z", "Health": {"Status": "healthy"}},
                "Config": {
                    "Image": "dokimasia:deploy-20261209-1d50096",
                    "Env": ["OPENAI_API_KEY=sk-secret-never-leak"],
                    "Labels": {
                        "com.docker.compose.service": "ops",
                        "org.opencontainers.image.version": "1.0.1",
                        "org.opencontainers.image.revision": "1d50096bd3583ac0883d46a51d11cb6742e67448",
                        "org.dokimasia.build.manifest_sha": "c" * 64,
                    },
                },
            },
        ]

        def fake_docker(args):
            if args[1] == "ps":
                return "a1b2c3d4e5f6\n112233445566\n"
            if args[1] == "inspect":
                return json.dumps(inspect_payload)
            raise AssertionError(f"unexpected docker args: {args}")

        integ = {"units": {"ops": {"container": "dokimasia-ops", "state": "ok"}}}
        rows = cluster_status.collect_docker_stack(run=fake_docker, integrity_report=integ)
        self.assertEqual([r["name"] for r in rows], ["dokimasia-ops", "dokimasia-postgres"])
        serialized = json.dumps(rows)
        self.assertNotIn("SUPER_SECRET_VALUE", serialized)
        self.assertNotIn("sk-secret-never-leak", serialized)
        self.assertNotIn("/secret/host/path", serialized)
        self.assertEqual(rows[0]["integrity_state"], "ok")
        self.assertTrue(rows[0]["attested"])
        self.assertEqual(rows[0]["version"], "1.0.1")
        self.assertEqual(rows[0]["revision"], "1d50096bd358")
        self.assertEqual(rows[0]["restarts"], 2)
        self.assertIsNone(rows[1]["integrity_state"])

    def test_read_local_state_fallback_reads_ops_and_watchdog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "ops").mkdir()
            (root / "watchdog").mkdir()
            now = 1796810000.0
            (root / "ops" / "scheduler.json").write_text(json.dumps({
                "heartbeat": now - 10,
                "jobs": {"health": {"returncode": 0, "finished_at": now - 5, "success_at": now - 5}},
            }), encoding="utf-8")
            (root / "watchdog" / "state.json").write_text(json.dumps({
                "checked_at": now - 20,
                "mailboxes": {"alice": {"ok": True, "health": "healthy", "poll_at": now - 15, "reasons": []}},
            }), encoding="utf-8")
            (root / "ops" / "auto-update.json").write_text(json.dumps({
                "enabled": True,
                "channel": "releases",
                "mode": "apply",
                "deployment_mode": "compose",
                "status": "update_available",
                "checked_at": now - 12,
                "current_version": "2026.12.4",
                "current_sha": "a" * 40,
                "available_version": "2099.1.0",
                "available_sha": "b" * 40,
                "last_backup": "/state/backups/pre-update-1.dump",
                "PGPASSWORD": "must-not-leak",
                "cached_tag_meta": {"secret": "internal"},
            }), encoding="utf-8")
            st = cluster_status.read_local_state_fallback(state_dir=root, now=now)
            self.assertTrue(st["ops"]["ok"])
            self.assertEqual(st["ops"]["jobs"][0]["name"], "health")
            self.assertTrue(st["watchdog"]["mailboxes"]["alice"]["ok"])
            au_st = st["auto_update"]
            self.assertEqual(au_st["status"], "update_available")
            self.assertEqual(au_st["last_backup"], "pre-update-1.dump")
            self.assertNotIn("PGPASSWORD", au_st)
            self.assertNotIn("cached_tag_meta", au_st)

    def test_status_dashboard_renders_trilingual_and_escapes_html(self):
        sample = {
            "checked_at": datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc),
            "overall": "healthy",
            "runtime": {
                "version": dokimasia.__version__,
                "display_version": f"v{dokimasia.__version__}",
                "python_version": "3.14.10",
                "attested": True,
                "manifest_sha": "abcdef012345",
                "revision": "1d50096bd358",
                "instance": {"language": "en", "timezone": "UTC", "auth_mode": "basic_session", "notify_backend": "none"},
            },
            "deployment": {"tag": "dokimasia:deploy-20261209-1d50096", "commit": "1d50096bd358", "at": 1796810000.0, "origin": "deploy"},
            "database": {"ok": True, "latency_ms": 1.2, "schema_version": 31, "schema_applied_at": None},
            "cluster_available": True,
            "containers": [{
                "name": "dokimasia-<evil>",
                "service": "ops",
                "status": "running",
                "running": True,
                "health": "healthy",
                "started_at": "2026-12-09T09:00:00Z",
                "restarts": 1,
                "image": "dokimasia:deploy-20261209-1d50096",
                "image_id": "sha256:1234567890ab",
                "version": "1.0.1",
                "revision": "1d50096bd358",
                "attested": True,
                "integrity_state": "ok",
            }],
            "containers_total": 1,
            "containers_running": 1,
            "containers_healthy": 1,
            "containers_unhealthy": 0,
            "mailboxes": [{
                "label": "primary",
                "mailbox": "primary@example.com",
                "last_uid": "999",
                "count_24h": 12,
                "last_seen": 1796809000.0,
                "health_ok": True,
                "health_detail": "ok",
                "poll_at": 1796809500.0,
            }],
            "mailboxes_checked": 1,
            "mailboxes_ok": 1,
            "integrity": {"verdict": "ok", "stale": False},
            "ops": {"ok": True, "age_s": 5.0, "jobs": [{"name": "health", "returncode": 0, "running": False}]},
        }
        for lang, heading in (
            ("en", "System &amp; Cluster Status"),
            ("nl", "Systeem- &amp; Clusterstatus"),
            ("de", "System- &amp; Cluster-Status"),
        ):
            with i18n.use_language(lang):
                rendered = portal_pages.status_dashboard(sample, ["primary"], "")
            self.assertIn(heading, rendered)
            self.assertIn(f"v{dokimasia.__version__}", rendered)
            self.assertIn("dokimasia-&lt;evil&gt;", rendered)
            self.assertNotIn("dokimasia-<evil>", rendered)
            self.assertIn('weergave=status', rendered)

    def test_page_chrome_displays_version_and_gates_status_tab(self):
        with i18n.use_language("en"):
            member_html = decision_pages.page("Overview", "<p>Hi</p>", show_status=False)
            op_html = decision_pages.page("Overview", "<p>Hi</p>", show_status=True)
        expected_ver = f"v{dokimasia.__version__}"
        self.assertIn(expected_ver, member_html)
        self.assertNotIn("weergave=status", member_html)
        self.assertIn(expected_ver, op_html)
        self.assertIn("weergave=status", op_html)

    def test_status_dashboard_renders_auto_update_panel_and_disabled_state(self):
        from datetime import datetime, timezone
        from dokimasia import i18n, portal_pages
        base_data = {
            "checked_at": datetime(2026, 12, 9, 10, 0, tzinfo=timezone.utc),
            "overall": "healthy",
            "containers": [],
            "mailboxes_checked": 0,
            "mailboxes_ok": 0,
            "integrity": None,
            "ops": None,
            "auto_update": None,
        }
        with i18n.use_language("en"):
            disabled_html = portal_pages.status_dashboard(base_data, ["primary"], "")
            self.assertIn(i18n.t("status.auto_update.disabled"), disabled_html)

        enabled_data = dict(base_data, auto_update={
            "enabled": True,
            "channel": "releases",
            "mode": "apply",
            "deployment_mode": "compose",
            "status": "blocked",
            "checked_at": 1796810000.0,
            "current_version": "2026.12.4",
            "current_sha": "aaaa111",
            "available_version": "2099.1.0",
            "available_sha": "bbbb222",
            "last_backup": "pre-update-1.dump",
            "blocked_sha": "bbbb222",
            "blocked_reason": "<script>alert(1)</script>",
        })
        for lang in ("en", "nl", "de"):
            with i18n.use_language(lang):
                html = portal_pages.status_dashboard(enabled_data, ["primary"], "")
            self.assertIn("2099.1.0", html)
            self.assertIn("bbbb222", html)
            self.assertIn("pre-update-1.dump", html)
            self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
            self.assertNotIn("<script>alert(1)</script>", html)
            self.assertIn('role="alert"', html)
            self.assertIn('class="panel urgent-banner"', html)
            self.assertIn('href="#auto-update"', html)
            self.assertIn('id="auto-update"', html)

        misconf_data = dict(base_data, auto_update={
            "enabled": True,
            "channel": "releases",
            "mode": "apply",
            "status": "misconfigured",
            "available_version": "2099.1.0",
            "available_sha": "cccc333",
            "last_result": "missing socket",
        })
        with i18n.use_language("en"):
            misconf_html = portal_pages.status_dashboard(misconf_data, ["primary"], "")
        self.assertIn('role="alert"', misconf_html)
        self.assertIn('class="panel mailclient-banner"', misconf_html)
        self.assertIn("missing socket", misconf_html)
        self.assertIn('href="#auto-update"', misconf_html)

        for ok_status in ("up_to_date", "updated", "update_available", "idle", "disabled", "error"):
            ok_data = dict(base_data, auto_update={
                "enabled": True,
                "channel": "releases",
                "mode": "apply",
                "status": ok_status,
            })
            with i18n.use_language("en"):
                ok_html = portal_pages.status_dashboard(ok_data, ["primary"], "")
            self.assertNotIn('id="status-auto-update-alert"', ok_html)

    def test_build_status_snapshot_degrades_overall_on_auto_update_failures(self):
        app_ok = {"name": "dokimasia-portal-1", "service": "portal", "status": "running", "running": True, "exit_code": 0, "health": "healthy"}
        for bad_au in ("misconfigured", "failed", "blocked", "action_required"):
            with self.subTest(status=bad_au), mock.patch.object(
                cluster_status,
                "fetch_status_service",
                return_value={
                    "containers": [app_ok],
                    "integrity": {"verdict": "ok", "stale": False},
                    "auto_update": {"status": bad_au, "last_result": "err"},
                },
            ):
                snap = cluster_status.build_status_snapshot(_DummyConn(fail_mig=True), [])
            self.assertEqual(snap["overall"], "degraded")

        for ok_au in ("up_to_date", "updated", "update_available", "idle", "disabled", "error"):
            with self.subTest(status=ok_au), mock.patch.object(
                cluster_status,
                "fetch_status_service",
                return_value={
                    "containers": [app_ok],
                    "integrity": {"verdict": "ok", "stale": False},
                    "auto_update": {"status": ok_au},
                },
            ):
                snap = cluster_status.build_status_snapshot(_DummyConn(fail_mig=True), [])
            self.assertEqual(snap["overall"], "healthy")


class StatusDashboardHTTPAuthTests(unittest.TestCase):
    def setUp(self):
        import os
        from dokimasia import card_server, instance
        from dokimasia.decision_access import identity_provider_from_instance
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        inst_path = Path(self.tmp.name) / "instance.toml"
        inst_path.write_text(
            '[instance]\nlanguage = "en"\ntimezone = "UTC"\n\n'
            '[portal]\nenabled = true\nauth_mode = "tailscale"\n\n'
            '[portal.principals.op]\nlogin = "op@example.com"\nmailboxes = ["alice", "bob"]\n\n'
            '[portal.principals.member]\nlogin = "member@example.com"\nmailboxes = ["bob"]\n\n'
            '[notifications]\nbackend = "none"\n\n'
            '[mailboxes.alice]\naddress = "alice@example.com"\nrole = "operator"\n\n'
            '[mailboxes.bob]\naddress = "bob@example.com"\nrole = "member"\n',
            encoding="utf-8",
        )
        self.enterContext(mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}))
        cfg = instance.load_instance(inst_path)
        acl = DecisionAccess.from_instance(cfg)
        provider = identity_provider_from_instance(cfg, acl)
        self.server = card_server.CardHTTPServer(
            ("127.0.0.1", 0),
            ensure_schema=False,
            decision_access=acl,
            identity_provider=provider,
            decision_writes=True,
            store_factory=lambda: _DummyConn(fail_mig=True),
        )
        self.port = self.server.server_address[1]
        t = threading.Thread(target=self.server.serve_forever, daemon=True)
        t.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(t.join, 5)
        self.addCleanup(self.server.shutdown)

    def _get(self, path: str, user: str) -> tuple[int, str]:
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            headers={"Tailscale-User-Login": user},
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, resp.read().decode("utf-8")
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode("utf-8")

    def test_case_report_lookup_is_operator_and_mailbox_scoped(self):
        from dokimasia import diagnostics, diagnostics_pages

        report = {'report': '## Synthetic case report', 'ref': 'M-123'}
        with (
            mock.patch.object(diagnostics, 'lookup', return_value=report) as lookup,
            mock.patch.object(cluster_status, 'build_status_snapshot') as snapshot,
        ):
            request = urllib.request.Request(
                f'http://127.0.0.1:{self.port}/?weergave=status&mailbox=bob&case=%23123',
                headers={'Tailscale-User-Login': 'op@example.com'},
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                body = response.read().decode()
                self.assertIn("script-src '" + diagnostics_pages.COPY_SCRIPT_HASH + "'",
                              response.headers['Content-Security-Policy'])
                self.assertEqual(response.headers['Cache-Control'], 'no-store')
            self.assertIn('## Synthetic case report', body)
            self.assertEqual(lookup.call_args.args[1:], (['bob'], '#123'))
            lookup.reset_mock()
            status, body = self._get('/?weergave=status&case=M-123', 'member@example.com')
            self.assertEqual(status, 403)
            self.assertNotIn('Synthetic case report', body)
            code, _ = self._get('/?weergave=status&case=invalid', 'op@example.com')
            self.assertEqual(code, 400)
            lookup.assert_not_called()
            snapshot.assert_not_called()

    def test_operator_can_access_status_and_non_operator_is_denied(self):
        fake_cluster = {
            "ok": True,
            "version": dokimasia.__version__,
            "checked_at": 1796810000,
            "deployment": {"tag": "dokimasia:deploy-20261209-1d50096", "commit": "1d50096bd358", "at": 1796810000.0, "origin": "deploy"},
            "integrity": {"verdict": "ok", "stale": False, "units": {}},
            "containers": [{
                "name": "dokimasia-alice", "service": "alice", "status": "running",
                "running": True, "health": "healthy", "started_at": "2026-12-09T09:00:00Z",
                "restarts": 0, "image": "dokimasia:deploy-20261209-1d50096",
                "image_id": "sha256:1234567890ab", "version": dokimasia.__version__,
                "revision": "1d50096bd358", "attested": True, "integrity_state": "ok",
            }],
            "mailboxes": {"alice": {"ok": True, "detail": "ok", "live": {"poll_at": 1796809900.0, "health": "healthy"}}},
        }
        with mock.patch.object(cluster_status, "fetch_status_service", return_value=fake_cluster):
            code, body = self._get("/?weergave=status", "op@example.com")
            self.assertEqual(code, 200)
            self.assertIn(f"v{dokimasia.__version__}", body)
            self.assertIn("dokimasia-alice", body)
            self.assertIn("dokimasia:deploy-20261209-1d50096", body)

            # Non-operator member must be denied (403) and never see operator cluster containers
            code_m, body_m = self._get("/?weergave=status", "member@example.com")
            self.assertEqual(code_m, 403)
            self.assertNotIn("dokimasia-alice", body_m)
            self.assertIn(f"v{dokimasia.__version__}", body_m)
            self.assertNotIn("weergave=status", body_m)

    def test_overview_auto_update_callout_operator_only(self):
        fake_stats = {
            "now": 1796810000.0,
            "days": None,
            "week": 0,
            "activity": {},
            "agent_harness": {},
        }
        fake_au = {
            "status": "update_available",
            "available_version": "2099.1.0",
            "available_sha": "bbbbbbb12345",
        }
        with mock.patch("dokimasia.decision_read.inbox", return_value=([], [], [], fake_stats)), \
             mock.patch.object(cluster_status, "read_auto_update_status", return_value=fake_au):
            code_op, body_op = self._get("/", "op@example.com")
            self.assertEqual(code_op, 200)
            self.assertIn("2099.1.0", body_op)
            self.assertIn("bbbbbbb", body_op)
            self.assertIn("weergave=status", body_op)

            # Non-operator member must NEVER see operator auto-update callout or version/SHA
            code_mem, body_mem = self._get("/", "member@example.com")
            self.assertEqual(code_mem, 200)
            self.assertNotIn("2099.1.0", body_mem)
            self.assertNotIn("bbbbbbb", body_mem)
            self.assertNotIn("weergave=status", body_mem)


if __name__ == "__main__":
    unittest.main()
