"""Tests for dokimasia.healthcheck (Fase 0 T0.4/T0.5 + Fase F7).

All network access is mocked: psycopg2.connect, DualStackIMAP4SSL and the docker
subprocess are patched. No test may open a socket, run docker, or print a secret.
"""

from __future__ import annotations

import ast
import datetime as dt
import io
import inspect
import os
import pathlib
import re
import sqlite3
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import dokimasia.healthcheck as hc


DB_ENV = {
    "PGHOST": "dokimasia-postgres",
    "PGPORT": "5432",
    "PGDATABASE": "dokimasia",
    "PGUSER": "dokimasia",
    "PGPASSWORD": "secret-db-password",
    "DOKIMASIA_USER": "robin",
}


# ---------------------------------------------------------------------------
# fake plumbing
# ---------------------------------------------------------------------------
def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class FakeCursor:
    """Returns canned results keyed on SQL signature fragments."""

    def __init__(self, results: dict[str, object]):
        self.results = results
        self.executed: list[str] = []

    def execute(self, sql, *a, **k):
        self.executed.append(sql)

    def fetchone(self):
        sql = self.executed[-1] if self.executed else ""
        for pattern, value in self.results.items():
            if pattern.lower() in sql.lower():
                return value
        return None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _fake_conn(vector_version="0.8.1", server_version="17.2", cursor_at=None,
               newest="2026-11-14 16:14", copies=12037, db_results=None):
    """Fake psycopg2 connection covering the db + baseline queries."""
    conn = mock.MagicMock(name="connection")
    conn.get_parameter_status.return_value = server_version
    results = dict(db_results or {})
    results.update({
        "select 1": (1,),
        "extname='vector'": (vector_version,) if vector_version is not None else None,
        "max_connections": ("40",) if vector_version is not None else None,
        "max(updated_at)": (cursor_at,) if cursor_at is not None else None,
        "max(first_seen)": (newest,),
        "msg_copy": (copies,),
    })
    conn.cursor.return_value = FakeCursor(results)
    return conn


def _fake_imap(status_ok=True):
    imap = mock.MagicMock(name="imap")
    imap.login.return_value = ("OK", [b"Logged in"])
    imap.status.return_value = ("OK", [b"INBOX (MESSAGES 12)"]) if status_ok \
        else ("NO", [b"nope"])
    imap.logout.return_value = ("BYE", [b"bye"])
    return imap


def _docker_result(stdout="", returncode=0):
    return mock.MagicMock(stdout=stdout, stderr="", returncode=returncode)


def _docker_ts(when: dt.datetime) -> str:
    return when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"


def run_main(env, db_conn=None, db_exc=None):
    """Patch env + mocks, call hc.main(argv=[]) capturing stdout. The docker
    subprocess is never allowed to run in tests."""
    db_kwargs = ({"side_effect": db_exc} if db_exc
                 else {"return_value": db_conn})
    os_patch = mock.patch.dict(os.environ, env, clear=True)
    db_patch = mock.patch("psycopg2.connect", **db_kwargs)
    sub_patch = mock.patch("dokimasia.healthcheck.subprocess.run",
                           side_effect=OSError("tests must not invoke docker"))
    buf = io.StringIO()
    with tempfile.TemporaryDirectory() as tmp, os_patch, db_patch, sub_patch, redirect_stdout(buf):
        os.environ['DOKIMASIA_OPS_STATE'] = tmp
        os.environ['DOKIMASIA_HEALTH_SOURCE_ROOT'] = tmp
        os.environ['DOKIMASIA_EXPECTED_STATE'] = str(pathlib.Path(tmp)/'expected.json')
        code = hc.main([])
    return code, buf.getvalue().splitlines()


# ---------------------------------------------------------------------------
# the three Fase F7 checks + the kept IMAP check
# ---------------------------------------------------------------------------
class DbCheckTest(unittest.TestCase):
    def test_ok_line_carries_vector_version_and_maxconn(self):
        conn = _fake_conn()
        ok, line = hc.check_db(conn)
        self.assertTrue(ok)
        self.assertEqual(line, "ok db=17.2 vector=0.8.1 maxconn=40")
        sqls = "\n".join(conn.cursor.return_value.executed)
        self.assertIn("select 1", sqls)
        self.assertIn("max_connections", sqls)

    def test_fail_when_vector_extension_missing(self):
        conn = _fake_conn(vector_version=None)
        ok, line = hc.check_db(conn)
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL db: vector extension missing")

    def test_fail_prints_exception_type_only(self):
        conn = mock.MagicMock()
        conn.cursor.side_effect = RuntimeError("boom with connection pw=hush")
        ok, line = hc.check_db(conn)
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL db: RuntimeError")
        self.assertNotIn("boom", line)

    def test_fail_when_connect_refused(self):
        code, lines = run_main(DB_ENV, db_exc=Exception("nope"))
        self.assertEqual(code, 1)
        self.assertEqual(lines[0], "FAIL db: Exception")
        self.assertEqual(lines[1], "FAIL baseline: not checked (db unreachable)")


class BaselineCheckTest(unittest.TestCase):
    def test_ok_line_reports_newest_first_seen_and_copy_count(self):
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=2))
        ok, line = hc.check_baseline(conn)
        self.assertTrue(ok)
        self.assertRegex(line, r"^ok baseline newest_first_seen=2026-11-14 16:14 "
                               r"copies=12037 cursor_age=2\.[0-9]h$")
        sqls = "\n".join(conn.cursor.return_value.executed)
        self.assertIn("dokimasia.cursor", sqls)
        self.assertIn("dokimasia.msg_copy", sqls)

    def test_fail_when_cursor_older_than_48h(self):
        stale = _utcnow() - dt.timedelta(hours=73)
        conn = _fake_conn(cursor_at=stale)
        ok, line = hc.check_baseline(conn)
        self.assertFalse(ok)
        self.assertIn("harvest cursor ", line)
        self.assertIn("is 73.0h old (max 48h)", line)

    def test_fail_when_no_cursor_rows(self):
        conn = _fake_conn(cursor_at=None)
        ok, line = hc.check_baseline(conn)
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL baseline: no cursor rows in schema dokimasia; "
                               "harvest never ran")

    def test_fail_on_query_error_is_type_only(self):
        conn = mock.MagicMock()
        conn.cursor.side_effect = RuntimeError("no such table")
        ok, line = hc.check_baseline(conn)
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL baseline: RuntimeError")

    def test_max_age_env_tunable(self):
        env = dict(DB_ENV, DOKIMASIA_BASELINE_MAX_AGE_H="24")
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=30))
        with mock.patch.dict(os.environ, env, clear=True):
            ok, line = hc.check_baseline(conn)
        self.assertIn("is 30.0h old (max 24h)", line)


class DryDaemonCheckTest(unittest.TestCase):
    def run_check(self, env_extra=None, results=None):
        def runner(argv, **kw):
            cmd = list(argv["args"])
            if cmd[:2] == ["docker", "inspect"]:
                return results["inspect"]
            if cmd[:2] == ["docker", "logs"]:
                return results["logs"]
            raise AssertionError(f"unexpected command {cmd}")
        # Explicit single-container compatibility mode; default four-container path
        # is exercised in test_watchdog with full inspect/poll fixtures.
        base = dict(DB_ENV, DOKIMASIA_DRY_CONTAINER='dokimasia-robin')
        base.update(env_extra or {})
        with mock.patch.dict(os.environ, base, clear=True), \
                mock.patch("dokimasia.healthcheck.subprocess.run") as runp:
            runp.side_effect = lambda cmd, **kw: runner({"args": cmd}, **kw)
            out = hc.check_dry_daemon()
            self.n_docker_calls = runp.call_count
        return out

    def test_skip_in_container_mode(self):
        env = dict(DB_ENV, DOKIMASIA_HEALTH_IN_CONTAINER="1")
        with mock.patch.dict(os.environ, env, clear=True):
            ok, line = hc.check_dry_daemon()
        self.assertTrue(ok)
        self.assertEqual(line, "skip dry daemon: not observable from inside the container")

    def test_ok_when_up_and_log_line_recent(self):
        log = (_docker_ts(_utcnow() - dt.timedelta(seconds=42))
               + " ok new=0 last_uid=17385 mode=dark\n")
        ok, line = self.run_check(
            results={"inspect": _docker_result("true\n"), "logs": _docker_result(log)})
        self.assertTrue(ok)
        self.assertRegex(line, r"^ok dry daemon last_log=4[0-9]s$")

    def test_fail_when_container_not_running(self):
        ok, line = self.run_check(
            results={"inspect": _docker_result("false\n", returncode=0),
                     "logs": None})
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL dry daemon: container dokimasia-robin not running")

    def test_fail_when_container_unknown(self):
        ok, line = self.run_check(
            results={"inspect": _docker_result("", returncode=1), "logs": None})
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL dry daemon: container dokimasia-robin not running")

    def test_fail_when_last_log_line_too_old(self):
        log = (_docker_ts(_utcnow() - dt.timedelta(hours=3))
               + " ok new=0 last_uid=17385 mode=dark\n")
        ok, line = self.run_check(
            results={"inspect": _docker_result("true\n"), "logs": _docker_result(log)})
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL dry daemon: last log line is 180.0m old (max 10m)")

    def test_fail_when_no_log_lines(self):
        ok, line = self.run_check(
            results={"inspect": _docker_result("true\n"), "logs": _docker_result("")})
        self.assertFalse(ok)
        self.assertEqual(line,
                         "FAIL dry daemon: container dokimasia-robin has no log lines")

    def test_log_file_source_never_touches_docker(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "dry.log"
            recent = _utcnow() - dt.timedelta(seconds=30)
            path.write_text("2026-11-15 20:00:56,978 INFO dokimasia: ok new=1 mode=dark\n"
                            f"{recent:%Y-%m-%d %H:%M:%S,%f} INFO dokimasia: ok new=0 mode=dark")
            env = dict(DB_ENV, DOKIMASIA_DRY_LOG_FILE=str(path))
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch("dokimasia.healthcheck.subprocess.run") as runp:
                ok, line = hc.check_dry_daemon()
                self.assertEqual(runp.call_count, 0)   # the log path replaces docker
        self.assertTrue(ok)
        self.assertRegex(line, r"^ok dry daemon last_log=\d+s$")

    def test_fail_when_fake_log_path_missing(self):
        env = dict(DB_ENV, DOKIMASIA_DRY_LOG_FILE="/tmp/f7-no-such-dry.log")
        with mock.patch.dict(os.environ, env, clear=True):
            ok, line = hc.check_dry_daemon()
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL dry daemon: log file not readable: /tmp/f7-no-such-dry.log")

    def test_fail_when_last_log_line_stale(self):
        stale = _utcnow() - dt.timedelta(hours=8)
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "dry.log"
            path.write_text(f"{stale:%Y-%m-%d %H:%M:%S,%f} INFO dokimasia: ok new=0")
            env = dict(DB_ENV, DOKIMASIA_DRY_LOG_FILE=str(path))
            with mock.patch.dict(os.environ, env, clear=True):
                ok, line = hc.check_dry_daemon()
        self.assertFalse(ok)
        self.assertEqual(line, "FAIL dry daemon: last log line is 480.0m old (max 10m)")


class LogTimestampTest(unittest.TestCase):
    def test_docker_rfc3339nano_prefix(self):
        parsed = hc._parse_line_ts("2026-11-15T21:30:02.432051479Z ok new=0 mode=dark")
        self.assertEqual(parsed, dt.datetime(2026, 11, 15, 21, 30, 2, 432051,
                                             tzinfo=dt.timezone.utc))

    def test_app_asctime(self):
        parsed = hc._parse_line_ts(
            "2026-11-15 21:30:02,431 INFO dokimasia: ok new=0 last_uid=17385 mode=dark")
        self.assertEqual(parsed, dt.datetime(2026, 11, 15, 21, 30, 2, 431000,
                                             tzinfo=dt.timezone.utc))

    def test_garbage_is_none(self):
        self.assertIsNone(hc._parse_line_ts("no timestamp anywhere here"))
        # a bare number must not be mistaken for a year
        self.assertIsNone(hc._parse_line_ts("17385 mails processed"))


class ImapCheckTest(unittest.TestCase):
    def test_ok_line(self):
        imap = _fake_imap()
        with mock.patch.dict(os.environ, dict(DB_ENV, DOKIMASIA_ROBIN_KEY="imap-app-password",
                                              DOKIMASIA_IMAP_HOST="imap.example.test"),
                             clear=True), \
                mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL", return_value=imap):
            ok, line = hc.check_imap()
        self.assertTrue(ok)
        self.assertEqual(line, "ok imap status")
        calls = [name for (name, _k, _v) in imap.method_calls]
        for forbidden in ("select", "fetch", "store", "append", "copy"):
            self.assertNotIn(forbidden, calls)

    def test_skip_without_key(self):
        with mock.patch.dict(os.environ, DB_ENV, clear=True):
            ok, line = hc.check_imap()
        self.assertTrue(ok)
        self.assertEqual(line, "skip imap: no key in environment")


class MainIntegrationTest(unittest.TestCase):
    def test_green_run_exit_zero(self):
        env = dict(DB_ENV, DOKIMASIA_HEALTH_IN_CONTAINER="1")
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=2))
        code, lines = run_main(env, conn)
        self.assertEqual(code, 0)
        self.assertEqual(len(lines), 5)
        self.assertTrue(lines[0].startswith("ok db="))
        self.assertTrue(lines[1].startswith("ok baseline "))
        self.assertEqual(lines[2], "skip dry daemon: not observable from inside the container")
        self.assertEqual(lines[3], "skip deployment integrity (in-container)")
        self.assertEqual(lines[4], "skip imap: no key in environment")

    def test_in_container_green_exits_zero_skip_lines(self):
        env = dict(DB_ENV, DOKIMASIA_HEALTH_IN_CONTAINER="1")
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=2))
        code, lines = run_main(env, conn)
        self.assertEqual(code, 0)
        self.assertEqual(lines[2], "skip dry daemon: not observable from inside the container")

    def test_docker_down_fails_loudly_on_host(self):
        """When the cron runs on the host and docker is broken, the daemon check
        must go red — silently skipping is what a dead monitor looks like."""
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=2))
        env = dict(DB_ENV, DOKIMASIA_INSTANCE_CONFIG=os.environ["DOKIMASIA_INSTANCE_CONFIG"])
        code, lines = run_main(env, conn)
        self.assertEqual(code, 1)
        self.assertEqual(lines[2], 'FAIL daemon: robin:probe_failed | partner:probe_failed | child1:probe_failed | child2:probe_failed')

    def test_fail_exit_nonzero_and_fail_lines(self):
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=73))
        env = dict(DB_ENV, DOKIMASIA_HEALTH_IN_CONTAINER="1")
        code, lines = run_main(env, conn)
        self.assertEqual(code, 1)
        self.assertEqual(lines[1], "FAIL baseline: harvest cursor "
                                   f"{_utcnow() - dt.timedelta(hours=73):%Y-%m-%d %H:%M}Z "
                                   "is 73.0h old (max 48h)")

    def test_secrets_never_appear_on_stdout(self):
        conn = _fake_conn(cursor_at=_utcnow() - dt.timedelta(hours=2))
        imap = _fake_imap()
        env = dict(DB_ENV, DOKIMASIA_HEALTH_IN_CONTAINER="1",
                   DOKIMASIA_ROBIN_KEY="imap-app-password",
                   DOKIMASIA_IMAP_HOST="imap.example.test")
        os_patch = mock.patch.dict(os.environ, env, clear=True)
        db_patch = mock.patch("psycopg2.connect", return_value=conn)
        imap_patch = mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL", return_value=imap)
        buf = io.StringIO()
        with os_patch, db_patch, imap_patch, redirect_stdout(buf):
            code = hc.main([])
        joined = buf.getvalue()
        for secret in ("imap-app-password", "secret-db-password",
                       "DOKIMASIA_ROBIN_KEY", "PGPASSWORD"):
            self.assertNotIn(secret, joined)
        self.assertEqual(code, 0)

    def test_module_has_no_store_or_main_imports(self):
        """Healthcheck must stay standalone (SQLite stack is live)."""
        src = inspect.getsource(hc)
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name, ("dokimasia.store", "dokimasia.main"))
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                self.assertNotIn(module, ("dokimasia.store", "dokimasia.main"))

    def test_module_makes_no_model_calls(self):
        """A healthcheck that runs a model call is not a safe HEALTHCHECK."""
        self.assertNotIn("requests", inspect.getsource(hc))
        self.assertNotIn("urllib", inspect.getsource(hc))
        self.assertNotIn("OLLAMA", inspect.getsource(hc))


class HealthcheckCronGreenSilenceTest(unittest.TestCase):
    """The cron wrapper must print NOTHING on a green run (exit 0)."""

    def _module(self):
        import importlib.util
        path = pathlib.Path(__file__).resolve().parents[1] / "scripts" / \
            "dokimasia-healthcheck-cron.py"
        spec = importlib.util.spec_from_file_location("f7cron", path)
        module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
        spec.loader.exec_module(module)  # type: ignore[union-attr]
        return module

    def test_green_run_is_silent_and_writes_no_alerts(self):
        module = self._module()
        green = mock.MagicMock(returncode=0, stdout="", stderr="")
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as state, mock.patch.dict(os.environ, {"DOKIMASIA_DSN": "postgresql://x", "DOKIMASIA_OPS_STATE": state},
                             clear=True), \
                mock.patch.object(module.subprocess, "run", return_value=green) as runp, \
                mock.patch.object(module, "pg_alert") as pg, \
                redirect_stdout(buf):
            code = module.main()
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), "")
        self.assertEqual(pg.call_count, 0)
        self.assertEqual(runp.call_args.kwargs["cwd"], str(module.REPO))

    def test_red_run_prints_fail_lines_and_writes_pg_alert(self):
        module = self._module()
        red = mock.MagicMock(returncode=1,
                             stdout="FAIL db: OperationalError\nok baseline...\n",
                             stderr="")
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": "postgresql://x", "DOKIMASIA_OPS_STATE": tmp},
                                 clear=True), \
                    mock.patch.object(module.subprocess, "run", return_value=red), \
                    mock.patch.object(module, "pg_alert") as pg, \
                    redirect_stdout(buf):
                code = module.main()
            self.assertEqual(code, 1)
            self.assertIn("FAIL db: OperationalError", buf.getvalue())
            self.assertTrue((pathlib.Path(tmp)/'health-alerts.json').exists())
            pg.assert_called_once()
            self.assertIn("[dokimasia health]", pg.call_args.args[1])

    def test_locked_deployment_defers_daemon_fail_alert_without_pg_write(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "hc_cron_locked",
            pathlib.Path(__file__).resolve().parents[1] / "scripts" / "dokimasia-healthcheck-cron.py",
        )
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        red = mock.MagicMock(
            returncode=1,
            stdout="ok db=17.2 vector=0.8.1 maxconn=40\nFAIL daemon: robin:probe_failed\n",
            stderr="",
        )
        buf = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(DB_ENV, DOKIMASIA_OPS_STATE=tmp)
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(module, "resolve_dsn", return_value="postgresql://x"), \
                    mock.patch.object(module.subprocess, "run", return_value=red), \
                    mock.patch.object(module, "_deployment_locked", return_value=True), \
                    mock.patch.object(module, "pg_alert") as pg, \
                    redirect_stdout(buf):
                code = module.main()
            self.assertEqual(code, 1)
            self.assertIn("deferred: deployment lock active", buf.getvalue())
            pg.assert_not_called()


class ImageFreshnessTest(unittest.TestCase):
    """The 2026-11-16 failure: code newer than the image, container healthy, nothing complained.

    The comparison is against the newest *file* in the image's build context (a commit made
    after the build with only test changes used to trigger a false alarm), so the test creates
    a real temp tree with known mtimes instead of faking git.
    """

    def _run(self, image_epoch: float, file_epoch: float, margin: str = "0"):
        import subprocess as sp
        from dokimasia import healthcheck as hc
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        repo = pathlib.Path(tmp.name)
        (repo / "dokimasia").mkdir()
        src = repo / "dokimasia" / "store.py"
        src.write_text("# x\n")
        os.utime(src, (file_epoch, file_epoch))
        created = dt.datetime.fromtimestamp(image_epoch, dt.timezone.utc).isoformat().replace("+00:00", "Z")

        def fake(cmd, **kw):
            return sp.CompletedProcess(cmd, 0, stdout=created, stderr="")
        with mock.patch.object(hc.subprocess, "run", fake), \
             mock.patch.dict(os.environ, {"DOKIMASIA_IMAGE_MARGIN_S": margin}, clear=False):
            os.environ.pop("DOKIMASIA_HEALTH_IN_CONTAINER", None)
            return hc.check_image_freshness(repo=str(repo))

    NOW = 1794840000.0

    def test_stale_image_fails_and_says_how_to_build(self):
        ok, line = self._run(self.NOW - 5400, self.NOW)      # image 90 min older than the code
        self.assertFalse(ok)
        self.assertIn("older than store.py", line)
        self.assertIn("docker build -f deploy/Dockerfile", line)

    def test_fresh_image_passes(self):
        ok, line = self._run(self.NOW, self.NOW - 600)       # built after the last source change
        self.assertTrue(ok)
        self.assertIn("newer than store.py", line)

    def test_margin_tolerates_a_build_right_after_the_edit(self):
        ok, _ = self._run(self.NOW, self.NOW + 120, margin="300")
        self.assertTrue(ok)

    def test_skipped_inside_the_container(self):
        from dokimasia import healthcheck as hc
        with mock.patch.dict(os.environ, {"DOKIMASIA_HEALTH_IN_CONTAINER": "1"}):
            ok, line = hc.check_image_freshness()
        self.assertTrue(ok)
        self.assertIn("skip", line)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
