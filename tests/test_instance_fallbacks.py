"""Regression tests for v1.0.0 instance.toml-only fallbacks & migration ergonomics.

Every test runs with DOKIMASIA_IMAP_HOST, DOKIMASIA_IMAP_DOMAIN,
DOKIMASIA_SECRETS_FILE, and DOKIMASIA_ENV_FILE explicitly unset, verifying
that `DOKIMASIA_INSTANCE_CONFIG` alone drives:
  1. dokimasia.healthcheck.check_imap()
  2. scripts/dokimasia-healthcheck-cron.py resolve_dsn()
  3. scripts/baseline_harvest.py resolve_imap_key() & resolve_imap_target()
  4. scripts/baseline_update.py update_mailbox() & dry_run()
  5. scripts/dokimasia-silence-check.py _active_mailboxes() & main()
  6. dokimasia.migrate resolve_dsn(), DEFAULT_COMMIT, and --dry-run CLI
"""
from __future__ import annotations

import argparse
import datetime as dt
import importlib.util
import io
import json
import os
import pathlib
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

import dokimasia
import dokimasia.healthcheck as hc
import dokimasia.migrate as migrate_mod


def _load_script(name: str, rel_path: str):
    path = ROOT / rel_path
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _make_instance_tree(root: pathlib.Path, *, include_config_key: bool = True) -> dict[str, pathlib.Path]:
    """Create a synthetic, self-contained instance.toml + mailbox TOML + env/secrets files."""
    cfg_dir = root / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    secrets_path = root / "secrets" / "dokimasia.env"
    secrets_path.parent.mkdir(parents=True, exist_ok=True)
    secrets_path.write_text(
        "PGHOST=dokimasia-postgres\n"
        "PGPORT=5432\n"
        "PGDATABASE=dokimasia_db\n"
        "PGUSER=mg_owner\n"
        "PGPASSWORD=test-pg-pass!\n"
        "DOKIMASIA_PRIMARY_KEY=secret-from-secrets-file\n",
        encoding="utf-8",
    )
    env_path = root / "secrets" / "app.env"
    env_path.write_text(
        "DOKIMASIA_SECONDARY_KEY=secret-from-env-file\n",
        encoding="utf-8",
    )

    primary_toml = cfg_dir / "primary-pg.toml"
    primary_toml.write_text(
        "[imap]\n"
        'host = "imap.primary.example"\n'
        "port = 1993\n",
        encoding="utf-8",
    )
    secondary_toml = cfg_dir / "secondary-custom.toml"
    secondary_toml.write_text(
        "[imap]\n"
        'host = "imap.secondary.example"\n'
        "port = 2993\n",
        encoding="utf-8",
    )

    primary_cfg_line = f'config = "{primary_toml}"\n' if include_config_key else ""
    inst_path = cfg_dir / "instance.toml"
    inst_path.write_text(
        "[instance]\n"
        'name = "Synthetic Guard"\n'
        'timezone = "UTC"\n'
        'language = "en"\n'
        f'env_file = "{env_path}"\n'
        f'secrets_file = "{secrets_path}"\n'
        "\n"
        "[mailboxes.primary]\n"
        'address = "alice@example.org"\n'
        'role = "operator"\n'
        f"{primary_cfg_line}"
        "\n"
        "[mailboxes.secondary]\n"
        'address = "bob@other.example"\n'
        'role = "member"\n'
        f'config = "{secondary_toml}"\n',
        encoding="utf-8",
    )
    return {
        "instance": inst_path,
        "secrets": secrets_path,
        "env": env_path,
        "primary_toml": primary_toml,
        "secondary_toml": secondary_toml,
    }


class HealthcheckImapResolutionTests(unittest.TestCase):
    def _fake_imap(self):
        imap = mock.MagicMock(name="imap")
        imap.login.return_value = ("OK", [b"Logged in"])
        imap.status.return_value = ("OK", [b"INBOX (MESSAGES 3)"])
        imap.logout.return_value = ("BYE", [b"bye"])
        return imap

    def test_resolves_imap_host_and_port_from_instance_toml_without_env_vars(self):
        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td), include_config_key=True)
            imap = self._fake_imap()
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(files["instance"]),
                "DOKIMASIA_USER": "secondary",
                "DOKIMASIA_SECONDARY_KEY": "test-key",
            }
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL", return_value=imap) as ctor:
                ok, line = hc.check_imap()
            self.assertTrue(ok, line)
            self.assertEqual(line, "ok imap status")
            ctor.assert_called_once_with("imap.secondary.example", 2993, timeout=hc.CONNECT_TIMEOUT)
            imap.login.assert_called_once_with("bob@other.example", "test-key")

    def test_falls_back_to_config_dir_user_pg_toml_when_config_field_omitted(self):
        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td), include_config_key=False)
            imap = self._fake_imap()
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(files["instance"]),
                "DOKIMASIA_USER": "primary",
                "DOKIMASIA_PRIMARY_KEY": "test-key",
            }
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL", return_value=imap) as ctor:
                ok, line = hc.check_imap()
            self.assertTrue(ok, line)
            ctor.assert_called_once_with("imap.primary.example", 1993, timeout=hc.CONNECT_TIMEOUT)
            imap.login.assert_called_once_with("alice@example.org", "test-key")

    def test_fails_clearly_and_never_connects_when_imap_host_empty(self):
        env = {
            "DOKIMASIA_USER": "primary",
            "DOKIMASIA_PRIMARY_KEY": "test-key",
        }
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL") as ctor:
            ok, line = hc.check_imap()
        self.assertFalse(ok)
        self.assertIn("IMAP host not configured", line)
        ctor.assert_not_called()

    def test_invalid_imap_port_env_fails_cleanly(self):
        env = {
            "DOKIMASIA_USER": "primary",
            "DOKIMASIA_PRIMARY_KEY": "test-key",
            "DOKIMASIA_IMAP_HOST": "imap.example.org",
            "DOKIMASIA_IMAP_PORT": "not-a-port",
        }
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch("dokimasia.healthcheck.DualStackIMAP4SSL") as ctor:
            ok, line = hc.check_imap()
        self.assertFalse(ok)
        self.assertIn("invalid IMAP port", line)
        ctor.assert_not_called()


class HealthcheckCronDsnResolutionTests(unittest.TestCase):
    def test_resolves_dsn_from_instance_secrets_file_with_loopback_mapping(self):
        cron = _load_script("mg_hc_cron_v101", "scripts/dokimasia-healthcheck-cron.py")
        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td))
            env = {"DOKIMASIA_INSTANCE_CONFIG": str(files["instance"])}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(cron, "SECRETS", pathlib.Path(td) / "nonexistent.env"):
                dsn = cron.resolve_dsn()
            self.assertEqual(dsn, "postgresql://mg_owner:test-pg-pass%21@127.0.0.1:5433/dokimasia_db")

    def test_explicit_secrets_file_takes_precedence_over_instance_toml(self):
        cron = _load_script("mg_hc_cron_v101_prec", "scripts/dokimasia-healthcheck-cron.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            files = _make_instance_tree(root)
            override = root / "override.env"
            override.write_text(
                "PGHOST=dokimasia-postgres\n"
                "PGPORT=5432\n"
                "PGDATABASE=override_db\n"
                "PGUSER=override_user\n"
                "PGPASSWORD=override_pw\n",
                encoding="utf-8",
            )
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(files["instance"]),
                "DOKIMASIA_SECRETS_FILE": str(override),
            }
            with mock.patch.dict(os.environ, env, clear=True):
                dsn = cron.resolve_dsn()
            self.assertEqual(dsn, "postgresql://override_user:override_pw@127.0.0.1:5433/override_db")

    def test_missing_all_sources_raises_clear_error(self):
        cron = _load_script("mg_hc_cron_v101_miss", "scripts/dokimasia-healthcheck-cron.py")
        with tempfile.TemporaryDirectory() as td:
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(cron, "SECRETS", pathlib.Path(td) / "missing.env"):
                with self.assertRaises(RuntimeError) as ctx:
                    cron.resolve_dsn()
            self.assertIn("no DSN", str(ctx.exception))


class BaselineHarvestAndUpdateInstanceTests(unittest.TestCase):
    def test_harvest_resolves_keys_and_targets_from_instance_toml_only(self):
        import baseline_harvest as bh

        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td))
            env = {"DOKIMASIA_INSTANCE_CONFIG": str(files["instance"])}
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(bh, "KEY_FILES", ()):
                val1, src1 = bh.resolve_imap_key("primary")
                self.assertEqual(val1, "secret-from-secrets-file")
                self.assertIn("DOKIMASIA_PRIMARY_KEY", src1)

                # Email address maps to instance label ('primary'), not email local-part ('alice')
                val_by_addr, _ = bh.resolve_imap_key("alice@example.org")
                self.assertEqual(val_by_addr, "secret-from-secrets-file")

                val2, src2 = bh.resolve_imap_key("secondary")
                self.assertEqual(val2, "secret-from-env-file")
                self.assertIn("DOKIMASIA_SECONDARY_KEY", src2)

                target1 = bh.resolve_imap_target("primary")
                self.assertEqual(target1, ("primary", "alice@example.org", "imap.primary.example", 1993))

                target2 = bh.resolve_imap_target("bob@other.example")
                self.assertEqual(target2, ("secondary", "bob@other.example", "imap.secondary.example", 2993))

    def test_imap_source_refuses_empty_host_on_start(self):
        import baseline_harvest as bh

        src = bh.ImapSource(host="", port=993, user="alice@example.org", password="pw")
        with mock.patch.object(bh, "DualStackIMAP4SSL") as ctor:
            with self.assertRaisesRegex(RuntimeError, "IMAP host not configured"):
                src.start()
        ctor.assert_not_called()

    def test_baseline_update_mailbox_uses_instance_toml_without_imap_env_vars(self):
        import baseline_harvest as bh
        import baseline_update as bu

        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td))
            env = {"DOKIMASIA_INSTANCE_CONFIG": str(files["instance"])}
            captured: list[dict] = []

            class _StubImapSource:
                def __init__(self, **kw):
                    captured.append(kw)

                def list_folders_detailed(self):
                    return []

                def close(self):
                    pass

            args = argparse.Namespace(
                imap_host="",
                imap_port=None,
                imap_domain="",
                months=12,
                rate=100.0,
                batch_size=100,
                folder_cap=500,
                date_floor_days=7,
            )
            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch.object(bh, "KEY_FILES", ()), \
                    mock.patch.object(bu, "ImapSource", _StubImapSource):
                bu.update_mailbox(args, "alice@example.org", None, {}, set(), True, dt.date(2026, 12, 9))
                bu.update_mailbox(args, "secondary", None, {}, set(), True, dt.date(2026, 12, 9))

            self.assertEqual(len(captured), 2)
            self.assertEqual(
                captured[0],
                {
                    "host": "imap.primary.example",
                    "port": 1993,
                    "user": "alice@example.org",
                    "password": "secret-from-secrets-file",
                },
            )
            self.assertEqual(
                captured[1],
                {
                    "host": "imap.secondary.example",
                    "port": 2993,
                    "user": "bob@other.example",
                    "password": "secret-from-env-file",
                },
            )


class SilenceCheckInstanceTests(unittest.TestCase):
    def test_silence_check_queries_active_instance_mailboxes(self):
        sc = _load_script("mg_silence_v101", "scripts/dokimasia-silence-check.py")
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            files = _make_instance_tree(root)
            state_path = root / "silence.json"
            env = {
                "DOKIMASIA_INSTANCE_CONFIG": str(files["instance"]),
                "DOKIMASIA_DSN": "postgresql://synthetic/test",
            }
            queried_keys: list[str] = []

            class _FakeCur:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def execute(self, sql, params=None):
                    self._sql = sql
                    self._params = params
                    if "FROM dokimasia.meta" in sql and params:
                        queried_keys.append(params[0])

                def fetchone(self):
                    if "FROM dokimasia.meta" in self._sql:
                        return ("42",)
                    if "FROM dokimasia.mail" in self._sql:
                        return (5, 1700000000.0)
                    return None

                def fetchall(self):
                    return []

            class _FakeConn:
                def __enter__(self):
                    return self

                def __exit__(self, *a):
                    return False

                def set_session(self, **_kw):
                    pass

                def cursor(self):
                    return _FakeCur()

            with mock.patch.dict(os.environ, env, clear=True), \
                    mock.patch("psycopg2.connect", return_value=_FakeConn()), \
                    mock.patch.object(sys, "argv", ["dokimasia-silence-check.py", "--state", str(state_path)]), \
                    redirect_stdout(io.StringIO()) as out:
                rc = sc.main()

            self.assertEqual(rc, 0, out.getvalue())
            self.assertEqual(queried_keys, ["last_uid:alice@example.org", "last_uid:bob@other.example"])
            saved = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(sorted(saved.keys()), ["alice@example.org", "bob@other.example"])


class MigrateInstanceFallbackTests(unittest.TestCase):
    def test_default_commit_tracks_package_version(self):
        self.assertEqual(migrate_mod.DEFAULT_COMMIT, f"v{dokimasia.__version__}")

    def test_resolve_dsn_falls_back_to_instance_secrets_file(self):
        with tempfile.TemporaryDirectory() as td:
            files = _make_instance_tree(pathlib.Path(td))
            env = {"DOKIMASIA_INSTANCE_CONFIG": str(files["instance"])}
            with mock.patch.dict(os.environ, env, clear=True):
                dsn = migrate_mod.resolve_dsn()
            self.assertEqual(dsn, "postgresql://mg_owner:test-pg-pass%21@127.0.0.1:5433/dokimasia_db")
            # Also works when passed via explicit env dict without touching os.environ
            dsn2 = migrate_mod.resolve_dsn(env=env)
            self.assertEqual(dsn2, "postgresql://mg_owner:test-pg-pass%21@127.0.0.1:5433/dokimasia_db")

    def test_cli_dry_run_flag_passes_through_to_run_migrate(self):
        buf = io.StringIO()
        fake_res = {"ok": True, "dry_run": True, "adopted": {"status": "would_adopt", "dry_run": True}}
        with mock.patch.object(migrate_mod, "resolve_dsn", return_value="postgresql://x"), \
                mock.patch.object(migrate_mod, "run_migrate", return_value=fake_res) as rm, \
                redirect_stdout(buf):
            rc = migrate_mod.main(["--adopt-v1-baseline", "--dry-run"])
        self.assertEqual(rc, 0)
        self.assertTrue(rm.call_args.kwargs["dry_run"])
        self.assertTrue(rm.call_args.kwargs["adopt_v1"])
        self.assertEqual(json.loads(buf.getvalue())["dry_run"], True)


if __name__ == "__main__":
    unittest.main()
