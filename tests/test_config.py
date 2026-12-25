import os
import pathlib
import tempfile
import unittest
from unittest import mock

from dokimasia.config import load_config

TOML = """
[imap]
host = "mail.example.com"
mailbox = "robin@example.com"
password_env = "MG_TEST_PW"

[actions]
mode = "flag_only"
"""


class ConfigTest(unittest.TestCase):
    def _write(self, text: str) -> pathlib.Path:
        d = tempfile.mkdtemp()
        p = pathlib.Path(d) / "robin.toml"
        p.write_text(text)
        return p

    def test_password_comes_from_the_named_env_var(self):
        p = self._write(TOML)
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "s3cret"}, clear=False):
            cfg = load_config(p)
        self.assertEqual(cfg.imap.password, "s3cret")
        self.assertEqual(cfg.imap.db_path, str(p.with_suffix(".db")))
        self.assertEqual(cfg.imap.host, "mail.example.com")
        self.assertEqual(cfg.folders.review, "AI Quarantine")
        self.assertEqual(cfg.folders.quarantine, "AI Quarantine")
        self.assertFalse(cfg.actions.thunderbird_labels)

    def test_quarantine_folder_alias_and_thunderbird_labels(self):
        p = self._write(TOML + '\nthunderbird_labels = true\n[folders]\nquarantine = "AI Reviewed"\n')
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "s3cret"}, clear=False):
            cfg = load_config(p)
        self.assertEqual(cfg.folders.review, "AI Reviewed")
        self.assertEqual(cfg.folders.quarantine, "AI Reviewed")
        self.assertTrue(cfg.actions.thunderbird_labels)

    def test_missing_secret_raises_with_the_variable_name(self):
        p = self._write(TOML)
        with mock.patch.dict(os.environ, {"HOME": str(p.parent)}, clear=True):
            with self.assertRaises(ValueError) as ctx:
                load_config(p)
        self.assertIn("MG_TEST_PW", str(ctx.exception))

    def test_bad_mode_is_rejected(self):
        p = self._write(TOML.replace('"flag_only"', '"autopilot"'))
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "x"}, clear=False):
            with self.assertRaises(ValueError):
                load_config(p)


if __name__ == "__main__":
    unittest.main()


class RspamdThresholdTest(unittest.TestCase):
    """A new TOML block is silent until the loader is proven to read it: `load_config` drops every
    key it does not map, so a correct-looking `[rspamd]` can do nothing at all and the daemon
    restarts into the old behaviour without an error."""

    def _load(self, extra: str):
        d = tempfile.mkdtemp()
        p = pathlib.Path(d) / "robin.toml"
        p.write_text(TOML + extra)
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "s3cret"}, clear=False):
            return load_config(p)

    def test_an_absent_block_defaults_to_mailcows_add_header_threshold(self):
        self.assertEqual(self._load("").rspamd.review_score, 8.0)

    def test_the_block_is_read(self):
        self.assertEqual(self._load("\n[rspamd]\nreview_score = 6.5\n").rspamd.review_score, 6.5)


class DbCfgTest(unittest.TestCase):
    """A new TOML block is silent until the loader is proven to read it: pin `[db]` too."""

    def _load(self, extra: str):
        d = tempfile.mkdtemp()
        p = pathlib.Path(d) / "robin.toml"
        p.write_text(TOML + extra)
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "s3cret"}, clear=False):
            return load_config(p)

    def test_an_absent_block_defaults_to_the_sqlite_file(self):
        self.assertEqual(self._load("").db.dsn_env, "")

    def test_the_block_is_read(self):
        self.assertEqual(self._load('\n[db]\ndsn_env = "DOKIMASIA_DSN"\n').db.dsn_env,
                         "DOKIMASIA_DSN")

    def test_health_path_defaults_to_sitting_beside_the_sqlite_ledger(self):
        self.assertEqual(self._load("").db.health_path, "")

    def test_health_path_is_read_so_a_container_can_write_somewhere_that_exists(self):
        # The dry-night container has no /srv/dokimasia; an unwritable health file used to abort the
        # cycle after the mail was already recorded (2026-11-15).
        cfg = self._load('\n[db]\nhealth_path = "/tmp/dokimasia.health"\n')
        self.assertEqual(cfg.db.health_path, "/tmp/dokimasia.health")


class BuildStoreTest(unittest.TestCase):
    """PG-only main.build_store(); the env is monkeypatched, no real DSN in this file."""

    def _cfg(self, toml_extra: str = ""):
        from dokimasia.config import load_config as _load
        d = pathlib.Path(tempfile.mkdtemp())
        p = d / "robin.toml"
        p.write_text(TOML + f'db_path = "{d / "robin.db"}"\n' + toml_extra)
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "s3cret"}, clear=False):
            return _load(p)

    def test_dsn_env_named_and_var_present_uses_the_postgres_store(self):
        from dokimasia import main
        cfg = self._cfg('\n[db]\ndsn_env = "MG_TEST_DSN"\n')
        with mock.patch.dict(os.environ, {"MG_TEST_DSN": "postgresql://u:p@h/db"}, clear=False), \
                mock.patch.object(main, "Store") as pg:
            store = main.build_store(cfg)
        self.assertIs(store, pg.return_value)
        pg.assert_called_once_with("postgresql://u:p@h/db")

    def test_dsn_env_named_but_var_empty_refuses_sqlite_fallback(self):
        from dokimasia.main import build_store
        cfg = self._cfg('\n[db]\ndsn_env = "MG_TEST_DSN_EMPTY"\n')
        with mock.patch.dict(os.environ, {"MG_TEST_DSN_EMPTY": ""}, clear=False):
            with self.assertRaisesRegex(RuntimeError, "MG_TEST_DSN_EMPTY"):
                build_store(cfg)

    def test_without_a_db_block_uses_resolved_dsn_or_raises_without_sqlite_fallback(self):
        from dokimasia import main
        cfg = self._cfg()
        with mock.patch.object(main.baseline_mod, "resolve_role_dsn", return_value="postgresql://u:p@h/db"), \
                mock.patch.object(main, "Store") as pg:
            store = main.build_store(cfg)
        self.assertIs(store, pg.return_value)
        pg.assert_called_once_with("postgresql://u:p@h/db")
        with mock.patch.object(main.baseline_mod, "resolve_role_dsn", return_value=None):
            with self.assertRaisesRegex(RuntimeError, "PostgreSQL DSN is required"):
                main.build_store(cfg)
