"""Tests for Dokimasia v1.0.0 bootstrap: dokimasia.migrate, --adopt-v1-baseline,
dokimasia.init_cli, and scripts/export_public_release.py.
"""
from __future__ import annotations

import json
import os
import stat
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest import mock

import psycopg2
from psycopg2.extras import RealDictCursor

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from dokimasia import config as cfg_mod, decision_access, init_cli, instance, migrate, profile_actions, store
import export_public_release

SOCKET = os.environ.get("DOKIMASIA_DECISIONS_TEST_SOCKET")


def _admin_dsn() -> str:
    sock = Path(SOCKET).resolve()
    dbname = (os.environ.get("DOKIMASIA_DECISIONS_TEST_DB") or "decisions_test").strip() or "decisions_test"
    return f"host={sock} dbname={dbname} user=postgres"


class InitCliTests(unittest.TestCase):
    def test_init_cli_generates_valid_files_and_refuses_overwrite(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            res = init_cli.initialize_workspace(
                root,
                name="Acme Guard",
                timezone="Europe/Amsterdam",
                language="nl",
                provider="fastmail",
                email="alice@example.com",
                auth_mode="basic_session",
                portal_login="alice",
                portal_password="correct-horse-battery-staple",
                notify_backend="none",
            )
            self.assertTrue(res["ok"])
            self.assertFalse(res["generated_portal_password"])

            env_path = root / ".env"
            inst_path = root / "config/instance.toml"
            mb_path = root / "config/mailboxes/primary.toml"
            self.assertTrue(env_path.is_file())
            self.assertTrue(inst_path.is_file())
            self.assertTrue(mb_path.is_file())
            self.assertEqual(stat.S_IMODE(env_path.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / "config").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((root / "config/mailboxes").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(inst_path.stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(mb_path.stat().st_mode), 0o644)

            inst = instance.load_instance(inst_path)
            self.assertEqual(inst.instance.name, "Acme Guard")
            self.assertEqual(inst.instance.timezone, "Europe/Amsterdam")
            self.assertEqual(inst.instance.language, "nl")
            self.assertEqual(inst.mailboxes["primary"].address, "alice@example.com")
            self.assertEqual(inst.brands.packs, ("global", "nl"))

            env_map = {}
            for line in env_path.read_text(encoding="utf-8").splitlines():
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_map[k.strip()] = v.strip()
            self.assertTrue(env_map["DOKIMASIA_PORTAL_PW_ADMIN"].startswith("scrypt:16384:8:1:"))
            self.assertNotIn("$", env_map["DOKIMASIA_PORTAL_PW_ADMIN"])
            self.assertTrue(
                decision_access.verify_password(
                    "correct-horse-battery-staple", env_map["DOKIMASIA_PORTAL_PW_ADMIN"]
                )
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_IMAP_PW_PRIMARY": "app-pw-123"}):
                cfg = cfg_mod.load_config(mb_path)
            self.assertEqual(cfg.imap.host, "imap.fastmail.com")
            self.assertEqual(cfg.folders.review, "AI Quarantine")
            self.assertEqual(cfg.folders.spam, "Spam")

            # Refuses to overwrite without force=True
            with self.assertRaises(FileExistsError):
                init_cli.initialize_workspace(root, email="alice@example.com")

            # Verify Gmail preset emits spam='auto', idle_seconds=1200, mx.google.com, imap.gmail.com
            res_gmail = init_cli.initialize_workspace(
                root,
                name="Gmail Guard",
                timezone="UTC",
                language="en",
                provider="gmail",
                email="alice@gmail.com",
                portal_password="correct-horse-battery-staple",
                force=True,
            )
            self.assertEqual(res_gmail["provider"], "gmail")
            with mock.patch.dict(os.environ, {"DOKIMASIA_IMAP_PW_PRIMARY": "app-pw-123"}):
                cfg_g = cfg_mod.load_config(mb_path)
            self.assertEqual(cfg_g.imap.host, "imap.gmail.com")
            self.assertEqual(cfg_g.imap.authserv_id, "mx.google.com")
            self.assertEqual(cfg_g.imap.idle_seconds, 1200)
            self.assertEqual(cfg_g.folders.spam, "auto")
            self.assertEqual(instance.load_instance(inst_path).brands.packs, ("global",))

            res_de = init_cli.initialize_workspace(
                root,
                name="DE Guard",
                timezone="Europe/Berlin",
                language="de",
                provider="fastmail",
                email="alice@example.de",
                portal_password="correct-horse-battery-staple",
                force=True,
            )
            self.assertTrue(res_de["ok"])
            self.assertEqual(instance.load_instance(inst_path).brands.packs, ("global", "de"))

    def test_init_cli_enforces_readable_config_modes_under_restrictive_umask(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            # Pre-create config dirs with restrictive 0700 to verify init_cli repairs them.
            (root / "config/mailboxes").mkdir(parents=True)
            os.chmod(root / "config", 0o700)
            os.chmod(root / "config/mailboxes", 0o700)

            old_umask = os.umask(0o077)
            try:
                init_cli.initialize_workspace(
                    root,
                    email="alice@example.com",
                    portal_password="correct-horse-battery-staple",
                )
            finally:
                os.umask(old_umask)

            self.assertEqual(stat.S_IMODE((root / ".env").stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / "config").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((root / "config/mailboxes").stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE((root / "config/instance.toml").stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE((root / "config/mailboxes/primary.toml").stat().st_mode), 0o644)

    def test_scrypt_hash_encoding_is_compose_safe_across_20_generations(self):
        for idx in range(20):
            pw = f"portal-pass-{idx}"
            encoded = decision_access.hash_password(pw)
            self.assertNotIn("$", encoded)
            parts = encoded.split(":")
            self.assertEqual([len(s) for s in parts], [6, 5, 1, 1, 32, 64])
            self.assertEqual(parts[:4], ["scrypt", "16384", "8", "1"])
            self.assertTrue(decision_access.verify_password(pw, encoded))
            self.assertTrue(decision_access.verify_password(pw, encoded.replace(":", "$")))
            self.assertFalse(decision_access.verify_password(pw + "x", encoded))

        # Deterministically cover hex segments starting with a-f (what Compose would strip with $)
        alpha_salt_hash = decision_access.hash_password("pw", salt=bytes.fromhex("df" * 16), n=1024)
        self.assertTrue(alpha_salt_hash.split(":")[4].startswith("df"))
        self.assertNotIn("$", alpha_salt_hash)
        self.assertTrue(decision_access.verify_password("pw", alpha_salt_hash))
        self.assertTrue(decision_access.verify_password("pw", alpha_salt_hash.replace(":", "$")))

    def test_non_interactive_reveals_generated_portal_password_once_and_never_writes_plaintext(self):
        import io
        import json

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = init_cli.main(["--dir", str(root), "--non-interactive"])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["generated_portal_password"])
            pw = payload.get("portal_password", "")
            self.assertTrue(isinstance(pw, str) and len(pw) >= 16)

            # Plaintext password must never be written to any generated file.
            for rel in (".env", "config/instance.toml", "config/mailboxes/primary.toml"):
                self.assertNotIn(pw, (root / rel).read_text(encoding="utf-8"))

            # Printed password must verify against the scrypt hash in .env.
            env_map = {}
            for line in (root / ".env").read_text(encoding="utf-8").splitlines():
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    env_map[k.strip()] = v.strip()
            self.assertTrue(decision_access.verify_password(pw, env_map["DOKIMASIA_PORTAL_PW_ADMIN"]))

            # When --portal-password is explicitly provided, do not echo it on stdout.
            buf2 = io.StringIO()
            with mock.patch("sys.stdout", buf2):
                rc2 = init_cli.main([
                    "--dir", str(root),
                    "--non-interactive",
                    "--force",
                    "--portal-password", "caller-supplied-secret",
                ])
            self.assertEqual(rc2, 0)
            payload2 = json.loads(buf2.getvalue())
            self.assertFalse(payload2["generated_portal_password"])
            self.assertNotIn("portal_password", payload2)
            self.assertNotIn("caller-supplied-secret", buf2.getvalue())


class ExportPublicReleaseTests(unittest.TestCase):
    def test_export_public_tree_excludes_private_files_and_passes_strict_audit(self):
        with tempfile.TemporaryDirectory() as td:
            out = Path(td) / "public-v1"
            summary = export_public_release.export_public_tree(
                out, source_root=ROOT, from_worktree=True, run_tests=False
            )
            self.assertTrue(summary["ok"])
            self.assertEqual(summary["audit_findings"], 0)
            self.assertTrue((out / "compose.yaml").is_file())
            self.assertTrue((out / "compose.build.yaml").is_file())
            self.assertTrue((out / "deploy/sql/001-baseline.sql").is_file())
            self.assertTrue((out / ".github/workflows/release.yml").is_file())
            self.assertTrue((out / "CONTRIBUTING.md").is_file())
            self.assertTrue((out / "CHANGELOG.md").is_file())
            self.assertFalse((out / "deploy/compose.yaml").exists())
            self.assertFalse((out / "docs/open-source-decoupling-plan.md").exists())


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class MigrateBaselinePgTests(unittest.TestCase):
    def _reset_schema(self):
        conn = psycopg2.connect(_admin_dsn())
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("DROP SCHEMA IF EXISTS dokimasia CASCADE")
        finally:
            conn.close()

    def test_upgrade_preserves_existing_investigator_trace(self):
        self._reset_schema()
        with tempfile.TemporaryDirectory() as td:
            for migration in store.discover_migrations():
                if migration["version"] <= 7:
                    (Path(td) / migration["name"]).write_bytes(Path(migration["path"]).read_bytes())
            migrate.run_migrate(_admin_dsn(), sql_dir=Path(td), allow_nologin_cards=True)
        conn = psycopg2.connect(_admin_dsn())
        try:
            with conn.cursor() as cur:
                cur.execute("""WITH job AS (
                    INSERT INTO dokimasia.investigator_job(mailbox,uidvalidity,uid,phase1_level,phase1_verdict)
                    VALUES ('test@example.org',1,1,1,'review') RETURNING job_id,mailbox
                ) INSERT INTO dokimasia.investigator_trace(job_id,mailbox,verdict,contract_outcome,contract_reason)
                  SELECT job_id,mailbox,'safe','keep_human','no_deterministic_lowering_contract' FROM job""")
            conn.commit()
            result = migrate.run_migrate(_admin_dsn(), allow_nologin_cards=True)
            self.assertIn(8, result["migration"]["applied"])
            with conn.cursor() as cur:
                cur.execute("SELECT contract_reason, blocked_reason FROM dokimasia.portal_investigator_runs")
                self.assertEqual(cur.fetchall(), [("no_deterministic_lowering_contract", None)])
        finally:
            conn.close()

    def test_fresh_migrate_is_idempotent_and_verifies_cleanly(self):
        self._reset_schema()
        res1 = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-test",
            allow_nologin_cards=True,
        )
        self.assertTrue(res1["ok"])
        self.assertEqual(res1["migration"]["applied"], list(range(1, 37)))
        self.assertEqual(res1["migration"]["current_version"], 36)
        self.assertEqual(res1["migration"]["phase"], "post-017")

        # Verify read-only check passes and fresh defaults are active + UTC
        verify = migrate.run_migrate(_admin_dsn(), verify_only=True)
        self.assertTrue(verify["ok"])
        self.assertEqual(verify["failures"], [])

        conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT phase, cutover_at IS NOT NULL FROM dokimasia.decision_rollout")
                phase, has_cutover = cur.fetchone()
                self.assertEqual(phase, "active")
                self.assertTrue(has_cutover)
                cur.execute("SELECT timezone FROM dokimasia.decision_notice_hours")
                self.assertEqual(cur.fetchone()[0], "UTC")
        finally:
            conn.close()

        # Re-running migrate is a clean no-op
        res2 = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-test",
            allow_nologin_cards=True,
        )
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["migration"]["applied"], [])

    def test_adopt_v1_baseline_bridges_pre_v1_production_ledger(self):
        self._reset_schema()
        migrate.run_migrate(_admin_dsn(), commit="v1.0.0-setup", allow_nologin_cards=True)

        # Simulate a live pre-v1.0.0 DB tracking migrations 17..31 with CHECK (version >= 17).
        conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
        try:
            with conn, conn.cursor() as cur:
                cur.execute("DELETE FROM dokimasia.schema_migration")
                cur.execute(
                    "ALTER TABLE dokimasia.schema_migration "
                    "DROP CONSTRAINT IF EXISTS schema_migration_version_check"
                )
                cur.execute(
                    "ALTER TABLE dokimasia.schema_migration "
                    "ADD CONSTRAINT schema_migration_version_check CHECK (version >= 17)"
                )
                for ver in range(17, 32):
                    cur.execute(
                        "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
                        "VALUES (%s, %s, %s, 'pre-v1-sha')",
                        (ver, f"{ver:03d}-legacy.sql", "a" * 64),
                    )
        finally:
            conn.close()

        # Normal verify & migrate must fail closed with pre_v1_migration_ledger
        v_before = migrate.run_migrate(_admin_dsn(), verify_only=True)
        self.assertFalse(v_before["ok"])
        self.assertEqual(v_before["failures"][0]["reason"], "pre_v1_migration_ledger")
        with self.assertRaisesRegex(RuntimeError, "pre_v1_migration_ledger"):
            migrate.run_migrate(_admin_dsn(), commit="v1.0.0", allow_nologin_cards=True)

        # One-time --adopt-v1-baseline atomically bridges 17..31 -> 1 and applies subsequent migrations
        adopted = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-cutover",
            allow_nologin_cards=True,
            adopt_v1=True,
        )
        self.assertTrue(adopted["ok"])
        self.assertEqual(adopted["adopted"]["status"], "adopted")
        self.assertEqual(adopted["adopted"]["version"], 1)
        self.assertEqual(adopted["migration"]["current_version"], 36)

        # Subsequent verify passes cleanly and re-running adopt is idempotent
        v_after = migrate.run_migrate(_admin_dsn(), verify_only=True)
        self.assertTrue(v_after["ok"])
        self.assertEqual(v_after["failures"], [])

        adopted_again = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-cutover",
            allow_nologin_cards=True,
            adopt_v1=True,
        )
        self.assertEqual(adopted_again["adopted"]["status"], "already_adopted")

    def test_adopt_v1_baseline_dry_run_is_readonly_and_preserves_existing_cards_login(self):
        self._reset_schema()
        migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-setup",
            cards_password="existing-cards-pw-123",
        )

        # Simulate pre-v1.0.0 ledger (17..31) with existing LOGIN dokimasia_cards role
        conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
        try:
            with conn, conn.cursor() as cur:
                cur.execute("DELETE FROM dokimasia.schema_migration")
                cur.execute(
                    "ALTER TABLE dokimasia.schema_migration "
                    "DROP CONSTRAINT IF EXISTS schema_migration_version_check"
                )
                cur.execute(
                    "ALTER TABLE dokimasia.schema_migration "
                    "ADD CONSTRAINT schema_migration_version_check CHECK (version >= 17)"
                )
                for ver in range(17, 32):
                    cur.execute(
                        "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
                        "VALUES (%s, %s, %s, 'pre-v1-sha')",
                        (ver, f"{ver:03d}-legacy.sql", "a" * 64),
                    )
                cur.execute("SELECT rolpassword FROM pg_authid WHERE rolname = 'dokimasia_cards'")
                pw_hash_before = cur.fetchone()[0]
        finally:
            conn.close()

        # --adopt-v1-baseline --dry-run succeeds WITHOUT cards_password when login role exists
        plan = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-dryrun",
            cards_password=None,
            allow_nologin_cards=False,
            adopt_v1=True,
            dry_run=True,
        )
        self.assertTrue(plan["ok"])
        self.assertTrue(plan["dry_run"])
        self.assertEqual(plan["roles"]["cards_role_mode"], "existing_login")
        self.assertTrue(plan["roles"]["cards_role_can_login"])
        self.assertEqual(plan["adopted"]["status"], "would_adopt")
        self.assertTrue(plan["adopted"]["dry_run"])
        self.assertEqual(plan["adopted"]["replaced_versions"], list(range(17, 32)))
        self.assertEqual(plan["adopted"]["version"], 1)

        # Verify PG was NOT mutated by --dry-run (versions 17..31 still intact)
        conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
                self.assertEqual([r[0] for r in cur.fetchall()], list(range(17, 32)))
        finally:
            conn.close()

        # Real --adopt-v1-baseline with cards_password=None preserves existing LOGIN role & password
        adopted = migrate.run_migrate(
            _admin_dsn(),
            commit="v1.0.0-live",
            cards_password=None,
            allow_nologin_cards=False,
            adopt_v1=True,
        )
        self.assertTrue(adopted["ok"])
        self.assertEqual(adopted["roles"]["cards_role_mode"], "existing_login")
        self.assertEqual(adopted["adopted"]["status"], "adopted")

        conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT rolcanlogin, rolpassword FROM pg_authid WHERE rolname = 'dokimasia_cards'")
                can_login, pw_hash_after = cur.fetchone()
                self.assertTrue(can_login)
                self.assertEqual(pw_hash_after, pw_hash_before)
        finally:
            conn.close()

        # When dokimasia_cards is NOLOGIN and cards_password is None, adopt_v1 must still reject
        conn = psycopg2.connect(_admin_dsn())
        conn.autocommit = True
        try:
            with conn.cursor() as cur:
                cur.execute("ALTER ROLE dokimasia_cards NOLOGIN")
        finally:
            conn.close()
        with self.assertRaises(ValueError):
            migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-reject",
                cards_password=None,
                allow_nologin_cards=False,
                adopt_v1=True,
                dry_run=True,
            )
        with self.assertRaises(ValueError):
            migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-reject",
                cards_password=None,
                allow_nologin_cards=False,
                adopt_v1=True,
            )

    def test_migrate_seeds_default_utc_notice_timezone_from_explicit_instance_without_overwriting_custom(self):
        self._reset_schema()
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(instance.INSTANCE_CONFIG_ENV, None)
            res_plain = migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-plain",
                allow_nologin_cards=True,
            )
            self.assertTrue(res_plain["ok"])
            self.assertNotIn("notice_timezone", res_plain)

        inst_cfg = str(ROOT / "tests/fixtures/test_instance.toml")
        with mock.patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: inst_cfg}):
            dry = migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-tz-dry",
                allow_nologin_cards=True,
                dry_run=True,
            )
            self.assertEqual(
                dry.get("notice_timezone"),
                {"status": "would_seed", "timezone": "Europe/Amsterdam"},
            )
            conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton")
                    self.assertEqual(cur.fetchone()[0], "UTC")
            finally:
                conn.close()

            seeded = migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-tz-seed",
                allow_nologin_cards=True,
            )
            self.assertEqual(
                seeded.get("notice_timezone"),
                {"status": "seeded", "timezone": "Europe/Amsterdam"},
            )

            # Customize timezone to America/New_York; migrate must NOT overwrite it.
            conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
            try:
                with conn, conn.cursor() as cur:
                    cur.execute("SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton")
                    self.assertEqual(cur.fetchone()[0], "Europe/Amsterdam")
                    cur.execute(
                        "UPDATE dokimasia.decision_notice_hours SET timezone = 'America/New_York' WHERE singleton"
                    )
            finally:
                conn.close()

            custom_res = migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-tz-custom",
                allow_nologin_cards=True,
            )
            self.assertEqual(
                custom_res.get("notice_timezone"),
                {"status": "unchanged", "timezone": "Europe/Amsterdam"},
            )
            conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton")
                    self.assertEqual(cur.fetchone()[0], "America/New_York")
                    # Enabled UTC quiet-hours row must also remain untouched.
                    cur.execute(
                        "UPDATE dokimasia.decision_notice_hours "
                        "SET enabled = true, timezone = 'UTC' WHERE singleton"
                    )
                conn.commit()
            finally:
                conn.close()

            enabled_utc_res = migrate.run_migrate(
                _admin_dsn(),
                commit="v1.0.0-tz-enabled-utc",
                allow_nologin_cards=True,
            )
            self.assertEqual(
                enabled_utc_res.get("notice_timezone"),
                {"status": "unchanged", "timezone": "Europe/Amsterdam"},
            )
            conn = psycopg2.connect(_admin_dsn(), options="-c search_path=dokimasia,public")
            try:
                with conn.cursor() as cur:
                    cur.execute("SELECT enabled, timezone FROM dokimasia.decision_notice_hours WHERE singleton")
                    self.assertEqual(cur.fetchone(), (True, "UTC"))
            finally:
                conn.close()

    def _sql_through(self, version):
        path = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for migration in store.discover_migrations():
            if migration["version"] <= version:
                (path / migration["name"]).write_bytes(migration["path"].read_bytes())
        return path

    def test_worker_grants_upgrade_after_manual_mail_lock_hotfix(self):
        self._reset_schema()
        migrate.run_migrate(_admin_dsn(), sql_dir=self._sql_through(22), allow_nologin_cards=True)
        with closing(psycopg2.connect(_admin_dsn())) as admin:
            with admin, admin.cursor() as cur:
                cur.execute("GRANT EXECUTE ON FUNCTION dokimasia.lock_decision_mail(text,bigint,bigint) "
                            "TO dokimasia_worker")
            result = migrate.run_migrate(_admin_dsn(), allow_nologin_cards=True)
            self.assertIn(23, result["migration"]["applied"])
            # Replay the SQL itself, bypassing the migration ledger's no-op.
            with admin, admin.cursor() as cur:
                cur.execute((store.SQL_DIR / "023-runtime-db-roles-worker-grants.sql").read_text(encoding="utf-8"))
                for signature in ("lock_decision_mail(text,bigint,bigint)", "research_has_review_question(text,bigint)"):
                    cur.execute("SELECT has_function_privilege('dokimasia_worker', %s, 'EXECUTE')",
                                ("dokimasia." + signature,))
                    self.assertTrue(cur.fetchone()[0])

    def _worker_login(self, sql_dir=store.SQL_DIR):
        # This module runs serially because LOGIN is cluster-wide.
        self._reset_schema()
        password = "worker-test-password"
        migrate.run_migrate(_admin_dsn(), sql_dir=sql_dir, allow_nologin_cards=True, worker_password=password)
        self.addCleanup(self._disable_worker_login)
        dsn = psycopg2.extensions.make_dsn(_admin_dsn(), user="dokimasia_worker", password=password)
        worker = self.enterContext(closing(store.Store(dsn)))
        with worker.db.cursor() as cur:
            cur.execute("SELECT session_user, rolsuper, rolbypassrls, pg_has_role(relowner, 'USAGE') "
                        "FROM pg_roles, pg_class WHERE rolname = current_user AND pg_class.oid = 'dokimasia.mail'::regclass")
            self.assertEqual(cur.fetchone(), ("dokimasia_worker", False, False, False))
        return worker

    def _disable_worker_login(self):
        with closing(psycopg2.connect(_admin_dsn())) as admin, admin, admin.cursor() as cur:
            cur.execute("ALTER ROLE dokimasia_worker NOLOGIN PASSWORD NULL")

    def test_upgraded_worker_polls_new_mail_and_advances_cursor(self):
        from dataclasses import replace
        from email.message import EmailMessage

        from dokimasia import classify, main
        from dokimasia.config import DbCfg
        from tests.gap_fixtures import config
        from tests.p4_mail_fixture import mail_fixture

        box = "worker@example.org"
        worker = self._worker_login(self._sql_through(22))
        worker.set_uidvalidity(box, 17)
        worker.set_last_uid(box, 1)
        result = migrate.run_migrate(_admin_dsn(), allow_nologin_cards=True)
        self.assertIn(23, result["migration"]["applied"])

        with mail_fixture([box]) as (_, port, cert, inbox, _, events):
            cfg = config(box, mode="move")
            cfg = replace(cfg, imap=replace(cfg.imap, host="127.0.0.1", port=port, password="fixture"),
                          db=DbCfg(dsn_env="TEST_WORKER_DSN"))
            verdict = classify.Verdict(verdict="review", confidence=1, category="other", reasons=["TEST"])
            with mock.patch.dict(os.environ, {"TEST_WORKER_DSN": worker.dsn, "SSL_CERT_FILE": cert}), \
                    mock.patch.object(classify, "api_key_from_env", return_value="TEST"), \
                    mock.patch.object(classify, "call", return_value=verdict):
                for uid in (2, 3):
                    msg = EmailMessage()
                    msg["From"] = "sender@example.test"
                    msg["To"] = box
                    msg["Subject"] = f"Fixture review {uid}"
                    msg["Message-ID"] = f"<review-{uid}@example.test>"
                    msg.set_content("Synthetic review request")
                    inbox[box][uid] = [msg.as_bytes(), set(), str(msg["Message-ID"])]
                    self.assertEqual(main.run_once(cfg), 0)
                    self.assertEqual(worker.last_uid(box), uid)
                    self.assertIn(r"\Flagged", inbox[box][uid][1])
                    self.assertNotIn(r"\Seen", inbox[box][uid][1])
                self.assertEqual(main.run_once(cfg), 0)
            self.assertEqual(events, [(box, "FETCH", 2), (box, "FETCH", 3)])
            with worker.db.cursor() as cur:
                cur.execute("SELECT source_id FROM decision WHERE mailbox=%s AND kind='mail' "
                            "AND profile_source_key IS NOT NULL ORDER BY id", (box,))
                self.assertEqual(cur.fetchall(), [("17:2",), ("17:3",)])

    def test_worker_login_can_process_mail_and_legacy_feedback(self):
        worker = self._worker_login()
        box = worker.mailbox = "worker@example.org"
        sender = "sender@example.test"
        with self.subTest(path="intake and Stage 2"), worker.db, worker.db.cursor(
            cursor_factory=RealDictCursor
        ) as cur:
            cur.execute("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status) "
                        "VALUES(%s,17,1,%s,'<mail@example.test>',1,'classified')", (box, sender))
            args = dict(mailbox=box, uv=17, uid=1, snapshot="a" * 64,
                        dossier={"sender_unique": True}, action="flag", colour="orange",
                        may_flag=True, may_move=False)
            decision_id = profile_actions.intake(cur, **args)
            self.assertIsNotNone(decision_id)
            result = profile_actions.enqueue_stage2_action(cur, **args, kind="review", text="TEST")
            self.assertTrue(result["reused"])
            self.assertEqual(result["decision_id"], decision_id)
            self.assertIsNotNone(result["action_id"])
            cur.execute("SELECT status FROM profile_action_outbox WHERE decision_id=%s", (decision_id,))
            self.assertEqual(cur.fetchall(), [{"status": "pending"}])

        # No research_ready version, so ingestion must check for a managed review question.
        with self.subTest(path="legacy feedback"), tempfile.TemporaryDirectory() as td:
            with worker.db.cursor() as cur:
                cur.execute("INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status) "
                            "VALUES (1,%s,'<case@example.test>',%s,'queued') RETURNING id", (box, sender))
                case = cur.fetchone()[0]
            payload = dict(mailbox=box, escalation_id=case, sender=sender, dossier="TEST", verdict="review")
            path = Path(td) / "feedback.jsonl"
            path.write_text(json.dumps(payload) + "\n", encoding="utf-8")
            self.assertEqual(worker.ingest_reputation(path), 1)

    def test_live_relation_worker_upgrade_and_replay(self):
        from datetime import datetime, timezone
        from email.message import EmailMessage

        from dokimasia import relation_live

        worker = self._worker_login(self._sql_through(26))
        result = migrate.run_migrate(_admin_dsn(), allow_nologin_cards=True)
        self.assertEqual(result["migration"]["applied"], [27, 28, 29, 30, 31, 32, 33, 34, 35, 36])
        box = "live@example.org"
        msg = EmailMessage()
        msg["Subject"] = "Bestelling"
        facts = dict(from_addr="peer@example.test", registrable_domain="example.test")
        transport = mock.Mock(side_effect=AssertionError("no published corpus"))

        def capture():
            return relation_live.capture(worker.dsn, box, 17, 1, "<live@example.test>",
                                         datetime.now(timezone.utc), msg, facts, key="TEST", transport=transport)

        with closing(psycopg2.connect(_admin_dsn())) as admin:
            with admin, admin.cursor() as cur:
                cur.execute("INSERT INTO dokimasia.relation_scope_v2(mailbox,sent_folder,collect,live_nn) "
                            "VALUES (%s,'Sent',true,false)", (box,))
                cur.execute("INSERT INTO dokimasia.mail(mailbox,uidvalidity,uid,first_seen,status) "
                            "VALUES (%s,17,1,1,'classified')", (box,))
            self.assertIsNone(capture())
            with admin, admin.cursor() as cur:
                cur.execute("SELECT count(*) FROM dokimasia.relation_case_v2")
                self.assertEqual(cur.fetchone()[0], 0)
                cur.execute("UPDATE dokimasia.relation_scope_v2 SET live_nn=true WHERE mailbox=%s", (box,))
            self.assertEqual(capture()["reason"], "corpus_onvolledig")
            self.assertTrue(migrate.reapply_grants(admin)["ok"])
            with worker.db.cursor() as cur:
                cur.execute("SELECT uid FROM relation_case_v2 WHERE mailbox=%s", (box,))
                self.assertEqual(cur.fetchall(), [(1,)])
            self.assertIsNone(capture())
            transport.assert_not_called()
            with admin.cursor() as cur:
                cur.execute("SELECT claim->>'reason' FROM dokimasia.relation_case_v2 WHERE mailbox=%s", (box,))
                self.assertEqual(cur.fetchall(), [("corpus_onvolledig",)])
                cur.execute("SELECT count(*) FROM dokimasia.relation_call_v2")
                self.assertEqual(cur.fetchone()[0], 0)

    def test_existing_relation_view_survives_upgrade_and_grant_replay(self):
        self._reset_schema()
        migrate.run_migrate(_admin_dsn(), sql_dir=self._sql_through(23), allow_nologin_cards=True)

        with closing(psycopg2.connect(_admin_dsn())) as admin:
            with admin, admin.cursor() as cur:
                # A pre-role owner writer installed this view outside the ledger.
                cur.execute("""CREATE VIEW dokimasia.rel_effective AS
                    SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, (out_n > 0) AS replied, last_seen
                    FROM dokimasia.contact""")
                cur.execute("INSERT INTO dokimasia.contact(mailbox,addr,kind,kind_source,in_n,out_n) "
                            "VALUES ('box@example.org','sender@example.test','onbekend','label',3,1)")
                cur.execute("SELECT 'dokimasia.rel_effective'::regclass::oid")
                oid = cur.fetchone()[0]
            result = migrate.run_migrate(_admin_dsn(), allow_nologin_cards=True)
            self.assertEqual(result["migration"]["applied"], [24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36])
            self.assertTrue(migrate.reapply_grants(admin)["ok"])
            with admin, admin.cursor() as cur:
                cur.execute("SELECT oid,reloptions FROM pg_class WHERE oid='dokimasia.rel_effective'::regclass")
                current_oid, options = cur.fetchone()
                self.assertEqual(current_oid, oid)
                self.assertIn("security_invoker=true", options)
                cur.execute("SET LOCAL ROLE dokimasia_worker")
                cur.execute("SELECT in_n, out_n, replied FROM dokimasia.rel_effective")
                self.assertEqual(cur.fetchall(), [(3, 1, True)])

    def _check_relation_baselines(self, worker_dsn, labels):
        from dokimasia.baseline import Baseline

        # No owner writer or test-created view. The runtime roles must work on migrations alone.
        box, other = "runtime_role_probe@example.org", "other@example.org"
        sender = "sender@vendor.example"
        with closing(psycopg2.connect(worker_dsn)) as wconn:
            with wconn, wconn.cursor() as cur:
                cur.execute("""
                    INSERT INTO dokimasia.contact
                        (mailbox,addr,dom,kind,kind_source,in_n,out_n,in_junk,in_trash,replied,last_seen)
                    VALUES (%s,%s,'vendor.example','geblokkeerd','human',4,2,0,9,false,now()),
                           (%s,%s,'vendor.example','onbekend','label',0,0,8,7,true,now())
                """, (box, sender, other, sender))
        with labels.db, labels.db.cursor() as cur:
            cur.execute("INSERT INTO dokimasia.relation_scope_v2(mailbox,sent_folder,collect,starts) "
                        "VALUES (%s,'Sent',true,true)", (other,))
            cur.execute("""
                INSERT INTO dokimasia.relation_snapshot_v2(mailbox,addr,definition_version,revision,sources,claims)
                VALUES (%s,%s,'test',1,'{}',jsonb_build_object('initiations',jsonb_build_object(
                    'status','actueel','as_of',now(),'value',jsonb_build_object('aantal',1,'basis',3))))
            """, (other, sender))

        reader = Baseline(worker_dsn)
        self.addCleanup(reader.close)
        with self.subTest(path="sender history"):
            rel = reader.lookup(box, sender, "vendor.example")
            self.assertIsNotNone(rel)
            self.assertEqual((rel["in_n"], rel["out_n"], rel["replied"]), (4, 2, True))
            self.assertEqual((rel["kind"], rel["kind_source"]), ("geblokkeerd", "human"))
            self.assertFalse(reader.lookup(other, sender, "vendor.example")["replied"])
        with self.subTest(path="domain history"):
            domain = reader.lookup_domain_relation(box, "vendor.example")
            self.assertIsNotNone(domain)
            self.assertEqual((domain["addr_count"], domain["in_n"], domain["out_n"]), (1, 4, 2))
            self.assertIsNone(reader.lookup_domain_relation(other, "vendor.example"))
        with self.subTest(path="enrolled mailbox"):
            self.assertTrue(reader.has_relation_scope(other))
            self.assertEqual(reader.lookup_current(other, sender)["v2_claims"]["initiations"],
                             {"aantal": 1, "basis": 3})
        with self.subTest(path="label report"):
            self.assertEqual(labels.rel_counts(), {"rows": 2, "two_way": {box: 1}})

    def _check_populated_baseline(self, writer):
        from scripts.rebuild_derived import rebuild_derived_scoped

        box, other = "archive@example.org", "untouched@example.org"
        mid = "fixture-archive"
        with writer.db, writer.db.cursor() as cur:
            cur.execute("INSERT INTO msg(mid, sent_at, from_addr, from_dom) "
                        "VALUES (%s, now(), 'from@vendor.example', 'vendor.example')", (mid,))
            cur.execute("INSERT INTO msg_copy(mailbox,folder,uidvalidity,uid,mid,folder_class) "
                        "VALUES (%s,'Archive',1,1,%s,'archive')", (box, mid))
            cur.executemany("INSERT INTO msg_recip(mailbox,mid,addr,kind) VALUES (%s,%s,%s,'to')",
                            [(box, mid, addr) for addr in ('empty@example.org', 'blocked@example.org')])
            cur.execute("""INSERT INTO contact(mailbox,addr,kind,kind_source,out_n) VALUES
                (%s,'empty@example.org','onbekend','harvest',0),
                (%s,'blocked@example.org','geblokkeerd','human',1),
                (%s,'empty@example.org','onbekend','harvest',0)""", (box, box, other))

        result = rebuild_derived_scoped(writer, [(box, mid)])
        self.assertEqual(result["deleted"], 1)
        self.assertEqual(rebuild_derived_scoped(writer, [(box, mid)])["deleted"], 0)
        with writer.db, writer.db.cursor() as cur:
            cur.execute("SELECT mailbox, addr, kind, in_n, out_n FROM contact "
                        "WHERE mailbox IN (%s,%s) ORDER BY mailbox, addr", (box, other))
            self.assertEqual(cur.fetchall(), [
                (box, 'blocked@example.org', 'geblokkeerd', 0, 0),
                (box, 'from@vendor.example', 'onbekend', 1, 0),
                (other, 'empty@example.org', 'onbekend', 0, 0),
            ])

    def test_runtime_roles_provision_login_and_open_store_without_ddl(self):
        from scripts.baseline_harvest import BaselineWriter
        from scripts.label_messages import LabelWriter

        self._reset_schema()
        try:
            res = migrate.run_migrate(
                _admin_dsn(),
                commit="v2026.12.17-test",
                allow_nologin_cards=True,
                worker_password="worker-test-password-1",
                ops_password="ops-test-password-1",
                monitor_password="monitor-test-password-1",
            )
            self.assertTrue(res["ok"])
            rr = res["roles"]["runtime_roles"]
            self.assertEqual(rr["dokimasia_worker"]["mode"], "login")
            self.assertEqual(rr["dokimasia_ops"]["mode"], "login")
            self.assertEqual(rr["dokimasia_monitor"]["mode"], "login")

            # Re-running without runtime passwords preserves existing_login roles.
            res2 = migrate.run_migrate(
                _admin_dsn(),
                commit="v2026.12.17-test",
                allow_nologin_cards=True,
            )
            self.assertTrue(res2["ok"])
            self.assertEqual(res2["roles"]["runtime_roles"]["dokimasia_worker"]["mode"], "existing_login")
            self.assertEqual(res2["roles"]["runtime_roles"]["dokimasia_ops"]["mode"], "existing_login")
            self.assertEqual(res2["roles"]["runtime_roles"]["dokimasia_monitor"]["mode"], "existing_login")

            # Real LOGIN connections as non-owner roles open cleanly without DDL.
            sock = str(Path(SOCKET).resolve())
            db_name = (os.environ.get("DOKIMASIA_DECISIONS_TEST_DB") or "decisions_test").strip() or "decisions_test"
            worker_dsn = f"host={sock} dbname={db_name} user=dokimasia_worker password=worker-test-password-1"
            ops_dsn = f"host={sock} dbname={db_name} user=dokimasia_ops password=ops-test-password-1"
            monitor_dsn = f"host={sock} dbname={db_name} user=dokimasia_monitor password=monitor-test-password-1"

            st = store.Store(worker_dsn)
            try:
                st._exec(
                    "INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING",
                    ("runtime_role_probe@example.org",),
                )
                st.set_last_uid("runtime_role_probe@example.org", 77)
                self.assertEqual(st.last_uid("runtime_role_probe@example.org"), 77)
            finally:
                st.close()

            st_ops = store.Store(ops_dsn)
            try:
                self.assertEqual(st_ops.last_uid("runtime_role_probe@example.org"), 77)
            finally:
                st_ops.close()

            lw = LabelWriter(ops_dsn)
            try:
                self.assertEqual(lw.known_mailboxes(), [])
                self._check_relation_baselines(worker_dsn, lw)
            finally:
                lw.db.close()

            with closing(BaselineWriter(worker_dsn)) as bw:
                self.assertEqual(bw.known_mids(["nonexistent"]), set())
                self._check_populated_baseline(bw)

            mconn = psycopg2.connect(monitor_dsn)
            try:
                with mconn.cursor() as cur:
                    cur.execute(
                        "SELECT last_uid FROM dokimasia.monitor_health_summary WHERE mailbox = %s",
                        ("runtime_role_probe@example.org",),
                    )
                    self.assertEqual(cur.fetchone()[0], "77")
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege), mconn.cursor() as cur:
                    cur.execute(
                        "SELECT v FROM dokimasia.meta WHERE k = %s",
                        ("last_uid:runtime_role_probe@example.org",),
                    )
            finally:
                mconn.close()
        finally:
            conn = psycopg2.connect(_admin_dsn())
            conn.autocommit = True
            try:
                with conn.cursor() as cur:
                    for role_name in ("dokimasia_worker", "dokimasia_ops", "dokimasia_monitor"):
                        cur.execute(f"ALTER ROLE {role_name} NOLOGIN")
            finally:
                conn.close()


if __name__ == "__main__":
    unittest.main()
