"""Comprehensive unit and disposable-PG tests for PR 3.2 least-privilege grants,
zero-owner runtime hygiene, umask-safe UID 10001 manifests, and staged migration tx.
"""
from __future__ import annotations

from contextlib import closing
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest

import psycopg2
import psycopg2.errors

from dokimasia import init_cli, migrate, ops, runner, service_env
from dokimasia.store import discover_migrations, verify_migrations
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

ALICE_MB = "alice-grants@example.test"


class ZeroOwnerAndManifestUnitTests(unittest.TestCase):
    def test_validate_rendered_rejects_owner_and_backup_creds_across_all_runtime_services(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root)
            cfg = root / "config"
            service_env.prepare(cfg)
            base_rendered = {
                "services": {
                    "dokimasia": {"environment": {
                        "DOKIMASIA_IMAP_PW_PRIMARY": "imap",
                        "OPENAI_API_KEY": "llm",
                        "DOKIMASIA_WORKER_PGPASSWORD": "wpw",
                        "DOKIMASIA_WORKER_PGUSER": "dokimasia_worker",
                    }},
                    "ops": {"environment": {
                        "DOKIMASIA_OPS_PGPASSWORD": "opw",
                        "DOKIMASIA_OPS_PGUSER": "dokimasia_ops",
                    }},
                    "portal": {"environment": {
                        "DOKIMASIA_CARD_SECRET": "card",
                        "DOKIMASIA_CARDS_PGPASSWORD": "cpw",
                        "DOKIMASIA_PORTAL_PW_ADMIN": "hash",
                    }},
                    "watchdog": {"environment": {
                        "DOKIMASIA_MONITOR_PGPASSWORD": "mpw",
                        "DOKIMASIA_MONITOR_PGUSER": "dokimasia_monitor",
                    }},
                    "status": {"environment": {}},
                }
            }
            service_env.validate_rendered(cfg, base_rendered)

            # Owner password, owner PGUSER, owner custom DSN, or backup password must fail closed on every runtime role.
            for svc in ("dokimasia", "ops", "portal", "watchdog", "status"):
                for bad_key, bad_val in (
                    ("PGPASSWORD", "owner-pw"),
                    ("DOKIMASIA_DSN", "postgresql://dokimasia:pw@postgres:5432/dokimasia"),
                    ("PGUSER", "dokimasia"),
                    ("DOKIMASIA_BACKUP_PGPASSWORD", "backup-pw"),
                ):
                    doc = json.loads(json.dumps(base_rendered))
                    doc["services"][svc]["environment"][bad_key] = bad_val
                    with self.assertRaises(ValueError, msg=f"{svc} should reject {bad_key}"):
                        service_env.validate_rendered(cfg, doc)

            # Custom role DSN authenticating as owner or postgres must fail closed.
            for svc, key in (
                ("dokimasia", "DOKIMASIA_WORKER_DSN"),
                ("ops", "DOKIMASIA_OPS_DSN"),
                ("watchdog", "DOKIMASIA_MONITOR_DSN"),
                ("portal", "DOKIMASIA_CARDS_DSN"),
            ):
                doc = json.loads(json.dumps(base_rendered))
                doc["services"][svc]["environment"][key] = "postgresql://dokimasia:secret@postgres:5432/dokimasia"
                with self.assertRaises(RuntimeError, msg=f"{svc} should reject owner {key}"):
                    service_env.validate_rendered(cfg, doc)

    def test_container_manifest_mode_0644_under_umask_022_and_077_and_atomic_replace(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            target = root / "manifests" / ".ops-manifest.json"
            old_umask = os.umask(0o022)
            try:
                for mask, payload in ((0o022, {"v": 1}), (0o077, {"v": 2})):
                    os.umask(mask)
                    service_env.write_container_manifest(target, payload)
                    self.assertEqual(target.parent.stat().st_mode & 0o777, 0o755)
                    self.assertEqual(target.stat().st_mode & 0o777, 0o644)
                    self.assertEqual(json.loads(target.read_text(encoding="utf-8")), payload)
            finally:
                os.umask(old_umask)

            # Symlink target must be rejected
            link = root / "manifests" / "symlink.json"
            link.symlink_to(target)
            with self.assertRaises(ValueError):
                service_env.write_container_manifest(link, {"v": 3})

    def test_runner_and_ops_reject_inherited_owner_dsn(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root)
            sup = runner.Runner(
                [("primary", root / "config/mailboxes/primary.toml")],
                instance_path=root / "config/instance.toml",
                env={
                    "OPENAI_API_KEY": "k",
                    "DOKIMASIA_IMAP_PW_PRIMARY": "p",
                    "DOKIMASIA_DSN": "postgresql://dokimasia:owner@postgres:5432/dokimasia",
                },
            )
            with self.assertRaises(RuntimeError):
                sup.child_env("primary")
            with self.assertRaises(RuntimeError):
                ops._job_env({"DOKIMASIA_DSN": "postgresql://postgres:owner@postgres:5432/dokimasia"})


@unittest.skipUnless(SOCKET, "PostgreSQL test server not running")
class LeastPrivilegeGrantsPGTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING", (ALICE_MB,))

    def _assert_denied(self, role: str, sql: str, params=()):
        with closing(db(role)) as conn:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn, conn.cursor() as cur:
                    cur.execute(sql, params)

    def test_real_logins_verify_logins_and_non_owner_attributes(self):
        sock = str(Path(SOCKET).resolve())
        dbname = test_db_name()
        admin_dsn = f"host={sock} dbname={dbname} user=postgres"
        role_pws = {
            "dokimasia_cards": "cards-real-pw-1",
            "dokimasia_worker": "worker-real-pw-1",
            "dokimasia_ops": "ops-real-pw-1",
            "dokimasia_monitor": "monitor-real-pw-1",
            "dokimasia_backup": "backup-real-pw-1",
            "dokimasia_recovery": "recovery-real-pw-1",
        }
        try:
            with closing(psycopg2.connect(admin_dsn)) as conn:
                migrate.ensure_roles_and_schema(
                    conn,
                    cards_password=role_pws["dokimasia_cards"],
                    worker_password=role_pws["dokimasia_worker"],
                    ops_password=role_pws["dokimasia_ops"],
                    monitor_password=role_pws["dokimasia_monitor"],
                    backup_password=role_pws["dokimasia_backup"],
                    recovery_password=role_pws["dokimasia_recovery"],
                )
            res = migrate.verify_role_logins(admin_dsn, role_passwords=role_pws)
            self.assertTrue(res["ok"], res)
            by_role = {r["role"]: r for r in res["verified"]}
            self.assertEqual(set(by_role), set(role_pws))
            for role, info in by_role.items():
                self.assertEqual(info["current_user"], role)
                self.assertFalse(info["rolsuper"])
                self.assertEqual(info["rolbypassrls"], role == "dokimasia_backup")

            # A matching migration ledger does not guarantee that the view is readable.
            with closing(psycopg2.connect(admin_dsn)) as conn:
                conn.autocommit = True
                with conn.cursor() as cur:
                    cur.execute("REVOKE SELECT ON dokimasia.rel_effective FROM dokimasia_worker, dokimasia_ops")
                    try:
                        denied = migrate.verify_role_logins(admin_dsn, role_passwords=role_pws)
                        self.assertFalse(denied["ok"])
                        self.assertEqual({r["role"] for r in denied["failures"]}, {"dokimasia_worker", "dokimasia_ops"})
                    finally:
                        cur.execute("GRANT SELECT ON dokimasia.rel_effective TO dokimasia_worker, dokimasia_ops")

            # Monitor real login can run verify_migrations() cleanly using monitor_migration_ledger!
            mon_dsn = service_env.build_pg_uri(
                user="dokimasia_monitor", password=role_pws["dokimasia_monitor"],
                host=sock, port="5432", dbname=dbname,
            )
            with closing(psycopg2.connect(mon_dsn)) as mconn, mconn.cursor() as mcur:
                mconn.set_session(readonly=True)
                self.assertEqual(verify_migrations(mcur), [])
        finally:
            # Restore NOLOGIN on fixture roles so shared PG template expectations stay clean
            with closing(psycopg2.connect(admin_dsn)) as conn:
                conn.autocommit = True
                with conn.cursor() as cur:
                    for r in role_pws:
                        cur.execute(f"ALTER ROLE {r} NOLOGIN PASSWORD NULL")

    def test_relation_view_readers_cannot_write_through_it(self):
        for role in ("dokimasia_worker", "dokimasia_mailbox_worker_base", "dokimasia_ops"):
            with self.subTest(role=role):
                with closing(db(role)) as conn, conn.cursor() as cur:
                    cur.execute("SELECT replied FROM dokimasia.rel_effective LIMIT 0")
                self._assert_denied(role, "UPDATE dokimasia.rel_effective SET out_n = 99 WHERE false")
        for role in ("dokimasia_worker", "dokimasia_mailbox_worker_base"):
            self._assert_denied(role, "SELECT sent_folder FROM dokimasia.relation_scope_v2")
            self._assert_denied(role, "SELECT sources FROM dokimasia.relation_snapshot_v2")
            self._assert_denied(role, "UPDATE dokimasia.relation_scope_v2 SET collect = true WHERE false")
            self._assert_denied(role, "DELETE FROM dokimasia.relation_snapshot_v2 WHERE false")
        for role in ("dokimasia_monitor", "dokimasia_cards", "dokimasia_recovery"):
            self._assert_denied(role, "SELECT * FROM dokimasia.rel_effective")

    def test_live_call_budget_is_isolated_and_cases_are_append_only(self):
        from unittest.mock import patch

        from dokimasia import relation_embeddings as emb

        worker = "dokimasia_worker"
        with closing(db("dokimasia_ops")) as ops_db, ops_db, ops_db.cursor() as cur:
            for lane in ("embed", "label"):
                self.assertIsNone(emb.reserve(cur, lane))
        with closing(db(worker)) as conn, conn, conn.cursor() as cur:
            cur.execute("SELECT count(*) FROM relation_call_v2 WHERE lane <> 'live'")
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("UPDATE relation_call_v2 SET result='failed' WHERE lane <> 'live'")
            self.assertEqual(cur.rowcount, 0)
            booking = []
            self.assertIsNone(emb.reserve(cur, "live", "first", booking=booking))
            self.assertEqual(emb.reserve(cur, "live", "first"), "poging_al_gereserveerd")
            emb.close_booking(cur, booking, "ok", {"input": 12, "output": 0})
            self.assertEqual(cur.rowcount, 1)
            cur.execute("UPDATE relation_call_v2 SET result='failed' WHERE id=%s", (booking[0],))
            self.assertEqual(cur.rowcount, 0)
        with closing(db(worker)) as conn, conn.cursor() as cur, patch.dict(
                os.environ, {"DOKIMASIA_RELATION_LIVE_LIMIT_HOUR": "1"}):
            self.assertEqual(emb.reserve(cur, "live", "second"), "embeddingbudget_op")
        with closing(db("dokimasia_ops")) as ops_db, ops_db.cursor() as cur:
            cur.execute("SELECT lane,result,input_tokens FROM relation_call_v2 ORDER BY id")
            self.assertEqual(cur.fetchall(), [("embed", None, None), ("label", None, None), ("live", "ok", 12)])
        for sql in (
            "INSERT INTO relation_call_v2(lane) VALUES ('embed')",
            "INSERT INTO relation_call_v2(lane) VALUES ('label')",
            "UPDATE relation_call_v2 SET reserved_at=now()",
            "DELETE FROM relation_call_v2",
            "UPDATE relation_case_v2 SET claim='{}'",
            "DELETE FROM relation_case_v2",
            "SELECT claim FROM relation_case_v2",
            "SELECT peer FROM relation_msg_v2",
            "SELECT candidate_uids FROM relation_run_v2",
            "UPDATE relation_scope_v2 SET live_nn=true",
            "DELETE FROM relation_corpus_item_v2",
            "INSERT INTO relation_corpus_v2 DEFAULT VALUES",
            "UPDATE relation_msg_v2 SET intent=NULL",
        ):
            with self.subTest(sql=sql):
                self._assert_denied(worker, sql)
        for role in ("dokimasia_monitor", "dokimasia_recovery"):
            self._assert_denied(role, "SELECT features FROM relation_msg_v2")
            self._assert_denied(role, "SELECT id FROM relation_call_v2")
            self._assert_denied(role, "INSERT INTO relation_case_v2 DEFAULT VALUES")
        # Migration 029 grants RLS-scoped live relation columns + non-proof profile_manual_portal
        # columns to dokimasia_mailbox_worker_base; restricted columns & offline lanes remain denied.
        for sql in (
            "INSERT INTO relation_call_v2(lane) VALUES ('embed')",
            "INSERT INTO relation_call_v2(lane) VALUES ('label')",
            "UPDATE relation_call_v2 SET reserved_at=now()",
            "DELETE FROM relation_call_v2",
            "UPDATE relation_case_v2 SET claim='{}'",
            "DELETE FROM relation_case_v2",
            "SELECT claim FROM relation_case_v2",
            "SELECT peer FROM relation_msg_v2",
            "SELECT candidate_uids FROM relation_run_v2",
            "SELECT sent_folder FROM relation_scope_v2",
            "SELECT proof FROM profile_manual_portal",
            "SELECT reason FROM profile_manual_portal",
        ):
            with self.subTest(role="dokimasia_mailbox_worker_base", sql=sql):
                self._assert_denied("dokimasia_mailbox_worker_base", sql)
        for col in ("proof", "reason", "recorded_at", "cohort", "mode"):
            self._assert_denied(worker, f"SELECT {col} FROM profile_manual_portal")

    def test_contact_cleanup_is_limited_to_workers_and_empty_harvest_rows(self):
        for role in ("dokimasia_worker", "dokimasia_mailbox_worker_base", "dokimasia_monitor",
                     "dokimasia_cards", "dokimasia_recovery", "dokimasia_ops"):
            self._assert_denied(role, "DELETE FROM dokimasia.contact WHERE false")
            self._assert_denied(role, "DELETE FROM dokimasia.rel_effective WHERE false")
            if role not in ("dokimasia_worker", "dokimasia_mailbox_worker_base"):
                self._assert_denied(role, "DELETE FROM dokimasia.contact_harvest_cleanup WHERE false")
        with closing(db("dokimasia_worker")) as conn, conn.cursor() as cur:
            cur.execute("""INSERT INTO contact(mailbox,addr,kind,kind_source,in_n,approved_by) VALUES
                (%s,'active@example.org','onbekend','harvest',1,NULL),
                (%s,'approved@example.org','onbekend','harvest',0,'operator'),
                (%s,'empty@example.org','onbekend','harvest',0,NULL)""", (ALICE_MB,) * 3)
            cur.execute("DELETE FROM contact_harvest_cleanup WHERE mailbox=%s RETURNING addr", (ALICE_MB,))
            self.assertEqual(cur.fetchall(), [('empty@example.org',)])

    def test_denied_operations_legacy_tables_and_future_grants_lockdown(self):
        # 1. Monitor denied raw PII/business tables
        for tbl in ("mail", "msg", "payment_anchors", "contact", "tactic_memory", "card_action", "decision", "schema_migration"):
            self._assert_denied("dokimasia_monitor", f"SELECT count(*) FROM dokimasia.{tbl}")

        # 2. Worker denied legacy unscoped tables & governance/audit writes
        for legacy in ("bills", "correspondents", "own_domain_floor", "reputation"):
            self._assert_denied("dokimasia_worker", f"SELECT count(*) FROM dokimasia.{legacy}")
            self._assert_denied("dokimasia_ops", f"SELECT count(*) FROM dokimasia.{legacy}")
        self._assert_denied("dokimasia_worker", "DELETE FROM dokimasia.mail WHERE mailbox = %s", (ALICE_MB,))
        self._assert_denied("dokimasia_worker", "UPDATE dokimasia.decision_audit SET result = 'tamper'")

        # 3. Ops denied mail/investigator/profile_action writes and direct decision writes
        self._assert_denied(
            "dokimasia_ops",
            "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, verdict, status) "
            "VALUES (%s, 1, 99999, '<ops@x>', 1, 'a@b', 'b', 'safe', 'classified')",
            (ALICE_MB,),
        )
        self._assert_denied("dokimasia_ops", "UPDATE dokimasia.profile_action_outbox SET status = 'no_effect'")
        self._assert_denied("dokimasia_ops", "UPDATE dokimasia.investigator_job SET status = 'done'")
        self._assert_denied("dokimasia_ops", "INSERT INTO dokimasia.decision_audit(actor, mailbox, kind, source_id, source_version, choice, result) VALUES ('x', %s, 'mail', 's', 1, 'c', 'r')", (ALICE_MB,))

        # 4. Backup role can SELECT RLS-protected decision but is denied ALL writes
        with closing(db("dokimasia_backup")) as bconn, bconn.cursor() as bcur:
            bcur.execute("SELECT count(*) FROM dokimasia.decision")
            bcur.execute("SELECT count(*) FROM dokimasia.mail")
        self._assert_denied("dokimasia_backup", "INSERT INTO dokimasia.meta(k, v) VALUES ('bkp', '1')")
        self._assert_denied("dokimasia_backup", "DELETE FROM dokimasia.meta")

        # 5. Future grants lockdown (ALTER DEFAULT PRIVILEGES): newly created table grants ZERO access to runtime roles
        with closing(db()) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("CREATE TABLE dokimasia._future_grant_canary (id integer PRIMARY KEY, secret text)")
        try:
            for role in ("dokimasia_worker", "dokimasia_ops", "dokimasia_monitor", "dokimasia_cards", "dokimasia_recovery"):
                self._assert_denied(role, "SELECT count(*) FROM dokimasia._future_grant_canary")
        finally:
            with closing(db()) as conn:
                conn.autocommit = True
                with conn.cursor() as cur:
                    cur.execute("DROP TABLE IF EXISTS dokimasia._future_grant_canary")

    def test_staged_socketless_migration_tx_lock_handoff_and_hash_guard(self):
        sock = str(Path(SOCKET).resolve())
        admin_dsn = f"host={sock} dbname={test_db_name()} user=postgres"
        migs = discover_migrations()
        with tempfile.TemporaryDirectory() as td:
            run_dir = Path(td)
            lock_path = run_dir / "watch.lock"
            lock_path.touch()
            tx_path = run_dir / "tx-1.json"
            tx_payload = {
                "tx_id": "tx-test-1",
                "commit": "v2026.12.20-test",
                "expected_names": [m["name"] for m in migs],
                "sql_hashes": {m["name"]: m["sha256"] for m in migs},
                "status": "staged",
            }
            tx_path.write_text(json.dumps(tx_payload), encoding="utf-8")

            # Holding watch.lock blocks staged migration fail-closed
            with lock_path.open("r+") as held:
                fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError):
                    migrate.run_staged_migration_tx(tx_path, dsn=admin_dsn, watch_lock_path=lock_path)

            # Tampered SQL hash fails closed before touching PostgreSQL
            bad_tx = run_dir / "tx-bad.json"
            bad_payload = dict(tx_payload, sql_hashes={migs[-1]["name"]: "0" * 64})
            bad_tx.write_text(json.dumps(bad_payload), encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "baked SQL hash mismatch"):
                migrate.run_staged_migration_tx(bad_tx, dsn=admin_dsn, watch_lock_path=lock_path)
            self.assertEqual(json.loads(bad_tx.read_text(encoding="utf-8"))["status"], "failed")

            # Valid staged tx commits cleanly and records durable committed JSON (idempotent on re-run)
            res = migrate.run_staged_migration_tx(tx_path, dsn=admin_dsn, watch_lock_path=lock_path)
            self.assertTrue(res["ok"])
            self.assertEqual(res["status"], "committed")
            self.assertEqual(res["017_after"], "post-017")
            self.assertEqual(json.loads(tx_path.read_text(encoding="utf-8"))["status"], "committed")
            res2 = migrate.run_staged_migration_tx(tx_path, dsn=admin_dsn, watch_lock_path=lock_path)
            self.assertEqual(res2["status"], "already_committed")


if __name__ == "__main__":
    unittest.main()
