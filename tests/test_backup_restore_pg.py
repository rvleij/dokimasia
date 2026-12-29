"""Disposable PostgreSQL end-to-end tests for isolated BYPASSRLS backup,
retention pruning, legacy `/state-ops/backups` quarantine, and 3-step restore.
"""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

import psycopg2
import psycopg2.errors
from psycopg2.extras import RealDictCursor

from dokimasia import auto_update, backup_job, migrate, profile_actions, service_env
from dokimasia.store import verify_migrations
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

ALICE_MB = "alice-bkp@example.test"
BOB_MB = "bob-bkp@example.test"


class BackupRetentionAndQuarantineUnitTests(unittest.TestCase):
    def test_create_job_reads_dsn_from_stdin_and_checksums_before_restore(self):
        with tempfile.TemporaryDirectory() as td:
            backup_dir = Path(td)
            dsn = "postgresql://dokimasia_backup:private@postgres:5432/mail_db"
            def dump(cmd, **kwargs):
                self.assertEqual(kwargs["env"]["PGUSER"], "dokimasia_backup")
                self.assertEqual(kwargs["env"]["PGOPTIONS"], "-c default_transaction_read_only=on")
                self.assertNotIn("private", str(cmd))
                Path(cmd[cmd.index("--file") + 1]).write_bytes(b"PGDMP" + b"x" * 64)
                return mock.Mock(returncode=0)

            meta = {"backup_role": "dokimasia_backup", "schema_version": 29}
            out = io.StringIO()
            with mock.patch.object(backup_job, "_inspect_source_db", return_value=meta) as inspect, \
                    mock.patch.object(backup_job.subprocess, "run", side_effect=dump), \
                    mock.patch("sys.stdin", io.StringIO(dsn)), mock.patch("sys.stdout", out):
                self.assertEqual(backup_job.main([
                    "create", "--backup-dir", td, "--dsn-stdin", "--expected-schema-version", "29",
                ]), 0)
            inspect.assert_called_once_with(dsn, bootstrap_readonly=False)
            self.assertNotIn("private", out.getvalue())
            result = json.loads(out.getvalue())
            path = Path(result["dump_path"])
            self.assertEqual(path.parent, backup_dir)
            self.assertEqual(backup_dir.stat().st_mode & 0o777, 0o700)
            for key in ("dump_path", "meta_path", "sha256_path"):
                self.assertEqual(Path(result[key]).stat().st_mode & 0o777, 0o600)
            self.assertEqual(backup_job.verify_backup(path)["sha256"], result["sha256"])
            path.write_bytes(b"PGDMP-mutated")
            with mock.patch.object(migrate, "run_migrate") as migrate_run:
                with self.assertRaisesRegex(backup_job.BackupError, "sha256 mismatch"):
                    backup_job.restore_backup_three_step(path, target_owner_dsn="dbname=disposable")
                Path(result["sha256_path"]).unlink()
                with self.assertRaisesRegex(backup_job.BackupError, "sidecar missing"):
                    backup_job.restore_backup_three_step(path, target_owner_dsn="dbname=disposable")
                migrate_run.assert_not_called()

    def test_restore_does_not_apply_sql_from_a_newer_release(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "legacy.dump"
            path.write_bytes(b"PGDMP" + b"x" * 64)
            path.with_suffix(".dump.sha256").write_text(sha256(path.read_bytes()).hexdigest())
            with mock.patch.object(migrate, "run_migrate", side_effect=[{"ok": True}, {"ok": False}]) as run, \
                    mock.patch.object(backup_job.subprocess, "run", return_value=mock.Mock(returncode=0)):
                with self.assertRaisesRegex(backup_job.BackupError, "--sql-dir"):
                    backup_job.restore_backup_three_step(path, target_owner_dsn="dbname=disposable")
            self.assertEqual(run.call_count, 2)
            self.assertTrue(run.call_args.kwargs["verify_only"])

    def test_quarantine_legacy_backups_moves_to_0700_and_skips_symlinks(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            legacy = root / "state-ops-backups"
            legacy.mkdir()
            (legacy / "old-1.dump").write_bytes(b"PGDMP-legacy")
            secret = root / "host-secret.txt"
            secret.write_text("do-not-follow", encoding="utf-8")
            (legacy / "evil-link.dump").symlink_to(secret)

            quar = root / "backups-legacy-untrusted"
            res = backup_job.quarantine_legacy_backups(legacy, quar)
            self.assertTrue(res["ok"])
            self.assertEqual(res["moved"], ["old-1.dump"])
            self.assertEqual(res["skipped"], ["evil-link.dump"])
            self.assertEqual(quar.stat().st_mode & 0o777, 0o700)
            self.assertEqual((quar / "old-1.dump").stat().st_mode & 0o777, 0o600)
            self.assertFalse((legacy / "old-1.dump").exists())
            self.assertTrue(secret.exists())

    def test_prune_backups_retains_newest_n_with_sidecars(self):
        with tempfile.TemporaryDirectory() as td:
            bdir = Path(td)
            for idx in range(5):
                p = bdir / f"pre-update-20261224T00000{idx}Z.dump"
                p.write_bytes(b"PGDMP" + str(idx).encode())
                p.with_suffix(".dump.sha256").write_text("0" * 64 + f"  {p.name}\n", encoding="utf-8")
                p.with_suffix(".dump.meta.json").write_text("{}\n", encoding="utf-8")
                os.utime(p, (1700000000 + idx, 1700000000 + idx))
            removed = backup_job.prune_backups(bdir, retain=2)
            self.assertEqual(len(removed), 3)
            remaining = sorted(p.name for p in bdir.glob("*.dump"))
            self.assertEqual(
                remaining,
                ["pre-update-20261224T000003Z.dump", "pre-update-20261224T000004Z.dump"],
            )


def _native_pg17_tool(name: str) -> str | None:
    path = shutil.which(name)
    if not path:
        return None
    import subprocess
    try:
        out = subprocess.check_output([path, "--version"], text=True, timeout=5)
    except Exception:
        return None
    return path if " 17." in out or " 18." in out else None


def _make_docker_pg17_wrapper(wrapper_dir: Path, tool: str, *, sock: str, mount_dir: Path) -> str:
    img = os.environ.get(
        "DOKIMASIA_TEST_PG_IMAGE",
        "pgvector/pgvector:0.8.7-pg17-trixie@sha256:89947206f52eac3a9df9b663df7e76987cbdc623be6576b3a524953d568700d7",
    )
    script = wrapper_dir / f"wrap-{tool}.sh"
    script.write_text(
        "#!/bin/sh\n"
        f'exec docker run --rm --network none --user "{os.getuid()}:{os.getgid()}" '
        "-e PGHOST -e PGPORT -e PGDATABASE -e PGUSER -e PGPASSWORD -e PGOPTIONS "
        f'-v "{sock}:{sock}" -v "{mount_dir}:{mount_dir}" '
        f'"{img}" "{tool}" "$@"\n',
        encoding="utf-8",
    )
    os.chmod(script, 0o700)
    return str(script)


@unittest.skipUnless(
    SOCKET and ((_native_pg17_tool("pg_dump") and _native_pg17_tool("pg_restore")) or shutil.which("docker")),
    "PostgreSQL test server + PG17 pg_dump/pg_restore or Docker required",
)
class BackupAndThreeStepRestorePGTests(DecisionFixture, unittest.TestCase):
    def test_pre_025_readonly_bootstrap_restores_at_source_version_with_original_grants(self):
        sock = str(Path(SOCKET).resolve())
        source, target = (f"{test_db_name()}_{suffix}" for suffix in ("prev", "prev_verify"))
        source_dsn = f"host={sock} dbname={source} user=postgres"
        target_dsn = f"host={sock} dbname={target} user=postgres"
        with closing(psycopg2.connect(host=sock, dbname="postgres", user="postgres")) as admin:
            admin.autocommit = True
            with admin.cursor() as cur, tempfile.TemporaryDirectory() as td:
                root = Path(td)
                sql = root / "sql"
                sql.mkdir()
                for path in backup_job.SQL_DIR.glob("[0-9][0-9][0-9]-*.sql"):
                    if int(path.name[:3]) <= 23:
                        shutil.copyfile(path, sql / path.name)
                try:
                    for dbname in (source, target):
                        cur.execute(f'CREATE DATABASE "{dbname}"')
                    migrate.run_migrate(source_dsn, sql_dir=sql, allow_nologin_cards=True)
                    pg_dump = _native_pg17_tool("pg_dump") or _make_docker_pg17_wrapper(
                        root, "pg_dump", sock=sock, mount_dir=root,
                    )
                    pg_restore = _native_pg17_tool("pg_restore") or _make_docker_pg17_wrapper(
                        root, "pg_restore", sock=sock, mount_dir=root,
                    )
                    result = backup_job.create_backup(
                        root / "admin-backups", dsn=source_dsn, pg_dump_bin=pg_dump,
                        bootstrap_readonly=True, expected_schema_version=23,
                    )
                    restored = backup_job.restore_backup_three_step(
                        Path(result["dump_path"]), target_owner_dsn=target_dsn,
                        allow_nologin_cards=True, sql_dir=sql, pg_restore_bin=pg_restore,
                    )
                    self.assertTrue(restored["ok"])
                    self.assertEqual(restored["step3_grants"]["reapplied"], [23])
                    with closing(psycopg2.connect(target_dsn)) as conn, conn.cursor() as restored_cur:
                        restored_cur.execute("SELECT max(version) FROM dokimasia.schema_migration")
                        self.assertEqual(restored_cur.fetchone()[0], 23)
                        restored_cur.execute("SELECT has_table_privilege('dokimasia_worker', 'dokimasia.mail', 'SELECT')")
                        self.assertTrue(restored_cur.fetchone()[0])
                finally:
                    for dbname in (source, target):
                        cur.execute(f'DROP DATABASE IF EXISTS "{dbname}"')

    def test_bypassrls_backup_and_full_three_step_restore_with_two_mailboxes(self):
        sock = str(Path(SOCKET).resolve())
        src_db = test_db_name()
        admin_src_dsn = f"host={sock} dbname={src_db} user=postgres"
        restore_db = f"{src_db}_restore_verify"
        admin_maint_dsn = f"host={sock} dbname=postgres user=postgres"
        admin_dst_dsn = f"host={sock} dbname={restore_db} user=postgres"

        role_pws = {
            "dokimasia_cards": "cards-bkp-pw-1",
            "dokimasia_worker": "worker-bkp-pw-1",
            "dokimasia_ops": "ops-bkp-pw-1",
            "dokimasia_monitor": "monitor-bkp-pw-1",
            "dokimasia_backup": "backup-bkp-pw-1",
            "dokimasia_recovery": "recovery-bkp-pw-1",
        }

        try:
            with closing(psycopg2.connect(admin_src_dsn)) as conn:
                migrate.ensure_roles_and_schema(
                    conn,
                    cards_password=role_pws["dokimasia_cards"],
                    worker_password=role_pws["dokimasia_worker"],
                    ops_password=role_pws["dokimasia_ops"],
                    monitor_password=role_pws["dokimasia_monitor"],
                    backup_password=role_pws["dokimasia_backup"],
                    recovery_password=role_pws["dokimasia_recovery"],
                )

            # Seed two mailboxes with RLS-protected decision, mail, msg/msg_copy, payment_anchors, outbox & receipt
            with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "TRUNCATE dokimasia.profile_action_recovery_ack, "
                    "dokimasia.profile_action_receipt_resolution, "
                    "dokimasia.profile_action_event, dokimasia.profile_action_receipt, "
                    "dokimasia.profile_action_outbox, dokimasia.profile_action_policy, "
                    "dokimasia.decision, dokimasia.profile_decision_source, "
                    "dokimasia.payment_anchors, dokimasia.msg_copy, dokimasia.msg, "
                    "dokimasia.mail CASCADE"
                )
                for idx, mb in enumerate((ALICE_MB, BOB_MB), start=1):
                    mid = f"<bkp-{idx}@example.test>"
                    cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING", (mb,))
                    cur.execute(
                        "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain, verdict, status) "
                        "VALUES (%s, 1, %s, %s, 1790000000, 'vendor@partner.test', 'partner.test', 'suspicious', 'classified')",
                        (mb, idx, mid),
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom) "
                        "VALUES (%s, now(), 'vendor@partner.test', 'partner.test') "
                        "ON CONFLICT (mid) DO NOTHING",
                        (mid,),
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.msg_copy(mailbox, folder, uid, uidvalidity, mid, folder_class, direction) "
                        "VALUES (%s, 'INBOX', %s, 1, %s, 'inbox', 'i')",
                        (mb, idx, mid),
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.payment_anchors(mailbox, from_addr, iban, verified_by, source_message_id, verified_at) "
                        "VALUES (%s, 'vendor@partner.test', %s, 'manual', %s, 1790000000.0)",
                        (mb, f"NL91ABNA041716430{idx}", mid),
                    )
                    dec_id = profile_actions.intake(
                        cur, mailbox=mb, uv=1, uid=idx, ident=None,
                        snapshot=sha256(f"snap-{mb}".encode()).hexdigest(),
                        dossier={"version": 1, "level": 2, "hard": False, "high_confidence_hard": False,
                                 "payment_change": False, "shape": False, "delta": False,
                                 "covered_hard": False, "protected": False, "sender_unique": True},
                        action="flag_only", colour="yellow", weak=False, delta=False,
                        want_card=True, may_flag=True, may_move=False,
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.profile_action_outbox"
                        "(mailbox, decision_id, source_key, version, ordinary_action, effective_action, colour, status, reason) "
                        "SELECT mailbox, id, profile_source_key, 'profile_action_v1', 'flag_only', 'flag', 'yellow', 'uncertain', 'bkp_test' "
                        "FROM dokimasia.decision WHERE id=%s RETURNING action_id",
                        (dec_id,),
                    )
                    aid = int(cur.fetchone()["action_id"])
                    cur.execute(
                        "INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof) "
                        "VALUES (%s, 'uncertain', 'bkp_test', '{\"ok\":true}'::jsonb)",
                        (aid,),
                    )

            backup_dsn = service_env.build_pg_uri(
                user="dokimasia_backup", password=role_pws["dokimasia_backup"],
                host=sock, port="5432", dbname=src_db,
            )

            with tempfile.TemporaryDirectory() as td:
                td_path = Path(td)
                bdir = td_path / "admin-backups"
                pg_dump_bin = _native_pg17_tool("pg_dump") or _make_docker_pg17_wrapper(
                    td_path, "pg_dump", sock=sock, mount_dir=td_path,
                )
                pg_restore_bin = _native_pg17_tool("pg_restore") or _make_docker_pg17_wrapper(
                    td_path, "pg_restore", sock=sock, mount_dir=td_path,
                )
                # 1. Dump strictly as dokimasia_backup (BYPASSRLS, NOSUPERUSER) -> must include RLS decision rows!
                b_res = backup_job.create_backup(
                    bdir, dsn=backup_dsn, from_version="2026.12.19.1", to_version="2026.12.20",
                    target_sha="abcdef123456", pg_dump_bin=pg_dump_bin,
                )
                self.assertTrue(b_res["ok"])
                dump_path = Path(b_res["dump_path"])
                self.assertEqual(dump_path.stat().st_mode & 0o777, 0o600)
                meta_text = Path(b_res["meta_path"]).read_text(encoding="utf-8")
                self.assertNotIn("backup-bkp-pw-1", meta_text)
                meta = json.loads(meta_text)
                self.assertEqual(meta["backup_role"], "dokimasia_backup")
                self.assertTrue(meta["rolbypassrls"])
                self.assertFalse(meta["rolsuper"])

                # 2. Create a clean disposable target database and run 3-step restore
                with closing(psycopg2.connect(admin_maint_dsn)) as mconn:
                    mconn.autocommit = True
                    with mconn.cursor() as mcur:
                        mcur.execute(f'DROP DATABASE IF EXISTS "{restore_db}"')
                        mcur.execute(f'CREATE DATABASE "{restore_db}"')

                r_res = backup_job.restore_backup_three_step(
                    dump_path,
                    target_owner_dsn=admin_dst_dsn,
                    role_passwords=role_pws,
                    pg_restore_bin=pg_restore_bin,
                )
                self.assertTrue(r_res["ok"])

                # 3. Verify 100% row equality for BOTH mailboxes + schema_migration ledger + post-restore grants
                with closing(psycopg2.connect(admin_dst_dsn, options="-c search_path=dokimasia,public")) as dconn:
                    with dconn.cursor() as dcur:
                        self.assertEqual(verify_migrations(dcur), [])
                        expected_counts = {
                            "decision": [(ALICE_MB, 1), (BOB_MB, 1)],
                            "mail": [(ALICE_MB, 1), (BOB_MB, 1)],
                            "msg_copy": [(ALICE_MB, 1), (BOB_MB, 1)],
                            "payment_anchors": [(ALICE_MB, 1), (BOB_MB, 1)],
                            "profile_action_outbox": [(ALICE_MB, 2), (BOB_MB, 2)],
                        }
                        for tbl, expected in expected_counts.items():
                            dcur.execute(f"SELECT mailbox, count(*) FROM dokimasia.{tbl} GROUP BY mailbox ORDER BY mailbox")
                            self.assertEqual(dcur.fetchall(), expected, f"mismatch in {tbl}")
                        dcur.execute("SELECT count(*) FROM dokimasia.profile_action_receipt")
                        self.assertEqual(dcur.fetchone()[0], 2)
                        dcur.execute(auto_update._BACKUP_ROLE_LOGIN_PROBE_SQL)
                        self.assertEqual(dcur.fetchone()[0], "t")
                        dcur.execute(
                            auto_update._BACKUP_ROLE_LOGIN_PROBE_SQL.replace(
                                "'dokimasia_backup'", "'pg_read_all_data'"
                            )
                        )
                        self.assertEqual(dcur.fetchone()[0], "f")
                        dcur.execute(
                            auto_update._BACKUP_ROLE_LOGIN_PROBE_SQL.replace(
                                "'dokimasia_backup'", "'dokimasia_nonexistent_role_probe'"
                            )
                        )
                        self.assertEqual(dcur.fetchone()[0], "missing")

                # 4. Verify post-restore least-privilege logins, Portal views/RPCs, and monitor denials!
                v_logins = migrate.verify_role_logins(admin_dst_dsn, role_passwords=role_pws)
                self.assertTrue(v_logins["ok"], v_logins)

                cards_dst_dsn = service_env.build_pg_uri(
                    user="dokimasia_cards", password=role_pws["dokimasia_cards"],
                    host=sock, port="5432", dbname=restore_db,
                )
                with closing(psycopg2.connect(cards_dst_dsn)) as cconn:
                    with cconn, cconn.cursor() as ccur:
                        for view_name in (
                            "mailbox_action_status",
                            "mailbox_recovery_state",
                            "portal_mail_stream",
                            "decision_open_queue",
                            "portal_uncertain_actions",
                            "monitor_migration_ledger",
                        ):
                            ccur.execute(f"SELECT count(*) FROM dokimasia.{view_name}")
                            ccur.fetchone()
                        ccur.execute(
                            "SELECT dokimasia.set_mailbox_write_pause(%s, true, 'restore-test', 'verify', false, NULL, NULL, NULL)",
                            (ALICE_MB,),
                        )
                        rpc_res = ccur.fetchone()[0]
                        self.assertEqual(rpc_res["status"], "paused")

                mon_dst_dsn = service_env.build_pg_uri(
                    user="dokimasia_monitor", password=role_pws["dokimasia_monitor"],
                    host=sock, port="5432", dbname=restore_db,
                )
                with closing(psycopg2.connect(mon_dst_dsn)) as mconn:
                    mconn.set_session(readonly=True)
                    with mconn.cursor() as mcur:
                        mcur.execute("SELECT count(*) FROM dokimasia.monitor_health_summary")
                        self.assertEqual(mcur.fetchone()[0], 2)
                        with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                            mcur.execute("SELECT count(*) FROM dokimasia.decision")
        finally:
            with closing(psycopg2.connect(admin_maint_dsn)) as mconn:
                mconn.autocommit = True
                with mconn.cursor() as mcur:
                    mcur.execute(
                        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                        "WHERE datname = %s AND pid <> pg_backend_pid()",
                        (restore_db,),
                    )
                    mcur.execute(f'DROP DATABASE IF EXISTS "{restore_db}"')
            with closing(psycopg2.connect(admin_src_dsn)) as conn:
                conn.autocommit = True
                with conn.cursor() as cur:
                    for r in role_pws:
                        cur.execute(f"ALTER ROLE {r} NOLOGIN PASSWORD NULL")

    def test_release_train_proof_pg_sql_executes_against_migrated_schema(self):
        import importlib.util
        import subprocess

        root = Path(__file__).resolve().parents[1]
        spec = importlib.util.spec_from_file_location(
            "dokimasia_release_train_pg_check",
            root / "scripts" / "dokimasia-release-train.py",
        )
        train = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(train)

        sock = str(Path(SOCKET).resolve())
        src_db = test_db_name()
        admin_dsn = f"host={sock} dbname={src_db} user=postgres"

        # Verify SQL executes cleanly under read-only transaction on real migrated schema
        inner_sql = train._PROOF_PG_SQL
        self.assertTrue(inner_sql.startswith("BEGIN READ ONLY;"))
        self.assertTrue(inner_sql.endswith("ROLLBACK;"))
        select_stmt = inner_sql.split("SET LOCAL statement_timeout=10000; ", 1)[1].removesuffix("; ROLLBACK;")
        with closing(psycopg2.connect(admin_dsn)) as conn:
            conn.set_session(readonly=True)
            with conn.cursor() as cur:
                cur.execute(select_stmt)
                raw = cur.fetchone()[0]
        parsed = json.loads(raw)
        self.assertIn("migrations", parsed)
        self.assertIn("regclass", parsed)
        self.assertIn("counts", parsed)
        self.assertEqual(set(parsed["regclass"].keys()), set(train._PROOF_REGCLASS_OBJECTS))
        self.assertTrue(all(v is not None for v in parsed["regclass"].values()))
        self.assertEqual(
            set(parsed["counts"].keys()),
            {
                "public_threat_host_active",
                "public_threat_url_hash_active",
                "public_feed_sync",
                "public_tactic_memory_active",
                "sender_infra",
                "mailbox_profile",
                "portal_mail_stream_verdicts",
            },
        )

        # Also exercise the exact `psql -X -v ON_ERROR_STOP=1 -Atqc _PROOF_PG_SQL` contract on PG17
        with tempfile.TemporaryDirectory() as td:
            psql_bin = _native_pg17_tool("psql") or _make_docker_pg17_wrapper(
                Path(td), "psql", sock=sock, mount_dir=Path(td),
            )
            proc = subprocess.run(
                [psql_bin, "-X", "-h", sock, "-U", "postgres", "-d", src_db, "-v", "ON_ERROR_STOP=1", "-Atqc", train._PROOF_PG_SQL],
                capture_output=True, text=True, check=True, timeout=20,
            )
            via_psql = json.loads(proc.stdout.strip())
            self.assertEqual(via_psql["regclass"], parsed["regclass"])
            self.assertEqual(via_psql["counts"], parsed["counts"])


if __name__ == "__main__":
    unittest.main()
