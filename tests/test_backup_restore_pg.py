"""Disposable PostgreSQL end-to-end tests for isolated BYPASSRLS backup,
retention pruning, legacy `/state-ops/backups` quarantine, and 3-step restore.
"""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest

import psycopg2
import psycopg2.errors
from psycopg2.extras import RealDictCursor

from dokimasia import backup_job, migrate, profile_actions, service_env
from dokimasia.store import verify_migrations
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

ALICE_MB = "alice-bkp@example.test"
BOB_MB = "bob-bkp@example.test"


class BackupRetentionAndQuarantineUnitTests(unittest.TestCase):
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


@unittest.skipUnless(
    SOCKET and shutil.which("pg_dump") and shutil.which("pg_restore"),
    "PostgreSQL test server + pg_dump/pg_restore required",
)
class BackupAndThreeStepRestorePGTests(DecisionFixture, unittest.TestCase):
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
                        "INSERT INTO dokimasia.msg(mid, sender, date_ts) VALUES (%s, 'vendor@partner.test', 1790000000) "
                        "ON CONFLICT (mid) DO NOTHING",
                        (mid,),
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.msg_copy(mailbox, mid, folder, uidvalidity, uid) "
                        "VALUES (%s, %s, 'INBOX', 1, %s)",
                        (mb, mid, idx),
                    )
                    cur.execute(
                        "INSERT INTO dokimasia.payment_anchors(mailbox, from_addr, from_domain, iban, iban_hash, source, verified) "
                        "VALUES (%s, 'vendor@partner.test', 'partner.test', %s, %s, 'manual', true)",
                        (mb, f"NL91ABNA041716430{idx}", sha256(f"iban-{idx}".encode()).hexdigest()),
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
                bdir = Path(td) / "admin-backups"
                # 1. Dump strictly as dokimasia_backup (BYPASSRLS, NOSUPERUSER) -> must include RLS decision rows!
                b_res = backup_job.create_backup(
                    bdir, dsn=backup_dsn, from_version="2026.12.19.1", to_version="2026.12.20", target_sha="abcdef123456",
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
                )
                self.assertTrue(r_res["ok"])

                # 3. Verify 100% row equality for BOTH mailboxes + schema_migration ledger + post-restore grants
                with closing(psycopg2.connect(admin_dst_dsn, options="-c search_path=dokimasia,public")) as dconn:
                    with dconn.cursor() as dcur:
                        self.assertEqual(verify_migrations(dcur), [])
                        for tbl in (
                            "decision",
                            "mail",
                            "msg_copy",
                            "payment_anchors",
                            "profile_action_outbox",
                        ):
                            dcur.execute(f"SELECT mailbox, count(*) FROM dokimasia.{tbl} GROUP BY mailbox ORDER BY mailbox")
                            self.assertEqual(dcur.fetchall(), [(ALICE_MB, 1), (BOB_MB, 1)], f"mismatch in {tbl}")
                        dcur.execute("SELECT count(*) FROM dokimasia.profile_action_receipt")
                        self.assertEqual(dcur.fetchone()[0], 2)

                # 4. Verify post-restore least-privilege denials hold on the restored database!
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


if __name__ == "__main__":
    unittest.main()
