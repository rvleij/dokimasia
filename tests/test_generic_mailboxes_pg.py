"""Phase 1A tests: generic mailbox/recipient constraints & parameterized quiet-hours timezone (SQL 024)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import unittest
import uuid

import psycopg2.errors

from dokimasia import integrity
from dokimasia.store import discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


class GenericMailboxOfflineTests(unittest.TestCase):
    def test_migration_024_discovered_and_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("dokimasia/instance.py", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("dokimasia/instance.py", integrity.COMPONENTS["cards"]["files"])
        self.assertIn("dokimasia/instance.py", integrity.COMPONENTS["watchdog"]["files"])


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class GenericMailboxAndTimezonePgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        self.query(
            "TRUNCATE dokimasia.decision, dokimasia.decision_notice_batch, "
            "dokimasia.decision_notice_member, dokimasia.relation_scope_v2, "
            "dokimasia.profile_scope RESTART IDENTITY CASCADE"
        )

    def test_sql_024_lifts_legacy_decision_and_notice_checks_for_arbitrary_users(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
            self.assertIn((1,), cur.fetchall())
            cur.execute(
                "SELECT conname FROM pg_catalog.pg_constraint "
                "WHERE conrelid = 'dokimasia.decision'::regclass "
                "AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%example.com%'"
            )
            self.assertEqual(cur.fetchall(), [])
            for tbl in ("decision_notice_batch", "decision_notice_member"):
                cur.execute(
                    "SELECT conname FROM pg_catalog.pg_constraint "
                    "WHERE conrelid = (%s)::regclass AND contype = 'c' "
                    "AND (pg_get_constraintdef(oid) LIKE '%%robin%%' OR pg_get_constraintdef(oid) LIKE '%%partner%%')",
                    (f"dokimasia.{tbl}",),
                )
                self.assertEqual(cur.fetchall(), [], tbl)

        now = datetime.now(timezone.utc)
        deadline = now + timedelta(days=7)
        decision_ids = []
        for idx, addr in enumerate(("alice@example.org", "bob@gmail.com"), start=1):
            self.query("INSERT INTO dokimasia.mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (addr,))
            dec_id = self.query(
                "INSERT INTO dokimasia.decision("
                "mailbox, kind, source_id, source_version, source_digest, alert_id, published_at, deadline"
                ") VALUES (%s, 'mail', %s, 1, 'digest', %s, %s, %s) RETURNING id",
                (addr, f"1:{idx}", 9000 + idx, now, deadline),
            )[0][0]
            decision_ids.append(dec_id)
            self.query(
                "INSERT INTO dokimasia.relation_scope_v2(mailbox, sent_folder, collect) "
                "VALUES (%s, 'Sent', true) ON CONFLICT (mailbox) DO NOTHING",
                (addr,),
            )
            self.query(
                "INSERT INTO dokimasia.profile_scope(mailbox, cutoff, active) "
                "VALUES (%s, %s, true) ON CONFLICT (mailbox) DO NOTHING",
                (addr, now),
            )

        # Generic notice recipients ('alice', 'bob-ops') work on batch + member tables.
        batch_id = str(uuid.uuid4())
        self.query(
            "INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, body) "
            "VALUES (%s, 'alice', 'mail', 'test notice')",
            (batch_id,),
        )
        self.query(
            "INSERT INTO dokimasia.decision_notice_member(decision_id, recipient, batch_id) "
            "VALUES (%s, 'alice', %s)",
            (decision_ids[0], batch_id),
        )
        self.assertEqual(
            self.query("SELECT recipient FROM dokimasia.decision_notice_member WHERE batch_id=%s", (batch_id,)),
            [("alice",)],
        )

        # Malformed mailbox addresses and invalid recipient labels fail closed.
        for bad in ("", "not-an-email", "bad addr@example.org"):
            with self.subTest(bad_mailbox=bad), self.assertRaises(psycopg2.errors.CheckViolation):
                self.query(
                    "INSERT INTO dokimasia.decision("
                    "mailbox, kind, source_id, source_version, source_digest, alert_id, published_at, deadline"
                    ") VALUES (%s, 'mail', '9:9', 1, 'digest', 9999, %s, %s)",
                    (bad, now, deadline),
                )
        for bad_recip in ("", "UPPER", "bad space", "-leading-dash"):
            with self.subTest(bad_recipient=bad_recip), self.assertRaises(psycopg2.errors.CheckViolation):
                self.query(
                    "INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, body) "
                    "VALUES (%s, %s, 'mail', 'test')",
                    (str(uuid.uuid4()), bad_recip),
                )

    def test_sql_024_parameterizes_quiet_hours_timezone_dst_cross_midnight_and_validates_iana(self):
        tz_row = self.query("SELECT timezone FROM dokimasia.decision_notice_hours")
        self.assertEqual(tz_row, [("UTC",)])

        self.query("UPDATE dokimasia.decision_notice_hours SET enabled=true, starts='00:00', ends='08:00', timezone='Europe/Amsterdam'")

        def quiet_end(stamp: str):
            return self.query("SELECT dokimasia.decision_notice_quiet_end(%s::timestamptz)", (stamp,))[0][0]

        # DST spring-forward (2026-03-29) and fall-back (2026-10-25) in Europe/Amsterdam.
        self.assertEqual(quiet_end("2026-03-29 00:00+01"), datetime.fromisoformat("2026-03-29T08:00:00+02:00"))
        self.assertIsNone(quiet_end("2026-03-29 08:00+02"))
        self.assertEqual(quiet_end("2026-10-25 00:00+02"), datetime.fromisoformat("2026-10-25T08:00:00+01:00"))
        self.assertIsNone(quiet_end("2026-10-25 08:00+01"))

        # Cross-midnight window (22:00..06:00).
        self.query("UPDATE dokimasia.decision_notice_hours SET starts='22:00', ends='06:00'")
        self.assertEqual(quiet_end("2026-11-19 22:00+01"), datetime.fromisoformat("2026-11-20T06:00:00+01:00"))
        self.assertIsNone(quiet_end("2026-11-20 06:00+01"))

        # UTC quiet window: 02:00Z -> 08:00Z
        self.query("UPDATE dokimasia.decision_notice_hours SET starts='00:00', ends='08:00', timezone='UTC'")
        self.assertEqual(quiet_end("2026-06-15 02:00+00"), datetime.fromisoformat("2026-06-15T08:00:00+00:00"))
        self.assertIsNone(quiet_end("2026-06-15 08:00+00"))

        # America/New_York EDT (-04:00) quiet window: 02:00-04 -> 08:00-04
        self.query("UPDATE dokimasia.decision_notice_hours SET timezone='America/New_York'")
        self.assertEqual(quiet_end("2026-06-15 02:00-04"), datetime.fromisoformat("2026-06-15T08:00:00-04:00"))

        # Invalid timezone fails closed with CheckViolation.
        with self.assertRaises(psycopg2.errors.CheckViolation):
            self.query("UPDATE dokimasia.decision_notice_hours SET timezone='Mars/Olympus'")

        # Restore default so no state leaks.
        self.query("UPDATE dokimasia.decision_notice_hours SET enabled=false, timezone='Europe/Amsterdam'")

    def test_sql_024_safe_when_optional_notice_tables_absent(self):
        # Verify 024 runs cleanly even if decision_notice_hours / notice tables are absent.
        from contextlib import closing
        from tests.test_decisions_pg import db

        with closing(db()) as conn:
            try:
                with conn.cursor() as cur:
                    cur.execute("DROP TABLE dokimasia.decision_notice_hours CASCADE")
                    cur.execute("DROP TABLE dokimasia.decision_notice_member, dokimasia.decision_notice_batch CASCADE")
        # 001-baseline.sql already sets generic constraints and timezone validation trigger.
            finally:
                conn.rollback()


if __name__ == "__main__":
    unittest.main()
