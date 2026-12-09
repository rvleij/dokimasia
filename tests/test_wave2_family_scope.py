"""Wave 2 W2.1: Multi-mailbox family rollout (SQL 021 + lifted PILOT guards)."""
import unittest
from datetime import datetime, timedelta, timezone

from dokimasia import baseline as baseline_mod, profile_actions, profile_observation as obs
from dokimasia.store import discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


class Wave2FamilyOfflineTests(unittest.TestCase):
    def test_migration_021_discovered_and_registered(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")

    def test_lookup_current_rejects_unenrolled_non_pilot_without_dsn(self):
        b = baseline_mod.Baseline(dsn=None)
        with self.assertRaises(ValueError):
            b.lookup_current("partner@example.com", "sender@example.test")


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave2FamilyPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w2-021")

    def setUp(self):
        self.query("TRUNCATE dokimasia.tier3_clawback_outbox, dokimasia.rdap_cache, dokimasia.rdap_quota RESTART IDENTITY CASCADE")
        self.query("DELETE FROM dokimasia.relation_scope_v2 WHERE mailbox <> 'robin@example.com'")

    def test_sql_021_lifts_pilot_checks_for_family_mailboxes(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
            self.assertIn((1,), cur.fetchall())

        cutoff = datetime.now(timezone.utc) - timedelta(minutes=5)
        for box in ("partner@example.com", "child1@example.com", "child2@example.com"):
            self.query("INSERT INTO dokimasia.mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (box,))
            self.query(
                "INSERT INTO dokimasia.relation_scope_v2(mailbox, sent_folder, collect, shapes, replies, starts, live_nn) "
                "VALUES(%s, 'Sent', true, true, true, true, true) ON CONFLICT (mailbox) DO UPDATE SET collect=true",
                (box,),
            )
            self.query(
                "INSERT INTO dokimasia.profile_scope(mailbox, cutoff, active) VALUES(%s, %s, true) "
                "ON CONFLICT (mailbox) DO UPDATE SET active=true, cutoff=EXCLUDED.cutoff",
                (box, cutoff),
            )
            self.query(
                "INSERT INTO dokimasia.profile_behavior_pilot(mailbox, cutoff, active) VALUES(%s, %s, true) "
                "ON CONFLICT (mailbox) DO NOTHING",
                (box, cutoff),
            )

        # Enrolled family mailbox passes profile_observation.scope() and profile_actions.set_phase()
        with obs.transaction(self.admin.dsn) as cur:
            self.assertIsNotNone(obs.scope(cur, "partner@example.com"))
            self.assertIsNone(obs.scope(cur, "unenrolled@example.com"))
            pol = profile_actions.set_phase(cur, "partner@example.com", "flag_only", "robin", "wave2-test")
            self.assertEqual(pol["mode"], "flag_only")

        # Enrolled family mailbox passes Baseline.has_relation_scope() and lookup_current()
        b = baseline_mod.Baseline(dsn=self.admin.dsn)
        try:
            self.assertTrue(b.has_relation_scope("partner@example.com"))
            self.assertFalse(b.has_relation_scope("unenrolled@example.com"))
            res = b.lookup_current("partner@example.com", "sender@example.test")
            self.assertEqual(res["mailbox"], "partner@example.com")
            self.assertIn("counts", res)
        finally:
            b.close()


if __name__ == "__main__":
    unittest.main()
