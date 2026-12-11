"""Wave 2 W2.3: Rank 4a shadow telemetry report and behavior-to-tactic promotion bridge."""
import importlib.util
import unittest
from datetime import datetime, timedelta, timezone

from dokimasia.store import migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


def _load_script(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Wave2BehaviorOfflineTests(unittest.TestCase):
    def test_behavior_summary_strips_pii(self):
        tick = _load_script("tactic_learn_tick_w2", "scripts/tactic_learn_tick.py")
        summary, tags = tick._behavior_summary(
            {
                "category": "persoonlijke_benadering",
                "from_addr": "career.jane@gmail.com",
                "subject": "VP opportunity for you",
                "reasons": "Verwijst naar https://cv-mill.test en bob@evil.example",
                "kind": "junk_transition",
            },
            "scam",
        )
        self.assertIn("behavior_promoted", tags)
        self.assertIn("junk_transition", tags)
        self.assertNotIn("bob@evil.example", summary)
        self.assertNotIn("cv-mill.test", summary)

    def test_tactic_learn_tick_emits_english_statuses(self):
        import io
        import json
        from unittest.mock import MagicMock, patch

        tick = _load_script("tactic_learn_tick_status", "scripts/tactic_learn_tick.py")

        missing_conn = MagicMock()
        missing_conn.cursor.return_value.__enter__.return_value.fetchone.return_value = (False,)
        self.assertEqual(tick.learn_once(missing_conn, key=""), {"status": "table_missing", "learned": 0})

        present_conn = MagicMock()
        present_conn.cursor.return_value.__enter__.return_value.fetchone.return_value = (True,)
        with patch.object(tick.tm, "resolve_embed_key", return_value=""):
            self.assertEqual(tick.learn_once(present_conn, key=""), {"status": "no_embedding_key", "learned": 0})

        out = io.StringIO()
        with patch.object(tick.baseline, "resolve_dsn", return_value=""), patch("sys.stdout", out):
            self.assertEqual(tick.main(), 0)
        self.assertEqual(json.loads(out.getvalue()), {"status": "no_dsn", "learned": 0})

        out = io.StringIO()
        with (
            patch.object(tick.baseline, "resolve_dsn", return_value="postgres://fixture"),
            patch.object(tick.psycopg2, "connect", side_effect=RuntimeError("boom")),
            patch("sys.stdout", out),
        ):
            self.assertEqual(tick.main(), 0)
        self.assertEqual(json.loads(out.getvalue()), {"status": "error", "error": "RuntimeError"})

    def test_baseline_relation_tick_emits_english_disabled_status(self):
        import io
        import json
        from unittest.mock import MagicMock, patch

        rel_tick = _load_script("baseline_relation_tick_status", "scripts/baseline_relation_tick.py")
        out = io.StringIO()
        with (
            patch.object(rel_tick.baseline, "resolve_dsn", return_value="postgres://fixture"),
            patch.object(rel_tick.psycopg2, "connect", return_value=MagicMock()),
            patch.object(rel_tick.relation_worker, "tick", return_value=None),
            patch("sys.stdout", out),
        ):
            self.assertEqual(rel_tick.main(), 0)
        self.assertEqual(json.loads(out.getvalue()), {"status": "disabled"})



@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave2BehaviorPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w2-023")

    def setUp(self):
        self.query("TRUNCATE dokimasia.tactic_memory, dokimasia.tactic_memory_call RESTART IDENTITY CASCADE")
        self.query("TRUNCATE dokimasia.profile_behavior_event, dokimasia.profile_behavior_poll RESTART IDENTITY CASCADE")
        self.query("DELETE FROM dokimasia.profile_behavior_pilot")
        self.query("DELETE FROM dokimasia.profile_delivery_alias")
        self.query("DELETE FROM dokimasia.profile_observation")
        self.query("DELETE FROM dokimasia.profile_delivery")
        self.query("DELETE FROM dokimasia.mail")

    def test_behavior_promotion_gates_qualified_bound_non_bulk_transitions(self):
        tick = _load_script("tactic_learn_tick_pg", "scripts/tactic_learn_tick.py")
        rep_mod = _load_script("profile_behavior_report_pg", "scripts/profile_behavior_report.py")
        box = "robin@example.com"
        now = datetime.now(timezone.utc)
        self.query("INSERT INTO dokimasia.mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (box,))
        self.query(
            "INSERT INTO dokimasia.profile_scope(mailbox, cutoff, active) VALUES(%s, %s, true) "
            "ON CONFLICT (mailbox) DO UPDATE SET active=true, cutoff=EXCLUDED.cutoff",
            (box, now - timedelta(hours=2)),
        )
        self.query(
            "INSERT INTO dokimasia.profile_behavior_pilot(mailbox, cutoff, active, archive_qualified) "
            "VALUES(%s, %s, true, true)",
            (box, now - timedelta(hours=2)),
        )
        poll_id = self.query(
            "INSERT INTO dokimasia.profile_behavior_poll(mailbox, started_at, ended_at, epoch_at, status, maps) "
            "VALUES(%s, %s, %s, %s, 'complete', '{}') RETURNING poll_id",
            (box, now - timedelta(minutes=5), now - timedelta(minutes=4), now - timedelta(hours=2)),
        )[0][0]

        def _seed_bound_mail(uid: int, category: str, verdict: str, kind: str, weight: int):
            self.query(
                "INSERT INTO dokimasia.mail(mailbox, uidvalidity, uid, from_addr, subject, message_id, first_seen, status, verdict, category, reasons) "
                "VALUES(%s, 100, %s, %s, %s, %s, 1, 'classified', %s, %s, 'koude recruiter met betaalde dienst')",
                (box, uid, f"career.sender{uid}@gmail.com", f"Executive role {uid}", f"<m{uid}@test.example>", verdict, category),
            )
            obs_id = self.query(
                "INSERT INTO dokimasia.profile_delivery(mailbox) VALUES(%s) RETURNING observation_id", (box,)
            )[0][0]
            self.query(
                "INSERT INTO dokimasia.profile_delivery_alias(mailbox, folder, uidvalidity, uid, observation_id) "
                "VALUES(%s, 'INBOX', 100, %s, %s)",
                (box, uid, obs_id),
            )
            snap_id = self.query(
                "INSERT INTO dokimasia.profile_observation(mailbox, observation_id, quality, reason) "
                "VALUES(%s, %s, 'partieel', 'assessed') RETURNING snapshot_id",
                (box, obs_id),
            )[0][0]
            self.query(
                "INSERT INTO dokimasia.profile_behavior_event(mailbox, event_key, poll_id, observation_id, snapshot_id, starts_at, ends_at, kind, reason, weight) "
                "VALUES(%s, %s, %s, %s, %s, %s, %s, %s, 'verified', %s)",
                (box, f"ev-{uid}", poll_id, obs_id, snap_id, now - timedelta(minutes=4), now - timedelta(minutes=3), kind, weight),
            )

        # 1. Bound non-bulk junk_transition -> promoted as scam
        _seed_bound_mail(1, "persoonlijke_benadering", "safe", "junk_transition", -3)
        # 2. Bound flagged archive_kept -> promoted as false_positive
        _seed_bound_mail(2, "persoonlijke_benadering", "review", "archive_kept", 3)
        # 3. Bound safe archive_kept -> NOT promoted (not a false positive)
        _seed_bound_mail(3, "persoonlijke_benadering", "safe", "archive_kept", 3)
        # 4. Newsletter junk_transition -> NOT promoted (bulk category)
        _seed_bound_mail(4, "newsletter", "safe", "junk_transition", -3)
        # 5. Unbound unknown event -> NOT promoted
        self.query(
            "INSERT INTO dokimasia.profile_behavior_event(mailbox, event_key, poll_id, starts_at, ends_at, kind, reason, weight) "
            "VALUES(%s, 'ev-unk', %s, %s, %s, 'unknown', 'target_identity_unbound', 0)",
            (box, poll_id, now - timedelta(minutes=4), now - timedelta(minutes=3)),
        )

        def fake_transport(url, key, payload, timeout):
            return {"model": "BAAI/bge-m3", "data": [{"index": 0, "embedding": [1.0] + [0.0] * 1023}], "usage": {"prompt_tokens": 10}}

        res = tick.learn_once(self.admin, key="test-key", limit=10, transport=fake_transport)
        self.assertEqual(res["behavior_learned"], 2)
        rows = self.query("SELECT label, source_kind FROM dokimasia.tactic_memory ORDER BY label")
        self.assertEqual(rows, [("false_positive", "behavior_promoted"), ("scam", "behavior_promoted")])

        # Idempotent re-run adds 0 duplicates
        res2 = tick.learn_once(self.admin, key="test-key", limit=10, transport=fake_transport)
        self.assertEqual(res2["behavior_learned"], 0)

        # Report summarizes bound transitions cleanly
        rep = rep_mod.build_report(self.admin)
        self.assertTrue(rep["installed"])
        self.assertEqual(rep["mailboxes"][box]["bound_transitions"], 4)
        self.assertFalse(rep["mailboxes"][box]["promotion_ready"])


if __name__ == "__main__":
    unittest.main()
