"""Wave 1 / W1.4: Rank 2 Phase B classifier bridge (verified fresh v2 claims into relation_block)."""
from datetime import datetime, timedelta, timezone
import unittest

from dokimasia import baseline, classify


class Rank2PhaseBBridgeTests(unittest.TestCase):
    def setUp(self):
        self.now = datetime(2026, 11, 25, 18, 0, tzinfo=timezone.utc)
        self.fresh_iso = (self.now - timedelta(minutes=15)).isoformat()
        self.stale_iso = (self.now - timedelta(hours=3)).isoformat()
        self.claims = {
            "shapes_top": {
                "status": "actueel", "as_of": self.fresh_iso,
                "value": [{"vorm": "invoice|a1l0|att|in", "aantal": 12},
                          {"vorm": "notification|a0l0|txt|in", "aantal": 4}],
            },
            "reply_rate": {
                "status": "actueel", "as_of": self.fresh_iso,
                "value": {"aantal": 8, "basis": 10, "percentage": 80.0},
            },
            "reply_latency_h": {
                "status": "actueel", "as_of": self.fresh_iso,
                "value": {"uren": 2.5, "paren": 8},
            },
            "initiations": {
                "status": "actueel", "as_of": self.fresh_iso,
                "value": {"aantal": 3, "basis": 10},
            },
        }

    def test_extract_v2_claims_respects_switches_freshness_and_status(self):
        scope_all = {"collect": True, "shapes": True, "replies": True, "starts": True}
        v2 = baseline.extract_v2_claims(scope_all, self.claims, self.now)
        self.assertEqual(v2["shapes_top"], [("invoice|a1l0|att|in", 12), ("notification|a0l0|txt|in", 4)])
        self.assertEqual(v2["reply_rate"]["percentage"], 80.0)
        self.assertEqual(v2["reply_latency_h"]["uren"], 2.5)
        self.assertEqual(v2["initiations"]["aantal"], 3)

        # Disabled switches must suppress corresponding claims
        scope_shapes_only = {"collect": True, "shapes": True, "replies": False, "starts": False}
        v2_only = baseline.extract_v2_claims(scope_shapes_only, self.claims, self.now)
        self.assertEqual(set(v2_only), {"shapes_top"})

        # collect=False suppresses everything
        self.assertEqual(baseline.extract_v2_claims({"collect": False, "shapes": True}, self.claims, self.now), {})

        # Stale claims (>2h) are dropped
        stale_claims = {k: dict(v, as_of=self.stale_iso) for k, v in self.claims.items()}
        self.assertEqual(baseline.extract_v2_claims(scope_all, stale_claims, self.now), {})

    def test_relation_block_renders_v2_claims_within_budget_and_falls_back_cleanly(self):
        counts = {"status": "actueel", "in_n": 16, "out_n": 8, "as_of": self.fresh_iso}
        v2 = baseline.extract_v2_claims(
            {"collect": True, "shapes": True, "replies": True, "starts": True},
            self.claims, self.now,
        )
        block = classify.relation_block({"counts": counts, "v2_claims": v2})
        self.assertIn("Kopvormen (v2): invoice (12x), notification (4x)", block)
        self.assertIn("Gedrag (v2): antwoord 80.0% (8/10), mediaan 2.5u, starts 3/10", block)
        self.assertTrue(block.rstrip("\n").endswith("Een relatie is context, geen vrijspraak."))
        self.assertLessEqual(len(block), 320)

        block_nl = classify.relation_block({"counts": counts, "v2_claims": v2}, lang="nl")
        self.assertIn("Kopvormen (v2): factuur (12x), melding/notificatie (4x)", block_nl)
        block_de = classify.relation_block({"counts": counts, "v2_claims": v2}, lang="de")
        self.assertIn("Kopvormen (v2): Rechnung (12x), Benachrichtigung (4x)", block_de)

        # Without v2_claims, exact legacy counts guardrail remains
        plain = classify.relation_block({"counts": counts})
        self.assertNotIn("Kopvormen (v2)", plain)
        self.assertIn("Alleen verkeerscontext", plain)


if __name__ == "__main__":
    unittest.main()
