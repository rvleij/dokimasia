"""Synthetic unit tests for Wave 3 Priority 1C (Decision 2: Strict DMARC enforcement).

Verifies that explicit `dmarc=fail` blocks auto-lowering even when `dkim=pass`
in both `flag_investigation.evaluate_lowering()` and `investigator.verify_evidence_contract()`,
while authenticated local submission remains exempt.
"""
from __future__ import annotations

import unittest

from dokimasia import classify, flag_investigation, investigator, policy


class StrictDmarcEnforcementTests(unittest.TestCase):
    def _base_report(self) -> dict:
        return {
            "first": {"level": 1, "bill": False, "reasons": ["first contact"]},
            "rdap_young": False,
        }

    def test_flag_investigation_blocks_dkim_pass_when_dmarc_fail(self):
        v = classify.Verdict(verdict="safe", confidence=0.95, category="correspondence")
        sig_fail = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "auth": {"spf": "fail", "dkim": "pass", "dmarc": "fail"},
            "facts": {"from_addr": "info@vendor.example", "from_domain": "vendor.example"},
        }
        dec_fail = flag_investigation.evaluate_lowering(
            report=self._base_report(),
            sig=sig_fail,
            verdict=v,
            payment={},
            relation={"in_n": 10, "out_n": 3, "in_junk": 0},
        )
        self.assertEqual(dec_fail.blocked_reason, "sender_auth_unverified")
        self.assertIn("sender_auth_unverified", dec_fail.blocked_reasons)

        # Control: dkim=pass + dmarc=none (no DMARC record published) still passes auth check
        sig_none = dict(sig_fail, auth={"spf": "pass", "dkim": "pass", "dmarc": "none"})
        dec_none = flag_investigation.evaluate_lowering(
            report=self._base_report(),
            sig=sig_none,
            verdict=v,
            payment={},
            relation={"in_n": 10, "out_n": 3, "in_junk": 0},
        )
        self.assertIsNone(dec_none.blocked_reason)

        # Control: authenticated local submission remains exempt
        sig_local = dict(
            sig_fail,
            auth={"spf": "fail", "dkim": "pass", "dmarc": "fail", "local_submission": True},
        )
        dec_local = flag_investigation.evaluate_lowering(
            report=self._base_report(),
            sig=sig_local,
            verdict=v,
            payment={},
            relation={"in_n": 10, "out_n": 3, "in_junk": 0},
        )
        self.assertIsNone(dec_local.blocked_reason)

    def test_investigator_contract_blocks_sent_proof_lowering_when_dmarc_fail(self):
        v = classify.Verdict(verdict="safe", confidence=0.95, category="correspondence")
        inv_safe = {"verdict": "safe", "confidence": 0.96, "pivot_detected": False}
        sent_ev = {"sent_solicitation_proof": True}

        # dkim=pass + dmarc=fail MUST NOT allow Contract 1 soft_clear!
        res_fail = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v,
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": {"spf": "fail", "dkim": "pass", "dmarc": "fail"}},
            payment={},
            inv_result=inv_safe,
            tool_evidence=sent_ev,
        )
        self.assertEqual(res_fail["outcome"], "keep_human")

        # Control: dkim=pass + dmarc=pass clears via Contract 1
        res_pass = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v,
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}},
            payment={},
            inv_result=inv_safe,
            tool_evidence=sent_ev,
        )
        self.assertEqual(res_pass["outcome"], "soft_clear")

        # Control: authenticated local submission still clears via Contract 1
        res_local = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v,
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": {"spf": "fail", "dkim": "pass", "dmarc": "fail", "local_submission": True}},
            payment={},
            inv_result=inv_safe,
            tool_evidence=sent_ev,
        )
        self.assertEqual(res_local["outcome"], "soft_clear")

    def test_imap_context_verify_sent_solicitation_proof_rejects_dmarc_fail(self):
        from dokimasia import imap_context

        thread_msgs = [{
            "direction": "sent",
            "message_id": "<sent-1@example.org>",
            "to_addrs": ["info@vendor.example"],
            "cc_addrs": [],
            "date": "2026-12-01",
        }]
        facts = {"from_addr": "info@vendor.example", "from_domain": "vendor.example"}
        res_fail = imap_context._compute_sent_solicitation_proof(
            thread_msgs,
            ["<sent-1@example.org>"],
            facts,
            auth={"spf": "fail", "dkim": "pass", "dmarc": "fail"},
        )
        self.assertFalse(res_fail["verified"])

        res_pass = imap_context._compute_sent_solicitation_proof(
            thread_msgs,
            ["<sent-1@example.org>"],
            facts,
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        )
        self.assertTrue(res_pass["verified"])


if __name__ == "__main__":
    unittest.main()
