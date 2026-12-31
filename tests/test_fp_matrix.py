"""Frozen v2026.12.9 safe-investigation outcomes, targets and primary reasons."""

import unittest
from itertools import product

from dokimasia import classify, investigator


def expected(level, confidence, auth, kind, sent, org, link):
    if level >= 2:
        return "keep_human", level, "elevated_phase1_level"
    if confidence < .85:
        return "keep_human", level, "insufficient_confidence"
    if (
        auth
        and sent
        and kind not in {"off_channel", "credentials", "personal_data"}
        and not (link and kind in {"payment", "bill", "manual"})
    ):
        return "soft_clear", 0, "sent_solicitation_proof"
    if kind in {"routine", "paid_service"} and auth:
        if org and "dmarc" in auth:
            return "soft_clear", 0, "org_baseline_corroboration"
        return "soft_clear", 0, "ai_lowering_allowed"
    if kind == "bill" and org and len(auth) == 2 and not link:
        return "soft_clear", 0, "ai_lowering_allowed"
    # Option B + v26 PR 1 Contract 4 (grounded_ai_clear): routine/paid_service clear;
    # personal_data and off_channel require verified Sent solicitation (or two-way history)
    # and zero reply-redirect / pivot risk.
    if kind in {"routine", "paid_service"}:
        return "soft_clear", 0, "grounded_ai_clear"
    if kind in {"personal_data", "off_channel"} and sent:
        return "soft_clear", 0, "grounded_ai_clear"
    if kind in {"bill", "manual"} and len(auth) == 2 and not link:
        return "soft_clear", 0, "grounded_ai_clear"
    return "keep_human", level, "no_deterministic_lowering_contract"


class ContractMatrix(unittest.TestCase):
    def test_safe_matrix(self):
        toggle = (False, True)
        kinds = ("routine", "payment", "bill", "manual", "off_channel", "credentials",
                 "personal_data", "paid_service")
        states = ({}, {"dkim": "pass"}, {"dmarc": "pass"}, {"dkim": "pass", "dmarc": "pass"})
        cases = product((1, 2, 3), (.84, .85, .99), states, kinds, toggle, toggle, toggle)
        for count, case in enumerate(cases, 1):
            level, confidence, auth, kind, sent, org, link = case
            invoice = kind in ("bill", "manual")
            verdict = classify.Verdict(
                verdict="review", confidence=.9, category="bill" if invoice else "correspondence",
                payment_kind="manual_payment_request" if kind == "manual" else "none",
                asks_for={} if kind == "routine" else {"payment" if invoice else kind: True},
            )
            result = investigator.verify_evidence_contract(
                phase1_level=level, phase1_verdict=verdict.verdict, verdict_obj=verdict,
                signals={"auth": auth, "facts": {"from_domain": "example.org"}}, payment={},
                inv_result={"verdict": "safe", "confidence": confidence},
                tool_evidence={"sent_solicitation_proof": sent},
                domain_relation={"dom": "example.org", "in_n": 5, "in_junk": 0} if org else None,
                links=[{"href": "https://pay.example.net/payment"}] if link else [],
            )
            actual = (result["outcome"], result["target_level"], result["reason"])
            self.assertEqual(actual, expected(*case), case)
        self.assertEqual(count, 2304)
