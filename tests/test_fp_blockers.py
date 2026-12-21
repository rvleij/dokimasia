"""Synthetic diagnostics for the two lowering paths. No mailbox, network or live model."""
import unittest
from unittest import mock

from dokimasia import classify, escalation, flag_investigation, investigator, policy, telemetry
from tests.instance_fixture import module_hooks
from tests.test_investigator_unit import _make_cfg


setUpModule, tearDownModule = module_hooks()

AUTH = {"dkim": "pass", "dmarc": "pass"}
PROOF = dict(verified=True, exact_iban_match=True, sender_domain_match=True, auth_dmarc_or_dkim_pass=True,
             iban="NL00TEST0123456789", verified_url="https://example.org/PRIVATE_PROOF")
NO_ROUTES = ["iban_website_unnecessary", "iban_context_unnecessary", "sent_unnecessary",
             "org_baseline_unnecessary", "aged_domain_unnecessary", "ai_lowering_unnecessary",
             "grounded_ai_unnecessary"]


def _contract(**kwargs):
    args = dict(phase1_level=1, phase1_verdict="review", verdict_obj=classify.Verdict(),
                signals={}, payment={}, inv_result={"verdict": "safe", "confidence": 0.96})
    return investigator.verify_evidence_contract(**{**args, **kwargs})


class BlockerTests(unittest.TestCase):
    def test_universal_vetoes_stop_before_any_route(self):
        with mock.patch.object(flag_investigation, "evaluate_lowering") as fallback, \
                mock.patch.object(investigator, "_valid_iban_website_proof") as verify:
            result = _contract(
                phase1_level=2, phase1_verdict="suspicious",
                verdict_obj=classify.Verdict(asks_for={"payment": True}),
                inv_result={"verdict": "safe", "confidence": 0.7, "blocked_reasons": ["PRIVATE_INJECTION"]},
                signals=dict(inspection_incomplete=True, hard=True, hard_hits=["PRIVATE_HIT"], learned_spam=True),
                tool_evidence={"domain_intel": {"example.org": {"rdap_young": True, "ct_young": True}}},
                pub_intel={"matched": True}, payment={"changed": True}, iban_website_proof=PROOF,
            )
        fallback.assert_not_called()
        verify.assert_not_called()
        self.assertEqual((result["reason"], result["target_level"]), ("inspection_incomplete", 2))
        self.assertIsNone(result.get("blocked_reason"))
        self.assertEqual(result["blocked_reasons"], [
            "inspection_incomplete", "elevated_phase1_level", "hard_signal_floor", "rdap_young_domain",
            "ct_young_with_ask", "public_intel_match", "learned_spam_floor", "insufficient_confidence",
            "payment_anchor_changed",
        ])
        self.assertEqual(result["evidence_routes"], NO_ROUTES)
        for verdict in ("review", "suspicious", "error"):
            result = _contract(inv_result={"verdict": verdict, "confidence": 0.96}, signals={"hard": True})
            self.assertEqual(result["blocked_reasons"], [])
            self.assertEqual(result["evidence_routes"], NO_ROUTES)

    def test_identity_vetoes_prevent_website_and_generic_clearance(self):
        result = _contract(
            signals=dict(signal_codes=["personal_domain_lookalike"], facts={"from_domain": "gmail.com"}),
            verdict_obj=classify.Verdict(asks_for=dict(payment=True, paid_service=True, attachment_open=True,
                                                        third_party_referral=True, PRIVATE_ASK=True)),
            payment={"unknown_accounts": [PROOF["iban"]]}, iban_website_proof=PROOF,
        )
        self.assertEqual(result["reason"], "impersonation_guard_blocked")
        self.assertIsNone(result.get("blocked_reason"))
        self.assertEqual(result["blocked_reasons"], [
            "impersonation_guard_blocked", "identity_dmarc_unverified", "identity_domain_shared",
            "payment_requested", "paid_service_requested", "third_party_referral_requested",
            "attachment_open_requested", "unanchored_iban",
        ])
        self.assertEqual(result["evidence_routes"], NO_ROUTES)

    def test_iban_proof_never_falls_through_to_other_routes(self):
        pay = {"unknown_accounts": [PROOF["iban"]]}
        result = _contract(payment=pay, tool_evidence={"sent_solicitation_proof": True})
        self.assertEqual(result["blocked_reasons"], ["unverified_or_changed_iban"])
        self.assertEqual(result["evidence_routes"], ["iban_website_unavailable", "iban_context_unavailable", *NO_ROUTES[2:]])
        result = _contract(
            payment=dict(pay, uncertain=True, attachment_coverage=[{"status": "timeout"}]),
            bill_warning=True, iban_website_proof=dict(PROOF, iban="NL00TEST0987654321"),
            verdict_obj=classify.Verdict(asks_for=dict(credentials=True, payment=True, off_channel=True)),
        )
        self.assertEqual(result["reason"], "unverified_or_changed_iban")
        self.assertEqual(result["blocked_reasons"], [
            "unverified_or_changed_iban", "iban_proof_mismatch", "iban_uncertain",
            "payment_attachment_unreadable", "invoice_anomaly", "credentials_requested", "off_channel_requested",
        ])
        self.assertEqual(result["evidence_routes"], ["iban_website_evaluated", "iban_context_unavailable", *NO_ROUTES[2:]])
        result = _contract(payment=pay, iban_website_proof=PROOF,
                           verdict_obj=classify.Verdict(asks_for={"payment": True}))
        self.assertEqual(result["outcome"], "iban_verified_clear")
        self.assertEqual(result["blocked_reasons"], [])
        self.assertEqual(result["evidence_routes"], ["iban_website_success", *NO_ROUTES[1:]])

    def test_optional_proof_status_is_scoped_to_applicable_sender_and_route(self):
        lookalike = dict(auth=AUTH, facts={"from_domain": "example.org"}, signal_codes=["personal_domain_lookalike"])
        entry = dict(rdap={"status": "ok", "age_days": 600}, dns={"has_dmarc": True, "dmarc_policy": "reject"})
        for intel, expected in (({"example.net": entry}, "unavailable"), ({"example.org": {}}, "evaluated"),
                                ({"example.org": entry}, "success")):
            with self.subTest(expected=expected):
                result = _contract(signals=lookalike, domain_relation={"dom": "example.org", "in_n": 1},
                                   tool_evidence={"domain_intel": intel, "sent_solicitation_detail": {"verified": False}})
                self.assertEqual(result["evidence_routes"], [
                    "iban_website_unnecessary", "iban_context_unnecessary", "sent_evaluated",
                    "org_baseline_evaluated", f"aged_domain_{expected}", "ai_lowering_unnecessary",
                    "grounded_ai_unnecessary",
                ])
                self.assertEqual(result["blocked_reasons"], [] if expected == "success" else ["lookalike_unproven_domain"])

    def test_earlier_success_does_not_report_counterfactual_fallback_vetoes(self):
        with mock.patch.object(flag_investigation, "evaluate_lowering") as fallback:
            sent = _contract(signals={"auth": AUTH}, tool_evidence={"sent_solicitation_proof": True},
                             verdict_obj=classify.Verdict(payment_kind="manual_payment_request", asks_for={"payment": True}))
            org = _contract(signals={"auth": AUTH}, domain_relation={"dom": "example.org", "in_n": 3})
        fallback.assert_not_called()
        self.assertEqual(sent["evidence_routes"], ["iban_website_unnecessary", "iban_context_unnecessary", "sent_success", *NO_ROUTES[3:]])
        self.assertEqual(org["evidence_routes"], [
            "iban_website_unnecessary", "iban_context_unnecessary", "sent_unavailable", "org_baseline_success", *NO_ROUTES[4:],
        ])
        for result in (sent, org, _contract(signals={"auth": AUTH})):
            self.assertEqual(result["outcome"], "soft_clear")
            self.assertEqual(result["blocked_reasons"], [])

    def test_inline_deduplicates_account_and_bill_and_preserves_first_explanation(self):
        verdict = classify.Verdict(bill={"iban": PROOF["iban"]}, category="bill", asks_for={"payment": True})
        args = dict(report={"first": {"level": 1}}, sig={"rspamd_caught": True},
                    payment={"accounts": [{"iban": PROOF["iban"]}], "attachment_coverage": [{"status": "timeout"}]},
                    verdict=verdict, links=["https://example.org/payment"])
        result = flag_investigation.evaluate_lowering(**args)
        self.assertEqual(result.blocked_reasons, [
            "unanchored_iban", "payment_spam_score", "payment_attachment_unreadable", "external_payment_link",
            "payment_request_unknown_sender", "sender_auth_unverified",
        ])
        self.assertEqual(flag_investigation.ai_lowering_allowed(**args), (False, "ongeankerd IBAN aanwezig"))

    def test_diagnostic_failures_leave_the_decision_intact_and_primary_errors_propagate(self):
        args = dict(report={"first": {"level": 1}}, sig={}, payment={},
                    verdict=classify.Verdict(category="bill"), links=["https://example.org/payment"])
        with mock.patch.object(escalation, "_has_external_payment_link", side_effect=ValueError("PRIVATE_ERROR")):
            decision = flag_investigation.evaluate_lowering(**args, bill_warning=True)
            self.assertEqual(decision.blocked_reasons, ["invoice_anomaly"])
            self.assertEqual(decision.explanation, "factuurafwijking aanwezig")
            with self.assertRaises(ValueError):
                flag_investigation.evaluate_lowering(**args)

    def test_telemetry_preserves_primary_code_and_excludes_model_and_mail_text(self):
        verdict = classify.Verdict(asks_for=dict(credentials=True, personal_data=True, off_channel=True, PRIVATE_KEY=True))
        final = dict(action="final", verdict="safe", confidence=0.95, pivot_detected=False,
                     solicitation_verified=False, summary="PRIVATE_SUMMARY", reasoning=["PRIVATE_REASON"], evidence_refs=[])
        with telemetry.capture() as events:
            trace = investigator.run_investigation(
                cfg=_make_cfg(), facts={}, signals={}, auth={}, verdict_obj=verdict,
                decision=policy.Decision(action="flag_only", level=1), transport=mock.Mock(return_value=final),
            )
            allowed, explanation = flag_investigation.ai_lowering_allowed(
                report={"first": {"level": 1}}, sig={}, payment={}, verdict=verdict,
            )
        self.assertFalse(allowed)
        self.assertEqual(explanation, "actief verzoek: credentials, personal_data, off_channel")
        contract, inline = (e for e in events if e["stage"] in ("evidence_contract", "lowering"))
        self.assertEqual((contract["stage"], inline["stage"]), ("evidence_contract", "lowering"))
        self.assertEqual(contract["metrics"]["contract_reason"], "no_deterministic_lowering_contract")
        self.assertEqual(contract["metrics"]["blocked_reason"], "credentials_requested")
        self.assertEqual(inline["metrics"]["blocker"], "credentials_requested")
        self.assertEqual(inline["metrics"]["blocked_reasons"], [
            "credentials_requested", "personal_data_requested", "off_channel_requested", "sender_auth_unverified",
        ])
        for metrics in (contract["metrics"], trace["contract"]):
            self.assertEqual(metrics["blocked_reasons"], [
                "credentials_requested", "personal_data_requested", "off_channel_requested",
                "sender_auth_unverified", "off_channel_sensitive_ask",
            ])
            self.assertIn("ai_lowering_evaluated", metrics["evidence_routes"])
            self.assertIn("grounded_ai_evaluated", metrics["evidence_routes"])
        self.assertIn("ai_lowering_evaluated", inline["metrics"]["evidence_routes"])
        self.assertNotIn("PRIVATE_", str(events))


if __name__ == "__main__":
    unittest.main()
