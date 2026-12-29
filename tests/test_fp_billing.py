"""Model template fields must not turn a newsletter into an invoice."""
from itertools import product
import json
import unittest

from dokimasia import bills, classify, flag_investigation, investigator, investigator_worker, policy

TEMPLATE = dict(payee="", amount="", currency="EUR", invoice_no="", iban="", due_date="YYYY-MM-DD")


class BillingContextTests(unittest.TestCase):
    def test_substantive_and_ambiguous_values_stay_protected(self):
        for raw in (None, {}, TEMPLATE, {"amount": "  "}, {"currency": " EUR "}, {"iban": None}):
            self.assertFalse(bills.has_invoice_data(raw), raw)
        for key, value in (("payee", "Shop"), ("amount", 0), ("invoice_no", 0), ("due_date", "tomorrow"),
                           ("currency", "GBP"), ("iban", "partial"), ("amount", "0.00")):
            self.assertTrue(bills.has_invoice_data(dict(TEMPLATE, **{key: value})))
        for evidence in ({"category": "bill"}, {"asks_for": {"payment": True}},
                         {"payment_kind": "manual_payment_request"}, {"payment_kind": "routine_invoice"}):
            self.assertTrue(bills.is_payment_context(classify.Verdict(bill=TEMPLATE, **evidence)))
        for pay in ({"changed": True}, {"accounts": [{}]}, {"unknown_accounts": ["unknown"]}):
            self.assertTrue(bills.is_payment_context(classify.Verdict(), pay))

    def test_template_equivalence_through_parser_inline_and_queued_investigation(self):
        for dmarc, has_link, bill in product((False, True), (False, True), ({}, TEMPLATE)):
            with self.subTest(dmarc=dmarc, has_link=has_link, bill=bill):
                original = classify.parse_response(json.dumps(dict(
                    verdict="review", confidence=0.9, category="newsletter", bill=bill)), strict=True)
                auth = {"dkim": "pass", "dmarc": "pass" if dmarc else "none"}
                sig = {"auth": auth, "floor": "review", "facts": {"from_domain": "example.org"}}
                decision = policy.decide(original, sig)
                links = [{"href": "https://pay.example.net/payment"}] if has_link else []
                report = flag_investigation.dossier(decision, sig)
                self.assertTrue(flag_investigation.evaluate_lowering(
                    report=report, sig=sig, verdict=original, payment={}, links=links).allowed)
                job = investigator_worker.build_job_payload(
                    facts=sig["facts"], auth=auth, signals=sig, verdict=original,
                    decision=decision, links=links)
                verdict = investigator_worker._rehydrate_verdict(job["verdict"])
                result = investigator.verify_evidence_contract(
                    phase1_level=decision.level, phase1_verdict=verdict.verdict, signals=job["signals"],
                    verdict_obj=verdict, payment=job["payment"], links=job["links"],
                    inv_result=dict(verdict="safe", confidence=0.99))
                self.assertEqual(result["outcome"], "soft_clear")
                self.assertEqual(verdict.bill, bill)

    def test_payment_and_hard_floors_still_apply(self):
        for kwargs, expected in (
                ({"category": "bill"}, "sender_auth_unverified"),
                ({"payment_kind": "manual_payment_request"}, "manual_payment_request"),
                ({"asks_for": {"payment": True}}, "payment_request"),
                ({"bill": {"amount": "0"}}, "sender_auth_unverified")):
            v = classify.Verdict(**{"bill": TEMPLATE, **kwargs})
            sig = {"auth": {"dkim": "pass"}}
            result = flag_investigation.evaluate_lowering(
                report={"first": {"level": 1}}, sig=sig, verdict=v, payment={})
            self.assertEqual(result.blocked_reason, expected)

    def test_autopay_or_prepaid_passive_notification_vs_adversarial_pivots(self):
        # 1. Pure autopay/prepaid notification (no bill category, no payment ask, placeholder bill, no IBAN)
        passive_v = classify.Verdict(
            verdict="safe",
            confidence=0.92,
            category="notification",
            payment_kind="autopay_or_prepaid",
            asks_for={"payment": False, "credentials": False, "personal_data": False, "off_channel": False},
            bill=TEMPLATE,
        )
        self.assertFalse(bills.is_payment_context(passive_v, {}))

        # 2. Paired active/adversarial variants with autopay_or_prepaid MUST still return is_payment_context()==True
        for label, v_kw, pay in (
            ("bill_category", {"category": "bill", "payment_kind": "autopay_or_prepaid", "bill": TEMPLATE}, {}),
            ("asks_payment", {"category": "notification", "payment_kind": "autopay_or_prepaid", "asks_for": {"payment": True}, "bill": TEMPLATE}, {}),
            ("has_bill_amount", {"category": "notification", "payment_kind": "autopay_or_prepaid", "bill": dict(TEMPLATE, amount="12.00")}, {}),
            ("has_iban", {"category": "notification", "payment_kind": "autopay_or_prepaid", "bill": TEMPLATE}, {"accounts": [{"iban": "NL91ABNA0417164300"}]}),
            ("manual_payment_request", {"category": "notification", "payment_kind": "manual_payment_request", "bill": TEMPLATE}, {}),
            ("routine_invoice", {"category": "notification", "payment_kind": "routine_invoice", "bill": TEMPLATE}, {}),
            ("unknown_payment_kind", {"category": "notification", "payment_kind": "wire_surprise", "bill": TEMPLATE}, {}),
        ):
            with self.subTest(active_case=label):
                self.assertTrue(bills.is_payment_context(classify.Verdict(**v_kw), pay))

        # 3. Stage-2 verify_evidence_contract: benign autopay notification with soft brand_mismatch (non-freemail)
        # must NOT emit payment_request or brand_mismatch_risk and clears cleanly with grounded history.
        base_sig = {
            "floor": "review",
            "hard": False,
            "signal_codes": ["brand_mismatch"],
            "auth": {"dkim": "pass", "dmarc": "pass", "spf": "pass", "stamped": True},
            "facts": {"from_domain": "renewal.service.test", "registrable_domain": "service.test", "freemail": False},
        }
        grounding = {
            "sender_history": [{"uid": 1, "verdict": "safe"}, {"uid": 2, "verdict": "safe"}],
            "domain_intel": {
                "service.test": {
                    "rdap": {"status": "ok", "age_days": 1500},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True},
                },
            },
        }
        benign_res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=base_sig,
            verdict_obj=passive_v,
            payment={},
            links=[],
            tool_evidence=grounding,
            inv_result={"verdict": "safe", "confidence": 0.92, "evidence_refs": ["auth:dmarc=pass", "brand_mismatch"]},
        )
        self.assertEqual(benign_res["outcome"], "soft_clear")
        self.assertNotIn("payment_request", benign_res["blocked_reasons"])
        self.assertNotIn("brand_mismatch_risk", benign_res["blocked_reasons"])

        # 4. Paired adversarial pivots on the same autopay notification MUST remain blocked (keep_human).
        adversarial_cases = (
            ("freemail_sender", {**base_sig, "facts": {"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True}}, passive_v, "brand_mismatch_risk"),
            ("credential_ask", base_sig, classify.Verdict(verdict="review", category="notification", payment_kind="autopay_or_prepaid", asks_for={"credentials": True}, bill=TEMPLATE), "brand_mismatch_risk"),
            ("payment_ask", base_sig, classify.Verdict(verdict="review", category="notification", payment_kind="autopay_or_prepaid", asks_for={"payment": True}, bill=TEMPLATE), "payment_request"),
            ("dmarc_fail", {**base_sig, "auth": {"dkim": "fail", "dmarc": "fail", "spf": "fail", "stamped": True}}, passive_v, "dmarc_failed"),
        )
        for label, sig_case, v_case, expected_blocker in adversarial_cases:
            with self.subTest(adversarial_case=label):
                adv_res = investigator.verify_evidence_contract(
                    phase1_level=1,
                    phase1_verdict="review",
                    signals=sig_case,
                    verdict_obj=v_case,
                    payment={},
                    links=[],
                    tool_evidence=grounding,
                    inv_result={"verdict": "safe", "confidence": 0.92, "evidence_refs": ["brand_mismatch"]},
                )
                self.assertEqual(adv_res["outcome"], "keep_human")
                self.assertIn(expected_blocker, adv_res["blocked_reasons"])
