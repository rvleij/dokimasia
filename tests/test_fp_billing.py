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
