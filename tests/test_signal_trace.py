"""Rule diagnostics are evidence of the original evaluation, never a second scan."""

from email.message import EmailMessage
import json
import unittest
from unittest.mock import patch

from dokimasia import bills, decision_trace, signals, telemetry


def message():
    msg = EmailMessage()
    msg["From"] = "Sentinel Sender <sentinel@vendor.example>"
    msg["Authentication-Results"] = "mail.example.com; dmarc=pass; spf=pass; dkim=pass"
    msg["Subject"] = "Sentinel subject"
    msg.set_content("Sentinel body")
    return msg


def payment(current, prior):
    return bills.payment_deviation(
        [{"iban": current, "quoted": False}] if current else [],
        [{"iban": prior}] if prior else [], mailbox="sentinel", from_addr="sentinel",
        message_id="sentinel")


def checks(events, name):
    return [(e["outcome"], e["metrics"]["reason"]) for e in events
            if e["stage"] == "check" and e["metrics"]["name"] == name]


class SignalTraceTest(unittest.TestCase):
    def evaluate(self, msg=None, **inputs):
        msg = msg or message()
        plain = signals.rule_signals(msg, **inputs)
        with telemetry.capture() as events:
            recorded = signals.rule_signals(msg, **inputs)
        self.assertEqual(plain, recorded)
        self.assertNotIn("sentinel", json.dumps(events).lower())
        return recorded, events

    def test_matched_and_changed_account_after_same_established_history(self):
        for count in (1, 2, 4):
            result, events = self.evaluate(
                relation={"in_n": count, "out_n": count}, payment=payment("sentinel1", "sentinel1"),
                thread_pivot={"known_thread": True, "participant_shift": False})
            self.assertEqual(result["floor"], "safe")
            self.assertEqual(checks(events, "payment_iban_changed"), [("no_match", "comparison_matched")])
            self.assertEqual(checks(events, "thread_participant_shift"), [("no_match", "criteria_not_met")])
            self.assertFalse(any(e["stage"] == "decision_transition" for e in events))
        for account, floor in (("sentinel1", "safe"), ("sentinel2", "review")):
            result, events = self.evaluate(
                relation={"in_n": 5, "out_n": 5}, payment=payment(account, "sentinel1"))
            self.assertEqual(result["floor"], floor)
            self.assertEqual(checks(events, "dmarc_fail"), [("no_match", "auth_passed")])
            if floor == "review":
                self.assertEqual(checks(events, "payment_iban_changed"), [("triggered", "raised_floor")])

    def test_missing_evidence_and_unavailable_comparison(self):
        for data, expected in (
                (None, ("skipped", "input_unavailable")),
                (payment(None, "sentinel1"), ("insufficient_evidence", "account_missing")),
                (payment("sentinel1", None), ("insufficient_evidence", "baseline_missing"))):
            result, events = self.evaluate(payment=data, use_rspamd=False, thread_pivot={"known_thread": False},
                                           attachment_findings={"ocr_timed_out": True})
            self.assertEqual(result["floor"], "safe")
            self.assertEqual(checks(events, "payment_iban_changed"), [expected])
            self.assertEqual(checks(events, "thread_changes"), [("insufficient_evidence", "baseline_missing")])
            self.assertEqual(checks(events, "rspamd_threshold"), [("skipped", "disabled")])
            self.assertEqual(checks(events, "ocr_link_host"), [("insufficient_evidence", "inspection_incomplete")])

    def test_decisive_changes_and_supporting_hits_follow_rule_order(self):
        result, events = self.evaluate(
            thread_level=1, payment=payment("sentinel2", "sentinel1"),
            hidden_content={"prompt_injection": True, "reasons": ["sentinel"]},
            thread_pivot={"participant_shift": True, "shift_detail": "sentinel"},
            attachment_findings={"active_content": [{"kind": "sentinel"}]})
        self.assertTrue(result["hard"])
        self.assertEqual(result["floor"], "suspicious")
        transitions = []
        for i, e in enumerate(events):
            if e["stage"] == "decision_transition":
                m = e["metrics"]
                self.assertEqual(m["name"], "rule_floor")
                self.assertEqual(events[i - 1]["metrics"]["name"], m["reason"])
                self.assertEqual(events[i - 1]["metrics"]["reason"], "raised_floor")
                transitions.append((m["reason"], m["before"], m["after"], m["hard"]))
        self.assertEqual(transitions, [
            ("thread_previously_flagged", 0, 1, False), ("prompt_injection_suspected", 1, 2, True)])
        for name in ("payment_iban_changed", "thread_participant_shift", "weaponized_attachment_active_content"):
            self.assertEqual(checks(events, name), [("triggered", "supporting_signal")])

    def test_threshold_coverage_and_external_reputation(self):
        msg = message()
        msg.replace_header("Authentication-Results", "mail.example.com; dmarc=fail")
        msg["X-Spamd-Result"] = "default: False [8.00 / 15.00]"
        _, events = self.evaluate(
            msg, brand_domains=("vendor.example",), use_rspamd=True, rspamd_threshold=8.0,
            virustotal=[{"status": "timeout"}, {"status": "unknown"}, {"status": "ok", "malicious": 0},
                        {"status": "ok", "host": "sentinel.example", "malicious": 1, "total": 70}])
        self.assertEqual(checks(events, "brand_dmarc_fail"), [("suppressed", "rspamd_covered")])
        threshold = next(e["metrics"] for e in events if e["metrics"]["name"] == "rspamd_threshold")
        self.assertEqual([threshold[k] for k in ("spam_score", "comparison", "spam_threshold", "met")],
                         [8.0, "ge", 8.0, True])
        self.assertEqual(checks(events, "virustotal_malicious"), [
            ("error", "lookup_unavailable"), ("insufficient_evidence", "lookup_unavailable"),
            ("no_match", "no_detections"), ("insufficient_evidence", "below_threshold")])

    def test_contact_and_attachment_exceptions_do_not_exempt_other_rules(self):
        context = {"maturity_tier": "mature_two_way",
                   "display_name_collisions": [{"registrable_domain": "sentinel.example"}]}
        result, events = self.evaluate(
            identity_ctx=context, attachment_findings={"ocr_used": True, "ocr_text_excerpt": "sentinel"},
            thread_pivot={"known_thread": True, "cc_drop": True, "dropped_cc": ["sentinel"]})
        self.assertEqual(result["floor"], "review")
        self.assertEqual(checks(events, "personal_display_impersonation"), [("suppressed", "mature_known_sender")])
        self.assertEqual(checks(events, "ocr_link_host"), [("no_match", "no_external_hosts")])
        self.assertEqual(checks(events, "thread_cc_drop"), [("triggered", "raised_floor")])
        self.assertFalse(checks(events, "thread_participant_shift"))  # no comparison was supplied
        self.assertEqual(checks(events, "attachment_external_link"), [("skipped", "input_unavailable")])

    def test_repeated_evaluations_preserve_distinct_inputs_without_rescanning(self):
        msg = message()
        with telemetry.capture() as events, patch.object(signals, "risky_attachments",
                                                         wraps=signals.risky_attachments) as scan:
            for purpose, count, benign in (("initial", 1, False), ("post_model", 4, False),
                                            ("alternative", 4, True)):
                with decision_trace.evaluation(purpose):
                    signals.rule_signals(msg, relation={"in_n": count},
                                         dev=["nieuwe_vorm", "sentinel"], benign_shape=benign)
            self.assertEqual(scan.call_count, 3)
        relevant = [e["metrics"] for e in events if e["metrics"]["name"] == "sender_deviation"]
        self.assertEqual([(m["purpose"], m["reason"]) for m in relevant], [
            ("initial", "baseline_insufficient"), ("post_model", "raised_floor"),
            ("alternative", "benign_shape")])
        self.assertTrue(all(m["signals"] == ["nieuwe_vorm"] for m in relevant))
        self.assertNotIn("sentinel", json.dumps(events).lower())
