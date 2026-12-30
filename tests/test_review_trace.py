"""Synthetic reviewer decisions and single-writer effects, with and without diagnostics."""
from dataclasses import replace
from email.message import EmailMessage
from types import SimpleNamespace
import unittest
from unittest import mock

from dokimasia import classify, flag_investigation, investigator, policy, review_trace, telemetry
from dokimasia import investigator_worker as worker
from tests.instance_fixture import module_hooks
from tests.test_investigator_unit import _make_cfg


setUpModule, tearDownModule = module_hooks()


def records(events, name):
    return [dict(e["metrics"], outcome=e["outcome"]) for e in events if e["metrics"].get("name") == name]


class ReviewTraceTests(unittest.TestCase):
    def parity(self, call):
        expected = call()
        with telemetry.capture() as events:
            actual = call()
        self.assertEqual(expected, actual)
        self.assertNotIn("PRIVATE_", str(events))
        return actual, events

    def test_gate_records_negatives_trust_and_early_exit_without_exposing_ask_suffixes(self):
        verdict = classify.Verdict(verdict="safe", confidence=0.85, asks_for={"credentials": True})
        args = dict(verdict=verdict, signals={"facts": {"abused_saas_hosts": ["PRIVATE_HOST"]}},
                    decision=policy.Decision(action="none", level=0),
                    identity_ctx={"maturity_tier": "fresh_two_way"}, human_trusted=True,
                    thread_pivot={"known_thread": True, "cc_drop": False})
        gate, events = self.parity(lambda: investigator.evaluate_doubt_gate(**args))
        self.assertFalse(gate["investigate"])
        self.assertEqual([e["metrics"]["name"] for e in events], ["gate_high_risk", *review_trace.SOFT_GATES])
        self.assertEqual(records(events, "gate_cc_drop")[0]["outcome"], "no_match")
        self.assertEqual(records(events, "gate_style_drift")[0]["outcome"], "insufficient_evidence")
        self.assertEqual(records(events, "gate_low_confidence")[0]["met"], False)
        for name in ("gate_sparse_mature_ask", "gate_saas_novelty", "gate_non_mature_ask"):
            check, = records(events, name)
            self.assertEqual((check["outcome"], check["reason"]), ("suppressed", "human_trusted"))

        args.update(style_sample_n=5)
        gate, events = self.parity(lambda: investigator.evaluate_doubt_gate(**args))
        self.assertEqual(gate["reasons"], ["sender_first_time_sensitive_ask:credentials"])
        self.assertEqual(records(events, "gate_first_sensitive_ask")[0]["baseline"], "established")

        args.update(signals={"bulk": True, "auth": {"dmarc": "pass"}}, verdict=replace(verdict, confidence=0.5))
        gate, events = self.parity(lambda: investigator.evaluate_doubt_gate(**args))
        self.assertFalse(gate["investigate"])
        self.assertEqual(records(events, "gate_low_confidence")[0]["reason"], "bulk")
        self.assertEqual(records(events, "gate_first_sensitive_ask")[0]["outcome"], "suppressed")

        args.update(signals={"hard": True}, mailbox_surprise={"high_surprise": True, "surprise_asks": ["PRIVATE_ASK"]})
        gate, events = self.parity(lambda: investigator.evaluate_doubt_gate(**args))
        self.assertTrue(gate["investigate"])
        self.assertFalse(gate["hold_alert"])
        self.assertEqual(events[0]["outcome"], "triggered")
        self.assertEqual([(e["outcome"], e["metrics"]["reason"]) for e in events[1:]],
                         [("skipped", "already_decided")] * len(review_trace.SOFT_GATES))

    def test_confidence_thresholds_and_early_veto(self):
        for verdict, conf, changed, reason, target in (
            ("phishing", 0.749, False, "low_confidence_upgrade_ignored", 1),
            ("phishing", 0.75, False, "investigator_upgrade", 3),
            ("safe", 0.849, False, "insufficient_confidence", 1),
            ("safe", 0.85, False, "sent_solicitation_proof", 0),
            ("safe", 0.99, True, "payment_anchor_changed", 1),
        ):
            with self.subTest(reason=reason):
                result, events = self.parity(lambda: investigator.verify_evidence_contract(
                    phase1_level=1, phase1_verdict="review", verdict_obj=classify.Verdict(),
                    signals={"auth": {"dkim": "pass"}}, payment={"changed": changed},
                    tool_evidence={"sent_solicitation_proof": True},
                    inv_result={"verdict": verdict, "confidence": conf, "evidence_refs": ["PRIVATE_PROOF"]},
                ))
                self.assertEqual(result["target_level"], target)
                transition, = records(events, "investigator_decision")
                self.assertEqual((transition["reason"], transition["before"], transition["after"]), (reason, 1, target))
                self.assertEqual(transition["action"], result["target_action"])
                compare, = [e["metrics"] for e in events if "threshold" in e["metrics"]]
                self.assertEqual(compare["threshold"], 0.75 if verdict == "phishing" else 0.85)
                self.assertEqual(compare["met"], conf >= compare["threshold"])
                if changed:
                    self.assertFalse(records(events, "lowering_proof"))

    def test_retries_then_blocked_and_allowed_review_preserve_model_calls(self):
        for ask, expected in ((True, "keep_human"), (False, "soft_clear")):
            def run():
                transport = mock.Mock(side_effect=[
                    {"choices": [{"finish_reason": "length"}]},
                    {"content": "PRIVATE_MALFORMED", "model": "PRIVATE_MODEL"},
                    dict(action="final", verdict="safe", confidence=0.95, pivot_detected=False,
                         solicitation_verified=False, summary="PRIVATE_SUMMARY", reasoning=["PRIVATE_REASON"],
                         evidence_refs=[], model="gpt-4o-mini-2024-07-18"),
                ])
                result = investigator.run_investigation(
                    cfg=_make_cfg(max_steps=3), facts={}, signals={"auth": {"dkim": "pass"}}, auth={},
                    verdict_obj=classify.Verdict(verdict="review", asks_for={"credentials": ask}),
                    decision=policy.Decision(action="flag_only", level=1), transport=transport,
                )
                self.assertEqual(transport.call_count, 3)
                return result["contract"]

            contract, events = self.parity(run)
            self.assertEqual(contract["outcome"], expected)
            self.assertEqual([e["reason"] for e in records(events, "investigation_retry")],
                             ["truncated", "malformed_json"])
            self.assertEqual([e["metrics"]["model"] for e in events if e["stage"] == "decision_context"
                              and e["metrics"].get("role") == "investigator"],
                             ["unknown", "unknown", "gpt-4o-mini-2024-07-18"])
            decision, = records(events, "investigator_decision")
            self.assertEqual(decision["after"], int(ask))
            self.assertEqual(decision["reason"], "credentials_requested" if ask else "ai_lowering_allowed")
            sent, = [r for r in records(events, "lowering_proof") if r["reason"] == "sent_solicitation_proof"]
            self.assertEqual(sent["outcome"], "insufficient_evidence")
            credential, = [r for r in records(events, "lowering_guard") if r["reason"] == "credentials_requested"]
            self.assertEqual(credential["outcome"], "triggered" if ask else "no_match")

    def test_unavailable_recorder_cannot_authorize_an_unsafe_reduction(self):
        with mock.patch("dokimasia.trace_schema.clean", side_effect=ValueError("PRIVATE_ERROR")), \
                mock.patch.object(telemetry, "_drops", 0), self.assertLogs("dokimasia.telemetry") as log, \
                telemetry.capture() as events:
            result = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", verdict_obj=classify.Verdict(),
                signals={"auth": {"dkim": "pass"}}, payment={"changed": True},
                tool_evidence={"sent_solicitation_proof": True},
                inv_result={"verdict": "safe", "confidence": 1.0},
            )
        self.assertEqual((result["reason"], result["target_level"]), ("payment_anchor_changed", 1))
        self.assertFalse(events)
        self.assertNotIn("PRIVATE_", str(log.output))

    def test_second_opinion_recommendation_is_separate_from_effect(self):
        msg = EmailMessage()
        msg.set_content("PRIVATE_MESSAGE")
        for verdict, confidence, ask, reason in (
            ("legitiem", 0.85, True, "no_deterministic_lowering_contract"),
            ("legitiem", 0.85, False, "opinion_clear"),
            ("verdacht", 0.80, False, "opinion_escalate"),
            ("verdacht", 0.79, False, "low_confidence"),
        ):
            def run():
                reviewer = mock.Mock(return_value=dict(verdict=verdict, confidence=confidence, summary="PRIVATE_TEXT"))
                report, proof = flag_investigation.investigate(
                    SimpleNamespace(shape_link_history=lambda *_: set()), uid=1, validity=2, msg=msg,
                    facts={"from_addr": "PRIVATE_FROM", "from_domain": "sender.example.org"},
                    sig={"floor": "review", "auth": {"dkim": "pass"}},
                    decision=policy.Decision(action="flag_only", level=1),
                    verdict=classify.Verdict(asks_for={"credentials": ask}), relation={}, payment={}, vt=[],
                    message_id="PRIVATE_ID", attachments=[], verify_floor=lambda: False,
                    authserv="mx.example.org", own_domain="example.net", allow_dns=False, ai_reviewer=reviewer,
                )
                reviewer.assert_called_once()
                return bool(proof), bool(report.get("ai_escalated"))

            result, events = self.parity(run)
            self.assertEqual(result, (reason == "opinion_clear", reason == "opinion_escalate"))
            self.assertEqual(records(events, "opinion_recommendation")[0]["reason"], reason)
            self.assertFalse(records(events, "investigation_effect"))

    def test_failed_outbox_copy_records_only_the_verified_flag(self):
        cfg = _make_cfg()
        cfg = replace(cfg, actions=replace(cfg.actions, mode="move"))
        row = dict(outbox_id=3, uidvalidity=11, uid=101, message_id="PRIVATE_ID", outcome="upgrade",
                   target_level=3, target_action="move_review", phase1_level=2, hold_alert=False)

        def run():
            box = mock.Mock()
            box.select.return_value = 11
            box.copy_to.return_value = False
            with mock.patch.object(worker, "_profile_imap_blocked_reason", return_value=None), \
                    mock.patch.object(worker, "_peek_inbox_state", return_value={"message_id": "PRIVATE_ID"}), \
                    mock.patch.object(worker, "_apply_flag_condstore", return_value="accepted") as flag:
                result = worker._apply_outbox_row(SimpleNamespace(db=mock.MagicMock()), cfg, box,
                                                  "PRIVATE_MAILBOX", row, "PRIVATE_FOLDER", {})
            flag.assert_called_once()
            box.copy_to.assert_called_once()
            box.safe_expunge.assert_not_called()
            return result

        result, events = self.parity(run)
        self.assertEqual(result["status"], "uncertain")
        self.assertEqual(records(events, "investigation_outbox")[0]["action"], "move_review")
        effect, = records(events, "investigation_effect")
        self.assertEqual((effect["action"], effect["reason"]), ("flag_only", "copy_unverified_flagged_only"))
