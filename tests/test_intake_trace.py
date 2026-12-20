"""Intake records should describe the actual branch, including abandoned alternatives."""
from dataclasses import replace
from email import policy
from email.parser import BytesParser
from functools import partial
import json
from threading import Event
import unittest
from unittest.mock import patch

from dokimasia import attachment_text, classify, conversation, flag_investigation, investigator_worker
from dokimasia import main, rdap, review_feedback, telemetry, virustotal
from dokimasia.store import Store
from tests._fake_store import Store as OfflineStore
from tests.gap_fixtures import FrozenBaseline, NEW_IBAN, OLD_IBAN, SENDER, config, invoice, run
from tests.test_decisions_pg import DecisionFixture, SOCKET, reset_dokimasia_data
from tests.test_shape_risk import message, model
from tests.test_skip_review import AUTHENTIC, build, cfg as bypass_config


def observations(events, name):
    return [dict(e["metrics"], outcome=e["outcome"]) for e in events if e["metrics"].get("name") == name]


def last(events, name):
    return observations(events, name)[-1]


def relation(**overrides):
    return FrozenBaseline(dict({"in_n": 3, "out_n": 0, "kind": "nieuwsbrief", "dev_kinds": ["nieuwe_vorm"],
                                "shapes_top": [("nieuwsbrief/marketing|a0l0|txt|in", 2)]}, **overrides))


class IntakeTraceTests(unittest.TestCase):
    def setUp(self):
        self.store = OfflineStore()
        self.addCleanup(self.store.close)
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.extract = self.enterContext(patch.object(attachment_text, "inspect_attachments",
                                                       return_value=([], [], [], {})))

    def test_authentication_bypass_skips_checks_without_a_safe_classification(self):
        with telemetry.capture() as events:
            result = run(self.store, bypass_config(), build("ops@example.com", AUTHENTIC))
        self.assertEqual(result["modelcalls"], 0)
        self.extract.assert_not_called()
        for name in ("payment_anchor", "model_validation"):
            self.assertEqual(last(events, name)["outcome"], "skipped")
        self.assertEqual(last(events, "review_selection")["reason"], "authenticated_bypass")
        self.assertNotIn("level", last(events, "assessment"))
        self.assertNotIn("ops@example.com", json.dumps(events))

    def test_missing_ocr_input_does_not_assert_a_completed_comparison(self):
        self.store.mailbox = config().imap.mailbox
        self.store.verify_payment_anchor(SENDER, OLD_IBAN, verified_by="PRIVATE", source_message_id="<test>")
        self.extract.return_value = ([], [{"status": "timeout"}], [], {"ocr_timed_out": True})
        with telemetry.capture() as events, self.assertLogs("dokimasia") as logs:
            result = run(self.store, config(), invoice("", extra="PRIVATE"))
        self.assertEqual(result["modelcalls"], 1)
        self.extract.assert_called_once()
        self.assertEqual(last(events, "ocr_coverage")["reason"], "ocr_not_reported")
        self.assertEqual(last(events, "attachment_coverage")["outcome"], "error")
        anchor = last(events, "payment_anchor")
        self.assertEqual((anchor["reason"], anchor["baseline"]), ("account_missing", "established"))
        self.assertNotIn("PRIVATE", json.dumps(events))
        self.assertNotIn("PRIVATE", str(logs.output))

    def test_changed_anchor_outranks_trust_and_model(self):
        self.store.mailbox = config().imap.mailbox
        self.store.verify_payment_anchor(SENDER, OLD_IBAN, verified_by="PRIVATE", source_message_id="<test>")
        baseline = relation(kind="vertrouwd", kind_source="human")
        self.extract.return_value = ([], [{"status": "ok"}], [], {"ocr_used": True, "ocr_text_excerpt": "PRIVATE"})
        with telemetry.capture() as events:
            result = run(self.store, config(), invoice(NEW_IBAN), baseline=baseline)
        self.assertEqual(len(baseline.calls), 1)
        self.assertEqual(last(events, "ocr_coverage")["reason"], "ocr_text_found")
        self.assertEqual(last(events, "payment_anchor")["baseline"], "changed")
        self.assertEqual(last(events, "contact_trust")["reason"], "human_trusted")
        self.assertEqual(last(events, "escalation")["reason"], "escalation")
        self.assertEqual(observations(events, "escalation")[0]["reason"], "payment_changed")
        final = last(events, "assessment")
        self.assertEqual((final["verdict"], final["reason"], final["after"]), ("safe", "rule_floor", 1))
        self.assertEqual(final["action"], result["action"])
        for secret in ("PRIVATE", SENDER, NEW_IBAN, OLD_IBAN):
            self.assertNotIn(secret, json.dumps(events))

    def test_confidence_boundary_and_novelty_are_separate_from_policy(self):
        for uid, confidence in enumerate((.799, .80), 1):
            verdict = classify.Verdict(verdict="safe", confidence=confidence, category="other")
            with telemetry.capture() as events:
                run(self.store, config(), message(uid), uid=uid, verdict=verdict)
            check = last(events, "other_confidence")
            self.assertEqual((check["threshold"], check["comparison"], check["met"]), (.80, "lt", uid == 1))
            self.assertEqual(last(events, "assessment")["after"], int(uid == 1))
        with telemetry.capture() as events:
            run(self.store, config(), message(3), uid=3,
                verdict=replace(model(), verdict="suspicious", novelty_only=True))
        self.assertEqual(last(events, "model_novelty")["before"], 2)
        self.assertEqual(last(events, "classification")["verdict"], "safe")
        self.assertEqual(last(events, "assessment")["verdict"], "suspicious")
        self.assertEqual(last(events, "assessment")["level"], 0)
        self.assertEqual(last(events, "assessment")["reason"], "novelty_only")
        self.assertEqual(last(events, "review_selection")["reason"], "gate_unavailable")

    def test_benign_shape_recheck_retains_marker(self):
        with telemetry.capture() as events:
            result = run(self.store, config(), message(1, "Monthly update"), baseline=relation(), verdict=model())
        recheck = last(events, "rule_recheck")
        self.assertEqual((recheck["purpose"], recheck["before"], recheck["after"]), ("recheck", 1, 0))
        self.assertEqual(last(events, "assessment")["reason"], "shape_marker")
        self.assertEqual(result["action"], "flag_only")

    def test_post_model_pivot_reruns_rules_without_repeating_extraction(self):
        pivot = {"known_thread": True, "_candidate_partial_cc": ["PRIVATE@example.org"]}
        with patch.object(conversation, "evaluate_thread_pivot", return_value=pivot), telemetry.capture() as events:
            result = run(self.store, config(), message(1), verdict=model(credentials=True))
        self.extract.assert_called_once()
        self.assertEqual(result["modelcalls"], 1)
        self.assertEqual(last(events, "rule_recheck")["purpose"], "post_model")
        self.assertEqual(last(events, "post_model_rules")["reason"], "post_model_evidence")
        self.assertNotIn("PRIVATE", json.dumps(events))


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class IntakeReviewTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        with self.admin.cursor() as cur:
            reset_dokimasia_data(cur)
        self.store = Store(self.admin.dsn)
        self.addCleanup(self.store.close)
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.enterContext(patch.object(flag_investigation, "dns_address", return_value=False))
        self.enterContext(patch.object(rdap, "lookup_domain_age", return_value={"status": "unavailable"}))
        self.enterContext(patch.object(main, "_investigator_harness_enabled", return_value=True))
        cfg = config()
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False))

    def signed_list(self):
        msg = BytesParser(policy=policy.default).parsebytes(message(1, "Read https://example.org/story"))
        msg.replace_header("Authentication-Results",
                           "mail.example.com; dmarc=pass; dkim=pass header.d=example.org header.b=ABCDeFgh; spf=pass")
        msg["DKIM-Signature"] = "v=1; d=example.org; s=test; h=from:list-id:subject; b=ABCDeFgh1234567890=="
        with telemetry.capture() as events:
            run(self.store, self.cfg, msg.as_bytes(), baseline=relation(), verdict=model())
        return events

    def test_successful_lowering_rechecks_gate_against_new_floor(self):
        events = self.signed_list()
        alternatives = observations(events, "rule_recheck")
        self.assertTrue(alternatives)
        self.assertTrue(all(item["purpose"] == "alternative" for item in alternatives))
        self.assertEqual(last(events, "classification")["after"], 1)
        self.assertEqual(last(events, "inline_lowering")["reason"], "audited_lowering")
        self.assertEqual(last(events, "gate_recheck")["purpose"], "recheck")
        self.assertEqual(last(events, "review_selection")["reason"], "gate_cleared_after_lowering")
        self.assertEqual(last(events, "assessment")["after"], 0)
        self.assertFalse(self.query("SELECT job_id FROM investigator_job"))

    def test_failed_audit_keeps_warning_and_job_link(self):
        with patch.object(flag_investigation, "audit", side_effect=RuntimeError("PRIVATE")):
            events = self.signed_list()
        self.assertEqual(last(events, "inline_lowering")["reason"], "audit_failed")
        self.assertFalse(observations(events, "gate_recheck"))
        self.assertTrue(last(events, "review_selection")["queued"])
        self.assertEqual(last(events, "assessment")["after"], 1)
        self.assertEqual(self.query("SELECT job_id FROM analysis_run WHERE kind='initial'"),
                         self.query("SELECT job_id FROM investigator_job"))
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_unavailable_queue_and_disabled_gate_are_distinct(self):
        for uid, enabled, expected in ((1, False, "investigator_disabled"), (2, True, "queue_unavailable")):
            with patch.object(main, "_investigator_harness_enabled", return_value=enabled), \
                    patch.object(investigator_worker, "can_enqueue", return_value=0), telemetry.capture() as events:
                run(self.store, self.cfg, message(uid), uid=uid, verdict=replace(model(), verdict="review"))
            self.assertEqual(last(events, "review_selection")["reason"], expected)
            self.assertFalse(last(events, "review_selection")["queued"])

    def test_learned_shape_uses_alternative_only_after_feedback_matches(self):
        def learned(_sender, profile, _message):
            return dict(comparison=review_feedback._comparison(profile), choice="review_valid_learn", decision_id=1)

        with patch.object(self.store, "review_feedback_get", side_effect=learned) as lookup:
            events = self.signed_list()
        lookup.assert_called_once()
        self.assertEqual([item["purpose"] for item in observations(events, "rule_recheck")],
                         ["alternative", "feedback"])
        self.assertEqual(last(events, "feedback_match")["reason"], "learned_shape")
        self.assertEqual(last(events, "classification")["after"], 0)
        self.assertEqual(last(events, "assessment")["action"], "none")
        self.assertEqual(last(events, "assessment")["reason"], "learned_shape")

    def test_rejected_enqueue_releases_hold_and_applies_one_flag(self):
        live_worker = partial(main.process_uid, investigator_wake=Event())
        with patch.object(main, "process_uid", live_worker), \
                patch.object(investigator_worker, "enqueue_job", return_value=None), telemetry.capture() as events:
            result = run(self.store, self.cfg, message(1), verdict=replace(model(), verdict="review"))
        self.assertEqual([item["held"] for item in observations(events, "review_hold")], [True, False])
        self.assertEqual(last(events, "review_selection")["reason"], "queue_rejected")
        self.assertEqual(result["imap"].count(("FLAG", 1, "\\Flagged")), 1)
        self.assertEqual(self.query("SELECT job_id FROM analysis_run WHERE kind='initial'"), [(None,)])
