"""Synthetic, offline checks of intake timelines and the metadata-only boundary."""
from contextlib import contextmanager, redirect_stdout
from dataclasses import replace
import io
import json
import os
import unittest
from unittest.mock import Mock, patch

from dokimasia import classify, flag_investigation, main, pipeline_metrics, telemetry, virustotal
from tests._fake_store import Store
from tests.gap_fixtures import Box, OLD_IBAN, config, invoice
from tests.test_skip_review import AUTHENTIC, build, cfg as bypass_config


def provider_reply(verdict, *, stop="stop"):
    content = json.dumps({"verdict": verdict, "confidence": 0.9, "reasons": ["PRIVATE"]})
    return io.BytesIO(json.dumps({
        "choices": [{"message": {"content": content}, "finish_reason": stop}],
        "usage": {"prompt_tokens": 127, "completion_tokens": 19},
        "model": "PRIVATE",
    }).encode())


class AttemptTests(unittest.TestCase):
    def test_truncation_then_invalid_answer_then_success(self):
        llm = replace(config().llm, max_tokens=50)
        responses = [provider_reply("", stop="length"), provider_reply("PRIVATE"), provider_reply("safe")]
        with patch("urllib.request.urlopen", side_effect=responses), telemetry.capture() as events:
            verdict = classify.call(llm, "PRIVATE", "PRIVATE")
        self.assertEqual(verdict.verdict, "safe")
        self.assertNotIn("PRIVATE", json.dumps(events))
        events = [e for e in events if e["stage"] != "decision_context"]
        self.assertEqual([item["stage"] for item in events], ["classifier_attempt"] * 3)
        self.assertEqual([item["outcome"] for item in events], ["truncated", "invalid", "ok"])
        self.assertEqual([item["metrics"]["attempt"] for item in events], [1, 2, 3])
        self.assertEqual(events[-1]["metrics"], dict(attempt=3, retry=True, tokens_in=127, tokens_out=19))
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_structured_attempt(self):
        with patch("urllib.request.urlopen", return_value=provider_reply("safe")), telemetry.capture() as events:
            _, tokens_in, tokens_out = classify.call_structured(config().llm, "PRIVATE", "PRIVATE", "PRIVATE")
        self.assertEqual((tokens_in, tokens_out), (127, 19))
        self.assertNotIn("PRIVATE", json.dumps(events))
        events = [e for e in events if e["stage"] != "decision_context"]
        self.assertEqual([item["stage"] for item in events], ["structured_attempt"])
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_opinion_timeout_excludes_sleep_and_omits_error_text(self):
        responses = [TimeoutError("PRIVATE"), provider_reply("legitiem")]
        clock = [0]

        def advance(_):
            clock[0] += 1_000_000_000

        with patch("urllib.request.urlopen", side_effect=responses), patch("time.sleep", side_effect=advance), \
                patch("time.monotonic_ns", side_effect=lambda: clock[0]), telemetry.capture() as events:
            result = classify.second_opinion(config().llm, "PRIVATE", "PRIVATE")
        self.assertEqual(result["verdict"], "legitiem")
        self.assertNotIn("PRIVATE", json.dumps(events))
        events = [e for e in events if e["stage"] != "decision_context"]
        self.assertEqual([(e["stage"], e["outcome"], e["duration_ms"]) for e in events],
                         [("opinion_attempt", "timeout", 0), ("opinion_attempt", "ok", 0)])
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_gate_names_and_lowering_guard_without_mail_or_explanations(self):
        gates = pipeline_metrics.gate_codes({"reasons": [
            "thread_pivot:cc_drop", "ask_non_mature:PRIVATE", "unknown:PRIVATE",
        ]})
        self.assertEqual(gates, ["thread_pivot:cc_drop", "ask_non_mature"])
        with telemetry.capture() as events:
            allowed, reason = flag_investigation.ai_lowering_allowed(
                report={"first": {"level": 1}}, sig={"hard_hits": ["PRIVATE"]}, verdict=None, payment={})
        self.assertFalse(allowed)
        events = [e for e in events if e["stage"] == "lowering"]
        self.assertEqual(events[0]["outcome"], "blocked")
        self.assertEqual(events[0]["metrics"], {
            "blocker": "hard_signal", "blocked_reasons": ["hard_signal"],
            "evidence_routes": ["ai_lowering_evaluated"],
        })
        self.assertNotIn(reason, json.dumps(events))
        self.assertNotIn("PRIVATE", json.dumps(events))


class IntakeTests(unittest.TestCase):
    def setUp(self):
        self.cfg = config()
        self.store = Store()
        self.addCleanup(self.store.close)
        self.store.mailbox = self.cfg.imap.mailbox
        self.store.set_uidvalidity(self.store.mailbox, 1)
        self.box = Box(invoice(extra="PRIVATE"))
        self.enterContext(redirect_stdout(io.StringIO()))
        self.enterContext(patch.dict(os.environ, DOKIMASIA_ATTACHMENT_EXTRACTION="0"))
        self.enterContext(patch.object(classify, "api_key_from_env", return_value="PRIVATE"))
        self.model = self.enterContext(patch.object(classify, "call", return_value=classify.Verdict(
            verdict="phishing", confidence=1.0, reasons=["PRIVATE"])))
        self.enterContext(patch.object(virustotal, "lookup", return_value=[
            {"host": "PRIVATE.example", "status": "ok", "cached": True, "total": 0},
        ]))
        self.runs = []
        real_run = telemetry.run

        @contextmanager
        def track(*args, **kwargs):
            with real_run(*args, **kwargs) as run:
                self.runs.append(run)
                yield run

        self.record = self.enterContext(patch.object(telemetry, "run", wraps=track))

    def process(self, **kwargs):
        with telemetry.capture() as events:
            main.process_uid(self.cfg, self.store, self.box, 11, dry_run=False, **kwargs)
        payload = json.dumps(events)
        for forbidden in ("PRIVATE", "@", OLD_IBAN, "factuur.pdf", "Factuur november"):
            self.assertNotIn(forbidden, payload)
        for event in events:
            if event["stage"] in ("check", "decision_context", "decision_transition"):
                self.assertIsNone(event["duration_ms"])
            else:
                self.assertGreaterEqual(event["duration_ms"], 0)
            self.assertNotEqual(event["stage"], "other")
        return {event["stage"]: event for event in events}

    def test_timeline_records_cache_summary_and_verified_move(self):
        events = self.process()
        self.assertTrue({"fetch", "parse", "body", "attach", "enrich", "rules", "llm", "db",
                         "trigger", "verdict", "action", "copy_verify", "expunge_verify"} <= events.keys())
        self.assertEqual(events["attach"]["metrics"]["att_count"], 1)
        self.assertEqual(events["attach"]["metrics"]["att_statuses"], ["disabled"])
        self.assertEqual(events["virustotal"]["metrics"]["cache_hits"], 1)
        self.assertEqual(events["verdict"]["metrics"]["level"], 3)
        self.assertTrue(events["copy_verify"]["metrics"]["verified"])
        self.assertTrue(events["action"]["metrics"]["moved"])
        self.assertEqual(self.runs[0].outcome, "phishing")

    def test_failed_copy_prevents_expunge(self):
        self.box.copy_to = Mock(return_value=False)
        events = self.process()
        self.assertEqual(events["copy_verify"]["outcome"], "error")
        self.assertEqual(events["action"]["metrics"]["action_reason"], "copy_unverified")
        self.assertNotIn("expunge_verify", events)
        self.assertNotIn(("GUARDED_EXPUNGE", 11), self.box.calls)

    def test_observe_only_catchup_preserves_retry_metadata(self):
        events = self.process(catchup=True, catchup_apply_actions=False, attempt=2, uidvalidity=1)
        self.assertEqual(self.record.call_args.kwargs["trigger"], "catchup")
        self.assertEqual(self.record.call_args.kwargs["attempt"], 2)
        self.assertTrue(events["fetch"]["metrics"]["retry"])
        self.assertEqual(events["action"]["outcome"], "skipped")
        self.assertNotIn("copy_verify", events)

    def test_duplicate_and_bypass_do_not_call_model(self):
        with patch.object(self.store, "judged_delivery", return_value=True):
            events = self.process()
        self.assertEqual(events["duplicate_check"]["outcome"], "duplicate")
        self.assertIn("db", events)
        with telemetry.capture() as events:
            main.process_uid(bypass_config(), self.store, Box(build("ops@example.com", AUTHENTIC)),
                             12, dry_run=False)
        self.assertEqual(events[-1]["stage"], "db")
        self.model.assert_not_called()
        self.assertEqual([r.outcome for r in self.runs], ["duplicate", "bypass"])

    def test_rollback_records_error_without_a_committed_verdict(self):
        with patch.object(self.store, "record_decision_evidence", side_effect=RuntimeError("PRIVATE")), \
                telemetry.capture() as events, self.assertRaises(RuntimeError):
            main.process_uid(self.cfg, self.store, self.box, 13, dry_run=False, catchup=True,
                             catchup_apply_actions=False)
        self.assertEqual(self.runs[0].outcome, "error")
        self.assertNotIn("verdict", [item["stage"] for item in events])
        self.assertEqual((events[-1]["stage"], events[-1]["outcome"]), ("db", "error"))
        self.assertTrue(self.store.is_new(self.store.mailbox, 13, None))
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_repeated_deterministic_failure_and_isolation_have_distinct_runs(self):
        self.box.fetch_raw = Mock(side_effect=ValueError("PRIVATE"))
        errors = {}

        def judge():
            main._judge_backlog(self.cfg, self.store, self.box, [14], None, dry_run=False, uv=1,
                                uid_errors=errors, poison_threshold=2)

        with self.assertLogs("dokimasia"), telemetry.capture() as events:
            with self.assertRaises(ValueError):
                judge()
            judge()
        self.assertEqual([r.outcome for r in self.runs], ["error", "error", "isolated"])
        self.assertEqual([call.kwargs["attempt"] for call in self.record.call_args_list], [1, 2, 2])
        self.assertEqual([call.kwargs["trigger"] for call in self.record.call_args_list], ["live", "retry", "retry"])
        self.assertNotIn("PRIVATE", json.dumps(events))
        self.assertEqual(self.store.last_uid(self.store.mailbox), 14)

    def test_failure_leaves_stage_but_no_exception_data(self):
        self.box.fetch_raw = Mock(side_effect=OSError("PRIVATE"))
        with telemetry.capture() as events, self.assertRaises(OSError):
            main.process_uid(self.cfg, self.store, self.box, 8, dry_run=False)
        self.assertEqual([(e["stage"], e["outcome"]) for e in events], [("fetch", "error")])
        self.assertNotIn("PRIVATE", json.dumps(events))

    def test_malformed_answer_keeps_rule_floor_and_records_incomplete(self):
        self.model.side_effect = classify.InvalidModelResponse("PRIVATE")
        events = self.process()
        self.assertEqual(events["llm"]["outcome"], "invalid")
        self.assertIn("inspection_model", events["verdict"]["metrics"]["signals"])
        self.assertTrue(events["verdict"]["metrics"]["incomplete"])
        level = events["verdict"]["metrics"]["level"]
        self.assertGreaterEqual(level, 1)
        self.assertEqual(self.runs[0].outcome, classify.VERDICTS[level])
