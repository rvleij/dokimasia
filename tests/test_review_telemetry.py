"""Synthetic review-loop telemetry. No external model, mail store or live IMAP."""
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest import mock

from dokimasia import attachment_text, card_intents, classify, investigator
from dokimasia import investigator_worker as worker
from dokimasia import main, policy, profile_actions, review_metrics, telemetry, trace_schema
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import ADDR, MB, MID, SOCKET, DecisionFixture
from tests.test_investigator_unit import _make_cfg


setUpModule, tearDownModule = module_hooks()


def _final():
    return dict(action="final", verdict="safe", confidence=0.95, pivot_detected=False,
                solicitation_verified=False, summary="PRIVATE_SUMMARY", reasoning=["PRIVATE_REASON"],
                evidence_refs=[])


class ReviewTelemetryTests(unittest.TestCase):
    def test_model_retries_tool_error_and_lowering_veto(self):
        replies = [
            {"choices": [{"finish_reason": "length"}], "usage": {"prompt_tokens": 9, "completion_tokens": 3}},
            {"content": "PRIVATE_MALFORMED"},
            {"action": "call_tool", "tool": "get_sender_history", "args": {"q": "PRIVATE_ARG"}},
            _final(),
        ]
        self.assertEqual(investigator.VALID_TOOLS, review_metrics.ENUMS["tool"])
        with telemetry.capture() as events, mock.patch.object(
            investigator.ToolBelt, "call", side_effect=ValueError("PRIVATE_ERROR")
        ):
            trace = investigator.run_investigation(
                cfg=_make_cfg(max_steps=5), facts={}, signals={}, auth={},
                verdict_obj=classify.Verdict(verdict="review", asks_for={"credentials": True}),
                decision=policy.Decision(action="flag_only", level=1), transport=mock.Mock(side_effect=replies),
            )
        self.assertEqual(trace["contract"]["outcome"], "keep_human")
        self.assertNotIn("PRIVATE_", str(events))
        events = [e for e in events if e["stage"] not in trace_schema.STAGES]
        self.assertEqual([e["outcome"] for e in events],
                         ["truncated", "malformed_json", "ok", "error", "ok", "ok"])
        models = [e["metrics"] for e in events if e["stage"] == "investigator_model"]
        self.assertEqual([m["attempt"] for m in models], [1, 2, 3, 4])
        self.assertEqual([m["retry"] for m in models], [False, True, True, False])
        self.assertEqual((models[0]["tokens_in"], models[0]["tokens_out"]), (9, 3))
        self.assertEqual(events[3]["metrics"]["tool"], "get_sender_history")
        self.assertEqual(events[-1]["metrics"]["blocked_reason"], "credentials_requested")
        self.assertEqual(events[-1]["metrics"]["contract_reason"], "no_deterministic_lowering_contract")
        self.assertNotIn("PRIVATE_", str(events))

    def test_recheck_error_codes_are_bounded_and_excerpt_remains_transient(self):
        with telemetry.capture() as events:
            with mock.patch.object(attachment_text, "inspect_attachments", return_value=(
                [], [{"status": "ocr_timeout"}], [], {"ocr_text_excerpt": "PRIVATE_OCR"},
            )):
                self.assertEqual(worker._recheck_ocr(None, True), ("PRIVATE_OCR", True))
            with mock.patch.object(attachment_text, "inspect_attachments", side_effect=OSError("PRIVATE_ERROR")):
                self.assertEqual(worker._recheck_ocr(None, True), ("", True))
        self.assertEqual([(e["stage"], e["outcome"], e["metrics"]["recheck_reason"]) for e in events], [
            ("ocr_recheck", "timeout", "ocr_timeout"), ("ocr_recheck", "error", "exception"),
        ])
        self.assertTrue(all(e["duration_ms"] >= 0 for e in events))
        self.assertNotIn("PRIVATE_", str(events))

    def test_unverified_copy_never_reports_expunge(self):
        box = mock.Mock()
        box.copy_to.return_value = False
        with telemetry.capture() as events:
            self.assertFalse(worker._move_to_review_verified(box, 1, "PRIVATE_FOLDER", MID)[0])
        box.safe_expunge.assert_not_called()
        self.assertEqual([(e["stage"], e["metrics"]["verified"]) for e in events], [("copy_verify", False)])
        self.assertNotIn("PRIVATE_", str(events))

    def test_successful_checked_action_cannot_claim_no_mailbox_change(self):
        with mock.patch.object(worker, "_stamp_checked_after_stage2", return_value="checked"), \
                telemetry.capture() as events:
            self.assertEqual(worker._checked_action(), "checked")
        self.assertTrue(events[0]["metrics"]["checked"])
        self.assertEqual(events[1]["metrics"]["reason"], "checked")
        self.assertNotIn("action", events[1]["metrics"])

    def test_profile_reconciliation_reports_receipt_and_original_delivery(self):
        action = dict(action_id=7, action_status="uncertain", effective_action="restore_inbox",
                      uidvalidity=99, uid=222, message_validity=17, message_uid=1)
        cursor = mock.Mock()
        cursor.fetchone.return_value = dict(status="succeeded", reason="manual_move_verified")
        with telemetry.capture() as events, mock.patch.object(profile_actions, "_run_manual"), \
                mock.patch.object(telemetry, "run", wraps=telemetry.run) as record:
            profile_actions._execute_action(None, cursor, None, _make_cfg(), action, manual=True)
        self.assertEqual(record.call_args.args[2:], (17, 1))
        self.assertEqual(record.call_args.kwargs["trigger"], "reconciliation")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["metrics"], dict(
            verified=True, recovered=True, action_reason="manual_move_verified", profile_effect="restore_inbox",
        ))


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class ReviewTelemetryPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.query("TRUNCATE investigator_job, analysis_message RESTART IDENTITY CASCADE")
        self.store = SimpleNamespace(db=self.admin, dsn=self.admin.dsn)
        self.box = mock.Mock()
        self.box.conn.noop.return_value = ("OK", [])
        self.box.conn.uid.return_value = ("OK", [])
        self.box.select.return_value = 17
        cfg = _make_cfg()
        self.cfg = replace(cfg, imap=replace(cfg.imap, mailbox=MB))

    def queue_manual(self):
        self.query("""
            INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,result,uidvalidity,uid)
            VALUES('PRIVATE_NONCE','deep_investigate',%s,%s,%s,now(),now(),'wacht',17,1)
        """, (MB, ADDR, MID))
        result = card_intents.apply_pending(
            self.store, self.box, mailbox=MB, cfg=self.cfg, enqueue_investigator=main._enqueue_human_investigation,
        )
        self.assertEqual(result["applied"], 1)
        return worker.claim_next_job(self.admin, MB)

    def test_human_request_retries_then_completes_and_drains(self):
        job = self.queue_manual()
        with mock.patch.object(worker, "_fetch_raw_peek_readonly", side_effect=OSError("PRIVATE_ERROR")):
            self.assertEqual(worker.process_one_job(self.admin, self.cfg, self.box, job)["status"], "failed")
        retry = worker.claim_next_job(self.admin, MB)
        self.assertIsNone(retry["queue_ms"])
        with mock.patch.object(worker, "_fetch_raw_peek_readonly", return_value=b"\r\n"):
            result = worker.process_one_job(
                self.admin, self.cfg, self.box, retry, transport=lambda *_: _final(),
            )
        self.assertEqual(result["outcome"], "keep_human")
        self.assertEqual(worker.drain_outbox(self.store, self.cfg, self.box)[0]["status"], "applied")
        self.assertEqual(self.query("""
            SELECT kind,trigger_code,attempt,outcome FROM analysis_run ORDER BY started_at
        """), [
            ("card_intent", "human", 1, "applied"), ("investigation", "human", 1, "retry"),
            ("investigation", "human", 2, "ok"), ("outbox", "human", None, "applied"),
        ])
        self.assertEqual(self.query("SELECT mailbox,uidvalidity,uid FROM analysis_message"), [(MB, 17, 1)])
        events = self.query("SELECT stage,metrics FROM analysis_event")
        self.assertEqual(sum(stage == "queue_wait" for stage, _ in events), 3)
        self.assertNotIn("PRIVATE_", str(events))
        self.assertIn("investigator_outbox", dict(events))

    def test_lease_expiry_keeps_each_recovery_and_exhaustion(self):
        self.queue_manual()
        for attempt in (1, 2):
            self.query("UPDATE investigator_job SET lease_until=now()-interval '1 minute'")
            self.assertEqual(worker.recover_expired_leases(self.admin, MB), 1)
            if attempt == 1:
                self.assertEqual(worker.claim_next_job(self.admin, MB)["attempts"], 2)
        self.assertEqual(self.query("""
            SELECT attempt, trigger_code, outcome FROM analysis_run WHERE kind='recovery' ORDER BY started_at
        """), [(1, "lease_expired", "retry"), (2, "lease_expired", "failed")])

    def test_stale_hold_releases_the_original_warning(self):
        self.queue_manual()
        self.query("""UPDATE investigator_job SET hold_alert=true, phase1_level=1,
                      created_at=now()-interval '1 hour', lease_until=now()-interval '1 minute'""")
        self.assertEqual(worker.expire_stale_held_jobs(self.store, MB), 1)
        self.assertEqual(self.query("SELECT outcome FROM investigator_outbox"), [("fallback_alert",)])
        self.assertEqual(self.query("""
            SELECT trigger_code, outcome FROM analysis_run WHERE kind='recovery'
        """), [("stale_hold", "expired")])

    def test_late_worker_cannot_claim_outbox_created_by_recovery(self):
        job = self.queue_manual()
        self.query("""UPDATE investigator_job SET hold_alert=true,
                      created_at=now()-interval '1 hour', lease_until=now()-interval '1 minute'""")
        job["hold_alert"] = True
        self.assertEqual(worker.expire_stale_held_jobs(self.store, MB), 1)
        with mock.patch.object(worker, "_fetch_raw_peek_readonly", return_value=b"\r\n"):
            result = worker.process_one_job(self.admin, self.cfg, self.box, job, transport=lambda *_: _final())
        self.assertEqual(result["status"], "lease_lost")
        self.assertEqual(result["outcome"], "skipped")
        self.assertEqual(self.query("SELECT outcome FROM investigator_outbox"), [("fallback_alert",)])
        self.assertEqual(self.query("""
            SELECT r.kind, e.metrics->>'reason', e.metrics->'queued'
            FROM analysis_event e JOIN analysis_run r ON e.run_id=r.id
            WHERE e.metrics->>'name'='investigation_dispatch' ORDER BY r.started_at
        """), [("recovery", "stale_hold", True), ("investigation", "outbox_conflict", False)])
        self.assertEqual(self.query("SELECT outcome FROM analysis_event WHERE stage='job_status'"), [("skipped",)])

    def test_restore_intent_without_key_cannot_join_a_case_by_header(self):
        self.query("""
            INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,result,uidvalidity,uid)
            VALUES('PRIVATE_1','unflag_restore',%s,%s,%s,now(),now(),'wacht',17,1),
                  ('PRIVATE_2','unflag_restore',%s,%s,%s,now(),now(),'wacht',NULL,NULL)
        """, (MB, ADDR, MID, MB, ADDR, MID))
        result = card_intents.apply_pending(self.store, self.box, mailbox=MB, cfg=self.cfg)
        self.assertEqual(result["skipped"], 2)
        self.assertEqual(self.query("SELECT kind, outcome FROM analysis_run"), [("card_intent", "skipped")])
        self.assertEqual(self.query("SELECT metrics->>'action_reason' FROM analysis_event WHERE stage='decision'"),
                         [("gone",)])
