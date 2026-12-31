"""Phase 1 architecture rebalance tests: Option B seatbelt contract, compound vetoes,
Stage-1 model-only suspicious override, owned L2 unflagging, and deterministic tool tracking."""
from __future__ import annotations

from types import SimpleNamespace
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import card_intents, classify, investigator, investigator_worker as worker, telemetry
from scripts.replay_false_positives import Mailbox
from tests.fp_fixtures import FLAG, MAILBOX, REVIEW


AUTH_PASS = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
AUTH_NONE = {"spf": "pass", "dkim": "none", "dmarc": "none"}
AUTH_DMARC_FAIL = {"spf": "pass", "dkim": "pass", "dmarc": "fail"}
SAFE_INV = {"verdict": "safe", "confidence": 0.92, "evidence_refs": ["dossier:checked"]}


def _contract(**kwargs):
    base = dict(
        phase1_level=1,
        phase1_verdict="review",
        signals={"floor": "review", "hard": False, "auth": AUTH_PASS, "facts": {"from_domain": "vendor.example"}},
        verdict_obj=classify.Verdict(verdict="review", confidence=0.85, category="correspondence"),
        payment={},
        inv_result=SAFE_INV,
    )
    base.update(kwargs)
    return investigator.verify_evidence_contract(**base)


class Phase1OptionBContractTests(unittest.TestCase):
    def test_stage2_can_override_stage1_model_only_suspicious(self):
        # Stage 1 fast model guessed suspicious (level 2), zero hard floor, rule floor < suspicious.
        res = _contract(
            phase1_level=2,
            phase1_verdict="suspicious",
            signals={
                "floor": "review",
                "hard": False,
                "signal_codes": ["ai_brand_domain_mismatch"],
                "auth": AUTH_PASS,
                "facts": {"from_domain": "vendor.example"},
            },
            verdict_obj=classify.Verdict(verdict="suspicious", confidence=0.90, category="notification"),
        )
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res["target_level"], 0)
        self.assertIn(res["reason"], ("ai_lowering_allowed", "grounded_ai_clear"))

    def test_stage2_cannot_override_rule_suspicious_or_hard_or_phishing(self):
        # Rule floor suspicious stays locked
        r_floor = _contract(
            phase1_level=2,
            phase1_verdict="suspicious",
            signals={"floor": "suspicious", "hard": False, "auth": AUTH_PASS},
            verdict_obj=classify.Verdict(verdict="suspicious", confidence=0.90),
        )
        self.assertEqual((r_floor["outcome"], r_floor["reason"]), ("keep_human", "elevated_phase1_level"))

        # Hard floor stays locked even if model said suspicious
        r_hard = _contract(
            phase1_level=2,
            phase1_verdict="suspicious",
            signals={"floor": "review", "hard": True, "hard_hits": ["spoof"], "auth": AUTH_PASS},
            verdict_obj=classify.Verdict(verdict="suspicious", confidence=0.90),
        )
        self.assertEqual(r_hard["outcome"], "keep_human")
        self.assertIn("hard_signal_floor", r_hard["blocked_reasons"])

        # Stage-1 phishing (level 3) stays locked even with soft rule floor
        r_phish = _contract(
            phase1_level=3,
            phase1_verdict="phishing",
            signals={"floor": "safe", "hard": False, "auth": AUTH_PASS},
            verdict_obj=classify.Verdict(verdict="phishing", confidence=0.95),
        )
        self.assertEqual((r_phish["outcome"], r_phish["reason"]), ("keep_human", "elevated_phase1_level"))

    def test_single_cue_contextual_soft_flags_clear_via_grounded_ai(self):
        # 1. Missing DKIM/DMARC (none, NOT fail) on non-payment correspondence
        r_no_auth = _contract(signals={"floor": "review", "hard": False, "auth": AUTH_NONE, "facts": {"from_domain": "smallbiz.example"}})
        self.assertEqual((r_no_auth["outcome"], r_no_auth["reason"]), ("soft_clear", "grounded_ai_clear"))
        self.assertIn("grounded_ai_success", r_no_auth["evidence_routes"])

        # 2. Single personal_data ask from a corroborated two-way contact with clean auth and no reply redirect
        r_pd = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"personal_data": True}),
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
        )
        self.assertEqual((r_pd["outcome"], r_pd["reason"]), ("soft_clear", "grounded_ai_clear"))

        # 3. Single off_channel ask alone from a corroborated two-way contact (no sensitive data/payment/credentials)
        r_off = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True}),
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
        )
        self.assertEqual((r_off["outcome"], r_off["reason"]), ("soft_clear", "grounded_ai_clear"))

        # 4. Authenticated business bill (DKIM+DMARC pass, non-freemail, no IBAN/link issues)
        r_bill = _contract(
            verdict_obj=classify.Verdict(
                verdict="review", category="bill", payment_kind="manual_payment_request", asks_for={"payment": True},
            ),
        )
        self.assertEqual((r_bill["outcome"], r_bill["reason"]), ("soft_clear", "grounded_ai_clear"))

    def test_compound_seatbelt_and_tier1_vetoes_always_block(self):
        # 1. Explicit dmarc=fail on non-local mail stays blocked
        r_dmarc = _contract(signals={"floor": "review", "hard": False, "auth": AUTH_DMARC_FAIL, "facts": {"from_domain": "vendor.example"}})
        self.assertEqual(r_dmarc["outcome"], "keep_human")
        self.assertIn("dmarc_failed", r_dmarc["blocked_reasons"])

        # 2. Compound: freemail_reply_to + personal_data
        r_reply = _contract(
            signals={"floor": "review", "hard": False, "auth": AUTH_PASS, "signal_codes": ["freemail_reply_to"], "facts": {"from_domain": "vendor.example"}},
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"personal_data": True}),
        )
        self.assertEqual(r_reply["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", r_reply["blocked_reasons"])

        # 3. Compound: off_channel + personal_data
        r_off_pd = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True, "personal_data": True}),
        )
        self.assertEqual(r_off_pd["outcome"], "keep_human")
        self.assertIn("off_channel_sensitive_ask", r_off_pd["blocked_reasons"])

        # 4. Compound: unauthenticated (DKIM missing) + manual payment bill
        r_unauth_pay = _contract(
            signals={"floor": "review", "hard": False, "auth": {"dkim": "none", "dmarc": "pass"}, "facts": {"from_domain": "vendor.example"}},
            verdict_obj=classify.Verdict(verdict="review", category="bill", payment_kind="manual_payment_request", asks_for={"payment": True}),
        )
        self.assertEqual(r_unauth_pay["outcome"], "keep_human")
        self.assertIn("unverified_auth_payment", r_unauth_pay["blocked_reasons"])

        # 5. Compound: freemail sender + payment/bill request
        r_free_pay = _contract(
            signals={"floor": "review", "hard": False, "auth": AUTH_PASS, "facts": {"from_domain": "gmail.com", "freemail": True}},
            verdict_obj=classify.Verdict(verdict="review", category="bill", payment_kind="manual_payment_request", asks_for={"payment": True}),
        )
        self.assertEqual(r_free_pay["outcome"], "keep_human")
        self.assertIn("unverified_auth_payment", r_free_pay["blocked_reasons"])

        # 6. Non-bill payment request stays blocked
        r_nonbill = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"payment": True}),
        )
        self.assertEqual(r_nonbill["outcome"], "keep_human")
        self.assertIn("payment_request", r_nonbill["blocked_reasons"])

        # 7. Credentials request always blocked
        r_cred = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"credentials": True}),
        )
        self.assertEqual(r_cred["outcome"], "keep_human")
        self.assertIn("credentials_requested", r_cred["blocked_reasons"])

    def test_outbox_clears_owned_level2_warning_even_when_mark_checked_disabled(self):
        store = MagicMock()
        box = Mailbox("owned-l2", [FLAG, REVIEW])
        cfg = SimpleNamespace(
            imap=SimpleNamespace(mailbox=MAILBOX),
            actions=SimpleNamespace(mode="flag_only", mark_checked=False),
        )
        row = dict(
            outbox_id=10, uidvalidity=7, uid=1, message_id="<test>", outcome="soft_clear",
            target_level=0, target_action="none", phase1_level=2, hold_alert=False,
            payload=dict(catchup_observe_only=False),
        )
        with (
            telemetry.capture() as events,
            patch.object(card_intents, "_ledger_proves_dokimasia_flagged", return_value=False),
            patch.object(worker, "_profile_imap_blocked_reason", return_value=None),
            patch.object(worker, "_commit_deferred_thread_turn"),
            patch.object(worker, "_update_mail_evidence"),
        ):
            res = worker._apply_outbox_row(store, cfg, box, MAILBOX, row, "", None)
        self.assertEqual(res["status"], "applied")
        self.assertEqual(set(box.flags), set())
        action, = [e["metrics"] for e in events if e["stage"] == "mailbox_action"]
        self.assertIn("warning_removed", action["mailbox_effects"])
        self.assertIn("checked_disabled", action["mailbox_effects"])

        # Human-owned flag (no Dokimasia keyword) is strictly preserved!
        human_box = Mailbox("human-l2", [FLAG])
        with (
            telemetry.capture() as events_h,
            patch.object(card_intents, "_ledger_proves_dokimasia_flagged", return_value=False),
            patch.object(worker, "_profile_imap_blocked_reason", return_value=None),
            patch.object(worker, "_commit_deferred_thread_turn"),
            patch.object(worker, "_update_mail_evidence"),
        ):
            worker._apply_outbox_row(store, cfg, human_box, MAILBOX, row, "", None)
        self.assertEqual(set(human_box.flags), {FLAG})
        action_h, = [e["metrics"] for e in events_h if e["stage"] == "mailbox_action"]
        self.assertIn("human_flag_preserved", action_h["mailbox_effects"])

    def test_toolbelt_records_called_tools_deterministically(self):
        belt = investigator.ToolBelt(
            store=None, box=None, mailbox="user@example.org", nonce="abc123",
            allowed_domains={"vendor.example"}, message_context={},
        )
        res = belt.call("get_baselines_and_payments", {})
        self.assertTrue(res.get("ok"))
        self.assertEqual(belt.evidence["tools_called"], ["get_baselines_and_payments"])
        bad = belt.call("unknown_tool", {})
        self.assertFalse(bad.get("ok"))
        self.assertEqual(belt.evidence["tools_called"], ["get_baselines_and_payments"])

    def test_contract4_requires_non_advisory_grounding_tool_when_tracked(self):
        # Empty tools_called (Investigator returned final on turn 1 without checking any tool) -> blocked.
        r_empty = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True}),
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            tool_evidence={"tools_called": []},
        )
        self.assertEqual(r_empty["outcome"], "keep_human")
        self.assertIn("grounded_ai_unavailable", r_empty["evidence_routes"])

        # Advisory-only A2A call does not satisfy grounding on its own.
        r_a2a = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True}),
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            tool_evidence={"tools_called": ["ask_external_agent"]},
        )
        self.assertEqual(r_a2a["outcome"], "keep_human")
        self.assertIn("grounded_ai_unavailable", r_a2a["evidence_routes"])

        # Calling a real read-only correspondence grounding tool satisfies Contract 4 for a corroborated contact.
        r_grounded = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True}),
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(r_grounded["outcome"], "soft_clear")
        self.assertEqual(r_grounded["reason"], "grounded_ai_clear")
        self.assertIn("grounded_ai_success", r_grounded["evidence_routes"])

    def test_security_review_hardening_regressions(self):
        # 1. Missing/unknown floor on level-2 suspicious fails CLOSED (elevated_phase1_level).
        for bad_sig in (
            {"hard": False, "hard_hits": [], "signal_codes": [], "auth": {"dkim": "pass", "dmarc": "pass"}},
            {"floor": "bogus", "hard": False, "hard_hits": [], "signal_codes": [], "auth": {"dkim": "pass", "dmarc": "pass"}},
        ):
            r = _contract(
                phase1_level=2, phase1_verdict="suspicious", signals=bad_sig,
                verdict_obj=classify.Verdict(verdict="suspicious", category="correspondence"),
            )
            self.assertEqual(r["outcome"], "keep_human")
            self.assertEqual(r["reason"], "elevated_phase1_level")

        # 2. Non-bill manual_payment_request without asks_for.payment is blocked.
        r_nonbill_manual = _contract(
            verdict_obj=classify.Verdict(
                verdict="review", category="correspondence",
                payment_kind="manual_payment_request", asks_for={},
            ),
        )
        self.assertEqual(r_nonbill_manual["outcome"], "keep_human")
        self.assertIn("payment_request", r_nonbill_manual["blocked_reasons"])

        # 3. Compound vetoes cover TOAD bill+off_channel, freemail_reply_to+off_channel, and freemail_reply_to+bill.
        r_toad = _contract(
            verdict_obj=classify.Verdict(
                verdict="review", category="bill", bill={"amount": "499.00"},
                asks_for={"off_channel": True},
            ),
            signals={
                "floor": "review", "hard": False, "hard_hits": [],
                "signal_codes": ["callback_phishing_candidate"],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {"registrable_domain": "vendor.example", "freemail": False},
            },
        )
        self.assertEqual(r_toad["outcome"], "keep_human")
        self.assertIn("off_channel_sensitive_ask", r_toad["blocked_reasons"])

        r_redir_off = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"off_channel": True}),
            signals={
                "floor": "review", "hard": False, "hard_hits": [],
                "signal_codes": ["freemail_reply_to"],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {"registrable_domain": "vendor.example", "freemail": False},
            },
        )
        self.assertEqual(r_redir_off["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", r_redir_off["blocked_reasons"])

        r_redir_bill = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="bill", bill={"amount": "120.00"}, asks_for={}),
            signals={
                "floor": "review", "hard": False, "hard_hits": [],
                "signal_codes": ["freemail_reply_to"],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {"registrable_domain": "vendor.example", "freemail": False},
            },
        )
        self.assertEqual(r_redir_bill["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", r_redir_bill["blocked_reasons"])

        # 4. Missing sender domain on non-local payment fails CLOSED (unverified_auth_payment).
        r_nodom = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="bill", bill={"amount": "99.00"}, asks_for={}),
            signals={
                "floor": "review", "hard": False, "hard_hits": [], "signal_codes": [],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {},
            },
        )
        self.assertEqual(r_nodom["outcome"], "keep_human")
        self.assertIn("unverified_auth_payment", r_nodom["blocked_reasons"])

        # 5. Explicit dkim=fail with dmarc=none stays blocked; brand_mismatch + freemail/ask stays blocked.
        r_dkim_fail = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={}),
            signals={
                "floor": "review", "hard": False, "hard_hits": [], "signal_codes": [],
                "auth": {"dkim": "fail", "dmarc": "none"},
                "facts": {"registrable_domain": "vendor.example", "freemail": False},
            },
        )
        self.assertEqual(r_dkim_fail["outcome"], "keep_human")
        self.assertIn("sender_auth_unverified", r_dkim_fail["blocked_reasons"])

        r_brand_freemail = _contract(
            verdict_obj=classify.Verdict(verdict="review", category="correspondence", asks_for={"personal_data": True}),
            signals={
                "floor": "review", "hard": False, "hard_hits": [],
                "signal_codes": ["brand_mismatch"],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {"registrable_domain": "gmail.com", "freemail": True},
            },
        )
        self.assertEqual(r_brand_freemail["outcome"], "keep_human")
        self.assertIn("brand_mismatch_risk", r_brand_freemail["blocked_reasons"])

        # 6. Ungrounded zero-tool Investigator cannot clear Stage-1 model-only suspicious even via Contract 3.
        r_l2_ungrounded = _contract(
            phase1_level=2, phase1_verdict="suspicious",
            verdict_obj=classify.Verdict(verdict="suspicious", category="correspondence", asks_for={}),
            signals={
                "floor": "safe", "hard": False, "hard_hits": [], "signal_codes": [],
                "auth": {"dkim": "pass", "dmarc": "pass"},
                "facts": {"registrable_domain": "vendor.example", "freemail": False},
            },
            tool_evidence={"tools_called": []},
        )
        self.assertEqual(r_l2_ungrounded["outcome"], "keep_human")
        self.assertIn("grounded_ai_unavailable", r_l2_ungrounded["evidence_routes"])


if __name__ == "__main__":
    unittest.main()
