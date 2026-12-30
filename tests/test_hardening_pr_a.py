"""Hardening PR A regression tests: unified compound seatbelt, structured tool grounding,
explicit level-0 pending investigations, and deferred idempotent baseline learning.

No live mailbox, no external network, no live model.
"""
from __future__ import annotations

import contextlib
import email.message
import json
import os
import unittest
from pathlib import Path
from unittest import mock

from dokimasia import (
    classify,
    investigator,
    investigator_worker,
    main as main_mod,
    policy,
)
from tests.instance_fixture import module_hooks
from tests.test_investigator_unit import _make_cfg

setUpModule, tearDownModule = module_hooks()

AUTH = {"dkim": "pass", "dmarc": "pass", "spf": "pass"}
SYNTH_IBAN_A = "NL91ABNA0417164300"
SYNTH_IBAN_B = "NL20INGB0001234567"
VALID_PROOF_A = {
    "verified": True,
    "exact_iban_match": True,
    "sender_domain_match": True,
    "auth_dmarc_or_dkim_pass": True,
    "iban": SYNTH_IBAN_A,
    "verified_domain": "supplier.example",
    "verified_url": "https://supplier.example/billing",
}
VALID_PROOF_B = {
    **VALID_PROOF_A,
    "iban": SYNTH_IBAN_B,
}
GROUNDED_OUTCOMES = [
    {"tool": "get_baselines_and_payments", "status": "observed", "items": 3, "complete": True},
]


def _make_raw_mail(
    *,
    sender: str = "Gardener <jan@tuinbedrijf.example>",
    subject: str = "Factuur tuinonderhoud",
    body: str = "Hierbij de factuur voor het snoeien van de heg.",
    message_id: str = "<msg-harden-a-1@tuinbedrijf.example>",
) -> bytes:
    msg = email.message.EmailMessage()
    msg["From"] = sender
    msg["To"] = "user@home.example"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 21 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = message_id
    msg["Authentication-Results"] = "imap.example.org; spf=pass; dkim=pass header.d=tuinbedrijf.example; dmarc=pass"
    msg.set_content(body)
    return msg.as_bytes()


class UnifiedCompoundSeatbeltTests(unittest.TestCase):
    """Finding 6.1: No early clearance route may bypass shared compound safeguards."""

    def test_sent_proof_cannot_bypass_freemail_reply_redirect_with_payment(self):
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "signal_codes": ["freemail_reply_to"],
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(
                verdict="review",
                confidence=0.82,
                category="bill",
                asks_for={"payment": True},
                payment_kind="manual_payment_request",
            ),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={"sent_solicitation_proof": True, "tool_outcomes": GROUNDED_OUTCOMES},
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertEqual(res["target_level"], 1)
        self.assertIn("reply_redirect_sensitive_ask", res["blocked_reasons"])
        self.assertIn("sent_evaluated", res["evidence_routes"])

    def test_sent_proof_cannot_bypass_non_freemail_independent_reply_redirect(self):
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "independent_reply_redirect": True,
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(
                verdict="review",
                confidence=0.80,
                asks_for={"personal_data": True},
            ),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={"sent_solicitation_proof": True, "tool_outcomes": GROUNDED_OUTCOMES},
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res["blocked_reasons"])

    def test_iban_website_proof_cannot_bypass_external_payment_link_or_reply_redirect(self):
        pay = {"accounts": [{"iban": SYNTH_IBAN_A}], "unknown_accounts": [SYNTH_IBAN_A]}
        res_link = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(category="bill", asks_for={"payment": True}),
            payment=pay,
            inv_result={"verdict": "safe", "confidence": 0.97},
            iban_website_proof=VALID_PROOF_A,
            links=[{"href": "https://pay-collect.evil.example/invoice/pay", "anchor": "Pay now"}],
        )
        self.assertEqual(res_link["outcome"], "keep_human")
        self.assertIn("external_payment_link", res_link["blocked_reasons"])

        res_redir = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "signal_codes": ["freemail_reply_to"],
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(category="bill", asks_for={"payment": True}),
            payment=pay,
            inv_result={"verdict": "safe", "confidence": 0.97},
            iban_website_proof=VALID_PROOF_A,
        )
        self.assertEqual(res_redir["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res_redir["blocked_reasons"])

    def test_org_baseline_and_aged_domain_cannot_bypass_compound_vetoes(self):
        res_org = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "signal_codes": ["freemail_reply_to"],
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            domain_relation={"dom": "supplier.example", "in_n": 10, "in_junk": 0},
        )
        self.assertEqual(res_org["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res_org["blocked_reasons"])

        res_aged = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "signal_codes": ["personal_domain_lookalike"],
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(category="bill", payment_kind="manual_payment_request"),
            payment={},
            links=[{"href": "https://pay-collect.evil.example/payment", "anchor": "Pay now"}],
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={
                "domain_intel": {
                    "supplier.example": {
                        "rdap": {"status": "ok", "age_days": 800},
                        "dns": {"has_dmarc": True, "dmarc_policy": "reject"},
                    }
                }
            },
        )
        self.assertEqual(res_aged["outcome"], "keep_human")
        self.assertIn("external_payment_link", res_aged["blocked_reasons"])

    def test_contradictory_website_iban_proof_blocks_contextual_iban_clear(self):
        pay = {"accounts": [{"iban": SYNTH_IBAN_A}], "anchor_status": "unknown", "source": "received_body"}
        res_mismatch = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(category="bill", asks_for={"payment": True}),
            payment=pay,
            inv_result={"verdict": "safe", "confidence": 0.96, "iban_context_logical": True},
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            iban_website_proof=VALID_PROOF_B,
            tool_evidence={"tool_outcomes": GROUNDED_OUTCOMES},
        )
        self.assertEqual(res_mismatch["outcome"], "keep_human")
        self.assertIn("iban_proof_mismatch", res_mismatch["blocked_reasons"])

        res_contradicted = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(category="bill", asks_for={"payment": True}),
            payment=pay,
            inv_result={"verdict": "safe", "confidence": 0.96, "iban_context_logical": True},
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            tool_evidence={"iban_website_contradicted": True, "tool_outcomes": GROUNDED_OUTCOMES},
        )
        self.assertEqual(res_contradicted["outcome"], "keep_human")

    def test_legitimate_non_redirected_sent_proof_still_clears(self):
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "auth": AUTH,
                "floor": "review",
                "facts": {"from_domain": "supplier.example", "registrable_domain": "supplier.example"},
            },
            verdict_obj=classify.Verdict(
                verdict="review",
                confidence=0.82,
                category="bill",
                asks_for={"payment": True},
                payment_kind="manual_payment_request",
            ),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={"sent_solicitation_proof": True, "tool_outcomes": GROUNDED_OUTCOMES},
        )
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res["reason"], "sent_solicitation_proof")


class StructuredToolGroundingTests(unittest.TestCase):
    """Finding 6.2: Empty/failed/unavailable/advisory tool calls never count as positive grounding."""

    def _make_belt(self, **kwargs):
        return investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="user@home.example",
            message_context={
                "facts": {
                    "from_addr": "alice@partner.example",
                    "from_domain": "partner.example",
                    "registrable_domain": "partner.example",
                },
                "auth": AUTH,
            },
            allowed_domains={"partner.example"},
            **kwargs,
        )

    def test_empty_thread_history_does_not_ground_ai_clearance(self):
        belt = self._make_belt()
        with mock.patch("dokimasia.imap_context.fetch_thread_context", return_value=[]):
            belt.call("get_thread_history", {"max_messages": 3})
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "empty")
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence=belt.evidence,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("grounded_ai_unavailable", res["evidence_routes"])

    def test_quota_exhausted_passive_intel_does_not_ground_ai_clearance(self):
        def _quota_intel(_domain):
            return {
                "domain": "partner.example",
                "rdap": {"status": "skipped", "reason": "quota_exhausted"},
                "ct": {"status": "skipped", "reason": "quota_exhausted"},
                "dns": {},
            }

        belt = self._make_belt(passive_intel_fn=_quota_intel)
        belt.call("get_passive_domain_intel", {"domain": "partner.example"})
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "unavailable")
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence=belt.evidence,
        )
        self.assertEqual(res["outcome"], "keep_human")

    def test_baselines_lookup_or_real_passive_intel_grounds_legitimate_cold_mail(self):
        # Wave 2C: an all-empty baseline result must classify as 'empty' and cannot grant free grounding.
        empty_belt = self._make_belt()
        empty_belt.call("get_baselines_and_payments", {})
        self.assertEqual(empty_belt.evidence["tool_outcomes"][-1]["status"], "empty")
        res_empty = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence=empty_belt.evidence,
        )
        self.assertEqual(res_empty["outcome"], "keep_human")

        # Real observed baseline data (e.g. measured relation history) classifies as 'observed' and grounds clearance.
        belt = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="user@home.example",
            message_context={
                "facts": {
                    "from_addr": "alice@partner.example",
                    "from_domain": "partner.example",
                    "registrable_domain": "partner.example",
                },
                "auth": AUTH,
                "relation": {"kind": "correspondent", "in_n": 3, "out_n": 1, "in_junk": 0},
            },
            allowed_domains={"partner.example"},
        )
        belt.call("get_baselines_and_payments", {})
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "observed")
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence=belt.evidence,
        )
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res["reason"], "grounded_ai_clear")

    def test_run_investigation_requires_affirmative_tool_grounding(self):
        final_safe = {
            "action": "final",
            "verdict": "safe",
            "confidence": 0.96,
            "pivot_detected": False,
            "solicitation_verified": False,
            "summary": "Looks safe",
            "reasoning": ["Benign request"],
            "evidence_refs": [],
        }
        trace = investigator.run_investigation(
            cfg=_make_cfg(),
            facts={"from_addr": "alice@partner.example", "from_domain": "partner.example"},
            auth={},
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            decision=policy.Decision(action="flag_only", level=1),
            transport=mock.Mock(return_value=final_safe),
        )
        self.assertEqual(trace["contract"]["outcome"], "keep_human")


class PendingLevel0InvestigationTests(unittest.TestCase):
    """Finding 7.1: Required level-0 investigations must adjudicate and fail closed on error/rejection."""

    def test_doubt_gate_sets_required_investigation_flag(self):
        # Level-0 first-time manual payment IBAN triggers required investigation.
        gate_iban = investigator.evaluate_doubt_gate(
            signals={"auth": AUTH, "floor": "safe", "facts": {"from_domain": "tuinbedrijf.example"}},
            verdict=classify.Verdict(
                verdict="safe",
                confidence=0.95,
                category="bill",
                payment_kind="manual_payment_request",
                asks_for={"payment": False},
            ),
            decision=policy.Decision(action="none", level=0),
            payment={"accounts": [{"iban": SYNTH_IBAN_A}], "anchor_status": "unknown", "source": "received_body"},
            identity_ctx={"maturity_tier": "mature_two_way"},
        )
        self.assertTrue(gate_iban["investigate"])
        self.assertTrue(gate_iban["hold_alert"])
        self.assertTrue(gate_iban["required_investigation"])
        self.assertIn("unanchored_or_changed_iban", gate_iban["reasons"])

        # High-risk level-2 is immediate protection, NOT a pending hold.
        gate_high = investigator.evaluate_doubt_gate(
            signals={"auth": AUTH, "floor": "suspicious", "hard": True},
            verdict=classify.Verdict(verdict="suspicious", confidence=0.90),
            decision=policy.Decision(action="flag_only", level=2),
        )
        self.assertTrue(gate_high["investigate"])
        self.assertFalse(gate_high["hold_alert"])
        self.assertFalse(bool(gate_high.get("required_investigation")))

    def test_level0_required_iban_adjudicates_both_logical_and_illogical_paths(self):
        base_kwargs = dict(
            phase1_level=0,
            phase1_verdict="safe",
            signals={
                "auth": AUTH,
                "floor": "safe",
                "facts": {"from_domain": "tuinbedrijf.example", "registrable_domain": "tuinbedrijf.example"},
            },
            verdict_obj=classify.Verdict(
                verdict="safe",
                confidence=0.95,
                category="bill",
                payment_kind="manual_payment_request",
                asks_for={"payment": False},
            ),
            payment={"accounts": [{"iban": SYNTH_IBAN_A}], "anchor_status": "unknown", "source": "received_body"},
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            tool_evidence={"tool_outcomes": GROUNDED_OUTCOMES},
            required_investigation=True,
        )

        # 1. Illogical IBAN MUST NOT return confirmed_safe; must escalate to keep_human level 1.
        res_illogical = investigator.verify_evidence_contract(
            inv_result={"verdict": "safe", "confidence": 0.95, "iban_context_logical": False},
            **base_kwargs,
        )
        self.assertEqual(res_illogical["outcome"], "keep_human")
        self.assertEqual(res_illogical["target_level"], 1)
        self.assertEqual(res_illogical["target_action"], "flag_only")
        self.assertEqual(res_illogical["reason"], "unverified_or_changed_iban")

        # 2. Logical first-time IBAN clears quietly AND returns observed_iban for baseline capture.
        res_logical = investigator.verify_evidence_contract(
            inv_result={"verdict": "safe", "confidence": 0.95, "iban_context_logical": True},
            **base_kwargs,
        )
        self.assertEqual(res_logical["outcome"], "iban_observed_clear")
        self.assertEqual(res_logical["target_level"], 0)
        self.assertEqual(res_logical["reason"], "iban_context_logical_clear")
        self.assertEqual(res_logical["observed_iban"], SYNTH_IBAN_A)

        # 3. Investigator error on required level-0 fails closed to keep_human level 1.
        res_err = investigator.verify_evidence_contract(
            inv_result={"verdict": "error", "confidence": 0.0},
            **base_kwargs,
        )
        self.assertEqual(res_err["outcome"], "keep_human")
        self.assertEqual(res_err["target_level"], 1)
        self.assertEqual(res_err["reason"], "investigator_error")

    def test_enqueue_fallback_outbox_handles_required_level0_job(self):
        executed: list[tuple[str, tuple]] = []

        class _FakeCur:
            rowcount = 1

            def execute(self, sql, params=None):
                executed.append((sql, params or ()))

        cur = _FakeCur()
        job = {
            "job_id": 77,
            "mailbox": "user@home.example",
            "uidvalidity": 10,
            "uid": 99,
            "message_id": "<lvl0-fail@example.org>",
            "hold_alert": True,
            "phase1_level": 0,
            "gate_reasons": ["unanchored_or_changed_iban"],
            "payload": {"required_investigation": True, "decision": {"reasons": []}},
        }
        inserted = investigator_worker._enqueue_fallback_outbox(cur, job, "lease_expired")
        self.assertTrue(inserted)
        self.assertEqual(len(executed), 1)
        params = executed[0][1]
        self.assertEqual(params[5], 1)  # target_level = 1
        self.assertEqual(params[6], "flag_only")
        self.assertEqual(params[7], "orange")


class DeferredLearningMainTests(unittest.TestCase):
    """Finding 7.2: Pending required investigations must defer all trust-bearing baseline updates."""

    def test_pending_level0_investigation_defers_learning_and_saves_snapshot(self):
        raw = _make_raw_mail(
            body="Kun je even bellen op +31612345678 over het voorstel?",
            message_id="<pending-learn-1@tuinbedrijf.example>",
        )
        import dataclasses
        cfg = _make_cfg()
        cfg = dataclasses.replace(cfg, imap=dataclasses.replace(cfg.imap, authserv_id="imap.example.org"))
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="notification",
            reasons=["follow-up"],
            asks_for={"off_channel": True},
        )

        from tests.test_end_to_end_vec_and_flood import _FakeBox, _FakeStore

        class _DummyDB:
            autocommit = True

            def cursor(self, *a, **kw):
                return contextlib.nullcontext(mock.Mock(fetchone=mock.Mock(return_value=(False,))))

        class _GateStore(_FakeStore):
            def __init__(self, **kw):
                super().__init__(**kw)
                self.db = _DummyDB()

            def review_feedback_get(self, *a, **kw):
                return None

            def uidvalidity(self, _mailbox):
                return 1

            def add_decision_alert(self, *a, **kw):
                pass

        class _FakeBaseline:
            def lookup(self, *_a, **_kw):
                return {"kind": "collega", "kind_source": "auto", "in_n": 4, "out_n": 2, "dev_kinds": []}

            def lookup_current(self, *_a, **_kw):
                return {"kind": "collega", "kind_source": "auto", "in_n": 4, "out_n": 2, "dev_kinds": []}

            def lookup_domain(self, *_a, **_kw):
                return None

        store = _GateStore(known={"heard_from": 4, "sent_to": 2})
        box = _FakeBox()
        box._raw = raw
        att_empty = {
            "link_hosts": [], "pdf_uri_hosts": [], "svg_link_hosts": [],
            "ics_link_hosts": [], "office_link_hosts": [], "active_content": [],
            "ocr_link_hosts": [], "ocr_text_excerpt": "", "ocr_used": False,
        }

        rec_infra = mock.Mock()
        rec_sender_style = mock.Mock(return_value={
            "drifted": False, "reasons": [], "summary": "", "known_link_domains": set(),
            "sample_n": 2, "features": {"link_domains": [], "attach_types": [], "mailer_family": "generic"},
            "prior_profile": {"sample_n": 2, "ask_counts": {}},
        })
        rec_domain_style = mock.Mock(return_value={
            "eligible": True, "updated": False, "sample_n": 2, "known_link_domains": set(),
            "prior_profile": {"sample_n": 2, "ask_counts": {}},
        })
        rec_disp = mock.Mock()
        rec_thread = mock.Mock()

        patches = [
            mock.patch("dokimasia.main.Store", _GateStore),
            mock.patch("dokimasia.main._investigator_harness_enabled", return_value=True),
            mock.patch("dokimasia.investigator_worker.can_enqueue", return_value=123),
            mock.patch("dokimasia.investigator_worker.enqueue_job", return_value=999),
            mock.patch("dokimasia.classify.api_key_from_env", return_value="test-key"),
            mock.patch("dokimasia.classify.call", return_value=verdict),
            mock.patch("dokimasia.actions.apply_decision", return_value={"mode": "flag", "flagged": False}),
            mock.patch("dokimasia.virustotal.lookup", return_value=[]),
            mock.patch("dokimasia.public_intel.check_local", return_value={}),
            mock.patch("dokimasia.attachment_text.inspect_attachments", return_value=([], [], [], att_empty)),
            mock.patch("dokimasia.tone.check_and_record", return_value={"drifted": False, "reasons": [], "summary": "", "lang": "nl"}),
            mock.patch("dokimasia.tone.record_sender_infra", rec_infra),
            mock.patch("dokimasia.tone.load_mailbox_profile", return_value=None),
            mock.patch("dokimasia.tone.mailbox_profile_line", return_value=""),
            mock.patch("dokimasia.tone.domain_peer_line", return_value=""),
            mock.patch("dokimasia.conversation.record_thread_turn", rec_thread),
            mock.patch("dokimasia.conversation.record_contact_display_name", rec_disp),
            mock.patch("dokimasia.conversation.check_and_update_sender_style", rec_sender_style),
            mock.patch("dokimasia.conversation.check_and_update_domain_style", rec_domain_style),
            mock.patch("dokimasia.conversation.lookup_identity_context", return_value={"maturity_tier": "mature_two_way"}),
            mock.patch("dokimasia.conversation.evaluate_thread_pivot", return_value={
                "known_thread": False, "initiated_by": "inbound", "cc_drop": False,
                "partial_cc_drop": False, "dormant_revival": False, "thread_channel_shift": False,
                "participant_shift": False, "ask_escalation": False, "reasons": [],
            }),
            mock.patch("dokimasia.campaign_metadata.evaluate_mailbox_flood", return_value={
                "flood_active": False, "just_triggered": False, "should_alert": False, "alert_text": "",
            }),
        ]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            main_mod.process_uid(cfg, store, box, 55, baseline=_FakeBaseline(), dry_run=False)

        # Immediate learning must NOT have executed while the investigation is pending!
        rec_infra.assert_not_called()
        rec_disp.assert_not_called()
        rec_thread.assert_not_called()
        # check_and_update_sender_style / domain_style were only called with dry_run=True pre-verdict.
        for call in rec_sender_style.call_args_list:
            self.assertTrue(call.kwargs.get("dry_run"), "sender style must not write while investigation is pending")
        for call in rec_domain_style.call_args_list:
            self.assertTrue(call.kwargs.get("dry_run"), "domain style must not write while investigation is pending")

        ev = store.evidences[55]
        self.assertTrue(ev.get("pending_investigation"))
        self.assertIn("deferred_learning", ev)
        self.assertIn("thread_turn_snapshot", ev)
        # Privacy check: zero raw mail body persisted in deferred_learning snapshot.
        self.assertNotIn("31612345678", json.dumps(ev))


def _load_pg_fixture():
    try:
        from tests.test_decisions_pg import DecisionFixture, SOCKET, db
        return DecisionFixture, SOCKET, db
    except Exception:
        return object, None, None


_DecisionFixture, _PG_SOCKET, _pg_db = _load_pg_fixture()


@unittest.skipUnless(
    bool(_PG_SOCKET) and Path(str(_PG_SOCKET)).exists(),
    "requires disposable decision PostgreSQL socket",
)
class DeferredLearningPgIntegrationTests(_DecisionFixture, unittest.TestCase):
    """Disposable-PG integration tests for idempotent deferred learning & human-override protection."""

    def setUp(self):
        super().setUp()
        self.mailbox = "child1@example.com"
        self.query(
            "TRUNCATE dokimasia.decision_audit, dokimasia.sender_infra, "
            "dokimasia.sender_style_profile, dokimasia.domain_style_profile, "
            "dokimasia.contact_identity_graph, dokimasia.thread_state RESTART IDENTITY CASCADE"
        )

    def _insert_pending_mail(self, uid: int, mid: str, *, from_addr: str = "jan@tuinbedrijf.example"):
        ev = {
            "pending_investigation": True,
            "deferred_learning": {
                "message_id": mid,
                "from_addr": from_addr,
                "from_domain": "tuinbedrijf.example",
                "domain": "tuinbedrijf.example",
                "display_name": "Jan Tuin",
                "auth_ok": True,
                "dmarc_pass": True,
                "established_contact": True,
                "intent": "personal",
                "asks_for": {"off_channel": True},
                "lang": "nl",
                "infra": {
                    "dkim_domain": "tuinbedrijf.example",
                    "dkim_selector": "s1",
                    "relay_domain": "tuinbedrijf.example",
                },
                "style_feats": {
                    "lang": "nl",
                    "formality": "informal",
                    "greetings": ["hoi"],
                    "phone_hashes": [],
                    "link_domains": [],
                    "attach_types": [],
                    "utc_hour": 10,
                    "dkim_domain": "tuinbedrijf.example",
                    "dkim_selector": "s1",
                    "relay_domain": "tuinbedrijf.example",
                    "mailer_family": "generic",
                },
            },
            "thread_turn_snapshot": {
                "message_id": mid,
                "refs": [],
                "subject_key_text": "tuinonderhoud",
                "from_addr": from_addr,
                "reply_to_domain": "tuinbedrijf.example",
                "cc_addrs": [],
                "asks_for": {"off_channel": True},
                "initiated_by": "external",
                "has_external_links": False,
                "has_attachments": False,
                "dmarc": "pass",
                "participant_shift": False,
            },
        }
        self.query(
            """INSERT INTO dokimasia.mail
                (mailbox, uidvalidity, uid, from_addr, message_id, first_seen, status, decision_evidence)
            VALUES (%s, %s, %s, %s, %s, 1, 'classified', %s)""",
            (self.mailbox, 1, uid, from_addr, mid, json.dumps(ev)),
        )

    def test_deferred_learning_commits_once_idempotently(self):
        from contextlib import closing
        from types import SimpleNamespace

        self._insert_pending_mail(101, "<def-learn-101@tuinbedrijf.example>")
        with closing(_pg_db()) as conn:
            store = SimpleNamespace(db=conn)
            # First commit succeeds and updates sender_infra + sender_style_profile + thread_state.
            self.assertTrue(investigator_worker._commit_deferred_learning(store, self.mailbox, 1, 101))
            self.assertTrue(investigator_worker._commit_deferred_thread_turn(store, self.mailbox, 1, 101))

            # Replay MUST be a no-op (strict idempotency).
            self.assertFalse(investigator_worker._commit_deferred_learning(store, self.mailbox, 1, 101))
            self.assertFalse(investigator_worker._commit_deferred_thread_turn(store, self.mailbox, 1, 101))

        rows_infra = self.query(
            "SELECT n FROM dokimasia.sender_infra WHERE mailbox = %s AND registrable_domain = 'tuinbedrijf.example'",
            (self.mailbox,),
        )
        self.assertEqual(rows_infra, [(1,)])

        rows_style = self.query(
            "SELECT sample_n FROM dokimasia.sender_style_profile WHERE mailbox = %s AND addr = 'jan@tuinbedrijf.example'",
            (self.mailbox,),
        )
        self.assertEqual(rows_style, [(1,)])

    def test_human_spam_audit_blocks_stale_deferred_learning(self):
        from contextlib import closing
        from types import SimpleNamespace

        mid = "<def-learn-spam-102@tuinbedrijf.example>"
        self._insert_pending_mail(102, mid)
        # Canonical production decision_audit format: kind='mail', source_id=f"{uidvalidity}:{uid}"
        self.query(
            """INSERT INTO dokimasia.decision_audit
                (actor, mailbox, kind, source_id, source_version, choice, result)
            VALUES ('human:portal', %s, 'mail', '1:102', '1', 'review_spam', 'ok')""",
            (self.mailbox,),
        )

        with closing(_pg_db()) as conn:
            store = SimpleNamespace(db=conn)
            self.assertFalse(investigator_worker._commit_deferred_learning(store, self.mailbox, 1, 102))
            self.assertFalse(investigator_worker._commit_deferred_thread_turn(store, self.mailbox, 1, 102))

        self.assertEqual(
            self.query("SELECT COUNT(*) FROM dokimasia.sender_infra WHERE mailbox = %s", (self.mailbox,)),
            [(0,)],
        )
        self.assertEqual(
            self.query("SELECT COUNT(*) FROM dokimasia.sender_style_profile WHERE mailbox = %s", (self.mailbox,)),
            [(0,)],
        )

        # Unrelated kind='research' audit row must NOT falsely block mail deferred learning.
        mid_ok = "<def-learn-ok-103@tuinbedrijf.example>"
        self._insert_pending_mail(103, mid_ok)
        self.query(
            """INSERT INTO dokimasia.decision_audit
                (actor, mailbox, kind, source_id, source_version, choice, result)
            VALUES ('human:portal', %s, 'research', '1:103', '1', 'review_spam', 'ok')""",
            (self.mailbox,),
        )
        with closing(_pg_db()) as conn:
            store = SimpleNamespace(db=conn)
            self.assertTrue(investigator_worker._commit_deferred_learning(store, self.mailbox, 1, 103))

    def test_expire_stale_held_jobs_recovers_non_held_required_level0_job(self):
        from contextlib import closing
        from types import SimpleNamespace

        self.query("TRUNCATE dokimasia.investigator_outbox, dokimasia.investigator_job RESTART IDENTITY CASCADE")
        self.query(
            """INSERT INTO dokimasia.investigator_job
                (mailbox, uidvalidity, uid, message_id, gate_reasons, phase1_level,
                 phase1_verdict, phase1_confidence, hold_alert, payload, status, created_at)
            VALUES (%s, 1, 205, '<stale-req-205@example.org>', ARRAY['flood_buried_alert_candidate'],
                    0, 'safe', 0.90, false, %s::jsonb, 'queued', now() - interval '2 hours')""",
            (self.mailbox, json.dumps({"required_investigation": True, "decision": {"reasons": []}})),
        )
        with closing(_pg_db()) as conn:
            store = SimpleNamespace(db=conn, dsn="disposable")
            expired = investigator_worker.expire_stale_held_jobs(store, self.mailbox, max_age_s=60)
        self.assertEqual(expired, 1)
        outbox = self.query(
            "SELECT outcome, target_level, target_action FROM dokimasia.investigator_outbox WHERE mailbox = %s AND uid = 205",
            (self.mailbox,),
        )
        self.assertEqual(outbox, [("fallback_alert", 1, "flag_only")])


class ReviewBlockerRegressionTests(unittest.TestCase):
    """Targeted regression tests for PR A code review Blockers #1, #3, and #4."""

    def test_non_iban_level0_required_investigation_clears_when_grounded_and_blocks_when_ungrounded(self):
        # Blocker #1: level-0 required investigation must NOT be vetoed as elevated_level.
        base = dict(
            phase1_level=0,
            phase1_verdict="safe",
            signals={
                "auth": AUTH,
                "floor": "safe",
                "facts": {"from_domain": "partner.example", "registrable_domain": "partner.example"},
            },
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.78, category="personal", asks_for={"personal_data": True}),
            payment={},
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            inv_result={"verdict": "safe", "confidence": 0.96},
            required_investigation=True,
        )
        cleared = investigator.verify_evidence_contract(
            tool_evidence={"tool_outcomes": GROUNDED_OUTCOMES},
            **base,
        )
        self.assertEqual(cleared["outcome"], "soft_clear")
        self.assertEqual(cleared["target_level"], 0)
        self.assertNotIn("elevated_level", cleared["blocked_reasons"])

        ungrounded = investigator.verify_evidence_contract(
            tool_evidence={"tool_outcomes": [{"tool": "get_thread_history", "status": "empty", "items": 0, "complete": True}]},
            **base,
        )
        self.assertEqual(ungrounded["outcome"], "keep_human")
        self.assertEqual(ungrounded["target_level"], 1)

    def test_unavailable_passive_intel_default_empty_dns_is_not_observed(self):
        # Blocker #3: passive_intel.lookup_domain_bundle default empty DNS dict must classify as unavailable.
        from dokimasia import passive_intel

        belt = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="user@home.example",
            message_context={
                "facts": {"from_addr": "a@partner.example", "from_domain": "partner.example", "registrable_domain": "partner.example"},
                "auth": AUTH,
            },
            allowed_domains={"partner.example"},
            passive_intel_fn=lambda _store, dom: passive_intel.lookup_domain_bundle(None, dom),
        )
        belt.call("get_passive_domain_intel", {"domain": "partner.example"})
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "unavailable")
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"auth": {}, "floor": "review", "facts": {"from_domain": "partner.example"}},
            verdict_obj=classify.Verdict(asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence=belt.evidence,
        )
        self.assertEqual(res["outcome"], "keep_human")

    def test_queue_rejected_level0_required_investigation_fails_closed_without_checked_or_learning(self):
        # Blocker #4: queue rejection on required level-0 fails closed to flag_only, skips Checked, defers learning.
        import dataclasses
        from tests.test_end_to_end_vec_and_flood import _FakeBox, _FakeStore

        raw = _make_raw_mail(
            body="Kun je even bellen over het voorstel?",
            message_id="<queue-rej-1@tuinbedrijf.example>",
        )
        cfg = _make_cfg()
        cfg = dataclasses.replace(
            cfg,
            imap=dataclasses.replace(cfg.imap, authserv_id="imap.example.org"),
            actions=dataclasses.replace(cfg.actions, mode="flag", mark_checked=True),
        )
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="notification",
            reasons=["follow-up"],
            asks_for={"off_channel": True},
        )

        class _DummyDB:
            autocommit = True

            def cursor(self, *a, **kw):
                return contextlib.nullcontext(mock.Mock(fetchone=mock.Mock(return_value=(False,))))

        class _GateStore(_FakeStore):
            def __init__(self, **kw):
                super().__init__(**kw)
                self.db = _DummyDB()

            def review_feedback_get(self, *a, **kw):
                return None

            def uidvalidity(self, _mailbox):
                return 1

            def add_decision_alert(self, *a, **kw):
                pass

        class _FakeBaseline:
            def lookup(self, *_a, **_kw):
                return {"kind": "collega", "kind_source": "auto", "in_n": 4, "out_n": 2, "dev_kinds": []}

            def lookup_current(self, *_a, **_kw):
                return {"kind": "collega", "kind_source": "auto", "in_n": 4, "out_n": 2, "dev_kinds": []}

            def lookup_domain(self, *_a, **_kw):
                return None

        store = _GateStore(known={"heard_from": 4, "sent_to": 2})
        box = _FakeBox()
        box._raw = raw
        att_empty = {
            "link_hosts": [], "pdf_uri_hosts": [], "svg_link_hosts": [],
            "ics_link_hosts": [], "office_link_hosts": [], "active_content": [],
            "ocr_link_hosts": [], "ocr_text_excerpt": "", "ocr_used": False,
        }
        m_checked = mock.Mock(return_value=True)
        m_infra = mock.Mock()
        m_apply = mock.Mock(return_value={"mode": "flag", "flagged": True})
        patches = [
            mock.patch("dokimasia.main.Store", _GateStore),
            mock.patch("dokimasia.main._investigator_harness_enabled", return_value=True),
            mock.patch("dokimasia.investigator_worker.can_enqueue", return_value=123),
            mock.patch("dokimasia.investigator_worker.enqueue_job", return_value=None),
            mock.patch("dokimasia.classify.api_key_from_env", return_value="test-key"),
            mock.patch("dokimasia.classify.call", return_value=verdict),
            mock.patch("dokimasia.actions.apply_decision", m_apply),
            mock.patch("dokimasia.actions.mark_checked", m_checked),
            mock.patch("dokimasia.virustotal.lookup", return_value=[]),
            mock.patch("dokimasia.public_intel.check_local", return_value={}),
            mock.patch("dokimasia.attachment_text.inspect_attachments", return_value=([], [], [], att_empty)),
            mock.patch("dokimasia.tone.check_and_record", return_value={"drifted": False, "reasons": [], "summary": "", "lang": "nl"}),
            mock.patch("dokimasia.tone.record_sender_infra", m_infra),
            mock.patch("dokimasia.tone.load_mailbox_profile", return_value=None),
            mock.patch("dokimasia.tone.mailbox_profile_line", return_value=""),
            mock.patch("dokimasia.tone.domain_peer_line", return_value=""),
            mock.patch("dokimasia.conversation.record_thread_turn"),
            mock.patch("dokimasia.conversation.record_contact_display_name"),
            mock.patch("dokimasia.conversation.check_and_update_sender_style", return_value={
                "drifted": False, "reasons": [], "summary": "", "known_link_domains": set(),
                "sample_n": 2, "features": {"link_domains": [], "attach_types": [], "mailer_family": "generic"},
                "prior_profile": {"sample_n": 2, "ask_counts": {}},
            }),
            mock.patch("dokimasia.conversation.check_and_update_domain_style", return_value={
                "eligible": True, "updated": False, "sample_n": 2, "known_link_domains": set(),
                "prior_profile": {"sample_n": 2, "ask_counts": {}},
            }),
            mock.patch("dokimasia.conversation.lookup_identity_context", return_value={"maturity_tier": "mature_two_way"}),
            mock.patch("dokimasia.conversation.evaluate_thread_pivot", return_value={
                "known_thread": False, "initiated_by": "inbound", "cc_drop": False,
                "partial_cc_drop": False, "dormant_revival": False, "thread_channel_shift": False,
                "participant_shift": False, "ask_escalation": False, "reasons": [],
            }),
            mock.patch("dokimasia.campaign_metadata.evaluate_mailbox_flood", return_value={
                "flood_active": False, "just_triggered": False, "should_alert": False, "alert_text": "",
            }),
        ]
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            action = main_mod.process_uid(cfg, store, box, 56, baseline=_FakeBaseline(), dry_run=False)

        self.assertEqual(action, "flag_only")
        flag_calls = [
            c for c in m_apply.call_args_list
            if getattr(c.kwargs.get("decision"), "action", None) == "flag_only"
        ]
        self.assertEqual(len(flag_calls), 1)
        self.assertEqual(flag_calls[0].kwargs["decision"].level, 1)
        m_checked.assert_not_called()
        m_infra.assert_not_called()
        self.assertTrue(store.evidences[56].get("required_investigation_fail_closed"))


if __name__ == "__main__":
    unittest.main()
