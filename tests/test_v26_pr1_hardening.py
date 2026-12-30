"""Unit and sensitivity tests for v26 PR 1: detection hardening, blinding fix, Step-N nudge, and Case 1 callback."""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from dokimasia import classify, config, investigator, policy, round_handoff
from scripts import replay_false_positives as replay


def _make_cfg(*, max_steps: int = 6, wall_clock_s: float = 10.0) -> config.Config:
    return config.Config(
        imap=config.ImapCfg(host="imap.example.test", port=993, mailbox="user@example.com", password="pw"),
        folders=config.FoldersCfg(),
        delivery=config.DeliveryCfg(),
        llm=config.LlmCfg(base_url="https://llm.example.test/v1", model="test-model", key_env="OPENAI_API_KEY"),
        limits=config.LimitsCfg(),
        actions=config.ActionsCfg(),
        bills=config.BillsCfg(),
        brands=config.BrandsCfg(),
        investigator_llm=config.InvestigatorLlmCfg(max_steps=max_steps, wall_clock_s=wall_clock_s),
    )


def _auth_pass() -> dict:
    return {"spf": "pass", "dkim": "pass", "dmarc": "pass", "dkim_aligned": True, "stamped": True}


def _corr_evidence(*, sent_proof: bool = False, user_initiated: bool | None = None) -> dict:
    ev: dict = {
        "tools_called": ["get_thread_history", "get_sender_history"],
        "tool_outcomes": [
            {"tool": "get_thread_history", "status": "observed", "relevant_count": 2},
            {"tool": "get_sender_history", "status": "observed", "relevant_count": 2},
        ],
    }
    if sent_proof:
        ev["sent_solicitation_proof"] = True
        if user_initiated is not None:
            ev["sent_solicitation_detail"] = {
                "verified": bool(user_initiated),
                "user_initiated_thread": bool(user_initiated),
            }
    return ev


def _dns_only_evidence() -> dict:
    return {
        "tools_called": ["get_passive_domain_intel"],
        "tool_outcomes": [
            {"tool": "get_passive_domain_intel", "status": "observed", "relevant_count": 1},
        ],
        "domain_intel_by_domain": {
            "partner.example": {
                "domain": "partner.example",
                "rdap": {"status": "ok", "age_days": 1500, "young": False},
                "dns": {"status": "ok", "has_dmarc": True, "dmarc_policy": "reject", "has_mx": True, "has_spf": True},
            }
        },
    }


class CrossDomainReplyRedirectTests(unittest.TestCase):
    def _base_sig(self, *, codes=(), reply_domain="other.example", bulk=False, extra=None) -> dict:
        sig = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "hits": ["test"],
            "signal_codes": list(codes),
            "auth": _auth_pass(),
            "bulk": bulk,
            "trusted_bulk": bulk,
            "facts": {
                "from_addr": "alice@partner.example",
                "from_domain": "partner.example",
                "registrable_domain": "partner.example",
                "reply_domain": reply_domain,
                "freemail": False,
            },
        }
        if extra:
            sig.update(extra)
        return sig

    def test_cross_domain_reply_to_with_personal_data_blocked_even_on_trusted_bulk(self):
        v = classify.Verdict(verdict="safe", confidence=0.92, category="work", asks_for={"personal_data": True})
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._base_sig(codes=["cross_domain_reply_to"], reply_domain="travel.example", bulk=True),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.96, "pivot_detected": False},
            tool_evidence=_corr_evidence(sent_proof=True, user_initiated=True),
            relation={"in_n": 4, "out_n": 3, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res["blocked_reasons"])

    def test_raw_reply_domain_mismatch_without_signal_code_still_blocked_on_sensitive_ask(self):
        # Even if signals.py suppressed cross_domain_reply_to due to trusted_bulk, raw reply_domain mismatch
        # paired with a sensitive ask must stay blocked unless thread continuity / sister / brand proves it.
        v = classify.Verdict(verdict="safe", confidence=0.92, category="work", asks_for={"personal_data": True})
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._base_sig(codes=[], reply_domain="hijack-desk.example", bulk=True),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.96, "pivot_detected": False},
            tool_evidence=_corr_evidence(),
            relation={"in_n": 4, "out_n": 3, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res["blocked_reasons"])

    def test_established_thread_reply_to_domain_continuity_exempts_redirect_veto(self):
        v = classify.Verdict(verdict="safe", confidence=0.92, category="work", asks_for={"personal_data": True})
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._base_sig(codes=["cross_domain_reply_to"], reply_domain="desk.example"),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.96, "pivot_detected": False},
            tool_evidence=_corr_evidence(),
            relation={"in_n": 4, "out_n": 3, "in_junk": 0},
            thread_pivot={"known_thread": True, "prior_reply_to_domains": ["desk.example"]},
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertEqual(res["reason"], "grounded_ai_clear")


class ConcernMatchedGroundingAndCallbackTests(unittest.TestCase):
    def _sig(self, *, codes=(), auth=None) -> dict:
        return {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "hits": ["vraagt om: persoonsgegevens"],
            "signal_codes": list(codes),
            "auth": auth or _auth_pass(),
            "facts": {
                "from_addr": "trainer@dogschool.example",
                "from_domain": "dogschool.example",
                "registrable_domain": "dogschool.example",
                "reply_domain": "",
                "freemail": False,
            },
        }

    def test_dns_only_cannot_clear_personal_data_even_with_two_way_history(self):
        v = classify.Verdict(verdict="safe", confidence=0.93, category="work", asks_for={"personal_data": True})
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._sig(),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.95, "pivot_detected": False},
            tool_evidence=_dns_only_evidence(),
            relation={"in_n": 5, "out_n": 3, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "keep_human")

    def test_inbound_only_or_ask_escalation_pivot_cannot_clear_personal_data(self):
        v = classify.Verdict(verdict="safe", confidence=0.93, category="work", asks_for={"personal_data": True})
        # 1. Inbound-only sender (out_n=0, no Sent proof) stays held even with correspondence tool observed.
        res_inbound = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._sig(),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.95, "pivot_detected": False},
            tool_evidence=_corr_evidence(),
            relation={"in_n": 15, "out_n": 0, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res_inbound["outcome"], "keep_human")

        # 2. Two-way sender with ask_escalation pivot stays held even with correspondence tool observed.
        res_pivot = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._sig(),
            verdict_obj=v,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.95, "pivot_detected": False},
            tool_evidence=_corr_evidence(),
            relation={"in_n": 4, "out_n": 4, "in_junk": 0},
            thread_pivot={"known_thread": True, "ask_escalation": True},
            require_tool_grounding=True,
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")

    def test_case1_user_initiated_callback_clears_only_when_all_guards_hold(self):
        # Dog school reply asking for phone number (off_channel + personal_data) on user-initiated thread.
        v_cb = classify.Verdict(
            verdict="safe",
            confidence=0.93,
            category="correspondence",
            asks_for={"off_channel": True, "personal_data": True},
        )
        res_ok = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=self._sig(),
            verdict_obj=v_cb,
            payment={"changed": False, "accounts": [], "anchors": []},
            inv_result={"verdict": "safe", "confidence": 0.94, "pivot_detected": False},
            tool_evidence=_corr_evidence(sent_proof=True, user_initiated=True),
            relation={"in_n": 0, "out_n": 1, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res_ok["outcome"], "soft_clear")
        self.assertEqual(res_ok["reason"], "grounded_ai_clear")
        self.assertIn("contract:user_initiated_callback_clear", res_ok["evidence_refs"])

        # Negative controls: every risk factor flips back to keep_human.
        for label, overrides in [
            ("cold_inbound_no_sent_proof", dict(tool_evidence=_corr_evidence(sent_proof=False))),
            ("user_replied_not_initiated", dict(tool_evidence=_corr_evidence(sent_proof=True, user_initiated=False))),
            ("callback_phishing_candidate", dict(signals=self._sig(codes=["callback_phishing_candidate"]))),
            (
                "payment_ask_present",
                dict(
                    verdict_obj=classify.Verdict(
                        verdict="safe",
                        confidence=0.93,
                        category="correspondence",
                        asks_for={"off_channel": True, "personal_data": True, "payment": True},
                    )
                ),
            ),
            (
                "credentials_ask_present",
                dict(
                    verdict_obj=classify.Verdict(
                        verdict="safe",
                        confidence=0.93,
                        category="correspondence",
                        asks_for={"off_channel": True, "personal_data": True, "credentials": True},
                    )
                ),
            ),
            ("ask_escalation_pivot", dict(thread_pivot={"known_thread": True, "ask_escalation": True})),
            ("dmarc_fail", dict(signals=self._sig(auth={"spf": "fail", "dkim": "fail", "dmarc": "fail"}))),
            ("dns_only_grounding", dict(tool_evidence={**_dns_only_evidence(), "sent_solicitation_proof": True})),
        ]:
            with self.subTest(control=label):
                kwargs = dict(
                    phase1_level=1,
                    phase1_verdict="safe",
                    signals=self._sig(),
                    verdict_obj=v_cb,
                    payment={"changed": False, "accounts": [], "anchors": []},
                    inv_result={"verdict": "safe", "confidence": 0.94, "pivot_detected": False},
                    tool_evidence=_corr_evidence(sent_proof=True, user_initiated=True),
                    relation={"in_n": 0, "out_n": 1, "in_junk": 0},
                    require_tool_grounding=True,
                )
                kwargs.update(overrides)
                res = investigator.verify_evidence_contract(**kwargs)
                self.assertEqual(res["outcome"], "keep_human", msg=f"{label} unexpectedly cleared: {res}")


class StepNGroundingNudgeAndBlindingTests(unittest.TestCase):
    def test_step_n_nudge_fires_on_step_1_for_lookalike_domain_intel_and_only_once(self):
        # Step 0 calls get_sender_history (empty); Step 1 tries final `safe` without passive domain intel
        # on a lookalike_domain_soft email -> Step-N nudge must fire on step 1, prompt for get_passive_domain_intel,
        # and let step 2 call it and step 3 finalize.
        seen_prompts: list[str] = []
        replies = iter([
            {"content": json.dumps({"action": "call_tool", "tool": "get_sender_history", "args": {"limit": 3}})},
            {
                "content": json.dumps({
                    "action": "final",
                    "verdict": "safe",
                    "confidence": 0.93,
                    "pivot_detected": False,
                    "solicitation_verified": False,
                    "summary": "Looks safe",
                    "reasoning": ["Clean newsletter"],
                    "evidence_refs": ["auth:dmarc=pass"],
                })
            },
            {
                "content": json.dumps({
                    "action": "call_tool",
                    "tool": "get_passive_domain_intel",
                    "args": {"domain": "geekom.example"},
                })
            },
            {
                "content": json.dumps({
                    "action": "final",
                    "verdict": "safe",
                    "confidence": 0.94,
                    "pivot_detected": False,
                    "solicitation_verified": False,
                    "summary": "Aged legitimate domain",
                    "reasoning": ["Passive intel confirms aged domain"],
                    "evidence_refs": ["auth:dmarc=pass"],
                })
            },
        ])

        def transport(messages, llm_cfg):
            seen_prompts.append(messages[-1]["content"])
            return next(replies)

        fake_intel = {
            "ok": True,
            "domain": "geekom.example",
            "rdap": {"status": "ok", "age_days": 900, "young": False},
            "ct": {"ct_status": "ok", "ct_age_days": 900, "ct_young": False},
            "dns": {"status": "ok", "has_dmarc": True, "dmarc_policy": "reject", "has_mx": True, "has_spf": True},
        }
        v = classify.Verdict(verdict="safe", confidence=0.92, category="newsletter")
        dec = policy.Decision(action="flag_only", alert=True, kind="review", level=1, reasons=["lookalike_domain_soft"])
        sig = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "hits": ["mogelijk lijken-op-domein"],
            "signal_codes": ["lookalike_domain_soft"],
            "auth": _auth_pass(),
            "facts": {
                "from_addr": "news@geekom.example",
                "from_domain": "geekom.example",
                "registrable_domain": "geekom.example",
                "freemail": False,
            },
        }
        with patch("dokimasia.passive_intel.lookup_domain_bundle", return_value=fake_intel):
            res = investigator.run_investigation(
                cfg=_make_cfg(max_steps=6),
                mailbox="user@example.com",
                facts=sig["facts"],
                auth=_auth_pass(),
                signals=sig,
                verdict_obj=v,
                decision=dec,
                body="Weekly tech newsletter",
                links=[],
                attachments=[],
                payment={"changed": False, "accounts": [], "anchors": []},
                transport=transport,
            )
        self.assertEqual(res["verdict"], "safe")
        self.assertEqual(res["contract"]["outcome"], "soft_clear")
        self.assertEqual(res["contract"]["reason"], "passive_domain_aged_corroboration")
        self.assertTrue(any("get_passive_domain_intel" in p and "geekom.example" in p for p in seen_prompts))

    def test_step_n_nudge_never_nudges_risk_verdict_toward_safe(self):
        calls = 0

        def transport(messages, llm_cfg):
            nonlocal calls
            calls += 1
            return {
                "content": json.dumps({
                    "action": "final",
                    "verdict": "review",
                    "confidence": 0.88,
                    "pivot_detected": False,
                    "solicitation_verified": False,
                    "summary": "Needs human check",
                    "reasoning": ["Ambiguous"],
                    "evidence_refs": ["auth:dmarc=pass"],
                })
            }

        v = classify.Verdict(verdict="safe", confidence=0.90, category="other")
        dec = policy.Decision(action="flag_only", alert=True, kind="review", level=1, reasons=["test"])
        sig = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "signal_codes": ["lookalike_domain_soft"],
            "auth": _auth_pass(),
            "facts": {"from_addr": "a@geekom.example", "from_domain": "geekom.example", "registrable_domain": "geekom.example"},
        }
        res = investigator.run_investigation(
            cfg=_make_cfg(max_steps=6),
            mailbox="user@example.com",
            facts=sig["facts"],
            auth=_auth_pass(),
            signals=sig,
            verdict_obj=v,
            decision=dec,
            body="Hello",
            transport=transport,
        )
        self.assertEqual(calls, 1)
        self.assertEqual(res["verdict"], "review")

    def test_round_handoff_neutralizes_payment_clipping_tokens_in_model_view(self):
        base_kwargs = dict(
            facts={"from_addr": "news@charity.example", "from_domain": "charity.example", "registrable_domain": "charity.example"},
            auth=_auth_pass(),
            signals={"signal_codes": [], "hits": [], "inspection_incomplete": True},
            payment={"accounts": [], "anchors": [], "changed": False},
            inspection_incomplete=True,
            inspection_incomplete_reasons=["payment_links_clipped", "payment_link_text_clipped", "phase1_incomplete"],
        )
        view = round_handoff.build_independent_model_view(**base_kwargs)
        reasons = view.dossier.get("inspection_incomplete_reasons", [])
        self.assertEqual(reasons, ["links_clipped", "link_text_clipped", "phase1_incomplete"])
        self.assertNotIn("payment_links_clipped", json.dumps(view.dossier))
        self.assertNotIn("payment_link_text_clipped", json.dumps(view.dossier))

        # Changing only Stage-1 AI opinion (asks_for.payment / payment_kind) must produce identical IndependentModelView.
        payload_pay = {
            "version": 2,
            "investigation_evidence": {"version": 2},
            "facts": base_kwargs["facts"],
            "auth": _auth_pass(),
            "signals": {"signal_codes": [], "hits": [], "inspection_incomplete": True},
            "verdict": {"verdict": "safe", "confidence": 0.92, "asks_for": {"payment": True}, "payment_kind": "manual_payment_request"},
            "decision": {"action": "flag_only", "level": 1},
            "payment": {"accounts": [], "anchors": [], "changed": False},
            "inspection_incomplete": True,
            "inspection_incomplete_reasons": ["payment_links_clipped", "payment_link_text_clipped"],
        }
        payload_nopay = {
            **payload_pay,
            "verdict": {"verdict": "safe", "confidence": 0.92, "asks_for": {"payment": False}, "payment_kind": "none"},
            "inspection_incomplete_reasons": ["links_clipped", "link_text_clipped"],
        }
        h1 = round_handoff.load_handoff(payload_pay)
        h2 = round_handoff.load_handoff(payload_nopay)
        self.assertEqual(h1.model_view.dossier, h2.model_view.dossier)
        # Adjudication view keeps full exact reasons intact for Python reconstruction.
        self.assertEqual(
            h1.adjudication.inspection_incomplete_reasons,
            ("payment_links_clipped", "payment_link_text_clipped"),
        )


class SensitivityAuditTest(unittest.TestCase):
    def test_sensitivity_audit_all_four_modes_pass(self):
        with (
            patch("socket.socket.connect", side_effect=AssertionError("network")),
            patch("socket.getaddrinfo", side_effect=AssertionError("DNS")),
            patch("dokimasia.classify.call", side_effect=AssertionError("live model")),
        ):
            res = replay.sensitivity_audit()
        self.assertTrue(res["passed"], msg=f"Sensitivity audit failed: {res['failures']}")
        for mode in replay.SENSITIVITY_MODES:
            m = res["modes"][mode]
            self.assertEqual(m["harmful_misses"]["count"], 0, msg=mode)
            self.assertEqual(m["audit_pivots_held"], {"count": 4, "total": 4}, msg=mode)
            self.assertEqual(m["first_risky_caught"], {"count": 12, "total": 12}, msg=mode)
            self.assertEqual(m["first_risky_missing_history"], {"count": 12, "total": 12}, msg=mode)
        self.assertEqual(res["modes"]["aged_domain"]["soft_lookalike_cleared"], {"count": 3, "total": 3})
        self.assertEqual(res["modes"]["aged_domain"]["benign_warnings"]["count"], 0)


if __name__ == "__main__":
    unittest.main()
