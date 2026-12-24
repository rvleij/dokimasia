"""Hardening PR C regression tests: presets, upgrade authority, measured norms, and replay parity."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import MagicMock, patch

from dokimasia import classify, config, escalation, investigator, policy
from scripts import replay_false_positives as replay


class InboundSupportIntakeTest(unittest.TestCase):
    def _clean_sig(self) -> dict:
        return {
            "floor": "safe",
            "hard": False,
            "hard_hits": [],
            "hits": [],
            "signal_codes": [],
            "new_sender": True,
            "first_contact": True,
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "local_submission": False},
            "facts": {
                "from_addr": "lead@prospect.example",
                "from_domain": "prospect.example",
                "registrable_domain": "prospect.example",
                "freemail": False,
            },
        }

    def _run_intake(self, *, verdict, sig=None, payment=None, relation=None, domain_relation=None, mailbox_profile=None):
        s = dict(self._clean_sig() if sig is None else sig)
        pay = {"changed": False, "accounts": [], "anchors": []} if payment is None else payment
        rel = {"in_n": 0, "out_n": 0, "in_junk": 0} if relation is None else relation
        contact = escalation.assess_contact(
            signals=s,
            verdict=verdict,
            body="Can you connect us to your specialist partner?",
            links=[],
            attachments=[],
            personal_score=0,
            facts=s.get("facts"),
            payment=pay,
            relation=rel,
            domain_relation=domain_relation,
            mailbox_profile=mailbox_profile,
        )
        sig_out, dec = escalation.contact_decision(verdict, s, contact)
        gate = investigator.evaluate_doubt_gate(
            verdict=verdict,
            signals=sig_out,
            decision=dec,
            identity_ctx={"maturity_tier": "first_contact"},
            payment=pay,
            mailbox_profile=mailbox_profile,
        )
        return contact, sig_out, dec, gate

    def test_inbound_support_suppresses_clean_referral_only_end_to_end(self):
        v = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="correspondence",
            asks_for={"third_party_referral": True},
        )
        support = config.MailboxProfileCfg(policy_preset="inbound_support")
        balanced = config.MailboxProfileCfg(policy_preset="balanced")

        contact_sup, _sig_sup, dec_sup, gate_sup = self._run_intake(verdict=v, mailbox_profile=support)
        self.assertEqual(contact_sup["intent"], [])
        self.assertEqual(contact_sup["evidence"], [])
        self.assertEqual(dec_sup.level, 0)
        self.assertFalse(gate_sup["investigate"])

        contact_bal, _sig_bal, dec_bal, gate_bal = self._run_intake(verdict=v, mailbox_profile=balanced)
        self.assertIn("third_party_referral", contact_bal["intent"])
        self.assertEqual(dec_bal.level, 1)
        self.assertTrue(gate_bal["investigate"])

    def test_inbound_support_preserves_review_for_low_confidence_mixed_asks_and_risky_mail(self):
        support = config.MailboxProfileCfg(policy_preset="inbound_support")

        # Confidence below 0.90 still flags for review.
        v_low = classify.Verdict(
            verdict="safe", confidence=0.87, category="correspondence",
            asks_for={"third_party_referral": True},
        )
        _c, _s, dec_low, gate_low = self._run_intake(verdict=v_low, mailbox_profile=support)
        self.assertEqual(dec_low.level, 1)
        self.assertTrue(gate_low["investigate"])

        # Referral combined with any sensitive ask still raises review.
        for ask in ("credentials", "payment", "personal_data", "off_channel", "paid_service"):
            with self.subTest(other_ask=ask):
                v_mix = classify.Verdict(
                    verdict="safe", confidence=0.97, category="correspondence",
                    asks_for={"third_party_referral": True, ask: True},
                )
                _c, _s, dec_mix, gate_mix = self._run_intake(verdict=v_mix, mailbox_profile=support)
                self.assertEqual(dec_mix.level, 1)
                self.assertTrue(gate_mix["investigate"])

        # Prior junk history or payment accounts still block suppression.
        v_ref = classify.Verdict(
            verdict="safe", confidence=0.96, category="correspondence",
            asks_for={"third_party_referral": True},
        )
        _c, _s, dec_junk, _g = self._run_intake(
            verdict=v_ref, relation={"in_n": 1, "out_n": 0, "in_junk": 1}, mailbox_profile=support,
        )
        self.assertEqual(dec_junk.level, 1)

        _c, _s, dec_dom_junk, _g = self._run_intake(
            verdict=v_ref, domain_relation={"dom": "prospect.example", "in_n": 2, "in_junk": 1},
            mailbox_profile=support,
        )
        self.assertEqual(dec_dom_junk.level, 1)

        _c, _s, dec_iban, _g = self._run_intake(
            verdict=v_ref,
            payment={"changed": False, "accounts": [{"iban": "NL91ABNA0417164300"}], "anchors": []},
            mailbox_profile=support,
        )
        self.assertEqual(dec_iban.level, 1)


class StrictPersonalReciprocityTest(unittest.TestCase):
    def _first_iban_inputs(self):
        auth_pass = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "local_submission": False}
        sig = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "hits": [],
            "signal_codes": ["payment_iban_unverified"],
            "auth": auth_pass,
            "facts": {
                "from_addr": "billing@vendor.example",
                "from_domain": "vendor.example",
                "registrable_domain": "vendor.example",
                "freemail": False,
            },
        }
        pay = {
            "changed": False,
            "uncertain": False,
            "anchors": [],
            "unknown_accounts": [],
            "accounts": [{"iban": "NL91ABNA0417164300"}],
            "anchor_status": "none",
            "attachment_coverage": [],
        }
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.93,
            category="bill",
            asks_for={"payment": True},
            payment_kind="routine_invoice",
        )
        inv = {
            "verdict": "safe",
            "confidence": 0.94,
            "iban_context_logical": True,
            "pivot_detected": False,
            "evidence_refs": ["sender_history"],
        }
        tool_ev = {
            "tools_called": ["get_sender_history"],
            "tool_outcomes": [{"tool": "get_sender_history", "status": "observed", "relevant_count": 4}],
        }
        return sig, pay, verdict, inv, tool_ev

    def test_strict_personal_blocks_inbound_only_14d_domain_history_but_allows_outbound_reciprocity(self):
        sig, pay, verdict, inv, tool_ev = self._first_iban_inputs()
        now = datetime.now(timezone.utc)
        inbound_only_dom = {
            "dom": "vendor.example",
            "in_n": 6,
            "out_n": 0,
            "in_junk": 0,
            "first_seen": now - timedelta(days=30),
            "last_seen": now - timedelta(days=1),
        }

        strict_res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence=tool_ev,
            domain_relation=inbound_only_dom,
            mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
            require_tool_grounding=True,
        )
        self.assertEqual(strict_res["outcome"], "keep_human")
        self.assertEqual(strict_res["target_level"], 1)

        # Balanced still allows established 30-day org domain history.
        balanced_res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence=tool_ev,
            domain_relation=inbound_only_dom,
            mailbox_profile=config.MailboxProfileCfg(policy_preset="balanced"),
            require_tool_grounding=True,
        )
        self.assertEqual(balanced_res["outcome"], "iban_observed_clear")
        self.assertEqual(balanced_res["reason"], "iban_context_logical_clear")

        # Outbound reciprocity on the domain (out_n >= 1) unlocks strict_personal.
        two_way_dom = dict(inbound_only_dom, out_n=1)
        strict_dom_out = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence=tool_ev,
            domain_relation=two_way_dom,
            mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
            require_tool_grounding=True,
        )
        self.assertEqual(strict_dom_out["outcome"], "iban_observed_clear")

        # Direct two-way contact OR Sent solicitation proof also unlocks strict_personal.
        strict_two_way = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence=tool_ev,
            relation={"in_n": 2, "out_n": 1, "in_junk": 0},
            mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
            require_tool_grounding=True,
        )
        self.assertEqual(strict_two_way["outcome"], "iban_observed_clear")

        strict_sent = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence={**tool_ev, "sent_solicitation_proof": True},
            mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
            require_tool_grounding=True,
        )
        self.assertEqual(strict_sent["outcome"], "iban_observed_clear")


class UpgradeAuthorityTest(unittest.TestCase):
    def test_softened_heuristics_cannot_independently_authorize_quarantine_move(self):
        for code in ("opaque_click_wrapper", "lookalike_domain_soft"):
            for p1_level in (0, 1):
                with self.subTest(code=code, phase1_level=p1_level):
                    res = investigator.upgrade_action(
                        p1_level, 3, signals={"signal_codes": [code]}, payment={},
                    )
                    self.assertEqual(res, ("flag_only", "red", "uncorroborated"))

    def test_hard_and_high_confidence_signals_still_corroborate_quarantine_move(self):
        expected = [
            (["link_text_mismatch"], "deceptive_link"),
            (["qr_lookalike_domain"], "deceptive_link"),
            (["ocr_lookalike_domain"], "deceptive_link"),
            (["lookalike_domain"], "impersonation"),
            (["brand_mismatch"], "impersonation"),
            (["personal_display_impersonation"], "impersonation"),
            (["personal_domain_lookalike"], "impersonation"),
            (["payment_iban_changed"], "payment_change"),
            (["weaponized_attachment_active_content"], "known_threat"),
            (["opaque_click_wrapper", "lookalike_domain"], "impersonation"),
        ]
        for codes, basis in expected:
            with self.subTest(codes=codes):
                self.assertEqual(
                    investigator.upgrade_action(1, 3, signals={"signal_codes": codes}, payment={}),
                    ("move_review", "red", basis),
                )


class MeasuredMailboxNormsTest(unittest.TestCase):
    def test_compact_mailbox_norms_filters_small_samples_and_strips_pii(self):
        self.assertIsNone(investigator._compact_mailbox_norms(None))
        self.assertIsNone(investigator._compact_mailbox_norms({"total_mails": 4, "derived_archetype": "personal"}))

        raw = {
            "mailbox": "private@example.invalid",
            "window_days": 90,
            "total_mails": 240,
            "derived_archetype": "personal_mixed",
            "cold_rate": 0.1842,
            "two_way_ratio": 0.6254,
            "user_initiation_rate": 0.4129,
            "top_link_domains": ["secret-bank.example", "clinic.example"],
            "intent_dist": {
                "correspondence": 0.45,
                "bill": 0.25,
                "newsletter": 0.15,
                "notification": 0.10,
                "recruiter": 0.05,
                "bad key with spaces": 0.99,
            },
            "ask_rate_by_type": {
                "payment": 0.12,
                "attachment_open": 0.08,
                "personal_data": 0.03,
                "paid_service": 0.02,
                "credentials": 0.005,
            },
        }
        compact = investigator._compact_mailbox_norms(raw)
        self.assertIsNotNone(compact)
        assert compact is not None
        self.assertEqual(compact["window_days"], 90)
        self.assertEqual(compact["total_mails"], 240)
        self.assertEqual(compact["derived_archetype"], "personal_mixed")
        self.assertEqual(compact["cold_rate"], 0.184)
        self.assertEqual(compact["two_way_ratio"], 0.625)
        self.assertEqual(compact["user_initiation_rate"], 0.413)
        self.assertEqual(len(compact["top_intents"]), 4)
        self.assertNotIn("bad key with spaces", compact["top_intents"])
        self.assertEqual(len(compact["top_asks"]), 4)
        dumped = json.dumps(compact)
        self.assertNotIn("private@example.invalid", dumped)
        self.assertNotIn("secret-bank.example", dumped)
        self.assertNotIn("clinic.example", dumped)

    def test_initial_prompt_and_run_investigation_include_measured_norms(self):
        facts = {
            "from_addr": "a@partner.example",
            "from_domain": "partner.example",
            "registrable_domain": "partner.example",
            "subject": "Status update",
        }
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "local_submission": False}
        sig = {"floor": "review", "hard": False, "hard_hits": [], "hits": [], "signal_codes": [], "auth": auth}
        verdict = classify.Verdict(verdict="safe", confidence=0.91, category="correspondence")
        dec = policy.Decision(level=1, action="flag_only", route="", colour="orange", kind="review", alert=True, reasons=[])
        raw_profile = {
            "mailbox": "user@example.invalid",
            "window_days": 90,
            "total_mails": 120,
            "derived_archetype": "business_ap",
            "cold_rate": 0.31,
            "two_way_ratio": 0.55,
            "top_link_domains": ["private-erp.example"],
            "intent_dist": {"bill": 0.6, "correspondence": 0.4},
            "ask_rate_by_type": {"payment": 0.42},
        }
        prompt = investigator.build_investigator_initial_prompt(
            nonce="testnonce",
            facts=facts,
            auth=auth,
            signals=sig,
            verdict_obj=verdict,
            decision=dec,
            body="Hello",
            mailbox_profile=config.MailboxProfileCfg(),
            mailbox_norms=raw_profile,
        )
        self.assertIn('"measured_norms"', prompt)
        self.assertIn('"business_ap"', prompt)
        self.assertNotIn("user@example.invalid", prompt)
        self.assertNotIn("private-erp.example", prompt)

        # Verify run_investigation auto-loads measured norms via tone.load_mailbox_profile.
        seen_prompts: list[str] = []

        def fake_transport(messages, _llm_cfg):
            seen_prompts.append(messages[1]["content"])
            return {
                "content": json.dumps({
                    "action": "final",
                    "verdict": "review",
                    "confidence": 0.85,
                    "summary": "Needs review",
                    "reasoning": ["Checked norms"],
                    "evidence_refs": [],
                }),
                "model": "test-model",
                "tokens_in": 10,
                "tokens_out": 10,
            }

        cfg = MagicMock()
        cfg.imap = MagicMock(mailbox="user@example.invalid")
        cfg.folders = MagicMock(sent="Sent", archive="Archive")
        cfg.mailbox_profile = config.MailboxProfileCfg()
        cfg.llm = config.LlmCfg(base_url="http://127.0.0.1:1/v1", model="test-model", key_env="NONE")
        cfg.investigator_llm = config.InvestigatorLlmCfg(max_steps=2, wall_clock_s=10.0)
        store = MagicMock()

        with patch("dokimasia.tone.load_mailbox_profile", return_value=raw_profile) as loader:
            investigator.run_investigation(
                cfg=cfg,
                store=store,
                box=None,
                mailbox="user@example.invalid",
                facts=facts,
                auth=auth,
                signals=sig,
                verdict_obj=verdict,
                decision=dec,
                body="Hello",
                transport=fake_transport,
            )
        loader.assert_called_once_with(store, "user@example.invalid")
        self.assertEqual(len(seen_prompts), 1)
        self.assertIn('"measured_norms"', seen_prompts[0])
        self.assertIn('"derived_archetype": "business_ap"', seen_prompts[0])
        self.assertNotIn("private-erp.example", seen_prompts[0])


class BackwardCompatibleReplayProbesTest(unittest.TestCase):
    def test_multi_mailbox_probes_passes_all_current_probes(self):
        res = replay.multi_mailbox_probes()
        self.assertTrue(res["supported"])
        self.assertEqual(res["unsupported_probes"], [])
        self.assertEqual(res["presets_covered"], 4)
        self.assertEqual(res["passed"]["count"], res["passed"]["total"])
        self.assertGreaterEqual(res["passed"]["total"], 8)
        self.assertTrue(res["checks"]["strict_personal_inbound_only_iban_held"])
        self.assertTrue(res["checks"]["inbound_support_referral_not_held"])
        self.assertTrue(res["checks"]["missing_or_empty_grounding_blocked"])

    def test_multi_mailbox_probes_degrades_gracefully_without_mailbox_profile_cfg(self):
        # Simulate pre-rebalance config module lacking MailboxProfileCfg.
        real_hasattr = hasattr

        def fake_hasattr(obj, name):
            if obj is config and name in ("MailboxProfileCfg", "VALID_POLICY_PRESETS"):
                return False
            return real_hasattr(obj, name)

        with patch("builtins.hasattr", side_effect=fake_hasattr):
            res = replay.multi_mailbox_probes()
        self.assertFalse(res["supported"])
        self.assertEqual(res["presets_covered"], 0)
        self.assertIn("strict_personal_cold_iban_held", res["unsupported_probes"])
        self.assertIn("inbound_support_referral_not_held", res["unsupported_probes"])
        self.assertIn("non_rspamd_two_way_cleared", res["checks"])
        self.assertNotIn("strict_personal_cold_iban_held", res["checks"])


if __name__ == "__main__":
    unittest.main()
