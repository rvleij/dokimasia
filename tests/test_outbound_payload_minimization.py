"""PR 2.4 (External Review #5a & #5b): Synthetic-marker outbound payload minimization tests,
opaque IBAN handle verification, and distinct iban_observed_clear vs iban_verified_clear checks.
"""
from __future__ import annotations

import json
import unittest
from unittest.mock import patch

from dokimasia import (
    a2a_client,
    classify,
    config,
    investigator,
    investigator_worker,
    tactic_memory,
    web_verify,
)


CANARY_ROLE = "CANARY_ROLE_DESCRIPTION_9911"
CANARY_IBAN = "NL91ABNA0417164300"
CANARY_MAILBOX = "canary-owner@private-home.invalid"
CANARY_OTHER_MB = "other-user@isolated-box.invalid"
CANARY_PHONE = "+31 6 98765432"
CANARY_ARCHETYPE = "canary_norm_archetype"


def _fake_decision(level: int = 1):
    return type("Decision", (), {
        "level": level,
        "action": "flag_only" if level >= 1 else "none",
        "route": "",
        "colour": "orange" if level >= 1 else "",
        "kind": "info",
        "alert": level >= 1,
        "reasons": [],
        "bill": None,
    })()


class OutboundPayloadMinimizationTests(unittest.TestCase):
    def test_config_parses_and_validates_outbound_minimization_toggles(self) -> None:
        default_mp = config._mailbox_profile({"policy_preset": "strict_personal", "role_description": CANARY_ROLE})
        self.assertTrue(default_mp.share_role_description)
        self.assertTrue(default_mp.share_measured_norms)

        strict_mp = config._mailbox_profile({
            "policy_preset": "strict_personal",
            "role_description": CANARY_ROLE,
            "share_role_description": False,
            "share_measured_norms": False,
        })
        self.assertFalse(strict_mp.share_role_description)
        self.assertFalse(strict_mp.share_measured_norms)
        self.assertEqual(strict_mp.policy_preset, "strict_personal")

        with self.assertRaises(ValueError):
            config._mailbox_profile({"share_role_description": "no"})
        with self.assertRaises(ValueError):
            config._mailbox_profile({"share_measured_norms": 0})

    def test_stage1_prompt_honors_share_role_description(self) -> None:
        default_mp = config.MailboxProfileCfg(
            role_description=CANARY_ROLE,
            policy_preset="strict_personal",
            share_role_description=True,
        )
        strict_mp = config.MailboxProfileCfg(
            role_description=CANARY_ROLE,
            policy_preset="strict_personal",
            share_role_description=False,
        )
        line_default = classify.mailbox_role_profile_line(default_mp)
        line_strict = classify.mailbox_role_profile_line(strict_mp)
        self.assertIn(CANARY_ROLE, line_default)
        self.assertNotIn(CANARY_ROLE, line_strict)
        self.assertIn("strict_personal", line_strict)

    def test_stage2_initial_prompt_and_toolbelt_omit_raw_iban_and_honor_minimization(self) -> None:
        strict_mp = config.MailboxProfileCfg(
            role_description=CANARY_ROLE,
            policy_preset="strict_personal",
            share_role_description=False,
            share_measured_norms=False,
        )
        default_mp = config.MailboxProfileCfg(
            role_description=CANARY_ROLE,
            policy_preset="strict_personal",
            share_role_description=True,
            share_measured_norms=True,
        )
        norms = {
            "window_days": 90,
            "total_mails": 42,
            "derived_archetype": CANARY_ARCHETYPE,
            "cold_rate": 0.15,
            "two_way_ratio": 0.72,
            "top_intents": {"invoice": 0.5},
        }
        payment = {
            "accounts": [{"iban": CANARY_IBAN, "quoted": False}],
            "unknown_accounts": [CANARY_IBAN],
            "anchors": [],
            "changed": False,
            "uncertain": False,
            "source": "received_attachment",
        }
        facts = {
            "from_addr": "billing@vendor.example",
            "from_domain": "vendor.example",
            "registrable_domain": "vendor.example",
            "subject": "Invoice 2026-101",
        }
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}
        signals = {"floor": "review", "hard": False, "signal_codes": ["unanchored_iban"]}
        verdict_obj = classify.Verdict(verdict="review", confidence=0.8, category="bill", asks_for={"payment": True})

        # Default config: role_description & measured_norms present, RAW IBAN ABSENT (replaced by opaque iban_1)
        init_default = investigator.build_investigator_initial_prompt(
            nonce="n01",
            facts=facts,
            auth=auth,
            signals=signals,
            verdict_obj=verdict_obj,
            decision=_fake_decision(1),
            body="Please see attached PDF invoice.",
            payment=payment,
            web_verify_enabled=True,
            mailbox_profile=default_mp,
            mailbox_norms=norms,
        )
        self.assertIn(CANARY_ROLE, init_default)
        self.assertIn(CANARY_ARCHETYPE, init_default)
        self.assertIn('"unverified_iban_refs"', init_default)
        self.assertIn('"iban_1"', init_default)
        self.assertNotIn(CANARY_IBAN, init_default)
        self.assertNotIn('"unverified_ibans"', init_default)
        self.assertNotIn(CANARY_MAILBOX, init_default)
        self.assertNotIn(CANARY_OTHER_MB, init_default)

        # Strict minimized config: role_description, measured_norms, AND raw IBAN all ABSENT
        init_strict = investigator.build_investigator_initial_prompt(
            nonce="n02",
            facts=facts,
            auth=auth,
            signals=signals,
            verdict_obj=verdict_obj,
            decision=_fake_decision(1),
            body="Please see attached PDF invoice.",
            payment=payment,
            web_verify_enabled=True,
            mailbox_profile=strict_mp,
            mailbox_norms=norms,
        )
        self.assertNotIn(CANARY_ROLE, init_strict)
        self.assertNotIn(CANARY_ARCHETYPE, init_strict)
        self.assertNotIn('"measured_norms"', init_strict)
        self.assertNotIn(CANARY_IBAN, init_strict)
        self.assertIn('"policy_preset": "strict_personal"', init_strict)
        self.assertIn('"unverified_iban_refs"', init_strict)

        # Worker payload also strips role_description when share_role_description=False
        payload = investigator_worker.build_job_payload(
            facts=facts,
            auth=auth,
            signals=signals,
            verdict=verdict_obj,
            decision=_fake_decision(1),
            links=[],
            attachments=["invoice.pdf"],
            payment=payment,
            mailbox_profile=strict_mp,
        )
        self.assertNotIn("role_description", payload["mailbox_profile"])
        self.assertIs(payload["mailbox_profile"]["share_role_description"], False)
        self.assertIs(payload["mailbox_profile"]["share_measured_norms"], False)

    def test_toolbelt_opaque_iban_handle_resolves_locally_and_never_echoes_raw_iban(self) -> None:
        captured: list[dict] = []

        def fake_verify(store, mailbox, *, iban, sender_domain, auth, cfg):
            captured.append({"iban": iban, "sender_domain": sender_domain})
            return {
                "verified": True,
                "iban": iban,
                "verified_domain": sender_domain,
                "verified_url": f"https://{sender_domain}/contact",
                "reason": "matched_official_website",
                "cached": False,
            }

        with patch("dokimasia.tone.load_mailbox_profile", return_value={
            "total_mails": 50,
            "derived_archetype": CANARY_ARCHETYPE,
            "cold_rate": 0.1,
        }):
            belt = investigator.ToolBelt(
                store=object(),
                box=None,
                mailbox=CANARY_MAILBOX,
                message_context={
                    "facts": {
                        "from_addr": "billing@vendor.example",
                        "from_domain": "vendor.example",
                        "registrable_domain": "vendor.example",
                    },
                    "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                    "payment": {
                        "accounts": [{"iban": CANARY_IBAN}],
                        "unknown_accounts": [CANARY_IBAN],
                        "anchors": [],
                        "changed": False,
                    },
                },
                allowed_domains={"vendor.example"},
                web_verify_iban_fn=fake_verify,
                share_measured_norms=False,
            )
            base_res = belt.call("get_baselines_and_payments", {})
            base_json = json.dumps(base_res)
            self.assertNotIn(CANARY_IBAN, base_json)
            self.assertNotIn(CANARY_ARCHETYPE, base_json)
            self.assertEqual(base_res["baselines"]["payment"]["unverified_iban_refs"], ["iban_1"])

            verify_res = belt.call("verify_sender_website_iban", {"iban_ref": "iban_1"})
            self.assertTrue(verify_res["ok"])
            self.assertTrue(verify_res["verified"])
            self.assertEqual(verify_res["iban_ref"], "iban_1")
            self.assertNotIn(CANARY_IBAN, json.dumps(verify_res))
            self.assertEqual(captured, [{"iban": CANARY_IBAN, "sender_domain": "vendor.example"}])
            # Internal evidence keeps the verified IBAN locally for deterministic verify_evidence_contract
            self.assertEqual(belt.evidence["iban_website_proof"]["iban"], CANARY_IBAN)

            bad_ref = belt.call("verify_sender_website_iban", {"iban_ref": "iban_99"})
            self.assertFalse(bad_ref["ok"])
            self.assertEqual(bad_ref["error"], "unknown_iban_ref")

    def test_other_outbound_boundaries_strip_canaries(self) -> None:
        # 1. Web search query strips email, IBAN, phone, URLs
        q = web_verify.sanitize_search_query(
            f"Vendor Corp {CANARY_MAILBOX} {CANARY_IBAN} {CANARY_PHONE} https://evil.test/track"
        )
        self.assertNotIn(CANARY_MAILBOX, q)
        self.assertNotIn(CANARY_IBAN, q)
        self.assertNotIn("98765432", q)
        self.assertNotIn("evil.test", q)

        # 2. Tactic memory strips email, IBAN, phone, URLs
        t = tactic_memory.sanitize_tactic_text(
            f"Fake invoice from {CANARY_MAILBOX} pay {CANARY_IBAN} call {CANARY_PHONE} https://evil.test/pay"
        )
        self.assertNotIn(CANARY_MAILBOX, t)
        self.assertNotIn(CANARY_IBAN, t)
        self.assertNotIn("98765432", t)
        self.assertNotIn("evil.test", t)

        # 3. A2A entity-only default payload omits sender address, subject, excerpt, and IBAN
        a2a_payload = a2a_client.build_a2a_payload(
            "entity_only",
            question=f"Is vendor.example legit? {CANARY_IBAN} {CANARY_MAILBOX}",
            context={
                "facts": {
                    "from_addr": CANARY_MAILBOX,
                    "from_domain": "vendor.example",
                    "registrable_domain": "vendor.example",
                    "subject": f"Private {CANARY_ROLE}",
                },
                "claimed_org": "Vendor BV",
                "category": "bill",
                "asks_for": {"payment": True},
                "signal_codes": ["unanchored_iban"],
                "body_excerpt": f"Pay {CANARY_IBAN} or call {CANARY_PHONE}",
            },
        )
        a2a_json = json.dumps(a2a_payload)
        self.assertNotIn(CANARY_IBAN, a2a_json)
        self.assertNotIn(CANARY_MAILBOX, a2a_json)
        self.assertNotIn(CANARY_ROLE, a2a_json)
        self.assertNotIn("98765432", a2a_json)

    def test_iban_observed_clear_vs_iban_verified_clear_distinction(self) -> None:
        payment = {
            "accounts": [{"iban": CANARY_IBAN, "quoted": False}],
            "unknown_accounts": [],
            "anchors": [],
            "changed": False,
            "uncertain": False,
        }
        sig = {
            "floor": "review",
            "hard": False,
            "signal_codes": [],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_domain": "vendor.example", "registrable_domain": "vendor.example"},
        }
        verdict = classify.Verdict(verdict="review", confidence=0.8, category="bill", asks_for={"payment": True})
        inv_res = {
            "verdict": "safe",
            "confidence": 0.94,
            "pivot_detected": False,
            "solicitation_verified": False,
            "iban_context_logical": True,
            "summary": "Logical supplier invoice",
            "reasoning": ["Established supplier"],
            "evidence_refs": ["sender_history"],
        }
        tool_ev = {
            "tool_outcomes": [{"tool": "get_sender_history", "status": "observed", "items": 3, "complete": True}],
        }

        # 1. Contextual clearance -> iban_observed_clear + iban_trust_level='observed'
        obs_contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result=inv_res,
            tool_evidence=tool_ev,
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(obs_contract["outcome"], "iban_observed_clear")
        self.assertEqual(obs_contract["reason"], "iban_context_logical_clear")
        self.assertEqual(obs_contract["iban_trust_level"], "observed")

        # 2. Independent HTTPS website proof -> iban_verified_clear + iban_trust_level='verified'
        ver_contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig,
            verdict_obj=verdict,
            payment=payment,
            inv_result=inv_res,
            tool_evidence=tool_ev,
            iban_website_proof={
                "verified": True,
                "exact_iban_match": True,
                "sender_domain_match": True,
                "auth_dmarc_or_dkim_pass": True,
                "iban": CANARY_IBAN,
                "verified_domain": "vendor.example",
                "verified_url": "https://vendor.example/contact",
            },
        )
        self.assertEqual(ver_contract["outcome"], "iban_verified_clear")
        self.assertEqual(ver_contract["reason"], "iban_website_proof_verified")
        self.assertEqual(ver_contract["iban_trust_level"], "verified")


if __name__ == "__main__":
    unittest.main()
