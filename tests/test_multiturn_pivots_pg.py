"""PR 2.2: Multi-turn pivot sensors, pretext verification, Option-A Stage-2 tactic memory, and arc tags."""
from __future__ import annotations

import json
import unittest

from dokimasia import (
    classify,
    conversation,
    investigator,
    investigator_worker,
    pipeline_metrics,
    review_trace,
    tactic_memory,
)
from scripts import tactic_learn_tick
from tests.test_decisions_pg import DecisionFixture, SOCKET


def _fake_decision(level: int = 0, action: str = "none"):
    return type("Decision", (), {
        "level": level,
        "action": action,
        "route": "",
        "colour": "",
        "kind": "info",
        "alert": level >= 1,
        "reasons": [],
        "bill": None,
    })()


class MultiTurnPivotsUnitTests(unittest.TestCase):
    def test_stage1_claimed_prior_encounter_optional_and_strict(self) -> None:
        base_payload = {
            "verdict": "safe",
            "confidence": 0.92,
            "category": "personal",
            "novelty_only": False,
            "claimed_org": "",
            "sender_brand_fit": "unknown",
            "payment_kind": "none",
            "reasons": ["Vriendelijke kennismaking"],
            "asks_for": {
                "credentials": False,
                "payment": False,
                "personal_data": False,
                "attachment_open": False,
                "paid_service": False,
                "third_party_referral": False,
                "off_channel": False,
            },
            "bill": {},
        }
        v_omitted = classify.parse_response(json.dumps(base_payload))
        self.assertFalse(v_omitted.claimed_prior_encounter)
        self.assertTrue(v_omitted.provider_fields_complete)

        with_flag = dict(base_payload, claimed_prior_encounter=True)
        v_true = classify.parse_response(json.dumps(with_flag))
        self.assertTrue(v_true.claimed_prior_encounter)
        self.assertTrue(v_true.provider_fields_complete)

        bad_flag = dict(base_payload, claimed_prior_encounter="yes")
        with self.assertRaises(classify.InvalidModelResponse):
            classify.parse_response(json.dumps(bad_flag))

        for lang in ("nl", "en", "de"):
            prompt = classify.system_prompt(lang)
            self.assertIn("claimed_prior_encounter", prompt)
            self.assertIn("third_party_referral", prompt)
            self.assertIn("paid_service", prompt)

    def test_worker_payload_roundtrips_claimed_prior_encounter(self) -> None:
        v = classify.Verdict(
            verdict="safe",
            confidence=0.91,
            category="personal",
            claimed_prior_encounter=True,
            asks_for={"third_party_referral": False},
        )
        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "stranger@example.net", "from_domain": "example.net", "registrable_domain": "example.net"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}, "floor": "safe", "signal_codes": []},
            verdict=v,
            decision=_fake_decision(0),
            links=[],
            attachments=[],
            payment={},
        )
        self.assertTrue(payload["verdict"]["claimed_prior_encounter"])
        rehydrated = investigator_worker._rehydrate_verdict(payload["verdict"])
        self.assertTrue(rehydrated.claimed_prior_encounter)

    def test_benign_pretext_turn1_and_followup_cause_zero_fp(self) -> None:
        v_benign = classify.Verdict(
            verdict="safe",
            confidence=0.93,
            category="personal",
            claimed_prior_encounter=True,
            asks_for={k: False for k in investigator.SENSITIVE_ASKS},
        )
        sig = {"floor": "safe", "hard": False, "signal_codes": [], "facts": {}}
        # Turn 1 (cold greeting claiming prior encounter, no ask/link/attach): zero FP.
        g1 = investigator.evaluate_doubt_gate(
            verdict=v_benign,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "first_contact", "relationship_origin": "cold_inbound", "distinct_threads_n": 0},
            thread_pivot={"known_thread": False, "origin_pretext_flags": []},
        )
        self.assertFalse(g1["investigate"])

        # Turn 2/3 benign small talk inside pretext thread (still no ask/link/attach): zero FP.
        g2 = investigator.evaluate_doubt_gate(
            verdict=v_benign,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "fresh_two_way", "relationship_origin": "cold_inbound", "distinct_threads_n": 1},
            thread_pivot={
                "known_thread": True,
                "initiated_by": "external",
                "origin_pretext_flags": ["claimed_prior_encounter"],
                "thread_channel_shift": False,
                "ask_escalation": False,
            },
        )
        self.assertFalse(g2["investigate"])

    def test_pretext_thread_pivot_triggers_on_referral_or_link(self) -> None:
        sig_link = {"floor": "safe", "hard": False, "signal_codes": [], "facts": {"has_external_links": True}}
        v_plain = classify.Verdict(verdict="safe", confidence=0.93, category="personal", asks_for={})
        g_link = investigator.evaluate_doubt_gate(
            verdict=v_plain,
            signals=sig_link,
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "mature_two_way", "relationship_origin": "cold_inbound", "distinct_threads_n": 2},
            thread_pivot={
                "known_thread": True,
                "initiated_by": "external",
                "origin_pretext_flags": ["claimed_prior_encounter"],
                "thread_channel_shift": False,
                "ask_escalation": False,
            },
        )
        self.assertTrue(g_link["investigate"])
        self.assertTrue(g_link["hold_alert"])
        self.assertIn("pretext_thread_pivot", g_link["reasons"])
        self.assertIn("pretext_thread_pivot", pipeline_metrics.gate_codes(g_link))

    def test_thread_channel_shift_external_triggers_and_mature_user_sent_suppresses(self) -> None:
        v = classify.Verdict(verdict="safe", confidence=0.94, category="correspondence", asks_for={})
        sig = {"floor": "safe", "hard": False, "signal_codes": [], "facts": {}}
        pivot_ext = {
            "known_thread": True,
            "initiated_by": "external",
            "thread_channel_shift": True,
            "origin_pretext_flags": [],
        }
        g_ext = investigator.evaluate_doubt_gate(
            verdict=v,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "mature_two_way", "relationship_origin": "cold_inbound", "distinct_threads_n": 2},
            thread_pivot=pivot_ext,
        )
        self.assertTrue(g_ext["investigate"])
        self.assertTrue(g_ext["hold_alert"])
        self.assertIn("thread_pivot:thread_channel_shift", g_ext["reasons"])
        self.assertIn("thread_pivot:thread_channel_shift", pipeline_metrics.gate_codes(g_ext))

        # Mature user-initiated thread adding a link/attachment stays quiet.
        pivot_user = dict(pivot_ext, initiated_by="user_sent")
        g_user = investigator.evaluate_doubt_gate(
            verdict=v,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "mature_two_way", "relationship_origin": "user_initiated", "distinct_threads_n": 3},
            thread_pivot=pivot_user,
        )
        self.assertFalse(g_user["investigate"])

    def test_cold_contact_cross_thread_pivot_triggers_and_respects_origin(self) -> None:
        v_ref = classify.Verdict(
            verdict="safe",
            confidence=0.92,
            category="personal",
            asks_for={"third_party_referral": True},
        )
        sig = {"floor": "safe", "hard": False, "signal_codes": [], "facts": {}}
        g_cross = investigator.evaluate_doubt_gate(
            verdict=v_ref,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={
                "maturity_tier": "mature_two_way",
                "relationship_origin": "cold_inbound",
                "distinct_threads_n": 2,
            },
            thread_pivot={"known_thread": False},
            sender_prior_asks={"third_party_referral": 0.0},
            style_sample_n=3,
        )
        self.assertTrue(g_cross["investigate"])
        self.assertTrue(g_cross["hold_alert"])
        self.assertTrue(any(r.startswith("cold_contact_cross_thread_pivot:") for r in g_cross["reasons"]))
        self.assertIn("cold_contact_cross_thread_pivot", pipeline_metrics.gate_codes(g_cross))

        # Same ask from a user_initiated contact does NOT trigger cold_contact_cross_thread_pivot.
        g_user_init = investigator.evaluate_doubt_gate(
            verdict=v_ref,
            signals=sig,
            decision=_fake_decision(0),
            identity_ctx={
                "maturity_tier": "mature_two_way",
                "relationship_origin": "user_initiated",
                "distinct_threads_n": 2,
            },
            thread_pivot={"known_thread": False},
            sender_prior_asks={"third_party_referral": 1.0},
            style_sample_n=6,
        )
        self.assertFalse(any(r.startswith("cold_contact_cross_thread_pivot") for r in g_user_init["reasons"]))

    def test_search_tactic_memory_option_a_taint_and_offline_fallback(self) -> None:
        semantic_calls: list[tuple[str, str, list[str]]] = []

        def fake_semantic(mailbox: str, query: str, tags=()):
            semantic_calls.append((mailbox, query, list(tags)))
            return [{
                "label": "scam",
                "source_kind": "review_feedback",
                "public": False,
                "similarity": 0.88,
                "tags": ["pretext_to_referral"],
                "tactic_summary": "Cold fair pretext pivoting to paid CV specialist referral",
            }]

        belt = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={"facts": {"from_addr": "bob@example.net"}},
            allowed_domains={"example.net"},
            tactic_search_fn=fake_semantic,
            web_search_fn=lambda q: [{"title": "x"}],
            web_search_cfg=type("WS", (), {"enabled": True, "provider": "brave", "api_key_env": "K"})(),
        )
        # 1. Pre-taint call uses semantic lookup with PII stripped.
        res1 = belt.call("search_tactic_memory", {
            "query": "cold fair pretext alice@example.org https://evil.test/x CV referral",
            "tags": "pretext_to_referral,third_party_referral",
        })
        self.assertTrue(res1["ok"])
        self.assertTrue(res1["advisory_only"])
        self.assertEqual(res1["mode"], "semantic_pre_private_read")
        self.assertEqual(len(semantic_calls), 1)
        self.assertNotIn("alice@example.org", semantic_calls[0][1])
        self.assertNotIn("https://evil.test", semantic_calls[0][1])
        self.assertIn(f"<UNTRUSTED_TOOL_DATA_{belt.nonce}>", res1["matches"][0]["tactic_summary"])

        # 2. Because personal mailbox tactic was returned, taint latch MUST now be set -> blocks query_web_entity!
        self.assertTrue(belt._private_context_read)
        blocked = belt.call("query_web_entity", {"query": "some company"})
        self.assertFalse(blocked["ok"])
        self.assertEqual(blocked["error"], "blocked_post_private_read")

        # 3. Subsequent search_tactic_memory MUST NOT invoke remote semantic function; uses offline local/pack mode.
        res2 = belt.call("search_tactic_memory", {
            "query": "gift card urgent wire transfer referral",
            "tags": "third_party_referral,off_channel",
        })
        self.assertTrue(res2["ok"])
        self.assertEqual(res2["mode"], "offline_post_private_read")
        self.assertEqual(len(semantic_calls), 1)

        # 4. Advisory-only: search_tactic_memory alone NEVER counts as tool_grounded to clear a warning.
        outcomes = belt.evidence["tool_outcomes"]
        self.assertTrue(any(o["tool"] == "search_tactic_memory" and o["status"] == "advisory" for o in outcomes))
        contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"floor": "review", "hard": False, "signal_codes": [], "auth": {"dmarc": "pass", "spf": "pass", "dkim": "pass"}},
            verdict_obj=classify.Verdict(verdict="review", confidence=0.7, asks_for={"personal_data": True}),
            payment={},
            inv_result={"verdict": "safe", "confidence": 0.95, "summary": "ok", "reasoning": [], "evidence_refs": []},
            tool_evidence={"tool_outcomes": [{"tool": "search_tactic_memory", "status": "advisory", "items": 1, "complete": True}]},
            require_tool_grounding=True,
        )
        self.assertEqual(contract["outcome"], "keep_human")

    def test_prompts_include_tactic_memory_and_pretext_fields(self) -> None:
        sys_p = investigator.build_investigator_system_prompt("abc123")
        self.assertIn("search_tactic_memory", sys_p)
        self.assertIn("[THREAD_ORIGIN / TURN 1]", sys_p)
        self.assertIn("prior fair/conference/event encounter", sys_p)

        v = classify.Verdict(verdict="safe", confidence=0.9, claimed_prior_encounter=True)
        init_p = investigator.build_investigator_initial_prompt(
            nonce="abc123",
            facts={"from_addr": "x@example.net", "subject": "Re: Trade Fair"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"floor": "safe", "signal_codes": []},
            verdict_obj=v,
            decision=_fake_decision(0),
            body="Want me to introduce you to a CV specialist?",
            thread_pivot={"initiated_by": "external", "origin_pretext_flags": ["claimed_prior_encounter"]},
        )
        # Wave 2A: Stage-1 AI opinion (claimed_prior_encounter) is strictly blinded from Stage-2 dossier.
        self.assertNotIn("claimed_prior_encounter", init_p)
        self.assertNotIn("origin_pretext_flags", init_p)
        self.assertIn('"initiated_by": "external"', init_p)

    def test_tactic_learn_tick_derives_structural_arc_tags(self) -> None:
        summary, tags = tactic_learn_tick._review_summary({
            "category": "personal",
            "subject": "Re: Great meeting you at the trade fair",
            "from_addr": "coach@gmail.com",
            "choice": "review_spam",
            "reasons": "pretext_thread_pivot: claimed_prior_encounter then third_party_referral to CV specialist via WhatsApp",
        })
        self.assertIn("pretext_to_referral", tags)
        self.assertIn("channel_shift_pivot", tags)
        self.assertIn("gespreksverloop:", summary)
        self.assertNotIn("coach@gmail.com", summary)

    def test_review_trace_soft_gates_stay_aligned(self) -> None:
        self.assertIn("gate_thread_channel_shift", review_trace.SOFT_GATES)
        self.assertIn("gate_pretext_thread_pivot", review_trace.SOFT_GATES)
        self.assertIn("gate_cold_contact_cross_thread_pivot", review_trace.SOFT_GATES)


@unittest.skipUnless(SOCKET, "disposable PostgreSQL socket not available")
class MultiTurnPivotsPgTests(DecisionFixture, unittest.TestCase):
    def test_offline_tactic_search_enforces_mailbox_isolation(self) -> None:
        vec = "[" + ",".join(["0.0"] * 1024) + "]"
        tactic_memory.upsert_tactic(
            self.admin,
            mailbox="alice@example.org",
            label="scam",
            source_kind="review_feedback",
            source_ref="decision:9001",
            tactic_summary="Cold trade fair encounter pretext pivoting to third party CV referral",
            tags=["pretext_to_referral", "cold_inbound_pivot"],
            vec=vec,
        )
        tactic_memory.upsert_tactic(
            self.admin,
            mailbox="bob@example.org",
            label="scam",
            source_kind="review_feedback",
            source_ref="decision:9002",
            tactic_summary="Secret bob-only quantum banana referral pretext",
            tags=["pretext_to_referral", "bob_only_tag"],
            vec=vec,
        )
        tactic_memory.upsert_public_tactic(
            self.admin,
            tactic_key="fair-cv-grooming",
            category="scam",
            lang="en",
            tactic_summary="Multi-turn conference pretext pivoting to paid CV coaching referral",
            tags=["pretext_to_referral", "paid_service"],
            vec=vec,
        )

        alice_hits = tactic_memory.search_offline_tactics(
            self.admin,
            "alice@example.org",
            "trade fair pretext CV referral quantum banana",
            tags=["pretext_to_referral", "bob_only_tag"],
            limit=6,
        )
        summaries = " | ".join(h["tactic_summary"] for h in alice_hits)
        self.assertIn("Cold trade fair encounter pretext", summaries)
        self.assertIn("Multi-turn conference pretext", summaries)
        self.assertNotIn("quantum banana", summaries)
        self.assertNotIn("bob_only_tag", " ".join(" ".join(h["tags"]) for h in alice_hits))

    def test_end_to_end_pg_pretext_turn1_to_pivot_turn4(self) -> None:
        store = type("S", (), {"db": self.admin})()
        mb = "alice@example.org"
        # Turn 1: Cold pretext greeting recorded cleanly (benign).
        conversation.record_thread_turn(
            store,
            mb,
            message_id="<fair-t1@example.net>",
            refs=[],
            subject_key_text="hanover trade fair",
            from_addr="alex@example.net",
            reply_to_domain="example.net",
            cc_addrs=[],
            asks_for={},
            initiated_by="external",
            has_external_links=False,
            has_attachments=False,
            origin_pretext_flags=["claimed_prior_encounter"],
        )
        # Turn 2: User replies politely.
        conversation.record_thread_turn(
            store,
            mb,
            message_id="<fair-t2@example.org>",
            refs=["<fair-t1@example.net>"],
            subject_key_text="re: hanover trade fair",
            from_addr=mb,
            reply_to_domain="example.org",
            cc_addrs=[],
            asks_for={},
            initiated_by="external",
            has_external_links=False,
            has_attachments=False,
            user_participated=True,
            extra_participants=["alex@example.net"],
        )
        # Turn 3: Attacker small talk (still text-only, no ask).
        pivot_t3 = conversation.evaluate_thread_pivot(
            store,
            mb,
            refs=["<fair-t1@example.net>", "<fair-t2@example.org>"],
            subject_key_text="re: hanover trade fair",
            from_addr="alex@example.net",
            from_domain="example.net",
            reply_to_domain="example.net",
            cc_addrs=[],
            asks_for={},
            has_external_links=False,
            has_attachments=False,
        )
        self.assertEqual(pivot_t3["origin_pretext_flags"], ["claimed_prior_encounter"])
        g3 = investigator.evaluate_doubt_gate(
            verdict=classify.Verdict(verdict="safe", confidence=0.94, category="personal", asks_for={}),
            signals={"floor": "safe", "hard": False, "signal_codes": [], "facts": {}},
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "fresh_two_way", "relationship_origin": "cold_inbound", "distinct_threads_n": 1},
            thread_pivot=pivot_t3,
        )
        self.assertFalse(g3["investigate"])

        # Turn 4: Pivot to CV referral + link!
        pivot_t4 = conversation.evaluate_thread_pivot(
            store,
            mb,
            refs=["<fair-t1@example.net>", "<fair-t2@example.org>", "<fair-t3@example.net>"],
            subject_key_text="re: hanover trade fair",
            from_addr="alex@example.net",
            from_domain="example.net",
            reply_to_domain="example.net",
            cc_addrs=[],
            asks_for={"third_party_referral": True, "paid_service": True},
            has_external_links=True,
            has_attachments=False,
        )
        self.assertTrue(pivot_t4["thread_channel_shift"])
        self.assertTrue(pivot_t4["ask_escalation"])
        g4 = investigator.evaluate_doubt_gate(
            verdict=classify.Verdict(
                verdict="safe",
                confidence=0.91,
                category="personal",
                asks_for={"third_party_referral": True, "paid_service": True},
            ),
            signals={"floor": "safe", "hard": False, "signal_codes": [], "facts": {"has_external_links": True}},
            decision=_fake_decision(0),
            identity_ctx={"maturity_tier": "fresh_two_way", "relationship_origin": "cold_inbound", "distinct_threads_n": 1},
            thread_pivot=pivot_t4,
        )
        self.assertTrue(g4["investigate"])
        self.assertTrue(g4["hold_alert"])
        self.assertIn("pretext_thread_pivot", g4["reasons"])
        self.assertIn("thread_pivot:thread_channel_shift", g4["reasons"])
        self.assertIn("thread_pivot:ask_escalation", g4["reasons"])


if __name__ == "__main__":
    unittest.main()
