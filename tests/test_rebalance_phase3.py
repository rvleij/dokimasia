"""Phase 3 rebalancing tests: Context-Aware Smart IBAN & passive footer IBAN suppression.

Covers:
- Passive footer/newsletter/signature/autopay IBAN suppression (no Doubt Gate, no lowering block, never auto-anchored)
- Paired synthetic garden-maintenance sequences (both small business domain and freemail tradesperson):
  benign 2-way conversation -> first logical invoice IBAN clears & saves immutable observed baseline ->
  later compromised account swaps IBAN -> Tier-1 hard payment_anchor_changed block & no overwrite
- Comprehensive adversarial rejection matrix (cold freemail, cold unaged business, illogical context,
  missing tool grounding, weak auth, risky signals, sensitive asks, external payment links, hallucinated IBAN)
- End-to-end PostgreSQL worker persistence test for `observed:investigator_context` anchors
"""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from dokimasia import bills, classify, flag_investigation, investigator, investigator_worker, policy
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import DecisionFixture, SOCKET
from tests.test_investigator_unit import _make_cfg

setUpModule, tearDownModule = module_hooks()

IBAN_GARDENER = "NL91ABNA0417164300"
IBAN_ATTACKER = "NL20INGB0001234567"
AUTH_STRONG = {"spf": "pass", "dkim": "pass", "dmarc": "pass"}


def _body_pay(iban: str, *, anchors=(), changed=False, uncertain=False, quoted=False, source="received_body"):
    return {
        "accounts": [{"iban": iban, "quoted": quoted, "source": source}],
        "anchors": list(anchors),
        "unknown_accounts": [iban] if anchors and iban not in anchors else [],
        "changed": changed,
        "uncertain": uncertain,
        "anchor_status": "verified" if anchors and iban in anchors and not changed else ("changed" if changed else "unverified"),
        "source": source,
    }


class TestPassiveFooterIban(unittest.TestCase):
    def test_passive_newsletter_signature_and_autopay_detected(self):
        pay = _body_pay(IBAN_GARDENER)
        for cat, pkind in (
            ("newsletter", "none"),
            ("marketing", "none"),
            ("correspondence", "none"),
            ("notification", "autopay_or_prepaid"),
        ):
            with self.subTest(cat=cat, pkind=pkind):
                v = classify.Verdict(verdict="safe", confidence=0.95, category=cat, payment_kind=pkind)
                self.assertTrue(bills.is_passive_iban(v, pay))

    def test_non_passive_ibans_never_bypass_verification(self):
        v_corr = classify.Verdict(verdict="safe", confidence=0.9, category="correspondence", payment_kind="none")
        # 1. Existing anchor present -> NEVER passive (so changed/anchored check always runs)
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_GARDENER, anchors=[IBAN_GARDENER])))
        # 2. Changed IBAN -> NEVER passive
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_ATTACKER, anchors=[IBAN_GARDENER], changed=True)))
        # 3. Attachment IBAN -> NEVER passive
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_GARDENER, source="received_attachment")))
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_GARDENER, source="received_mixed")))
        # 4. Quoted or uncertain or multi-IBAN -> NEVER passive
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_GARDENER, quoted=True)))
        self.assertFalse(bills.is_passive_iban(v_corr, _body_pay(IBAN_GARDENER, uncertain=True)))
        multi = _body_pay(IBAN_GARDENER)
        multi["accounts"].append({"iban": IBAN_ATTACKER, "quoted": False, "source": "received_body"})
        self.assertFalse(bills.is_passive_iban(v_corr, multi))
        # 5. Category=bill, manual_payment_request, asks_for.payment, or bill invoice data -> NEVER passive
        self.assertFalse(bills.is_passive_iban(classify.Verdict(category="bill"), _body_pay(IBAN_GARDENER)))
        self.assertFalse(bills.is_passive_iban(classify.Verdict(category="correspondence", payment_kind="manual_payment_request"), _body_pay(IBAN_GARDENER)))
        self.assertFalse(bills.is_passive_iban(classify.Verdict(category="correspondence", asks_for={"payment": True}), _body_pay(IBAN_GARDENER)))
        self.assertFalse(bills.is_passive_iban(classify.Verdict(category="correspondence", bill={"amount": "120.00"}), _body_pay(IBAN_GARDENER)))

    def test_doubt_gate_suppresses_passive_iban_but_triggers_on_real_bill_and_changed(self):
        v_news = classify.Verdict(verdict="safe", confidence=0.95, category="newsletter", payment_kind="none")
        dec_safe = policy.Decision(level=0, action="none", route="", colour="", kind="info", alert=False, reasons=[])
        res_news = investigator.evaluate_doubt_gate(
            verdict=v_news,
            signals={"floor": "safe", "auth": AUTH_STRONG, "signal_codes": []},
            decision=dec_safe,
            payment=_body_pay(IBAN_GARDENER),
        )
        self.assertNotIn("unanchored_or_changed_iban", res_news["reasons"])
        self.assertFalse(res_news["investigate"])

        # Real bill with same IBAN STILL triggers Doubt Gate
        v_bill = classify.Verdict(verdict="safe", confidence=0.9, category="bill", payment_kind="manual_payment_request", asks_for={"payment": True})
        res_bill = investigator.evaluate_doubt_gate(
            verdict=v_bill,
            signals={"floor": "review", "auth": AUTH_STRONG, "signal_codes": []},
            decision=policy.Decision(level=1, action="flag_only", route="", colour="yellow", kind="review", alert=True, reasons=[]),
            payment=_body_pay(IBAN_GARDENER),
        )
        self.assertIn("unanchored_or_changed_iban", res_bill["reasons"])
        self.assertTrue(res_bill["investigate"])

        # Changed IBAN even in newsletter STILL triggers Doubt Gate (non-passive!)
        res_changed = investigator.evaluate_doubt_gate(
            verdict=v_news,
            signals={"floor": "review", "hard": False, "auth": AUTH_STRONG, "signal_codes": ["payment_iban_changed"]},
            decision=policy.Decision(level=1, action="flag_only", route="", colour="yellow", kind="review", alert=True, reasons=[]),
            payment=_body_pay(IBAN_ATTACKER, anchors=[IBAN_GARDENER], changed=True),
        )
        self.assertIn("payment_anchor_changed", res_changed["reasons"])

    def test_passive_footer_iban_clears_without_auto_anchoring(self):
        v_news = classify.Verdict(verdict="review", confidence=0.7, category="newsletter", payment_kind="none")
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"floor": "review", "hard": False, "auth": AUTH_STRONG, "facts": {"from_domain": "shop.example"}},
            verdict_obj=v_news,
            payment=_body_pay(IBAN_GARDENER),
            inv_result={"verdict": "safe", "confidence": 0.94, "iban_context_logical": True},
            tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(res["outcome"], "soft_clear")
        self.assertNotIn("observed_iban", res)
        self.assertIn("iban_context_unnecessary", res["evidence_routes"])

    def test_flag_investigation_does_not_block_passive_footer_iban(self):
        v_news = classify.Verdict(verdict="safe", confidence=0.95, category="newsletter", payment_kind="none")
        res = flag_investigation.evaluate_lowering(
            report={"first": {"level": 1, "bill": False}},
            sig={"auth": AUTH_STRONG, "facts": {"from_domain": "shop.example"}},
            verdict=v_news,
            payment=_body_pay(IBAN_GARDENER),
        )
        self.assertNotIn("unanchored_iban", res.blocked_reasons)


class TestSmartIbanPairedSequences(unittest.TestCase):
    def _make_store(self):
        from tests._fake_store import Store as SqliteStore
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = SqliteStore(str(Path(tmp.name) / "ledger.db"))
        store.mailbox = "personal"
        self.addCleanup(store.db.close)
        return store

    def test_paired_garden_maintenance_sequence_freemail_tradesperson(self):
        """Paired sequence: gardener on @gmail.com after 2-way thread sends 1st invoice -> clears & anchors;
        later compromised account swaps IBAN -> Tier-1 hard block & anchor immutable."""
        store = self._make_store()
        sender = "hovenier.jan@gmail.com"
        self.assertEqual(store.payment_anchors(sender), [])

        # Step 1: Benign ongoing conversation, then 1st invoice with IBAN_GARDENER
        pay1 = bills.payment_deviation(
            [{"iban": IBAN_GARDENER, "quoted": False, "source": "received_body"}],
            store.payment_anchors(sender),
            mailbox="personal",
            from_addr=sender,
            message_id="<inv-1@gmail.com>",
        )
        self.assertFalse(pay1["changed"])
        self.assertEqual(pay1["anchor_status"], "missing")

        v1 = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
            bill={"payee": "Hovenier Jan", "amount": "240.00", "iban": IBAN_GARDENER},
        )
        res1 = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "floor": "review", "hard": False, "auth": AUTH_STRONG,
                "facts": {"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True},
                "signal_codes": [],
            },
            verdict_obj=v1,
            payment=pay1,
            relation={"in_n": 2, "out_n": 2, "in_junk": 0},
            inv_result={"verdict": "safe", "confidence": 0.94, "iban_context_logical": True},
            tool_evidence={"sent_solicitation_proof": True, "tools_called": ["get_thread_history"]},
        )
        self.assertEqual(res1["outcome"], "iban_observed_clear")
        self.assertEqual(res1["reason"], "iban_context_logical_clear")
        self.assertEqual(res1["target_level"], 0)
        self.assertEqual(res1.get("observed_iban"), IBAN_GARDENER)
        self.assertIn("iban_context_success", res1["evidence_routes"])

        # Persist immutable observed baseline (simulating investigator_worker)
        inserted = store.record_observed_first_iban_anchor(
            sender, res1["observed_iban"], source_message_id="<inv-1@gmail.com>",
        )
        self.assertTrue(inserted)
        anchors = store.payment_anchors(sender)
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0]["iban"], IBAN_GARDENER)
        self.assertEqual(anchors[0]["verified_by"], "observed:investigator_context")

        # Step 2a (Routine continuation): next invoice with SAME IBAN -> observed baseline (not auto-promoted to verified)!
        pay2_ok = bills.payment_deviation(
            [{"iban": IBAN_GARDENER, "quoted": False, "source": "received_body"}],
            store.payment_anchors(sender),
            mailbox="personal",
            from_addr=sender,
            message_id="<inv-2@gmail.com>",
        )
        self.assertFalse(pay2_ok["changed"])
        self.assertEqual(pay2_ok["anchor_status"], "observed")
        self.assertEqual(pay2_ok["observed_anchors"], [IBAN_GARDENER])
        self.assertEqual(pay2_ok["anchors"], [])

        # Step 2b (Pivot / Compromised account): attacker swaps IBAN to IBAN_ATTACKER -> HARD BLOCK!
        pay2_pivot = bills.payment_deviation(
            [{"iban": IBAN_ATTACKER, "quoted": False, "source": "received_body"}],
            store.payment_anchors(sender),
            mailbox="personal",
            from_addr=sender,
            message_id="<inv-2-hacked@gmail.com>",
        )
        self.assertTrue(pay2_pivot["changed"])
        self.assertEqual(pay2_pivot["unknown_accounts"], [IBAN_ATTACKER])

        res_pivot = investigator.verify_evidence_contract(
            phase1_level=2,
            phase1_verdict="review",
            signals={
                "floor": "suspicious", "hard": True, "hard_hits": ["payment_iban_changed"],
                "auth": AUTH_STRONG,
                "facts": {"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True},
                "signal_codes": ["payment_iban_changed"],
            },
            verdict_obj=v1,
            payment=pay2_pivot,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            inv_result={"verdict": "safe", "confidence": 0.99, "iban_context_logical": True},
            tool_evidence={"sent_solicitation_proof": True, "tools_called": ["get_thread_history"]},
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")
        self.assertIn("payment_anchor_changed", res_pivot["blocked_reasons"])

        # Attempting to record attacker's IBAN MUST refuse and keep original anchor intact
        self.assertFalse(
            store.record_observed_first_iban_anchor(
                sender, IBAN_ATTACKER, source_message_id="<inv-2-hacked@gmail.com>",
            )
        )
        self.assertEqual([a["iban"] for a in store.payment_anchors(sender)], [IBAN_GARDENER])

    def test_aged_business_first_invoice_logical_clear(self):
        v = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
        )
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "floor": "review", "hard": False, "auth": AUTH_STRONG,
                "facts": {"from_domain": "tuinbedrijf.example", "registrable_domain": "tuinbedrijf.example"},
                "signal_codes": [],
            },
            verdict_obj=v,
            payment=_body_pay(IBAN_GARDENER),
            inv_result={"verdict": "safe", "confidence": 0.93, "iban_context_logical": True},
            tool_evidence={
                "tools_called": ["get_passive_domain_intel"],
                "domain_intel": {
                    "tuinbedrijf.example": {
                        "rdap": {"status": "ok", "age_days": 900},
                        "dns": {"has_dmarc": True, "dmarc_policy": "reject"},
                    },
                },
            },
        )
        self.assertEqual(res["outcome"], "iban_observed_clear")
        self.assertEqual(res["reason"], "iban_context_logical_clear")
        self.assertEqual(res.get("observed_iban"), IBAN_GARDENER)

    def test_adversarial_iban_context_rejections(self):
        base_v = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
        )
        base_sig = {
            "floor": "review", "hard": False, "auth": AUTH_STRONG,
            "facts": {"from_domain": "tuinbedrijf.example", "registrable_domain": "tuinbedrijf.example"},
            "signal_codes": [],
        }
        base_ev = {"sent_solicitation_proof": True, "tools_called": ["get_thread_history"]}
        base_inv = {"verdict": "safe", "confidence": 0.94, "iban_context_logical": True}

        # 1. Cold freemail (no Sent / no 2-way history)
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals={**base_sig, "facts": {"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True}},
            verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
            inv_result=base_inv, tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("iban_context_evaluated", res["evidence_routes"])

        # 2. Cold unaged business domain (no Sent, no 2-way, no org baseline, no aged RDAP)
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            inv_result=base_inv, tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 3. Investigator says iban_context_logical=False (illogical conversation!)
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            inv_result={**base_inv, "iban_context_logical": False}, tool_evidence=base_ev,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("iban_context_unavailable", res["evidence_routes"])

        # 4. Missing tool grounding (or advisory-only tool)
        for bad_tools in ([], ["ask_external_agent"]):
            res = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review",
                signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
                inv_result=base_inv, tool_evidence={"sent_solicitation_proof": True, "tools_called": bad_tools},
            )
            self.assertEqual(res["outcome"], "keep_human")

        # 5. Weak auth (missing DKIM or DMARC)
        for bad_auth in ({"dkim": "none", "dmarc": "pass"}, {"dkim": "pass", "dmarc": "none"}, {"dkim": "fail", "dmarc": "fail"}):
            res = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review",
                signals={**base_sig, "auth": bad_auth}, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
                inv_result=base_inv, tool_evidence=base_ev,
            )
            self.assertEqual(res["outcome"], "keep_human")

        # 6. Risky signal codes (impersonation, reply redirect, thread pivot, deceptive link, tactic)
        for bad_code in ("freemail_reply_to", "brand_mismatch", "thread_cc_drop", "thread_participant_shift", "callback_phishing_candidate", "tactic_memory"):
            res = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review",
                signals={**base_sig, "signal_codes": [bad_code]}, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
                inv_result=base_inv, tool_evidence=base_ev,
            )
            self.assertEqual(res["outcome"], "keep_human", msg=f"code={bad_code}")

        # 7. Sensitive asks alongside IBAN
        for bad_ask in ("credentials", "personal_data", "off_channel"):
            v_ask = classify.Verdict(verdict="safe", confidence=0.9, category="bill", asks_for={"payment": True, bad_ask: True})
            res = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review",
                signals=base_sig, verdict_obj=v_ask, payment=_body_pay(IBAN_GARDENER),
                inv_result=base_inv, tool_evidence=base_ev,
            )
            self.assertEqual(res["outcome"], "keep_human", msg=f"ask={bad_ask}")

        # 8. Model-hallucinated bill.iban not in deterministically extracted payment.accounts
        v_halluc = classify.Verdict(verdict="safe", confidence=0.9, category="bill", bill={"iban": IBAN_GARDENER})
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=v_halluc, payment={"accounts": [], "anchors": []},
            inv_result=base_inv, tool_evidence=base_ev,
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 9. External payment link on invoice
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            links=[{"href": "https://pay-portal.other.example/inv", "anchor": "Pay now"}],
            inv_result=base_inv, tool_evidence=base_ev,
        )
        self.assertEqual(res["outcome"], "keep_human")

        # 10. Community tactic, attachment/OCR external link, hidden HTML, rspamd_caught, pivot_detected, model_only_suspicious
        for bad_code in ("community_tactic_match", "pdf_uri_external", "ocr_link_host", "hidden_html_text", "thread_previously_flagged"):
            res = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review",
                signals={**base_sig, "signal_codes": [bad_code]}, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
                inv_result=base_inv, tool_evidence=base_ev,
            )
            self.assertEqual(res["outcome"], "keep_human", msg=f"code={bad_code}")
        res_rspamd = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals={**base_sig, "rspamd_caught": True}, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            inv_result=base_inv, tool_evidence=base_ev,
        )
        self.assertEqual(res_rspamd["outcome"], "keep_human")
        res_pivot = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            inv_result={**base_inv, "pivot_detected": True}, tool_evidence=base_ev,
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")
        res_p1_l2 = investigator.verify_evidence_contract(
            phase1_level=2, phase1_verdict="suspicious",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            inv_result=base_inv, tool_evidence=base_ev,
        )
        self.assertEqual(res_p1_l2["outcome"], "keep_human")

        # 11. Rapid <14d inbound-only domain warm-up ("Boiling the Frog") must not auto-anchor
        from datetime import datetime, timedelta, timezone
        res_rapid = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            signals=base_sig, verdict_obj=base_v, payment=_body_pay(IBAN_GARDENER),
            domain_relation={
                "dom": "tuinbedrijf.example", "in_n": 4, "out_n": 0, "in_junk": 0,
                "first_seen": datetime.now(timezone.utc) - timedelta(hours=1),
            },
            inv_result=base_inv, tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(res_rapid["outcome"], "keep_human")

        # 12. Unreadable attachment + body footer IBAN must NEVER be treated as passive
        unreadable_pay = {**_body_pay(IBAN_GARDENER), "attachment_coverage": [{"status": "encrypted"}]}
        v_corr = classify.Verdict(verdict="safe", confidence=0.9, category="correspondence", payment_kind="none")
        self.assertFalse(bills.is_passive_iban(v_corr, unreadable_pay))
        fl = flag_investigation.evaluate_lowering(
            report={"first": {"level": 1, "bill": False}},
            sig={"auth": AUTH_STRONG, "facts": {"from_domain": "shop.example"}},
            verdict=v_corr,
            payment=unreadable_pay,
        )
        self.assertIn("payment_attachment_unreadable", fl.blocked_reasons)

        # 13. build_job_payload preserves quoted unknown_accounts without clipping
        quoted_pay = bills.payment_deviation(
            [{"iban": IBAN_ATTACKER, "quoted": True, "source": "received_body"}],
            [IBAN_GARDENER],
            mailbox="personal", from_addr="supplier@example.org", message_id="<q1@example.org>",
        )
        job_payload = investigator_worker.build_job_payload(
            facts={"from_addr": "supplier@example.org", "from_domain": "example.org"},
            auth=AUTH_STRONG,
            signals={"floor": "suspicious", "hard": True, "signal_codes": ["payment_iban_changed"]},
            verdict=base_v,
            decision=policy.Decision(level=2, action="move_review", route="", colour="orange", kind="suspicious", alert=True, reasons=[]),
            payment=quoted_pay,
        )
        self.assertEqual(job_payload["payment"]["unknown_accounts"], [{"iban": IBAN_ATTACKER}])
        self.assertTrue(job_payload["payment"]["accounts"][0].get("quoted"))
        self.assertNotIn("unknown_accounts_clipped", job_payload.get("inspection_incomplete_reasons") or ())

    def test_step_parser_validates_iban_context_logical_bool(self):
        ok = investigator._parse_step_json(
            '{"action":"final","verdict":"safe","confidence":0.95,"pivot_detected":false,'
            '"solicitation_verified":true,"iban_context_logical":true,"summary":"ok","reasoning":["ok"],"evidence_refs":[]}'
        )
        self.assertTrue(ok["iban_context_logical"])
        defaulted = investigator._parse_step_json(
            '{"action":"final","verdict":"safe","confidence":0.95,"pivot_detected":false,'
            '"solicitation_verified":false,"summary":"ok","reasoning":["ok"],"evidence_refs":[]}'
        )
        self.assertFalse(defaulted["iban_context_logical"])
        with self.assertRaises(classify.InvalidModelResponse):
            investigator._parse_step_json(
                '{"action":"final","verdict":"safe","confidence":0.95,"iban_context_logical":"yes",'
                '"summary":"ok","reasoning":["ok"],"evidence_refs":[]}'
            )


@unittest.skipUnless(bool(SOCKET) and Path(SOCKET).exists(), "disposable PostgreSQL socket not available")
class TestRebalancePhase3PG(DecisionFixture, unittest.TestCase):
    def test_worker_persists_observed_first_iban_anchor_and_fails_closed_on_race(self):
        from dokimasia.store import Store
        from tests.test_phase2_integration_pg import _RealProtocolBox, _make_mail

        cfg = _make_cfg()
        mailbox = cfg.imap.mailbox
        sender = "gardener.pg@example.org"

        with self.admin.cursor() as cur:
            cur.execute(
                "TRUNCATE dokimasia.investigator_outbox, dokimasia.investigator_trace, "
                "dokimasia.investigator_job, dokimasia.payment_anchors RESTART IDENTITY CASCADE"
            )

        store = Store(self.admin.dsn)
        store.mailbox = mailbox
        self.addCleanup(store.close)
        store.set_uidvalidity(mailbox, 777)

        raw1 = _make_mail(
            101,
            sender=f"Hovenier Jan <{sender}>",
            to_addr=mailbox,
            subject="Factuur tuinonderhoud",
            message_id="<pg-iban-1@example.org>",
            body=f"Beste klant, hierbij de factuur voor tuinonderhoud. Gelieve te betalen naar {IBAN_GARDENER}.",
        )
        raw2 = _make_mail(
            102,
            sender=f"Hovenier Jan <{sender}>",
            to_addr=mailbox,
            subject="Factuur tuinonderhoud (herzien)",
            message_id="<pg-iban-2@example.org>",
            body=f"Beste klant, gebruik dit nieuwe rekeningnummer {IBAN_ATTACKER}.",
        )
        box = _RealProtocolBox({101: raw1, 102: raw2}, uidvalidity=777)

        payload = {
            "version": 1,
            "facts": {
                "from_addr": sender,
                "from_domain": "example.org",
                "registrable_domain": "example.org",
                "subject": "Factuur tuinonderhoud",
                "freemail": False,
            },
            "auth": AUTH_STRONG,
            "signals": {
                "floor": "review", "hard": False, "auth": AUTH_STRONG, "signal_codes": [],
                "facts": {"from_domain": "example.org", "registrable_domain": "example.org"},
            },
            "verdict": {
                "verdict": "safe", "confidence": 0.9, "category": "bill",
                "payment_kind": "manual_payment_request", "asks_for": {"payment": True},
                "bill": {"iban": IBAN_GARDENER},
            },
            "decision": {
                "level": 1, "action": "flag_only", "colour": "yellow",
                "kind": "review", "alert": True, "reasons": ["unanchored_iban"],
            },
            "payment": _body_pay(IBAN_GARDENER),
            "relation": {"in_n": 2, "out_n": 2, "in_junk": 0},
            "domain_relation": {"dom": "example.org", "in_n": 3, "out_n": 2, "in_junk": 0},
            "links": [],
            "attachments": [],
        }

        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=101,
            message_id="<pg-iban-1@example.org>",
            gate_reasons=["unanchored_or_changed_iban"],
            phase1_level=1, phase1_verdict="review", phase1_confidence=0.9,
            hold_alert=True, payload=payload,
        )
        job1 = investigator_worker.claim_next_job(store.db, mailbox)
        self.assertIsNotNone(job1)

        calls1 = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.94,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Logical first invoice from established gardener.",
                "reasoning": ["Established 2-way history"],
                "evidence_refs": [],
            },
        ])
        res1 = investigator_worker.process_one_job(
            store.db, cfg, box, job1, store=store,
            transport=lambda _m, _c: next(calls1),
        )
        self.assertEqual(res1["outcome"], "iban_observed_clear")

        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT contract_outcome, contract_reason FROM dokimasia.investigator_trace ORDER BY trace_id DESC LIMIT 1"
            )
            self.assertEqual(cur.fetchone(), ("iban_observed_clear", "iban_context_logical_clear"))
            cur.execute(
                "SELECT from_addr, iban, verified_by, source_message_id FROM dokimasia.payment_anchors WHERE mailbox = %s",
                (mailbox,),
            )
            self.assertEqual(
                cur.fetchall(),
                [(sender, IBAN_GARDENER, "observed:investigator_context", "<pg-iban-1@example.org>")],
            )

        # Concurrent stale 2nd job with a DIFFERENT IBAN (payload predated Job 1's anchor):
        # Advisory-locked check MUST fail closed to keep_human/payment_anchor_changed, strip
        # iban_context_logical_clear from evidence_refs, and NOT overwrite anchor!
        payload2 = {
            **payload,
            "payment": _body_pay(IBAN_ATTACKER),
            "verdict": {**payload["verdict"], "bill": {"iban": IBAN_ATTACKER}},
        }
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=102,
            message_id="<pg-iban-2@example.org>",
            gate_reasons=["unanchored_or_changed_iban"],
            phase1_level=1, phase1_verdict="review", phase1_confidence=0.9,
            hold_alert=True, payload=payload2,
        )
        job2 = investigator_worker.claim_next_job(store.db, mailbox)
        self.assertIsNotNone(job2)

        calls2 = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.94,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Concurrent stale job",
                "reasoning": ["Stale payload"],
                "evidence_refs": [],
            },
        ])
        res2 = investigator_worker.process_one_job(
            store.db, cfg, box, job2, store=store,
            transport=lambda _m, _c: next(calls2),
        )
        self.assertEqual(res2["outcome"], "keep_human")

        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT contract_outcome, contract_reason, evidence_refs "
                "FROM dokimasia.investigator_trace ORDER BY trace_id DESC LIMIT 1"
            )
            row = cur.fetchone()
            self.assertEqual(row[:2], ("keep_human", "payment_anchor_changed"))
            self.assertNotIn("contract:iban_context_logical_clear", row[2] or [])
            cur.execute(
                "SELECT iban, verified_by FROM dokimasia.payment_anchors WHERE mailbox = %s AND from_addr = %s",
                (mailbox, sender),
            )
            self.assertEqual(cur.fetchall(), [(IBAN_GARDENER, "observed:investigator_context")])


if __name__ == "__main__":
    unittest.main()
