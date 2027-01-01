"""Tests for Workstreams 1, 2, and 4:
- Stage 1 / Stage 2 asks_for.payment rubric alignment & narrow autopay unresolved_sensitive_ask guard
- Authenticated same-domain sibling payment anchor continuity, paired synthetic BEC sequences,
  ToolBelt visibility, and live domain-sibling revocation dominance
- Non-blocking attachment payment coverage log hygiene
"""
from __future__ import annotations

import logging
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

from dokimasia import attachment_channel, bills, classify, escalation, investigator, policy
from tests._fake_store import Store as SqliteStore


IBAN_A = "NL02ABNA0123456789"
IBAN_B = "NL91ABNA0417164300"
IBAN_C = "NL20INGB0001234567"


def _autopay_bill_verdict(
    *,
    category: str = "bill",
    payment_kind: str = "autopay_or_prepaid",
    asks_for: dict | None = None,
    bill: dict | None = None,
) -> classify.Verdict:
    default_asks = {
        "credentials": False,
        "payment": False,
        "personal_data": False,
        "attachment_open": False,
        "paid_service": False,
        "third_party_referral": False,
        "off_channel": False,
    }
    if asks_for:
        default_asks.update(asks_for)
    return classify.Verdict(
        verdict="safe",
        confidence=0.92,
        category=category,
        asks_for=default_asks,
        payment_kind=payment_kind,
        bill=bill if bill is not None else {
            "payee": "Acme Utility BV",
            "amount": "84.50",
            "currency": "EUR",
            "due_date": "2027-01-15",
            "invoice_no": "INV-2027-01",
            "iban": IBAN_A,
        },
        reasons=["Recurring direct debit notice"],
    )


def _base_signals(*, from_addr: str = "billing@acme-property.example", dmarc: str = "pass",
                  dkim: str = "pass", dkim_aligned: bool = True,
                  body_truncated_phase1: bool = False, extra_sig_codes: tuple[str, ...] = ()) -> dict:
    dom = from_addr.rsplit("@", 1)[-1]
    return {
        "floor": "review",
        "hard": False,
        "hard_hits": [],
        "signal_codes": list(extra_sig_codes),
        "auth": {
            "spf": "pass",
            "dkim": dkim,
            "dkim_aligned": dkim_aligned,
            "dmarc": dmarc,
        },
        "facts": {
            "from_addr": from_addr,
            "from_domain": dom,
            "registrable_domain": dom,
            "freemail": False,
            "reply_domain": "",
            "reply_to": "",
        },
        "body_truncated_phase1": body_truncated_phase1,
    }


def _inv_safe_result(
    *,
    asks_for: dict | None = None,
    iban_context_logical: bool = True,
    pivot_detected: bool = False,
) -> dict:
    base_asks = {
        "credentials": False,
        "payment": True,
        "personal_data": False,
        "attachment_open": False,
        "paid_service": False,
        "third_party_referral": False,
        "off_channel": False,
    }
    if asks_for:
        base_asks.update(asks_for)
    return {
        "verdict": "safe",
        "confidence": 0.92,
        "pivot_detected": pivot_detected,
        "solicitation_verified": False,
        "iban_context_logical": iban_context_logical,
        "asks_for": base_asks,
        "evidence_refs": ["auth:dmarc=pass"],
        "reasoning": ["Established recurring direct debit invoice"],
        "summary": "Routine direct debit invoice from established vendor.",
    }


def _grounded_evidence(*, domain_anchors: list[dict] | None = None) -> dict:
    baselines: dict = {
        "relation": {"in_n": 6, "out_n": 2, "in_junk": 0, "kind": "klant", "kind_source": "auto"},
    }
    if domain_anchors is not None:
        baselines["domain_payment_anchors"] = domain_anchors
    return {
        "tool_outcomes": [
            {"tool": "get_baselines_and_payments", "status": "observed"},
            {"tool": "get_sender_history", "status": "observed"},
        ],
        "tools_called": ["get_baselines_and_payments", "get_sender_history"],
        "baselines": baselines,
    }


class TestWorkstream1AutopayAskAlignment(unittest.TestCase):
    def test_stage2_prompt_aligns_asks_for_payment_for_autopay_and_prepaid(self):
        prompt = investigator.build_investigator_system_prompt("nonce123")
        self.assertIn("automatic direct debit (autopay / automatische incasso)", prompt)
        self.assertIn("already paid / prepaid invoices", prompt)
        self.assertIn("concrete manual payment action", prompt)

    def test_autopay_structured_bill_clears_via_iban_context_without_false_conflict(self):
        verdict = _autopay_bill_verdict()
        pay = bills.payment_deviation(
            [{"iban": IBAN_A, "quoted": False, "source": "received_body"}],
            [],
            mailbox="alice@home.example",
            from_addr="billing@acme-property.example",
            message_id="<inv-1@acme-property.example>",
        )
        sig = _base_signals()
        inv = _inv_safe_result(asks_for={"payment": True}, iban_context_logical=True)
        ev = _grounded_evidence()
        rel = {"in_n": 6, "out_n": 2, "in_junk": 0}
        dom_rel = {"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0}

        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig,
            verdict_obj=verdict,
            payment=pay,
            inv_result=inv,
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res["outcome"], "iban_observed_clear")
        self.assertEqual(res["target_level"], 0)
        self.assertEqual(res.get("observed_iban"), IBAN_A)
        self.assertNotIn("unresolved_sensitive_ask", res.get("blocked_reasons") or ())

    def test_negative_controls_still_block_unresolved_sensitive_ask(self):
        pay_clean = bills.payment_deviation(
            [{"iban": IBAN_A, "quoted": False, "source": "received_body"}],
            [],
            mailbox="alice@home.example",
            from_addr="billing@acme-property.example",
            message_id="<inv-neg@acme-property.example>",
        )
        rel = {"in_n": 6, "out_n": 2, "in_junk": 0}
        dom_rel = {"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0}
        ev = _grounded_evidence()

        # 1. Stage 2 adds credentials / personal_data / off_channel -> MUST always block
        for ask_key in ("credentials", "personal_data", "off_channel"):
            with self.subTest(ask_key=ask_key):
                res = investigator.verify_evidence_contract(
                    phase1_level=1,
                    phase1_verdict="safe",
                    signals=_base_signals(),
                    verdict_obj=_autopay_bill_verdict(),
                    payment=pay_clean,
                    inv_result=_inv_safe_result(asks_for={"payment": False, ask_key: True}),
                    tool_evidence=ev,
                    relation=rel,
                    domain_relation=dom_rel,
                )
                self.assertEqual(res["outcome"], "keep_human")
                self.assertIn("unresolved_sensitive_ask", res.get("blocked_reasons") or ())

        # 2. Stage 1 category != "bill" -> MUST block on Stage-2 payment=True
        res_non_bill = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(category="correspondence", payment_kind="autopay_or_prepaid"),
            payment=pay_clean,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_non_bill["outcome"], "keep_human")
        self.assertIn("unresolved_sensitive_ask", res_non_bill.get("blocked_reasons") or ())

        # 3. Stage 1 payment_kind != "autopay_or_prepaid" -> MUST block on Stage-2 payment=True
        res_non_autopay = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(category="bill", payment_kind="none"),
            payment=pay_clean,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_non_autopay["outcome"], "keep_human")
        self.assertIn("unresolved_sensitive_ask", res_non_autopay.get("blocked_reasons") or ())

        # 4. Stage 1 body_truncated_phase1=True -> MUST block (hidden ask in unread tail)
        res_trunc_p1 = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(body_truncated_phase1=True),
            verdict_obj=_autopay_bill_verdict(),
            payment=pay_clean,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_trunc_p1["outcome"], "keep_human")
        self.assertIn("unresolved_sensitive_ask", res_trunc_p1.get("blocked_reasons") or ())

        # 5. payment body_truncated=True -> MUST block
        pay_trunc = dict(pay_clean, body_truncated=True)
        res_trunc_pay = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(),
            payment=pay_trunc,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_trunc_pay["outcome"], "keep_human")
        self.assertIn("unresolved_sensitive_ask", res_trunc_pay.get("blocked_reasons") or ())

        # 6. pivot_detected=True -> MUST block
        res_pivot = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(),
            payment=pay_clean,
            inv_result=_inv_safe_result(asks_for={"payment": True}, pivot_detected=True),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")
        self.assertIn("pivot_unresolved", res_pivot.get("blocked_reasons") or ())
        self.assertIn("unresolved_sensitive_ask", res_pivot.get("blocked_reasons") or ())

        # 7. payment.changed=True -> MUST block
        pay_changed = bills.payment_deviation(
            [{"iban": IBAN_B, "quoted": False, "source": "received_body"}],
            [{"iban": IBAN_A, "trust_state": "verified"}],
            mailbox="alice@home.example",
            from_addr="billing@acme-property.example",
            message_id="<inv-chg@acme-property.example>",
        )
        res_changed = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(),
            payment=pay_changed,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=ev,
            relation=rel,
            domain_relation=dom_rel,
        )
        self.assertEqual(res_changed["outcome"], "keep_human")
        self.assertIn("payment_anchor_changed", res_changed.get("blocked_reasons") or ())
        self.assertIn("unresolved_sensitive_ask", res_changed.get("blocked_reasons") or ())


class TestWorkstream2SiblingPaymentAnchors(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = Path(self._tmp.name) / "ledger.sqlite"
        self.store_alice = SqliteStore(str(self.db_path))
        self.store_alice.mailbox = "alice@home.example"
        self.store_bob = SqliteStore(str(self.db_path))
        self.store_bob.mailbox = "bob@home.example"

    def tearDown(self):
        self.store_alice.close()
        self.store_bob.close()
        self._tmp.cleanup()

    def _eval_with_store(
        self,
        store: SqliteStore,
        *,
        from_addr: str,
        iban: str,
        auth: dict,
        freemail: bool = False,
        quoted: bool = False,
        message_id: str = "<m@acme-property.example>",
    ) -> dict:
        from dokimasia import baseline as baseline_mod, features
        dom = from_addr.rsplit("@", 1)[-1].lower()
        tenant_reg = features.tenant_registrable_domain(dom)
        is_shared = bool(freemail) or any(
            bool(d) and (baseline_mod.is_shared_sender_domain(d) or features.is_shared_mailbox_domain(d))
            for d in (dom, tenant_reg)
        )
        sib = store.domain_payment_anchors(from_addr, tenant_reg) if not is_shared else []
        sib_ok = bool(not is_shared and bills.sibling_anchor_auth_satisfied(auth))
        return bills.payment_deviation(
            [{"iban": iban, "quoted": quoted, "source": "received_body"}],
            store.payment_anchors(from_addr),
            mailbox=store.mailbox,
            from_addr=from_addr,
            message_id=message_id,
            sibling_anchors=sib,
            sibling_auth_ok=sib_ok,
        )

    def test_paired_synthetic_sequences_sibling_continuity_vs_bec_pivots(self):
        # Step 0: Cold mailbox / missing history works cleanly without errors
        cold = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth={"dmarc": "pass", "dkim": "pass", "dkim_aligned": True},
        )
        self.assertEqual(cold["anchor_status"], "missing")
        self.assertEqual(cold["anchor_scope"], "none")
        self.assertFalse(cold["changed"])

        # Step 1: User verifies IBAN A under onboarding@acme-property.example
        self.store_alice.verify_payment_anchor(
            "onboarding@acme-property.example",
            IBAN_A,
            verified_by="portal:alice",
            source_message_id="<onboard-1@acme-property.example>",
        )

        # Sequence A (Routine continuation): billing@acme-property.example sends IBAN A with dmarc=pass
        routine_auth = {"dmarc": "pass", "dkim": "pass", "dkim_aligned": True}
        routine_pay = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth=routine_auth,
            message_id="<bill-1@acme-property.example>",
        )
        self.assertEqual(routine_pay["anchor_status"], "verified")
        self.assertEqual(routine_pay["anchor_scope"], "domain_sibling")
        self.assertEqual(routine_pay["sibling_verified_anchors"], [IBAN_A])
        self.assertEqual(routine_pay["sibling_anchor_sources"], ["onboarding@acme-property.example"])
        self.assertEqual(routine_pay["anchors"], [IBAN_A])
        self.assertFalse(routine_pay["changed"])

        routine_verdict = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="bill",
            payment_kind="routine_invoice",
            asks_for={"payment": True},
            bill={"payee": "Acme Property", "amount": "1200.00", "currency": "EUR", "iban": IBAN_A},
        )
        safe_decision = policy.Decision(
            action="none", level=0, route="", colour="", alert=False, kind="", bill=None,
        )
        # Stage 1 gate_unanchored_iban must NOT fire and routine_payment_mail accepts it
        gate_routine = investigator.evaluate_doubt_gate(
            verdict=routine_verdict,
            signals=dict(_base_signals(from_addr="billing@acme-property.example"), floor="safe"),
            decision=safe_decision,
            payment=routine_pay,
        )
        self.assertNotIn("unanchored_or_changed_iban", gate_routine["reasons"])
        self.assertNotIn("payment_anchor_changed", gate_routine["reasons"])
        self.assertTrue(
            escalation.routine_established_payment(
                signals=dict(_base_signals(from_addr="billing@acme-property.example"), floor="safe"),
                verdict=routine_verdict,
                payment=routine_pay,
                relation={"in_n": 0, "out_n": 0, "in_junk": 0},
                domain_relation={"dom": "acme-property.example", "in_n": 6, "out_n": 1, "in_junk": 0},
            )
        )

        # Sequence B (BEC pivot — changed IBAN on sibling): billing@ sends IBAN B != A
        pivot_pay = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_B,
            auth=routine_auth,
            message_id="<bill-pivot@acme-property.example>",
        )
        self.assertEqual(pivot_pay["anchor_status"], "missing")
        self.assertEqual(pivot_pay["anchor_scope"], "none")
        self.assertNotIn("sibling_verified_anchors", pivot_pay)
        self.assertEqual(pivot_pay["anchors"], [])

        pivot_verdict = classify.Verdict(
            verdict="safe",
            confidence=0.90,
            category="bill",
            payment_kind="routine_invoice",
            asks_for={"payment": True},
            bill={"payee": "Acme Property", "amount": "1200.00", "currency": "EUR", "iban": IBAN_B},
        )
        gate_pivot = investigator.evaluate_doubt_gate(
            verdict=pivot_verdict,
            signals=dict(_base_signals(from_addr="billing@acme-property.example"), floor="safe"),
            decision=safe_decision,
            payment=pivot_pay,
        )
        self.assertIn("unanchored_or_changed_iban", gate_pivot["reasons"])
        self.assertFalse(
            escalation.routine_established_payment(
                signals=dict(_base_signals(from_addr="billing@acme-property.example"), floor="safe"),
                verdict=pivot_verdict,
                payment=pivot_pay,
                relation={"in_n": 0, "out_n": 0, "in_junk": 0},
                domain_relation={"dom": "acme-property.example", "in_n": 6, "out_n": 1, "in_junk": 0},
            )
        )

        # ToolBelt exposes sibling anchor A (opaque handle + role) to Stage 2 Investigator
        tb = investigator.ToolBelt(
            self.store_alice,
            None,
            mailbox="alice@home.example",
            allowed_domains={"acme-property.example"},
            message_context={
                "facts": {
                    "from_addr": "billing@acme-property.example",
                    "from_domain": "acme-property.example",
                    "registrable_domain": "acme-property.example",
                    "freemail": False,
                },
                "payment": pivot_pay,
            },
        )
        baselines_payload, _, _ = tb._tool_get_baselines_and_payments({})
        dom_anchors = (baselines_payload.get("baselines") or {}).get("domain_payment_anchors") or []
        self.assertEqual(len(dom_anchors), 1)
        self.assertEqual(dom_anchors[0]["iban_ref"], investigator.ToolBelt._opaque_iban_handle(IBAN_A))
        self.assertEqual(dom_anchors[0]["trust_state"], "verified")
        self.assertEqual(dom_anchors[0]["from_addr_role"], "onboarding")

        # Sequence C (BEC pivot — changed IBAN on exact sender): onboarding@ sends IBAN B
        # Even if finance@ had IBAN B verified, exact-sender precedence MUST trigger payment_anchor_changed!
        self.store_alice.verify_payment_anchor(
            "finance@acme-property.example",
            IBAN_B,
            verified_by="portal:alice",
            source_message_id="<fin-1@acme-property.example>",
        )
        exact_pivot = self._eval_with_store(
            self.store_alice,
            from_addr="onboarding@acme-property.example",
            iban=IBAN_B,
            auth=routine_auth,
            message_id="<onboard-pivot@acme-property.example>",
        )
        self.assertTrue(exact_pivot["changed"])
        self.assertEqual(exact_pivot["unknown_accounts"], [IBAN_B])
        self.assertEqual(exact_pivot["anchor_scope"], "exact_sender")

        # Cross-mailbox isolation: bob@home.example MUST NEVER see alice's anchor
        bob_pay = self._eval_with_store(
            self.store_bob,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth=routine_auth,
            message_id="<bob-1@acme-property.example>",
        )
        self.assertEqual(bob_pay["anchor_status"], "missing")
        self.assertEqual(bob_pay["anchors"], [])

    def test_revoked_sibling_anchor_fails_closed_in_stage1_and_stage2(self):
        # Revoked sibling anchor dominates even when another sibling is verified
        revoked_sib = [
            {"from_addr": "onboarding@acme-property.example", "iban": IBAN_A, "trust_state": "revoked"},
            {"from_addr": "finance@acme-property.example", "iban": IBAN_A, "trust_state": "verified"},
        ]
        pay = bills.payment_deviation(
            [{"iban": IBAN_A, "quoted": False, "source": "received_body"}],
            [],
            mailbox="alice@home.example",
            from_addr="billing@acme-property.example",
            message_id="<rev-1@acme-property.example>",
            sibling_anchors=revoked_sib,
            sibling_auth_ok=True,
        )
        self.assertTrue(pay["revoked_match"])
        self.assertTrue(pay["changed"])
        self.assertIn(IBAN_A, pay["revoked_anchors"])
        self.assertIn(IBAN_A, pay["unknown_accounts"])
        self.assertEqual(pay["anchor_status"], "revoked")

        # Live domain-sibling revocation in Stage 2 verify_evidence_contract also blocks fail-closed
        pay_unflagged = bills.payment_deviation(
            [{"iban": IBAN_A, "quoted": False, "source": "received_body"}],
            [],
            mailbox="alice@home.example",
            from_addr="billing@acme-property.example",
            message_id="<rev-2@acme-property.example>",
        )
        ev_live_rev = _grounded_evidence(
            domain_anchors=[{
                "iban_ref": investigator.ToolBelt._opaque_iban_handle(IBAN_A),
                "trust_state": "revoked",
                "from_addr_role": "onboarding",
            }]
        )
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(),
            payment=pay_unflagged,
            inv_result=_inv_safe_result(asks_for={"payment": False}),
            tool_evidence=ev_live_rev,
            relation={"in_n": 6, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertIn("payment_anchor_changed", res.get("blocked_reasons") or ())

    def test_observed_sibling_freemail_and_auth_failures_never_inherit(self):
        # 1. Observed-only sibling anchor MUST NOT grant continuity
        self.store_alice.record_observed_first_iban_anchor(
            "onboarding@acme-property.example",
            IBAN_A,
            source_message_id="<obs-1@acme-property.example>",
        )
        obs_pay = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth={"dmarc": "pass", "dkim": "pass", "dkim_aligned": True},
        )
        self.assertEqual(obs_pay["anchor_status"], "missing")
        self.assertEqual(obs_pay["anchors"], [])

        # Promote to verified for subsequent isolation tests
        self.store_alice.verify_payment_anchor(
            "onboarding@acme-property.example",
            IBAN_A,
            verified_by="portal:alice",
            source_message_id="<ver-1@acme-property.example>",
        )

        # 2. Auth failure isolation: dmarc=fail and unaligned DKIM + dmarc=none MUST NOT inherit
        for bad_auth in (
            {"dmarc": "fail", "dkim": "pass", "dkim_aligned": True},
            {"dmarc": "none", "dkim": "pass", "dkim_aligned": False},
            {"dmarc": "none", "dkim": "none", "dkim_aligned": False},
        ):
            with self.subTest(bad_auth=bad_auth):
                pay_bad = self._eval_with_store(
                    self.store_alice,
                    from_addr="billing@acme-property.example",
                    iban=IBAN_A,
                    auth=bad_auth,
                )
                self.assertEqual(pay_bad["anchor_status"], "missing")
                self.assertEqual(pay_bad["anchors"], [])

        # Aligned DKIM + dmarc=none DOES satisfy sibling_anchor_auth_satisfied
        pay_aligned = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth={"dmarc": "none", "dkim": "pass", "dkim_aligned": True},
        )
        self.assertEqual(pay_aligned["anchor_status"], "verified")
        self.assertEqual(pay_aligned["anchor_scope"], "domain_sibling")

        # 3. Freemail / shared domain isolation: alice@gmail.com -> bob@gmail.com MUST NOT inherit
        self.store_alice.verify_payment_anchor(
            "alice@gmail.com",
            IBAN_C,
            verified_by="portal:alice",
            source_message_id="<gm-1@gmail.com>",
        )
        self.assertEqual(self.store_alice.domain_payment_anchors("bob@gmail.com", "gmail.com"), [])
        gm_pay = self._eval_with_store(
            self.store_alice,
            from_addr="bob@gmail.com",
            iban=IBAN_C,
            auth={"dmarc": "pass", "dkim": "pass", "dkim_aligned": True},
            freemail=True,
        )
        self.assertEqual(gm_pay["anchor_status"], "missing")
        self.assertEqual(gm_pay["anchors"], [])

        # 4. Quoted IBAN MUST NOT inherit sibling anchor
        quoted_pay = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth={"dmarc": "pass", "dkim": "pass", "dkim_aligned": True},
            quoted=True,
        )
        self.assertEqual(quoted_pay["anchor_status"], "missing")
        self.assertTrue(quoted_pay["uncertain"])

    def test_compromised_real_account_pivot_stays_blocked_despite_sibling_anchor(self):
        self.store_alice.verify_payment_anchor(
            "onboarding@acme-property.example",
            IBAN_A,
            verified_by="portal:alice",
            source_message_id="<ver-comp@acme-property.example>",
        )
        pay = self._eval_with_store(
            self.store_alice,
            from_addr="billing@acme-property.example",
            iban=IBAN_A,
            auth={"dmarc": "pass", "dkim": "pass", "dkim_aligned": True},
        )
        self.assertEqual(pay["anchor_status"], "verified")

        # Compromised account adds credential ask -> routine_payment_mail MUST reject
        cred_verdict = classify.Verdict(
            verdict="safe",
            confidence=0.95,
            category="bill",
            payment_kind="routine_invoice",
            asks_for={"payment": True, "credentials": True},
            bill={"payee": "Acme Property", "amount": "1200.00", "currency": "EUR", "iban": IBAN_A},
        )
        self.assertFalse(
            escalation.routine_established_payment(
                signals=dict(_base_signals(), floor="safe"),
                verdict=cred_verdict,
                payment=pay,
                relation={"in_n": 0, "out_n": 0, "in_junk": 0},
                domain_relation={"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0},
            )
        )

        # Compromised account adds Reply-To redirect -> Stage 2 MUST block
        sig_rt = _base_signals(extra_sig_codes=("cross_domain_reply_to",))
        sig_rt["facts"]["reply_domain"] = "attacker-collect.example"
        sig_rt["facts"]["reply_to"] = "cashier@attacker-collect.example"
        res_rt = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=sig_rt,
            verdict_obj=_autopay_bill_verdict(asks_for={"payment": True}, payment_kind="routine_invoice"),
            payment=pay,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=_grounded_evidence(),
            relation={"in_n": 6, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res_rt["outcome"], "keep_human")
        self.assertIn("reply_redirect_sensitive_ask", res_rt.get("blocked_reasons") or ())

        # Compromised account adds external payment link -> Stage 2 MUST block
        res_ext = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="safe",
            signals=_base_signals(),
            verdict_obj=_autopay_bill_verdict(asks_for={"payment": True}, payment_kind="routine_invoice"),
            payment=pay,
            inv_result=_inv_safe_result(asks_for={"payment": True}),
            tool_evidence=_grounded_evidence(),
            links=[{
                "href": "https://pay-portal.evil-checkout.example/pay/123",
                "host": "pay-portal.evil-checkout.example",
                "anchor": "Pay now",
            }],
            link_history=set(),
            relation={"in_n": 6, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "acme-property.example", "in_n": 10, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res_ext["outcome"], "keep_human")
        self.assertIn("external_payment_link", res_ext.get("blocked_reasons") or ())


class TestWorkstream4AttachmentLogHygiene(unittest.TestCase):
    def test_benign_unsupported_bucket_does_not_emit_warning_while_blocking_gaps_do(self):
        benign_cov = [
            {"status": "ok"},
            {"status": "unsupported", "mime_bucket": "other"},
        ]
        self.assertFalse(attachment_channel.has_blocking_coverage_gap(benign_cov))

        for blocking_cov in (
            [{"status": "encrypted"}],
            [{"status": "unsupported", "mime_bucket": "archive"}],
            [{"status": "timeout"}],
        ):
            with self.subTest(blocking_cov=blocking_cov):
                self.assertTrue(attachment_channel.has_blocking_coverage_gap(blocking_cov))

    def test_main_process_one_logging_level_for_benign_vs_blocking_coverage(self):
        from dokimasia import main as main_mod

        logger = logging.getLogger("dokimasia")

        def _run_with_coverage(cov):
            raw = (
                b"From: billing@acme-property.example\r\n"
                b"To: alice@home.example\r\n"
                b"Subject: Monthly invoice\r\n"
                b"Message-ID: <log-hyg@acme-property.example>\r\n"
                b"Authentication-Results: mx.home.example; dmarc=pass; dkim=pass header.d=acme-property.example; spf=pass\r\n"
                b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
                b"Your invoice is attached.\r\n"
            )
            with tempfile.TemporaryDirectory() as tmp:
                from tests.gap_fixtures import config as test_config

                store = SqliteStore(str(Path(tmp) / "s.sqlite"))
                store.mailbox = "alice@home.example"
                cfg = test_config("alice@home.example")
                fake_box = types.SimpleNamespace(
                    fetch_raw=lambda _uid: raw,
                    count_sent_to=lambda *a, **k: 0,
                    count_from=lambda *a, **k: 0,
                )
                captured: list[logging.LogRecord] = []

                class _Cap(logging.Handler):
                    def emit(self, record):
                        captured.append(record)

                handler = _Cap(level=logging.DEBUG)
                old_level = logger.level
                logger.setLevel(logging.DEBUG)
                logger.addHandler(handler)
                try:
                    with (
                        mock.patch("dokimasia.attachment_text.inspect_attachments", return_value=(
                            [],
                            cov,
                            [],
                            {
                                "link_hosts": [], "pdf_uri_hosts": [], "svg_link_hosts": [],
                                "ics_link_hosts": [], "office_link_hosts": [], "active_content": [],
                            },
                        )),
                        mock.patch.object(main_mod, "share_pdf_text_enabled", return_value=False),
                        mock.patch.object(
                            main_mod.features, "extract_links", side_effect=StopIteration("stop_after_coverage")
                        ),
                    ):
                        try:
                            main_mod.process_uid(cfg, store, fake_box, 1, dry_run=True)
                        except StopIteration:
                            pass
                finally:
                    logger.removeHandler(handler)
                    logger.setLevel(old_level)
                    store.close()
                return captured

        benign_records = _run_with_coverage([{"status": "ok"}, {"status": "unsupported", "mime_bucket": "other"}])
        self.assertFalse(
            any(r.levelno >= logging.WARNING and "attachment payment coverage incomplete" in r.getMessage()
                for r in benign_records),
            "Benign unsupported bucket must NOT emit WARNING",
        )
        self.assertTrue(
            any(r.levelno == logging.DEBUG and "non-blocking" in r.getMessage() for r in benign_records),
            "Benign unsupported bucket should log at DEBUG",
        )

        blocking_records = _run_with_coverage([{"status": "ok"}, {"status": "encrypted"}])
        self.assertTrue(
            any(r.levelno == logging.WARNING and "attachment payment coverage incomplete: encrypted" in r.getMessage()
                for r in blocking_records),
            "Encrypted attachment gap MUST emit WARNING",
        )

        archive_records = _run_with_coverage([{"status": "unsupported", "mime_bucket": "archive"}])
        self.assertTrue(
            any(r.levelno == logging.WARNING and "attachment payment coverage incomplete: unsupported" in r.getMessage()
                for r in archive_records),
            "Blocking unsupported archive bucket MUST emit WARNING",
        )


if __name__ == "__main__":
    unittest.main()
