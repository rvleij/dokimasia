"""Hardening PR B regression tests: observed/verified/revoked IBAN lifecycle,
transactional lease fencing, payment evidence completeness, duplicate-Message-ID
ownership isolation, delayed-clear guards, and Decision Card / notice reconciliation.
"""
from __future__ import annotations

from email.message import EmailMessage
import json
from pathlib import Path
from types import SimpleNamespace
import unittest

from dokimasia import (
    bills,
    card_intents,
    classify,
    config,
    features,
    investigator,
    investigator_worker,
    portal_pages,
    portal_read,
)
from tests import test_decisions_pg as dpg
from tests.test_payment_deviation import config as pay_cfg

_PG_SOCKET = getattr(dpg, "SOCKET", None)

IBAN_GARDENER = "NL91ABNA0417164300"
IBAN_ATTACKER = "NL20INGB0001234567"
AUTH_STRONG = {
    "spf": "pass",
    "dkim": "pass",
    "dmarc": "pass",
    "aligned_dkim": True,
    "aligned_spf": True,
}


def _pay_obs(iban: str, *, anchors=(), body_truncated: bool = False, quote_conflict: bool = False) -> dict:
    obs = [{"iban": iban, "quoted": quote_conflict, "quote_conflict": quote_conflict, "source": "received_body"}]
    pay = bills.payment_deviation(
        obs,
        list(anchors),
        mailbox="personal",
        from_addr="gardener@example.org",
        message_id="<inv@example.org>",
    )
    if body_truncated:
        pay["body_truncated"] = True
    return pay


class TestHardeningPrBUnit(unittest.TestCase):
    def test_observed_anchor_is_never_treated_as_verified_and_detects_change(self):
        observed_row = {
            "iban": IBAN_GARDENER,
            "verified_by": "observed:investigator_context",
            "trust_state": "observed",
        }
        same = _pay_obs(IBAN_GARDENER, anchors=[observed_row])
        self.assertEqual(same["anchor_status"], "observed")
        self.assertEqual(same["anchors"], [])
        self.assertEqual(same["observed_anchors"], [IBAN_GARDENER])
        self.assertFalse(same["changed"])
        self.assertEqual(same["unknown_accounts"], [])

        # Observed anchor must NOT unlock passive IBAN suppression as if verified.
        v_passive = classify.Verdict(
            verdict="safe", confidence=0.95, category="other",
            payment_kind="none", asks_for={"payment": False},
        )
        self.assertFalse(bills.is_passive_iban(v_passive, same))

        # Swapping away from an observed anchor still triggers changed=True!
        swapped = _pay_obs(IBAN_ATTACKER, anchors=[observed_row])
        self.assertTrue(swapped["changed"])
        self.assertEqual(swapped["unknown_accounts"], [IBAN_ATTACKER])
        self.assertEqual(swapped["observed_anchors"], [IBAN_GARDENER])

    def test_revoked_anchor_forces_changed_and_blocks_contextual_clear(self):
        revoked_row = {
            "iban": IBAN_GARDENER,
            "verified_by": "observed:investigator_context",
            "trust_state": "revoked",
        }
        pay = _pay_obs(IBAN_GARDENER, anchors=[revoked_row])
        self.assertTrue(pay["revoked_match"])
        self.assertTrue(pay["changed"])
        self.assertEqual(pay["anchor_status"], "revoked")
        self.assertEqual(pay["revoked_anchors"], [IBAN_GARDENER])

        v = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
            bill={"iban": IBAN_GARDENER},
        )
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "floor": "review", "hard": False, "auth": AUTH_STRONG,
                "facts": {"from_domain": "example.org", "registrable_domain": "example.org"},
                "signal_codes": ["payment_iban_changed"],
            },
            verdict_obj=v,
            payment=pay,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "example.org", "in_n": 3, "out_n": 2, "in_junk": 0},
            inv_result={
                "verdict": "safe", "confidence": 0.96,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
            },
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": {"get_baselines_and_payments": {"status": "observed"}},
            },
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertEqual(res["reason"], "payment_anchor_changed")
        self.assertNotIn("observed_iban", res)

    def test_repeat_observed_invoice_clears_quietly_without_auto_promotion(self):
        observed_row = {
            "iban": IBAN_GARDENER,
            "verified_by": "observed:investigator_context",
            "trust_state": "observed",
        }
        pay = _pay_obs(IBAN_GARDENER, anchors=[observed_row])
        v = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
            bill={"iban": IBAN_GARDENER},
        )
        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "floor": "review", "hard": False, "auth": AUTH_STRONG,
                "facts": {"from_domain": "example.org", "registrable_domain": "example.org"},
                "signal_codes": ["unanchored_iban"],
            },
            verdict_obj=v,
            payment=pay,
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "example.org", "in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result={
                "verdict": "safe", "confidence": 0.94,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
            },
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": {"get_baselines_and_payments": {"status": "observed"}},
            },
        )
        self.assertEqual(res["outcome"], "iban_verified_clear")
        self.assertEqual(res["reason"], "iban_context_logical_clear")
        self.assertTrue(res.get("observed_iban_existing"))
        self.assertEqual(res.get("observed_iban"), IBAN_GARDENER)

    def test_missing_payment_fields_sets_flag_and_blocks_passive_iban(self):
        raw_json = json.dumps({
            "verdict": "safe",
            "confidence": 0.95,
            "category": "other",
            "reasons": ["routine"],
            "asks_for": {"credentials": False, "money_or_giftcards": False},
        })
        v = classify.parse_response(raw_json)
        self.assertTrue(v.payment_fields_missing)
        self.assertEqual(v.payment_kind, "none")

        pay = _pay_obs(IBAN_GARDENER, anchors=[])
        self.assertFalse(bills.is_passive_iban(v, pay))

        # Explicit payment_kind="none" + explicit asks_for.payment=False still qualifies as passive.
        raw_explicit = json.dumps({
            "verdict": "safe",
            "confidence": 0.95,
            "category": "newsletter",
            "reasons": ["footer"],
            "payment_kind": "none",
            "asks_for": {"payment": False},
        })
        v_explicit = classify.parse_response(raw_explicit)
        self.assertFalse(v_explicit.payment_fields_missing)
        self.assertTrue(bills.is_passive_iban(v_explicit, pay))

    def test_payment_body_parts_decoupled_64k_and_truncation_blocks_contextual_clear(self):
        m = EmailMessage()
        m["From"] = "gardener@example.org"
        m["To"] = "alice@example.org"
        m["Subject"] = "Long Invoice"
        m.set_content("A" * (features.PAYMENT_BODY_SCAN_CHARS + 2048) + f"\nIBAN: {IBAN_GARDENER}\n")
        parts = features.payment_body_parts(m)
        self.assertTrue(parts["truncated"])
        self.assertEqual(len(parts["plain"]), features.PAYMENT_BODY_SCAN_CHARS)

        # body_truncated blocks passive suppression and contextual IBAN learning/clear.
        pay_trunc = _pay_obs(IBAN_GARDENER, anchors=[], body_truncated=True)
        v = classify.Verdict(
            verdict="safe", confidence=0.95, category="newsletter",
            payment_kind="none", asks_for={"payment": False},
        )
        self.assertFalse(bills.is_passive_iban(v, pay_trunc))

        res = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={
                "floor": "review", "hard": False, "auth": AUTH_STRONG,
                "facts": {"from_domain": "example.org", "registrable_domain": "example.org"},
                "signal_codes": ["unanchored_iban"],
            },
            verdict_obj=classify.Verdict(
                verdict="safe", confidence=0.92, category="bill",
                payment_kind="manual_payment_request", asks_for={"payment": True},
                bill={"iban": IBAN_GARDENER},
            ),
            payment=pay_trunc,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "example.org", "in_n": 3, "out_n": 2, "in_junk": 0},
            inv_result={
                "verdict": "safe", "confidence": 0.95,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
            },
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": {"get_baselines_and_payments": {"status": "observed"}},
            },
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertEqual(res["reason"], "unverified_or_changed_iban")

        # Worker payload round-trips payment_fields_missing & body_truncated cleanly.
        v_missing = classify.Verdict(
            verdict="safe", confidence=0.9, category="other",
            payment_kind="none", payment_fields_missing=True,
        )
        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "gardener@example.org", "from_domain": "example.org"},
            auth=AUTH_STRONG,
            signals={"floor": "review", "hard": False, "auth": AUTH_STRONG},
            verdict=v_missing,
            decision=SimpleNamespace(level=1, action="flag_only", route="", colour="yellow", kind="review", alert=True, reasons=[]),
            payment=pay_trunc,
        )
        self.assertTrue(payload["payment"]["body_truncated"])
        self.assertTrue(payload["verdict"]["payment_fields_missing"])
        rehydrated = investigator_worker._rehydrate_verdict(payload["verdict"])
        self.assertTrue(rehydrated.payment_fields_missing)

    def test_quote_conflict_preserved_blocks_passive_and_contextual_learning(self):
        from tests import gap_fixtures as gf
        from tests._fake_store import Store

        m = EmailMessage()
        m["From"] = "gardener@example.org"
        m["To"] = "alice@example.org"
        m["Subject"] = "Re: Invoice"
        m["Message-ID"] = "<quote-conflict@example.org>"
        m["Authentication-Results"] = "mail.example.com; spf=pass; dkim=pass; dmarc=pass"
        m.set_content(
            f"Please pay to {IBAN_GARDENER}.\n\n"
            f"> Earlier quoted line mentioning {IBAN_GARDENER}\n"
        )
        store = Store()
        cfg = pay_cfg()
        v = classify.Verdict(
            verdict="safe", confidence=0.92, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
            bill={"iban": IBAN_GARDENER},
        )
        res = gf.run(store, cfg, m.as_bytes(), verdict=v)
        pay = res["signals"]["payment"]
        self.assertTrue(pay.get("quote_conflict"))
        self.assertTrue(pay.get("uncertain"))
        self.assertFalse(bills.is_passive_iban(v, pay))

        contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=res["signals"],
            verdict_obj=v,
            payment=pay,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "example.org", "in_n": 3, "out_n": 2, "in_junk": 0},
            inv_result={
                "verdict": "safe", "confidence": 0.96,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
            },
            tool_evidence={
                "tools_called": ["get_baselines_and_payments"],
                "tool_outcomes": {"get_baselines_and_payments": {"status": "observed"}},
            },
        )
        self.assertEqual(contract["outcome"], "keep_human")
        self.assertNotIn("observed_iban", contract)

    def test_delayed_clear_blocked_by_stronger_phishing_flag(self):
        reason = investigator_worker._delayed_clear_blocked_reason(
            None,
            "alice@example.org",
            uidvalidity=777,
            uid=10,
            raw_flags=["\\Flagged", "Dokimasia-Phishing"],
            phase1_level=2,
        )
        self.assertEqual(reason, "warning_superseded")

    def test_portal_pages_honestly_label_observed_anchors_and_receipts(self):
        learning_html = portal_pages.learning(
            {
                "contacts": [], "has_more_contacts": False, "summary": {},
                "profiles": [], "flood_status": [], "flood_history": [],
                "domain_style_profiles": [], "infra": [], "personal_tactics": [],
                "public_tactics": [],
                "payment_anchors": [{
                    "mailbox": "alice@example.org",
                    "from_addr": "gardener@example.org",
                    "iban": IBAN_GARDENER,
                    "verified_by": "observed:investigator_context",
                    "verified_at": 1700000000.0,
                    "trust_state": "observed",
                }],
                "trusted_link_hosts": [], "trusted_sister_domains": [],
                "conversation_summary": {}, "backfill": [], "inbox_catchup": [],
                "detection_packs": {},
            },
            {"personal": "alice@example.org"},
            "",
            csrf_token="tok-123",
            writable_mailboxes=["alice@example.org"],
        )
        self.assertIn("Observed (unverified)", learning_html)
        self.assertIn('action="/payment-anchors/manage"', learning_html)
        self.assertIn('name="action" value="verify"', learning_html)
        self.assertIn('name="action" value="revoke"', learning_html)

        inv_html = portal_pages.investigated(
            {
                "available": True, "runs": [], "counts_7d": {}, "has_more": False,
                "pending_receipts": [{
                    "receipt_id": 42,
                    "mailbox": "alice@example.org",
                    "from_addr": "gardener@example.org",
                    "iban": IBAN_GARDENER,
                    "verified_domain": "example.org",
                    "verified_url": "",
                    "source_message_id": "<inv-1@example.org>",
                    "job_id": 7,
                    "status": "pending",
                    "created_at": None,
                    "resolved_at": None,
                    "receipt_source": "observed_context",
                }],
                "resolved_receipts": [],
            },
            {"personal": "alice@example.org"},
            "",
            subtab="iban",
            csrf_token="tok-123",
            writable=True,
            writable_mailboxes=["alice@example.org"],
        )
        self.assertIn("Observed from conversation context — not independently verified.", inv_html)
        self.assertIn('action="/iban-receipts/42"', inv_html)
        self.assertIn('name="action" value="anchor"', inv_html)
        self.assertIn('name="action" value="revoke"', inv_html)
        self.assertNotIn("Verified on:", inv_html)


@unittest.skipUnless(
    bool(_PG_SOCKET) and Path(str(_PG_SOCKET)).exists(),
    "disposable PG socket unavailable; run via scripts/test_disposable_pg.py",
)
class TestHardeningPrBPg(dpg.DecisionFixture, unittest.TestCase):
    def _make_cfg(self, mailbox: str = "alice@example.org", *, mode: str = "flag_only", mark_checked: bool = False):
        import dataclasses
        base = pay_cfg(mailbox)
        return dataclasses.replace(
            base,
            actions=dataclasses.replace(base.actions, mode=mode, mark_checked=mark_checked),
            folders=dataclasses.replace(base.folders, review="AI Quarantine", sent="Sent", archive="Archive"),
            investigator_llm=config.InvestigatorLlmCfg(model="test-inv", base_url="http://127.0.0.1:1"),
        )

    def _raw_invoice_bytes(self, sender: str, mid: str, iban: str) -> bytes:
        m = EmailMessage()
        m["From"] = sender
        m["To"] = "alice@example.org"
        m["Subject"] = "Garden Maintenance Invoice"
        m["Message-ID"] = mid
        m["Authentication-Results"] = "mail.example.com; spf=pass; dkim=pass; dmarc=pass"
        m.set_content(f"Hi, please transfer EUR 120 to {iban}. Thanks!\n")
        return m.as_bytes()

    def _job_payload(self, cfg, raw: bytes, sender: str, iban: str, anchors=()) -> dict:
        from hashlib import sha256
        from dokimasia import investigation_evidence as ev_mod
        msg = features.parse_message(raw)
        pay = _pay_obs(iban, anchors=anchors)
        pay["attachment_coverage"] = []
        v = classify.Verdict(
            verdict="safe", confidence=0.9, category="bill",
            payment_kind="manual_payment_request", asks_for={"payment": True},
            bill={"iban": iban},
        )
        decision = SimpleNamespace(
            level=1, action="flag_only", route="", colour="yellow",
            kind="review", alert=True, reasons=["unanchored_iban"], bill={"iban": iban},
        )
        auth = ev_mod.safe_auth(ev_mod.edge_auth(msg, cfg, cfg.imap.mailbox))
        sigs = {
            "floor": "review", "hard": False, "auth": auth,
            "facts": {"from_domain": "example.org", "registrable_domain": "example.org"},
            "signal_codes": ["unanchored_iban"],
            "history_hits": 0, "sent_to": True, "learned_spam": False, "rspamd_caught": False,
        }
        snap = ev_mod.snapshot(
            signals=sigs, verdict=v, payment=pay,
            links=[], history=None,
            incomplete=False,
            max_links=cfg.limits.max_links,
        )
        return investigator_worker.build_job_payload(
            facts={"from_addr": sender, "from_domain": "example.org", "registrable_domain": "example.org"},
            auth=auth,
            signals=sigs,
            verdict=v,
            decision=decision,
            payment=pay,
            relation={"in_n": 3, "out_n": 2, "in_junk": 0},
            domain_relation={"dom": "example.org", "in_n": 3, "out_n": 2, "in_junk": 0},
            links=[],
            attachments=[],
            evidence_snapshot=snap,
            delivery_sha256=sha256(raw).hexdigest(),
            max_links=cfg.limits.max_links,
        )

    def _fake_box(self, raw: bytes, uid: int = 101, uidvalidity: int = 777, flags=None, mid: str = "<m@example.org>"):
        class _Box:
            supports_custom_keywords = True
            def __init__(self):
                self.flags = list(flags or [])
                self.removed = []
                self.added = []
            def select(self, folder, readonly=True):
                return uidvalidity
            def fetch_raw(self, u):
                return raw if u == uid else None
            def peek_clawback_state(self, u):
                if u != uid:
                    return None
                return {"flags": set(self.flags), "modseq": 10, "message_id": mid}
            def get_flags(self, u):
                return set(self.flags)
            def current_flags(self, u):
                return list(self.flags)
            def remove_flag(self, u, f):
                self.removed.append(f)
                self.flags = [x for x in self.flags if x.lower() != f.lower()]
                return True
            def add_flag(self, u, f):
                self.added.append(f)
                if f not in self.flags:
                    self.flags.append(f)
                return True
        return _Box()

    def test_observed_iban_receipt_and_portal_verify_revoke_lifecycle(self):
        from dokimasia.store import Store

        mailbox = "alice@example.org"
        sender = "gardener@example.org"
        mid1 = "<obs-life-1@example.org>"
        store = Store(self.admin.dsn)
        store.mailbox = mailbox
        self.addCleanup(store.close)
        cfg = self._make_cfg(mailbox)

        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.payment_anchors WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.verified_iban_receipt WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_outbox WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_trace WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_job WHERE mailbox = %s", (mailbox,))
        self.admin.commit()

        # 1. First logical invoice -> inserts trust_state='observed' + observed_context receipt!
        raw1 = self._raw_invoice_bytes(sender, mid1, IBAN_GARDENER)
        box1 = self._fake_box(raw1, uid=201, mid=mid1)
        payload1 = self._job_payload(cfg, raw1, sender, IBAN_GARDENER)
        self.assertFalse(payload1.get("inspection_incomplete"))
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=201, message_id=mid1,
            gate_reasons=["unanchored_or_changed_iban"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.9, hold_alert=True, payload=payload1,
        )
        job1 = investigator_worker.claim_next_job(store.db, mailbox)
        calls1 = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.94,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Logical first invoice.", "reasoning": ["Prior 2-way"], "evidence_refs": [],
            },
        ])
        res1 = investigator_worker.process_one_job(
            store.db, cfg, box1, job1, store=store, transport=lambda _m, _c: next(calls1),
        )
        self.assertEqual(res1["outcome"], "iban_verified_clear")

        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT iban, trust_state, verified_by FROM dokimasia.payment_anchors WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            self.assertEqual(cur.fetchall(), [(IBAN_GARDENER, "observed", "observed:investigator_context")])
            cur.execute(
                "SELECT receipt_id, receipt_source, status, verified_url FROM dokimasia.verified_iban_receipt "
                "WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            rec_rows = cur.fetchall()
            self.assertEqual(len(rec_rows), 1)
            receipt_id, rec_src, rec_status, rec_url = rec_rows[0]
            self.assertEqual((rec_src, rec_status, rec_url), ("observed_context", "pending", ""))

        # 2. Repeat invoice with SAME IBAN via real build_job_payload (verifies investigation_evidence accepts
        #    anchor_status='observed' without marking inspection_incomplete!) clears quietly and NEVER auto-promotes!
        mid2 = "<obs-life-2@example.org>"
        raw2 = self._raw_invoice_bytes(sender, mid2, IBAN_GARDENER)
        box2 = self._fake_box(raw2, uid=202, mid=mid2)
        payload2 = self._job_payload(cfg, raw2, sender, IBAN_GARDENER, anchors=[{
            "iban": IBAN_GARDENER, "trust_state": "observed", "verified_by": "observed:investigator_context",
        }])
        self.assertFalse(payload2.get("inspection_incomplete"))
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=202, message_id=mid2,
            gate_reasons=["unanchored_or_changed_iban"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.9, hold_alert=True, payload=payload2,
        )
        job2 = investigator_worker.claim_next_job(store.db, mailbox)
        calls2 = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.94,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Repeat observed invoice.", "reasoning": ["Consistent"], "evidence_refs": [],
            },
        ])
        res2 = investigator_worker.process_one_job(
            store.db, cfg, box2, job2, store=store, transport=lambda _m, _c: next(calls2),
        )
        self.assertEqual(res2["outcome"], "iban_verified_clear")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT trust_state FROM dokimasia.payment_anchors WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            self.assertEqual(cur.fetchone()[0], "observed")

        # 3. Portal user (dokimasia_cards role) clicks Revoke on the observed receipt!
        cards_conn = dpg.db("dokimasia_cards")
        self.addCleanup(cards_conn.close)
        rev_res = portal_read.resolve_iban_receipt(
            cards_conn, mailbox=mailbox, receipt_id=receipt_id, action="revoke", actor="user-1",
        )
        self.assertEqual(rev_res, "revoked")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT trust_state, revoked_by FROM dokimasia.payment_anchors WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            state, rev_by = cur.fetchone()
            self.assertEqual(state, "revoked")
            self.assertTrue(str(rev_by).startswith("portal_iban_receipt:"))

        # 4. Subsequent invoice with the revoked IBAN MUST fail closed and NEVER resurrect it!
        mid3 = "<obs-life-3@example.org>"
        raw3 = self._raw_invoice_bytes(sender, mid3, IBAN_GARDENER)
        box3 = self._fake_box(raw3, uid=203, mid=mid3)
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=203, message_id=mid3,
            gate_reasons=["unanchored_or_changed_iban"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.9, hold_alert=True,
            payload=self._job_payload(cfg, raw3, sender, IBAN_GARDENER),  # stale payload claiming missing anchor!
        )
        job3 = investigator_worker.claim_next_job(store.db, mailbox)
        calls3 = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.95,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Attempted replay on revoked IBAN.", "reasoning": ["Context"], "evidence_refs": [],
            },
        ])
        res3 = investigator_worker.process_one_job(
            store.db, cfg, box3, job3, store=store, transport=lambda _m, _c: next(calls3),
        )
        self.assertEqual(res3["outcome"], "keep_human")
        self.assertEqual(res3["contract"]["reason"], "payment_anchor_changed")

        # 4b. A DIFFERENT attacker IBAN after a prior revocation MUST also fail closed and never insert a new observed anchor!
        mid3b = "<obs-life-3b@example.org>"
        raw3b = self._raw_invoice_bytes(sender, mid3b, IBAN_ATTACKER)
        box3b = self._fake_box(raw3b, uid=204, mid=mid3b)
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=204, message_id=mid3b,
            gate_reasons=["unanchored_or_changed_iban"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.9, hold_alert=True,
            payload=self._job_payload(cfg, raw3b, sender, IBAN_ATTACKER),
        )
        job3b = investigator_worker.claim_next_job(store.db, mailbox)
        calls3b = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.96,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Second IBAN after revocation.", "reasoning": ["Context"], "evidence_refs": [],
            },
        ])
        res3b = investigator_worker.process_one_job(
            store.db, cfg, box3b, job3b, store=store, transport=lambda _m, _c: next(calls3b),
        )
        self.assertEqual(res3b["outcome"], "keep_human")
        self.assertEqual(res3b["contract"]["reason"], "payment_anchor_changed")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT iban, trust_state FROM dokimasia.payment_anchors WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            self.assertEqual(cur.fetchall(), [(IBAN_GARDENER, "revoked")])

        # 5. Portal Approvals RPC manage_payment_anchor verifies it as 'verified' under dokimasia_cards.
        ver_res = portal_read.manage_payment_anchor(
            cards_conn, mailbox=mailbox, from_addr=sender, iban=IBAN_GARDENER, action="verify", actor="user-1",
        )
        self.assertEqual(ver_res, "verified")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT trust_state, verified_by, revoked_at FROM dokimasia.payment_anchors "
                "WHERE mailbox=%s AND from_addr=%s",
                (mailbox, sender),
            )
            state, ver_by, rev_at = cur.fetchone()
            self.assertEqual(state, "verified")
            self.assertTrue(str(ver_by).startswith("portal_anchor:"))
            self.assertIsNone(rev_at)

        # 6. scoped_ledger transactional advisory-locked verify & observed helpers work cleanly on PG.
        self.assertFalse(store.record_observed_first_iban_anchor(sender, IBAN_ATTACKER, source_message_id="<x@example.org>"))
        other_sender = "plumber@example.org"
        self.assertTrue(store.record_observed_first_iban_anchor(other_sender, IBAN_ATTACKER, source_message_id="<p1@example.org>"))
        store.verify_payment_anchor(other_sender, IBAN_ATTACKER, verified_by="test:explicit", source_message_id="<p1@example.org>")
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT trust_state FROM dokimasia.payment_anchors WHERE mailbox=%s AND from_addr=%s",
                (mailbox, other_sender),
            )
            self.assertEqual(cur.fetchone()[0], "verified")

    def test_stale_expired_worker_cannot_commit_observed_iban_trace_or_outbox(self):
        from dokimasia.store import Store

        mailbox = "alice@example.org"
        sender = "stale-gardener@example.org"
        mid = "<stale-lease@example.org>"
        store = Store(self.admin.dsn)
        store.mailbox = mailbox
        self.addCleanup(store.close)
        cfg = self._make_cfg(mailbox)

        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.payment_anchors WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.verified_iban_receipt WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_outbox WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_trace WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_job WHERE mailbox = %s", (mailbox,))
        self.admin.commit()

        raw = self._raw_invoice_bytes(sender, mid, IBAN_GARDENER)
        box = self._fake_box(raw, uid=301, mid=mid)
        investigator_worker.enqueue_job(
            store, mailbox=mailbox, uidvalidity=777, uid=301, message_id=mid,
            gate_reasons=["unanchored_or_changed_iban"], phase1_level=1, phase1_verdict="review",
            phase1_confidence=0.9, hold_alert=True, payload=self._job_payload(cfg, raw, sender, IBAN_GARDENER),
        )
        claimed = investigator_worker.claim_next_job(store.db, mailbox)
        self.assertIsNotNone(claimed)

        # Simulate stale-hold recovery expiring the job while worker was still thinking!
        with self.admin.cursor() as cur:
            cur.execute(
                "UPDATE dokimasia.investigator_job SET status = 'expired', error_detail = 'stale_hold_timeout' "
                "WHERE job_id = %s",
                (claimed["job_id"],),
            )
        self.admin.commit()

        calls = iter([
            {"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}},
            {
                "action": "final", "verdict": "safe", "confidence": 0.96,
                "pivot_detected": False, "solicitation_verified": False,
                "iban_context_logical": True,
                "summary": "Late worker completion.", "reasoning": ["Too late"], "evidence_refs": [],
            },
        ])
        res = investigator_worker.process_one_job(
            store.db, cfg, box, claimed, store=store, transport=lambda _m, _c: next(calls),
        )
        self.assertEqual(res["status"], "lease_lost")

        with self.admin.cursor() as cur:
            cur.execute("SELECT status FROM dokimasia.investigator_job WHERE job_id = %s", (claimed["job_id"],))
            self.assertEqual(cur.fetchone()[0], "expired")
            cur.execute("SELECT count(*) FROM dokimasia.payment_anchors WHERE mailbox = %s AND from_addr = %s", (mailbox, sender))
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM dokimasia.investigator_trace WHERE job_id = %s", (claimed["job_id"],))
            self.assertEqual(cur.fetchone()[0], 0)
            cur.execute("SELECT count(*) FROM dokimasia.investigator_outbox WHERE job_id = %s", (claimed["job_id"],))
            self.assertEqual(cur.fetchone()[0], 0)

    def test_ledger_ownership_rejects_duplicate_message_id_on_different_uid(self):
        mailbox = "alice@example.org"
        dup_mid = "<dup-mid-ownership@example.org>"
        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.mail WHERE mailbox = %s AND uidvalidity = 777 AND uid IN (410, 411)", (mailbox,))
            cur.execute(
                """INSERT INTO dokimasia.mail
                    (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, status, verdict, decision_evidence)
                VALUES (%s, 777, 410, %s, 100.0, 'sender@example.org', 'classified', 'suspicious', %s)""",
                (mailbox, dup_mid, json.dumps({"result": {"flagged": True}})),
            )
        self.admin.commit()

        self.assertTrue(
            card_intents._ledger_proves_dokimasia_flagged(self.admin, mailbox, dup_mid, uid=410, uidvalidity=777)
        )
        # Different UID with the same Message-ID MUST NOT inherit ownership proof!
        self.assertFalse(
            card_intents._ledger_proves_dokimasia_flagged(self.admin, mailbox, dup_mid, uid=411, uidvalidity=777)
        )

    def test_delayed_clear_guards_and_decision_notice_reconciliation(self):
        from dokimasia.store import Store

        mailbox = "alice@example.org"
        store = Store(self.admin.dsn)
        store.mailbox = mailbox
        self.addCleanup(store.close)
        cfg = self._make_cfg(mailbox, mode="flag_only", mark_checked=False)
        cfg_checked = self._make_cfg(mailbox, mode="flag_only", mark_checked=True)

        with self.admin.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.decision_notice_member")
            cur.execute("DELETE FROM dokimasia.decision_notice_batch")
            cur.execute("DELETE FROM dokimasia.decision_audit WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.decision WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.card_action WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.alerts WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_outbox WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.investigator_job WHERE mailbox = %s", (mailbox,))
            cur.execute("DELETE FROM dokimasia.mail WHERE mailbox = %s AND uidvalidity = 777 AND uid IN (501, 502, 503, 504)", (mailbox,))

            # Seed mail rows for 501 (human decision), 502 (deep_investigate only -> ok to clear + reconcile),
            # 503 (open other), 504 (human card_action hold -> blocks even mark_checked when hold_alert=True)
            for u in (501, 502, 503, 504):
                cur.execute(
                    """INSERT INTO dokimasia.mail
                        (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, status, verdict, decision_evidence)
                    VALUES (%s, 777, %s, %s, 100.0, 'sender@example.org', 'classified', 'suspicious', '{}')""",
                    (mailbox, u, f"<dc-{u}@example.org>"),
                )
            # Human decision on 501
            cur.execute(
                """INSERT INTO dokimasia.decision_audit
                    (actor, mailbox, kind, source_id, source_version, choice, result)
                VALUES ('human-actor', %s, 'mail', '777:501', 1, 'review_spam', 'ok')""",
                (mailbox,),
            )
            # Only deep_investigate audit on 502 (must NOT block clear!)
            cur.execute(
                """INSERT INTO dokimasia.decision_audit
                    (actor, mailbox, kind, source_id, source_version, choice, result)
                VALUES ('human-actor', %s, 'mail', '777:502', 1, 'deep_investigate', 'queued')""",
                (mailbox,),
            )
            # Human hold card_action on 504 (tests real card_action.result column and mark_checked guard!)
            cur.execute(
                """INSERT INTO dokimasia.card_action
                    (nonce, action, mailbox, addr, mid, minted_at, used_at, result, uidvalidity, uid)
                VALUES ('nonce-hold-504', 'hold', %s, 'sender@example.org', '<dc-504@example.org>',
                        now(), NULL, 'wacht', 777, 504)""",
                (mailbox,),
            )
            # Alerts + Open Decision Cards for 502 and 503
            cur.execute(
                "INSERT INTO dokimasia.alerts(mailbox, kind, text, created_at) VALUES (%s, 'high', 'Mail 502', 100.0) RETURNING id",
                (mailbox,),
            )
            alert_502 = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO dokimasia.alerts(mailbox, kind, text, created_at) VALUES (%s, 'high', 'Mail 503', 100.0) RETURNING id",
                (mailbox,),
            )
            alert_503 = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.decision
                    (mailbox, kind, source_id, source_version, source_digest, alert_id,
                     published_at, deadline, status)
                VALUES (%s, 'mail', '777:502', 1, 'd502', %s, now(), now() + interval '7 days', 'open')
                RETURNING id""",
                (mailbox, alert_502),
            )
            dec_502 = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.decision
                    (mailbox, kind, source_id, source_version, source_digest, alert_id,
                     published_at, deadline, status)
                VALUES (%s, 'mail', '777:503', 1, 'd503', %s, now(), now() + interval '7 days', 'open')
                RETURNING id""",
                (mailbox, alert_503),
            )
            dec_503 = cur.fetchone()[0]

            # 1) Sole-member pending notice batch for dec_502 -> MUST be cancelled
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, body, state)
                VALUES (gen_random_uuid(), 'alice', 'mail', 'Notice 502', 'pending') RETURNING id"""
            )
            b_pending_solo = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO dokimasia.decision_notice_member(decision_id, recipient, batch_id) VALUES (%s, 'alice', %s)",
                (dec_502, b_pending_solo),
            )
            # 2) Already-sent notice batch for dec_502 -> MUST stay 'sent'
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, body, state)
                VALUES (gen_random_uuid(), 'bob', 'mail', 'Sent 502', 'sent') RETURNING id"""
            )
            b_sent = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO dokimasia.decision_notice_member(decision_id, recipient, batch_id) VALUES (%s, 'bob', %s)",
                (dec_502, b_sent),
            )
            # 3) Multi-member pending batch containing dec_502 AND still-open dec_503 -> MUST stay 'pending'
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_batch(id, recipient, kind, body, state)
                VALUES (gen_random_uuid(), 'carol', 'mail', 'Multi 502+503', 'pending') RETURNING id"""
            )
            b_pending_multi = cur.fetchone()[0]
            cur.execute(
                "INSERT INTO dokimasia.decision_notice_member(decision_id, recipient, batch_id) "
                "VALUES (%s, 'carol', %s), (%s, 'carol', %s)",
                (dec_502, b_pending_multi, dec_503, b_pending_multi),
            )

            # Outbox rows for 501 (human decision), 502 (clean delayed clear), and 504 (held + card_action hold)
            for u, jid, held in ((501, 9001, False), (502, 9002, False), (504, 9004, True)):
                cur.execute(
                    """INSERT INTO dokimasia.investigator_job
                        (job_id, mailbox, uidvalidity, uid, message_id, gate_reasons,
                         phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, payload)
                    VALUES (%s, %s, 777, %s, %s, ARRAY['phase1_suspicious'], 2, 'suspicious', 0.8, %s, 'completed',
                            '{"facts":{"from_addr":"sender@example.org"}}'::jsonb)""",
                    (jid, mailbox, u, f"<dc-{u}@example.org>", held),
                )
                cur.execute(
                    """INSERT INTO dokimasia.investigator_outbox
                        (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                         target_level, target_action, target_colour, summary, reasons)
                    VALUES (%s, %s, 777, %s, %s, 'soft_clear', 0, 'none', '', 'Cleared', ARRAY['ok'])""",
                    (jid, mailbox, u, f"<dc-{u}@example.org>"),
                )
        self.admin.commit()

        # Drain 501: human decision preserved, IMAP flag NOT removed!
        box_501 = self._fake_box(b"", uid=501, mid="<dc-501@example.org>", flags=["\\Flagged", "Dokimasia-Suspicious"])
        with self.admin.cursor() as cur:
            cur.execute("SELECT o.*, j.payload, j.hold_alert, j.phase1_level, j.gate_reasons FROM dokimasia.investigator_outbox o JOIN dokimasia.investigator_job j ON j.job_id=o.job_id WHERE o.uid=501")
            cols = [d[0] for d in cur.description]
            row_501 = dict(zip(cols, cur.fetchone()))
        investigator_worker._apply_outbox_row(store, cfg, box_501, mailbox, row_501, "AI Quarantine", None)
        self.assertIn("\\Flagged", box_501.flags)
        self.assertIn("Dokimasia-Suspicious", box_501.flags)

        # Drain 502: legitimate delayed clear removes Dokimasia flag, expires open card, cancels solo pending batch, preserves sent & multi batches!
        box_502 = self._fake_box(b"", uid=502, mid="<dc-502@example.org>", flags=["\\Flagged", "Dokimasia-Suspicious"])
        with self.admin.cursor() as cur:
            cur.execute("SELECT o.*, j.payload, j.hold_alert, j.phase1_level, j.gate_reasons FROM dokimasia.investigator_outbox o JOIN dokimasia.investigator_job j ON j.job_id=o.job_id WHERE o.uid=502")
            cols = [d[0] for d in cur.description]
            row_502 = dict(zip(cols, cur.fetchone()))
        investigator_worker._apply_outbox_row(store, cfg, box_502, mailbox, row_502, "AI Quarantine", None)
        self.assertNotIn("\\Flagged", box_502.flags)
        self.assertNotIn("Dokimasia-Suspicious", box_502.flags)

        # Drain 504 with mark_checked=True and hold_alert=True: card_action hold MUST block stamping Dokimasia-Checked!
        box_504 = self._fake_box(b"", uid=504, mid="<dc-504@example.org>", flags=[])
        with self.admin.cursor() as cur:
            cur.execute("SELECT o.*, j.payload, j.hold_alert, j.phase1_level, j.gate_reasons FROM dokimasia.investigator_outbox o JOIN dokimasia.investigator_job j ON j.job_id=o.job_id WHERE o.uid=504")
            cols = [d[0] for d in cur.description]
            row_504 = dict(zip(cols, cur.fetchone()))
        investigator_worker._apply_outbox_row(store, cfg_checked, box_504, mailbox, row_504, "AI Quarantine", None)
        self.assertNotIn("Dokimasia-Checked", box_504.flags)

        with self.admin.cursor() as cur:
            cur.execute("SELECT status FROM dokimasia.decision WHERE id = %s", (dec_502,))
            self.assertEqual(cur.fetchone()[0], "expired")
            cur.execute("SELECT status FROM dokimasia.decision WHERE id = %s", (dec_503,))
            self.assertEqual(cur.fetchone()[0], "open")
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (b_pending_solo,))
            self.assertEqual(cur.fetchone()[0], "cancelled")
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (b_sent,))
            self.assertEqual(cur.fetchone()[0], "sent")
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (b_pending_multi,))
            self.assertEqual(cur.fetchone()[0], "pending")


class TestBatchAuditRegressions(unittest.TestCase):
    def test_payment_body_parts_extracts_encapsulated_rfc822_changed_and_revoked_ibans(self):
        from email.mime.message import MIMEMessage
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText

        inner = MIMEText(f"Please transfer EUR 1200 to {IBAN_ATTACKER}.\n", "plain", "utf-8")
        inner["From"] = "billing@vendor.example"
        inner["Subject"] = "Forwarded Invoice"

        outer = MIMEMultipart("mixed")
        outer["From"] = "billing@vendor.example"
        outer["To"] = "alice@example.org"
        outer["Subject"] = "Fwd: Invoice"
        outer.attach(MIMEText(f"FYI see attached invoice. Old ref {IBAN_GARDENER}.\n", "plain", "utf-8"))
        outer.attach(MIMEMessage(inner))

        parsed = features.parse_message(outer.as_bytes())
        parts = features.payment_body_parts(parsed)
        self.assertFalse(parts["truncated"])
        self.assertIn(IBAN_ATTACKER, parts["plain"])

        ibans = bills.extract_body_ibans(parts["plain"]) + bills.extract_body_ibans(parts["html"])
        found_set = {a["iban"] for a in ibans}
        self.assertIn(IBAN_ATTACKER, found_set)
        self.assertIn(IBAN_GARDENER, found_set)

        dev = bills.payment_deviation(
            ibans,
            [{"iban": IBAN_GARDENER, "trust_state": "verified"}],
            mailbox="alice@example.org",
            from_addr="billing@vendor.example",
            message_id="<encap-1@example.org>",
        )
        self.assertTrue(dev["changed"])

        dev_rev = bills.payment_deviation(
            ibans,
            [{"iban": IBAN_ATTACKER, "trust_state": "revoked"}],
            mailbox="alice@example.org",
            from_addr="billing@vendor.example",
            message_id="<encap-2@example.org>",
        )
        self.assertTrue(dev_rev["revoked_match"])

    def test_payment_body_parts_marks_truncated_when_encapsulation_limit_hit(self):
        from email.mime.message import MIMEMessage
        from email.mime.multipart import MIMEMultipart
        from email.mime.text import MIMEText

        # Exceed MAX_ENCAPSULATED_DEPTH so the deepest message cannot be unwrapped.
        cur = MIMEText(f"Deep hidden {IBAN_ATTACKER}\n", "plain", "utf-8")
        cur["Subject"] = "Deep"
        for idx in range(features.MAX_ENCAPSULATED_DEPTH + 1):
            wrap = MIMEMultipart("mixed")
            wrap["Subject"] = f"Layer {idx}"
            wrap.attach(MIMEText("Outer", "plain", "utf-8"))
            wrap.attach(MIMEMessage(cur))
            cur = wrap
        parsed = features.parse_message(cur.as_bytes())
        parts = features.payment_body_parts(parsed)
        self.assertTrue(parts["truncated"])

    def test_revoked_anchor_blocks_second_different_iban_in_verify_evidence_contract(self):
        auth_pass = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "local_submission": False}
        sig = {
            "floor": "review", "hard": False, "hard_hits": [], "hits": [],
            "signal_codes": ["payment_iban_unverified"], "auth": auth_pass,
            "facts": {"from_addr": "billing@vendor.example", "from_domain": "vendor.example",
                      "registrable_domain": "vendor.example", "freemail": False},
        }
        pay = bills.payment_deviation(
            [{"iban": IBAN_ATTACKER, "quoted": False}],
            [{"iban": IBAN_GARDENER, "trust_state": "revoked"}],
            mailbox="alice@example.org",
            from_addr="billing@vendor.example",
            message_id="<rev-2nd@example.org>",
        )
        self.assertEqual(pay["revoked_anchors"], [IBAN_GARDENER])
        self.assertFalse(pay["revoked_match"])
        verdict = classify.Verdict(
            verdict="safe", confidence=0.95, category="bill",
            asks_for={"payment": True}, payment_kind="routine_invoice",
        )
        inv = {
            "verdict": "safe", "confidence": 0.96,
            "iban_context_logical": True, "pivot_detected": False,
            "evidence_refs": ["sender_history"],
        }
        ev = {
            "tools_called": ["get_sender_history"],
            "tool_outcomes": [{"tool": "get_sender_history", "status": "observed", "relevant_count": 5}],
            "sent_solicitation_proof": True,
        }
        res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=sig, verdict_obj=verdict,
            payment=pay, inv_result=inv, tool_evidence=ev,
            relation={"in_n": 6, "out_n": 3, "in_junk": 0},
            require_tool_grounding=True,
        )
        self.assertEqual(res["outcome"], "keep_human")
        self.assertEqual(res["target_level"], 1)

    def test_unchanged_level1_imap_warning_does_not_expire_decision_card(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch

        store = MagicMock()
        cur = store.db.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None
        box = MagicMock()
        cfg = SimpleNamespace(
            imap=SimpleNamespace(mailbox="alice@example.org"),
            actions=SimpleNamespace(mode="flag_only", mark_checked=False),
            folders=SimpleNamespace(review="AI Quarantine"),
        )
        row = {
            "outbox_id": 99, "job_id": 10, "uidvalidity": 7, "uid": 42,
            "message_id": "<lvl1@example.org>", "outcome": "soft_clear",
            "target_level": 0, "target_action": "none", "phase1_level": 1,
            "hold_alert": False, "summary": "Cleared",
            "payload": {"facts": {"from_addr": "sender@example.org"}},
        }
        with (
            patch.object(investigator_worker, "_profile_imap_blocked_reason", return_value="profile_card_only"),
            patch.object(investigator_worker, "_delayed_clear_blocked_reason", return_value=""),
            patch.object(investigator_worker, "_reconcile_cleared_decision_and_notices") as reconcile,
            patch.object(investigator_worker, "_update_mail_evidence"),
            patch.object(investigator_worker, "_finish_outbox"),
            patch.object(investigator_worker, "_commit_deferred_thread_turn"),
            patch.object(investigator_worker, "_commit_deferred_learning"),
        ):
            investigator_worker._apply_outbox_row(store, cfg, box, "alice@example.org", row, "AI Quarantine", None)
        reconcile.assert_not_called()

    def test_cleared_owned_level1_warning_with_mark_checked_false_reconciles_card(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch

        store = MagicMock()
        cur = store.db.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = None
        class _Box:
            supports_custom_keywords = True

            def __init__(self):
                self.flags = [r"\Flagged", "Dokimasia-Review"]
                self.removed = []
                self.added = []

            def select(self, folder, readonly=True):
                return 7

            def peek_clawback_state(self, u):
                return {"flags": set(self.flags), "modseq": 10, "message_id": "<lvl1-ok@example.org>"} if u == 42 else None

            def get_flags(self, u):
                return set(self.flags)

            def current_flags(self, u):
                return list(self.flags)

            def remove_flag(self, u, f):
                self.removed.append(f)
                self.flags = [x for x in self.flags if x.lower() != f.lower()]
                return True

            def add_flag(self, u, f):
                self.added.append(f)
                if f not in self.flags:
                    self.flags.append(f)
                return True

        box = _Box()
        cfg = SimpleNamespace(
            imap=SimpleNamespace(mailbox="alice@example.org"),
            actions=SimpleNamespace(mode="flag_only", mark_checked=False),
            folders=SimpleNamespace(review="AI Quarantine"),
        )
        row = {
            "outbox_id": 100, "job_id": 11, "uidvalidity": 7, "uid": 42,
            "message_id": "<lvl1-ok@example.org>", "outcome": "soft_clear",
            "target_level": 0, "target_action": "none", "phase1_level": 1,
            "hold_alert": False, "summary": "Cleared",
            "payload": {"facts": {"from_addr": "sender@example.org"}},
        }
        with (
            patch.object(investigator_worker, "_profile_imap_blocked_reason", return_value=None),
            patch.object(investigator_worker, "_peek_inbox_state", return_value={"message_id": "<lvl1-ok@example.org>", "flags": list(box.flags)}),
            patch.object(investigator_worker, "_delayed_clear_blocked_reason", return_value=""),
            patch.object(investigator_worker, "_reconcile_cleared_decision_and_notices", return_value=(1, 0)) as reconcile,
            patch.object(investigator_worker, "_update_mail_evidence") as update_ev,
            patch.object(investigator_worker, "_finish_outbox"),
            patch.object(investigator_worker, "_commit_deferred_thread_turn"),
            patch.object(investigator_worker, "_commit_deferred_learning"),
        ):
            investigator_worker._apply_outbox_row(store, cfg, box, "alice@example.org", row, "AI Quarantine", None)
        self.assertEqual(box.flags, [])
        reconcile.assert_called_once()
        effects = update_ev.call_args.args[-1]["mailbox_effects"]
        self.assertIn("warning_removed", effects)
        self.assertIn("checked_disabled", effects)


if __name__ == "__main__":
    unittest.main()
