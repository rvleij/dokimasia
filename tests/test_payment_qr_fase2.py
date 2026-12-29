"""Unit tests for WS1: Voorstel 1 (routine payment floor), Voorstel 3 (first-party QR),
and Voorstel 4 (Fase 2 ai_lowering_allowed guardrails & second_opinion retry/observability).
"""
from __future__ import annotations

from dataclasses import replace
from email.message import EmailMessage
import io
import json
import tempfile
import unittest
from unittest.mock import patch
import urllib.error

from dokimasia import classify, decision_pages, escalation, flag_investigation as investigation, policy, signals
from tests._fake_store import Store as SqliteStore
from tests.gap_fixtures import FrozenBaseline, config, run


def _make_msg(*, from_hdr: str, subject: str, body: str, mid: str = "<m1@example.test>",
              auth: str = "spf=pass; dkim=pass; dmarc=pass",
              rspamd: str = "default: False [-1.23 / 8.00]; BAYES_HAM(-2.0); DMARC_POLICY_ALLOW(-0.5)") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "Robin <robin@example.com>"
    msg["Subject"] = subject
    msg["Message-ID"] = mid
    if auth:
        msg["Authentication-Results"] = f"mail.example.com; {auth}"
    if rspamd:
        msg["X-Spamd-Result"] = rspamd
    msg.set_content(body)
    return msg


def _verdict(**overrides) -> classify.Verdict:
    asks = {
        "credentials": False, "payment": False, "personal_data": False,
        "attachment_open": False, "paid_service": False,
        "third_party_referral": False, "off_channel": False,
    }
    asks.update(overrides.pop("asks_for", {}))
    payload = {
        "verdict": overrides.pop("verdict", "safe"),
        "confidence": overrides.pop("confidence", 0.96),
        "category": overrides.pop("category", "bill"),
        "reasons": overrides.pop("reasons", ["Periodieke incasso"]),
        "asks_for": asks,
        "bill": overrides.pop("bill", {"payee": "ONVZ", "amount": "73.34", "currency": "EUR", "iban": ""}),
    }
    if "payment_kind" in overrides:
        payload["payment_kind"] = overrides.pop("payment_kind")
    v = classify.parse_response(json.dumps(payload))
    return replace(v, **overrides) if overrides else v


class Voorstel1PaymentFloorTests(unittest.TestCase):
    def test_prompts_define_asks_for_payment_and_payment_kind_parses_with_fallback(self):
        self.assertIn("autopay_or_prepaid", classify.SYSTEM)
        self.assertIn("automatische incasso", classify.SYSTEM)
        self.assertIn("autopay_or_prepaid", classify.SYSTEM_EN)
        self.assertIn("automatic direct debit", classify.SYSTEM_EN)

        v1 = classify.parse_response(json.dumps({
            "verdict": "safe", "confidence": 0.98, "category": "bill",
            "payment_kind": "autopay_or_prepaid",
        }))
        self.assertEqual(v1.payment_kind, "autopay_or_prepaid")

        # Backward compatible when omitted or invalid
        v2 = classify.parse_response(json.dumps({"verdict": "safe", "confidence": 0.9, "category": "bill"}))
        self.assertEqual(v2.payment_kind, "none")
        v3 = classify.parse_response(json.dumps({
            "verdict": "safe", "confidence": 0.9, "category": "bill", "payment_kind": "bogus",
        }))
        self.assertEqual(v3.payment_kind, "none")

    def test_onvz_uid18126_autopay_no_iban_passes_even_if_model_sets_payment_ask(self):
        msg = _make_msg(
            from_hdr="ONVZ <service@onvz.nl>",
            subject="Automatische incasso zorgkosten",
            body="Wij schrijven binnenkort EUR 73,34 automatisch af.",
            mid="<onvz-18126@onvz.nl>",
        )
        sig = signals.rule_signals(
            msg, brands=("ONVZ",), brand_domains={"ONVZ": ("onvz.nl",)},
            history_hits=23, sent_to=0,
        )
        payment = {
            "accounts": [], "anchors": [], "unknown_accounts": [],
            "anchor_status": "missing", "changed": False, "uncertain": False,
            "attachment_coverage": [],
        }
        v = _verdict(
            confidence=0.98, asks_for={"payment": True},
            payment_kind="autopay_or_prepaid",
            bill={"payee": "ONVZ", "amount": "73.34", "currency": "EUR", "iban": ""},
        )
        contact = escalation.assess_contact(
            signals=sig, verdict=v, body="Wij schrijven binnenkort EUR 73,34 automatisch af.",
            links=[], attachments=[], personal_score=0,
            facts=sig["facts"], payment=payment,
            relation={"in_n": 23, "out_n": 0, "in_junk": 0},
            brand_verified=True,
        )
        self.assertTrue(contact.get("routine_payment"))
        self.assertEqual(contact["evidence"], [])
        sig2, dec = escalation.contact_decision(v, sig, contact)
        self.assertEqual(sig2["floor"], "safe")
        self.assertEqual(dec.level, 0)
        self.assertEqual(dec.action, "none")
        self.assertEqual(dec.bill["payee"], "ONVZ")
        self.assertTrue(any("routinematige factuur/incasso" in h for h in sig2["hits"]))

    def test_vliegclub_contributie_requires_anchor_once_then_passes_when_verified(self):
        iban = "NL02ABNA0123456789"
        msg = _make_msg(
            from_hdr="Vliegclub Flevo <ledenadministratie@vliegclub-flevo.nl>",
            subject="Beste Robin, de contributie over 2027",
            body=f"Gelieve EUR 250,00 over te maken naar {iban}.",
            mid="<flevo-18142@vliegclub-flevo.nl>",
        )
        sig = signals.rule_signals(msg, history_hits=1, sent_to=0)
        v = _verdict(
            confidence=0.93, asks_for={"payment": True},
            payment_kind="routine_invoice",
            bill={"payee": "Vliegclub Flevo", "amount": "250.00", "currency": "EUR", "iban": iban},
        )
        dom_rel = {"dom": "vliegclub-flevo.nl", "in_n": 65, "out_n": 1, "in_junk": 0}

        # 1. Without anchor -> MUST stay review so user can anchor once
        pay_missing = {
            "accounts": [{"iban": iban, "quoted": False, "source": "received_body"}],
            "anchors": [], "unknown_accounts": [],
            "anchor_status": "missing", "changed": False, "uncertain": False,
        }
        c_missing = escalation.assess_contact(
            signals=sig, verdict=v, body="", links=[], attachments=[], personal_score=0,
            facts=sig["facts"], payment=pay_missing,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0}, domain_relation=dom_rel,
        )
        self.assertFalse(c_missing.get("routine_payment"))
        sig_m, dec_m = escalation.contact_decision(v, sig, c_missing)
        self.assertEqual(sig_m["floor"], "review")
        self.assertEqual(dec_m.level, 1)

        # 2. With verified anchor -> passes cleanly
        pay_verified = {
            "accounts": [{"iban": iban, "quoted": False, "source": "received_body"}],
            "anchors": [iban], "unknown_accounts": [],
            "anchor_status": "verified", "changed": False, "uncertain": False,
        }
        c_ok = escalation.assess_contact(
            signals=sig, verdict=v, body="", links=[], attachments=[], personal_score=0,
            facts=sig["facts"], payment=pay_verified,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0}, domain_relation=dom_rel,
        )
        self.assertTrue(c_ok.get("routine_payment"))
        sig_ok, dec_ok = escalation.contact_decision(v, sig, c_ok)
        self.assertEqual(sig_ok["floor"], "safe")
        self.assertEqual(dec_ok.level, 0)
        self.assertEqual(dec_ok.action, "none")

        # 3. With CHANGED IBAN (BEC attack) -> MUST stay review
        pay_changed = {
            "accounts": [{"iban": "NL99INGB0009999999", "quoted": False, "source": "received_body"}],
            "anchors": [iban], "unknown_accounts": ["NL99INGB0009999999"],
            "anchor_status": "verified", "changed": True, "uncertain": False,
            "explanation": "onbekend IBAN tegenover geverifieerd betaalanker",
        }
        sig_chg = signals.rule_signals(msg, history_hits=5, sent_to=1, payment=pay_changed)
        c_chg = escalation.assess_contact(
            signals=sig_chg, verdict=v, body="", links=[], attachments=[], personal_score=0,
            facts=sig_chg["facts"], payment=pay_changed,
            relation={"in_n": 5, "out_n": 1, "in_junk": 0}, domain_relation=dom_rel,
        )
        self.assertFalse(c_chg.get("routine_payment"))
        sig_c2, dec_c2 = escalation.contact_decision(v, sig_chg, c_chg)
        self.assertEqual(sig_c2["floor"], "review")
        self.assertEqual(dec_c2.level, 1)

    def test_cold_sender_and_external_payment_link_and_unreadable_attachment_stay_review(self):
        msg = _make_msg(
            from_hdr="Onbekend <billing@new-vendor.example>",
            subject="Factuur 2026-01",
            body="Betaal aub.",
        )
        sig_cold = signals.rule_signals(msg, history_hits=0, sent_to=0)
        v = _verdict(confidence=0.95, asks_for={"payment": True})
        pay_empty = {"accounts": [], "anchors": [], "unknown_accounts": [],
                     "anchor_status": "missing", "changed": False, "uncertain": False}
        self.assertFalse(escalation.routine_established_payment(
            signals=sig_cold, verdict=v, payment=pay_empty, relation=None,
        ))

        # Established sender with external Tikkie link -> blocked
        sig_est = signals.rule_signals(msg, history_hits=10, sent_to=2)
        self.assertFalse(escalation.routine_established_payment(
            signals=sig_est, verdict=v, payment=pay_empty,
            relation={"in_n": 10, "out_n": 2, "in_junk": 0},
            links=[{"href": "https://tikkie.me/pay/abc123", "anchor": "Betaal"}],
        ))
        # Established sender with unreadable PDF attachment -> blocked
        pay_gap = dict(pay_empty, attachment_coverage=[{"status": "encrypted"}])
        self.assertFalse(escalation.routine_established_payment(
            signals=sig_est, verdict=v, payment=pay_gap,
            relation={"in_n": 10, "out_n": 2, "in_junk": 0},
        ))

    def test_onvz_amount_outlier_still_generates_bill_warning_and_alert(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = SqliteStore(f"{tmp.name}/bills.db")
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        store.set_uidvalidity("robin@example.com", 1)
        # Seed 3 normal bills (~EUR 73.34)
        for idx in range(3):
            store.add_bill(f"<old-{idx}@onvz.nl>", "ONVZ", 7334, "EUR", "", f"INV-{idx}", "",
                           from_addr="service@onvz.nl")
        cfg = config("robin@example.com")
        raw = _make_msg(
            from_hdr="ONVZ <service@onvz.nl>",
            subject="Automatische incasso zorgkosten",
            body="Wij schrijven EUR 7334,00 automatisch af.",
            mid="<onvz-outlier@onvz.nl>",
        ).as_bytes()
        v = _verdict(
            confidence=0.98, asks_for={"payment": False},
            payment_kind="autopay_or_prepaid",
            bill={"payee": "ONVZ", "amount": "7334.00", "currency": "EUR", "iban": ""},
        )
        run(store, cfg, raw, uid=50, history=23, sent=0,
            baseline=FrozenBaseline({"in_n": 23, "out_n": 0, "in_junk": 0}), verdict=v)
        alerts = store.pending_alerts()
        self.assertTrue(any("Unusual amount" in a["text"] for a in alerts), alerts)


class Voorstel3FirstPartyQrTests(unittest.TestCase):
    def test_first_party_qr_with_dmarc_pass_stays_safe_and_no_risk_tag(self):
        msg = _make_msg(
            from_hdr="xAI Billing <noreply@x.ai>",
            subject="SpaceXSI API Invoice for 11/2026",
            body="Prepaid invoice.",
            mid="<xai-18139@x.ai>",
            auth="spf=pass; dkim=pass; dmarc=pass",
            rspamd="default: False [6.57 / 8.00]; DMARC_POLICY_ALLOW(-0.5)",
        )
        sig = signals.rule_signals(msg, history_hits=27, sent_to=0, qr_hosts=["assets.x.ai"])
        self.assertEqual(sig["floor"], "safe")
        self.assertFalse(sig["hard"])
        self.assertNotIn("qr_link", sig["signal_codes"])
        self.assertEqual(sig.get("qr_hosts_first_party"), ["assets.x.ai"])
        self.assertIsNone(sig.get("qr_hosts_external"))
        self.assertTrue(any("QR-code naar eigen domein" in h for h in sig["hits"]))

        # extract_signal_tags must NOT tag pure first-party QR as qr_link
        ev = {
            "signal_codes": sig["signal_codes"],
            "qr_hosts_first_party": ["assets.x.ai"],
            "hits": sig["hits"],
        }
        self.assertNotIn("qr_link", signals.extract_signal_tags(ev))

        # Portal summary shows ok badge for first-party QR
        html = decision_pages._measured_summary({"evidence": ev})
        self.assertIn("badge-ok", html)
        self.assertIn("First-party QR", html)
        self.assertIn("assets.x.ai", html)
        from dokimasia import i18n
        with i18n.use_language("nl"):
            self.assertIn("QR naar eigen domein", decision_pages._measured_summary({"evidence": ev}))

    def test_first_party_qr_without_dmarc_pass_stays_review(self):
        for bad_auth in ("spf=pass; dkim=none; dmarc=none", "spf=fail; dkim=fail; dmarc=fail"):
            msg = _make_msg(
                from_hdr="xAI Billing <noreply@x.ai>",
                subject="Invoice",
                body="See PDF.",
                auth=bad_auth,
            )
            sig = signals.rule_signals(msg, history_hits=27, qr_hosts=["assets.x.ai"])
            self.assertEqual(sig["floor"], "review", bad_auth)
            self.assertIn("qr_link", sig["signal_codes"])
            self.assertEqual(sig.get("qr_hosts_external"), ["assets.x.ai"])

    def test_external_mixed_shortener_and_lookalike_qr_stay_flagged(self):
        msg = _make_msg(from_hdr="xAI <noreply@x.ai>", subject="Invoice", body="See PDF.")

        # External QR
        sig_ext = signals.rule_signals(msg, qr_hosts=["x-ai-pay.com"])
        self.assertEqual(sig_ext["floor"], "review")
        self.assertIn("qr_link", sig_ext["signal_codes"])
        html_ext = decision_pages._measured_summary({"evidence": {"qr_hosts": ["x-ai-pay.com"]}})
        self.assertIn("badge-warn", html_ext)
        self.assertIn("External QR link", html_ext)
        from dokimasia import i18n
        with i18n.use_language("nl"):
            self.assertIn("Externe QR-link", decision_pages._measured_summary({"evidence": {"qr_hosts": ["x-ai-pay.com"]}}))

        # Shortener QR
        sig_short = signals.rule_signals(msg, qr_hosts=["bit.ly"])
        self.assertEqual(sig_short["floor"], "review")

        # Mixed first-party + external -> still review
        sig_mix = signals.rule_signals(msg, qr_hosts=["assets.x.ai", "evil.example"])
        self.assertEqual(sig_mix["floor"], "review")
        self.assertEqual(sig_mix.get("qr_hosts_external"), ["evil.example"])

        # Lookalike QR -> hard + suspicious!
        msg_onvz = _make_msg(from_hdr="ONVZ <service@onvz.nl>", subject="Incasso", body="Scan QR.")
        sig_lk = signals.rule_signals(
            msg_onvz, brands=("ONVZ",), brand_domains={"ONVZ": ("onvz.nl",)},
            qr_hosts=["onvz-incasso.nl"],
        )
        self.assertTrue(sig_lk["hard"])
        self.assertEqual(sig_lk["floor"], "suspicious")
        self.assertIn("qr_lookalike_domain", sig_lk["signal_codes"])

        # Punycode QR -> hard + suspicious!
        sig_puny = signals.rule_signals(msg, qr_hosts=["xn--x-ai-9za.example"])
        self.assertTrue(sig_puny["hard"])
        self.assertEqual(sig_puny["floor"], "suspicious")

        # OpenPhish hit on first-party host -> NOT exempted (bare host stays review; exact URL is hard phishing)
        sig_oph = signals.rule_signals(
            msg, qr_hosts=["assets.x.ai"],
            public_intel={"openphish_hosts": [{"host": "assets.x.ai", "multi_tenant": False}]},
        )
        self.assertEqual(sig_oph["floor"], "review")
        self.assertEqual(sig_oph.get("qr_hosts_external"), ["assets.x.ai"])
        sig_oph_exact = signals.rule_signals(
            msg, qr_hosts=["assets.x.ai"],
            public_intel={"exact_url_matches": [{"feed": "openphish_host", "host": "assets.x.ai"}]},
        )
        self.assertEqual(sig_oph_exact["floor"], "phishing")
        self.assertTrue(sig_oph_exact["hard"])
        self.assertEqual(sig_oph_exact.get("qr_hosts_external"), ["assets.x.ai"])


class Voorstel4Fase2GuardrailsAndRetryTests(unittest.TestCase):
    def _base_sig(self, **extra):
        s = {
            "hard": False, "hard_hits": [], "floor": "review",
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "history_hits": 20, "sent_to": 0, "trusted_bill": False,
        }
        s.update(extra)
        return s

    def test_ai_lowering_allowed_for_spacex_and_onvz_and_verified_anchor_only(self):
        report = {"first": {"level": 1, "bill": True}, "rdap_young": False}
        empty_pay = {"accounts": [], "anchors": [], "unknown_accounts": [],
                     "anchor_status": "missing", "changed": False, "uncertain": False}

        # SpaceX.AI prepaid bill (asks_for.payment=False, Rspamd 6.57, Fase 1 review 0.67)
        v_spacex = _verdict(verdict="review", confidence=0.67, category="bill", asks_for={"payment": False})
        ok, reason = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_spacex, payment=empty_pay,
            relation={"in_n": 27, "out_n": 0, "in_junk": 0},
        )
        self.assertTrue(ok, reason)

        # ONVZ autopay (asks_for.payment=True, no IBAN, brand_verified)
        v_onvz = _verdict(verdict="safe", confidence=0.98, category="bill", asks_for={"payment": True})
        ok2, reason2 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_onvz, payment=empty_pay,
            relation={"in_n": 23, "out_n": 0, "in_junk": 0}, brand_verified=True,
        )
        self.assertTrue(ok2, reason2)

        # Unanchored IBAN MUST be blocked
        iban = "NL02ABNA0123456789"
        pay_unanchored = {
            "accounts": [{"iban": iban, "quoted": False, "source": "received_body"}],
            "anchors": [], "unknown_accounts": [],
            "anchor_status": "missing", "changed": False, "uncertain": False,
        }
        ok3, reason3 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_onvz, payment=pay_unanchored,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
            domain_relation={"dom": "vliegclub-flevo.nl", "in_n": 65, "in_junk": 0},
        )
        self.assertFalse(ok3)
        self.assertEqual(reason3, "ongeankerd IBAN aanwezig")

        # Verified anchor IBAN + domain relation -> allowed
        pay_verified = {
            "accounts": [{"iban": iban, "quoted": False, "source": "received_body"}],
            "anchors": [iban], "unknown_accounts": [],
            "anchor_status": "verified", "changed": False, "uncertain": False,
        }
        ok4, reason4 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(history_hits=1), verdict=v_onvz, payment=pay_verified,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
            domain_relation={"dom": "vliegclub-flevo.nl", "in_n": 65, "in_junk": 0},
        )
        self.assertTrue(ok4, reason4)

        # Changed IBAN -> hard blocked
        pay_changed = dict(pay_verified, changed=True, unknown_accounts=["NL99INGB0009999999"])
        ok5, reason5 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_onvz, payment=pay_changed,
            relation={"in_n": 20, "out_n": 5, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok5)
        self.assertEqual(reason5, "IBAN-afwijking aanwezig")

        # bill_warning -> blocked
        ok6, reason6 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_spacex, payment=empty_pay,
            bill_warning="amount_outlier",
        )
        self.assertFalse(ok6)
        self.assertEqual(reason6, "factuurafwijking aanwezig")

        # Cold unknown sender with payment ask -> blocked
        ok7, reason7 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(history_hits=0, sent_to=0),
            verdict=v_onvz, payment=empty_pay, relation=None, brand_verified=False,
        )
        self.assertFalse(ok7)
        self.assertIn("onbekende afzender", reason7)

        # Correspondence BEC with payment ask -> blocked even for known sender
        v_bec = _verdict(verdict="safe", confidence=0.95, category="correspondence", asks_for={"payment": True})
        ok8, reason8 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_bec, payment=empty_pay,
            relation={"in_n": 10, "out_n": 5, "in_junk": 0},
        )
        self.assertFalse(ok8)
        self.assertEqual(reason8, "actief verzoek: payment")

        # Ad-hoc manual_payment_request -> blocked in both routine_established_payment and ai_lowering_allowed
        v_manual = _verdict(verdict="safe", confidence=0.95, category="bill",
                            asks_for={"payment": True}, payment_kind="manual_payment_request")
        self.assertFalse(escalation.routine_established_payment(
            signals=self._base_sig(floor="safe"), verdict=v_manual, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        ))
        ok9, reason9 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_manual, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok9)
        self.assertEqual(reason9, "actief verzoek: payment")

        # Unanchored model-extracted bill.iban (even if body regex missed it) -> blocked in both
        v_model_iban = _verdict(verdict="safe", confidence=0.95, category="bill",
                                asks_for={"payment": True},
                                bill={"payee": "X", "amount": "100.00", "iban": "NL20INGB0001234567"})
        self.assertFalse(escalation.routine_established_payment(
            signals=self._base_sig(floor="safe"), verdict=v_model_iban, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        ))
        ok10, reason10 = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_model_iban, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok10)
        self.assertEqual(reason10, "ongeankerd IBAN aanwezig")

    def test_second_opinion_retries_truncation_and_5xx_and_reports_errors_fail_closed(self):
        class _FakeResp:
            def __init__(self, body: dict):
                self._raw = json.dumps(body).encode()
            def read(self, size=-1):
                return self._raw
            def __enter__(self):
                return self
            def __exit__(self, *a):
                return False

        cfg = config("robin@example.com").llm
        budgets: list[int | None] = []

        def fake_urlopen_trunc(req, timeout=30):
            payload = json.loads(req.data.decode())
            budgets.append(payload.get("max_tokens"))
            if len(budgets) == 1:
                return _FakeResp({"choices": [{"finish_reason": "length", "message": {"content": "{"}}]})
            return _FakeResp({
                "model": "test-model",
                "choices": [{"finish_reason": "stop", "message": {"content": json.dumps({
                    "verdict": "legitiem", "confidence": 0.91,
                    "summary": "Bekende afzender.", "reasoning": ["OK"],
                })}}],
            })

        with patch("urllib.request.urlopen", side_effect=fake_urlopen_trunc):
            res = classify.second_opinion(cfg, "prompt", "secret-api-key")
        self.assertEqual(res["verdict"], "legitiem")
        self.assertEqual(budgets, [cfg.max_tokens, None])

        # Double 502 -> structured error, never leaks key
        def fake_502(req, timeout=30):
            raise urllib.error.HTTPError(req.full_url, 502, "Bad Gateway", {}, io.BytesIO(b"bad gw"))

        with patch("urllib.request.urlopen", side_effect=fake_502), \
             patch("time.sleep") as sleep_mock, \
             self.assertLogs("dokimasia.classify", level="WARNING") as cm:
            err = classify.second_opinion(cfg, "prompt", "super-secret-key-xyz")
        self.assertEqual(err, {"error": "http_502"})
        sleep_mock.assert_called_once_with(1)
        self.assertFalse(any("super-secret-key-xyz" in line for line in cm.output))

        # Double timeout -> structured error
        with patch("urllib.request.urlopen", side_effect=TimeoutError("timed out")), \
             patch("time.sleep"):
            err_to = classify.second_opinion(cfg, "prompt", "key")
        self.assertEqual(err_to, {"error": "timeout"})

        # investigate() records ai_review_error and never lowers
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = SqliteStore(f"{tmp.name}/inv.db")
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        msg = _make_msg(from_hdr="xAI <noreply@x.ai>", subject="Invoice", body="Prepaid.")
        sig = signals.rule_signals(msg, history_hits=10)
        dec = policy.Decision("flag_only", alert=True, kind="review", colour="yellow", level=1, reasons=["test"])
        report, proof = investigation.investigate(
            store, uid=1, validity=1, msg=msg, facts=sig["facts"], sig=sig,
            decision=dec, verdict=_verdict(verdict="review", confidence=0.67),
            relation={"in_n": 10, "out_n": 0},
            payment={"accounts": [], "anchors": [], "changed": False, "anchor_status": "missing"},
            vt=[], message_id="<m1@x.ai>", attachments=[], verify_floor=lambda: False,
            authserv="mail.example.com", own_domain="example.com",
            allow_dns=False, allow_rdap=False,
            ai_reviewer=lambda _rep: {"error": "timeout"},
        )
        self.assertIsNone(proof)
        self.assertEqual(report.get("ai_review_error"), "timeout")
        self.assertIn("AI second-opinion tijdelijk niet beschikbaar (timeout)", report["summary"])

    def test_blocker1_ai_lowering_parity_with_fase1_payment_guardrails(self):
        report = {"first": {"level": 1, "bill": True}, "rdap_young": False}
        empty_pay = {"accounts": [], "anchors": [], "unknown_accounts": [],
                     "anchor_status": "missing", "changed": False, "uncertain": False}
        v_bill = _verdict(verdict="safe", confidence=0.95, category="bill", asks_for={"payment": True})

        # 1. Unaligned DKIM with dmarc=none -> blocked for bill/payment
        ok_auth, _ = investigation.ai_lowering_allowed(
            report=report,
            sig=self._base_sig(auth={"spf": "none", "dkim": "pass", "dmarc": "none"}),
            verdict=v_bill, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok_auth)

        # 2. Rspamd threshold hit -> blocked for bill/payment
        ok_rsp, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(rspamd_caught=True),
            verdict=v_bill, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok_rsp)

        # 3. Unreadable attachment -> blocked even with anchored IBAN
        iban = "NL02ABNA0123456789"
        pay_enc = {
            "accounts": [{"iban": iban, "quoted": False, "source": "received_body"}],
            "anchors": [iban], "unknown_accounts": [],
            "anchor_status": "verified", "changed": False, "uncertain": False,
            "attachment_coverage": [{"filename": "factuur.pdf", "status": "encrypted"}],
        }
        self.assertFalse(escalation.routine_established_payment(
            signals=self._base_sig(floor="safe"), verdict=v_bill, payment=pay_enc,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0},
        ))
        ok_att, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(), verdict=v_bill, payment=pay_enc,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0},
        )
        self.assertFalse(ok_att)

        # 4. External payment link (URL or real 'anchor' text) -> blocked
        ok_link, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(facts={"from_domain": "onvz.nl"}),
            verdict=v_bill, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
            links=[{"href": "https://tikkie.me/pay/abc123", "anchor": "Klik hier"}],
        )
        self.assertFalse(ok_link)
        ok_text_link, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(facts={"from_domain": "onvz.nl"}),
            verdict=v_bill, payment=empty_pay,
            relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
            links=[{"href": "https://unfamiliar-collector.example/x", "anchor": "Betaal nu"}],
        )
        self.assertFalse(ok_text_link)

        # 4b. Real EmailMessage end-to-end: plain-text Tikkie URL and multipart/alternative HTML anchor "Betaal nu"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        store = SqliteStore(f"{tmp.name}/paylinks.db")
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        ai_legit = lambda _rep: {
            "verdict": "legitiem", "confidence": 0.96, "model": "test-ai",
            "summary": "Lijkt legitiem.", "reasoning": ["OK"],
        }
        dec = policy.Decision("flag_only", alert=True, kind="review", colour="yellow", level=1, reasons=["betaling"])

        # Plain-text-only bill with external Tikkie URL
        msg_plain = _make_msg(
            from_hdr="ONVZ <service@onvz.nl>",
            subject="Openstaande factuur",
            body="Betaal direct via https://tikkie.me/pay/evil123",
            auth="spf=pass; dkim=pass; dmarc=pass",
        )
        sig_plain = signals.rule_signals(msg_plain, history_hits=20)
        contact_plain = escalation.assess_contact(
            signals=sig_plain, verdict=v_bill, body="Betaal direct via https://tikkie.me/pay/evil123",
            links=[], attachments=[], personal_score=0, facts=sig_plain["facts"],
            payment=empty_pay, relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(contact_plain.get("routine_payment"))
        rep_plain, proof_plain = investigation.investigate(
            store, uid=11, validity=1, msg=msg_plain, facts=sig_plain["facts"], sig=sig_plain,
            decision=dec, verdict=v_bill, relation={"in_n": 20, "out_n": 2, "in_junk": 0},
            payment=empty_pay, vt=[], message_id="<pt@onvz.nl>", attachments=[],
            verify_floor=lambda: False, authserv="mail.example.com", own_domain="example.com",
            allow_dns=False, allow_rdap=False, ai_reviewer=ai_legit, brand_verified=True,
        )
        self.assertIsNone(proof_plain)
        self.assertEqual(rep_plain["ai_review"]["blocked_reason"], "externe betaallink aanwezig")

        # Multipart/alternative (text/plain precedes text/html) with HTML anchor "Betaal nu"
        msg_html = EmailMessage()
        msg_html["From"] = "ONVZ <service@onvz.nl>"
        msg_html["To"] = "Robin <robin@example.com>"
        msg_html["Subject"] = "Factuur overzicht"
        msg_html["Message-ID"] = "<html@onvz.nl>"
        msg_html["Authentication-Results"] = "mail.example.com; spf=pass; dkim=pass; dmarc=pass"
        msg_html.set_content("Zie https://unfamiliar-collector.example/x voor uw factuur.")
        msg_html.add_alternative(
            '<html><body><a href="https://unfamiliar-collector.example/x">Betaal nu</a></body></html>',
            subtype="html",
        )
        from dokimasia import features as _features
        sig_html = signals.rule_signals(msg_html, history_hits=20)
        html_links = _features.extract_links(msg_html, max_links=50)
        contact_html = escalation.assess_contact(
            signals=sig_html, verdict=v_bill,
            body="Zie https://unfamiliar-collector.example/x voor uw factuur.",
            links=html_links, attachments=[], personal_score=0, facts=sig_html["facts"],
            payment=empty_pay, relation={"in_n": 20, "out_n": 2, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(contact_html.get("routine_payment"))
        rep_html, proof_html = investigation.investigate(
            store, uid=12, validity=1, msg=msg_html, facts=sig_html["facts"], sig=sig_html,
            decision=dec, verdict=v_bill, relation={"in_n": 20, "out_n": 2, "in_junk": 0},
            payment=empty_pay, vt=[], message_id="<html@onvz.nl>", attachments=[],
            verify_floor=lambda: False, authserv="mail.example.com", own_domain="example.com",
            allow_dns=False, allow_rdap=False, ai_reviewer=ai_legit, brand_verified=True,
        )
        self.assertIsNone(proof_html)
        self.assertEqual(rep_html["ai_review"]["blocked_reason"], "externe betaallink aanwezig")

        # 5. Cold brand_verified (in_n=0, hist_in=0) -> blocked
        ok_cold_brand, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(history_hits=0, sent_to=0),
            verdict=v_bill, payment=empty_pay,
            relation={"in_n": 0, "out_n": 0, "in_junk": 0}, brand_verified=True,
        )
        self.assertFalse(ok_cold_brand)

        # 6. Shared domain in domain_relation -> blocked in both Fase 1 and Fase 2
        self.assertFalse(escalation.routine_established_payment(
            signals=self._base_sig(floor="safe", history_hits=0, sent_to=0),
            verdict=v_bill, payment=empty_pay, relation={"in_n": 0, "out_n": 0, "in_junk": 0},
            domain_relation={"dom": "sendgrid.net", "in_n": 50, "in_junk": 0},
        ))
        ok_shared_dom, _ = investigation.ai_lowering_allowed(
            report=report, sig=self._base_sig(history_hits=0, sent_to=0),
            verdict=v_bill, payment=empty_pay, relation={"in_n": 0, "out_n": 0, "in_junk": 0},
            domain_relation={"dom": "sendgrid.net", "in_n": 50, "in_junk": 0},
        )
        self.assertFalse(ok_shared_dom)

    def test_blocker3_qr_excludes_shared_tracker_domains_and_catches_raw_unicode_idn(self):
        # Shared ESP / click-tracker domain with DMARC=pass MUST NOT be treated as first-party
        msg_sg = _make_msg(
            from_hdr="Sender <bounce@sendgrid.net>",
            subject="Invoice",
            body="See attached QR",
            auth="spf=pass; dkim=pass; dmarc=pass",
        )
        s_sg = signals.rule_signals(msg_sg, history_hits=10, qr_hosts=["u123.ct.sendgrid.net"])
        self.assertEqual(s_sg["floor"], "review")
        self.assertIn("qr_link", s_sg["signal_codes"])
        self.assertIsNone(s_sg.get("qr_hosts_first_party"))
        self.assertEqual(s_sg["qr_hosts_external"], ["u123.ct.sendgrid.net"])

        # Shared multi-tenant google.com -> sites.google.com MUST NOT be first-party
        msg_g = _make_msg(
            from_hdr="Someone <user@google.com>",
            subject="Doc",
            body="Scan QR",
            auth="spf=pass; dkim=pass; dmarc=pass",
        )
        s_g = signals.rule_signals(msg_g, history_hits=10, qr_hosts=["sites.google.com"])
        self.assertEqual(s_g["floor"], "review")
        self.assertIn("qr_link", s_g["signal_codes"])

        # Raw Unicode IDN host (Cyrillic 'а' in pаypal.com) MUST trigger hard qr_punycode_domain + suspicious
        msg_idn = _make_msg(
            from_hdr="Billing <noreply@x.ai>",
            subject="Invoice",
            body="Scan QR",
            auth="spf=pass; dkim=pass; dmarc=pass",
        )
        s_idn = signals.rule_signals(msg_idn, history_hits=10, qr_hosts=["p\u0430ypal.com"])
        self.assertTrue(s_idn["hard"])
        self.assertEqual(s_idn["floor"], "suspicious")
        self.assertIn("qr_punycode_domain", s_idn["signal_codes"])


if __name__ == "__main__":
    unittest.main()
