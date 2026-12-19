"""Tests for Fase 1 category/other tuning and Fase 2 deterministic + AI second-opinion lowering."""
from __future__ import annotations

from contextlib import closing, redirect_stdout
from dataclasses import replace
from email.message import EmailMessage
import io
import json
import tempfile
import unittest
from unittest.mock import patch

from dokimasia import classify, flag_investigation as investigation, virustotal
from dokimasia.store import Store
from tests._fake_store import Store as SqliteStore
from tests.gap_fixtures import FrozenBaseline, NEW_IBAN, OLD_IBAN, config, invoice, run
from tests.test_decisions_pg import DecisionFixture, SOCKET, db


def bertram_mail(uid: int = 10, *, body: str = "Geachte heer Example, geen actie nodig, collega is met verlof.",
                 sender: str = "Bertram & Fischer <info@bertram-fischer.de>",
                 auth: str = "dmarc=pass; dkim=pass header.d=bertram-fischer.de; spf=pass",
                 rspamd: str = "default: False [-6.95 / 8.00]; BAYES_HAM(-3.0); DMARC_POLICY_ALLOW(-0.5)",
                 attachment: bool = False) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "Robin <robin@example.com>"
    msg["Subject"] = "AW: 367/26 - Example, Robin"
    msg["Message-ID"] = f"<bertram-{uid}@bertram-fischer.de>"
    if auth:
        msg["Authentication-Results"] = f"mail.example.com; {auth}"
    if rspamd:
        msg["X-Spamd-Result"] = rspamd
    msg.set_content(body)
    if attachment:
        msg.add_attachment(b"pdf-bytes", maintype="application", subtype="pdf", filename="brief.pdf")
    return msg.as_bytes()


def safe_verdict(**changes) -> classify.Verdict:
    asks = {
        "credentials": False, "payment": False, "personal_data": False,
        "attachment_open": False, "paid_service": False,
        "third_party_referral": False, "off_channel": False,
    }
    asks.update(changes.pop("asks_for", {}))
    base = classify.parse_response(json.dumps({
        "verdict": changes.pop("verdict", "safe"),
        "confidence": changes.pop("confidence", 0.93),
        "category": changes.pop("category", "other"),
        "reasons": changes.pop("reasons", ["Normale lopende discussie"]),
        "asks_for": asks,
    }))
    return replace(base, **changes) if changes else base


class Fase1CategoryAndOtherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.store = SqliteStore(f"{tmp.name}/fase1.db")
        self.addCleanup(self.store.close)
        self.cfg = config("robin@example.com")

    def test_new_categories_parse_cleanly(self):
        for cat in ("correspondence", "work", "order"):
            v = classify.parse_response(json.dumps({"verdict": "safe", "confidence": 0.94, "category": cat}))
            self.assertEqual(v.category, cat)

    def test_bertram_safe_other_high_confidence_is_not_flagged(self):
        rel = dict(in_n=9, out_n=13, kind="vrienden", kind_source="model")
        out = run(self.store, self.cfg, bertram_mail(10), uid=10,
                  baseline=FrozenBaseline(rel), verdict=safe_verdict(category="other", confidence=0.93))
        self.assertEqual(out["action"], "none")
        self.assertEqual(out["signals"]["floor"], "safe")
        self.assertFalse(any(h.startswith("te weinig data:") for h in out["signals"]["hits"]))
        self.assertEqual(self.store.pending_escalations(), [])

    def test_other_still_flags_when_low_confidence_or_cold_with_link(self):
        # Low confidence (< 0.80) on 'other' stays review
        out_low = run(self.store, self.cfg, bertram_mail(11), uid=11, history=5, sent=2,
                      verdict=safe_verdict(category="other", confidence=0.72))
        self.assertEqual(out_low["action"], "flag_only")
        self.assertTrue(any(h.startswith("te weinig data:") for h in out_low["signals"]["hits"]))

        # Cold first contact on 'other' WITH external link stays review
        out_cold = run(self.store, self.cfg,
                       bertram_mail(12, sender="Onbekend <info@cold-stranger.example>",
                                    body="Klik hier: https://evil.example/go"),
                       uid=12, history=0, sent=0,
                       verdict=safe_verdict(category="other", confidence=0.92))
        self.assertEqual(out_cold["action"], "flag_only")
        self.assertTrue(any(h.startswith("te weinig data:") for h in out_cold["signals"]["hits"]))

    def test_second_opinion_parser_is_fail_closed(self):
        ok = classify.parse_second_opinion(json.dumps({
            "verdict": "legitiem", "confidence": 0.94,
            "summary": "Normale lopende discussie met bekende advocaat.",
            "reasoning": ["9 ontvangen / 13 verzonden", "DKIM/DMARC pass"],
        }))
        self.assertEqual(ok["verdict"], "legitiem")
        self.assertEqual(ok["confidence"], 0.94)
        self.assertEqual(len(ok["reasoning"]), 2)

        unknown = classify.parse_second_opinion('{"verdict":"magisch","confidence":"bad"}')
        self.assertEqual(unknown["verdict"], "onbeslist")
        self.assertEqual(unknown["confidence"], 0.0)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Fase2AiSecondOpinionPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        self.enterContext(patch("dokimasia.baseline.RELATION_PILOT", "other-pilot@example.test"))
        self.query("TRUNCATE flag_deepening")
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.enterContext(patch.object(investigation, "dns_address", return_value=True))
        with closing(db()) as conn:
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = "robin@example.com"
        cfg = config(self.store.mailbox)
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False))

    def _ev(self, uid: int) -> dict:
        raw, = self.query("SELECT decision_evidence FROM mail WHERE mailbox=%s AND uid=%s",
                          (self.store.mailbox, uid))[0]
        return json.loads(raw)

    def test_deterministic_two_way_correspondence_lowers_soft_shape_flag(self):
        rel = dict(in_n=9, out_n=13, kind="collega", dev_kinds=["nieuwe_vorm"],
                   shapes_top=[("correspondence|a0l0|txt|in", 9)])
        # First-party link without VT check keeps floor='review' past Fase 1 benign_shape_delta,
        # so Fase 2 deterministic two-way correspondence lowering handles it.
        run(self.store, self.cfg, bertram_mail(201, body="Zie https://bertram-fischer.de/zaak/367"), uid=201,
            baseline=FrozenBaseline(rel), verdict=safe_verdict(category="correspondence", confidence=0.94))
        ev = self._ev(201)
        self.assertEqual(ev["floor"], "safe")
        self.assertEqual(ev["effective_level"], 0)
        self.assertEqual(ev["investigation"]["outcome"], "verlaagd")
        self.assertEqual(ev["investigation"]["verdict"], "legitiem")
        self.assertEqual(self.query("SELECT count(*) FROM decision"), [(0,)])
        audits = self.query("SELECT result FROM decision_audit WHERE choice='lower_floor'")
        self.assertEqual(len(audits), 1)
        self.assertIn("tweerichtings-correspondentie", audits[0][0])

    def test_ai_second_opinion_lowers_soft_level1_review_and_writes_audit(self):
        # Model itself asked for 'review' (level=1) without hard signals or dangerous asks.
        ai_ok = {
            "verdict": "legitiem",
            "confidence": 0.92,
            "model": "deepseek-v4-flash",
            "summary": "Normale lopende discussie; geen aanwijzing voor misbruik.",
            "reasoning": ["DKIM en DMARC pass", "Negatieve Rspamd-score", "Geen verzoeken"],
        }
        v = safe_verdict(verdict="review", confidence=0.68, category="correspondence",
                         reasons=["Korte vervolgmail"])
        run(self.store, self.cfg, bertram_mail(202), uid=202, history=5, sent=3,
            verdict=v, second_opinion=ai_ok)
        ev = self._ev(202)
        self.assertEqual(ev["floor"], "safe")
        self.assertEqual(ev["effective_level"], 0)
        self.assertEqual(ev["investigation"]["outcome"], "verlaagd")
        self.assertEqual(ev["investigation"]["verdict"], "legitiem")
        self.assertTrue(ev["investigation"]["ai_review"]["lowered"])
        self.assertIn("AI second-opinion (92% legitiem)", ev["investigation"]["summary"])
        self.assertEqual(self.query("SELECT count(*) FROM decision"), [(0,)])
        audits = self.query("SELECT result FROM decision_audit WHERE choice='lower_floor'")
        self.assertEqual(len(audits), 1)
        self.assertIn("ai-second-opinion", audits[0][0])

    def test_security_guardrails_block_ai_lowering_on_bec_asks_or_level2(self):
        # Even if AI second-opinion is tricked into saying 99% legitiem:
        tricked_ai = {
            "verdict": "legitiem", "confidence": 0.99, "model": "deepseek-v4-flash",
            "summary": "Lijkt onschuldig.", "reasoning": ["Vriendelijke toon"],
        }
        # 1. Payment ask (BEC) MUST NOT be lowered
        v_pay = safe_verdict(verdict="safe", confidence=0.90, category="correspondence",
                             asks_for={"payment": True})
        run(self.store, self.cfg, bertram_mail(203, body="Kunt u € 4.500 overmaken naar nieuw rekeningnummer?"),
            uid=203, history=9, sent=13, verdict=v_pay, second_opinion=tricked_ai)
        ev_pay = self._ev(203)
        self.assertEqual(ev_pay["investigation"]["outcome"], "mens")
        self.assertFalse(ev_pay["investigation"]["ai_review"]["lowered"])
        self.assertIn("Niet automatisch verlaagd", ev_pay["investigation"]["summary"])
        self.assertEqual(self.query("SELECT count(*) FROM decision_audit WHERE choice='lower_floor'"), [(0,)])
        self.assertEqual(self.query("SELECT count(*) FROM decision"), [(1,)])

        # 2. Level 2 (suspicious) MUST NOT be lowered automatically
        v_susp = safe_verdict(verdict="suspicious", confidence=0.88, category="correspondence")
        run(self.store, self.cfg, bertram_mail(204), uid=204, history=9, sent=13,
            verdict=v_susp, second_opinion=tricked_ai)
        ev_susp = self._ev(204)
        self.assertEqual(ev_susp["effective_level"], 2)
        self.assertEqual(ev_susp["investigation"]["outcome"], "mens")
        self.assertFalse(ev_susp["investigation"]["ai_review"]["lowered"])
        self.assertEqual(self.query("SELECT count(*) FROM decision_audit WHERE choice='lower_floor'"), [(0,)])
        self.assertEqual(self.query("SELECT count(*) FROM decision"), [(2,)])

        # 3. Missing DKIM & DMARC MUST NOT be lowered automatically
        v_rev = safe_verdict(verdict="review", confidence=0.70, category="correspondence")
        run(self.store, self.cfg, bertram_mail(205, auth="spf=none; dkim=none; dmarc=none"),
            uid=205, history=9, sent=13, verdict=v_rev, second_opinion=tricked_ai)
        ev_noauth = self._ev(205)
        self.assertEqual(ev_noauth["investigation"]["outcome"], "mens")
        self.assertFalse(ev_noauth["investigation"]["ai_review"]["lowered"])
        self.assertEqual(self.query("SELECT count(*) FROM decision_audit WHERE choice='lower_floor'"), [(0,)])


def hidden_preheader_mail(uid: int) -> bytes:
    """Authenticated vendor mail whose HTML carries a long CSS-hidden preheader (soft review floor)."""
    msg = EmailMessage()
    msg["From"] = "Bertram & Fischer <info@bertram-fischer.de>"
    msg["To"] = "Robin <robin@example.com>"
    msg["Subject"] = "Ihre Bestellung 367/26"
    msg["Message-ID"] = f"<preheader-{uid}@bertram-fischer.de>"
    msg["Authentication-Results"] = "mail.example.com; dmarc=pass; dkim=pass header.d=bertram-fischer.de; spf=pass"
    msg["X-Spamd-Result"] = "default: False [-6.95 / 8.00]; BAYES_HAM(-3.0); DMARC_POLICY_ALLOW(-0.5)"
    msg.set_content("Geachte heer Example, uw bestelling is bevestigd. Geen actie nodig.")
    hidden = "Bestelbevestiging voorbeeldtekst " * 10
    msg.add_alternative(
        "<html><body><div style=\"display:none\">" + hidden + "</div>"
        "<p>Geachte heer Example, uw bestelling is bevestigd. Geen actie nodig.</p></body></html>",
        subtype="html",
    )
    return msg.as_bytes()


class _FlagBox:
    """gap_fixtures.Box with per-UID flag state, so mark_checked sees real FLAGS."""

    def __init__(self, raw, history=9, sent=13):
        self.raw, self.history, self.sent = raw, history, sent
        self.calls: list = []
        self.flags: dict[int, list[str]] = {}

    def fetch_raw(self, uid):
        self.calls.append(("FETCH", uid))
        return self.raw

    def count_sent_to(self, addr):
        return self.sent

    def count_from(self, addr, folders, exclude_uid=None):
        return self.history

    def current_flags(self, uid):
        return list(self.flags.get(uid, ()))

    def add_flag(self, uid, flag):
        self.calls.append(("FLAG", uid, flag))
        self.flags.setdefault(uid, []).append(flag)
        return True

    def remove_flag(self, uid, flag):
        self.calls.append(("REMOVE_FLAG", uid, flag))
        self.flags[uid] = [f for f in self.flags.get(uid, []) if f != flag]
        return True

    def ensure_folder(self, name):
        self.calls.append(("ENSURE", name))

    def copy_to(self, uid, folder, mid):
        self.calls.append(("COPY", folder, mid))
        return True

    def safe_expunge(self, uid):
        self.calls.append(("GUARDED_EXPUNGE", uid))
        return True


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class InlineLoweredCheckedPilotPgTests(DecisionFixture, unittest.TestCase):
    """Profile-guarded (pilot) mailbox: an inline-lowered soft review is a final clean verdict."""

    MAILBOX = "robin@example.com"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        self.enterContext(patch("dokimasia.baseline.RELATION_PILOT", "other-pilot@example.test"))
        self.query("TRUNCATE flag_deepening")
        self.query("TRUNCATE profile_action_policy, profile_action_outbox RESTART IDENTITY CASCADE")
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.enterContext(patch.object(investigation, "dns_address", return_value=True))
        with closing(db()) as conn:
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = self.MAILBOX
        self.query("INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (self.MAILBOX,))
        self.query(
            "INSERT INTO profile_scope(mailbox,cutoff,active) VALUES(%s, now() - interval '1 day', true) "
            "ON CONFLICT (mailbox) DO UPDATE SET active=true, cutoff=now() - interval '1 day'",
            (self.MAILBOX,),
        )
        self.query(
            "INSERT INTO profile_action_policy(mailbox,mode,actor,reason) VALUES(%s,'flag_only','TEST','TEST')",
            (self.MAILBOX,),
        )
        self.addCleanup(self._drop_pilot_rows)
        cfg = config(self.MAILBOX)
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False),
                           actions=replace(cfg.actions, mark_checked=True))
        self.ai_ok = {
            "verdict": "legitiem", "confidence": 0.95, "model": "test-ai",
            "summary": "Normale bestelbevestiging; verborgen tekst is een preheader.",
            "reasoning": ["DKIM en DMARC pass", "Negatieve Rspamd-score", "Geen verzoeken"],
        }

    def _drop_pilot_rows(self):
        self.query("TRUNCATE profile_action_policy, profile_action_outbox, profile_decision_source "
                   "RESTART IDENTITY CASCADE")
        self.query("UPDATE profile_scope SET active=false WHERE mailbox=%s", (self.MAILBOX,))

    def _run(self, uid, *, verdict, second_opinion):
        from dokimasia import main as main_mod
        self.store.set_uidvalidity(self.MAILBOX, 1)
        box = _FlagBox(hidden_preheader_mail(uid))
        with patch.object(classify, "call", return_value=verdict), \
                patch.object(classify, "second_opinion", return_value=second_opinion), \
                patch.object(classify, "api_key_from_env", return_value="TEST"), \
                redirect_stdout(io.StringIO()):
            main_mod.process_uid(self.cfg, self.store, box, uid, dry_run=False)
        raw, = self.query("SELECT decision_evidence FROM mail WHERE mailbox=%s AND uid=%s",
                          (self.MAILBOX, uid))[0]
        return box, json.loads(raw)

    def test_model_safe_hidden_preheader_lowered_inline_gets_checked(self):
        box, ev = self._run(301, verdict=safe_verdict(category="order", confidence=0.93),
                            second_opinion=self.ai_ok)
        self.assertEqual(ev["first_floor"], "review")
        self.assertEqual(ev["effective_level"], 0)
        self.assertEqual(ev["investigation"]["outcome"], "verlaagd")
        self.assertEqual(box.current_flags(301), ["Dokimasia-Checked"])
        self.assertTrue(ev["result"].get("checked"))
        # Never a warning, never \Flagged, never \Seen.
        writes = [c for c in box.calls if c[0] in ("FLAG", "REMOVE_FLAG", "COPY", "GUARDED_EXPUNGE")]
        self.assertEqual(writes, [("FLAG", 301, "Dokimasia-Checked")])

    def test_not_lowered_soft_review_gets_no_checked(self):
        refused = dict(self.ai_ok, verdict="onbeslist", confidence=0.2)
        box, ev = self._run(302, verdict=safe_verdict(category="order", confidence=0.93),
                            second_opinion=refused)
        self.assertNotEqual(ev["investigation"]["outcome"], "verlaagd")
        self.assertNotIn("Dokimasia-Checked", box.current_flags(302))

    def test_lowered_model_review_gets_no_checked(self):
        box, ev = self._run(303, verdict=safe_verdict(verdict="review", category="order", confidence=0.68),
                            second_opinion=self.ai_ok)
        self.assertNotIn("Dokimasia-Checked", box.current_flags(303))

    def test_opt_out_writes_nothing(self):
        self.cfg = replace(self.cfg, actions=replace(self.cfg.actions, mark_checked=False))
        box, ev = self._run(304, verdict=safe_verdict(category="order", confidence=0.93),
                            second_opinion=self.ai_ok)
        self.assertEqual(ev["investigation"]["outcome"], "verlaagd")
        self.assertEqual(box.current_flags(304), [])


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
