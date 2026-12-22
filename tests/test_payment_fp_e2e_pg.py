"""End-to-end PG & HTTP integration/replay tests for all 5 proposals in
docs/plan-payment-qr-false-positives-2026-12-06.md:
- ONVZ UID 18126 (autopay + outlier alert)
- Vliegclub Flevo contributie UID 18142 (unanchored -> portal HTTP POST review_valid_anchor -> next mail safe -> IBAN swap BEC blocked)
- Vliegclub Flevo tegoed UID 18067 (periodic non-reply no ghost thread inheritance)
- SpaceX.AI UID 18139 (first-party QR assets.x.ai + pilot mail_history + Fase 2 AI lowering on Rspamd 6.57)
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from email.message import EmailMessage
import http.client
import json
import re
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

from dokimasia import (
    attachment_text,
    baseline,
    card_server,
    cards,
    classify,
    decision_read,
    decisions,
    flag_investigation as investigation,
    virustotal,
)
from dokimasia.card_server import CardHTTPServer
from dokimasia.decision_access import ForwardAuthProvider
from dokimasia.store import Store, migrate_schema
from tests.gap_fixtures import config, run
from tests.test_decisions_pg import ACL, DecisionFixture, PARTNER, ROBIN, ROOT, SECRET, SOCKET, db


IBAN_FLEVO = "NL02ABNA0123456789"
IBAN_BEC = "NL20INGB0001234567"


def _raw_mail(*, from_hdr: str, subject: str, body: str, mid: str,
              auth: str = "spf=pass; dkim=pass; dmarc=pass",
              rspamd: str = "default: False [-1.23 / 8.00]; BAYES_HAM(-2.0); DMARC_POLICY_ALLOW(-0.5)") -> bytes:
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
    return msg.as_bytes()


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
        "reasons": overrides.pop("reasons", ["Normale factuur"]),
        "asks_for": asks,
        "bill": overrides.pop("bill", {"payee": "", "amount": "", "currency": "EUR", "iban": ""}),
    }
    if "payment_kind" in overrides:
        payload["payment_kind"] = overrides.pop("payment_kind")
    v = classify.parse_response(json.dumps(payload))
    return replace(v, **overrides) if overrides else v


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class PaymentFalsePositivesEndToEndPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in (
                "013-profile-observation-evidence.sql",
                "014-profile-action-outbox.sql",
                "015-profile-behavior-shadow.sql",
                "016-relation-baseline-v2.sql",
            ):
                pass  # schema already installed by 001-baseline.sql
            cur.execute(
                "CREATE OR REPLACE VIEW dokimasia.rel_effective AS "
                "SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, (out_n > 0) AS replied, last_seen "
                "FROM dokimasia.contact"
            )
        migrate_schema(cls.admin, commit="test-e2e-payment-fp")

    def setUp(self):
        self.query(
            "TRUNCATE decision_audit, decision_review_result, decision, research_ready, alerts, mail, "
            "card_action, contact, cursor, meta, escalations, ledger_reputation, ledger_novelty_ok, "
            "payment_anchors, payment_observations, ledger_bills, flag_deepening RESTART IDENTITY CASCADE"
        )
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.enterContext(patch.object(investigation, "dns_address", return_value=True))
        self.enterContext(patch.object(cards, "resolve_secret", return_value=SECRET))
        with closing(db()) as conn:
            self.dsn = conn.dsn
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = "robin@example.com"
        self.store.set_uidvalidity("robin@example.com", 1)
        self.base = baseline.Baseline(self.dsn, schema="dokimasia")
        self.addCleanup(self.base.close)
        cfg = config("robin@example.com")
        self.cfg = replace(
            cfg,
            brands=replace(cfg.brands, names=("ONVZ",), domains={"ONVZ": ("onvz.nl",)}),
            escalation=replace(cfg.escalation, enabled=False),
        )
        self.query(
            "INSERT INTO cursor(mailbox,folder,uidvalidity,last_uid,updated_at) "
            "VALUES('robin@example.com','INBOX',1,100,now())"
        )
        self.query(
            "INSERT INTO mailbox(addr) VALUES('robin@example.com') ON CONFLICT DO NOTHING"
        )
        self.query(
            "INSERT INTO profile_scope(mailbox,cutoff,active) "
            "VALUES('robin@example.com',now() - interval '1 day',true) "
            "ON CONFLICT (mailbox) DO UPDATE SET active=true"
        )

    def _ev(self, uid: int) -> dict:
        raw, = self.query("SELECT decision_evidence FROM mail WHERE mailbox='robin@example.com' AND uid=%s", (uid,))[0]
        return json.loads(raw)

    def _start_portal(self):
        srv = CardHTTPServer(
            ("127.0.0.1", 0),
            store_factory=lambda: db("dokimasia_cards"),
            ensure_schema=False,
            decision_access=ACL,
            decision_writes=True,
            identity_provider=ForwardAuthProvider(
                issuer=ACL.issuer, provider=ACL.provider, trusted_proxy_ips=("127.0.0.1",),
            ),
        )
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(srv.server_close)
        return srv.server_address[1]

    def _http(self, port: int, method: str, path: str, *, subject: str = ROBIN.subject,
              body: str = "", headers: dict | None = None):
        hdrs = {"X-Authentik-Uid": subject}
        if headers:
            hdrs.update(headers)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request(method, path, body=body.encode("ascii") if body else None, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def test_e2e_vliegclub_contributie_anchor_lifecycle_over_real_portal_http_and_bec_swap_block(self):
        now = datetime.now(timezone.utc)
        for addr, in_n, out_n in (
            ("secretaris@vliegclub-flevo.nl", 34, 1),
            ("backoffice2@vliegclub-flevo.nl", 16, 0),
            ("evenementen@vliegclub-flevo.nl", 13, 0),
            ("ledenadministratie@vliegclub-flevo.nl", 2, 0),
        ):
            self.query(
                "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
                "VALUES('robin@example.com',%s,'vliegclub-flevo.nl','organisatie','model',%s,%s,%s,%s,0)",
                (addr, now, now, in_n, out_n),
            )

        raw_1 = _raw_mail(
            from_hdr="Vliegclub Flevo <ledenadministratie@vliegclub-flevo.nl>",
            subject="Beste Robin, de contributie over 2027",
            body=f"Beste Robin, gelieve EUR 250,00 over te maken naar {IBAN_FLEVO}.",
            mid="<flevo-18142@vliegclub-flevo.nl>",
            rspamd="default: False [-1.42 / 8.00]; BAYES_HAM(-2.5); DMARC_POLICY_ALLOW(-0.5)",
        )
        v_1 = _verdict(
            verdict="safe", confidence=0.93, category="bill",
            asks_for={"payment": True}, payment_kind="routine_invoice",
            bill={"payee": "Vliegclub Flevo", "amount": "250.00", "currency": "EUR", "iban": IBAN_FLEVO},
        )
        ai_legit = {
            "verdict": "legitiem", "confidence": 0.92, "model": "test-ai",
            "summary": "Normale contributiefactuur.", "reasoning": ["DMARC pass"],
        }

        # Step 1: First mail WITHOUT anchor -> MUST be flagged (floor='review') AND NOT lowered inline
        with patch.object(attachment_text, "payment_and_qr", return_value=([], [], [])):
            run(self.store, self.cfg, raw_1, uid=18142, history=1, sent=0,
                baseline=self.base, verdict=v_1, second_opinion=ai_legit)
        ev1 = self._ev(18142)
        self.assertEqual(ev1["effective_level"], 1)
        self.assertEqual(ev1["investigation"]["outcome"], "mens")
        self.assertNotIn("ai_review", ev1["investigation"])

        dec_id = self.query("SELECT id FROM decision WHERE source_id='1:18142'")[0][0]

        # Step 2: Real HTTP GET + POST review_valid_anchor via CardHTTPServer (with CSRF + Origin)
        port = self._start_portal()
        st, hdrs, body = self._http(port, "GET", f"/decisions/{dec_id}")
        self.assertEqual(st, 200)
        self.assertIn("NL02 ABNA 0123 4567 89", body)
        self.assertIn('data-choice="review_valid_anchor"', body)
        m_basis = re.search(r'data-choice="review_valid_anchor"\s+data-basis="([0-9a-f]{64})"', body)
        self.assertIsNotNone(m_basis)
        m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', body)
        self.assertIsNotNone(m_csrf)
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]

        # Cross-mailbox POST by PARTNER -> 404
        form_post = urlencode({
            "version": "1", "action": "review_valid_anchor",
            "csrf": m_csrf.group(1), "review_basis": m_basis.group(1),
        })
        st_cross, _, _ = self._http(
            port, "POST", f"/decisions/{dec_id}/answer",
            subject=PARTNER.subject, body=form_post,
            headers={"Origin": "https://dokimasia.example.com", "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertIn(st_cross, (403, 404))

        # Valid POST by ROBIN -> 303 redirect to canonical receipt, anchor committed
        st_ok, hdrs_ok, _ = self._http(
            port, "POST", f"/decisions/{dec_id}/answer",
            subject=ROBIN.subject, body=form_post,
            headers={"Origin": "https://dokimasia.example.com", "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st_ok, 303)
        self.assertEqual(hdrs_ok.get("Location"), f"/decisions/{dec_id}")

        # Step 3: Next year's mail with SAME IBAN + DMARC=pass + domain history -> SAFE (no flag, no decision)
        raw_2 = _raw_mail(
            from_hdr="Vliegclub Flevo <ledenadministratie@vliegclub-flevo.nl>",
            subject="Beste Robin, de contributie over 2028",
            body=f"Beste Robin, gelieve EUR 250,00 over te maken naar {IBAN_FLEVO}.",
            mid="<flevo-2028@vliegclub-flevo.nl>",
            rspamd="default: False [-1.42 / 8.00]; BAYES_HAM(-2.5); DMARC_POLICY_ALLOW(-0.5)",
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], [], [])):
            res2 = run(self.store, self.cfg, raw_2, uid=18200, history=2, sent=0,
                       baseline=self.base, verdict=v_1, second_opinion=ai_legit)
        self.assertEqual(res2["action"], "none")
        ev2 = self._ev(18200)
        self.assertEqual(ev2["effective_level"], 0)
        self.assertTrue(ev2["contact_assessment"].get("routine_payment"))
        self.assertEqual(self.query("SELECT count(*) FROM decision WHERE source_id='1:18200'"), [(0,)])

        # Step 4: BEC / IBAN-swap attack from same sender -> MUST stay review + alert + NEVER lower + NO anchor option!
        raw_bec = _raw_mail(
            from_hdr="Vliegclub Flevo <ledenadministratie@vliegclub-flevo.nl>",
            subject="Beste Robin, nieuw rekeningnummer contributie",
            body=f"Beste Robin, maak EUR 250,00 dit jaar over naar {IBAN_BEC}.",
            mid="<flevo-bec@vliegclub-flevo.nl>",
        )
        v_bec = _verdict(
            verdict="safe", confidence=0.99, category="bill",
            asks_for={"payment": True},
            bill={"payee": "Vliegclub Flevo", "amount": "250.00", "currency": "EUR", "iban": IBAN_BEC},
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], [], [])):
            run(self.store, self.cfg, raw_bec, uid=18300, history=3, sent=0,
                baseline=self.base, verdict=v_bec, second_opinion=ai_legit)
        ev_bec = self._ev(18300)
        self.assertEqual(ev_bec["effective_level"], 1)
        self.assertTrue(ev_bec["payment"]["changed"])
        self.assertEqual(ev_bec["investigation"]["outcome"], "mens")
        self.assertNotIn("ai_review", ev_bec["investigation"])
        bec_dec_id = self.query("SELECT id FROM decision WHERE source_id='1:18300'")[0][0]
        with closing(db("dokimasia_cards")) as conn:
            d_bec = decision_read.detail(conn, ACL, ROBIN, bec_dec_id)
        self.assertNotIn("review_valid_anchor", d_bec["choices"])

    def test_e2e_spacex_uid18139_first_party_qr_pilot_history_and_fase2_lowering(self):
        now = datetime.now(timezone.utc)
        now_ts = time.time()
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','noreply@x.ai','x.ai','organisatie','model',%s,%s,27,0,0)",
            (now, now),
        )
        for idx, sc in enumerate((5.1, 5.4, 5.6, 5.3, 5.5), start=1):
            ev_prev = json.dumps({"effective_level": 0, "display_risk": {"spam_score": sc}})
            self.query(
                "INSERT INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,from_domain,"
                "subject,verdict,category,status,decision_evidence) "
                "VALUES('robin@example.com',1,%s,%s,%s,'noreply@x.ai','x.ai','SpaceXSI API Invoice',"
                "'safe','bill','classified',%s)",
                (idx, f"<xai-prev-{idx}@x.ai>", now_ts - 86400 * (20 - idx), ev_prev),
            )

        raw = _raw_mail(
            from_hdr="xAI Billing <noreply@x.ai>",
            subject="SpaceXSI API Invoice for 11/2026",
            body="Your prepaid invoice for $0.88 is attached. Visit https://console.x.ai/billing.",
            mid="<xai-18139@x.ai>",
            rspamd="default: False [6.57 / 8.00]; DMARC_POLICY_ALLOW(-0.5)",
        )
        v_rev = _verdict(
            verdict="review", confidence=0.67, category="bill",
            asks_for={"payment": False}, payment_kind="autopay_or_prepaid",
            reasons=["Hogere Rspamd-score 6.57"],
            bill={"payee": "xAI", "amount": "0.88", "currency": "USD", "iban": ""},
        )
        ai_ok = {
            "verdict": "legitiem", "confidence": 0.90, "model": "test-ai",
            "summary": "Bekende maandelijkse prepaid-factuur van x.ai met geldige DMARC.",
            "reasoning": ["27 eerdere veilige mails", "First-party QR naar assets.x.ai"],
        }
        captured_prompts: list[str] = []
        orig_build_prompt = classify.build_prompt

        def _cap_prompt(*a, **kw):
            p = orig_build_prompt(*a, **kw)
            captured_prompts.append(p)
            return p

        with patch("dokimasia.baseline.relation_pilot", side_effect=lambda mb: (mb or "").strip().lower() == "robin@example.com"), \
             patch.object(attachment_text, "payment_and_qr", return_value=([], [], ["assets.x.ai"])), \
             patch.object(classify, "build_prompt", side_effect=_cap_prompt):
            run(self.store, self.cfg, raw, uid=18139, history=27, sent=0,
                baseline=self.base, verdict=v_rev, second_opinion=ai_ok)

        # Prompt saw pilot mail_history (5x veilig, 5x factuur, Rspamd ~5.4)
        self.assertEqual(len(captured_prompts), 1)
        self.assertIn("5x safe (including 5x invoice)", captured_prompts[0])
        self.assertIn("typical Rspamd score around 5.4", captured_prompts[0])

        ev = self._ev(18139)
        # First-party QR recorded separately, NOT in qr_hosts or qr_link signal_codes
        self.assertEqual(ev.get("qr_hosts_first_party"), ["assets.x.ai"])
        self.assertNotIn("qr_hosts", ev)
        self.assertNotIn("qr_link", ev.get("signal_codes") or [])
        # Choice 3B single-pipeline: no retired inline second-opinion LLM call; soft level-1 review
        # is handed directly to the unified Stage-2 Investigator queue instead of double-calling LLMs.
        self.assertEqual(ev["effective_level"], 1)
        self.assertNotIn("ai_review", ev.get("investigation") or {})
        self.assertEqual(self.query("SELECT count(*) FROM investigator_job WHERE uid = 18139"), [(1,)])

    def test_e2e_onvz_uid18126_autopay_safe_and_vliegclub_tegoed_uid18067_no_ghost_thread(self):
        now = datetime.now(timezone.utc)
        now_ts = time.time()
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','service@onvz.nl','onvz.nl','organisatie','model',%s,%s,23,0,0)",
            (now, now),
        )
        raw_onvz = _raw_mail(
            from_hdr="ONVZ <service@onvz.nl>",
            subject="Automatische incasso zorgkosten",
            body="Binnenkort schrijven wij EUR 73,34 automatisch af.",
            mid="<onvz-18126@onvz.nl>",
        )
        v_onvz = _verdict(
            verdict="safe", confidence=0.98, category="bill",
            asks_for={"payment": True}, payment_kind="autopay_or_prepaid",
            bill={"payee": "ONVZ", "amount": "73.34", "currency": "EUR", "iban": ""},
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], [], [])):
            res_onvz = run(self.store, self.cfg, raw_onvz, uid=18126, history=23, sent=0,
                           baseline=self.base, verdict=v_onvz)
        self.assertEqual(res_onvz["action"], "none")
        ev_onvz = self._ev(18126)
        self.assertEqual(ev_onvz["effective_level"], 0)
        self.assertTrue(ev_onvz["contact_assessment"].get("routine_payment"))
        self.assertTrue(ev_onvz["model_contact"].get("payment_kind_mismatch"))
        # Bill recorded in ledger_bills!
        bills_rows = self.query("SELECT payee, amount_cents FROM ledger_bills WHERE mailbox='robin@example.com'")
        self.assertEqual(bills_rows, [("ONVZ", 7334)])

        # Vliegclub tegoed UID 18067: prior month soft review, new periodic mail without In-Reply-To/Re:
        self.store.mark_seen(
            "robin@example.com", 17041, "<flevo-nov@vliegclub-flevo.nl>", status="classified",
            from_addr="backoffice2@vliegclub-flevo.nl", from_domain="vliegclub-flevo.nl",
            subject="Beste Robin, je actuele tegoed bij de vliegclub",
            verdict="review", confidence=0.72,
        )
        self.query("UPDATE mail SET first_seen=%s WHERE uid=17041", (now_ts - 28 * 86400,))
        raw_tegoed = _raw_mail(
            from_hdr="Vliegclub Flevo <backoffice2@vliegclub-flevo.nl>",
            subject="Beste Robin, je actuele tegoed bij de vliegclub",
            body="Beste Robin, je actuele tegoed is EUR 42,00.",
            mid="<flevo-18067@vliegclub-flevo.nl>",
            rspamd="default: False [-0.22 / 8.00]; DMARC_POLICY_ALLOW(-0.5)",
        )
        v_tegoed = _verdict(verdict="safe", confidence=0.92, category="notification", asks_for={"payment": False})
        with patch.object(attachment_text, "payment_and_qr", return_value=([], [], [])):
            res_t = run(self.store, self.cfg, raw_tegoed, uid=18067, history=14, sent=0,
                        baseline=self.base, verdict=v_tegoed)
        self.assertEqual(res_t["action"], "none")
        ev_t = self._ev(18067)
        self.assertEqual(ev_t["effective_level"], 0)
        self.assertNotIn("thread_previously_flagged", ev_t.get("signal_codes") or [])

    def test_e2e_dmarc_none_aligned_dkim_benign_xml_manual_anchor_then_routine_repeat_and_bec_swap(self):
        now = datetime.now(timezone.utc)
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','billing@aligned-vendor.nl','aligned-vendor.nl','organisatie','model',%s,%s,6,0,0)",
            (now, now),
        )
        auth_aligned = "spf=pass; dkim=pass header.d=aligned-vendor.nl; dmarc=none"
        benign_att_cov = [{"status": "ok"}, {"status": "unsupported", "mime_bucket": "other"}]
        v_bill = _verdict(
            verdict="safe", confidence=0.95, category="bill",
            asks_for={"payment": True}, payment_kind="routine_invoice",
            bill={"payee": "Aligned Vendor", "amount": "120.00", "currency": "EUR", "iban": IBAN_FLEVO},
        )
        raw_1 = _raw_mail(
            from_hdr="Aligned Vendor <billing@aligned-vendor.nl>",
            subject="Invoice 2026-10",
            body=f"Please transfer EUR 120,00 to {IBAN_FLEVO}.",
            mid="<av-1@aligned-vendor.nl>",
            auth=auth_aligned,
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], benign_att_cov, [])):
            run(self.store, self.cfg, raw_1, uid=28100, history=6, sent=0,
                baseline=self.base, verdict=v_bill)
        ev1 = self._ev(28100)
        self.assertEqual(ev1["effective_level"], 1)
        self.assertTrue(ev1["display_risk"]["auth"].get("dkim_aligned"))
        self.assertEqual(ev1["display_risk"]["auth"]["dmarc"], "none")

        dec_id = self.query("SELECT id FROM decision WHERE source_id='1:28100'")[0][0]
        port = self._start_portal()
        st, hdrs, body = self._http(port, "GET", f"/decisions/{dec_id}")
        self.assertEqual(st, 200)
        self.assertIn('data-choice="review_valid_anchor"', body)
        m_basis = re.search(r'data-choice="review_valid_anchor"\s+data-basis="([0-9a-f]{64})"', body)
        m_csrf = re.search(r'name="csrf"\s+value="([^"]+)"', body)
        self.assertIsNotNone(m_basis)
        self.assertIsNotNone(m_csrf)
        cookie = hdrs.get("Set-Cookie", "").split(";", 1)[0]
        form_post = urlencode({
            "version": "1", "action": "review_valid_anchor",
            "csrf": m_csrf.group(1), "review_basis": m_basis.group(1),
        })
        st_ok, _, _ = self._http(
            port, "POST", f"/decisions/{dec_id}/answer",
            subject=ROBIN.subject, body=form_post,
            headers={"Origin": "https://dokimasia.example.com", "Cookie": cookie, "Content-Type": "application/x-www-form-urlencoded"},
        )
        self.assertEqual(st_ok, 303)

        # Next matching invoice with dmarc=none + aligned DKIM + benign unsupported .xml clears at Stage 1
        raw_2 = _raw_mail(
            from_hdr="Aligned Vendor <billing@aligned-vendor.nl>",
            subject="Invoice 2026-11",
            body=f"Please transfer EUR 120,00 to {IBAN_FLEVO}.",
            mid="<av-2@aligned-vendor.nl>",
            auth=auth_aligned,
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], benign_att_cov, [])):
            res2 = run(self.store, self.cfg, raw_2, uid=28200, history=7, sent=0,
                       baseline=self.base, verdict=v_bill)
        self.assertEqual(res2["action"], "none")
        ev2 = self._ev(28200)
        self.assertEqual(ev2["effective_level"], 0)
        self.assertTrue(ev2["contact_assessment"].get("routine_payment"))
        self.assertEqual(self.query("SELECT count(*) FROM decision WHERE source_id='1:28200'"), [(0,)])

        # BEC IBAN swap from same sender must stay flagged immediately with NO anchor button
        raw_bec = _raw_mail(
            from_hdr="Aligned Vendor <billing@aligned-vendor.nl>",
            subject="Invoice 2026-12 new bank account",
            body=f"Please transfer EUR 120,00 to {IBAN_BEC}.",
            mid="<av-bec@aligned-vendor.nl>",
            auth=auth_aligned,
        )
        v_bec = _verdict(
            verdict="safe", confidence=0.99, category="bill",
            asks_for={"payment": True},
            bill={"payee": "Aligned Vendor", "amount": "120.00", "currency": "EUR", "iban": IBAN_BEC},
        )
        with patch.object(attachment_text, "payment_and_qr", return_value=([], benign_att_cov, [])):
            run(self.store, self.cfg, raw_bec, uid=28300, history=8, sent=0,
                baseline=self.base, verdict=v_bec)
        ev_bec = self._ev(28300)
        self.assertEqual(ev_bec["effective_level"], 1)
        self.assertTrue(ev_bec["payment"]["changed"])
        bec_dec_id = self.query("SELECT id FROM decision WHERE source_id='1:28300'")[0][0]
        with closing(db("dokimasia_cards")) as conn:
            d_bec = decision_read.detail(conn, ACL, ROBIN, bec_dec_id)
        self.assertNotIn("review_valid_anchor", d_bec["choices"])


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
