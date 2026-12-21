"""Offline & disposable-PG tests for Wave 3.5: Rank 6 infra/tone drift & Rank 9 offline QR."""
from __future__ import annotations

from email.message import EmailMessage
import os
import unittest
from unittest.mock import patch

from dokimasia import attachment_text, classify, signals, tone
from dokimasia.store import migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


def _make_msg(from_addr: str = "collega@bedrijf.nl", body: str = "", *,
              dkim_d: str = "bedrijf.nl", relay: str = "mx.bedrijf.nl") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = "robin@example.com"
    msg["Subject"] = "Overleg volgende week"
    msg["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s=s1; b=abc"
    msg["Received"] = f"from {relay} (mx [198.51.100.10]) by mail.example.com with ESMTPS"
    msg.set_content(body or "Beste Robin, kun je voor vrijdag even kijken naar het voorstel van onze collega? Graag en met vriendelijke groet.")
    return msg


class Rank6ToneAndDriftUnitTests(unittest.TestCase):
    def test_detect_language_nl_en_de_fr_and_short_none(self):
        self.assertEqual(
            tone.detect_language("Beste Robin, wij hebben het voorstel van deze week nog niet op de planning staan, maar kunnen morgen voor ons team verder kijken."),
            "nl",
        )
        self.assertEqual(
            tone.detect_language("Dear Robin, please let us know if you would like to review the proposal from our team before the meeting this week."),
            "en",
        )
        self.assertEqual(
            tone.detect_language("Sehr geehrte Damen und Herren, bitte senden Sie uns die Unterlagen für das Projekt bis morgen Nachmittag mit freundlichen Grüßen."),
            "de",
        )
        self.assertEqual(
            tone.detect_language("Bonjour Madame, merci pour votre message, nous avons bien reçu cette demande avec les documents pour notre équipe."),
            "fr",
        )
        self.assertIsNone(tone.detect_language("OK thanks!"))

    def test_evaluate_drift_detects_language_and_dual_infra_shift_on_established_contact(self):
        prior = {
            "seen_n": 5,
            "lang_counts": {"nl": 5},
            "dkim_domains": ["bedrijf.nl"],
            "relay_domains": ["mx.bedrijf.nl"],
        }
        # Same language & same infra -> no drift
        ok = tone.evaluate_drift(prior, lang="nl", dkim_domain="bedrijf.nl", relay_domain="mx.bedrijf.nl", established=True)
        self.assertFalse(ok["drifted"])

        # Same language & only relay changed (ESP failover) -> no drift
        esp = tone.evaluate_drift(prior, lang="nl", dkim_domain="bedrijf.nl", relay_domain="mailgun.org", established=True)
        self.assertFalse(esp["drifted"])

        # Language shift + both DKIM & relay unseen -> drifted!
        shifted = tone.evaluate_drift(prior, lang="en", dkim_domain="evil-relay.org", relay_domain="evil-mx.org", established=True)
        self.assertTrue(shifted["drifted"])
        self.assertEqual(len(shifted["reasons"]), 2)
        self.assertIn("taalverschuiving", shifted["summary"])
        self.assertIn("verzendinfrastructuur", shifted["summary"])

        # Never fires on unestablished contact
        unest = tone.evaluate_drift(prior, lang="en", dkim_domain="evil-relay.org", relay_domain="evil-mx.org", established=False)
        self.assertFalse(unest["drifted"])

    def test_signals_raises_soft_review_for_infra_drift_and_qr_hosts(self):
        msg = _make_msg()
        sig = signals.rule_signals(
            msg,
            infra_drift={"drifted": True, "summary": "taalverschuiving: eerder nl (5x), nu en"},
        )
        self.assertEqual(sig["floor"], "safe")
        self.assertIn("infra_tone_drift", sig["signal_codes"])
        self.assertTrue(any("infrastructuur-/taalafwijking" in h for h in sig["hits"]))

        sig_qr_ext = signals.rule_signals(
            msg,
            qr_hosts=["external-pay.example"],
        )
        self.assertEqual(sig_qr_ext["floor"], "review")
        self.assertTrue(any("QR-code" in h for h in sig_qr_ext["hits"]))
        self.assertFalse(sig_qr_ext["hard"])

        sig_qr = signals.rule_signals(
            msg,
            brands=("ING",),
            brand_domains={"ING": ("ing.nl",)},
            qr_hosts=["ing-n1.nl"],
        )
        self.assertEqual(sig_qr["floor"], "suspicious")
        self.assertTrue(any("QR-code" in h for h in sig_qr["hits"]))
        self.assertTrue(sig_qr["hard"])

    def test_classify_prompt_includes_domain_peer_and_mailbox_profile(self):
        msg = _make_msg()
        sig = signals.rule_signals(msg)
        prompt = classify.build_prompt(
            sig["facts"], sig["auth"], sig, "Hallo", [], [], 2000,
            domain_peer="Domein-collega (eigen meting): nieuw adres op bekend organisatiedomein bedrijf.nl (3 eerder veilig adres op dit domein) — context, geen vrijspraak.\n",
            mailbox_profile="Mailbox-profiel (eigen meting): gebruikelijke talen nl 85%, en 15% — context, geen vrijspraak.\n",
        )
        self.assertIn("Domein-collega (eigen meting):", prompt)
        self.assertIn("Mailbox-profiel (eigen meting):", prompt)


class Rank9OfflineQrUnitTests(unittest.TestCase):
    def test_payment_and_qr_collects_qr_hosts_from_image_and_pdf_without_polluting_payment_coverage(self):
        msg = EmailMessage()
        msg["From"] = "factuur@onbekend.org"
        msg["To"] = "robin@example.com"
        msg["Subject"] = "Scan de QR-code"
        msg.set_content("Zie bijlage.")
        # Attach a >512 byte synthetic PNG payload
        msg.add_attachment(b"\x89PNG\r\n\x1a\n" + b"\x00" * 1024, maintype="image", subtype="png", filename="qr.png")

        fake_resp = {"status": "ok", "text": "", "qr_hosts": ["quishing-login.org"]}
        with patch.dict(os.environ, {"DOKIMASIA_ATTACHMENT_EXTRACTION": "1"}), \
             patch("dokimasia.attachment_channel.extract_external", return_value=fake_resp) as ext:
            accounts, coverage, qr_hosts = attachment_text.payment_and_qr(msg)
        self.assertEqual(accounts, [])
        self.assertEqual(coverage, [])  # PNG does not create a fake document payment coverage warning
        self.assertEqual(qr_hosts, ["quishing-login.org"])
        ext.assert_called_once()
        self.assertEqual(ext.call_args[0][0], "png")


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Rank6PgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w3-5")

    def setUp(self):
        pass

    def test_sender_infra_persists_and_detects_shift_across_messages(self):
        class _FakeStore:
            def __init__(self, conn):
                self.db = conn

        store = _FakeStore(self.admin)
        nl_body = "Beste Robin, wij hebben het voorstel van deze week nog niet op de planning staan, maar kunnen morgen voor ons team verder kijken."
        en_body = "Dear Robin, please urgently wire the invoice payment to our new bank account today and confirm with your login credentials."
        for _ in range(3):
            res = tone.check_and_record(
                store, "robin@example.com", "alice@partner.nl",
                _make_msg("alice@partner.nl", nl_body, dkim_d="partner.nl", relay="mx.partner.nl"),
                nl_body, established=True,
            )
            self.assertFalse(res["drifted"])

        # 4th message switches language AND infra -> drift detected!
        res4 = tone.check_and_record(
            store, "robin@example.com", "alice@partner.nl",
            _make_msg("alice@partner.nl", en_body, dkim_d="hijacked-esp.org", relay="evil-relay.org"),
            en_body, established=True,
        )
        self.assertTrue(res4["drifted"])
        self.assertIn("taalverschuiving", res4["summary"])
        self.assertIn("verzendinfrastructuur", res4["summary"])

    def test_refresh_mailbox_profiles_populates_and_respects_min_threshold(self):
        import time

        class _FakeStore:
            def __init__(self, conn):
                self.db = conn

        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute("TRUNCATE dokimasia.mailbox_profile, dokimasia.sender_infra RESTART IDENTITY CASCADE")
            # child1@ has only 3 mails (< 10 threshold -> prompt line must remain empty)
            for uid in range(1, 4):
                cur.execute(
                    """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_domain, verdict, status)
                    VALUES ('child1@example.com', 1, %s, %s, 'school.nl', 'safe', 'classified')
                    ON CONFLICT DO NOTHING""",
                    (uid, now - 3600),
                )
            # robin@ has 12 mails (>= 10 threshold) + sender_infra language observations
            for uid in range(100, 112):
                ev = '{"hits":["eerste keer contact met deze afzender"]}' if uid < 103 else '{"hits":[]}'
                cur.execute(
                    """INSERT INTO dokimasia.mail (mailbox, uidvalidity, uid, first_seen, from_domain, verdict, status, decision_evidence)
                    VALUES ('robin@example.com', 1, %s, %s, 'partner.nl', 'safe', 'classified', %s)
                    ON CONFLICT DO NOTHING""",
                    (uid, now - 3600, ev),
                )
            cur.execute(
                """INSERT INTO dokimasia.sender_infra
                       (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang, n, first_seen, last_seen)
                VALUES ('robin@example.com', 'partner.nl', 'partner.nl', 's1', 'mx.partner.nl', 'nl', 8, now(), now()),
                       ('robin@example.com', 'vendor.com', 'vendor.com', 's1', 'mx.vendor.com', 'en', 2, now(), now())"""
            )
        self.admin.commit()

        rep = tone.refresh_mailbox_profiles(self.admin, window_days=90)
        self.assertEqual(rep["status"], "ok")
        self.assertGreaterEqual(rep["updated"], 2)
        self.assertEqual(rep["mailboxes"]["robin@example.com"]["total_mails"], 12)
        self.assertEqual(rep["mailboxes"]["robin@example.com"]["primary_langs"], {"en": 0.2, "nl": 0.8})

        store = _FakeStore(self.admin)
        self.assertEqual(tone.mailbox_profile_line(store, "child1@example.com"), "")
        line = tone.mailbox_profile_line(store, "robin@example.com")
        self.assertIn("N=12", line)
        self.assertIn("nl 80%", line)
        self.assertIn("en 20%", line)
        self.assertIn("koud contact 25%", line)


if __name__ == "__main__":
    unittest.main()
