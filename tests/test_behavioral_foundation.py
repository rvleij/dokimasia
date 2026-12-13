"""Wave 1 foundation tests: SQL 004 discovery, integrity registration, i18n parity, and features.py helpers."""
from __future__ import annotations

import pathlib
import unittest

from dokimasia import features, i18n, integrity, store


class BehavioralFoundationTests(unittest.TestCase):
    def test_sql_004_registered_and_discoverable(self):
        migs = store.discover_migrations(
            pathlib.Path(__file__).resolve().parents[1] / "deploy/sql"
        )
        names = [m["name"] for m in migs]
        self.assertIn("004-behavioral-profiles-v2.sql", names)
        self.assertIn("deploy/sql/004-behavioral-profiles-v2.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/004-behavioral-profiles-v2.sql", integrity.PORTAL_ASSETS)

    def test_i18n_catalog_parity_across_en_nl_de(self):
        en_keys = set(i18n.en.STRINGS.keys())
        nl_keys = set(i18n.nl.STRINGS.keys())
        de_keys = set(i18n.de.STRINGS.keys())
        self.assertEqual(en_keys, nl_keys)
        self.assertEqual(en_keys, de_keys)
        for nested in ("SIGNAL_LABELS", "MAILBOX_ARCHETYPE_META"):
            self.assertEqual(
                set(i18n.en.STRINGS[nested].keys()),
                set(i18n.nl.STRINGS[nested].keys()),
            )
            self.assertEqual(
                set(i18n.en.STRINGS[nested].keys()),
                set(i18n.de.STRINGS[nested].keys()),
            )

    def test_extract_mailer_family(self):
        cases = [
            (b"From: a@b.example\nX-Mailer: Apple Mail (2.3774.200.91)\n\nhi", "apple_mail"),
            (b"From: a@b.example\nX-Mailer: Microsoft Outlook 16.0\n\nhi", "outlook_desktop"),
            (b"From: a@b.example\nMessage-ID: <abc@EUR01.prod.outlook.com>\n\nhi", "outlook_web_graph"),
            (b"From: a@b.example\nMessage-ID: <CABc123@mail.gmail.com>\n\nhi", "gmail_web"),
            (b"From: a@b.example\nUser-Agent: Mozilla/5.0 Thunderbird/128.0\n\nhi", "thunderbird"),
            (b"From: a@b.example\nX-Mailer: PHPMailer 6.9.1\n\nhi", "smtp_script"),
            (b"From: a@b.example\nX-SG-EID: 12345\n\nhi", "esp_bulk"),
            (b"From: a@b.example\nMessage-ID: <plain@custom.example>\n\nhi", "unknown"),
        ]
        for raw, expected in cases:
            msg = features.parse_message(raw)
            self.assertEqual(features.extract_mailer_family(msg), expected)

    def test_extract_callback_signals_catches_linkless_toad_without_raw_phone(self):
        body = (
            "Your Geek Squad antivirus protection plan has been auto-debited for $399.99. "
            "Call support immediately at +1 (800) 555-0199 to cancel within 24 hours."
        )
        res = features.extract_callback_signals(body, [], sender_domain="random-sender.example")
        self.assertTrue(res["matched"])
        self.assertTrue(res["zero_external_links"])
        self.assertEqual(res["phone_count"], 1)
        self.assertGreaterEqual(len(res["cue_hits"]), 2)
        self.assertNotIn("5550199", str(res))

    def test_extract_callback_signals_ignores_message_with_external_link(self):
        body = (
            "Your subscription renewed automatically. Call support immediately at +1 800 555 0199 "
            "or manage at https://other-site.example/account"
        )
        res = features.extract_callback_signals(
            body,
            [{"href": "https://other-site.example/account", "anchor": "manage"}],
            sender_domain="vendor.example",
        )
        self.assertFalse(res["matched"])
        self.assertFalse(res["zero_external_links"])

    def test_is_security_or_financial_alert(self):
        self.assertTrue(
            features.is_security_or_financial_alert(
                "Your verification code", "Use 2FA code 482910 to sign in."
            )
        )
        self.assertTrue(
            features.is_security_or_financial_alert(
                "Nieuwe inlogpoging", "Er is een verdachte aanmelding gedetecteerd."
            )
        )
        self.assertFalse(
            features.is_security_or_financial_alert(
                "Weekly cooking newsletter", "Try this easy pasta recipe tonight."
            )
        )


if __name__ == "__main__":
    unittest.main()
