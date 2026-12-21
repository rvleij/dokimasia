"""Synthetic unit & paired-sequence tests for Wave 3 Priority 1A & 3A:
- Verified ESP click paths (ActiveCampaign, Omnisend, Mailjet, GetResponse exact host, SendGrid /uni/ls/click)
- HTML comment / MSO conditional comment anchor stripping
- routine_newsletter_paid_service ESP click wrapper acceptance vs conflicting destination rejection
"""
from __future__ import annotations

from email.message import EmailMessage
import unittest

from dokimasia import classify, escalation, features, signals


EDGE = "mail.example.test"


def _html_mail(
    *,
    sender: str = "news@merchant.example",
    html_body: str,
    auth: str | None = None,
    subject: str = "Weekly update",
) -> EmailMessage:
    dom = sender.split("@", 1)[1]
    msg = EmailMessage()
    msg["From"] = f"Merchant <{sender}>"
    msg["To"] = "alice@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<esp-test@merchant.example>"
    msg["Authentication-Results"] = (
        auth if auth is not None else f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from={dom}"
    )
    msg.set_content("Plain fallback body.")
    msg.add_alternative(html_body, subtype="html")
    return msg


class EspTrackersWave3Tests(unittest.TestCase):
    def test_verified_esp_click_paths_suppress_own_site_mismatch(self):
        cases = (
            ("activecampaign_acemlna", "https://acme.acemlna.com/lt.php?x=12345"),
            ("activecampaign_emlnk", "https://trk.emlnk1.com/lt.php?x=12345"),
            ("omnisend_soundestlink", "https://click.soundestlink.com/ce/c/abc123"),
            ("mailjet_mjt", "https://abc.mjt.lu/lnk/AM4AAExample"),
            ("getresponse_exact_click", "https://app.getresponse.com/email_marketing_click.html?x=abc"),
            ("getresponse_exact_r", "https://app.getresponse.com/r?x=abc"),
            ("sendgrid_uni_ls_click", "https://u123.ct.sendgrid.net/uni/ls/click?upn=abc"),
        )
        for name, href in cases:
            with self.subTest(case=name):
                msg = _html_mail(
                    html_body=f'<html><body><p><a href="{href}">https://merchant.example/orders</a></p></body></html>'
                )
                sig = signals.rule_signals(msg, authserv=EDGE)
                self.assertEqual(sig["floor"], "safe")
                self.assertFalse(sig["hard"])
                self.assertNotIn("link_text_mismatch", sig["signal_codes"])
                self.assertIn("provider", sig["tracker_decisions"])

    def test_attacker_rented_esp_with_foreign_anchor_stays_hard(self):
        # Paired adversarial case: attacker rents ActiveCampaign/Omnisend/Mailjet/GetResponse
        # under attacker.example and impersonates bank.example in visible link text.
        for href in (
            "https://evil.acemlna.com/lt.php?x=phish",
            "https://click.soundestlink.com/ce/c/phish",
            "https://abc.mjt.lu/lnk/phish",
            "https://app.getresponse.com/email_marketing_click.html?x=phish",
        ):
            with self.subTest(href=href):
                msg = _html_mail(
                    sender="alerts@attacker.example",
                    html_body=f'<html><body><p><a href="{href}">https://bank.example/login</a></p></body></html>',
                )
                sig = signals.rule_signals(msg, authserv=EDGE)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("link_text_mismatch", sig["signal_codes"])

    def test_getresponse_non_app_host_and_wrong_path_stay_hard(self):
        for href in (
            "https://getresponse.com/email_marketing_click.html?x=1",
            "https://pages.getresponse.com/r?x=1",
            "https://app.getresponse.com/login?x=1",
            "https://acme.acemlna.com/arbitrary/path",
            "https://abc.mjt.lu/other/path",
        ):
            with self.subTest(href=href):
                msg = _html_mail(
                    html_body=f'<html><body><p><a href="{href}">https://merchant.example/home</a></p></body></html>'
                )
                sig = signals.rule_signals(msg, authserv=EDGE)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("link_text_mismatch", sig["signal_codes"])

    def test_esp_click_wrapper_with_conflicting_embedded_destination_stays_hard(self):
        href = "https://abc.mjt.lu/lnk/https%3A%2F%2Fevil-phish.example%2Fsteal"
        msg = _html_mail(
            html_body=f'<html><body><p><a href="{href}">https://merchant.example/account</a></p></body></html>'
        )
        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertIn("link_text_mismatch", sig["signal_codes"])
        self.assertIn("conflicting_target", sig["tracker_decisions"])

    def test_mso_conditional_comment_anchor_is_stripped_without_hiding_real_anchors(self):
        html_body = (
            "<html><body>"
            "<!--[if mso]><v:roundrect href=\"https://evil-or-outlook.example/btn\">"
            "<a href=\"https://merchant.example/x\">"
            "![endif]-->"
            "<a href=\"https://merchant.example/real\">Shop now</a>"
            "<!--[if mso]></a></v:roundrect><![endif]-->"
            "<style>a { color: red; } /* <a href=\"https://style-fake.example\">fake</a> */</style>"
            "</body></html>"
        )
        msg = _html_mail(html_body=html_body)
        links = features.extract_links(msg)
        self.assertEqual(links, [{"href": "https://merchant.example/real", "anchor": "Shop now"}])

    def test_routine_newsletter_paid_service_accepts_verified_esp_wrappers_and_rejects_foreign(self):
        verdict = classify.Verdict(
            verdict="safe",
            confidence=0.96,
            category="newsletter",
            asks_for={"paid_service": True},
        )
        base_signals = {
            "bulk": True,
            "floor": "safe",
            "hard": False,
            "hard_hits": [],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_addr": "news@merchant.example", "from_domain": "merchant.example",
                      "registrable_domain": "merchant.example", "freemail": False, "bulk": True},
        }
        rel = {"in_n": 10, "out_n": 0, "in_junk": 0}
        # Benign: own site + verified ESP click wrapper (ActiveCampaign / Mailjet / GetResponse)
        ok_links = [
            {"href": "https://merchant.example/sale", "anchor": "Sale"},
            {"href": "https://acme.acemlna.com/lt.php?x=123", "anchor": "View offer"},
            {"href": "https://app.getresponse.com/email_marketing_click.html?x=abc", "anchor": "Offer"},
        ]
        self.assertTrue(
            escalation.routine_newsletter_paid_service(
                signals=base_signals,
                verdict=verdict,
                payment={},
                relation=rel,
                links=ok_links,
                body="Spring promo — 20% off in our store.",
            )
        )
        # Adversarial: ESP wrapper containing conflicting third-party destination
        bad_wrapped = [
            {"href": "https://abc.mjt.lu/lnk/https%3A%2F%2Fevil-checkout.example%2Fpay", "anchor": "Offer"},
        ]
        self.assertFalse(
            escalation.routine_newsletter_paid_service(
                signals=base_signals,
                verdict=verdict,
                payment={},
                relation=rel,
                links=bad_wrapped,
                body="Spring promo.",
            )
        )
        # Adversarial: arbitrary non-ESP external link still rejected
        bad_ext = [
            {"href": "https://unknown-third-party.example/offer", "anchor": "Offer"},
        ]
        self.assertFalse(
            escalation.routine_newsletter_paid_service(
                signals=base_signals,
                verdict=verdict,
                payment={},
                relation=rel,
                links=bad_ext,
                body="Spring promo.",
            )
        )
        # Adversarial: schemeless redirect parameter on ESP wrapper rejected
        bad_redirect = [
            {"href": "https://acme.acemlna.com/lt.php?redirect=evil.example", "anchor": "Offer"},
        ]
        self.assertFalse(
            escalation.routine_newsletter_paid_service(
                signals=base_signals,
                verdict=verdict,
                payment={},
                relation=rel,
                links=bad_redirect,
                body="Spring promo.",
            )
        )

    def test_html_comment_and_style_smuggling_cannot_hide_visible_phishing_links(self):
        smuggling_payloads = (
            (
                "attr_comment_smuggling",
                '<html><body><img alt="<!--"><a href="https://evil.example/phish">'
                'https://bank.example/login</a><img alt="-->"></body></html>',
            ),
            (
                "style_rawtext_comment_smuggling",
                '<html><body><style><!--</style><a href="https://evil.example/phish">'
                'https://bank.example/login</a><style>--></style></body></html>',
            ),
            (
                "attr_style_smuggling",
                '<html><body><img alt="<style>"><a href="https://evil.example/phish">'
                'https://bank.example/login</a><img alt="</style>"></body></html>',
            ),
        )
        for name, html_body in smuggling_payloads:
            with self.subTest(payload=name):
                msg = _html_mail(sender="alerts@sender.example", html_body=html_body)
                links = features.extract_links(msg, include_plain=True)
                self.assertEqual(
                    links,
                    [{"href": "https://evil.example/phish", "anchor": "https://bank.example/login"}],
                )
                sig = signals.rule_signals(msg, authserv=EDGE)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("link_text_mismatch", sig["signal_codes"])


if __name__ == "__main__":
    unittest.main()
