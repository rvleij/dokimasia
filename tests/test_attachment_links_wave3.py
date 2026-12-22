"""Synthetic unit & paired adversarial tests for Wave 3 Priority 2A (Decision 3: Conservative suppression):
`attachment_external_link` / `pdf_uri_external` suppression ONLY for authenticated
same-brand / approved-sister / prior mailbox link-history hosts, keeping all unknown,
shortener, abused-SaaS, lookalike, freemail, and unauthenticated links flagged.
"""
from __future__ import annotations

from email.message import EmailMessage
import unittest

from dokimasia import signals


EDGE = "mail.example.test"


def _mail(
    *,
    sender: str = "billing@vendor.example",
    auth: str | None = None,
) -> EmailMessage:
    dom = sender.split("@", 1)[1]
    msg = EmailMessage()
    msg["From"] = f"Vendor <{sender}>"
    msg["To"] = "alice@example.org"
    msg["Subject"] = "Invoice attached"
    msg["Message-ID"] = "<att-link@vendor.example>"
    msg["Authentication-Results"] = (
        auth if auth is not None else f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from={dom}"
    )
    msg.set_content("Your invoice is attached.")
    return msg


class AttachmentExternalLinkWave3Tests(unittest.TestCase):
    def test_same_brand_host_in_pdf_is_suppressed_with_dmarc_pass(self):
        msg = _mail(sender="billing@vendor.example")
        sig = signals.rule_signals(
            msg,
            authserv=EDGE,
            brand_domains={"VendorBrand": ("vendor.example", "vendor-portal.example")},
            attachment_findings={"link_hosts": ["vendor-portal.example"]},
        )
        self.assertEqual(sig["floor"], "safe")
        self.assertNotIn("attachment_external_link", sig["signal_codes"])
        self.assertEqual(sig.get("attachment_link_hosts_external", []), [])

    def test_trusted_sister_and_known_mailbox_link_history_are_suppressed(self):
        msg = _mail(sender="billing@vendor.example")
        sig_sister = signals.rule_signals(
            msg,
            authserv=EDGE,
            trusted_sister_domains=[("vendor.example", "payments-partner.example")],
            attachment_findings={"pdf_uri_hosts": ["portal.payments-partner.example"]},
        )
        self.assertEqual(sig_sister["floor"], "safe")
        self.assertNotIn("pdf_uri_external", sig_sister["signal_codes"])

        sig_hist = signals.rule_signals(
            msg,
            authserv=EDGE,
            sender_known_link_domains=["billing-cdn.example"],
            attachment_findings={"link_hosts": ["docs.billing-cdn.example"]},
        )
        self.assertEqual(sig_hist["floor"], "safe")
        self.assertNotIn("attachment_external_link", sig_hist["signal_codes"])

    def test_unknown_host_shortener_abused_saas_and_lookalike_never_suppressed(self):
        msg = _mail(sender="billing@vendor.example")
        sig_unknown = signals.rule_signals(
            msg,
            authserv=EDGE,
            attachment_findings={"pdf_uri_hosts": ["unknown-phish.example"]},
        )
        self.assertEqual(sig_unknown["floor"], "review")
        self.assertIn("pdf_uri_external", sig_unknown["signal_codes"])

        for host in (
            "bit.ly",
            "docs.google.com",
            "xn--vendor-9va.example",
        ):
            with self.subTest(host=host):
                sig = signals.rule_signals(
                    msg,
                    authserv=EDGE,
                    # Even if present in known history, shorteners/abused-SaaS/punycode stay flagged!
                    sender_known_link_domains=[host],
                    attachment_findings={"pdf_uri_hosts": [host]},
                )
                self.assertEqual(sig["floor"], "review")
                self.assertIn("pdf_uri_external", sig["signal_codes"])

    def test_unauthenticated_or_freemail_sender_never_suppresses_attachment_link(self):
        # DMARC fail / none -> never suppressed even with known_hosts or sister domain
        msg_unauth = _mail(
            sender="billing@vendor.example",
            auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none",
        )
        sig_unauth = signals.rule_signals(
            msg_unauth,
            authserv=EDGE,
            trusted_sister_domains=[("vendor.example", "payments-partner.example")],
            sender_known_link_domains=["payments-partner.example"],
            attachment_findings={"link_hosts": ["payments-partner.example"]},
        )
        self.assertEqual(sig_unauth["floor"], "review")
        self.assertIn("attachment_external_link", sig_unauth["signal_codes"])

        # Freemail sender -> never suppressed
        msg_free = _mail(sender="invoice@gmail.com")
        sig_free = signals.rule_signals(
            msg_free,
            authserv=EDGE,
            sender_known_link_domains=["payments-partner.example"],
            attachment_findings={"link_hosts": ["payments-partner.example"]},
        )
        self.assertEqual(sig_free["floor"], "review")
        self.assertIn("attachment_external_link", sig_free["signal_codes"])


if __name__ == "__main__":
    unittest.main()
