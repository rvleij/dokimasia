"""Synthetic unit & paired adversarial tests for Wave 3 Priority 1B:
Structural RFC 3464 Delivery Status Notification (DSN / bounce) handling.
"""
from __future__ import annotations

import unittest

from dokimasia import classify, features, investigator, policy, signals


EDGE = "mail.example.test"


def _make_dsn(
    *,
    outer_from: str = "MAILER-DAEMON@mx.hosting.example",
    outer_body: str = (
        "This is the mail system at host mx.hosting.example.\n"
        "I'm sorry to have to inform you that your message could not be delivered.\n"
    ),
    inner_body: str = "Claim your prize now: https://spam-landing.example/win",
    inner_subject: str = "Urgent account notification",
    status_code: str = "5.1.1",
    action_val: str = "failed",
    auth: str = f"{EDGE}; spf=pass; dkim=pass; dmarc=pass",
    return_path: str | None = "<>",
    include_delivery_status: bool = True,
) -> bytes:
    rp_hdr = f"Return-Path: {return_path}\r\n" if return_path is not None else ""
    parts = [
        f"{rp_hdr}"
        f"From: {outer_from}\r\n"
        "To: alice@example.org\r\n"
        "Subject: Undelivered Mail Returned to Sender\r\n"
        "Message-ID: <dsn-1@mx.hosting.example>\r\n"
        f"Authentication-Results: {auth}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: multipart/report; report-type=delivery-status; boundary=\"B\"\r\n"
        "\r\n"
        "--B\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{outer_body}\r\n"
    ]
    if include_delivery_status:
        parts.append(
            "--B\r\n"
            "Content-Type: message/delivery-status\r\n\r\n"
            "Reporting-MTA: dns; mx.hosting.example\r\n"
            f"Action: {action_val}\r\n"
            f"Status: {status_code}\r\n\r\n"
        )
    parts.append(
        "--B\r\n"
        "Content-Type: message/rfc822\r\n\r\n"
        "From: Unknown <spammer@bad-sender.example>\r\n"
        "To: nobody@missing.example\r\n"
        f"Subject: {inner_subject}\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"{inner_body}\r\n"
        "--B--\r\n"
    )
    return "".join(parts).encode("utf-8")


class DsnBounceHandlingTests(unittest.TestCase):
    def test_clean_structural_dsn_quoting_spam_is_capped_at_flag_only(self):
        raw = _make_dsn()
        msg = features.parse_message(raw)
        dsn = features.dsn_report_info(msg)
        self.assertTrue(dsn["is_dsn"])
        self.assertTrue(dsn["has_delivery_status"])
        self.assertTrue(dsn["null_return_path"])

        # Outer notice gets 2/3 budget and bounce provenance banner keeps legacy prefix
        info = features.body_analysis(msg, max_chars=900)
        self.assertIn("[BIJGEVOEGD BERICHT — message/rfc822]", info["text"])
        self.assertIn("NIET van deze mailserver", info["text"])

        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertTrue(sig["structural_dsn"])
        self.assertTrue(sig["dsn_outer_clean"])
        self.assertIn("RFC 3464 DSN", classify.dsn_report_line(sig))

        # Even if Phase-1 model calls quoted spam "phishing", Phase-1 policy caps at flag_only!
        v = classify.Verdict(verdict="phishing", confidence=0.95, category="other")
        dec = policy.decide(v, sig)
        self.assertEqual(dec.action, "flag_only")
        self.assertEqual(dec.level, 3)

        # Investigator upgrade_action also caps clean-outer structural DSN at flag_only
        up_action, _, _ = investigator.upgrade_action(2, 3, signals=sig, payment={})
        self.assertEqual(up_action, "flag_only")

    def test_spoofed_dsn_with_outer_phishing_link_is_not_clean_and_quarantines(self):
        raw = _make_dsn(
            outer_body=(
                "Delivery failed. Click here to release your held messages immediately:\n"
                "https://credential-harvest.example/release\n"
            )
        )
        msg = features.parse_message(raw)
        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertTrue(sig["structural_dsn"])
        self.assertFalse(sig["dsn_outer_clean"])

        v = classify.Verdict(verdict="phishing", confidence=0.95, category="other")
        dec = policy.decide(v, sig)
        self.assertEqual(dec.action, "flag_and_move")

        up_action, _, _ = investigator.upgrade_action(2, 3, signals=sig, payment={})
        self.assertEqual(up_action, "move_review")

    def test_dsn_with_encapsulated_punycode_hard_hit_stays_not_clean_and_quarantines(self):
        raw = _make_dsn(inner_body="Verify at https://xn--pypal-4ve.example/login")
        msg = features.parse_message(raw)
        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertTrue(sig["structural_dsn"])
        self.assertTrue(sig["hard"])
        self.assertIn("punycode_link", sig["signal_codes"])
        self.assertFalse(sig["dsn_outer_clean"])

        v = classify.Verdict(verdict="phishing", confidence=0.92, category="other")
        dec = policy.decide(v, sig)
        self.assertEqual(dec.action, "flag_and_move")

    def test_dsn_with_prompt_injection_or_active_attachment_stays_not_clean(self):
        raw = _make_dsn()
        msg = features.parse_message(raw)
        sig_pi = signals.rule_signals(
            msg,
            authserv=EDGE,
            hidden_content={"prompt_injection": True, "reasons": ["ignore previous instructions"]},
        )
        self.assertFalse(sig_pi["dsn_outer_clean"])
        sig_att = signals.rule_signals(
            msg,
            authserv=EDGE,
            attachment_findings={"active_content": [{"kind": "pdf", "reasons": ["OpenAction"]}]},
        )
        self.assertFalse(sig_att["dsn_outer_clean"])

    def test_fake_multipart_report_without_delivery_status_part_is_not_structural_dsn(self):
        for raw in (_make_dsn(include_delivery_status=False), _make_dsn(return_path=None)):
            msg = features.parse_message(raw)
            self.assertFalse(features.dsn_report_info(msg)["is_dsn"])
            sig = signals.rule_signals(msg, authserv=EDGE)
            self.assertFalse(sig.get("structural_dsn", False))
            self.assertFalse(sig.get("dsn_outer_clean", False))

    def test_forged_dsn_with_same_domain_outer_phishing_link_is_not_clean_and_quarantines(self):
        raw = _make_dsn(
            outer_from="IT Helpdesk <noreply@evil-phish.example>",
            outer_body="Your mailbox is full. Sign in immediately: https://evil-phish.example/login\n",
            auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from=evil-phish.example",
        )
        msg = features.parse_message(raw)
        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertTrue(sig["structural_dsn"])
        self.assertFalse(sig["dsn_outer_clean"])
        dec = policy.decide(classify.Verdict(verdict="phishing", confidence=0.99, category="other"), sig)
        self.assertEqual(dec.action, "flag_and_move")
        up_action, _, _ = investigator.upgrade_action(2, 3, signals=sig, payment={})
        self.assertEqual(up_action, "move_review")

    def test_forged_dsn_without_encapsulated_original_message_is_not_clean(self):
        raw = (
            b"Return-Path: <>\r\n"
            b"From: IT Helpdesk <noreply@evil-phish.example>\r\n"
            b"To: alice@example.org\r\n"
            b"Subject: Delivery failure notice\r\n"
            b"Message-ID: <dsn-no-encap@evil-phish.example>\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/report; report-type=delivery-status; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Please reply with your password to restore delivery.\r\n"
            b"--B\r\nContent-Type: message/delivery-status\r\n\r\n"
            b"Action: failed\r\nStatus: 5.1.1\r\n"
            b"--B--\r\n"
        )
        msg = features.parse_message(raw)
        sig = signals.rule_signals(msg, authserv=EDGE)
        self.assertTrue(sig["structural_dsn"])
        self.assertFalse(sig["dsn_outer_clean"])


if __name__ == "__main__":
    unittest.main()
