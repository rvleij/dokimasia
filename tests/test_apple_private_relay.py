"""Unit and security regression tests for Apple Private Email Relay handling."""
from __future__ import annotations

import datetime
import unittest
from email.message import EmailMessage

from dokimasia import brand_candidates, classify, features, policy, signals, tone
from dokimasia.brand_domains import VERIFIED


def _relay_msg(
    *,
    display: str = "Bolt",
    addr: str = "receipts_at_bolt_eu_qrxqvkbdvx_f31939b1@privaterelay.appleid.com",
    subject: str = "Your Bolt ride on Thursday",
    auth_header: str | None = "mail.example.com; spf=pass; dkim=pass; dmarc=pass header.from=privaterelay.appleid.com",
    body: str = "Your ride receipt for EUR 54.90.",
    html: str | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"{display} <{addr}>" if display else addr
    msg["To"] = "qrxqvkbdvx@privaterelay.appleid.com"
    msg["Subject"] = subject
    if auth_header is not None:
        msg["Authentication-Results"] = auth_header
    if html is not None:
        msg.set_content(body)
        msg.add_alternative(html, subtype="html")
    else:
        msg.set_content(body)
    return msg


class ApplePrivateRelayHelperTest(unittest.TestCase):
    def test_exact_relay_host_and_address_only(self):
        self.assertTrue(features.is_apple_private_relay("privaterelay.appleid.com"))
        self.assertTrue(features.is_apple_private_relay("PRIVATERELAY.APPLEID.COM."))
        self.assertTrue(
            features.is_apple_private_relay(
                "receipts_at_bolt_eu_qrxqvkbdvx_f31939b1@privaterelay.appleid.com"
            )
        )
        self.assertTrue(
            features.is_apple_private_relay(
                "Bolt <receipts_at_bolt_eu_qrxqvkbdvx_f31939b1@privaterelay.appleid.com>"
            )
        )
        for bad in (
            "",
            "appleid.com",
            "noreply@appleid.com",
            "apple.com",
            "evil.privaterelay.appleid.com",
            "privaterelay-appleid.com",
            "privaterelay.appleid.com.attacker.example",
            "user@privaterelay.appleid.com.evil.org",
            "Bolt <a@privaterelay.appleid.com>, Evil <b@evil.example>",
        ):
            with self.subTest(bad=bad):
                self.assertFalse(features.is_apple_private_relay(bad))


class ApplePrivateRelaySignalsTest(unittest.TestCase):
    BRANDS = tuple(VERIFIED.keys())

    def test_verified_bolt_receipt_via_apple_relay_stays_safe(self):
        msg = _relay_msg(
            html=(
                '<a href="https://3zf1wp45.r.eu-central-1.awstrack.me/L0/https:%2F%2Finvoice.bolt.eu%2F123">'
                "https://invoice.bolt.eu/123</a>"
            ),
        )
        sig = signals.rule_signals(
            msg,
            brands=self.BRANDS,
            brand_domains=VERIFIED,
            authserv="mail.example.com",
            history_hits=14,
        )
        self.assertEqual(sig["floor"], "safe")
        self.assertFalse(sig["hard"])
        self.assertEqual(sig["hard_hits"], [])
        self.assertFalse(any("lijken-op-domein" in h for h in sig["hits"]))

        verdict = classify.Verdict(verdict="safe", confidence=0.93, category="order", reasons=[])
        decision = policy.decide(verdict, sig)
        self.assertEqual(decision.action, "none")
        self.assertFalse(decision.alert)

    def test_apple_impersonation_via_verified_relay_still_floors_at_review(self):
        """A phisher mailing a leaked Hide My Email alias as 'Apple' must never pass as Apple."""
        msg = _relay_msg(
            display="Apple Support",
            addr="security_at_evil_example_abc123_deadbeef@privaterelay.appleid.com",
            subject="Your Apple ID has been locked",
        )
        sig = signals.rule_signals(
            msg,
            brands=self.BRANDS,
            brand_domains=VERIFIED,
            authserv="mail.example.com",
            history_hits=0,
        )
        self.assertEqual(sig["floor"], "review")
        self.assertFalse(sig["hard"])
        self.assertTrue(
            any("displaynaam noemt een merk, domein appleid.com is niet van dat merk" in h for h in sig["hits"]),
            sig["hits"],
        )

    def test_other_brand_impersonation_via_verified_relay_still_floors_at_review(self):
        msg = _relay_msg(
            display="ING Bank",
            addr="alert_at_phish_example_abc123_deadbeef@privaterelay.appleid.com",
            subject="Uw betaalpas verloopt",
        )
        sig = signals.rule_signals(
            msg,
            brands=self.BRANDS,
            brand_domains=VERIFIED,
            authserv="mail.example.com",
        )
        self.assertEqual(sig["floor"], "review")
        self.assertTrue(any("displaynaam noemt een merk" in h for h in sig["hits"]))

    def test_unauthenticated_or_dmarc_failing_private_relay_stays_hard_suspicious(self):
        cases = (
            ("dmarc_fail", "mail.example.com; spf=fail; dkim=fail; dmarc=fail"),
            ("dmarc_none", "mail.example.com; spf=pass; dkim=none; dmarc=none"),
            ("unstamped", None),
            ("foreign_authserv", "spoofed.attacker.example; spf=pass; dkim=pass; dmarc=pass"),
        )
        for name, hdr in cases:
            with self.subTest(case=name):
                msg = _relay_msg(auth_header=hdr)
                sig = signals.rule_signals(
                    msg,
                    brands=self.BRANDS,
                    brand_domains=VERIFIED,
                    authserv="mail.example.com",
                    history_hits=10,
                )
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("lijken-op-domein appleid.com", sig["hard_hits"])

    def test_lookalike_and_bare_appleid_domains_stay_hard_suspicious(self):
        for addr in (
            "noreply@appleid.com",
            "x@evil.privaterelay.appleid.com",
            "x@apple-privaterelay.com",
            "x@apple-id.com",
            "x@appl3.com",
        ):
            with self.subTest(addr=addr):
                dom = addr.split("@", 1)[1]
                msg = _relay_msg(
                    display="Bolt",
                    addr=addr,
                    auth_header=f"mail.example.com; spf=pass; dkim=pass; dmarc=pass header.from={dom}",
                )
                sig = signals.rule_signals(
                    msg,
                    brands=self.BRANDS,
                    brand_domains=VERIFIED,
                    authserv="mail.example.com",
                )
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertTrue(any("lijken-op-domein" in h for h in sig["hard_hits"]))

    def test_relay_domain_is_not_treated_as_first_party_tracking_domain(self):
        msg = _relay_msg(
            html='<a href="https://track.appleid.com/opaque">https://bolt.eu/receipt</a>',
        )
        sig = signals.rule_signals(
            msg,
            brands=self.BRANDS,
            brand_domains=VERIFIED,
            authserv="mail.example.com",
        )
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertIn("linktekst bolt.eu -> track.appleid.com", sig["hard_hits"])

    def test_esp_tracker_does_not_exempt_appleid_anchor_on_private_relay(self):
        """Blocker regression: an attacker via Private Relay linking appleid.com through an ESP must stay hard."""
        msg = _relay_msg(
            display="Apple Support",
            addr="security_at_evil_example_abc123_deadbeef@privaterelay.appleid.com",
            html='<a href="https://cl.s6.exct.net/?qs=opaque_phish">https://appleid.com/verify</a>',
        )
        sig = signals.rule_signals(
            msg,
            brands=self.BRANDS,
            brand_domains=VERIFIED,
            authserv="mail.example.com",
        )
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertIn("linktekst appleid.com -> cl.s6.exct.net", sig["hard_hits"])

    def test_duplicate_and_multi_address_from_reject_verified_relay(self):
        dup = features.parse_message(
            b"From: Bolt <a@privaterelay.appleid.com>\r\n"
            b"From: ABN AMRO <b@abnamr0.nl>\r\n"
            b"Subject: Hi\r\n"
            b"Authentication-Results: mail.example.com; spf=pass; dkim=pass; dmarc=pass header.from=privaterelay.appleid.com\r\n"
            b"\r\nBody\r\n"
        )
        sig_dup = signals.rule_signals(dup, brands=self.BRANDS, brand_domains=VERIFIED, authserv="mail.example.com")
        self.assertEqual(sig_dup["floor"], "suspicious")
        self.assertTrue(sig_dup["hard"])
        self.assertNotIn("verified_apple_relay", sig_dup)

        multi = EmailMessage()
        multi["From"] = "Bolt <a@privaterelay.appleid.com>, ABN AMRO <b@abnamr0.nl>"
        multi["Subject"] = "Hi"
        multi["Authentication-Results"] = (
            "mail.example.com; spf=pass; dkim=pass; dmarc=pass header.from=privaterelay.appleid.com"
        )
        multi.set_content("Body")
        sig_multi = signals.rule_signals(multi, brands=self.BRANDS, brand_domains=VERIFIED, authserv="mail.example.com")
        self.assertEqual(sig_multi["floor"], "suspicious")
        self.assertTrue(sig_multi["hard"])
        self.assertNotIn("verified_apple_relay", sig_multi)

    def test_mismatched_header_from_and_smuggled_dmarc_pass_reject_verified_relay(self):
        cases = (
            (
                "mismatched_header_from",
                "mail.example.com; spf=pass; dkim=pass; dmarc=pass header.from=evil.example",
            ),
            (
                "quoted_mailfrom_smuggle",
                'mail.example.com; spf=pass smtp.mailfrom="x; dmarc=pass"@evil.example; dmarc=fail header.from=privaterelay.appleid.com',
            ),
            (
                "comment_smuggle",
                "mail.example.com; spf=pass (; dmarc=pass); dmarc=fail header.from=privaterelay.appleid.com",
            ),
            (
                "unclosed_quote",
                'mail.example.com; spf=pass smtp.mailfrom="unclosed; dmarc=pass header.from=privaterelay.appleid.com',
            ),
        )
        for name, hdr in cases:
            with self.subTest(case=name):
                msg = _relay_msg(auth_header=hdr)
                sig = signals.rule_signals(msg, brands=self.BRANDS, brand_domains=VERIFIED, authserv="mail.example.com")
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertNotIn("verified_apple_relay", sig)
                prompt = classify.build_prompt(
                    sig["facts"], sig["auth"], sig, "Body", [], [], 2000, brand_domains=VERIFIED
                )
                self.assertNotIn("Doorstuurrelay:", prompt)

    def test_brand_candidates_never_proposes_appleid_even_for_custom_brand_sets(self):
        msg = _relay_msg(
            display="Apple",
            addr="support_at_evil_example_abc_123@privaterelay.appleid.com",
        )
        rel = {
            "addr": "support_at_evil_example_abc_123@privaterelay.appleid.com",
            "mailbox": "robin@example.com",
            "in_n": 5,
            "first_seen": datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
        }
        vt = [{"host": "appleid.com", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92}]
        for sets in (VERIFIED, {"AppleID": ("example.org",)}):
            with self.subTest(sets=list(sets)):
                cands = brand_candidates.eligible(
                    msg,
                    sets=sets,
                    authserv="mail.example.com",
                    vt=vt,
                    history_hits=5,
                    relation=rel,
                    mailbox="robin@example.com",
                )
                self.assertEqual(cands, [])


class ApplePrivateRelayPromptTest(unittest.TestCase):
    def test_verified_relay_adds_context_without_apple_brand_domain_status(self):
        msg = _relay_msg()
        sig = signals.rule_signals(msg, brands=tuple(VERIFIED.keys()), brand_domains=VERIFIED)
        prompt = classify.build_prompt(
            sig["facts"],
            sig["auth"],
            sig,
            "Your Bolt ride receipt.",
            [],
            [],
            2000,
            brand_domains=VERIFIED,
        )
        self.assertIn("Doorstuurrelay: privaterelay.appleid.com", prompt)
        self.assertIn("geen vrijspraak", prompt)
        self.assertNotIn("Merkdomein: appleid.com", prompt)

        verdict = classify.Verdict(verdict="review", confidence=0.7, category="order", reasons=["test"])
        so_prompt = classify.build_second_opinion_prompt(
            facts=dict(sig["facts"], subject="Your Bolt ride"),
            auth=sig["auth"],
            sig=sig,
            verdict=verdict,
            relation=None,
            payment={},
            vt=[],
            raises=[],
            body="Your Bolt ride receipt.",
            links=[],
            attachments=[],
        )
        self.assertIn("Doorstuurrelay: privaterelay.appleid.com", so_prompt)

    def test_unverified_relay_and_regular_mail_omit_relay_line(self):
        unauth = _relay_msg(auth_header="mail.example.com; spf=fail; dkim=fail; dmarc=fail")
        sig_unauth = signals.rule_signals(unauth, brands=tuple(VERIFIED.keys()), brand_domains=VERIFIED)
        prompt_unauth = classify.build_prompt(
            sig_unauth["facts"], sig_unauth["auth"], sig_unauth, "Body", [], [], 2000, brand_domains=VERIFIED
        )
        self.assertNotIn("Doorstuurrelay:", prompt_unauth)

        regular = _relay_msg(display="Bolt", addr="info@bolt.eu", auth_header="mail.example.com; spf=pass; dkim=pass; dmarc=pass")
        sig_reg = signals.rule_signals(regular, brands=tuple(VERIFIED.keys()), brand_domains=VERIFIED)
        prompt_reg = classify.build_prompt(
            sig_reg["facts"], sig_reg["auth"], sig_reg, "Body", [], [], 2000, brand_domains=VERIFIED
        )
        self.assertNotIn("Doorstuurrelay:", prompt_reg)


class ApplePrivateRelayToneIsolationTest(unittest.TestCase):
    def test_domain_peer_and_sender_infra_skip_apple_private_relay(self):
        class _ExplodingDB:
            def cursor(self):
                raise AssertionError("DB should not be queried for Apple Private Relay domain aggregation")

        class _FakeStore:
            db = _ExplodingDB()

        store = _FakeStore()
        sender = "receipts_at_bolt_eu_qrxqvkbdvx_f31939b1@privaterelay.appleid.com"
        self.assertEqual(
            tone.domain_peer_line(store, "robin@example.com", sender, "appleid.com", is_new_sender=True),
            "",
        )
        self.assertEqual(
            tone.domain_peer_line(store, "robin@example.com", sender, "privaterelay.appleid.com", is_new_sender=True),
            "",
        )
        self.assertEqual(
            tone.domain_peer_line(store, "robin@example.com", "other@appleid.com", "appleid.com", is_new_sender=True),
            "",
        )
        msg = _relay_msg(addr=sender)
        facts = features.sender_facts(msg)
        drift = tone.check_and_record(
            store,
            "robin@example.com",
            sender,
            msg,
            "Beste Robin, dit is een Nederlandse mail via Apple Private Relay over je bestelling en parkeren.",
            facts=facts,
            established=True,
        )
        self.assertFalse(drift["drifted"])


if __name__ == "__main__":
    unittest.main()
