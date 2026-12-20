"""Synthetic, offline checks of the reviewed consumer mailbox comparisons."""
from email.headerregistry import Address
from email.message import EmailMessage
import unittest
from unittest.mock import patch

from dokimasia import brand_domains, decision_trace, signals, telemetry

PACK = brand_domains.load_brand_packs(("global", "nl"))
PROTECTED = "postnl.nl"
CURATED = "lookalike_domain"
PERSONAL = "personal_domain_lookalike"
EDGE = "mail.example.test"


def letter(domain="posteo.de", *, body="See you on Tuesday.", display="Example", subject="Plans",
           stamp=None, subtype="plain"):
    msg = EmailMessage()
    msg["From"] = Address(display_name=display, username="synthetic", domain=domain)
    msg["Subject"] = subject
    if stamp is None:
        stamp = f"{EDGE}; dmarc=pass header.from={domain}"
    if stamp:
        msg["Authentication-Results"] = stamp
    msg.set_content(body, subtype=subtype)
    return msg


def check(msg, *, brands=PACK, vendors=(PROTECTED,), allowed=True, **options):
    return signals.rule_signals(msg, authserv=EDGE, brand_domains=brands,
                                identity_ctx={"personal_vendor_domains": vendors},
                                provider_collision_allowed=allowed, **options)


class ConsumerProviderComparisons(unittest.TestCase):
    def assert_warned(self, msg, **options):
        sig = check(msg, **options)
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertTrue({CURATED, PERSONAL}.issubset(sig["signal_codes"]))
        self.assertNotIn("reviewed_pair", sig.get("collision_decisions", []))
        return sig

    def test_curated_and_personal_checks_are_independent_and_traced(self):
        for domain in ("posteo.de", "posteo.net"):
            for brands, vendors, codes in (
                (PACK, (), {CURATED}), ({}, (PROTECTED,), {PERSONAL}), (PACK, (PROTECTED,), {CURATED, PERSONAL}),
            ):
                msg = letter(domain)
                with self.subTest(domain=domain, codes=codes):
                    initial = signals.rule_signals(msg, authserv=EDGE, brand_domains=brands,
                                                   identity_ctx={"personal_vendor_domains": vendors})
                    self.assertEqual(set(initial["signal_codes"]), codes)
                    self.assertTrue(initial["hard"])
                    with telemetry.capture() as events, decision_trace.evaluation("post_model"):
                        result = check(msg, brands=brands, vendors=vendors)
                    self.assertEqual(result["floor"], "safe")
                    self.assertFalse(result["hard"])
                    self.assertEqual(result["collision_decisions"], ["reviewed_pair"])
                    self.assertEqual({e["metrics"]["name"] for e in events if e["stage"] == "check"
                                      and e["outcome"] == "suppressed" and e["metrics"]["reason"] == "reviewed_pair"},
                                     codes)

    def test_exact_reviewed_pair_and_consumer_membership_only(self):
        for domain in ("mail.posteo.de", "posteo.org", "poste0.de", "postn1.nl"):
            self.assert_warned(letter(domain))
        with patch.object(signals, "is_shared_mailbox_domain", return_value=False):
            self.assert_warned(letter())
        sig = check(letter(), brands={**PACK, "Other": ("zposteo.org",)},
                    vendors=(PROTECTED, "zposteo.org"))
        self.assertTrue({CURATED, PERSONAL}.issubset(sig["signal_codes"]))
        self.assertCountEqual(sig["hits"], [
            "lijken-op-domein posteo.de ~ zposteo.org",
            "lookalike van bekend contactdomein (posteo.de lijkt op zposteo.org)",
        ])
        self.assertEqual(signals.lookalike("posteo.de", (PROTECTED,), personal_vendor=True), PROTECTED)
        self.assertFalse(signals.same_vt_brand("posteo.de", PROTECTED, PACK))

    def test_authentication_and_identity_ambiguity(self):
        for stamp in ("", "foreign.example; dmarc=pass header.from=posteo.de", f"{EDGE}; dmarc=pass",
                      f"{EDGE}; dmarc=pass header.from=example.net", f"{EDGE}; dmarc=fail header.from=posteo.de",
                      f"{EDGE}; dkim=fail; dmarc=pass header.from=posteo.de"):
            self.assert_warned(letter(stamp=stamp))
        for field in ("From", "Subject", "Authentication-Results"):
            msg = letter()
            msg.set_raw(field, str(msg[field]))
            self.assert_warned(msg)
        msg = letter()
        msg.replace_header("From", (msg["From"].addresses[0], Address(username="second", domain="posteo.de")))
        self.assert_warned(msg)
        for field in ("Reply-To", "Sender", "Resent-From"):
            msg = letter()
            msg[field] = Address(username="different", domain="posteo.de")
            self.assert_warned(msg)

    def test_same_authenticated_sender_can_change_course_with_or_without_history(self):
        for history in ({}, {"history_hits": 30, "sent_to": 5}):
            for text in ("See you on Tuesday.", "The meeting is still on."):
                self.assertEqual(check(letter(body=text), **history)["floor"], "safe")
            for text in ("Please send your password.", "Bitte überweise das Geld.",
                         "Stuur uw wachtwoord.", "Please pay the new beneficiary.",
                         "We are PostNL.", "Post-NL klantenservice", "Microsoft support",
                         "Visit https://example.test", "Use www.example.test", "Call me on WhatsApp."):
                with self.subTest(text=text):
                    self.assert_warned(letter(body=text), **history)
            changed = self.assert_warned(letter(), payment={"changed": True, "explanation": "new beneficiary"},
                                         **history)
            self.assertIn("payment_iban_changed", changed["signal_codes"])

    def test_numeric_versions_are_distinct_from_domain_and_address_literals(self):
        msg = letter(subject="Posteo v2025.10.8", body="I use Posteo. I tried v2025.10.8.")
        self.assertEqual(check(msg)["floor"], "safe")
        for host in ("posteo.de", "example.org", "v2025.10.8.example.org", "192.0.2.1", "2001:db8::1"):
            self.assert_warned(letter(body=f"See {host}"))

    def test_claims_links_and_incomplete_body(self):
        self.assert_warned(letter(display="PostNL support"))
        self.assert_warned(letter(subject="PostNL"))
        msg = letter()
        msg.add_alternative("<p>Post<b>NL</b> support</p>", subtype="html")
        self.assert_warned(msg)
        self.assertEqual(check(letter(body="<p>See you Tuesday.</p>", subtype="html"))["floor"], "safe")
        for text in ('<a href=//example.test>View</a>', '<img src="x">', "Post&#78;L support"):
            self.assert_warned(letter(body=text, subtype="html"))
        self.assert_warned(letter(body=""))
        self.assert_warned(letter(body="x" * 6500))
        msg = letter()
        msg.add_attachment(b"synthetic", maintype="application", subtype="octet-stream")
        self.assert_warned(msg)

    def test_independent_threats_and_inspection_failures_are_never_excused(self):
        for options in (
            {"allowed": False}, {"sender_ask_novel": True}, {"qr_hosts": ["posteo.de"]},
            {"attachment_findings": {"ocr_link_hosts": ["posteo.de"]}},
            {"payment": {"attachment_coverage": [{"status": "timeout"}]}},
            {"public_intel": {"openphish_hosts": [{"host": "example.test"}]}},
            {"virustotal": [{"host": "example.test", "status": "timeout"}]},
            {"thread_pivot": {"participant_shift": True}},
        ):
            self.assert_warned(letter(), **options)
        sig = self.assert_warned(letter(), hidden_content={"prompt_injection": True})
        self.assertIn("prompt_injection_suspected", sig["signal_codes"])
