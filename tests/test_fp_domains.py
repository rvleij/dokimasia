"""Synthetic paired cases for narrowly scoped link and sender comparisons."""
from email.message import EmailMessage
import unittest

from dokimasia import brand_domains, fp_domains, signals, telemetry


PACK = brand_domains.load_brand_packs(("global", "de"))
BREVO = "https://news.r.af.d.sendibt2.com/tr/cl/XYZ-123"
OWN = "https://www.acme-news.org/home"


def message(domain="acme-news.org", *, display="Desk", subject="News", href=BREVO,
            anchor=OWN, extra="", auth=None):
    msg = EmailMessage()
    msg["From"] = f"{display} <news@{domain}>"
    msg["Subject"] = subject
    if auth is None:
        auth = f"mail.example.com; dmarc=pass header.from={domain}"
    if auth:
        msg["Authentication-Results"] = auth
    body = f'<a href="{href}">{anchor}</a>' if href else "Routine update"
    msg.set_content(body + extra, subtype="html")
    return msg


def check(msg, **options):
    return signals.rule_signals(msg, brand_domains=PACK, **options)


class TrackingComparisons(unittest.TestCase):
    def assert_rejected(self, msg, reason, **options):
        sig = check(msg, **options)
        self.assertIn("link_text_mismatch", sig["signal_codes"])
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertIn(reason, sig["tracker_decisions"])
        self.assertLessEqual(set(sig["tracker_decisions"]), fp_domains.TRACKER_DECISIONS)

    def test_exact_documented_paths_and_existing_routes(self):
        for domain, paths in fp_domains.CLICK_PATHS.items():
            self.assertNotIn(domain, signals.TRACKER_DOMAINS)
            for path in paths:
                token = "ABC123" if path.endswith("/") else "?u=abc"
                href = f"https://tenant.us1.{domain}{path}{token}"
                with self.subTest(href=href):
                    sig = check(message(href=href))
                    self.assertEqual(sig["tracker_decisions"], ["provider"])
                    self.assertEqual(sig["floor"], "safe")
                    self.assertFalse(sig["hard"])
                    self.assert_rejected(message(href=href, anchor="https://www.paypal.com"), "foreign_anchor")
        for host in ("links.sendgrid.net", "tenant.list-manage.com", "x.mandrillapp.com"):
            sig = check(message(href=f"https://{host}/click", auth="mail.example.com; dmarc=pass"))
            self.assertEqual(sig["floor"], "safe")
            self.assertEqual(sig["tracker_decisions"], ["provider"])

    def test_query_separators_match_html_semantics_without_hiding_targets(self):
        for host in ("t.list-manage.com", "t.list-manage1.com"):
            base = f"https://{host}/track/click?u=abc"
            for sep in ("&amp;", "&"):
                self.assertEqual(check(message(href=base + sep + "id=def"))["floor"], "safe")
                self.assert_rejected(message(href=base + sep + "target=other.org"), "conflicting_target")
            self.assert_rejected(message(href=base + "&#38;id=def"), "incomplete")

    def test_mixed_case_is_never_new_positive_evidence(self):
        href = "https://wrapper.example.net/?url=HTTPS%3A%2F%2Fwww.example.com%2F"
        sig = check(message(href=href, anchor="https://www.example.com", auth=""))
        self.assertIn("link_text_mismatch", sig["signal_codes"])
        self.assertTrue(sig["hard"])

    def test_unrecognized_routes_hosts_and_missing_authorization(self):
        for href in ("https://t.list-manage.com/other?u=test",
                     "https://t.mailchimpapp.net/track/click?u=abc",
                     BREVO.replace("sendibt2.com", "sendibt2.com.evil.org"),
                     BREVO.replace("sendibt2", "sendibt23"), BREVO.replace("/tr/cl/", "/login/"),
                     "https://tenant.list-manage3.com/track/click?u=abc", "https://tracking.unrelated.org/x"):
            self.assert_rejected(message(href=href), "unverified", history_hits=200, sent_to=30,
                                 sender_known_link_domains=[signals.safe_url_hostname(href)])
        for auth in ("", "other.example; dmarc=pass header.from=acme-news.org",
                     "mail.example.com; dmarc=pass", "mail.example.com; dmarc=pass header.from=other.org",
                     "mail.example.com; dmarc=fail header.from=acme-news.org"):
            self.assert_rejected(message(auth=auth), "auth")
        msg = message()
        msg.replace_header("From", "news@acme-news.org, second@acme-news.org")
        self.assert_rejected(msg, "auth")
        duplicate = message()
        duplicate.set_raw("From", "second@acme-news.org")
        self.assert_rejected(duplicate, "auth")
        msg = message()
        msg["Authentication-Results"] = "mail.example.com; dmarc=pass header.from=acme-news.org"
        self.assert_rejected(msg, "auth")

    def test_sender_anchor_and_brand_are_independent_requirements(self):
        self.assert_rejected(message(display="PayPal"), "brand_claim")
        self.assert_rejected(message(subject="EDEKA billing"), "brand_claim")
        self.assert_rejected(message("sendibt2.com"), "foreign_anchor")
        self.assert_rejected(message("gmail.com", anchor="https://gmail.com"), "ambiguous_sender")
        self.assert_rejected(message("one.github.io", anchor="https://two.github.io"), "foreign_anchor")
        self.assert_rejected(message("paypa1.com", anchor="https://paypa1.com"), "ambiguous_sender")
        self.assert_rejected(message(anchor="https://www.acme-news.org.evil.org"), "foreign_anchor")

    def test_conflicting_targets_and_incomplete_inspection(self):
        for suffix in ("?next=https%253A%252F%252Fevil.org", "?target=%2F%2Fevil.org",
                       "?url=evil.org", "?x=HTTPS%3A%2F%2Fevil.org"):
            self.assert_rejected(message(href=BREVO + suffix), "conflicting_target")
        self.assert_rejected(message(href=BREVO + "?a=https://acme-news.org/&b=HTTPS://evil.org/"),
                             "conflicting_target")
        self.assert_rejected(message(extra=f'<a href="{BREVO}">https://paypal.com</a>'), "incomplete")
        self.assert_rejected(message(extra='<a href=https://unknown.org>open</a>'), "incomplete")
        self.assert_rejected(message(extra='<a href="https://extra.org">open</a>'), "incomplete", max_links=1)
        self.assert_rejected(message(), "incomplete", virustotal=[{"host": "extra.org", "status": "timeout"}])
        self.assert_rejected(message(), "incomplete", payment={"attachment_coverage": [{"status": "timeout"}]})

    def test_threat_evidence_or_shortener_blocks_exception(self):
        for options in (
            {"virustotal": [{"host": "news.r.af.d.sendibt2.com", "status": "ok", "suspicious": 1}]},
            {"public_intel": {"openphish_hosts": [{"host": "news.r.af.d.sendibt2.com", "multi_tenant": True}]}},
            {"hidden_content": {"prompt_injection": True}},
            {"attachment_findings": {"active_content": [{"kind": "pdf"}]}},
            {"payment": {"changed": True, "explanation": "new beneficiary"}},
        ):
            self.assert_rejected(message(), "threat", **options)
        self.assert_rejected(message(extra='<a href="https://bit.ly/token">open</a>'), "shortener")
        self.assert_rejected(message(href="https://bit.ly/token"), "shortener",
                             trusted_link_hosts={("acme-news.org", "bit.ly")})

    def test_exact_mailbox_approval_does_not_spread(self):
        approved = {("acme-news.org", "tracking.unrelated.org")}
        href = "https://tracking.unrelated.org/token"
        self.assertEqual(check(message(href=href), trusted_link_hosts=approved)["tracker_decisions"],
                         ["approved_host"])
        for url in (href, href.replace("tracking", "other")):
            self.assert_rejected(message(href=url), "unverified", trusted_link_hosts=approved if url != href else ())
        self.assert_rejected(message(href=href + "?url=https://evil.org"), "conflicting_target",
                             trusted_link_hosts=approved)


class SenderComparisons(unittest.TestCase):
    def test_reviewed_pair_and_unverified_organization(self):
        with telemetry.capture() as events:
            sig = check(message("deka.de", display="DekaBank", href=""))
        self.assertIn(("suppressed", "reviewed_pair"), [
            (event["outcome"], event["metrics"]["reason"]) for event in events
            if event["stage"] == "check" and event["metrics"]["name"] == "lookalike_domain"
        ])
        self.assertEqual(sig["collision_decisions"], ["reviewed_pair"])
        self.assertFalse(sig["hard"])
        self.assertEqual(sig["floor"], "safe")
        other = check(message("geekom.de", display="GEEKOM", href=""))
        self.assertIn("lookalike_domain_soft", other["signal_codes"])
        self.assertEqual(other["collision_decisions"], ["unverified"])
        self.assertEqual(other["floor"], "review")
        self.assertFalse(other["hard"])

    def test_exact_from_only_and_no_brand_conflict(self):
        for msg, reason in (
            (message("deka.de", display="EDEKA", href=""), "brand_claim"),
            (message("deka.de", subject="EDEKA", href=""), "brand_claim"),
            (message("deka.de", display="PayPal", href=""), "brand_claim"),
            (message("deka.de", href="", auth=""), "auth"),
            (message("deka.de", href="", auth="mail.example.com; dmarc=pass header.from=other.de"), "auth"),
        ):
            sig = check(msg)
            self.assertEqual(sig["collision_decisions"], [reason])
            self.assertIn("lookalike_domain", sig["signal_codes"])
            self.assertTrue(sig["hard"])
        msg = message("deka.de", href="")
        msg.replace_header("From", "one@deka.de, two@deka.de")
        self.assertEqual(check(msg)["collision_decisions"], ["auth"])
        sub_sig = check(message("mail.deka.de", href=""))
        self.assertIn("lookalike_domain_soft", sub_sig["signal_codes"])
        self.assertEqual(sub_sig["floor"], "review")
        self.assertFalse(sub_sig["hard"])
        # Visual/digit substitution stays hard even with DMARC pass.
        sig_digit = check(message("telek0m.de", href=""))
        self.assertIn("lookalike_domain", sig_digit["signal_codes"])
        self.assertTrue(sig_digit["hard"])
        # Non-visual dist1 with DMARC pass and zero brand claims softens to lookalike_domain_soft (§3.2),
        # while unauthenticated dist1 stays strictly hard.
        for domain in ("deka.net", "edekx.de"):
            sig_soft = check(message(domain, href=""))
            self.assertIn("lookalike_domain_soft", sig_soft["signal_codes"])
            self.assertEqual(sig_soft["floor"], "review")
            self.assertFalse(sig_soft["hard"])
            sig_unauth = check(message(domain, href="", auth=""))
            self.assertIn("lookalike_domain", sig_unauth["signal_codes"])
            self.assertTrue(sig_unauth["hard"])

    def test_other_brand_and_payment_still_fire(self):
        msg = message("deka.de", href="")
        # Non-visual dist1 vs another brand softens on DMARC pass (still flags review and cites zdeka.de),
        # and stays hard when unauthenticated.
        sig = signals.rule_signals(msg, brand_domains={**PACK, "Another": ["zdeka.de"]})
        self.assertIn("lookalike_domain_soft", sig["signal_codes"])
        self.assertEqual(sig["floor"], "review")
        self.assertTrue(any("~ zdeka.de" in hit for hit in sig["hits"]))
        sig_unauth = signals.rule_signals(message("deka.de", href="", auth=""), brand_domains={**PACK, "Another": ["zdeka.de"]})
        self.assertIn("lookalike_domain", sig_unauth["signal_codes"])
        self.assertTrue(sig_unauth["hard"])
        sig = check(msg, payment={"changed": True, "explanation": "new beneficiary"})
        self.assertIn("payment_iban_changed", sig["signal_codes"])
        self.assertEqual(sig["floor"], "review")

    def test_vendor_qr_and_ocr_still_use_original_comparison(self):
        self.assertEqual(signals.lookalike("deka.de", ("edeka.de",), personal_vendor=True), "edeka.de")
        sig = check(message("deka.de", href=""), qr_hosts=["deka.de"],
                    attachment_findings={"ocr_link_hosts": ["deka.de"]},
                    identity_ctx={"personal_vendor_domains": ["edeka.de"]})
        self.assertEqual(sig["qr_hosts_external"], ["deka.de"])
        self.assertIn("deka.de", sig["ocr_lookalike_domains"])
        self.assertIn("personal_domain_lookalike", sig["signal_codes"])
