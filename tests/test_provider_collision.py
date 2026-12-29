"""Synthetic, offline checks of the §3.1 general shared consumer mailbox provider rule.

Authenticated mail from an exact known shared consumer mailbox provider (e.g. `posteo.de`,
`posteo.net`, `mailbox.org`, `gmail.com`) stops firing domain-typosquat rules
(`lookalike_domain` and `personal_domain_lookalike`), while ALL impersonation, content,
brand_mismatch, personal_display_impersonation, auth, link, attachment, payment, and AI
checks remain 100% active. Typosquats of providers (`posteo.org`, `poste0.de`, `postn1.nl`),
subdomains (`mail.posteo.de`), unauthenticated mail, and multi-From headers stay strictly hard.
"""
from email.headerregistry import Address
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import unittest
from unittest.mock import patch

from dokimasia import brand_domains, classify, features, investigator, rdap, signals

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


def check(msg, *, brands=PACK, vendors=(PROTECTED,), **options):
    return signals.rule_signals(msg, authserv=EDGE, brand_domains=brands,
                                identity_ctx={"personal_vendor_domains": vendors}, **options)


class ConsumerProviderComparisons(unittest.TestCase):
    def assert_warned_lookalike(self, msg, **options):
        sig = check(msg, **options)
        self.assertEqual(sig["floor"], "suspicious")
        self.assertTrue(sig["hard"])
        self.assertTrue({CURATED, PERSONAL}.issubset(sig["signal_codes"]))
        return sig

    def test_authenticated_shared_providers_stop_firing_domain_typosquats(self):
        for domain in ("posteo.de", "posteo.net"):
            for brands, vendors in ((PACK, ()), ({}, (PROTECTED,)), (PACK, (PROTECTED,))):
                msg = letter(domain)
                with self.subTest(domain=domain, has_brands=bool(brands), has_vendors=bool(vendors)):
                    result = check(msg, brands=brands, vendors=vendors)
                    self.assertEqual(result["floor"], "safe")
                    self.assertFalse(result["hard"])
                    self.assertNotIn(CURATED, result["signal_codes"])
                    self.assertNotIn(PERSONAL, result["signal_codes"])

    def test_typosquats_subdomains_and_non_shared_domains_stay_hard(self):
        for domain in ("mail.posteo.de", "posteo.org", "poste0.de", "postn1.nl"):
            with self.subTest(domain=domain):
                self.assert_warned_lookalike(letter(domain))
        with patch.object(features, "SHARED_MAILBOX_DOMAINS", frozenset()):
            self.assert_warned_lookalike(letter())
        self.assertEqual(signals.lookalike("posteo.de", (PROTECTED,), personal_vendor=True), PROTECTED)
        self.assertFalse(signals.same_vt_brand("posteo.de", PROTECTED, PACK))

    def test_authentication_and_identity_ambiguity_stay_hard(self):
        for stamp in ("", "foreign.example; dmarc=pass header.from=posteo.de", f"{EDGE}; dmarc=pass",
                      f"{EDGE}; dmarc=pass header.from=example.net", f"{EDGE}; dmarc=fail header.from=posteo.de",
                      f"{EDGE}; dkim=fail; dmarc=pass header.from=posteo.de"):
            with self.subTest(stamp=stamp):
                self.assert_warned_lookalike(letter(stamp=stamp))
        # Real edge stamps that emit dmarc=pass without explicit header.from= pass when DKIM aligns.
        aligned_dkim_no_hfrom = f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass"
        self.assertEqual(check(letter(stamp=aligned_dkim_no_hfrom))["floor"], "safe")
        # Duplicate From or Authentication-Results headers fail closed to hard lookalike.
        for field in ("From", "Authentication-Results"):
            msg = letter()
            msg.set_raw(field, str(msg[field]))
            self.assert_warned_lookalike(msg)
        # Multi-address From fails closed to hard lookalike.
        msg = letter()
        msg.replace_header("From", (msg["From"].addresses[0], Address(username="second", domain="posteo.de")))
        self.assert_warned_lookalike(msg)

    def test_everyday_html_attachments_links_and_pgp_clear_cleanly(self):
        # Routine HTML with reply quotes, links, long body, CSV attachment, and PGP signature all clear cleanly.
        html_body = (
            '<!DOCTYPE html><html><head><meta charset="utf-8">'
            '<style>p { margin: 0; }</style></head>'
            '<body><div style="font-family: sans-serif">'
            '<p class="lead">Hallo, z.B. voor postcode 12345, d.w.z. dinsdag om 10:00.</p>'
            '<p>Visit <a href="https://example.org/agenda">agenda</a>.</p>'
            '<blockquote type="cite">On Tue, Alice &lt;alice@example.org&gt; wrote:<br>Tot dinsdag!</blockquote>'
            '</div></body></html>'
        )
        msg_html = letter(body="Hallo, agenda https://example.org/agenda")
        msg_html.add_alternative(html_body, subtype="html")
        sig_html = check(msg_html)
        self.assertEqual(sig_html["floor"], "safe")
        self.assertFalse(sig_html["hard"])

        # Long body + CSV attachment clear without false typosquat warnings.
        msg_att = letter(body="x" * 6500)
        msg_att.add_attachment(b"id,val\n1,ok\n", maintype="text", subtype="csv", filename="report.csv")
        sig_att = check(msg_att)
        self.assertEqual(sig_att["floor"], "safe")
        self.assertFalse(sig_att["hard"])

        # PGP-signed multipart/signed mail clears cleanly.
        pgp_raw = MIMEMultipart("signed", protocol="application/pgp-signature")
        pgp_raw["From"] = "Example <synthetic@posteo.de>"
        pgp_raw["Subject"] = "Meeting notes"
        pgp_raw["Authentication-Results"] = f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass"
        pgp_raw.attach(MIMEText("Zie je dinsdag.", "plain", "utf-8"))
        sig_part = MIMEApplication(b"-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n", _subtype="pgp-signature")
        sig_part.add_header("Content-Disposition", "attachment", filename="signature.asc")
        pgp_raw.attach(sig_part)
        sig_pgp = check(features.parse_message(pgp_raw.as_bytes()))
        self.assertEqual(sig_pgp["floor"], "safe")
        self.assertFalse(sig_pgp["hard"])

    def test_impersonation_and_independent_threats_remain_fully_active(self):
        # Display-name brand impersonation on posteo.de ALWAYS fires brand_mismatch (§3.1 Step 1).
        sig_imp = check(letter(display="PostNL support"))
        self.assertIn("brand_mismatch", sig_imp["signal_codes"])
        self.assertEqual(sig_imp["floor"], "review")

        # Payment IBAN change stays raised (non-lowerable payment floor).
        sig_pay = check(letter(), payment={"changed": True, "explanation": "new beneficiary"})
        self.assertIn("payment_iban_changed", sig_pay["signal_codes"])
        self.assertEqual(sig_pay["floor"], "review")

        # Prompt injection stays hard.
        sig_pi = check(letter(), hidden_content={"prompt_injection": True})
        self.assertIn("prompt_injection_suspected", sig_pi["signal_codes"])
        self.assertTrue(sig_pi["hard"])

        # Bare OpenPhish host raises review; exact malicious URL raises hard phishing floor.
        sig_op = check(letter(), public_intel={"openphish_hosts": [{"host": "example.test"}]})
        self.assertIn("openphish_host", sig_op["signal_codes"])
        self.assertEqual(sig_op["floor"], "review")
        sig_op_exact = check(
            letter(),
            public_intel={"exact_url_matches": [{"feed": "openphish_host", "host": "example.test"}]},
        )
        self.assertIn("public_intel_url_exact", sig_op_exact["signal_codes"])
        self.assertEqual(sig_op_exact["floor"], "phishing")
        self.assertTrue(sig_op_exact["hard"])

        # Thread pivot stays active.
        sig_piv = check(letter(), thread_pivot={"participant_shift": True})
        self.assertIn("thread_participant_shift", sig_piv["signal_codes"])
        self.assertEqual(sig_piv["floor"], "review")

        # personal_display_impersonation on posteo.de is NEVER exempted from identity_domain_shared in Stage 2.
        rdap_de = rdap.fetch_domain_age("posteo.de")
        self.assertEqual((rdap_de["status"], rdap_de["reason"]), ("unavailable", "shared_platform_host"))
        v_safe = classify.Verdict(verdict="safe", confidence=0.93, category="correspondence")
        inv_safe = {"verdict": "safe", "confidence": 0.94, "pivot_detected": False}
        tool_ev = {
            "tool_outcomes": [{"tool": "get_sender_history", "status": "observed", "items": 2, "complete": True}],
            "domain_intel": {
                "posteo.de": {
                    "domain": "posteo.de", "shared_platform": True, "rdap_young": False, "ct_young": False,
                    "rdap": rdap_de,
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"ct_status": "ok", "ct_age_days": 3000, "ct_young": False},
                    "vt": {},
                },
            },
        }
        imp_sig = {
            "floor": "review", "hard": False, "hard_hits": [],
            "signal_codes": ["personal_display_impersonation"],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass", "stamped": True},
            "facts": {"from_domain": "posteo.de", "registrable_domain": "posteo.de", "freemail": False},
        }
        res_imp = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", verdict_obj=v_safe, signals=imp_sig,
            payment={}, relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result=inv_safe, tool_evidence=tool_ev,
        )
        self.assertEqual(res_imp["outcome"], "keep_human")
        self.assertIn("identity_domain_shared", res_imp["blocked_reasons"])
