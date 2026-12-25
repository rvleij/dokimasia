"""Synthetic, offline checks of the reviewed consumer mailbox comparisons."""
from email.headerregistry import Address
from email.message import EmailMessage
from email.mime.application import MIMEApplication
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
import unittest
from unittest.mock import patch

from dokimasia import brand_domains, classify, decision_trace, investigator, investigator_worker, rdap, signals, telemetry

PACK = brand_domains.load_brand_packs(("global", "nl"))
PROTECTED = "postnl.nl"
CURATED = "lookalike_domain"
CURATED_SOFT = "lookalike_domain_soft"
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
        self.assertFalse(sig.get("reviewed_provider_collision"))
        return sig

    def assert_soft_review(self, msg, **options):
        sig = check(msg, **options)
        self.assertEqual(sig["floor"], "review")
        self.assertFalse(sig["hard"])
        self.assertEqual(set(sig["signal_codes"]), {CURATED_SOFT, PERSONAL})
        self.assertTrue(sig.get("reviewed_provider_collision"))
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
        # Real edge stamps that emit dmarc=pass without explicit header.from= pass when DKIM aligns.
        aligned_dkim_no_hfrom = f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass"
        self.assertEqual(check(letter(stamp=aligned_dkim_no_hfrom))["floor"], "safe")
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
        # Own Reply-To matching From exactly is benign and must not trigger a hard warning.
        own_reply = letter()
        own_reply["Reply-To"] = Address(display_name="Example", username="synthetic", domain="posteo.de")
        self.assertEqual(check(own_reply)["floor"], "safe")

    def test_same_authenticated_sender_can_change_course_with_or_without_history(self):
        for history in ({}, {"history_hits": 30, "sent_to": 5}):
            for text in ("See you on Tuesday.", "The meeting is still on."):
                self.assertEqual(check(letter(body=text), **history)["floor"], "safe")
            for text in ("Please send your password.", "Bitte überweise das Geld.",
                         "Stuur uw wachtwoord.", "Please pay the new beneficiary.",
                         "We are PostNL.", "Post-NL klantenservice", "Microsoft support",
                         "Call me on WhatsApp."):
                with self.subTest(text=text):
                    self.assert_warned(letter(body=text), **history)
            # Benign links/bare hostnames without threat cues route to Tier-2 soft review instead of hard suspicious.
            for text in ("Visit https://example.test", "Use www.example.test"):
                with self.subTest(soft_text=text):
                    self.assert_soft_review(letter(body=text), **history)
            changed = self.assert_warned(letter(), payment={"changed": True, "explanation": "new beneficiary"},
                                         **history)
            self.assertIn("payment_iban_changed", changed["signal_codes"])

    def test_numeric_versions_and_abbreviations_vs_domains_and_ip_literals(self):
        msg = letter(
            subject="Posteo v2025.10.8",
            body="I use Posteo. I tried v2025.10.8, d.w.z. een test (z.B. 12345, e.g. Apple laptop).",
        )
        self.assertEqual(check(msg)["floor"], "safe")
        # Bare public hostnames route to Tier-2 soft review (never Tier-1 auto-clear); IP literals stay hard.
        for host in ("posteo.de", "example.org", "v2025.10.8.example.org"):
            self.assert_soft_review(letter(body=f"See {host}"))
        for ip_lit in ("192.0.2.1", "2001:db8::1"):
            self.assert_warned(letter(body=f"See {ip_lit}"))

    def test_everyday_html_reply_quotes_and_pgp_signed_mails_clear_cleanly(self):
        # 1. Ordinary mail-client HTML with DOCTYPE, head/meta/style, div/p attributes, blockquote
        html_body = (
            '<!DOCTYPE html><html><head><meta charset="utf-8">'
            '<style>p { margin: 0; }</style></head>'
            '<body><div style="font-family: sans-serif">'
            '<p class="lead">Hallo, z.B. voor postcode 12345, d.w.z. dinsdag om 10:00.</p>'
            '<p>Ik gebruik een Apple laptop en we kijken later naar Amazon Prime.</p>'
            '<blockquote type="cite">On Tue, Alice &lt;alice@example.org&gt; wrote:<br>Tot dinsdag!</blockquote>'
            '</div></body></html>'
        )
        msg_html = letter(body="Hallo, z.B. voor postcode 12345, d.w.z. dinsdag om 10:00.\n> On Tue, Alice <alice@example.org> wrote:\n> Tot dinsdag!")
        msg_html.add_alternative(html_body, subtype="html")
        sig_html = check(msg_html)
        self.assertEqual(sig_html["floor"], "safe")
        self.assertFalse(sig_html["hard"])
        self.assertEqual(sig_html["collision_decisions"], ["reviewed_pair"])

        # 2. PGP-signed multipart/signed mail with detached signature.asc (parsed as EmailMessage via policy.default)
        pgp_raw = MIMEMultipart("signed", protocol="application/pgp-signature")
        pgp_raw["From"] = "Example <synthetic@posteo.de>"
        pgp_raw["Subject"] = "Meeting notes"
        pgp_raw["Authentication-Results"] = f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass"
        pgp_raw["Reply-To"] = "Example <synthetic@posteo.de>"
        pgp_raw.attach(MIMEText("Zie je dinsdag, z.B. rond 14:00 bij postcode 10115.", "plain", "utf-8"))
        sig_part = MIMEApplication(b"-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n", _subtype="pgp-signature")
        sig_part.add_header("Content-Disposition", "attachment", filename="signature.asc")
        pgp_raw.attach(sig_part)
        from dokimasia import features as _features
        sig_pgp = check(_features.parse_message(pgp_raw.as_bytes()))
        self.assertEqual(sig_pgp["floor"], "safe")
        self.assertFalse(sig_pgp["hard"])
        self.assertEqual(sig_pgp["collision_decisions"], ["reviewed_pair"])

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
        # Long clean text or benign attachment without threat signals routes to Tier-2 soft review.
        self.assert_soft_review(letter(body="x" * 6500))
        msg_att = letter()
        msg_att.add_attachment(b"synthetic", maintype="application", subtype="octet-stream")
        self.assert_soft_review(msg_att)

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

    def test_end_to_end_stage2_investigator_clearance_with_de_rdap_unavailable_and_paired_pivots(self):
        from dokimasia import policy as _policy

        # Benign posteo.de mail with a benign link -> Tier-2 soft review (hard=False, reviewed_provider_collision=True)
        benign_link_msg = letter(
            body="Hallo, hier is de agenda voor dinsdag: https://example.org/agenda",
            stamp=f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass",
        )
        sig = self.assert_soft_review(benign_link_msg)
        v_safe = classify.Verdict(verdict="safe", confidence=0.93, category="correspondence")

        # Verify reviewed_provider_collision survives investigator_worker job payload serialization.
        payload = investigator_worker.build_job_payload(
            facts=sig["facts"],
            auth=sig["auth"],
            signals=sig,
            verdict=v_safe,
            decision=_policy.decide(v_safe, sig),
            links=[{"href": "https://example.org/agenda", "host": "example.org", "anchor": ""}],
            payment={},
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
        )
        self.assertTrue(payload["signals"].get("reviewed_provider_collision"))

        # .de RDAP is unsupported in IANA bootstrap (never not_found).
        rdap_de = rdap.fetch_domain_age("posteo.de")
        self.assertEqual(rdap_de["status"], "unavailable")
        self.assertEqual(rdap_de["reason"], "unsupported_tld")

        tool_ev = {
            "tool_outcomes": [
                {"tool": "get_sender_history", "status": "observed", "items": 2, "complete": True},
                {"tool": "get_passive_domain_intel", "status": "observed", "items": 1, "complete": True},
            ],
            "domain_intel": {
                "posteo.de": {
                    "domain": "posteo.de",
                    "shared_platform": True,
                    "rdap_young": False,
                    "ct_young": False,
                    "rdap": rdap_de,
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"ct_status": "ok", "ct_age_days": 3000, "ct_young": False},
                    "vt": {},
                }
            },
        }
        inv_safe = {"verdict": "safe", "confidence": 0.94, "pivot_detected": False}

        # 1. Known exact-sender two-way posteo.de contact -> Stage-2 clears end-to-end.
        res_known = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v_safe,
            signals=payload["signals"],
            payment={},
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result=inv_safe,
            tool_evidence=tool_ev,
        )
        self.assertEqual(res_known["outcome"], "soft_clear")
        self.assertEqual(res_known["target_level"], 0)

        # 2. Cold benign posteo.de contact with grounded Stage-2 safe -> Stage-2 clears end-to-end.
        res_cold = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v_safe,
            signals=payload["signals"],
            payment={},
            relation={"in_n": 0, "out_n": 0, "in_junk": 0},
            inv_result=inv_safe,
            tool_evidence=tool_ev,
        )
        self.assertEqual(res_cold["outcome"], "soft_clear")
        self.assertEqual(res_cold["target_level"], 0)

        # 3. Paired malicious pivots from exact same posteo.de sender -> MUST stay blocked!
        # 3a. Investigator detects conversation pivot even with prior two-way history.
        res_pivot = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v_safe,
            signals=payload["signals"],
            payment={},
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result={"verdict": "safe", "confidence": 0.94, "pivot_detected": True},
            tool_evidence=tool_ev,
        )
        self.assertEqual(res_pivot["outcome"], "keep_human")

        # 3b. Credential or payment ask pivot -> blocked by identity_guard.
        for ask_key in ("credentials", "payment"):
            res_ask = investigator.verify_evidence_contract(
                phase1_level=1,
                phase1_verdict="review",
                verdict_obj=classify.Verdict(verdict="safe", confidence=0.93, asks_for={ask_key: True}),
                signals=payload["signals"],
                payment={},
                relation={"in_n": 4, "out_n": 2, "in_junk": 0},
                inv_result=inv_safe,
                tool_evidence=tool_ev,
            )
            self.assertEqual(res_ask["outcome"], "keep_human")
            self.assertIn("impersonation_guard_blocked", res_ask["blocked_reasons"])

        # 3c. New unanchored IBAN pivot -> blocked by identity_guard.
        res_iban = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v_safe,
            signals=payload["signals"],
            payment={"accounts": [{"iban": "NL99TEST1000000009"}], "anchors": [], "anchor_status": "missing"},
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result=inv_safe,
            tool_evidence=tool_ev,
        )
        self.assertEqual(res_iban["outcome"], "keep_human")
        self.assertIn("unanchored_iban", res_iban["blocked_reasons"])

        # 4. Non-reviewed shared/freemail lookalikes and forged flags MUST remain blocked by identity_domain_shared!
        for bad_domain, extra in (
            ("gmail.com", {"reviewed_provider_collision": False}),
            ("gmail.com", {"reviewed_provider_collision": True}),  # forged flag on non-reviewed provider
            ("posteo.org", {"reviewed_provider_collision": True}),
            ("poste0.de", {"reviewed_provider_collision": True}),
            ("sub.posteo.de", {"reviewed_provider_collision": True}),
            ("posteo.de", {"reviewed_provider_collision": False}),  # non-reviewed collision on posteo.de
        ):
            with self.subTest(bad_domain=bad_domain, extra=extra):
                bad_sig = {
                    **payload["signals"],
                    **extra,
                    "facts": {
                        **payload["signals"]["facts"],
                        "from_domain": bad_domain,
                        "registrable_domain": bad_domain.removeprefix("sub."),
                        "freemail": bad_domain == "gmail.com",
                    },
                }
                res_bad = investigator.verify_evidence_contract(
                    phase1_level=1,
                    phase1_verdict="review",
                    verdict_obj=v_safe,
                    signals=bad_sig,
                    payment={},
                    relation={"in_n": 4, "out_n": 2, "in_junk": 0},
                    inv_result=inv_safe,
                    tool_evidence=tool_ev,
                )
                self.assertEqual(res_bad["outcome"], "keep_human")
                if bad_domain in ("gmail.com", "sub.posteo.de", "posteo.de"):
                    self.assertIn("identity_domain_shared", res_bad["blocked_reasons"])
                else:
                    self.assertIn("lookalike_unproven_domain", res_bad["blocked_reasons"])

        # 5. personal_display_impersonation on posteo.de is NEVER exempted from identity_domain_shared.
        imp_sig = {
            **payload["signals"],
            "signal_codes": ["personal_display_impersonation"],
            "reviewed_provider_collision": True,
        }
        res_imp = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            verdict_obj=v_safe,
            signals=imp_sig,
            payment={},
            relation={"in_n": 4, "out_n": 2, "in_junk": 0},
            inv_result=inv_safe,
            tool_evidence=tool_ev,
        )
        self.assertEqual(res_imp["outcome"], "keep_human")
        self.assertIn("identity_domain_shared", res_imp["blocked_reasons"])

    def test_html_url_css_reply_to_bare_host_and_multipart_signed_hardening(self):
        from dokimasia import features as _features

        # 1. HTML href/src with collided brand, IP literal, mailto:, tel:, control-char javascript: -> MUST stay hard!
        for html_payload in (
            '<p><a href="https://postnl-pakket.example.org/track">hier</a></p>',
            '<p><a href="http://192.0.2.1/steal">hier</a></p>',
            '<p><a href="mailto:attacker@evil.example">hier</a></p>',
            '<p><a href="tel:+31612345678">hier</a></p>',
            '<p><a href="java&#x09;script:alert(1)">hier</a></p>',
            '<p><img src="data:text/html,evil">Hallo</p>',
            '<style>@import url(https://evil.example/a.css);</style><p>Hallo dinsdag!</p>',
        ):
            with self.subTest(html_payload=html_payload):
                self.assert_warned(letter(body=html_payload, subtype="html"))

        # Inline CSS url(...) remote tracking pixel must never auto-clear to Tier-1 safe.
        css_px = '<div style="background-image:url(https://evil.example/px.png)">Hallo dinsdag!</div>'
        self.assert_soft_review(letter(body=css_px, subtype="html"))

        # 2. Sentence-ending bare public hostnames and punycode TLDs must never auto-clear to Tier-1 safe.
        for body in ("See evil-phishing.org.", "See example.xn--fiqs8s"):
            with self.subTest(bare_host_body=body):
                self.assert_soft_review(letter(body=body))

        # 3. Reply-To display-name brand spoofing and malformed multi-address Reply-To -> MUST stay hard!
        for raw_reply in (
            'PostNL Klantenservice <synthetic@posteo.de>',
            'Microsoft <synthetic@posteo.de>',
            '"PostNL" <>, synthetic@posteo.de',
        ):
            with self.subTest(raw_reply=raw_reply):
                msg = letter()
                msg["Reply-To"] = raw_reply
                self.assert_warned(msg)

        # 4. Malformed 3-part multipart/signed or non-signature filename in signature part -> MUST stay hard!
        bad_pgp = MIMEMultipart("signed", protocol="application/pgp-signature")
        bad_pgp["From"] = "Example <synthetic@posteo.de>"
        bad_pgp["Subject"] = "Notes"
        bad_pgp["Authentication-Results"] = f"{EDGE}; dmarc=pass header.from=posteo.de"
        bad_pgp.attach(MIMEText("Hallo dinsdag.", "plain", "utf-8"))
        sig_part = MIMEApplication(b"sig", _subtype="pgp-signature")
        sig_part.add_header("Content-Disposition", "attachment", filename="signature.asc")
        bad_pgp.attach(sig_part)
        extra_part = MIMEApplication(b"payload", _subtype="pgp-signature")
        extra_part.add_header("Content-Disposition", "attachment", filename="payload.pdf")
        bad_pgp.attach(extra_part)
        self.assert_warned(_features.parse_message(bad_pgp.as_bytes()))

        bad_sig_name = MIMEMultipart("signed", protocol="application/pgp-signature")
        bad_sig_name["From"] = "Example <synthetic@posteo.de>"
        bad_sig_name["Subject"] = "Notes"
        bad_sig_name["Authentication-Results"] = f"{EDGE}; dmarc=pass header.from=posteo.de"
        bad_sig_name.attach(MIMEText("Hallo dinsdag.", "plain", "utf-8"))
        bad_sig_part = MIMEApplication(b"payload", _subtype="pgp-signature")
        bad_sig_part.add_header("Content-Disposition", "attachment", filename="payload.pdf")
        bad_sig_name.attach(bad_sig_part)
        self.assert_warned(_features.parse_message(bad_sig_name.as_bytes()))

        # 5. Human-blocked sender never clears or receives reviewed_provider_collision=True.
        self.assert_warned(
            letter(),
            relation={"kind": "geblokkeerd", "kind_source": "human", "in_n": 1, "out_n": 0, "in_junk": 0},
        )


