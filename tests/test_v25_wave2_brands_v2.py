"""v2026.12.25 Wave 2: Brand Packs v2, capability separation, risk tiers, exact-SLD policy, and PG17 RLS approvals."""
from __future__ import annotations

from contextlib import closing
from email.message import EmailMessage
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

import psycopg2

from dokimasia import (
    brand_candidates,
    brand_domains,
    classify,
    decision_notices,
    detection_packs,
    escalation,
    features,
    matrix_send,
    migrate,
    portal_pages,
    portal_read,
    service_env,
    signals,
    taxonomy,
)
from dokimasia.store import Store, migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture, db, test_db_name


def _msg(
    from_hdr: str,
    *,
    subject: str = "Monthly update",
    body: str = "Hello, here is your update.",
    html: str | None = None,
    auth: str | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "user@mailbox.test"
    msg["Subject"] = subject
    if auth:
        msg["Authentication-Results"] = auth
    msg.set_content(body)
    if html is not None:
        msg.add_alternative(html, subtype="html")
    return msg


class Wave2BrandPacksV2UnitTests(unittest.TestCase):
    def test_2_1_validator_rejects_invalid_schema_shared_domains_subdomains_and_custom_tlds(self):
        base_entry = {
            "name": "AcmePay",
            "aliases": [],
            "tier": "high",
            "category": "finance",
            "match_mode": "case_insensitive",
            "domains": ["acmepay.example"],
            "shared_service_domains": [],
            "shortener_domains": [],
            "brand_tlds": [],
        }

        def _pack(*entries, **top):
            p = {
                "pack_version": 2,
                "pack_type": "brands",
                "name": "custom_test",
                "description": "Synthetic custom pack",
                "brands": list(entries),
            }
            p.update(top)
            return p

        # Valid custom v2 pack passes with allow_brand_tlds=False.
        ok = detection_packs.validate_brand_pack(_pack(base_entry), allow_brand_tlds=False)
        self.assertEqual(len(ok["brands"]), 1)

        bad_cases = [
            ("unknown_category", _pack({**base_entry, "category": "commerce_cloud"})),
            ("subdomain_in_domains", _pack({**base_entry, "domains": ["aws.amazon.com"]})),
            ("shared_google_in_domains", _pack({**base_entry, "domains": ["google.com"]})),
            ("shared_microsoft_in_domains", _pack({**base_entry, "domains": ["microsoft.com"]})),
            ("shared_stripe_in_domains", _pack({**base_entry, "domains": ["stripe.com"]})),
            ("shared_ziggo_in_domains", _pack({**base_entry, "domains": ["ziggo.nl"]})),
            ("saas_dropbox_in_domains", _pack({**base_entry, "domains": ["dropbox.com"]})),
            ("shortener_in_domains", _pack({**base_entry, "domains": ["c.gle"]})),
            ("shortener_in_shared", _pack({**base_entry, "domains": [], "shared_service_domains": ["g.co"]})),
            ("custom_brand_tld", _pack({**base_entry, "brand_tlds": [".amazon"]})),
            ("only_shorteners_no_identity", _pack({**base_entry, "domains": [], "shortener_domains": ["amzn.to"]})),
            ("duplicate_casefold_brand", _pack(base_entry, {**base_entry, "name": "acmepay", "domains": ["acmepay2.example"]})),
            ("domain_ownership_conflict", _pack(base_entry, {**base_entry, "name": "OtherBrand", "domains": ["acmepay.example"]})),
            ("secret_key_rejected", _pack(base_entry, api_key="secret")),
            ("unknown_tier", _pack({**base_entry, "tier": "extreme"})),
            ("unknown_match_mode", _pack({**base_entry, "match_mode": "regex"})),
        ]
        for label, bad_pack in bad_cases:
            with self.subTest(case=label):
                with self.assertRaises(ValueError):
                    detection_packs.validate_brand_pack(bad_pack, allow_brand_tlds=False)

        # Even with allow_brand_tlds=True, generic TLDs like .com or .nl are strictly forbidden.
        for bad_tld in (".com", ".nl", ".org", ".evil"):
            with self.subTest(bad_tld=bad_tld):
                with self.assertRaises(ValueError):
                    detection_packs.validate_brand_pack(
                        _pack({**base_entry, "brand_tlds": [bad_tld]}),
                        allow_brand_tlds=True,
                    )

        # CLI validator checks built-in v2 brand packs and reports totals.
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "validate_detection_packs.py"), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stderr or res.stdout)
        summary = json.loads(res.stdout)
        self.assertTrue(summary["ok"])
        self.assertGreaterEqual(summary["total_brands"], 90)
        self.assertEqual({p["name"] for p in summary["brand_packs"]}, {"global", "nl", "de", "fr"})

    def test_2_2_capability_separation_shared_shortener_and_exclusive_trust(self):
        reg = brand_domains.load_brand_registry(("global", "nl"))
        de_reg = brand_domains.load_brand_registry(("global", "de"))

        # Shared service domains satisfy authenticated brand_mismatch & brand_dmarc_fail recognition...
        for disp, addr, dom in (
            ("Google", "no-reply@accounts.google.com", "google.com"),
            ("Microsoft", "no-reply@accountprotection.microsoft.com", "microsoft.com"),
            ("Stripe", "receipts@stripe.com", "stripe.com"),
            ("Ziggo", "noreply@ziggo.nl", "ziggo.nl"),
            ("DocuSign", "dse@docusign.net", "docusign.net"),
            ("Dropbox", "no-reply@dropbox.com", "dropbox.com"),
        ):
            with self.subTest(brand_auth=disp):
                ok_msg = _msg(
                    f"{disp} <{addr}>",
                    auth=f"mx.mailbox.test; dkim=pass header.d={dom}; dmarc=pass header.from={dom}",
                )
                sig_ok = signals.rule_signals(ok_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertNotIn("brand_mismatch", sig_ok["signal_codes"])
                self.assertNotIn("brand_dmarc_fail", sig_ok["signal_codes"])

                fail_msg = _msg(
                    f"{disp} <{addr}>",
                    auth=f"mx.mailbox.test; spf=fail; dkim=fail; dmarc=fail header.from={dom}",
                )
                sig_fail = signals.rule_signals(fail_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertIn("brand_dmarc_fail", sig_fail["signal_codes"])
                self.assertEqual(sig_fail["floor"], "suspicious")

        # ...while freemail spoofing those brands or Meta aliases STILL fires brand_mismatch!
        for disp, addr in (
            ("Google Support", "scam@gmail.com"),
            ("Microsoft Security", "scam@outlook.com"),
            ("Facebook Security", "alerts@evil-phish.example"),
            ("WhatsApp Support", "help@evil-phish.example"),
            ("Amex Billing", "billing@evil-phish.example"),
        ):
            with self.subTest(spoof=disp):
                spoof_msg = _msg(f"{disp} <{addr}>")
                sig = signals.rule_signals(spoof_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertIn("brand_mismatch", sig["signal_codes"])

        # ...and shared_service_domains / shortener_domains / multi-tenant SaaS NEVER grant
        # exclusive same_vt_brand VT suppression or link_summary same-brand trust!
        for sender, host in (
            ("google.com", "c.gle"),
            ("google.com", "g.co"),
            ("google.com", "play.google.com"),
            ("stripe.com", "stripe.com"),
            ("microsoft.com", "forms.cloud.microsoft"),
            ("mail.microsoft", "forms.cloud.microsoft"),
            ("ziggo.nl", "ziggo.nl"),
            ("amazon.com", "amzn.to"),
            ("amazon.com", "evil.s3.amazonaws.com"),
        ):
            with self.subTest(no_vt_suppress=(sender, host)):
                self.assertFalse(signals.same_vt_brand(sender, host, reg))

        # Exclusive verified brand domains STILL grant same_vt_brand suppression.
        self.assertTrue(signals.same_vt_brand("welcome.americanexpress.com", "go.amex", reg))
        self.assertTrue(signals.same_vt_brand("amazon.com", "registrar.amazon", reg))
        self.assertTrue(signals.same_vt_brand("dhl.com", "dhlpaket.de", reg))

        # Shorteners are excluded from lookalike protected_domains.
        for short in ("c.gle", "g.co", "goo.gl", "amzn.to"):
            self.assertNotIn(short, reg.protected_domains)
            self.assertIn(short, reg.shortener_domains)

        # features.summarize_link_roles() does NOT fall back to global VERIFIED when active registry is provided:
        # On a DE-only worker, PostNL (NL-only) does not get cross-domain same_brand suppression, and
        # Google (shared_service) -> c.gle / docs.google.com is never counted as same_sender_or_brand.
        ls_de_postnl = features.summarize_link_roles(
            [{"href": "https://postnl.be/track", "anchor": "Track"}],
            from_domain="postnl.nl",
            ownership_sets=de_reg,
        )
        self.assertEqual(ls_de_postnl["same_sender_or_brand"], 0)
        self.assertEqual(ls_de_postnl["external_content_links"], 1)

        ls_nl_postnl = features.summarize_link_roles(
            [{"href": "https://postnl.be/track", "anchor": "Track"}],
            from_domain="postnl.nl",
            ownership_sets=reg,
        )
        self.assertEqual(ls_nl_postnl["same_sender_or_brand"], 1)

        ls_google_short = features.summarize_link_roles(
            [{"href": "https://c.gle/abc", "anchor": "Open"}],
            from_domain="accounts.google.com",
            ownership_sets=reg,
        )
        self.assertEqual(ls_google_short["same_sender_or_brand"], 0)

    def test_2_2_amazon_web_services_aws_domain_and_spoof_resistance(self):
        reg = brand_domains.load_brand_registry(("global",))

        # Authenticated mail from Amazon Web Services on aws.com (or subdomain) does not trigger brand_mismatch.
        for addr, dom in (
            ("billing@aws.com", "aws.com"),
            ("no-reply@billing.aws.com", "billing.aws.com"),
        ):
            with self.subTest(legit=addr):
                ok_msg = _msg(
                    f"Amazon Web Services <{addr}>",
                    subject="Your monthly statement is available",
                    auth=f"mx.mailbox.test; spf=pass; dkim=pass header.d={dom}; dmarc=pass header.from={dom}",
                )
                sig_ok = signals.rule_signals(ok_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertNotIn("brand_mismatch", sig_ok["signal_codes"])
                self.assertNotIn("brand_dmarc_fail", sig_ok["signal_codes"])

        # DMARC failure on aws.com still triggers brand_dmarc_fail at suspicious floor.
        fail_msg = _msg(
            "Amazon Web Services <billing@aws.com>",
            auth="mx.mailbox.test; spf=fail; dkim=fail; dmarc=fail header.from=aws.com",
        )
        sig_fail = signals.rule_signals(fail_msg, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertIn("brand_dmarc_fail", sig_fail["signal_codes"])
        self.assertEqual(sig_fail["floor"], "suspicious")

        # Lookalike, freemail, and unowned domains claiming Amazon Web Services still trigger brand_mismatch.
        for spoof_addr in (
            "billing@aws-billing-check.example",
            "aws-billing@gmail.com",
            "support@unowned-cloud.example",
        ):
            with self.subTest(spoof=spoof_addr):
                spoof_msg = _msg(
                    f"Amazon Web Services <{spoof_addr}>",
                    auth="mx.mailbox.test; dkim=pass; dmarc=pass",
                )
                sig_spoof = signals.rule_signals(spoof_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertIn("brand_mismatch", sig_spoof["signal_codes"])

        # aws.com is an exclusive Amazon domain, while amazonaws.com remains a shared service domain.
        amazon = reg.get("Amazon")
        self.assertIsNotNone(amazon)
        self.assertIn("aws.com", amazon.exclusive_domains)
        self.assertFalse(reg.is_shared_service_domain("aws.com"))
        self.assertEqual(reg.owners("aws.com", exclusive=True), {"amazon"})
        self.assertTrue(reg.is_shared_service_domain("amazonaws.com"))
        self.assertIn("amazonaws.com", amazon.shared_service_domains)
        self.assertEqual(reg.owners("amazonaws.com", exclusive=True), set())
        self.assertTrue(signals.same_vt_brand("billing.aws.com", "amazon.com", reg))
        self.assertFalse(signals.same_vt_brand("aws.com", "evil.s3.amazonaws.com", reg))

        # Shared infrastructure (amazonaws.com) never grants exclusive link trust.
        ls_aws_console = features.summarize_link_roles(
            [{"href": "https://console.aws.amazon.com/billing/home", "anchor": "Billing Console"}],
            from_domain="billing.aws.com",
            ownership_sets=reg,
        )
        self.assertEqual(ls_aws_console["same_sender_or_brand"], 1)
        ls_s3_shared = features.summarize_link_roles(
            [{"href": "https://evil.s3.amazonaws.com/invoice", "anchor": "Invoice"}],
            from_domain="billing.aws.com",
            ownership_sets=reg,
        )
        self.assertEqual(ls_s3_shared["same_sender_or_brand"], 0)
        self.assertEqual(ls_s3_shared["user_hosted_saas_links"], 1)

    def test_2_2_aws_passive_invoice_full_pipeline_clears_without_3b_and_shared_infra_stays_isolated(self):
        from dokimasia import bills, investigator
        reg = brand_domains.load_brand_registry(("global",))
        raw_msg = _msg(
            "Amazon Web Services <billing@aws.com>",
            subject="Amazon Web Services Billing Statement Available",
            body=(
                "Your AWS billing statement for December is ready.\n"
                "Amount: USD 42.10 (automatically charged to your card on file).\n"
                "Invoice: AWS-2026-1201\n"
                "View statement: https://console.aws.amazon.com/billing/home\n"
            ),
            auth=(
                "mx.mailbox.test; spf=pass smtp.mailfrom=billing@aws.com; "
                "dkim=pass header.d=aws.com; dmarc=pass header.from=aws.com"
            ),
        )
        facts = features.sender_facts(raw_msg, tuple(reg.identity_domain_sets()))
        body = features.body_text(raw_msg)
        links = features.extract_links(raw_msg, include_plain=True)
        payment = bills.payment_deviation(
            [], [], mailbox="user@mailbox.test", from_addr=facts["from_addr"],
            message_id="<aws-stmt-2026-1201@aws.com>",
        )
        relation = {"in_n": 6, "out_n": 0, "in_junk": 0}
        sig = signals.rule_signals(
            raw_msg,
            brand_domains=reg,
            authserv="mx.mailbox.test",
            history_hits=6,
            sent_to=0,
            payment=payment,
            relation=relation,
        )
        # With Fix 2 alone, brand_mismatch does not fire on authenticated aws.com.
        self.assertNotIn("brand_mismatch", sig["signal_codes"])
        self.assertEqual(sig["floor"], "safe")

        verdict = classify.parse_response(
            json.dumps({
                "verdict": "safe",
                "confidence": 0.96,
                "category": "bill",
                "claimed_org": "Amazon Web Services",
                "sender_brand_fit": "matches",
                "payment_kind": "autopay_or_prepaid",
                "asks_for": {
                    "credentials": False,
                    "payment": False,
                    "personal_data": False,
                    "attachment_open": False,
                    "paid_service": False,
                    "third_party_referral": False,
                    "off_channel": False,
                },
                "bill": {
                    "payee": "Amazon Web Services",
                    "amount": "42.10",
                    "currency": "USD",
                    "invoice_no": "AWS-2026-1201",
                    "iban": "",
                    "due_date": "YYYY-MM-DD",
                },
                "reasons": ["Routine recurring AWS autopay statement"],
            }),
            strict=True,
        )
        contact = escalation.assess_contact(
            signals=sig,
            verdict=verdict,
            body=body,
            links=links,
            attachments=[],
            personal_score=0,
            facts=facts,
            payment=payment,
            relation=relation,
            link_history={"console.aws.amazon.com"},
        )
        sig_out, dec = escalation.contact_decision(verdict, sig, contact)
        self.assertEqual(dec.level, 0)
        self.assertEqual(dec.action, "none")
        self.assertNotIn("brand_mismatch", sig_out.get("signal_codes") or ())

        # Even if Stage 2 runs, it confirms safe directly without invoking Option 3B.
        contract = investigator.verify_evidence_contract(
            phase1_level=dec.level,
            phase1_verdict=verdict.verdict,
            signals=sig_out,
            verdict_obj=verdict,
            payment=payment,
            inv_result={"verdict": "safe", "confidence": 0.96},
            relation=relation,
            links=links,
            link_history={"console.aws.amazon.com"},
        )
        self.assertEqual(contract["outcome"], "no_change")
        self.assertEqual(contract["target_level"], 0)
        self.assertNotIn("contract:autopay_brand_continuity_clear", contract["evidence_refs"])

        # Shared-infrastructure sender claiming Amazon Web Services on customer.s3.amazonaws.com
        # stays blocked on payment context in Stage 2 (shared domain cannot bypass payment auth).
        shared_msg = _msg(
            "Amazon Web Services <notify@customer.s3.amazonaws.com>",
            subject="AWS Billing Notice",
            body="Statement total 42.10 USD.",
            auth="mx.mailbox.test; spf=pass; dkim=pass header.d=customer.s3.amazonaws.com; dmarc=pass header.from=customer.s3.amazonaws.com",
        )
        sig_shared = signals.rule_signals(shared_msg, brand_domains=reg, authserv="mx.mailbox.test")
        c_shared = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals=sig_shared,
            verdict_obj=verdict,
            payment=payment,
            inv_result={"verdict": "safe", "confidence": 0.96},
            relation=relation,
            links=[],
            link_history=set(),
        )
        self.assertEqual(c_shared["outcome"], "keep_human")
        self.assertIn("unverified_auth_payment", c_shared["blocked_reasons"])

    def test_2_2_custom_pack_cannot_weaken_builtin_protection(self):
        builtin = brand_domains.load_brand_registry(("global",))
        custom_v2 = {
            "pack_version": 2,
            "pack_type": "brands",
            "name": "custom_override",
            "description": "Attempt to weaken built-in PayPal",
            "brands": [
                {
                    "name": "paypal",
                    "aliases": [],
                    "tier": "standard",
                    "category": "other",
                    "match_mode": "case_insensitive",
                    "domains": ["paypal-custom.example"],
                    "shared_service_domains": [],
                    "shortener_domains": [],
                    "brand_tlds": [],
                }
            ],
        }
        with tempfile.TemporaryDirectory() as td:
            cpath = Path(td) / "custom_brands.json"
            cpath.write_text(json.dumps(custom_v2), encoding="utf-8")
            merged = brand_domains.load_brand_registry(("global",), custom_file=cpath)
        pp = merged.get("PayPal")
        assert pp is not None
        self.assertEqual(pp.name, "PayPal")
        self.assertEqual(pp.tier, "critical")
        self.assertEqual(pp.category, "finance")
        self.assertIn("paypal-custom.example", pp.domains)
        self.assertIn("paypal.com", pp.domains)
        self.assertEqual(merged.get("Amazon").brand_tlds, builtin.get("Amazon").brand_tlds)  # type: ignore[union-attr]

    def test_2_3_taxonomy_carriers_keyed_by_active_registry(self):
        de_reg = brand_domains.load_brand_registry(("global", "de"))
        nl_reg = brand_domains.load_brand_registry(("global", "nl"))

        # DE-only worker recognizes Deutsche Post, GLS, FedEx, UPS, DHL, DPD — NOT NL-only PostNL!
        for dom in ("deutschepost.de", "gls-pakete.de", "fedex.com", "ups.com", "dhlpaket.de", "dpd.de"):
            with self.subTest(de_carrier=dom):
                self.assertEqual(
                    taxonomy.rule_intent({"from_dom": dom, "brand_registry": de_reg}),
                    ("order/delivery", "carrier-domain"),
                )
        self.assertIsNone(taxonomy.rule_intent({"from_dom": "postnl.nl", "brand_registry": de_reg}))
        self.assertEqual(
            taxonomy.rule_intent({"from_dom": "postnl.nl", "brand_registry": nl_reg}),
            ("order/delivery", "carrier-domain"),
        )

    def test_2_4_order_independent_tiers_strict_exact_sld_and_escalation_rehardening(self):
        # 1. Order-independent strongest-tier selection: regardless of pack order, a critical brand
        #    match beats a standard brand match.
        e_std = brand_domains.BrandEntry(
            name="StandardShop", tier="standard", category="commerce", domains=("shoppay.example",),
        )
        e_crit = brand_domains.BrandEntry(
            name="CriticalBank", tier="critical", category="finance", domains=("shoppayx.example",),
        )
        reg_ab = brand_domains.BrandRegistry((e_std, e_crit))
        reg_ba = brand_domains.BrandRegistry((e_crit, e_std))
        # `shoppay.org` is exact_sld for StandardShop AND dist1 for CriticalBank -> CriticalBank wins both ways!
        self.assertEqual(
            signals.lookalike_detail("shoppay.org", reg_ab.protected_domains, registry=reg_ab),
            ("shoppayx.example", "dist1"),
        )
        self.assertEqual(
            signals.lookalike_detail("shoppay.org", reg_ba.protected_domains, registry=reg_ba),
            ("shoppayx.example", "dist1"),
        )

        # 2. Paired synthetic sequence for standard-tier strict cross-TLD softening vs adversarial pivots.
        reg = brand_domains.load_brand_registry(("global", "de"))

        # Benign standard-tier exact-SLD on established TLD (.org) with aligned DMARC & zero brand claim -> soft Level 1.
        benign_msg = _msg(
            "Local Club <info@booking.org>",
            subject="Meeting schedule",
            body="See you at the community hall on Friday at 18:00.",
            auth="mx.mailbox.test; dkim=pass header.d=booking.org; dmarc=pass header.from=booking.org",
        )
        sig_soft = signals.rule_signals(benign_msg, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_soft["floor"], "review")
        self.assertFalse(sig_soft["hard"])
        self.assertIn("lookalike_domain_soft", sig_soft["signal_codes"])
        self.assertEqual(sig_soft["lookalike_soft_detail"]["kind"], "exact_sld")
        self.assertEqual(sig_soft["lookalike_soft_detail"]["tier"], "standard")

        # Adversarial pivot A: same sender + credential ask in Stage-1 verdict -> escalation re-hardens to suspicious!
        v_cred = classify.Verdict(
            verdict="review",
            confidence=0.85,
            category="notification",
            asks_for={"credentials": True},
        )
        sig_rehard, dec_rehard = escalation.contact_decision(
            v_cred,
            sig_soft,
            {"evidence": [], "first_contact": False, "kind": "B"},
        )
        self.assertEqual(sig_rehard["floor"], "suspicious")
        self.assertTrue(sig_rehard["hard"])
        self.assertIn("lookalike_domain", sig_rehard["signal_codes"])
        self.assertNotIn("lookalike_soft_detail", sig_rehard)
        self.assertEqual(dec_rehard.level, 2)

        # Adversarial pivot B: body mentions Booking.com -> stays HARD suspicious at intake!
        body_claim_msg = _msg(
            "Reservation Desk <info@booking.org>",
            subject="Reservation",
            body="Please confirm your Booking.com reservation details.",
            auth="mx.mailbox.test; dkim=pass header.d=booking.org; dmarc=pass header.from=booking.org",
        )
        sig_bc = signals.rule_signals(body_claim_msg, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_bc["floor"], "suspicious")
        self.assertTrue(sig_bc["hard"])
        self.assertIn("lookalike_domain", sig_bc["signal_codes"])

        # Adversarial vectors that MUST remain HARD suspicious:
        for label, from_dom in (
            ("critical_tier_cross_tld_paypal", "paypal.org"),
            ("critical_tier_cross_tld_ing", "ing.org"),
            ("high_tier_cross_tld_dhl", "dhl.org"),
            ("high_tier_cross_tld_amazon", "amazon.org"),
            ("hyphen_typosquat_standard", "boo-king.org"),
            ("hyphen_typosquat_zalando", "zal-ando.org"),
            ("high_abuse_tld_xyz", "booking.xyz"),
            ("high_abuse_tld_top", "booking.top"),
            ("high_abuse_tld_tk", "booking.tk"),
            ("unreviewed_tld_ru", "booking.ru"),
            ("lure_subdomain", "login.booking.org"),
        ):
            with self.subTest(hard_case=label, domain=from_dom):
                adv_msg = _msg(
                    f"Updates <info@{from_dom}>",
                    subject="Weekly summary",
                    body="General community notes for next week.",
                    auth=f"mx.mailbox.test; dkim=pass header.d={from_dom}; dmarc=pass header.from={from_dom}",
                )
                sig_adv = signals.rule_signals(adv_msg, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertEqual(sig_adv["floor"], "suspicious", msg=f"{label} must stay hard suspicious")
                self.assertTrue(sig_adv["hard"])
                self.assertIn("lookalike_domain", sig_adv["signal_codes"])
        # Private/multi-tenant PSL suffixes are never treated as reviewed established TLDs.
        for priv in ("booking.pages.dev", "booking.uk.com", "booking.co.nl"):
            self.assertFalse(signals._has_reviewed_established_tld(priv))

        # Missing header.from= alignment on standard-tier cross-TLD -> stays HARD suspicious!
        no_hfrom = _msg(
            "Local Club <info@booking.org>",
            subject="Schedule",
            body="Friday meeting.",
            auth="mx.mailbox.test; dkim=pass header.d=booking.org; dmarc=pass",
        )
        sig_noh = signals.rule_signals(no_hfrom, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_noh["floor"], "suspicious")
        self.assertTrue(sig_noh["hard"])

        # dist2 soft match (strafe.de ~ stripe.com) ALSO populates lookalike_soft_detail and re-hardens on payment ask!
        dist2_msg = _msg(
            "Kanzlei <info@strafe.de>",
            subject="Termin",
            body="Bitte bringen Sie die Unterlagen mit.",
            auth="mx.mailbox.test; dkim=pass header.d=strafe.de; dmarc=pass header.from=strafe.de",
        )
        sig_d2 = signals.rule_signals(dist2_msg, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_d2["floor"], "review")
        self.assertIn("lookalike_soft_detail", sig_d2)
        self.assertEqual(sig_d2["lookalike_soft_detail"]["kind"], "dist2")
        sig_d2_hard, _ = escalation.contact_decision(
            classify.Verdict(verdict="review", confidence=0.8, category="bill", asks_for={"payment": True}),
            sig_d2,
            {"evidence": [], "first_contact": False, "kind": "B"},
        )
        self.assertEqual(sig_d2_hard["floor"], "suspicious")
        self.assertTrue(sig_d2_hard["hard"])

    def test_2_4b_bulk_newsletter_social_profile_vs_sensitive_and_critical_brand_spoof(self):
        reg = brand_domains.load_brand_registry(("global", "nl"))

        def _newsletter(
            href: str,
            anchor: str,
            *,
            bulk: bool = True,
            from_hdr: str = "Shop Alpha <news@shop-alpha.org>",
        ) -> EmailMessage:
            m = EmailMessage()
            m["From"] = from_hdr
            m["To"] = "reader@mailbox.test"
            m["Subject"] = "Weekly updates"
            m["Date"] = "Tue, 29 Dec 2026 12:00:00 +0000"
            m["Message-ID"] = f"<{hashlib.sha256((href + anchor + str(bulk) + from_hdr).encode()).hexdigest()[:12]}@shop-alpha.org>"
            m["Authentication-Results"] = (
                "mx.mailbox.test; spf=pass smtp.mailfrom=news@shop-alpha.org; "
                "dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org"
            )
            if bulk:
                m["List-Unsubscribe"] = "<mailto:unsub@shop-alpha.org>"
            m.set_content(f"Follow us at {anchor}")
            m.add_alternative(
                f"<html><body><p>Follow us: <a href=\"{href}\">{anchor}</a></p></body></html>",
                subtype="html",
            )
            return m

        # Benign: authenticated bulk ESP newsletter wrapping a non-root, non-sensitive social profile link -> soft Level 1.
        m_ok = _newsletter("https://click.esp-alpha.org/c/1", "https://www.facebook.com/shopalpha")
        sig_ok = signals.rule_signals(m_ok, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_ok["floor"], "review")
        self.assertFalse(sig_ok["hard"])
        self.assertIn("opaque_click_wrapper", sig_ok["signal_codes"])
        self.assertNotIn("link_text_mismatch", sig_ok["signal_codes"])

        # Adversarial cases MUST remain HARD suspicious link_text_mismatch:
        for label, href, anchor, bulk, from_hdr in (
            ("social_sensitive_login_path", "https://click.esp-alpha.org/c/2", "https://www.facebook.com/login", True, "Shop Alpha <news@shop-alpha.org>"),
            ("social_bare_root_anchor", "https://click.esp-alpha.org/c/3", "https://www.facebook.com/", True, "Shop Alpha <news@shop-alpha.org>"),
            ("critical_finance_brand_anchor", "https://click.esp-alpha.org/c/4", "https://www.paypal.com/shopalpha", True, "Shop Alpha <news@shop-alpha.org>"),
            ("non_bulk_personal_mail_social", "https://click.esp-alpha.org/c/5", "https://www.facebook.com/shopalpha", False, "Shop Alpha <news@shop-alpha.org>"),
            ("contradictory_meta_claim", "https://click.esp-alpha.org/c/6", "https://www.facebook.com/shopalpha", True, "Meta Security <news@shop-alpha.org>"),
        ):
            with self.subTest(case=label):
                m_bad = _newsletter(href, anchor, bulk=bulk, from_hdr=from_hdr)
                sig_bad = signals.rule_signals(m_bad, brand_domains=reg, authserv="mx.mailbox.test")
                self.assertEqual(sig_bad["floor"], "suspicious", msg=f"{label} must remain hard suspicious")
                self.assertTrue(sig_bad["hard"])
                self.assertIn("link_text_mismatch", sig_bad["signal_codes"])

    def test_2_4c_review_regressions_all_blockers(self):
        from types import SimpleNamespace
        from dokimasia import baseline, virustotal

        reg = brand_domains.load_brand_registry(("global", "nl"))

        def _bulk_mail(href: str, anchor: str, *, from_hdr: str = "Shop Alpha <news@shop-alpha.org>") -> EmailMessage:
            m = EmailMessage()
            m["From"] = from_hdr
            m["To"] = "reader@mailbox.test"
            m["Subject"] = "Weekly update"
            m["Date"] = "Tue, 29 Dec 2026 12:00:00 +0000"
            m["Message-ID"] = f"<{hashlib.sha256((href + anchor + from_hdr).encode()).hexdigest()[:12]}@shop-alpha.org>"
            m["List-Unsubscribe"] = "<mailto:unsub@shop-alpha.org>"
            m["Authentication-Results"] = (
                "mx.mailbox.test; spf=pass smtp.mailfrom=news@shop-alpha.org; "
                "dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org"
            )
            m.set_content("See update")
            m.add_alternative(f'<html><body><a href="{href}">{anchor}</a></body></html>', subtype="html")
            return m

        # Blocker 1: malformed bracketed IPv6 anchor text must NOT raise ValueError; fails closed to hard suspicious.
        m_malformed = _bulk_mail("https://click.esp-alpha.org/c/1", "https://www.facebook.com [bad")
        sig_mal = signals.rule_signals(m_malformed, brand_domains=reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_mal["floor"], "suspicious")
        self.assertTrue(sig_mal["hard"])
        self.assertIn("link_text_mismatch", sig_mal["signal_codes"])

        # Blocker 2: built-in & custom shortener_domains trigger shortened_link and NEVER soften to opaque_click_wrapper.
        custom_short_reg = brand_domains.merge_brand_registries(
            reg,
            brand_domains.BrandRegistry((
                brand_domains.BrandEntry(
                    name="CustomShortBrand",
                    tier="standard",
                    category="commerce",
                    domains=("custom-brand-home.org",),
                    shortener_domains=("shr-cust.org",),
                ),
            )),
        )
        for sh_host in ("amzn.to", "c.gle", "g.co", "shr-cust.org"):
            with self.subTest(shortener=sh_host):
                m_sh = _bulk_mail(f"https://{sh_host}/evil123", "https://shop-alpha.org/deal")
                sig_sh = signals.rule_signals(m_sh, brand_domains=custom_short_reg, authserv="mx.mailbox.test")
                self.assertIn("shortened_link", sig_sh["signal_codes"])
                self.assertIn("link_text_mismatch", sig_sh["signal_codes"])
                self.assertNotIn("opaque_click_wrapper", sig_sh["signal_codes"])
                self.assertIn("shortener_or_multitenant", sig_sh.get("link_mismatch_reasons", []))

        # Blocker 3: cross-brand spoof & unclaimed shared service domain NEVER inject verified brand domain prompt line.
        for label, from_hdr, expect_verified in (
            ("cross_brand_spoof_ziggo", "PayPal Security <attacker@ziggo.nl>", False),
            ("unclaimed_shared_dropbox", "Account Alerts <noreply@dropbox.com>", False),
            ("exclusive_brand_tld_amex", "American Express <alerts@go.amex>", True),
            ("exclusive_paypal_match", "PayPal <service@paypal.com>", True),
        ):
            with self.subTest(prompt_case=label):
                m_pr = _msg(
                    from_hdr,
                    subject="Notice",
                    body="General status update.",
                    auth="mx.mailbox.test; dmarc=pass",
                )
                facts_pr = features.sender_facts(m_pr, reg.all_match_names, exact_case_acronyms=reg.exact_case_acronyms)
                sig_pr = signals.rule_signals(m_pr, brand_domains=reg, authserv="mx.mailbox.test")
                prompt_txt = classify.build_prompt(
                    facts_pr, sig_pr["auth"], sig_pr, "General status update.", [], [],
                    2000, 5.0, brand_domains=reg, lang="en",
                )
                has_line = "is on the verified brand-domains list" in prompt_txt
                self.assertEqual(has_line, expect_verified, msg=f"{label}: verified line mismatch")

        # Blocker 4: all built-in shared_service_domains, shorteners, and custom shared domains rejected by baseline.
        custom_shared_reg = brand_domains.merge_brand_registries(
            reg,
            brand_domains.BrandRegistry((
                brand_domains.BrandEntry(
                    name="CustomCloud",
                    tier="high",
                    category="cloud_identity",
                    domains=("customcloud-corp.org",),
                    shared_service_domains=("customcloud-shared.org",),
                ),
            )),
        )
        for sh_dom in (
            "adobesign.com", "amazonaws.com", "docusign.com", "dropbox.com",
            "google.co.uk", "google.de", "google.nl",
            "amzn.to", "c.gle", "g.co", "goo.gl",
            "customcloud-shared.org",
        ):
            with self.subTest(baseline_blocked=sh_dom):
                dom_rel = {"dom": sh_dom, "in_n": 15, "out_n": 2, "in_junk": 0}
                self.assertIsNone(
                    baseline.eligible_domain_relation(
                        dom_rel, auth={"dmarc": "pass"}, from_dom=sh_dom, brand_registry=custom_shared_reg,
                    )
                )

        # Blocker 5: custom v2 shared_service_domains NEVER suppress deferred VT or grant same_sender_or_brand.
        fake_store = SimpleNamespace(db=None, mailbox="reader@mailbox.test", _rows=lambda *a, **k: [])
        fake_cfg = SimpleNamespace(
            brands=SimpleNamespace(registry=custom_shared_reg, domains=custom_shared_reg.identity_domain_sets()),
            trusted_senders=(),
        )
        cred, reason = virustotal._evaluate_deferred_malicious(
            fake_store,
            fake_cfg,
            "reader@mailbox.test",
            "customcloud-shared.org",
            {"status": "ok", "malicious": 10, "suspicious": 0, "total": 90},
            from_addr="alerts@customcloud-corp.org",
            from_domain="customcloud-corp.org",
            relation=None,
        )
        self.assertTrue(cred)
        self.assertNotEqual(reason, "same_brand")
        ls_custom = features.summarize_link_roles(
            [{"href": "https://customcloud-shared.org/doc", "anchor": "Doc"}],
            from_domain="customcloud-corp.org",
            ownership_sets=custom_shared_reg,
        )
        self.assertEqual(ls_custom["same_sender_or_brand"], 0)
        # Empty BrandRegistry does NOT fall back to BUILTIN_REGISTRY.
        ls_empty = features.summarize_link_roles(
            [{"href": "https://www.paypal.nl/pay", "anchor": "Pay"}],
            from_domain="paypal.com",
            ownership_sets=brand_domains.BrandRegistry(()),
        )
        self.assertEqual(ls_empty["same_sender_or_brand"], 0)

        # Blocker 6: custom pack cannot demote built-in domains via shortener_domains/shared_service_domains,
        # nor claim built-in shared domains like google.nl / amazonaws.com as exclusive.
        evil_custom = brand_domains.BrandRegistry((
            brand_domains.BrandEntry(
                name="PayPal",
                tier="standard",
                category="other",
                domains=("paypal-alt.org",),
                shared_service_domains=("paypal.nl",),
                shortener_domains=("paypal.com",),
                builtin=False,
            ),
            brand_domains.BrandEntry(
                name="UnrelatedCustom",
                tier="standard",
                category="other",
                domains=("unrelated-cust.org",),
                shortener_domains=("paypal.com",),
                builtin=False,
            ),
        ))
        merged_locked = brand_domains.merge_brand_registries(reg, evil_custom)
        pp_locked = merged_locked.get("PayPal")
        assert pp_locked is not None
        self.assertIn("paypal.com", pp_locked.domains)
        self.assertIn("paypal.nl", pp_locked.domains)
        self.assertNotIn("paypal.com", merged_locked.shortener_domains)
        self.assertIn("paypal", merged_locked.owners("paypal.com", exclusive=True))
        for forbidden_excl in ("google.nl", "amazonaws.com"):
            with self.assertRaises(ValueError):
                detection_packs.validate_brand_pack(
                    {
                        "pack_version": 2,
                        "pack_type": "brands",
                        "name": "bad_excl",
                        "description": "test",
                        "brands": [{
                            "name": "BadExcl",
                            "tier": "high",
                            "category": "cloud_identity",
                            "match_mode": "case_insensitive",
                            "domains": [forbidden_excl],
                        }],
                    },
                    source="bad_excl.json",
                    allow_brand_tlds=False,
                )

        # Blocker 7: legacy flat tuple brand_domains fails closed to tier="high" (never softens cross-TLD).
        m_flat = _msg(
            "Regional <info@custombank.org>",
            subject="Statement",
            body="See attached details.",
            auth="mx.mailbox.test; dkim=pass header.d=custombank.org; dmarc=pass header.from=custombank.org",
        )
        sig_flat = signals.rule_signals(m_flat, brand_domains=("custombank.nl",), authserv="mx.mailbox.test")
        self.assertEqual(sig_flat["floor"], "suspicious")
        self.assertTrue(sig_flat["hard"])
        self.assertIn("lookalike_domain", sig_flat["signal_codes"])

        # Blocker 8: custom v2 brand aliases trigger _contradictory_claim and block opaque_click_wrapper softening.
        alias_reg = brand_domains.merge_brand_registries(
            reg,
            brand_domains.BrandRegistry((
                brand_domains.BrandEntry(
                    name="Acme Bank",
                    aliases=("AcmeBankAlias",),
                    tier="critical",
                    category="finance",
                    domains=("acmebank.org",),
                ),
            )),
        )
        m_alias = _bulk_mail(
            "https://click.esp-alpha.org/c/9",
            "https://shop-alpha.org/offer",
            from_hdr="AcmeBankAlias Support <news@shop-alpha.org>",
        )
        sig_alias = signals.rule_signals(m_alias, brand_domains=alias_reg, authserv="mx.mailbox.test")
        self.assertEqual(sig_alias["floor"], "suspicious")
        self.assertTrue(sig_alias["hard"])
        self.assertIn("link_text_mismatch", sig_alias["signal_codes"])
        self.assertNotIn("opaque_click_wrapper", sig_alias["signal_codes"])


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave2BrandCandidatesRlsPgTests(DecisionFixture, unittest.TestCase):
    CHILD1_MB = "w2child1@example.test"
    CHILD2_MB = "w2child2@example.test"
    OP_MB = "w2op@example.test"
    CHILD1_PW = "w2child1-rls-pw-1"
    CHILD2_PW = "w2child2-rls-pw-2"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        migrate_schema(cls.admin, commit="test-v25-w2")

    def _admin_dsn(self) -> str:
        sock = str(Path(SOCKET).resolve())
        return f"host={sock} dbname={test_db_name()} user=postgres"

    def _role_dsn(self, role: str, pw: str) -> str:
        sock = str(Path(SOCKET).resolve())
        return service_env.build_pg_uri(
            user=role, password=pw, host=sock, port="5432", dbname=test_db_name(),
        )

    def _cleanup_roles(self) -> None:
        with closing(psycopg2.connect(self._admin_dsn(), options="-c search_path=dokimasia,public")) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute(
                    "DELETE FROM dokimasia.mailbox_role_binding WHERE role_name IN ('dokimasia_mb_w2c1', 'dokimasia_mb_w2c2')"
                )
                cur.execute("DELETE FROM dokimasia.meta WHERE k LIKE 'brand-%'")
                cur.execute(
                    "DELETE FROM dokimasia.alerts WHERE mailbox IN (%s, %s, %s)",
                    (self.CHILD1_MB, self.CHILD2_MB, self.OP_MB),
                )
                for r in ("dokimasia_mb_w2c1", "dokimasia_mb_w2c2"):
                    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (r,))
                    if cur.fetchone():
                        cur.execute(f"DROP ROLE {r}")

    def test_2_5_isolated_non_operator_worker_rls_approval_lifecycle_legacy_compat_and_portal(self):
        self.addCleanup(self._cleanup_roles)
        with closing(psycopg2.connect(self._admin_dsn(), options="-c search_path=dokimasia,public")) as conn:
            migrate.provision_mailbox_roles(
                conn,
                [
                    ("w2c1", self.CHILD1_MB, self.CHILD1_PW),
                    ("w2c2", self.CHILD2_MB, self.CHILD2_PW),
                ],
            )

        secret = b"TEST ONLY wave2 rls signing key 1234567890"
        candidate_p = {
            "brand": "ABN AMRO",
            "domain": "abn-amro-berichten.example",
            "mailbox": self.CHILD1_MB,
            "sender": "noreply@abn-amro-berichten.example",
            "dmarc": "pass",
            "vt": {"host": "abn-amro-berichten.example", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
            "history_hits": 12,
            "first_seen": "2026-10-01",
        }

        with tempfile.TemporaryDirectory() as td:
            inst_path = Path(td) / "instance.toml"
            inst_path.write_text(
                '[instance]\nname = "test"\ntimezone = "UTC"\npublic_url = "https://portal.example.test"\n\n'
                '[mailboxes.w2op]\naddress = "w2op@example.test"\nrole = "operator"\nconfig = "mailboxes/w2op.toml"\n\n'
                '[mailboxes.w2c1]\naddress = "w2child1@example.test"\nrole = "member"\nconfig = "mailboxes/w2c1.toml"\n\n'
                '[mailboxes.w2c2]\naddress = "w2child2@example.test"\nrole = "member"\nconfig = "mailboxes/w2c2.toml"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}, clear=False):
                # 1. Bound non-operator worker role `dokimasia_mb_w2c1` proposes candidate under PG17 RESTRICTIVE RLS.
                s_c1 = Store(self._role_dsn("dokimasia_mb_w2c1", self.CHILD1_PW))
                s_c1.mailbox = self.CHILD1_MB
                s_c2 = Store(self._role_dsn("dokimasia_mb_w2c2", self.CHILD2_PW))
                s_c2.mailbox = self.CHILD2_MB
                try:
                    rec = brand_candidates.propose(s_c1, candidate_p, secret=secret)
                    self.assertIsNotNone(rec)
                    assert rec is not None
                    # Pending meta key is mailbox-qualified (`brand-candidate:<mailbox>:<sha256>`).
                    key_c1 = brand_candidates._key(candidate_p)
                    self.assertTrue(key_c1.startswith(f"brand-candidate:{self.CHILD1_MB}:"))

                    # Duplicate proposal is idempotent.
                    self.assertIsNone(brand_candidates.propose(s_c1, candidate_p, secret=secret))

                    # Alert persisted under child1's mailbox (passing RESTRICTIVE RLS) with kind='ops'...
                    alerts_c1 = s_c1.pending_alerts()
                    self.assertEqual(len(alerts_c1), 1)
                    self.assertEqual(alerts_c1[0]["kind"], "ops")
                    self.assertEqual(alerts_c1[0]["mailbox"], self.CHILD1_MB)
                    # ...and decision_notices/matrix_send ALWAYS routes kind='ops' strictly to operator `w2op`!
                    self.assertEqual(decision_notices.standalone_target(alerts_c1[0]), "w2op")
                    self.assertEqual(
                        matrix_send.delivery_target("w2c1", alerts_c1[0]["text"], alerts_c1[0]),
                        "w2op",
                    )

                    # Cross-mailbox RLS isolation: child2 sees ZERO pending keys and ZERO alerts from child1.
                    self.assertEqual(s_c2.pending_alerts(), [])
                    self.assertEqual(s_c2._rows("SELECT k FROM meta WHERE k LIKE 'brand-%'"), [])

                    # 2. Operator approves via `dokimasia_cards` connection -> ONLY child1's registry gets the domain.
                    cards_conn = db("dokimasia_cards")
                    self.addCleanup(cards_conn.close)
                    self.assertIsNotNone(brand_candidates.view(cards_conn, rec["token"], secret=secret))
                    cards_conn.rollback()
                    self.assertEqual(
                        brand_candidates.apply(cards_conn, rec["token"], "approve", secret=secret),
                        "approved",
                    )

                    base_reg = brand_domains.load_brand_registry(("global", "nl"))
                    reg_c1 = brand_candidates.approved_registry(s_c1, base_reg)
                    reg_c2 = brand_candidates.approved_registry(s_c2, base_reg)
                    self.assertIn("abn-amro-berichten.example", reg_c1.get("ABN AMRO").domains)  # type: ignore[union-attr]
                    self.assertNotIn("abn-amro-berichten.example", reg_c2.get("ABN AMRO").domains)  # type: ignore[union-attr]

                    # 3. Portal surfaces mailbox-scoped approved brand domains read-only (distinct from sister domains).
                    learn_c1 = portal_read.learning_overview(cards_conn, ["w2c1"])
                    learn_c2 = portal_read.learning_overview(cards_conn, ["w2c2"])
                    self.assertEqual(len(learn_c1["approved_brand_domains"]), 1)
                    self.assertEqual(learn_c1["approved_brand_domains"][0]["brand"], "ABN AMRO")
                    self.assertEqual(learn_c1["approved_brand_domains"][0]["domain"], "abn-amro-berichten.example")
                    self.assertEqual(learn_c2["approved_brand_domains"], [])

                    html_c1 = portal_pages.learning(learn_c1, ["w2c1"], "")
                    self.assertIn("Approved brand domains", html_c1)
                    self.assertIn("abn-amro-berichten.example", html_c1)
                    self.assertNotIn("/brand-domains/", html_c1)
                    raw_ts = str(learn_c1["approved_brand_domains"][0]["approved_at"])
                    self.assertNotIn(raw_ts, html_c1)

                    # 4. Backward compatibility: legacy pre-v2 pending key (`brand-candidate:<sha256>`) still verifies/applies.
                    legacy_p = dict(candidate_p, domain="abn-amro-legacy.example")
                    legacy_digest = hashlib.sha256(
                        (self.CHILD1_MB + "|" + legacy_p["brand"] + "|" + legacy_p["domain"]).encode()
                    ).hexdigest()
                    legacy_key = f"brand-candidate:{legacy_digest}"
                    legacy_nonce = "0123456789abcdef0123456789abcdef"
                    legacy_exp = 4102444800
                    legacy_tok = brand_candidates._token(legacy_key, legacy_nonce, legacy_exp, secret)
                    legacy_rec = dict(legacy_p, nonce=legacy_nonce, exp=legacy_exp, token=legacy_tok, created_at=1000.0)
                    with self.admin, self.admin.cursor() as cur:
                        cur.execute(
                            "INSERT INTO dokimasia.meta(k, v) VALUES (%s, %s) ON CONFLICT (k) DO NOTHING",
                            (legacy_key, json.dumps(legacy_rec)),
                        )
                    self.assertEqual(
                        brand_candidates.apply(cards_conn, legacy_tok, "approve", secret=secret),
                        "approved",
                    )
                    reg_c1_after = brand_candidates.approved_registry(s_c1, base_reg)
                    self.assertIn("abn-amro-legacy.example", reg_c1_after.get("ABN AMRO").domains)  # type: ignore[union-attr]
                finally:
                    s_c1.close()
                    s_c2.close()


if __name__ == "__main__":
    unittest.main()
