"""Unit, adversarial, and paired-sequence tests for the 8 AI-first detection sensors."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email import message_from_bytes
from email.message import EmailMessage
import json
import types
import unittest

from dokimasia import (
    brand_domains,
    classify,
    features,
    flag_investigation,
    integrity,
    investigator,
    passive_intel,
    pipeline_metrics,
    policy,
    public_intel,
    rdap,
    signals,
    tone,
    web_verify,
)
from dokimasia.i18n import de as i18n_de, en as i18n_en, nl as i18n_nl


AUTHSERV = "mail.example.org"
OWN_DOMAIN = "own.example"
BRANDS = ("PayPal", "ING", "Amazon")
BRAND_DOMAINS = {
    "PayPal": ["paypal.com"],
    "ING": ["ing.nl", "ing.com"],
    "Amazon": ["amazon.com", "amazon.de"],
}


def _make_msg(
    *,
    from_hdr: str = "Sender <info@acme.example>",
    subject: str = "Status update",
    body_text: str = "Hello, here is the status update.",
    body_html: str = "",
    ar: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "user@own.example"
    msg["Subject"] = subject
    msg["Message-ID"] = "<test-1@acme.example>"
    if ar is not None:
        msg["Authentication-Results"] = ar
    for k, v in (extra_headers or {}).items():
        msg[k] = v
    if body_html:
        msg.set_content(body_text)
        msg.add_alternative(body_html, subtype="html")
    else:
        msg.set_content(body_text)
    return msg


def _sig(msg: EmailMessage, **kwargs):
    return signals.rule_signals(
        msg,
        brands=BRANDS,
        brand_domains=BRAND_DOMAINS,
        authserv=AUTHSERV,
        own_domain=OWN_DOMAIN,
        use_rspamd=False,
        **kwargs,
    )


class Item1ForeignDkimFailTests(unittest.TestCase):
    def test_attacker_dkim_pass_plus_foreign_brand_fail_triggers_lowerable_review(self):
        ar = (
            f"{AUTHSERV}; spf=pass smtp.mailfrom=evil-sender.example; "
            "dkim=pass header.d=evil-sender.example; "
            "dkim=fail header.d=paypal.com; "
            "dmarc=pass header.from=evil-sender.example"
        )
        msg = _make_msg(
            from_hdr="Alerts <alerts@evil-sender.example>",
            ar=ar,
            extra_headers={"List-Id": "<list.evil-sender.example>"},  # untrusted List-Id must NOT suppress
        )
        edge = features.trusted_auth_results(msg, AUTHSERV)
        self.assertEqual(edge.dkim_fails, ("paypal.com",))

        res = _sig(msg)
        self.assertIn("foreign_brand_dkim_fail", res["signal_codes"])
        self.assertEqual(res["floor"], "review")
        self.assertFalse(res["hard"])

    def test_foreign_non_brand_dkim_fail_is_observation_only_and_surfaced_to_ai(self):
        ar = (
            f"{AUTHSERV}; spf=pass; dkim=pass header.d=sender.example; "
            "dkim=fail header.i=bounce@partner.example; dmarc=pass header.from=sender.example"
        )
        msg = _make_msg(from_hdr="Team <team@sender.example>", ar=ar)
        edge = features.trusted_auth_results(msg, AUTHSERV)
        self.assertEqual(edge.dkim_fails, ("partner.example",))

        res = _sig(msg)
        self.assertNotIn("foreign_brand_dkim_fail", res["signal_codes"])
        self.assertEqual(res["floor"], "safe")
        self.assertFalse(res["hard"])
        self.assertEqual(res.get("foreign_dkim_fail_domains"), ["partner.example"])

        prompt = classify.build_prompt(
            res["facts"], res["auth"], res, "Routine forward.", [], [], 4000,
            brand_domains=BRAND_DOMAINS,
        )
        self.assertIn("partner.example", prompt)

        inv_prompt = investigator.build_investigator_initial_prompt(
            nonce="abc123",
            facts=res["facts"],
            auth=res["auth"],
            signals=res,
            verdict_obj=None,
            decision=types.SimpleNamespace(level=0),
            body="Routine forward.",
            msg=msg,
        )
        self.assertIn('"foreign_dkim_fail_domains"', inv_prompt)
        self.assertIn('"partner.example"', inv_prompt)

    def test_untrusted_and_duplicate_stamps_ignore_dkim_fails(self):
        msg_untrusted = _make_msg(
            from_hdr="Team <team@sender.example>",
            ar="spoofed.mx.example; dkim=fail header.d=paypal.com",
        )
        self.assertEqual(features.trusted_auth_results(msg_untrusted, AUTHSERV).dkim_fails, ())
        self.assertNotIn("foreign_brand_dkim_fail", _sig(msg_untrusted)["signal_codes"])

        raw_dup = (
            f"Authentication-Results: {AUTHSERV}; dkim=fail header.d=paypal.com\r\n"
            f"Authentication-Results: {AUTHSERV}; dkim=pass header.d=sender.example\r\n"
            "From: Team <team@sender.example>\r\n"
            "Subject: Dup\r\n\r\nBody\r\n"
        ).encode()
        msg_dup = message_from_bytes(raw_dup)
        self.assertEqual(features.trusted_auth_results(msg_dup, AUTHSERV).dkim_fails, ())
        self.assertNotIn("foreign_brand_dkim_fail", _sig(msg_dup)["signal_codes"])


class Item2BimiAndDkimSelectorTests(unittest.TestCase):
    def test_bimi_parser_and_fail_open_dns_posture(self):
        self.assertEqual(
            passive_intel._parse_bimi_records(["v=BIMI1; l=https://example.org/logo.svg; a=https://example.org/cert.pem"]),
            (True, True),
        )
        self.assertEqual(
            passive_intel._parse_bimi_records(["v=BIMI1; l=https://example.org/logo.svg; a=;"]),
            (True, False),
        )
        self.assertEqual(passive_intel._parse_bimi_records(["v=spf1 ~all"]), (False, False))

        def dns_q(name: str, qtype: str, timeout: float):
            if name.startswith("default._bimi."):
                raise TimeoutError("bimi timed out")
            if qtype == "MX":
                return ["10 mail.acme.org."]
            if name.startswith("_dmarc."):
                return ["v=DMARC1; p=reject"]
            return ["v=spf1 -all"]

        posture = passive_intel.dns_mail_posture("acme.org", dns_query=dns_q)
        self.assertEqual(posture["status"], "ok")
        self.assertFalse(posture["has_bimi"])
        self.assertFalse(posture["bimi_has_vmc"])

    def test_dkim_selector_classification_and_no_hard_floor_lowering(self):
        cases = {
            "s=202604; d=acme.org; b=abc": "dated",
            "s=selector1; d=acme.org; b=abc": "provider_standard",
            "s=marketing-eu; d=acme.org; b=abc": "semantic",
            "s=x9z8q7w6e5r4; d=acme.org; b=abc": "opaque",
        }
        for hdr, expected in cases.items():
            msg = _make_msg(from_hdr="News <news@acme.org>", extra_headers={"DKIM-Signature": hdr})
            info = features.dkim_selector_info(msg, "acme.org")
            self.assertIsNotNone(info)
            self.assertEqual(info["selector_pattern"], expected, hdr)
            self.assertTrue(info["aligned_signature"])

        # Hard rule floor stays locked even with BIMI + dated selector metadata present.
        verdict_obj = types.SimpleNamespace(verdict="safe", confidence=0.99, asks_for={})
        contract = investigator.verify_evidence_contract(
            phase1_level=2,
            phase1_verdict="suspicious",
            inv_result={"verdict": "safe", "confidence": 0.99},
            signals={"hard": True, "hard_hits": ["punycode"], "floor": "suspicious", "auth": {"dmarc": "pass"}},
            verdict_obj=verdict_obj,
            payment={},
            pub_intel={},
            tool_evidence={
                "domain_intel": {
                    "acme.org": {
                        "rdap": {"status": "ok", "age_days": 2000, "young": False},
                        "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject", "has_bimi": True, "bimi_has_vmc": True},
                    }
                },
                "tools_called": ["get_passive_domain_intel"],
                "tool_outcomes": [{"tool": "get_passive_domain_intel", "outcome": "observed"}],
            },
        )
        self.assertEqual(contract["outcome"], "keep_human")
        self.assertIn("hard_signal_floor", contract["blocked_reasons"])


class Item3MultiTenantExclusionTests(unittest.TestCase):
    def test_onmicrosoft_excluded_from_trust_age_and_web_verify(self):
        for dom in ("evil.onmicrosoft.com", "onmicrosoft.com", "foo.onmicrosoft.de", "appspotmail.com"):
            self.assertTrue(features.is_shared_sender_domain(dom), dom)
        self.assertTrue(public_intel.is_multi_tenant_host("evil.onmicrosoft.com"))
        self.assertIn("onmicrosoft.com", public_intel.SHARED_ROOT_HOSTS)

        # Even if RDAP says 20 years old, multi-tenant platforms must never produce aged_domain proof.
        old_entry = {
            "rdap": {"status": "ok", "age_days": 7300, "young": False},
            "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
        }
        self.assertIsNone(investigator._aged_domain_entry({"domain_intel": {"onmicrosoft.com": old_entry}}, "evil.onmicrosoft.com"))
        self.assertIsNone(investigator._valid_aged_domain_proof("onmicrosoft.com", old_entry))
        self.assertIsNone(investigator._valid_aged_domain_proof("evil.onmicrosoft.com", old_entry))

        # web_verify refuses shared/multi-tenant sender domains even with dmarc=pass.
        wv = web_verify.verify_iban_on_sender_domain(
            None,
            "user@own.example",
            iban="NL91ABNA0417164300",
            sender_domain="evil.onmicrosoft.com",
            auth={"dmarc": "pass", "dkim": "pass"},
            cfg={"allow_canonical_domain_fetch": True},
        )
        self.assertFalse(wv["verified"])
        self.assertEqual(wv["reason"], "non_public_domain")

        # Investigator tool annotates shared_platform and age_not_tenant_specific.
        belt = investigator.ToolBelt(
            None,
            None,
            mailbox="user@own.example",
            message_context={"facts": {"from_domain": "evil.onmicrosoft.com", "registrable_domain": "onmicrosoft.com"}},
            allowed_domains={"evil.onmicrosoft.com", "onmicrosoft.com"},
            passive_intel_fn=lambda d: {"domain": d, "public": True, "rdap": {"status": "ok", "age_days": 7300}},
        )
        payload, _meta, count = belt._tool_get_passive_domain_intel({"domain": "evil.onmicrosoft.com"})
        self.assertEqual(count, 1)
        self.assertTrue(payload["shared_platform"])
        self.assertTrue(payload["age_not_tenant_specific"])

    def test_flag_investigation_skips_cold_rdap_for_onmicrosoft(self):
        called = []
        orig_lookup = rdap.lookup_domain_age
        rdap.lookup_domain_age = lambda *a, **kw: called.append(a[1]) or {"status": "unavailable"}
        fake_store = types.SimpleNamespace(shape_link_history=lambda *a, **kw: set())
        fake_decision = types.SimpleNamespace(
            level=1, action="flag_only", alert=True, floor="review", reason="test",
            route="review", reasons=["test"], bill=None, colour="yellow",
        )
        fake_verdict = types.SimpleNamespace(
            verdict="safe", confidence=0.9, asks_for={}, category="other", reasons=[],
        )
        try:
            msg = _make_msg(from_hdr="Tenant <t@evil.onmicrosoft.com>")
            sig = _sig(msg)
            flag_investigation.investigate(
                fake_store,
                uid=1,
                validity=1,
                msg=msg,
                facts=sig["facts"],
                sig=sig,
                decision=fake_decision,
                verdict=fake_verdict,
                relation={},
                payment={},
                vt=[],
                message_id="<test-1@evil.onmicrosoft.com>",
                attachments=[],
                verify_floor=lambda *a, **kw: "safe",
                authserv=AUTHSERV,
                own_domain=OWN_DOMAIN,
                allow_dns=True,
                allow_rdap=True,
            )
            self.assertEqual(called, [])
        finally:
            rdap.lookup_domain_age = orig_lookup


class Item4UrlObfuscationTests(unittest.TestCase):
    def test_url_userinfo_is_lowerable_review_and_upgrades_on_deceptive_link(self):
        msg = _make_msg(
            body_html='<a href="https://paypal.com@evil.example/login">Sign in</a>',
            body_text="Sign in",
        )
        res = _sig(msg)
        self.assertIn("url_userinfo", res["signal_codes"])
        self.assertEqual(res["floor"], "review")
        self.assertFalse(res["hard"])
        self.assertNotIn("url_userinfo", policy.HIGH_CONFIDENCE_HARD_CODES)

        action, colour, basis = investigator.upgrade_action(
            1, 3, signals=res, payment={}, pub_intel={}, asks={"credentials": True},
        )
        self.assertEqual((action, colour, basis), ("move_review", "red", "deceptive_link"))

        # @ in path or query must NOT trigger url_userinfo.
        msg_ok = _make_msg(
            body_html='<a href="https://acme.example/user?email=a@b.example">Profile</a>',
            body_text="Profile",
        )
        self.assertNotIn("url_userinfo", _sig(msg_ok)["signal_codes"])

    def test_url_ip_host_ipv4_ipv6_and_local_suppression(self):
        for url in ("http://198.51.100.42/login", "http://[2001:db8::1]/login"):
            msg = _make_msg(body_html=f'<a href="{url}">Open</a>', body_text="Open")
            res = _sig(msg)
            self.assertIn("url_ip_host", res["signal_codes"], url)
            self.assertEqual(res["floor"], "review")
            self.assertFalse(res["hard"])

        # External sender linking to private IP -> flagged (review, hard=False).
        msg_priv_ext = _make_msg(
            from_hdr="Ext <e@ext.example>",
            body_html='<a href="http://192.168.1.5/admin">Open</a>',
            body_text="Open",
        )
        self.assertIn("url_ip_host", _sig(msg_priv_ext)["signal_codes"])

        # Authenticated local submission linking to private IP -> suppressed.
        msg_priv_local = _make_msg(
            from_hdr=f"Ops <ops@{OWN_DOMAIN}>",
            ar=f"{AUTHSERV}; auth=pass smtp.auth=ops@{OWN_DOMAIN}",
            body_html='<a href="http://192.168.1.5/admin">Open</a>',
            body_text="Open",
        )
        res_local = _sig(msg_priv_local)
        self.assertNotIn("url_ip_host", res_local["signal_codes"])

        # QR and attachment link IP literals are also detected.
        msg_qr = _make_msg(body_text="Scan code")
        self.assertIn("url_ip_host", _sig(msg_qr, qr_hosts=("203.0.113.9",))["signal_codes"])
        msg_att = _make_msg(body_text="See PDF")
        self.assertIn(
            "url_ip_host",
            _sig(msg_att, attachment_findings={"pdf_uri_hosts": ["198.51.100.77"]})["signal_codes"],
        )


class Item5HomoglyphAndMixedScriptTests(unittest.TestCase):
    def test_mixed_script_and_zero_width_brand_spoofing_caught(self):
        spoof_cyr = "\u0420\u0430yPal"  # Cyrillic Р + а + Latin yPal
        self.assertTrue(features.mentions_brand(spoof_cyr, ("PayPal",)))
        self.assertIn("PayPal", brand_domains.claimed(spoof_cyr, BRAND_DOMAINS))
        msg_cyr = _make_msg(from_hdr=f"{spoof_cyr} <billing@evil.example>")
        res_cyr = _sig(msg_cyr)
        self.assertIn("brand_mismatch", res_cyr["signal_codes"])
        self.assertIn("mixed_script_display", res_cyr["signal_codes"])
        self.assertEqual(res_cyr["floor"], "review")
        self.assertFalse(res_cyr["hard"])

        spoof_zw = "P\u200bayPal"
        self.assertTrue(features.mentions_brand(spoof_zw, ("PayPal",)))
        res_zw = _sig(_make_msg(from_hdr=f"{spoof_zw} <billing@evil.example>"))
        self.assertIn("brand_mismatch", res_zw["signal_codes"])
        self.assertIn("mixed_script_display", res_zw["signal_codes"])

    def test_legitimate_non_latin_diacritics_and_bilingual_names_not_flagged(self):
        for name in ("Иван Петров", "Νίκος Παπαδόπουλος", "Müller GmbH", "Renée", "Иван (Ivan)"):
            obf = features.detect_display_script_obfuscation(name)
            self.assertFalse(obf["detected"], name)
            res = _sig(_make_msg(from_hdr=f"{name} <contact@legit.example>"))
            self.assertNotIn("mixed_script_display", res["signal_codes"], name)


class Item6ImgAltAndLinkSummaryTests(unittest.TestCase):
    def test_img_alt_mismatch_caught_and_comment_safety_preserved(self):
        html_img_only = '<a href="https://evil.example/go"><img src="x.png" alt="https://ing.nl/login"></a>'
        msg1 = _make_msg(body_html=html_img_only, body_text="Open")
        res1 = _sig(msg1)
        self.assertIn("link_text_mismatch", res1["signal_codes"])

        html_mixed = '<a href="https://evil.example/go"><img src="x.png" alt="https://ing.nl/login">Click</a>'
        msg2 = _make_msg(body_html=html_mixed, body_text="Open")
        res2 = _sig(msg2)
        self.assertIn("link_text_mismatch", res2["signal_codes"])

        html_comment_safe = (
            '<img src="x.png" alt="<!--">'
            '<a href="https://evil.example/go"><img src="y.png" alt="https://ing.nl/login"></a>'
        )
        msg3 = _make_msg(body_html=html_comment_safe, body_text="Open")
        self.assertIn("link_text_mismatch", _sig(msg3)["signal_codes"])

    def test_link_role_summary_never_treats_user_hosted_buckets_as_benign(self):
        links = [
            {"href": "https://acme.example/home", "anchor": "Home"},
            {"href": "https://acme.example/unsubscribe?u=1", "anchor": "Unsubscribe"},
            {"href": "https://storage.googleapis.com/bucket/doc.pdf", "anchor": "Invoice"},
            {"href": "https://firebasestorage.googleapis.com/v0/b/app/o/login", "anchor": "Login"},
            {"href": "https://acct.blob.core.windows.net/x/y", "anchor": "File"},
            {"href": "https://s3.amazonaws.com/b/k", "anchor": "Doc"},
            {"href": "https://pub-123.r2.dev/verify", "anchor": "Verify"},
            {"href": "https://partner.example/login", "anchor": "Portal"},
        ]
        summary = features.summarize_link_roles(links, from_domain="acme.example")
        self.assertEqual(summary["total"], 8)
        self.assertEqual(summary["footer_links"], 1)
        self.assertEqual(summary["content_links"], 7)
        self.assertEqual(summary["same_sender_or_brand"], 1)
        self.assertEqual(summary["user_hosted_saas_links"], 5)
        self.assertEqual(summary["external_content_links"], 1)
        self.assertEqual(summary["sensitive_path_links"], 3)
        self.assertIn("partner.example", summary["external_content_domains"])

        # Surfaced in Stage 1 prompt and Stage 2 dossier.
        msg = _make_msg(from_hdr="Acme <a@acme.example>")
        s1_prompt = classify.build_prompt(
            features.sender_facts(msg, BRANDS),
            {"spf": "pass", "dkim": "pass", "dmarc": "pass", "stamped": True},
            {"hits": [], "rspamd": {}},
            "Body",
            links,
            [],
            4000,
            brand_domains=BRAND_DOMAINS,
        )
        self.assertIn("Link-overzicht:", s1_prompt)
        self.assertIn("cloud/saas=5", s1_prompt)

        s2_prompt = investigator.build_investigator_initial_prompt(
            nonce="n1",
            facts=features.sender_facts(msg, BRANDS),
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            signals={"signal_codes": [], "hits": []},
            verdict_obj=None,
            decision=types.SimpleNamespace(level=0),
            body="Body",
            links=links,
            msg=msg,
        )
        self.assertIn('"link_summary"', s2_prompt)
        self.assertIn('"user_hosted_saas_links": 5', s2_prompt)


class Item7RdapNoAgeTests(unittest.TestCase):
    def test_rdap_differentiates_registered_no_age_from_404_not_found(self):
        now = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
        no_age = rdap.fetch_domain_age(
            "example.nl",
            transport=lambda u, t: (200, json.dumps({"ldhName": "example.nl", "events": []}).encode()),
            now=now,
        )
        self.assertEqual(no_age["status"], "registered_no_age")

        missing = rdap.fetch_domain_age("example.nl", transport=lambda u, t: (404, b""), now=now)
        self.assertEqual(missing["status"], "not_found")

        bad_json = rdap.fetch_domain_age("example.nl", transport=lambda u, t: (200, b"[]"), now=now)
        self.assertEqual(bad_json["status"], "unavailable")

        # CT fallback allowed on registered_no_age, blocked on HTTP 404 not_found.
        ct_old = {"ct_status": "ok", "ct_age_days": 800, "ct_young": False}
        dns_ok = {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"}
        proof_ok = investigator._valid_aged_domain_proof(
            "example.nl",
            {"rdap": {"status": "registered_no_age"}, "ct": ct_old, "dns": dns_ok},
        )
        self.assertIsNotNone(proof_ok)
        self.assertEqual(proof_ok["age_source"], "ct")

        proof_blocked = investigator._valid_aged_domain_proof(
            "example.nl",
            {"rdap": {"status": "not_found"}, "ct": ct_old, "dns": dns_ok},
        )
        self.assertIsNone(proof_blocked)

        # Tool outcome classifies registered_no_age as observed.
        outcome = investigator.ToolBelt._classify_tool_outcome(
            "get_passive_domain_intel",
            {"ok": True, "intel": {"rdap": {"status": "registered_no_age"}}},
            1,
        )
        self.assertEqual(outcome, "observed")


class Item8DualUseDomainsTests(unittest.TestCase):
    def test_eu_isp_and_shared_mailbox_domains_and_local_part_role(self):
        for dom in ("t-online.de", "online.de", "freenet.de", "arcor.de", "bluewin.ch", "orange.fr", "laposte.net"):
            self.assertIn(dom, features.FREEMAIL, dom)
            self.assertIn(dom, tone.CONSUMER_DOMAINS, dom)
        # vodafone.de stays a brand domain, never added to FREEMAIL/SHARED sets.
        self.assertNotIn("vodafone.de", features.FREEMAIL)
        self.assertNotIn("vodafone.de", features.SHARED_MAILBOX_DOMAINS)
        self.assertNotIn("vodafone.de", features.SHARED_SENDER_DOMAINS)

        # Shared mailbox providers cannot cross-aggregate trust, while facts["freemail"] stays False
        # and is_shared_sender_domain("posteo.de") stays False to preserve personal_domain_lookalike.
        old_entry = {
            "rdap": {"status": "ok", "age_days": 5000, "young": False},
            "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
        }
        for dom in ("fastmail.com", "outlook.de", "posteo.de"):
            self.assertTrue(features.is_shared_mailbox_domain(dom), dom)
            self.assertIsNone(investigator._valid_aged_domain_proof(dom, old_entry), dom)
            wv = web_verify.verify_iban_on_sender_domain(
                None,
                "user@own.example",
                iban="NL91ABNA0417164300",
                sender_domain=dom,
                auth={"dmarc": "pass", "dkim": "pass"},
                cfg={"allow_canonical_domain_fetch": True},
            )
            self.assertEqual(wv["reason"], "non_public_domain", dom)
            msg = _make_msg(from_hdr=f"Alice <alice@{dom}>")
            self.assertFalse(features.sender_facts(msg)["freemail"], dom)
        self.assertFalse(features.is_shared_sender_domain("posteo.de"))

        self.assertEqual(
            features.dual_use_sender_context("support@t-online.de"),
            {"shared_mailbox_domain": True, "local_part_role": "service_role"},
        )
        self.assertEqual(
            features.dual_use_sender_context("max.mustermann@t-online.de"),
            {"shared_mailbox_domain": True, "local_part_role": "personal_pattern"},
        )
        self.assertIsNone(features.dual_use_sender_context("billing@private-company.example"))


class VocabularyAndPairedSequenceTests(unittest.TestCase):
    def test_new_signal_codes_registered_across_i18n_and_metrics(self):
        new_codes = {"foreign_brand_dkim_fail", "url_userinfo", "url_ip_host", "mixed_script_display"}
        self.assertTrue(new_codes.issubset(pipeline_metrics.ENUMS["signals"]))
        self.assertTrue(new_codes.issubset(signals.CALIBRATION_SIGNAL_CODES))
        for mod in (i18n_en, i18n_nl, i18n_de):
            self.assertTrue(new_codes.issubset(mod.STRINGS["DIAGNOSTICS_CHECKS"]))
            self.assertTrue(new_codes.issubset(mod.STRINGS["SIGNAL_LABELS"]))
        # Exact trilingual key parity.
        self.assertEqual(set(i18n_en.STRINGS["DIAGNOSTICS_CHECKS"]), set(i18n_nl.STRINGS["DIAGNOSTICS_CHECKS"]))
        self.assertEqual(set(i18n_en.STRINGS["DIAGNOSTICS_CHECKS"]), set(i18n_de.STRINGS["DIAGNOSTICS_CHECKS"]))
        self.assertEqual(set(i18n_en.STRINGS["SIGNAL_LABELS"]), set(i18n_nl.STRINGS["SIGNAL_LABELS"]))
        self.assertEqual(set(i18n_en.STRINGS["SIGNAL_LABELS"]), set(i18n_de.STRINGS["SIGNAL_LABELS"]))

    def test_paired_conversation_sequence_routine_vs_sensor_pivots(self):
        # Shared benign history (both sequences start identically) + missing-history check.
        base_ar = (
            f"{AUTHSERV}; spf=pass smtp.mailfrom=vendor.example; "
            "dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example"
        )
        benign_rel = {"in": 5, "out": 3, "in_junk": 0, "first_seen": (datetime.now(timezone.utc) - timedelta(days=120)).isoformat()}
        msg_benign = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            ar=base_ar,
            body_html='<a href="https://vendor.example/invoice/101">View invoice</a>',
            body_text="View invoice",
        )
        # Missing history and established history both stay safe before pivot.
        res_missing = _sig(msg_benign)
        res_before = _sig(msg_benign, relation=benign_rel)
        self.assertEqual(res_missing["floor"], "safe")
        self.assertEqual(res_before["floor"], "safe")

        # Sequence A: routine continuation stays safe.
        msg_routine = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            ar=base_ar,
            body_html='<a href="https://vendor.example/invoice/102">View invoice</a>',
            body_text="View invoice",
        )
        res_routine = _sig(msg_routine, relation=benign_rel)
        self.assertEqual(res_routine["floor"], "safe")
        self.assertFalse(res_routine["hard"])

        # Sequence B1: pivot to foreign brand dkim=fail content injection -> lowerable review.
        msg_pivot_dkim = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            ar=base_ar + "; dkim=fail header.d=paypal.com",
            body_text="Please see forwarded notice.",
        )
        res_pivot_dkim = _sig(msg_pivot_dkim, relation=benign_rel)
        self.assertEqual(res_pivot_dkim["floor"], "review")
        self.assertFalse(res_pivot_dkim["hard"])
        self.assertIn("foreign_brand_dkim_fail", res_pivot_dkim["signal_codes"])

        # Sequence B2: pivot to url_userinfo deceptive link -> lowerable review + upgradeable to deceptive_link.
        msg_pivot_url = _make_msg(
            from_hdr="Billing <billing@vendor.example>",
            ar=base_ar,
            body_html='<a href="https://paypal.com@evil.example/login">Verify payment</a>',
            body_text="Verify payment",
        )
        res_pivot_url = _sig(msg_pivot_url, relation=benign_rel)
        self.assertEqual(res_pivot_url["floor"], "review")
        self.assertFalse(res_pivot_url["hard"])
        self.assertIn("url_userinfo", res_pivot_url["signal_codes"])

        # Sequence B3: pivot to mixed-script spoofing display name -> lowerable review + brand_mismatch.
        msg_pivot_script = _make_msg(
            from_hdr="\u0420\u0430yPal <billing@vendor.example>",
            ar=base_ar,
            body_text="Urgent verification.",
        )
        res_pivot_script = _sig(msg_pivot_script, relation=benign_rel)
        self.assertEqual(res_pivot_script["floor"], "review")
        self.assertFalse(res_pivot_script["hard"])
        self.assertIn("mixed_script_display", res_pivot_script["signal_codes"])
        self.assertIn("brand_mismatch", res_pivot_script["signal_codes"])

    def test_migration_014_registered_in_integrity(self):
        self.assertIn("deploy/sql/014-rdap-no-age-and-bimi.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/014-rdap-no-age-and-bimi.sql", integrity.PORTAL_ASSETS)


if __name__ == "__main__":
    unittest.main()
