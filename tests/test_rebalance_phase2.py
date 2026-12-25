"""Phase 2 rebalance tests: soften top production FP hard rules + CT-age fallback + review hardening."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import unittest

from dokimasia import brand_domains, classify, investigator, main, signals
from dokimasia.i18n import localize


EDGE = "mail.example.test"
PACK = brand_domains.load_brand_packs(("global", "de"))


def _msg(
    *,
    domain: str = "acme-shop.nl",
    display: str = "Acme Shop",
    subject: str = "Monthly update",
    body: str = "Hello, here is your routine update.",
    html: str | None = None,
    auth: str | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"{display} <hello@{domain}>"
    msg["To"] = "user@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = f"<p2@{domain}>"
    if auth is None:
        msg["Authentication-Results"] = f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from={domain}"
    elif auth:
        msg["Authentication-Results"] = auth
    if html is not None:
        msg.set_content(html, subtype="html")
    else:
        msg.set_content(body)
    return msg


class Phase2RuleSofteningTests(unittest.TestCase):
    def test_personal_domain_lookalike_soft_vs_hard_invariants(self):
        # Ordinary authenticated non-confusable dist2 Dutch domain collision -> soft review (hard=False).
        msg_soft = _msg(domain="mijnkluis.nl", display="MijnKluis")
        sig_soft = signals.rule_signals(
            msg_soft, authserv=EDGE, brand_domains=PACK,
            identity_ctx={"personal_vendor_domains": ["mijnhuis.nl"], "maturity_tier": "cold"},
        )
        self.assertIn("personal_domain_lookalike", sig_soft["signal_codes"])
        self.assertEqual(sig_soft["floor"], "review")
        self.assertFalse(sig_soft["hard"])

        # Visual homoglyphs (both sender-side and target-side), l/i+edit, dist1 typosquats,
        # digit substitutions, hyphen-insertion, token containment, unauth, and shared mailbox stay HARD.
        hard_cases = (
            ("digit_spoof", _msg(domain="bakk3r.nl"), ["bakker.nl"]),
            ("visual_rn_m_sender", _msg(domain="rnakelaar.nl"), ["makelaar.nl"]),
            ("visual_rn_m_target", _msg(domain="amhembv.nl"), ["arnhembv.nl"]),
            ("visual_cl_d_target", _msg(domain="darion.nl"), ["clarion.nl"]),
            ("visual_l_i_exact", _msg(domain="suppller.nl"), ["supplier.nl"]),
            ("visual_l_i_plus_edit", _msg(domain="mijnhulss.nl"), ["mijnhuis.nl"]),
            ("dist1_typosquat", _msg(domain="suplier.nl"), ["supplier.nl"]),
            ("token_containment", _msg(domain="supplier-nl.com"), ["supplier.nl"]),
            ("hyphen_insert", _msg(domain="my-vendor.nl"), ["myvendor.nl"]),
            ("dmarc_none", _msg(domain="mijnkluis.nl", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none"), ["mijnhuis.nl"]),
            ("shared_provider_unauth", _msg(domain="posteo.de", auth=f"{EDGE}; spf=pass; dkim=none; dmarc=none"), ["postnl.nl"]),
        )
        for name, msg, vendors in hard_cases:
            with self.subTest(case=name):
                sig = signals.rule_signals(
                    msg, authserv=EDGE, brand_domains=PACK,
                    identity_ctx={"personal_vendor_domains": vendors, "maturity_tier": "cold"},
                )
                self.assertIn("personal_domain_lookalike", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

        # §3.1: authenticated consumer mailbox provider (posteo.de with DMARC pass) stops firing
        # personal_domain_lookalike against unrelated personal vendors (postnl.nl).
        sig_auth_shared = signals.rule_signals(
            _msg(domain="posteo.de", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from=posteo.de"),
            authserv=EDGE, brand_domains=PACK,
            identity_ctx={"personal_vendor_domains": ["postnl.nl"], "maturity_tier": "cold"},
        )
        self.assertNotIn("personal_domain_lookalike", sig_auth_shared["signal_codes"])

    def test_personal_display_impersonation_soft_for_authenticated_business_hard_for_freemail_or_unauth(self):
        collisions = [{"addr": "jan@bekend-bedrijf.nl", "registrable_domain": "bekend-bedrijf.nl"}]
        # Authenticated cold non-freemail business domain -> soft review (hard=False).
        sig_soft = signals.rule_signals(
            _msg(domain="partner-bedrijf.nl", display="Jan de Vries"),
            authserv=EDGE, brand_domains=PACK,
            identity_ctx={"display_name_collisions": collisions, "maturity_tier": "cold"},
        )
        self.assertIn("personal_display_impersonation", sig_soft["signal_codes"])
        self.assertEqual(sig_soft["floor"], "review")
        self.assertFalse(sig_soft["hard"])

        # Freemail, shared mailbox, punycode, or missing DMARC pass stays HARD.
        for name, msg in (
            ("freemail", _msg(domain="gmail.com", display="Jan de Vries")),
            ("shared_mailbox", _msg(domain="posteo.de", display="Jan de Vries")),
            ("punycode", _msg(domain="xn--partner-8xa.nl", display="Jan de Vries")),
            ("dmarc_none", _msg(domain="partner-bedrijf.nl", display="Jan de Vries",
                                auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none")),
        ):
            with self.subTest(case=name):
                sig = signals.rule_signals(
                    msg, authserv=EDGE, brand_domains=PACK,
                    identity_ctx={"display_name_collisions": collisions, "maturity_tier": "cold"},
                )
                self.assertIn("personal_display_impersonation", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

    def test_geekom_and_deka_subdomains_route_to_lookalike_domain_soft_while_claims_and_homoglyphs_stay_hard(self):
        for dom in ("geekom.de", "news.geekom.de", "mail.deka.de"):
            with self.subTest(domain=dom):
                sig = signals.rule_signals(_msg(domain=dom, display="Customer Desk"), authserv=EDGE, brand_domains=PACK)
                self.assertIn("lookalike_domain_soft", sig["signal_codes"])
                self.assertNotIn("lookalike_domain", sig["signal_codes"])
                self.assertEqual(sig["floor"], "review")
                self.assertFalse(sig["hard"])

        # Brand claim on subdomain, l<->i dist2 spoof (aiilanz.de), or typo/fail stays strictly hard.
        brands_with_allianz = {**PACK, "Allianz": ("allianz.de",)}
        for name, msg in (
            ("deka_sub_claims_edeka", _msg(domain="mail.deka.de", display="EDEKA Kundenservice")),
            ("deka_sub_body_edeka", _msg(domain="mail.deka.de", body="Your EDEKA bonus points are ready")),
            ("geekom_claims_telekom", _msg(domain="geekom.de", display="Telekom Billing")),
            ("telek0m_typo", _msg(domain="telek0m.de", display="Telekom")),
            ("allianz_li_homoglyph", _msg(domain="alilanz.de", display="Customer Desk")),
        ):
            with self.subTest(case=name):
                sig = signals.rule_signals(msg, authserv=EDGE, brand_domains=brands_with_allianz)
                self.assertIn("lookalike_domain", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

    def test_opaque_first_party_click_wrapper_soft_and_corroboration_vs_bypasses_hard(self):
        # Uncataloged first-party newsletter click wrapper (with List-Unsubscribe) -> soft opaque_click_wrapper.
        msg_soft = _msg(
            domain="acme-shop.nl",
            html='<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
        )
        msg_soft["List-Unsubscribe"] = "<mailto:unsub@acme-shop.nl>"
        sig_soft = signals.rule_signals(msg_soft, authserv=EDGE, brand_domains=PACK)
        self.assertIn("opaque_click_wrapper", sig_soft["signal_codes"])
        self.assertNotIn("link_text_mismatch", sig_soft["signal_codes"])
        self.assertEqual(sig_soft["floor"], "review")
        self.assertFalse(sig_soft["hard"])
        # Passive CNAME lookup still runs for opaque_click_wrapper.
        cname_ctx = main.enrich_link_host_context(
            sig_soft, facts=sig_soft["facts"],
            cname_lookup=lambda h: {"host": h, "status": "ok", "chain": ["esp.example.net"],
                                    "terminal_host": "esp.example.net", "terminal_domain": "example.net",
                                    "esp_tracker": True, "esp_name": "CustomESP"},
        )
        self.assertEqual(len(cname_ctx), 1)
        self.assertEqual(cname_ctx[0]["host"], "click.custom-esp.de")

        # 1. Cold unproven sender MUST NOT auto-clear opaque_click_wrapper!
        r_cold = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_soft,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
            payment={"changed": False, "accounts": [], "anchor_status": "missing"},
            inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["sender:acme-shop.nl"]},
            tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(r_cold["outcome"], "keep_human")

        # 2. Established sender history (in_n >= 3, in_junk == 0) + grounding tool clears cleanly!
        r_est = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_soft,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
            payment={"changed": False, "accounts": [], "anchor_status": "missing"},
            relation={"in_n": 5, "out_n": 0, "in_junk": 0},
            inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["sender:acme-shop.nl"]},
            tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(r_est["outcome"], "soft_clear")

        # 3. CNAME ESP tracker (via production key link_host_enrichment) + aged sender domain (>=365d) clears;
        # CNAME ESP without aged domain, missing link_mismatch_hosts, or any uncorroborated 2nd host stays blocked!
        sig_with_cname = dict(sig_soft, link_host_enrichment=cname_ctx)
        r_cname_unaged = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_with_cname,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
            payment={"changed": False, "accounts": [], "anchor_status": "missing"},
            inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["cname"]},
            tool_evidence={"tools_called": ["get_passive_domain_intel"]},
        )
        self.assertEqual(r_cname_unaged["outcome"], "keep_human")

        aged_sender_ev = {
            "tools_called": ["get_passive_domain_intel"],
            "domain_intel": {
                "acme-shop.nl": {
                    "domain": "acme-shop.nl", "rdap_young": False, "ct_young": False,
                    "rdap": {"status": "unavailable", "age_days": None, "young": False},
                    "ct": {"ct_status": "ok", "ct_age_days": 800, "ct_young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "vt": {"malicious": 0, "suspicious": 0},
                }
            },
        }
        r_cname_aged = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_with_cname,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
            payment={"changed": False, "accounts": [], "anchor_status": "missing"},
            inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["cname"]},
            tool_evidence=aged_sender_ev,
        )
        self.assertEqual(r_cname_aged["outcome"], "soft_clear")

        # Multi-host smuggling: 1 ESP host + 1 non-ESP host, or 1 unenriched 2nd host, or missing host list -> BLOCKED!
        for bad_name, bad_sig in (
            ("second_host_non_esp", dict(
                sig_soft,
                link_mismatch_hosts=["click.custom-esp.de", "evil-click.xyz"],
                link_host_enrichment=[
                    cname_ctx[0],
                    {"host": "evil-click.xyz", "status": "none", "esp_tracker": False},
                ],
            )),
            ("second_host_unenriched", dict(
                sig_soft,
                link_mismatch_hosts=["click.custom-esp.de", "evil-click.xyz"],
                link_host_enrichment=cname_ctx,
            )),
            ("missing_mismatch_hosts", dict(
                sig_soft,
                link_mismatch_hosts=[],
                link_host_enrichment=cname_ctx,
            )),
        ):
            with self.subTest(multi_host=bad_name):
                r_bad = investigator.verify_evidence_contract(
                    phase1_level=1, phase1_verdict="safe",
                    signals=bad_sig,
                    verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
                    payment={"changed": False, "accounts": [], "anchor_status": "missing"},
                    inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["cname"]},
                    tool_evidence=aged_sender_ev,
                )
                self.assertEqual(r_bad["outcome"], "keep_human")

        # 4. Isolated opaque_click_wrapper stays inbox-flagged red rather than independently moving to quarantine.
        self.assertEqual(
            investigator.upgrade_action(1, 3, signals=sig_soft, payment={}),
            ("flag_only", "red", "uncorroborated"),
        )

        # 5. All adversarial bypass attempts MUST stay HARD link_text_mismatch!
        def _bulk(html: str, *, extra_headers: dict[str, str] | None = None, domain: str = "acme-shop.nl"):
            m = _msg(domain=domain, html=html)
            m["List-Unsubscribe"] = "<mailto:unsub@acme-shop.nl>"
            for k, v in (extra_headers or {}).items():
                m[k] = v
            return m

        msg_prec_only = _msg(
            domain="acme-shop.nl",
            html='<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
        )
        msg_prec_only["Precedence"] = "bulk"

        hard_link_msgs = [
            ("non_bulk_correspondence", _msg(
                domain="acme-shop.nl",
                html='<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
            )),
            ("bare_precedence_bulk_only", msg_prec_only),
            ("cross_domain_reply_to", _bulk(
                '<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
                extra_headers={"Reply-To": "support@attacker.net"},
            )),
            ("multi_addr_cross_domain_reply_to", _bulk(
                '<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
                extra_headers={"Reply-To": "desk@acme-shop.nl, evil@attacker.net"},
            )),
            ("auth_login_path", _bulk(
                '<a href="https://click.custom-esp.de/login/verify">https://www.acme-shop.nl/order</a>',
            )),
            ("percent_encoded_login", _bulk(
                '<a href="https://click.custom-esp.de/%6c%6f%67%69%6e">https://www.acme-shop.nl/order</a>',
            )),
            ("query_next_login", _bulk(
                '<a href="https://click.custom-esp.de/c/1?next=login">https://www.acme-shop.nl/order</a>',
            )),
            ("anchor_login_path", _bulk(
                '<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/login</a>',
            )),
            ("userinfo_obfuscation", _bulk(
                '<a href="https://acme-shop.nl@evil-click.de/c/1">https://www.acme-shop.nl/order</a>',
            )),
            ("dotdot_path", _bulk(
                '<a href="https://click.custom-esp.de/a/../b">https://www.acme-shop.nl/order</a>',
            )),
            ("exact_host_parent_getresponse", _bulk(
                '<a href="https://forms.getresponse.com/c/123">https://www.acme-shop.nl/order</a>',
            )),
            ("abused_saas_sites_google", _bulk(
                '<a href="https://sites.google.com/view/promo">https://www.acme-shop.nl/order</a>',
            )),
            ("shared_mailbox_sender", _bulk(
                '<a href="https://click.custom-esp.de/c/123">https://fastmail.com/order</a>',
                domain="fastmail.com",
            )),
            ("spoofed_esp_subdomain", _bulk(
                '<a href="https://news.sendibt2.com.evil.org/tr/cl/1">https://acme-shop.nl/</a>',
            )),
            ("spoofed_esp_lookalike", _bulk(
                '<a href="https://news.sendibt23.com/tr/cl/1">https://acme-shop.nl/</a>',
            )),
            ("conflicting_target", _bulk(
                '<a href="https://click.custom-esp.de/c?url=https://evil.org/">https://acme-shop.nl/</a>',
            )),
            ("foreign_brand_anchor", _bulk(
                '<a href="https://click.custom-esp.de/c/1">https://www.paypal.com/</a>',
            )),
            ("shortener", _bulk(
                '<a href="https://bit.ly/abc">https://acme-shop.nl/</a>',
            )),
        ]
        for name, m in hard_link_msgs:
            with self.subTest(case=name):
                sig = signals.rule_signals(m, authserv=EDGE, brand_domains=PACK)
                self.assertIn("link_text_mismatch", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

    def test_ct_age_fallback_drop_catch_block_and_impersonation_correspondence_gate(self):
        eu_ct_intel = {
            "domain_intel": {
                "geekom.de": {
                    "domain": "geekom.de", "rdap_young": False, "ct_young": False,
                    "rdap": {"status": "unavailable", "age_days": None, "young": False},
                    "ct": {"ct_status": "ok", "ct_age_days": 1100, "ct_young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "vt": {"malicious": 0, "suspicious": 0},
                }
            }
        }
        inv_safe = {"verdict": "safe", "confidence": 0.94, "evidence_refs": ["passive_intel:geekom.de"]}
        v_clean = classify.Verdict(verdict="safe", confidence=0.92, category="newsletter")
        base_sig = {
            "floor": "review", "hard": False, "hard_hits": [],
            "signal_codes": ["lookalike_domain_soft"],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_domain": "geekom.de", "registrable_domain": "geekom.de", "freemail": False},
        }

        # 1. Soft lookalike clears via Contract 2b using CT age >= 365d when RDAP omits creation date.
        r_ct = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=base_sig, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_ct["outcome"], "soft_clear")
        self.assertEqual(r_ct["reason"], "passive_domain_aged_corroboration")

        # 2. Drop-catch / re-registration defense (Blocker #1): RDAP age=120d (<365d) MUST NEVER fall back to stale CT!
        drop_catch_intel = {
            "domain_intel": {
                "geekom.de": {
                    "domain": "geekom.de", "rdap_young": False, "ct_young": False,
                    "rdap": {"status": "ok", "age_days": 120, "young": False},
                    "ct": {"ct_status": "ok", "ct_age_days": 2000, "ct_young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "vt": {"malicious": 0, "suspicious": 0},
                }
            }
        }
        r_drop = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=base_sig, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=drop_catch_intel,
        )
        self.assertEqual(r_drop["outcome"], "keep_human")
        self.assertEqual(r_drop["reason"], "lookalike_unproven_domain")

        # 3. Cold personal_display_impersonation on aged third-party domain MUST NOT clear via Contract 2b (Blocker #2)!
        sig_imp = dict(base_sig, signal_codes=["personal_display_impersonation"])
        r_imp_cold = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_imp, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_imp_cold["outcome"], "keep_human")
        self.assertEqual(r_imp_cold["reason"], "impersonation_unproven_sender")

        # 4. Soft personal_display_impersonation clears ONLY with mailbox-scoped correspondence (>=14d org baseline).
        old_first_seen = (datetime.now(timezone.utc) - timedelta(days=60)).date().isoformat()
        r_imp_org = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_imp, verdict_obj=v_clean, payment={},
            inv_result=inv_safe,
            domain_relation={"dom": "geekom.de", "in_n": 5, "out_n": 0, "in_junk": 0, "first_seen": old_first_seen},
        )
        self.assertEqual(r_imp_org["outcome"], "soft_clear")
        self.assertEqual(r_imp_org["reason"], "org_baseline_corroboration")

        # 5. Paired pivot: compromised established domain with credential ask stays strictly blocked!
        v_pivot = classify.Verdict(verdict="safe", confidence=0.92, category="correspondence", asks_for={"credentials": True})
        r_pivot = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_imp, verdict_obj=v_pivot, payment={},
            inv_result=inv_safe,
            domain_relation={"dom": "geekom.de", "in_n": 5, "out_n": 0, "in_junk": 0, "first_seen": old_first_seen},
        )
        self.assertEqual(r_pivot["outcome"], "keep_human")
        self.assertEqual(r_pivot["reason"], "impersonation_guard_blocked")

    def test_hit_localization_en_de(self):
        for lang, expected_lk, expected_wrap in (
            ("en", "possible lookalike domain (needs review) geekom.de ~ telekom.de",
             "link text acme-shop.nl goes via opaque click host click.custom-esp.de (needs review)"),
            ("de", "Mögliche ähnliche Domain (Prüfung nötig) geekom.de ~ telekom.de",
             "Linktext acme-shop.nl läuft über undurchsichtigen Click-Host click.custom-esp.de (Prüfung nötig)"),
        ):
            self.assertEqual(
                localize.localize_signal_text("mogelijk lijken-op-domein (controle nodig) geekom.de ~ telekom.de", lang),
                expected_lk,
            )
            self.assertEqual(
                localize.localize_signal_text("linktekst acme-shop.nl loopt via ondoorzichtige clickhost click.custom-esp.de (controle nodig)", lang),
                expected_wrap,
            )


if __name__ == "__main__":
    unittest.main()
