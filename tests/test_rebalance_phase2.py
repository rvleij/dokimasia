"""Phase 2 rebalance tests: soften top production FP hard rules + CT-age fallback."""
from __future__ import annotations

from email.message import EmailMessage
import unittest

from dokimasia import brand_domains, classify, investigator, main, signals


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
        # Ordinary authenticated non-confusable Dutch domain collision -> soft review (hard=False).
        msg_soft = _msg(domain="mijnkluis.nl", display="MijnKluis")
        sig_soft = signals.rule_signals(
            msg_soft, authserv=EDGE, brand_domains=PACK,
            identity_ctx={"personal_vendor_domains": ["mijnhuis.nl"], "maturity_tier": "cold"},
        )
        self.assertIn("personal_domain_lookalike", sig_soft["signal_codes"])
        self.assertEqual(sig_soft["floor"], "review")
        self.assertFalse(sig_soft["hard"])

        # Visual homoglyphs, digit substitutions, hyphen-insertion, l<->i homoglyph, token containment, unauth, and shared mailbox stay HARD.
        hard_cases = (
            ("digit_spoof", _msg(domain="bakk3r.nl"), ["bakker.nl"]),
            ("visual_rn_m", _msg(domain="rnakelaar.nl"), ["makelaar.nl"]),
            ("visual_l_i", _msg(domain="suppller.nl"), ["supplier.nl"]),
            ("token_containment", _msg(domain="supplier-nl.com"), ["supplier.nl"]),
            ("hyphen_insert", _msg(domain="my-vendor.nl"), ["myvendor.nl"]),
            ("dmarc_none", _msg(domain="mijnkluis.nl", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none"), ["mijnhuis.nl"]),
            ("shared_provider", _msg(domain="posteo.de"), ["postnl.nl"]),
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

        # Freemail, shared mailbox, or missing DMARC pass stays HARD.
        for name, msg in (
            ("freemail", _msg(domain="gmail.com", display="Jan de Vries")),
            ("shared_mailbox", _msg(domain="posteo.de", display="Jan de Vries")),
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

    def test_geekom_and_deka_subdomains_route_to_lookalike_domain_soft_while_claims_stay_hard(self):
        for dom in ("geekom.de", "news.geekom.de", "mail.deka.de"):
            with self.subTest(domain=dom):
                sig = signals.rule_signals(_msg(domain=dom, display="Customer Desk"), authserv=EDGE, brand_domains=PACK)
                self.assertIn("lookalike_domain_soft", sig["signal_codes"])
                self.assertNotIn("lookalike_domain", sig["signal_codes"])
                self.assertEqual(sig["floor"], "review")
                self.assertFalse(sig["hard"])

        # Brand claim on subdomain or typo/fail stays strictly hard.
        for name, msg in (
            ("deka_sub_claims_edeka", _msg(domain="mail.deka.de", display="EDEKA Kundenservice")),
            ("deka_sub_body_edeka", _msg(domain="mail.deka.de", body="Your EDEKA bonus points are ready")),
            ("geekom_claims_telekom", _msg(domain="geekom.de", display="Telekom Billing")),
            ("telek0m_typo", _msg(domain="telek0m.de", display="Telekom")),
        ):
            with self.subTest(case=name):
                sig = signals.rule_signals(msg, authserv=EDGE, brand_domains=PACK)
                self.assertIn("lookalike_domain", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

    def test_opaque_first_party_click_wrapper_soft_vs_spoofed_or_conflicting_hard(self):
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

        # Grounded Investigator clears opaque_click_wrapper cleanly.
        r_clear = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_soft,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.94, category="newsletter"),
            payment={"changed": False, "accounts": [], "anchor_status": "missing"},
            inv_result={"verdict": "safe", "confidence": 0.93, "evidence_refs": ["sender:acme-shop.nl"]},
            tool_evidence={"tools_called": ["get_sender_history"]},
        )
        self.assertEqual(r_clear["outcome"], "soft_clear")
        self.assertEqual(r_clear["reason"], "ai_lowering_allowed")

        # Upgrade corroboration still treats opaque_click_wrapper as deceptive_link if Investigator says phishing.
        self.assertEqual(
            investigator.upgrade_action(1, 3, signals=sig_soft, payment={}),
            ("move_review", "red", "deceptive_link"),
        )

        # Non-bulk correspondence, cross-domain Reply-To, /login path, spoofed ESP hosts,
        # conflicting targets, foreign anchors, shorteners all stay HARD link_text_mismatch.
        msg_nonbulk = _msg(
            domain="acme-shop.nl",
            html='<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
        )
        msg_reply_redir = _msg(
            domain="acme-shop.nl",
            html='<a href="https://click.custom-esp.de/c/abc123">https://www.acme-shop.nl/order</a>',
        )
        msg_reply_redir["List-Unsubscribe"] = "<mailto:unsub@acme-shop.nl>"
        msg_reply_redir["Reply-To"] = "support@attacker.net"
        msg_login = _msg(
            domain="acme-shop.nl",
            html='<a href="https://click.custom-esp.de/login/verify">https://www.acme-shop.nl/account</a>',
        )
        msg_login["List-Unsubscribe"] = "<mailto:unsub@acme-shop.nl>"

        hard_link_msgs = [
            ("non_bulk_correspondence", msg_nonbulk),
            ("cross_domain_reply_to", msg_reply_redir),
            ("auth_login_path", msg_login),
        ]
        for name, html in (
            ("spoofed_esp_subdomain", '<a href="https://news.sendibt2.com.evil.org/tr/cl/1">https://acme-shop.nl/</a>'),
            ("spoofed_esp_lookalike", '<a href="https://news.sendibt23.com/tr/cl/1">https://acme-shop.nl/</a>'),
            ("conflicting_target", '<a href="https://click.custom-esp.de/c?url=https://evil.org/">https://acme-shop.nl/</a>'),
            ("foreign_brand_anchor", '<a href="https://click.custom-esp.de/c/1">https://www.paypal.com/</a>'),
            ("shortener", '<a href="https://bit.ly/abc">https://acme-shop.nl/</a>'),
        ):
            m = _msg(domain="acme-shop.nl", html=html)
            m["List-Unsubscribe"] = "<mailto:unsub@acme-shop.nl>"
            hard_link_msgs.append((name, m))

        for name, m in hard_link_msgs:
            with self.subTest(case=name):
                sig = signals.rule_signals(m, authserv=EDGE, brand_domains=PACK)
                self.assertIn("link_text_mismatch", sig["signal_codes"])
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])

    def test_ct_age_fallback_and_isolated_impersonation_contract2b_and_double_cue_block(self):
        # EU/GDPR domain (.de / .nl) where RDAP omits creation date, but CT proves >= 365d + clean DNS.
        eu_ct_intel = {
            "domain_intel": {
                "geekom.de": {
                    "domain": "geekom.de",
                    "rdap_young": False,
                    "ct_young": False,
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

        # 1. Soft lookalike clears via Contract 2b using CT age >= 365d when RDAP is unavailable.
        r_ct = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=base_sig, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_ct["outcome"], "soft_clear")
        self.assertEqual(r_ct["reason"], "passive_domain_aged_corroboration")

        # 2. Isolated soft personal_display_impersonation also clears via Contract 2b with CT >= 365d.
        sig_imp = dict(base_sig, signal_codes=["personal_display_impersonation"])
        r_imp = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_imp, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_imp["outcome"], "soft_clear")
        self.assertEqual(r_imp["reason"], "passive_domain_aged_corroboration")

        # 3. Combined display impersonation + domain lookalike NEVER clears via Contract 2b.
        sig_double = dict(base_sig, signal_codes=["personal_display_impersonation", "personal_domain_lookalike"])
        r_double = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_double, verdict_obj=v_clean, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_double["outcome"], "keep_human")
        self.assertEqual(r_double["reason"], "lookalike_unproven_domain")

        # 4. Paired pivot: compromised aged domain with sensitive ask stays strictly blocked!
        v_pivot = classify.Verdict(verdict="safe", confidence=0.92, category="correspondence", asks_for={"credentials": True})
        r_pivot = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe",
            signals=sig_imp, verdict_obj=v_pivot, payment={},
            inv_result=inv_safe, tool_evidence=eu_ct_intel,
        )
        self.assertEqual(r_pivot["outcome"], "keep_human")
        self.assertEqual(r_pivot["reason"], "impersonation_guard_blocked")


if __name__ == "__main__":
    unittest.main()
