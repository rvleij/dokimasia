"""PR 3 (v2026.12.21) tests: shared-provider rule, brand_mismatch decoupling, narrowed lookalike/link_text_mismatch, outage-safe CT/RDAP, transient payment-link replay, and multi-IBAN clarity."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email import message_from_bytes
import email.policy
from hashlib import sha256
import json
import os
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from dokimasia import (
    bills,
    brand_domains,
    classify,
    escalation,
    features,
    investigation_evidence,
    investigator,
    investigator_worker,
    passive_intel,
    policy,
    rdap,
    signals,
)

EDGE = "mx.local"
PACK = brand_domains.load_brand_packs(("global", "nl", "de"))


def _msg(raw: str):
    return message_from_bytes(raw.encode("utf-8"), policy=email.policy.default)


def _mail(
    *,
    from_hdr: str,
    subject: str = "Update",
    body: str = "Hello, here is the update.",
    auth_hdr: str = "",
    extra_headers: str = "",
    html: str = "",
    attach_csv: bool = False,
):
    auth_line = f"Authentication-Results: {auth_hdr}\r\n" if auth_hdr else ""
    hdrs = (
        f"From: {from_hdr}\r\n"
        f"To: User <user@example.test>\r\n"
        f"Subject: {subject}\r\n"
        f"Message-ID: <pr3-test@example.test>\r\n"
        f"{auth_line}"
        f"{extra_headers}"
        "MIME-Version: 1.0\r\n"
    )
    if attach_csv:
        raw = (
            hdrs
            + 'Content-Type: multipart/mixed; boundary="B1"\r\n\r\n'
            + "--B1\r\n"
            + "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            + body + "\r\n"
            + "--B1\r\n"
            + 'Content-Type: text/csv; name="details.csv"\r\n'
            + 'Content-Disposition: attachment; filename="details.csv"\r\n\r\n'
            + "id,status\r\n1,ok\r\n"
            + "--B1--\r\n"
        )
    elif html:
        raw = (
            hdrs
            + "Content-Type: text/html; charset=utf-8\r\n\r\n"
            + html
        )
    else:
        raw = (
            hdrs
            + "Content-Type: text/plain; charset=utf-8\r\n\r\n"
            + body
        )
    return _msg(raw)


class TestPR3EvidenceBasedReview(unittest.TestCase):
    def test_31_shared_provider_stops_typosquat_while_brand_mismatch_stays_active(self):
        # Routine authenticated posteo.de mail with CSV attachment, external link, and emoji -> safe (zero lookalike!).
        m_ok = _mail(
            from_hdr="Robin Friend <friend@posteo.de>",
            subject="Merry Christmas! 🙂",
            body="Here is the table https://docs.example/notes",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass header.from=posteo.de",
            attach_csv=True,
        )
        sig_ok = signals.rule_signals(
            m_ok, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK,
            identity_ctx={"personal_vendor_domains": ["postnl.nl"]},
        )
        self.assertNotIn("lookalike_domain", sig_ok["signal_codes"])
        self.assertNotIn("personal_domain_lookalike", sig_ok["signal_codes"])
        self.assertFalse(sig_ok["hard"])
        self.assertEqual(sig_ok["floor"], "safe")

        # Paired adversarial: posteo.de claiming PostNL in display name MUST fire brand_mismatch!
        m_impersonate = _mail(
            from_hdr="PostNL Bezorgservice <scam@posteo.de>",
            subject="Uw pakket wacht",
            body="Bevestig uw adres.",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass header.from=posteo.de",
        )
        sig_imp = signals.rule_signals(
            m_impersonate, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK,
        )
        self.assertIn("brand_mismatch", sig_imp["signal_codes"])
        self.assertEqual(sig_imp["floor"], "review")
        self.assertNotIn("lookalike_domain", sig_imp["signal_codes"])

        # Adversarial: typosquats of shared providers, subdomains, unauthenticated posteo.de -> HARD lookalike_domain!
        for label, dom, auth_hdr in (
            ("typosquat_tld", "posteo.org", f"{EDGE}; dmarc=pass header.from=posteo.org"),
            ("digit_spoof", "poste0.de", f"{EDGE}; dmarc=pass header.from=poste0.de"),
            ("brand_spoof", "postn1.nl", f"{EDGE}; dmarc=pass header.from=postn1.nl"),
            ("subdomain", "mail.posteo.de", f"{EDGE}; dmarc=pass header.from=mail.posteo.de"),
            ("unauth_posteo", "posteo.de", f"{EDGE}; dmarc=fail header.from=posteo.de"),
            ("no_auth_posteo", "posteo.de", ""),
        ):
            with self.subTest(case=label):
                m_bad = _mail(from_hdr=f"User <a@{dom}>", auth_hdr=auth_hdr)
                sig_bad = signals.rule_signals(
                    m_bad, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK,
                )
                self.assertIn("lookalike_domain", sig_bad["signal_codes"], label)
                self.assertTrue(sig_bad["hard"], label)
                self.assertEqual(sig_bad["floor"], "suspicious", label)

        # Multi-From with posteo.de must also stay HARD.
        m_multi = _mail(
            from_hdr="A <a@posteo.de>, B <b@posteo.de>",
            auth_hdr=f"{EDGE}; dmarc=pass header.from=posteo.de",
        )
        sig_multi = signals.rule_signals(
            m_multi, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK,
        )
        self.assertIn("lookalike_domain", sig_multi["signal_codes"])
        self.assertTrue(sig_multi["hard"])

    def test_32_lookalike_short_token_fix_and_evidence_narrowing(self):
        # Short-token bug fix: g6forum.de must NEVER match 1-char shortener g.co!
        self.assertIsNone(signals.lookalike("g6forum.de", ("g.co", "t.co", "x.com")))
        self.assertEqual(signals.lookalike("ing-login.nl", ("ing.nl",)), "ing.nl")

        custom_brands = {
            "IONOS": ("ionos.co.uk", "ionos.de"),
            "TUI": ("tui.at", "tui.de"),
            "Kaufland": ("kaufland.com", "kaufland.de"),
            "PayPal": ("paypal.com",),
            "Microsoft": ("microsoft.com",),
        }

        # Non-confusable DMARC=pass dist1 (sonos.com ~ ionos.co.uk) -> lookalike_domain_soft!
        m_sonos = _mail(
            from_hdr="Sonos Audio <news@sonos.com>",
            subject="New speaker release",
            body="Discover our latest soundbar.",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=sonos.com; dmarc=pass header.from=sonos.com",
        )
        sig_sonos = signals.rule_signals(
            m_sonos, authserv=EDGE, brands=tuple(custom_brands.keys()), brand_domains=custom_brands,
        )
        self.assertIn("lookalike_domain_soft", sig_sonos["signal_codes"])
        self.assertNotIn("lookalike_domain", sig_sonos["signal_codes"])
        self.assertFalse(sig_sonos["hard"])
        self.assertEqual(sig_sonos["floor"], "review")

        # Non-lure DMARC=pass <brand>-<word> (news-tui.com) free of contradictory claims -> lookalike_domain_soft!
        m_tui = _mail(
            from_hdr="Holiday Deals <newsletter@news-tui.com>",
            subject="Summer travel ideas",
            body="Explore sunny beaches in Crete.",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=news-tui.com; dmarc=pass header.from=news-tui.com",
        )
        sig_tui = signals.rule_signals(
            m_tui, authserv=EDGE, brands=tuple(custom_brands.keys()), brand_domains=custom_brands,
        )
        self.assertIn("lookalike_domain_soft", sig_tui["signal_codes"])
        self.assertFalse(sig_tui["hard"])
        self.assertEqual(sig_tui["floor"], "review")

        # Post-ask re-hardening: if the same softened <brand>-<word> domain asks for credentials -> HARD lookalike_domain!
        v_cred = classify.Verdict(
            verdict="review", confidence=0.82, category="notification",
            asks_for={"credentials": True}, sender_brand_fit="unknown",
        )
        assess = escalation.assess_contact(
            signals=sig_tui, verdict=v_cred, body="Sign in now.", links=[], attachments=[],
            personal_score=0, facts=sig_tui["facts"], payment={},
        )
        sig_rehard, dec_rehard = escalation.contact_decision(v_cred, sig_tui, assess)
        self.assertIn("lookalike_domain", sig_rehard["signal_codes"])
        self.assertNotIn("lookalike_domain_soft", sig_rehard["signal_codes"])
        self.assertTrue(sig_rehard["hard"])
        self.assertEqual(sig_rehard["floor"], "suspicious")
        self.assertEqual(dec_rehard.level, 2)
        self.assertNotIn("lookalike_soft_detail", sig_rehard)
        self.assertFalse(any(str(h).startswith("mogelijk lijken-op-domein (controle nodig)") for h in sig_rehard["hits"]))

        # Re-hardening also fires on manual_payment_request even if asks_for["payment"] is False.
        v_manual_pay = classify.Verdict(verdict="safe", confidence=0.85, payment_kind="manual_payment_request")
        sig_mp, dec_mp = escalation.contact_decision(v_manual_pay, sig_tui, {"evidence": []})
        self.assertIn("lookalike_domain", sig_mp["signal_codes"])
        self.assertTrue(sig_mp["hard"])
        self.assertEqual(dec_mp.level, 2)

        # Adversarial phishing domains stay HARD immediately (even with DMARC=pass and neutral display name!):
        for label, dom, auth_hdr in (
            ("lure_token_verify", "paypal-verify.com", f"{EDGE}; dmarc=pass header.from=paypal-verify.com"),
            ("lure_token_de_paket", "paypal-paket.de", f"{EDGE}; dmarc=pass header.from=paypal-paket.de"),
            ("lure_token_nl_veilig", "paypal-veilig.nl", f"{EDGE}; dmarc=pass header.from=paypal-veilig.nl"),
            ("visual_homoglyph", "rnicrosoft.com", f"{EDGE}; dmarc=pass header.from=rnicrosoft.com"),
            ("punycode", "xn--paypal-x.com", f"{EDGE}; dmarc=pass header.from=xn--paypal-x.com"),
            ("unauth_dist1", "sonos.com", f"{EDGE}; dmarc=none"),
        ):
            with self.subTest(case=label):
                m_adv = _mail(from_hdr=f"Info <info@{dom}>", auth_hdr=auth_hdr)
                sig_adv = signals.rule_signals(
                    m_adv, authserv=EDGE, brands=tuple(custom_brands.keys()), brand_domains=custom_brands,
                )
                self.assertIn("lookalike_domain", sig_adv["signal_codes"], label)
                self.assertTrue(sig_adv["hard"], label)
                self.assertEqual(sig_adv["floor"], "suspicious", label)

    def test_33_link_text_mismatch_narrowing_and_newsletter_stage2_clearance(self):
        # Bulk DMARC=pass newsletter wrapping non-brand partner/social anchors through ONE consistent tracker -> soft!
        m_news = _mail(
            from_hdr="Shop News <news@shop-alpha.org>",
            subject="Weekly highlights",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org",
            extra_headers="List-Unsubscribe: <mailto:unsub@shop-alpha.org>\r\n",
            html=(
                '<html><body>'
                '<a href="https://click.esp-alpha.org/trk/1">https://www.facebook.com/shopalpha</a>'
                '<a href="https://click.esp-alpha.org/trk/2">https://www.partner-blog.org/post</a>'
                '</body></html>'
            ),
        )
        sig_news = signals.rule_signals(m_news, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("opaque_click_wrapper", sig_news["signal_codes"])
        self.assertNotIn("link_text_mismatch", sig_news["signal_codes"])
        self.assertFalse(sig_news["hard"])
        self.assertEqual(sig_news["floor"], "review")

        # Same-SLD different-TLD (komoot.com -> komoot.de) with DMARC=pass -> soft opaque_click_wrapper!
        m_tld = _mail(
            from_hdr="Trail App <hello@trail-app.com>",
            subject="Your route",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=trail-app.com; dmarc=pass header.from=trail-app.com",
            html='<html><body><a href="https://www.trail-app.de/tour/123">https://www.trail-app.com/tour/123</a></body></html>',
        )
        sig_tld = signals.rule_signals(m_tld, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("opaque_click_wrapper", sig_tld["signal_codes"])
        self.assertNotIn("link_text_mismatch", sig_tld["signal_codes"])
        self.assertFalse(sig_tld["hard"])

        # Adversarial cases MUST stay HARD link_text_mismatch:
        # 1. Foreign protected brand anchor (PayPal)
        m_foreign = _mail(
            from_hdr="Shop News <news@shop-alpha.org>",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org",
            extra_headers="List-Unsubscribe: <mailto:unsub@shop-alpha.org>\r\n",
            html='<html><body><a href="https://click.esp-alpha.org/trk/1">https://www.paypal.com/myaccount</a></body></html>',
        )
        sig_foreign = signals.rule_signals(m_foreign, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("link_text_mismatch", sig_foreign["signal_codes"])
        self.assertTrue(sig_foreign["hard"])

        # 2. Two different mismatch hosts (inconsistent tracker routing)
        m_two_hosts = _mail(
            from_hdr="Shop News <news@shop-alpha.org>",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org",
            extra_headers="List-Unsubscribe: <mailto:unsub@shop-alpha.org>\r\n",
            html=(
                '<html><body>'
                '<a href="https://click.esp-alpha.org/trk/1">https://www.facebook.com/a</a>'
                '<a href="https://sneaky.other-host.org/trk/2">https://www.partner-blog.org/b</a>'
                '</body></html>'
            ),
        )
        sig_two = signals.rule_signals(m_two_hosts, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("link_text_mismatch", sig_two["signal_codes"])
        self.assertTrue(sig_two["hard"])

        # 3. Unwrapped conflicting destination
        m_unwrap = _mail(
            from_hdr="Shop News <news@shop-alpha.org>",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org",
            extra_headers="List-Unsubscribe: <mailto:unsub@shop-alpha.org>\r\n",
            html='<html><body><a href="https://click.esp-alpha.org/?url=https://evil-phish.org/x">https://www.partner-blog.org/b</a></body></html>',
        )
        sig_unwrap = signals.rule_signals(m_unwrap, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("link_text_mismatch", sig_unwrap["signal_codes"])
        self.assertTrue(sig_unwrap["hard"])

        # 4. Multi-tenant hosting suffix (e.g. azurewebsites.net) MUST stay HARD link_text_mismatch!
        m_mt = _mail(
            from_hdr="Shop News <news@shop-alpha.org>",
            auth_hdr=f"{EDGE}; spf=pass; dkim=pass header.d=shop-alpha.org; dmarc=pass header.from=shop-alpha.org",
            extra_headers="List-Unsubscribe: <mailto:unsub@shop-alpha.org>\r\n",
            html='<html><body><a href="https://evil.azurewebsites.net/trk/1">https://www.partner-blog.org/b</a></body></html>',
        )
        sig_mt = signals.rule_signals(m_mt, authserv=EDGE, brands=tuple(PACK.keys()), brand_domains=PACK)
        self.assertIn("link_text_mismatch", sig_mt["signal_codes"])
        self.assertTrue(sig_mt["hard"])

        # Stage-2 clearance for DMARC=pass bulk newsletter with ZERO Sent replies:
        # 1) Cold aged sender ONLY (unproven click-tracker host esp-alpha.org) MUST NOT clear!
        v_safe = classify.Verdict(verdict="safe", confidence=0.92, category="newsletter")
        inv_safe = {"verdict": "safe", "confidence": 0.93, "summary": "Legitimate newsletter.", "reasoning": [], "evidence_refs": []}
        sender_only_ev = {
            "tool_outcomes": [
                {"tool": "get_passive_domain_intel", "status": "observed", "items": 1, "complete": True},
            ],
            "domain_intel": {
                "shop-alpha.org": {
                    "public": True,
                    "rdap": {"status": "ok", "age_days": 900, "young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"ct_status": "ok", "ct_age_days": 800, "ct_young": False},
                    "young_domain": False,
                },
            },
        }
        res_unproven_tracker = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_news, verdict_obj=v_safe,
            payment={}, inv_result=inv_safe, tool_evidence=sender_only_ev,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
        )
        self.assertEqual(res_unproven_tracker["outcome"], "keep_human")

        # 2) Both sender domain AND click-tracker host proven aged -> clears with ZERO Sent replies!
        aged_both_ev = {
            "tool_outcomes": [
                {"tool": "get_passive_domain_intel", "status": "observed", "items": 2, "complete": True},
            ],
            "domain_intel": {
                **sender_only_ev["domain_intel"],
                "esp-alpha.org": {
                    "public": True,
                    "rdap": {"status": "ok", "age_days": 1200, "young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"ct_status": "ok", "ct_age_days": 1100, "ct_young": False},
                    "young_domain": False,
                },
            },
        }
        res_clear = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_news, verdict_obj=v_safe,
            payment={}, inv_result=inv_safe, tool_evidence=aged_both_ev,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
        )
        self.assertEqual(res_clear["outcome"], "soft_clear")

        # 3) Precedence: bulk alone (without List-Unsubscribe/List-Id/Feedback-ID) MUST NOT satisfy bulk_aged_ok!
        sig_prec_only = {**sig_news, "bulk": "precedence", "bulk_esp_header": False}
        res_prec = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_prec_only, verdict_obj=v_safe,
            payment={}, inv_result=inv_safe, tool_evidence=aged_both_ev,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
        )
        self.assertEqual(res_prec["outcome"], "keep_human")

        # 4) Outage safety (§3.4): if RDAP and CT are unavailable (5xx outage), MUST NOT clear!
        outage_ev = {
            "tool_outcomes": [
                {"tool": "get_passive_domain_intel", "status": "observed", "items": 1, "complete": True},
            ],
            "domain_intel": {
                "shop-alpha.org": {
                    "public": True,
                    "rdap": {"status": "unavailable", "reason": "unsupported_tld", "young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"ct_status": "unavailable", "reason": "http_5xx", "ct_young": False},
                    "young_domain": False,
                },
            },
        }
        res_outage = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_news, verdict_obj=v_safe,
            payment={}, inv_result=inv_safe, tool_evidence=outage_ev,
            relation={"in_n": 1, "out_n": 0, "in_junk": 0},
        )
        self.assertEqual(res_outage["outcome"], "keep_human")

    def test_34_outage_safe_rdap_and_ct_retry_ttl(self):
        # Distinct RDAP failure reasons (note: use non-reserved public TLD like example-shop.org for public_registration).
        r_502 = rdap.fetch_domain_age("vendor-test.com", transport=lambda u, t: (502, b""), bootstrap={"com": "https://rdap.verisign.com/com/v1"})
        self.assertEqual((r_502["status"], r_502["reason"]), ("unavailable", "http_5xx"))
        r_404 = rdap.fetch_domain_age("vendor-test.com", transport=lambda u, t: (404, b""), bootstrap={"com": "https://rdap.verisign.com/com/v1"})
        self.assertEqual((r_404["status"], r_404["reason"]), ("not_found", "authoritative_not_found"))
        r_unsup = rdap.fetch_domain_age("vendor-test.de", transport=lambda u, t: (200, b"{}"), bootstrap={"com": "https://rdap.verisign.com/com/v1"})
        self.assertEqual((r_unsup["status"], r_unsup["reason"]), ("unavailable", "unsupported_tld"))
        r_no_age = rdap.fetch_domain_age(
            "vendor-test.com",
            transport=lambda u, t: (200, json.dumps({"objectClassName": "domain", "ldhName": "vendor-test.com", "events": []}).encode()),
            bootstrap={"com": "https://rdap.verisign.com/com/v1"},
        )
        self.assertEqual((r_no_age["status"], r_no_age["reason"]), ("registered_no_age", "registered_no_age"))

        # Distinct CT failure reasons.
        ct_502 = passive_intel.fetch_ct_first_seen("vendor-test.de", transport=lambda u, t: (502, b"Bad Gateway"))
        self.assertEqual((ct_502["ct_status"], ct_502["reason"]), ("unavailable", "http_5xx"))
        ct_empty = passive_intel.fetch_ct_first_seen("vendor-test.de", transport=lambda u, t: (200, b"[]"))
        self.assertEqual((ct_empty["ct_status"], ct_empty["reason"]), ("not_found", "ct_empty"))
        ct_bad = passive_intel.fetch_ct_first_seen("vendor-test.de", transport=lambda u, t: (200, b"<html>502</html>"))
        self.assertEqual((ct_bad["ct_status"], ct_bad["reason"]), ("unavailable", "invalid_response"))

        # Real PG 20-minute transient CT retry preserving cached DNS posture (when DOKIMASIA_DSN is available).
        dsn = os.environ.get("DOKIMASIA_DSN", "").strip()
        if dsn:
            import psycopg2
            from dokimasia import migrate
            from dokimasia.store import migrate_schema

            init_conn = psycopg2.connect(dsn)
            try:
                init_conn.autocommit = True
                migrate.ensure_roles_and_schema(init_conn, allow_nologin_cards=True)
                migrate_schema(init_conn, commit="test-pr3")
            finally:
                init_conn.close()

            conn = psycopg2.connect(dsn)
            try:
                dom = "pr3-ct-retry-check.de"
                mb = "pr3-ct-retry@example.test"
                with conn, conn.cursor() as cur:
                    cur.execute("DELETE FROM dokimasia.passive_domain_cache WHERE domain = %s", (dom,))
                    cur.execute("DELETE FROM dokimasia.passive_domain_quota WHERE mailbox = %s", (mb,))
                store_stub = SimpleNamespace(db=conn, dsn=dsn, mailbox=mb)
                dns_calls = []
                ct_calls = []

                def fake_dns(name, qtype, _timeout=None):
                    dns_calls.append((name, qtype))
                    if qtype == "MX":
                        return ["10 mx.pr3-ct-retry-check.de"]
                    if qtype == "TXT" and name.startswith("_dmarc."):
                        return ["v=DMARC1; p=reject"]
                    if qtype == "TXT":
                        return ["v=spf1 mx -all"]
                    return []

                t0 = datetime(2026, 12, 25, 12, 0, tzinfo=timezone.utc)
                # T=0: crt.sh returns 502 -> cached unavailable with real DNS posture.
                b0 = passive_intel.lookup_domain_bundle(
                    store_stub, dom, dns_query=fake_dns,
                    ct_transport=lambda u, t: (ct_calls.append("t0") or (502, b"")),
                    now=t0,
                )
                self.assertEqual(b0["ct"]["ct_status"], "unavailable")
                self.assertEqual(b0["ct"].get("reason"), "http_5xx")
                self.assertTrue(b0["dns"]["has_dmarc"])
                dns_after_t0 = len(dns_calls)

                # T+10m (< 20m retry TTL): returns cached without hitting CT or DNS!
                b10 = passive_intel.lookup_domain_bundle(
                    store_stub, dom, dns_query=fake_dns,
                    ct_transport=lambda u, t: (ct_calls.append("t10") or (200, b"[]")),
                    now=t0 + timedelta(minutes=10),
                )
                self.assertTrue(b10["cached"])
                self.assertEqual(len(ct_calls), 1)
                self.assertEqual(len(dns_calls), dns_after_t0)

                # T+25m (> 20m retry TTL, < 24h DNS cache): retries CT (now 200 OK!) while preserving cached DNS!
                old_cert = json.dumps([{"not_before": "2022-01-01T00:00:00"}]).encode()
                b25 = passive_intel.lookup_domain_bundle(
                    store_stub, dom, dns_query=fake_dns,
                    ct_transport=lambda u, t: (ct_calls.append("t25") or (200, old_cert)),
                    now=t0 + timedelta(minutes=25),
                )
                self.assertEqual(b25["ct"]["ct_status"], "ok")
                self.assertGreater(b25["ct"]["ct_age_days"], 365)
                self.assertTrue(b25["dns"]["has_dmarc"])
                self.assertEqual(len(ct_calls), 2)
                self.assertEqual(len(dns_calls), dns_after_t0)  # DNS reused from cache!

                with conn, conn.cursor() as cur:
                    cur.execute("DELETE FROM dokimasia.passive_domain_cache WHERE domain = %s", (dom,))
                    cur.execute("DELETE FROM dokimasia.passive_domain_quota WHERE mailbox = %s", (mb,))
            finally:
                conn.close()

    def test_35_transient_payment_link_reconstruction_on_replay(self):
        long_pad = "a" * 340
        clean_long_url = f"https://billing.vendor.example/track?tok={long_pad}&ok=1"
        raw_msg = (
            "From: Billing <billing@vendor.example>\r\n"
            "To: User <user@example.test>\r\n"
            "Subject: Monthly invoice\r\n"
            "Message-ID: <bill-35@vendor.example>\r\n"
            f"Authentication-Results: {EDGE}; spf=pass; dkim=pass header.d=vendor.example; dmarc=pass header.from=vendor.example\r\n"
            "MIME-Version: 1.0\r\n"
            "Content-Type: text/html; charset=utf-8\r\n\r\n"
            f'<html><body>Your invoice is ready. <a href="{clean_long_url}">View invoice</a></body></html>'
        )
        raw_bytes = raw_msg.encode("utf-8")
        msg = _msg(raw_msg)
        cfg = SimpleNamespace(imap=SimpleNamespace(authserv_id=EDGE))
        facts = features.sender_facts(msg)
        sig = signals.rule_signals(msg, authserv=EDGE)
        links = features.extract_links(msg, 25, include_plain=True)
        verdict = classify.Verdict(verdict="safe", confidence=0.92, category="bill", payment_kind="routine_invoice")
        dec = policy.Decision("flag_only", alert=True, kind="review", colour="yellow", level=1, reasons=["bill"])
        pay = {
            "changed": False, "uncertain": False, "anchor_status": "missing",
            "accounts": [], "anchors": [], "unknown_accounts": [], "attachment_coverage": [],
        }
        snap = investigation_evidence.snapshot(
            signals=sig, verdict=verdict, payment=pay, links=links, history=set(), incomplete=False, max_links=25,
        )
        payload = investigator_worker.build_job_payload(
            facts=facts, auth=sig["auth"], signals=sig, verdict=verdict, decision=dec,
            links=links, attachments=[], payment=pay, evidence_snapshot=snap, max_links=25,
            delivery_sha256=sha256(raw_bytes).hexdigest(),
        )
        # Stored payload stays compact (<= 300 chars) and flags payment_link_text_clipped!
        self.assertEqual(len(payload["links"][0]["href"]), investigation_evidence.HREF_LIMIT)
        self.assertTrue(payload.get("inspection_incomplete"))
        self.assertEqual(payload.get("inspection_incomplete_reasons"), ["payment_link_text_clipped"])

        # Replay reconstruction verifies digest/auth/prefix/host and clears ONLY payment_link_text_clipped!
        recon_links, recon_hist, cleared = investigation_evidence.reconstruct_payment_links(
            payload, cfg=cfg, mailbox="user@example.test", raw=raw_bytes, msg=msg, verdict=verdict,
        )
        self.assertTrue(cleared)
        self.assertEqual(recon_links[0]["href"], clean_long_url)
        reasons_after = investigation_evidence.replay_incomplete_reasons(
            payload, cfg=cfg, mailbox="user@example.test", raw=raw_bytes, msg=msg,
            human=False, history=recon_hist, verdict=verdict, reconstructed_links=recon_links,
        )
        self.assertEqual(reasons_after, [])
        self.assertFalse(escalation._has_external_payment_link(recon_links, "vendor.example", recon_hist))

        # Adversarial 1: external /pay token hidden past char 300 MUST be caught on reconstructed full link!
        evil_long_url = f"https://external-pay.example/r?tok={long_pad}&action=payment"
        raw_evil = raw_msg.replace(clean_long_url, evil_long_url)
        raw_evil_b = raw_evil.encode("utf-8")
        msg_evil = _msg(raw_evil)
        links_evil = features.extract_links(msg_evil, 25, include_plain=True)
        snap_evil = investigation_evidence.snapshot(
            signals=sig, verdict=verdict, payment=pay, links=links_evil, history=set(), incomplete=False, max_links=25,
        )
        payload_evil = investigator_worker.build_job_payload(
            facts=facts, auth=sig["auth"], signals=sig, verdict=verdict, decision=dec,
            links=links_evil, attachments=[], payment=pay, evidence_snapshot=snap_evil, max_links=25,
            delivery_sha256=sha256(raw_evil_b).hexdigest(),
        )
        recon_e, hist_e, cleared_e = investigation_evidence.reconstruct_payment_links(
            payload_evil, cfg=cfg, mailbox="user@example.test", raw=raw_evil_b, msg=msg_evil, verdict=verdict,
        )
        self.assertTrue(cleared_e)
        self.assertTrue(escalation._has_external_payment_link(recon_e, "vendor.example", hist_e))

        # Adversarial 2: tampered raw bytes (digest mismatch) MUST fail closed!
        _, _, cleared_tampered = investigation_evidence.reconstruct_payment_links(
            payload, cfg=cfg, mailbox="user@example.test", raw=raw_bytes + b"tampered", msg=msg, verdict=verdict,
        )
        self.assertFalse(cleared_tampered)

        # Adversarial 3: soft-limit truncation during replay extraction MUST fail closed (features.message_decoding active)!
        orig_extract = features.extract_links

        def _extract_with_soft_limit(*args, **kwargs):
            features._note_soft_limit("url_count")
            return orig_extract(*args, **kwargs)

        with patch.object(features, "extract_links", side_effect=_extract_with_soft_limit):
            _, _, cleared_soft_limit = investigation_evidence.reconstruct_payment_links(
                payload, cfg=cfg, mailbox="user@example.test", raw=raw_bytes, msg=msg, verdict=verdict,
            )
        self.assertFalse(cleared_soft_limit)

    def test_36_multi_iban_clarity_and_shadow_non_iban_auth(self):
        # Repeated copies of ONE IBAN (body + attachment) -> clean (uncertain=False)!
        iban_a = "NL91ABNA0417164300"
        iban_b = "NL20INGB0001234567"
        pay_dup = bills.payment_deviation(
            [{"iban": iban_a, "source": "received_body"}, {"iban": iban_a, "source": "received_attachment"}],
            [], mailbox="u@example.test", from_addr="b@vendor.example", message_id="<m1>",
        )
        self.assertFalse(pay_dup["uncertain"])
        self.assertNotIn("uncertain_reason", pay_dup)

        # Multiple distinct IBANs (A + B) -> uncertain=True with explicit multi_iban_ambiguous reason!
        pay_multi = bills.payment_deviation(
            [{"iban": iban_a, "source": "received_attachment"}, {"iban": iban_b, "source": "received_attachment"}],
            [], mailbox="u@example.test", from_addr="b@vendor.example", message_id="<m2>",
        )
        self.assertTrue(pay_multi["uncertain"])
        self.assertEqual(pay_multi.get("uncertain_reason"), "multi_iban_ambiguous")
        self.assertIn("2", pay_multi["explanation"])

        # Multi-IBAN auto-observation stays OFF -> Stage-2 MUST NOT observe/clear A+B (blocks A+B -> pay-B-alone)!
        v_bill = classify.Verdict(verdict="safe", confidence=0.95, category="bill", payment_kind="routine_invoice")
        inv_bill = {
            "verdict": "safe", "confidence": 0.95, "iban_context_logical": True,
            "summary": "Multi-bank invoice", "reasoning": [], "evidence_refs": [],
        }
        sig_bill = {
            "floor": "review", "hard": False, "hard_hits": [], "signal_codes": [],
            "auth": {"spf": "pass", "dkim": "pass", "dkim_aligned": True, "dmarc": "pass", "stamped": True},
            "facts": {"from_domain": "vendor.example", "registrable_domain": "vendor.example", "freemail": False},
        }
        res_multi = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_bill, verdict_obj=v_bill,
            payment=pay_multi, inv_result=inv_bill,
            tool_evidence={"tools_called": ["get_baselines_and_payments"]},
            relation={"in_n": 5, "out_n": 2, "in_junk": 0},
        )
        self.assertEqual(res_multi["outcome"], "keep_human")

        # Live payment_auth_satisfied stays strict for dmarc=none without verified anchor; shadow helper requires explicit_none!
        auth_dmarc_none = {
            "spf": "pass", "dkim": "pass", "dkim_aligned": True,
            "dmarc": "none", "dmarc_reason": "explicit_none", "stamped": True,
        }
        self.assertFalse(bills.payment_auth_satisfied(auth_dmarc_none, verified_anchor_match=False))
        self.assertTrue(bills.payment_auth_shadow_candidate(auth_dmarc_none, {"accounts": []}, v_bill))
        self.assertFalse(bills.payment_auth_shadow_candidate(auth_dmarc_none, pay_dup, v_bill))
        self.assertFalse(bills.payment_auth_shadow_candidate(auth_dmarc_none, {"accounts": [], "uncertain": True}, v_bill))
        for bad_reason in ("absent", "alignment_rejected", "malformed", "unavailable", ""):
            self.assertFalse(
                bills.payment_auth_shadow_candidate(
                    {**auth_dmarc_none, "dmarc_reason": bad_reason}, {"accounts": []}, v_bill,
                ),
                bad_reason,
            )


if __name__ == "__main__":
    unittest.main()
