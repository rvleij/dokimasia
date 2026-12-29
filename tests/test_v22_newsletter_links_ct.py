"""v2026.12.22 PR 2 unit, adversarial, and paired-sequence tests.

Covers:
1. Index-stable `extract_links()` + separate bounded `extract_link_occurrences()` scanner.
2. Option B duplicate-`href` fix scoped strictly to `opaque_click_wrapper` (keeping
   `_tracker_decision()` direct suppression strict) and hard `duplicate_label_conflict`.
3. Mandatory `opaque_click_wrapper` contract ordering before all early-return clearance routes
   and finite `opaque_wrapper_*` / `link_mismatch_reasons` diagnostics + Investigator prompt.
4. Observation-only cryptographic `verified_rfc8058_one_click()` matrix and strict live
   invariance (no `dmarc=none` substitution, sensitive terms remain hard).
5. Paired synthetic sequences: benign newsletter buildup vs. compromised signed newsletter
   pivoting to destination conflict, duplicate label conflict, credential/personal-data ask,
   payment change, reply redirect, or conversation pivot (with and without history).
"""
from __future__ import annotations

import unittest
from email.message import EmailMessage

from dokimasia import (
    analysis_schema,
    classify,
    features,
    fp_domains,
    i18n,
    investigator,
    investigator_worker,
    policy,
    review_metrics,
    signals,
)


AUTH_SERV = "mx.receiver.org"
TEST_IBAN = "NL91ABNA0417164300"


def _make_html_msg(
    html_body: str,
    *,
    from_addr: str = "news@magazin-verlag.de",
    reply_to: str | None = None,
    dmarc: str = "pass",
    dkim: str = "pass",
    dkim_d: str | None = None,
    dkim_b: str = "AbCdEfGh",
    add_dkim_sig: bool = True,
    dkim_h: str = "from:to:subject:date:list-unsubscribe:list-unsubscribe-post",
    dkim_extra: str = "",
    list_unsub: str | list[str] | None = "<https://magazin-verlag.de/unsub/abc123>",
    list_unsub_post: str | list[str] | None = "List-Unsubscribe=One-Click",
    extra_html_parts: list[str] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"Redaktion <{from_addr}>"
    msg["To"] = "reader@receiver.org"
    msg["Subject"] = "Wochenausgabe"
    msg["Message-ID"] = "<nl-test-1@magazin-verlag.de>"
    if reply_to:
        msg["Reply-To"] = reply_to
    dom = dkim_d or from_addr.rsplit("@", 1)[-1]
    ar_parts = [f"{AUTH_SERV};"]
    if dkim:
        ar_parts.append(f"dkim={dkim} header.d={dom} header.b={dkim_b};")
    if dmarc:
        ar_parts.append(f"dmarc={dmarc} header.from={from_addr.rsplit('@', 1)[-1]}")
    msg["Authentication-Results"] = " ".join(ar_parts)
    if add_dkim_sig:
        sig_val = f"v=1; a=rsa-sha256; d={dom}; s=s1; h={dkim_h}; {dkim_extra}bh=AAAA; b={dkim_b}ZZZZ"
        msg["DKIM-Signature"] = sig_val
    if list_unsub is not None:
        for val in ([list_unsub] if isinstance(list_unsub, str) else list_unsub):
            msg["List-Unsubscribe"] = val
    if list_unsub_post is not None:
        for val in ([list_unsub_post] if isinstance(list_unsub_post, str) else list_unsub_post):
            msg["List-Unsubscribe-Post"] = val

    msg.set_content("Plain fallback body")
    msg.add_alternative(html_body, subtype="html")
    for extra in extra_html_parts or ():
        part = EmailMessage()
        part.set_content(extra, subtype="html")
        msg.attach(part)
    return msg


def _aged_intel(domain: str, *, age_days: int = 1200) -> dict:
    return {
        "domain": domain,
        "public": True,
        "rdap": {"status": "ok", "age_days": age_days, "young": False},
        "ct": {"ct_status": "ok", "ct_age_days": age_days, "ct_young": False},
        "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
        "vt": {"status": "ok", "malicious": 0, "suspicious": 0, "total": 60},
    }


def _safe_verdict(**kwargs) -> classify.Verdict:
    defaults = dict(
        verdict="safe",
        confidence=0.95,
        asks_for={"credentials": False, "payment": False, "personal_data": False, "off_channel": False},
    )
    defaults.update(kwargs)
    return classify.Verdict(**defaults)


class LinkOccurrenceAndOptionBTests(unittest.TestCase):
    def test_extract_links_index_stability_with_repeated_hrefs(self):
        html = (
            '<html><body>'
            '<a href="https://clicks.esp-vendor.de/u1"><img src="hero.png" alt="Top Story"></a>'
            '<a href="https://clicks.esp-vendor.de/u1">Top Story Headline</a>'
            '<a href="https://magazin-verlag.de/article">Read article</a>'
            '<a href="https://magazin-verlag.de/article">Footer repeat</a>'
            '<a href="https://clicks.esp-vendor.de/u2">https://magazin-verlag.de/issue</a>'
            '</body></html>'
        )
        msg = _make_html_msg(html)
        links = features.extract_links(msg, 25, include_plain=True)
        # First occurrence per unique href preserved in exact order with stable indices.
        self.assertEqual(
            [lnk["href"] for lnk in links],
            [
                "https://clicks.esp-vendor.de/u1",
                "https://magazin-verlag.de/article",
                "https://clicks.esp-vendor.de/u2",
            ],
        )
        self.assertEqual(links[0]["anchor"], "Top Story")
        self.assertEqual(links[2]["anchor"], "https://magazin-verlag.de/issue")

        occ = features.extract_link_occurrences(msg)
        self.assertEqual(occ["total_occurrences"], 5)
        self.assertEqual(occ["unique_hrefs"], 3)
        self.assertTrue(occ["has_duplicate_hrefs"])
        self.assertEqual(occ["duplicate_conflicts"], [])
        self.assertFalse(occ["truncated"])
        self.assertFalse(occ["incomplete"])

    def test_benign_duplicate_href_passes_opaque_wrapper_only_not_direct_provider_suppression(self):
        # 1. Newsletter with benign image+headline duplicate href AND opaque click wrapper:
        #    Must become soft `opaque_click_wrapper` (review, NOT hard link_text_mismatch).
        html = (
            '<html><body>'
            '<a href="https://clicks.esp-vendor.de/hero"><img src="hero.png" alt="Story"></a>'
            '<a href="https://clicks.esp-vendor.de/hero">Story Headline</a>'
            '<a href="https://clicks.esp-vendor.de/home">https://magazin-verlag.de/home</a>'
            '</body></html>'
        )
        msg = _make_html_msg(html)
        res = signals.rule_signals(msg, authserv=AUTH_SERV)
        self.assertIn("opaque_click_wrapper", res["signal_codes"])
        self.assertNotIn("link_text_mismatch", res["signal_codes"])
        self.assertEqual(res["floor"], "review")
        self.assertFalse(res["hard"])

        # 2. Direct silent suppression on a reviewed provider MUST remain strict on duplicate hrefs:
        #    _tracker_decision() uses allow_benign_duplicates=False -> does NOT silently suppress.
        prov_dom = next(iter(fp_domains.CLICK_PATHS))
        prov_path = next(iter(fp_domains.CLICK_PATHS[prov_dom]))
        html_prov = (
            f'<html><body>'
            f'<a href="https://go.{prov_dom}{prov_path}dup1"><img src="a.png" alt="Promo"></a>'
            f'<a href="https://go.{prov_dom}{prov_path}dup1">Promo Headline</a>'
            f'<a href="https://go.{prov_dom}{prov_path}own1">https://magazin-verlag.de/news</a>'
            f'</body></html>'
        )
        msg_prov = _make_html_msg(html_prov)
        res_prov = signals.rule_signals(msg_prov, authserv=AUTH_SERV)
        self.assertIn("incomplete", res_prov.get("tracker_decisions") or ())
        self.assertIn("link_text_mismatch", res_prov["signal_codes"])
        self.assertTrue(res_prov["hard"])

    def test_normal_logo_plus_footer_self_url_is_not_duplicate_conflict(self):
        html = (
            '<html><body>'
            '<a href="https://www.magazin-verlag.de/"><img src="logo.png" alt="Magazin"></a>'
            '<a href="https://www.magazin-verlag.de/">https://www.magazin-verlag.de/</a>'
            '</body></html>'
        )
        msg = _make_html_msg(html)
        occ = features.extract_link_occurrences(msg)
        self.assertEqual(occ["duplicate_conflicts"], [])
        res = signals.rule_signals(msg, authserv=AUTH_SERV)
        self.assertNotIn("link_text_mismatch", res["signal_codes"])

    def test_conflicting_duplicate_url_labels_raise_hard_mismatch_all_variants(self):
        cases = [
            # Order A: benign sender URL then conflicting foreign URL
            (
                "order_benign_then_evil",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href="https://clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>',
                None,
            ),
            # Order B: conflicting foreign URL then benign sender URL
            (
                "order_evil_then_benign",
                '<a href="https://clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>'
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>',
                None,
            ),
            # Same host with different path
            (
                "same_host_diff_path",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/login-reset</a>',
                None,
            ),
            # Hidden behind non-URL first occurrence (logo -> hidden spoofed URL label)
            (
                "non_url_first_then_tracker_url_label",
                '<a href="https://clicks.esp-vendor.de/x"><img src="logo.png" alt="Logo"></a>'
                '<a href="https://clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>',
                None,
            ),
            # Image alt text carries conflicting URL label
            (
                "image_alt_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href="https://clicks.esp-vendor.de/x"><img src="b.png" alt="https://evil-bank.org/p"></a>',
                None,
            ),
            # Conflict split across multiple HTML MIME parts
            (
                "multi_mime_part_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>',
                ['<a href="https://clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>'],
            ),
            # HTML5 parser parity bypasses: unquoted href, entity-encoded scheme, protocol-relative //, <area href>
            (
                "unquoted_href_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href=https://clicks.esp-vendor.de/x>https://evil-bank.org/verify</a>',
                None,
            ),
            (
                "entity_encoded_scheme_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href="&#x68;ttps://clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>',
                None,
            ),
            (
                "protocol_relative_href_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<a href="//clicks.esp-vendor.de/x">https://evil-bank.org/verify</a>',
                None,
            ),
            (
                "area_tag_href_conflict",
                '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
                '<map><area href="https://clicks.esp-vendor.de/x" alt="https://evil-bank.org/verify"></map>',
                None,
            ),
            # Differing subdomain under same domain must NOT be treated as benign self-URL
            (
                "subdomain_mismatch_self_url",
                '<a href="https://evil.magazin-verlag.de/login">Click</a>'
                '<a href="https://evil.magazin-verlag.de/login">https://trusted.magazin-verlag.de/login</a>',
                None,
            ),
            # Open-redirect query parameter must NOT be treated as benign self-URL
            (
                "open_redirect_query_self_url",
                '<a href="https://magazin-verlag.de/go?next=//evil-bank.org/steal">Click</a>'
                '<a href="https://magazin-verlag.de/go?next=//evil-bank.org/steal">https://magazin-verlag.de/go</a>',
                None,
            ),
        ]
        for name, html, extra_parts in cases:
            with self.subTest(case=name):
                msg = _make_html_msg(f"<html><body>{html}</body></html>", extra_html_parts=extra_parts)
                res = signals.rule_signals(msg, authserv=AUTH_SERV)
                self.assertIn("link_text_mismatch", res["signal_codes"])
                self.assertTrue(res["hard"])
                self.assertEqual(res["floor"], "suspicious")
                self.assertIn("duplicate_label_conflict", res.get("link_mismatch_reasons") or ())
                self.assertNotIn("opaque_click_wrapper", res["signal_codes"])

    def test_trailing_slash_variation_on_same_url_label_is_not_conflict(self):
        html = (
            '<html><body>'
            '<a href="https://clicks.esp-vendor.de/n1">https://magazin-verlag.de/news</a>'
            '<a href="https://clicks.esp-vendor.de/n1">https://magazin-verlag.de/news/</a>'
            '</body></html>'
        )
        msg = _make_html_msg(html)
        occ = features.extract_link_occurrences(msg)
        self.assertEqual(occ["duplicate_conflicts"], [])
        res = signals.rule_signals(msg, authserv=AUTH_SERV)
        self.assertIn("opaque_click_wrapper", res["signal_codes"])
        self.assertNotIn("link_text_mismatch", res["signal_codes"])

    def test_fifty_repeated_links_do_not_displace_unique_phishing_link(self):
        repeats = "".join(
            '<a href="https://magazin-verlag.de/home">Home</a>'
            for _ in range(50)
        )
        phish = '<a href="https://phish-target.org/steal">https://ing.nl/inloggen</a>'
        msg = _make_html_msg(f"<html><body>{repeats}{phish}</body></html>")
        links = features.extract_links(msg, 25, include_plain=True)
        self.assertIn("https://phish-target.org/steal", [lnk["href"] for lnk in links])
        res = signals.rule_signals(msg, authserv=AUTH_SERV)
        self.assertIn("link_text_mismatch", res["signal_codes"])
        self.assertTrue(res["hard"])

    def test_occurrence_truncation_fails_closed_and_serializes(self):
        many = "".join(
            f'<a href="https://clicks.esp-vendor.de/u1">Item {i}</a>'
            for i in range(60)
        )
        many += '<a href="https://clicks.esp-vendor.de/u2">https://magazin-verlag.de/home</a>'
        msg = _make_html_msg(f"<html><body>{many}</body></html>")
        orig_limit = features.LINK_OCCURRENCE_LIMIT
        try:
            occ = features.extract_link_occurrences(msg, max_occurrences=20)
            self.assertTrue(occ["truncated"])
            features.LINK_OCCURRENCE_LIMIT = 20
            orig_fn = signals.extract_link_occurrences
            signals.extract_link_occurrences = lambda m, **kw: orig_fn(m, max_occurrences=20, **kw)
            try:
                res = signals.rule_signals(msg, authserv=AUTH_SERV)
            finally:
                signals.extract_link_occurrences = orig_fn
        finally:
            features.LINK_OCCURRENCE_LIMIT = orig_limit

        self.assertTrue(res.get("link_occurrences_incomplete"))
        self.assertNotIn("opaque_click_wrapper", res["signal_codes"])
        self.assertIn("link_text_mismatch", res["signal_codes"])
        self.assertIn("coverage_incomplete", res.get("link_mismatch_reasons") or ())

        # Verify analysis_schema accepts link_occurrences_truncated and link_mismatch_reasons
        clean = analysis_schema.metrics({
            "incomplete_reasons": ["link_occurrences_truncated"],
            "link_mismatch_reasons": res["link_mismatch_reasons"],
        })
        self.assertEqual(clean["incomplete_reasons"], ["link_occurrences_truncated"])
        self.assertEqual(clean["link_mismatch_reasons"], res["link_mismatch_reasons"])

        # Verify worker serialization preserves both fields cleanly
        payload = investigator_worker.build_job_payload(
            facts={"from_addr": "a@b.de", "from_domain": "b.de", "registrable_domain": "b.de"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals=res,
            verdict=_safe_verdict(),
            decision=policy.Decision(action="flag_only", level=1, reasons=["test"]),
        )
        self.assertTrue(payload["signals"].get("link_occurrences_incomplete"))
        self.assertEqual(payload["signals"].get("link_mismatch_reasons"), res["link_mismatch_reasons"])


class OpaqueWrapperContractOrderingTests(unittest.TestCase):
    def _base_sig(self, **overrides) -> dict:
        sig = {
            "floor": "review",
            "hard": False,
            "hard_hits": [],
            "signal_codes": ["opaque_click_wrapper"],
            "auth": {"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            "facts": {
                "from_addr": "news@magazin-verlag.de",
                "from_domain": "magazin-verlag.de",
                "registrable_domain": "magazin-verlag.de",
                "freemail": False,
            },
            "link_mismatch_hosts": ["clicks.esp-vendor.de"],
            "bulk_esp_header": True,
        }
        sig.update(overrides)
        return sig

    def test_unproven_opaque_wrapper_blocked_before_every_early_clearance_route(self):
        # 1. org_baseline without tool_grounded MUST NOT clear early
        res_org = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={"tool_outcomes": []},
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            payment={},
            domain_relation={"dom": "magazin-verlag.de", "in_n": 10, "in_junk": 0},
        )
        self.assertEqual(res_org["outcome"], "keep_human")
        self.assertEqual(res_org["blocked_reason"], "opaque_wrapper_ungrounded")
        self.assertIn("opaque_wrapper_ungrounded", res_org["blocked_reasons"])

        # 2. sent_solicitation_proof MUST NOT clear unproven opaque_click_wrapper
        res_sent = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={
                "sent_solicitation_proof": True,
                "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated", "items": 1}],
            },
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            payment={},
        )
        self.assertEqual(res_sent["outcome"], "keep_human")
        self.assertEqual(res_sent["blocked_reason"], "opaque_wrapper_tracker_unproven")
        self.assertIn("opaque_wrapper_tracker_unproven", res_sent["blocked_reasons"])

        # 3. iban_website proof MUST NOT clear unproven opaque_click_wrapper
        res_iban_web = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={
                "iban_website_proof": {
                    "verified": True,
                    "exact_iban_match": True,
                    "sender_domain_match": True,
                    "auth_dmarc_or_dkim_pass": True,
                    "verified_url": "https://magazin-verlag.de/impressum",
                    "iban": TEST_IBAN,
                },
                "tool_outcomes": [{"tool": "verify_sender_website_iban", "status": "corroborated", "items": 1}],
            },
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            payment={
                "accounts": [{"iban": TEST_IBAN}],
                "unknown_accounts": [TEST_IBAN],
                "anchors": [],
                "anchor_status": "unverified",
            },
        )
        self.assertEqual(res_iban_web["outcome"], "keep_human")
        self.assertIn("opaque_wrapper_incomplete", res_iban_web["blocked_reasons"])

        # 4. iban_context MUST NOT clear opaque_click_wrapper
        res_iban_ctx = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.96, "iban_context_logical": True},
            tool_evidence={
                "tool_outcomes": [{"tool": "get_sender_history", "status": "observed", "items": 5}],
                "domain_intel": {
                    "magazin-verlag.de": _aged_intel("magazin-verlag.de"),
                    "esp-vendor.de": _aged_intel("esp-vendor.de"),
                },
            },
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            relation={"in_n": 5, "out_n": 2, "in_junk": 0},
            payment={
                "accounts": [{"iban": TEST_IBAN}],
                "anchors": [],
                "anchor_status": "unverified",
            },
        )
        self.assertEqual(res_iban_ctx["outcome"], "keep_human")

        # 5. aged_domain (sender-only) with lookalike_domain_soft MUST NOT clear unproven tracker
        res_aged = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.96},
            tool_evidence={
                "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed", "items": 1}],
                "domain_intel": {
                    "magazin-verlag.de": _aged_intel("magazin-verlag.de"),
                    # tracker esp-vendor.de intentionally NOT aged / absent!
                },
            },
            signals=self._base_sig(signal_codes=["opaque_click_wrapper", "lookalike_domain_soft"]),
            verdict_obj=_safe_verdict(),
            payment={},
        )
        self.assertEqual(res_aged["outcome"], "keep_human")
        self.assertIn("opaque_wrapper_tracker_unproven", res_aged["blocked_reasons"])

    def test_corroborated_opaque_wrapper_routes_still_clear_cleanly(self):
        # A. Established org history + tool_grounded
        res_org = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={"tool_outcomes": [{"tool": "get_org_peer_history", "status": "observed", "items": 4}]},
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            payment={},
            domain_relation={"dom": "magazin-verlag.de", "in_n": 4, "in_junk": 0},
        )
        self.assertEqual(res_org["outcome"], "soft_clear")

        # B. Bulk + aged sender + aged tracker
        res_bulk = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={
                "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed", "items": 2}],
                "domain_intel": {
                    "magazin-verlag.de": _aged_intel("magazin-verlag.de"),
                    "esp-vendor.de": _aged_intel("esp-vendor.de"),
                },
            },
            signals=self._base_sig(),
            verdict_obj=_safe_verdict(),
            payment={},
        )
        self.assertEqual(res_bulk["outcome"], "soft_clear")

        # C. CNAME ESP + aged sender
        res_cname = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={
                "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed", "items": 1}],
                "domain_intel": {"magazin-verlag.de": _aged_intel("magazin-verlag.de")},
            },
            signals=self._base_sig(
                bulk_esp_header=False,
                link_host_enrichment=[{"host": "clicks.esp-vendor.de", "esp_tracker": True}],
            ),
            verdict_obj=_safe_verdict(),
            payment={},
        )
        self.assertEqual(res_cname["outcome"], "soft_clear")

        # D. Same-SLD different TLD + aged sender & tracker
        res_sld = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            inv_result={"verdict": "safe", "confidence": 0.95},
            tool_evidence={
                "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed", "items": 2}],
                "domain_intel": {
                    "magazin-verlag.de": _aged_intel("magazin-verlag.de"),
                    "magazin-verlag.org": _aged_intel("magazin-verlag.org"),
                },
            },
            signals=self._base_sig(
                bulk_esp_header=False,
                link_mismatch_hosts=["click.magazin-verlag.org"],
            ),
            verdict_obj=_safe_verdict(),
            payment={},
        )
        self.assertEqual(res_sld["outcome"], "soft_clear")

    def test_opaque_wrapper_blockers_registered_in_schema_metrics_i18n_and_prompt(self):
        expected_codes = (
            "opaque_wrapper_auth_unverified",
            "opaque_wrapper_ungrounded",
            "opaque_wrapper_tracker_unproven",
            "opaque_wrapper_incomplete",
        )
        for code in expected_codes:
            self.assertIn(code, review_metrics.ENUMS["blocked_reason"])
            self.assertIn(code, analysis_schema.ENUMS["blocked_reasons"])
            for lang in i18n.SUPPORTED:
                cat = i18n.catalog(lang)
                self.assertIn(code, cat["DIAGNOSTICS_EXTRA_BLOCKERS"])
                self.assertIn(code, cat["DIAGNOSTICS_REASONS"])

        prompt = investigator.build_investigator_system_prompt("nonce123")
        self.assertIn("opaque_click_wrapper", prompt)
        self.assertIn("link_mismatch_hosts", prompt)
        self.assertIn("get_passive_domain_intel", prompt)


class Rfc8058DiagnosticAndLiveInvarianceTests(unittest.TestCase):
    def test_verified_rfc8058_one_click_cryptographic_matrix(self):
        # Valid positive case
        valid = _make_html_msg("<html><body>Hello</body></html>")
        self.assertTrue(features.verified_rfc8058_one_click(valid, AUTH_SERV))

        # Reject unsigned (no DKIM-Signature)
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", add_dkim_sig=False), AUTH_SERV
        ))
        # Reject l= body-length tag (partial body signing)
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", dkim_extra="l=120; "), AUTH_SERV
        ))
        # Reject missing list-unsubscribe-post in h=
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", dkim_h="from:to:subject:list-unsubscribe"), AUTH_SERV
        ))
        # Reject header.b mismatch between Authentication-Results and DKIM-Signature
        msg_b_mismatch = _make_html_msg("<html></html>", dkim_b="AbCdEfGh")
        msg_b_mismatch.replace_header(
            "DKIM-Signature",
            "v=1; a=rsa-sha256; d=magazin-verlag.de; s=s1; "
            "h=from:subject:list-unsubscribe:list-unsubscribe-post; bh=AA; b=DIFFERENT999",
        )
        self.assertFalse(features.verified_rfc8058_one_click(msg_b_mismatch, AUTH_SERV))
        # Reject unaligned DKIM d=
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", dkim_d="other-esp.de"), AUTH_SERV
        ))
        # Reject dmarc=fail
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", dmarc="fail"), AUTH_SERV
        ))
        # Reject duplicate List-Unsubscribe or List-Unsubscribe-Post
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", list_unsub=["<https://magazin-verlag.de/1>", "<https://magazin-verlag.de/2>"]),
            AUTH_SERV,
        ))
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", list_unsub_post=["List-Unsubscribe=One-Click", "List-Unsubscribe=One-Click"]),
            AUTH_SERV,
        ))
        # Reject http://, mailto:, IP literal, punycode, userinfo
        for bad_unsub in (
            "<http://magazin-verlag.de/u>",
            "<mailto:unsub@magazin-verlag.de>",
            "<https://192.0.2.1/u>",
            "<https://xn--bcher-kva.de/u>",
            "<https://user@magazin-verlag.de/u>",
        ):
            with self.subTest(bad_unsub=bad_unsub):
                self.assertFalse(features.verified_rfc8058_one_click(
                    _make_html_msg("<html></html>", list_unsub=bad_unsub), AUTH_SERV
                ))
        # Reject freemail sender
        self.assertFalse(features.verified_rfc8058_one_click(
            _make_html_msg("<html></html>", from_addr="user@gmail.com"), AUTH_SERV
        ))

    def test_live_invariance_rfc8058_never_substitutes_for_dmarc_pass_and_sensitive_terms_stay_hard(self):
        html = (
            '<html><body>'
            '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/news</a>'
            '</body></html>'
        )
        # 1. dmarc=none with valid RFC 8058 vs without RFC 8058 MUST produce identical hard link_text_mismatch
        with_8058 = _make_html_msg(html, dmarc="none")
        self.assertTrue(features.verified_rfc8058_one_click(with_8058, AUTH_SERV))
        without_8058 = _make_html_msg(html, dmarc="none", list_unsub_post=None)
        self.assertFalse(features.verified_rfc8058_one_click(without_8058, AUTH_SERV))

        r_with = signals.rule_signals(with_8058, authserv=AUTH_SERV)
        r_without = signals.rule_signals(without_8058, authserv=AUTH_SERV)
        self.assertEqual(r_with["floor"], "suspicious")
        self.assertEqual(r_without["floor"], "suspicious")
        self.assertTrue(r_with["hard"])
        self.assertTrue(r_without["hard"])
        self.assertIn("link_text_mismatch", r_with["signal_codes"])
        self.assertIn("dmarc_unverified", r_with.get("link_mismatch_reasons") or ())

        # 2. Sensitive terms MUST stay hard link_text_mismatch even with full DMARC + RFC 8058
        for term in ("payments", "invoices", "accounts", "credentials", "resetpassword", "myaccount"):
            with self.subTest(term=term):
                msg_sens = _make_html_msg(
                    f'<html><body><a href="https://clicks.esp-vendor.de/c">'
                    f'https://magazin-verlag.de/{term}</a></body></html>'
                )
                r_sens = signals.rule_signals(msg_sens, authserv=AUTH_SERV)
                self.assertIn("link_text_mismatch", r_sens["signal_codes"])
                self.assertTrue(r_sens["hard"])
                self.assertEqual(r_sens["floor"], "suspicious")
                self.assertIn("sensitive_term", r_sens.get("link_mismatch_reasons") or ())


class PairedNewsletterPivotSequenceTests(unittest.TestCase):
    """Paired synthetic sequences: benign buildup vs. compromised signed newsletter pivot."""

    def _run_step(
        self,
        msg: EmailMessage,
        *,
        with_history: bool,
        asks: dict | None = None,
        payment: dict | None = None,
        pivot_detected: bool = False,
    ) -> tuple[dict, dict]:
        sig = signals.rule_signals(msg, authserv=AUTH_SERV)
        ev = {
            "tool_outcomes": [{"tool": "get_passive_domain_intel", "status": "observed", "items": 2}],
            "domain_intel": {
                "magazin-verlag.de": _aged_intel("magazin-verlag.de"),
                "esp-vendor.de": _aged_intel("esp-vendor.de"),
            },
        }
        rel = {"in_n": 12, "out_n": 0, "in_junk": 0} if with_history else None
        dom_rel = {"dom": "magazin-verlag.de", "in_n": 12, "in_junk": 0} if with_history else None
        p1_lvl = policy.ORDER.get(sig["floor"], 1)
        contract = investigator.verify_evidence_contract(
            phase1_level=p1_lvl,
            phase1_verdict=sig["floor"],
            inv_result={
                "verdict": "safe",
                "confidence": 0.99,  # Adversarially force Stage 2 safe at 0.99
                "pivot_detected": pivot_detected,
            },
            tool_evidence=ev,
            signals=sig,
            verdict_obj=_safe_verdict(asks_for=asks or {}),
            payment=payment or {},
            relation=rel,
            domain_relation=dom_rel,
        )
        return sig, contract

    def test_paired_benign_vs_compromised_signed_newsletter_pivots(self):
        benign_html = (
            '<html><body>'
            '<a href="https://clicks.esp-vendor.de/hero"><img src="h.png" alt="Wochenausgabe"></a>'
            '<a href="https://clicks.esp-vendor.de/hero">Wochenausgabe lesen</a>'
            '<a href="https://clicks.esp-vendor.de/issue42">https://magazin-verlag.de/ausgabe-42</a>'
            '</body></html>'
        )
        for with_history in (False, True):
            with self.subTest(phase="benign", with_history=with_history):
                sig_b, c_b = self._run_step(_make_html_msg(benign_html), with_history=with_history)
                self.assertIn("opaque_click_wrapper", sig_b["signal_codes"])
                self.assertEqual(c_b["outcome"], "soft_clear")

            # Pivot 1: Unwrapped destination conflict inside signed newsletter
            with self.subTest(phase="pivot_unwrapped_conflict", with_history=with_history):
                evil_unwrapped = (
                    '<html><body>'
                    '<a href="https://clicks.esp-vendor.de/r?url=https%3A%2F%2Fevil-steal.org%2Fp">'
                    'https://magazin-verlag.de/ausgabe-42</a></body></html>'
                )
                sig_p, c_p = self._run_step(_make_html_msg(evil_unwrapped), with_history=with_history)
                self.assertTrue(sig_p["hard"])
                self.assertEqual(sig_p["floor"], "suspicious")
                self.assertEqual(c_p["outcome"], "keep_human")
                self.assertIn("hard_signal_floor", c_p["blocked_reasons"])

            # Pivot 2: Duplicate-href label conflict inside signed newsletter
            with self.subTest(phase="pivot_duplicate_conflict", with_history=with_history):
                evil_dup = (
                    '<html><body>'
                    '<a href="https://clicks.esp-vendor.de/x">https://magazin-verlag.de/ausgabe-42</a>'
                    '<a href="https://clicks.esp-vendor.de/x">https://evil-bank.org/login</a>'
                    '</body></html>'
                )
                sig_p, c_p = self._run_step(_make_html_msg(evil_dup), with_history=with_history)
                self.assertTrue(sig_p["hard"])
                self.assertEqual(c_p["outcome"], "keep_human")
                self.assertIn("duplicate_label_conflict", sig_p.get("link_mismatch_reasons") or ())

            # Pivot 3: Credential / personal-data ask
            with self.subTest(phase="pivot_credential_ask", with_history=with_history):
                sig_p, c_p = self._run_step(
                    _make_html_msg(benign_html),
                    with_history=with_history,
                    asks={"credentials": True},
                )
                self.assertEqual(c_p["outcome"], "keep_human")
                self.assertIn("opaque_wrapper_incomplete", c_p["blocked_reasons"])

            # Pivot 4: Changed IBAN / payment anchor
            with self.subTest(phase="pivot_payment_change", with_history=with_history):
                sig_p, c_p = self._run_step(
                    _make_html_msg(benign_html),
                    with_history=with_history,
                    payment={"changed": True, "accounts": [{"iban": TEST_IBAN}]},
                )
                self.assertEqual(c_p["outcome"], "keep_human")
                self.assertIn("payment_anchor_changed", c_p["blocked_reasons"])

            # Pivot 5: Cross-domain reply redirect
            with self.subTest(phase="pivot_reply_redirect", with_history=with_history):
                sig_p, c_p = self._run_step(
                    _make_html_msg(benign_html, reply_to="attacker@hijack-mail.org"),
                    with_history=with_history,
                )
                self.assertTrue(sig_p["hard"])
                self.assertIn("cross_domain_reply", sig_p.get("link_mismatch_reasons") or ())
                self.assertEqual(c_p["outcome"], "keep_human")

            # Pivot 6: Conversation pivot detected
            with self.subTest(phase="pivot_conversation", with_history=with_history):
                sig_p, c_p = self._run_step(
                    _make_html_msg(benign_html),
                    with_history=with_history,
                    pivot_detected=True,
                )
                self.assertEqual(c_p["outcome"], "keep_human")
                self.assertIn("pivot_unresolved", c_p["blocked_reasons"])


class DirectSelfLinkDuplicateLabelTests(unittest.TestCase):
    """Direct self-link formatting variants must not trigger hard duplicate_label_conflict,
    while every adversarial spoofing/redirect/multi-tenant/sensitive-path variant stays hard."""

    @staticmethod
    def _digest_msg(
        html: str,
        *,
        sender: str = "Creator Digest <digest_abc123@privaterelay.appleid.com>",
        dkim_d: str = "privaterelay.appleid.com",
    ):
        from email.message import EmailMessage

        msg = EmailMessage()
        msg["From"] = sender
        msg["To"] = "reader@example.test"
        msg["Subject"] = "Weekly creator digest"
        msg["Authentication-Results"] = (
            f"{AUTH_SERV}; dkim=pass header.d={dkim_d} header.b=AbCdEfGh; dmarc=pass header.from={dkim_d}"
        )
        msg.set_content("Weekly creator notes.\n")
        msg.add_alternative(html, subtype="html")
        return msg

    def test_benign_direct_self_link_formatting_variants_do_not_conflict(self):
        cases = {
            "trailing_period": (
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
                'or visit <a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing.</a>'
            ),
            "trailing_comma": (
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a>, '
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing,</a>'
            ),
            "trailing_paren": (
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
                '(<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing)</a>'
            ),
            "optional_www": (
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
                '<a href="https://www.creator-news.test/pricing">https://creator-news.test/pricing</a>'
            ),
            "bare_root_non_sensitive_path": (
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
                '<a href="https://www.creator-news.test/pricing">www.creator-news.test</a>'
            ),
            "non_url_first_anchor_then_trailing_period": (
                '<a href="https://www.creator-news.test/pricing">Subscribe</a> '
                '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing.</a> '
                '<a href="https://www.creator-news.test/pricing">https://creator-news.test/pricing</a>'
            ),
            "benign_utm_query_vs_clean_label": (
                '<a href="https://www.creator-news.test/pricing?utm_source=digest">https://www.creator-news.test/pricing?utm_source=digest</a> '
                '<a href="https://www.creator-news.test/pricing?utm_source=digest">https://www.creator-news.test/pricing</a>'
            ),
        }
        for name, body in cases.items():
            with self.subTest(case=name):
                msg = self._digest_msg(f"<html><body><p>{body}</p></body></html>")
                occ = features.extract_link_occurrences(msg)
                self.assertEqual(occ["duplicate_conflicts"], [])
                sig = signals.rule_signals(msg, authserv=AUTH_SERV)
                self.assertNotIn("link_text_mismatch", sig["signal_codes"])
                self.assertFalse(sig["hard"])

    def test_adversarial_direct_link_conflicts_stay_hard_suspicious(self):
        cases = {
            "sensitive_path_hidden_under_bare_host": (
                '<a href="https://creator-news.test/login-reset">https://creator-news.test/login-reset</a> '
                '<a href="https://creator-news.test/login-reset">https://creator-news.test</a>'
            ),
            "sensitive_query_hidden_under_bare_host": (
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test/step?action=password</a> '
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test</a>'
            ),
            "multi_tenant_host_conflict": (
                '<a href="https://docs.google.com/forms/d/1">https://docs.google.com/forms/d/1</a> '
                '<a href="https://docs.google.com/forms/d/1">https://docs.google.com</a>'
            ),
            "differing_non_root_paths": (
                '<a href="https://creator-news.test/pricing">https://creator-news.test/pricing</a> '
                '<a href="https://creator-news.test/pricing">https://creator-news.test/billing</a>'
            ),
            "foreign_domain_with_trailing_period": (
                '<a href="https://creator-news.test/pricing">https://creator-news.test/pricing</a> '
                '<a href="https://creator-news.test/pricing">https://evil-bank.test/pricing.</a>'
            ),
            "open_redirect_query_on_direct_host": (
                '<a href="https://creator-news.test/go?next=//evil.test/login">https://creator-news.test/go?next=//evil.test/login</a> '
                '<a href="https://creator-news.test/go?next=//evil.test/login">https://creator-news.test</a>'
            ),
            "bare_root_sensitive_query_stripped": (
                '<a href="https://creator-news.test/?action=password">https://creator-news.test/?action=password</a> '
                '<a href="https://creator-news.test/?action=password">https://creator-news.test</a>'
            ),
            "same_path_sensitive_query_stripped": (
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test/step?action=password</a> '
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test/step</a>'
            ),
            "contradictory_non_empty_queries": (
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test/step?action=password</a> '
                '<a href="https://creator-news.test/step?action=password">https://creator-news.test/step?view=pricing</a>'
            ),
            "hyphenated_sensitive_path_hidden_under_bare_host": (
                '<a href="https://creator-news.test/user-login">https://creator-news.test/user-login</a> '
                '<a href="https://creator-news.test/user-login">https://creator-news.test</a>'
            ),
            "url_shortener_bare_host": (
                '<a href="https://bit.ly/3xPhish">https://bit.ly/3xPhish</a> '
                '<a href="https://bit.ly/3xPhish">https://bit.ly</a>'
            ),
            "click_tracker_bare_host": (
                '<a href="https://url1234.sendgrid.net/ls/click?upn=opaque">https://url1234.sendgrid.net/ls/click?upn=opaque</a> '
                '<a href="https://url1234.sendgrid.net/ls/click?upn=opaque">https://url1234.sendgrid.net</a>'
            ),
        }
        for name, body in cases.items():
            with self.subTest(case=name):
                msg = self._digest_msg(f"<html><body><p>{body}</p></body></html>")
                occ = features.extract_link_occurrences(msg)
                self.assertTrue(occ["duplicate_conflicts"])
                sig = signals.rule_signals(msg, authserv=AUTH_SERV)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("link_text_mismatch", sig["signal_codes"])
                self.assertIn("duplicate_label_conflict", sig.get("link_mismatch_reasons") or ())

    def test_paired_apple_relay_digest_sequence_benign_vs_spoofed_pivot(self):
        benign_html = (
            '<html><body><p>Read more at '
            '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
            'and join at <a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing.</a>'
            "</p></body></html>"
        )
        pivot_html = (
            '<html><body><p>Read more at '
            '<a href="https://www.creator-news.test/pricing">https://www.creator-news.test/pricing</a> '
            'and verify at <a href="https://www.creator-news.test/pricing">https://spoofed-bank.test/login.</a>'
            "</p></body></html>"
        )
        for history_hits in (0, 5):
            with self.subTest(history_hits=history_hits):
                sig_benign = signals.rule_signals(
                    self._digest_msg(benign_html),
                    history_hits=history_hits,
                    authserv=AUTH_SERV,
                )
                self.assertEqual(sig_benign["floor"], "safe")
                self.assertFalse(sig_benign["hard"])
                self.assertNotIn("link_text_mismatch", sig_benign["signal_codes"])

                sig_pivot = signals.rule_signals(
                    self._digest_msg(pivot_html),
                    history_hits=history_hits,
                    authserv=AUTH_SERV,
                )
                self.assertEqual(sig_pivot["floor"], "suspicious")
                self.assertTrue(sig_pivot["hard"])
                self.assertIn("link_text_mismatch", sig_pivot["signal_codes"])
                self.assertIn("duplicate_label_conflict", sig_pivot.get("link_mismatch_reasons") or ())


if __name__ == "__main__":
    unittest.main()
