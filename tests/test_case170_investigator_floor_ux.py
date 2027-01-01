"""Regression tests for Case 170: paid_service newsletter guardrail, investigator soft-floor prompt,
and decision/portal UX floor-transition + extra-asks rendering.
"""
import unittest
from datetime import datetime, timezone

from dokimasia import decision_pages, escalation as E, i18n, investigator, portal_pages
from dokimasia.classify import Verdict
from tests.instance_fixture import module_hooks as _inst_hooks

setUpModule, tearDownModule = _inst_hooks()


def _newsletter_verdict(**kw) -> Verdict:
    base = dict(
        verdict="safe",
        confidence=0.90,
        category="newsletter",
        reasons=["Authenticated creator newsletter"],
        asks_for={"paid_service": True},
    )
    base.update(kw)
    return Verdict(**base)


def _newsletter_signals(**kw) -> dict:
    base = dict(
        floor="safe",
        hits=[],
        hard=False,
        hard_hits=[],
        bulk=True,
        trusted_bill=False,
        rspamd_caught=False,
        auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        facts={
            "from_domain": "creator.patreon.com",
            "registrable_domain": "patreon.com",
            "freemail": False,
        },
    )
    base.update(kw)
    return base


class RoutineNewsletterPaidServiceTests(unittest.TestCase):
    PATREON_LINKS = [
        {"href": "https://www.patreon.com/examplecreator/posts/99887766", "anchor": "Read post"},
        {"href": "https://www.patreon.com/checkout/examplecreator", "anchor": "Upgrade to unlock"},
        {"href": "https://open.patreon.com/examplecreator", "anchor": "View in app"},
        {"href": "https://privacy.patreon.com/policies", "anchor": "Privacy"},
    ]
    DOMAIN_REL = {"dom": "patreon.com", "in_n": 4, "out_n": 0, "in_junk": 0}
    RELATION = {
        "addr": "creator-news@creator.patreon.com",
        "counts": {"in_n": 0, "out_n": 0, "status": "actueel", "version": "profile_relation_v1"},
        "in_junk": 0,
        "mail_history": {"safe_n": 3},
    }

    def test_authenticated_established_first_party_newsletter_paid_service_stays_safe(self):
        v = _newsletter_verdict()
        sig_in = _newsletter_signals()
        contact = E.assess_contact(
            signals=sig_in,
            verdict=v,
            body="Upgrade to unlock at https://www.patreon.com/checkout/examplecreator",
            links=self.PATREON_LINKS,
            attachments=[],
            personal_score=0,
            facts=sig_in["facts"],
            payment={"changed": False, "accounts": [], "unknown_accounts": []},
            relation=self.RELATION,
            domain_relation=self.DOMAIN_REL,
        )
        self.assertTrue(contact.get("routine_paid_service"))
        self.assertEqual(contact["intent"], [])
        self.assertEqual(contact["evidence"], [])

        sig_out, dec = E.contact_decision(v, sig_in, contact)
        self.assertEqual(sig_out["floor"], "safe")
        self.assertTrue(sig_out.get("routine_paid_service"))
        self.assertEqual(dec.level, 0)
        self.assertEqual(dec.action, "none")

        gate = investigator.evaluate_doubt_gate(
            verdict=v,
            signals=sig_out,
            decision=dec,
            identity_ctx={"maturity_tier": "cold"},
        )
        self.assertFalse(gate["investigate"])
        self.assertEqual(gate["reasons"], [])

    def test_negative_controls_keep_paid_service_review_floor(self):
        base_kwargs = dict(
            body="Check https://www.patreon.com/checkout/examplecreator",
            links=self.PATREON_LINKS,
            attachments=[],
            personal_score=0,
            payment={"changed": False, "accounts": [], "unknown_accounts": []},
            relation=self.RELATION,
            domain_relation=self.DOMAIN_REL,
            brand_verified=False,
        )
        cases = [
            ("non_newsletter_category", _newsletter_verdict(category="recruiter"), _newsletter_signals(), {}),
            ("not_bulk", _newsletter_verdict(), _newsletter_signals(bulk=False), {}),
            ("low_confidence", _newsletter_verdict(confidence=0.80), _newsletter_signals(), {}),
            ("dmarc_fail", _newsletter_verdict(), _newsletter_signals(auth={"spf": "pass", "dkim": "pass", "dmarc": "fail"}), {}),
            ("freemail", _newsletter_verdict(), _newsletter_signals(facts={"from_domain": "gmail.com", "registrable_domain": "gmail.com", "freemail": True}), {}),
            ("shared_sender_domain", _newsletter_verdict(), _newsletter_signals(facts={"from_domain": "mail.sendgrid.net", "registrable_domain": "sendgrid.net", "freemail": False}), {"domain_relation": {"dom": "sendgrid.net", "in_n": 10, "in_junk": 0}}),
            ("missing_sender_domain", _newsletter_verdict(), _newsletter_signals(facts={"from_domain": "", "registrable_domain": "", "freemail": False}), {}),
            ("external_link", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "https://evil-checkout.example.net/pay"}]}),
            ("external_body_url", _newsletter_verdict(), _newsletter_signals(), {"body": "Pay at https://evil-checkout.example.net/pay"}),
            ("shortener_link", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "https://bit.ly/upgrade"}]}),
            ("protocol_relative_external_link", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "//evil.example.net/phish"}]}),
            ("hostless_link", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "http:///evil.example.net/phish"}]}),
            ("malformed_ipv6_url_in_body", _newsletter_verdict(), _newsletter_signals(), {"body": "Check https://[invalid/offer now"}),
            ("malformed_ipv6_url_in_links", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "https://[invalid/offer"}]}),
            ("non_http_scheme_link", _newsletter_verdict(), _newsletter_signals(), {"links": [{"href": "ftp://patreon.com/download"}]}),
            ("attachment_present", _newsletter_verdict(), _newsletter_signals(), {"attachments": ["offer.pdf"]}),
            ("unreadable_attachment_coverage", _newsletter_verdict(), _newsletter_signals(), {"payment": {"changed": False, "accounts": [], "unknown_accounts": [], "attachment_coverage": [{"status": "unreadable"}]}}),
            ("extra_ask_credentials", _newsletter_verdict(asks_for={"paid_service": True, "credentials": True}), _newsletter_signals(), {}),
            ("extra_ask_off_channel", _newsletter_verdict(asks_for={"paid_service": True, "off_channel": True}), _newsletter_signals(), {}),
            ("manual_payment_request", _newsletter_verdict(payment_kind="manual_payment_request"), _newsletter_signals(), {}),
            ("bill_iban_present", _newsletter_verdict(bill={"iban": "NL91ABNA0417164300"}), _newsletter_signals(), {}),
            ("iban_present", _newsletter_verdict(), _newsletter_signals(), {"payment": {"changed": False, "accounts": [{"iban": "NL91ABNA0417164300"}], "unknown_accounts": []}}),
            ("bulk_suppressed_ocr_link_host", _newsletter_verdict(), _newsletter_signals(ocr_link_hosts=["evil.example.net"]), {}),
            ("bulk_suppressed_att_ext_link", _newsletter_verdict(), _newsletter_signals(attachment_link_hosts_external=["evil.example.net"]), {}),
            ("bulk_suppressed_qr_ext_host", _newsletter_verdict(), _newsletter_signals(qr_hosts_external=["evil.example.net"]), {}),
            ("abused_saas_host", _newsletter_verdict(), _newsletter_signals(abused_saas_hosts=["forms.office.com"]), {}),
            ("cold_unestablished", _newsletter_verdict(), _newsletter_signals(), {"relation": {"in_n": 0, "out_n": 0, "in_junk": 0}, "domain_relation": {"dom": "patreon.com", "in_n": 0, "in_junk": 0}}),
            ("cold_brand_verified_no_history", _newsletter_verdict(), _newsletter_signals(), {"brand_verified": True, "relation": {"in_n": 0, "out_n": 0, "in_junk": 0}, "domain_relation": None}),
            ("junked_brand_verified", _newsletter_verdict(), _newsletter_signals(), {"brand_verified": True, "relation": {"in_n": 3, "out_n": 0, "in_junk": 1}, "domain_relation": self.DOMAIN_REL}),
            ("sender_junk_overrides_dom_ok", _newsletter_verdict(), _newsletter_signals(), {"relation": {"in_n": 0, "out_n": 0, "in_junk": 1}, "domain_relation": self.DOMAIN_REL}),
            ("domain_junk_overrides_sender_in_n", _newsletter_verdict(), _newsletter_signals(), {"relation": {"in_n": 5, "out_n": 0, "in_junk": 0}, "domain_relation": {"dom": "patreon.com", "in_n": 4, "in_junk": 1}}),
        ]
        for label, v, sig_in, overrides in cases:
            with self.subTest(case=label):
                kw = dict(base_kwargs, facts=sig_in["facts"], **overrides)
                contact = E.assess_contact(signals=sig_in, verdict=v, **kw)
                self.assertFalse(contact.get("routine_paid_service"), label)
                self.assertIn("paid_service", contact["intent"], label)
                sig_out, dec = E.contact_decision(v, sig_in, contact)
                self.assertEqual(sig_out["floor"], "review", label)
                self.assertGreaterEqual(dec.level, 1, label)


class InvestigatorPromptSoftFloorTests(unittest.TestCase):
    def test_system_prompt_instructs_independent_safe_verdict_on_soft_floor(self):
        prompt = investigator.build_investigator_system_prompt("nonce-170")
        self.assertIn('verdict: "safe"', prompt)
        self.assertIn("without any prior AI opinion", prompt)
        self.assertNotIn("phase1_hard", prompt)
        self.assertNotIn("phase1_floor", prompt)


class Case170UxRenderingTests(unittest.TestCase):
    def _case170_dict(self):
        evidence = {
            "floor": "safe",
            "first_floor": "review",
            "effective_level": 0,
            "hard": False,
            "hard_hits": [],
            "raises": [
                {
                    "before": "safe",
                    "floor": "review",
                    "hits": ["prijst een betaalde dienst aan (geen betaalopdracht, geen rekeningnummer)"],
                    "reasons": ["prijst een betaalde dienst aan (geen betaalopdracht, geen rekeningnummer)"],
                }
            ],
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "spam_score": 3.92,
                "asks_for": {"paid_service": True, "payment": False, "credentials": False},
                "has_attachments": False,
            },
        }
        inv = {
            "verdict": "review",
            "confidence": 0.85,
            "contract_outcome": "upgrade",
            "summary": "Benign marketing mail, flagged only because it solicits a paid service.",
            "reasoning": [
                "Point 1: SPF/DKIM/DMARC pass",
                "Point 2: All links patreon.com",
                "Point 3: Standard locked-post template",
                "Point 4: No IBAN or credentials requested",
                "Point 5: Phase1 floor is review so held at review",
            ],
        }
        return dict(
            id=170,
            kind="mail",
            status="open",
            source_version=1,
            mailbox="robin@example.com",
            sender="creator-news@creator.patreon.com",
            subject="New creator post unlocked",
            expired=False,
            source_current=True,
            deadline=datetime.now(timezone.utc),
            report=None,
            evidence=evidence,
            decision_evidence=evidence,
            model_verdict="safe",
            category="newsletter",
            notice_sender="Example Creator",
            investigator=inv,
        )

    def test_decision_page_renders_floor_transition_paid_service_pill_and_fifth_bullet(self):
        d = self._case170_dict()
        html_en = decision_pages.detail(d, may_answer=True)
        self.assertIn("rule floor: review → safe", html_en)
        self.assertIn("paid service", html_en)
        self.assertIn("Point 5: Phase1 floor is review so held at review", html_en)

        with i18n.use_language("nl"):
            html_nl = decision_pages.detail(d, may_answer=True)
            self.assertIn("regelvloer: review → safe", html_nl)
            self.assertIn("betaalde dienst", html_nl)

        with i18n.use_language("de"):
            html_de = decision_pages.detail(d, may_answer=True)
            self.assertIn("Regeluntergrenze: review → safe", html_de)
            self.assertIn("kostenpflichtiger Dienst", html_de)

    def test_portal_mail_detail_renders_floor_transition_and_extra_asks(self):
        d = self._case170_dict()
        row = dict(
            mailbox="robin@example.com",
            uidvalidity=1,
            uid=18379,
            from_addr=d["sender"],
            from_domain="patreon.com",
            subject=d["subject"],
            verdict="safe",
            confidence=0.90,
            category="newsletter",
            status="classified",
            first_seen=1797115495.0,
            reasons="",
            decision_evidence=d["evidence"],
            measured=d["evidence"],
            investigator=d["investigator"],
            decision=None,
            contact=None,
            relation_context_v2=None,
            payment_anchors=[],
            trusted_link_hosts=[],
            trusted_sister_domains=[],
        )
        html_en = portal_pages.mail_detail(row, ["Robin"], "Robin")
        self.assertIn("rule floor: review → safe", html_en)
        self.assertIn("paid service", html_en)
        self.assertIn("Point 5: Phase1 floor is review so held at review", html_en)


class HeldForHumanReasonUxTests(unittest.TestCase):
    def _case185_dict(self, *, inv_verdict="safe", contract_reason="unverified_or_changed_iban"):
        evidence = {
            "floor": "review",
            "effective_level": 1,
            "hard": False,
            "hard_hits": [],
            "hits": ["externe link in bijlage: www.tcpdf.org"],
            "raises": [
                {
                    "before": "safe",
                    "floor": "review",
                    "hits": ["externe link in bijlage: www.tcpdf.org"],
                    "reasons": ["externe link in bijlage: www.tcpdf.org"],
                }
            ],
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "asks_for": {"attachment_open": True},
                "spam_score": -0.99,
                "has_attachments": True,
            },
            "signal_codes": ["attachment_external_link", "pdf_uri_external"],
        }
        return dict(
            id=185,
            source_version=1,
            mailbox="robin@example.com",
            kind="mail",
            sender="tracktrace@shop.example",
            subject="Uw bestelling (factuur 2866022) is verzonden",
            model_verdict="safe",
            category="order",
            model_reasons="Authenticated shipment notification.",
            evidence=evidence,
            investigator={
                "verdict": inv_verdict,
                "confidence": 0.95,
                "contract_outcome": "keep_human",
                "contract_reason": contract_reason,
                "summary": "Legitimate order-shipped notification from shop.example.",
                "reasoning": [
                    "UNIQUE_VALID_REASON_ONE: SPF/DKIM/DMARC all pass.",
                    "UNIQUE_VALID_REASON_TWO: Matches prior order confirmation.",
                ],
                "evidence_refs": [],
                "gate_reasons": ["phase1_review", "unanchored_or_changed_iban"],
                "model": "glm-5.4",
                "latency_ms": 7753,
                "tool_call_count": 4,
            },
        )

    def test_decision_page_shows_clear_hold_callout_and_hides_safe_prose_from_hero(self):
        d = self._case185_dict()
        sections = decision_pages._render_decision_sections(d)
        top_html = sections["top"]
        audit_html = sections["audit"]
        self.assertIn("hero-hold-reason", top_html)
        self.assertIn("Stage 2 assessed this message as safe. Why it remains flagged:", top_html)
        self.assertIn("An unverified IBAN was found", top_html)
        self.assertIn("Rule trigger:", top_html)
        self.assertIn("www.tcpdf.org", top_html)

        # Hero card must not dump the AI-safe reasoning prose; it belongs inside the collapsed drawer.
        hero_part = top_html.split("</section>", 1)[0]
        self.assertNotIn("UNIQUE_VALID_REASON_ONE", hero_part)
        self.assertNotIn("hero-reasons", hero_part)
        self.assertIn("UNIQUE_VALID_REASON_ONE", audit_html)
        self.assertIn("An unverified IBAN was found", audit_html)

    def test_decision_page_uses_neutral_heading_when_ai_did_not_clear(self):
        d = self._case185_dict(inv_verdict="review")
        # Even if Phase 1 said safe, an investigator non-clear verdict must use the neutral heading.
        d["model_verdict"] = "safe"
        sections = decision_pages._render_decision_sections(d)
        top_html = sections["top"]
        self.assertIn("Held for your review because:", top_html)
        self.assertNotIn("Stage 2 assessed this message as safe", top_html)
        hero_part = top_html.split("</section>", 1)[0]
        self.assertIn("UNIQUE_VALID_REASON_ONE", hero_part)

    def test_portal_mail_detail_shows_clear_hold_callout(self):
        d = self._case185_dict()
        row = dict(
            mailbox="robin@example.com",
            uidvalidity=1,
            uid=18676,
            from_addr=d["sender"],
            from_domain="shop.example",
            subject=d["subject"],
            verdict="safe",
            confidence=0.95,
            category="order",
            status="classified",
            first_seen=1797758453.0,
            reasons="",
            decision_evidence=d["evidence"],
            measured=d["evidence"],
            investigator=d["investigator"],
            decision=None,
            contact=None,
            relation_context_v2=None,
            payment_anchors=[],
            trusted_link_hosts=[],
            trusted_sister_domains=[],
        )
        html_en = portal_pages.mail_detail(row, ["Robin"], "Robin")
        self.assertIn("hero-hold-reason", html_en)
        self.assertIn("Stage 2 assessed this message as safe. Why it remains flagged:", html_en)
        self.assertIn("An unverified IBAN was found", html_en)
        hero_part = html_en.split('class="panel hero', 1)[1].split("</section>", 1)[0]
        self.assertNotIn("UNIQUE_VALID_REASON_ONE", hero_part)
        self.assertNotIn("hero-reasons", hero_part)

    def test_specific_blocker_and_legacy_fallback(self):
        from dokimasia import i18n
        inv = self._case185_dict(contract_reason="no_deterministic_lowering_contract")["investigator"]
        for lang in ("en", "nl", "de"):
            inv["blocked_reason"] = "credentials_requested"
            label = i18n.catalog(lang)["LOWERING_BLOCKERS"]["credentials_requested"]
            hero, _ = decision_pages._held_reason_callout(inv, ["Initial trigger"], lang=lang)
            self.assertIn(label, hero)
            self.assertIn("Initial trigger", hero)
            self.assertNotIn("credentials_requested", hero)
            drawer = decision_pages._investigator_drawer_html(inv, lang=lang)
            self.assertIn(label, drawer)
            self.assertIn("<code>credentials_requested</code>", drawer)
            for unknown in (None, "<script>unknown</script>"):
                inv["blocked_reason"] = unknown
                text = decision_pages._investigator_reason_html(inv, lang)
                self.assertIn("no_deterministic_lowering_contract", text)
                self.assertNotIn("unknown", text)

    def test_contract_reasons_parity_across_en_nl_de(self):
        from dokimasia import i18n
        en_map = i18n.catalog("en")["CONTRACT_REASONS"]
        nl_map = i18n.catalog("nl")["CONTRACT_REASONS"]
        de_map = i18n.catalog("de")["CONTRACT_REASONS"]
        self.assertEqual(set(en_map), set(nl_map))
        self.assertEqual(set(en_map), set(de_map))
        self.assertIn("unverified_or_changed_iban", en_map)
        self.assertIn("payment_anchor_changed", en_map)
        for lang in ("en", "nl", "de"):
            for k in (
                "decisions.held_ai_cleared_heading",
                "decisions.held_heading",
                "decisions.held_rule_trigger",
            ):
                self.assertTrue(i18n.catalog(lang).get(k), f"missing {k} in {lang}")

    def test_extra_blockers_and_contract_reason_blockers_surface_in_portal_across_langs(self):
        from dokimasia import i18n
        extra_codes = (
            "brand_mismatch_risk",
            "dmarc_failed",
            "reply_redirect_sensitive_ask",
            "off_channel_sensitive_ask",
            "unverified_auth_payment",
            "pivot_unresolved",
            "unresolved_sensitive_ask",
            "opaque_wrapper_auth_unverified",
            "opaque_wrapper_ungrounded",
            "opaque_wrapper_tracker_unproven",
            "opaque_wrapper_incomplete",
        )
        for lang in ("en", "nl", "de"):
            cat = i18n.catalog(lang)
            generic_fallback = cat["CONTRACT_REASONS"]["no_deterministic_lowering_contract"]
            for code in extra_codes:
                with self.subTest(lang=lang, code=code):
                    inv = self._case185_dict(contract_reason="no_deterministic_lowering_contract")["investigator"]
                    inv["blocked_reason"] = code
                    expected_label = cat["DIAGNOSTICS_EXTRA_BLOCKERS"][code]
                    resolved_code, resolved_label = decision_pages._investigator_reason(inv, lang)
                    self.assertEqual(resolved_code, code)
                    self.assertEqual(resolved_label, expected_label)
                    self.assertNotEqual(resolved_label, generic_fallback)

                    hero, ai_cleared = decision_pages._held_reason_callout(inv, ["Brand mismatch trigger"], lang=lang)
                    self.assertTrue(ai_cleared)
                    self.assertIn(expected_label, hero)
                    self.assertNotIn(generic_fallback, hero)
                    self.assertNotIn(code, hero)

                    drawer = decision_pages._investigator_drawer_html(inv, lang=lang)
                    self.assertIn(expected_label, drawer)
                    self.assertIn(f"<code>{code}</code>", drawer)

                    with i18n.use_language(lang):
                        panel = portal_pages._investigator_detail_panel(inv)
                        self.assertIn(expected_label, panel)
                        self.assertIn(f"<code>{code}</code>", panel)
                        self.assertNotIn(generic_fallback, panel)

            # Contract-reason-only blocked_reason codes also resolve instead of falling back.
            with self.subTest(lang=lang, code="rdap_young_domain"):
                inv = self._case185_dict(contract_reason="no_deterministic_lowering_contract")["investigator"]
                inv["blocked_reason"] = "rdap_young_domain"
                expected_label = cat["CONTRACT_REASONS"]["rdap_young_domain"]
                resolved_code, resolved_label = decision_pages._investigator_reason(inv, lang)
                self.assertEqual(resolved_code, "rdap_young_domain")
                self.assertEqual(resolved_label, expected_label)

            # brand_mismatch_risk copy mentions invoice/payment context across en/nl/de.
            bm_extra = cat["DIAGNOSTICS_EXTRA_BLOCKERS"]["brand_mismatch_risk"].lower()
            bm_diag = cat["DIAGNOSTICS_REASONS"]["brand_mismatch_risk"].lower()
            payment_token = {"en": "invoice/payment", "nl": "factuur", "de": "rechnung"}[lang]
            self.assertIn(payment_token, bm_extra)
            self.assertIn(payment_token, bm_diag)

            # Investigated runs list also surfaces brand_mismatch_risk on keep_human rows.
            from datetime import datetime, timezone
            with i18n.use_language(lang):
                runs_page = portal_pages.investigated(
                    {
                        "available": True,
                        "counts_7d": {"keep_human": 1},
                        "runs": [
                            {
                                "mailbox": "robin@example.com",
                                "uidvalidity": 1,
                                "uid": 42,
                                "subject": "Monthly statement",
                                "from_addr": "billing@cloud.example",
                                "from_domain": "cloud.example",
                                "job_created_at": datetime(2026, 12, 26, 12, 0, tzinfo=timezone.utc),
                                "contract_outcome": "keep_human",
                                "contract_reason": "no_deterministic_lowering_contract",
                                "blocked_reason": "brand_mismatch_risk",
                                "verdict": "safe",
                                "confidence": 0.95,
                                "summary": "Established billing sender.",
                                "reasoning": [],
                                "evidence_refs": [],
                            }
                        ],
                    },
                    ["Robin"],
                    "Robin",
                )
                self.assertIn(cat["DIAGNOSTICS_EXTRA_BLOCKERS"]["brand_mismatch_risk"], runs_page)
                self.assertIn("<code>brand_mismatch_risk</code>", runs_page)
                self.assertNotIn(generic_fallback, runs_page)

    def test_safe_ai_retained_hold_callout_and_reason_precedence(self):
        from dokimasia import i18n
        for lang in ("en", "nl", "de"):
            cat = i18n.catalog(lang)
            generic_fallback = cat["CONTRACT_REASONS"]["no_deterministic_lowering_contract"]
            bm_label = cat["DIAGNOSTICS_EXTRA_BLOCKERS"]["brand_mismatch_risk"]

            # High-confidence Safe (95%) Stage 2 verdict with retained keep_human brand_mismatch_risk hold
            # surfaces both the safe-AI hold heading and the concrete blocker reason.
            inv_hold = self._case185_dict(contract_reason="no_deterministic_lowering_contract")["investigator"]
            inv_hold["verdict"] = "safe"
            inv_hold["confidence"] = 0.95
            inv_hold["blocked_reason"] = "brand_mismatch_risk"
            hero, ai_cleared = decision_pages._held_reason_callout(inv_hold, ["Brand mismatch trigger"], lang=lang)
            self.assertTrue(ai_cleared)
            self.assertIn(cat["decisions.held_ai_cleared_heading"], hero)
            self.assertIn(bm_label, hero)
            self.assertNotIn(generic_fallback, hero)

            # Non-keep_human outcomes ignore blocked_reason and keep their contract_reason.
            for outcome, creason in (
                ("soft_clear", "grounded_ai_clear"),
                ("upgrade", "investigator_upgrade"),
                ("iban_verified_clear", "iban_website_proof_verified"),
            ):
                inv_other = dict(inv_hold, contract_outcome=outcome, contract_reason=creason, blocked_reason="brand_mismatch_risk")
                code, label = decision_pages._investigator_reason(inv_other, lang)
                self.assertEqual(code, creason)
                self.assertEqual(label, cat["CONTRACT_REASONS"][creason])

            # Concrete keep_human contract_reason values take precedence over blocked_reason.
            for concrete_reason in ("unverified_or_changed_iban", "pivot_unresolved"):
                inv_concrete = dict(inv_hold, contract_outcome="keep_human", contract_reason=concrete_reason, blocked_reason="brand_mismatch_risk")
                code, label = decision_pages._investigator_reason(inv_concrete, lang)
                self.assertEqual(code, concrete_reason)
                self.assertEqual(label, cat["CONTRACT_REASONS"][concrete_reason])


if __name__ == "__main__":
    unittest.main()
