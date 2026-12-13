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
        self.assertIn("phase1_hard: false", prompt)
        self.assertIn("soft Phase 1 floor", prompt)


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


if __name__ == "__main__":
    unittest.main()
