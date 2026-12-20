"""Offline UX tests for Wave 3.4: plain-Dutch measured-evidence panel on portal decision pages."""
from __future__ import annotations

from datetime import datetime, timezone
import unittest

from dokimasia import baseline, decision_pages as dp


def _sample_decision(evidence: dict) -> dict:
    return {
        "id": 42,
        "kind": "mail",
        "status": "open",
        "mailbox": "robin@example.com",
        "subject": "Uw DigiD verloopt vandaag",
        "sender": "melding@mailinator.com",
        "source_version": 1,
        "deadline": datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc),
        "expired": False,
        "source_current": True,
        "model_verdict": "suspicious",
        "category": "phishing",
        "evidence": evidence,
        "choice_bases": {"review_spam": "b1", "review_valid": "b2"},
        "answer_contract": "review_v4",
    }


class MeasuredSummaryUxTests(unittest.TestCase):
    def test_measured_panel_shows_all_wave_measurements_above_choices(self):
        ev = {
            "floor": "suspicious",
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "fail", "dmarc": "fail"},
                "spam_score": 6.4,
                "asks_for": {"credentials": True},
                "has_attachments": True,
            },
            "profile_relation": baseline.counting_context(
                {"as_of": datetime(2026, 11, 26, 11, 0, tzinfo=timezone.utc), "in_n": None},
                now=datetime(2026, 11, 26, 11, 30, tzinfo=timezone.utc),
            ),
            "public_intel": {
                "disposable_domain": "mailinator.com",
                "openphish_hosts": ["evil-digid.pages.dev"],
            },
            "rdap": {"domain": "evil-digid.org", "age_days": 5},
            "virustotal": [{"host": "evil-digid.pages.dev", "malicious": 3, "suspicious": 1}],
            "tactic_matches": [
                {"public": False, "label": "scam", "similarity": 0.86, "summary": "Koude phishing over inloggen"},
                {"public": True, "tactic_key": "nl-digid-heractivatie", "similarity": 0.79,
                 "summary": "Nep-DigiD heractivatie"},
            ],
            "infra_drift": {"reasons": ["taalverschuiving: eerder nl, nu en"]},
            "qr_hosts": ["qr-pay.evil.org"],
            "hits": [],
        }
        html = dp.detail(_sample_decision(ev), may_answer=True, token="tok")
        self.assertIn("What Dokimasia measured", html)
        self.assertIn("AI verdict: suspicious · rule floor: suspicious", html)
        self.assertIn("DKIM fail", html)
        self.assertIn("First contact", html)
        self.assertIn("disposable domain (mailinator.com)", html)
        self.assertIn("OpenPhish (evil-digid.pages.dev)", html)
        self.assertIn("5 days old", html)
        self.assertIn("3 malicious · 1 suspicious", html)
        self.assertIn("86% match (scam)", html)
        self.assertIn("79% match (nl-digid-heractivatie)", html)
        self.assertIn("language shift: previously nl, now en", html)
        self.assertIn("qr-pay.evil.org", html)
        # Must appear right before the decision buttons ("Your choice")
        self.assertLess(html.index("What Dokimasia measured"), html.index("Your choice"))

        from dokimasia import i18n
        with i18n.use_language("nl"):
            html_nl = dp.detail(_sample_decision(ev), may_answer=True, token="tok")
            self.assertIn("Wat Dokimasia heeft gemeten", html_nl)
            self.assertIn("taalverschuiving: eerder nl, nu en", html_nl)
            self.assertLess(html_nl.index("Wat Dokimasia heeft gemeten"), html_nl.index("Jouw keuze"))

    def test_measured_panel_escapes_untrusted_text_and_omits_when_no_evidence(self):
        self.assertEqual(dp._measured_summary({"evidence": None}), "")
        ev = {
            "floor": "review",
            "qr_hosts": ["<script>alert(1)</script>"],
            "public_intel": {"disposable_domain": "", "openphish_hosts": []},
        }
        html = dp._measured_summary({"evidence": ev})
        self.assertIn("No hit", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_measured_panel_uses_real_profile_relation_v1_keys_and_statuses(self):
        now = datetime(2026, 11, 26, 14, 0, tzinfo=timezone.utc)
        fresh = datetime(2026, 11, 26, 13, 30, tzinfo=timezone.utc)
        known = baseline.counting_context({"as_of": fresh, "in_n": 13, "out_n": 2}, now=now)
        html_known = dp._measured_summary({"evidence": {"profile_relation": known}})
        self.assertIn("Known contact", html_known)
        self.assertIn("13 received · 2 outbound (including drafts)", html_known)
        self.assertNotIn("First contact", html_known)

        first = baseline.counting_context({"as_of": fresh, "in_n": None}, now=now)
        html_first = dp._measured_summary({"evidence": {"profile_relation": first}})
        self.assertIn("First contact", html_first)

        stale = baseline.counting_context({"as_of": None, "in_n": 13, "out_n": 0}, now=now)
        html_stale = dp._measured_summary({"evidence": {"profile_relation": stale}})
        self.assertIn("Count stale", html_stale)
        self.assertNotIn("First contact", html_stale)

    def test_redesigned_decision_page_orders_hero_checks_choices_above_audit_drawers(self):
        d = _sample_decision({
            "floor": "suspicious",
            "raises": [{"before": "safe", "floor": "suspicious", "reasons": ["Brand mismatch"], "hits": ["Brand mismatch"]}],
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "spam_score": -0.9,
                "asks_for": {"credentials": True, "personal_data": True, "payment": False},
                "has_attachments": False,
            },
            "virustotal": [{"host": "phish.example", "malicious": 2, "suspicious": 0}],
            "investigator_gate": {"investigate": True, "hold_active": False, "reasons": ["brand_mismatch"]},
        })
        d["choices"] = {
            "review_spam": {"label": "This is spam", "text": "Move to Junk."},
            "review_valid": {"label": "This is a legitimate email", "text": "Keep in INBOX."},
        }
        d["review_source"] = {
            "local_complete": True,
            "local_summary": "Geen positief bewijs dat de waarschuwing verklaart.",
            "local_verdict": "onbeslist",
        }
        d["investigator"] = {
            "contract_outcome": "keep_human",
            "contract_reason": "hard_floor",
            "verdict": "phishing",
            "confidence": 0.99,
            "summary": "Clear credential phishing impersonating a Dutch brand.",
            "reasoning": ["Domain unrelated to brand.", "2 VirusTotal reports on link."],
            "evidence_refs": ["tool:virustotal:phish.example"],
            "model": "gpt-5-mini",
            "latency_ms": 4200,
            "tool_call_count": 4,
        }
        d["relation_context_v2"] = {
            "shape_seen": {"status": "onvoldoende_steekproef", "as_of": "2026-12-11T00:00:04+01:00", "window_start": "2026-09-12T00:00:04+01:00", "sample": {"basis": 0, "gelabeld": 0}},
            "reply_rate": {"status": "onvoldoende_steekproef", "as_of": "2026-12-11T00:00:04+01:00", "window_start": "2026-09-12T00:00:04+01:00", "sample": {"basis": 0}},
            "reply_latency_h": {"status": "onvoldoende_steekproef", "as_of": "2026-12-11T00:00:04+01:00", "window_start": "2026-09-12T00:00:04+01:00", "sample": {"basis": 0}},
            "initiations": {"status": "onvoldoende_steekproef", "as_of": "2026-12-11T00:00:04+01:00", "window_start": "2026-09-12T00:00:04+01:00", "sample": {"basis": 0}},
            "twin": {"status": "uitgeschakeld"},
        }
        html = dp.detail(d, may_answer=True, token="tok")

        # Unified verdict-first ordering: Hero -> Quick Checks -> Your choice -> Audit drawers
        self.assertIn("Clear credential phishing impersonating a Dutch brand.", html)
        self.assertLess(html.index("Clear credential phishing"), html.index("What Dokimasia measured"))
        self.assertLess(html.index("What Dokimasia measured"), html.index("Your choice"))
        self.assertLess(html.index("Your choice"), html.index("Full investigation &amp; audit details"))

        # No competing Phase 2 heading or noisy "Human verdict: Not recorded" on open card
        self.assertNotIn("Phase 2 — AI investigation", html)
        self.assertNotIn("Human verdict:", html)

        # Active asks shown as pills, inactive asks omitted from Hero
        self.assertIn("Email asks for:", html)
        self.assertIn("credentials</span>", html)
        self.assertIn("personal data</span>", html)

        # Relation baseline: zero double-escaped <time> tags, collapsed zero-history notice, hidden disabled row
        self.assertNotIn("&lt;time", html)
        self.assertIn("<time datetime=", html)
        self.assertIn("No prior email history found for this sender.", html)
        self.assertNotIn("Most similar format in measured set", html)

    def test_deep_investigation_bar_appears_between_checks_and_choices_when_no_investigator(self):
        d = _sample_decision({
            "floor": "review",
            "display_risk": {"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}},
        })
        d["choices"] = {"review_valid": {"label": "This is a legitimate email", "text": "Keep."}}
        html = dp.detail(d, may_answer=True, token="tok")
        self.assertIn("Run deep AI investigation", html)
        self.assertLess(html.index("What Dokimasia measured"), html.index("Run deep AI investigation"))
        self.assertLess(html.index("Run deep AI investigation"), html.index("Your choice"))
        self.assertLess(html.index("Your choice"), html.index("Full investigation &amp; audit details"))

        d["deep_investigate_pending"] = True
        pending_html = dp.detail(d, may_answer=True, token="tok")
        self.assertIn("Queued</span>", pending_html)
        self.assertIn("already queued or running", pending_html)

    def test_receipt_and_mail_detail_use_unified_verdict_and_audit_drawers(self):
        from dokimasia import portal_pages
        d = _sample_decision({
            "floor": "suspicious",
            "display_risk": {"auth": {"spf": "pass", "dkim": "fail", "dmarc": "fail"}},
        })
        d["status"] = "answered"
        d["choice"] = "review_spam"
        d["answered_at"] = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
        d["review_receipt"] = {
            "answer_contract": "review_v4",
            "choice": "review_spam",
            "label": "This is spam",
            "effect_text": "Queued move to Junk.",
        }
        receipt_html = dp.detail(d, may_answer=False)
        self.assertIn("Full investigation &amp; audit details", receipt_html)
        self.assertIn("Human verdict:", receipt_html)
        self.assertNotIn("Phase 2 — AI investigation", receipt_html)

        md_html = portal_pages.mail_detail(
            {
                "mailbox": "robin@example.com",
                "from_addr": "sender@example.org",
                "from_domain": "example.org",
                "subject": "Invoice",
                "first_seen": 1700000000,
                "verdict": "review",
                "confidence": 0.8,
                "category": "bill",
                "model": "test-model",
                "measured": {"floor": "review", "display_risk": {"auth": {"spf": "pass"}}},
                "contact": {"kind": "organisatie", "kind_source": "auto"},
            },
            ["robin"],
            "",
        )
        self.assertIn("hero-warn", md_html)
        self.assertIn("What Dokimasia measured", md_html)
        self.assertIn("Sender profile &amp; infrastructure", md_html)
        self.assertIn("Technical details", md_html)

    def test_measured_panel_renders_below_threshold_virustotal_as_neutral_info(self):
        from dokimasia import i18n
        ev = {
            "floor": "safe",
            "virustotal": [
                {"host": "apps.apple.com", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
                {"host": "play.google.com", "status": "ok", "malicious": 1, "suspicious": 0, "total": 92},
                {"host": "huispedia.nl", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
            ],
        }
        html_en = dp._measured_summary({"evidence": ev})
        self.assertIn("badge-info", html_en)
        self.assertIn("Below threshold", html_en)
        self.assertIn("play.google.com (1/92)", html_en)
        self.assertIn("clean: apps.apple.com, huispedia.nl", html_en)
        self.assertNotIn("badge-risk", html_en)
        self.assertNotIn("1 malicious", html_en)

        with i18n.use_language("nl"):
            html_nl = dp._measured_summary({"evidence": ev})
            self.assertIn("Onder drempel", html_nl)
            self.assertIn("play.google.com (1/92)", html_nl)
            self.assertIn("schoon: apps.apple.com, huispedia.nl", html_nl)
            self.assertNotIn("badge-risk", html_nl)

        with i18n.use_language("de"):
            html_de = dp._measured_summary({"evidence": ev})
            self.assertIn("Unter Schwellenwert", html_de)
            self.assertIn("play.google.com (1/92)", html_de)
            self.assertIn("unauffällig: apps.apple.com, huispedia.nl", html_de)
            self.assertNotIn("badge-risk", html_de)

    def test_measured_panel_virustotal_suspicious_credible_clean_and_escaping(self):
        # Suspicious-only below threshold stays neutral info
        susp_html = dp._measured_summary({"evidence": {
            "virustotal": [{"host": "example.net", "status": "ok", "malicious": 0, "suspicious": 1, "total": 92}],
        }})
        self.assertIn("badge-info", susp_html)
        self.assertIn("Below threshold", susp_html)
        self.assertIn("example.net (1/92)", susp_html)
        self.assertNotIn("badge-risk", susp_html)

        # Credible hit (>=5 and >=10%) mixed with below-threshold and clean hosts shows only credible host in risk
        mixed_html = dp._measured_summary({"evidence": {
            "virustotal": [
                {"host": "apps.apple.com", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
                {"host": "play.google.com", "status": "ok", "malicious": 1, "suspicious": 0, "total": 92},
                {"host": "evil.example", "status": "ok", "malicious": 12, "suspicious": 0, "total": 92},
            ],
        }})
        self.assertIn("badge-risk", mixed_html)
        self.assertIn("12 malicious · 0 suspicious", mixed_html)
        self.assertIn("(evil.example 12/92)", mixed_html)
        self.assertNotIn("play.google.com", mixed_html)
        self.assertNotIn("apps.apple.com", mixed_html)

        # All clean renders ok badge with hosts
        clean_html = dp._measured_summary({"evidence": {
            "virustotal": [
                {"host": "apps.apple.com", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
                {"host": "huispedia.nl", "status": "ok", "malicious": 0, "suspicious": 0, "total": 92},
            ],
        }})
        self.assertIn("badge-ok", clean_html)
        self.assertIn("0 reports", clean_html)
        self.assertIn("(apps.apple.com, huispedia.nl)", clean_html)

        # Escaping untrusted host in below-threshold branch
        xss_html = dp._measured_summary({"evidence": {
            "virustotal": [{"host": "<script>alert(1)</script>", "status": "ok", "malicious": 1, "suspicious": 0, "total": 92}],
        }})
        self.assertNotIn("<script>alert(1)</script>", xss_html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt; (1/92)", xss_html)


from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()


if __name__ == "__main__":
    unittest.main()
