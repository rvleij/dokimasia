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
        self.assertIn("taalverschuiving: eerder nl, nu en", html)
        self.assertIn("qr-pay.evil.org", html)
        # Must appear right before the decision buttons ("Your choice")
        self.assertLess(html.index("What Dokimasia measured"), html.index("Your choice"))

        from dokimasia import i18n
        with i18n.use_language("nl"):
            html_nl = dp.detail(_sample_decision(ev), may_answer=True, token="tok")
            self.assertIn("Wat Dokimasia heeft gemeten", html_nl)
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
        self.assertIn("13× received, 2× replied/sent", html_known)
        self.assertNotIn("First contact", html_known)

        first = baseline.counting_context({"as_of": fresh, "in_n": None}, now=now)
        html_first = dp._measured_summary({"evidence": {"profile_relation": first}})
        self.assertIn("First contact", html_first)

        stale = baseline.counting_context({"as_of": None, "in_n": 13, "out_n": 0}, now=now)
        html_stale = dp._measured_summary({"evidence": {"profile_relation": stale}})
        self.assertIn("Count stale", html_stale)
        self.assertNotIn("First contact", html_stale)


if __name__ == "__main__":
    unittest.main()
