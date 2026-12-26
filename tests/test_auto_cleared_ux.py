"""Regression tests ensuring auto-cleared messages align UX with the final Stage-2 result."""
from datetime import datetime, timezone
import unittest

from dokimasia import decision_pages, i18n, portal_pages
from tests.instance_fixture import module_hooks as _inst_hooks

setUpModule, tearDownModule = _inst_hooks()


def _auto_cleared_mail_row(*, outcome="soft_clear", phase1_verdict="review", phase1_floor="review", hold_alert=True):
    return {
        "mailbox": "robin@example.com",
        "uidvalidity": 1,
        "uid": 19001,
        "from_addr": "noreply@example.org",
        "from_domain": "example.org",
        "subject": "Incident update",
        "first_seen": 1798000000.0,
        "verdict": phase1_verdict,
        "confidence": 0.72,
        "category": "notification",
        "model": "test-model",
        "latency_ms": 420,
        "decision_id": None,
        "decision_status": None,
        "measured": {
            "floor": phase1_floor,
            "hard": False,
            "hard_hits": [],
            "raises": [
                {
                    "before": "safe",
                    "floor": phase1_floor,
                    "reasons": ["Hidden HTML text detected"],
                    "hits": ["Hidden HTML text detected"],
                }
            ],
            "display_risk": {
                "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                "spam_score": -1.2,
                "asks_for": {},
                "has_attachments": False,
            },
        },
        "investigator": {
            "contract_outcome": outcome,
            "contract_reason": "soft_warning_cleared",
            "verdict": "safe",
            "confidence": 0.95,
            "hold_alert": hold_alert,
            "pivot_detected": False,
            "solicitation_verified": False,
            "summary": "Authenticated service notice; hidden CSS spacer is harmless.",
            "reasoning": [
                "SPF, DKIM, and DMARC all pass for the sender domain.",
                "No credentials, payment, or suspicious links requested.",
            ],
            "evidence_refs": ["tool:auth:pass"],
            "gate_reasons": ["phase1_review"],
            "model": "inv-model",
            "latency_ms": 1800,
            "tool_call_count": 2,
        },
        "contact": None,
        "identity_profile": None,
        "style_profile": None,
        "domain_style_profile": None,
        "sender_infra": [],
        "analysis": None,
    }


class AutoClearedUxTests(unittest.TestCase):
    def test_mail_detail_auto_cleared_shows_final_verdict_and_cleared_heading(self):
        row = _auto_cleared_mail_row(outcome="soft_clear", phase1_verdict="review", phase1_floor="review", hold_alert=True)

        with i18n.use_language("en"):
            html_en = portal_pages.mail_detail(row, ["robin"], "")
        hero_en = html_en.split('class="panel hero', 1)[1].split("</section>", 1)[0]
        self.assertIn("hero-ok", html_en)
        self.assertNotIn("hero-warn", html_en)
        self.assertIn("Auto-cleared", hero_en)
        self.assertIn("rule floor: review → safe", hero_en)
        self.assertNotIn("Alert held", hero_en)
        self.assertIn("Why this was cleared", hero_en)
        self.assertNotIn("Why this needs your review", hero_en)
        self.assertNotIn("Hidden HTML text detected", hero_en)
        self.assertIn("SPF, DKIM, and DMARC all pass for the sender domain.", hero_en)
        # Audit drawers preserve the cleared initial trigger and final/initial verdict transition.
        self.assertIn("Initial trigger (cleared):", html_en)
        self.assertIn("Hidden HTML text detected", html_en)
        self.assertIn("Initial: Review → Final: Safe", html_en)
        self.assertIn("Safe</span> (95% confidence)", html_en)

        with i18n.use_language("nl"):
            html_nl = portal_pages.mail_detail(row, ["robin"], "")
        hero_nl = html_nl.split('class="panel hero', 1)[1].split("</section>", 1)[0]
        self.assertIn("Waarom dit is vrijgegeven", hero_nl)
        self.assertNotIn("Waarom dit je beoordeling vraagt", hero_nl)
        self.assertNotIn("Melding vastgehouden", hero_nl)
        self.assertIn("regelvloer: review → safe", hero_nl)
        self.assertIn("Oorspronkelijk signaal (vrijgegeven):", html_nl)

        with i18n.use_language("de"):
            html_de = portal_pages.mail_detail(row, ["robin"], "")
        hero_de = html_de.split('class="panel hero', 1)[1].split("</section>", 1)[0]
        self.assertIn("Warum diese E-Mail freigegeben wurde", hero_de)
        self.assertNotIn("Warum diese E-Mail Ihre Prüfung braucht", hero_de)
        self.assertNotIn("Warnung zurückgehalten", hero_de)
        self.assertIn("Regeluntergrenze: review → safe", hero_de)
        self.assertIn("Ursprünglicher Auslöser (freigegeben):", html_de)

    def test_all_auto_clear_outcomes_suppress_active_held_badge_and_review_prompt(self):
        for outcome in ("soft_clear", "iban_verified_clear", "iban_observed_clear"):
            with self.subTest(outcome=outcome):
                row = _auto_cleared_mail_row(outcome=outcome, phase1_verdict="suspicious", phase1_floor="suspicious", hold_alert=True)
                with i18n.use_language("en"):
                    html = portal_pages.mail_detail(row, ["robin"], "")
                hero = html.split('class="panel hero', 1)[1].split("</section>", 1)[0]
                self.assertIn("hero-ok", html)
                self.assertNotIn("Alert held", hero)
                self.assertNotIn("Why this needs your review", hero)
                self.assertIn("Why this was cleared", hero)
                self.assertIn("rule floor: suspicious → safe", hero)

    def test_inline_lowered_mail_moves_stale_phase1_trigger_out_of_hero(self):
        row = _auto_cleared_mail_row(phase1_verdict="safe", phase1_floor="safe", hold_alert=False)
        row["investigator"] = None
        row["measured"]["first_floor"] = "review"
        with i18n.use_language("en"):
            html = portal_pages.mail_detail(row, ["robin"], "")
        hero = html.split('class="panel hero', 1)[1].split("</section>", 1)[0]
        self.assertIn("hero-ok", html)
        self.assertNotIn("Why this needs your review", hero)
        self.assertNotIn("Hidden HTML text detected", hero)
        self.assertIn("rule floor: review → safe", hero)
        self.assertIn("Initial trigger (cleared):", html)
        self.assertIn("Hidden HTML text detected", html)

    def test_mail_stream_displays_final_verdict_badge_for_auto_cleared_rows(self):
        data = {
            "available": True,
            "counts": {"safe": 1},
            "has_more": False,
            "rows": [
                {
                    "mailbox": "robin@example.com",
                    "uidvalidity": 1,
                    "uid": 19001,
                    "first_seen": 1798000000.0,
                    "from_addr": "noreply@example.org",
                    "from_domain": "example.org",
                    "subject": "Auto cleared notice",
                    "verdict": "review",
                    "category": "notification",
                    "measured": {"floor": "review"},
                    "investigator": {
                        "outcome": "soft_clear",
                        "status": "completed",
                        "verdict": "safe",
                        "pivot_detected": False,
                    },
                },
                {
                    "mailbox": "robin@example.com",
                    "uidvalidity": 1,
                    "uid": 19002,
                    "first_seen": 1798000001.0,
                    "from_addr": "held@example.org",
                    "from_domain": "example.org",
                    "subject": "Still held notice",
                    "verdict": "review",
                    "category": "notification",
                    "measured": {"floor": "review"},
                    "investigator": {
                        "outcome": "keep_human",
                        "status": "completed",
                        "verdict": "safe",
                        "pivot_detected": False,
                    },
                },
            ],
        }
        with i18n.use_language("en"):
            html = portal_pages.mail_stream(data, ["robin"], "")
        cleared_li = html.split("Auto cleared notice", 1)[0].rsplit("<li>", 1)[1]
        held_li = html.split("Still held notice", 1)[0].rsplit("<li>", 1)[1]
        self.assertIn("Safe</span>", cleared_li)
        self.assertNotIn("Review</span>", cleared_li)
        self.assertIn("Auto-cleared</span>", cleared_li)
        # keep_human must NOT override the displayed verdict to Safe.
        self.assertIn("Review</span>", held_li)
        self.assertNotIn("Safe</span>", held_li)

    def test_decision_sections_align_hero_for_auto_cleared_decision(self):
        row = _auto_cleared_mail_row(outcome="soft_clear", phase1_verdict="review", phase1_floor="review", hold_alert=True)
        d = {
            "id": 225,
            "kind": "mail",
            "status": "answered",
            "source_version": 1,
            "mailbox": "robin@example.com",
            "sender": row["from_addr"],
            "subject": row["subject"],
            "deadline": datetime.now(timezone.utc),
            "expired": False,
            "source_current": True,
            "model_verdict": "review",
            "category": "notification",
            "evidence": row["measured"],
            "investigator": row["investigator"],
        }
        with i18n.use_language("en"):
            sections = decision_pages._render_decision_sections(d)
        top_html = sections["top"]
        audit_html = sections["audit"]
        hero_part = top_html.split("</section>", 1)[0]
        self.assertIn("hero-ok", hero_part)
        self.assertIn("rule floor: review → safe", hero_part)
        self.assertNotIn("Alert held", hero_part)
        self.assertIn("Why this was cleared", hero_part)
        self.assertNotIn("Rule raised the verdict", hero_part)
        self.assertNotIn("Why this needs your review", hero_part)
        self.assertNotIn("Hidden HTML text detected", hero_part)
        self.assertIn("Initial trigger (cleared):", audit_html)
        self.assertIn("Hidden HTML text detected", audit_html)

    def test_investigator_chips_use_released_label_when_auto_cleared(self):
        inv_cleared = {"contract_outcome": "soft_clear", "hold_alert": True}
        inv_held = {"contract_outcome": "keep_human", "hold_alert": True}
        with i18n.use_language("en"):
            self.assertIn("No alert sent (cleared)", portal_pages._investigator_chips(inv_cleared))
            self.assertNotIn("Alert held", portal_pages._investigator_chips(inv_cleared))
            self.assertIn("Alert held", portal_pages._investigator_chips(inv_held))

    def test_audit_body_omits_content_visibility_auto(self):
        self.assertIn(".audit-body{", decision_pages.STYLE)
        audit_rule = decision_pages.STYLE.split(".audit-body{", 1)[1].split("}", 1)[0]
        self.assertNotIn("content-visibility", audit_rule)


if __name__ == "__main__":
    unittest.main()
