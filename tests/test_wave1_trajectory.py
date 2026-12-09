"""Wave 1 / W1.3: Multi-turn thread trajectory + claimed_org / third_party_referral / off_channel."""
import json
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path

from dokimasia import classify, escalation, features
from dokimasia.config import EscalationCfg
from tests._fake_store import Store


class Wave1TrajectoryAndAsksTests(unittest.TestCase):
    def test_parse_response_extracts_claimed_org_referral_and_off_channel(self):
        raw = json.dumps({
            "verdict": "safe",
            "confidence": 0.82,
            "category": "recruiter",
            "novelty_only": False,
            "claimed_org": "Philips Executive Search",
            "reasons": ["Verwijst naar externe CV-specialist"],
            "asks_for": {
                "credentials": False,
                "payment": False,
                "personal_data": False,
                "attachment_open": False,
                "paid_service": False,
                "third_party_referral": True,
                "off_channel": True,
            },
            "bill": {},
        })
        v = classify.parse_response(raw)
        self.assertEqual(v.claimed_org, "Philips Executive Search")
        self.assertTrue(v.asks_for["third_party_referral"])
        self.assertTrue(v.asks_for["off_channel"])
        self.assertTrue(v.shape_requests_complete)

    def test_thread_history_is_mailbox_scoped_and_renders_trajectory_prompt(self):
        with tempfile.TemporaryDirectory() as td:
            st = Store(str(Path(td) / "t.db"))
            self.addCleanup(st.close)
            st.mailbox = "robin@example.com"
            st.set_uidvalidity("robin@example.com", 1)
            st.mark_seen(
                "robin@example.com", 1, "<turn1@example.test>", status="classified",
                from_addr="emma@outlook.com", from_domain="outlook.com",
                subject="Confidential VP Role", verdict="safe", category="recruiter",
            )
            st.record_decision_evidence(1, {"model_contact": {"asks_for": {"paid_service": False}}})
            # Sibling mailbox must never leak
            st.mailbox = "partner@example.com"
            st.set_uidvalidity("partner@example.com", 1)
            st.mark_seen(
                "partner@example.com", 1, "<turn1@example.test>", status="classified",
                from_addr="other@example.org", from_domain="example.org",
                subject="Confidential VP Role", verdict="phishing", category="other",
            )
            st.mailbox = "robin@example.com"
            hist = st.thread_history(["<turn1@example.test>"], "confidential role", "emma@outlook.com",
                                     exclude_message_id="<turn2@example.test>")
            self.assertEqual(len(hist), 1)
            self.assertEqual(hist[0]["from_domain"], "outlook.com")
            self.assertEqual(hist[0]["category"], "recruiter")
            self.assertEqual(hist[0]["verdict"], "safe")

        facts = {"display_name": "Emma", "from_addr": "emma@outlook.com", "registrable_domain": "outlook.com",
                 "reply_to": "", "return_path_domain": "outlook.com", "date": "2026-11-25"}
        auth = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "authserv": "mail.example.com"}
        sig = {"hits": [], "covered": [], "rspamd": {}}
        prompt = classify.build_prompt(
            facts, auth, sig, "Use this paid CV specialist and ping me on WhatsApp.",
            [], [], 1000, thread_history=hist,
        )
        self.assertIn("Thread-verloop (eigen meting): 1 eerdere mail(s)", prompt)
        self.assertIn("outlook.com (recruiter/safe)", prompt)

    def test_cold_third_party_referral_and_freemail_claimed_org_escalate(self):
        cfg = EscalationCfg(enabled=True, employers=("Kendrion",), first_name="Robin")
        msg = EmailMessage()
        msg["From"] = "Emma <emma91@outlook.com>"
        msg["Subject"] = "Next step"
        msg.set_content("Great talking. Please work with our documentation specialist.")
        facts = features.sender_facts(msg)
        v_ref = classify.Verdict(
            verdict="safe", confidence=0.85, category="recruiter",
            asks_for={"credentials": False, "payment": False, "personal_data": False,
                      "attachment_open": False, "paid_service": False,
                      "third_party_referral": True, "off_channel": False},
        )
        sig = {"floor": "safe", "hard": False, "hits": [], "hard_hits": [],
               "first_contact": True, "new_sender": True, "facts": facts}
        contact = escalation.assess_contact(
            signals=sig, verdict=v_ref, body=msg.get_content(), links=[], attachments=[],
            personal_score=0, facts=facts,
        )
        self.assertTrue(contact["research_candidate"])
        self.assertTrue(any("externe dienst" in e for e in contact["evidence"]))
        ok, reasons = escalation.should_escalate(
            msg=msg, facts=facts, verdict=v_ref, auth={}, history_hits=0, sent_to=0,
            cfg=cfg, body=msg.get_content(), links=[], attachments=[], own_domain="example.com",
            personal_score=0,
        )
        self.assertTrue(ok)
        self.assertTrue(any("externe dienst" in r for r in reasons))

        v_org = classify.Verdict(
            verdict="safe", confidence=0.85, category="recruiter",
            claimed_org="Philips",
            asks_for={"credentials": False, "payment": False, "personal_data": False,
                      "attachment_open": False, "paid_service": False,
                      "third_party_referral": False, "off_channel": False},
        )
        contact_org = escalation.assess_contact(
            signals=sig, verdict=v_org, body="Hello there.", links=[], attachments=[],
            personal_score=0, facts=facts,
        )
        self.assertTrue(contact_org["research_candidate"])
        self.assertTrue(any("Philips" in e for e in contact_org["evidence"]))
        ok_org, reasons_org = escalation.should_escalate(
            msg=msg, facts=facts, verdict=v_org, auth={}, history_hits=0, sent_to=0,
            cfg=cfg, body="Hello there.", links=[], attachments=[], own_domain="example.com",
            personal_score=0,
        )
        self.assertTrue(ok_org)
        self.assertTrue(any("Philips" in r for r in reasons_org))


if __name__ == "__main__":
    unittest.main()
