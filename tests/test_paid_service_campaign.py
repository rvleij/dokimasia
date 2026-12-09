"""The four 24-11-2026 rules: a paid service is an ask, a repeated campaign has teeth,
a known sender can still be researched, and no reply percentage is invented.

Each case is the dixonjane-shaped mail (gmail, forwarded recruiter chain, "paid documentation
specialist") reduced to signals, plus the negative controls that must stay silent.
"""
import unittest

from dokimasia import escalation as E
from dokimasia import features
from dokimasia.classify import Verdict, parse_response


def verdict(**kw) -> Verdict:
    base: dict = dict(verdict="safe", confidence=0.68, category="recruiter",
                      reasons=["doorgestuurde recruiterketen"], asks_for={})
    base.update(kw)
    return Verdict(**base)


def signals(**kw) -> dict:
    base: dict = dict(floor="safe", hits=[], hard=False, hard_hits=[], trusted_bill=False)
    base.update(kw)
    return base


def assess(v, sig):
    return E.assess_contact(signals=sig, verdict=v, body="tekst", links=[],
                            attachments=[], personal_score=0)


class PaidServiceIsAnAsk(unittest.TestCase):
    def test_paid_service_raises_the_floor_to_review_and_never_to_phishing(self):
        contact = assess(verdict(asks_for={"paid_service": True}), signals())
        self.assertEqual(contact["intent"], ["paid_service"])
        self.assertEqual(contact["kind"], "A")
        sig, decision = E.contact_decision(verdict(asks_for={"paid_service": True}),
                                          signals(campaign_prior=0), contact)
        self.assertEqual(sig["floor"], "review")
        # A rule that lifts a "safe" model only flags; it never moves the mail.
        self.assertEqual(decision.action, "flag_only")
        self.assertEqual(decision.level, 1)
        self.assertIn("betaalde dienst", " ".join(decision.reasons))

    def test_an_existing_bill_relation_may_pitch_extra_work(self):
        contact = assess(verdict(asks_for={"paid_service": True}), signals(trusted_bill=True))
        self.assertEqual(contact["intent"], [])
        self.assertEqual(contact["evidence"], [])
        sig, decision = E.contact_decision(verdict(asks_for={"paid_service": True}),
                                          signals(trusted_bill=True), contact)
        self.assertEqual(sig["floor"], "safe")
        self.assertEqual(decision.action, "none")

    def test_absent_field_keeps_the_old_behaviour(self):
        # A model that predates the field (or omits it) must not change any decision.
        contact = assess(verdict(asks_for={}), signals())
        self.assertEqual(contact["intent"], [])
        self.assertEqual(contact["evidence"], [])
        self.assertEqual(contact["research_candidate"], False)

    def test_parser_reads_the_new_field_and_tolerates_its_absence(self):
        parsed = parse_response('{"verdict":"safe","confidence":0.7,"category":"recruiter",'
                       '"asks_for":{"credentials":false,"payment":false,"personal_data":false,'
                       '"attachment_open":false,"paid_service":true}}')
        self.assertTrue(parsed.asks_for["paid_service"])
        old = parse_response('{"verdict":"safe","confidence":0.7,"category":"recruiter",'
                    '"asks_for":{"credentials":false,"payment":false,"personal_data":false,'
                    '"attachment_open":false}}')
        self.assertFalse(old.asks_for.get("paid_service"))
        # The shape-completeness check still speaks about the four original asks only.
        self.assertTrue(parsed.shape_requests_complete)


class CampaignGetsTeeth(unittest.TestCase):
    ROLE = "roleword+name@gmail.com"

    def test_second_mail_of_a_roleword_recruitment_campaign_is_flagged(self):
        contact = assess(verdict(), signals(campaign_prior=1, campaign_fingerprint=self.ROLE))
        self.assertTrue(contact["campaign_repeat"])
        sig, decision = E.contact_decision(verdict(), signals(campaign_prior=1,
                                                             campaign_fingerprint=self.ROLE),
                                          contact)
        self.assertEqual(sig["floor"], "review")
        self.assertEqual(decision.action, "flag_only")

    def test_an_ordinary_gmail_thread_is_not_a_campaign(self):
        # gmail.com + v1:a0:l0:r1 is the most common shape on the internet: a plain
        # correspondent repeating it must stay silent.
        contact = assess(verdict(category="personal"), signals(campaign_prior=3,
                                                               campaign_fingerprint="plain@gmail.com"))
        # The counter is allowed to be true; what must not happen is a raise from it.
        self.assertEqual(contact["evidence"], [])
        sig, decision = E.contact_decision(verdict(category="personal"),
                                          signals(campaign_prior=3,
                                                  campaign_fingerprint="plain@gmail.com"), contact)
        self.assertEqual(sig["floor"], "safe")

    def test_a_repeat_without_the_roleword_fingerprint_stays_silent(self):
        contact = assess(verdict(), signals(campaign_prior=2,
                                            campaign_fingerprint="name+digits@gmail.com"))
        self.assertEqual(contact["evidence"], [])

    def test_the_real_sender_shape_is_recognised_as_a_roleword_address(self):
        self.assertEqual(E.address_class("dixonjane.executivesearch@gmail.com"),
                         "roleword+name@gmail.com")


class ResearchGate(unittest.TestCase):
    def test_paid_service_in_a_repeated_campaign_is_researched(self):
        contact = assess(verdict(asks_for={"paid_service": True}),
                         signals(campaign_prior=1, campaign_fingerprint="roleword+name@gmail.com"))
        self.assertTrue(contact["research_candidate"])
        reason = E.auto_reason(verdict=verdict(), contact=contact, signals=signals(),
                               known={"heard_from": True, "sent_to": False}, relation=None,
                               decision=None)
        self.assertIn("Betaalde dienst", reason)

    def test_first_occurrence_is_not_researched_on_campaign_grounds(self):
        contact = assess(verdict(asks_for={"paid_service": True}), signals())
        self.assertFalse(contact["research_candidate"])

    def test_campaign_alone_is_not_a_research_reason(self):
        contact = assess(verdict(), signals(campaign_prior=2,
                                            campaign_fingerprint="roleword+name@gmail.com"))
        self.assertFalse(contact["research_candidate"])


class ReplyLineIsNotInvented(unittest.TestCase):
    def test_a_flag_does_not_become_a_percentage(self):
        line = features.reply_line(7, 5, {"reply_rate": 1.0})
        self.assertEqual(line, "7 in / 5 uit, 5 van 7 beantwoord")
        self.assertNotIn("%", line)

    def test_a_real_rate_is_still_printed(self):
        self.assertIn("antwoordt 50%",
                      features.reply_line(8, 4, {"reply_rate": 0.5}))

    def test_no_answer_yet(self):
        self.assertEqual(features.reply_line(4, 0, {"reply_rate": 0.0}),
                         "4 in / 0 uit, nog geen antwoord")


if __name__ == "__main__":
    unittest.main()
