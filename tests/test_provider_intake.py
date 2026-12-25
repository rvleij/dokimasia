"""Offline intake, including both lookalike checks and the actual mailbox action."""
import json
import unittest
from dataclasses import replace
from email.message import EmailMessage
from unittest.mock import patch

from dokimasia import classify, conversation, main, signals, virustotal
from dokimasia.config import BrandsCfg
from tests._fake_store import Store
from tests.gap_fixtures import config, run


def opinion(**changes):
    asks = dict.fromkeys(("credentials", "payment", "personal_data", "attachment_open",
                          "paid_service", "third_party_referral", "off_channel"), False)
    return classify.parse_response(json.dumps({
        "verdict": "safe", "category": "correspondence", "confidence": .94,
        "asks_for": asks, "claimed_org": "", "sender_brand_fit": "unknown",
        "payment_kind": "none", **changes,
    }), strict=True)


class ProviderIntakeTests(unittest.TestCase):
    def process(self, verdict, *, sent=1):
        cfg = replace(config(), brands=BrandsCfg(domains={"PostNL": ("postnl.nl",)}))
        msg = EmailMessage()
        msg["From"] = "Example <person@posteo.de>"
        msg["To"] = cfg.imap.mailbox
        msg["Subject"] = "Schedule for v2025.10.8"
        msg["Message-ID"] = "<routine@example.org>"
        msg["Authentication-Results"] = (
            "mail.example.com; dkim=pass; dmarc=pass header.from=posteo.de")
        msg.set_content("The meeting is still on for Monday.")
        ctx = dict(maturity_tier="fresh_two_way", personal_vendor_domains=["postnl.nl"],
                   sender_domain_stats=dict(in_n=0, established_days=2.8,
                                            has_mature_two_way=False, in_junk=0))
        store = Store()
        self.addCleanup(store.close)
        passes = []
        rules = signals.rule_signals

        def observe(*args, **kwargs):
            result = rules(*args, **kwargs)
            passes.append(set(result["signal_codes"]))
            return result

        with patch.object(virustotal, "lookup", return_value=[]), \
                patch.object(conversation, "lookup_identity_context", return_value=ctx), \
                patch.object(signals, "rule_signals", side_effect=observe):
            result = run(store, cfg, msg.as_bytes(), history=0, sent=sent, verdict=verdict)
        return result, passes

    def test_outbound_only(self):
        result, passes = self.process(opinion())
        # §3.1: authenticated posteo.de stops firing domain-typosquat rules on Pass 1.
        self.assertEqual(passes, [set()])
        self.assertEqual(result["modelcalls"], 1)
        self.assertEqual(result["signals"]["floor"], "safe")
        self.assertEqual((result["signals"]["history_hits"], result["signals"]["sent_to"]), (0, 1))
        self.assertEqual(result["action"], "none")
        self.assertFalse({"FLAG", "REMOVE_FLAG", "COPY"} & {call[0] for call in result["imap"]})

    def test_content_and_ai_risks_still_flag_shared_provider_mail(self):
        # §3.1: stopping domain-typosquat lookalike NEVER excuses content/brand/ask/verdict risks.
        for changes in (
            dict(asks_for={**opinion().asks_for, "off_channel": True}),
            dict(asks_for={**opinion().asks_for, "credentials": True}),
            dict(asks_for={**opinion().asks_for, "payment": True}),
            dict(verdict="review"),
        ):
            with self.subTest(sent=1, changes=changes):
                result, passes = self.process(opinion(**changes))
                self.assertEqual(passes, [set()])
                self.assertTrue(
                    "FLAG" in [call[0] for call in result["imap"]]
                    or result["signals"]["floor"] in ("review", "suspicious"),
                    (changes, result["signals"]["floor"], result["imap"]),
                )

        # Cold inbound (sent=0) claiming an organization/brand mismatch flags via ai_brand_domain_mismatch.
        cold_res, cold_passes = self.process(
            opinion(sender_brand_fit="mismatch", claimed_org="PostNL"),
            sent=0,
        )
        self.assertEqual(cold_passes, [set()])
        self.assertIn("FLAG", [call[0] for call in cold_res["imap"]])
        self.assertEqual(cold_res["signals"]["floor"], "review")

    def test_boundary_and_coverage(self):
        inputs = dict(facts={"from_domain": "posteo.de"}, verdict=opinion(confidence=.85),
                      payment={}, inspection=set(), body_limit=20,
                      body_info={"plain": "Hello", "text": "Hello", "html": ""})
        self.assertTrue(main._provider_collision_allowed(**inputs))
        for change in (dict(body_limit=5), dict(inspection={"inspection_limit"}),
                       dict(links_truncated=True), dict(payment={"uncertain": True}),
                       dict(facts={"from_domain": "example.org"}), dict(verdict=opinion(confidence=.849))):
            with self.subTest(change=change):
                self.assertFalse(main._provider_collision_allowed(**{**inputs, **change}))
