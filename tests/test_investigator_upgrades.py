"""Upgrade severity and permission to move mail are separate decisions."""
from __future__ import annotations

from email.message import EmailMessage
import unittest

from dokimasia import bills, classify, escalation, investigator, policy, signals


def _contract(level=1, verdict="phishing", confidence=0.75, **overrides):
    args = dict(
        phase1_level=level, phase1_verdict=("safe", "review", "suspicious")[level],
        verdict_obj=classify.Verdict(), signals={}, payment={},
        inv_result={"verdict": verdict, "confidence": confidence},
    )
    return investigator.verify_evidence_contract(**{**args, **overrides})


class UpgradeActionTests(unittest.TestCase):
    def assert_upgrade(self, result, level, action, colour, basis):
        self.assertEqual((result["outcome"], result["reason"]), ("upgrade", "investigator_upgrade"))
        self.assertEqual((result["target_level"], result["target_action"], result["target_colour"],
                          result["upgrade_basis"]), (level, action, colour, basis))
        self.assertEqual(result["blocked_reasons"], [])

    def test_all_upgrades_keep_confidence_and_severity(self):
        for prior, verdict, target, action, colour, basis in (
            (0, "review", 1, "flag_only", "orange", "review"),
            (0, "suspicious", 2, "flag_only", "orange", "suspicious"),
            (1, "suspicious", 2, "flag_only", "orange", "suspicious"),
            (0, "phishing", 3, "flag_only", "red", "uncorroborated"),
            (1, "phishing", 3, "flag_only", "red", "uncorroborated"),
            (2, "phishing", 3, "move_review", "red", "prior_suspicious"),
        ):
            with self.subTest(prior=prior, verdict=verdict):
                below = _contract(prior, verdict, 0.749, payment={"changed": True})
                self.assertEqual(below["reason"], "low_confidence_upgrade_ignored")
                self.assertEqual(below["target_level"], prior)
                self.assertNotIn("upgrade_basis", below)
                self.assert_upgrade(_contract(prior, verdict), target, action, colour, basis)

    def test_corroboration_only_changes_phishing_disposition(self):
        cases = {
            "known_threat": policy.HIGH_CONFIDENCE_HARD_CODES,
            "payment_change": ("payment_iban_changed",),
            "impersonation": ("personal_display_impersonation", "personal_domain_lookalike",
                              "lookalike_domain", "own_address_spoof", "brand_dmarc_fail", "brand_mismatch"),
            "deceptive_link": ("link_text_mismatch", "qr_lookalike_domain", "ocr_lookalike_domain"),
        }
        for prior in (0, 1):
            for basis, codes in cases.items():
                for code in codes:
                    with self.subTest(prior=prior, code=code):
                        sig = {"signal_codes": [code]}
                        self.assert_upgrade(_contract(prior, signals=sig), 3, "move_review", "red", basis)
                        self.assert_upgrade(_contract(prior, "suspicious", signals=sig),
                                            2, "flag_only", "orange", "suspicious")
        self.assert_upgrade(_contract(bill_warning="iban_changed"), 3, "flag_only", "red", "uncorroborated")

    def test_configured_brand_claim_and_model_claim_have_distinct_origins(self):
        for display, code, action, basis in (
            ("Billing", "ai_brand_domain_mismatch", "flag_only", "uncorroborated"),
            ("ExampleBank Billing", "brand_mismatch", "move_review", "impersonation"),
        ):
            with self.subTest(display=display):
                msg = EmailMessage()
                msg["From"] = f"{display} <sender@outside.example.org>"
                msg.set_content("Synthetic account reminder")
                sig = signals.rule_signals(msg, brand_domains={"ExampleBank": ("examplebank.com",)})
                verdict = classify.Verdict(verdict="safe", confidence=0.9, category="notification",
                                           claimed_org="ExampleBank", sender_brand_fit="mismatch")
                contact = escalation.assess_contact(signals=sig, verdict=verdict, body="", links=[],
                                                    attachments=[], personal_score=0)
                final, decision = escalation.contact_decision(verdict, sig, contact)
                self.assertEqual(decision.level, 1)
                self.assertEqual(set(final["signal_codes"]) & {"brand_mismatch", "ai_brand_domain_mismatch"}, {code})
                self.assert_upgrade(_contract(signals=final, verdict_obj=verdict), 3, action, "red", basis)

    def test_claimed_credential_theft_needs_independent_evidence(self):
        claims = {
            "inv_result": dict(verdict="phishing", confidence=1.0, pivot_detected=True,
                               reasoning=["virustotal: malicious"], evidence_refs=["openphish_host"],
                               upgrade_basis="known_threat", target_action="move_review"),
            "verdict_obj": classify.Verdict(asks_for={"credentials": True}, sender_brand_fit="mismatch"),
            "signals": dict(hard=True, hard_hits=["virustotal: 99/99 malicious", "openphish_host"],
                            auth={"dmarc": "fail"}, signal_codes=[
                                "dmarc_fail", "missing_auth_results", "ai_brand_domain_mismatch", "rspamd_threshold",
                                "thread_participant_shift", "freemail_reply_to", "shortened_link",
                                "sender_style_drift", "callback_phishing_candidate", "disposable_email",
                            ]),
            "tool_evidence": {"domain_intel": {"example.org": {"vt": {"status": "quota"}}}},
            "pub_intel": {"matched": True, "disposable_sender": True},
            "bill_warning": "amount_outlier", "payment": {"changed": "true", "unknown_accounts": ["unknown"]},
            "rdap_young": True, "ct_young": True,
        }
        self.assert_upgrade(_contract(**claims), 3, "flag_only", "red", "uncorroborated")
        claims["signals"]["signal_codes"].append("link_text_mismatch")
        self.assert_upgrade(_contract(**claims), 3, "move_review", "red", "deceptive_link")

    def test_sensitive_reply_redirect_requires_unambiguous_non_shared_sender(self):
        for sender, reply, duplicate, expected in (
            ("example.org", "desk@gmail.com", False, True),
            ("example.org", "desk@example.org", False, False),
            ("example.org", "desk@gmail.com, help@yahoo.com", False, False),
            ("example.org", "desk@gmail.com", True, False),
            ("posteo.de", "desk@gmail.com", False, False),
            ("yahoo.com", "desk@gmail.com", False, False),
        ):
            with self.subTest(sender=sender, reply=reply, duplicate=duplicate):
                msg = EmailMessage()
                msg["From"] = "support@" + sender
                msg["Reply-To"] = reply
                if duplicate:
                    msg.set_raw("Reply-To", "other@example.org")
                msg.set_content("Test")
                sig = signals.rule_signals(msg)
                for key in ("personal_data", "credentials", "payment"):
                    primary = classify.Verdict(asks_for={key: True})
                    result = _contract(signals=sig, verdict_obj=primary)
                    if expected and key != "payment":
                        self.assert_upgrade(result, 3, "move_review", "red", "reply_redirect")
                    else:
                        self.assert_upgrade(result, 3, "flag_only", "red", "uncorroborated")

    def test_structured_feed_match_excludes_shared_or_incomplete_hits(self):
        def review(entry):
            return _contract(pub_intel={"openphish_hosts": [entry]})

        # Wave 3 policy: single-feed bare hosts (dedicated or multi-tenant) do NOT independently
        # authorize quarantine upgrade; only exact URL SHA-256 matches (`exact_url_matches`) do.
        for ambiguous in ("threat.example.org", {}, {"host": "threat.example.org"},
                          {"host": "threat.example.org", "multi_tenant": True},
                          {"host": "threat.example.org", "multi_tenant": False},
                          {"host": "docs.google.com", "multi_tenant": False},
                          {"host": "tenant.pages.dev", "multi_tenant": False}):
            self.assert_upgrade(review(ambiguous), 3, "flag_only", "red", "uncorroborated")
        self.assert_upgrade(
            _contract(pub_intel={
                "exact_url_matches": [
                    {"feed": "openphish_host", "host": "threat.example.org", "threat_kind": "phishing"},
                ],
            }),
            3, "move_review", "red", "known_threat",
        )

    def test_authenticated_correspondent_and_changed_payment_account(self):
        sender = "invoices@supplier.example"
        sig = {"auth": {"dkim": "pass", "dmarc": "pass"}, "history_hits": 12, "sent_to": 3}
        original = "NL00TEST0123456789"
        replacement = "NL00TEST0987654321"

        def payment(account, anchors):
            return bills.payment_deviation([{"iban": account, "quoted": False}], anchors,
                                            mailbox="buyer@example.org", from_addr=sender, message_id="synthetic")

        for verified in (False, True):
            with self.subTest(verified=verified):
                anchors = [{"iban": original}] if verified else []
                for _ in range(3):
                    routine = _contract(0, "safe", signals=sig, payment=payment(original, anchors))
                    self.assertEqual((routine["target_level"], routine["reason"]), (0, "confirmed_safe"))
                unusual = _contract(signals=sig, payment=payment(original, anchors))
                self.assert_upgrade(unusual, 3, "flag_only", "red", "uncorroborated")
                pivot = _contract(signals=sig, payment=payment(replacement, anchors))
                self.assert_upgrade(pivot, 3, "move_review" if verified else "flag_only", "red",
                                    "payment_change" if verified else "uncorroborated")
