import unittest

from dokimasia.classify import Verdict
from dokimasia.policy import decide, is_high_confidence_hard, plan_action


def V(v, cat="other", conf=0.8, bill=None):
    return Verdict(verdict=v, confidence=conf, category=cat, bill=bill or {})


class PolicyTest(unittest.TestCase):
    def test_model_cannot_lower_a_hard_rule(self):
        """The floor still owns the severity — borderline hard rules flag in INBOX."""
        d = decide(V("safe"), {"floor": "suspicious", "bulk": None})
        self.assertEqual(d.action, "flag_only")
        self.assertEqual(d.colour, "orange")      # severity comes from the floor, not the model
        self.assertEqual(d.level, 2)
        self.assertEqual(d.route, "")             # no route: nothing is moved

    def test_rule_only_lift_on_borderline_hard_stays_in_inbox(self):
        """Borderline hard signals (brand DMARC fail, lookalike, IBAN change) stay flagged in INBOX."""
        d = decide(V("safe"), {"floor": "phishing", "hits": ["x"], "hard": True})
        self.assertEqual((d.action, d.colour, d.route), ("flag_only", "red", ""))

    def test_high_confidence_hard_signals_quarantine_even_when_model_says_safe(self):
        """Exact public-intel URLs, corroborated hosts, VT malicious, weaponized attachment, and prompt injection quarantine immediately."""
        for code in (
            "public_intel_url_exact",
            "public_intel_corroborated_host",
            "virustotal_malicious",
            "weaponized_attachment_active_content",
            "prompt_injection_suspected",
        ):
            with self.subTest(code=code):
                sig = {"floor": "suspicious", "hard": True, "signal_codes": [code], "hits": [code]}
                self.assertTrue(is_high_confidence_hard(sig))
                d = decide(V("safe", conf=0.95), sig)
                self.assertEqual((d.action, d.colour, d.route, d.level), ("flag_and_move", "red", "review", 3))
                plan = plan_action(d, sig, target_folder="AI Quarantine")
                self.assertEqual(plan.kind, "quarantine_move")
                self.assertEqual(plan.target_folder, "AI Quarantine")

    def test_multi_tenant_openphish_stays_in_inbox_while_dedicated_quarantines(self):
        from email.message import EmailMessage
        from dokimasia import signals as signals_mod

        msg = EmailMessage()
        msg["From"] = "Example Org <info@example.org>"
        msg["To"] = "alice@example.net"
        msg["Subject"] = "Shared document"
        msg["Authentication-Results"] = "mail.example.com; spf=pass; dkim=pass header.d=example.org; dmarc=pass"
        msg.set_content("View https://docs.google.com/forms/d/e/123")

        sig_mt = signals_mod.rule_signals(
            msg,
            brands=(),
            brand_domains={},
            authserv="mail.example.com",
            history_hits=2,
            sent_to=1,
            thread_level=0,
            trusted=(),
            public_intel={"openphish_hosts": [{"host": "docs.google.com", "multi_tenant": True}]},
        )
        self.assertIn("openphish_multi_tenant_host", sig_mt["signal_codes"])
        self.assertNotIn("openphish_host", sig_mt["signal_codes"])
        self.assertFalse(is_high_confidence_hard(sig_mt))
        d_mt = decide(V("safe", conf=0.9), sig_mt)
        self.assertEqual((d_mt.action, d_mt.colour, d_mt.level, d_mt.route), ("flag_only", "yellow", 1, ""))
        self.assertEqual(plan_action(d_mt, sig_mt, target_folder="AI Quarantine").kind, "flag_inbox")
        # Calibration still attributes multi-tenant OpenPhish to the openphish_host family
        self.assertIn("openphish_host", signals_mod.extract_signal_tags(sig_mt))

        # Wave 3: Single-feed bare OpenPhish host stays flagged at Level-1 review in INBOX;
        # exact malicious URL matches quarantine immediately at Level 3.
        sig_ded = signals_mod.rule_signals(
            msg,
            brands=(),
            brand_domains={},
            authserv="mail.example.com",
            history_hits=2,
            sent_to=1,
            thread_level=0,
            trusted=(),
            public_intel={"openphish_hosts": [{"host": "evil-login.store", "multi_tenant": False}]},
        )
        self.assertIn("openphish_host", sig_ded["signal_codes"])
        self.assertFalse(is_high_confidence_hard(sig_ded))
        d_ded = decide(V("safe", conf=0.9), sig_ded)
        self.assertEqual((d_ded.action, d_ded.colour, d_ded.level, d_ded.route), ("flag_only", "yellow", 1, ""))
        self.assertEqual(plan_action(d_ded, sig_ded, target_folder="AI Quarantine").kind, "flag_inbox")

        sig_exact = signals_mod.rule_signals(
            msg,
            brands=(),
            brand_domains={},
            authserv="mail.example.com",
            history_hits=2,
            sent_to=1,
            thread_level=0,
            trusted=(),
            public_intel={
                "exact_url_matches": [{"feed": "openphish_host", "host": "evil-login.store", "threat_kind": "phishing"}],
                "openphish_hosts": [{"host": "evil-login.store", "multi_tenant": False}],
            },
        )
        self.assertIn("public_intel_url_exact", sig_exact["signal_codes"])
        self.assertTrue(is_high_confidence_hard(sig_exact))
        d_exact = decide(V("safe", conf=0.9), sig_exact)
        self.assertEqual((d_exact.action, d_exact.colour, d_exact.level, d_exact.route), ("flag_and_move", "red", 3, "review"))
        self.assertEqual(plan_action(d_exact, sig_exact, target_folder="AI Quarantine").kind, "quarantine_move")

    def test_review_and_suspicious_stay_flagged_in_inbox(self):
        """Tiered quarantine: level 1 (review) and level 2 (suspicious) stay flagged in INBOX."""
        d1 = decide(V("review", conf=0.6), {"floor": "safe", "bulk": None})
        self.assertEqual((d1.action, d1.colour, d1.route), ("flag_only", "yellow", ""))
        d2 = decide(V("suspicious", conf=0.8), {"floor": "suspicious", "hits": [], "hard": True})
        self.assertEqual((d2.action, d2.colour, d2.route), ("flag_only", "orange", ""))

    def test_safe_mail_is_left_alone(self):
        d = decide(V("safe", cat="newsletter"), {"floor": "safe", "bulk": "list-unsubscribe"})
        self.assertEqual(d.action, "none")
        self.assertFalse(d.alert)
        self.assertEqual(d.colour, "")

    def test_soft_signal_is_yellow_in_inbox(self):
        d = decide(V("review", conf=0.6), {"floor": "review", "bulk": None})
        self.assertEqual((d.action, d.colour, d.route), ("flag_only", "yellow", ""))

    def test_phishing_is_red_and_quarantined(self):
        d = decide(V("phishing", conf=0.95), {"floor": "suspicious", "bulk": None})
        self.assertEqual((d.action, d.colour, d.route), ("flag_and_move", "red", "review"))

    def test_phishing_with_a_structural_hit_goes_to_quarantine_not_junk(self):
        d = decide(V("phishing", conf=0.95),
                   {"floor": "suspicious", "hits": [], "hard": True, "hard_hits": ["x"]})
        self.assertEqual((d.action, d.route, d.colour), ("flag_and_move", "review", "red"))

    def test_phishing_without_a_structural_hit_goes_to_quarantine(self):
        d = decide(V("phishing", conf=0.95), {"floor": "safe", "hits": [], "hard": False})
        self.assertEqual((d.action, d.route), ("flag_and_move", "review"))

    def test_a_structural_hit_under_a_safe_model_moves_nothing_at_all(self):
        d = decide(V("safe"), {"floor": "suspicious", "hits": [], "hard": True})
        self.assertEqual((d.action, d.route), ("flag_only", ""))

    def test_safe_mail_has_no_route_at_all(self):
        d = decide(V("safe"), {"floor": "safe", "hits": []})
        self.assertEqual((d.action, d.route), ("none", ""))

    def test_trusted_bill_does_not_alert(self):
        d = decide(V("safe", cat="bill", bill={"payee": "Eneco", "amount": "142,30"}),
                   {"floor": "safe", "bulk": None, "trusted_bill": True})
        self.assertEqual(d.action, "none")
        self.assertFalse(d.alert)
        self.assertTrue(d.bill)


if __name__ == "__main__":
    unittest.main()
