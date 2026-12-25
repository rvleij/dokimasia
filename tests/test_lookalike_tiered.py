"""Synthetic unit & paired-sequence tests for Wave 3 Priority 2B (Decision 1: Option B Two-Tier Lookalike):
- Short-label distance-2 ratio tightened (`min_len >= 5 and max_len >= 6` on curated brand packs)
- Isolated `dist == 2` aligned-DMARC non-brand-claim non-confusable collisions -> `lookalike_domain_soft` (`hard=False`, `floor="review"`)
- `dist == 1`, exact SLD/different TLD, token containment, digit/visual homoglyphs (`g00gle`, `rnicrosoft`, `poste0`),
  provider-collision TLD variants (`posteo.org`), brand claims, freemail/shared, or `dmarc != pass` -> `lookalike_domain` (`hard=True`, `floor="suspicious"`)
- Contract 2b lowers `lookalike_domain_soft` ONLY when RDAP >= 365d + clean DNS posture + zero asks + `safe >= 0.85`;
  blocks on young domain, `quota_exhausted`, Contract 3, or compromised aged domain pivoting to sensitive asks;
  blocks canonical website IBAN exposure.
"""
from __future__ import annotations

from email.message import EmailMessage
import unittest

from dokimasia import classify, investigator, policy, signals


EDGE = "mail.example.test"
BRANDS = {
    "Acme": ("acme.example",),
    "Mercuris": ("mercuris.example",),
    "Google": ("google.com",),
    "Microsoft": ("microsoft.com",),
    "PostNL": ("postnl.nl",),
}


def _mail(
    *,
    domain: str,
    display: str = "Sender",
    subject: str = "Quarterly newsletter",
    body: str = "Hello, here is our seasonal update.",
    auth: str | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = f"{display} <hello@{domain}>"
    msg["To"] = "alice@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = f"<lk@{domain}>"
    msg["Authentication-Results"] = (
        auth if auth is not None else f"{EDGE}; spf=pass; dkim=pass; dmarc=pass header.from={domain}"
    )
    msg.set_content(body)
    return msg


class LookalikeTwoTierTests(unittest.TestCase):
    def test_short_4_char_brand_does_not_false_match_at_dist2(self):
        # 4-char brand `acme` vs 4-char `alpa` (dist 2, 50% edit ratio) -> None
        self.assertIsNone(signals.lookalike_detail("alpa.example", ("acme.example",)))
        # 4-char brand `acme` vs 4-char `acne` (dist 1) -> stays dist1!
        self.assertEqual(signals.lookalike_detail("acne.example", ("acme.example",)), ("acme.example", "dist1"))
        # 5-char `apple` vs 7-char `appleid` (min_len=5, max_len=7, dist 2) -> stays dist2!
        self.assertEqual(signals.lookalike_detail("appleid.com", ("apple.com",)), ("apple.com", "dist2"))

    def test_isolated_dist2_aligned_dmarc_routes_to_soft_review(self):
        # `merkurio.example` vs `mercuris.example` (dist 2: c->k, s->o; no digits, no confusables, no brand claim)
        msg = _mail(domain="merkurio.example", display="Merkurio Studio")
        sig = signals.rule_signals(msg, authserv=EDGE, brand_domains=BRANDS)
        self.assertEqual(sig["floor"], "review")
        self.assertFalse(sig["hard"])
        self.assertIn("lookalike_domain_soft", sig["signal_codes"])
        self.assertNotIn("lookalike_domain", sig["signal_codes"])

    def test_dist1_homoglyph_digit_brand_claim_and_unauth_stay_hard(self):
        # §3.2: non-visual DMARC=pass dist1 free of brand claims routes to lookalike_domain_soft.
        sig_soft_d1 = signals.rule_signals(_mail(domain="mercuriz.example"), authserv=EDGE, brand_domains=BRANDS)
        self.assertEqual(sig_soft_d1["floor"], "review")
        self.assertFalse(sig_soft_d1["hard"])
        self.assertIn("lookalike_domain_soft", sig_soft_d1["signal_codes"])
        self.assertNotIn("lookalike_domain", sig_soft_d1["signal_codes"])

        hard_cases = (
            ("unauth_dist1", _mail(domain="mercuriz.example", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none")),
            ("visual_dist1_l_i", _mail(domain="mercurls.example")),
            ("digit_dist1", _mail(domain="mercur1s.example")),
            ("exact_sld_diff_tld", _mail(domain="mercuris.net")),
            ("token_containment", _mail(domain="mercuris-billing.example")),
            ("digit_spoof_g00gle", _mail(domain="g00gle.com")),
            ("visual_rn_microsoft", _mail(domain="rnicrosoft.com")),
            ("digit_poste0", _mail(domain="poste0.de")),
            ("provider_tld_posteo_org", _mail(domain="posteo.org")),
            ("brand_claim_display", _mail(domain="merkurio.example", display="Mercuris Support")),
            ("brand_claim_body", _mail(domain="merkurio.example", body="Mercuris account notice")),
            ("dmarc_none", _mail(domain="merkurio.example", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=none")),
            ("dmarc_fail", _mail(domain="merkurio.example", auth=f"{EDGE}; spf=pass; dkim=pass; dmarc=fail")),
        )
        for name, msg in hard_cases:
            with self.subTest(case=name):
                sig = signals.rule_signals(msg, authserv=EDGE, brand_domains=BRANDS)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("lookalike_domain", sig["signal_codes"])
                self.assertNotIn("lookalike_domain_soft", sig["signal_codes"])

    def test_paired_sequence_soft_lookalike_aged_benign_vs_young_quota_and_compromised_pivot(self):
        base_sig = {
            "floor": "review",
            "hard": False,
            "signal_codes": ["lookalike_domain_soft"],
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "facts": {"from_addr": "hello@merkurio.example", "from_domain": "merkurio.example",
                      "registrable_domain": "merkurio.example"},
        }
        final_safe = {"verdict": "safe", "confidence": 0.94, "pivot_detected": False}
        aged_intel = {
            "domain_intel": {
                "merkurio.example": {
                    "domain": "merkurio.example",
                    "rdap_young": False,
                    "ct_young": False,
                    "rdap": {"status": "ok", "age_days": 1400, "young": False},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"first_seen_age_days": 900},
                    "vt": {},
                }
            }
        }

        # 1. Benign aged non-ask mail -> Contract 2b soft_clear
        v_benign = classify.Verdict(verdict="safe", confidence=0.92, category="correspondence")
        r_ok = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            verdict_obj=v_benign, signals=base_sig, payment={},
            inv_result=final_safe, tool_evidence=aged_intel,
        )
        self.assertEqual(r_ok["outcome"], "soft_clear")
        self.assertEqual(r_ok["reason"], "passive_domain_aged_corroboration")

        # 2. Newly registered domain (<365d) -> stays keep_human
        young_intel = {
            "domain_intel": {
                "merkurio.example": {
                    "domain": "merkurio.example",
                    "rdap_young": True,
                    "ct_young": True,
                    "rdap": {"status": "ok", "age_days": 45, "young": True},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"first_seen_age_days": 10},
                    "vt": {},
                }
            }
        }
        r_young = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            verdict_obj=v_benign, signals=base_sig, payment={},
            inv_result=final_safe, tool_evidence=young_intel, rdap_young=True,
        )
        self.assertEqual(r_young["outcome"], "keep_human")

        # 3. RDAP quota exhausted -> stays keep_human (never lowered on missing passive intel)
        exhausted_intel = {
            "domain_intel": {
                "merkurio.example": {
                    "domain": "merkurio.example",
                    "rdap_young": False,
                    "ct_young": False,
                    "rdap": {"status": "unavailable", "age_days": None, "young": False, "reason": "quota"},
                    "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
                    "ct": {"first_seen_age_days": None, "reason": "quota"},
                    "vt": {},
                }
            }
        }
        r_quota = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review",
            verdict_obj=v_benign, signals=base_sig, payment={},
            inv_result=final_safe, tool_evidence=exhausted_intel,
        )
        self.assertEqual(r_quota["outcome"], "keep_human")

        # 4. Adversarial pivot: compromised aged domain pivots to credentials or payment ask -> BLOCKED!
        for ask_key in ("credentials", "payment"):
            with self.subTest(ask=ask_key):
                v_pivot = classify.Verdict(
                    verdict="safe", confidence=0.92, category="correspondence",
                    asks_for={ask_key: True},
                )
                r_pivot = investigator.verify_evidence_contract(
                    phase1_level=1, phase1_verdict="review",
                    verdict_obj=v_pivot, signals=base_sig, payment={},
                    inv_result=final_safe, tool_evidence=aged_intel,
                )
                self.assertEqual(r_pivot["outcome"], "keep_human")

        # 5. Soft lookalike still blocks canonical website IBAN exposure
        self.assertEqual(
            investigator._exposable_unverified_ibans(
                {
                    "changed": False,
                    "uncertain": False,
                    "anchor_status": "missing",
                    "accounts": [{"iban": "NL91ABNA0417164300"}],
                },
                signal_codes=["lookalike_domain_soft"],
            ),
            [],
        )

        # 6. Isolated lookalike_domain_soft stays inbox-flagged red (never independently moves to quarantine)
        up_action, up_colour, up_basis = investigator.upgrade_action(
            1, 3, signals=base_sig, payment={},
        )
        self.assertEqual((up_action, up_colour, up_basis), ("flag_only", "red", "uncorroborated"))

    def test_single_letter_hyphenated_brand_spoofs_and_dist1_after_dist2_stay_hard(self):
        brands = {**BRANDS, "PayPal": ("paypal.com",)}
        for dom in ("e-paypal.com", "paypal-x.com", "m-google.com", "e-postnl.nl"):
            with self.subTest(domain=dom):
                sig = signals.rule_signals(_mail(domain=dom), authserv=EDGE, brand_domains=brands)
                self.assertEqual(sig["floor"], "suspicious")
                self.assertTrue(sig["hard"])
                self.assertIn("lookalike_domain", sig["signal_codes"])
                self.assertNotIn("lookalike_domain_soft", sig["signal_codes"])

        # Multi-brand ordering: a dist1 match later in brand_domains must win over an earlier dist2 match
        self.assertEqual(
            signals.lookalike_detail("abcehx.example", ("abcdnx.example", "abcegx.example")),
            ("abcegx.example", "dist1"),
        )


if __name__ == "__main__":
    unittest.main()
