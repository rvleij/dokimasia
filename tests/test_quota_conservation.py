"""Synthetic unit tests for Wave 3 Priority 2C (Decision 4: Both configurable quotas & cache-only conservation):
- `[passive_intel]` config parsing and bounds (`1..200`) in `instance.py`
- `rdap.lookup_domain_age(..., cache_only=True)` & `passive_intel.lookup_domain_bundle(..., cache_only=True)`
- Investigator `ToolBelt` `quota_exhausted` / `budget_conserved` flags
- `run_investigation()` enabling `cache_only=True` for `phase1_level >= 3` and `ask_non_mature:paid_service`-only promos
  while keeping live passive-intel quota for ambiguous `review` / `lookalike_domain_soft` cases.
"""
from __future__ import annotations

import json
import pathlib
import tempfile
import unittest

from dokimasia import classify, config, instance, investigator, passive_intel, policy, rdap


class _FakeBox:
    def __init__(self, selected: str = "INBOX"):
        self.selected = selected
        self.conn = object()

    def select(self, folder: str, readonly: bool = False):
        self.selected = folder


def _make_cfg() -> config.Config:
    return config.Config(
        imap=config.ImapCfg(
            host="mail.example.org",
            port=993,
            mailbox="alice@example.org",
            password="test-password",
            authserv_id="mail.example.org",
        ),
        folders=config.FoldersCfg(),
        delivery=config.DeliveryCfg(),
        llm=config.LlmCfg(
            base_url="https://llm.example.org/v1",
            model="base-v1",
            key_env="TEST_LLM_KEY",
            timeout=30,
            max_body_chars=5000,
            max_tokens=1800,
        ),
        limits=config.LimitsCfg(),
        actions=config.ActionsCfg(mode="flag_only"),
        bills=config.BillsCfg(),
        brands=config.BrandsCfg(),
        investigator_llm=config.InvestigatorLlmCfg(max_steps=3, wall_clock_s=30.0),
    )


class QuotaConservationTests(unittest.TestCase):
    def _load_inst(self, extra: str = "") -> instance.InstanceConfig:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = pathlib.Path(tmp.name) / "instance.toml"
        p.write_text(
            '[mailboxes.primary]\naddress = "alice@example.org"\n' + extra,
            encoding="utf-8",
        )
        return instance.load_instance(p)

    def test_passive_intel_quota_config_defaults_and_bounds(self):
        default_cfg = self._load_inst()
        self.assertEqual(default_cfg.passive_intel.rdap_daily_quota, 15)
        self.assertEqual(default_cfg.passive_intel.ct_daily_quota, 20)

        custom_cfg = self._load_inst(
            "\n[passive_intel]\nrdap_daily_quota = 60\nct_daily_quota = 80\n"
        )
        self.assertEqual(custom_cfg.passive_intel.rdap_daily_quota, 60)
        self.assertEqual(custom_cfg.passive_intel.ct_daily_quota, 80)

        for bad in (
            "\n[passive_intel]\nrdap_daily_quota = 0\n",
            "\n[passive_intel]\nrdap_daily_quota = 201\n",
            "\n[passive_intel]\nct_daily_quota = -1\n",
            "\n[passive_intel]\nct_daily_quota = 500\n",
            '\n[passive_intel]\nrdap_daily_quota = "60"\n',
            "\n[passive_intel]\nrdap_daily_quota = true\n",
            "\n[passive_intel]\nunknown_key = 10\n",
        ):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    self._load_inst(bad)

    def test_rdap_and_passive_intel_cache_only_never_call_live_transport(self):
        rdap_calls = {"n": 0}
        ct_calls = {"n": 0}

        def fail_rdap(url, timeout):
            rdap_calls["n"] += 1
            raise AssertionError("live RDAP transport must not be called in cache_only mode")

        def fail_ct(domain, timeout):
            ct_calls["n"] += 1
            raise AssertionError("live CT transport must not be called in cache_only mode")

        def fail_dns(name, rdtype):
            raise AssertionError("live DNS query must not be called in cache_only mode")

        r_rdap = rdap.lookup_domain_age(None, "example-vendor.com", transport=fail_rdap, cache_only=True)
        self.assertEqual(r_rdap["reason"], "cache_only_budget_conserved")
        self.assertIsNone(r_rdap["age_days"])
        self.assertEqual(rdap_calls["n"], 0)

        bundle = passive_intel.lookup_domain_bundle(
            None,
            "example-vendor.com",
            dns_query=fail_dns,
            rdap_transport=fail_rdap,
            ct_transport=fail_ct,
            cache_only=True,
        )
        self.assertEqual(bundle["rdap"]["reason"], "cache_only_budget_conserved")
        self.assertEqual(bundle["ct"]["reason"], "cache_only_budget_conserved")
        self.assertEqual(rdap_calls["n"], 0)
        self.assertEqual(ct_calls["n"], 0)

    def test_toolbelt_surfaces_quota_exhausted_and_budget_conserved_flags(self):
        def fake_exhausted(store, domain, *, cache_only=False):
            return {
                "domain": domain,
                "public": True,
                "cached": False,
                "rdap": {"age_days": None, "young": False, "reason": "quota_exhausted"},
                "dns": {"has_mx": True, "has_spf": True, "dmarc_policy": "reject"},
                "ct": {"first_seen_age_days": None, "reason": "quota_exhausted"},
                "vt": None,
            }

        belt = investigator.ToolBelt(
            store=None,
            box=_FakeBox(),
            mailbox="alice@example.org",
            message_context={},
            allowed_domains={"example-vendor.com"},
            passive_intel_fn=fake_exhausted,
        )
        res = belt.call("get_passive_domain_intel", {"domain": "example-vendor.com"})
        self.assertTrue(res["quota_exhausted"])
        self.assertFalse(res["budget_conserved"])

        def fake_conserved(store, domain, *, cache_only=False):
            self.assertTrue(cache_only)
            return {
                "domain": domain,
                "public": True,
                "cached": False,
                "rdap": {"age_days": None, "young": False, "reason": "cache_only_budget_conserved"},
                "dns": {"has_mx": True, "has_spf": True, "dmarc_policy": "none"},
                "ct": {"first_seen_age_days": None, "reason": "cache_only_budget_conserved"},
                "vt": None,
            }

        belt_conserved = investigator.ToolBelt(
            store=None,
            box=_FakeBox(),
            mailbox="alice@example.org",
            message_context={},
            allowed_domains={"example-vendor.com"},
            passive_intel_fn=fake_conserved,
            passive_intel_cache_only=True,
        )
        res_c = belt_conserved.call("get_passive_domain_intel", {"domain": "example-vendor.com"})
        self.assertFalse(res_c["quota_exhausted"])
        self.assertTrue(res_c["budget_conserved"])

    def test_run_investigation_conserves_quota_on_lv3_and_promo_but_allows_live_on_soft_lookalike(self):
        cases = (
            (
                "lv3_confirmed_quarantine",
                policy.Decision(action="flag_and_move", level=3),
                classify.Verdict(verdict="phishing", confidence=0.95, category="other"),
                {"floor": "phishing", "hard": True, "signal_codes": ["openphish_host"]},
                ["high_risk_phase1"],
                True,
            ),
            (
                "paid_service_only_promo",
                policy.Decision(action="none", level=0),
                classify.Verdict(verdict="safe", confidence=0.96, category="newsletter", asks_for={"paid_service": True}),
                {"floor": "safe", "hard": False, "signal_codes": []},
                ["ask_non_mature:paid_service"],
                True,
            ),
            (
                "soft_lookalike_review_gets_live_quota",
                policy.Decision(action="flag_only", level=1),
                classify.Verdict(verdict="safe", confidence=0.92, category="correspondence"),
                {"floor": "review", "hard": False, "signal_codes": ["lookalike_domain_soft"]},
                ["phase1_review"],
                False,
            ),
        )
        for name, dec, verdict_obj, sig, doubt_reasons, expect_cache_only in cases:
            with self.subTest(case=name):
                observed_cache_only: list[bool] = []

                def spy_intel(store, domain, *, cache_only=False):
                    observed_cache_only.append(cache_only)
                    return {
                        "domain": domain,
                        "public": True,
                        "cached": False,
                        "rdap": {"age_days": None, "young": False,
                                 "reason": "cache_only_budget_conserved" if cache_only else "ok"},
                        "dns": {"has_mx": True, "has_spf": True, "dmarc_policy": "reject"},
                        "ct": {"first_seen_age_days": None,
                               "reason": "cache_only_budget_conserved" if cache_only else "ok"},
                        "vt": None,
                    }

                step = {"n": 0}

                def transport(messages, cfg):
                    step["n"] += 1
                    if step["n"] == 1:
                        return {
                            "choices": [{"message": {"content": json.dumps({
                                "action": "call_tool",
                                "tool": "get_passive_domain_intel",
                                "args": {"domain": "merkurio.com"},
                            })}}],
                            "usage": {"prompt_tokens": 50, "completion_tokens": 15},
                            "model": "test",
                        }
                    return {
                        "choices": [{"message": {"content": json.dumps({
                            "action": "final",
                            "verdict": "safe" if dec.level < 3 else "phishing",
                            "confidence": 0.90,
                            "pivot_detected": False,
                            "solicitation_verified": False,
                            "summary": "Done.",
                            "reasoning": ["Checked."],
                            "evidence_refs": [],
                        })}}],
                        "usage": {"prompt_tokens": 60, "completion_tokens": 15},
                        "model": "test",
                    }

                investigator.run_investigation(
                    cfg=_make_cfg(),
                    store=None,
                    box=_FakeBox(),
                    mailbox="alice@example.org",
                    facts={"from_addr": "info@merkurio.com", "from_domain": "merkurio.com", "registrable_domain": "merkurio.com"},
                    auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
                    signals=sig,
                    verdict_obj=verdict_obj,
                    decision=dec,
                    body="Sample message body.",
                    doubt_reasons=doubt_reasons,
                    passive_intel_fn=spy_intel,
                    transport=transport,
                )
                self.assertEqual(observed_cache_only, [expect_cache_only])


if __name__ == "__main__":
    unittest.main()
