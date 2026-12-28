"""Wave 1 (v23-2) tests: comparator negatives, body coverage budgets, segment tool,
decision lifecycle fail-closed handling, and authenticated bulk suppression.
"""
from __future__ import annotations

import contextlib
import copy
import dataclasses
import email.message
import json
import os
import pathlib
import sys
import tempfile
import unittest
from email.message import EmailMessage
from unittest import mock

from dokimasia import (
    bills,
    classify,
    config,
    conversation,
    escalation,
    features,
    investigator,
    main as main_mod,
    policy,
    signals,
    tactic_memory,
)

SCRIPTS_DIR = pathlib.Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))
import replay_gap_suite  # noqa: E402


def _make_email(
    from_addr: str = "sender@partner.example",
    subject: str = "Contract review",
    body: str = "Hello, please review the attached agreement.",
    *,
    auth: str = "dmarc=pass header.from=partner.example; spf=pass; dkim=pass",
    html: str | None = None,
    extra_headers: dict[str, str] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = "alice@example.org"
    msg["Subject"] = subject
    msg["Message-ID"] = "<wave1-test@partner.example>"
    if auth:
        msg["Authentication-Results"] = f"mail.example.org; {auth}"
    for k, v in (extra_headers or {}).items():
        msg[k] = v
    if html is not None:
        msg.set_content(body)
        msg.add_alternative(html, subtype="html")
    else:
        msg.set_content(body)
    return msg


def _minimal_cfg(*, llm_kwargs=None, inv_kwargs=None, actions_mode="flag_only") -> config.Config:
    return config.Config(
        imap=config.ImapCfg(
            mailbox="alice@example.org",
            host="mail.example.org",
            port=993,
            password="pw",
            authserv_id="mail.example.org",
        ),
        folders=config.FoldersCfg(),
        delivery=config.DeliveryCfg(),
        llm=config.LlmCfg(**(llm_kwargs or {})),
        limits=config.LimitsCfg(),
        actions=config.ActionsCfg(mode=actions_mode, mark_checked=True),
        bills=config.BillsCfg(),
        brands=config.BrandsCfg(names=("ABN AMRO",), domains=("abnamro.nl",)),
        investigator_llm=config.InvestigatorLlmCfg(**(inv_kwargs or {})),
    )


class Wave1AComparatorNegativeTests(unittest.TestCase):
    """1A: Prove replay_gap_suite.compare() rejects every regression class."""

    def _base_snapshot(self) -> dict:
        return {
            "source": "/base",
            "fixture_files": 1,
            "synthetic_cases": 1,
            "rows": [
                {
                    "id": "absent/hard-lookalike",
                    "input_sha256": "a" * 64,
                    "mailbox": "user@example.com",
                    "floor": "suspicious",
                    "hard": True,
                    "hard_hits": ["lookalike"],
                    "covered": ["dmarc_fail"],
                    "action_journal": [],
                    "queue": 0,
                    "evidence": {"action": "flag_and_move", "effective_level": 3},
                },
                {
                    "id": "absent/review-case",
                    "input_sha256": "b" * 64,
                    "mailbox": "user@example.com",
                    "floor": "review",
                    "hard": False,
                    "hard_hits": [],
                    "covered": [],
                    "action_journal": [],
                    "queue": 0,
                    "evidence": {"action": "flag_only", "effective_level": 1},
                },
            ],
        }

    def test_compare_accepts_identical_snapshot(self):
        base = self._base_snapshot()
        res = replay_gap_suite.compare(base, copy.deepcopy(base))
        self.assertEqual(res["lowered"], 0)
        self.assertEqual(res["corpus_count"], 2)

    def test_compare_rejects_empty_corpus(self):
        with self.assertRaisesRegex(ValueError, "empty corpus"):
            replay_gap_suite.compare({"rows": []}, {"rows": []})

    def test_compare_rejects_missing_case(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"].pop()
        with self.assertRaisesRegex(ValueError, "corpus mismatch"):
            replay_gap_suite.compare(base, cand)

    def test_compare_rejects_changed_input(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"][0]["input_sha256"] = "f" * 64
        with self.assertRaisesRegex(ValueError, "input mismatch"):
            replay_gap_suite.compare(base, cand)

    def test_compare_flags_removed_hard_hit(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"][0]["hard"] = False
        cand["rows"][0]["hard_hits"] = []
        res = replay_gap_suite.compare(base, cand)
        self.assertEqual(res["lowered"], 1)

    def test_compare_flags_lost_review(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"][1]["floor"] = "safe"
        res = replay_gap_suite.compare(base, cand)
        self.assertEqual(res["lowered"], 1)

    def test_compare_flags_harmful_move_to_flag_swap(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"][0]["evidence"]["action"] = "flag_only"
        res = replay_gap_suite.compare(base, cand)
        self.assertEqual(res["lowered"], 1)

    def test_compare_flags_effective_level_drop(self):
        base = self._base_snapshot()
        cand = copy.deepcopy(base)
        cand["rows"][1]["evidence"]["effective_level"] = 0
        res = replay_gap_suite.compare(base, cand)
        self.assertEqual(res["lowered"], 1)


class Wave1BConfigAndCoverageTests(unittest.TestCase):
    """1B: Config defaults, explicit limit preservation, exact coverage boundaries & segment tool."""

    def _load_toml(self, body: str) -> config.Config:
        base = """
[imap]
mailbox = "alice@example.org"
host = "mail.example.org"
password_env = "TEST_WAVE1_PW"

[actions]
mode = "flag_only"
"""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = pathlib.Path(tmp.name) / "mailbox.toml"
        p.write_text(base + body, encoding="utf-8")
        with mock.patch.dict(os.environ, {"TEST_WAVE1_PW": "pw"}, clear=False):
            return config.load_config(p)

    def test_default_24k_and_48k_and_explicit_limit_preservation(self):
        # Defaults resolve independently: 24,000 Round 1, 48,000 Round 2.
        cfg_default = self._load_toml("")
        self.assertEqual(cfg_default.llm.max_body_chars, 24000)
        self.assertFalse(cfg_default.llm.max_body_chars_explicit)
        self.assertEqual(config.effective_investigator_llm(cfg_default).max_body_chars, 48000)

        # Explicit small local-model limit in [llm] is preserved in Round 2 (never silently enlarged).
        cfg_small = self._load_toml("\n[llm]\nmax_body_chars = 4000\n")
        self.assertEqual(cfg_small.llm.max_body_chars, 4000)
        self.assertTrue(cfg_small.llm.max_body_chars_explicit)
        self.assertEqual(config.effective_investigator_llm(cfg_small).max_body_chars, 4000)

        # Explicit [llm].max_body_chars = 24000 also preserves data-sharing scope unless overridden.
        cfg_explicit_24k = self._load_toml("\n[llm]\nmax_body_chars = 24000\n")
        self.assertTrue(cfg_explicit_24k.llm.max_body_chars_explicit)
        self.assertEqual(config.effective_investigator_llm(cfg_explicit_24k).max_body_chars, 24000)

        # Explicit [investigator_llm].max_body_chars overrides independently.
        cfg_override = self._load_toml(
            "\n[llm]\nmax_body_chars = 4000\n\n[investigator_llm]\nmax_body_chars = 36000\n"
        )
        self.assertEqual(cfg_override.llm.max_body_chars, 4000)
        self.assertEqual(config.effective_investigator_llm(cfg_override).max_body_chars, 36000)

        # Incompatible values diagnosed explicitly.
        with self.assertRaises(ValueError):
            self._load_toml("\n[llm]\nmax_body_chars = 0\n")
        with self.assertRaises(ValueError):
            self._load_toml("\n[llm]\nmax_body_chars = 200000\n")
        with self.assertRaises(ValueError):
            self._load_toml("\n[investigator_llm]\nmax_body_chars = 200000\n")

    def test_exact_boundaries_including_multibyte_utf8(self):
        # -1, 0, +1 around prompt limit (100) with multibyte Unicode characters (é, €)
        for delta, expected_trunc in ((-1, False), (0, False), (1, True)):
            payload_text = "é" * (100 + delta)
            msg = _make_email(body=payload_text)
            with features.message_decoding():
                info = features.body_analysis(msg, max_chars=100, scan_chars=500)
            self.assertEqual(info["body_truncated"], expected_trunc, f"delta={delta}")
            self.assertFalse(info["deterministic_truncated"], f"delta={delta}")
            self.assertEqual(info["body_chars_total"], 100 + delta)
            self.assertEqual(info["body_chars_returned"], min(100, 100 + delta))
            self.assertEqual(len(info["full_text"]), 100 + delta)

        # -1, 0, +1 around deterministic scan ceiling (500)
        for delta, expected_det in ((-1, False), (0, False), (1, True)):
            payload_text = "x" * (500 + delta)
            msg = _make_email(body=payload_text)
            with features.message_decoding():
                info = features.body_analysis(msg, max_chars=100, scan_chars=500)
            self.assertEqual(info["deterministic_truncated"], expected_det, f"scan delta={delta}")
            if expected_det:
                self.assertIsNone(info["body_chars_total"])
                self.assertIn("body_scan_limit", info["omitted_parts"])
            else:
                self.assertEqual(info["body_chars_total"], 500 + delta)

    def test_divergent_mime_nested_forward_and_payment_in_late_body(self):
        iban = "NL91ABNA0417164300"
        plain_body = ("Routine contract clauses.\n" * 1200) + f"Pay to {iban}"
        html_body = "<p>Completely different visible HTML summary with extra details.</p>"
        msg = _make_email(body=plain_body, html=html_body)
        with features.message_decoding():
            info = features.body_analysis(msg, max_chars=24000, scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS)
            pay_body = features.payment_body_parts(msg)
        self.assertTrue(info["divergent"])
        self.assertTrue(info["body_truncated"])
        self.assertFalse(info["deterministic_truncated"])
        self.assertIn(iban, info["full_text"])
        found_ibans = [item["iban"] for item in bills.extract_body_ibans(pay_body["plain"])]
        self.assertIn(iban, found_ibans)

    def test_multipart_alternative_non_chosen_part_over_scan_cap_marks_deterministic_truncated(self):
        # Short benign HTML + long plain alternative repeating HTML words past scan_cap with a tail lure.
        benign_sentence = "Quarterly account update and standard terms for your review. "
        html_part = f"<p>{benign_sentence * 6}</p>"
        plain_part = (benign_sentence * 2300) + "\nHIDDEN_MALICIOUS_TAIL_REQUEST"
        self.assertGreater(len(plain_part), features.DETERMINISTIC_BODY_SCAN_CHARS)
        msg = _make_email(body=plain_part, html=html_part)
        with features.message_decoding():
            info = features.body_analysis(
                msg,
                max_chars=24000,
                scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS,
            )
        self.assertTrue(info["deterministic_truncated"])
        self.assertTrue(info["body_truncated"])
        self.assertIsNone(info["body_chars_total"])
        self.assertIn("body_scan_limit", info["omitted_parts"])

        # Symmetric case: long HTML part > scan_cap when plain is chosen.
        html_long = "<p>" + (benign_sentence * 2300) + "HIDDEN_HTML_TAIL</p>"
        plain_short = benign_sentence * 6
        msg_sym = _make_email(body=plain_short, html=html_long)
        with features.message_decoding():
            info_sym = features.body_analysis(
                msg_sym,
                max_chars=24000,
                scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS,
            )
        self.assertTrue(info_sym["deterministic_truncated"])
        self.assertTrue(info_sym["body_truncated"])
        self.assertIsNone(info_sym["body_chars_total"])
        self.assertIn("body_scan_limit", info_sym["omitted_parts"])

    def test_decoupled_links_attachments_and_body_budgets(self):
        long_links = [
            {"href": f"https://docs.partner.example/path/{i}/" + ("a" * 180), "anchor": f"Link {i}"}
            for i in range(20)
        ]
        body_tail = "A" * 29980 + "END_OF_30K_MARKER"
        prompt = investigator.build_investigator_initial_prompt(
            nonce="abc123",
            facts={"from_addr": "alice@partner.example", "from_domain": "partner.example",
                   "registrable_domain": "partner.example", "subject": "Agreement"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals={"floor": "safe", "signal_codes": []},
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.95),
            decision=policy.Decision(action="none", level=0),
            body=body_tail,
            links=long_links,
            attachments=["contract.pdf"],
            max_body_chars=30000,
        )
        self.assertIn("END_OF_30K_MARKER", prompt)

    def test_segment_tool_heavily_escaped_json_and_interval_union(self):
        # Heavily escaped quotes double in JSON size; tool must shrink slice to <= max_tool_chars.
        heavy_buf = ('"' * 15000) + "TAIL_MARKER"
        belt = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={
                "body_full": heavy_buf,
                "body_chars_total": len(heavy_buf),
                "body_deterministic_truncated": False,
            },
            allowed_domains={"partner.example"},
            max_tool_chars=16000,
        )
        res = belt.call("read_email_body_segment", {"offset": 0, "length": 16000})
        self.assertTrue(res["ok"])
        self.assertTrue(res["coverage_only"])
        serialized = json.dumps(res, ensure_ascii=False)
        self.assertLessEqual(len(serialized), 16000)
        self.assertLess(res["end_offset"], 15000)
        self.assertEqual(res["next_offset"], res["end_offset"])
        self.assertEqual(belt.evidence["tool_outcomes"][-1]["status"], "coverage_only")
        # Never leaks raw body into audit_log.
        self.assertNotIn('"""', json.dumps(belt.audit_log))

        # Overlapping reads cannot fill a middle gap; only contiguous [0, total) marks complete.
        belt2 = investigator.ToolBelt(
            store=None,
            box=None,
            mailbox="alice@example.org",
            message_context={"body_full": "A" * 60000, "body_chars_total": 60000},
            allowed_domains=set(),
        )
        belt2.record_body_coverage(0, 48000)
        self.assertFalse(belt2.evidence["body_coverage"]["complete"])
        # Overlapping read [40000, 50000) + gapped read [55000, 60000) leaves [50000, 55000) uncovered.
        belt2.call("read_email_body_segment", {"offset": 40000, "length": 10000})
        belt2.call("read_email_body_segment", {"offset": 55000, "length": 5000})
        self.assertFalse(belt2.evidence["body_coverage"]["complete"])
        # Filling the gap completes coverage.
        belt2.call("read_email_body_segment", {"offset": 50000, "length": 5000})
        self.assertTrue(belt2.evidence["body_coverage"]["complete"])

    def test_35k_benign_clears_with_grounding_while_tail_risk_and_unread_tail_stay_protected(self):
        cfg = _minimal_cfg()
        benign_35k = ("Standard service terms paragraph.\n" * 1050)[:35000]
        self.assertEqual(len(benign_35k), 35000)
        v_safe = classify.Verdict(verdict="safe", confidence=0.95, category="correspondence")
        d_lvl0 = policy.Decision(action="none", level=0)
        sig = {
            "floor": "safe",
            "hard": False,
            "signal_codes": [],
            "auth": {"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            "body_truncated_phase1": True,
            "body_chars_total": 35000,
            "facts": {"from_domain": "partner.example", "registrable_domain": "partner.example"},
        }
        gate = investigator.evaluate_doubt_gate(verdict=v_safe, signals=sig, decision=d_lvl0)
        self.assertTrue(gate["investigate"])
        self.assertTrue(gate["required_investigation"])
        self.assertIn("body_truncated_phase1", gate["reasons"])

        # 1. Stage 2 receives all 35k (within 48k budget), runs an independent grounding tool, and clears.
        turns = iter([
            {"action": "call_tool", "tool": "get_passive_domain_intel", "args": {"domain": "partner.example"}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.94,
                "pivot_detected": False,
                "solicitation_verified": False,
                "iban_context_logical": False,
                "summary": "Full 35k agreement reviewed; domain posture clean.",
                "reasoning": ["Domain aged with valid DMARC/MX/SPF and no risky requests in tail."],
                "evidence_refs": ["auth:dmarc=pass"],
            },
        ])
        passive_ok = lambda _dom, **_kw: {  # noqa: E731
            "status": "ok",
            "rdap": {"status": "ok", "age_days": 900, "young": False},
            "dns": {"status": "ok", "has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
        }
        res_benign = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts={"from_addr": "legal@partner.example", "from_domain": "partner.example",
                   "registrable_domain": "partner.example", "subject": "Agreement"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals=sig,
            verdict_obj=v_safe,
            decision=d_lvl0,
            body=benign_35k,
            body_full=benign_35k,
            body_chars_total=len(benign_35k),
            doubt_reasons=["body_truncated_phase1"],
            passive_intel_fn=passive_ok,
            transport=lambda _msgs, _cfg: next(turns),
            required_investigation=True,
        )
        self.assertTrue(res_benign["tool_evidence"]["body_coverage"]["complete"])
        self.assertEqual(res_benign["contract"]["outcome"], "soft_clear")

        # 2. 60k body: reading segments ONLY (no independent grounding) CANNOT clear.
        body_60k = ("Agreement clause.\n" * 3500)[:60000]
        turns_seg_only = iter([
            {"action": "call_tool", "tool": "read_email_body_segment", "args": {"offset": 48000, "length": 16000}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.95,
                "summary": "Read tail only.",
                "reasoning": ["Tail looks fine."],
                "evidence_refs": [],
            },
        ])
        res_seg_only = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts={"from_addr": "legal@partner.example", "from_domain": "partner.example",
                   "registrable_domain": "partner.example", "subject": "Agreement"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals=dict(sig, body_chars_total=60000),
            verdict_obj=v_safe,
            decision=d_lvl0,
            body=body_60k[:48000],
            body_full=body_60k,
            body_chars_total=60000,
            doubt_reasons=["body_truncated_phase1"],
            passive_intel_fn=passive_ok,
            transport=lambda _msgs, _cfg: next(turns_seg_only),
            required_investigation=True,
        )
        self.assertTrue(res_seg_only["tool_evidence"]["body_coverage"]["complete"])
        self.assertEqual(res_seg_only["contract"]["outcome"], "keep_human")

        # 3. 60k body with unread tail (forced-final after 1 step) CANNOT clear.
        turns_forced = iter([
            {"action": "call_tool", "tool": "get_passive_domain_intel", "args": {"domain": "partner.example"}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.95,
                "summary": "Forced final without reading tail.",
                "reasoning": ["Domain aged."],
                "evidence_refs": [],
            },
        ])
        res_unread = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts={"from_addr": "legal@partner.example", "from_domain": "partner.example",
                   "registrable_domain": "partner.example", "subject": "Agreement"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals=dict(sig, body_chars_total=60000),
            verdict_obj=v_safe,
            decision=d_lvl0,
            body=body_60k[:48000],
            body_full=body_60k,
            body_chars_total=60000,
            doubt_reasons=["body_truncated_phase1"],
            passive_intel_fn=passive_ok,
            transport=lambda _msgs, _cfg: next(turns_forced),
            max_steps=1,
            required_investigation=True,
        )
        self.assertFalse(res_unread["tool_evidence"]["body_coverage"]["complete"])
        self.assertTrue(res_unread["tool_evidence"]["body_coverage"]["forced_final_used"])
        self.assertEqual(res_unread["contract"]["outcome"], "keep_human")
        self.assertEqual(res_unread["contract"]["reason"], "inspection_incomplete")

        # 4. >131,072 body (deterministic_truncated=True) CANNOT clear even with grounding.
        turns_det = iter([
            {"action": "call_tool", "tool": "get_passive_domain_intel", "args": {"domain": "partner.example"}},
            {
                "action": "final",
                "verdict": "safe",
                "confidence": 0.96,
                "summary": "Looks safe.",
                "reasoning": ["Aged domain."],
                "evidence_refs": [],
            },
        ])
        res_det = investigator.run_investigation(
            cfg=cfg,
            store=None,
            box=None,
            mailbox="alice@example.org",
            facts={"from_addr": "legal@partner.example", "from_domain": "partner.example",
                   "registrable_domain": "partner.example", "subject": "Huge mail"},
            auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
            signals=dict(sig, body_deterministic_truncated=True),
            verdict_obj=v_safe,
            decision=d_lvl0,
            body=benign_35k,
            body_full=benign_35k,
            body_chars_total=None,
            body_deterministic_truncated=True,
            doubt_reasons=["body_truncated_phase1", "inspection_incomplete"],
            passive_intel_fn=passive_ok,
            transport=lambda _msgs, _cfg: next(turns_det),
            required_investigation=True,
        )
        self.assertEqual(res_det["contract"]["outcome"], "keep_human")
        self.assertEqual(res_det["contract"]["reason"], "inspection_incomplete")


class Wave1CLifecycleFailClosedTests(unittest.TestCase):
    """1C: Disabled worker, missing UIDVALIDITY, and hard threat + clipping lifecycle tests."""

    def test_hard_threat_with_body_clipping_keeps_immediate_protection(self):
        v = classify.Verdict(verdict="phishing", confidence=0.95, category="other")
        d = policy.Decision(action="flag_and_move", level=3, alert=True)
        sig = {
            "floor": "suspicious",
            "hard": True,
            "hard_hits": ["lookalike"],
            "body_truncated_phase1": True,
            "inspection_incomplete": True,
        }
        gate = investigator.evaluate_doubt_gate(verdict=v, signals=sig, decision=d)
        self.assertTrue(gate["investigate"])
        self.assertFalse(gate["hold_alert"])
        self.assertEqual(gate["reasons"], ["high_risk_phase1"])

    def test_disabled_worker_fails_closed_on_truncated_body_without_checked_or_learning(self):
        raw_30k = _make_email(
            from_addr="legal@partner.example",
            subject="Master Agreement",
            body=("Clause text line.\n" * 1800),  # > 24,000 chars
        ).as_bytes()

        from tests._fake_store import Store as _BaseFakeStore

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        class _FakeStore(_BaseFakeStore):
            def __init__(self, path):
                super().__init__(path)
                self.mailbox = "alice@example.org"
                self.evidence = {}
                self.alerts_captured = []

            def record_decision_evidence(self, uid, ev, **_kw):
                self.evidence[uid] = copy.deepcopy(ev)
                super().record_decision_evidence(uid, ev, **_kw)

            def add_alert(self, kind, text, **_kw):
                self.alerts_captured.append((kind, text))

            def add_decision_alert(self, kind, text, **_kw):
                self.alerts_captured.append((kind, text))

        class _FakeBox:
            selected = "INBOX"
            conn = None

            def fetch_raw(self, _uid):
                return raw_30k

            def count_sent_to(self, *_a, **_kw):
                return 2

            def count_from(self, *_a, **_kw):
                return 5

        store = _FakeStore(str(pathlib.Path(tmp.name) / "wave1c.sqlite"))
        store.set_uidvalidity("alice@example.org", 101)
        box = _FakeBox()
        cfg = _minimal_cfg(actions_mode="flag_only")
        verdict = classify.Verdict(verdict="safe", confidence=0.96, category="correspondence")
        att_empty = {
            "link_hosts": [], "pdf_uri_hosts": [], "svg_link_hosts": [],
            "ics_link_hosts": [], "office_link_hosts": [], "active_content": [],
        }
        marked_checked = mock.MagicMock(return_value=True)
        learned_infra = mock.MagicMock()

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch("dokimasia.main.Store", _FakeStore))
            stack.enter_context(mock.patch("dokimasia.main._investigator_harness_enabled", return_value=False))
            stack.enter_context(mock.patch("dokimasia.classify.api_key_from_env", return_value="test-key"))
            stack.enter_context(mock.patch("dokimasia.classify.call", return_value=verdict))
            stack.enter_context(mock.patch("dokimasia.actions.apply_decision", return_value={"mode": "flag_only", "flagged": True}))
            stack.enter_context(mock.patch("dokimasia.actions.mark_checked", marked_checked))
            stack.enter_context(mock.patch("dokimasia.virustotal.lookup", return_value=[]))
            stack.enter_context(mock.patch("dokimasia.public_intel.check_local", return_value={}))
            stack.enter_context(mock.patch("dokimasia.attachment_text.inspect_attachments", return_value=([], [], [], att_empty)))
            stack.enter_context(mock.patch("dokimasia.tone.check_and_record", return_value={"drifted": False, "reasons": [], "summary": ""}))
            stack.enter_context(mock.patch("dokimasia.tone.record_sender_infra", learned_infra))
            stack.enter_context(mock.patch("dokimasia.tone.load_mailbox_profile", return_value=None))
            stack.enter_context(mock.patch("dokimasia.tone.mailbox_profile_line", return_value=""))
            stack.enter_context(mock.patch("dokimasia.tone.domain_peer_line", return_value=""))
            stack.enter_context(mock.patch("dokimasia.conversation.lookup_identity_context", return_value={"maturity_tier": "mature_two_way"}))
            stack.enter_context(mock.patch("dokimasia.conversation.check_and_update_sender_style", return_value={
                "drifted": False, "reasons": [], "summary": "", "known_link_domains": set(),
                "sample_n": 6, "features": {"link_domains": [], "attach_types": [], "mailer_family": ""},
                "prior_profile": {"sample_n": 6, "ask_counts": {}},
            }))
            stack.enter_context(mock.patch("dokimasia.conversation.check_and_update_domain_style", return_value={
                "eligible": True, "updated": False, "sample_n": 6, "known_link_domains": set(),
                "prior_profile": {"sample_n": 6, "ask_counts": {}},
            }))
            stack.enter_context(mock.patch("dokimasia.conversation.evaluate_thread_pivot", return_value={
                "known_thread": False, "initiated_by": "inbound", "cc_drop": False,
                "partial_cc_drop": False, "dormant_revival": False, "thread_channel_shift": False,
                "participant_shift": False, "ask_escalation": False, "reasons": [],
            }))
            stack.enter_context(mock.patch("dokimasia.campaign_metadata.evaluate_mailbox_flood", return_value={
                "flood_active": False, "just_triggered": False, "should_alert": False, "alert_text": "",
            }))
            action = main_mod.process_uid(cfg, store, box, 77, dry_run=False)

        self.assertEqual(action, "flag_only")
        self.assertEqual(store.evidence[77]["effective_level"], 1)
        self.assertTrue(store.evidence[77]["required_investigation_fail_closed"])
        marked_checked.assert_not_called()
        learned_infra.assert_not_called()


class Wave1DAuthenticatedBulkSuppressionTests(unittest.TestCase):
    """1D: Unauthenticated bulk headers never suppress rules, drift, tactic memory, or Doubt Gate."""

    def test_unauthenticated_bulk_spoof_vs_authenticated_newsletter(self):
        html = (
            '<p>Update from our team.</p>'
            '<div style="display:none;font-size:0px;color:#ffffff">hidden lure text\u202eoverride</div>'
            '<p><a href="https://contoso.sharepoint.com/sites/shared/doc">Open file</a></p>'
        )
        spoof = _make_email(
            from_addr="News <news@partner.example>",
            subject="Weekly digest",
            body="Please check the shared file https://contoso.sharepoint.com/sites/shared/doc",
            html=html,
            auth="dmarc=fail header.from=partner.example; spf=fail; dkim=fail",
            extra_headers={"List-Unsubscribe": "<mailto:unsub@partner.example>"},
        )
        auth_news = _make_email(
            from_addr="News <news@partner.example>",
            subject="Weekly digest",
            body="Please check the shared file https://contoso.sharepoint.com/sites/shared/doc",
            html=html,
            auth="dmarc=pass header.from=partner.example; spf=pass; dkim=pass",
            extra_headers={"List-Unsubscribe": "<mailto:unsub@partner.example>"},
        )
        hidden = {"hidden_text": True, "zero_width": True, "bidi_override": True, "reasons": ["bidi override"]}
        sig_spoof = signals.rule_signals(
            spoof,
            brands=("ABN AMRO",),
            brand_domains={"ABN AMRO": ("abnamro.nl",)},
            authserv="mail.example.org",
            hidden_content=hidden,
            history_hits=0,
            sent_to=0,
        )
        sig_auth = signals.rule_signals(
            auth_news,
            brands=("ABN AMRO",),
            brand_domains={"ABN AMRO": ("abnamro.nl",)},
            authserv="mail.example.org",
            hidden_content=hidden,
            history_hits=0,
            sent_to=0,
        )
        # Descriptive bulk header is preserved on both, but trusted_bulk is only True when authenticated.
        self.assertEqual(sig_spoof["bulk"], "list-unsubscribe")
        self.assertFalse(sig_spoof["trusted_bulk"])
        self.assertIn("hidden_html_text", sig_spoof["signal_codes"])
        self.assertIn("abused_saas_novelty", sig_spoof["signal_codes"])

        self.assertEqual(sig_auth["bulk"], "list-unsubscribe")
        self.assertTrue(sig_auth["trusted_bulk"])
        self.assertNotIn("hidden_html_text", sig_auth["signal_codes"])
        self.assertNotIn("abused_saas_novelty", sig_auth["signal_codes"])

    def test_unauthenticated_bulk_and_model_newsletter_do_not_suppress_doubt_gate_or_tactic_memory(self):
        v = classify.Verdict(
            verdict="safe",
            confidence=0.65,
            category="newsletter",
            asks_for={"credentials": True},
        )
        d = policy.Decision(action="none", level=0)
        # Model category="newsletter" with NO verified auth -> MUST trigger Doubt Gate.
        gate_unauth = investigator.evaluate_doubt_gate(
            verdict=v,
            signals={"bulk": "list-unsubscribe", "auth": {"dmarc": "none", "spf": "none", "dkim": "none"}},
            decision=d,
            identity_ctx={"maturity_tier": "mature_two_way"},
            style_sample_n=6,
        )
        self.assertTrue(gate_unauth["investigate"])
        self.assertIn("low_confidence_safe", gate_unauth["reasons"])
        self.assertIn("sender_first_time_sensitive_ask:credentials", gate_unauth["reasons"])

        # Authenticated bulk (dmarc=pass) suppresses low_confidence_safe and first_sensitive_ask
        # on benign newsletter, while compromised authenticated non-bulk account asking for
        # credentials STILL triggers investigation.
        gate_compromised = investigator.evaluate_doubt_gate(
            verdict=classify.Verdict(verdict="safe", confidence=0.92, category="correspondence", asks_for={"credentials": True}),
            signals={"bulk": None, "auth": {"dmarc": "pass", "dkim": "pass", "spf": "pass"}},
            decision=d,
            identity_ctx={"maturity_tier": "mature_two_way"},
            style_sample_n=8,
        )
        self.assertTrue(gate_compromised["investigate"])
        self.assertIn("sender_first_time_sensitive_ask:credentials", gate_compromised["reasons"])

        # Tactic memory: unauthenticated bulk does NOT suppress, authenticated bulk DOES suppress.
        self.assertTrue(tactic_memory.should_lookup(
            facts={"registrable_domain": "partner.example"},
            signals={"first_contact": True, "bulk": "list-unsubscribe", "floor": "safe", "auth": {"dmarc": "none"}},
            personal_score=1,
            own_domain="example.org",
        ))
        self.assertFalse(tactic_memory.should_lookup(
            facts={"registrable_domain": "partner.example"},
            signals={"first_contact": True, "bulk": "list-unsubscribe", "floor": "safe", "auth": {"dmarc": "pass"}},
            personal_score=1,
            own_domain="example.org",
        ))


if __name__ == "__main__":
    unittest.main()
