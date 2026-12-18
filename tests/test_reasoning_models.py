"""Unit tests for reasoning-model support, uncapped truncation recovery, and aligned leases/timers."""
from __future__ import annotations

import json
import os
import pathlib
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from dokimasia import (
    classify,
    config,
    investigator,
    investigator_worker,
    relation_embeddings as emb,
    relation_worker,
    taxonomy,
)


def _fake_http_resp(body: dict):
    raw = json.dumps(body).encode("utf-8")

    class _Resp:
        def read(self, size=-1):
            return raw

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    return _Resp()


class ConfigReasoningModelTests(unittest.TestCase):
    def _load(self, toml_text: str) -> config.Config:
        base = (
            "[imap]\n"
            'host = "imap.example.org"\n'
            "port = 993\n"
            'mailbox = "alice@example.org"\n'
            'password_env = "DOK_REASONING_TEST_PW"\n'
        )
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        p = pathlib.Path(tmp.name) / "mailbox.toml"
        p.write_text(base + toml_text, encoding="utf-8")
        with mock.patch.dict(os.environ, {"DOK_REASONING_TEST_PW": "pw"}, clear=False):
            return config.load_config(p)

    def test_llm_reasoning_effort_valid_and_normalized(self):
        for raw, expected in [
            ("", ""),
            ("none", "none"),
            ("minimal", "minimal"),
            ("low", "low"),
            ("medium", "medium"),
            ("HIGH", "high"),
            ("  XHigh ", "xhigh"),
            ("max", "max"),
        ]:
            cfg = self._load(f'\n[llm]\nreasoning_effort = "{raw}"\n')
            self.assertEqual(cfg.llm.reasoning_effort, expected)

    def test_llm_reasoning_effort_invalid_rejected(self):
        for bad in ("extreme", "ultra", "auto"):
            with self.assertRaises(ValueError):
                self._load(f'\n[llm]\nreasoning_effort = "{bad}"\n')
        with self.assertRaises(ValueError):
            self._load("\n[llm]\nreasoning_effort = 3\n")

    def test_llm_temperature_omit_valid_and_invalid(self):
        cfg_default = self._load("\n[llm]\n")
        self.assertEqual(cfg_default.llm.temperature, 0.0)

        cfg_omit = self._load('\n[llm]\ntemperature = "OMIT"\n')
        self.assertIsNone(cfg_omit.llm.temperature)

        cfg_num = self._load("\n[llm]\ntemperature = 0.7\n")
        self.assertEqual(cfg_num.llm.temperature, 0.7)

        for bad in ('"warm"', "-0.1", "2.1", "true", "-1"):
            with self.assertRaises(ValueError):
                self._load(f"\n[llm]\ntemperature = {bad}\n")

    def test_llm_max_tokens_zero_unlimited_and_negative_rejected(self):
        cfg = self._load("\n[llm]\nmax_tokens = 0\n")
        self.assertEqual(cfg.llm.max_tokens, 0)
        with self.assertRaises(ValueError):
            self._load("\n[llm]\nmax_tokens = -1\n")
        with self.assertRaises(ValueError):
            self._load("\n[llm]\nmax_tokens = true\n")

    def test_investigator_llm_defaults_and_inheritance(self):
        cfg = self._load(
            """
[llm]
base_url = "https://litellm.example.org/v1"
model = "glm-5.4"
key_env = "LITELLM_KEY"
timeout = 180
max_body_chars = 12000
max_tokens = 0
reasoning_effort = "high"
temperature = "omit"
"""
        )
        self.assertEqual(cfg.investigator_llm.max_steps, 8)
        self.assertEqual(cfg.investigator_llm.wall_clock_s, 300.0)
        self.assertIsNone(cfg.investigator_llm.timeout)
        self.assertIsNone(cfg.investigator_llm.max_tokens)

        eff = config.effective_investigator_llm(cfg)
        self.assertEqual(eff.base_url, "https://litellm.example.org/v1")
        self.assertEqual(eff.model, "glm-5.4")
        self.assertEqual(eff.key_env, "LITELLM_KEY")
        self.assertEqual(eff.timeout, 180)
        self.assertEqual(eff.max_body_chars, 12000)
        self.assertEqual(eff.max_tokens, 0)
        self.assertEqual(eff.reasoning_effort, "high")
        self.assertIsNone(eff.temperature)

    def test_investigator_llm_explicit_overrides_including_zero_and_omit(self):
        cfg = self._load(
            """
[llm]
model = "fast-p1"
timeout = 45
max_tokens = 2000
reasoning_effort = "low"
temperature = 0.0

[investigator_llm]
model = "glm-5.4"
max_tokens = 0
reasoning_effort = "high"
temperature = "omit"
max_steps = 10
wall_clock_s = 480.0
"""
        )
        eff = config.effective_investigator_llm(cfg)
        self.assertEqual(eff.model, "glm-5.4")
        self.assertEqual(eff.timeout, 45)
        self.assertEqual(eff.max_tokens, 0)
        self.assertEqual(eff.reasoning_effort, "high")
        self.assertIsNone(eff.temperature)
        self.assertEqual(cfg.investigator_llm.max_steps, 10)
        self.assertEqual(cfg.investigator_llm.wall_clock_s, 480.0)

        # Explicitly disabling reasoning_effort with "none" overrides [llm] = "high".
        cfg_none = self._load(
            """
[llm]
reasoning_effort = "high"

[investigator_llm]
reasoning_effort = "none"
temperature = 0.2
"""
        )
        eff_none = config.effective_investigator_llm(cfg_none)
        self.assertEqual(eff_none.reasoning_effort, "none")
        self.assertEqual(eff_none.temperature, 0.2)

    def test_investigator_llm_invalid_reasoning_and_temperature_rejected(self):
        with self.assertRaises(ValueError):
            self._load('\n[investigator_llm]\nreasoning_effort = "bogus"\n')
        with self.assertRaises(ValueError):
            self._load('\n[investigator_llm]\ntemperature = "nope"\n')


class ClassifyReasoningPayloadTests(unittest.TestCase):
    def test_build_chat_payload_omits_zero_max_tokens_and_none_temperature(self):
        cfg = config.LlmCfg(
            model="glm-5.4",
            max_tokens=0,
            reasoning_effort="high",
            temperature=None,
        )
        payload = classify.build_chat_payload(cfg, [{"role": "user", "content": "hi"}])
        self.assertEqual(payload["model"], "glm-5.4")
        self.assertEqual(payload["reasoning_effort"], "high")
        self.assertEqual(payload["response_format"], {"type": "json_object"})
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("temperature", payload)

    def test_build_chat_payload_includes_positive_max_tokens_and_temperature(self):
        cfg = config.LlmCfg(
            model="gpt-4o-mini",
            max_tokens=2000,
            reasoning_effort="",
            temperature=0.0,
        )
        payload = classify.build_chat_payload(cfg, [{"role": "user", "content": "hi"}])
        self.assertEqual(payload["max_tokens"], 2000)
        self.assertEqual(payload["temperature"], 0.0)
        self.assertNotIn("reasoning_effort", payload)

    def test_call_and_structured_unlimited_and_truncation_beyond_8000(self):
        cfg = config.LlmCfg(
            base_url="https://api.example.org/v1",
            model="glm-5.4",
            timeout=180,
            max_tokens=0,
            reasoning_effort="high",
            temperature=None,
        )
        seen: list[tuple[dict, float]] = []
        good_verdict = json.dumps({"verdict": "safe", "confidence": 0.95, "category": "correspondence"})

        def fake_open(req, timeout=None):
            seen.append((json.loads(req.data.decode("utf-8")), timeout))
            return _fake_http_resp({
                "model": "glm-5.4",
                "choices": [{"finish_reason": "stop", "message": {"content": good_verdict}}],
                "usage": {"prompt_tokens": 200, "completion_tokens": 11500},
            })

        with mock.patch("urllib.request.urlopen", side_effect=fake_open):
            v = classify.call(cfg, "prompt", "key")
        self.assertEqual(v.verdict, "safe")
        self.assertEqual(v.tokens_out, 11500)
        self.assertEqual(len(seen), 1)
        self.assertNotIn("max_tokens", seen[0][0])
        self.assertNotIn("temperature", seen[0][0])
        self.assertEqual(seen[0][0]["reasoning_effort"], "high")
        self.assertEqual(seen[0][1], 180)

        # call_structured with explicit max_tokens=0 overrides positive cfg.max_tokens.
        cfg_capped = config.LlmCfg(base_url="https://api.example.org/v1", model="glm-5.4", max_tokens=2000)
        seen_struct: list[dict] = []

        def fake_struct(req, timeout=None):
            seen_struct.append(json.loads(req.data.decode("utf-8")))
            return _fake_http_resp({
                "choices": [{"finish_reason": "stop", "message": {"content": '{"ok": true}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 9200},
            })

        with mock.patch("urllib.request.urlopen", side_effect=fake_struct):
            obj, tin, tout = classify.call_structured(cfg_capped, "SYS", "USER", "key", max_tokens=0)
        self.assertEqual(obj, {"ok": True})
        self.assertEqual((tin, tout), (10, 9200))
        self.assertNotIn("max_tokens", seen_struct[0])

    def test_second_opinion_honors_timeout_above_30_and_unlimited_tokens(self):
        cfg = config.LlmCfg(
            base_url="https://api.example.org/v1",
            model="glm-5.4",
            timeout=180,
            max_tokens=0,
            reasoning_effort="high",
            temperature=None,
        )
        captured: list[tuple[dict, float]] = []

        def fake_open(req, timeout=None):
            captured.append((json.loads(req.data.decode("utf-8")), timeout))
            return _fake_http_resp({
                "model": "glm-5.4",
                "choices": [{
                    "finish_reason": "stop",
                    "message": {
                        "content": json.dumps({
                            "verdict": "legitiem",
                            "confidence": 0.92,
                            "summary": "Verified routine correspondence.",
                            "reasoning": ["Matches thread history"],
                        })
                    },
                }],
            })

        with mock.patch("urllib.request.urlopen", side_effect=fake_open):
            res = classify.second_opinion(cfg, "dossier", "key")
        self.assertIsNotNone(res)
        assert res is not None
        self.assertEqual(res["verdict"], "legitiem")
        self.assertEqual(len(captured), 1)
        payload, timeout_used = captured[0]
        self.assertEqual(timeout_used, 180)
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("temperature", payload)
        self.assertEqual(payload["reasoning_effort"], "high")


class InvestigatorReasoningTests(unittest.TestCase):
    def _cfg(self, *, llm_kwargs=None, inv_kwargs=None) -> config.Config:
        return config.Config(
            imap=config.ImapCfg(host="imap.example.org", port=993, mailbox="alice@example.org", password="pw"),
            folders=config.FoldersCfg(),
            delivery=config.DeliveryCfg(),
            llm=config.LlmCfg(**(llm_kwargs or {})),
            limits=config.LimitsCfg(),
            actions=config.ActionsCfg(),
            bills=config.BillsCfg(),
            brands=config.BrandsCfg(),
            investigator_llm=config.InvestigatorLlmCfg(**(inv_kwargs or {})),
        )

    def _base_kwargs(self, *, cfg=None, body="Hello world", transport=None) -> dict:
        return {
            "cfg": cfg or self._cfg(),
            "mailbox": "alice@example.org",
            "facts": {
                "from_addr": "sender@example.org",
                "from_domain": "example.org",
                "registrable_domain": "example.org",
                "display_name": "Sender",
                "subject": "Status update",
            },
            "auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"},
            "signals": {"floor": "safe", "hard": False, "hits": []},
            "verdict_obj": classify.Verdict(verdict="review", confidence=0.65, category="correspondence"),
            "decision": SimpleNamespace(level=1, action="flag_only", colour="orange", reasons=["first_contact"]),
            "body": body,
            "links": [],
            "attachments": [],
            "transport": transport,
        }

    def test_investigator_constants_raised(self):
        self.assertEqual(investigator.HARD_MAX_STEPS, 10)
        self.assertEqual(investigator.DEFAULT_WALL_CLOCK_S, 300.0)
        self.assertEqual(investigator.DEFAULT_MAX_TOOL_CHARS, 16000)

    def test_default_transport_sends_reasoning_payload(self):
        llm_cfg = config.LlmCfg(
            base_url="https://api.example.org/v1",
            model="glm-5.4",
            key_env="TEST_INV_KEY",
            timeout=180,
            max_tokens=0,
            reasoning_effort="high",
            temperature=None,
        )
        seen: list[tuple[dict, float]] = []

        def fake_open(req, timeout=None):
            seen.append((json.loads(req.data.decode("utf-8")), timeout))
            return _fake_http_resp({"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]})

        with mock.patch.dict(os.environ, {"TEST_INV_KEY": "secret"}, clear=False), \
                mock.patch("urllib.request.urlopen", side_effect=fake_open):
            investigator._default_transport([{"role": "user", "content": "check"}], llm_cfg, timeout_s=180.0)
        self.assertEqual(len(seen), 1)
        payload, to = seen[0]
        self.assertEqual(to, 180.0)
        self.assertEqual(payload["model"], "glm-5.4")
        self.assertEqual(payload["reasoning_effort"], "high")
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("temperature", payload)

    def test_truncation_retries_uncapped_in_place_and_accumulates_tokens(self):
        cfg = self._cfg(llm_kwargs={"model": "glm-5.4", "max_tokens": 2500, "timeout": 120})
        seen_cfgs: list[int] = []
        seen_msg_counts: list[int] = []

        def fake_transport(messages, llm_cfg):
            seen_cfgs.append(llm_cfg.max_tokens)
            seen_msg_counts.append(len(messages))
            if len(seen_cfgs) == 1:
                return {
                    "model": "glm-5.4-thinking",
                    "choices": [{"finish_reason": "length", "message": {"content": '{"action":'}}],
                    "usage": {"prompt_tokens": 1100, "completion_tokens": 2500},
                }
            return {
                "model": "glm-5.4-thinking",
                "choices": [{
                    "finish_reason": "stop",
                    "message": {
                        "content": json.dumps({
                            "action": "final",
                            "verdict": "review",
                            "confidence": 0.72,
                            "summary": "Needs human check.",
                            "reasoning": ["Completed after uncapped retry"],
                            "evidence_refs": [],
                        })
                    },
                }],
                "usage": {"prompt_tokens": 1100, "completion_tokens": 4200},
            }

        res = investigator.run_investigation(**self._base_kwargs(cfg=cfg, transport=fake_transport))
        self.assertEqual(seen_cfgs, [2500, 0])
        # Retry happens in-place without injecting a bogus "not valid JSON" user turn.
        self.assertEqual(seen_msg_counts, [2, 2])
        self.assertEqual(res["verdict"], "review")
        self.assertEqual(res["error"], "")
        self.assertEqual(res["model"], "glm-5.4-thinking")
        self.assertEqual(res["tokens_in"], 2200)
        self.assertEqual(res["tokens_out"], 6700)

    def test_persistent_truncation_reports_truncated_not_malformed_json_with_tokens(self):
        cfg = self._cfg(llm_kwargs={"model": "glm-5.4", "max_tokens": 2500, "timeout": 120})
        seen_cfgs: list[int] = []

        def always_trunc(messages, llm_cfg):
            seen_cfgs.append(llm_cfg.max_tokens)
            return {
                "model": "glm-5.4-actual",
                "choices": [{"finish_reason": "length", "message": {"content": ""}}],
                "usage": {"prompt_tokens": 900, "completion_tokens": 2500},
            }

        res = investigator.run_investigation(**self._base_kwargs(cfg=cfg, transport=always_trunc))
        self.assertEqual(seen_cfgs, [2500, 0])
        self.assertEqual(res["verdict"], "error")
        self.assertEqual(res["error"], "truncated")
        self.assertEqual(res["model"], "glm-5.4-actual")
        self.assertEqual(res["tokens_in"], 1800)
        self.assertEqual(res["tokens_out"], 5000)

    def test_already_uncapped_truncation_fails_closed_immediately_with_tokens(self):
        cfg = self._cfg(llm_kwargs={"model": "glm-5.4", "max_tokens": 0, "timeout": 120})
        calls = 0

        def trunc_once(messages, llm_cfg):
            nonlocal calls
            calls += 1
            return {
                "model": "glm-5.4",
                "choices": [{"finish_reason": "length", "message": {"content": ""}}],
                "usage": {"prompt_tokens": 800, "completion_tokens": 16384},
            }

        res = investigator.run_investigation(**self._base_kwargs(cfg=cfg, transport=trunc_once))
        self.assertEqual(calls, 1)
        self.assertEqual(res["verdict"], "error")
        self.assertEqual(res["error"], "truncated")
        self.assertEqual(res["tokens_in"], 800)
        self.assertEqual(res["tokens_out"], 16384)

    def test_max_body_chars_honored_up_to_16000(self):
        cfg = self._cfg(llm_kwargs={"max_body_chars": 14000})
        long_body = ("A" * 12000) + "MARKER_PAST_6000"
        captured_prompts: list[str] = []

        def fake_transport(messages, llm_cfg):
            captured_prompts.append(messages[1]["content"])
            return {
                "action": "final",
                "verdict": "review",
                "confidence": 0.6,
                "summary": "ok",
                "reasoning": ["ok"],
                "evidence_refs": [],
            }

        investigator.run_investigation(**self._base_kwargs(cfg=cfg, body=long_body, transport=fake_transport))
        self.assertIn("MARKER_PAST_6000", captured_prompts[0])

    def test_forced_final_truncation_retries_uncapped_and_records_tokens(self):
        cfg = self._cfg(
            llm_kwargs={"model": "glm-5.4", "max_tokens": 1500, "timeout": 120},
            inv_kwargs={"max_steps": 1, "wall_clock_s": 300.0},
        )
        seen_max_tokens: list[int] = []

        def fake_transport(messages, llm_cfg):
            seen_max_tokens.append(llm_cfg.max_tokens)
            call_n = len(seen_max_tokens)
            if call_n == 1:
                return {
                    "model": "glm-5.4",
                    "choices": [{
                        "finish_reason": "stop",
                        "message": {"content": json.dumps({"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}})},
                    }],
                    "usage": {"prompt_tokens": 500, "completion_tokens": 300},
                }
            if call_n == 2:
                # Forced-final turn truncates at 1500
                return {
                    "model": "glm-5.4",
                    "choices": [{"finish_reason": "length", "message": {"content": '{"action":"final"'}}],
                    "usage": {"prompt_tokens": 700, "completion_tokens": 1500},
                }
            # In-place uncapped retry of forced-final turn succeeds
            return {
                "model": "glm-5.4",
                "choices": [{
                    "finish_reason": "stop",
                    "message": {
                        "content": json.dumps({
                            "action": "final",
                            "verdict": "review",
                            "confidence": 0.75,
                            "summary": "Forced final recovered uncapped.",
                            "reasoning": ["Recovered"],
                            "evidence_refs": [],
                        })
                    },
                }],
                "usage": {"prompt_tokens": 700, "completion_tokens": 4100},
            }

        res = investigator.run_investigation(**self._base_kwargs(cfg=cfg, transport=fake_transport))
        self.assertEqual(seen_max_tokens, [1500, 1500, 0])
        self.assertEqual(res["verdict"], "review")
        self.assertEqual(res["error"], "")
        self.assertEqual(res["tokens_in"], 1900)
        self.assertEqual(res["tokens_out"], 5900)


class InvestigatorWorkerLeaseAlignmentTests(unittest.TestCase):
    def _cfg(self, wall_clock_s: float) -> config.Config:
        return config.Config(
            imap=config.ImapCfg(host="imap.example.org", port=993, mailbox="alice@example.org", password="pw"),
            folders=config.FoldersCfg(),
            delivery=config.DeliveryCfg(),
            llm=config.LlmCfg(),
            limits=config.LimitsCfg(),
            actions=config.ActionsCfg(),
            bills=config.BillsCfg(),
            brands=config.BrandsCfg(),
            investigator_llm=config.InvestigatorLlmCfg(wall_clock_s=wall_clock_s),
        )

    def test_constants_and_dynamic_flooring(self):
        self.assertEqual(investigator_worker.DEFAULT_LEASE_SECONDS, 600)
        self.assertEqual(investigator_worker.STALE_HELD_SECONDS, 900)
        self.assertEqual(investigator_worker.DEFAULT_MAX_ATTEMPTS, 2)

        # Default 300s wall clock -> floored at 600 / 900.
        cfg_300 = self._cfg(300.0)
        self.assertEqual(investigator_worker.effective_lease_seconds(cfg_300), 600)
        self.assertEqual(investigator_worker.effective_stale_held_seconds(cfg_300), 900)

        # 480s wall clock -> 480 + 120 = 600, stale = 900.
        cfg_480 = self._cfg(480.0)
        self.assertEqual(investigator_worker.effective_lease_seconds(cfg_480), 600)
        self.assertEqual(investigator_worker.effective_stale_held_seconds(cfg_480), 900)

        # 600s wall clock -> lease = 720, stale = max(900, 720 + 180) = 900.
        cfg_600 = self._cfg(600.0)
        self.assertEqual(investigator_worker.effective_lease_seconds(cfg_600), 720)
        self.assertEqual(investigator_worker.effective_stale_held_seconds(cfg_600), 900)

        # 900.2s wall clock -> lease = 901 + 120 = 1021, stale = 1021 + 180 = 1201.
        cfg_900 = self._cfg(900.2)
        self.assertEqual(investigator_worker.effective_lease_seconds(cfg_900), 1021)
        self.assertEqual(investigator_worker.effective_stale_held_seconds(cfg_900), 1201)


class RelationLabelerReasoningTests(unittest.TestCase):
    def _sample_features(self) -> list[dict]:
        return [{"attach": 0, "listed": 0, "reply": 0, "terms": ["factuur", "secret_not_allowed"]}]

    def test_defaults_omit_max_tokens_and_preserve_allow_only_privacy(self):
        self.assertEqual(emb.LABEL_MODEL, "deepseek-v4-flash")
        self.assertEqual(emb.LABEL_TIMEOUT, 120)
        self.assertEqual(emb.LABEL_MAX_TOKENS, 0)

        env_clean = {
            k: v
            for k, v in os.environ.items()
            if not k.startswith("DOKIMASIA_RELATION_LABEL_")
        }
        with mock.patch.dict(os.environ, env_clean, clear=True):
            codes, payload = emb.label_payload(self._sample_features())
        self.assertEqual(len(codes), 1)
        self.assertEqual(payload["model"], "deepseek-v4-flash")
        self.assertEqual(payload["temperature"], 0.0)
        self.assertNotIn("max_tokens", payload)
        self.assertNotIn("reasoning_effort", payload)
        user_msg = payload["messages"][1]["content"]
        self.assertIn("factuur", user_msg)
        self.assertNotIn("secret_not_allowed", user_msg)

    def test_env_overrides_for_model_effort_tokens_timeout_and_temperature(self):
        env_overrides = {
            "DOKIMASIA_RELATION_LABEL_MODEL": "glm-5.4",
            "DOKIMASIA_RELATION_LABEL_REASONING_EFFORT": "high",
            "DOKIMASIA_RELATION_LABEL_MAX_TOKENS": "0",
            "DOKIMASIA_RELATION_LABEL_TIMEOUT": "240",
            "DOKIMASIA_RELATION_LABEL_TEMPERATURE": "omit",
        }
        with mock.patch.dict(os.environ, env_overrides, clear=False):
            codes, payload = emb.label_payload(self._sample_features())
            self.assertEqual(payload["model"], "glm-5.4")
            self.assertEqual(payload["reasoning_effort"], "high")
            self.assertNotIn("max_tokens", payload)
            self.assertNotIn("temperature", payload)

            seen_timeouts: list[int] = []

            def fake_transport(url, key, body, timeout):
                seen_timeouts.append(timeout)
                return {
                    "usage": {"prompt_tokens": 350, "completion_tokens": 4096},
                    "choices": [{
                        "finish_reason": "stop",
                        "message": {"content": json.dumps({"items": [[codes[0], 0, 0.95]]})},
                    }],
                }

            metrics: dict = {}
            out = emb.labels(codes, payload, "https://api.example.org/v1", "key",
                             transport=fake_transport, metrics=metrics)
            self.assertEqual(seen_timeouts, [240])
            self.assertEqual(out, [taxonomy.INTENTS[0]])
            self.assertEqual(metrics, {"input": 350, "output": 4096})

        # Positive max_tokens via env is included when > 0.
        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_MAX_TOKENS": "4096"}, clear=False):
            _, payload_capped = emb.label_payload(self._sample_features())
            self.assertEqual(payload_capped["max_tokens"], 4096)

        # Invalid env overrides fail closed.
        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_REASONING_EFFORT": "invalid"}, clear=False):
            with self.assertRaises(ValueError):
                emb.label_payload(self._sample_features())
        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_MAX_TOKENS": "-1"}, clear=False):
            with self.assertRaises(ValueError):
                emb.label_max_tokens()
        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_TIMEOUT": "0"}, clear=False):
            with self.assertRaises(ValueError):
                emb.label_timeout()
        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_TEMPERATURE": "3.0"}, clear=False):
            with self.assertRaises(ValueError):
                emb.label_temperature()

    def test_labels_strict_validation_still_fails_closed(self):
        codes, payload = emb.label_payload(self._sample_features())

        # finish_reason != 'stop' -> ValueError
        def trunc_transport(url, key, body, timeout):
            return {
                "usage": {"prompt_tokens": 200, "completion_tokens": 2000},
                "choices": [{"finish_reason": "length", "message": {"content": "{}"}}],
            }

        with self.assertRaises(ValueError):
            emb.labels(codes, payload, "https://api.example.org/v1", "k", transport=trunc_transport)

        # invalid JSON -> JSONDecodeError
        def bad_json(url, key, body, timeout):
            return {
                "usage": {"prompt_tokens": 200, "completion_tokens": 1000},
                "choices": [{"finish_reason": "stop", "message": {"content": "not json"}}],
            }

        with self.assertRaises(json.JSONDecodeError):
            emb.labels(codes, payload, "https://api.example.org/v1", "k", transport=bad_json)

        # missing ID / wrong ID -> ValueError
        def bad_id(url, key, body, timeout):
            return {
                "usage": {"prompt_tokens": 200, "completion_tokens": 1000},
                "choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"items": [["deadbeef", 0, 0.9]]})}}],
            }

        with self.assertRaises(ValueError):
            emb.labels(codes, payload, "https://api.example.org/v1", "k", transport=bad_id)

        # out-of-range intent index -> ValueError
        def bad_intent(url, key, body, timeout):
            return {
                "usage": {"prompt_tokens": 200, "completion_tokens": 1000},
                "choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"items": [[codes[0], 9999, 0.9]]})}}],
            }

        with self.assertRaises(ValueError):
            emb.labels(codes, payload, "https://api.example.org/v1", "k", transport=bad_intent)

        # absurd completion_tokens > 65536 -> ValueError
        def absurd_tokens(url, key, body, timeout):
            return {
                "usage": {"prompt_tokens": 200, "completion_tokens": 999999},
                "choices": [{"finish_reason": "stop", "message": {"content": json.dumps({"items": [[codes[0], 0, 0.9]]})}}],
            }

        with self.assertRaises(ValueError):
            emb.labels(codes, payload, "https://api.example.org/v1", "k", transport=absurd_tokens)

    def test_relation_worker_take_aligns_lease_for_label_lane(self):
        executed: list[tuple[str, tuple]] = []

        class _FakeCur:
            def execute(self, sql, params):
                executed.append((sql, params))

            def fetchall(self):
                return []

        with mock.patch.dict(os.environ, {"DOKIMASIA_RELATION_LABEL_TIMEOUT": "240"}, clear=False):
            relation_worker.take(_FakeCur(), "label", 16, mailbox="alice@example.org")
            relation_worker.take(_FakeCur(), "embed", 32, mailbox="alice@example.org")

        self.assertEqual(executed[0][1][-1], 300)  # max(90, 240 + 60)
        self.assertEqual(executed[1][1][-1], 90)


if __name__ == "__main__":
    unittest.main()
