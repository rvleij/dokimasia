"""Unit and loopback-HTTP integration tests for native Anthropic Messages API (`POST /v1/messages`).

Zero live network calls: all end-to-end tests bind a local loopback `ThreadingHTTPServer`.
"""
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import threading
import unittest
from unittest import mock

from dokimasia import (
    auto_update,
    classify,
    config,
    investigator,
    llm_transport,
    relation_embeddings,
    service_env,
)


def _mock_cfg(base_url: str, *, api_format: str = "auto", **llm_kw) -> config.Config:
    llm_defaults = dict(
        base_url=base_url,
        model="claude-sonnet-4-6",
        key_env="ANTHROPIC_API_KEY",
        timeout=15,
        max_tokens=0,
        temperature=None,
        api_format=api_format,
    )
    llm_defaults.update(llm_kw)
    return config.Config(
        imap=config.ImapCfg(host="mail.example.nl", port=993, mailbox="user@example.nl", password="x"),
        folders=config.FoldersCfg(),
        delivery=config.DeliveryCfg(),
        llm=config.LlmCfg(**llm_defaults),
        limits=config.LimitsCfg(),
        actions=config.ActionsCfg(),
        bills=config.BillsCfg(),
        brands=config.BrandsCfg(),
        rspamd=config.RspamdCfg(),
        escalation=config.EscalationCfg(),
    )


class _LoopbackAnthropicServer:
    """Thread-safe loopback HTTP server recording exact paths, headers, and JSON payloads."""

    def __init__(self, responses: list[tuple[int, dict | bytes]]):
        self._responses = list(responses)
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self):
        parent = self

        class _Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0") or "0")
                raw_body = self.rfile.read(length) if length > 0 else b""
                try:
                    parsed_body = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    parsed_body = None
                hdrs = {k.lower(): v for k, v in self.headers.items()}
                with parent._lock:
                    parent.requests.append({
                        "path": self.path,
                        "headers": hdrs,
                        "body": parsed_body,
                    })
                    status, resp_obj = (
                        parent._responses.pop(0)
                        if parent._responses
                        else (500, {"error": "unexpected extra request"})
                    )
                if isinstance(resp_obj, bytes):
                    out = resp_obj
                else:
                    out = json.dumps(resp_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)

            def log_message(self, fmt, *args):
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    @property
    def base_url(self) -> str:
        assert self._server is not None
        host, port = self._server.server_address
        return f"http://{host}:{port}"

    def __exit__(self, exc_type, exc, tb):
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=3)
        return False


class TestAnthropicConfigAndRouting(unittest.TestCase):
    def test_api_format_auto_detection_and_url_normalization(self):
        self.assertEqual(config.resolve_api_format("https://api.anthropic.com", "auto"), "anthropic")
        self.assertEqual(config.resolve_api_format("https://api.anthropic.com/v1", "auto"), "anthropic")
        self.assertEqual(config.resolve_api_format("https://api.anthropic.com/v1/messages", "auto"), "anthropic")
        self.assertEqual(config.resolve_api_format("https://gateway.corp/claude/v1/messages", "auto"), "anthropic")
        self.assertEqual(config.resolve_api_format("https://api.openai.com/v1", "auto"), "openai")
        self.assertEqual(config.resolve_api_format("https://gateway.corp/v1", "anthropic"), "anthropic")
        self.assertEqual(config.resolve_api_format("https://api.anthropic.com/v1", "openai"), "openai")

        self.assertEqual(
            llm_transport.endpoint_url("https://api.anthropic.com", "auto"),
            "https://api.anthropic.com/v1/messages",
        )
        self.assertEqual(
            llm_transport.endpoint_url("https://api.anthropic.com/", "auto"),
            "https://api.anthropic.com/v1/messages",
        )
        self.assertEqual(
            llm_transport.endpoint_url("https://api.anthropic.com/v1", "auto"),
            "https://api.anthropic.com/v1/messages",
        )
        self.assertEqual(
            llm_transport.endpoint_url("https://api.anthropic.com/v1/messages", "auto"),
            "https://api.anthropic.com/v1/messages",
        )
        self.assertEqual(
            llm_transport.endpoint_url("https://gateway.corp/anthropic", "anthropic"),
            "https://gateway.corp/anthropic/v1/messages",
        )
        self.assertEqual(
            llm_transport.endpoint_url("https://api.openai.com/v1", "auto"),
            "https://api.openai.com/v1/chat/completions",
        )

    def test_config_parsing_and_mixed_provider_inheritance(self):
        # Anthropic [llm] without temperature -> auto-omits temperature (None).
        llm_ant = config._llm({
            "base_url": "https://api.anthropic.com/v1",
            "model": "claude-haiku-4-5",
            "key_env": "ANTHROPIC_API_KEY",
        })
        self.assertEqual(llm_ant.api_format, "auto")
        self.assertIsNone(llm_ant.temperature)
        self.assertFalse(llm_ant.temperature_explicit)

        # Explicit temperature = "omit" still works on both [llm] and [investigator_llm].
        llm_omit = config._llm({
            "base_url": "https://api.anthropic.com/v1",
            "model": "claude-haiku-4-5",
            "temperature": "omit",
        })
        self.assertIsNone(llm_omit.temperature)
        self.assertTrue(llm_omit.temperature_explicit)

        # Invalid api_format raises ValueError.
        with self.assertRaises(ValueError):
            config._llm({"api_format": "bedrock"})
        with self.assertRaises(ValueError):
            config._investigator_llm({"api_format": "vertex"})

        # Mixed provider: OpenAI [llm] (temperature=0.0) + Anthropic [investigator_llm] (unset temperature)
        # must auto-omit temperature on the effective investigator config!
        base_openai = config._llm({
            "base_url": "https://api.openai.com/v1",
            "model": "gpt-4o-mini",
            "key_env": "OPENAI_API_KEY",
            "temperature": 0.0,
        })
        inv_anthropic = config._investigator_llm({
            "base_url": "https://api.anthropic.com/v1",
            "model": "claude-sonnet-4-6",
            "key_env": "ANTHROPIC_API_KEY",
            "max_tokens": 0,
            "reasoning_effort": "medium",
        })
        cfg = _mock_cfg("https://api.openai.com/v1")
        cfg = config.Config(**{**cfg.__dict__, "llm": base_openai, "investigator_llm": inv_anthropic})
        eff = config.effective_investigator_llm(cfg)
        self.assertEqual(eff.base_url, "https://api.anthropic.com/v1")
        self.assertEqual(eff.model, "claude-sonnet-4-6")
        self.assertEqual(eff.key_env, "ANTHROPIC_API_KEY")
        self.assertEqual(eff.api_format, "auto")
        self.assertEqual(config.resolve_api_format(eff.base_url, eff.api_format), "anthropic")
        self.assertIsNone(eff.temperature)

        # Explicit corporate Anthropic gateway override inherits cleanly when [investigator_llm] omits api_format.
        base_gw = config._llm({
            "base_url": "https://gateway.corp/v1",
            "model": "claude-haiku-4-5",
            "api_format": "anthropic",
        })
        inv_same_gw = config._investigator_llm({"model": "claude-sonnet-4-6"})
        cfg_gw = config.Config(**{**cfg.__dict__, "llm": base_gw, "investigator_llm": inv_same_gw})
        eff_gw = config.effective_investigator_llm(cfg_gw)
        self.assertEqual(eff_gw.api_format, "anthropic")
        self.assertIsNone(eff_gw.temperature)


class TestAnthropicPayloadAndParsing(unittest.TestCase):
    def test_anthropic_request_shape_headers_caching_and_thinking(self):
        hdrs = llm_transport.request_headers("sk-ant-test-key", api_format="anthropic")
        self.assertEqual(hdrs["x-api-key"], "sk-ant-test-key")
        self.assertEqual(hdrs["anthropic-version"], "2023-06-01")
        self.assertEqual(hdrs["Content-Type"], "application/json")
        self.assertNotIn("Authorization", hdrs)

        cfg = config.LlmCfg(
            base_url="https://api.anthropic.com/v1",
            model="claude-sonnet-4-6",
            max_tokens=0,
            reasoning_effort="high",
            temperature=0.5,
            temperature_explicit=True,
        )
        messages = [
            {"role": "system", "content": "Static system prompt."},
            {"role": "user", "content": "Part 1"},
            {"role": "user", "content": "Part 2"},
            {"role": "assistant", "content": "Ack"},
            {"role": "user", "content": "Final question"},
        ]
        payload = classify.build_chat_payload(cfg, messages)
        self.assertEqual(payload["model"], "claude-sonnet-4-6")
        self.assertEqual(payload["max_tokens"], 4096)
        self.assertEqual(
            payload["system"],
            [{"type": "text", "text": "Static system prompt.", "cache_control": {"type": "ephemeral"}}],
        )
        self.assertEqual(
            payload["messages"],
            [
                {"role": "user", "content": "Part 1\n\nPart 2"},
                {"role": "assistant", "content": "Ack"},
                {"role": "user", "content": "Final question"},
            ],
        )
        # Never send OpenAI-only fields.
        self.assertNotIn("response_format", payload)
        self.assertNotIn("reasoning_effort", payload)
        # Adaptive thinking + effort omits temperature even if temperature was configured.
        self.assertEqual(payload["thinking"], {"type": "adaptive"})
        self.assertEqual(payload["output_config"], {"effort": "high"})
        self.assertNotIn("temperature", payload)

        # minimal -> adaptive + low; none -> disabled (explicit temperature honored).
        cfg_min = config.LlmCfg(
            base_url="https://api.anthropic.com/v1",
            model="claude-sonnet-4-6",
            reasoning_effort="minimal",
        )
        p_min = classify.build_chat_payload(cfg_min, [{"role": "user", "content": "Hi"}])
        self.assertEqual(p_min["thinking"], {"type": "adaptive"})
        self.assertEqual(p_min["output_config"], {"effort": "low"})
        self.assertNotIn("temperature", p_min)

        cfg_none = config.LlmCfg(
            base_url="https://api.anthropic.com/v1",
            model="claude-haiku-4-5",
            reasoning_effort="none",
            temperature=0.3,
            temperature_explicit=True,
        )
        p_none = classify.build_chat_payload(cfg_none, [{"role": "user", "content": "Hi"}])
        self.assertEqual(p_none["thinking"], {"type": "disabled"})
        self.assertNotIn("output_config", p_none)
        self.assertEqual(p_none["temperature"], 0.3)

        # Unset default temperature=0.0 (temperature_explicit=False) auto-omitted on Anthropic.
        cfg_default = config.LlmCfg(base_url="https://api.anthropic.com/v1", model="claude-sonnet-4-6")
        p_def = classify.build_chat_payload(cfg_default, [{"role": "user", "content": "Hi"}])
        self.assertNotIn("temperature", p_def)
        self.assertNotIn("thinking", p_def)
        self.assertNotIn("output_config", p_def)

    def test_anthropic_response_parsing_thinking_cache_tokens_refusal_and_size(self):
        # Standard reply with thinking + redacted_thinking + multiple text blocks + cache usage.
        body = {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": "claude-sonnet-4-6",
            "stop_reason": "end_turn",
            "content": [
                {"type": "thinking", "thinking": "Internal chain of thought"},
                {"type": "redacted_thinking", "data": "opaque"},
                {"type": "text", "text": '{"verdict": '},
                {"type": "text", "text": '"safe", "confidence": 0.9}'},
            ],
            "usage": {
                "input_tokens": 120,
                "cache_creation_input_tokens": 500,
                "cache_read_input_tokens": 1200,
                "output_tokens": 45,
            },
        }
        self.assertEqual(classify.reply_content(body), '{"verdict": "safe", "confidence": 0.9}')
        tok_in, tok_out, model = classify.reply_usage(body, "fallback")
        self.assertEqual(tok_in, 1820)
        self.assertEqual(tok_out, 45)
        self.assertEqual(model, "claude-sonnet-4-6")

        # stop_reason == "max_tokens" maps to None (existing truncation retry signal).
        trunc = {**body, "stop_reason": "max_tokens"}
        self.assertIsNone(classify.reply_content(trunc))

        # stop_reason == "refusal" fails closed with InvalidModelResponse.
        refusal = {**body, "stop_reason": "refusal"}
        with self.assertRaises(classify.InvalidModelResponse):
            classify.reply_content(refusal)

        # Thinking-only (no text block) fails closed.
        no_text = {**body, "content": [{"type": "thinking", "thinking": "only thought"}]}
        with self.assertRaises(classify.InvalidModelResponse):
            classify.reply_content(no_text)

        # Answer exceeding MAX_ANSWER_CHARS fails closed.
        oversized = {**body, "content": [{"type": "text", "text": "x" * (classify.MAX_ANSWER_CHARS + 1)}]}
        with self.assertRaises(classify.InvalidModelResponse):
            classify.reply_content(oversized)


class TestLoopbackAnthropicEndToEnd(unittest.TestCase):
    def test_stage1_call_truncation_retry_and_cache_usage(self):
        good_verdict_json = json.dumps({
            "verdict": "safe",
            "confidence": 0.94,
            "category": "correspondence",
            "reasons": ["Routine reply from known sender."],
            "asks_for": {
                "credentials": False,
                "payment": False,
                "personal_data": False,
                "attachment_open": False,
                "paid_service": False,
                "third_party_referral": False,
                "off_channel": False,
            },
            "payment_kind": "none",
            "bill": {},
        })
        responses = [
            (200, {
                "id": "msg_trunc",
                "type": "message",
                "model": "claude-haiku-4-5",
                "stop_reason": "max_tokens",
                "content": [{"type": "text", "text": '{"verdict": "sa'}],
                "usage": {"input_tokens": 100, "output_tokens": 4096},
            }),
            (200, {
                "id": "msg_ok",
                "type": "message",
                "model": "claude-haiku-4-5",
                "stop_reason": "end_turn",
                "content": [
                    {"type": "thinking", "thinking": "Looks benign."},
                    {"type": "text", "text": good_verdict_json},
                ],
                "usage": {
                    "input_tokens": 80,
                    "cache_read_input_tokens": 900,
                    "output_tokens": 95,
                },
            }),
        ]
        with _LoopbackAnthropicServer(responses) as srv:
            llm_cfg = config.LlmCfg(
                base_url=srv.base_url + "/v1",
                model="claude-haiku-4-5",
                key_env="ANTHROPIC_API_KEY",
                max_tokens=0,
                temperature=None,
                api_format="anthropic",
            )
            v = classify.call(llm_cfg, "Email prompt", "sk-ant-secret", lang="en")
            self.assertEqual(v.verdict, "safe")
            self.assertAlmostEqual(v.confidence, 0.94)
            self.assertEqual(v.tokens_in, 980)
            self.assertEqual(v.tokens_out, 95)
            self.assertEqual(v.raw_model, "claude-haiku-4-5")

            # Verify exact HTTP wire details across both attempts (4096 -> 8192 bump).
            self.assertEqual(len(srv.requests), 2)
            for req in srv.requests:
                self.assertEqual(req["path"], "/v1/messages")
                self.assertEqual(req["headers"].get("x-api-key"), "sk-ant-secret")
                self.assertEqual(req["headers"].get("anthropic-version"), "2023-06-01")
                self.assertNotIn("authorization", req["headers"])
                self.assertNotIn("response_format", req["body"])
                self.assertNotIn("temperature", req["body"])
                self.assertEqual(req["body"]["system"][0]["cache_control"], {"type": "ephemeral"})
            self.assertEqual(srv.requests[0]["body"]["max_tokens"], 4096)
            self.assertEqual(srv.requests[1]["body"]["max_tokens"], 8192)

    def test_stage1_call_oversized_http_body_fails_closed(self):
        big_bytes = b'{"type":"message","content":[{"type":"text","text":"' + (b"a" * (classify.MAX_PROVIDER_BYTES + 10)) + b'"}]}'
        with _LoopbackAnthropicServer([(200, big_bytes)]) as srv:
            llm_cfg = config.LlmCfg(
                base_url=srv.base_url + "/v1",
                model="claude-haiku-4-5",
                api_format="anthropic",
            )
            with self.assertRaises(classify.InvalidModelResponse):
                classify.call(llm_cfg, "Email prompt", "sk-ant-secret", lang="en")

    def test_call_structured_and_second_opinion_against_mock_messages_api(self):
        responses = [
            (200, {
                "id": "msg_struct",
                "type": "message",
                "model": "claude-haiku-4-5",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": '{"label": "invoice", "score": 0.91}'}],
                "usage": {"input_tokens": 50, "cache_creation_input_tokens": 150, "output_tokens": 20},
            }),
            (200, {
                "id": "msg_op",
                "type": "message",
                "model": "claude-sonnet-4-6",
                "stop_reason": "end_turn",
                "content": [{
                    "type": "text",
                    "text": json.dumps({
                        "verdict": "legitimate",
                        "confidence": 0.92,
                        "summary": "Routine message from authenticated sender.",
                        "reasoning": ["DKIM and DMARC pass."],
                    }),
                }],
                "usage": {"input_tokens": 200, "output_tokens": 40},
            }),
        ]
        with _LoopbackAnthropicServer(responses) as srv:
            llm_cfg = config.LlmCfg(
                base_url=srv.base_url + "/v1/messages",
                model="claude-sonnet-4-6",
                api_format="auto",  # auto-detected from /messages path!
                max_tokens=2000,
                temperature=None,
            )
            obj, tin, tout = classify.call_structured(llm_cfg, "Return JSON", "Classify", "sk-ant-secret")
            self.assertEqual(obj["label"], "invoice")
            self.assertEqual(tin, 200)
            self.assertEqual(tout, 20)

            op = classify.second_opinion(llm_cfg, "Second opinion dossier", "sk-ant-secret", lang="en")
            self.assertIsNotNone(op)
            self.assertEqual(op["verdict"], "legitiem")
            self.assertAlmostEqual(op["confidence"], 0.92)
            self.assertEqual(len(srv.requests), 2)
            self.assertEqual(srv.requests[0]["path"], "/v1/messages")
            self.assertEqual(srv.requests[1]["path"], "/v1/messages")

    def test_stage2_run_investigation_against_mock_messages_api_with_truncation_and_tool_call(self):
        all_false = {k: False for k in investigator.INVESTIGATOR_ASK_KEYS}
        responses = [
            # Step 1 attempt 1: truncated at 4096 -> triggers automatic retry at 8192
            (200, {
                "id": "msg_inv_1a",
                "type": "message",
                "model": "claude-sonnet-4-6",
                "stop_reason": "max_tokens",
                "content": [{"type": "thinking", "thinking": "Long analysis..."}],
                "usage": {"input_tokens": 300, "output_tokens": 4096},
            }),
            # Step 1 attempt 2 (max_tokens=8192): tool call
            (200, {
                "id": "msg_inv_1b",
                "type": "message",
                "model": "claude-sonnet-4-6",
                "stop_reason": "end_turn",
                "content": [{
                    "type": "text",
                    "text": json.dumps({"action": "call_tool", "tool": "get_baselines_and_payments", "args": {}}),
                }],
                "usage": {"input_tokens": 300, "cache_read_input_tokens": 1000, "output_tokens": 35},
            }),
            # Step 2 attempt 1: malformed JSON -> format retry must NOT nudge temperature to 0.2 on Anthropic!
            (200, {
                "id": "msg_inv_2a",
                "type": "message",
                "model": "claude-sonnet-4-6",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": "not valid json at all"}],
                "usage": {"input_tokens": 400, "output_tokens": 10},
            }),
            # Step 2 attempt 2: final safe verdict
            (200, {
                "id": "msg_inv_2b",
                "type": "message",
                "model": "claude-sonnet-4-6",
                "stop_reason": "end_turn",
                "content": [
                    {"type": "thinking", "thinking": "Verified clean baseline."},
                    {
                        "type": "text",
                        "text": json.dumps({
                            "action": "final",
                            "verdict": "safe",
                            "confidence": 0.94,
                            "asks_for": all_false,
                            "pivot_detected": False,
                            "solicitation_verified": False,
                            "iban_context_logical": False,
                            "summary": "Verified routine correspondence.",
                            "reasoning": ["Established baseline with aligned auth."],
                            "evidence_refs": ["auth:dmarc=pass"],
                        }),
                    },
                ],
                "usage": {"input_tokens": 450, "cache_read_input_tokens": 1200, "output_tokens": 80},
            }),
        ]
        with _LoopbackAnthropicServer(responses) as srv:
            cfg = _mock_cfg(
                srv.base_url + "/v1",
                api_format="anthropic",
                model="claude-sonnet-4-6",
                max_tokens=0,
                temperature=None,
                reasoning_effort="medium",
            )
            verdict_obj = classify.Verdict(verdict="safe", confidence=0.9, category="correspondence")
            decision = type("D", (), {"level": 1, "action": "flag_only"})()
            with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "sk-ant-stage2"}):
                result = investigator.run_investigation(
                    cfg=cfg,
                    facts={"from_addr": "alice@org.example", "from_domain": "org.example", "registrable_domain": "org.example"},
                    auth={"dmarc": "pass", "dkim": "pass", "spf": "pass"},
                    signals={"auth": {"dmarc": "pass", "dkim": "pass"}, "facts": {"from_domain": "org.example"}, "signal_codes": []},
                    verdict_obj=verdict_obj,
                    decision=decision,
                    body="Hello, checking in on our meeting.",
                    relation={"in_n": 10, "out_n": 5, "in_junk": 0},
                    domain_relation={"dom": "org.example", "in_n": 15, "out_n": 5, "in_junk": 0},
                )
            self.assertEqual(result["verdict"], "safe")
            self.assertAlmostEqual(result["confidence"], 0.94)
            self.assertEqual(result["model"], "claude-sonnet-4-6")
            self.assertEqual(len(srv.requests), 4)
            self.assertEqual(srv.requests[0]["body"]["max_tokens"], 4096)
            self.assertEqual(srv.requests[1]["body"]["max_tokens"], 8192)
            # Every request used Anthropic headers, never sent temperature or response_format.
            for req in srv.requests:
                self.assertEqual(req["path"], "/v1/messages")
                self.assertEqual(req["headers"].get("x-api-key"), "sk-ant-stage2")
                self.assertNotIn("authorization", req["headers"])
                self.assertNotIn("temperature", req["body"])
                self.assertNotIn("response_format", req["body"])
                self.assertEqual(req["body"]["thinking"], {"type": "adaptive"})
                self.assertEqual(req["body"]["output_config"], {"effort": "medium"})

    def test_relation_embeddings_labels_against_mock_messages_api(self):
        codes, payload = relation_embeddings.label_payload([
            {"attach": 0, "listed": 1, "reply": 0, "terms": ["newsletter"]},
        ])
        expected_items = json.dumps({"items": [[codes[0], 0, 0.92]]})
        responses = [
            (200, {
                "id": "msg_lbl",
                "type": "message",
                "model": "claude-haiku-4-5",
                "stop_reason": "end_turn",
                "content": [{"type": "text", "text": expected_items}],
                "usage": {"input_tokens": 120, "cache_read_input_tokens": 200, "output_tokens": 25},
            }),
        ]
        metrics: dict = {}
        with _LoopbackAnthropicServer(responses) as srv:
            out = relation_embeddings.labels(
                codes,
                payload,
                srv.base_url + "/v1",
                "sk-ant-ops",
                metrics=metrics,
                api_format="anthropic",
            )
            self.assertEqual(len(out), 1)
            self.assertEqual(metrics["input"], 320)
            self.assertEqual(metrics["output"], 25)
            self.assertEqual(len(srv.requests), 1)
            req = srv.requests[0]
            self.assertEqual(req["path"], "/v1/messages")
            self.assertEqual(req["headers"].get("x-api-key"), "sk-ant-ops")
            self.assertEqual(req["headers"].get("anthropic-version"), "2023-06-01")
            self.assertNotIn("authorization", req["headers"])
            self.assertNotIn("response_format", req["body"])
            self.assertEqual(req["body"]["max_tokens"], 4096)

        # Null or non-int input_tokens/output_tokens must fail closed in Anthropic labels().
        with _LoopbackAnthropicServer([(200, {
            "id": "msg_bad_usage",
            "type": "message",
            "model": "claude-haiku-4-5",
            "stop_reason": "end_turn",
            "content": [{"type": "text", "text": expected_items}],
            "usage": {"input_tokens": None, "output_tokens": 25},
        })]) as srv_bad:
            with self.assertRaises(ValueError):
                relation_embeddings.labels(
                    codes, payload, srv_bad.base_url + "/v1", "sk-ant-ops", api_format="anthropic",
                )


class TestAnthropicSecretIsolation(unittest.TestCase):
    def test_anthropic_api_key_in_default_mailbox_keys_and_redacted(self):
        import pathlib

        self.assertIn("ANTHROPIC_API_KEY", service_env.DEFAULT_MAILBOX_KEYS)
        # Verify api.anthropic.com is in the fixed egress public hosts.
        self.assertIn("api.anthropic.com", service_env._FIXED_PUBLIC_HOSTS)
        # Verify ops env projection forwards DOKIMASIA_RELATION_LABEL_API_FORMAT.
        ops_env_path = pathlib.Path(__file__).resolve().parents[1] / "deploy/env/ops"
        self.assertIn("DOKIMASIA_RELATION_LABEL_API_FORMAT", ops_env_path.read_text(encoding="utf-8").splitlines())
        # Verify auto_update rejects notices leaking ANTHROPIC_API_KEY.
        with self.assertRaises(ValueError):
            auto_update._validate_notification_text("Missing ANTHROPIC_API_KEY during update")

    def test_service_env_isolates_anthropic_api_key_from_portal_watchdog_notify(self):
        import pathlib
        import tempfile
        from dokimasia import init_cli

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            init_cli.initialize_workspace(root, auth_mode="local_single_user")
            mb_path = root / "config/mailboxes/primary.toml"
            mb_text = mb_path.read_text(encoding="utf-8")
            mb_text = mb_text.replace("https://api.openai.com/v1", "https://api.anthropic.com/v1")
            mb_text = mb_text.replace("OPENAI_API_KEY", "ANTHROPIC_API_KEY")
            mb_path.write_text(mb_text, encoding="utf-8")
            cfg_dir = root / "config"
            service_env.prepare(cfg_dir)

            dok_vars = (cfg_dir / ".service-env/dokimasia").read_text(encoding="utf-8").splitlines()
            self.assertIn("ANTHROPIC_API_KEY", dok_vars)
            for non_worker in ("portal", "watchdog", "notify"):
                env_file = cfg_dir / f".service-env/{non_worker}"
                if env_file.is_file():
                    self.assertNotIn("ANTHROPIC_API_KEY", env_file.read_text(encoding="utf-8").splitlines())

            # Rendered Compose config exposing ANTHROPIC_API_KEY to non-LLM services must fail closed.
            for leaked_svc in ("portal", "watchdog", "status", "admin"):
                rendered = {
                    "services": {
                        "dokimasia": {"environment": {
                            "DOKIMASIA_IMAP_PW_PRIMARY": "marker",
                            "ANTHROPIC_API_KEY": "marker",
                        }},
                        leaked_svc: {"environment": {
                            "ANTHROPIC_API_KEY": "marker",
                        }},
                    },
                }
                with self.assertRaises(ValueError, msg=f"expected {leaked_svc} to reject ANTHROPIC_API_KEY"):
                    service_env.validate_rendered(cfg_dir, rendered)


if __name__ == "__main__":
    unittest.main()
