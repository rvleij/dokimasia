"""Shared stdlib LLM transport supporting OpenAI Chat Completions and native Anthropic Messages API.

No third-party dependencies (uses stdlib `urllib.request` / `urllib.parse`).
Auth is strictly API-key based (`Authorization: Bearer` for OpenAI-compatible endpoints,
`x-api-key` + `anthropic-version` for Anthropic `/v1/messages`). Never logs API keys or raw headers.
"""
from __future__ import annotations

import json
import urllib.parse
import urllib.request
from typing import Any

VALID_API_FORMATS = ("auto", "openai", "anthropic")
ANTHROPIC_VERSION = "2023-06-01"
ANTHROPIC_DEFAULT_MAX_TOKENS = 4096
ANTHROPIC_RETRY_STEPS = (8192, 16384)
MAX_PROVIDER_BYTES = 2 * 1024 * 1024
MAX_ANSWER_CHARS = 256 * 1024

_UNSET = object()


class TransportResponseError(RuntimeError):
    """Raised when a provider response violates structural, safety, or size invariants."""


def resolve_api_format(base_url: str, api_format: str = "auto") -> str:
    """Resolve effective API dialect ('openai' | 'anthropic') from base_url and explicit override."""
    fmt = (api_format or "auto").strip().lower() if isinstance(api_format, str) else "auto"
    if fmt in ("openai", "anthropic"):
        return fmt
    raw = str(base_url or "").strip()
    if raw:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        path = (parsed.path or "").strip().rstrip("/").lower()
        if host == "api.anthropic.com" or path.endswith("/messages"):
            return "anthropic"
    return "openai"


def endpoint_url(base_url: str, api_format: str = "auto") -> str:
    """Normalize provider base_url into the concrete POST endpoint without duplicating path segments."""
    base = str(base_url or "").strip().rstrip("/")
    fmt = resolve_api_format(base, api_format)
    if fmt == "anthropic":
        parsed = urllib.parse.urlsplit(base)
        path = (parsed.path or "").rstrip("/").lower()
        if path.endswith("/messages"):
            return base
        if path.endswith("/v1"):
            return base + "/messages"
        return base + "/v1/messages"
    if base.lower().endswith("/chat/completions"):
        return base
    return base + "/chat/completions"


def request_headers(api_key: str, *, api_format: str) -> dict[str, str]:
    """Build provider request headers without ever mixing Bearer and x-api-key auth."""
    if api_format == "anthropic":
        return {
            "x-api-key": api_key,
            "anthropic-version": ANTHROPIC_VERSION,
            "Content-Type": "application/json",
        }
    return {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }


def next_truncation_budget(current_budget: int, *, api_format: str) -> int | None:
    """Return the next max_tokens budget for a truncation retry, or None when exhausted.

    - OpenAI: retries once with 0 (omit max_tokens) if a positive cap was active.
    - Anthropic: `max_tokens` is always required, so bump concrete budgets 4096 -> 8192 -> 16384.
    """
    cur = max(0, int(current_budget or 0))
    if api_format == "anthropic":
        eff = cur if cur > 0 else ANTHROPIC_DEFAULT_MAX_TOKENS
        for step in ANTHROPIC_RETRY_STEPS:
            if step > eff:
                return step
        return None
    return 0 if cur > 0 else None


def _normalize_anthropic_messages(messages: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    """Hoist system messages into cached Anthropic system blocks and merge consecutive same-role turns."""
    system_texts: list[str] = []
    convo: list[dict[str, str]] = []
    for msg in messages:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "").strip().lower()
        content = msg.get("content")
        text = content if isinstance(content, str) else str(content or "")
        if role == "system":
            if text:
                system_texts.append(text)
            continue
        if role not in ("user", "assistant"):
            role = "user"
        if convo and convo[-1]["role"] == role:
            if text:
                convo[-1]["content"] = (
                    (convo[-1]["content"] + "\n\n" + text) if convo[-1]["content"] else text
                )
        else:
            convo.append({"role": role, "content": text})
    system_blocks: list[dict[str, Any]] = []
    if system_texts:
        system_blocks.append({
            "type": "text",
            "text": "\n\n".join(system_texts),
            "cache_control": {"type": "ephemeral"},
        })
    return system_blocks, convo


def build_openai_payload(
    cfg: Any,
    messages: list[dict[str, Any]],
    *,
    max_tokens_override: int | None = None,
    response_format: dict | None | object = _UNSET,
) -> dict[str, Any]:
    """Build an OpenAI-compatible Chat Completions payload."""
    payload: dict[str, Any] = {
        "model": cfg.model,
        "messages": messages,
    }
    temp = getattr(cfg, "temperature", 0.0)
    if temp is not None:
        if isinstance(temp, (int, float)) and not isinstance(temp, bool):
            payload["temperature"] = temp
        else:
            payload["temperature"] = 0.0
    raw_budget = getattr(cfg, "max_tokens", 0) if max_tokens_override is None else max_tokens_override
    if raw_budget is not None and int(raw_budget) > 0:
        payload["max_tokens"] = int(raw_budget)
    raw_effort = getattr(cfg, "reasoning_effort", "")
    effort = raw_effort.strip().lower() if isinstance(raw_effort, str) else ""
    if effort:
        payload["reasoning_effort"] = effort
    if response_format is _UNSET:
        payload["response_format"] = {"type": "json_object"}
    elif response_format is not None:
        payload["response_format"] = dict(response_format)
    return payload


def build_anthropic_payload(
    cfg: Any,
    messages: list[dict[str, Any]],
    *,
    max_tokens_override: int | None = None,
) -> dict[str, Any]:
    """Build a native Anthropic Messages API (`POST /v1/messages`) payload.

    - Hoists `role == "system"` into top-level `system[]` with ephemeral prompt caching.
    - Preserves alternating `user`/`assistant` turns (merging consecutive same-role messages).
    - Always includes a concrete positive `max_tokens` (defaulting to 4096 when 0/unset).
    - Never sends OpenAI-only `response_format` or raw `reasoning_effort`.
    - Maps `reasoning_effort` to adaptive thinking + `output_config.effort` (omitting `temperature`
      whenever thinking is active, and auto-omitting unconfigured default `temperature` so
      Claude 4.7+/5.x models never fail with HTTP 400).
    """
    system_blocks, convo = _normalize_anthropic_messages(messages)
    raw_budget = getattr(cfg, "max_tokens", 0) if max_tokens_override is None else max_tokens_override
    eff_max = (
        int(raw_budget)
        if (raw_budget is not None and int(raw_budget) > 0)
        else ANTHROPIC_DEFAULT_MAX_TOKENS
    )
    payload: dict[str, Any] = {
        "model": cfg.model,
        "max_tokens": eff_max,
        "messages": convo,
    }
    if system_blocks:
        payload["system"] = system_blocks

    raw_effort = getattr(cfg, "reasoning_effort", "")
    effort = raw_effort.strip().lower() if isinstance(raw_effort, str) else ""
    thinking_active = False
    if effort == "none":
        payload["thinking"] = {"type": "disabled"}
    elif effort == "minimal":
        payload["thinking"] = {"type": "adaptive"}
        payload["output_config"] = {"effort": "low"}
        thinking_active = True
    elif effort in ("low", "medium", "high", "xhigh", "max"):
        payload["thinking"] = {"type": "adaptive"}
        payload["output_config"] = {"effort": effort}
        thinking_active = True

    temp = getattr(cfg, "temperature", None)
    temp_explicit = bool(getattr(cfg, "temperature_explicit", False))
    if (
        not thinking_active
        and temp is not None
        and isinstance(temp, (int, float))
        and not isinstance(temp, bool)
        and (temp_explicit or float(temp) != 0.0)
    ):
        payload["temperature"] = float(temp)
    return payload


def build_payload(
    cfg: Any,
    messages: list[dict[str, Any]],
    *,
    max_tokens_override: int | None = None,
    response_format: dict | None | object = _UNSET,
) -> dict[str, Any]:
    """Dispatch payload construction based on resolved API format ('openai' | 'anthropic')."""
    fmt = resolve_api_format(
        getattr(cfg, "base_url", ""),
        getattr(cfg, "api_format", "auto"),
    )
    if fmt == "anthropic":
        return build_anthropic_payload(cfg, messages, max_tokens_override=max_tokens_override)
    return build_openai_payload(
        cfg,
        messages,
        max_tokens_override=max_tokens_override,
        response_format=response_format,
    )


def build_http_request(
    cfg: Any,
    messages: list[dict[str, Any]],
    api_key: str,
    *,
    max_tokens_override: int | None = None,
    response_format: dict | None | object = _UNSET,
) -> tuple[urllib.request.Request, str]:
    """Construct a stdlib urllib.request.Request for OpenAI or Anthropic and return (req, api_format)."""
    fmt = resolve_api_format(
        getattr(cfg, "base_url", ""),
        getattr(cfg, "api_format", "auto"),
    )
    payload = build_payload(
        cfg,
        messages,
        max_tokens_override=max_tokens_override,
        response_format=response_format,
    )
    url = endpoint_url(getattr(cfg, "base_url", ""), fmt)
    headers = request_headers(api_key, api_format=fmt)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    return req, fmt


def is_anthropic_reply(body: Any) -> bool:
    """Return True when a decoded provider response dict uses Anthropic Messages API shape."""
    if not isinstance(body, dict) or "choices" in body:
        return False
    return isinstance(body.get("content"), list) and (
        body.get("type") == "message" or "stop_reason" in body
    )


def _token_count(value: Any, *, error_cls: type[Exception] = TransportResponseError) -> int:
    if value is None:
        return 0
    if isinstance(value, str) and len(value) <= 10 and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value <= 2**31 - 1:
        raise error_cls("invalid token count")
    return value


def extract_reply_usage(
    body: dict[str, Any],
    default_model: str,
    *,
    error_cls: type[Exception] = TransportResponseError,
) -> tuple[int, int, str]:
    """Extract (tokens_in, tokens_out, model) from OpenAI or Anthropic response usage."""
    usage = body.get("usage")
    if usage is None:
        usage = {}
    if not isinstance(usage, dict):
        raise error_cls("invalid usage")
    model = body.get("model") or default_model
    if not isinstance(model, str) or len(model) > 512 or not model.isprintable():
        raise error_cls("invalid model identifier")

    if (
        "input_tokens" in usage
        or "output_tokens" in usage
        or "cache_read_input_tokens" in usage
        or "cache_creation_input_tokens" in usage
    ) and "prompt_tokens" not in usage and "completion_tokens" not in usage:
        base_in = _token_count(usage.get("input_tokens"), error_cls=error_cls)
        cache_read = _token_count(usage.get("cache_read_input_tokens"), error_cls=error_cls)
        cache_create = _token_count(usage.get("cache_creation_input_tokens"), error_cls=error_cls)
        total_in = base_in + cache_read + cache_create
        if total_in > 2**31 - 1:
            raise error_cls("invalid token count")
        total_out = _token_count(usage.get("output_tokens"), error_cls=error_cls)
        return total_in, total_out, model

    return (
        _token_count(usage.get("prompt_tokens", usage.get("tokens_in")), error_cls=error_cls),
        _token_count(usage.get("completion_tokens", usage.get("tokens_out")), error_cls=error_cls),
        model,
    )


def extract_reply_content(
    body: dict[str, Any],
    *,
    max_answer_chars: int = MAX_ANSWER_CHARS,
    error_cls: type[Exception] = TransportResponseError,
) -> str | None:
    """Extract text answer from OpenAI or Anthropic reply; returns None ONLY on token truncation."""
    if is_anthropic_reply(body):
        stop_reason = body.get("stop_reason")
        if stop_reason == "max_tokens":
            return None
        if stop_reason in ("refusal", "tool_use", "pause_turn"):
            raise error_cls("provider did not return a final answer")
        blocks = body.get("content")
        if not isinstance(blocks, list) or not blocks:
            raise error_cls("missing provider answer")
        parts: list[str] = []
        total_len = 0
        for block in blocks:
            if not isinstance(block, dict):
                raise error_cls("invalid provider answer block")
            btype = block.get("type")
            if btype in ("thinking", "redacted_thinking"):
                continue
            if btype == "text":
                text = block.get("text")
                if not isinstance(text, str):
                    raise error_cls("invalid answer size or type")
                total_len += len(text)
                if total_len > max_answer_chars:
                    raise error_cls("invalid answer size or type")
                parts.append(text)
        joined = "".join(parts)
        if not joined.strip():
            raise error_cls("missing provider answer")
        return joined

    choices = body.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise error_cls("missing provider choice")
    choice = choices[0]
    if choice.get("finish_reason") == "length":
        return None
    if choice.get("finish_reason") in ("content_filter", "tool_calls", "function_call", "error"):
        raise error_cls("provider did not return a final answer")
    message = choice.get("message")
    if not isinstance(message, dict) or message.get("refusal"):
        raise error_cls("missing provider answer")
    content = message.get("content")
    if not isinstance(content, str) or len(content) > max_answer_chars:
        raise error_cls("invalid answer size or type")
    return content
