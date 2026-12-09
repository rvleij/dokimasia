"""Phase 3 (WS3B): Open-source, standard A2A (Agent-to-Agent) JSON-RPC 2.0 HTTP client.

Strict safety and privacy guarantees:
- Pure Python stdlib only (no third-party HTTP dependencies).
- Advisory-only by construction: every return value carries ``advisory_only=True``.
  External A2A responses can NEVER directly lower hard floors or authorize mail actions.
- Per-mailbox privacy tiers:
  - ``entity_only`` (default): zero PII — emits only sanitized domain/org/category/signal
    entities and a scrubbed question (no addresses, subjects, bodies, IBANs, or raw URLs).
  - ``trusted_local_excerpt`` (explicit opt-in for self-hosted personal agents): adds
    bounded ``from_addr``, ``subject``, and ``body_excerpt`` (<= 1200 chars), still never
    sending raw MIME, attachments, or credentials.
- Fail-closed config validation: inline secret keys (``token``, ``api_key``, ``secret``)
  are rejected; optional Bearer tokens are resolved exclusively via ``token_env``.
- Atomic single-statement PostgreSQL daily quota reservation (safe under
  ``db.autocommit == True``) with graceful degradation when SQL 028 is absent.
- Zero redirects, bounded timeout (<= 30s), 64 KB response cap, and randomized nonce
  wrapping against prompt injection.
"""
from __future__ import annotations

import contextlib
import dataclasses
from datetime import date, datetime, timezone
import json
import logging
import math
import re
import socket
from typing import Any, Mapping
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener
import uuid

from . import config, imap_context

log = logging.getLogger(__name__)

PRIVACY_TIERS: tuple[str, ...] = ("entity_only", "trusted_local_excerpt")
PROTOCOL_VERSION = "dokimasia.a2a.v1"

DEFAULT_TIMEOUT_S = 10.0
MAX_TIMEOUT_S = 30.0
MAX_RESPONSE_BYTES = 65_536
MAX_EXCERPT_CHARS = 1200
MAX_QUESTION_CHARS = 400
MAX_ANSWER_CHARS = 2000
MAX_SIGNAL_CODES = 12
DEFAULT_DAILY_BUDGET = 20

VALID_RISK_HINTS: frozenset[str] = frozenset({"low", "medium", "high", "unknown"})

_AGENT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
_ENV_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_FORBIDDEN_SECRET_KEYS: frozenset[str] = frozenset({
    "token",
    "api_key",
    "apikey",
    "secret",
    "password",
    "auth_token",
    "bearer",
    "bearer_token",
    "authorization",
})

# Question scrubbing patterns (applied after invisible-char stripping).
_URL_RE = re.compile(
    r"(?:(?:https?|ftp)://\S+|mailto:\S+|\bwww\.[^\s<>()]+)",
    re.IGNORECASE,
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+")
_IBAN_COMPACT_RE = re.compile(r"\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{10,30}\b")
_IBAN_SPACED_UPPER_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \t-]*[A-Z0-9]){10,30}\b")
_IBAN_SPACED_MIXED_RE = re.compile(
    r"\b[A-Za-z]{2}\d{2}(?:[ \t-]+[A-Za-z]{4})?(?:[ \t-]+\d{1,4}){2,8}\b"
)


def _first_col(row: Any) -> Any:
    """Read the first column from either a tuple cursor row or a RealDictRow."""
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0]


def _has_control_or_space(text: str) -> bool:
    return any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in text)


def validate_agent_cfg(agent_cfg: Any) -> dict[str, Any]:
    """Validate and normalize an A2A agent configuration (dict or dataclass-like object).

    Raises ``ValueError`` on invalid name, endpoint, privacy_tier, timeout/budget, or
    any inline secret key (``token``, ``api_key``, ``secret``, etc.).
    """
    if agent_cfg is None:
        raise ValueError("agent_cfg must not be None")

    if isinstance(agent_cfg, Mapping):
        for raw_key in agent_cfg.keys():
            if str(raw_key).strip().lower() in _FORBIDDEN_SECRET_KEYS:
                raise ValueError(
                    f"inline secret key {raw_key!r} is forbidden; configure 'token_env' instead"
                )
        raw_name = agent_cfg.get("name")
        raw_endpoint = agent_cfg.get("endpoint")
        raw_token_env = agent_cfg.get("token_env", "")
        has_tier = "privacy_tier" in agent_cfg and agent_cfg["privacy_tier"] is not None
        raw_tier = agent_cfg["privacy_tier"] if has_tier else "entity_only"
        raw_timeout = agent_cfg.get("timeout_s", DEFAULT_TIMEOUT_S)
        raw_budget = agent_cfg.get("daily_budget", DEFAULT_DAILY_BUDGET)
    else:
        if dataclasses.is_dataclass(agent_cfg):
            for field in dataclasses.fields(agent_cfg):
                if field.name.strip().lower() in _FORBIDDEN_SECRET_KEYS:
                    raise ValueError(
                        f"inline secret field {field.name!r} is forbidden; configure 'token_env' instead"
                    )
        else:
            for bad_key in _FORBIDDEN_SECRET_KEYS:
                if hasattr(agent_cfg, bad_key) and getattr(agent_cfg, bad_key) is not None:
                    raise ValueError(
                        f"inline secret attribute {bad_key!r} is forbidden; configure 'token_env' instead"
                    )
        raw_name = getattr(agent_cfg, "name", None)
        raw_endpoint = getattr(agent_cfg, "endpoint", None)
        raw_token_env = getattr(agent_cfg, "token_env", "")
        tier_attr = getattr(agent_cfg, "privacy_tier", None)
        raw_tier = "entity_only" if tier_attr is None else tier_attr
        raw_timeout = getattr(agent_cfg, "timeout_s", DEFAULT_TIMEOUT_S)
        raw_budget = getattr(agent_cfg, "daily_budget", DEFAULT_DAILY_BUDGET)

    # 1. Agent name
    if not isinstance(raw_name, str) or not _AGENT_NAME_RE.fullmatch(raw_name):
        raise ValueError(
            "agent name must be a lowercase identifier matching [a-z0-9][a-z0-9_-]{0,31}"
        )

    # 2. Endpoint URL
    if not isinstance(raw_endpoint, str) or not raw_endpoint or _has_control_or_space(raw_endpoint):
        raise ValueError("agent endpoint must be a non-empty URL with no whitespace")
    try:
        parsed = urlparse(raw_endpoint)
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"invalid agent endpoint URL: {exc}") from exc
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("agent endpoint must use http:// or https://")
    if not parsed.hostname:
        raise ValueError("agent endpoint must include a non-empty hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("agent endpoint must not contain embedded credentials")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError("agent endpoint port out of range")

    # 3. Privacy tier
    if not isinstance(raw_tier, str) or raw_tier not in PRIVACY_TIERS:
        raise ValueError(
            f"unsupported privacy_tier {raw_tier!r}; must be one of {PRIVACY_TIERS}"
        )

    # 4. Optional token_env
    if raw_token_env is None:
        token_env = ""
    elif isinstance(raw_token_env, str):
        token_env = raw_token_env.strip()
        if token_env and not _ENV_NAME_RE.fullmatch(token_env):
            raise ValueError(f"invalid token_env variable name: {token_env!r}")
    else:
        raise ValueError("token_env must be a string")

    # 5. Timeout
    if raw_timeout is None:
        timeout_s = DEFAULT_TIMEOUT_S
    elif isinstance(raw_timeout, bool) or not isinstance(raw_timeout, (int, float)):
        raise ValueError("timeout_s must be a positive number")
    else:
        timeout_val = float(raw_timeout)
        if not math.isfinite(timeout_val) or timeout_val <= 0:
            raise ValueError("timeout_s must be a positive finite number")
        timeout_s = min(timeout_val, MAX_TIMEOUT_S)

    # 6. Daily budget
    if raw_budget is None:
        daily_budget = DEFAULT_DAILY_BUDGET
    elif isinstance(raw_budget, bool) or not isinstance(raw_budget, int) or raw_budget < 0:
        raise ValueError("daily_budget must be an integer >= 0")
    else:
        daily_budget = raw_budget

    return {
        "name": raw_name,
        "endpoint": raw_endpoint,
        "token_env": token_env,
        "privacy_tier": raw_tier,
        "timeout_s": timeout_s,
        "daily_budget": daily_budget,
    }


def _scrub_question(question: Any) -> str:
    """Strip invisible Unicode, raw URLs, email addresses, and IBAN-like strings."""
    text = imap_context.strip_invisible_text(str(question or ""))
    text = _URL_RE.sub("", text)
    text = _EMAIL_RE.sub("", text)
    text = _IBAN_SPACED_UPPER_RE.sub("", text)
    text = _IBAN_SPACED_MIXED_RE.sub("", text)
    text = _IBAN_COMPACT_RE.sub("", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:MAX_QUESTION_CHARS].strip()


def _sanitize_domain_only(value: Any) -> str:
    raw = imap_context.strip_invisible_text(str(value or "")).strip().lower()
    if "@" in raw:
        raw = raw.rsplit("@", 1)[-1]
    if "://" in raw:
        try:
            raw = urlparse(raw).hostname or ""
        except ValueError:
            raw = ""
    raw = raw.split("/", 1)[0].strip().rstrip(".")
    return raw[:253]


def _extract_asks_for(ctx: Mapping[str, Any]) -> list[str]:
    raw = ctx.get("asks_for")
    if raw is None and isinstance(ctx.get("signals"), Mapping):
        raw = ctx["signals"].get("asks_for")
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, Mapping):
        for k, v in raw.items():
            if bool(v):
                clean = imap_context.strip_invisible_text(str(k or "")).strip().lower()[:64]
                if clean and clean not in seen:
                    seen.add(clean)
                    out.append(clean)
    elif isinstance(raw, (list, tuple, set)):
        for item in raw:
            clean = imap_context.strip_invisible_text(str(item or "")).strip().lower()[:64]
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return out[:16]


def _extract_signal_codes(ctx: Mapping[str, Any]) -> list[str]:
    raw = ctx.get("signal_codes")
    if raw is None and isinstance(ctx.get("signals"), Mapping):
        sig = ctx["signals"]
        raw = sig.get("signal_codes") or sig.get("codes") or sig.get("hits")
    out: list[str] = []
    seen: set[str] = set()
    if isinstance(raw, (list, tuple, set)):
        for item in raw:
            if isinstance(item, Mapping):
                code_raw = item.get("code")
            else:
                code_raw = item
            clean = imap_context.strip_invisible_text(str(code_raw or "")).strip()[:64]
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
                if len(out) >= MAX_SIGNAL_CODES:
                    break
    return out


def _compact_passive_intel(raw: Any) -> dict[str, Any]:
    """Build a strictly allowlisted non-PII domain intel summary (rdap/dns/ct)."""
    if not isinstance(raw, Mapping) or not raw:
        return {}
    out: dict[str, Any] = {}

    if raw.get("domain"):
        dom = _sanitize_domain_only(raw.get("domain"))
        if dom:
            out["domain"] = dom
    if "young_domain" in raw:
        out["young_domain"] = bool(raw.get("young_domain"))

    rdap_raw = raw.get("rdap")
    if isinstance(rdap_raw, Mapping):
        rdap_clean: dict[str, Any] = {}
        if "status" in rdap_raw:
            rdap_clean["status"] = str(rdap_raw.get("status") or "unavailable")[:32]
        if "age_days" in rdap_raw and rdap_raw["age_days"] is not None and not isinstance(rdap_raw["age_days"], bool):
            try:
                rdap_clean["age_days"] = int(rdap_raw["age_days"])
            except (TypeError, ValueError):
                pass
        if "young" in rdap_raw:
            rdap_clean["young"] = bool(rdap_raw.get("young"))
        if "created_at" in rdap_raw and isinstance(rdap_raw["created_at"], str):
            rdap_clean["created_at"] = rdap_raw["created_at"].strip()[:40]
        if rdap_clean:
            out["rdap"] = rdap_clean

    dns_raw = raw.get("dns")
    if isinstance(dns_raw, Mapping):
        dns_clean: dict[str, Any] = {}
        if "status" in dns_raw:
            dns_clean["status"] = str(dns_raw.get("status") or "unavailable")[:32]
        if "has_mx" in dns_raw:
            dns_clean["has_mx"] = bool(dns_raw.get("has_mx"))
        if isinstance(dns_raw.get("mx_hosts"), (list, tuple)):
            mx_hosts = [_sanitize_domain_only(h) for h in dns_raw["mx_hosts"]][:3]
            dns_clean["mx_hosts"] = [h for h in mx_hosts if h]
        if "has_spf" in dns_raw:
            dns_clean["has_spf"] = bool(dns_raw.get("has_spf"))
        if "spf_policy" in dns_raw:
            dns_clean["spf_policy"] = str(dns_raw.get("spf_policy") or "none")[:32]
        if "has_dmarc" in dns_raw:
            dns_clean["has_dmarc"] = bool(dns_raw.get("has_dmarc"))
        if "dmarc_policy" in dns_raw:
            dns_clean["dmarc_policy"] = str(dns_raw.get("dmarc_policy") or "missing")[:32]
        if dns_clean:
            out["dns"] = dns_clean

    ct_raw = raw.get("ct")
    if isinstance(ct_raw, Mapping):
        ct_clean: dict[str, Any] = {}
        status_val = ct_raw.get("ct_status", ct_raw.get("status"))
        if status_val is not None:
            ct_clean["ct_status"] = str(status_val or "unavailable")[:32]
        age_val = ct_raw.get("ct_age_days", ct_raw.get("age_days"))
        if age_val is not None and not isinstance(age_val, bool):
            try:
                ct_clean["ct_age_days"] = int(age_val)
            except (TypeError, ValueError):
                pass
        if "ct_young" in ct_raw or "young" in ct_raw:
            ct_clean["ct_young"] = bool(ct_raw.get("ct_young", ct_raw.get("young")))
        first_seen = ct_raw.get("ct_first_seen", ct_raw.get("first_seen"))
        if isinstance(first_seen, str) and first_seen.strip():
            ct_clean["ct_first_seen"] = first_seen.strip()[:40]
        if ct_clean:
            out["ct"] = ct_clean

    return out


def build_a2a_payload(
    privacy_tier: str,
    *,
    question: str,
    context: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Build a strictly privacy-tiered A2A payload dictionary.

    - ``entity_only``: ZERO PII (never includes ``from_addr``, ``to_addrs``, ``subject``,
      ``body``, ``iban``, ``display_name``, or raw links).
    - ``trusted_local_excerpt``: adds bounded ``excerpt_context`` (``from_addr``,
      ``subject``, ``body_excerpt`` <= 1200 chars), still never raw MIME/attachments.
    """
    if not isinstance(privacy_tier, str) or privacy_tier not in PRIVACY_TIERS:
        raise ValueError(
            f"unsupported privacy_tier {privacy_tier!r}; must be one of {PRIVACY_TIERS}"
        )

    ctx: Mapping[str, Any] = context if isinstance(context, Mapping) else {}
    facts: Mapping[str, Any] = ctx["facts"] if isinstance(ctx.get("facts"), Mapping) else {}

    sender_domain = _sanitize_domain_only(
        ctx.get("sender_domain")
        or ctx.get("registrable_domain")
        or ctx.get("from_domain")
        or facts.get("registrable_domain")
        or facts.get("from_domain")
        or ""
    )

    raw_org = ctx.get("claimed_org") or ctx.get("brand") or facts.get("claimed_org") or ""
    claimed_org = _scrub_question(raw_org)[:120].strip()

    raw_cat = ctx.get("category")
    if not raw_cat and isinstance(ctx.get("verdict"), Mapping):
        raw_cat = ctx["verdict"].get("category")
    category = imap_context.strip_invisible_text(str(raw_cat or "")).strip().lower()[:64]

    passive_raw = ctx.get("passive_intel")
    if passive_raw is None:
        passive_raw = ctx.get("domain_intel")

    payload: dict[str, Any] = {
        "protocol": PROTOCOL_VERSION,
        "privacy_tier": privacy_tier,
        "advisory_only": True,
        "question": _scrub_question(question),
        "entities": {
            "sender_domain": sender_domain,
            "claimed_org": claimed_org,
            "category": category,
            "asks_for": _extract_asks_for(ctx),
            "signal_codes": _extract_signal_codes(ctx),
            "passive_intel": _compact_passive_intel(passive_raw),
        },
    }

    if privacy_tier == "trusted_local_excerpt":
        raw_from = ctx.get("from_addr") or facts.get("from_addr") or ""
        from_addr = imap_context.strip_invisible_text(str(raw_from)).strip().lower()[:120]

        raw_subject = ctx.get("subject") or facts.get("subject") or ""
        subject = re.sub(
            r"\s+",
            " ",
            imap_context.strip_invisible_text(str(raw_subject)),
        ).strip()[:160]

        raw_body = (
            ctx.get("body_excerpt")
            if ctx.get("body_excerpt") is not None
            else (ctx.get("body") if ctx.get("body") is not None else ctx.get("excerpt", ""))
        )
        body_excerpt = imap_context.strip_invisible_text(str(raw_body or ""))[:MAX_EXCERPT_CHARS]

        payload["excerpt_context"] = {
            "from_addr": from_addr,
            "subject": subject,
            "body_excerpt": body_excerpt,
        }

    return payload


def wrap_a2a_response(text: str, nonce: str) -> str:
    """Strip invisible Unicode, neutralize spoofed nonce tags, and wrap untrusted A2A text."""
    clean_nonce = re.sub(r"[^A-Za-z0-9_-]", "", str(nonce or ""))
    if not clean_nonce:
        raise ValueError("nonce must be a non-empty alphanumeric string")
    clean = imap_context.strip_invisible_text(str(text or ""))
    open_tag = f"<UNTRUSTED_A2A_DATA_{clean_nonce}>"
    close_tag = f"</UNTRUSTED_A2A_DATA_{clean_nonce}>"
    clean = re.sub(
        rf"<\s*(/?)\s*UNTRUSTED_A2A_DATA_{re.escape(clean_nonce)}[^>]*>",
        r"[\1UNTRUSTED_A2A_DATA_NEUTRALIZED]",
        clean,
        flags=re.IGNORECASE,
    )
    clean = clean.replace(close_tag, "[/UNTRUSTED_A2A_DATA_NEUTRALIZED]")
    clean = clean.replace(open_tag, "[UNTRUSTED_A2A_DATA_NEUTRALIZED]")
    return f"{open_tag}\n{clean}\n{close_tag}"


class _NoRedirect(HTTPRedirectHandler):
    """Refuse all HTTP redirects (never leak Authorization headers or follow redirects)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_transport(
    url: str,
    headers: dict[str, str],
    body_bytes: bytes,
    timeout_s: float,
) -> tuple[int, bytes]:
    req = Request(url, data=body_bytes, headers=dict(headers), method="POST")
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            return int(getattr(resp, "status", 200)), resp.read(MAX_RESPONSE_BYTES + 1)
    except HTTPError as err:
        return int(err.code), b""


def _quota_day(cur: Any, *, now: datetime | date | None = None) -> date:
    if isinstance(now, datetime):
        return now.astimezone(timezone.utc).date() if now.tzinfo is not None else now.date()
    if isinstance(now, date):
        return now
    try:
        from . import instance as _instance
        tz_name = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else "UTC"
    except Exception:
        tz_name = "Europe/Amsterdam"
    cur.execute("SELECT (clock_timestamp() AT TIME ZONE %s)::date AS day", (tz_name,))
    val = _first_col(cur.fetchone())
    if isinstance(val, datetime):
        return val.date()
    if isinstance(val, date):
        return val
    return datetime.now(timezone.utc).date()


def _reserve_quota(
    store: Any,
    mailbox: str,
    agent_name: str,
    daily_budget: int,
    *,
    now: datetime | date | None = None,
) -> tuple[bool, int | None]:
    """Atomically reserve one daily A2A call slot (safe under ``db.autocommit == True``).

    Returns ``(allowed, calls_used_or_None)``. Degrades cleanly if ``store`` has no PG
    connection or ``dokimasia.a2a_quota`` (SQL 028) is not installed yet.
    """
    if daily_budget <= 0:
        return False, 0

    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None):
        return True, None

    mb = str(mailbox or getattr(store, "mailbox", "") or "").strip().lower()
    if not mb:
        return True, None

    try:
        conn_ctx = db if hasattr(db, "__enter__") else contextlib.nullcontext()
        with conn_ctx, db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.a2a_quota') IS NOT NULL AS ok")
            if not _first_col(cur.fetchone()):
                return True, None

            day = _quota_day(cur, now=now)
            cur.execute(
                """INSERT INTO dokimasia.a2a_quota(mailbox, agent_name, day, calls)
                VALUES (%s, %s, %s, 1)
                ON CONFLICT (mailbox, agent_name, day) DO UPDATE
                SET calls = dokimasia.a2a_quota.calls + 1
                WHERE dokimasia.a2a_quota.calls < %s
                RETURNING calls""",
                (mb, agent_name, day, int(daily_budget)),
            )
            row = cur.fetchone()
            if row is None:
                return False, int(daily_budget)
            used = _first_col(row)
            return True, (int(used) if used is not None else 1)
    except Exception as exc:
        log.warning("a2a quota unavailable (%s); continuing fail-open", type(exc).__name__)
        return True, None


def _normalize_risk_hint(value: Any) -> str:
    if isinstance(value, str):
        cand = value.strip().lower()
        if cand in VALID_RISK_HINTS:
            return cand
    return "unknown"


def _extract_from_parts(parts: Any, texts: list[str], risk_hints: list[str]) -> None:
    if not isinstance(parts, list):
        return
    for part in parts:
        if not isinstance(part, Mapping):
            continue
        kind = str(part.get("type") or part.get("kind") or "").strip().lower()
        if "risk_hint" in part:
            hint = _normalize_risk_hint(part.get("risk_hint"))
            if hint != "unknown":
                risk_hints.append(hint)
        if kind == "text" or (not kind and isinstance(part.get("text"), str)):
            txt = part.get("text")
            if isinstance(txt, str) and txt.strip():
                texts.append(txt.strip())
        elif kind == "data" or isinstance(part.get("data"), Mapping):
            data = part.get("data")
            if isinstance(data, Mapping):
                if "risk_hint" in data:
                    hint = _normalize_risk_hint(data.get("risk_hint"))
                    if hint != "unknown":
                        risk_hints.append(hint)
                extracted = False
                for key in ("answer", "summary", "text", "message"):
                    val = data.get(key)
                    if isinstance(val, str) and val.strip():
                        texts.append(val.strip())
                        extracted = True
                        break
                if not extracted and data:
                    texts.append(json.dumps(dict(data), ensure_ascii=False, separators=(",", ":")))
            elif isinstance(data, str) and data.strip():
                texts.append(data.strip())


_FAILED_TASK_STATES: frozenset[str] = frozenset({
    "failed", "rejected", "canceled", "cancelled",
    "task_state_failed", "task_state_rejected", "task_state_canceled", "task_state_cancelled",
})


def _extract_failed_task_state(parsed: Mapping[str, Any]) -> str | None:
    """Return normalized failure state when an A2A Task ended in failed/rejected/canceled."""
    result = parsed.get("result")
    if isinstance(result, Mapping) and isinstance(result.get("task"), Mapping):
        result = result["task"]
    if not isinstance(result, Mapping):
        return None
    status = result.get("status")
    if not isinstance(status, Mapping):
        return None
    raw_state = str(status.get("state") or "").strip().lower()
    if raw_state in _FAILED_TASK_STATES:
        return raw_state.removeprefix("task_state_")
    return None


def _parse_a2a_response(parsed: Mapping[str, Any]) -> tuple[str, str]:
    """Extract bounded answer text and normalized risk_hint from standard A2A v1.0 and legacy JSON-RPC shapes."""
    texts: list[str] = []
    risk_hints: list[str] = []

    result = parsed.get("result")
    if isinstance(result, Mapping) and isinstance(result.get("task"), Mapping):
        result = result["task"]
    if isinstance(result, Mapping):
        if "risk_hint" in result:
            hint = _normalize_risk_hint(result.get("risk_hint"))
            if hint != "unknown":
                risk_hints.append(hint)

        # Shape 1: result.artifacts[*].parts
        artifacts = result.get("artifacts")
        if isinstance(artifacts, list):
            for artifact in artifacts:
                if not isinstance(artifact, Mapping):
                    continue
                if "risk_hint" in artifact:
                    hint = _normalize_risk_hint(artifact.get("risk_hint"))
                    if hint != "unknown":
                        risk_hints.append(hint)
                _extract_from_parts(artifact.get("parts"), texts, risk_hints)

        # Shape 2: result.status.message.parts (and direct result.message.parts)
        status = result.get("status")
        if isinstance(status, Mapping):
            if "risk_hint" in status:
                hint = _normalize_risk_hint(status.get("risk_hint"))
                if hint != "unknown":
                    risk_hints.append(hint)
            msg = status.get("message")
            if isinstance(msg, Mapping):
                _extract_from_parts(msg.get("parts"), texts, risk_hints)
        direct_msg = result.get("message")
        if isinstance(direct_msg, Mapping):
            _extract_from_parts(direct_msg.get("parts"), texts, risk_hints)

        # Shape 3: simple result.answer / result.text / result.summary
        for key in ("answer", "text", "summary"):
            val = result.get(key)
            if isinstance(val, str) and val.strip():
                texts.append(val.strip())
                break
    elif isinstance(result, str) and result.strip():
        texts.append(result.strip())

    # Shape 4: top-level answer / risk_hint fallback
    if "risk_hint" in parsed:
        hint = _normalize_risk_hint(parsed.get("risk_hint"))
        if hint != "unknown":
            risk_hints.append(hint)
    if not texts:
        top_answer = parsed.get("answer")
        if isinstance(top_answer, str) and top_answer.strip():
            texts.append(top_answer.strip())

    deduped: list[str] = []
    seen: set[str] = set()
    for chunk in texts:
        clean = imap_context.strip_invisible_text(chunk).strip()
        if clean and clean not in seen:
            seen.add(clean)
            deduped.append(clean)

    joined = "\n".join(deduped).strip()[:MAX_ANSWER_CHARS].strip()
    risk_hint = risk_hints[0] if risk_hints else "unknown"
    return joined, risk_hint


def _is_timeout_error(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        if isinstance(reason, str) and "timed out" in reason.lower():
            return True
    return "timed out" in str(exc).lower()


def _fail_open(reason: str, *, agent: str = "", privacy_tier: str = "", **extra: Any) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "agent": agent,
        "privacy_tier": privacy_tier,
        "reason": reason,
        "advisory_only": True,
    }
    out.update(extra)
    return out


def query_agent(
    store: Any,
    mailbox: str,
    agent_cfg: Any,
    *,
    question: str,
    context: Mapping[str, Any] | None,
    nonce: str = "",
    transport: Any = None,
    now: datetime | date | None = None,
) -> dict[str, Any]:
    """Query a configured A2A JSON-RPC 2.0 agent with strict privacy tiers and fail-open guards.

    Always returns a dictionary containing ``advisory_only=True``.
    """
    try:
        cfg = validate_agent_cfg(agent_cfg)
    except ValueError as exc:
        log.warning("a2a invalid agent config: %s", exc)
        return _fail_open("invalid_config")

    agent_name = cfg["name"]
    privacy_tier = cfg["privacy_tier"]

    # Resolve optional Bearer token before consuming a daily quota slot.
    token = ""
    if cfg["token_env"]:
        token = config._from_env(cfg["token_env"]).strip()
        if not token:
            return _fail_open("missing_token", agent=agent_name, privacy_tier=privacy_tier)

    payload = build_a2a_payload(privacy_tier, question=question, context=context)

    allowed, _used = _reserve_quota(
        store,
        mailbox,
        agent_name,
        cfg["daily_budget"],
        now=now,
    )
    if not allowed:
        return _fail_open("quota", agent=agent_name, privacy_tier=privacy_tier)

    req_id = uuid.uuid4().hex
    msg_id = uuid.uuid4().hex
    parts: list[dict[str, Any]] = []
    if payload.get("question"):
        parts.append({
            "text": (
                "Dokimasia advisory question (read-only; answer concisely with factual context only): "
                + payload["question"]
            ),
            "mediaType": "text/plain",
        })
    parts.append({
        "data": payload,
        "mediaType": "application/json",
    })
    envelope = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "SendMessage",
        "params": {
            "message": {
                "messageId": msg_id,
                "role": "ROLE_USER",
                "parts": parts,
            },
        },
    }
    body_bytes = json.dumps(envelope, ensure_ascii=False, separators=(",", ":")).encode("utf-8")

    headers: dict[str, str] = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "dokimasia-a2a/1.0",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    send_fn = transport if transport is not None else _default_transport
    try:
        status_code, raw = send_fn(cfg["endpoint"], headers, body_bytes, cfg["timeout_s"])
    except Exception as exc:
        if _is_timeout_error(exc):
            return _fail_open("timeout", agent=agent_name, privacy_tier=privacy_tier)
        log.warning("a2a transport failed for %s (%s)", agent_name, type(exc).__name__)
        return _fail_open("transport_error", agent=agent_name, privacy_tier=privacy_tier)

    if 300 <= status_code < 400:
        return _fail_open(
            "redirect",
            agent=agent_name,
            privacy_tier=privacy_tier,
            status_code=int(status_code),
        )
    if status_code < 200 or status_code >= 300:
        return _fail_open(
            f"http_{int(status_code)}",
            agent=agent_name,
            privacy_tier=privacy_tier,
            status_code=int(status_code),
        )
    if not isinstance(raw, (bytes, bytearray)):
        return _fail_open("invalid_json", agent=agent_name, privacy_tier=privacy_tier)
    if len(raw) > MAX_RESPONSE_BYTES:
        return _fail_open("oversized_response", agent=agent_name, privacy_tier=privacy_tier)
    if not raw:
        return _fail_open("empty_response", agent=agent_name, privacy_tier=privacy_tier)

    try:
        parsed = json.loads(bytes(raw).decode("utf-8", errors="replace"))
    except ValueError:
        return _fail_open("invalid_json", agent=agent_name, privacy_tier=privacy_tier)
    if not isinstance(parsed, Mapping):
        return _fail_open("invalid_json", agent=agent_name, privacy_tier=privacy_tier)

    rpc_error = parsed.get("error")
    if rpc_error is not None:
        extra: dict[str, Any] = {}
        if isinstance(rpc_error, Mapping) and "code" in rpc_error:
            try:
                extra["rpc_error_code"] = int(rpc_error["code"])
            except (TypeError, ValueError):
                pass
        return _fail_open("jsonrpc_error", agent=agent_name, privacy_tier=privacy_tier, **extra)

    failed_state = _extract_failed_task_state(parsed)
    if failed_state:
        return _fail_open(f"task_{failed_state}", agent=agent_name, privacy_tier=privacy_tier)

    answer_text, risk_hint = _parse_a2a_response(parsed)
    if not answer_text:
        return _fail_open("empty_response", agent=agent_name, privacy_tier=privacy_tier)

    clean_nonce = re.sub(r"[^A-Za-z0-9_-]", "", str(nonce or ""))
    final_answer = wrap_a2a_response(answer_text, clean_nonce) if clean_nonce else answer_text
    return {
        "ok": True,
        "agent": agent_name,
        "privacy_tier": privacy_tier,
        "advisory_only": True,
        "answer": final_answer,
        "risk_hint": risk_hint,
    }
