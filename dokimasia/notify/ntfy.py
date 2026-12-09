"""ntfy notification backend (self-hosted ntfy or ntfy.sh), pure stdlib."""
from __future__ import annotations

import base64
from collections.abc import Mapping
import json
import re

from .base import (
    Notifier,
    NotifyConfigError,
    NotifyError,
    NotifyRoutingError,
    canonical_http_url,
    destination_fingerprint,
    deterministic_txn_id,
    enforce_operator_guard,
    http_post,
    parse_timeout,
    resolve_secret,
    sanitize_header_value,
    validate_http_url,
)

DEFAULT_SERVER = "https://ntfy.sh"
_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")
_PRIORITIES = frozenset({"min", "low", "default", "high", "urgent", "1", "2", "3", "4", "5"})
_ALLOWED_KEYS = frozenset(
    {"server", "token_env", "user_env", "password_env", "title", "priority", "timeout", "recipients"}
)
_ALLOWED_RECIPIENT_KEYS = frozenset({"topic_env", "topic"})


class NtfyNotifier(Notifier):
    """Lightweight HTTP POST notifier for self-hosted ntfy or ntfy.sh."""

    backend = "ntfy"

    def _cfg(self, environ=None) -> Mapping[str, object]:
        raw = self._instance(environ=environ).notifications.ntfy
        if not isinstance(raw, Mapping):
            raise NotifyConfigError("[notifications.ntfy] must be a TOML table")
        unknown = sorted(k for k in raw if k not in _ALLOWED_KEYS)
        if unknown:
            raise NotifyConfigError(f"unknown key(s) in [notifications.ntfy]: {', '.join(unknown)}")
        return raw

    def _configured_recipients(self, *, environ=None) -> tuple[str, ...]:
        recips = self._cfg(environ=environ).get("recipients")
        if not isinstance(recips, Mapping):
            return ()
        return tuple(sorted(str(k).strip().lower() for k in recips))

    def _target_url(self, recipient: str, *, environ=None) -> str:
        cfg = self._cfg(environ=environ)
        server = validate_http_url(cfg.get("server", DEFAULT_SERVER), "notifications.ntfy.server").rstrip("/")
        recips = cfg.get("recipients")
        if not isinstance(recips, Mapping):
            raise NotifyConfigError("notifications.ntfy.recipients must be configured")
        key = str(recipient or "").strip().lower()
        entry = recips.get(key)
        if not isinstance(entry, Mapping):
            raise NotifyConfigError(f"no ntfy recipient configured for {key!r}")
        unknown = sorted(k for k in entry if k not in _ALLOWED_RECIPIENT_KEYS)
        if unknown:
            raise NotifyConfigError(
                f"unknown key(s) in [notifications.ntfy.recipients.{key}]: {', '.join(unknown)}"
            )
        topic = ""
        if "topic_env" in entry and entry["topic_env"] != "":
            topic_env = entry["topic_env"]
            if not isinstance(topic_env, str):
                raise NotifyConfigError(f"notifications.ntfy.recipients.{key}.topic_env must be a string")
            topic = resolve_secret(topic_env, inst=self._inst, environ=environ)
            if not topic:
                raise NotifyConfigError(f"ntfy topic env var {topic_env!r} is unset for {key!r}")
        elif "topic" in entry and entry["topic"] != "":
            raw_topic = entry["topic"]
            if not isinstance(raw_topic, str):
                raise NotifyConfigError(f"notifications.ntfy.recipients.{key}.topic must be a string")
            topic = raw_topic.strip()
        if not _TOPIC_RE.fullmatch(topic):
            raise NotifyConfigError(f"missing or invalid ntfy topic for {key!r}")
        return f"{server}/{topic}"

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        return destination_fingerprint("ntfy", canonical_http_url(self._target_url(recipient, environ=environ)))

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")

    def _auth_header(self, cfg: Mapping[str, object], *, environ=None) -> str:
        token_env = cfg.get("token_env", "")
        if token_env:
            if not isinstance(token_env, str):
                raise NotifyConfigError("notifications.ntfy.token_env must be a string")
            token = resolve_secret(token_env, inst=self._inst, environ=environ)
            if not token:
                raise NotifyConfigError(f"ntfy token env var {token_env!r} is unset")
            return "Bearer " + sanitize_header_value(token, "ntfy token")
        user_env = cfg.get("user_env", "")
        pw_env = cfg.get("password_env", "")
        if user_env or pw_env:
            if not (isinstance(user_env, str) and isinstance(pw_env, str) and user_env and pw_env):
                raise NotifyConfigError("notifications.ntfy requires both user_env and password_env")
            user = resolve_secret(user_env, inst=self._inst, environ=environ)
            pw = resolve_secret(pw_env, inst=self._inst, environ=environ)
            if not user or not pw:
                raise NotifyConfigError("ntfy basic auth credentials are unset")
            encoded = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            return f"Basic {encoded}"
        return ""

    _SEVERITY_PRIORITY = {
        "urgent": "urgent",
        "suspicious": "high",
        "review": "default",
        "info": "low",
    }
    _SEVERITY_TAGS = {
        "urgent": "rotating_light,shield",
        "suspicious": "warning,shield",
        "review": "shield",
        "info": "envelope",
    }

    def send_to_destination(
        self,
        recipient: str,
        destination: str,
        text: str,
        *,
        txn_key: str | None = None,
        operator_only: bool = False,
        metadata=None,
        test: bool = False,
        synthetic: bool = False,
        message_kind: str | None = None,
        severity: str | None = None,
        click_url: str | None = None,
        receipt_hook=None,
        environ=None,
    ) -> str:
        enforce_operator_guard(
            recipient,
            text,
            operator_only=operator_only,
            metadata=metadata,
            test=test,
            synthetic=synthetic,
            message_kind=message_kind,
            inst=self._inst,
            environ=environ,
        )
        url = self._target_url(recipient, environ=environ)
        if destination_fingerprint("ntfy", canonical_http_url(url)) != destination:
            raise NotifyRoutingError("decision destination changed")
        cfg = self._cfg(environ=environ)
        title = sanitize_header_value(cfg.get("title", "Dokimasia"), "notifications.ntfy.title")
        sev_key = str(severity or "").strip().lower()
        priority = self._SEVERITY_PRIORITY.get(sev_key) or str(cfg.get("priority", "default")).strip().lower()
        if priority not in _PRIORITIES:
            raise NotifyConfigError(f"invalid notifications.ntfy.priority: {priority!r}")
        timeout = parse_timeout(cfg.get("timeout"), "notifications.ntfy.timeout")
        tid = deterministic_txn_id(destination, text, txn_key=txn_key)
        headers = {
            "Content-Type": "text/plain; charset=utf-8",
            "Title": title,
            "Priority": priority,
            "Idempotency-Key": tid,
            "X-Dokimasia-Txn-Key": tid,
        }
        if sev_key in self._SEVERITY_TAGS:
            headers["Tags"] = self._SEVERITY_TAGS[sev_key]
        if click_url:
            clean_click = validate_http_url(click_url, "notifications.ntfy.click_url")
            headers["Click"] = sanitize_header_value(clean_click, "notifications.ntfy.click_url")
        auth = self._auth_header(cfg, environ=environ)
        if auth:
            headers["Authorization"] = auth
        status, raw = http_post(url, body=text.encode("utf-8"), headers=headers, timeout=timeout)
        if receipt_hook is not None:
            receipt_hook({"http_status": status})
        if not (200 <= status < 300):
            raise NotifyError(f"ntfy returned HTTP {status}")
        event_id = ""
        try:
            parsed = json.loads(raw.decode("utf-8"))
            if isinstance(parsed, dict) and parsed.get("id"):
                event_id = str(parsed["id"])
        except (ValueError, UnicodeError):
            pass
        return f"ntfy:{event_id or tid}"
