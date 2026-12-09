"""Generic JSON webhook notification backend (Home Assistant, Discord, Slack, Gotify, Apprise)."""
from __future__ import annotations

from collections.abc import Mapping
import json
import time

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
    sanitize_header_name,
    sanitize_header_value,
    validate_http_url,
)

SUPPORTED_FORMATS = ("dokimasia", "discord", "slack", "gotify")
_ALLOWED_KEYS = frozenset(
    {"timeout", "header_name", "header_prefix", "token_env", "payload_format", "recipients"}
)
_ALLOWED_RECIPIENT_KEYS = frozenset({"url_env", "url"})


class WebhookNotifier(Notifier):
    """Generic JSON HTTP POST webhook notifier with non-secret destination fingerprinting."""

    backend = "webhook"

    def _cfg(self, environ=None) -> Mapping[str, object]:
        raw = self._instance(environ=environ).notifications.webhook
        if not isinstance(raw, Mapping):
            raise NotifyConfigError("[notifications.webhook] must be a TOML table")
        unknown = sorted(k for k in raw if k not in _ALLOWED_KEYS)
        if unknown:
            raise NotifyConfigError(f"unknown key(s) in [notifications.webhook]: {', '.join(unknown)}")
        return raw

    def _configured_recipients(self, *, environ=None) -> tuple[str, ...]:
        recips = self._cfg(environ=environ).get("recipients")
        if not isinstance(recips, Mapping):
            return ()
        return tuple(sorted(str(k).strip().lower() for k in recips))

    def _target_url(self, recipient: str, *, environ=None) -> str:
        cfg = self._cfg(environ=environ)
        recips = cfg.get("recipients")
        if not isinstance(recips, Mapping):
            raise NotifyConfigError("notifications.webhook.recipients must be configured")
        key = str(recipient or "").strip().lower()
        entry = recips.get(key)
        if not isinstance(entry, Mapping):
            raise NotifyConfigError(f"no webhook recipient configured for {key!r}")
        unknown = sorted(k for k in entry if k not in _ALLOWED_RECIPIENT_KEYS)
        if unknown:
            raise NotifyConfigError(
                f"unknown key(s) in [notifications.webhook.recipients.{key}]: {', '.join(unknown)}"
            )
        url = ""
        if "url_env" in entry and entry["url_env"] != "":
            url_env = entry["url_env"]
            if not isinstance(url_env, str):
                raise NotifyConfigError(f"notifications.webhook.recipients.{key}.url_env must be a string")
            url = resolve_secret(url_env, inst=self._inst, environ=environ)
            if not url:
                raise NotifyConfigError(f"webhook URL env var {url_env!r} is unset for {key!r}")
        elif "url" in entry and entry["url"] != "":
            raw_url = entry["url"]
            if not isinstance(raw_url, str):
                raise NotifyConfigError(f"notifications.webhook.recipients.{key}.url must be a string")
            url = raw_url
        if not url:
            raise NotifyConfigError(f"webhook URL is unset for {key!r}")
        return validate_http_url(url, f"notifications.webhook.recipients.{key}")

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        # Never persist raw webhook URLs (Discord/Slack URLs embed secret tokens).
        return destination_fingerprint("webhook", canonical_http_url(self._target_url(recipient, environ=environ)))

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")

    @staticmethod
    def _build_payload(
        fmt: str,
        recipient: str,
        text: str,
        tid: str,
        *,
        severity: str | None = None,
        click_url: str | None = None,
    ) -> bytes:
        sev_key = str(severity or "").strip().lower()
        if fmt == "dokimasia":
            body: dict = {
                "source": "dokimasia",
                "recipient": recipient,
                "text": text,
                "idempotency_key": tid,
                "timestamp": int(time.time()),
            }
            if sev_key:
                body["severity"] = sev_key
            if click_url:
                body["url"] = validate_http_url(click_url, "notifications.webhook.click_url")
        elif fmt == "discord":
            body = {"content": text[:2000]}
        elif fmt == "slack":
            body = {"text": text}
        elif fmt == "gotify":
            prio = {"urgent": 9, "suspicious": 7, "review": 5, "info": 2}.get(sev_key, 5)
            body = {"title": "Dokimasia", "message": text, "priority": prio}
            if click_url:
                body["extras"] = {
                    "client::notification": {
                        "click": {"url": validate_http_url(click_url, "notifications.webhook.click_url")}
                    }
                }
        else:
            raise NotifyConfigError(
                f"unsupported notifications.webhook.payload_format {fmt!r}; expected {SUPPORTED_FORMATS}"
            )
        return json.dumps(body, ensure_ascii=False).encode("utf-8")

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
        if destination_fingerprint("webhook", canonical_http_url(url)) != destination:
            raise NotifyRoutingError("decision destination changed")
        cfg = self._cfg(environ=environ)
        fmt = str(cfg.get("payload_format", "dokimasia")).strip().lower()
        timeout = parse_timeout(cfg.get("timeout"), "notifications.webhook.timeout")
        tid = deterministic_txn_id(destination, text, txn_key=txn_key)
        payload = self._build_payload(
            fmt,
            str(recipient).strip().lower(),
            text,
            tid,
            severity=severity,
            click_url=click_url,
        )
        headers = {
            "Content-Type": "application/json; charset=utf-8",
            "Idempotency-Key": tid,
            "X-Dokimasia-Txn-Key": tid,
        }
        token_env = cfg.get("token_env", "")
        if token_env:
            if not isinstance(token_env, str):
                raise NotifyConfigError("notifications.webhook.token_env must be a string")
            token = resolve_secret(token_env, inst=self._inst, environ=environ)
            if not token:
                raise NotifyConfigError(f"webhook token env var {token_env!r} is unset")
            header_name = sanitize_header_name(
                cfg.get("header_name", "Authorization"), "notifications.webhook.header_name"
            )
            header_prefix = sanitize_header_value(
                cfg.get("header_prefix", "Bearer "), "notifications.webhook.header_prefix"
            )
            headers[header_name] = header_prefix + sanitize_header_value(token, "webhook token")
        status, _raw = http_post(url, body=payload, headers=headers, timeout=timeout)
        if receipt_hook is not None:
            receipt_hook({"http_status": status})
        if not (200 <= status < 300):
            raise NotifyError(f"webhook returned HTTP {status}")
        return f"webhook:{tid}"
