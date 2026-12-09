"""Telegram Bot API notification backend, pure stdlib."""
from __future__ import annotations

from collections.abc import Mapping
import json
import re

from .base import (
    Notifier,
    NotifyConfigError,
    NotifyError,
    NotifyRoutingError,
    enforce_operator_guard,
    http_post,
    parse_timeout,
    resolve_secret,
    validate_http_url,
)

DEFAULT_API_BASE = "https://api.telegram.org"
DEFAULT_TOKEN_ENV = "DOKIMASIA_TELEGRAM_BOT_TOKEN"
_CHAT_ID_RE = re.compile(r"^-?[0-9]{1,32}$")
_BOT_TOKEN_RE = re.compile(r"^[0-9]{5,20}:[A-Za-z0-9_-]{20,128}$")
_ALLOWED_KEYS = frozenset(
    {"api_base", "bot_token_env", "disable_web_page_preview", "timeout", "recipients"}
)
_ALLOWED_RECIPIENT_KEYS = frozenset({"chat_id_env", "chat_id"})


class TelegramNotifier(Notifier):
    """Telegram Bot API notifier with web-page preview disabled by default."""

    backend = "telegram"

    def _cfg(self, environ=None) -> Mapping[str, object]:
        raw = self._instance(environ=environ).notifications.telegram
        if not isinstance(raw, Mapping):
            raise NotifyConfigError("[notifications.telegram] must be a TOML table")
        unknown = sorted(k for k in raw if k not in _ALLOWED_KEYS)
        if unknown:
            raise NotifyConfigError(f"unknown key(s) in [notifications.telegram]: {', '.join(unknown)}")
        return raw

    def _configured_recipients(self, *, environ=None) -> tuple[str, ...]:
        recips = self._cfg(environ=environ).get("recipients")
        if not isinstance(recips, Mapping):
            return ()
        return tuple(sorted(str(k).strip().lower() for k in recips))

    def _chat_id(self, recipient: str, *, environ=None) -> str:
        cfg = self._cfg(environ=environ)
        recips = cfg.get("recipients")
        if not isinstance(recips, Mapping):
            raise NotifyConfigError("notifications.telegram.recipients must be configured")
        key = str(recipient or "").strip().lower()
        entry = recips.get(key)
        if not isinstance(entry, Mapping):
            raise NotifyConfigError(f"no Telegram recipient configured for {key!r}")
        unknown = sorted(k for k in entry if k not in _ALLOWED_RECIPIENT_KEYS)
        if unknown:
            raise NotifyConfigError(
                f"unknown key(s) in [notifications.telegram.recipients.{key}]: {', '.join(unknown)}"
            )
        chat_id = ""
        if "chat_id_env" in entry and entry["chat_id_env"] != "":
            chat_id_env = entry["chat_id_env"]
            if not isinstance(chat_id_env, str):
                raise NotifyConfigError(f"notifications.telegram.recipients.{key}.chat_id_env must be a string")
            chat_id = resolve_secret(chat_id_env, inst=self._inst, environ=environ)
            if not chat_id:
                raise NotifyConfigError(f"Telegram chat_id env var {chat_id_env!r} is unset for {key!r}")
        elif "chat_id" in entry and entry["chat_id"] != "":
            raw_id = entry["chat_id"]
            if isinstance(raw_id, bool) or not isinstance(raw_id, (int, str)):
                raise NotifyConfigError(f"notifications.telegram.recipients.{key}.chat_id must be a string or int")
            chat_id = str(raw_id).strip()
        if not _CHAT_ID_RE.fullmatch(chat_id):
            raise NotifyConfigError(f"missing or invalid Telegram chat_id for {key!r}")
        return str(int(chat_id))

    def _bot_token(self, cfg: Mapping[str, object], *, environ=None) -> str:
        token_env = cfg.get("bot_token_env", DEFAULT_TOKEN_ENV)
        if not isinstance(token_env, str) or not token_env.strip():
            raise NotifyConfigError("notifications.telegram.bot_token_env must be a non-empty string")
        token = resolve_secret(token_env.strip(), inst=self._inst, environ=environ)
        if not _BOT_TOKEN_RE.fullmatch(token):
            raise NotifyConfigError(f"missing or invalid Telegram bot token in {token_env!r}")
        return token

    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        return f"telegram:{self._chat_id(recipient, environ=environ)}"

    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        if self.resolve_destination(recipient, environ=environ) != destination:
            raise NotifyRoutingError("decision destination changed")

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
        chat_id = self._chat_id(recipient, environ=environ)
        if f"telegram:{chat_id}" != destination:
            raise NotifyRoutingError("decision destination changed")
        cfg = self._cfg(environ=environ)
        api_base = validate_http_url(
            cfg.get("api_base", DEFAULT_API_BASE), "notifications.telegram.api_base"
        ).rstrip("/")
        token = self._bot_token(cfg, environ=environ)
        disable_preview = cfg.get("disable_web_page_preview", True)
        if not isinstance(disable_preview, bool):
            raise NotifyConfigError("notifications.telegram.disable_web_page_preview must be a boolean")
        timeout = parse_timeout(cfg.get("timeout"), "notifications.telegram.timeout")
        payload = json.dumps(
            {
                "chat_id": chat_id,
                "text": text[:4096],
                "disable_web_page_preview": disable_preview,
            },
            ensure_ascii=False,
        ).encode("utf-8")
        # Bot token stays strictly inside the local request URL and is never logged or echoed.
        url = f"{api_base}/bot{token}/sendMessage"
        status, raw = http_post(
            url,
            body=payload,
            headers={"Content-Type": "application/json; charset=utf-8"},
            timeout=timeout,
        )
        if status != 200:
            raise NotifyError(f"Telegram API returned HTTP {status}")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeError):
            # HTTP 200 with unreadable body is genuinely ambiguous; record status.
            if receipt_hook is not None:
                receipt_hook({"http_status": status})
            raise NotifyError("Telegram API returned non-JSON response") from None
        if not isinstance(data, dict) or data.get("ok") is not True:
            # Explicit API rejection (ok: false) is a definite non-delivery, not uncertain.
            raise NotifyError("Telegram API rejected message")
        if receipt_hook is not None:
            receipt_hook({"http_status": status})
        msg_id = (data.get("result") or {}).get("message_id")
        if msg_id is None:
            raise NotifyError("Telegram API response missing message_id")
        return f"tg:{chat_id}:{msg_id}"
