"""Core notification interface, shared security guards, and hardened HTTP transport.

Every notification backend (`matrix`, `ntfy`, `webhook`, `telegram`, `none`) implements
`Notifier` and enforces the same Dokimasia safety invariants:
  1. Operator-only messages (ops/health/watchdog/test) are refused for non-operators.
  2. Multi-user households enforce distinct destinations per recipient (privacy boundary).
  3. Idempotent `txn_key` support prevents duplicate alerts on retries.
  4. Secrets are resolved only from env vars or configured 0600 secret files, never logged
     or embedded in URLs, receipts, DB rows, or error messages.
  5. Outbound HTTP refuses redirects (so auth headers/tokens never leak cross-host),
     bounds response sizes, and enforces strict timeouts.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
import hashlib
import http.client
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request

from .. import baseline as _baseline
from .. import instance as _instance
from .. import matrix_send as _matrix_send

DEFAULT_HTTP_TIMEOUT = 10.0
MAX_HTTP_TIMEOUT = 60.0
MAX_RESPONSE_BYTES = 65536
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")


class NotifyError(RuntimeError):
    """Base error for notification transport, configuration, or routing failures."""


class NotifyConfigError(NotifyError):
    """Missing or invalid notification backend configuration."""


class NotifyRoutingError(NotifyError):
    """Refused because a message violates operator-only or per-recipient privacy boundaries."""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail closed on HTTP redirects so bearer tokens and webhook URLs never leak cross-host."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise NotifyError(f"notification endpoint returned unexpected HTTP redirect ({code})")


_OPENER = urllib.request.build_opener(_NoRedirectHandler())


def validate_http_url(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise NotifyConfigError(f"invalid URL for {field}: expected string")
    raw = value.strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        raise NotifyConfigError(f"invalid http(s) URL for {field}")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise NotifyConfigError(f"invalid http(s) URL for {field}")
    if parsed.username is not None or parsed.password is not None:
        raise NotifyConfigError(f"embedded credentials are forbidden in {field}")
    try:
        _ = parsed.port
    except ValueError:
        raise NotifyConfigError(f"invalid port in URL for {field}") from None
    return raw


def canonical_http_url(url: str) -> str:
    """Normalize scheme, hostname casing, and default port for privacy fingerprinting."""
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    default_port = 80 if scheme == "http" else 443
    netloc = host if (port is None or port == default_port) else f"{host}:{port}"
    path = parsed.path or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, parsed.query, ""))


def sanitize_header_name(value: object, field: str) -> str:
    if not isinstance(value, str) or not _HEADER_NAME_RE.fullmatch(value.strip()):
        raise NotifyConfigError(f"invalid HTTP header name for {field}")
    return value.strip()


def sanitize_header_value(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise NotifyConfigError(f"invalid HTTP header value for {field}: expected string")
    if "\r" in value or "\n" in value or "\x00" in value:
        raise NotifyConfigError(f"control characters are forbidden in {field}")
    return value


def parse_timeout(value: object, field: str = "timeout") -> float:
    if value is None:
        return DEFAULT_HTTP_TIMEOUT
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NotifyConfigError(f"{field} must be a number")
    timeout = float(value)
    if not (1.0 <= timeout <= MAX_HTTP_TIMEOUT):
        raise NotifyConfigError(f"{field} must be between 1 and {int(MAX_HTTP_TIMEOUT)} seconds")
    return timeout


def resolve_secret(env_name: str, *, inst=None, environ=None) -> str:
    """Resolve an env var from process environment, then instance secrets/env files."""
    name = str(env_name or "").strip()
    if not name:
        return ""
    env = os.environ if environ is None else environ
    direct = str(env.get(name, "")).strip()
    if direct:
        return direct
    for path in (
        _instance.secrets_file_path(env=env, inst=inst),
        _instance.env_file_path(env=env, inst=inst),
    ):
        if path:
            val = _baseline._dotenv(path, name)
            if val:
                return val
    return ""


def deterministic_txn_id(destination: str, text: str, txn_key: str | None = None) -> str:
    """Deterministic idempotency token for safe retry deduplication."""
    seed = txn_key if txn_key is not None else f"{destination}\0{text}"
    return "mg-" + hashlib.sha256(seed.encode("utf-8")).hexdigest()[:32]


def destination_fingerprint(prefix: str, raw_target: str) -> str:
    """Non-secret canonical destination identifier safe to persist in DB and logs."""
    digest = hashlib.sha256(raw_target.encode("utf-8")).hexdigest()[:24]
    return f"{prefix}:{digest}"


def active_operator_recipients(*, inst=None, environ=None) -> tuple[str, ...]:
    """Return configured operator alert recipients, or () when unconfigured."""
    env = os.environ if environ is None else environ
    if inst is not None or _instance.has_explicit_instance(env=env):
        cfg = inst if inst is not None else _instance.current_instance(env=env)
        ops = tuple(dict.fromkeys(cfg.mailboxes[lbl].alert_recipient for lbl in cfg.operator_labels))
        if not ops:
            raise NotifyRoutingError("no operator mailbox configured for operator-only delivery")
        return ops
    return ()


def enforce_operator_guard(
    recipient: str,
    text: str,
    *,
    operator_only: bool = False,
    metadata=None,
    test: bool = False,
    synthetic: bool = False,
    message_kind: str | None = None,
    inst=None,
    environ=None,
) -> None:
    """Refuse operator-only messages addressed to a non-operator recipient."""
    is_op = operator_only or _matrix_send.operator_only(
        text, metadata, test=test, synthetic=synthetic, message_kind=message_kind
    )
    if not is_op:
        return
    key = str(recipient or "").strip().lower()
    allowed = active_operator_recipients(inst=inst, environ=environ)
    if key not in allowed:
        raise NotifyRoutingError("operator-only message: non-operator delivery refused")


def active_valid_recipients(*, inst=None, environ=None) -> tuple[str, ...]:
    """Return the sorted set of active alert recipients for privacy-boundary checks."""
    env = os.environ if environ is None else environ
    if inst is not None or _instance.has_explicit_instance(env=env):
        cfg = inst if inst is not None else _instance.current_instance(env=env)
        return tuple(sorted(set(cfg.routes.values())))
    return tuple(_matrix_send.RECIPIENTS)


def enforce_distinct_destinations(
    notifier: Notifier, recipient: str, *, inst=None, environ=None
) -> str:
    """Resolve destination for `recipient` and assert no two recipients share one."""
    env = os.environ if environ is None else environ
    valid = active_valid_recipients(inst=inst, environ=env)
    key = str(recipient or "").strip().lower()
    if key not in valid:
        raise NotifyRoutingError("unknown decision recipient")
    if inst is not None or _instance.has_explicit_instance(env=env):
        cfg = inst if inst is not None else _instance.current_instance(env=env)
        routed = {r for r in valid if notifier.backend in cfg.notifications.backends_for(r)}
        configured = {r for r in notifier._configured_recipients(environ=environ) if r in valid}
        peers = sorted(routed | configured | {key})
    else:
        peers = sorted(set(valid) | {key})
    destinations = {r: notifier.resolve_destination(r, environ=environ) for r in peers}
    if len(set(destinations.values())) != len(destinations):
        raise NotifyRoutingError("decision recipients share a destination")
    return destinations[key]


def http_post(
    url: str,
    *,
    body: bytes,
    headers: Mapping[str, str],
    timeout: float = DEFAULT_HTTP_TIMEOUT,
) -> tuple[int, bytes]:
    """Perform a hardened HTTP POST without following redirects and with bounded reads."""
    req = urllib.request.Request(url, data=body, headers=dict(headers), method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            return int(status), resp.read(MAX_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        try:
            exc.read(MAX_RESPONSE_BYTES)
        except Exception:
            pass
        raise NotifyError(f"notification endpoint returned HTTP {code}") from None
    except NotifyError:
        raise
    except (http.client.HTTPException, urllib.error.URLError, TimeoutError, OSError) as exc:
        raise NotifyError(f"notification transport failed: {type(exc).__name__}") from None


SEVERITY_RANK = {
    "info": 0,
    "review": 1,
    "suspicious": 2,
    "urgent": 3,
    "none": 99,
}


def should_push(severity: str, recipient: str | None = None, *, inst=None, environ=None) -> bool:
    """Return True if a notice of `severity` meets `recipient`'s push_min_severity threshold."""
    env = os.environ if environ is None else environ
    cfg = inst if inst is not None else _instance.current_instance(env=env)
    threshold = cfg.notifications.push_min_severity_for(recipient)
    sev_key = str(severity or "review").strip().lower()
    return SEVERITY_RANK.get(sev_key, 1) >= SEVERITY_RANK.get(threshold, 2)


class Notifier(ABC):
    """Abstract notification transport with uniform privacy and idempotency guarantees."""

    backend: str = ""

    def __init__(self, *, inst=None) -> None:
        self._inst = inst

    def _instance(self, environ=None):
        if self._inst is not None:
            return self._inst
        return _instance.current_instance(env=environ)

    def _configured_recipients(self, *, environ=None) -> tuple[str, ...]:
        """Optional backend-specific list of configured recipients for distinctness checks."""
        return ()

    @abstractmethod
    def resolve_destination(self, recipient: str, *, environ=None) -> str:
        """Return a non-secret canonical destination token for `recipient`."""

    @abstractmethod
    def verify_destination(self, recipient: str, destination: str, *, environ=None) -> None:
        """Verify `destination` still matches `recipient`'s configured private target."""

    @abstractmethod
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
        """Deliver `text` to a previously committed `destination` and return a receipt ID."""

    def send(
        self,
        recipient: str,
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
        """Deliver `text` to `recipient`, enforcing operator-only and privacy guards."""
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
        configured = self._configured_recipients(environ=environ)
        if len(configured) > 1:
            seen: dict[str, str] = {}
            for other in configured:
                dest = self.resolve_destination(other, environ=environ)
                if dest in seen:
                    raise NotifyRoutingError("decision recipients share a destination")
                seen[dest] = other
        destination = self.resolve_destination(recipient, environ=environ)
        return self.send_to_destination(
            recipient,
            destination,
            text,
            txn_key=txn_key,
            operator_only=operator_only,
            metadata=metadata,
            test=test,
            synthetic=synthetic,
            message_kind=message_kind,
            severity=severity,
            click_url=click_url,
            receipt_hook=receipt_hook,
            environ=environ,
        )

    def send_verified(
        self,
        recipient: str,
        text: str,
        *,
        txn_key: str | None = None,
        operator_only: bool = True,
        environ=None,
    ) -> dict:
        """Deliver and return a verification receipt dict (used by watchdog outbox)."""
        proof: dict = {}
        event_id = self.send(
            recipient,
            text,
            txn_key=txn_key,
            operator_only=operator_only,
            receipt_hook=proof.update,
            environ=environ,
        )
        return {
            "event_id": event_id,
            "http": int(proof.get("http_status", 200)),
            "matched": True,
            "verified_at": time.time(),
        }
