"""Central Dokimasia instance configuration (`instance.toml`). Stdlib only.

Decouples personal mailboxes, domains, privacy boundaries, portal access rules,
notification backends, feature flags, and paths from Python modules so that:
- A new open-source user can start in minutes with a ~15-line `instance.toml`
  (1 IMAP mailbox + PostgreSQL + 1 LLM API key).
- The multi-mailbox family/operator setup runs on the exact same codebase with
  external configuration only (dogfooding first, zero fork drift).

Security invariant: secrets (passwords, API keys, tokens, card secrets, DSNs)
never live inside `instance.toml`; only `*_env` / `*_file` references are
accepted, and inline secret keys are rejected fail-closed.
"""
from __future__ import annotations

import dataclasses
import ipaddress
import logging
import os
import pathlib
import re
import tomllib
from types import MappingProxyType
from typing import Mapping
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

log = logging.getLogger("dokimasia.instance")
_WARNED_DEPRECATED_KEYS: set[tuple[str, str]] = set()
INSTANCE_CONFIG_ENV = "DOKIMASIA_INSTANCE_CONFIG"
SUPPORTED_LANGUAGES = ("en", "nl", "de", "fr")
SUPPORTED_ROLES = ("operator", "member")
SUPPORTED_AUTH_MODES = ("disabled", "basic_session", "tailscale", "forward_auth", "local_single_user")
SUPPORTED_NOTIFY_BACKENDS = ("none", "ntfy", "webhook", "telegram", "matrix")
SUPPORTED_PUSH_SEVERITIES = ("review", "suspicious", "urgent", "none")
SUPPORTED_UPDATE_CHANNELS = ("releases", "edge")
SUPPORTED_UPDATE_MODES = ("notify_only", "apply")
DEFAULT_EXTRACTOR_APPARMOR = "docker-default"
DEFAULT_LLM_BASE_URL = "https://ollama.com/v1"
DEFAULT_LLM_KEY_ENV = "OLLAMA_API_KEY"

_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_EMAIL_RE = re.compile(r"^[^@\s<>]+@[^@\s<>]+\Z")
_HEADER_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}\Z")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}\Z")
_APPARMOR_PROFILE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_REGISTRY_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*(?::[0-9]{1,5})?/[a-z0-9][a-z0-9._/-]*\Z")
_FORBIDDEN_SECRET_KEYS = frozenset({
    "password", "passwd", "password_hash", "token", "access_token", "api_key", "secret",
    "dsn", "card_secret", "bot_token", "webhook_secret", "private_key",
})
_FORBIDDEN_SECRET_SUFFIXES = (
    "_password", "_passwd", "_password_hash", "_token", "_secret", "_api_key", "_dsn", "_private_key",
)

_ROOT_KEYS = frozenset({
    "instance", "mailboxes", "portal", "notifications", "features", "brands",
    "web_search", "detection_packs", "auto_update", "telemetry", "passive_intel",
})
_PASSIVE_INTEL_KEYS = frozenset({"rdap_daily_quota", "ct_daily_quota"})
_INSTANCE_KEYS = frozenset({
    "name", "timezone", "language", "public_url", "state_dir", "dossier_dir",
    "env_file", "secrets_file",
})
_MAILBOX_KEYS = frozenset({
    "address", "config", "alert_recipient", "role",
    "enable_relation_v2", "enable_profile_guard", "portal_only", "own_domain", "a2a",
})
_A2A_AGENT_KEYS = frozenset({"endpoint", "token_env", "privacy_tier", "timeout_s", "daily_budget"})
_WEB_SEARCH_KEYS = frozenset({
    "provider", "base_url", "api_key_env", "allow_canonical_domain_fetch",
    "daily_budget_per_mailbox", "timeout_s",
})
_PORTAL_KEYS = frozenset({
    "enabled", "bind", "port", "auth_mode", "forward_auth", "tailscale", "basic_session", "principals",
})
_FORWARD_AUTH_KEYS = frozenset({
    "issuer", "provider", "uid_header", "trusted_proxy_ips", "proxy_cert_sha256",
})
_TAILSCALE_AUTH_KEYS = frozenset({"trusted_proxy_ips", "login_header"})
_BASIC_SESSION_KEYS = frozenset({"session_ttl_seconds", "max_login_attempts", "lockout_window_seconds"})
_PRINCIPAL_KEYS = frozenset({"mailboxes", "manage_writes", "subject_env", "login", "password_hash_env"})
_NOTIFICATIONS_KEYS = frozenset({
    "backend", "push_min_severity", "recipients",
    "digest_recipients", "weekly_calibration_recipients",
    "matrix", "ntfy", "webhook", "telegram",
})
_RECIPIENT_NOTIFY_KEYS = frozenset({"backend", "backends", "push_min_severity"})
_MATRIX_KEYS = frozenset({"homeserver", "user_env", "token_env", "require_unencrypted", "recipients"})
_MATRIX_RECIPIENT_KEYS = frozenset({"mxid", "room_env", "tier3_room_env"})
_FEATURES_KEYS = frozenset({
    "rspamd_headers", "attachment_extractor", "tactic_memory", "public_intel_feeds",
    "rdap_domain_age", "virustotal", "second_opinion_ai", "tier3_external_hook",
    "weekly_calibration", "operator_integrity", "extractor_apparmor",
    "conversation_profiles", "imap_context_enrichment", "imap_full_body_search",
    "investigator_harness", "auto_profile_backfill",
    "web_verification", "a2a_agents",
    "sent_watch", "deep_attachment_sandbox",
})
_BRANDS_KEYS = frozenset({"packs", "custom_file"})
_DETECTION_PACKS_KEYS = frozenset({
    "saas_packs", "custom_saas_file",
    "tactic_packs", "custom_tactic_file",
    "taxonomy_packs", "custom_taxonomy_file",
})
_AUTO_UPDATE_KEYS = frozenset({
    "enabled", "channel", "mode", "check_interval_minutes", "registry_prefix",
    "git_remote_url", "backup_before_migration", "backup_retain", "settle_seconds",
    "backup_timeout_seconds",
})


def _is_forbidden_secret_key(key: str) -> bool:
    low = key.lower()
    if low.endswith(("_env", "_file")):
        return False
    return low in _FORBIDDEN_SECRET_KEYS or low.endswith(_FORBIDDEN_SECRET_SUFFIXES)


def _check_no_inline_secrets(value: object, prefix: str = "") -> None:
    if isinstance(value, Mapping):
        for key, val in value.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            if isinstance(key, str) and _is_forbidden_secret_key(key):
                raise ValueError(
                    f"inline secret key {path!r} is forbidden in instance.toml; "
                    f"use {key}_env or {key}_file instead"
                )
            _check_no_inline_secrets(val, path)
    elif isinstance(value, (list, tuple)):
        for idx, item in enumerate(value):
            _check_no_inline_secrets(item, f"{prefix}[{idx}]")


def _freeze(value: object) -> object:
    if isinstance(value, Mapping):
        return MappingProxyType({k: _freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(_freeze(item) for item in value)
    return value


def _expect_table(parent: Mapping[str, object], key: str, section: str, *, required: bool = False) -> Mapping[str, object]:
    if key not in parent:
        if required:
            raise ValueError(f"missing required table [{section}]")
        return {}
    val = parent[key]
    if not isinstance(val, Mapping):
        raise ValueError(f"[{section}] must be a TOML table, got {type(val).__name__}")
    return val


def _reject_unknown_keys(table: Mapping[str, object], allowed: frozenset[str], section: str) -> None:
    unknown = sorted(k for k in table if k not in allowed)
    if unknown:
        raise ValueError(f"unknown key(s) in [{section}]: {', '.join(unknown)}")


def _expect_str(table: Mapping[str, object], key: str, section: str, default: str = "") -> str:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, str):
        raise ValueError(f"{section}.{key} must be a string, got {type(val).__name__}")
    return val


def _expect_bool(table: Mapping[str, object], key: str, section: str, default: bool = False) -> bool:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, bool):
        raise ValueError(f"{section}.{key} must be a boolean, got {type(val).__name__}")
    return val


def _expect_int(table: Mapping[str, object], key: str, section: str, default: int) -> int:
    if key not in table:
        return default
    val = table[key]
    if isinstance(val, bool) or not isinstance(val, int):
        raise ValueError(f"{section}.{key} must be an integer, got {type(val).__name__}")
    return val


def _expect_str_list(
    table: Mapping[str, object], key: str, section: str, default: tuple[str, ...] = ()
) -> tuple[str, ...]:
    if key not in table:
        return default
    val = table[key]
    if not isinstance(val, (list, tuple)):
        raise ValueError(f"{section}.{key} must be a list of strings, got {type(val).__name__}")
    out: list[str] = []
    for idx, item in enumerate(val):
        if not isinstance(item, str):
            raise ValueError(
                f"{section}.{key}[{idx}] must be a string, got {type(item).__name__}"
            )
        out.append(item)
    return tuple(out)


def _norm_email(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid email address for {field}: expected str")
    addr = value.strip().lower()
    if not _EMAIL_RE.fullmatch(addr):
        raise ValueError(f"invalid email address for {field}: {value!r}")
    return addr


def _norm_label(value: str, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid identifier for {field}: expected str")
    label = value.strip().lower()
    if not _LABEL_RE.fullmatch(label):
        raise ValueError(f"invalid identifier for {field}: {value!r}")
    return label


def _validate_url(value: str, field: str, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid URL for {field}: expected str")
    raw = value.strip().rstrip("/")
    if not raw:
        if allow_empty:
            return ""
        raise ValueError(f"{field} must not be empty")
    if any(c.isspace() for c in raw):
        raise ValueError(f"invalid http(s) URL for {field}: {value!r}")
    parsed = urlsplit(raw)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"invalid http(s) URL for {field}: {value!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"embedded credentials are forbidden in {field}")
    return raw


def _validate_ip_or_cidr(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"invalid IP/CIDR: expected str, got {type(value).__name__}")
    raw = value.strip()
    if "/" in raw:
        ipaddress.ip_network(raw, strict=False)
    else:
        ipaddress.ip_address(raw)
    return raw


def _validate_bind(value: str) -> tuple[str, bool]:
    if not isinstance(value, str):
        raise ValueError(f"portal.bind must be a string, got {type(value).__name__}")
    raw = value.strip()
    if not raw or any(c.isspace() for c in raw):
        raise ValueError(f"invalid portal.bind: {value!r}")
    if raw.lower() == "localhost":
        return "localhost", True
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError as exc:
        raise ValueError(f"invalid portal.bind IP address: {value!r}") from exc
    return str(addr), addr.is_loopback


def _validate_registry_prefix(value: str, field: str = "auto_update.registry_prefix") -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be a string, got {type(value).__name__}")
    raw = value.strip().rstrip("/").lower()
    if (
        not raw
        or len(raw) > 160
        or any(c.isspace() for c in raw)
        or "://" in raw
        or "@" in raw
        or "//" in raw
        or ".." in raw.split("/")
        or not _REGISTRY_PREFIX_RE.fullmatch(raw)
    ):
        raise ValueError(f"invalid OCI registry prefix for {field}: {value!r}")
    host_part = raw.split("/", 1)[0]
    if ":" in host_part:
        port = int(host_part.rsplit(":", 1)[1])
        if not (1 <= port <= 65535):
            raise ValueError(f"invalid registry port in {field}: {value!r}")
    return raw


@dataclasses.dataclass(frozen=True)
class InstanceMeta:
    name: str = "Dokimasia"
    timezone: str = "UTC"
    language: str = "en"
    public_url: str = ""
    state_dir: str = "/state"
    dossier_dir: str = "/dossiers"
    env_file: str = ""
    secrets_file: str = ""

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("instance.name must not be empty")
        try:
            ZoneInfo(self.timezone)
        except (ZoneInfoNotFoundError, KeyError, ValueError, TypeError) as exc:
            raise ValueError(f"invalid IANA timezone {self.timezone!r}") from exc
        if self.language not in SUPPORTED_LANGUAGES:
            raise ValueError(
                f"unsupported instance.language {self.language!r}; "
                f"expected one of {SUPPORTED_LANGUAGES}"
            )
        object.__setattr__(
            self, "public_url", _validate_url(self.public_url, "instance.public_url")
        )


@dataclasses.dataclass(frozen=True)
class A2AAgentEntry:
    name: str
    endpoint: str
    token_env: str = ""
    privacy_tier: str = "entity_only"
    timeout_s: float = 10.0
    daily_budget: int = 20

    def __post_init__(self) -> None:
        name = _norm_label(self.name, "a2a.name")
        ep = _validate_url(self.endpoint, f"a2a.{name}.endpoint", allow_empty=False)
        if self.privacy_tier not in ("entity_only", "trusted_local_excerpt"):
            raise ValueError(f"invalid a2a.{name}.privacy_tier: {self.privacy_tier!r}")
        if isinstance(self.timeout_s, bool) or not isinstance(self.timeout_s, (int, float)) or not (0.5 <= float(self.timeout_s) <= 30.0):
            raise ValueError(f"a2a.{name}.timeout_s must be in 0.5..30.0")
        if isinstance(self.daily_budget, bool) or not isinstance(self.daily_budget, int) or not (0 <= self.daily_budget <= 500):
            raise ValueError(f"a2a.{name}.daily_budget must be an integer in 0..500")
        object.__setattr__(self, "name", name)
        object.__setattr__(self, "endpoint", ep)
        object.__setattr__(self, "timeout_s", float(self.timeout_s))


@dataclasses.dataclass(frozen=True)
class MailboxEntry:
    label: str
    address: str
    config: str = ""
    alert_recipient: str = ""
    role: str = "member"
    enable_relation_v2: bool = False
    enable_profile_guard: bool = False
    portal_only: bool = False
    own_domain: str = ""
    a2a: Mapping[str, A2AAgentEntry] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        label = _norm_label(self.label, "mailbox.label")
        address = _norm_email(self.address, f"mailboxes.{label}.address")
        recipient = _norm_label(
            self.alert_recipient or label, f"mailboxes.{label}.alert_recipient"
        )
        if self.role not in SUPPORTED_ROLES:
            raise ValueError(
                f"invalid role {self.role!r} for mailbox {label!r}; "
                f"expected one of {SUPPORTED_ROLES}"
            )
        for flag_name in ("enable_relation_v2", "enable_profile_guard", "portal_only"):
            if not isinstance(getattr(self, flag_name), bool):
                raise ValueError(f"mailboxes.{label}.{flag_name} must be a boolean")
        explicit_own = (self.own_domain or "").strip().lower()
        if explicit_own:
            if any(c.isspace() for c in explicit_own) or "@" in explicit_own:
                raise ValueError(f"invalid own_domain {explicit_own!r} for mailbox {label!r}")
            domain = explicit_own
        else:
            from .features import is_shared_mailbox_domain

            derived = address.split("@", 1)[1].strip().lower()
            if not derived or any(c.isspace() for c in derived) or "@" in derived:
                raise ValueError(f"invalid own_domain {derived!r} for mailbox {label!r}")
            domain = "" if is_shared_mailbox_domain(derived) else derived
        object.__setattr__(self, "label", label)
        object.__setattr__(self, "address", address)
        object.__setattr__(self, "alert_recipient", recipient)
        object.__setattr__(self, "own_domain", domain)
        object.__setattr__(self, "a2a", MappingProxyType(dict(self.a2a)))


@dataclasses.dataclass(frozen=True)
class ForwardAuthCfg:
    issuer: str = ""
    provider: str = "dokimasia-forward-auth"
    uid_header: str = "X-Authentik-Uid"
    trusted_proxy_ips: tuple[str, ...] = ()
    proxy_cert_sha256: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "issuer", _validate_url(self.issuer, "portal.forward_auth.issuer")
        )
        if not isinstance(self.provider, str) or not self.provider.strip():
            raise ValueError("portal.forward_auth.provider must not be empty")
        if not isinstance(self.uid_header, str) or not _HEADER_RE.fullmatch(self.uid_header):
            raise ValueError(f"invalid portal.forward_auth.uid_header: {self.uid_header!r}")
        if isinstance(self.trusted_proxy_ips, (str, bytes)):
            raise ValueError("portal.forward_auth.trusted_proxy_ips must be a sequence of strings")
        ips = tuple(_validate_ip_or_cidr(ip) for ip in self.trusted_proxy_ips)
        object.__setattr__(self, "trusted_proxy_ips", ips)
        if not isinstance(self.proxy_cert_sha256, str):
            raise ValueError("portal.forward_auth.proxy_cert_sha256 must be a string")
        pin = self.proxy_cert_sha256.strip().lower()
        if pin and not _SHA256_RE.fullmatch(pin):
            raise ValueError("portal.forward_auth.proxy_cert_sha256 must be 64 lowercase hex chars")
        object.__setattr__(self, "proxy_cert_sha256", pin)


@dataclasses.dataclass(frozen=True)
class TailscaleAuthCfg:
    trusted_proxy_ips: tuple[str, ...] = ("127.0.0.1", "::1")
    login_header: str = "Tailscale-User-Login"

    def __post_init__(self) -> None:
        if isinstance(self.trusted_proxy_ips, (str, bytes)):
            raise ValueError("portal.tailscale.trusted_proxy_ips must be a sequence of strings")
        ips = tuple(_validate_ip_or_cidr(ip) for ip in self.trusted_proxy_ips)
        if not ips:
            raise ValueError("portal.tailscale.trusted_proxy_ips must not be empty")
        object.__setattr__(self, "trusted_proxy_ips", ips)
        if not isinstance(self.login_header, str) or not _HEADER_RE.fullmatch(self.login_header):
            raise ValueError(f"invalid portal.tailscale.login_header: {self.login_header!r}")


@dataclasses.dataclass(frozen=True)
class BasicSessionAuthCfg:
    session_ttl_seconds: int = 43200
    max_login_attempts: int = 10
    lockout_window_seconds: int = 300

    def __post_init__(self) -> None:
        for attr, lo, hi in (
            ("session_ttl_seconds", 300, 604800),
            ("max_login_attempts", 1, 100),
            ("lockout_window_seconds", 30, 3600),
        ):
            val = getattr(self, attr)
            if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
                raise ValueError(f"portal.basic_session.{attr} must be an integer in {lo}..{hi}")


@dataclasses.dataclass(frozen=True)
class PortalPrincipalCfg:
    name: str
    mailboxes: tuple[str, ...] = ()
    subject_env: str = ""
    login: str = ""
    password_hash_env: str = ""
    manage_writes: tuple[str, ...] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _norm_label(self.name, "portal.principals"))
        if isinstance(self.mailboxes, (str, bytes)):
            raise ValueError(f"portal.principals.{self.name}.mailboxes must be a sequence of strings")
        labels = tuple(dict.fromkeys(_norm_label(m, f"portal.principals.{self.name}.mailboxes")
                                     for m in self.mailboxes))
        object.__setattr__(self, "mailboxes", labels)
        if self.manage_writes is not None:
            if isinstance(self.manage_writes, (str, bytes)):
                raise ValueError(
                    f"portal.principals.{self.name}.manage_writes must be a sequence of strings"
                )
            mw_labels = tuple(dict.fromkeys(
                _norm_label(m, f"portal.principals.{self.name}.manage_writes")
                for m in self.manage_writes
            ))
            extra = set(mw_labels) - set(labels)
            if extra:
                raise ValueError(
                    f"portal.principals.{self.name}.manage_writes contains mailbox(es) not in mailboxes: "
                    f"{sorted(extra)}"
                )
            object.__setattr__(self, "manage_writes", mw_labels)


@dataclasses.dataclass(frozen=True)
class PortalCfg:
    enabled: bool = False
    bind: str = "127.0.0.1"
    port: int = 8793
    auth_mode: str = "disabled"
    forward_auth: ForwardAuthCfg = dataclasses.field(default_factory=ForwardAuthCfg)
    tailscale: TailscaleAuthCfg = dataclasses.field(default_factory=TailscaleAuthCfg)
    basic_session: BasicSessionAuthCfg = dataclasses.field(default_factory=BasicSessionAuthCfg)
    principals: Mapping[str, PortalPrincipalCfg] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("portal.enabled must be a boolean")
        bind_norm, is_loopback = _validate_bind(self.bind)
        object.__setattr__(self, "bind", bind_norm)
        if self.auth_mode not in SUPPORTED_AUTH_MODES:
            raise ValueError(
                f"invalid portal.auth_mode {self.auth_mode!r}; "
                f"expected one of {SUPPORTED_AUTH_MODES}"
            )
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not (1 <= self.port <= 65535):
            raise ValueError(f"invalid portal.port: {self.port!r}")
        if self.enabled and self.auth_mode in ("disabled", "local_single_user") and not is_loopback:
            raise ValueError(
                f"portal.auth_mode={self.auth_mode!r} is forbidden on non-loopback bind address "
                f"{bind_norm!r}; configure forward_auth, tailscale, or basic_session"
            )
        if self.enabled and self.auth_mode == "forward_auth":
            if not self.forward_auth.issuer:
                raise ValueError("portal.forward_auth.issuer is required when auth_mode='forward_auth'")
            if not self.forward_auth.trusted_proxy_ips and not self.forward_auth.proxy_cert_sha256:
                raise ValueError(
                    "portal.forward_auth requires trusted_proxy_ips or proxy_cert_sha256 "
                    "when auth_mode='forward_auth'"
                )
        if self.enabled and self.auth_mode == "local_single_user" and len(self.principals) != 1:
            raise ValueError(
                "portal.auth_mode='local_single_user' requires exactly one [portal.principals.<name>] entry"
            )
        if self.enabled and self.auth_mode == "basic_session":
            if not self.principals:
                raise ValueError("portal.auth_mode='basic_session' requires at least one principal")
            for pname, pcfg in self.principals.items():
                if not pcfg.login.strip() or not pcfg.password_hash_env.strip():
                    raise ValueError(
                        f"portal.principals.{pname} requires both 'login' and 'password_hash_env' "
                        "when auth_mode='basic_session'"
                    )
        object.__setattr__(self, "principals", MappingProxyType(dict(self.principals)))


@dataclasses.dataclass(frozen=True)
class MatrixRecipientCfg:
    mxid: str = ""
    room_env: str = ""
    tier3_room_env: str = ""


@dataclasses.dataclass(frozen=True)
class MatrixNotifyCfg:
    homeserver: str = ""
    user_env: str = "DOKIMASIA_MATRIX_USER"
    token_env: str = "DOKIMASIA_MATRIX_ACCESS_TOKEN"
    require_unencrypted: bool = True
    recipients: Mapping[str, MatrixRecipientCfg] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not isinstance(self.require_unencrypted, bool):
            raise ValueError("notifications.matrix.require_unencrypted must be a boolean")
        object.__setattr__(
            self, "homeserver", _validate_url(self.homeserver, "notifications.matrix.homeserver")
        )
        object.__setattr__(self, "recipients", MappingProxyType(dict(self.recipients)))


@dataclasses.dataclass(frozen=True)
class RecipientNotifyCfg:
    backends: tuple[str, ...] = ()
    push_min_severity: str = ""

    def __post_init__(self) -> None:
        raw = self.backends
        if isinstance(raw, (str, bytes)):
            raise ValueError("notifications.recipients.*.backends must be a sequence of backend names")
        cleaned = tuple(dict.fromkeys(str(b).strip().lower() for b in raw if str(b).strip()))
        for b in cleaned:
            if b not in SUPPORTED_NOTIFY_BACKENDS:
                raise ValueError(
                    f"invalid recipient notification backend {b!r}; expected one of {SUPPORTED_NOTIFY_BACKENDS}"
                )
        if "none" in cleaned and len(cleaned) > 1:
            raise ValueError("recipient backends cannot combine 'none' with active backends")
        object.__setattr__(self, "backends", cleaned)
        sev = (self.push_min_severity or "").strip().lower()
        if sev and sev not in SUPPORTED_PUSH_SEVERITIES:
            raise ValueError(
                f"invalid recipient push_min_severity {sev!r}; expected one of {SUPPORTED_PUSH_SEVERITIES}"
            )
        object.__setattr__(self, "push_min_severity", sev)


@dataclasses.dataclass(frozen=True)
class NotificationsCfg:
    backend: str = "none"
    push_min_severity: str = "suspicious"
    recipients: Mapping[str, RecipientNotifyCfg] = dataclasses.field(
        default_factory=lambda: MappingProxyType({})
    )
    digest_recipients: tuple[str, ...] = ()
    weekly_calibration_recipients: tuple[str, ...] = ()
    matrix: MatrixNotifyCfg = dataclasses.field(default_factory=MatrixNotifyCfg)
    ntfy: Mapping[str, object] = dataclasses.field(default_factory=lambda: MappingProxyType({}))
    webhook: Mapping[str, object] = dataclasses.field(default_factory=lambda: MappingProxyType({}))
    telegram: Mapping[str, object] = dataclasses.field(default_factory=lambda: MappingProxyType({}))

    def __post_init__(self) -> None:
        if self.backend not in SUPPORTED_NOTIFY_BACKENDS:
            raise ValueError(
                f"invalid notifications.backend {self.backend!r}; "
                f"expected one of {SUPPORTED_NOTIFY_BACKENDS}"
            )
        sev = (self.push_min_severity or "suspicious").strip().lower()
        if sev not in SUPPORTED_PUSH_SEVERITIES:
            raise ValueError(
                f"invalid notifications.push_min_severity {self.push_min_severity!r}; "
                f"expected one of {SUPPORTED_PUSH_SEVERITIES}"
            )
        object.__setattr__(self, "push_min_severity", sev)
        norm_recips: dict[str, RecipientNotifyCfg] = {}
        for k, v in dict(self.recipients).items():
            label = _norm_label(k, "notifications.recipients")
            if not isinstance(v, RecipientNotifyCfg):
                raise ValueError(f"notifications.recipients.{k} must be a RecipientNotifyCfg")
            norm_recips[label] = v
        object.__setattr__(self, "recipients", MappingProxyType(norm_recips))
        uses_matrix = self.backend == "matrix" or any(
            "matrix" in r.backends for r in norm_recips.values()
        )
        if uses_matrix and not self.matrix.homeserver:
            raise ValueError("notifications.matrix.homeserver is required when backend='matrix'")
        for attr in ("digest_recipients", "weekly_calibration_recipients"):
            raw = getattr(self, attr)
            if isinstance(raw, (str, bytes)):
                raise ValueError(f"notifications.{attr} must be a sequence of strings")
            object.__setattr__(
                self, attr,
                tuple(dict.fromkeys(_norm_label(r, f"notifications.{attr}") for r in raw)),
            )
        object.__setattr__(self, "ntfy", _freeze(dict(self.ntfy)))
        object.__setattr__(self, "webhook", _freeze(dict(self.webhook)))
        object.__setattr__(self, "telegram", _freeze(dict(self.telegram)))

    def backends_for(self, recipient: str | None = None) -> tuple[str, ...]:
        if recipient is not None:
            key = str(recipient).strip().lower()
            entry = self.recipients.get(key)
            if entry is not None and entry.backends:
                return entry.backends
        return (self.backend,)

    def push_min_severity_for(self, recipient: str | None = None) -> str:
        if recipient is not None:
            key = str(recipient).strip().lower()
            entry = self.recipients.get(key)
            if entry is not None and entry.push_min_severity:
                return entry.push_min_severity
        return self.push_min_severity


@dataclasses.dataclass(frozen=True)
class FeaturesCfg:
    rspamd_headers: str | bool = "auto"
    attachment_extractor: bool = False
    tactic_memory: bool = False
    public_intel_feeds: bool = True
    rdap_domain_age: bool = True
    virustotal: bool = False
    # Deprecated no-ops retained so existing instance.toml files upgrade cleanly.
    second_opinion_ai: bool = False
    tier3_external_hook: bool = False
    weekly_calibration: bool = False
    operator_integrity: bool = False
    extractor_apparmor: str = DEFAULT_EXTRACTOR_APPARMOR
    conversation_profiles: bool = True
    imap_context_enrichment: bool = True
    imap_full_body_search: bool = True
    investigator_harness: bool = True
    auto_profile_backfill: bool = True
    web_verification: bool = False
    a2a_agents: bool = False
    sent_watch: bool = True
    deep_attachment_sandbox: bool = True

    def __post_init__(self) -> None:
        if not (isinstance(self.rspamd_headers, bool) or self.rspamd_headers == "auto"):
            raise ValueError(
                f"invalid features.rspamd_headers {self.rspamd_headers!r}; "
                "expected 'auto', true, or false"
            )
        if not isinstance(self.extractor_apparmor, str):
            raise ValueError(
                f"features.extractor_apparmor must be a string, got {type(self.extractor_apparmor).__name__}"
            )
        apparmor = self.extractor_apparmor.strip()
        if not _APPARMOR_PROFILE_RE.fullmatch(apparmor):
            raise ValueError(
                f"invalid features.extractor_apparmor {self.extractor_apparmor!r}; "
                "expected 'docker-default', 'unconfined', or a valid AppArmor profile name"
            )
        object.__setattr__(self, "extractor_apparmor", apparmor)
        for field in dataclasses.fields(self):
            if field.name in ("rspamd_headers", "extractor_apparmor"):
                continue
            if not isinstance(getattr(self, field.name), bool):
                raise ValueError(f"features.{field.name} must be a boolean")


@dataclasses.dataclass(frozen=True)
class InstanceWebSearchCfg:
    provider: str = ""
    base_url: str = ""
    api_key_env: str = ""
    allow_canonical_domain_fetch: bool = False
    daily_budget_per_mailbox: int = 25
    timeout_s: float = 4.0

    def __post_init__(self) -> None:
        prov = str(self.provider or "").strip().lower()
        if prov and prov not in ("searxng", "brave", "tavily"):
            raise ValueError(f"invalid web_search.provider: {self.provider!r}")
        if not isinstance(self.allow_canonical_domain_fetch, bool):
            raise ValueError("web_search.allow_canonical_domain_fetch must be a boolean")
        if isinstance(self.daily_budget_per_mailbox, bool) or not isinstance(self.daily_budget_per_mailbox, int) or not (0 <= self.daily_budget_per_mailbox <= 500):
            raise ValueError("web_search.daily_budget_per_mailbox must be an integer in 0..500")
        if isinstance(self.timeout_s, bool) or not isinstance(self.timeout_s, (int, float)) or not (0.5 <= float(self.timeout_s) <= 15.0):
            raise ValueError("web_search.timeout_s must be in 0.5..15.0")
        url = _validate_url(self.base_url, "web_search.base_url", allow_empty=True)
        object.__setattr__(self, "provider", prov)
        object.__setattr__(self, "base_url", url)
        object.__setattr__(self, "timeout_s", float(self.timeout_s))


def inherited_web_search(inst: InstanceConfig, provider: str, canonical_fetch: bool) -> InstanceWebSearchCfg | None:
    """Return the instance settings to apply, or None to keep the mailbox settings."""
    if not inst.features.web_verification:
        return InstanceWebSearchCfg()
    if not provider and not canonical_fetch and (inst.web_search.provider or inst.web_search.allow_canonical_domain_fetch):
        return inst.web_search
    return None


@dataclasses.dataclass(frozen=True)
class InstanceBrandsCfg:
    packs: tuple[str, ...] = ("global",)
    custom_file: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.packs, (str, bytes)):
            raise ValueError("brands.packs must be a sequence of strings")
        packs = tuple(dict.fromkeys(_norm_label(p, "brands.packs") for p in self.packs))
        object.__setattr__(self, "packs", packs)


@dataclasses.dataclass(frozen=True)
class InstanceDetectionPacksCfg:
    saas_packs: tuple[str, ...] = ("saas_abuse_global",)
    custom_saas_file: str = ""
    tactic_packs: tuple[str, ...] = ("tactics_community",)
    custom_tactic_file: str = ""
    taxonomy_packs: tuple[str, ...] = ("taxonomy_global", "taxonomy_nl", "taxonomy_de", "taxonomy_fr")
    custom_taxonomy_file: str = ""

    def __post_init__(self) -> None:
        if isinstance(self.saas_packs, (str, bytes)):
            raise ValueError("detection_packs.saas_packs must be a sequence of strings")
        if isinstance(self.tactic_packs, (str, bytes)):
            raise ValueError("detection_packs.tactic_packs must be a sequence of strings")
        if isinstance(self.taxonomy_packs, (str, bytes)):
            raise ValueError("detection_packs.taxonomy_packs must be a sequence of strings")
        saas = tuple(dict.fromkeys(_norm_label(p, "detection_packs.saas_packs") for p in self.saas_packs))
        tactics = tuple(dict.fromkeys(_norm_label(p, "detection_packs.tactic_packs") for p in self.tactic_packs))
        taxonomy = tuple(dict.fromkeys(_norm_label(p, "detection_packs.taxonomy_packs") for p in self.taxonomy_packs))
        object.__setattr__(self, "saas_packs", saas)
        object.__setattr__(self, "tactic_packs", tactics)
        object.__setattr__(self, "taxonomy_packs", taxonomy)


def parse_detection_packs_table(raw: object) -> InstanceDetectionPacksCfg:
    """Parse an optional `[detection_packs]` TOML table with exact runtime defaults."""
    if not raw:
        return InstanceDetectionPacksCfg()
    if not isinstance(raw, dict):
        raise ValueError("[detection_packs] must be a TOML table")
    _reject_unknown_keys(raw, _DETECTION_PACKS_KEYS, "detection_packs")
    return InstanceDetectionPacksCfg(
        saas_packs=_expect_str_list(raw, "saas_packs", "detection_packs", ("saas_abuse_global",)),
        custom_saas_file=_expect_str(raw, "custom_saas_file", "detection_packs", "").strip(),
        tactic_packs=_expect_str_list(raw, "tactic_packs", "detection_packs", ("tactics_community",)),
        custom_tactic_file=_expect_str(raw, "custom_tactic_file", "detection_packs", "").strip(),
        taxonomy_packs=_expect_str_list(
            raw, "taxonomy_packs", "detection_packs",
            ("taxonomy_global", "taxonomy_nl", "taxonomy_de", "taxonomy_fr"),
        ),
        custom_taxonomy_file=_expect_str(raw, "custom_taxonomy_file", "detection_packs", "").strip(),
    )


@dataclasses.dataclass(frozen=True)
class AutoUpdateCfg:
    enabled: bool = False
    channel: str = "releases"
    mode: str = "notify_only"
    check_interval_minutes: int = 60
    registry_prefix: str = "ghcr.io/rvleij"
    git_remote_url: str = ""
    backup_before_migration: bool = True
    backup_retain: int = 5
    settle_seconds: int = 120
    backup_timeout_seconds: int = 1200

    def __post_init__(self) -> None:
        if not isinstance(self.enabled, bool):
            raise ValueError("auto_update.enabled must be a boolean")
        if not isinstance(self.channel, str):
            raise ValueError(f"invalid auto_update.channel: {self.channel!r}")
        channel = self.channel.strip().lower()
        if channel not in SUPPORTED_UPDATE_CHANNELS:
            raise ValueError(
                f"invalid auto_update.channel {self.channel!r}; expected one of {SUPPORTED_UPDATE_CHANNELS}"
            )
        object.__setattr__(self, "channel", channel)
        if not isinstance(self.mode, str):
            raise ValueError(f"invalid auto_update.mode: {self.mode!r}")
        mode = self.mode.strip().lower()
        if mode not in SUPPORTED_UPDATE_MODES:
            raise ValueError(
                f"invalid auto_update.mode {self.mode!r}; expected one of {SUPPORTED_UPDATE_MODES}"
            )
        object.__setattr__(self, "mode", mode)
        for attr, lo, hi in (
            ("check_interval_minutes", 15, 1440),
            ("backup_retain", 1, 50),
            ("settle_seconds", 0, 3600),
            ("backup_timeout_seconds", 300, 7200),
        ):
            val = getattr(self, attr)
            if isinstance(val, bool) or not isinstance(val, int) or not (lo <= val <= hi):
                raise ValueError(f"auto_update.{attr} must be an integer in {lo}..{hi}")
        if not isinstance(self.backup_before_migration, bool):
            raise ValueError("auto_update.backup_before_migration must be a boolean")
        prefix = _validate_registry_prefix(self.registry_prefix, "auto_update.registry_prefix")
        object.__setattr__(self, "registry_prefix", prefix)
        remote = _validate_url(self.git_remote_url, "auto_update.git_remote_url", allow_empty=True)
        if remote and urlsplit(remote).scheme != "https":
            raise ValueError("auto_update.git_remote_url must use https://")
        object.__setattr__(self, "git_remote_url", remote)


@dataclasses.dataclass(frozen=True)
class TelemetryCfg:
    enabled: bool = True
    retention_days: int = 30

    def __post_init__(self):
        if type(self.enabled) is not bool:
            raise ValueError("telemetry.enabled must be a boolean")
        if type(self.retention_days) is not int or not 1 <= self.retention_days <= 365:
            raise ValueError("telemetry.retention_days must be an integer in 1..365")


@dataclasses.dataclass(frozen=True)
class PassiveIntelCfg:
    rdap_daily_quota: int = 15
    ct_daily_quota: int = 20

    def __post_init__(self):
        if type(self.rdap_daily_quota) is not int or not 1 <= self.rdap_daily_quota <= 200:
            raise ValueError("passive_intel.rdap_daily_quota must be an integer in 1..200")
        if type(self.ct_daily_quota) is not int or not 1 <= self.ct_daily_quota <= 200:
            raise ValueError("passive_intel.ct_daily_quota must be an integer in 1..200")


@dataclasses.dataclass(frozen=True)
class InstanceConfig:
    instance: InstanceMeta
    mailboxes: Mapping[str, MailboxEntry]
    portal: PortalCfg = dataclasses.field(default_factory=PortalCfg)
    notifications: NotificationsCfg = dataclasses.field(default_factory=NotificationsCfg)
    features: FeaturesCfg = dataclasses.field(default_factory=FeaturesCfg)
    brands: InstanceBrandsCfg = dataclasses.field(default_factory=InstanceBrandsCfg)
    web_search: InstanceWebSearchCfg = dataclasses.field(default_factory=InstanceWebSearchCfg)
    detection_packs: InstanceDetectionPacksCfg = dataclasses.field(default_factory=InstanceDetectionPacksCfg)
    auto_update: AutoUpdateCfg = dataclasses.field(default_factory=AutoUpdateCfg)
    auto_update_explicit: bool = False
    extractor_apparmor_explicit: bool = False
    config_dir: pathlib.Path = dataclasses.field(default_factory=lambda: pathlib.Path("."))
    telemetry: TelemetryCfg = dataclasses.field(default_factory=TelemetryCfg)
    passive_intel: PassiveIntelCfg = dataclasses.field(default_factory=PassiveIntelCfg)

    def __post_init__(self) -> None:
        if not isinstance(self.auto_update_explicit, bool):
            raise ValueError("auto_update_explicit must be a boolean")
        if not isinstance(self.extractor_apparmor_explicit, bool):
            raise ValueError("extractor_apparmor_explicit must be a boolean")
        if not self.mailboxes:
            raise ValueError("instance.toml must define at least one [mailboxes.<label>] entry")
        ordered: dict[str, MailboxEntry] = {}
        seen_addrs: dict[str, str] = {}
        for key, entry in self.mailboxes.items():
            label = _norm_label(key, "mailboxes")
            if entry.label != label:
                raise ValueError(f"mailbox key {label!r} does not match entry.label {entry.label!r}")
            if entry.address in seen_addrs:
                raise ValueError(
                    f"duplicate mailbox address {entry.address!r} for "
                    f"{seen_addrs[entry.address]!r} and {label!r}"
                )
            seen_addrs[entry.address] = label
            ordered[label] = entry
        for name, principal in self.portal.principals.items():
            unknown = [m for m in principal.mailboxes if m not in ordered]
            if unknown:
                raise ValueError(
                    f"portal.principals.{name} references unknown mailbox(es): {unknown}"
                )
        object.__setattr__(self, "mailboxes", MappingProxyType(ordered))
        object.__setattr__(self, "config_dir", pathlib.Path(self.config_dir))

    @property
    def tzinfo(self) -> ZoneInfo:
        return ZoneInfo(self.instance.timezone)

    @property
    def mailbox_labels(self) -> tuple[str, ...]:
        return tuple(self.mailboxes.keys())

    @property
    def mailbox_addresses(self) -> tuple[str, ...]:
        return tuple(m.address for m in self.mailboxes.values())

    @property
    def routes(self) -> dict[str, str]:
        return {label: m.alert_recipient for label, m in self.mailboxes.items()}

    @property
    def operator_labels(self) -> tuple[str, ...]:
        return tuple(label for label, m in self.mailboxes.items() if m.role == "operator")

    @property
    def relation_v2_mailboxes(self) -> frozenset[str]:
        return frozenset(m.address for m in self.mailboxes.values() if m.enable_relation_v2)

    @property
    def profile_guard_mailboxes(self) -> frozenset[str]:
        return frozenset(m.address for m in self.mailboxes.values() if m.enable_profile_guard)

    def address_for(self, label: str) -> str:
        key = str(label).strip().lower()
        if key in self.mailboxes:
            return self.mailboxes[key].address
        raise KeyError(f"unknown mailbox label: {label!r}")

    def label_for(self, address: str) -> str:
        norm = str(address).strip().lower()
        for label, entry in self.mailboxes.items():
            if entry.address == norm:
                return label
        raise KeyError(f"unknown mailbox address: {address!r}")

    def mailbox_route(self, label_or_address: str, deliver_to: str | None = None) -> tuple[str, str]:
        key = str(label_or_address).strip().lower()
        if key in self.mailboxes:
            entry = self.mailboxes[key]
        else:
            try:
                entry = self.mailboxes[self.label_for(key)]
            except KeyError as exc:
                raise ValueError("unknown mailbox route") from exc
        if deliver_to is not None and deliver_to != entry.alert_recipient:
            raise ValueError("delivery target conflicts with mailbox privacy boundary")
        return entry.address, entry.alert_recipient

    def principal_mailboxes(self, principal_name: str) -> frozenset[str]:
        cfg = self.portal.principals.get(str(principal_name).strip().lower())
        return frozenset(cfg.mailboxes) if cfg else frozenset()

    def resolve_path(self, raw: str) -> pathlib.Path:
        p = pathlib.Path(os.path.expanduser(raw))
        return p if p.is_absolute() else (self.config_dir / p).resolve()

    def resolve_config_path(self, raw: str) -> pathlib.Path:
        """Resolve a config-relative or container `/config/...` path against `self.config_dir`.

        When running on the host (`config_dir != /config`), container paths under `/config/`
        such as `/config/custom/brands-custom.toml` or legacy `/config/brands-custom.toml`
        map onto `self.config_dir` rather than trying to read host `/config`.
        """
        text = str(raw or "").strip()
        if not text:
            return pathlib.Path("")
        p = pathlib.Path(os.path.expanduser(text))
        if p.is_absolute():
            cfg_root = self.config_dir.resolve()
            container_root = pathlib.Path("/config")
            if p.is_relative_to(container_root):
                rel = p.relative_to(container_root)
                if ".." in rel.parts:
                    raise ValueError(f"config path must not traverse parent directories: {raw!r}")
                if cfg_root != container_root:
                    return (cfg_root / rel).resolve()
            return p
        return (self.config_dir / p).resolve()


def load_instance(path: os.PathLike[str] | str) -> InstanceConfig:
    """Load and strictly validate a Dokimasia `instance.toml` file."""
    file_path = pathlib.Path(os.path.expanduser(str(path))).resolve()
    with open(file_path, "rb") as fh:
        raw = tomllib.load(fh)
    _check_no_inline_secrets(raw)
    _reject_unknown_keys(raw, _ROOT_KEYS, "root")

    inst_raw = _expect_table(raw, "instance", "instance")
    _reject_unknown_keys(inst_raw, _INSTANCE_KEYS, "instance")
    meta = InstanceMeta(
        name=_expect_str(inst_raw, "name", "instance", "Dokimasia"),
        timezone=_expect_str(inst_raw, "timezone", "instance", "UTC"),
        language=_expect_str(inst_raw, "language", "instance", "en"),
        public_url=_expect_str(inst_raw, "public_url", "instance", ""),
        state_dir=_expect_str(inst_raw, "state_dir", "instance", "/state"),
        dossier_dir=_expect_str(inst_raw, "dossier_dir", "instance", "/dossiers"),
        env_file=_expect_str(inst_raw, "env_file", "instance", ""),
        secrets_file=_expect_str(inst_raw, "secrets_file", "instance", ""),
    )

    mb_raw = _expect_table(raw, "mailboxes", "mailboxes")
    if not mb_raw:
        raise ValueError("instance.toml must define at least one [mailboxes.<label>] section")
    mailboxes: dict[str, MailboxEntry] = {}
    for label, section in mb_raw.items():
        if not isinstance(section, Mapping):
            raise ValueError(f"[mailboxes.{label}] must be a TOML table")
        sec_name = f"mailboxes.{label}"
        _reject_unknown_keys(section, _MAILBOX_KEYS, sec_name)
        if "address" not in section:
            raise ValueError(f"[{sec_name}] requires 'address'")
        a2a_raw = _expect_table(section, "a2a", f"{sec_name}.a2a")
        a2a_entries: dict[str, A2AAgentEntry] = {}
        for aname, asec in a2a_raw.items():
            if not isinstance(asec, Mapping):
                raise ValueError(f"[{sec_name}.a2a.{aname}] must be a TOML table")
            a_sec_name = f"{sec_name}.a2a.{aname}"
            _reject_unknown_keys(asec, _A2A_AGENT_KEYS, a_sec_name)
            if "endpoint" not in asec:
                raise ValueError(f"[{a_sec_name}] requires 'endpoint'")
            t_raw = asec.get("timeout_s", 10.0)
            if isinstance(t_raw, bool) or not isinstance(t_raw, (int, float)):
                raise ValueError(f"{a_sec_name}.timeout_s must be a number")
            norm_a = _norm_label(aname, f"{sec_name}.a2a")
            a2a_entries[norm_a] = A2AAgentEntry(
                name=norm_a,
                endpoint=_expect_str(asec, "endpoint", a_sec_name),
                token_env=_expect_str(asec, "token_env", a_sec_name, ""),
                privacy_tier=_expect_str(asec, "privacy_tier", a_sec_name, "entity_only"),
                timeout_s=float(t_raw),
                daily_budget=_expect_int(asec, "daily_budget", a_sec_name, 20),
            )
        enable_profile_guard = _expect_bool(section, "enable_profile_guard", sec_name, False)
        if "enable_profile_guard" in section:
            warn_key = (str(file_path), sec_name)
            if warn_key not in _WARNED_DEPRECATED_KEYS:
                _WARNED_DEPRECATED_KEYS.add(warn_key)
                log.warning(
                    "[%s].enable_profile_guard is deprecated and ignored (unified mode is active by default); "
                    "remove this key from instance.toml",
                    sec_name,
                )
        mailboxes[label] = MailboxEntry(
            label=label,
            address=_expect_str(section, "address", sec_name),
            config=_expect_str(section, "config", sec_name, ""),
            alert_recipient=_expect_str(section, "alert_recipient", sec_name, ""),
            role=_expect_str(section, "role", sec_name, "member"),
            enable_relation_v2=_expect_bool(section, "enable_relation_v2", sec_name, False),
            enable_profile_guard=enable_profile_guard,
            portal_only=_expect_bool(section, "portal_only", sec_name, False),
            own_domain=_expect_str(section, "own_domain", sec_name, ""),
            a2a=a2a_entries,
        )

    portal_raw = _expect_table(raw, "portal", "portal")
    _reject_unknown_keys(portal_raw, _PORTAL_KEYS, "portal")
    fa_raw = _expect_table(portal_raw, "forward_auth", "portal.forward_auth")
    _reject_unknown_keys(fa_raw, _FORWARD_AUTH_KEYS, "portal.forward_auth")
    forward_auth = ForwardAuthCfg(
        issuer=_expect_str(fa_raw, "issuer", "portal.forward_auth", ""),
        provider=_expect_str(fa_raw, "provider", "portal.forward_auth", "dokimasia-forward-auth"),
        uid_header=_expect_str(fa_raw, "uid_header", "portal.forward_auth", "X-Authentik-Uid"),
        trusted_proxy_ips=_expect_str_list(fa_raw, "trusted_proxy_ips", "portal.forward_auth"),
        proxy_cert_sha256=_expect_str(fa_raw, "proxy_cert_sha256", "portal.forward_auth", ""),
    )
    ts_raw = _expect_table(portal_raw, "tailscale", "portal.tailscale")
    _reject_unknown_keys(ts_raw, _TAILSCALE_AUTH_KEYS, "portal.tailscale")
    tailscale = TailscaleAuthCfg(
        trusted_proxy_ips=_expect_str_list(
            ts_raw, "trusted_proxy_ips", "portal.tailscale", ("127.0.0.1", "::1")
        ),
        login_header=_expect_str(ts_raw, "login_header", "portal.tailscale", "Tailscale-User-Login"),
    )
    bs_raw = _expect_table(portal_raw, "basic_session", "portal.basic_session")
    _reject_unknown_keys(bs_raw, _BASIC_SESSION_KEYS, "portal.basic_session")
    basic_session = BasicSessionAuthCfg(
        session_ttl_seconds=_expect_int(bs_raw, "session_ttl_seconds", "portal.basic_session", 43200),
        max_login_attempts=_expect_int(bs_raw, "max_login_attempts", "portal.basic_session", 10),
        lockout_window_seconds=_expect_int(bs_raw, "lockout_window_seconds", "portal.basic_session", 300),
    )
    principals_raw = _expect_table(portal_raw, "principals", "portal.principals")
    principals: dict[str, PortalPrincipalCfg] = {}
    for name, psec in principals_raw.items():
        if not isinstance(psec, Mapping):
            raise ValueError(f"[portal.principals.{name}] must be a TOML table")
        p_name = f"portal.principals.{name}"
        _reject_unknown_keys(psec, _PRINCIPAL_KEYS, p_name)
        manage_writes = (
            _expect_str_list(psec, "manage_writes", p_name)
            if "manage_writes" in psec else None
        )
        principals[name] = PortalPrincipalCfg(
            name=name,
            mailboxes=_expect_str_list(psec, "mailboxes", p_name),
            subject_env=_expect_str(psec, "subject_env", p_name, ""),
            login=_expect_str(psec, "login", p_name, ""),
            password_hash_env=_expect_str(psec, "password_hash_env", p_name, ""),
            manage_writes=manage_writes,
        )
    portal = PortalCfg(
        enabled=_expect_bool(portal_raw, "enabled", "portal", False),
        bind=_expect_str(portal_raw, "bind", "portal", "127.0.0.1"),
        port=_expect_int(portal_raw, "port", "portal", 8793),
        auth_mode=_expect_str(portal_raw, "auth_mode", "portal", "disabled"),
        forward_auth=forward_auth,
        tailscale=tailscale,
        basic_session=basic_session,
        principals=principals,
    )

    notif_raw = _expect_table(raw, "notifications", "notifications")
    _reject_unknown_keys(notif_raw, _NOTIFICATIONS_KEYS, "notifications")
    matrix_raw = _expect_table(notif_raw, "matrix", "notifications.matrix")
    _reject_unknown_keys(matrix_raw, _MATRIX_KEYS, "notifications.matrix")
    m_recips_raw = _expect_table(matrix_raw, "recipients", "notifications.matrix.recipients")
    matrix_recipients: dict[str, MatrixRecipientCfg] = {}
    for rkey, rsec in m_recips_raw.items():
        if not isinstance(rsec, Mapping):
            raise ValueError(f"[notifications.matrix.recipients.{rkey}] must be a TOML table")
        r_name = f"notifications.matrix.recipients.{rkey}"
        _reject_unknown_keys(rsec, _MATRIX_RECIPIENT_KEYS, r_name)
        matrix_recipients[_norm_label(rkey, "notifications.matrix.recipients")] = MatrixRecipientCfg(
            mxid=_expect_str(rsec, "mxid", r_name, ""),
            room_env=_expect_str(rsec, "room_env", r_name, ""),
            tier3_room_env=_expect_str(rsec, "tier3_room_env", r_name, ""),
        )
    matrix_cfg = MatrixNotifyCfg(
        homeserver=_expect_str(matrix_raw, "homeserver", "notifications.matrix", ""),
        user_env=_expect_str(matrix_raw, "user_env", "notifications.matrix", "DOKIMASIA_MATRIX_USER"),
        token_env=_expect_str(matrix_raw, "token_env", "notifications.matrix", "DOKIMASIA_MATRIX_ACCESS_TOKEN"),
        require_unencrypted=_expect_bool(matrix_raw, "require_unencrypted", "notifications.matrix", True),
        recipients=matrix_recipients,
    )
    recips_raw = _expect_table(notif_raw, "recipients", "notifications.recipients")
    recipient_cfgs: dict[str, RecipientNotifyCfg] = {}
    for rkey, rsec in recips_raw.items():
        if not isinstance(rsec, Mapping):
            raise ValueError(f"[notifications.recipients.{rkey}] must be a TOML table")
        r_name = f"notifications.recipients.{rkey}"
        _reject_unknown_keys(rsec, _RECIPIENT_NOTIFY_KEYS, r_name)
        if "backend" in rsec and "backends" in rsec:
            raise ValueError(f"{r_name}: specify either 'backend' or 'backends', not both")
        if "backends" in rsec:
            r_backends = _expect_str_list(rsec, "backends", r_name)
        elif "backend" in rsec:
            r_backends = (_expect_str(rsec, "backend", r_name, ""),)
        else:
            r_backends = ()
        recipient_cfgs[_norm_label(rkey, "notifications.recipients")] = RecipientNotifyCfg(
            backends=r_backends,
            push_min_severity=_expect_str(rsec, "push_min_severity", r_name, ""),
        )
    notifications = NotificationsCfg(
        backend=_expect_str(notif_raw, "backend", "notifications", "none"),
        push_min_severity=_expect_str(notif_raw, "push_min_severity", "notifications", "suspicious"),
        recipients=recipient_cfgs,
        digest_recipients=_expect_str_list(notif_raw, "digest_recipients", "notifications"),
        weekly_calibration_recipients=_expect_str_list(
            notif_raw, "weekly_calibration_recipients", "notifications"
        ),
        matrix=matrix_cfg,
        ntfy=_expect_table(notif_raw, "ntfy", "notifications.ntfy"),
        webhook=_expect_table(notif_raw, "webhook", "notifications.webhook"),
        telegram=_expect_table(notif_raw, "telegram", "notifications.telegram"),
    )

    telemetry_raw = _expect_table(raw, "telemetry", "telemetry")
    _reject_unknown_keys(telemetry_raw, frozenset({"enabled", "retention_days"}), "telemetry")
    telemetry = TelemetryCfg(**telemetry_raw)

    feat_raw = _expect_table(raw, "features", "features")
    _reject_unknown_keys(feat_raw, _FEATURES_KEYS, "features")
    rspamd_val = feat_raw.get("rspamd_headers", "auto")
    if not (isinstance(rspamd_val, bool) or rspamd_val == "auto"):
        raise ValueError(
            f"invalid features.rspamd_headers {rspamd_val!r}; expected 'auto', true, or false"
        )
    extractor_apparmor_explicit = "extractor_apparmor" in feat_raw
    second_opinion_ai = _expect_bool(feat_raw, "second_opinion_ai", "features", False)
    tier3_external_hook = _expect_bool(feat_raw, "tier3_external_hook", "features", False)
    if second_opinion_ai or tier3_external_hook:
        import logging as _logging
        _logging.getLogger(__name__).warning(
            "[features] legacy flags (second_opinion_ai=%s, tier3_external_hook=%s) are deprecated "
            "and ignored at runtime; Dokimasia uses the unified Stage-2 Investigator pipeline.",
            second_opinion_ai, tier3_external_hook,
        )
    features = FeaturesCfg(
        rspamd_headers=rspamd_val,
        attachment_extractor=_expect_bool(feat_raw, "attachment_extractor", "features", False),
        tactic_memory=_expect_bool(feat_raw, "tactic_memory", "features", False),
        public_intel_feeds=_expect_bool(feat_raw, "public_intel_feeds", "features", True),
        rdap_domain_age=_expect_bool(feat_raw, "rdap_domain_age", "features", True),
        virustotal=_expect_bool(feat_raw, "virustotal", "features", False),
        second_opinion_ai=second_opinion_ai,
        tier3_external_hook=tier3_external_hook,
        weekly_calibration=_expect_bool(feat_raw, "weekly_calibration", "features", False),
        operator_integrity=_expect_bool(feat_raw, "operator_integrity", "features", False),
        extractor_apparmor=_expect_str(feat_raw, "extractor_apparmor", "features", DEFAULT_EXTRACTOR_APPARMOR),
        conversation_profiles=_expect_bool(feat_raw, "conversation_profiles", "features", True),
        imap_context_enrichment=_expect_bool(feat_raw, "imap_context_enrichment", "features", True),
        imap_full_body_search=_expect_bool(feat_raw, "imap_full_body_search", "features", True),
        investigator_harness=_expect_bool(feat_raw, "investigator_harness", "features", True),
        auto_profile_backfill=_expect_bool(feat_raw, "auto_profile_backfill", "features", True),
        web_verification=_expect_bool(feat_raw, "web_verification", "features", False),
        a2a_agents=_expect_bool(feat_raw, "a2a_agents", "features", False),
        sent_watch=_expect_bool(feat_raw, "sent_watch", "features", True),
        deep_attachment_sandbox=_expect_bool(feat_raw, "deep_attachment_sandbox", "features", True),
    )

    brands_raw = _expect_table(raw, "brands", "brands")
    _reject_unknown_keys(brands_raw, _BRANDS_KEYS, "brands")
    brands = InstanceBrandsCfg(
        packs=_expect_str_list(brands_raw, "packs", "brands", ("global",)),
        custom_file=_expect_str(brands_raw, "custom_file", "brands", ""),
    )

    ws_raw = _expect_table(raw, "web_search", "web_search")
    _reject_unknown_keys(ws_raw, _WEB_SEARCH_KEYS, "web_search")
    ws_timeout = ws_raw.get("timeout_s", 4.0)
    if isinstance(ws_timeout, bool) or not isinstance(ws_timeout, (int, float)):
        raise ValueError("web_search.timeout_s must be a number")
    ws_provider = _expect_str(ws_raw, "provider", "web_search", "")
    web_search = InstanceWebSearchCfg(
        provider=ws_provider,
        base_url=_expect_str(ws_raw, "base_url", "web_search", ""),
        api_key_env=_expect_str(ws_raw, "api_key_env", "web_search", ""),
        allow_canonical_domain_fetch=_expect_bool(ws_raw, "allow_canonical_domain_fetch", "web_search", bool(ws_provider.strip())),
        daily_budget_per_mailbox=_expect_int(ws_raw, "daily_budget_per_mailbox", "web_search", 25),
        timeout_s=float(ws_timeout),
    )

    dp_raw = _expect_table(raw, "detection_packs", "detection_packs")
    _reject_unknown_keys(dp_raw, _DETECTION_PACKS_KEYS, "detection_packs")
    detection_packs = InstanceDetectionPacksCfg(
        saas_packs=_expect_str_list(dp_raw, "saas_packs", "detection_packs", ("saas_abuse_global",)),
        custom_saas_file=_expect_str(dp_raw, "custom_saas_file", "detection_packs", ""),
        tactic_packs=_expect_str_list(dp_raw, "tactic_packs", "detection_packs", ("tactics_community",)),
        custom_tactic_file=_expect_str(dp_raw, "custom_tactic_file", "detection_packs", ""),
        taxonomy_packs=_expect_str_list(
            dp_raw, "taxonomy_packs", "detection_packs",
            ("taxonomy_global", "taxonomy_nl", "taxonomy_de", "taxonomy_fr"),
        ),
        custom_taxonomy_file=_expect_str(dp_raw, "custom_taxonomy_file", "detection_packs", ""),
    )

    au_explicit = "auto_update" in raw
    au_raw = _expect_table(raw, "auto_update", "auto_update")
    _reject_unknown_keys(au_raw, _AUTO_UPDATE_KEYS, "auto_update")
    auto_update = AutoUpdateCfg(
        enabled=_expect_bool(au_raw, "enabled", "auto_update", False),
        channel=_expect_str(au_raw, "channel", "auto_update", "releases"),
        mode=_expect_str(au_raw, "mode", "auto_update", "notify_only"),
        check_interval_minutes=_expect_int(au_raw, "check_interval_minutes", "auto_update", 60),
        registry_prefix=_expect_str(au_raw, "registry_prefix", "auto_update", "ghcr.io/rvleij"),
        git_remote_url=_expect_str(au_raw, "git_remote_url", "auto_update", ""),
        backup_before_migration=_expect_bool(au_raw, "backup_before_migration", "auto_update", True),
        backup_retain=_expect_int(au_raw, "backup_retain", "auto_update", 5),
        settle_seconds=_expect_int(au_raw, "settle_seconds", "auto_update", 120),
        backup_timeout_seconds=_expect_int(au_raw, "backup_timeout_seconds", "auto_update", 1200),
    )

    pi_raw = _expect_table(raw, "passive_intel", "passive_intel")
    _reject_unknown_keys(pi_raw, _PASSIVE_INTEL_KEYS, "passive_intel")
    passive_intel = PassiveIntelCfg(
        rdap_daily_quota=_expect_int(pi_raw, "rdap_daily_quota", "passive_intel", 15),
        ct_daily_quota=_expect_int(pi_raw, "ct_daily_quota", "passive_intel", 20),
    )

    return InstanceConfig(
        instance=meta,
        mailboxes=mailboxes,
        portal=portal,
        notifications=notifications,
        features=features,
        telemetry=telemetry,
        passive_intel=passive_intel,
        brands=brands,
        web_search=web_search,
        detection_packs=detection_packs,
        auto_update=auto_update,
        auto_update_explicit=au_explicit,
        extractor_apparmor_explicit=extractor_apparmor_explicit,
        config_dir=file_path.parent,
    )


def has_explicit_instance(*, env: Mapping[str, str] | None = None) -> bool:
    """Return True when DOKIMASIA_INSTANCE_CONFIG is explicitly configured."""
    environ = os.environ if env is None else env
    return bool(str(environ.get(INSTANCE_CONFIG_ENV, "")).strip())


def current_instance(*, env: Mapping[str, str] | None = None) -> InstanceConfig:
    """Resolve the active InstanceConfig from DOKIMASIA_INSTANCE_CONFIG.

    Fail-closed: raises RuntimeError if DOKIMASIA_INSTANCE_CONFIG is unset/empty
    or points to a missing/invalid file.
    """
    environ = os.environ if env is None else env
    raw = str(environ.get(INSTANCE_CONFIG_ENV, "")).strip()
    if not raw:
        raise RuntimeError(
            f"{INSTANCE_CONFIG_ENV} is not set; point it at your instance.toml configuration file"
        )
    return load_instance(raw)


def scope_addresses(labels, *, inst: InstanceConfig | None = None) -> list[str]:
    """Map mailbox labels to canonical addresses using the active InstanceConfig."""
    cfg = inst if inst is not None else current_instance()
    return [cfg.address_for(lbl) for lbl in labels]


def label_for_mailbox(address: str, *, inst: InstanceConfig | None = None) -> str:
    """Map a canonical mailbox address to its configured label (raises KeyError if unknown)."""
    cfg = inst if inst is not None else current_instance()
    return cfg.label_for(address)


def display_name_for_mailbox(address: str, *, inst: InstanceConfig | None = None) -> str:
    """Human display label for read-only UI rendering (falls back to local-part)."""
    cfg = inst if inst is not None else (current_instance() if has_explicit_instance() else None)
    if cfg is not None:
        try:
            return cfg.label_for(address).capitalize()
        except KeyError:
            pass
    local = str(address or "").split("@", 1)[0].strip()
    return local.capitalize() if local else ""


def operator_mailbox(*, inst: InstanceConfig | None = None) -> str:
    """Primary operator mailbox address (first role='operator', else first mailbox)."""
    cfg = inst if inst is not None else current_instance()
    ops = cfg.operator_labels
    key = ops[0] if ops else cfg.mailbox_labels[0]
    return cfg.mailboxes[key].address


def portal_only_for_mailbox(address: str, *, inst: InstanceConfig | None = None) -> bool:
    """Return True if the configured mailbox is marked `portal_only = true`."""
    cfg = inst if inst is not None else (current_instance() if has_explicit_instance() else None)
    if cfg is None:
        return False
    try:
        lbl = cfg.label_for(address)
    except KeyError:
        return False
    return bool(cfg.mailboxes[lbl].portal_only)


def env_file_path(*, env: Mapping[str, str] | None = None, inst: InstanceConfig | None = None) -> str:
    """Resolve the .env file path (DOKIMASIA_ENV_FILE -> instance.env_file -> '')."""
    environ = os.environ if env is None else env
    direct = str(environ.get("DOKIMASIA_ENV_FILE", "")).strip()
    if direct:
        return direct
    if inst is not None:
        return inst.instance.env_file
    if has_explicit_instance(env=environ):
        return current_instance(env=environ).instance.env_file
    return ""


def secrets_file_path(*, env: Mapping[str, str] | None = None, inst: InstanceConfig | None = None) -> str:
    """Resolve the secrets env file path (DOKIMASIA_SECRETS_FILE -> instance.secrets_file -> '')."""
    environ = os.environ if env is None else env
    direct = str(environ.get("DOKIMASIA_SECRETS_FILE", "")).strip()
    if direct:
        return direct
    if inst is not None:
        return inst.instance.secrets_file
    if has_explicit_instance(env=environ):
        return current_instance(env=environ).instance.secrets_file
    return ""


