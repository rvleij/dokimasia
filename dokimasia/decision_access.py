"""Server-side mailbox authorization; no HTTP header or session is trusted here.

Construct Principal only from verified identity and server-selected provider
context. The expected context and account subjects come from operator-owned
configuration, not from a request. Scope queries *before* filtering/counting;
check the stored mailbox again before acting in the answer transaction.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
import base64
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from email.message import Message
from enum import Enum
import hashlib
from hashlib import sha256
import hmac
from hmac import compare_digest
import ipaddress
import json
import os
import re
import secrets
import ssl
import threading
import time
from types import MappingProxyType
import urllib.parse


class Permission(Enum):
    READ_DECISIONS = "read_decisions"
    ANSWER_DECISIONS = "answer_decisions"
    MANAGE_WRITES = "manage_writes"
    # List management is deliberately not granted by this ACL.
    MANAGE_LISTS = "manage_lists"


class RateLimitError(RuntimeError):
    """Raised when an IP exceeds the login failure rate limit."""


def _identifier(value: object) -> bool:
    return (isinstance(value, str) and 0 < len(value) <= 512
            and all(0x21 <= ord(char) <= 0x7e for char in value))


def _forward_auth_uid(value: object) -> bool:
    # Treat UID as opaque but reject whitespace, controls and joined fields.
    return isinstance(value, str) and _identifier(value) and ',' not in value


def _ip_matches(peer_ip: str, allowed: tuple[str, ...]) -> bool:
    try:
        addr = ipaddress.ip_address(peer_ip)
    except (TypeError, ValueError):
        return False
    for entry in allowed:
        try:
            if not isinstance(entry, str):
                continue
            if '/' in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return True
            elif addr == ipaddress.ip_address(entry):
                return True
        except (TypeError, ValueError):
            continue
    return False


def _is_loopback(peer_ip: object) -> bool:
    if not isinstance(peer_ip, str):
        return False
    try:
        return ipaddress.ip_address(peer_ip).is_loopback
    except ValueError:
        return False


def _is_loopback_host_header(headers: Message) -> bool:
    """True only if a single Host header targets localhost or a loopback IP (blocks DNS rebinding)."""
    hosts = headers.get_all("Host", [])
    if len(hosts) != 1:
        return False
    raw = hosts[0].strip()
    if not raw or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in raw):
        return False
    if any(ch in raw for ch in ("@", "/", "?", "#")):
        return False
    try:
        parsed = urllib.parse.urlsplit(f"http://{raw}")
        _ = parsed.port
    except ValueError:
        return False
    if parsed.username is not None or parsed.password is not None or parsed.path or parsed.query or parsed.fragment:
        return False
    hostname = (parsed.hostname or "").lower()
    return hostname == "localhost" or _is_loopback(hostname)


# ---------------------------------------------------------------------------
# Stdlib-only password hashing (hashlib.scrypt) for basic_session auth_mode
# ---------------------------------------------------------------------------
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_DUMMY_SCRYPT_SALT = b"dokimasia-dummy-salt-01"


def hash_password(
    password: str,
    *,
    salt: bytes | None = None,
    n: int = _SCRYPT_N,
    r: int = _SCRYPT_R,
    p: int = _SCRYPT_P,
) -> str:
    """Hash a plaintext password using stdlib hashlib.scrypt.

    Emits a Compose/shell-safe colon-delimited encoding (`scrypt:n:r:p:salt_hex:dk_hex`)
    so Docker Compose `env_file` variable interpolation never mangles hex segments.
    """
    if not isinstance(password, str) or not password:
        raise ValueError("password must be a non-empty string")
    if len(password.encode("utf-8")) > 1024:
        raise ValueError("password exceeds maximum length")
    if salt is None:
        salt = secrets.token_bytes(16)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise ValueError("salt must be at least 16 bytes")
    if not (1024 <= n <= 131072 and (n & (n - 1)) == 0):
        raise ValueError("scrypt n must be a power of 2 in 1024..131072")
    if not (1 <= r <= 16 and 1 <= p <= 8):
        raise ValueError("invalid scrypt r/p parameters")
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=bytes(salt),
        n=n,
        r=r,
        p=p,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    return f"scrypt:{n}:{r}:{p}:{bytes(salt).hex()}:{dk.hex()}"


def verify_password(password: str, encoded: str) -> bool:
    """Verify `password` against `scrypt:n:r:p:salt_hex:dk_hex` (or legacy `$`-delimited) in constant time."""
    if not isinstance(password, str) or not password or not isinstance(encoded, str):
        return False
    if len(password.encode("utf-8")) > 1024:
        return False
    raw = encoded.strip()
    if raw.startswith("scrypt:"):
        parts = raw.split(":")
    elif raw.startswith("scrypt$"):
        parts = raw.split("$")
    else:
        return False
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n, r, p = int(parts[1]), int(parts[2]), int(parts[3])
        salt = bytes.fromhex(parts[4])
        expected = bytes.fromhex(parts[5])
    except ValueError:
        return False
    if not (1024 <= n <= 131072 and (n & (n - 1)) == 0):
        return False
    if not (1 <= r <= 16 and 1 <= p <= 8):
        return False
    if len(salt) < 16 or len(expected) != _SCRYPT_DKLEN:
        return False
    try:
        actual = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n,
            r=r,
            p=p,
            maxmem=_SCRYPT_MAXMEM,
            dklen=_SCRYPT_DKLEN,
        )
    except ValueError:
        return False
    return compare_digest(actual, expected)


def provider_context_for_instance(inst) -> tuple[str, str]:
    """Return canonical (issuer, provider) for an InstanceConfig's portal.auth_mode."""
    mode = inst.portal.auth_mode
    if mode == "tailscale":
        return "https://tailscale.local", "dokimasia-tailscale"
    if mode == "basic_session":
        return "https://session.local", "dokimasia-basic-session"
    if mode == "local_single_user":
        return "https://loopback.local", "dokimasia-local-single-user"
    if mode == "disabled":
        return "https://disabled.invalid", "dokimasia-disabled"
    fa = inst.portal.forward_auth
    return fa.issuer or "https://localhost.invalid", fa.provider or "dokimasia-forward-auth"


@dataclass(frozen=True, slots=True)
class Principal:
    issuer: str
    provider: str
    subject: str

    def __post_init__(self):
        if not all(map(_identifier, (self.issuer, self.provider, self.subject))):
            raise ValueError("invalid decision principal")


_NO_MAILBOXES: frozenset[str] = frozenset()


@dataclass(frozen=True, slots=True, kw_only=True)
class DecisionAccess:
    """Operator-configured mailbox policy scoped to one issuer/provider pair.

    Missing account bindings grant nothing. Never derive these bindings from
    username, email, group, display name or alert routing.
    """
    issuer: str
    provider: str
    principals: Mapping[str, frozenset[str]] | None = None
    write_managers: Mapping[str, frozenset[str]] | None = None
    _bindings: Mapping[str, frozenset[str]] = field(init=False, repr=False, compare=False)
    _write_managers: Mapping[str, frozenset[str]] = field(init=False, repr=False, compare=False)

    def __post_init__(self):
        if not _identifier(self.issuer) or not _identifier(self.provider):
            raise ValueError("invalid decision provider context")
        bindings: dict[str, frozenset[str]] = {}
        if self.principals is not None:
            for subject, labels in self.principals.items():
                if not _identifier(subject):
                    raise ValueError("invalid decision account binding")
                if isinstance(labels, (str, bytes)):
                    raise ValueError("principal mailboxes must be an iterable of labels")
                norm = frozenset(str(m).strip().lower() for m in labels if str(m).strip())
                bindings[subject] = norm
        object.__setattr__(self, "_bindings", MappingProxyType(bindings))
        wm: dict[str, frozenset[str]] = {}
        if self.write_managers is not None:
            for subject, labels in self.write_managers.items():
                if not _identifier(subject):
                    raise ValueError("invalid write-manager account binding")
                if isinstance(labels, (str, bytes)):
                    raise ValueError("write_managers mailboxes must be an iterable of labels")
                allowed = bindings.get(subject, _NO_MAILBOXES)
                norm = frozenset(str(m).strip().lower() for m in labels if str(m).strip()) & allowed
                wm[subject] = norm
        object.__setattr__(self, "_write_managers", MappingProxyType(wm))

    @classmethod
    def from_instance(cls, inst, *, lookup=None, env: Mapping[str, str] | None = None) -> DecisionAccess:
        """Build a fail-closed DecisionAccess from an InstanceConfig."""
        environ = os.environ if env is None else env
        issuer, provider = provider_context_for_instance(inst)
        mode = inst.portal.auth_mode
        if not inst.portal.enabled or mode == "disabled":
            return cls(issuer=issuer, provider=provider, principals={}, write_managers={})
        bindings: dict[str, frozenset[str]] = {}
        write_managers: dict[str, frozenset[str]] = {}
        operator_labels = set(getattr(inst, "operator_labels", ()) or ())
        for cfg in inst.portal.principals.values():
            subject = ""
            if mode == "basic_session":
                subject = cfg.login.strip().lower()
            elif cfg.subject_env:
                subject = str(environ.get(cfg.subject_env, "")).strip()
                if not subject and lookup is not None:
                    subject = str(lookup(cfg.subject_env) or "").strip()
                if mode == "tailscale":
                    subject = subject.lower()
            elif cfg.login:
                subject = cfg.login.strip().lower() if mode == "tailscale" else cfg.login.strip()
            elif mode == "local_single_user":
                subject = cfg.name
            if not subject:
                continue
            if subject in bindings:
                raise ValueError("decision account bindings must be distinct")
            mb_set = frozenset(cfg.mailboxes)
            bindings[subject] = mb_set
            # Write resume/ack ACL: explicit manage_writes wins; otherwise operators and
            # local_single_user manage writes for their scoped mailboxes, while non-operator
            # principals default strictly to their own mailbox (cfg.name == mailbox label).
            # Delegated reviewers can pause (ANSWER_DECISIONS) but cannot resume/ack writes.
            if getattr(cfg, "manage_writes", None) is not None:
                write_managers[subject] = frozenset(cfg.manage_writes) & mb_set
            elif mode == "local_single_user" or bool(mb_set & operator_labels):
                write_managers[subject] = mb_set
            else:
                write_managers[subject] = frozenset({cfg.name}) & mb_set
        return cls(issuer=issuer, provider=provider, principals=bindings, write_managers=write_managers)

    def mailboxes(self, principal: Principal | None, permission: Permission) -> frozenset[str]:
        """Return scope for a specific operation, or the empty scope on denial."""
        if not isinstance(principal, Principal) or (
            principal.issuer, principal.provider
        ) != (self.issuer, self.provider):
            return _NO_MAILBOXES
        if permission is Permission.MANAGE_WRITES:
            for expected, boxes in self._write_managers.items():
                if compare_digest(principal.subject, expected):
                    return boxes
            return _NO_MAILBOXES
        if permission not in (Permission.READ_DECISIONS, Permission.ANSWER_DECISIONS):
            return _NO_MAILBOXES
        for expected, boxes in self._bindings.items():
            if compare_digest(principal.subject, expected):
                return boxes
        return _NO_MAILBOXES

    def allows(self, principal: Principal | None, permission: Permission, mailbox: str) -> bool:
        """Check a canonical mailbox from storage, not a form's claimed owner."""
        return isinstance(mailbox, str) and mailbox in self.mailboxes(principal, permission)


@dataclass(frozen=True, slots=True, kw_only=True)
class ForwardAuthIdentity:
    """Only for a dedicated listener behind the Dokimasia ForwardAuth router.

    The listener must require a verified client certificate (SSLContext with
    CERT_REQUIRED); the leaf pin limits it to the dedicated Traefik transport.
    No other router or unauthenticated path may use that transport/key. Supply
    the actual accepted socket, never request data or an X-Forwarded-* value.
    Issuer/provider describe the outpost policy selected by the operator.
    """

    issuer: str
    provider: str
    proxy_sha256: str
    uid_header: str = "X-Authentik-Uid"

    def __post_init__(self):
        if not _identifier(self.issuer) or not _identifier(self.provider):
            raise ValueError("invalid forward auth provider context")
        if not isinstance(self.proxy_sha256, str) or not re.fullmatch(
            r'[0-9a-f]{64}', self.proxy_sha256
        ):
            raise ValueError("invalid forward auth certificate pin")
        if not isinstance(self.uid_header, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', self.uid_header):
            raise ValueError("invalid forward auth uid header")

    def principal(self, connection: object, headers: Message) -> Principal | None:
        if not isinstance(connection, ssl.SSLSocket) or (
            not connection.server_side or connection.context.verify_mode != ssl.CERT_REQUIRED
        ):
            return None
        try:
            cert = connection.getpeercert(binary_form=True)
        except (OSError, ValueError):
            return None
        if not cert or not compare_digest(sha256(cert).hexdigest(), self.proxy_sha256):
            return None
        return _principal_from_uid(self.issuer, self.provider, headers, uid_header=self.uid_header)


@dataclass(frozen=True, slots=True, kw_only=True)
class PinnedProxyIdentity:
    """Use the socket peer and only the UID replaced by ForwardAuth."""

    issuer: str
    provider: str
    trusted_proxy_ips: tuple[str, ...] = ()
    uid_header: str = "X-Authentik-Uid"

    def __post_init__(self):
        if not _identifier(self.issuer) or not _identifier(self.provider):
            raise ValueError("invalid forward auth provider context")
        if isinstance(self.trusted_proxy_ips, (str, bytes)):
            raise ValueError("trusted_proxy_ips must be a tuple of IP/CIDR strings")
        frozen_ips = tuple(self.trusted_proxy_ips)
        if not all(isinstance(entry, str) for entry in frozen_ips):
            raise ValueError("trusted_proxy_ips entries must be strings")
        object.__setattr__(self, "trusted_proxy_ips", frozen_ips)
        if not isinstance(self.uid_header, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', self.uid_header):
            raise ValueError("invalid forward auth uid header")

    def principal(self, peer: tuple, headers: Message) -> Principal | None:
        if not peer or not isinstance(peer[0], str) or not _ip_matches(peer[0], self.trusted_proxy_ips):
            return None
        return _principal_from_uid(self.issuer, self.provider, headers, uid_header=self.uid_header)


def _principal_from_uid(
    issuer: str, provider: str, headers: Message, *, uid_header: str = "X-Authentik-Uid", lower: bool = False
) -> Principal | None:
    # Case-insensitive without selecting a winner among repeated fields.
    values = headers.get_all(uid_header, [])
    if len(values) != 1 or not _forward_auth_uid(values[0]):
        return None
    subject = values[0].lower() if lower else values[0]
    return Principal(issuer, provider, subject)


# ---------------------------------------------------------------------------
# Phase 3: Multi-mode fail-closed IdentityProvider hierarchy
# ---------------------------------------------------------------------------


class IdentityProvider(ABC):
    """Fail-closed portal request authenticator."""

    mode: str = ""
    allows_login_page: bool = False

    @abstractmethod
    def authenticate(
        self, connection: object, peer: tuple, headers: Message, *, now: float | None = None
    ) -> Principal | None:
        """Authenticate an HTTP request from socket/peer/headers, or return None."""


class ForwardAuthProvider(IdentityProvider):
    """Reverse-proxy ForwardAuth provider (trusted proxy IP/CIDR and/or mTLS cert pin)."""

    mode = "forward_auth"

    def __init__(
        self,
        *,
        issuer: str,
        provider: str,
        trusted_proxy_ips: tuple[str, ...] = (),
        proxy_cert_sha256: str = "",
        uid_header: str = "X-Authentik-Uid",
    ) -> None:
        if not trusted_proxy_ips and not proxy_cert_sha256:
            raise ValueError("ForwardAuthProvider requires trusted_proxy_ips or proxy_cert_sha256")
        self._ip_auth = (
            PinnedProxyIdentity(
                issuer=issuer,
                provider=provider,
                trusted_proxy_ips=trusted_proxy_ips,
                uid_header=uid_header,
            )
            if trusted_proxy_ips
            else None
        )
        self._mtls_auth = (
            ForwardAuthIdentity(
                issuer=issuer,
                provider=provider,
                proxy_sha256=proxy_cert_sha256,
                uid_header=uid_header,
            )
            if proxy_cert_sha256
            else None
        )

    def authenticate(
        self, connection: object, peer: tuple, headers: Message, *, now: float | None = None
    ) -> Principal | None:
        if self._mtls_auth is not None and self._ip_auth is not None:
            p_ip = self._ip_auth.principal(peer, headers)
            if p_ip is None:
                return None
            return self._mtls_auth.principal(connection, headers)
        if self._mtls_auth is not None:
            return self._mtls_auth.principal(connection, headers)
        return self._ip_auth.principal(peer, headers)


class TailscaleProvider(IdentityProvider):
    """Tailscale Serve provider: trusts Tailscale-User-Login strictly from loopback/trusted proxy."""

    mode = "tailscale"

    def __init__(
        self,
        *,
        issuer: str = "https://tailscale.local",
        provider: str = "dokimasia-tailscale",
        trusted_proxy_ips: tuple[str, ...] = ("127.0.0.1", "::1"),
        login_header: str = "Tailscale-User-Login",
    ) -> None:
        if not _identifier(issuer) or not _identifier(provider):
            raise ValueError("invalid tailscale provider context")
        if isinstance(trusted_proxy_ips, (str, bytes)) or not tuple(trusted_proxy_ips):
            raise ValueError("trusted_proxy_ips must be a non-empty sequence of IP/CIDR strings")
        if not isinstance(login_header, str) or not re.fullmatch(r'[A-Za-z0-9_-]{1,128}', login_header):
            raise ValueError("invalid tailscale login header")
        self.issuer = issuer
        self.provider = provider
        self.trusted_proxy_ips = tuple(trusted_proxy_ips)
        self.login_header = login_header

    def authenticate(
        self, connection: object, peer: tuple, headers: Message, *, now: float | None = None
    ) -> Principal | None:
        if not peer or not isinstance(peer[0], str) or not _ip_matches(peer[0], self.trusted_proxy_ips):
            return None
        return _principal_from_uid(
            self.issuer, self.provider, headers, uid_header=self.login_header, lower=True
        )


SESSION_COOKIE = "__Host-dokimasia-session"
PLAIN_SESSION_COOKIE = "dokimasia-session"
_MAX_RATE_TRACKED_IPS = 4096


class SessionAuthProvider(IdentityProvider):
    """Built-in scrypt + HMAC-signed HttpOnly cookie provider for LAN / VPN deployments."""

    mode = "basic_session"
    allows_login_page = True

    def __init__(
        self,
        *,
        issuer: str = "https://session.local",
        provider: str = "dokimasia-basic-session",
        login_hash_envs: Mapping[str, str],
        secret_resolver: Callable[[], bytes],
        verify_secrets_resolver: Callable[[], tuple[bytes, ...]] | None = None,
        hash_lookup: Callable[[str], str],
        session_ttl_seconds: int = 43200,
        max_login_attempts: int = 10,
        lockout_window_seconds: int = 300,
        secure: bool = True,
    ) -> None:
        if not _identifier(issuer) or not _identifier(provider):
            raise ValueError("invalid session auth provider context")
        self.issuer = issuer
        self.provider = provider
        normalized_map: dict[str, str] = {}
        for k, v in login_hash_envs.items():
            login = str(k).strip().lower()
            env_name = str(v).strip()
            if not login or not env_name:
                continue
            if not _forward_auth_uid(login):
                raise ValueError(f"invalid basic_session login identifier: {k!r}")
            normalized_map[login] = env_name
        self._login_hash_envs = MappingProxyType(normalized_map)
        self._secret_resolver = secret_resolver
        self._verify_secrets_resolver = verify_secrets_resolver
        self._hash_lookup = hash_lookup
        self.session_ttl_seconds = int(session_ttl_seconds)
        self.max_login_attempts = int(max_login_attempts)
        self.lockout_window_seconds = int(lockout_window_seconds)
        self.secure = bool(secure)
        self._lock = threading.Lock()
        self._failures: dict[str, list[float]] = {}

    @property
    def cookie_name(self) -> str:
        return SESSION_COOKIE if self.secure else PLAIN_SESSION_COOKIE

    def _password_digest(self, subject: str) -> str:
        hash_env = self._login_hash_envs.get(subject)
        if not hash_env:
            return ""
        encoded = str(self._hash_lookup(hash_env) or "").strip()
        if not encoded:
            return ""
        return sha256(encoded.encode("utf-8")).hexdigest()

    def _mac(self, key: bytes, subject: str, stamp: str, nonce: str, pw_digest: str) -> str:
        framed = json.dumps([self.issuer, self.provider, subject, stamp, nonce, pw_digest]).encode("utf-8")
        return hmac.new(key, b"decision-session-v1\0" + framed, sha256).hexdigest()

    def issue_session(self, subject: str, *, now: float | None = None) -> str:
        norm = str(subject or "").strip().lower()
        if not _forward_auth_uid(norm) or norm not in self._login_hash_envs:
            raise ValueError("invalid session subject")
        pw_digest = self._password_digest(norm)
        if not pw_digest:
            raise ValueError("missing password hash for session subject")
        key = self._secret_resolver()
        stamp = str(int(time.time() if now is None else now))
        nonce = secrets.token_hex(24)
        sub_b64 = base64.urlsafe_b64encode(norm.encode("utf-8")).decode("ascii").rstrip("=")
        mac = self._mac(key, norm, stamp, nonce, pw_digest)
        return ".".join((stamp, nonce, sub_b64, mac))

    def session_cookie_header(self, token: str) -> str:
        sec = " Secure;" if self.secure else ""
        return (
            f"{self.cookie_name}={token}; Path=/;{sec} HttpOnly; "
            f"SameSite=Lax; Max-Age={self.session_ttl_seconds}"
        )

    def clear_cookie_header(self) -> str:
        sec = " Secure;" if self.secure else ""
        return f"{self.cookie_name}=; Path=/;{sec} HttpOnly; SameSite=Lax; Max-Age=0"

    def _check_rate_limit(self, peer_ip: str, ts: float) -> None:
        cutoff = ts - self.lockout_window_seconds
        with self._lock:
            stamps = [t for t in self._failures.get(peer_ip, ()) if t > cutoff]
            if stamps:
                self._failures[peer_ip] = stamps
            elif peer_ip in self._failures:
                del self._failures[peer_ip]
            if len(stamps) >= self.max_login_attempts:
                raise RateLimitError("too many failed login attempts")

    def _record_failure(self, peer_ip: str, ts: float) -> None:
        cutoff = ts - self.lockout_window_seconds
        with self._lock:
            if len(self._failures) >= _MAX_RATE_TRACKED_IPS and peer_ip not in self._failures:
                # Prune expired entries; if still full, evict oldest bucket.
                for ip in [k for k, v in self._failures.items() if not any(t > cutoff for t in v)]:
                    del self._failures[ip]
                if len(self._failures) >= _MAX_RATE_TRACKED_IPS:
                    oldest = min(self._failures, key=lambda k: self._failures[k][-1])
                    del self._failures[oldest]
            stamps = [t for t in self._failures.get(peer_ip, ()) if t > cutoff]
            stamps.append(ts)
            self._failures[peer_ip] = stamps

    def _clear_failures(self, peer_ip: str) -> None:
        with self._lock:
            self._failures.pop(peer_ip, None)

    def authenticate_credentials(
        self, username: str, password: str, *, peer_ip: str = "", now: float | None = None
    ) -> Principal | None:
        ts = time.time() if now is None else float(now)
        bucket = peer_ip or "unknown"
        self._check_rate_limit(bucket, ts)
        # Uniformly reject empty or oversized passwords before user lookup (no timing leak).
        if not isinstance(password, str) or not password or len(password.encode("utf-8")) > 1024:
            self._record_failure(bucket, ts)
            return None
        login = str(username or "").strip().lower()
        hash_env = self._login_hash_envs.get(login)
        encoded = self._hash_lookup(hash_env) if hash_env else ""
        if not encoded:
            # Constant-time scrypt work to mitigate username enumeration.
            hashlib.scrypt(
                password.encode("utf-8"),
                salt=_DUMMY_SCRYPT_SALT,
                n=_SCRYPT_N,
                r=_SCRYPT_R,
                p=_SCRYPT_P,
                maxmem=_SCRYPT_MAXMEM,
                dklen=_SCRYPT_DKLEN,
            )
            self._record_failure(bucket, ts)
            return None
        if not verify_password(password, encoded):
            self._record_failure(bucket, ts)
            return None
        self._clear_failures(bucket)
        return Principal(self.issuer, self.provider, login)

    def authenticate(
        self, connection: object, peer: tuple, headers: Message, *, now: float | None = None
    ) -> Principal | None:
        candidates = []
        for line in headers.get_all("Cookie", []):
            for part in line.split(";"):
                name, _, value = part.strip().partition("=")
                if name.strip() == self.cookie_name:
                    candidates.append(value)
        if len(candidates) != 1:
            return None
        raw = candidates[0]
        if not re.fullmatch(r"[0-9]{1,12}\.[0-9a-f]{48}\.[A-Za-z0-9_-]{1,700}\.[0-9a-f]{64}", raw):
            return None
        stamp, nonce, sub_b64, digest = raw.split(".")
        try:
            pad = "=" * (-len(sub_b64) % 4)
            subject = base64.urlsafe_b64decode(sub_b64 + pad).decode("utf-8")
        except (ValueError, UnicodeError):
            return None
        if not _forward_auth_uid(subject) or subject not in self._login_hash_envs:
            return None
        ts = time.time() if now is None else float(now)
        age = ts - int(stamp)
        if not (0 <= age < self.session_ttl_seconds):
            return None
        pw_digest = self._password_digest(subject)
        if not pw_digest:
            return None
        try:
            keys = (
                self._verify_secrets_resolver()
                if self._verify_secrets_resolver is not None
                else (self._secret_resolver(),)
            )
        except Exception:
            return None
        if not any(compare_digest(digest, self._mac(key, subject, stamp, nonce, pw_digest)) for key in keys):
            return None
        return Principal(self.issuer, self.provider, subject)


_PROXY_FORWARDING_HEADERS = (
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "Forwarded",
    "X-Real-IP",
    "CF-Connecting-IP",
)


class SingleUserLocalProvider(IdentityProvider):
    """Explicit opt-in loopback-only single-user provider; refuses proxied & DNS-rebound requests."""

    mode = "local_single_user"

    def __init__(
        self,
        *,
        subject: str,
        issuer: str = "https://loopback.local",
        provider: str = "dokimasia-local-single-user",
    ) -> None:
        if not all(map(_identifier, (issuer, provider, subject))):
            raise ValueError("invalid local single-user provider context")
        self.issuer = issuer
        self.provider = provider
        self.subject = subject

    def authenticate(
        self, connection: object, peer: tuple, headers: Message, *, now: float | None = None
    ) -> Principal | None:
        if not peer or not _is_loopback(peer[0]):
            return None
        # Require a single loopback Host header to defeat localhost DNS rebinding.
        if not _is_loopback_host_header(headers):
            return None
        # Never accept a request forwarded through a reverse proxy in front of localhost.
        for hdr in _PROXY_FORWARDING_HEADERS:
            if headers.get_all(hdr):
                return None
        return Principal(self.issuer, self.provider, self.subject)


def identity_provider_from_instance(
    inst,
    acl: DecisionAccess,
    *,
    secret_resolver: Callable[[], bytes] | None = None,
    verify_secrets_resolver: Callable[[], tuple[bytes, ...]] | None = None,
    hash_lookup: Callable[[str], str] | None = None,
    secure: bool = True,
) -> IdentityProvider | None:
    """Build the fail-closed IdentityProvider for an InstanceConfig."""
    portal = inst.portal
    if not portal.enabled or portal.auth_mode == "disabled":
        return None
    mode = portal.auth_mode
    if mode == "forward_auth":
        fa = portal.forward_auth
        return ForwardAuthProvider(
            issuer=acl.issuer,
            provider=acl.provider,
            trusted_proxy_ips=fa.trusted_proxy_ips,
            proxy_cert_sha256=fa.proxy_cert_sha256,
            uid_header=fa.uid_header,
        )
    if mode == "tailscale":
        ts = portal.tailscale
        return TailscaleProvider(
            issuer=acl.issuer,
            provider=acl.provider,
            trusted_proxy_ips=ts.trusted_proxy_ips,
            login_header=ts.login_header,
        )
    if mode == "basic_session":
        if secret_resolver is None or hash_lookup is None:
            raise ValueError("basic_session requires secret_resolver and hash_lookup")
        bs = portal.basic_session
        login_hash_envs = {
            cfg.login.strip().lower(): cfg.password_hash_env.strip()
            for cfg in portal.principals.values()
            if cfg.login.strip() and cfg.password_hash_env.strip()
        }
        return SessionAuthProvider(
            issuer=acl.issuer,
            provider=acl.provider,
            login_hash_envs=login_hash_envs,
            secret_resolver=secret_resolver,
            verify_secrets_resolver=verify_secrets_resolver,
            hash_lookup=hash_lookup,
            session_ttl_seconds=bs.session_ttl_seconds,
            max_login_attempts=bs.max_login_attempts,
            lockout_window_seconds=bs.lockout_window_seconds,
            secure=secure,
        )
    if mode == "local_single_user":
        if len(portal.principals) != 1:
            return None
        only = next(iter(portal.principals.values()))
        if only.subject_env:
            subject = os.environ.get(only.subject_env, "").strip()
            if not subject and hash_lookup is not None:
                subject = str(hash_lookup(only.subject_env) or "").strip()
            if not subject:
                return None
        else:
            subject = only.login.strip() or only.name
        return SingleUserLocalProvider(
            subject=subject,
            issuer=acl.issuer,
            provider=acl.provider,
        )
    raise ValueError(f"unsupported portal.auth_mode: {mode!r}")


if __name__ == "__main__":
    import argparse
    import getpass
    import sys

    parser = argparse.ArgumentParser(description="Dokimasia portal identity utilities.")
    parser.add_argument(
        "--hash-password",
        action="store_true",
        help="Read a password from TTY/stdin and print a Compose-safe scrypt hash suitable for .env or secrets.env.",
    )
    args = parser.parse_args()
    if args.hash_password:
        pw = getpass.getpass("Password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
        if not pw:
            print("error: empty password", file=sys.stderr)
            raise SystemExit(2)
        print(hash_password(pw))
    else:
        parser.print_help()
