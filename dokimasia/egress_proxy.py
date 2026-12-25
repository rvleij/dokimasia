"""Default-on two-path constrained egress proxy and bounded local DNS forwarder.

Security architecture (Point 3 / PR 3.5):
- Runs with ZERO mail, LLM, DB, portal, or notification secrets (`read_only: true`,
  `cap_drop: [ALL]`, non-root UID 10001).
- Bridges `egress_net` (`internal: true`) <-> `worker_egress` as the sole outbound hop
  for `dokimasia` / `dokimasia-<label>`, `ops`, `watchdog`, and `admin`.
- Per-client separation: 4 distinct listeners (`:3128` worker, `:3129` ops, `:3130`
  watchdog, `:3131` admin) with unique per-role `Proxy-Authorization` nonces.
- Path A (Static config-derived allowlist): exact `(host, port)` match for `CONNECT`
  tunnels and plain HTTP forwarding (for LAN Ollama / local HTTP LLM endpoints).
  Zero wildcard `*:443`. Blocks all RFC1918/loopback/link-local/ULA/IPv4-mapped/
  metadata IPs unless the exact `(host, port)` is explicitly marked `allow_private`
  in `.egress-allowlist.json` (and ALWAYS blocks cloud metadata / link-local /
  unspecified ranges). Supports optional `DOKIMASIA_UPSTREAM_PROXY` chaining with
  automatic bypass for configured LAN endpoints.
- Path B (Worker-only `GET`-only public fetch broker: `POST /fetch/public-get`):
  originates outbound HTTPS `GET` inside the proxy for `sender_website` and `rdap`
  lookups with strict URL/path/query/redirect/size/rate enforcement, DNS resolved
  inside the proxy, EVERY returned IP verified strictly public unicast, and TLS
  pinned to the validated IP with SNI & certificate verification.
- Built-in bounded DNS forwarder (UDP + TCP, NO DoH): forwards strictly to upstream
  resolvers from `/etc/resolv.conf` (respecting Pi-hole, AdGuard Home, Unbound, LAN
  DNS), permitting only `OPCODE=0`, `QDCOUNT=1`, `QCLASS=IN`, `QTYPE` in
  `{A, AAAA, TXT, MX, CNAME, NS, CAA, SOA}`, EDNS0 <= 4096B with automatic TCP
  fallback on `TC=1`, QNAME <= 253 chars, and per-client rate caps; rejects
  `ANY`/`AXFR`/`IXFR`/`NULL`/malformed queries with `REFUSED`.
"""
from __future__ import annotations

import argparse
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from functools import lru_cache
import hmac
import http.client
import ipaddress
from itertools import count
import json
import logging
import os
from pathlib import Path
import re
import selectors
import signal
import socket
import socketserver
import ssl
import struct
import threading
import time
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

from . import rdap

log = logging.getLogger("dokimasia.egress_proxy")

ROLES: tuple[str, ...] = ("worker", "ops", "watchdog", "admin")
DEFAULT_ROLE_PORTS: dict[str, int] = {
    "worker": 3128,
    "ops": 3129,
    "watchdog": 3130,
    "admin": 3131,
}
DEFAULT_DNS_PORT = 5353
TOKEN_ENV_BY_ROLE: dict[str, str] = {
    "worker": "DOKIMASIA_EGRESS_TOKEN_WORKER",
    "ops": "DOKIMASIA_EGRESS_TOKEN_OPS",
    "watchdog": "DOKIMASIA_EGRESS_TOKEN_WATCHDOG",
    "admin": "DOKIMASIA_EGRESS_TOKEN_ADMIN",
}

CANONICAL_WEBSITE_PATHS: frozenset[str] = frozenset({
    "/",
    "/contact",
    "/over-ons",
    "/about",
    "/betalen",
    "/factuur",
    "/impressum",
})
_REDIRECT_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_WEBSITE_BYTES = 262_144
_MAX_RDAP_BYTES = 65_536
_MAX_WEBSITE_REDIRECTS = 2
_MAX_RDAP_REDIRECTS = rdap.MAX_REFERRALS
_MAX_BROKER_REQ_BYTES = 4_096
_MAX_HTTP_HEADER_BYTES = 32_768
_MAX_HTTP_BODY_BYTES = 16 * 1024 * 1024  # 16 MiB cap on Path A plain-HTTP LLM requests
_CONNECT_IDLE_TIMEOUT_S = 1800.0  # 30 min so IMAP IDLE sessions stay alive
_CONNECT_UPSTREAM_TIMEOUT_S = 15.0
_FETCH_TIMEOUT_S = 8.0
_MAX_CONNECT_ATTEMPTS = 8
_ALTERNATE_DELAY_S = 1.0  # leave time for a second family even for short RDAP requests
_DNS_SLOTS = threading.BoundedSemaphore(16)
_DNS_POOL = ThreadPoolExecutor(max_workers=16, thread_name_prefix="egress-resolve")
_FETCH_HOURLY_LIMIT_PER_MAILBOX = 60
_FETCH_DAILY_LIMIT_PER_MAILBOX = 200
_DNS_ALLOWED_QTYPES: frozenset[int] = frozenset({
    1,    # A
    2,    # NS
    5,    # CNAME
    6,    # SOA
    15,   # MX
    16,   # TXT
    28,   # AAAA
    257,  # CAA
})
_DNS_MAX_UDP_BYTES = 4096
_DNS_MAX_TCP_BYTES = 65535
_DNS_MAX_LABELS = 16
_DNS_MAX_NAME_LEN = 253
_DNS_RATE_WINDOW_S = 60.0
_DNS_RATE_LIMIT_PER_CLIENT = 180
_DNS_UPSTREAM_TIMEOUT_S = 3.0
_RDAP_PATH_RE = re.compile(r"^/domain/([a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)$")
_HOST_CLEAN_RE = re.compile(r"^[a-z0-9._:-]+$")
_CLOUD_METADATA_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fd00:ec2::254/128"),
    ipaddress.ip_network("100.100.100.200/32"),
)


@dataclass(frozen=True)
class AllowEntry:
    host: str
    port: int
    allow_private: bool = False


@dataclass
class EgressPolicy:
    """Immutable-per-load egress policy loaded from `.egress-allowlist.json`."""

    role_entries: dict[str, dict[tuple[str, int], AllowEntry]] = field(default_factory=dict)
    known_mailboxes: frozenset[str] = field(default_factory=frozenset)

    def lookup(self, role: str, host: str, port: int) -> AllowEntry | None:
        norm_host = normalize_host(host)
        if not norm_host or not (1 <= int(port) <= 65535):
            return None
        return self.role_entries.get(role, {}).get((norm_host, int(port)))


def normalize_host(host: str) -> str:
    raw = str(host or "").strip().lower()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    raw = raw.rstrip(".")
    if not raw or len(raw) > 253 or any(ch in raw for ch in ("\r", "\n", "\x00", "\t", " ", "/", "@", "*")):
        return ""
    if not _HOST_CLEAN_RE.fullmatch(raw):
        return ""
    return raw


def load_policy(path: Path | None) -> EgressPolicy:
    """Load `.egress-allowlist.json` fail-closed (missing or invalid -> empty allowlist)."""
    role_entries: dict[str, dict[tuple[str, int], AllowEntry]] = {r: {} for r in ROLES}
    if path is None or not path.is_file():
        return EgressPolicy(role_entries=role_entries)
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        log.warning("egress allowlist unreadable (%s); failing closed with empty allowlist", type(exc).__name__)
        return EgressPolicy(role_entries=role_entries)
    if not isinstance(raw, dict):
        return EgressPolicy(role_entries=role_entries)
    roles_obj = raw.get("roles")
    if not isinstance(roles_obj, dict):
        return EgressPolicy(role_entries=role_entries)
    for role in ROLES:
        items = roles_obj.get(role) or []
        if not isinstance(items, list):
            continue
        bucket = role_entries[role]
        for item in items:
            if not isinstance(item, dict):
                continue
            host = normalize_host(item.get("host", ""))
            try:
                port = int(item.get("port", 0))
            except (TypeError, ValueError):
                continue
            if not host or not (1 <= port <= 65535):
                continue
            allow_priv = bool(item.get("allow_private", False))
            key = (host, port)
            existing = bucket.get(key)
            if existing is None or (allow_priv and not existing.allow_private):
                bucket[key] = AllowEntry(host=host, port=port, allow_private=allow_priv)
    mbs_raw = raw.get("mailboxes")
    known_mbs = (
        frozenset(str(k).strip().lower() for k in mbs_raw if str(k).strip())
        if isinstance(mbs_raw, dict)
        else frozenset()
    )
    return EgressPolicy(role_entries=role_entries, known_mailboxes=known_mbs)


def _unwrap_ip(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    s = str(raw_ip or "").strip()
    if not s or "%" in s:
        return None
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def is_strictly_public_ip(raw_ip: str) -> bool:
    """Return True ONLY for globally routable public unicast IPs (blocks RFC1918/loopback/ULA/mapped/metadata)."""
    s = str(raw_ip or "").strip()
    if not s or "%" in s:
        return False
    if s.startswith("[") and s.endswith("]"):
        s = s[1:-1]
    try:
        orig = ipaddress.ip_address(s)
    except ValueError:
        return False
    eff: ipaddress.IPv4Address | ipaddress.IPv6Address = orig
    if isinstance(orig, ipaddress.IPv6Address):
        if orig.ipv4_mapped is not None:
            eff = orig.ipv4_mapped
        else:
            if orig.sixtofour is not None and not is_strictly_public_ip(str(orig.sixtofour)):
                return False
            if orig.teredo is not None:
                srv, cli = orig.teredo
                if not (is_strictly_public_ip(str(srv)) and is_strictly_public_ip(str(cli))):
                    return False
    for net in _CLOUD_METADATA_NETS:
        if eff.version == net.version and eff in net:
            return False
    return bool(
        eff.is_global
        and not (
            eff.is_private
            or eff.is_loopback
            or eff.is_link_local
            or eff.is_multicast
            or eff.is_reserved
            or eff.is_unspecified
        )
    )


def is_allowed_ip(raw_ip: str, *, allow_private: bool, allow_loopback: bool = False) -> bool:
    """Validate an IP for Path A: always block metadata/link-local/multicast/unspecified;
    reject loopback by default (prevents container-self SSRF); allow RFC1918/ULA only if configured."""
    eff = _unwrap_ip(raw_ip)
    if eff is None:
        return False
    for net in _CLOUD_METADATA_NETS:
        if eff.version == net.version and eff in net:
            return False
    if eff.is_multicast or eff.is_unspecified or eff.is_link_local:
        return False
    # Check original raw_ip so IPv6 sixtofour/teredo embedded-private checks always execute
    if is_strictly_public_ip(raw_ip):
        return True
    if not allow_private:
        return False
    if eff.is_loopback:
        return bool(allow_loopback)
    # Explicitly configured LAN endpoint (RFC1918 / IPv6 ULA — e.g. LAN Ollama, LAN IMAP, Docker fixture)
    return bool(eff.is_private)


def resolve_host_ips(
    host: str,
    port: int,
    *,
    resolver: Callable[..., list[Any]] | None = None,
) -> list[tuple[int, str]]:
    """Resolve `host` to `(family, ip_str)` pairs without duplicates."""
    fn = resolver if resolver is not None else socket.getaddrinfo
    infos = fn(host, int(port), socket.AF_UNSPEC, socket.SOCK_STREAM)
    seen: set[str] = set()
    out: list[tuple[int, str]] = []
    for info in infos:
        family = info[0]
        sockaddr = info[4]
        ip_str = str(sockaddr[0])
        if ip_str not in seen:
            seen.add(ip_str)
            out.append((family, ip_str))
    return out


def parse_upstream_proxy(raw_url: str) -> dict[str, Any] | None:
    """Parse optional `DOKIMASIA_UPSTREAM_PROXY` URL (http://[user:pass@]host:port)."""
    s = str(raw_url or "").strip()
    if not s:
        return None
    parsed = urlsplit(s)
    if parsed.scheme not in ("http", ""):
        raise ValueError("DOKIMASIA_UPSTREAM_PROXY must use http:// scheme")
    host = normalize_host(parsed.hostname or "")
    port = parsed.port or 8080
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid DOKIMASIA_UPSTREAM_PROXY host or port")
    auth_header = ""
    if parsed.username is not None or parsed.password is not None:
        raw_creds = f"{parsed.username or ''}:{parsed.password or ''}".encode("utf-8")
        auth_header = "Basic " + base64.b64encode(raw_creds).decode("ascii")
    return {"host": host, "port": port, "auth_header": auth_header}


def _check_role_auth(
    role: str,
    expected_token: str,
    require_auth: bool,
    headers: dict[str, str],
) -> bool:
    """Verify per-role proxy token via constant-time comparison."""
    if not require_auth and not expected_token:
        return True
    if not expected_token:
        # Fail closed when auth is required but token was not provisioned
        return False

    direct = headers.get("x-dokimasia-egress-token", "").strip()
    if direct and hmac.compare_digest(direct, expected_token):
        return True

    hdr = headers.get("proxy-authorization", "").strip()
    if not hdr:
        hdr = headers.get("authorization", "").strip()
    if not hdr:
        return False
    scheme, _, param = hdr.partition(" ")
    scheme_l = scheme.lower()
    param = param.strip()
    if scheme_l == "bearer":
        return bool(param) and hmac.compare_digest(param, expected_token)
    if scheme_l == "basic":
        try:
            decoded = base64.b64decode(param.encode("ascii"), validate=True).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        user, token = decoded.split(":", 1)
        if user and user != role:
            return False
        return hmac.compare_digest(token, expected_token)
    return False


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("egress connection deadline expired")
    return remaining


def _resolve_before(host: str, port: int, deadline: float, resolver=None) -> list[tuple[int, str]]:
    """Bound the caller's wait and the number of outstanding blocking getaddrinfo calls."""
    if not _DNS_SLOTS.acquire(timeout=_remaining(deadline)):
        raise TimeoutError("egress resolver busy")
    try:
        job = _DNS_POOL.submit(resolve_host_ips, host, port, resolver=resolver)
    except BaseException:
        _DNS_SLOTS.release()
        raise
    job.add_done_callback(lambda _: _DNS_SLOTS.release())
    return job.result(timeout=_remaining(deadline))


@lru_cache(maxsize=256)
def _rotation(_key: int):
    # Keep only a bounded counter per hashed answer set, never reusable DNS pins.
    return count()


def _ordered_ips(host: str, port: int, resolved: list[tuple[int, str]]) -> list[str]:
    """Rotate fresh DNS answers, alternating families before trying more of the same."""
    if not resolved:
        raise OSError("no egress addresses")
    if len(resolved) == 1:
        return [resolved[0][1]]
    offset = next(_rotation(hash((host, port, tuple(resolved))))) % len(resolved)
    rotated = resolved[offset:] + resolved[:offset]
    first = rotated[0][0]
    primary = deque(ip for family, ip in rotated if family == first)
    alternate = deque(ip for family, ip in rotated if family != first)
    ordered = []
    while primary or alternate:
        if primary:
            ordered.append(primary.popleft())
        if alternate:
            ordered.append(alternate.popleft())
    return ordered[:_MAX_CONNECT_ATTEMPTS]


class _ProxyRejected(OSError):
    """A policy or authentication refusal must never be retried on another address."""


def _connect_candidates(host, port, resolved, deadline, connect):
    """Try validated addresses within one budget, only before application data is sent."""
    ips = _ordered_ips(host, port, resolved)
    for index, ip in enumerate(ips):
        timeout = _remaining(deadline)
        last = index == len(ips) - 1
        if not last:
            timeout = min(_ALTERNATE_DELAY_S, timeout / 2)
        try:
            return connect(ip, timeout)
        except (ssl.SSLCertVerificationError, _ProxyRejected):
            raise
        except OSError:
            if last:
                raise


def _open_upstream_connect_tunnel(
    upstream: dict[str, Any],
    target_host: str,
    target_port: int,
    *,
    timeout: float = _CONNECT_UPSTREAM_TIMEOUT_S,
) -> socket.socket:
    """Open an HTTP CONNECT tunnel through `DOKIMASIA_UPSTREAM_PROXY`."""
    deadline = time.monotonic() + timeout
    host, port = upstream["host"], upstream["port"]
    resolved = _resolve_before(host, port, deadline)
    # The explicitly configured corporate proxy can be a local service.
    if any(not is_allowed_ip(ip, allow_private=True, allow_loopback=True) for _, ip in resolved):
        raise _ProxyRejected("invalid upstream proxy address")

    def connect(ip, budget):
        return _connect_proxy_address(ip, port, target_host, target_port, upstream.get("auth_header"), budget)

    return _connect_candidates(host, port, resolved, deadline, connect)


def _connect_proxy_address(ip, port, target_host, target_port, auth_header, timeout):
    deadline = time.monotonic() + timeout
    sock = socket.create_connection((ip, port), timeout=timeout)
    try:
        target = f"[{target_host}]:{target_port}" if ":" in target_host else f"{target_host}:{target_port}"
        req_lines = [
            f"CONNECT {target} HTTP/1.1",
            f"Host: {target}",
            "Proxy-Connection: Keep-Alive",
        ]
        if auth_header:
            req_lines.append(f"Proxy-Authorization: {auth_header}")
        sock.settimeout(_remaining(deadline))
        sock.sendall(("\r\n".join(req_lines) + "\r\n\r\n").encode("ascii"))
        # Read 1 byte at a time until \r\n\r\n so coalesced post-header bytes are never consumed.
        buf = bytearray()
        while not buf.endswith(b"\r\n\r\n"):
            sock.settimeout(_remaining(deadline))
            chunk = sock.recv(1)
            if not chunk:
                raise OSError("upstream proxy closed during CONNECT")
            buf.extend(chunk)
            if len(buf) > _MAX_HTTP_HEADER_BYTES:
                raise OSError("upstream proxy response headers too large")
        status_line = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
        parts = status_line.split(" ", 2)
        if len(parts) >= 2 and parts[1] in ("502", "503", "504"):
            raise OSError("upstream proxy unavailable")
        if len(parts) < 2 or parts[1] != "200":
            raise _ProxyRejected("upstream proxy rejected CONNECT")
        return sock
    except BaseException:
        sock.close()
        raise


class _FetchRateLimiter:
    """Bounded per-mailbox + global hourly & daily rate limiter for Path B public-get."""

    def __init__(
        self,
        *,
        hourly_limit: int = _FETCH_HOURLY_LIMIT_PER_MAILBOX,
        daily_limit: int = _FETCH_DAILY_LIMIT_PER_MAILBOX,
        known_mailboxes: frozenset[str] = frozenset(),
        global_hourly_limit: int | None = None,
        global_daily_limit: int | None = None,
    ) -> None:
        self.hourly_limit = max(1, int(hourly_limit))
        self.daily_limit = max(1, int(daily_limit))
        self.known_mailboxes = frozenset(m.strip().lower() for m in known_mailboxes if m and m.strip())
        mult = max(2, len(self.known_mailboxes) + 1)
        self.global_hourly_limit = max(self.hourly_limit, int(global_hourly_limit or (self.hourly_limit * mult)))
        self.global_daily_limit = max(self.daily_limit, int(global_daily_limit or (self.daily_limit * mult)))
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = {}
        self._global_hits: deque[float] = deque()

    def _bucket_key(self, mailbox_key: str) -> str:
        norm = (mailbox_key or "").strip().lower()[:128]
        if self.known_mailboxes:
            return norm if norm in self.known_mailboxes else "_unknown"
        if not norm:
            return "_default"
        if norm in self._hits or len(self._hits) < 64:
            return norm
        return "_unknown"

    def allow(self, mailbox_key: str, *, now: float | None = None) -> bool:
        t = time.monotonic() if now is None else float(now)
        key = self._bucket_key(mailbox_key)
        day_cutoff = t - 86400.0
        hour_cutoff = t - 3600.0
        with self._lock:
            while self._global_hits and self._global_hits[0] < day_cutoff:
                self._global_hits.popleft()
            if len(self._global_hits) >= self.global_daily_limit:
                return False
            if sum(1 for ts in self._global_hits if ts >= hour_cutoff) >= self.global_hourly_limit:
                return False

            dq = self._hits.setdefault(key, deque())
            while dq and dq[0] < day_cutoff:
                dq.popleft()
            if len(dq) >= self.daily_limit:
                return False
            if sum(1 for ts in dq if ts >= hour_cutoff) >= self.hourly_limit:
                return False
            dq.append(t)
            self._global_hits.append(t)
            return True


class _PinnedTLSConnection(http.client.HTTPSConnection):
    """Connect to a validated IP directly or through a tunnel, retaining the hostname for TLS."""

    def __init__(
        self,
        *,
        server_hostname: str,
        pinned_ip: str,
        port: int = 443,
        upstream_proxy: dict[str, Any] | None = None,
        timeout: float = _FETCH_TIMEOUT_S,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        ctx = ssl_context if ssl_context is not None else ssl.create_default_context()
        super().__init__(host=server_hostname, port=port, timeout=timeout, context=ctx)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname
        self._upstream_proxy = upstream_proxy

    def connect(self) -> None:
        if not is_strictly_public_ip(self._pinned_ip):
            raise OSError("missing or non-public pinned IP")
        deadline = time.monotonic() + self.timeout
        if self._upstream_proxy is not None:
            raw_sock = _open_upstream_connect_tunnel(
                self._upstream_proxy,
                self._pinned_ip,
                self.port,
                timeout=self.timeout or _FETCH_TIMEOUT_S,
            )
        else:
            raw_sock = socket.create_connection((self._pinned_ip, self.port), self.timeout)
        try:
            raw_sock.settimeout(_remaining(deadline))
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except BaseException:
            raw_sock.close()
            raise


def _public_get_response(host, path, headers, resolved, deadline, max_bytes, upstream_proxy, ssl_context, https_fetch):
    if https_fetch is not None:
        # The synthetic transport models a connection failure with OSError.
        return _connect_candidates(host, 443, resolved, deadline,
                                   lambda ip, timeout: https_fetch(ip, host, path, timeout, headers))

    context = ssl_context if ssl_context is not None else ssl.create_default_context()

    def connect(ip, timeout):
        conn = _PinnedTLSConnection(server_hostname=host, pinned_ip=ip, upstream_proxy=upstream_proxy,
                                    timeout=timeout, ssl_context=context)
        conn.connect()
        return conn

    # Connection setup includes TLS, but the request itself must never be replayed.
    conn = _connect_candidates(host, 443, resolved, deadline, connect)
    sock = conn.sock

    def expire():
        # A socket timeout alone resets on every read of a slow response.
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    try:
        timer = threading.Timer(_remaining(deadline), expire)
        timer.daemon = True
        timer.start()
        try:
            sock.settimeout(_remaining(deadline))
            conn.request("GET", path, headers=headers)
            with conn.getresponse() as resp:
                return int(resp.status), dict(resp.getheaders()), resp.read(max_bytes + 1)
        except (OSError, http.client.HTTPException):
            _remaining(deadline)
            raise
        finally:
            timer.cancel()
    finally:
        conn.close()


def _validate_path_b_url(
    url: str,
    *,
    purpose: str,
    expected_domain: str = "",
    hop: int = 0,
    requested_rdap_domain: str = "",
) -> tuple[bool, str, str, str, str]:
    """Validate URL for Path B `GET`-only broker.

    Returns `(ok, reason, host, path, canonical_url)`.
    """
    if purpose not in ("sender_website", "rdap"):
        return False, "invalid_purpose", "", "", ""
    s = str(url or "").strip()
    if not s or len(s) > 2048 or any(ch in s for ch in ("\r", "\n", "\x00", "\t", " ")):
        return False, "invalid_url", "", "", ""
    try:
        parsed = urlsplit(s)
        port = parsed.port
    except ValueError:
        return False, "invalid_url", "", "", ""
    if parsed.scheme.lower() != "https":
        return False, "https_required", "", "", ""
    if parsed.username is not None or parsed.password is not None:
        return False, "url_credentials_forbidden", "", "", ""
    if port not in (None, 443):
        return False, "non_443_port_forbidden", "", "", ""
    host = normalize_host(parsed.hostname or "")
    if not host:
        return False, "invalid_host", "", "", ""
    # Reject IP literals unconditionally on Path B
    try:
        ipaddress.ip_address(host)
        return False, "ip_literal_forbidden", "", "", ""
    except ValueError:
        pass
    from . import public_suffix

    reg = public_suffix.registrable_domain(host)
    if not reg or not rdap.public_registration(reg):
        return False, "non_public_domain", "", "", ""
    if parsed.query:
        return False, "query_string_forbidden", "", "", ""

    raw_path = parsed.path or "/"
    if purpose == "sender_website":
        norm_path = "/" if raw_path == "/" else raw_path.rstrip("/")
        if norm_path not in CANONICAL_WEBSITE_PATHS:
            return False, "non_canonical_path", "", "", ""
        exp = normalize_host(expected_domain) or reg
        if not rdap.public_registration(exp):
            return False, "invalid_expected_domain", "", "", ""
        if host != exp and not host.endswith("." + exp):
            return False, "cross_domain_forbidden", "", "", ""
        canonical = f"https://{host}{norm_path}"
        return True, "", host, norm_path, canonical

    # purpose == "rdap": hop 0 strictly pinned to the exact authoritative RFC 9224 IANA
    # bootstrap URL (dokimasia/rdap_bootstrap_dns.json) or rdap.org/domain/<reg_domain> fallback;
    # each referral MUST remain an RDAP /.../domain/<same_reg_domain> lookup on a public HTTPS host.
    if ".." in raw_path:
        return False, "invalid_rdap_path", "", "", ""
    rdap_any_re = re.compile(r"^/(?:[a-z0-9._-]+/)*domain/([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)$", re.IGNORECASE)
    canonical = f"https://{host}{raw_path}"
    if hop == 0:
        m = rdap_any_re.fullmatch(raw_path)
        if not m:
            return False, "invalid_rdap_path", "", "", ""
        dom = m.group(1).lower()
        if not rdap.public_registration(dom):
            return False, "invalid_rdap_path", "", "", ""
        allowed_hop0: set[str] = {f"https://rdap.org/domain/{dom}"}
        auth_url, _is_redir = rdap.resolve_rdap_url(dom)
        if auth_url:
            allowed_hop0.add(auth_url.lower())
        if canonical.lower() not in allowed_hop0:
            return False, "rdap_host_not_allowed", "", "", ""
    else:
        if not requested_rdap_domain:
            return False, "invalid_rdap_redirect_path", "", "", ""
        if not rdap.referral_path(raw_path, requested_rdap_domain):
            return False, "invalid_rdap_redirect_path", "", "", ""
    return True, "", host, raw_path, canonical


def execute_public_get_fetch(
    payload: dict[str, Any],
    *,
    resolver: Callable[..., list[Any]] | None = None,
    https_fetch: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
    upstream_proxy: dict[str, Any] | None = None,
    rate_limiter: _FetchRateLimiter | None = None,
    ssl_context: ssl.SSLContext | None = None,
) -> dict[str, Any]:
    """Execute a strictly constrained Path B HTTPS GET on behalf of a worker."""
    if not isinstance(payload, dict):
        return {"ok": False, "reason": "invalid_payload"}
    purpose = str(payload.get("purpose") or "").strip().lower()
    url = str(payload.get("url") or "").strip()
    expected_domain = str(payload.get("expected_domain") or "").strip().lower()
    mailbox = str(payload.get("mailbox") or "_default").strip().lower()

    if purpose not in ("sender_website", "rdap"):
        return {"ok": False, "reason": "invalid_purpose"}
    if rate_limiter is not None and not rate_limiter.allow(mailbox):
        return {"ok": False, "reason": "rate_limited"}

    max_redirects = _MAX_WEBSITE_REDIRECTS if purpose == "sender_website" else _MAX_RDAP_REDIRECTS
    max_bytes = _MAX_WEBSITE_BYTES if purpose == "sender_website" else _MAX_RDAP_BYTES
    accept_hdr = (
        "text/html, text/plain;q=0.9"
        if purpose == "sender_website"
        else "application/rdap+json, application/json"
    )
    ua_hdr = "dokimasia-web-verify/1.0" if purpose == "sender_website" else "dokimasia-rdap/1.0"

    deadline = time.monotonic() + _FETCH_TIMEOUT_S
    current_url = url
    seen: set[str] = set()
    referred_by_registry = False
    requested_rdap_domain = ""
    for hop in range(max_redirects + 1):
        ok_u, reason_u, host, path, canonical_url = _validate_path_b_url(
            current_url,
            purpose=purpose,
            expected_domain=expected_domain,
            hop=hop,
            requested_rdap_domain=requested_rdap_domain,
        )
        if not ok_u:
            return {
                "ok": False,
                "reason": "unsafe_redirect" if hop > 0 else reason_u,
                "url": canonical_url or url,
            }
        if purpose == "rdap":
            if canonical_url in seen:
                return {"ok": False, "reason": "referral_loop", "url": canonical_url}
            seen.add(canonical_url)
        if hop == 0 and purpose == "rdap":
            m_rdap = re.fullmatch(r"^/(?:[a-z0-9._-]+/)*domain/([a-z0-9](?:[a-z0-9.-]*[a-z0-9])?)$", path, re.IGNORECASE)
            requested_rdap_domain = m_rdap.group(1).lower() if m_rdap else ""
        if hop == 0 and purpose == "sender_website" and not expected_domain:
            from . import public_suffix
            expected_domain = public_suffix.registrable_domain(host) or host

        # Validate every answer on every hop. An upstream CONNECT tunnel must use
        # this same numeric address, never a second resolution of the hostname.
        try:
            resolved = _resolve_before(host, 443, deadline, resolver)
        except TimeoutError:
            return {"ok": False, "reason": "timeout", "url": canonical_url}
        except OSError:
            return {"ok": False, "reason": "dns_failed", "url": canonical_url}
        if not resolved:
            return {"ok": False, "reason": "dns_failed", "url": canonical_url}
        if any(not is_strictly_public_ip(ip) for _family, ip in resolved):
            return {
                "ok": False,
                "reason": "unsafe_redirect" if hop > 0 else "private_ip_blocked",
                "url": canonical_url,
            }
        try:
            status_code, resp_headers, raw_body = _public_get_response(
                host, path, {"Host": host, "Accept": accept_hdr, "User-Agent": ua_hdr, "Connection": "close"},
                resolved, deadline, max_bytes, upstream_proxy, ssl_context, https_fetch,
            )
            _remaining(deadline)
        except TimeoutError:
            return {"ok": False, "reason": "timeout", "url": canonical_url}
        except Exception:
            return {"ok": False, "reason": "fetch_error", "url": canonical_url}

        norm_headers = {str(k).lower(): str(v) for k, v in (resp_headers or {}).items()}
        if status_code in _REDIRECT_CODES:
            if hop >= max_redirects:
                return {"ok": False, "reason": "too_many_redirects", "url": canonical_url}
            location = norm_headers.get("location", "").strip()
            if not location:
                return {"ok": False, "reason": "unsafe_redirect", "url": canonical_url}
            try:
                current_url = urljoin(canonical_url, location)
            except ValueError:
                return {"ok": False, "reason": "unsafe_redirect", "url": canonical_url}
            continue

        if referred_by_registry and status_code == 404:
            # Registry confirmation takes precedence over a missing registrar record.
            return {"ok": False, "reason": "referral_unavailable", "url": canonical_url}
        if len(raw_body) > max_bytes:
            return {"ok": False, "reason": "response_too_large", "status": status_code, "url": canonical_url}

        if purpose == "rdap":
            if status_code == 200:
                referral = rdap.related_service(raw_body, requested_rdap_domain)
                if referral:
                    if hop >= max_redirects:
                        return {"ok": False, "reason": "too_many_redirects", "url": canonical_url}
                    referred_by_registry = True
                    current_url = referral
                    continue

        safe_headers: dict[str, str] = {}
        if "content-type" in norm_headers:
            safe_headers["content-type"] = norm_headers["content-type"][:200]
        return {
            "ok": True,
            "status": status_code,
            "url": canonical_url,
            "headers": safe_headers,
            "body_b64": base64.b64encode(raw_body).decode("ascii"),
        }

    return {"ok": False, "reason": "too_many_redirects", "url": url}


def _parse_connect_authority(target: str) -> tuple[str, int]:
    """Parse `host:port` or `[ipv6]:port` for HTTP CONNECT."""
    s = str(target or "").strip()
    if not s:
        raise ValueError("empty CONNECT authority")
    if s.startswith("["):
        end = s.find("]")
        if end < 0 or end + 2 > len(s) or s[end + 1] != ":":
            raise ValueError("invalid IPv6 CONNECT authority")
        host = normalize_host(s[1:end])
        port = int(s[end + 2:])
    else:
        if s.count(":") != 1:
            raise ValueError("invalid CONNECT authority")
        raw_host, raw_port = s.split(":", 1)
        host = normalize_host(raw_host)
        port = int(raw_port)
    if not host or not (1 <= port <= 65535):
        raise ValueError("invalid host or port")
    return host, port


_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HOP_BY_HOP_HEADERS = frozenset({
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "trailers",
    "transfer-encoding",
    "upgrade",
    "x-dokimasia-egress-token",
})


def _read_http_request_head(sock: socket.socket) -> tuple[str, dict[str, str], bytes]:
    """Read HTTP request line + headers (bounded to 32 KiB) with strict anti-smuggling checks."""
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("client closed connection")
        buf.extend(chunk)
        if len(buf) > _MAX_HTTP_HEADER_BYTES:
            raise ValueError("HTTP headers too large")
    head_bytes, leftover = bytes(buf).split(b"\r\n\r\n", 1)
    if b"\x00" in head_bytes:
        raise ValueError("NUL byte in HTTP headers")
    raw_lines = head_bytes.decode("latin-1", errors="strict").split("\r\n")
    if not raw_lines or not raw_lines[0].strip():
        raise ValueError("empty request line")
    req_line = raw_lines[0].strip()
    if "\r" in req_line or "\n" in req_line:
        raise ValueError("bare CR/LF in request line")
    headers: dict[str, str] = {}
    for line in raw_lines[1:]:
        if "\r" in line or "\n" in line or ":" not in line:
            raise ValueError("malformed HTTP header line")
        raw_k, raw_v = line.split(":", 1)
        if not _HEADER_NAME_RE.fullmatch(raw_k):
            raise ValueError("invalid HTTP header name")
        k = raw_k.lower()
        v = raw_v.strip()
        if k in ("content-length", "transfer-encoding") and k in headers:
            raise ValueError(f"duplicate {k} header forbidden")
        if k in headers:
            headers[k] = f"{headers[k]}, {v}"
        else:
            headers[k] = v
    return req_line, headers, leftover


def _send_http_error(sock: socket.socket, status: int, reason: str, *, extra_headers: dict[str, str] | None = None) -> None:
    body = json.dumps({"ok": False, "error": reason}).encode("utf-8")
    lines = [
        f"HTTP/1.1 {status} {reason}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    for k, v in (extra_headers or {}).items():
        lines.append(f"{k}: {v}")
    try:
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
    except OSError:
        pass


def _send_http_json(sock: socket.socket, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    head = (
        f"HTTP/1.1 {status} OK\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    try:
        sock.sendall(head + body)
    except OSError:
        pass


def _relay_bidirectional(client: socket.socket, upstream: socket.socket, *, idle_timeout: float) -> None:
    """Relay bytes between client and upstream sockets until EOF or idle timeout."""
    for s in (client, upstream):
        try:
            s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass
        s.setblocking(False)
    sel = selectors.DefaultSelector()
    sel.register(client, selectors.EVENT_READ, upstream)
    sel.register(upstream, selectors.EVENT_READ, client)
    try:
        while sel.get_map():
            events = sel.select(timeout=idle_timeout)
            if not events:
                break
            for key, _mask in events:
                src = key.fileobj
                dst = key.data
                try:
                    data = src.recv(65536)
                except (BlockingIOError, InterruptedError):
                    continue
                except OSError:
                    data = b""
                if not data:
                    return
                dst.setblocking(True)
                dst.settimeout(30.0)
                try:
                    dst.sendall(data)
                except OSError:
                    return
                finally:
                    dst.setblocking(False)
    finally:
        sel.close()


class _RoleProxyServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        *,
        role: str,
        policy: EgressPolicy,
        expected_token: str,
        require_auth: bool = True,
        allow_loopback: bool = False,
        upstream_proxy: dict[str, Any] | None = None,
        resolver: Callable[..., list[Any]] | None = None,
        path_b_https_fetch: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
        rate_limiter: _FetchRateLimiter | None = None,
        connect_idle_timeout: float = _CONNECT_IDLE_TIMEOUT_S,
        dns_port_ref: Callable[[], int] | None = None,
    ) -> None:
        self.role = role
        self._warning_lock = threading.Lock()
        self._warnings: dict[tuple[str, str], float] = {}
        self.policy = policy
        self.expected_token = expected_token
        self.require_auth = require_auth
        self.allow_loopback = bool(allow_loopback)
        self.upstream_proxy = upstream_proxy
        self.resolver = resolver
        self.path_b_https_fetch = path_b_https_fetch
        self.rate_limiter = (
            rate_limiter
            if rate_limiter is not None
            else _FetchRateLimiter(known_mailboxes=policy.known_mailboxes)
        )
        self.connect_idle_timeout = connect_idle_timeout
        self.dns_port_ref = dns_port_ref
        super().__init__(server_address, _RoleProxyHandler)


    def warn_failure(self, channel: str, reason: str) -> None:
        """Only fixed categories enter logs. Never include a URL, a mailbox or a credential."""
        key = (channel, reason)
        now = time.monotonic()
        with self._warning_lock:
            if self._warnings.get(key, 0) > now:
                return
            self._warnings[key] = now + 60
        log.warning("egress failure role=%s channel=%s reason=%s", self.role, channel, reason)


class _RoleProxyHandler(socketserver.BaseRequestHandler):
    def _open_validated_upstream(self, entry: AllowEntry) -> tuple[socket.socket | None, int, str]:
        """Connect to allowlisted `(entry.host, entry.port)` directly or via upstream proxy."""
        srv: _RoleProxyServer = self.server  # type: ignore[assignment]
        deadline = time.monotonic() + _CONNECT_UPSTREAM_TIMEOUT_S
        # A configured corporate proxy owns DNS for static public hostnames.
        # Literal addresses and configured LAN destinations are always checked here.
        literal = _unwrap_ip(entry.host)
        resolved = []
        if literal is not None:
            resolved = [(socket.AF_INET6 if literal.version == 6 else socket.AF_INET, str(literal))]
        elif srv.upstream_proxy is None or entry.allow_private:
            # Check for split-horizon LAN answers before delegating a configured
            # hostname to the corporate proxy. Never delegate a rejected address.
            local_deadline = deadline
            if srv.upstream_proxy:
                local_deadline -= _CONNECT_UPSTREAM_TIMEOUT_S / 2
            try:
                resolved = _resolve_before(entry.host, entry.port, local_deadline, srv.resolver)
            except OSError:
                pass
        if not resolved:
            if srv.upstream_proxy is None:
                return None, 502, "dns_resolution_failed"
            try:
                sock = _open_upstream_connect_tunnel(srv.upstream_proxy, entry.host, entry.port,
                                                     timeout=_remaining(deadline))
                sock.settimeout(_CONNECT_UPSTREAM_TIMEOUT_S)
                return sock, 200, ""
            except OSError:
                return None, 502, "upstream_proxy_unavailable"
        if any(not is_allowed_ip(ip, allow_private=entry.allow_private, allow_loopback=srv.allow_loopback)
               for _, ip in resolved):
            return None, 403, "ip_blocked"

        def connect(ip, timeout):
            if srv.upstream_proxy is not None and is_strictly_public_ip(ip):
                return _open_upstream_connect_tunnel(srv.upstream_proxy, ip, entry.port, timeout=timeout)
            return socket.create_connection((ip, entry.port), timeout=timeout)

        try:
            sock = _connect_candidates(entry.host, entry.port, resolved, deadline, connect)
            sock.settimeout(_CONNECT_UPSTREAM_TIMEOUT_S)
            return sock, 200, ""
        except OSError as exc:
            log.debug("upstream connect failed for %s:%s (%s)", entry.host, entry.port, type(exc).__name__)
            return None, 502, "upstream_unavailable"

    def _read_exact_body(self, headers: dict[str, str], leftover: bytes, *, max_bytes: int) -> bytes:
        cl_raw = headers.get("content-length", "0").strip()
        try:
            cl = int(cl_raw)
        except ValueError as exc:
            raise ValueError("invalid Content-Length") from exc
        if cl < 0 or cl > max_bytes:
            raise ValueError("body exceeds limit")
        buf = bytearray(leftover[:cl])
        while len(buf) < cl:
            chunk = self.request.recv(min(65536, cl - len(buf)))
            if not chunk:
                raise EOFError("truncated request body")
            buf.extend(chunk)
        return bytes(buf)

    def _handle_path_b_broker(self, headers: dict[str, str], leftover: bytes) -> None:
        srv: _RoleProxyServer = self.server  # type: ignore[assignment]
        if srv.role != "worker":
            _send_http_error(self.request, 403, "path_b_worker_only")
            return
        if not _check_role_auth(srv.role, srv.expected_token, srv.require_auth, headers):
            _send_http_error(
                self.request,
                407,
                "proxy_auth_required",
                extra_headers={"Proxy-Authenticate": 'Basic realm="dokimasia-egress"'},
            )
            return
        try:
            raw_body = self._read_exact_body(headers, leftover, max_bytes=_MAX_BROKER_REQ_BYTES)
            payload = json.loads(raw_body.decode("utf-8"))
        except Exception:
            _send_http_error(self.request, 400, "invalid_json_request")
            return
        res = execute_public_get_fetch(
            payload,
            resolver=srv.resolver,
            https_fetch=srv.path_b_https_fetch,
            upstream_proxy=srv.upstream_proxy,
            rate_limiter=srv.rate_limiter,
        )
        if not res["ok"] or int(res.get("status", 0)) >= 500 or res.get("status") in (401, 403, 429):
            purpose = payload.get("purpose") if isinstance(payload, dict) else None
            channel = purpose if purpose in ("sender_website", "rdap") else "broker"
            srv.warn_failure(channel, res.get("reason") or "provider_error")
        _send_http_json(self.request, 200, res)

    def _handle_plain_http_proxy(self, method: str, target: str, version: str, headers: dict[str, str], leftover: bytes) -> None:
        srv: _RoleProxyServer = self.server  # type: ignore[assignment]
        if version not in ("HTTP/1.0", "HTTP/1.1"):
            _send_http_error(self.request, 400, "unsupported_http_version")
            return
        if any(ch in target for ch in ("\r", "\n", "\x00", " ")):
            _send_http_error(self.request, 400, "invalid_request_target")
            return
        parsed = urlsplit(target)
        if parsed.scheme.lower() != "http":
            _send_http_error(self.request, 403, "only_http_or_connect_allowed")
            return
        host = normalize_host(parsed.hostname or "")
        port = parsed.port or 80
        entry = srv.policy.lookup(srv.role, host, port)
        if entry is None:
            srv.warn_failure("http", "host_not_allowlisted")
            _send_http_error(self.request, 403, "host_not_allowlisted")
            return
        if "transfer-encoding" in headers:
            _send_http_error(self.request, 501, "chunked_request_unsupported")
            return
        try:
            body = self._read_exact_body(headers, leftover, max_bytes=_MAX_HTTP_BODY_BYTES)
        except Exception:
            _send_http_error(self.request, 400, "invalid_request_body")
            return

        upstream_sock, status, err = self._open_validated_upstream(entry)
        if upstream_sock is None:
            srv.warn_failure("http", err)
            _send_http_error(self.request, status, err)
            return
        try:
            rel_path = parsed.path or "/"
            if parsed.query:
                rel_path = f"{rel_path}?{parsed.query}"
            if any(ch in rel_path for ch in ("\r", "\n", "\x00", " ")):
                _send_http_error(self.request, 400, "invalid_request_path")
                return
            conn_listed = {
                tok.strip().lower()
                for tok in headers.get("connection", "").split(",")
                if tok.strip()
            }
            strip_set = _HOP_BY_HOP_HEADERS | conn_listed | {"host"}
            authority = f"[{entry.host}]" if ":" in entry.host else entry.host
            host_hdr = f"{authority}:{entry.port}" if entry.port != 80 else authority
            out_lines = [f"{method} {rel_path} {version}", f"Host: {host_hdr}"]
            for k, v in headers.items():
                if k in strip_set:
                    continue
                out_lines.append(f"{k}: {v}")
            out_lines.append("Connection: close")
            upstream_sock.sendall(("\r\n".join(out_lines) + "\r\n\r\n").encode("latin-1") + body)
            upstream_sock.settimeout(srv.connect_idle_timeout)
            while True:
                chunk = upstream_sock.recv(65536)
                if not chunk:
                    break
                self.request.sendall(chunk)
        except OSError:
            srv.warn_failure("http", "upstream_io_error")
            _send_http_error(self.request, 502, "upstream_io_error")
        finally:
            upstream_sock.close()

    def handle(self) -> None:
        srv: _RoleProxyServer = self.server  # type: ignore[assignment]
        self.request.settimeout(30.0)
        try:
            req_line, headers, leftover = _read_http_request_head(self.request)
        except ValueError:
            _send_http_error(self.request, 400, "malformed_request")
            return
        except Exception:
            return
        parts = req_line.split(" ", 2)
        if len(parts) != 3:
            _send_http_error(self.request, 400, "malformed_request")
            return
        method, target, version = parts[0].upper(), parts[1], parts[2]

        # Read-only container healthcheck endpoint (zero secrets or policy details disclosed)
        if method == "GET" and target == "/healthz":
            _send_http_json(self.request, 200, {
                "ok": True,
                "role": srv.role,
                "dns_port": srv.dns_port_ref() if srv.dns_port_ref else None,
            })
            return

        # Path B worker-only GET-only fetch broker
        if method == "POST" and target == "/fetch/public-get":
            self._handle_path_b_broker(headers, leftover)
            return

        # Path A authentication check
        if not _check_role_auth(srv.role, srv.expected_token, srv.require_auth, headers):
            _send_http_error(
                self.request,
                407,
                "proxy_auth_required",
                extra_headers={"Proxy-Authenticate": 'Basic realm="dokimasia-egress"'},
            )
            return

        if method == "CONNECT":
            try:
                host, port = _parse_connect_authority(target)
            except ValueError:
                _send_http_error(self.request, 400, "invalid_connect_target")
                return
            entry = srv.policy.lookup(srv.role, host, port)
            if entry is None:
                srv.warn_failure("connect", "host_not_allowlisted")
                _send_http_error(self.request, 403, "host_not_allowlisted")
                return
            upstream_sock, status, err = self._open_validated_upstream(entry)
            if upstream_sock is None:
                srv.warn_failure("connect", err)
                _send_http_error(self.request, status, err)
                return
            try:
                self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if leftover:
                    upstream_sock.sendall(leftover)
                _relay_bidirectional(self.request, upstream_sock, idle_timeout=srv.connect_idle_timeout)
            finally:
                upstream_sock.close()
            return

        if target.lower().startswith("http://") and method in ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH"):
            self._handle_plain_http_proxy(method, target, version, headers, leftover)
            return

        _send_http_error(self.request, 405, "method_not_allowed")


# --- Bounded Local DNS Forwarder (UDP + TCP, NO DoH) ------------------------

def read_upstream_nameservers(resolv_path: str = "/etc/resolv.conf") -> list[tuple[str, int]]:
    """Read upstream DNS resolver IPs from `/etc/resolv.conf` (respecting host/LAN DNS)."""
    out: list[tuple[str, int]] = []
    try:
        with open(resolv_path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                cleaned = line.split("#", 1)[0].split(";", 1)[0].strip()
                parts = cleaned.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    cand = parts[1].strip()
                    if "%" in cand:
                        continue
                    try:
                        ipaddress.ip_address(cand)
                    except ValueError:
                        continue
                    pair = (cand, 53)
                    if pair not in out:
                        out.append(pair)
    except OSError:
        pass
    return out


def build_dns_error_response(query: bytes, rcode: int) -> bytes:
    """Build a minimal RFC 1035 error response (REFUSED=5, FORMERR=1, SERVFAIL=2)."""
    if len(query) < 12:
        return struct.pack("!HHHHHH", 0, 0x8000 | (rcode & 0x0F), 0, 0, 0, 0)
    txid, req_flags, qdcount, _an, _ns, _ar = struct.unpack("!HHHHHH", query[:12])
    rd = req_flags & 0x0100
    resp_flags = 0x8000 | rd | 0x0080 | (rcode & 0x0F)
    # Echo question section only when safely parseable
    q_end = 12
    if qdcount == 1:
        try:
            pos = 12
            while pos < len(query):
                ln = query[pos]
                if ln == 0:
                    pos += 1
                    break
                if ln & 0xC0:
                    return struct.pack("!HHHHHH", txid, resp_flags, 0, 0, 0, 0)
                pos += 1 + ln
            if pos + 4 <= len(query):
                q_end = pos + 4
                return struct.pack("!HHHHHH", txid, resp_flags, 1, 0, 0, 0) + query[12:q_end]
        except Exception:
            pass
    return struct.pack("!HHHHHH", txid, resp_flags, 0, 0, 0, 0)


def validate_dns_query(packet: bytes) -> tuple[bool, int, str, int]:
    """Validate an RFC 1035 DNS wire query.

    Returns `(ok, rcode_on_error, qname, qtype)`.
    Permits only `QR=0`, `OPCODE=0`, `QDCOUNT=1`, `ANCOUNT=0`, `NSCOUNT=0`, `ARCOUNT<=1`
    (optional EDNS0 OPT RR only), `QCLASS=IN`, `QTYPE` in `_DNS_ALLOWED_QTYPES`,
    QNAME <= 253 chars, <= 16 labels, no compression pointers in question.
    """
    if len(packet) < 12 or len(packet) > _DNS_MAX_UDP_BYTES:
        return False, 1, "", 0
    _txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", packet[:12])
    qr = (flags >> 15) & 1
    opcode = (flags >> 11) & 0x0F
    if qr != 0:
        return False, 1, "", 0
    if opcode != 0:
        return False, 5, "", 0
    if qdcount != 1 or ancount != 0 or nscount != 0 or arcount > 1:
        return False, 5, "", 0

    pos = 12
    labels: list[str] = []
    total_len = 0
    while True:
        if pos >= len(packet):
            return False, 1, "", 0
        ln = packet[pos]
        if ln == 0:
            pos += 1
            break
        if ln & 0xC0:
            # Compression pointers in question section are malformed/suspicious
            return False, 5, "", 0
        if ln > 63 or pos + 1 + ln > len(packet):
            return False, 1, "", 0
        label_bytes = packet[pos + 1:pos + 1 + ln]
        try:
            label = label_bytes.decode("ascii")
        except UnicodeDecodeError:
            return False, 5, "", 0
        if any(ord(c) < 0x21 or ord(c) > 0x7E for c in label):
            return False, 5, "", 0
        labels.append(label)
        total_len += ln + (1 if len(labels) > 1 else 0)
        if len(labels) > _DNS_MAX_LABELS or total_len > _DNS_MAX_NAME_LEN:
            return False, 5, "", 0
        pos += 1 + ln

    if pos + 4 > len(packet):
        return False, 1, "", 0
    qtype, qclass = struct.unpack("!HH", packet[pos:pos + 4])
    pos += 4
    if qclass != 1 or qtype not in _DNS_ALLOWED_QTYPES:
        return False, 5, "", 0

    if arcount == 1:
        # Only a single EDNS0 OPT RR (root name 0x00, type 41) is permitted in AR
        if pos + 11 > len(packet) or packet[pos] != 0:
            return False, 5, "", 0
        opt_type, opt_payload, _ext_rcode, rdlen = struct.unpack("!HHIH", packet[pos + 1:pos + 11])
        if opt_type != 41 or opt_payload > _DNS_MAX_UDP_BYTES or pos + 11 + rdlen != len(packet):
            return False, 5, "", 0
    elif pos != len(packet):
        return False, 1, "", 0

    return True, 0, ".".join(labels).lower(), qtype


def _forward_dns_tcp(query: bytes, server: tuple[str, int], *, timeout: float = _DNS_UPSTREAM_TIMEOUT_S) -> bytes:
    host, port = server
    af = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(af, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.sendall(struct.pack("!H", len(query)) + query)
        hdr = b""
        while len(hdr) < 2:
            chunk = sock.recv(2 - len(hdr))
            if not chunk:
                raise OSError("upstream TCP DNS EOF")
            hdr += chunk
        expected = struct.unpack("!H", hdr)[0]
        if expected < 12 or expected > _DNS_MAX_TCP_BYTES:
            raise OSError("invalid upstream TCP DNS length")
        body = bytearray()
        while len(body) < expected:
            chunk = sock.recv(min(65536, expected - len(body)))
            if not chunk:
                raise OSError("upstream TCP DNS truncated")
            body.extend(chunk)
        return bytes(body)


def _forward_dns_udp(query: bytes, server: tuple[str, int], *, timeout: float = _DNS_UPSTREAM_TIMEOUT_S) -> bytes:
    host, port = server
    af = socket.AF_INET6 if ":" in host else socket.AF_INET
    with socket.socket(af, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((host, port))
        sock.send(query)
        return sock.recv(_DNS_MAX_UDP_BYTES)


class BoundedDNSForwarder:
    """Bounded pure-stdlib UDP + TCP DNS forwarder respecting host `/etc/resolv.conf` (NO DoH)."""

    def __init__(
        self,
        *,
        bind_host: str = "0.0.0.0",
        port: int = DEFAULT_DNS_PORT,
        upstreams: list[tuple[str, int]] | None = None,
        rate_limit_per_min: int = _DNS_RATE_LIMIT_PER_CLIENT,
        timeout: float = _DNS_UPSTREAM_TIMEOUT_S,
    ) -> None:
        self.bind_host = bind_host
        self.requested_port = int(port)
        self.upstreams = list(upstreams) if upstreams is not None else read_upstream_nameservers()
        self.rate_limit_per_min = max(1, int(rate_limit_per_min))
        self.timeout = float(timeout)
        self._rate_lock = threading.Lock()
        self._client_hits: dict[str, deque[float]] = {}
        self._udp_server: _DNSUDPServer | None = None
        self._tcp_server: _DNSTCPServer | None = None
        self._threads: list[threading.Thread] = []
        self.udp_port: int = 0
        self.tcp_port: int = 0

    def _allow_client(self, client_ip: str) -> bool:
        now = time.monotonic()
        cutoff = now - _DNS_RATE_WINDOW_S
        with self._rate_lock:
            dq = self._client_hits.setdefault(client_ip, deque())
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.rate_limit_per_min:
                return False
            dq.append(now)
            return True

    def handle_packet(self, query: bytes, client_ip: str, *, via_tcp: bool = False) -> bytes:
        if not self._allow_client(client_ip):
            return build_dns_error_response(query, 5)
        ok, err_rcode, _qname, _qtype = validate_dns_query(query)
        if not ok:
            return build_dns_error_response(query, err_rcode)
        if not self.upstreams:
            return build_dns_error_response(query, 2)  # SERVFAIL
        q_txid = query[:2]
        for upstream in self.upstreams[:2]:
            try:
                if via_tcp:
                    resp = _forward_dns_tcp(query, upstream, timeout=self.timeout)
                    if len(resp) < 12 or resp[:2] != q_txid:
                        continue
                    return resp
                resp = _forward_dns_udp(query, upstream, timeout=self.timeout)
                if len(resp) < 12 or resp[:2] != q_txid:
                    continue
                # Automatic TCP fallback on TC=1 (truncated large SPF/DKIM TXT)
                if struct.unpack("!H", resp[2:4])[0] & 0x0200:
                    try:
                        tcp_resp = _forward_dns_tcp(query, upstream, timeout=self.timeout)
                        if len(tcp_resp) >= 12 and tcp_resp[:2] == q_txid and len(tcp_resp) <= _DNS_MAX_UDP_BYTES:
                            return tcp_resp
                        # Response exceeds UDP cap or txid mismatch; return TC=1 so client retries over TCP
                        return resp
                    except OSError:
                        return resp
                return resp
            except OSError:
                continue
        return build_dns_error_response(query, 2)  # SERVFAIL

    def start(self) -> None:
        self._udp_server = _DNSUDPServer((self.bind_host, self.requested_port), self)
        self.udp_port = int(self._udp_server.server_address[1])
        tcp_bind_port = self.udp_port if self.requested_port == 0 else self.requested_port
        try:
            self._tcp_server = _DNSTCPServer((self.bind_host, tcp_bind_port), self)
        except OSError:
            # If ephemeral UDP port happens to be busy on TCP, bind ephemeral TCP port
            self._tcp_server = _DNSTCPServer((self.bind_host, 0), self)
        self.tcp_port = int(self._tcp_server.server_address[1])

        for name, srv in (("egress-dns-udp", self._udp_server), ("egress-dns-tcp", self._tcp_server)):
            t = threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.25}, name=name, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for srv in (self._udp_server, self._tcp_server):
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass


class _DNSUDPServer(socketserver.ThreadingUDPServer):
    allow_reuse_address = True
    daemon_threads = True
    max_packet_size = _DNS_MAX_UDP_BYTES

    def __init__(self, addr: tuple[str, int], forwarder: BoundedDNSForwarder) -> None:
        self.forwarder = forwarder
        super().__init__(addr, _DNSUDPHandler)


class _DNSUDPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        client_ip = str(self.client_address[0])
        resp = self.server.forwarder.handle_packet(data, client_ip, via_tcp=False)  # type: ignore[attr-defined]
        try:
            sock.sendto(resp, self.client_address)
        except OSError:
            pass


class _DNSTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr: tuple[str, int], forwarder: BoundedDNSForwarder) -> None:
        self.forwarder = forwarder
        super().__init__(addr, _DNSTCPHandler)


class _DNSTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(5.0)
        client_ip = str(self.client_address[0])
        try:
            hdr = b""
            while len(hdr) < 2:
                chunk = self.request.recv(2 - len(hdr))
                if not chunk:
                    return
                hdr += chunk
            length = struct.unpack("!H", hdr)[0]
            if length < 12 or length > _DNS_MAX_UDP_BYTES:
                return
            query = bytearray()
            while len(query) < length:
                chunk = self.request.recv(length - len(query))
                if not chunk:
                    return
                query.extend(chunk)
            resp = self.server.forwarder.handle_packet(bytes(query), client_ip, via_tcp=True)  # type: ignore[attr-defined]
            self.request.sendall(struct.pack("!H", len(resp)) + resp)
        except OSError:
            return


class EgressProxyService:
    """Orchestrates all 4 per-role proxy listeners + the bounded UDP/TCP DNS forwarder."""

    def __init__(
        self,
        *,
        policy: EgressPolicy,
        role_tokens: dict[str, str],
        bind_host: str = "0.0.0.0",
        role_ports: dict[str, int] | None = None,
        dns_port: int | None = DEFAULT_DNS_PORT,
        dns_upstreams: list[tuple[str, int]] | None = None,
        require_auth: bool = True,
        allow_loopback: bool = False,
        upstream_proxy_url: str = "",
        resolver: Callable[..., list[Any]] | None = None,
        path_b_https_fetch: Callable[..., tuple[int, dict[str, str], bytes]] | None = None,
        fetch_hourly_limit: int = _FETCH_HOURLY_LIMIT_PER_MAILBOX,
        fetch_daily_limit: int = _FETCH_DAILY_LIMIT_PER_MAILBOX,
        dns_rate_limit_per_min: int = _DNS_RATE_LIMIT_PER_CLIENT,
        connect_idle_timeout: float = _CONNECT_IDLE_TIMEOUT_S,
    ) -> None:
        self.policy = policy
        self.role_tokens = {r: str(role_tokens.get(r, "") or "").strip() for r in ROLES}
        self.bind_host = bind_host
        self.requested_ports = dict(DEFAULT_ROLE_PORTS)
        if role_ports:
            self.requested_ports.update(role_ports)
        self.require_auth = bool(require_auth)
        self.allow_loopback = bool(allow_loopback)
        self.upstream_proxy = parse_upstream_proxy(upstream_proxy_url) if upstream_proxy_url else None
        self.resolver = resolver
        self.path_b_https_fetch = path_b_https_fetch
        self.rate_limiter = _FetchRateLimiter(
            hourly_limit=fetch_hourly_limit,
            daily_limit=fetch_daily_limit,
            known_mailboxes=policy.known_mailboxes,
        )
        self.connect_idle_timeout = float(connect_idle_timeout)
        self.dns_forwarder: BoundedDNSForwarder | None = (
            BoundedDNSForwarder(
                bind_host=bind_host,
                port=dns_port,
                upstreams=dns_upstreams,
                rate_limit_per_min=dns_rate_limit_per_min,
            )
            if dns_port is not None
            else None
        )
        self.servers: dict[str, _RoleProxyServer] = {}
        self.bound_ports: dict[str, int] = {}
        self._threads: list[threading.Thread] = []

    def start(self) -> None:
        if self.dns_forwarder is not None:
            self.dns_forwarder.start()
        for role in ROLES:
            port = int(self.requested_ports[role])
            srv = _RoleProxyServer(
                (self.bind_host, port),
                role=role,
                policy=self.policy,
                expected_token=self.role_tokens[role],
                require_auth=self.require_auth,
                allow_loopback=self.allow_loopback,
                upstream_proxy=self.upstream_proxy,
                resolver=self.resolver,
                path_b_https_fetch=self.path_b_https_fetch,
                rate_limiter=self.rate_limiter,
                connect_idle_timeout=self.connect_idle_timeout,
                dns_port_ref=(lambda: self.dns_forwarder.udp_port) if self.dns_forwarder else None,
            )
            self.servers[role] = srv
            self.bound_ports[role] = int(srv.server_address[1])
            t = threading.Thread(
                target=srv.serve_forever,
                kwargs={"poll_interval": 0.25},
                name=f"egress-proxy-{role}",
                daemon=True,
            )
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for srv in self.servers.values():
            try:
                srv.shutdown()
                srv.server_close()
            except Exception:
                pass
        if self.dns_forwarder is not None:
            self.dns_forwarder.stop()


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    ap = argparse.ArgumentParser(description="Dokimasia two-path constrained egress proxy and DNS forwarder")
    ap.add_argument(
        "--allowlist",
        type=Path,
        default=Path(os.environ.get("DOKIMASIA_EGRESS_ALLOWLIST") or "/config/.egress-allowlist.json"),
        help="Path to non-secret .egress-allowlist.json generated by dokimasia.service_env",
    )
    ap.add_argument(
        "--bind",
        default=os.environ.get("DOKIMASIA_EGRESS_BIND") or "0.0.0.0",
        help="Bind address (default: 0.0.0.0 on internal egress_net)",
    )
    ap.add_argument(
        "--dns-port",
        type=int,
        default=int(os.environ.get("DOKIMASIA_EGRESS_DNS_PORT") or DEFAULT_DNS_PORT),
        help="UDP/TCP port for bounded DNS forwarder (default: 5353; 0 disables)",
    )
    args = ap.parse_args(argv)

    policy = load_policy(args.allowlist)
    tokens = {role: os.environ.get(env_key, "").strip() for role, env_key in TOKEN_ENV_BY_ROLE.items()}
    require_auth = os.environ.get("DOKIMASIA_EGRESS_REQUIRE_AUTH", "1").strip() != "0"
    upstream_url = os.environ.get("DOKIMASIA_UPSTREAM_PROXY", "").strip()
    dns_port = args.dns_port if args.dns_port > 0 else None

    if not args.allowlist.is_file():
        log.warning("allowlist %s not found; run `python -m dokimasia.service_env` to generate it", args.allowlist)

    svc = EgressProxyService(
        policy=policy,
        role_tokens=tokens,
        bind_host=args.bind,
        dns_port=dns_port,
        require_auth=require_auth,
        upstream_proxy_url=upstream_url,
    )
    stop_ev = threading.Event()

    def _handle_signal(_signum, _frame) -> None:
        stop_ev.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    svc.start()
    log.info(
        "egress-proxy listening on roles=%s dns_udp=%s dns_tcp=%s require_auth=%s upstream=%s",
        svc.bound_ports,
        svc.dns_forwarder.udp_port if svc.dns_forwarder else None,
        svc.dns_forwarder.tcp_port if svc.dns_forwarder else None,
        require_auth,
        bool(upstream_url),
    )
    try:
        while not stop_ev.is_set():
            stop_ev.wait(1.0)
    finally:
        svc.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
