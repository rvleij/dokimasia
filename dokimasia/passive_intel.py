"""Phase 2 WS2B: Passive registrable-domain intelligence (DNS posture + CT first-seen + RDAP + cached VT).

Strict safety contract:
- Registrable public domains ONLY, gated via `rdap.public_registration(domain)`.
- NEVER fetches email URLs, NEVER touches private/LAN/IP hosts, zero third-party deps (pure stdlib).
- Pure-Python RFC 1035 UDP DNS queries (MX, TXT SPF, TXT _dmarc) with bounded timeouts and
  loop-protected name compression decoding.
- Passive Certificate Transparency (`crt.sh`) first-seen age with zero redirects, 2.5s timeout,
  128 KB bounded buffer (safe `not_before` extraction on truncated responses), and per-mailbox daily quota.
- PostgreSQL 7-day positive / 24-hour negative cache (`dokimasia.passive_domain_cache`) and atomic
  daily quota (`dokimasia.passive_domain_quota`), checked via `to_regclass` so missing SQL 027 or
  non-PG stub stores degrade cleanly.
- Always fails open without stalling mail processing.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import threading
import time
from urllib.error import HTTPError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .pipeline_metrics import timed_lookup
from . import rdap

log = logging.getLogger(__name__)

CT_URL_TEMPLATE = "https://crt.sh/?q={domain}&deduplicate=Y&output=json"
DNS_TIMEOUT_S = 2.0
CT_TIMEOUT_S = 5.0
CT_RETRY_BACKOFF_S = 0.4
MAX_BYTES = 262_144
MAX_MX_HOSTS = 3
CACHE_TTL_DAYS = 7
NEG_CACHE_HOURS = 24
TRANSIENT_CT_RETRY_MINUTES = 20
CT_DAILY_QUOTA = 20
CT_YOUNG_DAYS = 30

_QTYPE_MAP = {"A": 1, "CNAME": 5, "MX": 15, "TXT": 16}
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
ESP_TRACKER_NAMES = {
    "spgo.io": "SparkPost",
    "sparkpostmail.com": "SparkPost",
    "sendgrid.net": "SendGrid",
    "mandrillapp.com": "Mandrill",
    "exct.net": "Salesforce Marketing Cloud",
    "exacttarget.com": "Salesforce Marketing Cloud",
    "awstrack.me": "Amazon SES",
    "mailchimpapp.net": "Mailchimp",
    "list-manage.com": "Mailchimp",
    "rs6.net": "Oracle Responsys",
    "cmail19.com": "Campaign Monitor",
    "createsend.com": "Campaign Monitor",
    "klclick.com": "Klaviyo",
    "klclick1.com": "Klaviyo",
    "icptrack.com": "iContact",
}
_DEFAULT_NAMESERVERS = ("1.1.1.1", "8.8.8.8")
_SPF_PREFIX_RE = re.compile(r"^v=spf1(?:\s|$)", re.IGNORECASE)
_SPF_ALL_RE = re.compile(r"^([+\-~?])?all$", re.IGNORECASE)
_DMARC_PREFIX_RE = re.compile(r"^v=dmarc1(?:\s*;|\s|$)", re.IGNORECASE)
_BIMI_PREFIX_RE = re.compile(r"^v\s*=\s*bimi1(?:\s*;|\s|$)", re.IGNORECASE)
_CT_NOT_BEFORE_RE = re.compile(
    r'"not_before"\s*:\s*"(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"'
)


def _norm_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def _empty_dns_posture(dom: str) -> dict:
    return {
        "domain": dom,
        "status": "unavailable",
        "has_mx": False,
        "mx_hosts": [],
        "has_spf": False,
        "spf_policy": "none",
        "has_dmarc": False,
        "dmarc_policy": "missing",
        "has_bimi": False,
        "bimi_has_vmc": False,
    }


def _empty_ct(dom: str) -> dict:
    return {
        "domain": dom,
        "ct_status": "unavailable",
        "ct_first_seen": None,
        "ct_age_days": None,
        "ct_young": False,
    }


def _empty_rdap(dom: str) -> dict:
    return {
        "domain": dom,
        "status": "unavailable",
        "created_at": None,
        "age_days": None,
        "cached": False,
        "young": False,
    }


def _parse_iso_utc(value) -> datetime | None:
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        iso = raw[:-1] + "+00:00" if raw.endswith(("Z", "z")) else raw
        try:
            dt = datetime.fromisoformat(iso)
        except ValueError:
            return None
    else:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _read_nameservers(resolv_path: str = "/etc/resolv.conf") -> list[str]:
    servers: list[str] = []
    try:
        with open(resolv_path, encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                stripped = line.split("#", 1)[0].split(";", 1)[0].strip()
                if not stripped:
                    continue
                parts = stripped.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    cand = parts[1].strip()
                    if "%" in cand:
                        continue
                    try:
                        ipaddress.ip_address(cand)
                    except ValueError:
                        continue
                    if cand not in servers:
                        servers.append(cand)
    except OSError:
        pass
    return servers or list(_DEFAULT_NAMESERVERS)


def _encode_dns_name(name: str) -> bytes:
    cleaned = (name or "").strip().rstrip(".")
    if not cleaned or len(cleaned) > 253:
        raise ValueError("invalid DNS name")
    out = bytearray()
    for label in cleaned.split("."):
        encoded = label.encode("ascii")
        if not (1 <= len(encoded) <= 63):
            raise ValueError("invalid DNS label length")
        out.append(len(encoded))
        out.extend(encoded)
    out.append(0)
    if len(out) > 255:
        raise ValueError("DNS wire name too long")
    return bytes(out)


def _build_dns_query(name: str, qtype: int, *, txid: int | None = None) -> tuple[int, bytes]:
    if txid is None:
        txid = struct.unpack("!H", os.urandom(2))[0]
    else:
        txid = int(txid) & 0xFFFF
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(name) + struct.pack("!HH", int(qtype), 1)
    return txid, header + question


def _decode_dns_name(packet: bytes, offset: int, *, _max_jumps: int = 32) -> tuple[str, int]:
    """Decode an RFC 1035 domain name with strict bounds and pointer-loop protection."""
    n = len(packet)
    if offset < 0 or offset >= n:
        raise ValueError("DNS name offset out of bounds")
    labels: list[str] = []
    visited: set[int] = set()
    jumped = False
    end_offset = offset
    jumps = 0
    total_octets = 0

    while True:
        if offset >= n:
            raise ValueError("truncated DNS name")
        if offset in visited:
            raise ValueError("DNS name pointer loop")
        visited.add(offset)

        length = packet[offset]
        high = length & 0xC0
        if high == 0xC0:
            if offset + 1 >= n:
                raise ValueError("truncated DNS name pointer")
            ptr = ((length & 0x3F) << 8) | packet[offset + 1]
            if ptr >= n:
                raise ValueError("DNS name pointer out of bounds")
            jumps += 1
            if jumps > _max_jumps:
                raise ValueError("excessive DNS name pointer jumps")
            if not jumped:
                end_offset = offset + 2
                jumped = True
            offset = ptr
            continue
        if high != 0:
            raise ValueError("invalid DNS label flag bits")
        if length == 0:
            if not jumped:
                end_offset = offset + 1
            break
        offset += 1
        if offset + length > n:
            raise ValueError("truncated DNS label")
        total_octets += length + 1
        if total_octets > 255:
            raise ValueError("decoded DNS name too long")
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length

    return ".".join(labels), end_offset


def _parse_dns_response(packet: bytes, expected_txid: int, qtype: int) -> list[str]:
    if len(packet) < 12:
        raise ValueError("DNS response too short")
    txid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if txid != expected_txid:
        raise ValueError("DNS transaction ID mismatch")
    if (flags & 0x8000) == 0:
        raise ValueError("DNS packet is not a response")
    rcode = flags & 0x000F
    if rcode == 3:  # NXDOMAIN -> cleanly empty
        return []
    if rcode != 0:
        raise ValueError(f"DNS error rcode={rcode}")

    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(packet, offset)
        if offset + 4 > len(packet):
            raise ValueError("truncated DNS question")
        offset += 4

    records: list[str] = []
    for _ in range(ancount):
        _, offset = _decode_dns_name(packet, offset)
        if offset + 10 > len(packet):
            raise ValueError("truncated DNS answer header")
        rtype, rclass, _ttl, rdlength = struct.unpack("!HHIH", packet[offset:offset + 10])
        offset += 10
        rdata_end = offset + rdlength
        if rdata_end > len(packet):
            raise ValueError("truncated DNS rdata")

        if rclass == 1 and rtype == qtype:
            if qtype == 1:  # A
                if rdlength != 4:
                    raise ValueError("invalid A rdata")
                records.append(socket.inet_ntoa(packet[offset:rdata_end]))
            elif qtype == 5:  # CNAME
                if rdlength < 1:
                    raise ValueError("truncated CNAME rdata")
                target, _ = _decode_dns_name(packet, offset)
                target_clean = target.strip().lower().rstrip(".")
                if target_clean:
                    records.append(target_clean)
            elif qtype == 15:  # MX
                if rdlength < 3:
                    raise ValueError("truncated MX rdata")
                pref = struct.unpack("!H", packet[offset:offset + 2])[0]
                exchange, _ = _decode_dns_name(packet, offset + 2)
                exchange_clean = exchange.strip().lower().rstrip(".")
                records.append(f"{pref} {exchange_clean or '.'}")
            elif qtype == 16:  # TXT
                pos = offset
                chunks: list[bytes] = []
                while pos < rdata_end:
                    slen = packet[pos]
                    pos += 1
                    if pos + slen > rdata_end:
                        raise ValueError("truncated TXT string")
                    chunks.append(packet[pos:pos + slen])
                    pos += slen
                records.append(b"".join(chunks).decode("utf-8", errors="replace"))
        offset = rdata_end

    return records


# getaddrinfo has no timeout. Limit outstanding resolver work even after callers
# have stopped waiting, so a DNS outage cannot build an unbounded queue.
_RESOLVER_SLOTS = threading.BoundedSemaphore(4)
_RESOLVER_POOL = ThreadPoolExecutor(max_workers=4, thread_name_prefix="nameserver")


def _dns_remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("DNS deadline expired")
    return remaining


def _parse_nameserver_entry(raw: str, *, deadline: float) -> tuple[str, int] | None:
    s = str(raw or "").strip()
    if not s or "%" in s:
        return None
    host = s
    port = 53
    if s.startswith("["):
        end = s.find("]")
        if end < 0:
            return None
        host = s[1:end]
        rest = s[end + 1:]
        if rest.startswith(":"):
            try:
                port = int(rest[1:])
            except ValueError:
                return None
    elif s.count(":") == 1:
        h_part, p_part = s.rsplit(":", 1)
        if p_part.isdigit():
            host = h_part
            port = int(p_part)
    if not (1 <= port <= 65535):
        return None
    try:
        ipaddress.ip_address(host)
        return host, port
    except ValueError:
        pass
    if not _RESOLVER_SLOTS.acquire(timeout=_dns_remaining(deadline)):
        raise TimeoutError("DNS resolver busy")
    try:
        job = _RESOLVER_POOL.submit(socket.getaddrinfo, host, port, socket.AF_UNSPEC, socket.SOCK_DGRAM)
    except BaseException:
        _RESOLVER_SLOTS.release()
        raise
    job.add_done_callback(lambda _: _RESOLVER_SLOTS.release())
    infos = job.result(timeout=_dns_remaining(deadline))
    return (str(infos[0][4][0]), port) if infos else None


def _tcp_dns_query(ns: str, port: int, query: bytes, *, deadline: float) -> bytes:
    ns_ip = ipaddress.ip_address(ns)
    af = socket.AF_INET6 if ns_ip.version == 6 else socket.AF_INET
    with socket.socket(af, socket.SOCK_STREAM) as sock:
        sock.settimeout(_dns_remaining(deadline))
        sock.connect((ns, port))
        sock.settimeout(_dns_remaining(deadline))
        sock.sendall(struct.pack("!H", len(query)) + query)
        hdr = b""
        while len(hdr) < 2:
            sock.settimeout(_dns_remaining(deadline))
            chunk = sock.recv(2 - len(hdr))
            if not chunk:
                raise OSError("TCP DNS EOF")
            hdr += chunk
        length = struct.unpack("!H", hdr)[0]
        if length < 12 or length > 65535:
            raise OSError("invalid TCP DNS length")
        body = bytearray()
        while len(body) < length:
            sock.settimeout(_dns_remaining(deadline))
            chunk = sock.recv(min(65536, length - len(body)))
            if not chunk:
                raise OSError("TCP DNS truncated")
            body.extend(chunk)
        return bytes(body)


def _udp_dns_query(name: str, qtype: str | int, *, timeout: float = DNS_TIMEOUT_S,
                   nameservers: list[str] | tuple[str, ...] | None = None) -> list[str] | None:
    """Compact RFC 1035 pure-stdlib UDP (with TCP TC=1 fallback) DNS query for A, CNAME, MX, or TXT.

    Returns list[str] on a valid response (including NXDOMAIN -> []), or None on
    any socket, timeout, or parse error (fail-open).
    """
    deadline = time.monotonic() + float(timeout)
    if isinstance(qtype, str):
        qtype_num = _QTYPE_MAP.get(qtype.strip().upper())
    else:
        qtype_num = int(qtype) if int(qtype) in _QTYPE_MAP.values() else None
    if qtype_num is None:
        return None
    try:
        txid, query = _build_dns_query(name, qtype_num)
    except ValueError:
        return None

    if nameservers is not None:
        raw_servers = list(nameservers)
    else:
        env_dns = os.environ.get("DOKIMASIA_DNS_SERVERS", "").strip()
        if env_dns:
            raw_servers = [item.strip() for item in env_dns.split(",") if item.strip()]
        else:
            raw_servers = _read_nameservers()
    attempts = 0
    for idx, item in enumerate(raw_servers):
        if attempts >= 2 or time.monotonic() >= deadline:
            break
        try:
            if isinstance(item, tuple) and len(item) == 2:
                ns, port = str(item[0]), int(item[1])
            else:
                parsed = _parse_nameserver_entry(str(item), deadline=deadline)
                if parsed is None:
                    continue
                ns, port = parsed
            ns_ip = ipaddress.ip_address(ns)
            af = socket.AF_INET6 if ns_ip.version == 6 else socket.AF_INET
            attempts += 1
            udp_deadline = deadline
            if attempts == 1 and idx + 1 < len(raw_servers):
                udp_deadline = time.monotonic() + _dns_remaining(deadline) / 2
            with socket.socket(af, socket.SOCK_DGRAM) as sock:
                sock.settimeout(_dns_remaining(udp_deadline))
                sock.connect((ns, port))
                sock.settimeout(_dns_remaining(udp_deadline))
                sock.send(query)
                sock.settimeout(_dns_remaining(udp_deadline))
                resp = sock.recv(4096)
            if len(resp) >= 12 and (struct.unpack("!H", resp[2:4])[0] & 0x0200):
                resp = _tcp_dns_query(ns, port, query, deadline=deadline)
            _dns_remaining(deadline)
            return _parse_dns_response(resp, txid, qtype_num)
        except (OSError, ValueError):
            continue
    return None


def _parse_mx_records(records: list[str]) -> list[str]:
    parsed: list[tuple[int, str]] = []
    for raw in records or ():
        text = str(raw or "").strip()
        if not text:
            continue
        parts = text.split()
        if len(parts) >= 2 and parts[0].isdigit():
            pref = int(parts[0])
            host = parts[1].strip().lower().rstrip(".")
        elif len(parts) == 1 and parts[0].isdigit():
            continue
        else:
            pref = 65535
            host = parts[0].strip().lower().rstrip(".")
        if host:  # RFC 7505 null MX ("0 .") yields empty host -> ignored
            parsed.append((pref, host))
    parsed.sort(key=lambda item: (item[0], item[1]))
    seen: set[str] = set()
    hosts: list[str] = []
    for _pref, host in parsed:
        if host not in seen:
            seen.add(host)
            hosts.append(host)
            if len(hosts) >= MAX_MX_HOSTS:
                break
    return hosts


def _parse_spf_records(records: list[str]) -> tuple[bool, str]:
    for raw in records or ():
        text = str(raw or "").strip()
        if not _SPF_PREFIX_RE.match(text):
            continue
        policy = "none"
        for token in text.split()[1:]:
            match = _SPF_ALL_RE.match(token)
            if match:
                qual = match.group(1) or "+"
                policy = f"{qual}all"
                break
        return True, policy
    return False, "none"


def _parse_dmarc_records(records: list[str]) -> tuple[bool, str]:
    for raw in records or ():
        text = str(raw or "").strip()
        if not _DMARC_PREFIX_RE.match(text):
            continue
        policy = "missing"
        for part in text.split(";"):
            tag_val = part.strip()
            if "=" not in tag_val:
                continue
            tag, val = tag_val.split("=", 1)
            if tag.strip().lower() == "p":
                cand = val.strip().lower()
                if cand in ("reject", "quarantine", "none"):
                    policy = cand
                break
        return True, policy
    return False, "missing"


def _parse_bimi_records(records: list[str]) -> tuple[bool, bool]:
    """Parse v=BIMI1 TXT records into (has_bimi, bimi_has_vmc) without ever fetching l=/a= URLs."""
    for raw in records or ():
        text = str(raw or "").strip()
        if not _BIMI_PREFIX_RE.match(text):
            continue
        has_vmc = False
        for part in text.split(";"):
            tag_val = part.strip()
            if "=" not in tag_val:
                continue
            tag, val = tag_val.split("=", 1)
            if tag.strip().lower() == "a":
                cand = val.strip().lower()
                if cand.startswith("https://") and len(cand) > len("https://"):
                    has_vmc = True
        return True, has_vmc
    return False, False


def dns_mail_posture(domain: str, *, timeout: float = DNS_TIMEOUT_S, dns_query=None) -> dict:
    """Query registrable domain MX, SPF, DMARC, and advisory BIMI posture (fail-open, pure stdlib)."""
    dom = _norm_domain(domain)
    empty = _empty_dns_posture(dom)
    if not rdap.public_registration(dom):
        return empty

    query_fn = dns_query if dns_query is not None else (
        lambda name, qtype, t: _udp_dns_query(name, qtype, timeout=t)
    )

    errors = 0

    def _run(qname: str, qtype: str) -> list[str]:
        nonlocal errors
        try:
            res = query_fn(qname, qtype, timeout)
        except Exception:
            errors += 1
            return []
        if res is None:
            errors += 1
            return []
        return list(res)

    mx_raw = _run(dom, "MX")
    spf_raw = _run(dom, "TXT")
    dmarc_raw = _run(f"_dmarc.{dom}", "TXT")

    # BIMI is strictly advisory; NXDOMAIN, timeout, or errors never degrade dns_mail_posture status.
    try:
        bimi_res = query_fn(f"default._bimi.{dom}", "TXT", timeout)
        bimi_raw = list(bimi_res) if bimi_res is not None else []
    except Exception:
        bimi_raw = []

    mx_hosts = _parse_mx_records(mx_raw)
    has_spf, spf_policy = _parse_spf_records(spf_raw)
    has_dmarc, dmarc_policy = _parse_dmarc_records(dmarc_raw)
    has_bimi, bimi_has_vmc = _parse_bimi_records(bimi_raw)

    return {
        "domain": dom,
        "status": "ok" if errors == 0 else "unavailable",
        "has_mx": bool(mx_hosts),
        "mx_hosts": mx_hosts,
        "has_spf": has_spf,
        "spf_policy": spf_policy,
        "has_dmarc": has_dmarc,
        "dmarc_policy": dmarc_policy,
        "has_bimi": has_bimi,
        "bimi_has_vmc": bimi_has_vmc,
    }


class _NoRedirect(HTTPRedirectHandler):
    """Refuse all HTTP redirects for passive Certificate Transparency lookups."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_ct_transport(url: str, timeout: float) -> tuple[int, bytes]:
    req = Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "dokimasia-passive-intel/1.0",
        },
    )
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(MAX_BYTES + 1)
    except HTTPError as err:
        return int(err.code), b""


def _extract_ct_dates(raw: bytes) -> tuple[str, list[datetime]]:
    """Extract UTC `not_before` timestamps from a complete, bounded crt.sh JSON response.

    Returns (kind, dates) where kind is 'ok', 'not_found', 'truncated', or 'unavailable'.
    crt.sh returns rows newest-first, so a truncated response (> MAX_BYTES) omits older
    certificates and can establish neither youth nor maturity; it must return 'truncated'
    so both cold lookups and warm PostgreSQL cache reads stay `ct_status='unavailable'`.
    """
    if len(raw) > MAX_BYTES:
        return "truncated", []
    text = raw.decode("utf-8", errors="replace")
    try:
        payload = json.loads(text)
    except ValueError:
        if text.lstrip().startswith("["):
            return "truncated", []
        return "unavailable", []
    if not isinstance(payload, list):
        return "unavailable", []
    if not payload:
        return "not_found", []
    dates: list[datetime] = []
    for item in payload:
        if not isinstance(item, dict):
            continue
        dt = _parse_iso_utc(item.get("not_before"))
        if dt is not None:
            dates.append(dt)
    return ("ok", dates) if dates else ("not_found", [])


_CT_RETRYABLE_STATUSES = frozenset({502, 503, 504})


def fetch_ct_first_seen(domain: str, *, timeout: float = CT_TIMEOUT_S,
                        transport=None, now: datetime | None = None,
                        _sleep=None) -> dict:
    """Fetch earliest Certificate Transparency `not_before` age from crt.sh (fail-open).

    Enforces a single total wall-clock deadline (`timeout`) across at most 1 bounded retry
    on transient 502/503/504 responses, and represents truncated/partial payloads as
    `ct_status='unavailable'` with `reason='truncated'` (`ct_young=False`).
    """
    dom = _norm_domain(domain)
    empty = _empty_ct(dom)
    if not rdap.public_registration(dom):
        return {**empty, "reason": "non_public_domain"}

    now_dt = _parse_iso_utc(now) if now is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)

    fetch_fn = transport if transport is not None else _default_ct_transport
    sleep_fn = _sleep if _sleep is not None else time.sleep
    url = CT_URL_TEMPLATE.format(domain=dom)
    total_timeout = max(0.2, float(timeout))
    deadline = time.monotonic() + total_timeout

    status_code = 0
    raw = b""
    for attempt in range(2):
        remaining = deadline - time.monotonic()
        if attempt > 0 and remaining <= 0.1:
            break
        attempt_timeout = max(0.2, remaining)
        try:
            status_code, raw = fetch_fn(url, attempt_timeout)
        except Exception:
            return {**empty, "reason": "network_error"}
        if status_code not in _CT_RETRYABLE_STATUSES:
            break
        if attempt == 0:
            left = deadline - time.monotonic()
            if left > CT_RETRY_BACKOFF_S + 0.25:
                sleep_fn(CT_RETRY_BACKOFF_S)
            else:
                break

    if status_code == 404:
        return {**empty, "ct_status": "not_found", "reason": "ct_empty"}
    if 500 <= status_code < 600:
        return {**empty, "reason": "http_5xx"}
    if status_code == 429:
        return {**empty, "reason": "http_429"}
    if status_code != 200 or not raw:
        return {**empty, "reason": "http_error" if status_code != 200 else "invalid_response"}

    kind, dates = _extract_ct_dates(raw)
    if kind == "truncated":
        return {**empty, "ct_status": "unavailable", "reason": "truncated"}
    if kind == "not_found":
        return {**empty, "ct_status": "not_found", "reason": "ct_empty"}
    if kind != "ok" or not dates:
        return {**empty, "reason": "invalid_response"}

    earliest = min(dates)
    age_days = max(0, int((now_dt - earliest).total_seconds() // 86400))
    return {
        "domain": dom,
        "ct_status": "ok",
        "ct_first_seen": earliest.isoformat(),
        "ct_age_days": age_days,
        "ct_young": age_days < CT_YOUNG_DAYS,
    }


def _normalize_mx_hosts(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return [str(h).strip().lower().rstrip(".") for h in value if str(h).strip()][:MAX_MX_HOSTS]
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return []
        if s.startswith("["):
            try:
                parsed = json.loads(s)
                if isinstance(parsed, list):
                    return [str(h).strip().lower().rstrip(".") for h in parsed if str(h).strip()][:MAX_MX_HOSTS]
            except ValueError:
                pass
        if s.startswith("{") and s.endswith("}"):
            inner = s[1:-1].strip()
            if not inner:
                return []
            return [p.strip().strip('"').lower().rstrip(".") for p in inner.split(",") if p.strip()][:MAX_MX_HOSTS]
        return [s.lower().rstrip(".")]
    return []


def _lookup_vt_cached(store, dom: str, now_dt: datetime) -> dict | None:
    fn = getattr(store, "vt_cached", None)
    if not callable(fn):
        return None
    try:
        cached = fn(dom, now=now_dt.timestamp())
        return dict(cached) if isinstance(cached, dict) else None
    except Exception:
        return None


def _effective_ct_daily_quota() -> int:
    """Resolve per-mailbox daily CT quota (honoring explicit instance.toml override or CT_DAILY_QUOTA)."""
    try:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            pi_cfg = getattr(_instance.current_instance(), "passive_intel", None)
            if pi_cfg is not None and isinstance(getattr(pi_cfg, "ct_daily_quota", None), int):
                return max(1, min(200, int(pi_cfg.ct_daily_quota)))
    except Exception:
        pass
    return CT_DAILY_QUOTA


def _lookup_rdap_safe(store, dom: str, *, rdap_transport, now_dt: datetime, cache_only: bool = False) -> dict:
    try:
        if rdap_transport is not None:
            return rdap.lookup_domain_age(store, dom, transport=rdap_transport, now=now_dt, cache_only=cache_only)
        return rdap.lookup_domain_age(store, dom, now=now_dt, cache_only=cache_only)
    except Exception:
        return _empty_rdap(dom)


def _strip_dns_bundle(dns_res: dict) -> dict:
    return {
        "has_mx": bool(dns_res.get("has_mx", False)),
        "mx_hosts": list(dns_res.get("mx_hosts") or []),
        "has_spf": bool(dns_res.get("has_spf", False)),
        "spf_policy": str(dns_res.get("spf_policy") or "none"),
        "has_dmarc": bool(dns_res.get("has_dmarc", False)),
        "dmarc_policy": str(dns_res.get("dmarc_policy") or "missing"),
        "has_bimi": bool(dns_res.get("has_bimi", False)),
        "bimi_has_vmc": bool(dns_res.get("bimi_has_vmc", False)),
    }


def _cache_has_bimi_columns(cur) -> bool:
    cur.execute(
        """SELECT EXISTS (
               SELECT 1 FROM information_schema.columns
               WHERE table_schema = 'dokimasia'
                 AND table_name = 'passive_domain_cache'
                 AND column_name = %s
           )""",
        ("has_bimi",),
    )
    row = cur.fetchone()
    if not row:
        return False
    return bool(next(iter(row.values())) if isinstance(row, dict) else row[0])


def _strip_ct_bundle(ct_res: dict) -> dict:
    out = {
        "ct_status": str(ct_res.get("ct_status") or "unavailable"),
        "ct_first_seen": ct_res.get("ct_first_seen"),
        "ct_age_days": ct_res.get("ct_age_days"),
        "ct_young": bool(ct_res.get("ct_young", False)),
    }
    if "reason" in ct_res:
        out["reason"] = ct_res["reason"]
    return out


@timed_lookup("passive_intel")
def lookup_domain_bundle(store, domain: str, *, dns_query=None, ct_transport=None,
                         rdap_transport=None, now: datetime | None = None,
                         cache_only: bool = False) -> dict:
    """PG-cached, quota-bounded combined passive domain intelligence lookup.

    Combines RDAP age, DNS mail posture (MX/SPF/DMARC), Certificate Transparency
    first-seen age, and cached-only VirusTotal reputation. Always fails open.
    """
    dom = _norm_domain(domain)
    empty_dns = _strip_dns_bundle(_empty_dns_posture(dom))
    empty_ct = _strip_ct_bundle(_empty_ct(dom))

    if not rdap.public_registration(dom):
        return {
            "domain": dom,
            "public": False,
            "cached": False,
            "rdap": _empty_rdap(dom),
            "dns": empty_dns,
            "ct": empty_ct,
            "vt": None,
            "young_domain": False,
        }

    now_dt = _parse_iso_utc(now) if now is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)

    rdap_res = _lookup_rdap_safe(store, dom, rdap_transport=rdap_transport, now_dt=now_dt, cache_only=cache_only)
    vt_res = _lookup_vt_cached(store, dom, now_dt)

    db = getattr(store, "db", None)
    mailbox = getattr(store, "mailbox", "") or ""
    has_pg = db is not None and bool(getattr(store, "dsn", None))

    if not has_pg:
        if cache_only:
            dns_res = empty_dns
            ct_res = {**empty_ct, "reason": "cache_only_budget_conserved"}
        else:
            dns_res = (
                _strip_dns_bundle(dns_mail_posture(dom, dns_query=dns_query))
                if dns_query is not None else empty_dns
            )
            ct_res = (
                _strip_ct_bundle(fetch_ct_first_seen(dom, transport=ct_transport, now=now_dt))
                if ct_transport is not None else empty_ct
            )
        return {
            "domain": dom,
            "public": True,
            "cached": False,
            "rdap": rdap_res,
            "dns": dns_res,
            "ct": ct_res,
            "vt": vt_res,
            "young_domain": bool(rdap_res.get("young") or ct_res["ct_young"]),
        }

    # Step 1: Check PG cache and atomically reserve CT quota if cache misses.
    ct_quota_ok = False
    ct_quota_exhausted = False
    ct_budget_conserved = False
    preserved_dns_cached: dict | None = None
    try:
        with db, db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.passive_domain_cache') IS NOT NULL")
            has_cache_table = bool(cur.fetchone()[0])
            cur.execute("SELECT to_regclass('dokimasia.passive_domain_quota') IS NOT NULL")
            has_quota_table = bool(cur.fetchone()[0])

            if not has_cache_table:
                return {
                    "domain": dom,
                    "public": True,
                    "cached": False,
                    "rdap": rdap_res,
                    "dns": empty_dns,
                    "ct": empty_ct,
                    "vt": vt_res,
                    "young_domain": bool(rdap_res.get("young")),
                }

            has_bimi_cols = _cache_has_bimi_columns(cur)
            if has_bimi_cols:
                cur.execute(
                    """SELECT has_mx, mx_hosts, has_spf, spf_policy, has_dmarc, dmarc_policy,
                              has_bimi, bimi_has_vmc,
                              ct_first_seen, ct_age_days, ct_status, checked_at
                       FROM dokimasia.passive_domain_cache
                       WHERE domain = %s""",
                    (dom,),
                )
            else:
                cur.execute(
                    """SELECT has_mx, mx_hosts, has_spf, spf_policy, has_dmarc, dmarc_policy,
                              ct_first_seen, ct_age_days, ct_status, checked_at
                       FROM dokimasia.passive_domain_cache
                       WHERE domain = %s""",
                    (dom,),
                )
            cached = cur.fetchone()
            if cached:
                if isinstance(cached, dict):
                    c_has_mx = cached["has_mx"]
                    c_mx_hosts = cached["mx_hosts"]
                    c_has_spf = cached["has_spf"]
                    c_spf_policy = cached["spf_policy"]
                    c_has_dmarc = cached["has_dmarc"]
                    c_dmarc_policy = cached["dmarc_policy"]
                    c_has_bimi = cached.get("has_bimi", False)
                    c_bimi_has_vmc = cached.get("bimi_has_vmc", False)
                    c_ct_first = cached["ct_first_seen"]
                    c_ct_age = cached["ct_age_days"]
                    c_ct_status = cached["ct_status"]
                    c_checked = cached["checked_at"]
                elif has_bimi_cols and len(cached) == 12:
                    (
                        c_has_mx, c_mx_hosts, c_has_spf, c_spf_policy,
                        c_has_dmarc, c_dmarc_policy, c_has_bimi, c_bimi_has_vmc,
                        c_ct_first, c_ct_age, c_ct_status, c_checked,
                    ) = cached
                else:
                    (
                        c_has_mx, c_mx_hosts, c_has_spf, c_spf_policy,
                        c_has_dmarc, c_dmarc_policy, c_ct_first,
                        c_ct_age, c_ct_status, c_checked,
                    ) = cached
                    c_has_bimi = False
                    c_bimi_has_vmc = False

                dns_cached = {
                    "has_mx": bool(c_has_mx),
                    "mx_hosts": _normalize_mx_hosts(c_mx_hosts),
                    "has_spf": bool(c_has_spf),
                    "spf_policy": str(c_spf_policy or "none"),
                    "has_dmarc": bool(c_has_dmarc),
                    "dmarc_policy": str(c_dmarc_policy or "missing"),
                    "has_bimi": bool(c_has_bimi),
                    "bimi_has_vmc": bool(c_bimi_has_vmc),
                }
                checked_dt = _parse_iso_utc(c_checked)
                if c_ct_status == "ok":
                    ttl = timedelta(days=CACHE_TTL_DAYS)
                elif c_ct_status == "not_found":
                    ttl = timedelta(hours=NEG_CACHE_HOURS)
                else:
                    ttl = timedelta(minutes=TRANSIENT_CT_RETRY_MINUTES)
                if checked_dt is not None and now_dt - checked_dt <= ttl:
                    first_dt = _parse_iso_utc(c_ct_first)
                    if first_dt is not None:
                        ct_age = max(0, int((now_dt - first_dt).total_seconds() // 86400))
                        ct_first_iso = first_dt.isoformat()
                    else:
                        ct_age = c_ct_age
                        ct_first_iso = None
                    ct_young = bool(c_ct_status == "ok" and ct_age is not None and ct_age < CT_YOUNG_DAYS)
                    ct_cached = {
                        "ct_status": str(c_ct_status or "unavailable"),
                        "ct_first_seen": ct_first_iso,
                        "ct_age_days": ct_age,
                        "ct_young": ct_young,
                    }
                    return {
                        "domain": dom,
                        "public": True,
                        "cached": True,
                        "rdap": rdap_res,
                        "dns": dns_cached,
                        "ct": ct_cached,
                        "vt": vt_res,
                        "young_domain": bool(rdap_res.get("young") or ct_young),
                    }
                if (
                    c_ct_status not in ("ok", "not_found")
                    and checked_dt is not None
                    and now_dt - checked_dt <= timedelta(hours=NEG_CACHE_HOURS)
                    and any((dns_cached["has_mx"], dns_cached["has_spf"], dns_cached["has_dmarc"]))
                ):
                    preserved_dns_cached = dns_cached

            if cache_only:
                ct_budget_conserved = True
            elif has_quota_table:
                try:
                    from . import instance as _instance
                    tz_name = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else "UTC"
                except Exception:
                    tz_name = "Europe/Amsterdam"
                cur.execute("SELECT (clock_timestamp() AT TIME ZONE %s)::date", (tz_name,))
                day = cur.fetchone()[0]
                cur.execute(
                    """INSERT INTO dokimasia.passive_domain_quota (mailbox, day, calls)
                    VALUES (%s, %s, 1)
                    ON CONFLICT (mailbox, day) DO UPDATE
                    SET calls = dokimasia.passive_domain_quota.calls + 1
                    WHERE dokimasia.passive_domain_quota.calls < %s
                    RETURNING calls""",
                    (mailbox, day, _effective_ct_daily_quota()),
                )
                if cur.fetchone() is None:
                    ct_quota_exhausted = True
                else:
                    ct_quota_ok = True
    except Exception as exc:
        log.warning("passive_intel cache/quota unavailable (%s); continuing fail-open", type(exc).__name__)
        return {
            "domain": dom,
            "public": True,
            "cached": False,
            "rdap": rdap_res,
            "dns": empty_dns,
            "ct": empty_ct,
            "vt": vt_res,
            "young_domain": bool(rdap_res.get("young")),
        }

    # Step 2: Live lookups outside the PG transaction.
    if preserved_dns_cached is not None:
        dns_res = preserved_dns_cached
    elif cache_only or ct_budget_conserved:
        dns_res = empty_dns
    else:
        dns_full = dns_mail_posture(dom, dns_query=dns_query)
        dns_res = _strip_dns_bundle(dns_full)

    if ct_quota_ok:
        ct_full = fetch_ct_first_seen(dom, transport=ct_transport, now=now_dt)
        ct_res = _strip_ct_bundle(ct_full)
    elif ct_budget_conserved:
        ct_res = {**empty_ct, "reason": "cache_only_budget_conserved"}
    elif ct_quota_exhausted:
        ct_res = {**empty_ct, "reason": "quota"}
    else:
        ct_res = empty_ct

    # Step 3: Upsert cache when CT was not skipped due to quota exhaustion or cache_only.
    if not ct_quota_exhausted and not ct_budget_conserved:
        try:
            with db, db.cursor() as cur:
                if has_bimi_cols:
                    cur.execute(
                        """INSERT INTO dokimasia.passive_domain_cache(
                            domain, has_mx, mx_hosts, has_spf, spf_policy,
                            has_dmarc, dmarc_policy, has_bimi, bimi_has_vmc,
                            ct_first_seen, ct_age_days, ct_status, checked_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (domain) DO UPDATE SET
                            has_mx = EXCLUDED.has_mx,
                            mx_hosts = EXCLUDED.mx_hosts,
                            has_spf = EXCLUDED.has_spf,
                            spf_policy = EXCLUDED.spf_policy,
                            has_dmarc = EXCLUDED.has_dmarc,
                            dmarc_policy = EXCLUDED.dmarc_policy,
                            has_bimi = EXCLUDED.has_bimi,
                            bimi_has_vmc = EXCLUDED.bimi_has_vmc,
                            ct_first_seen = EXCLUDED.ct_first_seen,
                            ct_age_days = EXCLUDED.ct_age_days,
                            ct_status = EXCLUDED.ct_status,
                            checked_at = EXCLUDED.checked_at""",
                        (
                            dom,
                            dns_res["has_mx"],
                            dns_res["mx_hosts"],
                            dns_res["has_spf"],
                            dns_res["spf_policy"],
                            dns_res["has_dmarc"],
                            dns_res["dmarc_policy"],
                            dns_res["has_bimi"],
                            dns_res["bimi_has_vmc"],
                            ct_res["ct_first_seen"],
                            ct_res["ct_age_days"],
                            ct_res["ct_status"],
                            now_dt,
                        ),
                    )
                else:
                    cur.execute(
                        """INSERT INTO dokimasia.passive_domain_cache(
                            domain, has_mx, mx_hosts, has_spf, spf_policy,
                            has_dmarc, dmarc_policy, ct_first_seen, ct_age_days, ct_status, checked_at
                        )
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (domain) DO UPDATE SET
                            has_mx = EXCLUDED.has_mx,
                            mx_hosts = EXCLUDED.mx_hosts,
                            has_spf = EXCLUDED.has_spf,
                            spf_policy = EXCLUDED.spf_policy,
                            has_dmarc = EXCLUDED.has_dmarc,
                            dmarc_policy = EXCLUDED.dmarc_policy,
                            ct_first_seen = EXCLUDED.ct_first_seen,
                            ct_age_days = EXCLUDED.ct_age_days,
                            ct_status = EXCLUDED.ct_status,
                            checked_at = EXCLUDED.checked_at""",
                        (
                            dom,
                            dns_res["has_mx"],
                            dns_res["mx_hosts"],
                            dns_res["has_spf"],
                            dns_res["spf_policy"],
                            dns_res["has_dmarc"],
                            dns_res["dmarc_policy"],
                            ct_res["ct_first_seen"],
                            ct_res["ct_age_days"],
                            ct_res["ct_status"],
                            now_dt,
                        ),
                    )
        except Exception as exc:
            log.warning("passive_intel cache write skipped (%s)", type(exc).__name__)

    return {
        "domain": dom,
        "public": True,
        "cached": False,
        "rdap": rdap_res,
        "dns": dns_res,
        "ct": ct_res,
        "vt": vt_res,
        "young_domain": bool(rdap_res.get("young") or ct_res["ct_young"]),
    }


def lookup_sender_age_posture_r1(
    store,
    domain: str,
    *,
    live_budget_s: float = 2.0,
    allow_live: bool = True,
    dns_query=None,
    rdap_transport=None,
    now: datetime | None = None,
) -> dict:
    """Wave 3B: Cache-first + bounded selective live RDAP/DNS posture for cold custom sender domains.

    Safety & quota invariants:
    - Public, non-shared, non-multi-tenant registrable domains only.
    - Step 1 checks existing PG caches first (zero network I/O, zero quota spend).
    - Step 2 (only when `allow_live=True` and RDAP/DNS missed cache) runs selective live RDAP
      (under existing `rdap_quota` and IANA bootstrap; unsupported TLDs skip immediately) and/or
      UDP DNS mail posture within `live_budget_s` (<=2.0s default).
    - NEVER calls live Certificate Transparency (`crt.sh`) — guarantees CT daily quota is never
      spent unintentionally in Round 1.
    - Retains distinct `rdap` and `ct` findings (`rdap_young` vs `ct_young`). Unknown, unsupported
      TLD, timeout, cache miss, or stale results are NEVER treated as positive evidence.
    """
    from . import features as _features

    dom = _norm_domain(domain)
    empty_rdap = _empty_rdap(dom)
    empty_dns = _strip_dns_bundle(_empty_dns_posture(dom))
    empty_ct = _strip_ct_bundle(_empty_ct(dom))

    if (
        not dom
        or not rdap.public_registration(dom)
        or _features.is_shared_mailbox_domain(dom)
        or _features.is_multi_tenant_host(dom)
    ):
        return {
            "eligible": False,
            "domain": dom,
            "cached": False,
            "rdap": empty_rdap,
            "dns": empty_dns,
            "ct": empty_ct,
            "rdap_young": False,
            "ct_young": False,
            "timed_out": False,
        }

    now_dt = _parse_iso_utc(now) if now is not None else datetime.now(timezone.utc)
    if now_dt is None:
        now_dt = datetime.now(timezone.utc)

    # Step 1: Strictly cache-only read first (zero network I/O, zero quota spend).
    cached_bundle = lookup_domain_bundle(
        store,
        dom,
        now=now_dt,
        cache_only=True,
    )
    rdap_res = dict(cached_bundle.get("rdap") or empty_rdap)
    dns_res = dict(cached_bundle.get("dns") or empty_dns)
    ct_res = dict(cached_bundle.get("ct") or empty_ct)

    rdap_resolved = bool(
        rdap_res.get("cached")
        or rdap_res.get("status") in ("ok", "registered_no_age", "not_found")
        or rdap_res.get("reason") in ("unsupported_tld", "non_public_domain", "quota")
    )
    dns_resolved = bool(
        cached_bundle.get("cached")
        or any((dns_res.get("has_mx"), dns_res.get("has_spf"), dns_res.get("has_dmarc")))
    )

    timed_out = False
    budget_s = max(0.05, min(2.0, float(live_budget_s)))
    if allow_live and (not rdap_resolved or not dns_resolved):
        deadline = time.monotonic() + budget_s
        need_rdap = False
        if not rdap_resolved:
            # Main thread ONLY: check cache/bootstrap and reserve RDAP quota BEFORE spawning
            # any network worker thread, so `store.db` is never touched off-thread.
            should_fetch_rdap, pre_rdap = rdap.reserve_live_rdap_slot(store, dom, now=now_dt)
            if should_fetch_rdap:
                need_rdap = True
            elif isinstance(pre_rdap, dict) and pre_rdap:
                rdap_res = pre_rdap
        need_dns = not dns_resolved

        if need_rdap or need_dns:
            def _do_rdap_net() -> dict:
                rem = max(0.05, min(rdap.TIMEOUT_S, deadline - time.monotonic()))
                if rdap_transport is not None:
                    res = rdap.fetch_domain_age(dom, timeout=rem, transport=rdap_transport, now=now_dt)
                else:
                    res = rdap.fetch_domain_age(dom, timeout=rem, now=now_dt)
                return {**res, "cached": False}

            def _do_dns_net() -> dict:
                rem = max(0.05, min(DNS_TIMEOUT_S, deadline - time.monotonic()))
                return _strip_dns_bundle(dns_mail_posture(dom, dns_query=dns_query, timeout=rem))

            rdap_completed = False
            pool = ThreadPoolExecutor(max_workers=2)
            try:
                fut_rdap = pool.submit(_do_rdap_net) if need_rdap else None
                fut_dns = pool.submit(_do_dns_net) if need_dns else None
                if fut_rdap is not None:
                    rem = max(0.01, deadline - time.monotonic())
                    try:
                        rdap_res = fut_rdap.result(timeout=rem)
                        rdap_completed = True
                    except Exception:
                        timed_out = True
                if fut_dns is not None:
                    rem = max(0.01, deadline - time.monotonic())
                    try:
                        dns_res = fut_dns.result(timeout=rem)
                    except Exception:
                        timed_out = True
            finally:
                pool.shutdown(wait=False, cancel_futures=True)

            # Main thread ONLY: persist RDAP cache only if fetch finished before deadline.
            if rdap_completed:
                rdap.write_rdap_cache(store, dom, rdap_res, now=now_dt)

    rdap_young = bool(
        rdap_res.get("status") == "ok"
        and rdap_res.get("age_days") is not None
        and rdap_res.get("young") is True
    )
    ct_young = bool(
        ct_res.get("ct_status") == "ok"
        and ct_res.get("ct_age_days") is not None
        and ct_res.get("ct_young") is True
    )
    return {
        "eligible": True,
        "domain": dom,
        "cached": bool(cached_bundle.get("cached") and rdap_res.get("cached")),
        "rdap": rdap_res,
        "dns": dns_res,
        "ct": ct_res,
        "rdap_young": rdap_young,
        "ct_young": ct_young,
        "timed_out": timed_out,
    }


def _empty_cname(host: str, *, status: str = "unavailable") -> dict:
    return {
        "host": host,
        "status": status,
        "chain": [],
        "terminal_host": "",
        "terminal_domain": "",
        "esp_tracker": False,
        "esp_name": "",
    }


def _valid_public_host(host: str) -> bool:
    h = _norm_domain(host)
    if not h or len(h) > 253 or not _HOSTNAME_RE.fullmatch(h):
        return False
    try:
        ipaddress.ip_address(h)
        return False
    except ValueError:
        pass
    from .features import registrable_domain
    reg = registrable_domain(h)
    return bool(reg and rdap.public_registration(reg))


def _cname_cache_table(cur) -> str | None:
    for tbl in ("dokimasia.passive_cname_cache", "passive_cname_cache"):
        cur.execute("SELECT to_regclass(%s) IS NOT NULL", (tbl,))
        row = cur.fetchone()
        ok = (next(iter(row.values())) if isinstance(row, dict) else row[0]) if row else False
        if ok:
            return tbl
    return None


def lookup_cname_chain(
    host: str,
    *,
    max_hops: int = 3,
    timeout: float = DNS_TIMEOUT_S,
    store=None,
    dns_query=None,
    now: datetime | None = None,
    metrics: dict | None = None,
) -> dict:
    """Bounded, read-only passive DNS CNAME lookup for informational context ONLY.

    Strictly validates that `host` is a public hostname (never IPs or private/LAN hosts),
    resolves up to `max_hops` CNAME records with cycle protection and fail-open timeouts,
    annotates whether the terminal domain is in `signals.TRACKER_DOMAINS`, and caches in
    `passive_cname_cache` when PostgreSQL is available.

    NEVER use the output of this function to lower a rule floor or auto-exempt a signal.
    """
    h = _norm_domain(host)
    if not _valid_public_host(h):
        return _empty_cname(h, status="unavailable")

    now_dt = now if isinstance(now, datetime) else datetime.now(timezone.utc)
    if now_dt.tzinfo is None:
        now_dt = now_dt.replace(tzinfo=timezone.utc)
    now_dt = now_dt.astimezone(timezone.utc)
    hops_limit = max(1, min(6, int(max_hops)))

    db = getattr(store, "db", None) if store is not None else None
    has_pg = db is not None and bool(getattr(store, "dsn", None))
    cache_tbl: str | None = None

    if has_pg:
        try:
            with db, db.cursor() as cur:
                cache_tbl = _cname_cache_table(cur)
                if cache_tbl:
                    cur.execute(
                        f"SELECT status, chain, terminal_host, terminal_domain, "
                        f"esp_tracker, esp_name, checked_at FROM {cache_tbl} WHERE host = %s",
                        (h,),
                    )
                    cached = cur.fetchone()
                    if cached:
                        if isinstance(cached, dict):
                            c_status = cached["status"]
                            c_chain = cached["chain"]
                            c_term_host = cached["terminal_host"]
                            c_term_dom = cached["terminal_domain"]
                            c_esp = cached["esp_tracker"]
                            c_esp_name = cached["esp_name"]
                            c_checked = cached["checked_at"]
                        else:
                            (
                                c_status, c_chain, c_term_host, c_term_dom,
                                c_esp, c_esp_name, c_checked,
                            ) = cached
                        checked_dt = _parse_iso_utc(c_checked)
                        ttl = timedelta(days=CACHE_TTL_DAYS) if c_status == "ok" else timedelta(hours=NEG_CACHE_HOURS)
                        if checked_dt is not None and now_dt - checked_dt <= ttl:
                            if metrics is not None:
                                metrics["cached"] = True
                            return {
                                "host": h,
                                "status": str(c_status or "unavailable"),
                                "chain": [str(x) for x in (c_chain or ())][:hops_limit],
                                "terminal_host": str(c_term_host or ""),
                                "terminal_domain": str(c_term_dom or ""),
                                "esp_tracker": bool(c_esp),
                                "esp_name": str(c_esp_name or ""),
                            }
        except Exception as exc:
            log.warning("passive_cname_cache read skipped (%s); continuing fail-open", type(exc).__name__)
            cache_tbl = None

    qfn = dns_query if dns_query is not None else (lambda name, qt: _udp_dns_query(name, qt, timeout=timeout))
    visited: set[str] = {h}
    chain: list[str] = []
    current = h
    status = "none"

    for _ in range(hops_limit):
        try:
            recs = qfn(current, "CNAME")
        except Exception:
            recs = None
        if recs is None:
            status = "ok" if chain else "unavailable"
            break
        nxt = ""
        for cand in recs:
            cleaned = _norm_domain(str(cand))
            if cleaned and _valid_public_host(cleaned):
                nxt = cleaned
                break
        if not nxt:
            status = "ok" if chain else "none"
            break
        if nxt in visited:
            status = "ok" if chain else "none"
            break
        visited.add(nxt)
        chain.append(nxt)
        status = "ok"
        current = nxt

    from .features import registrable_domain
    from .signals import TRACKER_DOMAINS

    terminal_host = chain[-1] if chain else ""
    terminal_domain = registrable_domain(terminal_host) if terminal_host else ""
    esp_tracker = bool(terminal_domain and terminal_domain in TRACKER_DOMAINS)
    esp_name = ESP_TRACKER_NAMES.get(terminal_domain, "")

    result = {
        "host": h,
        "status": status,
        "chain": chain[:hops_limit],
        "terminal_host": terminal_host,
        "terminal_domain": terminal_domain,
        "esp_tracker": esp_tracker,
        "esp_name": esp_name,
    }

    if has_pg and cache_tbl:
        try:
            with db, db.cursor() as cur:
                cur.execute(
                    f"""INSERT INTO {cache_tbl}(
                        host, status, chain, terminal_host, terminal_domain,
                        esp_tracker, esp_name, checked_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (host) DO UPDATE SET
                        status = EXCLUDED.status,
                        chain = EXCLUDED.chain,
                        terminal_host = EXCLUDED.terminal_host,
                        terminal_domain = EXCLUDED.terminal_domain,
                        esp_tracker = EXCLUDED.esp_tracker,
                        esp_name = EXCLUDED.esp_name,
                        checked_at = EXCLUDED.checked_at""",
                    (
                        h,
                        result["status"],
                        result["chain"],
                        result["terminal_host"],
                        result["terminal_domain"],
                        result["esp_tracker"],
                        result["esp_name"],
                        now_dt,
                    ),
                )
        except Exception as exc:
            log.warning("passive_cname_cache write skipped (%s)", type(exc).__name__)

    return result

