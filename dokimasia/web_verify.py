"""Phase 3 (WS3A): Opt-in Web Search API + SSRF-hardened Canonical HTTPS Domain Fetcher.

Strict safety & privacy contract:
- Pure Python stdlib only (zero third-party HTTP/HTML dependencies).
- Opt-in & fail-open: when `provider` is empty/unset or `allow_canonical_domain_fetch`
  is False, performs zero network I/O.
- PII-stripped search queries (`sanitize_search_query`) remove email addresses, URLs,
  phone-like digit runs, and IBAN patterns before calling any external Search API.
- Search APIs (`searxng`, `brave`, `tavily`) enforce zero redirects, strict timeout,
  and `MAX_SEARCH_BYTES` response cap. Operator-configured SearXNG `base_url` explicitly
  allows internal/LAN/Docker endpoints (e.g. `http://searxng:8080`).
- Canonical HTTPS domain fetcher (`fetch_canonical_domain_page`) NEVER follows email URLs:
  requires `https://`, port 443 only, no userinfo, no query string, no fragment, no IP
  literals, strict match against a public `expected_reg_domain` (`rdap.public_registration`),
  global-only validation of EVERY resolved IP (including IPv4-mapped IPv6), TCP connection
  pinned directly to the validated IP (eliminating DNS-rebinding TOCTOU), manual redirect
  re-validation (max 2 hops), `text/html` / `text/plain` Content-Type check, and 256 KB cap.
- Atomic single-statement PostgreSQL daily quota (`dokimasia.web_verify_quota`) safe under
  `db.autocommit == True`, and 7-day positive / 24-hour negative cache
  (`dokimasia.web_verify_cache`), both guarded by `to_regclass` for graceful degradation.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
import http.client
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
from typing import Any
from urllib.error import HTTPError
from urllib.parse import quote_plus, urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .pipeline_metrics import timed_lookup
from . import bills, config, features, imap_context, rdap
from .public_suffix import registrable_domain

log = logging.getLogger(__name__)

SUPPORTED_PROVIDERS = ("searxng", "brave", "tavily")
DEFAULT_TIMEOUT_S = 4.0
MAX_TIMEOUT_S = 8.0
MAX_SEARCH_BYTES = 131_072
MAX_PAGE_BYTES = 262_144
MAX_REDIRECT_HOPS = 2
MAX_CANONICAL_FETCHES = 7
MAX_SEARCH_CANDIDATES = 3
CACHE_TTL_DAYS = 7
NEG_CACHE_HOURS = 24
DEFAULT_DAILY_BUDGET = 25

CANONICAL_PATHS = (
    "/",
    "/contact",
    "/over-ons",
    "/about",
    "/betalen",
    "/factuur",
    "/impressum",
)

_IBAN_CANONICAL_PATH_ORDER = (
    "/contact",
    "/betalen",
    "/factuur",
    "/impressum",
    "/",
    "/over-ons",
    "/about",
)

_USER_AGENT = "dokimasia-verify/1.0"
_REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})
_SKIP_HTML_TAGS = frozenset({"script", "style", "noscript", "template"})
_BLOCK_HTML_TAGS = frozenset({
    "address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt",
    "footer", "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main",
    "nav", "ol", "p", "pre", "section", "table", "td", "th", "tr", "ul",
})

# Query sanitization regexes
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]+")
_URL_RE = re.compile(r"(?:https?|ftp)://\S+|\bwww\.\S+", re.IGNORECASE)
_EMAIL_RE = re.compile(r"\S+@\S+")
_SITE_OP_RE = re.compile(r"\bsite:\S+", re.IGNORECASE)
_COMPACT_IBAN_RE = re.compile(r"\b[A-Za-z]{2}\d{2}[A-Za-z0-9]{10,30}\b")
_GROUPED_IBAN_RE = re.compile(r"\b[A-Za-z]{2}\d{2}(?:[ \t-]+[A-Za-z0-9]{2,6}){2,8}\b")
_PHONE_RUN_RE = re.compile(
    r"(?<!\w)(?:\+\d{1,3}[ \t.-]?)?(?:\(\d{1,5}\)[ \t.-]?)?\d{1,8}(?:[ \t.-]\d{1,8}){0,4}(?!\w)"
)
_LONG_DIGITS_RE = re.compile(r"\b\d{7,}\b")

# Page IBAN matcher allowing spaces and hyphens between groups (strict alphanumeric boundaries)
_PAGE_IBAN_CAND_RE = re.compile(
    r"(?<![A-Za-z0-9])[A-Za-z]{2}\d{2}(?:[ \t\u00a0\u2009\u202f\-\u2013\u2014]?[A-Za-z0-9]){10,30}(?![A-Za-z0-9])"
)


# --- Helpers: Config, Dates, PG Rows, Cache & Atomic Quota ------------------

def _first_col(row: Any) -> Any:
    """Return the first column value from either a tuple/sequence row or a dict/RealDictRow."""
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    try:
        return row[0]
    except (IndexError, KeyError, TypeError):
        return None


def _parse_iso_utc(value: Any) -> datetime | None:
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


def _now_utc(now: datetime | None) -> datetime:
    parsed = _parse_iso_utc(now) if now is not None else None
    return parsed if parsed is not None else datetime.now(timezone.utc)


def _collapse_ws(text: str) -> str:
    return re.sub(r"\s+", " ", _CTRL_RE.sub(" ", text or "")).strip()


def _cfg_get(cfg: Any, key: str, default: Any = None) -> Any:
    if cfg is None:
        return default
    if isinstance(cfg, dict):
        val = cfg.get(key, default)
    else:
        val = getattr(cfg, key, default)
    return default if val is None else val


def _read_cfg(cfg: Any) -> dict[str, Any]:
    provider = str(_cfg_get(cfg, "provider", "") or "").strip().lower()
    base_url = str(_cfg_get(cfg, "base_url", "") or "").strip()
    api_key_env = str(_cfg_get(cfg, "api_key_env", "") or "").strip()
    allow_fetch = bool(_cfg_get(cfg, "allow_canonical_domain_fetch", False))

    raw_budget = _cfg_get(cfg, "daily_budget_per_mailbox", DEFAULT_DAILY_BUDGET)
    try:
        budget = max(0, int(raw_budget)) if not isinstance(raw_budget, bool) else DEFAULT_DAILY_BUDGET
    except (TypeError, ValueError):
        budget = DEFAULT_DAILY_BUDGET

    raw_timeout = _cfg_get(cfg, "timeout_s", DEFAULT_TIMEOUT_S)
    try:
        timeout_s = float(raw_timeout) if not isinstance(raw_timeout, bool) else DEFAULT_TIMEOUT_S
    except (TypeError, ValueError):
        timeout_s = DEFAULT_TIMEOUT_S
    if timeout_s <= 0:
        timeout_s = DEFAULT_TIMEOUT_S
    timeout_s = min(MAX_TIMEOUT_S, max(0.1, timeout_s))

    return {
        "provider": provider,
        "base_url": base_url,
        "api_key_env": api_key_env,
        "allow_canonical_domain_fetch": allow_fetch,
        "daily_budget_per_mailbox": budget,
        "timeout_s": timeout_s,
    }


def _pg_db(store: Any):
    if store is None:
        return None
    db = getattr(store, "db", None)
    if db is None or not callable(getattr(db, "cursor", None)):
        return None
    if type(db).__module__.startswith("sqlite3"):
        return None
    return db


def _safe_rollback(db: Any) -> None:
    try:
        if db is not None and not getattr(db, "autocommit", False):
            db.rollback()
    except Exception:
        pass


def _quota_day(cur: Any, now: datetime | None, now_dt: datetime):
    if now is not None:
        return now_dt.date()
    try:
        from . import instance as _instance
        tz_name = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else "UTC"
    except Exception:
        tz_name = "Europe/Amsterdam"
    cur.execute("SELECT (clock_timestamp() AT TIME ZONE %s)::date", (tz_name,))
    day = _first_col(cur.fetchone())
    return day if day is not None else now_dt.date()


def _reserve_quota(
    store: Any,
    mailbox: str,
    *,
    budget: int,
    now: datetime | None = None,
) -> bool:
    """Atomically reserve one daily quota slot for `mailbox` (safe under autocommit=True).

    Returns True if a call is permitted, False if the daily budget is exhausted.
    Gracefully fails open when `store` is a stub or `dokimasia.web_verify_quota` is absent.
    """
    if budget <= 0:
        return False
    db = _pg_db(store)
    mbox = (mailbox or getattr(store, "mailbox", "") or "").strip().lower()
    if db is None or not mbox:
        return True

    now_dt = _now_utc(now)
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.web_verify_quota') IS NOT NULL")
            if not _first_col(cur.fetchone()):
                return True
            day = _quota_day(cur, now, now_dt)
            cur.execute(
                """INSERT INTO dokimasia.web_verify_quota(mailbox, day, calls)
                VALUES (%s, %s, 1)
                ON CONFLICT (mailbox, day) DO UPDATE
                SET calls = dokimasia.web_verify_quota.calls + 1
                WHERE dokimasia.web_verify_quota.calls < %s
                RETURNING calls""",
                (mbox, day, int(budget)),
            )
            row = cur.fetchone()
            if not getattr(db, "autocommit", False):
                db.commit()
            return _first_col(row) is not None
    except Exception as exc:
        _safe_rollback(db)
        log.warning("web_verify quota check unavailable (%s); continuing fail-open", type(exc).__name__)
        return True


def _cache_read(store: Any, cache_key: str, now_dt: datetime) -> tuple[bool, dict[str, Any]] | None:
    """Read a non-expired entry from `dokimasia.web_verify_cache`, or return None."""
    db = _pg_db(store)
    if db is None or not cache_key:
        return None
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.web_verify_cache') IS NOT NULL")
            if not _first_col(cur.fetchone()):
                return None
            cur.execute(
                "SELECT verified, payload, checked_at FROM dokimasia.web_verify_cache WHERE cache_key = %s",
                (cache_key,),
            )
            row = cur.fetchone()
            if not row:
                return None
            if isinstance(row, dict):
                c_verified = bool(row.get("verified"))
                c_payload = row.get("payload")
                c_checked = row.get("checked_at")
            else:
                c_verified = bool(row[0])
                c_payload = row[1]
                c_checked = row[2]

            checked_dt = _parse_iso_utc(c_checked)
            if checked_dt is None:
                return None
            ttl = timedelta(days=CACHE_TTL_DAYS) if c_verified else timedelta(hours=NEG_CACHE_HOURS)
            if now_dt - checked_dt > ttl:
                return None
            if isinstance(c_payload, str):
                try:
                    c_payload = json.loads(c_payload)
                except ValueError:
                    c_payload = {}
            payload = dict(c_payload) if isinstance(c_payload, dict) else {}
            return c_verified, payload
    except Exception as exc:
        _safe_rollback(db)
        log.warning("web_verify cache read skipped (%s)", type(exc).__name__)
        return None


def _cache_write(
    store: Any,
    cache_key: str,
    *,
    verified: bool,
    payload: dict[str, Any],
    now_dt: datetime,
) -> None:
    """Persist a result into `dokimasia.web_verify_cache` if the table exists."""
    db = _pg_db(store)
    if db is None or not cache_key:
        return
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.web_verify_cache') IS NOT NULL")
            if not _first_col(cur.fetchone()):
                return
            dom_val = str(payload.get("verified_domain") or payload.get("domain") or "").strip().lower()
            iban_val = str(payload.get("iban") or "").strip().upper()
            url_val = str(payload.get("verified_url") or "").strip()
            cur.execute(
                """INSERT INTO dokimasia.web_verify_cache
                    (cache_key, domain, iban, verified, verified_url, payload, checked_at)
                VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s)
                ON CONFLICT (cache_key) DO UPDATE SET
                    domain = EXCLUDED.domain,
                    iban = EXCLUDED.iban,
                    verified = EXCLUDED.verified,
                    verified_url = EXCLUDED.verified_url,
                    payload = EXCLUDED.payload,
                    checked_at = EXCLUDED.checked_at""",
                (
                    cache_key,
                    dom_val,
                    iban_val,
                    bool(verified),
                    url_val,
                    json.dumps(payload, ensure_ascii=False),
                    now_dt,
                ),
            )
            if not getattr(db, "autocommit", False):
                db.commit()
    except Exception as exc:
        _safe_rollback(db)
        log.warning("web_verify cache write skipped (%s)", type(exc).__name__)


# --- 1. PII-Stripped Entity Search ------------------------------------------

def _strip_grouped_iban(match: re.Match[str]) -> str:
    compact = re.sub(r"[\s-]+", "", match.group(0)).upper()
    if 14 <= len(compact) <= 34:
        digit_count = sum(ch.isdigit() for ch in compact)
        if digit_count >= 6 or bills.valid_iban(compact):
            return " "
    return match.group(0)


def _strip_phone_run(match: re.Match[str]) -> str:
    digits = sum(ch.isdigit() for ch in match.group(0))
    return " " if digits >= 7 else match.group(0)


def sanitize_search_query(query: str, *, allow_site_query: bool = False) -> str:
    """Strip PII (emails, URLs, IBANs, phone-like digit runs) before calling a search engine.

    When `allow_site_query=True`, preserves valid `site:<reg_dom>` qualifiers used for
    internal sender-domain IBAN lookups while still stripping emails, URLs, IBAN numbers,
    and phone numbers. Collapses whitespace and caps at 120 chars.
    """
    text = imap_context.strip_invisible_text(str(query or ""))
    text = _CTRL_RE.sub(" ", text)

    # Strip full URLs and email addresses first.
    text = _URL_RE.sub(" ", text)
    text = _EMAIL_RE.sub(" ", text)

    # Strip site: operators unless explicitly enabled for internal sender-domain verification.
    if not allow_site_query:
        text = _SITE_OP_RE.sub(" ", text)

    # Strip compact and grouped IBAN patterns.
    text = _COMPACT_IBAN_RE.sub(" ", text)
    text = _GROUPED_IBAN_RE.sub(_strip_grouped_iban, text)

    # Strip phone numbers and long numeric identifiers (>= 7 digits).
    text = _PHONE_RUN_RE.sub(_strip_phone_run, text)
    text = _LONG_DIGITS_RE.sub(" ", text)

    cleaned = re.sub(r"\s+", " ", text).strip()
    if len(cleaned) > 120:
        cleaned = cleaned[:120].strip()
    return cleaned


class _NoRedirect(HTTPRedirectHandler):
    """Refuse all HTTP redirects for Search API requests."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _default_search_transport(
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    timeout: float,
) -> tuple[int, bytes]:
    req = Request(url, data=body, headers=headers, method=method)
    opener = build_opener(_NoRedirect())
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(MAX_SEARCH_BYTES + 1)
    except HTTPError as err:
        return int(err.code), b""


def _normalize_search_results(provider: str, payload: Any) -> list[dict[str, str]]:
    if not isinstance(payload, dict):
        return []
    if provider == "brave":
        web = payload.get("web")
        raw_items = web.get("results") if isinstance(web, dict) else []
    else:
        raw_items = payload.get("results") or []
    if not isinstance(raw_items, list):
        return []

    out: list[dict[str, str]] = []
    for item in raw_items:
        if not isinstance(item, dict):
            continue
        r_url = str(item.get("url") or "").strip()
        if not r_url:
            continue
        try:
            parsed = urlsplit(r_url)
            raw_host = parsed.hostname
        except ValueError:
            continue
        if parsed.scheme.lower() not in ("http", "https") or not raw_host:
            continue
        host = raw_host.strip().lower().rstrip(".")
        reg = registrable_domain(host, include_private=False, require_known_suffix=True) or host
        title = _collapse_ws(str(item.get("title") or ""))[:160]
        snippet = _collapse_ws(
            str(item.get("content") or item.get("description") or item.get("snippet") or "")
        )[:240]
        out.append({
            "title": title,
            "url": r_url,
            "snippet": snippet,
            "domain": reg,
        })
        if len(out) >= 5:
            break
    return out


def search_web(
    store: Any,
    mailbox: str,
    query: str,
    *,
    cfg: Any,
    transport=None,
    now: datetime | None = None,
    allow_site_query: bool = False,
) -> dict[str, Any]:
    """Run a PII-stripped, quota-bounded web search via the configured provider.

    Always fails open to `{"ok": False, "reason": ..., "results": []}`.
    """
    c = _read_cfg(cfg)
    provider = c["provider"]
    if not provider:
        return {"ok": False, "reason": "disabled", "results": []}
    if provider not in SUPPORTED_PROVIDERS:
        return {"ok": False, "reason": "unsupported_provider", "results": []}

    clean_q = sanitize_search_query(query, allow_site_query=allow_site_query)
    if not clean_q:
        return {"ok": False, "reason": "empty_query", "results": []}

    headers: dict[str, str] = {
        "Accept": "application/json",
        "User-Agent": _USER_AGENT,
    }
    body: bytes | None = None

    if provider == "searxng":
        base_url = c["base_url"]
        try:
            parsed_base = urlsplit(base_url) if base_url else None
            base_host = parsed_base.hostname if parsed_base else None
        except ValueError:
            parsed_base = None
            base_host = None
        if not parsed_base or parsed_base.scheme.lower() not in ("http", "https") or not base_host:
            return {"ok": False, "reason": "missing_base_url", "results": []}
        method = "GET"
        url = f"{base_url.rstrip('/')}/search?q={quote_plus(clean_q)}&format=json"
    elif provider == "brave":
        api_key = config._from_env(c["api_key_env"]) if c["api_key_env"] else ""
        if not api_key:
            return {"ok": False, "reason": "missing_api_key", "results": []}
        method = "GET"
        url = f"https://api.search.brave.com/res/v1/web/search?q={quote_plus(clean_q)}&count=5"
        headers["X-Subscription-Token"] = api_key
    else:  # tavily
        api_key = config._from_env(c["api_key_env"]) if c["api_key_env"] else ""
        if not api_key:
            return {"ok": False, "reason": "missing_api_key", "results": []}
        method = "POST"
        url = "https://api.tavily.com/search"
        headers["Content-Type"] = "application/json"
        body = json.dumps(
            {"api_key": api_key, "query": clean_q, "max_results": 5},
            ensure_ascii=False,
        ).encode("utf-8")

    if not _reserve_quota(store, mailbox, budget=c["daily_budget_per_mailbox"], now=now):
        return {"ok": False, "reason": "quota", "results": []}

    send_fn = transport if transport is not None else _default_search_transport
    try:
        status_code, raw = send_fn(method, url, headers, body, c["timeout_s"])
    except TimeoutError:
        return {"ok": False, "reason": "timeout", "results": []}
    except Exception:
        return {"ok": False, "reason": "network_error", "results": []}

    if status_code != 200:
        return {"ok": False, "reason": f"http_{status_code}", "results": []}
    if not raw:
        return {"ok": False, "reason": "empty_response", "results": []}
    if len(raw) > MAX_SEARCH_BYTES:
        return {"ok": False, "reason": "response_too_large", "results": []}

    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {"ok": False, "reason": "invalid_json", "results": []}

    results = _normalize_search_results(provider, payload)
    return {
        "ok": True,
        "provider": provider,
        "query": clean_q,
        "results": results,
    }


# --- 2. SSRF-Hardened, DNS-Rebinding-Proof Canonical HTTPS Fetcher ----------

def _is_public_global_ip(addr_str: str) -> tuple[bool, str]:
    """Validate that `addr_str` is a globally routable public IP (rejecting private/loopback/etc.)."""
    raw = str(addr_str or "").strip()
    if not raw or "%" in raw:
        return False, ""
    try:
        ip = ipaddress.ip_address(raw)
    except ValueError:
        return False, ""

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 -> 127.0.0.1) so private IPv4 targets
    # disguised as IPv6 are unconditionally rejected.
    eff: ipaddress.IPv4Address | ipaddress.IPv6Address = ip
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            eff = ip.ipv4_mapped
        else:
            if ip.sixtofour is not None and not _ip_flags_public(ip.sixtofour):
                return False, ""
            if ip.teredo is not None:
                server_ip, client_ip = ip.teredo
                if not (_ip_flags_public(server_ip) and _ip_flags_public(client_ip)):
                    return False, ""

    if not _ip_flags_public(eff):
        return False, ""
    return True, str(eff)


def _ip_flags_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return bool(
        ip.is_global
        and not (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        )
    )


def _validate_canonical_url(url: str, expected_reg_domain: str) -> tuple[bool, str, str, str, str]:
    """Validate URL against strict canonical HTTPS rules.

    Returns `(ok, reason, host, path, canonical_url)`.
    """
    if not isinstance(url, str):
        return False, "invalid_url", "", "", ""
    s = url.strip()
    if not s or any(ch in s for ch in ("\r", "\n", "\x00", "\t", " ")):
        return False, "invalid_url", "", "", ""

    try:
        parsed = urlsplit(s)
        raw_host = parsed.hostname
    except ValueError:
        return False, "invalid_url", "", "", ""
    if parsed.scheme.lower() != "https":
        return False, "non_https", "", "", ""
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        return False, "userinfo_not_allowed", "", "", ""
    try:
        port = parsed.port
    except ValueError:
        return False, "invalid_port", "", "", ""
    if port not in (None, 443):
        return False, "non_443_port", "", "", ""
    if parsed.query or "?" in s:
        return False, "query_not_allowed", "", "", ""
    if parsed.fragment or "#" in s:
        return False, "fragment_not_allowed", "", "", ""
    if "[" in parsed.netloc or "]" in parsed.netloc:
        return False, "ip_literal_not_allowed", "", "", ""

    host = (raw_host or "").strip().lower().rstrip(".")
    if not host:
        return False, "missing_host", "", "", ""
    try:
        ipaddress.ip_address(host)
        return False, "ip_literal_not_allowed", "", "", ""
    except ValueError:
        pass

    host_reg = registrable_domain(host, include_private=False, require_known_suffix=True)
    if not host_reg or host_reg != expected_reg_domain:
        return False, "foreign_domain", "", "", ""

    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    canonical_url = f"https://{host}{path}"
    return True, "", host, path, canonical_url


def _resolve_and_validate_ips(host: str, resolver) -> tuple[bool, str, list[str]]:
    """Resolve `host` and verify EVERY returned IP is globally routable public."""
    resolve_fn = resolver if resolver is not None else (
        lambda h, p: socket.getaddrinfo(h, p, type=socket.SOCK_STREAM)
    )
    try:
        entries = resolve_fn(host, 443)
    except Exception:
        return False, "dns_failed", []

    if not entries:
        return False, "dns_empty", []

    validated: list[str] = []
    for entry in entries:
        if isinstance(entry, str):
            raw_ip = entry
        else:
            try:
                raw_ip = entry[4][0]
            except (IndexError, TypeError):
                return False, "dns_invalid_entry", []
        ok, norm_ip = _is_public_global_ip(raw_ip)
        if not ok:
            return False, "private_or_non_global_ip", []
        if norm_ip not in validated:
            validated.append(norm_ip)

    if not validated:
        return False, "dns_empty", []
    return True, "", validated


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection pinned to a pre-validated IP address with TLS SNI/cert verification for `server_hostname`."""

    def __init__(self, pinned_ip: str, server_hostname: str, *, timeout: float) -> None:
        super().__init__(
            host=server_hostname,
            port=443,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._pinned_ip, 443), self.timeout)
        try:
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._server_hostname)
        except BaseException:
            raw_sock.close()
            raise


def _default_https_fetch(
    ip_str: str,
    host: str,
    path: str,
    timeout: float,
) -> tuple[int, dict[str, str], bytes]:
    conn = _PinnedHTTPSConnection(ip_str, host, timeout=timeout)
    try:
        conn.request(
            "GET",
            path,
            headers={
                "Host": host,
                "User-Agent": _USER_AGENT,
                "Accept": "text/html, text/plain;q=0.9",
                "Connection": "close",
            },
        )
        resp = conn.getresponse()
        status = int(resp.status)
        headers = {k.lower(): v for k, v in resp.getheaders()}
        raw = resp.read(MAX_PAGE_BYTES + 1)
        return status, headers, raw
    finally:
        try:
            conn.close()
        except Exception:
            pass


class _VisibleTextParser(HTMLParser):
    """Stdlib HTML-to-text extractor stripping <script>, <style>, <noscript>, and markup."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._skip_depth = 0
        self._parts: list[str] = []

    def handle_starttag(self, tag: str, attrs) -> None:
        t = tag.lower()
        if t in _SKIP_HTML_TAGS:
            self._skip_depth += 1
        elif self._skip_depth == 0 and t in _BLOCK_HTML_TAGS:
            self._parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t in _SKIP_HTML_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
        elif self._skip_depth == 0 and t in _BLOCK_HTML_TAGS:
            self._parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self._parts.append(data)

    def get_text(self) -> str:
        raw = "".join(self._parts)
        raw = raw.replace("\u00a0", " ").replace("\u2009", " ").replace("\u202f", " ")
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in raw.splitlines()]
        return "\n".join(line for line in lines if line)


def _html_to_visible_text(html_str: str) -> str:
    parser = _VisibleTextParser()
    parser.feed(html_str)
    parser.close()
    return parser.get_text()


def _decode_page_bytes(raw: bytes, content_type_header: str) -> str:
    charset = "utf-8"
    for part in (content_type_header or "").split(";")[1:]:
        k, _, v = part.partition("=")
        if k.strip().lower() == "charset" and v.strip():
            cand = v.strip().strip('"').strip("'")
            try:
                b"".decode(cand)
                charset = cand
            except LookupError:
                pass
            break
    return raw.decode(charset, errors="replace")


def _fetch_via_egress_broker(
    broker_url: str,
    *,
    url: str,
    expected_domain: str,
    timeout_s: float,
    mailbox: str = "",
) -> dict[str, Any]:
    """Delegate canonical sender-website HTTPS GET to egress-proxy Path B broker."""
    import base64 as _base64
    from urllib.request import ProxyHandler

    token = os.environ.get("DOKIMASIA_EGRESS_FETCH_TOKEN", "").strip()
    body = json.dumps({
        "purpose": "sender_website",
        "url": url,
        "expected_domain": expected_domain,
        "mailbox": mailbox,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if token:
        headers["X-Dokimasia-Egress-Token"] = token
    req = Request(broker_url, data=body, headers=headers, method="POST")
    opener = build_opener(ProxyHandler({}))
    try:
        with opener.open(req, timeout=timeout_s) as resp:
            data = json.loads(resp.read(MAX_PAGE_BYTES * 2).decode("utf-8", errors="replace"))
    except TimeoutError:
        return {"ok": False, "reason": "timeout", "url": url}
    except Exception:
        return {"ok": False, "reason": "fetch_error", "url": url}

    if not isinstance(data, dict) or not data.get("ok"):
        return {
            "ok": False,
            "reason": str((data or {}).get("reason") or "fetch_error"),
            "url": str((data or {}).get("url") or url),
        }
    status_code = int(data.get("status") or 0)
    canonical_url = str(data.get("url") or url)
    if status_code != 200:
        return {"ok": False, "reason": f"http_{status_code}", "url": canonical_url}
    resp_headers = {str(k).lower(): str(v) for k, v in (data.get("headers") or {}).items()}
    ctype_full = resp_headers.get("content-type", "")
    ctype = ctype_full.split(";", 1)[0].strip().lower()
    if ctype not in ("text/html", "text/plain"):
        return {"ok": False, "reason": "unsupported_content_type", "url": canonical_url}
    try:
        raw_body = _base64.b64decode(str(data.get("body_b64") or ""), validate=True)
    except Exception:
        return {"ok": False, "reason": "fetch_error", "url": canonical_url}
    if len(raw_body) > MAX_PAGE_BYTES:
        return {"ok": False, "reason": "page_too_large", "url": canonical_url}
    decoded = _decode_page_bytes(raw_body, ctype_full)
    if ctype == "text/html":
        clean_text = _html_to_visible_text(decoded)
    else:
        norm_plain = decoded.replace("\u00a0", " ").replace("\u2009", " ").replace("\u202f", " ")
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in norm_plain.splitlines()]
        clean_text = "\n".join(line for line in lines if line)
    return {
        "ok": True,
        "url": canonical_url,
        "domain": expected_domain,
        "text": clean_text,
        "status": 200,
    }


def fetch_canonical_domain_page(
    url: str,
    *,
    expected_reg_domain: str,
    timeout_s: float = DEFAULT_TIMEOUT_S,
    resolver=None,
    https_fetch=None,
) -> dict[str, Any]:
    """Fetch a single canonical HTTPS page on `expected_reg_domain` with strict SSRF & DNS-rebinding guards."""
    exp_dom = (expected_reg_domain or "").strip().lower().rstrip(".")
    if not rdap.public_registration(exp_dom):
        return {"ok": False, "reason": "invalid_expected_domain", "url": str(url or "")}

    try:
        eff_timeout = float(timeout_s) if not isinstance(timeout_s, bool) else DEFAULT_TIMEOUT_S
    except (TypeError, ValueError):
        eff_timeout = DEFAULT_TIMEOUT_S
    eff_timeout = min(MAX_TIMEOUT_S, max(0.1, eff_timeout if eff_timeout > 0 else DEFAULT_TIMEOUT_S))

    broker_url = os.environ.get("DOKIMASIA_EGRESS_FETCH_URL", "").strip()
    if broker_url and https_fetch is None and resolver is None:
        ok_u, u_reason, _h, _p, canon = _validate_canonical_url(str(url or ""), exp_dom)
        if not ok_u:
            return {"ok": False, "reason": u_reason, "url": str(url or "")}
        return _fetch_via_egress_broker(
            broker_url,
            url=canon,
            expected_domain=exp_dom,
            timeout_s=eff_timeout,
            mailbox=os.environ.get("DOKIMASIA_MAILBOX_LABEL", ""),
        )

    fetch_fn = https_fetch if https_fetch is not None else _default_https_fetch
    current_url = str(url or "")

    for hop in range(MAX_REDIRECT_HOPS + 1):
        ok_url, url_reason, host, path, canonical_url = _validate_canonical_url(current_url, exp_dom)
        if not ok_url:
            return {
                "ok": False,
                "reason": "unsafe_redirect" if hop > 0 else url_reason,
                "url": str(url or ""),
            }

        ok_dns, dns_reason, ips = _resolve_and_validate_ips(host, resolver)
        if not ok_dns:
            return {
                "ok": False,
                "reason": "unsafe_redirect" if hop > 0 else dns_reason,
                "url": canonical_url,
            }

        try:
            status_code, raw_headers, raw_body = fetch_fn(ips[0], host, path, eff_timeout)
        except TimeoutError:
            return {"ok": False, "reason": "timeout", "url": canonical_url}
        except Exception:
            return {"ok": False, "reason": "fetch_error", "url": canonical_url}

        resp_headers = {str(k).lower(): str(v) for k, v in (raw_headers or {}).items()}
        if status_code in _REDIRECT_CODES:
            if hop >= MAX_REDIRECT_HOPS:
                return {"ok": False, "reason": "too_many_redirects", "url": canonical_url}
            location = resp_headers.get("location", "").strip()
            if not location:
                return {"ok": False, "reason": "unsafe_redirect", "url": canonical_url}
            next_url = urljoin(canonical_url, location)
            ok_next, _next_reason, _nh, _np, _nc = _validate_canonical_url(next_url, exp_dom)
            if not ok_next:
                return {"ok": False, "reason": "unsafe_redirect", "url": canonical_url}
            current_url = next_url
            continue

        if status_code != 200:
            return {"ok": False, "reason": f"http_{status_code}", "url": canonical_url}

        ctype_full = resp_headers.get("content-type", "")
        ctype = ctype_full.split(";", 1)[0].strip().lower()
        if ctype not in ("text/html", "text/plain"):
            return {"ok": False, "reason": "unsupported_content_type", "url": canonical_url}

        if len(raw_body) > MAX_PAGE_BYTES:
            return {"ok": False, "reason": "page_too_large", "url": canonical_url}

        decoded = _decode_page_bytes(raw_body, ctype_full)
        if ctype == "text/html":
            clean_text = _html_to_visible_text(decoded)
        else:
            norm_plain = decoded.replace("\u00a0", " ").replace("\u2009", " ").replace("\u202f", " ")
            lines = [re.sub(r"[ \t]+", " ", line).strip() for line in norm_plain.splitlines()]
            clean_text = "\n".join(line for line in lines if line)

        return {
            "ok": True,
            "url": canonical_url,
            "domain": exp_dom,
            "text": clean_text,
            "status": 200,
        }

    return {"ok": False, "reason": "too_many_redirects", "url": str(url or "")}


# --- 3. Deterministic IBAN Website Verifier ---------------------------------

def _text_contains_exact_iban(text: str, norm_iban: str) -> bool:
    """Confirm exact normalized IBAN match in visible page text (supporting spaced/hyphenated groups)."""
    if not text or not norm_iban:
        return False

    # 1. Reuse Dokimasia's canonical body IBAN extractor.
    for item in bills.extract_body_ibans(text):
        if item.get("iban") == norm_iban:
            return True

    # 2. Also handle hyphenated or non-breaking-space grouped IBANs with strict alphanumeric boundaries.
    for match in _PAGE_IBAN_CAND_RE.finditer(text):
        compact = re.sub(r"[\s\u00a0\u2009\u202f\-\u2013\u2014]+", "", match.group(0)).upper()
        if compact == norm_iban and bills.valid_iban(compact):
            return True

    return False


@timed_lookup("web_verify")
def verify_iban_on_sender_domain(
    store: Any,
    mailbox: str,
    *,
    iban: str,
    sender_domain: str,
    auth: dict[str, Any] | None,
    cfg: Any,
    search_transport=None,
    resolver=None,
    https_fetch=None,
    now: datetime | None = None,
    max_fetches: int | None = None,
    canonical_paths: tuple[str, ...] | list[str] | None = None,
) -> dict[str, Any]:
    """Deterministically verify whether `iban` appears on an authenticated sender's own HTTPS domain.

    Returns the exact proof dict shape required by `investigator.verify_evidence_contract`
    on match, or a structured non-verified dict on miss / blocked gate / error.
    """
    norm_iban = re.sub(r"\s+", "", str(iban or "")).upper()
    raw_dom = (sender_domain or "").strip().lower().rstrip(".")
    reg_dom = registrable_domain(raw_dom, include_private=False, require_known_suffix=True) or ""

    auth_dict = auth if isinstance(auth, dict) else {}
    # Require aligned DMARC pass (matches SQL 025 and org_baseline_ok): bare `dkim=pass`
    # without DMARC alignment can originate from a third-party/attacker signing domain.
    auth_ok = str(auth_dict.get("dmarc") or "").strip().lower() == "pass"

    def _miss(reason: str, *, cached: bool = False) -> dict[str, Any]:
        return {
            "verified": False,
            "exact_iban_match": False,
            "sender_domain_match": False,
            "auth_dmarc_or_dkim_pass": auth_ok,
            "verified_domain": reg_dom,
            "verified_url": "",
            "iban": norm_iban,
            "reason": reason,
            "cached": cached,
        }

    # Gate 1: Valid IBAN checksum.
    if not bills.valid_iban(norm_iban):
        return _miss("invalid_iban")

    # Gate 2: Authenticated sender (aligned DMARC pass).
    if not auth_ok:
        return _miss("auth_not_passed")

    # Gate 3: Public, non-shared, non-multi-tenant registrable sender domain.
    if (
        not reg_dom
        or not rdap.public_registration(reg_dom)
        or features.is_shared_mailbox_domain(raw_dom)
        or features.is_shared_mailbox_domain(reg_dom)
        or features.is_multi_tenant_host(raw_dom)
    ):
        return _miss("non_public_domain")

    # Gate 4: Operator opt-in for canonical domain fetching.
    c = _read_cfg(cfg)
    if not c["allow_canonical_domain_fetch"]:
        return _miss("canonical_fetch_disabled")

    now_dt = _now_utc(now)
    cache_key = f"iban:{reg_dom}:{norm_iban}"

    # Check 7-day positive / 24-hour negative PG cache.
    cached_hit = _cache_read(store, cache_key, now_dt)
    if cached_hit is not None:
        c_verified, c_payload = cached_hit
        if c_verified:
            c_url = str(c_payload.get("verified_url") or "")
            ok_cached_url, _r, _h, _p, canon_cached_url = _validate_canonical_url(c_url, reg_dom)
            if ok_cached_url:
                return {
                    "verified": True,
                    "exact_iban_match": True,
                    "sender_domain_match": True,
                    "auth_dmarc_or_dkim_pass": True,
                    "verified_domain": reg_dom,
                    "verified_url": canon_cached_url,
                    "iban": norm_iban,
                    "cached": True,
                }
        else:
            return _miss(str(c_payload.get("reason") or "not_found"), cached=True)

    # Build up to `eff_max_fetches` candidate URLs on reg_dom.
    # Cap search-provider candidates at MAX_SEARCH_CANDIDATES so noisy search results
    # cannot displace the canonical payment/contact paths.
    eff_max_fetches = (
        max(1, min(10, int(max_fetches)))
        if max_fetches is not None and not isinstance(max_fetches, bool)
        else MAX_CANONICAL_FETCHES
    )
    allowed_canon = set(CANONICAL_PATHS)
    eff_paths = (
        tuple(p for p in canonical_paths if isinstance(p, str) and p in allowed_canon)
        if canonical_paths is not None
        else _IBAN_CANONICAL_PATH_ORDER
    ) or _IBAN_CANONICAL_PATH_ORDER
    search_cap = min(MAX_SEARCH_CANDIDATES, eff_max_fetches)

    candidates: list[str] = []
    seen_urls: set[str] = set()

    def _add_candidate(cand_url: str, *, limit: int = eff_max_fetches) -> None:
        if len(candidates) >= limit:
            return
        ok_u, _r, _h, _p, canon_u = _validate_canonical_url(cand_url, reg_dom)
        if ok_u and canon_u not in seen_urls:
            seen_urls.add(canon_u)
            candidates.append(canon_u)

    if c["provider"] in SUPPORTED_PROVIDERS:
        search_res = search_web(
            store,
            mailbox,
            f"site:{reg_dom} IBAN",
            cfg=cfg,
            transport=search_transport,
            now=now,
            allow_site_query=True,
        )
        if search_res.get("ok"):
            for item in search_res.get("results") or ():
                if isinstance(item, dict):
                    _add_candidate(str(item.get("url") or ""), limit=search_cap)

    for path in eff_paths:
        _add_candidate(f"https://{reg_dom}{path}", limit=eff_max_fetches)
        if len(candidates) >= eff_max_fetches:
            break

    # Fetch each candidate within the mailbox daily budget and check for exact IBAN match.
    quota_exhausted = False
    any_fetched = False
    last_error = ""

    for cand_url in candidates:
        if not _reserve_quota(store, mailbox, budget=c["daily_budget_per_mailbox"], now=now):
            quota_exhausted = True
            break

        page = fetch_canonical_domain_page(
            cand_url,
            expected_reg_domain=reg_dom,
            timeout_s=c["timeout_s"],
            resolver=resolver,
            https_fetch=https_fetch,
        )
        if not page.get("ok"):
            last_error = str(page.get("reason") or "fetch_failed")
            continue

        any_fetched = True
        if _text_contains_exact_iban(str(page.get("text") or ""), norm_iban):
            proof = {
                "verified": True,
                "exact_iban_match": True,
                "sender_domain_match": True,
                "auth_dmarc_or_dkim_pass": True,
                "verified_domain": reg_dom,
                "verified_url": page["url"],
                "iban": norm_iban,
                "cached": False,
            }
            _cache_write(
                store,
                cache_key,
                verified=True,
                payload={"verified_url": page["url"], "verified_domain": reg_dom, "iban": norm_iban},
                now_dt=now_dt,
            )
            return proof

    if quota_exhausted:
        return _miss("quota", cached=False)

    reason = "not_found" if any_fetched else (last_error or "fetch_failed")
    _cache_write(
        store,
        cache_key,
        verified=False,
        payload={"reason": reason, "verified_domain": reg_dom, "iban": norm_iban},
        now_dt=now_dt,
    )
    return _miss(reason, cached=False)
