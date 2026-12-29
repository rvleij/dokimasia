"""Rank 5b: Cached RDAP domain-age enrichment (registrable domain only, zero URL fetching).

Strict safety contract:
- Only public registrable domains pass `public_registration(domain)`.
- Resolves authoritative HTTPS RDAP servers directly from the bundled RFC 9224 IANA
  bootstrap snapshot (`rdap_bootstrap_dns.json`), falling back to `rdap.org` only when
  the local bootstrap file is unavailable.
- TLDs absent from IANA's RDAP bootstrap (e.g. `.de`, `.at`, `.ch`, `.be`) fail open
  immediately as `status='unavailable', reason='unsupported_tld'` without network I/O,
  without burning daily quota, and without conflating unsupported TLDs with `not_found`.
- Allows a bounded chain of public HTTPS referrals for the same domain.
- Strict 2.5s timeout, 64 KB response cap, 7-day PG cache (24h negative cache), 15/day/mailbox quota.
- Always fails open to status='unavailable' without stalling mail processing.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timedelta, timezone
from functools import lru_cache
import json
import logging
import re
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .pipeline_metrics import timed_lookup
from . import virustotal
from .public_suffix import registrable_domain

log = logging.getLogger(__name__)

RDAP_URL_TEMPLATE = "https://rdap.org/domain/{domain}"
RDAP_BOOTSTRAP_FILENAME = "rdap_bootstrap_dns.json"
TIMEOUT_S = 2.5
MAX_BYTES = 65_536
MAX_REFERRALS = 5
CACHE_TTL_DAYS = 7
NEG_CACHE_HOURS = 24
TRANSIENT_RETRY_MINUTES = 20
DAILY_QUOTA = 15
YOUNG_DOMAIN_DAYS = 90
_BOOTSTRAP_UNSUPPORTED_STATUS = 501
_BOOTSTRAP_UNSUPPORTED_MARKER = b"unsupported_tld"


def public_registration(domain: str) -> bool:
    dom = (domain or "").strip().lower().rstrip(".")
    return bool(
        dom
        and dom == registrable_domain(dom, include_private=False, require_known_suffix=True)
        and dom == registrable_domain(dom)
        and virustotal.public_host("https://" + dom) == dom
    )


def _valid_rdap_base_url(raw_url: str) -> str | None:
    if not isinstance(raw_url, str):
        return None
    candidate = raw_url.strip()
    if not candidate:
        return None
    try:
        parsed = urlparse(candidate)
    except ValueError:
        return None
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if (parsed.scheme != "https" or not host or parsed.username or parsed.password
            or parsed.port is not None or parsed.query or parsed.fragment
            or virustotal.public_host(f"https://{host}") != host):
        return None
    return candidate.rstrip("/")


@lru_cache(maxsize=1)
def _load_iana_bootstrap() -> dict[str, str] | None:
    """Load RFC 9224 IANA DNS RDAP bootstrap map (tld -> HTTPS base URL).

    Returns None only if the bundled bootstrap file is unreadable or malformed,
    so callers can degrade safely to the rdap.org redirector with 404 guards.
    """
    path = Path(__file__).with_name(RDAP_BOOTSTRAP_FILENAME)
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        log.warning("IANA RDAP bootstrap file unavailable; falling back to rdap.org redirector")
        return None
    services = payload.get("services") if isinstance(payload, dict) else None
    if not isinstance(services, list) or not services:
        return None
    mapping: dict[str, str] = {}
    for entry in services:
        if not isinstance(entry, list) or len(entry) < 2:
            continue
        tlds, urls = entry[0], entry[1]
        if not isinstance(tlds, list) or not isinstance(urls, list):
            continue
        https_base = None
        for raw_url in urls:
            valid = _valid_rdap_base_url(raw_url)
            if valid is not None:
                https_base = valid
                break
        if not https_base:
            continue
        for raw_tld in tlds:
            if not isinstance(raw_tld, str):
                continue
            tld = raw_tld.strip().lower().rstrip(".")
            if tld:
                mapping[tld] = https_base
    return mapping or None


def resolve_rdap_url(domain: str, *, bootstrap: Mapping[str, str] | None = None) -> tuple[str | None, bool]:
    """Resolve an authoritative RDAP domain URL via RFC 9224 IANA bootstrap.

    Returns `(url, is_bootstrap_redirector)`:
    - `(authoritative_url, False)` when the TLD is present in the IANA bootstrap registry.
    - `(None, False)` when the IANA bootstrap registry is loaded and the TLD has no RDAP service.
    - `(rdap_org_url, True)` only when the local bootstrap registry could not be loaded.
    """
    dom = (domain or "").strip().lower().rstrip(".")
    if not dom:
        return None, False
    table = bootstrap if bootstrap is not None else _load_iana_bootstrap()
    if table is None:
        return RDAP_URL_TEMPLATE.format(domain=dom), True
    labels = dom.split(".")
    # RFC 9224 longest-suffix label match (typically TLD = labels[-1]).
    for i in range(1, len(labels)):
        suffix = ".".join(labels[i:])
        base = table.get(suffix)
        if base:
            valid = _valid_rdap_base_url(base)
            if valid:
                return f"{valid}/domain/{dom}", False
    return None, False


def referral_path(path: str, domain: str) -> bool:
    """Registries may delegate to another provider or normalize case and trailing slashes."""
    return bool(domain and ".." not in path and re.fullmatch(
        rf"/(?:[a-z0-9._~-]+/)*domain/{re.escape(domain)}\.?/?", path, re.IGNORECASE | re.ASCII))


def related_service(raw: bytes, domain: str) -> str | None:
    """Only follow an RDAP domain object's typed registry-to-registrar referral.

    The broker independently validates and resolves every URL before opening a socket.
    No links from notices, entities, or arbitrary documents are eligible.
    """
    try:
        obj = json.loads(raw)
    except (ValueError, RecursionError):
        return None
    if not isinstance(obj, dict) or obj.get("objectClassName") != "domain":
        return None
    if str(obj.get("ldhName") or "").lower().rstrip(".") != domain:
        return None
    links = obj.get("links")
    if not isinstance(links, list):
        return None
    if isinstance(obj.get("events"), list) and parse_registration_date(obj):
        return None
    for link in links:
        if not isinstance(link, dict) or link.get("rel") != "related":
            continue
        media_type = str(link.get("type") or "").split(";", 1)[0].strip().lower()
        href = link.get("href")
        if media_type == "application/rdap+json" and isinstance(href, str) and href:
            return href
    return None


class _SafeRdapRedirect(HTTPRedirectHandler):
    """Keep redirects on a public HTTPS RDAP domain lookup."""

    def __init__(self, max_hops: int = MAX_REFERRALS):
        self.max_hops = max_hops
        self.hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in (301, 302, 303, 307, 308) or self.hops >= self.max_hops:
            return None
        try:
            parsed = urlparse(newurl)
            host = parsed.hostname
            if (parsed.port not in (None, 443) or parsed.username is not None
                    or parsed.password is not None or parsed.query or parsed.params):
                return None
        except ValueError:
            return None
        if parsed.scheme != "https" or not host:
            return None
        if virustotal.public_host(f"https://{host}") != host.lower():
            return None
        if req is not None:
            original = urlparse(req.full_url).path.rstrip("/").rsplit("/", 1)[-1].lower().rstrip(".")
            if not referral_path(parsed.path, original):
                return None
        self.hops += 1
        return Request(newurl, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "dokimasia-rdap/1.0"})


def parse_registration_date(payload: dict) -> datetime | None:
    if not isinstance(payload, dict):
        return None
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for ev in events:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").strip().lower()
        if action not in ("registration", "registered"):
            continue
        raw_date = str(ev.get("eventDate") or "").strip()
        if not raw_date:
            continue
        try:
            iso = raw_date[:-1] + "+00:00" if raw_date.endswith(("Z", "z")) else raw_date
            dt = datetime.fromisoformat(iso)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.astimezone(timezone.utc)
        except (ValueError, OverflowError):
            continue
    return None


def _default_transport(url: str, timeout: float) -> tuple[int, bytes]:
    import base64
    import os
    from urllib.request import ProxyHandler

    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if parsed.scheme != "https" or not host or virustotal.public_host(f"https://{host}") != host:
        return 0, b""

    broker_url = os.environ.get("DOKIMASIA_EGRESS_FETCH_URL", "").strip()
    if broker_url:
        token = os.environ.get("DOKIMASIA_EGRESS_FETCH_TOKEN", "").strip()
        body = json.dumps({
            "purpose": "rdap",
            "url": url,
            "mailbox": os.environ.get("DOKIMASIA_MAILBOX_LABEL", ""),
        }).encode("utf-8")
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if token:
            headers["X-Dokimasia-Egress-Token"] = token
        req = Request(broker_url, data=body, headers=headers, method="POST")
        opener = build_opener(ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            data = json.loads(resp.read(MAX_BYTES * 2).decode("utf-8", errors="replace"))
        if not isinstance(data, dict) or data.get("ok") is not True:
            return 502, b""
        code = int(data.get("status") or 200)
        final_host = (urlparse(str(data.get("url") or url)).hostname or "").strip().lower().rstrip(".")
        if code == 404 and host == "rdap.org" and final_host == "rdap.org":
            return _BOOTSTRAP_UNSUPPORTED_STATUS, _BOOTSTRAP_UNSUPPORTED_MARKER
        return code, base64.b64decode(str(data.get("body_b64") or ""), validate=True)

    req = Request(url, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "dokimasia-rdap/1.0"})
    redirect_handler = _SafeRdapRedirect()
    opener = build_opener(redirect_handler)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(MAX_BYTES + 1)
    except HTTPError as err:
        code = int(err.code)
        err_host = (urlparse(getattr(err, "url", "") or url).hostname or "").strip().lower().rstrip(".")
        # rdap.org returns 404 directly (without redirecting) when a TLD is absent from IANA's
        # bootstrap registry. Never conflate that with an authoritative registry 404 (not_found).
        if code == 404 and host == "rdap.org" and (redirect_handler.hops == 0 or err_host == "rdap.org"):
            return _BOOTSTRAP_UNSUPPORTED_STATUS, _BOOTSTRAP_UNSUPPORTED_MARKER
        return code, b""


def fetch_domain_age(domain: str, *, timeout: float = TIMEOUT_S,
                     transport=_default_transport, now: datetime | None = None,
                     bootstrap: Mapping[str, str] | None = None) -> dict:
    from .features import is_shared_or_multi_tenant_host

    dom = (domain or "").strip().lower().rstrip(".")
    if dom and is_shared_or_multi_tenant_host(dom):
        return {
            "domain": dom, "status": "unavailable", "reason": "shared_platform_host",
            "created_at": None, "age_days": None, "young": False,
        }
    if not public_registration(dom):
        return {
            "domain": dom, "status": "unavailable", "reason": "non_public_domain",
            "created_at": None, "age_days": None, "young": False,
        }
    now_dt = now or datetime.now(timezone.utc)
    url, _is_redirector = resolve_rdap_url(dom, bootstrap=bootstrap)
    if url is None:
        return {
            "domain": dom,
            "status": "unavailable",
            "reason": "unsupported_tld",
            "created_at": None,
            "age_days": None,
            "young": False,
        }
    try:
        status_code, raw = transport(url, timeout)
    except Exception:
        return {
            "domain": dom, "status": "unavailable", "reason": "network_error",
            "created_at": None, "age_days": None, "young": False,
        }
    if status_code == _BOOTSTRAP_UNSUPPORTED_STATUS and raw == _BOOTSTRAP_UNSUPPORTED_MARKER:
        return {
            "domain": dom,
            "status": "unavailable",
            "reason": "unsupported_tld",
            "created_at": None,
            "age_days": None,
            "young": False,
        }
    if status_code == 404:
        return {
            "domain": dom, "status": "not_found", "reason": "authoritative_not_found",
            "created_at": None, "age_days": None, "young": False,
        }
    if 500 <= status_code < 600:
        return {
            "domain": dom, "status": "unavailable", "reason": "http_5xx",
            "created_at": None, "age_days": None, "young": False,
        }
    if status_code == 429:
        return {
            "domain": dom, "status": "unavailable", "reason": "http_429",
            "created_at": None, "age_days": None, "young": False,
        }
    if status_code != 200 or not raw or len(raw) > MAX_BYTES:
        return {
            "domain": dom, "status": "unavailable",
            "reason": "http_error" if status_code != 200 else "invalid_response",
            "created_at": None, "age_days": None, "young": False,
        }
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, RecursionError):
        return {
            "domain": dom, "status": "unavailable", "reason": "invalid_response",
            "created_at": None, "age_days": None, "young": False,
        }
    if (not isinstance(payload, dict) or payload.get("objectClassName", "domain") != "domain"
            or str(payload.get("ldhName", dom)).lower().rstrip(".") != dom
            or not isinstance(payload.get("events", []), list)):
        return {
            "domain": dom, "status": "unavailable", "reason": "invalid_response",
            "created_at": None, "age_days": None, "young": False,
        }
    created = parse_registration_date(payload)
    if created is None:
        return {
            "domain": dom, "status": "registered_no_age", "reason": "registered_no_age",
            "created_at": None, "age_days": None, "young": False,
        }
    age_days = max(0, int((now_dt - created).total_seconds() // 86400))
    return {
        "domain": dom,
        "status": "ok",
        "created_at": created.isoformat(),
        "age_days": age_days,
        "young": age_days < YOUNG_DOMAIN_DAYS,
    }


def _effective_daily_quota() -> int:
    """Resolve per-mailbox daily RDAP quota (honoring explicit instance.toml override or DAILY_QUOTA)."""
    try:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            pi_cfg = getattr(_instance.current_instance(), "passive_intel", None)
            if pi_cfg is not None and isinstance(getattr(pi_cfg, "rdap_daily_quota", None), int):
                return max(1, min(200, int(pi_cfg.rdap_daily_quota)))
    except Exception:
        pass
    return DAILY_QUOTA


@timed_lookup("rdap")
def lookup_domain_age(store, domain: str, *, transport=_default_transport,
                      now: datetime | None = None, cache_only: bool = False) -> dict:
    """PG-cached, quota-bounded RDAP domain-age lookup. Always fails open."""
    from .features import is_shared_or_multi_tenant_host

    dom = (domain or "").strip().lower().rstrip(".")
    empty = {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "cached": False, "young": False}
    if dom and is_shared_or_multi_tenant_host(dom):
        return {**empty, "reason": "shared_platform_host"}
    if not public_registration(dom):
        return {**empty, "reason": "non_public_domain"}
    # Short-circuit TLDs absent from IANA's RDAP bootstrap before touching PG or consuming quota.
    # This also immediately bypasses any stale negative `not_found` cache entries for ccTLDs like .de/.at/.ch.
    url, _ = resolve_rdap_url(dom)
    if url is None:
        return {**empty, "reason": "unsupported_tld"}
    db = getattr(store, "db", None)
    mailbox = getattr(store, "mailbox", "") or ""
    if db is None or not getattr(store, "dsn", None):
        return {**empty, "reason": "cache_only_budget_conserved"} if cache_only else empty

    now_dt = now or datetime.now(timezone.utc)
    try:
        with db, db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.rdap_cache') IS NOT NULL")
            if not cur.fetchone()[0]:
                return empty
            cur.execute(
                "SELECT created_at, age_days, status, checked_at FROM dokimasia.rdap_cache WHERE domain = %s",
                (dom,),
            )
            cached = cur.fetchone()
            if cached:
                c_created, c_age, c_status, c_checked = (
                    (cached["created_at"], cached["age_days"], cached["status"], cached["checked_at"])
                    if isinstance(cached, dict) else cached
                )
                if c_status in ("ok", "registered_no_age"):
                    ttl = timedelta(days=CACHE_TTL_DAYS)
                elif c_status == "not_found":
                    ttl = timedelta(hours=NEG_CACHE_HOURS)
                else:
                    ttl = timedelta(minutes=TRANSIENT_RETRY_MINUTES)
                if c_checked and now_dt - c_checked <= ttl:
                    age = (
                        max(0, int((now_dt - c_created).total_seconds() // 86400))
                        if c_created is not None else c_age
                    )
                    return {
                        "domain": dom,
                        "status": c_status,
                        "created_at": c_created.isoformat() if c_created else None,
                        "age_days": age,
                        "cached": True,
                        "young": bool(c_status == "ok" and age is not None and age < YOUNG_DOMAIN_DAYS),
                    }

            if cache_only:
                return {**empty, "reason": "cache_only_budget_conserved"}

            # Reserve 1 daily quota slot per mailbox atomically before network IO.
            from . import instance as _instance
            tz_name = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else "UTC"
            cur.execute("SELECT (clock_timestamp() AT TIME ZONE %s)::date", (tz_name,))
            day = cur.fetchone()[0]
            cur.execute("SELECT pg_advisory_xact_lock(824821, hashtext(%s))", (mailbox,))
            cur.execute(
                """INSERT INTO dokimasia.rdap_quota(mailbox, day, calls) VALUES (%s, %s, 0)
                ON CONFLICT (mailbox, day) DO NOTHING""",
                (mailbox, day),
            )
            cur.execute(
                "SELECT calls FROM dokimasia.rdap_quota WHERE mailbox = %s AND day = %s FOR UPDATE",
                (mailbox, day),
            )
            used = int(cur.fetchone()[0])
            if used >= _effective_daily_quota():
                return {**empty, "reason": "quota"}
            cur.execute(
                "UPDATE dokimasia.rdap_quota SET calls = calls + 1 WHERE mailbox = %s AND day = %s",
                (mailbox, day),
            )
    except Exception as exc:
        log.warning("rdap cache/quota unavailable (%s); continuing fail-open", type(exc).__name__)
        return empty

    result = fetch_domain_age(dom, transport=transport, now=now_dt)
    try:
        with db, db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.rdap_cache(domain, created_at, age_days, status, checked_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (domain) DO UPDATE SET
                    created_at = EXCLUDED.created_at,
                    age_days = EXCLUDED.age_days,
                    status = EXCLUDED.status,
                    checked_at = EXCLUDED.checked_at""",
                (dom, result["created_at"], result["age_days"], result["status"], now_dt),
            )
    except Exception as exc:
        log.warning("rdap cache write skipped (%s)", type(exc).__name__)
    return {**result, "cached": False}


def reserve_live_rdap_slot(store, domain: str, *, now: datetime | None = None) -> tuple[bool, dict]:
    """Main-thread helper: check RDAP eligibility/cache and atomically reserve 1 daily quota slot.

    Returns `(should_fetch_live, pre_result)`:
    - `(False, result)` when domain is ineligible, unsupported_tld, fresh in cache, or quota-exhausted.
    - `(True, {})` when caller should perform a network-only `fetch_domain_age()` call and then
      persist the result via `write_rdap_cache()` on the main thread.
    """
    from .features import is_shared_or_multi_tenant_host

    dom = (domain or "").strip().lower().rstrip(".")
    empty = {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "cached": False, "young": False}
    if dom and is_shared_or_multi_tenant_host(dom):
        return False, {**empty, "reason": "shared_platform_host"}
    if not public_registration(dom):
        return False, {**empty, "reason": "non_public_domain"}
    url, _ = resolve_rdap_url(dom)
    if url is None:
        return False, {**empty, "reason": "unsupported_tld"}
    db = getattr(store, "db", None)
    mailbox = getattr(store, "mailbox", "") or ""
    if db is None or not getattr(store, "dsn", None):
        return True, {}

    now_dt = now or datetime.now(timezone.utc)
    try:
        with db, db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.rdap_cache') IS NOT NULL")
            if not cur.fetchone()[0]:
                return False, empty
            cur.execute(
                "SELECT created_at, age_days, status, checked_at FROM dokimasia.rdap_cache WHERE domain = %s",
                (dom,),
            )
            cached = cur.fetchone()
            if cached:
                c_created, c_age, c_status, c_checked = (
                    (cached["created_at"], cached["age_days"], cached["status"], cached["checked_at"])
                    if isinstance(cached, dict) else cached
                )
                if c_status in ("ok", "registered_no_age"):
                    ttl = timedelta(days=CACHE_TTL_DAYS)
                elif c_status == "not_found":
                    ttl = timedelta(hours=NEG_CACHE_HOURS)
                else:
                    ttl = timedelta(minutes=TRANSIENT_RETRY_MINUTES)
                if c_checked and now_dt - c_checked <= ttl:
                    age = (
                        max(0, int((now_dt - c_created).total_seconds() // 86400))
                        if c_created is not None else c_age
                    )
                    return False, {
                        "domain": dom,
                        "status": c_status,
                        "created_at": c_created.isoformat() if c_created else None,
                        "age_days": age,
                        "cached": True,
                        "young": bool(c_status == "ok" and age is not None and age < YOUNG_DOMAIN_DAYS),
                    }

            from . import instance as _instance
            tz_name = _instance.current_instance().instance.timezone if _instance.has_explicit_instance() else "UTC"
            cur.execute("SELECT (clock_timestamp() AT TIME ZONE %s)::date", (tz_name,))
            day = cur.fetchone()[0]
            cur.execute("SELECT pg_advisory_xact_lock(824821, hashtext(%s))", (mailbox,))
            cur.execute(
                """INSERT INTO dokimasia.rdap_quota(mailbox, day, calls) VALUES (%s, %s, 0)
                ON CONFLICT (mailbox, day) DO NOTHING""",
                (mailbox, day),
            )
            cur.execute(
                "SELECT calls FROM dokimasia.rdap_quota WHERE mailbox = %s AND day = %s FOR UPDATE",
                (mailbox, day),
            )
            used = int(cur.fetchone()[0])
            if used >= _effective_daily_quota():
                return False, {**empty, "reason": "quota"}
            cur.execute(
                "UPDATE dokimasia.rdap_quota SET calls = calls + 1 WHERE mailbox = %s AND day = %s",
                (mailbox, day),
            )
            return True, {}
    except Exception as exc:
        log.warning("rdap cache/quota unavailable (%s); continuing fail-open", type(exc).__name__)
        return False, empty


def write_rdap_cache(store, domain: str, result: dict, *, now: datetime | None = None) -> None:
    """Main-thread helper: upsert a completed live RDAP result into `dokimasia.rdap_cache`."""
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not isinstance(result, dict):
        return
    dom = (domain or "").strip().lower().rstrip(".")
    if not dom:
        return
    now_dt = now or datetime.now(timezone.utc)
    try:
        with db, db.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.rdap_cache(domain, created_at, age_days, status, checked_at)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (domain) DO UPDATE SET
                    created_at = EXCLUDED.created_at,
                    age_days = EXCLUDED.age_days,
                    status = EXCLUDED.status,
                    checked_at = EXCLUDED.checked_at""",
                (dom, result.get("created_at"), result.get("age_days"), result.get("status", "unavailable"), now_dt),
            )
    except Exception as exc:
        log.warning("rdap cache write skipped (%s)", type(exc).__name__)
