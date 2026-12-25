"""Rank 5b: Cached RDAP domain-age enrichment (registrable domain only, zero URL fetching).

Strict safety contract:
- Only public registrable domains pass `public_registration(domain)`.
- Allows at most 1 HTTPS redirect to a verified public host (required for rdap.org IANA bootstrap).
- Strict 2.5s timeout, 64 KB response cap, 7-day PG cache (24h negative cache), 15/day/mailbox quota.
- Always fails open to status='unavailable' without stalling mail processing.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
from urllib.error import HTTPError
from urllib.parse import urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener

from .pipeline_metrics import timed_lookup
from . import virustotal
from .public_suffix import registrable_domain

log = logging.getLogger(__name__)

RDAP_URL_TEMPLATE = "https://rdap.org/domain/{domain}"
TIMEOUT_S = 2.5
MAX_BYTES = 65_536
CACHE_TTL_DAYS = 7
NEG_CACHE_HOURS = 24
DAILY_QUOTA = 15
YOUNG_DOMAIN_DAYS = 90


def public_registration(domain: str) -> bool:
    dom = (domain or "").strip().lower().rstrip(".")
    return bool(
        dom
        and dom == registrable_domain(dom, include_private=False, require_known_suffix=True)
        and dom == registrable_domain(dom)
        and virustotal.public_host("https://" + dom) == dom
    )


class _SafeRdapRedirect(HTTPRedirectHandler):
    """Allow at most one HTTPS redirect to a verified public host for IANA RDAP bootstrap."""

    def __init__(self, max_hops: int = 1):
        self.max_hops = max_hops
        self.hops = 0

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if code not in (301, 302, 303, 307, 308) or self.hops >= self.max_hops:
            return None
        try:
            parsed = urlparse(newurl)
            host = parsed.hostname
        except ValueError:
            return None
        if parsed.scheme != "https" or not host:
            return None
        if virustotal.public_host(f"https://{host}") != host.lower():
            return None
        self.hops += 1
        return Request(newurl, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "dokimasia-rdap/1.0"})


def parse_registration_date(payload: dict) -> datetime | None:
    if not isinstance(payload, dict):
        return None
    for ev in payload.get("events") or ():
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
        except ValueError:
            continue
    return None


def _default_transport(url: str, timeout: float) -> tuple[int, bytes]:
    import base64
    import os
    from urllib.request import ProxyHandler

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
        if not isinstance(data, dict) or not data.get("ok"):
            return int((data or {}).get("status") or 502), b""
        return int(data.get("status") or 200), base64.b64decode(str(data.get("body_b64") or ""), validate=True)

    req = Request(url, headers={"Accept": "application/rdap+json, application/json", "User-Agent": "dokimasia-rdap/1.0"})
    opener = build_opener(_SafeRdapRedirect(max_hops=1))
    try:
        with opener.open(req, timeout=timeout) as resp:
            return int(getattr(resp, "status", 200)), resp.read(MAX_BYTES + 1)
    except HTTPError as err:
        return int(err.code), b""


def fetch_domain_age(domain: str, *, timeout: float = TIMEOUT_S,
                     transport=_default_transport, now: datetime | None = None) -> dict:
    dom = (domain or "").strip().lower().rstrip(".")
    if not public_registration(dom):
        return {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "young": False}
    now_dt = now or datetime.now(timezone.utc)
    url = RDAP_URL_TEMPLATE.format(domain=dom)
    try:
        status_code, raw = transport(url, timeout)
    except Exception:
        return {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "young": False}
    if status_code == 404:
        return {"domain": dom, "status": "not_found", "created_at": None, "age_days": None, "young": False}
    if status_code != 200 or not raw or len(raw) > MAX_BYTES:
        return {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "young": False}
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except ValueError:
        return {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "young": False}
    if not isinstance(payload, dict):
        return {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "young": False}
    created = parse_registration_date(payload)
    if created is None:
        return {"domain": dom, "status": "registered_no_age", "created_at": None, "age_days": None, "young": False}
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
    dom = (domain or "").strip().lower().rstrip(".")
    empty = {"domain": dom, "status": "unavailable", "created_at": None, "age_days": None, "cached": False, "young": False}
    if not public_registration(dom):
        return empty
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
                ttl = (
                    timedelta(days=CACHE_TTL_DAYS)
                    if c_status in ("ok", "registered_no_age")
                    else timedelta(hours=NEG_CACHE_HOURS)
                )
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
