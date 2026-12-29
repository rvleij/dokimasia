"""Wave 3A: Pull-only local public threat intelligence (zero outbound network I/O here).

All feed downloads live in `scripts/public_intel_sync.py`. Daemons ONLY perform fast (<1ms)
local PostgreSQL lookups against `dokimasia.public_threat_host` — zero email data ever
leaves the host, and external feed outages never stall mail processing.
"""
from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime, timezone
import ipaddress
import logging
import re
from urllib.parse import urlparse

from psycopg2.extras import execute_values

from .features import MULTI_TENANT_SUFFIXES, is_multi_tenant_host  # noqa: F401

log = logging.getLogger(__name__)

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

THREAT_FEEDS: tuple[str, ...] = ("disposable_email", "openphish_host")
FEED_TTL_SECONDS: dict[str, int] = {
    "openphish_host": 72 * 3600,
    "disposable_email": 14 * 86400,
}
INACTIVE_RETENTION_DAYS = 30
CLASSIFICATION_VERSION = 1

# Shared root hosts that must NEVER enter exact-host phishing feeds (high multi-tenant FP risk).
SHARED_ROOT_HOSTS = frozenset({
    "google.com", "www.google.com", "docs.google.com", "sites.google.com", "drive.google.com",
    "forms.gle", "storage.googleapis.com", "firebasestorage.googleapis.com", "mail.google.com", "accounts.google.com",
    "microsoft.com", "www.microsoft.com", "forms.office.com", "onedrive.live.com",
    "login.microsoftonline.com", "sharepoint.com", "blob.core.windows.net",
    "onmicrosoft.com", "onmicrosoft.de", "appspotmail.com",
    "github.com", "gist.github.com", "raw.githubusercontent.com",
    "apple.com", "www.apple.com", "icloud.com",
    "paypal.com", "www.paypal.com", "dropbox.com", "www.dropbox.com",
    "canva.com", "www.canva.com", "linktr.ee", "bit.ly", "t.co", "tinyurl.com",
    "amazonaws.com", "s3.amazonaws.com", "cloudflare.com",
    "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "workers.dev", "github.io", "canva.site", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "azurewebsites.net", "surge.sh", "r2.dev",
})


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def normalize_host(raw: str) -> str | None:
    h = (raw or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or _is_ip(h) or not _HOST_RE.fullmatch(h):
        return None
    return h


def _coerce_utc(ts: object) -> datetime | None:
    if isinstance(ts, datetime):
        if ts.tzinfo is None:
            return ts.replace(tzinfo=timezone.utc)
        return ts.astimezone(timezone.utc)
    if isinstance(ts, str) and ts.strip():
        try:
            dt_val = datetime.fromisoformat(ts.strip().replace("Z", "+00:00"))
            return dt_val.replace(tzinfo=timezone.utc) if dt_val.tzinfo is None else dt_val.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


def parse_disposable_domains(text: str) -> list[str]:
    hosts: set[str] = set()
    for line in (text or "").splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        h = normalize_host(item)
        if h and h not in SHARED_ROOT_HOSTS:
            hosts.add(h)
    return sorted(hosts)


def parse_openphish_hosts(text: str) -> list[str]:
    """Extract exact hostnames from OpenPhish URLs, strictly excluding IPs & shared root hosts."""
    hosts: set[str] = set()
    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        try:
            parsed = urlparse(raw if "://" in raw else "https://" + raw)
            parsed_host = parsed.hostname or ""
        except ValueError:
            continue
        h = normalize_host(parsed_host)
        if not h or h in SHARED_ROOT_HOSTS:
            continue
        hosts.add(h)
    return sorted(hosts)


def replace_feed(
    conn,
    feed: str,
    hosts: list[str],
    *,
    sha256_hex: str,
    detail: str = "ok",
    inactive_retention_days: int = INACTIVE_RETENTION_DAYS,
) -> dict:
    """Atomically sync one pull-only public feed in PostgreSQL and prune aged inactive rows."""
    if feed not in THREAT_FEEDS:
        raise ValueError(f"unsupported public feed: {feed!r}")
    clean = sorted({h for h in (normalize_host(x) for x in hosts) if h and h not in SHARED_ROOT_HOSTS})
    if not clean:
        raise ValueError(f"refusing to replace feed {feed!r} with empty host set")
    retention_days = max(1, int(inactive_retention_days))
    with conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE dokimasia.public_threat_host SET active = false WHERE feed = %s AND active",
            (feed,),
        )
        execute_values(
            cur,
            """INSERT INTO dokimasia.public_threat_host(feed, host, first_seen, last_seen, active)
            VALUES %s
            ON CONFLICT (feed, host) DO UPDATE SET
                last_seen = now(),
                active = true""",
            [(feed, h) for h in clean],
            template="(%s, %s, now(), now(), true)",
            page_size=1000,
        )
        cur.execute(
            """DELETE FROM dokimasia.public_threat_host
            WHERE feed = %s
              AND NOT active
              AND last_seen < now() - (%s * interval '1 day')""",
            (feed, retention_days),
        )
        pruned = int(cur.rowcount or 0)
        cur.execute(
            """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
            VALUES (%s, now(), %s, %s, 'ok', %s)
            ON CONFLICT (feed) DO UPDATE SET
                synced_at = EXCLUDED.synced_at,
                item_count = EXCLUDED.item_count,
                sha256 = EXCLUDED.sha256,
                status = EXCLUDED.status,
                detail = EXCLUDED.detail""",
            (feed, len(clean), sha256_hex, detail),
        )
    return {"feed": feed, "count": len(clean), "pruned": pruned, "status": "ok"}


def record_sync_failure(conn, feed: str, detail: str) -> None:
    """Record a failed sync attempt without renewing the last-successful snapshot timestamp."""
    if feed not in THREAT_FEEDS:
        raise ValueError(f"unsupported public feed: {feed!r}")
    err_detail = (str(detail or "error").strip() or "error")[:120]
    with conn, conn.cursor() as cur:
        cur.execute(
            """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
            VALUES (%s, now(), 0, repeat('0', 64), 'failed', %s)
            ON CONFLICT (feed) DO UPDATE SET
                status = 'failed',
                detail = EXCLUDED.detail""",
            (feed, err_detail),
        )


def inspect_feed_health(
    cur,
    *,
    now: datetime | None = None,
    enabled: bool = True,
    feeds: tuple[str, ...] = THREAT_FEEDS,
) -> dict[str, dict]:
    """Compute consistent freshness state for each threat feed across lookup, Portal, and ops.

    States:
    - ``disabled``: ``features.public_intel_feeds`` is off.
    - ``never_synced``: no successful snapshot exists (missing row or zero successful items).
    - ``fresh``: last sync succeeded and is within TTL.
    - ``failing_usable``: last attempt failed, but retained snapshot is still within TTL.
    - ``expired``: retained snapshot exceeded its TTL (usable=False).

    For legacy failed snapshots written before ``record_sync_failure()`` preserved
    ``synced_at``, active rows' ``max(last_seen)`` supplies the true last-successful timestamp.
    """
    ref_now = _coerce_utc(now) or datetime.now(timezone.utc)
    if not enabled:
        return {
            feed: {
                "feed": feed,
                "state": "disabled",
                "usable": False,
                "status": "disabled",
                "item_count": 0,
                "synced_at": None,
                "age_seconds": None,
                "ttl_seconds": FEED_TTL_SECONDS.get(feed, 72 * 3600),
                "detail": "",
            }
            for feed in feeds
        }

    cur.execute(
        """SELECT feed, status, item_count, synced_at, detail
        FROM dokimasia.public_feed_sync
        WHERE feed = ANY(%s)""",
        (list(feeds),),
    )
    sync_rows: dict[str, dict] = {}
    for row in cur.fetchall() or ():
        if isinstance(row, Mapping):
            f = str(row.get("feed") or "")
            sync_rows[f] = {
                "status": str(row.get("status") or ""),
                "item_count": int(row.get("item_count") or 0),
                "synced_at": _coerce_utc(row.get("synced_at")),
                "detail": str(row.get("detail") or ""),
            }
        elif isinstance(row, (tuple, list)) and len(row) >= 4:
            f = str(row[0] or "")
            sync_rows[f] = {
                "status": str(row[1] or ""),
                "item_count": int(row[2] or 0),
                "synced_at": _coerce_utc(row[3]),
                "detail": str(row[4] or "") if len(row) >= 5 else "",
            }

    # For failed rows with item_count > 0, reconcile legacy overwritten synced_at against
    # active indicator last_seen so a broken feed can never look perpetually fresh.
    failed_with_items = [
        f for f in feeds
        if f in sync_rows and sync_rows[f]["status"] == "failed" and sync_rows[f]["item_count"] > 0
    ]
    active_last_seen: dict[str, datetime | None] = {}
    if failed_with_items:
        cur.execute(
            """SELECT feed, max(last_seen) AS max_last_seen
            FROM dokimasia.public_threat_host
            WHERE active AND feed = ANY(%s)
            GROUP BY feed""",
            (failed_with_items,),
        )
        for row in cur.fetchall() or ():
            if isinstance(row, Mapping):
                active_last_seen[str(row.get("feed") or "")] = _coerce_utc(row.get("max_last_seen"))
            elif isinstance(row, (tuple, list)) and len(row) >= 2:
                active_last_seen[str(row[0] or "")] = _coerce_utc(row[1])

    out: dict[str, dict] = {}
    for feed in feeds:
        ttl = int(FEED_TTL_SECONDS.get(feed, 72 * 3600))
        rec = sync_rows.get(feed)
        if not rec or rec["item_count"] <= 0:
            out[feed] = {
                "feed": feed,
                "state": "never_synced",
                "usable": False,
                "status": rec["status"] if rec else "missing",
                "item_count": 0,
                "synced_at": None,
                "age_seconds": None,
                "ttl_seconds": ttl,
                "detail": rec["detail"] if rec else "",
            }
            continue

        eff_ts = rec["synced_at"]
        if rec["status"] == "failed":
            active_ts = active_last_seen.get(feed)
            if active_ts is None:
                # Snapshot claims items, but no active indicator rows remain.
                out[feed] = {
                    "feed": feed,
                    "state": "never_synced",
                    "usable": False,
                    "status": "failed",
                    "item_count": 0,
                    "synced_at": None,
                    "age_seconds": None,
                    "ttl_seconds": ttl,
                    "detail": rec["detail"],
                }
                continue
            if eff_ts is None or active_ts < eff_ts:
                eff_ts = active_ts

        if eff_ts is None:
            out[feed] = {
                "feed": feed,
                "state": "never_synced",
                "usable": False,
                "status": rec["status"],
                "item_count": rec["item_count"],
                "synced_at": None,
                "age_seconds": None,
                "ttl_seconds": ttl,
                "detail": rec["detail"],
            }
            continue

        age_s = max(0.0, (ref_now - eff_ts).total_seconds())
        if age_s > ttl:
            state = "expired"
            usable = False
        elif rec["status"] == "ok":
            state = "fresh"
            usable = True
        else:
            state = "failing_usable"
            usable = True
        out[feed] = {
            "feed": feed,
            "state": state,
            "usable": usable,
            "status": rec["status"],
            "item_count": rec["item_count"],
            "synced_at": eff_ts,
            "age_seconds": int(age_s),
            "ttl_seconds": ttl,
            "detail": rec["detail"],
        }
    return out


def sanitize_openphish_entries(entries: object, *, limit: int | None = None) -> list[dict]:
    """Normalize structured or legacy OpenPhish entries into deduplicated `{host, multi_tenant}` dicts.

    Dedicated hosts are sorted before multi-tenant hosts when a display cap (`limit`) is applied,
    so capping display items never drops a dedicated phishing host behind multi-tenant entries.
    """
    if not isinstance(entries, (list, tuple, set, frozenset)):
        return []
    by_host: dict[str, bool] = {}
    for entry in entries:
        raw_host = ""
        flag_mt: bool | None = None
        if isinstance(entry, Mapping):
            raw_host = str(entry.get("host") or "")
            if "multi_tenant" in entry and entry.get("multi_tenant") is not None:
                flag_mt = bool(entry.get("multi_tenant"))
        elif isinstance(entry, str):
            raw_host = entry
        else:
            continue
        host = normalize_host(raw_host)
        if not host:
            continue
        is_mt = bool(flag_mt) or is_multi_tenant_host(host) or (host in SHARED_ROOT_HOSTS)
        if host in by_host:
            # If the same host appears twice, keep dedicated (False) only if neither entry marked multi-tenant
            # and host itself is not shared/multi-tenant.
            by_host[host] = bool(by_host[host] or is_mt)
        else:
            by_host[host] = is_mt
    ordered = sorted(
        ({"host": h, "multi_tenant": mt} for h, mt in by_host.items()),
        key=lambda item: (bool(item["multi_tenant"]), item["host"]),
    )
    if limit is not None and limit >= 0:
        return ordered[:limit]
    return ordered


def classify_public_intel(pub_intel: object) -> dict:
    """Single authoritative classification of local public threat-intelligence hits.

    Consumed across scoring (`signals.py`), action policy (`policy.py`), Stage-2 contracts
    (`investigator.py`, `flag_investigation.py`), handoff (`round_handoff.py`), and learning
    vetoes (`profile_behavior.py`).

    Wave 1-2 policy:
    - Dedicated OpenPhish host -> hard high-confidence Level 3 (`openphish_host`).
    - Multi-tenant OpenPhish host -> soft Level 1 (`openphish_multi_tenant_host`), grounded clearance only.
    - Disposable sender domain -> soft Level 1 (`disposable_email`), grounded clearance only.
    - Unclassified legacy positive (`matched=True` with no typed indicator) -> fails closed to human review.
    """
    base = {
        "version": CLASSIFICATION_VERSION,
        "has_any_hit": False,
        "hard_block": False,
        "high_confidence_hard": False,
        "unclassified_legacy": False,
        "soft_disposable": False,
        "disposable_domain": "",
        "dedicated_hosts": [],
        "verified_dedicated_hosts": [],
        "multi_tenant_hosts": [],
        "soft_link_hosts": [],
        "has_soft_hit": False,
        "signal_codes": (),
        "floor": "safe",
        "stale_feeds": [],
        "unavailable": False,
        "disabled": False,
    }
    if not isinstance(pub_intel, Mapping):
        return base

    raw_entries = pub_intel.get("openphish_hosts")
    verified_dedicated_set: set[str] = set()
    if isinstance(raw_entries, (list, tuple, set, frozenset)):
        for raw_entry in raw_entries:
            if isinstance(raw_entry, Mapping) and raw_entry.get("multi_tenant") is False:
                h = normalize_host(str(raw_entry.get("host") or ""))
                if h and h not in SHARED_ROOT_HOSTS and not is_multi_tenant_host(h):
                    verified_dedicated_set.add(h)
    verified_dedicated = sorted(verified_dedicated_set)

    entries = sanitize_openphish_entries(raw_entries)
    dedicated = sorted(e["host"] for e in entries if not e["multi_tenant"])
    verified_dedicated = sorted(verified_dedicated_set & set(dedicated))
    multi_tenant = sorted(e["host"] for e in entries if e["multi_tenant"])

    disposable = bool(pub_intel.get("disposable_sender"))
    disposable_domain = normalize_host(str(pub_intel.get("disposable_domain") or "")) or ""
    raw_matched = bool(pub_intel.get("matched"))
    unparseable_raw_entry = bool(
        isinstance(raw_entries, (list, tuple, set, frozenset)) and len(raw_entries) > 0 and not entries
    )
    unclassified_legacy = bool(
        (raw_matched or unparseable_raw_entry)
        and not disposable
        and not dedicated
        and not multi_tenant
    )

    codes: list[str] = []
    if dedicated:
        codes.append("openphish_host")
    if multi_tenant:
        codes.append("openphish_multi_tenant_host")
    if disposable:
        codes.append("disposable_email")

    if dedicated:
        floor = "suspicious"
    elif multi_tenant or disposable or unclassified_legacy:
        floor = "review"
    else:
        floor = "safe"

    stale = [str(f) for f in (pub_intel.get("stale_feeds") or ()) if str(f).strip()]
    return {
        "version": CLASSIFICATION_VERSION,
        "has_any_hit": bool(dedicated or multi_tenant or disposable or unclassified_legacy),
        "hard_block": bool(dedicated),
        "high_confidence_hard": bool(dedicated),
        "unclassified_legacy": unclassified_legacy,
        "soft_disposable": disposable,
        "disposable_domain": disposable_domain,
        "dedicated_hosts": dedicated,
        "verified_dedicated_hosts": verified_dedicated,
        "multi_tenant_hosts": multi_tenant,
        "soft_link_hosts": list(multi_tenant),
        "has_soft_hit": bool(disposable or multi_tenant),
        "signal_codes": tuple(codes),
        "floor": floor,
        "stale_feeds": stale,
        "unavailable": bool(pub_intel.get("unavailable")),
        "disabled": bool(pub_intel.get("disabled")),
    }


def _row_bool(row: object) -> bool:
    if not row:
        return False
    if isinstance(row, Mapping):
        return bool(next(iter(row.values()), False))
    return bool(row[0])


def check_local(
    store,
    sender_domain: str,
    link_hosts: list[str] | tuple[str, ...] = (),
    *,
    enabled: bool = True,
    now: datetime | None = None,
) -> dict:
    """Fast (<1ms) local PG lookup for disposable sender domains and exact OpenPhish link hosts."""
    empty = {
        "disposable_sender": False,
        "disposable_domain": "",
        "openphish_hosts": [],
        "stale_feeds": [],
        "unavailable": False,
        "disabled": False,
    }
    if not enabled:
        return {**empty, "disabled": True}

    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None):
        return empty

    s_dom = normalize_host(sender_domain or "")
    l_hosts = sorted({h for h in (normalize_host(x) for x in (link_hosts or ())) if h})
    lookup_set = sorted(({s_dom} if s_dom else set()) | set(l_hosts))
    if not lookup_set:
        return empty

    usable_feeds: set[str] = set(THREAT_FEEDS)
    stale_feeds: list[str] = []
    feed_status: dict[str, str] = {}
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.public_threat_host') IS NOT NULL")
            if not _row_bool(cur.fetchone()):
                return {**empty, "unavailable": True}

            cur.execute("SELECT to_regclass('dokimasia.public_feed_sync') IS NOT NULL")
            if _row_bool(cur.fetchone()):
                health = inspect_feed_health(cur, now=now, enabled=True)
                usable_feeds = {f for f, info in health.items() if info["usable"]}
                stale_feeds = sorted(f for f, info in health.items() if info["state"] == "expired")
                feed_status = {f: info["state"] for f, info in health.items()}
                if not usable_feeds:
                    return {
                        **empty,
                        "stale_feeds": stale_feeds,
                        "feed_status": feed_status,
                    }

            cur.execute(
                """SELECT feed, host FROM dokimasia.public_threat_host
                WHERE active AND host = ANY(%s) AND feed = ANY(%s)""",
                (lookup_set, sorted(usable_feeds)),
            )
            rows = cur.fetchall()
    except Exception as exc:
        log.warning("public_intel local check unavailable (%s); continuing fail-open", type(exc).__name__)
        return {**empty, "unavailable": True}

    disposable = False
    openphish: list[dict] = []
    l_set = set(l_hosts)
    for row in rows:
        feed, host = (row["feed"], row["host"]) if isinstance(row, Mapping) else (row[0], row[1])
        if feed not in usable_feeds:
            continue
        if feed == "disposable_email" and s_dom and host == s_dom:
            disposable = True
        elif feed == "openphish_host" and host in l_set:
            openphish.append({"host": host, "multi_tenant": is_multi_tenant_host(host)})
    openphish.sort(key=lambda x: x["host"])
    out = {
        "disposable_sender": disposable,
        "disposable_domain": s_dom if disposable else "",
        "openphish_hosts": openphish,
        "stale_feeds": stale_feeds,
        "unavailable": False,
        "disabled": False,
    }
    if feed_status:
        out["feed_status"] = feed_status
    return out
