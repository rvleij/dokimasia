"""Pull-only local public threat intelligence v2 (zero outbound network I/O here).

All feed downloads live in `scripts/public_intel_sync.py`. Daemons ONLY perform fast (<1ms)
local PostgreSQL lookups against `dokimasia.public_threat_url_hash` (SHA-256 digests of
canonicalized URLs) and `dokimasia.public_threat_host` — zero email data, raw URLs, or
per-message lookup hashes ever leave the host or enter persistence/logs/prompts.

Wave 3 policy (`CLASSIFICATION_VERSION = 2`):
- Fresh exact URL SHA-256 match (`public_intel_url_exact`) -> Level 3 (`phishing`), never clearable.
- Single-feed bare OpenPhish host (`openphish_host` or `openphish_multi_tenant_host`) -> Level 1
  (`review`), Stage-2 clearable only with host-specific destination-link grounding.
- Disposable sender domain (`disposable_email`) -> Level 1 (`review`), grounded clearance only.
- Expired/disabled/unavailable feeds -> zero floor contribution (diagnostic metadata only).
- Unclassified legacy positive (`matched=True` alone) -> fails closed to human review.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from hashlib import sha256
import ipaddress
import logging
import re
from urllib.parse import urlsplit

from psycopg2.extras import execute_values

from .features import (  # noqa: F401
    BARE_HOST_FEED_EXTRA_EXCLUDED,
    MULTI_TENANT_SUFFIXES,
    SHARED_PLATFORM_EXACT_HOSTS,
    is_bare_host_feed_excluded,
    is_multi_tenant_host,
    is_shared_or_multi_tenant_host,
)

log = logging.getLogger(__name__)

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")

THREAT_FEEDS: tuple[str, ...] = ("disposable_email", "openphish_host")
URL_HASH_FEEDS: tuple[str, ...] = ("openphish_host",)
FEED_TTL_SECONDS: dict[str, int] = {
    "openphish_host": 72 * 3600,
    "disposable_email": 14 * 86400,
}
INACTIVE_RETENTION_DAYS = 30
URL_NORM_VERSION = 1
CLASSIFICATION_VERSION = 2
MAX_URL_LOOKUPS = 100
VALID_THREAT_KINDS = frozenset({"phishing", "malware", "credential"})

# Backward-compatible export consolidated with features.py unified host classifier.
SHARED_ROOT_HOSTS = SHARED_PLATFORM_EXACT_HOSTS | BARE_HOST_FEED_EXTRA_EXCLUDED


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


_EXPLICIT_SCHEME_PREFIX_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*$")


def _normalize_ip(host: str) -> str | None:
    raw = (host or "").strip()
    if raw.startswith("[") and raw.endswith("]"):
        raw = raw[1:-1]
    if not raw or "%" in raw:
        return None
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return None
    if getattr(addr, "scope_id", None) is not None:
        return None
    res = str(addr).lower()
    if not res or len(res) > 253:
        return None
    return res


def normalize_host(raw: str) -> str | None:
    h = (raw or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or _is_ip(h):
        return None
    if not h.isascii():
        try:
            h = h.encode("idna").decode("ascii").lower().rstrip(".")
        except UnicodeError:
            return None
    if not h or len(h) > 253 or _is_ip(h) or not _HOST_RE.fullmatch(h):
        return None
    return h


def normalize_host_or_ip(raw: str) -> str | None:
    ip = _normalize_ip(raw)
    if ip is not None:
        return ip
    return normalize_host(raw)


def canonicalize_url_v1(raw_url: str, *, allow_schemeless: bool = False) -> tuple[str, str] | None:
    """Versioned (`norm_version = 1`) canonical URL contract shared by ingestion and lookup.

    - Lowercases scheme (`http`/`https`) and IDNA/ASCII host (or canonical IPv4/IPv6 literal).
    - Strips userinfo so `bank.com@evil.test/login` still matches `evil.test/login`.
    - Strips default ports (`:80` for `http`, `:443` for `https`); preserves non-default ports.
    - Defaults empty path to `/`; preserves path case, percent-encoding, and query string.
    - Strips `#fragment` (defeating per-victim `#email` lures) EXCEPT SPA hash-routes starting
      with `#/` (preventing collisions across distinct SPA routes on shared hosts).

    Returns `(canonical_url, normalized_host_or_ip)` or `None` for non-HTTP(S) / malformed inputs.
    """
    if not isinstance(raw_url, str):
        return None
    s = raw_url.strip()
    if not s or _CTRL_RE.search(s):
        return None
    if s.startswith("//"):
        s = "https:" + s
    elif "://" not in s:
        if not allow_schemeless:
            return None
        # Reject explicit non-HTTP schemes (e.g. `mailto:`, `javascript:`, `data:`, `ftp:`)
        # while permitting schemeless `host.tld:8080/path` and bracketed IPv6 `[2001:db8::1]/path`.
        if not s.startswith("["):
            head = re.split(r"[/?#]", s, maxsplit=1)[0]
            if ":" in head:
                before_colon = head.split(":", 1)[0]
                if "." not in before_colon and _EXPLICIT_SCHEME_PREFIX_RE.fullmatch(before_colon):
                    return None
        s = "https://" + s
    try:
        parsed = urlsplit(s)
    except ValueError:
        return None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        return None
    raw_host = parsed.hostname
    if not raw_host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None

    ip = _normalize_ip(raw_host)
    if ip is not None:
        host_clean = ip
        authority_host = f"[{ip}]" if ":" in ip else ip
    else:
        host_clean = normalize_host(raw_host)
        if not host_clean:
            return None
        authority_host = host_clean

    default_port = 80 if scheme == "http" else 443
    port_part = f":{port}" if (port is not None and port != default_port) else ""
    path = parsed.path or "/"
    if not path.startswith("/"):
        path = "/" + path
    query_part = f"?{parsed.query}" if parsed.query else ""
    frag = parsed.fragment or ""
    frag_part = f"#{frag}" if frag.startswith("/") else ""
    canonical = f"{scheme}://{authority_host}{port_part}{path}{query_part}{frag_part}"
    return canonical, host_clean


def hash_canonical_url(raw_url: str, *, allow_schemeless: bool = False) -> tuple[str, str] | None:
    """Return `(url_sha256, normalized_host_or_ip)` under `norm_version = 1`."""
    res = canonicalize_url_v1(raw_url, allow_schemeless=allow_schemeless)
    if res is None:
        return None
    canonical, host_clean = res
    return sha256(canonical.encode("utf-8")).hexdigest(), host_clean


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
        if h and not is_bare_host_feed_excluded(h):
            hosts.add(h)
    return sorted(hosts)


def parse_openphish_feed(text: str) -> tuple[list[str], list[tuple[str, str]]]:
    """Parse OpenPhish feed lines into `(bare_hosts, exact_url_hashes)`.

    Exact URL hashes are computed BEFORE shared-host and IP exclusions so exact phishing URLs
    hosted on `pages.dev`, `docs.google.com`, `bit.ly`, `sharepoint.com`, and IP literals match
    at Level 3 (`public_intel_url_exact`) without ever affecting benign sibling tenants.
    Bare hostnames exclude IPs and shared root platforms (`is_bare_host_feed_excluded`).
    """
    hosts: set[str] = set()
    url_hashes: dict[str, str] = {}
    for line in (text or "").splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#"):
            continue
        hashed = hash_canonical_url(raw, allow_schemeless=True)
        if hashed is None:
            continue
        digest, host_or_ip = hashed
        url_hashes.setdefault(digest, host_or_ip)
        h = normalize_host(host_or_ip)
        if h and not is_bare_host_feed_excluded(h):
            hosts.add(h)
    return sorted(hosts), sorted(url_hashes.items())


def parse_openphish_hosts(text: str) -> list[str]:
    """Extract exact hostnames from OpenPhish URLs, strictly excluding IPs & shared root hosts."""
    hosts, _ = parse_openphish_feed(text)
    return hosts


def _has_feed_sync_v2_columns(cur) -> bool:
    try:
        cur.execute(
            """SELECT count(*)::int FROM information_schema.columns
            WHERE table_schema = 'dokimasia'
              AND table_name = 'public_feed_sync'
              AND column_name IN ('url_hash_count', 'norm_version')"""
        )
        row = cur.fetchone()
        if not row:
            return False
        val = next(iter(row.values()), 0) if isinstance(row, Mapping) else row[0]
        return int(val or 0) == 2
    except (ValueError, TypeError, IndexError):
        return False


def replace_feed(
    conn,
    feed: str,
    hosts: list[str],
    *,
    sha256_hex: str,
    detail: str = "ok",
    inactive_retention_days: int = INACTIVE_RETENTION_DAYS,
    url_hashes: Iterable[tuple[str, str]] | None = None,
    norm_version: int = URL_NORM_VERSION,
    threat_kind: str = "phishing",
) -> dict:
    """Atomically sync one pull-only public feed in PostgreSQL and prune aged inactive rows."""
    if feed not in THREAT_FEEDS:
        raise ValueError(f"unsupported public feed: {feed!r}")
    tkind = str(threat_kind or "phishing").strip().lower()
    if tkind not in VALID_THREAT_KINDS:
        raise ValueError(f"unsupported threat_kind: {threat_kind!r}")
    nver = int(norm_version)
    if nver < 1:
        raise ValueError(f"invalid norm_version: {norm_version!r}")

    clean_hosts = sorted({
        h for h in (normalize_host(x) for x in (hosts or ()))
        if h and not is_bare_host_feed_excluded(h)
    })
    clean_urls_map: dict[str, str] = {}
    if url_hashes is not None:
        for item in url_hashes:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                continue
            digest = str(item[0] or "").strip().lower()
            host_clean = normalize_host_or_ip(str(item[1] or ""))
            if _SHA256_RE.fullmatch(digest) and host_clean:
                clean_urls_map.setdefault(digest, host_clean)
    clean_urls = sorted(clean_urls_map.items())

    if not clean_hosts and not clean_urls:
        raise ValueError(f"refusing to replace feed {feed!r} with empty indicator set")
    retention_days = max(1, int(inactive_retention_days))
    pruned_urls = 0
    wrote_url_hashes = False
    with conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE dokimasia.public_threat_host SET active = false WHERE feed = %s AND active",
            (feed,),
        )
        if clean_hosts:
            execute_values(
                cur,
                """INSERT INTO dokimasia.public_threat_host(feed, host, first_seen, last_seen, active)
                VALUES %s
                ON CONFLICT (feed, host) DO UPDATE SET
                    last_seen = now(),
                    active = true""",
                [(feed, h) for h in clean_hosts],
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
        pruned_hosts = int(cur.rowcount or 0)

        if url_hashes is not None:
            cur.execute("SELECT to_regclass('dokimasia.public_threat_url_hash') IS NOT NULL")
            if _row_bool(cur.fetchone()):
                wrote_url_hashes = True
                cur.execute(
                    """UPDATE dokimasia.public_threat_url_hash
                    SET active = false
                    WHERE feed = %s AND norm_version = %s AND active""",
                    (feed, nver),
                )
                if clean_urls:
                    execute_values(
                        cur,
                        """INSERT INTO dokimasia.public_threat_url_hash(
                            feed, norm_version, url_sha256, host, threat_kind, first_seen, last_seen, active
                        )
                        VALUES %s
                        ON CONFLICT (feed, norm_version, url_sha256) DO UPDATE SET
                            host = EXCLUDED.host,
                            threat_kind = EXCLUDED.threat_kind,
                            last_seen = now(),
                            active = true""",
                        [(feed, nver, d, h, tkind) for d, h in clean_urls],
                        template="(%s, %s, %s, %s, %s, now(), now(), true)",
                        page_size=1000,
                    )
                cur.execute(
                    """DELETE FROM dokimasia.public_threat_url_hash
                    WHERE feed = %s
                      AND NOT active
                      AND last_seen < now() - (%s * interval '1 day')""",
                    (feed, retention_days),
                )
                pruned_urls = int(cur.rowcount or 0)

        has_v2_cols = _has_feed_sync_v2_columns(cur)
        eff_norm_ver = nver if (wrote_url_hashes and clean_urls) else 0
        eff_url_cnt = len(clean_urls) if wrote_url_hashes else 0
        if has_v2_cols:
            cur.execute(
                """INSERT INTO dokimasia.public_feed_sync(
                    feed, synced_at, item_count, sha256, status, detail, url_hash_count, norm_version
                )
                VALUES (%s, now(), %s, %s, 'ok', %s, %s, %s)
                ON CONFLICT (feed) DO UPDATE SET
                    synced_at = EXCLUDED.synced_at,
                    item_count = EXCLUDED.item_count,
                    sha256 = EXCLUDED.sha256,
                    status = EXCLUDED.status,
                    detail = EXCLUDED.detail,
                    url_hash_count = EXCLUDED.url_hash_count,
                    norm_version = EXCLUDED.norm_version""",
                (feed, len(clean_hosts), sha256_hex, detail, eff_url_cnt, eff_norm_ver),
            )
        else:
            cur.execute(
                """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
                VALUES (%s, now(), %s, %s, 'ok', %s)
                ON CONFLICT (feed) DO UPDATE SET
                    synced_at = EXCLUDED.synced_at,
                    item_count = EXCLUDED.item_count,
                    sha256 = EXCLUDED.sha256,
                    status = EXCLUDED.status,
                    detail = EXCLUDED.detail""",
                (feed, len(clean_hosts), sha256_hex, detail),
            )
    return {
        "feed": feed,
        "count": len(clean_hosts),
        "url_hash_count": eff_url_cnt,
        "pruned": pruned_hosts,
        "url_hashes_pruned": pruned_urls,
        "norm_version": eff_norm_ver,
        "status": "ok",
    }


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


def _url_hash_coverage_state(feed: str, *, enabled: bool, usable: bool, norm_version: int, url_hash_count: int) -> str:
    if feed not in URL_HASH_FEEDS:
        return "not_applicable"
    if not enabled:
        return "disabled"
    if not usable:
        return "none"
    if norm_version >= URL_NORM_VERSION and url_hash_count > 0:
        return "full"
    return "host_only_legacy"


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
                "url_hash_count": 0,
                "norm_version": 0,
                "url_hash_coverage": _url_hash_coverage_state(
                    feed, enabled=False, usable=False, norm_version=0, url_hash_count=0,
                ),
                "synced_at": None,
                "age_seconds": None,
                "ttl_seconds": FEED_TTL_SECONDS.get(feed, 72 * 3600),
                "detail": "",
            }
            for feed in feeds
        }

    has_v2_cols = _has_feed_sync_v2_columns(cur)
    if has_v2_cols:
        cur.execute(
            """SELECT feed, status, item_count, synced_at, detail, url_hash_count, norm_version
            FROM dokimasia.public_feed_sync
            WHERE feed = ANY(%s)""",
            (list(feeds),),
        )
    else:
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
                "url_hash_count": int(row.get("url_hash_count") or 0),
                "norm_version": int(row.get("norm_version") or 0),
            }
        elif isinstance(row, (tuple, list)) and len(row) >= 4:
            f = str(row[0] or "")
            sync_rows[f] = {
                "status": str(row[1] or ""),
                "item_count": int(row[2] or 0),
                "synced_at": _coerce_utc(row[3]),
                "detail": str(row[4] or "") if len(row) >= 5 else "",
                "url_hash_count": int(row[5] or 0) if len(row) >= 6 else 0,
                "norm_version": int(row[6] or 0) if len(row) >= 7 else 0,
            }

    # For failed rows with items, reconcile legacy overwritten synced_at against
    # active indicator last_seen so a broken feed can never look perpetually fresh.
    failed_with_items = [
        f for f in feeds
        if f in sync_rows
        and sync_rows[f]["status"] == "failed"
        and (sync_rows[f]["item_count"] > 0 or sync_rows[f]["url_hash_count"] > 0)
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
        cur.execute(
            "SELECT COALESCE(has_table_privilege(current_user, to_regclass('dokimasia.public_threat_url_hash'), 'SELECT'), false)"
        )
        can_read_url_hashes = _row_bool(cur.fetchone())
        if can_read_url_hashes:
            cur.execute(
                """SELECT feed, max(last_seen) AS max_last_seen
                FROM dokimasia.public_threat_url_hash
                WHERE active AND feed = ANY(%s)
                GROUP BY feed""",
                (failed_with_items,),
            )
            for row in cur.fetchall() or ():
                if isinstance(row, Mapping):
                    f = str(row.get("feed") or "")
                    ts = _coerce_utc(row.get("max_last_seen"))
                elif isinstance(row, (tuple, list)) and len(row) >= 2:
                    f = str(row[0] or "")
                    ts = _coerce_utc(row[1])
                else:
                    continue
                prev = active_last_seen.get(f)
                if ts is not None and (prev is None or ts > prev):
                    active_last_seen[f] = ts
    else:
        can_read_url_hashes = False

    out: dict[str, dict] = {}
    for feed in feeds:
        ttl = int(FEED_TTL_SECONDS.get(feed, 72 * 3600))
        rec = sync_rows.get(feed)
        if not rec or (rec["item_count"] <= 0 and rec["url_hash_count"] <= 0):
            out[feed] = {
                "feed": feed,
                "state": "never_synced",
                "usable": False,
                "status": rec["status"] if rec else "missing",
                "item_count": 0,
                "url_hash_count": 0,
                "norm_version": 0,
                "url_hash_coverage": _url_hash_coverage_state(
                    feed, enabled=True, usable=False, norm_version=0, url_hash_count=0,
                ),
                "synced_at": None,
                "age_seconds": None,
                "ttl_seconds": ttl,
                "detail": rec["detail"] if rec else "",
            }
            continue

        eff_ts = rec["synced_at"]
        if rec["status"] == "failed":
            active_ts = active_last_seen.get(feed)
            if (
                active_ts is None
                and not can_read_url_hashes
                and rec["item_count"] == 0
                and rec["url_hash_count"] > 0
                and eff_ts is not None
            ):
                active_ts = eff_ts
            if active_ts is None:
                out[feed] = {
                    "feed": feed,
                    "state": "never_synced",
                    "usable": False,
                    "status": "failed",
                    "item_count": 0,
                    "url_hash_count": 0,
                    "norm_version": 0,
                    "url_hash_coverage": _url_hash_coverage_state(
                        feed, enabled=True, usable=False, norm_version=0, url_hash_count=0,
                    ),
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
                "url_hash_count": rec["url_hash_count"],
                "norm_version": rec["norm_version"],
                "url_hash_coverage": _url_hash_coverage_state(
                    feed, enabled=True, usable=False,
                    norm_version=rec["norm_version"], url_hash_count=rec["url_hash_count"],
                ),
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
            "url_hash_count": rec["url_hash_count"],
            "norm_version": rec["norm_version"],
            "url_hash_coverage": _url_hash_coverage_state(
                feed,
                enabled=True,
                usable=usable,
                norm_version=rec["norm_version"],
                url_hash_count=rec["url_hash_count"],
            ),
            "synced_at": eff_ts,
            "age_seconds": int(age_s),
            "ttl_seconds": ttl,
            "detail": rec["detail"],
        }
    return out


def sanitize_openphish_entries(entries: object, *, limit: int | None = None) -> list[dict]:
    """Normalize structured or legacy OpenPhish host entries into `{host, multi_tenant}` dicts.

    Dedicated hosts are sorted before multi-tenant/shared hosts when a display cap (`limit`)
    is applied so capping display items never drops a dedicated host behind multi-tenant entries.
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
        is_mt = bool(flag_mt) or is_shared_or_multi_tenant_host(host)
        if host in by_host:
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


def sanitize_exact_url_matches(entries: object, *, limit: int | None = None) -> list[dict]:
    """Normalize privacy-safe exact URL-hash match records (zero raw URLs, zero digests)."""
    if not isinstance(entries, (list, tuple, set, frozenset)):
        return []
    by_key: dict[tuple[str, str, str], dict] = {}
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        feed = str(entry.get("feed") or "").strip().lower()
        if feed not in URL_HASH_FEEDS:
            continue
        host = normalize_host_or_ip(str(entry.get("host") or ""))
        if not host:
            continue
        tkind = str(entry.get("threat_kind") or "phishing").strip().lower()
        if tkind not in VALID_THREAT_KINDS:
            tkind = "phishing"
        is_mt = bool(entry.get("multi_tenant")) or is_shared_or_multi_tenant_host(host)
        key = (feed, host, tkind)
        if key not in by_key:
            by_key[key] = {
                "feed": feed,
                "host": host,
                "threat_kind": tkind,
                "multi_tenant": is_mt,
            }
        else:
            by_key[key]["multi_tenant"] = bool(by_key[key]["multi_tenant"] or is_mt)
    ordered = [by_key[k] for k in sorted(by_key)]
    if limit is not None and limit >= 0:
        return ordered[:limit]
    return ordered


def classify_public_intel(pub_intel: object, *, signal_codes: object = None) -> dict:
    """Single authoritative classification of local public threat-intelligence hits (v2).

    Consumed across scoring (`signals.py`), action policy (`policy.py`), Stage-2 contracts
    (`investigator.py`, `flag_investigation.py`), handoff (`round_handoff.py`), and learning
    vetoes (`profile_behavior.py`).

    Wave 3 policy:
    - Fresh exact URL SHA-256 match (`public_intel_url_exact`) -> Level 3 (`phishing`),
      hard high-confidence quarantine, NEVER clearable in Stage 2.
    - Reserved `corroborated_hosts` (`public_intel_corroborated_host`) -> inactive in v2026.12.25
      until a second independent phishing feed is onboarded and validated.
    - Single-feed bare OpenPhish host (`openphish_host`, dedicated) -> Level 1 (`review`),
      NOT high-confidence quarantine; Stage-2 clearable only with host-specific `link_history` proof.
    - Multi-tenant/shared OpenPhish host (`openphish_multi_tenant_host`) -> Level 1 (`review`),
      Stage-2 clearable only with host-specific `link_history` proof.
    - Disposable sender domain (`disposable_email`) -> Level 1 (`review`), grounded clearance only.
    - Unclassified legacy positive (`matched=True` alone, or signal_codes asserting a public-intel
      code without the corresponding structured `pub_intel` evidence) -> fails closed to human review.
    """
    sig_code_set = {
        str(c).strip().lower()
        for c in (signal_codes or ())
        if isinstance(c, str) and c.strip()
    } if isinstance(signal_codes, (list, tuple, set, frozenset)) else set()

    pi_map = pub_intel if isinstance(pub_intel, Mapping) else {}

    raw_exact = pi_map.get("exact_url_matches")
    exact_matches = sanitize_exact_url_matches(raw_exact)
    exact_hosts = sorted({e["host"] for e in exact_matches})
    unparseable_exact = bool(
        isinstance(raw_exact, (list, tuple, set, frozenset)) and len(raw_exact) > 0 and not exact_matches
    )

    # Reserved for future multi-feed independent corroboration (inactive in v2026.12.25).
    corroborated: list[str] = []

    raw_entries = pi_map.get("openphish_hosts")
    verified_dedicated_set: set[str] = set()
    if isinstance(raw_entries, (list, tuple, set, frozenset)):
        for raw_entry in raw_entries:
            if isinstance(raw_entry, Mapping) and raw_entry.get("multi_tenant") is False:
                h = normalize_host(str(raw_entry.get("host") or ""))
                if h and not is_shared_or_multi_tenant_host(h) and not is_bare_host_feed_excluded(h):
                    verified_dedicated_set.add(h)

    entries = sanitize_openphish_entries(raw_entries)
    dedicated = sorted(e["host"] for e in entries if not e["multi_tenant"])
    verified_dedicated = sorted(verified_dedicated_set & set(dedicated))
    multi_tenant = sorted(e["host"] for e in entries if e["multi_tenant"])
    soft_link_hosts = sorted(set(dedicated) | set(multi_tenant))

    disposable = bool(pi_map.get("disposable_sender"))
    disposable_domain = normalize_host(str(pi_map.get("disposable_domain") or "")) or ""
    raw_matched = bool(pi_map.get("matched"))
    unparseable_raw_entry = bool(
        isinstance(raw_entries, (list, tuple, set, frozenset)) and len(raw_entries) > 0 and not entries
    )

    # Fail closed if signal_codes carry a public-intel hit whose structured pub_intel details
    # were omitted (prevents vacuous `all(h in hist for h in []) == True` clearance).
    sig_hard_code = bool(sig_code_set & {"public_intel_url_exact", "public_intel_corroborated_host"})
    missing_link_evidence = bool(
        (sig_code_set & {"openphish_host", "openphish_multi_tenant_host"})
        and not soft_link_hosts
        and not exact_matches
    )
    missing_disposable_evidence = bool("disposable_email" in sig_code_set and not disposable)
    missing_generic_evidence = bool(
        "public_intel_match" in sig_code_set
        and not exact_matches
        and not corroborated
        and not soft_link_hosts
        and not disposable
    )
    unclassified_legacy = bool(
        (
            raw_matched
            and not exact_matches
            and not corroborated
            and not disposable
            and not dedicated
            and not multi_tenant
        )
        or unparseable_raw_entry
        or unparseable_exact
        or missing_link_evidence
        or missing_disposable_evidence
        or missing_generic_evidence
    )

    codes: list[str] = []
    if exact_matches or "public_intel_url_exact" in sig_code_set:
        codes.append("public_intel_url_exact")
    if corroborated or "public_intel_corroborated_host" in sig_code_set:
        codes.append("public_intel_corroborated_host")
    exact_host_set = set(exact_hosts)
    if any(h not in exact_host_set for h in dedicated):
        codes.append("openphish_host")
    if any(h not in exact_host_set for h in multi_tenant):
        codes.append("openphish_multi_tenant_host")
    if disposable:
        codes.append("disposable_email")

    hard_block = bool(exact_matches or corroborated or sig_hard_code)
    if hard_block:
        floor = "phishing"
    elif soft_link_hosts or disposable or unclassified_legacy:
        floor = "review"
    else:
        floor = "safe"

    stale = [str(f) for f in (pi_map.get("stale_feeds") or ()) if str(f).strip()]
    return {
        "version": CLASSIFICATION_VERSION,
        "has_any_hit": bool(hard_block or soft_link_hosts or disposable or unclassified_legacy),
        "hard_block": hard_block,
        "high_confidence_hard": hard_block,
        "unclassified_legacy": unclassified_legacy,
        "exact_url_matches": exact_matches,
        "exact_url_hosts": exact_hosts,
        "corroborated_hosts": corroborated,
        "soft_disposable": disposable,
        "disposable_domain": disposable_domain,
        "dedicated_hosts": dedicated,
        "verified_dedicated_hosts": verified_dedicated,
        "multi_tenant_hosts": multi_tenant,
        "soft_link_hosts": soft_link_hosts,
        "has_soft_hit": bool(disposable or soft_link_hosts),
        "signal_codes": tuple(codes),
        "floor": floor,
        "stale_feeds": stale,
        "url_hash_coverage": str(pi_map.get("url_hash_coverage") or ""),
        "unavailable": bool(pi_map.get("unavailable")),
        "disabled": bool(pi_map.get("disabled")),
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
    link_urls: list[str] | tuple[str, ...] = (),
    enabled: bool = True,
    now: datetime | None = None,
) -> dict:
    """Fast (<1ms) local PG lookup for disposable sender domains, exact URL hashes, and OpenPhish hosts.

    Exact URL hashes are computed locally from `link_urls` (bounded to `MAX_URL_LOOKUPS`)
    before shared-host and IP exclusions; raw URLs and SHA-256 digests are never returned
    or persisted in logs, prompts, or diagnostics.
    """
    empty = {
        "disposable_sender": False,
        "disposable_domain": "",
        "exact_url_matches": [],
        "openphish_hosts": [],
        "stale_feeds": [],
        "url_hash_coverage": "disabled" if not enabled else "unavailable",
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

    # Hash bounded HTTP(S) URLs locally BEFORE shared-host and IP exclusions.
    url_hash_lookup: dict[str, str] = {}
    for raw_url in link_urls or ():
        if len(url_hash_lookup) >= MAX_URL_LOOKUPS:
            break
        hashed = hash_canonical_url(raw_url, allow_schemeless=False)
        if hashed is None:
            continue
        digest, host_or_ip = hashed
        url_hash_lookup.setdefault(digest, host_or_ip)

    if not lookup_set and not url_hash_lookup:
        return empty

    usable_feeds: set[str] = set(THREAT_FEEDS)
    stale_feeds: list[str] = []
    feed_status: dict[str, str] = {}
    url_hash_coverage = "unavailable"
    exact_rows: list = []
    host_rows: list = []
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.public_threat_host') IS NOT NULL")
            has_host_tbl = _row_bool(cur.fetchone())
            cur.execute(
                "SELECT COALESCE(has_table_privilege(current_user, to_regclass('dokimasia.public_threat_url_hash'), 'SELECT'), false)"
            )
            has_url_tbl = _row_bool(cur.fetchone())
            if not has_host_tbl and not has_url_tbl:
                return {**empty, "unavailable": True}

            cur.execute("SELECT to_regclass('dokimasia.public_feed_sync') IS NOT NULL")
            if _row_bool(cur.fetchone()):
                health = inspect_feed_health(cur, now=now, enabled=True)
                usable_feeds = {f for f, info in health.items() if info["usable"]}
                stale_feeds = sorted(f for f, info in health.items() if info["state"] == "expired")
                feed_status = {f: info["state"] for f, info in health.items()}
                op_health = health.get("openphish_host") or {}
                url_hash_coverage = str(op_health.get("url_hash_coverage") or "none")
                if not has_url_tbl and url_hash_coverage == "full":
                    url_hash_coverage = "host_only_legacy"
                if not usable_feeds:
                    return {
                        **empty,
                        "stale_feeds": stale_feeds,
                        "feed_status": feed_status,
                        "url_hash_coverage": url_hash_coverage,
                    }
            else:
                url_hash_coverage = "full" if has_url_tbl else "host_only_legacy"

            if has_host_tbl and lookup_set:
                cur.execute(
                    """SELECT feed, host FROM dokimasia.public_threat_host
                    WHERE active AND host = ANY(%s) AND feed = ANY(%s)""",
                    (lookup_set, sorted(usable_feeds)),
                )
                host_rows = cur.fetchall() or []

            usable_url_feeds = sorted(usable_feeds & set(URL_HASH_FEEDS))
            if has_url_tbl and url_hash_lookup and usable_url_feeds:
                cur.execute(
                    """SELECT feed, url_sha256, host, threat_kind
                    FROM dokimasia.public_threat_url_hash
                    WHERE active
                      AND norm_version = %s
                      AND url_sha256 = ANY(%s)
                      AND feed = ANY(%s)""",
                    (URL_NORM_VERSION, sorted(url_hash_lookup.keys()), usable_url_feeds),
                )
                exact_rows = cur.fetchall() or []
    except Exception as exc:
        log.warning("public_intel local check unavailable (%s); continuing fail-open", type(exc).__name__)
        return {**empty, "unavailable": True}

    disposable = False
    openphish: list[dict] = []
    l_set = set(l_hosts)
    for row in host_rows:
        feed, host = (row["feed"], row["host"]) if isinstance(row, Mapping) else (row[0], row[1])
        if feed not in usable_feeds:
            continue
        if feed == "disposable_email" and s_dom and host == s_dom:
            disposable = True
        elif feed == "openphish_host" and host in l_set:
            openphish.append({"host": host, "multi_tenant": is_shared_or_multi_tenant_host(host)})
    openphish.sort(key=lambda x: x["host"])

    raw_exact_matches: list[dict] = []
    for row in exact_rows:
        if isinstance(row, Mapping):
            feed, digest, host, tkind = row["feed"], row["url_sha256"], row["host"], row["threat_kind"]
        else:
            feed, digest, host, tkind = row[0], row[1], row[2], row[3]
        if feed not in usable_feeds or digest not in url_hash_lookup:
            continue
        eff_host = normalize_host_or_ip(host) or url_hash_lookup[digest]
        raw_exact_matches.append({
            "feed": feed,
            "host": eff_host,
            "threat_kind": tkind,
            "multi_tenant": is_shared_or_multi_tenant_host(eff_host),
        })
    exact_matches = sanitize_exact_url_matches(raw_exact_matches)

    out = {
        "disposable_sender": disposable,
        "disposable_domain": s_dom if disposable else "",
        "exact_url_matches": exact_matches,
        "openphish_hosts": openphish,
        "stale_feeds": stale_feeds,
        "url_hash_coverage": url_hash_coverage,
        "unavailable": False,
        "disabled": False,
    }
    if feed_status:
        out["feed_status"] = feed_status
    return out
