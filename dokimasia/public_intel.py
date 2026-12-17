"""Wave 3A: Pull-only local public threat intelligence (zero outbound network I/O here).

All feed downloads live in `scripts/public_intel_sync.py`. Daemons ONLY perform fast (<1ms)
local PostgreSQL lookups against `dokimasia.public_threat_host` — zero email data ever
leaves the host, and external feed outages never stall mail processing.
"""
from __future__ import annotations

import ipaddress
import logging
import re
from urllib.parse import urlparse

from psycopg2.extras import execute_values

log = logging.getLogger(__name__)

_HOST_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

# Shared root hosts that must NEVER enter exact-host phishing feeds (high multi-tenant FP risk).
SHARED_ROOT_HOSTS = frozenset({
    "google.com", "www.google.com", "docs.google.com", "sites.google.com", "drive.google.com",
    "forms.gle", "storage.googleapis.com", "mail.google.com", "accounts.google.com",
    "microsoft.com", "www.microsoft.com", "forms.office.com", "onedrive.live.com",
    "login.microsoftonline.com", "sharepoint.com", "blob.core.windows.net",
    "github.com", "gist.github.com", "raw.githubusercontent.com",
    "apple.com", "www.apple.com", "icloud.com",
    "paypal.com", "www.paypal.com", "dropbox.com", "www.dropbox.com",
    "canva.com", "www.canva.com", "linktr.ee", "bit.ly", "t.co", "tinyurl.com",
    "amazonaws.com", "s3.amazonaws.com", "cloudflare.com",
    "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "workers.dev", "github.io", "canva.site", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "azurewebsites.net", "surge.sh", "r2.dev",
})

# Multi-tenant hosting suffixes: exact attacker subdomains (e.g. evil-123.pages.dev)
# are allowed as soft `review` hits, never hard-blocks, and their root is excluded above.
MULTI_TENANT_SUFFIXES = (
    "pages.dev", "vercel.app", "netlify.app", "web.app", "firebaseapp.com",
    "workers.dev", "github.io", "canva.site", "blogspot.com", "wordpress.com",
    "weebly.com", "wixsite.com", "azurewebsites.net", "surge.sh", "r2.dev",
    "appspot.com", "herokuapp.com", "onrender.com", "fly.dev",
)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def is_multi_tenant_host(host: str) -> bool:
    h = (host or "").strip().lower().rstrip(".")
    return any(h == s or h.endswith("." + s) for s in MULTI_TENANT_SUFFIXES)


def normalize_host(raw: str) -> str | None:
    h = (raw or "").strip().lower().rstrip(".")
    if not h or len(h) > 253 or _is_ip(h) or not _HOST_RE.fullmatch(h):
        return None
    return h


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


def replace_feed(conn, feed: str, hosts: list[str], *, sha256_hex: str, detail: str = "ok") -> dict:
    """Atomically sync one pull-only public feed in PostgreSQL."""
    if feed not in ("disposable_email", "openphish_host"):
        raise ValueError(f"unsupported public feed: {feed!r}")
    clean = sorted({h for h in (normalize_host(x) for x in hosts) if h and h not in SHARED_ROOT_HOSTS})
    with conn, conn.cursor() as cur:
        cur.execute(
            "UPDATE dokimasia.public_threat_host SET active = false WHERE feed = %s AND active",
            (feed,),
        )
        if clean:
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
    return {"feed": feed, "count": len(clean), "status": "ok"}


def check_local(store, sender_domain: str, link_hosts: list[str] | tuple[str, ...] = ()) -> dict:
    """Fast (<1ms) local PG lookup for disposable sender domains and exact OpenPhish link hosts."""
    empty = {"disposable_sender": False, "disposable_domain": "", "openphish_hosts": []}
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None):
        return empty

    s_dom = normalize_host(sender_domain or "")
    l_hosts = sorted({h for h in (normalize_host(x) for x in (link_hosts or ())) if h})
    lookup_set = sorted(({s_dom} if s_dom else set()) | set(l_hosts))
    if not lookup_set:
        return empty

    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.public_threat_host') IS NOT NULL")
            if not cur.fetchone()[0]:
                return empty
            cur.execute(
                """SELECT feed, host FROM dokimasia.public_threat_host
                WHERE active AND host = ANY(%s)""",
                (lookup_set,),
            )
            rows = cur.fetchall()
    except Exception as exc:
        log.warning("public_intel local check unavailable (%s); continuing fail-open", type(exc).__name__)
        return empty

    disposable = False
    openphish: list[dict] = []
    l_set = set(l_hosts)
    for row in rows:
        feed, host = (row["feed"], row["host"]) if isinstance(row, dict) else (row[0], row[1])
        if feed == "disposable_email" and s_dom and host == s_dom:
            disposable = True
        elif feed == "openphish_host" and host in l_set:
            openphish.append({"host": host, "multi_tenant": is_multi_tenant_host(host)})
    openphish.sort(key=lambda x: x["host"])
    return {
        "disposable_sender": disposable,
        "disposable_domain": s_dom if disposable else "",
        "openphish_hosts": openphish,
    }
