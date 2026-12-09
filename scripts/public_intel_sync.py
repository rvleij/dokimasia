#!/usr/bin/env python3
"""Pull-only background sync of public threat feeds into local PostgreSQL (ops scheduled).

Zero email data ever leaves the host. Downloads anonymous public text lists and updates
`dokimasia.public_threat_host` atomically; on outage, retains previous snapshot and exits 0.
"""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import sys
from urllib.request import Request, urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg2

from dokimasia import baseline, public_intel

FEEDS = {
    "disposable_email": (
        "https://raw.githubusercontent.com/disposable-email-domains/"
        "disposable-email-domains/main/disposable_email_blocklist.conf"
    ),
    "openphish_host": (
        "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt"
    ),
}
MAX_BYTES = 2_000_000
TIMEOUT_S = 15


def _fetch_text(url: str) -> tuple[str, str]:
    req = Request(url, headers={"User-Agent": "dokimasia-public-intel/1.0"})
    with urlopen(req, timeout=TIMEOUT_S) as resp:
        raw = resp.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("feed exceeds size cap")
    return raw.decode("utf-8", errors="replace"), sha256(raw).hexdigest()


def sync_all(conn, *, fetcher=None) -> dict:
    fetch = fetcher or _fetch_text
    with conn.cursor() as cur:
        cur.execute(
            "SELECT to_regclass('dokimasia.public_threat_host') IS NOT NULL "
            "AND to_regclass('dokimasia.public_feed_sync') IS NOT NULL"
        )
        if not cur.fetchone()[0]:
            return {"status": "tabel_ontbreekt", "feeds": {}}
    report: dict = {"status": "ok", "feeds": {}}
    for feed, url in FEEDS.items():
        try:
            text, digest = fetch(url)
            hosts = (
                public_intel.parse_disposable_domains(text)
                if feed == "disposable_email"
                else public_intel.parse_openphish_hosts(text)
            )
            if not hosts:
                raise ValueError("empty parsed feed")
            report["feeds"][feed] = public_intel.replace_feed(conn, feed, hosts, sha256_hex=digest)
        except Exception as exc:
            report["feeds"][feed] = {"status": "failed", "error": type(exc).__name__}
            try:
                with conn, conn.cursor() as cur:
                    cur.execute(
                        """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
                        VALUES (%s, now(), 0, repeat('0', 64), 'failed', %s)
                        ON CONFLICT (feed) DO UPDATE SET
                            synced_at = EXCLUDED.synced_at,
                            status = 'failed',
                            detail = EXCLUDED.detail""",
                        (feed, type(exc).__name__),
                    )
            except Exception:
                pass
    if report["feeds"] and all(v.get("status") != "ok" for v in report["feeds"].values()):
        report["status"] = "failed"
    return report


def main() -> int:
    dsn = baseline.resolve_dsn()
    if not dsn:
        print(json.dumps({"status": "geen_dsn", "feeds": {}}), flush=True)
        return 1
    try:
        with closing(psycopg2.connect(dsn, connect_timeout=5, options="-c statement_timeout=15000")) as conn:
            res = sync_all(conn)
        print(json.dumps(res, sort_keys=True), flush=True)
        if res.get("status") == "tabel_ontbreekt":
            return 2
        if res.get("status") != "ok":
            return 1
        return 0
    except Exception as exc:
        print(json.dumps({"status": "fout", "error": type(exc).__name__}), flush=True)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
