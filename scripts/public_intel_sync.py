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


def sync_all(conn, *, fetcher=None, enabled: bool = True) -> dict:
    if not enabled:
        return {"status": "disabled", "feeds": {}, "feed_health": {}}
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
            if feed == "disposable_email":
                hosts = public_intel.parse_disposable_domains(text)
                if not hosts:
                    raise ValueError("empty parsed feed")
                report["feeds"][feed] = public_intel.replace_feed(conn, feed, hosts, sha256_hex=digest)
            else:
                hosts, url_hashes = public_intel.parse_openphish_feed(text)
                if not hosts and not url_hashes:
                    raise ValueError("empty parsed feed")
                report["feeds"][feed] = public_intel.replace_feed(
                    conn,
                    feed,
                    hosts,
                    sha256_hex=digest,
                    url_hashes=url_hashes,
                )
        except Exception as exc:
            report["feeds"][feed] = {"status": "failed", "error": type(exc).__name__}
            try:
                public_intel.record_sync_failure(conn, feed, type(exc).__name__)
            except Exception:
                pass
    try:
        with conn.cursor() as cur:
            health = public_intel.inspect_feed_health(cur, enabled=True)
        report["feed_health"] = {
            f: {
                "state": info["state"],
                "usable": bool(info["usable"]),
                "status": info["status"],
                "item_count": int(info["item_count"]),
                "url_hash_count": int(info.get("url_hash_count") or 0),
                "url_hash_coverage": str(info.get("url_hash_coverage") or ""),
                "age_seconds": info["age_seconds"],
                "ttl_seconds": info["ttl_seconds"],
            }
            for f, info in health.items()
        }
    except Exception:
        pass
    if report["feeds"] and all(v.get("status") != "ok" for v in report["feeds"].values()):
        report["status"] = "failed"
    return report


def _feeds_enabled() -> bool:
    try:
        from dokimasia import instance as _instance
        if _instance.has_explicit_instance():
            return bool(_instance.current_instance().features.public_intel_feeds)
    except Exception:
        pass
    return True


def main() -> int:
    if not _feeds_enabled():
        print(json.dumps({"status": "disabled", "feeds": {}, "feed_health": {}}, sort_keys=True), flush=True)
        return 0
    dsn = baseline.resolve_dsn()
    if not dsn:
        print(json.dumps({"status": "geen_dsn", "feeds": {}}), flush=True)
        return 1
    try:
        with closing(psycopg2.connect(dsn, connect_timeout=5, options="-c statement_timeout=15000")) as conn:
            res = sync_all(conn, enabled=True)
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
