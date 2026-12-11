#!/usr/bin/env python3
"""Operator CLI for listing and revoking mailbox-scoped trusted link hosts and sister domains.

Read-only `--list` inspects `trusted_link_hosts` and/or `trusted_sister_domains` for a mailbox.
`--revoke` revokes a single explicitly specified entry by ID and records an audit row in
`decision_audit`. Never approves entries automatically or modifies global brand packs.
"""
from __future__ import annotations

import argparse
from datetime import datetime
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import baseline  # noqa: E402
from dokimasia.store import Store  # noqa: E402


def _fmt_dt(val) -> str:
    if isinstance(val, datetime):
        return val.isoformat()
    return str(val) if val else "-"


def list_entries(store: Store, mailbox: str, *, kind: str = "all", include_revoked: bool = False) -> dict:
    mb = (mailbox or "").strip().lower()
    if not mb:
        raise ValueError("--mailbox is required")
    store.mailbox = mb
    out: dict = {"mailbox": mb}
    if kind in ("all", "link-host", "link-hosts"):
        rows = store.list_trusted_link_hosts(include_revoked=include_revoked)
        out["trusted_link_hosts"] = [
            {
                "id": int(r["id"]),
                "mailbox": r["mailbox"],
                "sender_domain": r["sender_domain"],
                "href_host": r["href_host"],
                "created_at": _fmt_dt(r.get("created_at")),
                "created_by": r.get("created_by") or "",
                "decision_id": r.get("decision_id"),
                "revoked_at": _fmt_dt(r.get("revoked_at")) if r.get("revoked_at") else None,
                "revoked_by": r.get("revoked_by"),
            }
            for r in rows
        ]
    if kind in ("all", "sister-domain", "sister-domains"):
        rows = store.list_trusted_sister_domains(include_revoked=include_revoked)
        out["trusted_sister_domains"] = [
            {
                "id": int(r["id"]),
                "mailbox": r["mailbox"],
                "sender_domain": r["sender_domain"],
                "related_domain": r["related_domain"],
                "created_at": _fmt_dt(r.get("created_at")),
                "created_by": r.get("created_by") or "",
                "decision_id": r.get("decision_id"),
                "revoked_at": _fmt_dt(r.get("revoked_at")) if r.get("revoked_at") else None,
                "revoked_by": r.get("revoked_by"),
            }
            for r in rows
        ]
    return out


def revoke_entry(store: Store, *, mailbox: str, kind: str, entry_id: int, by: str) -> dict:
    mb = (mailbox or "").strip().lower()
    actor = (by or "").strip()
    if not mb or "@" not in mb:
        raise ValueError("valid --mailbox required")
    if not actor:
        raise ValueError("--by is required")
    if int(entry_id) <= 0:
        raise ValueError("--id must be a positive integer")
    store.mailbox = mb
    revoked_by = f"cli:{actor[:60]}"
    if kind in ("link-host", "link-hosts"):
        row = store.revoke_trusted_link_host(int(entry_id), revoked_by=revoked_by)
        choice = "revoke_link_host"
        source_id = f"trusted_link_host:{int(entry_id)}"
    elif kind in ("sister-domain", "sister-domains"):
        row = store.revoke_trusted_sister_domain(int(entry_id), revoked_by=revoked_by)
        choice = "revoke_sister_domain"
        source_id = f"trusted_sister_domain:{int(entry_id)}"
    else:
        raise ValueError(f"invalid --kind for revoke: {kind!r}")
    if not row:
        return {"status": "not_found", "mailbox": mb, "kind": kind, "id": int(entry_id)}

    audit_written = False
    chk = store._rows("SELECT to_regclass('decision_audit') IS NOT NULL AS ok")
    if chk and chk[0].get("ok"):
        payload = json.dumps(row, ensure_ascii=False, sort_keys=True)
        store._write(
            "INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,choice,result) "
            "VALUES(?,?,'mail',?,1,?,?)",
            (revoked_by, mb, source_id[:200], choice, payload),
        )
        audit_written = True
    return {
        "status": "revoked",
        "mailbox": mb,
        "kind": kind,
        "entry": row,
        "revoked_by": revoked_by,
        "audit_written": audit_written,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="List or revoke mailbox-scoped trusted link hosts and sister domains."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="List trusted link hosts / sister domains")
    mode.add_argument("--revoke", action="store_true", help="Revoke one active entry by ID")
    ap.add_argument("--mailbox", required=True, help="Target mailbox address (e.g. user@example.com)")
    ap.add_argument(
        "--kind",
        choices=("all", "link-host", "link-hosts", "sister-domain", "sister-domains"),
        default="all",
        help="Entry type (default: all for --list; link-host or sister-domain for --revoke)",
    )
    ap.add_argument("--id", type=int, default=0, help="Entry ID (required for --revoke)")
    ap.add_argument("--by", default="", help="Operator identifier (required for --revoke)")
    ap.add_argument("--include-revoked", action="store_true", help="Include revoked rows in --list")
    ap.add_argument("--json", action="store_true", help="Emit JSON output")
    ap.add_argument("--dsn", default="", help="Optional PostgreSQL DSN override")
    args = ap.parse_args(argv)

    dsn = (args.dsn or "").strip() or baseline.resolve_dsn()
    if not dsn:
        print("ERROR: no PostgreSQL DSN resolved (set DOKIMASIA_DSN or --dsn)", file=sys.stderr)
        return 2

    store = Store(dsn)
    try:
        if args.list:
            data = list_entries(store, args.mailbox, kind=args.kind, include_revoked=args.include_revoked)
            if args.json:
                print(json.dumps(data, indent=2, ensure_ascii=False))
            else:
                if "trusted_link_hosts" in data:
                    print(f"Trusted link hosts ({data['mailbox']}):")
                    for r in data["trusted_link_hosts"]:
                        rev = f" [REVOKED {r['revoked_at']} by {r['revoked_by']}]" if r["revoked_at"] else ""
                        print(f"  #{r['id']}  {r['sender_domain']} -> {r['href_host']}  ({r['created_by']}, {r['created_at']}){rev}")
                    if not data["trusted_link_hosts"]:
                        print("  (none)")
                if "trusted_sister_domains" in data:
                    print(f"Trusted sister domains ({data['mailbox']}):")
                    for r in data["trusted_sister_domains"]:
                        rev = f" [REVOKED {r['revoked_at']} by {r['revoked_by']}]" if r["revoked_at"] else ""
                        print(f"  #{r['id']}  {r['sender_domain']} <-> {r['related_domain']}  ({r['created_by']}, {r['created_at']}){rev}")
                    if not data["trusted_sister_domains"]:
                        print("  (none)")
            return 0
        if args.kind == "all":
            ap.error("--revoke requires --kind link-host or --kind sister-domain")
        res = revoke_entry(store, mailbox=args.mailbox, kind=args.kind, entry_id=args.id, by=args.by)
        if args.json:
            print(json.dumps(res, indent=2, ensure_ascii=False))
        else:
            print(json.dumps(res, ensure_ascii=False))
        return 0 if res.get("status") == "revoked" else 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
