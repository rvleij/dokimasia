#!/usr/bin/env python3
"""Operator CLI for listing unanchored observed IBANs and explicitly approving a single payment anchor.

Read-only `--list` inspects `payment_observations` and `ledger_bills` for a mailbox and reports
every `(from_addr, iban)` that does not yet have a row in `payment_anchors`.
`--approve` registers exactly ONE explicitly specified `(mailbox, from_addr, iban, source_mid, by)`
via `Store.verify_payment_anchor()` and records an audit row in `decision_audit`.
Never performs automatic or bulk approval.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import baseline, bills  # noqa: E402
from dokimasia.store import Store  # noqa: E402


def list_unanchored(store: Store, mailbox: str) -> list[dict]:
    """Read-only summary of observed (from_addr, iban) pairs lacking an anchor in `mailbox`."""
    mb = (mailbox or "").strip().lower()
    if not mb:
        raise ValueError("--mailbox is required")
    store.mailbox = mb
    base_sql = """
        WITH observed AS (
            SELECT lower(from_addr) AS from_addr,
                   upper(regexp_replace(iban, '\\s+', '', 'g')) AS iban,
                   'payment_observations' AS origin,
                   message_id,
                   observed_at AS seen_at
            FROM payment_observations
            WHERE mailbox = ? AND from_addr <> '' AND iban <> ''
            UNION ALL
            SELECT lower(from_addr) AS from_addr,
                   upper(regexp_replace(iban, '\\s+', '', 'g')) AS iban,
                   'ledger_bills' AS origin,
                   COALESCE(message_id, '') AS message_id,
                   created_at AS seen_at
            FROM ledger_bills
            WHERE mailbox = ? AND from_addr <> '' AND iban <> ''
        )
        SELECT o.from_addr,
               o.iban,
               count(*)::int AS count,
               min(o.seen_at) AS first_seen,
               max(o.seen_at) AS last_seen,
               max(NULLIF(o.message_id, '')) AS sample_message_id,
               string_agg(DISTINCT o.origin, ',' ORDER BY o.origin) AS sources
        FROM observed AS o
        WHERE NOT EXISTS (
            SELECT 1 FROM payment_anchors AS a
            WHERE a.mailbox = ?
              AND lower(a.from_addr) = o.from_addr
              AND upper(regexp_replace(a.iban, '\\s+', '', 'g')) = o.iban
              {extra}
        )
        GROUP BY o.from_addr, o.iban
        ORDER BY count DESC, last_seen DESC, o.from_addr, o.iban
        """
    try:
        rows = store._rows(base_sql.replace("{extra}", "AND a.trust_state = 'verified'"), (mb, mb, mb))
    except Exception:
        rows = store._rows(base_sql.replace("{extra}", ""), (mb, mb, mb))
    out = []
    for r in rows:
        out.append({
            "mailbox": mb,
            "from_addr": r["from_addr"],
            "iban": r["iban"],
            "iban_formatted": bills.format_iban(r["iban"]),
            "count": int(r["count"] or 0),
            "first_seen": float(r["first_seen"]) if r.get("first_seen") is not None else None,
            "last_seen": float(r["last_seen"]) if r.get("last_seen") is not None else None,
            "sample_message_id": r.get("sample_message_id") or "",
            "sources": r.get("sources") or "",
        })
    return out


def approve_anchor(store: Store, *, mailbox: str, from_addr: str, iban: str,
                   source_mid: str, by: str) -> dict:
    """Register one explicitly approved payment anchor and append a decision_audit row."""
    mb = (mailbox or "").strip().lower()
    sender = (from_addr or "").strip().lower()
    norm_iban = (iban or "").replace(" ", "").upper()
    mid = (source_mid or "").strip()
    actor = (by or "").strip()
    if not mb or "@" not in mb:
        raise ValueError("valid --mailbox required")
    if not sender or "@" not in sender:
        raise ValueError("valid --from-addr required")
    if not bills.valid_iban(norm_iban):
        raise ValueError(f"invalid IBAN: {iban!r}")
    if not mid:
        raise ValueError("--source-mid is required")
    if not actor:
        raise ValueError("--by is required")

    store.mailbox = mb
    verified_by = f"cli:{actor[:60]}"
    store.verify_payment_anchor(sender, norm_iban, verified_by=verified_by, source_message_id=mid)

    audit_written = False
    chk = store._rows("SELECT to_regclass('decision_audit') IS NOT NULL AS ok")
    if chk and chk[0].get("ok"):
        payload = json.dumps(
            {"from_addr": sender, "iban": norm_iban, "source_message_id": mid, "verified_by": verified_by},
            ensure_ascii=False, sort_keys=True,
        )
        store._write(
            "INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,choice,result) "
            "VALUES(?,?,'mail',?,1,'verify_payment_anchor',?)",
            (verified_by, mb, mid[:200], payload),
        )
        audit_written = True

    return {
        "status": "approved",
        "mailbox": mb,
        "from_addr": sender,
        "iban": norm_iban,
        "iban_formatted": bills.format_iban(norm_iban),
        "verified_by": verified_by,
        "source_message_id": mid,
        "audit_written": audit_written,
    }


def _fmt_ts(ts: float | None) -> str:
    if ts is None:
        return "-"
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="List unanchored observed IBANs or explicitly approve one payment anchor."
    )
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--list", action="store_true", help="Read-only list of unanchored observed IBANs")
    mode.add_argument("--approve", action="store_true", help="Approve exactly one payment anchor")
    ap.add_argument("--mailbox", required=True, help="Target mailbox address (e.g. user@example.com)")
    ap.add_argument("--from-addr", default="", help="Exact sender address (required for --approve)")
    ap.add_argument("--iban", default="", help="Exact IBAN to anchor (required for --approve)")
    ap.add_argument("--source-mid", default="", help="Source Message-ID provenance (required for --approve)")
    ap.add_argument("--by", default="", help="Human operator name for provenance/audit (required for --approve)")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN", help="DSN env var name (default: DOKIMASIA_DSN)")
    ap.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output")
    args = ap.parse_args(argv)

    dsn = baseline.resolve_dsn(args.dsn_env)
    if not dsn:
        print(f"error: PostgreSQL DSN unavailable (checked {args.dsn_env})", file=sys.stderr)
        return 2

    store = Store(dsn)
    try:
        if args.list:
            items = list_unanchored(store, args.mailbox)
            if args.as_json:
                print(json.dumps(items, ensure_ascii=False, indent=2))
            elif not items:
                print(f"No unanchored IBAN observations for {args.mailbox}.")
            else:
                print(f"{'FROM':<42} {'IBAN':<26} {'N':>4} {'FIRST':<10} {'LAST':<10} SAMPLE_MID")
                for it in items:
                    print(
                        f"{it['from_addr'][:42]:<42} {it['iban_formatted']:<26} "
                        f"{it['count']:>4} {_fmt_ts(it['first_seen']):<10} {_fmt_ts(it['last_seen']):<10} "
                        f"{it['sample_message_id']}"
                    )
            return 0

        res = approve_anchor(
            store,
            mailbox=args.mailbox,
            from_addr=args.from_addr,
            iban=args.iban,
            source_mid=args.source_mid,
            by=args.by,
        )
        if args.as_json:
            print(json.dumps(res, ensure_ascii=False, indent=2))
        else:
            print(
                f"Approved payment anchor: mailbox={res['mailbox']} from={res['from_addr']} "
                f"iban={res['iban_formatted']} by={res['verified_by']} audit={res['audit_written']}"
            )
        return 0
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
