#!/usr/bin/env python3
"""Daily dokimasia digest. Empty output on a quiet day. One invocation per mailbox.

Reads the PostgreSQL ledger via `dokimasia.lane_source`. The 24-hour window is floored
by the alert watermark (`DOKIMASIA_ALERTS_AFTER`, epoch seconds; unset = persisted
switch-over stamp) and reports aggregate counts only: untrusted mail headers and
payment details never enter the digest body.
"""
import argparse
import datetime as dt
import os
import sys
import pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from dokimasia import instance as _instance  # noqa: E402
from dokimasia.lane_source import alerts_after, ledger_mode, open_ledger, state_dir  # noqa: E402  (F4: de ene bronkeuze voor de drie lanes)

BASE = os.environ.get("DOKIMASIA_STATE_DIR", "/state")


def _first_col(row):
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0]


def _pending_iban_receipts(store) -> int:
    """Count pending verified_iban_receipt rows for the scoped mailbox (0 if table absent)."""
    db = getattr(store, "db", None)
    mailbox = getattr(store, "mailbox", "") or ""
    if db is None or not mailbox:
        return 0
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.verified_iban_receipt') IS NOT NULL")
            if not _first_col(cur.fetchone()):
                return 0
            cur.execute(
                "SELECT count(*)::int FROM dokimasia.verified_iban_receipt "
                "WHERE lower(mailbox) = lower(%s) AND status = 'pending'",
                (mailbox,),
            )
            val = _first_col(cur.fetchone())
            return int(val) if val else 0
    except Exception:
        return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--user", required=True)
    args = ap.parse_args(argv)
    mode = ledger_mode()
    base = str(state_dir()) if _instance.has_explicit_instance() else BASE
    store = open_ledger(args.user, mode=mode, base=base)
    try:
        since = max((dt.datetime.now() - dt.timedelta(hours=24)).timestamp(), alerts_after())
        rows = store.digest_mails(since)
        bills = store.digest_bills(since)
        pending_iban = _pending_iban_receipts(store)
        if not rows and not bills and not pending_iban:
            return 0
        from dokimasia import i18n, ops
        lang = i18n.active_language()
        out = [i18n.t("digest.header", lang=lang, n=len(rows))]
        allowed = {'safe', 'review', 'suspicious', 'phishing'}
        counts: dict[str, int] = {}
        for row in rows:
            verdict = row['verdict'] if row['verdict'] in allowed else 'overig'
            counts[verdict] = counts.get(verdict, 0) + 1
        if counts:
            separator = " : " if lang == "fr" else ": "
            labels = sorted((ops.summary_verdict_label(k, lang), v) for k, v in counts.items())
            out.append(" · ".join(f"{label}{separator}{count}" for label, count in labels))
        if bills:
            out.append(i18n.t("digest.bills", lang=lang, n=len(bills)))
        if pending_iban:
            out.append(i18n.t("digest.iban_receipts", lang=lang, n=pending_iban))
        if _instance.has_explicit_instance():
            url = _instance.current_instance().instance.public_url
            portal_link = (url.rstrip("/") + "/") if url else ""
        else:
            portal_link = ""
        if portal_link:
            out.append(ops.summary_portal_line(portal_link, lang))
        print("\n".join(out))
        return 0
    finally:
        store.close()


if __name__ == "__main__":
    sys.exit(main())
