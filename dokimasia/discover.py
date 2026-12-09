"""Print the top senders in a mailbox over N days. Read-only; seeds [bills] and [trusted_senders]."""
from __future__ import annotations

import argparse
import collections
import email
import imaplib
import re
import ssl
import sys
from datetime import datetime, timedelta, timezone

from .config import load_config

ADDR = re.compile(r"[\w.+-]+@[\w.-]+\.\w+")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--config", required=True)
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--folder", default="INBOX")
    args = ap.parse_args(argv)

    cfg = load_config(args.config)
    since = (datetime.now(timezone.utc) - timedelta(days=args.days)).strftime("%d-%b-%Y")
    M = imaplib.IMAP4_SSL(cfg.imap.host, cfg.imap.port,
                          ssl_context=ssl.create_default_context(), timeout=30)
    M.login(cfg.imap.mailbox, cfg.imap.password)
    try:
        M.select(f'"{args.folder}"', readonly=True)
        typ, data = M.search(None, "SINCE", since)
        uids = data[0].split() if typ == "OK" and data and data[0] else []
        counts: collections.Counter[str] = collections.Counter()
        for uid in uids:
            typ, raw = M.fetch(uid, "(BODY.PEEK[HEADER.FIELDS (FROM)])")
            if typ != "OK" or not raw or not isinstance(raw[0], tuple):
                continue
            msg = email.message_from_bytes(raw[0][1])
            m = ADDR.search(msg.get("From", "") or "")
            if m:
                counts[m.group(0).lower()] += 1
    finally:
        M.logout()

    for addr, n in counts.most_common(40):
        print(f"{n:5d}  {addr}")
    print(f"\n{len(uids)} messages in {args.folder} since {since}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
