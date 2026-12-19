#!/usr/bin/env python3
"""Clean up retired Dokimasia IMAP keywords (#112). Dry-run by default.

Older Dokimasia versions wrote one keyword per intent (``MGAction<id>``, ``MGInv<id>``,
``MGClawback<id>``) next to the ``$DokimasiaReview`` / ``$DokimasiaSuspicious`` /
``$DokimasiaPhishing`` state keyword. Mail clients such as FairEmail show every one of them
as a separate label. Current versions write a single ``Dokimasia-<State>`` keyword instead.

This tool only ever touches those retired Dokimasia tokens:

* ``MG*<digits>`` keywords are removed when the message also carries a Dokimasia state
  keyword (new or legacy) or is no longer ``\\Flagged``. When an ``MG*`` keyword is the
  *only* proof that Dokimasia set a ``\\Flagged``, it is kept (removing it would turn the flag
  into an unremovable "human" flag) and reported as ``kept_sole_proof``.
* With ``--migrate-legacy`` a ``$Dokimasia*`` keyword is replaced by its ``Dokimasia-*``
  successor (the new keyword is added first, then the legacy one removed).

It never touches ``\\Seen``, ``\\Flagged``, Apple Mail colour bits, Thunderbird ``$label*`` tags
or any user keyword; it reads FLAGS only (never message bodies) and refuses Trash/Junk.
Without ``--apply`` it opens folders read-only (EXAMINE) and only prints counts.

Usage::

    python3 scripts/cleanup_imap_keywords.py --config config/mailboxes/me.toml
    python3 scripts/cleanup_imap_keywords.py --config config/mailboxes/me.toml --migrate-legacy --apply
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import re
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from dokimasia import actions  # noqa: E402

RETIRED_RE = re.compile(r"^MG(?:Action|Inv|Clawback)\d+$", re.IGNORECASE)
LEGACY_TO_NEW = {
    "$dokimasiareview": actions.DOKIMASIA_KEYWORDS[1],
    "$dokimasiasuspicious": actions.DOKIMASIA_KEYWORDS[2],
    "$dokimasiaphishing": actions.DOKIMASIA_KEYWORDS[3],
}
_NEW_STATE_LOW = {k.lower() for k in actions.ALL_DOKIMASIA_KEYWORDS}
_SEVERITY = {
    "$dokimasiareview": 1,
    "$dokimasiasuspicious": 2,
    "$dokimasiaphishing": 3,
    "dokimasia-review": 1,
    "dokimasia-suspicious": 2,
    "dokimasia-phishing": 3,
}
_UID_RE = re.compile(rb"\bUID (\d+)\b", re.IGNORECASE)
_FLAGS_RE = re.compile(rb"\bFLAGS \(([^)]*)\)", re.IGNORECASE)
CHUNK = 500


def plan_changes(flags, *, migrate_legacy: bool = False) -> tuple[list[str], list[str], str]:
    """Return ``(add, remove, status)`` for one message's FLAGS (exact tokens preserved)."""
    toks = [str(f).strip() for f in flags or () if str(f).strip()]
    low = {t.lower() for t in toks}
    retired = [t for t in toks if RETIRED_RE.match(t)]
    legacy = [t for t in toks if t.lower() in LEGACY_TO_NEW]
    new_warnings = [t for t in toks if t.lower() in _NEW_STATE_LOW]
    has_state = bool(legacy) or bool(new_warnings)
    flagged = "\\flagged" in low
    add: list[str] = []
    remove: list[str] = []
    status = "clean"
    if retired:
        if has_state or not flagged:
            remove.extend(retired)
            status = "retired"
        else:
            status = "kept_sole_proof"
    if migrate_legacy and legacy:
        top_sev = max(_SEVERITY.get(t.lower(), 0) for t in (*legacy, *new_warnings))
        target = actions.DOKIMASIA_KEYWORDS.get(top_sev, "")
        if target and target.lower() not in low:
            add.append(target)
        # Keep only the highest-severity new warning keyword; drop lower ones and all legacy tokens.
        for tok in new_warnings:
            if target and tok.lower() != target.lower():
                remove.append(tok)
        remove.extend(legacy)
        status = "migrated" if status in ("clean", "retired") else status
    return add, remove, status


def _parse_fetch(data) -> list[tuple[int, list[str]]]:
    out: list[tuple[int, list[str]]] = []
    for item in data or ():
        raw = item[0] if isinstance(item, tuple) else item
        if not isinstance(raw, bytes):
            continue
        mu = _UID_RE.search(raw)
        mf = _FLAGS_RE.search(raw)
        if not mu or not mf:
            continue
        uid = int(mu.group(1))
        flags = mf.group(1) or b""
        out.append((uid, [f.decode("ascii", "replace") for f in flags.split()]))
    return out


def scan_folder(conn, folder: str, *, apply: bool, migrate_legacy: bool) -> Counter:
    """Scan (and with ``apply`` fix) one already-selected folder via the raw imaplib connection."""
    stats: Counter = Counter()
    typ, data = conn.uid("SEARCH", None, "ALL")
    if typ != "OK":
        raise RuntimeError(f"SEARCH failed in {folder!r}")
    uids = [int(x) for x in (data[0].split() if data and data[0] else [])]
    for i in range(0, len(uids), CHUNK):
        chunk = ",".join(str(u) for u in uids[i:i + CHUNK])
        typ, rows = conn.uid("FETCH", chunk, "(UID FLAGS)")
        if typ != "OK":
            raise RuntimeError(f"FETCH FLAGS failed in {folder!r}")
        for uid, flags in _parse_fetch(rows):
            stats["messages"] += 1
            for tok in flags:
                if RETIRED_RE.match(tok):
                    stats["retired_keywords"] += 1
                elif tok.lower() in LEGACY_TO_NEW:
                    stats["legacy_keywords"] += 1
            add, remove, status = plan_changes(flags, migrate_legacy=migrate_legacy)
            stats[status] += 1
            if not apply or not (add or remove):
                continue
            if add:
                typ, _ = conn.uid("STORE", str(uid), "+FLAGS.SILENT", "(" + " ".join(add) + ")")
                if typ != "OK":
                    stats["store_failed"] += 1
                    continue  # never drop the legacy proof before its successor is stored
            typ, _ = conn.uid("STORE", str(uid), "-FLAGS.SILENT", "(" + " ".join(remove) + ")")
            stats["updated" if typ == "OK" else "store_failed"] += 1
    return stats


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--config", required=True, help="mailbox TOML (same file the daemon uses)")
    ap.add_argument("--folders", default="", help="comma-separated folders (default: INBOX + review folder)")
    ap.add_argument("--migrate-legacy", action="store_true", help="replace $Dokimasia* with Dokimasia-* keywords")
    ap.add_argument("--apply", action="store_true", help="write changes (default: read-only dry-run)")
    args = ap.parse_args(argv)

    from dokimasia.config import load_config
    from dokimasia.imap_client import Mailbox

    cfg = load_config(args.config)
    folders = [f.strip() for f in args.folders.split(",") if f.strip()] or [
        f for f in ("INBOX", cfg.folders.review) if f and f.strip()
    ]
    box = Mailbox(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox, cfg.imap.password)
    box.connect()
    total: Counter = Counter()
    try:
        for folder in dict.fromkeys(folders):
            if actions.is_forbidden_folder(folder, box=box):
                print(f"{folder}: refused (Trash/Junk are never touched)")
                continue
            try:
                box.select(folder, readonly=not args.apply)
            except RuntimeError:
                print(f"{folder}: not found, skipped")
                continue
            if args.apply and getattr(box, "supports_custom_keywords", True) is False:
                print(f"{folder}: skipped --apply (server lacks PERMANENTFLAGS \\*)")
                continue
            stats = scan_folder(box.conn, folder, apply=args.apply, migrate_legacy=args.migrate_legacy)
            total.update(stats)
            print(f"{folder}: " + ", ".join(f"{k}={v}" for k, v in sorted(stats.items())))
    finally:
        box.close()
    mode = "applied" if args.apply else "dry-run (nothing written; add --apply)"
    print(f"total [{mode}]: " + ", ".join(f"{k}={v}" for k, v in sorted(total.items())))
    return 1 if total.get("store_failed") else 0


if __name__ == "__main__":
    raise SystemExit(main())
