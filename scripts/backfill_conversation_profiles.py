#!/usr/bin/env python3
"""Historical read-only IMAP backfill for Phase 1 conversation profiles.

Populates `contact_identity_graph`, `sender_style_profile`, and `thread_state`
across Sent, INBOX, and Archive folders using strictly read-only IMAP (`EXAMINE`
+ `BODY.PEEK[]`), bounded per invocation (`--max-messages`, `--max-seconds`,
`--rate-limit`), and checkpointed resumable in `dokimasia.profile_backfill_state`.

Output discipline (`--quiet` cron mode):
- Exits 0 with zero stdout and zero IMAP connections once all target mailboxes
  are already marked `complete` (unless `--force` is given).
- Prints a concise summary when work was performed or an error occurred.
- Never prints DSNs or passwords.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import sys
import time
from typing import Any, Callable

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import backfill, config, imap_client, instance  # noqa: E402
from dokimasia.baseline import resolve_dsn  # noqa: E402


class _DbStore:
    """Minimal store adapter exposing `.db` for `backfill.backfill_mailbox`."""

    def __init__(self, conn):
        self.db = conn


def _parse_mailbox_args(raw_list: list[str] | None) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for item in raw_list or ():
        for part in str(item).split(","):
            mb = part.strip().lower()
            if mb and mb not in seen:
                seen.add(mb)
                out.append(mb)
    return out


def _discover_target_mailboxes(conn, explicit: list[str]) -> tuple[list[str], dict[str, Path]]:
    """Return `(mailbox_addresses, mailbox_to_config_path)` from CLI args, instance, or DB."""
    cfg_map: dict[str, Path] = {}
    inst = None
    try:
        if instance.has_explicit_instance():
            inst = instance.current_instance()
            for entry in inst.mailboxes.values():
                if getattr(entry, "portal_only", False):
                    continue
                addr = str(entry.address).strip().lower()
                if addr and getattr(entry, "config", ""):
                    cfg_map[addr] = inst.resolve_path(entry.config)
    except Exception:
        inst = None

    if explicit:
        resolved: list[str] = []
        for item in explicit:
            if "@" in item:
                resolved.append(item)
            elif inst is not None and item in inst.mailboxes:
                resolved.append(inst.mailboxes[item].address.lower())
            else:
                resolved.append(item)
        return resolved, cfg_map

    if inst is not None:
        inst_addrs = [
            str(entry.address).strip().lower()
            for entry in inst.mailboxes.values()
            if not getattr(entry, "portal_only", False) and getattr(entry, "address", "")
        ]
        if inst_addrs:
            return inst_addrs, cfg_map

    # Fallback: discover mailboxes from existing baseline/mail tables in PostgreSQL.
    mailboxes: list[str] = []
    for table in ("dokimasia.cursor", "dokimasia.mail"):
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT to_regclass(%s) IS NOT NULL", (table,))
                row = cur.fetchone()
                if not row or not row[0]:
                    continue
                cur.execute(
                    f"SELECT DISTINCT lower(btrim(mailbox)) FROM {table} "
                    "WHERE mailbox IS NOT NULL AND btrim(mailbox) <> '' ORDER BY 1"
                )
                mailboxes = [str(r[0]) for r in cur.fetchall() if r and r[0]]
                if mailboxes:
                    break
        except Exception:
            if not getattr(conn, "autocommit", False):
                conn.rollback()
            continue
    return mailboxes, cfg_map


def _resolve_imap_settings(
    mailbox: str,
    cfg_path: Path | None,
    *,
    cli_host: str = "",
    cli_port: int = 993,
    cli_authserv: str = "",
) -> dict[str, Any]:
    """Resolve IMAP host/port/password/authserv_id without ever logging secrets."""
    host = (cli_host or "").strip()
    port = int(cli_port or 993)
    authserv = (cli_authserv or "").strip()
    password = ""

    if cfg_path is not None and cfg_path.is_file():
        cfg = config.load_config(cfg_path)
        host = host or str(cfg.imap.host or "").strip()
        port = int(cfg.imap.port or port)
        password = str(cfg.imap.password or "").strip()
        authserv = authserv or str(cfg.imap.authserv_id or "").strip()

    if not host:
        host = os.environ.get("DOKIMASIA_IMAP_HOST", "").strip()
    if not authserv:
        authserv = os.environ.get("DOKIMASIA_AUTHSERV_ID", "").strip() or host

    if not password:
        local_part = mailbox.split("@", 1)[0].strip()
        key_env = f"DOKIMASIA_{local_part.upper()}_KEY"
        password = os.environ.get(key_env, "").strip()

    if not password:
        # Optional lazy fallback to scripts/baseline_harvest.py credential lookup if present.
        try:
            scripts_dir = str(Path(__file__).resolve().parent)
            if scripts_dir not in sys.path:
                sys.path.insert(0, scripts_dir)
            from baseline_harvest import resolve_imap_key  # noqa: PLC0415

            password, _source = resolve_imap_key(mailbox.split("@", 1)[0], legacy_only=True)
        except Exception:
            password = ""

    if not host:
        raise RuntimeError(f"IMAP host not configured for {mailbox} (use --imap-host or mailbox config)")
    if not password:
        raise RuntimeError(f"IMAP credentials not configured for {mailbox}")

    return {
        "host": host,
        "port": port,
        "user": mailbox,
        "password": password,
        "authserv_id": authserv,
    }


def _default_connect_pg(dsn: str):
    import psycopg2  # noqa: PLC0415

    return psycopg2.connect(dsn, connect_timeout=10)


def _default_open_imap(settings: dict[str, Any]):
    box = imap_client.Mailbox(
        host=settings["host"],
        port=int(settings["port"]),
        user=settings["user"],
        password=settings["password"],
    )
    box.connect()
    return box


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description="Read-only historical IMAP backfill for Phase 1 conversation profiles."
    )
    ap.add_argument("--days", type=int, default=backfill.DEFAULT_DAYS,
                    help="History lookback window in days (default: 180)")
    ap.add_argument("--thread-days", type=int, default=backfill.DEFAULT_THREAD_DAYS,
                    help="Thread state lookback window in days (default: 90)")
    ap.add_argument("--max-messages", type=int, default=backfill.DEFAULT_MAX_MESSAGES,
                    help="Maximum messages fetched per mailbox invocation (default: 250)")
    ap.add_argument("--max-seconds", type=float, default=backfill.DEFAULT_MAX_SECONDS,
                    help="Maximum wall-clock seconds per mailbox invocation (default: 90)")
    ap.add_argument("--rate-limit", type=float, default=backfill.DEFAULT_RATE_LIMIT,
                    help="Maximum messages fetched per second (default: 25)")
    ap.add_argument("--mailbox", action="append", default=[],
                    help="Target mailbox address (repeatable; default: all configured mailboxes)")
    ap.add_argument("--force", action="store_true",
                    help="Ignore existing 'complete' checkpoints and re-scan folders")
    ap.add_argument("--quiet", action="store_true",
                    help="Cron mode: zero stdout when already complete or nothing processed")
    ap.add_argument("--dsn-env", default="DOKIMASIA_DSN",
                    help="Environment variable holding PostgreSQL DSN (never printed)")
    ap.add_argument("--imap-host", default="",
                    help="Override IMAP host (default: mailbox config or DOKIMASIA_IMAP_HOST)")
    ap.add_argument("--imap-port", type=int, default=993,
                    help="Override IMAP port (default: 993)")
    ap.add_argument("--authserv-id", default="",
                    help="Edge Authentication-Results authserv-id (default: mailbox config)")
    return ap


def main(
    argv: list[str] | None = None,
    *,
    resolve_dsn_fn: Callable[[str], str] = resolve_dsn,
    connect_pg: Callable[[str], Any] = _default_connect_pg,
    open_imap: Callable[[dict[str, Any]], Any] = _default_open_imap,
) -> int:
    args = build_parser().parse_args(argv)
    t0 = time.monotonic()

    dsn = resolve_dsn_fn(args.dsn_env)
    if not dsn:
        print(
            f"error: no PostgreSQL DSN resolvable via {args.dsn_env}; nothing touched",
            file=sys.stderr,
        )
        return 2

    conn = connect_pg(dsn)
    try:
        explicit = _parse_mailbox_args(args.mailbox)
        targets, cfg_map = _discover_target_mailboxes(conn, explicit)
        if not targets:
            if not args.quiet:
                print("backfill: no target mailboxes found", flush=True)
            return 0

        # Fast 0-IMAP exit when not forcing and every target mailbox is already complete.
        if not args.force and all(
            backfill.is_mailbox_backfill_complete(conn, mb) for mb in targets
        ):
            if not args.quiet:
                print(
                    f"backfill: all {len(targets)} mailbox(es) already complete (0 IMAP connections)",
                    flush=True,
                )
            return 0

        store = _DbStore(conn)
        total_processed = 0
        total_skipped = 0
        total_fetched = 0
        ran_mailboxes = 0
        failures: list[str] = []

        for mb in targets:
            if not args.force and backfill.is_mailbox_backfill_complete(conn, mb):
                continue

            try:
                settings = _resolve_imap_settings(
                    mb,
                    cfg_map.get(mb),
                    cli_host=args.imap_host,
                    cli_port=args.imap_port,
                    cli_authserv=args.authserv_id,
                )
            except Exception as exc:
                failures.append(f"{mb}: {exc}")
                print(f"error: {mb}: {exc}", file=sys.stderr)
                continue

            box = None
            try:
                box = open_imap(settings)
                ran_mailboxes += 1
                res = backfill.backfill_mailbox(
                    store,
                    box,
                    mailbox=mb,
                    days=args.days,
                    thread_days=args.thread_days,
                    max_messages=args.max_messages,
                    max_seconds=args.max_seconds,
                    rate_limit=args.rate_limit,
                    authserv_id=settings.get("authserv_id", ""),
                    force=args.force,
                )
                total_processed += int(res.get("processed", 0))
                total_skipped += int(res.get("skipped", 0))
                total_fetched += int(res.get("fetched", 0))
                if res.get("failed_folders"):
                    failures.append(f"{mb}: failed folders {res['failed_folders']}")
                if not args.quiet:
                    state_label = "complete" if res.get("all_complete") else "partial"
                    print(
                        f"[{mb}] backfill {state_label}: processed={res['processed']} "
                        f"skipped={res['skipped']} fetched={res['fetched']} "
                        f"completed={len(res['completed_folders'])}/{len(res['folders'])} "
                        f"in {res['elapsed_seconds']:.1f}s",
                        flush=True,
                    )
            except Exception as exc:
                failures.append(f"{mb}: {type(exc).__name__}: {exc}")
                print(f"error: backfill failed for {mb}: {type(exc).__name__}", file=sys.stderr)
            finally:
                if box is not None:
                    try:
                        box.close()
                    except Exception:
                        pass

        elapsed = time.monotonic() - t0
        if failures:
            return 1
        if args.quiet:
            if total_processed > 0:
                print(
                    f"[dokimasia backfill] ok: processed={total_processed} skipped={total_skipped} "
                    f"mailboxes={ran_mailboxes} in {elapsed:.1f}s",
                    flush=True,
                )
        else:
            print(
                f"backfill finished: processed={total_processed} skipped={total_skipped} "
                f"fetched={total_fetched} mailboxes={ran_mailboxes} in {elapsed:.1f}s",
                flush=True,
            )
        return 0
    finally:
        try:
            conn.close()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
