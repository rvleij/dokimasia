#!/usr/bin/env python3
"""Verify a Dokimasia custom-format PostgreSQL dump via full 3-step restore into a target database."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import backup_job  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="Verify a Dokimasia PostgreSQL backup via deterministic 3-step restore into a disposable database."
    )
    ap.add_argument("dump_path", type=Path, help="Path to .dump file (with matching .sha256 sidecar)")
    ap.add_argument(
        "--target-dsn",
        default=os.environ.get("DOKIMASIA_RESTORE_TARGET_DSN", ""),
        help="Owner PostgreSQL DSN for the disposable restore target database",
    )
    ap.add_argument(
        "--sql-dir", type=Path, default=backup_job.SQL_DIR,
        help="Trusted deploy/sql directory from the release that created the backup",
    )
    ap.add_argument(
        "--test-roles",
        action="store_true",
        help="Allow NOLOGIN dokimasia_cards role if DOKIMASIA_CARDS_PGPASSWORD is unset",
    )
    args = ap.parse_args(argv)
    if not args.target_dsn.strip():
        print(json.dumps({"ok": False, "error": "missing --target-dsn or DOKIMASIA_RESTORE_TARGET_DSN"}), file=sys.stderr)
        return 2

    role_pws = {
        "dokimasia_cards": os.environ.get("DOKIMASIA_CARDS_PGPASSWORD", "").strip() or None,
        "dokimasia_worker": os.environ.get("DOKIMASIA_WORKER_PGPASSWORD", "").strip() or None,
        "dokimasia_ops": os.environ.get("DOKIMASIA_OPS_PGPASSWORD", "").strip() or None,
        "dokimasia_monitor": os.environ.get("DOKIMASIA_MONITOR_PGPASSWORD", "").strip() or None,
        "dokimasia_backup": os.environ.get("DOKIMASIA_BACKUP_PGPASSWORD", "").strip() or None,
        "dokimasia_recovery": os.environ.get("DOKIMASIA_RECOVERY_PGPASSWORD", "").strip() or None,
    }
    try:
        res = backup_job.restore_backup_three_step(
            args.dump_path,
            target_owner_dsn=args.target_dsn.strip(),
            sql_dir=args.sql_dir,
            role_passwords=role_pws,
            allow_nologin_cards=args.test_roles,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
