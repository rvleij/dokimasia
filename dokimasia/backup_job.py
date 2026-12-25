"""Isolated PostgreSQL backup, verification, retention, quarantine, and 3-step restore.

Runs as a short-lived socketless job authenticating as `dokimasia_backup`
(`pg_read_all_data` + `BYPASSRLS`, `NOSUPERUSER`, zero write privileges) so
`pg_dump --format=custom` captures all rows including RLS-protected tables
such as `dokimasia.decision`.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import parse_qs, unquote, urlsplit

import psycopg2

from . import migrate as _migrate
from . import service_env as _service_env
from .legacy_backups import BackupError, quarantine_legacy_backups
from .store import SQL_DIR, discover_migrations

PGDMP_MAGIC = b"PGDMP"
_SAFE_LABEL = re.compile(r"[^A-Za-z0-9._-]+")


def _sanitize_token(raw: str, default: str = "unknown") -> str:
    cleaned = _SAFE_LABEL.sub("-", (raw or "").strip()).strip("-.")
    return (cleaned[:40] or default)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _dsn_to_pg_env(dsn: str, *, extra_pgoptions: str = "") -> tuple[dict[str, str], str]:
    """Parse a URI or libpq DSN into PG* environment variables (keeping passwords out of argv)."""
    env: dict[str, str] = {}
    raw = (dsn or "").strip()
    user = ""
    if "://" in raw:
        parsed = urlsplit(raw)
        qs = parse_qs(parsed.query)
        host = unquote(qs["host"][0]) if qs.get("host") else (parsed.hostname or "")
        port = str(qs["port"][0]) if qs.get("port") else (str(parsed.port) if parsed.port else "5432")
        dbname = unquote(parsed.path.lstrip("/")) or "dokimasia"
        user = unquote(parsed.username) if parsed.username else (str(qs["user"][0]) if qs.get("user") else "")
        password = unquote(parsed.password) if parsed.password else (str(qs["password"][0]) if qs.get("password") else "")
        if host:
            env["PGHOST"] = host
        if port:
            env["PGPORT"] = port
        if dbname:
            env["PGDATABASE"] = dbname
        if user:
            env["PGUSER"] = user
        if password:
            env["PGPASSWORD"] = password
    else:
        import shlex
        parts: dict[str, str] = {}
        for tok in shlex.split(raw):
            if "=" in tok:
                k, v = tok.split("=", 1)
                parts[k.strip().lower()] = v.strip()
        if parts.get("host"):
            env["PGHOST"] = parts["host"]
        if parts.get("port"):
            env["PGPORT"] = parts["port"]
        if parts.get("dbname"):
            env["PGDATABASE"] = parts["dbname"]
        if parts.get("user"):
            env["PGUSER"] = parts["user"]
            user = parts["user"]
        if parts.get("password"):
            env["PGPASSWORD"] = parts["password"]
    if extra_pgoptions:
        env["PGOPTIONS"] = extra_pgoptions
    return env, user


def _write_private_text(path: Path, text: str) -> None:
    if path.is_symlink():
        raise BackupError(f"refusing to write symlink: {path}")
    tmp = path.with_suffix(path.suffix + ".tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write(text)
    os.replace(tmp, path)


def _inspect_source_db(dsn: str, *, bootstrap_readonly: bool) -> dict:
    """Verify backup role identity/BYPASSRLS and collect non-secret dump metadata."""
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        conn.set_session(readonly=True)
        with conn.cursor() as cur:
            cur.execute(
                "SELECT current_user, r.rolsuper, r.rolbypassrls, current_setting('server_version') "
                "FROM pg_roles r WHERE r.rolname = current_user"
            )
            row = cur.fetchone()
            if row is None:
                raise BackupError("failed to inspect backup database role")
            role_name, is_super, is_bypass, pg_ver = str(row[0]), bool(row[1]), bool(row[2]), str(row[3])
            if not bootstrap_readonly:
                if role_name != "dokimasia_backup":
                    raise BackupError("expected the dedicated dokimasia_backup login")
                if is_super:
                    raise BackupError(f"backup role {role_name!r} must not be superuser")
                if not is_bypass:
                    raise BackupError(
                        f"backup role {role_name!r} lacks BYPASSRLS (cannot safely dump RLS tables)"
                    )
            cur.execute("SELECT extversion FROM pg_extension WHERE extname = 'vector'")
            vrow = cur.fetchone()
            vector_ver = str(vrow[0]) if vrow else None
            cur.execute(
                "SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL, "
                "to_regclass('dokimasia.monitor_migration_ledger') IS NOT NULL"
            )
            has_tbl, has_vw = cur.fetchone()
            schema_ver = 0
            if has_vw:
                cur.execute("SELECT COALESCE(MAX(version), 0) FROM dokimasia.monitor_migration_ledger")
                schema_ver = int(cur.fetchone()[0] or 0)
            elif has_tbl:
                cur.execute("SELECT COALESCE(MAX(version), 0) FROM dokimasia.schema_migration")
                schema_ver = int(cur.fetchone()[0] or 0)
            if bootstrap_readonly and schema_ver >= 25:
                raise BackupError("read-only owner bootstrap is only permitted before migration 025")
            return {
                "backup_role": role_name,
                "rolsuper": is_super,
                "rolbypassrls": is_bypass,
                "pg_version": pg_ver,
                "vector_version": vector_ver,
                "schema_version": schema_ver,
            }
    finally:
        conn.close()


def create_backup(
    backup_dir: Path,
    *,
    dsn: str | None = None,
    bootstrap_readonly: bool = False,
    expected_schema_version: int | None = None,
    from_version: str = "current",
    to_version: str = "next",
    target_sha: str = "manual",
    retain: int = 5,
    pg_dump_bin: str = "pg_dump",
    timeout_s: int = 1200,
) -> dict:
    """Run an isolated custom-format `pg_dump`, write `.sha256` & `.meta.json`, verify, and prune."""
    if isinstance(timeout_s, bool) or not isinstance(timeout_s, int) or timeout_s < 60:
        raise BackupError("invalid backup timeout")
    if backup_dir.is_symlink():
        raise BackupError("backup directory must not be a symbolic link")
    backup_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(backup_dir, 0o700)

    resolved_dsn = (dsn or "").strip()
    if not resolved_dsn:
        if bootstrap_readonly:
            resolved_dsn = _migrate.resolve_dsn()
        else:
            resolved_dsn = _service_env.resolve_role_dsn_from_env("backup", os.environ, include_fallback=False) or ""
    if not resolved_dsn:
        raise BackupError(
            "backup credentials missing: set DOKIMASIA_BACKUP_PGPASSWORD (or DOKIMASIA_BACKUP_DSN)"
        )

    meta_db = _inspect_source_db(resolved_dsn, bootstrap_readonly=bootstrap_readonly)
    if expected_schema_version is not None and meta_db["schema_version"] != expected_schema_version:
        raise BackupError("migration version changed before backup")
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    fname = (
        f"pre-update-{stamp}-v{_sanitize_token(from_version)}"
        f"-to-v{_sanitize_token(to_version)}-{_sanitize_token(target_sha[:7], 'manual')}.dump"
    )
    dump_path = backup_dir / fname
    tmp_dump = backup_dir / f".{fname}.tmp"
    if dump_path.is_symlink() or tmp_dump.is_symlink():
        raise BackupError("refusing symlink backup path")

    pg_env, _user = _dsn_to_pg_env(
        resolved_dsn,
        extra_pgoptions="-c default_transaction_read_only=on",
    )
    cmd_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        **pg_env,
    }
    cmd = [
        pg_dump_bin,
        "--format=custom",
        "--no-owner",
        # Before 025 there is no complete grant replay. Preserve ACLs for that version.
        *([] if bootstrap_readonly else ["--no-privileges"]),
        "--file",
        str(tmp_dump),
    ]
    try:
        proc = subprocess.run(cmd, env=cmd_env, capture_output=True, text=True, timeout=timeout_s)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if tmp_dump.exists():
            tmp_dump.unlink(missing_ok=True)
        raise BackupError(f"pg_dump failed: {type(exc).__name__}: {exc}") from exc

    if proc.returncode != 0:
        if tmp_dump.exists():
            tmp_dump.unlink(missing_ok=True)
        err_snip = (proc.stderr or "").strip().splitlines()[-1:] or ["pg_dump exited non-zero"]
        raise BackupError(f"pg_dump exited {proc.returncode}: {err_snip[0]}")

    if not tmp_dump.is_file() or tmp_dump.is_symlink():
        raise BackupError("pg_dump produced no regular output file")
    with tmp_dump.open("rb") as fh:
        header = fh.read(len(PGDMP_MAGIC))
    if header != PGDMP_MAGIC:
        tmp_dump.unlink(missing_ok=True)
        raise BackupError("backup header verification failed (missing PGDMP magic)")
    if os.name == "posix":
        os.chmod(tmp_dump, 0o600)
    os.replace(tmp_dump, dump_path)

    digest = _sha256_file(dump_path)
    size_bytes = dump_path.stat().st_size
    sha_path = dump_path.with_suffix(dump_path.suffix + ".sha256")
    meta_path = dump_path.with_suffix(dump_path.suffix + ".meta.json")
    _write_private_text(sha_path, f"{digest}  {dump_path.name}\n")

    metadata = {
        "schema": "dokimasia.backup.v1",
        "filename": dump_path.name,
        "sha256": digest,
        "size_bytes": size_bytes,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "from_version": from_version,
        "to_version": to_version,
        "target_sha": target_sha,
        "bootstrap_readonly": bool(bootstrap_readonly),
        **meta_db,
    }
    _write_private_text(meta_path, json.dumps(metadata, indent=2, sort_keys=True) + "\n")
    verify_backup(dump_path)
    pruned = prune_backups(backup_dir, retain=retain) if retain > 0 else []
    return {
        "ok": True,
        "dump_path": str(dump_path),
        "sha256_path": str(sha_path),
        "meta_path": str(meta_path),
        "sha256": digest,
        "size_bytes": size_bytes,
        "pruned": pruned,
        "metadata": metadata,
    }


def verify_backup(dump_path: Path) -> dict:
    """Verify PGDMP magic header and `.sha256` sidecar match for a backup dump."""
    if not dump_path.exists() or dump_path.is_symlink() or not dump_path.is_file():
        raise BackupError(f"backup dump missing or invalid: {dump_path}")
    sha_path = dump_path.with_suffix(dump_path.suffix + ".sha256")
    if not sha_path.exists() or sha_path.is_symlink() or not sha_path.is_file():
        raise BackupError(f"backup sha256 sidecar missing: {sha_path}")
    with dump_path.open("rb") as fh:
        if fh.read(len(PGDMP_MAGIC)) != PGDMP_MAGIC:
            raise BackupError(f"invalid PGDMP header in {dump_path.name}")
    expected_line = sha_path.read_text(encoding="utf-8").strip().split()
    if not expected_line or len(expected_line[0]) != 64:
        raise BackupError(f"malformed sha256 sidecar: {sha_path.name}")
    actual = _sha256_file(dump_path)
    if actual != expected_line[0].lower():
        raise BackupError(f"sha256 mismatch for {dump_path.name}")
    return {"ok": True, "dump_path": str(dump_path), "sha256": actual, "size_bytes": dump_path.stat().st_size}


def prune_backups(backup_dir: Path, *, retain: int = 5) -> list[str]:
    """Keep the newest `retain` regular `.dump` backups (+ sidecars) and remove older ones."""
    if retain < 1 or not backup_dir.is_dir() or backup_dir.is_symlink():
        return []
    dumps = sorted(
        (p for p in backup_dir.iterdir() if p.is_file() and not p.is_symlink() and p.name.endswith(".dump")),
        key=lambda p: (p.stat().st_mtime_ns, p.name),
        reverse=True,
    )
    removed: list[str] = []
    for old in dumps[retain:]:
        for sidecar in (
            old,
            old.with_suffix(old.suffix + ".sha256"),
            old.with_suffix(old.suffix + ".meta.json"),
        ):
            if sidecar.exists() and not sidecar.is_symlink() and sidecar.is_file():
                sidecar.unlink()
        removed.append(old.name)
    return removed


def restore_backup_three_step(
    dump_path: Path,
    *,
    target_owner_dsn: str,
    role_passwords: dict[str, str | None] | None = None,
    allow_nologin_cards: bool = False,
    sql_dir: Path = SQL_DIR,
    pg_restore_bin: str = "pg_restore",
    timeout_s: int = 300,
) -> dict:
    """Deterministic 3-step restore into a clean PostgreSQL + pgvector database.

    1. Create `vector` extension, `dokimasia` schema, and roles (`--provision-roles-only`).
    2. Run `pg_restore --clean --if-exists --no-owner --no-privileges --role=<owner>`.
    3. Re-apply idempotent grants/RLS (`--reapply-grants`) and verify `schema_migration`.
    """
    verify_backup(dump_path)
    migrations = discover_migrations(sql_dir)
    if not migrations:
        raise BackupError("missing migration files for restore")
    legacy_grants = migrations[-1]["version"] < 25
    pws = role_passwords or {}
    step1 = _migrate.run_migrate(
        target_owner_dsn,
        cards_password=pws.get("dokimasia_cards"),
        worker_password=pws.get("dokimasia_worker"),
        ops_password=pws.get("dokimasia_ops"),
        monitor_password=pws.get("dokimasia_monitor"),
        backup_password=pws.get("dokimasia_backup"),
        recovery_password=pws.get("dokimasia_recovery"),
        allow_nologin_cards=allow_nologin_cards,
        provision_roles_only=True,
        sql_dir=sql_dir,
    )
    if not step1.get("ok"):
        raise BackupError("restore step 1 (provision-roles-only) failed")

    pg_env, owner_user = _dsn_to_pg_env(target_owner_dsn)
    cmd_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        **pg_env,
    }
    cmd = [
        pg_restore_bin,
        "--clean",
        "--if-exists",
        "--no-owner",
        *([] if legacy_grants else ["--no-privileges"]),
        "--exit-on-error",
        "--dbname",
        pg_env.get("PGDATABASE", "dokimasia"),
    ]
    if owner_user:
        cmd.extend(["--role", owner_user])
    cmd.append(str(dump_path))

    try:
        proc = subprocess.run(cmd, env=cmd_env, capture_output=True, text=True, timeout=timeout_s)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise BackupError(f"pg_restore failed: {type(exc).__name__}: {exc}") from exc
    if proc.returncode != 0:
        err_tail = (proc.stderr or "").strip().splitlines()[-3:] or ["pg_restore exited non-zero"]
        raise BackupError(f"pg_restore exited {proc.returncode}: {' | '.join(err_tail)}")

    # Replaying SQL from a newer release would mutate the restored schema before
    # reporting a mismatch. Verify the complete source ledger first.
    checked = _migrate.run_migrate(target_owner_dsn, verify_only=True, sql_dir=sql_dir)
    if not checked.get("ok"):
        raise BackupError("restored migration ledger does not match --sql-dir")
    step3 = _migrate.run_migrate(
        target_owner_dsn,
        do_reapply_grants=True,
        sql_dir=sql_dir,
    )
    if not step3.get("ok"):
        raise BackupError(f"restore step 3 (reapply-grants/verify) failed: {step3.get('failures')}")

    return {"ok": True, "step1_roles": step1, "step3_grants": step3, "dump_path": str(dump_path)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="dokimasia-backup-job",
        description="Isolated BYPASSRLS PostgreSQL backup, verification, pruning, and legacy quarantine.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_create = sub.add_parser("create", help="Create and verify a custom-format PostgreSQL dump")
    p_create.add_argument("--backup-dir", type=Path, required=True)
    source = p_create.add_mutually_exclusive_group()
    source.add_argument("--dsn", default="")
    source.add_argument("--dsn-stdin", action="store_true", help="Read a single DSN from stdin")
    p_create.add_argument("--expected-schema-version", type=int)
    p_create.add_argument("--bootstrap-readonly", action="store_true")
    p_create.add_argument("--from-version", default="current")
    p_create.add_argument("--to-version", default="next")
    p_create.add_argument("--target-sha", default="manual")
    p_create.add_argument("--retain", type=int, default=5)
    p_create.add_argument("--timeout", type=int, default=1200)

    p_verify = sub.add_parser("verify", help="Verify backup PGDMP header and sha256 sidecar")
    p_verify.add_argument("dump_path", type=Path)

    p_quar = sub.add_parser("quarantine-legacy", help="Quarantine legacy /state-ops/backups into host 0700 dir")
    p_quar.add_argument("--legacy-dir", type=Path, required=True)
    p_quar.add_argument("--quarantine-dir", type=Path, required=True)

    args = ap.parse_args(argv)
    try:
        if args.cmd == "create":
            res = create_backup(
                args.backup_dir,
                dsn=sys.stdin.read().strip() if args.dsn_stdin else args.dsn or None,
                expected_schema_version=args.expected_schema_version,
                bootstrap_readonly=args.bootstrap_readonly,
                from_version=args.from_version,
                to_version=args.to_version,
                target_sha=args.target_sha,
                retain=args.retain,
                timeout_s=args.timeout,
            )
        elif args.cmd == "verify":
            res = verify_backup(args.dump_path)
        else:
            res = quarantine_legacy_backups(args.legacy_dir, args.quarantine_dir)
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2, default=str))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
