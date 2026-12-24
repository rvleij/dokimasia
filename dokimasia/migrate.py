"""Idempotent PostgreSQL + pgvector bootstrapper and ordered migration CLI.

Used both as the automatic one-shot `migrate` init service in `compose.yaml`
and directly on the command line:

    python -m dokimasia.migrate
    python -m dokimasia.migrate --verify
    python -m dokimasia.migrate --adopt-v1-baseline --commit <sha>
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from urllib.parse import quote

import psycopg2
from psycopg2 import sql as pgsql

import dokimasia as _dokimasia
from .store import (
    ORDERED_MIGRATION_MIN,
    SQL_DIR,
    discover_migrations,
    migrate_schema,
    run_schema_startup,
    verify_migrations,
)

DEFAULT_COMMIT = f"v{_dokimasia.__version__}"

_REQUIRED_V1_OBJECTS = (
    "dokimasia.decision",
    "dokimasia.decision_rollout",
    "dokimasia.decision_notice_hours",
    "dokimasia.profile_manual_gate",
    "dokimasia.profile_manual_portal",
    "dokimasia.payment_anchors",
    "dokimasia.contact_identity_graph",
    "dokimasia.investigator_job",
    "dokimasia.sent_watch_events",
    "dokimasia.portal_investigator_runs",
    "dokimasia.portal_agent_telemetry",
    "dokimasia.schema_migration",
)


def _resolve_dsn_from_instance_files(environ: dict[str, str] | os._Environ) -> str | None:
    """Resolve DSN via instance.toml / secrets_file using baseline's parser without leaking os.environ."""
    from . import baseline as _baseline  # noqa: PLC0415
    from . import instance as _instance  # noqa: PLC0415

    inst = _instance.current_instance(env=environ) if _instance.has_explicit_instance(env=environ) else None
    raw_env = _instance.env_file_path(env=environ, inst=inst)
    raw_sec = _instance.secrets_file_path(env=environ, inst=inst)
    env_path = str(inst.resolve_path(raw_env)) if (inst is not None and raw_env) else raw_env
    sec_path = str(inst.resolve_path(raw_sec)) if (inst is not None and raw_sec) else raw_sec

    if env_path:
        for key in ("DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"):
            val = _baseline._dotenv(env_path, key)
            if val:
                return val
    if sec_path:
        pg_keys = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD")
        parts: dict[str, str] = {}
        for name in pg_keys:
            val = _baseline._dotenv(sec_path, name)
            if not val:
                parts = {}
                break
            parts[name] = val
        if parts:
            host, port = _baseline._host_side(parts["PGHOST"], parts["PGPORT"])
            return (
                f"postgresql://{quote(parts['PGUSER'], safe='')}:"
                f"{quote(parts['PGPASSWORD'], safe='')}"
                f"@{host}:{port}/{quote(parts['PGDATABASE'], safe='')}"
            )
    return None


def resolve_dsn(explicit_dsn: str | None = None, *, env: dict[str, str] | None = None) -> str:
    """Resolve the owner PostgreSQL DSN from CLI arg, DOKIMASIA_DSN, PG* env vars, or instance.toml/baseline."""
    if explicit_dsn and explicit_dsn.strip():
        return explicit_dsn.strip()
    environ = os.environ if env is None else env
    for key in ("DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"):
        val = str(environ.get(key, "")).strip()
        if val:
            return val
    host = str(environ.get("PGHOST", "")).strip()
    user = str(environ.get("PGUSER", "")).strip()
    dbname = str(environ.get("PGDATABASE", "")).strip()
    port = str(environ.get("PGPORT", "5432")).strip() or "5432"
    password = str(environ.get("PGPASSWORD", "") or environ.get("POSTGRES_PASSWORD", ""))
    if host and user and dbname:
        if host.startswith("/"):
            return f"host={host} port={port} dbname={dbname} user={user}"
        auth = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe="")
        return f"postgresql://{auth}@{host}:{port}/{quote(dbname, safe='')}"

    fallback = _resolve_dsn_from_instance_files(environ)
    if fallback:
        return fallback
    if env is None:
        from . import baseline as _baseline  # noqa: PLC0415
        fallback = _baseline.resolve_dsn()
        if fallback:
            return fallback

    raise RuntimeError(
        "PostgreSQL connection details missing: set DOKIMASIA_DSN, PGHOST/PGUSER/PGDATABASE/PGPASSWORD, "
        "or instance.secrets_file in DOKIMASIA_INSTANCE_CONFIG"
    )


_RUNTIME_ROLES = (
    ("dokimasia_worker", "worker"),
    ("dokimasia_ops", "ops"),
    ("dokimasia_monitor", "monitor"),
)


def _inspect_roles_readonly(
    cur,
    *,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    allow_nologin_cards: bool = False,
    allow_existing_login_cards: bool = False,
) -> dict:
    """Read-only role inspection matching ensure_roles_and_schema's preconditions."""
    cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'dokimasia_cards'")
    row = cur.fetchone()
    cards_exists = row is not None
    cards_can_login = bool(row[0]) if row is not None else False

    cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_research_ready'")
    research_exists = cur.fetchone() is not None

    if cards_password:
        mode = "login"
    elif allow_existing_login_cards and cards_exists and cards_can_login:
        mode = "existing_login"
    elif allow_nologin_cards:
        mode = "nologin"
    else:
        raise ValueError(
            "DOKIMASIA_CARDS_PGPASSWORD is required to provision the least-privilege "
            "`dokimasia_cards` portal role (or pass --test-roles for NOLOGIN test fixtures)"
        )

    runtime_pws = {
        "dokimasia_worker": worker_password,
        "dokimasia_ops": ops_password,
        "dokimasia_monitor": monitor_password,
    }
    runtime_roles: dict[str, dict] = {}
    for role_name, _short in _RUNTIME_ROLES:
        cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (role_name,))
        rrow = cur.fetchone()
        r_exists = rrow is not None
        r_can_login = bool(rrow[0]) if rrow is not None else False
        if runtime_pws[role_name]:
            r_mode = "login"
        elif r_exists and r_can_login:
            r_mode = "existing_login"
        else:
            r_mode = "nologin"
        runtime_roles[role_name] = {
            "mode": r_mode,
            "exists": r_exists,
            "can_login": r_can_login,
        }

    return {
        "cards_role_mode": mode,
        "cards_role_exists": cards_exists,
        "cards_role_can_login": cards_can_login,
        "research_ready_role_exists": research_exists,
        "runtime_roles": runtime_roles,
    }


def ensure_roles_and_schema(
    conn,
    *,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    allow_nologin_cards: bool = False,
    allow_existing_login_cards: bool = False,
) -> dict:
    """Ensure pgvector extension, `dokimasia` schema, and least-privilege roles exist."""
    if not cards_password and not allow_nologin_cards and not allow_existing_login_cards:
        raise ValueError(
            "DOKIMASIA_CARDS_PGPASSWORD is required to provision the least-privilege "
            "`dokimasia_cards` portal role (or pass --test-roles for NOLOGIN test fixtures)"
        )

    result: dict = {}
    runtime_pws = {
        "dokimasia_worker": worker_password,
        "dokimasia_ops": ops_password,
        "dokimasia_monitor": monitor_password,
    }

    def apply(cur):
        cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname = 'dokimasia_cards'")
        row = cur.fetchone()
        cards_exists = row is not None
        cards_can_login = bool(row[0]) if row is not None else False

        if not cards_password and not allow_nologin_cards:
            if not (allow_existing_login_cards and cards_exists and cards_can_login):
                raise ValueError(
                    "DOKIMASIA_CARDS_PGPASSWORD is required to provision the least-privilege "
                    "`dokimasia_cards` portal role (or pass --test-roles for NOLOGIN test fixtures)"
                )

        cur.execute("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
        cur.execute("CREATE SCHEMA IF NOT EXISTS dokimasia")
        cur.execute("SET search_path = dokimasia, public")

        if cards_password:
            result["cards_role_mode"] = "login"
            if cards_exists:
                cur.execute(
                    pgsql.SQL("ALTER ROLE dokimasia_cards WITH LOGIN PASSWORD {}").format(
                        pgsql.Literal(cards_password)
                    )
                )
            else:
                cur.execute(
                    pgsql.SQL("CREATE ROLE dokimasia_cards LOGIN PASSWORD {}").format(
                        pgsql.Literal(cards_password)
                    )
                )
            cur.execute("ALTER ROLE dokimasia_cards SET search_path = dokimasia, public")
        elif allow_existing_login_cards and cards_exists and cards_can_login:
            result["cards_role_mode"] = "existing_login"
        else:
            result["cards_role_mode"] = "nologin"
            if not cards_exists:
                cur.execute("CREATE ROLE dokimasia_cards NOLOGIN")
            cur.execute("ALTER ROLE dokimasia_cards SET search_path = dokimasia, public")

        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_research_ready'")
        if cur.fetchone() is None:
            cur.execute("CREATE ROLE dokimasia_research_ready NOLOGIN")
        cur.execute("ALTER ROLE dokimasia_research_ready SET search_path = dokimasia, public")
        result["cards_role_created"] = not cards_exists

        runtime_result: dict[str, dict] = {}
        for role_name, _short in _RUNTIME_ROLES:
            pw = runtime_pws[role_name]
            cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (role_name,))
            rrow = cur.fetchone()
            r_exists = rrow is not None
            r_can_login = bool(rrow[0]) if rrow is not None else False
            ident = pgsql.Identifier(role_name)
            if pw:
                r_mode = "login"
                if r_exists:
                    cur.execute(
                        pgsql.SQL("ALTER ROLE {} WITH LOGIN PASSWORD {}").format(
                            ident, pgsql.Literal(pw)
                        )
                    )
                else:
                    cur.execute(
                        pgsql.SQL("CREATE ROLE {} LOGIN PASSWORD {}").format(
                            ident, pgsql.Literal(pw)
                        )
                    )
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            elif r_exists and r_can_login:
                r_mode = "existing_login"
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            else:
                r_mode = "nologin"
                if not r_exists:
                    cur.execute(pgsql.SQL("CREATE ROLE {} NOLOGIN").format(ident))
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            runtime_result[role_name] = {"mode": r_mode, "created": not r_exists}
        result["runtime_roles"] = runtime_result

    run_schema_startup(conn, apply)
    return result


def _check_adopt_v1_preconditions(cur, baseline: dict) -> tuple[str, list[int]]:
    """Verify pre-v1.0.0 adoption preconditions without mutating PostgreSQL.

    Returns ('already_adopted' | 'ready', existing_versions).
    """
    cur.execute("SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL")
    if not cur.fetchone()[0]:
        raise RuntimeError("dokimasia.schema_migration does not exist; use normal migrate for a fresh DB")

    cur.execute("SELECT version, name, sha256 FROM dokimasia.schema_migration ORDER BY version")
    rows = [(int(r[0]), str(r[1]), str(r[2])) for r in cur.fetchall()]
    versions = [v for v, _, _ in rows]

    if 1 in versions:
        existing_sha = dict((v, s) for v, _, s in rows).get(1)
        if existing_sha != baseline["sha256"]:
            raise RuntimeError(
                f"migration_hash_mismatch:1 ({baseline['name']} does not match recorded baseline digest)"
            )
        return "already_adopted", versions

    if 31 not in versions:
        raise RuntimeError(
            f"cannot adopt v1.0.0 baseline: expected pre-v1 migration 31 to be applied first "
            f"(found versions={versions})"
        )

    missing_objects = []
    for obj in _REQUIRED_V1_OBJECTS:
        cur.execute("SELECT to_regclass(%s) IS NOT NULL", (obj,))
        if not cur.fetchone()[0]:
            missing_objects.append(obj)
    if missing_objects:
        raise RuntimeError(f"cannot adopt v1.0.0 baseline: missing schema objects: {', '.join(missing_objects)}")

    cur.execute("SELECT pg_get_viewdef('dokimasia.profile_manual_bound'::regclass, true)")
    viewdef = str(cur.fetchone()[0] or "")
    if "AI Quarantine" not in viewdef:
        raise RuntimeError(
            "cannot adopt v1.0.0 baseline: dokimasia.profile_manual_bound does not include AI Quarantine (SQL 031)"
        )

    cur.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_constraint "
        "WHERE conrelid = 'dokimasia.profile_action_outbox'::regclass "
        "AND conname = 'profile_action_variant_check' AND convalidated)"
    )
    if not cur.fetchone()[0]:
        raise RuntimeError("cannot adopt v1.0.0 baseline: profile_action_variant_check constraint missing")

    return "ready", versions


def adopt_v1_baseline(
    conn,
    *,
    commit: str,
    sql_dir: pathlib.Path = SQL_DIR,
    dry_run: bool = False,
) -> dict:
    """Safely cut over a pre-v1.0.0 production database (migrations 017-031) to `001-baseline.sql`.

    Verifies that the existing database already holds the full pre-v1.0.0 schema
    (including migration 31 and AI Quarantine manual folder view), relaxes the
    `schema_migration` version CHECK constraint from `>= 17` to `>= 1`, and
    atomically replaces pre-v1 rows (`17..31`) with `(1, '001-baseline.sql', sha256, commit)`.
    When `dry_run=True`, runs all preconditions in a read-only transaction and returns
    the exact plan without mutating PostgreSQL.
    """
    if not commit or not isinstance(commit, str):
        raise ValueError("adopt_v1_baseline requires a non-empty commit string")
    migrations = discover_migrations(sql_dir, min_version=ORDERED_MIGRATION_MIN)
    by_version = {m["version"]: m for m in migrations}
    if 1 not in by_version:
        raise RuntimeError(f"baseline migration 001 not found in {sql_dir}")
    baseline = by_version[1]
    outcome: dict = {}

    if dry_run:
        with conn, conn.cursor() as cur:
            cur.execute("SET TRANSACTION READ ONLY")
            state, versions = _check_adopt_v1_preconditions(cur, baseline)
        if state == "already_adopted":
            return {
                "status": "already_adopted",
                "dry_run": True,
                "version": 1,
                "name": baseline["name"],
                "sha256": baseline["sha256"],
                "actions": [],
            }
        return {
            "status": "would_adopt",
            "dry_run": True,
            "commit": commit,
            "replaced_versions": versions,
            "version": 1,
            "name": baseline["name"],
            "sha256": baseline["sha256"],
            "actions": [
                "ALTER TABLE dokimasia.schema_migration DROP/ADD schema_migration_version_check CHECK (version >= 1)",
                f"DELETE FROM dokimasia.schema_migration WHERE version >= 17 ({len(versions)} rows)",
                f"INSERT INTO dokimasia.schema_migration (1, {baseline['name']!r}, {baseline['sha256']!r}, {commit!r})",
            ],
        }

    def apply(cur):
        state, versions = _check_adopt_v1_preconditions(cur, baseline)
        if state == "already_adopted":
            outcome.update(
                status="already_adopted",
                version=1,
                name=baseline["name"],
                sha256=baseline["sha256"],
            )
            return

        # Relax version CHECK (>= 17 -> >= 1) and atomically record 001-baseline.sql.
        cur.execute(
            "ALTER TABLE dokimasia.schema_migration "
            "DROP CONSTRAINT IF EXISTS schema_migration_version_check"
        )
        cur.execute(
            "ALTER TABLE dokimasia.schema_migration "
            "ADD CONSTRAINT schema_migration_version_check CHECK (version >= 1)"
        )
        cur.execute("DELETE FROM dokimasia.schema_migration WHERE version >= 17")
        cur.execute(
            "INSERT INTO dokimasia.schema_migration(version, name, sha256, commit) "
            "VALUES (%s, %s, %s, %s)",
            (1, baseline["name"], baseline["sha256"], commit),
        )
        outcome.update(
            status="adopted",
            replaced_versions=versions,
            version=1,
            name=baseline["name"],
            sha256=baseline["sha256"],
        )

    run_schema_startup(conn, apply)
    return outcome


def _sync_default_notice_timezone(conn, *, dry_run: bool = False) -> dict | None:
    """Seed untouched default UTC notice timezone from explicit instance.toml without clobbering manual SQL config."""
    from . import instance as _instance  # noqa: PLC0415

    if not _instance.has_explicit_instance():
        return None
    inst_tz = (_instance.current_instance().instance.timezone or "").strip()
    if not inst_tz or inst_tz == "UTC":
        return {"status": "unchanged", "timezone": "UTC"}

    if dry_run:
        with conn, conn.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.decision_notice_hours') IS NOT NULL")
            if not cur.fetchone()[0]:
                return {"status": "would_seed", "timezone": inst_tz}
            cur.execute(
                "SELECT 1 FROM dokimasia.decision_notice_hours "
                "WHERE singleton AND enabled = false AND timezone = 'UTC'"
            )
            return {
                "status": "would_seed" if cur.fetchone() is not None else "unchanged",
                "timezone": inst_tz,
            }

    outcome: dict = {"status": "unchanged", "timezone": inst_tz}

    def apply(cur):
        cur.execute("SELECT to_regclass('dokimasia.decision_notice_hours') IS NOT NULL")
        if not cur.fetchone()[0]:
            return
        cur.execute(
            "UPDATE dokimasia.decision_notice_hours "
            "SET timezone = %s "
            "WHERE singleton AND enabled = false AND timezone = 'UTC'",
            (inst_tz,),
        )
        if cur.rowcount == 1:
            outcome["status"] = "seeded"

    run_schema_startup(conn, apply)
    return outcome


def run_migrate(
    dsn: str,
    *,
    commit: str = DEFAULT_COMMIT,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    allow_nologin_cards: bool = False,
    adopt_v1: bool = False,
    verify_only: bool = False,
    dry_run: bool = False,
    sql_dir: pathlib.Path = SQL_DIR,
) -> dict:
    """Connect to PostgreSQL and execute verify, dry-run plan, adopt-v1-baseline, or full bootstrap+migrate."""
    conn = psycopg2.connect(dsn)
    try:
        if verify_only:
            conn.set_session(readonly=True)
            with conn.cursor() as cur:
                failures = verify_migrations(cur, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
            return {"ok": not failures, "failures": failures}

        if dry_run:
            conn.set_session(readonly=True)
            with conn, conn.cursor() as cur:
                roles = _inspect_roles_readonly(
                    cur,
                    cards_password=cards_password,
                    worker_password=worker_password,
                    ops_password=ops_password,
                    monitor_password=monitor_password,
                    allow_nologin_cards=allow_nologin_cards,
                    allow_existing_login_cards=adopt_v1,
                )
            migrations = discover_migrations(sql_dir, min_version=ORDERED_MIGRATION_MIN)
            adopted = None
            if adopt_v1:
                adopted = adopt_v1_baseline(conn, commit=commit, sql_dir=sql_dir, dry_run=True)
                planned_apply = [m["version"] for m in migrations if m["version"] > 1]
            else:
                with conn, conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL")
                    if cur.fetchone()[0]:
                        cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
                        applied = {int(r[0]) for r in cur.fetchall()}
                    else:
                        applied = set()
                planned_apply = [m["version"] for m in migrations if m["version"] not in applied]
            notice_tz = _sync_default_notice_timezone(conn, dry_run=True)
            res = {
                "ok": True,
                "dry_run": True,
                "roles": roles,
                "adopted": adopted,
                "migration": {"dry_run": True, "planned_apply": planned_apply},
            }
            if notice_tz is not None:
                res["notice_timezone"] = notice_tz
            return res

        roles = ensure_roles_and_schema(
            conn,
            cards_password=cards_password,
            worker_password=worker_password,
            ops_password=ops_password,
            monitor_password=monitor_password,
            allow_nologin_cards=allow_nologin_cards,
            allow_existing_login_cards=adopt_v1,
        )
        adopted = None
        if adopt_v1:
            adopted = adopt_v1_baseline(conn, commit=commit, sql_dir=sql_dir)
        summary = migrate_schema(conn, commit=commit, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
        notice_tz = _sync_default_notice_timezone(conn, dry_run=False)
        res = {"ok": True, "roles": roles, "adopted": adopted, "migration": summary}
        if notice_tz is not None:
            res["notice_timezone"] = notice_tz
        return res
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        prog="dokimasia-migrate",
        description="Bootstrap Dokimasia PostgreSQL + pgvector roles and apply ordered SQL migrations.",
    )
    ap.add_argument(
        "--dsn",
        default="",
        help="Owner PostgreSQL DSN (defaults to DOKIMASIA_DSN, PG* env vars, or instance.toml secrets_file)",
    )
    ap.add_argument(
        "--commit",
        default=os.environ.get("DOKIMASIA_MIGRATE_COMMIT", DEFAULT_COMMIT),
        help="Release tag or commit SHA recorded in dokimasia.schema_migration",
    )
    ap.add_argument("--sql-dir", type=pathlib.Path, default=SQL_DIR, help="Directory containing ordered SQL migrations")
    ap.add_argument("--verify", action="store_true", help="Read-only verification of applied migrations")
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Run all precondition checks in a read-only transaction and print the JSON plan without mutating PG",
    )
    ap.add_argument(
        "--adopt-v1-baseline",
        action="store_true",
        help="One-time safe cutover of a pre-v1.0.0 database (migrations 017-031) to 001-baseline.sql",
    )
    ap.add_argument(
        "--test-roles",
        action="store_true",
        help="Allow NOLOGIN dokimasia_cards role without DOKIMASIA_CARDS_PGPASSWORD (for local test fixtures)",
    )
    args = ap.parse_args(argv)

    try:
        dsn = resolve_dsn(args.dsn)
        cards_pw = os.environ.get("DOKIMASIA_CARDS_PGPASSWORD", "").strip() or None
        worker_pw = os.environ.get("DOKIMASIA_WORKER_PGPASSWORD", "").strip() or None
        ops_pw = os.environ.get("DOKIMASIA_OPS_PGPASSWORD", "").strip() or None
        monitor_pw = os.environ.get("DOKIMASIA_MONITOR_PGPASSWORD", "").strip() or None
        result = run_migrate(
            dsn,
            commit=args.commit,
            cards_password=cards_pw,
            worker_password=worker_pw,
            ops_password=ops_pw,
            monitor_password=monitor_pw,
            allow_nologin_cards=args.test_roles,
            adopt_v1=args.adopt_v1_baseline,
            verify_only=args.verify,
            dry_run=args.dry_run,
            sql_dir=args.sql_dir,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
