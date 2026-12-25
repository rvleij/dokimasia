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
import re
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


def _format_pg_uri(user: str, password: str, host: str, port: str, dbname: str) -> str:
    """Build a valid PostgreSQL URI handling IPv6 brackets and Unix socket paths."""
    auth = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe="")
    db_q = quote(dbname, safe="")
    host_clean = host.strip()
    port_clean = str(port or "5432").strip() or "5432"
    if host_clean.startswith("/"):
        return f"postgresql://{auth}@/{db_q}?host={quote(host_clean, safe='')}&port={quote(port_clean, safe='')}"
    if ":" in host_clean and not host_clean.startswith("["):
        host_fmt = f"[{host_clean}]"
    else:
        host_fmt = host_clean
    return f"postgresql://{auth}@{host_fmt}:{port_clean}/{db_q}"


def _resolve_dsn_from_instance_files(
    environ: dict[str, str] | os._Environ,
    *,
    host_side: bool = True,
) -> str | None:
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
            if host_side:
                host, port = _baseline._host_side(parts["PGHOST"], parts["PGPORT"])
            else:
                host, port = parts["PGHOST"].strip(), parts["PGPORT"].strip() or "5432"
            return _format_pg_uri(parts["PGUSER"], parts["PGPASSWORD"], host, port, parts["PGDATABASE"])
    return None


def resolve_dsn(
    explicit_dsn: str | None = None,
    *,
    env: dict[str, str] | None = None,
    host_side: bool = True,
) -> str:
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
        if host.startswith("/") and not password:
            return f"host={host} port={port} dbname={dbname} user={user}"
        return _format_pg_uri(user, password, host, port, dbname)

    fallback = _resolve_dsn_from_instance_files(environ, host_side=host_side)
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
    ("dokimasia_backup", "backup"),
    ("dokimasia_recovery", "recovery"),
)


def _inspect_roles_readonly(
    cur,
    *,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    backup_password: str | None = None,
    recovery_password: str | None = None,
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
        "dokimasia_backup": backup_password,
        "dokimasia_recovery": recovery_password,
    }
    runtime_roles: dict[str, dict] = {}
    for role_name, _short in _RUNTIME_ROLES:
        cur.execute("SELECT rolcanlogin, rolbypassrls FROM pg_roles WHERE rolname = %s", (role_name,))
        rrow = cur.fetchone()
        r_exists = rrow is not None
        r_can_login = bool(rrow[0]) if rrow is not None else False
        r_bypass = bool(rrow[1]) if rrow is not None else False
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
            "bypassrls": r_bypass,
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
    backup_password: str | None = None,
    recovery_password: str | None = None,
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
        "dokimasia_backup": backup_password,
        "dokimasia_recovery": recovery_password,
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
                    pgsql.SQL(
                        "ALTER ROLE dokimasia_cards WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOREPLICATION NOBYPASSRLS PASSWORD {}"
                    ).format(pgsql.Literal(cards_password))
                )
            else:
                cur.execute(
                    pgsql.SQL(
                        "CREATE ROLE dokimasia_cards LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOREPLICATION NOBYPASSRLS PASSWORD {}"
                    ).format(pgsql.Literal(cards_password))
                )
            cur.execute("ALTER ROLE dokimasia_cards SET search_path = dokimasia, public")
        elif allow_existing_login_cards and cards_exists and cards_can_login:
            result["cards_role_mode"] = "existing_login"
        else:
            result["cards_role_mode"] = "nologin"
            if not cards_exists:
                cur.execute(
                    "CREATE ROLE dokimasia_cards NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                    "NOREPLICATION NOBYPASSRLS"
                )
            cur.execute("ALTER ROLE dokimasia_cards SET search_path = dokimasia, public")

        for nologin_role in ("dokimasia_research_ready", "dokimasia_mailbox_worker_base"):
            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (nologin_role,))
            if cur.fetchone() is None:
                cur.execute(
                    pgsql.SQL(
                        "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOREPLICATION NOBYPASSRLS"
                    ).format(pgsql.Identifier(nologin_role))
                )
            cur.execute(
                pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(
                    pgsql.Identifier(nologin_role)
                )
            )
        result["cards_role_created"] = not cards_exists

        runtime_result: dict[str, dict] = {}
        for role_name, _short in _RUNTIME_ROLES:
            pw = runtime_pws[role_name]
            cur.execute("SELECT rolcanlogin FROM pg_roles WHERE rolname = %s", (role_name,))
            rrow = cur.fetchone()
            r_exists = rrow is not None
            r_can_login = bool(rrow[0]) if rrow is not None else False
            ident = pgsql.Identifier(role_name)
            rls_attr = "BYPASSRLS" if role_name == "dokimasia_backup" else "NOBYPASSRLS"
            if pw:
                r_mode = "login"
                if r_exists:
                    cur.execute(
                        pgsql.SQL(
                            f"ALTER ROLE {{}} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            f"NOREPLICATION {rls_attr} PASSWORD {{}}"
                        ).format(ident, pgsql.Literal(pw))
                    )
                else:
                    cur.execute(
                        pgsql.SQL(
                            f"CREATE ROLE {{}} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            f"NOREPLICATION {rls_attr} PASSWORD {{}}"
                        ).format(ident, pgsql.Literal(pw))
                    )
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            elif r_exists and r_can_login:
                r_mode = "existing_login"
                cur.execute(
                    pgsql.SQL(
                        f"ALTER ROLE {{}} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        f"NOREPLICATION {rls_attr}"
                    ).format(ident)
                )
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            else:
                r_mode = "nologin"
                if not r_exists:
                    cur.execute(
                        pgsql.SQL(
                            f"CREATE ROLE {{}} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            f"NOREPLICATION {rls_attr}"
                        ).format(ident)
                    )
                else:
                    cur.execute(
                        pgsql.SQL(
                            f"ALTER ROLE {{}} WITH NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            f"NOREPLICATION {rls_attr}"
                        ).format(ident)
                    )
                cur.execute(pgsql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))
            if role_name == "dokimasia_backup":
                cur.execute("GRANT pg_read_all_data TO dokimasia_backup")
            runtime_result[role_name] = {
                "mode": r_mode,
                "created": not r_exists,
                "bypassrls": role_name == "dokimasia_backup",
            }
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


_ROLE_LOGIN_PROBES = {
    "dokimasia_monitor": "SELECT count(*) FROM dokimasia.monitor_migration_ledger",
    "dokimasia_cards": "SELECT count(*) FROM dokimasia.mailbox_action_status",
    "dokimasia_worker": "SELECT count(*) FROM dokimasia.mailbox",
    "dokimasia_ops": "SELECT count(*) FROM dokimasia.mailbox",
    "dokimasia_backup": "SELECT count(*) FROM dokimasia.decision",
    "dokimasia_recovery": "SELECT count(*) FROM dokimasia.mailbox_recovery_state",
}


_LOGIN_CHECK_ROLES = tuple(_ROLE_LOGIN_PROBES.keys())
_URI_CRED_RE = re.compile(r"://[^/\s@]+@")
_KV_PW_RE = re.compile(r"(?i)(password\s*=\s*)(\S+)")


def _sanitize_error(exc: Exception) -> str:
    """Return a concise exception string with any embedded URI/libpq password redacted."""
    msg = _URI_CRED_RE.sub("://***@", str(exc))
    msg = _KV_PW_RE.sub(r"\1***", msg)
    return f"{type(exc).__name__}: {msg}"


def _connection_coords_from_dsn(dsn: str) -> tuple[str, str, str]:
    """Extract (host, port, dbname) from a URI or libpq key=value DSN without retaining credentials."""
    raw = (dsn or "").strip()
    if "://" in raw:
        from urllib.parse import parse_qs, unquote, urlsplit
        parsed = urlsplit(raw)
        qs = parse_qs(parsed.query)
        host = unquote(qs["host"][0]) if qs.get("host") else (parsed.hostname or "localhost")
        port = str(qs["port"][0]) if qs.get("port") else str(parsed.port or 5432)
        dbname = unquote(parsed.path.lstrip("/")) or "dokimasia"
        return host, port, dbname
    import shlex
    parts: dict[str, str] = {}
    for tok in shlex.split(raw):
        if "=" in tok:
            k, v = tok.split("=", 1)
            parts[k.strip().lower()] = v.strip()
    return (
        parts.get("host") or "localhost",
        parts.get("port") or "5432",
        parts.get("dbname") or "dokimasia",
    )


def verify_role_logins(
    dsn: str,
    *,
    role_passwords: dict[str, str | None],
    explicit_role_dsns: dict[str, str | None] | None = None,
    mailbox_specs: list[tuple[str, str, str | None]] | None = None,
) -> dict:
    """Open real PostgreSQL connections for every configured non-owner role and verify identity & attributes."""
    from .service_env import assert_non_owner_dsn, mailbox_db_role

    host, port, dbname = _connection_coords_from_dsn(dsn)
    explicit = explicit_role_dsns or {}
    verified: list[dict] = []
    failures: list[dict] = []
    role_passwords = dict(role_passwords)
    expected_mailboxes = {}
    for label, address, password in mailbox_specs or ():
        role = mailbox_db_role(label)
        if role in expected_mailboxes or not address.strip() or not password:
            failures.append({"role": role, "error": "missing or duplicate mailbox login configuration"})
            continue
        expected_mailboxes[role] = address.strip().lower()
        role_passwords[role] = password
    for role_name in (*_LOGIN_CHECK_ROLES, *expected_mailboxes):
        pw = role_passwords.get(role_name)
        direct = (explicit.get(role_name) or "").strip()
        if not direct and not pw:
            continue
        short = role_name.removeprefix("dokimasia_")
        try:
            if direct:
                rconn = psycopg2.connect(assert_non_owner_dsn(direct, role=short), connect_timeout=10)
            else:
                rconn = psycopg2.connect(
                    host=host,
                    port=port,
                    dbname=dbname,
                    user=role_name,
                    password=str(pw),
                    connect_timeout=10,
                )
            try:
                rconn.set_session(readonly=True)
                with rconn.cursor() as cur:
                    cur.execute(
                        "SELECT current_user, session_user, r.rolsuper, r.rolbypassrls "
                        "FROM pg_roles r WHERE r.rolname = current_user"
                    )
                    row = cur.fetchone()
                    if row is None:
                        raise RuntimeError("pg_roles lookup returned no row")
                    cur_u, sess_u, is_super, is_bypass = str(row[0]), str(row[1]), bool(row[2]), bool(row[3])
                    expected_bypass = role_name == "dokimasia_backup"
                    if cur_u != role_name or sess_u != role_name:
                        raise RuntimeError(f"unexpected login identity {cur_u}/{sess_u} (expected {role_name})")
                    if is_super:
                        raise RuntimeError(f"runtime role {role_name} must not be superuser")
                    if is_bypass != expected_bypass:
                        raise RuntimeError(
                            f"runtime role {role_name} rolbypassrls={is_bypass} (expected {expected_bypass})"
                        )
                    probe = _ROLE_LOGIN_PROBES.get(role_name)
                    if probe:
                        cur.execute(probe)
                        cur.fetchone()
                    if role_name in expected_mailboxes:
                        cur.execute("SELECT addr FROM dokimasia.mailbox LIMIT 2")
                        if cur.fetchall() != [(expected_mailboxes[role_name],)]:
                            raise RuntimeError("mailbox login scope mismatch")
                        cur.execute("SELECT dokimasia.rls_has_active_mailbox_binding(current_user)")
                        if not cur.fetchone()[0]:
                            raise RuntimeError("mailbox login is not active")
                    if role_name in expected_mailboxes or role_name == "dokimasia_worker":
                        cur.execute("SELECT decision_id, mailbox, action_id, original_action_id, effective_action, "
                                    "status FROM dokimasia.profile_manual_portal LIMIT 0")
                        cur.execute("SELECT mailbox, uidvalidity, uid, definition_version "
                                    "FROM dokimasia.relation_case_v2 LIMIT 0")
                        cur.execute("SELECT has_function_privilege("
                                    "'dokimasia.relation_collection_scope(text,boolean)', 'EXECUTE')")
                        if not cur.fetchone()[0]:
                            raise RuntimeError("missing relation collection permission")
                    if role_name in expected_mailboxes or role_name in ("dokimasia_worker", "dokimasia_ops"):
                        # Check the migrated view and caller permissions without reading contact data.
                        cur.execute("SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, replied, last_seen "
                                    "FROM dokimasia.rel_effective LIMIT 0")
                    verified.append({
                        "role": role_name,
                        "current_user": cur_u,
                        "rolsuper": is_super,
                        "rolbypassrls": is_bypass,
                    })
            finally:
                rconn.close()
        except Exception as exc:
            failures.append({"role": role_name, "error": _sanitize_error(exc)})
    return {"ok": not failures and bool(verified), "verified": verified, "failures": failures}


_MAILBOX_ROLE_RE = re.compile(r"^dokimasia_mb_[a-z][a-z0-9_]{0,45}$")


def provision_mailbox_roles(
    conn,
    mailbox_specs: list[tuple[str, str, str | None]],
    *,
    reactivate: bool = False,
) -> dict:
    """Pre-seed dokimasia.mailbox(addr), provision dokimasia_mb_<slug> roles with
    PG16+ `WITH INHERIT TRUE, SET FALSE, ADMIN FALSE`, and bind them in
    `dokimasia.mailbox_role_binding`.
    """
    from psycopg2 import sql
    from .service_env import mailbox_db_role

    provisioned: list[str] = []
    skipped_revoked: list[str] = []
    if not mailbox_specs:
        return {"provisioned_roles": provisioned, "skipped_revoked": skipped_revoked}

    seen_roles: dict[str, str] = {}
    for label, _raw_address, _role_pw in mailbox_specs:
        role_name = mailbox_db_role(label)
        if role_name in seen_roles:
            raise ValueError(
                f"mailbox DB role collision between {seen_roles[role_name]!r} and {label!r}: {role_name}"
            )
        seen_roles[role_name] = label

    def apply(cur):
        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mailbox_worker_base'")
        if cur.fetchone() is None:
            cur.execute(
                "CREATE ROLE dokimasia_mailbox_worker_base NOLOGIN NOSUPERUSER "
                "NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS"
            )
            cur.execute("ALTER ROLE dokimasia_mailbox_worker_base SET search_path = dokimasia, public")

        cur.execute("SELECT to_regclass('dokimasia.mailbox') IS NOT NULL")
        has_mailbox_tbl = bool(cur.fetchone()[0])

        cur.execute("SELECT to_regclass('dokimasia.mailbox_role_binding') IS NOT NULL")
        has_binding_tbl = bool(cur.fetchone()[0])

        for label, raw_address, role_pw in mailbox_specs:
            address = str(raw_address or "").strip().lower()
            if not address:
                raise ValueError(f"empty mailbox address for label {label!r}")
            role_name = mailbox_db_role(label)
            if not _MAILBOX_ROLE_RE.fullmatch(role_name):
                raise ValueError(f"invalid mailbox DB role identifier: {role_name!r}")

            is_revoked = False
            if has_binding_tbl and not reactivate:
                cur.execute(
                    "SELECT active, revoked_at FROM dokimasia.mailbox_role_binding WHERE role_name = %s",
                    (role_name,),
                )
                row = cur.fetchone()
                if row is not None and (not bool(row[0]) or row[1] is not None):
                    is_revoked = True

            # Pre-seed dokimasia.mailbox(addr) BEFORE mailbox_role_binding FK insert.
            if has_mailbox_tbl:
                cur.execute(
                    "INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT (addr) DO NOTHING",
                    (address,),
                )

            cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,))
            exists = cur.fetchone() is not None
            ident = sql.Identifier(role_name)
            if is_revoked:
                if exists:
                    cur.execute(
                        sql.SQL(
                            "ALTER ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS"
                        ).format(ident)
                    )
                skipped_revoked.append(role_name)
                continue

            if not exists:
                if role_pw:
                    cur.execute(
                        sql.SQL(
                            "CREATE ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS PASSWORD %s"
                        ).format(ident),
                        (role_pw,),
                    )
                else:
                    cur.execute(
                        sql.SQL(
                            "CREATE ROLE {} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS"
                        ).format(ident)
                    )
            else:
                if role_pw:
                    cur.execute(
                        sql.SQL(
                            "ALTER ROLE {} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS PASSWORD %s"
                        ).format(ident),
                        (role_pw,),
                    )
                else:
                    cur.execute(
                        sql.SQL(
                            "ALTER ROLE {} NOSUPERUSER NOCREATEDB NOCREATEROLE "
                            "NOREPLICATION NOBYPASSRLS"
                        ).format(ident)
                    )
            cur.execute(sql.SQL("ALTER ROLE {} SET search_path = dokimasia, public").format(ident))

            # PG16+ membership: inherit base worker grants, NEVER allow SET ROLE or ADMIN!
            cur.execute(
                sql.SQL(
                    "GRANT dokimasia_mailbox_worker_base TO {} "
                    "WITH INHERIT TRUE, SET FALSE, ADMIN FALSE"
                ).format(ident)
            )
            # Ensure zero accidental membership in shared or privileged roles.
            for other_role in (
                "dokimasia_worker",
                "dokimasia_ops",
                "dokimasia_monitor",
                "dokimasia_cards",
                "dokimasia_backup",
                "dokimasia_recovery",
                "dokimasia_research_ready",
            ):
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (other_role,))
                if cur.fetchone() is not None:
                    cur.execute(
                        sql.SQL("REVOKE {} FROM {}").format(sql.Identifier(other_role), ident)
                    )

            if has_binding_tbl:
                cur.execute(
                    """
                    INSERT INTO dokimasia.mailbox_role_binding(role_name, mailbox, active, revoked_at)
                    VALUES (%s, %s, true, NULL)
                    ON CONFLICT (role_name) DO UPDATE SET
                        mailbox = EXCLUDED.mailbox,
                        active = true,
                        revoked_at = NULL
                    """,
                    (role_name, address),
                )
            provisioned.append(role_name)

    run_schema_startup(conn, apply)
    return {"provisioned_roles": provisioned, "skipped_revoked": skipped_revoked}


def revoke_mailbox_role(conn, slug_or_label: str) -> dict:
    """Atomically revoke a mailbox role binding, disable LOGIN, and terminate active sessions."""
    from psycopg2 import sql
    from .service_env import mailbox_db_role

    raw = (slug_or_label or "").strip().lower()
    if not raw:
        raise ValueError("mailbox label or role name is required")
    role_name = raw if raw.startswith("dokimasia_mb_") else mailbox_db_role(raw)
    if not _MAILBOX_ROLE_RE.fullmatch(role_name):
        raise ValueError(f"invalid mailbox DB role identifier: {role_name!r}")

    outcome = {"ok": True, "role": role_name, "binding_updated": 0, "role_disabled": False, "terminated_sessions": 0}

    def apply(cur):
        cur.execute("SELECT to_regclass('dokimasia.mailbox_role_binding') IS NOT NULL")
        if cur.fetchone()[0]:
            cur.execute(
                """
                UPDATE dokimasia.mailbox_role_binding
                SET active = false,
                    revoked_at = COALESCE(revoked_at, now())
                WHERE role_name = %s
                """,
                (role_name,),
            )
            outcome["binding_updated"] = int(cur.rowcount)

        cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role_name,))
        if cur.fetchone() is not None:
            cur.execute(sql.SQL("ALTER ROLE {} NOLOGIN PASSWORD NULL").format(sql.Identifier(role_name)))
            outcome["role_disabled"] = True

        cur.execute(
            """
            SELECT count(*)
            FROM (
                SELECT pg_terminate_backend(pid)
                FROM pg_stat_activity
                WHERE usename = %s
                  AND pid <> pg_backend_pid()
            ) t
            """,
            (role_name,),
        )
        outcome["terminated_sessions"] = int(cur.fetchone()[0])

    run_schema_startup(conn, apply)
    return outcome


def _configured_mailbox_role_specs(env: dict[str, str] | os._Environ | None = None) -> list[tuple[str, str, str | None]]:
    """Collect `(label, address, pw)` for configured mailboxes that have a per-mailbox DB key set."""
    from . import instance as _instance
    from .service_env import mailbox_db_env_key

    environ = os.environ if env is None else env
    specs: list[tuple[str, str, str | None]] = []
    required = environ.get("DOKIMASIA_VERIFY_MAILBOX_ROLES") == "1"
    if not _instance.has_explicit_instance(env=environ):
        if required:
            raise RuntimeError("isolated workers require an instance configuration")
        return specs
    inst = _instance.current_instance(env=environ)
    for label, entry in sorted(inst.mailboxes.items()):
        if getattr(entry, "portal_only", False) or not getattr(entry, "address", ""):
            continue
        pw = str(environ.get(mailbox_db_env_key(label), "")).strip() or None
        if required and not pw:
            raise RuntimeError(f"missing isolated worker credential for {label}")
        if pw is not None:
            specs.append((label, entry.address, pw))
    if required and not specs:
        raise RuntimeError("no isolated worker roles configured")
    return specs


def reapply_grants(conn, *, sql_dir: pathlib.Path = SQL_DIR, min_version: int = 23) -> dict:
    """Re-execute idempotent post-restore grant/RLS migrations (>= 023) without modifying schema_migration."""
    migrations = [m for m in discover_migrations(sql_dir, min_version=ORDERED_MIGRATION_MIN) if m["version"] >= min_version]
    reapplied: list[int] = []

    def apply(cur):
        for m in migrations:
            cur.execute(m["path"].read_text(encoding="utf-8"))
            reapplied.append(int(m["version"]))

    run_schema_startup(conn, apply)
    with conn, conn.cursor() as cur:
        cur.execute("SET TRANSACTION READ ONLY")
        failures = verify_migrations(cur, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
    return {"ok": not failures, "reapplied": reapplied, "failures": failures}


def _atomic_write_json(path: pathlib.Path, payload: dict) -> None:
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
        fh.write(json.dumps(payload, indent=2, sort_keys=True, default=str) + "\n")
    os.replace(tmp, path)


def _acquire_watch_lock(lock_fh, *, timeout_s: float = 0.0, poll_s: float = 0.2) -> None:
    """Acquire non-blocking exclusive watch.lock with optional bounded retry (fail-closed BlockingIOError)."""
    import fcntl
    import time

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(max(0.01, float(poll_s)), remaining))


def run_staged_migration_tx(
    tx_path: pathlib.Path,
    *,
    dsn: str,
    sql_dir: pathlib.Path = SQL_DIR,
    watch_lock_path: pathlib.Path | None = None,
    watch_lock_timeout_s: float = 0.0,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    backup_password: str | None = None,
    recovery_password: str | None = None,
    allow_nologin_cards: bool = False,
) -> dict:
    """Execute a staged, socketless one-shot migration transaction while holding watch.lock across SQL commit.

    Designed to run inside a temporary container with ZERO Docker socket access.
    Even if the calling client disconnects mid-run, this process keeps watch.lock
    and PostgreSQL's schema advisory lock held until commit/rollback finishes and
    records the durable outcome back into `tx_path`.
    """
    from . import deployed as _deployed

    if tx_path.is_symlink():
        raise RuntimeError("migration tx file must not be a symlink")
    tx = json.loads(tx_path.read_text(encoding="utf-8"))
    tx_id = str(tx.get("tx_id") or "").strip()
    commit = str(tx.get("commit") or "").strip()
    expected_names = tx.get("expected_names")
    expected_hashes = tx.get("sql_hashes") or {}
    if not tx_id or not commit:
        raise RuntimeError("staged migration tx missing tx_id or commit")
    if tx.get("status") == "committed":
        return {"ok": True, "tx_id": tx_id, "status": "already_committed", "tx": tx}

    lock_target = watch_lock_path or pathlib.Path(tx.get("watch_lock") or (_deployed.RUN / "watch.lock"))
    lock_target.parent.mkdir(parents=True, exist_ok=True)
    if not lock_target.exists():
        lock_target.touch(mode=0o600)

    with lock_target.open("r+") as lock_fh:
        _acquire_watch_lock(lock_fh, timeout_s=watch_lock_timeout_s)
        try:
            tx["status"] = "running"
            _atomic_write_json(tx_path, tx)

            baked = discover_migrations(sql_dir, min_version=ORDERED_MIGRATION_MIN)
            baked_by_name = {m["name"]: m["sha256"] for m in baked}
            if expected_names is not None:
                missing = sorted(set(expected_names) - set(baked_by_name))
                if missing:
                    raise RuntimeError("image missing migration file(s): " + ", ".join(missing))
            for name, want_sha in expected_hashes.items():
                got_sha = baked_by_name.get(name)
                if got_sha != want_sha:
                    raise RuntimeError(f"baked SQL hash mismatch for {name}")

            conn = psycopg2.connect(dsn, connect_timeout=10, options="-c statement_timeout=30000")
            try:
                with conn, conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
                    before = _deployed.read_rollback_phase(cur)
                    if before not in {"pre-017", "post-017"}:
                        raise RuntimeError("schema phase is uncertain: " + before)
                roles = None
                if any((cards_password, worker_password, ops_password, monitor_password, backup_password, recovery_password, allow_nologin_cards)):
                    roles = ensure_roles_and_schema(
                        conn,
                        cards_password=cards_password,
                        worker_password=worker_password,
                        ops_password=ops_password,
                        monitor_password=monitor_password,
                        backup_password=backup_password,
                        recovery_password=recovery_password,
                        allow_nologin_cards=allow_nologin_cards,
                        allow_existing_login_cards=True,
                    )
                summary = migrate_schema(conn, commit=commit, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
                with conn, conn.cursor() as cur:
                    cur.execute("SET TRANSACTION READ ONLY")
                    leftover = verify_migrations(cur, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
                    if leftover:
                        raise RuntimeError("migration verification failed after commit: " + json.dumps(leftover))
                    after = _deployed.read_rollback_phase(cur)
                    if after != "post-017":
                        raise RuntimeError("post-017 phase not confirmed: " + after)
            finally:
                conn.close()

            outcome = {
                "ok": True,
                "tx_id": tx_id,
                "commit": commit,
                "status": "committed",
                "017_before": before,
                "017_after": after,
                "bootstrapped": summary["bootstrapped"],
                "applied": summary["applied"],
                "current_version": summary["current_version"],
                "automatic_restore": False,
                "roles": roles,
            }
            tx.update(outcome)
            _atomic_write_json(tx_path, tx)
            return outcome
        except Exception as exc:
            tx["status"] = "failed"
            tx["error"] = _sanitize_error(exc)
            _atomic_write_json(tx_path, tx)
            raise


def run_migrate(
    dsn: str,
    *,
    commit: str = DEFAULT_COMMIT,
    cards_password: str | None = None,
    worker_password: str | None = None,
    ops_password: str | None = None,
    monitor_password: str | None = None,
    backup_password: str | None = None,
    recovery_password: str | None = None,
    allow_nologin_cards: bool = False,
    adopt_v1: bool = False,
    verify_only: bool = False,
    dry_run: bool = False,
    provision_roles_only: bool = False,
    do_reapply_grants: bool = False,
    sql_dir: pathlib.Path = SQL_DIR,
) -> dict:
    """Connect to PostgreSQL and execute verify, dry-run plan, role bootstrap, grant reapply, or full migrate."""
    conn = psycopg2.connect(dsn)
    try:
        if verify_only:
            conn.set_session(readonly=True)
            with conn.cursor() as cur:
                failures = verify_migrations(cur, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
            return {"ok": not failures, "failures": failures}

        if provision_roles_only:
            roles = ensure_roles_and_schema(
                conn,
                cards_password=cards_password,
                worker_password=worker_password,
                ops_password=ops_password,
                monitor_password=monitor_password,
                backup_password=backup_password,
                recovery_password=recovery_password,
                allow_nologin_cards=allow_nologin_cards,
                allow_existing_login_cards=True,
            )
            mb_specs = _configured_mailbox_role_specs()
            mb_res = provision_mailbox_roles(conn, mb_specs) if mb_specs else {"provisioned_roles": [], "skipped_revoked": []}
            return {"ok": True, "roles": roles, "mailbox_roles": mb_res}

        if do_reapply_grants:
            return reapply_grants(conn, sql_dir=sql_dir)

        if dry_run:
            conn.set_session(readonly=True)
            with conn, conn.cursor() as cur:
                roles = _inspect_roles_readonly(
                    cur,
                    cards_password=cards_password,
                    worker_password=worker_password,
                    ops_password=ops_password,
                    monitor_password=monitor_password,
                    backup_password=backup_password,
                    recovery_password=recovery_password,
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
            backup_password=backup_password,
            recovery_password=recovery_password,
            allow_nologin_cards=allow_nologin_cards,
            allow_existing_login_cards=adopt_v1,
        )
        adopted = None
        if adopt_v1:
            adopted = adopt_v1_baseline(conn, commit=commit, sql_dir=sql_dir)
        summary = migrate_schema(conn, commit=commit, sql_dir=sql_dir, min_version=ORDERED_MIGRATION_MIN)
        mb_specs = _configured_mailbox_role_specs()
        mb_roles = provision_mailbox_roles(conn, mb_specs) if mb_specs else None
        notice_tz = _sync_default_notice_timezone(conn, dry_run=False)
        res = {"ok": True, "roles": roles, "adopted": adopted, "migration": summary}
        if mb_roles is not None:
            res["mailbox_roles"] = mb_roles
        if notice_tz is not None:
            res["notice_timezone"] = notice_tz
        return res
    finally:
        conn.close()


REQUIRED_COMPOSE_SCHEMA = 2
EXIT_COMPOSE_SCHEMA_MISMATCH = 75


def check_compose_schema_guard(environ: dict[str, str] | os._Environ | None = None) -> tuple[bool, dict | None]:
    """Fail closed BEFORE opening any PostgreSQL write connection when running on legacy Compose schema.

    Enforced whenever `DOKIMASIA_ENFORCE_COMPOSE_SCHEMA=1` (baked into v2026.12.20+ container
    images) OR whenever `DOKIMASIA_COMPOSE_SCHEMA` is explicitly present in the environment.
    Hosts that skipped the v2026.12.19.1 bridge exit 75 before any SQL transaction opens.
    """
    env = os.environ if environ is None else environ
    enforce = str(env.get("DOKIMASIA_ENFORCE_COMPOSE_SCHEMA") or "").strip().lower() in {"1", "true", "yes"}
    raw_schema = env.get("DOKIMASIA_COMPOSE_SCHEMA")
    if not enforce and raw_schema is None:
        return True, None
    cleaned = str(raw_schema or "").strip()
    if cleaned.isdigit() and int(cleaned) >= REQUIRED_COMPOSE_SCHEMA:
        return True, None
    host_schema = int(cleaned) if cleaned.isdigit() else 1
    return False, {
        "ok": False,
        "code": "compose_schema_mismatch",
        "required_compose_schema": REQUIRED_COMPOSE_SCHEMA,
        "host_compose_schema": host_schema,
        "error": (
            f"Host Compose schema ({host_schema}) is older than required schema "
            f"({REQUIRED_COMPOSE_SCHEMA}); refusing to open PostgreSQL write transaction. "
            "Run `git pull --ff-only && python3 scripts/dokimasia-upgrade-host.py --apply` "
            "(or see docs/updating.md)."
        ),
    }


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
        "--verify-logins",
        action="store_true",
        help="Open real PostgreSQL connections for configured non-owner runtime roles and verify identity/attributes",
    )
    ap.add_argument(
        "--provision-roles-only",
        action="store_true",
        help="Create/sync extensions and least-privilege roles without running SQL migrations (restore step 1)",
    )
    ap.add_argument(
        "--reapply-grants",
        action="store_true",
        help="Re-apply deterministic post-restore grants/RLS without mutating schema_migration (restore step 3)",
    )
    ap.add_argument(
        "--revoke-mailbox",
        default="",
        help="Revoke an isolated mailbox worker role binding, disable LOGIN, and terminate active sessions",
    )
    ap.add_argument(
        "--tx-file",
        type=pathlib.Path,
        default=None,
        help="Execute a staged socketless migration transaction JSON while holding watch.lock across SQL commit",
    )
    ap.add_argument(
        "--watch-lock",
        type=pathlib.Path,
        default=None,
        help="Optional explicit watch.lock path when running --tx-file",
    )
    ap.add_argument(
        "--watch-lock-timeout",
        type=float,
        default=10.0,
        help="Seconds to retry exclusive watch.lock acquisition in --tx-file mode before failing closed (default: 10.0)",
    )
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
    ap.add_argument(
        "--allow-legacy-compose-schema",
        action="store_true",
        help="Bypass the pre-SQL DOKIMASIA_COMPOSE_SCHEMA guard (emergency operator override only)",
    )
    args = ap.parse_args(argv)

    # Mandatory pre-SQL guard for legacy hosts that skipped the v2026.12.19.1 Compose bridge.
    if not (args.verify or args.dry_run or args.verify_logins or args.revoke_mailbox or args.allow_legacy_compose_schema):
        schema_ok, schema_err = check_compose_schema_guard()
        if not schema_ok and schema_err is not None:
            print(json.dumps(schema_err, indent=2), file=sys.stderr)
            return EXIT_COMPOSE_SCHEMA_MISMATCH

    try:
        dsn = resolve_dsn(args.dsn)
        cards_pw = os.environ.get("DOKIMASIA_CARDS_PGPASSWORD", "").strip() or None
        worker_pw = os.environ.get("DOKIMASIA_WORKER_PGPASSWORD", "").strip() or None
        ops_pw = os.environ.get("DOKIMASIA_OPS_PGPASSWORD", "").strip() or None
        monitor_pw = os.environ.get("DOKIMASIA_MONITOR_PGPASSWORD", "").strip() or None
        backup_pw = os.environ.get("DOKIMASIA_BACKUP_PGPASSWORD", "").strip() or None
        recovery_pw = os.environ.get("DOKIMASIA_RECOVERY_PGPASSWORD", "").strip() or None
        if args.revoke_mailbox:
            rconn = psycopg2.connect(dsn, connect_timeout=10)
            try:
                result = revoke_mailbox_role(rconn, args.revoke_mailbox)
            finally:
                rconn.close()
        elif args.tx_file is not None:
            result = run_staged_migration_tx(
                args.tx_file,
                dsn=dsn,
                sql_dir=args.sql_dir,
                watch_lock_path=args.watch_lock,
                watch_lock_timeout_s=max(0.0, float(args.watch_lock_timeout)),
                cards_password=cards_pw,
                worker_password=worker_pw,
                ops_password=ops_pw,
                monitor_password=monitor_pw,
                backup_password=backup_pw,
                recovery_password=recovery_pw,
                allow_nologin_cards=args.test_roles,
            )
        elif args.verify_logins:
            result = verify_role_logins(
                dsn,
                mailbox_specs=_configured_mailbox_role_specs(),
                role_passwords={
                    "dokimasia_cards": cards_pw,
                    "dokimasia_worker": worker_pw,
                    "dokimasia_ops": ops_pw,
                    "dokimasia_monitor": monitor_pw,
                    "dokimasia_backup": backup_pw,
                    "dokimasia_recovery": recovery_pw,
                },
                explicit_role_dsns={
                    "dokimasia_cards": os.environ.get("DOKIMASIA_CARDS_DSN", "").strip() or None,
                    "dokimasia_worker": os.environ.get("DOKIMASIA_WORKER_DSN", "").strip() or None,
                    "dokimasia_ops": os.environ.get("DOKIMASIA_OPS_DSN", "").strip() or None,
                    "dokimasia_monitor": os.environ.get("DOKIMASIA_MONITOR_DSN", "").strip() or None,
                    "dokimasia_backup": os.environ.get("DOKIMASIA_BACKUP_DSN", "").strip() or None,
                },
            )
        else:
            result = run_migrate(
                dsn,
                commit=args.commit,
                cards_password=cards_pw,
                worker_password=worker_pw,
                ops_password=ops_pw,
                monitor_password=monitor_pw,
                backup_password=backup_pw,
                recovery_password=recovery_pw,
                allow_nologin_cards=args.test_roles,
                adopt_v1=args.adopt_v1_baseline,
                verify_only=args.verify,
                dry_run=args.dry_run,
                provision_roles_only=args.provision_roles_only,
                do_reapply_grants=args.reapply_grants,
                sql_dir=args.sql_dir,
            )
    except Exception as exc:
        print(json.dumps({"ok": False, "error": _sanitize_error(exc)}, indent=2), file=sys.stderr)
        return 1

    print(json.dumps(result, indent=2, default=str))
    return 0 if result.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
