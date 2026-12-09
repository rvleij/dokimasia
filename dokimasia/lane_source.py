"""Delivery lanes' PostgreSQL ledger source and alert watermark.

The scheduled delivery lanes read the PostgreSQL ledger through this module:

* `DOKIMASIA_LEDGER` must be `pg` (or unset, which defaults to `pg`). `sqlite` or any
  unknown value raises `ValueError` immediately — SQLite runtime support has been removed.
* `DOKIMASIA_ALERTS_AFTER` (epoch seconds): the delivery floor so pre-cutover or
  synthetic rows are never delivered. An explicit value wins; unset persists `now` once
  to the watermark stamp file so it never drifts forward between runs.
"""
from __future__ import annotations

import os
import pathlib
import time

from .baseline import DOTENV, _dotenv, resolve_dsn
from . import instance as _instance

LEDGER_ENV = "DOKIMASIA_LEDGER"
WATERMARK_ENV = "DOKIMASIA_ALERTS_AFTER"
MATRIX_ENV = "DOKIMASIA_MATRIX"
LEDGER_BASE = os.environ.get("DOKIMASIA_STATE_DIR", "/state")
WATERMARK_STAMP = pathlib.Path(LEDGER_BASE) / "alerts-watermark"

ROUTES: dict[str, str] = {}


def active_routes(*, env=None) -> dict[str, str]:
    if _instance.has_explicit_instance(env=env):
        return _instance.current_instance(env=env).routes
    return dict(ROUTES)


def state_dir(*, env=None) -> pathlib.Path:
    environ = os.environ if env is None else env
    direct = str(environ.get("DOKIMASIA_STATE_DIR", "")).strip()
    if direct:
        return pathlib.Path(os.path.expanduser(direct))
    if _instance.has_explicit_instance(env=environ):
        return pathlib.Path(os.path.expanduser(_instance.current_instance(env=environ).instance.state_dir))
    return pathlib.Path(LEDGER_BASE)


def mailbox_route(user, deliver_to=None, *, env=None):
    if _instance.has_explicit_instance(env=env):
        return _instance.current_instance(env=env).mailbox_route(user, deliver_to=deliver_to)
    if user not in ROUTES:
        raise ValueError('unknown mailbox route (configure DOKIMASIA_INSTANCE_CONFIG)')
    target = ROUTES[user]
    if deliver_to is not None and deliver_to != target:
        raise ValueError('delivery target conflicts with mailbox privacy boundary')
    return user, target


def setting(name: str, *, env=None, dotenv: str | None = None) -> str:
    """`name` from the process env, then the configured .env file — '' when nowhere."""
    environ = os.environ if env is None else env
    value = str(environ.get(name, "")).strip()
    if value:
        return value
    env_path = dotenv if dotenv is not None else (_instance.env_file_path(env=environ) or DOTENV)
    return _dotenv(env_path, name)


def matrix_on(*, env=None) -> bool:
    raw = setting(MATRIX_ENV, env=env).strip().lower()
    if raw in ("", "off", "0", "false", "no"):
        return False
    if raw in ("on", "1", "true", "yes"):
        return True
    raise ValueError(f"{MATRIX_ENV}={raw!r}: onbekende stand — gebruik 'on' of 'off'")


def ledger_mode(*, env=None, dotenv: str | None = None) -> str:
    """PostgreSQL ('pg') is the sole supported ledger backend.

    Unset or 'pg' resolves to 'pg'. 'sqlite' or any unknown value raises ValueError
    immediately so misconfigured deployments never fall back silently.
    """
    raw = setting(LEDGER_ENV, env=env, dotenv=dotenv).lower()
    if raw in ("", "pg"):
        return "pg"
    if raw == "sqlite":
        raise ValueError(
            f"{LEDGER_ENV}='sqlite': SQLite is bevroren en verwijderd — "
            "Dokimasia ondersteunt alleen PostgreSQL ('pg')."
        )
    raise ValueError(
        f"{LEDGER_ENV}={raw!r}: onbekende bron — gebruik 'pg' (alleen PostgreSQL wordt ondersteund)."
    )


def alerts_after(*, env=None, dotenv: str | None = None,
                 stamp: os.PathLike | str | None = None, now: float | None = None) -> float:
    """The delivery floor for the pg alert path: nothing created before it is ever delivered.

    Precedence:
    1. `DOKIMASIA_ALERTS_AFTER` (env, then configured .env) — epoch seconds, must be > 0;
       a zero/negative/garbage value raises instead of meaning "deliver everything".
    2. the persisted switch-over stamp: the first pg-mode moment without an explicit
       watermark is written once to the stamp file and stays the floor forever after.
    3. when no stamp exists: `now` — and it MUST persist. An unpersistable stamp raises
       loudly (the cron shows the failure): an unwritten "now" would drift forward on
       every run and silently drop every alert that arrived since the previous run.
    """
    raw = setting(WATERMARK_ENV, env=env, dotenv=dotenv)
    if raw:
        try:
            value = float(raw)
        except ValueError:
            raise ValueError(
                f"{WATERMARK_ENV}={raw!r}: geen epoch-tijdstip — verwacht seconden sinds "
                "1970, bijvoorbeeld `date +%s` op het moment van de omschakeling.") from None
        if value <= 0:
            raise ValueError(
                f"{WATERMARK_ENV}={raw!r}: een watermark van 0 of negatief betekent "
                "'lever alles', ook de test- en backfill-rijen — weiger hard.")
        return value

    if stamp is None:
        path = (state_dir(env=env) / "alerts-watermark") if _instance.has_explicit_instance(env=env) else WATERMARK_STAMP
    else:
        path = pathlib.Path(stamp)
    try:
        value = float(path.read_text(encoding="utf-8").strip())
        if value > 0:
            return value
    except (OSError, ValueError):
        pass                                   # absent or corrupt: (re)stamp below
    value = float(time.time() if now is None else now)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(f"{value:.0f}\n")
        os.chmod(path, 0o600)
    except OSError as exc:
        raise RuntimeError(
            f"de alert-watermark ({WATERMARK_ENV} is niet gezet) kan niet worden "
            "vastgelegd: een niet-geschreven 'nu' schuift bij elke run op en "
            "sluit stilletjes alles uit. Zet DOKIMASIA_ALERTS_AFTER expliciet.") from exc
    return value


def open_ledger(user: str, *, mode: str | None = None, base: str | None = None):
    """Open the PostgreSQL ledger scoped to ``user``'s mailbox.

    PostgreSQL is the sole supported runtime backend; a missing DSN or non-'pg'
    mode raises immediately.
    """
    mailbox, _ = mailbox_route(user)
    resolved_mode = ledger_mode() if mode is None else mode.strip().lower()
    if resolved_mode != "pg":
        raise ValueError(
            f"{LEDGER_ENV}={resolved_mode!r}: SQLite is bevroren en verwijderd — "
            "Dokimasia ondersteunt alleen PostgreSQL ('pg')."
        )
    dsn = resolve_dsn()
    if not dsn:
        raise RuntimeError(
            "PostgreSQL DSN ontbreekt (zet DOKIMASIA_DSN of PG*-variabelen) — "
            "Dokimasia ondersteunt alleen PostgreSQL."
        )
    from .store import Store as PgStore
    result = PgStore(dsn)
    result.mailbox = mailbox
    return result


def open_feedback_ledger(*, readonly: bool = False):
    """Typed human feedback: same source/DSN ladder, PG-only, no schema DDL.

    Unlike open_ledger this connection is deliberately migration-free, so a dry
    run really cannot mutate meta/caches/schema.
    """
    if ledger_mode() != "pg":
        raise RuntimeError("antwoordtoepasser vereist DOKIMASIA_LEDGER=pg; SQLite is bevroren")
    dsn = resolve_dsn()
    if not dsn:
        raise RuntimeError("DOKIMASIA_LEDGER=pg maar geen DSN; antwoord niet verwerkt")
    import psycopg2
    conn = psycopg2.connect(dsn)
    conn.set_session(readonly=readonly)
    return conn


def read_queue(after: float, *, for_portal=False) -> list[dict]:
    """Fase F4: the tier-3 queue read on Postgres — read-only and watermark-floored.

    The tier-3 dossier script owns no database connection of its own (that promise is
    pinned by test_tier3_dossier.py), so the pg-mode queue read lives HERE: one plain
    psycopg2 connection, read-only, escalations only, every queued row oldest-first
    (the answered-filtering and MAX_ITEMS slicing stay in the script, both modes).
    Rows created before the watermark are the acceptance-test/backfill shape and are
    filtered out here: they must never produce a dossier after the switch.
    """
    dsn = resolve_dsn()
    if not dsn:
        raise RuntimeError(
            "DOKIMASIA_LEDGER=pg but no PostgreSQL DSN is configured "
            "(set DOKIMASIA_DSN or PGHOST/PGUSER/PGDATABASE/PGPASSWORD).")
    import psycopg2
    import psycopg2.extras
    conn = psycopg2.connect(dsn)
    try:
        conn.autocommit = True
        conn.set_session(readonly=True)        # the daemon is the only writer of the queue
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            # Hydrate human-card NULLs from the exact mailbox/sender/incident, not
            # from a latest sender row in a sibling mailbox. No new card-role read grant.
            version_col = ', coalesce(d.source_version,0)+1 AS research_version' if for_portal else ''
            version_join = ("LEFT JOIN LATERAL (SELECT source_version,status,choice,deadline FROM decision "
                            "WHERE mailbox=e.mailbox AND kind='research' AND source_id=e.id::text "
                            "ORDER BY source_version DESC LIMIT 1) d ON TRUE " if for_portal else '')
            version_filter = ("AND e.tier3_verdict IS NULL AND d.source_version IS NULL "
                              "AND NOT legacy_research_answered(e.mailbox,e.id) " if for_portal else '')
            cur.execute("SELECT e.*, row_to_json(m) AS ledger_context" + version_col + " FROM escalations e "
                        "LEFT JOIN LATERAL (SELECT subject,from_domain,category,verdict,confidence,"
                        "reasons,decision_evidence FROM (SELECT subject,from_domain,category,verdict,confidence,"
                        "reasons,decision_evidence,count(*) OVER () AS matches FROM mail WHERE mailbox=e.mailbox "
                        "AND from_addr=e.from_addr AND message_id=e.message_id "
                        "AND status='classified' "
                        "AND e.message_id IS NOT NULL AND e.message_id<>'' "
                        "AND ((e.uidvalidity IS NULL AND e.uid IS NULL) OR "
                        "     (uidvalidity=e.uidvalidity AND uid=e.uid))) exact WHERE matches=1) m ON TRUE " + version_join +
                        "WHERE e.status='queued' AND e.created_at > %s " + version_filter + "ORDER BY e.id", (after,))
            rows = list(cur.fetchall())
            for row in rows:
                ctx = row.pop('ledger_context', None) or {}
                for dest, src in (('subject','subject'),('from_domain','from_domain'),
                                  ('category','category'),('model_verdict','verdict'),
                                  ('confidence','confidence'),('model_reasons','reasons')):
                    if row.get(dest) is None and ctx.get(src) is not None: row[dest] = ctx[src]
                if row.get('decision_evidence') in (None, '', '{}') and ctx.get('decision_evidence'):
                    row['decision_evidence'] = ctx['decision_evidence']
            return rows
    finally:
        conn.close()
