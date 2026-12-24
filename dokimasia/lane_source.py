"""Delivery lanes' PostgreSQL ledger source and alert watermark.

The scheduled delivery lanes read the PostgreSQL ledger through this module:

* `DOKIMASIA_LEDGER` must be `pg` (or unset, which defaults to `pg`). `sqlite` or any
  unknown value raises `ValueError` immediately — SQLite runtime support has been removed.
* `DOKIMASIA_ALERTS_AFTER` (epoch seconds): the delivery floor so pre-cutover or
  synthetic rows are never delivered. An explicit value wins; unset persists `now` once
  to the watermark stamp file so it never drifts forward between runs.
"""
from __future__ import annotations

import math
import os
import pathlib
import tempfile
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


def _ops_watermark(directory: pathlib.Path, legacy: pathlib.Path, now: float | None) -> float:
    """Import the old read-only stamp once. Never move a damaged cutoff forward."""
    path = directory / "alerts-watermark"

    def read(source: pathlib.Path) -> float:
        value = float(source.read_text(encoding="ascii").strip())
        if not math.isfinite(value) or value <= 0:
            raise ValueError("invalid cutoff")
        return value

    try:
        try:
            return read(path)
        except FileNotFoundError:
            pass
        try:
            value = read(legacy)
        except FileNotFoundError:
            value = time.time() if now is None else now
        directory.mkdir(parents=True, exist_ok=True)
        # Publish only a complete 0600 file. A concurrent first reader may win.
        with tempfile.NamedTemporaryFile(dir=directory, mode="w", encoding="ascii") as tmp:
            tmp.write(f"{value}\n")
            tmp.flush()
            os.fsync(tmp.fileno())
            try:
                os.link(tmp.name, path)
            except FileExistsError:
                pass
        return read(path)
    except (OSError, ValueError) as exc:
        raise RuntimeError("Cannot load or persist alert cutoff. Check Ops state and the legacy "
                           "watermark or set DOKIMASIA_ALERTS_AFTER explicitly.") from exc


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
        if not math.isfinite(value) or value <= 0:
            raise ValueError(
                f"{WATERMARK_ENV}={raw!r}: een watermark van 0 of negatief betekent "
                "'lever alles', ook de test- en backfill-rijen — weiger hard.")
        return value

    if stamp is None:
        ops_root = (os.environ if env is None else env).get("DOKIMASIA_OPS_STATE", "").strip()
        if ops_root:
            return _ops_watermark(pathlib.Path(ops_root), state_dir(env=env) / "alerts-watermark", now)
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
