"""Standalone healthcheck for the dokimasia store pieces (Fase 0 T0.4 + Fase F7).

Deliberately imports NEITHER dokimasia.store NOR dokimasia.main: the module must
stay standalone and cheap — no model calls, no long IMAP fetch, never a write to
the mail server. Every database statement is a read.

Checks, one line of stdout each (`ok ...` | `skip ...` | `FAIL <reason>`):

  1. db      — connect (DSN from DOKIMASIA_DSN, else the PG* env vars),
               `select 1`, the pgvector extension version and `max_connections`.
  2. baseline— the baseline tables' freshness (Fase F7). The line reports the
               newest msg.first_seen and the msg_copy count, but the FAIL
               decision uses the HARVEST CURSOR, not the message dates — see
               `check_baseline` below for which cursor that is and why.
  3. dry     — the dry-run daemon container (Fase F7): running, and its last log
               line younger than DOKIMASIA_DRY_MAX_LOG_AGE_S (default 600 s;
               dark mode logs one `ok new=... mode=dark` line per cycle, measured
               cadence ~600 s). Uncheckable from inside the container (no docker
               CLI): `--in-container` prints `skip` instead — the cron wrapper
               on the host runs the full check.
  4. imap    — when `DOKIMASIA_<USER>_KEY` is set: IMAPS LOGIN + STATUS INBOX
               (MESSAGES) + LOGOUT. Read-only by construction: never SELECT,
               never FETCH, nothing is marked or moved. No key → `skip`.

Exit code is non-zero when any check FAILED (a `skip` never fails). No secret
value is ever printed — check failures print the exception TYPE only.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import pathlib
import re
import subprocess
import sys
import tomllib

import psycopg2

from dokimasia.imap_client import DualStackIMAP4SSL

IMAP_PORT_DEFAULT = 993
CONNECT_TIMEOUT = 10

# Fase F7 knobs (env-tunable so tests and forced-failure proofs can aim them).
# Read inside the checks (call time), never at import: tests patch the env.
SCHEMA_DEFAULT = "dokimasia"
BASELINE_MAX_AGE_H_DEFAULT = 48
DRY_CONTAINER_DEFAULT = "dokimasia-primary"
DRY_LOG_MAX_AGE_S_DEFAULT = 600

_DOCKER_TS = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}(?::?\d{2})?))\s")
_APP_TS = re.compile(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,6})?)")


def _parse_line_ts(text: str) -> dt.datetime | None:
    """Timestamp of ONE log line, tolerant: a docker `--timestamps` RFC3339Nano
    prefix first, else the app-logging asctime (`2026-11-15 21:30:02,431`).
    Naive timestamps are read as UTC."""
    m = _DOCKER_TS.match(text)
    raw = m.group(1) if m else None
    if raw is None:
        m = _APP_TS.search(text)
        raw = m.group(1) if m else None
    if raw is None:
        return None
    raw = re.sub(r"([.,]\d{6})\d+", r"\1", raw)        # nanoseconds → microseconds
    raw = raw.replace(",", ".")
    if " " in raw and "T" not in raw:                  # app asctime: '2026-11-15 21:30:02'
        raw = raw.replace(" ", "T", 1)
    raw = raw.replace("Z", "+00:00")
    try:
        when = dt.datetime.fromisoformat(raw)
    except ValueError:
        return None
    return (when.replace(tzinfo=dt.timezone.utc) if when.tzinfo is None
            else when.astimezone(dt.timezone.utc))


def _resolve_db() -> psycopg2.extensions.connection:
    """The Fase-0 contract: DOKIMASIA_DSN when set, else the PG* env vars (the
    container's coordinate system — env_file — with the Fase-0 defaults)."""
    dsn = os.environ.get("DOKIMASIA_DSN", "")
    if dsn:
        return psycopg2.connect(dsn, connect_timeout=CONNECT_TIMEOUT)
    return psycopg2.connect(
        host=os.environ.get("PGHOST", "dokimasia-postgres"),
        port=int(os.environ.get("PGPORT", "5432")),
        dbname=os.environ.get("PGDATABASE", "dokimasia"),
        user=os.environ.get("PGUSER", "dokimasia"),
        password=os.environ.get("PGPASSWORD", ""),
        connect_timeout=CONNECT_TIMEOUT,
    )


def check_db(conn) -> tuple[bool, str]:
    """`ok db=<ver> vector=<ver> maxconn=<n>` — connect/`select 1` was done by the
    caller; this reads the version trio. Failure prints the exception type only."""
    try:
        pg_version = conn.get_parameter_status("server_version") or "unknown"
        with conn.cursor() as cur:
            cur.execute("select 1")
            cur.fetchone()
            cur.execute("select extversion from pg_extension where extname='vector'")
            row = cur.fetchone()
            cur.execute("show max_connections")
            mrow = cur.fetchone()
            maxconn = mrow[0] if mrow else "unknown"
    except Exception as exc:  # noqa: BLE001 - healthchecks report, they do not crash
        return False, f"FAIL db: {type(exc).__name__}"
    if not row or not row[0]:
        return False, "FAIL db: vector extension missing"
    return True, f"ok db={pg_version} vector={row[0]} maxconn={maxconn}"


def _qualified(name: str, schema: str) -> str:
    if not re.fullmatch(r"[a-z_][a-z0-9_]*", schema):
        raise ValueError(f"schema name {schema!r} is not a plain identifier")
    return f"{schema}.{name}"


def check_baseline(conn) -> tuple[bool, str]:
    """Baseline freshness (Fase F7).

    The line reports `newest_first_seen` (msg) and `copies` (msg_copy), but the
    FAIL decision is deliberately NOT `newest msg.first_seen older than 48 h`:
    first_seen is an arrival timestamp, so a quiet mailbox would fail the check
    while nothing at all is wrong. The decision uses the HARVEST CURSOR of the
    `cursor` table — `cursor.updated_at` — and here is why it beats the other
    candidate, the ledger's `meta.last_uid`:

    * `meta.last_uid` is a bare counter with no timestamp anywhere next to it:
      its age is not computable without joining it back to `mail.first_seen`,
      which reintroduces the very arrival-freshness a quiet mailbox defeats.
    * `cursor.updated_at` is a real timestamptz written UNCONDITIONALLY at the
      end of every harvest batch transaction (`write_batch` sets it to now(),
      `GREATEST` on last_uid), i.e. it is the harvester's own heartbeat:
      'a baseline pass completed against this folder at this time', regardless
      of whether anything arrived.
    """
    schema = os.environ.get("DOKIMASIA_SCHEMA", SCHEMA_DEFAULT)
    max_age_h = float(os.environ.get("DOKIMASIA_BASELINE_MAX_AGE_H",
                                     str(BASELINE_MAX_AGE_H_DEFAULT)))
    try:
        with conn.cursor() as cur:
            cur.execute(f"select max(updated_at) from {_qualified('cursor', schema)}")
            c_row = cur.fetchone()
            cursor_at = c_row[0] if c_row else None
            cur.execute(f"select to_char(max(first_seen), 'YYYY-MM-DD HH24:MI') "
                        f"from {_qualified('msg', schema)}")
            newest = cur.fetchone()[0]
            cur.execute(f"select count(*) from {_qualified('msg_copy', schema)}")
            copies = cur.fetchone()[0]
    except Exception as exc:  # noqa: BLE001
        return False, f"FAIL baseline: {type(exc).__name__}"
    if cursor_at is None:
        return False, f"FAIL baseline: no cursor rows in schema {schema}; harvest never ran"
    now = dt.datetime.now(dt.timezone.utc)
    when = cursor_at if cursor_at.tzinfo else cursor_at.replace(tzinfo=dt.timezone.utc)
    age_h = (now - when).total_seconds() / 3600.0
    if age_h > max_age_h:
        return False, (f"FAIL baseline: harvest cursor {when:%Y-%m-%d %H:%M}Z is "
                       f"{age_h:.1f}h old (max {max_age_h:.0f}h)")
    return True, (f"ok baseline newest_first_seen={newest} copies={copies} "
                  f"cursor_age={age_h:.1f}h")


_SAFE_ERR_TYPE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,40}\Z")


def _resolve_in_container_health_file() -> pathlib.Path | None:
    raw = os.environ.get("DOKIMASIA_DAEMON_HEALTH_FILE", "").strip()
    if raw:
        return pathlib.Path(raw)
    try:
        from . import instance as _instance
        if not _instance.has_explicit_instance():
            return None
        inst = _instance.current_instance()
        user = _active_user(inst)
        norm = (user or "").strip().lower()
        entry = inst.mailboxes.get(norm)
        label = norm
        if entry is None and "@" in norm:
            label = inst.label_for(norm)
            entry = inst.mailboxes.get(label)
        for mf in (inst.config_dir / ".ops-manifest.json", pathlib.Path("/config/.ops-manifest.json")):
            if mf.is_file():
                try:
                    mdata = json.loads(mf.read_text(encoding="utf-8"))
                    mb_info = (mdata.get("mailboxes") or {}).get(label) if isinstance(mdata, dict) else None
                    hp = str((mb_info or {}).get("health_path") or "").strip()
                    if hp:
                        return pathlib.Path(hp)
                except (OSError, ValueError):
                    pass
        candidates: list[pathlib.Path] = []
        if entry is not None and entry.config:
            candidates.append(inst.resolve_path(entry.config))
        if _SAFE_LABEL_RE.fullmatch(label):
            candidates.append(pathlib.Path(f"/config/{label}-pg.toml"))
            candidates.append((inst.config_dir / f"{label}-pg.toml").resolve())
        for path in candidates:
            if not path.is_file():
                continue
            try:
                with path.open("rb") as fh:
                    parsed = tomllib.load(fh)
            except (OSError, ValueError):
                continue
            if not isinstance(parsed, dict):
                continue
            db_cfg = parsed.get("db") if isinstance(parsed.get("db"), dict) else {}
            hp = str(db_cfg.get("health_path", "") or "").strip()
            if hp:
                return pathlib.Path(hp)
        if _SAFE_LABEL_RE.fullmatch(label):
            state_root = pathlib.Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state"))
            for cand in (state_root / f"{label}.db.health", state_root / f"{label}.health"):
                if cand.is_file():
                    return cand
    except Exception:
        return None
    return None


def _check_in_container_health_file() -> tuple[bool, str] | None:
    path = _resolve_in_container_health_file()
    if path is None or not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    try:
        consec = int(data.get("consecutive_errors") or 0)
    except (TypeError, ValueError):
        consec = 0
    if consec >= 3:
        raw_err = str(data.get("last_error") or "").strip()
        err = raw_err if _SAFE_ERR_TYPE_RE.fullmatch(raw_err) else "unknown"
        return False, f"FAIL dry daemon: consecutive_errors={consec} ({err})"
    return None


def check_dry_daemon() -> tuple[bool, str]:
    """Dry-run daemon liveness (Fase F7): container running + last log line young.

    Dark mode logs one `ok new=... mode=dark` line per cycle (~600 s measured
    cadence), so a wedged or dead daemon stops producing lines: age is the
    proof. Two sources: DOKIMASIA_DRY_LOG_FILE (a log-file path, for environments
    without the docker socket and for tests) or `docker logs --timestamps` of
    DOKIMASIA_DRY_CONTAINER. From inside a container neither docker source
    exists: `skip`, never a false failure (unless an in-container health file
    explicitly reports >= 3 consecutive cycle errors).
    """
    if os.environ.get("DOKIMASIA_HEALTH_IN_CONTAINER"):
        in_container_err = _check_in_container_health_file()
        if in_container_err is not None:
            return in_container_err
        return True, "skip dry daemon: not observable from inside the container"
    if not os.environ.get("DOKIMASIA_DRY_LOG_FILE") and not os.environ.get("DOKIMASIA_DRY_CONTAINER"):
        from .watchdog import probe_all, startup_detail
        rows = probe_all()
        failed = [u+':'+','.join(r['reasons']) for u, r in rows.items() if not r['ok']]
        starting = [u+':'+startup_detail(r) for u, r in rows.items() if startup_detail(r)]
        return (not failed, 'FAIL daemon: '+' | '.join(failed) if failed
                else 'ok daemon: '+' | '.join(starting) if starting
                else 'ok daemon: all four successful polls fresh and containers healthy')
    container = os.environ.get("DOKIMASIA_DRY_CONTAINER", DRY_CONTAINER_DEFAULT)
    log_file = os.environ.get("DOKIMASIA_DRY_LOG_FILE", "")
    log_max_age_s = float(os.environ.get("DOKIMASIA_DRY_MAX_LOG_AGE_S",
                                         str(DRY_LOG_MAX_AGE_S_DEFAULT)))
    lines: list[str]
    if log_file:
        try:
            with open(log_file, "r", encoding="utf-8", errors="replace") as fh:
                lines = [ln for ln in fh.read().splitlines() if ln.strip()]
        except OSError:
            return False, f"FAIL dry daemon: log file not readable: {log_file}"
    else:
        try:
            inspect = subprocess.run(
                ["docker", "inspect", "-f", "{{.State.Running}}", container],
                capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"FAIL dry daemon: docker unavailable: {type(exc).__name__}"
        if inspect.returncode != 0 or inspect.stdout.strip() != "true":
            return False, f"FAIL dry daemon: container {container} not running"
        try:
            logs = subprocess.run(
                ["docker", "logs", "--timestamps", "--tail", "100", container],
                capture_output=True, text=True, timeout=15)
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"FAIL dry daemon: docker logs unavailable: {type(exc).__name__}"
        text = (logs.stdout + logs.stderr).strip()
        if not text:
            return False, f"FAIL dry daemon: container {container} has no log lines"
        lines = text.splitlines()
    when = _parse_line_ts(lines[-1]) if lines else None
    if when is None:
        snippet = lines[-1][:60] if lines else ""
        return False, f"FAIL dry daemon: last log line has no parseable timestamp: {snippet!r}"
    age_s = (dt.datetime.now(dt.timezone.utc) - when).total_seconds()
    if age_s > log_max_age_s:
        return False, (f"FAIL dry daemon: last log line is {age_s / 60:.1f}m old "
                       f"(max {log_max_age_s / 60:.0f}m)")
    return True, f"ok dry daemon last_log={age_s:.0f}s"


_SAFE_LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")


def _active_user(inst) -> str:
    default_user = (inst.operator_labels[0] if inst and inst.operator_labels
                    else (inst.mailbox_labels[0] if inst else "primary"))
    return os.environ.get("DOKIMASIA_USER", default_user)


def _imap_credentials(inst=None) -> tuple[str, str, str | None]:
    """Return (login_user, env_var_name, key-or-None)."""
    if inst is None:
        from . import instance as _instance
        inst = _instance.current_instance() if _instance.has_explicit_instance() else None
    user = _active_user(inst)
    env_var = f"DOKIMASIA_{user.upper()}_KEY"
    if inst is not None:
        try:
            default_login = inst.address_for(user)
        except KeyError:
            default_login = user
    else:
        default_login = user if "@" in user else ""
    login = os.environ.get("DOKIMASIA_IMAP_USER", default_login)
    return login, env_var, os.environ.get(env_var)


def _read_mailbox_imap_toml(user: str, inst) -> tuple[str, int | None]:
    """Read [imap].host and [imap].port from the active mailbox's TOML via stdlib tomllib."""
    norm = (user or "").strip().lower()
    entry = None
    label = norm
    if norm in inst.mailboxes:
        entry = inst.mailboxes[norm]
        label = norm
    elif "@" in norm:
        try:
            label = inst.label_for(norm)
            entry = inst.mailboxes[label]
        except KeyError:
            label = norm.split("@", 1)[0]

    candidates: list[pathlib.Path] = []
    if entry is not None and entry.config:
        candidates.append(inst.resolve_path(entry.config))
    if _SAFE_LABEL_RE.fullmatch(label):
        candidates.append(pathlib.Path(f"/config/{label}-pg.toml"))
        candidates.append((inst.config_dir / f"{label}-pg.toml").resolve())

    seen: set[str] = set()
    for path in candidates:
        key = str(path)
        if key in seen:
            continue
        seen.add(key)
        if not path.is_file():
            continue
        try:
            with path.open("rb") as fh:
                raw = tomllib.load(fh)
        except (OSError, ValueError):
            continue
        imap_cfg = raw.get("imap")
        if not isinstance(imap_cfg, dict):
            continue
        host = str(imap_cfg.get("host", "") or "").strip()
        port: int | None = None
        raw_port = imap_cfg.get("port")
        if raw_port is not None and not isinstance(raw_port, bool):
            try:
                parsed = int(raw_port)
            except (TypeError, ValueError):
                parsed = 0
            if 1 <= parsed <= 65535:
                port = parsed
        if host:
            return host, port
    return "", None


def _resolve_imap_endpoint(user: str, inst) -> tuple[str, int]:
    """Resolve (host, port) at check time: explicit env vars -> mailbox TOML -> ('', default)."""
    env_host = os.environ.get("DOKIMASIA_IMAP_HOST", "").strip()
    env_port_raw = os.environ.get("DOKIMASIA_IMAP_PORT", "").strip()
    env_port: int | None = None
    if env_port_raw:
        parsed = int(env_port_raw)
        if not (1 <= parsed <= 65535):
            raise ValueError("DOKIMASIA_IMAP_PORT out of range")
        env_port = parsed
    if env_host:
        return env_host, (env_port if env_port is not None else IMAP_PORT_DEFAULT)
    if inst is not None:
        toml_host, toml_port = _read_mailbox_imap_toml(user, inst)
        if toml_host:
            port = (env_port if env_port is not None
                    else (toml_port if toml_port is not None else IMAP_PORT_DEFAULT))
            return toml_host, port
    return "", (env_port if env_port is not None else IMAP_PORT_DEFAULT)


def check_imap() -> tuple[bool, str]:
    """ok/skip -> (True, ...), fail -> (False, ...). STATUS-only, never SELECT/FETCH."""
    from . import instance as _instance
    inst = _instance.current_instance() if _instance.has_explicit_instance() else None
    login, _env_var, key = _imap_credentials(inst=inst)
    if not key:
        return True, "skip imap: no key in environment"
    try:
        host, port = _resolve_imap_endpoint(_active_user(inst), inst)
    except ValueError:
        return False, "FAIL imap: invalid IMAP port configuration"
    if not host:
        return (False,
                "FAIL imap: IMAP host not configured "
                "(set DOKIMASIA_IMAP_HOST or [imap].host in mailbox config)")
    try:
        imap = DualStackIMAP4SSL(host, port, timeout=CONNECT_TIMEOUT)
        try:
            imap.login(login, key)
            typ, _data = imap.status("INBOX", "(MESSAGES)")
            failed = typ != "OK"
        finally:
            try:
                imap.logout()
            except Exception:  # noqa: BLE001 - logout failure is cosmetic here
                pass
    except Exception:  # noqa: BLE001
        failed = True
    return (not failed, "ok imap status" if not failed
            else f"FAIL imap: {host}:{port} status failed")


def _ts_epoch(text: str) -> float | None:
    """Epoch seconds from a docker/docker-git timestamp, tolerant of fractions and Z."""
    raw = (text or "").strip()
    if not raw:
        return None
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        return dt.datetime.fromisoformat(raw).timestamp()
    except ValueError:
        # docker sometimes emits more than 6 fractional digits
        m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(.*)$", raw)
        if not m:
            raise
        frac = (m.group(2) or "")[:7]
        return dt.datetime.fromisoformat(m.group(1) + frac + m.group(3)).timestamp()


def _default_dry_container() -> str:
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        label = inst.operator_labels[0] if inst.operator_labels else inst.mailbox_labels[0]
        return f"dokimasia-{label}"
    return DRY_CONTAINER_DEFAULT


def check_image_freshness(repo: str | None = None,
                          container: str = "") -> tuple[bool, str]:
    """Is the running image older than the code in git?

    The failure this catches (2026-11-16): `deploy/compose.yaml` has no `build:` key, so
    `docker compose build` exits 0 with "No services to build" and the container keeps running
    an image from hours earlier — healthy, and therefore invisible. A deploy that changed code
    but not the image is indistinguishable from a deploy that worked.

    Host-only: needs docker and the git checkout. Skipped inside the container.
    """
    if repo is None:
        repo = os.environ.get("DOKIMASIA_HEALTH_SOURCE_ROOT", str(pathlib.Path(__file__).resolve().parents[1]))
    if os.environ.get("DOKIMASIA_HEALTH_IN_CONTAINER"):
        return True, "skip image freshness (in-container)"
    container = container or os.environ.get("DOKIMASIA_DRY_CONTAINER", _default_dry_container())
    margin_s = float(os.environ.get("DOKIMASIA_IMAGE_MARGIN_S", "300"))
    try:
        created = subprocess.run(
            ["docker", "inspect", "-f", "{{.Created}}", container],
            capture_output=True, text=True, timeout=15, check=True).stdout.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        return False, f"FAIL image: docker unavailable: {type(exc).__name__}"
    # De image bevat de BESTANDEN, niet de commits: vergelijk met de nieuwste mtime van wat er
    # in de image zit. Een commit ná de build met alleen testwijzigingen is geen veroudering —
    # de commit-tijd gebruikte ik eerst en dat gaf vier valse meldingen.
    newest = 0.0
    worst = ""
    repo = os.environ.get("DOKIMASIA_HEALTH_SOURCE_ROOT", repo)
    for pattern in ("dokimasia/*.py", "deploy/Dockerfile"):
        for path in pathlib.Path(repo).glob(pattern):
            mtime = path.stat().st_mtime
            if mtime > newest:
                newest, worst = mtime, path.name
    if not newest:
        return False, "FAIL image: geen bronbestanden gevonden om mee te vergelijken"
    try:
        image_ts = _ts_epoch(created)
    except ValueError:
        return False, "FAIL image: unparseable timestamp"
    if image_ts is None:
        return False, "FAIL image: no timestamp"
    head_ts = newest
    if image_ts + margin_s < head_ts:
        behind = int((head_ts - image_ts) / 60)
        return False, (f"FAIL image: {container} is {behind} min older than {worst} "
                       f"(build it: docker build -f deploy/Dockerfile -t dokimasia:dev .)")
    return True, f"ok image {container} is newer than {worst}"


def _use_admin_pub() -> bool:
    if os.environ.get("DOKIMASIA_ADMIN_PUB_DIR", "").strip():
        return True
    return not pathlib.Path("/var/run/docker.sock").exists() and pathlib.Path("/admin-pub").is_dir()


def _format_integrity_result(result: dict) -> tuple[bool, str]:
    from .integrity import exit_code

    details = []
    for unit, row in result["units"].items():
        for component, evidence in row.get("components", {}).items():
            codes = ",".join(r["code"] for r in evidence["reasons"])
            details.append(unit + "/" + component + "=" + evidence["state"] + ":" + codes)
        if not row.get("components"):
            details.append(unit + "=" + row["state"] + ":" + ",".join(r["code"] for r in row.get("reasons", [])))
    passed = not exit_code(result["verdict"])
    return passed, ("ok" if passed else "FAIL") + " integrity: " + result["verdict"] + " | " + " | ".join(details)


def check_deployment_integrity() -> tuple[bool, str]:
    if os.environ.get('DOKIMASIA_INTEGRITY_MODE', 'component') == 'legacy':
        return check_image_freshness()
    if os.environ.get('DOKIMASIA_HEALTH_IN_CONTAINER'):
        return True, 'skip deployment integrity (in-container)'
    from .integrity import VERSION, check, atomic_json, read_admin_report, report_path
    import time as _time
    try:
        if _use_admin_pub():
            report, stale, reason = read_admin_report()
            observed = _time.time()
            if stale:
                unproven = {
                    'version': VERSION,
                    'generated_at': observed,
                    'observed_at': observed,
                    'verdict': 'unproven',
                    'units': {
                        'admin': {
                            'container': 'dokimasia-admin',
                            'state': 'unproven',
                            'components': {},
                            'reasons': [{'code': reason or 'admin_snapshot_stale'}],
                        }
                    },
                }
                atomic_json(report_path(), unproven)
                return False, f"FAIL integrity: unproven {reason or 'admin_snapshot_stale'}"
            persisted = dict(report)
            persisted.pop('stale', None)
            persisted['observed_at'] = observed
            atomic_json(report_path(), persisted)
            return _format_integrity_result(persisted)
        result = check()
        atomic_json(report_path(), result)
        return _format_integrity_result(result)
    except Exception as exc:
        return False, 'FAIL integrity: unproven '+type(exc).__name__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--in-container", action="store_true",
                        help="runs as the image HEALTHCHECK: skip checks that need "
                             "the host (docker) — never a false failure from inside")
    args = parser.parse_args(argv)
    if args.in_container:
        os.environ["DOKIMASIA_HEALTH_IN_CONTAINER"] = "1"

    db_conn = None
    states: list[tuple[bool, str]]
    try:
        try:
            db_conn = _resolve_db()
        except Exception as exc:  # noqa: BLE001
            line = f"FAIL db: {type(exc).__name__}"
            states = [(False, line),
                      (False, "FAIL baseline: not checked (db unreachable)"),
                      check_dry_daemon(),
                      check_deployment_integrity(),
                      check_imap()]
        else:
            states = [check_db(db_conn), check_baseline(conn=db_conn),
                      check_dry_daemon(), check_deployment_integrity(), check_imap()]
    finally:
        if db_conn is not None:
            try:
                db_conn.close()
            except Exception:  # noqa: BLE001
                pass

    ok = True
    for passed, line in states:
        print(line)
        if not passed:
            ok = False
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
