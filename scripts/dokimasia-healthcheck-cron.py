#!/usr/bin/env python3
"""Fase F7: hermes-cron wrapper around dokimasia.healthcheck — the watchdog lane.

Runs `python -m dokimasia.healthcheck` (the same module the image HEALTHCHECK
uses, from the repo tree) and delivers the result:

* green  → exit 0, prints NOTHING (the no-agent cron's silence is success);
* red    → prints the healthcheck's FAIL lines (exit != 0) and writes ONE alert
  row with kind='health' into `dokimasia.alerts` (PostgreSQL), delivered by the
  common notice outbox.

The DSN is resolved like every other cron child (lesson 24a: the child gets no
DOKIMASIA_DSN): DOKIMASIA_DSN when set, else the PG* keys of
configured secrets env file re-pointed at the host loopback mapping
127.0.0.1:5433 (lesson 24b: the file holds the COMPOSE coordinates
dokimasia-postgres:5432, which do not resolve from the host). Secret values are
never printed.
"""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import time

# The scheduler launches this script by absolute path. Python otherwise puts
# only scripts/ (not /app) on sys.path; resolve our own baked package, never a
# separately mounted reference-only source tree.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

REPO = os.environ.get("DOKIMASIA_APP_ROOT", str(pathlib.Path(__file__).resolve().parents[1]))
SECRETS = pathlib.Path(os.environ.get("DOKIMASIA_SECRETS_FILE", ".env"))
HEALTHCHECK_TIMEOUT_S = 120
_PG_KEYS = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD")


def _dsn_from_secrets_file(path: pathlib.Path) -> str | None:
    from urllib.parse import quote  # noqa: PLC0415
    from dokimasia.baseline import _host_side  # noqa: PLC0415
    if not path.is_file():
        return None
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    vals: dict[str, str] = {}
    for line in lines:
        m = re.match(r"\s*(PG[A-Z_]+)\s*=\s*(.*?)\s*$", line)
        if m and m.group(1) in _PG_KEYS:
            vals[m.group(1)] = m.group(2).strip("\"'")
    if not all(k in vals and vals[k] for k in _PG_KEYS):
        return None
    # compose coordinates -> host loopback mapping (lesson 24b): 5433 on 127.0.0.1
    host, port = _host_side(vals["PGHOST"], vals["PGPORT"])
    return (f"postgresql://{quote(vals['PGUSER'], safe='')}:"
            f"{quote(vals['PGPASSWORD'], safe='')}"
            f"@{host}:{port}/{quote(vals['PGDATABASE'], safe='')}")


def resolve_dsn() -> str:
    env = os.environ.get("DOKIMASIA_DSN", "").strip()
    if env:
        return env

    checked: list[str] = []
    explicit_secrets = os.environ.get("DOKIMASIA_SECRETS_FILE", "").strip()
    if explicit_secrets:
        p = pathlib.Path(explicit_secrets).expanduser()
        checked.append(str(p))
        dsn = _dsn_from_secrets_file(p)
        if dsn:
            return dsn

    try:
        from dokimasia import instance as _instance  # noqa: PLC0415
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            raw_sec = _instance.secrets_file_path(inst=inst)
            if raw_sec:
                p = inst.resolve_path(raw_sec)
                checked.append(str(p))
                dsn = _dsn_from_secrets_file(p)
                if dsn:
                    return dsn
    except Exception:
        pass

    try:
        from dokimasia.baseline import resolve_dsn as _baseline_resolve_dsn  # noqa: PLC0415
        dsn = _baseline_resolve_dsn()
        if dsn:
            return dsn
    except Exception:
        pass

    fallback = pathlib.Path(SECRETS).expanduser()
    checked.append(str(fallback))
    dsn = _dsn_from_secrets_file(fallback)
    if dsn:
        return dsn

    raise RuntimeError(
        "no DSN: set DOKIMASIA_DSN, DOKIMASIA_SECRETS_FILE, or instance.secrets_file "
        f"(checked: {', '.join(dict.fromkeys(checked))})"
    )


HOST_ALERT_MAILBOX = os.environ.get("DOKIMASIA_HOST_ALERT_MAILBOX", "")


def _host_alert_mailbox() -> str:
    try:
        from dokimasia import instance as _instance  # noqa: PLC0415
        if _instance.has_explicit_instance():
            inst = _instance.current_instance()
            ops = inst.operator_labels
            return inst.address_for(ops[0] if ops else inst.mailbox_labels[0])
    except Exception:
        pass
    return HOST_ALERT_MAILBOX


def pg_alert(dsn: str, text: str) -> None:
    import psycopg2  # noqa: PLC0415  (only needed when something failed)
    conn = psycopg2.connect(dsn, connect_timeout=10)
    try:
        with conn.cursor() as cur:
            # Host-level alert: must carry an operator mailbox label so notices can route it.
            cur.execute("INSERT INTO dokimasia.alerts(created_at, kind, text, mailbox) "
                        "VALUES (extract(epoch from now()), 'health', %s, %s)",
                        (text, _host_alert_mailbox()))
        conn.commit()
    finally:
        conn.close()


def deliver(path, report, fail_lines, sinks, now=None):
    """Independent integrity + other-health transitions, durable per-sink acks.

    A crash after a DB commit but before the acknowledgement can duplicate one
    row: the existing sinks have no idempotency key/transaction shared with disk.
    Never mark a failed sink delivered or repeat an already acknowledged sink.
    """
    import fcntl
    import json
    import math
    from dokimasia.integrity import atomic_json, manifest_sha, STATES
    now = time.time() if now is None else now
    path = pathlib.Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix('.lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        from dokimasia.integrity import read_json
        try:
            state = read_json(path)
        except FileNotFoundError:
            state = {'version': 1, 'events': {}}
        except (OSError, ValueError) as exc:
            raise ValueError('invalid health alert state') from exc
        if not isinstance(state, dict) or set(state) != {'version', 'events'} or type(state['version']) is not int or state['version'] != 1 or not isinstance(state['events'], dict):
            raise ValueError('invalid health alert state')
        for key, value in state['events'].items():
            if not isinstance(value, dict) or set(value) != {'signature', 'sinks'} or not isinstance(value['signature'], str) or not isinstance(value['sinks'], dict):
                raise ValueError('invalid health event')
            for sink, stamp in value['sinks'].items():
                if sink not in ('pg', 'sqlite') or type(stamp) not in (int, float) or not math.isfinite(stamp) or stamp > now:
                    raise ValueError('invalid sink acknowledgement')
        problems = []
        operator_reasons = {}
        if not isinstance(report, dict) or report.get('verdict') not in STATES or not isinstance(report.get('units'), dict):
            raise ValueError('invalid integrity report')
        for unit, row in sorted(report['units'].items()):
            if row.get('state') not in STATES: raise ValueError('invalid integrity unit')
            if row['state'] in ('ok', 'warning'): continue
            components = row.get('components', {})
            codes = sorted((c, v['state'], tuple(sorted(r['code'] for r in v['reasons']))) for c, v in components.items() if v['state'] not in ('ok', 'warning'))
            if not codes: codes = [('', row['state'], tuple(sorted(r['code'] for r in row.get('reasons', []))))]
            problems.append((unit, row['state'], row.get('image_id'), row.get('declared_image_id'), codes))
            for c, v in components.items():
                if v.get('operator_reason'): operator_reasons[unit+'/'+c] = v['operator_reason']
        wanted = {}
        if problems:
            degraded_only = all(p[1] == 'degraded' for p in problems)
            reminder = int(os.environ.get('DOKIMASIA_INTEGRITY_REMINDER_S' if degraded_only else 'DOKIMASIA_INTEGRITY_DRIFT_REMINDER_S', '86400' if degraded_only else '21600'))
            if reminder <= 0: raise ValueError('invalid integrity reminder')
            wanted['integrity'] = (manifest_sha(problems), reminder, '[dokimasia health] integrity '+json.dumps({'problems':problems, 'operator_reasons':operator_reasons}, sort_keys=True))
        # Separate event per FAIL channel: a new DB failure must not disappear
        # behind a stable rollback or reset successful integrity sink acks.
        for line in sorted(set(fail_lines)):
            if line.startswith('FAIL integrity:'): continue
            channel = line.split(':', 1)[0]
            key = 'health:'+channel
            wanted[key] = (manifest_sha(line), 21600, '[dokimasia health] '+line)
        state['events'] = {k: v for k, v in state['events'].items() if k in wanted}
        errors = []
        for key, (signature, reminder, text) in wanted.items():
            old = state['events'].get(key)
            event = old if old and old['signature'] == signature else {'signature': signature, 'sinks': {}}
            state['events'][key] = event
            for name, fn in sinks.items():
                stamp = event['sinks'].get(name)
                if stamp is not None and now-stamp < reminder: continue
                try:
                    fn(text)
                except Exception as exc:
                    errors.append(name+':'+type(exc).__name__)
                    continue
                event['sinks'][name] = now
                atomic_json(path, state)
        # Recovery persists but does not create an alert. Failed sink acks are
        # absent; their event remains pending for the next invocation.
        atomic_json(path, state)
        return errors


def _deployment_locked() -> bool:
    import fcntl  # noqa: PLC0415
    run_dir = pathlib.Path(
        os.environ.get(
            "DOKIMASIA_WATCH_RUN",
            str(pathlib.Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state")) / "deploy"),
        )
    )
    try:
        with (run_dir / "watch.lock").open("r") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def main() -> int:
    from dokimasia.integrity import read_report, report_path
    try:
        dsn = resolve_dsn()
        env = dict(os.environ, DOKIMASIA_DSN=dsn)
        started = time.time()
        run = subprocess.run([sys.executable, '-m', 'dokimasia.healthcheck'],
                             cwd=REPO, env=env, capture_output=True, text=True,
                             timeout=HEALTHCHECK_TIMEOUT_S)
        out = (run.stdout + run.stderr).strip()
        lines = [ln for ln in out.splitlines() if ln.startswith('FAIL')]
        if run.returncode and not lines: lines = ['FAIL healthcheck: '+out[:200]]
        if lines and _deployment_locked():
            non_daemon = [ln for ln in lines if not ln.startswith('FAIL daemon:')]
            if not non_daemon:
                print('[dokimasia health] deferred: deployment lock active')
                return 1
            lines = non_daemon
        if os.environ.get('DOKIMASIA_INTEGRITY_MODE', 'component') == 'legacy':
            report = {'verdict': 'ok', 'units': {}}
        elif any(ln.startswith('FAIL integrity:') for ln in lines):
            import math  # noqa: PLC0415
            report = read_report(report_path())
            gen_raw = report.get('generated_at', 0)
            obs_raw = report.get('observed_at', 0)
            gen_ts = float(gen_raw) if isinstance(gen_raw, (int, float)) and not isinstance(gen_raw, bool) and math.isfinite(gen_raw) else 0.0
            obs_ts = float(obs_raw) if isinstance(obs_raw, (int, float)) and not isinstance(obs_raw, bool) and math.isfinite(obs_raw) else 0.0
            fresh_ts = max(gen_ts, obs_ts)
            if report['stale'] or fresh_ts < started or report['verdict'] in ('ok', 'warning'):
                # Do not dedupe against an obsolete rollback report.
                report = {'verdict':'unproven', 'units':{'report':{'state':'unproven', 'reasons':[{'code':'report-missing-or-corrupt'}]}}}
        else:
            report = {'verdict': 'ok', 'units': {}}
        errors = deliver(pathlib.Path(os.environ.get('DOKIMASIA_OPS_STATE', '/state'))/'health-alerts.json', report, lines,
                         {'pg': lambda text: pg_alert(dsn, text)})
        if run.returncode: print('[dokimasia health] '+' | '.join(lines))
        if errors: print('health sink retry pending: '+'; '.join(errors))
        return int(bool(run.returncode or errors))
    except Exception as exc:
        print('[dokimasia health] FAIL wrapper: '+type(exc).__name__)
        return 1


if __name__ == "__main__":
    sys.exit(main())
