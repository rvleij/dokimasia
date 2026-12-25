"""Read-only mailbox supervision. No IMAP, schema DDL, rollback or alert-row writes.

Docker socket access is privileged despite the read-only bind. Bound probes run in
parallel; only completed `ok new=...` polls count. Durable transition outbox uses
stable Matrix transaction IDs and exact event readback before acknowledgement.
"""
from __future__ import annotations
import argparse
from concurrent.futures import ThreadPoolExecutor
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import quote

from . import instance as _instance
from .silence import evaluate

USERS = ('primary',)


def _active_users() -> tuple[str, ...]:
    if _instance.has_explicit_instance():
        return _instance.current_instance().mailbox_labels
    return tuple(USERS)


def _address_for(user: str) -> str:
    if _instance.has_explicit_instance():
        return _instance.current_instance().address_for(user)
    return user


def _operator_recipient() -> str:
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        ops = inst.operator_labels
        key = ops[0] if ops else inst.mailbox_labels[0]
        return inst.mailboxes[key].alert_recipient
    return 'primary'


STALE = 180
# Daemons inherit the Dockerfile's 60s healthcheck interval (no start_period);
# the 30s/3-retry checks in Compose belong to plumbing, not these daemons.
# Operator-approved 120s cap allows two daemon check intervals, but never the
# full retry budget to conceal a loop that fails to start. Bound from StartedAt,
# never from watchdog observations or container Created time.
STARTUP_LIMIT = 120
RAMPUP_LIMIT = 120
RAMPUP_POLL_S = 10
TRANSIENT_RECHECK_S = 10
STATE = Path(os.environ.get('DOKIMASIA_WATCHDOG_STATE', '/state/watchdog'))
POLL = re.compile(r'\bINFO dokimasia: ok new=\d+ last_uid=\d+ mode=\w+\s*$')
_SAFE_ERR_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]{0,40}\Z')


def rampup_limit() -> float:
    raw = os.environ.get('DOKIMASIA_WATCHDOG_RAMPUP_S', '').strip()
    if not raw:
        return float(RAMPUP_LIMIT)
    try:
        val = float(raw)
    except ValueError:
        return float(RAMPUP_LIMIT)
    return max(0.0, min(300.0, val))


CONTAINER_RE = re.compile(r'^dokimasia-[a-z0-9][a-z0-9_-]{0,63}\Z')


def command(args):
    argv = list(args)
    if (len(argv) == 3 and argv[:2] == ['docker', 'inspect']
            and isinstance(argv[2], str) and CONTAINER_RE.fullmatch(argv[2])):
        cmd = ['docker', 'inspect', argv[2]]
    elif (len(argv) == 6 and argv[:5] == ['docker', 'logs', '--timestamps', '--tail', '300']
          and isinstance(argv[5], str) and CONTAINER_RE.fullmatch(argv[5])):
        cmd = ['docker', 'logs', '--timestamps', '--tail', '300', argv[5]]
    else:
        raise ValueError('unsupported docker probe command')
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=10, shell=False)
    if p.returncode:
        raise RuntimeError('docker probe failed')
    return p.stdout + p.stderr


def successful_poll(logs):
    stamps = []
    for line in logs.splitlines():
        if not POLL.search(line):
            continue
        try:
            token = line.split()[0]
            if not token.endswith('Z'):
                continue
            stamps.append(dt.datetime.fromisoformat(token.replace('Z', '+00:00')).timestamp())
        except (ValueError, IndexError):
            continue
    return max(stamps) if stamps else None


def _probe_from_admin_snapshot(canonical: str, *, now: float | None = None, pub_dir: Path | None = None) -> dict:
    from . import admin_snapshots as _admin_snapshots

    ts = time.time() if now is None else float(now)
    snap, stale, stale_reason = _admin_snapshots.read_admin_snapshot(
        "admin-logs-summary.json",
        pub_dir=pub_dir,
        now=ts,
    )
    if stale or not isinstance(snap, dict):
        return {
            'ok': False,
            'reasons': ['admin_snapshot_stale'],
            'admin_snapshot_reason': stale_reason or 'admin_snapshot_stale',
            'poll_at': None,
        }
    row = (snap.get('mailboxes') or {}).get(canonical)
    if not isinstance(row, dict):
        return {'ok': False, 'reasons': ['probe_failed'], 'poll_at': None}
    if row.get('error_type'):
        return {'ok': False, 'reasons': ['probe_failed'], 'error_type': str(row['error_type']), 'poll_at': None}

    reasons = []
    running = bool(row.get('running'))
    if not running:
        reasons.append('container_stopped')
    health = str(row.get('health') or 'none')
    started_raw = str(row.get('started_at') or '')
    if not started_raw:
        return {'ok': False, 'reasons': ['probe_failed'], 'poll_at': None}
    started_at = dt.datetime.fromisoformat(started_raw.replace('Z', '+00:00'))
    if started_at.tzinfo is None:
        return {'ok': False, 'reasons': ['probe_failed'], 'poll_at': None}
    started = started_at.timestamp()
    age = ts - started
    if started <= 0 or age < 0:
        return {'ok': False, 'reasons': ['probe_failed'], 'poll_at': None}
    grace = bool(running and health in ('starting', 'healthy') and 0 <= age < STARTUP_LIMIT)
    if health == 'none':
        reasons.append('container_health_missing')
    elif health == 'starting':
        if not grace:
            reasons.append('container_start_timeout')
    elif health != 'healthy':
        reasons.append('container_not_healthy')
    poll = row.get('poll_at')
    if poll is not None:
        poll = float(poll)
    if poll is not None and poll > ts + 5:
        reasons.append('future_poll')
    elif poll is None or poll < started:
        if not grace:
            reasons.append('missing_successful_poll')
    elif ts - poll >= STALE and not grace:
        reasons.append('stale_successful_poll')
    return {
        'ok': not reasons,
        'reasons': reasons,
        'poll_at': poll,
        'container_id': str(row.get('container_id') or ''),
        'health': health,
        'startup_grace': grace,
        'startup_age_s': round(age, 3),
        'startup_limit_s': STARTUP_LIMIT,
    }


def probe(user, *, now=None, run=None, pub_dir=None):
    canonical = next((u for u in _active_users() if u == user), None)
    if canonical is None:
        raise ValueError('unknown mailbox')
    use_snapshot = (
        run is None
        and (
            pub_dir is not None
            or bool(os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip())
            or not Path('/var/run/docker.sock').exists()
        )
    )
    if use_snapshot:
        try:
            return _probe_from_admin_snapshot(canonical, now=now, pub_dir=pub_dir)
        except Exception as exc:
            return {'ok': False, 'reasons': ['probe_failed'], 'error_type': type(exc).__name__, 'poll_at': None}

    runner = command if run is None else run
    live_now = now is None
    try:
        container = 'dokimasia-' + canonical
        info = json.loads(runner(['docker', 'inspect', container]))[0]
        # Capture wall clock after docker inspect when live so a sibling starting
        # during inspect cannot look like a future StartedAt.
        now = time.time() if live_now else now
        state = info['State']
        reasons = []
        if not state['Running']:
            reasons.append('container_stopped')
        health = (state.get('Health') or {}).get('Status', 'none')
        started_at = dt.datetime.fromisoformat(state['StartedAt'].replace('Z', '+00:00'))
        if started_at.tzinfo is None:
            raise ValueError('start time must be timezone aware')
        started = started_at.timestamp()
        age = now-started
        if started <= 0 or age < 0:
            raise ValueError('untrusted start time')
        grace = bool(state['Running'] and health in ('starting', 'healthy') and 0 <= age < STARTUP_LIMIT)
        if health == 'none':
            reasons.append('container_health_missing')
        elif health == 'starting':
            if not grace:
                reasons.append('container_start_timeout')
        elif health != 'healthy':
            reasons.append('container_not_healthy')
        poll = successful_poll(runner(['docker', 'logs', '--timestamps', '--tail', '300', container]))
        # Previous container-instance logs must never prove a restarted loop is live.
        # Only missing/stale polls get grace; unhealthy, future polls, stopped
        # containers and independent ledger/state failures remain loud.
        if poll is not None and poll > now+5:
            reasons.append('future_poll')
        elif poll is None or poll < started:
            if not grace:
                reasons.append('missing_successful_poll')
        elif now-poll >= STALE and not grace:
            reasons.append('stale_successful_poll')
        return {'ok': not reasons, 'reasons': reasons, 'poll_at': poll,
                'container_id': info['Id'], 'health': health,
                'startup_grace': grace, 'startup_age_s': round(age, 3),
                'startup_limit_s': STARTUP_LIMIT}
    except Exception as exc:
        return {'ok': False, 'reasons': ['probe_failed'], 'error_type': type(exc).__name__, 'poll_at': None}


def startup_detail(row):
    """Keep bounded warmup visible without claiming a completed healthy poll."""
    if row.get('health') == 'starting' or row.get('startup_grace'):
        # Old watchdog snapshots may lack the new bounded-startup fields during
        # a rolling update; keep their existing red reasons, never raise HTTP 500.
        if not all(key in row for key in ('startup_age_s', 'startup_limit_s', 'startup_grace')):
            return 'starting (startup timing unavailable)'
        return (f"starting (health={row['health']}, age={row['startup_age_s']:.1f}s, "
                f"limit={row['startup_limit_s']}s, grace={row['startup_grace']})")
    return ''


def probe_all():
    users = _active_users()
    with ThreadPoolExecutor(max_workers=max(1, min(4, len(users)))) as pool:
        return dict(zip(users, pool.map(probe, users)))


def ledger_samples():
    import psycopg2
    from .baseline import resolve_role_dsn
    samples = {}
    with psycopg2.connect(resolve_role_dsn('monitor'), connect_timeout=10) as conn:
        conn.set_session(readonly=True)
        with conn.cursor() as cur:
            cur.execute('SET LOCAL statement_timeout=10000')
            cur.execute("SELECT to_regclass('dokimasia.monitor_health_summary') IS NOT NULL")
            has_summary_view = bool(cur.fetchone()[0])
            for user in _active_users():
                mailbox = _address_for(user)
                if has_summary_view:
                    cur.execute(
                        'SELECT last_uid, mail_count, latest_mail_seen '
                        'FROM dokimasia.monitor_health_summary WHERE mailbox=%s',
                        (mailbox,),
                    )
                    row = cur.fetchone()
                    if row is not None:
                        samples[mailbox] = {'cursor': row[0], 'mail_stamp': [int(row[1] or 0), row[2]]}
                    else:
                        samples[mailbox] = {'cursor': None, 'mail_stamp': [0, None]}
                else:
                    cur.execute('SELECT v FROM dokimasia.meta WHERE k=%s', ('last_uid:' + mailbox,))
                    row = cur.fetchone()
                    cur.execute('SELECT count(*),max(first_seen) FROM dokimasia.mail WHERE mailbox=%s', (mailbox,))
                    counts = cur.fetchone()
                    samples[mailbox] = {'cursor': row[0] if row else None, 'mail_stamp': list(counts)}
    return samples


def assess(probes, samples, previous, now, errors=()):
    users = _active_users()
    inputs = {_address_for(u): dict(samples.get(_address_for(u),
              {'cursor': None, 'mail_stamp': None}), poll_at=probes[u].get('poll_at')) for u in users}
    observation, failures = evaluate(inputs, [], previous, now=now)
    rows = {}
    for user in users:
        addr = _address_for(user)
        reasons = set(probes[user]['reasons']) | set(errors)
        # evaluate's long-silence reason also depends on an absent/stale poll.
        # Preserve its observations, not a fabricated poll timestamp; apply the
        # same bounded grace to this duplicate poll-derived failure only.
        reasons.update(f['reason'] for f in failures if f['mailbox'] == addr
                       and not (probes[user].get('startup_grace')
                                and f['reason'] == 'no_mail_and_cursor_stalled'))
        rows[user] = dict(probes[user], ok=not reasons, reasons=sorted(reasons))
    return observation, rows


def atomic(path, data):
    temp = path.with_suffix('.next')
    with temp.open('w') as out:
        os.chmod(temp, 0o600)
        json.dump(data, out, sort_keys=True)
        out.flush()
        os.fsync(out.fileno())
    temp.replace(path)


def read_state(path):
    if not path.exists():
        return {'version': 1, 'sequence': 0, 'observations': {}, 'mailboxes': {}, 'outbox': []}, []
    try:
        value = json.loads(path.read_text())
        assert value['version'] == 1
        assert isinstance(value['sequence'], int)
        assert isinstance(value['outbox'], list)
        assert isinstance(value['mailboxes'], dict)
        for row in value['observations'].values():
            for key in ('observed_at', 'mail_changed_at', 'cursor_changed_at'):
                assert isinstance(row[key], (float, int))
            assert 'cursor' in row and 'mail_stamp' in row
        return value, []
    except (ValueError, KeyError, TypeError, AssertionError):
        # Preserve corrupt evidence, don't restore mail or any other monitor's state.
        path.rename(path.with_name('corrupt-'+str(time.time_ns())+'.json'))
        return {'version': 1, 'sequence': time.time_ns(), 'observations': {},
                'mailboxes': {}, 'outbox': []}, ['state_corrupt']


def _format_watchdog_ts(now: float) -> str:
    tz = _instance.current_instance().tzinfo if _instance.has_explicit_instance() else dt.timezone.utc
    stamp = dt.datetime.fromtimestamp(float(now), tz)
    tz_name = stamp.tzname() or 'UTC'
    return f'{stamp:%Y-%m-%d %H:%M:%S} {tz_name}'


def _watchdog_detail(row: dict) -> str:
    from . import i18n
    reasons = row.get('reasons') or []
    if reasons:
        err = str(row.get('error_type') or '').strip()
        parts = []
        for reason in reasons:
            if reason == 'probe_failed' and err and _SAFE_ERR_RE.fullmatch(err):
                parts.append(f'probe_failed ({err})')
            else:
                parts.append(reason)
        return ', '.join(parts)
    return startup_detail(row) or i18n.t('watchdog.healthy_default')


def transitions(state, rows, now):
    ts = _format_watchdog_ts(now)
    for user in _active_users():
        old = state['mailboxes'].get(user)
        row = rows[user]
        if (old is None and row['ok']) or (old is not None and old['reasons'] == row['reasons']):
            continue
        state['sequence'] += 1
        from . import i18n
        label = i18n.t('watchdog.alert_recovery') if row['ok'] else i18n.t('watchdog.alert_red')
        detail = _watchdog_detail(row)
        text = i18n.t('watchdog.alert_line', label=label, ts=ts, address=_address_for(user), detail=detail)
        state['outbox'].append({'key': f"silence:{user}:{state['sequence']}:{int(now*1000000)}",
                                'text': text, 'mailbox': user, 'created_at': now})
    state['mailboxes'] = rows


def deliver(item):
    from . import notify
    # Infrastructure alarms belong strictly to the operator.
    recipient = _operator_recipient()
    return notify.get_notifier(recipient=recipient).send_verified(
        recipient, item['text'], txn_key=item['key'], operator_only=True
    )


def tick(directory=STATE, *, get_probes=probe_all, get_samples=ledger_samples, send=deliver,
         now=None, rampup=False, recheck_s=0):
    directory.mkdir(parents=True, exist_ok=True)
    with (directory/'lock').open('a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        path = directory/'state.json'
        state, errors = read_state(path)
        now_was_none = now is None
        now = time.time() if now_was_none else now
        probes = get_probes()
        try:
            samples = get_samples()
        except Exception:
            samples = {}
            errors.append('ledger_probe_failed')
        observation, rows = assess(probes, samples, state['observations'], now, errors)
        if rampup and not all(r['ok'] for r in rows.values()):
            # During post-restart ramp-up, keep observations fresh without emitting
            # premature RED/RECOVERY transitions while sibling daemons are still booting.
            state['rampup'] = True
            state.update(observations=observation, checked_at=now)
        else:
            if not rampup and recheck_s > 0:
                transient_probe = any(
                    'probe_failed' in rows[u]['reasons'] and (state['mailboxes'].get(u) or {}).get('ok', True)
                    for u in _active_users()
                )
                if transient_probe:
                    time.sleep(recheck_s)
                    now = time.time() if now_was_none else (now + recheck_s)
                    probes = get_probes()
                    observation, rows = assess(probes, samples, state['observations'], now, errors)
            state.pop('rampup', None)
            transitions(state, rows, now)
            state.update(observations=observation, checked_at=now)
        # Outbox is durable BEFORE network effects. Failed delivery never acknowledges.
        atomic(path, state)
        for item in list(state['outbox'])[:4]:
            try:
                receipt = send(item)
            except Exception as exc:
                state['delivery_error'] = type(exc).__name__
                break
            with (directory/'receipts.jsonl').open('a') as out:
                out.write(json.dumps(dict(item, **receipt), sort_keys=True)+'\n')
            state['outbox'].remove(item)
            state.pop('delivery_error', None)
            atomic(path, state)
        atomic(path, state)
        return state


def report(user, directory=STATE, *, now=None):
    now = time.time() if now is None else now
    try:
        state = json.loads((directory/'state.json').read_text())
        age = now-state['checked_at']
        if not 0 <= age < STALE:
            raise ValueError('watchdog stale')
        row = state['mailboxes'][user]
        return dict(row, watchdog_age_s=round(age, 1), pending_notifications=len(state['outbox']))
    except (OSError, ValueError, KeyError, TypeError):
        return {'ok': False, 'reasons': ['watchdog_missing_stale_or_corrupt']}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--healthcheck', action='store_true')
    args = parser.parse_args(argv)
    if args.healthcheck:
        return int(any(not (r := report(u))['ok'] or r.get('pending_notifications') for u in _active_users()))
    boot = time.monotonic()
    limit = rampup_limit()
    ramping = (not args.once) and limit > 0
    while True:
        sleep_s = 60
        try:
            if ramping:
                state = tick(rampup=True)
                still_ramping = bool(state.get('rampup'))
                print(json.dumps({'checked_at': state['checked_at'], 'mailboxes': state['mailboxes'],
                                  'pending_notifications': len(state['outbox']), 'rampup': still_ramping}), flush=True)
                if not still_ramping:
                    ramping = False
                elif time.monotonic() - boot >= limit:
                    ramping = False
                    sleep_s = RAMPUP_POLL_S
                else:
                    sleep_s = RAMPUP_POLL_S
            else:
                state = tick(rampup=False, recheck_s=0 if args.once else TRANSIENT_RECHECK_S)
                print(json.dumps({'checked_at': state['checked_at'], 'mailboxes': state['mailboxes'],
                                  'pending_notifications': len(state['outbox'])}), flush=True)
        except Exception as exc:
            print(json.dumps({'failure': type(exc).__name__}), flush=True)
            if args.once:
                return 1
        if args.once:
            return 0 if all(r['ok'] for r in state['mailboxes'].values()) and not state['outbox'] else 1
        time.sleep(sleep_s)


if __name__ == '__main__':
    raise SystemExit(main())
