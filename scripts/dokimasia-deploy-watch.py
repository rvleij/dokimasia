#!/usr/bin/env python3
"""Production deploy supervisor. State/evidence are task owned; no message repair.

Rollback scope is decided by alert ownership: only a failure attributable to a
currently active mailbox may rewrite that mailbox's config. Historical alert ids
listed in the run's ``historical_human_resolved`` setting are never read as
tripwire input and their rows are never altered (no stamp, no delete, no move).
Rollback only changes the affected daemon's config/image; it never restores or
removes mail.
"""
from __future__ import annotations
import argparse
import secrets
import collections
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from urllib.parse import quote
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia.silence import evaluate
from dokimasia import deployed as deployment

ROOT = Path(os.environ.get('DOKIMASIA_WATCH_ROOT', str(Path(__file__).resolve().parents[1])))
RUN = Path(os.environ.get('DOKIMASIA_WATCH_RUN', str(Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state')) / 'deploy'))).resolve()
CONFIG = Path(os.environ.get('DOKIMASIA_CONFIG_DIR', '/config'))
USERS = ('primary',)
MAIL_LOSS = {'copy_move_mismatch', 'invalid_move_target', 'duplicate_uid_move',
             'moved_message_missing_in_review'}


def _active_users() -> tuple[str, ...]:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        return _instance.current_instance().mailbox_labels
    return tuple(USERS)


def _mailbox_for(user: str) -> str:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        return _instance.current_instance().address_for(user)
    return user


def _user_for_mailbox(mailbox: str) -> str:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        try:
            return _instance.current_instance().label_for(mailbox)
        except KeyError:
            return ''
    return mailbox.split('@', 1)[0] if '@' in mailbox else mailbox


def _operator_user() -> str:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        ops = inst.operator_labels
        key = ops[0] if ops else inst.mailbox_labels[0]
        return inst.mailboxes[key].alert_recipient
    return 'primary'


def _recipient_for_mailbox(mailbox: str) -> str:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        try:
            _, recipient = _instance.current_instance().mailbox_route(mailbox)
            return recipient
        except ValueError:
            return _operator_user()
    return 'primary'


def exempt_ids(settings):
    """Alert ids a human closed. Their rows stay exactly as they are; they are only
    removed from this supervisor's input. An explicit list, never a wildcard, never a
    watermark reset."""
    ids = settings.get('historical_human_resolved') or []
    try:
        return sorted({int(i) for i in ids})
    except (TypeError, ValueError):
        raise ValueError('invalid historical_human_resolved')


def rollback_targets(failures, active):
    """The mailboxes a failure may authorise a rollback for, plus the failures that
    name no mailbox at all.

    Only an attributable, currently active mailbox can be rolled back. An alert row
    without an owner used to fall through to "every active mailbox", so one aggregate
    ingest row could rewrite four healthy configs on an unwritable rootfs and loop
    forever. Unowned failures stay visible in the result and the operator alarm, but
    they authorise no config mutation.
    """
    targets, unowned = set(), []
    active_users = _active_users()
    for failure in failures:
        owner = str(failure.get('mailbox') or '')
        user = _user_for_mailbox(owner)
        if user in active and failure.get('reason') in MAIL_LOSS:
            targets.add(user)
        elif user not in active_users:
            unowned.append({'reason': failure.get('reason'),
                            'alert_id': failure.get('alert_id'),
                            'mailbox': str(failure.get('mailbox') or '')})
    return targets, unowned



def save(path, value):
    tmp = path.with_suffix('.next')
    tmp.write_text(json.dumps(value, sort_keys=True, indent=2)+'\n')
    tmp.chmod(0o600)
    tmp.replace(path)


def run(*cmd):
    return subprocess.run(cmd, cwd=ROOT, text=True, capture_output=True, timeout=90, check=True).stdout


def config(user):
    from dokimasia.baseline import _dotenv, SECRETS_ENV
    from dokimasia.config import load_config
    import tomllib
    p = CONFIG / (user+'-pg.toml')
    raw = tomllib.loads(p.read_text())
    key = raw['imap']['password_env']
    os.environ.setdefault(key, _dotenv(SECRETS_ENV, key))
    return load_config(p)


def approved_hashes():
    from hashlib import sha256
    return {name: sha256((ROOT / 'dokimasia' / (name+'.py')).read_bytes()).hexdigest()
            for name in ('actions', 'policy', 'card_intents')}


def runtime_config(user):
    """Execute the real loader INSIDE the running container; never print secrets."""
    if user not in _active_users():
        raise ValueError('unknown mailbox')
    code = ("import json,pathlib,hashlib; from dokimasia.config import load_config; "
            "import dokimasia.actions as a,dokimasia.policy as p,dokimasia.card_intents as c; "
            f"cfg=load_config('/config/{user}-pg.toml'); "
            "print(json.dumps({'mode':cfg.actions.mode,'spam':cfg.folders.spam,"
            "'source_hashes':{n:hashlib.sha256(pathlib.Path(m.__file__).read_bytes()).hexdigest() "
            "for n,m in [('actions',a),('policy',p),('card_intents',c)]}}))")
    return json.loads(run('docker','exec','dokimasia-'+user,'python','-c',code))


def runtime_failures(actual):
    failures = []
    if actual.get('mode') != 'move' or actual.get('spam') != 'Junk':
        failures.append({'reason':'unsafe_container_config'})
    if actual.get('source_hashes') != approved_hashes():
        failures.append({'reason':'unsafe_container_code'})
    return failures


def rollback(user, image_id=None):
    if user not in _active_users():
        raise ValueError('unknown mailbox')
    if not image_id or not deployment.IMAGE.fullmatch(image_id):
        raise ValueError('no verified rollback image')
    run('docker', 'image', 'inspect', '--format', '{{.Id}}', image_id)
    p = CONFIG / (user+'-pg.toml')
    text = p.read_text()
    safe, n = re.subn(r'(?m)^mode\s*=\s*"(?:move|flag_only|dark)"', 'mode = "flag_only"', text)
    if n != 1:
        raise ValueError('ambiguous mode')
    import tomllib
    parsed = tomllib.loads(safe)
    if parsed['folders']['spam'] != 'Junk':
        raise ValueError('unexpected spam folder name')
    # Preserve inode of the bind-mounted config; backups were made before activation.
    # An already-safe file is not rewritten: that per-minute write was the loop.
    if safe != text:
        p.write_text(safe)
    override = RUN / ('rollback-'+user+'.json')
    save(override, {'services': {user: {'image': image_id}}})
    run(*deployment.compose('-f', str(override), overlay=False),
        'up','-d','--no-deps','--pull','never','--force-recreate',user)
    actual = json.loads(run('docker','inspect','dokimasia-'+user))[0]
    if actual['Image'] != image_id or not actual['State']['Running']:
        raise RuntimeError('rollback image verification failed')
    from hashlib import sha256
    host = sha256(p.read_bytes()).hexdigest()
    mounted = run('docker','exec','dokimasia-'+user,'sha256sum','/config/'+user+'-pg.toml').split()[0]
    if mounted != host:
        raise RuntimeError('rollback config verification failed')
    return {'image': actual['Image'], 'mode': 'flag_only', 'spam': 'Junk', 'config_sha256': host}


def decision_failures(rows):
    from dokimasia.policy import KNOWN_QUARANTINE_FOLDERS
    failures = []
    for row in rows:
        try:
            e = json.loads(row['decision_evidence'])
            d = e['result']
            if bool(d['copied']) != bool(d['moved']):
                failures.append({'reason':'copy_move_mismatch','uid':row['uid']})
            if d['moved'] and (not row['message_id'] or d['folder'] not in KNOWN_QUARANTINE_FOLDERS):
                failures.append({'reason':'invalid_move_target','uid':row['uid']})
        except (ValueError, KeyError, TypeError):
            failures.append({'reason':'missing_decision_evidence','uid':row['uid']})
    return failures


LOG_HEADER = re.compile(r'^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ (\w+) ([\w.]+): (.*)$')
LOG_STAMP = re.compile(r'^\d{4}-\d\d-\d\dT\S+ ')
LOG_ERROR = re.compile(r'Traceback|ERROR|CRITICAL|cycle failed|Exception')
COMPLETED_POLL = re.compile(r'ok new=\d+ last_uid=\d+ mode=\w+')
EXEC_CACHE_TTL_S = 3600
IMAP_VERIFY_TTL_S = 21600
HISTORY_HEARTBEAT_S = 3600
HISTORY_MAX_BYTES = 5 * 1024 * 1024
HISTORY_KEEP_LINES = 1000


def _parse_docker_ts(stamp: str) -> float | None:
    from datetime import datetime
    try:
        return datetime.fromisoformat(stamp.strip().replace('Z', '+00:00')).timestamp()
    except ValueError:
        return None


def update_log_cursor(cursor: dict | None, logs: str, *, container_id: str, start_ts: int) -> dict:
    """Incrementally advance per-container log state; skips already-seen timestamps for idempotency."""
    if (not isinstance(cursor, dict) or cursor.get('container_id') != container_id
            or cursor.get('start_ts') != int(start_ts)):
        state = {
            'container_id': container_id,
            'start_ts': int(start_ts),
            'last_ts': '',
            'standalone_error': False,
            'in_cycle_trace': False,
            'pending': 0,
            'recovered': 0,
            'moved_counts': {},
            'last_poll_at': None,
        }
    else:
        state = dict(cursor)
        state['moved_counts'] = dict(cursor.get('moved_counts') or {})

    last_ts = str(state.get('last_ts') or '')
    for line in sorted(logs.splitlines()):
        if not line:
            continue
        m_ts = LOG_STAMP.match(line)
        ts_str = m_ts.group(0).strip() if m_ts else ''
        if ts_str and last_ts and ts_str <= last_ts:
            continue
        text = line[m_ts.end():] if m_ts else line
        header = LOG_HEADER.fullmatch(text)
        if header:
            level, logger, message = header.groups()
            state['in_cycle_trace'] = (level == 'ERROR' and logger == 'dokimasia'
                                       and message.startswith('cycle failed: '))
            if state['in_cycle_trace']:
                state['pending'] += 1
            elif level == 'INFO' and logger == 'dokimasia' and COMPLETED_POLL.fullmatch(message):
                state['recovered'] += state['pending']
                state['pending'] = 0
                if ts_str:
                    pt = _parse_docker_ts(ts_str)
                    if pt is not None and (state['last_poll_at'] is None or pt > state['last_poll_at']):
                        state['last_poll_at'] = pt
            elif LOG_ERROR.search(text):
                state['standalone_error'] = True
        elif not state['in_cycle_trace'] and LOG_ERROR.search(text):
            state['standalone_error'] = True
        if "'moved': True" in line:
            m_uid = re.search(r'uid=(\d+)', line)
            if m_uid:
                uid_k = m_uid[1]
                state['moved_counts'][uid_k] = int(state['moved_counts'].get(uid_k, 0)) + 1
        if ts_str and ts_str > last_ts:
            last_ts = ts_str
    state['last_ts'] = last_ts
    return state


def cursor_log_failures(cursor: dict, *, notes=None) -> list[dict]:
    failures = []
    if cursor.get('pending') or cursor.get('standalone_error'):
        failures.append({'reason': 'daemon_exception'})
    if cursor.get('recovered') and notes is not None:
        notes.append({'reason': 'recovered_cycle_failures', 'count': int(cursor['recovered'])})
    if any(int(n) > 1 for n in (cursor.get('moved_counts') or {}).values()):
        failures.append({'reason': 'duplicate_uid_move'})
    return failures


def _log_since_arg(cursor: dict | None, *, container_id: str, start_ts: int) -> str:
    if (isinstance(cursor, dict) and cursor.get('container_id') == container_id
            and cursor.get('start_ts') == int(start_ts) and cursor.get('last_ts')):
        pt = _parse_docker_ts(cursor['last_ts'])
        if pt is not None:
            return str(max(int(start_ts), int(pt) - 1))
    return str(int(start_ts))


def _load_cache() -> dict:
    p = RUN / 'watch-cache.json'
    if not p.exists():
        return {}
    try:
        data = json.loads(p.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _rotate_history_if_needed(path: Path) -> None:
    try:
        if not path.exists() or path.stat().st_size <= HISTORY_MAX_BYTES:
            return
        lines = path.read_text().splitlines()
        tail = '\n'.join(lines[-HISTORY_KEEP_LINES:]) + ('\n' if lines else '')
        tmp = path.with_suffix('.jsonl.next')
        tmp.write_text(tail)
        tmp.chmod(0o600)
        tmp.replace(path)
    except OSError:
        pass


def _history_signature(result: dict) -> str:
    compact = {
        'failures': result.get('failures'),
        'receipt_count': result.get('receipt_count'),
        'rollback': result.get('rollback'),
        'rollback_held': result.get('rollback_held'),
        'rollback_phase': result.get('rollback_phase'),
        'rebooted_units': result.get('rebooted_units'),
        'mailboxes': {
            u: (m.get('classified'), m.get('moved'), m.get('copied'), len(m.get('operator_relocated') or ()))
            for u, m in sorted((result.get('mailboxes') or {}).items())
        },
    }
    return json.dumps(compact, sort_keys=True)


def log_failures(logs, *, notes=None):
    failures = []
    standalone_error = in_cycle_trace = False
    pending = recovered = 0
    moved = []
    for line in logs.splitlines():
        text = LOG_STAMP.sub('', line, count=1)
        header = LOG_HEADER.fullmatch(text)
        if header:
            level, logger, message = header.groups()
            in_cycle_trace = (level == 'ERROR' and logger == 'dokimasia'
                              and message.startswith('cycle failed: '))
            if in_cycle_trace:
                pending += 1
            elif level == 'INFO' and logger == 'dokimasia' and COMPLETED_POLL.fullmatch(message):
                # Only a completed cycle clears pending cycle errors, not a
                # reconnect or the mere passage of time. Keep other tripwires.
                recovered += pending
                pending = 0
            elif LOG_ERROR.search(text):
                standalone_error = True
        elif not in_cycle_trace and LOG_ERROR.search(text):
            standalone_error = True
        if "'moved': True" in line:
            m = re.search(r'uid=(\d+)', line)
            if m:
                moved.append(m[1])
    if pending or standalone_error:
        failures.append({'reason':'daemon_exception'})
    if recovered and notes is not None:
        notes.append({'reason':'recovered_cycle_failures', 'count':recovered})
    if any(n > 1 for n in collections.Counter(moved).values()):
        failures.append({'reason':'duplicate_uid_move'})
    return failures


def _extract_matrix_multi(batch_room: str, batch_event_id: str) -> tuple[str | None, str | None]:
    """Extract (matrix_room, matrix_event_id) from MultiNotifier batch fields."""
    room = None
    if isinstance(batch_room, str) and batch_room.startswith('multi:'):
        for part in batch_room[len('multi:'):].split('|'):
            if part.startswith('matrix='):
                room = part[len('matrix='):]
                break
    eid = None
    if isinstance(batch_event_id, str):
        for part in batch_event_id.split('|'):
            if part.startswith('matrix:'):
                eid = part[len('matrix:'):]
                break
    return room, eid


def _alert_target(alert) -> str:
    if alert.get('service_notice'):
        from dokimasia.decision_notices import standalone_target
        return standalone_target(alert)
    return _recipient_for_mailbox(alert['mailbox'])


def _alert_suppressed_by_config(alert, target: str) -> bool:
    """True when explicit instance.toml disables push or filters this alert's severity."""
    from dokimasia import instance as _instance, notify
    if not _instance.has_explicit_instance():
        return False
    if notify.backend_name(recipient=target) == 'none':
        return True
    if alert.get('service_notice') or alert.get('decision_id') is None:
        return False
    if alert.get('decision_urgent'):
        sev = 'urgent'
    elif alert.get('kind') == 'review':
        sev = 'review'
    elif alert.get('kind') == 'high':
        sev = 'suspicious'
    else:
        return False
    return not notify.should_push(sev, target)


def batch_event_for(alert, verified, now):
    from dokimasia import instance as _instance, matrix_send as ms, notify
    eid = alert['batch_event_id']
    if alert['batch_state'] != 'sent' or alert['batch_confirmed_at'] is None:
        return None
    target = _alert_target(alert)
    if alert['batch_recipient'] != target:
        return None
    backends = notify.backends_for_recipient(target) if _instance.has_explicit_instance() else ('matrix',)
    if 'matrix' not in backends:
        if not isinstance(eid, str) or not eid.strip() or not alert.get('batch_room'):
            return None
        return {
            'event_id': eid,
            'room': alert['batch_room'],
            'backend': ','.join(backends),
            'recipient': target,
            'verified_at': now,
        }
    room = ms.room_for(target)
    if isinstance(alert.get('batch_room'), str) and alert['batch_room'].startswith('multi:'):
        actual_room, matrix_eid = _extract_matrix_multi(alert.get('batch_room') or '', eid or '')
        if actual_room != room or not isinstance(matrix_eid, str) or not matrix_eid.startswith('$') or len(matrix_eid) < 2:
            return None
        eid = matrix_eid
    else:
        if (not isinstance(eid, str) or not eid.startswith('$') or len(eid) < 2
                or alert['batch_room'] != room):
            return None
    key = f"batch:{alert['batch_id']}"
    cached = verified.get(key)
    if cached and (cached['event_id'], cached['room'], cached['http']) == (eid, room, 200):
        return cached
    sender, token = ms.credentials()
    path = '/_matrix/client/v3/rooms/'+quote(room,safe='')+'/event/'+quote(eid,safe='')
    st, exact = ms._request('GET',path,token=token,base=ms.homeserver())
    if st != 200 or not isinstance(exact, dict):
        return None
    stamp = exact.get('origin_server_ts')
    # Service alerts keep the same Matrix transaction across the image cutover.
    # A receipt later reconciled to that transaction can predate the new batch.
    earliest = alert['created_at'] if alert.get('service_notice') else alert['batch_created_at'].timestamp()
    if (exact.get('event_id') != eid or exact.get('sender') != sender
            or exact.get('room_id', room) != room or exact.get('type') != 'm.room.message'
            or type(stamp) is not int or stamp < (earliest-5)*1000):
        return None
    proof = {'event_id':eid,'room':room,'http':st,'recipient':target,'verified_at':now}
    print('Matrix: verified event',eid,key,'GET=200',flush=True)
    verified[key] = proof
    return proof


def read_alerts(cur, boundary, exempt):
    # Stamped standalone rows from before the new outbox are historical.
    sql = """SELECT a.id,a.mailbox,a.created_at,a.kind,a.text,a.printed_at,d.id AS decision_id,
                    d.notice_urgent AS decision_urgent,
                    (a.decision_candidate OR d.id IS NOT NULL) AS decision_candidate,
                    (NOT a.decision_candidate AND d.id IS NULL) AS service_notice,
                    b.id AS batch_id,b.recipient AS batch_recipient,b.room AS batch_room,
                    b.state AS batch_state,b.event_id AS batch_event_id,
                    b.created_at AS batch_created_at,b.confirmed_at AS batch_confirmed_at,
                    extract(epoch FROM COALESCE(d.notice_due_at, CASE WHEN d.id IS NOT NULL
                        AND NOT d.notice_urgent
                        THEN dokimasia.decision_notice_quiet_end(to_timestamp(a.created_at+120)) END)) AS notice_due_epoch
             FROM dokimasia.alerts a CROSS JOIN dokimasia.decision_rollout r
             LEFT JOIN dokimasia.decision d ON d.alert_id=a.id AND d.mailbox=a.mailbox
                    AND d.kind='mail' AND d.published_at>=r.cutover_at
             LEFT JOIN dokimasia.decision_notice_member m ON m.decision_id=d.id
                    AND m.recipient IS NOT NULL
             LEFT JOIN dokimasia.decision_notice_batch b ON
                    (m.batch_id=b.id AND m.recipient=b.recipient AND (b.kind=d.kind OR
                     (b.kind='night' AND b.quiet_until=d.notice_due_at)))
                    OR (d.id IS NULL AND NOT a.decision_candidate AND b.source_alert=a.id)
             WHERE r.singleton AND (d.id IS NOT NULL OR a.decision_candidate
                    OR b.id IS NOT NULL OR (a.id>%s AND a.printed_at IS NULL))
               AND COALESCE((to_jsonb(a)->>'suppress_push')::boolean, false) IS NOT TRUE
               AND COALESCE((to_jsonb(d)->>'suppress_push')::boolean, false) IS NOT TRUE"""
    params = [boundary]
    if exempt:
        sql += ' AND NOT (a.id = ANY(%s))'
        params.append(exempt)
    cur.execute(sql + ' ORDER BY a.id', params)
    return [dict(row) for row in cur.fetchall()]


def receipt_failures(alerts, samples, verified, now):
    for alert in alerts:
        if alert['mailbox'] not in samples:
            continue
        target = _alert_target(alert)
        if _alert_suppressed_by_config(alert, target):
            continue
        proof = batch_event_for(alert, verified, now)
        due = alert.get('notice_due_epoch')
        # Allow the minute-based flusher its first attempt and one scheduled retry.
        receipt_by = float(due) + 180 if due is not None else alert['created_at'] + 120
        if not proof and now >= receipt_by:
            yield {'mailbox':alert['mailbox'],'reason':'missing_Matrix_GET_receipt','alert_id':alert['id']}



def last_successful_poll(user):
    from datetime import datetime
    p = subprocess.run(['docker','logs','--timestamps','--tail','300','dokimasia-'+user],
                       capture_output=True,text=True,timeout=30,check=True)
    stamps = []
    for line in (p.stdout+p.stderr).splitlines():
        if re.search(r'INFO dokimasia: ok new=\d+ last_uid=\d+ mode=',line):
            # Docker timestamp is UTC, unlike the daemon's naive log timestamp.
            token = line.split()[0]
            stamps.append(datetime.fromisoformat(token.replace('Z','+00:00')).timestamp())
    return max(stamps) if stamps else None


def verify_review_location(box, message_id, *, review_folder='AI Reviewed'):
    """Locate a moved message without changing flags or expunging any folder.

    operator_relocated describes a later location, not who moved it (a human or
    rspamd may have done so). Only a successful empty search in every allowed
    folder proves absence. Protocol/selection errors remain probe errors.
    """
    from dokimasia.policy import KNOWN_QUARANTINE_FOLDERS
    if not isinstance(message_id, str) or not message_id.strip():
        raise ValueError('missing Message-ID for review verification')
    primary = review_folder if review_folder in KNOWN_QUARANTINE_FOLDERS else 'AI Reviewed'
    for folder in (primary, 'Junk', 'Trash', 'INBOX'):
        box.select(folder, readonly=True)
        typ, data = box.conn.uid('SEARCH', None, 'HEADER', 'Message-ID', message_id)
        if typ != 'OK' or not data or not isinstance(data[0], bytes):
            raise RuntimeError('review location SEARCH failed in ' + folder)
        tokens = data[0].split()
        if any(not token.isdigit() or int(token) < 1 for token in tokens):
            raise RuntimeError('invalid review location SEARCH result in ' + folder)
        if tokens:
            return {'outcome': 'review_verified' if folder in KNOWN_QUARANTINE_FOLDERS else 'operator_relocated',
                    'folder': folder, 'found_uids': sorted({int(token) for token in tokens})}
    return {'outcome': 'moved_message_missing_in_review'}


def report_drift(result, drift):
    """Persist the key before sending; retries use the same Matrix transaction."""
    path = RUN / 'watch-drift-alert.json'
    if not drift:
        path.unlink(missing_ok=True)
        return
    alarm = json.loads(path.read_text()) if path.exists() else None
    if alarm is None:
        alarm = {'key': 'deploy-drift:' + secrets.token_hex(12)}
        save(path, alarm)
    if not alarm.get('event_id'):
        try:
            from dokimasia import matrix_send as ms
            detail = ', '.join(sorted({f"{f['unit']}: {f['reason']}" for f in drift}))
            alarm['event_id'] = ms.send_to(_operator_user(),
                'Dokimasia deploy drift ROOD (geen rollback door drift): ' + detail,
                txn_key=alarm['key'])
            save(path, alarm)
        except Exception as exc:
            result['drift_alarm_error'] = type(exc).__name__
    result['drift_alarm'] = alarm


def _use_admin_pub() -> bool:
    if os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip():
        return True
    return not Path('/var/run/docker.sock').exists() and Path('/admin-pub').is_dir()


def tick():
    import hashlib
    import psycopg2
    from psycopg2.extras import RealDictCursor
    from dokimasia.baseline import resolve_dsn
    settings = json.loads((RUN/'watch-settings.json').read_text())
    previous = json.loads((RUN/'watch-state.json').read_text()) if (RUN/'watch-state.json').exists() else {}
    verified = json.loads((RUN/'receipts.json').read_text()) if (RUN/'receipts.json').exists() else {}
    verified_before = json.dumps(verified, sort_keys=True)
    cache = _load_cache()
    log_cursors = cache.setdefault('log_cursors', {})
    exec_cache = cache.setdefault('exec_cache', {})
    imap_cache = cache.setdefault('imap_cache', {})
    use_admin_pub = _use_admin_pub()
    now = time.time()

    record = None
    actual = {}
    host_toml_hashes = {}
    approved_digest = ''
    active_log_results = {}
    mb_snaps = {}

    if use_admin_pub:
        from dokimasia import admin_snapshots as _admin_snapshots
        snap, snap_stale, snap_reason = _admin_snapshots.read_admin_snapshot('admin-deploy-watch.json', now=now)
        if snap_stale or not isinstance(snap, dict):
            drift = [{'unit': 'admin', 'reason': snap_reason or 'admin_snapshot_stale'}]
            rebooted = []
        else:
            drift = list(snap.get('drift') or [])
            if snap.get('record_error'):
                drift = [{'unit': 'deployed.json', 'reason': str(snap['record_error'])}] + drift
            rebooted = list(snap.get('rebooted_units') or [])
            if isinstance(snap.get('mailboxes'), dict):
                mb_snaps = snap['mailboxes']
    else:
        record = deployment.read_record()
        actual = deployment.observe()

        # Determine which daemons already passed docker-exec config/runtime verification within TTL.
        approved = approved_hashes()
        approved_digest = hashlib.sha256(json.dumps(approved, sort_keys=True).encode()).hexdigest()
        skip_mounted_exec = []
        for unit, user in deployment.active_daemons().items():
            item = actual.get(unit)
            if not item:
                continue
            try:
                toml_sha = deployment.config_proof(unit, item)
            except Exception:
                toml_sha = None
            host_toml_hashes[user] = toml_sha
            ent = exec_cache.get(unit) or {}
            if (toml_sha and ent.get('container_id') == item.get('Id')
                    and ent.get('image_id') == item.get('Image')
                    and ent.get('toml_sha') == toml_sha
                    and now - float(ent.get('mounted_at') or 0) < EXEC_CACHE_TTL_S):
                skip_mounted_exec.append(unit)

        drift = deployment.differences(record, actual, supervisor=True, skip_mounted_exec=skip_mounted_exec)
        drift_units = {f.get('unit') for f in drift}
        for unit, user in deployment.active_daemons().items():
            item = actual.get(unit)
            toml_sha = host_toml_hashes.get(user)
            if item and toml_sha and unit not in skip_mounted_exec and unit not in drift_units:
                ent = exec_cache.setdefault(unit, {})
                ent.update(container_id=item.get('Id'), image_id=item.get('Image'),
                           toml_sha=toml_sha, mounted_at=now)

        rebooted = deployment.rebooted_units(record, actual) if hasattr(deployment, 'rebooted_units') and record else []

        # Incremental single-pass docker logs scan per active daemon (feeds both poll_at and log_failures).
        for user, start in settings['active'].items():
            item = actual.get('daemon-' + user)
            if not item:
                continue
            cid = item['Id']
            since_arg = _log_since_arg(log_cursors.get(user), container_id=cid, start_ts=int(start))
            p = subprocess.run(['docker', 'logs', '--timestamps', '--since', since_arg, cid],
                               capture_output=True, text=True, timeout=30)
            if p.returncode:
                raise RuntimeError('logs unavailable')
            combined = (p.stdout or '') + '\n' + (p.stderr or '')
            cur_state = update_log_cursor(log_cursors.get(user), combined, container_id=cid, start_ts=int(start))
            log_cursors[user] = cur_state
            notes = []
            l_fail = cursor_log_failures(cur_state, notes=notes)
            active_log_results[user] = (l_fail, notes, cur_state.get('last_poll_at'))

    samples, rows_by_user = {}, {}
    failures = list(drift)
    drift_result = {}
    report_drift(drift_result, drift)
    pilot_guard = False

    with psycopg2.connect(resolve_dsn(), connect_timeout=10) as conn:
        conn.set_session(readonly=True)
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute('SET LOCAL statement_timeout=10000')
            # main() and the owner CLI's migrate hold the same watch.lock
            # for the full operation, including schema commit / runtime restore.
            rollback_phase = deployment.read_rollback_phase(cur)
            op_user = _operator_user()
            for user in _active_users():
                mailbox = _mailbox_for(user)
                cur.execute('SELECT v FROM dokimasia.meta WHERE k=%s',('last_uid:'+mailbox,))
                cursor = cur.fetchone()
                cur.execute('''SELECT count(*) AS n,max(first_seen) AS last,
                                      to_regclass('dokimasia.profile_action_outbox') IS NOT NULL AS profile_guard
                               FROM dokimasia.mail WHERE mailbox=%s''',(mailbox,))
                counts = cur.fetchone()
                if user == op_user:
                    pilot_guard = bool(counts.get('profile_guard'))
                if use_admin_pub:
                    mb_info = mb_snaps.get(user)
                    poll = mb_info.get('last_poll_at') if isinstance(mb_info, dict) else None
                elif user in active_log_results and active_log_results[user][2] is not None:
                    poll = active_log_results[user][2]
                else:
                    poll = last_successful_poll(user) if actual.get('daemon-' + user) else None
                samples[mailbox] = {'cursor':cursor['v'] if cursor else None,'mail_stamp':[counts['n'],counts['last']], 'poll_at':poll}
            # Human-closed alerts are excluded from INPUT only; their rows stay untouched.
            exempt = exempt_ids(settings)
            alerts = read_alerts(cur,settings['alert_boundary'],exempt)
            state, observations = evaluate(samples,alerts,previous,now=now)
            failures.extend(observations)
            failures.extend(receipt_failures(alerts,samples,verified,now))
            for user, start in settings['active'].items():
                mailbox = _mailbox_for(user)
                cur.execute("SELECT uid,uidvalidity,message_id,decision_evidence,status,first_seen FROM dokimasia.mail WHERE mailbox=%s AND first_seen>=%s AND status='classified' ORDER BY first_seen",(mailbox,start))
                rows = [dict(r) for r in cur.fetchall()]
                rows_by_user[user] = {'classified':len(rows),'moved':0,'copied':0,'review_verified':[],
                                      'operator_relocated':[]}
                # Frozen, exactly identified old flag_only rows may lack proof. Keep
                # them visible; never repair rows or move a cursor/watermark. No broad
                # time exemption: unknown historical gaps and every bad result stay red.
                cutoff = settings.get('release_started_at')
                known = settings.get('historical_flag_only_gaps', {}).get(user, [])
                legacy = [r for r in rows if isinstance(cutoff, (int, float))
                          and isinstance(r.get('first_seen'), (int, float))
                          and r['first_seen'] < cutoff and r['decision_evidence'] == '{}'
                          and {k: r.get(k) for k in ('uid', 'uidvalidity', 'first_seen')} in known]
                rows_by_user[user]['historical_evidence_gaps'] = [
                    {'uid': r['uid'], 'uidvalidity': r.get('uidvalidity'),
                     'first_seen': r['first_seen'],
                     'reason': 'pre_release_missing_decision_evidence'} for r in legacy]
                local = decision_failures([r for r in rows if r not in legacy])
                outcomes = []
                for row in rows:
                    try:
                        outcome = json.loads(row['decision_evidence'])['result']
                        if isinstance(outcome, dict):
                            outcomes.append((row, outcome))
                    except (ValueError, KeyError, TypeError):
                        pass  # decision_failures already reported it

                if use_admin_pub:
                    mb_info = mb_snaps.get(user)
                    if not isinstance(mb_info, dict):
                        local.append({'reason': 'missing_admin_mailbox_snapshot'})
                        default_review = 'AI Reviewed'
                    else:
                        default_review = str(mb_info.get('review_folder') or 'AI Reviewed')
                        if not mb_info.get('config_safe'):
                            local.append({'reason': 'unsafe_config'})
                        local.extend(mb_info.get('log_failures') or [])
                        if mb_info.get('log_notes'):
                            rows_by_user[user]['log_notes'] = list(mb_info['log_notes'])
                        if mb_info.get('running'):
                            local.extend(mb_info.get('runtime_failures') or [])
                    moved = [
                        (r, outcome.get('folder') or default_review)
                        for r, outcome in outcomes
                        if outcome.get('moved') and r.get('message_id')
                    ]
                    rows_by_user[user]['moved'] = len(moved)
                    rows_by_user[user]['copied'] = sum(bool(outcome.get('copied')) for _, outcome in outcomes)
                    if moved:
                        cur.execute('SELECT v FROM dokimasia.meta WHERE k=%s', ('review_verify:' + mailbox.lower(),))
                        rv_row = cur.fetchone()
                        rv_items = {}
                        rv_corrupt = False
                        if rv_row and rv_row.get('v') is not None:
                            if not isinstance(rv_row.get('v'), str):
                                rv_corrupt = True
                            else:
                                try:
                                    rv_doc = json.loads(rv_row['v'])
                                    if isinstance(rv_doc, dict) and isinstance(rv_doc.get('items'), dict):
                                        rv_items = rv_doc['items']
                                    else:
                                        rv_corrupt = True
                                except ValueError:
                                    rv_corrupt = True
                        if rv_corrupt:
                            local.append({'reason': 'review_verify_corrupt'})
                        recent_moved = moved[-200:]
                        for row, _target_folder in recent_moved:
                            rkey = f"{row.get('uidvalidity')}:{row['uid']}"
                            rv = rv_items.get(rkey)
                            if not isinstance(rv, dict):
                                raw_seen = row.get('first_seen')
                                age_s = (now - float(raw_seen)) if isinstance(raw_seen, (int, float)) else 0.0
                                if age_s > 1200.0:
                                    local.append({'reason': 'review_verify_missing_or_stale', 'uid': row['uid']})
                                else:
                                    rows_by_user[user].setdefault('review_verify_pending', []).append(row['uid'])
                            elif rv.get('outcome') == 'moved_message_missing_in_review':
                                local.append({'reason': 'moved_message_missing_in_review', 'uid': row['uid']})
                            elif rv.get('outcome') == 'review_verified':
                                rows_by_user[user]['review_verified'].append(row['uid'])
                            elif rv.get('outcome') == 'operator_relocated':
                                rows_by_user[user]['operator_relocated'].append({
                                    'uid': row['uid'],
                                    'folder': str(rv.get('folder') or ''),
                                    'found_uids': list(rv.get('found_uids') or []),
                                })
                            else:
                                local.append({'reason': 'review_verify_invalid_outcome', 'uid': row['uid']})
                else:
                    cfg = config(user)
                    if cfg.actions.mode != 'move' or cfg.folders.spam != 'Junk':
                        local.append({'reason':'unsafe_config'})
                    item = actual['daemon-' + user]
                    if item:
                        l_fail, notes, _ = active_log_results[user]
                        local += l_fail
                        if notes:
                            rows_by_user[user]['log_notes'] = notes
                        if item['State']['Running']:
                            unit = 'daemon-' + user
                            toml_sha = host_toml_hashes.get(user)
                            ent = exec_cache.get(unit) or {}
                            runtime_cached = (
                                bool(toml_sha)
                                and ent.get('container_id') == item.get('Id')
                                and ent.get('image_id') == item.get('Image')
                                and ent.get('toml_sha') == toml_sha
                                and ent.get('approved_digest') == approved_digest
                                and ent.get('runtime_ok') is True
                                and now - float(ent.get('runtime_at') or 0) < EXEC_CACHE_TTL_S
                            )
                            if not runtime_cached:
                                rf = runtime_failures(runtime_config(user))
                                local += rf
                                if not rf and toml_sha:
                                    ent = exec_cache.setdefault(unit, {})
                                    ent.update(container_id=item.get('Id'), image_id=item.get('Image'),
                                               toml_sha=toml_sha, approved_digest=approved_digest,
                                               runtime_ok=True, runtime_at=now)
                    moved = [
                        (r, outcome.get('folder') or cfg.folders.review or 'AI Reviewed')
                        for r, outcome in outcomes
                        if outcome.get('moved') and r.get('message_id')
                    ]
                    rows_by_user[user]['moved'] = len(moved)
                    rows_by_user[user]['copied'] = sum(bool(outcome.get('copied')) for _, outcome in outcomes)
                    to_verify = []
                    for row, target_folder in moved:
                        ikey = f"{mailbox}:{row.get('uidvalidity')}:{row['uid']}:{row['message_id']}"
                        cached_loc = imap_cache.get(ikey)
                        if cached_loc and (
                            cached_loc.get('outcome') == 'operator_relocated'
                            or (cached_loc.get('outcome') == 'review_verified'
                                and now - float(cached_loc.get('verified_at') or 0) < IMAP_VERIFY_TTL_S)
                        ):
                            if cached_loc['outcome'] == 'review_verified':
                                rows_by_user[user]['review_verified'].append(row['uid'])
                            else:
                                rows_by_user[user]['operator_relocated'].append({
                                    'uid': row['uid'], 'folder': cached_loc['folder'],
                                    'found_uids': cached_loc['found_uids']})
                        else:
                            to_verify.append((row, ikey, target_folder))
                    if to_verify:
                        from dokimasia.imap_client import Mailbox
                        box = Mailbox(cfg.imap.host,cfg.imap.port,cfg.imap.mailbox,cfg.imap.password)
                        try:
                            box.connect()
                            for row, ikey, target_folder in to_verify:
                                location = verify_review_location(box, row['message_id'], review_folder=target_folder)
                                if location['outcome'] == 'moved_message_missing_in_review':
                                    local.append({'reason':'moved_message_missing_in_review','uid':row['uid']})
                                    imap_cache.pop(ikey, None)
                                elif location['outcome'] == 'review_verified':
                                    rows_by_user[user]['review_verified'].append(row['uid'])
                                    imap_cache[ikey] = {'outcome': 'review_verified', 'verified_at': now}
                                else:
                                    rows_by_user[user]['operator_relocated'].append({
                                        'uid': row['uid'], 'folder': location['folder'],
                                        'found_uids': location['found_uids']})
                                    imap_cache[ikey] = {
                                        'outcome': 'operator_relocated',
                                        'folder': location['folder'],
                                        'found_uids': location['found_uids'],
                                        'verified_at': now,
                                    }
                        finally:
                            box.close()
                failures.extend(dict(f,mailbox=mailbox) for f in local)
    save(RUN/'watch-state.json',state)
    if json.dumps(verified, sort_keys=True) != verified_before or not (RUN/'receipts.json').exists():
        save(RUN/'receipts.json',verified)
    result = {'at':now,'failures':failures,'mailboxes':rows_by_user,'receipt_count':len(verified),
              'active':settings['active'],'rollback_phase':rollback_phase, **drift_result}
    if rebooted:
        result['rebooted_units'] = rebooted
    if failures:
        targets, unowned = rollback_targets([f for f in failures if 'unit' not in f], settings['active'])
        if unowned:
            # Visible, never authoritative: an ownerless alert cannot pick a mailbox.
            result['unowned_failures'] = unowned
        result['rollback'] = {}
        restore_allowed = (rollback_phase == 'pre-017') and (not use_admin_pub)
        if targets and not restore_allowed:
            result['rollback_held'] = sorted(targets)
        for user in sorted(targets) if restore_allowed else ():
            try:
                if user == op_user and pilot_guard:
                    # P0 flag_only still writes flags without cards. A P1 stop
                    # must retain its executor guard and append a policy stop.
                    from dokimasia.profile_observation import transaction
                    from dokimasia.profile_actions import set_phase
                    with transaction(resolve_dsn()) as writer:
                        stopped = set_phase(writer, _mailbox_for(user), 'card_only',
                                            'system:deploy-watch', 'tripwire')
                    result['rollback'][user] = dict(stopped, guard_retained=True)
                else:
                    fallback = deployment.previous_image(record)
                    result['rollback'][user] = rollback(user, fallback)
            except Exception as exc:                 # one mailbox never blocks the others
                result['rollback'][user] = {'error': type(exc).__name__}
                continue
            # Latch immediately after a converged rollback instead of after the loop, so
            # a later failure cannot leave the bookkeeping behind the config it wrote.
            settings['active'].pop(user, None)
            save(RUN/'watch-settings.json', settings)
        if targets:
            save(RUN/('RED-'+str(int(now*1000))+'.json'),result)
            if not (RUN/'RED.json').exists():
                save(RUN/'RED.json',result)
            # Notify the operator after safe fallback; no alteration of source alerts.
            try:
                from dokimasia import matrix_send as ms
                if restore_allowed:
                    units = ','.join(sorted(targets))
                    target_sha = deployment.previous_commit(record) if hasattr(deployment, 'previous_commit') else ''
                    sha_label = target_sha or '<doel-sha>'
                    action = (f'noodrem uitgevoerd voor {units} naar {sha_label}; '
                              'bron en attestatie zijn nog niet hersteld — herstel met: '
                              f'git update-ref refs/heads/main {sha_label} (en werkboom gelijkzetten) '
                              'en python3 scripts/dokimasia-deploy.py verify')
                    key = 'deploy-red:' + str(int(now))
                else:
                    action = (f'geen automatische rollback ({rollback_phase}); staat en evidence behouden; '
                              'operator moet herstel beoordelen voor ' + ','.join(sorted(targets)))
                    key = 'deploy-red-held:' + rollback_phase + ':' + ','.join(sorted(targets)) + ':' + str(int(now//3600))
                text = 'Dokimasia deploy tripwire RED; '+action+'. Reasons: '+','.join(sorted({f['reason'] for f in failures}))
                op_target = ms._operator_target() if hasattr(ms, '_operator_target') else _operator_user()
                eid = ms.send_to(op_target,text,txn_key=key)
                room=ms.room_for(op_target); _,token=ms.credentials()
                st, data=ms._request('GET','/_matrix/client/v3/rooms/'+quote(room,safe='')+'/event/'+quote(eid,safe=''),token=token,base=ms.homeserver())
                result['operator_alarm']={'event_id':eid,'http':st,'matched':data.get('content',{}).get('body')==text}
            except Exception as exc:
                result['operator_alarm']={'error_type':type(exc).__name__}
        elif unowned:
            # One operator message per hour at most: the transaction key is the bucket,
            # so a per-minute retry loop cannot spam the room.
            try:
                from dokimasia import matrix_send as ms
                text = ('Dokimasia deploy tripwire: alert zonder mailboxeigenaar genegeerd '
                        '(geen rollback). Ids: '
                        +','.join(str(u.get('alert_id')) for u in unowned)
                        +'. Attribution needed; rows left untouched.')
                op_target = ms._operator_target() if hasattr(ms, '_operator_target') else _operator_user()
                eid = ms.send_to(op_target,text,txn_key='deploy-unowned:'+str(int(now//3600)))
                result['operator_alarm']={'event_id':eid,'unowned':True}
            except Exception as exc:
                result['operator_alarm']={'error_type':type(exc).__name__,'unowned':True}
        if targets:
            save(RUN/('RED-'+str(int(now*1000))+'.json'),result)
            if json.loads((RUN/'RED.json').read_text()).get('at') == now:
                save(RUN/'RED.json',result)
    save(RUN/'watch-latest.json',result)
    hist_path = RUN / 'watch-history.jsonl'
    sig = _history_signature(result)
    write_hist = (
        not hist_path.exists()
        or sig != cache.get('last_history_sig')
        or now - float(cache.get('last_history_at') or 0) >= HISTORY_HEARTBEAT_S
    )
    if write_hist:
        _rotate_history_if_needed(hist_path)
        with hist_path.open('a') as out:
            out.write(json.dumps(result, sort_keys=True) + '\n')
        cache['last_history_sig'] = sig
        cache['last_history_at'] = now
    save(RUN/'watch-cache.json', cache)
    print(json.dumps(result,sort_keys=True),flush=True)
    return 1 if failures else 0


def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.parse_args()
    with (RUN/'watch.lock').open('a') as lock:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('Deploy watch deferred: watch.lock is held.')
            return 75
        if (RUN/'RED.json').exists():
            settings=json.loads((RUN/'watch-settings.json').read_text())
            if not settings['active']:
                print('Latched RED; no repeated alarm or implicit reactivation.')
                return 1
            print('Preserved RED for rolled-back mailbox; monitoring remaining active mailboxes only.')
        try:
            return tick()
        except Exception as exc:
            # A probe crash names no mailbox, so it authorises no rollback — the same
            # rule as an ownerless alert. It stays loud (RED evidence, rc=2, ops health,
            # hourly operator message) instead of rewriting four configs on a blip.
            result={'at':time.time(),
                    'failures':[{'reason':'watch_probe_failed','type':type(exc).__name__}],
                    'unowned_failures':[{'reason':'watch_probe_failed','mailbox':''}],
                    'rollback':{}}
            save(RUN/('RED-'+str(int(result['at']*1000))+'.json'),result)
            try:
                from dokimasia import matrix_send as ms
                op_target = ms._operator_target() if hasattr(ms, '_operator_target') else _operator_user()
                result['operator_alarm']={'event_id':ms.send_to(
                    op_target,'Dokimasia deploy tripwire: probe gefaald ('
                    +type(exc).__name__+'), geen rollback uitgevoerd. Ops-health rood.',
                    txn_key='deploy-probe:'+str(int(result['at']//3600)))}
            except Exception as alarm_exc:
                result['operator_alarm']={'error_type':type(alarm_exc).__name__}
            print(json.dumps(result),flush=True)
            return 2

if __name__=='__main__':
    raise SystemExit(main())
