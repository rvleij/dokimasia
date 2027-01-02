"""Single-instance durable scheduler for the existing Dokimasia plumbing.

No mailbox operations here. Commands execute image-baked scripts, never host copies.
Successful runs are persisted; failures retry after 60s without overlapping that job.
The digest uses a persisted outbox and deterministic Matrix transaction key.
"""
from __future__ import annotations
import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time
from zoneinfo import ZoneInfo

STATE = Path(os.environ.get('DOKIMASIA_OPS_STATE', '/state'))
APP = Path(__file__).resolve().parents[1]



def jobs():
    from . import instance as _instance
    from .lane_source import active_routes
    from . import notify
    inst = _instance.current_instance()
    explicit = _instance.has_explicit_instance()
    feat = inst.features
    result = {}
    recipients = sorted(set(active_routes().values()))
    active_notice_recipients = [
        recipient for recipient in recipients
        if notify.backend_name(recipient=recipient) != 'none'
    ]
    if active_notice_recipients:
        for recipient in active_notice_recipients:
            result[f'decision-notices-{recipient}'] = {
                'interval': 60, 'timeout': 240,
                'command': [sys.executable, '-m', 'dokimasia.decision_notices', '--recipient', recipient],
            }
    elif recipients:
        # Portal-only mode skips push notices but still sweeps expired open decisions.
        result['decision-expiry'] = {
            'interval': 300, 'timeout': 120,
            'command': [sys.executable, '-m', 'dokimasia.decision_notices', '--recipient', recipients[0]],
        }
    result['telemetry-cleanup'] = dict(interval=3600, timeout=120,
        command=[sys.executable, '-m', 'dokimasia.telemetry'])
    scheduled = (
        ('health', 600, 'dokimasia-healthcheck-cron.py', [], 150, (not explicit) or feat.operator_integrity),
        ('baseline-relation', 300, 'baseline_relation_tick.py', [], 180, True),
        ('tactic-learn', 900, 'tactic_learn_tick.py', [], 180, (not explicit) or feat.tactic_memory),
        ('public-intel-sync', 21600, 'public_intel_sync.py', [], 120, (not explicit) or feat.public_intel_feeds),
        ('weekly-calibration', 604800, 'weekly_calibration_report.py', [], 120, (not explicit) or feat.weekly_calibration),
        ('deploy-watch', 300, 'dokimasia-deploy-watch.py', [], 240, (not explicit) or feat.operator_integrity),
        ('digest', 86400, 'dokimasia-digest.py', ['--user', _digest_recipient()], 120, True),
    )
    for name, interval, script, extra, timeout, enabled in scheduled:
        if not enabled:
            continue
        result[name] = dict(interval=interval, timeout=timeout,
                            command=[sys.executable, str(APP/'scripts'/script), *extra])
    from . import auto_update as _auto_update
    au = _auto_update.resolve_config(inst=inst if explicit else None)
    if au.enabled:
        result['auto-update'] = dict(
            interval=au.check_interval_minutes * 60,
            timeout=180,
            command=[sys.executable, str(APP/'scripts'/'dokimasia-auto-update.py')],
        )
    return result


def _ops_tz():
    from . import instance as _instance
    return _instance.current_instance().tzinfo


def _portal_link() -> str:
    from . import instance as _instance
    if _instance.has_explicit_instance():
        url = _instance.current_instance().instance.public_url
        return (url.rstrip('/') + '/') if url else ''
    return ''


def _digest_recipient() -> str:
    from . import instance as _instance
    inst = _instance.current_instance()
    if inst.notifications.digest_recipients:
        return inst.notifications.digest_recipients[0]
    ops = inst.operator_labels
    return ops[0] if ops else inst.mailbox_labels[0]


def _calibration_recipient() -> str:
    from . import instance as _instance
    inst = _instance.current_instance()
    if inst.notifications.weekly_calibration_recipients:
        return inst.notifications.weekly_calibration_recipients[0]
    return _digest_recipient()


def ledger_busy(name, running):
    """Notice workers and digest open PgStore; never overlap schema setup."""
    def uses_store(job):
        return job.startswith('decision-notices-') or job in ('decision-expiry', 'digest')
    return uses_store(name) and any(uses_store(job) for job in running)


def atomic(path, value):
    tmp = path.with_suffix('.next')
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, 'w', encoding='utf-8') as out:
        out.write(json.dumps(value, sort_keys=True) + '\n')
    tmp.replace(path)


HEARTBEAT_WRITE_S = 15.0
POST_DEPLOY_FAST_WINDOW_S = 600.0
POST_DEPLOY_WATCH_INTERVAL_S = 60
STEADY_WATCH_INTERVAL_S = 300
HEALTH_RAMPUP_S = 60.0


def health_rampup_s() -> float:
    raw = os.environ.get('DOKIMASIA_HEALTH_RAMPUP_S', '').strip()
    if not raw:
        return HEALTH_RAMPUP_S
    try:
        val = float(raw)
    except ValueError:
        return HEALTH_RAMPUP_S
    return max(0.0, min(300.0, val))


def _finite_pos_ts(val):
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        f = float(val)
        if f > 0.0 and f == f and f != float('inf'):
            return f
    return None


def _admin_deploy_watch_deployed_at(now=None):
    """Return `deployed_at` from a fresh `admin-deploy-watch.json` snapshot, or None."""
    if not os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip():
        return None
    from . import admin_snapshots as _admin_snapshots
    ts = time.time() if now is None else now
    snap, stale, _reason = _admin_snapshots.read_admin_snapshot('admin-deploy-watch.json', now=ts)
    if not stale and isinstance(snap, dict):
        return _finite_pos_ts(snap.get('deployed_at'))
    return None


def _deployed_at(now=None, *, deployed_path=None):
    """Return the current attested deployment timestamp (deployed.json mtime or admin snapshot)."""
    if deployed_path is None:
        from .deployed import CONFIG
        deployed_path = CONFIG / 'deployed.json'
    try:
        return _finite_pos_ts(Path(deployed_path).stat().st_mtime)
    except OSError:
        return _admin_deploy_watch_deployed_at(now=now)


def _deploy_watch_failure_predates_deploy(row, *, dep_at=None, now=None, deployed_path=None):
    """True when a non-zero deploy-watch result finished before the current deployed.json attestation."""
    if not isinstance(row, dict) or row.get('returncode', 0) == 0:
        return False
    fin = _finite_pos_ts(row.get('finished_at'))
    if fin is None:
        return False
    if dep_at is None:
        dep_at = _deployed_at(now=now, deployed_path=deployed_path)
    else:
        dep_at = _finite_pos_ts(dep_at)
    return dep_at is not None and fin < dep_at


def deploy_watch_interval(now, *, deployed_path=None):
    """Run deploy-watch every 60s during the 10-minute post-deploy burn-in, else every 300s."""
    dep_at = _deployed_at(now=now, deployed_path=deployed_path)
    if dep_at is not None and 0 <= now - dep_at < POST_DEPLOY_FAST_WINDOW_S:
        return POST_DEPLOY_WATCH_INTERVAL_S
    return STEADY_WATCH_INTERVAL_S


def due(name, spec, state, now, *, boot_at=0.0, locked=None):
    if name == 'deploy-watch':
        # When reading snapshots from admin-pub, wait until admin refreshes admin-deploy-watch.json
        # so an immediate rerun never evaluates a still-pre-cutover snapshot after deployed.json updates.
        if os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip():
            rerun_dep_at = _admin_deploy_watch_deployed_at(now=now)
        else:
            rerun_dep_at = _deployed_at(now=now)
        if rerun_dep_at is not None and _deploy_watch_failure_predates_deploy(state, dep_at=rerun_dep_at):
            is_locked = deployment_locked() if locked is None else bool(locked)
            if not is_locked:
                deferred_at = _finite_pos_ts(state.get('deferred_at'))
                if deferred_at is not None and deferred_at >= rerun_dep_at:
                    if state.get('retry_at', 0) > now:
                        return False
                return True
    if state.get('retry_at', 0) > now:
        return False
    if name == 'health':
        is_locked = deployment_locked() if locked is None else bool(locked)
        if is_locked:
            return False
        if boot_at > 0 and 0 <= now - boot_at < health_rampup_s():
            return False
    if name == 'auto-update' and ((STATE / 'auto-update-notify-outbox.json').exists()
                                  or (STATE / 'ops' / 'auto-update-notify-outbox.json').exists()
                                  or _has_unacked_admin_events()):
        return True
    if name == 'digest':
        local = dt.datetime.fromtimestamp(now, _ops_tz())
        return local.hour >= 8 and state.get('day') != local.date().isoformat()
    if name == 'weekly-calibration':
        local = dt.datetime.fromtimestamp(now, _ops_tz())
        iso = local.isocalendar()
        week_key = f'{iso.year}-W{iso.week:02d}'
        return (local.weekday() == 0
                and (local.hour, local.minute) >= (8, 15)
                and state.get('week') != week_key)
    if name == 'deploy-watch':
        return now - state.get('success_at', 0) >= deploy_watch_interval(now)
    return now - state.get('success_at', 0) >= spec['interval']


def summary_verdict_label(verdict: str, lang: str) -> str:
    if lang == 'fr':
        from . import i18n
        return i18n.lookup('VERDICT_META', verdict, default=(verdict, 'info'), lang=lang)[0]
    if verdict == 'overig':
        return {'en': 'other', 'de': 'sonstige'}.get(lang, verdict)
    return verdict


def summary_portal_line(portal_link: str, lang: str) -> str:
    if lang == 'fr':
        from . import i18n
        return i18n.t('notice.open_short', lang=lang, link=portal_link)
    return f'Open: {portal_link}'


def weekly_header_language(header: str) -> str | None:
    from . import i18n
    match = re.search(r'[0-9]{4}-W[0-9]{2}', header)
    if match:
        week = match.group()
        for lang in i18n.SUPPORTED:
            if header == i18n.t('weekly.header', lang=lang, week=week):
                return lang
    return None


def _french_digest_shape(portal_link: str) -> str:
    from . import i18n
    verdicts = '|'.join(
        re.escape(summary_verdict_label(key, 'fr'))
        for key in ('safe', 'review', 'suspicious', 'phishing', 'overig')
    )
    count = rf'(?:{verdicts}) : [0-9]+'
    header, bills, iban = (
        re.escape(i18n.t(key, lang='fr', n='{count}')).replace(r'\{count\}', r'[0-9]+')
        for key in ('digest.header', 'digest.bills', 'digest.iban_receipts')
    )
    tail = r'\n' + re.escape(summary_portal_line(portal_link, 'fr')) if portal_link else ''
    return rf'{header}(?:\n{count}(?: · {count})*)?(?:\n{bills})?(?:\n{iban})?{tail}'


def finish_digest(output, now):
    from . import notify
    outbox = STATE/'digest-outbox.json'
    if outbox.exists():
        item = json.loads(outbox.read_text())
    else:
        day = dt.datetime.fromtimestamp(now, _ops_tz()).date().isoformat()
        item = {'day': day, 'text': output.strip()}
        atomic(outbox, item)
    if item['text']:
        # Never retry a pre-cutover durable payload containing detail; do not
        # rewrite it or reuse its transaction ID for a different message.
        portal_link = _portal_link()
        recipient = _digest_recipient()
        count = r'(?:safe|review|suspicious|phishing|overig|other|sonstige): [0-9]+'
        tail = rf'\nOpen: {re.escape(portal_link)}' if portal_link else ''
        shape = (r'📬 \*\*(?:Dokimasia — [0-9]+ mails in 24 uur|Dokimasia — [0-9]+ mails in 24 hours|Dokimasia — [0-9]+ E-Mails in 24 Stunden)\*\*'
                 rf'(?:\n{count}(?: · {count})*)?(?:\n(?:Rekeningen|Bills|Rechnungen): [0-9]+)?'
                 r'(?:\n(?:IBAN-verificaties|IBAN verifications|IBAN-Verifikationen): [0-9]+)?'
                 rf'{tail}')
        if not (re.fullmatch(shape, item['text'])
                or re.fullmatch(_french_digest_shape(portal_link), item['text'])):
            raise ValueError('digest outbox body is not a privacy-safe summary')
        event = notify.get_notifier(recipient=recipient).send(recipient, item['text'], txn_key=f'digest:{recipient}:'+item['day'])
        print(json.dumps({'job':'digest', 'event_id':event}), flush=True)
    return item['day']


def finish_weekly_calibration(output, now):
    from . import notify
    outbox = STATE/'weekly-calibration-outbox.json'
    if outbox.exists():
        item = json.loads(outbox.read_text())
    else:
        local = dt.datetime.fromtimestamp(now, _ops_tz())
        iso = local.isocalendar()
        week = f'{iso.year}-W{iso.week:02d}'
        item = {'week': week, 'text': output.strip()}
        atomic(outbox, item)
    if item['text']:
        portal_link = _portal_link()
        recipient = _calibration_recipient()
        text = item['text']
        lines = text.splitlines()
        bad_urls = [u for u in re.findall(r'https?://\S+', text, flags=re.I)
                    if not portal_link or u != portal_link]
        lang = weekly_header_language(lines[0]) if lines else None
        if (len(text) > 1400 or len(lines) < 3 or len(lines) > 10
                or lang is None
                or (portal_link and lines[-1] != summary_portal_line(portal_link, lang))
                or '@' in text or '€' in text or '$' in text or '£' in text
                or re.search(r'\b(?:EUR|USD|GBP)\b', text)
                or re.search(r'\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b', text)
                or bad_urls):
            raise ValueError('weekly calibration outbox body is not a privacy-safe summary')
        event = notify.get_notifier(recipient=recipient).send(recipient, text, txn_key=f'weekly-calibration:{recipient}:'+item['week'])
        print(json.dumps({'job':'weekly-calibration', 'event_id':event}), flush=True)
    return item['week']


def healthcheck():
    try:
        state = json.loads((STATE/'scheduler.json').read_text())
        now = time.time()
        if now - state['heartbeat'] > 45:
            return 1
        required = set(jobs())
        if required - set(state['jobs']):
            return 1
        locked = deployment_locked()
        dep_at = _deployed_at(now=now)
        return int(any(s.get('running_since', now) + jobs()[n]['timeout'] + 30 < now
                       or (s.get('returncode', 0) != 0 and not (
                           n == 'deploy-watch' and (
                               locked or _deploy_watch_failure_predates_deploy(s, dep_at=dep_at)
                           )))
                       for n,s in state['jobs'].items() if n in required and n not in ('telemetry-cleanup', 'baseline-relation', 'tactic-learn', 'public-intel-sync', 'weekly-calibration', 'auto-update')))
    except (OSError, ValueError, KeyError):
        return 1


def deployment_locked():
    # Readiness during a locked cutover must not depend on a watch tick that
    # cannot run yet. Off-lock, the saved supervisor result stays authoritative.
    from .deployed import RUN
    try:
        with (RUN / 'watch.lock').open('r') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False


def baked_manifest_sha(root=APP):
    manifest = Path(root) / 'build-manifest.json'
    if not manifest.is_file():
        return ''
    try:
        from .integrity import manifest_sha, read_json, validate_bundle
        return manifest_sha(validate_bundle(read_json(manifest)))
    except Exception:
        return ''


def reset_stale_health_on_release(state, current_sha):
    """Clear a prior image's 600s health failure backoff when ops boots on a new manifest."""
    if not current_sha or state.get('baked_manifest_sha') == current_sha:
        return False
    state['baked_manifest_sha'] = current_sha
    health = state.setdefault('jobs', {}).setdefault('health', {})
    health.pop('returncode', None)
    health['retry_at'] = 0
    health['success_at'] = 0
    return True


def retry_delay(name, *, locked=None):
    if name == 'health':
        is_locked = deployment_locked() if locked is None else bool(locked)
        return 15 if is_locked else 600
    if name == 'deploy-watch':
        return STEADY_WATCH_INTERVAL_S
    return 60


def _quiet_idle_output(name, output, prev_rc, rc):
    """True when a frequent job succeeded cleanly with nothing new to report to Docker logs."""
    if rc != 0 or prev_rc != 0:
        return False
    if name == 'deploy-watch':
        return True
    if name == 'auto-update':
        return output.strip() == ''
    if name.startswith('decision-notices-'):
        text = output.strip()
        return text == 'decision-notices: {"backlog": 0, "expired": 0, "failed": 0, "pending_effects": 0, "uncertain": 0}'
    return False


def _job_env(base_env=None) -> dict[str, str]:
    """Resolve child environment for ops jobs strictly under the least-privilege `dokimasia_ops` role."""
    from . import service_env as _service_env
    env = dict(os.environ if base_env is None else base_env)
    resolved = _service_env.resolve_role_dsn_from_env('ops', env, include_fallback=False)
    if resolved:
        env['DOKIMASIA_DSN'] = resolved
    elif str(env.get('DOKIMASIA_DSN', '')).strip():
        _service_env.assert_non_owner_dsn(env['DOKIMASIA_DSN'], role='ops', env=env)
    for key in (
        'PGUSER',
        'PGPASSWORD',
        'POSTGRES_PASSWORD',
        'DOKIMASIA_OPS_PGPASSWORD',
        'DOKIMASIA_OPS_DSN',
        'DOKIMASIA_PG_DSN',
        'DOKIMASIA_BACKUP_PGPASSWORD',
        'DOKIMASIA_BACKUP_DSN',
        'DOKIMASIA_RECOVERY_PGPASSWORD',
        'DOKIMASIA_RECOVERY_DSN',
    ):
        env.pop(key, None)
    return env


def _quiet_relation(row, output, prev_rc, rc, now):
    """Keep initial state, transitions, failures, recovery and an hourly heartbeat."""
    try:
        data = json.loads(output) if rc == 0 else None
    except ValueError:
        data = None
    quiet = (isinstance(data, dict) and prev_rc == 0 and data == row.get('relation')
             and 0 <= now - row.get('reported_at', 0) < 3600)
    if not quiet:
        row['reported_at'] = now
    row['relation'] = data if isinstance(data, dict) else {'status': 'niet_beschikbaar'}
    return quiet


def finish_public_intel_sync(row, output, rc, now, *, notifier=None) -> list[dict]:
    """Emit deduplicated operator warnings/recovery for degraded threat feeds (non-fatal, independent of operator_integrity)."""
    events: list[dict] = []
    try:
        payload = json.loads(output) if output and output.strip() else {}
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    if payload.get('status') == 'disabled':
        row.pop('degraded_feeds', None)
        return events

    health = payload.get('feed_health')
    if not isinstance(health, dict) or not health:
        # Fallback when script exited before building feed_health (e.g. connect failure).
        feeds_part = payload.get('feeds') if isinstance(payload.get('feeds'), dict) else {}
        if rc != 0 and not feeds_part:
            health = {'public_intel_sync': {'state': 'expired', 'usable': False, 'status': 'failed'}}
        else:
            health = {}

    prev_degraded = row.get('degraded_feeds')
    if not isinstance(prev_degraded, dict):
        prev_degraded = {}
    next_degraded = dict(prev_degraded)
    try:
        tz = _ops_tz()
    except RuntimeError:
        tz = dt.timezone.utc
    day = dt.datetime.fromtimestamp(now, tz).date().isoformat()
    degraded_states = frozenset({'expired', 'never_synced'})

    # If a previous connect/job failure recorded the synthetic 'public_intel_sync' key and
    # this run succeeded with real feed_health, emit recovery for it as well.
    if rc == 0 and health and 'public_intel_sync' in prev_degraded and 'public_intel_sync' not in health:
        health = dict(health)
        health['public_intel_sync'] = {'state': 'fresh', 'usable': True, 'status': 'ok'}

    pending_events: list[dict] = []
    for feed, info in sorted(health.items()):
        if not isinstance(info, dict):
            continue
        state = str(info.get('state') or '').strip().lower()
        was = prev_degraded.get(feed)
        if state in degraded_states:
            last_sent = float((was or {}).get('notified_at') or 0.0)
            if not was or (now - last_sent) >= 86400:
                text = (
                    f"⚠️ Dokimasia threat feed `{feed}` is {state} "
                    "(local snapshot unusable; mail processing continues fail-open)."
                )
                txn = f'public-intel-degraded:{feed}:{day}'
                pending_events.append({
                    'kind': 'degraded', 'feed': feed, 'state': state, 'txn_key': txn, 'text': text,
                })
        elif state == 'fresh' and was:
            text = f"✅ Dokimasia threat feed `{feed}` recovered and is active again."
            txn = f'public-intel-recovered:{feed}:{day}'
            pending_events.append({
                'kind': 'recovered', 'feed': feed, 'state': state, 'txn_key': txn, 'text': text,
            })

    if pending_events:
        from . import notify
        try:
            recipient = _digest_recipient()
        except RuntimeError:
            recipient = 'operator'
        for ev in pending_events:
            delivered = False
            try:
                if notifier is not None:
                    notifier.send(recipient, ev['text'], txn_key=ev['txn_key'])
                    delivered = True
                elif notify.backend_name(recipient=recipient) != 'none':
                    notify.get_notifier(recipient=recipient).send(recipient, ev['text'], txn_key=ev['txn_key'])
                    delivered = True
                else:
                    delivered = True
            except Exception as exc:
                print(json.dumps({'job': 'public-intel-sync', 'notify_error': type(exc).__name__}), flush=True)
            if delivered:
                events.append(ev)
                if ev['kind'] == 'degraded':
                    next_degraded[ev['feed']] = {'state': ev['state'], 'notified_at': now}
                else:
                    next_degraded.pop(ev['feed'], None)

    if next_degraded:
        row['degraded_feeds'] = next_degraded
    else:
        row.pop('degraded_feeds', None)
    return events


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument('--healthcheck', action='store_true')
    args = parser.parse_args(argv)
    if args.healthcheck:
        return healthcheck()
    # Refuse the legacy stdout-and-stamp mode: container logs are NOT delivery.
    from .lane_source import active_routes, ledger_mode
    from . import notify
    recipients = sorted(set(active_routes().values()))
    any_ready = notify.notifications_ready() or any(
        notify.notifications_ready(recipient=r) for r in recipients
    )
    if ledger_mode() != 'pg' or not any_ready:
        raise RuntimeError('ops requires PG ledger and configured notification backend')
    STATE.mkdir(parents=True, exist_ok=True)
    lock = (STATE/'scheduler.lock').open('a')
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if os.environ.get('DOKIMASIA_OPS_STATE'):
        # Establish the floor even when the first digest is hours away.
        from .lane_source import alerts_after
        try:
            alerts_after()
        except (ValueError, RuntimeError):
            # Consumers independently fail closed. Keep unrelated scheduled work running.
            print('Alert cutoff unavailable. Check Ops state and DOKIMASIA_ALERTS_AFTER.', flush=True)
    path = STATE/'scheduler.json'
    state: dict = json.loads(path.read_text()) if path.exists() else {'jobs':{}}
    for row in state['jobs'].values():
        row.pop('running_since', None)
    reset_stale_health_on_release(state, baked_manifest_sha())
    stop = False
    def stopping(*_):
        nonlocal stop
        stop = True
    signal.signal(signal.SIGTERM, stopping)
    signal.signal(signal.SIGINT, stopping)
    running = {}
    specs = jobs()
    boot_at = time.time()
    last_heartbeat_write = 0.0
    while not stop or running:
        now = time.time()
        dirty = False
        for name, (proc, log, start) in list(running.items()):
            if proc.poll() is None and now-start > specs[name]['timeout']:
                # Kill the entire child session, including nested healthcheck/IMAP helpers.
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait()
            if proc.poll() is None:
                continue
            log.seek(0)
            output = log.read()
            log.close()
            rc = proc.returncode
            row = state['jobs'].setdefault(name,{})
            prev_rc = row.get('returncode')
            row.pop('running_since', None)
            if rc == 0 and name == 'digest':
                try:
                    row['day'] = finish_digest(output, now)
                except Exception as exc:
                    rc = 1
                    print(json.dumps({'job':name,'failure':type(exc).__name__}), flush=True)
            if rc == 0 and name == 'weekly-calibration':
                try:
                    row['week'] = finish_weekly_calibration(output, now)
                except Exception as exc:
                    rc = 1
                    print(json.dumps({'job':name,'failure':type(exc).__name__}), flush=True)
            if name == 'public-intel-sync':
                try:
                    finish_public_intel_sync(row, output, rc, now)
                except Exception as exc:
                    print(json.dumps({'job': name, 'degrade_check_error': type(exc).__name__}), flush=True)
            quiet = _quiet_idle_output(name, output, prev_rc, rc)
            if name == 'baseline-relation':
                quiet = _quiet_relation(row, output, prev_rc, rc, now)
            if output.strip() and name not in ('digest', 'weekly-calibration') and not quiet:
                print(output.rstrip(), flush=True)
            if name == 'deploy-watch' and rc == 75:
                row['retry_at'] = now + 5
                row['deferred_at'] = now
                del running[name]
                dirty = True
                continue
            row.pop('deferred_at', None)
            row.update(returncode=rc, finished_at=now)
            if rc == 0:
                row.update(success_at=now, slot=int(now//3600), retry_at=0)
            else:
                row['retry_at'] = now + retry_delay(name)
            state['heartbeat'] = now
            atomic(path, state)
            last_heartbeat_write = now
            if rc == 0 and name == 'digest':
                (STATE/'digest-outbox.json').unlink(missing_ok=True)
            if rc == 0 and name == 'weekly-calibration':
                (STATE/'weekly-calibration-outbox.json').unlink(missing_ok=True)
            if not quiet:
                print(json.dumps({'job':name,'returncode':rc}), flush=True)
            del running[name]
        for name,spec in specs.items():
            row = state['jobs'].setdefault(name,{})
            if stop or name in running or not due(name, spec, row, now, boot_at=boot_at):
                continue
            # Store schema setup can deadlock between ANY flush/digest pair.
            if ledger_busy(name, running):
                continue
            log = (STATE/(name+'.log')).open('w+')
            proc = subprocess.Popen(spec['command'], stdout=log, stderr=subprocess.STDOUT,
                                    cwd=APP, env=_job_env(), start_new_session=True)
            running[name] = (proc, log, now)
            row['running_since'] = now
            dirty = True
            if not (row.get('returncode') == 0 and (name in ('deploy-watch', 'auto-update', 'baseline-relation') or name.startswith('decision-notices-'))):
                print(json.dumps({'job':name,'started_at':now}), flush=True)
        if dirty or now - last_heartbeat_write >= HEARTBEAT_WRITE_S:
            state['heartbeat'] = now
            atomic(path, state)
            last_heartbeat_write = now
        time.sleep(1)
    return 0


def _has_unacked_admin_events() -> bool:
    """Local disk check only (zero network I/O) to trigger async auto-update event delivery."""
    pub_raw = os.environ.get('DOKIMASIA_ADMIN_PUB_DIR', '').strip()
    if not pub_raw:
        return False
    ev_path = Path(pub_raw) / 'update-events.json'
    if ev_path.is_symlink() or not ev_path.is_file():
        return False
    try:
        doc = json.loads(ev_path.read_text(encoding='utf-8'))
        events = [e for e in (doc.get('events') or []) if isinstance(e, dict) and e.get('txn_key')]
        if not events:
            return False
        ack_path = STATE / 'admin-events-acked.json'
        acked = set()
        if ack_path.is_file() and not ack_path.is_symlink():
            acked = set(json.loads(ack_path.read_text(encoding='utf-8')).get('acked_keys') or [])
        return any(str(e.get('txn_key')) not in acked for e in events)
    except (OSError, ValueError):
        return False


if __name__ == '__main__':
    raise SystemExit(main())
