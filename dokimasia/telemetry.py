"""Bounded best-effort case telemetry. Never use a caller's transaction for writes."""
from contextlib import closing, contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import logging
import threading
import time
import uuid

import psycopg2
from psycopg2.extras import Json, execute_values

import dokimasia
from . import attachment_channel, instance
from . import analysis_schema as schema

_active = ContextVar('analysis_run', default=None)
_capture = ContextVar('analysis_capture', default=None)
_local = threading.local()
_drops = 0
MAX_EVENTS = 256


def dropped():
    return _drops


def _drop():
    global _drops
    _drops += 1
    if _drops & (_drops - 1) == 0:
        logging.getLogger(__name__).warning("analysis telemetry incomplete, dropped=%d", _drops)


def _elapsed(start):
    return max(0, (time.monotonic_ns() - start) // 1_000_000)


_TRANSIENT_DB_ERRORS = (
    psycopg2.errors.QueryCanceled,
    psycopg2.errors.LockNotAvailable,
)


def _writer(db):
    # One independent connection per worker thread. Never use the portal role
    # or open a connection for a test double / non-Postgres ledger.
    conn = getattr(_local, 'conn', None)
    if conn is None or conn.closed or _local.source is not db:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass
        opts = db.info.options or ''
        conn = psycopg2.connect(db.dsn, password=db.info.password or None, connect_timeout=2,
                                options=opts + ' -c statement_timeout=1000 -c lock_timeout=250',
                                application_name='dokimasia-analysis')
        _local.conn, _local.source = conn, db
    return conn


def _resolve_message_ref(cur, identity):
    """Read-first message ref lookup to avoid row-level DO UPDATE lock contention across threads."""
    cur.execute(
        'SELECT id FROM dokimasia.analysis_message WHERE mailbox=%s AND uidvalidity=%s AND uid=%s',
        identity,
    )
    row = cur.fetchone()
    if row:
        return row[0]
    cur.execute(
        '''INSERT INTO dokimasia.analysis_message(mailbox,uidvalidity,uid)
           VALUES (%s,%s,%s) ON CONFLICT(mailbox,uidvalidity,uid) DO NOTHING RETURNING id''',
        identity,
    )
    row = cur.fetchone()
    if row:
        return row[0]
    cur.execute(
        'SELECT id FROM dokimasia.analysis_message WHERE mailbox=%s AND uidvalidity=%s AND uid=%s',
        identity,
    )
    return cur.fetchone()[0]


class _Run:
    def __init__(self):
        self.id = str(uuid.uuid4())
        self.start = time.monotonic_ns()
        self.at = datetime.now(timezone.utc)
        self.outcome = 'ok'
        self.events = []
        self.saved = 0
        self.partial = False
        self.db = None

    def finish(self, outcome):
        self.outcome = schema.code(outcome, schema.OUTCOMES)

    def _finish_terminal_only(self, conn):
        """Best-effort terminal update so a registered run does not stay stuck in 'running'."""
        if not getattr(self, 'registered', False):
            return
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    '''UPDATE dokimasia.analysis_run SET duration_ms=%s,outcome=%s,partial=true,job_id=%s
                       WHERE id=%s''',
                    (self.duration, self.outcome, self.job_id, self.id),
                )
        except Exception:
            pass

    def flush(self, final=False):
        if self.db is None:
            return
        try:
            if getattr(_local, 'failed_source', None) is self.db and time.monotonic() < _local.retry_after:
                self.partial = True
                _drop()
                return
            conn = _writer(self.db)
            with conn, conn.cursor() as cur:
                if not getattr(self, 'registered', False):
                    ref = _resolve_message_ref(cur, self.identity)
                    cur.execute('''INSERT INTO dokimasia.analysis_run
                         (id,message_id,job_id,attempt,kind,trigger_code,started_at,outcome,version)
                         VALUES (%s,%s,%s,%s,%s,%s,%s,'running',%s)''',
                                (self.id, ref, self.job_id, self.attempt, self.kind,
                                 self.trigger, self.at, schema.version(dokimasia.__version__)))
                    if self.card_link or self.profile_action_id:
                        cur.execute('SAVEPOINT link_action')
                        try:
                            cur.execute('''UPDATE dokimasia.analysis_run SET card_link=%s,profile_action_id=%s
                                           WHERE id=%s''', (self.card_link, self.profile_action_id, self.id))
                        except psycopg2.Error:
                            cur.execute('ROLLBACK TO SAVEPOINT link_action')
                            self.partial = True
                            _drop()
                        cur.execute('RELEASE SAVEPOINT link_action')
                if len(self.events) > self.saved:
                    # An enqueue span ends before the outer mailbox transaction
                    # commits. Only a post-commit binding confirms a queued job.
                    if self.kind in ('initial', 'card_intent') and self.job_id is None:
                        for item in self.events[self.saved:]:
                            if item['stage'] == 'enqueue' and item['metrics'].get('queued'):
                                item['outcome'] = 'uncertain'
                                item['metrics'].pop('queued')
                                self.partial = True
                    execute_values(cur, '''INSERT INTO dokimasia.analysis_event
                        (run_id,seq,stage,outcome,offset_ms,duration_ms,metrics) VALUES %s''',
                        [(self.id, i, e['stage'], e['outcome'], e['offset_ms'], e['duration_ms'], Json(e['metrics']))
                         for i, e in enumerate(self.events[self.saved:], self.saved + 1)])
                if final:
                    cur.execute('''UPDATE dokimasia.analysis_run SET duration_ms=%s,outcome=%s,partial=%s,job_id=%s
                                   WHERE id=%s''', (self.duration, self.outcome, self.partial, self.job_id, self.id))
            self.registered = True
            self.saved = len(self.events)
            _local.fail_streak = 0
        except _TRANSIENT_DB_ERRORS:
            # Transient lock/statement timeout during a burst: mark this run partial and
            # attempt a lean terminal update without muting unrelated runs on this thread.
            self.partial = True
            _drop()
            if final:
                conn = getattr(_local, 'conn', None)
                if conn is not None and not conn.closed:
                    self._finish_terminal_only(conn)
        except Exception:
            self.partial = True
            conn = getattr(_local, 'conn', None)
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
                _local.conn = None
            streak = min(int(getattr(_local, 'fail_streak', 0)) + 1, 3)
            _local.fail_streak = streak
            _local.failed_source = self.db
            _local.retry_after = time.monotonic() + (5, 15, 30)[streak - 1]
            _drop()


@contextmanager
def run(store, mailbox, uidvalidity, uid, *, kind='initial', trigger='live',
        job_id=None, attempt=None, enabled=True, card_link=None, profile_action_id=None):
    rec = _Run()
    try:
        db = getattr(store, 'db', store)
        if (enabled and isinstance(db, psycopg2.extensions.connection)
                and (not instance.has_explicit_instance() or instance.current_instance().telemetry.enabled)):
            validity = uidvalidity or store.uidvalidity(mailbox)
            if mailbox and int(validity) > 0 and int(uid) > 0:
                rec.identity = (mailbox.strip().lower(), int(validity), int(uid))
                rec.kind = schema.code(kind, schema.KINDS)
                rec.trigger = schema.code(trigger, schema.TRIGGERS)
                rec.job_id, rec.attempt = job_id, attempt
                rec.card_link, rec.profile_action_id = card_link, profile_action_id
                rec.db = db
                rec.flush()
    except Exception:
        _drop()
    active = rec if rec.db is not None or _capture.get() is not None else None
    token = _active.set(active)
    hook = attachment_channel.telemetry_callback.set(event if active else None)
    try:
        if rec.db is not None and kind != 'initial':
            event('decision_context', schema=1, policy=1)
        yield rec
    except BaseException:
        rec.finish('error')
        raise
    finally:
        _active.reset(token)
        attachment_channel.telemetry_callback.reset(hook)
        rec.duration = _elapsed(rec.start)
        rec.flush(final=True)


def checkpoint():
    rec = _active.get()
    if rec is not None and len(rec.events) > rec.saved:
        rec.flush()


@contextmanager
def capture():
    """Observe sanitized events without requiring a live store in synthetic tests."""
    events = []
    token = _capture.set(events)
    hook = attachment_channel.telemetry_callback.set(event)
    try:
        yield events
    finally:
        attachment_channel.telemetry_callback.reset(hook)
        _capture.reset(token)


def recording():
    return _active.get() is not None or _capture.get() is not None


def bind_job(job_id):
    """Available only to the local recorder. Never emit job IDs in event metrics."""
    rec = _active.get()
    if rec is not None and type(job_id) is int and 0 < job_id < 2**63:
        rec.job_id = job_id


def _incomplete(rec):
    if rec is None or not rec.partial:
        _drop()
    if rec is not None:
        rec.partial = True


def _append(rec, item):
    from . import trace_schema
    stage, outcome, fields = item['stage'], item['outcome'], item['metrics']
    # Combine adjacent, unflushed routine checks only. The array position
    # preserves order within a row. Checkpoints and decisive events are immutable.
    if stage == 'check' and outcome in ('no_match', 'skipped', 'insufficient_evidence', 'suppressed'):
        if len(rec.events) > rec.saved:
            last = rec.events[-1]
            batch = last['metrics'].get('checks')
            if batch and len(batch) < trace_schema.MAX_BATCH and len(str(fields)) < 500:
                batch.append([outcome, fields])
                return
        if len(str(fields)) < 500:
            item = dict(item, outcome='ok', metrics={'checks': [[outcome, fields]]})
    # Reserve room for failures/transitions, and a final tail for the disposition.
    important = (stage == 'decision_transition' or outcome in ('triggered', 'error', 'failed',
                 'timeout', 'invalid', 'unavailable', 'incomplete', 'blocked', 'retry', 'partial'))
    terminal = (stage in ('verdict', 'action', 'mailbox_action', 'job_status', 'profile_action',
                          'investigator_outbox', 'card_intent', 'checked') or
                fields.get('name') in ('assessment', 'review_selection', 'investigator_decision',
                                       'investigation_effect', 'alert_selection'))
    limit = MAX_EVENTS if terminal else MAX_EVENTS - (8 if important else 24)
    if len(rec.events) >= limit:
        _incomplete(rec)
        return
    rec.events.append(item)


def event(stage, outcome='ok', duration_ms=None, **metrics):
    rec = _active.get()
    captured = _capture.get()
    if rec is None and captured is None:
        return
    try:
        from . import trace_schema
        if stage in trace_schema.STAGES:
            fields = trace_schema.clean(stage, metrics)
            if not fields or (outcome not in trace_schema.OUTCOMES if stage == 'check' else outcome != 'ok'):
                _incomplete(rec)
                return
        else:
            fields = schema.metrics(metrics)
        ms = duration_ms if type(duration_ms) is int and 0 <= duration_ms < 2**53 else None
        offset = max(0, _elapsed(rec.start) - (ms or 0)) if rec else 0
        item = dict(stage=schema.code(stage, schema.STAGES), outcome=schema.code(outcome, schema.OUTCOMES),
                    duration_ms=ms, offset_ms=offset, metrics=fields)
        if rec is not None:
            _append(rec, item)
        if captured is not None:
            captured.append(item)
    except Exception:
        _incomplete(rec)


class _Step:
    outcome = None

    def finish(self, outcome='ok', **metrics):
        self.outcome = outcome
        self.metrics.update(metrics)


@contextmanager
def span(stage, **metrics):
    step = _Step()
    step.metrics = metrics
    start = time.monotonic_ns()
    try:
        yield step
    except BaseException:
        step.outcome = step.outcome or 'error'
        raise
    finally:
        event(stage, step.outcome or 'ok', _elapsed(start), **step.metrics)


def cleanup(conn, retention_days):
    """Bound each deletion transaction. Orphan cleanup locks the mapping before deletion."""
    with conn.cursor() as cur:
        cur.execute("""DELETE FROM dokimasia.analysis_run WHERE id IN
            (SELECT id FROM dokimasia.analysis_run WHERE started_at < now() - make_interval(days => %s)
             ORDER BY started_at LIMIT 500 FOR UPDATE SKIP LOCKED)""", (retention_days,))
        count = cur.rowcount
        cur.execute("""DELETE FROM dokimasia.analysis_message WHERE id IN
            (SELECT m.id FROM dokimasia.analysis_message m WHERE NOT EXISTS
             (SELECT 1 FROM dokimasia.analysis_run r WHERE r.message_id=m.id)
             LIMIT 500 FOR UPDATE SKIP LOCKED)""")
        return max(count, cur.rowcount)


def _purge():
    from .baseline import resolve_dsn
    with closing(psycopg2.connect(resolve_dsn() or '', connect_timeout=3,
                                  options='-c statement_timeout=10000')) as conn:
        for _ in range(100):
            with conn:
                if cleanup(conn, instance.current_instance().telemetry.retention_days) < 500:
                    break


def main():
    try:
        _purge()
    except Exception:
        # Ops captures both streams. Never print libpq errors or failed row detail.
        print('telemetry_cleanup_failed', flush=True)
        return 1
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
