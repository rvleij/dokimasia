"""P0 side ledger. Never infer a delivery or edge authentication from MIME or an IMAP copy."""
from contextlib import closing, contextmanager
from datetime import datetime
import logging
import re
import time

import psycopg2
from psycopg2.extras import Json, RealDictCursor

from .review_feedback import digest

PILOT = ''
MATCH_VERSION = 'profile_match_v1'
PASSIVE = frozenset(('junk', 'trash', 'spam', 'deleted items'))
log = logging.getLogger(__name__)


def address_digest(addr):
    return digest(['address_v1', addr.strip().lower()]) if addr and '@' in addr else None


def mid_digest(value):
    # One exact parent, not a substring or a References chain.
    value = str(value or '').strip()
    return digest(['message_id_v1', value]) if re.fullmatch(r'<[^<>\s@]+@[^<>\s@]+>', value) else None


@contextmanager
def transaction(dsn, *, readonly=False, statement_timeout_ms=1500, lock_timeout_ms=500):
    st_ms = max(100, int(statement_timeout_ms))
    lt_ms = max(50, int(lock_timeout_ms))
    with closing(psycopg2.connect(
        dsn,
        connect_timeout=2,
        options=f'-c search_path=dokimasia,public -c statement_timeout={st_ms} -c lock_timeout={lt_ms}',
    )) as db:
        db.set_session(readonly=readonly, isolation_level='REPEATABLE READ' if readonly else 'READ COMMITTED')
        with db, db.cursor(cursor_factory=RealDictCursor) as cur:
            yield cur


def scope(cur, mailbox, *, lock=False):
    if not mailbox or '@' not in mailbox:
        return None
    cur.execute('SELECT * FROM profile_scope WHERE mailbox=%s AND active AND cutoff<=clock_timestamp()'
                + (' FOR UPDATE' if lock else ''), (mailbox,))
    return cur.fetchone()


def _alias(cur, mailbox, alias):
    cur.execute('SELECT observation_id FROM profile_delivery_alias WHERE mailbox=%s AND folder=%s '
                'AND uidvalidity=%s AND uid=%s', (mailbox, *alias))
    row = cur.fetchone()
    return row['observation_id'] if row else None


def _bind(cur, mailbox, alias, ident):
    cur.execute('INSERT INTO profile_delivery_alias(mailbox,folder,uidvalidity,uid,observation_id) '
                'VALUES (%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING', (mailbox, *alias, ident))


def audit(cur, mailbox, reason, source_ref, ident=None):
    cur.execute('INSERT INTO profile_reconciliation(mailbox,reason,source_ref,observation_id) '
                'VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING', (mailbox, reason, source_ref, ident))


def snapshot(cur, mailbox, ident, quality, reason, *, sender=None, mid=None, recipient=None,
             subject=None, comparison=None, action=None, isolated=False, veto=None):
    cur.execute('''INSERT INTO profile_observation(mailbox,observation_id,quality,reason,sender_digest,
          mid_digest,recipient_digest,subject_class,comparison_version,comparison_digest,comparison,
          ordinary_action,isolated,veto) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
          RETURNING snapshot_id''',
                (mailbox, ident, quality, reason, sender, mid, recipient, subject,
                 MATCH_VERSION if comparison else None, comparison_key(comparison) if comparison else None,
                 Json(comparison) if comparison else None, action, isolated, veto))
    return cur.fetchone()['snapshot_id']


def comparison_key(comparison):
    # Model transitions are checked separately and directionally after index lookup.
    return digest({k: v for k, v in comparison.items() if k != 'model'})


def latest(cur, mailbox, ident):
    cur.execute('SELECT * FROM profile_observation WHERE mailbox=%s AND observation_id=%s '
                'ORDER BY snapshot_id DESC LIMIT 1', (mailbox, ident))
    return cur.fetchone()


def observe_alias(cur, mailbox, alias, *, reason='intake_pending'):
    if not scope(cur, mailbox, lock=True):
        return None
    folder, uv, uid = alias
    if not folder or type(uv) is not int or type(uid) is not int or min(uv, uid) < 1:
        audit(cur, mailbox, 'source_identity_unavailable', digest(list(alias)))
        return None
    ident = _alias(cur, mailbox, alias)
    passive = folder.lower() in PASSIVE or reason == 'sent_provenance_unverified'
    if ident is None:
        cur.execute('INSERT INTO profile_delivery(mailbox) VALUES (%s) RETURNING observation_id', (mailbox,))
        ident = cur.fetchone()['observation_id']
        _bind(cur, mailbox, alias, ident)
        snapshot(cur, mailbox, ident, 'onbekend' if passive else 'partieel',
                 'filtered_passive' if folder.lower() in PASSIVE else reason)
    elif folder == 'INBOX' and reason == 'intake_pending':
        previous = latest(cur, mailbox, ident)
        if previous['reason'] in {'copy_not_observed','header_only'}:
            snapshot(cur, mailbox, ident, 'partieel', reason)
    return ident


def aware(value):
    return isinstance(value, datetime) and value.utcoffset() is not None


def ingest_delivery_window(cur, mailbox, namespace, *, start, end, before, after, status, events):
    """Only for an operator-qualified, receiver-side final-disposition source.

    `events` is not arbitrary parsed message data. Adapter must prove mailbox, exact
    UID alias(es), and where available edge auth; omit uncertain bindings. Windows
    are committed atomically with events, including an empty successful window.
    """
    config = scope(cur, mailbox, lock=True)
    if not config or not namespace or config['delivery_namespace'] != namespace:
        raise ValueError('unqualified delivery source')
    if not (aware(start) and aware(end) and config['cutoff'] <= start < end and before and after):
        raise ValueError('invalid source window')
    events = list(events)
    if status != 'complete' and events:
        raise ValueError('cannot admit events from an unverified window')
    batch_key = digest(sorted(digest(dict(event, at=event['at'].isoformat())) for event in events))
    cur.execute('SELECT cursor_before,cursor_after,status,batch_key FROM profile_source_window WHERE mailbox=%s AND namespace=%s '
                'AND start_at=%s AND end_at=%s', (mailbox, namespace, start, end))
    prior_window = cur.fetchone()
    if prior_window:
        if tuple(prior_window.values()) != (before, after, status, batch_key):
            raise ValueError('conflicting source window replay')
        return
    for event in events:
        if not (aware(event['at']) and start <= event['at'] < end and event['mailbox'] == mailbox):
            raise ValueError('event mailbox or time outside source window')
        if event['disposition'] in {'rejected','outbound','append','copy'}:
            continue
        delivery_id, at, disposition = (event[k] for k in ('id','at','disposition'))
        aliases = tuple(tuple(a) for a in event.get('aliases', ()))
        auth = list(event['edge_auth']) if event.get('edge_auth') else None
        if (not delivery_id or disposition not in {'stored','accepted_no_copy'}
                or (disposition == 'accepted_no_copy' and aliases)
                or any(not folder or type(uv) is not int or type(uid) is not int or min(uv, uid) < 1
                       for folder, uv, uid in aliases)):
            raise ValueError('invalid final delivery')
        cur.execute('SELECT observation_id, delivered_at, disposition, edge_auth FROM profile_delivery '
                    'WHERE mailbox=%s AND source_namespace=%s AND delivery_id=%s', (mailbox, namespace, delivery_id))
        prior = cur.fetchone()
        resolved = {i for a in aliases if (i := _alias(cur, mailbox, a)) is not None}
        if prior:
            ident = prior['observation_id']
            conflict = (bool(resolved - {ident}) or prior['delivered_at'] != at
                        or prior['disposition'] != disposition or prior['edge_auth'] != auth)
        else:
            ident = next(iter(resolved)) if len(resolved) == 1 else None
            if ident is not None:
                cur.execute('SELECT delivery_id FROM profile_delivery WHERE mailbox=%s AND observation_id=%s', (mailbox, ident))
                if cur.fetchone()['delivery_id'] is not None:
                    ident = None
            conflict = bool(resolved and ident is None)
            if ident is None:
                cur.execute('INSERT INTO profile_delivery(mailbox,source_namespace,delivery_id,delivered_at,disposition,edge_auth) '
                            'VALUES (%s,%s,%s,%s,%s,%s) RETURNING observation_id',
                            (mailbox, namespace, delivery_id, at, disposition, auth))
                ident = cur.fetchone()['observation_id']
                passive = aliases and all(a[0].lower() in PASSIVE for a in aliases)
                snapshot(cur, mailbox, ident, 'onbekend', 'source_identity_conflict' if conflict else
                         'filtered_passive' if passive else 'copy_not_observed')
            else:
                cur.execute('UPDATE profile_delivery SET source_namespace=%s,delivery_id=%s,delivered_at=%s,disposition=%s,edge_auth=%s '
                            'WHERE mailbox=%s AND observation_id=%s', (namespace, delivery_id, at, disposition, auth, mailbox, ident))
        if conflict:
            ref = digest([namespace, delivery_id])
            for affected in {ident, *resolved}:
                audit(cur, mailbox, 'source_identity_conflict', digest([ref, affected]), affected)
            continue
        for alias in aliases:
            _bind(cur, mailbox, alias, ident)
    cur.execute('''INSERT INTO profile_source_window(mailbox,namespace,start_at,end_at,cursor_before,cursor_after,status,batch_key)
                   VALUES(%s,%s,%s,%s,%s,%s,%s,%s)''', (mailbox, namespace, start, end, before, after, status, batch_key))


class Collector:
    """Bounded independent transactions; failure never rolls back the ordinary ledger."""
    def __init__(self, dsn, mailbox):
        self.dsn, self.mailbox, self.retry_at = dsn, mailbox, 0

    def run(self, fn, *args, **kwargs):
        if not self.mailbox or time.monotonic() < self.retry_at:
            return None
        try:
            with transaction(self.dsn) as cur:
                return fn(cur, self.mailbox, *args, **kwargs)
        except (psycopg2.errors.LockNotAvailable, psycopg2.errors.QueryCanceled) as exc:
            self.retry_at = time.monotonic() + 5
            log.warning('profile_observation_v1 unavailable (%s); observation window incomplete', type(exc).__name__)
            return None
        except Exception as exc:
            self.retry_at = time.monotonic() + 30
            log.warning('profile_observation_v1 unavailable (%s); observation window incomplete', type(exc).__name__)
            return None

    def alias(self, folder, validity, uid, *, reason='intake_pending'):
        return self.run(observe_alias, (folder, validity, uid), reason=reason)

    def note(self, ident, reason, **fields):
        if ident is not None:
            self.run(note_incomplete, ident, reason, **fields)


def note_incomplete(cur, mailbox, ident, reason, **fields):
    if not scope(cur, mailbox, lock=True):
        return
    previous = latest(cur, mailbox, ident)['reason']
    if previous in {'intake_pending','fetch_error','parse_error'} and previous != reason:
        snapshot(cur, mailbox, ident, 'partieel', reason, action='none' if reason in {'bypass','duplicate_unbound'} else None,
                 **fields)


def harvest_seen(writer, mailbox, folder, validity, entries, *, candidate_type='inbound'):
    """Observe the exact UID-generation found by existing EXAMINE/PEEK, never MIME identity."""
    if writer is None or not mailbox:
        return
    collector = getattr(writer, 'profile_collector', None)
    if isinstance(collector, Collector):
        collector.run(_harvest_batch, folder, validity, [entry['uid'] for entry in entries], candidate_type)


def _harvest_batch(cur, mailbox, folder, validity, uids, candidate_type):
    if not scope(cur, mailbox, lock=True):
        return
    if candidate_type == 'draft':
        return
    for uid in uids:
        observe_alias(cur, mailbox, (folder, validity, uid), reason=(
            'sent_provenance_unverified' if candidate_type == 'sent' else 'header_only'))
