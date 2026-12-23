"""Versioned shadow-only behavior. Never manufactures an alias or an assessed form."""
from calendar import monthrange
from collections import Counter
from datetime import datetime, timedelta, timezone
import logging
import os
import re
import threading
import time
import traceback

from psycopg2.extras import Json

from .imap_client import Mailbox
from .profile_learning import _comparison_valid
from .profile_observation import PILOT, digest, mid_digest, scope, transaction

log = logging.getLogger(__name__)
_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
CADENCE = 300
MAX_GAP = timedelta(seconds=450)
MAX_SCAN = timedelta(seconds=60)
SEPARATION = timedelta(hours=24)
THRESHOLD = 5
MAX_UIDS = 100000  # bounded full inventory, including the large physical Archive
MAX_ALIASES = 30000
MAX_CHANGES = 24
MAX_EVIDENCE = 5000
WEIGHTS = {'junk_first_seen': -1, 'junk_transition': -3, 'review_spam': -5,
           'archive_kept': 3, 'sent_reply': 1, 'review_valid': 0}
ROLE_FLAGS = {'archive': b'\\archive', 'junk': b'\\junk', 'trash': b'\\trash', 'sent': b'\\sent'}
LIST_LINE = re.compile(rb'\(([^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) ("[^"\\]*"|[^ "\\{}]+)')


class Incomplete(ValueError):
    pass


def now():
    return datetime.now(timezone.utc)


def discover(conn, fallback):
    if conn.capability()[0] != 'OK':
        raise Incomplete('capability')
    status, data = conn.list()
    if status != 'OK' or not data or len(data) > 256:
        raise Incomplete('list')
    physical = {}
    for item in data:
        m = LIST_LINE.fullmatch(item) if isinstance(item, bytes) else None
        if not m:
            raise Incomplete('list_syntax')
        flags = set(m[1].lower().split())
        if flags & {b'\\noselect', b'\\nonexistent', b'\\all', b'\\allmail'}:
            continue
        name = m[2].strip(b'"').decode('ascii')
        if name in physical:
            raise Incomplete('duplicate_folder')
        physical[name] = flags
    roles = {'inbox': 'INBOX'}
    for role, flag in ROLE_FLAGS.items():
        names = [name for name, flags in physical.items() if flag in flags]
        if len(names) > 1:
            raise Incomplete('ambiguous_role')
        roles[role] = names[0] if names else fallback.get(role)
    if fallback.get('review') in physical:
        roles['review'] = fallback['review']
    if any(name not in physical for name in roles.values()) or len(set(roles.values())) != len(roles):
        raise Incomplete('unqualified_roles')
    return roles


def membership(conn, *criteria):
    status, data = conn.uid('SEARCH', None, *criteria)
    if status != 'OK' or len(data or ()) != 1 or not isinstance(data[0], bytes):
        raise Incomplete('search')
    raw = data[0]
    if len(raw) > MAX_UIDS * 11 or (raw and not re.fullmatch(rb'[0-9]+(?: [0-9]+)*', raw)):
        raise Incomplete('search_syntax')
    uids = sorted(set(map(int, raw.split())))
    if len(uids) > MAX_UIDS or any(not 0 < uid < 2**32 for uid in uids):
        raise Incomplete('search_budget')
    return uids


def pack_uids(uids):
    """Lossless ranges for consecutive UID SEARCH results (no per-mail content)."""
    packed = []
    for uid in uids:
        if not packed:
            packed.append(uid)
        elif isinstance(packed[-1], list) and uid == packed[-1][1] + 1:
            packed[-1][1] = uid
        elif type(packed[-1]) is int and uid == packed[-1] + 1:
            packed[-1] = [packed[-1], uid]
        else:
            packed.append(uid)
    return packed


def expand_uids(packed):
    # Plain integer arrays from the first rollout are also a valid encoding.
    for item in packed:
        if type(item) is int:
            yield item
        else:
            yield from range(item[0], item[1] + 1)


def scan(box, fallback, known_trash=None, *, clock=now):
    started = clock()
    deadline = time.monotonic() + MAX_SCAN.total_seconds()
    roles = discover(box.conn, fallback)
    maps = {}
    for role, folder in roles.items():
        if role == 'trash':
            # R1: the pilot recognizes Trash as a role but never opens or queries it.
            continue
        if time.monotonic() >= deadline:
            raise Incomplete('deadline')
        left = clock()
        validity = box.select(folder, readonly=True)
        if type(validity) is not int or validity <= 0:
            raise Incomplete('uidvalidity')
        uids = membership(box.conn, 'ALL')
        if len(uids) > MAX_UIDS:
            raise Incomplete('uid_budget')
        maps[role] = [folder, validity, pack_uids(uids), left.isoformat(), clock().isoformat()]
        if role in {'junk', 'archive'}:
            deleted = membership(box.conn, 'DELETED')
            if set(deleted) - set(uids):
                raise Incomplete('target_membership_changed')
            maps[role][4] = clock().isoformat()
            maps[role].append({'deleted': pack_uids(deleted)})
    ended = clock()
    if ended < started or ended - started > MAX_SCAN or time.monotonic() >= deadline:
        raise Incomplete('scan_duration')
    return started, ended, maps


def generations(maps):
    return {role: tuple(row[:2]) for role, row in maps.items()}


def inventory(maps):
    return {role: {(folder, validity, uid) for uid in expand_uids(members)}
            for role, (folder, validity, members, *_times) in maps.items()}


def available_target(marker, uid):
    if isinstance(marker, dict):
        return uid not in expand_uids(marker['deleted'])
    return uid in expand_uids(marker)  # original persisted UNDELETED inventory


def contiguous(prior, started, maps):
    return (prior and prior['status'] != 'gap' and prior['ended_at'] < started
            and started - prior['started_at'] <= MAX_GAP
            and generations(prior['maps']) == generations(maps))


def trace(old, first, confirm, bindings):
    """Candidates from two comparisons; only exact P0 aliases can carry weight."""
    before, after, final = (inventory(p['maps']) for p in (old, first, confirm))
    live = set().union(*(v for k, v in after.items() if k != 'sent'))
    still = set().union(*(v for k, v in final.items() if k != 'sent'))
    previous = set().union(*(v for k, v in before.items() if k != 'sent'))
    unresolved = any(a not in bindings for a in previous - live)
    siblings = {}
    for alias, ident in bindings.items():
        siblings.setdefault(ident, set()).add(alias)
    for role, source_roles in (('junk', ('inbox',)), ('archive', ('inbox', 'review'))):
        markers = [p['maps'][role][5] for p in (first, confirm)]
        for target in sorted(after[role] - before[role]):
            ident = bindings.get(target)
            sources = siblings.get(ident, set()) - {target}
            matched = [(r, a) for r in source_roles for a in before.get(r, frozenset()) & sources]
            source = matched[0][1] if len(matched) == 1 else None
            if target not in final[role]:
                kind = 'returned_before_confirmation'
            elif not all(available_target(marker, target[2]) for marker in markers):
                kind = 'target_marked_deleted'
            elif not ident:
                kind = 'target_identity_unbound'
            elif sources & (live | still):
                kind = 'concurrent_copy'
            elif source and sources & previous == {source}:
                kind = 'junk_transition' if role == 'junk' else 'archive_kept'
            elif role == 'junk' and not sources and not unresolved:
                # Even an absent previously known source alias is ambiguous here.
                kind = 'junk_first_seen'
            else:
                kind = 'source_route_unproven'
            yield role, target, source, ident, kind


def shape(snapshot):
    comparison = snapshot.get('comparison')
    if not (snapshot.get('quality') == 'vergelijkbaar' and not snapshot.get('veto')
            and snapshot.get('comparison_version') == 'profile_match_v1'
            and snapshot.get('sender_digest') and _comparison_valid(comparison)):
        return None
    # The model's verdict and explanation are neither a vote nor a similarity input.
    return {k: v for k, v in comparison.items() if k not in {'model', 'model_reason_class'}}


def earliest(at):
    return at.replace(year=at.year - 1, day=min(at.day, monthrange(at.year - 1, at.month)[1]))


def spaced(rows):
    rows = sorted(rows, key=lambda r: r['starts_at'])
    earliest_end = None
    # Callers pass cap() output and therefore unique delivery IDs.
    for row in rows:
        if earliest_end is not None and row['starts_at'] - earliest_end >= SEPARATION:
            return True
        if earliest_end is None or row['ends_at'] < earliest_end:
            earliest_end = row['ends_at']
    return False


def cap(rows, *, by_poll):
    selected, deliveries, polls = [], set(), set()
    # First choose the strongest source per original delivery. A weaker source
    # must not fill another interval if the strongest source loses the poll cap.
    rows = sorted(rows, key=lambda r: (-abs(r['weight']), r['available_at'], r['event_id']))
    for row in rows:
        ident, poll = row['observation_id'], row.get('interval_id', row['poll_id'])
        if ident in deliveries:
            continue
        deliveries.add(ident)
        if by_poll and poll in polls:
            continue
        if by_poll and poll is None:
            continue
        polls.add(poll)
        selected.append(row)
    return selected


def evaluate(current, events, delivered_at, *, is_inbox, stopped=False):
    detail = {'threshold': {'N': THRESHOLD, 'deliveries': 2, 'separation_seconds': 86400,
                            'window_months': 12, 'per_poll': 1}, 'projections': {}}
    form = shape(current)
    veto = current.get('veto') or ('independent_risk' if form and (form['payment'] or
                      any(v.startswith('payment:') or v.endswith(':hard') for v in form['risk'])) else None)
    veto = veto or ('shape_stopped' if stopped else None) or ('comparison_incomplete' if form is None else None)
    veto = veto or ('delivery_order_unproven' if delivered_at is None else None)
    veto = veto or ('not_current_inbox' if not is_inbox else None)
    if veto:
        return 'veto', veto, None, [], detail
    assert form is not None and delivered_at is not None
    rows = [r for r in events if r['observation_id'] != current['observation_id']
            and r['sender_digest'] == current['sender_digest'] and shape(r) == form
            and r['delivered_at'] < delivered_at and r['available_at'] < delivered_at
            and r['ends_at'] < delivered_at and not r.get('withdrawn')]
    neg = [r for r in rows if r['weight'] < 0]
    pos = [r for r in rows if r['weight'] > 0 or r['kind'] == 'review_valid']
    if neg and pos:
        return 'veto', 'conflicting_evidence', None, sorted(r['event_id'] for r in neg+pos), detail
    chosen = None
    start = earliest(delivered_at)
    for projection in ('sender', 'campaign'):
        if projection == 'campaign' and (not current['subject_class'] or ':l0:' not in form['coarse']):
            # P0 records list presence, not the exact List-ID.
            continue
        group = [r for r in rows if start <= r['starts_at'] and (projection == 'sender'
                 or r['subject_class'] == current['subject_class'])]
        negative = cap((r for r in group if r['weight'] < 0), by_poll=True)
        positive = cap((r for r in group if r['weight'] > 0), by_poll=projection == 'campaign')
        archives = [r for r in positive if r['kind'] == 'archive_kept']
        stable = spaced(archives)
        n = -sum(r['weight'] for r in negative)
        separated = spaced(negative)
        ids = [r['event_id'] for r in negative]
        detail['projections'][projection] = {
            'N': n, 'P': sum(r['weight'] for r in positive), 'negative_deliveries': len(negative),
            'positive_deliveries': len(positive), 'separated': separated, 'evidence_ids': ids,
            'positive_ids': [r['event_id'] for r in positive], 'admitted': dict(Counter(r['kind'] for r in group)),
            'negative_intervals': [r.get('interval_id', r['poll_id']) for r in negative],
            'archive': 'stable' if stable else 'provisional' if archives else None,
            'positive_hint': bool(positive) if projection == 'sender' else stable and len(positive) >= 3,
        }
        if chosen is None and n >= THRESHOLD and separated:
            chosen = projection
    if chosen:
        return 'would_flag_spam', None, chosen, detail['projections'][chosen]['evidence_ids'], detail
    return 'no_match', None, None, [], detail


def _bounded(cur, sql, params, limit):
    cur.execute(sql + ' LIMIT %s', (*params, limit + 1))
    rows = cur.fetchall()
    if len(rows) > limit:
        raise Incomplete('storage_budget')
    return rows


def _polls(cur, mailbox):
    cur.execute('SELECT * FROM profile_behavior_poll WHERE mailbox=%s ORDER BY poll_id DESC LIMIT 3', (mailbox,))
    return cur.fetchall()


def _aliases(cur, mailbox):
    rows = _bounded(cur, '''SELECT folder,uidvalidity,uid,observation_id FROM profile_delivery_alias
                             WHERE mailbox=%s''', (mailbox,), MAX_ALIASES)
    return {(r['folder'], r['uidvalidity'], r['uid']): r['observation_id'] for r in rows}


def _observations(cur, mailbox, ids):
    cur.execute('''SELECT d.observation_id,d.delivered_at,d.edge_auth,o.*,
                        EXISTS(SELECT FROM profile_reconciliation r WHERE r.mailbox=d.mailbox
                               AND r.observation_id=d.observation_id
                               AND r.reason IN ('source_identity_conflict','action_source_replay_conflict')) AS conflict,
                        EXISTS(SELECT FROM profile_source_window w WHERE w.mailbox=d.mailbox
                               AND w.namespace=d.source_namespace AND w.start_at<=d.delivered_at
                               AND w.end_at>d.delivered_at AND w.status='complete') AS qualified
                   FROM profile_delivery d JOIN profile_scope s ON s.mailbox=d.mailbox
                   JOIN LATERAL (SELECT * FROM profile_observation o WHERE o.mailbox=d.mailbox
                        AND o.observation_id=d.observation_id ORDER BY o.snapshot_id DESC LIMIT 1) o ON true
                  WHERE d.mailbox=%s AND d.observation_id=ANY(%s) AND d.disposition='stored'
                    AND d.source_namespace=s.delivery_namespace''', (mailbox, list(ids)))
    return {r['observation_id']: r for r in cur.fetchall()}


def qualified(row, cutoff):
    form = shape(row) if row else None
    return bool(form and row['qualified'] and not row['conflict'] and row['delivered_at'] > cutoff
                and form['auth'] == row['edge_auth'])


def _event(cur, mailbox, poll, kind, reason, *, lower, upper, key, row=None,
           source=None, target=None, evidence=None, inbox_audit=None):
    weight = WEIGHTS.get(kind, 0)
    cur.execute('''INSERT INTO profile_behavior_event(mailbox,poll_id,event_key,kind,reason,
                   starts_at,ends_at,weight,observation_id,snapshot_id,evidence_id,source_alias,target_alias,inbox_audit)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (mailbox,event_key) DO NOTHING''',
                (mailbox, poll['poll_id'], digest(key), kind, reason, lower, upper, weight,
                 row and row['observation_id'], row and row['snapshot_id'], evidence,
                 Json(list(source)) if source else None, Json(list(target)) if target else None, inbox_audit))


def _own_junk(cur, mailbox, row, aliases, limit):
    cur.execute("SELECT to_regclass('profile_manual_portal') IS NOT NULL AS installed")
    if cur.fetchone()['installed']:
        cur.execute('''SELECT a.manual_mid,a.status,s.observation_id FROM profile_action_outbox a
                       LEFT JOIN profile_decision_source s ON (s.mailbox,s.uidvalidity,s.uid)=
                        (a.mailbox,a.manual_uidvalidity,a.manual_uid)
                       WHERE a.mailbox=%s AND a.effective_action='spam_to_junk' AND a.created_at<%s
                         AND a.status NOT IN ('no_effect','failed') AND (s.observation_id=%s
                              OR a.status IN ('applying','copy_verified','uncertain'))''',
                    (mailbox, limit, (row or {}).get('observation_id')))
        for action in cur.fetchall():
            if (action['observation_id'] is not None and action['observation_id']==(row or {}).get('observation_id')
                    or mid_digest(action['manual_mid'])==(row or {}).get('mid_digest')):
                return True
    cur.execute('''SELECT EXISTS(SELECT FROM profile_action_outbox a JOIN profile_decision_source s
                       ON s.mailbox=a.mailbox AND s.source_key=a.source_key
                       WHERE a.mailbox=%s AND s.observation_id=%s AND a.created_at<%s
                       AND a.effective_action='move') AS uncertain_move''',
                (mailbox, (row or {}).get('observation_id'), limit))
    if cur.fetchone()['uncertain_move']:
        return True
    # The pilot's only shipped write path to Junk is a committed human intent.
    # Check the intent, not just success receipts: a lost ACK is not external proof.
    rows = _bounded(cur, '''SELECT mid,source_folder,uidvalidity,uid FROM card_action
                    WHERE mailbox=%s AND action='junk' AND used_at<%s''', (mailbox, limit), MAX_EVIDENCE)
    for action in rows:
        exact = (action['source_folder'], action['uidvalidity'], action['uid'])
        mid = mid_digest(action['mid'])
        if exact in aliases or (mid and mid == (row or {}).get('mid_digest')):
            return True
        if not all(exact) and (not action['mid'] or not (row or {}).get('mid_digest')):
            return True  # possibly matching legacy intent or unavailable identity
    return False


def _inbox_audit(cur, mailbox, row, source, lower, upper):
    if row['ordinary_action'] is None:
        return 'not_assessed'
    if row['recorded_at'] >= lower:
        return 'flag_or_order_unknown'
    cur.execute('''SELECT EXISTS(SELECT FROM profile_action_policy WHERE mailbox=%s AND recorded_at<%s) AS p1,
                          EXISTS(SELECT FROM mail WHERE mailbox=%s AND uidvalidity=%s AND uid=%s
                                 AND status='classified' AND first_seen<extract(epoch FROM %s)) AS judged,
                          EXISTS(SELECT FROM card_action WHERE mailbox=%s AND used_at<%s
                            AND action NOT IN ('review_spam','review_valid','review_valid_anchor','review_valid_link_host','review_valid_sister_domain','review_valid_learn','review_valid_no_learn','review_self')
                            AND (source_folder IS NULL OR (source_folder,uidvalidity,uid)=(%s,%s,%s))) AS legacy''',
                (mailbox, lower, mailbox, *source[1:], lower, mailbox, upper, *source))
    audit = cur.fetchone()
    if not audit['judged']:
        return 'not_assessed'
    if not audit['p1'] or audit['legacy']:
        return 'flag_or_order_unknown'
    cur.execute('''SELECT a.status,r.recorded_at FROM profile_action_outbox a
                    JOIN profile_decision_source s ON (s.mailbox,s.source_key)=(a.mailbox,a.source_key)
                    LEFT JOIN profile_action_receipt r ON r.action_id=a.action_id
                    WHERE s.mailbox=%s AND s.observation_id=%s AND a.created_at<%s''',
                (mailbox, row['observation_id'], upper))
    actions = cur.fetchall()
    if any(a['status'] == 'succeeded' and a['recorded_at'] and a['recorded_at'] < lower for a in actions):
        return 'already_flagged_or_reviewed'
    if any(a['status'] not in {'failed','no_effect'} or not a['recorded_at'] or a['recorded_at'] >= lower
           for a in actions):
        return 'flag_or_order_unknown'
    return 'missed_flag' if row['ordinary_action'] == 'none' and not actions else 'flag_not_executed'


def _mail_events(cur, mailbox, config, poll, old, first, bindings):
    candidates = list(trace(old, first, poll, bindings))
    if len(candidates) > MAX_CHANGES:
        raise Incomplete('candidate_budget')
    rows = _observations(cur, mailbox, {item[3] for item in candidates if item[3]})
    for role, target, source, ident, kind in candidates:
        row = rows.get(ident)
        reason = kind
        if kind in WEIGHTS:
            if row is None or not qualified(row, poll['epoch_at']) or row['recorded_at'] > first['ended_at']:
                reason = 'incoming_identity_or_form_unqualified'
            elif kind == 'junk_first_seen' and not old['ended_at'] < row['delivered_at'] <= first['ended_at']:
                reason = 'origin_or_seed_unproven'
            elif kind != 'junk_first_seen' and row['delivered_at'] >= old['started_at']:
                reason = 'source_order_unproven'
            elif role == 'junk' and _own_junk(cur, mailbox, row,
                       {a for a, i in bindings.items() if i == ident}, poll['ended_at']):
                reason = 'own_or_uncertain_execution'
            elif role == 'archive' and not config['archive_qualified']:
                reason = 'archive_automation_unqualified'
        inbox_audit = (_inbox_audit(cur, mailbox, row, source, old['started_at'], first['ended_at'])
                       if row and source and source[0] == 'INBOX' and reason == kind == 'junk_transition' else None)
        _event(cur, mailbox, poll, kind if reason == kind and kind in WEIGHTS else 'unknown', reason,
               lower=old['started_at'], upper=first['ended_at'], key=['map', list(target)],
               row=row, source=source, target=target, inbox_audit=inbox_audit)


def _human_events(cur, mailbox, poll, cutoff):
    # P0 has already validated the receipt/action/audit (or verified manual Sent).
    # Never re-bind via Message-ID or a more recent assessment.
    rows = _bounded(cur, '''SELECT e.*,o.quality,o.veto,o.sender_digest,o.comparison_version,o.comparison,
                                  o.recorded_at,d.delivered_at
                  FROM profile_evidence e JOIN profile_observation o USING(mailbox,observation_id,snapshot_id)
                  JOIN profile_delivery d USING (mailbox,observation_id)
                  WHERE e.mailbox=%s AND e.source_at>%s AND e.available_at<%s
                    AND e.source_at>=o.recorded_at AND d.delivered_at>%s AND d.delivered_at<e.source_at
                    AND ((e.support='explicit' AND e.source_contract IN ('review_v2','review_v3','review_v4')
                          AND e.decision_id IS NOT NULL AND e.actor_digest ~ '^[0-9a-f]{64}$'
                          AND e.verdict IN ('spam','valid') AND e.reason='portal_explicit')
                      OR (e.support='sent_reply' AND e.source_contract='sent_reply'
                          AND e.reason='verified_submission' AND e.verdict='valid'))
                    AND NOT EXISTS(SELECT FROM profile_behavior_event b
                                   WHERE b.mailbox=e.mailbox AND b.evidence_id=e.evidence_id)
                  ORDER BY e.available_at,e.evidence_id''', (mailbox, cutoff, poll['started_at'], cutoff), 128)
    qualified_obs = _observations(cur, mailbox, {r['observation_id'] for r in rows})
    for r in rows:
        latest = qualified_obs.get(r['observation_id'])
        if not qualified(latest, cutoff) or not shape(r) or shape(r) != shape(latest):
            continue
        kind = 'sent_reply' if r['support'] == 'sent_reply' else 'review_' + r['verdict']
        _event(cur, mailbox, poll, kind, 'p0_committed', lower=r['source_at'], upper=r['source_at'],
               key=['p0', r['evidence_id']], evidence=r['evidence_id'], row=r)


def _score(cur, mailbox, poll, prior, bindings):
    cur.execute("SELECT to_regclass('profile_manual_correction') IS NOT NULL AS installed")
    correction = '''OR EXISTS (SELECT FROM profile_evidence e JOIN profile_action_outbox a
                             ON (a.mailbox,a.decision_id)=(e.mailbox,e.decision_id)
                           JOIN profile_manual_correction x ON (x.mailbox,x.original_action_id)=(a.mailbox,a.action_id)
                           WHERE e.mailbox=b.mailbox AND e.evidence_id=b.evidence_id AND e.source_contract='review_v4'
                             AND e.verdict='spam' AND a.effective_action='spam_to_junk')''' if cur.fetchone()['installed'] else ''
    maps = inventory(poll['maps'])
    inbox = {bindings[a] for a in maps['inbox'] if a in bindings}
    junk = {bindings[a] for a in maps['junk'] if a in bindings}
    # Restrict work to snapshots not previously evaluated and deliveries known
    # to be later than this observation epoch. No backlog or replay effects.
    cur.execute('''SELECT o.observation_id FROM profile_delivery d JOIN LATERAL
                      (SELECT * FROM profile_observation o WHERE o.mailbox=d.mailbox AND o.observation_id=d.observation_id
                       ORDER BY snapshot_id DESC LIMIT 1) o ON true
                     WHERE d.mailbox=%s AND d.observation_id=ANY(%s)
                       AND d.delivered_at>%s AND d.delivered_at<=%s AND NOT EXISTS (SELECT FROM profile_behavior_shadow s
                         WHERE s.mailbox=o.mailbox AND s.snapshot_id=o.snapshot_id)
                   ORDER BY o.observation_id LIMIT %s''', (mailbox, sorted(inbox), poll['epoch_at'], poll['ended_at'], MAX_CHANGES))
    ids = [r['observation_id'] for r in cur.fetchall()]
    ambiguous = any(a not in bindings for a in maps['junk'] - inventory(prior['maps'])['junk'])
    for current in _observations(cur, mailbox, ids).values():
        at = current['delivered_at'] if qualified(current, poll['epoch_at']) else None
        rows, stopped = [], False
        # A subsequent worker round read the event's poll in a committed
        # transaction before starting IMAP. Require that conservative bound,
        # not merely the original INSERT statement's clock timestamp.
        if at and at <= poll['ended_at']:
            rows = _bounded(cur, '''SELECT b.*,o.quality,o.veto,o.sender_digest,o.subject_class,o.comparison,
                              o.comparison_version,d.delivered_at,
                       (SELECT p.poll_id FROM profile_behavior_poll p WHERE p.mailbox=b.mailbox
                            AND p.status='complete' AND p.started_at>=b.ends_at-interval '60 seconds'
                            AND p.ended_at>=b.ends_at AND p.poll_id<=b.poll_id
                            ORDER BY p.started_at LIMIT 1) AS interval_id,
                       (EXISTS(SELECT FROM profile_behavior_event w WHERE w.mailbox=b.mailbox
                              AND w.kind='withdraw' AND w.refers_to=b.event_id)
                        OR EXISTS(SELECT FROM profile_evidence_stop s WHERE s.mailbox=b.mailbox
                              AND s.evidence_id=b.evidence_id AND s.effective_at<=clock_timestamp())
                        ''' + correction + ''') AS withdrawn
                      FROM profile_behavior_event b JOIN profile_observation o USING(mailbox,observation_id,snapshot_id)
                      JOIN profile_delivery d USING(mailbox,observation_id)
                      WHERE b.mailbox=%s AND o.sender_digest=%s AND b.kind=ANY(%s)
                        AND b.available_at<%s AND d.delivered_at<%s
                        AND NOT EXISTS(SELECT FROM profile_reconciliation r WHERE r.mailbox=b.mailbox
                             AND r.observation_id=b.observation_id AND r.reason IN
                             ('source_identity_conflict','action_source_replay_conflict'))
                        AND EXISTS(SELECT FROM profile_behavior_poll p WHERE p.mailbox=b.mailbox
                             AND p.poll_id>b.poll_id AND p.poll_id<=%s AND p.started_at<%s)''',
                      (mailbox, current['sender_digest'], list(WEIGHTS), at, at, prior['poll_id'], at), MAX_EVIDENCE)
            cur.execute('''SELECT EXISTS(SELECT FROM profile_evidence_stop s WHERE s.mailbox=%s
                            AND s.sender_digest=%s AND s.comparison_version=%s AND s.comparison_digest=%s
                            AND s.effective_at<=clock_timestamp()) OR EXISTS(
                            SELECT FROM profile_behavior_event s JOIN profile_behavior_event b
                              ON b.mailbox=s.mailbox AND b.event_id=s.refers_to
                            JOIN profile_observation o ON o.snapshot_id=b.snapshot_id AND o.mailbox=b.mailbox
                            WHERE s.mailbox=%s AND s.kind='stop_shape' AND o.sender_digest=%s
                              AND o.comparison_version=%s AND o.comparison_digest=%s) AS stopped''',
                        (mailbox, current['sender_digest'], current['comparison_version'], current['comparison_digest'])*2)
            stopped = cur.fetchone()['stopped']
        result, veto, project, proof, detail = evaluate(current, rows, at,
                    is_inbox=not ambiguous and current['observation_id'] not in junk, stopped=stopped)
        cur.execute('''INSERT INTO profile_behavior_shadow(mailbox,observation_id,snapshot_id,poll_id,as_of,
                     result,veto,projection,evidence_ids,detail,hypothetical_destination)
                     VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
                    (mailbox, current['observation_id'], current['snapshot_id'], poll['poll_id'], at or poll['ended_at'],
                     result, veto, project, proof, Json(detail), 'AI Reviewed' if project else None))


def apply_round(cur, mailbox, expected, started, ended, maps, bindings_at_start):
    if not scope(cur, mailbox, lock=True):
        return None
    prior = _polls(cur, mailbox)
    previous = prior[0] if prior else None
    if (previous and previous['poll_id'] or None) != expected:
        return None  # overlapping worker/replay is not a new poll
    config = _pilot_config(cur, mailbox)
    if not config or started <= config['cutoff']:
        return None
    adjacent = bool(previous and maps and contiguous(previous, started, maps) and previous['epoch_at'] >= config['cutoff'])
    cur.execute('''INSERT INTO profile_behavior_poll(mailbox,started_at,ended_at,epoch_at,status,maps)
                   VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING *''',
                (mailbox, started, ended, previous['epoch_at'] if adjacent and previous else ended,
                 'complete' if adjacent else 'anchor' if maps else 'gap', Json(maps)))
    poll = cur.fetchone()
    if poll and adjacent and previous:
        bindings = _aliases(cur, mailbox)
        stable = {a: ident for a, ident in bindings.items() if bindings_at_start.get(a) == ident}
        if len(prior) >= 2 and previous['status'] == 'complete' and prior[1]['epoch_at'] == poll['epoch_at']:
            _mail_events(cur, mailbox, config, poll, prior[1], previous, stable)
        _human_events(cur, mailbox, poll, poll['epoch_at'])
        _score(cur, mailbox, poll, previous, stable)
    return poll and poll['status']


def _pilot_config(cur, mailbox):
    cur.execute('SELECT * FROM profile_behavior_pilot WHERE mailbox=%s AND active', (mailbox,))
    return cur.fetchone()


def run_round(dsn, imap, review):
    mailbox = imap.mailbox
    with transaction(dsn, readonly=True, statement_timeout_ms=5000, lock_timeout_ms=1000) as cur:
        config = _pilot_config(cur, mailbox) if scope(cur, mailbox) else None
        if not config:
            return None
        previous = _polls(cur, mailbox)
        known = {}
        bindings = _aliases(cur, mailbox)
        for folder, uv, uid in bindings:
            known.setdefault((folder, uv), []).append(uid)
    expected = previous[0]['poll_id'] if previous else None
    fallback = dict(config['folders'], review=review)
    box = Mailbox(imap.host, imap.port, mailbox, imap.password, timeout=5)
    started = now()
    try:
        box.connect()
        started, ended, maps = scan(box, fallback, known)
    except Incomplete as exc:
        log.warning('behavior_v1 IMAP gap (%s)', str(exc))  # fixed local reason codes only
        ended, maps = now(), {}
    except Exception as exc:
        log.warning('behavior_v1 IMAP gap (%s)', type(exc).__name__)
        ended, maps = now(), {}
    finally:
        box.close()
    with transaction(dsn, statement_timeout_ms=5000, lock_timeout_ms=1000) as cur:
        return apply_round(cur, mailbox, expected, started, ended, maps, bindings)


def _enrolled(dsn, mailbox):
    if not dsn or not mailbox:
        return False
    try:
        with transaction(dsn, readonly=True) as cur:
            cur.execute("SELECT to_regclass('profile_behavior_pilot') IS NOT NULL AS ok")
            if not cur.fetchone()['ok']:
                return False
            cur.execute("SELECT 1 FROM profile_behavior_pilot WHERE mailbox=%s", (mailbox,))
            return bool(cur.fetchone())
    except Exception:
        return False


def _safe_exc_location(exc):
    """Non-PII diagnostic location (basename:lineno in func) from an exception traceback."""
    try:
        tb = getattr(exc, '__traceback__', None)
        if tb is None:
            return 'unknown'
        frames = traceback.extract_tb(tb)
        if not frames:
            return 'unknown'
        chosen = frames[-1]
        for frame in reversed(frames):
            if os.path.abspath(frame.filename).startswith(_PKG_DIR + os.sep):
                chosen = frame
                break
        return f'{os.path.basename(chosen.filename)}:{chosen.lineno} in {chosen.name}'
    except Exception:
        return 'unknown'


def start(dsn, imap, review):
    mailbox = getattr(imap, 'mailbox', '')
    if not dsn or not mailbox or not _enrolled(dsn, mailbox):
        return None
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            started = time.monotonic()
            try:
                status = run_round(dsn, imap, review)
                if status:
                    log.info('behavior_v1 observation=%s (shadow only)', status)
            except Exception as exc:
                log.warning(
                    'behavior_v1 unavailable (%s at %s), no advice committed',
                    type(exc).__name__,
                    _safe_exc_location(exc),
                )
            stop.wait(max(0, CADENCE - (time.monotonic() - started)))

    threading.Thread(target=loop, name='profile-behavior-shadow', daemon=True).start()
    return stop
