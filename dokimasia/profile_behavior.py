"""Versioned shadow-only behavior. Never manufactures an alias or an assessed form."""
from calendar import monthrange
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import logging
import os
import re
import threading
import time
import traceback

from psycopg2.extras import Json

from . import baseline as _baseline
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
_CUSTOM_LEARNING_KEY = '_custom_learning'
MAX_APPROVED_LEARNING_FOLDERS = 5
MAX_CUSTOM_PEEK_BYTES = 10 * 1024 * 1024
WEIGHTS = {'junk_first_seen': -1, 'junk_transition': -3, 'review_spam': -5,
           'archive_kept': 3, 'sent_reply': 1, 'review_valid': 0}
ROLE_FLAGS = {'archive': b'\\archive', 'junk': b'\\junk', 'trash': b'\\trash', 'sent': b'\\sent'}
LIST_LINE = re.compile(rb'\(([^)]*)\) (?:"(?:[^"\\]|\\.)*"|NIL) ("[^"\\]*"|[^ "\\{}]+)')


class Incomplete(ValueError):
    pass


def now():
    return datetime.now(timezone.utc)


def discover(conn, fallback, *, strict: bool = True):
    if conn.capability()[0] != 'OK':
        raise Incomplete('capability')
    status, data = conn.list()
    if status != 'OK' or not data or len(data) > 256:
        raise Incomplete('list')
    physical = {}
    for item in data:
        m = LIST_LINE.fullmatch(item) if isinstance(item, bytes) else None
        if not m:
            if strict:
                raise Incomplete('list_syntax')
            continue
        flags = set(m[1].lower().split())
        if flags & {b'\\noselect', b'\\nonexistent', b'\\all', b'\\allmail'}:
            continue
        raw_name = m[2].strip(b'"')
        try:
            name = raw_name.decode('ascii')
        except UnicodeDecodeError:
            if strict:
                raise Incomplete('list_syntax')
            continue
        if name in physical:
            if strict:
                raise Incomplete('duplicate_folder')
            continue
        physical[name] = flags
    roles = {'inbox': 'INBOX'}
    for role, flag in ROLE_FLAGS.items():
        names = [name for name, flags in physical.items() if flag in flags]
        if len(names) > 1:
            if strict:
                raise Incomplete('ambiguous_role')
            names = [names[0]]
        if names:
            roles[role] = names[0]
        else:
            fb = fallback.get(role)
            if isinstance(fb, (list, tuple)):
                fb = next((cand for cand in fb if cand in physical), None)
            if fb and (strict or fb in physical):
                roles[role] = fb
            elif strict:
                roles[role] = fb
    if fallback.get('review') in physical:
        roles['review'] = fallback['review']
    if strict:
        if any(name not in physical for name in roles.values()) or len(set(roles.values())) != len(roles):
            raise Incomplete('unqualified_roles')
    else:
        if 'INBOX' not in physical or not ({'junk', 'archive'} & set(roles)):
            raise Incomplete('unqualified_roles')
        # Ensure distinct physical folder names (never map two roles to the same folder).
        seen_names = {'INBOX'}
        for role in list(roles):
            if role == 'inbox':
                continue
            if roles[role] in seen_names or roles[role] not in physical:
                roles.pop(role, None)
            else:
                seen_names.add(roles[role])
        if not ({'junk', 'archive'} & set(roles)):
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


def scan(box, fallback, known_trash=None, *, clock=now, strict: bool = True):
    started = clock()
    deadline = time.monotonic() + MAX_SCAN.total_seconds()
    roles = discover(box.conn, fallback, strict=strict)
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


_UID_FETCH_RE = re.compile(rb'UID\s+(\d+)', re.IGNORECASE)


def peek_message_ids(box, targets) -> dict[tuple[str, int, int], tuple[str, str]]:
    """Read-only BODY.PEEK[HEADER.FIELDS (MESSAGE-ID FROM)] for up to MAX_CHANGES targets.

    Never sets \\Seen and never fetches message bodies. Returns ``{(folder, uv, uid): (mid, from_addr)}``.
    """
    from email.parser import BytesHeaderParser
    from email.utils import parseaddr
    if not targets:
        return {}
    by_folder: dict[tuple[str, int], list[int]] = {}
    count = 0
    for folder, uv, uid in targets:
        if count >= MAX_CHANGES:
            break
        by_folder.setdefault((folder, int(uv)), []).append(int(uid))
        count += 1
    out: dict[tuple[str, int, int], tuple[str, str]] = {}
    parser = BytesHeaderParser()
    for (folder, uv), uids in by_folder.items():
        try:
            cur_uv = box.select(folder, readonly=True)
        except Exception:
            continue
        if cur_uv != uv:
            continue
        uid_set = ','.join(str(u) for u in sorted(set(uids)))
        try:
            status, data = box.conn.uid('FETCH', uid_set, '(UID BODY.PEEK[HEADER.FIELDS (MESSAGE-ID FROM)])')
        except Exception:
            continue
        if status != 'OK' or not data:
            continue
        for item in data:
            if not isinstance(item, tuple) or len(item) < 2:
                continue
            meta, header_bytes = item[0], item[1]
            if not isinstance(meta, (bytes, bytearray)) or not isinstance(header_bytes, (bytes, bytearray)):
                continue
            m = _UID_FETCH_RE.search(bytes(meta))
            if not m:
                continue
            uid = int(m.group(1))
            parsed = parser.parsebytes(bytes(header_bytes))
            mids = [v.strip() for v in parsed.get_all('Message-ID', []) if v and v.strip()]
            from_hdrs = [v.strip() for v in parsed.get_all('From', []) if v and v.strip()]
            if len(mids) != 1 or len(from_hdrs) != 1:
                continue
            _, parsed_addr = parseaddr(from_hdrs[0])
            parsed_addr = (parsed_addr or '').strip().lower()
            if not parsed_addr or '@' not in parsed_addr:
                continue
            out[(folder, uv, uid)] = (mids[0], parsed_addr)
    return out


_RFC822_SIZE_RE = re.compile(rb'RFC822\.SIZE\s+(\d+)', re.IGNORECASE)


def peek_custom_learning_targets(
    box,
    targets,
    *,
    max_bytes: int = MAX_CUSTOM_PEEK_BYTES,
) -> dict[tuple[str, int, int], tuple[str, str, str]]:
    """Read-only header + bounded raw SHA-256 peek for confirmed approved_learning targets.

    Uses EXAMINE + BODY.PEEK[] (never sets \\Seen). Returns ``{(folder, uv, uid): (mid, from_addr, raw_sha256)}``.
    """
    from email.parser import BytesHeaderParser
    from email.utils import parseaddr
    if not targets:
        return {}
    by_folder: dict[tuple[str, int], list[int]] = {}
    count = 0
    for folder, uv, uid in targets:
        if count >= MAX_CHANGES:
            break
        by_folder.setdefault((folder, int(uv)), []).append(int(uid))
        count += 1
    out: dict[tuple[str, int, int], tuple[str, str, str]] = {}
    parser = BytesHeaderParser()
    for (folder, uv), uids in by_folder.items():
        try:
            cur_uv = box.select(folder, readonly=True)
        except Exception:
            continue
        if cur_uv != uv:
            continue
        uid_set = ','.join(str(u) for u in sorted(set(uids)))
        try:
            status, data = box.conn.uid(
                'FETCH', uid_set, '(UID RFC822.SIZE BODY.PEEK[HEADER.FIELDS (MESSAGE-ID FROM)])'
            )
        except Exception:
            continue
        if status != 'OK' or not data:
            continue
        parsed_headers: dict[int, tuple[str, str, int | None]] = {}
        for item in data:
            if not isinstance(item, tuple) or len(item) < 2:
                continue
            meta, header_bytes = item[0], item[1]
            if not isinstance(meta, (bytes, bytearray)) or not isinstance(header_bytes, (bytes, bytearray)):
                continue
            m = _UID_FETCH_RE.search(bytes(meta))
            if not m:
                continue
            uid = int(m.group(1))
            sz_m = _RFC822_SIZE_RE.search(bytes(meta))
            msg_size = int(sz_m.group(1)) if sz_m else None
            parsed = parser.parsebytes(bytes(header_bytes))
            mids = [v.strip() for v in parsed.get_all('Message-ID', []) if v and v.strip()]
            from_hdrs = [v.strip() for v in parsed.get_all('From', []) if v and v.strip()]
            if len(mids) != 1 or len(from_hdrs) != 1:
                continue
            _, parsed_addr = parseaddr(from_hdrs[0])
            parsed_addr = (parsed_addr or '').strip().lower()
            if not parsed_addr or '@' not in parsed_addr:
                continue
            parsed_headers[uid] = (mids[0], parsed_addr, msg_size)
        for uid, (mid, parsed_addr, msg_size) in parsed_headers.items():
            raw_sha = ''
            if msg_size is None or msg_size <= max_bytes:
                try:
                    r_st, r_data = box.conn.uid('FETCH', str(uid), '(BODY.PEEK[])')
                    if r_st == 'OK' and r_data:
                        for r_item in r_data:
                            if isinstance(r_item, tuple) and len(r_item) >= 2 and isinstance(r_item[1], (bytes, bytearray)):
                                raw_b = bytes(r_item[1])
                                if len(raw_b) <= max_bytes:
                                    raw_sha = hashlib.sha256(raw_b).hexdigest()
                                break
                except Exception:
                    raw_sha = ''
            out[(folder, uv, uid)] = (mid, parsed_addr, raw_sha)
    return out


def generations(maps):
    return {role: tuple(row[:2]) for role, row in maps.items() if role != _CUSTOM_LEARNING_KEY}


def inventory(maps):
    return {role: {(folder, validity, uid) for uid in expand_uids(members)}
            for role, row in maps.items()
            if role != _CUSTOM_LEARNING_KEY
            for folder, validity, members, *_times in (row,)}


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


_ARCHIVE_VETO_SIGNALS = frozenset({
    'dmarc_fail', 'spf_fail_dkim_not_pass', 'foreign_brand_dkim_fail',
    'own_address_spoof', 'payment_iban_changed', 'unanchored_iban',
    'unanchored_or_changed_iban', 'virustotal_malicious',
    'openphish_host', 'human_blocked', 'weaponized_attachment_active_content',
})

MIN_HUMAN_ARCHIVE_DWELL_S = 15.0
AUTOMATED_ARCHIVE_BURST_SENDERS = 5
_PORTAL_VALID_CHOICES = (
    'review_valid', 'review_valid_anchor', 'review_valid_link_host',
    'review_valid_sister_domain', 'review_valid_learn',
)


def _confirmed_targets(old_maps, first_maps, cur_maps):
    """Confirmed new targets in junk/archive across old -> first -> current."""
    before, after, final = inventory(old_maps), inventory(first_maps), inventory(cur_maps)
    targets = []
    for role in ('junk', 'archive'):
        if role not in before or role not in after or role not in final:
            continue
        markers = [first_maps[role][5], cur_maps[role][5]]
        for target in sorted(after[role] - before[role]):
            if target not in final[role]:
                continue
            if not all(available_target(marker, target[2]) for marker in markers):
                continue
            targets.append((role, target))
    return targets


def _own_junk_unified(cur, mailbox, mid, limit):
    """True when Dokimasia itself moved this Message-ID to Junk via portal/card intent."""
    if not mid:
        return False
    cur.execute(
        '''SELECT EXISTS(
               SELECT 1 FROM profile_action_outbox a
                WHERE a.mailbox=%s AND a.effective_action='spam_to_junk'
                  AND a.created_at<%s AND a.status NOT IN ('no_effect','failed')
                  AND a.manual_mid=%s
           ) OR EXISTS(
               SELECT 1 FROM card_action c
                WHERE c.mailbox=%s AND c.action='junk'
                  AND c.used_at<%s AND c.mid=%s
           ) AS own''',
        (mailbox, limit, mid, mailbox, limit, mid),
    )
    row = cur.fetchone()
    return bool(row and row['own'])


def _mail_archive_eligible(evidence) -> bool:
    """Anti-poisoning gate: only authenticated, non-hard, non-payment-warning mail may credit contact.in_n."""
    if isinstance(evidence, str):
        import json
        try:
            evidence = json.loads(evidence)
        except Exception:
            return False
    if not isinstance(evidence, dict):
        return False
    if evidence.get('hard') or evidence.get('hard_hits'):
        return False
    if evidence.get('vt_deferred_pending') or evidence.get('vt_late_malicious'):
        return False
    pay = evidence.get('payment')
    if isinstance(pay, dict):
        if pay.get('changed') or pay.get('unknown_accounts'):
            return False
        if pay.get('accounts') and pay.get('anchor_status') != 'verified' and not evidence.get('passive_iban'):
            return False
    sig_codes = set(evidence.get('signal_codes') or ())
    if sig_codes & _ARCHIVE_VETO_SIGNALS:
        return False
    inv_ev = evidence.get('investigation_evidence')
    auth = inv_ev.get('auth') if isinstance(inv_ev, dict) else None
    if not isinstance(auth, dict):
        style = evidence.get('style_snapshot')
        if isinstance(style, dict) and style.get('dmarc_pass') is True:
            return True
        return False
    return bool(
        auth.get('dmarc') == 'pass'
        or (auth.get('dkim') == 'pass' and auth.get('dkim_aligned') is True)
    )


def _first_val(row):
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0]


def _has_provenance_columns(cur) -> bool:
    cur.execute(
        """SELECT count(*)::int
             FROM pg_attribute a
             JOIN pg_class c ON c.oid = a.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'dokimasia'
              AND c.relname = 'profile_behavior_event'
              AND a.attname IN ('provenance', 'trust_credited')
              AND NOT a.attisdropped"""
    )
    return int(_first_val(cur.fetchone()) or 0) == 2


def _has_owned_copy_columns(cur) -> bool:
    cur.execute(
        """SELECT count(*)::int
             FROM pg_attribute a
             JOIN pg_class c ON c.oid = a.attrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'dokimasia'
              AND c.relname = 'profile_behavior_event'
              AND a.attname IN (
                  'owned_msg_copy', 'owned_copy_folder', 'owned_copy_uidvalidity',
                  'owned_copy_uid', 'owned_copy_mid', 'owned_copy_folder_class'
              )
              AND NOT a.attisdropped"""
    )
    return int(_first_val(cur.fetchone()) or 0) == 6


def _has_pending_investigation(cur, mailbox: str, mid: str) -> bool:
    if not mid:
        return False
    cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL")
    if bool(_first_val(cur.fetchone())):
        cur.execute(
            """SELECT EXISTS(
                   SELECT 1 FROM dokimasia.investigator_job
                    WHERE mailbox = %s AND message_id = %s
                      AND status IN ('queued', 'running')
               )""",
            (mailbox, mid),
        )
        if bool(_first_val(cur.fetchone())):
            return True
    cur.execute("SELECT to_regclass('dokimasia.vt_deferred_lookup') IS NOT NULL")
    if bool(_first_val(cur.fetchone())):
        cur.execute(
            """SELECT EXISTS(
                   SELECT 1 FROM dokimasia.vt_deferred_lookup
                    WHERE mailbox = %s AND message_id = %s
                      AND status IN ('queued', 'running')
                      AND expires_at > now()
               )""",
            (mailbox, mid),
        )
        if bool(_first_val(cur.fetchone())):
            return True
    cur.execute("SELECT to_regclass('dokimasia.vt_late_escalation') IS NOT NULL")
    if bool(_first_val(cur.fetchone())):
        cur.execute(
            """SELECT EXISTS(
                   SELECT 1 FROM dokimasia.vt_late_escalation
                    WHERE mailbox = %s AND message_id = %s
                      AND status IN ('queued', 'applied', 'uncertain')
               )""",
            (mailbox, mid),
        )
        if bool(_first_val(cur.fetchone())):
            return True
    return False


def _mail_portal_review_state(cur, mailbox: str, uidvalidity: int, uid: int, mid: str) -> str:
    """Return 'adverse', 'approved', or 'none' from the latest explicit portal decision."""
    cur.execute("SELECT to_regclass('dokimasia.decision_review_result') IS NOT NULL")
    if not bool(_first_val(cur.fetchone())):
        return 'none'
    source_id = f'{int(uidvalidity)}:{int(uid)}'
    cur.execute(
        """SELECT r.choice
             FROM dokimasia.decision_review_result r
             JOIN dokimasia.decision d
               ON d.id = r.decision_id AND d.mailbox = r.mailbox
            WHERE r.mailbox = %s
              AND (
                  d.source_id = %s
                  OR (
                      %s <> '' AND EXISTS (
                          SELECT 1 FROM dokimasia.mail m
                           WHERE m.mailbox = r.mailbox
                             AND m.message_id = %s
                             AND (m.uidvalidity::text || ':' || m.uid::text) = d.source_id
                      )
                  )
              )
            ORDER BY r.decided_at DESC, r.decision_id DESC
            LIMIT 1""",
        (mailbox, source_id, mid or '', mid or ''),
    )
    row = cur.fetchone()
    if not row:
        return 'none'
    choice = str(row['choice'] if isinstance(row, dict) else row[0] or '').strip().lower()
    if choice == 'review_spam':
        return 'adverse'
    if choice in _PORTAL_VALID_CHOICES:
        return 'approved'
    return 'none'


def _refresh_contact_scoped(cur, mailbox: str, addr: str, fallback_dom: str = '', *,
                            allow_zero: bool = False) -> None:
    """Recompute derived in_n/in_junk/in_trash/first_seen/last_seen for one (mailbox, addr).

    Mirrors ``scripts/rebuild_derived.py`` SCOPED_SQL while preserving human labels
    (``kind``, ``kind_source``, ``approved_by``, ``approved_at``) and ``out_n``.
    """
    if not addr:
        return
    cur.execute(
        """SELECT
               count(DISTINCT c.mid) FILTER (WHERE c.folder_class IN ('inbox','archive','other'))::int AS in_n,
               count(DISTINCT c.mid) FILTER (WHERE c.folder_class = 'junk')::int AS in_junk,
               count(DISTINCT c.mid) FILTER (WHERE c.folder_class = 'trash')::int AS in_trash,
               min(m.sent_at) AS first_seen,
               max(m.sent_at) AS last_seen,
               min(NULLIF(m.from_dom, '')) AS dom
             FROM dokimasia.msg_copy c
             JOIN dokimasia.msg m ON m.mid = c.mid
            WHERE c.mailbox = %s AND m.from_addr = %s""",
        (mailbox, addr),
    )
    ev = cur.fetchone()
    if not ev:
        return
    if isinstance(ev, dict):
        in_n, in_junk, in_trash = int(ev['in_n'] or 0), int(ev['in_junk'] or 0), int(ev['in_trash'] or 0)
        first_seen, last_seen, ev_dom = ev['first_seen'], ev['last_seen'], ev['dom']
    else:
        in_n, in_junk, in_trash = int(ev[0] or 0), int(ev[1] or 0), int(ev[2] or 0)
        first_seen, last_seen, ev_dom = ev[3], ev[4], ev[5]
    if in_n == 0 and in_junk == 0 and in_trash == 0:
        if allow_zero:
            cur.execute(
                """UPDATE dokimasia.contact
                      SET in_n = 0, in_junk = 0, in_trash = 0
                    WHERE mailbox = %s AND addr = %s""",
                (mailbox, addr),
            )
        return
    dom = ev_dom or fallback_dom or (addr.rsplit('@', 1)[-1] if '@' in addr else '')
    cur.execute(
        """UPDATE dokimasia.contact
              SET in_n = %s,
                  in_junk = %s,
                  in_trash = %s,
                  first_seen = COALESCE(LEAST(first_seen, %s), %s, first_seen),
                  last_seen = COALESCE(GREATEST(last_seen, %s), %s, last_seen),
                  dom = COALESCE(NULLIF(%s, ''), dom)
            WHERE mailbox = %s AND addr = %s""",
        (in_n, in_junk, in_trash,
         first_seen, first_seen, last_seen, last_seen,
         dom, mailbox, addr),
    )
    if cur.rowcount == 0:
        cur.execute(
            """INSERT INTO dokimasia.contact
                   (mailbox, addr, dom, kind, kind_source, first_seen, last_seen,
                    in_n, out_n, in_junk, in_trash)
               VALUES (%s, %s, %s, 'onbekend', 'harvest', %s, %s, %s, 0, %s, %s)
               ON CONFLICT (mailbox, addr) DO NOTHING""",
            (mailbox, addr, dom or None, first_seen, last_seen,
             in_n, in_junk, in_trash),
        )


def reverse_adverse_archive_credit(cur, mailbox: str, message_id: str, *,
                                   reason: str = 'adverse_verdict') -> int:
    """Revoke prior archive_kept trust credit for (mailbox, message_id) after a delayed adverse verdict.

    Centralized reversal used across review_spam, junk_transition, manual spam_to_junk,
    Stage-2 upgrades, and delayed VirusTotal hits. Marks prior archive_kept events as
    provenance='reversed_adverse', trust_credited=false, baseline_applied=false, removes
    ONLY owned synthetic msg_copy entries (both 'archive' and 'other') plus legacy pre-4B
    raw-Message-ID 'archive' rows (never touching independently harvested msg_copy rows),
    and refreshes scoped dokimasia.contact counters (preserving human labels & out_n).
    Strictly mailbox-scoped and idempotent.
    """
    mb = (mailbox or '').strip().lower()
    raw_mid = (message_id or '').strip()
    if not mb or not raw_mid:
        return 0
    hashed_mid = _baseline.mid_hash(raw_mid)
    cur.execute("SELECT to_regclass('dokimasia.profile_behavior_event') IS NOT NULL")
    if not bool(_first_val(cur.fetchone())):
        return 0
    has_prov = _has_provenance_columns(cur)
    has_owned = _has_owned_copy_columns(cur)
    owned_targets: list[tuple[str, int, int, str, str]] = []
    if has_prov and has_owned:
        cur.execute(
            """SELECT event_id, from_addr, owned_msg_copy,
                      owned_copy_folder, owned_copy_uidvalidity, owned_copy_uid,
                      owned_copy_mid, owned_copy_folder_class
                 FROM dokimasia.profile_behavior_event
                WHERE mailbox = %s
                  AND message_id = %s
                  AND kind = 'archive_kept'
                  AND (trust_credited = true OR baseline_applied = true
                       OR owned_msg_copy = true OR provenance <> 'reversed_adverse')
                FOR UPDATE""",
            (mb, raw_mid),
        )
        rows = cur.fetchall() or ()
        ev_ids: list[int] = []
        for r in rows:
            if isinstance(r, dict):
                ev_id = int(r['event_id'])
                is_owned = bool(r.get('owned_msg_copy'))
                ofolder, ouv, ouid, omid, ocls = (
                    r.get('owned_copy_folder'),
                    r.get('owned_copy_uidvalidity'),
                    r.get('owned_copy_uid'),
                    r.get('owned_copy_mid'),
                    r.get('owned_copy_folder_class'),
                )
            else:
                ev_id = int(r[0])
                is_owned = bool(r[2])
                ofolder, ouv, ouid, omid, ocls = r[3], r[4], r[5], r[6], r[7]
            ev_ids.append(ev_id)
            if is_owned and ofolder and ouv is not None and ouid is not None and omid and ocls:
                owned_targets.append((str(ofolder), int(ouv), int(ouid), str(omid), str(ocls)))
        if ev_ids:
            cur.execute(
                """UPDATE dokimasia.profile_behavior_event
                      SET provenance = 'reversed_adverse',
                          trust_credited = false,
                          baseline_applied = false,
                          owned_msg_copy = false
                    WHERE mailbox = %s AND event_id = ANY(%s)""",
                (mb, ev_ids),
            )
    elif has_prov:
        cur.execute(
            """UPDATE dokimasia.profile_behavior_event
                  SET provenance = 'reversed_adverse',
                      trust_credited = false,
                      baseline_applied = false
                WHERE mailbox = %s
                  AND message_id = %s
                  AND kind = 'archive_kept'
                  AND (trust_credited = true OR baseline_applied = true OR provenance <> 'reversed_adverse')
            RETURNING event_id, from_addr""",
            (mb, raw_mid),
        )
        rows = cur.fetchall() or ()
    else:
        cur.execute(
            """UPDATE dokimasia.profile_behavior_event
                  SET baseline_applied = false
                WHERE mailbox = %s
                  AND message_id = %s
                  AND kind = 'archive_kept'
                  AND baseline_applied = true
            RETURNING event_id, from_addr""",
            (mb, raw_mid),
        )
        rows = cur.fetchall() or ()

    addrs: set[str] = set()
    for r in rows:
        addr = str((r['from_addr'] if isinstance(r, dict) else r[1]) or '').strip().lower()
        if addr:
            addrs.add(addr)

    deleted_copies = 0
    cur.execute("SELECT to_regclass('dokimasia.msg_copy') IS NOT NULL")
    if bool(_first_val(cur.fetchone())):
        # 1. Delete exact owned synthetic copies (covers both 'archive' and 'other' without touching harvested rows).
        for ofolder, ouv, ouid, omid, ocls in owned_targets:
            cur.execute(
                """DELETE FROM dokimasia.msg_copy
                    WHERE mailbox = %s
                      AND folder = %s
                      AND uidvalidity = %s
                      AND uid = %s
                      AND mid = %s
                      AND folder_class = %s""",
                (mb, ofolder, ouv, ouid, omid, ocls),
            )
            deleted_copies += cur.rowcount or 0
        # 2. Legacy pre-PR-4B synthetic 'archive' copies keyed by raw Message-ID (harvest always uses mid_hash).
        if raw_mid != hashed_mid:
            cur.execute(
                """DELETE FROM dokimasia.msg_copy
                    WHERE mailbox = %s AND mid = %s AND folder_class = 'archive'""",
                (mb, raw_mid),
            )
            deleted_copies += cur.rowcount or 0
        elif not has_owned:
            cur.execute(
                """DELETE FROM dokimasia.msg_copy
                    WHERE mailbox = %s AND mid = %s AND folder_class = 'archive'""",
                (mb, raw_mid),
            )
            deleted_copies += cur.rowcount or 0
        if deleted_copies > 0 and not addrs:
            cur.execute(
                "SELECT from_addr FROM dokimasia.msg WHERE mid IN (%s, %s) AND from_addr <> '' LIMIT 1",
                (hashed_mid, raw_mid),
            )
            mrow = cur.fetchone()
            maddr = str(_first_val(mrow) or '').strip().lower()
            if maddr:
                addrs.add(maddr)

    if addrs:
        cur.execute("SELECT to_regclass('dokimasia.contact') IS NOT NULL")
        if bool(_first_val(cur.fetchone())):
            for addr in sorted(addrs):
                _refresh_contact_scoped(cur, mb, addr, allow_zero=True)
    if rows:
        log.info(
            "reversed %d archive_kept credit(s) mailbox=%s reason=%s",
            len(rows), mb, reason,
        )
    return len(rows)


def _reconcile_adverse_reviews(cur, mailbox: str) -> int:
    """Revoke any credited archive_kept rows whose message was later marked review_spam in the portal."""
    if not _has_provenance_columns(cur):
        return 0
    cur.execute("SELECT to_regclass('dokimasia.decision_review_result') IS NOT NULL")
    if not bool(_first_val(cur.fetchone())):
        return 0
    cur.execute(
        """SELECT DISTINCT e.message_id
             FROM dokimasia.profile_behavior_event e
             JOIN dokimasia.mail m
               ON m.mailbox = e.mailbox AND m.message_id = e.message_id
             JOIN dokimasia.decision d
               ON d.mailbox = e.mailbox
              AND d.source_id = (m.uidvalidity::text || ':' || m.uid::text)
             JOIN dokimasia.decision_review_result r
               ON r.decision_id = d.id AND r.mailbox = d.mailbox
            WHERE e.mailbox = %s
              AND e.kind = 'archive_kept'
              AND e.trust_credited = true
              AND e.message_id IS NOT NULL
              AND r.choice = 'review_spam'
            LIMIT 50""",
        (mailbox,),
    )
    total = 0
    for r in cur.fetchall() or ():
        mid = str(_first_val(r) or '').strip()
        if mid:
            total += reverse_adverse_archive_credit(cur, mailbox, mid, reason='review_spam')
    return total


def _apply_baseline_learning(cur, *, mailbox: str, event_id: int, kind: str,
                             target: tuple[str, int, int], mail: dict,
                             mark_trust_credited: bool = False,
                             folder_class_override: str | None = None) -> bool:
    """Apply a confirmed folder move to msg/msg_copy/contact baseline tables.

    Uses ``baseline.mid_hash(message_id)`` consistently with baseline_harvest/rebuild_derived
    and Migration 034's ``insert_mailbox_msg_copy_if_absent`` RPC so synthetic copies record
    exact ownership on ``profile_behavior_event`` and never overwrite independently harvested rows.
    """
    from_addr = (mail.get('from_addr') or '').strip().lower()
    from_dom = (mail.get('from_domain') or '').strip().lower()
    raw_mid = (mail.get('message_id') or '').strip()
    if not raw_mid or not from_addr:
        return False
    msg_mid = _baseline.mid_hash(raw_mid)
    if folder_class_override in ('archive', 'other', 'junk'):
        folder_class = folder_class_override
    else:
        folder_class = 'junk' if kind == 'junk_transition' else 'archive' if kind == 'archive_kept' else None
    if not folder_class:
        return False
    is_positive_credit = folder_class in ('archive', 'other')
    if is_positive_credit and not _mail_archive_eligible(mail.get('decision_evidence')):
        return False
    cur.execute("SELECT to_regclass('dokimasia.msg_copy') IS NOT NULL AND to_regclass('dokimasia.contact') IS NOT NULL AS ok")
    if not bool(_first_val(cur.fetchone())):
        return False
    has_prov = _has_provenance_columns(cur)
    has_owned = _has_owned_copy_columns(cur)
    if is_positive_credit and mark_trust_credited and has_prov:
        cur.execute("SAVEPOINT archive_credit_sp")
        try:
            cur.execute(
                """UPDATE profile_behavior_event
                      SET baseline_applied = true,
                          trust_credited = true
                    WHERE mailbox = %s AND event_id = %s""",
                (mailbox, event_id),
            )
            cur.execute("RELEASE SAVEPOINT archive_credit_sp")
        except Exception:
            cur.execute("ROLLBACK TO SAVEPOINT archive_credit_sp")
            cur.execute("RELEASE SAVEPOINT archive_credit_sp")
            return False
    sent_ts = mail.get('first_seen')
    sent_at = datetime.fromtimestamp(float(sent_ts), tz=timezone.utc) if sent_ts else now()
    folder, uv, uid = target
    inserted_owned = False
    if is_positive_credit:
        cur.execute(
            "SELECT to_regprocedure('dokimasia.insert_mailbox_msg_copy_if_absent("
            "text,text,bigint,bigint,text,text,text,timestamptz,text,text)') IS NOT NULL"
        )
        has_if_absent = bool(_first_val(cur.fetchone()))
    else:
        has_if_absent = False

    if has_if_absent:
        # Reconcile legacy pre-PR-4B raw-Message-ID copy in the same mailbox to prevent double-counting.
        if raw_mid != msg_mid:
            cur.execute(
                """SELECT EXISTS(
                       SELECT 1 FROM dokimasia.msg_copy
                        WHERE mailbox = %s AND mid = %s
                          AND folder_class IN ('inbox', 'archive', 'other')
                   )""",
                (mailbox, raw_mid),
            )
            has_legacy_raw = bool(_first_val(cur.fetchone()))
        else:
            has_legacy_raw = False
        if not has_legacy_raw:
            cur.execute(
                """SELECT dokimasia.insert_mailbox_msg_copy_if_absent(
                       %s, %s, %s, %s, %s, %s, 'i', %s, %s, %s
                   )""",
                (mailbox, folder, int(uv), int(uid), msg_mid, folder_class, sent_at, from_addr, from_dom),
            )
            inserted_owned = bool(_first_val(cur.fetchone()))
    else:
        cur.execute(
            "SELECT to_regprocedure('dokimasia.upsert_mailbox_msg("
            "text,text,bigint,bigint,text,text,text,timestamptz,text,text,"
            "text,text,text,boolean,boolean,integer,text,boolean)') IS NOT NULL"
        )
        if bool(_first_val(cur.fetchone())):
            cur.execute(
                """SELECT dokimasia.upsert_mailbox_msg(
                       %s, %s, %s, %s, %s, %s, 'i',
                       %s, %s, %s, NULL, NULL, NULL, false, false, NULL, NULL, false
                   )""",
                (mailbox, folder, int(uv), int(uid), msg_mid, folder_class, sent_at, from_addr, from_dom),
            )
        else:
            cur.execute(
                """INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom, direction)
                   VALUES (%s, %s, %s, %s, 'i')
                   ON CONFLICT (mid) DO NOTHING""",
                (msg_mid, sent_at, from_addr, from_dom),
            )
            cur.execute(
                """INSERT INTO dokimasia.msg_copy(mailbox, folder, uid, uidvalidity, mid, folder_class, direction)
                   VALUES (%s, %s, %s, %s, %s, %s, 'i')
                   ON CONFLICT (mailbox, folder, uidvalidity, uid) DO NOTHING""",
                (mailbox, folder, int(uid), int(uv), msg_mid, folder_class),
            )
            inserted_owned = bool((cur.rowcount or 0) > 0 and is_positive_credit)

    if inserted_owned and has_owned:
        cur.execute(
            """UPDATE profile_behavior_event
                  SET owned_msg_copy = true,
                      owned_copy_folder = %s,
                      owned_copy_uidvalidity = %s,
                      owned_copy_uid = %s,
                      owned_copy_mid = %s,
                      owned_copy_folder_class = %s
                WHERE mailbox = %s AND event_id = %s""",
            (folder, int(uv), int(uid), msg_mid, folder_class, mailbox, event_id),
        )

    _refresh_contact_scoped(cur, mailbox, from_addr, fallback_dom=from_dom)
    if not (is_positive_credit and mark_trust_credited and has_prov):
        cur.execute(
            "UPDATE profile_behavior_event SET baseline_applied = true WHERE mailbox = %s AND event_id = %s",
            (mailbox, event_id),
        )
    return True


def _unified_mail_events(cur, mailbox, poll, old, first, target_mids):
    """Record confirmed folder moves matched via Message-ID against dokimasia.mail."""
    _reconcile_adverse_reviews(cur, mailbox)
    confirmed = _confirmed_targets(old['maps'], first['maps'], poll['maps'])
    if len(confirmed) > MAX_CHANGES:
        raise Incomplete('candidate_budget')
    before, after, final = inventory(old['maps']), inventory(first['maps']), inventory(poll['maps'])
    live_non_target = (after.get('inbox', set()) | after.get('review', set())
                       | final.get('inbox', set()) | final.get('review', set()))
    candidates = []
    for role, target in confirmed:
        peeked = (target_mids or {}).get(target)
        if not peeked:
            continue
        if isinstance(peeked, tuple):
            mid, peeked_from = peeked[0], (peeked[1] or '').strip().lower()
            if not mid or not peeked_from:
                continue
        else:
            mid, peeked_from = str(peeked), None
        cur.execute(
            """SELECT uidvalidity, uid, message_id, from_addr, from_domain, verdict,
                      category, decision_evidence, first_seen
                 FROM dokimasia.mail
                WHERE mailbox = %s AND message_id = %s AND status = 'classified'
                ORDER BY first_seen DESC LIMIT 1""",
            (mailbox, mid),
        )
        mail = cur.fetchone()
        if not mail:
            continue
        if peeked_from is not None and peeked_from != (mail.get('from_addr') or '').strip().lower():
            continue
        if role == 'junk' and _own_junk_unified(cur, mailbox, mid, poll['ended_at']):
            continue
        # Verify the message disappeared from INBOX or review folder (not a concurrent copy).
        source_folder = None
        source_alias = None
        for srole in ('inbox', 'review'):
            if srole not in old['maps']:
                continue
            sfolder, suv = old['maps'][srole][0], old['maps'][srole][1]
            cand = (sfolder, int(mail['uidvalidity']), int(mail['uid']))
            if cand in before.get(srole, set()):
                if cand in live_non_target:
                    source_folder = '__concurrent__'
                else:
                    source_folder = sfolder
                    source_alias = cand
                break
        if source_folder == '__concurrent__':
            continue
        if source_folder is None:
            if role == 'archive':
                # Anti-poisoning: require observable departure from INBOX or review folder.
                continue
            # Allow junk_transition when classified in this mailbox and no longer in INBOX.
            inbox_folder = old['maps']['inbox'][0] if 'inbox' in old['maps'] else 'INBOX'
            inbox_cand = (inbox_folder, int(mail['uidvalidity']), int(mail['uid']))
            if inbox_cand in live_non_target:
                continue
            source_folder = inbox_folder
            source_alias = inbox_cand
        candidates.append((role, target, mid, mail, source_folder, source_alias))

    archive_distinct_senders = {
        (m.get('from_addr') or '').strip().lower()
        for role, _target, _mid, m, _sf, _sa in candidates
        if role == 'archive' and (m.get('from_addr') or '').strip()
    }
    archive_burst = len(archive_distinct_senders) >= AUTOMATED_ARCHIVE_BURST_SENDERS
    has_prov = _has_provenance_columns(cur)
    move_ts = first['ended_at'].timestamp() if first.get('ended_at') is not None else None
    old_ts = old['started_at'].timestamp() if old.get('started_at') is not None else None

    for role, target, mid, mail, source_folder, source_alias in candidates:
        kind = 'junk_transition' if role == 'junk' else 'archive_kept'
        weight = WEIGHTS[kind]
        provenance = 'human_likely'
        may_credit = False

        if role == 'archive':
            portal_state = _mail_portal_review_state(
                cur, mailbox, int(mail['uidvalidity']), int(mail['uid']), mid,
            )
            pending_inv = _has_pending_investigation(cur, mailbox, mid)
            first_seen_ts = float(mail['first_seen']) if mail.get('first_seen') is not None else None
            short_dwell = False
            if first_seen_ts is not None and move_ts is not None and move_ts >= first_seen_ts:
                if (move_ts - first_seen_ts) < MIN_HUMAN_ARCHIVE_DWELL_S:
                    short_dwell = True
            elif old_ts is not None and move_ts is not None and (move_ts - old_ts) < MIN_HUMAN_ARCHIVE_DWELL_S:
                short_dwell = True

            if portal_state == 'adverse':
                provenance = 'reversed_adverse'
                may_credit = False
            elif pending_inv:
                provenance = 'pending_investigation'
                may_credit = False
            elif short_dwell or archive_burst:
                provenance = 'automated_suspect'
                may_credit = False
            else:
                verdict_lc = str(mail.get('verdict') or '').strip().lower()
                verdict_ok = (verdict_lc == 'safe') or (portal_state == 'approved')
                may_credit = bool(verdict_ok and _mail_archive_eligible(mail.get('decision_evidence')))
                if may_credit and has_prov:
                    cur.execute(
                        """SELECT EXISTS(
                               SELECT 1 FROM profile_behavior_event
                                WHERE mailbox = %s AND message_id = %s
                                  AND (trust_credited = true OR provenance = 'reversed_adverse')
                           )""",
                        (mailbox, mid),
                    )
                    if bool(_first_val(cur.fetchone())):
                        may_credit = False

        if has_prov:
            cur.execute(
                """INSERT INTO profile_behavior_event
                       (mailbox, poll_id, event_key, kind, reason, starts_at, ends_at, weight,
                        source_alias, target_alias, message_id, from_addr, source_folder,
                        target_folder, mail_verdict, baseline_applied, provenance, trust_credited)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, false, %s, false)
                   ON CONFLICT DO NOTHING
                   RETURNING event_id""",
                (mailbox, poll['poll_id'], digest(['unified', list(target)]), kind, 'unified_folder_move',
                 old['started_at'], first['ended_at'], weight,
                 Json(list(source_alias)) if source_alias else None, Json(list(target)),
                 mid, mail['from_addr'], source_folder, target[0], mail['verdict'], provenance),
            )
        else:
            cur.execute(
                """INSERT INTO profile_behavior_event
                       (mailbox, poll_id, event_key, kind, reason, starts_at, ends_at, weight,
                        source_alias, target_alias, message_id, from_addr, source_folder,
                        target_folder, mail_verdict, baseline_applied)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, false)
                   ON CONFLICT DO NOTHING
                   RETURNING event_id""",
                (mailbox, poll['poll_id'], digest(['unified', list(target)]), kind, 'unified_folder_move',
                 old['started_at'], first['ended_at'], weight,
                 Json(list(source_alias)) if source_alias else None, Json(list(target)),
                 mid, mail['from_addr'], source_folder, target[0], mail['verdict']),
            )
        ins = cur.fetchone()
        if not ins:
            continue
        if role == 'junk':
            reverse_adverse_archive_credit(cur, mailbox, mid, reason='junk_transition')
            _apply_baseline_learning(
                cur, mailbox=mailbox, event_id=ins['event_id'],
                kind=kind, target=target, mail=mail,
            )
        elif may_credit:
            _apply_baseline_learning(
                cur, mailbox=mailbox, event_id=ins['event_id'],
                kind=kind, target=target, mail=mail,
                mark_trust_credited=True,
            )
    return archive_distinct_senders


def _load_live_approved_learning_folders(cur, mailbox: str, *, cfg=None) -> dict[str, dict]:
    """Load live approved_learning context folders for mailbox (filtered by TOML/hard exclusions)."""
    from . import imap_context as _ic
    mb = (mailbox or '').strip().lower()
    if not mb or not LEARNING_ENABLED_FOR_CUSTOM_FOLDERS:
        return {}
    cur.execute("SELECT to_regclass('dokimasia.mailbox_context_folder') IS NOT NULL AS ok")
    if not bool(_first_val(cur.fetchone())):
        return {}
    folders_cfg = getattr(cfg, 'folders', None)
    review_folder = str(getattr(folders_cfg, 'review', '') or '').strip() if folders_cfg is not None else ''
    spam_folder = str(getattr(folders_cfg, 'spam', '') or '').strip() if folders_cfg is not None else ''
    context_exclude = tuple(getattr(folders_cfg, 'context_exclude', ()) or ()) if folders_cfg is not None else ()
    cur.execute(
        """SELECT folder_id, folder_name, folder_uidvalidity, decided_at,
                  human_move_count, last_activity_at
             FROM dokimasia.mailbox_context_folder
            WHERE mailbox = %s AND status = 'approved_learning'
            ORDER BY last_activity_at DESC, human_move_count DESC, folder_id ASC""",
        (mb,),
    )
    out: dict[str, dict] = {}
    for row in cur.fetchall() or ():
        d = dict(row) if isinstance(row, dict) else {
            'folder_id': row[0],
            'folder_name': row[1],
            'folder_uidvalidity': row[2],
            'decided_at': row[3],
            'human_move_count': row[4],
            'last_activity_at': row[5],
        }
        fname = str(d.get('folder_name') or '')
        if not fname or fname.lower() == 'inbox' or _is_provider_system_folder(fname):
            continue
        if _ic.is_context_excluded_folder(
            fname,
            review_folder=review_folder,
            spam_folder=spam_folder,
            context_exclude=context_exclude,
        ):
            continue
        out[fname] = d
        if len(out) >= MAX_APPROVED_LEARNING_FOLDERS:
            break
    return out


def _confirmed_custom_targets(old_maps, first_maps, cur_maps, live_approved: dict[str, dict]):
    """Confirmed new targets in approved_learning custom folders across old -> first -> current.

    Because a folder MUST exist in old_maps['_custom_learning'] (post-approval anchor) with the
    exact same (folder_name, uidvalidity) across all three polls, pre-approval messages can never
    appear in (after - before) — zero retroactive credit by construction.
    """
    if not live_approved:
        return []
    old_c = (old_maps or {}).get(_CUSTOM_LEARNING_KEY)
    first_c = (first_maps or {}).get(_CUSTOM_LEARNING_KEY)
    cur_c = (cur_maps or {}).get(_CUSTOM_LEARNING_KEY)
    if not (isinstance(old_c, dict) and isinstance(first_c, dict) and isinstance(cur_c, dict)):
        return []
    targets: list[tuple[str, tuple[str, int, int]]] = []
    for fname in sorted(live_approved):
        orow, frow, crow = old_c.get(fname), first_c.get(fname), cur_c.get(fname)
        if not (isinstance(orow, (list, tuple)) and isinstance(frow, (list, tuple)) and isinstance(crow, (list, tuple))):
            continue
        if len(orow) < 6 or len(frow) < 6 or len(crow) < 6:
            continue
        if (orow[0], int(orow[1])) != (frow[0], int(frow[1])) or (frow[0], int(frow[1])) != (crow[0], int(crow[1])):
            continue
        rec_uv = live_approved[fname].get('folder_uidvalidity')
        if rec_uv is not None and int(crow[1]) != int(rec_uv):
            continue
        before_uids = set(expand_uids(orow[2]))
        after_uids = set(expand_uids(frow[2]))
        final_uids = set(expand_uids(crow[2]))
        markers = [frow[5], crow[5]]
        uv = int(crow[1])
        for uid in sorted(after_uids - before_uids):
            if uid not in final_uids:
                continue
            if not all(available_target(marker, uid) for marker in markers):
                continue
            targets.append(('approved_learning', (fname, uv, int(uid))))
            if len(targets) >= MAX_CHANGES:
                return targets
    return targets


def _scan_approved_learning_folders(
    box,
    existing_rows: dict[str, dict],
    *,
    core_roles: dict[str, str],
    cfg=None,
    deadline: float | None = None,
    clock=now,
) -> dict[str, list]:
    """Read-only EXAMINE + UID SEARCH scan of live approved_learning folders (isolated from core generations)."""
    if not LEARNING_ENABLED_FOR_CUSTOM_FOLDERS or not existing_rows:
        return {}
    from . import imap_context as _ic
    folders_cfg = getattr(cfg, 'folders', None)
    review_folder = str(getattr(folders_cfg, 'review', '') or '').strip() if folders_cfg is not None else ''
    spam_folder = str(getattr(folders_cfg, 'spam', '') or '').strip() if folders_cfg is not None else ''
    context_exclude = tuple(getattr(folders_cfg, 'context_exclude', ()) or ()) if folders_cfg is not None else ()
    core_names = {str(v) for v in (core_roles or {}).values() if v}

    approved_items = [
        (fname, erow)
        for fname, erow in existing_rows.items()
        if erow.get('status') == 'approved_learning'
    ]
    if not approved_items:
        return {}
    approved_items.sort(
        key=lambda item: (
            -(item[1].get('last_activity_at').timestamp() if isinstance(item[1].get('last_activity_at'), datetime) else 0.0),
            -int(item[1].get('human_move_count') or 0),
            int(item[1].get('folder_id') or 0),
            item[0],
        )
    )

    out: dict[str, list] = {}
    for fname, erow in approved_items:
        if len(out) >= MAX_APPROVED_LEARNING_FOLDERS:
            break
        if deadline is not None and time.monotonic() >= deadline:
            break
        if not fname or fname in core_names or _is_provider_system_folder(fname):
            continue
        if _ic.is_context_excluded_folder(
            fname,
            box=box,
            review_folder=review_folder,
            spam_folder=spam_folder,
            context_exclude=context_exclude,
        ):
            continue
        try:
            left = clock()
            validity = box.select(fname, readonly=True)
            if type(validity) is not int or validity <= 0:
                continue
            rec_uv = erow.get('folder_uidvalidity')
            if rec_uv is not None and int(rec_uv) != validity:
                continue
            uids = membership(box.conn, 'ALL')
            if len(uids) > MAX_UIDS:
                continue
            deleted = membership(box.conn, 'DELETED')
            if set(deleted) - set(uids):
                continue
            out[fname] = [
                fname,
                validity,
                pack_uids(uids),
                left.isoformat(),
                clock().isoformat(),
                {'deleted': pack_uids(deleted)},
            ]
        except Exception:
            continue
    return out


def _evidence_delivery_sha256(evidence) -> str:
    if isinstance(evidence, str):
        import json
        try:
            evidence = json.loads(evidence)
        except Exception:
            return ''
    if not isinstance(evidence, dict):
        return ''
    raw = str(evidence.get('delivery_sha256') or evidence.get('raw_sha256') or '').strip().lower()
    return raw if len(raw) == 64 and all(c in '0123456789abcdef' for c in raw) else ''


def _approved_learning_mail_events(
    cur,
    mailbox: str,
    poll: dict,
    old: dict,
    first: dict,
    custom_target_mids: dict | None,
    *,
    cfg=None,
    archive_distinct_senders: set[str] | frozenset[str] = frozenset(),
) -> None:
    """Intake-bound fast-move verification & reversible credit for live approved_learning folders.

    - Requires live ``approved_learning`` consent at credit time under the mailbox lock
      (demotion/exclusion/reset/UIDVALIDITY change stops credit immediately; zero retroactive credit).
    - Matches confirmed destination targets against Dokimasia's durable classified INBOX intake
      record (``mailbox``, ``uidvalidity``/``uid``, ``Message-ID``, ``From``, ``delivery_sha256``
      when present, trusted ``first_seen``), confirming INBOX disappearance & no concurrent copy.
    - Rejects direct server-side Sieve bypasses (never seen in INBOX), concurrent copies,
      ambiguous bindings, and digest mismatches.
    - Waives ``MIN_HUMAN_ARCHIVE_DWELL_S`` ONLY for confirmed post-delivery moves into
      ``approved_learning`` folders while preserving burst protection, ``_mail_archive_eligible``,
      pending Stage-2/deferred-VT blocks, adverse review blocks, and once-per-delivery cap.
    - Persists synthetic ``folder_class='other'`` copies via ``insert_mailbox_msg_copy_if_absent``
      with ``baseline.mid_hash`` and exact ownership tracking.
    """
    if not LEARNING_ENABLED_FOR_CUSTOM_FOLDERS:
        return
    live_approved = _load_live_approved_learning_folders(cur, mailbox, cfg=cfg)
    if not live_approved:
        return
    confirmed = _confirmed_custom_targets(old['maps'], first['maps'], poll['maps'], live_approved)
    if not confirmed:
        return
    before, after, final = inventory(old['maps']), inventory(first['maps']), inventory(poll['maps'])
    live_non_target = (after.get('inbox', set()) | after.get('review', set())
                       | final.get('inbox', set()) | final.get('review', set()))
    old_ts = old['started_at'].timestamp() if old.get('started_at') is not None else None
    move_ts = first['ended_at'].timestamp() if first.get('ended_at') is not None else None
    inbox_folder = old['maps']['inbox'][0] if 'inbox' in old['maps'] else 'INBOX'

    candidates = []
    for _role, target in confirmed:
        fname = target[0]
        live_row = live_approved.get(fname)
        if not live_row:
            continue
        decided_at = live_row.get('decided_at')
        if decided_at is not None and first.get('ended_at') is not None and first['ended_at'] < decided_at:
            continue
        peeked = (custom_target_mids or {}).get(target)
        if not peeked:
            continue
        if isinstance(peeked, tuple) and len(peeked) >= 3:
            mid, peeked_from, peeked_sha = str(peeked[0] or '').strip(), (peeked[1] or '').strip().lower(), str(peeked[2] or '').strip().lower()
        elif isinstance(peeked, tuple) and len(peeked) == 2:
            mid, peeked_from, peeked_sha = str(peeked[0] or '').strip(), (peeked[1] or '').strip().lower(), ''
        else:
            continue
        if not mid or not peeked_from:
            continue

        cur.execute(
            """SELECT uidvalidity, uid, message_id, from_addr, from_domain, verdict,
                      category, decision_evidence, first_seen
                 FROM dokimasia.mail
                WHERE mailbox = %s AND message_id = %s AND status = 'classified'
                ORDER BY first_seen DESC LIMIT 5""",
            (mailbox, mid),
        )
        mail_rows = cur.fetchall() or ()
        if not mail_rows:
            # Delivery-time server Sieve bypass (never seen in INBOX) -> never earns credit.
            continue
        sender_matched = [
            m for m in mail_rows
            if (m.get('from_addr') or '').strip().lower() == peeked_from
        ]
        if not sender_matched:
            continue
        # Fail-closed digest verification whenever the intake record carries delivery_sha256.
        has_any_digest = any(_evidence_delivery_sha256(m.get('decision_evidence')) for m in sender_matched)
        if has_any_digest:
            if not peeked_sha:
                continue
            digest_matched = [
                m for m in sender_matched
                if _evidence_delivery_sha256(m.get('decision_evidence')) == peeked_sha
            ]
            if len(digest_matched) != 1:
                continue
            mail = digest_matched[0]
        else:
            if len(sender_matched) != 1:
                # Ambiguous duplicate Message-ID without digest proof -> reject.
                continue
            mail = sender_matched[0]

        first_seen_raw = mail.get('first_seen')
        if first_seen_raw is None:
            continue
        try:
            first_seen_ts = float(first_seen_raw)
        except (TypeError, ValueError):
            continue
        if first_seen_ts <= 0:
            continue
        if move_ts is not None and first_seen_ts > move_ts + 60.0:
            continue

        # Confirm INBOX/review disappearance and reject concurrent copies.
        source_folder = None
        source_alias = None
        observed_departure = False
        for srole in ('inbox', 'review'):
            if srole not in old['maps']:
                continue
            sfolder = old['maps'][srole][0]
            cand = (sfolder, int(mail['uidvalidity']), int(mail['uid']))
            if cand in before.get(srole, set()):
                if cand in live_non_target:
                    source_folder = '__concurrent__'
                else:
                    source_folder = sfolder
                    source_alias = cand
                    observed_departure = True
                break
        if source_folder == '__concurrent__':
            continue

        fast_intake_bound = False
        if not observed_departure:
            inbox_cand = (inbox_folder, int(mail['uidvalidity']), int(mail['uid']))
            if inbox_cand in live_non_target:
                continue
            # Fast post-delivery move between old poll and first poll (e.g. delivered t=10s, moved t=15s, polled t=300s).
            if old_ts is None or first_seen_ts < old_ts - 60.0:
                continue
            source_folder = inbox_folder
            source_alias = inbox_cand
            fast_intake_bound = True

        candidates.append((target, mid, mail, source_folder, source_alias, observed_departure, fast_intake_bound, first_seen_ts))

    if not candidates:
        return

    distinct_senders = set(archive_distinct_senders or ())
    for _t, _mid, m, _sf, _sa, _obs, _fast, _fs in candidates:
        addr = (m.get('from_addr') or '').strip().lower()
        if addr:
            distinct_senders.add(addr)
    burst = len(distinct_senders) >= AUTOMATED_ARCHIVE_BURST_SENDERS
    has_prov = _has_provenance_columns(cur)

    for target, mid, mail, source_folder, source_alias, observed_departure, fast_intake_bound, first_seen_ts in candidates:
        kind = 'archive_kept'
        weight = WEIGHTS[kind]
        portal_state = _mail_portal_review_state(
            cur, mailbox, int(mail['uidvalidity']), int(mail['uid']), mid,
        )
        pending_inv = _has_pending_investigation(cur, mailbox, mid)
        may_credit = False

        if portal_state == 'adverse':
            provenance = 'reversed_adverse'
        elif pending_inv:
            provenance = 'pending_investigation'
        elif burst:
            provenance = 'automated_suspect'
        else:
            # Waive MIN_HUMAN_ARCHIVE_DWELL_S ONLY for confirmed moves into approved_learning folders.
            if fast_intake_bound or (move_ts is not None and (move_ts - first_seen_ts) < MIN_HUMAN_ARCHIVE_DWELL_S):
                provenance = 'approved_folder_rule'
            elif observed_departure and move_ts is not None and (move_ts - first_seen_ts) >= MIN_HUMAN_ARCHIVE_DWELL_S:
                provenance = 'approved_folder_human'
            else:
                provenance = 'approved_folder_unknown'

            verdict_lc = str(mail.get('verdict') or '').strip().lower()
            verdict_ok = (verdict_lc == 'safe') or (portal_state == 'approved')
            may_credit = bool(verdict_ok and _mail_archive_eligible(mail.get('decision_evidence')))
            if may_credit and has_prov:
                cur.execute(
                    """SELECT EXISTS(
                           SELECT 1 FROM profile_behavior_event
                            WHERE mailbox = %s AND message_id = %s
                              AND (trust_credited = true OR provenance = 'reversed_adverse')
                       )""",
                    (mailbox, mid),
                )
                if bool(_first_val(cur.fetchone())):
                    may_credit = False

        if has_prov:
            cur.execute(
                """INSERT INTO profile_behavior_event
                       (mailbox, poll_id, event_key, kind, reason, starts_at, ends_at, weight,
                        source_alias, target_alias, message_id, from_addr, source_folder,
                        target_folder, mail_verdict, baseline_applied, provenance, trust_credited)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, false, %s, false)
                   ON CONFLICT DO NOTHING
                   RETURNING event_id""",
                (mailbox, poll['poll_id'], digest(['approved_learning', list(target)]), kind,
                 'approved_context_folder_move', old['started_at'], first['ended_at'], weight,
                 Json(list(source_alias)) if source_alias else None, Json(list(target)),
                 mid, mail['from_addr'], source_folder, target[0], mail['verdict'], provenance),
            )
        else:
            cur.execute(
                """INSERT INTO profile_behavior_event
                       (mailbox, poll_id, event_key, kind, reason, starts_at, ends_at, weight,
                        source_alias, target_alias, message_id, from_addr, source_folder,
                        target_folder, mail_verdict, baseline_applied)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, false)
                   ON CONFLICT DO NOTHING
                   RETURNING event_id""",
                (mailbox, poll['poll_id'], digest(['approved_learning', list(target)]), kind,
                 'approved_context_folder_move', old['started_at'], first['ended_at'], weight,
                 Json(list(source_alias)) if source_alias else None, Json(list(target)),
                 mid, mail['from_addr'], source_folder, target[0], mail['verdict']),
            )
        ins = cur.fetchone()
        if not ins:
            continue
        if may_credit:
            _apply_baseline_learning(
                cur, mailbox=mailbox, event_id=ins['event_id'],
                kind=kind, target=target, mail=mail,
                mark_trust_credited=True,
                folder_class_override='other',
            )


def _pilot_row(cur, mailbox):
    cur.execute("SELECT to_regclass('profile_behavior_pilot') IS NOT NULL AS ok")
    if not cur.fetchone()['ok']:
        return None
    cur.execute('SELECT * FROM profile_behavior_pilot WHERE mailbox=%s', (mailbox,))
    return cur.fetchone()


def apply_round(cur, mailbox, expected, started, ended, maps, bindings_at_start, *,
                target_mids=None, custom_target_mids=None, unified_default: bool = False,
                cfg=None):
    pilot_row = _pilot_row(cur, mailbox)
    if pilot_row is not None and not pilot_row['active']:
        return None
    legacy_scope = bool(pilot_row is not None and pilot_row['active'] and scope(cur, mailbox, lock=True))
    if not legacy_scope:
        if not unified_default:
            return None
        cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES (%s) ON CONFLICT (addr) DO NOTHING", (mailbox,))
        cur.execute("SELECT addr FROM dokimasia.mailbox WHERE addr=%s FOR UPDATE", (mailbox,))
        if not cur.fetchone():
            return None
    prior = _polls(cur, mailbox)
    previous = prior[0] if prior else None
    if (previous and previous['poll_id'] or None) != expected:
        return None  # overlapping worker/replay is not a new poll
    if legacy_scope:
        if started <= pilot_row['cutoff']:
            return None
        adjacent = bool(previous and maps and contiguous(previous, started, maps)
                        and previous['epoch_at'] >= pilot_row['cutoff'])
    else:
        adjacent = bool(previous and maps and contiguous(previous, started, maps))
    cur.execute('''INSERT INTO profile_behavior_poll(mailbox,started_at,ended_at,epoch_at,status,maps)
                   VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING *''',
                (mailbox, started, ended, previous['epoch_at'] if adjacent and previous else ended,
                 'complete' if adjacent else 'anchor' if maps else 'gap', Json(maps)))
    poll = cur.fetchone()
    if poll and adjacent and previous:
        if legacy_scope:
            bindings = _aliases(cur, mailbox)
            stable = {a: ident for a, ident in bindings.items() if bindings_at_start.get(a) == ident}
            if len(prior) >= 2 and previous['status'] == 'complete' and prior[1]['epoch_at'] == poll['epoch_at']:
                _mail_events(cur, mailbox, pilot_row, poll, prior[1], previous, stable)
                arch_senders = set()
                if target_mids:
                    arch_senders = _unified_mail_events(cur, mailbox, poll, prior[1], previous, target_mids) or set()
                if custom_target_mids:
                    _approved_learning_mail_events(
                        cur, mailbox, poll, prior[1], previous, custom_target_mids,
                        cfg=cfg, archive_distinct_senders=arch_senders,
                    )
            _human_events(cur, mailbox, poll, poll['epoch_at'])
            _score(cur, mailbox, poll, previous, stable)
        else:
            if len(prior) >= 2 and previous['status'] == 'complete' and prior[1]['epoch_at'] == poll['epoch_at']:
                arch_senders = _unified_mail_events(cur, mailbox, poll, prior[1], previous, target_mids or {}) or set()
                if custom_target_mids:
                    _approved_learning_mail_events(
                        cur, mailbox, poll, prior[1], previous, custom_target_mids,
                        cfg=cfg, archive_distinct_senders=arch_senders,
                    )
    return poll and poll['status']


def _pilot_config(cur, mailbox):
    cur.execute('SELECT * FROM profile_behavior_pilot WHERE mailbox=%s AND active', (mailbox,))
    return cur.fetchone()


def _unified_fallback(review, cfg=None):
    folders = getattr(cfg, 'folders', None)
    spam_cfg = (getattr(folders, 'spam', None) or '').strip()
    archive_cfg = (getattr(folders, 'archive', None) or '').strip()
    junk_candidates = []
    if spam_cfg and spam_cfg.lower() != 'auto':
        junk_candidates.append(spam_cfg)
    for cand in ('Junk', 'Spam', '[Gmail]/Spam', 'INBOX.Junk', 'INBOX.Spam'):
        if cand not in junk_candidates:
            junk_candidates.append(cand)
    archive_candidates = []
    if archive_cfg:
        archive_candidates.append(archive_cfg)
    for cand in ('Archive', 'INBOX.Archive'):
        if cand not in archive_candidates:
            archive_candidates.append(cand)
    return {
        'junk': tuple(junk_candidates),
        'archive': tuple(archive_candidates),
        'sent': ('Sent', 'Sent Items', 'Sent Messages', '[Gmail]/Sent Mail'),
        'trash': ('Trash', 'Deleted Items', 'Deleted Messages', '[Gmail]/Trash'),
        'review': review,
    }


MAX_DISCOVERY_FOLDERS_PER_POLL = 20
DISCOVERY_RULE_BURST_THRESHOLD = 5
LEARNING_ENABLED_FOR_CUSTOM_FOLDERS = True
_CATCHALL_HINT_TOKENS = frozenset({
    'newsletter', 'newsletters', 'nieuwsbrief', 'nieuwsbrieven',
    'notification', 'notifications', 'notificaties', 'alerts', 'alert',
    'automated', 'auto', 'bulk', 'promotions', 'promo', 'marketing',
    'updates', 'feeds', 'lists', 'mailing', 'noreply', 'logs',
    'social', 'forums', 'receipts-auto', 'reclame',
})
_DISCOVERY_EXCLUDED_FLAGS = frozenset({
    r'\noselect', r'\nonexistent', r'\all', r'\allmail',
    r'\sent', r'\trash', r'\junk', r'\drafts', r'\archive',
})


def _detect_provider_kind(
    listed: tuple[tuple[frozenset[str], str], ...],
    imap_host: str = '',
    *,
    supports_gmail_labels: bool = False,
) -> str:
    host_low = str(imap_host or '').strip().lower()
    has_gmail_prefix = False
    has_dovecot_dot = False
    for _flags, name in listed or ():
        low = str(name or '').strip().lower()
        if low.startswith('[gmail]/') or low.startswith('[google mail]/') or low in ('[gmail]', '[google mail]'):
            has_gmail_prefix = True
        if low.startswith('inbox.'):
            has_dovecot_dot = True
    if supports_gmail_labels or has_gmail_prefix or 'gmail' in host_low or 'googlemail' in host_low:
        return 'gmail_label'
    if has_dovecot_dot:
        return 'dovecot_dot'
    if 'fastmail' in host_low:
        return 'fastmail'
    return 'standard'


def _folder_catchall_hint(folder_name: str) -> bool:
    segs = [s.strip().lower() for s in re.split(r'[/.]+', str(folder_name or '')) if s.strip()]
    if not segs:
        return False
    for seg in segs:
        if seg in _CATCHALL_HINT_TOKENS:
            return True
        words = [w for w in re.split(r'[\s_-]+', seg) if w]
        if any(w in _CATCHALL_HINT_TOKENS for w in words):
            return True
    return False


def _is_provider_system_folder(folder_name: str) -> bool:
    low = str(folder_name or '').strip().lower()
    return (
        low == 'inbox'
        or low.startswith('[gmail]/')
        or low.startswith('[google mail]/')
        or low == '[gmail]'
        or low == '[google mail]'
        or low == 'dokimasia'
        or low.startswith('dokimasia/')
        or low.startswith('dokimasia.')
        or low.startswith('inbox.dokimasia.')
        or low == 'inbox.dokimasia'
    )


def _gmail_all_mail_active(
    listed: tuple[tuple[frozenset[str], str], ...],
    *,
    context_exclude: tuple[str, ...] = (),
) -> bool:
    from . import imap_context as _ic
    for flags, name in listed or ():
        low = str(name or '').strip().lower()
        is_all = bool(flags & {r'\all', r'\allmail'}) or low in ('[gmail]/all mail', '[google mail]/all mail')
        if is_all:
            if context_exclude and _ic.folder_matches_exclude(name, context_exclude):
                continue
            return True
    return False


def _load_existing_context_folders(cur, mailbox: str) -> dict[str, dict]:
    mb = (mailbox or '').strip().lower()
    if not mb:
        return {}
    cur.execute("SELECT to_regclass('dokimasia.mailbox_context_folder') IS NOT NULL AS ok")
    if not bool(_first_val(cur.fetchone())):
        return {}
    cur.execute(
        """SELECT folder_id, folder_name, folder_uidvalidity, status, revision,
                  provider_kind, discovery_source, message_count, uidnext,
                  human_move_count, rule_move_count, noise_flags,
                  last_seen_at, last_activity_at, decided_at
             FROM dokimasia.mailbox_context_folder
            WHERE mailbox = %s""",
        (mb,),
    )
    out: dict[str, dict] = {}
    for row in cur.fetchall() or ():
        r = dict(row) if isinstance(row, dict) else {
            'folder_id': row[0], 'folder_name': row[1], 'folder_uidvalidity': row[2],
            'status': row[3], 'revision': row[4], 'provider_kind': row[5],
            'discovery_source': row[6], 'message_count': row[7], 'uidnext': row[8],
            'human_move_count': row[9], 'rule_move_count': row[10],
            'noise_flags': list(row[11] or ()), 'last_seen_at': row[12],
            'last_activity_at': row[13], 'decided_at': row[14],
        }
        out[str(r['folder_name'])] = r
    return out


def discover_context_folders_in_session(
    box,
    mailbox: str,
    *,
    cfg=None,
    existing_rows: dict[str, dict] | None = None,
    core_roles: dict[str, str] | None = None,
    inbox_vanished_count: int = 0,
    deadline: float | None = None,
    max_folders: int = MAX_DISCOVERY_FOLDERS_PER_POLL,
) -> dict:
    """Isolated read-only hybrid context-folder discovery (never mutates INBOX or core generations)."""
    from . import imap_context as _ic
    folders_cfg = getattr(cfg, 'folders', None)
    if folders_cfg is not None and getattr(folders_cfg, 'auto_discover_context_folders', True) is False:
        return {'listed_ok': False, 'skipped': 'disabled', 'updates': [], 'suspend': []}

    review_folder = str(getattr(folders_cfg, 'review', '') or '').strip() if folders_cfg is not None else ''
    spam_folder = str(getattr(folders_cfg, 'spam', '') or '').strip() if folders_cfg is not None else ''
    context_exclude = tuple(getattr(folders_cfg, 'context_exclude', ()) or ()) if folders_cfg is not None else ()
    imap_host = str(getattr(getattr(cfg, 'imap', None), 'host', '') or '')

    try:
        listed = tuple(box.list_folders(refresh=True))
    except Exception:
        return {'listed_ok': False, 'skipped': 'list_failed', 'updates': [], 'suspend': []}
    if not listed:
        return {'listed_ok': False, 'skipped': 'empty_list', 'updates': [], 'suspend': []}

    existing = dict(existing_rows or {})
    provider_kind = _detect_provider_kind(
        listed,
        imap_host=imap_host,
        supports_gmail_labels=bool(getattr(box, 'supports_gmail_labels', False)),
    )
    gmail_all_active = (
        provider_kind == 'gmail_label'
        and _gmail_all_mail_active(listed, context_exclude=context_exclude)
    )
    core_names = {str(v) for v in (core_roles or {}).values() if v}
    listed_wire_names = {name for _flags, name in listed}
    suspend: list[tuple[str, str]] = []

    # 1. Detect disappeared or newly-excluded approved folders so stale approvals are suspended.
    for fname, erow in existing.items():
        if erow.get('status') not in ('approved_context', 'approved_learning'):
            continue
        if fname not in listed_wire_names:
            suspend.append((fname, 'folder_missing'))
            continue
        if _is_provider_system_folder(fname) or _ic.is_context_excluded_folder(
            fname,
            box=box,
            review_folder=review_folder,
            spam_folder=spam_folder,
            context_exclude=context_exclude,
        ):
            suspend.append((fname, 'excluded_by_config'))

    # 2. Build eligible candidate list (preserving exact case-sensitive IMAP wire identity).
    candidates: list[tuple[frozenset[str], str]] = []
    for flags, name in listed:
        if not name or any(ord(ch) < 32 or ord(ch) == 127 for ch in name):
            continue
        if flags & _DISCOVERY_EXCLUDED_FLAGS:
            continue
        if name in core_names or _is_provider_system_folder(name):
            continue
        if _ic.is_context_excluded_folder(
            name,
            box=box,
            review_folder=review_folder,
            spam_folder=spam_folder,
            context_exclude=context_exclude,
        ):
            continue
        # Gmail \All deduplication: when allowed [Gmail]/All Mail is active, skip suggesting new
        # redundant user labels, while still refreshing STATUS for already-known/approved labels.
        if gmail_all_active and name not in existing:
            continue
        candidates.append((flags, name))

    # 3. Rotate bounded scan up to max_folders (oldest last_seen_at first, approved folders checked too).
    def _sort_key(item: tuple[frozenset[str], str]):
        _fl, nm = item
        er = existing.get(nm)
        if er is None:
            return (0, 0.0, nm)
        is_app = 0 if er.get('status') in ('approved_context', 'approved_learning') else 1
        ls = er.get('last_seen_at')
        ls_ts = ls.timestamp() if isinstance(ls, datetime) else 0.0
        return (1 + is_app, ls_ts, nm)

    candidates.sort(key=_sort_key)
    cap = max(1, min(MAX_DISCOVERY_FOLDERS_PER_POLL, int(max_folders)))
    updates: list[dict] = []
    now_dt = now()

    for _flags, fname in candidates[:cap]:
        if deadline is not None and time.monotonic() >= deadline:
            break
        st = box.folder_status(fname) if hasattr(box, 'folder_status') else None
        if st is None:
            continue
        msg_n = max(0, int(st.get('messages') or 0))
        uidnext = max(0, int(st.get('uidnext') or 0))
        uv = st.get('uidvalidity')
        uv_val = int(uv) if uv is not None and int(uv) >= 0 else None

        prev = existing.get(fname)
        prev_uidnext = int(prev.get('uidnext') or 0) if prev else 0
        prev_uv = prev.get('folder_uidvalidity') if prev else None
        prev_flags = list(prev.get('noise_flags') or ()) if prev else []

        delta = 0
        if prev is not None and uidnext > prev_uidnext and (prev_uv is None or uv_val is None or int(prev_uv) == uv_val):
            delta = uidnext - prev_uidnext

        human_delta = 0
        rule_delta = 0
        src = 'list'
        noise = set(prev_flags)
        if _folder_catchall_hint(fname):
            noise.add('catchall_name_hint')
        if delta >= DISCOVERY_RULE_BURST_THRESHOLD:
            rule_delta = delta
            src = 'move_rule'
            noise.add('high_rule_burst')
        elif delta > 0 and inbox_vanished_count > 0 and delta <= inbox_vanished_count + 2:
            human_delta = delta
            src = 'move_human'
        elif delta > 0:
            rule_delta = delta
            src = 'move_rule'

        act_at = now_dt if (delta > 0 or prev is None) else (prev.get('last_activity_at') or now_dt)
        updates.append({
            'folder_name': fname,
            'uidvalidity': uv_val,
            'provider_kind': provider_kind,
            'discovery_source': src,
            'message_count': msg_n,
            'uidnext': uidnext,
            'human_move_delta': human_delta,
            'rule_move_delta': rule_delta,
            'noise_flags': sorted(noise)[:16],
            'activity_at': act_at,
        })

    return {
        'listed_ok': True,
        'provider_kind': provider_kind,
        'gmail_all_active': gmail_all_active,
        'updates': updates,
        'suspend': suspend,
    }


def apply_context_folder_discovery(cur, mailbox: str, discovery_result: dict) -> dict:
    """Persist context-folder discovery strictly via Migration 034's scoped worker RPCs."""
    mb = (mailbox or '').strip().lower()
    if not mb or not isinstance(discovery_result, dict) or not discovery_result.get('listed_ok'):
        return {'upserted': 0, 'suspended': 0}
    cur.execute("SELECT to_regprocedure('dokimasia.upsert_discovered_context_folder("
                "text,text,bigint,text,text,integer,bigint,integer,integer,text[],timestamptz)') IS NOT NULL AS ok")
    if not bool(_first_val(cur.fetchone())):
        return {'upserted': 0, 'suspended': 0}

    upserted = 0
    suspended = 0
    for item in discovery_result.get('updates') or ():
        cur.execute(
            """SELECT dokimasia.upsert_discovered_context_folder(
                   %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::text[], %s
               )""",
            (
                mb,
                str(item['folder_name']),
                item.get('uidvalidity'),
                str(item.get('provider_kind') or 'standard'),
                str(item.get('discovery_source') or 'list'),
                int(item.get('message_count') or 0),
                int(item.get('uidnext') or 0),
                int(item.get('human_move_delta') or 0),
                int(item.get('rule_move_delta') or 0),
                list(item.get('noise_flags') or ()),
                item.get('activity_at'),
            ),
        )
        res = _first_val(cur.fetchone())
        if isinstance(res, dict):
            if res.get('ok'):
                upserted += 1
            if res.get('suspended'):
                suspended += 1

    for fname, reason in discovery_result.get('suspend') or ():
        cur.execute(
            "SELECT dokimasia.suspend_context_folder_approval(%s, %s, %s)",
            (mb, str(fname), str(reason)),
        )
        res = _first_val(cur.fetchone())
        if isinstance(res, dict) and res.get('suspended'):
            suspended += 1

    return {'upserted': upserted, 'suspended': suspended}


def load_stage2_context_folders(
    db,
    mailbox: str,
    *,
    cfg_extra: tuple[str, ...] = (),
    cfg_exclude: tuple[str, ...] = (),
    max_extra: int = 5,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Merge TOML context_extra + Portal approved folders (<=5), filtered by TOML + Portal exclusions."""
    from . import imap_context as _ic

    mb = (mailbox or '').strip().lower()
    base_extra = tuple(str(x).strip() for x in (cfg_extra or ()) if str(x or '').strip())
    base_exclude = tuple(str(x).strip() for x in (cfg_exclude or ()) if str(x or '').strip())
    portal_approved: list[str] = []
    portal_excluded: list[str] = []

    if db is not None and mb:
        try:
            with db.cursor() as cur:
                cur.execute("SELECT to_regclass('dokimasia.mailbox_context_folder') IS NOT NULL AS ok")
                if _first_val(cur.fetchone()) is True:
                    cur.execute(
                        """SELECT folder_name, status
                             FROM dokimasia.mailbox_context_folder
                            WHERE mailbox = %s
                              AND status IN ('approved_context', 'approved_learning', 'excluded')
                            ORDER BY last_activity_at DESC, human_move_count DESC, folder_id ASC""",
                        (mb,),
                    )
                    for row in cur.fetchall() or ():
                        fname = str((row['folder_name'] if isinstance(row, dict) else row[0]) or '')
                        st = str((row['status'] if isinstance(row, dict) else row[1]) or '')
                        if not fname or fname.lower() == 'inbox':
                            continue
                        if st == 'excluded':
                            portal_excluded.append(fname)
                        elif st in ('approved_context', 'approved_learning'):
                            portal_approved.append(fname)
        except Exception:
            if not getattr(db, 'autocommit', False):
                try:
                    db.rollback()
                except Exception:
                    pass

    effective_exclude = tuple(dict.fromkeys([*base_exclude, *portal_excluded]))
    merged: list[str] = []
    seen_wire: set[str] = set()
    for cand in (*base_extra, *portal_approved):
        if not cand or cand.lower() == 'inbox' or cand in seen_wire:
            continue
        if _ic.is_context_excluded_folder(cand, context_exclude=effective_exclude):
            continue
        seen_wire.add(cand)
        merged.append(cand)
        if len(merged) >= max(0, int(max_extra)):
            break
    return tuple(merged), effective_exclude


def run_round(dsn, imap, review, *, cfg=None):
    mailbox = imap.mailbox
    existing_ctx: dict[str, dict] = {}
    with transaction(dsn, readonly=True, statement_timeout_ms=5000, lock_timeout_ms=1000) as cur:
        pilot_row = _pilot_row(cur, mailbox)
        if pilot_row is not None and not pilot_row['active']:
            return None
        legacy_scope = bool(pilot_row is not None and pilot_row['active'] and scope(cur, mailbox))
        previous = _polls(cur, mailbox)
        known = {}
        bindings = _aliases(cur, mailbox) if legacy_scope else {}
        for folder, uv, uid in bindings:
            known.setdefault((folder, uv), []).append(uid)
        existing_ctx = _load_existing_context_folders(cur, mailbox)
    expected = previous[0]['poll_id'] if previous else None
    fallback = dict(pilot_row['folders'], review=review) if legacy_scope else _unified_fallback(review, cfg=cfg)
    box = Mailbox(imap.host, imap.port, mailbox, imap.password, timeout=5)
    started = now()
    scan_deadline = time.monotonic() + MAX_SCAN.total_seconds()
    target_mids: dict[tuple[str, int, int], str] = {}
    custom_target_mids: dict[tuple[str, int, int], tuple[str, str, str]] = {}
    ctx_discovery: dict | None = None
    try:
        box.connect()
        started, ended, maps = scan(box, fallback, known, strict=legacy_scope)
        core_roles = {
            role: str(row[0])
            for role, row in (maps or {}).items()
            if role != _CUSTOM_LEARNING_KEY and row
        }
        if (maps and len(previous) >= 2 and previous[0]['status'] == 'complete'
                and contiguous(previous[0], started, maps)):
            confirmed = _confirmed_targets(previous[1]['maps'], previous[0]['maps'], maps)
            if 0 < len(confirmed) <= MAX_CHANGES:
                target_mids = peek_message_ids(box, [t for _role, t in confirmed])
        # Isolated read-only scan of live approved_learning folders within remaining MAX_SCAN budget;
        # stored under _CUSTOM_LEARNING_KEY so core generations() and Archive/Junk continuity stay untouched.
        if maps and LEARNING_ENABLED_FOR_CUSTOM_FOLDERS and existing_ctx and time.monotonic() < scan_deadline - 2.0:
            try:
                custom_maps = _scan_approved_learning_folders(
                    box,
                    existing_ctx,
                    core_roles=core_roles,
                    cfg=cfg,
                    deadline=scan_deadline - 1.5,
                )
                if custom_maps:
                    maps[_CUSTOM_LEARNING_KEY] = custom_maps
                    if (len(previous) >= 2 and previous[0]['status'] == 'complete'
                            and contiguous(previous[0], started, maps)):
                        live_approved_at_scan = {
                            fn: row for fn, row in existing_ctx.items()
                            if row.get('status') == 'approved_learning' and fn in custom_maps
                        }
                        confirmed_custom = _confirmed_custom_targets(
                            previous[1]['maps'], previous[0]['maps'], maps, live_approved_at_scan,
                        )
                        if 0 < len(confirmed_custom) <= MAX_CHANGES:
                            custom_target_mids = peek_custom_learning_targets(
                                box, [t for _role, t in confirmed_custom],
                            )
            except Exception as exc:
                log.warning('approved_learning scan skipped (%s)', type(exc).__name__)
        # Isolated hybrid context-folder discovery within remaining MAX_SCAN budget;
        # never alters core maps/generations or interrupts core poll continuity.
        if time.monotonic() < scan_deadline - 2.0:
            try:
                inbox_vanished = 0
                if maps and previous and previous[0].get('maps') and 'inbox' in maps and 'inbox' in previous[0]['maps']:
                    prev_in = inventory(previous[0]['maps']).get('inbox', set())
                    cur_in = inventory(maps).get('inbox', set())
                    inbox_vanished = len(prev_in - cur_in)
                ctx_discovery = discover_context_folders_in_session(
                    box,
                    mailbox,
                    cfg=cfg,
                    existing_rows=existing_ctx,
                    core_roles=core_roles,
                    inbox_vanished_count=inbox_vanished,
                    deadline=scan_deadline,
                )
            except Exception as exc:
                log.warning('context_folder discovery skipped (%s)', type(exc).__name__)
    except Incomplete as exc:
        log.warning('behavior_v1 IMAP gap (%s)', str(exc))  # fixed local reason codes only
        ended, maps = now(), {}
    except Exception as exc:
        log.warning('behavior_v1 IMAP gap (%s)', type(exc).__name__)
        ended, maps = now(), {}
    finally:
        box.close()
    with transaction(dsn, statement_timeout_ms=5000, lock_timeout_ms=1000) as cur:
        res = apply_round(
            cur, mailbox, expected, started, ended, maps, bindings,
            target_mids=target_mids,
            custom_target_mids=custom_target_mids,
            unified_default=True,
            cfg=cfg,
        )
    if ctx_discovery and ctx_discovery.get('listed_ok'):
        try:
            with transaction(dsn, statement_timeout_ms=5000, lock_timeout_ms=1000) as cur:
                apply_context_folder_discovery(cur, mailbox, ctx_discovery)
        except Exception as exc:
            log.warning('context_folder discovery persist skipped (%s)', type(exc).__name__)
    return res


def _enrolled(dsn, mailbox, *, monitor_folder_moves: bool = True):
    if not dsn or not mailbox or not monitor_folder_moves:
        return False
    try:
        with transaction(dsn, readonly=True) as cur:
            cur.execute("SELECT to_regclass('profile_behavior_poll') IS NOT NULL AS ok")
            return bool(cur.fetchone()['ok'])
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


def start(dsn, imap, review, *, cfg=None):
    mailbox = getattr(imap, 'mailbox', '')
    acts = getattr(cfg, 'actions', None)
    monitor_enabled = True if acts is None else (
        getattr(acts, 'mode', 'move') != 'dark'
        and bool(getattr(acts, 'monitor_folder_moves', True))
    )
    if not dsn or not mailbox or not _enrolled(dsn, mailbox, monitor_folder_moves=monitor_enabled):
        return None
    stop = threading.Event()

    def loop():
        while not stop.is_set():
            started = time.monotonic()
            try:
                status = run_round(dsn, imap, review, cfg=cfg)
                if status:
                    log.info('behavior_v1 observation=%s', status)
            except Exception as exc:
                log.warning(
                    'behavior_v1 unavailable (%s at %s), no advice committed',
                    type(exc).__name__,
                    _safe_exc_location(exc),
                )
            stop.wait(max(0, CADENCE - (time.monotonic() - started)))

    threading.Thread(target=loop, name='profile-behavior-monitor', daemon=True).start()
    return stop
