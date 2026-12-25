"""P1 intake and durable flag executor. The pilot never calls the legacy mover."""
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import re
import sys
import tempfile
from typing import Any

import psycopg2
from psycopg2.extras import Json, RealDictCursor

from .actions import FLAG_COLOURS, ALL_BITS, dokimasia_keyword_for, thunderbird_label_for
from . import actions as _actions
from .policy import DEFAULT_QUARANTINE_FOLDER, KNOWN_QUARANTINE_FOLDERS
from . import decisions, profile_observation as obs, review_feedback, telemetry
from .features import registrable_domain

log = logging.getLogger(__name__)
BOUND = {'ordinary', 'shape_only', 'profile_delta', 'stage2'}
UNBOUND_PROTECTIVE_REASONS = frozenset({
    'unbound_protective_flag',
    'unbound_high_risk_quarantine',
    'stage2_unbound_flag',
    'stage2_unbound_quarantine',
})
MAX_QUARANTINE_MARK_ATTEMPTS = 5
VERSION = 'profile_action_v1'


def protective_delivery_digest(mailbox: str, uv: int, uid: int, snapshot: str) -> str | None:
    """Cryptographic binding for protective IMAP actions on unbound/malformed headers.

    Kept strictly separate from the shared portal/learning `source_digest` so malformed
    Message-ID or From headers can still receive protective flags / Tier-A UIDPLUS quarantine
    moves without ever unlocking learning, grants, payment anchors, or portal authority.
    """
    if not mailbox or not isinstance(uv, int) or uv < 1 or not isinstance(uid, int) or uid < 1:
        return None
    snap = str(snapshot or '')
    if not re.fullmatch(r'[a-f0-9]{64}', snap):
        return None
    return review_feedback.digest(['profile_protective_delivery_v1', mailbox, int(uv), int(uid), snap])


def set_phase(cur, mailbox, mode, actor, reason):
    if (not mailbox or '@' not in mailbox
            or mode not in ('active', 'card_only', 'flag_only')
            or not actor.strip() or not reason.strip()):
        raise ValueError('invalid mailbox phase change')
    # Caller owns this short transaction; a successful acquire proves no
    # live executor holds this mailbox. Never overwrite an earlier policy.
    cur.execute('SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0)) AS acquired',
                (f'profile-action:{mailbox}',))
    if not cur.fetchone()['acquired']:
        raise RuntimeError('executor busy; stop not yet confirmed')
    current = policy(cur, mailbox)
    if current['mode'] == mode and current['policy_id'] is not None:
        return current
    cur.execute('''SELECT EXISTS (SELECT FROM profile_action_outbox WHERE mailbox=%s
                    AND status IN ('applying','copy_verified','uncertain')) AS unresolved''', (mailbox,))
    if cur.fetchone()['unresolved'] and mode in ('active', 'flag_only'):
        raise RuntimeError('unreconciled actions; cannot enable writes')
    cur.execute('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (mailbox,))
    cur.execute('INSERT INTO profile_action_policy(mailbox,mode,actor,reason) VALUES(%s,%s,%s,%s) RETURNING policy_id,mode',
                (mailbox, mode, actor, reason))
    return cur.fetchone()


def report(cur, mailbox, start, end):
    cur.execute('''SELECT d.id AS decision_id,s.observation_id,s.reason AS source_reason,
                        a.action_id,a.ordinary_action,a.effective_action,a.status,r.reason AS execution_reason,
                        r.proof->'copy_verified' AS copy_verified,r.proof->'source_absent' AS source_absent
                   FROM profile_decision_source s JOIN decision d ON d.profile_source_key=s.source_key AND d.mailbox=s.mailbox
                   LEFT JOIN LATERAL (
                       SELECT a_1.action_id, a_1.ordinary_action, a_1.effective_action, a_1.status
                       FROM profile_action_outbox a_1
                       WHERE a_1.decision_id=d.id AND a_1.version='profile_action_v1'
                       ORDER BY a_1.action_id DESC LIMIT 1
                   ) a ON true
                   LEFT JOIN profile_action_receipt r ON r.action_id=a.action_id
                   WHERE s.mailbox=%s AND s.recorded_at >= %s AND s.recorded_at < %s ORDER BY d.id''',
                (mailbox,start,end))
    rows = [dict(row) for row in cur.fetchall()]
    state = dict(policy(cur, mailbox))
    return {'version': VERSION, 'policy': state, 'cards': len(rows),
            'cards_with_confirmed_action': sum(r['status']=='succeeded' for r in rows),
            'confirmed_moves': sum(r['execution_reason']=='moved_verified' for r in rows),
            'uncertain': sum(r['status']=='uncertain' for r in rows), 'rows': rows}


def sender_ok(sender):
    return bool(re.fullmatch(r'[^@\s<>\x00-\x1f\x7f]+@[^@\s<>\x00-\x1f\x7f]+', sender or ''))


def source_digest(row, snapshot):
    if not row or row['status'] != 'classified' or not sender_ok(row['from_addr']):
        return None
    return review_feedback.digest(['profile_decision_source_v1', snapshot, row['from_addr'], row['message_id'] or None])


def policy(cur, mailbox):
    cur.execute('''SELECT policy_id, mode FROM profile_action_policy
                   WHERE mailbox=%s ORDER BY policy_id DESC LIMIT 1''', (mailbox,))
    return cur.fetchone() or {'policy_id': None, 'mode': 'active'}


def is_paused(cur, mailbox) -> bool:
    """True when the mailbox write circuit breaker or manual pause is active (card_only)."""
    return policy(cur, mailbox)['mode'] == 'card_only'


def effective_mode(cur, cfg) -> str:
    """Single effective action mode: TOML steady-state overlaid by DB card_only circuit breaker."""
    toml_mode = getattr(getattr(cfg, 'actions', None), 'mode', 'dark') or 'dark'
    if toml_mode == 'dark':
        return 'dark'
    mailbox = getattr(getattr(cfg, 'imap', None), 'mailbox', '') or ''
    if mailbox and is_paused(cur, mailbox):
        return 'card_only'
    return toml_mode


def _conflict(cur, mailbox, ident):
    cur.execute("SELECT EXISTS(SELECT FROM profile_reconciliation WHERE mailbox=%s AND observation_id=%s "
                "AND reason IN ('source_identity_conflict','action_source_replay_conflict')) AS conflict", (mailbox, ident))
    return cur.fetchone()['conflict']


def _identity(cur, mailbox, uv, uid, ident):
    return (ident is not None and obs._alias(cur, mailbox, ('INBOX', uv, uid)) == ident
            and not _conflict(cur, mailbox, ident))


def daemon_manifest():
    try:
        data = json.loads(Path('/app/build-manifest.json').read_text())['components']['daemon']['sha']
        return data if re.fullmatch(r'[a-f0-9]{64}', data) else None
    except (OSError, KeyError, ValueError, TypeError):
        return None


def _grant(cur, mailbox, ident, *, grant_id=None):
    """Legacy P0 operator grant lookup (retained for backward compatibility with existing tests/grants)."""
    manifest = daemon_manifest()
    if not manifest:
        return None
    cur.execute("SELECT to_regclass('profile_manual_correction') IS NOT NULL AS installed")
    correction = '''AND NOT EXISTS (SELECT FROM profile_manual_correction x JOIN profile_action_outbox a
                   ON (a.mailbox,a.action_id)=(x.mailbox,x.original_action_id)
                  WHERE e.source_contract='review_v4' AND (a.mailbox,a.decision_id)=(e.mailbox,e.decision_id))''' if cur.fetchone()['installed'] else ''
    cur.execute('''SELECT g.grant_id,g.effect,g.evidence_id FROM profile_action_grant g
        JOIN profile_delivery d ON d.mailbox=g.mailbox AND d.observation_id=%(ident)s
        JOIN profile_scope scope ON scope.mailbox=d.mailbox AND scope.active
            AND scope.delivery_namespace=d.source_namespace
        JOIN LATERAL (SELECT * FROM profile_observation o WHERE o.mailbox=d.mailbox AND o.observation_id=d.observation_id
            ORDER BY snapshot_id DESC LIMIT 1) o ON true
        JOIN profile_match_shadow m ON m.snapshot_id=o.snapshot_id AND m.result='would_flag_spam'
        JOIN profile_evidence e ON e.evidence_id=g.evidence_id AND e.mailbox=g.mailbox
        JOIN profile_observation ref ON ref.snapshot_id=e.snapshot_id
        WHERE g.mailbox=%(box)s AND g.daemon_manifest=%(manifest)s
          AND (%(grant)s IS NULL OR g.grant_id=%(grant)s)
          AND o.quality='vergelijkbaar' AND o.veto IS NULL AND e.verdict='spam' AND e.support='explicit'
          AND g.evidence_id=ANY(m.evidence_ids) AND o.sender_digest=g.sender_digest AND ref.sender_digest=g.sender_digest
          AND o.comparison_version=g.comparison_version AND o.comparison_digest=g.comparison_digest
          AND ref.comparison_version=g.comparison_version AND ref.comparison_digest=g.comparison_digest
          AND d.delivered_at >= GREATEST(g.begins_at,g.recorded_at,clock_timestamp()-interval '10 minutes')
          AND d.delivered_at <= clock_timestamp() AND clock_timestamp()<g.ends_at
          AND NOT EXISTS (SELECT FROM profile_action_grant_stop s WHERE s.grant_id=g.grant_id)
          AND NOT EXISTS (SELECT FROM profile_evidence_stop s
            LEFT JOIN profile_evidence se ON se.mailbox=s.mailbox AND se.evidence_id=s.evidence_id
            LEFT JOIN profile_observation so ON so.snapshot_id=se.snapshot_id
            WHERE s.mailbox=g.mailbox AND s.effective_at<=clock_timestamp()
              AND (s.evidence_id=g.evidence_id OR
                   (COALESCE(s.sender_digest,so.sender_digest),COALESCE(s.comparison_version,so.comparison_version),
                    COALESCE(s.comparison_digest,so.comparison_digest))=(g.sender_digest,g.comparison_version,g.comparison_digest)))
          AND NOT EXISTS (SELECT FROM profile_evidence other JOIN profile_observation c ON c.snapshot_id=other.snapshot_id
            WHERE other.mailbox=g.mailbox AND other.verdict='valid' AND other.support IN ('explicit','sent_reply')
              AND (c.sender_digest,c.comparison_version,c.comparison_digest)=(g.sender_digest,g.comparison_version,g.comparison_digest))
          AND NOT EXISTS (SELECT FROM profile_reconciliation r WHERE r.mailbox=g.mailbox
              AND r.observation_id=e.observation_id AND r.reason='source_identity_conflict')
          AND (g.effect='flag' OR EXISTS (SELECT FROM pg_constraint WHERE conrelid=to_regclass('decision_review_result')
              AND conname='decision_review_result_contract_check' AND convalidated))
          ''' + correction + '''
        ORDER BY (g.effect='move') DESC,g.grant_id DESC LIMIT 1''',
        {'box': mailbox, 'ident': ident, 'manifest': manifest, 'grant': grant_id})
    return cur.fetchone()


def shadow_delta(observer, ident):
    if observer is None or ident is None:
        return False
    def read(cur, mailbox):
        cur.execute('''SELECT m.result FROM profile_match_shadow m JOIN profile_observation s
                       USING (mailbox,observation_id,snapshot_id) WHERE m.mailbox=%s AND m.observation_id=%s
                       AND m.snapshot_id = (SELECT max(snapshot_id) FROM profile_observation
                                               WHERE mailbox=%s AND observation_id=%s)''',
                    (mailbox, ident, mailbox, ident))
        return (cur.fetchone() or {}).get('result') == 'different_from_confirmed'
    return bool(observer.run(read))


def _is_high_risk_quarantine(dossier, action: str) -> bool:
    return bool(
        action in ('flag_and_move', 'move_review')
        and (int((dossier or {}).get('level') or 0) >= 3 or bool((dossier or {}).get('high_confidence_hard')))
        and not (dossier or {}).get('protected')
    )


def intake(cur, *, mailbox, uv, uid, ident=None, snapshot, dossier, action, colour, weak=False, delta=False,
           want_card=True, may_flag=True, may_move=False, source_reason=None):
    """Caller owns the ledger transaction and sender lock. No network here."""
    cur.execute("SELECT to_regclass('profile_decision_source') IS NOT NULL AS installed")
    if not cur.fetchone()['installed']:
        raise RuntimeError('profile action schema not installed')
    grant = (_grant(cur, mailbox, ident) if ident is not None and may_flag and not any(
              dossier.get(k) for k in ('protected', 'hard','covered_hard','payment_change')) else None)
    if grant and grant['effect'] == 'move' and not may_move:
        grant = None
    if not (want_card or weak or delta or grant):
        return None
    cur.execute('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (mailbox,))
    cur.execute('SELECT 1 FROM mailbox WHERE addr=%s FOR UPDATE', (mailbox,))
    if not isinstance(uv, int) or uv < 1:
        return None
    row = decisions._mail_source(cur, mailbox, uv, uid)
    digest = source_digest(row, snapshot)
    mid_valid = bool(row and obs.mid_digest(row['message_id']))
    sender_valid = bool(row and sender_ok(row['from_addr']) and dossier.get('sender_unique'))
    if ident is not None:
        binding = _identity(cur, mailbox, uv, uid, ident)
    else:
        binding = True
    if ident is not None and not binding:
        reason = 'source_conflict'
    elif digest is None or not dossier.get('sender_unique'):
        reason = 'sender_unbound'
    elif source_reason == 'stage2':
        reason = 'stage2'
    elif weak:
        reason = 'shape_only'
    elif delta and action == 'none':
        reason = 'profile_delta'
    else:
        reason = 'ordinary'
    identity_bound = bool(reason in BOUND and mid_valid and sender_valid and digest is not None)
    dossier_out = dict(dossier or {})
    if not identity_bound:
        if reason == 'source_conflict':
            dossier_out['identity_issue'] = 'source_conflict'
        elif not mid_valid:
            dossier_out['identity_issue'] = 'invalid_message_id'
        else:
            dossier_out['identity_issue'] = 'unbound_sender'
        p_dig = protective_delivery_digest(mailbox, uv, uid, snapshot)
        if p_dig:
            dossier_out['protective_digest'] = p_dig
    alias = f'{uv}:{uid}'
    if ident is not None:
        cur.execute('''SELECT d.id,s.source_key,s.uidvalidity,s.uid,s.snapshot_digest FROM profile_decision_source s
                       LEFT JOIN decision d ON d.mailbox=s.mailbox AND d.profile_source_key=s.source_key
                       WHERE s.mailbox=%s AND (s.observation_id=%s OR (s.uidvalidity,s.uid)=(%s,%s))''',
                    (mailbox, ident, uv, uid))
    else:
        cur.execute('''SELECT d.id,s.source_key,s.uidvalidity,s.uid,s.snapshot_digest FROM profile_decision_source s
                       LEFT JOIN decision d ON d.mailbox=s.mailbox AND d.profile_source_key=s.source_key
                       WHERE s.mailbox=%s AND (s.uidvalidity,s.uid)=(%s,%s)''',
                    (mailbox, uv, uid))
    existing = cur.fetchall()
    if existing:
        if (len(existing) == 1 and (existing[0]['uidvalidity'],existing[0]['uid'],existing[0]['snapshot_digest'])
                == (uv,uid,snapshot)):
            return existing[0]['id']
        if ident is not None:
            obs.audit(cur, mailbox, 'action_source_replay_conflict', review_feedback.digest([alias,snapshot]), ident)
        return None
    # Never convert a historical decision or its receipts to the new contract.
    if decisions._question(cur, mailbox, 'mail', alias, 1):
        if ident is not None:
            obs.audit(cur, mailbox, 'action_historical_question', review_feedback.digest([alias,snapshot]), ident)
        return None
    cur.execute('''INSERT INTO profile_decision_source(mailbox,observation_id,uidvalidity,uid,snapshot_digest,reason,dossier)
                   VALUES(%s,%s,%s,%s,%s,%s,%s) RETURNING source_key''',
                (mailbox, ident if (ident is not None and binding) else None, uv, uid, snapshot, reason, Json(dossier_out)))
    source_key = cur.fetchone()['source_key']
    cur.execute('''INSERT INTO decision(mailbox,kind,source_id,source_version,source_digest,source_folder,
                        profile_source_key,published_at,deadline)
                   VALUES(%s,'mail',%s,1,%s,'INBOX',%s,statement_timestamp(),
                          statement_timestamp()+interval '7 days') RETURNING id''',
                (mailbox, alias, digest or snapshot, source_key))
    decision_id = cur.fetchone()['id']
    state = policy(cur, mailbox)
    high_risk_move = bool(may_move and _is_high_risk_quarantine(dossier_out, action))
    is_high_risk_threat = bool(
        int(dossier_out.get('level') or 0) >= 3 or bool(dossier_out.get('high_confidence_hard'))
    )
    can_ordinary_write = bool(
        identity_bound
        and may_flag
        and (grant or high_risk_move or (not weak and action != 'none' and colour in FLAG_COLOURS))
        and state['mode'] != 'card_only'
    )
    can_unbound_protective = bool(
        not identity_bound
        and reason != 'source_conflict'
        and is_high_risk_threat
        and row and row['status'] == 'classified'
        and bool(dossier_out.get('protective_digest'))
        and not dossier_out.get('protected')
        and may_flag
        and (high_risk_move or (not weak and action != 'none' and colour in FLAG_COLOURS))
        and state['mode'] != 'card_only'
    )
    if can_ordinary_write:
        if grant:
            eff_action = grant['effect']
            eff_colour = 'orange'
            eff_reason = 'explicit_match'
        elif high_risk_move:
            eff_action = 'move'
            eff_colour = colour if colour in FLAG_COLOURS else 'red'
            eff_reason = 'high_risk_quarantine'
        else:
            eff_action = 'flag'
            eff_colour = colour if colour in FLAG_COLOURS else 'orange'
            eff_reason = 'stage2' if source_reason == 'stage2' else 'ordinary'
        cur.execute('''INSERT INTO profile_action_outbox(mailbox,decision_id,source_key,ordinary_action,
                        effective_action,policy_id,colour,reason,grant_id,evidence_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                    (mailbox, decision_id, source_key, action, eff_action, state['policy_id'],
                     eff_colour, eff_reason, grant and grant['grant_id'], grant and grant['evidence_id']))
    elif can_unbound_protective:
        if high_risk_move:
            eff_action = 'move'
            eff_colour = colour if colour in FLAG_COLOURS else 'red'
            eff_reason = 'stage2_unbound_quarantine' if source_reason == 'stage2' else 'unbound_high_risk_quarantine'
        else:
            eff_action = 'flag'
            eff_colour = colour if colour in FLAG_COLOURS else 'red'
            eff_reason = 'stage2_unbound_flag' if source_reason == 'stage2' else 'unbound_protective_flag'
        cur.execute('''INSERT INTO profile_action_outbox(mailbox,decision_id,source_key,ordinary_action,
                        effective_action,policy_id,colour,reason,grant_id,evidence_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,NULL,NULL)''',
                    (mailbox, decision_id, source_key, action, eff_action, state['policy_id'],
                     eff_colour, eff_reason))
    return decision_id


def enqueue_stage2_action(
    cur,
    *,
    mailbox: str,
    uv: int,
    uid: int,
    snapshot: str,
    dossier: dict,
    action: str,
    colour: str,
    may_flag: bool,
    may_move: bool,
    kind: str,
    text: str,
    sender_name: str = '',
    suppress_push: bool = False,
    emit_alert: bool = True,
) -> dict[str, Any]:
    """Bind or reuse a unified decision card + enqueue a Stage-2 outbox action cleanly."""
    cur.execute("SELECT to_regclass('profile_decision_source') IS NOT NULL AS installed")
    if not cur.fetchone()['installed'] or not snapshot or not re.fullmatch(r'[a-f0-9]{64}', snapshot):
        return {'decision_id': None, 'action_id': None, 'reused': False}
    cur.execute('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (mailbox,))
    cur.execute('SELECT 1 FROM mailbox WHERE addr=%s FOR UPDATE', (mailbox,))
    alias = f'{uv}:{uid}'
    row = decisions._mail_source(cur, mailbox, uv, uid)
    digest = source_digest(row, snapshot)
    mid_valid = bool(row and obs.mid_digest(row['message_id']))
    sender_valid = bool(row and sender_ok(row['from_addr']) and dossier.get('sender_unique'))
    identity_bound = bool(row and mid_valid and sender_valid and digest is not None)
    dossier_out = dict(dossier or {})
    if not identity_bound:
        dossier_out['identity_issue'] = 'invalid_message_id' if not mid_valid else 'unbound_sender'
        p_dig = protective_delivery_digest(mailbox, uv, uid, snapshot)
        if p_dig:
            dossier_out['protective_digest'] = p_dig
    cur.execute('''SELECT d.id, d.status, s.source_key, s.snapshot_digest, s.reason AS source_reason
                   FROM profile_decision_source s
                   JOIN decision d ON d.mailbox=s.mailbox AND d.profile_source_key=s.source_key
                   WHERE s.mailbox=%s AND s.uidvalidity=%s AND s.uid=%s
                   ORDER BY d.id DESC LIMIT 1''', (mailbox, uv, uid))
    existing = cur.fetchone()
    reused = False
    existing_conflict = False
    if existing:
        decision_id = existing['id']
        source_key = existing['source_key']
        existing_conflict = existing.get('source_reason') == 'source_conflict'
        reused = True
        if existing['status'] == 'open':
            cur.execute('UPDATE profile_decision_source SET dossier=%s WHERE source_key=%s',
                        (Json(dossier_out), source_key))
    else:
        if decisions._question(cur, mailbox, 'mail', alias, 1):
            # Legacy non-profile decision exists for this delivery; do not collide.
            return {'decision_id': None, 'action_id': None, 'reused': False, 'legacy_exists': True}
        reason = 'sender_unbound' if (not sender_valid or digest is None) else 'stage2'
        cur.execute('''INSERT INTO profile_decision_source(mailbox,observation_id,uidvalidity,uid,snapshot_digest,reason,dossier)
                       VALUES(%s,NULL,%s,%s,%s,%s,%s) RETURNING source_key''',
                    (mailbox, uv, uid, snapshot, reason, Json(dossier_out)))
        source_key = cur.fetchone()['source_key']
        cur.execute('''INSERT INTO decision(mailbox,kind,source_id,source_version,source_digest,source_folder,
                            profile_source_key,published_at,deadline)
                       VALUES(%s,'mail',%s,1,%s,'INBOX',%s,statement_timestamp(),
                              statement_timestamp()+interval '7 days') RETURNING id''',
                    (mailbox, alias, digest or snapshot, source_key))
        decision_id = cur.fetchone()['id']

    if emit_alert and decision_id is not None:
        notice(
            cur,
            mailbox=mailbox,
            ident=decision_id,
            kind=kind,
            text=text,
            sender_name=sender_name,
            suppress_push=suppress_push,
        )

    action_id = None
    skipped_reason = None
    state = policy(cur, mailbox)
    high_risk_move = bool(may_move and _is_high_risk_quarantine(dossier_out, action))
    is_high_risk_threat = bool(
        int(dossier_out.get('level') or 0) >= 3 or bool(dossier_out.get('high_confidence_hard'))
    )
    eff_action = 'move' if high_risk_move else ('flag' if (may_flag and action != 'none') else None)
    eff_colour = colour if colour in FLAG_COLOURS else ('red' if eff_action == 'move' else 'orange')
    unbound_ok = bool(
        not identity_bound
        and not existing_conflict
        and is_high_risk_threat
        and row and row['status'] == 'classified'
        and bool(dossier_out.get('protective_digest'))
        and not dossier_out.get('protected')
    )
    if eff_action is None:
        skipped_reason = 'no_imap_action'
    elif state['mode'] == 'card_only':
        skipped_reason = 'policy_stopped'
    elif existing_conflict:
        skipped_reason = 'source_conflict'
    elif not identity_bound and not unbound_ok:
        skipped_reason = 'source_unbound'
    else:
        cur.execute('''SELECT action_id, effective_action, colour, status FROM profile_action_outbox
                       WHERE mailbox=%s AND decision_id=%s AND version='profile_action_v1'
                         AND status IN ('pending','applying','copy_verified')
                       ORDER BY action_id DESC LIMIT 1''',
                    (mailbox, decision_id))
        in_flight = cur.fetchone()
        if in_flight:
            if in_flight['effective_action'] == eff_action and in_flight['colour'] == eff_colour:
                action_id = in_flight['action_id']
            elif in_flight['status'] == 'pending':
                cur.execute('''UPDATE profile_action_outbox SET status='no_effect'
                               WHERE action_id=%s AND status='pending' RETURNING action_id''',
                            (in_flight['action_id'],))
                stopped = cur.fetchone()
                if stopped:
                    cur.execute('''INSERT INTO profile_action_receipt(action_id,status,reason,proof)
                                   VALUES(%s,'no_effect','stage2_upgraded',%s)''',
                                (stopped['action_id'], Json({'upgraded_to': eff_action, 'colour': eff_colour})))
                    in_flight = None
            else:
                # Action is actively applying/copy_verified; do not collide with in-flight write.
                action_id = in_flight['action_id']
        if not in_flight:
            if identity_bound:
                eff_reason = 'stage2_quarantine' if eff_action == 'move' else 'stage2_upgrade'
            else:
                eff_reason = 'stage2_unbound_quarantine' if eff_action == 'move' else 'stage2_unbound_flag'
            cur.execute('''INSERT INTO profile_action_outbox(mailbox,decision_id,source_key,ordinary_action,
                            effective_action,policy_id,colour,reason,grant_id,evidence_id)
                           VALUES(%s,%s,%s,%s,%s,%s,%s,%s,NULL,NULL) RETURNING action_id''',
                        (mailbox, decision_id, source_key, action, eff_action, state['policy_id'],
                         eff_colour, eff_reason))
            action_id = cur.fetchone()['action_id']
    return {'decision_id': decision_id, 'action_id': action_id, 'reused': reused, 'skipped_reason': skipped_reason}


def supersede_stale_uidvalidity(cur, mailbox: str, old_uidvalidity: int) -> int:
    """Cancel pending outbox rows referencing a superseded INBOX UIDVALIDITY."""
    if not mailbox or not old_uidvalidity:
        return 0
    cur.execute("SELECT to_regclass('profile_action_outbox') IS NOT NULL AS installed")
    if not cur.fetchone()['installed']:
        return 0
    cur.execute('''WITH stale AS (
                       UPDATE profile_action_outbox o SET status='no_effect'
                       WHERE o.mailbox=%s AND o.status='pending'
                         AND (
                             (o.version='profile_action_v1' AND EXISTS (
                                 SELECT 1 FROM profile_decision_source s
                                 WHERE s.mailbox=o.mailbox AND s.source_key=o.source_key
                                   AND s.folder='INBOX' AND s.uidvalidity=%s
                             ))
                             OR (o.version='profile_manual_v1' AND o.manual_folder='INBOX'
                                 AND o.manual_uidvalidity=%s)
                         )
                       RETURNING o.action_id
                   )
                   INSERT INTO profile_action_receipt(action_id,status,reason,proof)
                   SELECT action_id,'no_effect','uidvalidity_changed',
                          jsonb_build_object('old_uidvalidity',%s)
                   FROM stale
                   RETURNING action_id''',
                (mailbox, int(old_uidvalidity), int(old_uidvalidity), int(old_uidvalidity)))
    return len(cur.fetchall() or ())


def _has_suppress_push_col(cur, table_name: str) -> bool:
    cur.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute "
        "WHERE attrelid = to_regclass(%s) AND attname = 'suppress_push' AND NOT attisdropped) AS ok",
        (table_name,),
    )
    row = cur.fetchone()
    return bool(row['ok']) if isinstance(row, dict) else bool(row and row[0])


def notice(cur, *, mailbox, ident, kind, text, sender_name, suppress_push=False):
    """Existing notice lane, no synthetic alert or new recipient for a silent card."""
    if kind not in ('high', 'review'):
        ident = None
    cur.execute("SELECT to_regclass('decision_notice_batch') IS NOT NULL AS installed")
    notices = cur.fetchone()['installed']
    if ident is not None:
        cur.execute('SELECT alert_id FROM decision WHERE mailbox=%s AND id=%s FOR UPDATE', (mailbox, ident))
        if cur.fetchone()['alert_id'] is not None:
            return
    cur.execute('''INSERT INTO alerts(created_at,kind,text,mailbox,decision_candidate)
                   VALUES(extract(epoch FROM clock_timestamp()),%s,%s,%s,%s) RETURNING id''',
                (kind, text, mailbox, notices and ident is not None))
    alert = cur.fetchone()['id']
    if suppress_push and _has_suppress_push_col(cur, 'alerts'):
        cur.execute('UPDATE alerts SET suppress_push=true WHERE id=%s', (alert,))
    if ident is not None and notices:
        cur.execute('UPDATE decision SET alert_id=%s,notice_sender=%s WHERE mailbox=%s AND id=%s',
                    (alert, (sender_name or '')[:161], mailbox, ident))
    elif ident is not None:
        cur.execute('UPDATE decision SET alert_id=%s WHERE mailbox=%s AND id=%s', (alert, mailbox, ident))
    if suppress_push and ident is not None and _has_suppress_push_col(cur, 'decision'):
        cur.execute('UPDATE decision SET suppress_push=true WHERE mailbox=%s AND id=%s AND alert_id=%s',
                    (mailbox, ident, alert))


def _event(cur, action, event, details):
    cur.execute('INSERT INTO profile_action_event(action_id,event,details) VALUES(%s,%s,%s)',
                (action, event, Json(details)))


def _stage(cur, action, status, stage, proof):
    cur.execute('UPDATE profile_action_outbox SET status=%s,stage=%s,proof=%s WHERE action_id=%s',
                (status, stage, Json(proof), action))
    _event(cur, action, stage, proof)
    telemetry.event("mailbox_action", status, 0, operation=stage)


def _finish(cur, action, status, reason, proof):
    cur.execute('INSERT INTO profile_action_receipt(action_id,status,reason,proof) VALUES(%s,%s,%s,%s)',
                (action, status, reason, Json(proof)))
    cur.execute('UPDATE profile_action_outbox SET status=%s WHERE action_id=%s', (status, action))
    _event(cur, action, reason, {'status': status, **proof})


def _gate(cur, mailbox, a, cfg):
    cur_pol = policy(cur, mailbox)
    if (cur_pol['mode'] == 'card_only'
            or cfg.actions.mode in ('dark', 'card_only')
            or not cfg.actions.flag_review):
        return 'policy_stopped'
    if a.get('observation_id') is not None and not _identity(cur, mailbox, a['uidvalidity'], a['uid'], a['observation_id']):
        return 'source_conflict'
    dossier = a.get('dossier') or {}
    action_reason = str(a.get('action_reason') or a.get('reason') or '')
    is_unbound_protective = (
        action_reason in UNBOUND_PROTECTIVE_REASONS
        and a.get('grant_id') is None
    )
    if is_unbound_protective:
        expected_pdig = protective_delivery_digest(mailbox, a['uidvalidity'], a['uid'], a['snapshot_digest'])
        if (a.get('status') != 'classified'
                or not expected_pdig
                or dossier.get('protective_digest') != expected_pdig):
            return 'source_unbound'
        if dossier.get('protected'):
            return 'protected_contact'
        if not (int(dossier.get('level') or 0) >= 3 or bool(dossier.get('high_confidence_hard'))):
            return 'risk_veto'
    elif not obs.mid_digest(a['message_id']) or source_digest(a, a['snapshot_digest']) != a['source_digest']:
        return 'source_unbound'
    if (a.get('from_addr') and a['from_addr'] in cfg.trusted_senders) or a['protected']:
        return 'protected_contact'
    high_risk_quarantine = (
        a['grant_id'] is None
        and a['effective_action'] == 'move'
        and (int(dossier.get('level') or 0) >= 3 or bool(dossier.get('high_confidence_hard')))
        and not dossier.get('protected')
    )
    if a['grant_id'] is not None:
        if any(dossier.get(k) for k in ('hard','covered_hard','payment_change','protected')):
            return 'risk_veto'
        grant = _grant(cur, mailbox, a['observation_id'], grant_id=a['grant_id'])
        if not grant or (grant['effect'], grant['evidence_id']) != (a['effective_action'], a['evidence_id']):
            return 'grant_not_current'
    if a['effective_action']=='move' and (
        (a['grant_id'] is None and not high_risk_quarantine)
        or cfg.actions.mode != 'move'
        or cfg.folders.review not in KNOWN_QUARANTINE_FOLDERS
    ):
        return 'move_not_enabled'
    cur.execute('''SELECT EXISTS (SELECT FROM card_action WHERE mailbox=%s
                                   AND used_at IS NOT NULL AND action IN ('hold','junk')
                                   AND ((uidvalidity=%s AND uid=%s)
                                        OR (addr=%s AND mid=%s AND mid IS NOT NULL AND mid <> ''))) AS held''',
                (mailbox, a['uidvalidity'], a['uid'], a['from_addr'], a['message_id']))
    if cur.fetchone()['held']:
        return 'human_hold'
    if a.get('decision_id') is not None:
        cur.execute('SELECT status FROM decision WHERE id=%s AND mailbox=%s', (a['decision_id'], mailbox))
        drow = cur.fetchone()
        if drow and drow['status'] in ('answered', 'expired', 'withdrawn'):
            return 'decision_resolved'
    cur.execute('''SELECT EXISTS (SELECT FROM card_action WHERE mailbox=%s AND action='unflag_restore'
                                   AND used_at IS NOT NULL
                                   AND ((uidvalidity=%s AND uid=%s)
                                        OR (addr=%s AND mid=%s AND mid IS NOT NULL AND mid <> ''))) AS released''',
                (mailbox, a['uidvalidity'], a['uid'], a['from_addr'], a['message_id']))
    if cur.fetchone()['released']:
        return 'decision_resolved'
    cur.execute("SELECT to_regclass('dokimasia.investigator_outbox') IS NOT NULL AS installed")
    if cur.fetchone()['installed']:
        cur.execute('''SELECT outcome, status FROM dokimasia.investigator_outbox
                        WHERE lower(mailbox)=lower(%s) AND uidvalidity=%s AND uid=%s
                        ORDER BY outbox_id DESC LIMIT 1''',
                    (mailbox, a['uidvalidity'], a['uid']))
        latest_inv = cur.fetchone()
        if (latest_inv
                and latest_inv['outcome'] in ('soft_clear', 'iban_verified_clear', 'iban_observed_clear')
                and latest_inv['status'] in ('queued', 'applied')):
            return 'stage2_cleared'
    return None


def _dokimasia_owned_upgrade(cur, mailbox: str, decision_id, raw_flags: list[str], supports_custom_kw: bool) -> bool:
    """True only when an existing \\Flagged mark is proven Dokimasia-owned (keyword or prior flag_verified receipt)."""
    ledger_owned = False
    if not supports_custom_kw and decision_id is not None:
        cur.execute(
            '''SELECT EXISTS (
                   SELECT 1 FROM profile_action_outbox o
                   JOIN profile_action_receipt r ON r.action_id = o.action_id
                   WHERE o.mailbox = %s AND o.decision_id = %s
                     AND o.version = 'profile_action_v1'
                     AND o.effective_action = 'flag'
                     AND o.status = 'succeeded'
                     AND r.reason = 'flag_verified'
                     AND COALESCE((r.proof->>'flagged')::boolean, true)
               ) AS owned''',
            (mailbox, decision_id),
        )
        row = cur.fetchone()
        ledger_owned = bool(row and row['owned'])
    return bool(
        _actions.can_modify_existing_flag(
            raw_flags,
            supports_custom_keywords=supports_custom_kw,
            ledger_owned=ledger_owned,
        )
    )


def _run_flag(db, cur, box, cfg, a, *, fallback_reason: str = ''):
    action = a['action_id']
    uv, uid = a['uidvalidity'], a['uid']
    level = int((a.get('dossier') or {}).get('level') or 0) or None
    opts = _actions.label_opts(cfg)
    state_level = _actions._level_for_mark(level, a['colour'])
    # #112: the ``Dokimasia-<State>`` keyword is the ownership proof on Tier A servers.
    mg_kw = dokimasia_keyword_for(level, a['colour'])
    colour_flags = FLAG_COLOURS[a['colour']] if opts.apple_mail_colours else ()
    flags = [r'\Flagged', *colour_flags, mg_kw]
    if opts.thunderbird_labels:
        flags.append(thunderbird_label_for(level, a['colour']))
    proof: dict[str, Any] = {'uidvalidity': uv, 'uid': uid, 'requested': flags}
    if not fallback_reason and isinstance(a.get('proof'), dict) and a['proof'].get('fallback_reason'):
        fallback_reason = str(a['proof']['fallback_reason'])
    if fallback_reason:
        proof['fallback_reason'] = fallback_reason
    recovering = a['action_status'] == 'applying'
    try:
        before = box.profile_probe('INBOX', uv, uid, readonly=recovering)
    except Exception as exc:
        log.warning('profile flag probe failed (%s)', type(exc).__name__)
        before = None
    def conclude(status, reason):
        with db:
            _finish(cur, action, status, reason, proof)
    if before is None or before.digest != a['snapshot_digest']:
        return conclude('uncertain' if recovering else 'no_effect', 'source_not_verified')
    current = {value.lower() for value in before.flags}
    supports_custom_kw = getattr(before, 'supports_custom_keywords', None)
    if supports_custom_kw is None:
        supports_custom_kw = bool(getattr(box, 'supports_custom_keywords', True))
    tier_a = bool(before.writable_flags)
    tier_b = (not tier_a) and bool(getattr(before, 'basic_writable_flags', False))
    gmail_mode = (not supports_custom_kw)
    if gmail_mode:
        effective_flags = [r'\Flagged'] if opts.gmail_star_warnings else []
        proof['requested'] = effective_flags
        proof['custom_keywords'] = False
    else:
        effective_flags = list(flags)
    wanted = {value.lower() for value in effective_flags}
    colour_bits = {value.lower() for value in ALL_BITS}
    def owns_flag(values):
        if gmail_mode:
            return (not effective_flags) or (r'\flagged' in values)
        return wanted <= values and colour_bits & wanted == colour_bits & values
    if recovering:
        if gmail_mode and not effective_flags:
            return conclude('uncertain', 'ack_unknown')
        verified = owns_flag(current)
        # Recovery stays strictly read-only, so _settle_flag_state is skipped here;
        # any leftover Dokimasia-Checked is harmless because warning keywords always win.
        return conclude('succeeded' if verified else 'uncertain', 'flag_verified' if verified else 'ack_unknown')
    is_stage2_upgrade = str(a.get('action_reason') or a.get('reason') or '') in (
        'stage2_upgrade', 'stage2_quarantine', 'stage2_unbound_flag', 'stage2_unbound_quarantine',
    )
    existing_flag_hit = bool(current & {x.lower() for x in (r'\Flagged', *ALL_BITS, mg_kw)})
    upgrade_owned = False
    if existing_flag_hit:
        if is_stage2_upgrade:
            upgrade_owned = _dokimasia_owned_upgrade(
                cur, cfg.imap.mailbox, a.get('decision_id'), list(before.flags), supports_custom_kw,
            )
        if not upgrade_owned:
            return conclude('no_effect', 'existing_human_flag')
    if r'\deleted' in current:
        return conclude('no_effect', 'source_deleted')
    if not tier_a and not tier_b:
        return conclude('no_effect', 'conditional_flags_unavailable')
    proof['modseq'] = before.modseq
    proof['tier'] = 'condstore' if tier_a else 'basic'
    if upgrade_owned:
        proof['stage2_upgrade'] = True
    with db:
        veto = _gate(cur, cfg.imap.mailbox, a, cfg)
        if veto:
            _finish(cur, action, 'no_effect', veto, proof)
            return
        _stage(cur, action, 'applying', 'flag', proof)
    stale_bits = [b for b in ALL_BITS if b.lower() in current and b.lower() not in wanted] if (upgrade_owned and not gmail_mode) else []
    # An exception/interruption from this point is NEVER retried as a write.
    # Recovery reads the exact source and verifies flag state.
    if tier_a:
        try:
            cur_modseq = before.modseq
            if stale_bits:
                un_res = box.profile_unflag(uid, cur_modseq, stale_bits)
                if un_res == 'modified':
                    return conclude('no_effect', 'flags_changed')
                if un_res == 'rejected':
                    return conclude('failed', 'store_rejected')
                re_probe = box.profile_probe('INBOX', uv, uid, readonly=False)
                if re_probe is None or re_probe.digest != a['snapshot_digest'] or re_probe.modseq is None:
                    return conclude('uncertain', 'ack_unknown')
                cur_modseq = re_probe.modseq
            result = box.profile_flag(uid, cur_modseq, flags)
            after = box.profile_probe('INBOX', uv, uid, readonly=True)
        except Exception as exc:
            log.warning('profile flag acknowledgement unavailable (%s)', type(exc).__name__)
            return
        if after and after.digest == a['snapshot_digest'] and owns_flag({v.lower() for v in after.flags}):
            proof['flagged'] = True
            conclude('succeeded', 'flag_verified')
            _settle_flag_state(box, uv, uid, after, mg_kw, state_level, opts)
        elif result == 'modified':
            conclude('no_effect', 'flags_changed')
        elif result == 'rejected':
            conclude('failed', 'store_rejected')
        else:
            conclude('uncertain', 'ack_unknown')
        return

    # Tier B (Gmail without PERMANENTFLAGS \* or generic IMAP without CONDSTORE).
    try:
        wrote_all = True
        if stale_bits:
            for bit_tok in stale_bits:
                box.remove_flag(uid, bit_tok)
        if effective_flags:
            if before.modseq is not None and getattr(before, 'has_condstore', False):
                res_b = box.profile_flag(uid, before.modseq, effective_flags)
                if res_b == 'modified':
                    return conclude('no_effect', 'flags_changed')
                if res_b == 'rejected':
                    return conclude('failed', 'store_rejected')
                wrote_all = res_b == 'accepted'
            else:
                for flag_tok in effective_flags:
                    if not box.add_flag(uid, flag_tok):
                        wrote_all = False
                        break
        gmail_labelled = False
        if gmail_mode or getattr(before, 'supports_gmail_labels', False):
            try:
                gmail_labelled = bool(_actions.apply_gmail_state_label(box, uid, state_level, opts))
            except Exception as exc:
                log.warning('profile flag gmail label skipped (%s)', type(exc).__name__)
        after = box.profile_probe('INBOX', uv, uid, readonly=True)
    except Exception as exc:
        log.warning('profile tier-b flag acknowledgement unavailable (%s)', type(exc).__name__)
        return
    proof['flagged'] = bool(effective_flags and wrote_all)
    proof['gmail_labelled'] = gmail_labelled
    if (wrote_all and after and after.digest == a['snapshot_digest']
            and owns_flag({v.lower() for v in after.flags})
            and (proof['flagged'] or gmail_labelled)):
        conclude('succeeded', 'flag_verified')
        if not gmail_mode:
            _settle_flag_state(box, uv, uid, after, mg_kw, state_level, opts)
    elif not wrote_all:
        conclude('failed', 'store_rejected')
    else:
        conclude('uncertain', 'ack_unknown')


def _settle_flag_state(box, uv, uid, after, keep, state_level, opts, *, folder: str = 'INBOX'):
    """Best-effort post-success cleanup: exactly one Dokimasia state (#106/#112).

    Strips other Dokimasia state keywords (e.g. ``Dokimasia-Checked``) with a conditional
    subtractive STORE against the verified MODSEQ (or remove_flag on Tier B), then mirrors
    the state as a Gmail label. Never touches ``\\Flagged``, ``\\Seen`` or non-Dokimasia keywords.
    """
    selected_rw = False
    try:
        stale = _actions.stale_state_keywords(after.flags, keep=keep)
        if stale and box.select(folder, readonly=False) == uv:
            selected_rw = True
            if after.modseq is not None and getattr(after, 'has_condstore', True):
                box.profile_unflag(uid, after.modseq, stale)
            else:
                for tok in stale:
                    box.remove_flag(uid, tok)
    except Exception as exc:
        log.warning('profile flag state cleanup skipped (%s)', type(exc).__name__)
    try:
        if _actions._gmail_active(box, opts):
            if not selected_rw and box.select(folder, readonly=False) != uv:
                return
            _actions.apply_gmail_state_label(box, uid, state_level, opts)
    except Exception as exc:
        log.warning('profile flag gmail label skipped (%s)', type(exc).__name__)


def _enqueue_quarantine_mark(cur, mailbox: str, a: dict[str, Any], proof: dict[str, Any]) -> None:
    """Persist one deduplicated post-move marking request alongside a verified quarantine move."""
    dest_uv = proof.get('dest_validity')
    dest_uid = proof.get('dest_uid')
    target_folder = str(proof.get('target_folder') or proof.get('destination') or '').strip()
    digest = str(a.get('snapshot_digest') or '').strip()
    if (not mailbox or not target_folder or not isinstance(dest_uv, int) or dest_uv < 1
            or not isinstance(dest_uid, int) or dest_uid < 1
            or not re.fullmatch(r'[0-9a-f]{64}', digest)):
        return
    cur.execute("SELECT to_regclass('profile_quarantine_mark') IS NOT NULL AS installed")
    installed_row = cur.fetchone()
    if not (installed_row and installed_row.get('installed')):
        return
    dossier = a.get('dossier') or {}
    raw_colour = str(a.get('colour') or 'red').strip().lower()
    eff_colour = raw_colour if raw_colour in FLAG_COLOURS else 'red'
    raw_level = int(dossier.get('level') or 0)
    eff_level = max(1, min(3, raw_level if raw_level > 0 else _actions._level_for_mark(None, eff_colour)))
    cur.execute(
        '''INSERT INTO profile_quarantine_mark
               (mailbox, original_action_id, decision_id, target_folder, dest_validity,
                dest_uid, snapshot_digest, colour, level, status, reason, proof)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'pending', 'move_verified', %s)
           ON CONFLICT (mailbox, original_action_id) DO NOTHING''',
        (mailbox, a['action_id'], a.get('decision_id'), target_folder, dest_uv, dest_uid,
         digest, eff_colour, eff_level, Json({'source_action_id': a['action_id']})),
    )


def _run_quarantine_mark(db, cur, box, cfg, m: dict[str, Any]) -> str:
    """Apply and verify destination red flag / Dokimasia-Phishing keyword on a quarantined copy.

    Never repeats COPY or EXPUNGE, never sets \\Seen, and never overwrites a human flag.
    """
    mark_id = m['mark_id']
    mailbox = m['mailbox']
    folder = str(m['target_folder'] or DEFAULT_QUARANTINE_FOLDER).strip() or DEFAULT_QUARANTINE_FOLDER
    dest_uv = int(m['dest_validity'])
    dest_uid = int(m['dest_uid'])
    digest = str(m['snapshot_digest'] or '')
    colour = str(m['colour'] or 'red')
    level = int(m['level'] or 3)
    attempts = int(m.get('attempts') or 0) + 1
    opts = _actions.label_opts(cfg)
    state_level = _actions._level_for_mark(level, colour)
    mg_kw = dokimasia_keyword_for(level, colour)
    colour_flags = FLAG_COLOURS[colour] if opts.apple_mail_colours else ()
    flags = [r'\Flagged', *colour_flags, mg_kw]
    if opts.thunderbird_labels:
        flags.append(thunderbird_label_for(level, colour))
    proof: dict[str, Any] = {
        **(m.get('proof') or {}),
        'target_folder': folder,
        'dest_validity': dest_uv,
        'dest_uid': dest_uid,
        'requested': flags,
        'attempts': attempts,
    }

    def save(status: str, reason: str) -> str:
        with db:
            cur.execute(
                '''UPDATE profile_quarantine_mark
                      SET status=%s, reason=%s, attempts=%s, proof=%s, updated_at=now()
                    WHERE mark_id=%s AND mailbox=%s''',
                (status, reason, attempts, Json(proof), mark_id, mailbox),
            )
            _event(cur, m['original_action_id'], f'quarantine_mark:{reason}', {
                'status': status, 'mark_id': mark_id, **proof,
            })
        return status

    def retry_or_fail(reason: str) -> str:
        if attempts >= MAX_QUARANTINE_MARK_ATTEMPTS:
            return save('failed', f'{reason}_exhausted')
        return save('pending', reason)

    if effective_mode(cur, cfg) in ('dark', 'card_only') or not cfg.actions.flag_review:
        return 'pending'
    if m.get('decision_id') is not None:
        cur.execute('SELECT status FROM decision WHERE id=%s AND mailbox=%s', (m['decision_id'], mailbox))
        drow = cur.fetchone()
        if drow and drow['status'] in ('answered', 'expired', 'withdrawn'):
            return save('superseded', 'decision_resolved')

    try:
        before = box.profile_probe(folder, dest_uv, dest_uid, readonly=False)
    except Exception as exc:
        log.warning('quarantine mark probe failed (%s)', type(exc).__name__)
        return retry_or_fail('retryable_probe_error')
    if before is None or before.digest != digest:
        return save('superseded', 'dest_absent')
    current = {value.lower() for value in before.flags}
    if r'\deleted' in current:
        return save('superseded', 'source_deleted')

    supports_custom_kw = getattr(before, 'supports_custom_keywords', None)
    if supports_custom_kw is None:
        supports_custom_kw = bool(getattr(box, 'supports_custom_keywords', True))
    tier_a = bool(before.writable_flags)
    tier_b = (not tier_a) and bool(getattr(before, 'basic_writable_flags', False))
    gmail_mode = (not supports_custom_kw)
    gmail_labels_active = bool(
        _actions._gmail_active(box, opts)
        or (opts.gmail_labels and getattr(before, 'supports_gmail_labels', False))
    )
    can_gmail = bool(gmail_labels_active or (gmail_mode and opts.gmail_labels))
    if gmail_mode:
        effective_flags = [r'\Flagged'] if opts.gmail_star_warnings else []
        proof['requested'] = effective_flags
        proof['custom_keywords'] = False
    else:
        effective_flags = list(flags)
    wanted = {value.lower() for value in effective_flags}
    colour_bits = {value.lower() for value in ALL_BITS}

    def owns_flag(values: set[str]) -> bool:
        if gmail_mode:
            return (not effective_flags) or (r'\flagged' in values)
        return wanted <= values and (colour_bits & wanted) == (colour_bits & values)

    if (owns_flag(current)
            and not _actions.stale_state_keywords(before.flags, keep=mg_kw)
            and not can_gmail):
        proof['already_marked'] = True
        return save('verified', 'mark_verified')

    # Never overwrite an existing human flag; only modify when unflagged or proven Dokimasia-owned.
    existing_flag_hit = bool(current & {x.lower() for x in (r'\Flagged', *ALL_BITS, mg_kw)})
    dokimasia_owned = False
    if existing_flag_hit:
        dokimasia_owned = _dokimasia_owned_upgrade(
            cur, mailbox, m.get('decision_id'), list(before.flags), supports_custom_kw,
        )
        if not dokimasia_owned:
            return save('superseded', 'existing_human_flag')

    if not tier_a and not tier_b and not can_gmail:
        return save('unsupported', 'flags_unsupported')

    stale_bits = (
        [b for b in ALL_BITS if b.lower() in current and b.lower() not in wanted]
        if (dokimasia_owned and not gmail_mode) else []
    )
    stale_kw = (
        _actions.stale_state_keywords(before.flags, keep=mg_kw)
        if not gmail_mode else []
    )
    to_remove = list(dict.fromkeys([*stale_bits, *stale_kw]))

    try:
        if tier_a:
            cur_modseq = before.modseq
            if to_remove:
                un_res = box.profile_unflag(dest_uid, cur_modseq, to_remove)
                if un_res == 'modified':
                    return retry_or_fail('retryable_flags_changed')
                if un_res == 'rejected':
                    return save('unsupported', 'store_rejected')
                re_probe = box.profile_probe(folder, dest_uv, dest_uid, readonly=False)
                if re_probe is None or re_probe.digest != digest or re_probe.modseq is None:
                    return retry_or_fail('retryable_reprobe_failed')
                cur_modseq = re_probe.modseq
            if effective_flags:
                res = box.profile_flag(dest_uid, cur_modseq, effective_flags)
                if res == 'modified':
                    return retry_or_fail('retryable_flags_changed')
                if res == 'rejected':
                    return save('unsupported', 'store_rejected')
            gmail_labelled = False
            if can_gmail and not effective_flags:
                if box.select(folder, readonly=False) == dest_uv:
                    gmail_labelled = bool(_actions.apply_gmail_state_label(box, dest_uid, state_level, opts))
                proof['gmail_labelled'] = gmail_labelled
            after = box.profile_probe(folder, dest_uv, dest_uid, readonly=True)
            if after and after.digest == digest and owns_flag({v.lower() for v in after.flags}):
                if effective_flags:
                    proof['flagged'] = True
                    _settle_flag_state(box, dest_uv, dest_uid, after, mg_kw, state_level, opts, folder=folder)
                    return save('verified', 'mark_verified')
                if gmail_labelled:
                    return save('verified', 'mark_verified')
                return retry_or_fail('retryable_gmail_label_failed')
            return retry_or_fail('retryable_readback_mismatch')

        # Tier B or Gmail fallback.
        wrote_all = True
        if tier_b:
            cur_modseq_b = before.modseq
            if to_remove:
                for tok in to_remove:
                    box.remove_flag(dest_uid, tok)
                re_probe_b = box.profile_probe(folder, dest_uv, dest_uid, readonly=False)
                cur_modseq_b = (
                    re_probe_b.modseq
                    if (re_probe_b is not None and re_probe_b.digest == digest)
                    else None
                )
            if effective_flags:
                if cur_modseq_b is not None and getattr(before, 'has_condstore', False):
                    res_b = box.profile_flag(dest_uid, cur_modseq_b, effective_flags)
                    if res_b == 'modified':
                        return retry_or_fail('retryable_flags_changed')
                    if res_b == 'rejected':
                        return save('unsupported', 'store_rejected')
                    wrote_all = res_b == 'accepted'
                else:
                    for flag_tok in effective_flags:
                        if not box.add_flag(dest_uid, flag_tok):
                            wrote_all = False
                            break
        gmail_labelled = False
        if can_gmail:
            try:
                if box.select(folder, readonly=False) == dest_uv:
                    gmail_labelled = bool(_actions.apply_gmail_state_label(box, dest_uid, state_level, opts))
            except Exception as exc:
                log.warning('quarantine mark gmail label skipped (%s)', type(exc).__name__)
        after = box.profile_probe(folder, dest_uv, dest_uid, readonly=True)
        proof['flagged'] = bool(tier_b and effective_flags and wrote_all)
        proof['gmail_labelled'] = gmail_labelled
        if (after and after.digest == digest
                and (not tier_b or (wrote_all and owns_flag({v.lower() for v in after.flags})))
                and (proof['flagged'] or gmail_labelled)):
            if tier_b and not gmail_mode:
                _settle_flag_state(box, dest_uv, dest_uid, after, mg_kw, state_level, opts, folder=folder)
            return save('verified', 'mark_verified')
        if not wrote_all and not gmail_labelled:
            return save('unsupported', 'store_rejected')
        return retry_or_fail('retryable_readback_mismatch')
    except Exception as exc:
        log.warning('quarantine mark execution error (%s)', type(exc).__name__)
        return retry_or_fail('retryable_imap_error')


def _drain_quarantine_marks(db, cur, mailbox: str, cfg, box, limit: int) -> None:
    """Process pending durable quarantine marking requests independently of COPY/EXPUNGE."""
    cur.execute("SELECT to_regclass('profile_quarantine_mark') IS NOT NULL AS installed")
    row = cur.fetchone()
    if not (row and row.get('installed')):
        return
    if effective_mode(cur, cfg) in ('dark', 'card_only') or not cfg.actions.flag_review:
        return
    cur.execute(
        '''SELECT * FROM profile_quarantine_mark
            WHERE mailbox=%s AND status='pending'
            ORDER BY mark_id LIMIT %s''',
        (mailbox, limit),
    )
    for m in cur.fetchall() or ():
        with telemetry.span('profile_action', profile_effect='mark_quarantine') as step:
            st = _run_quarantine_mark(db, cur, box, cfg, m)
            step.finish('ok' if st == 'verified' else st, profile_effect='mark_quarantine', verified=st == 'verified')


def _run_move(db, cur, box, cfg, a):
    """COPY + exact SHA-256 digest readback precede a durable checkpoint, always.

    A resumed attempt is read-only, even if a source still appears present.
    Uses Tier A (CONDSTORE + UIDPLUS COPYUID + UID EXPUNGE) when advertised, and
    capability-adaptive Tier B (verified copy + digest readback + guarded safe_expunge)
    on servers lacking CONDSTORE or UIDPLUS.
    """
    action, uv, uid = a['action_id'], a['uidvalidity'], a['uid']
    target_folder = (cfg.folders.review or DEFAULT_QUARANTINE_FOLDER).strip() or DEFAULT_QUARANTINE_FOLDER
    proof = dict(a['proof'] or {}, uidvalidity=uv, uid=uid, target_folder=target_folder, destination=target_folder)
    digest = a['snapshot_digest']

    def finish(status, reason, *, enqueue_mark: bool = False):
        with db:
            _finish(cur, action, status, reason, proof)
            if enqueue_mark and status == 'succeeded' and reason == 'moved_verified':
                _enqueue_quarantine_mark(cur, cfg.imap.mailbox, a, proof)

    def dest_ok():
        folder = proof.get('target_folder') or target_folder
        with telemetry.span("verification", operation="copy") as step:
            dest = box.profile_probe(folder, proof['dest_validity'], proof['dest_uid'], readonly=True)
            verified = bool(dest and dest.digest == digest)
            step.finish("ok" if verified else "uncertain", operation="copy", verified=verified)
            return verified

    def reconcile():
        try:
            copied = 'dest_uid' in proof and dest_ok()
            src = box.profile_probe('INBOX', uv, uid, readonly=True) if copied else None
        except Exception:
            return finish('uncertain', 'move_readback_unavailable')
        proof.update(copy_verified=bool(copied), source_absent=bool(copied and src is None))
        if copied and src is None and a['stage'] == 'expunge':
            return finish('succeeded', 'moved_verified', enqueue_mark=True)
        return finish('uncertain', 'source_not_confirmed' if copied else 'copy_not_verified')

    if a['action_status'] != 'pending':
        return reconcile()
    try:
        before = box.profile_probe('INBOX', uv, uid, readonly=False)
    except Exception:
        return finish('no_effect', 'source_not_verified')
    before_flags_low = {v.lower() for v in before.flags} if before else set()
    tier_a = bool(before and (before.writable_flags or before.writable_deleted)
                  and getattr(before, 'has_uidplus', True) is not False
                  and getattr(before, 'has_condstore', True) is not False)
    tier_b = bool(before and not tier_a and getattr(before, 'basic_writable_deleted', False))
    if not before or before.digest != digest or (not tier_a and not tier_b) or r'\deleted' in before_flags_low:
        return finish('no_effect', 'source_not_verified')
    if r'\flagged' in before_flags_low:
        is_stage2_move = str(a.get('action_reason') or a.get('reason') or '') in (
            'stage2_upgrade', 'stage2_quarantine', 'stage2_unbound_quarantine',
        )
        supports_kw = getattr(before, 'supports_custom_keywords', None)
        if supports_kw is None:
            supports_kw = bool(getattr(box, 'supports_custom_keywords', True))
        if not (is_stage2_move and _dokimasia_owned_upgrade(
            cur, cfg.imap.mailbox, a.get('decision_id'), list(before.flags), supports_kw,
        )):
            return finish('no_effect', 'source_not_verified')
    # Unread guard: if the human already opened the message (\Seen), fall back to flagging in INBOX.
    if r'\seen' in before_flags_low and a['grant_id'] is None:
        return _run_flag(db, cur, box, cfg, a, fallback_reason='already_seen')
    # Tier-B (no UIDPLUS COPYUID) requires a valid Message-ID to prove destination identity;
    # never infer a copy by scanning recent UIDs for identical bytes — fall back to INBOX flag.
    has_uidplus_copy = bool(tier_a or getattr(before, 'has_uidplus', False))
    if not has_uidplus_copy and not obs.mid_digest(a.get('message_id')):
        return _run_flag(db, cur, box, cfg, a, fallback_reason='tier_b_unbound_flag_only')
    proof['tier'] = 'condstore' if tier_a else 'basic'
    with db:
        veto = _gate(cur, cfg.imap.mailbox, a, cfg)
        if veto:
            _finish(cur, action, 'no_effect', veto, proof)
            return
        _stage(cur, action, 'applying', 'copy', proof)
    try:
        if hasattr(box, 'ensure_folder') and box.ensure_folder(target_folder) is False:
            return finish('uncertain', 'folder_create_failed')
        import inspect
        mapping = None
        if has_uidplus_copy:
            if 'destination' in inspect.signature(box.profile_copy).parameters:
                mapping = box.profile_copy(uid, destination=target_folder)
            else:
                mapping = box.profile_copy(uid)
        elif tier_b and hasattr(box, 'profile_copy_fallback'):
            try:
                mapping = box.profile_copy_fallback(
                    uid, destination=target_folder, message_id=a['message_id'], digest=digest,
                )
            except ValueError:
                return finish('no_effect', 'source_not_verified')
        if not mapping:
            return finish('uncertain', 'copyuid_unverified')
        proof.update(dest_validity=mapping[0], dest_uid=mapping[1])
        if not dest_ok():
            return finish('uncertain', 'copy_not_verified')
    except (OSError, RuntimeError) as exc:
        log.warning('profile COPY readback unavailable (%s)', type(exc).__name__)
        return
    proof['copy_verified'] = True
    with db:
        if is_paused(cur, cfg.imap.mailbox):
            _finish(cur, action, 'uncertain', 'policy_stopped', proof)
            return
        if a.get('observation_id') is not None:
            alias = (target_folder, proof['dest_validity'], proof['dest_uid'])
            obs._bind(cur, cfg.imap.mailbox, alias, a['observation_id'])
            if obs._alias(cur, cfg.imap.mailbox, alias) != a['observation_id']:
                _finish(cur, action, 'uncertain', 'target_alias_conflict', proof)
                return
        _stage(cur, action, 'copy_verified', 'copy', proof)
    try:
        source = box.profile_probe('INBOX', uv, uid, readonly=False)
    except Exception:
        return finish('uncertain', 'source_not_confirmed')
    if tier_a:
        if (not source or source.digest != digest
                or not (source.writable_flags or source.writable_deleted)
                or source.modseq != before.modseq
                or r'\deleted' in {v.lower() for v in source.flags}):
            return finish('uncertain', 'source_not_confirmed')
    else:
        src_flags_low = {v.lower() for v in source.flags} if source else set()
        # Even without CONDSTORE, recheck source flags for human read/flag/delete changes before cleanup.
        if (not source or source.digest != digest
                or not getattr(source, 'basic_writable_deleted', False)
                or r'\deleted' in src_flags_low
                or (r'\seen' in src_flags_low and r'\seen' not in before_flags_low)
                or (r'\flagged' in src_flags_low and r'\flagged' not in before_flags_low)):
            return finish('uncertain', 'source_not_confirmed')
    with db:
        veto = _gate(cur, cfg.imap.mailbox, a, cfg)
        if veto:
            _finish(cur, action, 'uncertain', veto, proof)
            return
        _stage(cur, action, 'applying', 'cleanup', proof)
    if tier_a:
        # Store and expunge are distinct steps. The only deletion possible is this
        # exact UID with a committed, verified target copy and an active grant or quarantine plan.
        if box.profile_flag(uid, source.modseq, [r'\Deleted']) != 'accepted':
            return finish('uncertain', 'cleanup_store_not_confirmed')
        if not dest_ok():
            return finish('uncertain', 'copy_not_verified')
        source = box.profile_probe('INBOX', uv, uid, readonly=False)
        if not source or source.digest != digest or r'\deleted' not in {v.lower() for v in source.flags}:
            return finish('uncertain', 'cleanup_store_not_confirmed')
        with db:
            veto = _gate(cur, cfg.imap.mailbox, a, cfg)
            if veto:
                _finish(cur, action, 'uncertain', veto, proof)
                return
            _stage(cur, action, 'applying', 'expunge', proof)
        box.profile_uid_expunge(uid)
    else:
        if not dest_ok():
            return finish('uncertain', 'copy_not_verified')
        with db:
            veto = _gate(cur, cfg.imap.mailbox, a, cfg)
            if veto:
                _finish(cur, action, 'uncertain', veto, proof)
                return
            _stage(cur, action, 'applying', 'expunge', proof)
        if box.select('INBOX', readonly=False) != uv:
            return finish('uncertain', 'source_not_confirmed')
        box.safe_expunge(uid)
    a['stage'] = 'expunge'
    return reconcile()


def _manual_block(cur, a):
    """Project one reason under the shared decision-mail sender lock."""
    action, mailbox, sender = (a[k] for k in ('action_id', 'mailbox', 'manual_sender'))
    cur.execute('''SELECT kind,kind_source,approved_by,approved_at,profile_block_owner FROM contact
                   WHERE mailbox=%s AND addr=%s FOR UPDATE''', (mailbox, sender))
    existing = cur.fetchone()
    anchor = existing['profile_block_owner'] if existing else None
    if anchor is None:
        anchor = action
        prior = existing or dict(kind='onbekend', kind_source='harvest', approved_by=None, approved_at=None)
        cur.execute('''INSERT INTO profile_manual_block_group(anchor,mailbox,sender,old_kind,old_source,
                       old_approver,old_approved_at) VALUES(%s,%s,%s,%s,%s,%s,%s)''',
                    (anchor, mailbox, sender, prior['kind'], prior['kind_source'], prior['approved_by'],
                     prior['approved_at']))
        cur.execute('''INSERT INTO contact(mailbox,addr,dom,kind,kind_source,approved_by,approved_at,
                       first_seen,last_seen,profile_block_owner)
                       VALUES(%s,%s,%s,'geblokkeerd','human','card',now(),now(),now(),%s)
                       ON CONFLICT(mailbox,addr) DO UPDATE SET kind=EXCLUDED.kind,
                        kind_source=EXCLUDED.kind_source,approved_by=EXCLUDED.approved_by,
                        approved_at=EXCLUDED.approved_at,profile_block_owner=EXCLUDED.profile_block_owner
                       WHERE contact.profile_block_owner IS NULL
                        AND (contact.kind,contact.kind_source,contact.approved_by,contact.approved_at)
                            IS NOT DISTINCT FROM (%s,%s,%s,%s)''',
                    (mailbox, sender, registrable_domain(sender.rpartition('@')[2]) or None, anchor,
                     *(tuple(prior[k] for k in ('kind','kind_source','approved_by','approved_at'))
                                                if existing else (None, None, None, None))))
        if cur.rowcount != 1:
            raise RuntimeError('contact changed during manual block projection')
    cur.execute('''INSERT INTO profile_manual_block_reason(action_id,anchor,mailbox,sender)
                   VALUES(%s,%s,%s,%s)''', (action, anchor, mailbox, sender))


def _manual_correct(cur, a):
    """Append a correction, then conditionally restore ONLY the owned label."""
    original, correction, mailbox, sender = (a[k] for k in ('original_action_id', 'action_id',
                                                            'mailbox', 'manual_sender'))
    cur.execute('''INSERT INTO profile_manual_correction(original_action_id,correction_action_id,mailbox)
                   VALUES(%s,%s,%s)''', (original, correction, mailbox))
    cur.execute('''SELECT g.* FROM profile_manual_block_reason b JOIN profile_manual_block_group g
                   USING(anchor,mailbox,sender) WHERE b.action_id=%s AND b.mailbox=%s AND b.sender=%s''',
                (original, mailbox, sender))
    group = cur.fetchone()
    if not group:
        return 'no_owned_block'
    cur.execute('SELECT profile_block_owner FROM contact WHERE mailbox=%s AND addr=%s FOR UPDATE', (mailbox, sender))
    label = cur.fetchone()
    if not label or label['profile_block_owner'] != group['anchor']:
        return 'later_label_retained'
    cur.execute('''SELECT 1 FROM profile_manual_block_reason b LEFT JOIN profile_manual_correction c
                   ON (c.mailbox,c.original_action_id)=(b.mailbox,b.action_id)
                   WHERE b.anchor=%s AND c.original_action_id IS NULL LIMIT 1''', (group['anchor'],))
    if cur.fetchone():
        return 'other_reason_remains'
    cur.execute('''UPDATE contact SET kind=%s,kind_source=%s,approved_by=%s,approved_at=%s,profile_block_owner=NULL
                   WHERE mailbox=%s AND addr=%s AND profile_block_owner=%s''',
                (group['old_kind'], group['old_source'], group['old_approver'], group['old_approved_at'],
                 mailbox, sender, group['anchor']))
    return 'prior_label_restored' if cur.rowcount == 1 else 'later_label_retained'


def _manual_move(box, a, *, gate, checkpoint, finish, target_folder: str | None = None):
    """Durable manual move (spam_to_junk / restore_inbox) with Tier A/B IMAP adaptation.

    Once COPY might have been sent, restart may only read back exact evidence.
    In particular neither a header match nor a source still marked Deleted is
    permission to repeat an IMAP write.
    """
    source, uv, uid = a['source_folder'], a['uidvalidity'], a['uid']
    direction = a['effective_action']
    if direction == 'restore_inbox':
        target = 'INBOX'
    elif direction == 'spam_to_junk':
        target = str(target_folder or (a.get('proof') or {}).get('destination') or 'Junk').strip()
    else:
        raise ValueError('invalid manual move direction')
    if not source or not target or source == target:
        raise ValueError('invalid manual move direction')
    digest = a['snapshot_digest']
    proof: dict[str, Any] = {**(a['proof'] or {}), 'uidvalidity': uv, 'uid': uid,
                            'source_folder': source, 'destination': target}

    def conclude(status, reason):
        return finish(status, reason, proof)

    def probe_source(readonly):
        return box.profile_probe(source, uv, uid, readonly=readonly)

    def target_ok():
        return target_state() == 'present'

    def target_state():
        with telemetry.span("verification", operation="copy") as step:
            result = box.profile_probe(target, proof['dest_validity'], proof['dest_uid'], readonly=True)
            if result is None:
                step.finish("uncertain", operation="copy", verified=False)
                return 'absent'
            verified = result.digest == digest and not deleted(result)
            step.finish("ok" if verified else "uncertain", operation="copy", verified=verified)
            return 'present' if verified else 'unknown'

    def deleted(item):
        return r'\deleted' in {x.lower() for x in item.flags}

    def reconcile(may_have_expunged):
        unavailable = False
        proof.update(target_state='unknown', target_present=False, source_state='unknown')
        if proof.get('copy_verified') is True:
            try:
                proof['target_state'] = target_state()
                proof['target_present'] = proof['target_state'] == 'present'
            except Exception as exc:
                unavailable = True
                log.warning('manual target readback unavailable (%s)', type(exc).__name__)
        try:
            src = probe_source(True)
            proof['source_state'] = 'absent' if src is None else (
                'present' if src.digest == digest else 'unknown')
        except Exception as exc:
            unavailable = True
            log.warning('manual source readback unavailable (%s)', type(exc).__name__)
        if may_have_expunged and proof['target_present'] and proof['source_state'] == 'absent':
            return conclude('succeeded', 'manual_move_verified')
        if a['action_status'] == 'uncertain':
            return  # Not a second execution attempt; retain the uncertain receipt.
        if unavailable:
            return conclude('uncertain', 'manual_readback_unavailable')
        return conclude('uncertain', 'manual_cleanup_unconfirmed' if proof.get('copy_verified')
                        else 'manual_copy_unconfirmed')

    if a['action_status'] != 'pending':
        return reconcile(a['stage'] == 'expunge')
    if veto := gate():
        return conclude('no_effect', veto)
    try:
        before = probe_source(False)
    except Exception as exc:
        log.warning('manual move source preflight unavailable (%s)', type(exc).__name__)
        return conclude('no_effect', 'manual_preflight_unverified')
    tier_a = bool(
        before and before.writable_deleted
        and getattr(before, 'has_condstore', True) is not False
        and getattr(before, 'has_uidplus', True) is not False
    )
    tier_b = bool(before and not tier_a and getattr(before, 'basic_writable_deleted', False))
    if not before or before.digest != digest or (not tier_a and not tier_b) or deleted(before):
        return conclude('no_effect', 'manual_source_unverified')
    try:
        import inspect
        if 'require_condstore_uidplus' in inspect.signature(box.profile_manual_target).parameters:
            target_uv, clear = box.profile_manual_target(
                target, a['message_id'], require_condstore_uidplus=tier_a,
            )
        else:
            target_uv, clear = box.profile_manual_target(target, a['message_id'])
        if not clear:
            return conclude('no_effect', 'manual_target_conflict')
        before = probe_source(False)
    except Exception as exc:
        log.warning('manual move preflight unavailable (%s)', type(exc).__name__)
        return conclude('no_effect', 'manual_preflight_unverified')
    if not before or before.digest != digest or (not tier_a and not tier_b) or deleted(before):
        return conclude('no_effect', 'manual_source_unverified')
    if veto := gate():
        return conclude('no_effect', veto)
    proof['source_modseq'] = before.modseq
    proof['tier'] = 'condstore' if tier_a else 'basic'
    checkpoint('applying', 'copy', proof)
    try:
        mapping = None
        if tier_a:
            mapping = box.profile_copy(uid, destination=target)
        elif hasattr(box, 'profile_copy_fallback'):
            mapping = box.profile_copy_fallback(
                uid, destination=target, message_id=a['message_id'], digest=digest,
            )
        if not mapping or mapping[0] != target_uv:
            return conclude('uncertain', 'manual_copyuid_unverified')
        proof.update(dest_validity=mapping[0], dest_uid=mapping[1])
        if not target_ok():
            return conclude('uncertain', 'manual_target_unverified')
    except (OSError, RuntimeError) as exc:
        log.warning('manual COPY readback unavailable (%s)', type(exc).__name__)
        return conclude('uncertain', 'manual_copy_unconfirmed')
    proof['copy_verified'] = True
    checkpoint('copy_verified', 'copy', proof)
    try:
        current = probe_source(False)
    except Exception:
        return conclude('uncertain', 'manual_source_unverified')
    if tier_a:
        if (not current or current.digest != digest or current.modseq != before.modseq
                or not current.writable_deleted or deleted(current)):
            return conclude('uncertain', 'manual_source_unverified')
    else:
        if (not current or current.digest != digest
                or not getattr(current, 'basic_writable_deleted', False)
                or deleted(current)):
            return conclude('uncertain', 'manual_source_unverified')
    if veto := gate():
        return conclude('uncertain', veto)
    checkpoint('applying', 'cleanup', proof)
    if tier_a:
        try:
            if box.profile_flag(uid, current.modseq, [r'\Deleted']) != 'accepted' or not target_ok():
                return conclude('uncertain', 'manual_cleanup_unconfirmed')
            current = probe_source(False)
        except (OSError, RuntimeError):
            return conclude('uncertain', 'manual_cleanup_unconfirmed')
        expected = {x.lower() for x in before.flags} | {r'\deleted'}
        if (not current or current.digest != digest or not current.writable_deleted
                or {x.lower() for x in current.flags} != expected):
            return conclude('uncertain', 'manual_cleanup_unconfirmed')
        if veto := gate():
            return conclude('uncertain', veto)
        checkpoint('applying', 'expunge', proof)
        try:
            box.profile_uid_expunge(uid)
        except (OSError, RuntimeError):
            pass  # an ACK is not the result; reconcile exact source and target
    else:
        if not target_ok():
            return conclude('uncertain', 'manual_cleanup_unconfirmed')
        if veto := gate():
            return conclude('uncertain', veto)
        checkpoint('applying', 'expunge', proof)
        try:
            if box.select(source, readonly=False) == uv:
                box.safe_expunge(uid)
        except (OSError, RuntimeError):
            pass  # reconcile exact source and target
    return reconcile(True)


def _resolve_manual_spam_folder(box, cfg) -> str:
    raw = str(getattr(getattr(cfg, 'folders', None), 'spam', '') or '').strip()
    if not raw:
        return ''
    if hasattr(box, 'resolve_spam_folder'):
        try:
            resolved = str(box.resolve_spam_folder(raw) or '').strip()
            if resolved:
                return resolved
        except Exception as exc:
            log.warning('manual spam folder resolution failed (%s)', type(exc).__name__)
            return ''
    return '' if raw.lower() == 'auto' else raw


def _run_manual(db, cur, box, cfg, a):
    action, mailbox = a['action_id'], a['mailbox']
    restore = a['effective_action'] == 'restore_inbox'
    spam_target = None if restore else _resolve_manual_spam_folder(box, cfg)

    def gate():
        cur.execute('''SELECT COALESCE(g.cohort, 0::bigint) AS cohort,
                              CASE
                                  WHEN g.mode IS NOT NULL THEN g.mode
                                  WHEN p.mode = 'card_only'::text THEN 'restore_only'::text
                                  ELSE 'spam_restore'::text
                              END AS mode,
                              d.status, d.choice, d.effect_ref, d.source_version
                       FROM decision d
                       LEFT JOIN LATERAL (
                           SELECT g_1.cohort, g_1.mode FROM profile_manual_gate g_1
                           WHERE g_1.mailbox = d.mailbox ORDER BY g_1.cohort DESC LIMIT 1
                       ) g ON true
                       LEFT JOIN LATERAL (
                           SELECT p_1.mode FROM profile_action_policy p_1
                           WHERE p_1.mailbox = d.mailbox ORDER BY p_1.policy_id DESC LIMIT 1
                       ) p ON true
                       WHERE d.id=%s AND d.mailbox=%s''',
                    (a['decision_id'], mailbox))
        row = cur.fetchone()
        expected_cohort = 0 if a['manual_cohort'] is None else a['manual_cohort']
        allow_spam = bool(getattr(getattr(cfg, 'actions', None), 'allow_manual_spam_move', True))
        if (not row or row['cohort'] != expected_cohort
                or row['mode'] not in (('spam_restore', 'restore_only') if restore else ('spam_restore',))
                or (not restore and (not allow_spam or not spam_target or getattr(cfg.actions, 'mode', 'dark') == 'dark'))):
            return 'manual_gate_closed'
        if (row['status'], row['choice'], row['effect_ref'], row['source_version']) != (
                'answered','review_spam',a['manual_effect_ref'],a['manual_version']):
            return 'manual_question_changed'
        if not sender_ok(a['manual_sender']) or not obs.mid_digest(a['message_id']):
            return 'manual_identity_invalid'
        if restore:
            cur.execute('''SELECT EXISTS(SELECT FROM profile_action_outbox f JOIN profile_action_receipt_effective r USING(action_id)
                          WHERE f.action_id=%s AND (f.mailbox,f.decision_id,f.manual_digest,f.manual_sender,f.manual_mid)=
                            (%s,%s,%s,%s,%s) AND f.effective_action='spam_to_junk' AND r.status='succeeded'
                            AND (r.proof->>'destination',r.proof->>'dest_validity',r.proof->>'dest_uid')=
                            (%s,%s,%s) AND r.proof->'target_present'='true'::jsonb
                            AND r.proof->>'source_state'='absent') AS bound''',
                        (a['original_action_id'],mailbox,a['decision_id'],a['snapshot_digest'],a['manual_sender'],
                         a['message_id'],a['source_folder'],str(a['uidvalidity']),str(a['uid'])))
            if not cur.fetchone()['bound']:
                return 'manual_restore_source_unbound'
        else:
            cur.execute('''SELECT EXISTS(SELECT FROM profile_manual_bound b WHERE (b.id,b.mailbox,b.folder,
                           b.uidvalidity,b.uid,b.snapshot_digest,b.sender,b.mid)=(%s,%s,%s,%s,%s,%s,%s,%s)) AS bound''',
                        (a['decision_id'],mailbox,a['source_folder'],a['uidvalidity'],a['uid'],a['snapshot_digest'],
                         a['manual_sender'],a['message_id']))
            if not cur.fetchone()['bound']:
                return 'manual_source_unbound'
        return None

    def checkpoint(status, stage, proof):
        with db:
            if status == 'copy_verified':
                observation = None
                if restore:
                    observation = obs._alias(cur, mailbox, (a['source_folder'], a['uidvalidity'], a['uid']))
                else:
                    cur.execute('SELECT observation_id FROM profile_manual_bound WHERE mailbox=%s AND id=%s',
                                (mailbox, a['decision_id']))
                    bound = cur.fetchone()
                    if bound and bound['observation_id'] is not None:
                        observation = bound['observation_id']
                if observation is not None:
                    alias = (proof['destination'], proof['dest_validity'], proof['dest_uid'])
                    obs._bind(cur, mailbox, alias, observation)
                    if obs._alias(cur, mailbox, alias) != observation:
                        raise RuntimeError('manual target alias conflict')
            _stage(cur, action, status, stage, proof)

    def finish(status, reason, proof):
        with db:
            proof = dict(proof, rspamd='not_measured')
            recovering = a['action_status'] == 'uncertain'
            if recovering:
                # Under the same mailbox/session lock. Preserve the original
                # profile_action_receipt immutably and append reconciliation to
                # profile_action_receipt_resolution.
                if status != 'succeeded' or a['stage'] != 'expunge':
                    raise RuntimeError('invalid manual reconciliation')
                cur.execute('''UPDATE profile_action_outbox SET status='succeeded' WHERE action_id=%s
                               AND status='uncertain' AND stage='expunge' ''', (action,))
                if cur.rowcount != 1:
                    raise RuntimeError('manual reconciliation already resolved')
            if status == 'succeeded':
                if restore:
                    proof['block'] = _manual_correct(cur, a)
                else:
                    _manual_block(cur, a)
                    proof['block'] = 'owned_reason_applied'
            if recovering:
                cur.execute('''INSERT INTO profile_action_receipt_resolution
                                   (action_id, status, reason, proof, recorded_at)
                               SELECT action_id, %s, %s, %s, clock_timestamp()
                               FROM profile_action_receipt
                               WHERE action_id=%s AND status='uncertain' ''',
                            (status, reason, Json(proof), action))
                if cur.rowcount != 1:
                    raise RuntimeError('manual reconciliation receipt missing')
                _event(cur, action, reason, {'status': status, 'reconciled': True, **proof})
            else:
                _finish(cur, action, status, reason, proof)
            if status == 'uncertain':
                worker_pause_mailbox(cur, mailbox, 'uncertain_action')

    if not restore and not bool(getattr(getattr(cfg, 'actions', None), 'allow_manual_spam_move', True)):
        return finish('no_effect', 'manual_spam_disabled', {'uidvalidity': a['uidvalidity'], 'uid': a['uid'],
                                                            'source_folder': a['source_folder'], 'destination': spam_target or ''})
    if not restore and not spam_target:
        return finish('no_effect', 'manual_gate_closed', {'uidvalidity': a['uidvalidity'], 'uid': a['uid'],
                                                          'source_folder': a['source_folder'], 'destination': ''})
    _manual_move(box, a, gate=gate, checkpoint=checkpoint, finish=finish, target_folder=spam_target)


def worker_pause_mailbox(cur, mailbox: str, reason: str = 'uncertain_action', *,
                         fallback_actor: str = 'system:profile-outbox') -> None:
    """Trip the mailbox write circuit-breaker (`card_only`) using the narrow SECURITY DEFINER helper when installed."""
    cur.execute(
        "SELECT to_regprocedure('dokimasia.worker_pause_mailbox_writes(text, text)') IS NOT NULL AS ok"
    )
    row = cur.fetchone()
    has_fn = bool(row['ok'] if isinstance(row, dict) else row[0])
    if has_fn:
        cur.execute('SELECT dokimasia.worker_pause_mailbox_writes(%s, %s)', (mailbox, reason))
    else:
        set_phase(cur, mailbox, 'card_only', fallback_actor, reason)


def _reverse_archive_credit_sql(cur, mailbox: str, message_id: str) -> None:
    """Pure-SQL reversal of prior archive_kept credit after manual spam_to_junk (zero IMAP import)."""
    mb = (mailbox or '').strip().lower()
    mid = (message_id or '').strip()
    if not mb or not mid:
        return
    try:
        cur.execute("SAVEPOINT rev_arch_credit_sp")
        cur.execute(
            """UPDATE dokimasia.profile_behavior_event
                  SET provenance = 'reversed_adverse',
                      trust_credited = false,
                      baseline_applied = false
                WHERE mailbox = %s AND message_id = %s AND kind = 'archive_kept'
                  AND (trust_credited = true OR baseline_applied = true OR provenance <> 'reversed_adverse')
            RETURNING from_addr""",
            (mb, mid),
        )
        rows = cur.fetchall() or ()
        addrs = {
            str((r['from_addr'] if isinstance(r, dict) else r[0]) or '').strip().lower()
            for r in rows
            if (r['from_addr'] if isinstance(r, dict) else r[0])
        }
        cur.execute(
            "DELETE FROM dokimasia.msg_copy WHERE mailbox = %s AND mid = %s AND folder_class = 'archive'",
            (mb, mid),
        )
        for addr in sorted(addrs):
            cur.execute(
                """SELECT
                       count(DISTINCT c.mid) FILTER (WHERE c.folder_class IN ('inbox','archive','other'))::int AS in_n,
                       count(DISTINCT c.mid) FILTER (WHERE c.folder_class = 'junk')::int AS in_junk,
                       count(DISTINCT c.mid) FILTER (WHERE c.folder_class = 'trash')::int AS in_trash
                     FROM dokimasia.msg_copy c
                     JOIN dokimasia.msg m ON m.mid = c.mid
                    WHERE c.mailbox = %s AND m.from_addr = %s""",
                (mb, addr),
            )
            ev = cur.fetchone()
            if ev is not None:
                in_n = int((ev['in_n'] if isinstance(ev, dict) else ev[0]) or 0)
                in_junk = int((ev['in_junk'] if isinstance(ev, dict) else ev[1]) or 0)
                in_trash = int((ev['in_trash'] if isinstance(ev, dict) else ev[2]) or 0)
                cur.execute(
                    """UPDATE dokimasia.contact
                          SET in_n = %s, in_junk = %s, in_trash = %s
                        WHERE mailbox = %s AND addr = %s""",
                    (in_n, in_junk, in_trash, mb, addr),
                )
        cur.execute("RELEASE SAVEPOINT rev_arch_credit_sp")
    except Exception:
        try:
            cur.execute("ROLLBACK TO SAVEPOINT rev_arch_credit_sp")
            cur.execute("RELEASE SAVEPOINT rev_arch_credit_sp")
        except Exception:
            pass


def _execute_action(db, cur, box, cfg, a, *, manual=False):
    """Time one executor pass and report the durable result, including read-only recovery."""
    recovering = a["action_status"] != "pending"
    trigger = "reconciliation" if recovering else ("human" if manual else "automatic")
    # Manual moves may use a Junk/quarantine alias. Only the original decision
    # supplies the INBOX delivery key for the timeline.
    validity = a["message_validity"] if manual else a["uidvalidity"]
    uid = a["message_uid"] if manual else a["uid"]
    effect = a["effective_action"]
    with telemetry.run(
        db, cfg.imap.mailbox, validity, uid, kind="profile_action", trigger=trigger,
        enabled=bool(validity and uid), profile_action_id=a["action_id"],
    ) as run:
        if not recovering and isinstance(a.get("queue_ms"), int):
            telemetry.event("queue_wait", "ok", max(0, a["queue_ms"]))
        with telemetry.span("profile_action", profile_effect=effect) as step:
            if manual:
                _run_manual(db, cur, box, cfg, a)
            elif (effect == "flag" or a.get("stage") == "flag") and a["action_status"] != "copy_verified":
                _run_flag(db, cur, box, cfg, a)
            elif effect == "move":
                _run_move(db, cur, box, cfg, a)
            cur.execute("""SELECT o.status, r.reason FROM profile_action_outbox o
                           LEFT JOIN profile_action_receipt_effective r USING(action_id)
                           WHERE o.action_id=%s""", (a["action_id"],))
            receipt = cur.fetchone()
            status = receipt["status"]
            if manual and effect == "spam_to_junk" and status == "succeeded" and a.get("message_id"):
                _reverse_archive_credit_sql(cur, cfg.imap.mailbox, a["message_id"])
            step.finish(status, profile_effect=effect, recovered=recovering,
                        action_reason=receipt.get("reason"), verified=status == "succeeded")
        run.finish(status)
        return status


def _drain_manual(db, cur, mailbox, cfg, box, limit):
    """Run inside the sole P1 executor session, before untouched AUTO work."""
    cur.execute("SELECT to_regclass('profile_manual_gate') IS NOT NULL AS installed")
    if not cur.fetchone()['installed']:
        return False
    cur.execute('''SELECT EXISTS(SELECT FROM profile_action_outbox WHERE mailbox=%s
                    AND version='profile_manual_v1' AND status='uncertain') AS stopped,
                   EXISTS(SELECT FROM profile_action_outbox WHERE mailbox=%s AND version='profile_action_v1'
                    AND status IN ('applying','copy_verified','uncertain')) AS auto_inflight''', (mailbox, mailbox))
    state = cur.fetchone()
    if state['auto_inflight']:
        return state['stopped']
    cur.execute('''SELECT o.*,o.status AS action_status, o.manual_folder AS source_folder,
                        o.manual_uidvalidity AS uidvalidity,o.manual_uid AS uid,o.manual_digest AS snapshot_digest,
                        o.manual_mid AS message_id, s.uidvalidity AS message_validity, s.uid AS message_uid,
                        (EXTRACT(EPOCH FROM (now() - o.created_at)) * 1000)::bigint AS queue_ms
                   FROM profile_action_outbox o LEFT JOIN decision_review_source s
                     ON (s.mailbox, s.id)=(o.mailbox, o.decision_id)
                   WHERE o.mailbox=%s AND o.version='profile_manual_v1'
                    AND ((NOT %s AND o.status IN ('pending','applying','copy_verified')) OR
                         (%s AND o.status='uncertain' AND o.stage='expunge'
                          AND o.proof->'copy_verified'='true'::jsonb))
                   ORDER BY (o.status='pending'),o.action_id LIMIT %s''',
                (mailbox, state['stopped'], state['stopped'], limit))
    for a in cur.fetchall():
        key = json.dumps(['decision-mail', mailbox, a['manual_sender']])
        cur.execute('SELECT pg_advisory_lock(hashtextextended(%s,0))', (key,))
        try:
            status = _execute_action(db, cur, box, cfg, a, manual=True)
            if status in ('uncertain','applying','copy_verified'):
                return True
        finally:
            cur.execute('SELECT pg_advisory_unlock(hashtextextended(%s,0))', (key,))
    # A reconciliation cycle never sends another write, even when it resolves
    # the last uncertain action. A later drain reevaluates the regular gates.
    return state['stopped']


def drain(dsn, cfg, box, *, limit=30):
    """Own the mailbox on one DB session until results are committed.

    Autocommit between commands; a lost session leaves a durable applying
    record, and a successor may only reconcile that record read-only.
    """
    mailbox = cfg.imap.mailbox
    if not mailbox or not dsn:
        return
    with closing(psycopg2.connect(dsn, connect_timeout=2,
                                  options='-c search_path=dokimasia,public -c statement_timeout=2000 -c lock_timeout=500')) as db:
        db.autocommit = True
        with db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute('SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS acquired', (f'profile-action:{mailbox}',))
            if not cur.fetchone()['acquired']:
                return
            cur.execute("SELECT to_regclass('profile_action_outbox') IS NOT NULL AS installed")
            if not cur.fetchone()['installed']:
                return
            if _drain_manual(db, cur, mailbox, cfg, box, limit):
                box.select('INBOX', readonly=False)
                return
            cur.execute('''SELECT o.action_id,o.status,s.uidvalidity,s.uid,m.from_addr FROM profile_action_outbox o
                           JOIN profile_decision_source s USING(mailbox,source_key)
                           LEFT JOIN mail m ON (m.mailbox,m.uidvalidity,m.uid)=(s.mailbox,s.uidvalidity,s.uid)
                           WHERE o.mailbox=%s AND o.status IN ('pending','applying','copy_verified')
                           ORDER BY (o.status='pending'),o.action_id LIMIT %s''', (mailbox, limit))
            todo = cur.fetchall()
            halted = False
            for item in todo:
                lock_sender = item['from_addr'] if item['from_addr'] else f"uid:{item['uidvalidity']}:{item['uid']}"
                key = json.dumps(['decision-mail', mailbox, lock_sender])
                cur.execute('SELECT pg_advisory_lock(hashtextextended(%s, 0))', (key,))
                try:
                    cur.execute('''SELECT o.status AS action_status,o.action_id,o.decision_id,o.effective_action,o.colour,o.policy_id,
                                          o.reason AS action_reason,o.stage,o.proof,o.grant_id,o.evidence_id,s.dossier,
                                          d.source_digest,s.uidvalidity,s.uid,s.observation_id,s.snapshot_digest,
                                          m.status,m.from_addr,m.message_id,c.kind_source='human' AS protected,
                                          (EXTRACT(EPOCH FROM (now() - o.created_at)) * 1000)::bigint AS queue_ms
                                   FROM profile_action_outbox o JOIN profile_decision_source s USING(mailbox,source_key)
                                   JOIN decision d ON d.id=o.decision_id AND d.mailbox=o.mailbox
                                   LEFT JOIN mail m ON (m.mailbox,m.uidvalidity,m.uid)=(s.mailbox,s.uidvalidity,s.uid)
                                   LEFT JOIN contact c ON c.mailbox=m.mailbox AND c.addr=m.from_addr
                                   WHERE o.action_id=%s AND o.mailbox=%s
                                     AND o.status IN ('pending','applying','copy_verified')''', (item['action_id'], mailbox))
                    a = cur.fetchone()
                    if not a:
                        continue
                    if a['from_addr'] != item['from_addr']:
                        continue
                    status = _execute_action(db, cur, box, cfg, a)
                    if status == 'uncertain':
                        with db:
                            worker_pause_mailbox(cur, mailbox, 'uncertain_action')
                    if status in ('applying','copy_verified','uncertain'):
                        halted = True
                        break  # do not start another write in the cycle of an ambiguous operation
                finally:
                    cur.execute('SELECT pg_advisory_unlock(hashtextextended(%s, 0))', (key,))
            if not halted:
                _drain_quarantine_marks(db, cur, mailbox, cfg, box, limit)
    box.select('INBOX', readonly=False)


MAX_PORTAL_RECOVERY_ACTIONS = 200
_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=timezone.utc)


def timestamp_epoch_us(value: Any) -> int:
    """Convert a UTC-aware datetime, ISO-8601 string, or integer microseconds to exact integer UTC microseconds."""
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str):
        raw = value.strip()
        if raw.endswith('Z'):
            raw = raw[:-1] + '+00:00'
        dt = datetime.fromisoformat(raw)
    elif isinstance(value, datetime):
        dt = value
    else:
        raise ValueError(f'unsupported timestamp value: {type(value).__name__}')
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    delta = dt - _EPOCH_UTC
    return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds


def canonical_recovery_digest(mailbox: str, policy_id: int, items: list[dict[str, Any]]) -> str:
    """Compute the exact SHA-256 digest matching dokimasia.set_mailbox_write_pause in PostgreSQL."""
    lines: list[str] = []
    for item in sorted(items, key=lambda r: int(r['action_id'])):
        aid = int(item['action_id'])
        eff = str(item.get('effective_action') or '')
        created_us = (
            int(item['created_at_us'])
            if item.get('created_at_us') is not None
            else timestamp_epoch_us(item['created_at'])
        )
        r_status = str(item.get('receipt_status') or 'none')
        r_reason = str(item.get('receipt_reason') or '')
        if item.get('receipt_recorded_at_us') is not None:
            rec_us = int(item['receipt_recorded_at_us'])
        else:
            rec_at = item.get('receipt_recorded_at') or item['created_at']
            rec_us = timestamp_epoch_us(rec_at)
        lines.append(f'{aid}|{eff}|{created_us}|{r_status}|{r_reason}|{rec_us}')
    payload = f'v1\n{mailbox}\n{int(policy_id)}\n{len(lines)}\n' + '\n'.join(lines)
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


def recovery_check_guidance_key(effective_action: str, receipt_reason: str = '') -> str:
    """Return an i18n key explaining what the user should verify in their mail client for an uncertain action."""
    eff = str(effective_action or '').strip().lower()
    if eff in ('move', 'move_to_review'):
        return 'portal.recovery.check_move'
    if eff in ('spam_to_junk',):
        return 'portal.recovery.check_spam_to_junk'
    if eff in ('restore_inbox',):
        return 'portal.recovery.check_restore_inbox'
    if eff in ('flag', 'flag_only', 'flag_warning'):
        return 'portal.recovery.check_flag'
    return 'portal.recovery.check_generic'


def build_recovery_manifest(mailbox: str, policy_id: int, items: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a canonical, deterministic full-set recovery manifest (used by operator CLI, zero portal secrets)."""
    normalized: list[dict[str, Any]] = []
    for item in sorted(items, key=lambda r: int(r['action_id'])):
        created_at = item['created_at']
        rec_at = item.get('receipt_recorded_at') or created_at
        normalized.append({
            'action_id': int(item['action_id']),
            'effective_action': str(item.get('effective_action') or ''),
            'created_at': created_at.isoformat() if isinstance(created_at, datetime) else str(created_at),
            'created_at_us': timestamp_epoch_us(created_at),
            'receipt_status': str(item.get('receipt_status') or 'none'),
            'receipt_reason': str(item.get('receipt_reason') or ''),
            'receipt_recorded_at': rec_at.isoformat() if isinstance(rec_at, datetime) else str(rec_at),
            'receipt_recorded_at_us': timestamp_epoch_us(rec_at),
        })
    digest = canonical_recovery_digest(mailbox, int(policy_id), normalized)
    return {
        'version': 'v1',
        'mailbox': mailbox,
        'policy_id': int(policy_id),
        'count': len(normalized),
        'action_ids': [row['action_id'] for row in normalized],
        'state_digest': digest,
        'items': normalized,
    }


def _write_manifest_atomic(path: Path, payload: dict[str, Any]) -> None:
    if path.is_symlink():
        raise ValueError('refusing to write manifest through a symlink')
    if path.parent.is_symlink():
        raise ValueError('refusing to write manifest inside a symlink directory')
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, indent=2, sort_keys=True) + '\n'
    fd, tmp_name = tempfile.mkstemp(prefix='.recovery-manifest-', dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _load_and_verify_manifest(raw_text: str, expected_mailbox: str) -> dict[str, Any]:
    data = json.loads(raw_text)
    if not isinstance(data, dict) or data.get('version') != 'v1':
        raise ValueError('invalid recovery manifest format')
    mb = str(data.get('mailbox') or '')
    if mb != expected_mailbox:
        raise ValueError('recovery manifest mailbox does not match --mailbox')
    policy_id = int(data['policy_id'])
    items = data.get('items')
    if not isinstance(items, list) or not items:
        raise ValueError('recovery manifest must contain at least one uncertain action')
    count = int(data['count'])
    if count != len(items):
        raise ValueError('recovery manifest count mismatch')
    recomputed = canonical_recovery_digest(mb, policy_id, items)
    provided = str(data.get('state_digest') or '').strip().lower()
    if provided != recomputed:
        raise ValueError('recovery manifest digest integrity check failed')
    return {
        'mailbox': mb,
        'policy_id': policy_id,
        'count': count,
        'state_digest': recomputed,
        'action_ids': sorted(int(r['action_id']) for r in items),
    }


def _fetch_mailbox_recovery_rows(cur, mailbox: str) -> tuple[int, list[dict[str, Any]]]:
    cur.execute(
        'SELECT policy_id FROM dokimasia.mailbox_recovery_state WHERE mailbox=%s',
        (mailbox,),
    )
    row = cur.fetchone()
    if row is None:
        raise ValueError('unknown mailbox')
    policy_id = int(row['policy_id'] or 0)
    cur.execute(
        '''SELECT action_id, mailbox, effective_action, created_at,
                  receipt_status, receipt_reason, receipt_recorded_at
           FROM dokimasia.portal_uncertain_actions
           WHERE mailbox=%s
           ORDER BY action_id ASC''',
        (mailbox,),
    )
    items = [dict(r) for r in cur.fetchall()]
    return policy_id, items


def _cli(argv: list[str] | None = None) -> int:
    import argparse
    from .baseline import resolve_dsn

    ap = argparse.ArgumentParser(
        description='Inspect, review, pause, or resume Dokimasia mailbox write circuit breaker (zero portal signing keys, zero argv tokens).'
    )
    sub = ap.add_subparsers(dest='cmd', required=True)
    p_status = sub.add_parser('status', help='Show mailbox write-policy and outbox status')
    p_status.add_argument('--mailbox', default='', help='Optional mailbox address filter')

    p_pause = sub.add_parser('pause', help='Pause automatic mailbox writes (card_only)')
    p_pause.add_argument('--mailbox', required=True)
    p_pause.add_argument('--reason', default='operator_cli_pause')
    p_pause.add_argument('--actor', default='operator:cli')

    p_review = sub.add_parser(
        'recovery-review',
        help='Display every unresolved uncertain action for a mailbox and optionally write a 0600 full-set manifest',
    )
    p_review.add_argument('--mailbox', required=True)
    p_review.add_argument('--out-manifest', type=Path, default=None,
                          help='Write canonical full-set recovery manifest JSON to this 0600 file (no symlinks)')

    p_resume = sub.add_parser(
        'resume',
        help='Resume automatic mailbox writes (requires --review-manifest and stdin confirmation when uncertain actions exist)',
    )
    p_resume.add_argument('--mailbox', required=True)
    p_resume.add_argument('--reason', default='operator_cli_resume')
    p_resume.add_argument('--actor', default='operator:cli')
    p_resume.add_argument('--review-manifest', default=None,
                          help='Path to 0600 manifest from `recovery-review`, or `-` to read manifest JSON from stdin')
    p_resume.add_argument('--confirm-stdin', action='store_true',
                          help='Read explicit confirmation line `CONFIRM <mailbox> <count>` from stdin (required with --review-manifest when non-interactive)')

    args = ap.parse_args(argv)
    dsn = resolve_dsn()
    if not dsn:
        raise SystemExit('PostgreSQL DSN not configured')

    with closing(psycopg2.connect(dsn, connect_timeout=3,
                                  options='-c search_path=dokimasia,public -c statement_timeout=10000')) as conn:
        with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            if args.cmd == 'status':
                if args.mailbox:
                    cur.execute('SELECT * FROM dokimasia.mailbox_action_status WHERE mailbox=%s', (args.mailbox,))
                else:
                    cur.execute('SELECT * FROM dokimasia.mailbox_action_status ORDER BY mailbox')
                rows = [dict(r) for r in cur.fetchall()]
                if rows:
                    mbs = [r['mailbox'] for r in rows]
                    cur.execute(
                        'SELECT * FROM dokimasia.portal_uncertain_actions WHERE mailbox = ANY(%s) ORDER BY action_id ASC',
                        (mbs,),
                    )
                    by_mb: dict[str, list[dict]] = {}
                    for u in cur.fetchall():
                        by_mb.setdefault(str(u['mailbox']), []).append(dict(u))
                    for r in rows:
                        u_list = by_mb.get(str(r['mailbox']), [])
                        r['uncertain_actions'] = u_list
                        r['uncertain_action_ids'] = [int(u['action_id']) for u in u_list]
                print(json.dumps(rows, indent=2, default=str))
                return 0

            if args.cmd == 'recovery-review':
                try:
                    policy_id, items = _fetch_mailbox_recovery_rows(cur, args.mailbox)
                except ValueError as exc:
                    raise SystemExit(str(exc)) from exc
                manifest = build_recovery_manifest(args.mailbox, policy_id, items)
                if args.out_manifest is not None:
                    try:
                        _write_manifest_atomic(args.out_manifest, manifest)
                    except (OSError, ValueError) as exc:
                        raise SystemExit(f'cannot write manifest: {exc}') from exc
                print(json.dumps(manifest, indent=2, default=str))
                return 0

            if args.cmd == 'pause':
                cur.execute(
                    'SELECT dokimasia.set_mailbox_write_pause(%s, true, %s, %s, false, NULL, NULL, NULL) AS result',
                    (args.mailbox, args.actor, args.reason),
                )
                res = dict(cur.fetchone()['result'])
                print(json.dumps(res, indent=2, default=str))
                return 0 if res.get('ok') else 2

            # cmd == 'resume'
            ack_uncertain = False
            exp_policy_id: int | None = None
            exp_count: int | None = None
            exp_digest: str | None = None
            if args.review_manifest is not None:
                try:
                    if args.review_manifest == '-':
                        raw_manifest = sys.stdin.read()
                        if not args.confirm_stdin:
                            raise SystemExit('--confirm-stdin is required when reading --review-manifest from stdin')
                        # Expect first line `CONFIRM <mailbox> <count>` followed by JSON, or JSON-only rejected
                        first_line, sep, rest = raw_manifest.partition('\n')
                        manifest = _load_and_verify_manifest(rest if sep else '', args.mailbox)
                        expected_confirm = f'CONFIRM {manifest["mailbox"]} {manifest["count"]}'
                        if first_line.strip() != expected_confirm:
                            raise SystemExit(f'explicit confirmation required: first stdin line must be `{expected_confirm}`')
                    else:
                        mpath = Path(args.review_manifest)
                        if mpath.is_symlink() or not mpath.is_file():
                            raise SystemExit('review manifest must be a regular non-symlink file')
                        manifest = _load_and_verify_manifest(mpath.read_text(encoding='utf-8'), args.mailbox)
                        expected_confirm = f'CONFIRM {manifest["mailbox"]} {manifest["count"]}'
                        if args.confirm_stdin:
                            line = sys.stdin.readline().strip()
                        elif sys.stdin.isatty():
                            sys.stderr.write(
                                f'Type `{expected_confirm}` to acknowledge all {manifest["count"]} reviewed actions '
                                f'(Dokimasia will never retry or undo moves): '
                            )
                            sys.stderr.flush()
                            line = sys.stdin.readline().strip()
                        else:
                            raise SystemExit(
                                f'explicit confirmation required: pass --confirm-stdin and pipe `{expected_confirm}`'
                            )
                        if line != expected_confirm:
                            raise SystemExit(f'confirmation mismatch; expected `{expected_confirm}`')
                except (OSError, ValueError, KeyError) as exc:
                    raise SystemExit(f'invalid recovery manifest: {exc}') from exc
                ack_uncertain = True
                exp_policy_id = manifest['policy_id']
                exp_count = manifest['count']
                exp_digest = manifest['state_digest']

            cur.execute(
                'SELECT dokimasia.set_mailbox_write_pause(%s, false, %s, %s, %s, %s, %s, %s) AS result',
                (
                    args.mailbox,
                    args.actor,
                    args.reason,
                    ack_uncertain,
                    exp_policy_id,
                    exp_count,
                    exp_digest,
                ),
            )
            res = dict(cur.fetchone()['result'])
            print(json.dumps(res, indent=2, default=str))
            return 0 if res.get('ok') else 2


if __name__ == '__main__':
    raise SystemExit(_cli())

