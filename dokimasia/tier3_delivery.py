"""Durable tier-3 receipt bridge into the EXISTING gateway cron delivery queue.

Run every five minutes as a local-only no_agent host cron. The gateway alone
owns Matrix/E2EE. No stdout is a delivery acknowledgement. Stable execution IDs
make enqueue retry-safe even after PG rollback. Queue terminal tombstones retain
idempotency beyond payload pruning. PG rows are never deleted.

Semantics: pending survives gateway restart; delivering may become unknown after
restart. Unknown/failed/suppressed stay unacknowledged and require operator
resolution, NOT a new send ID. This is at-most-once queue dispatch, not guaranteed
exactly-once Matrix delivery. Native queue provides no Matrix event ID/readback;
event_id remains NULL. delivered_at means gateway transport success only.
"""
from __future__ import annotations

import json
import os
import re
import time

TARGET = ''
PREFIX = 'tier3_receipt:'


def _is_portal_only(mailbox: str) -> bool:
    from . import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        try:
            return inst.mailboxes[inst.label_for(mailbox)].portal_only
        except KeyError:
            return False
    return False


def _delivery_target() -> str:
    direct = os.environ.get('DOKIMASIA_TIER3_TARGET', '').strip()
    if direct:
        return direct
    from . import baseline as _baseline, instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        sec_file = _instance.secrets_file_path(inst=inst)
        for label in inst.operator_labels or inst.mailbox_labels[:1]:
            rec = inst.notifications.matrix.recipients.get(inst.mailboxes[label].alert_recipient)
            if rec and rec.tier3_room_env:
                room = os.environ.get(rec.tier3_room_env, '').strip()
                if not room and sec_file:
                    room = _baseline._dotenv(sec_file, rec.tier3_room_env)
                if room:
                    return room if room.startswith('matrix:') else f'matrix:{room}'
        raise RuntimeError('tier3 delivery target not configured (set DOKIMASIA_TIER3_TARGET or tier3_room_env)')
    return TARGET


def flush(conn, *, reputation_paths, queue, publish, now=None, portal_only=False):
    """Bridge committed receipts; all external dependencies supplied by caller.

    conn is an idle non-autocommit PG connection. FOR UPDATE SKIP LOCKED fences
    overlapping bridge runs. Queue/publication happen before PG ack; both must
    be idempotent across transaction rollback. No migrations or contact writes.
    """
    now = time.time() if now is None else now
    counts = dict(delivered=0, pending=0)
    errors = []
    with conn:
        with conn.cursor() as cur:
            cur.execute("SELECT k,v FROM meta WHERE k LIKE 'tier3_receipt:%' "
                        "ORDER BY k FOR UPDATE SKIP LOCKED")
            for row in cur.fetchall():
                key, raw = (row['k'], row['v']) if isinstance(row, dict) else row
                nonce = key[len(PREFIX):]
                if not re.fullmatch('[0-9a-f]{32}', nonce):
                    raise ValueError('invalid receipt nonce')
                receipt = json.loads(raw)
                if receipt.get('delivered_at') is not None:
                    continue
                mailbox = receipt.get('mailbox')
                if mailbox not in reputation_paths or not reputation_paths[mailbox]:
                    raise ValueError('receipt mailbox has no allowed reputation path')
                if (type(receipt.get('case')) is not int or receipt['case'] <= 0
                        or not isinstance(receipt.get('text'), str) or not receipt['text'].strip()):
                    raise ValueError('invalid receipt identity/text')
                payload = receipt.get('feedback')
                if payload is not None:
                    if (not isinstance(payload, dict) or payload.get('mailbox') != mailbox
                            or payload.get('escalation_id') != receipt['case']
                            or not payload.get('feedback_id')):
                        raise ValueError('feedback differs from receipt incident')
                    publish(reputation_paths[mailbox], payload)
                if portal_only or _is_portal_only(mailbox):
                    # Internal feedback publication is independent of chat.
                    receipt.update(delivered_at=now, event_id=None,
                                   delivery_confirmation='internal_only')
                    cur.execute('UPDATE meta SET v=%s WHERE k=%s',
                                (json.dumps(receipt, ensure_ascii=False), key))
                    counts['delivered'] += 1
                    continue
                execution_id = 'dokimasia-tier3-receipt:' + nonce
                status = queue.get_status(execution_id)
                if status is None:
                    job = dict(id=execution_id, name=execution_id, deliver=_delivery_target(),
                               failure_deliver='local', no_agent=True, prompt='',
                               script='dokimasia-tier3-receipts.py', skills=[],
                               enabled_toolsets=[], attach_to_session=False)
                    status = queue.enqueue(execution_id, job, receipt['text'], for_failure=False)
                state = status.get('status')
                if state == 'delivered':
                    receipt.update(delivered_at=now, event_id=None,
                                   delivery_execution_id=execution_id,
                                   delivery_confirmation='gateway_transport_success')
                    cur.execute('UPDATE meta SET v=%s WHERE k=%s',
                                (json.dumps(receipt, ensure_ascii=False), key))
                    counts['delivered'] += 1
                elif state in ('pending', 'delivering'):
                    counts['pending'] += 1
                else:
                    counts['pending'] += 1
                    errors.append(f'{execution_id}: {state}; retained pending, no automatic resend')
    # Commit successful acknowledgements even when another receipt needs attention.
    if errors:
        raise RuntimeError('; '.join(errors))
    return counts
