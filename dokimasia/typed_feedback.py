"""Explicit human tier-3 answers, incident-bound and transactionally idempotent.

PG is authoritative. A receipt in existing meta is also the recoverable JSONL outbox:
a failed append is reported and the identical retry publishes it without reapplying trust.
No mailbox I/O, model trust, config edits or process lifecycle operations.
"""
from __future__ import annotations

import fcntl
import json
import os
from pathlib import Path
import time
from datetime import datetime, timezone

from . import feedback, lane_source

CHOICES = {
    '1': ('scam', 'do_not_reply', 'echte spam - goed gezien'),
    '2': ('genuine', 'none', 'legitieme afzender - menselijk vertrouwd'),
    '3': ('uncertain', 'review', 'ik heb vragen over deze zaak'),
}


def publish(path, payload):
    """Append once by stable receipt ID, including after commit/append crash.

    flock serializes typed writers; append mode is compatible with worker lines.
    A partial trailing line is quarantined with a newline, never parsed as feedback.
    """
    p = Path(path).expanduser()
    with p.open('a+b') as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        fh.seek(0)
        tail = b''
        for line in fh:
            tail = line
            try:
                existing = json.loads(line)
            except (ValueError, UnicodeError):
                continue
            if isinstance(existing, dict) and existing.get('feedback_id') == payload['feedback_id']:
                if existing != payload:
                    raise ValueError('reputation receipt-ID heeft andere inhoud; niet overschreven')
                if not line.endswith(b'\n'):
                    fh.write(b'\n')
                    fh.flush()
                os.fsync(fh.fileno())
                return
        if tail and not tail.endswith(b'\n'):
            fh.write(b'\n')
        fh.write((json.dumps(payload, ensure_ascii=False) + '\n').encode())
        fh.flush()
        os.fsync(fh.fileno())


def apply(*, mailbox, choice, reputation_path, case=None, message_id=None, note='', dry_run=False):
    """Resolve exact identity, validate, then commit only its ledger/contact effects."""
    import psycopg2.extras

    if choice not in CHOICES or (case is None and not message_id):
        raise ValueError('expliciete --case of --message-id en oordeel 1/2/3 vereist')
    if case is not None and (type(case) is not int or case <= 0):
        raise ValueError('ongeldig zaak-id')
    if message_id is not None and (not isinstance(message_id, str) or not message_id.strip()):
        raise ValueError('lege Message-ID geweigerd')
    if not reputation_path:
        raise ValueError('reputation_path ontbreekt; niets verwerkt')
    verdict, action, label = CHOICES[choice]
    conn = lane_source.open_feedback_ledger(readonly=dry_run)
    receipt = None
    try:
        with conn:
            with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                # Lock before reading receipts: two concurrent answers cannot both apply.
                query = 'SELECT * FROM escalations WHERE mailbox=%s'
                params = [mailbox]
                if case is not None:
                    query += ' AND id=%s'; params.append(case)
                if message_id is not None:
                    query += ' AND message_id=%s'; params.append(message_id)
                cur.execute(query + ('' if dry_run else ' FOR UPDATE'), params)
                rows = cur.fetchall()
                if len(rows) != 1:
                    raise ValueError(f'zaak niet eenduidig gevonden ({len(rows)} kandidaten); niets verwerkt')
                row = dict(rows[0])
                from . import decisions
                managed = decisions.available(cur)
                if managed and decisions.managed_research(cur, mailbox, row['id']):
                    raise ValueError('deze vraag kan alleen via de beslisinbox worden beantwoord')
                key = f'human_feedback:{mailbox}:{row["id"]}'
                cur.execute('SELECT v FROM meta WHERE k=%s', (key,))
                existing = cur.fetchone()
                if existing:
                    receipt = json.loads(existing['v'])
                    if receipt['choice'] != choice or receipt['note'] != note:
                        raise ValueError('zaak heeft al een ander menselijk antwoord; niets overschreven')
                    result = {'row': row, 'label': label, 'already': receipt['time'], 'dry_run': dry_run}
                else:

                    cur.execute('SELECT v FROM meta WHERE k=%s', (f'tier3_question:{mailbox}:{row["id"]}',))
                    question = cur.fetchone()
                    if question:
                        nonce = json.loads(question['v'])['nonce']
                        cur.execute('SELECT used_at FROM card_action WHERE nonce=%s', (nonce,))
                        card = cur.fetchone()
                        if card and card['used_at'] is not None:
                            raise ValueError('zaak heeft al een kaartantwoord; niets verwerkt')
                    if row['status'] not in ('queued', 'investigated'):
                        raise ValueError('zaakstatus staat feedback niet toe; niets verwerkt')
                    now = time.time()
                    stamp = datetime.fromtimestamp(now, timezone.utc).isoformat()
                    dossier = (row.get('dossier') or '').strip()
                    dossier += ('\n\n' if dossier else '') + f'Menselijk antwoord {choice}: {note or label}'
                    payload = dict(mailbox=mailbox, escalation_id=row['id'],
                                   message_id=row.get('message_id'), sender=row.get('from_addr'),
                                   campaign=row.get('campaign'), verdict=verdict, action=action,
                                   stage='reviewed', dossier=dossier, note=note or label,
                                   source='human', ts=stamp, feedback_id=key)
                    if not feedback.valid_feedback(payload, mailbox) or not feedback.matches_incident(payload, row):
                        raise ValueError('feedbackcontract of incidentbinding ongeldig; niets verwerkt')
                    receipt = dict(choice=choice, note=note, time=stamp, payload=payload,
                                   path=str(Path(reputation_path).expanduser().resolve()))
                    result = {'row': row, 'label': label, 'already': None, 'dry_run': dry_run}
                    if not dry_run:
                        apply_effects(cur, row, payload, choice=choice, now=now)
                        if managed:
                            d = dict(mailbox=mailbox, kind='research', source_id=str(row['id']), source_version=1)
                            decisions._audit(cur, 'legacy:typed', d, 'typed:' + choice, 'accepted')
                        cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s)', (key, json.dumps(receipt, ensure_ascii=False)))
        # Commit first: daemon cannot ingest a line for an uncommitted human choice.
        # On append failure CLI exits nonzero; replay is safe via the committed outbox.
        if not dry_run:
            publish(receipt['path'] or reputation_path, receipt['payload'])
        return result
    finally:
        conn.close()


def apply_effects(cur, row, payload, *, choice, now):
    """Apply P0 effects in caller's transaction, with a locked, validated incident.

    No commit, connection opening, file publication or mailbox effects.
    """
    mailbox = row['mailbox']
    verdict, action, dossier = payload['verdict'], payload['action'], payload['dossier']
    if choice == '2':
        from .cards import _trust_dom
        cur.execute("INSERT INTO contact(mailbox,addr,dom,kind,kind_source,approved_by,approved_at,first_seen,last_seen) "
                    "VALUES(%s,%s,%s,'vertrouwd','human','card',now(),now(),now()) "
                    "ON CONFLICT(mailbox,addr) DO UPDATE SET kind='vertrouwd',kind_source='human',approved_by='card',approved_at=now() "
                    "WHERE COALESCE(contact.kind_source,'') <> 'human' OR contact.approved_by='card' RETURNING addr",
                    (mailbox, row['from_addr'], _trust_dom(row['from_addr'])))
        if cur.fetchone() is None:
            raise ValueError('bestaand menselijk contactlabel beschermd; niets verwerkt')
    for kind, value in (('sender', row['from_addr']), ('campaign', row.get('campaign'))):
        if value:
            cur.execute('INSERT INTO ledger_reputation(mailbox,key_type,key,verdict,stage,action,dossier,updated_at) '
                        'VALUES(%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT(mailbox,key_type,key) DO UPDATE SET '
                        'verdict=excluded.verdict,stage=excluded.stage,action=excluded.action,dossier=excluded.dossier,updated_at=excluded.updated_at',
                        (mailbox, kind, value, verdict, 'reviewed', action, dossier, now))
    cur.execute("UPDATE escalations SET tier3_verdict=%s,tier3_action=%s,status='investigated',dossier=%s,investigated_at=%s WHERE mailbox=%s AND id=%s",
                (verdict, action, dossier, now, mailbox, row['id']))
