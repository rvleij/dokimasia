"""Incident-bound tier-3 view tokens and atomic PG answers.

mint_question owns its transaction; verify_question performs SELECTs only (callers
must end their read transaction). apply_question owns one transaction including
nonce, human feedback, reputation and durable delivery outbox. Connections must
be idle, non-autocommit psycopg2 connections supplied by the caller; no DSN is
opened here. HTTP rendering, JSONL publication and receipt delivery are external.

Versioned HMAC payload: tier3-view-v1|mailbox|case|addr|mid|exp|nonce.
Registry: meta[tier3_question:<mailbox>:<case>], immutable even after expiry.
Receipt: meta[tier3_receipt:<nonce>]. No schema migration or mailbox effects.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from datetime import datetime, timezone

import psycopg2.extras

from . import cards, feedback, typed_feedback

ACTIONS = frozenset(('trust', 'verdict_spam', 'discuss'))
TTL_SECONDS = 72 * 3600
VERSION = 'tier3-view-v1'


def _key(mailbox, case):
    return f'tier3_question:{mailbox}:{case}'


def _meta(cur, key):
    cur.execute('SELECT v FROM meta WHERE k=%s', (key,))
    row = cur.fetchone()
    return json.loads(row['v']) if row else None


def _case(cur, mailbox, case, *, lock=False):
    cur.execute('SELECT * FROM escalations WHERE mailbox=%s AND id=%s' +
                (' FOR UPDATE' if lock else ''), (mailbox, case))
    row = cur.fetchone()
    return dict(row) if row else None


def _identity(row, mailbox, case):
    return (row and row['id'] == case and row['mailbox'] == mailbox
            and row['status'] in ('queued', 'investigated')
            and not cards._field_bad(row.get('from_addr'))
            and not cards._field_bad(row.get('message_id')))


def mint_question(conn, *, mailbox, case, base_url=cards.DEFAULT_ALERT_BASE_URL,
                  now=None, secret=None):
    """Persist one 72-hour view token per exact case; never refresh an old token.

    Returns {token,url,exp,case}. Missing or ambiguous identity raises ValueError.
    URL route is /t3/<token>. No token is exposed before transaction commit.
    """
    if cards._field_bad(mailbox) or type(case) is not int or case <= 0:
        raise ValueError('invalid case identity')
    now = time.time() if now is None else float(now)
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            row = _case(cur, mailbox, case, lock=True)
            if row is None or not _identity(row, mailbox, case):
                raise ValueError('case identity/status invalid')
            existing = _meta(cur, _key(mailbox, case))
            if existing:
                return {k: existing[k] for k in ('token', 'url', 'exp', 'case')}
            exp = int(now + TTL_SECONDS)
            nonce = secrets.token_hex(16)
            raw = '|'.join((VERSION, mailbox, str(case), row['from_addr'],
                            row['message_id'], str(exp), nonce))
            body = cards._b64e(raw.encode('utf-8'))
            mac = hmac.new(cards.resolve_secret(secret), body.encode('ascii'), hashlib.sha256).digest()
            token = body + '.' + cards._b64e(mac)
            record = dict(token=token, url=base_url.rstrip('/') + '/t3/' + token,
                          exp=exp, case=case, nonce=nonce)
            cur.execute('INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at) '
                        "VALUES(%s,'view',%s,%s,%s,now())",
                        (nonce, mailbox, row['from_addr'], row['message_id']))
            cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s)',
                        (_key(mailbox, case), json.dumps(record)))
    return {k: record[k] for k in ('token', 'url', 'exp', 'case')}


def _decode(token, now, secret) -> dict:
    try:
        body, mac = cards._mac_ok(token, cards.resolve_secret(secret))
        if body is None:
            return dict(ok=False, reason='malformed')
        if mac is None:
            return dict(ok=False, reason='bad_mac')
        raw = cards._b64d(body)
        if raw is None:
            return dict(ok=False, reason='malformed')
        version, mailbox, case_s, addr, mid, exp_s, nonce = raw.decode('utf-8').split('|')
        if (version != VERSION or not case_s.isdigit() or int(case_s) <= 0
                or not exp_s.isdigit() or len(nonce) != 32
                or any(c not in '0123456789abcdef' for c in nonce)
                or any(cards._field_bad(v) for v in (mailbox, addr, mid))):
            return dict(ok=False, reason='malformed')
        result = dict(ok=True, reason='ok', mailbox=mailbox, case=int(case_s),
                      addr=addr, mid=mid, nonce=nonce, exp=int(exp_s))
        if now >= result['exp']:
            result.update(ok=False, reason='expired')
        return result
    except cards.CardError as exc:
        return dict(ok=False, reason=exc.reason)
    except (ValueError, TypeError, UnicodeError, AttributeError):
        return dict(ok=False, reason='malformed')


def _verify(cur, token, now, secret, *, lock=False) -> dict:
    result = _decode(token, now, secret)
    if not result['ok']:
        return result
    row = _case(cur, result['mailbox'], result['case'], lock=lock)
    registry = _meta(cur, _key(result['mailbox'], result['case']))
    if not registry or registry.get('token') != token:
        return dict(ok=False, reason='unregistered')
    if (row is None or not _identity(row, result['mailbox'], result['case'])
            or row['from_addr'] != result['addr'] or row['message_id'] != result['mid']):
        return dict(ok=False, reason='incident_mismatch')
    result['subject'] = row.get('subject') or ''
    result['dossier'] = row.get('dossier') or ''
    result['status'] = row.get('status') or ''
    return result


def verify_question(conn, token, *, now=None, secret=None):
    """Authenticate registered token and current case binding, with SELECTs only."""
    now = time.time() if now is None else float(now)
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        result = dict(ok=False, reason='invalid', case=None, mailbox=None,
                      addr=None, mid=None, nonce=None, exp=None, subject='')
        result.update(_verify(cur, token, now, secret))
        return result


def apply_question(conn, token, action, *, now=None, secret=None, remote=''):
    """Consume the shared nonce and apply one answer atomically, or reject it.

    Expected rejections return invalid/expired/already_used. Validation failures
    and DB errors raise, rolling the entire transaction back. No JSONL/network I/O.
    """
    result: dict = dict(result='invalid', receipt='', case=None)
    if not isinstance(action, str) or action not in ACTIONS:
        return result
    now = time.time() if now is None else float(now)
    with conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            p = _verify(cur, token, now, secret, lock=True)
            result['case'] = p.get('case')
            if not p['ok']:
                if p['reason'] == 'expired':
                    result['result'] = 'expired'
                return result
            from . import decisions
            managed = decisions.available(cur)
            if managed:
                version = decisions.research_version(cur, p['mailbox'], p['case'])
                if version is not None:
                    d = decisions._question(cur, p['mailbox'], 'research', str(p['case']), version)
                    decisions._audit(cur, 'legacy:research', d, action, 'superseded')
                    return dict(result='already_used', receipt='', case=p['case'])
                if decisions.managed_research(cur, p['mailbox'], p['case']):
                    return dict(result='already_used', receipt='', case=p['case'])
            # Existing human typed answers and browser answers cannot both mutate
            # the same incident. Both serialize on the escalation row above.
            if _meta(cur, f"human_feedback:{p['mailbox']}:{p['case']}"):
                return dict(result='already_used', receipt='', case=p['case'])
            cur.execute(cards._CLAIM_PG, (p['nonce'], 'view', p['mailbox'], p['addr'],
                                         p['mid'], remote, ''))
            if cur.fetchone() is None:
                old = _meta(cur, 'tier3_receipt:' + p['nonce'])
                return dict(result='already_used', receipt=old['text'] if old else '', case=p['case'])
            row = _case(cur, p['mailbox'], p['case'])
            payload = _apply_feedback(cur, row, p, action, now, row.get('dossier'))
            outcome = 'trusted' if action == 'trust' else action
            from . import i18n, instance as _instance
            active = cards._effective_lang()
            tz = _instance.current_instance().tzinfo if _instance.has_explicit_instance() else timezone.utc
            clock = datetime.fromtimestamp(now, tz).strftime('%H:%M')
            label = i18n.t(f'card.tier3.receipt.{outcome}', lang=active)
            text = i18n.t('card.tier3.receipt.text', lang=active, case=p['case'], label=label,
                          clock=clock, mailbox=p['mailbox'], addr=p['addr'], subject=p['subject'])
            outbox = dict(text=text, mailbox=p['mailbox'], case=p['case'], feedback=payload,
                          created_at=now, delivered_at=None, event_id=None)
            cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s)',
                        ('tier3_receipt:' + p['nonce'], json.dumps(outbox, ensure_ascii=False)))
            cur.execute('UPDATE card_action SET result=%s WHERE nonce=%s', (outcome, p['nonce']))
            if managed:
                d = dict(mailbox=p['mailbox'], kind='research', source_id=str(p['case']), source_version=1)
                decisions._audit(cur, 'legacy:research', d, action, outcome)
            result = dict(result=outcome, receipt=text, case=p['case'])
    return result


def _apply_feedback(cur, row, p, action, now, dossier):
    if action == 'discuss':
        return None
    from . import i18n
    active = cards._effective_lang()
    choice = '2' if action == 'trust' else '1'
    verdict, effect, label = typed_feedback.CHOICES[choice]
    loc_label = label if active == 'nl' else str(
        i18n.lookup('CARD_TIER3_CHOICES', action, (label, ''), lang=active)[0]
    )
    prefix = {'en': 'Human answer', 'de': 'Menschliche Antwort', 'fr': 'Réponse humaine'}.get(active, 'Menselijk antwoord')
    dossier = (dossier or '').strip()
    dossier += ('\n\n' if dossier else '') + f'{prefix} {choice}: {loc_label}'
    stamp = datetime.fromtimestamp(now, timezone.utc).isoformat()
    payload = dict(mailbox=p['mailbox'], escalation_id=p['case'],
                   message_id=p['mid'], sender=p['addr'], campaign=row.get('campaign'),
                   verdict=verdict, action=effect, stage='reviewed', dossier=dossier,
                   note=label, source='human', ts=stamp,
                   feedback_id=f"human_feedback:{p['mailbox']}:{p['case']}")
    if not feedback.valid_feedback(payload, p['mailbox']) or not feedback.matches_incident(payload, row):
        raise ValueError('invalid feedback contract or incident binding')
    typed_feedback.apply_effects(cur, row, payload, choice=choice, now=now)
    receipt = dict(choice=choice, note='', time=stamp, payload=payload, path=None)
    cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s)',
                (payload['feedback_id'], json.dumps(receipt, ensure_ascii=False)))
    return payload


def apply_portal_effect(cur, row, p, action, now, dossier):
    """Same feedback transaction, without Matrix delivery or a bearer token."""
    cur.execute(cards._CLAIM_PG, (p['nonce'], 'view', p['mailbox'], p['addr'], p['mid'], '', ''))
    if cur.fetchone() is None:
        return 'already_used'
    _apply_feedback(cur, row, dict(p, case=row['id']), action, now, dossier)
    outcome = 'trusted' if action == 'trust' else action
    cur.execute('UPDATE card_action SET result=%s WHERE nonce=%s', (outcome, p['nonce']))
    return outcome
