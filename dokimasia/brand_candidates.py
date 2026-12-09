"""Five-gate proposals, persisted human-only scoped domain confirmation.

No HTTP transport. VT results come from the single quota/cache client. GETs
are SELECT-only; only a signed, registered POST can append an approval.
Meta records are immutable; no config files, mail, counters or anchors changed.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import re
import secrets
import time
from .brand_domains import claimed, flatten
from .features import is_apple_private_relay, registrable_domain, _words

PREFIX = 'brand-candidate:'
APPROVED = 'brand-approved:'
TTL = 72 * 3600


def eligible(msg, *, sets, authserv, vt, history_hits, relation, mailbox, require_vt=True):
    from .features import sender_facts
    from .signals import lookalike
    facts = sender_facts(msg, tuple(sets))
    dom = facts['registrable_domain']
    if is_apple_private_relay(facts['from_domain']) or dom == 'appleid.com':
        return []
    # Require an edge-stamped DMARC pass explicitly bound to this From domain.
    aligned = False
    for header in msg.get_all('Authentication-Results', []):
        if header.split(';', 1)[0].strip().lower() != authserv.lower():
            continue
        for part in header.lower().split(';')[1:]:
            m = re.search(r'\bdmarc=pass\b.*?\bheader\.from=([a-z0-9.-]+)', part)
            if m and registrable_domain(m[1]) == dom:
                aligned = True
    rel = relation or {}
    counts = rel.get('counts')
    incoming = int((counts if counts is not None else rel).get('in_n') or 0)
    # Baseline lookup is mailbox+exact address scoped by main. Missing first_seen
    # or prior count is insufficient evidence, even when the cache knows an address.
    if not aligned or history_hits < 2 or incoming < 2 or not rel.get('first_seen'):
        return []
    if rel.get('addr') and rel['addr'] != facts['from_addr']:
        return []
    if rel.get('mailbox') and rel['mailbox'] != mailbox:
        return []
    clean = next((v for v in vt if v.get('host') == dom and v.get('status') == 'ok'
                  and type(v.get('malicious')) is int and v['malicious'] == 0
                  and type(v.get('suspicious')) is int and v['suspicious'] == 0
                  and type(v.get('total')) is int and v['total'] > 0), None)
    if (require_vt and not clean) or lookalike(dom, flatten(sets)):
        return []
    result = []
    # Tokens in the registrable label only: dhl.attacker.org never qualifies.
    tokens = set(dom.split('.')[0].split('-'))
    for brand in claimed(facts['display_name'], sets):
        if dom in sets[brand] or not set(_words(brand)).issubset(tokens):
            continue
        result.append(dict(brand=brand, domain=dom, mailbox=mailbox,
                           sender=facts['from_addr'], dmarc='pass', vt=clean,
                           history_hits=min(history_hits, incoming),
                           first_seen=rel['first_seen'].isoformat()))
        if counts is not None:
            result[-1]['as_of'] = counts['as_of']
    return result


def approved_sets(store, sets):
    result = dict(sets)
    # Applied choices are mailbox-scoped, never an unscoped family allowlist.
    for row in store._rows('SELECT v FROM meta WHERE k LIKE ?', (APPROVED + store.mailbox + ':%',)):
        try:
            p = json.loads(row['v'])
            if p['mailbox'] == store.mailbox and p['brand'] in result and p.get('source') == 'human_post':
                result[p['brand']] = tuple(sorted(set(result[p['brand']]) | {p['domain']}))
        except (ValueError, KeyError, TypeError):
            continue
    return result


def _key(p):
    digest = hashlib.sha256((p['mailbox']+'|'+p['brand']+'|'+p['domain']).encode()).hexdigest()
    return PREFIX + digest


def _token(key, nonce, exp, secret):
    from . import cards
    body = cards._b64e(f'brand-v1|{key}|{nonce}|{exp}'.encode())
    return body + '.' + cards._b64e(hmac.new(cards.resolve_secret(secret), body.encode(), hashlib.sha256).digest())


def propose(store, p, *, now=None, secret=None):
    """Atomic pending card + durable notification, but NEVER an approval.

    PG only, like tier-3 cards. Cannot notify without persisting its question.
    """
    from . import cards
    if not hasattr(store, 'dsn'):
        return None
    now = time.time() if now is None else now
    key = _key(p)
    nonce, exp = secrets.token_hex(16), int(now + TTL)
    token = _token(key, nonce, exp, secret)
    record = dict(p, nonce=nonce, exp=exp, token=token, created_at=now)
    store._write('BEGIN')
    try:
        inserted = store._rows('INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO NOTHING RETURNING k',
                               (key, json.dumps(record)))
        if inserted:
            peildatum = f"; peildatum headeroogst: {p['as_of']}" if p.get('as_of') else ''
            from . import instance as _instance
            base_url = (_instance.current_instance().instance.public_url
                        if _instance.has_explicit_instance() else cards.DEFAULT_ALERT_BASE_URL)
            text = (f"[dokimasia ops] Merk-domeinkandidaat: {p['brand']} → {p['domain']}\n"
                    f"Mailbox: {p['mailbox']}\nAfzender: {p['sender']}\n"
                    f"DMARC: pass voor {p['domain']}; VT: 0/{p['vt']['total']} malicious, niet bekend kwaad ≠ vertrouwd\n"
                    f"Eerdere mails: {p['history_hits']}; eerste keer: {p['first_seen']}{peildatum}\n"
                    f"Geen lookalike; merk-token aanwezig. Nog NIET toegevoegd.\n"
                    f"Bevestigen of afwijzen: {base_url.rstrip('/')}/brand/{token}")
            # Family ownership changes belong to the configured operator, not a child's DM.
            store.add_alert('ops', text, mailbox=_instance.operator_mailbox())
        store._write('COMMIT')
        return record if inserted else None
    except BaseException:
        store._write('ROLLBACK')
        raise


def _verify(cur, token, now, secret):
    from . import cards
    try:
        body, mac = cards._mac_ok(token, cards.resolve_secret(secret))
        if not body or mac is None:
            return None
        raw = cards._b64d(body)
        if raw is None:
            return None
        version, key, nonce, exp = raw.decode().split('|')
        if version != 'brand-v1' or not key.startswith(PREFIX) or now >= int(exp):
            return None
        cur.execute('SELECT v FROM meta WHERE k=%s', (key,))
        row = cur.fetchone()
        p = json.loads(row[0]) if row else None
        if p and p['token'] == token and p['nonce'] == nonce and p['exp'] == int(exp):
            return dict(p, key=key)
    except (ValueError, TypeError, KeyError, UnicodeError):
        pass
    return None


def view(conn, token, *, now=None, secret=None):
    with conn.cursor() as cur:
        return _verify(cur, token, time.time() if now is None else now, secret)


def apply(conn, token, action, *, now=None, secret=None):
    if action not in ('approve', 'reject'):
        return 'invalid'
    now = time.time() if now is None else now
    with conn:
        with conn.cursor() as cur:
            p = _verify(cur, token, now, secret)
            if not p:
                return 'invalid'
            # Immutable one-time decision key: concurrent POSTs serialize on unique index.
            cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s) ON CONFLICT(k) DO NOTHING RETURNING k',
                        (p['key'] + ':decision', json.dumps(dict(action=action, time=now))))
            if not cur.fetchone():
                return 'already_used'
            if action == 'approve':
                value = {k: p[k] for k in ('mailbox', 'brand', 'domain')}
                value.update(source='human_post', approved_at=now, candidate=p['key'])
                key = APPROVED + p['mailbox'] + ':' + p['brand'] + ':' + p['domain']
                cur.execute('INSERT INTO meta(k,v) VALUES(%s,%s) ON CONFLICT(k) DO NOTHING',
                            (key, json.dumps(value)))
            return 'approved' if action == 'approve' else 'rejected'
