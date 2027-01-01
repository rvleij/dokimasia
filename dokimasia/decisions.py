"""Postgres decision intake. All writers serialize on the source before the question.

This layer takes a verified P0 Principal; it does not trust HTTP fields. Source
identity, effect, receipt and audit are committed together; no network or IMAP.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import secrets

import psycopg2
from psycopg2.extras import Json, RealDictCursor

from . import instance as _instance, review_feedback
from .decision_access import Permission

MAILBOXES: frozenset[str] = frozenset()


def configured_mailboxes() -> frozenset[str]:
    if _instance.has_explicit_instance():
        return frozenset(_instance.current_instance().mailbox_addresses)
    return MAILBOXES
MAX_ID = 2**63 - 1
MAX_VERSION = 2**31 - 1
AUTO_RESEARCH_DAILY_LIMIT = 4
PORTAL_CHOICES = (frozenset(review_feedback.CHOICES) | frozenset(review_feedback.CONTRACTS[review_feedback.REVIEW_V2])
                  | review_feedback.CONTEXTUAL_VALID_CHOICES | {'restore_inbox'})
log = logging.getLogger(__name__)


def available(cur):
    """Compatibility before P1 migration; never enables the portal by itself."""
    cur.execute("SELECT to_regclass('decision') IS NOT NULL AS installed")
    return cur.fetchone()['installed']


def _digest(*fields):
    return hashlib.sha256(json.dumps(fields, ensure_ascii=True).encode()).hexdigest()


def actor_for(principal, key):
    data = json.dumps([principal.issuer, principal.provider, principal.subject]).encode()
    return hmac.new(key, b'decision-audit-v1\0' + data, hashlib.sha256).hexdigest()


def _mail_source(cur, box, validity, uid):
    cur.execute('SELECT * FROM lock_decision_mail(%s,%s,%s)', (box, validity, uid))
    return cur.fetchone()


def _mail_digest(row):
    from .cards import _field_bad
    if (row and row['status'] == 'classified' and not _field_bad(row['from_addr'])
            and '@' in row['from_addr'] and not _field_bad(row['message_id'])):
        return _digest(row['from_addr'], row['message_id'])
    return None


def profile_portal(cur, d):
    if d.get('profile_source_key') is None:
        return None
    cur.execute('SELECT * FROM profile_decision_portal WHERE mailbox=%s AND id=%s', (d['mailbox'], d['id']))
    return cur.fetchone()


def manual_installed(cur):
    cur.execute('''SELECT to_regclass('profile_manual_source') IS NOT NULL AND
                       to_regprocedure('enqueue_profile_manual(bigint,text,integer,text,text,bigint,text)') IS NOT NULL
                       AND EXISTS (SELECT FROM pg_catalog.pg_constraint WHERE convalidated
                         AND conrelid=to_regclass('decision_review_result')
                         AND conname='decision_review_result_contract_check'
                         AND strpos(pg_get_constraintdef(oid), %s)>0) AS installed''', ("'review_v4'",))
    return cur.fetchone()['installed']


def manual_receipts(cur, d):
    cur.execute('SELECT * FROM profile_manual_portal WHERE mailbox=%s AND decision_id=%s', (d['mailbox'], d['id']))
    d['manual_actions'] = {r['effective_action']: r for r in cur.fetchall()}
    original = d['manual_actions'].get('spam_to_junk')
    if (original and original['status'] == 'succeeded' and original['cohort'] is not None
            and original['mode'] in ('spam_restore', 'restore_only')
            and 'restore_inbox' not in d['manual_actions']):
        from . import i18n
        d.setdefault('choices', {})['restore_inbox'] = dict(
            label=i18n.t('review.restore_label'),
            text=i18n.t('review.restore_text'),
            outcome='no_learning',
        )


def _manual_enqueue(cur, d, effect, nonce, cohort, actor):
    cur.execute('SELECT enqueue_profile_manual(%s,%s,%s,%s,%s,%s,%s) AS accepted',
                (d['id'], d['mailbox'], d['source_version'], effect, nonce, cohort, actor))
    return cur.fetchone()['accepted']


def mail_digest(cur, d, row):
    if d.get('profile_source_key') is None:
        return _mail_digest(row)
    from .profile_actions import BOUND, source_digest
    src = profile_portal(cur, d)
    if src and src['reason'] in BOUND and (src['alias_current'] or d['status'] == 'answered'):
        return source_digest(row, src['snapshot_digest'])
    return None


def _question(cur, box, kind, source, version):
    cur.execute('SELECT * FROM decision WHERE mailbox=%s AND kind=%s AND source_id=%s '
                'AND source_version=%s FOR UPDATE', (box, kind, source, version))
    return cur.fetchone()


def _mail_history(cur, box, row, *, legacy=False):
    # Pre-P1 tokens have no canonical incident key. A historical answer that could
    # belong to this incident is never replayed. Managed receipts are exact and
    # therefore don't suppress independent incidents sharing a Message-ID.
    cur.execute("SELECT 1 FROM card_action a WHERE a.mailbox=%s AND a.addr=%s "
                "AND (a.mid=%s OR coalesce(a.mid,'')='') AND a.used_at IS NOT NULL "
                "AND a.action IN ('trust','hold','junk','investigate','dismiss') "
                "AND (%s OR NOT EXISTS(SELECT 1 FROM decision d WHERE d.effect_ref=a.nonce)) LIMIT 1",
                (box, row['from_addr'], row['message_id'], legacy))
    return cur.fetchone() is not None


def _same_sender_lock(cur, box, addr):
    cur.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))',
                (json.dumps(['decision-mail', box, addr]),))


def _has_suppress_push_col(cur, table_name: str) -> bool:
    cur.execute(
        "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute "
        "WHERE attrelid = to_regclass(%s) AND attname = 'suppress_push' AND NOT attisdropped) AS ok",
        (table_name,),
    )
    row = cur.fetchone()
    return bool(row['ok']) if isinstance(row, dict) else bool(row and row[0])


def publish_mail_alert(cur, *, mailbox, validity, uid, addr, mid, kind, text, source_folder='', sender_name='',
                       suppress_push=False):
    """Trusted daemon hook, only from the actual decision.alert branch.

    Always preserve the existing alert delivery semantics. Only its exact,
    classified and attributable source can additionally open a question.
    Caller owns the transaction. No heuristic backfill of existing alerts.
    """
    from . import cards
    digest = None
    source = f'{validity}:{uid}'
    if (mailbox in configured_mailboxes() and kind in {'high', 'review'}
            and not cards._field_bad(addr) and not cards._field_bad(mid)
            and type(validity) is int and validity > 0 and type(uid) is int and uid > 0
            and available(cur)):
        _same_sender_lock(cur, mailbox, addr)
        row = _mail_source(cur, mailbox, validity, uid)
        if row and (row['from_addr'], row['message_id']) == (addr, mid):
            digest = _mail_digest(row)
            if digest:
                existing = _question(cur, mailbox, 'mail', source, 1)
                if existing and existing['source_digest'] == digest:
                    # An exact retry already has an alert and decision. Do not
                    # leave a fresh row that the standalone sender would pick up.
                    return existing['id']
                if existing or _mail_history(cur, mailbox, row):
                    digest = None
                if digest:
                    cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
                    if cur.fetchone()['installed']:
                        cur.execute('''SELECT 1 FROM decision_review_source s JOIN decision d ON d.id=s.id
                            WHERE s.mailbox=%s AND s.uidvalidity=%s AND s.uid=%s AND s.from_addr=%s
                              AND s.message_id=%s AND d.kind='research' AND d.status='answered' LIMIT 1''',
                            (mailbox, validity, uid, addr, mid))
                        if cur.fetchone():
                            digest = None
    cur.execute('INSERT INTO alerts(created_at,kind,text,mailbox) '
                'VALUES(extract(epoch FROM clock_timestamp()),%s,%s,%s) RETURNING id',
                (kind, text, mailbox))
    alert = cur.fetchone()['id']
    if suppress_push and _has_suppress_push_col(cur, 'alerts'):
        cur.execute('UPDATE alerts SET suppress_push=true WHERE id=%s', (alert,))
    if not digest:
        return None
    cur.execute("SELECT to_regclass('decision_notice_batch') IS NOT NULL AS installed")
    notices = cur.fetchone()['installed']
    ident = _publish(cur, mailbox, 'mail', source, 1, digest, alert,
                     cards.DEFAULT_TTL_DAYS * 86400, source_folder)
    if notices:
        # The flag means "the notice lane delivers this alert". Only a decision
        # bound to THIS alert makes that true: a mail without a usable
        # Message-ID never publishes, and a repeated publish returns the
        # decision of an earlier alert. Claiming the lane in either case leaves
        # a row the flusher skips by design and that no batch can ever deliver,
        # so the silence tripwire and the receipt guard stay red forever.
        cur.execute('UPDATE alerts SET decision_candidate=true WHERE id=%s '
                    'AND EXISTS (SELECT 1 FROM decision WHERE alert_id=%s)', (alert, alert))
        cur.execute('UPDATE decision SET notice_sender=%s WHERE id=%s AND alert_id=%s',
                    ((sender_name or '')[:161], ident, alert))
    if suppress_push and _has_suppress_push_col(cur, 'decision'):
        cur.execute('UPDATE decision SET suppress_push=true WHERE id=%s AND alert_id=%s',
                    (ident, alert))
    return ident


def _publish(cur, box, kind, source, version, digest, alert, ttl, source_folder=''):
    cur.execute('WITH stamp AS (SELECT clock_timestamp() AS t) '
                'INSERT INTO decision(mailbox,kind,source_id,source_version,source_digest,alert_id,source_folder,published_at,deadline) '
                "SELECT %s,%s,%s,%s,%s,%s,%s,t,t + %s * interval '1 second' FROM stamp "
                'ON CONFLICT(mailbox,kind,source_id,source_version) DO NOTHING RETURNING id',
                (box, kind, source, version, digest, alert, source_folder, ttl))
    row = cur.fetchone()
    if row:
        return row['id']
    cur.execute('SELECT id FROM decision WHERE mailbox=%s AND kind=%s AND source_id=%s AND source_version=%s',
                (box, kind, source, version))
    return cur.fetchone()['id']


def research_version(cur, box, case):
    cur.execute('SELECT max(version) AS version FROM research_ready WHERE mailbox=%s AND escalation_id=%s',
                (box, case))
    return cur.fetchone()['version']


def _research_digest(row):
    return _digest(row['from_addr'], row['message_id'], row.get('campaign'))


_RESEARCH_VERDICTS = frozenset({'scam', 'phishing', 'safe', 'benign', 'genuine', 'inconclusive'})


def _validated_report(report):
    # A complete bounded result, not a freeform cron transcript.
    if type(report) is not dict or report.keys() not in ({'summary', 'findings'}, {'summary', 'findings', 'verdict'}):
        raise ValueError('invalid research report fields')
    summary, findings = report['summary'], report['findings']
    def text(value, limit):
        return (type(value) is str and 0 < len(value) <= limit and value.strip()
                and all(ord(c) >= 32 and c != '\x7f' or c in '\n\t' for c in value))
    if (not text(summary, 4000) or type(findings) is not list or not 1 <= len(findings) <= 20
            or not all(text(item, 1000) for item in findings)):
        raise ValueError('invalid research report content')
    if 'verdict' in report:
        v = report['verdict']
        if type(v) is not str or v.strip().lower() not in _RESEARCH_VERDICTS:
            raise ValueError('invalid research verdict')
    return report


def publish_research(conn, *, mailbox, case, version, report):
    """Runner-only entry point: store validated result and publish atomically.

    Existing versions are immutable. Only a consumed discuss request can be
    followed by a new question of the same case; never reopen a human verdict.
    """
    from . import tier3_cards as t3
    if (mailbox not in configured_mailboxes() or type(case) is not int or not 0 < case <= MAX_ID
            or type(version) is not int or not 0 < version <= MAX_VERSION):
        raise ValueError('invalid research identity')
    report = _validated_report(report)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SELECT * FROM lock_decision_research(%s,%s)', (mailbox, case))
        row = cur.fetchone()
        if not t3._identity(row, mailbox, case):
            raise ValueError('research source unavailable')
        cur.execute('SELECT d.id, r.report FROM research_ready r JOIN decision d '
                    "ON d.mailbox=r.mailbox AND d.kind='research' AND d.source_id=r.escalation_id::text "
                    'AND d.source_version=r.version WHERE r.mailbox=%s AND r.escalation_id=%s AND r.version=%s',
                    (mailbox, case, version))
        old = cur.fetchone()
        if old:
            if old['report'] != report:
                raise ValueError('research version already exists')
            return old['id']
        latest = research_version(cur, mailbox, case)
        if version != (latest or 0) + 1 or row['tier3_verdict'] is not None:
            raise ValueError('stale or adjudicated research case')
        cur.execute('SELECT legacy_research_answered(%s,%s) AS answered', (mailbox, case))
        if cur.fetchone()['answered']:
            raise ValueError('case already has a legacy human answer')
        if latest:
            cur.execute("SELECT choice, deadline <= clock_timestamp() AS expired FROM decision WHERE mailbox=%s "
                        "AND kind='research' AND source_id=%s AND source_version=%s", (mailbox, str(case), latest))
            previous = cur.fetchone()
            if previous['choice'] != 'discuss' and not (previous['choice'] is None and previous['expired']):
                raise ValueError('previous research question has not been closed')
        cur.execute('INSERT INTO research_ready(mailbox,escalation_id,version,finished_at,report) '
                    'VALUES(%s,%s,%s,clock_timestamp(),%s)', (mailbox, case, version, Json(report)))
        decision_id = _publish(cur, mailbox, 'research', str(case), version, _research_digest(row),
                               None, t3.TTL_SECONDS)
        verdict = str(report.get('verdict') or '').strip().lower()
        if verdict in ('scam', 'phishing'):
            cur.execute('SAVEPOINT tier3_clawback')
            try:
                cur.execute("SELECT to_regclass('dokimasia.tier3_clawback_outbox') IS NOT NULL AS ok")
                if cur.fetchone()['ok']:
                    uv, uid, mid = row.get('uidvalidity'), row.get('uid'), (row.get('message_id') or '').strip()
                    if uv and uid and mid:
                        cur.execute(
                            """INSERT INTO dokimasia.tier3_clawback_outbox
                                (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                            VALUES (%s, %s, %s, %s, %s, %s, 'move_ai_reviewed')
                            ON CONFLICT (mailbox, research_decision_id) DO NOTHING""",
                            (mailbox, int(decision_id), int(uv), int(uid), mid, verdict),
                        )
            except psycopg2.Error:
                cur.execute('ROLLBACK TO SAVEPOINT tier3_clawback')
            finally:
                cur.execute('RELEASE SAVEPOINT tier3_clawback')
        return decision_id


def _audit(cur, actor, d, action, result, *, intent_nonce=None):
    fields = (actor, d['mailbox'], d['kind'], d['source_id'], d['source_version'], d.get('id'), action, result)
    if intent_nonce is not None:
        # Cards can INSERT audits but cannot read their IDs. Assign an
        # independent local key inside the transaction that queued the intent.
        # On an older schema or failed link, still require the normal audit.
        cur.execute('SAVEPOINT card_audit_link')
        try:
            cur.execute("SELECT to_regclass('portal_analysis_links') IS NOT NULL AS installed")
            if cur.fetchone()['installed']:
                cur.execute('''WITH intent AS (
                                 UPDATE card_action SET card_link=gen_random_uuid()
                                 WHERE nonce=%s AND mailbox=%s AND card_link IS NULL RETURNING card_link)
                               INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,
                                                          decision_id,choice,result,card_link)
                               SELECT %s,%s,%s,%s,%s,%s,%s,%s,card_link FROM intent''',
                            (intent_nonce, d['mailbox'], *fields))
                if cur.rowcount == 1:
                    return
        except psycopg2.Error:
            cur.execute('ROLLBACK TO SAVEPOINT card_audit_link')
        finally:
            cur.execute('RELEASE SAVEPOINT card_audit_link')
    cur.execute('INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result) '
                'VALUES(%s,%s,%s,%s,%s,%s,%s,%s)', fields)


def _finish(cur, d, action, nonce):
    cur.execute("UPDATE decision SET status='answered', answered_at=clock_timestamp(), choice=%s, effect_ref=%s "
                "WHERE id=%s AND status='open'", (action, nonce, d['id']))
    if cur.rowcount != 1:
        raise RuntimeError('lost locked decision')


def _view(cur, d, state):
    result = dict(id=d['id'], version=d['source_version'], status=d['status'], state=state,
                  choice=d['choice'], deadline=d['deadline'].isoformat(), receipt=None)
    if d['effect_ref']:
        cur.execute('SELECT result, applied_at, skip_reason FROM card_action WHERE nonce=%s', (d['effect_ref'],))
        r = cur.fetchone()
        if r:
            result['receipt'] = dict(result=r['result'], skip_reason=r['skip_reason'],
                                     applied_at=r['applied_at'].isoformat() if r['applied_at'] else None)
    return result


def _mail_target_ok(cur, box, row, action):
    if action not in ('junk', 'hold', 'investigate'):
        return True
    # Existing daemon/queue effects locate by Message-ID; fail closed on a
    # known non-unique locator rather than asking them to guess a message.
    cur.execute('SELECT uidvalidity, uid FROM mail WHERE mailbox=%s AND message_id=%s LIMIT 2',
                (box, row['message_id']))
    matches = cur.fetchall()
    return len(matches) == 1 and (matches[0]['uidvalidity'], matches[0]['uid']) == (row['uidvalidity'], row['uid'])


def _already_automatic(cur, d, action):
    if not d or 'advice_for' not in d or action != 'investigate':
        return False
    cur.execute('SELECT 1 FROM escalations WHERE mailbox=%s AND auto_decision_id=%s', (d['mailbox'], d['id']))
    return cur.fetchone() is not None


def legacy_mail(cur, payload, *, mode, box, source_folder, junk_folder, actor='legacy:mail'):
    """Signed-token adapter for PG after migration. Caller owns transaction."""
    from . import cards
    cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
    if cur.fetchone()['installed']:
        return 'unbound'
    mailbox, addr, mid = (payload[k] for k in ('mailbox', 'addr', 'mid'))
    action = payload['action']
    if mailbox not in configured_mailboxes() or not mid:
        return 'unbound'
    _same_sender_lock(cur, mailbox, addr)
    cur.execute("SELECT uidvalidity,uid FROM mail WHERE mailbox=%s AND message_id=%s AND from_addr=%s "
                "AND status='classified' LIMIT 2", (mailbox, mid, addr))
    possible = cur.fetchall()
    if len(possible) != 1:
        return 'unbound'
    validity, uid = possible[0]['uidvalidity'], possible[0]['uid']
    row = _mail_source(cur, mailbox, validity, uid)
    digest = _mail_digest(row)
    if not digest or (row['from_addr'], row['message_id']) != (addr, mid):
        return 'unbound'
    source = f'{validity}:{uid}'
    d = _question(cur, mailbox, 'mail', source, 1)
    audit = d or dict(mailbox=mailbox, kind='mail', source_id=source, source_version=1)
    now = _now(cur)
    if (d and d['status'] == 'answered') or _mail_history(cur, mailbox, row, legacy=True):
        result = 'already_used'
    elif ((d and d['source_digest'] != digest) or not _mail_target_ok(cur, mailbox, row, action)
          or _already_automatic(cur, d, action)):
        result = 'unbound'
    elif (payload['exp'] <= now.timestamp()) or (d and d['deadline'] <= now):
        result = 'expired'
    else:
        # The daemon remains the only IMAP writer even on the legacy HTTP path.
        result = cards.apply_pg_effect(cur, payload, remote='', mode=mode, box=None,
                                       source_folder=d['source_folder'] if d else source_folder, junk_folder=junk_folder)
        if d and result != 'already_used':
            _finish(cur, d, action, payload['nonce'])
    _audit(cur, actor, audit, action, result)
    return result


def _now(cur):
    cur.execute('SELECT clock_timestamp() AS now')
    return cur.fetchone()['now']


def review_context(cur, d, row):
    """GET and locked POST use the same readiness and effect preview."""
    d.update(review_ready=False, choices={}, basis_reports=None, review_profile=None,
             answer_contract=review_feedback.ACTIVE_ANSWER_CONTRACT)
    cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
    if not cur.fetchone()['installed']:
        return d
    v4 = manual_installed(cur)
    if v4:
        d['answer_contract'] = review_feedback.REVIEW_V4
    box, ident = d['mailbox'], d['id']
    cur.execute('SELECT * FROM decision_review_source WHERE mailbox=%s AND id=%s', (box, ident))
    src = cur.fetchone()
    if src and (src['from_addr'], src['message_id']) != (row['from_addr'], row['message_id']):
        src = None
    d['sender'] = row['from_addr']
    if src:
        d.update(review_profile=src['profile'], review_source=dict(src))
        if d['status'] == 'open':
            d['canonical'] = src['canonical']
    profile_source = profile_portal(cur, d)
    if profile_source:
        d['profile_source'] = profile_source
    local_basis = dict(src) if src else None
    if d['kind'] == 'mail':
        cur.execute('SELECT * FROM decision_review_advice WHERE mailbox=%s AND id=%s LIMIT 2', (box, ident))
        found = cur.fetchall()
        advice = found[0] if len(found) == 1 else None
        d['advice'] = advice
        state = advice['state'] if advice else None
        d['review_ready'] = (
            bool(mail_digest(cur, d, row) == d['source_digest']
                 and len(found) <= 1 and state not in ('queued', 'withdrawn'))
            if profile_source else
            bool(len(found) <= 1 and state not in ('queued', 'withdrawn') and (
                state == 'published' or (src and src['local_complete'])))
        )
        d['basis_reports'] = [local_basis, dict(advice) if advice else None]
    else:
        cur.execute('SELECT report FROM research_ready WHERE mailbox=%s AND escalation_id=%s AND version=%s',
                    (box, int(d['source_id']), d['source_version']))
        r = cur.fetchone()
        d['report'] = r['report'] if r else None
        d['review_ready'] = bool(r and not d.get('canonical') and not d.get('advice_for')
                                 and not (src and src['binding_incomplete']))
        d['basis_reports'] = [local_basis, d['report']]
    cur.execute('''SELECT EXISTS (SELECT FROM pg_catalog.pg_constraint
                       WHERE conrelid=to_regclass('decision_review_result') AND contype='c'
                         AND conname='decision_review_result_contract_check' AND convalidated) AS installed''')
    v3 = cur.fetchone()['installed']
    if v4 and d['status'] == 'open':
        cur.execute('SELECT * FROM profile_manual_source WHERE mailbox=%s AND id=%s', (box, ident))
        target = cur.fetchone()
        if target and (target['sender'], target['mid']) == (row['from_addr'], row['message_id']):
            d['manual_source'] = dict(target)
            d['basis_reports'].append(d['manual_source'])
        else:
            d['manual_unavailable'] = True
    if d['kind'] == 'mail' and d['status'] == 'open' and v3:
        cur.execute('SAVEPOINT anchor_cand')
        try:
            cur.execute(
                "SELECT to_regclass('portal_payment_anchor_candidate') IS NOT NULL AS has_v, "
                "to_regprocedure('portal_verify_payment_anchor(bigint,text,text,text)') IS NOT NULL AS has_fn"
            )
            chk = cur.fetchone()
            if chk and chk['has_v'] and chk['has_fn']:
                cur.execute(
                    'SELECT iban, from_addr, message_id FROM portal_payment_anchor_candidate '
                    'WHERE mailbox=%s AND decision_id=%s LIMIT 2',
                    (box, ident),
                )
                cands = cur.fetchall()
                if (len(cands) == 1
                        and (cands[0]['from_addr'], cands[0]['message_id']) == (row['from_addr'], row['message_id'])):
                    cand_entry = {
                        'iban': cands[0]['iban'],
                        'from_addr': cands[0]['from_addr'],
                        'message_id': cands[0]['message_id'],
                    }
                    cand_from = str(cands[0]['from_addr'] or '').strip().lower()
                    cand_iban = ''.join(str(cands[0]['iban'] or '').split()).upper()
                    cand_dom = cand_from.rsplit('@', 1)[-1].strip().rstrip('.') if '@' in cand_from else ''
                    if cand_dom and cand_iban:
                        from . import baseline as _baseline, bills as _bills, features as _features
                        cand_reg = _features.tenant_registrable_domain(cand_dom)
                        is_shared_cand = any(
                            bool(d) and (
                                _baseline.is_shared_sender_domain(d)
                                or _features.is_shared_mailbox_domain(d)
                            )
                            for d in (cand_dom, cand_reg)
                        )
                        if cand_reg and '.' in cand_reg and not is_shared_cand:
                            cur.execute('SAVEPOINT anchor_cand_sib')
                            try:
                                cur.execute("SELECT to_regclass('portal_payment_anchors') IS NOT NULL AS has_pa")
                                pa_chk = cur.fetchone()
                                if pa_chk and pa_chk['has_pa']:
                                    cur.execute(
                                        "SELECT * FROM portal_payment_anchors "
                                        "WHERE lower(mailbox)=lower(%s) "
                                        "AND lower(from_addr)<>lower(%s) "
                                        "AND upper(regexp_replace(iban, '\\s+', '', 'g'))=%s "
                                        "ORDER BY verified_at DESC LIMIT 20",
                                        (box, cand_from, cand_iban),
                                    )
                                    sib_verified_from = ''
                                    sib_revoked_dom = False
                                    for srow in cur.fetchall() or ():
                                        s_addr = str(srow.get('from_addr') or '').strip().lower()
                                        if not s_addr or s_addr == cand_from or '@' not in s_addr:
                                            continue
                                        s_dom = s_addr.rsplit('@', 1)[-1].strip().rstrip('.')
                                        if _features.tenant_registrable_domain(s_dom) != cand_reg:
                                            continue
                                        s_state = _bills.anchor_trust_state(dict(srow))
                                        if s_state == 'revoked':
                                            sib_revoked_dom = True
                                            break
                                        if s_state == 'verified' and not sib_verified_from:
                                            sib_verified_from = str(srow.get('from_addr') or '').strip()
                                    if sib_verified_from and not sib_revoked_dom:
                                        cand_entry['sibling_verified_from'] = sib_verified_from
                            except (psycopg2.errors.UndefinedTable, psycopg2.errors.InsufficientPrivilege):
                                cur.execute('ROLLBACK TO SAVEPOINT anchor_cand_sib')
                            finally:
                                cur.execute('RELEASE SAVEPOINT anchor_cand_sib')
                    d['anchor_candidate'] = cand_entry
                    d['basis_reports'].append(d['anchor_candidate'])
        except (psycopg2.errors.UndefinedTable, psycopg2.errors.InsufficientPrivilege):
            cur.execute('ROLLBACK TO SAVEPOINT anchor_cand')
        finally:
            cur.execute('RELEASE SAVEPOINT anchor_cand')
        cur.execute('SAVEPOINT link_host_cand')
        try:
            cur.execute(
                "SELECT to_regclass('portal_link_host_candidate') IS NOT NULL AS has_v, "
                "to_regprocedure('portal_approve_link_host(bigint,text,text,text,text)') IS NOT NULL AS has_fn"
            )
            chk = cur.fetchone()
            if chk and chk['has_v'] and chk['has_fn']:
                cur.execute(
                    'SELECT sender_domain, href_host, from_addr, message_id FROM portal_link_host_candidate '
                    'WHERE mailbox=%s AND decision_id=%s LIMIT 2',
                    (box, ident),
                )
                cands = cur.fetchall()
                if (len(cands) == 1
                        and (cands[0]['from_addr'], cands[0]['message_id']) == (row['from_addr'], row['message_id'])):
                    d['link_host_candidate'] = {
                        'sender_domain': cands[0]['sender_domain'],
                        'href_host': cands[0]['href_host'],
                        'from_addr': cands[0]['from_addr'],
                        'message_id': cands[0]['message_id'],
                    }
                    d['basis_reports'].append(d['link_host_candidate'])
        except (psycopg2.errors.UndefinedTable, psycopg2.errors.InsufficientPrivilege):
            cur.execute('ROLLBACK TO SAVEPOINT link_host_cand')
        finally:
            cur.execute('RELEASE SAVEPOINT link_host_cand')
        cur.execute('SAVEPOINT sister_dom_cand')
        try:
            cur.execute(
                "SELECT to_regclass('portal_sister_domain_candidate') IS NOT NULL AS has_v, "
                "to_regprocedure('portal_approve_sister_domain(bigint,text,text,text,text)') IS NOT NULL AS has_fn"
            )
            chk = cur.fetchone()
            if chk and chk['has_v'] and chk['has_fn']:
                cur.execute(
                    'SELECT sender_domain, related_domain, from_addr, message_id FROM portal_sister_domain_candidate '
                    'WHERE mailbox=%s AND decision_id=%s LIMIT 2',
                    (box, ident),
                )
                cands = cur.fetchall()
                if (len(cands) == 1
                        and (cands[0]['from_addr'], cands[0]['message_id']) == (row['from_addr'], row['message_id'])):
                    d['sister_domain_candidate'] = {
                        'sender_domain': cands[0]['sender_domain'],
                        'related_domain': cands[0]['related_domain'],
                        'from_addr': cands[0]['from_addr'],
                        'message_id': cands[0]['message_id'],
                    }
                    d['basis_reports'].append(d['sister_domain_candidate'])
        except (psycopg2.errors.UndefinedTable, psycopg2.errors.InsufficientPrivilege):
            cur.execute('ROLLBACK TO SAVEPOINT sister_dom_cand')
        finally:
            cur.execute('RELEASE SAVEPOINT sister_dom_cand')
    state = None
    cur.execute("SELECT to_regclass('profile_answer_policy') IS NOT NULL AS installed")
    if cur.fetchone()['installed']:
        cur.execute('SELECT * FROM profile_answer_policy WHERE mailbox=%s', (box,))
        state = cur.fetchone()
    if state:
        from .profile_observation import address_digest, mid_digest
        bound = bool(
            profile_source
            and profile_source['alias_current']
            and profile_source['sender_digest'] == address_digest(row['from_addr'])
            and mid_digest(row['message_id'])
            and profile_source['mid_digest'] == mid_digest(row['message_id'])
        )
        eligible = bool(
            bound
            and profile_source['quality'] == 'vergelijkbaar'
            and not profile_source['veto']
            and not profile_source['dossier'].get('protected')
        )
        d['profile_answer_context'] = {'version': 'profile_action_v1', 'evidence_phase': 'shadow' if eligible else 'verdict_only',
                                       'policy_id': state['policy_id'], 'mode': state['mode'] or 'card_only'}
        d['basis_reports'].append(d['profile_answer_context'])
        if not v4:
            d['answer_contract'] = review_feedback.REVIEW_V3 if v3 else review_feedback.REVIEW_V2
        d['choices'] = _profile_choices(d, src, eligible, v3, bound=bound)
        if v4 and d['status'] == 'answered':
            d['choices'] = {}
            manual_receipts(cur, d)
        return d
    if not v3:
        d['review_ready'] = False
        return d
    profile = d['review_profile']
    if src and not src['protected'] and review_feedback.valid_profile(profile):
        cur.execute(review_feedback.LATEST_RULE_V4 if v4 else review_feedback.LATEST_RULE,
                    review_feedback.rule_params(box, d['sender'], profile, v4=v4))
        d['prior_rule'] = cur.fetchone()
    d['choices'] = review_feedback.preview(d, src)
    if v4 and d['status'] == 'answered':
        d['choices'] = {}
        manual_receipts(cur, d)
    return d


def _profile_choices(d, src, eligible, v3, *, bound=False):
    from . import i18n
    lang = i18n.active_language()
    no_mail = (
        review_feedback.NO_MAIL_EFFECT if lang == 'nl'
        else ('Keine Postfachänderung und kein Spam-Training.' if lang == 'de'
              else 'No mailbox change and no spam training.')
    )
    if eligible:
        effects = review_feedback.preview(d, src, allow_learning=True)
    else:
        ps = d.get('profile_source')
        dossier = (ps.get('dossier') or {}) if isinstance(ps, dict) else {}
        ps_veto = ps.get('veto') if isinstance(ps, dict) else None
        is_protected = bool(
            (isinstance(src, dict) and src.get('protected'))
            or (bound and (dossier.get('protected') or ps_veto == 'protected_contact'))
        )
        if isinstance(src, dict):
            preview_src = dict(src)
            if is_protected:
                preview_src['protected'] = True
            if bound and (ps_veto in ('hard_or_covered_signal', 'risk_veto')
                          or dossier.get('hard') or dossier.get('covered_hard')):
                preview_src['veto'] = 'hard_or_covered_signal'
        elif is_protected:
            preview_src = {'protected': True}
        else:
            preview_src = None
        effects = review_feedback.preview(d, preview_src, allow_learning=False)
    for choice, effect in effects.items():
        if d['answer_contract'] == review_feedback.REVIEW_V4 and choice == 'review_spam':
            continue
        if effect['outcome'] == 'learned':
            effect['text'] = i18n.t('decisions.profile.shadow_learned', lang=lang) + no_mail
    if v3:
        return effects
    result = {'review_spam': effects['review_spam'], 'review_valid_no_learn': dict(
        label=i18n.t('decisions.profile.no_learn_label', lang=lang), outcome='no_learning', reason='',
        text=i18n.t('decisions.profile.no_learn_text', lang=lang) + no_mail)}
    if effects['review_valid']['outcome'] == 'learned':
        result['review_valid_learn'] = effects['review_valid']
    return result


def managed_research(cur, mailbox, case):
    if research_version(cur, mailbox, case) is not None:
        return True
    cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
    if not cur.fetchone()['installed']:
        return False
    cur.execute('SELECT research_has_review_question(%s,%s) AS managed', (mailbox, case))
    return cur.fetchone()['managed']


def answer(conn, *, acl, principal, key, decision_id, version, action, review_basis):
    """One POST domain transaction. None means missing OR outside ACL."""
    from . import tier3_cards as t3
    if (type(decision_id) is not int or not 0 < decision_id <= MAX_ID
            or type(version) is not int or not 0 < version <= MAX_VERSION
            or not isinstance(action, str) or action not in PORTAL_CHOICES):
        raise ValueError('invalid decision answer')
    inst = _instance.current_instance()
    scope = _instance.scope_addresses(acl.mailboxes(principal, Permission.ANSWER_DECISIONS), inst=inst)
    if not scope:
        return None
    actor = actor_for(principal, key)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SELECT * FROM decision WHERE id=%s AND mailbox=ANY(%s)', (decision_id, scope))
        hint = cur.fetchone()
        if not hint or hint.get('advice_for') is not None:
            return None
        mailbox, kind, source = (hint[k] for k in ('mailbox', 'kind', 'source_id'))
        v4 = action in ('review_spam', 'restore_inbox') and manual_installed(cur)
        if v4:
            cur.execute('SELECT pg_try_advisory_xact_lock(hashtextextended(%s,0)) AS locked',
                        (f'profile-action:{mailbox}',))
            if not cur.fetchone()['locked']:
                return _view(cur, hint, 'stale')
        if action == 'restore_inbox':
            if hint['status'] != 'answered' or hint['source_version'] != version or not v4:
                return _view(cur, hint, 'stale')
            hint['choices'] = {}
            manual_receipts(cur, hint)
            if 'restore_inbox' in hint['manual_actions']:
                return _view(cur, hint, 'already_answered')
            if (action not in hint['choices'] or not isinstance(review_basis, str) or not hmac.compare_digest(
                    review_feedback.basis(key, hint, action, actor=actor), review_basis)):
                return _view(cur, hint, 'stale')
            original = hint['manual_actions']['spam_to_junk']
            _manual_enqueue(cur, hint, action, hint['effect_ref'], original['cohort'], actor)
            return _view(cur, hint, 'accepted')
        case = int(source) if kind == 'research' else None
        if kind == 'mail':
            # Peek at sender to acquire the common legacy lock BEFORE the row lock.
            validity, uid = map(int, source.split(':'))
            cur.execute('SELECT from_addr FROM mail WHERE mailbox=%s AND uidvalidity=%s AND uid=%s',
                        (mailbox, validity, uid))
            peek = cur.fetchone()
            if peek and peek['from_addr']:
                _same_sender_lock(cur, mailbox, peek['from_addr'])
            row = _mail_source(cur, mailbox, validity, uid)
            digest = mail_digest(cur, hint, row)
            if not peek or row and row['from_addr'] != peek['from_addr']:
                digest = None
        else:
            peek = t3._case(cur, mailbox, case)
            if peek and peek['from_addr']:
                _same_sender_lock(cur, mailbox, peek['from_addr'])
            cur.execute('SELECT * FROM lock_decision_research(%s,%s)', (mailbox, case))
            row = cur.fetchone()
            digest = _research_digest(row) if t3._identity(row, mailbox, case) else None
        d = _question(cur, mailbox, kind, source, hint['source_version'])
        try:
            mailbox_label = inst.label_for(mailbox)
        except KeyError:
            return None
        if not d or d['id'] != decision_id or not acl.allows(principal, Permission.ANSWER_DECISIONS,
                                                           mailbox_label):
            return None
        now = _now(cur)
        if d['status'] == 'answered':
            return _view(cur, d, 'already_answered')
        if d['source_version'] != version or d['status'] != 'open' or not row or digest != d['source_digest']:
            return _view(cur, d, 'stale')
        if d['deadline'] <= now:
            return _view(cur, d, 'expired')
        if ((kind == 'mail' and _mail_history(cur, mailbox, row)) or
                (kind == 'research' and (research_version(cur, mailbox, case) != version
                 or row['tier3_verdict'] is not None or t3._meta(cur, f'human_feedback:{mailbox}:{case}')))):
            return _view(cur, d, 'stale')
        review_context(cur, d, row)
        if (not d['review_ready'] or action not in d['choices']
                or not isinstance(review_basis, str)
                or not hmac.compare_digest(review_feedback.basis(key, d, action, actor=actor), review_basis)):
            return _view(cur, d, 'stale')
        effect = d['choices'][action]
        audit_result = effect['outcome']
        if action == 'review_valid_anchor':
            cand = d.get('anchor_candidate') or {}
            iban = cand.get('iban') or ''
            if not iban:
                return _view(cur, d, 'stale')
            cur.execute(
                'SELECT portal_verify_payment_anchor(%s,%s,%s,%s) AS ok',
                (decision_id, mailbox, iban, actor),
            )
            row_ok = cur.fetchone()
            if not (row_ok and row_ok['ok']):
                return _view(cur, d, 'stale')
            audit_result = 'anchored'
        elif action == 'review_valid_link_host':
            cand = d.get('link_host_candidate') or {}
            s_dom = cand.get('sender_domain') or ''
            h_host = cand.get('href_host') or ''
            if not s_dom or not h_host:
                return _view(cur, d, 'stale')
            cur.execute(
                'SELECT portal_approve_link_host(%s,%s,%s,%s,%s) AS ok',
                (decision_id, mailbox, s_dom, h_host, actor),
            )
            row_ok = cur.fetchone()
            if not (row_ok and row_ok['ok']):
                return _view(cur, d, 'stale')
            audit_result = 'link_host_approved'
        elif action == 'review_valid_sister_domain':
            cand = d.get('sister_domain_candidate') or {}
            s_dom = cand.get('sender_domain') or ''
            r_dom = cand.get('related_domain') or ''
            if not s_dom or not r_dom:
                return _view(cur, d, 'stale')
            cur.execute(
                'SELECT portal_approve_sister_domain(%s,%s,%s,%s,%s) AS ok',
                (decision_id, mailbox, s_dom, r_dom, actor),
            )
            row_ok = cur.fetchone()
            if not (row_ok and row_ok['ok']):
                return _view(cur, d, 'stale')
            audit_result = 'sister_domain_approved'
        nonce = secrets.token_hex(16)
        cur.execute('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result)
                       VALUES(%s,%s,%s,%s,%s,%s,%s,%s,'review_saved')''',
                    (nonce, action, mailbox, row['from_addr'], row['message_id'] or None, now, now, now))
        learn = effect['outcome'] == 'learned'
        profile = d['review_profile'] if learn else None
        cur.execute('''INSERT INTO decision_review_result(decision_id,mailbox,decided_at,answer_contract,choice,effect_ref,
                outcome,reason,label,effect_text,sender,profile_v,pattern_key,comparison)
                VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)''',
                    (decision_id, mailbox, now, d['answer_contract'], action, nonce, effect['outcome'], effect['reason'],
                     effect['label'], effect['text'], row['from_addr'] if learn else None,
                     profile['version'] if learn else None, profile['pattern_key'] if learn else None,
                     Json(review_feedback._comparison(profile)) if learn else None))
        if context := d.get('profile_answer_context'):
            cur.execute('INSERT INTO profile_answer_context(decision_id,context) VALUES(%s,%s)',
                        (decision_id, Json(context)))
        if d['answer_contract'] == review_feedback.REVIEW_V4 and action == 'review_spam':
            _manual_enqueue(cur, d, 'spam_to_junk', nonce, d['manual_source']['cohort'], actor)
        restore_nonce = None
        if kind == 'mail' and action in ('review_valid', *review_feedback.CONTEXTUAL_VALID_CHOICES):
            validity, uid = map(int, source.split(':'))
            restore_nonce = secrets.token_hex(16)
            cur.execute(
                '''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,
                                           applied_at,result,source_folder,uid,uidvalidity)
                   VALUES(%s,'unflag_restore',%s,%s,%s,%s,%s,NULL,'wacht',%s,%s,%s)''',
                (
                    restore_nonce, mailbox, row['from_addr'], row['message_id'] or None,
                    now, now, d.get('source_folder') or 'INBOX', uid, validity,
                ),
            )
        _finish(cur, d, action, nonce)
        _audit(cur, actor, d, action, audit_result,
               intent_nonce=restore_nonce if inst.telemetry.enabled else None)
        return _view(cur, _question(cur, mailbox, kind, source, version), 'accepted')


def revoke_trusted_domain(conn, *, acl, principal, key, kind: str, entry_id: int, mailbox: str) -> dict | None:
    """Revoke an active trusted_link_hosts or trusted_sister_domains row via SECURITY DEFINER RPC."""
    if kind not in ('link_host', 'sister_domain'):
        raise ValueError('invalid trust kind')
    if type(entry_id) is not int or not 0 < entry_id <= MAX_ID:
        raise ValueError('invalid trust entry id')
    mb = (mailbox or '').strip().lower()
    if not mb:
        return None
    inst = _instance.current_instance()
    scope = {a.lower() for a in _instance.scope_addresses(acl.mailboxes(principal, Permission.ANSWER_DECISIONS), inst=inst)}
    if mb not in scope:
        return None
    try:
        mailbox_label = inst.label_for(mb)
    except KeyError:
        return None
    if not acl.allows(principal, Permission.ANSWER_DECISIONS, mailbox_label):
        return None
    actor = actor_for(principal, key)
    fn_name = 'portal_revoke_link_host' if kind == 'link_host' else 'portal_revoke_sister_domain'
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(f"SELECT to_regprocedure('{fn_name}(bigint,text,text)') IS NOT NULL AS has_fn")
        chk = cur.fetchone()
        if not (chk and chk['has_fn']):
            return {'state': 'unavailable', 'id': entry_id, 'kind': kind}
        cur.execute(f'SELECT {fn_name}(%s,%s,%s) AS ok', (entry_id, mb, actor))
        row = cur.fetchone()
        return {'state': 'revoked' if (row and row['ok']) else 'not_found', 'id': entry_id, 'kind': kind}


CONTEXT_FOLDER_ACTIONS_4A = {
    'approve_context': 'approved_context',
    'exclude': 'excluded',
    'reset_suggested': 'suggested',
}

CONTEXT_FOLDER_ACTIONS = {
    'approve_context': 'approved_context',
    'approve_learning': 'approved_learning',
    'exclude': 'excluded',
    'reset_suggested': 'suggested',
}


def set_context_folder_status(
    conn,
    *,
    acl,
    principal,
    key,
    folder_id: int,
    mailbox: str,
    folder_name: str,
    expected_revision: int,
    action: str,
) -> dict | None:
    """Apply a Portal context-folder consent decision strictly via Migration 034's SECURITY DEFINER RPC."""
    target_status = CONTEXT_FOLDER_ACTIONS.get(str(action or '').strip())
    if target_status is None:
        raise ValueError('unsupported context folder action')
    if type(folder_id) is not int or not 0 < folder_id <= MAX_ID:
        raise ValueError('invalid context folder id')
    if type(expected_revision) is not int or expected_revision < 1:
        raise ValueError('invalid expected revision')
    fname = str(folder_name or '')
    if not fname or len(fname) > 512 or any(ord(ch) < 32 or ord(ch) == 127 for ch in fname):
        raise ValueError('invalid context folder name')
    mb = (mailbox or '').strip().lower()
    if not mb:
        return None
    inst = _instance.current_instance()
    scope = {a.lower() for a in _instance.scope_addresses(acl.mailboxes(principal, Permission.ANSWER_DECISIONS), inst=inst)}
    if mb not in scope:
        return None
    try:
        mailbox_label = inst.label_for(mb)
    except KeyError:
        return None
    if not acl.allows(principal, Permission.ANSWER_DECISIONS, mailbox_label):
        return None
    actor = actor_for(principal, key)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute(
            "SELECT to_regprocedure('dokimasia.portal_set_context_folder_status("
            "text,bigint,text,bigint,text,text)') IS NOT NULL AS has_fn"
        )
        chk = cur.fetchone()
        if not (chk and chk['has_fn']):
            return {'ok': False, 'reason': 'unavailable', 'folder_id': folder_id}
        cur.execute(
            'SELECT dokimasia.portal_set_context_folder_status(%s,%s,%s,%s,%s,%s) AS res',
            (mb, folder_id, fname, expected_revision, target_status, actor),
        )
        row = cur.fetchone()
        res = row['res'] if (row and isinstance(row.get('res'), dict)) else {'ok': False, 'reason': 'not_found'}
        return dict(res)


def request_deep_investigation(conn, *, acl, principal, key, decision_id) -> dict | None:
    """Queue an on-demand AI Investigator run for an open mail decision card (keeps card open)."""
    if type(decision_id) is not int or not 0 < decision_id <= MAX_ID:
        raise ValueError('invalid decision id')
    inst = _instance.current_instance()
    scope = _instance.scope_addresses(acl.mailboxes(principal, Permission.ANSWER_DECISIONS), inst=inst)
    if not scope:
        return None
    actor = actor_for(principal, key)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SELECT * FROM decision WHERE id=%s AND mailbox=ANY(%s)', (decision_id, scope))
        d = cur.fetchone()
        if not d or d.get('advice_for') is not None:
            return None
        mailbox = d['mailbox']
        try:
            mailbox_label = inst.label_for(mailbox)
        except KeyError:
            return None
        if not acl.allows(principal, Permission.ANSWER_DECISIONS, mailbox_label):
            return None
        now = _now(cur)
        if d['kind'] != 'mail' or d['status'] != 'open' or (d.get('deadline') is not None and d['deadline'] <= now):
            return {'state': 'unavailable', 'decision_id': decision_id}
        validity, uid = map(int, d['source_id'].split(':'))
        row = _mail_source(cur, mailbox, validity, uid)
        if not row:
            return {'state': 'unavailable', 'decision_id': decision_id}
        cur.execute(
            """SELECT 1 FROM card_action
               WHERE mailbox=%s AND action='deep_investigate' AND uidvalidity=%s AND uid=%s
                 AND (applied_at IS NULL OR result='investigate_queued')
               LIMIT 1""",
            (mailbox, validity, uid),
        )
        if cur.fetchone():
            return {'state': 'already_queued', 'decision_id': decision_id}
        nonce = secrets.token_hex(16)
        cur.execute(
            '''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,
                                       applied_at,result,source_folder,uid,uidvalidity)
               VALUES(%s,'deep_investigate',%s,%s,%s,%s,%s,NULL,'wacht',%s,%s,%s)''',
            (
                nonce, mailbox, row['from_addr'] or '', row['message_id'] or None,
                now, now, d.get('source_folder') or 'INBOX', uid, validity,
            ),
        )
        _audit(cur, actor, d, 'deep_investigate', 'queued',
               intent_nonce=nonce if inst.telemetry.enabled else None)
        return {'state': 'queued', 'decision_id': decision_id}
