"""Independent P0 evidence projection and counterfactual comparison. No policy/IMAP writer."""
from datetime import datetime
from email import policy
from email.parser import BytesParser
import re
from typing import Any, NamedTuple

from . import features, review_feedback
from .decision_explanation import NEW_SHAPE
from .profile_observation import (MATCH_VERSION, PASSIVE, _alias, address_digest, audit,
                                  aware, digest, latest, mid_digest, scope, snapshot)


class Result(NamedTuple):
    result: str
    reason: str
    evidence_ids: tuple = ()
    changed_fields: tuple = ()
    hypothetical_action: str | None = None


def _one_header(msg, name):
    values = msg.get_all(name, [])
    return values[0] if len(values) == 1 and not getattr(values[0], 'defects', ()) else None


def _veto_signals(sig, payment, verdict, protected):
    if protected:
        return 'protected_contact'
    if sig.get('hard') or sig.get('hard_hits') or sig.get('covered'):
        return 'hard_or_covered_signal'
    if payment.get('attachment_coverage') or not verdict.shape_requests_complete:
        return 'unresolved_context'
    if any(hit.startswith(('correspondent volume:', 'correspondent time:', 'zelfde campagnereferentie',
                           'metadata campaign', 'eerdere mail in deze thread', 'merk-domein faalt',
                           'spf=fail')) for hit in sig.get('hits', ())):
        return 'independent_context'
    return None


def record_assessment(cur, mailbox, ident, *, msg, facts, signals, verdict, payment, attachments,
                      vt, authserv, max_links, ordinary_action, isolated=False, protected=False):
    """Derive only bounded, typed fields from the already evaluated input. Local only."""
    if not scope(cur, mailbox, lock=True):
        return
    previous = latest(cur, mailbox, ident)
    if previous['ordinary_action'] is not None and previous['reason'] not in {'intake_pending','fetch_error','parse_error'}:
        return
    cur.execute('SELECT * FROM profile_delivery WHERE mailbox=%s AND observation_id=%s', (mailbox, ident))
    delivery = cur.fetchone()
    cur.execute("SELECT 1 FROM profile_reconciliation WHERE mailbox=%s AND observation_id=%s AND reason='source_identity_conflict'",
                (mailbox, ident))
    conflict = cur.fetchone()
    if _conflict_or_passive(cur, mailbox, ident):
        if not conflict:
            return
    p = review_feedback.profile_for(msg, facts, signals, verdict, payment, attachments, vt, authserv, max_links)
    edge = delivery['edge_auth']
    veto = _veto_signals(signals, payment, verdict, protected)
    defects = any(part.defects for part in msg.walk())
    data: dict[str, Any] = dict(mid=mid_digest(_one_header(msg, 'Message-ID')), sender=address_digest(facts['from_addr']),
                                 action=ordinary_action, veto=veto)
    if conflict or defects or not p or not p['shape'] or len(msg.get_all('Subject', [])) != 1:
        reason = 'source_identity_conflict' if conflict else 'parse_error' if defects else 'comparison_incomplete'
        sid = snapshot(cur, mailbox, ident, 'onbekend' if conflict else 'partieel', reason, **data)
    elif not edge or edge != p['auth'] or edge[2] != 'pass':
        sid = snapshot(cur, mailbox, ident, 'partieel', 'auth_unproven', **data)
    else:
        # Direct destination equality includes query/fragment; the legacy comparison
        # deliberately does not, so do not reuse its link-key without this check.
        from .signals import shape_link_evidence
        coverage = shape_link_evidence(msg, vt, include_destinations=True)
        links = sorted({digest(['destination_v1', href]) for href in coverage['hrefs']})
        excluded = {'intent:review', 'conversation:review'}  # historical rel_dev, not current shape
        cmp = {k: p[k] for k in ('shape','coarse','reply','auth','attachment','payment','asks','model')}
        cmp.update(links=links, risk=sorted(set(p['codes']) - excluded),
                   model_reason_class=digest(['class_v1', verdict.category]))
        if p['veto'] and not veto:
            data['veto'] = 'risk_veto'
        # Do not invent an eligible shape for an independent raised floor not
        # represented by the fixed codes, or an unrecognized covered hard hit.
        if not data['veto'] and any(x.get('hits') != [NEW_SHAPE] for x in signals.get('raises', ())):
            data['veto'] = 'independent_floor'
        if not _comparison_valid(cmp):
            sid = snapshot(cur, mailbox, ident, 'partieel', 'comparison_incomplete', **data)
            record_shadow(cur, mailbox, ident, sid, delivery['delivered_at'])
            return
        reply = features._addr_list(_one_header(msg, 'Reply-To') or '')
        sid = snapshot(cur, mailbox, ident, 'vergelijkbaar', 'complete', comparison=cmp,
                       subject=p['pattern_key'], recipient=address_digest(reply[0][1]) if reply else data['sender'],
                       isolated=bool(isolated), **data)
    record_shadow(cur, mailbox, ident, sid, delivery['delivered_at'])


def _conflict_or_passive(cur, mailbox, ident):
    cur.execute('''SELECT EXISTS (SELECT FROM profile_reconciliation WHERE mailbox=%s AND observation_id=%s
                                      AND reason='source_identity_conflict') OR
                          NOT EXISTS (SELECT FROM profile_delivery_alias WHERE mailbox=%s AND observation_id=%s
                                      AND NOT (lower(folder)=ANY(%s))) AS veto''',
                (mailbox, ident, mailbox, ident, sorted(PASSIVE | {'sent','sent items','drafts'})))
    return cur.fetchone()['veto']


def _receipt_meaning(contract, choice, outcome):
    if (contract, choice, outcome) in {('review_v2','review_valid_no_learn','no_learning'),
                                        ('review_v3','review_self','no_learning'),
                                        ('review_v4','review_self','no_learning')}:
        return ('valid' if contract == 'review_v2' else 'none'), 'no_learning'
    if contract in {'review_v3','review_v4'} and choice in review_feedback.CONTEXTUAL_VALID_CHOICES and outcome in {'no_learning','not_eligible','learned'}:
        return 'valid', 'no_learning'
    if contract not in {'review_v2','review_v3','review_v4'}:
        return None
    positive = 'review_valid_learn' if contract == 'review_v2' else 'review_valid'
    if choice in {positive,'review_spam'} and outcome in {'learned','not_eligible'}:
        return ('spam' if choice == 'review_spam' else 'valid'), ('explicit' if outcome == 'learned' else 'verdict_only')
    return None


def _insert_evidence(cur, mailbox, *, contract, ref, at, actor, verdict, support, reason, observation=None, decision=None):
    cur.execute('''INSERT INTO profile_evidence(mailbox,source_contract,source_ref,source_at,actor_digest,
                       decision_id,observation_id,snapshot_id,verdict,support,reason)
                   VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING''',
                (mailbox,contract,ref,at,actor,decision,observation and observation['observation_id'],
                 observation and observation['snapshot_id'], verdict,support,reason))


def project_portal(cur, mailbox):
    config = scope(cur, mailbox, lock=True)
    if not config:
        return
    cur.execute("SELECT to_regclass('profile_manual_portal') IS NOT NULL AS installed")
    gate = '''OR (r.answer_contract='review_v4' AND (r.choice<>'review_spam' OR EXISTS (
                       SELECT FROM profile_manual_portal m WHERE (m.mailbox,m.decision_id)=(r.mailbox,r.decision_id)
                         AND m.effective_action='spam_to_junk' AND m.status='succeeded'
                         AND NOT EXISTS (SELECT FROM profile_manual_correction x
                            WHERE x.mailbox=m.mailbox AND x.original_action_id=m.action_id))))''' if cur.fetchone()['installed'] else ''
    # Read committed immutable receipt + exact used/applied action + audit from the ACL POST.
    # decision_review_source is the stable binding shared by 011 and 012; no answer-contract DDL.
    cur.execute('''SELECT d.id,r.answer_contract,r.choice,r.outcome,r.decided_at,a.actor,a.occurred_at,
                          s.uidvalidity,s.uid,s.from_addr,s.message_id,r.sender AS profile_sender,
                          d.published_at,s.protected
                  FROM decision_review_result r JOIN decision d ON d.id=r.decision_id AND d.mailbox=r.mailbox
                    AND d.status='answered' AND d.effect_ref=r.effect_ref AND d.choice=r.choice
                  JOIN card_action c ON c.nonce=r.effect_ref AND c.mailbox=r.mailbox AND c.action=r.choice
                    AND c.used_at IS NOT NULL AND c.applied_at IS NOT NULL AND c.result='review_saved'
                  JOIN decision_audit a ON a.decision_id=d.id AND a.mailbox=d.mailbox AND a.kind=d.kind
                    AND a.source_id=d.source_id AND a.source_version=d.source_version AND a.choice=r.choice
                    AND a.result=r.outcome AND a.actor ~ '^[0-9a-f]{64}$'
                  LEFT JOIN decision_review_source s ON s.id=d.id AND s.mailbox=d.mailbox
                    AND s.from_addr=c.addr AND s.message_id IS NOT DISTINCT FROM c.mid
                 WHERE r.mailbox=%s AND r.decided_at >= %s AND (r.answer_contract IN ('review_v2','review_v3')
                       ''' + gate + ''')
                   AND NOT EXISTS (SELECT FROM profile_evidence e WHERE e.mailbox=r.mailbox
                       AND e.source_contract=r.answer_contract AND e.source_ref=d.id::text)
                 ORDER BY r.decided_at,d.id LIMIT 20''', (mailbox, config['cutoff']))
    for row in cur.fetchall():
        contract = row['answer_contract']
        meaning = _receipt_meaning(contract, row['choice'], row['outcome'])
        if not meaning:
            audit(cur, mailbox, 'receipt_contract_unrecognized', str(row['id']))
            continue
        verdict, support = meaning
        ident = _alias(cur, mailbox, ('INBOX', row['uidvalidity'], row['uid'])) if row['uid'] else None
        obs = latest(cur, mailbox, ident) if ident else None
        reason = 'portal_' + support
        if obs and (obs['recorded_at'] > row['published_at'] or obs['sender_digest'] != address_digest(row['from_addr'])
                    or obs['mid_digest'] != mid_digest(row['message_id'])):
            obs = None
        protected = row['protected'] and not (contract=='review_v4' and row['choice']=='review_spam')
        if support == 'explicit' and (not obs or obs['quality'] != 'vergelijkbaar' or obs['veto'] or protected
                                      or row['profile_sender'] != row['from_addr']
                                      or _conflict_or_passive(cur, mailbox, ident)):
            support, reason = 'verdict_only', 'receipt_observation_unbound_or_veto'
        _insert_evidence(cur, mailbox, contract=contract, ref=str(row['id']), at=max(row['occurred_at'], row['decided_at']),
                         actor=row['actor'], verdict=verdict, support=support, reason=reason,
                         observation=obs, decision=row['id'])


def bind_sent(cur, mailbox, receipt, raw):
    """Accept a qualified server submission envelope and its exact read-only Sent copy.

    The collector must verify the binding to bytes at the alias; a MIME header,
    Date, claimed sender or presence in Sent is never an envelope. Currently
    production has no qualified submission namespace.
    """
    config = scope(cur, mailbox, lock=True)
    alias = tuple(receipt.get('alias') or ())
    at, ref = receipt.get('at'), receipt.get('id')
    key = digest(['submission', receipt.get('namespace'), ref, list(alias)])
    def reject(reason):
        audit(cur, mailbox, reason, key)
        return reason
    if not config:
        return 'not_in_scope'
    if not (ref and config['submission_namespace'] and receipt.get('namespace') == config['submission_namespace']
            and receipt.get('actor') == mailbox and receipt.get('mailbox') == mailbox
            and receipt.get('manual') is True and aware(at) and config['cutoff'] <= at
            and len(alias) == 3 and alias[0].lower() in {'sent','sent items'}
            and _alias(cur, mailbox, alias) is not None and receipt.get('copy_digest') == digest(raw.hex())):
        return reject('sent_provenance_unverified')
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(msg.get('Subject') or '').strip().lower()
    parent = mid_digest(_one_header(msg, 'In-Reply-To'))
    if (any(part.defects for part in msg.walk()) or not parent
            or subject.startswith(('fwd:', 'fw:', 'wg:', 'doorst:'))
            or any(part.get_content_type() in {'message/rfc822','message/delivery-status'} for part in msg.walk())
            or any(msg.get_all(name) for name in ('List-Id','List-Post','X-Autoreply','X-Autorespond','Resent-From','Resent-To'))
            or str(msg.get('Precedence') or '').lower() in {'bulk','junk','list'}
            or (msg.get_all('Auto-Submitted') and str(_one_header(msg,'Auto-Submitted')).lower() != 'no')):
        return reject('sent_not_manual_exact_reply')
    def addresses(name):
        header = _one_header(msg, name)
        return {address_digest(a) for _, a in features._addr_list(header)} if header else set()
    if addresses('From') != {address_digest(mailbox)} or None in addresses('To'):
        return reject('sent_identity_unbound')
    # Include partial/held-back parent candidates when deciding ambiguity; never pick newest Message-ID.
    cur.execute('''SELECT o.* FROM profile_delivery d JOIN LATERAL
                     (SELECT * FROM profile_observation s WHERE s.mailbox=d.mailbox AND s.observation_id=d.observation_id
                      ORDER BY snapshot_id DESC LIMIT 1) o ON true
                   WHERE d.mailbox=%s AND o.mid_digest=%s AND COALESCE(d.delivered_at,d.first_seen) < %s
                   LIMIT 2''', (mailbox, parent, at))
    parents = cur.fetchall()
    if len(parents) != 1:
        return reject('sent_parent_unbound_or_ambiguous')
    obs = parents[0]
    if (obs['quality'] != 'vergelijkbaar' or obs['veto'] or obs['recorded_at'] > at
            or _conflict_or_passive(cur, mailbox, obs['observation_id'])):
        return reject('sent_parent_ineligible')
    if obs['recipient_digest'] not in addresses('To'):
        return reject('sent_recipient_unbound')
    _insert_evidence(cur, mailbox, contract='sent_reply', ref=digest([config['submission_namespace'], ref]), at=at,
                     actor=address_digest(mailbox), observation=obs, verdict='valid', support='sent_reply', reason='verified_submission')
    return 'sent_reply'


def compare(current, candidates):
    if current['quality'] != 'vergelijkbaar':
        return Result('veto', current['reason'])
    if current['veto']:
        return Result('veto', current['veto'])
    before = current['comparison']
    if not _comparison_valid(before):
        return Result('veto', 'comparison_incomplete')
    exact, positives, stopped = [], [], []
    for row in candidates:
        ref = row['comparison']
        if not _comparison_valid(ref):
            return Result('veto','reference_comparison_invalid',(row['evidence_id'],))
        same_fields = row['comparison_digest'] == current['comparison_digest'] and all(
            k in ref and ref[k] == v for k, v in before.items() if k != 'model') and ref.keys() == before.keys()
        exact_model = ref.get('model') == before['model']
        if same_fields and (exact_model or (row['verdict'] == 'spam' and before['model'] == 'safe')):
            (stopped if row['stopped'] else exact).append(row)
        if row['verdict'] == 'valid' and not row['stopped']:
            positives.append(row)
    ids = lambda rows: tuple(sorted({r['evidence_id'] for r in rows}))
    if stopped:
        return Result('veto', 'evidence_or_shape_ended', ids(stopped))
    # Opposing judgements on the same comparison key veto in both model directions.
    opposite = [r for r in candidates if r['comparison_digest'] == current['comparison_digest']
                and {k:v for k,v in r['comparison'].items() if k!='model'} == {k:v for k,v in before.items() if k!='model'}]
    if {r['verdict'] for r in opposite} == {'valid','spam'}:
        return Result('veto', 'conflicting_evidence', ids(opposite))
    if explicit := [r for r in exact if r['verdict'] == 'spam' and r['support'] == 'explicit']:
        return Result('would_flag_spam','explicit_spam',ids(explicit),hypothetical_action='flag_only')
    if exact:
        if current['isolated'] and (valid := [r for r in exact if r['verdict'] == 'valid' and r['support'] == 'explicit']):
            return Result('would_omit_isolated_shape','explicit_valid',ids(valid),hypothetical_action='none')
        return Result('no_match','positive_reference_no_effect',ids(exact))
    if positives:
        # Model/risk context is not a measured shape change. Do not call a
        # model-only shift a delta, nor compare past an otherwise matching form.
        form = {'shape','coarse','reply','auth','attachment','payment','asks','links'}
        deltas = [{k for k in form if r['comparison'][k] != before[k]} for r in positives]
        changed = tuple(sorted(set.union(*deltas))) if all(deltas) else ()
        if changed:
            return Result('different_from_confirmed','observed_shape_delta',ids(positives),changed)
    return Result('no_match','no_eligible_reference')


def _comparison_valid(value):
    strings = {'shape', 'coarse', 'reply', 'model', 'model_reason_class'}
    flags = {'attachment', 'payment'}
    vectors = {'auth', 'asks', 'links', 'risk'}
    return (type(value) is dict and value.keys() == strings | flags | vectors
            and all(type(value[k]) is str for k in strings)
            and bool(value['shape']) and bool(value['coarse'])
            and len(value['model_reason_class']) == 64
            and value['model'] in {'safe','review','suspicious','phishing'}
            and all(type(value[k]) is bool for k in flags)
            and all(type(value[k]) is list and all(type(v) is str for v in value[k]) for k in vectors)
            and len(value['auth']) == 3 and value['auth'][2] == 'pass')


def record_shadow(cur, mailbox, ident, sid, delivered_at: datetime | None):
    current = latest(cur, mailbox, ident)
    result = Result('veto', current['reason'] if current['quality'] != 'vergelijkbaar' else 'delivery_time_unproven')
    if delivered_at and current['quality'] == 'vergelijkbaar':
        cur.execute("SELECT to_regclass('profile_manual_correction') IS NOT NULL AS installed")
        correction = '''AND NOT EXISTS (SELECT FROM profile_manual_correction x JOIN profile_action_outbox a
                       ON (a.mailbox,a.action_id)=(x.mailbox,x.original_action_id)
                      WHERE e.source_contract='review_v4' AND e.verdict='spam'
                        AND (a.mailbox,a.decision_id)=(e.mailbox,e.decision_id) AND x.recorded_at<=%(at)s)''' if cur.fetchone()['installed'] else ''
        cur.execute('''SELECT e.evidence_id,e.verdict,e.support,o.comparison,o.comparison_digest,
                        EXISTS (SELECT FROM profile_evidence_stop s LEFT JOIN profile_evidence stopped
                                  ON stopped.mailbox=s.mailbox AND stopped.evidence_id=s.evidence_id
                                LEFT JOIN profile_observation so ON so.snapshot_id=stopped.snapshot_id
                                 WHERE s.mailbox=e.mailbox AND s.effective_at<=%(at)s AND s.recorded_at<%(at)s
                                   AND (s.evidence_id=e.evidence_id OR (
                                     COALESCE(s.sender_digest,so.sender_digest)=o.sender_digest
                                     AND COALESCE(s.comparison_version,so.comparison_version)=o.comparison_version
                                     AND COALESCE(s.comparison_digest,so.comparison_digest)=o.comparison_digest))) AS stopped
                        FROM profile_evidence e JOIN profile_observation o ON o.snapshot_id=e.snapshot_id
                        JOIN profile_delivery d ON d.mailbox=o.mailbox AND d.observation_id=o.observation_id
                        WHERE e.mailbox=%(box)s AND e.observation_id<>%(id)s
                          AND d.delivered_at<%(at)s AND e.source_at<%(at)s AND e.available_at<%(at)s
                          AND o.recorded_at<=e.source_at AND o.quality='vergelijkbaar' AND o.veto IS NULL
                          AND o.comparison_version=%(version)s AND o.sender_digest=%(sender)s AND o.subject_class=%(subject)s
                          AND e.support IN ('explicit','sent_reply')
                          AND NOT EXISTS (SELECT FROM profile_reconciliation r WHERE r.mailbox=e.mailbox
                             AND r.observation_id=e.observation_id AND r.reason='source_identity_conflict')
                        ''' + correction,
                    dict(at=delivered_at, box=mailbox, id=ident, version=MATCH_VERSION,
                         sender=current['sender_digest'], subject=current['subject_class']))
        result = compare(current, cur.fetchall())
    cur.execute('''INSERT INTO profile_match_shadow(snapshot_id,mailbox,observation_id,result,evidence_ids,reason,
                          changed_fields,ordinary_action,hypothetical_action) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT DO NOTHING''', (sid,mailbox,ident,result.result,list(result.evidence_ids),result.reason,
                                               list(result.changed_fields),current['ordinary_action'],result.hypothetical_action))
    return result
