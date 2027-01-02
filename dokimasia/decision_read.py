"""Read-only portal projections. Never read raw alert text or dossier files."""
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo

import psycopg2
from psycopg2.errors import InsufficientPrivilege, UndefinedTable
from psycopg2.extras import RealDictCursor

from . import decisions, instance as _instance, tier3_cards
from .decision_access import Permission

LOCAL_TIME = ZoneInfo('Europe/Amsterdam')
ACTIVE_RESEARCH = frozenset({'queued', 'investigating', 'finishing'})


def _active_tz():
    if _instance.has_explicit_instance():
        return _instance.current_instance().tzinfo
    return LOCAL_TIME


def _active_tz_name() -> str:
    if _instance.has_explicit_instance():
        return _instance.current_instance().instance.timezone
    return getattr(LOCAL_TIME, 'key', 'Europe/Amsterdam')


# A display timeout, not a cancellation or a write to the worker state.
_RESEARCH_PROGRESS = '''
    SELECT d.id, d.mailbox, state.age_seconds, state.archived,
           CASE WHEN e.published THEN 'published'
                WHEN e.status IS NULL THEN 'missing'
                WHEN e.status NOT IN ('queued', 'investigating', 'investigated') THEN 'failed'
                WHEN state.archived OR CURRENT_TIMESTAMP >= GREATEST(d.answered_at,
                     CASE WHEN e.status = 'investigated' THEN to_timestamp(e.investigated_at) END)
                     + interval '48 hours'
                     THEN CASE WHEN e.status = 'investigated' THEN 'publication_stalled' ELSE 'stalled' END
                WHEN e.status = 'investigated' THEN 'finishing'
                ELSE e.status END AS progress
    FROM decision d
    LEFT JOIN card_action a ON a.mailbox=d.mailbox AND a.nonce=d.effect_ref
                           AND a.action='investigate'
    LEFT JOIN mail m ON m.mailbox=d.mailbox AND m.message_id=a.mid AND m.from_addr=a.addr
                    AND d.source_id=m.uidvalidity::text || ':' || m.uid::text
    LEFT JOIN LATERAL (
        SELECT e.status, e.investigated_at,
               EXISTS (SELECT 1 FROM research_ready r WHERE r.mailbox=e.mailbox
                        AND r.escalation_id=e.id) AS published
        FROM escalations e WHERE e.mailbox=d.mailbox AND e.message_id=a.mid AND e.from_addr=a.addr
        ORDER BY published DESC, e.created_at DESC, e.id DESC LIMIT 1
    ) e ON true
    CROSS JOIN LATERAL (
        SELECT EXTRACT(EPOCH FROM CURRENT_TIMESTAMP - d.answered_at) AS age_seconds,
               CURRENT_TIMESTAMP >= d.answered_at + interval '336 hours' AS archived
    ) state
    WHERE d.kind='mail' AND d.status='answered' AND d.choice='investigate'
'''


def _calendar(now):
    tz = _active_tz()
    today = now.astimezone(tz).date()
    monday = today - timedelta(days=today.weekday())
    return today, datetime.combine(monday, time.min, tz)


def inbox(conn, labels, *, now=None, actor=None):
    """Read every section and aggregate in one transaction, with ACL-filtered labels."""
    scope = _instance.scope_addresses(labels)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        # Report and decision are published atomically; both sections must
        # observe the same snapshot even when a publisher commits mid-request.
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        if now is None:
            cur.execute('SELECT CURRENT_TIMESTAMP AS now')
            now = cur.fetchone()['now']
        cur.execute("SELECT to_regclass('decision_open_queue') AS queue")
        if cur.fetchone()['queue']:
            cur.execute('''SELECT id, mailbox, kind, published_at, deadline
                           FROM decision_open_queue WHERE mailbox=ANY(%s) AND published_at <= %s
                           ORDER BY published_at, id''', (scope, now))
        else:  # Before the lifecycle migration.
            cur.execute('''SELECT id, mailbox, kind, published_at, deadline
                           FROM decision d WHERE mailbox=ANY(%s) AND status='open'
                             AND to_jsonb(d)->>'advice_for' IS NULL
                             AND published_at <= %s
                             AND deadline > %s
                           ORDER BY published_at, id''', (scope, now, now))
        pending = cur.fetchall()
        _subjects(cur, scope, pending)
        from . import portal_read
        mc_states = portal_read.mailclient_states(cur, scope, [r['id'] for r in pending])
        for row in pending:
            if row['id'] in mc_states:
                row['mailclient_state'] = mc_states[row['id']]
        cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
        if cur.fetchone()['installed']:
            cur.execute('''SELECT d.id, s.local_complete, s.canonical, s.binding_incomplete,
                               array(SELECT a.state FROM decision_review_advice a WHERE a.id=d.id AND a.mailbox=d.mailbox LIMIT 2) AS states,
                               EXISTS (SELECT FROM research_ready r WHERE d.kind='research' AND r.mailbox=d.mailbox
                                     AND r.escalation_id::text=d.source_id AND r.version=d.source_version
                                     AND NOT EXISTS (SELECT FROM research_ready n WHERE n.mailbox=r.mailbox
                                               AND n.escalation_id=r.escalation_id AND n.version>r.version)) AS has_report
                           FROM decision d LEFT JOIN decision_review_source s ON s.id=d.id AND s.mailbox=d.mailbox
                           WHERE d.mailbox=ANY(%s) AND d.id=ANY(%s)''', (scope, [r['id'] for r in pending]))
            progress = {r['id']: r for r in cur.fetchall()}
            waiting = []
            ready = []
            for d in pending:
                r = progress[d['id']]
                if r['canonical']:
                    continue
                states = r['states']
                good = d['source_current'] and (r['has_report'] and not r['binding_incomplete'] if d['kind']=='research' else len(states) <= 1
                        and states not in (['queued'], ['withdrawn']) and (states == ['published'] or r['local_complete']))
                if d.get('profile_source_key'):
                    good = d['source_current']
                if good:
                    ready.append(d)
                else:
                    d['progress'] = 'queued' if states == ['queued'] and d['source_current'] else 'missing'
                    d['age_seconds'] = (now - d['published_at']).total_seconds()
                    waiting.append(d)
            pending = ready
        else:
            # Compatibility before 011: keep the existing queue readable.
            # review_context deliberately cannot offer or spend any choice.
            waiting = []
        cur.execute('''SELECT id, mailbox, kind, answered_at FROM decision
                       WHERE mailbox=ANY(%s) AND status='answered' AND answered_at <= CURRENT_TIMESTAMP
                       ORDER BY answered_at DESC, id DESC LIMIT 25''', (scope,))
        recent = cur.fetchall()
        cur.execute(_RESEARCH_PROGRESS + '''AND d.mailbox=ANY(%s) AND NOT state.archived
                   AND d.answered_at <= CURRENT_TIMESTAMP
                   AND e.published IS NOT TRUE ORDER BY d.answered_at DESC, d.id DESC''', (scope,))
        running = [*waiting, *cur.fetchall()]
        _subjects(cur, scope, recent + running)

        today, week_start = _calendar(now)
        cur.execute('''SELECT count(*) AS total FROM decision WHERE mailbox=ANY(%s)
                       AND status='answered' AND answered_at BETWEEN %s AND CURRENT_TIMESTAMP''',
                    (scope, week_start))
        week = cur.fetchone()['total']
        cur.execute('''SELECT mailbox,
                           max(published_at) FILTER (WHERE to_jsonb(d)->>'advice_for' IS NULL
                               AND published_at <= CURRENT_TIMESTAMP) AS question,
                           max(answered_at) FILTER (WHERE status='answered'
                               AND answered_at <= CURRENT_TIMESTAMP) AS answer
                       FROM decision d WHERE mailbox=ANY(%s) GROUP BY mailbox''', (scope,))
        activity = {row['mailbox']: row for row in cur.fetchall()}
        days, flags = _flag_stats(cur, scope, today)
        for mailbox in scope:
            row = activity.setdefault(mailbox, {})
            row['warning'] = (flags or {}).get(mailbox)
        agent_harness = portal_read.overview_agent_summary(cur, scope, actor=actor)
        return pending, recent, running, dict(
            now=now, week=week, days=days, activity=activity, agent_harness=agent_harness,
        )


def next_open_decision(conn, labels, *, exclude_id: int | None = None, now=None) -> tuple[int | None, int]:
    """Return (next_open_id, remaining_count) within ACL-scoped labels, matching inbox() visibility."""
    scope = _instance.scope_addresses(labels)
    if not scope:
        return None, 0
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        if now is None:
            cur.execute('SELECT CURRENT_TIMESTAMP AS now')
            now = cur.fetchone()['now']
        cur.execute("SELECT to_regclass('decision_open_queue') AS queue")
        if cur.fetchone()['queue']:
            cur.execute('''SELECT id, mailbox, kind, published_at, deadline
                           FROM decision_open_queue WHERE mailbox=ANY(%s) AND published_at <= %s
                           ORDER BY published_at, id''', (scope, now))
        else:
            cur.execute('''SELECT id, mailbox, kind, published_at, deadline
                           FROM decision d WHERE mailbox=ANY(%s) AND status='open'
                             AND to_jsonb(d)->>'advice_for' IS NULL
                             AND published_at <= %s
                             AND deadline > %s
                           ORDER BY published_at, id''', (scope, now, now))
        pending = [r for r in cur.fetchall() if exclude_id is None or int(r['id']) != int(exclude_id)]
        if not pending:
            return None, 0
        _subjects(cur, scope, pending)
        cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
        if cur.fetchone()['installed']:
            cur.execute('''SELECT d.id, s.local_complete, s.canonical, s.binding_incomplete,
                               array(SELECT a.state FROM decision_review_advice a WHERE a.id=d.id AND a.mailbox=d.mailbox LIMIT 2) AS states,
                               EXISTS (SELECT FROM research_ready r WHERE d.kind='research' AND r.mailbox=d.mailbox
                                     AND r.escalation_id::text=d.source_id AND r.version=d.source_version
                                     AND NOT EXISTS (SELECT FROM research_ready n WHERE n.mailbox=r.mailbox
                                               AND n.escalation_id=r.escalation_id AND n.version>r.version)) AS has_report
                           FROM decision d LEFT JOIN decision_review_source s ON s.id=d.id AND s.mailbox=d.mailbox
                           WHERE d.mailbox=ANY(%s) AND d.id=ANY(%s)''', (scope, [r['id'] for r in pending]))
            progress = {r['id']: r for r in cur.fetchall()}
            ready = []
            for d in pending:
                r = progress.get(d['id'])
                if not r or r['canonical']:
                    continue
                states = r['states']
                good = d['source_current'] and (
                    r['has_report'] and not r['binding_incomplete']
                    if d['kind'] == 'research'
                    else len(states) <= 1
                    and states not in (['queued'], ['withdrawn'])
                    and (states == ['published'] or r['local_complete'])
                )
                if d.get('profile_source_key'):
                    good = d['source_current']
                if good:
                    ready.append(d)
            pending = ready
        if not pending:
            return None, 0
        return int(pending[0]['id']), len(pending)



def _subjects(cur, scope, rows):
    """Batch the same identity/digest checks as detail, without dossier/evidence fields."""
    if not rows:
        return
    cur.execute('''SELECT d.id, d.mailbox, d.kind, d.source_id, d.source_digest,d.status AS decision_status,
                          to_jsonb(d)->>'profile_source_key' AS profile_source_key,
                          m.subject AS mail_subject, m.from_addr AS mail_sender,
                          m.message_id AS mail_mid, m.status AS mail_status,
                          e.id AS case_id, e.mailbox AS case_mailbox, e.subject AS case_subject,
                          e.from_addr, e.message_id, e.campaign, e.status, e.tier3_verdict,
                          EXISTS (SELECT FROM meta WHERE k='human_feedback:' || e.mailbox || ':' || e.id) AS typed,
                          EXISTS (SELECT FROM card_action a WHERE a.mailbox=m.mailbox AND a.addr=m.from_addr
                                  AND (a.mid=m.message_id OR coalesce(a.mid,'')='') AND a.used_at IS NOT NULL
                                  AND a.action IN ('trust','hold','junk','investigate','dismiss')
                                  AND NOT EXISTS (SELECT FROM decision h WHERE h.effect_ref=a.nonce)) AS old_claim,
                          (r.escalation_id IS NOT NULL) AS has_report
                   FROM decision d
                   LEFT JOIN mail m ON m.mailbox=d.mailbox
                       AND m.uidvalidity=CASE WHEN d.kind='mail' THEN split_part(d.source_id, ':', 1)::bigint END
                       AND m.uid=CASE WHEN d.kind='mail' THEN split_part(d.source_id, ':', 2)::bigint END
                   LEFT JOIN escalations e ON e.mailbox=d.mailbox
                       AND e.id=CASE WHEN d.kind='research' THEN d.source_id::bigint END
                   LEFT JOIN research_ready r ON r.mailbox=e.mailbox AND r.escalation_id=e.id
                       AND r.version=d.source_version
                   WHERE d.mailbox=ANY(%s) AND d.id=ANY(%s)''',
                (scope, sorted({row['id'] for row in rows})))
    subjects = {}
    current = {}
    keys = {}
    reasons = {}
    for row in cur.fetchall():
        if row['kind'] == 'mail':
            source = dict(status=row['mail_status'], from_addr=row['mail_sender'], message_id=row['mail_mid'])
            hint = dict(row, status=row['decision_status'])
            if row['profile_source_key']:
                keys[row['id']] = row['profile_source_key']
                reasons[row['id']] = (decisions.profile_portal(cur, hint) or {}).get('reason')
                subjects[row['id']] = row['mail_subject'] or ''
            if row['mail_status'] is not None and decisions.mail_digest(cur, hint, source) == row['source_digest']:
                subjects[row['id']] = row['mail_subject'] or ''
                current[row['id']] = not row['old_claim']
        elif row['has_report']:
            case = int(row['source_id'])
            source = dict(row, id=row['case_id'], mailbox=row['case_mailbox'])
            if (tier3_cards._identity(source, row['mailbox'], case)
                    and decisions._research_digest(source) == row['source_digest']):
                subjects[row['id']] = row['case_subject'] or ''
                current[row['id']] = row['tier3_verdict'] is None and not row['typed']
    for row in rows:
        row['subject'] = subjects.get(row['id'])
        row['source_current'] = current.get(row['id'], False)
        if row['id'] in keys:
            row['profile_source_key'] = keys[row['id']]
            row['profile_reason'] = reasons[row['id']]


def _flag_stats(cur, scope, today):
    tz = _active_tz()
    tz_name = _active_tz_name()
    first_day = today - timedelta(days=13)
    start = datetime.combine(first_day, time.min, tz).timestamp()
    cur.execute("SELECT to_regclass('flag_dashboard') AS installed")
    if not cur.fetchone()['installed']:
        return None, None
    # An optional projection may exist but be unavailable to an older role.
    # Isolate only those expected failures; don't hide a broken core query.
    cur.execute('SAVEPOINT flag_stats')
    try:
        cur.execute('''SELECT mailbox, min(first_seen) AS earliest,
                              to_timestamp(max(first_seen)) AS warning
                       FROM flag_dashboard WHERE mailbox=ANY(%s)
                       AND first_seen <= EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) GROUP BY mailbox''', (scope,))
        coverage = {row['mailbox']: row for row in cur.fetchall()}
        cur.execute('''SELECT (to_timestamp(first_seen) AT TIME ZONE %s)::date AS day,
                              count(DISTINCT (mailbox,uidvalidity,uid)) AS total
                       FROM flag_dashboard WHERE mailbox=ANY(%s) AND first_seen BETWEEN %s
                           AND EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) GROUP BY day''', (tz_name, scope, start))
        totals = {row['day']: row['total'] for row in cur.fetchall()}
    except (UndefinedTable, InsufficientPrivilege):
        cur.execute('ROLLBACK TO SAVEPOINT flag_stats')
        return None, None
    finally:
        cur.execute('RELEASE SAVEPOINT flag_stats')
    # There is no coverage watermark. Do not extrapolate zero days to before
    # recorded observations; even later values describe only the projection.
    first_observed = min((datetime.fromtimestamp(r['earliest'], tz).date()
                          for r in coverage.values()), default=today)
    return [(day, totals.get(day, 0 if day >= first_observed else None))
            for day in (first_day + timedelta(days=i) for i in range(14))], {
                box: row['warning'] for box, row in coverage.items()}


def investigations(conn, labels, *, rule='', lowered=False, offset=0):
    scope = _instance.scope_addresses(labels)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        cur.execute("SELECT to_regclass('flag_dashboard') AS installed")
        if not cur.fetchone()['installed']:
            return None, []
        cur.execute('''SELECT DISTINCT rule FROM flag_dashboard WHERE mailbox=ANY(%s)
                       AND first_seen <= EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)
                       AND rule IS NOT NULL ORDER BY rule''', (scope,))
        rules = [r['rule'] for r in cur.fetchall()]
        cur.execute('''SELECT *, EXTRACT(EPOCH FROM CURRENT_TIMESTAMP) - first_seen AS age
                       FROM flag_dashboard WHERE mailbox=ANY(%s) AND (%s OR choice='flag_unneeded')
                       AND first_seen <= EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)
                       AND (%s='' OR rule=%s)
                       ORDER BY first_seen DESC, mailbox, uidvalidity DESC, uid DESC LIMIT 101 OFFSET %s''',
                    (scope, not lowered, rule, rule, offset))
        return cur.fetchall(), rules


def detail(conn, acl, principal, ident):
    scope = _instance.scope_addresses(acl.mailboxes(principal, Permission.READ_DECISIONS))
    if not scope:
        return None
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        cur.execute('''SELECT *, deadline <= CURRENT_TIMESTAMP AS expired FROM decision
                       WHERE mailbox=ANY(%s) AND id=%s''', (scope, ident))
        d = cur.fetchone()
        if not d:
            return None
        if d.get('advice_for') is not None:
            cur.execute('SELECT id FROM decision WHERE id=%s AND mailbox=%s', (d['advice_for'], d['mailbox']))
            return dict(canonical=d['advice_for']) if cur.fetchone() else None
        mailbox = d['mailbox']
        d.update(source_current=False, report=None, subject=None, sender=None, effect=None,
                 research_progress=None)
        if d['kind'] == 'mail':
            validity, uid = map(int, d['source_id'].split(':'))
            cur.execute('''SELECT from_addr, message_id, status, subject FROM mail
                           WHERE mailbox=%s AND uidvalidity=%s AND uid=%s''', (mailbox, validity, uid))
            row = cur.fetchone()
            if profile := decisions.profile_portal(cur, d):
                d['profile_source'] = profile
                if row:
                    d['subject'] = row['subject']
            if row and decisions.mail_digest(cur, d, row) == d['source_digest']:
                d.update(subject=row['subject'], sender=row['from_addr'],
                         source_current=(d['status'] == 'answered' or not decisions._mail_history(cur, mailbox, row)))
                decisions.review_context(cur, d, row)
                cur.execute('''SELECT evidence, model_verdict, category, model_reasons
                               FROM decision_mail_explanation WHERE id=%s AND mailbox=%s''', (ident, mailbox))
                d.update(cur.fetchone() or {})
                cur.execute("SELECT to_regclass('relation_scope_v2') IS NOT NULL AS installed")
                if cur.fetchone()['installed']:
                    cur.execute("SELECT 1 FROM relation_scope_v2 WHERE mailbox=%s AND collect", (mailbox,))
                    if cur.fetchone():
                        from . import relation_live, relation_projection
                        cur.execute('SAVEPOINT relation_context_v2')
                        try:
                            cur.execute('SELECT CURRENT_TIMESTAMP AS now')
                            now = cur.fetchone()['now']
                            read = relation_projection.current(cur, mailbox, row['from_addr'], now)
                            if read and (twin := relation_live.case(cur, mailbox, validity, uid, d['source_digest'], now)):
                                read['twin'] = twin
                            d['relation_context_v2'] = read
                        except psycopg2.Error:
                            cur.execute('ROLLBACK TO SAVEPOINT relation_context_v2')
                            d['relation_context_v2'] = {k:relation_projection.claim('inbox',reason='opslag_niet_beschikbaar')
                                                        for k in relation_projection.NAMES}
                        finally:
                            cur.execute('RELEASE SAVEPOINT relation_context_v2')
                cur.execute("SELECT to_regclass('flag_dashboard') AS installed")
                if cur.fetchone()['installed']:
                    cur.execute('SELECT summary, initial_reasons, verdict FROM flag_dashboard WHERE mailbox=%s AND decision_id=%s',
                                (mailbox, ident))
                    d['flag_investigation'] = cur.fetchone()
                from . import diagnostics, portal_read
                d['analysis'] = diagnostics.history(cur, mailbox, validity, uid)
                d['investigator'] = portal_read.investigator_run_for_mail(cur, mailbox, validity, uid)
                cur.execute(
                    """SELECT 1 FROM card_action
                       WHERE mailbox=%s AND action='deep_investigate' AND uidvalidity=%s AND uid=%s
                         AND (applied_at IS NULL OR result='investigate_queued')
                       LIMIT 1""",
                    (mailbox, validity, uid),
                )
                d['deep_investigate_pending'] = bool(cur.fetchone())

        else:
            case = int(d['source_id'])
            row = tier3_cards._case(cur, mailbox, case, lock=False)
            if row and tier3_cards._identity(row, mailbox, case) and decisions._research_digest(row) == d['source_digest']:
                cur.execute('''SELECT report FROM research_ready WHERE mailbox=%s
                               AND escalation_id=%s AND version=%s''', (mailbox, case, d['source_version']))
                report = cur.fetchone()
                d.update(subject=row['subject'], sender=row['from_addr'], report=report['report'] if report else None,
                         source_current=bool(report and (d['status'] == 'answered' or (
                             row['tier3_verdict'] is None
                             and decisions.research_version(cur, mailbox, case) == d['source_version']
                             and not tier3_cards._meta(cur, f'human_feedback:{mailbox}:{case}')))))
                decisions.review_context(cur, d, row)
        if d['kind'] == 'mail' and d['status'] == 'answered' and d['choice'] == 'investigate':
            cur.execute(_RESEARCH_PROGRESS + 'AND d.mailbox=%s AND d.id=%s', (mailbox, ident))
            d['research_progress'] = cur.fetchone()
        if d['effect_ref']:
            cur.execute('''SELECT a.action, a.result, a.applied_at, a.skip_reason, a.attempts, n.until_at
                           FROM card_action a LEFT JOIN ledger_novelty_ok n
                             ON a.result='dismissed' AND n.mailbox=a.mailbox AND n.addr=a.addr
                           WHERE a.mailbox=%s AND a.nonce=%s''', (mailbox, d['effect_ref']))
            d['effect'] = cur.fetchone()
        if d['status'] == 'open' and d['kind'] == 'mail':
            from . import portal_read
            mc = portal_read.mailclient_states(cur, [mailbox], [ident]).get(ident)
            if mc:
                d['mailclient_state'] = mc
        if d['status'] == 'answered':
            cur.execute("SELECT to_regclass('decision_review_result') IS NOT NULL AS installed")
            if cur.fetchone()['installed']:
                cur.execute('''SELECT answer_contract,label,effect_text,outcome FROM decision_review_result
                               WHERE mailbox=%s AND decision_id=%s AND effect_ref=%s AND choice=%s''',
                            (mailbox, ident, d['effect_ref'], d['choice']))
                d['review_receipt'] = cur.fetchone()
                if ((d['review_receipt'] or {}).get('answer_contract') == 'review_v4'
                        and 'manual_actions' not in d and decisions.manual_installed(cur)):
                    # The immutable receipt must remain visible even if the
                    # original ledger/source is no longer available for a preview.
                    d['answer_contract'] = 'review_v4'
                    decisions.manual_receipts(cur, d)
        return d
