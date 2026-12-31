"""Mailbox-scoped historical projections and an allowlisted English issue report."""
from collections import defaultdict
import re
from urllib.parse import urlencode

import psycopg2
from psycopg2.extras import RealDictCursor

from . import analysis_schema as schema, attachment_channel, decision_history, instance, trace_schema


def _query(cur, sql, params):
    """Treat unavailable or busy telemetry as missing without aborting the caller's transaction."""
    cur.execute('SAVEPOINT analysis_read')
    try:
        cur.execute("SET LOCAL lock_timeout='100ms'")
        cur.execute("SET LOCAL statement_timeout='2s'")
        cur.execute(sql, params)
        return cur.fetchall()
    except psycopg2.Error:
        return None
    finally:
        # This is read-only. Rolling back also restores caller-specific timeouts.
        cur.execute('ROLLBACK TO SAVEPOINT analysis_read')
        cur.execute('RELEASE SAVEPOINT analysis_read')


def _days():
    return instance.current_instance().telemetry.retention_days


def _ms(value):
    return 'unavailable' if value is None else f'{value} ms'


def _markdown(runs, partial):
    reviews = [r for r in runs if r['kind'] == 'investigation']
    lines = ['## Dokimasia diagnostics', '', '- Diagnostic format: 2',
             '- Telemetry completeness: ' + ('partial' if partial else 'complete'),
             '- Recorded review starts: ' + str(sum(r.get('attempt') == 1 for r in reviews)),
             '- Recorded review retries: ' + str(sum((r.get('attempt') or 0) > 1 for r in reviews)),
             '- Times are relative to the first recorded run. Nested timings overlap.']
    if runs:
        elapsed = max(r['offset_ms'] + (r['duration_ms'] or 0) for r in runs)
        lines.append(f'- Recorded wall time including waits: {elapsed} ms')
    lines.extend(decision_history.report_summary(runs))
    failures = []
    for index, run in enumerate(runs, 1):
        lines.extend(['', f"### {index}. {run['kind'].replace('_', ' ').title()}",
                      f"- Trigger: {run['trigger']}", f"- Outcome: {run['outcome']}",
                      f"- Start: +{run['offset_ms']} ms", f"- Duration: {_ms(run['duration_ms'])}"])
        if run.get('version'):
            lines.append('- Software version: ' + run['version'])
        if run.get('attempt'):
            lines.append(f"- Attempt: {run['attempt']}")
        lines.extend(decision_history.report_detail(run))
        for fact in run.get('trace', ()):
            if fact['outcome'] == 'error':
                failures.append(f"- Run {index}, {fact['metrics']['name']}: {fact['metrics']['reason']}")
        if run['events']:
            lines.extend(['', '| Offset | Operation | Duration | Outcome | Measurements |',
                          '|---:|---|---:|---|---|'])
        for event in run['events']:
            details = []
            for key, value in sorted(event['metrics'].items()):
                if isinstance(value, list):
                    value = ', '.join(value)
                details.append(f'{key}={value}')
            stage, outcome = event['stage'], event['outcome']
            if stage == 'attachment' and 'exec_ms' not in event['metrics'] and outcome in (
                    'timeout', 'extractor_unavailable', 'invalid_output'):
                details.append('server timings unavailable')
            offset = '—' if event['offset_ms'] is None else f"+{event['offset_ms']} ms"
            lines.append(f"| {offset} | {stage} | {_ms(event['duration_ms'])} | "
                         f"{outcome} | {' · '.join(details)} |")
            reason = event['metrics'].get('ocr_fail_reason')
            for flag in ('qr_failed', 'links_failed'):
                if event['metrics'].get(flag):
                    failures.append(f'- Run {index}, {stage}: {flag}')
            if reason or outcome in _FAILURES:
                if (
                    not reason
                    and stage == 'attachment'
                    and outcome == 'unsupported'
                    and event['metrics'].get('mime_bucket') in attachment_channel.BENIGN_UNSUPPORTED_BUCKETS
                ):
                    continue
                failures.append(f'- Run {index}, {stage}: {reason or outcome}')
        if run['outcome'] in _FAILURES:
            failures.append(f"- Run {index}: {run['outcome']}")
    lines.extend(['', '### Errors and coverage gaps', ''])
    if partial:
        failures.append('- Some measurements are unavailable.')
    return '\n'.join(lines + (failures or ['None recorded.']))


_FAILURES = schema.OCR_FAILURES | schema.codes('''error failed expired uncertain invalid truncated incomplete partial
    unsupported invalid_output sandbox_failed sandbox_unavailable extractor_unavailable budget_exceeded
    limit attachment_count_limit image_count_limit network_error unavailable ocr_timeout malformed_json
    message_unavailable encrypted''')


def history(cur, mailbox, validity, uid):
    """Call only after the parent mail/decision has passed the existing ACL and identity checks."""
    days = _days()
    rows = _query(cur, '''SELECT ref, run_id, started_at, duration_ms, kind, trigger_code,
              outcome, version, partial, attempt FROM portal_analysis_runs
            WHERE mailbox=%s AND uidvalidity=%s AND uid=%s
              AND started_at >= now() - make_interval(days => %s)
            ORDER BY started_at DESC, run_id DESC LIMIT 65''', (mailbox, validity, uid, days))
    if not rows:
        return None
    partial = len(rows) > 64
    rows = rows[:64][::-1]
    ref = rows[0]['ref']
    epoch = rows[0]['started_at']
    by_run = {}
    for row in rows:
        kind = schema.code(row['kind'], schema.KINDS)
        incomplete = row['partial'] or row['outcome'] == 'running'
        if incomplete:
            partial = True
        by_run[row['run_id']] = dict(
            started=row['started_at'], trace=[], coverage='partial' if incomplete else 'recorded',
            kind=kind, trigger=schema.code(row['trigger_code'], schema.TRIGGERS),
            outcome=schema.code(row['outcome'], schema.OUTCOMES), version=schema.version(row['version']),
            attempt=row['attempt'], duration_ms=row['duration_ms'],
            offset_ms=round((row['started_at'] - epoch).total_seconds() * 1000), events=[])
    if rows[0]['kind'] != 'initial':
        partial = True
    events = _query(cur, '''SELECT run_id,seq,stage,outcome,duration_ms,offset_ms,metrics
             FROM portal_analysis_events WHERE mailbox=%s AND run_id=ANY(%s::uuid[])
             ORDER BY started_at DESC, run_id, seq LIMIT 1025''', (mailbox, list(by_run)))
    if events is None or len(events) > 1024:
        partial = True
        if events:
            by_run[events[1024]['run_id']]['coverage'] = 'partial'
    attachment_offsets = {}
    for row in (events or [])[:1024]:
        run = by_run[row['run_id']]
        if row['stage'] in trace_schema.STAGES:
            decision_history.append_trace(run, row)
            continue
        # Queue delay precedes the claim. It is not time spent processing the run.
        offset = run['offset_ms'] + row['offset_ms']
        if row['stage'] == 'queue_wait':
            offset = max(0, run['offset_ms'] - (row['duration_ms'] or 0))
        # Page measurements arrive together, without a shared worker clock.
        # Preserve their order under the attachment and omit invented timestamps.
        if row['stage'] == 'attachment':
            attachment_offsets[row['run_id']] = offset
        if row['stage'] == 'ocr_page':
            offset = attachment_offsets.get(row['run_id'], offset)
        run['events'].append(dict(stage=schema.code(row['stage'], schema.STAGES),
                                  outcome=schema.code(row['outcome'], schema.OUTCOMES),
                                  offset_ms=offset,
                                  duration_ms=row['duration_ms'], metrics=schema.metrics(row['metrics'])))
    runs = list(by_run.values())
    for run in runs:
        if run['coverage'] == 'recorded' and not run['trace']:
            unavailable = (not run['events'] or run['outcome'] in _FAILURES
                           or events is None or len(events) > 1024)
            run['coverage'] = 'partial' if unavailable else 'legacy'
        elif run['kind'] == 'initial' and not any(
                item['metrics'].get('name') == 'assessment' for item in run['trace']):
            run['coverage'] = 'partial'
        run['events'].sort(key=lambda e: e['offset_ms'])
        for event in run['events']:
            if event['stage'] == 'ocr_page':
                event['offset_ms'] = None
    decisions = _query(cur, '''SELECT seq, occurred_at, choice, result FROM portal_analysis_decisions
             WHERE mailbox=%s AND ref=%s AND occurred_at >= now() - make_interval(days => %s)
             ORDER BY occurred_at DESC,seq DESC LIMIT 65''', (mailbox, ref, days))
    if decisions is None or len(decisions) > 64:
        partial = True
    humans = {}
    for row in (decisions or [])[:64][::-1]:
        ms = round((row['occurred_at'] - epoch).total_seconds() * 1000)
        outcome = schema.code(row['result'], schema.OUTCOMES)
        runs.append(dict(started=row['occurred_at'], kind='human', trigger='human', outcome=outcome, duration_ms=None,
                         offset_ms=ms, events=[dict(stage='decision', outcome=outcome,
                         duration_ms=None, offset_ms=ms, metrics=schema.metrics({'choice': row['choice']}))]))
        humans[row['seq']] = runs[-1]
    # Keep database precision until numbering. A decision and the worker
    # consuming it often share the same rounded millisecond.
    runs.sort(key=lambda r: (r['started'], {'initial': 0, 'human': 1}.get(r['kind'], 2)))
    # A requested review can be the first instrumented run of an older
    # delivery. Its initiating human decision precedes the worker's start.
    shift = -runs[0]['offset_ms']
    for index, run in enumerate(runs, 1):
        del run['started']
        run['number'] = index
        if shift:
            run['offset_ms'] += shift
            for event in run['events']:
                if event['offset_ms'] is not None:
                    event['offset_ms'] += shift
    decision_history.revisions(runs)
    if any(r['kind'] in ('investigation', 'card_intent', 'outbox', 'recovery', 'profile_action', 'action') for r in runs):
        links = _query(cur, '''SELECT run_id,job_id,decision_seq FROM portal_analysis_links
                 WHERE mailbox=%s AND ref=%s AND run_id=ANY(%s::uuid[])''', (mailbox, ref, list(by_run)))
        decision_history.correlate(by_run, humans, links or [])
        partial |= links is None
    partial |= any(r['coverage'] != 'recorded' for r in by_run.values())
    return dict(ref=f'M-{ref}', runs=runs, partial=partial, summary=decision_history.summarize(runs),
                report=_markdown(runs, partial))


def lookup(conn, labels, reference):
    """Caller checks operator status. Reapply the selected mailbox scope to both identifier forms."""
    match = re.fullmatch(r'(M-|#)?([1-9][0-9]{0,18})', reference.strip(), re.ASCII | re.I)
    if not match or not labels or (number := int(match[2])) > 2**63 - 1:
        return None
    scope = instance.scope_addresses(labels)
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY')
        if (match[1] or '').upper() == 'M-':
            q = '''SELECT mailbox, uidvalidity, uid FROM portal_analysis_runs
                   WHERE mailbox=ANY(%s) AND ref=%s LIMIT 1'''
        else:
            q = '''SELECT r.mailbox, r.uidvalidity, r.uid FROM decision d
                   JOIN portal_analysis_runs r ON r.mailbox=d.mailbox
                   AND d.source_id=r.uidvalidity::text||':'||r.uid::text
                   WHERE d.mailbox=ANY(%s) AND d.id=%s AND d.kind='mail' LIMIT 1'''
        rows = _query(cur, q, (scope, number))
        if not rows:
            return None
        box, uv, uid = (rows[0][key] for key in ('mailbox', 'uidvalidity', 'uid'))
        result = history(cur, box, uv, uid)
        if result and _query(cur, '''SELECT 1 FROM portal_mail_stream
                WHERE mailbox=%s AND uidvalidity=%s AND uid=%s''', (box, uv, uid)):
            result['url'] = '/?' + urlencode(dict(weergave='mail', mailbox=instance.label_for_mailbox(box),
                                                   uv=uv, uid=uid))
        return result


def _auth_warnings(cur, scope):
    """Count deliveries, not attempts. Only messages with an edge header are eligible."""
    rows = _query(cur, """WITH deliveries AS (
            SELECT DISTINCT ON (r.mailbox,r.ref) r.mailbox, r.ref, e.metrics->>'auth_stamp' AS stamp
            FROM portal_analysis_runs r
            JOIN portal_analysis_events e ON e.mailbox=r.mailbox AND e.run_id=r.run_id
            WHERE r.mailbox=ANY(%s) AND r.kind='initial' AND r.trigger_code IN ('live','retry')
              AND r.started_at>=now()-make_interval(days=>%s)
              AND r.outcome IN ('safe','review','suspicious','phishing')
              AND e.stage='llm' AND e.metrics->>'auth_requirement' IN ('either','both')
              AND e.metrics->>'auth_stamp' IN ('matched','unmatched')
            ORDER BY r.mailbox,r.ref,r.started_at DESC,r.run_id DESC)
        SELECT mailbox,count(*) AS total,count(*) FILTER (WHERE stamp='unmatched') AS unmatched
        FROM deliveries GROUP BY mailbox
        HAVING count(*)>=20 AND count(*) FILTER (WHERE stamp='unmatched')*10>=count(*)*9
        ORDER BY mailbox""", (scope, _days()))
    warnings = []
    for row in rows or []:
        try:
            label = instance.label_for_mailbox(row['mailbox'])
        except KeyError:
            continue
        warnings.append(dict(label=label, total=row['total'], unmatched=row['unmatched']))
    return warnings


def statistics(cur, scope):
    days = min(30, _days())
    params = (scope, days)
    counts = _query(cur, """WITH att AS (
            SELECT stage, outcome, metrics
            FROM portal_analysis_events
            WHERE mailbox=ANY(%s)
              AND started_at >= now()-make_interval(days => %s)
              AND stage IN ('attachment','ocr_recheck')
        )
        SELECT
            count(*) FILTER (WHERE metrics->'ocr_attempted'='true') AS attempts,
            count(*) FILTER (WHERE metrics->'ocr_attempted'='true' AND NOT metrics ? 'ocr_fail_reason'
                              AND outcome IN ('ok','no_text')) AS successful,
            count(*) FILTER (WHERE metrics ? 'ocr_fail_reason') AS failures,
            count(*) FILTER (WHERE metrics->>'ocr_fail_reason'='timeout' OR metrics->'ocr_timed_out'='true') AS timeouts,
            count(*) FILTER (WHERE stage='ocr_recheck' AND outcome <> 'skipped') AS rechecks,
            (SELECT jsonb_object_agg(COALESCE(bucket, ''), n)
             FROM (
                 SELECT metrics->>'mime_bucket' AS bucket, count(*) AS n
                 FROM att
                 WHERE stage='attachment' AND outcome='unsupported'
                 GROUP BY 1
             ) b) AS unsupported_map
        FROM att""", params)
    if not counts:
        return {}
    row0 = dict(counts[0])
    unsupported_raw = row0.pop('unsupported_map', None)
    result = dict(row0, days=days, unsupported={}, timings={}, auth_warnings=_auth_warnings(cur, scope))
    unsupported = defaultdict(int)
    if isinstance(unsupported_raw, dict):
        for bucket, n in unsupported_raw.items():
            unsupported[schema.code(bucket, schema.ENUMS['mime_bucket'])] += int(n or 0)
    result['unsupported'] = dict(unsupported)
    runs = _query(cur, """SELECT count(*) FILTER (WHERE kind <> 'recovery' AND (attempt>1 OR trigger_code='retry')) AS retries,
        ceil(extract(epoch FROM now()-min(started_at))/86400)::int AS days
        FROM portal_analysis_runs WHERE mailbox=ANY(%s) AND started_at>=now()-make_interval(days=>%s)""", params)
    if runs:
        result.update(retries=runs[0]['retries'], days=max(0, min(days, runs[0]['days'] or 0)))
    timings = _query(cur, """SELECT label, percentile_disc(ARRAY[0.5,0.95]) WITHIN GROUP (ORDER BY ms) AS q
        FROM portal_analysis_events CROSS JOIN LATERAL (VALUES
            (stage,duration_ms), ('lock_wait', CASE WHEN metrics->>'lock_wait_ms' ~ '^[0-9]{1,10}$' THEN (metrics->>'lock_wait_ms')::bigint END),
            ('sandbox', CASE WHEN metrics->>'exec_ms' ~ '^[0-9]{1,10}$' THEN (metrics->>'exec_ms')::bigint END)) t(label,ms)
        WHERE mailbox=ANY(%s) AND started_at>=now()-make_interval(days=>%s) AND ms IS NOT NULL GROUP BY label""",
        params)
    for row in timings or []:
        key = schema.code(row['label'], schema.STAGES | {'lock_wait', 'sandbox'})
        result['timings'][key] = dict(zip(('p50', 'p95'), row['q']))
    return result
