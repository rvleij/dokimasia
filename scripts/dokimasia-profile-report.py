#!/usr/bin/env python3
"""Local operator P0 report. Read-only repeatable snapshot; no mail fields or raw headers."""
import argparse
from collections import Counter
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia.profile_observation import PILOT, aware, digest, transaction


def coverage_missing(windows, start, end, cutoff):
    """Prove contiguous UTC intervals with matching end/start cursor across segments."""
    if cutoff is None:
        return [{'start': start, 'end': end, 'reason': 'delivery_source_unqualified'}]
    eligible = [w for w in windows if w['status'] == 'complete']
    position, cursor_at_end, missing = start, None, []
    if start < cutoff:
        missing.append({'start': start, 'end': min(end, cutoff), 'reason': 'before_cutoff'})
    for w in eligible:
        a, b = w['start_at'], w['end_at']
        if b <= position or a >= end:
            continue
        # Overlap after the first segment isn't silently treated as continuity.
        if cursor_at_end is not None and a <= position and (a != position or w['cursor_before'] != cursor_at_end):
            missing.append({'start': position, 'end': min(end, b), 'reason': 'source_cursor_discontinuity'})
        if a > position:
            missing.append({'start': position, 'end': a, 'reason': 'source_window_missing'})
        position, cursor_at_end = min(end, b), w['cursor_after']
    if position < end:
        missing.append({'start': position, 'end': end, 'reason': 'source_watermark_before_end'})
    for w in windows:
        if w['status'] != 'complete':
            missing.append({'start': max(w['start_at'], start), 'end': min(w['end_at'], end), 'reason': w['status']})
    return missing


def report(cur, mailbox, start, end):
    mb = (mailbox or '').strip()
    if not (mb and (not PILOT or mb == PILOT) and aware(start) and aware(end) and start < end):
        raise ValueError('report requires pilot mailbox and nonempty timezone-aware window')
    cur.execute('SELECT cutoff,active,delivery_namespace,submission_namespace FROM profile_scope WHERE mailbox=%s', (mailbox,))
    scope = cur.fetchone() or {}
    cur.execute('''SELECT start_at,end_at,cursor_before,cursor_after,status FROM profile_source_window
                   WHERE mailbox=%s AND namespace=%s AND start_at<%s AND end_at>%s ORDER BY start_at,end_at DESC''',
                (mailbox, scope.get('delivery_namespace'), end, start))
    windows = [dict(w) for w in cur.fetchall()]
    missing = coverage_missing(windows, start, end, scope.get('cutoff') if scope.get('delivery_namespace') else None)
    cur.execute('''SELECT d.observation_id,d.source_namespace,d.delivered_at,d.disposition,
                          o.snapshot_id,o.quality,o.reason,m.result,m.reason AS match_reason,
                          m.evidence_ids,m.changed_fields,o.ordinary_action,m.hypothetical_action,
                          ARRAY(SELECT r.audit_id FROM profile_reconciliation r WHERE r.mailbox=d.mailbox
                                AND r.observation_id=d.observation_id AND r.reason='source_identity_conflict'
                                ORDER BY r.audit_id) AS conflicts,
                          (SELECT count(*) FROM profile_delivery_alias a WHERE a.mailbox=d.mailbox
                                AND a.observation_id=d.observation_id) AS alias_count
                   FROM profile_delivery d LEFT JOIN LATERAL
                         (SELECT * FROM profile_observation o WHERE o.mailbox=d.mailbox AND o.observation_id=d.observation_id
                          ORDER BY o.snapshot_id DESC LIMIT 1) o ON true
                   LEFT JOIN profile_match_shadow m ON m.snapshot_id=o.snapshot_id
                   WHERE d.mailbox=%s AND COALESCE(d.delivered_at,d.first_seen)>=%s
                     AND COALESCE(d.delivered_at,d.first_seen)<%s ORDER BY d.observation_id''', (mailbox,start,end))
    rows = [dict(d) for d in cur.fetchall()]
    counts = Counter({name: 0 for name in ('vergelijkbaar','partieel','onbekend','niet_geregistreerd')})
    reasons = Counter()
    for row in rows:
        if row['conflicts']:
            row.update(quality='onbekend', reason='source_identity_conflict', result='veto', match_reason='source_identity_conflict',
                       hypothetical_action=None)
        row['qualified'] = bool(row.pop('source_namespace') == scope.get('delivery_namespace') and row['delivered_at'])
        if row['qualified']:
            counts[row['quality'] or 'niet_geregistreerd'] += 1
            if row['quality'] is None or row['reason'] in {'intake_pending','source_identity_conflict'}:
                missing.append({'observation_id': row['observation_id'], 'reason': 'observation_incomplete'})
        reasons[row['reason'] or 'snapshot_missing'] += 1
    awaiting = not scope.get('active', False)
    if awaiting:
        missing.append({'start': start, 'end': end, 'reason': 'collector_inactive'})
    cur.execute('''SELECT evidence_id,source_contract,source_ref,source_at,available_at,decision_id,
                          observation_id,snapshot_id,verdict,support,reason
                   FROM profile_evidence WHERE mailbox=%s AND ((source_at>=%s AND source_at<%s)
                         OR evidence_id=ANY(%s)) ORDER BY evidence_id''',
                (mailbox,start,end,sorted({eid for r in rows for eid in r['evidence_ids'] or ()})))
    evidence = [dict(e) for e in cur.fetchall()]
    cur.execute('''SELECT audit_id,recorded_at,observation_id,reason FROM profile_reconciliation WHERE mailbox=%s
                       AND ((recorded_at>=%s AND recorded_at<%s) OR observation_id=ANY(%s)) ORDER BY audit_id''',
                (mailbox,start,end,[r['observation_id'] for r in rows]))
    audits = [dict(a) for a in cur.fetchall()]
    for window in windows:
        for k in ('cursor_before','cursor_after'):
            window[k] = digest(window[k])
    qualified_count = sum(counts.values())
    return {'mailbox':mailbox, 'start':start, 'end':end, 'scope':dict(scope), 'source_windows':windows,
            'status':'dekking_onbewezen' if missing else 'dekking_bewezen', 'missing':missing,
            'afgeleverd':None if missing else qualified_count, 'qualified_observed_events':qualified_count,
            'provisional_observations':sum(not r['qualified'] for r in rows), 'quality':dict(counts),
            'reasons':dict(reasons), 'observations':rows,'evidence':evidence,
            'unique_sent_parent_examples':len({e['observation_id'] for e in evidence if e['support']=='sent_reply'}),
            'audit':audits}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('mailbox', help='mailbox address to report on')
    ap.add_argument('start', type=datetime.fromisoformat)
    ap.add_argument('end', type=datetime.fromisoformat)
    ap.add_argument('--dsn-env', default='DOKIMASIA_DSN')
    ap.add_argument('--actions', action='store_true', help='report P1 cards, intents and receipts instead of P0 coverage')
    args = ap.parse_args()
    if not aware(args.start) or not aware(args.end) or args.start >= args.end:
        ap.error('use a nonempty [start,end) window with timezones')
    if not (dsn := os.environ.get(args.dsn_env)):
        ap.error('pass an authorized read-only DSN by environment variable')
    try:
        with transaction(dsn, readonly=True) as cur:
            producer = report
            if args.actions:
                from dokimasia.profile_actions import report as producer
            data = producer(cur,args.mailbox,args.start.astimezone(timezone.utc),args.end.astimezone(timezone.utc))
    except Exception as exc:
        print(json.dumps({'status':'dekking_onbewezen','reason':'report_unavailable','error_type':type(exc).__name__}))
        return 1
    print(json.dumps(data, default=lambda t: t.astimezone(timezone.utc).isoformat(), ensure_ascii=False))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
