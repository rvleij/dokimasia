"""Reconstruct recorded decisions only. Never consult today's policy or mailbox."""
from collections import defaultdict

from . import trace_schema

SUMMARY = ('first_warning', 'rule_floor', 'assessment', 'review_selection', 'investigator_decision')


def append_trace(run, row):
    """Expand a bounded batch, retaining SQL sequence and order within the row."""
    stage, fields = row['stage'], row['metrics']
    batched = stage == 'check' and isinstance(fields, dict) and 'checks' in fields
    batch = fields['checks'] if batched else [[row['outcome'], fields]]
    if type(batch) is not list or not 1 <= len(batch) <= trace_schema.MAX_BATCH:
        run['coverage'] = 'partial'
        return
    for index, pair in enumerate(batch, 1):
        if type(pair) is not list or len(pair) != 2 or type(pair[0]) is not str:
            run['coverage'] = 'partial'
            continue
        outcome, metrics = pair
        clean = trace_schema.clean(stage, metrics)
        allowed = trace_schema.OUTCOMES if stage == 'check' else ('ok',)
        if not clean or outcome not in allowed:
            run['coverage'] = 'partial'
            continue
        seq = row['seq']
        run['trace'].append(dict(stage=stage, seq=seq, position=index,
                                 outcome=outcome, metrics=clean))


def summarize(runs):
    summary = {}
    for run in runs:
        if run['kind'] == 'initial':
            # Don't give a later delivery attempt an earlier attempt's explanation.
            summary.clear()
        for event in run.get('trace', ()):
            if event['stage'] != 'decision_transition':
                continue
            facts = event['metrics']
            name = facts['name']
            if facts['purpose'] == 'alternative':
                continue
            if (facts.get('before') == 0 and facts.get('after', 0) > 0
                    and name not in ('assessment', 'rule_recheck', 'investigation_outbox')):
                summary.setdefault('first_warning', facts)
            if name == 'rule_recheck' and 'rule_floor' in summary:
                if summary['rule_floor']['purpose'] != facts['purpose']:
                    summary.pop('rule_floor')
            if name in SUMMARY:
                summary[name] = facts
    if summary.get('first_warning') in (summary.get('rule_floor'), summary.get('investigator_decision')):
        summary.pop('first_warning', None)
    return summary


def revisions(runs):
    """Compare recorded, known revisions only within the same model role."""
    prior = {}
    for run in runs:
        snapshots = {(None, 'version'): run.get('version')}
        for step in run.get('trace', ()):
            if step['stage'] != 'decision_context':
                continue
            fields = step['metrics']
            for field in ('policy', 'pack_revision', 'template', 'model'):
                if field in fields:
                    role = fields.get('role') if field in ('model', 'template') else None
                    snapshots[role, field] = fields[field]
        changes = []
        for key, current in snapshots.items():
            if current in (None, 'unknown'):
                continue
            if key in prior:
                previous, number = prior[key]
                if previous != current:
                    changes.append(dict(field=key[1], previous=number))
            prior[key] = (current, run['number'])
        if changes:
            run['revision_changes'] = changes


def correlate(by_run, humans, links):
    """Resolve local join keys into report numbers without inferring by proximity."""
    jobs = defaultdict(list)
    for link in links:
        run = by_run[link['run_id']]
        if link['job_id'] is not None:
            jobs[link['job_id']].append(run)
        if link['decision_seq'] is not None:
            parent = humans.get(link['decision_seq'])
            if parent:
                run['cause'] = parent['number']
    for group in jobs.values():
        for run in group:
            kind, attempt = run['kind'], run['attempt']
            if kind == 'investigation' and attempt == 1:
                candidates = [r for r in group if r['kind'] in ('initial', 'card_intent')]
            elif kind == 'investigation' and attempt:
                candidates = [r for r in group if r['kind'] in ('investigation', 'recovery')
                              and r['attempt'] == attempt - 1 and r['outcome'] == 'retry']
            elif kind == 'recovery' and attempt:
                candidates = [r for r in group if r['kind'] == 'investigation' and r['attempt'] == attempt]
            elif kind == 'action':
                # The optional clean-message marker follows a confirmed safe
                # no-change result. It never uses the queued outbox.
                candidates = [r for r in group if r['kind'] == 'investigation' and r['outcome'] == 'ok'
                              and any(e['stage'] == 'decision_transition'
                                      and e['metrics'].get('name') == 'investigation_dispatch'
                                      and e['metrics'].get('reason') == 'no_change'
                                      and e['metrics'].get('queued') is False for e in r.get('trace', ()))]
            elif kind == 'outbox':
                candidates = [r for r in group if r['kind'] in ('investigation', 'recovery')
                              and any(e['stage'] == 'decision_transition'
                                      and e['metrics'].get('name') == 'investigation_dispatch'
                                      and e['metrics'].get('queued') is True for e in r.get('trace', ()))]
            else:
                continue
            if len(candidates) == 1:
                run['cause'] = candidates[0]['number']
    for run in by_run.values():
        expected = (run['kind'] in ('investigation', 'recovery', 'outbox', 'card_intent', 'action')
                    or (run['kind'] == 'profile_action' and run['trigger'] == 'human'))
        if expected and 'cause' not in run:
            run['coverage'] = 'partial'


def _facts(fields):
    values = trace_schema.public(fields)
    return ' · '.join(f"{key}={', '.join(value) if isinstance(value, list) else value}"
                      for key, value in values.items() if key not in ('name', 'reason'))


def report_summary(runs):
    summary = summarize(runs)
    lines = ['', '### Decision summary', '']
    for name in SUMMARY:
        if name in summary:
            m = summary[name]
            lines.append(f"- {name}: {m['reason']} · {_facts(m)}")
    if 'assessment' not in summary:
        lines.append('- Initial assessment unavailable in recorded history.')
    if 'review_selection' not in summary:
        lines.append('- Review selection reason unavailable.')
    return lines


def report_detail(run):
    lines = []
    if run.get('cause'):
        lines.append(f"- Follows run {run['cause']} (verified link)")
    for change in run.get('revision_changes', ()):
        lines.append(f"- Changed {change['field']} revision since run {change['previous']}")
    if run.get('coverage') == 'legacy':
        lines.append('- Decision detail was not recorded for this run.')
    elif run.get('coverage') == 'partial':
        lines.append('- Decision detail or causal link incomplete.')
    if run.get('trace'):
        lines.extend(['', '| Step | Check or decision | Outcome | Reason | Evidence |',
                      '|---:|---|---|---|---|'])
    for item in run.get('trace', ()):
        fields = item['metrics']
        seq = str(item['seq']) + (f".{item['position']}" if item['position'] > 1 else '')
        lines.append(f"| {seq} | {fields.get('name', item['stage'])} | {item['outcome']} | "
                     f"{fields.get('reason', '')} | {_facts(fields)} |")
    return lines
