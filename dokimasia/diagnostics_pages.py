"""Server-rendered diagnostics shared by mail detail pages and operator Status."""
from base64 import b64encode
from hashlib import sha256
from html import escape
import re
from urllib.parse import urlencode

from . import analysis_schema, i18n, trace_schema


COPY_SCRIPT = """
for (const button of document.querySelectorAll('[data-copy-report]')) {
    const report = document.getElementById(button.dataset.copyReport);
    const status = document.getElementById(button.dataset.copyStatus);
    button.addEventListener('click', async () => {
        try {
            await navigator.clipboard.writeText(report.value);
            status.textContent = button.dataset.copied;
        } catch {
            report.focus();
            report.select();
            status.textContent = button.dataset.copyFallback;
        }
    });
    button.hidden = false;
}
"""
COPY_SCRIPT_HASH = 'sha256-' + b64encode(sha256(COPY_SCRIPT.encode('utf-8')).digest()).decode('ascii')


def has_report(analysis) -> bool:
    return bool(analysis and analysis.get('report'))


def _report(analysis: dict) -> str:
    if not has_report(analysis):
        return ''
    return (
        '<div class="diagnostics-report">'
        f'<label for="diagnostics-report">{escape(i18n.t("diagnostics.report"))}</label>'
        f'<textarea id="diagnostics-report" readonly rows="9">\n{escape(analysis["report"])}</textarea>'
        f'<button type="button" class="tap" hidden data-copy-report="diagnostics-report" '
        f'data-copy-status="diagnostics-copy-status" data-copied="{escape(i18n.t("diagnostics.copied"))}" '
        f'data-copy-fallback="{escape(i18n.t("diagnostics.copy_fallback"))}">'
        f'{escape(i18n.t("diagnostics.copy"))}</button> '
        '<span class="muted" id="diagnostics-copy-status" role="status"></span></div>'
    )


def _label(table: str, key: str | None) -> str:
    return escape(i18n.lookup(table, key, i18n.t('diagnostics.unknown')))


def _timing(item: dict) -> str:
    parts = []
    if item.get('offset_ms') is not None:
        parts.append(i18n.t('diagnostics.offset', ms=item['offset_ms']))
    if item.get('duration_ms') is not None:
        parts.append(i18n.t('diagnostics.duration', ms=item['duration_ms']))
    return escape(' · '.join(parts) or i18n.t('diagnostics.timing_unavailable'))


_REASON_FIELDS = {
    'ocr_fail_reason': 'DIAGNOSTICS_REASONS',
    'recheck_reason': 'DIAGNOSTICS_REASONS',
    'contract_reason': 'CONTRACT_REASONS',
    'action_reason': 'DIAGNOSTICS_REASONS',
    'choice': 'REVIEW_CHOICES',
}

_STATE_FIELDS = {
    'auth_stamp': 'DIAGNOSTICS_AUTH_STAMP',
    'dkim_state': 'DIAGNOSTICS_AUTH_STATE',
    'dmarc_state': 'DIAGNOSTICS_AUTH_STATE',
    'auth_requirement': 'DIAGNOSTICS_AUTH_REQUIREMENT',
    'invoice_data': 'DIAGNOSTICS_INVOICE_DATA',
    'contract_outcome': 'DIAGNOSTICS_CONTRACT_OUTCOMES',
    'upgrade_basis': 'DIAGNOSTICS_UPGRADE_BASES',
    'opinion': 'DIAGNOSTICS_OPINIONS',
}

_LIST_FIELDS = {
    'gates': 'SIGNAL_LABELS',
    'signals': 'SIGNAL_LABELS',
    'tracker_decisions': 'DIAGNOSTICS_DOMAIN_DECISIONS',
    'collision_decisions': 'DIAGNOSTICS_DOMAIN_DECISIONS',
    'incomplete_reasons': 'DIAGNOSTICS_INCOMPLETE_REASONS',
}


def _reason_label(field: str, table: str, code) -> str:
    if not isinstance(code, str) or code not in analysis_schema.ENUMS[field]:
        return ''
    return (i18n.lookup(table, code) or i18n.lookup('DIAGNOSTICS_REASONS', code)
            or i18n.lookup('DIAGNOSTICS_CHECKS', code)
            or code.replace('_', ' ').replace(':', ' · '))


def _blocker_label(field: str, code) -> str:
    if not isinstance(code, str) or code not in analysis_schema.ENUMS[field]:
        return ''
    return (i18n.lookup('LOWERING_BLOCKERS', code) or i18n.lookup('CONTRACT_REASONS', code)
            or i18n.lookup('DIAGNOSTICS_EXTRA_BLOCKERS', code) or i18n.lookup('DIAGNOSTICS_REASONS', code, ''))


def _blocker_facts(metrics: dict) -> tuple[str | None, list[str]]:
    primary = None
    facts = []
    for field in ('blocked_reason', 'blocker', 'contract_reason'):
        code = metrics.get(field)
        # A contract conclusion can be a veto or simply the reason for an outcome.
        if label := _blocker_label('blocked_reasons' if field == 'contract_reason' else field, code):
            primary = code
            facts.append(i18n.t('diagnostics.primary_blocker', name=label))
            break
    additional = metrics.get('blocked_reasons')
    if isinstance(additional, list):
        labels = [_blocker_label('blocked_reasons', code) for code in additional if code != primary]
        if names := ', '.join(dict.fromkeys(label for label in labels if label)):
            facts.append(i18n.t('diagnostics.blocked_reasons', names=names))
    return primary, facts


def _evidence_routes(codes: list) -> str:
    if not isinstance(codes, list):
        return ''
    states = dict(
        code.rsplit('_', 1) for code in codes
        if isinstance(code, str) and code in analysis_schema.ENUMS['evidence_routes']
        and not code.endswith('_unnecessary')
    )
    has_success = 'success' in states.values()
    return ', '.join(
        i18n.t('diagnostics.evidence_route_status', route=i18n.lookup('DIAGNOSTICS_EVIDENCE_ROUTES', route),
               state=i18n.lookup('DIAGNOSTICS_EVIDENCE_STATES', state))
        for route, state in states.items() if not has_success or state == 'success'
    )


def _list_fact(field: str, table: str, value) -> str:
    if not isinstance(value, list):
        return ''
    labels = [_reason_label(field, table, code) for code in value]
    return ', '.join(dict.fromkeys(label for label in labels if label))


def _event_facts(event: dict) -> str:
    metrics = event.get('metrics') or {}
    primary, facts = _blocker_facts(metrics)
    if routes := _evidence_routes(metrics.get('evidence_routes')):
        facts.append(i18n.t('diagnostics.evidence_routes', names=routes))
    mailbox_effects = _list_fact('mailbox_effects', 'DIAGNOSTICS_MAILBOX_EFFECTS', metrics.get('mailbox_effects'))
    if (event.get('stage') in ('evidence_contract', 'investigator_model')
            or (event.get('stage') == 'llm' and event.get('outcome') == 'ok')):
        if label := _reason_label('verdict', 'DIAGNOSTICS_OUTCOMES', metrics.get('verdict')):
            facts.append(i18n.t('diagnostics.model_verdict', name=label))
    for key, value in metrics.items():
        if type(value) is int and (template := i18n.lookup('DIAGNOSTICS_METRICS', key)):
            facts.append(template.format(n=value))
            continue
        if ((key == 'contract_reason' and value == primary) or
                (key == 'action_reason' and mailbox_effects)):
            continue
        if key == 'retry' and value is True:
            facts.append(i18n.lookup('DIAGNOSTICS_TRIGGERS', 'retry'))
        if key == 'dkim_aligned' and value is True:
            facts.append(i18n.t('diagnostics.dkim_aligned'))
        if key in _REASON_FIELDS:
            label = _reason_label(key, _REASON_FIELDS[key], value)
            if label:
                facts.append(i18n.t('diagnostics.choice', name=label) if key == 'choice' else label)
        if key in _STATE_FIELDS:
            label = _reason_label(key, _STATE_FIELDS[key], value)
            if label:
                facts.append(i18n.t(f'diagnostics.{key}', name=label))
        if key in _LIST_FIELDS and (mapped := _list_fact(key, _LIST_FIELDS[key], value)):
            facts.append(i18n.t(f'diagnostics.{key}', names=mapped))
    if mailbox_effects:
        facts.append(i18n.t('diagnostics.mailbox_effects', names=mailbox_effects))
    if not facts:
        return ''
    return f'<small class="muted diagnostics-event-facts">{escape(" · ".join(dict.fromkeys(facts)))}</small>'


def _event(event: dict) -> str:
    return (
        '<li>'
        f'<strong>{_label("DIAGNOSTICS_STAGES", event.get("stage"))}</strong> · '
        f'{_label("DIAGNOSTICS_OUTCOMES", event.get("outcome"))} · {_timing(event)}{_event_facts(event)}'
        '</li>'
    )


_TRACE_ENUMS = {
    'name': 'DIAGNOSTICS_CHECKS',
    'reason': 'DIAGNOSTICS_REASONS',
    'purpose': 'DIAGNOSTICS_PURPOSES',
    'floor': 'DIAGNOSTICS_OUTCOMES',
    'verdict': 'DIAGNOSTICS_OUTCOMES',
    'baseline': 'DIAGNOSTICS_BASELINES',
    'action': 'DIAGNOSTICS_ACTIONS',
    'comparison': 'DIAGNOSTICS_COMPARISONS',
    'packs': 'DIAGNOSTICS_PACKS',
    'role': 'DIAGNOSTICS_MODEL_ROLES',
    'mode': 'DIAGNOSTICS_MODES',
}


def _trace_value(field, value):
    if field == 'upgrade_basis':
        return _reason_label(field, _STATE_FIELDS[field], value)
    if field in ('signals', 'gates') and isinstance(value, list):
        labels = [_reason_label(field, 'SIGNAL_LABELS', code) for code in value]
        return ', '.join(dict.fromkeys(label for label in labels if label))
    if type(value) is bool:
        return i18n.t('common.yes' if value else 'common.no')
    if type(value) in (int, float):
        return str(value)
    if type(value) is str and field in _TRACE_ENUMS:
        label = i18n.lookup(_TRACE_ENUMS[field], value)
        if field == 'reason' and not label:
            label = i18n.lookup('CONTRACT_REASONS', value) or i18n.lookup('LOWERING_BLOCKERS', value)
        if field in ('name', 'reason') and not label:
            label = i18n.lookup('SIGNAL_LABELS', value) or i18n.lookup('DIAGNOSTICS_CHECKS', value)
        if label:
            return label
        allowed = {
            'name': trace_schema.CHECKS | trace_schema.TRANSITIONS,
            'reason': trace_schema.REASONS,
        }.get(field, ())
        if value in allowed:
            return value.replace('_', ' ').replace(':', ' · ')
        if value in ('unknown', 'other'):
            return i18n.t('diagnostics.unknown')
    if type(value) is str and field in ('model', 'pack_revision'):
        if value in trace_schema.CONTEXT[field]:
            return value
        if value == 'unknown':
            return i18n.t('diagnostics.unknown')
    return ''


def _trace_facts(metrics: dict, fields=None) -> str:
    labels = i18n.catalog()['DIAGNOSTICS_TRACE_FIELDS']
    if fields is None:
        fields = labels
    facts = []
    for field in fields:
        value = _trace_value(field, metrics.get(field))
        if value and (label := labels.get(field)):
            facts.append(label.format(value=value))
    return ' · '.join(dict.fromkeys(facts))


def _trace_event(item: dict) -> str:
    metrics = item.get('metrics') or {}
    title = _trace_value('name', metrics.get('name')) or i18n.lookup(
        'DIAGNOSTICS_STAGES', item.get('stage'), i18n.t('diagnostics.unknown'))
    outcome = _label('DIAGNOSTICS_OUTCOMES', item.get('outcome'))
    facts = _trace_facts(metrics)
    detail = f'<small class="muted diagnostics-event-facts">{escape(facts)}</small>' if facts else ''
    return f'<li><strong>{escape(title)}</strong> · {outcome}{detail}</li>'


def _summary(analysis: dict) -> str:
    summary = analysis.get('summary') or {}
    verdict = []
    levels = ('safe', 'review', 'suspicious', 'phishing')
    for group in ('assessment', 'first_warning', 'rule_floor', 'investigator_decision'):
        metrics = summary.get(group) or {}
        level = metrics.get('after', metrics.get('level'))
        effective = ''
        if type(level) is int and 0 <= level < len(levels):
            effective = i18n.lookup('DIAGNOSTICS_OUTCOMES', levels[level])
        facts = _trace_facts(metrics, ('reason', 'confidence', 'upgrade_basis', 'action'))
        if facts or effective:
            title = i18n.lookup('DIAGNOSTICS_SUMMARY_STEPS', group)
            heading = f'{title} — {effective}' if effective else title
            verdict.append(f'{heading} · {facts}' if facts else heading)
    selection = summary.get('review_selection') or {}
    review = _trace_facts(selection, ('reason', 'gates', 'action', 'held'))
    queued = selection.get('queued')
    if type(queued) is bool:
        status = i18n.t('diagnostics.review_queued' if queued else 'diagnostics.review_not_queued')
        review = ' · '.join(part for part in (status, review) if part)
    unavailable = escape(i18n.t('diagnostics.summary_unavailable'))
    sections = (
        ('diagnostics.why_verdict', '<br>'.join(escape(line) for line in verdict) or unavailable),
        ('diagnostics.why_review', escape(review) or unavailable),
    )
    return ''.join(f'<p><strong>{escape(i18n.t(heading))}</strong><br>{body}</p>'
                   for heading, body in sections)


def _revision_changes(run: dict) -> list[str]:
    changes = []
    for change in run.get('revision_changes') or ():
        label = i18n.lookup('DIAGNOSTICS_REVISION_FIELDS', change.get('field'))
        previous = change.get('previous')
        if label and type(previous) is int:
            changes.append(i18n.t('diagnostics.revision_change', field=label, number=previous))
    return changes


def _run(run: dict) -> str:
    label = i18n.lookup('DIAGNOSTICS_RUNS', run.get('kind'), i18n.t('diagnostics.unknown'))
    number = run.get('number')
    if type(number) is int:
        label = i18n.t('diagnostics.run_number', number=number, name=label)
    trigger = run.get('trigger')
    trigger_html = f' · {_label("DIAGNOSTICS_TRIGGERS", trigger)}' if trigger else ''
    attempt = run.get('attempt')
    attempt_html = ''
    if type(attempt) is int and attempt > 0:
        attempt_html = ' · ' + escape(i18n.lookup('DIAGNOSTICS_METRICS', 'attempt').format(n=attempt))
    cause = run.get('cause')
    cause_html = ''
    if type(cause) is int:
        cause_html = f'<p class="muted">{escape(i18n.t("diagnostics.run_cause", number=cause))}</p>'
    coverage = i18n.lookup('DIAGNOSTICS_COVERAGE', run.get('coverage'))
    coverage_html = f'<p class="muted">{escape(coverage)}</p>' if coverage else ''
    revisions = _revision_changes(run)
    revisions_html = f'<p class="muted">{escape(" · ".join(revisions))}</p>' if revisions else ''
    revisions_label = ' · ' + escape(i18n.t('diagnostics.revisions_changed')) if revisions else ''
    version_html = ''
    if run.get('version') is not None:
        version = analysis_schema.version(run['version'])
        if version == 'unknown':
            version = i18n.t('diagnostics.unknown')
        version_html = f'<p class="muted">{escape(i18n.t("diagnostics.software", version=version))}</p>'
    trace = ''.join(_trace_event(item) for item in (run.get('trace') or ()))
    trace_html = (
        f'<p><strong>{escape(i18n.t("diagnostics.checks"))}</strong></p>'
        f'<ol class="diagnostics-stages">{trace}</ol>'
    ) if trace else ''
    events = ''.join(_event(event) for event in (run.get('events') or ()))
    stages = (
        f'<p><strong>{escape(i18n.t("diagnostics.operations"))}</strong></p>'
        f'<ol class="diagnostics-stages">{events}</ol>'
    ) if events else f'<p class="muted">{escape(i18n.t("diagnostics.no_stages"))}</p>'
    return (
        f'<li><details><summary><strong>{escape(label)}</strong>{trigger_html}{attempt_html} · '
        f'{_label("DIAGNOSTICS_OUTCOMES", run.get("outcome"))} · {_timing(run)}{revisions_label}</summary>'
        f'{cause_html}{coverage_html}{revisions_html}{version_html}{trace_html}{stages}</details></li>'
    )


def timeline(analysis: dict | None, *, show_status: bool = False) -> str:
    analysis = analysis or {}
    ref = analysis.get('ref')
    ref_html = ''
    if ref:
        status_url = '/?' + urlencode({'weergave': 'status', 'case': ref}) + '#case-report'
        ref_value = f'<code>{escape(ref)}</code>'
        if show_status:
            ref_value = f'<a href="{escape(status_url)}">{ref_value}</a>'
        ref_html = f'<p>{escape(i18n.t("diagnostics.reference"))} {ref_value}</p>'
    runs = ''.join(_run(run) for run in (analysis.get('runs') or ()))
    partial = analysis.get('partial')
    data_hint = f'<p class="muted">{escape(i18n.t("diagnostics.partial"))}</p>' if partial and runs else ''
    run_html = (f'<p class="muted">{escape(i18n.t("diagnostics.clock"))}</p>'
                f'<ol class="diagnostics-runs">{runs}</ol>') if runs else (
        f'<p class="muted">{escape(i18n.t("diagnostics.empty"))}</p>'
    )
    return (
        '<details class="audit-drawer" id="message-analysis-timeline">'
        f'<summary>{escape(i18n.t("diagnostics.timeline"))}</summary>'
        f'<div class="audit-body">{ref_html}{_summary(analysis)}{data_hint}{run_html}{_report(analysis)}</div></details>'
    )


def lookup_panel(selected: str = '', *, reference: str | None = None, analysis: dict | None = None,
                 invalid: bool = False) -> str:
    hidden_mailbox = f'<input type="hidden" name="mailbox" value="{escape(selected)}">' if selected else ''
    result = ''
    if invalid:
        result = f'<p>{escape(i18n.t("diagnostics.invalid"))}</p>'
    elif reference is not None:
        if analysis is None:
            result = f'<p>{escape(i18n.t("diagnostics.not_found"))}</p>'
        else:
            url = analysis.get('url') or ''
            if analysis.get('ref'):
                result += f'<p>{escape(i18n.t("diagnostics.reference"))} <code>{escape(analysis["ref"])}</code></p>'
            if url.startswith('/?weergave=mail&') and not re.search(r'[\x00-\x1f\x7f]', url):
                result += f'<p><a href="{escape(url)}">{escape(i18n.t("diagnostics.open_mail"))}</a></p>'
            result += _report(analysis) or f'<p>{escape(i18n.t("diagnostics.empty"))}</p>'
    return (
        '<section class="panel" id="case-report">'
        f'<h2 id="case-report-heading">{escape(i18n.t("diagnostics.lookup"))}</h2>'
        '<form class="filter-bar" action="/#case-report" method="get" aria-labelledby="case-report-heading">'
        '<input type="hidden" name="weergave" value="status">'
        f'{hidden_mailbox}<label for="diagnostics-case">{escape(i18n.t("diagnostics.reference"))}</label>'
        f'<input id="diagnostics-case" type="search" name="case" maxlength="24" required '
        f'aria-describedby="diagnostics-reference-help" '
        f'placeholder="M-123" value="{escape(reference or "")}">'
        f'<button type="submit">{escape(i18n.t("diagnostics.find"))}</button>'
        f'<small class="muted" id="diagnostics-reference-help">{escape(i18n.t("diagnostics.reference_help"))}</small>'
        f'</form>{result}</section>'
    )


def _auth_warnings(warnings: list[dict]) -> str:
    if not warnings:
        return ''
    rows = ''.join(
        '<li>{}</li>'.format(escape(i18n.t(
            'diagnostics.stats.auth_warning', label=warning['label'],
            unmatched=warning['unmatched'], total=warning['total'],
        )))
        for warning in warnings
    )
    return (
        f'<h3>{escape(i18n.t("diagnostics.stats.auth_warning_heading"))}</h3>'
        f'<ul>{rows}</ul>'
        f'<p>{escape(i18n.t("diagnostics.stats.auth_warning_help"))}</p>'
    )


def statistics(data: dict) -> str:
    auth_warnings = _auth_warnings(data.get('auth_warnings') or [])
    if not data.get('days'):
        heading = i18n.t('diagnostics.health.heading')
        return (f'<section class="panel"><h2>{escape(heading)}</h2>'
                f'{auth_warnings}<p class="muted">{escape(i18n.t("diagnostics.stats.empty"))}</p></section>')
    counters = ('attempts', 'successful', 'failures', 'timeouts', 'rechecks', 'retries')
    counts = ''.join(
        f'<dt>{escape(i18n.t(f"diagnostics.stats.{key}"))}</dt><dd>{int(data.get(key) or 0)}</dd>'
        for key in counters
    )
    buckets = data.get('unsupported') or {}
    unsupported = ''.join(
        f'<li>{_label("DIAGNOSTICS_BUCKETS", key)} · {int(value)}</li>'
        for key, value in sorted(buckets.items(), key=lambda item: (-item[1], item[0]))
    )
    if unsupported:
        unsupported = (
            f'<h3>{escape(i18n.t("diagnostics.stats.unsupported"))}</h3>'
            f'<ul>{unsupported}</ul>'
        )
    timings = ''.join(
        f'<tr><th scope="row">{_label("DIAGNOSTICS_STAGES", stage)}</th>'
        f'<td>{escape(str(values["p50"])) if values.get("p50") is not None else "—"}</td>'
        f'<td>{escape(str(values["p95"])) if values.get("p95") is not None else "—"}</td></tr>'
        for stage, values in (data.get('timings') or {}).items()
    )
    if timings:
        timings = (
            f'<h3>{escape(i18n.t("diagnostics.stats.timings"))}</h3>'
            '<div class="table-wrap"><table><thead><tr>'
            f'<th scope="col">{escape(i18n.t("diagnostics.stats.stage"))}</th>'
            '<th scope="col">p50 (ms)</th><th scope="col">p95 (ms)</th></tr></thead>'
            f'<tbody>{timings}</tbody></table></div>'
        )
    heading = i18n.t('diagnostics.stats.heading', days=data['days'])
    return (
        f'<section class="panel"><h2>{escape(heading)}</h2>'
        f'{auth_warnings}<dl class="measured-list">{counts}</dl>{timings}{unsupported}</section>'
    )
