"""Typed, versioned decision facts shared by the recorder and both readers."""
from math import isfinite

from . import analysis_schema as schema
from . import intake_trace, review_trace, signal_trace

STAGES = frozenset({'decision_context', 'check', 'decision_transition'})
OUTCOMES = frozenset({'triggered', 'no_match', 'suppressed', 'skipped', 'insufficient_evidence', 'error'})
CHECKS = intake_trace.CHECKS | review_trace.CHECKS | signal_trace.CHECKS
TRANSITIONS = intake_trace.TRANSITIONS | review_trace.TRANSITIONS | signal_trace.TRANSITIONS
REASONS = intake_trace.REASONS | review_trace.REASONS | signal_trace.REASONS
PURPOSES = frozenset({'initial', 'alternative', 'post_model', 'recheck', 'feedback'})
# Each entry identifies a publicly shipped combination of SaaS/tactic content,
# independent of pack file format. Keep older entries for historical readers.
PUBLIC_PACKS = frozenset({
    'e8245405ac57888e', 'e9d4f656c9d4ec16', '3f9ad1f24398e750',
    '02e8db2eb9d3de1a', 'f52ef5520b3b1dd5',
})
PUBLIC_MODELS = frozenset({
    'gpt-4o-mini-2024-07-18', 'gpt-4o-2024-08-06', 'gpt-4o-2024-11-20',
    'gpt-4.1-2025-04-14', 'gpt-4.1-mini-2025-04-14', 'gpt-4.1-nano-2025-04-14',
    'gpt-5-2025-08-07', 'gpt-5-mini-2025-08-07', 'gpt-5-nano-2025-08-07',
})
SWITCHES = schema.codes('escalation profiles deep_attachments investigator second_opinion profile_guard apply_imap flag_review')
CONTEXT = {
    'role': schema.codes('classifier structured second_opinion investigator'),
    'mode': schema.codes('dark flag_only move'),
    'packs': schema.codes('built_in custom unavailable disabled'),
    'pack_revision': PUBLIC_PACKS, 'model': PUBLIC_MODELS,
}
ENUMS = {
    'floor': schema.ENUMS['floor'], 'verdict': schema.ENUMS['verdict'],
    'action': schema.ENUMS['action'] | {'move_review'},
    'upgrade_basis': schema.ENUMS['upgrade_basis'],
    'baseline': schema.codes('absent insufficient established matched changed unknown'),
    'comparison': schema.codes('lt le ge gt eq'),
}
MAX_BATCH = 12


def clean(stage, raw):
    """Validate a single unbatched record, including data loaded from PostgreSQL."""
    if type(raw) is not dict:
        return {}
    if stage == 'decision_context':
        if type(raw.get('schema')) is not int or raw['schema'] != 1:
            return {}
        result = {'schema': 1}
        for key, value in raw.items():
            if key in SWITCHES and type(value) is bool:
                result[key] = value
            elif key in ('policy', 'template') and type(value) is int and value == 1:
                result[key] = value
            elif key in CONTEXT:
                result[key] = value if type(value) is str and value in CONTEXT[key] else 'unknown'
        return result
    name = schema.code(raw.get('name'), CHECKS if stage == 'check' else TRANSITIONS)
    reason = schema.code(raw.get('reason'), REASONS)
    purpose = schema.code(raw.get('purpose'), PURPOSES)
    if 'other' in (name, reason, purpose):
        return {}
    result = dict(name=name, reason=reason, purpose=purpose)
    for key, value in raw.items():
        if key in ENUMS:
            result[key] = schema.code(value, ENUMS[key])
        elif key in ('hard', 'held', 'queued', 'met') and type(value) is bool:
            result[key] = value
        elif key in ('before', 'after', 'level') and type(value) is int and 0 <= value <= 3:
            result[key] = value
        elif key in ('confidence', 'threshold', 'spam_score', 'spam_threshold') and type(value) in (float, int):
            lo, hi = (-1000, 1000) if key.startswith('spam_') else (0, 1)
            if lo <= value <= hi and isfinite(value):
                result[key] = value
        elif key in ('signals', 'gates', 'incomplete_reasons'):
            result.update(schema.metrics({key: value}))
    return result


def public(metrics):
    """Project validated fields onto shareable, installation-independent values."""
    shareable = ('name', 'reason', 'purpose', 'before', 'after', 'level', 'floor', 'verdict',
                 'action', 'upgrade_basis', 'baseline', 'comparison', 'hard', 'held', 'met', 'queued', 'signals',
                 'gates', 'incomplete_reasons', 'schema', 'policy', 'role', 'model', 'template', 'packs', 'pack_revision')
    out = {k: metrics[k] for k in shareable if k in metrics}
    if 'confidence' in metrics:
        score = metrics['confidence']
        out['confidence_band'] = 'high' if score >= 0.85 else 'medium' if score >= 0.5 else 'low'
    return out
