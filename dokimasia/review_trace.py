"""Public codes for the doubt gate, evidence contracts and review effects."""

from . import review_metrics

# In evaluation order, so an early return can explicitly mark the remaining checks skipped.
SOFT_GATES = (
    "gate_phase1_review", "gate_low_confidence", "gate_non_mature_ask",
    "gate_first_sensitive_ask", "gate_sparse_mature_ask",
    "gate_cc_drop", "gate_partial_cc_drop", "gate_dormant_revival", "gate_participant_shift",
    "gate_ask_escalation", "gate_thread_channel_shift", "gate_pretext_thread_pivot",
    "gate_cold_contact_cross_thread_pivot",
    "gate_style_drift", "gate_infra_drift", "gate_composite_drift", "gate_mailbox_surprise",
    "gate_buried_alert", "gate_saas_novelty", "gate_changed_anchor", "gate_unanchored_iban",
    "gate_impersonation", "gate_body_truncated_phase1", "gate_inspection_incomplete",
    "gate_cross_domain_reply_to", "gate_cold_attachment_open",
)

CHECKS = frozenset({
    "gate_high_risk", *SOFT_GATES, "investigator_upgrade", "investigator_lowering",
    "investigator_validation", "lowering_guard", "lowering_proof", "payment_relationship",
    "local_lowering", "two_way_lowering", "signed_list_lowering", "second_opinion",
    "opinion_lowering", "opinion_escalation", "investigator_refetch", "investigator_inspection",
    "stage2_payment_reassessment",
})
REASONS = frozenset({
    "gate_matched", "gate_not_matched", "already_decided", "not_applicable",
    "bulk", "human_trusted", "mature_contact", "routine_paid_service", "routine_billing", "no_sensitive_ask",
    "ask_seen_before", "baseline_missing", "baseline_insufficient", "input_missing",
    "comparison_met", "comparison_not_met", "relationship_established",
    "local_proof", "local_proof_unavailable", "shape_marker", "signed_list", "two_way_contact",
    "learned_spam", "disabled", "opinion_unavailable", "opinion_invalid", "opinion_undecided",
    "opinion_received", "opinion_clear", "opinion_escalate", "low_confidence",
    "automatic", "human_requested", "retry", "retry_exhausted", "outbox_conflict", "lease_expired", "stale_hold",
    "malformed_json", "truncated", "message_unavailable", "review_failed",
    "invalid_confidence", "inspection_not_flagged", "dark_mode", "passive_iban", "policy_preset",
    "stage2_payment_cleared", "stage2_payment_retained",
}) | review_metrics.ENUMS["contract_reason"] | review_metrics.ENUMS["contract_outcome"] | (
    review_metrics.ENUMS["blocked_reason"] | review_metrics.ENUMS["action_reason"]
)
TRANSITIONS = frozenset({
    "investigator_decision", "investigation_start", "investigation_retry", "investigation_dispatch",
    "investigation_effect", "investigation_outbox", "opinion_recommendation",
})


def match(name, matched, *, missing=False, **fields):
    """Distinguish a negative comparison from absent inputs."""
    from . import decision_trace as trace
    if matched:
        trace.check(name, "triggered", "gate_matched", **fields)
    elif missing:
        trace.check(name, "insufficient_evidence", "input_missing", **fields)
    else:
        trace.check(name, "no_match", "gate_not_matched", **fields)


def comparison(name, met, confidence, threshold, comparison="ge", **fields):
    from . import decision_trace as trace
    trace.check(name, "triggered" if met else "no_match",
                "comparison_met" if met else "comparison_not_met",
                confidence=confidence, threshold=threshold, comparison=comparison, met=met, **fields)


def guard(reason, blocked):
    """Observe an already evaluated guard, preserving its original short circuit."""
    from . import decision_trace as trace
    blocked = bool(blocked)
    trace.check("lowering_guard", "triggered" if blocked else "no_match", reason)
    return blocked
