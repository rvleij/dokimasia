"""Finite intake vocabulary and projections of evidence already used by the worker.

These helpers never load history, inspect mail or call a detector. The vocabulary
is also imported at the export boundary, independently of the mail pipeline.
"""

CHECKS = frozenset({
    "self_submission", "sender_history", "thread_history", "relation_baseline",
    "attachment_coverage", "ocr_coverage", "payment_anchor", "body_coverage",
    "sender_volume", "model_validation", "model_confidence", "other_confidence",
    "payment_confidence", "offer_confidence",
    "feedback_match", "shape_relaxation", "contact_evidence", "model_novelty",
    "contact_trust", "contact_brand", "routine_payment", "routine_offer",
    "escalation", "review_gate", "inline_review", "independent_floor",
    "inline_lowering", "bill_warning", "post_model_rules",
})

TRANSITIONS = frozenset({
    "rule_recheck", "volume_floor", "contact_floor", "classification",
    "escalation", "shape_marker", "feedback", "review_hold", "inline_result",
    "gate_recheck", "review_selection", "assessment", "alert_selection",
})

REASONS = frozenset({
    "duplicate_delivery", "authenticated_bypass", "address_not_listed", "submission_unverified",
    "baseline_missing", "baseline_insufficient", "baseline_established", "history_present",
    "history_unavailable", "sender_missing", "comparison_matched", "comparison_changed",
    "account_missing", "inspection_complete", "inspection_incomplete", "inspection_failed",
    "body_limit_reached", "no_limit_reported", "criteria_not_met",
    "ocr_text_found", "ocr_no_text", "ocr_not_reported", "not_applicable", "disabled",
    "model_valid", "invalid_model", "model_error", "low_confidence", "confidence_met",
    "post_model_evidence", "inputs_unchanged", "volume_anomaly", "no_anomaly",
    "profile_missing", "profile_guard", "feedback_unavailable", "no_feedback",
    "feedback_mismatch", "new_indicators", "learned_spam", "learned_shape",
    "alternative_only", "independent_warning", "no_other_floor", "benign_shape",
    "shape_unverified", "trusted_biller", "routine_billing", "routine_newsletter",
    "inbound_support_referral",
    "sensitive_request", "paid_service", "referral", "off_channel", "freemail_claim",
    "brand_conflict", "repeat_campaign", "model_uncertain", "no_contact_evidence",
    "contact_evidence", "novelty_only", "no_warning", "rule_floor", "model_verdict",
    "model_and_floor", "high_confidence_hard", "human_trusted", "not_trusted",
    "known_campaign", "unrelated_safe", "payment_changed", "authenticated_domain",
    "trusted_sender", "local_infrastructure", "active_relation", "bulk_mail",
    "routine_category", "relation_changed", "not_personal", "no_request",
    "personal_request", "fresh_hard_evidence", "escalation", "shape_marker",
    "gate_triggered", "gate_unavailable", "investigator_disabled", "queue_unavailable",
    "queue_rejected", "gate_cleared_after_lowering", "no_gate_matched", "dark_mode",
    "awaiting_investigator", "warning_present", "inline_failed", "rdap_young",
    "ai_escalated", "human_review", "validity_missing", "audit_failed", "audited_lowering",
    "payment_outlier", "bill_account_changed", "flood_suppression", "alert_requested",
    "no_alert", "hold_released",
})


def bypass(reason):
    from . import decision_trace as trace
    trace.check("model_validation", "skipped", reason)
    trace.check("payment_anchor", "skipped", reason)
    trace.transition("review_selection", reason, queued=False)
    trace.transition("assessment", reason, action="none")


def payment_anchor(payment):
    from . import decision_trace as trace
    if not trace.enabled():
        return
    # Without a current account the comparison is undefined, even with anchors.
    status = payment.get("anchor_status")
    if "accounts" not in payment or status not in ("verified", "observed", "revoked", "missing"):
        trace.check("payment_anchor", "insufficient_evidence", "history_unavailable", baseline="unknown")
    elif not payment["accounts"]:
        trace.check("payment_anchor", "insufficient_evidence", "account_missing",
                    baseline="established" if status == "verified" else "absent")
    elif payment.get("changed"):
        trace.check("payment_anchor", "triggered", "comparison_changed", baseline="changed")
    elif status != "verified":
        trace.check("payment_anchor", "insufficient_evidence", "baseline_missing", baseline="absent")
    else:
        trace.check("payment_anchor", "no_match", "comparison_matched", baseline="matched")


def attachment_coverage(coverage, findings):
    from . import attachment_channel, decision_trace as trace
    if not trace.enabled():
        return
    statuses = {row.get("status") for row in coverage}
    if statuses & {"invalid", "invalid_output", "sandbox_failed", "sandbox_unavailable",
                   "extractor_unavailable", "invalid_request", "timeout", "ocr_timeout"}:
        trace.check("attachment_coverage", "error", "inspection_failed")
    elif statuses == {"disabled"}:
        trace.check("attachment_coverage", "skipped", "disabled")
    elif attachment_channel.has_blocking_coverage_gap(coverage) or findings.get("budget_exceeded"):
        trace.check("attachment_coverage", "insufficient_evidence", "inspection_incomplete")
    elif coverage or findings.get("ocr_used"):
        trace.check("attachment_coverage", "no_match", "inspection_complete")
    else:
        trace.check("attachment_coverage", "skipped", "not_applicable")

    # A transport timeout does not establish that the OCR engine ran.
    if "ocr_timeout" in statuses:
        trace.check("ocr_coverage", "error", "inspection_failed")
    elif findings.get("ocr_used"):
        if findings.get("ocr_text_excerpt"):
            trace.check("ocr_coverage", "triggered", "ocr_text_found")
        else:
            trace.check("ocr_coverage", "no_match", "ocr_no_text")
    elif statuses == {"disabled"}:
        trace.check("ocr_coverage", "skipped", "disabled")
    elif coverage or findings.get("ocr_timed_out"):
        trace.check("ocr_coverage", "insufficient_evidence", "ocr_not_reported")
    else:
        trace.check("ocr_coverage", "skipped", "not_applicable")


def relation_baseline(available, relation):
    from . import decision_trace as trace
    if not trace.enabled():
        return
    if not available:
        trace.check("relation_baseline", "skipped", "history_unavailable", baseline="unknown")
        return
    counts = (relation or {}).get("counts", relation)
    if not isinstance(counts, dict) or counts.get("status") == "telling_verouderd":
        trace.check("relation_baseline", "insufficient_evidence", "history_unavailable", baseline="unknown")
        return
    inbound, outbound = counts.get("in_n", 0), counts.get("out_n", 0)
    if type(inbound) is not int or type(outbound) is not int:
        trace.check("relation_baseline", "insufficient_evidence", "history_unavailable", baseline="unknown")
    elif inbound + outbound == 0:
        trace.check("relation_baseline", "insufficient_evidence", "baseline_missing", baseline="absent")
    elif inbound + outbound < 2:
        trace.check("relation_baseline", "insufficient_evidence", "baseline_insufficient", baseline="insufficient")
    else:
        trace.check("relation_baseline", "triggered", "baseline_established", baseline="established")


def classification_reason(model, floor, level, *, invalid=False):
    """Explain a computed level, without consulting the high-risk checks again."""
    if not level:
        return "no_warning"
    if level > model and level > floor:
        return "high_confidence_hard"
    if floor > model:
        return "rule_floor"
    if invalid:
        return "invalid_model"
    return "model_and_floor" if floor == model else "model_verdict"
