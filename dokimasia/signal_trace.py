"""Rule diagnostics use fixed signal codes, never localized hits or evidence values."""

from .pipeline_metrics import ENUMS

CHECKS = ENUMS["signals"] | frozenset({
    "attachment_shortened_link", "sender_deviation", "thread_changes",
})
TRANSITIONS = frozenset({"rule_floor"})
REASONS = CHECKS | frozenset({
    "raised_floor", "supporting_signal", "observation_only", "criteria_not_met",
    "rspamd_covered", "not_brand_domain", "already_decided", "local_mta_injected",
    "below_threshold", "score_missing", "disabled", "display_name_missing",
    "verified_relay", "comparison_unavailable", "no_links", "host_missing",
    "comparison_matched", "same_brand", "first_party", "first_party_tracker",
    "trusted_link_host", "trusted_sister_domain", "anchor_missing", "input_unavailable",
    "lookup_unavailable", "no_detections", "human_trusted", "baseline_missing",
    "benign_shape", "recent_own_domain_floor", "counts_only", "no_deviation_reported",
    "trusted_sender", "no_detection_reported", "no_eligible_collision", "reviewed_pair", "own_authenticated",
    "mature_known_sender", "no_collision_reported", "no_eligible_domains", "established_domain",
    "sender_ineligible", "inspection_incomplete", "no_external_hosts", "known_hosts",
    "account_missing", "baseline_insufficient", "bulk_mail", "auth_unavailable", "auth_passed",
})


def auth_negative(code, status):
    from . import decision_trace as trace
    if status == "pass":
        trace.check(code, "no_match", "auth_passed")
    elif status in ("none", "temperror", "permerror"):
        trace.check(code, "insufficient_evidence", "auth_unavailable")
    else:
        trace.check(code, "no_match", "criteria_not_met")


def deviation_not_raised(candidates, trusted):
    from . import decision_trace as trace
    if not trace.enabled():
        return
    if not candidates:
        trace.check("sender_deviation", "no_match", "observation_only")
    elif trusted:
        trace.check("sender_deviation", "suppressed", "human_trusted", signals=candidates)
    else:
        # raising_devs has just excluded these on its only other gate.
        trace.check("sender_deviation", "insufficient_evidence", "baseline_insufficient",
                    baseline="insufficient", signals=candidates)


def payment_not_raised(payment):
    from . import decision_trace as trace
    if not trace.enabled():
        return
    code = "payment_iban_changed"
    if type(payment) is not dict or type(payment.get("accounts")) not in (list, tuple):
        trace.check(code, "skipped", "input_unavailable")
    elif type(payment.get("anchor_status")) is not str:
        trace.check(code, "insufficient_evidence", "comparison_unavailable")
    elif not payment["accounts"]:
        trace.check(code, "insufficient_evidence", "account_missing",
                    baseline="established" if payment["anchor_status"] == "verified" else "absent")
    elif payment.get("anchor_status") == "missing":
        trace.check(code, "insufficient_evidence", "baseline_missing", baseline="absent")
    elif payment.get("anchor_status") == "verified" and payment.get("changed") is False:
        trace.check(code, "no_match", "comparison_matched", baseline="matched")
    else:
        trace.check(code, "insufficient_evidence", "comparison_unavailable")


def style_not_raised(style):
    from . import decision_trace as trace
    if not trace.enabled():
        return
    code = "sender_style_drift"
    if type(style) is not dict:
        trace.check(code, "skipped", "input_unavailable")
        return
    from .conversation import MIN_STYLE_SAMPLES
    if type(style.get("sample_n")) is not int:
        trace.check(code, "insufficient_evidence", "comparison_unavailable")
    elif style["sample_n"] == 0:
        trace.check(code, "insufficient_evidence", "baseline_missing", baseline="absent")
    elif style["sample_n"] < MIN_STYLE_SAMPLES:
        trace.check(code, "insufficient_evidence", "baseline_insufficient", baseline="insufficient")
    else:
        trace.check(code, "no_match", "no_deviation_reported")


def soft_suppressed(code, bulk, trusted):
    from . import decision_trace as trace
    trace.check(code, "suppressed", "bulk_mail" if bulk else
                "human_trusted" if trusted else "own_authenticated")
