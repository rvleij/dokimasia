"""Fixed vocabulary for intake telemetry. Reasons, prompts and provider text stay out."""

from functools import wraps

from . import review_metrics

_LEVELS = frozenset({"safe", "review", "suspicious", "phishing"})

ENUMS = {
    "verdict": _LEVELS,
    "floor": _LEVELS,
    "action": frozenset({"none", "flag_only", "flag_and_move"}),
    "opinion": frozenset({"legitiem", "onbeslist", "verdacht"}),
    "att_statuses": frozenset({
        "ok", "no_text", "active_content", "external_resource", "limit", "encrypted", "invalid",
        "unsupported", "invalid_output", "timeout", "sandbox_failed", "sandbox_unavailable",
        "invalid_request", "extractor_unavailable", "busy", "budget_exceeded", "disabled",
        "attachment_count_limit", "image_count_limit", "ocr_timeout",
    }),
    "blocker": review_metrics.ENUMS["blocked_reason"] | frozenset({
        "disabled", "learned_spam", "local_proof", "inspection", "audit_failed", "low_confidence",
    }),
    "gates": frozenset({
        "human_requested", "high_risk_phase1", "phase1_review", "low_confidence_safe", "ask_non_mature",
        "sender_first_time_sensitive_ask", "ask_sparse_mature", "thread_pivot:cc_drop",
        "thread_pivot:partial_cc_drop", "thread_pivot:dormant_revival", "thread_pivot:participant_shift",
        "thread_pivot:ask_escalation", "thread_pivot:thread_channel_shift",
        "pretext_thread_pivot", "cold_contact_cross_thread_pivot",
        "sender_style_drift", "infra_drift", "composite_behavioral_drift",
        "mailbox_ask_surprise", "flood_buried_alert_candidate", "abused_saas_novelty",
        "payment_anchor_changed", "unanchored_or_changed_iban", "identity_impersonation",
        "body_truncated_phase1", "inspection_incomplete",
        "cross_domain_reply_to", "cold_attachment_open_limited",
    }),
    "signals": frozenset({
        "dmarc_fail", "brand_dmarc_fail", "spf_fail_dkim_not_pass", "missing_auth_results",
        "own_address_spoof", "foreign_authenticated_sender", "rspamd_threshold", "brand_mismatch",
        "lookalike_domain", "lookalike_domain_soft", "freemail_reply_to", "cross_domain_reply_to",
        "punycode_link", "shortened_link",
        "link_text_mismatch", "opaque_click_wrapper",
        "virustotal_malicious", "risky_attachment", "mime_divergence", "thread_previously_flagged",
        "human_blocked", "nieuwe_vorm", "intentie_verschuiving", "antwoordpatroon_gebroken",
        "slapend", "eerste_contact", "own_domain_deviation", "payment_iban_changed", "disposable_email",
        "public_intel_url_exact", "public_intel_corroborated_host",
        "openphish_multi_tenant_host", "openphish_host", "infra_tone_drift", "qr_lookalike_domain",
        "qr_punycode_domain", "qr_link", "prompt_injection_suspected", "hidden_html_text",
        "personal_display_impersonation", "personal_domain_lookalike", "thread_cc_drop",
        "thread_partial_cc_drop", "thread_dormant_revival", "thread_participant_shift",
        "thread_channel_shift", "sender_style_drift", "weaponized_attachment_active_content",
        "ocr_lookalike_domain", "ocr_link_host", "attachment_external_link", "pdf_uri_external",
        "svg_external_link", "ics_external_link", "office_external_link", "abused_saas_novelty",
        "community_tactic_match", "callback_phishing_candidate", "flood_buried_alert_candidate",
        "composite_behavioral_drift", "inspection_limit", "inspection_disabled", "inspection_attachment",
        "inspection_model", "inspection_investigation", "off_channel", "rdap_young", "mailbox_ask_surprise",
        "sender_first_time_sensitive_ask", "public_tactic_memory", "tactic_memory",
        "foreign_brand_dkim_fail", "url_userinfo", "url_ip_host", "mixed_script_display",
        "lead_link_content_split",
    }),
}


def gate_codes(gate):
    """Retain named pivots, stripping any free-form or model-derived suffix."""
    codes = []
    for reason in (gate or {}).get("reasons") or ():
        if isinstance(reason, str):
            code = reason if reason in ENUMS["gates"] else reason.partition(":")[0]
            if code in ENUMS["gates"]:
                codes.append(code)
    return codes


def timed_lookup(stage):
    """Record the cache outcome at the lookup boundary, including early exits."""
    def decorate(fn):
        @wraps(fn)
        def lookup(*args, **kwargs):
            from . import telemetry
            with telemetry.span(stage) as step:
                result = fn(*args, **kwargs)
                metrics = {"cached": bool(result.get("cached"))}
                outcome = "ok"
                if result.get("reason") == "quota":
                    outcome = "limit"
                elif stage == "rdap" and result.get("reason") in ("unsupported_tld", "shared_platform_host"):
                    outcome = "skipped"
                elif stage == "rdap" and result.get("status") == "registered_no_age":
                    outcome = "partial"
                elif stage == "rdap" and result.get("status") != "ok":
                    outcome = "unavailable"
                elif stage == "web_verify":
                    metrics["verified"] = bool(result.get("verified"))
                    if result.get("reason") in (
                        "invalid_iban", "auth_not_passed", "non_public_domain", "canonical_fetch_disabled",
                    ):
                        outcome = "blocked"
                    elif not metrics["verified"] and result.get("reason") != "not_found":
                        outcome = "unavailable"
                elif stage == "passive_intel":
                    if not result.get("public"):
                        outcome = "skipped"
                    elif (result.get("ct") or {}).get("ct_status") not in ("ok", "not_found"):
                        outcome = "partial"
                step.finish(outcome, **metrics)
                return result
        return lookup
    return decorate
