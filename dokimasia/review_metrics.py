"""Public metadata vocabulary for the investigator and single-writer review loops.

Keep this independent of the worker imports. Only stable codes are admissible,
never tool arguments, evidence, proof dictionaries or IMAP response strings.
"""

ENUMS: dict[str, frozenset[str]] = {
    "tool": frozenset({
        "get_thread_history", "get_sender_history", "get_org_peer_history",
        "search_mailbox_body", "get_baselines_and_payments", "get_passive_domain_intel",
        "verify_sender_website_iban", "query_web_entity", "ask_external_agent",
    }),
    "contract_outcome": frozenset({
        "upgrade", "no_change", "soft_clear", "iban_verified_clear", "keep_human", "fallback_alert",
    }),
    "upgrade_basis": frozenset({
        "review", "suspicious", "uncorroborated", "prior_suspicious",
        "known_threat", "payment_change", "impersonation", "deceptive_link", "reply_redirect",
    }),
    "contract_reason": frozenset({
        "investigator_error", "investigator_upgrade", "low_confidence_upgrade_ignored",
        "confirmed_safe", "phase1_confirmed", "inspection_incomplete", "elevated_phase1_level",
        "hard_signal_floor", "rdap_young_domain", "ct_young_with_ask", "public_intel_match",
        "learned_spam_floor", "insufficient_confidence", "payment_anchor_changed",
        "impersonation_guard_blocked", "iban_website_proof_verified", "unverified_or_changed_iban",
        "sent_solicitation_proof", "org_baseline_corroboration", "passive_domain_aged_corroboration",
        "lookalike_unproven_domain", "impersonation_unproven_sender", "ai_lowering_allowed",
        "no_deterministic_lowering_contract",
    }),
    "blocked_reason": frozenset({
        "elevated_level", "hard_signal", "young_domain", "changed_iban", "invoice_anomaly",
        "unanchored_iban", "payment_spam_score", "payment_attachment_unreadable",
        "external_payment_link", "credentials_requested", "personal_data_requested",
        "off_channel_requested", "manual_payment_request", "payment_request",
        "payment_request_unknown_sender", "public_intel_match", "sender_auth_unverified",
    }),
    "recheck_reason": frozenset({
        "ocr_timeout", "timeout", "budget_exceeded", "limit", "invalid_output",
        "sandbox_failed", "sandbox_unavailable", "extractor_unavailable", "no_text",
        "disabled", "exception",
    }),
    "intent": frozenset({"deep_investigate", "junk", "hold", "unflag_restore"}),
    "profile_effect": frozenset({"flag", "move", "spam_to_junk", "restore_inbox"}),
    "operation": frozenset({"flag", "copy", "cleanup", "expunge", "checked", "move", "restore"}),
    "action_reason": frozenset({
        "human_flag_preserved", "already_seen_flagged_only", "forbidden_target",
        "no_imap_change", "catchup_observe_only", "profile_card_only", "profile_outbox_halted",
        "profile_trusted_sender", "profile_human_hold", "profile_guard_unavailable",
        "uidvalidity_mismatch", "message_not_in_inbox", "message_id_mismatch",
        "preserved_existing_flag", "condstore_modified", "flag_rejected", "folder_create_failed",
        "copy_unverified_flagged_only", "copied_expunge_uncertain", "missing_mid_flagged_only",
        "flagged_already_seen", "labelled_already_seen", "labelled_missing_mid",
        "flagged", "labelled", "moved", "imap_error", "checked", "checked_refused",
        "checked_disabled", "checked_uidvalidity_mismatch", "checked_not_in_inbox",
        "checked_message_id_mismatch", "checked_imap_error",
        "spam_folder_unresolved", "refused_trash", "select_failed", "unknown_action", "ambiguous",
        "junk_select_failed", "gone", "expunge_refused", "move_failed", "not_found",
        "already_there", "no_target", "flag_failed", "locate_failed", "vanished", "copy_failed",
        "copy_unverified", "expunge_unverified", "no_change", "no_flags", "not_dokimasia_owned",
        "not_quarantine_folder", "forbidden_source", "missing_message_id", "investigator_unavailable",
        "investigator_not_installed", "mail_not_found", "investigator_already_exists",
        "policy_stopped", "source_conflict", "source_unbound", "protected_contact", "risk_veto",
        "grant_not_current", "move_not_enabled", "human_hold", "source_not_verified", "flag_verified",
        "ack_unknown", "existing_human_flag", "source_deleted", "conditional_flags_unavailable",
        "flags_changed", "store_rejected", "move_readback_unavailable", "moved_verified",
        "source_not_confirmed", "copy_not_verified", "copyuid_unverified", "target_alias_conflict",
        "cleanup_store_not_confirmed", "manual_move_verified", "manual_readback_unavailable",
        "manual_cleanup_unconfirmed", "manual_copy_unconfirmed", "manual_target_conflict",
        "manual_preflight_unverified", "manual_source_unverified", "manual_copyuid_unverified",
        "manual_target_unverified", "manual_gate_closed", "manual_question_changed",
        "manual_identity_invalid", "manual_restore_source_unbound", "manual_source_unbound",
    }),
}
