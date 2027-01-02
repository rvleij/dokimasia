"""Finite vocabularies shared by the recorder and the public export boundary."""
import re
from itertools import permutations

from . import fp_domains, pipeline_metrics, review_metrics


def codes(names):
    return frozenset(names.split())


KINDS = codes('initial investigation recovery outbox card_intent profile_action human action')
TRIGGERS = codes('live catchup retry automatic human human_requested lease_expired stale_hold reconciliation outbox')
STAGES = codes('''
    fetch parse duplicate_check correspondent thread_lookup body attach baseline virustotal
    public_intel enrich rules embedding_lookup prompt llm classifier_attempt structured_attempt
    opinion_attempt trigger imap_context flag_investigation dns rdap second_opinion lowering
    action copy_verify expunge_verify checked cname db verdict enqueue passive_intel web_verify
    attachment ocr_page queue_wait lease_recovery refetch ocr_recheck investigator_model
    investigator_tool evidence_contract investigator_outbox mailbox_action verification
    card_intent profile_action decision job_status decision_context decision_transition check
''')
OCR_FAILURES = codes('timeout cpu_limit rc_nonzero no_binary oversized render_err')
OUTCOMES = OCR_FAILURES | codes('''
    triggered no_match suppressed insufficient_evidence not_eligible no_learning
    running ok error skipped unavailable invalid truncated blocked duplicate bypass partial
    isolated safe review suspicious phishing retry failed applied uncertain succeeded no_effect
    applying copy_verified expired message_unavailable malformed_json network_error queued
    incomplete limit encrypted unsupported invalid_output sandbox_failed sandbox_unavailable
    invalid_request no_text active_content external_resource extractor_unavailable busy
    budget_exceeded disabled attachment_count_limit image_count_limit ocr_timeout
    accepted learned anchored link_host_approved sister_domain_approved recorded rejected
''')
COUNTERS = codes('''
    size_bytes att_count att_ok att_gaps cache_hits lookup_count failures attempt tokens_in
    tokens_out level previous_level hits triggers attachment_no lock_wait_ms exec_ms total_ms
    ocr_pages ocr_ms ocr_chars page_no width height render_ms
''')
FLAGS = codes('''
    cached ocr_used ocr_timed_out budget_exceeded hard retry escalated queued held lowered verified
    flagged moved copied checked incomplete matched ocr_attempted qr_failed links_failed hold_alert
    recovered labelled alert_emitted has_text dkim_aligned
''')
AUTH_STATES = codes('pass fail none temperror permerror other')
ENUMS = {
    'blocked_reasons': review_metrics.ENUMS['blocked_reason'] | codes('''
        inspection_incomplete elevated_phase1_level hard_signal_floor rdap_young_domain
        ct_young_with_ask learned_spam_floor insufficient_confidence payment_anchor_changed
        impersonation_guard_blocked unverified_or_changed_iban lookalike_unproven_domain
        impersonation_unproven_sender identity_dmarc_unverified identity_domain_unavailable
        identity_domain_shared paid_service_requested third_party_referral_requested
        attachment_open_requested payment_requested iban_uncertain iban_proof_mismatch low_confidence
    '''),
    'evidence_routes': frozenset(
        f'{route}_{state}'
        for route in ('iban_website', 'iban_context', 'sent', 'org_baseline', 'aged_domain', 'ai_lowering', 'grounded_ai')
        for state in ('evaluated', 'success', 'unavailable', 'unnecessary')
    ),
    'mailbox_effects': codes('''
        warning_held warning_removed warning_unchanged no_warning checked_applied checked_disabled
        checked_refused human_flag_preserved human_decision_preserved warning_superseded
        ownership_unproven observe_only mailbox_unavailable
        profile_restricted identity_mismatch message_missing imap_error dark_mode partial_clear
    '''),
    'incomplete_reasons': codes('''
        phase1_incomplete payload_incomplete legacy_snapshot snapshot_version_mismatch
        links_truncated link_occurrences_truncated soft_limit attachment_gap model_invalid
        payment_incomplete payment_body_truncated unknown_accounts_clipped signal_codes_clipped
        payment_links_clipped payment_link_text_clipped links_clipped link_text_clipped
        link_history_invalid payment_context_mismatch signal_mismatch delivery_digest_mismatch
        auth_mismatch ocr_recheck_failed ocr_text_missing pdf_text_missing
    '''),
    'link_mismatch_reasons': codes('''
        duplicate_label_conflict unwrapped_conflict foreign_brand known_esp_third_party
        multi_tracker dmarc_unverified sensitive_term suspicious_tail cross_domain_reply
        coverage_incomplete shortener_or_multitenant other_mismatch
    '''),
    'tracker_decisions': fp_domains.TRACKER_DECISIONS,
    'collision_decisions': fp_domains.COLLISION_DECISIONS,
    'invoice_data': codes('absent placeholder substantive'),
    'auth_requirement': codes('either both local'),
    'auth_stamp': codes('absent unmatched matched'),
    'dkim_state': AUTH_STATES,
    'dmarc_state': AUTH_STATES,
    'kind': codes('pdf docx xlsx pptx png jpeg svg ics other'),
    'mime_bucket': codes('signature archive office image text message audio_video risky other'),
    'ocr_langs': frozenset('+'.join(p) for n in (1, 2, 3, 4)
                           for p in permutations(('eng', 'nld', 'deu', 'fra'), n)),
    'ocr_fail_reason': OCR_FAILURES,
    'choice': codes('''deep_investigate review_spam review_legitimate review_unsure review_safe
                      review_phishing review_suspicious junk hold unflag_restore legitimate spam
                      phishing unsure review_valid review_valid_learn review_valid_once review_self review_valid_no_learn review_valid_anchor
                      review_valid_iban review_valid_link_host review_valid_sister_domain restore_inbox'''),
    **pipeline_metrics.ENUMS,
    **review_metrics.ENUMS,
    'verdict': codes('safe review suspicious phishing error'),
}


def code(value, allowed):
    return value if type(value) is str and value in allowed else 'other'


def version(value):
    return value if type(value) is str and re.fullmatch(r'v?[0-9]{1,4}(?:\.[0-9]{1,4}){2,3}', value) else 'unknown'


def metrics(raw):
    """Default-deny. Never stringify unknown objects, exception text or arbitrary keys."""
    clean = {}
    if not isinstance(raw, dict):
        return clean
    for key, value in raw.items():
        if key in COUNTERS and type(value) is int and 0 <= value <= 2**31 - 1:
            clean[key] = value
        elif key in FLAGS and type(value) is bool:
            clean[key] = value
        elif key in ENUMS and value is not None:
            if key in ('signals', 'gates', 'att_statuses', 'tracker_decisions', 'collision_decisions',
                        'blocked_reasons', 'evidence_routes', 'mailbox_effects',
                        'incomplete_reasons', 'link_mismatch_reasons') and isinstance(value, (list, tuple)):
                clean[key] = [code(item, ENUMS[key]) for item in value[:32]]
            else:
                clean[key] = code(value, ENUMS[key])
    return clean
