-- Migration 005: Portal v2 Observability — least-privilege SECURITY BARRIER view
-- for dokimasia.domain_style_profile (#37) and v2 evidence keys in
-- dokimasia.portal_mail_stream and dokimasia.decision_mail_explanation
-- (#35, #36, #38).
--
-- Safe to run on fresh databases (after 001–004) and safe to re-run idempotently.
-- Zero raw OCR text, raw phone numbers, or raw email bodies are exposed.

-- 1. Least-privilege SECURITY BARRIER view for organization domain style profiles (#37)
CREATE OR REPLACE VIEW dokimasia.portal_domain_style_profiles WITH (security_barrier='true') AS
SELECT dsp.mailbox,
       dsp.registrable_domain,
       dsp.typical_link_domains,
       dsp.typical_attach_types,
       dsp.dkim_selectors,
       dsp.relay_domains,
       dsp.mailer_families,
       dsp.ask_counts,
       dsp.sample_n,
       dsp.updated_at
FROM dokimasia.domain_style_profile dsp;

REVOKE ALL ON TABLE dokimasia.portal_domain_style_profiles FROM PUBLIC;

-- 2. Recreate dokimasia.portal_mail_stream with v2 non-PII evidence keys
-- Exact column list, order, types, and WHERE from deploy/sql/001-baseline.sql
CREATE OR REPLACE VIEW dokimasia.portal_mail_stream WITH (security_barrier='true') AS
SELECT m.mailbox,
    m.uidvalidity,
    m.uid,
    m.first_seen,
    m.from_addr,
    m.from_domain,
    m.subject,
    m.verdict,
    m.confidence,
    m.category,
    m.model,
    m.latency_ms,
    d.id AS decision_id,
    d.status AS decision_status,
    d.choice AS decision_choice,
    NULLIF(jsonb_strip_nulls(jsonb_build_object(
        'floor', (e.data -> 'floor'::text),
        'hard', (e.data -> 'hard'::text),
        'hard_hits', (e.data -> 'hard_hits'::text),
        'hits', (e.data -> 'hits'::text),
        'raises', (e.data -> 'raises'::text),
        'signal_codes', (e.data -> 'signal_codes'::text),
        'display_risk', (e.data -> 'display_risk'::text),
        'profile_relation', (e.data -> 'profile_relation'::text),
        'virustotal', (e.data -> 'virustotal'::text),
        'public_intel', (e.data -> 'public_intel'::text),
        'tactic_matches', (e.data -> 'tactic_matches'::text),
        'infra_drift', (e.data -> 'infra_drift'::text),
        'style_drift', (e.data -> 'style_drift'::text),
        'thread_pivot', (e.data -> 'thread_pivot'::text),
        'hidden_content', (e.data -> 'hidden_content'::text),
        'abused_saas_hosts', (e.data -> 'abused_saas_hosts'::text),
        'maturity_tier', (e.data -> 'maturity_tier'::text),
        'qr_hosts', (e.data -> 'qr_hosts'::text),
        'qr_hosts_first_party', (e.data -> 'qr_hosts_first_party'::text),
        'attachment_link_hosts', (e.data -> 'attachment_link_hosts'::text),
        'attachment_active_content', (e.data -> 'attachment_active_content'::text),
        'community_tactic_hits', (e.data -> 'community_tactic_hits'::text),
        'investigator_gate', (e.data -> 'investigator_gate'::text),
        'bill_warning_code', (e.data -> 'bill_warning_code'::text),
        'rdap', (e.data -> 'rdap'::text),
        'ocr_used', (e.data -> 'ocr_used'::text),
        'ocr_link_hosts', (e.data -> 'ocr_link_hosts'::text),
        'ocr_lookalike_domains', (e.data -> 'ocr_lookalike_domains'::text),
        'callback_phishing', (e.data -> 'callback_phishing'::text),
        'composite_drift', (e.data -> 'composite_drift'::text),
        'flood_buried_alert', (e.data -> 'flood_buried_alert'::text),
        'mailbox_flood', (e.data -> 'mailbox_flood'::text),
        'flood_suppressed_push', (e.data -> 'flood_suppressed_push'::text)
    )), '{}'::jsonb) AS measured
FROM ((dokimasia.mail m
    LEFT JOIN LATERAL ( SELECT "dec".id,
            "dec".status,
            "dec".choice
           FROM dokimasia.decision "dec"
          WHERE (("dec".mailbox = m.mailbox) AND ("dec".kind = 'mail'::text) AND ("dec".source_id = (((m.uidvalidity)::text || ':'::text) || (m.uid)::text)))
          ORDER BY "dec".id DESC
         LIMIT 1) d ON (true))
    CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) e)
WHERE (m.status = 'classified'::text);

REVOKE ALL ON TABLE dokimasia.portal_mail_stream FROM PUBLIC;

-- 3. Recreate dokimasia.decision_mail_explanation with v2 non-PII evidence keys
-- Exact column list, order, types, and JOIN from deploy/sql/001-baseline.sql
CREATE OR REPLACE VIEW dokimasia.decision_mail_explanation WITH (security_barrier='true') AS
SELECT d.id,
    d.mailbox,
    m.verdict AS model_verdict,
    m.category,
    CASE
        WHEN (split_part(m.reasons, E'\n'::text, 1) ~ '^SPF/DKIM/DMARC pass en Rspamd-score -?[0-9]+(\.[0-9]+)?; geen phishing-symbool\.$'::text) THEN split_part(m.reasons, E'\n'::text, 1)
        ELSE NULL::text
    END AS model_reasons,
    NULLIF(jsonb_strip_nulls(jsonb_build_object(
        'raises', (e.data -> 'raises'::text),
        'hits', (e.data -> 'hits'::text),
        'floor', (e.data -> 'floor'::text),
        'hard', (e.data -> 'hard'::text),
        'signal_codes', (e.data -> 'signal_codes'::text),
        'display_risk', (e.data -> 'display_risk'::text),
        'model_contact', jsonb_build_object('asks_for', (e.data #> '{model_contact,asks_for}'::text[])),
        'campaign_metadata', jsonb_build_object('shape', (e.data #> '{campaign_metadata,shape}'::text[])),
        'virustotal', (e.data -> 'virustotal'::text),
        'public_intel', (e.data -> 'public_intel'::text),
        'tactic_matches', (e.data -> 'tactic_matches'::text),
        'infra_drift', (e.data -> 'infra_drift'::text),
        'style_drift', (e.data -> 'style_drift'::text),
        'thread_pivot', (e.data -> 'thread_pivot'::text),
        'hidden_content', (e.data -> 'hidden_content'::text),
        'abused_saas_hosts', (e.data -> 'abused_saas_hosts'::text),
        'maturity_tier', (e.data -> 'maturity_tier'::text),
        'qr_hosts', (e.data -> 'qr_hosts'::text),
        'qr_hosts_first_party', (e.data -> 'qr_hosts_first_party'::text),
        'attachment_link_hosts', (e.data -> 'attachment_link_hosts'::text),
        'attachment_active_content', (e.data -> 'attachment_active_content'::text),
        'community_tactic_hits', (e.data -> 'community_tactic_hits'::text),
        'investigator_gate', (e.data -> 'investigator_gate'::text),
        'bill_warning_code', (e.data -> 'bill_warning_code'::text),
        'rdap', (e.data -> 'rdap'::text),
        'ocr_used', (e.data -> 'ocr_used'::text),
        'ocr_link_hosts', (e.data -> 'ocr_link_hosts'::text),
        'ocr_lookalike_domains', (e.data -> 'ocr_lookalike_domains'::text),
        'callback_phishing', (e.data -> 'callback_phishing'::text),
        'composite_drift', (e.data -> 'composite_drift'::text),
        'flood_buried_alert', (e.data -> 'flood_buried_alert'::text),
        'mailbox_flood', (e.data -> 'mailbox_flood'::text),
        'flood_suppressed_push', (e.data -> 'flood_suppressed_push'::text)
    )), '{"model_contact": {}, "campaign_metadata": {}}'::jsonb) AS evidence
FROM ((dokimasia.decision d
    JOIN dokimasia.mail m ON (((d.mailbox = m.mailbox) AND (m.uidvalidity =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 1))::bigint
            ELSE NULL::bigint
        END) AND (m.uid =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 2))::bigint
            ELSE NULL::bigint
        END))))
    CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) e);

REVOKE ALL ON TABLE dokimasia.decision_mail_explanation FROM PUBLIC;

-- 4. Re-affirm least-privilege SELECT grants to dokimasia_cards
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.portal_domain_style_profiles TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.portal_mail_stream TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.decision_mail_explanation TO dokimasia_cards;
    END IF;
END $$;
