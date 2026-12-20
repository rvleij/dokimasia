-- A message can fail before mark_seen, and IMAP UIDVALIDITY changes remove old
-- mail rows. Never link diagnostic history by UID alone or cascade from mail.
CREATE TABLE IF NOT EXISTS dokimasia.analysis_message (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL CHECK (uidvalidity > 0),
    uid bigint NOT NULL CHECK (uid > 0),
    UNIQUE (mailbox, uidvalidity, uid)
);
CREATE TABLE IF NOT EXISTS dokimasia.analysis_run (
    id uuid PRIMARY KEY,
    message_id bigint NOT NULL REFERENCES dokimasia.analysis_message(id) ON DELETE CASCADE,
    parent_id uuid REFERENCES dokimasia.analysis_run(id) ON DELETE SET NULL,
    job_id bigint,
    attempt int,
    kind text NOT NULL,
    trigger_code text NOT NULL,
    started_at timestamptz NOT NULL,
    duration_ms bigint CHECK (duration_ms >= 0),
    outcome text NOT NULL,
    version text NOT NULL,
    partial boolean NOT NULL DEFAULT true
);
CREATE INDEX IF NOT EXISTS analysis_history ON dokimasia.analysis_run(message_id, started_at);
CREATE INDEX IF NOT EXISTS analysis_expiry ON dokimasia.analysis_run(started_at);
CREATE INDEX IF NOT EXISTS analysis_parent ON dokimasia.analysis_run(parent_id);
CREATE TABLE IF NOT EXISTS dokimasia.analysis_event (
    run_id uuid NOT NULL REFERENCES dokimasia.analysis_run(id) ON DELETE CASCADE,
    seq int NOT NULL CHECK (seq BETWEEN 1 AND 256),
    stage text NOT NULL,
    outcome text NOT NULL,
    offset_ms bigint NOT NULL CHECK (offset_ms >= 0),
    duration_ms bigint CHECK (duration_ms >= 0),
    metrics jsonb NOT NULL CHECK (jsonb_typeof(metrics) = 'object'
                                   AND octet_length(metrics::text) <= 8192),
    PRIMARY KEY (run_id, seq)
);
REVOKE ALL ON dokimasia.analysis_message, dokimasia.analysis_run, dokimasia.analysis_event
    FROM PUBLIC;

CREATE OR REPLACE VIEW dokimasia.portal_analysis_runs WITH (security_barrier=true) AS
SELECT m.id AS ref, m.mailbox, m.uidvalidity, m.uid, r.id AS run_id,
       r.kind, r.trigger_code, r.started_at, r.duration_ms, r.outcome, r.version,
       r.partial, r.attempt, r.parent_id
FROM dokimasia.analysis_message m JOIN dokimasia.analysis_run r ON r.message_id=m.id;

CREATE OR REPLACE VIEW dokimasia.portal_analysis_events WITH (security_barrier=true) AS
SELECT m.mailbox, r.started_at, r.kind, r.run_id, e.seq, e.stage, e.outcome,
       e.offset_ms, e.duration_ms, e.metrics
FROM dokimasia.analysis_message m
JOIN (SELECT id AS run_id, message_id, kind, started_at FROM dokimasia.analysis_run) r
    ON m.id=r.message_id
JOIN dokimasia.analysis_event e ON e.run_id=r.run_id;

-- Never expose actors, effect text, profile payloads or free-form audit results.
CREATE OR REPLACE VIEW dokimasia.portal_analysis_decisions WITH (security_barrier=true) AS
SELECT m.id AS ref, m.mailbox, a.occurred_at, a.id AS seq,
    CASE WHEN a.choice IN ('review_valid','review_valid_anchor','review_valid_learn','review_valid_no_learn',
         'review_valid_link_host','review_valid_sister_domain','review_self','restore_inbox',
         'deep_investigate','review_spam','review_legitimate',
         'review_unsure','review_safe','review_phishing','review_suspicious',
         'junk','hold','unflag_restore','legitimate','spam','phishing','unsure')
         THEN a.choice ELSE 'other' END AS choice,
    CASE WHEN a.result IN ('queued','accepted','learned','anchored','link_host_approved',
         'sister_domain_approved','recorded','rejected','expired','no_effect','failed')
         THEN a.result ELSE 'other' END AS result
FROM dokimasia.analysis_message m JOIN dokimasia.decision_audit a
ON a.mailbox=m.mailbox AND a.kind='mail' AND a.source_id=m.uidvalidity::text||':'||m.uid::text
JOIN dokimasia.decision d ON d.id=a.decision_id AND d.mailbox=a.mailbox AND d.kind=a.kind
 AND d.source_id=a.source_id AND (d.answered_at IS NOT NULL OR a.choice='deep_investigate');
REVOKE ALL ON dokimasia.portal_analysis_runs, dokimasia.portal_analysis_events,
    dokimasia.portal_analysis_decisions FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dokimasia_cards') THEN
        GRANT SELECT ON dokimasia.portal_analysis_runs, dokimasia.portal_analysis_events,
            dokimasia.portal_analysis_decisions TO dokimasia_cards;
    END IF;
END $$;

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
        'ocr_timed_out', (e.data -> 'ocr_timed_out'::text),
        'attachment_budget_exceeded', (e.data -> 'attachment_budget_exceeded'::text),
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
        'ocr_timed_out', (e.data -> 'ocr_timed_out'::text),
        'attachment_budget_exceeded', (e.data -> 'attachment_budget_exceeded'::text),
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
