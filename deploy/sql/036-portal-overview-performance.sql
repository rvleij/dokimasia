-- Migration 036: Portal overview, Mail Stream, Statistics, Learning & Status query performance.
--
-- Adds targeted composite/partial btree indexes for high-volume mailboxes, recreates
-- `flag_dashboard` with an index-friendly pre-filter, and introduces four narrow views
-- (three SECURITY BARRIER + one flattened `portal_mail_stream_light`) so summary, count,
-- and pagination queries avoid lateral `decision` joins, `mail` joins, and JSONB parsing.
--
-- Least-privilege boundaries:
--   * `dokimasia_cards` (Portal): SELECT on `flag_dashboard` and the four new views only.
--   * `dokimasia_backup`: SELECT on the four new views (matching existing portal view grants).
--   * `PUBLIC`: explicitly revoked; `dokimasia_worker`, `dokimasia_ops`, and
--     `dokimasia_monitor` receive no grants (preserving migration 025 defaults).
--
-- Safe to run on fresh databases (after 001..035) and safe to re-run idempotently.

-- ---------------------------------------------------------------------------
-- 1. Targeted composite & partial indexes
-- ---------------------------------------------------------------------------

-- Matches Mail Stream ORDER BY first_seen DESC, uid DESC and 24h/7d/30d windows.
CREATE INDEX IF NOT EXISTS mail_mailbox_first_seen_uid_idx
    ON dokimasia.mail USING btree (mailbox, first_seen DESC, uid DESC)
    WHERE (status = 'classified'::text);

-- Eliminates full-table JSONB scan on mail for Overview flag stats & ?onderzoek=1.
CREATE INDEX IF NOT EXISTS mail_flag_investigation_idx
    ON dokimasia.mail USING btree (mailbox, first_seen DESC, uidvalidity DESC, uid DESC)
    WHERE (decision_evidence IS NOT NULL AND strpos(decision_evidence, '"investigation"') > 0);

-- Eliminates full 30-day JSONB scan on mail for OCR telemetry on Statistics.
CREATE INDEX IF NOT EXISTS mail_ocr_stats_idx
    ON dokimasia.mail USING btree (mailbox, first_seen DESC)
    WHERE (
        status = 'classified'::text
        AND decision_evidence IS NOT NULL
        AND (
            strpos(decision_evidence, '"ocr_') > 0
            OR strpos(decision_evidence, '"attachment_budget_exceeded"') > 0
        )
    );

-- Accelerates portal_mail_stream LATERAL latest-decision lookup per mail.
CREATE INDEX IF NOT EXISTS decision_mailbox_kind_source_id_idx
    ON dokimasia.decision USING btree (mailbox, kind, source_id, id DESC);

-- Accelerates Overview recent receipts, weekly count, and max(answered_at).
CREATE INDEX IF NOT EXISTS decision_mailbox_answered_at_idx
    ON dokimasia.decision USING btree (mailbox, answered_at DESC, id DESC)
    WHERE (status = 'answered'::text);

-- Accelerates Investigated list and 7d/30d summaries.
CREATE INDEX IF NOT EXISTS idx_investigator_job_mailbox_created
    ON dokimasia.investigator_job USING btree (mailbox, created_at DESC, job_id DESC);

-- Accelerates LATERAL latest-trace lookup per investigator job.
CREATE INDEX IF NOT EXISTS idx_investigator_trace_job_latest
    ON dokimasia.investigator_trace USING btree (job_id, trace_id DESC);

-- Matches Learning contacts sort order.
CREATE INDEX IF NOT EXISTS contact_mailbox_sort_idx
    ON dokimasia.contact USING btree (mailbox, (kind_source = 'human') DESC, last_seen DESC NULLS LAST, addr);

-- Accelerates Learning LATERAL relation snapshot lookup per contact.
CREATE INDEX IF NOT EXISTS relation_snapshot_v2_mailbox_lower_addr_idx
    ON dokimasia.relation_snapshot_v2 USING btree (mailbox, lower(addr), computed_at DESC);

-- Accelerates portal_behavior_readiness aggregation.
CREATE INDEX IF NOT EXISTS profile_behavior_event_readiness_idx
    ON dokimasia.profile_behavior_event USING btree (mailbox, kind, available_at DESC)
    WHERE (kind = ANY (ARRAY['junk_transition'::text, 'archive_kept'::text]));

-- Accelerates diagnostics.statistics() window scans and stage filters.
CREATE INDEX IF NOT EXISTS analysis_run_started_msg_idx
    ON dokimasia.analysis_run USING btree (started_at DESC, message_id, id);

CREATE INDEX IF NOT EXISTS analysis_event_stage_run_idx
    ON dokimasia.analysis_event USING btree (run_id, stage);

-- ---------------------------------------------------------------------------
-- 2. Narrow SECURITY BARRIER views
-- ---------------------------------------------------------------------------

-- Recreate flag_dashboard with exact baseline column list, adding the pre-filter
-- predicate so PostgreSQL can use mail_flag_investigation_idx.
CREATE OR REPLACE VIEW dokimasia.flag_dashboard WITH (security_barrier = true) AS
SELECT m.mailbox,
    m.subject,
    m.from_addr,
    m.first_seen,
    m.uidvalidity,
    m.uid,
    d.id AS decision_id,
    (r.report ->> 'summary'::text) AS summary,
    (r.report ->> 'verdict'::text) AS verdict,
    (r.report ->> 'outcome'::text) AS outcome,
    (r.report ->> 'rule'::text) AS rule,
    (r.report -> 'raises'::text) AS raises,
    (r.report #> '{first,reasons}'::text[]) AS initial_reasons,
    d.choice
FROM ((dokimasia.mail m
    CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN ((m.decision_evidence)::jsonb -> 'investigation'::text)
                    ELSE NULL::jsonb
                END AS report) r)
    LEFT JOIN dokimasia.decision d ON (((d.mailbox = m.mailbox) AND (d.kind = 'mail'::text) AND (d.source_id = (((m.uidvalidity)::text || ':'::text) || (m.uid)::text)) AND (d.source_version = 1))))
WHERE (
    m.decision_evidence IS NOT NULL
    AND strpos(m.decision_evidence, '"investigation"') > 0
    AND r.report IS NOT NULL
);

-- Lightweight classified-mail view with no LATERAL decision join or JSONB parsing.
-- Intentionally omits security_barrier so PostgreSQL can flatten the view and push
-- ORDER BY first_seen DESC, uid DESC LIMIT N directly into mail_mailbox_first_seen_uid_idx;
-- it projects only header/verdict columns (never reasons or decision_evidence), and
-- dokimasia_cards only executes fixed parameterized portal queries (never ad-hoc SQL),
-- while already holding SELECT on portal_mail_stream and column-level SELECT (status) on mail.
CREATE OR REPLACE VIEW dokimasia.portal_mail_stream_light AS
SELECT m.mailbox,
       m.uidvalidity,
       m.uid,
       m.first_seen,
       m.from_addr,
       m.from_domain,
       m.subject,
       m.verdict
FROM dokimasia.mail m
WHERE m.status = 'classified'::text;
ALTER VIEW dokimasia.portal_mail_stream_light RESET (security_barrier);

-- Lightweight investigator outcomes view with no join back to dokimasia.mail.
CREATE OR REPLACE VIEW dokimasia.portal_investigator_outcomes WITH (security_barrier = true) AS
SELECT j.job_id,
       j.mailbox,
       j.uidvalidity,
       j.uid,
       j.status AS job_status,
       j.created_at AS job_created_at,
       j.gate_reasons,
       t.trace_id,
       t.verdict,
       t.contract_outcome,
       t.pivot_detected,
       t.latency_ms,
       CASE WHEN jsonb_typeof(t.tool_calls) = 'array' THEN jsonb_array_length(t.tool_calls)
            ELSE 0 END AS tool_call_count
FROM dokimasia.investigator_job j
LEFT JOIN LATERAL (
    SELECT tr.trace_id,
           tr.verdict,
           tr.contract_outcome,
           tr.pivot_detected,
           tr.latency_ms,
           tr.tool_calls
    FROM dokimasia.investigator_trace tr
    WHERE tr.job_id = j.job_id
    ORDER BY tr.trace_id DESC
    LIMIT 1
) t ON true;

-- Narrow OCR/attachment-budget event view matching mail_ocr_stats_idx predicate.
CREATE OR REPLACE VIEW dokimasia.portal_mail_ocr_events WITH (security_barrier = true) AS
SELECT m.mailbox,
       m.first_seen,
       m.verdict,
       (COALESCE(e.data -> 'signal_codes', '[]'::jsonb) ? 'ocr_link_host') AS link,
       (COALESCE(e.data -> 'signal_codes', '[]'::jsonb) ? 'ocr_lookalike_domain') AS lookalike,
       (e.data -> 'ocr_used' = 'true'::jsonb) AS used,
       (e.data -> 'ocr_timed_out' = 'true'::jsonb) AS timed_out,
       (e.data -> 'attachment_budget_exceeded' = 'true'::jsonb) AS budget_exceeded
FROM dokimasia.mail m
CROSS JOIN LATERAL (
    SELECT CASE
               WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
               ELSE NULL::jsonb
           END AS data
) e
WHERE m.status = 'classified'::text
  AND m.decision_evidence IS NOT NULL
  AND (
      strpos(m.decision_evidence, '"ocr_') > 0
      OR strpos(m.decision_evidence, '"attachment_budget_exceeded"') > 0
  )
  AND e.data IS NOT NULL;

-- Narrow non-PII signals projection for Statistics signals_all_30d (no decision LATERAL).
-- Preserves exact parity with dokimasia.signals.extract_signal_tags(): legacy hits/hard_hits/raises
-- are emitted ONLY when signal_codes is NOT a JSON array.
CREATE OR REPLACE VIEW dokimasia.portal_mail_signals_light WITH (security_barrier = true) AS
SELECT m.mailbox,
       m.first_seen,
       m.verdict,
       s.signals AS measured
FROM dokimasia.mail m
CROSS JOIN LATERAL (
    SELECT CASE
               WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
               ELSE NULL::jsonb
           END AS data
) e
CROSS JOIN LATERAL (
    SELECT NULLIF(jsonb_strip_nulls(jsonb_build_object(
        'signal_codes',
            CASE WHEN jsonb_typeof(e.data -> 'signal_codes') = 'array'
                      AND jsonb_array_length(e.data -> 'signal_codes') > 0
                 THEN e.data -> 'signal_codes' END,
        'qr_hosts',
            CASE WHEN (e.data -> 'qr_hosts') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'qr_hosts' END,
        'ocr_lookalike_domains',
            CASE WHEN (e.data -> 'ocr_lookalike_domains') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'ocr_lookalike_domains' END,
        'ocr_link_hosts',
            CASE WHEN (e.data -> 'ocr_link_hosts') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'ocr_link_hosts' END,
        'callback_phishing',
            CASE WHEN jsonb_typeof(e.data -> 'callback_phishing') = 'object'
                      AND (e.data #> '{callback_phishing,matched}') = 'true'::jsonb
                 THEN e.data -> 'callback_phishing' END,
        'flood_buried_alert',
            CASE WHEN (e.data -> 'flood_buried_alert') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'flood_buried_alert' END,
        'composite_drift',
            CASE WHEN jsonb_typeof(e.data -> 'composite_drift') = 'object'
                      AND (e.data #> '{composite_drift,composite_triggered}') = 'true'::jsonb
                 THEN e.data -> 'composite_drift' END,
        'attachment_active_content',
            CASE WHEN (e.data -> 'attachment_active_content') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'attachment_active_content' END,
        'attachment_link_hosts',
            CASE WHEN (e.data -> 'attachment_link_hosts') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'attachment_link_hosts' END,
        'community_tactic_hits',
            CASE WHEN (e.data -> 'community_tactic_hits') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'community_tactic_hits' END,
        'infra_drift',
            CASE WHEN (e.data -> 'infra_drift') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'infra_drift' END,
        'rdap',
            CASE WHEN (e.data -> 'rdap') NOT IN ('null'::jsonb, 'false'::jsonb, '""'::jsonb, '[]'::jsonb, '{}'::jsonb)
                 THEN e.data -> 'rdap' END,
        'public_intel',
            CASE WHEN jsonb_typeof(e.data -> 'public_intel') = 'object'
                      AND (
                          (e.data #> '{public_intel,disposable_domain}') = 'true'::jsonb
                          OR (e.data #> '{public_intel,disposable_sender}') = 'true'::jsonb
                          OR (
                              jsonb_typeof(e.data #> '{public_intel,exact_url_matches}') = 'array'
                              AND jsonb_array_length(e.data #> '{public_intel,exact_url_matches}') > 0
                          )
                          OR (
                              jsonb_typeof(e.data #> '{public_intel,openphish_hosts}') = 'array'
                              AND jsonb_array_length(e.data #> '{public_intel,openphish_hosts}') > 0
                          )
                      )
                 THEN e.data -> 'public_intel' END,
        'tactic_matches',
            CASE WHEN jsonb_typeof(e.data -> 'tactic_matches') = 'array'
                      AND jsonb_array_length(e.data -> 'tactic_matches') > 0
                 THEN e.data -> 'tactic_matches' END,
        'hits',
            CASE WHEN jsonb_typeof(e.data -> 'signal_codes') IS DISTINCT FROM 'array'
                      AND jsonb_typeof(e.data -> 'hits') = 'array'
                      AND jsonb_array_length(e.data -> 'hits') > 0
                 THEN e.data -> 'hits' END,
        'hard_hits',
            CASE WHEN jsonb_typeof(e.data -> 'signal_codes') IS DISTINCT FROM 'array'
                      AND jsonb_typeof(e.data -> 'hard_hits') = 'array'
                      AND jsonb_array_length(e.data -> 'hard_hits') > 0
                 THEN e.data -> 'hard_hits' END,
        'raises',
            CASE WHEN jsonb_typeof(e.data -> 'signal_codes') IS DISTINCT FROM 'array'
                      AND jsonb_typeof(e.data -> 'raises') = 'array'
                      AND jsonb_array_length(e.data -> 'raises') > 0
                 THEN e.data -> 'raises' END
    )), '{}'::jsonb) AS signals
) s
WHERE m.status = 'classified'::text
  AND m.decision_evidence IS NOT NULL
  AND m.decision_evidence <> ''
  AND m.decision_evidence <> '{}'
  AND s.signals IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 3. Least-privilege grants
-- ---------------------------------------------------------------------------

REVOKE ALL ON TABLE
    dokimasia.flag_dashboard,
    dokimasia.portal_mail_stream_light,
    dokimasia.portal_investigator_outcomes,
    dokimasia.portal_mail_ocr_events,
    dokimasia.portal_mail_signals_light
FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE
            dokimasia.flag_dashboard,
            dokimasia.portal_mail_stream_light,
            dokimasia.portal_investigator_outcomes,
            dokimasia.portal_mail_ocr_events,
            dokimasia.portal_mail_signals_light
        TO dokimasia_cards;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
        GRANT SELECT ON TABLE
            dokimasia.portal_mail_stream_light,
            dokimasia.portal_investigator_outcomes,
            dokimasia.portal_mail_ocr_events,
            dokimasia.portal_mail_signals_light
        TO dokimasia_backup;
    END IF;
END $$;
