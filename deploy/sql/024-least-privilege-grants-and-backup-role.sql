-- 024-least-privilege-grants-and-backup-role.sql
-- Idempotent migration replacing broad ALL TABLES runtime grants with explicit,
-- task-justified permissions, narrow monitoring views, isolated BYPASSRLS
-- backup grants, NOLOGIN mailbox-worker template role, and future-grant lockdown.
--
-- Safe on fresh databases (after 001..023) and idempotent on re-run / v1-adopt replay.

-- 1. Narrow security_barrier monitoring views for dokimasia_monitor (zero PII/bodies/IBANs).
CREATE OR REPLACE VIEW dokimasia.monitor_migration_ledger
WITH (security_barrier = true) AS
SELECT version,
       name,
       sha256,
       applied_at
FROM dokimasia.schema_migration
ORDER BY version ASC;

CREATE OR REPLACE VIEW dokimasia.monitor_health_summary
WITH (security_barrier = true) AS
SELECT m.addr AS mailbox,
       meta_uid.v AS last_uid,
       COALESCE(mail_agg.mail_count, 0)::bigint AS mail_count,
       mail_agg.latest_mail_seen,
       COALESCE(mail_agg.count_24h, 0)::bigint AS count_24h
FROM dokimasia.mailbox m
LEFT JOIN dokimasia.meta meta_uid
  ON meta_uid.k = ('last_uid:' || m.addr)
LEFT JOIN LATERAL (
    SELECT count(*) AS mail_count,
           max(ml.first_seen) AS latest_mail_seen,
           count(*) FILTER (WHERE ml.first_seen >= (EXTRACT(EPOCH FROM now()) - 86400)) AS count_24h
    FROM dokimasia.mail ml
    WHERE ml.mailbox = m.addr
) mail_agg ON true;

CREATE OR REPLACE VIEW dokimasia.monitor_alert_delivery
WITH (security_barrier = true) AS
SELECT m.addr AS mailbox,
       COALESCE(a.total_alerts, 0)::bigint AS total_alerts,
       COALESCE(a.unsent_alerts, 0)::bigint AS unsent_alerts,
       COALESCE(a.suppressed_alerts, 0)::bigint AS suppressed_alerts,
       a.latest_alert_at
FROM dokimasia.mailbox m
LEFT JOIN LATERAL (
    SELECT count(*) AS total_alerts,
           count(*) FILTER (WHERE al.printed_at IS NULL AND NOT COALESCE(al.suppress_push, false)) AS unsent_alerts,
           count(*) FILTER (WHERE COALESCE(al.suppress_push, false)) AS suppressed_alerts,
           max(al.created_at) AS latest_alert_at
    FROM dokimasia.alerts al
    WHERE al.mailbox = m.addr
) a ON true;

REVOKE ALL ON TABLE dokimasia.monitor_migration_ledger FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.monitor_health_summary FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.monitor_alert_delivery FROM PUBLIC;

-- 2. Harden expire_decisions() as SECURITY DEFINER so dokimasia_ops does not need
--    direct UPDATE on dokimasia.decision or INSERT on dokimasia.decision_audit.
CREATE OR REPLACE FUNCTION dokimasia.expire_decisions() RETURNS bigint
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
    WITH expired AS (
        UPDATE dokimasia.decision SET status='expired' WHERE status='open' AND advice_for IS NULL
            AND deadline <= statement_timestamp()
        RETURNING mailbox,kind,source_id,source_version,id
    ), audited AS (
        INSERT INTO dokimasia.decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
        SELECT 'system:decision-lifecycle',mailbox,kind,source_id,source_version,id,'expire','deadline_elapsed'
        FROM expired RETURNING 1
    ) SELECT count(*) FROM audited;
$$;

REVOKE ALL ON FUNCTION dokimasia.expire_decisions() FROM PUBLIC;

-- 3. Ensure NOLOGIN mailbox-worker template role exists (used by PR 3.4 per-mailbox logins).
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mailbox_worker_base') THEN
        CREATE ROLE dokimasia_mailbox_worker_base NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
        ALTER ROLE dokimasia_mailbox_worker_base SET search_path = dokimasia, public;
    END IF;
END $$;

-- 4. Revoke PUBLIC schema CREATE and tighten grants for every runtime role.
REVOKE CREATE ON SCHEMA dokimasia FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

DO $$
DECLARE
    v_role text;
    v_tbl text;
    v_seq text;
    v_worker_rw_tables text[] := ARRAY[
        'a2a_quota',
        'alerts',
        'analysis_event',
        'analysis_message',
        'analysis_run',
        'campaign_locks',
        'campaign_observations',
        'contact',
        'contact_identity_graph',
        'cursor',
        'decision',
        'dom',
        'domain_style_profile',
        'escalations',
        'flag_deepening',
        'inbox_catchup_state',
        'investigator_job',
        'investigator_outbox',
        'investigator_trace',
        'ledger_bills',
        'ledger_correspondents',
        'ledger_novelty_ok',
        'ledger_own_domain_floor',
        'ledger_reputation',
        'mail',
        'mailbox',
        'mailbox_flood_state',
        'mailbox_profile',
        'meta',
        'msg',
        'msg_copy',
        'msg_recip',
        'passive_cname_cache',
        'passive_domain_cache',
        'passive_domain_quota',
        'payment_anchors',
        'payment_attachment_anchor_candidates',
        'payment_observations',
        'profile_action_outbox',
        'profile_answer_context',
        'profile_backfill_state',
        'profile_behavior_event',
        'profile_behavior_pilot',
        'profile_behavior_poll',
        'profile_behavior_shadow',
        'profile_decision_source',
        'profile_delivery',
        'profile_delivery_alias',
        'profile_evidence',
        'profile_manual_block_group',
        'profile_manual_block_reason',
        'profile_manual_correction',
        'profile_match_shadow',
        'profile_observation',
        'profile_reconciliation',
        'profile_scope',
        'profile_source_window',
        'rdap_cache',
        'rdap_quota',
        'rel_dev',
        'relation_work_v2',
        'research_ready',
        'sender_infra',
        'sender_style_profile',
        'sent_watch_alerts',
        'sent_watch_dismissals',
        'sent_watch_events',
        'sent_watch_state',
        'shape_seen',
        'shape_vec',
        'shape_vec_pending',
        'shape_vec_v2',
        'shared_campaigns',
        'tactic_memory',
        'tactic_memory_call',
        'thread_state',
        'tier3_clawback_outbox',
        'trusted_link_hosts',
        'trusted_sister_domains',
        'vt_cache',
        'vt_counts',
        'vt_metrics',
        'vt_quota_state',
        'vt_requests',
        'web_verify_cache',
        'web_verify_quota'
    ];
    v_worker_del_tables text[] := ARRAY[
        'campaign_locks',
        'campaign_observations',
        'inbox_catchup_state',
        'investigator_job',
        'ledger_own_domain_floor',
        'meta',
        'msg_copy',
        'passive_cname_cache',
        'passive_domain_cache',
        'profile_delivery_alias',
        'rdap_cache',
        'relation_work_v2',
        'sent_watch_events',
        'sent_watch_state',
        'shape_vec_pending',
        'shared_campaigns',
        'vt_cache',
        'vt_requests',
        'web_verify_cache'
    ];
    v_worker_append_tables text[] := ARRAY[
        'decision_audit',
        'profile_action_event',
        'profile_action_receipt',
        'profile_action_receipt_resolution',
        'verified_iban_receipt'
    ];
    v_worker_ro_relations text[] := ARRAY[
        'decision_mail_explanation',
        'decision_notice_hours',
        'decision_notice_member',
        'decision_open_queue',
        'decision_review_advice',
        'decision_review_result',
        'decision_review_source',
        'decision_rollout',
        'mailbox_action_status',
        'mailbox_recovery_state',
        'profile_action_grant',
        'profile_action_grant_stop',
        'profile_action_policy',
        'profile_action_receipt_effective',
        'profile_action_recovery_ack',
        'profile_answer_policy',
        'profile_evidence_stop',
        'profile_manual_bound',
        'profile_manual_gate',
        'profile_manual_gate_current',
        'profile_manual_source',
        'public_feed_sync',
        'public_tactic_memory',
        'public_threat_host'
    ];
    -- Note: ops retains IMAP-baseline/backfill table grants until PR 3.4 moves
    -- baseline & profile-backfill into mailbox workers and revokes them in 025.
    v_ops_rw_tables text[] := ARRAY[
        'analysis_event',
        'analysis_message',
        'analysis_run',
        'contact',
        'contact_identity_graph',
        'cursor',
        'decision_notice_batch',
        'decision_notice_member',
        'dom',
        'domain_style_profile',
        'mailbox',
        'mailbox_profile',
        'meta',
        'msg',
        'msg_copy',
        'msg_recip',
        'payment_anchors',
        'payment_observations',
        'profile_backfill_state',
        'profile_behavior_event',
        'profile_behavior_pilot',
        'profile_behavior_poll',
        'profile_behavior_shadow',
        'profile_delivery',
        'profile_delivery_alias',
        'profile_evidence',
        'profile_match_shadow',
        'profile_observation',
        'profile_reconciliation',
        'profile_scope',
        'profile_source_window',
        'public_feed_sync',
        'public_tactic_memory',
        'public_threat_host',
        'rel_dev',
        'relation_call_v2',
        'relation_case_v2',
        'relation_corpus_item_v2',
        'relation_corpus_v2',
        'relation_msg_v2',
        'relation_run_v2',
        'relation_scope_v2',
        'relation_snapshot_v2',
        'relation_work_v2',
        'sender_infra',
        'sender_style_profile',
        'shape_seen',
        'shape_vec',
        'shape_vec_pending',
        'shape_vec_v2',
        'tactic_memory',
        'tactic_memory_call',
        'thread_state'
    ];
    v_ops_del_tables text[] := ARRAY[
        'analysis_event',
        'analysis_message',
        'analysis_run',
        'decision_notice_batch',
        'decision_notice_member',
        'msg_copy',
        'profile_delivery_alias',
        'public_threat_host',
        'relation_corpus_item_v2',
        'relation_work_v2',
        'shape_vec_pending'
    ];
    v_ops_ro_relations text[] := ARRAY[
        'card_action',
        'decision',
        'decision_audit',
        'decision_mail_explanation',
        'decision_notice_hours',
        'decision_open_queue',
        'decision_review_advice',
        'decision_review_result',
        'decision_review_source',
        'decision_rollout',
        'escalations',
        'flag_dashboard',
        'flag_deepening',
        'inbox_catchup_state',
        'investigator_job',
        'investigator_outbox',
        'investigator_trace',
        'ledger_bills',
        'ledger_correspondents',
        'ledger_novelty_ok',
        'ledger_own_domain_floor',
        'ledger_reputation',
        'mail',
        'mailbox_action_status',
        'mailbox_flood_state',
        'mailbox_recovery_state',
        'monitor_alert_delivery',
        'monitor_health_summary',
        'monitor_migration_ledger',
        'payment_attachment_anchor_candidates',
        'profile_action_event',
        'profile_action_grant',
        'profile_action_grant_stop',
        'profile_action_outbox',
        'profile_action_policy',
        'profile_action_receipt',
        'profile_action_receipt_effective',
        'profile_action_receipt_resolution',
        'profile_action_recovery_ack',
        'profile_answer_context',
        'profile_answer_policy',
        'profile_decision_source',
        'profile_evidence_stop',
        'profile_manual_block_group',
        'profile_manual_block_reason',
        'profile_manual_correction',
        'profile_manual_gate',
        'profile_manual_gate_current',
        'research_ready',
        'schema_migration',
        'sent_watch_alerts',
        'sent_watch_dismissals',
        'sent_watch_events',
        'sent_watch_state',
        'tier3_clawback_outbox',
        'trusted_link_hosts',
        'trusted_sister_domains',
        'verified_iban_receipt'
    ];
BEGIN
    -- ---- dokimasia_monitor: strict narrow-view SELECT-only ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_monitor') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_monitor;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_monitor;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_monitor;

        GRANT SELECT ON TABLE
            dokimasia.monitor_migration_ledger,
            dokimasia.monitor_health_summary,
            dokimasia.monitor_alert_delivery,
            dokimasia.mailbox_action_status,
            dokimasia.mailbox_recovery_state
        TO dokimasia_monitor;

        -- Monitor must not query raw dokimasia.decision directly.
        DROP POLICY IF EXISTS decision_monitor ON dokimasia.decision;
    END IF;

    -- ---- dokimasia_worker & dokimasia_mailbox_worker_base ----
    FOREACH v_role IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE CREATE ON SCHEMA dokimasia FROM %I', v_role);
            EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', v_role);
            EXECUTE format('GRANT USAGE ON SCHEMA dokimasia TO %I', v_role);
            EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM %I', v_role);
            EXECUTE format('REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM %I', v_role);

            FOREACH v_tbl IN ARRAY v_worker_rw_tables LOOP
                IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                    EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.%I TO %I', v_tbl, v_role);
                END IF;
            END LOOP;

            FOREACH v_tbl IN ARRAY v_worker_del_tables LOOP
                IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                    EXECUTE format('GRANT DELETE ON TABLE dokimasia.%I TO %I', v_tbl, v_role);
                END IF;
            END LOOP;

            FOREACH v_tbl IN ARRAY v_worker_append_tables LOOP
                IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                    EXECUTE format('GRANT SELECT, INSERT ON TABLE dokimasia.%I TO %I', v_tbl, v_role);
                END IF;
            END LOOP;

            FOREACH v_tbl IN ARRAY v_worker_ro_relations LOOP
                IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                    EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO %I', v_tbl, v_role);
                END IF;
            END LOOP;

            -- Worker may cancel pending notice batches when Stage 2 clears an alert.
            IF to_regclass('dokimasia.decision_notice_batch') IS NOT NULL THEN
                EXECUTE format('GRANT SELECT, UPDATE (state) ON TABLE dokimasia.decision_notice_batch TO %I', v_role);
            END IF;

            -- Worker executes queued card intents (column-scoped delivery status only).
            IF to_regclass('dokimasia.card_action') IS NOT NULL THEN
                EXECUTE format(
                    'GRANT SELECT, UPDATE (applied_at, result, skip_reason, attempts) ON TABLE dokimasia.card_action TO %I',
                    v_role
                );
            END IF;

            -- Grant USAGE/SELECT ONLY on sequences owned by tables this role can INSERT into.
            FOR v_seq IN
                SELECT s.relname
                FROM pg_class s
                JOIN pg_namespace ns ON ns.oid = s.relnamespace
                JOIN pg_depend d ON d.objid = s.oid AND d.deptype = 'a'
                JOIN pg_class t ON t.oid = d.refobjid
                JOIN pg_namespace nt ON nt.oid = t.relnamespace
                WHERE ns.nspname = 'dokimasia'
                  AND nt.nspname = 'dokimasia'
                  AND s.relkind = 'S'
                  AND (t.relname = ANY(v_worker_rw_tables) OR t.relname = ANY(v_worker_append_tables))
            LOOP
                EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE dokimasia.%I TO %I', v_seq, v_role);
            END LOOP;

            -- Explicit worker function grants only.
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.worker_pause_mailbox_writes(text, text) TO %I', v_role);
            IF to_regprocedure('dokimasia.lock_decision_mail(text, bigint, bigint)') IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.lock_decision_mail(text, bigint, bigint) TO %I', v_role);
            END IF;
            IF to_regprocedure('dokimasia.lock_decision_research(text, bigint)') IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.lock_decision_research(text, bigint) TO %I', v_role);
            END IF;
            IF to_regprocedure('dokimasia.research_has_review_question(text, bigint)') IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.research_has_review_question(text, bigint) TO %I', v_role);
            END IF;
            IF to_regprocedure('dokimasia.legacy_research_answered(text, bigint)') IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.legacy_research_answered(text, bigint) TO %I', v_role);
            END IF;
        END IF;
    END LOOP;

    -- ---- dokimasia_ops: explicit scheduled-job grants only ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_ops;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_ops;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_ops;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_ops;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_ops;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_ops;

        FOREACH v_tbl IN ARRAY v_ops_rw_tables LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.%I TO dokimasia_ops', v_tbl);
            END IF;
        END LOOP;

        FOREACH v_tbl IN ARRAY v_ops_del_tables LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT DELETE ON TABLE dokimasia.%I TO dokimasia_ops', v_tbl);
            END IF;
        END LOOP;

        FOREACH v_tbl IN ARRAY v_ops_ro_relations LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_ops', v_tbl);
            END IF;
        END LOOP;

        -- Ops inserts healthcheck alerts and stamps printed_at/suppress_push on delivery.
        IF to_regclass('dokimasia.alerts') IS NOT NULL THEN
            GRANT SELECT, INSERT, UPDATE (printed_at, suppress_push) ON TABLE dokimasia.alerts TO dokimasia_ops;
        END IF;

        -- Grant USAGE/SELECT ONLY on sequences owned by tables ops can INSERT into.
        FOR v_seq IN
            SELECT s.relname
            FROM pg_class s
            JOIN pg_namespace ns ON ns.oid = s.relnamespace
            JOIN pg_depend d ON d.objid = s.oid AND d.deptype = 'a'
            JOIN pg_class t ON t.oid = d.refobjid
            JOIN pg_namespace nt ON nt.oid = t.relnamespace
            WHERE ns.nspname = 'dokimasia'
              AND nt.nspname = 'dokimasia'
              AND s.relkind = 'S'
              AND (t.relname = ANY(v_ops_rw_tables) OR t.relname = 'alerts')
        LOOP
            EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE dokimasia.%I TO dokimasia_ops', v_seq);
        END LOOP;

        -- Ops expires past-deadline decisions strictly through SECURITY DEFINER helper.
        GRANT EXECUTE ON FUNCTION dokimasia.expire_decisions() TO dokimasia_ops;
        IF to_regprocedure('dokimasia.decision_notice_clock()') IS NOT NULL THEN
            GRANT EXECUTE ON FUNCTION dokimasia.decision_notice_clock() TO dokimasia_ops;
        END IF;
        IF to_regprocedure('dokimasia.decision_notice_quiet_end(timestamp with time zone)') IS NOT NULL THEN
            GRANT EXECUTE ON FUNCTION dokimasia.decision_notice_quiet_end(timestamp with time zone) TO dokimasia_ops;
        END IF;

        -- Narrow decision RLS policy for ops to SELECT only (writes go via expire_decisions()).
        DROP POLICY IF EXISTS decision_ops ON dokimasia.decision;
        CREATE POLICY decision_ops ON dokimasia.decision
            FOR SELECT TO dokimasia_ops USING (true);
    END IF;

    -- ---- dokimasia_cards: complete explicit least-privilege Portal grants (idempotent after --no-privileges restore) ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_cards;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_cards;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_cards;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_cards;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_cards;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_cards;

        -- Read-only Portal views and reference tables
        FOREACH v_tbl IN ARRAY ARRAY[
            'contact_identity_graph',
            'decision_mail_explanation',
            'decision_open_queue',
            'decision_review_advice',
            'decision_review_source',
            'decision_rollout',
            'flag_dashboard',
            'mailbox_action_status',
            'mailbox_profile',
            'mailbox_recovery_state',
            'monitor_migration_ledger',
            'portal_a2a_usage',
            'portal_agent_telemetry',
            'portal_analysis_decisions',
            'portal_analysis_events',
            'portal_analysis_links',
            'portal_analysis_runs',
            'portal_behavior_readiness',
            'portal_decision_mailclient_state',
            'portal_domain_style_profiles',
            'portal_flood_status',
            'portal_inbox_catchup',
            'portal_intel_cache_stats',
            'portal_investigator_outbox_stats',
            'portal_investigator_runs',
            'portal_link_host_candidate',
            'portal_mail_stream',
            'portal_mailbox_profiles',
            'portal_payment_anchor_candidate',
            'portal_payment_anchors',
            'portal_sent_watch_alerts',
            'portal_sent_watch_dismissals',
            'portal_sent_watch_status',
            'portal_sister_domain_candidate',
            'portal_tactic_memory',
            'portal_trusted_link_hosts',
            'portal_trusted_sister_domains',
            'portal_uncertain_actions',
            'portal_verified_iban_receipts',
            'profile_action_receipt_effective',
            'profile_action_receipt_resolution',
            'profile_action_recovery_ack',
            'profile_answer_policy',
            'profile_backfill_state',
            'profile_decision_portal',
            'profile_manual_portal',
            'profile_manual_source',
            'public_feed_sync',
            'public_tactic_memory',
            'public_threat_host',
            'rdap_cache',
            'relation_case_v2',
            'relation_run_v2',
            'relation_scope_v2',
            'relation_snapshot_v2',
            'research_ready',
            'sender_infra',
            'sender_style_profile',
            'thread_state',
            'tier3_clawback_outbox'
        ] LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT SELECT ON TABLE dokimasia.%I TO dokimasia_cards', v_tbl);
            END IF;
        END LOOP;

        -- Explicit Portal table & column-level write grants
        GRANT INSERT (created_at, kind, text, mailbox) ON TABLE dokimasia.alerts TO dokimasia_cards;
        GRANT USAGE ON SEQUENCE dokimasia.alerts_id_seq TO dokimasia_cards;

        GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.card_action TO dokimasia_cards;

        GRANT SELECT ON TABLE dokimasia.contact TO dokimasia_cards;
        GRANT INSERT (mailbox, addr, dom, kind, kind_source, approved_by, approved_at, first_seen, last_seen)
            ON TABLE dokimasia.contact TO dokimasia_cards;
        GRANT UPDATE (kind, kind_source, approved_by, approved_at)
            ON TABLE dokimasia.contact TO dokimasia_cards;

        GRANT SELECT, UPDATE (status, answered_at, choice, effect_ref) ON TABLE dokimasia.decision TO dokimasia_cards;
        GRANT INSERT ON TABLE dokimasia.decision_audit TO dokimasia_cards;
        GRANT SELECT, INSERT ON TABLE dokimasia.decision_review_result TO dokimasia_cards;

        GRANT SELECT ON TABLE dokimasia.escalations TO dokimasia_cards;
        GRANT INSERT (created_at, mailbox, message_id, from_addr, trigger_reasons, status)
            ON TABLE dokimasia.escalations TO dokimasia_cards;
        GRANT UPDATE (status, dossier, tier3_verdict, tier3_action, investigated_at)
            ON TABLE dokimasia.escalations TO dokimasia_cards;
        GRANT USAGE ON SEQUENCE dokimasia.escalations_id_seq TO dokimasia_cards;

        GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.ledger_novelty_ok TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;
        GRANT INSERT (mailbox, key_type, key, verdict, stage, action, dossier, updated_at)
            ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;
        GRANT UPDATE (verdict, stage, action, dossier, updated_at)
            ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;

        GRANT SELECT (mailbox, uidvalidity, uid, message_id, from_addr, subject, status)
            ON TABLE dokimasia.mail TO dokimasia_cards;
        GRANT SELECT, INSERT ON TABLE dokimasia.meta TO dokimasia_cards;
        GRANT SELECT, INSERT ON TABLE dokimasia.profile_answer_context TO dokimasia_cards;
        GRANT SELECT (mailbox, lane, item, revision, done_revision, due)
            ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;

        -- Explicit Portal RPC grants
        FOREACH v_tbl IN ARRAY ARRAY[
            'dismiss_sent_watch_alert(bigint, text[], text)',
            'enqueue_profile_manual(bigint, text, integer, text, text, bigint, text)',
            'lock_decision_mail(text, bigint, bigint)',
            'lock_decision_research(text, bigint)',
            'manage_payment_anchor(text, text, text, text, text)',
            'portal_approve_link_host(bigint, text, text, text, text)',
            'portal_approve_sister_domain(bigint, text, text, text, text)',
            'portal_catchup_command(text, text, text, integer, boolean, text)',
            'portal_revoke_link_host(bigint, text, text)',
            'portal_revoke_sister_domain(bigint, text, text)',
            'portal_verify_payment_anchor(bigint, text, text, text)',
            'research_has_review_question(text, bigint)',
            'resolve_verified_iban_receipt(text, bigint, text, text)',
            'set_mailbox_write_pause(text, boolean, text, text, boolean, bigint, integer, text)'
        ] LOOP
            IF to_regprocedure('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.%s TO dokimasia_cards', v_tbl);
            END IF;
        END LOOP;
    END IF;

    -- ---- dokimasia_research_ready: complete explicit research publication grants ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_research_ready') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_research_ready;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_research_ready;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_research_ready;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_research_ready;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_research_ready;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_research_ready;

        GRANT SELECT ON TABLE dokimasia.decision, dokimasia.decision_rollout TO dokimasia_research_ready;
        GRANT INSERT (mailbox, kind, source_id, source_version, source_digest, alert_id, source_folder, published_at, deadline)
            ON TABLE dokimasia.decision TO dokimasia_research_ready;
        GRANT SELECT, INSERT ON TABLE dokimasia.research_ready TO dokimasia_research_ready;
        GRANT SELECT, INSERT ON TABLE dokimasia.tier3_clawback_outbox TO dokimasia_research_ready;
        GRANT USAGE ON SEQUENCE dokimasia.tier3_clawback_outbox_clawback_id_seq TO dokimasia_research_ready;

        FOREACH v_tbl IN ARRAY ARRAY[
            'legacy_research_answered(text, bigint)',
            'lock_decision_research(text, bigint)',
            'research_has_review_question(text, bigint)'
        ] LOOP
            IF to_regprocedure('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.%s TO dokimasia_research_ready', v_tbl);
            END IF;
        END LOOP;
    END IF;

    -- ---- Revoke PUBLIC on all tables/sequences/functions in dokimasia ----
    REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM PUBLIC;
    REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM PUBLIC;
    REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM PUBLIC;

    -- ---- dokimasia_backup: read-all + BYPASSRLS for isolated pg_dump job ONLY ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_backup;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_backup;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_backup;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_backup;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_backup;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_backup;
        GRANT pg_read_all_data TO dokimasia_backup;
    END IF;

    -- ---- dokimasia_recovery: optional full-set operator CLI role ----
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_recovery') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_recovery;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_recovery;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_recovery;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_recovery;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_recovery;
        REVOKE ALL ON ALL FUNCTIONS IN SCHEMA dokimasia FROM dokimasia_recovery;
        GRANT SELECT ON TABLE
            dokimasia.mailbox_action_status,
            dokimasia.mailbox_recovery_state,
            dokimasia.portal_uncertain_actions,
            dokimasia.profile_action_recovery_ack,
            dokimasia.profile_action_receipt_effective
        TO dokimasia_recovery;
        GRANT EXECUTE ON FUNCTION dokimasia.set_mailbox_write_pause(
            text, boolean, text, text, boolean, bigint, integer, text
        ) TO dokimasia_recovery;
    END IF;

    -- ---- Future-grants lockdown (ALTER DEFAULT PRIVILEGES) ----
    ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON TABLES FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON SEQUENCES FROM PUBLIC;
    ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON FUNCTIONS FROM PUBLIC;

    FOREACH v_role IN ARRAY ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_backup',
        'dokimasia_recovery'
    ] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON TABLES FROM %I', v_role);
            EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON SEQUENCES FROM %I', v_role);
            EXECUTE format('ALTER DEFAULT PRIVILEGES IN SCHEMA dokimasia REVOKE ALL ON FUNCTIONS FROM %I', v_role);
        END IF;
    END LOOP;
END $$;
