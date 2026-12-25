-- 029-worker-relation-rls-and-feedback-grants.sql
-- Additive pre-v2026.12.20 permission & RLS hardening:
--   1. Enforce RESTRICTIVE + PERMISSIVE parent-FK RLS on relation_corpus_v2
--      and grant minimal column-scoped live relation matching + shared live
--      provider budget access to dokimasia_mailbox_worker_base.
--   2. Harden profile_manual_portal with security_barrier + per-mailbox RLS
--      and grant minimal read-only columns (excluding proof/reason/cohort/mode)
--      to dokimasia_worker and dokimasia_mailbox_worker_base so
--      review_feedback.LATEST_RULE_V4 and profile_learning.project_portal
--      work under non-owner worker logins without cross-mailbox leaks.
--
-- Safe on fresh databases (after 001..028) and idempotent on re-run / grant replay.

-- 1. Harden profile_manual_portal with security_barrier and session_user RLS.
--    Preserves full Portal reads for dokimasia_cards (rls_mailbox_allowed returns
--    true for system roles) while strictly scoping bound per-mailbox workers to
--    their own mailbox.
CREATE OR REPLACE VIEW dokimasia.profile_manual_portal
WITH (security_barrier = true) AS
SELECT o.decision_id,
       o.mailbox,
       o.action_id,
       o.original_action_id,
       o.effective_action,
       o.status,
       r.reason,
       COALESCE(r.proof, o.proof) AS proof,
       r.recorded_at,
       g.cohort,
       g.mode
FROM dokimasia.profile_action_outbox o
LEFT JOIN dokimasia.profile_action_receipt_effective r USING (action_id)
LEFT JOIN dokimasia.profile_manual_gate_current g USING (mailbox)
WHERE o.version = 'profile_manual_v1'::text
  AND dokimasia.rls_mailbox_allowed(o.mailbox);

REVOKE ALL ON TABLE dokimasia.profile_manual_portal FROM PUBLIC;

-- 1b. Trustworthy STABLE SECURITY DEFINER predicate checking whether the
--     authenticated session_user holds an active, non-revoked binding in
--     dokimasia.mailbox_role_binding (mirrors 028's session_user / rolsuper
--     semantics and fails closed for unbound/revoked roles or non-superuser
--     SET ROLE contexts).
CREATE OR REPLACE FUNCTION dokimasia.rls_has_active_mailbox_binding(
    p_invoker_role text DEFAULT NULL
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_eff_role text;
    v_session_is_super boolean;
BEGIN
    SELECT COALESCE(r.rolsuper, false)
    INTO v_session_is_super
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = session_user;

    IF p_invoker_role IS NOT NULL AND p_invoker_role <> session_user THEN
        IF NOT COALESCE(v_session_is_super, false) THEN
            RETURN false;
        END IF;
        v_eff_role := p_invoker_role;
    ELSE
        v_eff_role := session_user;
    END IF;

    RETURN EXISTS (
        SELECT 1
        FROM dokimasia.mailbox_role_binding b
        WHERE b.role_name = v_eff_role
          AND b.active = true
          AND b.revoked_at IS NULL
    );
END;
$$;

REVOKE ALL ON FUNCTION dokimasia.rls_has_active_mailbox_binding(text) FROM PUBLIC;

DO $$
DECLARE
    v_role text;
    v_sys_roles text := '';
    v_worker_roles text := '';
BEGIN
    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_sys_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ]);

    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_worker_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base'
    ]);

    FOREACH v_role IN ARRAY ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format(
                'GRANT EXECUTE ON FUNCTION dokimasia.rls_has_active_mailbox_binding(text) TO %I',
                v_role
            );
        END IF;
    END LOOP;

    -- 2. Preserve full SELECT on profile_manual_portal for Portal (dokimasia_cards).
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.profile_manual_portal TO dokimasia_cards;
    END IF;

    -- Grant ONLY the 6 non-proof columns required by review_feedback.LATEST_RULE_V4
    -- and profile_learning.project_portal to worker roles (shared & per-mailbox).
    FOREACH v_role IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format('REVOKE ALL ON TABLE dokimasia.profile_manual_portal FROM %I', v_role);
            EXECUTE format(
                'GRANT SELECT (mailbox, decision_id, action_id, original_action_id, effective_action, status) '
                || 'ON TABLE dokimasia.profile_manual_portal TO %I',
                v_role
            );
        END IF;
    END LOOP;

    -- 3. Parent-FK RESTRICTIVE + PERMISSIVE RLS on dokimasia.relation_corpus_v2
    --    (no mailbox column; scoped via relation_run_v2.mailbox).
    IF to_regclass('dokimasia.relation_corpus_v2') IS NOT NULL THEN
        ALTER TABLE dokimasia.relation_corpus_v2 ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.relation_corpus_v2;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.relation_corpus_v2 '
                 || 'AS PERMISSIVE FOR ALL TO ' || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.relation_corpus_v2;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.relation_corpus_v2 '
                 || 'AS PERMISSIVE FOR ALL TO ' || v_worker_roles
                 || ' USING (EXISTS (SELECT 1 FROM dokimasia.relation_run_v2 r '
                 || 'WHERE r.id = relation_corpus_v2.run_id '
                 || 'AND dokimasia.rls_mailbox_allowed(r.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.relation_run_v2 r '
                 || 'WHERE r.id = relation_corpus_v2.run_id '
                 || 'AND dokimasia.rls_mailbox_allowed(r.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.relation_corpus_v2;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.relation_corpus_v2 '
                 || 'AS RESTRICTIVE FOR ALL TO ' || v_worker_roles
                 || ' USING (EXISTS (SELECT 1 FROM dokimasia.relation_run_v2 r '
                 || 'WHERE r.id = relation_corpus_v2.run_id '
                 || 'AND dokimasia.rls_mailbox_allowed(r.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.relation_run_v2 r '
                 || 'WHERE r.id = relation_corpus_v2.run_id '
                 || 'AND dokimasia.rls_mailbox_allowed(r.mailbox, current_user)))';
        END IF;
    END IF;

    -- 4. Minimal column-scoped live relation matching & shared live budget grants
    --    for per-mailbox isolated workers (dokimasia_mailbox_worker_base).
    --    All mailbox-bearing tables are already protected by 028 RESTRICTIVE RLS;
    --    relation_corpus_v2 is protected by parent-FK RESTRICTIVE RLS above;
    --    relation_call_v2 enforces one shared lane='live' provider budget gated
    --    strictly on active, non-revoked mailbox bindings.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mailbox_worker_base') THEN
        IF to_regclass('dokimasia.relation_scope_v2') IS NOT NULL THEN
            GRANT SELECT (live_nn, activated_at)
                ON TABLE dokimasia.relation_scope_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_run_v2') IS NOT NULL THEN
            GRANT SELECT (id, mailbox, folder, period, uidvalidity, scan_start, measure_start, state)
                ON TABLE dokimasia.relation_run_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_msg_v2') IS NOT NULL THEN
            GRANT SELECT (mailbox, folder, uidvalidity, uid, run_id, mid, observed_at, intent, features)
                ON TABLE dokimasia.relation_msg_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_corpus_v2') IS NOT NULL THEN
            GRANT SELECT (run_id, recipe_version, published_at, coverage)
                ON TABLE dokimasia.relation_corpus_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_corpus_item_v2') IS NOT NULL THEN
            GRANT SELECT (run_id, mailbox, recipe_version, mid, input_digest, shape)
                ON TABLE dokimasia.relation_corpus_item_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_case_v2') IS NOT NULL THEN
            GRANT SELECT (mailbox, uidvalidity, uid, definition_version),
                  INSERT (mailbox, uidvalidity, uid, definition_version, source_digest, claim)
                ON TABLE dokimasia.relation_case_v2 TO dokimasia_mailbox_worker_base;
        END IF;
        IF to_regclass('dokimasia.relation_call_v2') IS NOT NULL THEN
            ALTER TABLE dokimasia.relation_call_v2 ENABLE ROW LEVEL SECURITY;
            DROP POLICY IF EXISTS live_call_active_binding_restrictive ON dokimasia.relation_call_v2;
            CREATE POLICY live_call_active_binding_restrictive ON dokimasia.relation_call_v2
                AS RESTRICTIVE FOR ALL TO dokimasia_mailbox_worker_base
                USING (lane = 'live' AND dokimasia.rls_has_active_mailbox_binding(current_user))
                WITH CHECK (lane = 'live' AND dokimasia.rls_has_active_mailbox_binding(current_user));
            DROP POLICY IF EXISTS live_call_read_mb ON dokimasia.relation_call_v2;
            CREATE POLICY live_call_read_mb ON dokimasia.relation_call_v2
                FOR SELECT TO dokimasia_mailbox_worker_base
                USING (lane = 'live' AND dokimasia.rls_has_active_mailbox_binding(current_user));
            DROP POLICY IF EXISTS live_call_reserve_mb ON dokimasia.relation_call_v2;
            CREATE POLICY live_call_reserve_mb ON dokimasia.relation_call_v2
                FOR INSERT TO dokimasia_mailbox_worker_base
                WITH CHECK (lane = 'live' AND dokimasia.rls_has_active_mailbox_binding(current_user));
            DROP POLICY IF EXISTS live_call_finish_mb ON dokimasia.relation_call_v2;
            CREATE POLICY live_call_finish_mb ON dokimasia.relation_call_v2
                FOR UPDATE TO dokimasia_mailbox_worker_base
                USING (
                    lane = 'live'
                    AND result IS NULL
                    AND dokimasia.rls_has_active_mailbox_binding(current_user)
                )
                WITH CHECK (
                    lane = 'live'
                    AND result IS NOT NULL
                    AND dokimasia.rls_has_active_mailbox_binding(current_user)
                );
            GRANT SELECT (id, lane, live_key, reserved_at, result),
                  INSERT (lane, live_key),
                  UPDATE (result, input_tokens, output_tokens)
                ON TABLE dokimasia.relation_call_v2 TO dokimasia_mailbox_worker_base;
        END IF;
    END IF;
END $$;
