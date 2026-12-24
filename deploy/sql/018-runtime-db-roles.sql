-- 018-runtime-db-roles.sql
-- Idempotent migration defining least-privilege non-owner runtime PostgreSQL roles:
--   - dokimasia_worker  (dokimasia mail-processing daemon: DML only, zero DDL, zero
--                        schema_migration / profile_action_policy / profile_action_recovery_ack
--                        writes, column-scoped card_action execution updates only, and a
--                        narrow SECURITY DEFINER auto-pause helper)
--   - dokimasia_ops     (ops scheduler: DML for scheduled jobs, zero DDL, zero
--                        schema_migration / profile_action_policy / profile_action_recovery_ack /
--                        card_action writes)
--   - dokimasia_monitor (watchdog & status: strict SELECT-only)

CREATE OR REPLACE FUNCTION dokimasia.worker_pause_mailbox_writes(
    p_mailbox text,
    p_reason text DEFAULT 'uncertain_action'
) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE v_policy_id bigint;
DECLARE v_current_mode text;
DECLARE v_reason text;
DECLARE v_actor text;
BEGIN
    IF p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE check_violation USING MESSAGE = 'invalid mailbox auto-pause parameters';
    END IF;
    v_reason := left(btrim(p_reason), 120);
    v_actor := CASE WHEN v_reason = 'uidvalidity_changed' THEN 'system:uidvalidity' ELSE 'system:profile-outbox' END;
    IF NOT EXISTS (SELECT 1 FROM dokimasia.mailbox WHERE addr = p_mailbox) THEN
        RAISE check_violation USING MESSAGE = 'unknown mailbox';
    END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('profile-action:' || p_mailbox, 0)) THEN
        RETURN jsonb_build_object('ok', false, 'status', 'busy');
    END IF;

    SELECT mode
    INTO v_current_mode
    FROM dokimasia.profile_action_policy
    WHERE mailbox = p_mailbox
    ORDER BY policy_id DESC
    LIMIT 1;

    IF v_current_mode = 'card_only' THEN
        RETURN jsonb_build_object('ok', true, 'status', 'already_paused', 'mode', 'card_only');
    END IF;

    INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
    VALUES (p_mailbox, 'card_only', v_actor, v_reason)
    RETURNING policy_id INTO v_policy_id;

    RETURN jsonb_build_object(
        'ok', true,
        'status', 'paused',
        'mode', 'card_only',
        'policy_id', v_policy_id
    );
END $$;

REVOKE ALL ON FUNCTION dokimasia.worker_pause_mailbox_writes(text, text) FROM PUBLIC;

-- Prevent non-owner runtime roles from creating objects in dokimasia or public schemas.
REVOKE CREATE ON SCHEMA dokimasia FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_monitor') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_monitor;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_monitor;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_monitor;
        REVOKE ALL ON FUNCTION dokimasia.worker_pause_mailbox_writes(text, text) FROM dokimasia_monitor;
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean) FROM dokimasia_monitor;
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint[]) FROM dokimasia_monitor;
        GRANT SELECT ON ALL TABLES IN SCHEMA dokimasia TO dokimasia_monitor;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_worker') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_worker;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_worker;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_worker;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_worker;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_worker;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA dokimasia TO dokimasia_worker;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA dokimasia TO dokimasia_worker;

        -- Restrict sensitive governance, audit, migration, and human-approval tables.
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE
            dokimasia.schema_migration,
            dokimasia.profile_action_policy,
            dokimasia.profile_action_recovery_ack,
            dokimasia.profile_action_grant,
            dokimasia.profile_action_grant_stop,
            dokimasia.profile_evidence_stop,
            dokimasia.profile_manual_gate,
            dokimasia.card_action
        FROM dokimasia_worker;

        -- Worker executes queued human card intents (updates delivery status only;
        -- cannot forge INSERT or DELETE card_action rows).
        GRANT UPDATE (applied_at, result, skip_reason, attempts)
            ON TABLE dokimasia.card_action TO dokimasia_worker;

        -- Worker cannot call portal resume/ack functions; only narrow auto-pause helper.
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean) FROM dokimasia_worker;
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint[]) FROM dokimasia_worker;
        GRANT EXECUTE ON FUNCTION dokimasia.worker_pause_mailbox_writes(text, text) TO dokimasia_worker;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        REVOKE CREATE ON SCHEMA dokimasia FROM dokimasia_ops;
        REVOKE CREATE ON SCHEMA public FROM dokimasia_ops;
        GRANT USAGE ON SCHEMA dokimasia TO dokimasia_ops;
        REVOKE ALL ON ALL TABLES IN SCHEMA dokimasia FROM dokimasia_ops;
        REVOKE ALL ON ALL SEQUENCES IN SCHEMA dokimasia FROM dokimasia_ops;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA dokimasia TO dokimasia_ops;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA dokimasia TO dokimasia_ops;

        REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE
            dokimasia.schema_migration,
            dokimasia.profile_action_policy,
            dokimasia.profile_action_recovery_ack,
            dokimasia.profile_action_grant,
            dokimasia.profile_action_grant_stop,
            dokimasia.profile_evidence_stop,
            dokimasia.profile_manual_gate,
            dokimasia.card_action
        FROM dokimasia_ops;

        REVOKE ALL ON FUNCTION dokimasia.worker_pause_mailbox_writes(text, text) FROM dokimasia_ops;
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean) FROM dokimasia_ops;
        REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean, bigint[]) FROM dokimasia_ops;
    END IF;
END $$;
