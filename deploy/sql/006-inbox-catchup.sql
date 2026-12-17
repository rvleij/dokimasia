-- Migration 006: Live-first initial INBOX catch-up state, silent push suppression
-- for historical catch-up decisions, and least-privilege Portal operator RPCs
-- (GitHub issue #76).
--
-- Safe to run on fresh databases (after 001–005) and safe to re-run idempotently.
-- Zero raw email bodies or IMAP credentials are stored in any table.

-- 1. Silent push suppression flags on dokimasia.decision and dokimasia.alerts
-- Guarded with pg_attribute checks so warm restarts/re-runs never take ACCESS EXCLUSIVE locks unnecessarily.
DO $$
BEGIN
    IF to_regclass('dokimasia.decision') IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
        WHERE attrelid = to_regclass('dokimasia.decision')
          AND attname = 'suppress_push'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE dokimasia.decision
            ADD COLUMN IF NOT EXISTS suppress_push boolean NOT NULL DEFAULT false;
    END IF;

    IF to_regclass('dokimasia.alerts') IS NOT NULL AND NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_attribute
        WHERE attrelid = to_regclass('dokimasia.alerts')
          AND attname = 'suppress_push'
          AND NOT attisdropped
    ) THEN
        ALTER TABLE dokimasia.alerts
            ADD COLUMN IF NOT EXISTS suppress_push boolean NOT NULL DEFAULT false;
    END IF;
END $$;

-- 2. Resumable per-mailbox INBOX historical catch-up state
CREATE TABLE IF NOT EXISTS dokimasia.inbox_catchup_state (
    mailbox text PRIMARY KEY,
    uidvalidity bigint NOT NULL DEFAULT 0,
    anchor_uid bigint NOT NULL DEFAULT 0,
    phase text NOT NULL DEFAULT 'initial_30d',
    status text NOT NULL DEFAULT 'idle',
    target_scope text NOT NULL DEFAULT 'initial_30d',
    target_min_uid bigint NOT NULL DEFAULT 1,
    target_max_count integer NOT NULL DEFAULT 500,
    cursor_uid bigint NOT NULL DEFAULT 0,
    batch_size integer NOT NULL DEFAULT 25,
    apply_actions boolean NOT NULL DEFAULT true,
    suppress_push boolean NOT NULL DEFAULT true,
    total_inbox_at_start integer NOT NULL DEFAULT 0,
    planned_n integer NOT NULL DEFAULT 0,
    processed_run_n integer NOT NULL DEFAULT 0,
    processed_total_n integer NOT NULL DEFAULT 0,
    skipped_total_n integer NOT NULL DEFAULT 0,
    remaining_older_n integer NOT NULL DEFAULT 0,
    oldest_remaining_at timestamp with time zone,
    prompt_eligible boolean NOT NULL DEFAULT false,
    pending_command text,
    pending_scope text,
    pending_batch_size integer,
    pending_apply_actions boolean,
    requested_by text,
    requested_at timestamp with time zone,
    last_error text,
    started_at timestamp with time zone,
    completed_at timestamp with time zone,
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT inbox_catchup_state_mailbox_check CHECK (
        btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
    ),
    CONSTRAINT inbox_catchup_state_uidvalidity_check CHECK (uidvalidity >= 0),
    CONSTRAINT inbox_catchup_state_anchor_uid_check CHECK (anchor_uid >= 0),
    CONSTRAINT inbox_catchup_state_phase_check CHECK (
        phase IN ('initial_30d', 'older_prompt', 'older_manual', 'complete')
    ),
    CONSTRAINT inbox_catchup_state_status_check CHECK (
        status IN (
            'idle', 'probe_requested', 'running', 'paused',
            'awaiting_choice', 'dismissed', 'complete', 'cancelled', 'error'
        )
    ),
    CONSTRAINT inbox_catchup_state_target_scope_check CHECK (
        target_scope IN ('initial_30d', 'next_500', 'days_90', 'days_365', 'all_remaining')
    ),
    CONSTRAINT inbox_catchup_state_target_min_uid_check CHECK (target_min_uid >= 1),
    CONSTRAINT inbox_catchup_state_target_max_count_check CHECK (target_max_count >= 0),
    CONSTRAINT inbox_catchup_state_cursor_uid_check CHECK (cursor_uid >= 0),
    CONSTRAINT inbox_catchup_state_batch_size_check CHECK (batch_size BETWEEN 1 AND 200),
    CONSTRAINT inbox_catchup_state_counts_check CHECK (
        total_inbox_at_start >= 0
        AND planned_n >= 0
        AND processed_run_n >= 0
        AND processed_total_n >= 0
        AND skipped_total_n >= 0
        AND remaining_older_n >= 0
    ),
    CONSTRAINT inbox_catchup_state_pending_command_check CHECK (
        pending_command IS NULL
        OR pending_command IN ('start', 'pause', 'resume', 'cancel', 'dismiss', 'probe')
    ),
    CONSTRAINT inbox_catchup_state_pending_scope_check CHECK (
        pending_scope IS NULL
        OR pending_scope IN ('next_500', 'days_90', 'days_365', 'all_remaining')
    ),
    CONSTRAINT inbox_catchup_state_pending_batch_check CHECK (
        pending_batch_size IS NULL OR pending_batch_size BETWEEN 1 AND 200
    )
);

REVOKE ALL ON TABLE dokimasia.inbox_catchup_state FROM PUBLIC;

-- 3. Least-privilege SECURITY BARRIER view for Portal reads (dokimasia_cards)
CREATE OR REPLACE VIEW dokimasia.portal_inbox_catchup WITH (security_barrier='true') AS
SELECT s.mailbox,
       s.uidvalidity,
       s.anchor_uid,
       s.phase,
       s.status,
       s.target_scope,
       s.target_max_count,
       s.cursor_uid,
       s.batch_size,
       s.apply_actions,
       s.total_inbox_at_start,
       s.planned_n,
       s.processed_run_n,
       s.processed_total_n,
       s.skipped_total_n,
       s.remaining_older_n,
       s.oldest_remaining_at,
       s.prompt_eligible,
       s.pending_command,
       s.pending_scope,
       s.pending_batch_size,
       s.pending_apply_actions,
       s.requested_at,
       s.last_error,
       s.started_at,
       s.completed_at,
       s.updated_at
FROM dokimasia.inbox_catchup_state s;

REVOKE ALL ON TABLE dokimasia.portal_inbox_catchup FROM PUBLIC;

-- 4. Least-privilege SECURITY DEFINER RPC for operator Portal commands
CREATE OR REPLACE FUNCTION dokimasia.portal_catchup_command(
    p_mailbox text,
    p_command text,
    p_scope text DEFAULT NULL,
    p_batch_size integer DEFAULT NULL,
    p_apply_actions boolean DEFAULT NULL,
    p_actor text DEFAULT ''
) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    v_mailbox text;
    v_cmd text;
    v_scope text;
    v_actor text;
    v_row dokimasia.inbox_catchup_state%ROWTYPE;
    v_result text;
    v_new_status text;
BEGIN
    IF p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN 'invalid';
    END IF;
    v_mailbox := lower(btrim(p_mailbox));
    v_cmd := lower(btrim(COALESCE(p_command, '')));
    v_actor := 'portal:' || left(btrim(p_actor), 64);

    IF v_cmd NOT IN ('start', 'pause', 'resume', 'cancel', 'dismiss', 'probe') THEN
        RETURN 'invalid_command';
    END IF;

    IF p_scope IS NOT NULL AND btrim(p_scope) <> '' THEN
        v_scope := lower(btrim(p_scope));
        IF v_scope NOT IN ('next_500', 'days_90', 'days_365', 'all_remaining') THEN
            RETURN 'invalid_scope';
        END IF;
    ELSE
        v_scope := NULL;
    END IF;

    IF p_batch_size IS NOT NULL AND (p_batch_size < 10 OR p_batch_size > 200) THEN
        RETURN 'invalid_batch_size';
    END IF;

    SELECT * INTO v_row
    FROM dokimasia.inbox_catchup_state
    WHERE mailbox = v_mailbox
    FOR UPDATE;

    IF v_cmd = 'probe' THEN
        IF FOUND AND v_row.status IN ('running', 'probe_requested') THEN
            RETURN 'already_running';
        END IF;
        INSERT INTO dokimasia.inbox_catchup_state (
            mailbox, status, phase, prompt_eligible,
            pending_command, requested_by, requested_at, last_error, updated_at
        ) VALUES (
            v_mailbox, 'probe_requested', 'older_prompt', true,
            'probe', v_actor, clock_timestamp(), NULL, now()
        )
        ON CONFLICT (mailbox) DO UPDATE SET
            status = 'probe_requested',
            pending_command = 'probe',
            pending_scope = NULL,
            pending_batch_size = NULL,
            pending_apply_actions = NULL,
            prompt_eligible = true,
            requested_by = EXCLUDED.requested_by,
            requested_at = EXCLUDED.requested_at,
            last_error = NULL,
            updated_at = now();
        v_result := 'probed';

    ELSIF v_cmd = 'start' THEN
        IF v_scope IS NULL THEN
            RETURN 'invalid_scope';
        END IF;
        IF NOT FOUND OR v_row.status NOT IN ('awaiting_choice', 'dismissed', 'cancelled', 'paused', 'error') THEN
            RETURN 'not_ready';
        END IF;
        UPDATE dokimasia.inbox_catchup_state
        SET status = 'running',
            pending_command = 'start',
            pending_scope = v_scope,
            pending_batch_size = COALESCE(p_batch_size, v_row.batch_size),
            pending_apply_actions = COALESCE(p_apply_actions, false),
            requested_by = v_actor,
            requested_at = clock_timestamp(),
            last_error = NULL,
            updated_at = now()
        WHERE mailbox = v_mailbox;
        v_result := 'started';

    ELSIF v_cmd = 'pause' THEN
        IF NOT FOUND OR v_row.status <> 'running' THEN
            RETURN 'not_running';
        END IF;
        UPDATE dokimasia.inbox_catchup_state
        SET status = 'paused',
            pending_command = CASE WHEN pending_command = 'start' THEN 'start' ELSE NULL END,
            requested_by = v_actor,
            requested_at = clock_timestamp(),
            updated_at = now()
        WHERE mailbox = v_mailbox AND status = 'running';
        v_result := 'paused';

    ELSIF v_cmd = 'resume' THEN
        IF NOT FOUND OR v_row.status <> 'paused' THEN
            RETURN 'not_paused';
        END IF;
        UPDATE dokimasia.inbox_catchup_state
        SET status = 'running',
            batch_size = COALESCE(p_batch_size, v_row.batch_size),
            pending_batch_size = CASE
                WHEN pending_command = 'start' AND p_batch_size IS NOT NULL THEN p_batch_size
                ELSE pending_batch_size
            END,
            requested_by = v_actor,
            requested_at = clock_timestamp(),
            last_error = NULL,
            updated_at = now()
        WHERE mailbox = v_mailbox AND status = 'paused';
        v_result := 'resumed';

    ELSIF v_cmd = 'cancel' THEN
        IF NOT FOUND OR v_row.status NOT IN ('running', 'paused', 'probe_requested') THEN
            RETURN 'not_active';
        END IF;
        v_new_status := 'cancelled';
        UPDATE dokimasia.inbox_catchup_state
        SET status = v_new_status,
            phase = CASE
                WHEN (v_row.remaining_older_n + CASE WHEN v_row.status IN ('running', 'paused') AND v_row.pending_command IS NULL THEN GREATEST(0, v_row.planned_n - v_row.processed_run_n) ELSE 0 END) > 0
                THEN 'older_prompt'
                ELSE 'complete'
            END,
            remaining_older_n = v_row.remaining_older_n + CASE
                WHEN v_row.status IN ('running', 'paused') AND v_row.pending_command IS NULL
                THEN GREATEST(0, v_row.planned_n - v_row.processed_run_n)
                ELSE 0
            END,
            pending_command = NULL,
            pending_scope = NULL,
            pending_batch_size = NULL,
            pending_apply_actions = NULL,
            requested_by = v_actor,
            requested_at = clock_timestamp(),
            updated_at = now()
        WHERE mailbox = v_mailbox;
        v_result := 'cancelled';

    ELSIF v_cmd = 'dismiss' THEN
        IF NOT FOUND OR v_row.status NOT IN ('awaiting_choice', 'paused', 'cancelled', 'error') THEN
            RETURN 'not_dismissable';
        END IF;
        UPDATE dokimasia.inbox_catchup_state
        SET status = 'dismissed',
            pending_command = NULL,
            pending_scope = NULL,
            pending_batch_size = NULL,
            pending_apply_actions = NULL,
            requested_by = v_actor,
            requested_at = clock_timestamp(),
            updated_at = now()
        WHERE mailbox = v_mailbox;
        v_result := 'dismissed';
    END IF;

    IF to_regclass('dokimasia.decision_audit') IS NOT NULL THEN
        INSERT INTO dokimasia.decision_audit(
            actor, mailbox, kind, source_id, source_version, decision_id, choice, result
        ) VALUES (
            v_actor, v_mailbox, 'mail', 'inbox_catchup:' || v_mailbox, 1, NULL,
            'catchup_' || v_cmd,
            v_result || COALESCE(':' || v_scope, '')
        );
    END IF;

    RETURN v_result;
END;
$_$;

REVOKE ALL ON FUNCTION dokimasia.portal_catchup_command(text, text, text, integer, boolean, text) FROM PUBLIC;

-- 5. Least-privilege role grants
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_writer') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE dokimasia.inbox_catchup_state TO dokimasia_writer;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.portal_inbox_catchup TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_catchup_command(text, text, text, integer, boolean, text) TO dokimasia_cards;
    END IF;
END $$;
