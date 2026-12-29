-- Migration 034: Hybrid IMAP context-folder discovery, Portal consent view/RPCs,
-- and PR 4B reversible approved-folder learning schema preparation (v2026.12.24 PR 4A/4B).
--
-- Least-privilege boundaries:
--   * dokimasia_cards (Portal) has ZERO privileges on dokimasia.mailbox_context_folder;
--     reads strictly via dokimasia.portal_context_folders and writes strictly via
--     dokimasia.portal_set_context_folder_status(...) (SECURITY DEFINER).
--   * dokimasia_worker / dokimasia_mailbox_worker_base have SELECT-only on
--     dokimasia.mailbox_context_folder (PG17 PERMISSIVE + RESTRICTIVE RLS);
--     discovery updates go strictly via dokimasia.upsert_discovered_context_folder(...)
--     and dokimasia.suspend_context_folder_approval(...) which cannot self-approve
--     or overwrite human decisions.
--   * Prepared for PR 4B (avoiding a throwaway 035 migration): extends Migration 020's
--     profile_behavior_event_provenance_check, adds synthetic msg_copy ownership tracking,
--     and adds insert-if-absent dokimasia.insert_mailbox_msg_copy_if_absent(...).
--
-- Safe to run on fresh databases (after 001..033) and safe to re-run idempotently.

CREATE TABLE IF NOT EXISTS dokimasia.mailbox_context_folder (
    folder_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL CHECK (mailbox <> '' AND mailbox = lower(btrim(mailbox))),
    folder_name text NOT NULL
        CHECK (
            folder_name <> ''
            AND length(folder_name) <= 512
            AND folder_name !~ E'[\\r\\n\\x00-\\x1f\\x7f]'
            AND lower(folder_name) <> 'inbox'
        ),
    folder_uidvalidity bigint CHECK (folder_uidvalidity IS NULL OR folder_uidvalidity >= 0),
    status text NOT NULL DEFAULT 'suggested'
        CHECK (status = ANY (ARRAY[
            'suggested'::text,
            'approved_context'::text,
            'approved_learning'::text,
            'excluded'::text
        ])),
    revision bigint NOT NULL DEFAULT 1 CHECK (revision >= 1),
    provider_kind text NOT NULL DEFAULT 'standard'
        CHECK (provider_kind = ANY (ARRAY[
            'standard'::text,
            'dovecot_dot'::text,
            'fastmail'::text,
            'gmail_label'::text
        ])),
    discovery_source text NOT NULL DEFAULT 'list'
        CHECK (discovery_source = ANY (ARRAY[
            'list'::text,
            'move_human'::text,
            'move_rule'::text,
            'hybrid'::text
        ])),
    message_count integer NOT NULL DEFAULT 0 CHECK (message_count >= 0),
    uidnext bigint NOT NULL DEFAULT 0 CHECK (uidnext >= 0),
    human_move_count integer NOT NULL DEFAULT 0 CHECK (human_move_count >= 0),
    rule_move_count integer NOT NULL DEFAULT 0 CHECK (rule_move_count >= 0),
    noise_flags text[] NOT NULL DEFAULT ARRAY[]::text[]
        CHECK (COALESCE(array_length(noise_flags, 1), 0) <= 16),
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    last_activity_at timestamptz NOT NULL DEFAULT now(),
    decided_at timestamptz,
    decided_by text NOT NULL DEFAULT '',
    suspended_reason text NOT NULL DEFAULT '',
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT mailbox_context_folder_unique UNIQUE (mailbox, folder_name)
);

CREATE INDEX IF NOT EXISTS mailbox_context_folder_lookup_idx
    ON dokimasia.mailbox_context_folder (mailbox, status, last_activity_at DESC, human_move_count DESC, folder_id ASC);

CREATE INDEX IF NOT EXISTS mailbox_context_folder_id_idx
    ON dokimasia.mailbox_context_folder (mailbox, folder_id);

-- Scoped read view for Portal (owner-definer + security_barrier so dokimasia_cards needs zero base-table privileges).
CREATE OR REPLACE VIEW dokimasia.portal_context_folders WITH (security_barrier = true) AS
SELECT folder_id,
       mailbox,
       folder_name,
       folder_uidvalidity,
       status,
       revision,
       provider_kind,
       discovery_source,
       message_count,
       uidnext,
       human_move_count,
       rule_move_count,
       noise_flags,
       first_seen_at,
       last_seen_at,
       last_activity_at,
       decided_at,
       decided_by,
       suspended_reason,
       updated_at
FROM dokimasia.mailbox_context_folder;

-- Worker discovery RPC: inserts 'suggested' rows or updates bounded activity/metadata
-- WITHOUT ever promoting status or overwriting human decisions.
-- If an approved folder's UIDVALIDITY changes from a previously recorded positive value,
-- automatically suspends approval back to 'suggested' (bumping revision) so a recreated
-- folder requires fresh consent.
CREATE OR REPLACE FUNCTION dokimasia.upsert_discovered_context_folder(
    p_mailbox text,
    p_folder_name text,
    p_uidvalidity bigint DEFAULT NULL,
    p_provider_kind text DEFAULT 'standard',
    p_discovery_source text DEFAULT 'list',
    p_message_count integer DEFAULT 0,
    p_uidnext bigint DEFAULT 0,
    p_human_move_delta integer DEFAULT 0,
    p_rule_move_delta integer DEFAULT 0,
    p_noise_flags text[] DEFAULT ARRAY[]::text[],
    p_activity_at timestamptz DEFAULT NULL
) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_mb text := lower(btrim(COALESCE(p_mailbox, '')));
    v_fname text := COALESCE(p_folder_name, '');
    v_prov text := COALESCE(NULLIF(btrim(p_provider_kind), ''), 'standard');
    v_src text := COALESCE(NULLIF(btrim(p_discovery_source), ''), 'list');
    v_msg_n integer := GREATEST(0, COALESCE(p_message_count, 0));
    v_uidn bigint := GREATEST(0, COALESCE(p_uidnext, 0));
    v_hdelta integer := GREATEST(0, COALESCE(p_human_move_delta, 0));
    v_rdelta integer := GREATEST(0, COALESCE(p_rule_move_delta, 0));
    v_flags text[] := COALESCE(p_noise_flags, ARRAY[]::text[]);
    v_existing dokimasia.mailbox_context_folder%ROWTYPE;
    v_now timestamptz := now();
    v_act timestamptz := COALESCE(p_activity_at, v_now);
    v_new_src text;
    v_suspended boolean := false;
    v_row dokimasia.mailbox_context_folder%ROWTYPE;
BEGIN
    IF v_mb = '' OR NOT dokimasia.rls_mailbox_allowed(v_mb) THEN
        RAISE insufficient_privilege USING MESSAGE = 'upsert_discovered_context_folder denied for session';
    END IF;
    IF v_fname = '' OR length(v_fname) > 512 OR v_fname ~ E'[\\r\\n\\x00-\\x1f\\x7f]' OR lower(v_fname) = 'inbox' THEN
        RAISE check_violation USING MESSAGE = 'invalid context folder wire name';
    END IF;
    IF v_prov NOT IN ('standard', 'dovecot_dot', 'fastmail', 'gmail_label') THEN
        v_prov := 'standard';
    END IF;
    IF v_src NOT IN ('list', 'move_human', 'move_rule', 'hybrid') THEN
        v_src := 'list';
    END IF;
    IF COALESCE(array_length(v_flags, 1), 0) > 16 THEN
        v_flags := v_flags[1:16];
    END IF;
    IF p_uidvalidity IS NOT NULL AND p_uidvalidity < 0 THEN
        RAISE check_violation USING MESSAGE = 'invalid folder uidvalidity';
    END IF;

    SELECT * INTO v_existing
    FROM dokimasia.mailbox_context_folder
    WHERE mailbox = v_mb AND folder_name = v_fname
    FOR UPDATE;

    IF NOT FOUND THEN
        INSERT INTO dokimasia.mailbox_context_folder (
            mailbox, folder_name, folder_uidvalidity, status, revision,
            provider_kind, discovery_source, message_count, uidnext,
            human_move_count, rule_move_count, noise_flags,
            first_seen_at, last_seen_at, last_activity_at, updated_at
        ) VALUES (
            v_mb, v_fname, p_uidvalidity, 'suggested', 1,
            v_prov, v_src, v_msg_n, v_uidn,
            v_hdelta, v_rdelta, v_flags,
            v_now, v_now, v_act, v_now
        )
        RETURNING * INTO v_row;

        RETURN jsonb_build_object(
            'ok', true,
            'created', true,
            'suspended', false,
            'folder_id', v_row.folder_id,
            'status', v_row.status,
            'revision', v_row.revision
        );
    END IF;

    IF v_existing.discovery_source = v_src THEN
        v_new_src := v_src;
    ELSIF v_existing.discovery_source = 'hybrid' OR v_src = 'hybrid' THEN
        v_new_src := 'hybrid';
    ELSE
        v_new_src := 'hybrid';
    END IF;

    IF v_existing.folder_uidvalidity IS NOT NULL
       AND p_uidvalidity IS NOT NULL
       AND v_existing.folder_uidvalidity <> p_uidvalidity THEN
        IF v_existing.status IN ('approved_context', 'approved_learning') THEN
            v_suspended := true;
        END IF;
    END IF;

    UPDATE dokimasia.mailbox_context_folder
       SET folder_uidvalidity = COALESCE(p_uidvalidity, folder_uidvalidity),
           status = CASE WHEN v_suspended THEN 'suggested' ELSE status END,
           revision = CASE WHEN v_suspended THEN revision + 1 ELSE revision END,
           suspended_reason = CASE WHEN v_suspended THEN 'uidvalidity_changed' ELSE suspended_reason END,
           provider_kind = v_prov,
           discovery_source = v_new_src,
           message_count = v_msg_n,
           uidnext = CASE
               WHEN v_existing.folder_uidvalidity IS NOT NULL
                    AND p_uidvalidity IS NOT NULL
                    AND v_existing.folder_uidvalidity <> p_uidvalidity
               THEN v_uidn
               ELSE GREATEST(uidnext, v_uidn)
           END,
           human_move_count = human_move_count + v_hdelta,
           rule_move_count = rule_move_count + v_rdelta,
           noise_flags = v_flags,
           last_seen_at = v_now,
           last_activity_at = GREATEST(last_activity_at, v_act),
           updated_at = v_now
     WHERE folder_id = v_existing.folder_id
    RETURNING * INTO v_row;

    RETURN jsonb_build_object(
        'ok', true,
        'created', false,
        'suspended', v_suspended,
        'folder_id', v_row.folder_id,
        'status', v_row.status,
        'revision', v_row.revision
    );
END;
$$;

-- Worker suspension RPC: suspends stale approvals when a previously approved folder
-- disappears from LIST or changes UIDVALIDITY. Cannot approve or exclude.
CREATE OR REPLACE FUNCTION dokimasia.suspend_context_folder_approval(
    p_mailbox text,
    p_folder_name text,
    p_reason text DEFAULT 'folder_missing'
) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_mb text := lower(btrim(COALESCE(p_mailbox, '')));
    v_fname text := COALESCE(p_folder_name, '');
    v_reason text := COALESCE(NULLIF(btrim(p_reason), ''), 'folder_missing');
    v_row dokimasia.mailbox_context_folder%ROWTYPE;
BEGIN
    IF v_mb = '' OR NOT dokimasia.rls_mailbox_allowed(v_mb) THEN
        RAISE insufficient_privilege USING MESSAGE = 'suspend_context_folder_approval denied for session';
    END IF;
    IF v_reason NOT IN ('folder_missing', 'uidvalidity_changed', 'excluded_by_config') THEN
        v_reason := 'folder_missing';
    END IF;

    UPDATE dokimasia.mailbox_context_folder
       SET status = 'suggested',
           revision = revision + 1,
           suspended_reason = v_reason,
           updated_at = now()
     WHERE mailbox = v_mb
       AND folder_name = v_fname
       AND status IN ('approved_context', 'approved_learning')
    RETURNING * INTO v_row;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', true, 'suspended', false);
    END IF;

    RETURN jsonb_build_object(
        'ok', true,
        'suspended', true,
        'folder_id', v_row.folder_id,
        'status', v_row.status,
        'revision', v_row.revision,
        'reason', v_reason
    );
END;
$$;

-- Portal least-privilege decision RPC: validates mailbox, folder_id, exact wire folder_name,
-- expected optimistic-concurrency revision, and target status.
CREATE OR REPLACE FUNCTION dokimasia.portal_set_context_folder_status(
    p_mailbox text,
    p_folder_id bigint,
    p_folder_name text,
    p_expected_revision bigint,
    p_target_status text,
    p_actor text
) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_mb text := lower(btrim(COALESCE(p_mailbox, '')));
    v_fname text := COALESCE(p_folder_name, '');
    v_target text := lower(btrim(COALESCE(p_target_status, '')));
    v_actor text := btrim(COALESCE(p_actor, ''));
    v_existing dokimasia.mailbox_context_folder%ROWTYPE;
    v_row dokimasia.mailbox_context_folder%ROWTYPE;
BEGIN
    IF v_mb = '' OR v_fname = '' OR v_actor = '' OR p_folder_id IS NULL OR p_folder_id < 1 THEN
        RAISE check_violation USING MESSAGE = 'invalid context folder decision parameters';
    END IF;
    IF v_target NOT IN ('suggested', 'approved_context', 'approved_learning', 'excluded') THEN
        RAISE check_violation USING MESSAGE = 'invalid context folder target status';
    END IF;
    IF p_expected_revision IS NULL OR p_expected_revision < 1 THEN
        RAISE check_violation USING MESSAGE = 'invalid expected revision';
    END IF;

    SELECT * INTO v_existing
    FROM dokimasia.mailbox_context_folder
    WHERE folder_id = p_folder_id
      AND mailbox = v_mb
      AND folder_name = v_fname
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN jsonb_build_object('ok', false, 'reason', 'not_found');
    END IF;

    IF v_existing.revision <> p_expected_revision THEN
        RETURN jsonb_build_object(
            'ok', false,
            'reason', 'revision_conflict',
            'current_revision', v_existing.revision,
            'current_status', v_existing.status
        );
    END IF;

    UPDATE dokimasia.mailbox_context_folder
       SET status = v_target,
           revision = revision + 1,
           decided_at = CASE WHEN v_target = 'suggested' THEN NULL ELSE now() END,
           decided_by = CASE WHEN v_target = 'suggested' THEN '' ELSE left(v_actor, 160) END,
           suspended_reason = '',
           updated_at = now()
     WHERE folder_id = v_existing.folder_id
    RETURNING * INTO v_row;

    RETURN jsonb_build_object(
        'ok', true,
        'folder_id', v_row.folder_id,
        'mailbox', v_row.mailbox,
        'folder_name', v_row.folder_name,
        'status', v_row.status,
        'revision', v_row.revision,
        'decided_by', v_row.decided_by
    );
END;
$$;

-- ===========================================================================
-- PR 4B preparation (in Migration 034 so no throwaway 035 migration is needed)
-- ===========================================================================

-- 1. Idempotently extend Migration 020 provenance CHECK for approved custom folders
--    and add synthetic msg_copy ownership tracking columns.
ALTER TABLE dokimasia.profile_behavior_event
    ADD COLUMN IF NOT EXISTS owned_msg_copy boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS owned_copy_folder text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS owned_copy_uidvalidity bigint,
    ADD COLUMN IF NOT EXISTS owned_copy_uid bigint,
    ADD COLUMN IF NOT EXISTS owned_copy_mid text NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS owned_copy_folder_class text NOT NULL DEFAULT '';

ALTER TABLE dokimasia.profile_behavior_event
    DROP CONSTRAINT IF EXISTS profile_behavior_event_provenance_check;

ALTER TABLE dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_provenance_check CHECK (
        provenance = ANY (ARRAY[
            'human_likely'::text,
            'automated_suspect'::text,
            'pending_investigation'::text,
            'reversed_adverse'::text,
            'approved_folder_rule'::text,
            'approved_folder_human'::text,
            'approved_folder_unknown'::text
        ])
    );

-- 2. Scoped insert-if-absent msg_copy RPC returning true iff THIS call inserted a
--    brand-new synthetic msg_copy row (never overwriting or claiming ownership of an
--    independently harvested row).
CREATE OR REPLACE FUNCTION dokimasia.insert_mailbox_msg_copy_if_absent(
    p_mailbox text,
    p_folder text,
    p_uidvalidity bigint,
    p_uid bigint,
    p_mid text,
    p_folder_class text,
    p_direction text DEFAULT 'i',
    p_sent_at timestamptz DEFAULT NULL,
    p_from_addr text DEFAULT NULL,
    p_from_dom text DEFAULT NULL
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_mb text := lower(btrim(COALESCE(p_mailbox, '')));
    v_other_owner boolean;
    v_own_copy boolean;
    v_existing_from text;
    v_existing_sent_at timestamptz;
    v_msg_exists boolean := false;
    v_rowcount integer := 0;
BEGIN
    IF v_mb = '' OR NOT dokimasia.rls_mailbox_allowed(v_mb) THEN
        RAISE insufficient_privilege USING MESSAGE = 'insert_mailbox_msg_copy_if_absent denied for session';
    END IF;
    IF p_mid IS NULL OR btrim(p_mid) = '' THEN
        RAISE check_violation USING MESSAGE = 'mid required';
    END IF;
    IF p_folder IS NULL OR btrim(p_folder) = '' THEN
        RAISE check_violation USING MESSAGE = 'folder required';
    END IF;
    IF p_folder_class IS NULL OR p_folder_class NOT IN ('inbox', 'archive', 'other', 'junk', 'trash', 'sent', 'draft') THEN
        RAISE check_violation USING MESSAGE = 'invalid folder_class';
    END IF;

    SELECT EXISTS (
        SELECT 1 FROM dokimasia.msg_copy mc
        WHERE mc.mid = p_mid AND lower(mc.mailbox) <> v_mb
    ) INTO v_other_owner;

    SELECT EXISTS (
        SELECT 1 FROM dokimasia.msg_copy mc
        WHERE mc.mid = p_mid AND lower(mc.mailbox) = v_mb
    ) INTO v_own_copy;

    SELECT true, m.from_addr, m.sent_at
    INTO v_msg_exists, v_existing_from, v_existing_sent_at
    FROM dokimasia.msg m
    WHERE m.mid = p_mid;

    IF v_other_owner AND NOT v_own_copy THEN
        IF NOT COALESCE(v_msg_exists, false)
           OR v_existing_from IS NULL OR btrim(v_existing_from) = ''
           OR p_from_addr IS NULL OR btrim(p_from_addr) = ''
           OR lower(btrim(v_existing_from)) <> lower(btrim(p_from_addr)) THEN
            RAISE insufficient_privilege USING MESSAGE = 'msg provenance mismatch for cross-mailbox mid';
        END IF;
        IF v_existing_sent_at IS NOT NULL THEN
            IF p_sent_at IS NULL
               OR ABS(EXTRACT(EPOCH FROM (v_existing_sent_at - p_sent_at))) > 60 THEN
                RAISE insufficient_privilege USING MESSAGE = 'msg timestamp provenance mismatch for cross-mailbox mid';
            END IF;
        END IF;
    END IF;

    INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom, direction)
    VALUES (p_mid, p_sent_at, p_from_addr, p_from_dom, COALESCE(NULLIF(p_direction, ''), 'i'))
    ON CONFLICT (mid) DO NOTHING;

    INSERT INTO dokimasia.msg_copy(mailbox, folder, uid, uidvalidity, mid, folder_class, direction)
    VALUES (v_mb, p_folder, p_uid, p_uidvalidity, p_mid, p_folder_class, COALESCE(NULLIF(p_direction, ''), 'i'))
    ON CONFLICT (mailbox, folder, uidvalidity, uid) DO NOTHING;

    GET DIAGNOSTICS v_rowcount = ROW_COUNT;
    RETURN v_rowcount > 0;
END;
$$;

-- ===========================================================================
-- Row-Level Security & Least-Privilege Grants
-- ===========================================================================

ALTER TABLE dokimasia.mailbox_context_folder ENABLE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.mailbox_context_folder NO FORCE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE dokimasia.mailbox_context_folder FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.portal_context_folders FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.upsert_discovered_context_folder(
    text, text, bigint, text, text, integer, bigint, integer, integer, text[], timestamptz
) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.suspend_context_folder_approval(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.portal_set_context_folder_status(text, bigint, text, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.insert_mailbox_msg_copy_if_absent(
    text, text, bigint, bigint, text, text, text, timestamptz, text, text
) FROM PUBLIC;

DO $$
DECLARE
    v_sys_roles text;
    v_worker_roles text;
    v_r text;
BEGIN
    -- Explicitly strip any inherited/replayed base-table DML from all runtime roles.
    FOREACH v_r IN ARRAY ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base',
        'dokimasia_cards',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_backup',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ]
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_r) THEN
            EXECUTE format('REVOKE ALL ON TABLE dokimasia.mailbox_context_folder FROM %I', v_r);
            EXECUTE format('REVOKE ALL ON TABLE dokimasia.portal_context_folders FROM %I', v_r);
        END IF;
    END LOOP;

    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_sys_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_ops',
        'dokimasia_monitor',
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

    DROP POLICY IF EXISTS rls_system_roles ON dokimasia.mailbox_context_folder;
    DROP POLICY IF EXISTS rls_backup_read ON dokimasia.mailbox_context_folder;
    DROP POLICY IF EXISTS rls_worker_mailbox ON dokimasia.mailbox_context_folder;
    DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.mailbox_context_folder;

    IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
        EXECUTE format(
            'CREATE POLICY rls_system_roles ON dokimasia.mailbox_context_folder '
            'AS PERMISSIVE FOR SELECT TO %s USING (true)',
            v_sys_roles
        );
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
        CREATE POLICY rls_backup_read ON dokimasia.mailbox_context_folder
            AS PERMISSIVE FOR SELECT TO dokimasia_backup USING (true);
        GRANT SELECT ON TABLE dokimasia.mailbox_context_folder TO dokimasia_backup;
        GRANT SELECT ON TABLE dokimasia.portal_context_folders TO dokimasia_backup;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        GRANT SELECT ON TABLE dokimasia.mailbox_context_folder TO dokimasia_ops;
        GRANT SELECT ON TABLE dokimasia.portal_context_folders TO dokimasia_ops;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_monitor') THEN
        GRANT SELECT ON TABLE dokimasia.mailbox_context_folder TO dokimasia_monitor;
        GRANT SELECT ON TABLE dokimasia.portal_context_folders TO dokimasia_monitor;
    END IF;

    -- Portal role: ZERO base-table privileges; ONLY view SELECT + decision RPC EXECUTE.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.portal_context_folders TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_set_context_folder_status(
            text, bigint, text, bigint, text, text
        ) TO dokimasia_cards;
    END IF;

    -- Worker roles: SELECT-only on base table (PERMISSIVE + RESTRICTIVE RLS);
    -- discovery/suspension/insert-if-absent strictly via scoped SECURITY DEFINER RPCs.
    IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
        EXECUTE format(
            'CREATE POLICY rls_worker_mailbox ON dokimasia.mailbox_context_folder '
            'AS PERMISSIVE FOR SELECT TO %s '
            'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
            v_worker_roles
        );
        EXECUTE format(
            'CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.mailbox_context_folder '
            'AS RESTRICTIVE FOR ALL TO %s '
            'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
            'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
            v_worker_roles
        );

        EXECUTE format('GRANT SELECT ON TABLE dokimasia.mailbox_context_folder TO %s', v_worker_roles);
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION dokimasia.upsert_discovered_context_folder('
            'text, text, bigint, text, text, integer, bigint, integer, integer, text[], timestamptz) TO %s',
            v_worker_roles
        );
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION dokimasia.suspend_context_folder_approval(text, text, text) TO %s',
            v_worker_roles
        );
        EXECUTE format(
            'GRANT EXECUTE ON FUNCTION dokimasia.insert_mailbox_msg_copy_if_absent('
            'text, text, bigint, bigint, text, text, text, timestamptz, text, text) TO %s',
            v_worker_roles
        );
    END IF;
END $$;
