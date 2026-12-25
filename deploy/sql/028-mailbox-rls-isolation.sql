-- 027-mailbox-rls-isolation.sql
-- Per-mailbox PostgreSQL 17 RESTRICTIVE Row-Level Security, trustworthy
-- session_user mailbox bindings, shared msg/msg_recip SECURITY DEFINER upsert
-- helpers, view hardening, and Option B revocation of IMAP-ingest writes from
-- dokimasia_ops.
--
-- Safe on fresh databases (after 001..026) and idempotent on re-run / restore
-- grant replay (`dokimasia.migrate --reapply-grants`).

-- 1. Mailbox role binding table (owner-managed; invisible to runtime roles).
CREATE TABLE IF NOT EXISTS dokimasia.mailbox_role_binding (
    role_name   text PRIMARY KEY,
    mailbox     text NOT NULL REFERENCES dokimasia.mailbox(addr),
    active      boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    revoked_at  timestamptz
);

CREATE INDEX IF NOT EXISTS mailbox_role_binding_mailbox_active_idx
    ON dokimasia.mailbox_role_binding(mailbox)
    WHERE active = true AND revoked_at IS NULL;

REVOKE ALL ON TABLE dokimasia.mailbox_role_binding FROM PUBLIC;

-- Supporting index for msg / msg_recip EXISTS RLS subquery.
CREATE INDEX IF NOT EXISTS msg_copy_mid_mailbox_idx
    ON dokimasia.msg_copy(mid, mailbox);

-- 2. Trustworthy STABLE SECURITY DEFINER RLS predicates keyed on authenticated
--    session_user (never IMMUTABLE; fails closed on absent/revoked bindings and
--    on any non-superuser SET ROLE context).
CREATE OR REPLACE FUNCTION dokimasia.rls_mailbox_allowed(
    p_row_mailbox text,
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
    IF p_row_mailbox IS NULL OR btrim(p_row_mailbox) = '' THEN
        RETURN false;
    END IF;

    SELECT COALESCE(r.rolsuper, false)
    INTO v_session_is_super
    FROM pg_catalog.pg_roles r
    WHERE r.rolname = session_user;

    IF p_invoker_role IS NOT NULL AND p_invoker_role <> session_user THEN
        -- Fail closed on any non-superuser SET ROLE context; superuser sessions
        -- (e.g. disposable-PG test harness SET ROLE) evaluate the target role.
        IF NOT COALESCE(v_session_is_super, false) THEN
            RETURN false;
        END IF;
        v_eff_role := p_invoker_role;
    ELSE
        v_eff_role := session_user;
    END IF;

    IF v_eff_role IN (
        'dokimasia',
        'postgres',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_backup',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ) THEN
        RETURN true;
    END IF;

    -- Explicit shared single-container quickstart role (unbound only).
    IF v_eff_role = 'dokimasia_worker'
       AND NOT EXISTS (
           SELECT 1
           FROM dokimasia.mailbox_role_binding b
           WHERE b.role_name = v_eff_role
       ) THEN
        RETURN true;
    END IF;

    -- Bound mailbox worker role: must be active and not revoked.
    RETURN EXISTS (
        SELECT 1
        FROM dokimasia.mailbox_role_binding b
        WHERE b.role_name = v_eff_role
          AND b.active = true
          AND b.revoked_at IS NULL
          AND lower(b.mailbox) = lower(p_row_mailbox)
    );
END;
$$;

CREATE OR REPLACE FUNCTION dokimasia.rls_meta_key_allowed(
    p_key text,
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
    v_mb text;
BEGIN
    IF p_key IS NULL OR btrim(p_key) = '' THEN
        RETURN false;
    END IF;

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

    IF v_eff_role IN (
        'dokimasia',
        'postgres',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_cards',
        'dokimasia_backup',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ) THEN
        RETURN true;
    END IF;

    IF v_eff_role = 'dokimasia_worker'
       AND NOT EXISTS (
           SELECT 1
           FROM dokimasia.mailbox_role_binding b
           WHERE b.role_name = v_eff_role
       ) THEN
        RETURN true;
    END IF;

    -- Non-PII global operational counters shared by workers.
    IF p_key = 'cache_generation' OR p_key LIKE 'vt:%' THEN
        RETURN EXISTS (
            SELECT 1
            FROM dokimasia.mailbox_role_binding b
            WHERE b.role_name = v_eff_role
              AND b.active = true
              AND b.revoked_at IS NULL
        );
    END IF;

    -- Mailbox-scoped meta keys: <prefix>:<mailbox>[:<rest>]
    v_mb := split_part(p_key, ':', 2);
    IF v_mb IS NULL OR btrim(v_mb) = '' THEN
        RETURN false;
    END IF;

    RETURN dokimasia.rls_mailbox_allowed(v_mb, p_invoker_role);
END;
$$;

CREATE OR REPLACE FUNCTION dokimasia.rls_is_unbound_shared_worker(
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

    RETURN v_eff_role = 'dokimasia_worker'
       AND NOT EXISTS (
           SELECT 1
           FROM dokimasia.mailbox_role_binding b
           WHERE b.role_name = 'dokimasia_worker'
       );
END;
$$;

REVOKE ALL ON FUNCTION dokimasia.rls_mailbox_allowed(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.rls_meta_key_allowed(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.rls_is_unbound_shared_worker(text) FROM PUBLIC;

-- 3. Harden worker-callable SECURITY DEFINER functions against cross-mailbox access.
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
    IF NOT dokimasia.rls_mailbox_allowed(p_mailbox) THEN
        RAISE insufficient_privilege USING MESSAGE = 'mailbox write pause denied for session';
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
END;
$$;

CREATE OR REPLACE FUNCTION dokimasia.lock_decision_mail(
    box text,
    validity bigint,
    incident_uid bigint
) RETURNS TABLE(uidvalidity bigint, uid bigint, from_addr text, message_id text, status text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NOT dokimasia.rls_mailbox_allowed(box) THEN
        RAISE insufficient_privilege USING MESSAGE = 'lock_decision_mail denied for session';
    END IF;
    RETURN QUERY SELECT m.uidvalidity, m.uid, m.from_addr, m.message_id, m.status
        FROM dokimasia.mail m WHERE m.mailbox = box AND m.uidvalidity = validity AND m.uid = incident_uid
        FOR UPDATE OF m;
END;
$$;

CREATE OR REPLACE FUNCTION dokimasia.research_has_review_question(
    box text,
    case_id bigint
) RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NOT dokimasia.rls_mailbox_allowed(box) THEN
        RAISE insufficient_privilege USING MESSAGE = 'research_has_review_question denied for session';
    END IF;
    RETURN EXISTS (
        SELECT FROM dokimasia.escalations e
        WHERE e.mailbox = box AND e.id = case_id
          AND (e.auto_decision_id IS NOT NULL OR EXISTS (
              SELECT FROM dokimasia.mail m
              JOIN dokimasia.decision d
                ON d.kind = 'mail' AND d.mailbox = m.mailbox
               AND d.source_id = m.uidvalidity::text || ':' || m.uid::text
              WHERE m.mailbox = box AND m.uidvalidity = e.uidvalidity AND m.uid = e.uid
                AND m.message_id = e.message_id AND m.from_addr = e.from_addr
          ))
    );
END;
$$;

-- 3b. Notice batch RLS predicate: an isolated mailbox worker may ONLY see or
--     update a decision_notice_batch when it has at least one linked decision
--     or source alert AND zero linked decisions/alerts belonging to other mailboxes.
CREATE OR REPLACE FUNCTION dokimasia.rls_notice_batch_allowed(
    p_batch_id uuid,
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
    v_total integer := 0;
    v_all_allowed boolean := false;
BEGIN
    IF p_batch_id IS NULL THEN
        RETURN false;
    END IF;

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

    IF dokimasia.rls_is_unbound_shared_worker(v_eff_role) THEN
        RETURN true;
    END IF;

    WITH linked AS (
        SELECT d.mailbox AS mb
        FROM dokimasia.decision_notice_member m
        JOIN dokimasia.decision d ON d.id = m.decision_id
        WHERE m.batch_id = p_batch_id
        UNION ALL
        SELECT a.mailbox AS mb
        FROM dokimasia.decision_notice_batch b
        JOIN dokimasia.alerts a ON a.id = b.source_alert
        WHERE b.id = p_batch_id
          AND b.source_alert IS NOT NULL
    )
    SELECT COUNT(*)::integer, COALESCE(BOOL_AND(dokimasia.rls_mailbox_allowed(mb, v_eff_role)), false)
    INTO v_total, v_all_allowed
    FROM linked;

    RETURN v_total > 0 AND v_all_allowed;
END;
$$;

REVOKE ALL ON FUNCTION dokimasia.rls_notice_batch_allowed(uuid, text) FROM PUBLIC;

-- 4. Narrow SECURITY DEFINER helpers for shared msg / msg_recip writes.
--    Validates rls_mailbox_allowed(p_mailbox), requires message provenance
--    when linking onto a mid already owned by another mailbox (preventing
--    cross-mailbox msg/msg_recip exfiltration oracles), and blocks foreign
--    recipient poisoning on shared mids.
CREATE OR REPLACE FUNCTION dokimasia.upsert_mailbox_msg(
    p_mailbox text,
    p_folder text,
    p_uidvalidity bigint,
    p_uid bigint,
    p_mid text,
    p_folder_class text,
    p_direction text,
    p_sent_at timestamptz DEFAULT NULL,
    p_from_addr text DEFAULT NULL,
    p_from_dom text DEFAULT NULL,
    p_to_hash text DEFAULT NULL,
    p_subj_key text DEFAULT NULL,
    p_thread text DEFAULT NULL,
    p_has_attach boolean DEFAULT false,
    p_is_list boolean DEFAULT false,
    p_size integer DEFAULT NULL,
    p_in_reply_to text DEFAULT NULL,
    p_update_msg boolean DEFAULT true
) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_other_owner boolean;
    v_own_copy boolean;
    v_existing_from text;
    v_existing_sent_at timestamptz;
    v_existing_subj_key text;
    v_msg_exists boolean := false;
BEGIN
    IF NOT dokimasia.rls_mailbox_allowed(p_mailbox) THEN
        RAISE insufficient_privilege USING MESSAGE = 'upsert_mailbox_msg denied for session';
    END IF;
    IF p_mid IS NULL OR btrim(p_mid) = '' THEN
        RAISE check_violation USING MESSAGE = 'mid required';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM dokimasia.msg_copy mc
        WHERE mc.mid = p_mid
          AND lower(mc.mailbox) <> lower(p_mailbox)
    ) INTO v_other_owner;

    SELECT EXISTS (
        SELECT 1
        FROM dokimasia.msg_copy mc
        WHERE mc.mid = p_mid
          AND lower(mc.mailbox) = lower(p_mailbox)
    ) INTO v_own_copy;

    SELECT true, m.from_addr, m.sent_at, m.subj_key
    INTO v_msg_exists, v_existing_from, v_existing_sent_at, v_existing_subj_key
    FROM dokimasia.msg m
    WHERE m.mid = p_mid;

    -- When another mailbox already owns this mid and the caller does not yet
    -- hold a copy, require proof of message provenance (matching sender and
    -- sent_at/subj_key when recorded) so a compromised worker cannot forge a
    -- msg_copy link to exfiltrate another mailbox's msg/msg_recip metadata.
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
        IF v_existing_subj_key IS NOT NULL AND p_subj_key IS NOT NULL
           AND v_existing_subj_key <> p_subj_key THEN
            RAISE insufficient_privilege USING MESSAGE = 'msg subject provenance mismatch for cross-mailbox mid';
        END IF;
    END IF;

    IF p_update_msg AND NOT v_other_owner THEN
        INSERT INTO dokimasia.msg(
            mid, sent_at, from_addr, from_dom, to_hash, subj_key, thread,
            has_attach, is_list, size, direction, in_reply_to
        )
        VALUES (
            p_mid, p_sent_at, p_from_addr, p_from_dom, p_to_hash, p_subj_key, p_thread,
            COALESCE(p_has_attach, false), COALESCE(p_is_list, false), p_size,
            p_direction, p_in_reply_to
        )
        ON CONFLICT (mid) DO UPDATE SET
            sent_at = COALESCE(EXCLUDED.sent_at, dokimasia.msg.sent_at),
            from_addr = COALESCE(EXCLUDED.from_addr, dokimasia.msg.from_addr),
            from_dom = COALESCE(EXCLUDED.from_dom, dokimasia.msg.from_dom),
            to_hash = COALESCE(EXCLUDED.to_hash, dokimasia.msg.to_hash),
            subj_key = COALESCE(EXCLUDED.subj_key, dokimasia.msg.subj_key),
            thread = COALESCE(EXCLUDED.thread, dokimasia.msg.thread),
            has_attach = EXCLUDED.has_attach,
            is_list = EXCLUDED.is_list,
            size = COALESCE(EXCLUDED.size, dokimasia.msg.size),
            direction = COALESCE(dokimasia.msg.direction, EXCLUDED.direction),
            in_reply_to = COALESCE(EXCLUDED.in_reply_to, dokimasia.msg.in_reply_to);
    ELSE
        INSERT INTO dokimasia.msg(
            mid, sent_at, from_addr, from_dom, to_hash, subj_key, thread,
            has_attach, is_list, size, direction, in_reply_to
        )
        VALUES (
            p_mid, p_sent_at, p_from_addr, p_from_dom, p_to_hash, p_subj_key, p_thread,
            COALESCE(p_has_attach, false), COALESCE(p_is_list, false), p_size,
            p_direction, p_in_reply_to
        )
        ON CONFLICT (mid) DO NOTHING;
    END IF;

    INSERT INTO dokimasia.msg_copy(
        mailbox, folder, uidvalidity, uid, mid, folder_class, direction
    )
    VALUES (
        p_mailbox, p_folder, p_uidvalidity, p_uid, p_mid, p_folder_class, p_direction
    )
    ON CONFLICT (mailbox, folder, uidvalidity, uid) DO UPDATE SET
        mid = EXCLUDED.mid,
        folder_class = EXCLUDED.folder_class,
        direction = EXCLUDED.direction;
END;
$$;

CREATE OR REPLACE FUNCTION dokimasia.upsert_mailbox_msg_recip(
    p_mailbox text,
    p_mid text,
    p_addr text,
    p_kind text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    v_inserted integer;
    v_other_owner boolean;
BEGIN
    IF NOT dokimasia.rls_mailbox_allowed(p_mailbox) THEN
        RAISE insufficient_privilege USING MESSAGE = 'upsert_mailbox_msg_recip denied for session';
    END IF;
    IF NOT EXISTS (
        SELECT 1
        FROM dokimasia.msg_copy mc
        WHERE lower(mc.mailbox) = lower(p_mailbox)
          AND mc.mid = p_mid
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'msg_copy not owned by mailbox';
    END IF;
    -- Idempotent no-op if this recipient row already exists (e.g. legitimate CC'd mail).
    IF EXISTS (
        SELECT 1
        FROM dokimasia.msg_recip mr
        WHERE mr.mid = p_mid
          AND mr.addr = p_addr
          AND mr.kind = p_kind
    ) THEN
        RETURN false;
    END IF;
    SELECT EXISTS (
        SELECT 1
        FROM dokimasia.msg_copy mc
        WHERE mc.mid = p_mid
          AND lower(mc.mailbox) <> lower(p_mailbox)
    ) INTO v_other_owner;
    IF v_other_owner AND lower(COALESCE(p_addr, '')) <> lower(p_mailbox) THEN
        RAISE insufficient_privilege USING MESSAGE = 'cannot insert foreign recipient on cross-mailbox mid';
    END IF;
    INSERT INTO dokimasia.msg_recip(mid, addr, kind)
    VALUES (p_mid, p_addr, p_kind)
    ON CONFLICT (mid, addr, kind) DO NOTHING;
    GET DIAGNOSTICS v_inserted = ROW_COUNT;
    RETURN v_inserted > 0;
END;
$$;

REVOKE ALL ON FUNCTION dokimasia.upsert_mailbox_msg(
    text, text, bigint, bigint, text, text, text, timestamptz, text, text,
    text, text, text, boolean, boolean, integer, text, boolean
) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.upsert_mailbox_msg_recip(text, text, text, text) FROM PUBLIC;

-- 5. View hardening: worker-accessible views use security_barrier=true and enforce
--    session_user mailbox RLS via rls_mailbox_allowed() without breaking owner-context
--    Portal/Monitor views (mailbox_action_status, profile_answer_policy, profile_manual_portal).
CREATE OR REPLACE VIEW dokimasia.profile_manual_gate_current
WITH (security_barrier = true) AS
SELECT m.addr AS mailbox,
       COALESCE(g.cohort, 0::bigint) AS cohort,
       CASE
           WHEN g.mode IS NOT NULL THEN g.mode
           WHEN p.mode = 'card_only'::text THEN 'restore_only'::text
           ELSE 'spam_restore'::text
       END AS mode
FROM dokimasia.mailbox m
LEFT JOIN LATERAL (
    SELECT g_1.cohort, g_1.mode
    FROM dokimasia.profile_manual_gate g_1
    WHERE g_1.mailbox = m.addr
    ORDER BY g_1.cohort DESC
    LIMIT 1
) g ON true
LEFT JOIN LATERAL (
    SELECT p_1.mode
    FROM dokimasia.profile_action_policy p_1
    WHERE p_1.mailbox = m.addr
    ORDER BY p_1.policy_id DESC
    LIMIT 1
) p ON true
WHERE (NOT EXISTS (
          SELECT 1 FROM dokimasia.profile_action_outbox x
          WHERE x.mailbox = m.addr
            AND x.status = ANY (ARRAY['applying'::text, 'copy_verified'::text, 'uncertain'::text])
      ))
  AND (NOT EXISTS (
          SELECT 1 FROM dokimasia.card_action x
          WHERE x.mailbox = m.addr
            AND x.action = ANY (ARRAY['hold'::text, 'junk'::text])
            AND x.used_at IS NOT NULL
            AND x.applied_at IS NULL
            AND COALESCE(x.result, ''::text) <> ALL (ARRAY['skipped'::text, 'recorded'::text])
            AND COALESCE(btrim(x.skip_reason), ''::text) = ''::text
            AND COALESCE(x.attempts, 0) < 3
      ))
  AND dokimasia.rls_mailbox_allowed(m.addr);

CREATE OR REPLACE VIEW dokimasia.profile_manual_bound
WITH (security_barrier = true) AS
SELECT d.id,
       d.mailbox,
       CASE
           WHEN ar.action_id IS NOT NULL
            AND (ar.proof -> 'copy_verified'::text) = 'true'::jsonb
            AND (ar.proof -> 'source_absent'::text) = 'true'::jsonb
            AND COALESCE(ar.proof ->> 'destination'::text, ''::text) = ANY (ARRAY['AI Reviewed'::text, 'AI Quarantine'::text])
            AND COALESCE(ar.proof ->> 'dest_validity'::text, ''::text) ~ '^[0-9]+$'::text
            AND COALESCE(ar.proof ->> 'dest_uid'::text, ''::text) ~ '^[0-9]+$'::text
           THEN ar.proof ->> 'destination'::text
           ELSE s.folder
       END AS folder,
       CASE
           WHEN ar.action_id IS NOT NULL
            AND (ar.proof -> 'copy_verified'::text) = 'true'::jsonb
            AND (ar.proof -> 'source_absent'::text) = 'true'::jsonb
            AND COALESCE(ar.proof ->> 'destination'::text, ''::text) = ANY (ARRAY['AI Reviewed'::text, 'AI Quarantine'::text])
            AND COALESCE(ar.proof ->> 'dest_validity'::text, ''::text) ~ '^[0-9]+$'::text
            AND COALESCE(ar.proof ->> 'dest_uid'::text, ''::text) ~ '^[0-9]+$'::text
           THEN (ar.proof ->> 'dest_validity'::text)::bigint
           ELSE s.uidvalidity
       END AS uidvalidity,
       CASE
           WHEN ar.action_id IS NOT NULL
            AND (ar.proof -> 'copy_verified'::text) = 'true'::jsonb
            AND (ar.proof -> 'source_absent'::text) = 'true'::jsonb
            AND COALESCE(ar.proof ->> 'destination'::text, ''::text) = ANY (ARRAY['AI Reviewed'::text, 'AI Quarantine'::text])
            AND COALESCE(ar.proof ->> 'dest_validity'::text, ''::text) ~ '^[0-9]+$'::text
            AND COALESCE(ar.proof ->> 'dest_uid'::text, ''::text) ~ '^[0-9]+$'::text
           THEN (ar.proof ->> 'dest_uid'::text)::bigint
           ELSE s.uid
       END AS uid,
       s.snapshot_digest,
       s.observation_id,
       e.from_addr AS sender,
       e.message_id AS mid,
       (c.kind_source = 'human'::text) AS labelled,
       jsonb_build_array(c.kind, c.kind_source, c.approved_by, c.approved_at, c.profile_block_owner) AS label_revision
FROM dokimasia.decision d
JOIN dokimasia.decision_review_source e USING (id, mailbox)
JOIN dokimasia.profile_decision_source s
  ON s.mailbox = e.mailbox AND s.uidvalidity = e.uidvalidity AND s.uid = e.uid
LEFT JOIN LATERAL (
    SELECT a_1.action_id
    FROM dokimasia.profile_action_outbox a_1
    WHERE a_1.mailbox = s.mailbox
      AND a_1.source_key = s.source_key
      AND a_1.version = 'profile_action_v1'::text
      AND a_1.effective_action = 'move'::text
      AND a_1.status = 'succeeded'::text
    ORDER BY a_1.action_id DESC
    LIMIT 1
) auto ON true
LEFT JOIN dokimasia.profile_action_receipt ar
  ON ar.action_id = auto.action_id AND ar.reason = 'moved_verified'::text
LEFT JOIN dokimasia.contact c
  ON c.mailbox = d.mailbox AND c.addr = e.from_addr
WHERE (NOT e.binding_incomplete)
  AND d.advice_for IS NULL
  AND e.canonical IS NULL
  AND s.reason = ANY (ARRAY['ordinary'::text, 'shape_only'::text, 'profile_delta'::text, 'stage2'::text])
  AND (s.dossier -> 'sender_unique'::text) = 'true'::jsonb
  AND e.message_id ~ '^<[^[:space:]<>]+@[^[:space:]<>]+>$'::text
  AND e.from_addr ~ '^[^[:space:]<>@]+@[^[:space:]<>@]+$'::text
  AND (
      s.observation_id IS NULL
      OR NOT EXISTS (
          SELECT 1 FROM dokimasia.profile_reconciliation r
          WHERE r.mailbox = s.mailbox
            AND r.observation_id = s.observation_id
            AND r.reason = ANY (ARRAY['source_identity_conflict'::text, 'action_source_replay_conflict'::text])
      )
  )
  AND dokimasia.rls_mailbox_allowed(d.mailbox);

CREATE OR REPLACE VIEW dokimasia.profile_action_receipt_effective
WITH (security_barrier = true) AS
SELECT r.action_id,
       COALESCE(res.status, r.status) AS status,
       COALESCE(res.reason, r.reason) AS reason,
       COALESCE(res.proof, r.proof) AS proof,
       COALESCE(res.recorded_at, r.recorded_at) AS recorded_at,
       r.status AS initial_status,
       r.reason AS initial_reason,
       r.recorded_at AS initial_recorded_at,
       (res.resolution_id IS NOT NULL) AS reconciled
FROM dokimasia.profile_action_receipt r
JOIN dokimasia.profile_action_outbox o
  ON o.action_id = r.action_id
LEFT JOIN dokimasia.profile_action_receipt_resolution res
  ON res.action_id = r.action_id
WHERE dokimasia.rls_mailbox_allowed(o.mailbox);

CREATE OR REPLACE VIEW dokimasia.decision_review_source
WITH (security_barrier = true) AS
 SELECT d.id,
    d.mailbox,
    m.uidvalidity,
    m.uid,
    COALESCE(m.from_addr, e.from_addr) AS from_addr,
    COALESCE(m.message_id, e.message_id) AS message_id,
    (p.data -> 'review_profile'::text) AS profile,
    ((p.data -> 'investigation'::text) ->> 'id'::text) AS local_id,
    ((p.data -> 'investigation'::text) ->> 'version'::text) AS local_version,
    COALESCE(((((p.data -> 'investigation'::text) ->> 'completed'::text) = 'true'::text) OR ((jsonb_typeof(((p.data -> 'investigation'::text) -> 'checks'::text)) = 'array'::text) AND (((p.data -> 'investigation'::text) -> 'checks'::text) <> '[]'::jsonb))), false) AS local_complete,
    ( SELECT (c.kind_source = 'human'::text)
           FROM dokimasia.contact c
          WHERE ((c.mailbox = d.mailbox) AND (c.addr = m.from_addr))) AS protected,
    ( SELECT canonical.id
           FROM dokimasia.decision canonical
          WHERE ((d.kind = 'research'::text) AND (canonical.kind = 'mail'::text) AND (canonical.mailbox = d.mailbox) AND (canonical.source_id = (((m.uidvalidity)::text || ':'::text) || (m.uid)::text)) AND (NOT ((canonical.status = 'answered'::text) AND (canonical.choice = 'investigate'::text))))
          ORDER BY canonical.source_version DESC
         LIMIT 1) AS canonical,
    (p.data #> '{investigation,first,reasons}'::text[]) AS initial_reasons,
    ((p.data -> 'investigation'::text) ->> 'summary'::text) AS local_summary,
    ((p.data -> 'investigation'::text) ->> 'verdict'::text) AS local_verdict,
    COALESCE((p.data -> 'hard_hits'::text), '[]'::jsonb) AS hard_hits,
    (p.data #>> '{display_risk,auth,dmarc}'::text[]) AS stamp_dmarc,
    jsonb_strip_nulls(jsonb_build_object('raises', (p.data -> 'raises'::text), 'hits', (p.data -> 'hits'::text), 'floor', (p.data -> 'floor'::text), 'display_risk', (p.data -> 'display_risk'::text), 'hard', (p.data -> 'hard'::text))) AS phase_one,
    ARRAY( SELECT v.value AS v
           FROM jsonb_array_elements_text(
                CASE
                    WHEN (jsonb_typeof((p.data -> 'covered'::text)) = 'array'::text) THEN (p.data -> 'covered'::text)
                    ELSE '[]'::jsonb
                END) v(value)
          WHERE ((v.value ~~ 'punycode-host %'::text) OR (v.value = 'merk-domein faalt eigen DMARC'::text))) AS covered_hard_hits,
    ((d.kind = 'research'::text) AND (m.uid IS NULL) AND ((e.uid IS NOT NULL) OR (e.uidvalidity IS NOT NULL) OR (EXISTS ( SELECT
           FROM (dokimasia.mail plausible
             JOIN dokimasia.decision q ON (((q.kind = 'mail'::text) AND (q.mailbox = plausible.mailbox) AND (q.source_id = (((plausible.uidvalidity)::text || ':'::text) || (plausible.uid)::text)))))
          WHERE ((plausible.mailbox = d.mailbox) AND (plausible.message_id = e.message_id) AND (plausible.from_addr = e.from_addr) AND (NOT ((q.status = 'answered'::text) AND (q.choice = 'investigate'::text)))))))) AS binding_incomplete
   FROM (((dokimasia.decision d
     LEFT JOIN dokimasia.escalations e ON (((e.mailbox = d.mailbox) AND (e.id =
        CASE
            WHEN (d.kind = 'research'::text) THEN (d.source_id)::bigint
            ELSE NULL::bigint
        END))))
     LEFT JOIN dokimasia.mail m ON (((m.mailbox = d.mailbox) AND (m.status = 'classified'::text) AND (m.uidvalidity =
        CASE
            WHEN (d.kind = 'mail'::text) THEN (split_part(d.source_id, ':'::text, 1))::bigint
            ELSE e.uidvalidity
        END) AND (m.uid =
        CASE
            WHEN (d.kind = 'mail'::text) THEN (split_part(d.source_id, ':'::text, 2))::bigint
            ELSE e.uid
        END) AND ((d.kind = 'mail'::text) OR ((e.from_addr = m.from_addr) AND (e.message_id = m.message_id))))))
     CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) p)
  WHERE ((m.uid IS NOT NULL) OR (d.kind = 'research'::text))
    AND dokimasia.rls_mailbox_allowed(d.mailbox);

-- Harden rel_effective (introduced in 026-relation-baseline-view.sql) with
-- security_barrier = true alongside security_invoker = true so query-planner
-- predicate pushdown cannot observe cross-mailbox contact rows.
CREATE OR REPLACE VIEW dokimasia.rel_effective
WITH (security_invoker = true, security_barrier = true) AS
SELECT mailbox, addr, in_n, out_n, in_junk, in_trash,
       (out_n > 0) AS replied, last_seen
FROM dokimasia.contact;

REVOKE ALL ON dokimasia.rel_effective FROM PUBLIC;

-- Harden contact_harvest_cleanup (introduced in 026-relation-baseline-view.sql)
-- with security_barrier and per-mailbox RLS so isolated workers can only prune
-- empty harvest rows for their own mailbox.
CREATE OR REPLACE VIEW dokimasia.contact_harvest_cleanup
WITH (security_barrier = true) AS
SELECT mailbox, addr FROM dokimasia.contact
WHERE kind_source = 'harvest' AND kind = 'onbekend'
  AND approved_by IS NULL AND approved_at IS NULL AND profile_block_owner IS NULL
  AND in_n = 0 AND out_n = 0 AND in_junk = 0 AND in_trash = 0
  AND dokimasia.rls_mailbox_allowed(mailbox);

REVOKE ALL ON dokimasia.contact_harvest_cleanup FROM PUBLIC;

-- 6. Enable RESTRICTIVE + PERMISSIVE RLS across all mailbox-scoped tables,
--    parent-FK child tables, mailbox, meta, msg, and msg_recip, plus tighten
--    grants for dokimasia_mailbox_worker_base and Option B IMAP-free ops.
DO $$
DECLARE
    v_tbl text;
    v_role text;
    v_sys_roles text := '';
    v_worker_roles text := '';
    v_ops_imap_revoke text[] := ARRAY[
        'contact',
        'contact_identity_graph',
        'cursor',
        'dom',
        'domain_style_profile',
        'mail',
        'mailbox',
        'mailbox_profile',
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
        'rel_dev',
        'sender_infra',
        'sender_style_profile',
        'shape_seen',
        'shape_vec',
        'thread_state'
    ];
    v_portal_only_views text[] := ARRAY[
        'decision_mail_explanation',
        'decision_open_queue',
        'decision_review_advice',
        'mailbox_action_status',
        'mailbox_recovery_state',
        'profile_answer_policy',
        'profile_manual_source'
    ];
BEGIN
    -- Build comma-separated list of existing system roles for non-worker permissive policies.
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

    -- 6a. Every table in schema dokimasia with a `mailbox` column.
    FOR v_tbl IN
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        JOIN pg_attribute a ON a.attrelid = c.oid
        WHERE n.nspname = 'dokimasia'
          AND c.relkind = 'r'
          AND a.attname = 'mailbox'
          AND NOT a.attisdropped
          AND c.relname <> 'mailbox_role_binding'
        ORDER BY c.relname
    LOOP
        EXECUTE format('ALTER TABLE dokimasia.%I ENABLE ROW LEVEL SECURITY', v_tbl);

        IF v_tbl = 'decision' THEN
            -- Reconcile 022's permissive decision_worker policy with AS RESTRICTIVE.
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mailbox_worker_base') THEN
                EXECUTE 'DROP POLICY IF EXISTS decision_mailbox_worker_base ON dokimasia.decision';
                EXECUTE 'CREATE POLICY decision_mailbox_worker_base ON dokimasia.decision '
                     || 'AS PERMISSIVE FOR ALL TO dokimasia_mailbox_worker_base '
                     || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                     || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))';
            END IF;
            IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
                EXECUTE 'DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.decision';
                EXECUTE 'CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.decision '
                     || 'AS RESTRICTIVE FOR ALL TO ' || v_worker_roles || ' '
                     || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                     || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))';
            END IF;
        ELSE
            IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_system_roles ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_system_roles ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s USING (true) WITH CHECK (true)',
                    v_tbl, v_sys_roles
                );
            END IF;
            IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_mailbox ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_mailbox ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s '
                    || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                    || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
                    v_tbl, v_worker_roles
                );
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.%I AS RESTRICTIVE FOR ALL TO %s '
                    || 'USING (dokimasia.rls_mailbox_allowed(mailbox, current_user)) '
                    || 'WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user))',
                    v_tbl, v_worker_roles
                );
            END IF;
        END IF;
    END LOOP;

    -- 6b. dokimasia.mailbox (keyed by addr).
    ALTER TABLE dokimasia.mailbox ENABLE ROW LEVEL SECURITY;
    IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
        DROP POLICY IF EXISTS rls_system_roles ON dokimasia.mailbox;
        EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.mailbox AS PERMISSIVE FOR ALL TO '
             || v_sys_roles || ' USING (true) WITH CHECK (true)';
    END IF;
    IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
        DROP POLICY IF EXISTS rls_worker_mailbox ON dokimasia.mailbox;
        EXECUTE 'CREATE POLICY rls_worker_mailbox ON dokimasia.mailbox AS PERMISSIVE FOR ALL TO '
             || v_worker_roles || ' USING (dokimasia.rls_mailbox_allowed(addr, current_user)) '
             || 'WITH CHECK (dokimasia.rls_mailbox_allowed(addr, current_user))';
        DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.mailbox;
        EXECUTE 'CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.mailbox AS RESTRICTIVE FOR ALL TO '
             || v_worker_roles || ' USING (dokimasia.rls_mailbox_allowed(addr, current_user)) '
             || 'WITH CHECK (dokimasia.rls_mailbox_allowed(addr, current_user))';
    END IF;

    -- 6c. dokimasia.meta (keyed by k).
    ALTER TABLE dokimasia.meta ENABLE ROW LEVEL SECURITY;
    IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
        DROP POLICY IF EXISTS rls_system_roles ON dokimasia.meta;
        EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.meta AS PERMISSIVE FOR ALL TO '
             || v_sys_roles || ' USING (true) WITH CHECK (true)';
    END IF;
    IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
        DROP POLICY IF EXISTS rls_worker_meta ON dokimasia.meta;
        EXECUTE 'CREATE POLICY rls_worker_meta ON dokimasia.meta AS PERMISSIVE FOR ALL TO '
             || v_worker_roles || ' USING (dokimasia.rls_meta_key_allowed(k, current_user)) '
             || 'WITH CHECK (dokimasia.rls_meta_key_allowed(k, current_user))';
        DROP POLICY IF EXISTS rls_worker_meta_restrictive ON dokimasia.meta;
        EXECUTE 'CREATE POLICY rls_worker_meta_restrictive ON dokimasia.meta AS RESTRICTIVE FOR ALL TO '
             || v_worker_roles || ' USING (dokimasia.rls_meta_key_allowed(k, current_user)) '
             || 'WITH CHECK (dokimasia.rls_meta_key_allowed(k, current_user))';
    END IF;

    -- 6d. Shared msg & msg_recip (SELECT scoped by EXISTS on msg_copy; writes via SECURITY DEFINER RPC).
    FOREACH v_tbl IN ARRAY ARRAY['msg', 'msg_recip'] LOOP
        IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE dokimasia.%I ENABLE ROW LEVEL SECURITY', v_tbl);
            IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_system_roles ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_system_roles ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s USING (true) WITH CHECK (true)',
                    v_tbl, v_sys_roles
                );
            END IF;
            IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_msg_select ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_msg_select ON dokimasia.%I AS PERMISSIVE FOR SELECT TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.msg_copy mc '
                    || 'WHERE mc.mid = %I.mid AND dokimasia.rls_mailbox_allowed(mc.mailbox, current_user)) '
                    || 'OR dokimasia.rls_is_unbound_shared_worker(current_user))',
                    v_tbl, v_worker_roles, v_tbl
                );
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_msg_restrictive ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_msg_restrictive ON dokimasia.%I AS RESTRICTIVE FOR SELECT TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.msg_copy mc '
                    || 'WHERE mc.mid = %I.mid AND dokimasia.rls_mailbox_allowed(mc.mailbox, current_user)) '
                    || 'OR dokimasia.rls_is_unbound_shared_worker(current_user))',
                    v_tbl, v_worker_roles, v_tbl
                );
                -- Allow unbound shared-quickstart dokimasia_worker direct INSERT/UPDATE if needed;
                -- bound mailbox workers have INSERT/UPDATE/DELETE revoked below and must use upsert_mailbox_msg*.
                IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_worker') THEN
                    EXECUTE format('DROP POLICY IF EXISTS rls_shared_worker_msg_write ON dokimasia.%I', v_tbl);
                    EXECUTE format(
                        'CREATE POLICY rls_shared_worker_msg_write ON dokimasia.%I AS PERMISSIVE FOR INSERT TO dokimasia_worker '
                        || 'WITH CHECK (dokimasia.rls_is_unbound_shared_worker(current_user))',
                        v_tbl
                    );
                    EXECUTE format('DROP POLICY IF EXISTS rls_shared_worker_msg_update ON dokimasia.%I', v_tbl);
                    EXECUTE format(
                        'CREATE POLICY rls_shared_worker_msg_update ON dokimasia.%I AS PERMISSIVE FOR UPDATE TO dokimasia_worker '
                        || 'USING (dokimasia.rls_is_unbound_shared_worker(current_user)) '
                        || 'WITH CHECK (dokimasia.rls_is_unbound_shared_worker(current_user))',
                        v_tbl
                    );
                END IF;
            END IF;
        END IF;
    END LOOP;

    -- 6e. Parent-FK child tables without a direct mailbox column.
    --     profile_action_receipt, profile_action_receipt_resolution, profile_action_event -> profile_action_outbox
    FOREACH v_tbl IN ARRAY ARRAY[
        'profile_action_receipt',
        'profile_action_receipt_resolution',
        'profile_action_event'
    ] LOOP
        IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE dokimasia.%I ENABLE ROW LEVEL SECURITY', v_tbl);
            IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_system_roles ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_system_roles ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s USING (true) WITH CHECK (true)',
                    v_tbl, v_sys_roles
                );
            END IF;
            IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_parent ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.profile_action_outbox p '
                    || 'WHERE p.action_id = %I.action_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                    || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.profile_action_outbox p '
                    || 'WHERE p.action_id = %I.action_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))',
                    v_tbl, v_worker_roles, v_tbl, v_tbl
                );
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.%I AS RESTRICTIVE FOR ALL TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.profile_action_outbox p '
                    || 'WHERE p.action_id = %I.action_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                    || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.profile_action_outbox p '
                    || 'WHERE p.action_id = %I.action_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))',
                    v_tbl, v_worker_roles, v_tbl, v_tbl
                );
            END IF;
        END IF;
    END LOOP;

    -- profile_action_grant_stop -> profile_action_grant
    IF to_regclass('dokimasia.profile_action_grant_stop') IS NOT NULL THEN
        ALTER TABLE dokimasia.profile_action_grant_stop ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.profile_action_grant_stop;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.profile_action_grant_stop AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.profile_action_grant_stop;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.profile_action_grant_stop AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.profile_action_grant p '
                 || 'WHERE p.grant_id = profile_action_grant_stop.grant_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.profile_action_grant p '
                 || 'WHERE p.grant_id = profile_action_grant_stop.grant_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.profile_action_grant_stop;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.profile_action_grant_stop AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.profile_action_grant p '
                 || 'WHERE p.grant_id = profile_action_grant_stop.grant_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.profile_action_grant p '
                 || 'WHERE p.grant_id = profile_action_grant_stop.grant_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))';
        END IF;
    END IF;

    -- profile_answer_context & decision_notice_member -> decision
    FOREACH v_tbl IN ARRAY ARRAY['profile_answer_context', 'decision_notice_member'] LOOP
        IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
            EXECUTE format('ALTER TABLE dokimasia.%I ENABLE ROW LEVEL SECURITY', v_tbl);
            IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_system_roles ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_system_roles ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s USING (true) WITH CHECK (true)',
                    v_tbl, v_sys_roles
                );
            END IF;
            IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_parent ON dokimasia.%I AS PERMISSIVE FOR ALL TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.decision p '
                    || 'WHERE p.id = %I.decision_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                    || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.decision p '
                    || 'WHERE p.id = %I.decision_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))',
                    v_tbl, v_worker_roles, v_tbl, v_tbl
                );
                EXECUTE format('DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.%I', v_tbl);
                EXECUTE format(
                    'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.%I AS RESTRICTIVE FOR ALL TO %s '
                    || 'USING (EXISTS (SELECT 1 FROM dokimasia.decision p '
                    || 'WHERE p.id = %I.decision_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user))) '
                    || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.decision p '
                    || 'WHERE p.id = %I.decision_id AND dokimasia.rls_mailbox_allowed(p.mailbox, current_user)))',
                    v_tbl, v_worker_roles, v_tbl, v_tbl
                );
            END IF;
        END IF;
    END LOOP;

    -- analysis_run -> analysis_message
    IF to_regclass('dokimasia.analysis_run') IS NOT NULL THEN
        ALTER TABLE dokimasia.analysis_run ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.analysis_run;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.analysis_run AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.analysis_run;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.analysis_run AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.analysis_message m '
                 || 'WHERE m.id = analysis_run.message_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.analysis_message m '
                 || 'WHERE m.id = analysis_run.message_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.analysis_run;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.analysis_run AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.analysis_message m '
                 || 'WHERE m.id = analysis_run.message_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.analysis_message m '
                 || 'WHERE m.id = analysis_run.message_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user)))';
        END IF;
    END IF;

    -- analysis_event -> analysis_run -> analysis_message
    IF to_regclass('dokimasia.analysis_event') IS NOT NULL THEN
        ALTER TABLE dokimasia.analysis_event ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.analysis_event;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.analysis_event AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.analysis_event;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.analysis_event AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.analysis_run r '
                 || 'JOIN dokimasia.analysis_message m ON m.id = r.message_id '
                 || 'WHERE r.id = analysis_event.run_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.analysis_run r '
                 || 'JOIN dokimasia.analysis_message m ON m.id = r.message_id '
                 || 'WHERE r.id = analysis_event.run_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.analysis_event;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.analysis_event AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.analysis_run r '
                 || 'JOIN dokimasia.analysis_message m ON m.id = r.message_id '
                 || 'WHERE r.id = analysis_event.run_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.analysis_run r '
                 || 'JOIN dokimasia.analysis_message m ON m.id = r.message_id '
                 || 'WHERE r.id = analysis_event.run_id AND dokimasia.rls_mailbox_allowed(m.mailbox, current_user)))';
        END IF;
    END IF;

    -- sent_watch_dismissals -> sent_watch_alerts
    IF to_regclass('dokimasia.sent_watch_dismissals') IS NOT NULL THEN
        ALTER TABLE dokimasia.sent_watch_dismissals ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.sent_watch_dismissals;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.sent_watch_dismissals AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.sent_watch_dismissals;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.sent_watch_dismissals AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.sent_watch_alerts a '
                 || 'WHERE a.alert_id = sent_watch_dismissals.alert_id AND dokimasia.rls_mailbox_allowed(a.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.sent_watch_alerts a '
                 || 'WHERE a.alert_id = sent_watch_dismissals.alert_id AND dokimasia.rls_mailbox_allowed(a.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.sent_watch_dismissals;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.sent_watch_dismissals AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.sent_watch_alerts a '
                 || 'WHERE a.alert_id = sent_watch_dismissals.alert_id AND dokimasia.rls_mailbox_allowed(a.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.sent_watch_alerts a '
                 || 'WHERE a.alert_id = sent_watch_dismissals.alert_id AND dokimasia.rls_mailbox_allowed(a.mailbox, current_user)))';
        END IF;
    END IF;

    -- decision_notice_member -> decision
    IF to_regclass('dokimasia.decision_notice_member') IS NOT NULL THEN
        ALTER TABLE dokimasia.decision_notice_member ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.decision_notice_member;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.decision_notice_member AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_parent ON dokimasia.decision_notice_member;
            EXECUTE 'CREATE POLICY rls_worker_parent ON dokimasia.decision_notice_member AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.decision d '
                 || 'WHERE d.id = decision_notice_member.decision_id AND dokimasia.rls_mailbox_allowed(d.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.decision d '
                 || 'WHERE d.id = decision_notice_member.decision_id AND dokimasia.rls_mailbox_allowed(d.mailbox, current_user)))';
            DROP POLICY IF EXISTS rls_worker_parent_restrictive ON dokimasia.decision_notice_member;
            EXECUTE 'CREATE POLICY rls_worker_parent_restrictive ON dokimasia.decision_notice_member AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (EXISTS (SELECT 1 FROM dokimasia.decision d '
                 || 'WHERE d.id = decision_notice_member.decision_id AND dokimasia.rls_mailbox_allowed(d.mailbox, current_user))) '
                 || 'WITH CHECK (EXISTS (SELECT 1 FROM dokimasia.decision d '
                 || 'WHERE d.id = decision_notice_member.decision_id AND dokimasia.rls_mailbox_allowed(d.mailbox, current_user)))';
        END IF;
    END IF;

    -- decision_notice_batch: isolated workers may only read/cancel batches linked
    -- exclusively to their own mailbox (zero cross-mailbox members or source alerts).
    IF to_regclass('dokimasia.decision_notice_batch') IS NOT NULL THEN
        ALTER TABLE dokimasia.decision_notice_batch ENABLE ROW LEVEL SECURITY;
        IF v_sys_roles IS NOT NULL AND v_sys_roles <> '' THEN
            DROP POLICY IF EXISTS rls_system_roles ON dokimasia.decision_notice_batch;
            EXECUTE 'CREATE POLICY rls_system_roles ON dokimasia.decision_notice_batch AS PERMISSIVE FOR ALL TO '
                 || v_sys_roles || ' USING (true) WITH CHECK (true)';
        END IF;
        IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
            DROP POLICY IF EXISTS rls_worker_notice_batch ON dokimasia.decision_notice_batch;
            EXECUTE 'CREATE POLICY rls_worker_notice_batch ON dokimasia.decision_notice_batch AS PERMISSIVE FOR ALL TO '
                 || v_worker_roles || ' USING (dokimasia.rls_notice_batch_allowed(id, current_user)) '
                 || 'WITH CHECK (dokimasia.rls_notice_batch_allowed(id, current_user))';
            DROP POLICY IF EXISTS rls_worker_notice_batch_restrictive ON dokimasia.decision_notice_batch;
            EXECUTE 'CREATE POLICY rls_worker_notice_batch_restrictive ON dokimasia.decision_notice_batch AS RESTRICTIVE FOR ALL TO '
                 || v_worker_roles || ' USING (dokimasia.rls_notice_batch_allowed(id, current_user)) '
                 || 'WITH CHECK (dokimasia.rls_notice_batch_allowed(id, current_user))';
        END IF;
    END IF;

    -- 6f. Grant EXECUTE on RLS helpers to runtime roles (needed when evaluating policies/views)
    --     and grant upsert_mailbox_msg* strictly to worker roles.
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
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.rls_mailbox_allowed(text, text) TO %I', v_role);
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.rls_meta_key_allowed(text, text) TO %I', v_role);
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.rls_is_unbound_shared_worker(text) TO %I', v_role);
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.rls_notice_batch_allowed(uuid, text) TO %I', v_role);
            EXECUTE format('REVOKE ALL ON TABLE dokimasia.mailbox_role_binding FROM %I', v_role);
            FOREACH v_tbl IN ARRAY ARRAY['bills', 'correspondents', 'own_domain_floor', 'reputation'] LOOP
                IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                    EXECUTE format('REVOKE ALL ON TABLE dokimasia.%I FROM %I', v_tbl, v_role);
                END IF;
            END LOOP;
        END IF;
    END LOOP;

    FOREACH v_role IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base', 'dokimasia_ops'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            IF to_regclass('dokimasia.rel_effective') IS NOT NULL THEN
                EXECUTE format('GRANT SELECT ON dokimasia.rel_effective TO %I', v_role);
            END IF;
        END IF;
    END LOOP;

    FOREACH v_role IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_role) THEN
            EXECUTE format(
                'GRANT EXECUTE ON FUNCTION dokimasia.upsert_mailbox_msg('
                || 'text, text, bigint, bigint, text, text, text, timestamptz, text, text, '
                || 'text, text, text, boolean, boolean, integer, text, boolean) TO %I',
                v_role
            );
            EXECUTE format('GRANT EXECUTE ON FUNCTION dokimasia.upsert_mailbox_msg_recip(text, text, text, text) TO %I', v_role);
            IF to_regclass('dokimasia.contact_harvest_cleanup') IS NOT NULL THEN
                EXECUTE format('GRANT SELECT, DELETE ON dokimasia.contact_harvest_cleanup TO %I', v_role);
            END IF;
        END IF;
    END LOOP;

    -- Isolated mailbox workers must write msg, msg_copy, and msg_recip ONLY through
    -- upsert_mailbox_msg* (preventing FK existence oracles & forged msg_copy links)
    -- and cannot read cross-mailbox Portal/Monitor views.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mailbox_worker_base') THEN
        REVOKE INSERT, UPDATE, DELETE ON TABLE dokimasia.msg FROM dokimasia_mailbox_worker_base;
        REVOKE INSERT, UPDATE ON TABLE dokimasia.msg_copy FROM dokimasia_mailbox_worker_base;
        REVOKE INSERT, UPDATE, DELETE ON TABLE dokimasia.msg_recip FROM dokimasia_mailbox_worker_base;
        FOREACH v_tbl IN ARRAY v_portal_only_views LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('REVOKE SELECT ON TABLE dokimasia.%I FROM dokimasia_mailbox_worker_base', v_tbl);
            END IF;
        END LOOP;
    END IF;

    -- 6g. Option B (IMAP-free ops): revoke IMAP-ingest write grants from dokimasia_ops.
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        FOREACH v_tbl IN ARRAY v_ops_imap_revoke LOOP
            IF to_regclass('dokimasia.' || v_tbl) IS NOT NULL THEN
                EXECUTE format('REVOKE INSERT, UPDATE, DELETE ON TABLE dokimasia.%I FROM dokimasia_ops', v_tbl);
            END IF;
        END LOOP;
        IF to_regclass('dokimasia.contact_harvest_cleanup') IS NOT NULL THEN
            REVOKE ALL ON dokimasia.contact_harvest_cleanup FROM dokimasia_ops;
        END IF;
    END IF;
END $$;
