-- Migration 016: Unified Mode Architecture (v2026.12.16).
-- Unifies Pilot Mode (profile_action_outbox / circuit breaker / manual spam+undo) and
-- Standard Mode (universal hold_phase1, review_feedback, capability-adaptive IMAP,
-- automatic high-risk quarantine moves, and default-on folder-move baseline learning).
-- Strictly idempotent and preserves all post-017 structural schema markers.

-- 1. Retarget mailbox FKs from profile_scope(mailbox) to dokimasia.mailbox(addr)
-- so every configured mailbox can use the durable outbox, pause overlay, manual spam/undo,
-- and folder-move monitor without hidden profile_scope enrollment.
DO $$
DECLARE
    tbl text;
    fk text;
BEGIN
    FOREACH tbl IN ARRAY ARRAY[
        'profile_action_policy',
        'profile_decision_source',
        'profile_manual_gate',
        'profile_behavior_poll',
        'profile_behavior_event',
        'profile_behavior_pilot'
    ] LOOP
        fk := tbl || '_mailbox_fkey';
        IF EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conrelid = ('dokimasia.' || tbl)::regclass
              AND conname = fk
              AND confrelid = 'dokimasia.profile_scope'::regclass
        ) THEN
            EXECUTE format('ALTER TABLE dokimasia.%I DROP CONSTRAINT %I', tbl, fk);
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_constraint
            WHERE conrelid = ('dokimasia.' || tbl)::regclass
              AND conname = fk
        ) THEN
            EXECUTE format(
                'ALTER TABLE dokimasia.%I ADD CONSTRAINT %I FOREIGN KEY (mailbox) REFERENCES dokimasia.mailbox(addr)',
                tbl, fk
            );
        END IF;
    END LOOP;
END $$;

-- 2. Extend profile_action_policy.mode to support explicit 'active' (resume) rows
-- alongside 'card_only' (circuit-breaker halt / manual pause) and legacy 'flag_only'.
ALTER TABLE dokimasia.profile_action_policy
    DROP CONSTRAINT IF EXISTS profile_action_policy_mode_check;
ALTER TABLE dokimasia.profile_action_policy
    ADD CONSTRAINT profile_action_policy_mode_check
    CHECK (mode = ANY (ARRAY['active'::text, 'card_only'::text, 'flag_only'::text]));

-- 3. Decouple profile_decision_source from P0 observation_id and add 'stage2' reason.
ALTER TABLE dokimasia.profile_decision_source
    DROP CONSTRAINT IF EXISTS profile_decision_source_check;
ALTER TABLE dokimasia.profile_decision_source
    DROP CONSTRAINT IF EXISTS profile_decision_source_reason_check;
ALTER TABLE dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_reason_check
    CHECK (reason = ANY (ARRAY[
        'ordinary'::text,
        'shape_only'::text,
        'profile_delta'::text,
        'stage2'::text,
        'source_unbound'::text,
        'sender_unbound'::text,
        'source_conflict'::text
    ]));

-- 4. Unlock policy-authorized high-risk quarantine moves without 14-day grants,
-- allow steady-state policy_id IS NULL, and generalize manual spam/restore folders
-- beyond hardcoded 'Junk' (preserving validated constraint name profile_action_variant_check).
ALTER TABLE dokimasia.profile_action_outbox
    DROP CONSTRAINT IF EXISTS profile_action_outbox_check1;
ALTER TABLE dokimasia.profile_action_outbox
    DROP CONSTRAINT IF EXISTS profile_action_variant_check;
ALTER TABLE dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_variant_check CHECK ((
        (
            (version = 'profile_action_v1'::text)
            AND (effective_action = ANY (ARRAY['flag'::text, 'move'::text]))
            AND (source_key IS NOT NULL)
            AND (ordinary_action IS NOT NULL)
            AND (colour IS NOT NULL)
            AND (num_nonnulls(
                manual_folder, manual_uidvalidity, manual_uid, manual_digest,
                manual_sender, manual_mid, manual_version, manual_effect_ref,
                original_action_id, manual_cohort
            ) = 0)
        )
        OR (
            (version = 'profile_manual_v1'::text)
            AND (source_key IS NULL)
            AND (policy_id IS NULL)
            AND (ordinary_action IS NULL)
            AND (colour IS NULL)
            AND (evidence_id IS NULL)
            AND (grant_id IS NULL)
            AND (manual_uidvalidity >= 1 AND manual_uidvalidity <= '4294967295'::bigint)
            AND (manual_uid >= 1 AND manual_uid <= '4294967295'::bigint)
            AND (manual_digest ~ '^[0-9a-f]{64}$'::text)
            AND (manual_version > 0)
            AND (manual_cohort IS NULL OR manual_cohort >= 0)
            AND (manual_sender ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text)
            AND (manual_mid <> ''::text)
            AND (manual_effect_ref IS NOT NULL)
            AND (
                (
                    (effective_action = 'spam_to_junk'::text)
                    AND (
                        (manual_folder = ANY (ARRAY['INBOX'::text, 'AI Reviewed'::text, 'AI Quarantine'::text]))
                        OR (btrim(COALESCE(manual_folder, ''::text)) <> ''::text)
                    )
                    AND (original_action_id IS NULL)
                )
                OR (
                    (effective_action = 'restore_inbox'::text)
                    AND (btrim(COALESCE(manual_folder, ''::text)) <> ''::text)
                    AND (upper(btrim(manual_folder)) <> 'INBOX'::text)
                    AND (original_action_id IS NOT NULL)
                )
            )
        )
    ) IS TRUE);

-- Scope automatic action uniqueness to in-flight rows so a Stage-2 upgrade can enqueue
-- a flag upgrade or quarantine move after a prior Stage-1 flag has already succeeded,
-- while still guaranteeing at most one in-flight automatic action per decision/source.
DROP INDEX IF EXISTS dokimasia.profile_action_auto_decision;
CREATE UNIQUE INDEX profile_action_auto_decision
    ON dokimasia.profile_action_outbox USING btree (decision_id)
    WHERE (version = 'profile_action_v1'::text)
      AND (status = ANY (ARRAY['pending'::text, 'applying'::text, 'copy_verified'::text]));

DROP INDEX IF EXISTS dokimasia.profile_action_auto_source;
CREATE UNIQUE INDEX profile_action_auto_source
    ON dokimasia.profile_action_outbox USING btree (source_key)
    WHERE (version = 'profile_action_v1'::text)
      AND (status = ANY (ARRAY['pending'::text, 'applying'::text, 'copy_verified'::text]));

-- 5. Unify profile_behavior_event for default-on Message-ID folder-move learning (no P0 required).
ALTER TABLE dokimasia.profile_behavior_event
    ADD COLUMN IF NOT EXISTS message_id text,
    ADD COLUMN IF NOT EXISTS from_addr text,
    ADD COLUMN IF NOT EXISTS source_folder text,
    ADD COLUMN IF NOT EXISTS target_folder text,
    ADD COLUMN IF NOT EXISTS mail_verdict text,
    ADD COLUMN IF NOT EXISTS baseline_applied boolean DEFAULT false NOT NULL;

ALTER TABLE dokimasia.profile_behavior_event
    DROP CONSTRAINT IF EXISTS profile_behavior_event_check1;
ALTER TABLE dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_check1 CHECK (
        (weight = 0)
        OR ((observation_id IS NOT NULL) AND (snapshot_id IS NOT NULL))
        OR (message_id IS NOT NULL AND btrim(message_id) <> ''::text)
    );

CREATE UNIQUE INDEX IF NOT EXISTS profile_behavior_event_mailbox_kind_mid_idx
    ON dokimasia.profile_behavior_event (mailbox, kind, message_id)
    WHERE message_id IS NOT NULL;

-- 6. Relax require_profile_answer_context so profile_answer_context is optional on unified decisions,
-- and deactivate legacy P0 profile_scope enrollment on upgrade so former Pilot mailboxes switch cleanly
-- onto live review_feedback while preserving all historical P0 tables intact.
CREATE OR REPLACE FUNCTION dokimasia.require_profile_answer_context() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    RETURN NEW;
END $$;

UPDATE dokimasia.profile_scope SET active = false WHERE active = true;

-- 7. Update portal and manual-action views to cover ALL mailboxes (no profile_scope or P0 alias required).

CREATE OR REPLACE VIEW dokimasia.profile_decision_portal AS
SELECT d.id,
       d.mailbox,
       s.reason,
       s.snapshot_digest,
       s.dossier,
       o.status AS action_status,
       r.reason AS action_reason,
       r.proof AS action_proof,
       p.mode,
       p.policy_id,
       (
           (s.observation_id IS NULL)
           OR (
               (a.observation_id IS NOT NULL)
               AND (NOT EXISTS (
                   SELECT 1 FROM dokimasia.profile_reconciliation c
                   WHERE c.mailbox = s.mailbox
                     AND c.observation_id = s.observation_id
                     AND c.reason = ANY (ARRAY['source_identity_conflict'::text, 'action_source_replay_conflict'::text])
               ))
           )
       ) AS alias_current,
       obs.sender_digest,
       obs.mid_digest,
       obs.quality,
       obs.veto
FROM dokimasia.decision d
JOIN dokimasia.profile_decision_source s
  ON s.mailbox = d.mailbox AND s.source_key = d.profile_source_key
LEFT JOIN dokimasia.profile_delivery_alias a
  ON a.mailbox = s.mailbox
 AND a.folder = s.folder
 AND a.uidvalidity = s.uidvalidity
 AND a.uid = s.uid
 AND a.observation_id = s.observation_id
LEFT JOIN LATERAL (
    SELECT p_1.mode, p_1.policy_id
    FROM dokimasia.profile_action_policy p_1
    WHERE p_1.mailbox = s.mailbox
    ORDER BY p_1.policy_id DESC
    LIMIT 1
) p ON true
LEFT JOIN LATERAL (
    SELECT o_1.sender_digest, o_1.mid_digest, o_1.quality, o_1.veto
    FROM dokimasia.profile_observation o_1
    WHERE o_1.mailbox = s.mailbox AND o_1.observation_id = s.observation_id
    ORDER BY o_1.snapshot_id DESC
    LIMIT 1
) obs ON true
LEFT JOIN LATERAL (
    SELECT o_1.action_id, o_1.status
    FROM dokimasia.profile_action_outbox o_1
    WHERE o_1.decision_id = d.id AND o_1.version = 'profile_action_v1'::text
    ORDER BY o_1.action_id DESC
    LIMIT 1
) o ON true
LEFT JOIN dokimasia.profile_action_receipt r
  ON r.action_id = o.action_id;

CREATE OR REPLACE VIEW dokimasia.profile_manual_bound AS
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
  );

CREATE OR REPLACE VIEW dokimasia.profile_manual_gate_current AS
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
      ));

-- 8. Update enqueue_profile_manual (exact 7-arg signature) for dynamic spam folders & default cohort=0.
CREATE OR REPLACE FUNCTION dokimasia.enqueue_profile_manual(
    p_id bigint,
    p_mailbox text,
    p_version integer,
    p_effect text,
    p_nonce text,
    p_cohort bigint,
    p_actor text
) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE d dokimasia.decision%ROWTYPE;
DECLARE s dokimasia.profile_manual_source%ROWTYPE;
DECLARE o dokimasia.profile_action_outbox%ROWTYPE;
DECLARE r dokimasia.profile_action_receipt%ROWTYPE;
DECLARE v_cohort bigint := COALESCE(p_cohort, 0::bigint);
DECLARE v_dest text;
DECLARE inserted bigint;
BEGIN
    IF p_actor IS NULL OR p_actor = '' OR p_effect NOT IN ('spam_to_junk', 'restore_inbox') THEN
        RAISE check_violation USING MESSAGE = 'invalid manual action';
    END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('profile-action:' || p_mailbox, 0)) THEN
        RAISE lock_not_available USING MESSAGE = 'manual executor busy';
    END IF;
    SELECT * INTO STRICT d FROM dokimasia.decision
    WHERE (id, mailbox, source_version) = (p_id, p_mailbox, p_version) FOR UPDATE;
    IF p_effect = 'spam_to_junk' THEN
        SELECT * INTO STRICT s FROM dokimasia.profile_manual_source
        WHERE id = p_id AND mailbox = p_mailbox AND cohort = v_cohort;
        IF NOT EXISTS (
            SELECT 1 FROM dokimasia.decision_review_result v
            JOIN dokimasia.card_action c ON c.nonce = v.effect_ref
            WHERE (v.decision_id, v.mailbox, v.effect_ref) = (p_id, p_mailbox, p_nonce)
              AND v.answer_contract = 'review_v4' AND v.choice = 'review_spam'
              AND (c.mailbox, c.addr, c.mid) = (p_mailbox, s.sender, s.mid)
              AND c.action = 'review_spam' AND c.result = 'review_saved' AND c.applied_at IS NOT NULL
        ) THEN
            RAISE check_violation USING MESSAGE = 'manual action requires bound v4 receipt';
        END IF;
        INSERT INTO dokimasia.profile_action_outbox(
            mailbox, decision_id, version, effective_action, reason,
            manual_folder, manual_uidvalidity, manual_uid, manual_digest,
            manual_sender, manual_mid, manual_version, manual_effect_ref, manual_cohort
        ) VALUES (
            p_mailbox, p_id, 'profile_manual_v1', p_effect, 'manual_confirmed',
            s.folder, s.uidvalidity, s.uid, s.snapshot_digest,
            s.sender, s.mid, p_version, p_nonce, v_cohort
        ) RETURNING action_id INTO inserted;
        WITH stopped AS (
            UPDATE dokimasia.profile_action_outbox a SET status = 'no_effect'
            FROM dokimasia.profile_decision_source p
            WHERE (a.mailbox, a.source_key) = (p.mailbox, p.source_key)
              AND a.mailbox = p_mailbox
              AND (p.folder, p.uidvalidity, p.uid) = (s.folder, s.uidvalidity, s.uid)
              AND a.status = 'pending'
              AND a.version = 'profile_action_v1'
            RETURNING a.action_id
        )
        INSERT INTO dokimasia.profile_action_receipt(action_id, status, reason, proof)
        SELECT action_id, 'no_effect', 'manual_supersession', jsonb_build_object('by_action', inserted)
        FROM stopped;
    ELSE
        SELECT * INTO STRICT o FROM dokimasia.profile_action_outbox
        WHERE (decision_id, mailbox, manual_version) = (p_id, p_mailbox, p_version)
          AND effective_action = 'spam_to_junk' AND status = 'succeeded';
        SELECT action_id INTO inserted FROM dokimasia.profile_action_outbox
        WHERE original_action_id = o.action_id;
        IF inserted IS NOT NULL THEN RETURN inserted; END IF;
        SELECT * INTO STRICT r FROM dokimasia.profile_action_receipt
        WHERE action_id = o.action_id AND status = 'succeeded';
        v_dest := btrim(COALESCE(r.proof ->> 'destination', ''::text));
        IF d.status <> 'answered' OR d.choice <> 'review_spam'
           OR p_nonce IS DISTINCT FROM o.manual_effect_ref
           OR NOT EXISTS (
               SELECT 1 FROM dokimasia.profile_manual_gate_current g
               WHERE g.mailbox = p_mailbox AND g.cohort = v_cohort
                 AND g.mode IN ('spam_restore', 'restore_only')
           )
           OR v_dest = ''::text OR upper(v_dest) = 'INBOX'::text
           OR r.proof ->> 'source_state' IS DISTINCT FROM 'absent'
           OR r.proof -> 'target_present' IS DISTINCT FROM 'true'::jsonb THEN
            RAISE check_violation USING MESSAGE = 'correction requires confirmed spam receipt';
        END IF;
        INSERT INTO dokimasia.profile_action_outbox(
            mailbox, decision_id, version, effective_action, reason,
            manual_folder, manual_uidvalidity, manual_uid, manual_digest,
            manual_sender, manual_mid, manual_version, manual_effect_ref,
            manual_cohort, original_action_id
        ) VALUES (
            p_mailbox, p_id, 'profile_manual_v1', p_effect, 'manual_confirmed',
            v_dest, (r.proof ->> 'dest_validity')::bigint, (r.proof ->> 'dest_uid')::bigint,
            o.manual_digest, o.manual_sender, o.manual_mid, p_version, p_nonce,
            v_cohort, o.action_id
        ) RETURNING action_id INTO inserted;
    END IF;
    INSERT INTO dokimasia.profile_action_event(action_id, event, details)
    VALUES (inserted, 'manual_accepted', jsonb_build_object('actor', p_actor));
    RETURN inserted;
END $$;

-- 9. Portal visibility view & least-privilege SECURITY DEFINER pause/resume RPC.
CREATE OR REPLACE VIEW dokimasia.mailbox_action_status AS
SELECT m.addr AS mailbox,
       COALESCE(p.mode, 'active'::text) AS policy_mode,
       (COALESCE(p.mode, 'active'::text) = 'card_only'::text) AS paused,
       p.actor AS policy_actor,
       p.reason AS policy_reason,
       p.recorded_at AS policy_recorded_at,
       COALESCE(oc.pending_n, 0)::bigint AS pending_count,
       COALESCE(oc.applying_n, 0)::bigint AS applying_count,
       COALESCE(oc.uncertain_n, 0)::bigint AS uncertain_count,
       u.action_id AS latest_uncertain_action_id,
       u.effective_action AS latest_uncertain_action,
       u.reason AS latest_uncertain_reason,
       u.recorded_at AS latest_uncertain_at,
       g.mode AS manual_gate_mode
FROM dokimasia.mailbox m
LEFT JOIN LATERAL (
    SELECT p_1.mode, p_1.actor, p_1.reason, p_1.recorded_at
    FROM dokimasia.profile_action_policy p_1
    WHERE p_1.mailbox = m.addr
    ORDER BY p_1.policy_id DESC
    LIMIT 1
) p ON true
LEFT JOIN LATERAL (
    SELECT count(*) FILTER (WHERE o.status = 'pending') AS pending_n,
           count(*) FILTER (WHERE o.status IN ('applying', 'copy_verified')) AS applying_n,
           count(*) FILTER (WHERE o.status = 'uncertain') AS uncertain_n
    FROM dokimasia.profile_action_outbox o
    WHERE o.mailbox = m.addr
) oc ON true
LEFT JOIN LATERAL (
    SELECT o.action_id, o.effective_action, COALESCE(r.reason, o.reason) AS reason,
           COALESCE(r.recorded_at, o.created_at) AS recorded_at
    FROM dokimasia.profile_action_outbox o
    LEFT JOIN dokimasia.profile_action_receipt r USING (action_id)
    WHERE o.mailbox = m.addr AND o.status = 'uncertain'
    ORDER BY o.action_id DESC
    LIMIT 1
) u ON true
LEFT JOIN dokimasia.profile_manual_gate_current g
  ON g.mailbox = m.addr;

CREATE OR REPLACE FUNCTION dokimasia.set_mailbox_write_pause(
    p_mailbox text,
    p_paused boolean,
    p_actor text,
    p_reason text,
    p_ack_uncertain boolean DEFAULT false
) RETURNS jsonb
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE v_applying integer := 0;
DECLARE v_uncertain integer := 0;
DECLARE v_acked integer := 0;
DECLARE v_policy_id bigint;
BEGIN
    IF p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = ''
       OR p_reason IS NULL OR btrim(p_reason) = '' THEN
        RAISE check_violation USING MESSAGE = 'invalid mailbox pause parameters';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM dokimasia.mailbox WHERE addr = p_mailbox) THEN
        RAISE check_violation USING MESSAGE = 'unknown mailbox';
    END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('profile-action:' || p_mailbox, 0)) THEN
        RETURN jsonb_build_object('ok', false, 'status', 'busy');
    END IF;
    IF p_paused THEN
        INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
        VALUES (p_mailbox, 'card_only', p_actor, p_reason)
        RETURNING policy_id INTO v_policy_id;
        RETURN jsonb_build_object('ok', true, 'status', 'paused', 'mode', 'card_only', 'policy_id', v_policy_id);
    END IF;

    SELECT count(*) FILTER (WHERE status IN ('applying', 'copy_verified')),
           count(*) FILTER (WHERE status = 'uncertain')
    INTO v_applying, v_uncertain
    FROM dokimasia.profile_action_outbox
    WHERE mailbox = p_mailbox;

    IF v_applying > 0 THEN
        RETURN jsonb_build_object('ok', false, 'status', 'busy', 'applying_count', v_applying);
    END IF;
    IF v_uncertain > 0 AND NOT COALESCE(p_ack_uncertain, false) THEN
        RETURN jsonb_build_object('ok', false, 'status', 'uncertain_pending', 'uncertain_count', v_uncertain);
    END IF;
    IF v_uncertain > 0 THEN
        WITH acked AS (
            UPDATE dokimasia.profile_action_outbox
            SET status = 'no_effect'
            WHERE mailbox = p_mailbox AND status = 'uncertain'
            RETURNING action_id
        ), ev AS (
            INSERT INTO dokimasia.profile_action_event(action_id, event, details)
            SELECT action_id, 'uncertain_acknowledged',
                   jsonb_build_object('actor', p_actor, 'reason', p_reason)
            FROM acked
            RETURNING action_id
        ), rc AS (
            UPDATE dokimasia.profile_action_receipt r
            SET status = 'no_effect',
                reason = 'operator_acknowledged',
                proof = r.proof || jsonb_build_object('acknowledged_by', p_actor, 'acknowledged_reason', p_reason)
            FROM acked a
            WHERE r.action_id = a.action_id
            RETURNING r.action_id
        )
        SELECT count(*) INTO v_acked FROM acked;
    END IF;

    INSERT INTO dokimasia.profile_action_policy(mailbox, mode, actor, reason)
    VALUES (p_mailbox, 'active', p_actor, p_reason)
    RETURNING policy_id INTO v_policy_id;

    RETURN jsonb_build_object(
        'ok', true,
        'status', 'resumed',
        'mode', 'active',
        'policy_id', v_policy_id,
        'acknowledged_uncertain', v_acked
    );
END $$;

REVOKE ALL ON TABLE dokimasia.mailbox_action_status FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.enqueue_profile_manual(bigint, text, integer, text, text, bigint, text) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.mailbox_action_status TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.set_mailbox_write_pause(text, boolean, text, text, boolean) TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.enqueue_profile_manual(bigint, text, integer, text, text, bigint, text) TO dokimasia_cards;
    END IF;
END $$;
