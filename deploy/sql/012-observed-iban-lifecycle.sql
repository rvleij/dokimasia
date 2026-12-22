-- Separate observed vs. verified vs. revoked payment accounts, migrate existing
-- contextual observations, serialize anchor writers with a shared sender advisory lock,
-- and complete the portal Verify/Revoke lifecycle for observed IBANs.

-- 1. Add explicit trust_state and revocation audit columns to payment_anchors.
ALTER TABLE dokimasia.payment_anchors
    ADD COLUMN IF NOT EXISTS trust_state text NOT NULL DEFAULT 'verified',
    ADD COLUMN IF NOT EXISTS revoked_at double precision,
    ADD COLUMN IF NOT EXISTS revoked_by text;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'payment_anchors_trust_state_check'
          AND conrelid = 'dokimasia.payment_anchors'::regclass
    ) THEN
        ALTER TABLE dokimasia.payment_anchors
            ADD CONSTRAINT payment_anchors_trust_state_check
            CHECK (trust_state IN ('observed', 'verified', 'revoked'));
    END IF;
END $$;

-- Migrate existing AI-observed contextual IBAN rows into explicit 'observed' state
-- without losing their original provenance.
UPDATE dokimasia.payment_anchors
SET trust_state = 'observed'
WHERE trust_state = 'verified'
  AND lower(coalesce(verified_by, '')) LIKE 'observed:%';

-- 2. Extend portal_payment_anchors security_barrier view (append new columns at end).
CREATE OR REPLACE VIEW dokimasia.portal_payment_anchors WITH (security_barrier='true') AS
SELECT mailbox,
       from_addr,
       iban,
       verified_by,
       verified_at,
       trust_state,
       revoked_at,
       revoked_by
FROM dokimasia.payment_anchors;

GRANT SELECT ON TABLE dokimasia.portal_payment_anchors TO dokimasia_cards;

-- 3. Update portal_payment_anchor_candidate so an 'observed' or 'revoked' anchor does NOT
--    hide a message from human verification candidates (only 'verified' excludes it).
CREATE OR REPLACE VIEW dokimasia.portal_payment_anchor_candidate WITH (security_barrier='true') AS
SELECT d.id AS decision_id,
       d.mailbox,
       m.from_addr,
       m.message_id,
       obs.iban
FROM dokimasia.decision d
JOIN dokimasia.mail m
  ON m.mailbox = d.mailbox
 AND m.status = 'classified'::text
 AND d.kind = 'mail'::text
 AND d.status = 'open'::text
 AND d.advice_for IS NULL
 AND m.uidvalidity = CASE
     WHEN d.kind = 'mail'::text AND d.source_id ~ '^[0-9]+:[0-9]+$'::text
         THEN split_part(d.source_id, ':'::text, 1)::bigint
     ELSE NULL::bigint
 END
 AND m.uid = CASE
     WHEN d.kind = 'mail'::text AND d.source_id ~ '^[0-9]+:[0-9]+$'::text
         THEN split_part(d.source_id, ':'::text, 2)::bigint
     ELSE NULL::bigint
 END
CROSS JOIN LATERAL (
    SELECT CASE
               WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN m.decision_evidence::jsonb
               ELSE NULL::jsonb
           END AS data
) ev
JOIN LATERAL (
    SELECT min(all_obs.norm_iban) AS iban,
           count(DISTINCT all_obs.norm_iban)::integer AS distinct_iban_cnt,
           count(*) FILTER (WHERE all_obs.src IN ('received_body', 'received_attachment'))::integer AS valid_src_cnt,
           count(*) FILTER (WHERE all_obs.src NOT IN ('received_body', 'received_attachment'))::integer AS other_src_cnt
    FROM (
        SELECT upper(regexp_replace(po.iban, '\s+'::text, ''::text, 'g'::text)) AS norm_iban,
               po.source AS src
        FROM dokimasia.payment_observations po
        WHERE po.mailbox = m.mailbox
          AND po.from_addr = m.from_addr
          AND po.message_id = m.message_id
        UNION ALL
        SELECT upper(regexp_replace(ac.iban, '\s+'::text, ''::text, 'g'::text)) AS norm_iban,
               'received_attachment'::text AS src
        FROM dokimasia.payment_attachment_anchor_candidates ac
        WHERE ac.mailbox = m.mailbox
          AND ac.from_addr = m.from_addr
          AND ac.message_id = m.message_id
    ) all_obs
) obs
  ON obs.distinct_iban_cnt = 1
 AND obs.valid_src_cnt >= 1
 AND obs.other_src_cnt = 0
WHERE m.from_addr IS NOT NULL
  AND m.from_addr <> ''::text
  AND m.message_id IS NOT NULL
  AND m.message_id <> ''::text
  AND obs.iban ~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$'::text
  AND ev.data IS NOT NULL
  AND COALESCE((ev.data ->> 'hard'::text)::boolean, false) = false
  AND COALESCE((ev.data #>> '{payment,changed}'::text[])::boolean, false) = false
  AND COALESCE((ev.data #>> '{payment,uncertain}'::text[])::boolean, false) = false
  AND (ev.data #>> '{display_risk,auth,dmarc}'::text[]) = 'pass'::text
  AND NOT EXISTS (
      SELECT 1
      FROM dokimasia.payment_anchors pa
      WHERE pa.mailbox = m.mailbox
        AND pa.from_addr = m.from_addr
        AND upper(regexp_replace(pa.iban, '\s+'::text, ''::text, 'g'::text)) = obs.iban
        AND pa.trust_state = 'verified'
  );

GRANT SELECT ON TABLE dokimasia.portal_payment_anchor_candidate TO dokimasia_cards;

-- 4. Update portal_verify_payment_anchor to use shared sender advisory lock and promote observed -> verified.
CREATE OR REPLACE FUNCTION dokimasia.portal_verify_payment_anchor(
    p_decision_id bigint,
    p_mailbox text,
    p_iban text,
    p_actor text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
        DECLARE
            v_dec dokimasia.decision%ROWTYPE;
            v_mail dokimasia.mail%ROWTYPE;
            v_ev jsonb;
            v_iban text;
            v_distinct integer;
            v_valid integer;
            v_other integer;
            v_match integer;
        BEGIN
            IF p_decision_id IS NULL OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
               OR p_actor IS NULL OR btrim(p_actor) = '' THEN
                RETURN false;
            END IF;

            v_iban := upper(regexp_replace(coalesce(p_iban, ''), '\s+', '', 'g'));
            IF v_iban !~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$' THEN
                RETURN false;
            END IF;

            SELECT * INTO v_dec
            FROM dokimasia.decision
            WHERE id = p_decision_id
              AND mailbox = p_mailbox
              AND kind = 'mail'
              AND status = 'open'
              AND advice_for IS NULL
            FOR UPDATE;
            IF NOT FOUND OR coalesce(v_dec.source_id, '') !~ '^[0-9]+:[0-9]+$' THEN
                RETURN false;
            END IF;

            SELECT * INTO v_mail
            FROM dokimasia.mail
            WHERE mailbox = p_mailbox
              AND status = 'classified'
              AND uidvalidity = split_part(v_dec.source_id, ':', 1)::bigint
              AND uid = split_part(v_dec.source_id, ':', 2)::bigint;
            IF NOT FOUND OR coalesce(v_mail.from_addr, '') = '' OR coalesce(v_mail.message_id, '') = '' THEN
                RETURN false;
            END IF;

            IF NOT pg_input_is_valid(v_mail.decision_evidence, 'jsonb') THEN
                RETURN false;
            END IF;
            v_ev := v_mail.decision_evidence::jsonb;
            IF v_ev IS NULL
               OR COALESCE((v_ev->>'hard')::boolean, false)
               OR COALESCE((v_ev #>> '{payment,changed}')::boolean, false)
               OR COALESCE((v_ev #>> '{payment,uncertain}')::boolean, false)
               OR (v_ev #>> '{display_risk,auth,dmarc}') IS DISTINCT FROM 'pass' THEN
                RETURN false;
            END IF;

            SELECT count(DISTINCT all_obs.norm_iban)::int,
                   count(*) FILTER (WHERE all_obs.src IN ('received_body', 'received_attachment'))::int,
                   count(*) FILTER (WHERE all_obs.src NOT IN ('received_body', 'received_attachment'))::int,
                   count(*) FILTER (
                       WHERE all_obs.src IN ('received_body', 'received_attachment')
                         AND all_obs.norm_iban = v_iban
                   )::int
            INTO v_distinct, v_valid, v_other, v_match
            FROM (
                SELECT upper(regexp_replace(po.iban, '\s+', '', 'g')) AS norm_iban,
                       po.source AS src
                FROM dokimasia.payment_observations po
                WHERE po.mailbox = p_mailbox
                  AND po.from_addr = v_mail.from_addr
                  AND po.message_id = v_mail.message_id
                UNION ALL
                SELECT upper(regexp_replace(ac.iban, '\s+', '', 'g')) AS norm_iban,
                       'received_attachment'::text AS src
                FROM dokimasia.payment_attachment_anchor_candidates ac
                WHERE ac.mailbox = p_mailbox
                  AND ac.from_addr = v_mail.from_addr
                  AND ac.message_id = v_mail.message_id
            ) all_obs;

            IF v_distinct <> 1 OR v_valid < 1 OR v_other <> 0 OR v_match <> v_valid THEN
                RETURN false;
            END IF;

            PERFORM pg_advisory_xact_lock(
                hashtextextended('payment-anchor:' || lower(btrim(p_mailbox)) || ':' || lower(btrim(v_mail.from_addr)), 0)
            );

            INSERT INTO dokimasia.payment_anchors(
                mailbox, from_addr, iban, verified_by, source_message_id, verified_at,
                trust_state, revoked_at, revoked_by
            ) VALUES (
                p_mailbox,
                v_mail.from_addr,
                v_iban,
                'portal:' || left(btrim(p_actor), 64),
                v_mail.message_id,
                extract(epoch FROM clock_timestamp()),
                'verified',
                NULL,
                NULL
            )
            ON CONFLICT (mailbox, from_addr, iban) DO UPDATE SET
                verified_by = EXCLUDED.verified_by,
                source_message_id = EXCLUDED.source_message_id,
                verified_at = EXCLUDED.verified_at,
                trust_state = 'verified',
                revoked_at = NULL,
                revoked_by = NULL
            WHERE dokimasia.payment_anchors.trust_state <> 'verified';

            RETURN true;
        END;
        $_$;

REVOKE ALL ON FUNCTION dokimasia.portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dokimasia.portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text) TO dokimasia_cards;

-- 5. Extend verified_iban_receipt to distinguish website-verified vs. conversation-observed receipts
--    and support 1-click Verify (anchor) and Revoke (revoke/flag).
ALTER TABLE dokimasia.verified_iban_receipt
    ADD COLUMN IF NOT EXISTS receipt_source text NOT NULL DEFAULT 'website_verified';

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'verified_iban_receipt_source_check'
          AND conrelid = 'dokimasia.verified_iban_receipt'::regclass
    ) THEN
        ALTER TABLE dokimasia.verified_iban_receipt
            ADD CONSTRAINT verified_iban_receipt_source_check
            CHECK (receipt_source IN ('website_verified', 'observed_context'));
    END IF;
END $$;

ALTER TABLE dokimasia.verified_iban_receipt
    DROP CONSTRAINT IF EXISTS verified_iban_receipt_status_check;

ALTER TABLE dokimasia.verified_iban_receipt
    ADD CONSTRAINT verified_iban_receipt_status_check
    CHECK (status = ANY (ARRAY['pending'::text, 'anchored'::text, 'dismissed'::text, 'flagged'::text, 'revoked'::text]));

CREATE OR REPLACE VIEW dokimasia.portal_verified_iban_receipts WITH (security_barrier='true') AS
SELECT receipt_id,
       mailbox,
       from_addr,
       iban,
       verified_domain,
       verified_url,
       source_message_id,
       job_id,
       status,
       created_at,
       resolved_at,
       receipt_source
FROM dokimasia.verified_iban_receipt;

GRANT SELECT ON TABLE dokimasia.portal_verified_iban_receipts TO dokimasia_cards;

CREATE OR REPLACE FUNCTION dokimasia.resolve_verified_iban_receipt(
    p_mailbox text,
    p_receipt_id bigint,
    p_action text,
    p_actor text
) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
        DECLARE
            v_mb text;
            v_sender text;
            v_rec dokimasia.verified_iban_receipt%ROWTYPE;
            v_new_status text;
            v_iban text;
        BEGIN
            IF p_action IS NULL OR p_action NOT IN ('anchor', 'dismiss', 'flag', 'revoke')
               OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
               OR p_actor IS NULL OR btrim(p_actor) = ''
               OR p_receipt_id IS NULL OR p_receipt_id <= 0 THEN
                RETURN 'invalid';
            END IF;

            -- Read sender identity unlocked first, then acquire the shared sender advisory lock
            -- BEFORE locking verified_iban_receipt so lock order matches manage_payment_anchor
            -- (advisory lock -> payment_anchors / verified_iban_receipt) with zero AB-BA deadlock.
            SELECT mailbox, from_addr INTO v_mb, v_sender
            FROM dokimasia.verified_iban_receipt
            WHERE receipt_id = p_receipt_id
              AND lower(mailbox) = lower(btrim(p_mailbox));

            IF NOT FOUND THEN
                RETURN 'not_found';
            END IF;

            PERFORM pg_advisory_xact_lock(
                hashtextextended('payment-anchor:' || lower(btrim(v_mb)) || ':' || lower(btrim(v_sender)), 0)
            );

            SELECT * INTO v_rec
            FROM dokimasia.verified_iban_receipt
            WHERE receipt_id = p_receipt_id
              AND lower(mailbox) = lower(btrim(p_mailbox))
            FOR UPDATE;

            IF NOT FOUND THEN
                RETURN 'not_found';
            END IF;

            IF v_rec.status <> 'pending' THEN
                RETURN 'already_resolved';
            END IF;

            v_new_status := CASE p_action
                WHEN 'anchor'  THEN 'anchored'
                WHEN 'dismiss' THEN 'dismissed'
                WHEN 'flag'    THEN 'flagged'
                WHEN 'revoke'  THEN 'revoked'
            END;

            v_iban := upper(regexp_replace(coalesce(v_rec.iban, ''), '\s+', '', 'g'));
            IF p_action = 'anchor' THEN
                IF v_iban !~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$'
                   OR coalesce(btrim(v_rec.from_addr), '') = '' THEN
                    RETURN 'invalid_iban';
                END IF;
            END IF;

            UPDATE dokimasia.verified_iban_receipt
            SET status = v_new_status,
                resolved_at = clock_timestamp()
            WHERE receipt_id = v_rec.receipt_id;

            IF p_action = 'anchor' AND to_regclass('dokimasia.payment_anchors') IS NOT NULL THEN
                INSERT INTO dokimasia.payment_anchors(
                    mailbox, from_addr, iban, verified_by, source_message_id, verified_at,
                    trust_state, revoked_at, revoked_by
                ) VALUES (
                    v_rec.mailbox,
                    v_rec.from_addr,
                    v_iban,
                    'portal_iban_receipt:' || left(btrim(p_actor), 64),
                    v_rec.source_message_id,
                    extract(epoch FROM clock_timestamp()),
                    'verified',
                    NULL,
                    NULL
                )
                ON CONFLICT (mailbox, from_addr, iban) DO UPDATE SET
                    verified_by = EXCLUDED.verified_by,
                    source_message_id = EXCLUDED.source_message_id,
                    verified_at = EXCLUDED.verified_at,
                    trust_state = 'verified',
                    revoked_at = NULL,
                    revoked_by = NULL
                WHERE dokimasia.payment_anchors.trust_state <> 'verified';
            ELSIF (p_action = 'revoke' OR (p_action = 'flag' AND v_rec.receipt_source = 'observed_context'))
                  AND v_iban ~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$'
                  AND coalesce(btrim(v_rec.from_addr), '') <> ''
                  AND to_regclass('dokimasia.payment_anchors') IS NOT NULL THEN
                INSERT INTO dokimasia.payment_anchors(
                    mailbox, from_addr, iban, verified_by, source_message_id, verified_at,
                    trust_state, revoked_at, revoked_by
                ) VALUES (
                    v_rec.mailbox,
                    v_rec.from_addr,
                    v_iban,
                    'observed:revoked_receipt',
                    v_rec.source_message_id,
                    extract(epoch FROM clock_timestamp()),
                    'revoked',
                    extract(epoch FROM clock_timestamp()),
                    'portal_iban_receipt:' || left(btrim(p_actor), 64)
                )
                ON CONFLICT (mailbox, from_addr, iban) DO UPDATE SET
                    trust_state = 'revoked',
                    revoked_at = EXCLUDED.revoked_at,
                    revoked_by = EXCLUDED.revoked_by
                WHERE dokimasia.payment_anchors.trust_state <> 'verified';
            END IF;

            RETURN v_new_status;
        END;
        $_$;

REVOKE ALL ON FUNCTION dokimasia.resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dokimasia.resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text) TO dokimasia_cards;

-- 6. Direct scoped RPC for verifying or revoking a payment anchor from the portal Approvals page.
CREATE OR REPLACE FUNCTION dokimasia.manage_payment_anchor(
    p_mailbox text,
    p_from_addr text,
    p_iban text,
    p_action text,
    p_actor text
) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
        DECLARE
            v_mb text;
            v_sender text;
            v_iban text;
            v_state text;
        BEGIN
            v_mb := lower(btrim(coalesce(p_mailbox, '')));
            v_sender := lower(btrim(coalesce(p_from_addr, '')));
            v_iban := upper(regexp_replace(coalesce(p_iban, ''), '\s+', '', 'g'));
            IF p_action IS NULL OR p_action NOT IN ('verify', 'revoke')
               OR v_mb = '' OR v_sender = '' OR btrim(coalesce(p_actor, '')) = ''
               OR v_iban !~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$' THEN
                RETURN 'invalid';
            END IF;

            PERFORM pg_advisory_xact_lock(
                hashtextextended('payment-anchor:' || v_mb || ':' || v_sender, 0)
            );

            SELECT trust_state INTO v_state
            FROM dokimasia.payment_anchors
            WHERE lower(mailbox) = v_mb
              AND lower(from_addr) = v_sender
              AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban
            FOR UPDATE;

            IF NOT FOUND THEN
                RETURN 'not_found';
            END IF;

            IF p_action = 'verify' THEN
                IF v_state = 'verified' THEN
                    RETURN 'already_verified';
                END IF;
                UPDATE dokimasia.payment_anchors
                SET trust_state = 'verified',
                    verified_by = 'portal_anchor:' || left(btrim(p_actor), 64),
                    verified_at = extract(epoch FROM clock_timestamp()),
                    revoked_at = NULL,
                    revoked_by = NULL
                WHERE lower(mailbox) = v_mb
                  AND lower(from_addr) = v_sender
                  AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban;

                UPDATE dokimasia.verified_iban_receipt
                SET status = 'anchored',
                    resolved_at = clock_timestamp()
                WHERE lower(mailbox) = v_mb
                  AND lower(from_addr) = v_sender
                  AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban
                  AND status = 'pending';

                RETURN 'verified';
            ELSE
                IF v_state = 'revoked' THEN
                    RETURN 'already_revoked';
                END IF;
                UPDATE dokimasia.payment_anchors
                SET trust_state = 'revoked',
                    revoked_at = extract(epoch FROM clock_timestamp()),
                    revoked_by = 'portal_anchor:' || left(btrim(p_actor), 64)
                WHERE lower(mailbox) = v_mb
                  AND lower(from_addr) = v_sender
                  AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban;

                UPDATE dokimasia.verified_iban_receipt
                SET status = 'revoked',
                    resolved_at = clock_timestamp()
                WHERE lower(mailbox) = v_mb
                  AND lower(from_addr) = v_sender
                  AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban
                  AND status = 'pending';

                RETURN 'revoked';
            END IF;
        END;
        $_$;

REVOKE ALL ON FUNCTION dokimasia.manage_payment_anchor(p_mailbox text, p_from_addr text, p_iban text, p_action text, p_actor text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dokimasia.manage_payment_anchor(p_mailbox text, p_from_addr text, p_iban text, p_action text, p_actor text) TO dokimasia_cards;
