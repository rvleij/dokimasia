-- Allow manual portal IBAN anchoring for senders without DMARC when aligned DKIM passes
-- (or for authenticated local submission / local MTA injection), while still rejecting dmarc=fail
-- and unaligned third-party DKIM signatures. Automatic IBAN observation and website verification
-- remain strictly gated on dmarc=pass in Python.

-- 1. Update portal_payment_anchor_candidate (preserving all 012 columns & invariants).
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
  AND COALESCE(ev.data #>> '{display_risk,auth,dmarc}'::text[], 'none'::text) <> 'fail'::text
  AND (
      COALESCE((ev.data #>> '{display_risk,auth,dmarc}'::text[]) = 'pass'::text, false)
      OR (
          COALESCE((ev.data #>> '{display_risk,auth,dkim}'::text[]) = 'pass'::text, false)
          AND COALESCE((ev.data #> '{display_risk,auth,dkim_aligned}'::text[]) = 'true'::jsonb, false)
      )
      OR COALESCE((ev.data #> '{display_risk,auth,local_submission}'::text[]) = 'true'::jsonb, false)
      OR COALESCE((ev.data #> '{display_risk,auth,local_mta_injected}'::text[]) = 'true'::jsonb, false)
  )
  AND NOT EXISTS (
      SELECT 1
      FROM dokimasia.payment_anchors pa
      WHERE pa.mailbox = m.mailbox
        AND pa.from_addr = m.from_addr
        AND upper(regexp_replace(pa.iban, '\s+'::text, ''::text, 'g'::text)) = obs.iban
        AND pa.trust_state = 'verified'
  );

GRANT SELECT ON TABLE dokimasia.portal_payment_anchor_candidate TO dokimasia_cards;

-- 2. Update portal_verify_payment_anchor with the identical auth predicate, preserving
--    the shared sender advisory lock and observed -> verified promotion.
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
               OR COALESCE(v_ev #>> '{display_risk,auth,dmarc}', 'none') = 'fail'
               OR NOT COALESCE(
                   COALESCE((v_ev #>> '{display_risk,auth,dmarc}') = 'pass', false)
                   OR (
                       COALESCE((v_ev #>> '{display_risk,auth,dkim}') = 'pass', false)
                       AND COALESCE((v_ev #> '{display_risk,auth,dkim_aligned}') = 'true'::jsonb, false)
                   )
                   OR COALESCE((v_ev #> '{display_risk,auth,local_submission}') = 'true'::jsonb, false)
                   OR COALESCE((v_ev #> '{display_risk,auth,local_mta_injected}') = 'true'::jsonb, false),
                   false
               ) THEN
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
