-- Migration 003: Multi-domain trust flows (trusted_link_hosts, trusted_sister_domains),
-- passive CNAME cache, portal security_barrier views & SECURITY DEFINER approve/revoke RPCs,
-- and review_v3/review_v4 contract check update for scoped approval choices.
--
-- Safe to run on fresh databases (after 001 + 002) and safe to re-run idempotently.

-- 1. Mailbox-scoped approved sender_domain -> exact href_host pairs (Workstream B)
CREATE TABLE IF NOT EXISTS dokimasia.trusted_link_hosts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    sender_domain text NOT NULL,
    href_host text NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL,
    decision_id bigint REFERENCES dokimasia.decision(id) ON DELETE SET NULL,
    revoked_at timestamp with time zone,
    revoked_by text,
    CONSTRAINT trusted_link_hosts_mailbox_check CHECK (
        btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
    ),
    CONSTRAINT trusted_link_hosts_sender_domain_check CHECK (
        sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND sender_domain !~ '(^|\.)xn--'
        AND sender_domain !~ '\.[0-9]+$'
    ),
    CONSTRAINT trusted_link_hosts_href_host_check CHECK (
        href_host ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND href_host !~ '(^|\.)xn--'
        AND href_host !~ '\.[0-9]+$'
    ),
    CONSTRAINT trusted_link_hosts_distinct_check CHECK (sender_domain <> href_host),
    CONSTRAINT trusted_link_hosts_created_by_check CHECK (btrim(created_by) <> '')
);

CREATE UNIQUE INDEX IF NOT EXISTS trusted_link_hosts_active_uidx
    ON dokimasia.trusted_link_hosts (mailbox, sender_domain, href_host)
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS trusted_link_hosts_mailbox_active_idx
    ON dokimasia.trusted_link_hosts (mailbox, created_at DESC)
    WHERE revoked_at IS NULL;

REVOKE ALL ON TABLE dokimasia.trusted_link_hosts FROM PUBLIC;

-- 2. Mailbox-scoped approved sister domains for personal_domain_lookalike / links (Workstream C)
CREATE TABLE IF NOT EXISTS dokimasia.trusted_sister_domains (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    sender_domain text NOT NULL,
    related_domain text NOT NULL,
    created_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL,
    decision_id bigint REFERENCES dokimasia.decision(id) ON DELETE SET NULL,
    revoked_at timestamp with time zone,
    revoked_by text,
    CONSTRAINT trusted_sister_domains_mailbox_check CHECK (
        btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
    ),
    CONSTRAINT trusted_sister_domains_sender_domain_check CHECK (
        sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND sender_domain !~ '(^|\.)xn--'
        AND sender_domain !~ '\.[0-9]+$'
    ),
    CONSTRAINT trusted_sister_domains_related_domain_check CHECK (
        related_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
        AND related_domain !~ '(^|\.)xn--'
        AND related_domain !~ '\.[0-9]+$'
    ),
    CONSTRAINT trusted_sister_domains_distinct_check CHECK (sender_domain <> related_domain),
    CONSTRAINT trusted_sister_domains_created_by_check CHECK (btrim(created_by) <> '')
);

CREATE UNIQUE INDEX IF NOT EXISTS trusted_sister_domains_active_uidx
    ON dokimasia.trusted_sister_domains (
        mailbox,
        LEAST(sender_domain, related_domain),
        GREATEST(sender_domain, related_domain)
    )
    WHERE revoked_at IS NULL;

CREATE INDEX IF NOT EXISTS trusted_sister_domains_mailbox_active_idx
    ON dokimasia.trusted_sister_domains (mailbox, created_at DESC)
    WHERE revoked_at IS NULL;

REVOKE ALL ON TABLE dokimasia.trusted_sister_domains FROM PUBLIC;

-- 3. Dedicated cache for passive DNS CNAME lookups (Workstream D — informational only)
CREATE TABLE IF NOT EXISTS dokimasia.passive_cname_cache (
    host text PRIMARY KEY,
    status text NOT NULL DEFAULT 'unavailable',
    chain text[] NOT NULL DEFAULT '{}'::text[],
    terminal_host text NOT NULL DEFAULT '',
    terminal_domain text NOT NULL DEFAULT '',
    esp_tracker boolean NOT NULL DEFAULT false,
    esp_name text NOT NULL DEFAULT '',
    checked_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
    CONSTRAINT passive_cname_cache_status_check CHECK (status IN ('ok', 'none', 'unavailable'))
);

REVOKE ALL ON TABLE dokimasia.passive_cname_cache FROM PUBLIC;

-- 4. Extend decision_review_result contract CHECK constraint for review_valid_link_host & review_valid_sister_domain
ALTER TABLE dokimasia.decision_review_result
    DROP CONSTRAINT IF EXISTS decision_review_result_contract_check;

ALTER TABLE dokimasia.decision_review_result
    ADD CONSTRAINT decision_review_result_contract_check CHECK (
        (
            (answer_contract = 'review_v2'::text AND choice = 'review_spam'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v2'::text AND choice = 'review_spam'::text AND outcome = 'not_eligible'::text)
            OR (answer_contract = 'review_v2'::text AND choice = 'review_valid_no_learn'::text AND outcome = 'no_learning'::text)
            OR (answer_contract = 'review_v2'::text AND choice = 'review_valid_learn'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v3'::text AND choice = 'review_spam'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v3'::text AND choice = 'review_spam'::text AND outcome = 'not_eligible'::text)
            OR (answer_contract = 'review_v3'::text AND choice = 'review_valid'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v3'::text AND choice = 'review_valid'::text AND outcome = 'not_eligible'::text)
            OR (answer_contract = 'review_v3'::text AND choice = 'review_valid_anchor'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v3'::text AND choice = 'review_valid_link_host'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v3'::text AND choice = 'review_valid_sister_domain'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v3'::text AND choice = 'review_self'::text AND outcome = 'no_learning'::text)
            OR (answer_contract = 'review_v4'::text AND choice = 'review_spam'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v4'::text AND choice = 'review_spam'::text AND outcome = 'not_eligible'::text)
            OR (answer_contract = 'review_v4'::text AND choice = 'review_valid'::text AND outcome = 'learned'::text)
            OR (answer_contract = 'review_v4'::text AND choice = 'review_valid'::text AND outcome = 'not_eligible'::text)
            OR (answer_contract = 'review_v4'::text AND choice = 'review_valid_anchor'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v4'::text AND choice = 'review_valid_link_host'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v4'::text AND choice = 'review_valid_sister_domain'::text AND outcome IN ('no_learning'::text, 'not_eligible'::text, 'learned'::text))
            OR (answer_contract = 'review_v4'::text AND choice = 'review_self'::text AND outcome = 'no_learning'::text)
        )
        AND (
            answer_contract = 'review_v2'::text
            OR outcome <> 'learned'::text
            OR NOT ((comparison -> 'veto'::text) IS DISTINCT FROM 'false'::jsonb)
        )
    );

-- 5. SECURITY BARRIER views for least-privilege dokimasia_cards reads
CREATE OR REPLACE VIEW dokimasia.portal_link_host_candidate WITH (security_barrier='true') AS
SELECT d.id AS decision_id,
       d.mailbox,
       m.from_addr,
       m.message_id,
       cand.sender_domain,
       cand.href_host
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
               WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text)
               THEN m.decision_evidence::jsonb
               ELSE NULL::jsonb
           END AS data
) ev
CROSS JOIN LATERAL (
    SELECT lower(btrim(coalesce(ev.data -> 'link_host_candidates' -> 0 ->> 'sender_domain', ''))) AS sender_domain,
           lower(btrim(coalesce(ev.data -> 'link_host_candidates' -> 0 ->> 'href_host', ''))) AS href_host,
           lower(btrim(coalesce(ev.data -> 'link_host_candidates' -> 0 ->> 'anchor_domain', ''))) AS anchor_domain
) cand
WHERE m.from_addr IS NOT NULL AND m.from_addr <> ''::text
  AND m.message_id IS NOT NULL AND m.message_id <> ''::text
  AND ev.data IS NOT NULL
  AND (ev.data #>> '{display_risk,auth,dmarc}'::text[]) = 'pass'::text
  AND COALESCE(ev.data -> 'high_confidence_hard'::text, 'false'::jsonb) = 'false'::jsonb
  AND jsonb_typeof(ev.data -> 'signal_codes'::text) = 'array'::text
  AND (ev.data -> 'signal_codes'::text) ? 'link_text_mismatch'::text
  AND NOT ((ev.data -> 'signal_codes'::text) ?| ARRAY[
      'openphish_host'::text,
      'virustotal_malicious'::text,
      'weaponized_attachment_active_content'::text,
      'prompt_injection_suspected'::text
  ])
  AND jsonb_typeof(ev.data -> 'link_host_candidates'::text) = 'array'::text
  AND jsonb_array_length(ev.data -> 'link_host_candidates'::text) = 1
  AND cand.sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'::text
  AND cand.sender_domain !~ '(^|\.)xn--'::text
  AND cand.sender_domain !~ '\.[0-9]+$'::text
  AND cand.href_host ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'::text
  AND cand.href_host !~ '(^|\.)xn--'::text
  AND cand.href_host !~ '\.[0-9]+$'::text
  AND cand.sender_domain <> cand.href_host
  AND cand.anchor_domain = cand.sender_domain
  AND (
      lower(coalesce(m.from_domain, '')) = cand.sender_domain
      OR lower(coalesce(m.from_domain, '')) LIKE ('%.' || cand.sender_domain)
  )
  AND NOT EXISTS (
      SELECT 1
      FROM dokimasia.trusted_link_hosts tlh
      WHERE tlh.mailbox = lower(m.mailbox)
        AND tlh.sender_domain = cand.sender_domain
        AND tlh.href_host = cand.href_host
        AND tlh.revoked_at IS NULL
  );

CREATE OR REPLACE VIEW dokimasia.portal_trusted_link_hosts WITH (security_barrier='true') AS
SELECT id,
       mailbox,
       sender_domain,
       href_host,
       created_at,
       created_by,
       decision_id
FROM dokimasia.trusted_link_hosts
WHERE revoked_at IS NULL;

CREATE OR REPLACE VIEW dokimasia.portal_sister_domain_candidate WITH (security_barrier='true') AS
SELECT d.id AS decision_id,
       d.mailbox,
       m.from_addr,
       m.message_id,
       cand.sender_domain,
       cand.related_domain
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
               WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text)
               THEN m.decision_evidence::jsonb
               ELSE NULL::jsonb
           END AS data
) ev
CROSS JOIN LATERAL (
    SELECT lower(btrim(coalesce(ev.data -> 'sister_domain_candidates' -> 0 ->> 'sender_domain', ''))) AS sender_domain,
           lower(btrim(coalesce(ev.data -> 'sister_domain_candidates' -> 0 ->> 'related_domain', ''))) AS related_domain
) cand
WHERE m.from_addr IS NOT NULL AND m.from_addr <> ''::text
  AND m.message_id IS NOT NULL AND m.message_id <> ''::text
  AND ev.data IS NOT NULL
  AND (ev.data #>> '{display_risk,auth,dmarc}'::text[]) = 'pass'::text
  AND COALESCE(ev.data -> 'high_confidence_hard'::text, 'false'::jsonb) = 'false'::jsonb
  AND jsonb_typeof(ev.data -> 'signal_codes'::text) = 'array'::text
  AND (ev.data -> 'signal_codes'::text) ? 'personal_domain_lookalike'::text
  AND NOT ((ev.data -> 'signal_codes'::text) ? 'lookalike_domain'::text)
  AND NOT ((ev.data -> 'signal_codes'::text) ?| ARRAY[
      'openphish_host'::text,
      'virustotal_malicious'::text,
      'weaponized_attachment_active_content'::text,
      'prompt_injection_suspected'::text
  ])
  AND jsonb_typeof(ev.data -> 'sister_domain_candidates'::text) = 'array'::text
  AND jsonb_array_length(ev.data -> 'sister_domain_candidates'::text) = 1
  AND cand.sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'::text
  AND cand.sender_domain !~ '(^|\.)xn--'::text
  AND cand.sender_domain !~ '\.[0-9]+$'::text
  AND cand.related_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'::text
  AND cand.related_domain !~ '(^|\.)xn--'::text
  AND cand.related_domain !~ '\.[0-9]+$'::text
  AND cand.sender_domain <> cand.related_domain
  AND (
      lower(coalesce(m.from_domain, '')) = cand.sender_domain
      OR lower(coalesce(m.from_domain, '')) LIKE ('%.' || cand.sender_domain)
  )
  AND NOT EXISTS (
      SELECT 1
      FROM dokimasia.trusted_sister_domains tsd
      WHERE tsd.mailbox = lower(m.mailbox)
        AND tsd.revoked_at IS NULL
        AND (
            (tsd.sender_domain = cand.sender_domain AND tsd.related_domain = cand.related_domain)
            OR (tsd.sender_domain = cand.related_domain AND tsd.related_domain = cand.sender_domain)
        )
  );

CREATE OR REPLACE VIEW dokimasia.portal_trusted_sister_domains WITH (security_barrier='true') AS
SELECT id,
       mailbox,
       sender_domain,
       related_domain,
       created_at,
       created_by,
       decision_id
FROM dokimasia.trusted_sister_domains
WHERE revoked_at IS NULL;

-- 6. SECURITY DEFINER approval and revocation RPCs
CREATE OR REPLACE FUNCTION dokimasia.portal_approve_link_host(
    p_decision_id bigint,
    p_mailbox text,
    p_sender_domain text,
    p_href_host text,
    p_actor text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    v_dec dokimasia.decision%ROWTYPE;
    v_mail dokimasia.mail%ROWTYPE;
    v_ev jsonb;
    v_mailbox text;
    v_sender text;
    v_href text;
    v_cand_sender text;
    v_cand_href text;
    v_cand_anchor text;
BEGIN
    IF p_decision_id IS NULL OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN false;
    END IF;

    v_mailbox := lower(btrim(p_mailbox));
    v_sender := lower(btrim(coalesce(p_sender_domain, '')));
    v_href := lower(btrim(coalesce(p_href_host, '')));
    IF v_sender !~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
       OR v_sender ~ '(^|\.)xn--'
       OR v_sender ~ '\.[0-9]+$'
       OR v_href !~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
       OR v_href ~ '(^|\.)xn--'
       OR v_href ~ '\.[0-9]+$'
       OR v_sender = v_href THEN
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
       OR (v_ev #>> '{display_risk,auth,dmarc}') IS DISTINCT FROM 'pass'
       OR COALESCE(v_ev -> 'high_confidence_hard', 'false'::jsonb) IS DISTINCT FROM 'false'::jsonb
       OR jsonb_typeof(v_ev -> 'signal_codes') <> 'array'
       OR NOT ((v_ev -> 'signal_codes') ? 'link_text_mismatch')
       OR ((v_ev -> 'signal_codes') ?| ARRAY[
           'openphish_host',
           'virustotal_malicious',
           'weaponized_attachment_active_content',
           'prompt_injection_suspected'
       ])
       OR jsonb_typeof(v_ev -> 'link_host_candidates') <> 'array'
       OR jsonb_array_length(v_ev -> 'link_host_candidates') <> 1 THEN
        RETURN false;
    END IF;

    v_cand_sender := lower(btrim(coalesce(v_ev -> 'link_host_candidates' -> 0 ->> 'sender_domain', '')));
    v_cand_href := lower(btrim(coalesce(v_ev -> 'link_host_candidates' -> 0 ->> 'href_host', '')));
    v_cand_anchor := lower(btrim(coalesce(v_ev -> 'link_host_candidates' -> 0 ->> 'anchor_domain', '')));

    IF v_cand_sender <> v_sender
       OR v_cand_href <> v_href
       OR v_cand_anchor <> v_sender
       OR NOT (
           lower(coalesce(v_mail.from_domain, '')) = v_sender
           OR lower(coalesce(v_mail.from_domain, '')) LIKE ('%.' || v_sender)
       ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM dokimasia.trusted_link_hosts
        WHERE mailbox = v_mailbox
          AND sender_domain = v_sender
          AND href_host = v_href
          AND revoked_at IS NULL
    ) THEN
        RETURN false;
    END IF;

    INSERT INTO dokimasia.trusted_link_hosts(
        mailbox, sender_domain, href_host, created_by, decision_id
    ) VALUES (
        v_mailbox,
        v_sender,
        v_href,
        'portal:' || left(btrim(p_actor), 64),
        p_decision_id
    )
    ON CONFLICT (mailbox, sender_domain, href_host) WHERE revoked_at IS NULL DO NOTHING;

    RETURN true;
END;
$_$;

CREATE OR REPLACE FUNCTION dokimasia.portal_approve_sister_domain(
    p_decision_id bigint,
    p_mailbox text,
    p_sender_domain text,
    p_related_domain text,
    p_actor text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    v_dec dokimasia.decision%ROWTYPE;
    v_mail dokimasia.mail%ROWTYPE;
    v_ev jsonb;
    v_mailbox text;
    v_sender text;
    v_related text;
    v_cand_sender text;
    v_cand_related text;
BEGIN
    IF p_decision_id IS NULL OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN false;
    END IF;

    v_mailbox := lower(btrim(p_mailbox));
    v_sender := lower(btrim(coalesce(p_sender_domain, '')));
    v_related := lower(btrim(coalesce(p_related_domain, '')));
    IF v_sender !~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
       OR v_sender ~ '(^|\.)xn--'
       OR v_sender ~ '\.[0-9]+$'
       OR v_related !~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
       OR v_related ~ '(^|\.)xn--'
       OR v_related ~ '\.[0-9]+$'
       OR v_sender = v_related THEN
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
       OR (v_ev #>> '{display_risk,auth,dmarc}') IS DISTINCT FROM 'pass'
       OR COALESCE(v_ev -> 'high_confidence_hard', 'false'::jsonb) IS DISTINCT FROM 'false'::jsonb
       OR jsonb_typeof(v_ev -> 'signal_codes') <> 'array'
       OR NOT ((v_ev -> 'signal_codes') ? 'personal_domain_lookalike')
       OR ((v_ev -> 'signal_codes') ? 'lookalike_domain')
       OR ((v_ev -> 'signal_codes') ?| ARRAY[
           'openphish_host',
           'virustotal_malicious',
           'weaponized_attachment_active_content',
           'prompt_injection_suspected'
       ])
       OR jsonb_typeof(v_ev -> 'sister_domain_candidates') <> 'array'
       OR jsonb_array_length(v_ev -> 'sister_domain_candidates') <> 1 THEN
        RETURN false;
    END IF;

    v_cand_sender := lower(btrim(coalesce(v_ev -> 'sister_domain_candidates' -> 0 ->> 'sender_domain', '')));
    v_cand_related := lower(btrim(coalesce(v_ev -> 'sister_domain_candidates' -> 0 ->> 'related_domain', '')));

    IF v_cand_sender <> v_sender
       OR v_cand_related <> v_related
       OR NOT (
           lower(coalesce(v_mail.from_domain, '')) = v_sender
           OR lower(coalesce(v_mail.from_domain, '')) LIKE ('%.' || v_sender)
       ) THEN
        RETURN false;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM dokimasia.trusted_sister_domains
        WHERE mailbox = v_mailbox
          AND revoked_at IS NULL
          AND (
              (sender_domain = v_sender AND related_domain = v_related)
              OR (sender_domain = v_related AND related_domain = v_sender)
          )
    ) THEN
        RETURN false;
    END IF;

    INSERT INTO dokimasia.trusted_sister_domains(
        mailbox, sender_domain, related_domain, created_by, decision_id
    ) VALUES (
        v_mailbox,
        v_sender,
        v_related,
        'portal:' || left(btrim(p_actor), 64),
        p_decision_id
    )
    ON CONFLICT (mailbox, LEAST(sender_domain, related_domain), GREATEST(sender_domain, related_domain))
    WHERE revoked_at IS NULL DO NOTHING;

    RETURN true;
END;
$_$;

CREATE OR REPLACE FUNCTION dokimasia.portal_revoke_link_host(
    p_id bigint,
    p_mailbox text,
    p_actor text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    v_mailbox text;
    v_actor text;
    v_sender text;
    v_href text;
BEGIN
    IF p_id IS NULL OR p_id <= 0 OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN false;
    END IF;
    v_mailbox := lower(btrim(p_mailbox));
    v_actor := 'portal:' || left(btrim(p_actor), 64);

    UPDATE dokimasia.trusted_link_hosts
    SET revoked_at = clock_timestamp(),
        revoked_by = v_actor
    WHERE id = p_id
      AND mailbox = v_mailbox
      AND revoked_at IS NULL
    RETURNING sender_domain, href_host INTO v_sender, v_href;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    INSERT INTO dokimasia.decision_audit(
        actor, mailbox, kind, source_id, source_version, decision_id, choice, result
    ) VALUES (
        v_actor, v_mailbox, 'mail', 'trusted_link_host:' || p_id::text, 1, NULL,
        'revoke_link_host', 'revoked:' || v_sender || '->' || v_href
    );
    RETURN true;
END;
$_$;

CREATE OR REPLACE FUNCTION dokimasia.portal_revoke_sister_domain(
    p_id bigint,
    p_mailbox text,
    p_actor text
) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
    v_mailbox text;
    v_actor text;
    v_sender text;
    v_related text;
BEGIN
    IF p_id IS NULL OR p_id <= 0 OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
       OR p_actor IS NULL OR btrim(p_actor) = '' THEN
        RETURN false;
    END IF;
    v_mailbox := lower(btrim(p_mailbox));
    v_actor := 'portal:' || left(btrim(p_actor), 64);

    UPDATE dokimasia.trusted_sister_domains
    SET revoked_at = clock_timestamp(),
        revoked_by = v_actor
    WHERE id = p_id
      AND mailbox = v_mailbox
      AND revoked_at IS NULL
    RETURNING sender_domain, related_domain INTO v_sender, v_related;

    IF NOT FOUND THEN
        RETURN false;
    END IF;

    INSERT INTO dokimasia.decision_audit(
        actor, mailbox, kind, source_id, source_version, decision_id, choice, result
    ) VALUES (
        v_actor, v_mailbox, 'mail', 'trusted_sister_domain:' || p_id::text, 1, NULL,
        'revoke_sister_domain', 'revoked:' || v_sender || '<->' || v_related
    );
    RETURN true;
END;
$_$;

-- 7. Least-privilege grants to dokimasia_cards
REVOKE ALL ON FUNCTION dokimasia.portal_approve_link_host(bigint, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.portal_approve_sister_domain(bigint, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.portal_revoke_link_host(bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION dokimasia.portal_revoke_sister_domain(bigint, text, text) FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.portal_link_host_candidate TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.portal_trusted_link_hosts TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.portal_sister_domain_candidate TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.portal_trusted_sister_domains TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_approve_link_host(bigint, text, text, text, text) TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_approve_sister_domain(bigint, text, text, text, text) TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_revoke_link_host(bigint, text, text) TO dokimasia_cards;
        GRANT EXECUTE ON FUNCTION dokimasia.portal_revoke_sister_domain(bigint, text, text) TO dokimasia_cards;
    END IF;
END $$;
