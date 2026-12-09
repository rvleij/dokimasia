-- Dokimasia v1.0.0 canonical PostgreSQL + pgvector baseline schema.
--
-- Applied once on fresh databases by `python -m dokimasia.migrate` (recorded in
-- `dokimasia.schema_migration` as version 1). Pre-v1.0.0 databases running
-- migrations 017-031 can adopt this baseline safely via:
--   python -m dokimasia.migrate --adopt-v1-baseline --commit <sha>
--
-- Requires: `CREATE EXTENSION IF NOT EXISTS vector;` in schema `public` and
-- roles `dokimasia_cards` and `dokimasia_research_ready` (provisioned by
-- `dokimasia.migrate` before executing this baseline).

--
--


SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SET LOCAL search_path = '';
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

--
-- Name: dokimasia; Type: SCHEMA; Schema: -; Owner: -
--

CREATE SCHEMA IF NOT EXISTS dokimasia;


--
-- Name: audit_late_advice(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.audit_late_advice() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    INSERT INTO dokimasia.decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
    SELECT 'system:decision-lifecycle',NEW.mailbox,NEW.kind,NEW.source_id,NEW.source_version,NEW.id,'withdraw',
           CASE WHEN p.status='answered' THEN 'parent_answered' ELSE 'parent_expired' END
    FROM dokimasia.decision p WHERE p.id=NEW.advice_for;
    RETURN NULL;
END;
$$;


--
-- Name: bind_research_advice(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.bind_research_advice() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    parent dokimasia.decision%ROWTYPE;
    claimed bigint;
BEGIN
    SELECT e.auto_decision_id INTO claimed FROM dokimasia.escalations e
     WHERE e.mailbox=NEW.mailbox AND e.id=NEW.source_id::bigint;
    SELECT d.* INTO parent FROM dokimasia.escalations e
    JOIN dokimasia.mail m ON m.mailbox=e.mailbox AND m.uidvalidity=e.uidvalidity AND m.uid=e.uid
       AND m.message_id=e.message_id AND m.from_addr=e.from_addr AND m.status='classified'
    JOIN dokimasia.decision d ON d.kind='mail' AND d.mailbox=m.mailbox
       AND d.source_id=m.uidvalidity::text || ':' || m.uid::text
    WHERE e.mailbox=NEW.mailbox AND e.id=NEW.source_id::bigint
      AND (claimed IS NULL OR d.id=claimed)
      AND NOT (d.status='answered' AND d.choice='investigate' AND claimed IS NULL)
    ORDER BY d.source_version DESC LIMIT 1 FOR SHARE OF d;
    IF claimed IS NOT NULL AND parent.id IS NULL THEN
        RAISE EXCEPTION 'automatic advice does not identify the parent incident' USING ERRCODE='check_violation';
    END IF;
    IF parent.id IS NOT NULL THEN
        NEW.advice_for := parent.id;
        NEW.status := CASE WHEN parent.status='open' AND parent.deadline > clock_timestamp()
                           THEN 'supporting' ELSE 'withdrawn' END;
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: complete_published_research(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.complete_published_research() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    dossier_text text;
BEGIN
    SELECT (r.report->>'summary') || E'\n' ||
           (SELECT string_agg(f.value, E'\n' ORDER BY f.ord)
              FROM jsonb_array_elements_text(r.report->'findings') WITH ORDINALITY f(value,ord))
      INTO STRICT dossier_text
      FROM dokimasia.research_ready r
     WHERE r.mailbox=NEW.mailbox AND r.escalation_id=NEW.source_id::bigint AND r.version=NEW.source_version;
    UPDATE dokimasia.escalations
       SET status='investigated', dossier=dossier_text,
           investigated_at=extract(epoch FROM NEW.published_at)
     WHERE id=NEW.source_id::bigint AND mailbox=NEW.mailbox
       AND status IN ('queued','investigated') AND tier3_verdict IS NULL;
    IF NOT FOUND OR dossier_text IS NULL THEN
        RAISE EXCEPTION 'research incident cannot be completed';
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: decision_notice_clock(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.decision_notice_clock() RETURNS timestamp with time zone
    LANGUAGE sql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$ SELECT clock_timestamp() $$;


--
-- Name: decision_notice_quiet_end(timestamp with time zone); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.decision_notice_quiet_end(at_time timestamp with time zone) RETURNS timestamp with time zone
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
            SELECT max(end_at) FROM (
                SELECT (d + h.starts) AT TIME ZONE h.timezone AS start_at,
                       (d + (h.ends < h.starts)::int + h.ends) AT TIME ZONE h.timezone AS end_at
                FROM dokimasia.decision_notice_hours AS h
                CROSS JOIN LATERAL (VALUES ((at_time AT TIME ZONE h.timezone)::date - 1),
                                          ((at_time AT TIME ZONE h.timezone)::date)) AS dates(d)
                WHERE h.enabled
            ) slots WHERE start_at <= at_time AND at_time < end_at
        $$;


--
-- Name: enqueue_profile_manual(bigint, text, integer, text, text, bigint, text); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.enqueue_profile_manual(p_id bigint, p_mailbox text, p_version integer, p_effect text, p_nonce text, p_cohort bigint, p_actor text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE d dokimasia.decision%ROWTYPE;
DECLARE s dokimasia.profile_manual_source%ROWTYPE;
DECLARE o dokimasia.profile_action_outbox%ROWTYPE;
DECLARE r dokimasia.profile_action_receipt%ROWTYPE;
DECLARE inserted bigint;
BEGIN
    IF p_actor IS NULL OR p_actor='' OR p_effect NOT IN ('spam_to_junk','restore_inbox') THEN
        RAISE check_violation USING MESSAGE='invalid manual action';
    END IF;
    IF NOT pg_try_advisory_xact_lock(hashtextextended('profile-action:'||p_mailbox,0)) THEN
        RAISE lock_not_available USING MESSAGE='manual executor busy';
    END IF;
    SELECT * INTO STRICT d FROM dokimasia.decision WHERE (id,mailbox,source_version)=(p_id,p_mailbox,p_version) FOR UPDATE;
    IF p_effect='spam_to_junk' THEN
        SELECT * INTO STRICT s FROM dokimasia.profile_manual_source WHERE (id,mailbox,cohort)=(p_id,p_mailbox,p_cohort);
        IF NOT EXISTS (SELECT FROM dokimasia.decision_review_result v JOIN dokimasia.card_action c ON c.nonce=v.effect_ref
                       WHERE (v.decision_id,v.mailbox,v.effect_ref)=(p_id,p_mailbox,p_nonce)
                         AND v.answer_contract='review_v4' AND v.choice='review_spam'
                         AND (c.mailbox,c.addr,c.mid)=(p_mailbox,s.sender,s.mid)
                         AND c.action='review_spam' AND c.result='review_saved' AND c.applied_at IS NOT NULL) THEN
            RAISE check_violation USING MESSAGE='manual action requires bound v4 receipt';
        END IF;
        INSERT INTO dokimasia.profile_action_outbox(mailbox,decision_id,version,effective_action,reason,
          manual_folder,manual_uidvalidity,manual_uid,manual_digest,manual_sender,manual_mid,manual_version,
          manual_effect_ref,manual_cohort)
        VALUES(p_mailbox,p_id,'profile_manual_v1',p_effect,'manual_confirmed',s.folder,s.uidvalidity,s.uid,
           s.snapshot_digest,s.sender,s.mid,p_version,p_nonce,p_cohort) RETURNING action_id INTO inserted;
        -- Supersede only never-sent AUTO work on that exact source.
        WITH stopped AS (
          UPDATE dokimasia.profile_action_outbox a SET status='no_effect'
          FROM dokimasia.profile_decision_source p
          WHERE (a.mailbox,a.source_key)=(p.mailbox,p.source_key) AND a.mailbox=p_mailbox
            AND (p.folder,p.uidvalidity,p.uid)=(s.folder,s.uidvalidity,s.uid) AND a.status='pending'
            AND a.version='profile_action_v1' RETURNING a.action_id
        ) INSERT INTO dokimasia.profile_action_receipt(action_id,status,reason,proof)
          SELECT action_id,'no_effect','manual_supersession',jsonb_build_object('by_action',inserted) FROM stopped;
    ELSE
        SELECT * INTO STRICT o FROM dokimasia.profile_action_outbox WHERE (decision_id,mailbox,manual_version)=
               (p_id,p_mailbox,p_version) AND effective_action='spam_to_junk' AND status='succeeded';
        SELECT action_id INTO inserted FROM dokimasia.profile_action_outbox WHERE original_action_id=o.action_id;
        IF inserted IS NOT NULL THEN RETURN inserted; END IF;
        SELECT * INTO STRICT r FROM dokimasia.profile_action_receipt WHERE action_id=o.action_id AND status='succeeded';
        IF d.status<>'answered' OR d.choice<>'review_spam' OR p_nonce IS DISTINCT FROM o.manual_effect_ref
           OR NOT EXISTS (SELECT FROM dokimasia.profile_manual_gate_current g WHERE g.mailbox=p_mailbox
                          AND g.cohort=p_cohort AND g.mode IN ('spam_restore','restore_only'))
           OR r.proof->>'destination' IS DISTINCT FROM 'Junk'
           OR r.proof->>'source_state' IS DISTINCT FROM 'absent'
           OR r.proof->'target_present' IS DISTINCT FROM 'true'::jsonb THEN
            RAISE check_violation USING MESSAGE='correction requires confirmed Junk receipt';
        END IF;
        INSERT INTO dokimasia.profile_action_outbox(mailbox,decision_id,version,effective_action,reason,
          manual_folder,manual_uidvalidity,manual_uid,manual_digest,manual_sender,manual_mid,manual_version,
          manual_effect_ref,manual_cohort,original_action_id)
        VALUES(p_mailbox,p_id,'profile_manual_v1',p_effect,'manual_confirmed','Junk',
           (r.proof->>'dest_validity')::bigint,(r.proof->>'dest_uid')::bigint,o.manual_digest,o.manual_sender,
           o.manual_mid,p_version,p_nonce,p_cohort,o.action_id) RETURNING action_id INTO inserted;
    END IF;
    INSERT INTO dokimasia.profile_action_event(action_id,event,details) VALUES
      (inserted,'manual_accepted',jsonb_build_object('actor',p_actor));
    RETURN inserted;
END $$;


--
-- Name: expire_decisions(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.expire_decisions() RETURNS bigint
    LANGUAGE sql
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


--
-- Name: legacy_research_answered(text, bigint); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.legacy_research_answered(box text, case_id bigint) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    RETURN EXISTS (SELECT 1 FROM dokimasia.meta WHERE k='human_feedback:' || box || ':' || case_id)
        OR EXISTS (SELECT 1 FROM dokimasia.meta m JOIN dokimasia.card_action a ON a.nonce=(m.v::jsonb->>'nonce')
            WHERE m.k='tier3_question:' || box || ':' || case_id AND a.used_at IS NOT NULL);
END;
$$;


--
-- Name: lock_decision_mail(text, bigint, bigint); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.lock_decision_mail(box text, validity bigint, incident_uid bigint) RETURNS TABLE(uidvalidity bigint, uid bigint, from_addr text, message_id text, status text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    RETURN QUERY SELECT m.uidvalidity, m.uid, m.from_addr, m.message_id, m.status
        FROM dokimasia.mail m WHERE m.mailbox = box AND m.uidvalidity = validity AND m.uid = incident_uid
        FOR UPDATE OF m;
END;
$$;


--
-- Name: lock_decision_research(text, bigint); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.lock_decision_research(box text, case_id bigint) RETURNS TABLE(id bigint, mailbox text, status text, from_addr text, message_id text, campaign text, tier3_verdict text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    RETURN QUERY SELECT e.id,e.mailbox,e.status,e.from_addr,e.message_id,e.campaign,e.tier3_verdict
        FROM dokimasia.escalations e WHERE e.mailbox=box AND e.id=case_id FOR UPDATE OF e;
END;
$$;


--
-- Name: portal_verify_payment_anchor(bigint, text, text, text); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
        DECLARE
            v_dec dokimasia.decision%ROWTYPE;
            v_mail dokimasia.mail%ROWTYPE;
            v_ev jsonb;
            v_iban text;
            v_total integer;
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

            SELECT count(*)::int,
                   count(*) FILTER (
                       WHERE source = 'received_body'
                         AND upper(regexp_replace(iban, '\s+', '', 'g')) = v_iban
                   )::int
            INTO v_total, v_match
            FROM dokimasia.payment_observations
            WHERE mailbox = p_mailbox
              AND from_addr = v_mail.from_addr
              AND message_id = v_mail.message_id;

            IF v_total <> 1 OR v_match <> 1 THEN
                RETURN false;
            END IF;

            INSERT INTO dokimasia.payment_anchors(
                mailbox, from_addr, iban, verified_by, source_message_id, verified_at
            ) VALUES (
                p_mailbox,
                v_mail.from_addr,
                v_iban,
                'portal:' || left(btrim(p_actor), 64),
                v_mail.message_id,
                extract(epoch FROM clock_timestamp())
            )
            ON CONFLICT (mailbox, from_addr, iban) DO NOTHING;

            RETURN true;
        END;
        $_$;


--
-- Name: profile_clear_block_owner(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.profile_clear_block_owner() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NEW.profile_block_owner IS NOT DISTINCT FROM OLD.profile_block_owner
       AND (NEW.kind,NEW.kind_source,NEW.approved_by,NEW.approved_at) IS DISTINCT FROM
           (OLD.kind,OLD.kind_source,OLD.approved_by,OLD.approved_at) THEN
        NEW.profile_block_owner := NULL;
    END IF;
    RETURN NEW;
END $$;


--
-- Name: profile_manual_gate_lock(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.profile_manual_gate_lock() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NOT pg_try_advisory_xact_lock(hashtextextended('profile-action:'||NEW.mailbox,0)) THEN
        RAISE lock_not_available USING MESSAGE='manual executor active';
    END IF;
    IF NEW.mode<>'off' AND EXISTS (SELECT FROM dokimasia.profile_action_outbox
            WHERE mailbox=NEW.mailbox AND status IN ('applying','copy_verified','uncertain')) THEN
        RAISE check_violation USING MESSAGE='unresolved outbox prevents enabling manual writes';
    END IF;
    RETURN NEW;
END $$;


--
-- Name: reject_legacy_card_claim(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.reject_legacy_card_claim() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NEW.used_at IS NOT NULL AND NEW.action IN
       ('trust','hold','junk','investigate','dismiss','view','flag_spam','flag_real','flag_unneeded','verdict_spam','discuss')
       AND (TG_OP='INSERT' OR OLD.used_at IS NULL) THEN
        RAISE EXCEPTION 'legacy decision contract retired' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: reject_managed_legacy_verdict(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.reject_managed_legacy_verdict() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF (NEW.tier3_verdict IS NOT NULL OR NEW.tier3_action IS NOT NULL)
       AND (NEW.tier3_verdict,NEW.tier3_action) IS DISTINCT FROM (OLD.tier3_verdict,OLD.tier3_action)
       AND dokimasia.research_has_review_question(OLD.mailbox, OLD.id) THEN
        RAISE EXCEPTION 'use the current decision contract' USING ERRCODE='check_violation';
    END IF;
    RETURN NEW;
END;
$$;


--
-- Name: relation_activation_v2(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.relation_activation_v2() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF NEW.collect IS DISTINCT FROM OLD.collect OR NEW.sent_folder IS DISTINCT FROM OLD.sent_folder THEN
        NEW.activated_at := clock_timestamp();
    END IF;
    RETURN NEW;
END $$;


--
-- Name: require_profile_answer_context(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.require_profile_answer_context() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NEW.status='answered' AND OLD.status<>'answered' AND NEW.profile_source_key IS NOT NULL
        AND NOT EXISTS (SELECT FROM dokimasia.profile_answer_context WHERE decision_id=NEW.id) THEN
        RAISE EXCEPTION 'profile answer requires profile_action_v1 context' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END $$;


--
-- Name: require_review_result(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.require_review_result() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    IF NOT EXISTS (
        SELECT FROM dokimasia.decision_review_result r JOIN dokimasia.card_action c ON c.nonce=r.effect_ref
        WHERE (r.decision_id,r.mailbox,r.choice,r.effect_ref)=(OLD.id,OLD.mailbox,NEW.choice,NEW.effect_ref)
          AND r.answer_contract='review_v4' AND c.mailbox=OLD.mailbox AND c.action=NEW.choice
          AND c.used_at IS NOT NULL AND c.applied_at IS NOT NULL AND c.result='review_saved'
          AND (NEW.choice<>'review_spam' OR EXISTS (
             SELECT FROM dokimasia.profile_action_outbox o WHERE o.mailbox=OLD.mailbox AND o.decision_id=OLD.id
               AND o.effective_action='spam_to_junk' AND o.manual_effect_ref=r.effect_ref
               AND o.manual_version=OLD.source_version AND o.status='pending'))
    ) THEN RAISE check_violation USING MESSAGE='required bound v4 decision receipt missing'; END IF;
    RETURN NEW;
END $$;


--
-- Name: research_has_review_question(text, bigint); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.research_has_review_question(box text, case_id bigint) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
    SELECT EXISTS (SELECT FROM dokimasia.escalations e WHERE e.mailbox=box AND e.id=case_id
        AND (e.auto_decision_id IS NOT NULL OR EXISTS (
            SELECT FROM dokimasia.mail m JOIN dokimasia.decision d ON d.kind='mail' AND d.mailbox=m.mailbox
              AND d.source_id=m.uidvalidity::text || ':' || m.uid::text
            WHERE m.mailbox=box AND m.uidvalidity=e.uidvalidity AND m.uid=e.uid
                AND m.message_id=e.message_id AND m.from_addr=e.from_addr)))
$$;


--
-- Name: resolve_verified_iban_receipt(text, bigint, text, text); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
        DECLARE
            v_rec dokimasia.verified_iban_receipt%ROWTYPE;
            v_new_status text;
            v_iban text;
        BEGIN
            IF p_action IS NULL OR p_action NOT IN ('anchor', 'dismiss', 'flag')
               OR p_mailbox IS NULL OR btrim(p_mailbox) = ''
               OR p_actor IS NULL OR btrim(p_actor) = ''
               OR p_receipt_id IS NULL OR p_receipt_id <= 0 THEN
                RETURN 'invalid';
            END IF;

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
            END;

            IF p_action = 'anchor' THEN
                v_iban := upper(regexp_replace(coalesce(v_rec.iban, ''), '\s+', '', 'g'));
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
                    mailbox, from_addr, iban, verified_by, source_message_id, verified_at
                ) VALUES (
                    v_rec.mailbox,
                    v_rec.from_addr,
                    v_iban,
                    'portal_iban_receipt:' || left(btrim(p_actor), 64),
                    v_rec.source_message_id,
                    extract(epoch FROM clock_timestamp())
                )
                ON CONFLICT (mailbox, from_addr, iban) DO NOTHING;
            END IF;

            RETURN v_new_status;
        END;
        $_$;


--
-- Name: schedule_decision_notice(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.schedule_decision_notice() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
    stamp timestamptz;
    ttl_seconds double precision;
    raw_evidence text;
    evidence jsonb;
BEGIN
    IF NOT EXISTS (SELECT 1 FROM dokimasia.decision_notice_hours WHERE enabled) THEN
        RETURN NEW;
    END IF;
    PERFORM pg_advisory_xact_lock_shared(74128931, 7);
    ttl_seconds := extract(epoch FROM NEW.deadline - NEW.published_at);
    stamp := dokimasia.decision_notice_clock();
    NEW.published_at := stamp;
    IF NEW.kind='mail' THEN
        SELECT m.decision_evidence INTO raw_evidence FROM dokimasia.mail m
        WHERE m.mailbox=NEW.mailbox AND m.uidvalidity=split_part(NEW.source_id, ':', 1)::bigint
          AND m.uid=split_part(NEW.source_id, ':', 2)::bigint;
    ELSIF NEW.kind='research' THEN
        SELECT e.decision_evidence INTO raw_evidence FROM dokimasia.escalations e
        WHERE e.mailbox=NEW.mailbox AND e.id=NEW.source_id::bigint;
        IF raw_evidence = '{}' THEN
            SELECT min(m.decision_evidence) INTO raw_evidence
            FROM dokimasia.escalations e JOIN dokimasia.mail m
              ON m.mailbox=e.mailbox AND m.message_id=e.message_id AND m.from_addr=e.from_addr
             AND (e.uidvalidity IS NULL OR m.uidvalidity=e.uidvalidity)
             AND (e.uid IS NULL OR m.uid=e.uid) AND m.status='classified'
            WHERE e.mailbox=NEW.mailbox AND e.id=NEW.source_id::bigint
            HAVING count(*)=1;
        END IF;
    END IF;
    IF pg_input_is_valid(raw_evidence, 'jsonb') THEN
        evidence := raw_evidence::jsonb;
    END IF;
    NEW.notice_urgent := coalesce(
        (evidence->'hard' = 'true'::jsonb AND CASE jsonb_typeof(evidence->'hard_hits')
            WHEN 'array' THEN jsonb_array_length(evidence->'hard_hits') > 0 ELSE false END)
        OR (evidence #> '{payment,changed}' = 'true'::jsonb
            AND evidence #>> '{payment,anchor_status}' = 'verified'
            AND evidence #> '{payment,uncertain}' = 'false'::jsonb), false);
    IF NOT NEW.notice_urgent THEN
        NEW.notice_due_at := dokimasia.decision_notice_quiet_end(stamp);
    END IF;
    NEW.deadline := coalesce(NEW.notice_due_at, stamp) + ttl_seconds * interval '1 second';
    RETURN NEW;
END;
$$;


--
-- Name: transition_decision_rollout(text, text); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.transition_decision_rollout(expected text, next_phase text) RETURNS TABLE(phase text, cutover_at timestamp with time zone, changed_at timestamp with time zone)
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'dokimasia'
    AS $$
DECLARE
    prior dokimasia.decision_rollout%ROWTYPE;
    changed dokimasia.decision_rollout%ROWTYPE;
BEGIN
    IF (expected, next_phase) IS DISTINCT FROM ('legacy','sealed')
       AND (expected, next_phase) IS DISTINCT FROM ('sealed','active')
       AND (expected, next_phase) IS DISTINCT FROM ('active','paused')
       AND (expected, next_phase) IS DISTINCT FROM ('paused','active') THEN
        RAISE EXCEPTION 'invalid decision rollout transition';
    END IF;
    PERFORM pg_advisory_xact_lock(67599214, 4);
    SELECT r.* INTO prior FROM dokimasia.decision_rollout AS r
     WHERE r.singleton AND r.phase = expected;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'decision rollout does not match expected phase';
    END IF;
    IF expected = 'paused' THEN
        -- See commits by intake/flusher transactions that drained under the lock.
        IF current_setting('transaction_isolation') NOT IN ('read committed', 'read uncommitted') THEN
            RAISE EXCEPTION 'decision rollout resume requires read committed isolation';
        END IF;
        IF EXISTS (SELECT 1 FROM dokimasia.decision_notice_batch b WHERE b.state = 'pending') THEN
            RAISE EXCEPTION 'decision rollout resume refused: pending notice batch';
        END IF;
        IF EXISTS (SELECT 1 FROM dokimasia.decision d WHERE d.status = 'open' AND d.published_at >= prior.changed_at) THEN
            RAISE EXCEPTION 'decision rollout resume refused: open decision created during pause';
        END IF;
    END IF;
    UPDATE dokimasia.decision_rollout AS r
       SET phase = next_phase,
           cutover_at = CASE WHEN expected = 'sealed' AND next_phase = 'active' THEN clock_timestamp() ELSE r.cutover_at END,
           changed_at = clock_timestamp()
     WHERE r.singleton AND r.phase = expected
     RETURNING r.* INTO changed;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'decision rollout does not match expected phase';
    END IF;
    IF expected = 'paused' THEN
        INSERT INTO dokimasia.decision_rollout_resume_audit(paused_at, resumed_at, cutover_at, actor, reason)
        VALUES (prior.changed_at, changed.changed_at, changed.cutover_at, current_user,
                'operator resume after pause; no pending notice batch or open decision created during pause');
    END IF;
    RETURN QUERY SELECT changed.phase, changed.cutover_at, changed.changed_at;
END;
$$;


--
-- Name: validate_decision_notice_timezone(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.validate_decision_notice_timezone() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
        BEGIN
            IF NEW.timezone IS NULL OR btrim(NEW.timezone) = ''
               OR NOT EXISTS (SELECT 1 FROM pg_catalog.pg_timezone_names WHERE name = NEW.timezone) THEN
                RAISE EXCEPTION 'invalid IANA timezone for decision_notice_hours: %', NEW.timezone
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END;
        $$;


--
-- Name: withdraw_child_advice(); Type: FUNCTION; Schema: dokimasia; Owner: -
--

CREATE FUNCTION dokimasia.withdraw_child_advice() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
    WITH changed AS (
        UPDATE dokimasia.decision SET status='withdrawn' WHERE advice_for=NEW.id
            AND mailbox=NEW.mailbox AND status='supporting'
        RETURNING mailbox,kind,source_id,source_version,id
    )
    INSERT INTO dokimasia.decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
    SELECT 'system:decision-lifecycle',mailbox,kind,source_id,source_version,id,'withdraw','parent_' || NEW.status
    FROM changed;
    RETURN NULL;
END;
$$;


SET default_tablespace = '';

SET default_table_access_method = heap;

--
-- Name: a2a_quota; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.a2a_quota (
    mailbox text NOT NULL,
    agent_name text NOT NULL,
    day date NOT NULL,
    calls integer DEFAULT 0 NOT NULL
);


--
-- Name: alerts; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.alerts (
    id bigint NOT NULL,
    created_at double precision NOT NULL,
    kind text NOT NULL,
    text text NOT NULL,
    mailbox text DEFAULT ''::text NOT NULL,
    printed_at double precision,
    decision_candidate boolean DEFAULT false NOT NULL
);


--
-- Name: alerts_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.alerts_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: alerts_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.alerts_id_seq OWNED BY dokimasia.alerts.id;


--
-- Name: bills; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.bills (
    id bigint NOT NULL,
    message_id text,
    payee text,
    amount_cents bigint,
    currency text,
    due_date text,
    invoice_no text,
    iban text,
    created_at double precision NOT NULL
);


--
-- Name: bills_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.bills_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: bills_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.bills_id_seq OWNED BY dokimasia.bills.id;


--
-- Name: campaign_locks; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.campaign_locks (
    sender_domain text NOT NULL,
    shape text NOT NULL
);


--
-- Name: campaign_observations; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.campaign_observations (
    mailbox text NOT NULL,
    message_token text NOT NULL,
    ref text NOT NULL,
    observed_at double precision NOT NULL
);


--
-- Name: card_action; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.card_action (
    nonce text NOT NULL,
    action text NOT NULL,
    mailbox text NOT NULL,
    addr text NOT NULL,
    mid text,
    minted_at timestamp with time zone NOT NULL,
    used_at timestamp with time zone,
    result text,
    remote text,
    applied_at timestamp with time zone,
    attempts integer DEFAULT 0 NOT NULL,
    source_folder text,
    uid bigint,
    uidvalidity bigint,
    skip_reason text
);


--
-- Name: contact; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.contact (
    mailbox text NOT NULL,
    addr text NOT NULL,
    dom text,
    kind text NOT NULL,
    kind_source text NOT NULL,
    approved_by text,
    approved_at timestamp with time zone,
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    in_n integer DEFAULT 0,
    out_n integer DEFAULT 0,
    in_junk integer DEFAULT 0,
    in_trash integer DEFAULT 0,
    in_30d integer DEFAULT 0,
    out_30d integer DEFAULT 0,
    median_gap_h numeric,
    replied boolean DEFAULT false,
    reply_rate numeric,
    reply_latency_h numeric,
    initiations integer DEFAULT 0,
    kept_n integer DEFAULT 0,
    trashed_n integer DEFAULT 0,
    tone jsonb,
    tone_out jsonb,
    folders text[],
    notes text,
    profile_block_owner bigint
);


--
-- Name: contact_identity_graph; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.contact_identity_graph (
    mailbox text NOT NULL,
    addr text NOT NULL,
    display_name_norm text DEFAULT ''::text NOT NULL,
    registrable_domain text DEFAULT ''::text NOT NULL,
    in_n integer DEFAULT 0 NOT NULL,
    out_n integer DEFAULT 0 NOT NULL,
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    maturity_tier text DEFAULT 'cold'::text NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT contact_identity_graph_addr_check CHECK (((addr = lower(btrim(addr))) AND (addr <> ''::text))),
    CONSTRAINT contact_identity_graph_in_n_check CHECK ((in_n >= 0)),
    CONSTRAINT contact_identity_graph_maturity_tier_check CHECK ((maturity_tier = ANY (ARRAY['cold'::text, 'inbound_only'::text, 'fresh_two_way'::text, 'mature_two_way'::text, 'dormant'::text]))),
    CONSTRAINT contact_identity_graph_out_n_check CHECK ((out_n >= 0))
);


--
-- Name: correspondents; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.correspondents (
    addr text NOT NULL,
    sent_to bigint NOT NULL,
    heard_from bigint NOT NULL,
    checked_at double precision NOT NULL
);


--
-- Name: cursor; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.cursor (
    mailbox text NOT NULL,
    folder text NOT NULL,
    uidvalidity bigint,
    last_uid bigint,
    updated_at timestamp with time zone DEFAULT now()
);


--
-- Name: decision; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision (
    id bigint NOT NULL,
    mailbox text NOT NULL,
    kind text NOT NULL,
    source_id text NOT NULL,
    source_version integer NOT NULL,
    source_digest text NOT NULL,
    alert_id bigint,
    source_folder text DEFAULT ''::text NOT NULL,
    published_at timestamp with time zone NOT NULL,
    deadline timestamp with time zone NOT NULL,
    status text DEFAULT 'open'::text NOT NULL,
    answered_at timestamp with time zone,
    choice text,
    effect_ref text,
    notice_sender text,
    advice_for bigint,
    notice_due_at timestamp with time zone,
    notice_urgent boolean DEFAULT false NOT NULL,
    profile_source_key bigint,
    CONSTRAINT decision_check CHECK ((deadline > published_at)),
    CONSTRAINT decision_kind_check CHECK ((kind = ANY (ARRAY['mail'::text, 'research'::text]))),
    CONSTRAINT decision_mailbox_check CHECK ((mailbox ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text)),
    CONSTRAINT decision_profile_source_check CHECK ((((profile_source_key IS NULL) AND ((kind = 'mail'::text) = (alert_id IS NOT NULL))) OR ((profile_source_key IS NOT NULL) AND (kind = 'mail'::text) AND (source_folder = 'INBOX'::text)))),
    CONSTRAINT decision_source_version_check CHECK ((source_version > 0)),
    CONSTRAINT decision_status_check CHECK ((((status = ANY (ARRAY['open'::text, 'expired'::text])) AND (advice_for IS NULL) AND (answered_at IS NULL) AND (choice IS NULL) AND (effect_ref IS NULL)) OR ((status = ANY (ARRAY['supporting'::text, 'withdrawn'::text])) AND (kind = 'research'::text) AND (advice_for IS NOT NULL) AND (answered_at IS NULL) AND (choice IS NULL) AND (effect_ref IS NULL)) OR ((status = 'answered'::text) AND (answered_at IS NOT NULL) AND (choice IS NOT NULL) AND (effect_ref IS NOT NULL))))
);


--
-- Name: decision_audit; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_audit (
    id bigint NOT NULL,
    occurred_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    actor text NOT NULL,
    mailbox text NOT NULL,
    kind text NOT NULL,
    source_id text NOT NULL,
    source_version integer NOT NULL,
    decision_id bigint,
    choice text NOT NULL,
    result text NOT NULL,
    CONSTRAINT decision_audit_kind_check CHECK ((kind = ANY (ARRAY['mail'::text, 'research'::text])))
);


--
-- Name: decision_audit_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.decision_audit ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.decision_audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: decision_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.decision ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.decision_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: mail; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.mail (
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    message_id text,
    first_seen double precision NOT NULL,
    from_addr text,
    from_domain text,
    subject text,
    verdict text,
    confidence double precision,
    category text,
    reasons text,
    model text,
    tokens_in bigint,
    tokens_out bigint,
    latency_ms bigint,
    status text NOT NULL,
    error text,
    decision_evidence text DEFAULT '{}'::text NOT NULL
);


--
-- Name: decision_mail_explanation; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.decision_mail_explanation WITH (security_barrier='true') AS
 SELECT d.id,
    d.mailbox,
    m.verdict AS model_verdict,
    m.category,
        CASE
            WHEN (split_part(m.reasons, '
'::text, 1) ~ '^SPF/DKIM/DMARC pass en Rspamd-score -?[0-9]+(\.[0-9]+)?; geen phishing-symbool\.$'::text) THEN split_part(m.reasons, '
'::text, 1)
            ELSE NULL::text
        END AS model_reasons,
    NULLIF(jsonb_strip_nulls(jsonb_build_object('raises', (e.data -> 'raises'::text), 'hits', (e.data -> 'hits'::text), 'floor', (e.data -> 'floor'::text), 'hard', (e.data -> 'hard'::text), 'signal_codes', (e.data -> 'signal_codes'::text), 'display_risk', (e.data -> 'display_risk'::text), 'model_contact', jsonb_build_object('asks_for', (e.data #> '{model_contact,asks_for}'::text[])), 'campaign_metadata', jsonb_build_object('shape', (e.data #> '{campaign_metadata,shape}'::text[])), 'virustotal', (e.data -> 'virustotal'::text), 'public_intel', (e.data -> 'public_intel'::text), 'tactic_matches', (e.data -> 'tactic_matches'::text), 'infra_drift', (e.data -> 'infra_drift'::text), 'style_drift', (e.data -> 'style_drift'::text), 'thread_pivot', (e.data -> 'thread_pivot'::text), 'hidden_content', (e.data -> 'hidden_content'::text), 'abused_saas_hosts', (e.data -> 'abused_saas_hosts'::text), 'maturity_tier', (e.data -> 'maturity_tier'::text), 'qr_hosts', (e.data -> 'qr_hosts'::text), 'qr_hosts_first_party', (e.data -> 'qr_hosts_first_party'::text), 'attachment_link_hosts', (e.data -> 'attachment_link_hosts'::text), 'attachment_active_content', (e.data -> 'attachment_active_content'::text), 'community_tactic_hits', (e.data -> 'community_tactic_hits'::text), 'investigator_gate', (e.data -> 'investigator_gate'::text), 'bill_warning_code', (e.data -> 'bill_warning_code'::text), 'rdap', (e.data -> 'rdap'::text))), '{"model_contact": {}, "campaign_metadata": {}}'::jsonb) AS evidence
   FROM ((dokimasia.decision d
     JOIN dokimasia.mail m ON (((d.mailbox = m.mailbox) AND (m.uidvalidity =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 1))::bigint
            ELSE NULL::bigint
        END) AND (m.uid =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 2))::bigint
            ELSE NULL::bigint
        END))))
     CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) e);


--
-- Name: decision_notice_batch; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_notice_batch (
    id uuid NOT NULL,
    recipient text NOT NULL,
    kind text NOT NULL,
    body text NOT NULL,
    room text,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    retry_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    event_id text,
    confirmed_at timestamp with time zone,
    quiet_until timestamp with time zone,
    urgent boolean DEFAULT false NOT NULL,
    source_alert bigint,
    CONSTRAINT decision_notice_batch_kind_check CHECK ((((source_alert IS NULL) AND (((kind = ANY (ARRAY['mail'::text, 'research'::text])) AND (quiet_until IS NULL)) OR ((kind = 'night'::text) AND (quiet_until IS NOT NULL) AND (NOT urgent)))) OR ((kind = 'service'::text) AND (source_alert IS NOT NULL) AND (quiet_until IS NULL) AND urgent))),
    CONSTRAINT decision_notice_batch_recipient_check CHECK ((recipient ~ '^[a-z0-9][a-z0-9_-]{0,63}$'::text)),
    CONSTRAINT decision_notice_batch_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'sent'::text, 'uncertain'::text, 'cancelled'::text])))
);


--
-- Name: decision_notice_hours; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_notice_hours (
    singleton boolean DEFAULT true NOT NULL,
    enabled boolean DEFAULT false NOT NULL,
    starts time without time zone DEFAULT '00:00:00'::time without time zone NOT NULL,
    ends time without time zone DEFAULT '08:00:00'::time without time zone NOT NULL,
    timezone text DEFAULT 'UTC'::text NOT NULL,
    CONSTRAINT decision_notice_hours_check CHECK ((starts <> ends)),
    CONSTRAINT decision_notice_hours_ends_check CHECK ((ends < '24:00:00'::time without time zone)),
    CONSTRAINT decision_notice_hours_singleton_check CHECK (singleton),
    CONSTRAINT decision_notice_hours_starts_check CHECK ((starts < '24:00:00'::time without time zone))
);


--
-- Name: decision_notice_member; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_notice_member (
    decision_id bigint NOT NULL,
    recipient text NOT NULL,
    batch_id uuid NOT NULL,
    CONSTRAINT decision_notice_member_recipient_check CHECK ((recipient ~ '^[a-z0-9][a-z0-9_-]{0,63}$'::text))
);


--
-- Name: decision_open_queue; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.decision_open_queue WITH (security_invoker='true') AS
 SELECT id,
    mailbox,
    kind,
    published_at,
    deadline
   FROM dokimasia.decision
  WHERE ((status = 'open'::text) AND (advice_for IS NULL) AND (deadline > CURRENT_TIMESTAMP));


--
-- Name: escalations; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.escalations (
    id bigint NOT NULL,
    created_at double precision NOT NULL,
    mailbox text NOT NULL,
    uidvalidity bigint,
    uid bigint,
    message_id text,
    from_addr text,
    from_domain text,
    subject text,
    category text,
    model_verdict text,
    confidence double precision,
    model_reasons text,
    campaign text,
    campaign_label text,
    trigger_reasons text,
    status text DEFAULT 'queued'::text NOT NULL,
    dossier text,
    tier3_verdict text,
    tier3_action text,
    investigated_at double precision,
    decision_evidence text DEFAULT '{}'::text NOT NULL,
    auto_decision_id bigint
);


--
-- Name: decision_review_source; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.decision_review_source WITH (security_barrier='true') AS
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
  WHERE ((m.uid IS NOT NULL) OR (d.kind = 'research'::text));


--
-- Name: research_ready; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.research_ready (
    mailbox text NOT NULL,
    escalation_id bigint NOT NULL,
    version integer NOT NULL,
    finished_at timestamp with time zone NOT NULL,
    report jsonb NOT NULL,
    CONSTRAINT research_ready_report_check CHECK ((jsonb_typeof(report) = 'object'::text)),
    CONSTRAINT research_ready_version_check CHECK ((version > 0))
);


--
-- Name: decision_review_advice; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.decision_review_advice WITH (security_barrier='true') AS
 SELECT s.id,
    s.mailbox,
    e.id AS case_id,
    r.version,
    child.id AS child_id,
    r.report,
        CASE
            WHEN (child.status = 'withdrawn'::text) THEN 'withdrawn'::text
            WHEN (r.report IS NOT NULL) THEN 'published'::text
            WHEN (e.status <> ALL (ARRAY['queued'::text, 'investigating'::text, 'investigated'::text])) THEN 'failed'::text
            WHEN (CURRENT_TIMESTAMP >= (to_timestamp(e.created_at) + '01:00:00'::interval)) THEN 'stalled'::text
            ELSE 'queued'::text
        END AS state
   FROM (((dokimasia.decision_review_source s
     JOIN dokimasia.escalations e ON (((e.mailbox = s.mailbox) AND (e.uidvalidity = s.uidvalidity) AND (e.uid = s.uid) AND (e.message_id = s.message_id) AND (e.from_addr = s.from_addr))))
     LEFT JOIN LATERAL ( SELECT d.id,
            d.source_version,
            d.status
           FROM dokimasia.decision d
          WHERE ((d.kind = 'research'::text) AND (d.advice_for = s.id) AND (d.mailbox = s.mailbox) AND (d.source_id = (e.id)::text))
          ORDER BY d.source_version DESC
         LIMIT 1) child ON (true))
     LEFT JOIN dokimasia.research_ready r ON (((r.mailbox = e.mailbox) AND (r.escalation_id = e.id) AND (r.version = child.source_version))))
  WHERE ((e.auto_decision_id = s.id) OR (child.id IS NOT NULL));


--
-- Name: decision_review_result; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_review_result (
    decision_id bigint NOT NULL,
    mailbox text NOT NULL,
    decided_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    answer_contract text NOT NULL,
    choice text NOT NULL,
    effect_ref text NOT NULL,
    outcome text NOT NULL,
    reason text NOT NULL,
    label text NOT NULL,
    effect_text text NOT NULL,
    sender text,
    profile_v integer,
    pattern_key text,
    comparison jsonb,
    CONSTRAINT decision_review_result_check CHECK ((((outcome = 'learned'::text) AND (sender IS NOT NULL) AND (profile_v > 0) AND (profile_v IS NOT NULL) AND (pattern_key IS NOT NULL) AND (comparison IS NOT NULL) AND (jsonb_typeof(comparison) = 'object'::text)) OR ((outcome <> 'learned'::text) AND (sender IS NULL) AND (profile_v IS NULL) AND (pattern_key IS NULL) AND (comparison IS NULL)))),
    CONSTRAINT decision_review_result_contract_check CHECK (((((((((((((((((((((((answer_contract = 'review_v2'::text) AND (choice = 'review_spam'::text) AND (outcome = 'learned'::text)) OR ((answer_contract = 'review_v2'::text) AND (choice = 'review_spam'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v2'::text) AND (choice = 'review_valid_no_learn'::text) AND (outcome = 'no_learning'::text))) OR ((answer_contract = 'review_v2'::text) AND (choice = 'review_valid_learn'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_spam'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_spam'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_valid'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_valid'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'no_learning'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v3'::text) AND (choice = 'review_self'::text) AND (outcome = 'no_learning'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_spam'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_spam'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_valid'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_valid'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'no_learning'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'not_eligible'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_valid_anchor'::text) AND (outcome = 'learned'::text))) OR ((answer_contract = 'review_v4'::text) AND (choice = 'review_self'::text) AND (outcome = 'no_learning'::text))) AND ((answer_contract = 'review_v2'::text) OR (outcome <> 'learned'::text) OR (NOT ((comparison -> 'veto'::text) IS DISTINCT FROM 'false'::jsonb))))),
    CONSTRAINT decision_review_result_outcome_check CHECK ((outcome = ANY (ARRAY['learned'::text, 'no_learning'::text, 'not_eligible'::text])))
);


--
-- Name: decision_rollout; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_rollout (
    singleton boolean DEFAULT true NOT NULL,
    phase text NOT NULL,
    cutover_at timestamp with time zone,
    changed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT decision_rollout_check CHECK (((phase = ANY (ARRAY['active'::text, 'paused'::text])) = (cutover_at IS NOT NULL))),
    CONSTRAINT decision_rollout_phase_check CHECK ((phase = ANY (ARRAY['legacy'::text, 'sealed'::text, 'active'::text, 'paused'::text]))),
    CONSTRAINT decision_rollout_singleton_check CHECK (singleton)
);


--
-- Name: decision_rollout_resume_audit; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.decision_rollout_resume_audit (
    id bigint NOT NULL,
    paused_at timestamp with time zone NOT NULL,
    resumed_at timestamp with time zone NOT NULL,
    cutover_at timestamp with time zone NOT NULL,
    actor name NOT NULL,
    reason text NOT NULL
);


--
-- Name: decision_rollout_resume_audit_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.decision_rollout_resume_audit ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.decision_rollout_resume_audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: dom; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.dom (
    dom text NOT NULL,
    first_seen timestamp with time zone,
    last_seen timestamp with time zone,
    n integer DEFAULT 0,
    auth_fail integer DEFAULT 0
);


--
-- Name: escalations_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.escalations_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: escalations_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.escalations_id_seq OWNED BY dokimasia.escalations.id;


--
-- Name: flag_dashboard; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.flag_dashboard WITH (security_barrier='true') AS
 SELECT m.mailbox,
    m.subject,
    m.from_addr,
    m.first_seen,
    m.uidvalidity,
    m.uid,
    d.id AS decision_id,
    (r.report ->> 'summary'::text) AS summary,
    (r.report ->> 'verdict'::text) AS verdict,
    (r.report ->> 'outcome'::text) AS outcome,
    (r.report ->> 'rule'::text) AS rule,
    (r.report -> 'raises'::text) AS raises,
    (r.report #> '{first,reasons}'::text[]) AS initial_reasons,
    d.choice
   FROM ((dokimasia.mail m
     CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN ((m.decision_evidence)::jsonb -> 'investigation'::text)
                    ELSE NULL::jsonb
                END AS report) r)
     LEFT JOIN dokimasia.decision d ON (((d.mailbox = m.mailbox) AND (d.kind = 'mail'::text) AND (d.source_id = (((m.uidvalidity)::text || ':'::text) || (m.uid)::text)) AND (d.source_version = 1))))
  WHERE (r.report IS NOT NULL);


--
-- Name: flag_deepening; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.flag_deepening (
    mailbox text NOT NULL,
    day date NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL
);


--
-- Name: investigator_job; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.investigator_job (
    job_id bigint NOT NULL,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    message_id text DEFAULT ''::text NOT NULL,
    gate_reasons text[] DEFAULT '{}'::text[] NOT NULL,
    phase1_level integer NOT NULL,
    phase1_verdict text NOT NULL,
    phase1_confidence numeric(5,4) DEFAULT 0 NOT NULL,
    hold_alert boolean DEFAULT false NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    lease_until timestamp with time zone,
    error_detail text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    CONSTRAINT investigator_job_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'running'::text, 'completed'::text, 'failed'::text, 'expired'::text])))
);


--
-- Name: investigator_job_job_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.investigator_job_job_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: investigator_job_job_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.investigator_job_job_id_seq OWNED BY dokimasia.investigator_job.job_id;


--
-- Name: investigator_outbox; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.investigator_outbox (
    outbox_id bigint NOT NULL,
    job_id bigint,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    message_id text DEFAULT ''::text NOT NULL,
    outcome text NOT NULL,
    target_level integer NOT NULL,
    target_action text NOT NULL,
    target_colour text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    reasons text[] DEFAULT '{}'::text[] NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    detail text,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    finished_at timestamp with time zone,
    CONSTRAINT investigator_outbox_outcome_check CHECK ((outcome = ANY (ARRAY['upgrade'::text, 'soft_clear'::text, 'iban_verified_clear'::text, 'keep_human'::text, 'fallback_alert'::text]))),
    CONSTRAINT investigator_outbox_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'applied'::text, 'skipped'::text, 'uncertain'::text])))
);


--
-- Name: investigator_outbox_outbox_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.investigator_outbox_outbox_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: investigator_outbox_outbox_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.investigator_outbox_outbox_id_seq OWNED BY dokimasia.investigator_outbox.outbox_id;


--
-- Name: investigator_trace; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.investigator_trace (
    trace_id bigint NOT NULL,
    job_id bigint NOT NULL,
    mailbox text NOT NULL,
    verdict text NOT NULL,
    confidence numeric(5,4) DEFAULT 0 NOT NULL,
    pivot_detected boolean DEFAULT false NOT NULL,
    solicitation_verified boolean DEFAULT false NOT NULL,
    contract_outcome text NOT NULL,
    contract_reason text DEFAULT ''::text NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    reasoning text[] DEFAULT '{}'::text[] NOT NULL,
    evidence_refs text[] DEFAULT '{}'::text[] NOT NULL,
    tool_calls jsonb DEFAULT '[]'::jsonb NOT NULL,
    model text DEFAULT ''::text NOT NULL,
    tokens_in integer DEFAULT 0 NOT NULL,
    tokens_out integer DEFAULT 0 NOT NULL,
    latency_ms integer DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT investigator_trace_contract_outcome_check CHECK ((contract_outcome = ANY (ARRAY['upgrade'::text, 'soft_clear'::text, 'iban_verified_clear'::text, 'keep_human'::text, 'no_change'::text, 'error'::text]))),
    CONSTRAINT investigator_trace_verdict_check CHECK ((verdict = ANY (ARRAY['safe'::text, 'review'::text, 'suspicious'::text, 'phishing'::text, 'error'::text])))
);


--
-- Name: investigator_trace_trace_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.investigator_trace_trace_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: investigator_trace_trace_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.investigator_trace_trace_id_seq OWNED BY dokimasia.investigator_trace.trace_id;


--
-- Name: ledger_bills; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.ledger_bills (
    mailbox text NOT NULL,
    from_addr text NOT NULL,
    message_id text,
    payee text,
    amount_cents integer,
    currency text,
    due_date text,
    invoice_no text,
    iban text,
    created_at double precision NOT NULL
);


--
-- Name: ledger_correspondents; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.ledger_correspondents (
    mailbox text NOT NULL,
    addr text NOT NULL,
    sent_to integer NOT NULL,
    heard_from integer NOT NULL,
    checked_at double precision NOT NULL
);


--
-- Name: ledger_novelty_ok; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.ledger_novelty_ok (
    mailbox text NOT NULL,
    addr text NOT NULL,
    decided_at double precision NOT NULL,
    until_at double precision NOT NULL
);


--
-- Name: ledger_own_domain_floor; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.ledger_own_domain_floor (
    mailbox text NOT NULL,
    thread_key text NOT NULL,
    raised_at double precision NOT NULL
);


--
-- Name: ledger_reputation; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.ledger_reputation (
    mailbox text NOT NULL,
    key_type text NOT NULL,
    key text NOT NULL,
    verdict text,
    stage text,
    action text,
    dossier text,
    updated_at double precision NOT NULL
);


--
-- Name: mailbox; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.mailbox (
    addr text NOT NULL,
    owner text,
    enabled boolean DEFAULT true
);


--
-- Name: mailbox_profile; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.mailbox_profile (
    mailbox text NOT NULL,
    window_days integer DEFAULT 90 NOT NULL,
    total_mails integer DEFAULT 0 NOT NULL,
    cold_rate numeric(5,4),
    primary_langs jsonb DEFAULT '{}'::jsonb NOT NULL,
    top_link_domains text[] DEFAULT '{}'::text[] NOT NULL,
    computed_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT mailbox_profile_total_mails_check CHECK ((total_mails >= 0)),
    CONSTRAINT mailbox_profile_window_days_check CHECK ((window_days > 0))
);


--
-- Name: meta; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.meta (
    k text NOT NULL,
    v text NOT NULL
);


--
-- Name: msg; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.msg (
    mid text NOT NULL,
    sent_at timestamp with time zone,
    from_addr text,
    from_dom text,
    to_hash text,
    subj_key text,
    thread text,
    has_attach boolean,
    is_list boolean,
    size integer,
    intent text,
    intent_source text,
    intent_conf double precision,
    intent_why text,
    intent_tokens_in integer,
    intent_tokens_out integer,
    shape text,
    direction character(1),
    in_reply_to text,
    first_seen timestamp with time zone DEFAULT now()
);


--
-- Name: msg_copy; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.msg_copy (
    mailbox text NOT NULL,
    folder text NOT NULL,
    uid bigint NOT NULL,
    uidvalidity bigint NOT NULL,
    mid text,
    folder_class text NOT NULL,
    direction character(1) DEFAULT 'i'::bpchar NOT NULL
);


--
-- Name: msg_recip; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.msg_recip (
    mid text NOT NULL,
    addr text NOT NULL,
    kind text NOT NULL,
    CONSTRAINT msg_recip_kind_check CHECK ((kind = ANY (ARRAY['to'::text, 'cc'::text, 'bcc'::text])))
);


--
-- Name: own_domain_floor; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.own_domain_floor (
    thread_key text NOT NULL,
    raised_at double precision NOT NULL
);


--
-- Name: passive_domain_cache; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.passive_domain_cache (
    domain text NOT NULL,
    has_mx boolean,
    mx_hosts text[] DEFAULT '{}'::text[] NOT NULL,
    has_spf boolean,
    spf_policy text DEFAULT 'none'::text NOT NULL,
    has_dmarc boolean,
    dmarc_policy text DEFAULT 'missing'::text NOT NULL,
    ct_first_seen timestamp with time zone,
    ct_age_days integer,
    ct_status text DEFAULT 'unavailable'::text NOT NULL,
    checked_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: passive_domain_quota; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.passive_domain_quota (
    mailbox text NOT NULL,
    day date NOT NULL,
    calls integer DEFAULT 0 NOT NULL
);


--
-- Name: payment_anchors; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.payment_anchors (
    mailbox text NOT NULL,
    from_addr text NOT NULL,
    iban text NOT NULL,
    verified_by text NOT NULL,
    source_message_id text NOT NULL,
    verified_at double precision NOT NULL
);


--
-- Name: payment_observations; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.payment_observations (
    mailbox text NOT NULL,
    from_addr text NOT NULL,
    message_id text NOT NULL,
    iban text NOT NULL,
    body text NOT NULL,
    source text NOT NULL,
    anchor_status text NOT NULL,
    observed_at double precision NOT NULL
);


--
-- Name: portal_a2a_usage; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_a2a_usage WITH (security_barrier='true') AS
 SELECT mailbox,
    agent_name,
    (COALESCE(sum(calls) FILTER (WHERE (day = CURRENT_DATE)), (0)::bigint))::integer AS calls_today,
    (COALESCE(sum(calls) FILTER (WHERE (day >= (CURRENT_DATE - 6))), (0)::bigint))::integer AS calls_7d
   FROM dokimasia.a2a_quota
  WHERE (day >= (CURRENT_DATE - 6))
  GROUP BY mailbox, agent_name;


--
-- Name: web_verify_quota; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.web_verify_quota (
    mailbox text NOT NULL,
    day date NOT NULL,
    calls integer DEFAULT 0 NOT NULL
);


--
-- Name: portal_agent_telemetry; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_agent_telemetry WITH (security_barrier='true') AS
 WITH mboxes AS (
         SELECT passive_domain_quota.mailbox
           FROM dokimasia.passive_domain_quota
          WHERE (passive_domain_quota.day >= (CURRENT_DATE - 6))
        UNION
         SELECT web_verify_quota.mailbox
           FROM dokimasia.web_verify_quota
          WHERE (web_verify_quota.day >= (CURRENT_DATE - 6))
        UNION
         SELECT a2a_quota.mailbox
           FROM dokimasia.a2a_quota
          WHERE (a2a_quota.day >= (CURRENT_DATE - 6))
        )
 SELECT mailbox,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.passive_domain_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day = CURRENT_DATE))), (0)::bigint))::integer AS passive_today,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.passive_domain_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day >= (CURRENT_DATE - 6)))), (0)::bigint))::integer AS passive_7d,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.web_verify_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day = CURRENT_DATE))), (0)::bigint))::integer AS web_today,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.web_verify_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day >= (CURRENT_DATE - 6)))), (0)::bigint))::integer AS web_7d,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.a2a_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day = CURRENT_DATE))), (0)::bigint))::integer AS a2a_today,
    (COALESCE(( SELECT sum(q.calls) AS sum
           FROM dokimasia.a2a_quota q
          WHERE ((q.mailbox = mb.mailbox) AND (q.day >= (CURRENT_DATE - 6)))), (0)::bigint))::integer AS a2a_7d
   FROM mboxes mb;


--
-- Name: profile_behavior_event; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_behavior_event (
    event_id bigint NOT NULL,
    mailbox text NOT NULL,
    event_key text NOT NULL,
    poll_id bigint NOT NULL,
    observation_id bigint,
    snapshot_id bigint,
    evidence_id bigint,
    starts_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    available_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    kind text NOT NULL,
    reason text NOT NULL,
    inbox_audit text,
    weight smallint NOT NULL,
    version text DEFAULT 'behavior_v1'::text NOT NULL,
    source_alias jsonb,
    target_alias jsonb,
    refers_to bigint,
    CONSTRAINT profile_behavior_event_check CHECK ((ends_at >= starts_at)),
    CONSTRAINT profile_behavior_event_check1 CHECK (((weight = 0) OR ((observation_id IS NOT NULL) AND (snapshot_id IS NOT NULL)))),
    CONSTRAINT profile_behavior_event_check2 CHECK (((kind = ANY (ARRAY['withdraw'::text, 'stop_shape'::text])) = (refers_to IS NOT NULL))),
    CONSTRAINT profile_behavior_event_inbox_audit_check CHECK ((inbox_audit = ANY (ARRAY['missed_flag'::text, 'already_flagged_or_reviewed'::text, 'flag_not_executed'::text, 'not_assessed'::text, 'flag_or_order_unknown'::text]))),
    CONSTRAINT profile_behavior_event_kind_check CHECK ((kind = ANY (ARRAY['review_spam'::text, 'review_valid'::text, 'sent_reply'::text, 'junk_first_seen'::text, 'junk_transition'::text, 'archive_kept'::text, 'unknown'::text, 'withdraw'::text, 'stop_shape'::text]))),
    CONSTRAINT profile_behavior_event_version_check CHECK ((version = 'behavior_v1'::text)),
    CONSTRAINT profile_behavior_event_weight_check CHECK ((weight = ANY (ARRAY['-5'::integer, '-3'::integer, '-1'::integer, 0, 1, 3])))
);


--
-- Name: profile_behavior_pilot; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_behavior_pilot (
    mailbox text NOT NULL,
    cutoff timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    active boolean DEFAULT true NOT NULL,
    folders jsonb DEFAULT '{}'::jsonb NOT NULL,
    archive_qualified boolean DEFAULT false NOT NULL,
    CONSTRAINT profile_behavior_pilot_folders_check CHECK ((jsonb_typeof(folders) = 'object'::text))
);


--
-- Name: portal_behavior_readiness; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_behavior_readiness WITH (security_barrier='true') AS
 SELECT p.mailbox,
    p.active,
    p.archive_qualified,
    (COALESCE(count(e.event_id) FILTER (WHERE ((e.kind = ANY (ARRAY['junk_transition'::text, 'archive_kept'::text])) AND (e.observation_id IS NOT NULL) AND (e.snapshot_id IS NOT NULL))), (0)::bigint))::integer AS bound_transitions,
    (COALESCE(count(e.event_id) FILTER (WHERE ((e.kind = 'junk_transition'::text) AND (e.observation_id IS NOT NULL) AND (e.snapshot_id IS NOT NULL))), (0)::bigint))::integer AS junk_transitions,
    (COALESCE(count(e.event_id) FILTER (WHERE ((e.kind = 'archive_kept'::text) AND (e.observation_id IS NOT NULL) AND (e.snapshot_id IS NOT NULL))), (0)::bigint))::integer AS archive_kept,
    max(e.available_at) FILTER (WHERE (e.kind = ANY (ARRAY['junk_transition'::text, 'archive_kept'::text]))) AS latest_event_at
   FROM (dokimasia.profile_behavior_pilot p
     LEFT JOIN dokimasia.profile_behavior_event e ON ((e.mailbox = p.mailbox)))
  GROUP BY p.mailbox, p.active, p.archive_qualified;


--
-- Name: profile_delivery_alias; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_delivery_alias (
    mailbox text NOT NULL,
    folder text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    observation_id bigint NOT NULL,
    CONSTRAINT profile_delivery_alias_uid_check CHECK ((uid > 0)),
    CONSTRAINT profile_delivery_alias_uidvalidity_check CHECK ((uidvalidity > 0))
);


--
-- Name: portal_decision_mailclient_state; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_decision_mailclient_state WITH (security_barrier='true') AS
 SELECT DISTINCT ON (d.id) d.id AS decision_id,
    d.mailbox,
    e.kind AS mailclient_kind,
    e.available_at AS observed_at
   FROM ((dokimasia.decision d
     JOIN dokimasia.profile_delivery_alias a ON (((a.mailbox = d.mailbox) AND (a.folder = 'INBOX'::text) AND (d.kind = 'mail'::text) AND (d.source_id = (((a.uidvalidity)::text || ':'::text) || (a.uid)::text)))))
     JOIN dokimasia.profile_behavior_event e ON (((e.mailbox = a.mailbox) AND (e.observation_id = a.observation_id) AND (e.kind = ANY (ARRAY['junk_transition'::text, 'archive_kept'::text])))))
  WHERE (d.status = 'open'::text)
  ORDER BY d.id, e.available_at DESC, e.event_id DESC;


--
-- Name: web_verify_cache; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.web_verify_cache (
    cache_key text NOT NULL,
    domain text DEFAULT ''::text NOT NULL,
    iban text DEFAULT ''::text NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    verified_url text DEFAULT ''::text NOT NULL,
    payload jsonb DEFAULT '{}'::jsonb NOT NULL,
    checked_at timestamp with time zone DEFAULT now() NOT NULL
);


--
-- Name: portal_intel_cache_stats; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_intel_cache_stats WITH (security_barrier='true') AS
 SELECT p.passive_cached,
    p.passive_missing_dmarc,
    p.passive_missing_spf,
    p.passive_ct_young,
    w.web_cached,
    w.web_iban_verified
   FROM (( SELECT (count(*))::integer AS passive_cached,
            (count(*) FILTER (WHERE ((passive_domain_cache.has_dmarc IS FALSE) OR (passive_domain_cache.dmarc_policy = 'missing'::text))))::integer AS passive_missing_dmarc,
            (count(*) FILTER (WHERE ((passive_domain_cache.has_spf IS FALSE) OR (passive_domain_cache.spf_policy = 'none'::text))))::integer AS passive_missing_spf,
            (count(*) FILTER (WHERE ((passive_domain_cache.ct_age_days IS NOT NULL) AND (passive_domain_cache.ct_age_days < 90))))::integer AS passive_ct_young
           FROM dokimasia.passive_domain_cache) p
     CROSS JOIN ( SELECT (count(*))::integer AS web_cached,
            (count(*) FILTER (WHERE ((web_verify_cache.verified IS TRUE) AND (web_verify_cache.iban <> ''::text))))::integer AS web_iban_verified
           FROM dokimasia.web_verify_cache) w);


--
-- Name: portal_investigator_outbox_stats; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_investigator_outbox_stats WITH (security_barrier='true') AS
 SELECT mailbox,
    (count(*) FILTER (WHERE ((status = 'applied'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS applied_30d,
    (count(*) FILTER (WHERE ((status = 'skipped'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS skipped_30d,
    (count(*) FILTER (WHERE (status = 'queued'::text)))::integer AS queued_now,
    (count(*) FILTER (WHERE ((status = 'uncertain'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS uncertain_30d,
    (count(*) FILTER (WHERE ((outcome = 'fallback_alert'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS fallback_alerts_30d,
    (count(*) FILTER (WHERE ((outcome = 'upgrade'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS upgrades_30d,
    (count(*) FILTER (WHERE ((outcome = ANY (ARRAY['soft_clear'::text, 'iban_verified_clear'::text])) AND (created_at >= (now() - '30 days'::interval)))))::integer AS clears_30d
   FROM dokimasia.investigator_outbox
  GROUP BY mailbox;


--
-- Name: portal_investigator_runs; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_investigator_runs WITH (security_barrier='true') AS
 SELECT j.job_id,
    j.mailbox,
    j.uidvalidity,
    j.uid,
    j.message_id,
    j.gate_reasons,
    j.phase1_level,
    j.phase1_verdict,
    j.phase1_confidence,
    j.hold_alert,
    j.status AS job_status,
    j.created_at AS job_created_at,
    j.finished_at AS job_finished_at,
    t.trace_id,
    t.verdict,
    t.confidence,
    t.pivot_detected,
    t.solicitation_verified,
    t.contract_outcome,
    t.contract_reason,
    t.summary,
    t.reasoning,
    t.evidence_refs,
        CASE
            WHEN (jsonb_typeof(t.tool_calls) = 'array'::text) THEN jsonb_array_length(t.tool_calls)
            ELSE 0
        END AS tool_call_count,
    t.model,
    t.latency_ms,
    m.from_addr,
    m.from_domain,
    m.subject
   FROM ((dokimasia.investigator_job j
     LEFT JOIN LATERAL ( SELECT tr.trace_id,
            tr.job_id,
            tr.mailbox,
            tr.verdict,
            tr.confidence,
            tr.pivot_detected,
            tr.solicitation_verified,
            tr.contract_outcome,
            tr.contract_reason,
            tr.summary,
            tr.reasoning,
            tr.evidence_refs,
            tr.tool_calls,
            tr.model,
            tr.tokens_in,
            tr.tokens_out,
            tr.latency_ms,
            tr.created_at
           FROM dokimasia.investigator_trace tr
          WHERE (tr.job_id = j.job_id)
          ORDER BY tr.trace_id DESC
         LIMIT 1) t ON (true))
     LEFT JOIN dokimasia.mail m ON (((m.mailbox = j.mailbox) AND (m.uidvalidity = j.uidvalidity) AND (m.uid = j.uid))));


--
-- Name: portal_mail_stream; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_mail_stream WITH (security_barrier='true') AS
 SELECT m.mailbox,
    m.uidvalidity,
    m.uid,
    m.first_seen,
    m.from_addr,
    m.from_domain,
    m.subject,
    m.verdict,
    m.confidence,
    m.category,
    m.model,
    m.latency_ms,
    d.id AS decision_id,
    d.status AS decision_status,
    d.choice AS decision_choice,
    NULLIF(jsonb_strip_nulls(jsonb_build_object('floor', (e.data -> 'floor'::text), 'hard', (e.data -> 'hard'::text), 'hard_hits', (e.data -> 'hard_hits'::text), 'hits', (e.data -> 'hits'::text), 'raises', (e.data -> 'raises'::text), 'signal_codes', (e.data -> 'signal_codes'::text), 'display_risk', (e.data -> 'display_risk'::text), 'profile_relation', (e.data -> 'profile_relation'::text), 'virustotal', (e.data -> 'virustotal'::text), 'public_intel', (e.data -> 'public_intel'::text), 'tactic_matches', (e.data -> 'tactic_matches'::text), 'infra_drift', (e.data -> 'infra_drift'::text), 'style_drift', (e.data -> 'style_drift'::text), 'thread_pivot', (e.data -> 'thread_pivot'::text), 'hidden_content', (e.data -> 'hidden_content'::text), 'abused_saas_hosts', (e.data -> 'abused_saas_hosts'::text), 'maturity_tier', (e.data -> 'maturity_tier'::text), 'qr_hosts', (e.data -> 'qr_hosts'::text), 'qr_hosts_first_party', (e.data -> 'qr_hosts_first_party'::text), 'attachment_link_hosts', (e.data -> 'attachment_link_hosts'::text), 'attachment_active_content', (e.data -> 'attachment_active_content'::text), 'community_tactic_hits', (e.data -> 'community_tactic_hits'::text), 'investigator_gate', (e.data -> 'investigator_gate'::text), 'bill_warning_code', (e.data -> 'bill_warning_code'::text), 'rdap', (e.data -> 'rdap'::text))), '{}'::jsonb) AS measured
   FROM ((dokimasia.mail m
     LEFT JOIN LATERAL ( SELECT "dec".id,
            "dec".status,
            "dec".choice
           FROM dokimasia.decision "dec"
          WHERE (("dec".mailbox = m.mailbox) AND ("dec".kind = 'mail'::text) AND ("dec".source_id = (((m.uidvalidity)::text || ':'::text) || (m.uid)::text)))
          ORDER BY "dec".id DESC
         LIMIT 1) d ON (true))
     CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) e)
  WHERE (m.status = 'classified'::text);


--
-- Name: portal_payment_anchor_candidate; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_payment_anchor_candidate WITH (security_barrier='true') AS
 SELECT d.id AS decision_id,
    d.mailbox,
    m.from_addr,
    m.message_id,
    obs.iban
   FROM (((dokimasia.decision d
     JOIN dokimasia.mail m ON (((m.mailbox = d.mailbox) AND (m.status = 'classified'::text) AND (d.kind = 'mail'::text) AND (d.status = 'open'::text) AND (d.advice_for IS NULL) AND (m.uidvalidity =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 1))::bigint
            ELSE NULL::bigint
        END) AND (m.uid =
        CASE
            WHEN ((d.kind = 'mail'::text) AND (d.source_id ~ '^[0-9]+:[0-9]+$'::text)) THEN (split_part(d.source_id, ':'::text, 2))::bigint
            ELSE NULL::bigint
        END))))
     CROSS JOIN LATERAL ( SELECT
                CASE
                    WHEN pg_input_is_valid(m.decision_evidence, 'jsonb'::text) THEN (m.decision_evidence)::jsonb
                    ELSE NULL::jsonb
                END AS data) ev)
     JOIN LATERAL ( SELECT min(upper(regexp_replace(po.iban, '\s+'::text, ''::text, 'g'::text))) AS iban,
            (count(*))::integer AS total_cnt,
            (count(*) FILTER (WHERE (po.source = 'received_body'::text)))::integer AS body_cnt
           FROM dokimasia.payment_observations po
          WHERE ((po.mailbox = m.mailbox) AND (po.from_addr = m.from_addr) AND (po.message_id = m.message_id))) obs ON (((obs.total_cnt = 1) AND (obs.body_cnt = 1))))
  WHERE ((m.from_addr IS NOT NULL) AND (m.from_addr <> ''::text) AND (m.message_id IS NOT NULL) AND (m.message_id <> ''::text) AND (obs.iban ~ '^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$'::text) AND (ev.data IS NOT NULL) AND (COALESCE(((ev.data ->> 'hard'::text))::boolean, false) = false) AND (COALESCE(((ev.data #>> '{payment,changed}'::text[]))::boolean, false) = false) AND (COALESCE(((ev.data #>> '{payment,uncertain}'::text[]))::boolean, false) = false) AND ((ev.data #>> '{display_risk,auth,dmarc}'::text[]) = 'pass'::text) AND (NOT (EXISTS ( SELECT 1
           FROM dokimasia.payment_anchors pa
          WHERE ((pa.mailbox = m.mailbox) AND (pa.from_addr = m.from_addr) AND (upper(regexp_replace(pa.iban, '\s+'::text, ''::text, 'g'::text)) = obs.iban))))));


--
-- Name: portal_payment_anchors; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_payment_anchors WITH (security_barrier='true') AS
 SELECT mailbox,
    from_addr,
    iban,
    verified_by,
    verified_at
   FROM dokimasia.payment_anchors;


--
-- Name: sent_watch_alerts; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.sent_watch_alerts (
    alert_id bigint NOT NULL,
    mailbox text NOT NULL,
    alert_kind text NOT NULL,
    dedupe_key text NOT NULL,
    thread_root_mid text DEFAULT ''::text NOT NULL,
    mail_uidvalidity bigint DEFAULT 0 NOT NULL,
    mail_uid bigint DEFAULT 0 NOT NULL,
    summary text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sent_watch_alerts_alert_kind_check CHECK ((alert_kind = ANY (ARRAY['replied_to_phishing'::text, 'outbound_ato_burst'::text]))),
    CONSTRAINT sent_watch_alerts_dedupe_key_check CHECK ((btrim(dedupe_key) <> ''::text)),
    CONSTRAINT sent_watch_alerts_mailbox_check CHECK (((mailbox = lower(btrim(mailbox))) AND (mailbox <> ''::text)))
);


--
-- Name: portal_sent_watch_alerts; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_sent_watch_alerts WITH (security_barrier='true') AS
 SELECT alert_id,
    mailbox,
    alert_kind,
    thread_root_mid,
    mail_uidvalidity,
    mail_uid,
    summary,
    created_at
   FROM dokimasia.sent_watch_alerts;


--
-- Name: sent_watch_events; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.sent_watch_events (
    event_id bigint NOT NULL,
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    message_id text DEFAULT ''::text NOT NULL,
    thread_root_mid text DEFAULT ''::text NOT NULL,
    in_reply_to text DEFAULT ''::text NOT NULL,
    references_mids text[] DEFAULT '{}'::text[] NOT NULL,
    recipient_count integer DEFAULT 0 NOT NULL,
    recipient_domains text[] DEFAULT '{}'::text[] NOT NULL,
    sent_at timestamp with time zone DEFAULT now() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sent_watch_events_mailbox_check CHECK (((mailbox = lower(btrim(mailbox))) AND (mailbox <> ''::text))),
    CONSTRAINT sent_watch_events_recipient_count_check CHECK ((recipient_count >= 0))
);


--
-- Name: sent_watch_state; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.sent_watch_state (
    mailbox text NOT NULL,
    sent_folder text DEFAULT ''::text NOT NULL,
    uidvalidity bigint DEFAULT 0 NOT NULL,
    last_uid bigint DEFAULT 0 NOT NULL,
    hourly_msg_avg_7d double precision DEFAULT 0 NOT NULL,
    hourly_recip_avg_7d double precision DEFAULT 0 NOT NULL,
    last_polled_at timestamp with time zone,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sent_watch_state_mailbox_check CHECK (((mailbox = lower(btrim(mailbox))) AND (mailbox <> ''::text)))
);


--
-- Name: portal_sent_watch_status; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_sent_watch_status WITH (security_barrier='true') AS
 SELECT s.mailbox,
    s.sent_folder,
    s.hourly_msg_avg_7d,
    s.hourly_recip_avg_7d,
    s.last_polled_at,
    (COALESCE(ev.events_7d, (0)::bigint))::integer AS events_7d,
    (COALESCE(ev.events_30d, (0)::bigint))::integer AS events_30d,
    (COALESCE(al.alerts_30d, (0)::bigint))::integer AS alerts_30d,
    (COALESCE(al.phish_reply_alerts_30d, (0)::bigint))::integer AS phish_reply_alerts_30d,
    (COALESCE(al.ato_burst_alerts_30d, (0)::bigint))::integer AS ato_burst_alerts_30d
   FROM ((dokimasia.sent_watch_state s
     LEFT JOIN LATERAL ( SELECT count(*) FILTER (WHERE (e.sent_at >= (now() - '7 days'::interval))) AS events_7d,
            count(*) AS events_30d
           FROM dokimasia.sent_watch_events e
          WHERE ((e.mailbox = s.mailbox) AND (e.sent_at >= (now() - '30 days'::interval)))) ev ON (true))
     LEFT JOIN LATERAL ( SELECT count(*) AS alerts_30d,
            count(*) FILTER (WHERE (a.alert_kind = 'replied_to_phishing'::text)) AS phish_reply_alerts_30d,
            count(*) FILTER (WHERE (a.alert_kind = 'outbound_ato_burst'::text)) AS ato_burst_alerts_30d
           FROM dokimasia.sent_watch_alerts a
          WHERE ((a.mailbox = s.mailbox) AND (a.created_at >= (now() - '30 days'::interval)))) al ON (true));


--
-- Name: tactic_memory; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.tactic_memory (
    id bigint NOT NULL,
    mailbox text NOT NULL,
    label text NOT NULL,
    source_kind text NOT NULL,
    source_ref text NOT NULL,
    tactic_summary text NOT NULL,
    tags text[] DEFAULT '{}'::text[] NOT NULL,
    recipe_version text DEFAULT 'bge-m3:tactic-v1'::text NOT NULL,
    input_digest text NOT NULL,
    vec public.vector(1024) NOT NULL,
    active boolean DEFAULT true NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT tactic_memory_input_digest_check CHECK ((input_digest ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT tactic_memory_label_check CHECK ((label = ANY (ARRAY['scam'::text, 'false_positive'::text]))),
    CONSTRAINT tactic_memory_source_kind_check CHECK ((source_kind = ANY (ARRAY['review_feedback'::text, 'dossier'::text, 'imap_seed'::text, 'behavior_promoted'::text]))),
    CONSTRAINT tactic_memory_tactic_summary_check CHECK (((length(tactic_summary) >= 10) AND (length(tactic_summary) <= 500)))
);


--
-- Name: portal_tactic_memory; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_tactic_memory WITH (security_barrier='true') AS
 SELECT id,
    mailbox,
    label,
    source_kind,
    tactic_summary,
    tags,
    updated_at
   FROM dokimasia.tactic_memory;


--
-- Name: verified_iban_receipt; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.verified_iban_receipt (
    receipt_id bigint NOT NULL,
    mailbox text NOT NULL,
    from_addr text NOT NULL,
    iban text NOT NULL,
    verified_domain text NOT NULL,
    verified_url text NOT NULL,
    source_message_id text NOT NULL,
    job_id bigint,
    status text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    resolved_at timestamp with time zone,
    CONSTRAINT verified_iban_receipt_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'anchored'::text, 'dismissed'::text, 'flagged'::text])))
);


--
-- Name: portal_verified_iban_receipts; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.portal_verified_iban_receipts WITH (security_barrier='true') AS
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
    resolved_at
   FROM dokimasia.verified_iban_receipt;


--
-- Name: profile_action_event; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_event (
    event_id bigint NOT NULL,
    action_id bigint NOT NULL,
    event text NOT NULL,
    details jsonb NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_action_event_details_check CHECK ((jsonb_typeof(details) = 'object'::text))
);


--
-- Name: profile_action_event_event_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_action_event ALTER COLUMN event_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_action_event_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_action_grant; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_grant (
    grant_id bigint NOT NULL,
    mailbox text NOT NULL,
    effect text NOT NULL,
    sender_digest text NOT NULL,
    comparison_version text NOT NULL,
    comparison_digest text NOT NULL,
    evidence_id bigint NOT NULL,
    daemon_manifest text NOT NULL,
    begins_at timestamp with time zone NOT NULL,
    ends_at timestamp with time zone NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    actor text NOT NULL,
    authorization_ref text NOT NULL,
    CONSTRAINT profile_action_grant_actor_check CHECK ((actor <> ''::text)),
    CONSTRAINT profile_action_grant_authorization_ref_check CHECK ((authorization_ref <> ''::text)),
    CONSTRAINT profile_action_grant_check CHECK (((ends_at > begins_at) AND (ends_at <= (begins_at + '14 days'::interval)))),
    CONSTRAINT profile_action_grant_comparison_digest_check CHECK ((comparison_digest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT profile_action_grant_comparison_version_check CHECK ((comparison_version = 'profile_match_v1'::text)),
    CONSTRAINT profile_action_grant_daemon_manifest_check CHECK ((daemon_manifest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT profile_action_grant_effect_check CHECK ((effect = ANY (ARRAY['flag'::text, 'move'::text]))),
    CONSTRAINT profile_action_grant_sender_digest_check CHECK ((sender_digest ~ '^[a-f0-9]{64}$'::text))
);


--
-- Name: profile_action_grant_grant_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_action_grant ALTER COLUMN grant_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_action_grant_grant_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_action_grant_stop; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_grant_stop (
    grant_id bigint NOT NULL,
    actor text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_action_grant_stop_actor_check CHECK ((actor <> ''::text)),
    CONSTRAINT profile_action_grant_stop_reason_check CHECK ((reason <> ''::text))
);


--
-- Name: profile_action_outbox; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_outbox (
    action_id bigint NOT NULL,
    mailbox text NOT NULL,
    decision_id bigint NOT NULL,
    source_key bigint,
    version text DEFAULT 'profile_action_v1'::text NOT NULL,
    ordinary_action text,
    effective_action text NOT NULL,
    policy_id bigint,
    evidence_id bigint,
    grant_id bigint,
    colour text,
    status text DEFAULT 'pending'::text NOT NULL,
    stage text,
    reason text NOT NULL,
    proof jsonb,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    manual_folder text,
    manual_uidvalidity bigint,
    manual_uid bigint,
    manual_digest text,
    manual_sender text,
    manual_mid text,
    manual_version integer,
    manual_effect_ref text,
    original_action_id bigint,
    manual_cohort bigint,
    CONSTRAINT profile_action_outbox_check CHECK (((evidence_id IS NULL) = (grant_id IS NULL))),
    CONSTRAINT profile_action_outbox_check1 CHECK (((effective_action <> 'move'::text) OR (grant_id IS NOT NULL))),
    CONSTRAINT profile_action_outbox_colour_check CHECK ((colour = ANY (ARRAY['red'::text, 'orange'::text, 'yellow'::text, 'green'::text, 'blue'::text, 'purple'::text, 'gray'::text]))),
    CONSTRAINT profile_action_outbox_proof_check CHECK ((jsonb_typeof(proof) = 'object'::text)),
    CONSTRAINT profile_action_outbox_stage_check CHECK ((stage = ANY (ARRAY['flag'::text, 'copy'::text, 'cleanup'::text, 'expunge'::text]))),
    CONSTRAINT profile_action_outbox_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'applying'::text, 'copy_verified'::text, 'succeeded'::text, 'no_effect'::text, 'failed'::text, 'uncertain'::text]))),
    CONSTRAINT profile_action_variant_check CHECK (((((version = 'profile_action_v1'::text) AND (effective_action = ANY (ARRAY['flag'::text, 'move'::text])) AND (source_key IS NOT NULL) AND (policy_id IS NOT NULL) AND (ordinary_action IS NOT NULL) AND (colour IS NOT NULL) AND (num_nonnulls(manual_folder, manual_uidvalidity, manual_uid, manual_digest, manual_sender, manual_mid, manual_version, manual_effect_ref, original_action_id, manual_cohort) = 0)) OR ((version = 'profile_manual_v1'::text) AND (source_key IS NULL) AND (policy_id IS NULL) AND (ordinary_action IS NULL) AND (colour IS NULL) AND (evidence_id IS NULL) AND (grant_id IS NULL) AND ((manual_uidvalidity >= 1) AND (manual_uidvalidity <= '4294967295'::bigint)) AND ((manual_uid >= 1) AND (manual_uid <= '4294967295'::bigint)) AND (manual_digest ~ '^[0-9a-f]{64}$'::text) AND (manual_version > 0) AND (manual_cohort > 0) AND (manual_sender ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text) AND (manual_mid <> ''::text) AND (manual_effect_ref IS NOT NULL) AND (((effective_action = 'spam_to_junk'::text) AND (manual_folder = ANY (ARRAY['INBOX'::text, 'AI Reviewed'::text, 'AI Quarantine'::text])) AND (original_action_id IS NULL)) OR ((effective_action = 'restore_inbox'::text) AND (manual_folder = 'Junk'::text) AND (original_action_id IS NOT NULL))))) IS TRUE))
);


--
-- Name: profile_action_outbox_action_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_action_outbox ALTER COLUMN action_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_action_outbox_action_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_action_policy; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_policy (
    policy_id bigint NOT NULL,
    mailbox text NOT NULL,
    mode text NOT NULL,
    actor text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_action_policy_actor_check CHECK ((actor <> ''::text)),
    CONSTRAINT profile_action_policy_mode_check CHECK ((mode = ANY (ARRAY['card_only'::text, 'flag_only'::text]))),
    CONSTRAINT profile_action_policy_reason_check CHECK ((reason <> ''::text))
);


--
-- Name: profile_action_policy_policy_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_action_policy ALTER COLUMN policy_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_action_policy_policy_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_action_receipt; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_action_receipt (
    action_id bigint NOT NULL,
    status text NOT NULL,
    reason text NOT NULL,
    proof jsonb NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_action_receipt_proof_check CHECK ((jsonb_typeof(proof) = 'object'::text)),
    CONSTRAINT profile_action_receipt_status_check CHECK ((status = ANY (ARRAY['succeeded'::text, 'no_effect'::text, 'failed'::text, 'uncertain'::text])))
);


--
-- Name: profile_answer_context; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_answer_context (
    decision_id bigint NOT NULL,
    context jsonb NOT NULL,
    CONSTRAINT profile_answer_context_context_check CHECK (((context ->> 'version'::text) = 'profile_action_v1'::text))
);


--
-- Name: profile_scope; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_scope (
    mailbox text NOT NULL,
    cutoff timestamp with time zone NOT NULL,
    active boolean DEFAULT true NOT NULL,
    delivery_namespace text,
    submission_namespace text,
    CONSTRAINT profile_scope_mailbox_email_check CHECK ((mailbox ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text))
);


--
-- Name: profile_answer_policy; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_answer_policy AS
 SELECT s.mailbox,
    p.mode,
    p.policy_id
   FROM (dokimasia.profile_scope s
     LEFT JOIN LATERAL ( SELECT p_1.mode,
            p_1.policy_id
           FROM dokimasia.profile_action_policy p_1
          WHERE ((p_1.mailbox = s.mailbox) AND s.active)
          ORDER BY p_1.policy_id DESC
         LIMIT 1) p ON (true));


--
-- Name: profile_backfill_state; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_backfill_state (
    mailbox text NOT NULL,
    folder text NOT NULL,
    backfill_version text DEFAULT 'p1_v1'::text NOT NULL,
    uidvalidity bigint DEFAULT 0 NOT NULL,
    last_uid bigint DEFAULT 0 NOT NULL,
    target_days integer DEFAULT 180 NOT NULL,
    processed_n integer DEFAULT 0 NOT NULL,
    skipped_n integer DEFAULT 0 NOT NULL,
    status text DEFAULT 'pending'::text NOT NULL,
    last_error text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT profile_backfill_state_status_check CHECK ((status = ANY (ARRAY['pending'::text, 'running'::text, 'complete'::text, 'failed'::text])))
);


--
-- Name: profile_behavior_event_event_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_behavior_event ALTER COLUMN event_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_behavior_event_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_behavior_poll; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_behavior_poll (
    poll_id bigint NOT NULL,
    mailbox text NOT NULL,
    started_at timestamp with time zone NOT NULL,
    ended_at timestamp with time zone NOT NULL,
    epoch_at timestamp with time zone NOT NULL,
    status text NOT NULL,
    maps jsonb NOT NULL,
    CONSTRAINT profile_behavior_poll_check CHECK ((ended_at >= started_at)),
    CONSTRAINT profile_behavior_poll_status_check CHECK ((status = ANY (ARRAY['anchor'::text, 'complete'::text, 'gap'::text])))
);


--
-- Name: profile_behavior_poll_poll_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_behavior_poll ALTER COLUMN poll_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_behavior_poll_poll_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_behavior_shadow; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_behavior_shadow (
    mailbox text NOT NULL,
    observation_id bigint NOT NULL,
    snapshot_id bigint NOT NULL,
    version text DEFAULT 'behavior_v1'::text NOT NULL,
    poll_id bigint NOT NULL,
    as_of timestamp with time zone NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    result text NOT NULL,
    veto text,
    projection text,
    evidence_ids bigint[] NOT NULL,
    detail jsonb NOT NULL,
    hypothetical_destination text,
    CONSTRAINT profile_behavior_shadow_check CHECK (((result = 'would_flag_spam'::text) = (projection IS NOT NULL))),
    CONSTRAINT profile_behavior_shadow_check1 CHECK ((NOT (hypothetical_destination IS DISTINCT FROM
CASE
    WHEN (result = 'would_flag_spam'::text) THEN 'AI Reviewed'::text
    ELSE NULL::text
END))),
    CONSTRAINT profile_behavior_shadow_projection_check CHECK ((projection = ANY (ARRAY['sender'::text, 'campaign'::text]))),
    CONSTRAINT profile_behavior_shadow_result_check CHECK ((result = ANY (ARRAY['would_flag_spam'::text, 'no_match'::text, 'veto'::text]))),
    CONSTRAINT profile_behavior_shadow_version_check CHECK ((version = 'behavior_v1'::text))
);


--
-- Name: profile_decision_source; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_decision_source (
    source_key bigint NOT NULL,
    mailbox text NOT NULL,
    observation_id bigint,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    folder text DEFAULT 'INBOX'::text NOT NULL,
    version text DEFAULT 'profile_decision_source_v1'::text NOT NULL,
    snapshot_digest text NOT NULL,
    reason text NOT NULL,
    dossier jsonb NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_decision_source_check CHECK (((reason = ANY (ARRAY['source_unbound'::text, 'sender_unbound'::text, 'source_conflict'::text])) OR (observation_id IS NOT NULL))),
    CONSTRAINT profile_decision_source_dossier_check CHECK ((jsonb_typeof(dossier) = 'object'::text)),
    CONSTRAINT profile_decision_source_folder_check CHECK ((folder = 'INBOX'::text)),
    CONSTRAINT profile_decision_source_reason_check CHECK ((reason = ANY (ARRAY['ordinary'::text, 'shape_only'::text, 'profile_delta'::text, 'source_unbound'::text, 'sender_unbound'::text, 'source_conflict'::text]))),
    CONSTRAINT profile_decision_source_snapshot_digest_check CHECK ((snapshot_digest ~ '^[a-f0-9]{64}$'::text)),
    CONSTRAINT profile_decision_source_uid_check CHECK ((uid > 0)),
    CONSTRAINT profile_decision_source_uidvalidity_check CHECK ((uidvalidity > 0)),
    CONSTRAINT profile_decision_source_version_check CHECK ((version = 'profile_decision_source_v1'::text))
);


--
-- Name: profile_observation; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_observation (
    snapshot_id bigint NOT NULL,
    mailbox text NOT NULL,
    observation_id bigint NOT NULL,
    version text DEFAULT 'profile_observation_v1'::text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    quality text NOT NULL,
    reason text NOT NULL,
    sender_digest text,
    mid_digest text,
    recipient_digest text,
    subject_class text,
    comparison_version text,
    comparison_digest text,
    comparison jsonb,
    ordinary_action text,
    isolated boolean DEFAULT false NOT NULL,
    veto text,
    CONSTRAINT profile_observation_check CHECK (((quality = 'vergelijkbaar'::text) = (reason = 'complete'::text))),
    CONSTRAINT profile_observation_check1 CHECK (((quality <> 'vergelijkbaar'::text) OR ((sender_digest IS NOT NULL) AND (recipient_digest IS NOT NULL) AND (subject_class IS NOT NULL) AND (comparison_version IS NOT NULL) AND (comparison_digest IS NOT NULL) AND (comparison IS NOT NULL)))),
    CONSTRAINT profile_observation_comparison_version_check CHECK ((comparison_version = 'profile_match_v1'::text)),
    CONSTRAINT profile_observation_quality_check CHECK ((quality = ANY (ARRAY['vergelijkbaar'::text, 'partieel'::text, 'onbekend'::text]))),
    CONSTRAINT profile_observation_version_check CHECK ((version = 'profile_observation_v1'::text))
);


--
-- Name: profile_reconciliation; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_reconciliation (
    audit_id bigint NOT NULL,
    mailbox text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    observation_id bigint,
    reason text NOT NULL,
    source_ref text NOT NULL
);


--
-- Name: profile_decision_portal; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_decision_portal AS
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
    ((a.observation_id IS NOT NULL) AND (NOT (EXISTS ( SELECT
           FROM dokimasia.profile_reconciliation c
          WHERE ((c.mailbox = s.mailbox) AND (c.observation_id = s.observation_id) AND (c.reason = ANY (ARRAY['source_identity_conflict'::text, 'action_source_replay_conflict'::text]))))))) AS alias_current,
    obs.sender_digest,
    obs.mid_digest,
    obs.quality,
    obs.veto
   FROM (((((((dokimasia.decision d
     JOIN dokimasia.profile_decision_source s ON (((s.mailbox = d.mailbox) AND (s.source_key = d.profile_source_key))))
     JOIN dokimasia.profile_scope scope ON ((scope.mailbox = s.mailbox)))
     LEFT JOIN dokimasia.profile_delivery_alias a ON (((a.mailbox = s.mailbox) AND (a.folder = s.folder) AND (a.uidvalidity = s.uidvalidity) AND (a.uid = s.uid) AND (a.observation_id = s.observation_id))))
     LEFT JOIN LATERAL ( SELECT p_1.mode,
            p_1.policy_id
           FROM dokimasia.profile_action_policy p_1
          WHERE ((p_1.mailbox = s.mailbox) AND scope.active)
          ORDER BY p_1.policy_id DESC
         LIMIT 1) p ON (true))
     LEFT JOIN LATERAL ( SELECT o_1.sender_digest,
            o_1.mid_digest,
            o_1.quality,
            o_1.veto
           FROM dokimasia.profile_observation o_1
          WHERE ((o_1.mailbox = s.mailbox) AND (o_1.observation_id = s.observation_id))
          ORDER BY o_1.snapshot_id DESC
         LIMIT 1) obs ON (true))
     LEFT JOIN dokimasia.profile_action_outbox o ON (((o.decision_id = d.id) AND (o.version = 'profile_action_v1'::text))))
     LEFT JOIN dokimasia.profile_action_receipt r ON ((r.action_id = o.action_id)));


--
-- Name: profile_decision_source_source_key_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_decision_source ALTER COLUMN source_key ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_decision_source_source_key_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_delivery; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_delivery (
    observation_id bigint NOT NULL,
    mailbox text NOT NULL,
    first_seen timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    source_namespace text,
    delivery_id text,
    delivered_at timestamp with time zone,
    disposition text,
    edge_auth text[],
    CONSTRAINT profile_delivery_check CHECK ((((source_namespace IS NULL) AND (delivery_id IS NULL) AND (delivered_at IS NULL) AND (disposition IS NULL) AND (edge_auth IS NULL)) OR ((source_namespace IS NOT NULL) AND (delivery_id IS NOT NULL) AND (delivered_at IS NOT NULL) AND (disposition IS NOT NULL)))),
    CONSTRAINT profile_delivery_disposition_check CHECK ((disposition = ANY (ARRAY['stored'::text, 'accepted_no_copy'::text]))),
    CONSTRAINT profile_delivery_edge_auth_check CHECK (((edge_auth IS NULL) OR (cardinality(edge_auth) = 3)))
);


--
-- Name: profile_delivery_observation_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_delivery ALTER COLUMN observation_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_delivery_observation_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_evidence; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_evidence (
    evidence_id bigint NOT NULL,
    mailbox text NOT NULL,
    version text DEFAULT 'profile_evidence_v1'::text NOT NULL,
    source_contract text NOT NULL,
    source_ref text NOT NULL,
    source_at timestamp with time zone NOT NULL,
    available_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    actor_digest text NOT NULL,
    decision_id bigint,
    observation_id bigint,
    snapshot_id bigint,
    verdict text NOT NULL,
    support text NOT NULL,
    reason text NOT NULL,
    CONSTRAINT profile_evidence_check CHECK (((snapshot_id IS NULL) = (observation_id IS NULL))),
    CONSTRAINT profile_evidence_check1 CHECK (((support <> ALL (ARRAY['explicit'::text, 'sent_reply'::text])) OR (snapshot_id IS NOT NULL))),
    CONSTRAINT profile_evidence_support_check CHECK ((support = ANY (ARRAY['explicit'::text, 'sent_reply'::text, 'verdict_only'::text, 'no_learning'::text]))),
    CONSTRAINT profile_evidence_verdict_check CHECK ((verdict = ANY (ARRAY['spam'::text, 'valid'::text, 'none'::text]))),
    CONSTRAINT profile_evidence_version_check CHECK ((version = 'profile_evidence_v1'::text))
);


--
-- Name: profile_evidence_evidence_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_evidence ALTER COLUMN evidence_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_evidence_evidence_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_evidence_stop; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_evidence_stop (
    stop_id bigint NOT NULL,
    mailbox text NOT NULL,
    evidence_id bigint,
    sender_digest text,
    comparison_version text,
    comparison_digest text,
    effective_at timestamp with time zone NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    actor_digest text NOT NULL,
    reason text NOT NULL,
    CONSTRAINT profile_evidence_stop_check CHECK ((((evidence_id IS NOT NULL) AND (sender_digest IS NULL) AND (comparison_version IS NULL) AND (comparison_digest IS NULL)) OR ((evidence_id IS NULL) AND (sender_digest IS NOT NULL) AND (comparison_version IS NOT NULL) AND (comparison_digest IS NOT NULL)))),
    CONSTRAINT profile_evidence_stop_comparison_version_check CHECK ((comparison_version = 'profile_match_v1'::text))
);


--
-- Name: profile_evidence_stop_stop_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_evidence_stop ALTER COLUMN stop_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_evidence_stop_stop_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_manual_block_group; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_manual_block_group (
    anchor bigint NOT NULL,
    mailbox text NOT NULL,
    sender text NOT NULL,
    old_kind text NOT NULL,
    old_source text NOT NULL,
    old_approver text,
    old_approved_at timestamp with time zone
);


--
-- Name: profile_manual_block_reason; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_manual_block_reason (
    action_id bigint NOT NULL,
    anchor bigint NOT NULL,
    mailbox text NOT NULL,
    sender text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL
);


--
-- Name: profile_manual_bound; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_manual_bound AS
 SELECT d.id,
    d.mailbox,
    b.folder,
    b.uidvalidity,
    b.uid,
    s.snapshot_digest,
    s.observation_id,
    e.from_addr AS sender,
    e.message_id AS mid,
    (c.kind_source = 'human'::text) AS labelled,
    jsonb_build_array(c.kind, c.kind_source, c.approved_by, c.approved_at, c.profile_block_owner) AS label_revision
   FROM (((((((dokimasia.decision d
     JOIN dokimasia.decision_review_source e USING (id, mailbox))
     JOIN dokimasia.profile_decision_source s ON (((s.mailbox = e.mailbox) AND (s.uidvalidity = e.uidvalidity) AND (s.uid = e.uid))))
     JOIN dokimasia.profile_delivery_alias a ON (((a.mailbox = s.mailbox) AND (a.folder = s.folder) AND (a.uidvalidity = s.uidvalidity) AND (a.uid = s.uid) AND (a.observation_id = s.observation_id))))
     LEFT JOIN dokimasia.profile_action_outbox auto ON (((auto.mailbox = s.mailbox) AND (auto.source_key = s.source_key) AND (auto.version = 'profile_action_v1'::text) AND (auto.effective_action = 'move'::text) AND (auto.status = 'succeeded'::text))))
     LEFT JOIN dokimasia.profile_action_receipt ar ON (((ar.action_id = auto.action_id) AND (ar.reason = 'moved_verified'::text))))
     JOIN dokimasia.profile_delivery_alias b ON ((((b.mailbox = a.mailbox) AND (b.observation_id = a.observation_id)) AND (((auto.action_id IS NULL) AND ((b.folder = a.folder) AND (b.uidvalidity = a.uidvalidity) AND (b.uid = a.uid))) OR ((ar.action_id IS NOT NULL) AND ((ar.proof -> 'copy_verified'::text) = 'true'::jsonb) AND ((ar.proof -> 'source_absent'::text) = 'true'::jsonb) AND (b.folder = ANY (ARRAY['AI Reviewed'::text, 'AI Quarantine'::text])) AND (((b.uidvalidity)::text = (ar.proof ->> 'dest_validity'::text)) AND ((b.uid)::text = (ar.proof ->> 'dest_uid'::text))))))))
     LEFT JOIN dokimasia.contact c ON (((c.mailbox = d.mailbox) AND (c.addr = e.from_addr))))
  WHERE ((NOT e.binding_incomplete) AND (d.advice_for IS NULL) AND (e.canonical IS NULL) AND (s.reason = ANY (ARRAY['ordinary'::text, 'shape_only'::text, 'profile_delta'::text])) AND ((s.dossier -> 'sender_unique'::text) = 'true'::jsonb) AND (e.message_id ~ '^<[^[:space:]<>]+@[^[:space:]<>]+>$'::text) AND (e.from_addr ~ '^[^[:space:]<>@]+@[^[:space:]<>@]+$'::text) AND (NOT (EXISTS ( SELECT
           FROM dokimasia.profile_reconciliation r
          WHERE ((r.mailbox = s.mailbox) AND (r.observation_id = s.observation_id) AND (r.reason = ANY (ARRAY['source_identity_conflict'::text, 'action_source_replay_conflict'::text])))))));


--
-- Name: profile_manual_correction; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_manual_correction (
    original_action_id bigint NOT NULL,
    correction_action_id bigint NOT NULL,
    mailbox text NOT NULL,
    event text DEFAULT 'spam_corrected'::text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_manual_correction_event_check CHECK ((event = 'spam_corrected'::text))
);


--
-- Name: profile_manual_gate; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_manual_gate (
    cohort bigint NOT NULL,
    mailbox text NOT NULL,
    mode text NOT NULL,
    actor text NOT NULL,
    reason text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT profile_manual_gate_actor_check CHECK ((actor <> ''::text)),
    CONSTRAINT profile_manual_gate_mode_check CHECK ((mode = ANY (ARRAY['spam_restore'::text, 'restore_only'::text, 'off'::text]))),
    CONSTRAINT profile_manual_gate_reason_check CHECK ((reason <> ''::text))
);


--
-- Name: profile_manual_gate_cohort_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_manual_gate ALTER COLUMN cohort ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_manual_gate_cohort_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_manual_gate_current; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_manual_gate_current AS
 SELECT s.mailbox,
    g.cohort,
    g.mode
   FROM (dokimasia.profile_scope s
     JOIN LATERAL ( SELECT g_1.cohort,
            g_1.mode
           FROM dokimasia.profile_manual_gate g_1
          WHERE (g_1.mailbox = s.mailbox)
          ORDER BY g_1.cohort DESC
         LIMIT 1) g ON (true))
  WHERE (s.active AND (s.cutoff <= clock_timestamp()) AND (NOT (EXISTS ( SELECT
           FROM dokimasia.profile_action_outbox x
          WHERE ((x.mailbox = s.mailbox) AND (x.status = ANY (ARRAY['applying'::text, 'copy_verified'::text, 'uncertain'::text])))))) AND (NOT (EXISTS ( SELECT
           FROM dokimasia.card_action x
          WHERE ((x.mailbox = s.mailbox) AND (x.action = ANY (ARRAY['hold'::text, 'junk'::text])) AND (x.used_at IS NOT NULL) AND (x.applied_at IS NULL) AND (COALESCE(x.result, ''::text) <> ALL (ARRAY['skipped'::text, 'recorded'::text])) AND (COALESCE(btrim(x.skip_reason), ''::text) = ''::text) AND (COALESCE(x.attempts, 0) < 3))))));


--
-- Name: profile_manual_portal; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_manual_portal AS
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
   FROM ((dokimasia.profile_action_outbox o
     LEFT JOIN dokimasia.profile_action_receipt r USING (action_id))
     LEFT JOIN dokimasia.profile_manual_gate_current g USING (mailbox))
  WHERE (o.version = 'profile_manual_v1'::text);


--
-- Name: profile_manual_source; Type: VIEW; Schema: dokimasia; Owner: -
--

CREATE VIEW dokimasia.profile_manual_source AS
 SELECT b.id,
    b.mailbox,
    b.folder,
    b.uidvalidity,
    b.uid,
    b.snapshot_digest,
    b.observation_id,
    b.sender,
    b.mid,
    b.labelled,
    b.label_revision,
    g.cohort
   FROM ((dokimasia.profile_manual_bound b
     JOIN dokimasia.decision d USING (id, mailbox))
     JOIN dokimasia.profile_manual_gate_current g ON (((g.mailbox = b.mailbox) AND (g.mode = 'spam_restore'::text))))
  WHERE ((d.status = 'open'::text) AND (NOT (EXISTS ( SELECT
           FROM dokimasia.profile_action_outbox o
          WHERE ((o.mailbox = b.mailbox) AND (o.effective_action = 'spam_to_junk'::text) AND ((o.manual_folder = b.folder) AND (o.manual_uidvalidity = b.uidvalidity) AND (o.manual_uid = b.uid)))))));


--
-- Name: profile_match_shadow; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_match_shadow (
    snapshot_id bigint NOT NULL,
    mailbox text NOT NULL,
    observation_id bigint NOT NULL,
    version text DEFAULT 'profile_match_v1'::text NOT NULL,
    recorded_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    result text NOT NULL,
    evidence_ids bigint[] NOT NULL,
    reason text NOT NULL,
    changed_fields text[] NOT NULL,
    ordinary_action text,
    hypothetical_action text,
    CONSTRAINT profile_match_shadow_result_check CHECK ((result = ANY (ARRAY['would_flag_spam'::text, 'would_omit_isolated_shape'::text, 'different_from_confirmed'::text, 'no_match'::text, 'veto'::text]))),
    CONSTRAINT profile_match_shadow_version_check CHECK ((version = 'profile_match_v1'::text))
);


--
-- Name: profile_observation_snapshot_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_observation ALTER COLUMN snapshot_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_observation_snapshot_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_reconciliation_audit_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.profile_reconciliation ALTER COLUMN audit_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.profile_reconciliation_audit_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: profile_source_window; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.profile_source_window (
    mailbox text NOT NULL,
    namespace text NOT NULL,
    start_at timestamp with time zone NOT NULL,
    end_at timestamp with time zone NOT NULL,
    cursor_before text NOT NULL,
    cursor_after text NOT NULL,
    batch_key text NOT NULL,
    status text NOT NULL,
    CONSTRAINT profile_source_window_check CHECK ((start_at < end_at)),
    CONSTRAINT profile_source_window_status_check CHECK ((status = ANY (ARRAY['complete'::text, 'retention_gap'::text, 'source_unavailable'::text])))
);


--
-- Name: public_feed_sync; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.public_feed_sync (
    feed text NOT NULL,
    synced_at timestamp with time zone DEFAULT now() NOT NULL,
    item_count integer DEFAULT 0 NOT NULL,
    sha256 text NOT NULL,
    status text NOT NULL,
    detail text,
    CONSTRAINT public_feed_sync_feed_check CHECK ((feed = ANY (ARRAY['disposable_email'::text, 'openphish_host'::text, 'public_tactics'::text]))),
    CONSTRAINT public_feed_sync_item_count_check CHECK ((item_count >= 0)),
    CONSTRAINT public_feed_sync_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT public_feed_sync_status_check CHECK ((status = ANY (ARRAY['ok'::text, 'failed'::text])))
);


--
-- Name: public_tactic_memory; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.public_tactic_memory (
    id bigint NOT NULL,
    tactic_key text NOT NULL,
    category text NOT NULL,
    lang text NOT NULL,
    tactic_summary text NOT NULL,
    tags text[] DEFAULT '{}'::text[] NOT NULL,
    recipe_version text DEFAULT 'bge-m3:tactic-v1'::text NOT NULL,
    input_digest text NOT NULL,
    vec public.vector(1024) NOT NULL,
    active boolean DEFAULT true NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT public_tactic_memory_category_check CHECK ((btrim(category) <> ''::text)),
    CONSTRAINT public_tactic_memory_input_digest_check CHECK ((input_digest ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT public_tactic_memory_lang_check CHECK ((lang = ANY (ARRAY['nl'::text, 'en'::text]))),
    CONSTRAINT public_tactic_memory_tactic_key_check CHECK ((btrim(tactic_key) <> ''::text)),
    CONSTRAINT public_tactic_memory_tactic_summary_check CHECK (((length(tactic_summary) >= 10) AND (length(tactic_summary) <= 500)))
);


--
-- Name: public_tactic_memory_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.public_tactic_memory_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: public_tactic_memory_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.public_tactic_memory_id_seq OWNED BY dokimasia.public_tactic_memory.id;


--
-- Name: public_threat_host; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.public_threat_host (
    feed text NOT NULL,
    host text NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    active boolean DEFAULT true NOT NULL,
    CONSTRAINT public_threat_host_feed_check CHECK ((feed = ANY (ARRAY['disposable_email'::text, 'openphish_host'::text]))),
    CONSTRAINT public_threat_host_host_check CHECK (((host = lower(btrim(host))) AND (host <> ''::text)))
);


--
-- Name: rdap_cache; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.rdap_cache (
    domain text NOT NULL,
    created_at timestamp with time zone,
    age_days integer,
    status text NOT NULL,
    checked_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT rdap_cache_age_days_check CHECK (((age_days IS NULL) OR (age_days >= 0))),
    CONSTRAINT rdap_cache_domain_check CHECK (((domain = lower(btrim(domain))) AND (domain <> ''::text))),
    CONSTRAINT rdap_cache_status_check CHECK ((status = ANY (ARRAY['ok'::text, 'not_found'::text, 'unavailable'::text])))
);


--
-- Name: rdap_quota; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.rdap_quota (
    mailbox text NOT NULL,
    day date NOT NULL,
    calls integer DEFAULT 0 NOT NULL,
    CONSTRAINT rdap_quota_calls_check CHECK ((calls >= 0))
);


--
-- Name: rel_dev; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.rel_dev (
    mailbox text NOT NULL,
    addr text NOT NULL,
    kind text NOT NULL,
    at timestamp with time zone NOT NULL,
    detail text
);


--
-- Name: relation_call_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_call_v2 (
    id bigint NOT NULL,
    lane text NOT NULL,
    live_key text,
    reserved_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    input_tokens integer,
    output_tokens integer,
    result text,
    CONSTRAINT relation_call_v2_check CHECK (((lane = 'live'::text) = (live_key IS NOT NULL))),
    CONSTRAINT relation_call_v2_input_tokens_check CHECK ((input_tokens >= 0)),
    CONSTRAINT relation_call_v2_lane_check CHECK ((lane = ANY (ARRAY['label'::text, 'embed'::text, 'live'::text]))),
    CONSTRAINT relation_call_v2_output_tokens_check CHECK ((output_tokens >= 0)),
    CONSTRAINT relation_call_v2_result_check CHECK ((result = ANY (ARRAY['ok'::text, 'timeout'::text, 'failed'::text])))
);


--
-- Name: relation_call_v2_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.relation_call_v2 ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.relation_call_v2_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: relation_case_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_case_v2 (
    mailbox text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    definition_version text NOT NULL,
    source_digest text NOT NULL,
    claim jsonb NOT NULL
);


--
-- Name: relation_corpus_item_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_corpus_item_v2 (
    run_id bigint NOT NULL,
    mailbox text NOT NULL,
    recipe_version text NOT NULL,
    mid text NOT NULL,
    input_digest text NOT NULL,
    shape text NOT NULL
);


--
-- Name: relation_corpus_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_corpus_v2 (
    run_id bigint NOT NULL,
    recipe_version text NOT NULL,
    published_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    coverage jsonb NOT NULL
);


--
-- Name: relation_msg_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_msg_v2 (
    mailbox text NOT NULL,
    folder text NOT NULL,
    uidvalidity bigint NOT NULL,
    uid bigint NOT NULL,
    run_id bigint NOT NULL,
    mid text NOT NULL,
    observed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    copy_at timestamp with time zone,
    peer text,
    parent text,
    root boolean NOT NULL,
    failure text,
    fingerprint text NOT NULL,
    features jsonb NOT NULL,
    label_state text NOT NULL,
    intent text,
    shape text,
    provenance text,
    abstentions smallint DEFAULT 0 NOT NULL,
    CONSTRAINT relation_msg_v2_check CHECK (((label_state = 'labeled'::text) = ((intent IS NOT NULL) AND (shape IS NOT NULL) AND (provenance IS NOT NULL)))),
    CONSTRAINT relation_msg_v2_label_state_check CHECK ((label_state = ANY (ARRAY['pending'::text, 'labeled'::text, 'onbeslist'::text, 'niet_in_meetbereik'::text, 'onbruikbaar'::text])))
);


--
-- Name: relation_run_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_run_v2 (
    id bigint NOT NULL,
    mailbox text NOT NULL,
    folder text NOT NULL,
    source text NOT NULL,
    period bigint NOT NULL,
    uidvalidity bigint NOT NULL,
    floor_uid bigint NOT NULL,
    ceiling_uid bigint NOT NULL,
    scan_start timestamp with time zone NOT NULL,
    measure_start timestamp with time zone NOT NULL,
    ended_at timestamp with time zone,
    processed_at timestamp with time zone,
    state text NOT NULL,
    reason text,
    candidates integer NOT NULL,
    candidate_uids bigint[] DEFAULT '{}'::bigint[] NOT NULL,
    CONSTRAINT relation_run_v2_candidates_check CHECK ((candidates >= 0)),
    CONSTRAINT relation_run_v2_check CHECK ((ceiling_uid >= floor_uid)),
    CONSTRAINT relation_run_v2_check1 CHECK (((state <> ALL (ARRAY['open'::text, 'complete'::text])) OR (candidates = cardinality(candidate_uids)))),
    CONSTRAINT relation_run_v2_check2 CHECK (((ended_at IS NULL) = (state = 'open'::text))),
    CONSTRAINT relation_run_v2_floor_uid_check CHECK ((floor_uid >= 0)),
    CONSTRAINT relation_run_v2_source_check CHECK ((source = ANY (ARRAY['inbox'::text, 'sent'::text, 'other'::text]))),
    CONSTRAINT relation_run_v2_state_check CHECK ((state = ANY (ARRAY['open'::text, 'complete'::text, 'gap'::text, 'anchor'::text]))),
    CONSTRAINT relation_run_v2_uidvalidity_check CHECK ((uidvalidity > 0))
);


--
-- Name: relation_run_v2_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.relation_run_v2 ALTER COLUMN id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.relation_run_v2_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: relation_scope_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_scope_v2 (
    mailbox text NOT NULL,
    sent_folder text NOT NULL,
    collect boolean DEFAULT false NOT NULL,
    shapes boolean DEFAULT false NOT NULL,
    replies boolean DEFAULT false NOT NULL,
    starts boolean DEFAULT false NOT NULL,
    live_nn boolean DEFAULT false NOT NULL,
    activated_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    CONSTRAINT relation_scope_v2_mailbox_email_check CHECK ((mailbox ~ '^[^@[:space:]<>]+@[^@[:space:]<>]+$'::text)),
    CONSTRAINT relation_scope_v2_sent_folder_check CHECK (((btrim(sent_folder) <> ''::text) AND (upper(sent_folder) <> 'INBOX'::text)))
);


--
-- Name: relation_snapshot_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_snapshot_v2 (
    mailbox text NOT NULL,
    addr text NOT NULL,
    definition_version text NOT NULL,
    revision bigint NOT NULL,
    computed_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    sources jsonb NOT NULL,
    claims jsonb NOT NULL
);


--
-- Name: relation_work_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.relation_work_v2 (
    mailbox text NOT NULL,
    lane text NOT NULL,
    item text NOT NULL,
    revision bigint DEFAULT 1 NOT NULL,
    done_revision bigint DEFAULT 0 NOT NULL,
    due timestamp with time zone,
    lease_until timestamp with time zone,
    lease_token uuid,
    reason text,
    CONSTRAINT relation_work_v2_lane_check CHECK ((lane = ANY (ARRAY['label'::text, 'embed'::text, 'recompute'::text])))
);


--
-- Name: reputation; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.reputation (
    key_type text NOT NULL,
    key text NOT NULL,
    verdict text,
    stage text,
    action text,
    dossier text,
    updated_at double precision NOT NULL
);


--
-- Name: schema_migration; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.schema_migration (
    version integer NOT NULL,
    name text NOT NULL,
    sha256 text NOT NULL,
    commit text NOT NULL,
    applied_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT schema_migration_commit_check CHECK ((commit <> ''::text)),
    CONSTRAINT schema_migration_sha256_check CHECK ((sha256 ~ '^[0-9a-f]{64}$'::text)),
    CONSTRAINT schema_migration_version_check CHECK ((version >= 1))
);


--
-- Name: sender_infra; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.sender_infra (
    mailbox text NOT NULL,
    registrable_domain text NOT NULL,
    dkim_d text DEFAULT ''::text NOT NULL,
    dkim_s text DEFAULT ''::text NOT NULL,
    return_path_dom text DEFAULT ''::text NOT NULL,
    primary_lang text DEFAULT ''::text NOT NULL,
    n integer DEFAULT 1 NOT NULL,
    first_seen timestamp with time zone DEFAULT now() NOT NULL,
    last_seen timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sender_infra_n_check CHECK ((n >= 1)),
    CONSTRAINT sender_infra_registrable_domain_check CHECK (((registrable_domain = lower(btrim(registrable_domain))) AND (registrable_domain <> ''::text)))
);


--
-- Name: sender_style_profile; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.sender_style_profile (
    mailbox text NOT NULL,
    addr text NOT NULL,
    primary_lang text DEFAULT ''::text NOT NULL,
    lang_counts jsonb DEFAULT '{}'::jsonb NOT NULL,
    formality text DEFAULT 'unknown'::text NOT NULL,
    greeting_tokens text[] DEFAULT '{}'::text[] NOT NULL,
    sig_phone_hashes text[] DEFAULT '{}'::text[] NOT NULL,
    typical_link_domains text[] DEFAULT '{}'::text[] NOT NULL,
    typical_attach_types text[] DEFAULT '{}'::text[] NOT NULL,
    send_hours jsonb DEFAULT '{}'::jsonb NOT NULL,
    dkim_domains text[] DEFAULT '{}'::text[] NOT NULL,
    dkim_selectors text[] DEFAULT '{}'::text[] NOT NULL,
    relay_domains text[] DEFAULT '{}'::text[] NOT NULL,
    sample_n integer DEFAULT 0 NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT sender_style_profile_addr_check CHECK (((addr = lower(btrim(addr))) AND (addr <> ''::text))),
    CONSTRAINT sender_style_profile_formality_check CHECK ((formality = ANY (ARRAY['formal'::text, 'informal'::text, 'mixed'::text, 'unknown'::text]))),
    CONSTRAINT sender_style_profile_sample_n_check CHECK ((sample_n >= 0))
);


--
-- Name: sent_watch_alerts_alert_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.sent_watch_alerts_alert_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: sent_watch_alerts_alert_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.sent_watch_alerts_alert_id_seq OWNED BY dokimasia.sent_watch_alerts.alert_id;


--
-- Name: sent_watch_events_event_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.sent_watch_events_event_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: sent_watch_events_event_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.sent_watch_events_event_id_seq OWNED BY dokimasia.sent_watch_events.event_id;


--
-- Name: shape_seen; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.shape_seen (
    mailbox text NOT NULL,
    addr text NOT NULL,
    shape text NOT NULL,
    first_at timestamp with time zone,
    last_at timestamp with time zone,
    n integer DEFAULT 1
);


--
-- Name: shape_vec; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.shape_vec (
    mailbox text NOT NULL,
    addr text,
    mid text NOT NULL,
    vec public.vector(1024)
);


--
-- Name: shape_vec_pending; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.shape_vec_pending (
    mailbox text NOT NULL,
    mid text NOT NULL,
    queued_at timestamp with time zone DEFAULT now()
);


--
-- Name: shape_vec_v2; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.shape_vec_v2 (
    mailbox text NOT NULL,
    recipe_version text NOT NULL,
    mid text NOT NULL,
    input_digest text NOT NULL,
    embedding public.vector(1024) NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL
);


--
-- Name: shared_campaigns; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.shared_campaigns (
    ref text NOT NULL,
    sender_domain text NOT NULL,
    shape text NOT NULL,
    anchored_at double precision NOT NULL
);


--
-- Name: tactic_memory_call; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.tactic_memory_call (
    id bigint NOT NULL,
    lane text NOT NULL,
    dedupe_key text,
    reserved_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    result text,
    input_tokens integer,
    CONSTRAINT tactic_memory_call_lane_v2_check CHECK ((lane = ANY (ARRAY['live'::text, 'learn'::text, 'seed'::text])))
);


--
-- Name: tactic_memory_call_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.tactic_memory_call_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: tactic_memory_call_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.tactic_memory_call_id_seq OWNED BY dokimasia.tactic_memory_call.id;


--
-- Name: tactic_memory_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.tactic_memory_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: tactic_memory_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.tactic_memory_id_seq OWNED BY dokimasia.tactic_memory.id;


--
-- Name: thread_state; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.thread_state (
    mailbox text NOT NULL,
    thread_root_mid text NOT NULL,
    subject_key text DEFAULT ''::text NOT NULL,
    initiated_by text DEFAULT 'unknown'::text NOT NULL,
    participants text[] DEFAULT '{}'::text[] NOT NULL,
    cc_addrs text[] DEFAULT '{}'::text[] NOT NULL,
    reply_to_domains text[] DEFAULT '{}'::text[] NOT NULL,
    last_asks text[] DEFAULT '{}'::text[] NOT NULL,
    turn_count integer DEFAULT 1 NOT NULL,
    last_turn_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT thread_state_initiated_by_check CHECK ((initiated_by = ANY (ARRAY['user_sent'::text, 'external'::text, 'unknown'::text]))),
    CONSTRAINT thread_state_thread_root_mid_check CHECK ((btrim(thread_root_mid) <> ''::text)),
    CONSTRAINT thread_state_turn_count_check CHECK ((turn_count >= 1))
);


--
-- Name: tier3_clawback_outbox; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.tier3_clawback_outbox (
    clawback_id bigint NOT NULL,
    mailbox text NOT NULL,
    research_decision_id bigint NOT NULL,
    mail_uidvalidity bigint NOT NULL,
    mail_uid bigint NOT NULL,
    message_id text NOT NULL,
    verdict text NOT NULL,
    action_mode text DEFAULT 'move_ai_reviewed'::text NOT NULL,
    status text DEFAULT 'queued'::text NOT NULL,
    reason text,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    finished_at timestamp with time zone,
    CONSTRAINT tier3_clawback_outbox_action_mode_check CHECK ((action_mode = ANY (ARRAY['flag_only'::text, 'move_ai_reviewed'::text]))),
    CONSTRAINT tier3_clawback_outbox_mail_uid_check CHECK ((mail_uid > 0)),
    CONSTRAINT tier3_clawback_outbox_mail_uidvalidity_check CHECK ((mail_uidvalidity > 0)),
    CONSTRAINT tier3_clawback_outbox_message_id_check CHECK ((btrim(message_id) <> ''::text)),
    CONSTRAINT tier3_clawback_outbox_status_check CHECK ((status = ANY (ARRAY['queued'::text, 'applying'::text, 'applied'::text, 'skipped'::text, 'uncertain'::text]))),
    CONSTRAINT tier3_clawback_outbox_verdict_check CHECK ((verdict = ANY (ARRAY['scam'::text, 'phishing'::text])))
);


--
-- Name: tier3_clawback_outbox_clawback_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.tier3_clawback_outbox ALTER COLUMN clawback_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME dokimasia.tier3_clawback_outbox_clawback_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);


--
-- Name: verified_iban_receipt_receipt_id_seq; Type: SEQUENCE; Schema: dokimasia; Owner: -
--

CREATE SEQUENCE dokimasia.verified_iban_receipt_receipt_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1;


--
-- Name: verified_iban_receipt_receipt_id_seq; Type: SEQUENCE OWNED BY; Schema: dokimasia; Owner: -
--

ALTER SEQUENCE dokimasia.verified_iban_receipt_receipt_id_seq OWNED BY dokimasia.verified_iban_receipt.receipt_id;


--
-- Name: vt_cache; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.vt_cache (
    mailbox text NOT NULL,
    host text NOT NULL,
    result text NOT NULL,
    expires_at double precision NOT NULL
);


--
-- Name: vt_counts; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.vt_counts (
    bucket text NOT NULL,
    n integer NOT NULL
);


--
-- Name: vt_metrics; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.vt_metrics (
    status text NOT NULL,
    n integer NOT NULL
);


--
-- Name: vt_quota_state; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.vt_quota_state (
    id integer NOT NULL,
    disabled_until double precision NOT NULL,
    reason text NOT NULL
);


--
-- Name: vt_requests; Type: TABLE; Schema: dokimasia; Owner: -
--

CREATE TABLE dokimasia.vt_requests (
    token text NOT NULL,
    requested_at double precision NOT NULL
);


--
-- Name: alerts id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.alerts ALTER COLUMN id SET DEFAULT nextval('dokimasia.alerts_id_seq'::regclass);


--
-- Name: bills id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.bills ALTER COLUMN id SET DEFAULT nextval('dokimasia.bills_id_seq'::regclass);


--
-- Name: escalations id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.escalations ALTER COLUMN id SET DEFAULT nextval('dokimasia.escalations_id_seq'::regclass);


--
-- Name: investigator_job job_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_job ALTER COLUMN job_id SET DEFAULT nextval('dokimasia.investigator_job_job_id_seq'::regclass);


--
-- Name: investigator_outbox outbox_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_outbox ALTER COLUMN outbox_id SET DEFAULT nextval('dokimasia.investigator_outbox_outbox_id_seq'::regclass);


--
-- Name: investigator_trace trace_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_trace ALTER COLUMN trace_id SET DEFAULT nextval('dokimasia.investigator_trace_trace_id_seq'::regclass);


--
-- Name: public_tactic_memory id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.public_tactic_memory ALTER COLUMN id SET DEFAULT nextval('dokimasia.public_tactic_memory_id_seq'::regclass);


--
-- Name: sent_watch_alerts alert_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_alerts ALTER COLUMN alert_id SET DEFAULT nextval('dokimasia.sent_watch_alerts_alert_id_seq'::regclass);


--
-- Name: sent_watch_events event_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_events ALTER COLUMN event_id SET DEFAULT nextval('dokimasia.sent_watch_events_event_id_seq'::regclass);


--
-- Name: tactic_memory id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory ALTER COLUMN id SET DEFAULT nextval('dokimasia.tactic_memory_id_seq'::regclass);


--
-- Name: tactic_memory_call id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory_call ALTER COLUMN id SET DEFAULT nextval('dokimasia.tactic_memory_call_id_seq'::regclass);


--
-- Name: verified_iban_receipt receipt_id; Type: DEFAULT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.verified_iban_receipt ALTER COLUMN receipt_id SET DEFAULT nextval('dokimasia.verified_iban_receipt_receipt_id_seq'::regclass);


--
-- Name: a2a_quota a2a_quota_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.a2a_quota
    ADD CONSTRAINT a2a_quota_pkey PRIMARY KEY (mailbox, agent_name, day);


--
-- Name: alerts alerts_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.alerts
    ADD CONSTRAINT alerts_pkey PRIMARY KEY (id);


--
-- Name: bills bills_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.bills
    ADD CONSTRAINT bills_pkey PRIMARY KEY (id);


--
-- Name: campaign_locks campaign_locks_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.campaign_locks
    ADD CONSTRAINT campaign_locks_pkey PRIMARY KEY (sender_domain, shape);


--
-- Name: campaign_observations campaign_observations_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.campaign_observations
    ADD CONSTRAINT campaign_observations_pkey PRIMARY KEY (mailbox, message_token);


--
-- Name: card_action card_action_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.card_action
    ADD CONSTRAINT card_action_pkey PRIMARY KEY (nonce);


--
-- Name: contact_identity_graph contact_identity_graph_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.contact_identity_graph
    ADD CONSTRAINT contact_identity_graph_pkey PRIMARY KEY (mailbox, addr);


--
-- Name: contact contact_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.contact
    ADD CONSTRAINT contact_pkey PRIMARY KEY (mailbox, addr);


--
-- Name: correspondents correspondents_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.correspondents
    ADD CONSTRAINT correspondents_pkey PRIMARY KEY (addr);


--
-- Name: cursor cursor_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.cursor
    ADD CONSTRAINT cursor_pkey PRIMARY KEY (mailbox, folder);


--
-- Name: decision_audit decision_audit_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_audit
    ADD CONSTRAINT decision_audit_pkey PRIMARY KEY (id);


--
-- Name: decision decision_effect_ref_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_effect_ref_key UNIQUE (effect_ref);


--
-- Name: decision decision_mailbox_kind_source_id_source_version_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_mailbox_kind_source_id_source_version_key UNIQUE (mailbox, kind, source_id, source_version);


--
-- Name: decision_notice_batch decision_notice_batch_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_notice_batch
    ADD CONSTRAINT decision_notice_batch_pkey PRIMARY KEY (id);


--
-- Name: decision_notice_hours decision_notice_hours_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_notice_hours
    ADD CONSTRAINT decision_notice_hours_pkey PRIMARY KEY (singleton);


--
-- Name: decision_notice_member decision_notice_member_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_notice_member
    ADD CONSTRAINT decision_notice_member_pkey PRIMARY KEY (decision_id, recipient);


--
-- Name: decision decision_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_pkey PRIMARY KEY (id);


--
-- Name: decision decision_profile_action_target; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_profile_action_target UNIQUE (mailbox, id, profile_source_key);


--
-- Name: decision decision_profile_source_unique; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_profile_source_unique UNIQUE (profile_source_key);


--
-- Name: decision_review_result decision_review_result_effect_ref_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_review_result
    ADD CONSTRAINT decision_review_result_effect_ref_key UNIQUE (effect_ref);


--
-- Name: decision_review_result decision_review_result_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_review_result
    ADD CONSTRAINT decision_review_result_pkey PRIMARY KEY (decision_id);


--
-- Name: decision_rollout decision_rollout_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_rollout
    ADD CONSTRAINT decision_rollout_pkey PRIMARY KEY (singleton);


--
-- Name: decision_rollout_resume_audit decision_rollout_resume_audit_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_rollout_resume_audit
    ADD CONSTRAINT decision_rollout_resume_audit_pkey PRIMARY KEY (id);


--
-- Name: dom dom_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.dom
    ADD CONSTRAINT dom_pkey PRIMARY KEY (dom);


--
-- Name: escalations escalations_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.escalations
    ADD CONSTRAINT escalations_pkey PRIMARY KEY (id);


--
-- Name: flag_deepening flag_deepening_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.flag_deepening
    ADD CONSTRAINT flag_deepening_pkey PRIMARY KEY (mailbox, day, uidvalidity, uid);


--
-- Name: investigator_job investigator_job_mailbox_uidvalidity_uid_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_job
    ADD CONSTRAINT investigator_job_mailbox_uidvalidity_uid_key UNIQUE (mailbox, uidvalidity, uid);


--
-- Name: investigator_job investigator_job_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_job
    ADD CONSTRAINT investigator_job_pkey PRIMARY KEY (job_id);


--
-- Name: investigator_outbox investigator_outbox_job_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_outbox
    ADD CONSTRAINT investigator_outbox_job_id_key UNIQUE (job_id);


--
-- Name: investigator_outbox investigator_outbox_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_outbox
    ADD CONSTRAINT investigator_outbox_pkey PRIMARY KEY (outbox_id);


--
-- Name: investigator_trace investigator_trace_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_trace
    ADD CONSTRAINT investigator_trace_pkey PRIMARY KEY (trace_id);


--
-- Name: ledger_correspondents ledger_correspondents_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.ledger_correspondents
    ADD CONSTRAINT ledger_correspondents_pkey PRIMARY KEY (mailbox, addr);


--
-- Name: ledger_novelty_ok ledger_novelty_ok_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.ledger_novelty_ok
    ADD CONSTRAINT ledger_novelty_ok_pkey PRIMARY KEY (mailbox, addr);


--
-- Name: ledger_own_domain_floor ledger_own_domain_floor_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.ledger_own_domain_floor
    ADD CONSTRAINT ledger_own_domain_floor_pkey PRIMARY KEY (mailbox, thread_key);


--
-- Name: ledger_reputation ledger_reputation_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.ledger_reputation
    ADD CONSTRAINT ledger_reputation_pkey PRIMARY KEY (mailbox, key_type, key);


--
-- Name: mail mail_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.mail
    ADD CONSTRAINT mail_pkey PRIMARY KEY (mailbox, uidvalidity, uid);


--
-- Name: mailbox mailbox_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.mailbox
    ADD CONSTRAINT mailbox_pkey PRIMARY KEY (addr);


--
-- Name: mailbox_profile mailbox_profile_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.mailbox_profile
    ADD CONSTRAINT mailbox_profile_pkey PRIMARY KEY (mailbox);


--
-- Name: meta meta_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.meta
    ADD CONSTRAINT meta_pkey PRIMARY KEY (k);


--
-- Name: msg_copy msg_copy_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.msg_copy
    ADD CONSTRAINT msg_copy_pkey PRIMARY KEY (mailbox, folder, uidvalidity, uid);


--
-- Name: msg msg_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.msg
    ADD CONSTRAINT msg_pkey PRIMARY KEY (mid);


--
-- Name: msg_recip msg_recip_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.msg_recip
    ADD CONSTRAINT msg_recip_pkey PRIMARY KEY (mid, addr, kind);


--
-- Name: own_domain_floor own_domain_floor_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.own_domain_floor
    ADD CONSTRAINT own_domain_floor_pkey PRIMARY KEY (thread_key);


--
-- Name: passive_domain_cache passive_domain_cache_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.passive_domain_cache
    ADD CONSTRAINT passive_domain_cache_pkey PRIMARY KEY (domain);


--
-- Name: passive_domain_quota passive_domain_quota_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.passive_domain_quota
    ADD CONSTRAINT passive_domain_quota_pkey PRIMARY KEY (mailbox, day);


--
-- Name: payment_anchors payment_anchors_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.payment_anchors
    ADD CONSTRAINT payment_anchors_pkey PRIMARY KEY (mailbox, from_addr, iban);


--
-- Name: payment_observations payment_observations_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.payment_observations
    ADD CONSTRAINT payment_observations_pkey PRIMARY KEY (mailbox, from_addr, message_id, iban);


--
-- Name: profile_action_event profile_action_event_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_event
    ADD CONSTRAINT profile_action_event_pkey PRIMARY KEY (event_id);


--
-- Name: profile_action_grant profile_action_grant_mailbox_grant_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant
    ADD CONSTRAINT profile_action_grant_mailbox_grant_id_key UNIQUE (mailbox, grant_id);


--
-- Name: profile_action_grant profile_action_grant_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant
    ADD CONSTRAINT profile_action_grant_pkey PRIMARY KEY (grant_id);


--
-- Name: profile_action_grant_stop profile_action_grant_stop_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant_stop
    ADD CONSTRAINT profile_action_grant_stop_pkey PRIMARY KEY (grant_id);


--
-- Name: profile_action_outbox profile_action_mailbox_action; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_mailbox_action UNIQUE (mailbox, action_id);


--
-- Name: profile_action_outbox profile_action_outbox_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_pkey PRIMARY KEY (action_id);


--
-- Name: profile_action_policy profile_action_policy_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_policy
    ADD CONSTRAINT profile_action_policy_pkey PRIMARY KEY (policy_id);


--
-- Name: profile_action_receipt profile_action_receipt_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_receipt
    ADD CONSTRAINT profile_action_receipt_pkey PRIMARY KEY (action_id);


--
-- Name: profile_answer_context profile_answer_context_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_answer_context
    ADD CONSTRAINT profile_answer_context_pkey PRIMARY KEY (decision_id);


--
-- Name: profile_backfill_state profile_backfill_state_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_backfill_state
    ADD CONSTRAINT profile_backfill_state_pkey PRIMARY KEY (mailbox, folder, backfill_version);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_event_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_event_id_key UNIQUE (mailbox, event_id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_event_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_event_key_key UNIQUE (mailbox, event_key);


--
-- Name: profile_behavior_event profile_behavior_event_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_pkey PRIMARY KEY (event_id);


--
-- Name: profile_behavior_pilot profile_behavior_pilot_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_pilot
    ADD CONSTRAINT profile_behavior_pilot_pkey PRIMARY KEY (mailbox);


--
-- Name: profile_behavior_poll profile_behavior_poll_mailbox_poll_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_poll
    ADD CONSTRAINT profile_behavior_poll_mailbox_poll_id_key UNIQUE (mailbox, poll_id);


--
-- Name: profile_behavior_poll profile_behavior_poll_mailbox_started_at_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_poll
    ADD CONSTRAINT profile_behavior_poll_mailbox_started_at_key UNIQUE (mailbox, started_at);


--
-- Name: profile_behavior_poll profile_behavior_poll_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_poll
    ADD CONSTRAINT profile_behavior_poll_pkey PRIMARY KEY (poll_id);


--
-- Name: profile_behavior_shadow profile_behavior_shadow_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_shadow
    ADD CONSTRAINT profile_behavior_shadow_pkey PRIMARY KEY (mailbox, snapshot_id, version);


--
-- Name: profile_decision_source profile_decision_source_mailbox_observation_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_observation_id_key UNIQUE (mailbox, observation_id);


--
-- Name: profile_decision_source profile_decision_source_mailbox_source_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_source_key_key UNIQUE (mailbox, source_key);


--
-- Name: profile_decision_source profile_decision_source_mailbox_uidvalidity_uid_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_uidvalidity_uid_key UNIQUE (mailbox, uidvalidity, uid);


--
-- Name: profile_decision_source profile_decision_source_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_pkey PRIMARY KEY (source_key);


--
-- Name: profile_delivery_alias profile_delivery_alias_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery_alias
    ADD CONSTRAINT profile_delivery_alias_pkey PRIMARY KEY (mailbox, folder, uidvalidity, uid);


--
-- Name: profile_delivery profile_delivery_mailbox_observation_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery
    ADD CONSTRAINT profile_delivery_mailbox_observation_id_key UNIQUE (mailbox, observation_id);


--
-- Name: profile_delivery profile_delivery_mailbox_source_namespace_delivery_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery
    ADD CONSTRAINT profile_delivery_mailbox_source_namespace_delivery_id_key UNIQUE (mailbox, source_namespace, delivery_id);


--
-- Name: profile_delivery profile_delivery_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery
    ADD CONSTRAINT profile_delivery_pkey PRIMARY KEY (observation_id);


--
-- Name: profile_evidence profile_evidence_mailbox_evidence_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_mailbox_evidence_id_key UNIQUE (mailbox, evidence_id);


--
-- Name: profile_evidence profile_evidence_mailbox_source_contract_source_ref_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_mailbox_source_contract_source_ref_key UNIQUE (mailbox, source_contract, source_ref);


--
-- Name: profile_evidence profile_evidence_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_pkey PRIMARY KEY (evidence_id);


--
-- Name: profile_evidence_stop profile_evidence_stop_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence_stop
    ADD CONSTRAINT profile_evidence_stop_pkey PRIMARY KEY (stop_id);


--
-- Name: profile_manual_block_group profile_manual_block_group_anchor_mailbox_sender_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_group
    ADD CONSTRAINT profile_manual_block_group_anchor_mailbox_sender_key UNIQUE (anchor, mailbox, sender);


--
-- Name: profile_manual_block_group profile_manual_block_group_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_group
    ADD CONSTRAINT profile_manual_block_group_pkey PRIMARY KEY (anchor);


--
-- Name: profile_manual_block_reason profile_manual_block_reason_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_reason
    ADD CONSTRAINT profile_manual_block_reason_pkey PRIMARY KEY (action_id);


--
-- Name: profile_manual_correction profile_manual_correction_correction_action_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_correction
    ADD CONSTRAINT profile_manual_correction_correction_action_id_key UNIQUE (correction_action_id);


--
-- Name: profile_manual_correction profile_manual_correction_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_correction
    ADD CONSTRAINT profile_manual_correction_pkey PRIMARY KEY (original_action_id);


--
-- Name: profile_manual_gate profile_manual_gate_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_gate
    ADD CONSTRAINT profile_manual_gate_pkey PRIMARY KEY (cohort);


--
-- Name: profile_match_shadow profile_match_shadow_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_match_shadow
    ADD CONSTRAINT profile_match_shadow_pkey PRIMARY KEY (snapshot_id);


--
-- Name: profile_observation profile_observation_mailbox_observation_id_snapshot_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_observation
    ADD CONSTRAINT profile_observation_mailbox_observation_id_snapshot_id_key UNIQUE (mailbox, observation_id, snapshot_id);


--
-- Name: profile_observation profile_observation_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_observation
    ADD CONSTRAINT profile_observation_pkey PRIMARY KEY (snapshot_id);


--
-- Name: profile_reconciliation profile_reconciliation_mailbox_reason_source_ref_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_reconciliation
    ADD CONSTRAINT profile_reconciliation_mailbox_reason_source_ref_key UNIQUE (mailbox, reason, source_ref);


--
-- Name: profile_reconciliation profile_reconciliation_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_reconciliation
    ADD CONSTRAINT profile_reconciliation_pkey PRIMARY KEY (audit_id);


--
-- Name: profile_scope profile_scope_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_scope
    ADD CONSTRAINT profile_scope_pkey PRIMARY KEY (mailbox);


--
-- Name: profile_source_window profile_source_window_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_source_window
    ADD CONSTRAINT profile_source_window_pkey PRIMARY KEY (mailbox, namespace, start_at, end_at);


--
-- Name: public_feed_sync public_feed_sync_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.public_feed_sync
    ADD CONSTRAINT public_feed_sync_pkey PRIMARY KEY (feed);


--
-- Name: public_tactic_memory public_tactic_memory_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.public_tactic_memory
    ADD CONSTRAINT public_tactic_memory_pkey PRIMARY KEY (id);


--
-- Name: public_tactic_memory public_tactic_memory_tactic_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.public_tactic_memory
    ADD CONSTRAINT public_tactic_memory_tactic_key_key UNIQUE (tactic_key);


--
-- Name: public_threat_host public_threat_host_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.public_threat_host
    ADD CONSTRAINT public_threat_host_pkey PRIMARY KEY (feed, host);


--
-- Name: rdap_cache rdap_cache_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.rdap_cache
    ADD CONSTRAINT rdap_cache_pkey PRIMARY KEY (domain);


--
-- Name: rdap_quota rdap_quota_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.rdap_quota
    ADD CONSTRAINT rdap_quota_pkey PRIMARY KEY (mailbox, day);


--
-- Name: rel_dev rel_dev_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.rel_dev
    ADD CONSTRAINT rel_dev_pkey PRIMARY KEY (mailbox, addr, kind, at);


--
-- Name: relation_call_v2 relation_call_v2_live_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_call_v2
    ADD CONSTRAINT relation_call_v2_live_key_key UNIQUE (live_key);


--
-- Name: relation_call_v2 relation_call_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_call_v2
    ADD CONSTRAINT relation_call_v2_pkey PRIMARY KEY (id);


--
-- Name: relation_case_v2 relation_case_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_case_v2
    ADD CONSTRAINT relation_case_v2_pkey PRIMARY KEY (mailbox, uidvalidity, uid, definition_version);


--
-- Name: relation_corpus_item_v2 relation_corpus_item_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_corpus_item_v2
    ADD CONSTRAINT relation_corpus_item_v2_pkey PRIMARY KEY (run_id, recipe_version, mid);


--
-- Name: relation_corpus_v2 relation_corpus_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_corpus_v2
    ADD CONSTRAINT relation_corpus_v2_pkey PRIMARY KEY (run_id, recipe_version);


--
-- Name: relation_msg_v2 relation_msg_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_msg_v2
    ADD CONSTRAINT relation_msg_v2_pkey PRIMARY KEY (mailbox, folder, uidvalidity, uid);


--
-- Name: relation_run_v2 relation_run_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_run_v2
    ADD CONSTRAINT relation_run_v2_pkey PRIMARY KEY (id);


--
-- Name: relation_scope_v2 relation_scope_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_scope_v2
    ADD CONSTRAINT relation_scope_v2_pkey PRIMARY KEY (mailbox);


--
-- Name: relation_snapshot_v2 relation_snapshot_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_snapshot_v2
    ADD CONSTRAINT relation_snapshot_v2_pkey PRIMARY KEY (mailbox, addr, definition_version, revision);


--
-- Name: relation_work_v2 relation_work_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_work_v2
    ADD CONSTRAINT relation_work_v2_pkey PRIMARY KEY (mailbox, lane, item);


--
-- Name: reputation reputation_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.reputation
    ADD CONSTRAINT reputation_pkey PRIMARY KEY (key_type, key);


--
-- Name: research_ready research_ready_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.research_ready
    ADD CONSTRAINT research_ready_pkey PRIMARY KEY (mailbox, escalation_id, version);


--
-- Name: schema_migration schema_migration_name_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.schema_migration
    ADD CONSTRAINT schema_migration_name_key UNIQUE (name);


--
-- Name: schema_migration schema_migration_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.schema_migration
    ADD CONSTRAINT schema_migration_pkey PRIMARY KEY (version);


--
-- Name: sender_infra sender_infra_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sender_infra
    ADD CONSTRAINT sender_infra_pkey PRIMARY KEY (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang);


--
-- Name: sender_style_profile sender_style_profile_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sender_style_profile
    ADD CONSTRAINT sender_style_profile_pkey PRIMARY KEY (mailbox, addr);


--
-- Name: sent_watch_alerts sent_watch_alerts_mailbox_alert_kind_dedupe_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_alerts
    ADD CONSTRAINT sent_watch_alerts_mailbox_alert_kind_dedupe_key_key UNIQUE (mailbox, alert_kind, dedupe_key);


--
-- Name: sent_watch_alerts sent_watch_alerts_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_alerts
    ADD CONSTRAINT sent_watch_alerts_pkey PRIMARY KEY (alert_id);


--
-- Name: sent_watch_events sent_watch_events_mailbox_uidvalidity_uid_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_events
    ADD CONSTRAINT sent_watch_events_mailbox_uidvalidity_uid_key UNIQUE (mailbox, uidvalidity, uid);


--
-- Name: sent_watch_events sent_watch_events_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_events
    ADD CONSTRAINT sent_watch_events_pkey PRIMARY KEY (event_id);


--
-- Name: sent_watch_state sent_watch_state_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.sent_watch_state
    ADD CONSTRAINT sent_watch_state_pkey PRIMARY KEY (mailbox);


--
-- Name: shape_seen shape_seen_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shape_seen
    ADD CONSTRAINT shape_seen_pkey PRIMARY KEY (mailbox, addr, shape);


--
-- Name: shape_vec_pending shape_vec_pending_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shape_vec_pending
    ADD CONSTRAINT shape_vec_pending_pkey PRIMARY KEY (mailbox, mid);


--
-- Name: shape_vec shape_vec_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shape_vec
    ADD CONSTRAINT shape_vec_pkey PRIMARY KEY (mailbox, mid);


--
-- Name: shape_vec_v2 shape_vec_v2_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shape_vec_v2
    ADD CONSTRAINT shape_vec_v2_pkey PRIMARY KEY (mailbox, recipe_version, mid, input_digest);


--
-- Name: shared_campaigns shared_campaigns_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shared_campaigns
    ADD CONSTRAINT shared_campaigns_pkey PRIMARY KEY (ref);


--
-- Name: tactic_memory_call tactic_memory_call_dedupe_key_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory_call
    ADD CONSTRAINT tactic_memory_call_dedupe_key_key UNIQUE (dedupe_key);


--
-- Name: tactic_memory_call tactic_memory_call_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory_call
    ADD CONSTRAINT tactic_memory_call_pkey PRIMARY KEY (id);


--
-- Name: tactic_memory tactic_memory_mailbox_source_kind_source_ref_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory
    ADD CONSTRAINT tactic_memory_mailbox_source_kind_source_ref_key UNIQUE (mailbox, source_kind, source_ref);


--
-- Name: tactic_memory tactic_memory_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tactic_memory
    ADD CONSTRAINT tactic_memory_pkey PRIMARY KEY (id);


--
-- Name: thread_state thread_state_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.thread_state
    ADD CONSTRAINT thread_state_pkey PRIMARY KEY (mailbox, thread_root_mid);


--
-- Name: tier3_clawback_outbox tier3_clawback_outbox_mailbox_research_decision_id_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tier3_clawback_outbox
    ADD CONSTRAINT tier3_clawback_outbox_mailbox_research_decision_id_key UNIQUE (mailbox, research_decision_id);


--
-- Name: tier3_clawback_outbox tier3_clawback_outbox_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tier3_clawback_outbox
    ADD CONSTRAINT tier3_clawback_outbox_pkey PRIMARY KEY (clawback_id);


--
-- Name: verified_iban_receipt verified_iban_receipt_mailbox_from_addr_iban_source_message_key; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.verified_iban_receipt
    ADD CONSTRAINT verified_iban_receipt_mailbox_from_addr_iban_source_message_key UNIQUE (mailbox, from_addr, iban, source_message_id);


--
-- Name: verified_iban_receipt verified_iban_receipt_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.verified_iban_receipt
    ADD CONSTRAINT verified_iban_receipt_pkey PRIMARY KEY (receipt_id);


--
-- Name: vt_cache vt_cache_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.vt_cache
    ADD CONSTRAINT vt_cache_pkey PRIMARY KEY (mailbox, host);


--
-- Name: vt_counts vt_counts_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.vt_counts
    ADD CONSTRAINT vt_counts_pkey PRIMARY KEY (bucket);


--
-- Name: vt_metrics vt_metrics_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.vt_metrics
    ADD CONSTRAINT vt_metrics_pkey PRIMARY KEY (status);


--
-- Name: vt_quota_state vt_quota_state_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.vt_quota_state
    ADD CONSTRAINT vt_quota_state_pkey PRIMARY KEY (id);


--
-- Name: vt_requests vt_requests_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.vt_requests
    ADD CONSTRAINT vt_requests_pkey PRIMARY KEY (token);


--
-- Name: web_verify_cache web_verify_cache_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.web_verify_cache
    ADD CONSTRAINT web_verify_cache_pkey PRIMARY KEY (cache_key);


--
-- Name: web_verify_quota web_verify_quota_pkey; Type: CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.web_verify_quota
    ADD CONSTRAINT web_verify_quota_pkey PRIMARY KEY (mailbox, day);


--
-- Name: alerts_mailbox; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX alerts_mailbox ON dokimasia.alerts USING btree (mailbox, printed_at);


--
-- Name: alerts_pending; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX alerts_pending ON dokimasia.alerts USING btree (printed_at);


--
-- Name: auto_research_budget; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX auto_research_budget ON dokimasia.escalations USING btree (created_at) WHERE (auto_decision_id IS NOT NULL);


--
-- Name: auto_research_question; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX auto_research_question ON dokimasia.escalations USING btree (auto_decision_id) WHERE (auto_decision_id IS NOT NULL);


--
-- Name: campaign_observation_expiry; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX campaign_observation_expiry ON dokimasia.campaign_observations USING btree (observed_at);


--
-- Name: campaign_observation_ref; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX campaign_observation_ref ON dokimasia.campaign_observations USING btree (ref, mailbox);


--
-- Name: contact_addr; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX contact_addr ON dokimasia.contact USING btree (addr);


--
-- Name: contact_identity_graph_display_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX contact_identity_graph_display_idx ON dokimasia.contact_identity_graph USING btree (mailbox, display_name_norm) WHERE (display_name_norm <> ''::text);


--
-- Name: contact_identity_graph_domain_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX contact_identity_graph_domain_idx ON dokimasia.contact_identity_graph USING btree (mailbox, registrable_domain) WHERE (registrable_domain <> ''::text);


--
-- Name: decision_alert; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_alert ON dokimasia.decision USING btree (alert_id) WHERE (alert_id IS NOT NULL);


--
-- Name: decision_audit_one_flag_lowering; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_audit_one_flag_lowering ON dokimasia.decision_audit USING btree (mailbox, source_id) WHERE ((actor = 'dokimasia:flag-investigation'::text) AND (choice = 'lower_floor'::text));


--
-- Name: decision_manual_mailbox_id; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_manual_mailbox_id ON dokimasia.decision USING btree (mailbox, id);


--
-- Name: decision_notice_due; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX decision_notice_due ON dokimasia.decision USING btree (notice_due_at, mailbox) WHERE (notice_due_at IS NOT NULL);


--
-- Name: decision_notice_night_slot; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_notice_night_slot ON dokimasia.decision_notice_batch USING btree (recipient, quiet_until) WHERE (quiet_until IS NOT NULL);


--
-- Name: decision_notice_pending; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_notice_pending ON dokimasia.decision_notice_batch USING btree (recipient, kind, urgent) WHERE ((state = 'pending'::text) AND (quiet_until IS NULL));


--
-- Name: decision_notice_source_alert; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX decision_notice_source_alert ON dokimasia.decision_notice_batch USING btree (source_alert) WHERE (source_alert IS NOT NULL);


--
-- Name: decision_open; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX decision_open ON dokimasia.decision USING btree (mailbox, kind, published_at) WHERE (status = 'open'::text);


--
-- Name: decision_review_pattern; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX decision_review_pattern ON dokimasia.decision_review_result USING btree (mailbox, sender, profile_v, pattern_key, decided_at DESC, decision_id DESC) WHERE (outcome = 'learned'::text);


--
-- Name: escalation_mailbox_time; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX escalation_mailbox_time ON dokimasia.escalations USING btree (mailbox, created_at);


--
-- Name: escalations_pending; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX escalations_pending ON dokimasia.escalations USING btree (status);


--
-- Name: idx_investigator_job_queue; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_investigator_job_queue ON dokimasia.investigator_job USING btree (mailbox, status, created_at);


--
-- Name: idx_investigator_outbox_queue; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_investigator_outbox_queue ON dokimasia.investigator_outbox USING btree (mailbox, status, created_at);


--
-- Name: idx_investigator_trace_job; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_investigator_trace_job ON dokimasia.investigator_trace USING btree (job_id);


--
-- Name: idx_investigator_trace_mailbox_created; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_investigator_trace_mailbox_created ON dokimasia.investigator_trace USING btree (mailbox, created_at DESC);


--
-- Name: idx_sent_watch_alerts_mailbox_created; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_sent_watch_alerts_mailbox_created ON dokimasia.sent_watch_alerts USING btree (mailbox, created_at DESC);


--
-- Name: idx_sent_watch_events_in_reply_to; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_sent_watch_events_in_reply_to ON dokimasia.sent_watch_events USING btree (mailbox, in_reply_to) WHERE (in_reply_to <> ''::text);


--
-- Name: idx_sent_watch_events_mailbox_sent_at; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_sent_watch_events_mailbox_sent_at ON dokimasia.sent_watch_events USING btree (mailbox, sent_at DESC);


--
-- Name: idx_sent_watch_events_thread_root; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_sent_watch_events_thread_root ON dokimasia.sent_watch_events USING btree (mailbox, thread_root_mid) WHERE (thread_root_mid <> ''::text);


--
-- Name: idx_verified_iban_receipt_mailbox_status; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_verified_iban_receipt_mailbox_status ON dokimasia.verified_iban_receipt USING btree (mailbox, status, created_at DESC);


--
-- Name: idx_web_verify_cache_domain; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX idx_web_verify_cache_domain ON dokimasia.web_verify_cache USING btree (domain, checked_at DESC);


--
-- Name: ledger_bills_context; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX ledger_bills_context ON dokimasia.ledger_bills USING btree (mailbox, from_addr, payee, created_at);


--
-- Name: mail_mailbox_first_seen_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX mail_mailbox_first_seen_idx ON dokimasia.mail USING btree (mailbox, first_seen DESC) WHERE (status = 'classified'::text);


--
-- Name: mail_mailbox_mid; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX mail_mailbox_mid ON dokimasia.mail USING btree (mailbox, message_id);


--
-- Name: mail_mailbox_sender_time; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX mail_mailbox_sender_time ON dokimasia.mail USING btree (mailbox, from_addr, first_seen);


--
-- Name: mail_msgid; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX mail_msgid ON dokimasia.mail USING btree (message_id);


--
-- Name: msg_from_sent; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX msg_from_sent ON dokimasia.msg USING btree (from_addr, sent_at DESC);


--
-- Name: msg_recip_addr; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX msg_recip_addr ON dokimasia.msg_recip USING btree (addr, mid);


--
-- Name: msg_sent; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX msg_sent ON dokimasia.msg USING btree (sent_at DESC);


--
-- Name: msg_thread; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX msg_thread ON dokimasia.msg USING btree (thread);


--
-- Name: profile_action_auto_decision; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_action_auto_decision ON dokimasia.profile_action_outbox USING btree (decision_id) WHERE (version = 'profile_action_v1'::text);


--
-- Name: profile_action_auto_source; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_action_auto_source ON dokimasia.profile_action_outbox USING btree (source_key) WHERE (version = 'profile_action_v1'::text);


--
-- Name: profile_action_latest_policy; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_action_latest_policy ON dokimasia.profile_action_policy USING btree (mailbox, policy_id DESC);


--
-- Name: profile_action_one_correction; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_action_one_correction ON dokimasia.profile_action_outbox USING btree (original_action_id) WHERE (effective_action = 'restore_inbox'::text);


--
-- Name: profile_action_pending; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_action_pending ON dokimasia.profile_action_outbox USING btree (mailbox, action_id) WHERE (status = ANY (ARRAY['pending'::text, 'applying'::text, 'copy_verified'::text]));


--
-- Name: profile_action_spam_decision; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_action_spam_decision ON dokimasia.profile_action_outbox USING btree (decision_id) WHERE (effective_action = 'spam_to_junk'::text);


--
-- Name: profile_action_spam_source; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_action_spam_source ON dokimasia.profile_action_outbox USING btree (mailbox, manual_folder, manual_uidvalidity, manual_uid) WHERE (effective_action = 'spam_to_junk'::text);


--
-- Name: profile_behavior_event_observation; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_behavior_event_observation ON dokimasia.profile_behavior_event USING btree (mailbox, observation_id);


--
-- Name: profile_delivery_alias_exact; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE UNIQUE INDEX profile_delivery_alias_exact ON dokimasia.profile_delivery_alias USING btree (mailbox, folder, uidvalidity, uid, observation_id);


--
-- Name: profile_delivery_alias_observation; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_delivery_alias_observation ON dokimasia.profile_delivery_alias USING btree (mailbox, observation_id);


--
-- Name: profile_evidence_as_of; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_evidence_as_of ON dokimasia.profile_evidence USING btree (mailbox, available_at, source_at);


--
-- Name: profile_manual_block_anchor; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_manual_block_anchor ON dokimasia.profile_manual_block_reason USING btree (anchor);


--
-- Name: profile_manual_gate_latest; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_manual_gate_latest ON dokimasia.profile_manual_gate USING btree (mailbox, cohort DESC);


--
-- Name: profile_observation_exact; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_observation_exact ON dokimasia.profile_observation USING btree (mailbox, sender_digest, comparison_version, comparison_digest);


--
-- Name: profile_observation_latest; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_observation_latest ON dokimasia.profile_observation USING btree (mailbox, observation_id, snapshot_id DESC);


--
-- Name: profile_observation_parent; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX profile_observation_parent ON dokimasia.profile_observation USING btree (mailbox, mid_digest) WHERE (mid_digest IS NOT NULL);


--
-- Name: public_tactic_memory_vec_hnsw; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX public_tactic_memory_vec_hnsw ON dokimasia.public_tactic_memory USING hnsw (vec public.vector_cosine_ops) WHERE active;


--
-- Name: public_threat_host_active_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX public_threat_host_active_idx ON dokimasia.public_threat_host USING btree (host, feed) WHERE active;


--
-- Name: relation_call_v2_lane; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_call_v2_lane ON dokimasia.relation_call_v2 USING btree (lane, reserved_at);


--
-- Name: relation_msg_v2_mid; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_msg_v2_mid ON dokimasia.relation_msg_v2 USING btree (mailbox, mid);


--
-- Name: relation_msg_v2_parent; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_msg_v2_parent ON dokimasia.relation_msg_v2 USING btree (mailbox, parent);


--
-- Name: relation_msg_v2_peer; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_msg_v2_peer ON dokimasia.relation_msg_v2 USING btree (mailbox, peer, copy_at);


--
-- Name: relation_msg_v2_run; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_msg_v2_run ON dokimasia.relation_msg_v2 USING btree (run_id);


--
-- Name: relation_run_v2_latest; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_run_v2_latest ON dokimasia.relation_run_v2 USING btree (mailbox, folder, id DESC);


--
-- Name: relation_work_v2_due; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX relation_work_v2_due ON dokimasia.relation_work_v2 USING btree (lane, due, mailbox, item) WHERE (due IS NOT NULL);


--
-- Name: sender_infra_box_dom_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX sender_infra_box_dom_idx ON dokimasia.sender_infra USING btree (mailbox, registrable_domain);


--
-- Name: shape_vec_hnsw; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX shape_vec_hnsw ON dokimasia.shape_vec USING hnsw (vec public.vector_cosine_ops);


--
-- Name: shared_campaign_window; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX shared_campaign_window ON dokimasia.shared_campaigns USING btree (sender_domain, shape, anchored_at);


--
-- Name: tactic_memory_call_lane_time_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX tactic_memory_call_lane_time_idx ON dokimasia.tactic_memory_call USING btree (lane, reserved_at DESC);


--
-- Name: tactic_memory_mailbox_active_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX tactic_memory_mailbox_active_idx ON dokimasia.tactic_memory USING btree (mailbox, label) WHERE active;


--
-- Name: tactic_memory_vec_hnsw; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX tactic_memory_vec_hnsw ON dokimasia.tactic_memory USING hnsw (vec public.vector_cosine_ops) WHERE active;


--
-- Name: thread_state_subject_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX thread_state_subject_idx ON dokimasia.thread_state USING btree (mailbox, subject_key) WHERE (subject_key <> ''::text);


--
-- Name: tier3_clawback_outbox_pending_idx; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX tier3_clawback_outbox_pending_idx ON dokimasia.tier3_clawback_outbox USING btree (mailbox, clawback_id) WHERE (status = ANY (ARRAY['queued'::text, 'applying'::text]));


--
-- Name: vt_request_time; Type: INDEX; Schema: dokimasia; Owner: -
--

CREATE INDEX vt_request_time ON dokimasia.vt_requests USING btree (requested_at);


--
-- Name: card_action card_rejects_legacy_claim; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER card_rejects_legacy_claim BEFORE INSERT OR UPDATE OF used_at ON dokimasia.card_action FOR EACH ROW EXECUTE FUNCTION dokimasia.reject_legacy_card_claim();


--
-- Name: decision decision_audit_late_advice; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_audit_late_advice AFTER INSERT ON dokimasia.decision FOR EACH ROW WHEN ((new.status = 'withdrawn'::text)) EXECUTE FUNCTION dokimasia.audit_late_advice();


--
-- Name: decision decision_bind_research_advice; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_bind_research_advice BEFORE INSERT ON dokimasia.decision FOR EACH ROW WHEN ((new.kind = 'research'::text)) EXECUTE FUNCTION dokimasia.bind_research_advice();


--
-- Name: decision_notice_hours decision_notice_hours_validate_tz; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_notice_hours_validate_tz BEFORE INSERT OR UPDATE OF timezone ON dokimasia.decision_notice_hours FOR EACH ROW EXECUTE FUNCTION dokimasia.validate_decision_notice_timezone();


--
-- Name: decision decision_profile_answer_guard; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_profile_answer_guard BEFORE UPDATE OF status ON dokimasia.decision FOR EACH ROW EXECUTE FUNCTION dokimasia.require_profile_answer_context();


--
-- Name: decision decision_requires_review_result; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_requires_review_result BEFORE UPDATE OF status ON dokimasia.decision FOR EACH ROW WHEN (((old.status = 'open'::text) AND (new.status = 'answered'::text))) EXECUTE FUNCTION dokimasia.require_review_result();


--
-- Name: decision decision_research_completion; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_research_completion AFTER INSERT ON dokimasia.decision FOR EACH ROW WHEN ((new.kind = 'research'::text)) EXECUTE FUNCTION dokimasia.complete_published_research();


--
-- Name: decision decision_schedule_notice; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_schedule_notice BEFORE INSERT ON dokimasia.decision FOR EACH ROW EXECUTE FUNCTION dokimasia.schedule_decision_notice();


--
-- Name: decision decision_withdraw_child_advice; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER decision_withdraw_child_advice AFTER UPDATE OF status ON dokimasia.decision FOR EACH ROW WHEN (((old.status = 'open'::text) AND (new.kind = 'mail'::text) AND (new.status = ANY (ARRAY['answered'::text, 'expired'::text])))) EXECUTE FUNCTION dokimasia.withdraw_child_advice();


--
-- Name: escalations escalation_rejects_managed_legacy_verdict; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER escalation_rejects_managed_legacy_verdict BEFORE UPDATE OF tier3_verdict, tier3_action ON dokimasia.escalations FOR EACH ROW EXECUTE FUNCTION dokimasia.reject_managed_legacy_verdict();


--
-- Name: contact profile_clear_block_owner; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER profile_clear_block_owner BEFORE UPDATE ON dokimasia.contact FOR EACH ROW WHEN ((old.profile_block_owner IS NOT NULL)) EXECUTE FUNCTION dokimasia.profile_clear_block_owner();


--
-- Name: profile_manual_gate profile_manual_gate_lock; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER profile_manual_gate_lock BEFORE INSERT ON dokimasia.profile_manual_gate FOR EACH ROW EXECUTE FUNCTION dokimasia.profile_manual_gate_lock();


--
-- Name: relation_scope_v2 relation_scope_activation_v2; Type: TRIGGER; Schema: dokimasia; Owner: -
--

CREATE TRIGGER relation_scope_activation_v2 BEFORE UPDATE ON dokimasia.relation_scope_v2 FOR EACH ROW EXECUTE FUNCTION dokimasia.relation_activation_v2();


--
-- Name: contact contact_profile_block_owner_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.contact
    ADD CONSTRAINT contact_profile_block_owner_fkey FOREIGN KEY (profile_block_owner) REFERENCES dokimasia.profile_action_outbox(action_id);


--
-- Name: decision decision_advice_for_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_advice_for_fkey FOREIGN KEY (advice_for) REFERENCES dokimasia.decision(id);


--
-- Name: decision_audit decision_audit_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_audit
    ADD CONSTRAINT decision_audit_decision_id_fkey FOREIGN KEY (decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: decision_notice_member decision_notice_member_batch_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_notice_member
    ADD CONSTRAINT decision_notice_member_batch_id_fkey FOREIGN KEY (batch_id) REFERENCES dokimasia.decision_notice_batch(id);


--
-- Name: decision_notice_member decision_notice_member_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_notice_member
    ADD CONSTRAINT decision_notice_member_decision_id_fkey FOREIGN KEY (decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: decision decision_profile_source_fk; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision
    ADD CONSTRAINT decision_profile_source_fk FOREIGN KEY (mailbox, profile_source_key) REFERENCES dokimasia.profile_decision_source(mailbox, source_key);


--
-- Name: decision_review_result decision_review_result_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_review_result
    ADD CONSTRAINT decision_review_result_decision_id_fkey FOREIGN KEY (decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: decision_review_result decision_review_result_effect_ref_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.decision_review_result
    ADD CONSTRAINT decision_review_result_effect_ref_fkey FOREIGN KEY (effect_ref) REFERENCES dokimasia.card_action(nonce);


--
-- Name: escalations escalations_auto_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.escalations
    ADD CONSTRAINT escalations_auto_decision_id_fkey FOREIGN KEY (auto_decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: investigator_outbox investigator_outbox_job_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_outbox
    ADD CONSTRAINT investigator_outbox_job_id_fkey FOREIGN KEY (job_id) REFERENCES dokimasia.investigator_job(job_id) ON DELETE CASCADE;


--
-- Name: investigator_trace investigator_trace_job_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.investigator_trace
    ADD CONSTRAINT investigator_trace_job_id_fkey FOREIGN KEY (job_id) REFERENCES dokimasia.investigator_job(job_id) ON DELETE CASCADE;


--
-- Name: msg_copy msg_copy_mid_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.msg_copy
    ADD CONSTRAINT msg_copy_mid_fkey FOREIGN KEY (mid) REFERENCES dokimasia.msg(mid) ON DELETE CASCADE;


--
-- Name: msg_recip msg_recip_mid_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.msg_recip
    ADD CONSTRAINT msg_recip_mid_fkey FOREIGN KEY (mid) REFERENCES dokimasia.msg(mid) ON DELETE CASCADE;


--
-- Name: profile_action_outbox profile_action_decision_fk; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_decision_fk FOREIGN KEY (mailbox, decision_id) REFERENCES dokimasia.decision(mailbox, id);


--
-- Name: profile_action_event profile_action_event_action_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_event
    ADD CONSTRAINT profile_action_event_action_id_fkey FOREIGN KEY (action_id) REFERENCES dokimasia.profile_action_outbox(action_id);


--
-- Name: profile_action_grant profile_action_grant_mailbox_evidence_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant
    ADD CONSTRAINT profile_action_grant_mailbox_evidence_id_fkey FOREIGN KEY (mailbox, evidence_id) REFERENCES dokimasia.profile_evidence(mailbox, evidence_id);


--
-- Name: profile_action_grant profile_action_grant_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant
    ADD CONSTRAINT profile_action_grant_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_action_grant_stop profile_action_grant_stop_grant_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_grant_stop
    ADD CONSTRAINT profile_action_grant_stop_grant_id_fkey FOREIGN KEY (grant_id) REFERENCES dokimasia.profile_action_grant(grant_id);


--
-- Name: profile_action_outbox profile_action_original_fk; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_original_fk FOREIGN KEY (mailbox, original_action_id) REFERENCES dokimasia.profile_action_outbox(mailbox, action_id);


--
-- Name: profile_action_outbox profile_action_outbox_mailbox_decision_id_source_key_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_mailbox_decision_id_source_key_fkey FOREIGN KEY (mailbox, decision_id, source_key) REFERENCES dokimasia.decision(mailbox, id, profile_source_key);


--
-- Name: profile_action_outbox profile_action_outbox_mailbox_evidence_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_mailbox_evidence_id_fkey FOREIGN KEY (mailbox, evidence_id) REFERENCES dokimasia.profile_evidence(mailbox, evidence_id);


--
-- Name: profile_action_outbox profile_action_outbox_mailbox_grant_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_mailbox_grant_id_fkey FOREIGN KEY (mailbox, grant_id) REFERENCES dokimasia.profile_action_grant(mailbox, grant_id);


--
-- Name: profile_action_outbox profile_action_outbox_manual_effect_ref_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_manual_effect_ref_fkey FOREIGN KEY (manual_effect_ref) REFERENCES dokimasia.card_action(nonce);


--
-- Name: profile_action_outbox profile_action_outbox_policy_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_outbox
    ADD CONSTRAINT profile_action_outbox_policy_id_fkey FOREIGN KEY (policy_id) REFERENCES dokimasia.profile_action_policy(policy_id);


--
-- Name: profile_action_policy profile_action_policy_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_policy
    ADD CONSTRAINT profile_action_policy_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_action_receipt profile_action_receipt_action_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_action_receipt
    ADD CONSTRAINT profile_action_receipt_action_id_fkey FOREIGN KEY (action_id) REFERENCES dokimasia.profile_action_outbox(action_id);


--
-- Name: profile_answer_context profile_answer_context_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_answer_context
    ADD CONSTRAINT profile_answer_context_decision_id_fkey FOREIGN KEY (decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_evidence_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_evidence_id_fkey FOREIGN KEY (mailbox, evidence_id) REFERENCES dokimasia.profile_evidence(mailbox, evidence_id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_observation_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_observation_id_fkey FOREIGN KEY (mailbox, observation_id) REFERENCES dokimasia.profile_delivery(mailbox, observation_id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_observation_id_snapshot_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_observation_id_snapshot_id_fkey FOREIGN KEY (mailbox, observation_id, snapshot_id) REFERENCES dokimasia.profile_observation(mailbox, observation_id, snapshot_id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_poll_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_poll_id_fkey FOREIGN KEY (mailbox, poll_id) REFERENCES dokimasia.profile_behavior_poll(mailbox, poll_id);


--
-- Name: profile_behavior_event profile_behavior_event_mailbox_refers_to_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_mailbox_refers_to_fkey FOREIGN KEY (mailbox, refers_to) REFERENCES dokimasia.profile_behavior_event(mailbox, event_id);


--
-- Name: profile_behavior_pilot profile_behavior_pilot_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_pilot
    ADD CONSTRAINT profile_behavior_pilot_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_behavior_poll profile_behavior_poll_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_poll
    ADD CONSTRAINT profile_behavior_poll_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_behavior_shadow profile_behavior_shadow_mailbox_observation_id_snapshot_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_shadow
    ADD CONSTRAINT profile_behavior_shadow_mailbox_observation_id_snapshot_id_fkey FOREIGN KEY (mailbox, observation_id, snapshot_id) REFERENCES dokimasia.profile_observation(mailbox, observation_id, snapshot_id);


--
-- Name: profile_behavior_shadow profile_behavior_shadow_mailbox_poll_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_behavior_shadow
    ADD CONSTRAINT profile_behavior_shadow_mailbox_poll_id_fkey FOREIGN KEY (mailbox, poll_id) REFERENCES dokimasia.profile_behavior_poll(mailbox, poll_id);


--
-- Name: profile_decision_source profile_decision_source_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_decision_source profile_decision_source_mailbox_folder_uidvalidity_uid_obs_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_folder_uidvalidity_uid_obs_fkey FOREIGN KEY (mailbox, folder, uidvalidity, uid, observation_id) REFERENCES dokimasia.profile_delivery_alias(mailbox, folder, uidvalidity, uid, observation_id);


--
-- Name: profile_decision_source profile_decision_source_mailbox_observation_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_decision_source
    ADD CONSTRAINT profile_decision_source_mailbox_observation_id_fkey FOREIGN KEY (mailbox, observation_id) REFERENCES dokimasia.profile_delivery(mailbox, observation_id);


--
-- Name: profile_delivery_alias profile_delivery_alias_mailbox_observation_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery_alias
    ADD CONSTRAINT profile_delivery_alias_mailbox_observation_id_fkey FOREIGN KEY (mailbox, observation_id) REFERENCES dokimasia.profile_delivery(mailbox, observation_id);


--
-- Name: profile_delivery profile_delivery_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_delivery
    ADD CONSTRAINT profile_delivery_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_evidence profile_evidence_decision_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_decision_id_fkey FOREIGN KEY (decision_id) REFERENCES dokimasia.decision(id);


--
-- Name: profile_evidence profile_evidence_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_evidence profile_evidence_mailbox_observation_id_snapshot_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence
    ADD CONSTRAINT profile_evidence_mailbox_observation_id_snapshot_id_fkey FOREIGN KEY (mailbox, observation_id, snapshot_id) REFERENCES dokimasia.profile_observation(mailbox, observation_id, snapshot_id) DEFERRABLE;


--
-- Name: profile_evidence_stop profile_evidence_stop_mailbox_evidence_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence_stop
    ADD CONSTRAINT profile_evidence_stop_mailbox_evidence_id_fkey FOREIGN KEY (mailbox, evidence_id) REFERENCES dokimasia.profile_evidence(mailbox, evidence_id);


--
-- Name: profile_evidence_stop profile_evidence_stop_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_evidence_stop
    ADD CONSTRAINT profile_evidence_stop_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_manual_block_group profile_manual_block_group_mailbox_anchor_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_group
    ADD CONSTRAINT profile_manual_block_group_mailbox_anchor_fkey FOREIGN KEY (mailbox, anchor) REFERENCES dokimasia.profile_action_outbox(mailbox, action_id);


--
-- Name: profile_manual_block_reason profile_manual_block_reason_anchor_mailbox_sender_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_reason
    ADD CONSTRAINT profile_manual_block_reason_anchor_mailbox_sender_fkey FOREIGN KEY (anchor, mailbox, sender) REFERENCES dokimasia.profile_manual_block_group(anchor, mailbox, sender);


--
-- Name: profile_manual_block_reason profile_manual_block_reason_mailbox_action_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_block_reason
    ADD CONSTRAINT profile_manual_block_reason_mailbox_action_id_fkey FOREIGN KEY (mailbox, action_id) REFERENCES dokimasia.profile_action_outbox(mailbox, action_id);


--
-- Name: profile_manual_correction profile_manual_correction_mailbox_correction_action_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_correction
    ADD CONSTRAINT profile_manual_correction_mailbox_correction_action_id_fkey FOREIGN KEY (mailbox, correction_action_id) REFERENCES dokimasia.profile_action_outbox(mailbox, action_id);


--
-- Name: profile_manual_correction profile_manual_correction_mailbox_original_action_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_correction
    ADD CONSTRAINT profile_manual_correction_mailbox_original_action_id_fkey FOREIGN KEY (mailbox, original_action_id) REFERENCES dokimasia.profile_action_outbox(mailbox, action_id);


--
-- Name: profile_manual_gate profile_manual_gate_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_manual_gate
    ADD CONSTRAINT profile_manual_gate_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_match_shadow profile_match_shadow_mailbox_observation_id_snapshot_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_match_shadow
    ADD CONSTRAINT profile_match_shadow_mailbox_observation_id_snapshot_id_fkey FOREIGN KEY (mailbox, observation_id, snapshot_id) REFERENCES dokimasia.profile_observation(mailbox, observation_id, snapshot_id);


--
-- Name: profile_observation profile_observation_mailbox_observation_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_observation
    ADD CONSTRAINT profile_observation_mailbox_observation_id_fkey FOREIGN KEY (mailbox, observation_id) REFERENCES dokimasia.profile_delivery(mailbox, observation_id);


--
-- Name: profile_reconciliation profile_reconciliation_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_reconciliation
    ADD CONSTRAINT profile_reconciliation_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: profile_reconciliation profile_reconciliation_mailbox_observation_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_reconciliation
    ADD CONSTRAINT profile_reconciliation_mailbox_observation_id_fkey FOREIGN KEY (mailbox, observation_id) REFERENCES dokimasia.profile_delivery(mailbox, observation_id);


--
-- Name: profile_scope profile_scope_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_scope
    ADD CONSTRAINT profile_scope_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.mailbox(addr);


--
-- Name: profile_source_window profile_source_window_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.profile_source_window
    ADD CONSTRAINT profile_source_window_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.profile_scope(mailbox);


--
-- Name: relation_case_v2 relation_case_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_case_v2
    ADD CONSTRAINT relation_case_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: relation_corpus_item_v2 relation_corpus_item_v2_mailbox_recipe_version_mid_input_d_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_corpus_item_v2
    ADD CONSTRAINT relation_corpus_item_v2_mailbox_recipe_version_mid_input_d_fkey FOREIGN KEY (mailbox, recipe_version, mid, input_digest) REFERENCES dokimasia.shape_vec_v2(mailbox, recipe_version, mid, input_digest);


--
-- Name: relation_corpus_item_v2 relation_corpus_item_v2_run_id_recipe_version_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_corpus_item_v2
    ADD CONSTRAINT relation_corpus_item_v2_run_id_recipe_version_fkey FOREIGN KEY (run_id, recipe_version) REFERENCES dokimasia.relation_corpus_v2(run_id, recipe_version);


--
-- Name: relation_corpus_v2 relation_corpus_v2_run_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_corpus_v2
    ADD CONSTRAINT relation_corpus_v2_run_id_fkey FOREIGN KEY (run_id) REFERENCES dokimasia.relation_run_v2(id);


--
-- Name: relation_msg_v2 relation_msg_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_msg_v2
    ADD CONSTRAINT relation_msg_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: relation_msg_v2 relation_msg_v2_run_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_msg_v2
    ADD CONSTRAINT relation_msg_v2_run_id_fkey FOREIGN KEY (run_id) REFERENCES dokimasia.relation_run_v2(id);


--
-- Name: relation_run_v2 relation_run_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_run_v2
    ADD CONSTRAINT relation_run_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: relation_snapshot_v2 relation_snapshot_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_snapshot_v2
    ADD CONSTRAINT relation_snapshot_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: relation_work_v2 relation_work_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.relation_work_v2
    ADD CONSTRAINT relation_work_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: shape_vec_v2 shape_vec_v2_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.shape_vec_v2
    ADD CONSTRAINT shape_vec_v2_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.relation_scope_v2(mailbox);


--
-- Name: tier3_clawback_outbox tier3_clawback_outbox_mailbox_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.tier3_clawback_outbox
    ADD CONSTRAINT tier3_clawback_outbox_mailbox_fkey FOREIGN KEY (mailbox) REFERENCES dokimasia.mailbox(addr);


--
-- Name: verified_iban_receipt verified_iban_receipt_job_id_fkey; Type: FK CONSTRAINT; Schema: dokimasia; Owner: -
--

ALTER TABLE ONLY dokimasia.verified_iban_receipt
    ADD CONSTRAINT verified_iban_receipt_job_id_fkey FOREIGN KEY (job_id) REFERENCES dokimasia.investigator_job(job_id) ON DELETE SET NULL;


--
-- Name: decision; Type: ROW SECURITY; Schema: dokimasia; Owner: -
--

ALTER TABLE dokimasia.decision ENABLE ROW LEVEL SECURITY;

--
-- Name: decision decision_cards; Type: POLICY; Schema: dokimasia; Owner: -
--

CREATE POLICY decision_cards ON dokimasia.decision TO dokimasia_cards USING (true) WITH CHECK (true);


--
-- Name: decision decision_research; Type: POLICY; Schema: dokimasia; Owner: -
--

CREATE POLICY decision_research ON dokimasia.decision TO dokimasia_research_ready USING ((kind = 'research'::text)) WITH CHECK (((kind = 'research'::text) AND (status = ANY (ARRAY['open'::text, 'supporting'::text, 'withdrawn'::text]))));


--
-- Name: SCHEMA dokimasia; Type: ACL; Schema: -; Owner: -
--

GRANT USAGE ON SCHEMA dokimasia TO dokimasia_cards;
GRANT USAGE ON SCHEMA dokimasia TO dokimasia_research_ready;


--
-- Name: FUNCTION audit_late_advice(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.audit_late_advice() FROM PUBLIC;


--
-- Name: FUNCTION bind_research_advice(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.bind_research_advice() FROM PUBLIC;


--
-- Name: FUNCTION complete_published_research(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.complete_published_research() FROM PUBLIC;


--
-- Name: FUNCTION enqueue_profile_manual(p_id bigint, p_mailbox text, p_version integer, p_effect text, p_nonce text, p_cohort bigint, p_actor text); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.enqueue_profile_manual(p_id bigint, p_mailbox text, p_version integer, p_effect text, p_nonce text, p_cohort bigint, p_actor text) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.enqueue_profile_manual(p_id bigint, p_mailbox text, p_version integer, p_effect text, p_nonce text, p_cohort bigint, p_actor text) TO dokimasia_cards;


--
-- Name: FUNCTION expire_decisions(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.expire_decisions() FROM PUBLIC;


--
-- Name: FUNCTION legacy_research_answered(box text, case_id bigint); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.legacy_research_answered(box text, case_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.legacy_research_answered(box text, case_id bigint) TO dokimasia_research_ready;


--
-- Name: FUNCTION lock_decision_mail(box text, validity bigint, incident_uid bigint); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.lock_decision_mail(box text, validity bigint, incident_uid bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.lock_decision_mail(box text, validity bigint, incident_uid bigint) TO dokimasia_cards;


--
-- Name: FUNCTION lock_decision_research(box text, case_id bigint); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.lock_decision_research(box text, case_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.lock_decision_research(box text, case_id bigint) TO dokimasia_research_ready;
GRANT ALL ON FUNCTION dokimasia.lock_decision_research(box text, case_id bigint) TO dokimasia_cards;


--
-- Name: FUNCTION portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.portal_verify_payment_anchor(p_decision_id bigint, p_mailbox text, p_iban text, p_actor text) TO dokimasia_cards;


--
-- Name: FUNCTION reject_legacy_card_claim(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.reject_legacy_card_claim() FROM PUBLIC;


--
-- Name: FUNCTION reject_managed_legacy_verdict(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.reject_managed_legacy_verdict() FROM PUBLIC;


--
-- Name: FUNCTION require_profile_answer_context(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.require_profile_answer_context() FROM PUBLIC;


--
-- Name: FUNCTION require_review_result(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.require_review_result() FROM PUBLIC;


--
-- Name: FUNCTION research_has_review_question(box text, case_id bigint); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.research_has_review_question(box text, case_id bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.research_has_review_question(box text, case_id bigint) TO dokimasia_cards;
GRANT ALL ON FUNCTION dokimasia.research_has_review_question(box text, case_id bigint) TO dokimasia_research_ready;


--
-- Name: FUNCTION resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text) FROM PUBLIC;
GRANT ALL ON FUNCTION dokimasia.resolve_verified_iban_receipt(p_mailbox text, p_receipt_id bigint, p_action text, p_actor text) TO dokimasia_cards;


--
-- Name: FUNCTION schedule_decision_notice(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.schedule_decision_notice() FROM PUBLIC;


--
-- Name: FUNCTION transition_decision_rollout(expected text, next_phase text); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.transition_decision_rollout(expected text, next_phase text) FROM PUBLIC;


--
-- Name: FUNCTION validate_decision_notice_timezone(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.validate_decision_notice_timezone() FROM PUBLIC;


--
-- Name: FUNCTION withdraw_child_advice(); Type: ACL; Schema: dokimasia; Owner: -
--

REVOKE ALL ON FUNCTION dokimasia.withdraw_child_advice() FROM PUBLIC;


--
-- Name: COLUMN alerts.created_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(created_at) ON TABLE dokimasia.alerts TO dokimasia_cards;


--
-- Name: COLUMN alerts.kind; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(kind) ON TABLE dokimasia.alerts TO dokimasia_cards;


--
-- Name: COLUMN alerts.text; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(text) ON TABLE dokimasia.alerts TO dokimasia_cards;


--
-- Name: COLUMN alerts.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(mailbox) ON TABLE dokimasia.alerts TO dokimasia_cards;


--
-- Name: SEQUENCE alerts_id_seq; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT USAGE ON SEQUENCE dokimasia.alerts_id_seq TO dokimasia_cards;


--
-- Name: TABLE card_action; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE dokimasia.card_action TO dokimasia_cards;


--
-- Name: TABLE contact; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(mailbox) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.addr; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(addr) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.dom; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(dom) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.kind; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(kind),UPDATE(kind) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.kind_source; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(kind_source),UPDATE(kind_source) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.approved_by; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(approved_by),UPDATE(approved_by) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.approved_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(approved_at),UPDATE(approved_at) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.first_seen; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(first_seen) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: COLUMN contact.last_seen; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(last_seen) ON TABLE dokimasia.contact TO dokimasia_cards;


--
-- Name: TABLE contact_identity_graph; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.contact_identity_graph TO dokimasia_cards;


--
-- Name: TABLE decision; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision TO dokimasia_cards;
GRANT SELECT ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(mailbox) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.kind; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(kind) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.source_id; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(source_id) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.source_version; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(source_version) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.source_digest; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(source_digest) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.alert_id; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(alert_id) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.source_folder; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(source_folder) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.published_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(published_at) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.deadline; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(deadline) ON TABLE dokimasia.decision TO dokimasia_research_ready;


--
-- Name: COLUMN decision.status; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(status) ON TABLE dokimasia.decision TO dokimasia_cards;


--
-- Name: COLUMN decision.answered_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(answered_at) ON TABLE dokimasia.decision TO dokimasia_cards;


--
-- Name: COLUMN decision.choice; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(choice) ON TABLE dokimasia.decision TO dokimasia_cards;


--
-- Name: COLUMN decision.effect_ref; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(effect_ref) ON TABLE dokimasia.decision TO dokimasia_cards;


--
-- Name: TABLE decision_audit; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT ON TABLE dokimasia.decision_audit TO dokimasia_cards;


--
-- Name: COLUMN mail.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(mailbox) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.uidvalidity; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(uidvalidity) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.uid; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(uid) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.message_id; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(message_id) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.from_addr; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(from_addr) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.subject; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(subject) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: COLUMN mail.status; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(status) ON TABLE dokimasia.mail TO dokimasia_cards;


--
-- Name: TABLE decision_mail_explanation; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision_mail_explanation TO dokimasia_cards;


--
-- Name: TABLE decision_open_queue; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision_open_queue TO dokimasia_cards;


--
-- Name: TABLE escalations; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.created_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(created_at) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(mailbox),INSERT(mailbox) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.message_id; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(message_id),INSERT(message_id) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.from_addr; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(from_addr) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.trigger_reasons; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(trigger_reasons) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.status; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(status),INSERT(status),UPDATE(status) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.dossier; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(dossier) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.tier3_verdict; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(tier3_verdict) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.tier3_action; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(tier3_action) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: COLUMN escalations.investigated_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT UPDATE(investigated_at) ON TABLE dokimasia.escalations TO dokimasia_cards;


--
-- Name: TABLE decision_review_source; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision_review_source TO dokimasia_cards;


--
-- Name: TABLE research_ready; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.research_ready TO dokimasia_cards;
GRANT SELECT,INSERT ON TABLE dokimasia.research_ready TO dokimasia_research_ready;


--
-- Name: TABLE decision_review_advice; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision_review_advice TO dokimasia_cards;


--
-- Name: TABLE decision_review_result; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT,INSERT ON TABLE dokimasia.decision_review_result TO dokimasia_cards;


--
-- Name: TABLE decision_rollout; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.decision_rollout TO dokimasia_cards;
GRANT SELECT ON TABLE dokimasia.decision_rollout TO dokimasia_research_ready;


--
-- Name: SEQUENCE escalations_id_seq; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT USAGE ON SEQUENCE dokimasia.escalations_id_seq TO dokimasia_cards;


--
-- Name: TABLE flag_dashboard; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.flag_dashboard TO dokimasia_cards;


--
-- Name: TABLE ledger_novelty_ok; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT,INSERT,UPDATE ON TABLE dokimasia.ledger_novelty_ok TO dokimasia_cards;


--
-- Name: TABLE ledger_reputation; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(mailbox) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.key_type; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(key_type) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.key; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(key) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.verdict; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(verdict),UPDATE(verdict) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.stage; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(stage),UPDATE(stage) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.action; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(action),UPDATE(action) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.dossier; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(dossier),UPDATE(dossier) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: COLUMN ledger_reputation.updated_at; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT INSERT(updated_at),UPDATE(updated_at) ON TABLE dokimasia.ledger_reputation TO dokimasia_cards;


--
-- Name: TABLE mailbox_profile; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.mailbox_profile TO dokimasia_cards;


--
-- Name: TABLE meta; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT,INSERT ON TABLE dokimasia.meta TO dokimasia_cards;


--
-- Name: TABLE portal_a2a_usage; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_a2a_usage TO dokimasia_cards;


--
-- Name: TABLE portal_agent_telemetry; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_agent_telemetry TO dokimasia_cards;


--
-- Name: TABLE portal_behavior_readiness; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_behavior_readiness TO dokimasia_cards;


--
-- Name: TABLE portal_decision_mailclient_state; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_decision_mailclient_state TO dokimasia_cards;


--
-- Name: TABLE portal_intel_cache_stats; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_intel_cache_stats TO dokimasia_cards;


--
-- Name: TABLE portal_investigator_outbox_stats; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_investigator_outbox_stats TO dokimasia_cards;


--
-- Name: TABLE portal_investigator_runs; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_investigator_runs TO dokimasia_cards;


--
-- Name: TABLE portal_mail_stream; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_mail_stream TO dokimasia_cards;


--
-- Name: TABLE portal_payment_anchor_candidate; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_payment_anchor_candidate TO dokimasia_cards;


--
-- Name: TABLE portal_payment_anchors; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_payment_anchors TO dokimasia_cards;


--
-- Name: TABLE portal_sent_watch_alerts; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_sent_watch_alerts TO dokimasia_cards;


--
-- Name: TABLE portal_sent_watch_status; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_sent_watch_status TO dokimasia_cards;


--
-- Name: TABLE portal_tactic_memory; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_tactic_memory TO dokimasia_cards;


--
-- Name: TABLE portal_verified_iban_receipts; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.portal_verified_iban_receipts TO dokimasia_cards;


--
-- Name: TABLE profile_answer_context; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT,INSERT ON TABLE dokimasia.profile_answer_context TO dokimasia_cards;


--
-- Name: TABLE profile_answer_policy; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.profile_answer_policy TO dokimasia_cards;


--
-- Name: TABLE profile_backfill_state; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.profile_backfill_state TO dokimasia_cards;


--
-- Name: TABLE profile_decision_portal; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.profile_decision_portal TO dokimasia_cards;


--
-- Name: TABLE profile_manual_portal; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.profile_manual_portal TO dokimasia_cards;


--
-- Name: TABLE profile_manual_source; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.profile_manual_source TO dokimasia_cards;


--
-- Name: TABLE public_feed_sync; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.public_feed_sync TO dokimasia_cards;


--
-- Name: TABLE public_tactic_memory; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.public_tactic_memory TO dokimasia_cards;


--
-- Name: TABLE public_threat_host; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.public_threat_host TO dokimasia_cards;


--
-- Name: TABLE rdap_cache; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.rdap_cache TO dokimasia_cards;


--
-- Name: TABLE relation_case_v2; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.relation_case_v2 TO dokimasia_cards;


--
-- Name: TABLE relation_run_v2; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.relation_run_v2 TO dokimasia_cards;


--
-- Name: TABLE relation_scope_v2; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.relation_scope_v2 TO dokimasia_cards;


--
-- Name: TABLE relation_snapshot_v2; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.relation_snapshot_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.mailbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(mailbox) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.lane; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(lane) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.item; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(item) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.revision; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(revision) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.done_revision; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(done_revision) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: COLUMN relation_work_v2.due; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT(due) ON TABLE dokimasia.relation_work_v2 TO dokimasia_cards;


--
-- Name: TABLE sender_infra; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.sender_infra TO dokimasia_cards;


--
-- Name: TABLE sender_style_profile; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.sender_style_profile TO dokimasia_cards;


--
-- Name: TABLE thread_state; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.thread_state TO dokimasia_cards;


--
-- Name: TABLE tier3_clawback_outbox; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT SELECT ON TABLE dokimasia.tier3_clawback_outbox TO dokimasia_cards;
GRANT SELECT,INSERT ON TABLE dokimasia.tier3_clawback_outbox TO dokimasia_research_ready;


--
-- Name: SEQUENCE tier3_clawback_outbox_clawback_id_seq; Type: ACL; Schema: dokimasia; Owner: -
--

GRANT USAGE ON SEQUENCE dokimasia.tier3_clawback_outbox_clawback_id_seq TO dokimasia_research_ready;


--
--


-- Least-privilege sent_watch grants when optional dokimasia_writer role exists.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_writer') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE
            ON dokimasia.sent_watch_state,
               dokimasia.sent_watch_events,
               dokimasia.sent_watch_alerts
            TO dokimasia_writer;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA dokimasia TO dokimasia_writer;
    END IF;
END $$;

-- Restore standard Dokimasia search_path on this session.
SET search_path = dokimasia, public;

-- Seed singleton configuration rows for fresh v1.0.0 installations.
INSERT INTO dokimasia.decision_notice_hours DEFAULT VALUES ON CONFLICT DO NOTHING;
INSERT INTO dokimasia.decision_rollout (phase, cutover_at)
VALUES ('active', clock_timestamp())
ON CONFLICT (singleton) DO NOTHING;
