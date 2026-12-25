-- Let an enrolled collector lock its enrollment without making enrollment
-- writable. Use the authenticated login even inside SECURITY DEFINER.
CREATE OR REPLACE FUNCTION dokimasia.relation_collection_scope(p_mailbox text, p_exclusive boolean)
RETURNS TABLE (activated_at timestamptz, sent_folder text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF session_user <> current_user AND NOT dokimasia.rls_mailbox_allowed(p_mailbox) THEN
        RETURN;
    END IF;
    IF p_exclusive THEN
        RETURN QUERY SELECT s.activated_at, s.sent_folder FROM dokimasia.relation_scope_v2 s
            WHERE s.mailbox = p_mailbox AND s.collect FOR UPDATE;
    ELSE
        RETURN QUERY SELECT s.activated_at, s.sent_folder FROM dokimasia.relation_scope_v2 s
            WHERE s.mailbox = p_mailbox AND s.collect FOR SHARE;
    END IF;
END $$;
REVOKE ALL ON FUNCTION dokimasia.relation_collection_scope(text,boolean) FROM PUBLIC;

-- Project only the queue inputs for a published round. Workers cannot query
-- arbitrary peer/parent columns or the offline model's private fields.
CREATE OR REPLACE FUNCTION dokimasia.relation_collection_work(p_mailbox text, p_run bigint)
RETURNS TABLE (peer text, mid text, label_state text, failure text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT DISTINCT o.peer, f.mid, f.label_state, f.failure
    FROM dokimasia.relation_run_v2 r
    JOIN dokimasia.relation_msg_v2 f ON f.run_id = r.id AND f.mailbox = r.mailbox
    LEFT JOIN dokimasia.relation_msg_v2 o ON o.mailbox = f.mailbox AND (o.mid = f.mid OR o.parent = f.mid)
    WHERE r.id = p_run AND r.mailbox = p_mailbox AND r.state = 'complete'
      AND (session_user = current_user OR dokimasia.rls_mailbox_allowed(p_mailbox))
$$;
REVOKE ALL ON FUNCTION dokimasia.relation_collection_work(text,bigint) FROM PUBLIC;

-- A resume only needs the candidate list for the latest open round.
CREATE OR REPLACE FUNCTION dokimasia.relation_collection_candidates(p_mailbox text, p_folder text, p_run bigint)
RETURNS bigint[] LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT CASE WHEN r.state = 'open' AND r.id = p_run AND EXISTS (
        SELECT 1 FROM dokimasia.relation_scope_v2 s WHERE s.mailbox = r.mailbox
        AND s.collect AND s.activated_at <= r.scan_start
    ) THEN r.candidate_uids END
    FROM dokimasia.relation_run_v2 r
    WHERE r.mailbox = p_mailbox AND r.folder = p_folder
      AND (session_user = current_user OR dokimasia.rls_mailbox_allowed(p_mailbox))
    ORDER BY r.id DESC LIMIT 1
$$;
REVOKE ALL ON FUNCTION dokimasia.relation_collection_candidates(text,text,bigint) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION dokimasia.relation_collection_candidates(text,text,bigint),
    dokimasia.relation_collection_scope(text,boolean),
    dokimasia.relation_collection_work(text,bigint) TO dokimasia_worker, dokimasia_mailbox_worker_base;

GRANT SELECT (source, ceiling_uid, candidates),
      INSERT (mailbox, folder, source, period, uidvalidity, floor_uid, ceiling_uid, scan_start,
              measure_start, state, ended_at, candidates, reason, candidate_uids),
      UPDATE (state, ended_at, reason)
    ON dokimasia.relation_run_v2 TO dokimasia_worker, dokimasia_mailbox_worker_base;
GRANT INSERT (mailbox, folder, uidvalidity, run_id, uid, mid, copy_at, peer, parent, root,
              failure, fingerprint, features, label_state, intent, shape, provenance)
    ON dokimasia.relation_msg_v2 TO dokimasia_worker, dokimasia_mailbox_worker_base;

-- Additional constraints on top of 028's mailbox policies. A collector can
-- start a round, append its candidate facts, and close it once.
DROP POLICY IF EXISTS collector_start ON dokimasia.relation_run_v2;
CREATE POLICY collector_start ON dokimasia.relation_run_v2 AS RESTRICTIVE
    FOR INSERT TO dokimasia_worker, dokimasia_mailbox_worker_base
    WITH CHECK (state IN ('anchor','open','gap') AND EXISTS (
        SELECT 1 FROM dokimasia.relation_scope_v2 s WHERE s.mailbox = relation_run_v2.mailbox
        AND s.collect AND s.activated_at <= relation_run_v2.scan_start));
DROP POLICY IF EXISTS collector_close ON dokimasia.relation_run_v2;
CREATE POLICY collector_close ON dokimasia.relation_run_v2 AS RESTRICTIVE
    FOR UPDATE TO dokimasia_worker, dokimasia_mailbox_worker_base
    USING (state = 'open') WITH CHECK (
        state = 'gap' OR (state = 'complete' AND
            dokimasia.relation_collection_candidates(mailbox, folder, id) IS NOT NULL AND
            candidates = (SELECT count(*) FROM dokimasia.relation_msg_v2 f WHERE f.run_id = relation_run_v2.id))
    );
DROP POLICY IF EXISTS collector_record ON dokimasia.relation_msg_v2;
CREATE POLICY collector_record ON dokimasia.relation_msg_v2 AS RESTRICTIVE
    FOR INSERT TO dokimasia_worker, dokimasia_mailbox_worker_base
    WITH CHECK (EXISTS (
        SELECT 1 FROM dokimasia.relation_run_v2 r WHERE r.id = relation_msg_v2.run_id
        AND r.mailbox = relation_msg_v2.mailbox AND r.folder = relation_msg_v2.folder
        AND r.uidvalidity = relation_msg_v2.uidvalidity AND r.state = 'open'
        AND relation_msg_v2.uid = ANY(dokimasia.relation_collection_candidates(r.mailbox, r.folder, r.id))));
