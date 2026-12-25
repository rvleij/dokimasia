-- main.process_uid passes the current shared worker DSN to relation_live.capture.
-- Do not copy these database-wide reads to the future per-mailbox login template.
-- Those roles need mailbox isolation and a shared quota before live matching.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_worker') THEN
        -- prepare() and match() need the active Inbox generation, never sent_folder.
        -- 026 already covers collect and mailbox. 025 covers vector reads.
        GRANT SELECT (live_nn, activated_at)
            ON dokimasia.relation_scope_v2 TO dokimasia_worker;
        GRANT SELECT (id, mailbox, folder, period, uidvalidity, scan_start, measure_start, state)
            ON dokimasia.relation_run_v2 TO dokimasia_worker;
        GRANT SELECT (mailbox, folder, uidvalidity, uid, run_id, mid, observed_at, intent, features)
            ON dokimasia.relation_msg_v2 TO dokimasia_worker;
        GRANT SELECT (run_id, recipe_version, published_at, coverage)
            ON dokimasia.relation_corpus_v2 TO dokimasia_worker;
        GRANT SELECT (run_id, mailbox, recipe_version, mid, input_digest, shape)
            ON dokimasia.relation_corpus_item_v2 TO dokimasia_worker;

        -- Check for a terminal case by key and append the first outcome.
        GRANT SELECT (mailbox, uidvalidity, uid, definition_version),
              INSERT (mailbox, uidvalidity, uid, definition_version, source_digest, claim)
            ON dokimasia.relation_case_v2 TO dokimasia_worker;

        -- All live calls share one budget. Workers cannot book offline work,
        -- change timestamps or keys, or overwrite completed reservations.
        ALTER TABLE dokimasia.relation_call_v2 ENABLE ROW LEVEL SECURITY;
        DROP POLICY IF EXISTS live_call_read ON dokimasia.relation_call_v2;
        CREATE POLICY live_call_read ON dokimasia.relation_call_v2
            FOR SELECT TO dokimasia_worker USING (lane = 'live');
        DROP POLICY IF EXISTS live_call_reserve ON dokimasia.relation_call_v2;
        CREATE POLICY live_call_reserve ON dokimasia.relation_call_v2
            FOR INSERT TO dokimasia_worker WITH CHECK (lane = 'live');
        DROP POLICY IF EXISTS live_call_finish ON dokimasia.relation_call_v2;
        CREATE POLICY live_call_finish ON dokimasia.relation_call_v2
            FOR UPDATE TO dokimasia_worker USING (lane = 'live' AND result IS NULL)
            WITH CHECK (lane = 'live' AND result IS NOT NULL);
        -- ON CONFLICT (live_key) requires SELECT on the deduplication key.
        GRANT SELECT (id, lane, live_key, reserved_at, result),
              INSERT (lane, live_key), UPDATE (result, input_tokens, output_tokens)
            ON dokimasia.relation_call_v2 TO dokimasia_worker;

        -- Preserve the existing Ops permissions for offline jobs and usage reporting.
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
            DROP POLICY IF EXISTS relation_calls_ops ON dokimasia.relation_call_v2;
            CREATE POLICY relation_calls_ops ON dokimasia.relation_call_v2
                FOR ALL TO dokimasia_ops USING (true) WITH CHECK (true);
        END IF;
    END IF;
END $$;
