-- Non-owner harvest and label writers skip DDL. Keep the historical
-- BaselineWriter projection, using the caller's access to contact.
CREATE OR REPLACE VIEW dokimasia.rel_effective
WITH (security_invoker = true) AS
SELECT mailbox, addr, in_n, out_n, in_junk, in_trash,
       (out_n > 0) AS replied, last_seen
FROM dokimasia.contact;

REVOKE ALL ON dokimasia.rel_effective FROM PUBLIC;

DO $$
DECLARE
    reader text;
BEGIN
    FOREACH reader IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base', 'dokimasia_ops'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = reader) THEN
            -- Baseline.lookup, lookup_domain_relation and LabelWriter.rel_counts.
            EXECUTE format('GRANT SELECT ON dokimasia.rel_effective TO %I', reader);
            IF reader <> 'dokimasia_ops' THEN
                -- The worker checks enrollment before deciding which baseline to read.
                EXECUTE format('GRANT SELECT (mailbox, collect, shapes, replies, starts)
                                ON dokimasia.relation_scope_v2 TO %I', reader);
                EXECUTE format('GRANT SELECT (mailbox, addr, revision, claims)
                                ON dokimasia.relation_snapshot_v2 TO %I', reader);
            END IF;
        END IF;
    END LOOP;
END $$;
