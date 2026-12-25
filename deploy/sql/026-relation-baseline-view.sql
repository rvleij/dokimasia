-- Non-owner harvest and label writers skip DDL. Keep the historical
-- BaselineWriter projection, using the caller's access to contact.
CREATE OR REPLACE VIEW dokimasia.rel_effective
WITH (security_invoker = true) AS
SELECT mailbox, addr, in_n, out_n, in_junk, in_trash,
       (out_n > 0) AS replied, last_seen
FROM dokimasia.contact;

REVOKE ALL ON dokimasia.rel_effective FROM PUBLIC;

-- A populated baseline run must prune empty recipient rows. This separate,
-- automatically updatable view uses owner privileges for the filtered DELETE.
-- Ops has no DELETE on contact itself or on the read-only history view.
CREATE OR REPLACE VIEW dokimasia.contact_harvest_cleanup AS
SELECT mailbox, addr FROM dokimasia.contact
WHERE kind_source = 'harvest' AND kind = 'onbekend'
  AND approved_by IS NULL AND approved_at IS NULL AND profile_block_owner IS NULL
  AND in_n = 0 AND out_n = 0 AND in_junk = 0 AND in_trash = 0;

REVOKE ALL ON dokimasia.contact_harvest_cleanup FROM PUBLIC;

DO $$
DECLARE
    reader text;
BEGIN
    FOREACH reader IN ARRAY ARRAY['dokimasia_worker', 'dokimasia_mailbox_worker_base', 'dokimasia_ops'] LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = reader) THEN
            -- Baseline.lookup, lookup_domain_relation and LabelWriter.rel_counts.
            EXECUTE format('GRANT SELECT ON dokimasia.rel_effective TO %I', reader);
            IF reader = 'dokimasia_ops' THEN
                GRANT SELECT, DELETE ON dokimasia.contact_harvest_cleanup TO dokimasia_ops;
            ELSE
                -- The worker checks enrollment before deciding which baseline to read.
                EXECUTE format('GRANT SELECT (mailbox, collect, shapes, replies, starts)
                                ON dokimasia.relation_scope_v2 TO %I', reader);
                EXECUTE format('GRANT SELECT (mailbox, addr, revision, claims)
                                ON dokimasia.relation_snapshot_v2 TO %I', reader);
            END IF;
        END IF;
    END LOOP;
END $$;
