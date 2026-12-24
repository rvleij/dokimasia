-- 022-runtime-db-roles-decision-rls.sql
-- Add missing row-level security policies on dokimasia.decision for the
-- least-privilege runtime DB roles introduced in 018-runtime-db-roles.sql
-- (dokimasia_worker, dokimasia_ops, dokimasia_monitor) and grant EXECUTE on
-- dokimasia.expire_decisions() to dokimasia_ops (used by decision_notices).
--
-- Safe to run on fresh databases (after 001..021) and safe to re-run idempotently.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_worker') THEN
        DROP POLICY IF EXISTS decision_worker ON dokimasia.decision;
        CREATE POLICY decision_worker ON dokimasia.decision
            FOR ALL TO dokimasia_worker USING (true) WITH CHECK (true);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        DROP POLICY IF EXISTS decision_ops ON dokimasia.decision;
        CREATE POLICY decision_ops ON dokimasia.decision
            FOR ALL TO dokimasia_ops USING (true) WITH CHECK (true);
        GRANT EXECUTE ON FUNCTION dokimasia.expire_decisions() TO dokimasia_ops;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_monitor') THEN
        DROP POLICY IF EXISTS decision_monitor ON dokimasia.decision;
        CREATE POLICY decision_monitor ON dokimasia.decision
            FOR SELECT TO dokimasia_monitor USING (true);
    END IF;
END $$;
