-- Run with ON_ERROR_STOP=1 against a disposable database with migrations 001-004.
BEGIN;
SELECT * FROM dokimasia.transition_decision_rollout('legacy','sealed');
SELECT * FROM dokimasia.transition_decision_rollout('sealed','active');
-- A pre-pause open decision is permitted to remain open.
INSERT INTO dokimasia.decision(mailbox,kind,source_id,source_version,source_digest,alert_id,published_at,deadline)
SELECT 'robin@example.com','mail','1:1',1,'TEST',1, cutover_at, cutover_at + interval '1 day'
FROM dokimasia.decision_rollout;
SELECT * FROM dokimasia.transition_decision_rollout('active','paused');
DO $$
DECLARE
    before_resume dokimasia.decision_rollout%ROWTYPE;
    resumed record;
BEGIN
    SELECT * INTO STRICT before_resume FROM dokimasia.decision_rollout;
    IF has_function_privilege('dokimasia_cards', 'dokimasia.transition_decision_rollout(text,text)', 'EXECUTE')
       OR has_function_privilege('dokimasia_research_ready', 'dokimasia.transition_decision_rollout(text,text)', 'EXECUTE') THEN
        RAISE EXCEPTION 'unexpected resume privilege';
    END IF;
    BEGIN
        INSERT INTO dokimasia.decision_notice_batch(id,recipient,kind,body)
        VALUES (gen_random_uuid(),'robin','mail','TEST');
        PERFORM * FROM dokimasia.transition_decision_rollout('paused','active');
        RAISE EXCEPTION 'expected pending batch rejection';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'decision rollout resume refused: pending notice batch' THEN RAISE; END IF;
        RAISE NOTICE 'pending: %', SQLERRM;
    END;
    BEGIN
        INSERT INTO dokimasia.decision(mailbox,kind,source_id,source_version,source_digest,alert_id,published_at,deadline)
        VALUES ('robin@example.com','mail','1:2',1,'TEST',2,clock_timestamp(),clock_timestamp()+interval '1 day');
        PERFORM * FROM dokimasia.transition_decision_rollout('paused','active');
        RAISE EXCEPTION 'expected open decision rejection';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'decision rollout resume refused: open decision created during pause' THEN RAISE; END IF;
        RAISE NOTICE 'open: %', SQLERRM;
    END;
    IF (SELECT to_jsonb(r) FROM dokimasia.decision_rollout r) IS DISTINCT FROM to_jsonb(before_resume)
       OR EXISTS (SELECT 1 FROM dokimasia.decision_rollout_resume_audit) THEN
        RAISE EXCEPTION 'refusal changed gate or wrote audit';
    END IF;
    SELECT * INTO STRICT resumed FROM dokimasia.transition_decision_rollout('paused','active');
    IF resumed.phase <> 'active' OR resumed.cutover_at IS DISTINCT FROM before_resume.cutover_at
       OR resumed.changed_at <= before_resume.changed_at OR NOT EXISTS (
        SELECT 1 FROM dokimasia.decision_rollout_resume_audit a
        WHERE a.paused_at=before_resume.changed_at AND a.resumed_at=resumed.changed_at
          AND a.cutover_at=resumed.cutover_at AND a.actor=current_user AND a.reason <> '') THEN
        RAISE EXCEPTION 'resume or audit invariant broken';
    END IF;
    BEGIN
        PERFORM * FROM dokimasia.transition_decision_rollout('paused','active');
        RAISE EXCEPTION 'expected stale phase rejection';
    EXCEPTION WHEN raise_exception THEN
        IF SQLERRM <> 'decision rollout does not match expected phase' THEN RAISE; END IF;
        RAISE NOTICE 'stale: %', SQLERRM;
    END;
END;
$$;
ROLLBACK;
