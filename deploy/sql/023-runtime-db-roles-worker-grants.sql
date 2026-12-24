-- Profile intake, Stage 2 and decision alerts lock the source mail.
-- Legacy feedback ingestion checks for an existing review before applying a verdict.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_worker') THEN
        GRANT EXECUTE ON FUNCTION dokimasia.lock_decision_mail(text, bigint, bigint) TO dokimasia_worker;
        GRANT EXECUTE ON FUNCTION dokimasia.research_has_review_question(text, bigint) TO dokimasia_worker;
    END IF;
END $$;
