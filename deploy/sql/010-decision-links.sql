-- A decision may have several independent requests. Pair each card intent
-- with its exact audit entry, never by order, sender, Message-ID or timestamp.
-- Old writers leave these nullable. No FK from a durable receipt to telemetry.
ALTER TABLE dokimasia.card_action ADD COLUMN IF NOT EXISTS card_link uuid;
ALTER TABLE dokimasia.decision_audit ADD COLUMN IF NOT EXISTS card_link uuid;
ALTER TABLE dokimasia.analysis_run ADD COLUMN IF NOT EXISTS card_link uuid,
    ADD COLUMN IF NOT EXISTS profile_action_id bigint;
CREATE UNIQUE INDEX IF NOT EXISTS card_action_link ON dokimasia.card_action(card_link)
    WHERE card_link IS NOT NULL;
CREATE UNIQUE INDEX IF NOT EXISTS decision_audit_link ON dokimasia.decision_audit(card_link)
    WHERE card_link IS NOT NULL;
CREATE INDEX IF NOT EXISTS decision_audit_spam ON dokimasia.decision_audit(decision_id)
    WHERE choice='review_spam';

-- Keep the 009 projection and its shape. A human Junk correction is recorded
-- in the manual outbox, not decision_audit. Give it a disjoint sequence key.
CREATE OR REPLACE VIEW dokimasia.portal_analysis_decisions WITH (security_barrier=true) AS
SELECT m.id AS ref, m.mailbox, a.occurred_at, a.id AS seq,
    CASE WHEN a.choice IN ('review_valid','review_valid_anchor','review_valid_learn','review_valid_no_learn',
         'review_valid_link_host','review_valid_sister_domain','review_self','restore_inbox',
         'deep_investigate','review_spam','review_legitimate',
         'review_unsure','review_safe','review_phishing','review_suspicious',
         'junk','hold','unflag_restore','legitimate','spam','phishing','unsure')
         THEN a.choice ELSE 'other' END AS choice,
    CASE WHEN a.result IN ('queued','accepted','learned','anchored','link_host_approved',
         'sister_domain_approved','recorded','rejected','expired','no_effect','failed',
         'not_eligible','no_learning')
         THEN a.result ELSE 'other' END AS result
FROM dokimasia.analysis_message m JOIN dokimasia.decision_audit a
ON a.mailbox=m.mailbox AND a.kind='mail' AND a.source_id=m.uidvalidity::text||':'||m.uid::text
JOIN dokimasia.decision d ON d.id=a.decision_id AND d.mailbox=a.mailbox AND d.kind=a.kind
 AND d.source_id=a.source_id AND d.source_version=a.source_version
 AND (d.answered_at IS NOT NULL OR a.choice='deep_investigate')
UNION ALL
SELECT m.id, m.mailbox, o.created_at, -o.action_id, 'restore_inbox', 'queued'
FROM dokimasia.analysis_message m
JOIN dokimasia.decision d ON d.mailbox=m.mailbox AND d.kind='mail'
 AND d.source_id=m.uidvalidity::text||':'||m.uid::text
JOIN dokimasia.profile_action_outbox o ON o.mailbox=d.mailbox AND o.decision_id=d.id
 AND o.manual_version=d.source_version AND o.manual_effect_ref=d.effect_ref
WHERE o.version='profile_manual_v1' AND o.effective_action='restore_inbox'
 AND d.choice='review_spam' AND d.answered_at IS NOT NULL;

-- Only local join keys. Validate actions against the original delivery, even
-- for a restore where the executor uses the new UID of a copy in Junk.
CREATE OR REPLACE VIEW dokimasia.portal_analysis_links WITH (security_barrier=true) AS
SELECT m.id AS ref, m.mailbox, r.id AS run_id, r.job_id,
    CASE WHEN c.action='deep_investigate' AND a.choice='deep_investigate' AND a.result='queued' THEN a.id
         WHEN c.action='unflag_restore' AND a.choice=d.choice AND d.answered_at IS NOT NULL
           AND a.choice IN ('review_valid','review_valid_anchor','review_valid_link_host','review_valid_sister_domain')
           THEN a.id
         WHEN o.effective_action='restore_inbox' THEN -o.action_id
         WHEN o.effective_action='spam_to_junk' THEN (
             SELECT min(s.id) FROM dokimasia.decision_audit s
             WHERE s.decision_id=o.decision_id AND s.mailbox=m.mailbox AND s.kind='mail'
               AND s.source_id=p.source_id AND s.source_version=p.source_version
               AND s.choice='review_spam' HAVING count(*)=1
         ) END AS decision_seq
FROM dokimasia.analysis_message m JOIN dokimasia.analysis_run r ON r.message_id=m.id
LEFT JOIN dokimasia.card_action c ON r.kind='card_intent' AND c.card_link=r.card_link
 AND (c.mailbox,c.uidvalidity,c.uid)=(m.mailbox,m.uidvalidity,m.uid)
LEFT JOIN (dokimasia.decision_audit a JOIN dokimasia.decision d
 ON (d.id,d.mailbox,d.kind,d.source_id,d.source_version)=
    (a.decision_id,a.mailbox,a.kind,a.source_id,a.source_version))
 ON a.card_link=c.card_link AND a.mailbox=m.mailbox AND a.kind='mail'
 AND a.source_id=m.uidvalidity::text||':'||m.uid::text
LEFT JOIN (dokimasia.profile_action_outbox o JOIN dokimasia.decision p
 ON p.id=o.decision_id AND p.mailbox=o.mailbox AND p.kind='mail'
 AND (o.version='profile_action_v1' OR (o.manual_version=p.source_version
      AND o.manual_effect_ref=p.effect_ref AND p.choice='review_spam' AND p.answered_at IS NOT NULL)))
 ON r.kind='profile_action' AND o.action_id=r.profile_action_id AND o.mailbox=m.mailbox
 AND p.source_id=m.uidvalidity::text||':'||m.uid::text;

REVOKE ALL ON dokimasia.portal_analysis_links FROM PUBLIC;
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname='dokimasia_cards') THEN
        GRANT SELECT ON dokimasia.portal_analysis_links TO dokimasia_cards;
    END IF;
END $$;
