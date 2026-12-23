-- Migration 015: Idempotent indexes to eliminate sequential scans and lock contention
-- observed during multi-mail bursts and scheduled baseline ingest (v2026.12.15).

CREATE INDEX IF NOT EXISTS decision_audit_decision_id_idx
    ON dokimasia.decision_audit (decision_id);

CREATE INDEX IF NOT EXISTS decision_review_result_mailbox_decided_idx
    ON dokimasia.decision_review_result (mailbox, decided_at, decision_id);

CREATE INDEX IF NOT EXISTS profile_action_outbox_pending_idx
    ON dokimasia.profile_action_outbox (mailbox, status, action_id)
    WHERE status IN ('pending', 'applying', 'copy_verified', 'uncertain');

CREATE INDEX IF NOT EXISTS investigator_outbox_delivery_idx
    ON dokimasia.investigator_outbox (lower(mailbox), uidvalidity, uid, outbox_id DESC);

CREATE INDEX IF NOT EXISTS card_action_mailbox_delivery_action_idx
    ON dokimasia.card_action (mailbox, uidvalidity, uid, action)
    WHERE uidvalidity IS NOT NULL AND uid IS NOT NULL;
