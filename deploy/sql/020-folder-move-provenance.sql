-- Migration 020: Folder-move trust provenance, once-per-delivery credit cap,
-- and delayed adverse verdict reversal support on profile_behavior_event.
--
-- Safe to run on fresh databases (after 001..019) and safe to re-run idempotently.
-- Zero raw email bodies, raw phone numbers, or raw OCR text are stored.

ALTER TABLE dokimasia.profile_behavior_event
    ADD COLUMN IF NOT EXISTS provenance text NOT NULL DEFAULT 'human_likely',
    ADD COLUMN IF NOT EXISTS trust_credited boolean NOT NULL DEFAULT false;

ALTER TABLE dokimasia.profile_behavior_event
    DROP CONSTRAINT IF EXISTS profile_behavior_event_provenance_check;

ALTER TABLE dokimasia.profile_behavior_event
    ADD CONSTRAINT profile_behavior_event_provenance_check CHECK (
        provenance IN ('human_likely', 'automated_suspect', 'pending_investigation', 'reversed_adverse')
    );

-- Backfill existing archive_kept events that already applied baseline credit:
-- grant trust_credited = true to at most ONE (earliest) row per (mailbox, message_id)
-- so the unique partial index below always builds cleanly on existing databases.
WITH earliest_credited AS (
    SELECT DISTINCT ON (mailbox, message_id) event_id
    FROM dokimasia.profile_behavior_event
    WHERE kind = 'archive_kept'
      AND baseline_applied = true
      AND message_id IS NOT NULL
      AND provenance = 'human_likely'
    ORDER BY mailbox, message_id, event_id ASC
)
UPDATE dokimasia.profile_behavior_event e
SET trust_credited = true
FROM earliest_credited ec
WHERE e.event_id = ec.event_id
  AND NOT e.trust_credited;

-- Strict once-per-delivery trust credit cap per mailbox:
-- copies, re-moves (INBOX -> Archive -> INBOX -> Archive), or duplicate Message-IDs
-- can earn at most one durable trust credit per (mailbox, message_id).
CREATE UNIQUE INDEX IF NOT EXISTS profile_behavior_event_once_credit_idx
    ON dokimasia.profile_behavior_event (mailbox, message_id)
    WHERE trust_credited = true AND message_id IS NOT NULL;
