-- Migration 019: Conversation relationship origin, multi-thread maturity counters,
-- user-participation tracking, and Turn-1 thread pretext observation flags.
--
-- Safe to run on fresh databases (after 001..018) and safe to re-run idempotently.
-- Zero raw email bodies, raw phone numbers, or raw OCR text are stored in any table.

-- 1. Track relationship provenance and participated distinct-thread breadth on contact_identity_graph
ALTER TABLE dokimasia.contact_identity_graph
    ADD COLUMN IF NOT EXISTS relationship_origin text NOT NULL DEFAULT 'unknown',
    ADD COLUMN IF NOT EXISTS distinct_threads_n integer NOT NULL DEFAULT 0;

ALTER TABLE dokimasia.contact_identity_graph
    DROP CONSTRAINT IF EXISTS contact_identity_graph_origin_check;

ALTER TABLE dokimasia.contact_identity_graph
    ADD CONSTRAINT contact_identity_graph_origin_check CHECK (
        relationship_origin IN ('unknown', 'user_initiated', 'cold_inbound')
    );

ALTER TABLE dokimasia.contact_identity_graph
    DROP CONSTRAINT IF EXISTS contact_identity_graph_distinct_threads_check;

ALTER TABLE dokimasia.contact_identity_graph
    ADD CONSTRAINT contact_identity_graph_distinct_threads_check CHECK (
        distinct_threads_n >= 0
    );

-- 2. Track bounded Turn-1 pretext observation flags, first_turn_at, and user participation on thread_state
ALTER TABLE dokimasia.thread_state
    ADD COLUMN IF NOT EXISTS origin_pretext_flags text[] NOT NULL DEFAULT '{}'::text[],
    ADD COLUMN IF NOT EXISTS user_participated boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS first_turn_at timestamp with time zone;

UPDATE dokimasia.thread_state
SET first_turn_at = last_turn_at
WHERE first_turn_at IS NULL;

UPDATE dokimasia.thread_state
SET user_participated = true
WHERE NOT user_participated
  AND (
      initiated_by = 'user_sent'
      OR lower(btrim(mailbox)) = ANY(participants)
  );

-- 3. Idempotent backfill of distinct_threads_n (strictly user-participated threads) & relationship_origin
WITH participant_threads AS (
    SELECT
        lower(btrim(ts.mailbox)) AS mailbox,
        lower(btrim(p.addr)) AS addr,
        count(DISTINCT ts.thread_root_mid) FILTER (WHERE ts.user_participated)::int AS distinct_threads_n,
        (array_agg(
            ts.initiated_by
            ORDER BY COALESCE(ts.first_turn_at, ts.last_turn_at) ASC, ts.thread_root_mid ASC
        ))[1] AS first_initiated_by
    FROM dokimasia.thread_state ts
    CROSS JOIN LATERAL unnest(ts.participants) AS p(addr)
    WHERE p.addr IS NOT NULL AND btrim(p.addr) <> ''
    GROUP BY lower(btrim(ts.mailbox)), lower(btrim(p.addr))
)
UPDATE dokimasia.contact_identity_graph cig
SET
    distinct_threads_n = GREATEST(cig.distinct_threads_n, pt.distinct_threads_n),
    relationship_origin = CASE
        WHEN cig.relationship_origin <> 'unknown' THEN cig.relationship_origin
        WHEN pt.first_initiated_by = 'user_sent' THEN 'user_initiated'
        WHEN pt.first_initiated_by = 'external' THEN 'cold_inbound'
        ELSE cig.relationship_origin
    END
FROM participant_threads pt
WHERE cig.mailbox = pt.mailbox
  AND cig.addr = pt.addr;

UPDATE dokimasia.contact_identity_graph
SET relationship_origin = 'user_initiated'
WHERE relationship_origin = 'unknown'
  AND COALESCE(out_n, 0) > 0
  AND COALESCE(in_n, 0) = 0;

-- Keep single cold-inbound threads from sitting at mature_two_way after backfill
UPDATE dokimasia.contact_identity_graph
SET maturity_tier = 'fresh_two_way'
WHERE maturity_tier = 'mature_two_way'
  AND relationship_origin = 'cold_inbound'
  AND distinct_threads_n < 2;
