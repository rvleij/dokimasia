-- Migration 002: Universal language-neutral Relation v2 intent taxonomy.
--
-- Idempotently migrates stored legacy Dutch intent labels and shape prefixes
-- (preserving `|a[01]l[01]|att/txt|rp/in` suffixes) across:
--   * dokimasia.msg (intent, shape)
--   * dokimasia.shape_seen (shape, PK-collision-safe merge on (mailbox, addr, shape))
--   * dokimasia.relation_msg_v2 (intent, shape; bumps embed/recompute work for migrated mailboxes)
--   * dokimasia.relation_corpus_item_v2 (shape)
--
-- Safe to run on fresh databases and safe to re-run (second pass touches 0 rows).

-- 1. dokimasia.msg: migrate legacy intent values.
WITH legacy_map(old_intent, new_intent) AS (
    VALUES
        ('factuur',               'invoice'),
        ('betaalverzoek',         'payment_request'),
        ('bestelling/verzending', 'order/delivery'),
        ('afspraak',              'appointment'),
        ('uitslag/resultaat',     'result/statement'),
        ('polis/verzekering',     'insurance/policy'),
        ('overheid/belasting',    'government/tax'),
        ('school/studie',         'education'),
        ('werk/vacature',         'work/recruiting'),
        ('melding/notificatie',   'notification'),
        ('nieuwsbrief/marketing', 'newsletter/marketing'),
        ('persoonlijk',           'personal'),
        ('vve',                   'housing/property'),
        ('vliegclub',             'club/association'),
        ('zorg',                  'healthcare')
)
UPDATE dokimasia.msg AS t
SET intent = m.new_intent
FROM legacy_map AS m
WHERE t.intent = m.old_intent;

-- 2. dokimasia.msg: migrate legacy shape prefixes, preserving |a...|att/txt|rp/in suffix.
WITH legacy_map(old_intent, new_intent) AS (
    VALUES
        ('factuur',               'invoice'),
        ('betaalverzoek',         'payment_request'),
        ('bestelling/verzending', 'order/delivery'),
        ('afspraak',              'appointment'),
        ('uitslag/resultaat',     'result/statement'),
        ('polis/verzekering',     'insurance/policy'),
        ('overheid/belasting',    'government/tax'),
        ('school/studie',         'education'),
        ('werk/vacature',         'work/recruiting'),
        ('melding/notificatie',   'notification'),
        ('nieuwsbrief/marketing', 'newsletter/marketing'),
        ('persoonlijk',           'personal'),
        ('vve',                   'housing/property'),
        ('vliegclub',             'club/association'),
        ('zorg',                  'healthcare')
)
UPDATE dokimasia.msg AS t
SET shape = m.new_intent || substr(t.shape, length(m.old_intent) + 1)
FROM legacy_map AS m
WHERE split_part(t.shape, '|', 1) = m.old_intent
  AND position('|' IN t.shape) > 0;

-- 3. dokimasia.shape_seen: PK-collision-safe merge on (mailbox, addr, shape).
WITH legacy_map(old_intent, new_intent) AS (
    VALUES
        ('factuur',               'invoice'),
        ('betaalverzoek',         'payment_request'),
        ('bestelling/verzending', 'order/delivery'),
        ('afspraak',              'appointment'),
        ('uitslag/resultaat',     'result/statement'),
        ('polis/verzekering',     'insurance/policy'),
        ('overheid/belasting',    'government/tax'),
        ('school/studie',         'education'),
        ('werk/vacature',         'work/recruiting'),
        ('melding/notificatie',   'notification'),
        ('nieuwsbrief/marketing', 'newsletter/marketing'),
        ('persoonlijk',           'personal'),
        ('vve',                   'housing/property'),
        ('vliegclub',             'club/association'),
        ('zorg',                  'healthcare')
),
moved AS (
    DELETE FROM dokimasia.shape_seen AS s
    USING legacy_map AS m
    WHERE split_part(s.shape, '|', 1) = m.old_intent
      AND position('|' IN s.shape) > 0
    RETURNING
        s.mailbox,
        s.addr,
        m.new_intent || substr(s.shape, length(m.old_intent) + 1) AS new_shape,
        s.first_at,
        s.last_at,
        COALESCE(s.n, 1) AS n
),
collapsed AS (
    SELECT
        mailbox,
        addr,
        new_shape AS shape,
        MIN(first_at) AS first_at,
        MAX(last_at) AS last_at,
        SUM(n)::integer AS n
    FROM moved
    GROUP BY mailbox, addr, new_shape
)
INSERT INTO dokimasia.shape_seen (mailbox, addr, shape, first_at, last_at, n)
SELECT mailbox, addr, shape, first_at, last_at, n
FROM collapsed
ON CONFLICT (mailbox, addr, shape) DO UPDATE SET
    first_at = LEAST(dokimasia.shape_seen.first_at, EXCLUDED.first_at),
    last_at  = GREATEST(dokimasia.shape_seen.last_at, EXCLUDED.last_at),
    n        = COALESCE(dokimasia.shape_seen.n, 0) + COALESCE(EXCLUDED.n, 0);

-- 4. dokimasia.relation_msg_v2: atomically migrate intent + shape, and queue
--    embed/recompute refresh for any mailbox that had legacy rows updated.
WITH legacy_map(old_intent, new_intent) AS (
    VALUES
        ('factuur',               'invoice'),
        ('betaalverzoek',         'payment_request'),
        ('bestelling/verzending', 'order/delivery'),
        ('afspraak',              'appointment'),
        ('uitslag/resultaat',     'result/statement'),
        ('polis/verzekering',     'insurance/policy'),
        ('overheid/belasting',    'government/tax'),
        ('school/studie',         'education'),
        ('werk/vacature',         'work/recruiting'),
        ('melding/notificatie',   'notification'),
        ('nieuwsbrief/marketing', 'newsletter/marketing'),
        ('persoonlijk',           'personal'),
        ('vve',                   'housing/property'),
        ('vliegclub',             'club/association'),
        ('zorg',                  'healthcare')
),
updated AS (
    UPDATE dokimasia.relation_msg_v2 AS f
    SET
        intent = COALESCE(target.intent_new, f.intent),
        shape  = CASE
            WHEN target.shape_new IS NOT NULL AND position('|' IN f.shape) > 0
                THEN target.shape_new || substr(f.shape, length(target.shape_old) + 1)
            ELSE f.shape
        END
    FROM (
        SELECT
            f0.mailbox,
            f0.folder,
            f0.uidvalidity,
            f0.uid,
            mi0.new_intent AS intent_new,
            ms0.old_intent AS shape_old,
            ms0.new_intent AS shape_new
        FROM dokimasia.relation_msg_v2 AS f0
        LEFT JOIN legacy_map AS mi0
            ON f0.intent = mi0.old_intent
        LEFT JOIN legacy_map AS ms0
            ON split_part(f0.shape, '|', 1) = ms0.old_intent
           AND position('|' IN f0.shape) > 0
        WHERE mi0.new_intent IS NOT NULL OR ms0.new_intent IS NOT NULL
    ) AS target
    WHERE f.mailbox = target.mailbox
      AND f.folder = target.folder
      AND f.uidvalidity = target.uidvalidity
      AND f.uid = target.uid
    RETURNING f.mailbox
),
affected_mailboxes AS (
    SELECT DISTINCT mailbox FROM updated
)
UPDATE dokimasia.relation_work_v2 AS w
SET
    revision    = w.revision + 1,
    due         = clock_timestamp(),
    reason      = NULL,
    lease_token = NULL,
    lease_until = NULL
FROM affected_mailboxes AS a
WHERE w.mailbox = a.mailbox
  AND w.lane IN ('embed', 'recompute');

-- 5. dokimasia.relation_corpus_item_v2: migrate stored shape prefixes.
WITH legacy_map(old_intent, new_intent) AS (
    VALUES
        ('factuur',               'invoice'),
        ('betaalverzoek',         'payment_request'),
        ('bestelling/verzending', 'order/delivery'),
        ('afspraak',              'appointment'),
        ('uitslag/resultaat',     'result/statement'),
        ('polis/verzekering',     'insurance/policy'),
        ('overheid/belasting',    'government/tax'),
        ('school/studie',         'education'),
        ('werk/vacature',         'work/recruiting'),
        ('melding/notificatie',   'notification'),
        ('nieuwsbrief/marketing', 'newsletter/marketing'),
        ('persoonlijk',           'personal'),
        ('vve',                   'housing/property'),
        ('vliegclub',             'club/association'),
        ('zorg',                  'healthcare')
)
UPDATE dokimasia.relation_corpus_item_v2 AS c
SET shape = m.new_intent || substr(c.shape, length(m.old_intent) + 1)
FROM legacy_map AS m
WHERE split_part(c.shape, '|', 1) = m.old_intent
  AND position('|' IN c.shape) > 0;
