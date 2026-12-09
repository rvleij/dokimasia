-- Previous complete calendar month in the configured instance timezone; read-only.
WITH tz AS (
    SELECT COALESCE((SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton), 'UTC') AS name
), boundary AS (
    SELECT date_trunc('month', statement_timestamp() AT TIME ZONE tz.name) AS month, tz.name AS tz_name
      FROM tz
), lowered AS (
    SELECT a.mailbox, a.source_id, a.result::jsonb AS detail
      FROM dokimasia.decision_audit a CROSS JOIN boundary b
     WHERE a.actor = 'dokimasia:flag-investigation'
       AND a.choice = 'lower_floor'
       AND a.occurred_at >= ((b.month - interval '1 month') AT TIME ZONE b.tz_name)
       AND a.occurred_at < (b.month AT TIME ZONE b.tz_name)
)
SELECT detail->>'pattern_key' AS pattern_key,
       count(DISTINCT (mailbox, source_id)) AS mails,
       jsonb_agg(DISTINCT detail->'original_reason') AS reasons,
       jsonb_agg(DISTINCT detail->'evidence') AS evidence
  FROM lowered
 GROUP BY 1
 ORDER BY mails DESC, 1;
