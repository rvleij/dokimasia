-- Read-only daily flag investigation summary across active mailboxes.
WITH tz AS (
    SELECT COALESCE((SELECT timezone FROM dokimasia.decision_notice_hours WHERE singleton), 'UTC') AS name
), counts AS (
    SELECT mailbox, count(*) AS investigated,
           count(*) FILTER (WHERE outcome='verlaagd') AS lowered,
           count(*) FILTER (WHERE outcome='mens') AS human
      FROM dokimasia.flag_dashboard, tz
     WHERE first_seen >= extract(epoch FROM date_trunc('day', statement_timestamp(), tz.name))
     GROUP BY mailbox
), deep AS (
    SELECT mailbox, count(*) AS used
      FROM dokimasia.flag_deepening, tz
     WHERE day = (statement_timestamp() AT TIME ZONE tz.name)::date
     GROUP BY mailbox
), lanes AS (
    SELECT DISTINCT mailbox FROM dokimasia.mail
    UNION
    SELECT DISTINCT mailbox FROM deep
    UNION
    SELECT DISTINCT mailbox FROM counts
)
SELECT lanes.mailbox,
       coalesce(deep.used, 0) AS deep_used,
       coalesce(counts.investigated, 0) AS investigated,
       coalesce(counts.lowered, 0) AS lowered,
       coalesce(counts.human, 0) AS human
  FROM lanes
  LEFT JOIN deep ON deep.mailbox = lanes.mailbox
  LEFT JOIN counts ON counts.mailbox = lanes.mailbox
 ORDER BY lanes.mailbox;
