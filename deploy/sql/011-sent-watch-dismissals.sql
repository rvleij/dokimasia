-- Personal Overview preferences. Keep the original alert for history and deduplication.
CREATE TABLE IF NOT EXISTS dokimasia.sent_watch_dismissals (
    actor text NOT NULL CHECK (actor ~ '^[0-9a-f]{64}$'),
    alert_id bigint NOT NULL REFERENCES dokimasia.sent_watch_alerts ON DELETE CASCADE,
    dismissed_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (alert_id, actor)
);
REVOKE ALL ON dokimasia.sent_watch_dismissals FROM PUBLIC, dokimasia_cards;

CREATE OR REPLACE VIEW dokimasia.portal_sent_watch_dismissals WITH (security_barrier=true) AS
SELECT alert_id, actor FROM dokimasia.sent_watch_dismissals;
GRANT SELECT ON dokimasia.portal_sent_watch_dismissals TO dokimasia_cards;

CREATE OR REPLACE FUNCTION dokimasia.dismiss_sent_watch_alert(
    p_id bigint, p_scope text[], p_actor text
) RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    PERFORM 1 FROM dokimasia.sent_watch_alerts
    WHERE alert_id = p_id AND mailbox = ANY(p_scope)
      AND created_at >= now() - interval '14 days'
    FOR KEY SHARE;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    INSERT INTO dokimasia.sent_watch_dismissals (alert_id, actor)
    VALUES (p_id, p_actor) ON CONFLICT DO NOTHING;
    RETURN true;
END;
$$;
REVOKE ALL ON FUNCTION dokimasia.dismiss_sent_watch_alert(bigint, text[], text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dokimasia.dismiss_sent_watch_alert(bigint, text[], text) TO dokimasia_cards;
