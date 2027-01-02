-- Migration 038: Per-user persistent portal preferences (language and operator mailbox scope).
--
-- Stores only non-PII preference values keyed by the HMAC-derived actor_id produced by
-- dokimasia.decisions.actor_for(principal, key) — never raw usernames, email addresses,
-- or secrets.
--
-- Least-privilege boundaries:
--   * `dokimasia_cards` (Portal): SELECT, INSERT, UPDATE on dokimasia.portal_user_prefs.
--   * `dokimasia_backup`: SELECT on dokimasia.portal_user_prefs.
--   * `PUBLIC`, `dokimasia_worker`, `dokimasia_ops`, `dokimasia_monitor`: zero privileges.
--
-- Safe to run on fresh databases (after 001..037) and safe to re-run idempotently.

CREATE TABLE IF NOT EXISTS dokimasia.portal_user_prefs (
    actor_id text PRIMARY KEY
        CHECK (actor_id <> '' AND length(actor_id) <= 128),
    language text
        CHECK (language IS NULL OR language = ANY (ARRAY['en'::text, 'nl'::text, 'de'::text, 'fr'::text])),
    selected_mailbox text
        CHECK (
            selected_mailbox IS NULL
            OR selected_mailbox = ''
            OR (
                length(selected_mailbox) BETWEEN 1 AND 64
                AND selected_mailbox ~ '^[A-Za-z0-9._-]+$'
            )
        ),
    updated_at timestamp with time zone NOT NULL DEFAULT now()
);

REVOKE ALL ON TABLE dokimasia.portal_user_prefs FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        REVOKE DELETE ON TABLE dokimasia.portal_user_prefs FROM dokimasia_cards;
        GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.portal_user_prefs TO dokimasia_cards;
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
        GRANT SELECT ON TABLE dokimasia.portal_user_prefs TO dokimasia_backup;
    END IF;
END $$;
