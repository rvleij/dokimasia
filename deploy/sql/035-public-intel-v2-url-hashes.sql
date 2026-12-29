-- Migration 035: Pull-only public threat-intelligence v2 exact URL SHA-256 hash table
-- and per-feed URL-hash coverage tracking (v2026.12.25 Wave 3).
--
-- Privacy & least-privilege boundaries:
--   * Stores ONLY SHA-256 digests of canonicalized URLs (never raw URLs or email content)
--     plus lowercase normalized host/IP metadata for safe diagnostic attribution.
--   * `dokimasia_ops` owns sync writes (SELECT, INSERT, UPDATE, DELETE).
--   * `dokimasia_worker` and `dokimasia_mailbox_worker_base` have SELECT-only lookup access.
--   * `dokimasia_backup` has SELECT-only backup access.
--   * `dokimasia_cards` (Portal), `dokimasia_monitor`, `dokimasia_recovery`,
--     `dokimasia_research_ready`, and PUBLIC have ZERO privileges on `public_threat_url_hash`.
--
-- Safe to run on fresh databases (after 001..034) and safe to re-run idempotently.

CREATE TABLE IF NOT EXISTS dokimasia.public_threat_url_hash (
    feed text NOT NULL
        CHECK (feed ~ '^[a-z][a-z0-9_]{1,47}$'::text),
    norm_version smallint NOT NULL DEFAULT 1
        CHECK (norm_version >= 1),
    url_sha256 text NOT NULL
        CHECK (url_sha256 ~ '^[0-9a-f]{64}$'::text),
    host text NOT NULL
        CHECK (host = lower(btrim(host)) AND host <> ''::text AND length(host) <= 253),
    threat_kind text NOT NULL DEFAULT 'phishing'
        CHECK (threat_kind = ANY (ARRAY['phishing'::text, 'malware'::text, 'credential'::text])),
    first_seen timestamptz NOT NULL DEFAULT now(),
    last_seen timestamptz NOT NULL DEFAULT now(),
    active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (feed, norm_version, url_sha256)
);

CREATE INDEX IF NOT EXISTS public_threat_url_hash_active_idx
    ON dokimasia.public_threat_url_hash USING btree (url_sha256, feed, norm_version)
    WHERE active;

CREATE INDEX IF NOT EXISTS public_threat_url_hash_inactive_prune_idx
    ON dokimasia.public_threat_url_hash USING btree (feed, last_seen)
    WHERE NOT active;

ALTER TABLE dokimasia.public_feed_sync
    ADD COLUMN IF NOT EXISTS url_hash_count integer NOT NULL DEFAULT 0 CHECK (url_hash_count >= 0),
    ADD COLUMN IF NOT EXISTS norm_version smallint NOT NULL DEFAULT 0 CHECK (norm_version >= 0);

DO $$
DECLARE
    v_r text;
    v_worker_roles text;
BEGIN
    REVOKE ALL ON TABLE dokimasia.public_threat_url_hash FROM PUBLIC;

    FOREACH v_r IN ARRAY ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base',
        'dokimasia_cards',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_backup',
        'dokimasia_recovery',
        'dokimasia_research_ready'
    ]
    LOOP
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = v_r) THEN
            EXECUTE format('REVOKE ALL ON TABLE dokimasia.public_threat_url_hash FROM %I', v_r);
        END IF;
    END LOOP;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_ops') THEN
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE dokimasia.public_threat_url_hash TO dokimasia_ops;
    END IF;

    SELECT string_agg(quote_ident(rolname), ', ')
    INTO v_worker_roles
    FROM pg_roles
    WHERE rolname = ANY(ARRAY[
        'dokimasia_worker',
        'dokimasia_mailbox_worker_base'
    ]);

    IF v_worker_roles IS NOT NULL AND v_worker_roles <> '' THEN
        EXECUTE format('GRANT SELECT ON TABLE dokimasia.public_threat_url_hash TO %s', v_worker_roles);
    END IF;

    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_backup') THEN
        GRANT SELECT ON TABLE dokimasia.public_threat_url_hash TO dokimasia_backup;
    END IF;
END $$;
