-- Migration 004: Behavioral Profiling v2 — auto-learned mailbox_profile v2,
-- time-decayed sender_style_profile + domain_style_profile, thread_state v2
-- hijacking columns, mailbox_flood_state (email bombing), and least-privilege
-- SECURITY BARRIER portal views.
--
-- Safe to run on fresh databases (after 001 + 002 + 003) and safe to re-run idempotently.
-- Zero raw email bodies, raw phone numbers, or raw OCR text are stored in any table.

-- 1. Extend dokimasia.mailbox_profile with 90-day behavioral baselines & auto-derived archetype
ALTER TABLE dokimasia.mailbox_profile
    ADD COLUMN IF NOT EXISTS freemail_cold_rate numeric(5,4),
    ADD COLUMN IF NOT EXISTS intent_dist jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS ask_rate_by_type jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS attach_type_dist jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS two_way_ratio numeric(5,4),
    ADD COLUMN IF NOT EXISTS user_initiation_rate numeric(5,4),
    ADD COLUMN IF NOT EXISTS distinct_senders_15m_p95 numeric(8,2),
    ADD COLUMN IF NOT EXISTS hourly_arrivals_p95 numeric(8,2),
    ADD COLUMN IF NOT EXISTS derived_archetype text NOT NULL DEFAULT 'low_volume';

ALTER TABLE dokimasia.mailbox_profile
    DROP CONSTRAINT IF EXISTS mailbox_profile_derived_archetype_check;

ALTER TABLE dokimasia.mailbox_profile
    ADD CONSTRAINT mailbox_profile_derived_archetype_check CHECK (
        derived_archetype IN ('low_volume', 'personal_general', 'high_cold_support', 'transactional_billing')
    );

-- 2. Extend dokimasia.sender_style_profile with decayed weights, asks, intents & mailer families
ALTER TABLE dokimasia.sender_style_profile
    ADD COLUMN IF NOT EXISTS ask_counts jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS intent_counts jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS mailer_families jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS link_domain_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS attach_type_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS dkim_selector_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS relay_domain_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS greeting_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    ADD COLUMN IF NOT EXISTS last_decay_at timestamp with time zone;

-- 3. Domain-level style & channel rollup (strictly non-shared DMARC-aligned org domains)
CREATE TABLE IF NOT EXISTS dokimasia.domain_style_profile (
    mailbox text NOT NULL,
    registrable_domain text NOT NULL,
    typical_link_domains text[] NOT NULL DEFAULT '{}'::text[],
    link_domain_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    typical_attach_types text[] NOT NULL DEFAULT '{}'::text[],
    attach_type_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    dkim_selectors text[] NOT NULL DEFAULT '{}'::text[],
    dkim_selector_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    relay_domains text[] NOT NULL DEFAULT '{}'::text[],
    relay_domain_weights jsonb NOT NULL DEFAULT '{}'::jsonb,
    mailer_families jsonb NOT NULL DEFAULT '{}'::jsonb,
    ask_counts jsonb NOT NULL DEFAULT '{}'::jsonb,
    sample_n integer NOT NULL DEFAULT 0,
    last_decay_at timestamp with time zone,
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    PRIMARY KEY (mailbox, registrable_domain),
    CONSTRAINT domain_style_profile_mailbox_check CHECK (
        btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
    ),
    CONSTRAINT domain_style_profile_domain_check CHECK (
        btrim(registrable_domain) <> '' AND registrable_domain = lower(btrim(registrable_domain))
    ),
    CONSTRAINT domain_style_profile_sample_n_check CHECK (sample_n >= 0)
);

CREATE INDEX IF NOT EXISTS domain_style_profile_mailbox_updated_idx
    ON dokimasia.domain_style_profile (mailbox, updated_at DESC);

REVOKE ALL ON TABLE dokimasia.domain_style_profile FROM PUBLIC;

-- 4. Extend dokimasia.thread_state with channel tracking, last-turn Cc snapshot & cadence
ALTER TABLE dokimasia.thread_state
    ADD COLUMN IF NOT EXISTS had_external_links boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS had_attachments boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS last_cc_addrs text[] NOT NULL DEFAULT '{}'::text[],
    ADD COLUMN IF NOT EXISTS prior_turn_gap_s double precision;

-- 5. Mailbox-wide email-bombing flood tracking (per mailbox, privacy-safe aggregates only)
CREATE TABLE IF NOT EXISTS dokimasia.mailbox_flood_state (
    mailbox text PRIMARY KEY,
    active_since timestamp with time zone,
    expires_at timestamp with time zone,
    last_alert_at timestamp with time zone,
    peak_distinct_15m integer NOT NULL DEFAULT 0,
    baseline_p95 numeric(8,2) NOT NULL DEFAULT 0,
    suppressed_count integer NOT NULL DEFAULT 0,
    updated_at timestamp with time zone NOT NULL DEFAULT now(),
    CONSTRAINT mailbox_flood_state_mailbox_check CHECK (
        btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
    ),
    CONSTRAINT mailbox_flood_state_peak_check CHECK (peak_distinct_15m >= 0),
    CONSTRAINT mailbox_flood_state_suppressed_check CHECK (suppressed_count >= 0)
);

REVOKE ALL ON TABLE dokimasia.mailbox_flood_state FROM PUBLIC;

-- 6. Least-privilege SECURITY BARRIER views for portal reads (dokimasia_cards)
CREATE OR REPLACE VIEW dokimasia.portal_mailbox_profiles WITH (security_barrier='true') AS
SELECT mp.mailbox,
       mp.window_days,
       mp.total_mails,
       mp.cold_rate,
       mp.freemail_cold_rate,
       mp.primary_langs,
       mp.top_link_domains,
       mp.intent_dist,
       mp.ask_rate_by_type,
       mp.attach_type_dist,
       mp.two_way_ratio,
       mp.user_initiation_rate,
       mp.distinct_senders_15m_p95,
       mp.hourly_arrivals_p95,
       mp.derived_archetype,
       mp.computed_at
FROM dokimasia.mailbox_profile mp;

CREATE OR REPLACE VIEW dokimasia.portal_flood_status WITH (security_barrier='true') AS
SELECT fs.mailbox,
       fs.active_since,
       fs.expires_at,
       (fs.expires_at IS NOT NULL AND fs.expires_at > now()) AS is_active,
       fs.last_alert_at,
       fs.peak_distinct_15m,
       fs.baseline_p95,
       fs.suppressed_count,
       fs.updated_at
FROM dokimasia.mailbox_flood_state fs;

REVOKE ALL ON TABLE dokimasia.portal_mailbox_profiles FROM PUBLIC;
REVOKE ALL ON TABLE dokimasia.portal_flood_status FROM PUBLIC;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_cards') THEN
        GRANT SELECT ON TABLE dokimasia.portal_mailbox_profiles TO dokimasia_cards;
        GRANT SELECT ON TABLE dokimasia.portal_flood_status TO dokimasia_cards;
    END IF;
END $$;
