-- Distinguish RDAP HTTP 200 without a registration event (e.g. GDPR-redacted .nl/.de/.eu)
-- from HTTP 404 unregistered domains, and cache advisory BIMI DNS posture fields.

ALTER TABLE dokimasia.rdap_cache
    DROP CONSTRAINT IF EXISTS rdap_cache_status_check;

ALTER TABLE dokimasia.rdap_cache
    ADD CONSTRAINT rdap_cache_status_check
    CHECK (status = ANY (ARRAY['ok'::text, 'registered_no_age'::text, 'not_found'::text, 'unavailable'::text]));

ALTER TABLE dokimasia.passive_domain_cache
    ADD COLUMN IF NOT EXISTS has_bimi boolean NOT NULL DEFAULT false,
    ADD COLUMN IF NOT EXISTS bimi_has_vmc boolean NOT NULL DEFAULT false;
