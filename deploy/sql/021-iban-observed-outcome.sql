-- Migration 021: Distinct `iban_observed_clear` contract outcome vs `iban_verified_clear`
-- on investigator_trace, investigator_outbox, and portal_investigator_outbox_stats.
--
-- Safe to run on fresh databases (after 001..020) and safe to re-run idempotently.

ALTER TABLE dokimasia.investigator_outbox
    DROP CONSTRAINT IF EXISTS investigator_outbox_outcome_check;

ALTER TABLE dokimasia.investigator_outbox
    ADD CONSTRAINT investigator_outbox_outcome_check CHECK (
        outcome = ANY (ARRAY[
            'upgrade'::text,
            'soft_clear'::text,
            'iban_verified_clear'::text,
            'iban_observed_clear'::text,
            'keep_human'::text,
            'fallback_alert'::text
        ])
    );

ALTER TABLE dokimasia.investigator_trace
    DROP CONSTRAINT IF EXISTS investigator_trace_contract_outcome_check;

ALTER TABLE dokimasia.investigator_trace
    ADD CONSTRAINT investigator_trace_contract_outcome_check CHECK (
        contract_outcome = ANY (ARRAY[
            'upgrade'::text,
            'soft_clear'::text,
            'iban_verified_clear'::text,
            'iban_observed_clear'::text,
            'keep_human'::text,
            'no_change'::text,
            'error'::text
        ])
    );

CREATE OR REPLACE VIEW dokimasia.portal_investigator_outbox_stats WITH (security_barrier='true') AS
 SELECT mailbox,
    (count(*) FILTER (WHERE ((status = 'applied'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS applied_30d,
    (count(*) FILTER (WHERE ((status = 'skipped'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS skipped_30d,
    (count(*) FILTER (WHERE (status = 'queued'::text)))::integer AS queued_now,
    (count(*) FILTER (WHERE ((status = 'uncertain'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS uncertain_30d,
    (count(*) FILTER (WHERE ((outcome = 'fallback_alert'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS fallback_alerts_30d,
    (count(*) FILTER (WHERE ((outcome = 'upgrade'::text) AND (created_at >= (now() - '30 days'::interval)))))::integer AS upgrades_30d,
    (count(*) FILTER (WHERE ((outcome = ANY (ARRAY['soft_clear'::text, 'iban_verified_clear'::text, 'iban_observed_clear'::text])) AND (created_at >= (now() - '30 days'::interval)))))::integer AS clears_30d
   FROM dokimasia.investigator_outbox
  GROUP BY mailbox;
