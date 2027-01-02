-- Dokimasia PostgreSQL schema (Fase A1). One file, applied by Store.apply_schema(); every
-- statement is idempotent so a daemon restart, a test run or a second application all no-op.
--
-- Two layers:
--   * LEDGER     — the 1:1 port of the SQLite ledger tables: epoch seconds stay `double precision`
--                  so the store's time bookkeeping did not have to change meaning in the port.
--   * BASELINE   — the new per-mail/per-contact model from the design: real timestamps here,
--                  because these tables are written by the richer pipeline, not by the port.
--
-- The search_path decides WHERE these objects land: the Store applies this file on its own
-- connection, so a test that connects with `options=-csearch_path=t_<uuid>,public` gets its own
-- namespace, and a daemon with the default search_path gets public.
CREATE EXTENSION IF NOT EXISTS vector;          -- pgvector: shape_vec stores 1024-d embeddings

-- ===========================================================================
-- LEDGER TABLES (PostgreSQL)
-- ===========================================================================

CREATE TABLE IF NOT EXISTS ledger_novelty_ok (
 mailbox TEXT NOT NULL, addr TEXT NOT NULL,
 decided_at DOUBLE PRECISION NOT NULL, until_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,addr));

CREATE TABLE IF NOT EXISTS meta (
  k text PRIMARY KEY,
  v text NOT NULL);

CREATE TABLE IF NOT EXISTS mail (
  mailbox text NOT NULL,
  uidvalidity bigint NOT NULL,
  uid bigint NOT NULL,
  message_id text,
  first_seen double precision NOT NULL,
  from_addr text,
  from_domain text,
  subject text,
  verdict text,
  confidence double precision,
  category text,
  reasons text,
  model text,
  tokens_in bigint,
  tokens_out bigint,
  latency_ms bigint,
  status text NOT NULL,
  error text,
  PRIMARY KEY (mailbox, uidvalidity, uid));
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'mail_msgid')) IS NULL THEN CREATE INDEX IF NOT EXISTS mail_msgid ON mail(message_id); END IF; END $$;

CREATE TABLE IF NOT EXISTS bills (
  id bigserial PRIMARY KEY,
  message_id text,
  payee text,
  amount_cents bigint,
  currency text,
  due_date text,
  invoice_no text,
  iban text,
  created_at double precision NOT NULL);

CREATE TABLE IF NOT EXISTS alerts (
  id bigserial PRIMARY KEY,
  created_at double precision NOT NULL,
  kind text NOT NULL,
  text text NOT NULL,
  mailbox text NOT NULL DEFAULT '',      -- één ledger voor vier mailboxen: alerts zijn adresseerbaar
  printed_at double precision,
  decision_candidate boolean NOT NULL DEFAULT false);
DO $$ BEGIN
  IF to_regclass(format('%I.%I', current_schema(), 'alerts_pending')) IS NULL THEN CREATE INDEX IF NOT EXISTS alerts_pending ON alerts(printed_at); END IF;
  IF to_regclass(format('%I.%I', current_schema(), 'alerts_mailbox')) IS NULL THEN CREATE INDEX IF NOT EXISTS alerts_mailbox ON alerts(mailbox, printed_at); END IF;
END $$;

CREATE TABLE IF NOT EXISTS correspondents (
  addr text PRIMARY KEY,
  sent_to bigint NOT NULL,
  heard_from bigint NOT NULL,
  checked_at double precision NOT NULL);

-- Tier 3 hand-off. The daemon is the only writer of this table; the Hermes worker reads it
-- read-only and answers through reputation, which it appends to as JSONL.
CREATE TABLE IF NOT EXISTS escalations (
  id bigserial PRIMARY KEY,
  created_at double precision NOT NULL,
  mailbox text NOT NULL,
  uidvalidity bigint,
  uid bigint,
  message_id text,
  from_addr text,
  from_domain text,
  subject text,
  category text,
  model_verdict text,
  confidence double precision,
  model_reasons text,
  campaign text,
  campaign_label text,
  trigger_reasons text,
  status text NOT NULL DEFAULT 'queued',        -- queued | investigated
  dossier text,
  tier3_verdict text,
  tier3_action text,
  investigated_at double precision);
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'escalations_pending')) IS NULL THEN CREATE INDEX IF NOT EXISTS escalations_pending ON escalations(status); END IF; END $$;

-- What a completed investigation taught us, per campaign and per sender: the loop that makes
-- the second mail from a known funnel free.
CREATE TABLE IF NOT EXISTS reputation (
  key_type text NOT NULL,                        -- campaign | sender
  key text NOT NULL,
  verdict text,
  stage text,
  action text,
  dossier text,
  updated_at double precision NOT NULL,
  PRIMARY KEY (key_type, key));

-- ===========================================================================
-- BASELINE (new: the per-mail / per-contact / per-domain model)
-- ===========================================================================

CREATE TABLE IF NOT EXISTS mailbox (
  addr text PRIMARY KEY,
  owner text,
  enabled boolean DEFAULT true);

CREATE TABLE IF NOT EXISTS cursor (
  mailbox text,
  folder text,
  uidvalidity bigint,
  last_uid bigint,
  updated_at timestamptz DEFAULT now(),
  PRIMARY KEY (mailbox, folder));

-- One row per Message-ID: the mail itself, independent of which folder it sits in.
CREATE TABLE IF NOT EXISTS msg (
  mid text PRIMARY KEY,
  sent_at timestamptz,
  from_addr text,
  from_dom text,
  to_hash text,                                   -- DEPRECATED (Fase B3): never read for
                                                  -- derivation; the real recipient rows in
                                                  -- msg_recip supersede it. Kept, not
                                                  -- dropped, to change nothing about stored
                                                  -- data. The column no longer carries any
                                                  -- privacy meaning: recipient addresses are
                                                  -- deliberately stored plaintext (approved
                                                  -- explicitly), bodies/subjects stay forbidden.
  subj_key text,
  thread text,
  has_attach boolean,
  is_list boolean,
  size int,
  intent text,                                   -- Fase C1: ONE label from taxonomy.INTENTS
  intent_source text,                            -- provenance: 'rule:<name>' | 'model'
  intent_conf double precision,                  -- model only, 0.0-1.0 (NULL = rule)
  intent_why text,                               -- model only, <=12 words (NULL = rule)
  intent_tokens_in int,                          -- model only, actual prompt tokens
  intent_tokens_out int,                         -- model only, actual completion tokens
  shape text,                                    -- taxonomy.shape(intent, has_attach,
                                                 --   is_list, in_reply_to non-empty)
  direction char(1),                             -- i = inbound, o = outbound
  in_reply_to text,
  first_seen timestamptz DEFAULT now());
DO $$ BEGIN
  IF to_regclass(format('%I.%I', current_schema(), 'msg_from_sent')) IS NULL THEN CREATE INDEX IF NOT EXISTS msg_from_sent ON msg(from_addr, sent_at DESC); END IF;
  IF to_regclass(format('%I.%I', current_schema(), 'msg_thread')) IS NULL THEN CREATE INDEX IF NOT EXISTS msg_thread ON msg(thread); END IF;
  IF to_regclass(format('%I.%I', current_schema(), 'msg_sent')) IS NULL THEN CREATE INDEX IF NOT EXISTS msg_sent ON msg(sent_at DESC); END IF;
END $$;

-- One row per physical copy. folder_class is the policy bucket of the folder the copy
-- lives in (sent / draft / junk / trash / archive / inbox / other) and direction follows
-- from it (sent/draft = 'o', everything else = 'i'). THE per-mailbox truth lives here:
-- msg.direction above is only the message-level, first-write-wins hint — the same
-- Message-ID is outbound in the sender's mailbox and inbound in the recipient's, which a
-- family-internal reply makes visible (mailbox A -> mailbox B).
CREATE TABLE IF NOT EXISTS msg_copy (
  mailbox text,
  folder text,
  uid bigint,
  uidvalidity bigint,
  mid text REFERENCES msg(mid) ON DELETE CASCADE,
  folder_class text NOT NULL,
  direction char(1) NOT NULL DEFAULT 'i',
  PRIMARY KEY (mailbox, folder, uidvalidity, uid));

-- The recipients of every copy, as REAL addresses (lowercase, display names stripped),
-- one row per (mailbox, message, address, kind). Deliberately plaintext for deterministic
-- (14-11-2026): mail and DB both live on his own infrastructure, and plain addresses are
-- the only way to couple To to From for classification (hashing would make that impossible
-- and adds nothing on privately-held data). The still-standing hard limits are unchanged:
-- no message bodies, no subjects (only their normalised subject_key), nothing beyond the
-- eleven header fields the harvester fetches. BCC is stored only when the header carries
-- addresses. This table supersedes msg.to_hash (kept below, no longer used for derivation).
CREATE TABLE IF NOT EXISTS msg_recip (
  mailbox text NOT NULL,
  mid text REFERENCES msg(mid) ON DELETE CASCADE,
  addr text NOT NULL,
  kind text NOT NULL CHECK (kind IN ('to', 'cc', 'bcc')),
  PRIMARY KEY (mailbox, mid, addr, kind));
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'msg_recip_addr')) IS NULL THEN CREATE INDEX IF NOT EXISTS msg_recip_addr ON msg_recip(addr, mid); END IF; END $$;

-- The relation skeleton: ONE row per (mailbox, addr) — an address that only ever mails
-- mailbox B is NOT a known relation inside mailbox A's container. The counters stay raw
-- (folder-class-bucketed): in_n/in_junk/in_trash are derivable from msg_copy (the inbox/
-- archive/other copies; and the junk/trash copies as behavioural evidence), while out_n
-- is derived (Fase B3) from msg_recip × sent/draft msg_copy rows: the reply stored in
-- Sent is the proof of the relation. The relation policy (junk and trash never count)
-- lives in the rel_effective view, installed by migration or standalone owner setup.
CREATE TABLE IF NOT EXISTS contact (
  mailbox text NOT NULL,
  addr text NOT NULL,
  dom text,
  kind text NOT NULL,
  kind_source text NOT NULL,
  approved_by text,
  approved_at timestamptz,
  first_seen timestamptz,
  last_seen timestamptz,
  in_n int DEFAULT 0,
  out_n int DEFAULT 0,
  in_junk int DEFAULT 0,                        -- distinct mids with a junk copy (never a relation)
  in_trash int DEFAULT 0,                       -- distinct mids with a trash copy (never a relation)
  in_30d int DEFAULT 0,
  out_30d int DEFAULT 0,
  median_gap_h numeric,
  replied boolean DEFAULT false,
  reply_rate numeric,
  reply_latency_h numeric,
  initiations int DEFAULT 0,
  kept_n int DEFAULT 0,
  trashed_n int DEFAULT 0,
  tone jsonb,
  tone_out jsonb,
  folders text[],
  notes text,
  PRIMARY KEY (mailbox, addr));
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'contact_addr')) IS NULL THEN CREATE INDEX IF NOT EXISTS contact_addr ON contact(addr); END IF; END $$;

-- Fase C2 shape memory, per MAILBOX (lesson 16): the shapes the CONTACT sent into this
-- mailbox (from_addr side) over its genuine copies — msg.shape of inbox/archive/other
-- copies, mid-distinct. Junk/trash stay behavioural (contact.in_junk/in_trash) and never
-- enter the memory. Derived by scripts/rebuild_relation.py (idempotent, atomic, --dry-run).
-- Schemas created before C2 hold the legacy (addr)-keyed table; the C2 rebuild owns that
-- rekey (same pattern as Fase B2's contact rekey).
CREATE TABLE IF NOT EXISTS shape_seen (
  mailbox text NOT NULL,
  addr text NOT NULL,
  shape text,
  first_at timestamptz,
  last_at timestamptz,
  n int DEFAULT 1,
  PRIMARY KEY (mailbox, addr, shape));

-- The embedding table: one vector per mail per mailbox (pgvector cosine over 1024 dims).
-- Written by scripts/embed_shapes.py (DeepInfra bge-m3); provider failures queue mids in
-- shape_vec_pending instead of failing the run, so an embedding run can never block a
-- rebuild. HNSW over cosine: the nearest-conversation queries of the relation layer.
CREATE TABLE IF NOT EXISTS shape_vec (
  mailbox text,
  addr text,
  mid text,
  vec vector(1024),
  PRIMARY KEY (mailbox, mid));
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'shape_vec_hnsw')) IS NULL THEN CREATE INDEX IF NOT EXISTS shape_vec_hnsw ON shape_vec USING hnsw (vec vector_cosine_ops); END IF; END $$;

CREATE TABLE IF NOT EXISTS shape_vec_pending (
  mailbox text,
  mid text,
  queued_at timestamptz DEFAULT now(),
  PRIMARY KEY (mailbox, mid));

CREATE TABLE IF NOT EXISTS dom (
  dom text PRIMARY KEY,
  first_seen timestamptz,
  last_seen timestamptz,
  n int DEFAULT 0,
  auth_fail int DEFAULT 0);

-- Fase C2 deviation ledger, per MAILBOX: the evidence-backed deviations the baseline can
-- prove by itself (eerste_contact, nieuwe_vorm, slapend, antwoordpatroon_gebroken,
-- intentie_verschuiving). Every row carries its evidence (the stored mid hash + the
-- previous value) in detail; derivations that cannot prove, do not write.
-- Schemas created before C2 hold the legacy (addr)-keyed table; the C2 rebuild
-- (scripts/rebuild_relation.py) owns that rekey.
CREATE TABLE IF NOT EXISTS rel_dev (
  mailbox text NOT NULL,
  addr text NOT NULL,
  kind text,
  at timestamptz,
  detail text,
  PRIMARY KEY (mailbox, addr, kind, at));

-- Fase C1 columns for schemas created before the label layer existed (CREATE TABLE
-- IF NOT EXISTS above does not extend an existing table). Guard each ALTER with a
-- pg_attribute check so warm restarts acquire zero ACCESS EXCLUSIVE locks when the
-- columns already exist (PostgreSQL takes ACCESS EXCLUSIVE before checking IF NOT EXISTS).
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'msg')) AND attname = 'intent_source' AND NOT attisdropped) THEN
    ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_source text;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'msg')) AND attname = 'intent_conf' AND NOT attisdropped) THEN
    ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_conf double precision;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'msg')) AND attname = 'intent_why' AND NOT attisdropped) THEN
    ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_why text;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'msg')) AND attname = 'intent_tokens_in' AND NOT attisdropped) THEN
    ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_tokens_in int;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'msg')) AND attname = 'intent_tokens_out' AND NOT attisdropped) THEN
    ALTER TABLE msg ADD COLUMN IF NOT EXISTS intent_tokens_out int;
  END IF;
END $$;

-- ===========================================================================
-- Fase E: the card — one-time answer links for an escalated mail
-- ===========================================================================
-- One row per minted link, keyed by the 16-byte nonce in the signed token. The row is
-- inserted at mint time (when a store is available) with used_at NULL; dokimasia.cards
-- claims it with a single atomic upsert-claim ( ... WHERE card_action.used_at IS NULL
-- RETURNING ...), so a double or simultaneous click can never apply the effect twice.
-- Junk/hold are an intent: the card server writes the row and leaves
-- applied_at NULL. The daemon applies it (COPY + guarded EXPUNGE, never
-- MOVE: imapsieve learns rspamd only on COPY), even when its own mode is
-- dark — dark governs automatic decisions, not a human click.
-- ALTER below extends tables created before this split.
CREATE TABLE IF NOT EXISTS card_action (
  nonce text PRIMARY KEY,
  action text NOT NULL,
  mailbox text NOT NULL,
  addr text NOT NULL,
  mid text,
  minted_at timestamptz NOT NULL,
  used_at timestamptz,
  result text,
  remote text,
  applied_at timestamptz,
  attempts integer NOT NULL DEFAULT 0,
  source_folder text,
  uid bigint,
  uidvalidity bigint,
  skip_reason text);
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'applied_at' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS applied_at timestamptz;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'attempts' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'source_folder' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS source_folder text;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'uid' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS uid bigint;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'uidvalidity' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS uidvalidity bigint;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'card_action')) AND attname = 'skip_reason' AND NOT attisdropped) THEN
    ALTER TABLE card_action ADD COLUMN IF NOT EXISTS skip_reason text;
  END IF;
END $$;

-- One own-domain deviation floor per thread per 24h (review finding 1, 2026-11-16).
-- Sits next to the ledger's other dedupe (mail.judged_status, reputation) because
-- the judged-mail row stores the model's verdict, not this rule floor. Keys are
-- the thread hashes baseline.own_domain_thread_keys builds; raised_at is epoch
-- seconds, same clock as mail.first_seen.
CREATE TABLE IF NOT EXISTS own_domain_floor (
  thread_key text PRIMARY KEY,
  raised_at double precision NOT NULL);

-- Additive effective decision evidence; model reasons and thread verdict stay unchanged.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'mail')) AND attname = 'decision_evidence' AND NOT attisdropped) THEN
    ALTER TABLE mail ADD COLUMN IF NOT EXISTS decision_evidence text NOT NULL DEFAULT '{}';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'escalations')) AND attname = 'decision_evidence' AND NOT attisdropped) THEN
    ALTER TABLE escalations ADD COLUMN IF NOT EXISTS decision_evidence text NOT NULL DEFAULT '{}';
  END IF;
END $$;

-- Mailbox-scoped multi-domain trust tables (migration 003 mirror for Store.apply_schema()).
CREATE TABLE IF NOT EXISTS trusted_link_hosts (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  mailbox text NOT NULL,
  sender_domain text NOT NULL,
  href_host text NOT NULL,
  created_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
  created_by text NOT NULL,
  decision_id bigint,
  revoked_at timestamp with time zone,
  revoked_by text,
  CONSTRAINT trusted_link_hosts_mailbox_check CHECK (
    btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
  ),
  CONSTRAINT trusted_link_hosts_sender_domain_check CHECK (
    sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    AND sender_domain !~ '(^|\.)xn--'
    AND sender_domain !~ '\.[0-9]+$'
  ),
  CONSTRAINT trusted_link_hosts_href_host_check CHECK (
    href_host ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    AND href_host !~ '(^|\.)xn--'
    AND href_host !~ '\.[0-9]+$'
  ),
  CONSTRAINT trusted_link_hosts_distinct_check CHECK (sender_domain <> href_host),
  CONSTRAINT trusted_link_hosts_created_by_check CHECK (btrim(created_by) <> '')
);

CREATE TABLE IF NOT EXISTS trusted_sister_domains (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  mailbox text NOT NULL,
  sender_domain text NOT NULL,
  related_domain text NOT NULL,
  created_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
  created_by text NOT NULL,
  decision_id bigint,
  revoked_at timestamp with time zone,
  revoked_by text,
  CONSTRAINT trusted_sister_domains_mailbox_check CHECK (
    btrim(mailbox) <> '' AND mailbox = lower(btrim(mailbox))
  ),
  CONSTRAINT trusted_sister_domains_sender_domain_check CHECK (
    sender_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    AND sender_domain !~ '(^|\.)xn--'
    AND sender_domain !~ '\.[0-9]+$'
  ),
  CONSTRAINT trusted_sister_domains_related_domain_check CHECK (
    related_domain ~ '^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$'
    AND related_domain !~ '(^|\.)xn--'
    AND related_domain !~ '\.[0-9]+$'
  ),
  CONSTRAINT trusted_sister_domains_distinct_check CHECK (sender_domain <> related_domain),
  CONSTRAINT trusted_sister_domains_created_by_check CHECK (btrim(created_by) <> '')
);

CREATE TABLE IF NOT EXISTS passive_cname_cache (
  host text PRIMARY KEY,
  status text NOT NULL DEFAULT 'unavailable',
  chain text[] NOT NULL DEFAULT '{}'::text[],
  terminal_host text NOT NULL DEFAULT '',
  terminal_domain text NOT NULL DEFAULT '',
  esp_tracker boolean NOT NULL DEFAULT false,
  esp_name text NOT NULL DEFAULT '',
  checked_at timestamp with time zone NOT NULL DEFAULT clock_timestamp(),
  CONSTRAINT passive_cname_cache_status_check CHECK (status IN ('ok', 'none', 'unavailable'))
);

DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'trusted_link_hosts_active_uidx')) IS NULL THEN CREATE UNIQUE INDEX trusted_link_hosts_active_uidx ON trusted_link_hosts (mailbox, sender_domain, href_host) WHERE revoked_at IS NULL; END IF; END $$;
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'trusted_link_hosts_mailbox_active_idx')) IS NULL THEN CREATE INDEX trusted_link_hosts_mailbox_active_idx ON trusted_link_hosts (mailbox, created_at DESC) WHERE revoked_at IS NULL; END IF; END $$;
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'trusted_sister_domains_active_uidx')) IS NULL THEN CREATE UNIQUE INDEX trusted_sister_domains_active_uidx ON trusted_sister_domains (mailbox, LEAST(sender_domain, related_domain), GREATEST(sender_domain, related_domain)) WHERE revoked_at IS NULL; END IF; END $$;
DO $$ BEGIN IF to_regclass(format('%I.%I', current_schema(), 'trusted_sister_domains_mailbox_active_idx')) IS NULL THEN CREATE INDEX trusted_sister_domains_mailbox_active_idx ON trusted_sister_domains (mailbox, created_at DESC) WHERE revoked_at IS NULL; END IF; END $$;

-- Silent push flag + resumable initial INBOX catch-up state (migration 006 mirror for Store.apply_schema()).
DO $$
BEGIN
  IF to_regclass(format('%I.%I', current_schema(), 'alerts')) IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'alerts')) AND attname = 'suppress_push' AND NOT attisdropped) THEN
    ALTER TABLE alerts ADD COLUMN IF NOT EXISTS suppress_push boolean NOT NULL DEFAULT false;
  END IF;
  IF to_regclass(format('%I.%I', current_schema(), 'decision')) IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM pg_attribute WHERE attrelid = to_regclass(format('%I.%I', current_schema(), 'decision')) AND attname = 'suppress_push' AND NOT attisdropped) THEN
    ALTER TABLE decision ADD COLUMN IF NOT EXISTS suppress_push boolean NOT NULL DEFAULT false;
  END IF;
END $$;

CREATE TABLE IF NOT EXISTS inbox_catchup_state (
  mailbox text PRIMARY KEY,
  uidvalidity bigint NOT NULL DEFAULT 0,
  anchor_uid bigint NOT NULL DEFAULT 0,
  phase text NOT NULL DEFAULT 'initial_30d',
  status text NOT NULL DEFAULT 'idle',
  target_scope text NOT NULL DEFAULT 'initial_30d',
  target_min_uid bigint NOT NULL DEFAULT 1,
  target_max_count integer NOT NULL DEFAULT 500,
  cursor_uid bigint NOT NULL DEFAULT 0,
  batch_size integer NOT NULL DEFAULT 25,
  apply_actions boolean NOT NULL DEFAULT true,
  suppress_push boolean NOT NULL DEFAULT true,
  total_inbox_at_start integer NOT NULL DEFAULT 0,
  planned_n integer NOT NULL DEFAULT 0,
  processed_run_n integer NOT NULL DEFAULT 0,
  processed_total_n integer NOT NULL DEFAULT 0,
  skipped_total_n integer NOT NULL DEFAULT 0,
  remaining_older_n integer NOT NULL DEFAULT 0,
  oldest_remaining_at timestamp with time zone,
  prompt_eligible boolean NOT NULL DEFAULT false,
  pending_command text,
  pending_scope text,
  pending_batch_size integer,
  pending_apply_actions boolean,
  requested_by text,
  requested_at timestamp with time zone,
  last_error text,
  started_at timestamp with time zone,
  completed_at timestamp with time zone,
  updated_at timestamp with time zone NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS portal_user_prefs (
  actor_id text PRIMARY KEY
    CHECK (actor_id <> '' AND length(actor_id) <= 128),
  language text
    CHECK (language IS NULL OR language IN ('en', 'nl', 'de', 'fr')),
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


