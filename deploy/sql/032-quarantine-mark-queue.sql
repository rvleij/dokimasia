-- Durable, crash-safe quarantine destination marking queue (v2026.12.21 PR 1).
-- Records one deduplicated red-flag / Dokimasia-Phishing marking request per
-- verified quarantine move (mailbox, original_action_id), decoupled from the
-- immutable moved_verified receipt so retries never repeat COPY or EXPUNGE.

CREATE TABLE IF NOT EXISTS dokimasia.profile_quarantine_mark (
    mark_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    mailbox text NOT NULL,
    original_action_id bigint NOT NULL,
    decision_id bigint,
    target_folder text NOT NULL,
    dest_validity bigint NOT NULL CHECK (dest_validity >= 1 AND dest_validity <= '4294967295'::bigint),
    dest_uid bigint NOT NULL CHECK (dest_uid >= 1 AND dest_uid <= '4294967295'::bigint),
    snapshot_digest text NOT NULL CHECK (snapshot_digest ~ '^[0-9a-f]{64}$'::text),
    colour text NOT NULL CHECK (colour = ANY (ARRAY['red'::text, 'orange'::text, 'yellow'::text, 'green'::text, 'blue'::text, 'purple'::text, 'gray'::text])),
    level smallint NOT NULL CHECK (level >= 1 AND level <= 3),
    status text NOT NULL DEFAULT 'pending' CHECK (status = ANY (ARRAY['pending'::text, 'verified'::text, 'unsupported'::text, 'superseded'::text, 'failed'::text])),
    reason text NOT NULL DEFAULT '',
    attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
    proof jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(proof) = 'object'::text),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT profile_quarantine_mark_unique_move UNIQUE (mailbox, original_action_id),
    CONSTRAINT profile_quarantine_mark_action_fk
        FOREIGN KEY (mailbox, original_action_id)
        REFERENCES dokimasia.profile_action_outbox (mailbox, action_id)
        ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS profile_quarantine_mark_pending_idx
    ON dokimasia.profile_quarantine_mark (mailbox, mark_id)
    WHERE (status = 'pending'::text);

ALTER TABLE dokimasia.profile_quarantine_mark ENABLE ROW LEVEL SECURITY;
ALTER TABLE dokimasia.profile_quarantine_mark FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS mailbox_isolation ON dokimasia.profile_quarantine_mark;
CREATE POLICY mailbox_isolation ON dokimasia.profile_quarantine_mark
    FOR ALL TO dokimasia_worker, dokimasia_mailbox_worker_base
    USING (dokimasia.rls_mailbox_allowed(mailbox))
    WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox));

DROP POLICY IF EXISTS ops_read ON dokimasia.profile_quarantine_mark;
CREATE POLICY ops_read ON dokimasia.profile_quarantine_mark
    FOR SELECT TO dokimasia_ops, dokimasia_backup
    USING (true);

REVOKE ALL ON TABLE dokimasia.profile_quarantine_mark FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON TABLE dokimasia.profile_quarantine_mark
    TO dokimasia_worker, dokimasia_mailbox_worker_base;
GRANT USAGE, SELECT ON SEQUENCE dokimasia.profile_quarantine_mark_mark_id_seq
    TO dokimasia_worker, dokimasia_mailbox_worker_base;
GRANT SELECT ON TABLE dokimasia.profile_quarantine_mark
    TO dokimasia_ops, dokimasia_backup;
