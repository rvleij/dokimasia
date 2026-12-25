-- A Message-ID identifies a shared message, not the headers visible to a
-- particular mailbox. In particular a delivered copy usually lacks Bcc.
-- Preserve legacy rows whose provenance cannot be reconstructed for the
-- owner only. Header backfill will repopulate each mailbox independently.
CREATE TABLE IF NOT EXISTS dokimasia.msg_recip_unattributed (
    mid text REFERENCES dokimasia.msg(mid) ON DELETE CASCADE,
    addr text NOT NULL,
    kind text NOT NULL,
    PRIMARY KEY (mid, addr, kind)
);
REVOKE ALL ON dokimasia.msg_recip_unattributed FROM PUBLIC;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_attribute WHERE attrelid = 'dokimasia.msg_recip'::regclass
          AND attname = 'mailbox' AND NOT attisdropped
    ) THEN
        ALTER TABLE dokimasia.msg_recip ADD COLUMN mailbox text;
        UPDATE dokimasia.msg_recip r SET mailbox = owners.mailbox
        FROM (
            SELECT mid, min(mailbox) AS mailbox FROM dokimasia.msg_copy
            GROUP BY mid HAVING min(mailbox) = max(mailbox)
        ) owners WHERE owners.mid = r.mid;

        WITH ambiguous AS (
            DELETE FROM dokimasia.msg_recip WHERE mailbox IS NULL
            RETURNING mid, addr, kind
        )
        INSERT INTO dokimasia.msg_recip_unattributed SELECT * FROM ambiguous;

        ALTER TABLE dokimasia.msg_recip DROP CONSTRAINT msg_recip_pkey,
            ADD PRIMARY KEY (mailbox, mid, addr, kind);
    END IF;
END $$;

-- Keep the existing 028 policy requiring a visible copy as well. This
-- restrictive policy also applies when replaying grants after a restore.
DROP POLICY IF EXISTS rls_worker_mailbox_restrictive ON dokimasia.msg_recip;
CREATE POLICY rls_worker_mailbox_restrictive ON dokimasia.msg_recip
    AS RESTRICTIVE FOR ALL TO dokimasia_worker, dokimasia_mailbox_worker_base
    USING (dokimasia.rls_mailbox_allowed(mailbox, current_user))
    WITH CHECK (dokimasia.rls_mailbox_allowed(mailbox, current_user));

CREATE OR REPLACE FUNCTION dokimasia.upsert_mailbox_msg_recip(
    p_mailbox text, p_mid text, p_addr text, p_kind text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    IF NOT dokimasia.rls_mailbox_allowed(p_mailbox) OR NOT EXISTS (
        SELECT 1 FROM dokimasia.msg_copy WHERE mailbox = p_mailbox AND mid = p_mid
    ) THEN
        RAISE insufficient_privilege USING MESSAGE = 'msg_copy not owned by mailbox';
    END IF;
    INSERT INTO dokimasia.msg_recip(mailbox, mid, addr, kind)
    VALUES (p_mailbox, p_mid, p_addr, p_kind)
    ON CONFLICT (mailbox, mid, addr, kind) DO NOTHING;
    RETURN FOUND;
END;
$$;
REVOKE ALL ON FUNCTION dokimasia.upsert_mailbox_msg_recip(text,text,text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION dokimasia.upsert_mailbox_msg_recip(text,text,text,text)
    TO dokimasia_worker, dokimasia_mailbox_worker_base;

-- Workers expire their own observations under RLS. Only this function sees
-- all observations when checking references. The caller holds the global
-- campaign lock. The server clock limits the retention cutoff.
CREATE OR REPLACE FUNCTION dokimasia.prune_shared_campaigns(p_cutoff double precision)
RETURNS void
LANGUAGE sql SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
    DELETE FROM dokimasia.shared_campaigns c
    WHERE (dokimasia.rls_is_unbound_shared_worker() OR dokimasia.rls_has_active_mailbox_binding())
      AND c.anchored_at < least(p_cutoff, extract(epoch FROM statement_timestamp()) - 2592000)
      AND NOT EXISTS (SELECT 1 FROM dokimasia.campaign_observations o WHERE o.ref = c.ref)
$$;
REVOKE ALL ON FUNCTION dokimasia.prune_shared_campaigns(double precision) FROM PUBLIC;
REVOKE UPDATE, DELETE ON dokimasia.shared_campaigns FROM dokimasia_worker, dokimasia_mailbox_worker_base;
GRANT EXECUTE ON FUNCTION dokimasia.prune_shared_campaigns(double precision)
    TO dokimasia_worker, dokimasia_mailbox_worker_base;
