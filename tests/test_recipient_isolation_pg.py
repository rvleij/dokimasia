"""Recipient provenance and global campaign expiry under real isolated PG logins."""
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import time
import unittest

import psycopg2
from psycopg2 import sql

from dokimasia import migrate, service_env
from dokimasia.campaign_metadata import DAY
from dokimasia.store import Store
from scripts.baseline_harvest import BaselineWriter
from scripts.rebuild_derived import rebuild_derived_scoped
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

SENDER = 'sender@example.test'
RECEIVER = 'receiver@example.test'
HIDDEN = 'private@example.test'
MIGRATION = Path(__file__).resolve().parents[1] / 'deploy/sql/030-mailbox-recipients-and-campaigns.sql'


@unittest.skipUnless(SOCKET, 'requires disposable PostgreSQL')
class RecipientIsolationPG(DecisionFixture, unittest.TestCase):
    def setUp(self):
        self.query('TRUNCATE msg, cursor, contact, shared_campaigns, campaign_observations CASCADE')
        self.dsns = {}
        specs = [('recipsender', SENDER, 'test-sending'), ('recipreceiver', RECEIVER, 'test-receiving')]
        with closing(db()) as conn:
            migrate.provision_mailbox_roles(conn, specs)
        for label, box, password in specs:
            role = service_env.mailbox_db_role(label)
            self.addCleanup(self.drop_login, role)
            self.dsns[box] = service_env.build_pg_uri(
                user=role, password=password, host=str(Path(SOCKET).resolve()), port='5432', dbname=test_db_name()
            )

    def drop_login(self, role):
        self.query('DELETE FROM mailbox_role_binding WHERE role_name=%s', (role,))
        self.query(sql.SQL('DROP ROLE {}').format(sql.Identifier(role)))

    def test_sent_and_delivered_in_either_order(self):
        for uid, boxes in enumerate(((SENDER, RECEIVER), (RECEIVER, SENDER)), 1):
            mid = f'shared-{uid}'
            for box in boxes:
                outbound = box == SENDER
                folder = 'Sent' if outbound else 'INBOX'
                recipients = [(mid, RECEIVER, 'to')]
                if outbound:
                    recipients.append((mid, HIDDEN, 'bcc'))
                with closing(BaselineWriter(self.dsns[box])) as writer:
                    writer.write_batch(
                        mailbox=box, folder=folder, uidvalidity=1, last_uid=uid,
                        msgs=[dict(mid=mid, from_addr=SENDER, sent_at=datetime(2026, 1, 1, tzinfo=timezone.utc))],
                        copies=[(box, folder, 1, uid, mid, folder.lower(), 'o' if outbound else 'i')],
                        contacts={}, recips=recipients,
                    )
                    self.assertEqual(writer.get_cursor(box, folder), (1, uid))
                    self.assertEqual(writer.write_recip_batch(recipients, mailbox=box), 0)

            for box in boxes:
                with closing(psycopg2.connect(self.dsns[box])) as conn, conn.cursor() as cur:
                    cur.execute('SELECT mailbox, addr, kind FROM msg_recip WHERE mid=%s', (mid,))
                    expected = [(box, RECEIVER, 'to')]
                    if box == SENDER:
                        expected.append((box, HIDDEN, 'bcc'))
                    self.assertCountEqual(cur.fetchall(), expected)
                    with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                        cur.execute("SELECT upsert_mailbox_msg_recip(%s,%s,%s,'bcc')",
                                    (SENDER if box == RECEIVER else RECEIVER, mid, HIDDEN))

        # Even with an all-mailbox connection the rebuild must join on mailbox.
        with closing(db()) as conn:
            from types import SimpleNamespace
            writer = SimpleNamespace(db=conn, schema='dokimasia')
            result = rebuild_derived_scoped(writer, [(RECEIVER, 'shared-1')])
            self.assertEqual(result['pairs'], 2)  # sender + visible recipient
            rebuild_derived_scoped(writer, [(SENDER, 'shared-1')])
        self.assertEqual(self.query('SELECT mailbox,out_n FROM contact WHERE addr=%s', (HIDDEN,)), [(SENDER, 2)])

    def test_upgrade_archives_ambiguous_recipients_once(self):
        # Recreate the 029 shape in a transaction and roll back all fixture DDL.
        with closing(db()) as conn, conn.cursor() as cur:
            cur.execute('ALTER TABLE msg_recip DROP COLUMN mailbox CASCADE')
            cur.execute('ALTER TABLE msg_recip ADD PRIMARY KEY(mid,addr,kind)')
            cur.execute("INSERT INTO msg(mid) VALUES ('single'),('both'),('orphan')")
            cur.execute("""INSERT INTO msg_copy(mailbox,folder,uidvalidity,uid,mid,folder_class)
                           VALUES (%s,'Sent',1,1,'single','sent'), (%s,'Sent',1,2,'both','sent'),
                                  (%s,'INBOX',1,1,'both','inbox')""", (SENDER, SENDER, RECEIVER))
            cur.execute("INSERT INTO msg_recip(mid,addr,kind) SELECT mid,%s,'bcc' FROM msg", (HIDDEN,))
            for _ in range(2):
                cur.execute(MIGRATION.read_text(encoding='utf-8'))
            cur.execute('SELECT mailbox,mid,addr FROM msg_recip')
            self.assertEqual(cur.fetchall(), [(SENDER, 'single', HIDDEN)])
            cur.execute('SELECT mid FROM msg_recip_unattributed ORDER BY mid')
            self.assertEqual(cur.fetchall(), [('both',), ('orphan',)])
            for role in ('dokimasia_mailbox_worker_base', 'dokimasia_worker', 'dokimasia_ops', 'dokimasia_cards'):
                cur.execute("SELECT has_table_privilege(%s,'msg_recip_unattributed','SELECT')", (role,))
                self.assertFalse(cur.fetchone()[0])

    def test_cleanup_respects_other_mailboxes_current_observations(self):
        now = time.time()
        self.query("""INSERT INTO shared_campaigns(ref,sender_domain,shape,anchored_at)
                      VALUES ('active','old.example.test','v1:a0:l0:r0',%s),
                             ('stale','old.example.test','v1:a0:l0:r0',%s)""", (now - 40 * DAY, now - 40 * DAY))
        self.query("""INSERT INTO campaign_observations(mailbox,message_token,ref,observed_at)
                      VALUES (%s,'recent','active',%s), (%s,'expired','stale',%s)""",
                   (RECEIVER, now, SENDER, now - 31 * DAY))
        with closing(Store(self.dsns[SENDER])) as store:
            store.mailbox = SENDER
            store.campaign_metadata('example.invalid', 'v1:a0:l0:r0', '<test>', now=now, write=True)
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                store._write("DELETE FROM shared_campaigns WHERE ref='active'")
        self.assertEqual(self.query("SELECT ref FROM shared_campaigns WHERE ref IN ('active','stale')"),
                         [('active',)])
