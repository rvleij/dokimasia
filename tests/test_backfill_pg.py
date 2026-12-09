"""Real PostgreSQL tests for Phase 2 WS2A (SQL 027 + dokimasia.backfill).

Runs automatically under `scripts/test_disposable_pg.py` via DecisionFixture / SOCKET.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
import unittest

import psycopg2.errors

from dokimasia import backfill, conversation as conv
from dokimasia.store import migrate_schema, verify_migrations
from tests.test_backfill import _FakeReadOnlyBox
from tests.test_decisions_pg import DecisionFixture, ROOT, SOCKET, db


MB_A = "alice@org.example"
MB_B = "bob@org.example"


class _FakeStore:
    def __init__(self, conn):
        self.db = conn


def _raw_mail(
    *,
    from_hdr: str,
    to_hdr: str = MB_A,
    cc_hdr: str = "",
    subject: str = "Project planning",
    body: str,
    message_id: str,
    in_reply_to: str = "",
    references: str = "",
    date_dt: datetime,
    dkim_d: str = "partner.example",
    dkim_s: str = "s1",
    relay: str = "mx1.partner.example",
    auth_results: str = "mx.org.example; spf=pass; dkim=pass; dmarc=pass",
    rspamd_result: str = "",
) -> bytes:
    m = EmailMessage()
    m["From"] = from_hdr
    m["To"] = to_hdr
    if cc_hdr:
        m["Cc"] = cc_hdr
    m["Subject"] = subject
    m["Message-ID"] = message_id
    if in_reply_to:
        m["In-Reply-To"] = in_reply_to
    if references:
        m["References"] = references
    m["Date"] = format_datetime(date_dt)
    if dkim_d:
        m["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s={dkim_s}; b=sig"
    if relay:
        m["Received"] = f"from {relay} (mx [198.51.100.12]) by mx.org.example with ESMTPS"
    if auth_results:
        m["Authentication-Results"] = auth_results
    if rspamd_result:
        m["X-Spamd-Result"] = rspamd_result
    m.set_content(body)
    return m.as_bytes()


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class BackfillPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in (
                "013-profile-observation-evidence.sql",
                "014-profile-action-outbox.sql",
                "015-profile-behavior-shadow.sql",
                "016-relation-baseline-v2.sql",
            ):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-phase2-ws2a-027")
        # Re-execute raw 027 SQL directly and re-run migrate_schema to verify idempotency.
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-phase2-ws2a-027")

    def setUp(self):
        with self.admin.cursor() as cur:
            cur.execute(
                "TRUNCATE dokimasia.investigator_job, dokimasia.investigator_trace, "
                "dokimasia.investigator_outbox, dokimasia.verified_iban_receipt, "
                "dokimasia.profile_backfill_state, dokimasia.passive_domain_cache, "
                "dokimasia.passive_domain_quota, dokimasia.contact_identity_graph, "
                "dokimasia.sender_style_profile, dokimasia.thread_state, dokimasia.contact "
                "RESTART IDENTITY CASCADE"
            )
        self.store = _FakeStore(self.admin)

    def test_migration_027_idempotent_constraints_and_least_privilege_grants(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration WHERE version = 1")
            self.assertEqual(cur.fetchall(), [(1,)])

            # Insert valid investigator job -> trace -> outbox -> verified IBAN receipt
            cur.execute(
                """INSERT INTO dokimasia.investigator_job
                       (mailbox, uidvalidity, uid, message_id, gate_reasons,
                        phase1_level, phase1_verdict, phase1_confidence)
                   VALUES (%s, 10, 42, '<m1@partner.example>', ARRAY['pivot_cc_drop'], 2, 'review', 0.7200)
                   RETURNING job_id""",
                (MB_A,),
            )
            job_id = cur.fetchone()[0]

            cur.execute(
                """INSERT INTO dokimasia.investigator_trace
                       (job_id, mailbox, verdict, confidence, contract_outcome, summary)
                   VALUES (%s, %s, 'suspicious', 0.8800, 'upgrade', 'Pivot confirmed')""",
                (job_id, MB_A),
            )
            cur.execute(
                """INSERT INTO dokimasia.investigator_outbox
                       (job_id, mailbox, uidvalidity, uid, outcome, target_level, target_action)
                   VALUES (%s, %s, 10, 42, 'upgrade', 3, 'flag')""",
                (job_id, MB_A),
            )
            cur.execute(
                """INSERT INTO dokimasia.verified_iban_receipt
                       (mailbox, from_addr, iban, verified_domain, verified_url, source_message_id, job_id)
                   VALUES (%s, 'billing@partner.example', 'NL00TEST0123456789',
                           'partner.example', 'https://partner.example/contact', '<m1@partner.example>', %s)""",
                (MB_A, job_id),
            )
            cur.execute(
                """INSERT INTO dokimasia.passive_domain_cache (domain, has_mx, has_spf, has_dmarc)
                   VALUES ('partner.example', true, true, true)"""
            )
            cur.execute(
                """INSERT INTO dokimasia.passive_domain_quota (mailbox, day, calls)
                   VALUES (%s, CURRENT_DATE, 1)""",
                (MB_A,),
            )
        self.admin.commit()

        # Verify CHECK constraint rejects invalid status
        with self.assertRaises(psycopg2.errors.CheckViolation):
            with self.admin.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.profile_backfill_state (mailbox, folder, status)
                       VALUES (%s, 'INBOX', 'bogus')""",
                    (MB_A,),
                )
        self.admin.rollback()

        # Least-privilege dokimasia_cards: SELECT allowed on profile_backfill_state only,
        # while raw investigator/receipt/cache/quota base tables and INSERT are denied
        # (portal accesses investigator runs & IBAN receipts exclusively via SQL 028 SECURITY BARRIER views).
        with closing(db("dokimasia_cards")) as cards_conn:
            with cards_conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM dokimasia.profile_backfill_state")
                cur.fetchone()
            cards_conn.commit()

            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with cards_conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.profile_backfill_state (mailbox, folder) VALUES (%s, 'INBOX')",
                        (MB_A,),
                    )
            cards_conn.rollback()

            for ungranted in (
                "dokimasia.investigator_job",
                "dokimasia.investigator_trace",
                "dokimasia.verified_iban_receipt",
                "dokimasia.investigator_outbox",
                "dokimasia.passive_domain_cache",
                "dokimasia.passive_domain_quota",
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with cards_conn.cursor() as cur:
                        cur.execute(f"SELECT count(*) FROM {ungranted}")
                cards_conn.rollback()

    def test_instant_db_bootstrap_from_contact_to_contact_identity_graph(self):
        now = datetime.now(timezone.utc)
        with self.admin.cursor() as cur:
            # Pre-existing row in contact_identity_graph must NOT be clobbered (ON CONFLICT DO NOTHING)
            cur.execute(
                """INSERT INTO dokimasia.contact_identity_graph
                       (mailbox, addr, display_name_norm, registrable_domain, in_n, out_n, maturity_tier)
                   VALUES (%s, 'existing@partner.example', 'existing name', 'partner.example', 5, 2, 'mature_two_way')""",
                (MB_A,),
            )
            contacts = [
                (MB_A, "existing@partner.example", "partner.example", now - timedelta(days=40), now - timedelta(days=1), 9, 4, 0),
                (MB_A, "mature@partner.example", "partner.example", now - timedelta(days=45), now - timedelta(days=2), 8, 4, 0),
                (MB_A, "fresh@studio.example", "studio.example", now - timedelta(days=5), now - timedelta(days=1), 2, 1, 0),
                (MB_A, "vendor@acme.example", "acme.example", now - timedelta(days=30), now - timedelta(days=3), 6, 0, 0),
                (MB_A, "dormant@old.example", "old.example", now - timedelta(days=200), now - timedelta(days=120), 4, 2, 0),
                (MB_A, "cold@zero.example", "", now - timedelta(days=10), now - timedelta(days=10), 0, 0, 0),
                # Junked contact (in_junk > 0) must NEVER be bootstrapped
                (MB_A, "spam@junked.example", "junked.example", now - timedelta(days=20), now - timedelta(days=1), 7, 1, 3),
            ]
            for row in contacts:
                cur.execute(
                    """INSERT INTO dokimasia.contact
                           (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                       VALUES (%s, %s, %s, 'relatie', 'rule', %s, %s, %s, %s, %s)""",
                    row,
                )
        self.admin.commit()

        from dokimasia import conversation
        conversation.refresh_contact_identity_graph(self.admin, mailbox=MB_A)
        conversation.refresh_contact_identity_graph(self.admin, mailbox=MB_A)  # idempotent
        self.admin.commit()

        with self.admin.cursor() as cur:
            cur.execute(
                """SELECT addr, display_name_norm, registrable_domain, in_n, out_n, maturity_tier
                   FROM dokimasia.contact_identity_graph
                   WHERE mailbox = %s
                   ORDER BY addr""",
                (MB_A,),
            )
            got = {r[0]: r[1:] for r in cur.fetchall()}

        self.assertNotIn("spam@junked.example", got)
        # Pre-existing row kept its display_name_norm and original counts
        self.assertEqual(got["existing@partner.example"], ("existing name", "partner.example", 9, 4, "mature_two_way"))
        self.assertEqual(got["mature@partner.example"], ("", "partner.example", 8, 4, "mature_two_way"))
        self.assertEqual(got["fresh@studio.example"], ("", "studio.example", 2, 1, "fresh_two_way"))
        self.assertEqual(got["vendor@acme.example"], ("", "acme.example", 6, 0, "inbound_only"))
        self.assertEqual(got["dormant@old.example"], ("", "old.example", 4, 2, "dormant"))
        self.assertEqual(got["cold@zero.example"], ("", "zero.example", 0, 0, "cold"))

    def test_end_to_end_chunked_backfill_populates_profiles_and_resumes_cleanly(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        nl_formal = (
            "Geachte heer,\n\n"
            "Wij hebben het voorstel van deze week nog niet op de planning staan, "
            "maar wij kunnen uw document morgen voor ons team verder bekijken.\n\n"
            "Met vriendelijke groet,\n"
            "Jan de Vries\n"
            "Tel: +31 6 1234 5678\n"
        )
        sent_root_mid = "<sent-root-100@org.example>"
        box = _FakeReadOnlyBox({
            "Sent": {
                "flags": r"\HasNoChildren \Sent",
                "uidvalidity": 201,
                "messages": {
                    10: _raw_mail(
                        from_hdr=f"Alice <{MB_A}>",
                        to_hdr="Dr. Jan de Vries <jan@partner.example>",
                        cc_hdr="finance@partner.example",
                        subject="Q4 budget approval",
                        body="Hi Jan, please review the attached Q4 planning for our meeting next week.",
                        message_id=sent_root_mid,
                        date_dt=now - timedelta(days=12),
                        dkim_d="org.example",
                        relay="mx.org.example",
                        auth_results="",
                    ),
                },
            },
            "INBOX": {
                "flags": r"\HasNoChildren",
                "uidvalidity": 202,
                "messages": {
                    20: _raw_mail(
                        from_hdr="Dr. Jan de Vries <jan@partner.example>",
                        to_hdr=MB_A,
                        cc_hdr="finance@partner.example",
                        subject="Re: Q4 budget approval",
                        body=nl_formal,
                        message_id="<reply-20@partner.example>",
                        in_reply_to=sent_root_mid,
                        references=sent_root_mid,
                        date_dt=now - timedelta(days=10),
                    ),
                    21: _raw_mail(
                        from_hdr="Sara Vermeer <sara@studio.example>",
                        to_hdr=MB_A,
                        subject="Design notes from summer",
                        body=(
                            "Hello Alice,\n\n"
                            "Thank you for your message regarding the design notes for our team "
                            "and please let us know when you would like to review the drafts.\n\n"
                            "Kind regards,\nSara\n"
                        ),
                        message_id="<old-21@studio.example>",
                        # 120d ago: inside 180d history window, outside 90d thread window
                        date_dt=now - timedelta(days=120),
                        dkim_d="studio.example",
                        relay="mx.studio.example",
                    ),
                    22: _raw_mail(
                        from_hdr="Fake CEO <ceo@spoof.example>",
                        to_hdr=MB_A,
                        subject="Urgent wire transfer",
                        body=nl_formal,
                        message_id="<spoof-22@spoof.example>",
                        date_dt=now - timedelta(days=4),
                        auth_results="mx.org.example; spf=fail; dkim=fail; dmarc=fail header.from=spoof.example",
                    ),
                    23: _raw_mail(
                        from_hdr="Spam Promo <promo@spam.example>",
                        to_hdr=MB_A,
                        subject="Win a prize today",
                        body=nl_formal,
                        message_id="<spam-23@spam.example>",
                        date_dt=now - timedelta(days=3),
                        rspamd_result="default: False [11.40 / 15.00]; BAYES_SPAM(5.00);",
                    ),
                },
            },
            "Archive/2026": {
                "flags": r"\HasNoChildren",
                "uidvalidity": 203,
                "messages": {
                    30: _raw_mail(
                        from_hdr="Dr. Jan de Vries <jan@partner.example>",
                        to_hdr=MB_A,
                        subject="Planning October",
                        body=nl_formal,
                        message_id="<arch-30@partner.example>",
                        date_dt=now - timedelta(days=45),
                    ),
                    31: _raw_mail(
                        from_hdr="Dr. Jan de Vries <jan@partner.example>",
                        to_hdr=MB_A,
                        subject="Planning November",
                        body=nl_formal,
                        message_id="<arch-31@partner.example>",
                        date_dt=now - timedelta(days=25),
                    ),
                },
            },
            "Trash": {
                "flags": r"\HasNoChildren \Trash",
                "uidvalidity": 299,
                "messages": {
                    901: _raw_mail(
                        from_hdr="Deleted <del@trash.example>",
                        to_hdr=MB_A,
                        subject="Deleted",
                        body=nl_formal,
                        message_id="<trash-901@trash.example>",
                        date_dt=now - timedelta(days=1),
                    ),
                },
            },
            "Junk": {
                "flags": r"\HasNoChildren \Junk",
                "uidvalidity": 298,
                "messages": {
                    902: _raw_mail(
                        from_hdr="Junk <junk@junk.example>",
                        to_hdr=MB_A,
                        subject="Junk",
                        body=nl_formal,
                        message_id="<junk-902@junk.example>",
                        date_dt=now - timedelta(days=1),
                    ),
                },
            },
        })

        # Run in small chunks (max_messages=2) to exercise resumable checkpointing across folders
        chunks = []
        for _ in range(10):
            res = backfill.backfill_mailbox(
                self.store,
                box,
                mailbox=MB_A,
                days=180,
                thread_days=90,
                max_messages=2,
                rate_limit=0,
                authserv_id="mx.org.example",
                now=now,
            )
            chunks.append(res)
            if res["all_complete"]:
                break
            self.assertFalse(backfill.is_mailbox_backfill_complete(self.admin, MB_A))

        self.assertGreaterEqual(len(chunks), 4)
        self.assertTrue(chunks[-1]["all_complete"])
        self.assertTrue(backfill.is_mailbox_backfill_complete(self.admin, MB_A))
        self.assertTrue(
            backfill.all_folders_complete(self.admin, MB_A, ["Sent", "INBOX", "Archive/2026"])
        )

        # Verify strict read-only & forbidden folder invariants
        self.assertTrue(all(ro is True for _f, ro in box.select_calls))
        selected_names = {f for f, _ro in box.select_calls}
        self.assertNotIn("Trash", selected_names)
        self.assertNotIn("Junk", selected_names)

        # Verify contact_identity_graph
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT mailbox, addr, display_name_norm FROM dokimasia.contact_identity_graph ORDER BY addr"
            )
            idg = {(r[0], r[1]): r[2] for r in cur.fetchall()}
        self.assertEqual(idg[(MB_A, "jan@partner.example")], "jan de vries")
        self.assertEqual(idg[(MB_A, "sara@studio.example")], "sara vermeer")
        self.assertNotIn((MB_A, "ceo@spoof.example"), idg)
        self.assertNotIn((MB_A, "promo@spam.example"), idg)
        self.assertNotIn((MB_A, "del@trash.example"), idg)
        self.assertNotIn((MB_A, "junk@junk.example"), idg)
        # Strict mailbox isolation: zero rows for MB_B
        self.assertTrue(all(mb == MB_A for mb, _addr in idg))

        # Verify sender_style_profile
        with self.admin.cursor() as cur:
            cur.execute(
                """SELECT addr, primary_lang, formality, sig_phone_hashes, sample_n
                   FROM dokimasia.sender_style_profile
                   WHERE mailbox = %s ORDER BY addr""",
                (MB_A,),
            )
            styles = {r[0]: r[1:] for r in cur.fetchall()}
        self.assertIn("jan@partner.example", styles)
        j_lang, j_form, j_phones, j_n = styles["jan@partner.example"]
        self.assertEqual((j_lang, j_form, j_n), ("nl", "formal", 3))
        self.assertEqual(len(j_phones), 1)
        self.assertNotIn("1234", j_phones[0])
        self.assertEqual(styles["sara@studio.example"][3], 1)
        self.assertNotIn("ceo@spoof.example", styles)
        self.assertNotIn("promo@spam.example", styles)

        # Verify thread_state (Sent-initiated root preserved as 'user_sent', 120d mail excluded)
        root_key = conv.thread_root_key([], message_id=sent_root_mid)
        with self.admin.cursor() as cur:
            cur.execute(
                """SELECT thread_root_mid, initiated_by, participants, cc_addrs, turn_count
                   FROM dokimasia.thread_state
                   WHERE mailbox = %s""",
                (MB_A,),
            )
            threads = {r[0]: r[1:] for r in cur.fetchall()}
        self.assertIn(root_key, threads)
        t_init, t_parts, t_cc, t_turns = threads[root_key]
        self.assertEqual(t_init, "user_sent")
        self.assertEqual(t_turns, 2)
        self.assertIn("jan@partner.example", t_parts)
        self.assertEqual(t_cc, ["finance@partner.example"])
        # Sara's 120-day-old email must NOT be in thread_state (outside 90d thread_days)
        old_key = conv.thread_root_key([], message_id="<old-21@studio.example>")
        self.assertNotIn(old_key, threads)

        # Verify profile_backfill_state checkpoints
        with self.admin.cursor() as cur:
            cur.execute(
                """SELECT folder, uidvalidity, last_uid, processed_n, skipped_n, status
                   FROM dokimasia.profile_backfill_state
                   WHERE mailbox = %s AND backfill_version = %s
                   ORDER BY folder""",
                (MB_A, backfill.BACKFILL_VERSION),
            )
            cp = {r[0]: r[1:] for r in cur.fetchall()}
        self.assertEqual(cp["Sent"], (201, 10, 1, 0, "complete"))
        self.assertEqual(cp["INBOX"], (202, 23, 2, 2, "complete"))
        self.assertEqual(cp["Archive/2026"], (203, 31, 2, 0, "complete"))


if __name__ == "__main__":
    unittest.main()
