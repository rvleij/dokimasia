"""PG integration tests for PR 1 (v2026.12.21): unbound protective moves, durable quarantine marks, RLS, and fallback recovery."""
from __future__ import annotations

import hashlib
from types import SimpleNamespace
import unittest

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import decisions, migrate, profile_actions
from tests.test_decisions_pg import DecisionFixture, SOCKET, test_db_name
from tests.test_pr1_delivery_safety import _FakeMailbox

ALICE = "alice@example.com"
BOB = "bob@example.com"


def _cfg(mailbox: str = ALICE):
    return SimpleNamespace(
        imap=SimpleNamespace(mailbox=mailbox),
        actions=SimpleNamespace(
            mode="move",
            flag_review=True,
            apple_mail_colours=True,
            thunderbird_labels=False,
            gmail_labels=False,
            gmail_star_warnings=True,
        ),
        folders=SimpleNamespace(review="AI Quarantine"),
        trusted_senders=frozenset(),
    )


@unittest.skipUnless(SOCKET, "PostgreSQL integration socket unavailable")
class TestPR1DeliverySafetyPG(DecisionFixture, unittest.TestCase):
    @property
    def dsn(self) -> str:
        return f"host={SOCKET} dbname={test_db_name()} user=postgres"

    def _insert_mail(self, cur, *, mailbox: str, uv: int, uid: int, from_addr: str, message_id: str):
        cur.execute("INSERT INTO dokimasia.mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING", (mailbox,))
        cur.execute(
            """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, status, from_addr, from_domain, subject, verdict, category)
               VALUES (%s, %s, %s, %s, 1, 'classified', %s, 'malformed.example', 'Urgent', 'phishing', 'other')""",
            (mailbox, uv, uid, message_id, from_addr),
        )

    def test_broken_mid_and_broken_from_quarantine_and_mark_without_unlocking_portal_binding(self):
        snap_mid = hashlib.sha256(b"pg-broken-mid").hexdigest()
        snap_from = hashlib.sha256(b"pg-broken-from").hexdigest()

        with psycopg2.connect(self.dsn) as db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET search_path TO dokimasia, public")
            # Confirm migration 032 installed profile_quarantine_mark with RLS enabled (not forced)
            # and both PERMISSIVE and RESTRICTIVE policies using current_user.
            cur.execute(
                """SELECT relrowsecurity, relforcerowsecurity
                     FROM pg_class c
                     JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'dokimasia' AND c.relname = 'profile_quarantine_mark'"""
            )
            rls = cur.fetchone()
            self.assertIsNotNone(rls)
            self.assertTrue(rls["relrowsecurity"])
            self.assertFalse(rls["relforcerowsecurity"])

            cur.execute(
                """SELECT polname, polpermissive, pg_get_expr(polqual, polrelid) AS qual
                     FROM pg_policy p
                     JOIN pg_class c ON c.oid = p.polrelid
                     JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'dokimasia' AND c.relname = 'profile_quarantine_mark'"""
            )
            pols = {r["polname"]: (r["polpermissive"], r["qual"] or "") for r in cur.fetchall()}
            self.assertIn("rls_worker_mailbox", pols)
            self.assertIn("rls_worker_mailbox_restrictive", pols)
            self.assertTrue(pols["rls_worker_mailbox"][0])
            self.assertFalse(pols["rls_worker_mailbox_restrictive"][0])
            self.assertIn("CURRENT_USER", pols["rls_worker_mailbox_restrictive"][1].upper())

            # Case 1: broken Message-ID -> empty string stored by _process_uid().
            self._insert_mail(cur, mailbox=ALICE, uv=100, uid=42, from_addr="phish@malformed.example", message_id="")
            d1 = profile_actions.intake(
                cur,
                mailbox=ALICE,
                uv=100,
                uid=42,
                snapshot=snap_mid,
                dossier={"version": 1, "level": 3, "hard": False, "high_confidence_hard": False,
                         "payment_change": False, "protected": False, "sender_unique": True},
                action="flag_and_move",
                colour="red",
                want_card=True,
                may_flag=True,
                may_move=True,
            )
            self.assertIsNotNone(d1)

            # Case 2: broken From -> sender_ok() fails.
            self._insert_mail(cur, mailbox=ALICE, uv=100, uid=43, from_addr="noreply@brand.example #test",
                              message_id="<ok-mid@example.test>")
            d2 = profile_actions.intake(
                cur,
                mailbox=ALICE,
                uv=100,
                uid=43,
                snapshot=snap_from,
                dossier={"version": 1, "level": 3, "hard": False, "high_confidence_hard": False,
                         "payment_change": False, "protected": False, "sender_unique": False},
                action="flag_and_move",
                colour="red",
                want_card=True,
                may_flag=True,
                may_move=True,
            )
            self.assertIsNotNone(d2)

            # Broken From MUST stay locked out of portal/learning digest.
            cur.execute("SELECT * FROM decision WHERE id=%s", (d2,))
            drow2 = cur.fetchone()
            mrow2 = decisions._mail_source(cur, ALICE, 100, 43)
            self.assertIsNone(decisions.mail_digest(cur, drow2, mrow2))

            cur.execute(
                """SELECT decision_id, effective_action, reason, status
                     FROM profile_action_outbox
                    WHERE mailbox=%s ORDER BY action_id""",
                (ALICE,),
            )
            outbox = cur.fetchall()
            self.assertEqual(len(outbox), 2)
            self.assertEqual([r["effective_action"] for r in outbox], ["move", "move"])
            self.assertEqual([r["reason"] for r in outbox],
                             ["unbound_high_risk_quarantine", "unbound_high_risk_quarantine"])

        # Drain UID 42 on a Tier-A UIDPLUS server -> moves to AI Quarantine AND marks red + Dokimasia-Phishing.
        box_a = _FakeMailbox(snap_mid, tier_a=True)
        profile_actions.drain(self.dsn, _cfg(ALICE), box_a, limit=1)
        self.assertEqual(box_a.copy_calls, 1)
        self.assertEqual(box_a.expunge_calls, 1)
        self.assertIn(r"\Flagged", box_a.dest_flags)
        self.assertIn("Dokimasia-Phishing", box_a.dest_flags)
        self.assertNotIn(r"\Seen", box_a.dest_flags)

        # Drain UID 43 on a Tier-A server as well -> moves & marks cleanly.
        box_b = _FakeMailbox(snap_from, tier_a=True)
        profile_actions.drain(self.dsn, _cfg(ALICE), box_b, limit=5)
        self.assertEqual(box_b.copy_calls, 1)
        self.assertEqual(box_b.expunge_calls, 1)
        self.assertIn("Dokimasia-Phishing", box_b.dest_flags)

        with psycopg2.connect(self.dsn) as db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET search_path TO dokimasia, public")
            cur.execute(
                """SELECT original_action_id, status, reason, target_folder
                     FROM profile_quarantine_mark
                    WHERE mailbox=%s ORDER BY mark_id""",
                (ALICE,),
            )
            marks = cur.fetchall()
            self.assertEqual(len(marks), 2)
            self.assertTrue(all(m["status"] == "verified" and m["reason"] == "mark_verified" for m in marks))

        # Non-superuser per-mailbox RLS isolation & reapply_grants idempotency.
        from contextlib import closing
        with closing(psycopg2.connect(self.dsn)) as admin_conn:
            res = migrate.reapply_grants(admin_conn)
            self.assertTrue(res["ok"], res)
            migrate.provision_mailbox_roles(
                admin_conn,
                [("pr1_alice", ALICE, "pr1-alice-pw-test"), ("pr1_bob", BOB, "pr1-bob-pw-test")],
            )
        try:
            with psycopg2.connect(
                f"host={SOCKET} dbname={test_db_name()} user=dokimasia_mb_pr1_alice password=pr1-alice-pw-test"
            ) as aconn, aconn.cursor() as acur:
                acur.execute("SELECT count(*) FROM dokimasia.profile_quarantine_mark")
                self.assertEqual(acur.fetchone()[0], 2)

            with psycopg2.connect(
                f"host={SOCKET} dbname={test_db_name()} user=dokimasia_mb_pr1_bob password=pr1-bob-pw-test"
            ) as bconn, bconn.cursor() as bcur:
                bcur.execute("SELECT count(*) FROM dokimasia.profile_quarantine_mark")
                self.assertEqual(bcur.fetchone()[0], 0)
                with self.assertRaises(psycopg2.Error):
                    bcur.execute(
                        """INSERT INTO dokimasia.profile_quarantine_mark
                               (mailbox, original_action_id, target_folder, dest_validity, dest_uid,
                                snapshot_digest, colour, level)
                           VALUES (%s, 999, 'AI Quarantine', 200, 99, %s, 'red', 3)""",
                        (ALICE, snap_mid),
                    )
                bconn.rollback()
        finally:
            with psycopg2.connect(self.dsn) as admin_conn, admin_conn.cursor() as acur:
                acur.execute(
                    "DELETE FROM dokimasia.mailbox_role_binding WHERE role_name IN ('dokimasia_mb_pr1_alice', 'dokimasia_mb_pr1_bob')"
                )
                for rname in ("dokimasia_mb_pr1_alice", "dokimasia_mb_pr1_bob"):
                    acur.execute(f"DROP ROLE IF EXISTS {rname}")

    def test_tier_b_fallback_crash_recovery_reconciles_as_flag_without_pausing_mailbox(self):
        snap = hashlib.sha256(b"pg-tier-b-crash-recovery").hexdigest()
        with psycopg2.connect(self.dsn) as db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET search_path TO dokimasia, public")
            self._insert_mail(cur, mailbox=BOB, uv=100, uid=42, from_addr="phish@malformed.example", message_id="")
            d_id = profile_actions.intake(
                cur,
                mailbox=BOB,
                uv=100,
                uid=42,
                snapshot=snap,
                dossier={"version": 1, "level": 3, "hard": False, "high_confidence_hard": False,
                         "payment_change": False, "protected": False, "sender_unique": True},
                action="flag_and_move",
                colour="red",
                want_card=True,
                may_flag=True,
                may_move=True,
            )
            self.assertIsNotNone(d_id)
            # Simulate crash right after _run_move fell back to _run_flag and staged status='applying', stage='flag'.
            cur.execute(
                """UPDATE profile_action_outbox
                      SET status='applying', stage='flag',
                          proof='{"fallback_reason":"tier_b_unbound_flag_only"}'::jsonb
                    WHERE mailbox=%s AND decision_id=%s""",
                (BOB, d_id),
            )

        # IMAP server already received the red flag before the worker disconnected.
        box = _FakeMailbox(snap, tier_a=False, src_flags=[r"\Flagged", "Dokimasia-Phishing"])
        profile_actions.drain(self.dsn, _cfg(BOB), box, limit=5)

        with psycopg2.connect(self.dsn) as db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET search_path TO dokimasia, public")
            cur.execute(
                """SELECT r.status, r.reason, r.proof->>'fallback_reason' AS fallback_reason
                     FROM profile_action_receipt r
                     JOIN profile_action_outbox o USING (action_id)
                    WHERE o.mailbox=%s AND o.decision_id=%s""",
                (BOB, d_id),
            )
            rcpt = cur.fetchone()
            self.assertIsNotNone(rcpt)
            self.assertEqual(rcpt["status"], "succeeded")
            self.assertEqual(rcpt["reason"], "flag_verified")
            self.assertEqual(rcpt["fallback_reason"], "tier_b_unbound_flag_only")
            # Mailbox must NOT have been paused to card_only!
            self.assertNotEqual(profile_actions.policy(cur, BOB)["mode"], "card_only")


if __name__ == "__main__":
    unittest.main()
