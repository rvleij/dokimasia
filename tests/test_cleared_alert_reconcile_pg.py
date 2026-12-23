"""Regression tests for Issue #170: Stage-2 clearance reconciliation of unsent decisions and alerts.

Verifies that both `soft_clear` and `iban_verified_clear` atomically set `suppress_push = true`
on cleared unsent `dokimasia.decision` and `dokimasia.alerts` rows, cancel sole-member pending
notice batches, keep `silence.py` and `scripts/dokimasia-deploy-watch.py` healthy, remain
idempotent on repeated execution, and preserve original semantics for already-sent batches,
already-printed alerts, already-answered decisions, mixed batches, and genuine delivery failures.
"""
from __future__ import annotations

import json
import time
import unittest
from uuid import uuid4

from psycopg2.extras import RealDictCursor

from dokimasia import investigator_worker, silence
from tests.test_decisions_pg import DecisionFixture, SOCKET, db
from tests.test_deploy_watch import w as deploy_watch

MBOX = "reconcile-170@example.org"


def _seed_mail_warning(
    conn,
    *,
    mailbox: str = MBOX,
    uidvalidity: int = 1,
    uid: int,
    created_at: float,
    printed_at: float | None = None,
    answered: bool = False,
) -> tuple[int, int]:
    """Insert a linked (alerts, decision) pair for one Phase-1 non-held mail warning."""
    source_id = f"{uidvalidity}:{uid}"
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO dokimasia.alerts (created_at, kind, text, mailbox, printed_at,
                                             decision_candidate, suppress_push)
               VALUES (%s, 'review', 'Phase-1 review warning', %s, %s, true, false)
               RETURNING id""",
            (created_at, mailbox, printed_at),
        )
        alert_id = int(cur.fetchone()[0])
        cur.execute(
            """INSERT INTO dokimasia.decision
                   (mailbox, kind, source_id, source_version, source_digest, status, alert_id,
                    published_at, deadline, notice_sender, notice_urgent, suppress_push,
                    answered_at, choice, effect_ref)
               VALUES (%s, 'mail', %s, 1, %s, %s, %s, to_timestamp(%s),
                       to_timestamp(%s) + interval '14 days',
                       'sender@vendor.example', true, false,
                       CASE WHEN %s THEN now() ELSE NULL END,
                       CASE WHEN %s THEN 'legit' ELSE NULL END,
                       CASE WHEN %s THEN 'effect:test-1' ELSE NULL END)
               RETURNING id""",
            (
                mailbox,
                source_id,
                f"{uid:064x}",
                "answered" if answered else "open",
                alert_id,
                created_at,
                created_at,
                answered,
                answered,
                answered,
            ),
        )
        decision_id = int(cur.fetchone()[0])
    conn.commit()
    return alert_id, decision_id


def _attach_batch(
    conn,
    decision_ids: list[int],
    *,
    state: str = "pending",
    recipient: str = "owner",
) -> str:
    batch_id = str(uuid4())
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO dokimasia.decision_notice_batch
                   (id, recipient, kind, body, state, event_id, room, confirmed_at)
               VALUES (%s, %s, 'mail', 'Notice body', %s,
                       CASE WHEN %s = 'sent' THEN '$evt-' || %s ELSE NULL END,
                       CASE WHEN %s = 'sent' THEN '!room:example' ELSE NULL END,
                       CASE WHEN %s = 'sent' THEN now() ELSE NULL END)""",
            (batch_id, recipient, state, state, batch_id[:8], state, state),
        )
        for did in decision_ids:
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_member (decision_id, recipient, batch_id)
                   VALUES (%s, %s, %s)""",
                (did, recipient, batch_id),
            )
    conn.commit()
    return batch_id


def _enqueue_and_drain_clear(conn, *, mailbox: str, uidvalidity: int, uid: int, outcome: str) -> None:
    """Run the full investigator_worker.drain_outbox() clear path for `soft_clear` or `iban_verified_clear`."""
    from tests.gap_fixtures import Box, config

    raw = (
        f"From: Sender <sender@vendor.example>\r\n"
        f"To: {mailbox}\r\n"
        f"Subject: Follow-up\r\n"
        f"Message-ID: <reconcile-{uid}@vendor.example>\r\n\r\n"
        f"Routine follow-up.\r\n"
    ).encode("utf-8")
    payload = {
        "facts": {"from_addr": "sender@vendor.example", "display_name": "Sender"},
        "phase1_level": 1,
        "phase1_verdict": "review",
        "hold_alert": False,
        "message_id": f"<reconcile-{uid}@vendor.example>",
    }
    with conn.cursor() as cur:
        cur.execute(
            """INSERT INTO dokimasia.investigator_job
                   (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict,
                    status, hold_alert, payload)
               VALUES (%s, %s, %s, %s, 1, 'review', 'completed', false, %s::jsonb)
               RETURNING job_id""",
            (mailbox, uidvalidity, uid, f"<reconcile-{uid}@vendor.example>", json.dumps(payload)),
        )
        job_id = int(cur.fetchone()[0])
        cur.execute(
            """INSERT INTO dokimasia.investigator_outbox
                   (job_id, mailbox, uidvalidity, uid, message_id, outcome, target_level,
                    target_action, target_colour, summary, status)
               VALUES (%s, %s, %s, %s, %s, %s, 0, 'none', '',
                       'Grounded safe clearance', 'queued')""",
            (job_id, mailbox, uidvalidity, uid, f"<reconcile-{uid}@vendor.example>", outcome),
        )
    conn.commit()

    class _ClearStore:
        def __init__(self, db_conn):
            self.db = db_conn
            self.dsn = "postgresql://test"

    class _ClearBox(Box):
        def __init__(self, raw_bytes, *, msg_id):
            super().__init__(raw_bytes)
            self.supports_custom_keywords = True
            self.flags = {r"\Flagged", "Dokimasia-Review"}
            self._msg_id = msg_id

        def select(self, folder, readonly=False):
            return 1

        def current_flags(self, _uid):
            return sorted(self.flags)

        def remove_flag(self, _uid, flag):
            self.flags = {f for f in self.flags if f.lower() != flag.lower()}
            return True

        def add_flag(self, _uid, flag):
            self.flags.add(flag)
            return True

        def peek_clawback_state(self, _uid):
            return {"flags": sorted(self.flags), "modseq": 1, "message_id": self._msg_id}

    from dataclasses import replace

    cfg = config(mode="flag_only")
    cfg = replace(cfg, imap=replace(cfg.imap, mailbox=mailbox))
    box = _ClearBox(raw, msg_id=f"<reconcile-{uid}@vendor.example>")
    res = investigator_worker.drain_outbox(_ClearStore(conn), cfg, box)
    assert len(res) == 1 and res[0]["status"] == "applied", res


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class ClearedAlertReconciliationPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.conn = db()
        with self.conn.cursor() as cur:
            cur.execute("DELETE FROM dokimasia.decision_notice_member")
            cur.execute("DELETE FROM dokimasia.decision_notice_batch")
            cur.execute(
                """INSERT INTO dokimasia.decision_rollout (singleton, phase, cutover_at)
                   VALUES (true, 'active', now() - interval '1 hour')
                   ON CONFLICT (singleton) DO UPDATE
                   SET phase = 'active', cutover_at = now() - interval '1 hour'"""
            )
        self.conn.commit()

    def tearDown(self):
        try:
            self.conn.close()
        finally:
            super().tearDown()

    def _read_health(self, *, now: float) -> tuple[list[dict], list[dict], list[dict]]:
        with self.conn.cursor(cursor_factory=RealDictCursor) as cur:
            rows = deploy_watch.read_alerts(cur, 0, [])
        samples = {MBOX: {"cursor": "10", "mail_stamp": [1, now], "poll_at": now}}
        _, silence_failures = silence.evaluate(samples, rows, {}, now=now, delivery_seconds=120)
        rcpt_failures = list(deploy_watch.receipt_failures(rows, samples, {}, now))
        return rows, silence_failures, rcpt_failures

    def test_soft_clear_and_iban_verified_clear_suppress_push_and_stay_healthy(self):
        base_ts = time.time() - 600.0
        for idx, outcome in enumerate(("soft_clear", "iban_verified_clear"), start=1):
            with self.subTest(outcome=outcome):
                uid = 100 + idx
                aid, did = _seed_mail_warning(self.conn, uid=uid, created_at=base_ts)
                batch_id = _attach_batch(self.conn, [did], state="pending")

                _enqueue_and_drain_clear(
                    self.conn, mailbox=MBOX, uidvalidity=1, uid=uid, outcome=outcome,
                )

                with self.conn.cursor() as cur:
                    cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did,))
                    d_status, d_supp = cur.fetchone()
                    cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid,))
                    (a_supp,) = cur.fetchone()
                    cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (batch_id,))
                    (b_state,) = cur.fetchone()
                self.assertEqual(d_status, "expired")
                self.assertTrue(d_supp)
                self.assertTrue(a_supp)
                self.assertEqual(b_state, "cancelled")

                # Repeated processing must be idempotent.
                with self.conn.cursor() as cur:
                    exp_n, canc_n = investigator_worker._reconcile_cleared_decision_and_notices(
                        cur, MBOX, 1, uid,
                    )
                self.conn.commit()
                self.assertEqual((exp_n, canc_n), (0, 0))

        rows, silence_failures, rcpt_failures = self._read_health(now=base_ts + 600.0)
        self.assertEqual(rows, [])
        self.assertEqual(silence_failures, [])
        self.assertEqual(rcpt_failures, [])

    def test_soft_clear_before_batch_creation_suppresses_push(self):
        base_ts = time.time() - 600.0
        aid, did = _seed_mail_warning(self.conn, uid=201, created_at=base_ts)

        with self.conn.cursor() as cur:
            exp_n, canc_n = investigator_worker._reconcile_cleared_decision_and_notices(
                cur, MBOX, 1, 201,
            )
        self.conn.commit()
        self.assertEqual((exp_n, canc_n), (1, 0))

        with self.conn.cursor() as cur:
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did,))
            self.assertEqual(cur.fetchone(), ("expired", True))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid,))
            self.assertEqual(cur.fetchone(), (True,))

        rows, silence_failures, rcpt_failures = self._read_health(now=base_ts + 600.0)
        self.assertEqual(rows, [])
        self.assertEqual(silence_failures, [])
        self.assertEqual(rcpt_failures, [])

    def test_preserves_already_sent_already_printed_and_already_answered_items(self):
        base_ts = time.time() - 600.0
        # 1) Already-sent notice batch: decision expires, suppress_push stays False.
        aid_sent, did_sent = _seed_mail_warning(self.conn, uid=301, created_at=base_ts)
        batch_sent = _attach_batch(self.conn, [did_sent], state="sent")
        # 2) Already-printed alert: decision expires, suppress_push stays False.
        aid_printed, did_printed = _seed_mail_warning(
            self.conn, uid=302, created_at=base_ts, printed_at=base_ts + 5.0,
        )
        # 3) Already-answered decision: untouched.
        aid_ans, did_ans = _seed_mail_warning(self.conn, uid=303, created_at=base_ts, answered=True)

        with self.conn.cursor() as cur:
            r1 = investigator_worker._reconcile_cleared_decision_and_notices(cur, MBOX, 1, 301)
            r2 = investigator_worker._reconcile_cleared_decision_and_notices(cur, MBOX, 1, 302)
            r3 = investigator_worker._reconcile_cleared_decision_and_notices(cur, MBOX, 1, 303)
        self.conn.commit()
        self.assertEqual(r1, (1, 0))
        self.assertEqual(r2, (1, 0))
        self.assertEqual(r3, (0, 0))

        with self.conn.cursor() as cur:
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_sent,))
            self.assertEqual(cur.fetchone(), ("expired", False))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_sent,))
            self.assertEqual(cur.fetchone(), (False,))
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (batch_sent,))
            self.assertEqual(cur.fetchone(), ("sent",))

            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_printed,))
            self.assertEqual(cur.fetchone(), ("expired", False))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_printed,))
            self.assertEqual(cur.fetchone(), (False,))

            cur.execute("SELECT status, suppress_push, choice FROM dokimasia.decision WHERE id = %s", (did_ans,))
            self.assertEqual(cur.fetchone(), ("answered", False, "legit"))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_ans,))
            self.assertEqual(cur.fetchone(), (False,))

    def test_mixed_batch_and_genuine_delivery_failure_retain_semantics(self):
        base_ts = time.time() - 600.0
        # Mixed pending batch: uid 401 cleared, uid 402 still open.
        aid_clear, did_clear = _seed_mail_warning(self.conn, uid=401, created_at=base_ts)
        aid_keep, did_keep = _seed_mail_warning(self.conn, uid=402, created_at=base_ts)
        mixed_batch = _attach_batch(self.conn, [did_clear, did_keep], state="pending")
        # Genuine unrelated undelivered failure: uid 403.
        aid_fail, did_fail = _seed_mail_warning(self.conn, uid=403, created_at=base_ts)

        with self.conn.cursor() as cur:
            exp_n, canc_n = investigator_worker._reconcile_cleared_decision_and_notices(
                cur, MBOX, 1, 401,
            )
        self.conn.commit()
        self.assertEqual((exp_n, canc_n), (1, 0))

        with self.conn.cursor() as cur:
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (mixed_batch,))
            self.assertEqual(cur.fetchone(), ("pending",))
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_clear,))
            self.assertEqual(cur.fetchone(), ("expired", True))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_clear,))
            self.assertEqual(cur.fetchone(), (True,))
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_keep,))
            self.assertEqual(cur.fetchone(), ("open", False))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_keep,))
            self.assertEqual(cur.fetchone(), (False,))
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_fail,))
            self.assertEqual(cur.fetchone(), ("open", False))

        rows, silence_failures, rcpt_failures = self._read_health(now=base_ts + 600.0)
        visible_alert_ids = [int(r["id"]) for r in rows]
        self.assertNotIn(aid_clear, visible_alert_ids)
        self.assertIn(aid_keep, visible_alert_ids)
        self.assertIn(aid_fail, visible_alert_ids)
        self.assertEqual(
            {f["alert_id"] for f in silence_failures if f["reason"] == "undelivered_alert"},
            {aid_keep, aid_fail},
        )
        self.assertEqual(
            {f["alert_id"] for f in rcpt_failures if f["reason"] == "missing_Matrix_GET_receipt"},
            {aid_keep, aid_fail},
        )

    def test_preserves_uncertain_batch_without_hiding_delivery_anomaly(self):
        base_ts = time.time() - 600.0
        aid, did = _seed_mail_warning(self.conn, uid=501, created_at=base_ts)
        batch_id = _attach_batch(self.conn, [did], state="uncertain", recipient="owner-uncertain")

        with self.conn.cursor() as cur:
            exp_n, canc_n = investigator_worker._reconcile_cleared_decision_and_notices(
                cur, MBOX, 1, 501,
            )
        self.conn.commit()
        self.assertEqual((exp_n, canc_n), (1, 0))

        with self.conn.cursor() as cur:
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did,))
            self.assertEqual(cur.fetchone(), ("expired", False))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid,))
            self.assertEqual(cur.fetchone(), (False,))
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (batch_id,))
            self.assertEqual(cur.fetchone(), ("uncertain",))

    def test_night_batch_preserves_answered_sibling_and_cancels_sole_member(self):
        base_ts = time.time() - 600.0
        # Night batch with cleared open decision + already-answered sibling must stay pending.
        aid_open, did_open = _seed_mail_warning(self.conn, uid=601, created_at=base_ts)
        aid_ans, did_ans = _seed_mail_warning(self.conn, uid=602, created_at=base_ts, answered=True)
        mixed_night = str(uuid4())
        with self.conn.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_batch
                       (id, recipient, kind, body, state, quiet_until)
                   VALUES (%s, 'owner-night-mix', 'night', 'Night summary', 'pending', now() + interval '1 hour')""",
                (mixed_night,),
            )
            for did in (did_open, did_ans):
                cur.execute(
                    """INSERT INTO dokimasia.decision_notice_member (decision_id, recipient, batch_id)
                       VALUES (%s, 'owner-night-mix', %s)""",
                    (did, mixed_night),
                )
        self.conn.commit()

        # Sole-member night batch must cancel when its only member clears.
        aid_sole, did_sole = _seed_mail_warning(self.conn, uid=603, created_at=base_ts)
        sole_night = str(uuid4())
        with self.conn.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_batch
                       (id, recipient, kind, body, state, quiet_until)
                   VALUES (%s, 'owner-night-sole', 'night', 'Night summary', 'pending', now() + interval '1 hour')""",
                (sole_night,),
            )
            cur.execute(
                """INSERT INTO dokimasia.decision_notice_member (decision_id, recipient, batch_id)
                   VALUES (%s, 'owner-night-sole', %s)""",
                (did_sole, sole_night),
            )
        self.conn.commit()

        with self.conn.cursor() as cur:
            r_mix = investigator_worker._reconcile_cleared_decision_and_notices(cur, MBOX, 1, 601)
            r_sole = investigator_worker._reconcile_cleared_decision_and_notices(cur, MBOX, 1, 603)
        self.conn.commit()
        self.assertEqual(r_mix, (1, 0))
        self.assertEqual(r_sole, (1, 1))

        with self.conn.cursor() as cur:
            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (mixed_night,))
            self.assertEqual(cur.fetchone(), ("pending",))
            cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did_open,))
            self.assertEqual(cur.fetchone(), ("expired", True))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_open,))
            self.assertEqual(cur.fetchone(), (True,))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_ans,))
            self.assertEqual(cur.fetchone(), (False,))

            cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (sole_night,))
            self.assertEqual(cur.fetchone(), ("cancelled",))
            cur.execute("SELECT suppress_push FROM dokimasia.alerts WHERE id = %s", (aid_sole,))
            self.assertEqual(cur.fetchone(), (True,))

    def test_concurrent_inflight_send_batch_no_deadlock_preserves_sent_semantics(self):
        import threading

        base_ts = time.time() - 600.0
        aid, did = _seed_mail_warning(self.conn, uid=701, created_at=base_ts)
        batch_id = _attach_batch(self.conn, [did], state="pending", recipient="owner-race")

        sender_conn = db()
        reconcile_conn = db()
        reconcile_started = threading.Event()
        reconcile_result: dict[str, object] = {}

        try:
            # Connection 1 mimics decision_notices._send_batch: locks batch row first,
            # waits for outbound HTTP push, then marks batch 'sent' and alerts.printed_at.
            with sender_conn.cursor() as cur:
                cur.execute(
                    "SELECT id FROM dokimasia.decision_notice_batch WHERE id = %s FOR UPDATE",
                    (batch_id,),
                )
                self.assertIsNotNone(cur.fetchone())

            def _run_reconcile():
                try:
                    with reconcile_conn.cursor() as cur:
                        reconcile_started.set()
                        res = investigator_worker._reconcile_cleared_decision_and_notices(
                            cur, MBOX, 1, 701,
                        )
                    reconcile_conn.commit()
                    reconcile_result["res"] = res
                except Exception as exc:
                    reconcile_conn.rollback()
                    reconcile_result["error"] = exc

            t = threading.Thread(target=_run_reconcile, daemon=True)
            t.start()
            self.assertTrue(reconcile_started.wait(timeout=5.0))
            # Give Connection 2 a moment to block on decision_notice_batch FOR UPDATE.
            time.sleep(0.15)
            self.assertTrue(t.is_alive(), "reconcile should block on batch lock while send is in flight")

            with sender_conn.cursor() as cur:
                cur.execute(
                    """UPDATE dokimasia.decision_notice_batch
                       SET state = 'sent', event_id = '$evt-race', room = '!room:example', confirmed_at = now()
                       WHERE id = %s""",
                    (batch_id,),
                )
                cur.execute(
                    "UPDATE dokimasia.alerts SET printed_at = %s WHERE id = %s",
                    (base_ts + 30.0, aid),
                )
            sender_conn.commit()

            t.join(timeout=10.0)
            self.assertFalse(t.is_alive(), "reconcile thread did not finish after sender commit")
            self.assertNotIn("error", reconcile_result, f"unexpected deadlock/error: {reconcile_result.get('error')!r}")
            self.assertEqual(reconcile_result.get("res"), (1, 0))

            with self.conn.cursor() as cur:
                cur.execute("SELECT state FROM dokimasia.decision_notice_batch WHERE id = %s", (batch_id,))
                self.assertEqual(cur.fetchone(), ("sent",))
                cur.execute("SELECT status, suppress_push FROM dokimasia.decision WHERE id = %s", (did,))
                self.assertEqual(cur.fetchone(), ("expired", False))
                cur.execute("SELECT printed_at IS NOT NULL, suppress_push FROM dokimasia.alerts WHERE id = %s", (aid,))
                self.assertEqual(cur.fetchone(), (True, False))
        finally:
            sender_conn.close()
            reconcile_conn.close()


if __name__ == "__main__":
    unittest.main()
