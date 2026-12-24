"""PR 2.3 (External Review #4): Folder-move trust provenance, 15s dwell / >=5 burst,
once-per-delivery credit cap, payment non-override, cross-mailbox isolation, and delayed reversal.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import unittest

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import profile_behavior as pb
from scripts import tactic_learn_tick
from tests.test_decisions_pg import DecisionFixture, SOCKET, db


ALICE = "alice@example.org"
BOB = "bob@example.org"


def _maps(inbox_uids, junk_uids=(), archive_uids=(), *, uv: int = 1, at: datetime):
    ts = at.isoformat()
    return {
        "inbox": ["INBOX", uv, pb.pack_uids(sorted(inbox_uids)), ts, ts],
        "junk": ["Junk", uv, pb.pack_uids(sorted(junk_uids)), ts, ts, {"deleted": []}],
        "archive": ["Archive", uv, pb.pack_uids(sorted(archive_uids)), ts, ts, {"deleted": []}],
    }


def _safe_evidence(*, payment: dict | None = None, signal_codes: list[str] | None = None,
                   hard: bool = False) -> dict:
    return {
        "version": 1,
        "floor": "safe",
        "hard": hard,
        "hard_hits": ["hard_hit"] if hard else [],
        "signal_codes": list(signal_codes or ()),
        "payment": payment or {},
        "investigation_evidence": {
            "auth": {"spf": "pass", "dkim": "pass", "dkim_aligned": True, "dmarc": "pass"},
        },
    }


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class FolderMoveProvenancePgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                (ALICE, BOB),
            )
            cur.execute(
                "TRUNCATE profile_behavior_event, profile_behavior_poll, profile_behavior_pilot, "
                "investigator_job, decision_review_result, decision, alerts, mail, msg_copy, msg, "
                "contact, payment_anchors, tactic_memory RESTART IDENTITY CASCADE"
            )

    def _seed_mail(
        self, cur, *, mailbox: str, uid: int, mid: str, from_addr: str,
        first_seen: datetime, verdict: str = "safe", evidence: dict | None = None,
        uv: int = 1, category: str = "personal",
    ) -> None:
        dom = from_addr.rsplit("@", 1)[-1]
        cur.execute(
            """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, reasons, status, decision_evidence)
               VALUES (%s, %s, %s, %s, %s, %s, %s,
                       'Subject', %s, 0.92, %s, 'reason', 'classified', %s)""",
            (
                mailbox, uv, uid, mid, first_seen.timestamp(), from_addr, dom,
                verdict, category, json.dumps(evidence if evidence is not None else _safe_evidence()),
            ),
        )

    def _run_polls(
        self, cur, mailbox: str, snapshots: list[tuple[datetime, dict, dict | None]],
        *, start_poll_id: int | None = None,
    ) -> int:
        prev = start_poll_id
        for at, maps, target_mids in snapshots:
            pb.apply_round(
                cur, mailbox, prev, at, at + timedelta(seconds=1), maps, {},
                target_mids=target_mids, unified_default=True,
            )
            cur.execute(
                "SELECT max(poll_id) AS id FROM dokimasia.profile_behavior_poll WHERE mailbox = %s",
                (mailbox,),
            )
            prev = cur.fetchone()["id"]
        return int(prev)

    def test_15s_dwell_floor_and_human_archive_credit(self) -> None:
        t0 = datetime(2026, 12, 24, 9, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(seconds=30)
        t2 = t1 + timedelta(seconds=30)
        t3 = t2 + timedelta(seconds=30)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Fast Sieve auto-archive: arrived 5 seconds before move poll t2+1s (dwell = 5s < 15s)
            self._seed_mail(
                cur, mailbox=ALICE, uid=10, mid="<sieve-fast@auto.test>",
                from_addr="sieve@auto.test", first_seen=t2 - timedelta(seconds=4),
            )
            # Human archive: arrived at t0, moved at t2 (dwell = 61s >= 15s)
            self._seed_mail(
                cur, mailbox=ALICE, uid=11, mid="<human-slow@legit.test>",
                from_addr="human@legit.test", first_seen=t0,
            )
            mids = {
                ("Archive", 1, 200): ("<sieve-fast@auto.test>", "sieve@auto.test"),
                ("Archive", 1, 201): ("<human-slow@legit.test>", "human@legit.test"),
            }
            self._run_polls(cur, ALICE, [
                (t0, _maps([10, 11], at=t0), None),
                (t1, _maps([10, 11], at=t1), None),
                (t2, _maps([], archive_uids=[200, 201], at=t2), None),
                (t3, _maps([], archive_uids=[200, 201], at=t3), mids),
            ])
            cur.execute(
                "SELECT message_id, provenance, trust_credited, baseline_applied "
                "FROM dokimasia.profile_behavior_event WHERE mailbox = %s",
                (ALICE,),
            )
            evs = {r["message_id"]: (r["provenance"], r["trust_credited"], r["baseline_applied"]) for r in cur.fetchall()}
            self.assertEqual(evs["<sieve-fast@auto.test>"], ("automated_suspect", False, False))
            self.assertEqual(evs["<human-slow@legit.test>"], ("human_likely", True, True))

            cur.execute("SELECT addr, in_n FROM dokimasia.contact WHERE mailbox = %s", (ALICE,))
            contacts = {r["addr"]: r["in_n"] for r in cur.fetchall()}
            self.assertNotIn("sieve@auto.test", contacts)
            self.assertEqual(contacts["human@legit.test"], 1)

    def test_five_distinct_sender_burst_flagged_automated_suspect(self) -> None:
        t0 = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=2)
        t2 = t1 + timedelta(minutes=2)
        t3 = t2 + timedelta(minutes=2)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            uids = list(range(10, 15))
            arch_uids = list(range(210, 215))
            mids = {}
            for i, (u, au) in enumerate(zip(uids, arch_uids), start=1):
                addr = f"sender{i}@bulk{i}.test"
                mid = f"<burst-{i}@bulk{i}.test>"
                self._seed_mail(cur, mailbox=ALICE, uid=u, mid=mid, from_addr=addr, first_seen=t0)
                mids[("Archive", 1, au)] = (mid, addr)
            self._run_polls(cur, ALICE, [
                (t0, _maps(uids, at=t0), None),
                (t1, _maps(uids, at=t1), None),
                (t2, _maps([], archive_uids=arch_uids, at=t2), None),
                (t3, _maps([], archive_uids=arch_uids, at=t3), mids),
            ])
            cur.execute(
                "SELECT provenance, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox = %s",
                (ALICE,),
            )
            rows = cur.fetchall()
            self.assertEqual(len(rows), 5)
            self.assertTrue(all(r["provenance"] == "automated_suspect" and not r["trust_credited"] for r in rows))
            cur.execute("SELECT count(*) AS n FROM dokimasia.contact WHERE mailbox = %s AND in_n > 0", (ALICE,))
            self.assertEqual(cur.fetchone()["n"], 0)

    def test_pending_investigation_and_payment_warning_and_unconfirmed_review_block_credit(self) -> None:
        t0 = datetime(2026, 12, 24, 11, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=2)
        t2 = t1 + timedelta(minutes=2)
        t3 = t2 + timedelta(minutes=2)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # 1) Pending Stage-2 investigator job
            self._seed_mail(cur, mailbox=ALICE, uid=20, mid="<pending@inv.test>", from_addr="p@inv.test", first_seen=t0)
            cur.execute(
                """INSERT INTO dokimasia.investigator_job
                       (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, payload, status, gate_reasons)
                   VALUES (%s, 1, 20, '<pending@inv.test>', 0, 'safe', '{}'::jsonb, 'queued', ARRAY['pretext_thread_pivot'])""",
                (ALICE,),
            )
            # 2) Active payment warning (unanchored IBAN)
            self._seed_mail(
                cur, mailbox=ALICE, uid=21, mid="<paywarn@bank.test>", from_addr="billing@bank.test",
                first_seen=t0, verdict="safe",
                evidence=_safe_evidence(
                    payment={"accounts": [{"iban": "NL91ABNA0417164300"}], "unknown_accounts": ["NL91ABNA0417164300"]},
                    signal_codes=["unanchored_iban"],
                ),
            )
            # 3) Non-safe review verdict without explicit portal approval
            self._seed_mail(
                cur, mailbox=ALICE, uid=22, mid="<unconfirmed@rev.test>", from_addr="u@rev.test",
                first_seen=t0, verdict="review",
            )
            mids = {
                ("Archive", 1, 220): ("<pending@inv.test>", "p@inv.test"),
                ("Archive", 1, 221): ("<paywarn@bank.test>", "billing@bank.test"),
                ("Archive", 1, 222): ("<unconfirmed@rev.test>", "u@rev.test"),
            }
            self._run_polls(cur, ALICE, [
                (t0, _maps([20, 21, 22], at=t0), None),
                (t1, _maps([20, 21, 22], at=t1), None),
                (t2, _maps([], archive_uids=[220, 221, 222], at=t2), None),
                (t3, _maps([], archive_uids=[220, 221, 222], at=t3), mids),
            ])
            cur.execute(
                "SELECT message_id, provenance, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox = %s",
                (ALICE,),
            )
            evs = {r["message_id"]: (r["provenance"], r["trust_credited"]) for r in cur.fetchall()}
            self.assertEqual(evs["<pending@inv.test>"], ("pending_investigation", False))
            self.assertEqual(evs["<paywarn@bank.test>"], ("human_likely", False))
            self.assertEqual(evs["<unconfirmed@rev.test>"], ("human_likely", False))
            cur.execute("SELECT count(*) AS n FROM dokimasia.contact WHERE mailbox = %s AND in_n > 0", (ALICE,))
            self.assertEqual(cur.fetchone()["n"], 0)
            cur.execute("SELECT count(*) AS n FROM dokimasia.payment_anchors WHERE mailbox = %s", (ALICE,))
            self.assertEqual(cur.fetchone()["n"], 0)

    def test_once_per_delivery_credit_cap_and_db_unique_index(self) -> None:
        t0 = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=2)
        t2 = t1 + timedelta(minutes=2)
        t3 = t2 + timedelta(minutes=2)
        t4 = t3 + timedelta(minutes=2)
        t5 = t4 + timedelta(minutes=2)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            mid = "<dup-mid@legit.test>"
            self._seed_mail(cur, mailbox=ALICE, uid=30, mid=mid, from_addr="dup@legit.test", first_seen=t0)
            p3 = self._run_polls(cur, ALICE, [
                (t0, _maps([30], at=t0), None),
                (t1, _maps([30], at=t1), None),
                (t2, _maps([], archive_uids=[300], at=t2), None),
                (t3, _maps([], archive_uids=[300], at=t3), {("Archive", 1, 300): (mid, "dup@legit.test")}),
            ])
            # Re-deliver / re-move duplicate Message-ID into Archive under new UID 301
            self._seed_mail(cur, mailbox=ALICE, uid=31, mid=mid, from_addr="dup@legit.test", first_seen=t3)
            self._run_polls(cur, ALICE, [
                (t4, _maps([31], archive_uids=[300], at=t4), None),
                (t5, _maps([], archive_uids=[300, 301], at=t5), None),
                (t5 + timedelta(minutes=2), _maps([], archive_uids=[300, 301], at=t5 + timedelta(minutes=2)),
                 {("Archive", 1, 301): (mid, "dup@legit.test")}),
            ], start_poll_id=p3)
            cur.execute(
                "SELECT count(*) FILTER (WHERE trust_credited) AS credited, count(*) AS total "
                "FROM dokimasia.profile_behavior_event WHERE mailbox = %s AND message_id = %s",
                (ALICE, mid),
            )
            counts = cur.fetchone()
            self.assertEqual(counts["credited"], 1)
            self.assertEqual(counts["total"], 1)
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox = %s AND addr = 'dup@legit.test'", (ALICE,))
            self.assertEqual(cur.fetchone()["in_n"], 1)

            # Direct DB-level unique partial index enforces at most 1 trust_credited per (mailbox, message_id)
            cur.execute("SAVEPOINT dup_idx_check")
            with self.assertRaises(psycopg2.IntegrityError):
                cur.execute(
                    """INSERT INTO dokimasia.profile_behavior_event
                           (mailbox, poll_id, event_key, kind, reason, starts_at, ends_at, weight,
                            message_id, provenance, trust_credited)
                       VALUES (%s, %s, 'manual-dup-key', 'review_valid', 'test', %s, %s, 0, %s, 'human_likely', true)""",
                    (ALICE, p3, t0, t1, mid),
                )
            cur.execute("ROLLBACK TO SAVEPOINT dup_idx_check")
            cur.execute("RELEASE SAVEPOINT dup_idx_check")

    def test_delayed_adverse_reversal_and_cross_mailbox_isolation(self) -> None:
        t0 = datetime(2026, 12, 24, 13, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(minutes=2)
        t2 = t1 + timedelta(minutes=2)
        t3 = t2 + timedelta(minutes=2)
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            mid = "<shared-scam@compromised.test>"
            # Both Alice and Bob archive the message before delayed Stage-2 upgrades Alice's copy.
            for mb in (ALICE, BOB):
                self._seed_mail(cur, mailbox=mb, uid=40, mid=mid, from_addr="vendor@compromised.test", first_seen=t0)
                self._run_polls(cur, mb, [
                    (t0, _maps([40], at=t0), None),
                    (t1, _maps([40], at=t1), None),
                    (t2, _maps([], archive_uids=[400], at=t2), None),
                    (t3, _maps([], archive_uids=[400], at=t3),
                     {("Archive", 1, 400): (mid, "vendor@compromised.test")}),
                ])

            # Delayed Stage-2 adverse upgrade on Alice's mailbox ONLY
            reversed_n = pb.reverse_adverse_archive_credit(cur, ALICE, mid, reason="investigator_upgrade")
            self.assertEqual(reversed_n, 1)

            # Alice's event is reversed_adverse, trust_credited=False, and contact.in_n dropped to 0!
            cur.execute(
                "SELECT provenance, trust_credited, baseline_applied "
                "FROM dokimasia.profile_behavior_event WHERE mailbox = %s AND message_id = %s",
                (ALICE, mid),
            )
            a_ev = cur.fetchone()
            self.assertEqual((a_ev["provenance"], a_ev["trust_credited"], a_ev["baseline_applied"]),
                             ("reversed_adverse", False, False))
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox = %s AND addr = 'vendor@compromised.test'", (ALICE,))
            self.assertEqual(cur.fetchone()["in_n"], 0)

            # Bob's mailbox stays strictly isolated and untouched!
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox = %s AND addr = 'vendor@compromised.test'", (BOB,))
            self.assertEqual(cur.fetchone()["in_n"], 1)

            # Tactic learner MUST NOT promote automated_suspect or reversed_adverse archive moves as FPs!
            cur.execute(
                "UPDATE dokimasia.mail SET verdict = 'suspicious' WHERE mailbox = %s AND message_id = %s",
                (ALICE, mid),
            )
            res = tactic_learn_tick.learn_once(
                conn, key="test-key", limit=10,
                transport=lambda u, k, p, to: {
                    "model": "BAAI/bge-m3",
                    "data": [{"index": 0, "embedding": [1.0] + [0.0] * 1023}],
                    "usage": {"prompt_tokens": 5},
                },
            )
            self.assertEqual(res["behavior_learned"], 0)


if __name__ == "__main__":
    unittest.main()
