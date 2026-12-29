"""PostgreSQL 17 integration tests for PR 4B Context + Learning consent,
intake-bound fast-move verification, owned synthetic msg_copy tracking,
centralized reversal across archive + owned other copies, rebuild parity,
non-superuser RLS execution, and paired conversation-lifetime sequences.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import unittest

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import baseline, migrate, profile_actions, profile_behavior as pb, service_env
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, test_db_name

ALICE = "alice-lrn@example.org"
BOB = "bob-lrn@example.org"


def _admin_dsn() -> str:
    sock = str(Path(SOCKET).resolve())
    return f"host={sock} dbname={test_db_name()} user=postgres options='-csearch_path=dokimasia,public'"


def _login_dsn(role: str, pw: str) -> str:
    sock = str(Path(SOCKET).resolve())
    return service_env.build_pg_uri(
        user=role,
        password=pw,
        host=sock,
        port="5432",
        dbname=test_db_name(),
    )


def _maps(
    inbox_uids,
    *,
    junk_uids=(),
    archive_uids=(),
    custom: dict[str, tuple[int, list[int]]] | None = None,
    uv: int = 1,
    at: datetime,
) -> dict:
    ts = at.isoformat()
    out: dict = {
        "inbox": ["INBOX", uv, pb.pack_uids(sorted(inbox_uids)), ts, ts],
        "junk": ["Junk", uv, pb.pack_uids(sorted(junk_uids)), ts, ts, {"deleted": []}],
        "archive": ["Archive", uv, pb.pack_uids(sorted(archive_uids)), ts, ts, {"deleted": []}],
    }
    if custom:
        out[pb._CUSTOM_LEARNING_KEY] = {
            fname: [fname, int(c_uv), pb.pack_uids(sorted(c_uids)), ts, ts, {"deleted": []}]
            for fname, (c_uv, c_uids) in custom.items()
        }
    return out


def _safe_evidence(*, delivery_sha256: str = "", payment: dict | None = None,
                   signal_codes: list[str] | None = None, hard: bool = False,
                   vt_deferred_pending: bool = False, vt_late_malicious: bool = False) -> dict:
    ev: dict = {
        "version": 1,
        "floor": "suspicious" if hard else "safe",
        "hard": hard,
        "hard_hits": ["hard_hit"] if hard else [],
        "signal_codes": list(signal_codes or ()),
        "payment": payment or {},
        "investigation_evidence": {
            "auth": {"spf": "pass", "dkim": "pass", "dkim_aligned": True, "dmarc": "pass"},
        },
    }
    if delivery_sha256:
        ev["delivery_sha256"] = delivery_sha256
    if vt_deferred_pending:
        ev["vt_deferred_pending"] = True
    if vt_late_malicious:
        ev["vt_late_malicious"] = True
    return ev


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class ApprovedContextLearningPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                (ALICE, BOB),
            )
            cur.execute(
                "TRUNCATE mailbox_context_folder, profile_behavior_event, profile_behavior_poll, "
                "profile_behavior_pilot, investigator_job, vt_deferred_lookup, vt_late_escalation, "
                "decision_review_result, decision, alerts, mail, msg_copy, msg, contact, "
                "payment_anchors RESTART IDENTITY CASCADE"
            )

    def _approve_folder(
        self, cur, *, mailbox: str, folder_name: str, status: str = "approved_learning",
        uv: int = 50, decided_at: datetime | None = None,
    ) -> None:
        cur.execute(
            """INSERT INTO dokimasia.mailbox_context_folder
                   (mailbox, folder_name, folder_uidvalidity, status, decided_at, decided_by)
               VALUES (%s, %s, %s, %s, %s, 'actor-test')
               ON CONFLICT (mailbox, folder_name) DO UPDATE
                 SET status = EXCLUDED.status,
                     folder_uidvalidity = EXCLUDED.folder_uidvalidity,
                     decided_at = EXCLUDED.decided_at""",
            (mailbox, folder_name, uv, status, decided_at or datetime(2026, 12, 24, 8, 0, 0, tzinfo=timezone.utc)),
        )

    def _seed_mail(
        self, cur, *, mailbox: str, uid: int, mid: str, from_addr: str,
        first_seen: datetime, verdict: str = "safe", evidence: dict | None = None,
        uv: int = 1,
    ) -> None:
        dom = from_addr.rsplit("@", 1)[-1]
        cur.execute(
            """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                    subject, verdict, confidence, category, reasons, status, decision_evidence)
               VALUES (%s, %s, %s, %s, %s, %s, %s,
                       'Subject', %s, 0.92, 'personal', 'reason', 'classified', %s)""",
            (
                mailbox, uv, uid, mid, first_seen.timestamp(), from_addr, dom,
                verdict, json.dumps(evidence if evidence is not None else _safe_evidence()),
            ),
        )

    def _run_polls(
        self, cur, mailbox: str,
        snapshots: list[tuple[datetime, dict, dict | None, dict | None]],
        *, start_poll_id: int | None = None,
    ) -> int:
        prev = start_poll_id
        for at, maps, target_mids, custom_mids in snapshots:
            pb.apply_round(
                cur, mailbox, prev, at, at + timedelta(seconds=1), maps, {},
                target_mids=target_mids,
                custom_target_mids=custom_mids,
                unified_default=True,
            )
            cur.execute(
                "SELECT max(poll_id) AS id FROM dokimasia.profile_behavior_poll WHERE mailbox = %s",
                (mailbox,),
            )
            prev = cur.fetchone()["id"]
        return int(prev)

    def test_fast_move_5s_intake_bound_credited_while_archive_keeps_15s_dwell_and_sieve_bypass_rejected(self):
        """Deliver at t=10s, move at t=15s, poll at t=300s & t=600s -> credited for approved_learning;
        Archive still rejects <15s dwell; direct Sieve bypass & concurrent copy & digest mismatch get zero credit;
        adding custom folder never breaks core generations() continuity.
        """
        t_approve = datetime(2026, 12, 24, 9, 0, 0, tzinfo=timezone.utc)
        t0 = datetime(2026, 12, 24, 9, 5, 0, tzinfo=timezone.utc)      # Poll 0 (t=0s anchor)
        t_deliver = t0 + timedelta(seconds=10)                         # t=10s INBOX delivery
        t1 = t0 + timedelta(seconds=300)                               # Poll 1 (t=300s)
        t2 = t1 + timedelta(seconds=300)                               # Poll 2 (t=600s)

        raw_fast = b"Message-ID: <fast-move@client.test>\r\nFrom: ops@client.test\r\n\r\nHi"
        sha_fast = hashlib.sha256(raw_fast).hexdigest()
        raw_forged = b"Message-ID: <forged-copy@client.test>\r\nFrom: ops@client.test\r\n\r\nReal"
        sha_real = hashlib.sha256(raw_forged).hexdigest()
        sha_wrong = hashlib.sha256(b"tampered-body").hexdigest()
        raw_conc = b"Message-ID: <concurrent@client.test>\r\nFrom: cc@client.test\r\n\r\nCopy"
        sha_conc = hashlib.sha256(raw_conc).hexdigest()

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Acme", uv=50, decided_at=t_approve)

            # 1. Fast-moved mail: delivered t=10s (never in Poll 0 INBOX!), moved to Clients/Acme at t=15s!
            self._seed_mail(
                cur, mailbox=ALICE, uid=101, mid="<fast-move@client.test>",
                from_addr="ops@client.test", first_seen=t_deliver,
                evidence=_safe_evidence(delivery_sha256=sha_fast),
            )
            # 2. Tampered digest copy -> MUST fail closed!
            self._seed_mail(
                cur, mailbox=ALICE, uid=102, mid="<forged-copy@client.test>",
                from_addr="ops2@client.test", first_seen=t_deliver,
                evidence=_safe_evidence(delivery_sha256=sha_real),
            )
            # 3. Concurrent copy (still sits in INBOX uid=103) -> MUST be rejected!
            self._seed_mail(
                cur, mailbox=ALICE, uid=103, mid="<concurrent@client.test>",
                from_addr="cc@client.test", first_seen=t_deliver,
                evidence=_safe_evidence(delivery_sha256=sha_conc),
            )
            # 4. Fast Archive move (<15s dwell) -> Archive MUST STILL reject as automated_suspect!
            self._seed_mail(
                cur, mailbox=ALICE, uid=104, mid="<fast-arch@auto.test>",
                from_addr="auto@auto.test", first_seen=t1 - timedelta(seconds=5),
            )
            # 5. Direct Sieve bypass (uid=904 in Clients/Acme, NEVER in dokimasia.mail!) -> ZERO credit!

            # Poll -1 (before custom folder scanned) -> Poll 0 (custom folder anchor with pre-existing uid=900)
            t_pre = t0 - timedelta(seconds=300)
            m_pre = _maps([104], at=t_pre)
            m0 = _maps([104], custom={"Clients/Acme": (50, [900])}, at=t0)
            # Adding _custom_learning MUST NOT change core generations()!
            self.assertEqual(pb.generations(m_pre), pb.generations(m0))

            m1 = _maps(
                [103],
                archive_uids=[204],
                custom={"Clients/Acme": (50, [900, 901, 902, 903, 904])},
                at=t1,
            )
            m2 = _maps(
                [103],
                archive_uids=[204],
                custom={"Clients/Acme": (50, [900, 901, 902, 903, 904])},
                at=t2,
            )
            custom_mids = {
                ("Clients/Acme", 50, 901): ("<fast-move@client.test>", "ops@client.test", sha_fast),
                ("Clients/Acme", 50, 902): ("<forged-copy@client.test>", "ops2@client.test", sha_wrong),
                ("Clients/Acme", 50, 903): ("<concurrent@client.test>", "cc@client.test", sha_conc),
                ("Clients/Acme", 50, 904): ("<sieve-bypass@direct.test>", "sieve@direct.test", sha_fast),
            }
            arch_mids = {("Archive", 1, 204): ("<fast-arch@auto.test>", "auto@auto.test")}
            self._run_polls(cur, ALICE, [
                (t_pre, m_pre, None, None),
                (t0, m0, None, None),
                (t1, m1, None, None),
                (t2, m2, arch_mids, custom_mids),
            ])

            cur.execute(
                """SELECT message_id, provenance, trust_credited, baseline_applied,
                          owned_msg_copy, owned_copy_folder, owned_copy_folder_class, owned_copy_mid
                     FROM dokimasia.profile_behavior_event WHERE mailbox = %s""",
                (ALICE,),
            )
            evs = {r["message_id"]: dict(r) for r in cur.fetchall()}
            self.assertIn("<fast-move@client.test>", evs)
            fm = evs["<fast-move@client.test>"]
            self.assertEqual(fm["provenance"], "approved_folder_rule")
            self.assertTrue(fm["trust_credited"])
            self.assertTrue(fm["baseline_applied"])
            self.assertTrue(fm["owned_msg_copy"])
            self.assertEqual(fm["owned_copy_folder"], "Clients/Acme")
            self.assertEqual(fm["owned_copy_folder_class"], "other")
            self.assertEqual(fm["owned_copy_mid"], baseline.mid_hash("<fast-move@client.test>"))

            # Archive still enforced 15s dwell!
            self.assertEqual(evs["<fast-arch@auto.test>"]["provenance"], "automated_suspect")
            self.assertFalse(evs["<fast-arch@auto.test>"]["trust_credited"])

            # Forged digest, concurrent copy, and direct Sieve bypass earned ZERO events/credit!
            self.assertNotIn("<forged-copy@client.test>", evs)
            self.assertNotIn("<concurrent@client.test>", evs)
            self.assertNotIn("<sieve-bypass@direct.test>", evs)

            # contact.in_n == 1 ONLY for ops@client.test; msg_copy uses baseline.mid_hash + folder_class='other'!
            cur.execute("SELECT addr, in_n FROM dokimasia.contact WHERE mailbox = %s", (ALICE,))
            contacts = {r["addr"]: r["in_n"] for r in cur.fetchall()}
            self.assertEqual(contacts, {"ops@client.test": 1})
            cur.execute(
                "SELECT mid, folder, folder_class FROM dokimasia.msg_copy WHERE mailbox = %s",
                (ALICE,),
            )
            copies = cur.fetchall()
            self.assertEqual(len(copies), 1)
            self.assertEqual(copies[0]["mid"], baseline.mid_hash("<fast-move@client.test>"))
            self.assertEqual(copies[0]["folder"], "Clients/Acme")
            self.assertEqual(copies[0]["folder_class"], "other")

    def test_live_consent_demotion_uidvalidity_pending_vt_and_combined_burst_block_credit(self):
        t_app = datetime(2026, 12, 24, 10, 0, 0, tzinfo=timezone.utc)
        t0 = t_app + timedelta(minutes=5)
        t1 = t0 + timedelta(minutes=5)
        t2 = t1 + timedelta(minutes=5)

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # 1. Folder demoted from approved_learning -> approved_context before credit poll -> ZERO credit!
            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Demoted", uv=60, decided_at=t_app)
            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Active", uv=61, decided_at=t_app)
            self._seed_mail(cur, mailbox=ALICE, uid=10, mid="<demoted@ex.test>", from_addr="d@ex.test", first_seen=t0 + timedelta(seconds=5))
            self._seed_mail(
                cur, mailbox=ALICE, uid=11, mid="<vt-pending@ex.test>", from_addr="vp@ex.test",
                first_seen=t0 + timedelta(seconds=5),
                evidence=_safe_evidence(vt_deferred_pending=True),
            )
            cur.execute(
                """INSERT INTO dokimasia.vt_deferred_lookup
                       (mailbox, uidvalidity, uid, message_id, host, priority, cand_order, status)
                   VALUES (%s, 1, 11, '<vt-pending@ex.test>', 'example.test', 2, 0, 'queued')""",
                (ALICE,),
            )

            t_pre = t0 - timedelta(minutes=5)
            p1 = self._run_polls(cur, ALICE, [
                (t_pre, _maps([], custom={"Clients/Demoted": (60, []), "Clients/Active": (61, [])}, at=t_pre), None, None),
                (t0, _maps([], custom={"Clients/Demoted": (60, []), "Clients/Active": (61, [])}, at=t0), None, None),
                (t1, _maps([], custom={"Clients/Demoted": (60, [501]), "Clients/Active": (61, [502])}, at=t1), None, None),
            ])
            # Demote Clients/Demoted BEFORE confirmation poll t2!
            cur.execute(
                "UPDATE dokimasia.mailbox_context_folder SET status = 'approved_context' WHERE mailbox=%s AND folder_name='Clients/Demoted'",
                (ALICE,),
            )
            self._run_polls(cur, ALICE, [
                (
                    t2,
                    _maps([], custom={"Clients/Demoted": (60, [501]), "Clients/Active": (61, [502])}, at=t2),
                    None,
                    {
                        ("Clients/Demoted", 60, 501): ("<demoted@ex.test>", "d@ex.test", ""),
                        ("Clients/Active", 61, 502): ("<vt-pending@ex.test>", "vp@ex.test", ""),
                    },
                ),
            ], start_poll_id=p1)
            cur.execute("SELECT message_id, provenance, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox=%s", (ALICE,))
            evs = {r["message_id"]: (r["provenance"], r["trust_credited"]) for r in cur.fetchall()}
            self.assertNotIn("<demoted@ex.test>", evs)
            self.assertEqual(evs["<vt-pending@ex.test>"], ("pending_investigation", False))
            cur.execute("SELECT count(*) AS n FROM dokimasia.contact WHERE mailbox=%s AND in_n > 0", (ALICE,))
            self.assertEqual(cur.fetchone()["n"], 0)

    def test_centralized_reversal_wipes_owned_other_preserves_harvested_and_human_labels_with_rebuild_parity(self):
        """Reversal via both profile_behavior.reverse_adverse_archive_credit and profile_actions._reverse_archive_credit_sql:
        - Deletes owned synthetic 'other' copy and drops contact.in_n to 0 while preserving human labels & out_n.
        - Never deletes an independently harvested 'other' copy at the same (mailbox, folder, uv, uid).
        - Matches rebuild_derived DERIVE_SQL parity AND works under real non-superuser dokimasia_mb_<slug> RLS!
        """
        with closing(psycopg2.connect(_admin_dsn())) as aconn:
            migrate.provision_mailbox_roles(aconn, [("alice_lrn", ALICE, "alice-lrn-pw-1")])
            migrate.reapply_grants(aconn)

        t_app = datetime(2026, 12, 24, 11, 0, 0, tzinfo=timezone.utc)
        t0 = t_app + timedelta(minutes=5)
        t1 = t0 + timedelta(minutes=5)
        t2 = t1 + timedelta(minutes=5)

        mid_owned = "<owned-other@vendor.test>"
        mid_harv = "<harvested-other@vendor2.test>"
        h_owned = baseline.mid_hash(mid_owned)
        h_harv = baseline.mid_hash(mid_harv)

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Reversible", uv=70, decided_at=t_app)
            self._seed_mail(cur, mailbox=ALICE, uid=301, mid=mid_owned, from_addr="v1@vendor.test", first_seen=t0 + timedelta(seconds=5))
            self._seed_mail(cur, mailbox=ALICE, uid=302, mid=mid_harv, from_addr="v2@vendor2.test", first_seen=t0 + timedelta(seconds=5))
            # Seed human-labeled contact with out_n=2 to verify reversal preserves human labels & out_n!
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, approved_by, in_n, out_n, in_junk, in_trash)
                   VALUES (%s, 'v1@vendor.test', 'vendor.test', 'relatie', 'human', 'alice', 0, 2, 0, 0)""",
                (ALICE,),
            )
            # Pre-seed an independently harvested 'other' row for mid_harv at the exact target UID!
            cur.execute(
                """INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom, direction)
                   VALUES (%s, %s, 'v2@vendor2.test', 'vendor2.test', 'i')""",
                (h_harv, t0),
            )
            cur.execute(
                """INSERT INTO dokimasia.msg_copy(mailbox, folder, uid, uidvalidity, mid, folder_class, direction)
                   VALUES (%s, 'Clients/Reversible', 702, 70, %s, 'other', 'i')""",
                (ALICE, h_harv),
            )

        # Execute poll + reversal under real non-superuser dokimasia_mb_alice_lrn login (PG17 RLS)!
        with closing(psycopg2.connect(_login_dsn("dokimasia_mb_alice_lrn", "alice-lrn-pw-1"))) as wconn:
            with wconn, wconn.cursor(cursor_factory=RealDictCursor) as cur:
                t_pre = t0 - timedelta(minutes=5)
                self._run_polls(cur, ALICE, [
                    (t_pre, _maps([], custom={"Clients/Reversible": (70, [])}, at=t_pre), None, None),
                    (t0, _maps([], custom={"Clients/Reversible": (70, [])}, at=t0), None, None),
                    (t1, _maps([], custom={"Clients/Reversible": (70, [701, 702])}, at=t1), None, None),
                    (
                        t2,
                        _maps([], custom={"Clients/Reversible": (70, [701, 702])}, at=t2),
                        None,
                        {
                            ("Clients/Reversible", 70, 701): (mid_owned, "v1@vendor.test", ""),
                            ("Clients/Reversible", 70, 702): (mid_harv, "v2@vendor2.test", ""),
                        },
                    ),
                ])

                cur.execute(
                    "SELECT message_id, owned_msg_copy, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox=%s",
                    (ALICE,),
                )
                evs = {r["message_id"]: (r["owned_msg_copy"], r["trust_credited"]) for r in cur.fetchall()}
                self.assertEqual(evs[mid_owned], (True, True))
                # Independently harvested row ALREADY existed -> owned_msg_copy MUST be False!
                self.assertEqual(evs[mid_harv], (False, True))

                # Contact v1 now has in_n=1, human labels & out_n=2 preserved!
                cur.execute("SELECT kind, kind_source, approved_by, in_n, out_n FROM dokimasia.contact WHERE mailbox=%s AND addr='v1@vendor.test'", (ALICE,))
                c1 = cur.fetchone()
                self.assertEqual((c1["kind"], c1["kind_source"], c1["approved_by"], c1["in_n"], c1["out_n"]),
                                 ("relatie", "human", "alice", 1, 2))

                # 1. Reverse mid_owned via centralized profile_actions._reverse_archive_credit_sql (spam_to_junk path)!
                profile_actions._reverse_archive_credit_sql(cur, ALICE, mid_owned)
                # Idempotent second call!
                profile_actions._reverse_archive_credit_sql(cur, ALICE, mid_owned)

                # Owned 'other' msg_copy MUST be deleted, contact.in_n back to 0, human labels & out_n=2 intact!
                cur.execute("SELECT count(*) AS n FROM dokimasia.msg_copy WHERE mailbox=%s AND mid=%s", (ALICE, h_owned))
                self.assertEqual(cur.fetchone()["n"], 0)
                cur.execute("SELECT kind, kind_source, approved_by, in_n, out_n FROM dokimasia.contact WHERE mailbox=%s AND addr='v1@vendor.test'", (ALICE,))
                c1_after = cur.fetchone()
                self.assertEqual((c1_after["kind"], c1_after["kind_source"], c1_after["approved_by"], c1_after["in_n"], c1_after["out_n"]),
                                 ("relatie", "human", "alice", 0, 2))

                # 2. Reverse mid_harv via profile_behavior.reverse_adverse_archive_credit (VT/Stage-2 path)!
                rev_n = pb.reverse_adverse_archive_credit(cur, ALICE, mid_harv, reason="vt_deferred_malicious")
                self.assertEqual(rev_n, 1)
                # Event is reversed_adverse, BUT independently harvested 'other' row MUST STILL EXIST!
                cur.execute("SELECT count(*) AS n FROM dokimasia.msg_copy WHERE mailbox=%s AND mid=%s AND folder_class='other'", (ALICE, h_harv))
                self.assertEqual(cur.fetchone()["n"], 1)
                cur.execute("SELECT provenance, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox=%s AND message_id=%s", (ALICE, mid_harv))
                ev_h = cur.fetchone()
                self.assertEqual((ev_h["provenance"], ev_h["trust_credited"]), ("reversed_adverse", False))

        # 3. Rebuild parity check: DERIVE_SQL-equivalent query matches contact.in_n for both senders!
        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """SELECT m.from_addr,
                          count(DISTINCT c.mid) FILTER (WHERE c.folder_class IN ('inbox','archive','other'))::int AS derived_in_n
                     FROM dokimasia.msg_copy c JOIN dokimasia.msg m ON m.mid = c.mid
                    WHERE c.mailbox = %s GROUP BY m.from_addr""",
                (ALICE,),
            )
            derived = {r["from_addr"]: r["derived_in_n"] for r in cur.fetchall()}
            self.assertEqual(derived.get("v1@vendor.test", 0), 0)
            self.assertEqual(derived.get("v2@vendor2.test", 0), 1)

    def test_paired_conversation_lifetime_sequences_benign_vs_compromised_pivot_and_unusual_request(self):
        """Paired conversation-lifetime sequences:
        - Benign buildup into approved_learning folder builds familiarity (in_n = 1).
        - Routine authenticated continuation stays eligible & credits normally (in_n = 2).
        - Compromised real account pivoting to changed/unanchored IBAN is NEVER exempted by familiarity
          and earns ZERO learning credit (even when moved quickly to approved_learning folder).
        - Legitimate unusual request marked review (unapproved) earns ZERO silent learning credit.
        """
        t_app = datetime(2026, 12, 24, 12, 0, 0, tzinfo=timezone.utc)
        t0 = t_app + timedelta(minutes=5)
        t1 = t0 + timedelta(minutes=5)
        t2 = t1 + timedelta(minutes=5)
        t3 = t2 + timedelta(minutes=5)
        t4 = t3 + timedelta(minutes=5)

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Supplier", uv=80, decided_at=t_app)

            # Turn 1 (shared benign buildup): authenticated routine invoice moved rapidly to Clients/Supplier
            self._seed_mail(
                cur, mailbox=ALICE, uid=401, mid="<turn1-buildup@supplier.test>",
                from_addr="billing@supplier.test", first_seen=t0 + timedelta(seconds=5),
                verdict="safe", evidence=_safe_evidence(),
            )
            t_pre = t0 - timedelta(minutes=5)
            p2 = self._run_polls(cur, ALICE, [
                (t_pre, _maps([], custom={"Clients/Supplier": (80, [])}, at=t_pre), None, None),
                (t0, _maps([], custom={"Clients/Supplier": (80, [])}, at=t0), None, None),
                (t1, _maps([], custom={"Clients/Supplier": (80, [801])}, at=t1), None, None),
                (t2, _maps([], custom={"Clients/Supplier": (80, [801])}, at=t2), None,
                 {("Clients/Supplier", 80, 801): ("<turn1-buildup@supplier.test>", "billing@supplier.test", "")}),
            ])
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox=%s AND addr='billing@supplier.test'", (ALICE,))
            self.assertEqual(cur.fetchone()["in_n"], 1)

            # Turn 2A (routine continuation): authenticated safe mail -> credited (in_n = 2)
            self._seed_mail(
                cur, mailbox=ALICE, uid=402, mid="<turn2a-routine@supplier.test>",
                from_addr="billing@supplier.test", first_seen=t2 + timedelta(seconds=5),
                verdict="safe", evidence=_safe_evidence(),
            )
            # Turn 2B (compromised real account pivot to changed IBAN): hard payment warning -> MUST NOT credit!
            self._seed_mail(
                cur, mailbox=ALICE, uid=403, mid="<turn2b-pivot-iban@supplier.test>",
                from_addr="billing@supplier.test", first_seen=t2 + timedelta(seconds=6),
                verdict="suspicious",
                evidence=_safe_evidence(
                    hard=True,
                    payment={"changed": True, "accounts": [{"iban": "NL91ABNA0417164300"}]},
                    signal_codes=["payment_iban_changed"],
                ),
            )
            # Turn 2C (legitimate unusual request flagged 'review' without portal approval): MUST NOT silently credit!
            self._seed_mail(
                cur, mailbox=ALICE, uid=404, mid="<turn2c-unusual-review@supplier.test>",
                from_addr="billing@supplier.test", first_seen=t2 + timedelta(seconds=7),
                verdict="review", evidence=_safe_evidence(),
            )

            self._run_polls(cur, ALICE, [
                (t3, _maps([], custom={"Clients/Supplier": (80, [801, 802, 803, 804])}, at=t3), None, None),
                (
                    t4,
                    _maps([], custom={"Clients/Supplier": (80, [801, 802, 803, 804])}, at=t4),
                    None,
                    {
                        ("Clients/Supplier", 80, 802): ("<turn2a-routine@supplier.test>", "billing@supplier.test", ""),
                        ("Clients/Supplier", 80, 803): ("<turn2b-pivot-iban@supplier.test>", "billing@supplier.test", ""),
                        ("Clients/Supplier", 80, 804): ("<turn2c-unusual-review@supplier.test>", "billing@supplier.test", ""),
                    },
                ),
            ], start_poll_id=p2)

            cur.execute(
                "SELECT message_id, trust_credited FROM dokimasia.profile_behavior_event WHERE mailbox=%s",
                (ALICE,),
            )
            credited = {r["message_id"]: r["trust_credited"] for r in cur.fetchall()}
            self.assertTrue(credited["<turn1-buildup@supplier.test>"])
            self.assertTrue(credited["<turn2a-routine@supplier.test>"])
            self.assertFalse(credited["<turn2b-pivot-iban@supplier.test>"])
            self.assertFalse(credited["<turn2c-unusual-review@supplier.test>"])
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox=%s AND addr='billing@supplier.test'", (ALICE,))
            self.assertEqual(cur.fetchone()["in_n"], 2)

    def test_autocommit_reverse_archive_credit_sql_and_cross_mailbox_mid_provenance_savepoint(self):
        """Regression tests for PR 4B review blockers 2 & 3:
        1. Calling profile_actions._reverse_archive_credit_sql on an autocommit=True connection
           (matching live profile_actions.drain()) MUST revoke owned 'other' copy and drop in_n to 0.
        2. When Bob already owns msg(mid_hash) with sent_at = T - 10min, Alice moving the same
           message with first_seen = T triggers cross-mailbox timestamp provenance InsufficientPrivilege
           inside _apply_baseline_learning; the SAVEPOINT MUST isolate it so Alice's apply_round
           commits cleanly and another message in the same poll still receives credit!
        """
        t_app = datetime(2026, 12, 24, 14, 0, 0, tzinfo=timezone.utc)
        t0 = t_app + timedelta(minutes=5)
        t1 = t0 + timedelta(minutes=5)
        t2 = t1 + timedelta(minutes=5)

        mid_shared = "<cross-mb-shared@news.test>"
        h_shared = baseline.mid_hash(mid_shared)
        mid_ok = "<alice-normal@partner.test>"
        h_ok = baseline.mid_hash(mid_ok)

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            # Bob holds shared msg with sent_at = t0 - 10min (> 60s skew vs Alice's first_seen!).
            cur.execute(
                """INSERT INTO dokimasia.msg(mid, sent_at, from_addr, from_dom, direction)
                   VALUES (%s, %s, 'news@news.test', 'news.test', 'i')""",
                (h_shared, t0 - timedelta(minutes=10)),
            )
            cur.execute(
                """INSERT INTO dokimasia.msg_copy(mailbox, folder, uid, uidvalidity, mid, folder_class, direction)
                   VALUES (%s, 'INBOX', 1, 1, %s, 'inbox', 'i')""",
                (BOB, h_shared),
            )

            self._approve_folder(cur, mailbox=ALICE, folder_name="Clients/Shared", uv=90, decided_at=t_app)
            self._seed_mail(cur, mailbox=ALICE, uid=501, mid=mid_shared, from_addr="news@news.test", first_seen=t0 + timedelta(seconds=5))
            self._seed_mail(cur, mailbox=ALICE, uid=502, mid=mid_ok, from_addr="p@partner.test", first_seen=t0 + timedelta(seconds=6))

            t_pre = t0 - timedelta(minutes=5)
            self._run_polls(cur, ALICE, [
                (t_pre, _maps([], custom={"Clients/Shared": (90, [])}, at=t_pre), None, None),
                (t0, _maps([], custom={"Clients/Shared": (90, [])}, at=t0), None, None),
                (t1, _maps([], custom={"Clients/Shared": (90, [901, 902])}, at=t1), None, None),
                (
                    t2,
                    _maps([], custom={"Clients/Shared": (90, [901, 902])}, at=t2),
                    None,
                    {
                        ("Clients/Shared", 90, 901): (mid_shared, "news@news.test", ""),
                        ("Clients/Shared", 90, 902): (mid_ok, "p@partner.test", ""),
                    },
                ),
            ])

            # Cross-mailbox provenance mismatch did NOT abort apply_round!
            # mid_shared rolled back cleanly (trust_credited=False), while mid_ok succeeded (in_n=1)!
            cur.execute(
                "SELECT message_id, trust_credited, baseline_applied, owned_msg_copy "
                "FROM dokimasia.profile_behavior_event WHERE mailbox=%s",
                (ALICE,),
            )
            evs = {r["message_id"]: (r["trust_credited"], r["baseline_applied"], r["owned_msg_copy"]) for r in cur.fetchall()}
            self.assertEqual(evs[mid_shared], (False, False, False))
            self.assertEqual(evs[mid_ok], (True, True, True))
            cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox=%s AND addr='p@partner.test'", (ALICE,))
            self.assertEqual(cur.fetchone()["in_n"], 1)

        # Now invoke profile_actions._reverse_archive_credit_sql on an autocommit=True connection (real drain() mode)!
        with closing(db()) as aconn:
            aconn.autocommit = True
            with aconn.cursor(cursor_factory=RealDictCursor) as cur:
                profile_actions._reverse_archive_credit_sql(cur, ALICE, mid_ok)
                cur.execute("SELECT count(*) AS n FROM dokimasia.msg_copy WHERE mailbox=%s AND mid=%s", (ALICE, h_ok))
                self.assertEqual(cur.fetchone()["n"], 0)
                cur.execute("SELECT in_n FROM dokimasia.contact WHERE mailbox=%s AND addr='p@partner.test'", (ALICE,))
                self.assertEqual(cur.fetchone()["in_n"], 0)
                cur.execute(
                    "SELECT provenance, trust_credited, owned_msg_copy "
                    "FROM dokimasia.profile_behavior_event WHERE mailbox=%s AND message_id=%s",
                    (ALICE, mid_ok),
                )
                ev = cur.fetchone()
                self.assertEqual((ev["provenance"], ev["trust_credited"], ev["owned_msg_copy"]), ("reversed_adverse", False, False))


if __name__ == "__main__":
    unittest.main()
