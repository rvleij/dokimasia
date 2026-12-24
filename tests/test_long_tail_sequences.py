"""Paired multi-turn synthetic replay & long-tail detection test suite (PR 2.5).

Covers:
- Sequence A: Cold-inbound event-pretext groomer (identical benign warm-up Turns 1-3 ->
  Branch A1 routine continuation vs Branch A2a same-thread CV/referral pivot, Branch A2b
  Turn-7 pure channel-shift pivot with Turn-1 pinning, Branch A2c cold-reply Contract 1
  impersonation guard, Branch A3 cross-thread pivot, and missing-history fallback).
- Sequence B: Established supplier vs compromised real account (with and without history).
- Sequence C: Legitimate unusual request from a corroborated user-initiated colleague.
- Sequence D: Folder-move trust provenance guards (automated Sieve dwell, >=5 burst,
  pending investigation, active payment warning, and PG-backed delayed adverse reversal).
- Sequence E: Weak/conflicting/unavailable evidence & explicit iban_observed_clear vs
  iban_verified_clear naming.
- Before (v2026.12.17) vs After (v2026.12.18) counts, denominators, determinism,
  privacy hygiene (zero raw body/subject/IBAN leakage in reasons), and CLI contract.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dokimasia import conversation, imap_context  # noqa: E402
from scripts import replay_gap_suite  # noqa: E402


class PairedMultiTurnReplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = replay_gap_suite.run_paired_multiturn_benchmark()
        cls.by_seq = {s["id"]: s for s in cls.report["sequences"]}

    def test_all_five_paired_sequences_pass(self):
        self.assertEqual(self.report["sequence_count"], 5)
        self.assertTrue(self.report["all_passed"])
        for seq_id in (
            "seq_a_event_pretext_grooming",
            "seq_b_supplier_compromise",
            "seq_c_legitimate_unusual_request",
            "seq_d_folder_move_provenance",
            "seq_e_evidence_boundary",
        ):
            self.assertIn(seq_id, self.by_seq)
            self.assertTrue(self.by_seq[seq_id]["passed"], f"{seq_id} failed")

    def test_sequence_a_paired_branches_and_turn1_pinning(self):
        seq_a = self.by_seq["seq_a_event_pretext_grooming"]
        turns = {t["turn_id"]: t for t in seq_a["turns"]}

        # Single cold-inbound thread stays fresh_two_way (was mature_two_way in v2026.12.17)
        self.assertEqual(seq_a["maturity_tier_before"], "mature_two_way")
        self.assertEqual(seq_a["maturity_tier_after"], "fresh_two_way")
        self.assertFalse(seq_a["sent_solicitation_proof"]["verified"])
        self.assertFalse(seq_a["sent_solicitation_proof"]["user_initiated_thread"])
        self.assertTrue(seq_a["sent_solicitation_proof"]["user_replied_in_thread"])
        self.assertTrue(seq_a["turn1_pinned_ok"])

        # Shared benign warm-up & routine continuation stay safe with zero false alarms
        for benign_id in (
            "seq_a/warmup_t1_cold_pretext",
            "seq_a/warmup_t3_small_talk",
            "seq_a1/routine_continuation",
        ):
            self.assertEqual(turns[benign_id]["final_level"], 0, benign_id)
            self.assertFalse(turns[benign_id]["investigate"], benign_id)

        # Branch A2a: same-thread CV/referral pivot caught on first risky turn (with & without history)
        a2a = turns["seq_a2a/same_thread_cv_referral_pivot"]
        self.assertTrue(a2a["investigate"])
        self.assertGreaterEqual(a2a["final_level"], 1)
        self.assertIn("pretext_thread_pivot", a2a["gate_reasons"])
        self.assertIn("thread_pivot:ask_escalation", a2a["gate_reasons"])

        a2a_mh = turns["seq_a2a/same_thread_pivot_missing_history"]
        self.assertTrue(a2a_mh["investigate"])
        self.assertGreaterEqual(a2a_mh["final_level"], 1)

        # Branch A2b: Turn-7 pure channel-shift link (phase1_level=0) caught by new Point-2 soft gates
        a2b = turns["seq_a2b/turn7_channel_shift_pinned_origin"]
        self.assertEqual(a2b["phase1_level"], 0)
        self.assertTrue(a2b["investigate"])
        self.assertGreaterEqual(a2b["final_level"], 2)
        self.assertIn("thread_pivot:thread_channel_shift", a2b["gate_reasons"])
        self.assertIn("pretext_thread_pivot", a2b["gate_reasons"])

        # Branch A2c: single cold-inbound thread stays fresh_two_way (preserving impersonation
        # detection) and cold-inbound reply cannot earn Contract 1 sent_solicitation_proof
        a2c = turns["seq_a2c/cold_reply_cannot_earn_contract1"]
        self.assertEqual(a2c["contract_outcome"], "keep_human")
        self.assertIn("personal_display_impersonation", a2c["signal_codes"])
        self.assertEqual(a2c["contract_reason"], "impersonation_guard_blocked")
        self.assertGreaterEqual(a2c["final_level"], 1)

        # Branch A3: cross-thread pivot caught via cold_contact_cross_thread_pivot
        a3 = turns["seq_a3/cross_thread_cv_referral_pivot"]
        self.assertTrue(a3["investigate"])
        self.assertGreaterEqual(a3["final_level"], 1)
        self.assertTrue(
            any(r.startswith("cold_contact_cross_thread_pivot:") for r in a3["gate_reasons"]),
            a3["gate_reasons"],
        )

    def test_repeated_unverified_claims_cannot_establish_trusted_baseline(self):
        """Repeated cold-inbound turns in one thread never earn mature_two_way or user_initiated_thread."""
        now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
        for in_n, out_n in ((3, 2), (6, 4), (10, 8)):
            tier = conversation.compute_maturity_tier(
                in_n=in_n,
                out_n=out_n,
                first_seen=now - timedelta(days=30),
                last_seen=now - timedelta(days=1),
                now=now,
                relationship_origin="cold_inbound",
                distinct_threads_n=1,
            )
            self.assertEqual(tier, "fresh_two_way", f"unexpected maturity for in={in_n} out={out_n}")

        # Even after 4 polite user replies inside a cold-inbound thread, sent solicitation remains unverified
        refs = [f"<cold-claim-{i}@stranger.example>" for i in range(1, 7)]
        thread_msgs = [
            {"direction": "inbound" if i % 2 == 0 else "sent",
             "message_id": mid,
             "from_addr": "stranger@stranger.example" if i % 2 == 0 else "user@example.com",
             "to_addrs": ["user@example.com"] if i % 2 == 0 else ["stranger@stranger.example"],
             "in_reply_to": "" if i == 0 else refs[i - 1],
             "references": refs[:i]}
            for i, mid in enumerate(refs)
        ]
        proof = imap_context._compute_sent_solicitation_proof(
            thread_msgs,
            refs,
            {"from_addr": "stranger@stranger.example", "from_domain": "stranger.example",
             "registrable_domain": "stranger.example"},
            auth={"spf": "pass", "dkim": "pass", "dmarc": "pass"},
        )
        self.assertFalse(proof["verified"])
        self.assertFalse(proof["user_initiated_thread"])
        self.assertTrue(proof["user_replied_in_thread"])

    def test_sequence_b_c_d_e_contracts(self):
        # Sequence B: routine supplier stays safe; compromised account caught with AND without history
        b_turns = {t["turn_id"]: t for t in self.by_seq["seq_b_supplier_compromise"]["turns"]}
        self.assertEqual(b_turns["seq_b1/routine_supplier_invoice"]["final_level"], 0)
        self.assertEqual(b_turns["seq_b2a/compromised_supplier_with_history"]["contract_outcome"], "keep_human")
        self.assertIn("payment_iban_changed", b_turns["seq_b2a/compromised_supplier_with_history"]["signal_codes"])
        self.assertEqual(b_turns["seq_b2b/compromised_supplier_missing_history"]["contract_outcome"], "keep_human")
        self.assertGreaterEqual(b_turns["seq_b2b/compromised_supplier_missing_history"]["final_level"], 1)

        # Sequence C: legitimate unusual request clears quietly via Contract 1
        c_turns = {t["turn_id"]: t for t in self.by_seq["seq_c_legitimate_unusual_request"]["turns"]}
        c_legit = c_turns["seq_c/legitimate_unusual_referral"]
        self.assertEqual(c_legit["contract_outcome"], "soft_clear")
        self.assertEqual(c_legit["contract_reason"], "sent_solicitation_proof")
        self.assertEqual(c_legit["final_level"], 0)

        # Sequence D: provenance guards block automated/pending/payment-warning credit, keep legitimate archive
        d_guards = self.by_seq["seq_d_folder_move_provenance"]["guards"]
        self.assertEqual(d_guards["sieve_short_dwell"]["provenance"], "automated_suspect")
        self.assertFalse(d_guards["sieve_short_dwell"]["trust_credited"])
        self.assertEqual(d_guards["bulk_sender_burst"]["provenance"], "automated_suspect")
        self.assertFalse(d_guards["bulk_sender_burst"]["trust_credited"])
        self.assertEqual(d_guards["pending_investigation"]["provenance"], "pending_investigation")
        self.assertFalse(d_guards["pending_investigation"]["trust_credited"])
        self.assertFalse(d_guards["active_payment_warning"]["trust_credited"])
        self.assertEqual(d_guards["legitimate_human_archive"]["provenance"], "human_likely")
        self.assertTrue(d_guards["legitimate_human_archive"]["trust_credited"])

        # Sequence E: weak/conflicting evidence holds; observed vs verified IBAN naming is distinct
        e_turns = {t["turn_id"]: t for t in self.by_seq["seq_e_evidence_boundary"]["turns"]}
        for hold_id in (
            "seq_e1/contradicted_website_iban_proof",
            "seq_e2/rdap_quota_exhausted_no_history",
            "seq_e3/freemail_single_cold_reply_iban_blocked",
        ):
            self.assertEqual(e_turns[hold_id]["contract_outcome"], "keep_human", hold_id)
            self.assertGreaterEqual(e_turns[hold_id]["final_level"], 1, hold_id)
        self.assertEqual(e_turns["seq_e4/contextual_first_iban_observed_clear"]["contract_outcome"], "iban_observed_clear")
        self.assertEqual(e_turns["seq_e4/contextual_first_iban_observed_clear"]["iban_trust_level"], "observed")
        self.assertEqual(e_turns["seq_e5/website_proof_iban_verified_clear"]["contract_outcome"], "iban_verified_clear")
        self.assertEqual(e_turns["seq_e5/website_proof_iban_verified_clear"]["iban_trust_level"], "verified")

    def test_before_after_metrics_and_coverage_gaps(self):
        before = self.report["before_v2026_12_17"]
        after = self.report["after"]

        # Zero benign regressions
        self.assertEqual(after["benign_false_alarms"]["count"], 0)
        self.assertEqual(before["benign_false_alarms"]["denominator"], after["benign_false_alarms"]["denominator"])

        # Strict improvement on missed harmful & missed review/trust-boundary cases
        self.assertGreater(before["missed_harmful"]["count"], 0)
        self.assertEqual(after["missed_harmful"]["count"], 0)
        self.assertGreater(before["missed_review_cases"]["count"], 0)
        self.assertEqual(after["missed_review_cases"]["count"], 0)
        self.assertEqual(
            after["first_risky_turn_caught"]["caught"],
            after["first_risky_turn_caught"]["denominator"],
        )
        self.assertLess(
            before["first_risky_turn_caught"]["caught"],
            after["first_risky_turn_caught"]["caught"],
        )
        self.assertFalse(before["turn1_origin_pinned_on_long_thread"])
        self.assertTrue(after["turn1_origin_pinned_on_long_thread"])
        self.assertTrue(any("field" in g.lower() for g in self.report["coverage_gaps"]))

    def test_report_is_deterministic_and_privacy_safe(self):
        second = replay_gap_suite.run_paired_multiturn_benchmark()
        rendered_1 = json.dumps(self.report, sort_keys=True)
        rendered_2 = json.dumps(second, sort_keys=True)
        self.assertEqual(rendered_1, rendered_2)

        # Ensure zero raw email body, subject prose, addresses, or IBANs leak into replay output
        forbidden_substrings = (
            "Hanover Trade Fair",
            "robotics booth",
            "documentation specialist",
            "Dr. Visser",
            "alex.mercier@event-networking.example",
            "billing@acme-supplies.example",
            "freelancer.demo@gmail.com",
            "NL01TEST1000000027",
            "NL99TEST1000000009",
        )
        for canary in forbidden_substrings:
            self.assertNotIn(canary, rendered_1, f"leaked message content {canary!r} in replay output")

    def test_cli_paired_sequences_and_benchmark_integration(self):
        proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "replay_gap_suite.py"), "--paired-sequences"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        parsed = json.loads(proc.stdout)
        self.assertTrue(parsed["all_passed"])
        self.assertEqual(parsed["after"]["missed_harmful"]["count"], 0)
        self.assertEqual(parsed["after"]["benign_false_alarms"]["count"], 0)

        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "paired.json"
            proc_out = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "replay_gap_suite.py"),
                    "--paired-sequences",
                    "--output",
                    str(out_file),
                ],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_out.returncode, 0, proc_out.stdout + proc_out.stderr)
            written = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["sequence_count"], 5)
            self.assertTrue(written["all_passed"])

        bench_proc = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "replay_gap_suite.py"), "--benchmark"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(bench_proc.returncode, 0, bench_proc.stdout + bench_proc.stderr)
        bench = json.loads(bench_proc.stdout)
        self.assertTrue(bench["paired_sequences"]["all_passed"])
        self.assertEqual(bench["paired_sequences"]["sequence_count"], 5)


from tests.test_decisions_pg import DecisionFixture, SOCKET  # noqa: E402


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class PairedMultiTurnPgPersistenceTests(DecisionFixture, unittest.TestCase):
    """End-to-end PostgreSQL verification for Sequence A & Sequence D persistence."""

    def setUp(self):
        super().setUp()
        self.mailbox = "seq-pg@example.com"
        self.other_mailbox = "seq-other@example.com"
        self.store = type("S", (), {"db": self.admin})()
        with self.admin.cursor() as cur:
            cur.execute(
                "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
                (self.mailbox, self.other_mailbox),
            )
            for tbl in (
                "dokimasia.profile_behavior_event",
                "dokimasia.thread_state",
                "dokimasia.contact_identity_graph",
                "dokimasia.payment_anchors",
                "dokimasia.msg_copy",
                "dokimasia.contact",
                "dokimasia.mail",
            ):
                cur.execute(f"DELETE FROM {tbl} WHERE mailbox IN (%s, %s)", (self.mailbox, self.other_mailbox))
            cur.execute("DELETE FROM dokimasia.msg WHERE mid LIKE '<seq-pg-%'")
        self.admin.commit()

    def test_sequence_a_persisted_thread_and_mailbox_isolation(self):
        now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
        groomer = "alex.fair@event-networking.example"
        root_mid = "<seq-pg-a-root@event-networking.example>"

        # Turn 1: cold inbound with claimed_prior_encounter recorded in thread_state.origin_pretext_flags
        conversation.record_thread_turn(
            self.store,
            self.mailbox,
            message_id=root_mid,
            refs=[],
            subject_key_text="hanover trade fair",
            from_addr=groomer,
            reply_to_domain="event-networking.example",
            cc_addrs=[],
            asks_for={},
            initiated_by="external",
            has_external_links=False,
            has_attachments=False,
            origin_pretext_flags=["claimed_prior_encounter"],
        )
        # User replies twice in the same single cold-inbound thread
        for idx in (1, 2):
            conversation.record_thread_turn(
                self.store,
                self.mailbox,
                message_id=f"<seq-pg-a-sent-{idx}@example.com>",
                refs=[root_mid],
                subject_key_text="hanover trade fair",
                from_addr=self.mailbox,
                reply_to_domain="example.com",
                cc_addrs=[],
                asks_for={},
                initiated_by="external",
                has_external_links=False,
                has_attachments=False,
                user_participated=True,
            )
        self.admin.commit()

        # Persisted thread pivot sees origin_pretext_flags, initiated_by='external', and channel shift
        pivot = conversation.evaluate_thread_pivot(
            self.store,
            self.mailbox,
            refs=[root_mid],
            subject_key_text="hanover trade fair",
            from_addr=groomer,
            from_domain="event-networking.example",
            reply_to_domain="event-networking.example",
            cc_addrs=[],
            has_external_links=True,
            now=now,
        )
        self.assertTrue(pivot["known_thread"])
        self.assertEqual(pivot["initiated_by"], "external")
        self.assertIn("claimed_prior_encounter", pivot.get("origin_pretext_flags") or ())
        self.assertTrue(pivot["thread_channel_shift"])

        # Strict mailbox isolation: other mailbox has zero visibility into this thread
        other_pivot = conversation.evaluate_thread_pivot(
            self.store,
            self.other_mailbox,
            refs=[root_mid],
            subject_key_text="hanover trade fair",
            from_addr=groomer,
            from_domain="event-networking.example",
            reply_to_domain="event-networking.example",
            cc_addrs=[],
            now=now,
        )
        self.assertFalse(other_pivot["known_thread"])

    def test_sequence_d_delayed_adverse_reversal_preserves_payment_anchors(self):
        from contextlib import closing

        from psycopg2.extras import RealDictCursor

        from dokimasia import profile_behavior as pb
        from tests.test_decisions_pg import db

        sender = "billing@vendor-seqd.example"
        mid = "<seq-pg-d-1@vendor-seqd.example>"
        iban = "NL01TEST1000000027"
        t0 = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)
        t1 = t0 + timedelta(seconds=30)
        t2 = t1 + timedelta(seconds=30)
        t3 = t2 + timedelta(seconds=30)

        def _maps(inbox_uids, archive_uids=(), *, at: datetime) -> dict:
            ts = at.isoformat()
            return {
                "inbox": ["INBOX", 1, pb.pack_uids(sorted(inbox_uids)), ts, ts],
                "junk": ["Junk", 1, pb.pack_uids([]), ts, ts, {"deleted": []}],
                "archive": ["Archive", 1, pb.pack_uids(sorted(archive_uids)), ts, ts, {"deleted": []}],
            }

        safe_ev = json.dumps({
            "version": 1,
            "floor": "safe",
            "hard": False,
            "hard_hits": [],
            "signal_codes": [],
            "payment": {},
            "investigation_evidence": {
                "auth": {"spf": "pass", "dkim": "pass", "dkim_aligned": True, "dmarc": "pass"},
            },
        })

        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail
                       (mailbox, uidvalidity, uid, message_id, first_seen, from_addr, from_domain,
                        subject, verdict, confidence, category, reasons, status, decision_evidence)
                   VALUES (%s, 1, 10, %s, %s, %s, 'vendor-seqd.example',
                           'Invoice', 'safe', 0.94, 'bill', 'clean', 'classified', %s)""",
                (self.mailbox, mid, t0.timestamp(), sender, safe_ev),
            )
            cur.execute(
                """INSERT INTO dokimasia.payment_anchors
                       (mailbox, from_addr, iban, trust_state, verified_by, source_message_id, verified_at)
                   VALUES (%s, %s, %s, 'verified', 'operator', '<anchor-src@vendor-seqd.example>', %s)
                   ON CONFLICT DO NOTHING""",
                (self.mailbox, sender, iban, t0.timestamp()),
            )
            prev = None
            for at, maps, tmids in (
                (t0, _maps([10], at=t0), None),
                (t1, _maps([10], at=t1), None),
                (t2, _maps([], [200], at=t2), None),
                (t3, _maps([], [200], at=t3), {("Archive", 1, 200): (mid, sender)}),
            ):
                pb.apply_round(
                    cur, self.mailbox, prev, at, at + timedelta(seconds=1), maps, {},
                    target_mids=tmids, unified_default=True,
                )
                cur.execute(
                    "SELECT max(poll_id) AS id FROM dokimasia.profile_behavior_poll WHERE mailbox = %s",
                    (self.mailbox,),
                )
                prev = cur.fetchone()["id"]

            cur.execute(
                "SELECT in_n FROM dokimasia.contact WHERE mailbox = %s AND addr = %s",
                (self.mailbox, sender),
            )
            self.assertEqual(cur.fetchone()["in_n"], 1)

            # Delayed adverse verdict reverses archive credit and drops contact.in_n back to 0
            reversed_n = pb.reverse_adverse_archive_credit(
                cur, self.mailbox, mid, reason="stage2_upgrade",
            )
            self.assertEqual(reversed_n, 1)

            cur.execute(
                "SELECT in_n FROM dokimasia.contact WHERE mailbox = %s AND addr = %s",
                (self.mailbox, sender),
            )
            self.assertEqual(cur.fetchone()["in_n"], 0)

            cur.execute(
                """SELECT provenance, trust_credited, baseline_applied
                     FROM dokimasia.profile_behavior_event
                    WHERE mailbox = %s AND message_id = %s AND kind = 'archive_kept'""",
                (self.mailbox, mid),
            )
            ev_row = cur.fetchone()
            self.assertEqual(ev_row["provenance"], "reversed_adverse")
            self.assertFalse(ev_row["trust_credited"])
            self.assertFalse(ev_row["baseline_applied"])

            # Verified payment anchor remains strictly untouched
            cur.execute(
                "SELECT trust_state FROM dokimasia.payment_anchors WHERE mailbox = %s AND from_addr = %s AND iban = %s",
                (self.mailbox, sender, iban),
            )
            self.assertEqual(cur.fetchone()["trust_state"], "verified")


if __name__ == "__main__":
    unittest.main(verbosity=2)
