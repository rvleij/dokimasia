"""Offline case-level guardrails independent of the existing gap suite."""
from __future__ import annotations

import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from dokimasia import bills, features
from scripts import replay_false_positives as replay
from tests import fp_fixtures as fixtures
from tests._fake_store import Store


class ReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (patch("socket.socket.connect", side_effect=AssertionError("network")),
              patch("socket.getaddrinfo", side_effect=AssertionError("DNS")),
              patch("dokimasia.classify.call", side_effect=AssertionError("live model"))):
            cls.report = replay.snapshot()
        cls.rows = {r["id"]: r for r in cls.report["rows"]}

    def test_console_only_reports_counts(self):
        with (patch("sys.argv", ["replay"]), patch.object(replay, "snapshot", return_value=self.report),
              patch("sys.path", list(replay.sys.path)), patch("sys.stdout", new_callable=io.StringIO) as stdout):
            self.assertEqual(replay.main(), 0)
            self.assertEqual(json.loads(stdout.getvalue()), self.report["summary"])
        with TemporaryDirectory() as temp:
            before, after, out = (Path(temp) / name for name in ("before", "after", "result"))
            row = self.rows["newsletter/sendgrid-redirect"]
            before.write_text(json.dumps({"rows": [row]}))
            after.write_text(json.dumps({"rows": [dict(row, final=0)]}))
            with (patch("sys.argv", ["replay", "--compare", str(before), str(after), "--output", str(out)]),
                  patch("sys.stdout", new_callable=io.StringIO) as stdout):
                self.assertEqual(replay.main(), 1)
                self.assertEqual(json.loads(stdout.getvalue()), {"changed": 1, "regressions": 1})
            self.assertEqual(json.loads(out.read_text())["summary"]["regressions"], [row["id"]])

    def test_denominators_and_export(self):
        summary = self.report["summary"]
        self.assertEqual(len(self.rows), len(self.report["rows"]))
        self.assertEqual(summary["groups"], {
            "invoice": 16, "auth": 19, "newsletter": 28, "brand": 20, "payment": 16,
            "blocker": 12, "conversation": 75, "mailbox": 14,
        })
        self.assertEqual(summary["final"]["all_warnings"]["total"], 186)
        self.assertEqual(summary["final"]["harmful_misses"], {"count": 0, "total": 67})
        # Option B: 13 single-cue ambiguous cases (non-payment missing auth without explicit DKIM fail,
        # authenticated bills, and legitimate single personal_data requests) are now clearable by a grounded investigator.
        self.assertEqual(summary["final"]["ambiguous_misses"], {"count": 13, "total": 38})
        self.assertEqual(summary["final"]["benign_warnings"], {"count": 3, "total": 81})
        self.assertEqual(summary["direct_worker_disagreement"]["count"], 0)
        self.assertEqual(summary["multiple_inline_blockers"], {"count": 12, "total": 12})
        exported = json.dumps(self.report)
        for text in ("@", "https://", "Booking", "Invoice enclosed", fixtures.OLD, fixtures.NEW,
                     "sendibt2.com", "deka.de", "geekom.de", "example.net", "header.from"):
            self.assertNotIn(text, exported)

    def test_each_outcome_and_protection(self):
        # Known gaps remain in the measured denominators. A fix may retire a gap.
        gaps = {"brand/computer-clean", "brand/computer-subdomain", "brand/finance-subdomain"}
        ai_judgeable_ambiguous = {
            "auth/spf-only", "auth/absent", "auth/foreign", "auth/prefix",
            "auth/comment", "auth/quote", "auth/unrelated",
            "payment/cold", "payment/trusted-manual",
            "conversation/legitimate-travel/pivot", "conversation/legitimate-travel/pivot-missing",
            "conversation/legitimate-route/pivot", "conversation/legitimate-route/pivot-missing",
        }
        for key, row in self.rows.items():
            with self.subTest(case=key):
                if row["label"] == "clearance":
                    self.assertTrue(row["protected"] and row["matches_expected"])
                    continue
                if key in ai_judgeable_ambiguous:
                    self.assertEqual(row["label"], "ambiguous")
                    self.assertGreaterEqual(row["phase1"], 1)
                    self.assertEqual(row["final"], 0)
                    self.assertEqual(row["reason"], "grounded_ai_clear")
                elif key not in gaps:
                    self.assertEqual(bool(row["final"]), row["label"] != "benign")
                if row["hard"]:
                    self.assertGreaterEqual(row["final"], row["phase1"])
                if "payment_iban_changed" in row["codes"]:
                    self.assertIn("payment_anchor_changed", row["gate"])
                    self.assertFalse(row["hold_alert"])
                    self.assertGreaterEqual(row["final"], 1)
                if row["direct"] != row["final"]:
                    self.assertIn(key, {"payment/trusted", "payment/known-link"})
                if key.startswith("blocker/"):
                    self.assertTrue(row["inline_blockers"])
                    if row["routes"]:
                        self.assertGreaterEqual(len(row["inline_blockers"]), 2)

    def test_paired_turns_and_change_reasons(self):
        for metric in ("first_risky_caught", "first_risky_missing_history"):
            # Phase 1 catches all 12 first-risky turns (9 harmful + 3 legitimate unusual requests).
            self.assertEqual(self.report["summary"]["phase1"][metric], {"count": 12, "total": 12})
            # Final keeps all 9 harmful pivots + unverified deposit locked (10/12); 2 legitimate
            # personal_data requests are now clearable when the investigator confirms safe.
            self.assertEqual(self.report["summary"]["final"][metric], {"count": 10, "total": 12})
        for key, row in self.rows.items():
            if not key.startswith("conversation/"):
                continue
            with self.subTest(turn=key):
                if row["label"] == "benign":
                    self.assertEqual((row["phase1"], row["final"], row["gate"]), (0, 0, []))
                    continue
                self.assertTrue(row["gate"])
                if key.endswith("-missing"):
                    self.assertEqual(row["maturity"], "cold")
                    self.assertFalse(any(g.startswith("thread_pivot:") for g in row["gate"]))
                elif row["asks"]:
                    self.assertIn("thread_pivot:ask_escalation", row["gate"])
        for name in ("reply", "reply-payment", "legitimate-route"):
            self.assertIn("thread_participant_shift", self.rows[f"conversation/{name}/pivot"]["codes"])
        self.assertIn("thread_dormant_revival", self.rows["conversation/dormant/pivot"]["codes"])
        self.assertIn("credentials", self.rows["conversation/credential/pivot"]["asks"])
        self.assertEqual(self.rows["conversation/compromised/pivot"]["maturity"], "mature_two_way")
        pairs = {case.id: case for case in fixtures.conversations()}
        for name, case in pairs.items():
            if name.endswith("-missing"):
                self.assertEqual(case.raw(), pairs[name.removesuffix("-missing")].raw())

    def test_observations_cannot_verify_themselves(self):
        store = Store()
        self.addCleanup(store.db.close)
        store.mailbox = fixtures.MAILBOX
        for case in fixtures.conversations():
            if "/repeated-claim/" not in case.id or case.id.endswith("-missing"):
                continue
            if case.id.endswith("/start"):
                store.verify_payment_anchor(case.sender, fixtures.OLD,
                                            verified_by="TEST", source_message_id="<test>")
            msg = features.parse_message(case.raw())
            body = features.body_text(msg)
            pay = bills.payment_deviation(
                bills.extract_body_ibans(body), store.payment_anchors(case.sender),
                mailbox=fixtures.MAILBOX, from_addr=case.sender, message_id=str(msg["Message-ID"]))
            store.observe_payment(pay, "")
            self.assertEqual(pay["changed"], case.label == "harmful")
            self.assertEqual([r["iban"] for r in store.payment_anchors(case.sender)], [fixtures.OLD])

    def test_gate_checks_individual_losses_and_corpus_identity(self):
        def compare(row, **changes):
            return replay.compare(dict(rows=[row]), dict(rows=[dict(row, **changes)]))["summary"]["regressions"]

        harmful = self.rows["newsletter/sendgrid-redirect"]
        self.assertEqual(compare(harmful), [])
        for change in (dict(hard=False), dict(codes=[]), dict(floor="safe"), dict(final=0), dict(gate=[])):
            self.assertEqual(compare(harmful, **change), [harmful["id"]])
        self.assertEqual(compare(self.rows["mailbox/human"], protected=False), ["mailbox/human"])
        with self.assertRaises(ValueError):
            compare(harmful, input_sha256="changed")
        with self.assertRaises(ValueError):
            compare(harmful, label="benign")
        with self.assertRaises(ValueError):
            replay.compare(self.report, dict(rows=[harmful, harmful]))

    def test_only_reviewed_evidence_can_explain_a_lower_floor(self):
        current = self.rows["newsletter/brevo-own"]
        old = dict(current, hard=True, codes=["link_text_mismatch"], floor="suspicious",
                   phase1=2, direct=2, final=2, gate=["high_risk_phase1"], tracker=[])
        self.assertFalse(replay.regression_in_mail(old, current))
        self.assertTrue(replay.regression_in_mail(old, dict(current, tracker=[])))
        self.assertTrue(replay.regression_in_mail(dict(old, label="harmful"), current))
