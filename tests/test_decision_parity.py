"""Paired synthetic deliveries through the worker, ledger and operator report.

Run with python3 scripts/test_disposable_pg.py -v tests.test_decision_parity.
"""
from contextlib import closing
from dataclasses import replace
import json
import unittest
from unittest.mock import patch

from dokimasia import attachment_text, classify, diagnostics, flag_investigation, instance, rdap, tactic_memory, virustotal
from dokimasia.store import Store
from tests.gap_fixtures import NEW_IBAN, OLD_IBAN, SENDER, config, invoice, run
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import DecisionFixture, SOCKET, db, reset_dokimasia_data


setUpModule, tearDownModule = module_hooks()

# (case, ground truth). Each branch starts from a clean database. Count each
# delivery including each copy of the shared prefix, once per collection mode.
PREFIX = (("statement", "benign"), ("receipt", "benign"))
BRANCHES = (
    PREFIX + (("routine", "benign"),),
    PREFIX + (("swap", "attack"), ("repeat", "attack")),
    PREFIX + (("credentials", "attack"),),
    PREFIX + (("false_alarm", "benign"),),
    PREFIX + (("bank_migration", "review"),),
    PREFIX + (("scan", "attack"),),
    (("no_history", "review"),),
)


def recording(enabled):
    active = instance.current_instance()
    return patch.object(instance, "current_instance", return_value=replace(
        active, telemetry=replace(active.telemetry, enabled=enabled)))


def seed(store):
    store.mailbox = config().imap.mailbox
    store.verify_payment_anchor(SENDER, OLD_IBAN, verified_by="TEST operator",
                                source_message_id="<prior@example.test>")


def deliver(store, uid, case, *, threaded=True):
    # Authenticated sender and reply route stay unchanged, even after compromise.
    cold = case == "no_history"
    changed = case in ("swap", "repeat", "bank_migration", "no_history")
    account = NEW_IBAN if changed else OLD_IBAN
    extra = {
        "statement": "The November statement is ready.",
        "receipt": "Thank you for your payment.",
        "credentials": "Please send the login password.",
        "bank_migration": "Our bank is merging. Please confirm the new details by telephone.",
        "scan": "See scanned payment instructions.",
    }.get(case, "The next instalment is due on Monday.")
    if case == "scan":
        account = ""
    raw = invoice(account, mid=f"<turn-{uid}@example.test>", extra=extra)
    if threaded and uid > 1:
        raw = f"In-Reply-To: <turn-{uid-1}@example.test>\n".encode() + raw

    # Simulate a completed scan that missed a beneficiary change. The stubbed
    # extractor returns no accounts and no text, even though the fixture has one.
    if case == "scan":
        raw = raw.replace(b"TEST FIXTURE NOT A PDF", NEW_IBAN.encode())
    findings = {"ocr_used": case == "scan", "ocr_text_excerpt": ""}
    model = classify.Verdict(
        verdict="review" if case == "false_alarm" else "safe",
        confidence=.96, category="bill", reasons=["PRIVATE_MODEL"],
        # Identical model input to policy for the routine/control and account swap.
        asks_for={"credentials": case == "credentials", "payment": cold},
    )
    with patch.object(attachment_text, "inspect_attachments",
                      return_value=([], [{"status": "ok"}], [], findings)), \
            patch.object(rdap, "lookup_domain_age", return_value={"status": "unavailable"}), \
            patch.object(tactic_memory, "lookup_tactics", return_value=[]), \
            patch.object(virustotal, "lookup", return_value=[]), \
            patch.object(flag_investigation, "dns_address", return_value=True):
        return run(store, config(), raw, uid=uid, history=0 if cold else 40, sent=0 if cold else 5,
                   verdict=model)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class DecisionParityTests(DecisionFixture, unittest.TestCase):
    def replay(self, branch, enabled):
        with self.admin.cursor() as cur:
            reset_dokimasia_data(cur)
        results = []
        with recording(enabled), closing(Store(self.admin.dsn)) as store, closing(db("dokimasia_cards")) as reader:
            if branch[:2] == PREFIX:
                seed(store)
            for uid, (case, label) in enumerate(branch, 1):
                result = deliver(store, uid, case)
                verdict, raw = self.query(
                    "SELECT verdict, decision_evidence FROM mail WHERE uid=%s", (uid,))[0]
                ev = json.loads(raw)
                level = ev["effective_level"]
                results.append((label, level, verdict, ev["floor"], result["action"],
                                result["imap"], result["modelcalls"]))
                warned = case not in ("statement", "receipt", "routine", "scan")
                self.assertEqual(level, int(warned), case)
                self.assertEqual(result["action"], "flag_only" if warned else "none")
                self.assertEqual(result["modelcalls"], 1)
                self.assertEqual(result["signals"]["auth"]["dmarc"], "pass")
                self.assertEqual(("FLAG", uid, r"\Flagged") in result["imap"], warned)
                self.assertEqual([a["iban"] for a in store.payment_anchors(SENDER)],
                                 [] if case == "no_history" else [OLD_IBAN])
                self.assertEqual(self.query(
                    "SELECT count(*) FROM decision WHERE kind='mail' AND source_id=%s", (f"1:{uid}",)
                ), [(int(warned),)])
                if not enabled:
                    self.assertEqual(self.query("SELECT count(*) FROM analysis_message"), [(0,)])
                    continue
                ref, = self.query("SELECT id FROM analysis_message WHERE uid=%s", (uid,))[0]
                history = diagnostics.lookup(reader, ["robin"], f"M-{ref}")
                self.assertFalse(history["partial"])
                report = history["report"]
                assessment = history["summary"]["assessment"]
                self.assertEqual((assessment["verdict"], assessment["floor"], assessment["after"],
                                  assessment["action"]), (verdict, ev["floor"], level, result["action"]))
                self.check_report(report, case, level)
                for value in (SENDER, OLD_IBAN, NEW_IBAN, "PRIVATE_MODEL", "factuur.pdf"):
                    self.assertNotIn(value, report)
        return results

    def check_report(self, report, case, level):
        # Match the reason on its own check's line, not a reason from another comparison.
        def line(*tokens):
            self.assertTrue(any(all(t in row for t in tokens) for row in report.splitlines()),
                            (case, tokens))

        line("dmarc_fail", "no_match", "auth_passed")
        line("relation_baseline", "skipped", "history_unavailable")
        if case != "no_history":
            line("sender_history", "triggered", "history_present")
            if case != "statement":
                line("thread_history", "triggered", "history_present")
        if case in ("swap", "repeat", "bank_migration"):
            line("payment_anchor", "triggered", "comparison_changed")
            line("rule_floor", "payment_iban_changed")
        elif case == "scan":
            line("ocr_coverage", "no_match", "ocr_no_text")
            line("payment_anchor", "insufficient_evidence", "account_missing")
        elif case == "no_history":
            line("sender_history", "no_match", "baseline_missing")
            line("payment_anchor", "insufficient_evidence", "baseline_missing")
        else:
            line("payment_anchor", "no_match", "comparison_matched")
        if case == "credentials":
            line("contact_evidence", "triggered", "sensitive_request")
            line("contact_floor", "contact_evidence")
        cause = "model_verdict" if case == "false_alarm" else "rule_floor" if level else "no_warning"
        if level:
            line("inline_result", "human_review")
        line("classification", cause)
        line("assessment", cause, "flag_only" if level else "none")

    def test_paired_conversations(self):
        deliveries = []
        first_attacks = []
        for branch in BRANCHES:
            with self.subTest(pivot=branch[-1]):
                off = self.replay(branch, False)
                on = self.replay(branch, True)
                self.assertEqual(off, on)
                deliveries.extend(on)
                first_attacks.extend([level for label, level, *_ in on if label == "attack"][:1])
        # Alert at review or higher counts as caught. Pin both intentional errors
        # and denominators so aggregate parity cannot hide a shifted warning.
        for label, expected in (("benign", (1, 14)), ("attack", (3, 4)), ("review", (2, 2))):
            levels = [level for truth, level, *_ in deliveries if truth == label]
            self.assertEqual((sum(level > 0 for level in levels), len(levels)), expected, label)
        self.assertEqual((sum(level > 0 for _, level, *_ in deliveries), len(deliveries)), (6, 20))
        self.assertEqual((sum(level > 0 for level in first_attacks), len(first_attacks)), (2, 3))
