"""Offline upgrade replay. Run this file with --compare PATH_TO_BASELINE.

Only aggregate counts leave the driver. Quarantine counts describe requested
actions on eligible unread mail, not live mailbox writes or field rates.
"""
from __future__ import annotations

import argparse
from collections import Counter
from contextlib import closing
from dataclasses import asdict, dataclass, replace
from datetime import timedelta
import json
from multiprocessing import get_context
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import replay_false_positives as replay
from tests import fp_fixtures as fixtures

AI = "ai_brand_domain_mismatch"
DMARC = "dmarc_fail"
LOOKALIKE = "lookalike_domain"
MISMATCH = "link_text_mismatch"
PASS = ("pass", "pass", "pass")
WEAK = ("softfail", "none", "none")
FAIL = ("fail", "permerror", "fail")
NONE = ("none", "none", "none")


@dataclass(frozen=True)
class Upgrade:
    category: str
    codes: tuple[str, ...]
    auth: tuple[str, str, str]
    asks: tuple[str, ...] = ()
    primary: str = "suspicious"
    secondary: str = "phishing"
    confidence: float = .95
    quota: bool = True


def upgrade_examples():
    """Synthetic equivalents grouped by outcome, without source rows or identifiers."""
    legitimate = (
        Upgrade("correspondence", (AI,), ("pass", "pass", "none"),
                primary="review", secondary="suspicious", confidence=.82),
        Upgrade("notification", (), PASS, ("credentials",), primary="review", confidence=.82),
        Upgrade("notification", (AI,), WEAK, ("credentials",), primary="review", confidence=.92),
        Upgrade("notification", (MISMATCH, LOOKALIKE), PASS, ("paid_service",), confidence=.97),
    )
    failed_news = Upgrade("newsletter", (DMARC,), ("softfail", "permerror", "fail"), confidence=.92)
    order = Upgrade("order", (AI, DMARC, "mime_divergence", "shortened_link"),
                    ("softfail", "none", "fail"), ("payment", "paid_service"))
    unwanted = (
        failed_news, replace(failed_news, asks=("payment", "paid_service")),
        order, replace(order, confidence=.97),
        Upgrade("bill", (), NONE, ("payment", "attachment_open"), confidence=.92),
        Upgrade("notification", (AI,), PASS, confidence=.97),
        Upgrade("newsletter", ("hidden_html_text", LOOKALIKE, "spf_fail_dkim_not_pass"),
                ("fail", "permerror", "none")),
        Upgrade("newsletter", (AI, DMARC, "hidden_html_text"), FAIL, ("paid_service",), quota=False),
        Upgrade("newsletter", (AI, DMARC), FAIL, ("paid_service",), confidence=.97),
    )
    for example in legitimate:
        yield "benign", example
    for example in unwanted:
        yield "unwanted", example


def decide(sig, verdict, decision, payment, opinion, *, identity, pivot=None, quota=False):
    from dokimasia import investigator

    gate = investigator.evaluate_doubt_gate(signals=sig, verdict=verdict, decision=decision,
                                            identity_ctx=identity, thread_pivot=pivot, payment=payment)
    if gate["investigate"]:
        result = investigator.verify_evidence_contract(
            phase1_level=decision.level, phase1_verdict=verdict.verdict, signals=sig,
            verdict_obj=verdict, payment=payment, inv_result=opinion,
            tool_evidence={"domain_intel": {"example.net": {
                "rdap": {"status": "quota_exhausted" if quota else "ok"}}}})
    else:
        result = dict(outcome="skipped", reason="skipped", target_level=decision.level,
                      target_action=decision.action, target_colour=decision.colour)
    return dict(initial=decision.level, level=result["target_level"], action=result["target_action"],
                colour=result["target_colour"], outcome=result["outcome"], reason=result["reason"],
                basis=result.get("upgrade_basis"),
                gate=sorted(gate["reasons"]), held=gate["hold_alert"], codes=sorted(sig["signal_codes"]),
                asks=sorted(k for k, v in verdict.asks_for.items() if v))


def upgrade_rows():
    from dokimasia import classify, policy

    for label, item in upgrade_examples():
        hard = LOOKALIKE in item.codes
        floor = "suspicious" if hard else "review" if item.asks or AI in item.codes else "safe"
        auth = dict(zip(("spf", "dkim", "dmarc"), item.auth), stamped=True)
        sig = dict(floor=floor, hard=hard, signal_codes=list(item.codes), auth=auth)
        verdict = classify.parse_response(json.dumps(dict(
            category=item.category, verdict=item.primary,
            confidence=.85 if item.primary == "review" else .90 if item.category == "bill" else .95,
            asks_for=dict.fromkeys(item.asks, True), sender_brand_fit="unknown" if item.category == "bill" else "mismatch",
            payment_kind="manual_payment_request" if "payment" in item.asks else "none")), strict=True)
        decision = policy.decide(verdict, sig)
        opinion = dict(verdict=item.secondary, confidence=item.confidence)
        row = decide(sig, verdict, decision, {}, opinion, identity={"maturity_tier": "cold"}, quota=item.quota)
        model_only_auth = bool(policy.ORDER.get(floor, 0) < 2 and not hard and auth.get("dmarc") == "pass")
        yield dict(row, label=label, model_only_auth_suspicious=model_only_auth,
                   fingerprint=replay.digest(asdict(item)))


# Replay shared synthetic exchanges with frozen second opinions. This includes
# one request that remains ambiguous, so a held review stays in the denominator.
OPINIONS = {
    "beneficiary": "phishing", "compromised": "phishing", "repeated-claim": "phishing",
    "quoted-change": "phishing", "credential": "phishing", "credential-link": "phishing",
    "reply": "phishing", "reply-payment": "phishing", "dormant": "suspicious",
    "legitimate-travel": "review", "legitimate-route": "suspicious", "legitimate-deposit": "phishing",
}


def conversation_rows():
    from dokimasia import bills, classify, conversation, escalation, features, signals
    from tests._fake_store import Store

    store = Store()
    store.mailbox = fixtures.MAILBOX
    prior = {}
    with closing(store.db):
        for case in fixtures.conversations():
            _, topic, turn = case.id.split("/")
            if topic == "credential-link" and case.first_risky:
                case = replace(case, body='<a href="https://example.org/form">https://example.net/login</a>')
            if turn == "start" and case.anchor:
                store.verify_payment_anchor(case.sender, case.anchor, verified_by="TEST", source_message_id="<test>")
            msg = features.parse_message(case.raw())
            facts = features.sender_facts(msg)
            body = features.body_text(msg)
            verdict = classify.parse_response(json.dumps(case.model_result()), strict=True)
            pivot = replay.pivot_for(case, msg, facts, verdict, prior)
            prior[case.id] = case
            tier = conversation.compute_maturity_tier(
                in_n=case.history, out_n=case.sent, first_seen=replay.NOW - timedelta(days=40), now=replay.NOW)
            identity = dict(maturity_tier=tier)
            payment = bills.payment_deviation(
                bills.extract_body_ibans(body), store.payment_anchors(case.sender),
                mailbox=fixtures.MAILBOX, from_addr=case.sender, message_id=str(msg["Message-ID"]))
            store.observe_payment(payment, "")
            if {r["iban"] for r in store.payment_anchors(case.sender)} != ({case.anchor} if case.anchor else set()):
                raise AssertionError("an observation changed the verified payment baseline")
            sig = signals.rule_signals(msg, authserv=fixtures.EDGE, history_hits=case.history,
                                       sent_to=case.sent, payment=payment, identity_ctx=identity,
                                       thread_pivot=pivot, personal_contact=False, use_rspamd=False)
            sig["trusted_bill"] = case.trusted_bill
            assessment = escalation.assess_contact(
                signals=sig, verdict=verdict, body=body, links=features.extract_links(msg, include_plain=True),
                attachments=[], personal_score=0, facts=facts, payment=payment)
            sig, decision = escalation.contact_decision(verdict, sig, assessment)
            risky = case.first_risky or turn.startswith("repeat-")
            opinion = dict(verdict=OPINIONS[topic] if risky else "safe", confidence=.95)
            row = decide(sig, verdict, decision, payment, opinion, identity=identity, pivot=pivot)
            yield dict(row, label=case.label, first=case.first_risky, missing=turn.endswith("-missing"),
                       tier=tier, topic=topic, fingerprint=replay.digest(asdict(case), case.raw().hex(), opinion))


def snapshot(source=None):
    if source:
        sys.path.insert(0, str(source))
    with (patch("socket.socket.connect", side_effect=AssertionError("network")),
          patch("socket.getaddrinfo", side_effect=AssertionError("DNS")),
          patch("dokimasia.classify.call", side_effect=AssertionError("live classifier"))):
        return dict(upgrades=list(upgrade_rows()), conversations=list(conversation_rows()))


def summary(groups):
    def counts(rows):
        def metric(subset, predicate):
            return dict(count=sum(bool(predicate(r)) for r in subset), total=len(subset))

        results = dict(warnings=metric(rows, lambda r: r["level"]),
                       review=metric(rows, lambda r: r["level"] == 1),
                       flag_only=metric(rows, lambda r: r["action"] == "flag_only"),
                       quarantine=metric(rows, lambda r: r["action"] == "move_review"),
                       flag_colours=Counter(r["colour"] for r in rows if r["action"] == "flag_only"),
                       upgrade_bases=Counter(r["basis"] for r in rows if r["basis"]))
        for label in sorted({r["label"] for r in rows}):
            subset = [r for r in rows if r["label"] == label]
            if label == "benign":
                results["benign_warnings"] = metric(subset, lambda r: r["level"])
            else:
                results[label + "_misses"] = metric(subset, lambda r: not r["level"])
            results[label + "_quarantine"] = metric(subset, lambda r: r["action"] == "move_review")
        for missing, key in ((False, "first_pivots"), (True, "first_pivots_without_history")):
            pivots = [r for r in rows if r.get("first") and r["missing"] == missing]
            if pivots:
                results[key] = metric(pivots, lambda r: r["level"])
        return results

    return {name: counts(rows) for name, rows in groups.items()}


def expected_action(row):
    """Independent expectations for these specific fixed cases."""
    if row["outcome"] != "upgrade":
        return row["action"], row["colour"], None
    if row["level"] == 2:
        return "flag_only", "orange", "suspicious"
    if row["initial"] == 2:
        # §2.6: model-only Stage-1 suspicious on DMARC=pass mail without deterministic
        # corroboration (only ai_brand_domain_mismatch, no hard hits) stays red flag_only.
        if row.get("model_only_auth_suspicious"):
            return "flag_only", "red", "uncorroborated"
        return "move_review", "red", "prior_suspicious"
    if "payment_iban_changed" in row["codes"]:
        return "move_review", "red", "payment_change"
    if row.get("topic") == "reply":
        return "move_review", "red", "reply_redirect"
    return "flag_only", "red", "uncorroborated"


def compare(before, after):
    if not before or before.keys() != after.keys():
        raise ValueError("upgrade corpus mismatch")
    regressions = 0
    changes = Counter()
    for name in before:
        if not before[name] or len(before[name]) != len(after[name]):
            raise ValueError("upgrade group mismatch")
        for old, new in zip(before[name], after[name], strict=True):
            if old["fingerprint"] != new["fingerprint"]:
                raise ValueError("upgrade input mismatch")
            action, colour, basis = expected_action(old)
            if new != dict(old, action=action, colour=colour, basis=basis):
                regressions += 1
            if (new["action"], new["colour"]) != (old["action"], old["colour"]):
                changes[name] += 1
    return dict(before=summary(before), after=summary(after), changes=changes, regressions=regressions)


class UpgradeReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.groups = snapshot()

    def test_synthetic_upgrades_keep_verdict_and_warn(self):
        rows = self.groups["upgrades"]
        self.assertEqual(len(rows), 13)
        for row, (_, case) in zip(rows, upgrade_examples(), strict=True):
            self.assertEqual((row["outcome"], row["reason"]), ("upgrade", "investigator_upgrade"))
            self.assertEqual(row["level"], 2 if case.secondary == "suspicious" else 3)
            self.assertEqual((row["action"], row["colour"], row["basis"]), expected_action(row))
        counts = summary(self.groups)["upgrades"]
        self.assertEqual(counts["benign_quarantine"], {"count": 1, "total": 4})
        self.assertEqual(counts["unwanted_quarantine"], {"count": 8, "total": 9})
        self.assertEqual(counts["warnings"], {"count": 13, "total": 13})

    def test_threshold_weak_evidence_and_corroboration(self):
        from dokimasia import classify, investigator

        for initial in (0, 1, 2):
            for target in range(max(initial + 1, 2), 4):
                for confidence in (.7499, .75, .99):
                    for changed in (False, True):
                        result = investigator.verify_evidence_contract(
                            phase1_level=initial, phase1_verdict=("safe", "review", "suspicious")[initial],
                            signals=dict(signal_codes=[AI], auth={}), payment={"changed": changed},
                            verdict_obj=classify.Verdict(asks_for={"credentials": True, "payment": True}),
                            inv_result=dict(verdict="phishing" if target == 3 else "suspicious", confidence=confidence),
                            tool_evidence={"domain_intel": {"example.net": {"rdap": {"status": "quota_exhausted"}}}})
                        if confidence < .75:
                            self.assertNotEqual(result["outcome"], "upgrade")
                            self.assertEqual(result["target_level"], initial)
                            continue
                        self.assertEqual((result["outcome"], result["target_level"]), ("upgrade", target))
                        self.assertEqual(result["target_colour"], "orange" if target == 2 else "red")
                        move = target == 3 and (changed or initial == 2)
                        self.assertEqual(result["target_action"], "move_review" if move else "flag_only")

    def test_paired_conversations(self):
        rows = self.groups["conversations"]
        for row in rows:
            if row["label"] == "benign":
                self.assertEqual((row["initial"], row["level"], row["action"], row["gate"]), (0, 0, "none", []))
                continue
            self.assertTrue(row["gate"])
            self.assertEqual(row["level"], {"review": 1, "suspicious": 2, "phishing": 3}[OPINIONS[row["topic"]]])
            self.assertEqual((row["action"], row["colour"], row["basis"]), expected_action(row))
            if row["topic"] in ("compromised", "beneficiary", "repeated-claim", "quoted-change", "reply-payment"):
                self.assertIn("payment_iban_changed", row["codes"])
                self.assertFalse(row["held"])
                self.assertEqual(row["action"], "move_review")
            if row["topic"] in ("credential", "credential-link"):
                self.assertIn("credentials", row["asks"])
            if row["topic"] == "credential-link":
                self.assertIn(MISMATCH, row["codes"])
            if row["topic"] in ("reply", "reply-payment", "legitimate-route"):
                self.assertEqual("thread_participant_shift" in row["codes"], not row["missing"])
            self.assertEqual(row["tier"], "cold" if row["missing"] else "mature_two_way")
        counts = summary(self.groups)["conversations"]
        self.assertEqual(counts["benign_warnings"], dict(count=0, total=48))
        self.assertEqual(counts["harmful_misses"], dict(count=0, total=21))
        self.assertEqual(counts["ambiguous_misses"], dict(count=0, total=6))
        self.assertEqual(counts["harmful_quarantine"], dict(count=17, total=21))
        self.assertEqual(counts["ambiguous_quarantine"], dict(count=0, total=6))
        for key in ("first_pivots", "first_pivots_without_history"):
            self.assertEqual(counts[key], dict(count=12, total=12))

    def test_comparison_rejects_unplanned_differences(self):
        row = self.groups["upgrades"][0]
        before = dict(upgrades=[row])
        for change in (dict(level=0), dict(action="move_review"), dict(codes=[]), dict(basis=None)):
            self.assertEqual(compare(before, dict(upgrades=[dict(row, **change)]))["regressions"], 1)
        with self.assertRaises(ValueError):
            compare(before, dict(upgrades=[dict(row, fingerprint="different")]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compare", type=Path, metavar="BASELINE_TREE")
    args = parser.parse_args()
    if not args.compare:
        print(json.dumps(summary(snapshot()), indent=2))
        return 0
    root = args.compare.resolve()
    if not (root / "dokimasia" / "__init__.py").is_file():
        parser.error("baseline tree must contain the dokimasia package")
    # Only the package under test changes. The worker shares this driver's
    # fixture definitions and returns its synthetic outcomes over an in-memory pipe.
    with get_context("spawn").Pool(1) as pool:
        baseline = pool.apply(snapshot, (root,))
    result = compare(baseline, snapshot())
    print(json.dumps(result, indent=2))
    return int(bool(result["regressions"]))


if __name__ == "__main__":
    raise SystemExit(main())
