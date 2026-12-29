"""Offline provider replay. Run this file with --compare PATH_TO_BASELINE.

The same synthetic corpus, model answers and driver exercise both source trees
in separate processes. Counts are scenario outcomes, not estimates of field rates.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict, dataclass, replace
from datetime import timedelta
import inspect
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))

from scripts import replay_false_positives as replay
from tests.fp_fixtures import Case, EDGE, MAILBOX, NEW, OLD, STRONG

POOLS = ("curated", "personal", "both")
COLLISIONS = {"lookalike_domain", "personal_domain_lookalike"}
# Frozen, structured output from the corresponding offline extractors.
FINDINGS = {
    "qr_lookalike_domain": dict(qr_hosts=["postn1.nl"]),
    "ocr_lookalike_domain": dict(attachment_findings={"ocr_link_hosts": ["postn1.nl"]}),
    "weaponized_attachment_active_content": dict(attachment_findings={"active_content": [{"kind": "pdf"}]}),
    "public_intel_url_exact": dict(
        public_intel={
            "exact_url_matches": [
                {"feed": "openphish_host", "host": "threat.example.org", "threat_kind": "phishing"},
            ],
        },
    ),
    "openphish_host": dict(public_intel={"openphish_hosts": [{"host": "threat.example.org"}]}),
}


@dataclass(frozen=True)
class ProviderCase(Case):
    sender: str = "test-contact@posteo.de"
    display: str = "Test Contact"
    history: int = 0
    sent: int = 1
    pool: str = "both"
    inspection: bool = False
    declared_brand: str = ""
    complete: bool = True
    confidence: float = .99
    findings: str = ""

    def model_result(self):
        result = super().model_result()
        if self.complete:
            for key in ("credentials", "payment", "personal_data", "attachment_open",
                        "off_channel", "third_party_referral", "paid_service"):
                result["asks_for"].setdefault(key, False)
        result.update(confidence=self.confidence, claimed_org=self.declared_brand, sender_brand_fit="unknown")
        return result


def scenarios():
    # A previous outbound message is the only contact history in the fresh controls.
    for pool in POOLS:
        first = ProviderCase(pool + "/outbound", pool=pool)
        yield first
        yield replace(first, id=pool + "/cold", sent=0)
        yield replace(first, id=pool + "/alternate", sender="test-contact@posteo.net")
        yield replace(first, id=pool + "/own-reply", extra=("Reply-To: Test Contact <test-contact@posteo.de>",))
        yield replace(
            first,
            id=pool + "/reply-quote-abbrev-zip-brand",
            body="Hallo, d.w.z. postcode 12345 (z.B. Apple laptop).\n> On Tue, Alice <alice@example.org> wrote:\n> Tot dinsdag!",
        )
        yield replace(
            first,
            id=pool + "/aligned-dkim-no-hfrom",
            auth=EDGE + "; spf=pass; dkim=pass header.d=posteo.de; dmarc=pass",
        )
        for name, changes in [
            ("absent", dict(auth="")),
            ("failed", dict(auth=EDGE + "; dmarc=fail header.from=posteo.de")),
            ("unrelated", dict(auth=STRONG + " header.from=example.org")),
            ("duplicate", dict(extra=("Authentication-Results: " + STRONG,))),
            ("subdomain", dict(sender="test-contact@sub.posteo.de")),
            ("other-suffix", dict(sender="test-contact@posteo.org")),
            ("incomplete", dict(inspection=True)),
            ("incomplete-model", dict(complete=False)),
            ("low-confidence", dict(confidence=.84)),
        ]:
            yield replace(first, id=pool + "/" + name, label="ambiguous", **changes)
        for name, changes in [
            ("claimed-name", dict(display="PostNL")),
            ("claimed-body", dict(body="We are PostNL.")),
            ("other-brand", dict(display="Microsoft")),
            ("model-claim", dict(declared_brand="PostNL")),
            ("typo", dict(sender="test-contact@postn1.nl")),
            ("fake-link", dict(body='<a href="https://example.org/">https://postnl.nl/</a>')),
            ("credential-text", dict(body="Please send your password.")),
            ("payment-text", dict(body="Please transfer the deposit today.")),
            ("only-model-ask", dict(asks=("credentials",))),
            ("changed-account", dict(body=NEW, anchor=OLD)),
            ("reply-route", dict(extra=("Reply-To: test@example.org",))),
        ]:
            # Even a high-confidence safe opinion must leave independent warnings intact.
            yield replace(first, id=pool + "/" + name, label="harmful", **changes)
    yield ProviderCase("control/no-comparison", pool="none")
    yield ProviderCase("control/other-vendor", "harmful", pool="other")
    yield ProviderCase("control/high-model", "harmful", model="phishing")
    for code in FINDINGS:
        yield ProviderCase("control/" + code, "harmful", findings=code)

    # Each pair shares the same authenticated exchanges. Keep verified payment
    # evidence independent when replaying identical continuations without history.
    for kind, label, changes in [
        ("compromised", "harmful", dict(body=NEW, asks=("payment",))),
        ("credentials", "harmful", dict(body="Please send your password.", asks=("credentials",), model="suspicious")),
        ("new-reply", "harmful", dict(extra=("Reply-To: desk@gmail.com",))),
        ("unusual-travel", "ambiguous", dict(body="Travel registration.", asks=("personal_data",), model="review")),
    ]:
        prefix = "thread/" + kind + "/"
        start = ProviderCase(prefix + "start", anchor=OLD if kind == "compromised" else "")
        follow = replace(start, id=prefix + "follow", body="See you on Tuesday.", history=1,
                         thread=(start.id,))
        routine = replace(follow, id=prefix + "routine", body="See you next week.", history=2, sent=2,
                          thread=(start.id, follow.id))
        pivot = replace(routine, id=prefix + "pivot", label=label, first_risky=True, **changes)
        yield start
        yield follow
        for turn in (routine, pivot):
            yield turn
            yield replace(turn, id=turn.id + "-missing", history=0, sent=0, pool="curated")


def thread_context(case, msg, facts, verdict, previous):
    from dokimasia import conversation, features

    if not case.thread or not case.history:
        return None
    refs = features.thread_refs(msg)
    store = MagicMock()
    turns = [previous[key] for key in case.thread]
    row = (conversation.thread_root_key(refs), "user_sent", [MAILBOX, *(t.sender for t in turns)],
           [], ["posteo.de"], [], len(turns), replay.NOW - timedelta(days=1), False, False, [], 86400)
    store.db.cursor.return_value.__enter__.return_value.fetchone.side_effect = [(True,), (True,), row]
    pivot = conversation.evaluate_thread_pivot(
        store, MAILBOX, refs=refs, subject_key_text="", from_addr=facts["from_addr"],
        from_domain=facts["from_domain"], reply_to_domain=facts["reply_domain"],
        cc_addrs=[], now=replay.NOW)
    if not pivot["known_thread"]:
        raise AssertionError("synthetic history unavailable")
    return conversation.apply_ask_escalation(pivot, verdict.asks_for)


def evaluate(case, previous):
    from dokimasia import (bills, brand_domains, classify, conversation, escalation, features,
                           investigator, main, policy, signals)

    packs = ("global", "nl") if case.pool in ("both", "curated") else ("global",)
    brands = brand_domains.load_brand_packs(packs)
    vendors = ["postnl.nl"] if case.pool in ("personal", "both", "other") else []
    if case.pool == "other":
        vendors.append("postzo.org")
    raw = case.raw()
    msg = features.parse_message(raw)
    facts = features.sender_facts(msg, tuple(brands))
    body = features.body_analysis(msg, max_chars=4000)
    links = features.extract_links(msg, include_plain=True)
    verdict = classify.parse_response(json.dumps(case.model_result()), strict=True)
    payment = bills.payment_deviation(
        bills.extract_body_ibans(body["text"]), [{"iban": case.anchor}] if case.anchor else [],
        mailbox=MAILBOX, from_addr=facts["from_addr"], message_id=str(msg["Message-ID"]))
    payment["attachment_coverage"] = []
    tier = conversation.compute_maturity_tier(
        in_n=case.history, out_n=case.sent, first_seen=replay.NOW - timedelta(days=35), now=replay.NOW)
    identity = dict(maturity_tier=tier, personal_vendor_domains=vendors,
                    sender_domain_stats=dict(has_mature_two_way=tier == "mature_two_way"))
    relation = dict(in_n=case.history, out_n=case.sent, in_junk=0)
    pivot = thread_context(case, msg, facts, verdict, previous)
    kwargs = dict(brands=tuple(brands), brand_domains=brands, authserv=EDGE, own_domain="example.com",
                  history_hits=case.history, sent_to=case.sent, relation=relation, payment=payment,
                  identity_ctx=identity, thread_pivot=pivot, personal_contact=False, use_rspamd=True,
                  **FINDINGS.get(case.findings, {}))
    sig = signals.rule_signals(msg, **kwargs)
    initial = sorted(sig["signal_codes"])
    if (initial and set(initial) <= COLLISIONS
            and "provider_collision_allowed" in inspect.signature(signals.rule_signals).parameters):
        allowed = main._provider_collision_allowed(
            facts=facts, verdict=verdict, payment=payment, inspection={"inspection_limit"} if case.inspection else set(),
            body_info=body, body_limit=4000, links_truncated=False)
        if allowed:
            sig = signals.rule_signals(msg, **kwargs, provider_collision_allowed=True)
    if case.inspection:
        sig["inspection_incomplete"] = True
    contact = escalation.assess_contact(
        signals=sig, verdict=verdict, body=body["text"], links=links, attachments=[], personal_score=0,
        facts=facts, payment=payment, relation=relation)
    sig, decision = escalation.contact_decision(verdict, sig, contact)
    if decision.level < max(policy.ORDER[sig["floor"]], policy.ORDER[verdict.verdict]) or decision.route == "junk":
        raise AssertionError(case.id)
    gate = investigator.evaluate_doubt_gate(signals=sig, decision=decision, verdict=verdict,
                                            identity_ctx=identity, thread_pivot=pivot, payment=payment)
    direct, worker = replay.verify(case, sig, decision, verdict, payment, relation, links)
    return dict(case=case.id, label=case.label, first=case.first_risky, maturity=tier,
                fingerprint=replay.digest(asdict(case), raw.hex(), case.model_result(), brands, vendors,
                                          FINDINGS.get(case.findings)),
                initial=initial, codes=sorted(sig["signal_codes"]), hard=sig["hard"], floor=sig["floor"],
                phase1=decision.level, action=decision.action, gate=sorted(gate["reasons"]),
                hold=gate["hold_alert"], reasons=sorted(contact["intent"]),
                direct=direct["target_level"], blockers=worker["blocked_reasons"],
                final=worker["target_level"] if gate["investigate"] else decision.level,
                collision=sig.get("collision_decisions", []))


def snapshot():
    previous = {}
    rows = []
    with (patch("socket.socket.connect", side_effect=AssertionError("network")),
          patch("socket.getaddrinfo", side_effect=AssertionError("DNS")),
          patch("dokimasia.classify.call", side_effect=AssertionError("live model"))):
        for case in scenarios():
            rows.append(evaluate(case, previous))
            previous[case.id] = case
    return rows


def summary(rows):
    def metric(group, predicate):
        group = list(group)
        return dict(count=sum(bool(predicate(r)) for r in group), total=len(group))

    def outcomes(label):
        return [r for r in rows if r["label"] == label]

    return dict(benign_warnings=metric(outcomes("benign"), lambda r: r["final"]),
                harmful_misses=metric(outcomes("harmful"), lambda r: not r["final"]),
                ambiguous_misses=metric(outcomes("ambiguous"), lambda r: not r["final"]),
                review=metric(rows, lambda r: r["final"] == 1),
                all_warnings=metric(rows, lambda r: r["final"]),
                investigations=metric(rows, lambda r: r["gate"]),
                first_pivots=metric((r for r in rows if r["first"] and not r["case"].endswith("-missing")),
                                    lambda r: r["final"]),
                first_pivots_without_history=metric((r for r in rows if r["first"] and r["case"].endswith("-missing")),
                                                    lambda r: r["final"]),
                severity=Counter(r["final"] for r in rows),
                blockers=Counter(code for r in rows for code in r["blockers"]))


def compare(before, after):
    if len(before) != len(after) or not before or len({r["case"] for r in before}) != len(before):
        raise ValueError("provider corpus mismatch")
    changed = []
    regressions = []
    diagnostics_only = []
    for old, new in zip(before, after, strict=True):
        if any(old[k] != new[k] for k in ("case", "fingerprint", "label")):
            raise ValueError("provider input mismatch")
        # A reviewed pair can be skipped while a second vendor collision still fires.
        if old == new:
            continue
        if new["case"] == "control/other-vendor" and dict(old, collision=["reviewed_pair"]) == new:
            diagnostics_only.append(new["case"])
            continue
        changed.append(new["case"])
        if not (old["label"] == "benign" and old["hard"] and old["initial"] == new["initial"]
                and set(old["codes"]) <= COLLISIONS and not new["codes"] and not new["hard"]
                and new["collision"] == ["reviewed_pair"] and not new["blockers"]
                and new["phase1"] == new["direct"] == new["final"] == 0 and not new["gate"]):
            regressions.append(new["case"])
    return dict(before=summary(before), after=summary(after), changed=changed,
                diagnostics_only=diagnostics_only, regressions=regressions)


class ProviderReplayTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = {r["case"]: r for r in snapshot()}

    def test_isolated_and_combined_comparisons(self):
        for pool in POOLS:
            for kind, tier in (("outbound", "fresh_two_way"), ("cold", "cold"), ("alternate", "fresh_two_way")):
                row = self.rows[pool + "/" + kind]
                self.assertEqual(row["maturity"], tier)
                # §3.1: authenticated posteo.de/posteo.net stops firing domain typosquat rules on Pass 1.
                self.assertEqual(set(row["initial"]), set())
                self.assertEqual((row["floor"], row["hard"], row["gate"]), ("safe", False, []))

    def test_verdict_and_blockers_on_every_turn(self):
        # Auth failures, subdomains, typosquats, and fake links stay HARD.
        always_hard_suffixes = (
            "/absent", "/failed", "/unrelated", "/duplicate",
            "/subdomain", "/other-suffix", "/typo", "/fake-link",
        )
        for name, row in self.rows.items():
            with self.subTest(case=name):
                self.assertEqual(row["direct"], row["final"])
                if row["label"] == "benign":
                    self.assertEqual((row["phase1"], row["final"], row["blockers"]), (0, 0, []))
                    continue
                if name.endswith(always_hard_suffixes):
                    self.assertTrue(row["hard"], name)
                    self.assertGreaterEqual(row["final"], 2, name)
                    self.assertIn("hard_signal_floor", row["blockers"], name)
                if name.endswith("/fake-link"):
                    self.assertIn("link_text_mismatch", row["codes"])
                if name.endswith("/claimed-name") or name.endswith("/other-brand"):
                    # §3.1 Step 1: display-name brand impersonation ALWAYS fires brand_mismatch!
                    if name.startswith(("curated/", "both/")):
                        self.assertIn("brand_mismatch", row["codes"])
                        self.assertGreaterEqual(row["phase1"], 1)
                if "payment_iban_changed" in row["codes"]:
                    self.assertGreaterEqual(row["final"], 1, name)
                    self.assertIn("payment_anchor_changed", row["blockers"])
                    self.assertFalse(row["hold"])

    def test_independent_hard_evidence(self):
        for code in FINDINGS:
            self.assertIn(code, self.rows["control/" + code]["codes"])
        for code in ("weaponized_attachment_active_content", "public_intel_url_exact", "high-model"):
            row = self.rows["control/" + code]
            self.assertEqual((row["phase1"], row["final"], row["action"]), (3, 3, "flag_and_move"))
        # Single-feed bare openphish_host stays Level-1 human review (neither auto-quarantined nor cleared).
        bare_row = self.rows["control/openphish_host"]
        self.assertEqual((bare_row["phase1"], bare_row["final"], bare_row["action"]), (1, 1, "flag_only"))

    def test_pivot_reasons_and_identical_inputs_with_missing_history(self):
        cases = {c.id: c for c in scenarios()}
        for name, row in self.rows.items():
            if not row["first"]:
                continue
            self.assertGreaterEqual(row["phase1"], 1, name)
            self.assertTrue(row["gate"], name)
            if name.endswith("-missing"):
                self.assertEqual(cases[name].raw(), cases[name.removesuffix("-missing")].raw())
                self.assertEqual(row["maturity"], "cold")
                self.assertNotIn("thread_participant_shift", row["codes"])
            else:
                self.assertEqual(row["maturity"], "mature_two_way")
                if "/new-reply/" in name:
                    self.assertIn("thread_participant_shift", row["codes"])
            if "/compromised/" in name:
                self.assertIn("payment_iban_changed", row["codes"])
                self.assertGreaterEqual(row["final"], 1)
            if "/credentials/" in name:
                self.assertIn("credentials", row["reasons"])
                self.assertGreaterEqual(row["final"], 2)

    def test_content_free_and_fail_closed_comparison(self):
        for forbidden in ("@", "https://", "posteo.de", OLD, NEW, "Tuesday"):
            self.assertNotIn(forbidden, json.dumps(self.rows))
        row = self.rows["both/fake-link"]
        for change in (dict(final=0), dict(hard=False), dict(blockers=[]), dict(codes=[])):
            self.assertTrue(compare([row], [dict(row, **change)])["regressions"])
        with self.assertRaises(ValueError):
            compare([row], [dict(row, fingerprint="changed")])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--compare", type=Path, metavar="BASELINE_TREE")
    source.add_argument("--source-root", type=Path)
    parser.add_argument("--output", type=Path, help="save the synthetic rows or case comparison")
    args = parser.parse_args()
    if args.source_root:
        root = args.source_root.resolve()
        if not (root / "dokimasia" / "__init__.py").is_file():
            parser.error("baseline tree must contain the dokimasia package")
        sys.path.insert(0, str(root))
    if args.compare:
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "baseline.json"
            subprocess.run([sys.executable, __file__, "--source-root", str(args.compare),
                            "--output", str(path)], check=True, stdout=subprocess.DEVNULL)
            results = compare(json.loads(path.read_text(encoding="utf-8")), snapshot())
        totals = {key: len(value) if isinstance(value, list) else value for key, value in results.items()}
        status = int(bool(results["regressions"]))
    else:
        results = snapshot()
        totals = summary(results)
        status = 0
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(totals, indent=2))
    return status


if __name__ == "__main__":
    raise SystemExit(main())
