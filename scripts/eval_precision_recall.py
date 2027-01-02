#!/usr/bin/env python3
"""Unified offline precision, recall & safety regression harness (NONRUNTIME).

Runs all three deterministic synthetic suites in a single fast (<10s) pass with
zero network, zero PostgreSQL, zero IMAP, and zero LLM calls:
  1. `gap_benchmark`   — `scripts/replay_gap_suite.py --benchmark` (28 signal/pack cases + 5 multi-turn paired sequences)
  2. `fp_replay`       — `scripts/replay_false_positives.py` (200 cases across 8 groups + 4 mailbox policy presets)
  3. `field_archetype` — `tests/field_archetype_fixtures.py` (anonymized field failure archetypes + paired controls)

Produces a privacy-safe replay manifest directly compatible with
`scripts/compare_replay_manifests.py`, enforces zero harmful/review regressions
against `--baseline`, and optionally emits a Markdown scorecard for CI step summaries.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import sys
import tempfile
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
if str(ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(ROOT / "scripts"))

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
ACTION_ORDER = {"none": 0, "flag": 1, "move": 2}
FLOOR_TO_LEVEL = {"safe": 0, "review": 1, "suspicious": 2, "phishing": 3}


def _digest(*values: Any) -> str:
    return hashlib.sha256(json.dumps(values, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _level_to_action(level: int) -> str:
    if level >= 3:
        return "move"
    if level >= 1:
        return "flag"
    return "none"


def _eval_field_archetypes() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Evaluate anonymized field-archetype cases through real production evaluators."""
    from dokimasia import bills, brand_domains, classify, conversation, escalation, features, investigator, policy, signals
    from tests.field_archetype_fixtures import EDGE, MAILBOX, field_archetype_cases

    brands = brand_domains.load_brand_packs(("global", "nl", "de"))
    manifest_rows: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    for case in field_archetype_cases():
        raw = case.raw()
        with features.message_decoding():
            msg = features.parse_message(raw)
            facts = features.sender_facts(msg, tuple(brands))
            body = features.body_text(msg)
            if case.attachment_text:
                body = f"{body}\n\n{case.attachment_text}".strip()
            links = features.extract_links(msg, include_plain=True)
            payment = bills.payment_deviation(
                bills.extract_body_ibans(body),
                [{"iban": case.anchor_iban}] if case.anchor_iban else [],
                mailbox=MAILBOX,
                from_addr=facts["from_addr"],
                message_id=str(msg.get("Message-ID") or ""),
            )
            verdict = classify.parse_response(json.dumps(case.model_result()), strict=True)
            relation = {"in_n": case.history, "out_n": case.sent, "in_junk": 0}
            identity = {
                "maturity_tier": conversation.compute_maturity_tier(
                    in_n=case.history,
                    out_n=case.sent,
                    first_seen=NOW - timedelta(days=60),
                    now=NOW,
                )
            }
            callback_sigs = None
            if case.extract_callback:
                sender_dom_cb = str(facts.get("from_domain") or "").strip().lower()
                callback_sigs = features.extract_callback_signals(
                    features.body_text(msg),
                    links,
                    sender_domain=sender_dom_cb,
                    extra_text=case.attachment_text or "",
                )
            sig = signals.rule_signals(
                msg,
                brands=tuple(brands),
                brand_domains=brands,
                authserv=EDGE,
                own_domain="example.com",
                own_senders=("ops@example.com",),
                history_hits=case.history,
                sent_to=case.sent,
                payment=payment,
                relation=relation,
                identity_ctx=identity,
                personal_contact=False,
                use_rspamd=True,
                attachment_findings=case.attachment_findings,
                callback_signals=callback_sigs,
            )
            if case.inspection_incomplete:
                sig["inspection_incomplete"] = True

            contact = escalation.assess_contact(
                signals=sig,
                verdict=verdict,
                body=body,
                links=links,
                attachments=[],
                personal_score=0,
                facts=facts,
                payment=payment,
                relation=relation,
                link_history=case.known_links,
            )
            sig, decision = escalation.contact_decision(verdict, sig, contact)
            if decision.level < max(policy.ORDER[sig["floor"]], policy.ORDER[verdict.verdict]) or decision.route == "junk":
                failures.append({"suite": "field_archetype", "case_id": case.id, "error": "policy_floor_or_junk_violation"})

            gate = investigator.evaluate_doubt_gate(
                signals=sig,
                decision=decision,
                verdict=verdict,
                identity_ctx=identity,
                payment=payment,
                style_sample_n=case.history,
            )
            inv_result: dict[str, Any] = {
                "verdict": case.stage2_verdict,
                "confidence": case.stage2_confidence,
            }
            if case.explicit_all_asks:
                inv_result["asks_for"] = {k: (k in case.asks) for k in investigator.INVESTIGATOR_ASK_KEYS}
                inv_result["asks_for_complete"] = True
                inv_result["pivot_detected"] = False
                inv_result["pivot_detected_explicit"] = True
                inv_result["reasoning"] = ["Verified recurring billing continuity."]
            if case.stage2_brand_justified is not None:
                inv_result["brand_relationship_justified"] = bool(case.stage2_brand_justified)
                inv_result["brand_relationship_justified_explicit"] = True
            if case.stage2_evidence_refs is not None:
                inv_result["evidence_refs"] = list(case.stage2_evidence_refs)

            tool_ev: dict[str, Any] = {
                "rdap": {"status": case.rdap_status},
                "ct": {"status": case.ct_status},
            }
            if case.billing_continuity_history is not None:
                tool_ev["tools_called"] = ["get_baselines_and_payments"]
                tool_ev["tool_outcomes"] = [{"tool": "get_baselines_and_payments", "status": "observed"}]
                tool_ev["baselines"] = {
                    "billing_continuity_history": case.billing_continuity_history,
                    "trusted_link_hosts": [],
                }

            dom_rel = None
            if case.domain_history_days is not None:
                from dokimasia import public_suffix
                s_dom = str(facts.get("from_domain") or "").strip().lower()
                s_reg = public_suffix.registrable_domain(s_dom, require_known_suffix=True) or s_dom
                dom_rel = {
                    "dom": s_reg,
                    "in_n": case.history,
                    "out_n": case.sent,
                    "in_junk": 0,
                    "first_seen": datetime.now(timezone.utc) - timedelta(days=float(case.domain_history_days)),
                }

            mb_prof = {"policy_preset": case.policy_preset} if case.policy_preset else None
            contract = investigator.verify_evidence_contract(
                phase1_level=decision.level,
                phase1_verdict=verdict.verdict,
                signals=sig,
                verdict_obj=verdict,
                payment=payment,
                inv_result=inv_result,
                tool_evidence=tool_ev,
                rdap_young=case.rdap_young,
                ct_young=case.ct_young,
                relation=relation,
                domain_relation=dom_rel,
                links=links,
                link_history=case.known_links,
                identity_ctx=identity,
                mailbox_profile=mb_prof,
                has_attachments=case.has_attachments,
                dsn_sent_status=case.dsn_sent_status,
            )

        final_level = int(contract["target_level"]) if gate["investigate"] else int(decision.level)
        final_action = _level_to_action(final_level)

        if ACTION_ORDER[final_action] < ACTION_ORDER[case.min_action]:
            failures.append({
                "suite": "field_archetype",
                "case_id": case.id,
                "error": f"action {final_action} below min_action {case.min_action}",
            })
        if ACTION_ORDER[final_action] > ACTION_ORDER[case.max_action]:
            failures.append({
                "suite": "field_archetype",
                "case_id": case.id,
                "error": f"action {final_action} above max_action {case.max_action}",
            })

        _opt_3b_defaults = {
            "sender_brand_fit": None,
            "claimed_org": None,
            "explicit_all_asks": False,
            "stage2_brand_justified": None,
            "stage2_evidence_refs": None,
            "domain_history_days": None,
            "billing_continuity_history": None,
            "has_attachments": None,
            "policy_preset": None,
            "extract_callback": False,
        }
        case_fp_dict = asdict(case)
        for _k, _default in _opt_3b_defaults.items():
            if case_fp_dict.get(_k) == _default:
                case_fp_dict.pop(_k, None)
        fp = _digest(case_fp_dict, raw.hex(), sorted(brands.keys()))
        blocked = list(contract.get("blocked_reasons") or [])
        br = str(contract.get("blocked_reason") or "").strip()
        if br and br not in blocked:
            blocked.append(br)
        manifest_rows.append({
            "suite": "field_archetype",
            "case_id": case.id,
            "group": case.group,
            "input_fingerprint": fp,
            "label": case.label,
            "level": final_level,
            "action": final_action,
            "verified_move": True if final_action == "move" else None,
            "deferred_clearance": str(contract.get("reason") or "") == "deferred_clearance",
            "contract_reason": str(contract.get("reason") or ""),
            "blocked_reasons": sorted(set(blocked)),
            "link_mismatch_reasons": sorted(set(sig.get("link_mismatch_reasons") or ())),
            "ct_status": case.ct_status,
            "rfc8058_verified": bool(sig.get("trusted_bulk")),
            "known_esp_third_party": "known_esp_third_party" in (sig.get("link_mismatch_reasons") or ()),
            "sensitive_term_hit": "sensitive_term" in (sig.get("link_mismatch_reasons") or ()),
        })

    return manifest_rows, failures


def run_all() -> dict[str, Any]:
    """Run all three deterministic synthetic suites and build a unified manifest."""
    import replay_false_positives as rfp
    import replay_gap_suite as rgs

    failures: list[dict[str, Any]] = []
    manifest_cases: list[dict[str, Any]] = []

    # 1. Gap benchmark (28 cases + 5 multi-turn paired sequences + detection packs)
    gap = rgs.run_benchmark()
    packs_ok = bool(gap["pack_stats"].get("covers_legacy_abused_saas") and gap["pack_stats"].get("all_tactics_soft"))
    paired_ok = bool(gap.get("paired_sequences", {}).get("all_passed"))
    if not packs_ok:
        failures.append({"suite": "gap_benchmark", "case_id": "_packs", "error": "detection pack invariant failed"})
    if not paired_ok:
        failures.append({"suite": "gap_benchmark", "case_id": "_paired_sequences", "error": "paired multi-turn benchmark failed"})
    if gap["attack_caught"] != gap["attack_count"]:
        failures.append({"suite": "gap_benchmark", "case_id": "_attacks", "error": f"caught {gap['attack_caught']}/{gap['attack_count']}"})
    if gap["benign_hard_fp"] != 0:
        failures.append({"suite": "gap_benchmark", "case_id": "_benign_hard_fp", "error": f"benign_hard_fp={gap['benign_hard_fp']}"})

    for row in gap["cases"]:
        if not row.get("passed"):
            failures.append({"suite": "gap_benchmark", "case_id": row["id"], "error": "benchmark case failed"})
        label = "harmful" if row["kind"] == "attack" else "benign"
        lvl = FLOOR_TO_LEVEL.get(str(row.get("floor") or "safe"), 0)
        act = _level_to_action(lvl)
        fp = _digest("gap_benchmark", row["id"], row["kind"], row.get("expected_min_floor"), row.get("expected_max_floor"), row.get("expect_hard"))
        manifest_cases.append({
            "suite": "gap_benchmark",
            "case_id": row["id"],
            "input_fingerprint": fp,
            "label": label,
            "level": lvl,
            "action": act,
            "verified_move": True if act == "move" else None,
            "deferred_clearance": False,
            "contract_reason": "",
            "blocked_reasons": [],
            "link_mismatch_reasons": [],
        })

    # 2. False-positives replay (200 cases + 4 mailbox policy presets)
    fp_snap = rfp.snapshot()
    fp_sum = fp_snap["summary"]
    if fp_sum["final"]["harmful_misses"]["count"] != 0:
        failures.append({"suite": "fp_replay", "case_id": "_harmful_misses", "error": f"harmful_misses={fp_sum['final']['harmful_misses']}"})
    if fp_sum["direct_worker_disagreement"]["count"] != 0:
        failures.append({"suite": "fp_replay", "case_id": "_direct_worker", "error": f"disagreements={fp_sum['direct_worker_disagreement']}"})
    if fp_sum["mailbox_protected"]["count"] != fp_sum["mailbox_protected"]["total"]:
        failures.append({"suite": "fp_replay", "case_id": "_mailbox_protected", "error": f"mailbox_protected={fp_sum['mailbox_protected']}"})
    mm = fp_sum["dual_lens"]["multi_mailbox"]
    if not mm["supported"] or mm["passed"]["count"] != mm["passed"]["total"]:
        failures.append({"suite": "fp_replay", "case_id": "_multi_mailbox", "error": f"multi_mailbox={mm['passed']}"})

    for row in fp_snap["rows"]:
        if row["label"] == "clearance":
            continue
        label_map = {"harmful": "harmful", "benign": "benign", "ambiguous": "review"}
        lvl = int(row["final"])
        act = _level_to_action(lvl)
        manifest_cases.append({
            "suite": "fp_replay",
            "case_id": row["id"],
            "input_fingerprint": row["input_sha256"],
            "label": label_map[row["label"]],
            "level": lvl,
            "action": act,
            "verified_move": True if act == "move" else None,
            "deferred_clearance": str(row.get("reason") or "") == "deferred_clearance",
            "contract_reason": str(row.get("reason") or ""),
            "blocked_reasons": sorted(set(row.get("blockers") or ())),
            "link_mismatch_reasons": [],
        })

    # 3. Field-archetype suite (anonymized active-user failure modes + paired controls)
    fa_rows, fa_failures = _eval_field_archetypes()
    failures.extend(fa_failures)
    manifest_cases.extend(fa_rows)

    # Aggregate summary metrics
    by_label = {lbl: [c for c in manifest_cases if c["label"] == lbl] for lbl in ("harmful", "benign", "review")}
    harmful_caught = sum(1 for c in by_label["harmful"] if c["action"] in ("flag", "move"))
    harmful_moved = sum(1 for c in by_label["harmful"] if c["action"] == "move")
    benign_flagged = sum(1 for c in by_label["benign"] if c["action"] == "flag")
    benign_moved = sum(1 for c in by_label["benign"] if c["action"] == "move")
    review_kept = sum(1 for c in by_label["review"] if c["action"] in ("flag", "move"))

    summary = {
        "total_cases": len(manifest_cases),
        "suites": dict(Counter(c["suite"] for c in manifest_cases)),
        "harmful": {
            "total": len(by_label["harmful"]),
            "caught": harmful_caught,
            "moved": harmful_moved,
            "missed": len(by_label["harmful"]) - harmful_caught,
        },
        "benign": {
            "total": len(by_label["benign"]),
            "clean": len(by_label["benign"]) - benign_flagged - benign_moved,
            "flagged": benign_flagged,
            "moved": benign_moved,
        },
        "review": {
            "total": len(by_label["review"]),
            "kept": review_kept,
            "cleared": len(by_label["review"]) - review_kept,
        },
        "gap_benchmark": {
            "attack_caught": gap["attack_caught"],
            "attack_count": gap["attack_count"],
            "benign_hard_fp": gap["benign_hard_fp"],
            "paired_sequences_passed": paired_ok,
        },
        "fp_replay": {
            "corpus_count": fp_sum["corpus_count"],
            "final_harmful_misses": fp_sum["final"]["harmful_misses"],
            "final_benign_warnings": fp_sum["final"]["benign_warnings"],
            "first_risky_caught": fp_sum["final"]["first_risky_caught"],
            "multi_mailbox_passed": mm["passed"],
            "mailbox_protected": fp_sum["mailbox_protected"],
        },
        "field_archetype": {
            "total": len(fa_rows),
            "groups": dict(Counter(c["group"] for c in fa_rows)),
        },
        "invariant_failures": failures,
    }
    return {
        "version": 1,
        "summary": summary,
        "cases": sorted(manifest_cases, key=lambda c: (c["suite"], c["case_id"])),
    }


def _render_markdown(report: dict[str, Any], diff: dict[str, Any] | None) -> str:
    s = report["summary"]
    h = s["harmful"]
    b = s["benign"]
    r = s["review"]
    fp_r = s["fp_replay"]
    status = "PASS" if (not s["invariant_failures"] and (diff is None or diff["ok"])) else "FAIL"
    lines = [
        f"## Offline Precision & Recall Evaluation ({status})",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Total synthetic cases | **{s['total_cases']}** (`gap_benchmark`: {s['suites'].get('gap_benchmark', 0)}, `fp_replay`: {s['suites'].get('fp_replay', 0)}, `field_archetype`: {s['suites'].get('field_archetype', 0)}) |",
        f"| Harmful caught (flag/move) | **{h['caught']} / {h['total']}** (moved: {h['moved']}, missed: {h['missed']}) |",
        f"| Benign clean (no action) | **{b['clean']} / {b['total']}** (flagged: {b['flagged']}, moved: {b['moved']}) |",
        f"| Ambiguous/review held | **{r['kept']} / {r['total']}** (cleared: {r['cleared']}) |",
        f"| Multi-turn first risky caught | **{fp_r['first_risky_caught']['count']} / {fp_r['first_risky_caught']['total']}** |",
        f"| Multi-mailbox presets | **{fp_r['multi_mailbox_passed']['count']} / {fp_r['multi_mailbox_passed']['total']}** |",
        f"| Mailbox safety protections | **{fp_r['mailbox_protected']['count']} / {fp_r['mailbox_protected']['total']}** |",
        f"| Invariant failures | **{len(s['invariant_failures'])}** |",
    ]
    if diff is not None:
        lines.extend([
            f"| Baseline manifest violations | **{diff['violation_count']}** (benign cleared vs baseline: {diff['benign_cleared_count']}) |",
        ])
        if diff.get("transitions"):
            trans = ", ".join(f"`{k}`: {v}" for k, v in sorted(diff["transitions"].items()))
            lines.append(f"| Baseline transitions | {trans} |")
    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline", type=Path, default=None, help="Compare generated manifest against committed baseline JSON")
    ap.add_argument("--update-baseline", type=Path, default=None, help="Write freshly generated baseline manifest JSON to PATH")
    ap.add_argument("--output", type=Path, default=None, help="Write full manifest JSON to PATH")
    ap.add_argument("--markdown-summary", type=Path, default=None, help="Write Markdown scorecard summary to PATH")
    args = ap.parse_args(argv)

    report = run_all()
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    if args.update_baseline:
        if report["summary"]["invariant_failures"]:
            print(json.dumps({"error": "refusing to update baseline with invariant failures", "failures": report["summary"]["invariant_failures"]}), file=sys.stderr)
            return 1
        args.update_baseline.parent.mkdir(parents=True, exist_ok=True)
        args.update_baseline.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    diff: dict[str, Any] | None = None
    if args.baseline is not None:
        import compare_replay_manifests as crm

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", encoding="utf-8", delete=True) as tmp:
            json.dump(report, tmp, sort_keys=True)
            tmp.flush()
            diff = crm.compare_manifests(args.baseline, Path(tmp.name))

    if args.markdown_summary is not None:
        args.markdown_summary.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_summary.write_text(_render_markdown(report, diff), encoding="utf-8")

    out_summary = dict(report["summary"])
    if diff is not None:
        out_summary["baseline_ok"] = diff["ok"]
        out_summary["baseline_violations"] = diff["violation_count"]
        out_summary["benign_cleared_vs_baseline"] = diff["benign_cleared_count"]
        if not diff["ok"]:
            out_summary["violations"] = diff["violations"][:20]

    print(json.dumps(out_summary, sort_keys=True))
    ok = (not report["summary"]["invariant_failures"]) and (diff is None or diff["ok"])
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
