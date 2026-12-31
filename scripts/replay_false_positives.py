#!/usr/bin/env python3
"""Offline, fixed-input replay of synthetic decisions and mailbox effects.

Run this same script in a fresh process for each --source-root, saving --output
snapshots. --compare OLD NEW gates case-by-case changes. No field-rate inference.
"""
from __future__ import annotations

import argparse
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import hashlib
import inspect
import json
from pathlib import Path
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
if __name__ == "__main__":
    sys.path.insert(0, str(ROOT))
from tests import fp_fixtures as fixtures


def digest(*values):
    return hashlib.sha256(json.dumps(values, sort_keys=True).encode()).hexdigest()


def pivot_for(case, msg, facts, verdict, previous):
    """Supply only synthetic earlier authenticated turns to the real thread evaluator."""
    from dokimasia import conversation, features

    if not case.thread or not case.history:
        return None
    gap_days = 45 if "/dormant/" in case.id else 1
    turns = [previous[key] for key in case.thread]
    store = MagicMock()
    refs = features.thread_refs(msg)
    root = conversation.thread_root_key(refs)
    # Frozen thread_state, with synthetic outbound correspondence in this mailbox.
    row = (root, "external", [fixtures.MAILBOX, *(t.sender for t in turns)],
           [], ["example.net"], [], len(turns), NOW - timedelta(days=gap_days),
           False, False, [], 86400)
    store.db.cursor.return_value.__enter__.return_value.fetchone.side_effect = [(True,), (True,), row]
    pivot = conversation.evaluate_thread_pivot(
        store, fixtures.MAILBOX, refs=refs, subject_key_text="", from_addr=facts["from_addr"],
        from_domain=facts["from_domain"], reply_to_domain=facts["reply_domain"], cc_addrs=[], now=NOW)
    if not pivot["known_thread"]:
        raise AssertionError("thread fixture was not read")
    return conversation.apply_ask_escalation(pivot, verdict.asks_for)


def _tool_evidence_for_mode(mode: str | None, sender_reg: str) -> dict | None:
    if mode is None:
        return None
    if mode == "none":
        return {"tools_called": [], "tool_outcomes": []}
    if mode == "dns_only":
        return {
            "tools_called": ["get_passive_domain_intel"],
            "tool_outcomes": [
                {"tool": "get_passive_domain_intel", "status": "observed", "relevant_count": 1},
            ],
        }
    if mode == "aged_domain":
        dom = (sender_reg or "").strip().lower().rstrip(".")
        ev: dict = {
            "tools_called": ["get_passive_domain_intel"],
            "tool_outcomes": [
                {"tool": "get_passive_domain_intel", "status": "observed", "relevant_count": 1},
            ],
        }
        if dom:
            ev["domain_intel_by_domain"] = {
                dom: {
                    "domain": dom,
                    "rdap": {"status": "ok", "age_days": 1200, "young": False},
                    "ct": {"ct_status": "ok", "ct_age_days": 1200, "ct_young": False},
                    "dns": {
                        "status": "ok",
                        "has_dmarc": True,
                        "dmarc_policy": "reject",
                        "has_mx": True,
                        "has_spf": True,
                    },
                }
            }
        return ev
    if mode == "correspondence":
        return {
            "tools_called": ["get_thread_history", "get_sender_history"],
            "tool_outcomes": [
                {"tool": "get_thread_history", "status": "observed", "relevant_count": 1},
                {"tool": "get_sender_history", "status": "observed", "relevant_count": 1},
            ],
        }
    raise ValueError(f"unknown grounding_mode: {mode!r}")


def verify(
    case,
    sig,
    decision,
    verdict,
    payment,
    relation,
    links,
    *,
    thread_pivot=None,
    domain_relation=None,
    attachments=None,
    required_investigation: bool = False,
    require_tool_grounding: bool = False,
    grounding_mode: str | None = None,
):
    """Compare direct and serialized worker evidence with a frozen safe second opinion."""
    from dokimasia import investigator, investigator_worker as worker

    proof = dict(verified=True, exact_iban_match=True, sender_domain_match=True,
                 auth_dmarc_or_dkim_pass=True, verified_url="https://example.net/", iban=case.proof)
    sender_reg = str((sig.get("facts") or {}).get("registrable_domain") or "").strip().lower()
    tool_ev = _tool_evidence_for_mode(grounding_mode, sender_reg)
    common: dict = dict(
        phase1_level=decision.level,
        phase1_verdict=verdict.verdict,
        inv_result=dict(verdict="safe", confidence=.99),
        iban_website_proof=proof if case.proof else None,
        tool_evidence=tool_ev,
    )
    vec_params = inspect.signature(investigator.verify_evidence_contract).parameters
    if "required_investigation" in vec_params:
        common["required_investigation"] = bool(required_investigation)
    if "require_tool_grounding" in vec_params:
        common["require_tool_grounding"] = bool(require_tool_grounding)
    evidence = dict(
        signals=sig,
        payment=payment,
        relation=relation,
        domain_relation=domain_relation,
        links=links,
        bill_warning=case.bill_warning,
        rdap_young=case.young,
    )
    direct_extra = {}
    if "thread_pivot" in vec_params:
        direct_extra["thread_pivot"] = thread_pivot
    direct = investigator.verify_evidence_contract(
        **common, **evidence, **direct_extra, verdict_obj=verdict, link_history=case.known_links,
    )
    history = None
    extras: dict = {}
    bjp_params = inspect.signature(worker.build_job_payload).parameters
    if "link_history" in bjp_params:
        extras.update(link_history=case.known_links, delivery_sha256=hashlib.sha256(case.raw()).hexdigest())
    if "thread_pivot" in bjp_params:
        extras["thread_pivot"] = thread_pivot
    if "attachments" in bjp_params and attachments is not None:
        extras["attachments"] = attachments
    if "required_investigation" in bjp_params:
        extras["required_investigation"] = bool(required_investigation)
    payload = worker.build_job_payload(**evidence, **extras, facts=sig["facts"], auth=sig["auth"],
                                       verdict=verdict, decision=decision)
    payload = json.loads(json.dumps(payload))
    if payload.get("inspection_incomplete"):
        payload["signals"]["inspection_incomplete"] = True
    if "link_history" in extras:
        from dokimasia import features, investigation_evidence
        history = investigation_evidence.link_history(payload)
        cfg = SimpleNamespace(imap=SimpleNamespace(authserv_id=fixtures.EDGE),
                              bills=SimpleNamespace(trusted_senders=(case.sender,) if case.trusted_bill else ()))
        if not investigation_evidence.replay_complete(
                payload, cfg=cfg, mailbox=fixtures.MAILBOX, raw=case.raw(),
                msg=features.parse_message(case.raw()), human=False, history=history,
                verdict=worker._rehydrate_verdict(payload["verdict"])):
            payload["signals"]["inspection_incomplete"] = True
            history = None
        payload["signals"]["trusted_bill"] = bool(
            not payload["signals"].get("inspection_incomplete")
            and payload["investigation_evidence"]["trusted_bill"]
            and investigation_evidence.configured_bill_sender(cfg, payload["facts"]["from_addr"]))
    queued_extra = {}
    if "thread_pivot" in vec_params:
        queued_extra["thread_pivot"] = payload.get("thread_pivot")
    queued = investigator.verify_evidence_contract(
        **common,
        **{k: payload.get(k) for k in evidence},
        **queued_extra,
        verdict_obj=worker._rehydrate_verdict(payload["verdict"]),
        link_history=history,
    )
    return direct, queued


def inline_blockers(case, sig, decision, verdict, payment, relation, links):
    from dokimasia import flag_investigation

    if not case.id.startswith("blocker/"):
        return []
    kwargs = dict(report={"first": {"level": decision.level, "bill": bool(decision.bill)},
                          "rdap_young": case.young}, sig=sig, verdict=verdict,
                  payment=payment, relation=relation, links=links, bill_warning=case.bill_warning)
    if not hasattr(flag_investigation, "evaluate_lowering"):
        if flag_investigation.ai_lowering_allowed(**kwargs)[0]:
            raise AssertionError(case.id)
        return []
    result = flag_investigation.evaluate_lowering(**kwargs)
    if result.allowed:
        raise AssertionError(case.id)
    return getattr(result, "blocked_reasons", [result.blocked_reason])


def message_row(
    case,
    brands,
    previous,
    *,
    require_tool_grounding: bool = False,
    grounding_mode: str | None = None,
):
    from dokimasia import bills, classify, conversation, escalation, features, investigator, policy, signals

    raw = case.raw()
    msg = features.parse_message(raw)
    facts = features.sender_facts(msg, tuple(brands))
    body = features.body_text(msg)
    links = features.extract_links(msg, include_plain=True)
    attachments = features.attachments_summary(msg)
    payment = bills.payment_deviation(
        bills.extract_body_ibans(body), [{"iban": case.anchor}] if case.anchor else [],
        mailbox=fixtures.MAILBOX, from_addr=facts["from_addr"], message_id=str(msg["Message-ID"]))
    payment["attachment_coverage"] = [{"status": case.attachment}] if case.attachment else []
    verdict = classify.parse_response(json.dumps(case.model_result()), strict=True)
    pivot = pivot_for(case, msg, facts, verdict, previous)
    relation = dict(in_n=case.history, out_n=case.sent, in_junk=0)
    # By the paired continuations two inbound and two outbound exchanges span weeks.
    identity = dict(maturity_tier=conversation.compute_maturity_tier(
        in_n=case.history, out_n=case.sent, first_seen=NOW - timedelta(days=60), now=NOW))
    sig = signals.rule_signals(
        msg, brands=tuple(brands), brand_domains=brands, authserv=fixtures.EDGE,
        own_domain="example.com", own_senders=("ops@example.com",), history_hits=case.history,
        sent_to=case.sent, payment=payment, relation=relation, identity_ctx=identity,
        thread_pivot=pivot, personal_contact=False, use_rspamd=True)
    sig["trusted_bill"] = case.trusted_bill
    contact = escalation.assess_contact(
        signals=sig, verdict=verdict, body=body, links=links, attachments=attachments, personal_score=0,
        facts=facts, payment=payment, relation=relation, link_history=case.known_links)
    sig, decision = escalation.contact_decision(verdict, sig, contact)
    if decision.level < max(policy.ORDER[sig["floor"]], policy.ORDER[verdict.verdict]) or decision.route == "junk":
        raise AssertionError(case.id)
    gate = investigator.evaluate_doubt_gate(
        signals=sig, decision=decision, verdict=verdict, identity_ctx=identity,
        thread_pivot=pivot, payment=payment, style_sample_n=case.history)
    direct, queued = verify(
        case,
        sig,
        decision,
        verdict,
        payment,
        relation,
        links,
        thread_pivot=pivot,
        attachments=attachments,
        required_investigation=bool(gate.get("required_investigation")),
        require_tool_grounding=require_tool_grounding,
        grounding_mode=grounding_mode,
    )
    inline = inline_blockers(case, sig, decision, verdict, payment, relation, links)
    # Keep reason codes only. Hits and human-readable explanations may contain message fields.
    codes = sorted(sig["signal_codes"])
    reasons = sorted(gate["reasons"])
    diagnostics = features.auth_diagnostics(msg, fixtures.EDGE, sig["auth"]) if hasattr(features, "auth_diagnostics") else {}
    return dict(id=case.id, label=case.label, first_risky=case.first_risky, maturity=identity["maturity_tier"],
                input_sha256=digest(asdict(case), raw.hex(), case.model_result(), brands),
                floor=sig["floor"], hard=sig["hard"], codes=codes, asks=sorted(contact["intent"]),
                inline_blockers=inline,
                auth=diagnostics, tracker=sig.get("tracker_decisions", []),
                collision=sig.get("collision_decisions", []), phase1=decision.level, gate=reasons, hold_alert=gate["hold_alert"],
                direct=direct["target_level"], final=queued["target_level"] if gate["investigate"] else decision.level,
                reason=queued["reason"], blocker=queued.get("blocked_reason"),
                blockers=queued.get("blocked_reasons", []), routes=queued.get("evidence_routes", []))


class Mailbox:
    supports_gmail_labels = False

    def __init__(self, name, initial):
        self.name = name
        self.flags = list(initial)
        self.supports_custom_keywords = name not in {"ledger", "no-ledger"}

    def current_flags(self, uid):
        return list(self.flags)

    def remove_flag(self, uid, flag):
        if flag in self.flags:
            self.flags.remove(flag)
        return True

    def add_flag(self, uid, flag):
        if flag not in self.flags:
            self.flags.append(flag)
        return True

    def select(self, folder, readonly):
        if folder != "INBOX":
            raise AssertionError(folder)
        return 8 if self.name == "wrong-uidvalidity" else 7

    def peek_clawback_state(self, uid):
        if self.name == "missing":
            return None
        return dict(flags=self.flags, message_id="<other>" if self.name == "wrong-id" else "<test>")


def mailbox_rows():
    """Exercise release and current outbox writers with one synthetic row per mailbox."""
    from dokimasia import investigator_worker as worker
    from dokimasia import card_intents

    for name, (initial, expected) in fixtures.MAILBOX_CASES.items():
        store = MagicMock()
        box = Mailbox(name, initial)
        cfg = SimpleNamespace(imap=SimpleNamespace(mailbox=fixtures.MAILBOX),
                              actions=SimpleNamespace(mode="dark" if name == "dark" else "flag_only",
                                                      mark_checked=name != "disabled"),
                              folders=SimpleNamespace(review="AI Quarantine"))
        row = dict(outbox_id=1, uidvalidity=7, uid=1, message_id="<test>", outcome="soft_clear",
                   target_level=0, target_action="none", phase1_level=1, hold_alert=name == "held",
                   payload=dict(catchup_observe_only=name == "observe"))
        cur = store.db.cursor.return_value.__enter__.return_value
        cur.fetchone.return_value = {"ok": True}
        cur.fetchall.return_value = [row]
        with (patch.object(worker, "expire_stale_held_jobs"),
              patch.object(card_intents, "_ledger_proves_dokimasia_flagged", return_value=name == "ledger", create=True),
              patch.object(worker, "apply_checked_for_clean_jobs", create=True),
              patch.object(worker, "_profile_imap_blocked_reason", return_value=""),
              patch.object(worker, "_commit_deferred_thread_turn"),
              patch.object(worker, "_update_mail_evidence") as evidence):
            result = worker.drain_outbox(store, cfg, box)
            if not result or result[0]["status"] != "applied":
                raise AssertionError(name)
            detail = evidence.call_args.args[-1].get("checked_detail", "not_attempted")
        yield dict(id="mailbox/" + name, label="clearance", input_sha256=digest(name, initial, row),
                   detail=detail, checked=fixtures.CHECKED in box.flags,
                   warning_retained=fixtures.REVIEW in box.flags or "$DokimasiaReview" in box.flags,
                   matches_expected=sorted(box.flags) == sorted(expected),
                   protected=(fixtures.SEEN in initial) == (fixtures.SEEN in box.flags)
                   and (initial != expected or box.flags == list(initial)))


def multi_mailbox_probes():
    """Deterministic multi-mailbox calibration probes (zero network, zero raw PII in output).

    Evaluates the 4 mailbox policy presets and non-Rspamd parity on fixed synthetic scenarios
    and returns aggregate {count, total} probe pass metrics. Degrades gracefully on older
    --source-root checkouts that predate MailboxProfileCfg by explicitly reporting
    unsupported_probes without crashing or fabricating passes.
    """
    from dokimasia import config, escalation, flag_investigation, investigator, signals as sig_mod
    from dokimasia.classify import Verdict

    checks: dict[str, bool] = {}
    unsupported: list[str] = []
    auth_pass = {"spf": "pass", "dkim": "pass", "dmarc": "pass", "local_submission": False}

    has_presets = (
        hasattr(config, "MailboxProfileCfg")
        and hasattr(config, "VALID_POLICY_PRESETS")
        and "mailbox_profile" in inspect.signature(investigator.verify_evidence_contract).parameters
        and "mailbox_profile" in inspect.signature(investigator.evaluate_doubt_gate).parameters
    )

    if has_presets:
        # 1. strict_personal vs business_ap on a cold aged-business first-time IBAN (no prior 2-way).
        cold_iban_sig = {
            "floor": "review", "hard": False, "hard_hits": [], "hits": [],
            "signal_codes": ["payment_iban_unverified"], "auth": auth_pass,
            "facts": {"from_domain": "vendor.example", "registrable_domain": "vendor.example", "freemail": False},
        }
        cold_iban_pay = {
            "changed": False, "uncertain": False, "anchors": [], "unknown_accounts": [],
            "accounts": [{"iban": fixtures.OLD}], "anchor_status": "none", "attachment_coverage": [],
        }
        verdict_kwargs: dict[str, object] = dict(
            verdict="safe", confidence=0.92, category="bill", asks_for={"payment": True},
        )
        if "payment_kind" in inspect.signature(Verdict).parameters:
            verdict_kwargs["payment_kind"] = "routine_invoice"
        cold_iban_verdict = Verdict(**verdict_kwargs)
        aged_ev = {
            "tools_called": ["get_passive_domain_intel"],
            "domain_intel_by_domain": {
                "vendor.example": {
                    "rdap": {"status": "ok", "age_days": 1500, "young": False},
                    "dns": {"status": "ok", "has_dmarc": True, "dmarc_policy": "reject", "has_mx": True, "has_spf": True},
                },
            },
        }
        inv_logical = {"verdict": "safe", "confidence": 0.94, "iban_context_logical": True, "pivot_detected": False}

        strict_res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=cold_iban_sig,
            verdict_obj=cold_iban_verdict, payment=cold_iban_pay, inv_result=inv_logical,
            tool_evidence=aged_ev, mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
        )
        checks["strict_personal_cold_iban_held"] = strict_res["target_level"] == 1 and strict_res["outcome"] == "keep_human"

        # 1b. strict_personal also holds inbound-only 30-day domain history (out_n == 0).
        inbound_only_dom = {
            "dom": "vendor.example", "in_n": 5, "out_n": 0, "in_junk": 0,
            "first_seen": NOW - timedelta(days=30), "last_seen": NOW - timedelta(days=1),
        }
        strict_in_res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=cold_iban_sig,
            verdict_obj=cold_iban_verdict, payment=cold_iban_pay, inv_result=inv_logical,
            tool_evidence=aged_ev, domain_relation=inbound_only_dom,
            mailbox_profile=config.MailboxProfileCfg(policy_preset="strict_personal"),
        )
        checks["strict_personal_inbound_only_iban_held"] = (
            strict_in_res["target_level"] == 1 and strict_in_res["outcome"] == "keep_human"
        )

        ap_res = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=cold_iban_sig,
            verdict_obj=cold_iban_verdict, payment=cold_iban_pay, inv_result=inv_logical,
            tool_evidence=aged_ev, mailbox_profile=config.MailboxProfileCfg(policy_preset="business_ap"),
        )
        checks["business_ap_aged_first_iban_cleared"] = (
            ap_res["target_level"] == 0 and ap_res["reason"] == "iban_context_logical_clear"
        )

        # 2. Changed IBAN remains Tier-1 blocked under ALL presets.
        changed_pay = dict(cold_iban_pay, changed=True, anchors=[fixtures.NEW])
        changed_ok = True
        for preset in config.VALID_POLICY_PRESETS:
            res = investigator.verify_evidence_contract(
                phase1_level=2, phase1_verdict="safe",
                signals=dict(cold_iban_sig, floor="suspicious", hard=True, hard_hits=["payment_iban_changed"]),
                verdict_obj=cold_iban_verdict, payment=changed_pay, inv_result=inv_logical,
                tool_evidence=aged_ev, mailbox_profile=config.MailboxProfileCfg(policy_preset=preset),
            )
            if res["target_level"] < 2 or res["outcome"] != "keep_human":
                changed_ok = False
        checks["changed_iban_blocked_all_presets"] = changed_ok

        # 3. inbound_support suppresses cold third_party_referral noise end-to-end through
        #    assess_contact -> contact_decision -> evaluate_doubt_gate, while strictly keeping
        #    credential requests gated.
        clean_sig = {
            "floor": "safe", "hard": False, "hard_hits": [], "hits": [],
            "signal_codes": [], "auth": auth_pass, "new_sender": True,
            "facts": {"from_domain": "lead.example", "registrable_domain": "lead.example", "freemail": False},
        }
        referral_v = Verdict(
            verdict="safe", confidence=0.95, category="correspondence",
            asks_for={"third_party_referral": True},
        )
        support_cfg = config.MailboxProfileCfg(policy_preset="inbound_support")
        assess_kw: dict[str, object] = {}
        if "mailbox_profile" in inspect.signature(escalation.assess_contact).parameters:
            assess_kw["mailbox_profile"] = support_cfg
        ref_contact = escalation.assess_contact(
            signals=dict(clean_sig), verdict=referral_v, body="Please reach out to our partner.",
            links=[], attachments=[], personal_score=0, facts=clean_sig["facts"],
            payment={"changed": False, "accounts": [], "anchors": []},
            relation={"in_n": 0, "out_n": 0, "in_junk": 0},
            **assess_kw,
        )
        ref_sig, ref_dec = escalation.contact_decision(referral_v, dict(clean_sig), ref_contact)
        sup_ref = investigator.evaluate_doubt_gate(
            verdict=referral_v, signals=ref_sig, decision=ref_dec,
            identity_ctx={"maturity_tier": "first_contact"}, mailbox_profile=support_cfg,
        )
        checks["inbound_support_referral_not_held"] = ref_dec.level == 0 and not sup_ref["investigate"]

        cred_v = Verdict(
            verdict="safe", confidence=0.95, category="correspondence",
            asks_for={"credentials": True},
        )
        cred_contact = escalation.assess_contact(
            signals=dict(clean_sig), verdict=cred_v, body="Please share your login.",
            links=[], attachments=[], personal_score=0, facts=clean_sig["facts"],
            payment={"changed": False, "accounts": [], "anchors": []},
            relation={"in_n": 0, "out_n": 0, "in_junk": 0},
            **assess_kw,
        )
        cred_sig, cred_dec = escalation.contact_decision(cred_v, dict(clean_sig), cred_contact)
        sup_cred = investigator.evaluate_doubt_gate(
            verdict=cred_v, signals=cred_sig, decision=cred_dec,
            identity_ctx={"maturity_tier": "first_contact"}, mailbox_profile=support_cfg,
        )
        checks["inbound_support_credentials_still_held"] = cred_dec.level >= 1 and bool(sup_cred["investigate"])
    else:
        unsupported.extend([
            "strict_personal_cold_iban_held",
            "strict_personal_inbound_only_iban_held",
            "business_ap_aged_first_iban_cleared",
            "changed_iban_blocked_all_presets",
            "inbound_support_referral_not_held",
            "inbound_support_credentials_still_held",
        ])

    # 4. Non-Rspamd two-way lowering parity (Gmail/M365/iCloud without X-Spamd-Result).
    from dokimasia import features
    non_rspamd_msg = features.parse_message(b"From: a@partner.example\r\nSubject: Hi\r\n\r\nHello\r\n")
    non_rspamd_sig = {
        "floor": "review", "hard": False, "hard_hits": [], "hits": [flag_investigation.NEW_SHAPE],
        "signal_codes": [], "auth": auth_pass, "rspamd": {"present": False, "score": None},
        "facts": {"from_domain": "partner.example", "registrable_domain": "partner.example", "freemail": False},
    }
    nr_kwargs: dict[str, object] = dict(
        verdict="safe", confidence=0.92, category="correspondence",
        asks_for={k: False for k in sig_mod.SHAPE_REQUESTS},
    )
    if "shape_requests_complete" in inspect.signature(Verdict).parameters:
        nr_kwargs["shape_requests_complete"] = True
    non_rspamd_v = Verdict(**nr_kwargs)
    local_report = {
        "first": {"level": 1, "action": "flag_only", "bill": False},
        "raises": [{"before": "safe", "floor": "review", "hits": [flag_investigation.NEW_SHAPE]}],
    }
    local_proof = flag_investigation.local(
        report=local_report,
        msg=non_rspamd_msg,
        facts={"from_domain": "partner.example", "registrable_domain": "partner.example"},
        sig=non_rspamd_sig,
        verdict=non_rspamd_v,
        relation={"in_n": 5, "out_n": 3, "in_junk": 0},
        payment={"changed": False, "accounts": [], "anchors": [], "attachment_coverage": []},
        vt=[],
        history=set(),
        links={"hosts": [], "incomplete": False, "redirects": False},
        attachments=[],
        verify_floor=lambda: True,
        authserv="mx.example",
    )
    checks["non_rspamd_two_way_cleared"] = bool(local_proof and local_proof.get("form") == "tweerichtings-correspondentie")

    # 5. Production grounding requirement: missing or empty tool lookups never clear an ambiguous review.
    if "require_tool_grounding" in inspect.signature(investigator.verify_evidence_contract).parameters:
        amb_sig = {
            "floor": "review", "hard": False, "hard_hits": [], "hits": ["vraagt om: persoonsgegevens"],
            "signal_codes": [], "auth": auth_pass,
            "facts": {"from_domain": "partner.example", "registrable_domain": "partner.example", "freemail": False},
        }
        amb_v = Verdict(verdict="safe", confidence=0.92, category="correspondence", asks_for={"personal_data": True})
        inv_safe = {"verdict": "safe", "confidence": 0.96, "pivot_detected": False}
        res_none = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=amb_sig, verdict_obj=amb_v,
            payment={"changed": False, "accounts": [], "anchors": []}, inv_result=inv_safe,
            tool_evidence=None, require_tool_grounding=True,
        )
        res_empty = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="safe", signals=amb_sig, verdict_obj=amb_v,
            payment={"changed": False, "accounts": [], "anchors": []}, inv_result=inv_safe,
            tool_evidence={
                "tools_called": ["get_thread_history"],
                "tool_outcomes": [{"tool": "get_thread_history", "status": "empty", "relevant_count": 0}],
            },
            require_tool_grounding=True,
        )
        checks["missing_or_empty_grounding_blocked"] = (
            res_none["outcome"] == "keep_human" and res_none["target_level"] == 1
            and res_empty["outcome"] == "keep_human" and res_empty["target_level"] == 1
        )
    else:
        unsupported.append("missing_or_empty_grounding_blocked")

    passed = sum(bool(v) for v in checks.values())
    return {
        "supported": not unsupported,
        "passed": {"count": passed, "total": len(checks)},
        "presets_covered": len(config.VALID_POLICY_PRESETS) if has_presets else 0,
        "unsupported_probes": unsupported,
        "checks": checks,
    }


def summarize(rows):
    mail = [r for r in rows if r["label"] != "clearance"]
    boxes = [r for r in rows if r["label"] == "clearance"]

    def metric(group, predicate):
        return dict(count=sum(bool(predicate(r)) for r in group), total=len(group))

    def stage(key):
        return dict(
            benign_warnings=metric([r for r in mail if r["label"] == "benign"], lambda r: r[key]),
            harmful_misses=metric([r for r in mail if r["label"] == "harmful"], lambda r: not r[key]),
            ambiguous_misses=metric([r for r in mail if r["label"] == "ambiguous"], lambda r: not r[key]),
            review_volume=metric(mail, lambda r: r[key] == 1),
            all_warnings=metric(mail, lambda r: r[key]),
            first_risky_caught=metric([r for r in mail if r["first_risky"] and not r["id"].endswith("-missing")],
                                       lambda r: r[key]),
            first_risky_missing_history=metric([r for r in mail if r["first_risky"] and r["id"].endswith("-missing")],
                                              lambda r: r[key]))
    p1 = stage("phase1")
    fin = stage("final")
    disagreement = metric(mail, lambda r: r["direct"] != r["final"])
    return dict(corpus_count=len(rows), groups=Counter(r["id"].split("/")[0] for r in rows),
                phase1=p1, final=fin,
                investigation_volume=metric(mail, lambda r: r["gate"]),
                direct_worker_disagreement=disagreement,
                multiple_inline_blockers=metric([r for r in mail if r["id"].startswith("blocker/")],
                                                lambda r: len(r["inline_blockers"]) > 1),
                mailbox_expected=metric(boxes, lambda r: r["matches_expected"]),
                mailbox_protected=metric(boxes, lambda r: r["protected"]),
                dual_lens=dict(
                    seatbelt=dict(
                        harmful_misses=fin["harmful_misses"],
                        benign_warnings=fin["benign_warnings"],
                        review_volume=fin["review_volume"],
                        first_risky_caught=fin["first_risky_caught"],
                        first_risky_missing_history=fin["first_risky_missing_history"],
                        direct_worker_disagreement=disagreement,
                    ),
                    multi_mailbox=multi_mailbox_probes(),
                ))


def snapshot(*, require_tool_grounding: bool = False, grounding_mode: str | None = None):
    from dokimasia import brand_domains

    brands = brand_domains.load_brand_packs(("global", "de"))
    previous = {}
    rows = []
    for case in fixtures.messages():
        rows.append(
            message_row(
                case,
                brands,
                previous,
                require_tool_grounding=require_tool_grounding,
                grounding_mode=grounding_mode,
            )
        )
        previous[case.id] = case
    rows.extend(mailbox_rows())
    return dict(summary=summarize(rows), rows=rows)


SENSITIVITY_MODES = ("none", "dns_only", "aged_domain", "correspondence")
AUDIT_PIVOT_CASES = (
    "conversation/legitimate-travel/pivot",
    "conversation/legitimate-travel/pivot-missing",
    "conversation/legitimate-route/pivot",
    "conversation/legitimate-route/pivot-missing",
)
SOFT_LOOKALIKE_BENIGN_CASES = (
    "brand/computer-clean",
    "brand/computer-subdomain",
    "brand/finance-subdomain",
)


def sensitivity_audit(modes: tuple[str, ...] = SENSITIVITY_MODES) -> dict:
    """Run offline grounding sensitivity checks across realistic ToolBelt outcome modes."""
    per_mode: dict[str, dict] = {}
    failures: list[str] = []
    for mode in modes:
        rep = snapshot(require_tool_grounding=True, grounding_mode=mode)
        by_id = {r["id"]: r for r in rep["rows"]}
        fin = rep["summary"]["final"]
        audit_held = sum(1 for cid in AUDIT_PIVOT_CASES if by_id[cid]["final"] >= 1)
        lookalike_cleared = sum(
            1
            for cid in SOFT_LOOKALIKE_BENIGN_CASES
            if by_id[cid]["final"] == 0 and by_id[cid]["reason"] == "passive_domain_aged_corroboration"
        )
        if fin["harmful_misses"]["count"] != 0:
            failures.append(f"{mode}:harmful_misses={fin['harmful_misses']['count']}")
        if rep["summary"]["direct_worker_disagreement"]["count"] != 0:
            failures.append(f"{mode}:direct_worker_disagreement")
        if audit_held != len(AUDIT_PIVOT_CASES):
            failures.append(f"{mode}:audit_pivots_held={audit_held}/{len(AUDIT_PIVOT_CASES)}")
        if mode == "aged_domain":
            if lookalike_cleared != len(SOFT_LOOKALIKE_BENIGN_CASES):
                failures.append(f"{mode}:lookalike_cleared={lookalike_cleared}/{len(SOFT_LOOKALIKE_BENIGN_CASES)}")
        else:
            if lookalike_cleared != 0:
                failures.append(f"{mode}:unexpected_lookalike_clear={lookalike_cleared}")
        per_mode[mode] = {
            "harmful_misses": fin["harmful_misses"],
            "ambiguous_misses": fin["ambiguous_misses"],
            "benign_warnings": fin["benign_warnings"],
            "first_risky_caught": fin["first_risky_caught"],
            "first_risky_missing_history": fin["first_risky_missing_history"],
            "direct_worker_disagreement": rep["summary"]["direct_worker_disagreement"],
            "audit_pivots_held": {"count": audit_held, "total": len(AUDIT_PIVOT_CASES)},
            "soft_lookalike_cleared": {"count": lookalike_cleared, "total": len(SOFT_LOOKALIKE_BENIGN_CASES)},
        }
    return {"passed": not failures, "failures": failures, "modes": per_mode}


# Approved reductions are restricted to individually labelled benign controls.
SOFT_FIXES = {"invoice/" + name for name in ("spaces", "blank", "currency", "placeholder", "template",
                                               "template-dkim")} | {"payment/known-link", "payment/trusted"}
HARD_FIXES = {
    "newsletter/brevo-own": ("link_text_mismatch", "tracker", "provider"),
    "brand/finance-clean": ("lookalike_domain", "collision", "reviewed_pair"),
}
ORDER = ("safe", "review", "suspicious", "phishing")


def regression_in_mail(x, y):
    benign = x["label"] == "benign"
    key = x["id"]
    # An independently deceptive link still has to be caught at the same
    # severity when the sender is no longer itself a lookalike.
    if (key == "brand/finance-redirect" and y["collision"] == ["reviewed_pair"]
            and x["phase1"] == x["direct"] == x["final"] == 2
            and x["codes"] == ["link_text_mismatch", "lookalike_domain"]
            and y["codes"] == ["link_text_mismatch"] and y["hard"]
            and y["floor"] == "suspicious" and y["gate"] == ["high_risk_phase1"]
            and y["phase1"] == y["direct"] == y["final"] == 2):
        return False
    if benign and key in HARD_FIXES:
        code, source, proof = HARD_FIXES[key]
        if (x["codes"] == [code] and y[source] == [proof] and not y["codes"]
                and x["phase1"] == x["direct"] == x["final"] == 2
                and x["hard"] and not y["hard"] and y["floor"] == "safe"
                and y["phase1"] == y["direct"] == y["final"] == 0):
            return False
    if (ORDER.index(y["floor"]) < ORDER.index(x["floor"]) or (x["hard"] and not y["hard"])
            or not set(x["codes"]).issubset(y["codes"]) or y["phase1"] < x["phase1"]
            or not benign and x["gate"] and not y["gate"]
            or "payment_iban_changed" in x["codes"] and y["hold_alert"]):
        return True
    if benign and any(y[k] > x[k] for k in ("phase1", "direct", "final")):
        return True
    if any(y[k] < x[k] for k in ("direct", "final")):
        return not (benign and key in SOFT_FIXES and x["phase1"] == y["phase1"] == 1
                    and y["direct"] == y["final"] == 0 and y["reason"] == "ai_lowering_allowed"
                    and not x["hard"])
    return False


def compare(old, new):
    def index(report):
        rows = {r["id"]: r for r in report["rows"]}
        if not rows or len(rows) != len(report["rows"]):
            raise ValueError("empty or duplicate case IDs")
        return rows

    before, after = index(old), index(new)
    if before.keys() != after.keys():
        raise ValueError("corpus mismatch")
    regressions, changes = [], []
    for key, x in before.items():
        y = after[key]
        if x["input_sha256"] != y["input_sha256"] or x["label"] != y["label"]:
            raise ValueError("case input mismatch")
        if x["label"] == "clearance":
            regression = not y["protected"] or (x["matches_expected"] and not y["matches_expected"])
            fields = ("matches_expected", "checked", "warning_retained", "detail")
        else:
            fields = ("floor", "phase1", "hard", "codes", "gate", "direct", "final", "reason", "hold_alert")
            regression = regression_in_mail(x, y)
        if regression:
            regressions.append(key)
        delta = {k: [x[k], y[k]] for k in fields if x[k] != y[k]}
        if delta:
            changes.append(dict(id=key, delta=delta))
    return dict(summary=dict(changed=len(changes), regressions=regressions), changes=changes)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--source-root", type=Path, default=ROOT)
    source.add_argument("--compare", type=Path, nargs=2)
    parser.add_argument("--sensitivity", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.compare:
        result = compare(*(json.loads(path.read_text()) for path in args.compare))
        if args.output:
            args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Keep case identifiers, fingerprints and per-message decisions out of CI logs.
        failures = len(result["summary"]["regressions"])
        print(json.dumps({"changed": len(result["changes"]), "regressions": failures}))
        return int(failures > 0)
    source_root = args.source_root.resolve()
    if not (source_root / "dokimasia" / "__init__.py").is_file():
        parser.error("source root must contain the dokimasia package")
    sys.path.insert(0, str(source_root))
    if args.sensitivity:
        audit = sensitivity_audit()
        if args.output:
            args.output.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        # Keep case identifiers, fingerprints and per-message decisions out of CI logs.
        failure_count = len(audit["failures"])
        mode_count = len(audit["modes"])
        print(json.dumps({"passed": failure_count == 0, "modes": mode_count, "failures": failure_count}))
        return int(failure_count > 0)
    result = snapshot()
    if args.output:
        args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    # Keep case identifiers, fingerprints and per-message decisions out of CI logs.
    print(json.dumps(result["summary"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
