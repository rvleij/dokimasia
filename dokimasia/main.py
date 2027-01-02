"""Daemon entrypoint. `--once` processes what is new and exits; `--dry-run` touches nothing."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from hashlib import sha256
import inspect
import json
import logging
import math
import os
import pathlib
import re
import signal
import sys
import time

from . import actions, attachment_channel, bills, card_intents, catchup, classify, clawback, escalation, features, policy, public_intel
from . import baseline as baseline_mod
from . import decision_trace as trace, intake_trace
from . import fp_domains
from . import instance as _instance
from . import investigator as investigator_mod
from . import investigation_evidence, investigator_worker, round_handoff
from . import signals as sigmod
from .config import (
    Config, KNOWN_QUARANTINE_FOLDERS, effective_investigator_llm, load_config, share_pdf_text_enabled,
)
from .imap_client import Mailbox
from .store import Store
from .profile_observation import Collector as ProfileCollector, PILOT as PROFILE_PILOT, mid_digest
from . import profile_actions, profile_behavior, profile_learning
from . import pipeline_metrics, relation_live, telemetry, virustotal

log = logging.getLogger("dokimasia")


def _provider_collision_allowed(*, facts, verdict, payment, inspection, body_info,
                                body_limit, links_truncated=False) -> bool:
    """Permit a second comparison only. The rule still checks identity and content."""
    return (
        any(facts.get("from_domain") == provider for provider, _ in fp_domains.PROVIDER_COLLISIONS)
        and not inspection and not links_truncated
        and all(len(body_info[key]) < body_limit for key in ("plain", "html", "text"))
        and verdict.verdict == "safe" and .85 <= verdict.confidence <= 1
        and verdict.category in {"personal", "correspondence", "work", "other"}
        and not verdict.claimed_org and verdict.sender_brand_fit in {"unknown", "matches"}
        and verdict.provider_fields_complete and not any(verdict.asks_for.values())
        and not bills.is_payment_context(verdict, payment) and not (payment or {}).get("uncertain")
    )


def _message_arrival_epoch(msg) -> float:
    """Return message RFC 5322 Date epoch clamped to now, falling back to wall time."""
    now_ts = time.time()
    raw_date = msg.get("Date") if msg is not None else None
    if raw_date:
        try:
            dt = parsedate_to_datetime(str(raw_date))
            if dt is not None:
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                ts = dt.timestamp()
                if math.isfinite(ts):
                    return min(ts, now_ts)
        except (TypeError, ValueError, OverflowError):
            pass
    return now_ts


def _second_opinion_ai_enabled() -> bool:
    """Deprecated legacy inline second-opinion LLM call; superseded by the unified Stage-2 Investigator."""
    return False


def _conversation_profiles_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.conversation_profiles)
    return True


def _imap_context_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.imap_context_enrichment)
    return True


def _imap_full_body_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.imap_full_body_search)
    return True


def _investigator_harness_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.investigator_harness)
    return True


def _sent_watch_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.sent_watch)
    return True


def _deep_attachment_sandbox_enabled() -> bool:
    if _instance.has_explicit_instance():
        return bool(_instance.current_instance().features.deep_attachment_sandbox)
    return True


def _load_runtime_detection_packs(cfg) -> tuple[frozenset[str], tuple[dict, ...]]:
    """Load configured SaaS domains and community tactic rules fail-open."""
    try:
        from . import config as _config, detection_packs
        dp_cfg = _config.effective_detection_packs(cfg)
        extra_saas = detection_packs.load_saas_domains(
            dp_cfg.saas_packs, custom_file=dp_cfg.custom_saas_file,
        )
        tactic_rules = detection_packs.load_tactic_packs(
            dp_cfg.tactic_packs, custom_file=dp_cfg.custom_tactic_file,
        )
    except Exception as exc:
        trace.packs_failed()
        log.warning("detection_packs load skipped (%s)", type(exc).__name__)
        return frozenset(), ()
    trace.packs(dp_cfg, extra_saas, tactic_rules)
    return extra_saas, tactic_rules


def own_domain(cfg: Config) -> str:
    """The domain of the mailbox itself: the only one whose authenticated submission is trusted.

    Dokimasia reviews one mailbox, so its own domain follows from `[imap].mailbox`
    (user@example.com -> example.com); a second mailbox gets its own TOML and therefore its own
    domain, with no shared allowlist to drift out of sync. Shared/freemail/multi-tenant
    consumer domains (e.g. gmail.com, fastmail.com) never qualify as a private own_domain.
    """
    raw = (cfg.imap.mailbox or "").strip()
    if "@" not in raw:
        return ""
    dom = raw.rsplit("@", 1)[-1].strip().lower()
    if not dom or baseline_mod.is_shared_mailbox_domain(dom):
        return ""
    return dom


def build_baseline(cfg: Config):
    """The relation-baseline reader, or None when the config does not name one.

    `[db].dsn_env` is the switch, exactly as for the ledger: empty (the live config has
    no `[db]` block at all) means no baseline is even constructed — every code path then
    behaves byte-identically to today. When the switch is on but the env var is unset,
    the Baseline exists and every lookup returns None, so a missing variable degrades to
    the old behaviour mid-run instead of failing the cycle.
    """
    env = (cfg.db.dsn_env or "").strip()
    if not env:
        return None
    return baseline_mod.Baseline.from_env(env)


def _delivery_digest(raw: bytes, msg) -> str | None:
    """Proof of byte-identical MIME, never a guess based on parsed/truncated text."""
    boundary = re.search(rb'\r\n\r\n|\n\n|\r\r', raw)
    if not boundary or boundary.end() == len(raw) or any(part.defects for part in msg.walk()):
        return None
    return sha256(raw).hexdigest()


def _profile_collector(cfg, store, dry_run):
    if dry_run or not _profile_guard_live(cfg, store) or not isinstance(store, Store) or not getattr(store, 'dsn', None):
        return None
    collector = getattr(store, '_profile_collector', None)
    if collector is None:
        collector = ProfileCollector(store.dsn, cfg.imap.mailbox)
        setattr(store, '_profile_collector', collector)
    return collector


def _profile_alias(store, collector, uid, *, reason='intake_pending'):
    if collector is None:
        return None
    try:
        return collector.alias('INBOX', store.uidvalidity(collector.mailbox), uid, reason=reason)
    except Exception as exc:
        log.warning('profile identity unavailable (%s); observation window incomplete', type(exc).__name__)
        return None


def enrich_link_host_context(
    sig: dict,
    *,
    facts: dict,
    vt=(),
    known: dict | None = None,
    store=None,
    cname_lookup=None,
    max_hosts: int = 2,
) -> list[dict]:
    """Bounded passive DNS CNAME + corroborating host info for link_text_mismatch.

    Strictly informational context for human reviewers and the investigator.
    NEVER mutates rule_floor, hard, hard_hits, or signal_codes.
    """
    codes = set(sig.get("signal_codes") or ())
    if not (codes & {"link_text_mismatch", "opaque_click_wrapper"}):
        return []
    hosts = [str(h).strip().lower().rstrip(".") for h in (sig.get("link_mismatch_hosts") or ()) if h]
    if not hosts:
        return []
    from . import passive_intel as _pi
    reply_dom = features.registrable_domain(facts.get("reply_domain") or "") if facts.get("reply_domain") else ""
    vt_by_host: dict[str, dict] = {}
    for item in vt or ():
        if isinstance(item, dict) and item.get("status") == "ok" and item.get("host"):
            vt_by_host[str(item["host"]).strip().lower().rstrip(".")] = item
    prior_in = int((known or {}).get("heard_from") or 0)
    out: list[dict] = []
    for h in hosts[:max(1, int(max_hosts))]:
        try:
            with telemetry.span("cname") as step:
                metrics = {}
                info = dict((cname_lookup(h) if cname_lookup is not None else
                             _pi.lookup_cname_chain(h, store=store, metrics=metrics)) or {})
                step.finish("ok" if info.get("status") in ("ok", "none") else "unavailable",
                            cached=bool(metrics.get("cached") or info.get("cached")), matched=bool(info.get("chain")))
        except Exception as exc:
            log.warning("passive CNAME enrichment skipped for %s (%s)", h, type(exc).__name__)
            info = {
                "host": h, "status": "unavailable", "chain": [],
                "terminal_host": "", "terminal_domain": "",
                "esp_tracker": False, "esp_name": "",
            }
        href_dom = features.registrable_domain(h)
        matches_reply = bool(reply_dom and href_dom and href_dom == reply_dom)
        vt_item = vt_by_host.get(h)
        vt_summary = ""
        if vt_item and int(vt_item.get("total") or 0) > 0:
            vt_summary = f"{int(vt_item.get('malicious') or 0)}/{int(vt_item.get('total') or 0)}"
        out.append({
            "host": h,
            "status": str(info.get("status") or "unavailable"),
            "chain": list(info.get("chain") or ())[:3],
            "terminal_host": str(info.get("terminal_host") or ""),
            "terminal_domain": str(info.get("terminal_domain") or ""),
            "esp_tracker": bool(info.get("esp_tracker")),
            "esp_name": str(info.get("esp_name") or ""),
            "matches_reply_to": matches_reply,
            "reply_to_domain": reply_dom if matches_reply else "",
            "vt_summary": vt_summary,
            "prior_inbound": prior_in,
        })
    return out


@features.message_decoding()
def process_uid(cfg: Config, store: Store, box: Mailbox, uid: int,
                *, dry_run: bool, baseline=None, card_guard=None,
                investigator_wake=None, catchup: bool = False,
                catchup_apply_actions: bool = True,
                suppress_push: bool = False, uidvalidity: int | None = None,
                attempt: int = 1) -> str:
    trigger = "catchup" if catchup else "retry" if attempt > 1 else "live"
    with telemetry.run(store, cfg.imap.mailbox, uidvalidity, uid, kind="initial",
                       trigger=trigger, attempt=attempt, enabled=not dry_run) as run:
        return _process_uid(cfg, store, box, uid, run=run, attempt=attempt, dry_run=dry_run,
                            baseline=baseline, card_guard=card_guard, investigator_wake=investigator_wake,
                            catchup=catchup, catchup_apply_actions=catchup_apply_actions,
                            suppress_push=suppress_push)


@contextmanager
def _decision_transaction(store, payment, body):
    """Time the original ledger write boundary, including failed starts and rollbacks."""
    with telemetry.span("db"):
        store.observe_payment(payment, body)
        store._write('BEGIN' if hasattr(store, 'dsn') else 'BEGIN IMMEDIATE')
        try:
            yield
            store._write('COMMIT')
        except BaseException:
            store._write('ROLLBACK')
            raise


def _process_uid(cfg, store, box, uid, *, run, attempt, dry_run, baseline, card_guard,
                 investigator_wake, catchup, catchup_apply_actions, suppress_push):
    effective_apply_imap = (not catchup) or bool(catchup_apply_actions)
    effective_suppress_push = bool(suppress_push or catchup)
    relation_first_seen = datetime.now(timezone.utc)
    store.mailbox = cfg.imap.mailbox
    if card_guard is None and not dry_run and isinstance(store, Store):
        card_guard = _profile_guard_live(cfg, store)
    unified_outbox = bool(card_guard) and not dry_run and isinstance(store, Store)
    pilot = unified_outbox
    try:
        with telemetry.span("fetch", attempt=attempt, retry=attempt > 1) as step:
            raw = box.fetch_raw(uid)
            step.finish("ok", size_bytes=len(raw))
    except Exception:
        raise
    try:
        with telemetry.span("parse"):
            msg = features.parse_message(raw)
            _brand_reg_cfg = getattr(cfg.brands, "registry", None)
            if _brand_reg_cfg is not None:
                facts = features.sender_facts(
                    msg,
                    _brand_reg_cfg.all_match_names,
                    exact_case_acronyms=_brand_reg_cfg.exact_case_acronyms,
                )
            else:
                facts = features.sender_facts(msg, cfg.brands.names)
            message_id = (msg.get("Message-ID") or "").strip()
            if unified_outbox and (len(msg.get_all('Message-ID', [])) != 1 or not mid_digest(message_id)):
                message_id = ''  # ambiguous or missing identities cannot get an IMAP write
            auth = features.auth_summary(msg, cfg.imap.authserv_id, own_domain(cfg))
    except Exception:
        raise

    # A returned copy gets a new UID. Do not alert or move it again (CBR, 2026-11-05),
    # but Message-ID alone is not proof: a resend may contain a new payment account.
    with telemetry.span("duplicate_check") as step:
        raw_sha256 = sha256(raw).hexdigest()
        delivery_digest = _delivery_digest(raw, msg) if message_id and not dry_run else None
        return_status = (store.manual_return_status(store.uidvalidity(cfg.imap.mailbox), uid,
                                                  raw_sha256, message_id)
                         if unified_outbox and message_id else None)
        duplicate = return_status == 'verified' or (not return_status and delivery_digest
                                                  and store.judged_delivery(message_id, delivery_digest))
        step.finish("duplicate" if duplicate else "ok")
    if trace.enabled():
        settings = getattr(cfg, "actions", None)
        trace.context(mode=getattr(settings, "mode", None), apply_imap=effective_apply_imap, profile_guard=unified_outbox,
                      flag_review=getattr(settings, "flag_review", None),
                      escalation=getattr(getattr(cfg, "escalation", None), "enabled", None))
    if duplicate:
        intake_trace.bypass("duplicate_delivery")
        print(f"{uid:>6}  {facts['from_addr'][:40]:<40} {'duplicate':<10} {'-':<12} "
              f"none  (blijft in INBOX)")
        print("        · identieke inhoud al beoordeeld onder een eerdere UID")
        with telemetry.span("db"):
            store.mark_seen(cfg.imap.mailbox, uid, message_id, status="duplicate",
                            from_addr=facts["from_addr"],
                            from_domain=facts["registrable_domain"],
                            subject=str(msg.get("Subject", ""))[:200],
                            verdict="duplicate", category="duplicate",
                            reasons="identieke inhoud eerder beoordeeld; blijft staan")
        run.finish("duplicate")
        return "none"

    # Own infrastructure alerts (e.g. Uptime Kuma -> ops@example.com): mail addressed to a human, not mail to
    # be judged. It never reaches the model, so it can never be flagged or moved out of the INBOX.
    bypass = policy.bypass_reason(cfg.skip_review, facts["from_addr"], auth)
    if bypass:
        intake_trace.bypass("authenticated_bypass")
        print(f"{uid:>6}  {facts['from_addr'][:40]:<40} {'skipped':<10} {'monitoring':<12} "
              f"none  (blijft in INBOX)")
        print(f"        · {bypass}")
        if not dry_run:
            with telemetry.span("db"):
                store.mark_seen(cfg.imap.mailbox, uid, message_id, status="skipped",
                                from_addr=facts["from_addr"],
                                from_domain=facts["registrable_domain"],
                                subject=str(msg.get("Subject", ""))[:200],
                                verdict="skipped", category="monitoring", reasons=bypass)
        run.finish("bypass")
        return "none"

    with telemetry.span("correspondent") as step:
        known = store.correspondent(facts["from_addr"]) if facts["from_addr"] else None
        cached = known is not None
        if known is None and facts["from_addr"]:
            resolve_sent = getattr(box, "resolve_sent_folder", None)
            sent_ovr = getattr(getattr(cfg, "folders", None), "sent", "")
            sent_res = resolve_sent(sent_ovr) if callable(resolve_sent) else None
            sent_folder = sent_res if isinstance(sent_res, str) and sent_res else "Sent"

            resolve_arch = getattr(box, "resolve_archive_folder", None)
            arch_ovr = getattr(getattr(cfg, "folders", None), "archive", "")
            arch_res = resolve_arch(arch_ovr) if callable(resolve_arch) else None
            if (
                isinstance(arch_res, tuple)
                and len(arch_res) == 2
                and isinstance(arch_res[0], str)
                and isinstance(arch_res[1], bool)
            ):
                arch_folder, is_all = arch_res
            else:
                arch_folder, is_all = "Archive", False

            if is_all and arch_folder:
                if facts["from_addr"].strip().lower() == (cfg.imap.mailbox or "").strip().lower():
                    count_folders = ("INBOX",)
                else:
                    count_folders = (arch_folder,)
            else:
                count_folders = ("INBOX", arch_folder) if arch_folder else ("INBOX", "Archive")

            sent_to_cnt = (
                box.count_sent_to(facts["from_addr"], folder=sent_folder)
                if sent_folder != "Sent"
                else box.count_sent_to(facts["from_addr"])
            )
            heard_from_cnt = (
                box.count_from(
                    facts["from_addr"],
                    count_folders,
                    exclude_uid=uid,
                    exclude_message_id=message_id,
                    own_mailbox=cfg.imap.mailbox,
                )
                if is_all
                else box.count_from(facts["from_addr"], count_folders, exclude_uid=uid)
            )
            known = {"sent_to": sent_to_cnt, "heard_from": heard_from_cnt}
            if not dry_run:
                store.set_correspondent(facts["from_addr"], known["sent_to"], known["heard_from"])
        step.finish("ok" if facts["from_addr"] else "skipped", cached=cached)
    known = known or {"sent_to": 0, "heard_from": 0}
    if not facts["from_addr"]:
        trace.check("sender_history", "skipped", "sender_missing")
    elif known["sent_to"] or known["heard_from"]:
        trace.check("sender_history", "triggered", "history_present")
    else:
        trace.check("sender_history", "no_match", "baseline_missing", baseline="absent")
    refs = features.thread_refs(msg)
    subj_key = features.subject_key(msg.get("Subject", ""))
    is_reply = features.is_reply_message(msg)
    with telemetry.span("thread_lookup"):
        thread_level = store.thread_level(refs, subj_key, facts["from_addr"],
                                          exclude_message_id=message_id, is_reply=is_reply)
        if hasattr(store, 'thread_history'):
            thread_hist = store.thread_history(refs, subj_key, facts["from_addr"], exclude_message_id=message_id)
            trace.check("thread_history", "triggered" if thread_hist else "no_match",
                        "history_present" if thread_hist else "baseline_missing", level=thread_level)
        else:
            thread_hist = []
            trace.check("thread_history", "skipped", "history_unavailable", level=thread_level)
    with telemetry.span("body"):
        body_info = features.body_analysis(
            msg,
            cfg.llm.max_body_chars,
            scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS,
        )
    body = body_info["text"]
    from . import attachment_text
    empty_att_findings = {
        'link_hosts': [], 'pdf_uri_hosts': [], 'svg_link_hosts': [],
        'ics_link_hosts': [], 'office_link_hosts': [], 'active_content': [],
    }
    with telemetry.span("attach") as step:
        if attachment_text.payment_and_qr is not attachment_text._ORIG_PAYMENT_AND_QR:
            attachment_accounts, attachment_coverage, qr_hosts = attachment_text.payment_and_qr(msg)
            attachment_findings = empty_att_findings
        else:
            attachment_accounts, attachment_coverage, qr_hosts, attachment_findings = (
                attachment_text.inspect_attachments(msg, include_pdf_text=share_pdf_text_enabled(cfg))
            )
        att_count = len(attachment_coverage)
        att_ok = sum(item.get("status") == "ok" for item in attachment_coverage)
        step.finish("ok" if att_count or attachment_findings.get("ocr_used") else "skipped",
                    att_statuses=[item.get("status") for item in attachment_coverage],
                    att_count=att_count, att_ok=att_ok, att_gaps=att_count - att_ok,
                    ocr_used=bool(attachment_findings.get("ocr_used")),
                    ocr_timed_out=bool(attachment_findings.get("ocr_timed_out")),
                    budget_exceeded=bool(attachment_findings.get("budget_exceeded")))
    intake_trace.attachment_coverage(attachment_coverage, attachment_findings)
    deep_attachments = _deep_attachment_sandbox_enabled()
    trace.context(deep_attachments=deep_attachments)
    if not deep_attachments:
        attachment_findings = empty_att_findings
    ocr_excerpt = str(attachment_findings.get('ocr_text_excerpt') or '')
    pdf_text_excerpt = (
        str(attachment_findings.get('pdf_text_excerpt') or '')
        if share_pdf_text_enabled(cfg) else ''
    )
    ocr_link_hosts = list(attachment_findings.get('ocr_link_hosts') or ())
    enrich_start = time.monotonic_ns()
    body_accounts: dict[str, dict] = {}
    payment_body = features.payment_body_parts(msg)
    for part_text in (payment_body["plain"], payment_body["html"]):
        for item in bills.extract_body_ibans(part_text):
            prev = body_accounts.get(item["iban"])
            if prev is None:
                body_accounts[item["iban"]] = dict(item)
            else:
                if prev["quoted"] != item["quoted"] or item.get("quote_conflict"):
                    prev["quote_conflict"] = True
                prev["quoted"] = bool(prev["quoted"] or item["quoted"])
    raw_from_dom = str(facts.get('from_domain') or facts.get('registrable_domain') or '').strip().lower().rstrip('.')
    from_tenant_reg = features.tenant_registrable_domain(raw_from_dom) if raw_from_dom else ''
    icann_from_reg = str(facts.get('registrable_domain') or '').strip().lower().rstrip('.')
    is_shared_pay_dom = bool(facts.get('freemail')) or any(
        bool(d) and (baseline_mod.is_shared_sender_domain(d) or features.is_shared_mailbox_domain(d))
        for d in (raw_from_dom, from_tenant_reg, icann_from_reg)
    )
    sibling_anchors = (
        store.domain_payment_anchors(facts['from_addr'], from_tenant_reg)
        if (
            facts.get('from_addr')
            and from_tenant_reg
            and not is_shared_pay_dom
            and hasattr(store, 'domain_payment_anchors')
        )
        else []
    )
    sibling_auth_ok = bool(not is_shared_pay_dom and bills.sibling_anchor_auth_satisfied(auth))
    payment = bills.payment_deviation(
        list(body_accounts.values()) + attachment_accounts,
        store.payment_anchors(facts['from_addr']),
        mailbox=cfg.imap.mailbox,
        from_addr=facts['from_addr'],
        message_id=message_id,
        sibling_anchors=sibling_anchors,
        sibling_auth_ok=sibling_auth_ok,
    )
    payment['attachment_coverage'] = attachment_coverage
    if payment_body["truncated"]:
        payment['body_truncated'] = True
    intake_trace.payment_anchor(payment)
    gaps = [r for r in attachment_coverage if r.get('status') != 'ok']
    if attachment_channel.has_blocking_coverage_gap(attachment_coverage):
        blocking_gaps = [r for r in gaps if attachment_channel.is_blocking_coverage_entry(r)]
        log.warning('attachment payment coverage incomplete: %s',
                    ','.join(str(r.get('status') or '') for r in blocking_gaps))
    elif gaps:
        log.debug('attachment payment coverage non-blocking entries: %s',
                  ','.join(f"{r.get('status')}:{r.get('mime_bucket', '')}" for r in gaps))
    # Decouple deterministic sensor scanning (LINK_SCAN_LIMIT) from prompt display (cfg.limits.max_links)
    # while keeping a look-ahead item so truncation past the deterministic scan ceiling stays fail-closed.
    scan_limit = max(cfg.limits.max_links, features.LINK_SCAN_LIMIT)
    all_links = features.extract_links(msg, scan_limit + 1, include_plain=True)
    links_truncated = len(all_links) > scan_limit
    all_links = all_links[:scan_limit]
    links = all_links[:cfg.limits.max_links]
    ordered_summary_links = features.extract_ordered_content_links(msg, max(scan_limit, 100))
    # Evidence for the model: EVERY attachment. `risky_attachments` is a signal (it feeds
    # `Regel-hits`), and using it as the attachment list made a mail with a PDF read as
    # "Bijlagen: geen" next to a text saying "Bijgaand het uitslagformulier".
    attachments = features.attachments_summary(msg)
    # One definition of "this mail was written to him", shared by the first-contact context and by
    # the tier-3 trigger. Computing it twice would let the two drift into disagreeing about what
    # a stranger's approach is.
    personal_score, _personal_reasons = escalation.personal_signals(
        facts=facts, body=body, employers=cfg.escalation.employers,
        first_name=cfg.escalation.first_name)
    # --- the relation baseline (Fase D1) --------------------------------------------
    # One read-only lookup per mail. `baseline is None` (no [db].dsn_env in the config)
    # keeps relation and dev at None, and everything below runs exactly as it does today.
    # The live shape only exists when a rule decides the intent: the baseline's shape
    # memory was labelled rules-first, and a '-'-shaped live mail must never be compared
    # against it (that would fire nieuwe_vorm on every mail the rules cannot name).
    relation = None
    dev = None
    with telemetry.span("baseline") as step:
        relation_pilot = baseline_mod.relation_pilot(cfg.imap.mailbox) or bool(
            baseline is not None and hasattr(baseline, 'has_relation_scope')
            and baseline.has_relation_scope(cfg.imap.mailbox))
        if relation_pilot:
            relation = (baseline.lookup_current(cfg.imap.mailbox, facts['from_addr']) if baseline is not None
                        else {'counts': baseline_mod.counting_context()})
        elif baseline is not None:
            shape = intent = None
            if facts["from_addr"]:
                shape, intent = baseline_mod.live_shape(msg, facts["from_addr"],
                                                        facts["registrable_domain"])
            relation = baseline.lookup(cfg.imap.mailbox, facts["from_addr"],
                                      facts["registrable_domain"], shape=shape, intent=intent,
                                      mid=baseline_mod.mid_hash(message_id) if message_id else None)
            if relation is not None:
                dev = relation.get("dev_kinds") or None
        step.finish("ok" if baseline is not None else "skipped", matched=relation is not None)
    intake_trace.relation_baseline(baseline is not None, relation)
    # Own-domain deviation floor: at most one per thread per 24h. The check is a
    # read; the write happens only after a real classification, so a dry-run
    # neither consumes the slot nor invents one. The replay does not pass this
    # flag — the measured cost must stay visible.
    od_status = baseline_mod.own_domain_status(facts["from_addr"], own_domain(cfg), auth)
    thread_keys = (baseline_mod.own_domain_thread_keys(msg, facts["from_addr"])
                   if od_status else ())
    recent = store.own_domain_floor_recent(thread_keys) if thread_keys else False
    from . import brand_candidates
    brand_base = getattr(cfg.brands, 'registry', None) or cfg.brands.domains
    brand_sets = brand_candidates.approved_registry(store, brand_base)
    gate_args = dict(sets=brand_sets, authserv=cfg.imap.authserv_id,
                     history_hits=known['heard_from'], relation=relation, mailbox=cfg.imap.mailbox)
    domain = facts['registrable_domain']
    trusted_link_hosts = store.trusted_link_hosts() if hasattr(store, 'trusted_link_hosts') else frozenset()
    trusted_sister_domains = store.trusted_sister_domains() if hasattr(store, 'trusted_sister_domains') else frozenset()
    att_link_hosts_all = list(attachment_findings.get('link_hosts') or ())
    approved_trackers_for_sender = tuple(
        h for s, h in trusted_link_hosts if str(s).strip().lower() == domain and h
    )
    familiar_hosts_for_sender = tuple(dict.fromkeys(
        [*(b for a, b in trusted_sister_domains if str(a).strip().lower() == domain and b),
         *(a for a, b in trusted_sister_domains if str(b).strip().lower() == domain and a)]
    ))
    qr_ocr_att_hosts = tuple(dict.fromkeys([*qr_hosts, *ocr_link_hosts, *att_link_hosts_all]))
    # Run four cheap gates before spending one shared VT host slot.
    possible = brand_candidates.eligible(msg, vt=[], require_vt=False, **gate_args)
    extra = {'extra_hosts': (domain,)} if possible else {}
    vt_api_key_set = bool(os.environ.get("VIRUSTOTAL_API_KEY", "").strip())
    vt_uv = 0
    if hasattr(store, "uidvalidity"):
        try:
            vt_uv = int(store.uidvalidity(cfg.imap.mailbox) or 0)
        except Exception:
            vt_uv = 0
    vt_follow_up_enabled = bool(
        not dry_run
        and cfg.actions.mode != 'dark'
        and vt_api_key_set
        and isinstance(store, Store)
        and vt_uv > 0
        and virustotal.deferred_queue_installed(store)
    )
    vt_delivery_key = (cfg.imap.mailbox, vt_uv, uid) if (vt_uv > 0 and uid > 0) else None
    with telemetry.span("virustotal") as step:
        vt = (
            virustotal.lookup(
                msg,
                store,
                own_domain=own_domain(cfg),
                links=all_links,
                qr_ocr_att_hosts=qr_ocr_att_hosts,
                sender_domain=domain,
                familiar_hosts=familiar_hosts_for_sender,
                approved_tracker_hosts=approved_trackers_for_sender,
                follow_up_enabled=vt_follow_up_enabled,
                delivery_key=vt_delivery_key,
                **extra,
            )
            if not dry_run
            else []
        )
        failures = sum(item.get("status") not in {"ok", "unknown"} for item in vt)
        step.finish("partial" if failures else "ok" if vt else "skipped",
                    lookup_count=len(vt), cache_hits=sum(bool(item.get("cached")) for item in vt),
                    failures=failures)
    vt_deferred_candidates = (
        virustotal.deferred_candidates_from_lookup(vt) if vt_follow_up_enabled else []
    )
    vt_mode = "dry_run" if dry_run else ("enabled" if (vt_api_key_set or vt) else "disabled")
    candidates = brand_candidates.eligible(msg, vt=vt, **gate_args)
    link_hosts_local = list(dict.fromkeys(h for h in (features.safe_url_hostname(l["href"]) for l in all_links) if h))
    # HTML and plain-text `all_links` supply both exact URL-hash matching (`public_intel_url_exact`)
    # and host-level matching; QR, OCR, and attachment links supply host-level evidence.
    link_urls_local = [str(l["href"]) for l in all_links if isinstance(l, dict) and l.get("href")]
    public_intel_enabled = True
    try:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            public_intel_enabled = bool(_instance.current_instance().features.public_intel_feeds)
    except Exception:
        public_intel_enabled = True
    with telemetry.span("public_intel") as step:
        if not public_intel_enabled:
            pub_intel = {
                "disposable_sender": False,
                "disposable_domain": "",
                "exact_url_matches": [],
                "openphish_hosts": [],
                "stale_feeds": [],
                "url_hash_coverage": "disabled",
                "unavailable": False,
                "disabled": True,
            }
            step.finish("skipped", matched=False)
        else:
            pub_intel = public_intel.check_local(
                store,
                domain,
                link_hosts_local + list(qr_hosts) + att_link_hosts_all + ocr_link_hosts,
                link_urls=link_urls_local,
            )
            step.finish(
                "ok",
                matched=bool(
                    pub_intel.get("disposable_sender")
                    or pub_intel.get("exact_url_matches")
                    or pub_intel.get("openphish_hosts")
                ),
            )
    from . import tone as tone_mod
    from . import conversation as conv_mod
    from . import campaign_metadata as campaign_mod
    established_contact = bool(known["heard_from"] >= 3 or known["sent_to"] >= 1)
    # P0 anti-poisoning: always read-only pre-verdict; record_sender_infra runs post-verdict on safe+auth mail.
    infra_drift = tone_mod.check_and_record(
        store, cfg.imap.mailbox, facts["from_addr"], msg, body,
        facts=facts, established=established_contact, dry_run=True)
    domain_peer = tone_mod.domain_peer_line(
        store, cfg.imap.mailbox, facts["from_addr"], domain,
        is_new_sender=not (known["heard_from"] or known["sent_to"]))
    mb_prof = tone_mod.load_mailbox_profile(store, cfg.imap.mailbox)
    mb_profile = tone_mod.mailbox_profile_line(store, cfg.imap.mailbox)
    cc_list = features.cc_addrs(msg)
    hidden_content = features.detect_hidden_content(msg)
    has_ext_links_pre = bool(
        att_link_hosts_all
        or ocr_link_hosts
        or qr_hosts
        or any(h and features.registrable_domain(h) != domain for h in link_hosts_local)
    )
    has_attachments_pre = bool(features.has_any_attachment(msg))
    identity_ctx = None
    style_drift = None
    domain_style = None
    thread_pivot = None
    composite_drift = None
    style_feats: dict = {}
    profiles = _conversation_profiles_enabled()
    trace.context(profiles=profiles)
    if profiles:
        identity_ctx = conv_mod.lookup_identity_context(
            store, cfg.imap.mailbox,
            from_addr=facts["from_addr"],
            display_name=facts["display_name"],
            registrable_domain=domain,
        )
        style_drift = conv_mod.check_and_update_sender_style(
            store, cfg.imap.mailbox, facts["from_addr"], msg, body,
            facts=facts, links=all_links, attachments=attachments,
            established=established_contact, dry_run=True,
        )
        style_feats = (style_drift or {}).get("features") or conv_mod.extract_style_features(
            msg, body, all_links, attachments, facts=facts, mailbox=cfg.imap.mailbox,
        )
        domain_style = conv_mod.check_and_update_domain_style(
            store, cfg.imap.mailbox, domain, style_feats,
            dmarc_pass=bool(auth.get("dmarc") == "pass"), dry_run=True,
        )
        thread_pivot = conv_mod.evaluate_thread_pivot(
            store, cfg.imap.mailbox,
            refs=refs, subject_key_text=subj_key,
            from_addr=facts["from_addr"], from_domain=domain,
            reply_to_domain=facts["reply_domain"], cc_addrs=cc_list,
            is_reply=is_reply,
            has_external_links=has_ext_links_pre,
            has_attachments=has_attachments_pre,
        )
        composite_drift = conv_mod.evaluate_composite_drift(
            (style_drift or {}).get("prior_profile"),
            (domain_style or {}).get("prior_profile"),
            style_feats,
            established=established_contact,
            thread_pivot=thread_pivot,
            trusted_link_hosts=[h for s, h in trusted_link_hosts if s == domain],
            sender_domain=domain,
            is_bulk=bool(features.bulk_reason(msg) and features.bulk_suppression_authenticated(auth)),
        )
    sender_known_links = (style_drift or {}).get("known_link_domains")
    domain_known_links = (domain_style or {}).get("known_link_domains")
    extra_saas_domains, runtime_tactic_rules = _load_runtime_detection_packs(cfg)
    arrival_time = _message_arrival_epoch(msg) if catchup else time.time()
    if catchup:
        flood = {"flood_active": False, "should_alert": False, "alert_text": ""}
    else:
        flood = campaign_mod.evaluate_mailbox_flood(
            store, cfg.imap.mailbox,
            now=arrival_time,
            baseline_p95=(mb_prof or {}).get("distinct_senders_15m_p95"),
            archetype=(mb_prof or {}).get("derived_archetype") or "",
            current_msg={
                "from_addr": facts["from_addr"],
                "from_domain": domain,
                "subject": str(msg.get("Subject", ""))[:200],
                "is_reply": is_reply,
                "is_list": bool(msg.get("List-Id")),
                "is_mature": bool((identity_ctx or {}).get("maturity_tier") == "mature_two_way"),
            },
            write=not dry_run,
        )
    flood_buried_alert = bool(
        flood.get("flood_active")
        and features.is_security_or_financial_alert(
            str(msg.get("Subject", "")), body, from_domain=domain, brand_domains=brand_sets,
        )
    )
    _cb_pdf_local = str(attachment_findings.get("pdf_text_excerpt") or "")
    _cb_extra = "\n".join(p for p in (ocr_excerpt, _cb_pdf_local) if p)
    callback_signals = features.extract_callback_signals(
        body, all_links, sender_domain=domain, extra_text=_cb_extra,
    )
    is_cold_pre = not (known["heard_from"] or known["sent_to"])
    pre_mb_surprise = tone_mod.evaluate_mailbox_surprise(
        mb_prof, asks_for={},
        attach_types=style_feats.get("attach_types") or (),
        is_cold=is_cold_pre,
        has_external_links=has_ext_links_pre,
    )
    mb_surprise_line = ""
    if pre_mb_surprise.get("low_surprise_support"):
        from . import i18n as _i18n_pre
        mb_surprise_line = _i18n_pre.t("tone.mailbox_low_surprise")
    telemetry.event("enrich", "ok", (time.monotonic_ns() - enrich_start) // 1_000_000)
    sender_ask_novel = False
    provider_collision_allowed = False
    provider_collision_soft_allowed = False
    def rule_signals(*, benign_shape=False, drop_review_shape=False, ask_novel=None):
        with telemetry.span("rules") as step:
            result = sigmod.rule_signals(msg, brands=cfg.brands.names, brand_domains=brand_sets,
                                  authserv=cfg.imap.authserv_id, history_hits=known["heard_from"],
                                  sent_to=known["sent_to"], thread_level=thread_level,
                                  trusted=cfg.trusted_senders, max_links=scan_limit,
                                  own_senders=cfg.skip_review, own_domain=own_domain(cfg),
                                  rspamd_threshold=cfg.rspamd.review_score,
                                  personal_contact=personal_score > 0,
                                  novelty_ok=store.novelty_ok(facts["from_addr"]),
                                  relation=relation, dev=([k for k in (dev or ()) if k != 'nieuwe_vorm']
                                                          if drop_review_shape else dev),
                                  own_domain_floor_recent=recent, payment=payment, virustotal=vt,
                                  benign_shape=benign_shape, public_intel=pub_intel,
                                  infra_drift=infra_drift, qr_hosts=qr_hosts,
                                  identity_ctx=identity_ctx, thread_pivot=thread_pivot,
                                  style_drift=style_drift, hidden_content=hidden_content,
                                  sender_known_link_domains=sender_known_links,
                                  domain_known_link_domains=domain_known_links,
                                  attachment_findings=None if attachment_findings is empty_att_findings else attachment_findings,
                                  extra_saas_domains=extra_saas_domains,
                                  tactic_rules=runtime_tactic_rules,
                                  trusted_link_hosts=trusted_link_hosts,
                                  trusted_sister_domains=trusted_sister_domains,
                                  callback_signals=callback_signals,
                                  flood_buried_alert=flood_buried_alert,
                                  sender_ask_novel=sender_ask_novel if ask_novel is None else bool(ask_novel),
                                  composite_drift=composite_drift,
                                  provider_collision_allowed=provider_collision_allowed,
                                  provider_collision_soft_allowed=provider_collision_soft_allowed,
                                  vt_mode=vt_mode)
            step.finish("ok", floor=result["floor"], hard=bool(result.get("hard")),
                        hits=len(result["hits"]), signals=result.get("signal_codes") or [],
                        tracker_decisions=result.get("tracker_decisions"),
                        collision_decisions=result.get("collision_decisions"),
                        link_mismatch_reasons=result.get("link_mismatch_reasons"))
            return result

    with trace.evaluation("initial"):
        sig = rule_signals()
    from .campaign_metadata import coarse_shape
    anomaly = store.correspondent_anomalies(facts['from_addr'], message_id, now=arrival_time)
    shared = store.campaign_metadata(facts['from_domain'], coarse_shape(msg),
                                     message_id, now=arrival_time)
    from .decision_explanation import add_raise, risk_snapshot
    r1_sender_posture = None

    def add_context(sig):
        sig["trusted_bill"] = investigation_evidence.configured_bill_sender(cfg, facts["from_addr"])
        if isinstance(r1_sender_posture, dict) and r1_sender_posture.get("eligible"):
            sig["sender_domain_posture"] = r1_sender_posture
        sig['hits'].extend(anomaly['hits'])
        prior_floor = sig['floor']
        if anomaly['floor'] == 'review' and sig['floor'] == 'safe':
            windows = dict(zip(('hour', 'day', 'week'), ('uur', 'dag', 'week')))
            reasons = [f'Ongebruikelijk veel berichten van deze afzender in één {label} '
                       f'({anomaly["counts"][window]})' for window, label in windows.items()
                       if any(window in hit for hit in anomaly['hits'])]
            add_raise(sig, 'safe', 'review', reasons or anomaly['hits'], hits=anomaly['hits'])
            sig['floor'] = 'review'
        if anomaly['floor'] == 'review':
            trace.check("sender_volume", "triggered", "volume_anomaly")
            trace.transition("volume_floor", "volume_anomaly", before=policy.ORDER.get(prior_floor),
                             after=policy.ORDER.get(sig["floor"]), floor=sig["floor"])
        elif not anomaly.get("eligible"):
            trace.check("sender_volume", "insufficient_evidence", "baseline_insufficient")
        else:
            trace.check("sender_volume", "no_match", "no_anomaly")
        if anomaly.get('unusual_utc_hour'):
            sig['hits'].append('correspondent time: unusual UTC hour (observation only)')
        if shared.get('cross_mailbox'):
            sig['hits'].append('metadata campaign also observed in another mailbox (not a trust verdict)')
        if int(shared.get('prior') or 0) >= 1:
            # An observation for the prompt and the reasons; whether it may raise a floor is
            # decided per mail in escalation.assess_contact, never by this counter alone.
            sig['campaign_prior'] = int(shared['prior'])
            sig['campaign_fingerprint'] = escalation.address_class(facts['from_addr'])
            sig['hits'].append(f"zelfde campagnereferentie al {int(shared['prior'])}x eerder gezien "
                               f"(zelfde afzenderdomein en vorm)")

    with trace.evaluation("initial"):
        add_context(sig)

    def recheck(purpose, reason, **options):
        with trace.evaluation(purpose):
            candidate = rule_signals(**options)
            add_context(candidate)
            trace.transition("rule_recheck", reason, before=policy.ORDER.get(sig["floor"]),
                             after=policy.ORDER.get(candidate["floor"]), floor=candidate["floor"],
                             hard=bool(candidate["hard"]))
            return candidate

    tactic_enabled = True
    try:
        from . import instance as _instance
        if _instance.has_explicit_instance():
            tactic_enabled = bool(_instance.current_instance().features.tactic_memory)
    except Exception:
        tactic_enabled = True
    tactic_matches: list[dict] = []
    if tactic_enabled and isinstance(store, Store):
        from . import tactic_memory
        if tactic_memory.should_lookup(facts=facts, signals=sig, personal_score=personal_score,
                                       own_domain=own_domain(cfg), thread_pivot=thread_pivot,
                                       composite_drift=composite_drift):
            q_text = tactic_memory.build_query_text(
                facts=facts, subject=str(msg.get("Subject", "")), body=body,
                signals=sig, personal_score=personal_score)
            with telemetry.span("embedding_lookup") as step:
                tactic_matches = tactic_memory.lookup_tactics(
                    getattr(store, 'dsn', None), cfg.imap.mailbox, q_text,
                    dedupe_key=f"live:{cfg.imap.mailbox}:{message_id}" if message_id else None)
                step.finish("ok", hits=len(tactic_matches or ()))
    domain_relation = None
    if (baseline is not None and hasattr(baseline, 'lookup_domain_relation')
            and auth.get('dmarc') == 'pass' and domain):
        try:
            raw_dom_rel = baseline.lookup_domain_relation(
                cfg.imap.mailbox, domain, brand_registry=brand_sets,
            )
        except TypeError:
            raw_dom_rel = baseline.lookup_domain_relation(cfg.imap.mailbox, domain)
        domain_relation = baseline_mod.eligible_domain_relation(
            raw_dom_rel, auth=auth, from_dom=domain, brand_registry=brand_sets,
        )
    link_summary = features.summarize_link_roles(
        ordered_summary_links or all_links,
        from_domain=facts.get("from_domain") or "",
        ownership_sets=brand_sets,
    )
    with telemetry.span("prompt"):
        prompt = classify.build_prompt(facts, sig["auth"], sig, body, links, attachments,
                                       cfg.llm.max_body_chars, cfg.rspamd.review_score,
                                       relation=relation, brand_domains=brand_sets,
                                       tactics=tactic_matches, thread_history=thread_hist,
                                       domain_peer=domain_peer, mailbox_profile=mb_profile,
                                       mailbox_role_profile=getattr(cfg, "mailbox_profile", None),
                                       domain_relation=domain_relation,
                                       mailbox_surprise_line=mb_surprise_line,
                                       composite_drift=composite_drift,
                                       ocr_excerpt=ocr_excerpt,
                                       pdf_text_excerpt=pdf_text_excerpt,
                                       attachment_coverage_status=sig.get("attachment_coverage_status") or "",
                                       summary_links=ordered_summary_links or all_links,
                                       link_summary=link_summary)
        api_key = classify.api_key_from_env(cfg.llm.key_env)
    # Coverage metadata is separate from all detection and policy inputs.
    # Only real failures/truncations mark inspection incomplete; benign or expected
    # states (unsupported types like .p7s/.csv/.gif, text-free SVGs/PDFs, external
    # Office links, encrypted PDFs, active_content already escalated, and >8 inline
    # images) remain in attachment_coverage without blocking learning or auto-clearing.
    inspection = set()
    body_truncated_p1 = bool(body_info.get("body_truncated"))
    body_det_truncated = bool(body_info.get("deterministic_truncated"))
    body_chars_total = body_info.get("body_chars_total")
    body_omitted_parts = list(body_info.get("omitted_parts") or ())
    if features.message_soft_limits() or body_det_truncated:
        inspection.add('inspection_limit')
        trace.check("body_coverage", "insufficient_evidence", "inspection_incomplete")
    elif trace.enabled():
        trace.check("body_coverage", "insufficient_evidence" if body_truncated_p1 else "no_match",
                    "body_limit_reached" if body_truncated_p1 else "no_limit_reported")
    for gap in gaps:
        st = gap.get('status')
        if st == 'disabled':
            inspection.add('inspection_disabled')
        elif st in {'limit', 'timeout', 'ocr_timeout', 'budget_exceeded', 'attachment_count_limit'}:
            inspection.add('inspection_limit')
        elif st in {'invalid', 'invalid_output', 'sandbox_failed', 'sandbox_unavailable',
                    'extractor_unavailable', 'invalid_request'}:
            inspection.add('inspection_attachment')
    telemetry.checkpoint()
    if (
        is_cold_pre
        and domain
        and not facts.get("freemail")
        and not baseline_mod.is_shared_mailbox_domain(domain)
        and not sig.get("own_auth")
        and not auth.get("local_submission")
        and not auth.get("local_mta_injected")
        and not catchup
        and isinstance(store, Store)
        and getattr(store, "dsn", None)
    ):
        try:
            from . import passive_intel as _pi_r1
            r1_sender_posture = _pi_r1.lookup_sender_age_posture_r1(
                store,
                domain,
                live_budget_s=2.0,
                allow_live=not dry_run,
            )
            if isinstance(r1_sender_posture, dict) and r1_sender_posture.get("eligible"):
                sig["sender_domain_posture"] = r1_sender_posture
        except Exception as exc:
            log.debug("round1 sender_domain_posture lookup skipped: %s", type(exc).__name__)
    pre_model = round_handoff.capture_pre_model_snapshot(
        facts=facts,
        signals=sig,
        thread_pivot=thread_pivot,
        msg=msg,
        sender_domain_posture=r1_sender_posture,
    )
    with telemetry.span("llm") as step:
        try:
            verdict = classify.call(cfg.llm, prompt, api_key)
        except classify.InvalidModelResponse:
            # Keep independent rule and payment evidence. A malformed response is
            # not a reason to block the inbox, repeat inference or silently clear.
            inspection.add('inspection_model')
            trace.check("model_validation", "error", "invalid_model")
            verdict = classify.Verdict(verdict='review', confidence=0.0)
        except Exception:
            trace.check("model_validation", "error", "model_error")
            raise
        else:
            trace.check("model_validation", "no_match", "model_valid", verdict=verdict.verdict,
                        confidence=verdict.confidence)
        local_auth = auth.get("local_submission") or auth.get("local_mta_injected")
        step.finish("invalid" if "inspection_model" in inspection else "ok",
                    verdict=verdict.verdict,
                    invoice_data=("substantive" if bills.has_invoice_data(verdict.bill) else
                                  "placeholder" if verdict.bill else "absent"),
                    auth_requirement=("local" if local_auth else
                                      "both" if bills.is_payment_context(verdict, payment) else "either"),
                    **features.auth_diagnostics(msg, cfg.imap.authserv_id, auth))
    if thread_pivot is not None:
        thread_pivot = conv_mod.apply_ask_escalation(thread_pivot, verdict.asks_for)
    mailbox_surprise = tone_mod.evaluate_mailbox_surprise(
        mb_prof,
        asks_for=verdict.asks_for,
        attach_types=style_feats.get("attach_types") or (),
        is_cold=is_cold_pre,
        has_external_links=has_ext_links_pre,
    )
    _s_prior = (style_drift or {}).get("prior_profile") or {}
    _d_prior = (domain_style or {}).get("prior_profile") or {}
    sender_prior_asks = _s_prior.get("ask_counts") if isinstance(_s_prior, dict) else {}
    domain_prior_asks = _d_prior.get("ask_counts") if isinstance(_d_prior, dict) else {}
    style_sample_n = int((style_drift or {}).get("sample_n") or 0)
    _verdict_sens = [k for k in investigator_mod.SENSITIVE_ASKS if (verdict.asks_for or {}).get(k)]
    sender_ask_novel = bool(
        _verdict_sens
        and style_sample_n >= 5
        and any(
            max(float((sender_prior_asks or {}).get(k) or 0.0), float((domain_prior_asks or {}).get(k) or 0.0)) < 0.5
            for k in _verdict_sens
        )
    )
    _need_post_verdict_sig = bool(
        (thread_pivot and (
            (thread_pivot.get("partial_cc_drop") and "thread_partial_cc_drop" not in (sig.get("signal_codes") or ()))
            or (thread_pivot.get("dormant_revival") and "thread_dormant_revival" not in (sig.get("signal_codes") or ()))
        ))
        or (sender_ask_novel and (identity_ctx or {}).get("maturity_tier") == "mature_two_way")
    )
    if _need_post_verdict_sig:
        trace.check("post_model_rules", "triggered", "post_model_evidence")
        sig = recheck("post_model", "post_model_evidence", ask_novel=sender_ask_novel)
    else:
        trace.check("post_model_rules", "skipped", "inputs_unchanged")
    pg_review = isinstance(store, Store) and not dry_run and cfg.actions.mode != 'dark'
    profile = learning = match = None
    indicators = []
    original_review = None
    feedback_error = False
    if pg_review:
        from psycopg2 import Error as PgError
        from . import review_feedback
        from .decision_explanation import NEW_SHAPE
        has_attachment = bool(attachments or any(
            part.get_content_disposition() == 'attachment' for part in msg.walk()))
        profile = review_feedback.profile_for(msg, facts, sig, verdict, payment,
                                               has_attachment, vt, cfg.imap.authserv_id, cfg.limits.max_links)
        if profile:
            raises = sig.get('raises', [])
            if (profile['shape'] and profile['auth'][2] == 'pass' and not profile['veto']
                    and not profile['payment'] and not profile['attachment'] and not profile['asks']
                    and not profile['codes'] and not payment.get('attachment_coverage')
                    and verdict.verdict == 'safe' and len(raises) == 1
                    and raises[0]['before'] == 'safe' and raises[0]['floor'] == 'review'
                    and raises[0]['hits'] == [NEW_SHAPE]):
                other = recheck("alternative", "alternative_only", drop_review_shape=True)
                profile['isolated'] = other['floor'] == 'safe' and not other['hard']
            try:
                learning = store.review_feedback_get(facts['from_addr'], profile, message_id)
            except (OSError, PgError) as exc:
                feedback_error = True
                log.warning('review feedback unavailable, ordinary decision kept: %s', type(exc).__name__)
            match, indicators = review_feedback.relation_to(learning, profile)
    omit_review_shape = bool(match == 'review_valid_learn' and profile and profile['isolated'])
    if not pg_review:
        dark = getattr(getattr(cfg, "actions", None), "mode", None) == "dark"
        trace.check("feedback_match", "skipped", "dark_mode" if dark else "disabled")
    elif not profile:
        trace.check("feedback_match", "insufficient_evidence", "profile_missing")
    elif feedback_error:
        trace.check("feedback_match", "error", "feedback_unavailable")
    elif not learning:
        trace.check("feedback_match", "insufficient_evidence", "no_feedback")
    elif match == "review_spam" or omit_review_shape or indicators:
        trace.check("feedback_match", "triggered", "learned_spam" if match == "review_spam"
                    else "learned_shape" if omit_review_shape else "new_indicators")
    elif match == "review_valid_learn":
        trace.check("feedback_match", "suppressed", "independent_warning")
    else:
        trace.check("feedback_match", "no_match", "feedback_mismatch")
    if omit_review_shape or match == 'review_spam' or indicators:
        original_review = dict(floor=sig['floor'], raises=sig.get('raises', []),
                               hits=sig.get('hits', []), hard_hits=sig.get('hard_hits', []))
    shape_links = None
    effective_dev = dev
    may_relax_shape = ('nieuwe_vorm' in baseline_mod.raising_devs(dev, relation)
                       and not (od_status and recent) and verdict.verdict == 'safe'
                       and verdict.shape_requests_complete and not sig['hard'])
    if may_relax_shape or (vt and verdict.verdict == 'safe' and sig['floor'] == 'safe'):
        shape_links = sigmod.shape_link_evidence(msg, vt)
    if omit_review_shape:
        trace.check("shape_relaxation", "triggered", "learned_shape")
        sig = recheck("feedback", "learned_shape", drop_review_shape=True)
        effective_dev = [kind for kind in (dev or ()) if kind != 'nieuwe_vorm']
    elif may_relax_shape and not indicators:
        from .public_suffix import registrable_domain
        own = registrable_domain(facts['from_domain'])
        history = set()
        if any(registrable_domain(host) != own for host in shape_links['hosts']):
            history = {registrable_domain(host) for host in
                       store.shape_link_history(facts['from_addr'], message_id)}
        has_attachment = bool(attachments or any(
            part.get_content_disposition() == 'attachment' for part in msg.walk()))
        if sigmod.benign_shape_delta(links=shape_links, sender_host=facts['from_domain'],
                                    history=history, has_attachment=has_attachment,
                                    asks=verdict.asks_for):
            # Reapply independent rules instead of subtracting from the maximum floor:
            # e.g. an IBAN or anomaly raise may have been hidden by an equal shape floor.
            trace.check("shape_relaxation", "triggered", "benign_shape")
            sig = recheck("recheck", "benign_shape", benign_shape=True)
            effective_dev = [kind for kind in dev if kind != 'nieuwe_vorm']
        else:
            trace.check("shape_relaxation", "no_match", "shape_unverified")
    elif may_relax_shape:
        trace.check("shape_relaxation", "suppressed", "new_indicators")
    else:
        trace.check("shape_relaxation", "skipped", "not_applicable")
    from .brand_domains import BrandRegistry as _BrandRegistry, flatten as _flatten_brands
    if isinstance(brand_sets, _BrandRegistry):
        brand_verified = bool(
            brand_sets.owners(facts.get('from_domain') or domain, exclusive=True)
        )
    else:
        brand_verified = bool(
            domain and domain in {d.strip().lower() for d in _flatten_brands(brand_sets) if d}
        )
    has_any_bill_link = bool(all_links) or ('http://' in (body or '').lower() or 'https://' in (body or '').lower())
    bill_link_history = (
        store.shape_link_history(facts['from_addr'], message_id)
        if verdict.category == 'bill' and not payment.get('accounts') and has_any_bill_link and message_id
        else None
    )
    contact = escalation.assess_contact(signals=sig, verdict=verdict, body=body, links=all_links,
                                        attachments=attachments, personal_score=personal_score,
                                        facts=facts, payment=payment, relation=relation,
                                        domain_relation=domain_relation,
                                        brand_verified=brand_verified,
                                        link_history=bill_link_history,
                                        mailbox_profile=getattr(cfg, "mailbox_profile", None))
    independent_signals = sig
    sig, decision = escalation.contact_decision(verdict, sig, contact)
    initial_level = decision.level
    assessment_reason = intake_trace.classification_reason(
        0 if verdict.novelty_only else policy.ORDER.get(verdict.verdict, 1),
        policy.ORDER.get(sig["floor"], 0), initial_level, invalid="inspection_model" in inspection)
    if not initial_level and omit_review_shape:
        assessment_reason = "learned_shape"
    elif not initial_level and verdict.novelty_only and verdict.verdict != "safe":
        assessment_reason = "novelty_only"
    if anomaly['hits']:
        decision.reasons = [*anomaly['hits'], *decision.reasons]

    # --- tier 3 (trigger v2): does this mail deserve an investigation? --------------------
    # Deliberately after the model and independent of it. The case that started this was a
    # model `safe 0.74` whose reasons were all factually correct, so the model's verdict is
    # evidence inside the dossier, never a gate on it.
    subject = str(msg.get("Subject", ""))
    campaign = escalation.campaign_key(facts["from_addr"], subject)
    known_campaign = (store.reputation_get("campaign", campaign)
                      or store.reputation_get("sender", (facts["from_addr"] or "").lower()))
    escalate = False
    esc_reasons: list[str] = []
    fresh_evidence = bool(anomaly['hits'] or payment['changed'] or sig.get('hard')
                          or baseline_mod.raising_devs(effective_dev, relation))
    if known_campaign and not fresh_evidence:
        trace.check("escalation", "suppressed", "known_campaign")
        decision = policy.annotate_known(decision, known_campaign)
    else:
        # Choice 3B single-pipeline architecture: legacy Tier-3 escalation.should_escalate()
        # is retired; Stage-2 Investigator + Doubt Gate handles all relationship/pivot/BEC
        # follow-up. Preserve direct deterministic alerts for fresh hard evidence, volume
        # anomalies, and verified payment-anchor changes.
        if payment['changed']:
            trace.check("escalation", "triggered", "payment_changed")
            escalate = True
            esc_reasons = [payment['explanation'], *esc_reasons]
        if known_campaign and sig.get('hard'):
            trace.check("escalation", "triggered", "fresh_hard_evidence")
            escalate = True
            esc_reasons = ['nieuw hard bewijs ondanks oudere conclusie', *sig.get('hard_hits', []), *esc_reasons]
        if anomaly['hits']:
            trace.check("escalation", "triggered", "volume_anomaly")
            escalate = True
            esc_reasons = [*anomaly['hits'], *esc_reasons]
        if escalate:
            decision = policy.escalate_decision(decision, esc_reasons, suppress_alert=False)
            trace.transition("escalation", "escalation", before=initial_level, after=decision.level,
                             floor=sig["floor"], action=decision.action)
            if decision.level != initial_level:
                assessment_reason = "escalation"
        else:
            trace.check("escalation", "skipped", "disabled")
        if payment['changed']:
            # Immediate payment warning stays visible regardless of downstream investigation.
            decision.alert = True

    weak_shape = bool(sig.get('shape_mark') and decision.level == 0 and decision.action == 'none'
                      and not decision.alert and not escalate)
    if weak_shape and not pilot:
        decision = replace(decision, action='flag_only', colour='blue', reasons=[
            'Vormafwijking zonder nieuwe risicosignalen — alleen kleurmarkering', *decision.reasons])
        assessment_reason = "shape_marker"
        trace.transition("shape_marker", assessment_reason, before=decision.level, after=decision.level,
                         action=decision.action)
    before_review = dict(action=decision.action, level=decision.level, alert=decision.alert)
    learned_spam = match == 'review_spam'
    if learned_spam or indicators:
        decision = policy.apply_review_feedback(decision, match=match, indicators=indicators)
        feedback_reason = "learned_spam" if learned_spam else "new_indicators"
        trace.transition("feedback", feedback_reason, before=before_review["level"], after=decision.level,
                         floor=sig["floor"], action=decision.action)
        if before_review["level"] != decision.level or before_review["action"] != decision.action:
            assessment_reason = feedback_reason
        if indicators:
            sig['hits'].insert(0, decision.reasons[0])
    facts = dict(facts, subject=subject)
    print(f"{uid:>6}  {facts['from_addr'][:40]:<40} {verdict.verdict:<10} "
          f"{verdict.category:<12} {decision.colour:<7} -> {decision.action}"
          f"{'/' + decision.route if decision.route else ''}"
          f"{'  ALERT' if decision.alert else ''}"
          f"{'  ESCALATE' if escalate else ''}")
    for reason in decision.reasons[:3]:
        print(f"        · {reason}")

    if dry_run:
        return decision.action

    for candidate in candidates:
        try:
            brand_candidates.propose(store, candidate)
        except Exception as exc:
            # Proposal failure must not suppress the ordinary mismatch or its alert.
            log.warning('brand candidate unavailable: %s', type(exc).__name__)
    from . import flag_investigation as investigation
    report = proof = None
    pending_result = dict(mode='card_only', flagged=False, copied=False, moved=False, in_place=False, folder='')
    trigger_start = time.monotonic_ns()
    inv_gate = None
    inv_uv = 0
    _inv_human_trusted = False

    def evaluate_gate(signals):
        return investigator_mod.evaluate_doubt_gate(
            verdict=verdict, signals=signals, decision=decision,
            identity_ctx=identity_ctx, thread_pivot=thread_pivot,
            style_drift=style_drift, infra_drift=infra_drift, payment=payment,
            mailbox_surprise=mailbox_surprise,
            composite_drift=composite_drift,
            sender_prior_asks=sender_prior_asks,
            domain_prior_asks=domain_prior_asks,
            style_sample_n=style_sample_n,
            flood_buried_alert=flood_buried_alert,
            human_trusted=_inv_human_trusted,
            mailbox_profile=getattr(cfg, "mailbox_profile", None),
        )

    sig["learned_spam"] = learned_spam
    if body_truncated_p1:
        sig["body_truncated_phase1"] = True
    if body_det_truncated:
        sig["body_deterministic_truncated"] = True
    if body_chars_total is not None:
        sig["body_chars_total"] = body_chars_total
    if body_omitted_parts:
        sig["body_omitted_parts"] = body_omitted_parts
    p1_incomplete_reasons: list[str] = []
    if "inspection_limit" in inspection:
        p1_incomplete_reasons.append("soft_limit")
    if "inspection_attachment" in inspection:
        p1_incomplete_reasons.append("attachment_gap")
    if "inspection_model" in inspection:
        p1_incomplete_reasons.append("model_invalid")
    if links_truncated:
        p1_incomplete_reasons.append("links_truncated")
    if sig.get("link_occurrences_incomplete"):
        p1_incomplete_reasons.append("link_occurrences_truncated")
    if body_det_truncated:
        p1_incomplete_reasons.append("body_truncated_deterministic")
    sig["inspection_incomplete"] = bool(p1_incomplete_reasons)
    if p1_incomplete_reasons:
        sig["inspection_incomplete_reasons"] = p1_incomplete_reasons

    gate_available = isinstance(store, Store)
    gate_enabled = gate_available and _investigator_harness_enabled()
    if gate_available:
        trace.context(investigator=gate_enabled)
    _from_addr_lc = str(facts.get('from_addr') or '').strip().lower()
    _trusted_lc = {str(a).strip().lower() for a in (cfg.trusted_senders or ()) if str(a).strip()}
    _inv_human_trusted = bool(
        baseline_mod.human_trusted(
            (relation or {}).get('kind'),
            (relation or {}).get('kind_source'),
        )
        or (_from_addr_lc and _from_addr_lc in _trusted_lc)
    )
    if gate_enabled:
        inv_gate = evaluate_gate(sig)
        if inv_gate.get('investigate'):
            review_reason = "gate_triggered"
            trace.check("review_gate", "triggered", review_reason, gates=pipeline_metrics.gate_codes(inv_gate))
            inv_uv = investigator_worker.can_enqueue(store, cfg.imap.mailbox)
        else:
            review_reason = "no_gate_matched"
            trace.check("review_gate", "no_match", review_reason)
    else:
        # Evaluate Doubt Gate even when Investigator is disabled so required level-0
        # reviews fail closed to visible human review instead of silently exiting clean.
        inv_gate = evaluate_gate(sig) if gate_available else None
        review_reason = "investigator_disabled" if gate_available else "gate_unavailable"
        trace.check("review_gate", "skipped", review_reason)
    hold_phase1 = bool(
        gate_enabled
        and 'inspection_model' not in inspection
        and investigator_wake is not None
        and inv_uv > 0
        and inv_gate
        and inv_gate.get('investigate')
        and inv_gate.get('hold_alert')
        and not payment.get('changed')
        and not flood_buried_alert
        and not learned_spam
    )
    investigated = ('inspection_model' not in inspection and isinstance(store, Store) and cfg.actions.mode != 'dark'
                    and not hold_phase1
                    and not (pilot and weak_shape) and investigation.required(decision, sig))
    if hold_phase1:
        trace.transition("review_hold", "awaiting_investigator", level=decision.level,
                         action=decision.action, held=True)
    if investigated:
        trace.check("inline_review", "triggered", "warning_present")
    elif "inspection_model" in inspection:
        trace.check("inline_review", "skipped", "invalid_model")
    elif not gate_available:
        trace.check("inline_review", "skipped", "gate_unavailable")
    elif cfg.actions.mode == "dark":
        trace.check("inline_review", "skipped", "dark_mode")
    elif hold_phase1:
        trace.check("inline_review", "skipped", "awaiting_investigator")
    elif pilot and weak_shape:
        trace.check("inline_review", "skipped", "profile_guard")
    else:
        trace.check("inline_review", "no_match", "no_warning")
    telemetry.event("trigger", "ok", (time.monotonic_ns() - trigger_start) // 1_000_000,
                    gates=pipeline_metrics.gate_codes(inv_gate),
                    triggers=len((inv_gate or {}).get("reasons") or ()), held=hold_phase1,
                    escalated=escalate, floor=sig["floor"], level=decision.level, action=decision.action)
    validity = store.uidvalidity(cfg.imap.mailbox) if investigated else None

    action_attempted = False

    def apply_action():
        nonlocal action_attempted
        action_attempted = True
        with telemetry.span("action") as step:
            result = actions.apply_decision(
                cfg=cfg, uid=uid, message_id=message_id, decision=decision, box=box, signals=sig,
            )
            performed = any(result.get(key) for key in ("flagged", "copied", "moved", "gmail_labelled"))
            outcome = "ok" if performed else "skipped"
            if result.get("reason") in {"copy_unverified", "expunge_unverified", "folder_create_failed"}:
                outcome = "error"
            elif result.get("reason") and not result.get("moved"):
                outcome = "blocked"
            step.finish(outcome, action=decision.action, action_reason=result.get("reason") or None,
                        flagged=bool(result.get("flagged")), labelled=bool(result.get("gmail_labelled")),
                        copied=bool(result.get("copied")), moved=bool(result.get("moved")))
            return result

    # Capture history before writing this message. Later manual requests must
    # never use observations made after the original decision.
    history = bill_link_history
    if (history is None and message_id and facts["from_addr"] and all_links
            and (decision.level or investigated or (inv_gate or {}).get("investigate"))
            and hasattr(store, "shape_link_history")):
        history = store.shape_link_history(facts["from_addr"], message_id)
    if not investigated:
        telemetry.event("flag_investigation", "skipped", 0, held=hold_phase1)
    if investigated:
        def no_other_floor():
            other = recheck("alternative", "alternative_only", benign_shape=True)
            clear = (not indicators and not learned_spam and other['floor'] == 'safe' and not other['hard']
                     and not escalate and not recent)
            trace.check("independent_floor", "no_match" if clear else "triggered",
                        "no_other_floor" if clear else "independent_warning", floor=other["floor"])
            return clear

        pre_bill_warning = None
        if decision.bill:
            norm_b = bills.normalise_bill(decision.bill)
            if norm_b.get('payee'):
                if norm_b.get('iban') and store.iban_changed(norm_b['payee'], norm_b['iban'], from_addr=facts['from_addr']):
                    pre_bill_warning = 'iban_changed'
                elif norm_b.get('amount_cents') and store.amount_is_outlier(norm_b['payee'], norm_b['amount_cents'], from_addr=facts['from_addr']):
                    pre_bill_warning = 'amount_outlier'
        try:
            with telemetry.span("flag_investigation") as step:
                # Legacy inline second-opinion LLM is retired (_second_opinion_ai_enabled() == False);
                # deterministic inline DNS/RDAP young-domain escalation, lowering proofs, and fallback
                # evidence remain active when background Stage-2 investigation is unavailable.
                trace.context(second_opinion=False)
                report, proof = investigation.investigate(
                    store, uid=uid, validity=validity, msg=msg, facts=facts, sig=sig,
                    decision=decision, verdict=verdict, relation=relation, payment=payment,
                    vt=vt, message_id=message_id,
                    attachments=attachments or any(p.get_content_disposition() == 'attachment' for p in msg.walk()),
                    verify_floor=no_other_floor, authserv=cfg.imap.authserv_id, own_domain=own_domain(cfg),
                    allow_dns=not (learned_spam or indicators),
                    ai_reviewer=None,
                    pub_intel=pub_intel, learned_spam=learned_spam,
                    domain_relation=domain_relation,
                    brand_verified=brand_verified, bill_warning=pre_bill_warning,
                    imap_context=None, link_history=history, current_links=all_links)
                step.finish("partial" if report.get("ai_review_error") else "ok",
                            escalated=bool(report.get("ai_escalated")))
            report['completed'] = True
        except Exception as exc:
            trace.check("inline_review", "error", "inline_failed")
            log.warning('flag investigation unavailable: %s', type(exc).__name__)
            report = investigation.dossier(decision, sig)
            report['summary'] = 'Onderzoek niet voltooid; jij beslist.'
        if report.get('ai_review_error') or not report.get('completed'):
            inspection.add('inspection_investigation')
        if not validity or links_truncated or inspection - {'inspection_disabled'}:
            if proof:
                trace.check("inline_lowering", "suppressed",
                            "validity_missing" if not validity else "inspection_incomplete",
                            level=decision.level, floor=sig["floor"])
                telemetry.event("lowering", "blocked", 0, blocker="inspection")
            proof = None
        # The existing advice publisher is bound to the same open question;
        # do not enqueue a second standalone escalation card for this mail.
        escalate = False
        keep_quarantine = bool(
            learned_spam
            or decision.action == 'flag_and_move'
            or decision.level >= 3
            or policy.is_high_confidence_hard(sig)
        )
        if decision.action != 'none' and not keep_quarantine:
            decision = replace(decision, action='flag_only', route='')
        if report.get('rdap_young'):
            rdap_hit = f"domein pas geregistreerd (<90 dagen: {report.get('rdap_domain', '?')}, {report.get('rdap_age_days', '?')}d)"
            if rdap_hit not in decision.reasons:
                decision = replace(decision, reasons=[*decision.reasons, rdap_hit])
            if decision.level < 2:
                assessment_reason = "rdap_young"
                trace.transition("inline_result", assessment_reason, before=decision.level, after=2,
                                 action=decision.action, floor=sig["floor"])
                decision = replace(decision, level=2, kind='high', colour='red')
        if report.get('ai_escalated') and decision.level < 2:
            assessment_reason = "ai_escalated"
            trace.transition("inline_result", assessment_reason, before=decision.level, after=2,
                             action=decision.action, floor=sig["floor"])
            esc_hit = f"AI second-opinion verhoogde risico: {report.get('summary') or 'verdacht'}"
            reasons = [*decision.reasons, esc_hit] if esc_hit not in decision.reasons else list(decision.reasons)
            decision = replace(decision, level=2, kind='high', colour='orange', reasons=reasons)
        if report['outcome'] == 'mens':
            trace.transition("inline_result", "human_review", before=decision.level, after=decision.level,
                             action=decision.action, floor=sig["floor"])
            decision = replace(decision, alert=True,
                               kind='high' if decision.level >= 2 or report['verdict'] == 'schadelijk' else 'review')
        if pilot:
            done = pending_result
        elif not effective_apply_imap:
            done = dict(mode='catchup_observe', flagged=False, copied=False,
                        moved=False, in_place=False, folder='')
        elif keep_quarantine:
            # Execute the unified ActionPlan immediately for level-3 phishing,
            # provable high-confidence hard signals, or learned repeat spam.
            done = apply_action()
        else:
            done = dict(mode=cfg.actions.mode, flagged=False, copied=False,
                        moved=False, in_place=decision.action == 'flag_only', folder='')
    elif pilot:
        done = pending_result
    elif not effective_apply_imap:
        done = dict(mode='catchup_observe', flagged=False, copied=False,
                    moved=False, in_place=False, folder='')
    elif hold_phase1:
        done = dict(mode=cfg.actions.mode, flagged=False, copied=False,
                    moved=False, in_place=False, folder='')
    else:
        done = apply_action()
    delta = False
    sig['display_risk'] = risk_snapshot(sig, verdict.asks_for, has_attachments=bool(attachments))
    ev_codes = set(sig.get('signal_codes') or ())
    ev_codes.update(inspection)
    if (verdict.asks_for or {}).get('off_channel'):
        ev_codes.add('off_channel')
    if report and report.get('rdap_young'):
        ev_codes.add('rdap_young')
    if mailbox_surprise and mailbox_surprise.get('high_surprise'):
        ev_codes.add('mailbox_ask_surprise')
    _mat_tier = (identity_ctx or {}).get('maturity_tier')
    if sender_ask_novel and (
        _mat_tier == 'mature_two_way'
        or (_inv_human_trusted and _mat_tier == 'fresh_two_way')
    ):
        ev_codes.add('sender_first_time_sensitive_ask')
    for m in (tactic_matches or ()):
        if isinstance(m, dict):
            ev_codes.add('public_tactic_memory' if m.get('public') else 'tactic_memory')
    link_host_enrichment = (
        enrich_link_host_context(sig, facts=facts, vt=vt, known=known, store=store)
        if not dry_run else []
    )
    if link_host_enrichment:
        sig['link_host_enrichment'] = link_host_enrichment
    evidence = dict(version=1, raises=sig.get('raises', []), display_risk=sig['display_risk'],
                    floor=sig['floor'], effective_level=decision.level,
                    hard=sig.get('hard', False), hard_hits=sig.get('hard_hits', []),
                    high_confidence_hard=policy.is_high_confidence_hard(sig),
                    hits=sig.get('hits', []), covered=sig.get('covered', []),
                    signal_codes=sorted(ev_codes),
                    action=decision.action, route=decision.route, result=done,
                    payment=attachment_text.durable_payment(payment), virustotal=vt)
    snapshot = investigation_evidence.snapshot(
        signals=sig, verdict=verdict, payment=payment, links=all_links, history=history,
        incomplete=bool(inspection - {"inspection_disabled"}), ocr_has_text=bool(ocr_excerpt),
        brand_verified=brand_verified, relation=relation,
        max_links=cfg.limits.max_links, has_attachments=has_attachments_pre,
    )
    evidence["investigation_evidence"] = snapshot
    if catchup:
        evidence['catchup'] = True
        if not effective_apply_imap:
            evidence['catchup_observe_only'] = True
    if sig.get('link_host_candidates'):
        evidence['link_host_candidates'] = sig['link_host_candidates']
    if sig.get('sister_domain_candidates'):
        evidence['sister_domain_candidates'] = sig['sister_domain_candidates']
    if link_host_enrichment:
        evidence['link_host_enrichment'] = link_host_enrichment
    if relation_pilot:
        evidence['profile_relation'] = relation['counts']
    if delivery_digest:
        evidence['delivery_sha256'] = delivery_digest
    if profile:
        evidence['review_profile'] = profile
    if original_review and learning:
        evidence['review_feedback'] = dict(decision_id=learning['decision_id'],
            effect='learned_spam' if learned_spam else 'omit_nieuwe_vorm' if omit_review_shape else 'new_indicators',
            indicators=indicators, original=original_review, before=before_review,
            after=dict(action=decision.action, level=decision.level, alert=decision.alert))
    if shape_links and not shape_links['incomplete']:
        evidence['shape_link_hosts'] = sorted(set(shape_links['checked']) - set(shape_links['redirects']))
    if sig.get('shape_mark'):
        evidence['shape_mark'] = True
    if sig.get('vt_context'):
        evidence['vt_context'] = sig['vt_context']
    if pub_intel.get('disposable_sender') or pub_intel.get('exact_url_matches') or pub_intel.get('openphish_hosts'):
        evidence['public_intel'] = pub_intel
    if infra_drift.get('drifted'):
        evidence['infra_drift'] = {
            'reasons': infra_drift.get('reasons') or [],
            'summary': infra_drift.get('summary') or '',
            'lang': infra_drift.get('lang'),
        }
    if style_drift and style_drift.get('drifted'):
        evidence['style_drift'] = {
            'reasons': style_drift.get('reasons') or [],
            'summary': style_drift.get('summary') or '',
        }
    if composite_drift and composite_drift.get('composite_triggered'):
        _cues = list(composite_drift.get('weak_cues') or ())
        evidence['composite_drift'] = {
            'weak_cues': _cues,
            'cues': _cues,
            'weak_count': int(composite_drift.get('weak_count') or 0),
            'composite_triggered': True,
            'drifted': True,
            'summary': composite_drift.get('summary') or '',
        }
    if mailbox_surprise and (mailbox_surprise.get('high_surprise') or mailbox_surprise.get('low_surprise_support')):
        evidence['mailbox_surprise'] = dict(mailbox_surprise)
    if thread_pivot and (thread_pivot.get('cc_drop') or thread_pivot.get('partial_cc_drop')
                         or thread_pivot.get('dormant_revival') or thread_pivot.get('thread_channel_shift')
                         or thread_pivot.get('participant_shift')
                         or thread_pivot.get('ask_escalation')):
        evidence['thread_pivot'] = {
            'cc_drop': bool(thread_pivot.get('cc_drop')),
            'partial_cc_drop': bool(thread_pivot.get('partial_cc_drop')),
            'dormant_revival': bool(thread_pivot.get('dormant_revival')),
            'dormant_days': float(thread_pivot.get('dormant_days') or 0.0),
            'channel_shift': bool(thread_pivot.get('thread_channel_shift')),
            'participant_shift': bool(thread_pivot.get('participant_shift')),
            'ask_escalation': bool(thread_pivot.get('ask_escalation')),
            'reasons': list(thread_pivot.get('reasons') or ()),
        }
    if hidden_content and (hidden_content.get('prompt_injection')
                           or hidden_content.get('hidden_text')
                           or hidden_content.get('zero_width')):
        evidence['hidden_content'] = {
            'prompt_injection': bool(hidden_content.get('prompt_injection')),
            'hidden_text': bool(hidden_content.get('hidden_text')),
            'zero_width': bool(hidden_content.get('zero_width')),
            'bidi_override': bool(hidden_content.get('bidi_override')),
            'reasons': list(hidden_content.get('reasons') or ()),
        }
    if sig.get('abused_saas_hosts'):
        evidence['abused_saas_hosts'] = list(sig['abused_saas_hosts'])
    if sig.get('maturity_tier'):
        evidence['maturity_tier'] = sig['maturity_tier']
    if sig.get('qr_hosts_external'):
        evidence['qr_hosts'] = list(sig['qr_hosts_external'])
    if sig.get('qr_hosts_first_party'):
        evidence['qr_hosts_first_party'] = list(sig['qr_hosts_first_party'])
    if sig.get('ocr_link_hosts'):
        evidence['ocr_link_hosts'] = list(sig['ocr_link_hosts'])
    if sig.get('ocr_lookalike_domains'):
        evidence['ocr_lookalike_domains'] = list(sig['ocr_lookalike_domains'])
    if attachment_findings.get('ocr_used'):
        evidence['ocr_used'] = True
    if attachment_findings.get('ocr_timed_out'):
        evidence['ocr_timed_out'] = True
    if attachment_findings.get('budget_exceeded'):
        evidence['attachment_budget_exceeded'] = True
    if sig.get('callback_phishing'):
        evidence['callback_phishing'] = dict(sig['callback_phishing'])
    if flood_buried_alert:
        evidence['flood_buried_alert'] = True
    if flood.get('flood_active'):
        evidence['mailbox_flood'] = {
            'trigger_mode': str(flood.get('trigger_mode') or ''),
            'distinct_domains_15m': int(flood.get('distinct_domains_15m') or 0),
            'signup_like_domains_15m': int(flood.get('signup_like_domains_15m') or 0),
            'corroborated': bool(flood.get('corroborated')),
            'threshold': float(flood.get('threshold') or 0.0),
        }
    if sig.get('attachment_link_hosts_external'):
        evidence['attachment_link_hosts'] = list(sig['attachment_link_hosts_external'])
    if sig.get('attachment_active_content'):
        evidence['attachment_active_content'] = [
            {'kind': str(a.get('kind') or ''), 'reasons': list(a.get('reasons') or ())}
            for a in sig['attachment_active_content'][:5]
        ]
    if sig.get('community_tactic_hits'):
        evidence['community_tactic_hits'] = [
            {'id': str(m.get('id') or ''), 'category': str(m.get('category') or '')}
            for m in sig['community_tactic_hits'][:5]
        ]
    if report and report.get('rdap_age_days') is not None:
        evidence['rdap'] = {'domain': report.get('rdap_domain'), 'age_days': report.get('rdap_age_days')}
    if tactic_matches:
        evidence['tactic_matches'] = [
            {
                'id': m['id'],
                'label': m['label'],
                'similarity': m['similarity'],
                'public': bool(m.get('public')),
                'tactic_key': m.get('tactic_key') or '',
                'summary': str(m.get('tactic_summary') or '')[:160],
            }
            for m in tactic_matches[:5]
        ]
    if style_feats:
        _ev_auth = sig.get('auth') or {}
        evidence['style_snapshot'] = {
            'link_domains': list(style_feats.get('link_domains') or ())[:10],
            'attach_types': list(style_feats.get('attach_types') or ())[:10],
            'asks': [k for k, v in sorted((verdict.asks_for or {}).items()) if v],
            'mailer_family': str(style_feats.get('mailer_family') or 'unknown'),
            'utc_hour': style_feats.get('utc_hour'),
            'dkim_domain': str(style_feats.get('dkim_domain') or ''),
            'dkim_selector': str(style_feats.get('dkim_selector') or ''),
            'relay_domain': str(style_feats.get('relay_domain') or ''),
            'from_domain': str(facts.get('from_domain') or ''),
            'registrable_domain': str(domain or ''),
            'dmarc_pass': bool(_ev_auth.get('dmarc') == 'pass'),
        }
    if (decision.level == 1 and not sig.get('hard')
            and (sig.get('auth') or {}).get('dmarc') != 'fail'
            and not (thread_pivot or {}).get('participant_shift')):
        evidence['thread_turn_snapshot'] = {
            'message_id': message_id,
            'refs': list(refs or ())[:10],
            'subject_key_text': subj_key[:120],
            'from_addr': facts['from_addr'],
            'reply_to_domain': facts['reply_domain'],
            'cc_addrs': list(cc_list or ())[:10],
            'asks_for': dict(verdict.asks_for or {}),
            'initiated_by': (
                'user_sent' if (thread_pivot or {}).get('initiated_by') == 'user_sent' else 'external'
            ),
            'has_external_links': bool(has_ext_links_pre),
            'has_attachments': bool(has_attachments_pre),
            'origin_pretext_flags': (
                ['claimed_prior_encounter'] if getattr(verdict, 'claimed_prior_encounter', False) else []
            ),
            'dmarc': str((sig.get('auth') or {}).get('dmarc') or ''),
            'participant_shift': False,
        }
    evidence['contact_assessment'] = contact
    evidence['pre_model'] = {
        'signal_codes': list(pre_model.get('signal_codes') or ()),
        'hits': list(pre_model.get('hits') or ()),
        'verified_apple_relay': pre_model.get('verified_apple_relay') is True,
        **({'thread_pivot': pre_model['thread_pivot']} if isinstance(pre_model.get('thread_pivot'), dict) else {}),
        **({'rspamd': pre_model['rspamd']} if isinstance(pre_model.get('rspamd'), dict) else {}),
        **({'sender_domain_posture': pre_model['sender_domain_posture']} if isinstance(pre_model.get('sender_domain_posture'), dict) else {}),
    }
    if contact['first_contact'] and contact['kind'] == 'A' and decision.action == 'none':
        evidence['contact_assessment']['note'] = 'eerste contact, geen verder signaal'
    evidence['model_contact'] = dict(asks_for=verdict.asks_for, novelty_only=verdict.novelty_only,
                                     payment_kind=verdict.payment_kind)
    if verdict.claimed_org:
        evidence['model_contact']['claimed_org'] = verdict.claimed_org
    if getattr(verdict, 'sender_brand_fit', 'unknown') != 'unknown':
        evidence['model_contact']['sender_brand_fit'] = verdict.sender_brand_fit
    if verdict.payment_kind == 'autopay_or_prepaid' and (verdict.asks_for or {}).get('payment'):
        evidence['model_contact']['payment_kind_mismatch'] = True
    if getattr(verdict, 'category', '') == 'bill':
        _bc_auth = sig.get('auth') or {}
        _bc_bill = getattr(verdict, 'bill', None) if isinstance(getattr(verdict, 'bill', None), dict) else {}
        _bc_has_iban = bool(
            payment.get('accounts')
            or payment.get('unknown_accounts')
            or str(_bc_bill.get('iban') or '').strip()
        )
        _bc_brands = list(sig.get('brand_mismatch_brands') or ())
        if not _bc_brands:
            _bc_brands = sorted(set(sigmod.claimed(facts.get('display_name') or '', brand_sets)))
        _bc_link_hosts = sorted({
            h for item in (all_links or ())
            if isinstance(item, dict) and (h := features.safe_url_hostname(item.get('href')))
        })[:20]
        evidence['billing_continuity'] = {
            'v': 1,
            'payment_kind': str(getattr(verdict, 'payment_kind', 'none') or 'none'),
            'has_invoice_data': bool(bills.has_invoice_data(_bc_bill)),
            'has_iban': _bc_has_iban,
            'asks_any': bool(any((verdict.asks_for or {}).values())),
            'claimed_brands': [str(b)[:80] for b in _bc_brands[:5] if b],
            'reply_to_domain': str(facts.get('reply_domain') or '').strip().lower()[:120],
            'link_hosts': _bc_link_hosts,
            'dmarc_pass': bool(_bc_auth.get('dmarc') == 'pass' and _bc_auth.get('stamped') is True),
            'dkim_aligned': bool(_bc_auth.get('dkim') == 'pass' and _bc_auth.get('dkim_aligned') is True),
            'spf_pass': bool(_bc_auth.get('spf') == 'pass'),
            'spf_aligned': bool(_bc_auth.get('spf_aligned') is True),
        }
    blocked_alert = any("geblokkeerd (kaart)" in h for h in (sig.get("hits") or []))

    def emit_alert(*, bill_warning=None):
        from .cards import notice_context
        text = actions.alert_text(decision=decision, facts=facts, verdict=verdict, done=done,
                                  folder=done.get("folder") or cfg.folders.review,
                                  signals=dict(sig, profile_relation=evidence['profile_relation'])
                                  if relation_pilot else sig)
        from . import i18n as _i18n
        from .i18n.localize import localize_research_text, localize_signal_text
        if report:
            text += '\n' + _i18n.t('alert.ai_research_prefix') + localize_research_text(report['summary'])
        if sig.get('vt_context'):
            text += '\n🦠 ' + ' · '.join(localize_signal_text(item) for item in sig['vt_context'])
        # Retain financial details for the authenticated dossier, never the DM.
        if bill_warning:
            text += '\n' + localize_signal_text(bill_warning[1])
        kind = decision.kind
        if bill_warning and (kind not in {'review', 'high'} or bill_warning[0] == 'high'):
            kind = bill_warning[0]
        text = notice_context(text)
        if unified_outbox and profile_decision is not None:
            from psycopg2.extras import RealDictCursor
            with store.db.cursor(cursor_factory=RealDictCursor) as cur:
                profile_actions.notice(cur, mailbox=cfg.imap.mailbox, ident=profile_decision,
                                       kind=kind, text=text, sender_name=facts.get('display_name', ''),
                                       suppress_push=effective_suppress_push)
        elif isinstance(store, Store):
            store.add_decision_alert(kind, text, uid=uid, addr=facts['from_addr'], mid=message_id,
                                     source_folder=done['folder'] if done.get('moved') else 'INBOX',
                                     sender_name=facts.get('display_name', ''),
                                     in_transaction=True,
                                     suppress_push=effective_suppress_push)
        elif effective_suppress_push:
            try:
                accepts_sup = "suppress_push" in inspect.signature(store.add_alert).parameters
            except (TypeError, ValueError):
                accepts_sup = False
            if accepts_sup:
                store.add_alert(kind, text, suppress_push=True)
            else:
                store.add_alert(kind, text)
        else:
            store.add_alert(kind, text)

    flood_suppress_push = False
    with _decision_transaction(store, payment, body):
        if isinstance(store, Store) and getattr(store, "dsn", None) and (
            pilot or decision.bill or decision.alert
            or (inv_gate and inv_gate.get('required_investigation'))
        ):
            # The portal takes the sender lock before the source row lock.
            with store.db.cursor() as cur:
                from .decisions import _same_sender_lock
                _same_sender_lock(cur, cfg.imap.mailbox, facts['from_addr'])
        store.mark_seen(cfg.imap.mailbox, uid, (message_id or None) if pilot else message_id, status="classified",
                        from_addr=facts["from_addr"], from_domain=facts["registrable_domain"],
                        subject=facts["subject"][:200], verdict=verdict.verdict,
                        confidence=verdict.confidence, category=verdict.category,
                        reasons="\n".join(verdict.reasons), model=verdict.raw_model,
                        tokens_in=verdict.tokens_in, tokens_out=verdict.tokens_out,
                        latency_ms=verdict.latency_ms)
        shared = store.campaign_metadata(facts['from_domain'], coarse_shape(msg),
                                         message_id, now=arrival_time, write=True,
                                         in_transaction=True)
        evidence['campaign_metadata'] = shared
        evidence['correspondent_anomaly'] = anomaly
        if report:
            if proof:
                try:
                    # Nested savepoint keeps the original card possible if the
                    # audit INSERT is denied. A later failure rolls back both.
                    store._write('SAVEPOINT flag_audit')
                    investigation.audit(store, validity=validity, uid=uid, report=report, proof=proof)
                except Exception:
                    store._write('ROLLBACK TO SAVEPOINT flag_audit')
                    trace.check("inline_lowering", "error", "audit_failed", level=decision.level, floor=sig["floor"])
                    telemetry.event('lowering', 'blocked', 0, blocker='audit_failed')
                    report['summary'] = 'Bewijs gevonden, maar audit niet opgeslagen; jij beslist.'
                else:
                    method = proof.get('method')
                    if method == 'ai_second_opinion':
                        pct = int(round(float(proof.get('confidence') or 0.0) * 100))
                        low_summary = f"AI second-opinion ({pct}% legitiem): {proof.get('summary') or 'geen concreet risico gevonden.'}"
                    elif proof.get('form') == 'tweerichtings-correspondentie':
                        if 'spam_score' in proof:
                            low_summary = ('Actieve tweerichtingsrelatie met geldige authenticatie en negatieve spamscore; '
                                           'geen verzoeken of risicosignalen.')
                        else:
                            low_summary = ('Actieve tweerichtingsrelatie met geldige authenticatie; '
                                           'geen verzoeken of risicosignalen.')
                    else:
                        low_summary = ('De afzender gebruikt een mailinglijstkenmerk en links van het eigen domein. '
                                       'Dat verklaart de gewijzigde vorm.')
                    assessment_reason = "audited_lowering"
                    trace.check("inline_lowering", "triggered", assessment_reason, level=decision.level,
                                floor=sig["floor"])
                    trace.transition("inline_result", assessment_reason, before=decision.level,
                                     after=0, floor="safe", action="flag_only")
                    decision = replace(decision, action='flag_only', level=0, alert=False, route='', colour='blue')
                    report.update(verdict='legitiem', outcome='verlaagd', summary=low_summary, evidence=proof)
                    evidence.update(first_floor=evidence['floor'], floor='safe', effective_level=0,
                                    action='flag_only', route='')
                store._write('RELEASE SAVEPOINT flag_audit')
            evidence['investigation'] = report
        bill_warning = None
        if decision.bill:
            bill = actions.record_bill(store, decision.bill, message_id, from_addr=facts['from_addr'])
            if bill and not payment['changed']:
                if bill['iban_changed']:
                    bill_warning = ('high', f"IBAN gewijzigd — {bill['payee']} nu {bill['iban']}.")
                elif bill['amount_outlier']:
                    bill_warning = ('review', f"Afwijkend bedrag — {bill['payee']} "
                                    f"€ {bill['amount_cents'] / 100:.2f}, eerder veel anders.")
        if bill_warning:
            trace.check("bill_warning", "triggered",
                        "bill_account_changed" if bill_warning[0] == "high" else "payment_outlier")
            evidence['bill_warning'] = bill_warning[1]
            evidence['bill_warning_code'] = 'iban_changed' if bill_warning[0] == 'high' else 'amount_outlier'
        lowered_inline = bool(report and report.get('outcome') == 'verlaagd')
        inv_sig = dict(sig, floor='safe') if lowered_inline else sig
        if lowered_inline and inv_gate and inv_gate.get('investigate'):
            # Re-evaluate the doubt gate against the post-lowering decision/floor so a
            # soft Phase-1 review already cleared by flag_investigation does not enqueue
            # an investigator job on a stale `phase1_review` reason or stale `review` floor.
            with trace.evaluation("recheck"):
                inv_gate = evaluate_gate(inv_sig)
                matched = bool(inv_gate and inv_gate.get("investigate"))
                review_reason = "gate_triggered" if matched else "gate_cleared_after_lowering"
                trace.check("review_gate", "triggered" if matched else "no_match", review_reason)
                trace.transition("gate_recheck", review_reason, level=decision.level,
                                 floor=inv_sig["floor"], gates=pipeline_metrics.gate_codes(inv_gate))
        inv_job_id = None
        if inv_gate and inv_gate.get('investigate'):
            evidence['investigator_gate'] = dict(inv_gate, hold_active=hold_phase1)
            if gate_enabled and inv_uv <= 0:
                review_reason = "queue_unavailable"
                telemetry.event("enqueue", "unavailable", 0, queued=False, gates=pipeline_metrics.gate_codes(inv_gate))
            if gate_enabled and inv_uv > 0:
                inv_payload = investigator_worker.build_job_payload(
                    facts=facts, auth=sig['auth'], signals=inv_sig, verdict=verdict,
                    decision=decision, links=all_links, attachments=attachments,
                    payment=payment, relation=relation, domain_relation=domain_relation,
                    identity_ctx=identity_ctx, thread_pivot=thread_pivot,
                    style_drift=style_drift, infra_drift=infra_drift,
                    pub_intel=pub_intel,
                    rdap_young=bool(
                        (report and report.get('rdap_young'))
                        or (isinstance(r1_sender_posture, dict) and r1_sender_posture.get('rdap_young'))
                    ),
                    brand_verified=brand_verified,
                    bill_warning=evidence.get("bill_warning_code"),
                    evidence_snapshot=snapshot, delivery_sha256=delivery_digest,
                    refs=refs, subject_key_text=subj_key,
                    composite_drift=composite_drift,
                    mailbox_surprise=mailbox_surprise,
                    ocr_link_hosts=sig.get('ocr_link_hosts') or ocr_link_hosts,
                    ocr_used=bool(attachment_findings.get('ocr_used')),
                    ocr_has_text=bool(ocr_excerpt),
                    ocr_timed_out=bool(attachment_findings.get('ocr_timed_out')),
                    pdf_has_text=bool(attachment_findings.get('pdf_has_text')),
                    link_summary=link_summary if link_summary.get('total') else None,
                    source_folder=(done['folder'] if done.get('moved') and done.get('folder') else ''),
                    max_links=cfg.limits.max_links,
                    mailbox_profile=getattr(cfg, "mailbox_profile", None),
                    required_investigation=bool(inv_gate.get('required_investigation')),
                    pre_model=pre_model,
                    has_attachments=has_attachments_pre,
                )
                inv_payload['raw_sha256'] = raw_sha256
                if inspection - {'inspection_disabled'}:
                    inv_payload['inspection_incomplete'] = True
                    existing_reasons = list(inv_payload.get('inspection_incomplete_reasons') or ())
                    for r in p1_incomplete_reasons:
                        if r not in existing_reasons:
                            existing_reasons.append(r)
                    inv_payload['inspection_incomplete_reasons'] = existing_reasons or ['phase1_incomplete']
                if catchup:
                    inv_payload['catchup'] = True
                    inv_payload['catchup_suppress_push'] = effective_suppress_push
                    inv_payload['catchup_observe_only'] = not effective_apply_imap
                with telemetry.span("enqueue") as step:
                    inv_job_id = investigator_worker.enqueue_job(
                        store,
                        mailbox=cfg.imap.mailbox,
                        uidvalidity=inv_uv,
                        uid=uid,
                        message_id=message_id,
                        gate_reasons=list(inv_gate.get('reasons') or ()),
                        phase1_level=decision.level,
                        phase1_verdict=verdict.verdict,
                        phase1_confidence=verdict.confidence,
                        hold_alert=bool(hold_phase1 and not bill_warning),
                        payload=inv_payload,
                        in_transaction=True,
                    )
                    step.finish("ok" if inv_job_id is not None else "unavailable",
                                queued=inv_job_id is not None, gates=pipeline_metrics.gate_codes(inv_gate))
                    if inv_job_id is None:
                        review_reason = "queue_rejected"
        pending_required_investigation = bool(
            inv_job_id is not None and inv_gate and inv_gate.get('required_investigation')
        )
        unscheduled_required_investigation = bool(
            inv_job_id is None and inv_gate and inv_gate.get('required_investigation')
        )
        # Fail-closed whenever a required level-0 investigation cannot be durably scheduled
        # (worker disabled, missing UIDVALIDITY, queue unavailable/rejected, or unconfirmed
        # duplicate insert): escalate to level-1 human review so the message is never silently
        # cleared, learned, or stamped Checked. Stronger actions remain untouched.
        required_fail_closed_level0 = bool(
            decision.level == 0
            and unscheduled_required_investigation
        )
        if required_fail_closed_level0:
            fail_reasons = list(decision.reasons) + [
                str(r) for r in (inv_gate.get('reasons') or ()) if r and str(r) not in decision.reasons
            ]
            decision = policy.Decision(
                level=1,
                action='flag_only',
                route=decision.route,
                colour='orange',
                kind='review',
                alert=True,
                reasons=fail_reasons or ['investigator_queue_unavailable'],
                bill=decision.bill,
            )
            evidence['effective_level'] = 1
            evidence['action'] = 'flag_only'
            evidence['required_investigation_fail_closed'] = True
        if pending_required_investigation and decision.level == 0:
            evidence['pending_investigation'] = True
            if (
                not sig.get('hard')
                and (sig.get('auth') or {}).get('dmarc') != 'fail'
                and not (thread_pivot or {}).get('participant_shift')
                and 'thread_turn_snapshot' not in evidence
            ):
                evidence['thread_turn_snapshot'] = {
                    'message_id': message_id,
                    'refs': list(refs or ())[:10],
                    'subject_key_text': subj_key[:120],
                    'from_addr': facts['from_addr'],
                    'reply_to_domain': facts['reply_domain'],
                    'cc_addrs': list(cc_list or ())[:10],
                    'asks_for': dict(verdict.asks_for or {}),
                    'initiated_by': (
                        'user_sent' if (thread_pivot or {}).get('initiated_by') == 'user_sent' else 'external'
                    ),
                    'has_external_links': bool(has_ext_links_pre),
                    'has_attachments': bool(has_attachments_pre),
                    'origin_pretext_flags': (
                        ['claimed_prior_encounter'] if getattr(verdict, 'claimed_prior_encounter', False) else []
                    ),
                    'dmarc': str((sig.get('auth') or {}).get('dmarc') or ''),
                    'participant_shift': False,
                }
            if (
                not dry_run
                and not (inspection - {'inspection_disabled'})
                and decision.level == 0
                and not sig.get('hard')
                and verdict.verdict == 'safe'
            ):
                _def_auth = sig.get('auth') or {}
                _def_auth_ok = bool(
                    _def_auth.get('dmarc') == 'pass'
                    or _def_auth.get('dkim') == 'pass'
                    or _def_auth.get('local_submission')
                    or _def_auth.get('local_mta_injected')
                )
                if _def_auth_ok:
                    evidence['deferred_learning'] = {
                        'message_id': message_id,
                        'from_addr': facts['from_addr'],
                        'from_domain': str(facts.get('from_domain') or ''),
                        'domain': str(domain or ''),
                        'display_name': str(facts.get('display_name') or '')[:120],
                        'auth_ok': True,
                        'dmarc_pass': bool(_def_auth.get('dmarc') == 'pass'),
                        'established_contact': bool(established_contact),
                        'intent': str(verdict.category or ''),
                        'asks_for': dict(verdict.asks_for or {}),
                        'lang': str((infra_drift or {}).get('lang') or ''),
                        'infra': tone_mod.extract_infra(msg, facts),
                        'style_feats': dict(style_feats) if isinstance(style_feats, dict) else {},
                    }
        _maturity_now = (identity_ctx or {}).get('maturity_tier') or (
            'cold' if is_cold_pre else 'inbound_only'
        )
        flood_suppress_push = bool(
            flood.get('flood_active')
            and not flood_buried_alert
            and not bill_warning
            and not payment.get('changed')
            and not sig.get('hard')
            and decision.level == 1
            and _maturity_now in ('cold', 'inbound_only')
        )
        vt_deferred_pending = False
        if vt_follow_up_enabled and vt_deferred_candidates and vt_uv > 0:
            vt_queued_n = virustotal.enqueue_deferred_lookups(
                store,
                mailbox=cfg.imap.mailbox,
                uidvalidity=vt_uv,
                uid=uid,
                message_id=message_id,
                delivery_sha256=raw_sha256,
                candidates=vt_deferred_candidates,
                in_transaction=True,
            )
            if vt_queued_n > 0:
                vt_deferred_pending = True
                evidence['vt_deferred_pending'] = True
                evidence['vt_deferred_hosts'] = [c['host'] for c in vt_deferred_candidates]
                if (
                    not sig.get('hard')
                    and (sig.get('auth') or {}).get('dmarc') != 'fail'
                    and not (thread_pivot or {}).get('participant_shift')
                    and 'thread_turn_snapshot' not in evidence
                ):
                    evidence['thread_turn_snapshot'] = {
                        'message_id': message_id,
                        'refs': list(refs or ())[:10],
                        'subject_key_text': subj_key[:120],
                        'from_addr': facts['from_addr'],
                        'reply_to_domain': facts['reply_domain'],
                        'cc_addrs': list(cc_list or ())[:10],
                        'asks_for': dict(verdict.asks_for or {}),
                        'initiated_by': (
                            'user_sent' if (thread_pivot or {}).get('initiated_by') == 'user_sent' else 'external'
                        ),
                        'has_external_links': bool(has_ext_links_pre),
                        'has_attachments': bool(has_attachments_pre),
                        'origin_pretext_flags': (
                            ['claimed_prior_encounter'] if getattr(verdict, 'claimed_prior_encounter', False) else []
                        ),
                        'dmarc': str((sig.get('auth') or {}).get('dmarc') or ''),
                        'participant_shift': False,
                    }
                if (
                    'deferred_learning' not in evidence
                    and not dry_run
                    and not (inspection - {'inspection_disabled'})
                    and decision.level == 0
                    and not sig.get('hard')
                    and verdict.verdict == 'safe'
                ):
                    _vt_def_auth = sig.get('auth') or {}
                    _vt_def_auth_ok = bool(
                        _vt_def_auth.get('dmarc') == 'pass'
                        or _vt_def_auth.get('dkim') == 'pass'
                        or _vt_def_auth.get('local_submission')
                        or _vt_def_auth.get('local_mta_injected')
                    )
                    if _vt_def_auth_ok:
                        evidence['deferred_learning'] = {
                            'message_id': message_id,
                            'from_addr': facts['from_addr'],
                            'from_domain': str(facts.get('from_domain') or ''),
                            'domain': str(domain or ''),
                            'display_name': str(facts.get('display_name') or '')[:120],
                            'auth_ok': True,
                            'dmarc_pass': bool(_vt_def_auth.get('dmarc') == 'pass'),
                            'established_contact': bool(established_contact),
                            'intent': str(verdict.category or ''),
                            'asks_for': dict(verdict.asks_for or {}),
                            'lang': str((infra_drift or {}).get('lang') or ''),
                            'infra': tone_mod.extract_infra(msg, facts),
                            'style_feats': dict(style_feats) if isinstance(style_feats, dict) else {},
                        }
        if flood_suppress_push:
            evidence['flood_suppressed_push'] = True
        lowered = False if required_fail_closed_level0 else lowered_inline
        if required_fail_closed_level0 and report and report.get('outcome') == 'verlaagd':
            report = None
        held_ok = bool(hold_phase1 and inv_job_id is not None and not bill_warning)
        send_notice = False if (held_ok or flood_suppress_push) else bool(
            bill_warning or (decision.alert and (report or cfg.actions.mode != 'dark' or blocked_alert))
        )
        if (
            vt_deferred_pending
            and not unscheduled_required_investigation
            and _final_clean_for_checked(
                cfg, decision=decision, effective_apply_imap=effective_apply_imap,
                inv_job_id=inv_job_id, send_notice=send_notice,
                lowered=lowered, model_verdict=verdict.verdict,
                hard=bool(sig.get('hard') or sig.get('hard_hits')),
                payment_changed=bool(payment.get('changed')),
            )
        ):
            evidence['vt_checked_pending'] = True
        store.record_decision_evidence(uid, evidence)
        profile_decision = None
        if unified_outbox and not held_ok:
            from psycopg2.extras import RealDictCursor
            validity = store.uidvalidity(cfg.imap.mailbox)
            # A shape-only floor is also a card, not an automatic colour change.
            weak = weak_shape or bool(profile and profile['isolated'] and not sig.get('hard')
                                      and not payment['changed'] and not anomaly['hits'] and not lowered)
            with store.db.cursor(cursor_factory=RealDictCursor) as cur:
                profile_decision = profile_actions.intake(
                    cur, mailbox=cfg.imap.mailbox, uv=validity, uid=uid, ident=None,
                    snapshot=raw_sha256,
                    dossier={'version': 1, 'level': decision.level, 'hard': bool(sig.get('hard')),
                             'high_confidence_hard': policy.is_high_confidence_hard(sig),
                             'payment_change': bool(payment['changed']), 'shape': weak, 'delta': bool(delta),
                             'profile_relation': evidence.get('profile_relation') or baseline_mod.counting_context(),
                             'covered_hard': bool(sig.get('covered')),
                             'protected': bool((relation or {}).get('kind_source') == 'human'
                                               or facts['from_addr'] in cfg.trusted_senders),
                             'sender_unique': len(msg.get_all('From', [])) == 1 and
                                              len(features._addr_list(msg.get('From', ''))) == 1},
                    action=decision.action, colour=decision.colour, weak=weak, delta=delta,
                    want_card=bool((decision.action != 'none' and not lowered) or send_notice),
                    may_flag=bool(effective_apply_imap and cfg.actions.flag_review
                                  and cfg.actions.mode not in ('dark', 'card_only')),
                    may_move=bool(effective_apply_imap and cfg.actions.mode == 'move'
                                  and cfg.folders.review in KNOWN_QUARANTINE_FOLDERS))
        if flood.get('should_alert') and flood.get('alert_text') and not catchup:
            store.add_alert('high', flood['alert_text'])
        if send_notice:
            emit_alert(bill_warning=bill_warning)
    complete = not (inspection - {"inspection_disabled"})
    # Bind only committed jobs. A rolled-back savepoint or ledger transaction
    # cannot be the origin of a later investigator run.
    if inv_job_id is not None:
        telemetry.bind_job(inv_job_id)
    if hold_phase1 and not held_ok:
        trace.transition("review_hold", "hold_released", level=decision.level, action=decision.action, held=False)
    trace.transition("review_selection", review_reason, queued=inv_job_id is not None, held=held_ok,
                     level=decision.level, action=decision.action, gates=pipeline_metrics.gate_codes(inv_gate))
    if send_notice or flood_suppress_push or held_ok or decision.alert:
        alert_reason = ("alert_requested" if send_notice else "flood_suppression" if flood_suppress_push
                        else "awaiting_investigator" if held_ok else "no_alert")
        trace.transition("alert_selection", alert_reason, level=decision.level, held=held_ok)
    trace.transition("assessment", assessment_reason, before=initial_level, after=decision.level,
                     verdict=verdict.verdict, confidence=verdict.confidence, floor=evidence["floor"],
                     hard=bool(sig.get("hard")), level=decision.level, action=decision.action)
    telemetry.event("verdict", "ok" if complete else "incomplete", 0,
                    verdict=verdict.verdict, floor=evidence["floor"],
                    hard=bool(sig.get("hard")), level=decision.level, action=decision.action,
                    signals=evidence["signal_codes"], incomplete=not complete, alert_emitted=send_notice,
                    queued=inv_job_id is not None, lowered=lowered, held=held_ok)
    telemetry.checkpoint()
    if flood_suppress_push:
        campaign_mod.increment_flood_suppressed(store, cfg.imap.mailbox)
    if inv_job_id is not None and investigator_wake is not None:
        investigator_wake.set()
    if not pilot and effective_apply_imap and report and decision.action == 'flag_only':
        # Ordinary second-pass colouring follows the durable ledger write.
        done = apply_action()
        evidence['result'] = done
        store.record_decision_evidence(uid, evidence)
    elif not pilot and effective_apply_imap and (
        (hold_phase1 and not held_ok) or required_fail_closed_level0
    ) and decision.action != 'none':
        # Fail-closed: bill_warning or failed enqueue released the hold; apply Phase-1 IMAP action now.
        done = apply_action()
        evidence['result'] = done
        store.record_decision_evidence(uid, evidence)
    elif (not unified_outbox or profile_decision is None) and not unscheduled_required_investigation and not vt_deferred_pending and _final_clean_for_checked(
            cfg, decision=decision, effective_apply_imap=effective_apply_imap,
            inv_job_id=inv_job_id, send_notice=send_notice,
            lowered=lowered, model_verdict=verdict.verdict,
            hard=bool(sig.get('hard') or sig.get('hard_hits')),
            payment_changed=bool(payment.get('changed'))) and (
            not isinstance(store, Store) or investigator_worker._profile_imap_blocked_reason(
                store.db, cfg.imap.mailbox.strip().lower(), cfg, facts['from_addr'], message_id) is None):
        # #106: opt-in Checked marker on a FINAL clean verdict (Stage 2 would stamp it otherwise).
        with telemetry.span("checked") as step:
            checked = actions.mark_checked(box, uid, cfg.actions)
            step.finish("ok" if checked else "skipped", checked=bool(checked),
                        mailbox_effects=["checked_applied" if checked else "checked_refused"])
        if checked:
            done = dict(done or {}, checked=True)
            evidence['result'] = done
            store.record_decision_evidence(uid, evidence)
    if not action_attempted:
        reason = "profile_card_only" if pilot else "catchup_observe_only" if not effective_apply_imap else None
        telemetry.event("action", "skipped", 0, held=held_ok, action_reason=reason, action=decision.action)
    if thread_keys:
        applied = any(h.startswith("eigen domein, wijkt af:") for h in sig["hits"])
        if applied or recent:
            # A fresh floor stamps now. A suppressed reply inherits the earlier
            # stamp, so the window does not slide forward for the rest of the thread.
            stamp = None if applied else store.own_domain_floor_stamp(thread_keys)
            if applied or stamp is not None:
                store.note_own_domain_floor(thread_keys, raised_at=stamp)

    _auth_dict = sig.get("auth") or {}
    _auth_ok = bool(
        _auth_dict.get("dmarc") == "pass"
        or _auth_dict.get("dkim") == "pass"
        or _auth_dict.get("local_submission")
        or _auth_dict.get("local_mta_injected")
    )
    _defer_learning = bool(
        pending_required_investigation
        or unscheduled_required_investigation
        or vt_deferred_pending
    )
    _learning_eligible = bool(
        not dry_run
        and complete
        and decision.level == 0
        and not sig.get("hard")
        and verdict.verdict == "safe"
        and not _defer_learning
    )
    if _learning_eligible and _auth_ok:
        # P0 anti-poisoning: record sender_infra only post-verdict on safe + authenticated mail
        # when no required Stage-2 investigation is pending.
        try:
            tone_mod.record_sender_infra(
                store, cfg.imap.mailbox, facts["from_addr"], msg, body, facts=facts,
            )
        except Exception as exc:
            log.warning('sender_infra update unavailable: %s', type(exc).__name__)

    if _learning_eligible and _conversation_profiles_enabled():
        if _auth_ok:
            try:
                conv_mod.check_and_update_sender_style(
                    store, cfg.imap.mailbox, facts["from_addr"], msg, body,
                    facts=facts, links=all_links, attachments=attachments,
                    asks_for=verdict.asks_for, intent=verdict.category,
                    established=established_contact, dry_run=False,
                )
            except Exception as exc:
                log.warning('sender_style_profile update unavailable: %s', type(exc).__name__)
            if _auth_dict.get("dmarc") == "pass":
                try:
                    conv_mod.check_and_update_domain_style(
                        store, cfg.imap.mailbox, domain, style_feats,
                        asks_for=verdict.asks_for, dmarc_pass=True, dry_run=False,
                    )
                except Exception as exc:
                    log.warning('domain_style_profile update unavailable: %s', type(exc).__name__)
            try:
                conv_mod.record_contact_display_name(
                    store, cfg.imap.mailbox, facts["from_addr"],
                    facts["display_name"], domain,
                )
            except Exception as exc:
                log.warning('contact_identity_graph display_name update unavailable: %s', type(exc).__name__)
        # P0 anti-poisoning: only commit thread_state immediately on safe level-0 turns
        # without a pending required investigation; pending turns commit only on Investigator clear or human review_valid.
        if _auth_dict.get("dmarc") != "fail":
            try:
                _init_by = (
                    "user_sent"
                    if (thread_pivot or {}).get("initiated_by") == "user_sent"
                    else "external"
                )
                _pretext_flags = (
                    ["claimed_prior_encounter"]
                    if getattr(verdict, "claimed_prior_encounter", False)
                    else ()
                )
                conv_mod.record_thread_turn(
                    store, cfg.imap.mailbox,
                    message_id=message_id,
                    refs=refs,
                    subject_key_text=subj_key,
                    from_addr=facts["from_addr"],
                    reply_to_domain=facts["reply_domain"],
                    cc_addrs=cc_list,
                    asks_for=verdict.asks_for,
                    initiated_by=_init_by,
                    has_external_links=has_ext_links_pre,
                    has_attachments=has_attachments_pre,
                    origin_pretext_flags=_pretext_flags,
                )
            except Exception as exc:
                log.warning('thread_state update unavailable: %s', type(exc).__name__)

    if (not dry_run and isinstance(store, Store) and relation_pilot and
            os.environ.get('DOKIMASIA_RELATION_LIVE_ENABLED') == '1' and
            (decision.level >= 1 or not (known['heard_from'] or known['sent_to']))):
        # Separate connection; no safety/effect/dossier transaction is open here.
        try:
            relation_live.capture(store.dsn,cfg.imap.mailbox,validity,uid,message_id,relation_first_seen,msg,facts)
        except Exception as exc:
            log.warning('relation context preparation unavailable: %s', type(exc).__name__)
    if not complete:
        _note_incomplete(store)
    # The effective decision includes rule floors and any audited soft lowering.
    run.finish(next((name for name, level in policy.ORDER.items() if level == decision.level), "ok"))
    log.info("uid=%s %s -> %s %s", uid, verdict.verdict, decision.action, done)
    return decision.action


def build_store(cfg: Config) -> Store:
    """Open the PostgreSQL ledger store (the sole supported production backend).

    When `[db].dsn_env` is configured, that exact environment variable MUST be set
    and non-empty (fail-closed; never fall back to another DSN or SQLite). When
    `[db].dsn_env` is omitted, falls back to `baseline.resolve_dsn()` (`DOKIMASIA_DSN`
    or `PG*` env/dotenv settings) and raises `RuntimeError` if no PostgreSQL DSN is
    configured.
    """
    env = (cfg.db.dsn_env or "").strip()
    if env:
        dsn = os.environ.get(env, "").strip()
        if not dsn:
            raise RuntimeError(
                f"PostgreSQL DSN environment variable {env!r} is not set "
                "(SQLite runtime support has been removed)"
            )
    else:
        dsn = (baseline_mod.resolve_role_dsn("worker") or "").strip()
        if not dsn:
            raise RuntimeError(
                "PostgreSQL DSN is required (set [db].dsn_env or DOKIMASIA_DSN; "
                "SQLite runtime support has been removed)"
            )
    result = Store(dsn)
    result.mailbox = cfg.imap.mailbox
    return result


POISON_PILL_MAX_ATTEMPTS = 3
_DETERMINISTIC_UID_ERRORS = (
    ValueError,
    TypeError,
    KeyError,
    IndexError,
    AttributeError,
    LookupError,
    UnicodeError,
    re.error,
    ArithmeticError,
    RecursionError,
)


def _is_deterministic_uid_error(exc: BaseException) -> bool:
    if isinstance(exc, (OSError, ConnectionError, TimeoutError, classify.ClassifierError, RuntimeError)):
        return False
    mod = type(exc).__module__ or ""
    if mod.startswith(("imaplib", "psycopg2", "urllib", "http", "ssl", "socket")):
        return False
    return isinstance(exc, _DETERMINISTIC_UID_ERRORS)


def _record_uid_error(
    uid_errors: dict[tuple[int | None, int], tuple[str, int]],
    err_key: tuple[int | None, int],
    exc_type: str,
) -> int:
    prev = uid_errors.get(err_key)
    attempts = (prev[1] + 1) if (prev and prev[0] == exc_type) else 1
    uid_errors[err_key] = (exc_type, attempts)
    if len(uid_errors) > 128:
        oldest = next((k for k in uid_errors if k != err_key), None)
        if oldest is not None:
            uid_errors.pop(oldest, None)
    return attempts


def _note_incomplete(store) -> None:
    # Each worker owns a store for one mailbox. Health is cumulative per process.
    store.incomplete_inspections = getattr(store, 'incomplete_inspections', 0) + 1


def _isolate_poison_uid(
    cfg: Config,
    store,
    uid: int,
    exc: BaseException,
    *,
    attempts: int,
    suppress_push: bool = False,
    uidvalidity: int | None = None,
    catchup: bool = False,
) -> None:
    """Persist fail-closed error status + privacy-safe manual-review alert for a stuck UID."""
    with telemetry.run(store, cfg.imap.mailbox, uidvalidity, uid, kind="recovery", attempt=attempts,
                       trigger="catchup" if catchup else "retry") as run:
        with telemetry.span("db", attempt=attempts):
            _persist_isolation(cfg, store, uid, exc, attempts=attempts, suppress_push=suppress_push)
        run.finish("isolated")


def _persist_isolation(cfg, store, uid, exc, *, attempts, suppress_push):
    db = getattr(store, "db", None)
    if db is not None:
        try:
            if getattr(db, "in_transaction", False) or not getattr(db, "autocommit", True):
                db.rollback()
        except Exception:
            pass
    exc_type = type(exc).__name__
    store.mark_seen(
        cfg.imap.mailbox,
        uid,
        None,
        status="error",
        verdict="error",
        category="error",
        reasons=f"isolated after {attempts}x {exc_type}; manual review required",
        error=exc_type,
    )
    _note_incomplete(store)
    alert_text = (
        f"Automatic review skipped after {attempts}x {exc_type} "
        f"(UID {uid}); inspect this message manually in INBOX."
    )
    try:
        try:
            accepts_sup = "suppress_push" in inspect.signature(store.add_alert).parameters
        except (TypeError, ValueError):
            accepts_sup = False
        if suppress_push and accepts_sup:
            store.add_alert("review", alert_text, suppress_push=True)
        else:
            store.add_alert("review", alert_text)
    except Exception as alert_exc:
        log.warning("poison-pill alert unavailable (%s)", type(alert_exc).__name__)
    log.error(
        "isolated poison-pill uid=%s after %d consecutive %s errors; advancing cursor",
        uid,
        attempts,
        exc_type,
    )


def _write_health_file(path: pathlib.Path, payload: dict) -> None:
    text = json.dumps(payload, sort_keys=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(path)
    except OSError:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        try:
            path.write_text(text, encoding="utf-8")
        except OSError as exc:
            log.warning("health-bestand niet geschreven (%s): %s", path, exc)


def _judge_backlog(cfg: Config, store, box, uids, baseline, *, dry_run: bool, card_guard=False,
                   investigator_wake=None, uid_errors: dict[tuple[int | None, int], tuple[str, int]] | None = None,
                   uv: int | None = None, poison_threshold: int = POISON_PILL_MAX_ATTEMPTS) -> None:
    r"""The per-uid skip/judge loop, shared by `run_once` and `run_forever`.

    Two uids are deliberately never judged: `\Deleted` mail (a delete the client has not
    expunged yet) and mail the ledger already knows (re-import under the same uid). Both
    must still ADVANCE the cursor: `uids_since(last)[:max_mails_per_cycle]` takes the
    lowest uids first, so a block of dead uids at the bottom of the INBOX would otherwise
    fill the whole window every cycle and the mailbox stalls forever — a mailbox's first
    ten INBOX uids are exactly such a `\Deleted` block (found in Fase F5). The cursor means
    "highest uid considered", not "highest uid judged": a skipped uid is a decision, and
    decisions move the cursor.
    """
    threshold = max(1, int(poison_threshold))
    for uid in uids:
        err_key = (uv, uid)
        if "\\Deleted" in box.current_flags(uid):
            if uid_errors is not None:
                uid_errors.pop(err_key, None)
            if not dry_run:
                _profile_alias(store, _profile_collector(cfg, store, dry_run), uid, reason='prejudgment_deleted')
                store.set_last_uid(cfg.imap.mailbox, uid)
            continue
        if not store.is_new(cfg.imap.mailbox, uid, None):
            if uid_errors is not None:
                uid_errors.pop(err_key, None)
            if not dry_run:
                store.set_last_uid(cfg.imap.mailbox, uid)
            continue
        kw = {"uidvalidity": uv, "attempt": (uid_errors or {}).get(err_key, ("", 0))[1] + 1,
              "card_guard": bool(card_guard)}
        if investigator_wake is not None:
            kw['investigator_wake'] = investigator_wake
        try:
            process_uid(cfg, store, box, uid, dry_run=dry_run, baseline=baseline, **kw)
        except Exception as exc:
            if dry_run or uid_errors is None or not _is_deterministic_uid_error(exc):
                raise
            exc_type = type(exc).__name__
            attempts = _record_uid_error(uid_errors, err_key, exc_type)
            if not isinstance(exc, features.InspectionLimit) and attempts < threshold:
                log.warning(
                    "uid=%s failed with %s (%d/%d before isolation)",
                    uid, exc_type, attempts, threshold,
                )
                raise
            _isolate_poison_uid(cfg, store, uid, exc, attempts=attempts, uidvalidity=uv)
            uid_errors.pop(err_key, None)
            store.set_last_uid(cfg.imap.mailbox, uid)
            continue
        if uid_errors is not None:
            uid_errors.pop(err_key, None)
        if not dry_run:
            store.set_last_uid(cfg.imap.mailbox, uid)


def _enqueue_human_investigation(
    store,
    *,
    mailbox: str,
    uidvalidity: int,
    uid: int,
    message_id: str,
    gate_reasons: list[str],
    phase1_level: int,
    phase1_verdict: str,
    phase1_confidence: float,
    hold_alert: bool,
    facts: dict,
    auth: dict,
    signals_dict: dict,
    verdict,
    decision,
    links: list,
    attachments: list,
    payment: dict,
    refs: tuple,
    subject_key_text: str,
    ocr_used: bool = False,
    ocr_timed_out: bool = False,
    source_folder: str = "",
    in_transaction: bool = True,
    evidence_snapshot=None,
    delivery_sha256=None,
    bill_warning=None,
    pub_intel=None,
    rdap_young=False,
    relation=None,
    brand_verified=False,
    ocr_has_text=False,
    max_links: int | None = None,
    mailbox_profile=None,
    pre_model=None,
    link_summary=None,
    has_attachments: bool | None = None,
):
    payload = investigator_worker.build_job_payload(
        facts=facts, auth=auth, signals=signals_dict, verdict=verdict,
        decision=decision, links=links, attachments=attachments,
        payment=payment, refs=refs, subject_key_text=subject_key_text,
        ocr_used=ocr_used, ocr_has_text=ocr_has_text,
        ocr_timed_out=ocr_timed_out,
        evidence_snapshot=evidence_snapshot, delivery_sha256=delivery_sha256,
        bill_warning=bill_warning, pub_intel=pub_intel, rdap_young=rdap_young,
        relation=relation, brand_verified=brand_verified,
        source_folder=source_folder,
        max_links=max_links,
        mailbox_profile=mailbox_profile,
        pre_model=pre_model,
        link_summary=link_summary,
        has_attachments=has_attachments,
    )
    return investigator_worker.enqueue_job(
        store,
        mailbox=mailbox,
        uidvalidity=uidvalidity,
        uid=uid,
        message_id=message_id,
        gate_reasons=gate_reasons,
        phase1_level=phase1_level,
        phase1_verdict=phase1_verdict,
        phase1_confidence=phase1_confidence,
        hold_alert=hold_alert,
        payload=payload,
        in_transaction=in_transaction,
    )


def _apply_human_intents(cfg: Config, store, box, *, investigator_wake=None) -> None:
    """Pending junk/hold/unflag_restore/deep_investigate clicks, before new mail. Never raises.

    ``cfg.actions.mode == 'dark'`` is intentionally ignored. dark governs this
    daemon's own automatic decisions, not a human click. A dead mailbox is
    logged inside ``apply_pending``; the next cycle retries.
    """
    try:
        card_intents.apply_pending(
            store, box, mailbox=cfg.imap.mailbox,
            junk_folder=cfg.folders.spam or "Junk",
            review_folder=cfg.folders.review,
            thunderbird_labels=bool(getattr(cfg.actions, "thunderbird_labels", False) is True),
            cfg=cfg,
            investigator_wake=investigator_wake,
            enqueue_investigator=_enqueue_human_investigation,
        )
    except Exception as exc:
        log.warning("card intents not applied (%s); retry next cycle", type(exc).__name__)


def _set_inbox_generation(cfg, store, uv):
    prev_uv = store.uidvalidity(cfg.imap.mailbox)
    if _profile_guard_live(cfg, store) and prev_uv not in (None, uv):
        dsn = getattr(store, 'dsn', None)
        superseded = 0
        if dsn:
            try:
                with profile_actions.obs.transaction(dsn) as cur:
                    superseded = profile_actions.supersede_stale_uidvalidity(cur, cfg.imap.mailbox, prev_uv)
                    profile_actions.worker_pause_mailbox(
                        cur, cfg.imap.mailbox, 'uidvalidity_changed', fallback_actor='system:uidvalidity',
                    )
            except Exception as exc:
                log.warning(
                    "failed to supersede outbox or pause writes on UIDVALIDITY change (%s); refusing to advance cursor",
                    type(exc).__name__,
                )
                raise
        log.warning(
            "INBOX UIDVALIDITY changed (%s -> %s) for %s: superseded %d pending outbox row(s) "
            "and paused automatic IMAP writes (card_only)",
            prev_uv, uv, cfg.imap.mailbox, superseded,
        )
        store.set_uidvalidity(cfg.imap.mailbox, uv, preserve_history=True)
        return
    store.set_uidvalidity(cfg.imap.mailbox, uv)


def _final_clean_for_checked(cfg, *, decision, effective_apply_imap: bool, inv_job_id, send_notice: bool,
                             lowered: bool = False, model_verdict: str = "", hard: bool = False,
                             payment_changed: bool = False) -> bool:
    """#106: may Stage 1 stamp ``Dokimasia-Checked`` on this message right now?

    Only for a clean final verdict: IMAP writes allowed (not dark, not card_only, not
    observe-only catch-up), no Stage 2 job queued (the worker stamps it when the final
    verdict lands), and no notice sent about this mail. ``skip_review`` bypass mail never
    reaches this point.

    A clean verdict is either a plain ``none`` plan, or a soft Phase-1 review that the inline
    flag investigation (``outcome == 'verlaagd'``) already lowered to level 0 without an alert.
    The lowered path additionally requires the model itself to have said ``safe``, no hard
    signal and no payment-account change, so a rule floor, a model warning or a payment risk can
    never surface as Checked (defence in depth: the lowering producers refuse these too).
    """
    acts = getattr(cfg, "actions", None)
    action = getattr(decision, "action", "")
    lowered_clean = bool(
        lowered
        and action == "flag_only"
        and getattr(decision, "level", None) == 0
        and not getattr(decision, "alert", True)
        and model_verdict == "safe"
        and not hard
        and not payment_changed
    )
    return bool(
        getattr(acts, "mark_checked", False) is True
        and getattr(acts, "mode", "dark") not in ("dark", "card_only")
        and effective_apply_imap
        and (action == "none" or lowered_clean)
        and inv_job_id is None
        and not send_notice
    )


def _profile_guard_live(cfg, store=None):
    """Runtime circuit: every PG-backed mailbox uses the unified durable action outbox."""
    if not isinstance(store, Store):
        return False
    try:
        row = store._one(
            "SELECT to_regclass('profile_action_outbox') IS NOT NULL AS installed",
        )
        return bool(row and row['installed'])
    except Exception:
        return False


def run_once(cfg: Config, *, dry_run: bool = False) -> int:
    store = build_store(cfg)
    # De pg-ledger is gedeeld door alle mailboxen: zonder dit label is een
    # alert niet te adresseren en zou elke flush hem kunnen afleveren.
    store.mailbox = cfg.imap.mailbox
    baseline = build_baseline(cfg)
    # What the tier-3 worker concluded since the last cycle: reputation upserts plus marking
    # its escalations investigated. Read-only for the worker — this database has one writer.
    if not dry_run:
        applied = store.ingest_reputation(cfg.escalation.reputation_path)
        if applied:
            log.info("reputation: %s regel(s) toegepast", applied)
    box = Mailbox(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox, cfg.imap.password)
    box.connect()
    try:
        pilot = _profile_guard_live(cfg, store)
        if not dry_run and isinstance(store, Store) and not pilot:
            raise RuntimeError(
                "Unified action outbox schema (profile_action_outbox) is required; run python -m dokimasia.migrate"
            )
        # Human junk/hold clicks, before new mail. dark does not apply here:
        # dark governs this daemon's own automatic decisions, not a human click.
        # A dry run still changes nothing. A dead mailbox is logged, not fatal.
        if not dry_run:
            _apply_human_intents(cfg, store, box)
            if isinstance(store, Store):
                clawback.enqueue_from_investigated_escalations(store)
                clawback.drain(store, cfg, box)
                if pilot:
                    profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
                if _investigator_harness_enabled():
                    investigator_worker.drain_outbox(store, cfg, box)
                virustotal.drain_late_escalations(store, cfg, box)
        uv = box.select("INBOX", readonly=dry_run)
        _set_inbox_generation(cfg, store, uv)
        if not dry_run and cfg.actions.mode == "move":
            box.ensure_folder(cfg.folders.review)
        if not dry_run and isinstance(store, Store):
            catchup.ensure_first_start_bootstrap(store, cfg, box, uv=uv)
        last = store.last_uid(cfg.imap.mailbox)
        live_all = box.uids_since(last)
        uids = live_all[: cfg.limits.max_mails_per_cycle]
        has_live_backlog = len(live_all) > len(uids)
        _judge_backlog(cfg, store, box, uids, baseline, dry_run=dry_run, card_guard=pilot, uv=uv)
        catchup_res = {"processed": 0, "skipped": 0}
        if not dry_run and isinstance(store, Store):
            catchup.process_pending_command(store, cfg, box, uv=uv)
            if not has_live_backlog:
                catchup_res = catchup.run_catchup_slice(
                    store, cfg, box, uv=uv,
                    judge_uid_fn=lambda c_uid, *, apply_actions, suppress_push: process_uid(
                        cfg, store, box, c_uid, dry_run=False, baseline=baseline,
                        card_guard=pilot, catchup=True, uidvalidity=uv,
                        catchup_apply_actions=apply_actions, suppress_push=suppress_push,
                    ),
                    dry_run=dry_run,
                )
        if not uids and not catchup_res.get("processed"):
            print(f"niets nieuws (last_uid={last})")
        if not dry_run and pilot:
            profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
        if not dry_run and isinstance(store, Store):
            if _investigator_harness_enabled():
                investigator_worker.drain_outbox(store, cfg, box)
            virustotal.drain_late_escalations(store, cfg, box)
            if pilot:
                profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
        return 0
    finally:
        box.close()
        store.close()
        if baseline is not None:
            baseline.close()


def run_forever(cfg: Config) -> int:
    store = build_store(cfg)
    baseline = build_baseline(cfg)
    box = Mailbox(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox, cfg.imap.password)
    stop = {"flag": False}

    def _stop(*_):
        stop["flag"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    log.info("dokimasia starting: mailbox=%s mode=%s idle=%s",
             cfg.imap.mailbox, cfg.actions.mode, cfg.imap.idle)
    pilot = _profile_guard_live(cfg, store)
    if isinstance(store, Store) and not pilot:
        raise RuntimeError(
            "Unified action outbox schema (profile_action_outbox) is required; run python -m dokimasia.migrate"
        )
    backoff = 5
    monitor_enabled = (
        cfg.actions.mode != "dark"
        and bool(getattr(cfg.actions, "monitor_folder_moves", True))
    )
    behavior_stop = (
        profile_behavior.start(getattr(store, 'dsn', None), cfg.imap, cfg.folders.review, cfg=cfg)
        if monitor_enabled else None
    )
    inv_stop = inv_wake = None
    if _investigator_harness_enabled() and isinstance(store, Store):
        started = investigator_worker.start_worker(
            cfg, getattr(store, 'dsn', None), full_body_search=_imap_full_body_enabled(),
        )
        if started is not None:
            inv_stop, inv_wake, _inv_threads = started
    vt_stop = vt_wake = None
    if cfg.actions.mode != "dark" and isinstance(store, Store):
        vt_started = virustotal.start_deferred_worker(cfg, getattr(store, 'dsn', None))
        if vt_started is not None:
            vt_stop, vt_wake, _vt_thread = vt_started
    maint_stop = None
    if isinstance(store, Store):
        from . import worker_jobs as _worker_jobs
        maint_started = _worker_jobs.start_maintenance_worker(cfg, getattr(store, 'dsn', None))
        if maint_started is not None:
            maint_stop, _maint_thread = maint_started
    last_ok_log = (0.0, None, None)
    had_cycle_error = False
    last_ok_poll = 0.0
    consecutive_errors = 0
    last_error = ""
    last_error_at = 0.0
    live_uid_errors: dict[tuple[int | None, int], tuple[str, int]] = {}
    catchup_uid_errors: dict[tuple[int, int], tuple[str, int]] = {}
    was_catchup_backpressured = False
    inv_queue_watermark = investigator_worker.catchup_queue_watermark(cfg)
    health = pathlib.Path(cfg.db.health_path or (cfg.imap.db_path + ".health"))
    if health.is_file():
        try:
            prev_health = json.loads(health.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            prev_health = None
        if isinstance(prev_health, dict):
            try:
                prev_consec = int(prev_health.get("consecutive_errors") or 0)
            except (TypeError, ValueError):
                prev_consec = 0
            if prev_consec > 0:
                prev_poll = prev_health.get("last_poll")
                last_ok_poll = (
                    float(prev_poll)
                    if isinstance(prev_poll, (int, float)) and not isinstance(prev_poll, bool)
                    else 0.0
                )
                _write_health_file(health, {
                    "last_poll": int(last_ok_poll),
                    "new": 0,
                    "mode": cfg.actions.mode,
                    "telemetry_dropped": telemetry.dropped(),
                    "consecutive_errors": 0,
                    "last_error": "",
                    "last_error_at": 0,
                })
    while not stop["flag"]:
        try:
            pilot = _profile_guard_live(cfg, store)
            if behavior_stop is None and monitor_enabled and isinstance(store, Store):
                behavior_stop = profile_behavior.start(
                    getattr(store, 'dsn', None), cfg.imap, cfg.folders.review, cfg=cfg,
                )
            # The tier-3 worker answers through reputation.jsonl, so apply it on every wake —
            # not only when new mail arrives. Ingesting at cycle start alone leaves a finished
            # dossier in `queued`, and the worker then re-investigates the same mail every tick.
            try:
                if store.ingest_reputation(cfg.escalation.reputation_path):
                    log.info("reputation bijgewerkt")
            except Exception as exc:            # never let a bookkeeping read kill the loop
                log.warning("reputation inlezen mislukt: %s", exc)
            if not box.alive():
                box.connect()
                if cfg.actions.mode == "move":
                    box.ensure_folder(cfg.folders.review)
            # Human junk/hold clicks, before new mail. dark governs this daemon's
            # OWN automatic decisions, not a human click — the intent is applied
            # even when mode is dark. A dead mailbox is logged; the cycle retries.
            _apply_human_intents(cfg, store, box, investigator_wake=inv_wake)
            if isinstance(store, Store):
                clawback.enqueue_from_investigated_escalations(store)
                clawback.drain(store, cfg, box)
                if pilot:
                    profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
                if _investigator_harness_enabled():
                    investigator_worker.drain_outbox(store, cfg, box)
                virustotal.drain_late_escalations(store, cfg, box)
            uv = box.select("INBOX", readonly=False)
            _set_inbox_generation(cfg, store, uv)
            if isinstance(store, Store):
                catchup.ensure_first_start_bootstrap(store, cfg, box, uv=uv)
            last = store.last_uid(cfg.imap.mailbox)
            live_all = box.uids_since(last)
            uids = live_all[: cfg.limits.max_mails_per_cycle]
            has_live_backlog = len(live_all) > len(uids)
            _judge_backlog(cfg, store, box, uids, baseline, dry_run=False, card_guard=pilot,
                           investigator_wake=inv_wake, uid_errors=live_uid_errors, uv=uv)
            if vt_wake is not None and uids:
                vt_wake.set()
            catchup_backpressured = False
            if isinstance(store, Store):
                catchup.process_pending_command(store, cfg, box, uv=uv)
                if not has_live_backlog and not stop["flag"]:
                    catchup_bp_fn = (
                        (lambda: investigator_worker.pending_job_count(store, cfg.imap.mailbox) >= inv_queue_watermark)
                        if inv_wake is not None else None
                    )
                    catchup_res = catchup.run_catchup_slice(
                        store, cfg, box, uv=uv,
                        judge_uid_fn=lambda c_uid, *, apply_actions, suppress_push: process_uid(
                            cfg, store, box, c_uid, dry_run=False, baseline=baseline,
                            card_guard=pilot, investigator_wake=inv_wake, catchup=True, uidvalidity=uv,
                            attempt=catchup_uid_errors.get((uv, c_uid), ("", 0))[1] + 1,
                            catchup_apply_actions=apply_actions, suppress_push=suppress_push,
                        ),
                        uid_errors=catchup_uid_errors,
                        is_deterministic_fn=_is_deterministic_uid_error,
                        isolate_uid_fn=lambda c_uid, exc, *, attempts, suppress_push=False: _isolate_poison_uid(
                            cfg, store, c_uid, exc, attempts=attempts, suppress_push=suppress_push,
                            uidvalidity=uv, catchup=True,
                        ),
                        backpressure_fn=catchup_bp_fn,
                    )
                    catchup_backpressured = bool(catchup_res.get("status") == "backpressure")
                    if catchup_backpressured and not was_catchup_backpressured:
                        log.info(
                            "catchup yielding for Stage-2 queue backpressure (watermark=%d)",
                            inv_queue_watermark,
                        )
                    was_catchup_backpressured = catchup_backpressured
                    if catchup_res.get("processed") or catchup_res.get("skipped"):
                        if vt_wake is not None and catchup_res.get("processed"):
                            vt_wake.set()
                        log.info(
                            "catchup processed=%d skipped=%d status=%s",
                            catchup_res["processed"], catchup_res["skipped"], catchup_res["status"],
                        )
            if pilot:
                profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
            if isinstance(store, Store):
                if _investigator_harness_enabled():
                    investigator_worker.drain_outbox(store, cfg, box)
                virustotal.drain_late_escalations(store, cfg, box)
                if pilot:
                    profile_actions.drain(getattr(store, 'dsn', None), cfg, box)
            if isinstance(store, Store) and _sent_watch_enabled():
                try:
                    from . import sent_watch
                    sent_watch.poll_sent(store, cfg, box)
                except Exception as exc:
                    log.warning("sent_watch tick skipped (%s)", type(exc).__name__)
            # Bookkeeping only: a health file that cannot be written must never fail the cycle that
            # already classified and recorded the mail (dry-night container, 2026-11-15).
            backoff = 5
            consecutive_errors = 0
            last_error = ""
            last_error_at = 0.0
            now_poll = time.time()
            last_ok_poll = now_poll
            cur_last_uid = store.last_uid(cfg.imap.mailbox)
            _write_health_file(health, {
                "last_poll": int(now_poll),
                "new": len(uids),
                "mode": cfg.actions.mode,
                "incomplete_inspections": getattr(store, "incomplete_inspections", 0),
                "telemetry_dropped": telemetry.dropped(),
                "consecutive_errors": 0,
                "last_error": "",
                "last_error_at": 0,
            })
            if (uids or had_cycle_error or cur_last_uid != last_ok_log[1]
                    or cfg.actions.mode != last_ok_log[2] or now_poll - last_ok_log[0] >= 60.0):
                log.info("ok new=%d last_uid=%d mode=%s", len(uids), cur_last_uid, cfg.actions.mode)
                last_ok_log = (now_poll, cur_last_uid, cfg.actions.mode)
                had_cycle_error = False
            if stop["flag"]:
                break
            has_inv_work = bool(
                (inv_wake is not None and investigator_worker.has_pending_work(store, cfg.imap.mailbox))
                or (isinstance(store, Store) and virustotal.has_pending_work(store, cfg.imap.mailbox))
            )
            skip_idle, idle_s = catchup.idle_policy(
                store, cfg.imap.mailbox,
                default_idle=cfg.imap.idle_seconds,
                has_live_backlog=has_live_backlog,
                has_inv_work=has_inv_work,
                catchup_backpressured=catchup_backpressured,
            )
            if skip_idle:
                time.sleep(0.25)
            elif cfg.imap.idle:
                box.idle_wait(idle_s)      # wake on arrival; False = renew
            else:
                time.sleep(cfg.imap.poll_seconds)
        except Exception as exc:            # IMAP drop, model outage, anything
            had_cycle_error = True
            consecutive_errors += 1
            last_error = type(exc).__name__
            last_error_at = time.time()
            _write_health_file(health, {
                "last_poll": int(last_ok_poll),
                "new": 0,
                "mode": cfg.actions.mode,
                "incomplete_inspections": getattr(store, "incomplete_inspections", 0),
                "telemetry_dropped": telemetry.dropped(),
                "consecutive_errors": consecutive_errors,
                "last_error": last_error,
                "last_error_at": int(last_error_at),
            })
            log.exception("cycle failed: %s", exc)
            box.close()
            time.sleep(backoff)
            backoff = min(backoff * 2, 300)
    if behavior_stop is not None:
        behavior_stop.set()
    if inv_stop is not None:
        inv_stop.set()
    if vt_stop is not None:
        vt_stop.set()
    if maint_stop is not None:
        maint_stop.set()
    box.close()
    store.close()
    if baseline is not None:
        baseline.close()
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="AI review of one mailbox — flag and move only.")
    ap.add_argument("--config", required=True, help="path to <user>.toml")
    ap.add_argument("--once", action="store_true", help="process what is new, then exit")
    ap.add_argument("--dry-run", action="store_true", help="fetch and classify; change nothing")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    cfg = load_config(args.config)
    if args.once or args.dry_run:
        return run_once(cfg, dry_run=args.dry_run)
    return run_forever(cfg)


if __name__ == "__main__":
    sys.exit(main())
