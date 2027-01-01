"""Phase 2 (WS2D): Async Investigator Worker & Single-Writer Outbox Drainer.

Safety & isolation invariants:
- Per-mailbox read-only background worker thread(s) (`InvestigatorThread`,
  default 1, configurable via `[investigator_llm].concurrency` up to 4) inside
  each mailbox daemon: preserves strict 1-mailbox-per-process credential
  isolation with zero `deploy/compose.yaml` changes.
- Each worker thread opens its OWN dedicated read-only IMAP session (`EXAMINE`
  + `BODY.PEEK[]` ONLY — never calls any IMAP write/flag/move/expunge method,
  never sets `\\Seen`).
- Single-writer IMAP & alert mutation boundary: ALL flag/move mutations and
  delayed Decision Cards go through `dokimasia.investigator_outbox`, drained
  exclusively by the mailbox daemon's main loop (`drain_outbox`).
- `drain_outbox` preserves Dokimasia's strict mailbox invariants:
  * Never sets `\\Seen`.
  * Never overwrites human `\\Flagged`.
  * Uses `CONDSTORE` (`UNCHANGEDSINCE`) when available.
  * Never auto-routes to `Junk` / `Spam` / `Trash`.
  * Verified `UID COPY` -> Message-ID readback -> single-UID `UID EXPUNGE` into
    `AI Reviewed` only when `mode == 'move'` and message is unread & unflagged.
- Fail-closed alert guarantee: if a `hold_alert=true` or required job fails,
  exhausts attempts, or the mailbox worker genuinely stalls (no active valid
  lease and no recent progress) past `STALE_HELD_SECONDS`, a `fallback_alert`
  is automatically queued so a Phase-1 warning can never be silently dropped.
"""
from __future__ import annotations

from contextlib import contextmanager, nullcontext, suppress
from dataclasses import dataclass, field
from hashlib import sha256
import json
import logging
import math
import os
import threading
import time
from typing import Any

from psycopg2.extras import Json, RealDictCursor

from . import actions, attachment_channel, bills, clawback, decision_trace, features, imap_context, investigator, pipeline_metrics, policy, round_handoff, telemetry
from . import investigation_evidence as evidence
from .classify import Verdict
from .config import MAX_INVESTIGATOR_CONCURRENCY
from .imap_client import Mailbox
from .store import Store

log = logging.getLogger(__name__)


def _pg_json(value: Any) -> Json:
    """Serialize any JSON-like payload safely for PG jsonb (converts sets/datetimes/Decimals)."""
    return Json(
        value,
        dumps=lambda obj: json.dumps(
            obj,
            default=lambda o: sorted(o) if isinstance(o, (set, frozenset)) else str(o),
        ),
    )


@contextmanager
def _pg_tx(db):
    """Open an explicit SQL transaction even when `db.autocommit` is True (e.g. Store.db)."""
    if getattr(db, "autocommit", False):
        with db.cursor() as cur:
            cur.execute("BEGIN")
        try:
            yield
        except BaseException:
            try:
                with db.cursor() as cur:
                    cur.execute("ROLLBACK")
            except Exception:
                pass
            raise
        else:
            with db.cursor() as cur:
                cur.execute("COMMIT")
    else:
        with db:
            yield

DEFAULT_LEASE_SECONDS = 600
DEFAULT_MAX_ATTEMPTS = 2
DEFAULT_POLL_INTERVAL = 10.0
STALE_HELD_SECONDS = 900
CATCHUP_STALE_HELD_MIN_SECONDS = 3600
DEFAULT_CATCHUP_QUEUE_WATERMARK = 8
MAX_WORKER_CONCURRENCY = MAX_INVESTIGATOR_CONCURRENCY
FORBIDDEN_TARGETS = frozenset({"junk", "spam", "trash", "deleted", "deleted items", "prullenbak"})


def effective_lease_seconds(cfg) -> int:
    """Floor investigator job lease above the configured wall clock so active runs never expire."""
    inv_cfg = getattr(cfg, "investigator_llm", None)
    raw_wall = getattr(inv_cfg, "wall_clock_s", investigator.DEFAULT_WALL_CLOCK_S)
    try:
        wall_clock_s = float(raw_wall) if raw_wall is not None else investigator.DEFAULT_WALL_CLOCK_S
    except (TypeError, ValueError):
        wall_clock_s = investigator.DEFAULT_WALL_CLOCK_S
    if not math.isfinite(wall_clock_s) or wall_clock_s <= 0:
        wall_clock_s = investigator.DEFAULT_WALL_CLOCK_S
    return max(DEFAULT_LEASE_SECONDS, int(math.ceil(wall_clock_s)) + 120)


def effective_stale_held_seconds(cfg) -> int:
    """Floor stale-hold fail-closed backstop above effective_lease_seconds + 180s."""
    return max(STALE_HELD_SECONDS, effective_lease_seconds(cfg) + 180)


def effective_concurrency(cfg) -> int:
    """Resolve bounded per-mailbox Stage-2 worker concurrency (default 1, max 4)."""
    inv_cfg = getattr(cfg, "investigator_llm", None)
    raw = getattr(inv_cfg, "concurrency", 1)
    if isinstance(raw, bool) or not isinstance(raw, int):
        return 1
    return max(1, min(MAX_WORKER_CONCURRENCY, raw))


def catchup_queue_watermark(cfg) -> int:
    """Pause historical catch-up slices once pending Stage-2 jobs reach this per-mailbox depth."""
    return max(DEFAULT_CATCHUP_QUEUE_WATERMARK, effective_concurrency(cfg) * 4)


def _cap_evidence_refs(refs: Any, *, limit: int = 10) -> list[str]:
    """Deduplicate and bound evidence_refs while guaranteeing all `contract:*` refs are preserved."""
    deduped: list[str] = []
    seen: set[str] = set()
    for item in (refs or ()):
        if not isinstance(item, str):
            continue
        tok = item.strip()
        if not tok or tok in seen:
            continue
        seen.add(tok)
        deduped.append(tok)
    if len(deduped) <= limit:
        return deduped
    contract_refs = [r for r in deduped if r.startswith("contract:")]
    other_refs = [r for r in deduped if not r.startswith("contract:")]
    keep_other = max(0, limit - len(contract_refs))
    return other_refs[:keep_other] + contract_refs


@dataclass
class _RehydratedDecision:
    level: int = 0
    action: str = "none"
    route: str = ""
    colour: str = ""
    kind: str = "info"
    alert: bool = False
    reasons: list[str] = field(default_factory=list)
    bill: dict | None = None


def build_job_payload(
    *,
    facts: dict,
    auth: dict,
    signals: dict,
    verdict: Verdict,
    decision,
    links: list[dict] | None = None,
    attachments: list[str] | None = None,
    payment: dict | None = None,
    relation: dict | None = None,
    domain_relation: dict | None = None,
    identity_ctx: dict | None = None,
    thread_pivot: dict | None = None,
    style_drift: dict | None = None,
    infra_drift: dict | None = None,
    pub_intel: dict | None = None,
    rdap_young: bool = False,
    brand_verified: bool = False,
    bill_warning: str | None = None,
    refs: list[str] | None = None,
    subject_key_text: str = "",
    composite_drift: dict | None = None,
    mailbox_surprise: dict | None = None,
    ocr_link_hosts: list[str] | None = None,
    ocr_used: bool = False,
    ocr_has_text: bool = False,
    ocr_timed_out: bool = False,
    pdf_has_text: bool = False,
    link_summary: dict | None = None,
    source_folder: str = "",
    link_history=None,
    evidence_snapshot: dict | None = None,
    delivery_sha256: str | None = None,
    max_links: int | None = None,
    mailbox_profile: Any = None,
    required_investigation: bool = False,
    pre_model: dict | None = None,
    has_attachments: bool | None = None,
) -> dict[str, Any]:
    """Build a sanitized, zero-raw-body JSON snapshot of Phase-1 facts for PG storage."""
    pay = payment or {}
    link_limit = evidence.effective_link_limit(
        max_links if max_links is not None else (evidence_snapshot or {}).get("link_limit")
    )
    snapshot = evidence_snapshot or evidence.snapshot(
        signals=dict(signals, auth=auth), verdict=verdict, payment=pay, links=links,
        history=link_history, ocr_has_text=ocr_has_text, brand_verified=brand_verified,
        relation=relation, max_links=link_limit, has_attachments=has_attachments,
    )
    accounts: list[dict[str, Any]] = []
    accounts_by_iban: dict[str, dict[str, Any]] = {}
    for a in (pay.get("accounts") or ()):
        if not isinstance(a, dict):
            continue
        raw_iban = str(a.get("iban") or "")
        norm_iban = "".join(raw_iban.split()).upper()
        entry_quoted = bool(a.get("quoted"))
        entry_quote_conflict = bool(a.get("quote_conflict"))
        if norm_iban:
            existing_item = accounts_by_iban.get(norm_iban)
            if existing_item is not None:
                if entry_quoted:
                    existing_item["quoted"] = True
                if entry_quote_conflict:
                    existing_item["quote_conflict"] = True
                    existing_item["quoted"] = True
                continue
            item: dict[str, Any] = {"iban": norm_iban}
            if entry_quoted or entry_quote_conflict:
                item["quoted"] = True
            if entry_quote_conflict:
                item["quote_conflict"] = True
            accounts_by_iban[norm_iban] = item
            accounts.append(item)
        else:
            # Keep blank/malformed entries so payment_incomplete() stays fail-closed.
            accounts.append({"iban": ""})
        if len(accounts) >= evidence.PAYMENT_LIMIT:
            break
    raw_source = str(pay.get("source") or "").strip().lower()
    safe_source = raw_source if raw_source in ("received_body", "received_attachment", "received_mixed") else ""
    raw_anchor_scope = str(pay.get("anchor_scope") or "").strip().lower()
    safe_anchor_scope = raw_anchor_scope if raw_anchor_scope in ("exact_sender", "domain_sibling", "none") else ""
    safe_payment = {
        "changed": pay.get("changed") is True,
        "has_invoice_data": snapshot.get("has_invoice_data") is True,
        "anchor_status": str(pay.get("anchor_status") or ""),
        **({"anchor_scope": safe_anchor_scope} if safe_anchor_scope else {}),
        "uncertain": bool(pay.get("uncertain")),
        **(
            {"uncertain_reason": str(pay.get("uncertain_reason"))}
            if str(pay.get("uncertain_reason") or "").strip()
            else {}
        ),
        "body_truncated": bool(pay.get("body_truncated")),
        "source": safe_source,
        "anchors": list(pay.get("anchors") or ())[:evidence.PAYMENT_LIMIT],
        "observed_anchors": list(pay.get("observed_anchors") or ())[:evidence.PAYMENT_LIMIT],
        "revoked_anchors": list(pay.get("revoked_anchors") or ())[:evidence.PAYMENT_LIMIT],
        **(
            {"sibling_verified_anchors": list(pay.get("sibling_verified_anchors") or ())[:evidence.PAYMENT_LIMIT]}
            if pay.get("sibling_verified_anchors")
            else {}
        ),
        "revoked_match": bool(pay.get("revoked_match")),
        "accounts": accounts,
        # payment_deviation returns strings. Never retain a new raw identifier
        # through this secondary list after the account cap or redaction.
        "unknown_accounts": [
            {"iban": str(a.get("iban") or "")} if isinstance(a, dict) else {"iban": "".join(a.split()).upper()}
            for a in (pay.get("unknown_accounts") or ())[:evidence.PAYMENT_LIMIT]
            if isinstance(a, dict) or (isinstance(a, str) and "".join(a.split()).upper() in accounts_by_iban)
        ],
        "attachment_coverage": [
            {
                "status": str(r.get("status") or ""),
                **(
                    {"mime_bucket": str(r.get("mime_bucket"))}
                    if r.get("mime_bucket") in attachment_channel.UNSUPPORTED_BUCKETS
                    else {}
                ),
            }
            for r in (pay.get("attachment_coverage") or ())[:evidence.PAYMENT_LIMIT]
            if isinstance(r, dict)
        ],
    }
    safe_links = [
        {"href": str(item.get("href") or "")[:evidence.HREF_LIMIT],
         "host": str(item.get("host") or "")[:120],
         "anchor": str(item.get("anchor") or "")[:evidence.ANCHOR_LIMIT]}
        for item in (links or ())[:link_limit]
        if isinstance(item, dict)
    ]
    safe_sig = {
        "floor": str(signals.get("floor") or "safe"),
        "hard": bool(signals.get("hard")),
        "hard_hits": list(signals.get("hard_hits") or ())[:12],
        "hits": list(signals.get("hits") or ())[:16],
        "signal_codes": list(signals.get("signal_codes") or ())[:20],
        "raises": list(signals.get("raises") or ())[:12],
        "bulk": bool(signals.get("bulk")),
        **({"trusted_bulk": bool(signals.get("trusted_bulk"))} if "trusted_bulk" in signals else {}),
        **({"body_truncated_phase1": True} if signals.get("body_truncated_phase1") else {}),
        **({"body_deterministic_truncated": True} if signals.get("body_deterministic_truncated") else {}),
        **(
            {"body_chars_total": int(signals["body_chars_total"])}
            if type(signals.get("body_chars_total")) is int and signals["body_chars_total"] >= 0
            else {}
        ),
        **(
            {"body_omitted_parts": [
                str(p).strip().lower()[:48]
                for p in (signals.get("body_omitted_parts") or ())[:8]
                if str(p).strip()
            ]}
            if signals.get("body_omitted_parts")
            else {}
        ),
        **(
            {"bulk_esp_header": True}
            if (
                signals.get("bulk_esp_header") is True
                or str(signals.get("bulk") or "").strip().lower() in ("list-unsubscribe", "list-id", "feedback-id")
            )
            else {}
        ),
        "rspamd_caught": bool(signals.get("rspamd_caught")),
        "learned_spam": bool(signals.get("learned_spam")),
        "history_hits": int(signals.get("history_hits") or 0),
        "sent_to": int(signals.get("sent_to") or 0),
        "auth": evidence.safe_auth(auth),
        "trusted_bill": signals.get("trusted_bill") is True,
        "abused_saas_hosts": list(signals.get("abused_saas_hosts") or ())[:10],
        "qr_hosts_external": list(signals.get("qr_hosts_external") or ())[:10],
        "qr_hosts_first_party": list(signals.get("qr_hosts_first_party") or ())[:10],
        "ocr_link_hosts": [
            str(h)[:120]
            for h in (ocr_link_hosts if ocr_link_hosts is not None else (signals.get("ocr_link_hosts") or ()))[:10]
            if h
        ],
        **({"attachment_link_hosts_external": [
            str(h).strip().lower().rstrip(".")[:120]
            for h in (signals.get("attachment_link_hosts_external") or ())[:10]
            if h
        ]} if signals.get("attachment_link_hosts_external") else {}),
        **({"attachment_link_hosts_first_party": [
            str(h).strip().lower().rstrip(".")[:120]
            for h in (signals.get("attachment_link_hosts_first_party") or ())[:10]
            if h
        ]} if signals.get("attachment_link_hosts_first_party") else {}),
        "link_host_enrichment": list(signals.get("link_host_enrichment") or ())[:2],
        "link_mismatch_hosts": [
            str(h).strip().lower().rstrip(".")[:120]
            for h in (signals.get("link_mismatch_hosts") or ())[:10]
            if h
        ],
        **({"link_mismatch_reasons": [
            str(r).strip().lower()[:64]
            for r in (signals.get("link_mismatch_reasons") or ())[:12]
            if r
        ]} if signals.get("link_mismatch_reasons") else {}),
        **({"link_occurrences_incomplete": True} if signals.get("link_occurrences_incomplete") else {}),
        **({"foreign_dkim_fail_domains": [
            str(d).strip().lower().rstrip(".")[:120]
            for d in (signals.get("foreign_dkim_fail_domains") or ())[:3]
            if d
        ]} if signals.get("foreign_dkim_fail_domains") else {}),
        "facts": {
            "from_domain": str(facts.get("from_domain") or ""),
            "registrable_domain": str(facts.get("registrable_domain") or ""),
            "freemail": bool(facts.get("freemail")),
            "bulk": bool((signals.get("facts") or {}).get("bulk")),
            "abused_saas_hosts": list((signals.get("facts") or {}).get("abused_saas_hosts") or ())[:10],
        },
    }
    if signals.get("structural_dsn") is True:
        safe_sig["structural_dsn"] = True
        safe_sig["dsn_outer_clean"] = bool(signals.get("dsn_outer_clean"))
        if isinstance(signals.get("dsn_parts"), dict):
            dp = signals["dsn_parts"]
            safe_sig["dsn_parts"] = {
                "has_full_encapsulated": bool(dp.get("has_full_encapsulated")),
                "headers_only_encapsulated": bool(dp.get("headers_only_encapsulated")),
                "outer_has_non_help_links": bool(dp.get("outer_has_non_help_links")),
                "encapsulated_has_links": bool(dp.get("encapsulated_has_links")),
                "encapsulated_has_pdf": bool(dp.get("encapsulated_has_pdf")),
                "encapsulated_has_pdf_text": bool(dp.get("encapsulated_has_pdf_text")),
                "encapsulated_has_threats": bool(dp.get("encapsulated_has_threats")),
                "delivery_action": str(dp.get("delivery_action") or "")[:32],
                "delivery_status": str(dp.get("delivery_status") or "")[:16],
            }
    if isinstance(signals.get("lead_link_content_split"), dict):
        sp = signals["lead_link_content_split"]
        safe_sig["lead_link_content_split"] = {
            "lead_domain": str(sp.get("lead_domain") or "")[:120],
            "lead_count": int(sp.get("lead_count") or 0),
            "trailing_domain": str(sp.get("trailing_domain") or "")[:120],
            "trailing_count": int(sp.get("trailing_count") or 0),
            "trailing_total": int(sp.get("trailing_total") or 0),
            "trailing_share": float(sp.get("trailing_share") or 0.0),
            "auth_state": str(sp.get("auth_state") or "")[:16],
        }
    att_cov = str(signals.get("attachment_coverage_status") or "").strip().lower()
    if att_cov and att_cov != "ok":
        safe_sig["attachment_coverage_status"] = att_cov[:32]
    if signals.get("verified_apple_relay") is True:
        safe_sig["verified_apple_relay"] = True
    if signals.get("independent_reply_redirect") is True:
        safe_sig["independent_reply_redirect"] = True
    if signals.get("reviewed_provider_collision") is True:
        safe_sig["reviewed_provider_collision"] = True
    if "upgrade_evidence_bound" in signals:
        safe_sig["upgrade_evidence_bound"] = signals["upgrade_evidence_bound"] is True
    if signals.get("brand_mismatch_brands"):
        safe_sig["brand_mismatch_brands"] = [
            str(b).strip()[:80]
            for b in (signals.get("brand_mismatch_brands") or ())[:5]
            if str(b or "").strip()
        ]
    cb_obs_raw = signals.get("callback_signals_observed")
    if isinstance(cb_obs_raw, dict):
        safe_sig["callback_signals_observed"] = {
            "matched": bool(cb_obs_raw.get("matched")),
            "lure_detected": bool(cb_obs_raw.get("lure_detected")),
            "zero_external_links": bool(cb_obs_raw.get("zero_external_links")),
            "phone_count": int(cb_obs_raw.get("phone_count") or 0),
            "has_call_verb": bool(cb_obs_raw.get("has_call_verb")),
            "cue_hits": [
                str(c).strip()[:64]
                for c in (cb_obs_raw.get("cue_hits") or ())[:6]
                if str(c or "").strip()
            ],
            "suppressed_for_mature": bool(cb_obs_raw.get("suppressed_for_mature")),
        }
    if signals.get("ocr_timed_out") or ocr_timed_out:
        safe_sig["ocr_timed_out"] = True
    if signals.get("attachment_budget_exceeded"):
        safe_sig["attachment_budget_exceeded"] = True
    if signals.get("attachment_active_content"):
        safe_sig["attachment_active_content"] = [
            {"kind": str(a.get("kind") or "")[:32], "reasons": [str(r)[:64] for r in (a.get("reasons") or ())[:5]]}
            for a in (signals.get("attachment_active_content") or ())[:5]
            if isinstance(a, dict)
        ]
    safe_facts = {
        "from_addr": str(facts.get("from_addr") or ""),
        "from_domain": str(facts.get("from_domain") or ""),
        "registrable_domain": str(facts.get("registrable_domain") or ""),
        "freemail": bool(facts.get("freemail")),
        "display_name": str(facts.get("display_name") or "")[:120],
        "reply_to": str(facts.get("reply_to") or ""),
        "reply_domain": str(facts.get("reply_domain") or ""),
        "return_path_domain": str(facts.get("return_path_domain") or ""),
        "subject": str(facts.get("subject") or "")[:200],
        **({"date": str(facts.get("date") or "")[:120]} if facts.get("date") else {}),
    }
    safe_verdict = {
        "verdict": str(getattr(verdict, "verdict", "safe") or "safe"),
        "confidence": float(getattr(verdict, "confidence", 0.0) or 0.0),
        "category": str(getattr(verdict, "category", "other") or "other"),
        "reasons": list(getattr(verdict, "reasons", ()) or ())[:5],
        "asks_for": dict(getattr(verdict, "asks_for", None) or {}),
        "novelty_only": bool(getattr(verdict, "novelty_only", False)),
        "claimed_prior_encounter": bool(getattr(verdict, "claimed_prior_encounter", False)),
        "shape_requests_complete": bool(getattr(verdict, "shape_requests_complete", False)),
        "asks_for_complete": bool(getattr(verdict, "asks_for_complete", False)),
        "claimed_org": str(getattr(verdict, "claimed_org", "") or "")[:120],
        "sender_brand_fit": str(getattr(verdict, "sender_brand_fit", "unknown") or "unknown"),
        "payment_kind": str(getattr(verdict, "payment_kind", "none") or "none"),
        "payment_fields_missing": bool(getattr(verdict, "payment_fields_missing", False)),
        "payment_fields_explicit": bool(getattr(verdict, "payment_fields_explicit", False)),
        "bill": dict(getattr(verdict, "bill", None) or {}) if isinstance(getattr(verdict, "bill", None), dict) else None,
    }
    safe_decision = {
        "level": int(getattr(decision, "level", 0) or 0),
        "action": str(getattr(decision, "action", "none") or "none"),
        "route": str(getattr(decision, "route", "") or ""),
        "colour": str(getattr(decision, "colour", "") or ""),
        "kind": str(getattr(decision, "kind", "info") or "info"),
        "alert": bool(getattr(decision, "alert", False)),
        "reasons": list(getattr(decision, "reasons", ()) or ())[:8],
        "bill": dict(getattr(decision, "bill", None) or {}) if isinstance(getattr(decision, "bill", None), dict) else None,
    }
    safe_comp = None
    if isinstance(composite_drift, dict) and composite_drift.get("composite_triggered"):
        safe_comp = {
            "weak_cues": [str(c)[:60] for c in (composite_drift.get("weak_cues") or ())[:6] if c],
            "weak_count": int(composite_drift.get("weak_count") or 0),
            "composite_triggered": True,
        }
    safe_surprise = None
    if isinstance(mailbox_surprise, dict) and (
        mailbox_surprise.get("high_surprise") or mailbox_surprise.get("low_surprise_support")
    ):
        safe_surprise = {
            "high_surprise": bool(mailbox_surprise.get("high_surprise")),
            "surprise_asks": [str(a)[:40] for a in (mailbox_surprise.get("surprise_asks") or ())[:6] if a],
            "low_surprise_support": bool(mailbox_surprise.get("low_surprise_support")),
            "archetype": str(mailbox_surprise.get("archetype") or ""),
        }
    safe_pre_model: dict[str, Any] | None = None
    if isinstance(pre_model, dict):
        safe_pre_model = {
            "signal_codes": round_handoff.filter_deterministic_signal_codes(pre_model.get("signal_codes") or ()),
            "hits": round_handoff.filter_deterministic_hits(pre_model.get("hits") or ()),
            "date": str(pre_model.get("date") or "")[:120],
            "to_count": int(pre_model["to_count"]) if type(pre_model.get("to_count")) is int and pre_model["to_count"] >= 0 else 0,
            "cc_addrs": [str(c).strip().lower()[:160] for c in (pre_model.get("cc_addrs") or ())[:10] if str(c or "").strip()],
            "verified_apple_relay": pre_model.get("verified_apple_relay") is True,
        }
        pre_tp = round_handoff.sanitize_pre_model_thread_pivot(pre_model.get("thread_pivot"))
        if pre_tp:
            safe_pre_model["thread_pivot"] = pre_tp
        pre_rsp = round_handoff.compact_rspamd(
            pre_model.get("rspamd"), caught=bool(signals.get("rspamd_caught"))
        )
        if pre_rsp is not None:
            safe_pre_model["rspamd"] = pre_rsp
        raw_posture = (
            pre_model.get("sender_domain_posture")
            if isinstance(pre_model.get("sender_domain_posture"), dict)
            else signals.get("sender_domain_posture")
        )
        pre_posture = round_handoff.compact_sender_domain_posture(raw_posture)
        if pre_posture is not None:
            safe_pre_model["sender_domain_posture"] = pre_posture
            safe_sig["sender_domain_posture"] = pre_posture
    else:
        sig_posture = round_handoff.compact_sender_domain_posture(signals.get("sender_domain_posture"))
        if sig_posture is not None:
            safe_sig["sender_domain_posture"] = sig_posture
    out = {
        "version": evidence.VERSION,
        "investigation_evidence": snapshot,
        "facts": safe_facts,
        "auth": safe_sig["auth"],
        "signals": safe_sig,
        "verdict": safe_verdict,
        "decision": safe_decision,
        "links": safe_links,
        "attachments": [str(a)[:120] for a in (attachments or ())[:15]],
        "payment": safe_payment,
        "relation": dict(relation) if isinstance(relation, dict) else None,
        "domain_relation": dict(domain_relation) if isinstance(domain_relation, dict) else None,
        "identity_ctx": dict(identity_ctx) if isinstance(identity_ctx, dict) else None,
        "thread_pivot": (
            {k: v for k, v in thread_pivot.items() if not str(k).startswith("_")}
            if isinstance(thread_pivot, dict) else None
        ),
        "style_drift": dict(style_drift) if isinstance(style_drift, dict) else None,
        "infra_drift": dict(infra_drift) if isinstance(infra_drift, dict) else None,
        "composite_drift": safe_comp,
        "mailbox_surprise": safe_surprise,
        "pub_intel": dict(pub_intel) if isinstance(pub_intel, dict) else None,
        "rdap_young": bool(rdap_young),
        "brand_verified": bool(brand_verified),
        "bill_warning": bill_warning,
        "refs": [str(r)[:200] for r in imap_context._pin_root_refs(list(refs or ()), max_refs=12)],
        "subject_key_text": str(subject_key_text or "")[:120],
    }
    if safe_pre_model is not None:
        out["pre_model"] = safe_pre_model
    if delivery_sha256:
        out["delivery_sha256"] = delivery_sha256
    if required_investigation:
        out["required_investigation"] = True
    if mailbox_profile is not None:
        preset, role_desc = investigator._resolve_mailbox_profile(mailbox_profile)
        share_role, share_norms = investigator._resolve_mailbox_profile_sharing(mailbox_profile)
        reassess_mode = investigator._resolve_newsletter_payment_reassessment(mailbox_profile)
        if preset != "balanced" or role_desc or not share_role or not share_norms or reassess_mode != "enabled":
            mp_out: dict[str, Any] = {"policy_preset": preset}
            if role_desc and share_role:
                mp_out["role_description"] = role_desc
            if not share_role:
                mp_out["share_role_description"] = False
            if not share_norms:
                mp_out["share_measured_norms"] = False
            if reassess_mode != "enabled":
                mp_out["newsletter_payment_reassessment"] = reassess_mode
            out["mailbox_profile"] = mp_out
    # The capped representation must never erase a blocker in the tail.
    # Link snapshot completeness only guards `_has_external_payment_link` on payment/bill
    # emails; non-payment emails already ran full Phase-1 rule_signals on the raw message.
    incomplete_reasons: list[str] = []
    if signals.get("inspection_incomplete") or snapshot.get("inspection_incomplete") is not False:
        p1_reasons = signals.get("inspection_incomplete_reasons")
        if isinstance(p1_reasons, (list, tuple)) and p1_reasons:
            incomplete_reasons.extend(str(r) for r in p1_reasons if isinstance(r, str) and r)
        else:
            incomplete_reasons.append("phase1_incomplete")
    if evidence.payment_incomplete(pay):
        incomplete_reasons.append("payment_incomplete")
    if pay.get("body_truncated"):
        incomplete_reasons.append("payment_body_truncated")
    if len(safe_payment["unknown_accounts"]) != len(pay.get("unknown_accounts") or ()):
        incomplete_reasons.append("unknown_accounts_clipped")
    if len(signals.get("signal_codes") or ()) > len(safe_sig["signal_codes"]):
        incomplete_reasons.append("signal_codes_clipped")
    if evidence.is_payment_mail(snapshot, pay, verdict):
        if len(safe_links) != len(links or ()) or len(safe_links) != snapshot.get("links_n"):
            incomplete_reasons.append("payment_links_clipped")
        if any(
            item["href"] != original.get("href") or item["anchor"] != (original.get("anchor") or "")
            for item, original in zip(safe_links, links or ())
        ):
            incomplete_reasons.append("payment_link_text_clipped")
    if incomplete_reasons:
        out["inspection_incomplete"] = True
        out["inspection_incomplete_reasons"] = list(dict.fromkeys(incomplete_reasons))
    clean_source = str(source_folder or "").strip()[:120]
    if clean_source:
        out["source_folder"] = clean_source
    if ocr_used:
        out["ocr_used"] = True
    if ocr_has_text:
        out["ocr_has_text"] = True
    if ocr_timed_out:
        out["ocr_timed_out"] = True
    if pdf_has_text:
        out["pdf_has_text"] = True
    if isinstance(link_summary, dict) and int(link_summary.get("total") or 0) > 0:
        out["link_summary"] = {
            "total": int(link_summary.get("total") or 0),
            "unique_urls": int(link_summary.get("unique_urls") or 0),
            "content_links": int(link_summary.get("content_links") or 0),
            "footer_links": int(link_summary.get("footer_links") or 0),
            "same_sender_or_brand": int(link_summary.get("same_sender_or_brand") or 0),
            "external_content_links": int(link_summary.get("external_content_links") or 0),
            "user_hosted_saas_links": int(link_summary.get("user_hosted_saas_links") or 0),
            "sensitive_path_links": int(link_summary.get("sensitive_path_links") or 0),
            "external_content_domains": [str(d)[:120] for d in (link_summary.get("external_content_domains") or ())[:6] if d],
            "user_hosted_saas_hosts": [str(h)[:120] for h in (link_summary.get("user_hosted_saas_hosts") or ())[:5] if h],
            "ordered_external_counts": [
                {
                    "domain": str(it.get("domain") or "")[:120],
                    "count": int(it.get("count") or 0),
                    "unique": int(it.get("unique") or 0),
                    "first_pos": int(it.get("first_pos") or 0),
                }
                for it in (link_summary.get("ordered_external_counts") or ())[:8]
                if isinstance(it, dict) and it.get("domain")
            ],
            "leading_external_domains": [
                {"domain": str(it.get("domain") or "")[:120], "count": int(it.get("count") or 0)}
                for it in (link_summary.get("leading_external_domains") or ())[:2]
                if isinstance(it, dict) and it.get("domain")
            ],
            "trailing_dominant_domain": str(link_summary.get("trailing_dominant_domain") or "")[:120],
            "trailing_dominant_share": float(link_summary.get("trailing_dominant_share") or 0.0),
            "trailing_link_count": int(link_summary.get("trailing_link_count") or 0),
        }
    if has_attachments is not None:
        out["has_attachments"] = bool(has_attachments)
    elif type(snapshot.get("has_attachments")) is bool:
        out["has_attachments"] = snapshot["has_attachments"]
    return out


def _rehydrate_verdict(raw: dict | None) -> Verdict:
    v = raw or {}
    return Verdict(
        verdict=str(v.get("verdict") or "safe"),
        confidence=float(v.get("confidence") or 0.0),
        category=str(v.get("category") or "other"),
        reasons=list(v.get("reasons") or ()),
        asks_for=dict(v.get("asks_for") or {}),
        bill=v.get("bill") if isinstance(v.get("bill"), dict) else None,
        novelty_only=bool(v.get("novelty_only")),
        claimed_prior_encounter=bool(v.get("claimed_prior_encounter")),
        shape_requests_complete=v.get("shape_requests_complete") is True,
        asks_for_complete=v.get("asks_for_complete") is True,
        claimed_org=str(v.get("claimed_org") or ""),
        sender_brand_fit=str(v.get("sender_brand_fit") or "unknown"),
        payment_kind=str(v.get("payment_kind") or "none"),
        payment_fields_missing=bool(v.get("payment_fields_missing")),
        payment_fields_explicit=v.get("payment_fields_explicit") is True,
    )


def _rehydrate_decision(raw: dict | None) -> _RehydratedDecision:
    d = raw or {}
    return _RehydratedDecision(
        level=int(d.get("level") or 0),
        action=str(d.get("action") or "none"),
        route=str(d.get("route") or ""),
        colour=str(d.get("colour") or ""),
        kind=str(d.get("kind") or "info"),
        alert=bool(d.get("alert")),
        reasons=list(d.get("reasons") or ()),
        bill=d.get("bill") if isinstance(d.get("bill"), dict) else None,
    )


def _first_col(row) -> Any:
    """Read the first column from either a tuple cursor row or a RealDictRow."""
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0]


def can_enqueue(store, mailbox: str) -> int:
    """Return positive INBOX uidvalidity iff `dokimasia.investigator_job` exists and is writable."""
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return 0
    try:
        uv = store.uidvalidity(mailbox)
        if not uv or int(uv) <= 0:
            return 0
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if not _first_col(cur.fetchone()):
                return 0
        return int(uv)
    except Exception:
        return 0


def has_pending_work(store, mailbox: str) -> bool:
    """Return True if this mailbox has any active investigator_job or queued outbox row."""
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return False
    mb = mailbox.strip().lower()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if not _first_col(cur.fetchone()):
                return False
            cur.execute(
                """SELECT (EXISTS (
                    SELECT 1 FROM dokimasia.investigator_job
                    WHERE mailbox = %s AND status IN ('queued', 'running')
                ) OR EXISTS (
                    SELECT 1 FROM dokimasia.investigator_outbox
                    WHERE mailbox = %s AND status = 'queued'
                )) AS pending""",
                (mb, mb),
            )
            return bool(_first_col(cur.fetchone()))
    except Exception:
        return False


def pending_job_count(store, mailbox: str) -> int:
    """Return the count of queued/running Stage-2 investigator jobs for this mailbox."""
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return 0
    mb = mailbox.strip().lower()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if not _first_col(cur.fetchone()):
                return 0
            cur.execute(
                """SELECT count(*)::int FROM dokimasia.investigator_job
                WHERE mailbox = %s AND status IN ('queued', 'running')""",
                (mb,),
            )
            val = _first_col(cur.fetchone())
            return int(val or 0)
    except Exception:
        return 0


def enqueue_job(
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
    payload: dict[str, Any],
    in_transaction: bool = False,
) -> int | None:
    """Idempotently enqueue an async investigation job. Returns job_id or None."""
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not mailbox or uidvalidity <= 0 or uid <= 0:
        return None

    def _run(cur) -> int | None:
        cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
        if not _first_col(cur.fetchone()):
            return None
        cur.execute(
            """INSERT INTO dokimasia.investigator_job
                (mailbox, uidvalidity, uid, message_id, gate_reasons,
                 phase1_level, phase1_verdict, phase1_confidence, hold_alert, payload)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (mailbox, uidvalidity, uid) DO NOTHING
            RETURNING job_id""",
            (
                mailbox.strip().lower(),
                int(uidvalidity),
                int(uid),
                (message_id or "").strip(),
                list(gate_reasons or ()),
                int(phase1_level),
                str(phase1_verdict or "safe"),
                round(max(0.0, min(1.0, float(phase1_confidence or 0.0))), 4),
                bool(hold_alert),
                _pg_json(payload or {}),
            ),
        )
        val = _first_col(cur.fetchone())
        return int(val) if val is not None else None

    try:
        if in_transaction:
            with db.cursor() as cur:
                cur.execute("SAVEPOINT investigator_enqueue")
                try:
                    job_id = _run(cur)
                except Exception:
                    cur.execute("ROLLBACK TO SAVEPOINT investigator_enqueue")
                    cur.execute("RELEASE SAVEPOINT investigator_enqueue")
                    raise
                cur.execute("RELEASE SAVEPOINT investigator_enqueue")
                return job_id
        with db, db.cursor() as cur:
            return _run(cur)
    except Exception as exc:
        log.warning("investigator_job enqueue unavailable (%s)", type(exc).__name__)
        return None


def _valid_sha256(value: Any) -> str:
    s = str(value or "").strip().lower()
    if len(s) == 64 and all(ch in "0123456789abcdef" for ch in s):
        return s
    return ""


def _delivery_has_durable_warning(cur, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """True when this exact delivery already has a persisted decision card row."""
    mb = (mailbox or "").strip().lower()
    if not mb:
        return False
    source_id = f"{int(uidvalidity)}:{int(uid)}"
    try:
        cur.execute("SAVEPOINT sp_durable_warn")
        cur.execute("SELECT to_regclass('dokimasia.decision') IS NOT NULL AS ok")
        if _first_col(cur.fetchone()) is True:
            cur.execute(
                """SELECT 1 FROM dokimasia.decision
                   WHERE lower(mailbox) = %s
                     AND kind = 'mail'
                     AND source_id = %s
                   LIMIT 1""",
                (mb, source_id),
            )
            if cur.fetchone() is not None:
                cur.execute("RELEASE SAVEPOINT sp_durable_warn")
                return True
        cur.execute("RELEASE SAVEPOINT sp_durable_warn")
        return False
    except Exception:
        with suppress(Exception):
            cur.execute("ROLLBACK TO SAVEPOINT sp_durable_warn")
            cur.execute("RELEASE SAVEPOINT sp_durable_warn")
        return False


def _delivery_has_hard_evidence(cur, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """Recheck current persisted mail evidence for hard floors or level>=2 escalation."""
    mb = (mailbox or "").strip().lower()
    if not mb:
        return False
    try:
        cur.execute("SAVEPOINT sp_current_hard")
        cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
        if _first_col(cur.fetchone()) is True:
            cur.execute(
                """SELECT decision_evidence
                   FROM dokimasia.mail
                   WHERE lower(mailbox) = %s
                     AND uidvalidity = %s
                     AND uid = %s
                   LIMIT 1""",
                (mb, int(uidvalidity), int(uid)),
            )
            row = cur.fetchone()
            ev = (
                row.get("decision_evidence")
                if isinstance(row, dict)
                else (row[0] if row else None)
            )
            if isinstance(ev, str):
                with suppress(Exception):
                    ev = json.loads(ev)
            if isinstance(ev, dict):
                eff_level = int(ev.get("effective_level") or 0)
                if eff_level >= 2 or ev.get("hard") or ev.get("hard_hits"):
                    cur.execute("RELEASE SAVEPOINT sp_current_hard")
                    return True
                sig = ev.get("signals")
                if isinstance(sig, dict) and (sig.get("hard") or sig.get("hard_hits")):
                    cur.execute("RELEASE SAVEPOINT sp_current_hard")
                    return True
        cur.execute("RELEASE SAVEPOINT sp_current_hard")
        return False
    except Exception:
        with suppress(Exception):
            cur.execute("ROLLBACK TO SAVEPOINT sp_current_hard")
            cur.execute("RELEASE SAVEPOINT sp_current_hard")
        return False


def _has_confirmed_removal_proof(
    cur,
    mailbox: str,
    uidvalidity: int,
    uid: int,
    *,
    delivery_sha256: str = "",
) -> tuple[bool, str]:
    """True iff this exact delivery has a reconciled terminal removal receipt (e.g. spam_to_junk without restore)."""
    mb = (mailbox or "").strip().lower()
    if not mb:
        return False, ""
    digest = _valid_sha256(delivery_sha256)
    try:
        cur.execute("SAVEPOINT sp_confirmed_removal")
        cur.execute(
            """SELECT (to_regclass('dokimasia.profile_action_outbox') IS NOT NULL
                       AND to_regclass('dokimasia.profile_action_receipt') IS NOT NULL) AS ok"""
        )
        if _first_col(cur.fetchone()) is not True:
            cur.execute("RELEASE SAVEPOINT sp_confirmed_removal")
            return False, ""
        cur.execute("SELECT to_regclass('dokimasia.profile_action_receipt_effective') IS NOT NULL AS ok")
        use_effective = _first_col(cur.fetchone()) is True
        receipt_rel = (
            "dokimasia.profile_action_receipt_effective"
            if use_effective
            else "dokimasia.profile_action_receipt"
        )
        params: list[Any] = [mb, int(uidvalidity), int(uid)]
        if digest:
            binding_clause = "AND lower(coalesce(o.manual_digest, '')) = %s"
            params.append(digest)
        else:
            binding_clause = "AND o.manual_folder = 'INBOX'"
        cur.execute(
            f"""SELECT 1
                FROM dokimasia.profile_action_outbox o
                JOIN {receipt_rel} r
                  ON r.action_id = o.action_id
               WHERE lower(o.mailbox) = %s
                 AND o.version = 'profile_manual_v1'
                 AND o.effective_action = 'spam_to_junk'
                 AND o.manual_uidvalidity = %s
                 AND o.manual_uid = %s
                 {binding_clause}
                 AND r.status = 'succeeded'
                 AND NOT EXISTS (
                     SELECT 1
                       FROM dokimasia.profile_action_outbox rx
                       LEFT JOIN {receipt_rel} rr
                         ON rr.action_id = rx.action_id
                      WHERE lower(rx.mailbox) = lower(o.mailbox)
                        AND rx.effective_action = 'restore_inbox'
                        AND rx.original_action_id = o.action_id
                        AND (
                            rx.status NOT IN ('failed', 'no_effect')
                            OR rr.status = 'succeeded'
                        )
                 )
               LIMIT 1""",
            tuple(params),
        )
        found = cur.fetchone() is not None
        cur.execute("RELEASE SAVEPOINT sp_confirmed_removal")
        return (True, "spam_to_junk_receipt") if found else (False, "")
    except Exception:
        with suppress(Exception):
            cur.execute("ROLLBACK TO SAVEPOINT sp_confirmed_removal")
            cur.execute("RELEASE SAVEPOINT sp_confirmed_removal")
        return False, ""


def _can_suppress_soft_unavailable(
    job: dict,
    handoff,
    *,
    confirmed_removal: bool,
    current_hard: bool = False,
) -> bool:
    """Strict fail-closed predicate for suppressing fallback_alert when a mail is confirmed removed.

    Applies ONLY to ordinary automatic soft level=1 (`phase1_review`-only) deliveries with
    verified removal proof, zero hard signals, zero incomplete inspection, and zero safety vetoes.
    """
    if not confirmed_removal or current_hard:
        return False
    if _trigger(job) != "automatic":
        return False
    if int(job.get("phase1_level") or 0) != 1:
        return False
    if getattr(handoff, "corrupt_version", False):
        return False
    gate_set = {str(r).strip() for r in (job.get("gate_reasons") or ()) if str(r).strip()}
    if gate_set != {"phase1_review"}:
        return False
    adj = getattr(handoff, "adjudication", None)
    sig = adj.signals if (adj is not None and isinstance(adj.signals, dict)) else {}
    if (
        sig.get("hard")
        or sig.get("hard_hits")
        or sig.get("inspection_incomplete")
        or sig.get("body_truncated_phase1")
        or sig.get("body_deterministic_truncated")
    ):
        return False
    pay = adj.payment if (adj is not None and isinstance(adj.payment, dict)) else {}
    if pay.get("changed"):
        return False
    return True


def _enqueue_fallback_outbox(
    cur,
    job: dict,
    reason: str,
    *,
    force_high_risk: bool = False,
) -> bool | None:
    """Ensure a held Phase-1 warning, required investigation, or unprotected high-risk mail is NEVER dropped."""
    payload = job.get("payload") if isinstance(job.get("payload"), dict) else {}
    is_required = bool(payload.get("required_investigation"))
    if not job.get("hold_alert") and not is_required and not force_high_risk:
        return None
    phase1_level = int(job.get("phase1_level") or 0)
    if phase1_level < 1 and not is_required and not force_high_risk:
        return None
    target_level = max(1, phase1_level)
    action, colour = investigator.LEVEL_ACTION_COLOUR.get(target_level, ("flag_only", "orange"))
    p1_reasons = list((payload.get("decision") or {}).get("reasons") or ())
    if not p1_reasons and job.get("gate_reasons"):
        p1_reasons = [str(r) for r in (job.get("gate_reasons") or ()) if r]
    cur.execute(
        """INSERT INTO dokimasia.investigator_outbox
            (job_id, mailbox, uidvalidity, uid, message_id, outcome,
             target_level, target_action, target_colour, summary, reasons)
        VALUES (%s, %s, %s, %s, %s, 'fallback_alert', %s, %s, %s, %s, %s)
        ON CONFLICT (job_id) DO NOTHING""",
        (
            int(job["job_id"]),
            job["mailbox"],
            int(job["uidvalidity"]),
            int(job["uid"]),
            str(job.get("message_id") or ""),
            target_level,
            action,
            colour,
            f"Deep investigation unavailable ({reason}); human review required.",
            p1_reasons[:5],
        ),
    )

    return cur.rowcount == 1


def _record_recovery(db, job, trigger, outcome):
    # Record only committed recovery decisions, independently of the abandoned run.
    with telemetry.run(
        db, job["mailbox"], job["uidvalidity"], job["uid"], kind="recovery", trigger=trigger,
        job_id=job["job_id"], attempt=job["attempts"] or None,
    ) as run:
        telemetry.event("lease_recovery", outcome, 0, hold_alert=job["hold_alert"], retry=outcome == "retry")
        inserted = job.get("fallback_inserted")
        decision_trace.transition("investigation_retry" if outcome == "retry" else "investigation_dispatch",
                                  "outbox_conflict" if inserted is False else trigger,
                                  held=job["hold_alert"], level=job.get("phase1_level"),
                                  queued=outcome == "retry" or inserted is True)
        run.finish(outcome)


def recover_expired_leases(db, mailbox: str, *, max_attempts: int = DEFAULT_MAX_ATTEMPTS) -> int:
    """Atomically requeue expired leases or fail exhausted jobs with a fallback_alert."""
    mb = mailbox.strip().lower()
    with _pg_tx(db), db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return 0
        # Exhausted leases -> failed + fallback_alert.
        cur.execute(
            """UPDATE dokimasia.investigator_job
            SET status = 'failed', lease_until = NULL,
                error_detail = 'lease_expired', finished_at = now()
            WHERE mailbox = %s AND status = 'running' AND lease_until < now()
              AND attempts >= %s
            RETURNING *""",
            (mb, int(max_attempts)),
        )
        failed = cur.fetchall()
        for job in failed:
            job["fallback_inserted"] = _enqueue_fallback_outbox(cur, dict(job), "lease_expired")
        # Retryable leases -> queued.
        cur.execute(
            """UPDATE dokimasia.investigator_job
            SET status = 'queued', lease_until = NULL, error_detail = 'lease_requeued'
            WHERE mailbox = %s AND status = 'running' AND lease_until < now()
              AND attempts < %s
            RETURNING job_id, mailbox, uidvalidity, uid, attempts, hold_alert""",
            (mb, int(max_attempts)),
        )
        requeued = cur.fetchall()
    for job in failed:
        _record_recovery(db, job, "lease_expired", "failed")
    for job in requeued:
        _record_recovery(db, job, "lease_expired", "retry")
    return len(failed) + len(requeued)


def expire_stale_held_jobs(
    store,
    mailbox: str,
    *,
    max_age_s: int = STALE_HELD_SECONDS,
    catchup_max_age_s: int | None = None,
) -> int:
    """Fail-closed backstop: expire held/required jobs only when the mailbox worker is actually stalled.

    Healthy backlogs (an active running lease with ``lease_until > now()`` or recent job
    completion/failure progress) must never be expired due to queue wait time, and actively
    running jobs with valid leases are never expired mid-flight. Historical catch-up jobs use a
    longer true-stall window (``catchup_max_age_s``, default ``max(4 * max_age_s, 3600)``).
    """
    db = getattr(store, "db", None)
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return 0
    mb = mailbox.strip().lower()
    live_age_s = max(1, int(max_age_s))
    catchup_age_s = (
        max(live_age_s, int(catchup_max_age_s))
        if catchup_max_age_s is not None
        else max(live_age_s * 4, CATCHUP_STALE_HELD_MIN_SECONDS)
    )
    expired_n = 0
    try:
        with _pg_tx(db), db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if not cur.fetchone()["ok"]:
                return 0
            cur.execute(
                """SELECT EXISTS (
                    SELECT 1 FROM dokimasia.investigator_job
                    WHERE mailbox = %s
                      AND status IN ('queued', 'running')
                      AND (hold_alert = true OR COALESCE(payload->>'required_investigation', 'false') = 'true')
                ) AS has_candidates""",
                (mb,),
            )
            if not cur.fetchone()["has_candidates"]:
                return 0
            cur.execute(
                """WITH liveness AS (
                    SELECT
                        EXISTS (
                            SELECT 1 FROM dokimasia.investigator_job
                            WHERE mailbox = %s
                              AND status = 'running'
                              AND lease_until IS NOT NULL
                              AND lease_until > now()
                        ) AS has_active_lease,
                        EXISTS (
                            SELECT 1 FROM dokimasia.investigator_job
                            WHERE mailbox = %s
                              AND status IN ('completed', 'failed')
                              AND finished_at IS NOT NULL
                              AND finished_at > now() - (%s || ' seconds')::interval
                        ) AS recent_live_progress,
                        EXISTS (
                            SELECT 1 FROM dokimasia.investigator_job
                            WHERE mailbox = %s
                              AND status IN ('completed', 'failed')
                              AND finished_at IS NOT NULL
                              AND finished_at > now() - (%s || ' seconds')::interval
                        ) AS recent_catchup_progress
                )
                UPDATE dokimasia.investigator_job j
                SET status = 'expired', lease_until = NULL,
                    error_detail = 'stale_hold_timeout', finished_at = now()
                FROM liveness l
                WHERE j.mailbox = %s
                  AND NOT l.has_active_lease
                  AND (j.hold_alert = true OR COALESCE(j.payload->>'required_investigation', 'false') = 'true')
                  AND (
                      j.status = 'queued'
                      OR (j.status = 'running' AND (j.lease_until IS NULL OR j.lease_until <= now()))
                  )
                  AND (
                      (
                          COALESCE(j.payload->>'catchup', 'false') <> 'true'
                          AND NOT l.recent_live_progress
                          AND j.created_at < now() - (%s || ' seconds')::interval
                      )
                      OR (
                          COALESCE(j.payload->>'catchup', 'false') = 'true'
                          AND NOT l.recent_catchup_progress
                          AND j.created_at < now() - (%s || ' seconds')::interval
                      )
                  )
                RETURNING j.*""",
                (mb, mb, live_age_s, mb, catchup_age_s, mb, live_age_s, catchup_age_s),
            )
            expired = cur.fetchall()
            for job in expired:
                expired_n += 1
                job["fallback_inserted"] = _enqueue_fallback_outbox(cur, dict(job), "stale_hold_timeout")
        for job in expired:
            _record_recovery(db, job, "stale_hold", "expired")
    except Exception as exc:
        log.warning("stale held investigator sweep unavailable (%s)", type(exc).__name__)
    return expired_n


def _release_unstarted_claim(db, job_id: int, claimed_attempt: int) -> bool:
    """Release a freshly claimed job back to queued when IMAP connect fails before execution starts.

    Prevents failing worker threads from stranding Priority-0 jobs under phantom active leases
    that would block sibling workers and mask fail-closed stale-hold expiration.
    """
    try:
        with _pg_tx(db), db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
            if _first_col(cur.fetchone()) is not True:
                return False
            cur.execute(
                """UPDATE dokimasia.investigator_job
                SET status = 'queued',
                    attempts = GREATEST(0, attempts - 1),
                    lease_until = NULL
                WHERE job_id = %s
                  AND status = 'running'
                  AND attempts = %s""",
                (int(job_id), int(claimed_attempt)),
            )
            return cur.rowcount == 1
    except Exception as exc:
        log.warning("failed to release unstarted investigator claim #%s (%s)", job_id, type(exc).__name__)
        return False


def claim_next_job(
    db, mailbox: str, *, lease_seconds: int = DEFAULT_LEASE_SECONDS, max_attempts: int = DEFAULT_MAX_ATTEMPTS
) -> dict | None:
    """Atomically claim one queued investigation job using priority-ordered FOR UPDATE SKIP LOCKED."""
    recover_expired_leases(db, mailbox, max_attempts=max_attempts)
    with db, db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
        if not cur.fetchone()["ok"]:
            return None
        cur.execute(
            """WITH picked AS (
                SELECT job_id
                FROM dokimasia.investigator_job
                WHERE mailbox = %s AND status = 'queued' AND attempts < %s
                ORDER BY
                    CASE
                        WHEN 'human_requested' = ANY(gate_reasons)
                             OR (
                                 COALESCE(payload->>'catchup', 'false') <> 'true'
                                 AND (hold_alert = true OR COALESCE(payload->>'required_investigation', 'false') = 'true')
                             )
                            THEN 0
                        WHEN COALESCE(payload->>'catchup', 'false') <> 'true'
                            THEN 1
                        WHEN hold_alert = true OR COALESCE(payload->>'required_investigation', 'false') = 'true'
                            THEN 2
                        ELSE 3
                    END ASC,
                    created_at ASC,
                    job_id ASC
                LIMIT 1
                FOR UPDATE SKIP LOCKED
            )
            UPDATE dokimasia.investigator_job j
            SET status = 'running',
                attempts = j.attempts + 1,
                lease_until = now() + (%s || ' seconds')::interval
            FROM picked
            WHERE j.job_id = picked.job_id
            RETURNING j.*, CASE WHEN j.attempts = 1 THEN
                (EXTRACT(EPOCH FROM (now() - j.created_at)) * 1000)::bigint END AS queue_ms""",
            (mailbox.strip().lower(), int(max_attempts), int(lease_seconds)),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def _is_missing_uid_error(exc: Exception) -> bool:
    """True only for missing-UID/empty-FETCH errors (never network or IMAP abort errors)."""
    return isinstance(exc, RuntimeError) and "returned no body" in str(exc).lower()


def _configured_spam_folders(cfg, box=None) -> frozenset[str]:
    out: set[str] = set()
    raw_spam = str(getattr(getattr(cfg, "folders", None), "spam", "") or "").strip()
    if not raw_spam:
        return frozenset()
    if raw_spam.lower() != "auto":
        out.add(raw_spam.lower())
        return frozenset(out)
    resolve_fn = getattr(box, "resolve_spam_folder", None) if box is not None else None
    if callable(resolve_fn):
        try:
            resolved = str(resolve_fn(raw_spam) or "").strip()
            if resolved:
                out.add(resolved.lower())
        except Exception:
            pass
    return frozenset(out)


def _is_forbidden_readonly_folder(
    box,
    folder: str,
    *,
    extra_forbidden: frozenset[str] | set[str] | tuple[str, ...] = (),
) -> bool:
    clean = (folder or "").strip().strip('"').strip()
    if not clean:
        return True
    low = clean.lower()
    norm_extra = {
        str(f).strip().strip('"').strip().lower()
        for f in extra_forbidden
        if str(f or "").strip().strip('"').strip()
    }
    if low in FORBIDDEN_TARGETS or any(
        low == f or low.startswith(f + "/") or low.startswith(f + ".")
        for f in norm_extra
    ):
        return True
    return (
        imap_context.is_forbidden_folder(clean, box=box)
        or imap_context.is_draft_folder(clean, box=box)
        or imap_context.is_nonselectable_folder(clean, box=box)
    )


def _search_folder_by_mid_readonly(
    box,
    folder: str,
    expected_mid: str,
    *,
    extra_forbidden: frozenset[str] | set[str] | tuple[str, ...] = (),
    expected_sha256: str = "",
    require_digest: bool = False,
    context_exclude: tuple[str, ...] = (),
    apply_context_exclude: bool = False,
    status_out: dict[str, Any] | None = None,
) -> bytes | None:
    """Strictly read-only EXAMINE + Message-ID search + BODY.PEEK[] in a non-INBOX folder."""
    clean = (folder or "").strip()
    if not clean or clean.upper() == "INBOX" or not expected_mid:
        return None
    if _is_forbidden_readonly_folder(box, clean, extra_forbidden=extra_forbidden):
        return None
    if apply_context_exclude and context_exclude and imap_context.folder_matches_exclude(clean, context_exclude):
        return None
    expected_digest = _valid_sha256(expected_sha256)
    if require_digest and not expected_digest:
        if status_out is not None:
            status_out["missing_digest"] = True
        return None
    expected_norm = (imap_context._normalize_mid(expected_mid) or expected_mid).strip().lower()
    if not expected_norm:
        return None
    try:
        box.select(clean, readonly=True)
    except RuntimeError:
        return None
    except Exception:
        if status_out is not None:
            status_out["inconclusive"] = True
            status_out["reason"] = "select_error"
        return None

    uids: list[int] = []
    search_fn = getattr(box, "search_mid", None)
    if callable(search_fn):
        try:
            raw_uids = search_fn(expected_mid.strip())
            uids = sorted({int(u) for u in (raw_uids or ()) if int(u) > 0})
        except Exception:
            if status_out is not None:
                status_out["inconclusive"] = True
                status_out["reason"] = "search_error"
            return None
    else:
        conn = getattr(box, "conn", None)
        uid_fn = getattr(conn, "uid", None)
        if not callable(uid_fn):
            return None
        norm_mid = imap_context._normalize_mid(expected_mid) or expected_mid.strip()
        quoted = imap_context._imap_quote(norm_mid)
        if not quoted:
            return None
        try:
            typ, data = uid_fn("SEARCH", None, "HEADER", "Message-ID", quoted)
            if typ != "OK":
                if status_out is not None:
                    status_out["inconclusive"] = True
                    status_out["reason"] = "search_failed"
                return None
            uids = imap_context._parse_uid_list(data)
            if not uids:
                bare = imap_context._clean_imap_term(norm_mid, max_len=120)
                if bare and " " not in bare and bare != quoted:
                    typ2, data2 = uid_fn("SEARCH", None, "HEADER", "Message-ID", bare)
                    if typ2 == "OK":
                        uids = imap_context._parse_uid_list(data2)
        except Exception:
            if status_out is not None:
                status_out["inconclusive"] = True
                status_out["reason"] = "search_error"
            return None

    for cand_uid in reversed(uids[-5:]):
        if apply_context_exclude:
            if imap_context._uid_excluded_on_all_mail(
                box,
                clean,
                cand_uid,
                context_exclude,
                allow_quarantine=True,
            ):
                continue
        try:
            raw = box.fetch_raw(cand_uid)
        except Exception as exc:
            if _is_missing_uid_error(exc):
                continue
            if status_out is not None:
                status_out["inconclusive"] = True
                status_out["reason"] = "fetch_error"
            raise
        if not raw:
            continue
        try:
            msg = features.parse_message(raw)
            actual_raw = str(msg.get("Message-ID") or "").strip()
            actual_norm = (imap_context._normalize_mid(actual_raw) or actual_raw).strip().lower()
            if not actual_norm or actual_norm != expected_norm:
                continue
        except Exception:
            continue
        if expected_digest:
            if sha256(raw).hexdigest().lower() != expected_digest:
                if status_out is not None:
                    status_out["digest_mismatch_skipped"] = True
                continue
        return raw
    return None


def _fetch_raw_peek_readonly(
    box,
    uidvalidity: int,
    uid: int,
    expected_mid: str,
    *,
    source_folder: str = "",
    fallback_folders: tuple[str, ...] = (),
    archive_and_extra_folders: tuple[str, ...] = (),
    extra_forbidden: frozenset[str] | set[str] | tuple[str, ...] = (),
    expected_sha256: str = "",
    context_exclude: tuple[str, ...] = (),
    details: dict[str, Any] | None = None,
) -> bytes | None:
    """Strictly read-only EXAMINE + BODY.PEEK[] fetch across INBOX, quarantine, Archive, and extras."""
    if box is None:
        if details is not None:
            details.update({
                "outcome": "inconclusive",
                "inbox_present": None,
                "found_folder": "",
                "found_kind": "",
                "reason": "no_box",
            })
        return None

    expected_digest = _valid_sha256(expected_sha256)
    selected_non_inbox = False
    inbox_checked = False
    inbox_present: bool | None = None
    inconclusive = False
    inconcl_reason = ""
    found_folder = ""
    found_kind = ""

    def _peek_inbox() -> bytes | None:
        nonlocal selected_non_inbox, inbox_checked, inbox_present, inconclusive, inconcl_reason
        uv = box.select("INBOX", readonly=True)
        selected_non_inbox = False
        inbox_checked = True
        if uv and uidvalidity and int(uv) != int(uidvalidity):
            inconclusive = True
            inconcl_reason = "uidvalidity_mismatch"
            inbox_present = None
            return None
        try:
            raw_bytes = box.fetch_raw(uid)
        except Exception as exc:
            if _is_missing_uid_error(exc):
                inbox_present = False
                return None
            inconclusive = True
            inconcl_reason = "inbox_fetch_error"
            raise
        if not raw_bytes:
            inbox_present = False
            return None
        if expected_mid:
            expected_norm = (imap_context._normalize_mid(expected_mid) or expected_mid).strip().lower()
            try:
                msg = features.parse_message(raw_bytes)
                actual_raw = str(msg.get("Message-ID") or "").strip()
                actual_norm = (imap_context._normalize_mid(actual_raw) or actual_raw).strip().lower()
                if not actual_norm or actual_norm != expected_norm:
                    inbox_present = False
                    return None
            except Exception:
                inconclusive = True
                inconcl_reason = "parse_error"
                return None
        if expected_digest and sha256(raw_bytes).hexdigest().lower() != expected_digest:
            inbox_present = False
            return None
        inbox_present = True
        return raw_bytes

    def _search_non_inbox(
        folder: str,
        *,
        require_digest: bool,
        apply_context_exclude: bool,
    ) -> bytes | None:
        nonlocal selected_non_inbox, inconclusive, inconcl_reason
        selected_non_inbox = True
        st: dict[str, Any] = {}
        res = _search_folder_by_mid_readonly(
            box,
            folder,
            expected_mid,
            extra_forbidden=extra_forbidden,
            expected_sha256=expected_digest,
            require_digest=require_digest,
            context_exclude=context_exclude,
            apply_context_exclude=apply_context_exclude,
            status_out=st,
        )
        if st.get("inconclusive") and not inconclusive:
            inconclusive = True
            inconcl_reason = str(st.get("reason") or "search_error")
        return res

    src_clean = (source_folder or "").strip()
    src_is_non_inbox = bool(src_clean and src_clean.upper() != "INBOX")
    known_quarantine_low = {
        f.strip().lower()
        for f in (
            *fallback_folders,
            policy.DEFAULT_QUARANTINE_FOLDER,
            *policy.KNOWN_QUARANTINE_FOLDERS,
        )
        if str(f or "").strip()
    }
    src_is_quarantine = bool(src_is_non_inbox and src_clean.lower() in known_quarantine_low)

    quarantine_candidates: list[str] = []
    seen_low: set[str] = set()
    for folder in fallback_folders:
        clean = (folder or "").strip()
        if not clean or clean.upper() == "INBOX":
            continue
        low = clean.lower()
        if low in seen_low or _is_forbidden_readonly_folder(box, clean, extra_forbidden=extra_forbidden):
            continue
        seen_low.add(low)
        quarantine_candidates.append(clean)

    moved_candidates: list[str] = []
    for folder in archive_and_extra_folders:
        clean = (folder or "").strip()
        if not clean or clean.upper() == "INBOX":
            continue
        low = clean.lower()
        if low in seen_low or _is_forbidden_readonly_folder(box, clean, extra_forbidden=extra_forbidden):
            continue
        if context_exclude and imap_context.folder_matches_exclude(clean, context_exclude):
            continue
        seen_low.add(low)
        moved_candidates.append(clean)

    raw: bytes | None = None
    try:
        if src_is_non_inbox and expected_mid:
            if not _is_forbidden_readonly_folder(box, src_clean, extra_forbidden=extra_forbidden):
                raw = _search_non_inbox(
                    src_clean,
                    require_digest=not src_is_quarantine,
                    apply_context_exclude=not src_is_quarantine,
                )
                if raw is not None:
                    found_folder = src_clean
                    found_kind = "quarantine" if src_is_quarantine else "archive_or_custom"
            if raw is None:
                raw = _peek_inbox()
                if raw is not None:
                    found_folder = "INBOX"
                    found_kind = "inbox"
            if raw is None:
                for folder in quarantine_candidates:
                    if folder.lower() == src_clean.lower():
                        continue
                    raw = _search_non_inbox(folder, require_digest=False, apply_context_exclude=False)
                    if raw is not None:
                        found_folder = folder
                        found_kind = "quarantine"
                        break
            if raw is None:
                for folder in moved_candidates:
                    if folder.lower() == src_clean.lower():
                        continue
                    raw = _search_non_inbox(folder, require_digest=True, apply_context_exclude=True)
                    if raw is not None:
                        found_folder = folder
                        found_kind = "archive_or_custom"
                        break
        else:
            raw = _peek_inbox()
            if raw is not None:
                found_folder = "INBOX"
                found_kind = "inbox"
            if raw is None and expected_mid:
                for folder in quarantine_candidates:
                    raw = _search_non_inbox(folder, require_digest=False, apply_context_exclude=False)
                    if raw is not None:
                        found_folder = folder
                        found_kind = "quarantine"
                        break
            if raw is None and expected_mid:
                for folder in moved_candidates:
                    raw = _search_non_inbox(folder, require_digest=True, apply_context_exclude=True)
                    if raw is not None:
                        found_folder = folder
                        found_kind = "archive_or_custom"
                        break
    finally:
        if selected_non_inbox:
            with suppress(Exception):
                box.select("INBOX", readonly=True)

    if details is not None:
        if raw is not None:
            details.update({
                "outcome": "verified_copy",
                "inbox_present": bool(inbox_present) if inbox_checked else (found_kind == "inbox"),
                "found_folder": found_folder if found_kind in ("inbox", "quarantine") else found_kind,
                "found_kind": found_kind,
                "reason": "inbox_uid" if found_kind == "inbox" else "moved_copy_verified",
            })
        elif inconclusive:
            details.update({
                "outcome": "inconclusive",
                "inbox_present": inbox_present,
                "found_folder": "",
                "found_kind": "",
                "reason": inconcl_reason or "refetch_inconclusive",
            })
        else:
            details.update({
                "outcome": "absent_from_searched",
                "inbox_present": False if inbox_checked else None,
                "found_folder": "",
                "found_kind": "",
                "reason": "absent_from_searched",
            })
    return raw


def _recheck_ocr(msg, expected_text: bool) -> tuple[str, bool]:
    """Record the second extraction separately, keeping all text transient."""
    with telemetry.span("ocr_recheck") as step:
        try:
            from . import attachment_text
            result = attachment_text.inspect_attachments(msg)
            if not (isinstance(result, tuple) and len(result) >= 4 and isinstance(result[3], dict)):
                step.finish("incomplete", recheck_reason="invalid_output")
                return "", False  # Preserve the original incomplete-inspection rule below.
            coverage = result[1] if isinstance(result[1], list) else ()
            findings = result[3]
            excerpt = str(findings.get("ocr_text_excerpt") or "")[:2000]
            if findings.get("ocr_timed_out"):
                reason = "ocr_timeout"
            elif findings.get("budget_exceeded"):
                reason = "budget_exceeded"
            else:
                reason = next((
                    r["status"] for r in coverage if isinstance(r, dict) and r.get("status") in (
                        "timeout", "ocr_timeout", "budget_exceeded", "limit",
                        "invalid_output", "sandbox_failed", "sandbox_unavailable",
                        "extractor_unavailable",
                    )
                ), None)
        except Exception:
            step.finish("error", recheck_reason="exception")
            return "", True
        if reason:
            outcome = "timeout" if reason in ("timeout", "ocr_timeout") else "incomplete"
            step.finish(outcome, recheck_reason=reason, has_text=bool(excerpt))
        elif expected_text and not excerpt:
            step.finish("incomplete", recheck_reason="no_text", has_text=False)
        else:
            step.finish("ok", has_text=bool(excerpt))
        return excerpt, bool(reason)


def _recheck_attachment_text(
    msg,
    *,
    expected_ocr_text: bool,
    expected_pdf_text: bool,
    share_pdf_text: bool,
) -> tuple[str, str, bool]:
    """Single transient replay pass returning (ocr_excerpt, pdf_excerpt, recheck_failed)."""
    with telemetry.span("ocr_recheck") as step:
        try:
            from . import attachment_text
            result = attachment_text.inspect_attachments(msg, include_pdf_text=bool(share_pdf_text))
            if not (isinstance(result, tuple) and len(result) >= 4 and isinstance(result[3], dict)):
                step.finish("incomplete", recheck_reason="invalid_output")
                return "", "", True
            coverage = result[1] if isinstance(result[1], list) else ()
            findings = result[3]
            ocr_excerpt = str(findings.get("ocr_text_excerpt") or "")[:2000]
            pdf_excerpt = (
                str(findings.get("pdf_text_excerpt") or "")[:2000]
                if share_pdf_text else ""
            )
            if findings.get("ocr_timed_out"):
                reason = "ocr_timeout"
            elif findings.get("budget_exceeded"):
                reason = "budget_exceeded"
            else:
                reason = next((
                    r["status"] for r in coverage if isinstance(r, dict) and r.get("status") in (
                        "timeout", "ocr_timeout", "budget_exceeded", "limit",
                        "invalid_output", "sandbox_failed", "sandbox_unavailable",
                        "extractor_unavailable",
                    )
                ), None)
        except Exception:
            step.finish("error", recheck_reason="exception")
            return "", "", True
        if reason:
            outcome = "timeout" if reason in ("timeout", "ocr_timeout") else "incomplete"
            step.finish(outcome, recheck_reason=reason, has_text=bool(ocr_excerpt or pdf_excerpt))
        elif (expected_ocr_text and not ocr_excerpt) or (expected_pdf_text and share_pdf_text and not pdf_excerpt):
            step.finish("incomplete", recheck_reason="no_text", has_text=bool(ocr_excerpt or pdf_excerpt))
        else:
            step.finish("ok", has_text=bool(ocr_excerpt or pdf_excerpt))
        return ocr_excerpt, pdf_excerpt, bool(reason)


def _reconcile_dsn_sent_status(db, store, box, mailbox: str, msg, cfg) -> str:
    """Reconcile a returned DSN's encapsulated message against this mailbox's Sent records.

    Returns tri-state:
      - 'matched': authentic user-sent mail found in PG Sent baseline or live IMAP Sent (never quarantine)
      - 'searched_no_match': live read-only IMAP Sent lookup executed cleanly (`OK`) with zero match
      - 'unknown': lookup skipped, missing identifying Message-ID, or errored (fail-closed)
    """
    from . import baseline as _baseline

    try:
        dsn_info = features.dsn_report_info(msg)
    except Exception:
        return "unknown"
    if not dsn_info.get("is_dsn"):
        return "unknown"
    enc_mid = str(dsn_info.get("encapsulated_message_id") or "").strip()
    enc_recips = [str(r).strip().lower() for r in (dsn_info.get("encapsulated_recipients") or ()) if str(r).strip()]
    if not enc_mid and not enc_recips:
        return "unknown"

    norm_mid = imap_context._normalize_mid(enc_mid) if enc_mid else ""
    mid_hashes: list[str] = []
    for cand in (enc_mid, norm_mid, enc_mid.lower(), norm_mid.lower()):
        if cand:
            h = _baseline.mid_hash(cand)
            if h not in mid_hashes:
                mid_hashes.append(h)

    # Step 1: Fast-path positive match against harvested PG Sent records (uses mid_hash, not raw Message-ID).
    # PG msg_copy is harvested asynchronously, so absence in PG NEVER proves searched_no_match.
    conn = db if db is not None else getattr(store, "db", None)
    if conn is not None:
        used_savepoint = False
        started_tx = False
        try:
            autocommit = bool(getattr(conn, "autocommit", False))
            tx_status = getattr(getattr(conn, "info", None), "transaction_status", None)
            already_in_tx = (not autocommit) and (tx_status == 2)
            started_tx = (not autocommit) and (not already_in_tx)
            with conn.cursor() as cur:
                if already_in_tx:
                    cur.execute("SAVEPOINT sp_dsn_sent_reconcile")
                    used_savepoint = True
                cur.execute("SELECT to_regclass('dokimasia.msg_copy') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True:
                    if mid_hashes:
                        cur.execute(
                            """SELECT 1 FROM dokimasia.msg_copy
                               WHERE lower(mailbox) = lower(%s)
                                 AND folder_class = 'sent'
                                 AND mid = ANY(%s)
                               LIMIT 1""",
                            (mailbox, mid_hashes),
                        )
                        if cur.fetchone() is not None:
                            if used_savepoint:
                                cur.execute("RELEASE SAVEPOINT sp_dsn_sent_reconcile")
                                used_savepoint = False
                            return "matched"
                    elif enc_recips:
                        cur.execute("SELECT to_regclass('dokimasia.msg_recip') IS NOT NULL AS ok")
                        if _first_col(cur.fetchone()) is True:
                            cur.execute(
                                """SELECT 1
                                     FROM dokimasia.msg_copy c
                                     JOIN dokimasia.msg_recip r
                                       ON r.mid = c.mid
                                    WHERE lower(c.mailbox) = lower(%s)
                                      AND c.folder_class = 'sent'
                                      AND lower(r.addr) = ANY(%s)
                                    LIMIT 1""",
                                (mailbox, enc_recips),
                            )
                            if cur.fetchone() is not None:
                                if used_savepoint:
                                    cur.execute("RELEASE SAVEPOINT sp_dsn_sent_reconcile")
                                    used_savepoint = False
                                return "matched"
                if used_savepoint:
                    cur.execute("RELEASE SAVEPOINT sp_dsn_sent_reconcile")
                    used_savepoint = False
        except Exception:
            if used_savepoint:
                try:
                    with conn.cursor() as cur:
                        cur.execute("ROLLBACK TO SAVEPOINT sp_dsn_sent_reconcile")
                        cur.execute("RELEASE SAVEPOINT sp_dsn_sent_reconcile")
                except Exception:
                    pass
            return "unknown"
        finally:
            if started_tx:
                try:
                    conn.rollback()
                except Exception:
                    pass

    # Step 2: Live read-only IMAP Sent verification (EXAMINE + UID SEARCH HEADER Message-ID).
    # Only a clean OK search with zero matches across the exact resolved Sent role yields 'searched_no_match'.
    if box is None or getattr(box, "conn", None) is None or not norm_mid:
        return "unknown"
    quoted = imap_context._imap_quote(norm_mid)
    if not quoted:
        return "unknown"

    folders_cfg = getattr(cfg, "folders", None)
    configured_sent = str(getattr(folders_cfg, "sent", "") or "").strip()
    configured_arch = str(getattr(folders_cfg, "archive", "") or "").strip()
    configured_review = str(getattr(folders_cfg, "review", "") or "").strip()
    configured_spam = str(getattr(folders_cfg, "spam", "") or "").strip()
    configured_exclude = tuple(getattr(folders_cfg, "context_exclude", ()) or ())
    try:
        scope = imap_context.resolve_context_scope(
            box,
            preferred=("INBOX", "Archive", "Sent"),
            sent_folder=configured_sent,
            archive_folder=configured_arch,
            review_folder=configured_review,
            spam_folder=configured_spam,
            context_exclude=configured_exclude,
        )
    except Exception:
        return "unknown"

    target_sent = scope.sent_folder
    if not target_sent:
        return "unknown"

    raw_prev = getattr(box, "selected", None)
    prev_folder = raw_prev if isinstance(raw_prev, str) and raw_prev.strip() else None
    try:
        if not imap_context._select_readonly(
            box,
            target_sent,
            review_folder=scope.review_folder,
            spam_folder=scope.spam_folder,
            context_exclude=scope.context_exclude,
        ):
            return "unknown"
        uids = imap_context._uid_search_checked(box, "HEADER", "Message-ID", quoted)
        if uids is None:
            return "unknown"
        if uids:
            return "matched"
        return "searched_no_match"
    finally:
        if prev_folder:
            with suppress(Exception):
                box.select(prev_folder, readonly=True)


def _upgrade_signals(job, payload, raw=None):
    """Use only the original delivery's rule evidence for a new quarantine move."""
    stored = payload.get("signals")
    signals = dict(stored) if isinstance(stored, dict) else {}
    if payload.get("inspection_incomplete") is True:
        signals["inspection_incomplete"] = True
    digest = payload.get("delivery_sha256")
    # Older manual snapshots may refer to a different delivery. Complete
    # snapshots had an exact binding check before enqueueing.
    if _trigger(job) == "human" and (not digest or (
            "upgrade_evidence_bound" not in signals and payload.get("inspection_incomplete"))):
        signals["upgrade_evidence_bound"] = False
    if raw is not None and digest and digest != sha256(raw).hexdigest():
        signals["upgrade_evidence_bound"] = False
    return signals


def _trigger(job):
    return "human" if "human_requested" in (job.get("gate_reasons") or ()) else "automatic"


def process_one_job(
    db,
    cfg,
    box,
    job: dict,
    *,
    store=None,
    transport=None,
    passive_intel_fn=None,
    full_body_search: bool = True,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
) -> dict[str, Any]:
    """Execute one claimed `investigator_job`, persist `investigator_trace`, and queue `investigator_outbox`."""
    attempt = int(job.get("attempts") or 1)
    trigger = _trigger(job)
    with telemetry.run(
        db, job["mailbox"], job["uidvalidity"], job["uid"], kind="investigation",
        trigger=trigger, job_id=job["job_id"], attempt=attempt,
    ) as run:
        gates = pipeline_metrics.gate_codes({"reasons": job.get("gate_reasons")})
        decision_trace.transition("investigation_start", "retry" if attempt > 1 else
                                  "human_requested" if trigger == "human" else "automatic",
                                  level=job.get("phase1_level"), verdict=job.get("phase1_verdict"),
                                  confidence=job.get("phase1_confidence"), gates=gates, held=bool(job.get("hold_alert")))
        telemetry.event(
            "trigger", "ok", 0, attempt=attempt, retry=attempt > 1, hold_alert=bool(job.get("hold_alert")),
            gates=gates,
        )
        # created_at is the original enqueue time. It cannot measure a retry's wait.
        if attempt == 1 and isinstance(job.get("queue_ms"), int):
            telemetry.event("queue_wait", "ok", max(0, job["queue_ms"]), hold_alert=bool(job.get("hold_alert")))
        telemetry.checkpoint()
        return _process_claim(
            db, cfg, box, job, run, store, transport, passive_intel_fn, full_body_search, max_attempts,
        )


def _lease_still_owned(cur, job_id: int, claimed_attempt: int) -> bool:
    """Return False iff a real PG investigator_job row exists and is no longer owned by this attempt."""
    cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
    if _first_col(cur.fetchone()) is not True:
        return True
    cur.execute(
        """SELECT status, attempts FROM dokimasia.investigator_job
        WHERE job_id = %s
        FOR UPDATE""",
        (int(job_id),),
    )
    row = cur.fetchone()
    if row is None:
        return False
    if isinstance(row, dict):
        status = str(row.get("status") or "")
        attempts = int(row.get("attempts") or 0)
    else:
        status = str(row[0] or "")
        attempts = int(row[1] or 0) if len(row) > 1 else 0
    return status == "running" and attempts == int(claimed_attempt)


def _pg_has_column(cur, regclass_name: str, column_name: str) -> bool:
    cur.execute(
        """SELECT EXISTS (
            SELECT 1 FROM pg_attribute
            WHERE attrelid = to_regclass(%s)
              AND attname = %s
              AND NOT attisdropped
        ) AS ok""",
        (regclass_name, column_name),
    )
    return _first_col(cur.fetchone()) is True


def _process_claim(db, cfg, box, job, run, store, transport, passive_intel_fn, full_body_search, max_attempts):
    job_id = int(job["job_id"])
    claimed_attempt = int(job.get("attempts") or 1)
    mailbox = str(job["mailbox"])
    uidvalidity = int(job["uidvalidity"])
    uid = int(job["uid"])
    message_id = str(job.get("message_id") or "")
    hold_alert = bool(job.get("hold_alert"))
    payload = job.get("payload") if isinstance(job.get("payload"), dict) else {}
    handoff = round_handoff.load_handoff(job)
    source_folder = handoff.binding.source_folder
    folders_cfg = getattr(cfg, "folders", None)
    cfg_review = str(getattr(folders_cfg, "review", "") or "").strip()
    cfg_sent = str(getattr(folders_cfg, "sent", "") or "").strip()
    cfg_archive = str(getattr(folders_cfg, "archive", "") or "").strip()
    cfg_spam = str(getattr(folders_cfg, "spam", "") or "").strip()
    raw_context_extra = tuple(getattr(folders_cfg, "context_extra", ()) or ())
    raw_context_exclude = tuple(getattr(folders_cfg, "context_exclude", ()) or ())
    from . import profile_behavior as _pb
    cfg_context_extra, cfg_context_exclude = _pb.load_stage2_context_folders(
        db,
        mailbox,
        cfg_extra=raw_context_extra,
        cfg_exclude=raw_context_exclude,
    )
    fallback_folders = tuple(
        f for f in (
            cfg_review,
            policy.DEFAULT_QUARANTINE_FOLDER,
            *sorted(policy.KNOWN_QUARANTINE_FOLDERS),
        )
        if f
    )
    extra_forbidden = _configured_spam_folders(cfg, box)
    expected_sha256 = _valid_sha256(handoff.binding.delivery_sha256 or payload.get("raw_sha256"))
    archive_and_extra: list[str] = []
    if box is not None:
        try:
            refetch_scope = imap_context.resolve_context_scope(
                box,
                preferred=("INBOX", "Archive", "Sent"),
                sent_folder=cfg_sent,
                archive_folder=cfg_archive,
                review_folder=cfg_review,
                spam_folder=cfg_spam,
                context_extra=cfg_context_extra,
                context_exclude=cfg_context_exclude,
            )
            if refetch_scope.archive_folder:
                archive_and_extra.append(refetch_scope.archive_folder)
            for fname in refetch_scope.folders:
                if refetch_scope.folder_roles.get(fname, "").startswith("custom_") and fname not in archive_and_extra:
                    archive_and_extra.append(fname)
        except Exception:
            pass
    refetch_details: dict[str, Any] = {}

    try:
        with telemetry.span("refetch") as step:
            raw = _fetch_raw_peek_readonly(
                box,
                uidvalidity,
                uid,
                message_id,
                source_folder=source_folder,
                fallback_folders=fallback_folders,
                archive_and_extra_folders=tuple(archive_and_extra),
                extra_forbidden=extra_forbidden,
                expected_sha256=expected_sha256,
                context_exclude=cfg_context_exclude,
                details=refetch_details,
            )
            step.finish("message_unavailable" if raw is None else "ok")
        if raw is None:
            decision_trace.check("investigator_refetch", "insufficient_evidence", "message_unavailable")
            refetch_outcome = str(refetch_details.get("outcome") or "absent_from_searched")
            if refetch_outcome == "inconclusive" and claimed_attempt < int(max_attempts):
                lease_lost = False
                with _pg_tx(db), db.cursor() as cur:
                    if not _lease_still_owned(cur, job_id, claimed_attempt):
                        lease_lost = True
                    else:
                        cur.execute(
                            """UPDATE dokimasia.investigator_job
                            SET status = 'queued', lease_until = NULL,
                                error_detail = 'refetch_inconclusive_retry'
                            WHERE job_id = %s""",
                            (job_id,),
                        )
                if lease_lost:
                    telemetry.event("job_status", "skipped", 0, hold_alert=hold_alert)
                    decision_trace.transition("investigation_dispatch", "outbox_conflict",
                                              queued=False, level=job.get("phase1_level"), held=hold_alert)
                    run.finish("skipped")
                    return {"job_id": job_id, "status": "lease_lost", "outcome": "skipped"}
                decision_trace.transition("investigation_retry", "message_unavailable",
                                          queued=True, level=job.get("phase1_level"), held=hold_alert)
                run.finish("retry")
                return {"job_id": job_id, "status": "queued", "outcome": "retry"}

            lease_lost = False
            inserted = None
            suppressed_soft = False
            inbox_absent = (
                refetch_outcome == "absent_from_searched"
                and refetch_details.get("inbox_present") is False
            )
            with _pg_tx(db), db.cursor() as cur:
                if not _lease_still_owned(cur, job_id, claimed_attempt):
                    lease_lost = True
                else:
                    confirmed_removal = False
                    if refetch_outcome == "absent_from_searched":
                        confirmed_removal, _ = _has_confirmed_removal_proof(
                            cur,
                            mailbox,
                            uidvalidity,
                            uid,
                            delivery_sha256=expected_sha256,
                        )
                    current_hard = _delivery_has_hard_evidence(cur, mailbox, uidvalidity, uid)
                    if _can_suppress_soft_unavailable(
                        job,
                        handoff,
                        confirmed_removal=confirmed_removal,
                        current_hard=current_hard,
                    ):
                        suppressed_soft = True
                        cur.execute(
                            """UPDATE dokimasia.investigator_job
                            SET status = 'completed',
                                error_detail = 'message_unavailable_soft_gone',
                                finished_at = now()
                            WHERE job_id = %s""",
                            (job_id,),
                        )
                    else:
                        adj_sig = handoff.adjudication.signals if isinstance(handoff.adjudication.signals, dict) else {}
                        is_high_risk = bool(
                            int(job.get("phase1_level") or 0) >= 2
                            or current_hard
                            or adj_sig.get("hard")
                            or adj_sig.get("hard_hits")
                        )
                        force_high_risk = bool(
                            is_high_risk
                            and not hold_alert
                            and not payload.get("required_investigation")
                            and not _delivery_has_durable_warning(cur, mailbox, uidvalidity, uid)
                        )
                        patch_payload: dict[str, Any] = {}
                        if inbox_absent:
                            patch_payload["refetch_inbox_absent"] = True
                        if force_high_risk:
                            patch_payload["refetch_force_high_risk_alert"] = True
                        if patch_payload:
                            cur.execute(
                                """UPDATE dokimasia.investigator_job
                                SET status = 'completed',
                                    error_detail = 'message_unavailable',
                                    payload = COALESCE(payload, '{}'::jsonb) || %s::jsonb,
                                    finished_at = now()
                                WHERE job_id = %s""",
                                (json.dumps(patch_payload), job_id),
                            )
                        else:
                            cur.execute(
                                """UPDATE dokimasia.investigator_job
                                SET status = 'completed',
                                    error_detail = 'message_unavailable',
                                    finished_at = now()
                                WHERE job_id = %s""",
                                (job_id,),
                            )
                        inserted = _enqueue_fallback_outbox(
                            cur,
                            job,
                            "message_unavailable",
                            force_high_risk=force_high_risk,
                        )
            if lease_lost:
                telemetry.event("job_status", "skipped", 0, hold_alert=hold_alert)
                decision_trace.transition("investigation_dispatch", "outbox_conflict",
                                          queued=False, level=job.get("phase1_level"), held=hold_alert)
                run.finish("skipped")
                return {"job_id": job_id, "status": "lease_lost", "outcome": "skipped"}
            decision_trace.transition("investigation_dispatch",
                                      "outbox_conflict" if inserted is False else "message_unavailable",
                                      queued=inserted is True, level=job.get("phase1_level"), held=hold_alert)
            run.finish("message_unavailable")
            return {
                "job_id": job_id,
                "status": "completed",
                "outcome": "message_unavailable",
                **({"suppressed": True} if suppressed_soft else {}),
            }

        from . import config as _cfg_mod
        eff_inv_llm = _cfg_mod.effective_investigator_llm(cfg)
        stage2_body_budget = min(
            int(
                getattr(eff_inv_llm, "max_body_chars", _cfg_mod.DEFAULT_INVESTIGATOR_MAX_BODY_CHARS)
                or _cfg_mod.DEFAULT_INVESTIGATOR_MAX_BODY_CHARS
            ),
            features.DETERMINISTIC_BODY_SCAN_CHARS,
        )
        with features.message_decoding():
            msg = features.parse_message(raw)
            body_info = features.body_analysis(
                msg,
                stage2_body_budget,
                scan_chars=features.DETERMINISTIC_BODY_SCAN_CHARS,
            )
            rehydrate_soft_limits = features.message_soft_limits()
        body = body_info["text"]
        body_full = body_info["full_text"]
        body_chars_total = body_info["body_chars_total"]
        body_det_truncated = bool(
            body_info.get("deterministic_truncated")
            or rehydrate_soft_limits
            or (payload.get("signals") or {}).get("body_deterministic_truncated")
        )
        share_pdf = _cfg_mod.share_pdf_text_enabled(cfg)
        ocr_excerpt = ""
        pdf_excerpt = ""
        ocr_recheck_failed = False
        need_ocr_recheck = bool(handoff.adjudication.ocr_used or handoff.adjudication.ocr_timed_out)
        need_pdf_recheck = bool(
            share_pdf and (
                handoff.adjudication.pdf_has_text
                or any(".pdf" in str(a).lower() or "application/pdf" in str(a).lower()
                       for a in handoff.adjudication.attachments)
            )
        )
        att_extract_on = os.environ.get("DOKIMASIA_ATTACHMENT_EXTRACTION") == "1"
        if att_extract_on and need_pdf_recheck:
            ocr_excerpt, pdf_excerpt, ocr_recheck_failed = _recheck_attachment_text(
                msg,
                expected_ocr_text=bool(handoff.adjudication.ocr_has_text),
                expected_pdf_text=bool(handoff.adjudication.pdf_has_text),
                share_pdf_text=share_pdf,
            )
        elif att_extract_on and need_ocr_recheck:
            ocr_excerpt, ocr_recheck_failed = _recheck_ocr(msg, bool(handoff.adjudication.ocr_has_text))
        elif (handoff.adjudication.ocr_has_text or (handoff.adjudication.pdf_has_text and share_pdf)) and not att_extract_on:
            telemetry.event("ocr_recheck", "skipped", 0, recheck_reason="disabled")
            ocr_recheck_failed = True
        telemetry.checkpoint()
        facts = handoff.adjudication.facts
        auth = handoff.adjudication.auth
        signals = _upgrade_signals(job, payload, raw)
        dsn_sent_status = (
            _reconcile_dsn_sent_status(db, store, box, mailbox, msg, cfg)
            if signals.get("structural_dsn") is True else "unknown"
        )
        snapshot = handoff.adjudication.investigation_evidence
        link_history = evidence.link_history(payload)
        effective_links = handoff.adjudication.links
        # Replays can lose trust (configuration changed), but never gain it.
        signals["trusted_bill"] = (
            signals.get("trusted_bill") is True and snapshot.get("trusted_bill") is True
            and evidence.configured_bill_sender(cfg, facts.get("from_addr"))
        )
        verdict_obj = _rehydrate_verdict(handoff.adjudication.verdict)
        recon_links, recon_history, cleared_clipping = evidence.reconstruct_payment_links(
            payload, cfg=cfg, mailbox=mailbox, raw=raw, msg=msg, verdict=verdict_obj,
        )
        if cleared_clipping and recon_links is not None:
            effective_links = recon_links
            link_history = recon_history
        worker_incomplete_reasons: list[str] = []
        if handoff.corrupt_version:
            worker_incomplete_reasons.append("corrupt_handoff_version")
        if body_det_truncated:
            worker_incomplete_reasons.append("body_truncated_deterministic")
        if ocr_recheck_failed:
            worker_incomplete_reasons.append("ocr_recheck_failed")
        if handoff.adjudication.ocr_has_text and not ocr_excerpt:
            worker_incomplete_reasons.append("ocr_text_missing")
        if handoff.adjudication.pdf_has_text and share_pdf and not pdf_excerpt:
            worker_incomplete_reasons.append("pdf_text_missing")
        if handoff.adjudication.pdf_has_text and not share_pdf:
            signals["pdf_text_unshared"] = True
        worker_incomplete_reasons.extend(
            evidence.replay_incomplete_reasons(
                payload, cfg=cfg, mailbox=mailbox, raw=raw, msg=msg,
                human="human_requested" in (job.get("gate_reasons") or ()),
                history=link_history, verdict=verdict_obj,
                reconstructed_links=recon_links if cleared_clipping else None,
            )
        )
        if worker_incomplete_reasons:
            signals["inspection_incomplete"] = True
            signals["trusted_bill"] = False
            link_history = None
        elif cleared_clipping and not (payload.get("signals") or {}).get("inspection_incomplete"):
            signals.pop("inspection_incomplete", None)
        incomplete_reasons_for_model: list[str] = []
        if signals.get("inspection_incomplete"):
            incomplete_reasons_for_model = list(dict.fromkeys(
                worker_incomplete_reasons
                or list(handoff.adjudication.inspection_incomplete_reasons)
                or ["payload_incomplete"]
            ))
            decision_trace.check(
                "investigator_inspection", "insufficient_evidence", "inspection_incomplete",
                incomplete_reasons=incomplete_reasons_for_model,
            )
        else:
            decision_trace.check("investigator_inspection", "no_match", "inspection_not_flagged")
        decision_obj = _rehydrate_decision(handoff.adjudication.decision)

        # Keep ToolBelt context strictly blinded from Stage-1 AI opinion (no claimed_org/asks/verdict).
        msg_ctx = {
            "msg": msg,
            "facts": facts,
            "auth": auth,
            "refs": handoff.adjudication.refs,
            "subject_key_text": handoff.adjudication.subject_key_text,
            "exclude_uid": uid,
            "uidvalidity": handoff.binding.uidvalidity,
            "exclude_mid": message_id,
            "own_mailbox": mailbox,
            "sent_folder": cfg_sent,
            "archive_folder": cfg_archive,
            "review_folder": cfg_review,
            "spam_folder": cfg_spam,
            "context_extra": cfg_context_extra,
            "context_exclude": cfg_context_exclude,
            "payment": handoff.adjudication.payment,
            "relation": handoff.adjudication.relation,
            "domain_relation": handoff.adjudication.domain_relation,
            "identity_ctx": handoff.adjudication.identity_ctx,
            "thread_pivot": handoff.adjudication.thread_pivot,
            "style_drift": handoff.adjudication.style_drift,
            "infra_drift": handoff.adjudication.infra_drift,
            "pre_model": payload.get("pre_model") if isinstance(payload.get("pre_model"), dict) else None,
        }

        eff_web_search = _cfg_mod.effective_web_search(cfg) if hasattr(cfg, "imap") else None
        eff_a2a_agents = _cfg_mod.effective_a2a_agents(cfg) if hasattr(cfg, "imap") else ()

        is_required = bool(handoff.adjudication.required_investigation)
        raw_has_att = features.has_any_attachment(msg) if msg is not None else None
        snap_has_att = handoff.adjudication.has_attachments
        if raw_has_att is True or snap_has_att is True:
            eff_has_attachments: bool | None = True
        elif raw_has_att is False and not signals.get("inspection_incomplete"):
            eff_has_attachments = False
        elif raw_has_att is None and bool(handoff.adjudication.attachments):
            eff_has_attachments = True
        else:
            eff_has_attachments = None
        trace = investigator.run_investigation(
            cfg=cfg,
            store=store,
            box=box,
            mailbox=mailbox,
            facts=facts,
            auth=auth,
            signals=signals,
            verdict_obj=verdict_obj,
            decision=decision_obj,
            body=body,
            body_full=body_full,
            body_chars_total=body_chars_total,
            body_deterministic_truncated=body_det_truncated,
            ocr_excerpt=ocr_excerpt,
            pdf_text_excerpt=pdf_excerpt,
            link_summary=handoff.adjudication.link_summary,
            dsn_sent_status=dsn_sent_status,
            links=effective_links,
            link_history=link_history,
            attachments=handoff.adjudication.attachments,
            has_attachments=eff_has_attachments,
            payment=handoff.adjudication.payment,
            relation=handoff.adjudication.relation,
            domain_relation=handoff.adjudication.domain_relation,
            identity_ctx=handoff.adjudication.identity_ctx,
            thread_pivot=handoff.adjudication.thread_pivot,
            style_drift=handoff.adjudication.style_drift,
            infra_drift=handoff.adjudication.infra_drift,
            composite_drift=handoff.adjudication.composite_drift,
            pub_intel=handoff.adjudication.pub_intel,
            rdap_young=handoff.adjudication.rdap_young,
            brand_verified=handoff.adjudication.brand_verified,
            bill_warning=handoff.adjudication.bill_warning,
            doubt_reasons=list(handoff.adjudication.gate_reasons),
            message_context=msg_ctx,
            passive_intel_fn=passive_intel_fn,
            web_search_cfg=eff_web_search,
            a2a_agents=eff_a2a_agents,
            transport=transport,
            full_body_search=full_body_search,
            readonly_imap=True,
            mailbox_profile=handoff.adjudication.mailbox_profile or getattr(cfg, "mailbox_profile", None),
            required_investigation=is_required,
            pre_model=payload.get("pre_model") if isinstance(payload.get("pre_model"), dict) else None,
            inspection_incomplete_reasons=incomplete_reasons_for_model,
        )
        contract = trace["contract"]
        outcome = str(contract["outcome"])
        iban_proof = (trace.get("tool_evidence") or {}).get("iban_website_proof")

        def _fail_closed_iban_context(orig_contract: dict[str, Any], reason: str) -> dict[str, Any]:
            p1_lvl = max(1, min(3, int(job["phase1_level"] or 1)))
            p1_act, p1_col = investigator.LEVEL_ACTION_COLOUR[p1_lvl]
            refs = [
                r for r in (orig_contract.get("evidence_refs") or ())
                if r != "contract:iban_context_logical_clear"
            ]
            routes = [
                "iban_context_evaluated" if r == "iban_context_success" else r
                for r in (orig_contract.get("evidence_routes") or ())
            ]
            blocked = list(dict.fromkeys([reason, *(orig_contract.get("blocked_reasons") or ())]))
            updated = {k: v for k, v in orig_contract.items() if k != "observed_iban"}
            updated.update({
                "outcome": "keep_human",
                "reason": reason,
                "blocked_reason": reason,
                "blocked_reasons": blocked,
                "evidence_refs": refs,
                "evidence_routes": routes,
                "target_level": p1_lvl,
                "target_action": p1_act,
                "target_colour": p1_col,
            })
            return updated

        lease_lost = False
        outbox_outcome: str | None = None
        inserted = False
        with _pg_tx(db), db.cursor() as cur:
            if not _lease_still_owned(cur, job_id, claimed_attempt):
                lease_lost = True
            else:
                # Context-Aware Smart IBAN: serialize on (mailbox, sender) with the same canonical
                # advisory lock key as portal RPCs and verify no conflicting or revoked anchor
                # exists before committing trace/outbox. Never overwrites, appends a second IBAN,
                # resurrects a revoked IBAN, or auto-promotes an observed IBAN to verified.
                inserted_observed_iban = False
                observed_iban = ""
                observed_from_addr = ""
                if (
                    outcome in ("iban_observed_clear", "iban_verified_clear")
                    and str(contract.get("reason") or "") == "iban_context_logical_clear"
                ):
                    observed_iban = str(contract.get("observed_iban") or "").replace(" ", "").upper()
                    observed_from_addr = str(facts.get("from_addr") or "").strip().lower()
                    if not observed_from_addr or not observed_iban or not bills.valid_iban(observed_iban):
                        outcome = "keep_human"
                        contract = _fail_closed_iban_context(contract, "unverified_or_changed_iban")
                    else:
                        src_mid = message_id or f"uid:{uidvalidity}:{uid}"
                        cur.execute("SELECT to_regclass('dokimasia.payment_anchors') IS NOT NULL AS ok")
                        if _first_col(cur.fetchone()) is True:
                            lock_key = f"payment-anchor:{mailbox.strip().lower()}:{observed_from_addr}"
                            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 0))", (lock_key,))
                            has_trust_state = _pg_has_column(cur, "dokimasia.payment_anchors", "trust_state")
                            if has_trust_state:
                                cur.execute(
                                    "SELECT iban, trust_state, verified_by FROM dokimasia.payment_anchors "
                                    "WHERE lower(mailbox) = lower(%s) AND lower(from_addr) = lower(%s)",
                                    (mailbox, observed_from_addr),
                                )
                                active_ibans: set[str] = set()
                                revoked_ibans: set[str] = set()
                                for r in cur.fetchall():
                                    if isinstance(r, dict):
                                        r_iban = "".join(str(r.get("iban") or "").split()).upper()
                                        r_state = bills.anchor_trust_state(r)
                                    else:
                                        r_iban = "".join(str(r[0] or "").split()).upper()
                                        r_state = bills.anchor_trust_state({
                                            "trust_state": r[1] if len(r) > 1 else None,
                                            "verified_by": r[2] if len(r) > 2 else "",
                                        })
                                    if not r_iban:
                                        continue
                                    if r_state == "revoked":
                                        revoked_ibans.add(r_iban)
                                    else:
                                        active_ibans.add(r_iban)
                            else:
                                cur.execute(
                                    "SELECT iban FROM dokimasia.payment_anchors "
                                    "WHERE lower(mailbox) = lower(%s) AND lower(from_addr) = lower(%s)",
                                    (mailbox, observed_from_addr),
                                )
                                active_ibans = {
                                    "".join(str(_first_col(r) or "").split()).upper()
                                    for r in cur.fetchall()
                                    if _first_col(r)
                                }
                                revoked_ibans = set()

                            if revoked_ibans or (active_ibans and observed_iban not in active_ibans):
                                outcome = "keep_human"
                                contract = _fail_closed_iban_context(contract, "payment_anchor_changed")
                            elif not active_ibans:
                                if has_trust_state:
                                    cur.execute(
                                        """INSERT INTO dokimasia.payment_anchors
                                            (mailbox, from_addr, iban, verified_by, source_message_id,
                                             verified_at, trust_state)
                                        VALUES (%s, %s, %s, 'observed:investigator_context', %s, %s, 'observed')
                                        ON CONFLICT (mailbox, from_addr, iban) DO NOTHING""",
                                        (
                                            mailbox,
                                            observed_from_addr,
                                            observed_iban,
                                            src_mid,
                                            time.time(),
                                        ),
                                    )
                                else:
                                    cur.execute(
                                        """INSERT INTO dokimasia.payment_anchors
                                            (mailbox, from_addr, iban, verified_by, source_message_id, verified_at)
                                        VALUES (%s, %s, %s, 'observed:investigator_context', %s, %s)
                                        ON CONFLICT (mailbox, from_addr, iban) DO NOTHING""",
                                        (
                                            mailbox,
                                            observed_from_addr,
                                            observed_iban,
                                            src_mid,
                                            time.time(),
                                        ),
                                    )
                                inserted_observed_iban = cur.rowcount == 1
                        elif store is not None and hasattr(store, "record_observed_first_iban_anchor"):
                            existing_active: set[str] = set()
                            existing_revoked: set[str] = set()
                            for a in store.payment_anchors(observed_from_addr):
                                if not isinstance(a, dict) or not a.get("iban"):
                                    continue
                                norm_a = "".join(str(a.get("iban") or "").split()).upper()
                                if bills.anchor_trust_state(a) == "revoked":
                                    existing_revoked.add(norm_a)
                                else:
                                    existing_active.add(norm_a)
                            if existing_revoked or (
                                existing_active and observed_iban not in existing_active
                            ):
                                outcome = "keep_human"
                                contract = _fail_closed_iban_context(contract, "payment_anchor_changed")
                            elif not existing_active:
                                recorded = bool(
                                    store.record_observed_first_iban_anchor(
                                        observed_from_addr, observed_iban, source_message_id=src_mid,
                                    )
                                )
                                if recorded:
                                    inserted_observed_iban = True
                                else:
                                    outcome = "keep_human"
                                    contract = _fail_closed_iban_context(contract, "payment_anchor_changed")
                        else:
                            outcome = "keep_human"
                            contract = _fail_closed_iban_context(contract, "unverified_or_changed_iban")

                raw_trace_refs = list(contract.get("evidence_refs") or trace.get("evidence_refs") or ())
                capped_trace_refs = _cap_evidence_refs(raw_trace_refs, limit=10)
                cur.execute(
                    """INSERT INTO dokimasia.investigator_trace
                        (job_id, mailbox, verdict, confidence, pivot_detected,
                         solicitation_verified, contract_outcome, contract_reason, blocked_reason,
                         summary, reasoning, evidence_refs, tool_calls,
                         model, tokens_in, tokens_out, latency_ms)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
                    (
                        job_id,
                        mailbox,
                        str(trace.get("verdict") or "error"),
                        round(max(0.0, min(1.0, float(trace.get("confidence") or 0.0))), 4),
                        bool(trace.get("pivot_detected")),
                        bool(trace.get("solicitation_verified")),
                        outcome,
                        str(contract.get("reason") or ""),
                        contract.get("blocked_reason"),
                        str(trace.get("summary") or "")[:400],
                        list(trace.get("reasoning") or ())[:5],
                        capped_trace_refs,
                        _pg_json(list(trace.get("tool_calls") or ())),
                        str(trace.get("model") or "")[:120],
                        int(trace.get("tokens_in") or 0),
                        int(trace.get("tokens_out") or 0),
                        int(trace.get("latency_ms") or 0),
                    ),
                )

                # Persist a non-blocking observed-context receipt for 1-click portal Verify / Revoke
                # when a first-time IBAN was recorded from conversation context.
                if (
                    inserted_observed_iban
                    and outcome in ("iban_observed_clear", "iban_verified_clear")
                    and str(contract.get("reason") or "") == "iban_context_logical_clear"
                    and observed_from_addr
                    and observed_iban
                ):
                    cur.execute("SELECT to_regclass('dokimasia.verified_iban_receipt') IS NOT NULL AS ok")
                    if _first_col(cur.fetchone()) is True and _pg_has_column(
                        cur, "dokimasia.verified_iban_receipt", "receipt_source",
                    ):
                        obs_dom = str(
                            facts.get("registrable_domain")
                            or facts.get("from_domain")
                            or (observed_from_addr.rsplit("@", 1)[-1] if "@" in observed_from_addr else "")
                        ).strip().lower()
                        cur.execute(
                            """INSERT INTO dokimasia.verified_iban_receipt
                                (mailbox, from_addr, iban, verified_domain, verified_url,
                                 source_message_id, job_id, receipt_source)
                            VALUES (%s, %s, %s, %s, '', %s, %s, 'observed_context')
                            ON CONFLICT (mailbox, from_addr, iban, source_message_id) DO NOTHING""",
                            (
                                mailbox,
                                observed_from_addr,
                                observed_iban,
                                obs_dom,
                                message_id or f"uid:{uidvalidity}:{uid}",
                                job_id,
                            ),
                        )

                # Persist a non-blocking website-verified receipt ONLY when website verification
                # actually cleared the exact extracted IBAN.
                proof_iban_norm = (
                    "".join(str(iban_proof.get("iban") or "").split()).upper()
                    if isinstance(iban_proof, dict) else ""
                )
                extracted_ibans = {
                    "".join(str(a.get("iban") or "").split()).upper()
                    for a in ((payload.get("payment") or {}).get("accounts") or ())
                    if isinstance(a, dict) and a.get("iban")
                }
                extracted_ibans.update(
                    "".join(str(a.get("iban") if isinstance(a, dict) else a).split()).upper()
                    for a in ((payload.get("payment") or {}).get("unknown_accounts") or ())
                    if a
                )
                bill_dict = (payload.get("verdict") or {}).get("bill")
                if isinstance(bill_dict, dict) and bill_dict.get("iban"):
                    extracted_ibans.add("".join(str(bill_dict.get("iban") or "").split()).upper())
                proof_matches_extracted = bool(proof_iban_norm) and (
                    not extracted_ibans or proof_iban_norm in extracted_ibans
                )
                if (
                    outcome == "iban_verified_clear"
                    and str(contract.get("reason") or "") == "iban_website_proof_verified"
                    and isinstance(iban_proof, dict)
                    and iban_proof.get("verified") is True
                    and proof_matches_extracted
                    and iban_proof.get("verified_domain")
                    and iban_proof.get("verified_url")
                ):
                    from_addr_norm = str(facts.get("from_addr") or "").strip().lower()
                    if from_addr_norm:
                        cur.execute("SELECT to_regclass('dokimasia.verified_iban_receipt') IS NOT NULL AS ok")
                        if _first_col(cur.fetchone()) is True:
                            cur.execute(
                                """INSERT INTO dokimasia.verified_iban_receipt
                                    (mailbox, from_addr, iban, verified_domain, verified_url,
                                     source_message_id, job_id)
                                VALUES (%s, %s, %s, %s, %s, %s, %s)
                                ON CONFLICT (mailbox, from_addr, iban, source_message_id) DO NOTHING""",
                                (
                                    mailbox,
                                    from_addr_norm,
                                    proof_iban_norm,
                                    str(iban_proof["verified_domain"]).strip().lower(),
                                    str(iban_proof["verified_url"]).strip(),
                                    message_id or f"uid:{uidvalidity}:{uid}",
                                    job_id,
                                ),
                            )

                # Determine whether an outbox action is required for the single-writer main loop.
                if outcome in ("upgrade", "soft_clear", "iban_verified_clear", "iban_observed_clear"):
                    outbox_outcome = outcome
                elif outcome == "keep_human" and (hold_alert or int(job["phase1_level"]) >= 1 or is_required):
                    outbox_outcome = "keep_human"
                elif trace.get("verdict") == "error" and (hold_alert or is_required) and (
                    int(job["phase1_level"]) >= 1 or is_required
                ):
                    outbox_outcome = "fallback_alert"

                if outbox_outcome is not None:
                    reasons = (
                        list(trace.get("reasoning") or ())
                        or list((payload.get("decision") or {}).get("reasons") or ())
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.investigator_outbox
                            (job_id, mailbox, uidvalidity, uid, message_id, outcome,
                             target_level, target_action, target_colour, summary, reasons)
                        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (job_id) DO NOTHING""",
                        (
                            job_id,
                            mailbox,
                            uidvalidity,
                            uid,
                            message_id,
                            outbox_outcome,
                            int(contract["target_level"]),
                            str(contract["target_action"]),
                            str(contract.get("target_colour") or ""),
                            str(trace.get("summary") or "")[:400],
                            reasons[:6],
                        ),
                    )
                    inserted = cur.rowcount == 1

                cleared_asks = [
                    str(k)
                    for k in (contract.get("disputed_asks_cleared") or ())
                    if isinstance(k, str) and k in investigator.INVESTIGATOR_ASK_KEYS
                ]
                contract_refs_out = [
                    r for r in capped_trace_refs
                    if isinstance(r, str) and r.startswith("contract:")
                ]
                if outbox_outcome == "upgrade":
                    tool_rdap_y, tool_ct_y = investigator._extract_tool_domain_young_flags(
                        trace.get("tool_evidence") or {}
                    )
                    upgrade_meta = {
                        "version": 1,
                        "inv_conf": round(max(0.0, min(1.0, float(trace.get("confidence") or 0.0))), 4),
                        "dsn_sent_status": dsn_sent_status,
                        "rdap_young": bool(payload.get("rdap_young") or tool_rdap_y),
                        "ct_young": bool(tool_ct_y),
                        "upgrade_basis": str(contract.get("upgrade_basis") or ""),
                    }
                    cur.execute(
                        """UPDATE dokimasia.investigator_job
                        SET status = 'completed', lease_until = NULL, finished_at = now(),
                            payload = jsonb_set(COALESCE(payload, '{}'::jsonb), '{stage2_upgrade_meta}', %s::jsonb, true)
                        WHERE job_id = %s""",
                        (_pg_json(upgrade_meta), job_id),
                    )
                elif (cleared_asks or contract_refs_out) and outbox_outcome in ("soft_clear", "iban_verified_clear", "iban_observed_clear"):
                    clear_patch: dict[str, Any] = {}
                    if cleared_asks:
                        clear_patch["disputed_asks_cleared"] = cleared_asks
                    if contract_refs_out:
                        clear_patch["contract_evidence_refs"] = contract_refs_out
                    cur.execute(
                        """UPDATE dokimasia.investigator_job
                        SET status = 'completed', lease_until = NULL, finished_at = now(),
                            payload = COALESCE(payload, '{}'::jsonb) || %s::jsonb
                        WHERE job_id = %s""",
                        (_pg_json(clear_patch), job_id),
                    )
                else:
                    cur.execute(
                        """UPDATE dokimasia.investigator_job
                        SET status = 'completed', lease_until = NULL, finished_at = now()
                        WHERE job_id = %s""",
                        (job_id,),
                    )

        if lease_lost:
            telemetry.event("job_status", "skipped", 0, contract_outcome=outcome, hold_alert=hold_alert)
            decision_trace.transition(
                "investigation_dispatch", "outbox_conflict",
                held=hold_alert, queued=False, level=contract.get("target_level"), action="none",
            )
            run.finish("skipped")
            return {"job_id": job_id, "status": "lease_lost", "outcome": "skipped"}

        # A stale-hold recovery may already own the single outbox row.
        conflict = outbox_outcome is not None and not inserted
        telemetry.event("job_status", "skipped" if conflict else "queued" if inserted else "ok", 0,
                        contract_outcome=outbox_outcome or outcome, hold_alert=hold_alert)
        decision_trace.transition("investigation_dispatch", "outbox_conflict" if conflict else outbox_outcome or outcome,
                                  held=hold_alert, queued=inserted, level=contract.get("target_level"),
                                  action=contract.get("target_action") if inserted else "none")
        run.finish("error" if trace.get("verdict") == "error" else "ok")
        return {"job_id": job_id, "status": "completed", "outcome": outcome, "contract": contract}

    except Exception as exc:
        err_name = type(exc).__name__
        log.warning("investigator job #%s failed (%s)", job_id, err_name)
        lease_lost = False
        inserted = None
        try:
            with _pg_tx(db), db.cursor() as cur:
                if not _lease_still_owned(cur, job_id, claimed_attempt):
                    lease_lost = True
                    status = "skipped"
                elif int(job.get("attempts") or 1) >= max_attempts:
                    status = "failed"
                    cur.execute(
                        """UPDATE dokimasia.investigator_job
                        SET status = 'failed', lease_until = NULL,
                            error_detail = %s, finished_at = now()
                        WHERE job_id = %s""",
                        (err_name, job_id),
                    )
                    inserted = _enqueue_fallback_outbox(cur, job, err_name)
                else:
                    status = "retry"
                    cur.execute(
                        """UPDATE dokimasia.investigator_job
                        SET status = 'queued', lease_until = NULL, error_detail = %s
                        WHERE job_id = %s""",
                        (err_name, job_id),
                    )
        except Exception:
            inserted = None
            status = "error"
        telemetry.event("job_status", status, 0, retry=status == "retry", hold_alert=hold_alert)
        if lease_lost:
            decision_trace.transition("investigation_dispatch", "outbox_conflict",
                                      held=hold_alert, queued=False, level=job.get("phase1_level"))
            run.finish("skipped")
            return {"job_id": job_id, "status": "lease_lost", "error": err_name}
        if status == "retry":
            decision_trace.transition("investigation_retry", "review_failed", held=hold_alert, queued=True)
        else:
            decision_trace.transition("investigation_dispatch",
                                      "outbox_conflict" if inserted is False else
                                      "retry_exhausted" if status == "failed" else "review_failed",
                                      held=hold_alert, queued=inserted is True, level=job.get("phase1_level"))
        run.finish(status)
        return {"job_id": job_id, "status": "failed", "error": err_name}


class _WakeBroadcaster:
    """Broadcasts wake signals to one or more per-worker ``threading.Event`` objects."""

    def __init__(self, events: list[threading.Event]) -> None:
        self._events = tuple(events)

    def set(self) -> None:
        for ev in self._events:
            ev.set()

    def clear(self) -> None:
        for ev in self._events:
            ev.clear()

    def is_set(self) -> bool:
        return any(ev.is_set() for ev in self._events)


class _StopEvent(threading.Event):
    """Stop event that wakes all sleeping Investigator worker threads immediately."""

    def __init__(self, wake: _WakeBroadcaster) -> None:
        super().__init__()
        self._wake = wake

    def set(self) -> None:
        super().set()
        self._wake.set()


class InvestigatorThread(threading.Thread):
    """Per-mailbox read-only background worker running inside the mailbox daemon."""

    def __init__(
        self,
        cfg,
        dsn: str,
        *,
        stop_event: threading.Event,
        wake_event: threading.Event,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        full_body_search: bool = True,
        worker_index: int | None = None,
    ) -> None:
        mb = cfg.imap.mailbox
        name = f"investigator-{mb}" if worker_index is None else f"investigator-{mb}-{int(worker_index)}"
        super().__init__(name=name, daemon=True)
        self.cfg = cfg
        self.dsn = dsn
        self.stop_event = stop_event
        self.wake_event = wake_event
        self.poll_interval = float(poll_interval)
        self.full_body_search = bool(full_body_search)

    def run(self) -> None:
        store: Store | None = None
        box: Mailbox | None = None
        backoff = 5.0
        while not self.stop_event.is_set():
            try:
                if store is None:
                    store = Store(self.dsn)
                    store.mailbox = self.cfg.imap.mailbox
                job = claim_next_job(
                    store.db,
                    self.cfg.imap.mailbox,
                    lease_seconds=effective_lease_seconds(self.cfg),
                )
                if job is None:
                    self.wake_event.wait(timeout=self.poll_interval)
                    self.wake_event.clear()
                    backoff = 5.0
                    continue
                try:
                    if box is not None and not box.alive():
                        try:
                            box.close()
                        except Exception:
                            pass
                        box = None
                    if box is None:
                        box = Mailbox(
                            self.cfg.imap.host,
                            self.cfg.imap.port,
                            self.cfg.imap.mailbox,
                            self.cfg.imap.password,
                        )
                        box.connect()
                except Exception:
                    _release_unstarted_claim(
                        store.db,
                        int(job["job_id"]),
                        int(job.get("attempts") or 1),
                    )
                    raise
                process_one_job(
                    store.db,
                    self.cfg,
                    box,
                    job,
                    store=store,
                    full_body_search=self.full_body_search,
                )
                backoff = 5.0
            except Exception as exc:
                log.warning("investigator worker loop error (%s); retrying", type(exc).__name__)
                if box is not None:
                    try:
                        box.close()
                    except Exception:
                        pass
                    box = None
                if store is not None:
                    try:
                        store.close()
                    except Exception:
                        pass
                    store = None
                self.stop_event.wait(timeout=backoff)
                backoff = min(backoff * 2.0, 120.0)
        if box is not None:
            try:
                box.close()
            except Exception:
                pass
        if store is not None:
            try:
                store.close()
            except Exception:
                pass


def start_worker(
    cfg,
    dsn: str | None,
    *,
    poll_interval: float = DEFAULT_POLL_INTERVAL,
    full_body_search: bool = True,
    concurrency: int | None = None,
) -> tuple[threading.Event, _WakeBroadcaster, list[InvestigatorThread]] | None:
    """Start per-mailbox read-only Investigator background thread(s) (default 1, configurable up to 4)."""
    if not dsn:
        return None
    if concurrency is None:
        n_workers = effective_concurrency(cfg)
    else:
        n_workers = max(1, min(MAX_WORKER_CONCURRENCY, int(concurrency)))
    worker_wakes = [threading.Event() for _ in range(n_workers)]
    wake = _WakeBroadcaster(worker_wakes)
    stop_event = _StopEvent(wake)
    threads: list[InvestigatorThread] = []
    for idx, w_ev in enumerate(worker_wakes, start=1):
        thread = InvestigatorThread(
            cfg,
            dsn,
            stop_event=stop_event,
            wake_event=w_ev,
            poll_interval=poll_interval,
            full_body_search=full_body_search,
            worker_index=None if n_workers == 1 else idx,
        )
        thread.start()
        threads.append(thread)
    log.info(
        "investigator worker started: mailbox=%s concurrency=%d",
        getattr(getattr(cfg, "imap", None), "mailbox", ""),
        n_workers,
    )
    return stop_event, wake, threads


# --- Single-Writer CONDSTORE Outbox Drainer ----------------------------------

def _peek_inbox_state(box, uid: int) -> dict | None:
    """Read-only inspect FLAGS, optional MODSEQ, and Message-ID without setting \\Seen."""
    if hasattr(box, "peek_clawback_state"):
        return box.peek_clawback_state(uid)
    conn = getattr(box, "conn", None)
    if conn is None:
        conn = getattr(box, "_conn", None)
    if conn is None:
        return None
    status, data = conn.uid("FETCH", str(uid), "(FLAGS MODSEQ BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
    if status != "OK" or not data:
        status, data = conn.uid("FETCH", str(uid), "(FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
        if status != "OK" or not data:
            return None
    meta = b""
    hdr = b""
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2:
            if isinstance(item[0], (bytes, bytearray)):
                meta += bytes(item[0])
            if isinstance(item[1], (bytes, bytearray)):
                hdr += bytes(item[1])
        elif isinstance(item, (bytes, bytearray)):
            meta += bytes(item)
    if not meta and not hdr:
        return None
    f_m = clawback._FLAGS_RE.search(meta)
    flags = set(f_m.group(1).decode("ascii", errors="ignore").split()) if f_m else set()
    m_m = clawback._MODSEQ_RE.search(meta)
    modseq = int(m_m.group(1)) if m_m else None
    mid_m = clawback._MID_RE.search(hdr)
    mid = mid_m.group(1).decode("utf-8", errors="replace").strip() if mid_m else ""
    return {"flags": flags, "modseq": modseq, "message_id": mid}


def _apply_flag_condstore(
    box,
    uid: int,
    colour: str,
    outbox_id: int,
    modseq: int | None,
    *,
    level: int | None = None,
    thunderbird_labels: bool = False,
    current_flags=None,
    allow_dokimasia_upgrade: bool = False,
    ledger_owned: bool = False,
    opts=None,
) -> str:
    """Apply \\Flagged + optional Apple Mail colour + ``Dokimasia-<State>`` under CONDSTORE when supported.

    #112: per-ID ``MGInv<id>`` keywords are no longer written; the ``Dokimasia-<State>`` keyword
    is the ownership proof. When upgrading an existing Dokimasia-owned flag
    (``allow_dokimasia_upgrade=True``), clears stale colour bits / state keywords / Thunderbird
    labels after the additive STORE using the updated MODSEQ (via ``profile_unflag`` or
    ``remove_flag`` fallback). On an unflagged message, any other Dokimasia state keyword
    (``Dokimasia-Checked``) is removed the same way so exactly one state remains.

    Returns 'accepted', 'modified' (concurrent human flag change — caller MUST abort),
    or 'rejected'.
    """
    opts = actions._resolve_opts(opts, thunderbird_labels)
    state_level = actions._level_for_mark(level, colour)
    tag = actions.dokimasia_keyword_for(level, colour)
    if hasattr(box, "apply_investigator_flag"):
        res = box.apply_investigator_flag(uid, colour=colour, tag=tag, modseq=modseq)
        if isinstance(res, str):
            return res
        return "accepted" if res else "rejected"

    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    if not supports_kw and actions.gmail_labels_only(box, opts):
        # Gmail labels-only warnings: label, never star (labels are Dokimasia's own namespace).
        return "labelled" if actions.apply_gmail_state_label(box, uid, state_level, opts) else "rejected"
    colour_bits = actions.FLAG_COLOURS.get(colour, ()) if (supports_kw and opts.apple_mail_colours) else ()
    flag_list = ["\\Flagged", *colour_bits]
    if supports_kw:
        flag_list.append(tag)
        if opts.thunderbird_labels:
            flag_list.append(actions.thunderbird_label_for(level, colour))

    if supports_kw and current_flags:
        stale_flags = (
            actions.stale_dokimasia_flags(
                current_flags,
                colour,
                level=level,
                thunderbird_labels=opts.thunderbird_labels,
                apple_mail_colours=opts.apple_mail_colours,
            )
            if allow_dokimasia_upgrade
            else actions.stale_state_keywords(current_flags, keep=tag)
        )
    else:
        stale_flags = []
    had_seen = any(str(f).strip().lower() == "\\seen" for f in (current_flags or ()))

    if modseq is not None and hasattr(box, "profile_flag") and getattr(box, "conn", None) is not None:
        add_res = str(box.profile_flag(uid, modseq, flag_list))
        if add_res != "accepted":
            return add_res
        if stale_flags:
            state2 = _peek_inbox_state(box, uid)
            if state2 is None:
                return "modified"
            flags2_low = {str(f).strip().lower() for f in (state2.get("flags") or ())}
            if "\\flagged" not in flags2_low or (not had_seen and "\\seen" in flags2_low):
                return "modified"
            stale_now = [f for f in stale_flags if f.lower() in flags2_low]
            if stale_now:
                modseq2 = state2.get("modseq")
                if modseq2 is not None and hasattr(box, "profile_unflag"):
                    rm_res = str(box.profile_unflag(uid, modseq2, stale_now))
                    if rm_res != "accepted":
                        return rm_res
                elif hasattr(box, "remove_flag"):
                    for old_f in stale_now:
                        try:
                            box.remove_flag(uid, old_f)
                        except Exception:
                            pass
        actions.apply_gmail_state_label(box, uid, state_level, opts)
        return "accepted"

    # Fallback when server lacks CONDSTORE / MODSEQ.
    if colour:
        applied, starred, _labelled = actions._set_flag_colour_detail(
            box,
            uid,
            colour,
            level=level,
            allow_dokimasia_upgrade=allow_dokimasia_upgrade,
            ledger_owned=ledger_owned,
            opts=opts,
        )
        if not applied:
            return "modified"
        return "accepted" if starred else "labelled"
    else:
        if not box.add_flag(uid, "\\Flagged"):
            return "rejected"
        if supports_kw:
            try:
                box.add_flag(uid, tag)
            except Exception:
                pass
    return "accepted"


def _move_to_review_verified(box, uid: int, target_folder: str, expected_mid: str) -> tuple[bool, str]:
    """Message-ID-verified COPY + guarded single-UID EXPUNGE into quarantine."""
    if hasattr(box, "ensure_folder") and box.ensure_folder(target_folder) is False:
        return False, "folder_create_failed"
    with telemetry.span("copy_verify") as step:
        copied = box.copy_to(uid, target_folder, expected_mid)
        step.finish("ok" if copied else "error", verified=bool(copied))
    if not copied:
        return False, "copy_unverified_flagged_only"
    with telemetry.span("expunge_verify") as step:
        expunged = box.safe_expunge(uid)
        step.finish("ok" if expunged else "uncertain", verified=bool(expunged))
    if not expunged:
        return False, "copied_expunge_uncertain"
    return True, f"moved:{target_folder}"


def _update_mail_evidence(cur, mailbox: str, uidvalidity: int, uid: int, patch: dict[str, Any]) -> None:
    """Merge investigator result into dokimasia.mail.decision_evidence (text column storing JSON)."""
    cur.execute(
        """UPDATE dokimasia.mail
        SET decision_evidence = (
            CASE WHEN pg_input_is_valid(decision_evidence, 'jsonb')
                 THEN decision_evidence::jsonb ELSE '{}'::jsonb END
            || %s::jsonb
        )::text
        WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
        (
            _pg_json({"investigator": patch}),
            mailbox,
            int(uidvalidity),
            int(uid),
        ),
    )


def _update_decision_source_folder(cur, mailbox: str, uidvalidity: int, uid: int, folder: str) -> None:
    """Keep open mail decision.source_folder synchronized when a message moves to quarantine."""
    target = (folder or "").strip()
    if not target or target.upper() == "INBOX" or uidvalidity <= 0 or uid <= 0:
        return
    cur.execute("SELECT to_regclass('dokimasia.decision') IS NOT NULL AS ok")
    if not _first_col(cur.fetchone()):
        return
    cur.execute(
        """UPDATE dokimasia.decision
        SET source_folder = %s
        WHERE lower(mailbox) = %s
          AND kind = 'mail'
          AND source_id = %s
          AND status = 'open'
          AND profile_source_key IS NULL
          AND COALESCE(source_folder, 'INBOX') <> %s""",
        (target, mailbox.strip().lower(), f"{int(uidvalidity)}:{int(uid)}", target),
    )


def _finish_outbox(cur, outbox_id: int, status: str, detail: str) -> None:
    cur.execute(
        """UPDATE dokimasia.investigator_outbox
        SET status = %s, detail = %s, finished_at = clock_timestamp()
        WHERE outbox_id = %s""",
        (status, detail[:300], int(outbox_id)),
    )


def _format_outbox_alert(row: dict, payload: dict) -> tuple[str, str]:
    """Compose a privacy-safe Decision Card notice for an investigator outbox item."""
    from . import i18n
    from .cards import notice_context

    outcome = str(row["outcome"])
    level = int(row["target_level"])
    facts = payload.get("facts") if isinstance(payload.get("facts"), dict) else {}
    sender = str(facts.get("from_addr") or i18n.t("outbox.unknown_sender"))
    subject = str(facts.get("subject") or "")[:120]
    summary = str(row.get("summary") or "").strip()
    reasons = [str(r) for r in (row.get("reasons") or ()) if str(r).strip()][:3]

    if outcome == "upgrade":
        header = i18n.t("outbox.upgrade_header", level=level, sender=sender)
        kind = "high" if level >= 2 else "review"
    elif outcome == "fallback_alert":
        header = i18n.t("outbox.fallback_header", sender=sender)
        kind = "high" if level >= 2 else "review"
    else:
        header = i18n.t("outbox.human_header", sender=sender)
        kind = "high" if level >= 2 else "review"

    lines = [header]
    if subject:
        lines.append(i18n.t("outbox.subject_line", subject=subject))
    if summary:
        lines.append(i18n.t("alert.ai_research_prefix") + summary)
    for r in reasons:
        lines.append(f"· {r}")
    return kind, notice_context("\n".join(lines))


def _profile_imap_blocked_reason(
    db,
    mailbox: str,
    cfg,
    from_addr: str,
    expected_mid: str,
) -> str | None:
    """Enforce unified mailbox write circuit breaker (card_only, outbox halt, trusted/held) before IMAP writes."""
    if getattr(getattr(cfg, "actions", None), "mode", "dark") == "card_only":
        return "profile_card_only"
    try:
        with db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT to_regclass('dokimasia.profile_action_policy') IS NOT NULL AS ok")
            if (cur.fetchone() or {}).get("ok"):
                from . import profile_actions
                if profile_actions.is_paused(cur, mailbox):
                    return "profile_card_only"
            cur.execute("SELECT to_regclass('dokimasia.profile_action_outbox') IS NOT NULL AS ok")
            if (cur.fetchone() or {}).get("ok"):
                cur.execute(
                    """SELECT EXISTS (
                        SELECT 1 FROM dokimasia.profile_action_outbox
                        WHERE mailbox = %s AND status IN ('applying', 'copy_verified', 'uncertain')
                    ) AS halted""",
                    (mailbox,),
                )
                if (cur.fetchone() or {}).get("halted"):
                    return "profile_outbox_halted"
            trusted = {str(a).strip().lower() for a in (getattr(cfg, "trusted_senders", ()) or ())}
            if from_addr and from_addr.strip().lower() in trusted:
                return "profile_trusted_sender"
            if from_addr and expected_mid:
                cur.execute("SELECT to_regclass('dokimasia.card_action') IS NOT NULL AS ok")
                if (cur.fetchone() or {}).get("ok"):
                    cur.execute(
                        """SELECT EXISTS (
                            SELECT 1 FROM dokimasia.card_action
                            WHERE mailbox = %s AND addr = %s AND mid = %s
                              AND used_at IS NOT NULL AND action IN ('hold', 'junk')
                        ) AS held""",
                        (mailbox, from_addr, expected_mid),
                    )
                    if (cur.fetchone() or {}).get("held"):
                        return "profile_human_hold"
    except Exception as exc:
        log.warning("investigator mailbox write guard check failed (%s); blocking IMAP write", type(exc).__name__)
        return "profile_guard_unavailable"
    return None


_ADVERSE_HUMAN_CHOICES = (
    "review_spam",
    "flag_spam",
    "hold",
    "block",
    "junk",
    "move_junk",
    "quarantine",
)


def _has_adverse_human_decision(cur, mailbox: str, message_id: str, uidvalidity: int, uid: int) -> bool:
    """Return True if a human has already recorded an adverse mail choice (spam/hold/block) for this message."""
    cur.execute("SELECT to_regclass('dokimasia.decision_audit') IS NOT NULL AS ok")
    reg_val = _first_col(cur.fetchone())
    if reg_val is not True:
        return False
    source_ids = [s for s in (
        f"{int(uidvalidity)}:{int(uid)}",
        f"uid:{int(uidvalidity)}:{int(uid)}",
        (message_id or "").strip(),
    ) if s]
    if not source_ids:
        return False
    cur.execute(
        """SELECT 1 FROM dokimasia.decision_audit
        WHERE lower(mailbox) = lower(%s)
          AND kind = 'mail'
          AND source_id = ANY(%s)
          AND lower(choice) = ANY(%s)
        LIMIT 1""",
        (mailbox, source_ids, list(_ADVERSE_HUMAN_CHOICES)),
    )
    row = cur.fetchone()
    return row is not None and _first_col(row) == 1


def _cleared_disputed_asks(ev: dict[str, Any]) -> set[str]:
    """Return finite allowlisted ask keys cleared by Stage-2 reassessment (never mutating Stage-1 audit)."""
    out: set[str] = set()
    sources = [ev.get("disputed_asks_cleared")]
    inv_ev = ev.get("investigator")
    if isinstance(inv_ev, dict):
        sources.append(inv_ev.get("disputed_asks_cleared"))
    for src in sources:
        if isinstance(src, (list, tuple, set)):
            for item in src:
                if isinstance(item, str) and item in investigator.INVESTIGATOR_ASK_KEYS:
                    out.add(item)
    return out


def _filter_deferred_asks(raw_asks: Any, cleared: set[str]) -> dict[str, Any] | None:
    """Return a copy of asks_for with any Stage-2 cleared disputed asks set to False."""
    if not isinstance(raw_asks, dict):
        return None
    if not cleared:
        return dict(raw_asks)
    filtered = dict(raw_asks)
    for key in cleared:
        filtered[key] = False
    return filtered


def _commit_deferred_thread_turn(store, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """Idempotently commit a deferred thread_turn_snapshot from mail.decision_evidence after Investigator clear."""
    db = getattr(store, "db", None)
    if db is None or not mailbox or uidvalidity <= 0 or uid <= 0:
        return False
    try:
        tx_ctx = _pg_tx(db) if hasattr(db, "__enter__") else nullcontext()
        cleared_asks: set[str] = set()
        with tx_ctx, db.cursor() as cur:
            cur.execute(
                """SELECT decision_evidence, message_id FROM dokimasia.mail
                WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                FOR UPDATE""",
                (mailbox, int(uidvalidity), int(uid)),
            )
            mrow = cur.fetchone()
            if not mrow:
                return False
            if isinstance(mrow, dict):
                raw_ev = mrow.get("decision_evidence")
                row_mid = str(mrow.get("message_id") or "")
            else:
                raw_ev = mrow[0]
                row_mid = str(mrow[1] or "") if len(mrow) > 1 else ""
            ev = json.loads(raw_ev) if isinstance(raw_ev, str) and raw_ev.strip().startswith("{") else (
                dict(raw_ev) if isinstance(raw_ev, dict) else {}
            )
            if (
                not isinstance(ev, dict)
                or ev.get("hard")
                or ev.get("vt_late_malicious")
                or ev.get("deferred_learning_vetoed")
                or ev.get("vt_deferred_pending")
                or ev.get("deferred_thread_turn_committed")
            ):
                return False
            from . import virustotal as _vt
            if _vt.has_pending_deferred_vt(cur, mailbox, uidvalidity, uid):
                return False
            snap = ev.get("thread_turn_snapshot")
            if not isinstance(snap, dict):
                return False
            if snap.get("participant_shift") or str(snap.get("dmarc") or "").lower() == "fail":
                return False
            mid = str(snap.get("message_id") or row_mid or "")
            if _has_adverse_human_decision(cur, mailbox, mid, uidvalidity, uid):
                return False
            cleared_asks = _cleared_disputed_asks(ev)
            ev["deferred_thread_turn_committed"] = True
            cur.execute(
                """UPDATE dokimasia.mail
                SET decision_evidence = %s
                WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
                (json.dumps(ev, ensure_ascii=False, default=str), mailbox, int(uidvalidity), int(uid)),
            )
        from . import conversation as conv_mod
        conv_mod.record_thread_turn(
            store,
            mailbox,
            message_id=mid,
            refs=list(snap.get("refs") or ()),
            subject_key_text=str(snap.get("subject_key_text") or ""),
            from_addr=str(snap.get("from_addr") or ""),
            reply_to_domain=str(snap.get("reply_to_domain") or ""),
            cc_addrs=list(snap.get("cc_addrs") or ()),
            asks_for=_filter_deferred_asks(snap.get("asks_for"), cleared_asks),
            initiated_by=str(snap.get("initiated_by") or "external"),
            has_external_links=bool(snap.get("has_external_links")),
            has_attachments=bool(snap.get("has_attachments")),
            origin_pretext_flags=list(snap.get("origin_pretext_flags") or ()),
        )
        return True
    except Exception:
        try:
            if not getattr(db, "autocommit", False):
                db.rollback()
        except Exception:
            pass
        return False


def _commit_deferred_learning(store, mailbox: str, uidvalidity: int, uid: int) -> bool:
    """Idempotently commit deferred sender/domain/contact baselines after validated safe clear and VT completion.

    Never commits if already committed (replay-safe), if hard-flagged, if deferred VT is still pending
    or recorded a late malicious hit, or if a human already recorded an adverse decision. Marks
    `deferred_learning_committed` only after baseline updates succeed (crash-safe).
    """
    db = getattr(store, "db", None)
    if db is None or not mailbox or uidvalidity <= 0 or uid <= 0:
        return False
    try:
        from . import virustotal as _vt
        tx_ctx = _pg_tx(db) if hasattr(db, "__enter__") else nullcontext()
        snap = None
        cleared_asks: set[str] = set()
        with tx_ctx, db.cursor() as cur:
            cur.execute(
                """SELECT decision_evidence, message_id FROM dokimasia.mail
                WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                FOR UPDATE""",
                (mailbox, int(uidvalidity), int(uid)),
            )
            mrow = cur.fetchone()
            if not mrow:
                return False
            if isinstance(mrow, dict):
                raw_ev = mrow.get("decision_evidence")
                row_mid = str(mrow.get("message_id") or "")
            else:
                raw_ev = mrow[0]
                row_mid = str(mrow[1] or "") if len(mrow) > 1 else ""
            ev = json.loads(raw_ev) if isinstance(raw_ev, str) and raw_ev.strip().startswith("{") else (
                dict(raw_ev) if isinstance(raw_ev, dict) else {}
            )
            if (
                not isinstance(ev, dict)
                or ev.get("hard")
                or ev.get("vt_late_malicious")
                or ev.get("deferred_learning_vetoed")
                or ev.get("vt_deferred_pending")
                or ev.get("deferred_learning_committed")
            ):
                return False
            if _vt.has_pending_deferred_vt(cur, mailbox, uidvalidity, uid):
                return False
            cand_snap = ev.get("deferred_learning")
            if not isinstance(cand_snap, dict):
                return False
            mid = str(cand_snap.get("message_id") or row_mid or "")
            if _has_adverse_human_decision(cur, mailbox, mid, uidvalidity, uid):
                return False
            cleared_asks = _cleared_disputed_asks(ev)
            snap = dict(cand_snap)

        if snap is None:
            return False

        from_addr = str(snap.get("from_addr") or "").strip().lower()
        domain = str(snap.get("domain") or "").strip().lower()
        display_name = str(snap.get("display_name") or "")
        auth_ok = bool(snap.get("auth_ok"))
        dmarc_pass = bool(snap.get("dmarc_pass"))
        established_contact = bool(snap.get("established_contact"))
        asks_for = _filter_deferred_asks(snap.get("asks_for"), cleared_asks) or {}
        intent = str(snap.get("intent") or "")
        infra_facts = {
            "from_domain": str(snap.get("from_domain") or ""),
            "registrable_domain": domain,
        }
        infra_override = snap.get("infra") if isinstance(snap.get("infra"), dict) else None
        lang_override = str(snap.get("lang") or "")
        style_feats = snap.get("style_feats") if isinstance(snap.get("style_feats"), dict) else None
        conv_enabled = os.environ.get("DOKIMASIA_CONVERSATION_PROFILES", "1") != "0"

        if auth_ok and from_addr:
            from . import tone as tone_mod
            try:
                tone_mod.record_sender_infra(
                    store,
                    mailbox,
                    from_addr,
                    None,
                    "",
                    facts=infra_facts,
                    infra_override=infra_override,
                    lang_override=lang_override,
                )
            except Exception as exc:
                log.warning("deferred sender_infra update unavailable: %s", type(exc).__name__)

            if conv_enabled:
                from . import conversation as conv_mod
                if style_feats:
                    try:
                        conv_mod.check_and_update_sender_style(
                            store,
                            mailbox,
                            from_addr,
                            None,
                            "",
                            facts=infra_facts,
                            asks_for=asks_for,
                            intent=intent,
                            established=established_contact,
                            dry_run=False,
                            feats_override=style_feats,
                        )
                    except Exception as exc:
                        log.warning("deferred sender_style_profile update unavailable: %s", type(exc).__name__)
                    if dmarc_pass and domain:
                        try:
                            conv_mod.check_and_update_domain_style(
                                store,
                                mailbox,
                                domain,
                                style_feats,
                                asks_for=asks_for,
                                dmarc_pass=True,
                                dry_run=False,
                            )
                        except Exception as exc:
                            log.warning("deferred domain_style_profile update unavailable: %s", type(exc).__name__)
                try:
                    conv_mod.record_contact_display_name(
                        store,
                        mailbox,
                        from_addr,
                        display_name,
                        domain,
                    )
                except Exception as exc:
                    log.warning("deferred contact_identity_graph update unavailable: %s", type(exc).__name__)

        tx_ctx2 = _pg_tx(db) if hasattr(db, "__enter__") else nullcontext()
        with tx_ctx2, db.cursor() as cur:
            cur.execute(
                """SELECT decision_evidence FROM dokimasia.mail
                WHERE mailbox = %s AND uidvalidity = %s AND uid = %s
                FOR UPDATE""",
                (mailbox, int(uidvalidity), int(uid)),
            )
            mrow2 = cur.fetchone()
            if mrow2 is not None:
                raw_ev2 = mrow2.get("decision_evidence") if isinstance(mrow2, dict) else mrow2[0]
                ev2 = json.loads(raw_ev2) if isinstance(raw_ev2, str) and raw_ev2.strip().startswith("{") else (
                    dict(raw_ev2) if isinstance(raw_ev2, dict) else {}
                )
                if not ev2.get("hard") and not ev2.get("vt_late_malicious") and not ev2.get("deferred_learning_vetoed"):
                    ev2["deferred_learning_committed"] = True
                    ev2["deferred_learning_effect_key"] = f"dl:{int(uidvalidity)}:{int(uid)}"
                    cur.execute(
                        """UPDATE dokimasia.mail
                        SET decision_evidence = %s
                        WHERE mailbox = %s AND uidvalidity = %s AND uid = %s""",
                        (json.dumps(ev2, ensure_ascii=False, default=str), mailbox, int(uidvalidity), int(uid)),
                    )
        return True
    except Exception:
        try:
            if not getattr(db, "autocommit", False):
                db.rollback()
        except Exception:
            pass
        return False


def _is_hit_row(row) -> bool:
    """True iff a cursor row holds an integer 1 from `SELECT 1 ...` (excludes bool True mocks)."""
    val = _first_col(row)
    return type(val) is int and val == 1


def _delayed_clear_blocked_reason(
    db,
    mailbox: str,
    *,
    uidvalidity: int,
    uid: int,
    expected_mid: str = "",
    from_addr: str = "",
    job_id: int | None = None,
    raw_flags: list[str] | tuple[str, ...] = (),
    phase1_level: int = 0,
) -> str | None:
    """Block a delayed Stage-2 auto-clear if a human decision or stronger warning superseded it.

    Returns 'human_decision_preserved', 'warning_superseded', or None.
    """
    flags_low = {str(f).strip().lower() for f in (raw_flags or ()) if f}
    if int(phase1_level or 0) < 3 and actions.dokimasia_keyword_for(3, "red").lower() in flags_low:
        return "warning_superseded"
    if db is None or not mailbox or uidvalidity <= 0 or uid <= 0:
        return None
    source_ids = [s for s in (
        f"{int(uidvalidity)}:{int(uid)}",
        f"uid:{int(uidvalidity)}:{int(uid)}",
        (expected_mid or "").strip(),
    ) if s]
    use_savepoint = False
    if hasattr(db, "get_transaction_status"):
        try:
            from psycopg2.extensions import TRANSACTION_STATUS_INTRANS
            use_savepoint = db.get_transaction_status() == TRANSACTION_STATUS_INTRANS
        except Exception:
            use_savepoint = False
    else:
        use_savepoint = not bool(getattr(db, "autocommit", True))
    try:
        with db.cursor() as cur:
            if use_savepoint:
                cur.execute("SAVEPOINT mg_delayed_clear_chk")
            try:
                cur.execute("SELECT to_regclass('dokimasia.decision_audit') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True and source_ids:
                    cur.execute(
                        """SELECT 1 FROM dokimasia.decision_audit
                        WHERE lower(mailbox) = lower(%s)
                          AND kind = 'mail'
                          AND source_id = ANY(%s)
                          AND lower(coalesce(choice, '')) <> 'deep_investigate'
                          AND lower(coalesce(actor, '')) NOT LIKE 'dokimasia:%%'
                        LIMIT 1""",
                        (mailbox, source_ids),
                    )
                    if _is_hit_row(cur.fetchone()):
                        if use_savepoint:
                            cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                        return "human_decision_preserved"

                cur.execute("SELECT to_regclass('dokimasia.decision') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True and source_ids:
                    cur.execute(
                        """SELECT 1 FROM dokimasia.decision
                        WHERE lower(mailbox) = lower(%s)
                          AND kind = 'mail'
                          AND source_id = ANY(%s)
                          AND status = 'answered'
                          AND advice_for IS NULL
                        LIMIT 1""",
                        (mailbox, source_ids),
                    )
                    if _is_hit_row(cur.fetchone()):
                        if use_savepoint:
                            cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                        return "human_decision_preserved"

                cur.execute("SELECT to_regclass('dokimasia.card_action') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True:
                    cur.execute(
                        """SELECT 1 FROM dokimasia.card_action
                        WHERE lower(mailbox) = lower(%s)
                          AND action IN ('hold', 'junk')
                          AND (
                              used_at IS NOT NULL
                              OR lower(coalesce(result, '')) IN ('wacht', 'held', 'junked', 'moved', 'flagged')
                          )
                          AND (
                              (uidvalidity = %s AND uid = %s)
                              OR (
                                  %s <> '' AND %s <> ''
                                  AND lower(coalesce(addr, '')) = lower(%s)
                                  AND coalesce(mid, '') = %s
                              )
                          )
                        LIMIT 1""",
                        (
                            mailbox,
                            int(uidvalidity),
                            int(uid),
                            (from_addr or "").strip(),
                            (expected_mid or "").strip(),
                            (from_addr or "").strip(),
                            (expected_mid or "").strip(),
                        ),
                    )
                    if _is_hit_row(cur.fetchone()):
                        if use_savepoint:
                            cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                        return "human_decision_preserved"

                if job_id is not None and int(job_id) > 0:
                    cur.execute("SELECT to_regclass('dokimasia.investigator_outbox') IS NOT NULL AS ok")
                    if _first_col(cur.fetchone()) is True:
                        cur.execute(
                            """SELECT 1 FROM dokimasia.investigator_outbox
                            WHERE lower(mailbox) = lower(%s)
                              AND uidvalidity = %s
                              AND uid = %s
                              AND job_id > %s
                              AND target_level > 0
                            LIMIT 1""",
                            (mailbox, int(uidvalidity), int(uid), int(job_id)),
                        )
                        if _is_hit_row(cur.fetchone()):
                            if use_savepoint:
                                cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                            return "warning_superseded"

                cur.execute("SELECT to_regclass('dokimasia.vt_late_escalation') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True:
                    cur.execute(
                        """SELECT 1 FROM dokimasia.vt_late_escalation
                        WHERE lower(mailbox) = lower(%s)
                          AND uidvalidity = %s
                          AND uid = %s
                          AND status IN ('queued', 'applied', 'uncertain')
                        LIMIT 1""",
                        (mailbox, int(uidvalidity), int(uid)),
                    )
                    if _is_hit_row(cur.fetchone()):
                        if use_savepoint:
                            cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                        return "warning_superseded"

                cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
                if _first_col(cur.fetchone()) is True:
                    cur.execute(
                        """SELECT decision_evidence FROM dokimasia.mail
                        WHERE lower(mailbox) = lower(%s)
                          AND uidvalidity = %s
                          AND uid = %s
                        LIMIT 1""",
                        (mailbox, int(uidvalidity), int(uid)),
                    )
                    ev_row = cur.fetchone()
                    if ev_row is not None:
                        raw_ev = ev_row.get("decision_evidence") if isinstance(ev_row, dict) else ev_row[0]
                        ev_d = (
                            json.loads(raw_ev)
                            if isinstance(raw_ev, str) and raw_ev.strip().startswith("{")
                            else (dict(raw_ev) if isinstance(raw_ev, dict) else {})
                        )
                        if ev_d.get("vt_late_malicious"):
                            if use_savepoint:
                                cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                            return "warning_superseded"
                if use_savepoint:
                    cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
            except Exception:
                if use_savepoint:
                    try:
                        cur.execute("ROLLBACK TO SAVEPOINT mg_delayed_clear_chk")
                        cur.execute("RELEASE SAVEPOINT mg_delayed_clear_chk")
                    except Exception:
                        pass
                raise
    except Exception as exc:
        log.warning("delayed-clear guard check unavailable (%s); preserving existing warning", type(exc).__name__)
        return "warning_superseded"
    return None


def _table_has_column(cur, regclass: str, column: str) -> bool:
    cur.execute(
        """SELECT EXISTS (
            SELECT 1 FROM pg_catalog.pg_attribute
            WHERE attrelid = to_regclass(%s)
              AND attname = %s
              AND NOT attisdropped
        ) AS ok""",
        (regclass, column),
    )
    return _first_col(cur.fetchone()) is True


def _reconcile_cleared_decision_and_notices(
    cur,
    mailbox: str,
    uidvalidity: int,
    uid: int,
) -> tuple[int, int]:
    """Expire still-open mail Decision Cards, suppress unsent push rows, and cancel pending sole-member batches.

    Never touches already-answered decisions, already-printed alerts, or already-sent notification batches.
    Returns (expired_decisions, cancelled_batches).
    """
    if not mailbox or uidvalidity <= 0 or uid <= 0:
        return 0, 0
    cur.execute("SELECT to_regclass('dokimasia.decision') IS NOT NULL AS ok")
    if _first_col(cur.fetchone()) is not True:
        return 0, 0
    cur.execute("SELECT to_regclass('dokimasia.decision_notice_batch') IS NOT NULL AS ok")
    has_batch = _first_col(cur.fetchone()) is True
    cur.execute("SELECT to_regclass('dokimasia.decision_notice_member') IS NOT NULL AS ok")
    has_member = _first_col(cur.fetchone()) is True
    cur.execute("SELECT to_regclass('dokimasia.alerts') IS NOT NULL AS ok")
    has_alerts = _first_col(cur.fetchone()) is True
    has_decision_suppress = _table_has_column(cur, "dokimasia.decision", "suppress_push")
    has_alerts_suppress = has_alerts and _table_has_column(cur, "dokimasia.alerts", "suppress_push")

    source_id = f"{int(uidvalidity)}:{int(uid)}"

    # Lock linked notice batches FIRST in deterministic b.id order (matching
    # decision_notices._send_batch: decision_notice_batch -> alerts) to eliminate
    # AB-BA deadlocks and ensure READ COMMITTED observes any in-flight send commit
    # before evaluating already_sent_expr.
    if has_batch:
        batch_subqueries: list[str] = []
        batch_params: list[Any] = []
        if has_member:
            batch_subqueries.append(
                """SELECT m.batch_id
                FROM dokimasia.decision d
                JOIN dokimasia.decision_notice_member m ON m.decision_id = d.id
                WHERE lower(d.mailbox) = lower(%s)
                  AND d.kind = 'mail'
                  AND d.source_id = %s
                  AND d.status = 'open'
                  AND d.advice_for IS NULL
                  AND d.answered_at IS NULL
                  AND d.choice IS NULL
                  AND d.effect_ref IS NULL"""
            )
            batch_params.extend((mailbox, source_id))
        batch_subqueries.append(
            """SELECT b_src.id
            FROM dokimasia.decision d
            JOIN dokimasia.decision_notice_batch b_src ON b_src.source_alert = d.alert_id
            WHERE lower(d.mailbox) = lower(%s)
              AND d.kind = 'mail'
              AND d.source_id = %s
              AND d.status = 'open'
              AND d.advice_for IS NULL
              AND d.answered_at IS NULL
              AND d.choice IS NULL
              AND d.effect_ref IS NULL
              AND d.alert_id IS NOT NULL"""
        )
        batch_params.extend((mailbox, source_id))
        cur.execute(
            f"""SELECT b.id
            FROM dokimasia.decision_notice_batch b
            WHERE b.id IN ({' UNION '.join(batch_subqueries)})
            ORDER BY b.id
            FOR UPDATE""",
            tuple(batch_params),
        )
        cur.fetchall()

    sent_clauses: list[str] = []
    if has_batch and has_member:
        sent_clauses.append(
            """EXISTS (
                SELECT 1 FROM dokimasia.decision_notice_member m_sent
                JOIN dokimasia.decision_notice_batch b_sent ON b_sent.id = m_sent.batch_id
                WHERE m_sent.decision_id = dokimasia.decision.id
                  AND b_sent.state IN ('sent', 'uncertain')
            )"""
        )
    if has_batch:
        sent_clauses.append(
            """(dokimasia.decision.alert_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM dokimasia.decision_notice_batch b_src
                WHERE b_src.source_alert = dokimasia.decision.alert_id
                  AND b_src.state IN ('sent', 'uncertain')
            ))"""
        )
    if has_alerts:
        sent_clauses.append(
            """(dokimasia.decision.alert_id IS NOT NULL AND EXISTS (
                SELECT 1 FROM dokimasia.alerts a_sent
                WHERE a_sent.id = dokimasia.decision.alert_id
                  AND lower(a_sent.mailbox) = lower(dokimasia.decision.mailbox)
                  AND a_sent.printed_at IS NOT NULL
            ))"""
        )
    already_sent_expr = " OR ".join(sent_clauses) if sent_clauses else "FALSE"

    set_clauses = ["status = 'expired'"]
    if has_decision_suppress:
        set_clauses.append(
            f"suppress_push = CASE WHEN ({already_sent_expr}) THEN suppress_push ELSE true END"
        )
    cur.execute(
        f"""UPDATE dokimasia.decision
        SET {', '.join(set_clauses)}
        WHERE lower(mailbox) = lower(%s)
          AND kind = 'mail'
          AND source_id = %s
          AND status = 'open'
          AND advice_for IS NULL
          AND answered_at IS NULL
          AND choice IS NULL
          AND effect_ref IS NULL
        RETURNING id, alert_id, ({already_sent_expr}) AS already_sent""",
        (mailbox, source_id),
    )
    expired_ids: list[int] = []
    unsent_alert_ids: list[int] = []
    for row in cur.fetchall():
        if isinstance(row, dict):
            did = row.get("id")
            aid = row.get("alert_id")
            already_sent = bool(row.get("already_sent"))
        else:
            did = row[0] if len(row) > 0 else None
            aid = row[1] if len(row) > 1 else None
            already_sent = bool(row[2]) if len(row) > 2 else False
        if did is not None:
            expired_ids.append(int(did))
        if aid is not None and not already_sent:
            unsent_alert_ids.append(int(aid))

    if unsent_alert_ids and has_alerts_suppress:
        no_sent_source_batch = (
            """AND NOT EXISTS (
                SELECT 1 FROM dokimasia.decision_notice_batch b_src
                WHERE b_src.source_alert = dokimasia.alerts.id
                  AND b_src.state IN ('sent', 'uncertain')
            )"""
            if has_batch else ""
        )
        cur.execute(
            f"""UPDATE dokimasia.alerts
            SET suppress_push = true
            WHERE id = ANY(%s)
              AND lower(mailbox) = lower(%s)
              AND printed_at IS NULL
              AND suppress_push IS NOT TRUE
              {no_sent_source_batch}""",
            (unsent_alert_ids, mailbox),
        )

    cancelled = 0
    if expired_ids and has_batch and has_member:
        cur.execute(
            """UPDATE dokimasia.decision_notice_batch b
            SET state = 'cancelled'
            WHERE b.state = 'pending'
              AND EXISTS (
                  SELECT 1 FROM dokimasia.decision_notice_member m
                  WHERE m.batch_id = b.id AND m.decision_id = ANY(%s)
              )
              AND NOT EXISTS (
                  SELECT 1 FROM dokimasia.decision_notice_member m2
                  JOIN dokimasia.decision d2 ON d2.id = m2.decision_id
                  WHERE m2.batch_id = b.id
                    AND (
                        d2.status = 'open'
                        OR (
                            b.kind = 'night'
                            AND d2.status <> 'withdrawn'
                            AND COALESCE((to_jsonb(d2)->>'suppress_push')::boolean, false) IS NOT TRUE
                        )
                    )
              )""",
            (expired_ids,),
        )
        cancelled = max(0, int(cur.rowcount or 0))
    # Belt-and-suspenders: supersede any still-pending automatic Stage-1 pilot flag/move
    # for this delivery so profile_actions.drain() can never re-flag an already-cleared mail.
    cur.execute(
        """SELECT (to_regclass('dokimasia.profile_action_outbox') IS NOT NULL
                   AND to_regclass('dokimasia.profile_decision_source') IS NOT NULL
                   AND to_regclass('dokimasia.profile_action_receipt') IS NOT NULL
                   AND to_regclass('dokimasia.profile_action_event') IS NOT NULL) AS ok"""
    )
    if _first_col(cur.fetchone()) is True:
        cur.execute(
            """WITH superseded AS (
                UPDATE dokimasia.profile_action_outbox o
                SET status = 'no_effect'
                FROM dokimasia.profile_decision_source s
                WHERE o.mailbox = s.mailbox
                  AND o.source_key = s.source_key
                  AND lower(o.mailbox) = lower(%s)
                  AND s.uidvalidity = %s
                  AND s.uid = %s
                  AND o.version = 'profile_action_v1'
                  AND o.status = 'pending'
                  AND o.effective_action IN ('flag', 'move')
                RETURNING o.action_id
            ),
            rcpt AS (
                INSERT INTO dokimasia.profile_action_receipt (action_id, status, reason, proof)
                SELECT action_id, 'no_effect', 'stage2_cleared', '{"superseded_by":"stage2_clear"}'::jsonb
                FROM superseded
                ON CONFLICT (action_id) DO NOTHING
            )
            INSERT INTO dokimasia.profile_action_event (action_id, event, details)
            SELECT action_id, 'stage2_cleared', '{"status":"no_effect","superseded_by":"stage2_clear"}'::jsonb
            FROM superseded""",
            (mailbox, int(uidvalidity), int(uid)),
        )
    return len(expired_ids), cancelled


def _checked_enabled(cfg) -> bool:
    acts = getattr(cfg, "actions", None)
    return bool(getattr(acts, "mark_checked", False) is True and getattr(acts, "mode", "dark") != "dark")


def _checked_action(*args, effects=None, **kwargs):
    effects = [] if effects is None else effects
    with telemetry.span("checked") as step:
        detail = _stamp_checked_after_stage2(*args, effects=effects, **kwargs)
        reason = detail.partition(":")[0]
        if reason.startswith("checked_profile_"):
            reason = reason.removeprefix("checked_")
        elif reason in ("checked_human_decision_preserved", "checked_warning_superseded"):
            reason = reason.removeprefix("checked_")
        if reason.startswith("profile_"):
            effects.append("profile_restricted")
        elif reason in ("human_decision_preserved", "warning_superseded"):
            effects.append(reason)
        else:
            effects.append({
                "checked": "checked_applied",
                "checked_not_in_inbox": "message_missing",
                "checked_message_id_mismatch": "identity_mismatch",
                "checked_uidvalidity_mismatch": "identity_mismatch",
                "checked_disabled": "checked_disabled",
            }.get(reason, "checked_refused"))
        step.finish("applied" if detail == "checked" else "blocked",
                    checked=detail == "checked", action_reason=reason,
                    mailbox_effects=effects)
    decision_trace.transition("investigation_effect", reason, level=0)
    return detail


def _stamp_checked_after_stage2(
    box,
    cfg,
    db,
    mailbox: str,
    *,
    uidvalidity: int,
    uid: int,
    expected_mid: str,
    from_addr: str = "",
    clear_owned_warning: bool = False,
    job_id: int | None = None,
    phase1_level: int = 0,
    effects: list[str] | None = None,
) -> str:
    """#106: Stage 2 reached a FINAL clean verdict — swap any owned warning for ``Dokimasia-Checked``.

    Runs in the single-writer main loop (never in the read-only investigator). Never touches a
    human ``\\Flagged``, a later human decision, or a superseding stronger warning.
    Returns a short metadata-only detail string for evidence.
    """
    if box is None or not _checked_enabled(cfg):
        return "checked_disabled"
    block = _profile_imap_blocked_reason(db, mailbox, cfg, from_addr, expected_mid)
    if block:
        return f"checked_{block}"
    uv = box.select("INBOX", readonly=False)
    if uv and uidvalidity and int(uv) != int(uidvalidity):
        return "checked_uidvalidity_mismatch"
    state = _peek_inbox_state(box, uid)
    if state is None:
        return "checked_not_in_inbox"
    if expected_mid and (
        not state.get("message_id") or state["message_id"].strip().lower() != expected_mid.lower()
    ):
        return "checked_message_id_mismatch"
    raw_flags = list(state.get("flags") or ())
    delayed_block = _delayed_clear_blocked_reason(
        db,
        mailbox,
        uidvalidity=uidvalidity,
        uid=uid,
        expected_mid=expected_mid,
        from_addr=from_addr,
        job_id=job_id,
        raw_flags=raw_flags,
        phase1_level=phase1_level,
    )
    if delayed_block:
        return f"checked_{delayed_block}"
    if db is not None and mailbox and uidvalidity > 0 and uid > 0:
        from . import virustotal as _vt
        try:
            with _pg_tx(db), db.cursor() as vt_cur:
                if _vt.has_pending_deferred_vt(vt_cur, mailbox, uidvalidity, uid):
                    return "checked_vt_pending"
        except Exception:
            pass
    opts = actions.label_opts(cfg)
    if clear_owned_warning:
        supports_kw = getattr(box, "supports_custom_keywords", True) is not False
        ledger_owned = False
        if not supports_kw and any(str(f).strip().lower() == "\\flagged" for f in raw_flags):
            from . import card_intents
            ledger_owned = card_intents._ledger_proves_dokimasia_flagged(
                db, mailbox, expected_mid, uid=uid, uidvalidity=uidvalidity,
            )
        res = actions.clear_dokimasia_flag(
            box, uid, ledger_owned=ledger_owned, opts=opts, mark_checked_after_clear=True, effects=effects,
        )
        return "checked" if res.get("checked") else f"checked_refused:{res.get('reason') or 'unknown'}"
    return "checked" if actions.mark_checked(box, uid, cfg.actions, opts=opts) else "checked_refused"


def apply_checked_for_clean_jobs(store, cfg, box, *, limit: int = 10, window_hours: int = 72) -> list[dict[str, Any]]:
    """#106: stamp ``Dokimasia-Checked`` for Stage 2 jobs that confirmed a Phase-1 clean verdict.

    A Phase-1 clean mail with a deep investigation queued is only "checked" once Stage 2 finishes
    with ``no_change`` (no outbox row is written for that outcome). Each job is marked in its
    JSONB payload (``checked_marker``) so it is processed at most once. Main-loop only.
    """
    db = getattr(store, "db", None)
    mailbox = cfg.imap.mailbox.strip().lower()
    if db is None or not getattr(store, "dsn", None) or not mailbox or box is None or not _checked_enabled(cfg):
        return []
    try:
        with _pg_tx(db), db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute(
                """SELECT j.job_id, j.uidvalidity, j.uid, j.message_id, j.payload, j.gate_reasons
                FROM dokimasia.investigator_job j
                JOIN dokimasia.investigator_trace t ON t.job_id = j.job_id
                WHERE j.mailbox = %s
                  AND j.status = 'completed'
                  AND j.phase1_level = 0
                  AND NOT j.hold_alert
                  AND t.contract_outcome = 'no_change'
                  AND t.verdict = 'safe'
                  AND NOT (j.payload ? 'checked_marker')
                  AND COALESCE(j.payload->>'catchup_observe_only', 'false') <> 'true'
                  AND j.finished_at > now() - make_interval(hours => %s)
                  AND NOT EXISTS (
                      SELECT 1 FROM dokimasia.investigator_outbox o WHERE o.job_id = j.job_id
                  )
                ORDER BY j.job_id ASC
                LIMIT %s""",
                (mailbox, int(window_hours), int(limit)),
            )
            rows = list(cur.fetchall())
    except Exception as exc:
        log.warning("investigator checked sweep unavailable (%s)", type(exc).__name__)
        return []
    results: list[dict[str, Any]] = []
    for row in rows:
        job_id = int(row["job_id"])
        payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
        facts = payload.get("facts") if isinstance(payload.get("facts"), dict) else {}
        with telemetry.run(
            db, mailbox, row["uidvalidity"], row["uid"], kind="action",
            trigger=_trigger(row), job_id=job_id,
        ) as run:
            try:
                detail = _checked_action(
                    box, cfg, db, mailbox,
                    uidvalidity=int(row["uidvalidity"]),
                    uid=int(row["uid"]),
                    expected_mid=str(row.get("message_id") or "").strip(),
                    from_addr=str(facts.get("from_addr") or ""),
                )
            except Exception as exc:
                log.warning("investigator checked sweep job #%s IMAP error (%s)", job_id, type(exc).__name__)
                decision_trace.transition("investigation_effect", "checked_imap_error", level=0)
                detail = f"checked_imap_error:{type(exc).__name__}"
            if detail == "checked_vt_pending":
                run.finish("blocked")
            else:
                try:
                    with _pg_tx(db), db.cursor() as cur:
                        cur.execute(
                            """UPDATE dokimasia.investigator_job
                            SET payload = payload || jsonb_build_object('checked_marker', %s::text)
                            WHERE job_id = %s""",
                            (detail, job_id),
                        )
                        if detail == "checked":
                            _update_mail_evidence(cur, mailbox, int(row["uidvalidity"]), int(row["uid"]), {
                                "job_id": job_id, "outcome": "no_change", "target_level": 0, "checked": True,
                            })
                except Exception as exc:
                    log.warning("investigator checked sweep job #%s not recorded (%s)", job_id, type(exc).__name__)
                    run.finish("error")
                else:
                    if detail.startswith("checked_imap_error"):
                        run.finish("error")
                    else:
                        run.finish("applied" if detail == "checked" else "blocked")
        results.append({"job_id": job_id, "detail": detail})
    return results


def drain_outbox(store, cfg, box, *, limit: int = 10) -> list[dict[str, Any]]:
    """Drain queued investigator outbox items for this daemon's mailbox ONLY (single writer)."""
    db = getattr(store, "db", None)
    mailbox = cfg.imap.mailbox.strip().lower()
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return []
    from . import imap_context
    from .config import DEFAULT_QUARANTINE_FOLDER
    target_folder = (cfg.folders.review or DEFAULT_QUARANTINE_FOLDER).strip()
    if target_folder.lower() in FORBIDDEN_TARGETS or imap_context.is_forbidden_folder(target_folder, box=box):
        raise ValueError(f"investigator outbox refuses forbidden target folder: {target_folder!r}")
    opts = actions.label_opts(cfg)

    expire_stale_held_jobs(store, mailbox, max_age_s=effective_stale_held_seconds(cfg))

    results: list[dict[str, Any]] = []
    lock_key = f"investigator-outbox:{mailbox}"
    try:
        with db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT to_regclass('dokimasia.investigator_outbox') IS NOT NULL AS ok")
            if not cur.fetchone()["ok"]:
                return []
            cur.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok", (lock_key,))
            if not cur.fetchone()["ok"]:
                return []
            cur.execute(
                """SELECT o.*, j.payload, j.hold_alert, j.phase1_level, j.gate_reasons,
                       (EXTRACT(EPOCH FROM (now() - o.created_at)) * 1000)::bigint AS queue_ms
                FROM dokimasia.investigator_outbox o
                LEFT JOIN dokimasia.investigator_job j ON j.job_id = o.job_id
                WHERE o.mailbox = %s AND o.status = 'queued'
                ORDER BY o.outbox_id ASC
                LIMIT %s""",
                (mailbox, int(limit)),
            )
            rows = list(cur.fetchall())
    except Exception as exc:
        log.warning("investigator outbox read unavailable (%s)", type(exc).__name__)
        return []

    if not rows:
        try:
            apply_checked_for_clean_jobs(store, cfg, box)
        except Exception as exc:  # pragma: no cover - defensive; sweep is best-effort
            log.warning("investigator checked sweep failed (%s)", type(exc).__name__)
        try:
            with db, db.cursor() as cur:
                cur.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (lock_key,))
        except Exception:
            pass
        return []

    try:
        try:
            apply_checked_for_clean_jobs(store, cfg, box)
        except Exception as exc:  # pragma: no cover - defensive; sweep is best-effort
            log.warning("investigator checked sweep failed (%s)", type(exc).__name__)
        for row in rows:
            with telemetry.run(
                db, mailbox, row["uidvalidity"], row["uid"], kind="outbox",
                trigger=_trigger(row), job_id=row.get("job_id"),
            ) as run:
                if isinstance(row.get("queue_ms"), int):
                    telemetry.event("queue_wait", "ok", max(0, row["queue_ms"]))
                with telemetry.span("investigator_outbox") as step:
                    result = _apply_outbox_row(store, cfg, box, mailbox, row, target_folder, opts)
                    step.finish(result["status"], contract_outcome=result["outcome"], level=row["target_level"],
                                alert_emitted=bool(result.get("alert_emitted")))
                run.finish(result["status"])
                results.append(result)
    finally:
        try:
            with db, db.cursor() as cur:
                cur.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (lock_key,))
        except Exception:
            pass

    return results


def _apply_outbox_row(store, cfg, box, mailbox, row, target_folder, opts):
    db = store.db
    outbox_id = int(row["outbox_id"])
    uidvalidity = int(row["uidvalidity"])
    uid = int(row["uid"])
    expected_mid = str(row.get("message_id") or "").strip()
    outcome = str(row["outcome"])
    target_level = int(row["target_level"])
    target_action = str(row["target_action"])
    target_colour = str(row.get("target_colour") or ("red" if target_level >= 2 else "orange"))
    payload = row.get("payload") if isinstance(row.get("payload"), dict) else {}
    hold_alert = bool(row.get("hold_alert"))
    phase1_level = int(row.get("phase1_level") or 0)
    # Pending rows can predate the change in upgrade policy. Only restrict
    # their requested action here. Never turn a queued flag into a move.
    upgrade_info = {}
    if outcome == "upgrade" and target_level == 3 and target_action == "flag_only":
        # The investigator saw the refetched bytes. A writer with only the
        # original snapshot must not reassert proof the investigator rejected.
        target_colour = "red"
        if phase1_level in (0, 1):
            upgrade_info["upgrade_basis"] = "uncorroborated"
    elif outcome == "upgrade" and target_level in (1, 2, 3):
        primary = payload.get("verdict")
        u_meta = payload.get("stage2_upgrade_meta") if isinstance(payload.get("stage2_upgrade_meta"), dict) else {}
        allowed, target_colour, basis = investigator.upgrade_action(
            phase1_level, target_level, signals=_upgrade_signals(row, payload),
            payment=payload.get("payment"), pub_intel=payload.get("pub_intel"),
            asks=primary.get("asks_for") if isinstance(primary, dict) else None,
            rdap_young=bool(u_meta.get("rdap_young") or payload.get("rdap_young")),
            ct_young=bool(u_meta.get("ct_young")),
            inv_conf=float(u_meta["inv_conf"]) if isinstance(u_meta.get("inv_conf"), (int, float)) else None,
            dsn_sent_status=str(u_meta.get("dsn_sent_status") or "unknown"),
        )
        upgrade_info["upgrade_basis"] = basis
        if target_action == "move_review":
            target_action = allowed
    elif target_level in (1, 2) and target_action == "move_review":
        # Legacy held or recovered suspicious warnings also stay in the inbox.
        target_action, target_colour = investigator.LEVEL_ACTION_COLOUR[target_level]
    catchup_observe_only = bool(payload.get("catchup_observe_only"))
    catchup_suppress_push = bool(payload.get("catchup_suppress_push") or payload.get("catchup"))
    facts = payload.get("facts") if isinstance(payload.get("facts"), dict) else {}
    from_addr = str(facts.get("from_addr") or "")
    sender_name = str(facts.get("display_name") or "")

    if decision_trace.enabled():
        decision_trace.context(mode=getattr(getattr(cfg, "actions", None), "mode", None))
    decision_trace.transition("investigation_outbox", outcome, before=phase1_level,
                              level=target_level, action=target_action, held=hold_alert, **upgrade_info)
    source_folder = "INBOX"
    imap_detail = "no_imap_change"
    final_status = "applied"

    # Quiet auto-clear path: zero nagging push alert. Zero IMAP mutation unless the opt-in
    # #106 ``mark_checked`` marker is enabled, in which case an owned Phase-1 warning is
    # swapped for ``Dokimasia-Checked`` (human flags are never touched).
    if outcome in ("soft_clear", "iban_verified_clear", "iban_observed_clear"):
        job_id_val = int(row["job_id"]) if row.get("job_id") is not None else None
        checked_detail = ""
        effects = ["warning_held"] if hold_alert else []
        if _checked_enabled(cfg) and not catchup_observe_only and box is not None:
            try:
                checked_detail = _checked_action(
                    box, cfg, db, mailbox,
                    uidvalidity=uidvalidity,
                    uid=uid,
                    expected_mid=expected_mid,
                    from_addr=from_addr,
                    clear_owned_warning=(phase1_level >= 1 and not hold_alert),
                    job_id=job_id_val,
                    phase1_level=phase1_level,
                    effects=effects,
                )
            except Exception as exc:
                log.warning("investigator outbox #%s checked IMAP error (%s)", outbox_id, type(exc).__name__)
                decision_trace.transition("investigation_effect", "checked_imap_error", level=0)
                checked_detail = f"checked_imap_error:{type(exc).__name__}"
                effects.append("imap_error")
        elif (
            phase1_level >= 1
            and not hold_alert
            and getattr(cfg.actions, "mode", "dark") != "dark"
            and not catchup_observe_only
            and box is not None
        ):
            # When Stage 1 immediately placed an owned warning (level 1 under pilot or level 2
            # model-only suspicious, not held) and Stage 2 cleared it, remove only the
            # Dokimasia-owned warning without setting Checked.
            try:
                block = _profile_imap_blocked_reason(db, mailbox, cfg, from_addr, expected_mid)
                if block:
                    effects.append("profile_restricted")
                    decision_trace.transition("investigation_effect", block, action="none", level=0)
                else:
                    uv = box.select("INBOX", readonly=False)
                    if uv and uidvalidity and int(uv) != int(uidvalidity):
                        effects.append("identity_mismatch")
                        decision_trace.transition("investigation_effect", "uidvalidity_mismatch", action="none", level=0)
                    else:
                        state = _peek_inbox_state(box, uid)
                        if state is None:
                            effects.append("message_missing")
                            decision_trace.transition("investigation_effect", "message_not_in_inbox", action="none", level=0)
                        elif expected_mid and (
                            not state.get("message_id")
                            or state["message_id"].strip().lower() != expected_mid.lower()
                        ):
                            effects.append("identity_mismatch")
                            decision_trace.transition("investigation_effect", "message_id_mismatch", action="none", level=0)
                        else:
                            raw_flags = list(state.get("flags") or ())
                            delayed_block = _delayed_clear_blocked_reason(
                                db,
                                mailbox,
                                uidvalidity=uidvalidity,
                                uid=uid,
                                expected_mid=expected_mid,
                                from_addr=from_addr,
                                job_id=job_id_val,
                                raw_flags=raw_flags,
                                phase1_level=phase1_level,
                            )
                            if delayed_block:
                                effects.append(delayed_block)
                                decision_trace.transition(
                                    "investigation_effect", delayed_block, action="none", level=0,
                                )
                            else:
                                supports_kw = getattr(box, "supports_custom_keywords", True) is not False
                                ledger_owned = False
                                if not supports_kw and any(str(f).strip().lower() == "\\flagged" for f in raw_flags):
                                    from . import card_intents
                                    ledger_owned = card_intents._ledger_proves_dokimasia_flagged(
                                        db, mailbox, expected_mid, uid=uid, uidvalidity=uidvalidity,
                                    )
                                opts = actions.label_opts(cfg)
                                res = actions.clear_dokimasia_flag(
                                    box, uid, ledger_owned=ledger_owned, opts=opts,
                                    mark_checked_after_clear=False, effects=effects,
                                )
                                reason = str(res.get("reason") or "cleared")
                                trace_reason = (
                                    "no_change" if reason in ("cleared", "no_flags")
                                    else "flag_failed" if reason == "remove_failed"
                                    else reason
                                )
                                decision_trace.transition(
                                    "investigation_effect",
                                    trace_reason,
                                    action="none", level=0,
                                )
            except Exception as exc:
                log.warning("investigator outbox #%s warning-clear IMAP error (%s)", outbox_id, type(exc).__name__)
                decision_trace.transition("investigation_effect", "imap_error", level=0)
                effects.append("imap_error")
            if getattr(cfg.actions, "mark_checked", False) is not True:
                effects.append("checked_disabled")
        else:
            decision_trace.transition("investigation_effect",
                                      "catchup_observe_only" if catchup_observe_only else "checked_disabled",
                                      action="none", level=0)
            if catchup_observe_only:
                effects.append("observe_only")
            if box is None:
                effects.append("mailbox_unavailable")
            if getattr(cfg.actions, "mode", "dark") == "dark":
                effects.append("dark_mode")
            if getattr(cfg.actions, "mark_checked", False) is not True:
                effects.append("checked_disabled")

        clear_superseded = bool({"human_decision_preserved", "warning_superseded"}.intersection(effects))
        if not clear_superseded:
            db_block = _delayed_clear_blocked_reason(
                db,
                mailbox,
                uidvalidity=uidvalidity,
                uid=uid,
                expected_mid=expected_mid,
                from_addr=from_addr,
                job_id=job_id_val,
                raw_flags=(),
                phase1_level=phase1_level,
            )
            if db_block:
                effects.append(db_block)
                clear_superseded = True

        if phase1_level and not hold_alert and not {"warning_removed", "no_warning", "imap_error"}.intersection(effects):
            effects.append("warning_unchanged")
        effects = list(dict.fromkeys(effects))
        refused_effects = {
            "human_flag_preserved", "human_decision_preserved", "warning_superseded",
            "profile_restricted", "identity_mismatch", "message_missing",
        }
        action_status = ("partial" if "partial_clear" in effects else "error" if "imap_error" in effects
                         else "applied" if checked_detail == "checked" or "warning_removed" in effects
                         else "blocked" if (checked_detail or refused_effects.intersection(effects)) else "skipped")
        telemetry.event("mailbox_action", action_status, 0, held=hold_alert, checked=checked_detail == "checked", level=0,
                        contract_outcome=outcome, mailbox_effects=effects)
        patch = {
            "mailbox_effects": effects,
            "outbox_id": outbox_id,
            "job_id": job_id_val,
            "outcome": outcome,
            "target_level": 0,
            "summary": str(row.get("summary") or ""),
        }
        if outcome == "iban_verified_clear":
            patch["iban_trust_level"] = "verified"
        elif outcome == "iban_observed_clear":
            patch["iban_trust_level"] = "observed"
        raw_cleared = payload.get("disputed_asks_cleared")
        if isinstance(raw_cleared, (list, tuple)):
            cleared_asks = [
                str(k)
                for k in raw_cleared
                if isinstance(k, str) and k in investigator.INVESTIGATOR_ASK_KEYS
            ]
            if cleared_asks:
                patch["disputed_asks_cleared"] = list(dict.fromkeys(cleared_asks))
        raw_contract_refs = payload.get("contract_evidence_refs")
        if isinstance(raw_contract_refs, (list, tuple)):
            c_refs = [
                str(r).strip()
                for r in raw_contract_refs
                if isinstance(r, str) and str(r).strip().startswith("contract:")
            ]
            if c_refs:
                patch["evidence_refs"] = list(dict.fromkeys(c_refs))
        if checked_detail:
            patch["checked"] = checked_detail == "checked"
            patch["checked_detail"] = checked_detail
        leave_card_open = bool(
            "warning_unchanged" in effects
            and phase1_level >= 1
            and not hold_alert
            and getattr(cfg.actions, "mode", "dark") != "dark"
            and not catchup_observe_only
        )
        with _pg_tx(db), db.cursor() as cur:
            if not clear_superseded and not leave_card_open:
                exp_n, canc_n = _reconcile_cleared_decision_and_notices(cur, mailbox, uidvalidity, uid)
                if exp_n:
                    patch["decisions_reconciled"] = exp_n
                    patch["notices_cancelled"] = canc_n
            _update_mail_evidence(cur, mailbox, uidvalidity, uid, patch)
            _finish_outbox(cur, outbox_id, "applied", outcome)
        if not clear_superseded:
            _commit_deferred_thread_turn(store, mailbox, uidvalidity, uid)
            _commit_deferred_learning(store, mailbox, uidvalidity, uid)
        return {"outbox_id": outbox_id, "status": "applied", "outcome": outcome}

    # Upgrade / keep_human / fallback_alert: apply guarded IMAP mutation if mode permits.
    action_start = time.monotonic_ns()
    imap_flagged = False
    imap_labelled = False
    moved_ok = False
    level0_fail_closed = bool(phase1_level == 0 and target_level >= 1)
    refetch_inbox_absent = bool(payload.get("refetch_inbox_absent"))
    skip_impossible_inbox_imap = bool(outcome == "fallback_alert" and refetch_inbox_absent)
    should_mutate_imap = (
        cfg.actions.mode not in ("dark", "card_only")
        and not catchup_observe_only
        and not skip_impossible_inbox_imap
        and box is not None
        and target_action in ("flag_only", "move_review")
        and (outcome == "upgrade" or hold_alert or level0_fail_closed)
    )
    if skip_impossible_inbox_imap:
        imap_detail = "message_not_in_inbox"
    elif cfg.actions.mode == "card_only" and (outcome == "upgrade" or hold_alert or level0_fail_closed):
        imap_detail = "card_only"
    elif catchup_observe_only and cfg.actions.mode != "dark" and (outcome == "upgrade" or hold_alert or level0_fail_closed):
        imap_detail = "catchup_observe_only"
    if should_mutate_imap:
        profile_block = _profile_imap_blocked_reason(db, mailbox, cfg, from_addr, expected_mid)
        if profile_block:
            should_mutate_imap = False
            imap_detail = profile_block
    snap_digest = str(payload.get("raw_sha256") or "").strip().lower()
    has_valid_snap = len(snap_digest) == 64 and all(ch in "0123456789abcdef" for ch in snap_digest)
    defer_imap_to_outbox = bool(
        should_mutate_imap
        and isinstance(store, Store)
        and box is not None
        and hasattr(box, "profile_probe")
        and has_valid_snap
    )
    if defer_imap_to_outbox:
        should_mutate_imap = False
        imap_detail = "outbox_queued"
    if should_mutate_imap:
        try:
            uv = box.select("INBOX", readonly=False)
            if uv and uidvalidity and int(uv) != uidvalidity:
                imap_detail = "uidvalidity_mismatch"
                final_status = "skipped"
            else:
                state = _peek_inbox_state(box, uid)
                if state is None:
                    imap_detail = "message_not_in_inbox"
                    if not hold_alert and phase1_level >= 2 and cfg.actions.mode == "move":
                        source_folder = target_folder
                elif expected_mid and (
                    not state.get("message_id")
                    or state["message_id"].strip().lower() != expected_mid.lower()
                ):
                    imap_detail = "message_id_mismatch"
                    final_status = "skipped"
                else:
                    raw_flags = list(state.get("flags") or ())
                    flags_low = {str(f).strip().lower() for f in raw_flags}
                    modseq = state.get("modseq")
                    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
                    ledger_owned = False
                    if "\\flagged" in flags_low and not supports_kw:
                        from . import card_intents
                        ledger_owned = card_intents._ledger_proves_dokimasia_flagged(
                            db, mailbox, expected_mid, uid=uid, uidvalidity=uidvalidity,
                        )
                    owned_flag = (
                        "\\flagged" in flags_low
                        and actions.can_modify_existing_flag(
                            raw_flags,
                            supports_custom_keywords=supports_kw,
                            ledger_owned=ledger_owned,
                        )
                    )
                    if "\\flagged" in flags_low and not owned_flag:
                        # Never overwrite human-set flags.
                        imap_detail = "preserved_existing_flag"
                    else:
                        flag_res = _apply_flag_condstore(
                            box, uid, target_colour, outbox_id, modseq,
                            level=target_level, opts=opts,
                            current_flags=raw_flags,
                            allow_dokimasia_upgrade=owned_flag,
                            ledger_owned=ledger_owned,
                        )
                        if flag_res == "modified":
                            # Concurrent human modification detected via CONDSTORE: abort cleanly.
                            imap_detail = "condstore_modified"
                            final_status = "skipped"
                        elif flag_res not in ("accepted", "labelled"):
                            imap_detail = "flag_rejected"
                            final_status = "uncertain"
                        else:
                            is_flagged = flag_res == "accepted"
                            imap_flagged = is_flagged
                            imap_labelled = flag_res == "labelled"
                            if (
                                cfg.actions.mode == "move"
                                and target_action == "move_review"
                                and "\\seen" not in flags_low
                            ):
                                if expected_mid:
                                    moved_ok, move_detail = _move_to_review_verified(
                                        box, uid, target_folder, expected_mid,
                                    )
                                    imap_detail = (
                                        move_detail if is_flagged else f"labelled_{move_detail}"
                                    )
                                    if moved_ok:
                                        source_folder = target_folder
                                    else:
                                        final_status = "uncertain"
                                else:
                                    imap_detail = (
                                        "missing_mid_flagged_only"
                                        if is_flagged
                                        else "labelled_missing_mid"
                                    )
                            else:
                                if is_flagged:
                                    imap_detail = (
                                        "flagged_already_seen"
                                        if "\\seen" in flags_low and target_action == "move_review"
                                        else f"flagged:{target_colour}"
                                    )
                                else:
                                    imap_detail = (
                                        "labelled_already_seen"
                                        if "\\seen" in flags_low and target_action == "move_review"
                                        else f"labelled:{target_colour}"
                                    )
        except Exception as exc:
            log.warning("investigator outbox #%s IMAP error (%s)", outbox_id, type(exc).__name__)
            imap_detail = f"imap_error:{type(exc).__name__}"
            final_status = "uncertain"

    reason = imap_detail.partition(":")[0]
    if reason.startswith("labelled_") and reason not in ("labelled_already_seen", "labelled_missing_mid"):
        reason = reason.removeprefix("labelled_")
    action_status = final_status
    if final_status == "applied" and not (imap_flagged or imap_labelled or moved_ok):
        action_status = (
            "skipped"
            if (reason in ("no_imap_change", "outbox_queued") or skip_impossible_inbox_imap)
            else "blocked"
        )
    telemetry.event(
        "mailbox_action", action_status, (time.monotonic_ns() - action_start) // 1_000_000,
        action_reason=reason, flagged=imap_flagged, labelled=imap_labelled, moved=moved_ok,
    )

    effect = "move_review" if moved_ok else "flag_only" if imap_flagged or imap_labelled else "none"
    if reason == "no_imap_change" and cfg.actions.mode == "dark":
        reason = "dark_mode"
    decision_trace.transition("investigation_effect", reason, level=target_level, action=effect)

    # Emit Decision Card alert when upgrading (unless already protected at level >= 2) or releasing a held alert.
    force_hr_alert = bool(outcome == "fallback_alert" and payload.get("refetch_force_high_risk_alert"))
    already_protected_phase1 = (
        not hold_alert
        and phase1_level >= 2
        and imap_detail == "message_not_in_inbox"
        and not force_hr_alert
    )
    emit_card = bool(
        final_status != "skipped"
        and not already_protected_phase1
        and (outcome == "upgrade" or hold_alert or level0_fail_closed or force_hr_alert)
    )
    stage2_action_id = None
    with _pg_tx(db), db.cursor() as cur:
        if (emit_card or defer_imap_to_outbox) and isinstance(store, Store) and from_addr:
            from .decisions import _same_sender_lock
            _same_sender_lock(cur, mailbox, from_addr)
        inv_patch = {
            "outbox_id": outbox_id,
            "job_id": int(row["job_id"]) if row.get("job_id") is not None else None,
            "outcome": outcome,
            "target_level": target_level,
            "target_action": target_action,
            **upgrade_info,
            "summary": str(row.get("summary") or ""),
            "imap_detail": imap_detail,
            "imap_flagged": imap_flagged,
        }
        if imap_labelled:
            inv_patch["imap_labelled"] = True
        _update_mail_evidence(cur, mailbox, uidvalidity, uid, inv_patch)
        if (emit_card or defer_imap_to_outbox) and isinstance(store, Store):
            kind, text = _format_outbox_alert(row, payload)
            bound_stage2 = False
            if has_valid_snap:
                cur.execute("SAVEPOINT stage2_unified_card")
                try:
                    from . import profile_actions
                    with db.cursor(cursor_factory=RealDictCursor) as pcur:
                        res_s2 = profile_actions.enqueue_stage2_action(
                            pcur,
                            mailbox=mailbox,
                            uv=uidvalidity,
                            uid=uid,
                            snapshot=snap_digest,
                            dossier={
                                "version": 1,
                                "level": target_level,
                                "hard": bool((payload.get("signals") or {}).get("hard")),
                                "high_confidence_hard": bool(target_level >= 3),
                                "payment_change": bool((payload.get("payment") or {}).get("changed")),
                                "shape": False,
                                "delta": False,
                                "protected": bool(
                                    (payload.get("relation") or {}).get("kind_source") == "human"
                                    or (from_addr and from_addr in getattr(cfg, "trusted_senders", ()))
                                ),
                                "sender_unique": bool(
                                    profile_actions.sender_ok(from_addr)
                                    and (payload.get("facts") or {}).get("sender_unique", True) is not False
                                ),
                            },
                            action=target_action,
                            colour=target_colour,
                            may_flag=bool(defer_imap_to_outbox),
                            may_move=bool(defer_imap_to_outbox and cfg.actions.mode == "move" and target_action == "move_review"),
                            kind=kind,
                            text=text,
                            sender_name=sender_name,
                            suppress_push=bool(catchup_suppress_push),
                            emit_alert=bool(emit_card),
                        )
                    bound_stage2 = bool(res_s2.get("decision_id"))
                    stage2_action_id = res_s2.get("action_id")
                    if defer_imap_to_outbox and stage2_action_id is None:
                        imap_detail = str(res_s2.get("skipped_reason") or "outbox_skipped")
                    cur.execute("RELEASE SAVEPOINT stage2_unified_card")
                except Exception as exc:
                    cur.execute("ROLLBACK TO SAVEPOINT stage2_unified_card")
                    cur.execute("RELEASE SAVEPOINT stage2_unified_card")
                    log.warning("stage2 unified card binding fallback (%s)", type(exc).__name__)
                    if defer_imap_to_outbox:
                        imap_detail = f"outbox_enqueue_error:{type(exc).__name__}"
                        final_status = "uncertain"
            if emit_card and not bound_stage2:
                alert_kw = {"suppress_push": True} if catchup_suppress_push else {}
                store.add_decision_alert(
                    kind,
                    text,
                    uid=uid,
                    addr=from_addr,
                    mid=expected_mid,
                    source_folder=source_folder,
                    sender_name=sender_name,
                    in_transaction=True,
                    **alert_kw,
                )
        if moved_ok:
            _update_decision_source_folder(cur, mailbox, uidvalidity, uid, source_folder)
        _finish_outbox(cur, outbox_id, final_status, imap_detail)

    if stage2_action_id is not None and box is not None and getattr(store, "dsn", None):
        try:
            from . import profile_actions
            profile_actions.drain(store.dsn, cfg, box)
        except Exception as exc:
            log.warning("stage2 profile_actions.drain deferred (%s)", type(exc).__name__)

    if outcome == "upgrade" and target_level >= 1 and final_status != "skipped" and expected_mid:
        try:
            from . import profile_behavior
            with _pg_tx(db), db.cursor() as rev_cur:
                profile_behavior.reverse_adverse_archive_credit(
                    rev_cur, mailbox, expected_mid, reason="investigator_upgrade",
                )
        except Exception:
            pass

    if outcome == "upgrade" and target_level >= 2 and final_status != "skipped":
        try:
            from . import sent_watch
            sent_watch.check_post_reply_on_upgrade(
                store,
                mailbox,
                message_id=expected_mid,
                from_addr=from_addr,
                verdict="phishing" if target_level >= 3 else "suspicious",
                uidvalidity=uidvalidity,
                uid=uid,
            )
        except Exception:
            pass

    return {
        "outbox_id": outbox_id,
        "status": final_status,
        "outcome": outcome,
        "detail": imap_detail,
        "alert_emitted": emit_card,
    }
