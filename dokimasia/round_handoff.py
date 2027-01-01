"""Typed, blinded Stage-1 -> Stage-2 handoff projections over the versioned job payload.

Safety & isolation invariants (Wave 2A):
- Uses the existing versioned `investigator_job.payload` + `investigation_evidence`
  snapshot as the sole durable handoff store (no new PG table under A1).
- Strictly separates:
  1. `DeliveryBinding`: mailbox, folder, UIDVALIDITY, UID, Message-ID, SHA-256 digest,
     and trusted edge authentication.
  2. `IndependentModelView`: allowlisted deterministic facts and pre-model sensors
     visible to the Stage-2 investigator model and external A2A context. NEVER contains
     Stage-1 AI opinions (`verdict`, `confidence`, `category`, `claimed_org`,
     `sender_brand_fit`, `asks_for`, `claimed_prior_encounter`, `novelty_only`,
     `bill`, `payment_kind`), Stage-1 floors/levels, post-model derived codes,
     or model-only gate names.
  3. `PythonAdjudicationView`: complete original Stage-1 adjudication data kept
     strictly in Python for `verify_evidence_contract()`, replay integrity checks,
     and audit traces.
- Never persists raw email body, PDF text, OCR text, or raw IBANs in model-visible views.
- Never downgrades a corrupt or unsupported new payload version to a legacy v1 path.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from email.utils import getaddresses
from typing import Any

from . import classify, investigation_evidence as evidence

# Signal codes derived from Stage-1 AI output (asks_for, sender_brand_fit, mailbox_surprise).
# Filtered out of legacy payloads when `pre_model` snapshot is absent.
POST_MODEL_SIGNAL_CODES: frozenset[str] = frozenset({
    "ai_brand_domain_mismatch",
    "sender_ask_novel",
    "sender_first_time_sensitive_ask",
    "thread_ask_escalation",
    "thread_partial_cc_drop",
    "thread_dormant_revival",
    "mailbox_ask_surprise",
    "mailbox_high_surprise",
})

# Substrings identifying Stage-1 AI-derived hit text in legacy/manual payloads lacking `pre_model`.
_POST_MODEL_HIT_MARKERS: tuple[str, ...] = (
    "ai_brand_domain_mismatch",
    "sender_ask_novel",
    "sender_first_time_sensitive_ask",
    "thread_ask_escalation",
    "thread_partial_cc_drop",
    "thread_dormant_revival",
    "mailbox_ask_surprise",
    "mailbox_high_surprise",
    "beweerde organisatie",
    "claimed organization",
    "eerste gevoelig verzoek",
    "nieuwe gevoelige vraag",
    "ongebruikelijk verzoek",
    "vraagt om:",
    "prijst een betaalde dienst aan",
    "verwijst door naar een externe dienst",
    "vraagt om overstap naar een ander communicatiekanaal",
    "claimt organisatie ",
    "afzenderdomein past niet bij geclaimd merk",
    "te weinig data: categorie onbekend of model onvoldoende zeker",
    "herhaalde wervingscampagne:",
    "routinematige factuur/incasso van bekende afzender",
    "bij gevoelige vraag",
    "slapende thread heropend",
)

# Deterministic, non-AI-opinion gate reasons allowed in Stage-2 `review_focus`.
_DETERMINISTIC_FOCUS_MAP: dict[str, str] = {
    "unanchored_or_changed_iban": "unanchored_or_changed_iban",
    "payment_anchor_changed": "payment_anchor_changed",
    "body_truncated_phase1": "body_truncated_phase1",
    "inspection_incomplete": "inspection_incomplete",
    "structural_dsn": "structural_dsn",
    "opaque_click_wrapper": "opaque_click_wrapper",
    "lookalike_domain": "lookalike_domain",
    "lookalike_domain_soft": "lookalike_domain_soft",
    "personal_domain_lookalike": "personal_domain_lookalike",
    "personal_display_impersonation": "personal_display_impersonation",
    "identity_impersonation": "identity_impersonation",
    "thread_pivot:cc_drop": "thread_cc_drop",
    "thread_pivot:participant_shift": "thread_participant_shift",
    "thread_pivot:thread_channel_shift": "thread_channel_shift",
    "thread_cc_drop": "thread_cc_drop",
    "thread_participant_shift": "thread_participant_shift",
    "thread_channel_shift": "thread_channel_shift",
    "thread_previously_flagged": "thread_previously_flagged",
    "sender_style_drift": "sender_style_drift",
    "infra_drift": "infra_drift",
    "composite_behavioral_drift": "composite_behavioral_drift",
    "flood_buried_alert_candidate": "flood_buried_alert_candidate",
    "abused_saas_novelty": "abused_saas_novelty",
    "public_intel": "public_intel",
    "rdap_young": "rdap_young",
    "ct_young": "ct_young",
    "callback_phishing_candidate": "callback_phishing_candidate",
    "qr_link": "qr_link",
    "ocr_link_host": "ocr_link_host",
    "attachment_external_link": "attachment_external_link",
    "risky_attachment": "risky_attachment",
    "link_text_mismatch": "link_text_mismatch",
    "shortened_link": "shortened_link",
    "freemail_reply_to": "freemail_reply_to",
    "cross_domain_reply_to": "cross_domain_reply_to",
    "human_requested": "human_requested",
}

# Composite drift weak-cue prefixes that originate from Stage-1 AI asks (exclude from model view).
_AI_DRIFT_CUE_PREFIXES: tuple[str, ...] = (
    "ask:",
    "novel_ask",
    "sensitive_ask",
    "mailbox_surprise",
    "claimed_prior_encounter",
    "pretext",
)


def _clean_str(value: Any, limit: int = 200) -> str:
    if not value:
        return ""
    return classify._sanitize_metadata_field(str(value), limit)


def _clean_domain_list(values: Any, *, limit: int = 10, max_len: int = 120) -> list[str]:
    if not isinstance(values, (list, tuple, set, frozenset)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for item in values:
        val = str(item or "").strip().lower().rstrip(".")[:max_len]
        if val and val not in seen:
            seen.add(val)
            out.append(val)
            if len(out) >= limit:
                break
    return out


def compact_rspamd(rspamd: Any, *, caught: bool = False) -> dict[str, Any] | None:
    """Return compact deterministic Rspamd facts (score, caught flag, top notable symbols)."""
    if not isinstance(rspamd, dict):
        if caught:
            return {"present": True, "score": None, "caught": True, "symbols": []}
        return None
    present = bool(rspamd.get("present")) or rspamd.get("score") is not None or caught
    if not present:
        return None
    raw_score = rspamd.get("score")
    score: float | None = None
    if raw_score is not None and not isinstance(raw_score, bool):
        try:
            score = round(float(raw_score), 3)
        except (TypeError, ValueError):
            score = None
    symbols: list[dict[str, Any]] = []
    for sym in (rspamd.get("symbols") or ()):
        if not isinstance(sym, dict):
            continue
        name = _clean_str(sym.get("name") or "", 64)
        if not name:
            continue
        try:
            s_val = float(sym.get("score") or 0.0)
        except (TypeError, ValueError):
            continue
        if abs(s_val) < 0.3:
            continue
        symbols.append({"name": name, "score": round(s_val, 3)})
        if len(symbols) >= 8:
            break
    return {
        "present": True,
        "score": score,
        "caught": bool(caught or rspamd.get("caught")),
        "symbols": symbols,
    }


def extract_recipient_metadata(msg: Any) -> tuple[int, list[str]]:
    """Extract bounded deterministic (to_count, cc_addrs) from an email message."""
    if msg is None or not hasattr(msg, "get_all"):
        return 0, []
    try:
        to_raw = getaddresses(msg.get_all("To") or [])
        to_addrs = {addr.strip().lower() for _, addr in to_raw if addr and "@" in addr}
    except Exception:
        to_addrs = set()
    try:
        cc_raw = getaddresses(msg.get_all("Cc") or [])
        cc_seen: set[str] = set()
        cc_list: list[str] = []
        for _, addr in cc_raw:
            norm = (addr or "").strip().lower()
            if norm and "@" in norm and norm not in cc_seen:
                cc_seen.add(norm)
                cc_list.append(norm[:160])
                if len(cc_list) >= 10:
                    break
    except Exception:
        cc_list = []
    return len(to_addrs), cc_list


def filter_deterministic_signal_codes(signal_codes: Any) -> list[str]:
    """Return bounded deterministic signal codes, stripping all Stage-1 AI-derived codes."""
    if not isinstance(signal_codes, (list, tuple, set, frozenset)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in signal_codes:
        code = str(raw or "").strip().lower()
        if not code or code in POST_MODEL_SIGNAL_CODES or code in seen:
            continue
        seen.add(code)
        out.append(code[:64])
        if len(out) >= 20:
            break
    return out


def filter_deterministic_hits(hits: Any) -> list[str]:
    """Return sanitized deterministic rule hits, stripping AI-derived hit strings."""
    if not isinstance(hits, (list, tuple)):
        return []
    out: list[str] = []
    seen: set[str] = set()
    for raw in hits:
        text = _clean_str(raw, 160)
        if not text:
            continue
        low = text.lower()
        if any(marker in low for marker in _POST_MODEL_HIT_MARKERS):
            continue
        if text not in seen:
            seen.add(text)
            out.append(text)
            if len(out) >= 12:
                break
    return out


def sanitize_pre_model_thread_pivot(thread_pivot: Any) -> dict[str, Any] | None:
    """Keep only pre-model deterministic structural thread-pivot facts (no AI asks/pretexts)."""
    if not isinstance(thread_pivot, dict):
        return None
    out: dict[str, Any] = {}
    init_by = str(thread_pivot.get("initiated_by") or "").strip().lower()
    if init_by in ("user_sent", "external", "unknown"):
        out["initiated_by"] = init_by
    for flag in ("cc_drop", "participant_shift", "channel_shift", "previously_flagged"):
        if thread_pivot.get(flag) is True:
            out[flag] = True
    if thread_pivot.get("thread_channel_shift") is True:
        out["channel_shift"] = True
    # Only keep deterministic structural dormancies/partial drops when NOT ask-gated.
    if thread_pivot.get("dormant_days") is not None and not isinstance(thread_pivot.get("dormant_days"), bool):
        try:
            days = round(float(thread_pivot["dormant_days"]), 1)
            if days > 0:
                out["dormant_days"] = days
        except (TypeError, ValueError):
            pass
    raw_turns = thread_pivot.get("turn_count")
    if raw_turns is None:
        raw_turns = thread_pivot.get("prior_turn_count")
    if raw_turns is not None and not isinstance(raw_turns, bool):
        try:
            tc = int(raw_turns)
            if tc > 0:
                out["turn_count"] = tc
        except (TypeError, ValueError):
            pass
    return out or None


def compact_style_drift(style_drift: Any) -> dict[str, Any] | None:
    """Return bounded deterministic style-drift observations (excluding AI ask comparisons)."""
    if not isinstance(style_drift, dict):
        return None
    out: dict[str, Any] = {}
    for key in ("lang_drift", "formality_drift", "drift_detected", "style_drift"):
        if style_drift.get(key) is True:
            out[key] = True
    for list_key in ("new_link_domains", "new_attach_types", "reasons"):
        vals = style_drift.get(list_key)
        if isinstance(vals, (list, tuple)) and vals:
            cleaned = [
                _clean_str(v, 80)
                for v in vals[:6]
                if _clean_str(v, 80)
                and not any(m in str(v).lower() for m in _AI_DRIFT_CUE_PREFIXES)
            ]
            if cleaned:
                out[list_key] = cleaned
    if style_drift.get("sample_n") is not None and not isinstance(style_drift.get("sample_n"), bool):
        try:
            sn = int(style_drift["sample_n"])
            if sn > 0:
                out["sample_n"] = sn
        except (TypeError, ValueError):
            pass
    return out or None


def compact_infra_drift(infra_drift: Any) -> dict[str, Any] | None:
    """Return bounded deterministic infrastructure-drift observations."""
    if not isinstance(infra_drift, dict):
        return None
    out: dict[str, Any] = {}
    for key in (
        "drift_detected", "infra_drift", "new_dkim_selector",
        "new_relay", "new_mailer_family", "dkim_domain_drift", "odd_hour",
    ):
        if infra_drift.get(key) is True:
            out[key] = True
    reasons = infra_drift.get("reasons")
    if isinstance(reasons, (list, tuple)) and reasons:
        cleaned = [_clean_str(r, 80) for r in reasons[:6] if _clean_str(r, 80)]
        if cleaned:
            out["reasons"] = cleaned
    return out or None


def compact_composite_drift(composite_drift: Any) -> dict[str, Any] | None:
    """Return deterministic composite behavioral drift cues, stripping any AI-ask cues."""
    if not isinstance(composite_drift, dict) or not composite_drift.get("composite_triggered"):
        return None
    cues = [
        _clean_str(c, 60)
        for c in (composite_drift.get("weak_cues") or ())[:6]
        if _clean_str(c, 60)
        and not any(str(c).strip().lower().startswith(p) for p in _AI_DRIFT_CUE_PREFIXES)
    ]
    if not cues:
        return None
    return {"weak_cues": cues, "weak_count": len(cues)}


def neutral_review_focus(gate_reasons: Any) -> list[str]:
    """Map gate reasons to neutral, non-AI-opinion focus tokens.

    Guarantees mathematical invariance across Stage-1 AI opinions:
    - Any deterministic/structural trigger maps to its allowlisted neutral token.
    - All Stage-1 AI / ask / verdict / confidence / level triggers collapse.
    - When deterministic focus tokens exist, ONLY those sorted tokens are returned.
    - When only AI/model-only triggers (or empty reasons) caused review, returns
      `["general_context_review"]`.
    """
    if not isinstance(gate_reasons, (list, tuple, set, frozenset)):
        return ["general_context_review"]
    det: set[str] = set()
    for raw in gate_reasons:
        token = str(raw or "").strip().lower()
        if not token:
            continue
        mapped = _DETERMINISTIC_FOCUS_MAP.get(token)
        if mapped:
            det.add(mapped)
    if det:
        return sorted(det)
    return ["general_context_review"]


def compact_sender_domain_posture(posture: Any) -> dict[str, Any] | None:
    """Compact deterministic Round-1 RDAP/DNS/CT posture retaining distinct RDAP vs CT findings."""
    if not isinstance(posture, dict) or posture.get("eligible") is False:
        return None
    dom = _clean_str(posture.get("domain") or "", 160).lower()
    if not dom:
        return None
    rdap_in = posture.get("rdap") if isinstance(posture.get("rdap"), dict) else {}
    ct_in = posture.get("ct") if isinstance(posture.get("ct"), dict) else {}
    dns_in = posture.get("dns") if isinstance(posture.get("dns"), dict) else {}
    out: dict[str, Any] = {
        "domain": dom,
        "cached": bool(posture.get("cached")),
        "rdap": {
            "status": _clean_str(rdap_in.get("status") or "unavailable", 32),
            "age_days": rdap_in.get("age_days") if type(rdap_in.get("age_days")) is int else None,
            "young": bool(posture.get("rdap_young") or rdap_in.get("young")),
        },
        "ct": {
            "ct_status": _clean_str(ct_in.get("ct_status") or "unavailable", 32),
            "ct_age_days": ct_in.get("ct_age_days") if type(ct_in.get("ct_age_days")) is int else None,
            "ct_young": bool(posture.get("ct_young") or ct_in.get("ct_young")),
        },
        "dns": {
            "has_mx": bool(dns_in.get("has_mx")),
            "has_spf": bool(dns_in.get("has_spf")),
            "spf_policy": _clean_str(dns_in.get("spf_policy") or "none", 24),
            "has_dmarc": bool(dns_in.get("has_dmarc")),
            "dmarc_policy": _clean_str(dns_in.get("dmarc_policy") or "missing", 24),
            "has_bimi": bool(dns_in.get("has_bimi")),
        },
    }
    if rdap_in.get("reason"):
        out["rdap"]["reason"] = _clean_str(rdap_in.get("reason"), 40)
    if ct_in.get("reason"):
        out["ct"]["reason"] = _clean_str(ct_in.get("reason"), 40)
    if posture.get("timed_out"):
        out["timed_out"] = True
    return out


def capture_pre_model_snapshot(
    *,
    facts: dict[str, Any],
    signals: dict[str, Any],
    thread_pivot: dict[str, Any] | None = None,
    msg: Any = None,
    sender_domain_posture: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Capture deterministic pre-model facts BEFORE Stage-1 `classify.call()` runs."""
    to_count, cc_addrs = extract_recipient_metadata(msg)
    sig = signals if isinstance(signals, dict) else {}
    rsp = compact_rspamd(sig.get("rspamd"), caught=bool(sig.get("rspamd_caught")))
    out: dict[str, Any] = {
        "signal_codes": filter_deterministic_signal_codes(sig.get("signal_codes") or ()),
        "hits": filter_deterministic_hits(sig.get("hits") or ()),
        "date": _clean_str(facts.get("date") or "", 120),
        "to_count": int(to_count),
        "cc_addrs": cc_addrs,
        "verified_apple_relay": sig.get("verified_apple_relay") is True,
    }
    pre_tp = sanitize_pre_model_thread_pivot(thread_pivot)
    if pre_tp:
        out["thread_pivot"] = pre_tp
    if rsp is not None:
        out["rspamd"] = rsp
    posture = compact_sender_domain_posture(
        sender_domain_posture if sender_domain_posture is not None else sig.get("sender_domain_posture")
    )
    if posture is not None:
        out["sender_domain_posture"] = posture
    return out


@dataclass(frozen=True)
class DeliveryBinding:
    mailbox: str = ""
    source_folder: str = ""
    uidvalidity: int = 0
    uid: int = 0
    message_id: str = ""
    delivery_sha256: str = ""
    auth: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class IndependentModelView:
    """Strictly allowlisted deterministic view for Stage-2 prompts and external A2A context."""
    dossier: dict[str, Any] = field(default_factory=dict)
    deterministic_signal_codes: tuple[str, ...] = ()
    review_focus: tuple[str, ...] = ()


@dataclass(frozen=True)
class PythonAdjudicationView:
    """Complete Python-only Stage-1 adjudication data (never shown to the Stage-2 LLM)."""
    facts: dict[str, Any] = field(default_factory=dict)
    auth: dict[str, Any] = field(default_factory=dict)
    signals: dict[str, Any] = field(default_factory=dict)
    verdict: dict[str, Any] = field(default_factory=dict)
    decision: dict[str, Any] = field(default_factory=dict)
    payment: dict[str, Any] = field(default_factory=dict)
    links: list[dict[str, Any]] = field(default_factory=list)
    attachments: list[str] = field(default_factory=list)
    relation: dict[str, Any] | None = None
    domain_relation: dict[str, Any] | None = None
    identity_ctx: dict[str, Any] | None = None
    thread_pivot: dict[str, Any] | None = None
    style_drift: dict[str, Any] | None = None
    infra_drift: dict[str, Any] | None = None
    composite_drift: dict[str, Any] | None = None
    mailbox_surprise: dict[str, Any] | None = None
    pub_intel: dict[str, Any] | None = None
    rdap_young: bool = False
    brand_verified: bool = False
    bill_warning: str | None = None
    refs: list[str] = field(default_factory=list)
    subject_key_text: str = ""
    link_summary: dict[str, Any] | None = None
    gate_reasons: tuple[str, ...] = ()
    required_investigation: bool = False
    investigation_evidence: dict[str, Any] = field(default_factory=dict)
    ocr_used: bool = False
    ocr_has_text: bool = False
    ocr_timed_out: bool = False
    pdf_has_text: bool = False
    mailbox_profile: Any = None
    has_attachments: bool | None = None
    inspection_incomplete: bool = False
    inspection_incomplete_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class RoundHandoff:
    binding: DeliveryBinding
    model_view: IndependentModelView
    adjudication: PythonAdjudicationView
    version: int | None = None
    is_legacy: bool = False
    corrupt_version: bool = False


def build_independent_model_view(
    *,
    facts: dict[str, Any] | None,
    auth: dict[str, Any] | None,
    signals: dict[str, Any] | None,
    pre_model: dict[str, Any] | None = None,
    payment: dict[str, Any] | None = None,
    links: list[dict[str, Any]] | None = None,
    attachments: list[str] | None = None,
    doubt_reasons: list[str] | tuple[str, ...] | None = None,
    allowed_domains: set[str] | list[str] | tuple[str, ...] | None = None,
    identity_ctx: dict[str, Any] | None = None,
    thread_pivot: dict[str, Any] | None = None,
    style_drift: dict[str, Any] | None = None,
    infra_drift: dict[str, Any] | None = None,
    composite_drift: dict[str, Any] | None = None,
    pub_intel: dict[str, Any] | None = None,
    rdap_young: bool = False,
    brand_verified: bool = False,
    link_summary: dict[str, Any] | None = None,
    unverified_iban_refs: list[str] | None = None,
    mailbox_profile_summary: dict[str, Any] | None = None,
    dkim_selector: dict[str, Any] | None = None,
    dual_use_sender: dict[str, Any] | None = None,
    body_coverage: dict[str, Any] | None = None,
    inspection_incomplete: bool = False,
    inspection_incomplete_reasons: list[str] | tuple[str, ...] | None = None,
) -> IndependentModelView:
    """Build the strictly allowlisted, Stage-1-AI-blinded dossier dict for Stage 2."""
    f = facts if isinstance(facts, dict) else {}
    a = auth if isinstance(auth, dict) else {}
    sig = signals if isinstance(signals, dict) else {}
    pre = pre_model if isinstance(pre_model, dict) else {}
    pay = payment if isinstance(payment, dict) else {}

    if "signal_codes" in pre and isinstance(pre.get("signal_codes"), (list, tuple)):
        det_codes = filter_deterministic_signal_codes(pre["signal_codes"])
    else:
        det_codes = filter_deterministic_signal_codes(sig.get("signal_codes") or ())

    if "hits" in pre and isinstance(pre.get("hits"), (list, tuple)):
        det_hits = filter_deterministic_hits(pre["hits"])
    else:
        det_hits = filter_deterministic_hits(sig.get("hits") or ())

    focus = neutral_review_focus(doubt_reasons)

    raw_accounts = pay.get("accounts") or ()
    distinct_ibans = {
        "".join(str(item.get("iban") or "").split()).upper()
        for item in raw_accounts
        if isinstance(item, dict) and str(item.get("iban") or "").strip()
    }
    pay_meta: dict[str, Any] = {
        "changed": bool(pay.get("changed")),
        "anchor_status": _clean_str(pay.get("anchor_status") or "", 32),
        "accounts_n": len(raw_accounts),
        "distinct_accounts_n": len(distinct_ibans),
        "unknown_accounts_n": len(pay.get("unknown_accounts") or ()),
        "uncertain": bool(pay.get("uncertain")),
    }
    pay_source = str(pay.get("source") or "").strip().lower()
    if pay_source in ("received_body", "received_attachment", "received_mixed"):
        pay_meta["source"] = pay_source
    if unverified_iban_refs:
        pay_meta["unverified_iban_refs"] = [str(r)[:32] for r in unverified_iban_refs[:4]]

    auth_view: dict[str, Any] = {
        "spf": _clean_str(a.get("spf") or "", 24),
        "dkim": _clean_str(a.get("dkim") or "", 24),
        "dmarc": _clean_str(a.get("dmarc") or "", 24),
        "local_submission": bool(a.get("local_submission")),
        "local_mta_injected": bool(a.get("local_mta_injected")),
    }
    if "dkim_aligned" in a:
        auth_view["dkim_aligned"] = bool(a.get("dkim_aligned"))
    if "spf_aligned" in a:
        auth_view["spf_aligned"] = bool(a.get("spf_aligned"))
    dmarc_reason = _clean_str(a.get("dmarc_reason") or "", 32)
    if dmarc_reason:
        auth_view["dmarc_reason"] = dmarc_reason

    date_val = _clean_str(pre.get("date") or f.get("date") or "", 120)
    cc_raw = pre.get("cc_addrs") if isinstance(pre.get("cc_addrs"), (list, tuple)) else f.get("cc_addrs")
    cc_addrs = [
        _clean_str(c, 160)
        for c in (cc_raw or ())[:10]
        if _clean_str(c, 160)
    ]
    to_count_raw = pre.get("to_count") if "to_count" in pre else f.get("to_count")
    to_count = int(to_count_raw) if type(to_count_raw) is int and to_count_raw >= 0 else None

    dossier: dict[str, Any] = {
        "from_addr": _clean_str(f.get("from_addr") or "", 320),
        "from_domain": _clean_str(f.get("from_domain") or "", 320),
        "registrable_domain": _clean_str(f.get("registrable_domain") or "", 320),
        "display_name": _clean_str(f.get("display_name") or "", 120),
        "reply_to": _clean_str(f.get("reply_to") or "", 320),
        "return_path_domain": _clean_str(f.get("return_path_domain") or "", 320),
        "subject": _clean_str(f.get("subject") or "", 160),
        "auth": auth_view,
        "deterministic_signal_codes": det_codes,
        "deterministic_hits": det_hits,
        "review_focus": focus,
        "payment": pay_meta,
        "attachments_count": len(attachments or ()),
        "queryable_domains": sorted({
            str(d).strip().lower() for d in (allowed_domains or ()) if str(d or "").strip()
        })[:20],
    }
    if date_val:
        dossier["date"] = date_val
    if to_count is not None:
        dossier["to_count"] = to_count
    if cc_addrs:
        dossier["cc_addrs"] = cc_addrs

    rspamd_view = compact_rspamd(
        pre.get("rspamd") if isinstance(pre.get("rspamd"), dict) else sig.get("rspamd"),
        caught=bool(sig.get("rspamd_caught")),
    )
    if rspamd_view is not None:
        dossier["rspamd"] = rspamd_view

    if brand_verified:
        dossier["brand_verified"] = True
    if pre.get("verified_apple_relay") is True or sig.get("verified_apple_relay") is True:
        dossier["verified_apple_relay"] = True
    bm_brands = [
        _clean_str(b, 80)
        for b in (sig.get("brand_mismatch_brands") or ())[:5]
        if _clean_str(b, 80)
    ]
    if bm_brands:
        dossier["brand_mismatch_brands"] = bm_brands
    cb_obs = sig.get("callback_signals_observed")
    if isinstance(cb_obs, dict) and (cb_obs.get("lure_detected") or cb_obs.get("matched")):
        dossier["callback_lure_observed"] = {
            "lure_detected": bool(cb_obs.get("lure_detected")),
            "phone_count": int(cb_obs.get("phone_count") or 0),
            "has_call_verb": bool(cb_obs.get("has_call_verb")),
            "cue_hits": [_clean_str(c, 64) for c in (cb_obs.get("cue_hits") or ())[:6] if _clean_str(c, 64)],
            "zero_external_links": bool(cb_obs.get("zero_external_links")),
        }

    lm_hosts = _clean_domain_list(sig.get("link_mismatch_hosts"))
    if lm_hosts:
        dossier["link_mismatch_hosts"] = lm_hosts
    lm_reasons = [_clean_str(r, 64) for r in (sig.get("link_mismatch_reasons") or ())[:10] if _clean_str(r, 64)]
    if lm_reasons:
        dossier["link_mismatch_reasons"] = lm_reasons
    abused_hosts = _clean_domain_list(sig.get("abused_saas_hosts"))
    if abused_hosts:
        dossier["abused_saas_hosts"] = abused_hosts
    qr_ext = _clean_domain_list(sig.get("qr_hosts_external"))
    if qr_ext:
        dossier["qr_hosts_external"] = qr_ext
    ocr_hosts = _clean_domain_list(sig.get("ocr_link_hosts"))
    if ocr_hosts:
        dossier["ocr_link_hosts"] = ocr_hosts
    foreign_dkim = _clean_domain_list(sig.get("foreign_dkim_fail_domains"), limit=3)
    if foreign_dkim:
        dossier["foreign_dkim_fail_domains"] = foreign_dkim

    if sig.get("link_host_enrichment"):
        dossier["link_host_cname_context"] = {
            "informational_only": True,
            "cannot_override_hard_floor": True,
            "hosts": list(sig.get("link_host_enrichment") or ())[:2],
        }
    if isinstance(link_summary, dict) and int(link_summary.get("total") or 0) > 0:
        dossier["link_summary"] = link_summary
    if isinstance(sig.get("lead_link_content_split"), dict):
        dossier["lead_link_content_split"] = dict(sig["lead_link_content_split"])
    if sig.get("structural_dsn") is True:
        dossier["structural_dsn"] = True
        if isinstance(sig.get("dsn_parts"), dict):
            dossier["dsn_parts"] = dict(sig["dsn_parts"])
    att_cov = str(sig.get("attachment_coverage_status") or "").strip().lower()
    if att_cov and att_cov != "ok":
        dossier["attachment_coverage_status"] = att_cov[:32]
    if dual_use_sender:
        dossier["dual_use_sender"] = dual_use_sender
    if dkim_selector:
        dossier["dkim_selector"] = dkim_selector

    if isinstance(identity_ctx, dict):
        rel_orig = str(identity_ctx.get("relationship_origin") or "").strip().lower()
        if rel_orig in ("user_initiated", "cold_inbound"):
            dossier["relationship_origin"] = rel_orig
        dist_thr = identity_ctx.get("distinct_threads_n")
        if dist_thr is not None and not isinstance(dist_thr, bool) and int(dist_thr or 0) > 0:
            dossier["distinct_threads_n"] = int(dist_thr)

    tp_src = pre.get("thread_pivot") if "thread_pivot" in pre else thread_pivot
    clean_tp = sanitize_pre_model_thread_pivot(tp_src)
    if clean_tp:
        dossier["thread_pivot"] = clean_tp
    clean_sd = compact_style_drift(style_drift)
    if clean_sd:
        dossier["style_drift"] = clean_sd
    clean_id = compact_infra_drift(infra_drift)
    if clean_id:
        dossier["infra_drift"] = clean_id
    clean_cd = compact_composite_drift(composite_drift)
    if clean_cd:
        dossier["composite_drift"] = clean_cd

    if isinstance(pub_intel, dict):
        from . import public_intel as _public_intel
        pi_cls = _public_intel.classify_public_intel(pub_intel)
        if pi_cls["has_any_hit"]:
            sanitized_hosts = _public_intel.sanitize_openphish_entries(
                pub_intel.get("openphish_hosts"), limit=5,
            )
            sanitized_exact = _public_intel.sanitize_exact_url_matches(
                pub_intel.get("exact_url_matches"), limit=5,
            )
            dossier_pi: dict[str, Any] = {
                "matched": bool(pub_intel.get("matched") or pi_cls["has_any_hit"]),
                "disposable_sender": bool(pi_cls["soft_disposable"]),
                "exact_url_matches": sanitized_exact,
                "openphish_hosts": sanitized_hosts,
                "classification_version": pi_cls["version"],
                "hard_block": bool(pi_cls["hard_block"]),
                "unclassified_legacy": bool(pi_cls["unclassified_legacy"]),
            }
            if pi_cls["disposable_domain"]:
                dossier_pi["disposable_domain"] = pi_cls["disposable_domain"]
            if pi_cls["stale_feeds"]:
                dossier_pi["stale_feeds"] = pi_cls["stale_feeds"]
            if pi_cls["url_hash_coverage"]:
                dossier_pi["url_hash_coverage"] = pi_cls["url_hash_coverage"]
            dossier["public_intel"] = dossier_pi
    if rdap_young:
        dossier["rdap_young"] = True
    posture_in = pre.get("sender_domain_posture") if isinstance(pre.get("sender_domain_posture"), dict) else sig.get("sender_domain_posture")
    if isinstance(posture_in, dict) and posture_in.get("domain"):
        posture_clean = compact_sender_domain_posture({"eligible": True, **posture_in}) if "eligible" not in posture_in else compact_sender_domain_posture(posture_in)
        if posture_clean is not None:
            dossier["sender_domain_posture"] = posture_clean

    if mailbox_profile_summary:
        dossier["mailbox_profile"] = mailbox_profile_summary

    _MODEL_NEUTRAL_INCOMPLETE_MAP = {
        "payment_links_clipped": "links_clipped",
        "payment_link_text_clipped": "link_text_clipped",
    }
    eff_incomplete = bool(inspection_incomplete or sig.get("inspection_incomplete"))
    if eff_incomplete:
        dossier["inspection_incomplete"] = True
        inc_reasons: list[str] = []
        for raw_reason in (inspection_incomplete_reasons or ())[:8]:
            clean_r = _clean_str(raw_reason, 64)
            if not clean_r:
                continue
            mapped = _MODEL_NEUTRAL_INCOMPLETE_MAP.get(clean_r, clean_r)
            if mapped not in inc_reasons:
                inc_reasons.append(mapped)
        if inc_reasons:
            dossier["inspection_incomplete_reasons"] = inc_reasons

    if isinstance(body_coverage, dict) and (
        body_coverage.get("has_unread_tail")
        or body_coverage.get("body_truncated_phase1")
        or body_coverage.get("deterministic_truncated")
    ):
        dossier["body_coverage"] = {
            "body_chars_returned": int(body_coverage.get("body_chars_returned") or 0),
            "total_chars": body_coverage.get("total_chars"),
            "has_unread_tail": bool(body_coverage.get("has_unread_tail")),
            "next_offset": body_coverage.get("next_offset"),
            "body_truncated_phase1": bool(body_coverage.get("body_truncated_phase1")),
            "deterministic_truncated": bool(body_coverage.get("deterministic_truncated")),
        }

    return IndependentModelView(
        dossier=dossier,
        deterministic_signal_codes=tuple(det_codes),
        review_focus=tuple(focus),
    )


def load_handoff(
    job_or_payload: dict[str, Any] | None,
    *,
    gate_reasons: list[str] | tuple[str, ...] | None = None,
    mailbox: str = "",
    uidvalidity: int = 0,
    uid: int = 0,
    message_id: str = "",
) -> RoundHandoff:
    """Validate and project a stored job row or payload dict into typed handoff views.

    Used identically across automatic worker jobs, retries, stale-lease recovery,
    and manual portal Deep Investigate replays. Never downgrades a corrupt or
    unsupported versioned payload to the legacy v1 path.
    """
    raw_in = job_or_payload if isinstance(job_or_payload, dict) else {}
    if "payload" in raw_in and isinstance(raw_in.get("payload"), dict):
        payload = raw_in["payload"]
        eff_mailbox = mailbox or str(raw_in.get("mailbox") or "")
        eff_uv = uidvalidity or int(raw_in.get("uidvalidity") or 0)
        eff_uid = uid or int(raw_in.get("uid") or 0)
        eff_mid = message_id or str(raw_in.get("message_id") or "")
        eff_gates = tuple(gate_reasons if gate_reasons is not None else (raw_in.get("gate_reasons") or ()))
    else:
        payload = raw_in
        eff_mailbox = mailbox
        eff_uv = uidvalidity
        eff_uid = uid
        eff_mid = message_id
        eff_gates = tuple(gate_reasons or ())

    raw_version = payload.get("version")
    raw_snap = payload.get("investigation_evidence")
    snap = dict(raw_snap) if isinstance(raw_snap, dict) else {}
    snap_version = snap.get("version")
    absent_legacy_snap = raw_snap is None or (isinstance(raw_snap, dict) and not raw_snap)

    is_legacy = False
    corrupt_version = False
    parsed_version: int | None = None
    if raw_version is None and absent_legacy_snap:
        is_legacy = True
    elif type(raw_version) is int and raw_version == 1 and absent_legacy_snap:
        is_legacy = True
        parsed_version = 1
    elif type(raw_version) is int and raw_version == evidence.VERSION:
        parsed_version = raw_version
        if not snap or snap_version != evidence.VERSION:
            corrupt_version = True
    else:
        # Unsupported future version, negative/non-int version, or corrupt snapshot
        # MUST NOT be downgraded to legacy v1 path.
        corrupt_version = True
        if type(raw_version) is int:
            parsed_version = raw_version

    facts = dict(payload.get("facts")) if isinstance(payload.get("facts"), dict) else {}
    auth = dict(payload.get("auth")) if isinstance(payload.get("auth"), dict) else {}
    signals = dict(payload.get("signals")) if isinstance(payload.get("signals"), dict) else {}
    verdict = dict(payload.get("verdict")) if isinstance(payload.get("verdict"), dict) else {}
    decision = dict(payload.get("decision")) if isinstance(payload.get("decision"), dict) else {}
    payment = dict(payload.get("payment")) if isinstance(payload.get("payment"), dict) else {}
    pre_model = dict(payload.get("pre_model")) if isinstance(payload.get("pre_model"), dict) else None
    links = list(payload.get("links")) if isinstance(payload.get("links"), list) else []
    attachments = list(payload.get("attachments")) if isinstance(payload.get("attachments"), list) else []
    inc_reasons = tuple(
        str(r) for r in (payload.get("inspection_incomplete_reasons") or ())
        if isinstance(r, str) and r.strip()
    )
    if corrupt_version and "corrupt_handoff_version" not in inc_reasons:
        inc_reasons = (*inc_reasons, "corrupt_handoff_version")
    eff_incomplete = bool(
        payload.get("inspection_incomplete")
        or signals.get("inspection_incomplete")
        or corrupt_version
    )

    binding = DeliveryBinding(
        mailbox=str(eff_mailbox or ""),
        source_folder=str(payload.get("source_folder") or "").strip(),
        uidvalidity=int(eff_uv or 0),
        uid=int(eff_uid or 0),
        message_id=str(eff_mid or ""),
        delivery_sha256=str(payload.get("delivery_sha256") or ""),
        auth=evidence.safe_auth(auth),
    )
    model_view = build_independent_model_view(
        facts=facts,
        auth=auth,
        signals=signals,
        pre_model=pre_model,
        payment=payment,
        links=links,
        attachments=attachments,
        doubt_reasons=eff_gates,
        identity_ctx=payload.get("identity_ctx") if isinstance(payload.get("identity_ctx"), dict) else None,
        thread_pivot=payload.get("thread_pivot") if isinstance(payload.get("thread_pivot"), dict) else None,
        style_drift=payload.get("style_drift") if isinstance(payload.get("style_drift"), dict) else None,
        infra_drift=payload.get("infra_drift") if isinstance(payload.get("infra_drift"), dict) else None,
        composite_drift=payload.get("composite_drift") if isinstance(payload.get("composite_drift"), dict) else None,
        pub_intel=payload.get("pub_intel") if isinstance(payload.get("pub_intel"), dict) else None,
        rdap_young=bool(payload.get("rdap_young")),
        brand_verified=bool(payload.get("brand_verified")),
        link_summary=payload.get("link_summary") if isinstance(payload.get("link_summary"), dict) else None,
        inspection_incomplete=eff_incomplete,
        inspection_incomplete_reasons=inc_reasons,
    )
    raw_has_att = payload.get("has_attachments")
    if type(raw_has_att) is not bool:
        raw_has_att = snap.get("has_attachments")
    eff_has_att: bool | None = raw_has_att if type(raw_has_att) is bool else (True if attachments else None)
    adjudication = PythonAdjudicationView(
        facts=facts,
        auth=auth,
        signals=signals,
        verdict=verdict,
        decision=decision,
        payment=payment,
        links=links,
        attachments=attachments,
        relation=dict(payload["relation"]) if isinstance(payload.get("relation"), dict) else None,
        domain_relation=dict(payload["domain_relation"]) if isinstance(payload.get("domain_relation"), dict) else None,
        identity_ctx=dict(payload["identity_ctx"]) if isinstance(payload.get("identity_ctx"), dict) else None,
        thread_pivot=dict(payload["thread_pivot"]) if isinstance(payload.get("thread_pivot"), dict) else None,
        style_drift=dict(payload["style_drift"]) if isinstance(payload.get("style_drift"), dict) else None,
        infra_drift=dict(payload["infra_drift"]) if isinstance(payload.get("infra_drift"), dict) else None,
        composite_drift=dict(payload["composite_drift"]) if isinstance(payload.get("composite_drift"), dict) else None,
        mailbox_surprise=dict(payload["mailbox_surprise"]) if isinstance(payload.get("mailbox_surprise"), dict) else None,
        pub_intel=dict(payload["pub_intel"]) if isinstance(payload.get("pub_intel"), dict) else None,
        rdap_young=bool(payload.get("rdap_young")),
        brand_verified=bool(payload.get("brand_verified")),
        bill_warning=payload.get("bill_warning"),
        refs=list(payload.get("refs") or ()),
        subject_key_text=str(payload.get("subject_key_text") or ""),
        link_summary=dict(payload["link_summary"]) if isinstance(payload.get("link_summary"), dict) else None,
        gate_reasons=eff_gates,
        required_investigation=bool(payload.get("required_investigation")),
        investigation_evidence=snap,
        ocr_used=bool(payload.get("ocr_used")),
        ocr_has_text=bool(payload.get("ocr_has_text")),
        ocr_timed_out=bool(payload.get("ocr_timed_out")),
        pdf_has_text=bool(payload.get("pdf_has_text")),
        mailbox_profile=payload.get("mailbox_profile"),
        has_attachments=eff_has_att,
        inspection_incomplete=eff_incomplete,
        inspection_incomplete_reasons=inc_reasons,
    )
    return RoundHandoff(
        binding=binding,
        model_view=model_view,
        adjudication=adjudication,
        version=parsed_version,
        is_legacy=is_legacy,
        corrupt_version=corrupt_version,
    )
