"""Bounded evidence shared by inline review, queued jobs and card replays.

Only record *indices* of previously checked hosts among this message's links.
Never snapshot the sender's history, or consult newer messages on replay.
"""
from __future__ import annotations

from hashlib import sha256

from . import baseline, bills, features

VERSION = 2
LINK_LIMIT = 25
MAX_LINK_LIMIT = 100
HREF_LIMIT = 300
ANCHOR_LIMIT = 120
PAYMENT_LIMIT = 10
PAYMENT_LISTS = ("accounts", "anchors", "unknown_accounts", "attachment_coverage")


def effective_link_limit(max_links=None) -> int:
    """Resolve bounded snapshot link capacity honoring configured limits.max_links (25..100)."""
    if max_links is None or isinstance(max_links, bool):
        return LINK_LIMIT
    try:
        val = int(max_links)
    except (TypeError, ValueError):
        return LINK_LIMIT
    return max(LINK_LIMIT, min(MAX_LINK_LIMIT, val))


def is_payment_mail(meta: dict | None, payment: dict | None = None, verdict=None) -> bool:
    """True when lowering checks require full link/link-history coverage for external payment links."""
    m = meta if isinstance(meta, dict) else {}
    return bool(
        m.get("payment_context") is True
        or m.get("has_invoice_data") is True
        or (verdict is not None and bills.is_payment_context(verdict, payment))
    )


def configured_bill_sender(cfg, sender: str) -> bool:
    """An address or domain suffix must match on a mailbox or DNS label boundary."""
    address = (sender or "").strip().lower()
    local, _, domain = address.partition("@")
    if not local or not domain or "@" in domain:
        return False
    for entry in getattr(getattr(cfg, "bills", None), "trusted_senders", ()):
        rule = entry.strip().lower()
        if "@" in rule:
            if rule in {address, "@" + domain}:
                return True
        elif rule and (domain == rule or domain.endswith("." + rule.lstrip("."))):
            return True
    return False


def edge_auth(msg, cfg, mailbox):
    authserv = getattr(getattr(cfg, "imap", None), "authserv_id", "")
    domain = mailbox.rpartition("@")[2] if "@" in mailbox else ""
    if baseline.is_shared_mailbox_domain(domain):
        domain = ""
    if not authserv:
        return {}
    out = features.auth_summary(msg, authserv, domain)
    out["dmarc_reason"] = features.dmarc_reason(msg, authserv)
    return out


_LEGACY_AUTH_KEYS = frozenset({"spf", "dkim", "dmarc", "stamped", "local_submission", "local_mta_injected"})
_AUTH_KEYS = _LEGACY_AUTH_KEYS | {"dkim_aligned", "spf_aligned", "dmarc_reason"}
_DMARC_REASONS = frozenset({"pass", "fail", "explicit_none", "absent", "alignment_rejected", "malformed", "unavailable"})


def safe_auth(auth):
    auth = auth or {}
    results = {"", "pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}
    raw_reason = str(auth.get("dmarc_reason") or "").strip().lower()
    out = {
        **{k: auth[k] if auth.get(k) in results else "other" for k in ("spf", "dkim", "dmarc")},
        **{k: auth.get(k) is True for k in ("stamped", "local_submission", "local_mta_injected", "dkim_aligned", "spf_aligned")},
    }
    if raw_reason in _DMARC_REASONS:
        out["dmarc_reason"] = raw_reason
    return out


def auth_matches(recorded, current) -> bool:
    """Compare auth snapshots while staying backwards-compatible with pre-dkim_aligned/spf_aligned/dmarc_reason rows."""
    if not isinstance(recorded, dict) or not isinstance(current, dict):
        return False
    if not (set(recorded) <= _AUTH_KEYS and set(current) <= _AUTH_KEYS):
        return False
    shared_keys = set(_LEGACY_AUTH_KEYS)
    for opt in ("dkim_aligned", "spf_aligned", "dmarc_reason"):
        if opt in recorded and opt in current:
            shared_keys.add(opt)
    return all(recorded.get(k) == current.get(k) for k in shared_keys)


def snapshot(*, signals, verdict, payment, links, history, incomplete=False, ocr_has_text=False,
             brand_verified=False, relation=None, max_links=None, has_attachments: bool | None = None):
    """Metadata for card replays. The original decision already stores asks and durable payment."""
    pay = payment or {}
    current = links or []
    limit = effective_link_limit(max_links)
    history_cap = max(limit, features.LINK_SCAN_LIMIT)
    indices = None if history is None else [
        i for i, link in enumerate(current[:history_cap])
        if isinstance(link, dict) and features.safe_url_hostname(link.get("href")) in history
    ]
    bill = getattr(verdict, "bill", None) or {}
    rel = relation or {}
    # No approval labels or sender identities. Preserve the profile version
    # and status so stale counts do not become legacy two-way evidence.
    counts = {k: rel[k] for k in ("in_n", "out_n", "in_junk") if type(rel.get(k)) is int}
    profile = rel.get("counts")
    if isinstance(profile, dict) and profile.get("version") == "profile_relation_v1":
        counts["counts"] = {k: profile.get(k) for k in ("version", "status", "in_n", "out_n")}
    out = {
        "version": VERSION,
        "auth": safe_auth(signals.get("auth")),
        "trusted_bill": signals.get("trusted_bill") is True,
        "brand_verified": brand_verified is True,
        "rspamd_caught": bool(signals.get("rspamd_caught")),
        "learned_spam": bool(signals.get("learned_spam")),
        "history_hits": int(signals.get("history_hits") or 0),
        "sent_to": int(signals.get("sent_to") or 0),
        "relation_counts": counts,
        "has_invoice_data": bills.has_invoice_data(bill),
        "bill_has_iban": bool(str(bill.get("iban") or "").strip()),
        "payment_context": bills.is_payment_context(verdict, pay),
        "shape_requests_complete": bool(getattr(verdict, "shape_requests_complete", False)),
        "link_history": indices,
        "links_n": len(current),
        "link_limit": limit,
        "ocr_has_text": bool(ocr_has_text),
        "inspection_incomplete": bool(incomplete or signals.get("inspection_incomplete")),
    }
    if has_attachments is not None:
        out["has_attachments"] = bool(has_attachments)
    return out


def link_history(payload):
    """Restore only exact matches from the bounded, message-local link list."""
    meta = payload.get("investigation_evidence") or {}
    indices = meta.get("link_history")
    links = payload.get("links") or []
    limit = effective_link_limit(meta.get("link_limit"))
    if (payload.get("version") != VERSION or meta.get("version") != VERSION or not isinstance(indices, list)
            or len(links) != meta.get("links_n") or len(links) > limit):
        return None
    hosts = set()
    for i in indices:
        if type(i) is not int or not 0 <= i < len(links) or not isinstance(links[i], dict):
            return None
        host = features.safe_url_hostname(links[i].get("href"))
        if not host:
            return None
        hosts.add(host)
    return hosts


def payment_incomplete(payment):
    """Redacted attachment accounts and omitted tails cannot prove a clean payment."""
    pay = payment or {}
    return (any(not isinstance(pay.get(key), (list, tuple)) or len(pay[key]) > PAYMENT_LIMIT
                for key in PAYMENT_LISTS)
            or any(
                key in pay and (not isinstance(pay[key], (list, tuple)) or len(pay[key]) > PAYMENT_LIMIT)
                for key in ("observed_anchors", "revoked_anchors", "sibling_verified_anchors")
            )
            or any(type(pay.get(key)) is not bool for key in ("changed", "uncertain"))
            or pay.get("anchor_status") not in {"verified", "observed", "revoked", "missing"}
            or any(not isinstance(item, dict) or not item.get("iban") for item in pay["accounts"])
            or any(not isinstance(item, dict) or not item.get("status") for item in pay["attachment_coverage"])
            or bool(pay.get("attachment_unknown_count")))


_RECONSTRUCTIBLE_LINK_REASONS = frozenset({"payment_link_text_clipped", "payment_links_clipped"})


def reconstruct_payment_links(
    payload,
    *,
    cfg,
    mailbox: str,
    raw: bytes | None,
    msg,
    verdict,
) -> tuple[list[dict] | None, set[str] | None, bool]:
    """Transiently rebuild full payment links/anchors on replay when link clipping fired.

    Handles both `payment_link_text_clipped` and `payment_links_clipped` (up to LINK_SCAN_LIMIT).
    Verifies snapshot version, delivery SHA-256, edge auth, extraction completeness, exact count,
    prefix/anchor match, full-list URL validity/hostname mapping, and intake-only link_history
    indices. Returns `(full_links, reconstructed_history, True)` only when every check succeeds;
    otherwise fails closed with `(None, None, False)`. Full URLs are strictly transient and never persisted.
    """
    if not isinstance(payload, dict) or raw is None or msg is None:
        return None, None, False
    raw_reasons = payload.get("inspection_incomplete_reasons")
    if not (
        isinstance(raw_reasons, (list, tuple))
        and any(r in _RECONSTRUCTIBLE_LINK_REASONS for r in raw_reasons)
    ):
        return None, None, False
    meta = payload.get("investigation_evidence") or {}
    sig = payload.get("signals") or {}
    pay = payload.get("payment") or {}
    if payload.get("version") != VERSION or meta.get("version") != VERSION:
        return None, None, False
    if meta.get("inspection_incomplete") is not False:
        return None, None, False
    if payload.get("delivery_sha256") != sha256(raw).hexdigest():
        return None, None, False
    cur_auth = safe_auth(edge_auth(msg, cfg, mailbox))
    if not (
        auth_matches(meta.get("auth"), cur_auth)
        and auth_matches(payload.get("auth"), cur_auth)
        and auth_matches(sig.get("auth"), cur_auth)
        and auth_matches(meta.get("auth"), payload.get("auth"))
        and auth_matches(meta.get("auth"), sig.get("auth"))
    ):
        return None, None, False
    if meta.get("payment_context") is not bills.is_payment_context(verdict, pay):
        return None, None, False
    stored_links = payload.get("links")
    if not isinstance(stored_links, list) or not stored_links:
        return None, None, False
    limit = effective_link_limit(meta.get("link_limit"))
    links_n = meta.get("links_n")
    scan_limit = max(limit, features.LINK_SCAN_LIMIT)
    if (
        type(links_n) is not int
        or links_n < len(stored_links)
        or links_n > scan_limit
        or len(stored_links) > limit
        or len(stored_links) != min(links_n, limit)
    ):
        return None, None, False
    with features.message_decoding():
        full_all = features.extract_links(msg, scan_limit + 1, include_plain=True)
        soft_limits = features.message_soft_limits()
    if len(full_all) > scan_limit or soft_limits:
        return None, None, False
    if len(full_all) != links_n:
        return None, None, False
    full_links: list[dict] = []
    prefix_n = len(stored_links)
    for idx, full in enumerate(full_all):
        if not isinstance(full, dict):
            return None, None, False
        f_href = str(full.get("href") or "")
        f_anc = str(full.get("anchor") or "")
        if features.safe_urlparse(f_href) is None:
            return None, None, False
        f_host = features.safe_url_hostname(f_href)
        if not f_host:
            return None, None, False
        if idx < prefix_n:
            stored = stored_links[idx]
            if not isinstance(stored, dict):
                return None, None, False
            s_href = str(stored.get("href") or "")
            s_anc = str(stored.get("anchor") or "")
            if s_href != f_href[:HREF_LIMIT] or s_anc != f_anc[:ANCHOR_LIMIT]:
                return None, None, False
            s_host = features.safe_url_hostname(s_href)
            if s_host != f_host:
                return None, None, False
        full_links.append({"href": f_href, "anchor": f_anc})
    indices = meta.get("link_history")
    if indices is None:
        recon_history: set[str] | None = None
    elif isinstance(indices, list):
        hosts: set[str] = set()
        for idx in indices:
            if type(idx) is not int or not 0 <= idx < len(full_links):
                return None, None, False
            host = features.safe_url_hostname(full_links[idx]["href"])
            if not host:
                return None, None, False
            hosts.add(host)
        recon_history = hosts
    else:
        return None, None, False
    return full_links, recon_history, True


def replay_incomplete_reasons(
    payload,
    *,
    cfg,
    mailbox,
    raw,
    msg,
    human,
    history,
    verdict,
    reconstructed_links=None,
) -> list[str]:
    """Return finite diagnostic reasons preventing replay completeness (empty list means complete)."""
    reasons: list[str] = []
    pay = payload.get("payment") or {}
    links = payload.get("links") or []
    meta = payload.get("investigation_evidence") or {}
    recon_matches_count = bool(
        reconstructed_links is not None
        and isinstance(reconstructed_links, (list, tuple))
        and type(meta.get("links_n")) is int
        and len(reconstructed_links) == meta.get("links_n")
    )
    if payload.get("inspection_incomplete"):
        raw_reasons = payload.get("inspection_incomplete_reasons")
        if isinstance(raw_reasons, (list, tuple)) and raw_reasons:
            kept = [str(r) for r in raw_reasons if isinstance(r, str) and r]
            if recon_matches_count:
                kept = [r for r in kept if r not in _RECONSTRUCTIBLE_LINK_REASONS]
            if kept:
                reasons.extend(kept)
                return list(dict.fromkeys(reasons))
        else:
            reasons.append("payload_incomplete")
            return list(dict.fromkeys(reasons))
    if payload.get("version") == 1:
        # Legacy auto jobs have no clipping marker. At a limit, we cannot
        # distinguish a full snapshot from a missing tail.
        ok_v1 = (
            not human and len(links) < LINK_LIMIT
            and len((payload.get("signals") or {}).get("signal_codes") or ()) < 20
            and all(len(pay.get(k) or ()) < PAYMENT_LIMIT for k in PAYMENT_LISTS)
            and all(len(link.get("href") or "") < HREF_LIMIT and len(link.get("anchor") or "") < 80
                    for link in links)
        )
        return [] if ok_v1 else ["legacy_snapshot"]
    sig = payload.get("signals") or {}
    if payload.get("version") != VERSION or meta.get("version") != VERSION:
        reasons.append("snapshot_version_mismatch")
    if meta.get("inspection_incomplete") is not False:
        reasons.append("phase1_incomplete")
    if any(meta.get(k) != sig.get(k) for k in ("history_hits", "sent_to", "learned_spam", "rspamd_caught")):
        reasons.append("signal_mismatch")
    if payload.get("delivery_sha256") != sha256(raw).hexdigest():
        reasons.append("delivery_digest_mismatch")
    cur_auth = safe_auth(edge_auth(msg, cfg, mailbox))
    if not (
        auth_matches(meta.get("auth"), cur_auth)
        and auth_matches(payload.get("auth"), cur_auth)
        and auth_matches(sig.get("auth"), cur_auth)
        and auth_matches(meta.get("auth"), payload.get("auth"))
        and auth_matches(meta.get("auth"), sig.get("auth"))
    ):
        reasons.append("auth_mismatch")
    if payment_incomplete(pay):
        reasons.append("payment_incomplete")
    if meta.get("payment_context") is not bills.is_payment_context(verdict, pay):
        reasons.append("payment_context_mismatch")
    # Link snapshot completeness only guards `_has_external_payment_link` on payment/bill emails;
    # non-payment emails already ran full Phase-1 rule_signals on the raw message.
    if is_payment_mail(meta, pay, verdict):
        effective_links_n = len(reconstructed_links) if recon_matches_count else len(links)
        if meta.get("links_n") != effective_links_n:
            reasons.append("payment_links_clipped")
        if meta.get("link_history") is not None and history is None:
            reasons.append("link_history_invalid")
    return list(dict.fromkeys(reasons))


def replay_complete(payload, *, cfg, mailbox, raw, msg, human, history, verdict, reconstructed_links=None):
    """Reject missing, stale or clipped proof before invoking any lowering route."""
    return not replay_incomplete_reasons(
        payload, cfg=cfg, mailbox=mailbox, raw=raw, msg=msg,
        human=human, history=history, verdict=verdict,
        reconstructed_links=reconstructed_links,
    )
