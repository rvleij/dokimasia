"""Bounded evidence shared by inline review, queued jobs and card replays.

Only record *indices* of previously checked hosts among this message's links.
Never snapshot the sender's history, or consult newer messages on replay.
"""
from __future__ import annotations

from hashlib import sha256

from . import baseline, bills, features

VERSION = 2
LINK_LIMIT = 25
PAYMENT_LIMIT = 10
PAYMENT_LISTS = ("accounts", "anchors", "unknown_accounts", "attachment_coverage")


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
    return features.auth_summary(msg, authserv, domain) if authserv else {}


def safe_auth(auth):
    auth = auth or {}
    results = {"", "pass", "fail", "softfail", "neutral", "none", "temperror", "permerror", "policy"}
    return {
        **{k: auth[k] if auth.get(k) in results else "other" for k in ("spf", "dkim", "dmarc")},
        **{k: auth.get(k) is True for k in ("stamped", "local_submission", "local_mta_injected")},
    }


def snapshot(*, signals, verdict, payment, links, history, incomplete=False, ocr_has_text=False,
             brand_verified=False, relation=None):
    """Metadata for card replays. The original decision already stores asks and durable payment."""
    pay = payment or {}
    current = links or []
    indices = None if history is None else [
        i for i, link in enumerate(current[:LINK_LIMIT])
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
    return {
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
        "ocr_has_text": bool(ocr_has_text),
        "inspection_incomplete": bool(incomplete or signals.get("inspection_incomplete")),
    }


def link_history(payload):
    """Restore only exact matches from the bounded, message-local link list."""
    meta = payload.get("investigation_evidence") or {}
    indices = meta.get("link_history")
    links = payload.get("links") or []
    if (payload.get("version") != VERSION or meta.get("version") != VERSION or not isinstance(indices, list)
            or len(links) != meta.get("links_n") or len(links) > LINK_LIMIT):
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
            or any(type(pay.get(key)) is not bool for key in ("changed", "uncertain"))
            or pay.get("anchor_status") not in {"verified", "missing"}
            or any(not isinstance(item, dict) or not item.get("iban") for item in pay["accounts"])
            or any(not isinstance(item, dict) or not item.get("status") for item in pay["attachment_coverage"])
            or bool(pay.get("attachment_unknown_count")))


def replay_complete(payload, *, cfg, mailbox, raw, msg, human, history, verdict):
    """Reject missing, stale or clipped proof before invoking any lowering route."""
    pay = payload.get("payment") or {}
    links = payload.get("links") or []
    if payload.get("inspection_incomplete"):
        return False
    if payload.get("version") == 1:
        # Legacy auto jobs have no clipping marker. At a limit, we cannot
        # distinguish a full snapshot from a missing tail.
        return (not human and len(links) < LINK_LIMIT
                and len((payload.get("signals") or {}).get("signal_codes") or ()) < 20
                and all(len(pay.get(k) or ()) < PAYMENT_LIMIT for k in PAYMENT_LISTS)
                and all(len(link.get("href") or "") < 300 and len(link.get("anchor") or "") < 80
                        for link in links))
    meta = payload.get("investigation_evidence") or {}
    sig = payload.get("signals") or {}
    return (payload.get("version") == VERSION and meta.get("version") == VERSION
            and meta.get("inspection_incomplete") is False
            and all(meta.get(k) == sig.get(k) for k in ("history_hits", "sent_to", "learned_spam", "rspamd_caught"))
            and payload.get("delivery_sha256") == sha256(raw).hexdigest()
            and meta.get("auth") == payload.get("auth") == sig.get("auth") == safe_auth(edge_auth(msg, cfg, mailbox))
            and meta.get("links_n") == len(links) and (meta.get("link_history") is None or history is not None)
            and not payment_incomplete(pay)
            and meta.get("payment_context") is bills.is_payment_context(verdict, pay))
