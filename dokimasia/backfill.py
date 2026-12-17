"""Phase 2 (WS2A): Read-only historical IMAP conversation-profile backfill.

Populates Phase 1 per-mailbox tables (`contact_identity_graph`, `sender_style_profile`,
`thread_state`) from historical mail in Sent, INBOX, and Archive folders using strictly
read-only IMAP operations (`EXAMINE` + `BODY.PEEK[]`).

Safety & privacy invariants:
- Strictly read-only IMAP: `box.select(folder, readonly=True)` (`EXAMINE`) and `BODY.PEEK[]`
  only. Never sets `\\Seen`, never writes flags, never copies/moves/expunges.
- Hard-refuses Trash/Deleted/Junk/Spam folders (`imap_context.is_forbidden_folder`).
- Anti-poisoning guard: skips inbound messages with `dmarc=fail` or Rspamd score >= 8.0
  so spoofed/spam mail never enters identity, style, or thread baselines.
- Display names (`display_name_norm`) are updated strictly from clean inbound `From:` headers.
- Every DB write is strictly scoped to a single `mailbox` and checkpointed resumable in
  `dokimasia.profile_backfill_state`.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parsedate_to_datetime
import logging
import re
import time
from typing import Any
from urllib.parse import urlparse

from . import baseline, conversation, features, imap_context, tone

log = logging.getLogger(__name__)

BACKFILL_VERSION = "p1_v1"
DEFAULT_DAYS = 180
DEFAULT_THREAD_DAYS = 90
DEFAULT_MAX_MESSAGES = 250
DEFAULT_MAX_SECONDS = 90.0
DEFAULT_RATE_LIMIT = 25.0
BATCH_COMMIT_SIZE = 25
RSPAMD_SKIP_SCORE = 8.0

_ARCHIVE_SEGMENTS = frozenset({"archive", "archives", "archief", "archiv"})
_ALL_MAIL_SEGMENTS = frozenset({
    "all mail",
    "alle berichten",
    "alle nachrichten",
    "tous les messages",
    "todos los mensajes",
    "tutti i messaggi",
    "wszystkie",
    "todos os e-mails",
    "alle e-mails",
})
_IMAP_MONTHS = (
    "",
    "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)
_LIST_MAILBOX_RE = re.compile(r'\((?P<flags>[^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?P<name>.+)$')
_DMARC_FAIL_RE = re.compile(r"(?:^|[;\s])dmarc\s*=\s*fail\b", re.I)
_DMARC_PASS_RE = re.compile(r"(?:^|[;\s])dmarc\s*=\s*pass\b", re.I)


def _is_dmarc_pass(parsed_msg, *, authserv_id: str = "") -> bool:
    if parsed_msg is None:
        return False
    authserv = (authserv_id or "").strip()
    if authserv:
        return features.auth_summary(parsed_msg, authserv).get("dmarc") == "pass"
    ar_headers = parsed_msg.get_all("Authentication-Results") or []
    if not ar_headers:
        return False
    top_clean = features._strip_ar_comments_and_quotes(str(ar_headers[0] or "")).lower()
    return bool(_DMARC_PASS_RE.search(top_clean))


def _has_external_links(links: list[dict] | None, own_domain: str = "") -> bool:
    own_reg = conversation._reg_domain(own_domain)
    for item in (links or ()):
        if not isinstance(item, dict):
            continue
        href = str(item.get("href") or "").strip()
        host = ""
        if href:
            try:
                host = urlparse(href).hostname or ""
            except ValueError:
                host = ""
        if not host:
            host = str(item.get("host") or "").strip()
        reg = conversation._reg_domain(host)
        if reg and (not own_reg or reg != own_reg):
            return True
    return False


def _row_values(row: Any) -> tuple[Any, ...]:
    if isinstance(row, dict):
        return tuple(row.values())
    return tuple(row)


def _safe_commit(conn) -> None:
    if conn is not None and not getattr(conn, "autocommit", False):
        conn.commit()


def _safe_rollback(conn) -> None:
    try:
        if conn is not None and not getattr(conn, "autocommit", False):
            conn.rollback()
    except Exception:
        pass


def _to_utc_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    return None


def _parse_msg_date_utc(msg) -> datetime | None:
    if msg is None or not hasattr(msg, "get"):
        return None
    raw = str(msg.get("Date") or "").strip()
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError, OverflowError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _imap_since_str(dt: datetime) -> str:
    return f"{dt.day:02d}-{_IMAP_MONTHS[dt.month]}-{dt.year:04d}"


def _extract_addrs(msg, header_name: str) -> list[str]:
    values = [str(v) for v in (msg.get_all(header_name) or []) if v]
    if not values:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for _disp, addr in getaddresses(values):
        low = (addr or "").strip().lower()
        if low and "@" in low and low not in seen:
            seen.add(low)
            out.append(low)
    return out


def _normalize_mid(value: str) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    m = features._MSGID.search(raw)
    return m.group(0) if m else raw


def parse_list_entries(rows: list[Any] | None) -> list[tuple[str, str]]:
    """Parse raw IMAP LIST responses into `(flags, folder_name)` tuples."""
    entries: list[tuple[str, str]] = []
    for row in rows or ():
        if isinstance(row, tuple) and len(row) >= 2:
            head = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            tail = row[1].decode("utf-8", "replace") if isinstance(row[1], bytes) else str(row[1])
            m = re.search(r'\((?P<flags>[^)]*)\)', head)
            flags = m.group("flags") if m else ""
            name = tail.strip().strip('"')
            if name:
                entries.append((flags, name))
            continue
        line = row.decode("utf-8", "replace") if isinstance(row, bytes) else str(row)
        m = _LIST_MAILBOX_RE.search(line.strip())
        if not m:
            continue
        flags = m.group("flags") or ""
        name = m.group("name").strip().strip('"')
        if name:
            entries.append((flags, name))
    return entries


def _is_archive_folder(folder: str, flags_low: str = "") -> bool:
    if imap_context.is_forbidden_folder(folder):
        return False
    if r"\archive" in flags_low:
        return True
    segs = imap_context._folder_segments(folder)
    if not segs:
        return False
    if segs[0] in _ARCHIVE_SEGMENTS:
        return True
    if segs[0] == "inbox" and len(segs) >= 2 and segs[1] in _ARCHIVE_SEGMENTS:
        return True
    return False


def _is_all_mail_folder(folder: str, flags_low: str = "") -> bool:
    if imap_context.is_forbidden_folder(folder):
        return False
    if r"\all" in flags_low or r"\allmail" in flags_low:
        return True
    segs = imap_context._folder_segments(folder)
    return bool(segs) and segs[-1] in _ALL_MAIL_SEGMENTS


def _is_inbox_folder(folder: str) -> bool:
    segs = imap_context._folder_segments(folder)
    return segs == ["inbox"]


def select_backfill_folders(listed_folders: list[tuple[str, str]]) -> list[str]:
    """Select INBOX, Archive (+ subfolders), and Sent folders; strictly refuse Trash/Junk/Spam.

    Orders Sent folders first (so user-initiated thread roots are indexed before inbound
    replies), followed by INBOX, then dedicated Archive folders (deterministic case-insensitive
    sort). Falls back to RFC 6154 ``\\All`` (e.g. ``[Gmail]/All Mail``) only when no dedicated
    Archive folder exists.
    """
    sent_list: list[str] = []
    inbox_list: list[str] = []
    archive_list: list[str] = []
    all_mail_list: list[str] = []
    seen: set[str] = set()

    for raw_flags, raw_name in listed_folders or ():
        flags_low = str(raw_flags or "").lower()
        name = str(raw_name or "").strip().strip('"').strip()
        if not name:
            continue
        if (
            r"\noselect" in flags_low
            or r"\trash" in flags_low
            or r"\junk" in flags_low
            or r"\drafts" in flags_low
        ):
            continue
        if imap_context.is_forbidden_folder(name):
            continue
        key = name.lower()
        if key in seen:
            continue

        if imap_context.is_sent_folder(name) or r"\sent" in flags_low:
            seen.add(key)
            sent_list.append(name)
        elif _is_inbox_folder(name):
            seen.add(key)
            inbox_list.append(name)
        elif _is_archive_folder(name, flags_low):
            seen.add(key)
            archive_list.append(name)
        elif _is_all_mail_folder(name, flags_low):
            seen.add(key)
            all_mail_list.append(name)

    sent_list.sort(key=str.lower)
    inbox_list.sort(key=str.lower)
    archive_list.sort(key=str.lower)
    all_mail_list.sort(key=str.lower)
    tail = archive_list if archive_list else all_mail_list
    return sent_list + inbox_list + tail


def should_skip_inbound(parsed_msg, *, authserv_id: str = "") -> tuple[bool, str]:
    """Return `(True, reason)` for spoofed/spam inbound mail that must not poison baselines.

    Skips when:
    - `Authentication-Results` records `dmarc=fail` (using `features.auth_summary` when
      `authserv_id` is configured, or the top `Authentication-Results` header otherwise).
    - `X-Spamd-Result` score is `>= RSPAMD_SKIP_SCORE` (8.0).
    """
    if parsed_msg is None:
        return True, "unparseable"

    authserv = (authserv_id or "").strip()
    if authserv:
        auth = features.auth_summary(parsed_msg, authserv)
        if auth.get("dmarc") == "fail":
            return True, "dmarc_fail"
    else:
        ar_headers = parsed_msg.get_all("Authentication-Results") or []
        if ar_headers:
            top_clean = features._strip_ar_comments_and_quotes(str(ar_headers[0] or "")).lower()
            if _DMARC_FAIL_RE.search(top_clean):
                return True, "dmarc_fail"

    rspamd = features.rspamd_evidence(parsed_msg)
    score = rspamd.get("score")
    if score is not None and float(score) >= RSPAMD_SKIP_SCORE:
        return True, f"rspamd_score:{float(score):.2f}"

    return False, ""


def _finalize_outbound_thread_row(
    db,
    mailbox: str,
    *,
    root_mid: str,
    extra_participants: list[str],
    promote_user_sent: bool,
) -> None:
    """Merge extra To: recipients into thread_state.participants and preserve user_sent root."""
    if db is None or not mailbox or not root_mid:
        return
    if not extra_participants and not promote_user_sent:
        return
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return
            cur.execute(
                """SELECT initiated_by, participants
                   FROM dokimasia.thread_state
                   WHERE mailbox = %s AND thread_root_mid = %s""",
                (mailbox, root_mid),
            )
            row = cur.fetchone()
            if not row:
                return
            ex_init, ex_parts = _row_values(row)
            merged_parts = conversation._merge_bounded(ex_parts, extra_participants)
            new_init = "user_sent" if promote_user_sent else str(ex_init or "external")
            cur.execute(
                """UPDATE dokimasia.thread_state
                   SET initiated_by = %s,
                       participants = %s,
                       updated_at = now()
                   WHERE mailbox = %s AND thread_root_mid = %s""",
                (new_init, merged_parts, mailbox, root_mid),
            )
        _safe_commit(db)
    except Exception:
        _safe_rollback(db)


def process_backfill_message(
    store,
    raw_bytes: bytes,
    *,
    mailbox: str,
    folder: str,
    is_sent: bool,
    msg_date: datetime | None,
    thread_cutoff: datetime,
    authserv_id: str = "",
) -> dict[str, Any]:
    """Parse one historical RFC 5322 message and update Phase 1 conversation profiles.

    Never raises on malformed input. Strictly skips untrusted inbound mail (`dmarc=fail`
    or Rspamd >= 8.0), keeps `display_name_norm` strictly from inbound `From:`, and records
    Sent roots with `initiated_by='user_sent'`.
    """
    mb = (mailbox or "").strip().lower()
    result: dict[str, Any] = {
        "status": "skipped",
        "reason": "",
        "direction": "outbound" if is_sent else "inbound",
        "folder": folder,
        "from_addr": "",
        "display_name": "",
        "to_addrs": [],
        "cc_addrs": [],
        "dkim_domain": "",
        "relay_host": "",
        "message_id": "",
        "in_reply_to": "",
        "references": [],
        "subject": "",
        "msg_dt": None,
        "updated_display": False,
        "updated_style": False,
        "updated_thread": False,
        "updated_contacts": False,
    }
    if not raw_bytes or not isinstance(raw_bytes, (bytes, bytearray)):
        result["reason"] = "empty_message"
        return result

    try:
        msg = features.parse_message(bytes(raw_bytes))
    except Exception as exc:
        log.debug("backfill MIME parse error in %s/%s: %s", mb, folder, exc)
        result["reason"] = "parse_error"
        return result

    try:
        facts = features.sender_facts(msg)
        from_addr = (facts.get("from_addr") or "").strip().lower()
        display_name = str(facts.get("display_name") or "").strip()
        reg_domain = str(facts.get("registrable_domain") or "").strip().lower()
        reply_domain = str(facts.get("reply_domain") or "").strip().lower()
        cc_addrs = features.cc_addrs(msg)
        to_addrs = _extract_addrs(msg, "To")
        body_text = features.body_text(msg)
        links = features.extract_links(msg, include_plain=True)
        attachments = features.attachments_summary(msg)
        infra = tone.extract_infra(msg, facts)
        message_id = _normalize_mid(msg.get("Message-ID") or "")
        in_reply_to = _normalize_mid(msg.get("In-Reply-To") or "")
        references: list[str] = []
        for raw_ref in msg.get_all("References") or []:
            for mid in features._MSGID.findall(str(raw_ref)):
                if mid not in references:
                    references.append(mid)
        refs = features.thread_refs(msg)
        subject = str(msg.get("Subject") or "")
        subj_key = features.subject_key(subject)
        msg_dt = _parse_msg_date_utc(msg) or _to_utc_dt(msg_date)
    except Exception as exc:
        log.debug("backfill feature extraction error in %s/%s: %s", mb, folder, exc)
        result["reason"] = "extract_error"
        return result

    outbound = bool(is_sent)
    cutoff_utc = _to_utc_dt(thread_cutoff) or datetime.now(timezone.utc)
    in_thread_window = bool(msg_dt is not None and msg_dt >= cutoff_utc)

    result.update({
        "direction": "outbound" if outbound else "inbound",
        "from_addr": from_addr,
        "display_name": display_name,
        "to_addrs": to_addrs,
        "cc_addrs": cc_addrs,
        "dkim_domain": infra.get("dkim_domain", ""),
        "relay_host": infra.get("relay_domain", ""),
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references": references,
        "subject": subject,
        "msg_dt": msg_dt,
    })

    if not outbound:
        if not from_addr or "@" not in from_addr:
            result["reason"] = "missing_from"
            return result
        skip, reason = should_skip_inbound(msg, authserv_id=authserv_id)
        if skip:
            result["reason"] = reason
            return result

        # Update display name strictly from clean inbound From:.
        if display_name and conversation.normalize_display_name(display_name):
            conversation.record_contact_display_name(
                store, mb, from_addr, display_name, reg_domain,
            )
            result["updated_display"] = True

        # Update sender style & infrastructure baseline.
        style_res = conversation.check_and_update_sender_style(
            store,
            mb,
            from_addr,
            msg,
            body_text,
            facts=facts,
            links=links,
            attachments=attachments,
            established=False,
            dry_run=False,
        )
        result["updated_style"] = True

        # Update non-shared domain_style_profile strictly for clean DMARC-passing inbound mail.
        if reg_domain and _is_dmarc_pass(msg, authserv_id=authserv_id):
            style_feats = (
                style_res.get("features")
                if isinstance(style_res, dict) and isinstance(style_res.get("features"), dict)
                else conversation.extract_style_features(
                    msg, body_text, links, attachments, facts=facts, mailbox=mb
                )
            )
            conversation.check_and_update_domain_style(
                store,
                mb,
                reg_domain,
                style_feats,
                dmarc_pass=True,
                dry_run=False,
            )

        # Update thread state only within the bounded thread window; never overwrites user_sent.
        if in_thread_window:
            conversation.record_thread_turn(
                store,
                mb,
                message_id=message_id,
                refs=refs,
                subject_key_text=subj_key,
                from_addr=from_addr,
                reply_to_domain=reply_domain,
                cc_addrs=cc_addrs,
                asks_for={},
                initiated_by="external",
                has_external_links=_has_external_links(links, reg_domain),
                has_attachments=bool(attachments),
            )
            result["updated_thread"] = True

        result["status"] = "processed"
        return result

    # Outbound path (Sent folder or From == mailbox): keep display_name_norm strictly from inbound.
    outbound_contacts: list[str] = []
    seen_out: set[str] = set()
    for cand in (*to_addrs, *cc_addrs):
        c_norm = str(cand or "").strip().lower()
        if c_norm and "@" in c_norm and c_norm != mb and c_norm not in seen_out:
            seen_out.add(c_norm)
            outbound_contacts.append(c_norm)
    if outbound_contacts and msg_dt is not None:
        n_contacts = conversation.record_outbound_contacts(
            store, mb, outbound_contacts, sent_at=msg_dt,
        )
        if n_contacts > 0:
            result["updated_contacts"] = True

    if not in_thread_window:
        if result.get("updated_contacts"):
            result["status"] = "processed"
            result["reason"] = "outbound_contact_only"
        else:
            result["reason"] = "outside_thread_window"
        return result

    is_root = not in_reply_to and not references
    initiated_by = "user_sent" if is_root else "external"
    # Use recipient + cc_addrs as thread participants without polluting cc_addrs with To:.
    recipients = [a for a in to_addrs if a != mb] or list(to_addrs)
    primary_participant = recipients[0] if recipients else from_addr
    extra_participants = recipients[1:] if len(recipients) > 1 else []
    raw_own_domain = mb.rsplit("@", 1)[-1].strip().lower() if "@" in mb else ""
    own_domain = "" if (not raw_own_domain or baseline.is_shared_mailbox_domain(raw_own_domain)) else raw_own_domain

    conversation.record_thread_turn(
        store,
        mb,
        message_id=message_id,
        refs=refs,
        subject_key_text=subj_key,
        from_addr=primary_participant,
        reply_to_domain=reply_domain,
        cc_addrs=cc_addrs,
        asks_for={},
        initiated_by=initiated_by,
        has_external_links=_has_external_links(links, own_domain),
        has_attachments=bool(attachments),
    )
    root_mid = conversation.thread_root_key(refs, message_id=message_id, subject_key_text=subj_key)
    db = getattr(store, "db", None)
    if db is not None and root_mid and (extra_participants or is_root):
        _finalize_outbound_thread_row(
            db,
            mb,
            root_mid=root_mid,
            extra_participants=extra_participants,
            promote_user_sent=is_root,
        )
    result["updated_thread"] = True
    result["status"] = "processed"
    return result


# --- Checkpoint helpers (`dokimasia.profile_backfill_state`) ----------------

def get_backfill_state(
    db,
    mailbox: str,
    folder: str,
    version: str = BACKFILL_VERSION,
) -> dict[str, Any] | None:
    """Return the stored backfill checkpoint row for `(mailbox, folder, version)` or None."""
    mb = (mailbox or "").strip().lower()
    if db is None or not mb or not folder:
        return None
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.profile_backfill_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return None
            cur.execute(
                """SELECT mailbox, folder, backfill_version, uidvalidity, last_uid,
                          target_days, processed_n, skipped_n, status, last_error, updated_at
                   FROM dokimasia.profile_backfill_state
                   WHERE mailbox = %s AND folder = %s AND backfill_version = %s""",
                (mb, folder, version),
            )
            row = cur.fetchone()
            if not row:
                return None
            (
                r_mb, r_folder, r_ver, r_uv, r_uid,
                r_days, r_proc, r_skip, r_status, r_err, r_upd,
            ) = _row_values(row)
            return {
                "mailbox": str(r_mb),
                "folder": str(r_folder),
                "backfill_version": str(r_ver),
                "uidvalidity": int(r_uv or 0),
                "last_uid": int(r_uid or 0),
                "target_days": int(r_days or 0),
                "processed_n": int(r_proc or 0),
                "skipped_n": int(r_skip or 0),
                "status": str(r_status or "pending"),
                "last_error": r_err,
                "updated_at": r_upd,
            }
    except Exception:
        _safe_rollback(db)
        raise


def upsert_backfill_state(
    db,
    *,
    mailbox: str,
    folder: str,
    uidvalidity: int,
    last_uid: int,
    target_days: int,
    processed_delta: int,
    skipped_delta: int,
    status: str,
    last_error: str | None = None,
    version: str = BACKFILL_VERSION,
    reset_counts: bool = False,
) -> None:
    """Atomically upsert a checkpoint row in `dokimasia.profile_backfill_state`."""
    mb = (mailbox or "").strip().lower()
    if db is None or not mb or not folder:
        return
    proc_d = max(0, int(processed_delta or 0))
    skip_d = max(0, int(skipped_delta or 0))
    uv = int(uidvalidity or 0)
    luid = max(0, int(last_uid or 0))
    tdays = max(1, int(target_days or DEFAULT_DAYS))
    try:
        with db.cursor() as cur:
            if reset_counts:
                cur.execute(
                    """INSERT INTO dokimasia.profile_backfill_state
                           (mailbox, folder, backfill_version, uidvalidity, last_uid,
                            target_days, processed_n, skipped_n, status, last_error, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox, folder, backfill_version) DO UPDATE SET
                           uidvalidity = EXCLUDED.uidvalidity,
                           last_uid = EXCLUDED.last_uid,
                           target_days = EXCLUDED.target_days,
                           processed_n = EXCLUDED.processed_n,
                           skipped_n = EXCLUDED.skipped_n,
                           status = EXCLUDED.status,
                           last_error = EXCLUDED.last_error,
                           updated_at = now()""",
                    (mb, folder, version, uv, luid, tdays, proc_d, skip_d, status, last_error),
                )
            else:
                cur.execute(
                    """INSERT INTO dokimasia.profile_backfill_state
                           (mailbox, folder, backfill_version, uidvalidity, last_uid,
                            target_days, processed_n, skipped_n, status, last_error, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox, folder, backfill_version) DO UPDATE SET
                           uidvalidity = EXCLUDED.uidvalidity,
                           last_uid = EXCLUDED.last_uid,
                           target_days = EXCLUDED.target_days,
                           processed_n = dokimasia.profile_backfill_state.processed_n + EXCLUDED.processed_n,
                           skipped_n = dokimasia.profile_backfill_state.skipped_n + EXCLUDED.skipped_n,
                           status = EXCLUDED.status,
                           last_error = EXCLUDED.last_error,
                           updated_at = now()""",
                    (mb, folder, version, uv, luid, tdays, proc_d, skip_d, status, last_error),
                )
        _safe_commit(db)
    except Exception:
        _safe_rollback(db)
        raise


def all_folders_complete(
    db,
    mailbox: str,
    folders: list[str],
    version: str = BACKFILL_VERSION,
) -> bool:
    """True iff every folder in `folders` has a `'complete'` row for `(mailbox, version)`."""
    mb = (mailbox or "").strip().lower()
    if db is None or not mb or not folders:
        return False
    unique_folders = list(dict.fromkeys(folders))
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.profile_backfill_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return False
            cur.execute(
                """SELECT folder, status
                   FROM dokimasia.profile_backfill_state
                   WHERE mailbox = %s AND backfill_version = %s AND folder = ANY(%s)""",
                (mb, version, unique_folders),
            )
            statuses = {str(_row_values(r)[0]): str(_row_values(r)[1]) for r in cur.fetchall()}
        return all(statuses.get(f) == "complete" for f in unique_folders)
    except Exception:
        _safe_rollback(db)
        return False


def is_mailbox_backfill_complete(
    db,
    mailbox: str,
    version: str = BACKFILL_VERSION,
) -> bool:
    """True iff `(mailbox, version)` has >= 1 checkpoint row and EVERY row is `'complete'`.

    Enables fast 0-IMAP exits in the scheduled CLI once historical backfill finishes.
    """
    mb = (mailbox or "").strip().lower()
    if db is None or not mb:
        return False
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.profile_backfill_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return False
            cur.execute(
                """SELECT count(*),
                          count(*) FILTER (WHERE status <> 'complete')
                   FROM dokimasia.profile_backfill_state
                   WHERE mailbox = %s AND backfill_version = %s""",
                (mb, version),
            )
            row = cur.fetchone()
            if not row:
                return False
            total_n, incomplete_n = _row_values(row)
            return int(total_n or 0) > 0 and int(incomplete_n or 0) == 0
    except Exception:
        _safe_rollback(db)
        return False


# --- Strict read-only IMAP primitives ---------------------------------------

def _discover_folders_with_meta(box) -> list[tuple[str, bool, bool]]:
    list_det = getattr(box, "list_folders_detailed", None)
    listed = list_det() if callable(list_det) else None
    if isinstance(listed, (list, tuple)):
        pass
    elif getattr(box, "conn", None) is not None:
        typ, rows = box.conn.list()
        if typ != "OK":
            raise RuntimeError(f"IMAP LIST failed: {typ}")
        listed = parse_list_entries(rows)
    else:
        return []
    sent_flagged: set[str] = set()
    all_flagged: set[str] = set()
    for raw_flags, raw_name in listed or ():
        flags_low = str(raw_flags or "").lower()
        name = str(raw_name or "").strip().strip('"').strip()
        if not name:
            continue
        if r"\sent" in flags_low:
            sent_flagged.add(name.lower())
        if r"\all" in flags_low or r"\allmail" in flags_low:
            all_flagged.add(name.lower())
    chosen = select_backfill_folders(listed)
    out: list[tuple[str, bool, bool]] = []
    all_fn = getattr(box, "is_all_mail_folder", None)
    for f in chosen:
        f_low = f.lower()
        is_sent = bool(imap_context.is_sent_folder(f, box=box) or f_low in sent_flagged)
        is_all = bool(
            (not is_sent)
            and (
                f_low in all_flagged
                or _is_all_mail_folder(f)
                or (callable(all_fn) and all_fn(f) is True)
            )
        )
        out.append((f, is_sent, is_all))
    return out


def _discover_folders_with_roles(box) -> list[tuple[str, bool]]:
    return [(f, is_sent) for f, is_sent, _is_all in _discover_folders_with_meta(box)]


def _discover_folders(box) -> list[str]:
    return [f for f, _is_sent in _discover_folders_with_roles(box)]


def _select_readonly(box, folder: str) -> int:
    """Select an allowed folder strictly read-only (`EXAMINE`). Hard-refuses Trash/Junk/Spam."""
    if imap_context.is_forbidden_folder(folder, box=box):
        raise ValueError(f"forbidden folder refused for backfill: {folder!r}")
    res = box.select(folder, readonly=True)
    if isinstance(res, tuple):
        return int(res[0])
    return int(res)


def _uid_search_since(box, since_str: str) -> list[int]:
    if getattr(box, "conn", None) is None:
        raise RuntimeError("IMAP connection not available for UID SEARCH")
    typ, data = box.conn.uid("SEARCH", None, "SINCE", since_str)
    if typ != "OK":
        raise RuntimeError(f"UID SEARCH SINCE {since_str} failed: {typ}")
    return imap_context._parse_uid_list(data)


def _uid_search_drafts(box) -> set[int]:
    """Return UIDs carrying ``\\Draft`` in the currently selected folder (fail-open empty set)."""
    conn = getattr(box, "conn", None)
    if conn is None or not callable(getattr(conn, "uid", None)):
        return set()
    try:
        typ, data = conn.uid("SEARCH", None, "DRAFT")
        if typ != "OK":
            return set()
        return set(imap_context._parse_uid_list(data))
    except Exception as exc:
        log.debug("backfill UID SEARCH DRAFT skipped: %s", exc)
        return set()


def _load_flagged_mail_mids(db, mailbox: str) -> set[str]:
    """Return lowercase Message-IDs already judged risky/quarantined in `dokimasia.mail`."""
    if db is None or not hasattr(db, "cursor") or not mailbox:
        return set()
    mids: set[str] = set()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL")
            row = cur.fetchone()
            if not (row and _row_values(row)[0]):
                return set()
            cur.execute(
                """SELECT DISTINCT message_id
                FROM dokimasia.mail
                WHERE lower(mailbox) = lower(%s)
                  AND btrim(COALESCE(message_id, '')) <> ''
                  AND (
                    lower(COALESCE(verdict, '')) IN ('suspicious', 'phishing', 'scam')
                    OR (
                      pg_input_is_valid(decision_evidence, 'jsonb')
                      AND (
                        (decision_evidence::jsonb ->> 'effective_level') IN ('2', '3')
                        OR lower(COALESCE(decision_evidence::jsonb ->> 'floor', '')) IN ('suspicious', 'phishing')
                        OR (decision_evidence::jsonb #> '{result,moved}') = 'true'::jsonb
                        OR lower(COALESCE(decision_evidence::jsonb #>> '{investigator,outcome}', '')) = 'upgrade'
                      )
                    )
                  )""",
                (mailbox,),
            )
            for r in cur.fetchall() or ():
                val = str(_row_values(r)[0] or "").strip()
                if val:
                    norm = _normalize_mid(val).lower()
                    if norm:
                        mids.add(norm)
    except Exception:
        _safe_rollback(db)
    return mids


def _fetch_peek_raw(box, uid: int) -> bytes:
    """Fetch full raw RFC 5322 bytes using `BODY.PEEK[]` only — never sets `\\Seen`."""
    if hasattr(box, "fetch_raw"):
        return box.fetch_raw(uid)
    conn = getattr(box, "conn", None)
    if conn is None:
        raise RuntimeError("IMAP connection not available for PEEK fetch")
    typ, data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
    if typ != "OK" or not data:
        raise RuntimeError(f"UID FETCH {uid} BODY.PEEK[] failed: {typ}")
    for part in data:
        if isinstance(part, tuple) and len(part) > 1:
            raw = part[1]
            return raw.encode("utf-8", "surrogateescape") if isinstance(raw, str) else raw
    raise RuntimeError(f"UID FETCH {uid} returned empty payload")


# --- Main resumable mailbox runner ------------------------------------------

def backfill_mailbox(
    store,
    box,
    *,
    mailbox: str,
    days: int = DEFAULT_DAYS,
    thread_days: int = DEFAULT_THREAD_DAYS,
    max_messages: int = DEFAULT_MAX_MESSAGES,
    max_seconds: float = DEFAULT_MAX_SECONDS,
    rate_limit: float = DEFAULT_RATE_LIMIT,
    authserv_id: str = "",
    force: bool = False,
    folders: list[str] | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Resumable, bounded, strictly read-only IMAP backfill for a single mailbox.

    - Uses `EXAMINE` (`readonly=True`) + `BODY.PEEK[]` exclusively.
    - Hard-refuses any forbidden folder (`Trash`, `Junk`, `Spam`, `Deleted`, `Prullenbak`).
    - Resumes from `dokimasia.profile_backfill_state.last_uid` when `uidvalidity` matches;
      resets `last_uid=0` if `uidvalidity` changed or `force=True`.
    - Commits checkpoints every `BATCH_COMMIT_SIZE` messages and at folder end / budget
      exhaustion, leaving partial folders in `status='running'` for seamless resume.
    """
    mb = (mailbox or "").strip().lower()
    if not mb:
        raise ValueError("mailbox must be non-empty")

    # Hard-refuse forbidden folders before issuing any IMAP command.
    folder_roles: list[tuple[str, bool, bool]] = []
    if folders is not None:
        seen_f: set[str] = set()
        all_fn = getattr(box, "is_all_mail_folder", None)
        for f in folders:
            clean = str(f or "").strip().strip('"').strip()
            if not clean:
                continue
            if imap_context.is_forbidden_folder(clean, box=box):
                raise ValueError(f"forbidden folder refused for backfill: {clean!r}")
            if clean.lower() not in seen_f:
                seen_f.add(clean.lower())
                is_s = imap_context.is_sent_folder(clean, box=box)
                is_a = (not is_s) and (
                    _is_all_mail_folder(clean)
                    or (callable(all_fn) and all_fn(clean) is True)
                )
                folder_roles.append((clean, is_s, is_a))
    else:
        folder_roles = _discover_folders_with_meta(box)
    selected_folders = [f for f, _s, _a in folder_roles]

    now_dt = _to_utc_dt(now) or datetime.now(timezone.utc)
    since_dt = now_dt - timedelta(days=max(1, int(days)))
    since_str = _imap_since_str(since_dt)
    thread_cutoff = now_dt - timedelta(days=max(1, int(thread_days)))

    db = getattr(store, "db", None)
    # Pre-seed all discovered folders as 'pending' so a mid-run crash after the first folder
    # never causes is_mailbox_backfill_complete() to skip unvisited folders permanently.
    if db is not None and selected_folders:
        try:
            with db.cursor() as cur:
                cur.execute("SELECT to_regclass('dokimasia.profile_backfill_state') IS NOT NULL")
                if _row_values(cur.fetchone())[0]:
                    for f in selected_folders:
                        cur.execute(
                            """INSERT INTO dokimasia.profile_backfill_state
                                (mailbox, folder, backfill_version, target_days, status)
                            VALUES (%s, %s, %s, %s, 'pending')
                            ON CONFLICT (mailbox, folder, backfill_version) DO NOTHING""",
                            (mb, f, BACKFILL_VERSION, int(days)),
                        )
            _safe_commit(db)
        except Exception:
            _safe_rollback(db)

    start_mono = time.monotonic()
    min_interval = (1.0 / float(rate_limit)) if (rate_limit and rate_limit > 0) else 0.0
    last_fetch_mono: float | None = None

    prev_selected = getattr(box, "selected", None)
    total_processed = 0
    total_skipped = 0
    total_fetched = 0
    completed_folders: list[str] = []
    partial_folders: list[str] = []
    failed_folders: list[str] = []
    budget_exhausted = False
    seen_mids: set[str] = set()
    blocked_mids: set[str] | None = None

    try:
        for folder, folder_is_sent, folder_is_all in folder_roles:
            if budget_exhausted:
                break

            try:
                uv = _select_readonly(box, folder)
            except ValueError:
                raise
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"[:300]
                log.warning("backfill [%s] folder %r select failed: %s", mb, folder, err_msg)
                failed_folders.append(folder)
                if db is not None:
                    prior = get_backfill_state(db, mb, folder, version=BACKFILL_VERSION)
                    upsert_backfill_state(
                        db,
                        mailbox=mb,
                        folder=folder,
                        uidvalidity=int(prior["uidvalidity"]) if prior else 0,
                        last_uid=int(prior["last_uid"]) if prior else 0,
                        target_days=days,
                        processed_delta=0,
                        skipped_delta=0,
                        status="failed",
                        last_error=err_msg,
                        version=BACKFILL_VERSION,
                    )
                continue

            prior = get_backfill_state(db, mb, folder, version=BACKFILL_VERSION) if db is not None else None
            if (
                not force
                and prior is not None
                and prior["status"] == "complete"
                and prior["uidvalidity"] == uv
            ):
                completed_folders.append(folder)
                continue

            reset_state = bool(force or prior is None or prior["uidvalidity"] != uv)
            last_uid = 0 if reset_state else int(prior["last_uid"] or 0)

            try:
                all_uids = _uid_search_since(box, since_str)
            except Exception as exc:
                err_msg = f"{type(exc).__name__}: {exc}"[:300]
                log.warning("backfill [%s] folder %r search failed: %s", mb, folder, err_msg)
                failed_folders.append(folder)
                if db is not None:
                    upsert_backfill_state(
                        db,
                        mailbox=mb,
                        folder=folder,
                        uidvalidity=uv,
                        last_uid=last_uid,
                        target_days=days,
                        processed_delta=0,
                        skipped_delta=0,
                        status="failed",
                        last_error=err_msg,
                        version=BACKFILL_VERSION,
                        reset_counts=reset_state,
                    )
                continue

            candidates = [u for u in all_uids if u > last_uid]
            draft_skipped = 0
            if folder_is_all and candidates:
                draft_uids = _uid_search_drafts(box)
                if draft_uids:
                    before_n = len(candidates)
                    candidates = [u for u in candidates if u not in draft_uids]
                    draft_skipped = before_n - len(candidates)
                    total_skipped += draft_skipped
                if blocked_mids is None:
                    blocked_mids = _load_flagged_mail_mids(db, mb)

            if not candidates:
                anchor_uid = max(last_uid, max(all_uids, default=0))
                if db is not None:
                    upsert_backfill_state(
                        db,
                        mailbox=mb,
                        folder=folder,
                        uidvalidity=uv,
                        last_uid=anchor_uid,
                        target_days=days,
                        processed_delta=0,
                        skipped_delta=draft_skipped,
                        status="complete",
                        last_error=None,
                        version=BACKFILL_VERSION,
                        reset_counts=reset_state,
                    )
                completed_folders.append(folder)
                continue

            is_sent = bool(folder_is_sent)
            cur_last_uid = last_uid
            batch_proc = 0
            batch_skip = draft_skipped
            batch_since_commit = 0
            first_commit_for_folder = True
            done_in_folder = 0

            for uid in candidates:
                if max_messages > 0 and total_fetched >= max_messages:
                    budget_exhausted = True
                    break
                if max_seconds > 0 and (time.monotonic() - start_mono) >= max_seconds:
                    budget_exhausted = True
                    break

                if min_interval > 0 and last_fetch_mono is not None:
                    wait = min_interval - (time.monotonic() - last_fetch_mono)
                    if wait > 0:
                        if max_seconds > 0 and (time.monotonic() - start_mono + wait) >= max_seconds:
                            budget_exhausted = True
                            break
                        time.sleep(wait)

                last_fetch_mono = time.monotonic()
                try:
                    raw = _fetch_peek_raw(box, uid)
                except Exception as exc:
                    log.debug("backfill [%s] %s uid=%s fetch skipped: %s", mb, folder, uid, exc)
                    batch_skip += 1
                    total_skipped += 1
                    total_fetched += 1
                    cur_last_uid = uid
                    done_in_folder += 1
                    batch_since_commit += 1
                else:
                    skip_all_reason = ""
                    mid_low = ""
                    if folder_is_all and raw:
                        try:
                            hdr_msg = features.parse_message(bytes(raw))
                            mid_low = _normalize_mid(hdr_msg.get("Message-ID") or "").lower()
                            from_addrs = _extract_addrs(hdr_msg, "From")
                            from_low = from_addrs[0].lower() if from_addrs else ""
                            if mid_low and mid_low in seen_mids:
                                skip_all_reason = "all_mail_duplicate"
                            elif mid_low and blocked_mids and mid_low in blocked_mids:
                                skip_all_reason = "all_mail_flagged_risk"
                            elif from_low and from_low == mb:
                                skip_all_reason = "all_mail_self_sent"
                        except Exception:
                            pass

                    if skip_all_reason:
                        batch_skip += 1
                        total_skipped += 1
                        total_fetched += 1
                        cur_last_uid = uid
                        done_in_folder += 1
                        batch_since_commit += 1
                    else:
                        outcome = process_backfill_message(
                            store,
                            raw,
                            mailbox=mb,
                            folder=folder,
                            is_sent=is_sent,
                            msg_date=None,
                            thread_cutoff=thread_cutoff,
                            authserv_id=authserv_id,
                        )
                        omid = _normalize_mid(outcome.get("message_id") or "").lower() or mid_low
                        if omid:
                            seen_mids.add(omid)
                        if outcome.get("status") == "processed":
                            batch_proc += 1
                            total_processed += 1
                        else:
                            batch_skip += 1
                            total_skipped += 1
                        total_fetched += 1
                        cur_last_uid = uid
                        done_in_folder += 1
                        batch_since_commit += 1

                if batch_since_commit >= BATCH_COMMIT_SIZE:
                    if db is not None:
                        upsert_backfill_state(
                            db,
                            mailbox=mb,
                            folder=folder,
                            uidvalidity=uv,
                            last_uid=cur_last_uid,
                            target_days=days,
                            processed_delta=batch_proc,
                            skipped_delta=batch_skip,
                            status="running",
                            last_error=None,
                            version=BACKFILL_VERSION,
                            reset_counts=(reset_state and first_commit_for_folder),
                        )
                    first_commit_for_folder = False
                    batch_proc = 0
                    batch_skip = 0
                    batch_since_commit = 0

            folder_complete = done_in_folder == len(candidates)
            final_status = "complete" if folder_complete else "running"
            if db is not None:
                upsert_backfill_state(
                    db,
                    mailbox=mb,
                    folder=folder,
                    uidvalidity=uv,
                    last_uid=max(cur_last_uid, max(all_uids, default=0)) if folder_complete else cur_last_uid,
                    target_days=days,
                    processed_delta=batch_proc,
                    skipped_delta=batch_skip,
                    status=final_status,
                    last_error=None,
                    version=BACKFILL_VERSION,
                    reset_counts=(reset_state and first_commit_for_folder),
                )
            if folder_complete:
                completed_folders.append(folder)
            else:
                partial_folders.append(folder)
    finally:
        if prev_selected and not imap_context.is_forbidden_folder(prev_selected, box=box):
            try:
                _select_readonly(box, prev_selected)
            except Exception as exc:
                log.debug("backfill [%s] readonly restore of %r failed: %s", mb, prev_selected, exc)

    all_done = (
        not budget_exhausted
        and not partial_folders
        and not failed_folders
        and len(completed_folders) == len(selected_folders)
    )
    return {
        "mailbox": mb,
        "folders": selected_folders,
        "processed": total_processed,
        "skipped": total_skipped,
        "fetched": total_fetched,
        "completed_folders": completed_folders,
        "partial_folders": partial_folders,
        "failed_folders": failed_folders,
        "budget_exhausted": budget_exhausted,
        "all_complete": all_done,
        "elapsed_seconds": round(time.monotonic() - start_mono, 3),
    }
