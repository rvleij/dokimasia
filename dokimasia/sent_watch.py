"""Phase 4 (WS4B): Read-only Sent Watch — Post-Reply Phishing & Outbound ATO Burst Detection.

Monitors the user's Sent folder on a bounded schedule using strictly read-only IMAP
operations to detect two high-value post-compromise / post-delivery failure modes:

1. Post-Reply Phishing Alert (`replied_to_phishing`):
   - Forward path: user replies (observed in Sent) to an inbound message that Dokimasia
     already flagged as suspicious/phishing/scam (or upgraded via Investigator / Clawback).
   - Retroactive path (`check_post_reply_on_upgrade`): Investigator or Tier-3 Clawback
     upgrades an inbound email to suspicious/phishing/scam after the user already replied.

2. Outbound Account Takeover (ATO) Burst Watch (`outbound_ato_burst`):
   - Detects sudden outbound volume or mass-recipient sprays targeting novel domains
     against the mailbox's 7-day rolling hourly baseline and known contact graph, with
     a 6-hour alert cooldown.

Safety & privacy invariants:
- Strictly read-only IMAP: `box.select(sent_folder, readonly=True)` (`EXAMINE`) and
  header-only `BODY.PEEK[HEADER.FIELDS (MESSAGE-ID IN-REPLY-TO REFERENCES FROM TO CC DATE)]`.
  NEVER fetches bodies, NEVER sets `\\Seen`, NEVER mutates flags, NEVER selects Trash/Junk/Spam.
- Always restores the caller's previous folder (defaulting to writable `INBOX`) in `finally:`.
- Zero raw email bodies and zero raw IBANs are ever stored in PostgreSQL or alert text.
- Strictly per-mailbox isolated; every query and alert scopes to one normalized `mailbox`.
- Urgent alerts enqueue into `dokimasia.alerts` with `kind='high'` (`decision_candidate=false`)
  so `decision_notices.py` delivers immediately via `lane_source.ROUTES` / `instance.toml`
  while preserving recipient isolation.
- Fail-open on missing schema, missing Sent folder, or transient IMAP/DB errors.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import getaddresses, parsedate_to_datetime
import json
import logging
import re
import time
from typing import Any

from . import conversation, features, i18n, imap_context, review_feedback

log = logging.getLogger(__name__)

# --- Constants ---------------------------------------------------------------

DEFAULT_POLL_INTERVAL_S = 300.0
MAX_SENT_PER_TICK = 50
RETENTION_DAYS = 30

BURST_MIN_MSGS_1H = 15
BURST_MSG_MULTIPLIER = 5.0
BURST_MIN_NOVEL_DOMAINS_MSG = 8

BURST_MIN_RECIPS_1H = 40
BURST_RECIP_MULTIPLIER = 6.0
BURST_MIN_NOVEL_DOMAINS_RECIP = 10

BURST_COOLDOWN_HOURS = 6
PHISHING_LOOKBACK_DAYS = 30
INITIAL_SEED_LOOKBACK_HOURS = 168
MAX_INITIAL_SEED = 200
BASELINE_WINDOW_HOURS = 7 * 24 - 1  # 167h between (now - 7d) and (now - 1h)

SENT_HEADER_FETCH_SPEC = (
    "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID IN-REPLY-TO REFERENCES FROM TO CC DATE)])"
)
_FALLBACK_SENT_FOLDERS = (
    "Sent",
    "Sent Items",
    "Sent Messages",
    "Sent Mail",
    "Verzonden",
    "Verzonden items",
    "Gesendet",
    "Envoyés",
    "Messages envoyés",
    "Éléments envoyés",
    "[Gmail]/Sent Mail",
    "[Gmail]/Messages envoyés",
)
_FLAGGED_VERDICTS = frozenset({"suspicious", "phishing", "scam"})
_LIST_MAILBOX_RE = re.compile(r'\((?P<flags>[^)]*)\)\s+(?:"[^"]*"|NIL)\s+(?P<name>.+)$')
_IBAN_SCRUB_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b")
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


# --- Low-level DB & value helpers --------------------------------------------

def _first_col(row: Any) -> Any:
    """Return the first column from a tuple/list or RealDictRow/dict, or None."""
    if row is None:
        return None
    if isinstance(row, dict):
        return next(iter(row.values()), None)
    return row[0] if len(row) > 0 else None


def _row_values(row: Any) -> tuple[Any, ...]:
    if isinstance(row, dict):
        return tuple(row.values())
    return tuple(row)


def _table_exists(cur, qualified_name: str) -> bool:
    cur.execute("SELECT to_regclass(%s) IS NOT NULL", (qualified_name,))
    return bool(_first_col(cur.fetchone()))


def _resolve_table(cur, qualified_name: str, unqualified_name: str) -> str | None:
    if _table_exists(cur, qualified_name):
        return qualified_name
    if _table_exists(cur, unqualified_name):
        return unqualified_name
    return None


def _safe_commit(conn) -> None:
    if conn is not None and not getattr(conn, "autocommit", False):
        conn.commit()


def _safe_rollback(conn) -> None:
    try:
        if conn is not None and not getattr(conn, "autocommit", False):
            conn.rollback()
    except Exception:
        pass


def _now_utc(now: datetime | float | int | None = None) -> datetime:
    if now is None:
        return datetime.now(timezone.utc)
    if isinstance(now, datetime):
        if now.tzinfo is None:
            return now.replace(tzinfo=timezone.utc)
        return now.astimezone(timezone.utc)
    return datetime.fromtimestamp(float(now), tz=timezone.utc)


def _to_utc_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    return None


def _normalize_mid(value: Any) -> str:
    raw = str(value or "").strip()
    if not raw:
        return ""
    match = features._MSGID.search(raw)
    return match.group(0) if match else raw


def _sanitize_alert_field(value: Any, *, max_len: int = 160) -> str:
    text = str(value or "")
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = _IBAN_SCRUB_RE.sub("[REDACTED]", text)
    text = " ".join(text.split())
    return text[:max_len]


def _sanitize_alert_text(value: Any, *, max_len: int = 1000) -> str:
    text = str(value or "")
    text = _CTRL_CHARS_RE.sub(" ", text)
    text = _IBAN_SCRUB_RE.sub("[REDACTED]", text)
    lines = [" ".join(line.split()) for line in text.splitlines()]
    cleaned = "\n".join(line for line in lines if line)
    return cleaned[:max_len]


def _parse_json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return raw
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            pass
    return {}


def _tr(
    key: str,
    *,
    en_default: str,
    nl_default: str,
    lang: str | None = None,
    **kwargs: Any,
) -> str:
    """Resolve an i18n key when registered, with safe bilingual EN/NL fallbacks."""
    active = i18n.active_language(lang)
    cat = i18n.catalog(active)
    tpl = cat.get(key)
    if tpl is None:
        tpl = nl_default if active == "nl" else en_default
    return str(tpl).format(**kwargs) if kwargs else str(tpl)


# --- Header parsing & IMAP read-only helpers ---------------------------------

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


def _parse_msg_date_utc(msg) -> datetime | None:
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


def _domain_of(addr: str) -> str:
    dom = conversation._reg_domain(addr)
    if dom:
        return dom
    low = (addr or "").strip().lower()
    if "@" in low:
        return low.rsplit("@", 1)[-1].strip().rstrip(".")
    return ""


def parse_sent_headers(
    raw_headers: bytes,
    *,
    mailbox: str,
    now_utc: datetime,
) -> dict[str, Any]:
    """Parse header-only bytes from Sent into privacy-preserving metadata."""
    mb = (mailbox or "").strip().lower()
    msg = features.parse_message(bytes(raw_headers))
    message_id = _normalize_mid(msg.get("Message-ID") or "")
    in_reply_to = _normalize_mid(msg.get("In-Reply-To") or "")

    references_mids: list[str] = []
    for raw_ref in msg.get_all("References") or []:
        for mid in features._MSGID.findall(str(raw_ref)):
            if mid not in references_mids:
                references_mids.append(mid)

    refs = list(references_mids)
    if in_reply_to and in_reply_to not in refs:
        refs.append(in_reply_to)

    thread_root_mid = conversation.thread_root_key(refs, message_id=message_id)

    to_addrs = _extract_addrs(msg, "To")
    cc_addrs = _extract_addrs(msg, "Cc")
    recipients = [a for a in dict.fromkeys((*to_addrs, *cc_addrs)) if a != mb]
    recipient_domains = sorted({d for a in recipients if (d := _domain_of(a))})

    parsed_dt = _parse_msg_date_utc(msg)
    has_date = parsed_dt is not None
    if parsed_dt is None:
        sent_at = now_utc
    elif parsed_dt > now_utc + timedelta(minutes=10):
        # Clamp skewed future client clocks so the 1h ATO window remains accurate.
        sent_at = now_utc
    else:
        sent_at = parsed_dt

    return {
        "message_id": message_id,
        "in_reply_to": in_reply_to,
        "references_mids": references_mids,
        "refs": refs,
        "thread_root_mid": thread_root_mid,
        "to_addrs": to_addrs,
        "cc_addrs": cc_addrs,
        "recipients": recipients,
        "recipient_count": len(recipients),
        "recipient_domains": recipient_domains,
        "sent_at": sent_at,
        "has_date": has_date,
    }


def _parse_list_entries(rows: list[Any] | None) -> list[tuple[str, str]]:
    entries: list[tuple[str, str]] = []
    for row in rows or ():
        if isinstance(row, tuple) and len(row) >= 2:
            head = row[0].decode("utf-8", "replace") if isinstance(row[0], bytes) else str(row[0])
            tail = row[1].decode("utf-8", "replace") if isinstance(row[1], bytes) else str(row[1])
            m = re.search(r"\((?P<flags>[^)]*)\)", head)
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


def discover_sent_folder(box, cfg=None, *, cached_folder: str = "") -> str:
    """Discover the mailbox's Sent folder safely, strictly refusing Trash/Junk/Spam."""
    explicit = ""
    if cfg is not None:
        sw_cfg = getattr(cfg, "sent_watch", None)
        explicit = str(getattr(sw_cfg, "sent_folder", "") or "").strip()
        if not explicit:
            folders_cfg = getattr(cfg, "folders", None)
            explicit = str(getattr(folders_cfg, "sent", "") or "").strip()
    if explicit and explicit.lower() != "auto":
        if imap_context.is_forbidden_folder(explicit, box=box):
            log.warning("sent_watch refused forbidden configured folder %r", explicit)
            return ""
        return explicit

    if cached_folder and not imap_context.is_forbidden_folder(cached_folder, box=box):
        return cached_folder

    discover_fn = getattr(box, "discover_special_use", None)
    if callable(discover_fn):
        try:
            special = discover_fn()
            if isinstance(special, dict):
                sent_cand = special.get(r"\sent")
                if (
                    isinstance(sent_cand, str)
                    and sent_cand.strip()
                    and not imap_context.is_forbidden_folder(sent_cand, box=box)
                ):
                    return sent_cand.strip()
        except Exception as exc:
            log.debug("sent_watch discover_special_use failed: %s", exc)

    conn = getattr(box, "conn", None)
    if conn is not None and hasattr(conn, "list"):
        try:
            typ, rows = conn.list()
            if typ == "OK" and rows:
                flag_matches: list[str] = []
                name_matches: list[str] = []
                for raw_flags, raw_name in _parse_list_entries(rows):
                    flags_low = raw_flags.lower()
                    name = raw_name.strip().strip('"').strip()
                    if not name:
                        continue
                    if (
                        r"\noselect" in flags_low
                        or r"\trash" in flags_low
                        or r"\junk" in flags_low
                        or imap_context.is_forbidden_folder(name, box=box)
                    ):
                        continue
                    if r"\sent" in flags_low:
                        flag_matches.append(name)
                    elif imap_context.is_sent_folder(name, box=box):
                        name_matches.append(name)
                if flag_matches:
                    return sorted(flag_matches, key=str.lower)[0]
                if name_matches:
                    return sorted(name_matches, key=str.lower)[0]
        except Exception as exc:
            log.debug("sent_watch IMAP LIST failed: %s", exc)

    # Probe standard Sent folder names read-only if LIST was empty or unsupported.
    for candidate in _FALLBACK_SENT_FOLDERS:
        if imap_context.is_forbidden_folder(candidate, box=box):
            continue
        try:
            box.select(candidate, readonly=True)
            return candidate
        except Exception:
            continue
    return ""


def _parse_uid_list(data: Any) -> list[int]:
    if not data or not data[0]:
        return []
    raw = data[0]
    tokens = raw.decode("ascii", "ignore").split() if isinstance(raw, bytes) else str(raw).split()
    uids: list[int] = []
    for tok in tokens:
        if tok.isdigit():
            val = int(tok)
            if val > 0:
                uids.append(val)
    return sorted(set(uids))


def _search_uids_since(box, last_uid: int) -> list[int]:
    conn = getattr(box, "conn", None)
    if conn is None:
        return []
    if last_uid > 0:
        typ, data = conn.uid("SEARCH", None, "UID", f"{last_uid + 1}:*")
    else:
        typ, data = conn.uid("SEARCH", None, "ALL")
    if typ != "OK":
        return []
    return [u for u in _parse_uid_list(data) if u > last_uid]


_IMAP_MONTHS = (
    "", "Jan", "Feb", "Mar", "Apr", "May", "Jun",
    "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
)


def _search_uids_since_date(box, since_dt: datetime) -> list[int] | None:
    """Return sorted UIDs on or after `since_dt`, or None if IMAP SEARCH SINCE fails."""
    dt_utc = (
        since_dt.astimezone(timezone.utc)
        if since_dt.tzinfo is not None
        else since_dt.replace(tzinfo=timezone.utc)
    )
    fn = getattr(box, "uids_since_date", None)
    if callable(fn):
        try:
            return sorted(int(u) for u in fn(dt_utc) if int(u) > 0)
        except Exception:
            return None
    conn = getattr(box, "conn", None)
    if conn is None:
        return None
    since_str = f"{dt_utc.day:02d}-{_IMAP_MONTHS[dt_utc.month]}-{dt_utc.year:04d}"
    try:
        typ, data = conn.uid("SEARCH", None, "SINCE", since_str)
    except Exception:
        return None
    if typ != "OK":
        return None
    return _parse_uid_list(data)


def _fetch_sent_headers(box, uid: int) -> bytes | None:
    """Fetch ONLY Sent headers via BODY.PEEK[HEADER.FIELDS (...)]. Never sets \\Seen."""
    conn = getattr(box, "conn", None)
    if conn is None:
        return None
    typ, data = conn.uid("FETCH", str(uid), SENT_HEADER_FETCH_SPEC)
    if typ != "OK" or not data:
        return None
    for part in data:
        if isinstance(part, tuple) and len(part) >= 2 and part[1] is not None:
            raw = part[1]
            if isinstance(raw, str):
                return raw.encode("utf-8", "surrogateescape")
            if isinstance(raw, (bytes, bytearray)):
                return bytes(raw)
    return None


# --- Urgent alert enqueueing -------------------------------------------------

def _enqueue_urgent_alert(
    db,
    mailbox: str,
    *,
    alert_kind: str,
    dedupe_key: str,
    summary: str,
    text: str,
    thread_root_mid: str = "",
    mail_uidvalidity: int = 0,
    mail_uid: int = 0,
    now: datetime | float | int | None = None,
) -> bool:
    """Idempotently record a Sent Watch alert and enqueue an urgent delivery notice.

    Inserts into `dokimasia.sent_watch_alerts` with `ON CONFLICT DO NOTHING RETURNING alert_id`.
    ONLY when a new row is inserted does it enqueue a `kind='high'` row into `dokimasia.alerts`
    (`decision_candidate=false`) so `decision_notices.py` delivers immediately along the
    mailbox's configured privacy-isolated route.
    """
    mb = (mailbox or "").strip().lower()
    dk = (dedupe_key or "").strip()
    if db is None or not mb or not dk:
        return False
    if alert_kind not in ("replied_to_phishing", "outbound_ato_burst"):
        raise ValueError(f"invalid sent_watch alert_kind: {alert_kind!r}")

    now_utc = _now_utc(now)
    clean_summary = _sanitize_alert_field(summary, max_len=300)
    clean_text = _sanitize_alert_text(text, max_len=1000)

    try:
        with db.cursor() as cur:
            if not _table_exists(cur, "dokimasia.sent_watch_alerts"):
                return False
            cur.execute(
                """INSERT INTO dokimasia.sent_watch_alerts (
                       mailbox, alert_kind, dedupe_key, thread_root_mid,
                       mail_uidvalidity, mail_uid, summary, created_at
                   ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                   ON CONFLICT (mailbox, alert_kind, dedupe_key) DO NOTHING
                   RETURNING alert_id""",
                (
                    mb,
                    alert_kind,
                    dk,
                    (thread_root_mid or "").strip(),
                    int(mail_uidvalidity or 0),
                    int(mail_uid or 0),
                    clean_summary,
                    now_utc,
                ),
            )
            inserted = cur.fetchone()
            if not inserted:
                _safe_commit(db)
                return False

            alerts_tbl = _resolve_table(cur, "dokimasia.alerts", "alerts")
            if alerts_tbl is not None:
                cur.execute(
                    f"""INSERT INTO {alerts_tbl} (
                            created_at, kind, text, mailbox, decision_candidate
                        ) VALUES (%s, %s, %s, %s, %s)""",
                    (float(now_utc.timestamp()), "high", clean_text, mb, False),
                )
        _safe_commit(db)
        return True
    except Exception as exc:
        _safe_rollback(db)
        log.warning("sent_watch alert enqueue failed (%s)", type(exc).__name__)
        return False


def _format_phishing_reply_alert(
    *,
    from_addr: str = "",
    verdict: str = "phishing",
    lang: str | None = None,
) -> tuple[str, str]:
    safe_sender = _sanitize_alert_field(from_addr, max_len=120) or _tr(
        "sent_watch.unknown_sender",
        en_default="unknown sender",
        nl_default="onbekende afzender",
        lang=lang,
    )
    safe_verdict = _sanitize_alert_field(verdict or "phishing", max_len=32).lower()
    if i18n.active_language(lang) == "fr":
        safe_verdict = i18n.lookup("VERDICT_META", safe_verdict, (safe_verdict, "info"), lang="fr")[0]
    summary = _tr(
        "sent_watch.replied_to_phishing.summary",
        en_default="Reply detected to flagged {verdict} email from {sender}.",
        nl_default="Antwoord gedetecteerd op gemarkeerde {verdict} e-mail van {sender}.",
        lang=lang,
        verdict=safe_verdict,
        sender=safe_sender,
    )
    text = _tr(
        "sent_watch.replied_to_phishing.alert",
        en_default=(
            "URGENT — Reply detected to a flagged {verdict} email ({sender}). "
            "Do not send money, credentials, or sensitive data; verify via an independent channel."
        ),
        nl_default=(
            "URGENT — Antwoord gedetecteerd op een als {verdict} gemarkeerde e-mail ({sender}). "
            "Maak geen geld, inloggegevens of gevoelige informatie over; verifieer via een ander kanaal."
        ),
        lang=lang,
        verdict=safe_verdict,
        sender=safe_sender,
    )
    return summary, text


def _format_ato_burst_alert(
    *,
    msg_count_1h: int,
    total_recipients_1h: int,
    novel_domains_1h: int,
    lang: str | None = None,
) -> tuple[str, str]:
    summary = _tr(
        "sent_watch.outbound_ato_burst.summary",
        en_default=(
            "Unusual outbound burst: {msgs} messages to {recips} recipients "
            "across {domains} new domains in the last hour."
        ),
        nl_default=(
            "Ongebruikelijke uitgaande mailpiek: {msgs} berichten naar {recips} ontvangers "
            "over {domains} nieuwe domeinen in het afgelopen uur."
        ),
        lang=lang,
        msgs=int(msg_count_1h),
        recips=int(total_recipients_1h),
        domains=int(novel_domains_1h),
    )
    text = _tr(
        "sent_watch.outbound_ato_burst.alert",
        en_default=(
            "URGENT — Possible account compromise: {msgs} outbound emails ({recips} recipients, "
            "{domains} new domains) sent in the last hour. Check Sent items and rotate your mail password."
        ),
        nl_default=(
            "URGENT — Mogelijke accountovername: {msgs} uitgaande e-mails ({recips} ontvangers, "
            "{domains} nieuwe domeinen) verzonden in het afgelopen uur. Controleer Verzonden items "
            "en wijzig je wachtwoord."
        ),
        lang=lang,
        msgs=int(msg_count_1h),
        recips=int(total_recipients_1h),
        domains=int(novel_domains_1h),
    )
    return summary, text


# --- Detector 1: Post-Reply Phishing Alert -----------------------------------

def _is_flagged_mail_row(verdict: Any, decision_evidence: Any) -> bool:
    v = str(verdict or "").strip().lower()
    if v in _FLAGGED_VERDICTS:
        return True
    ev = _parse_json_dict(decision_evidence)
    if not ev:
        return False
    floor = str(ev.get("floor") or "").strip().lower()
    if floor in _FLAGGED_VERDICTS:
        return True
    eff_lvl = 0
    if ev.get("effective_level") is not None:
        try:
            eff_lvl = int(ev.get("effective_level"))
        except (TypeError, ValueError):
            eff_lvl = 0
    if eff_lvl >= 2:
        return True
    action = str(ev.get("action") or "").strip().lower()
    if action in ("flag", "flag_and_move") and v != "review" and eff_lvl != 0:
        return True
    return False


def _mail_review_filter(cur, mailbox: str) -> tuple[str, tuple]:
    """SQL for an exact mail source. Only interpolate trusted column expressions into {source}."""
    if not (_table_exists(cur, "dokimasia.decision") and _table_exists(cur, "dokimasia.decision_review_result")):
        return "TRUE", ()

    # Select the latest receipt before checking its choice. A later non-approval
    # must supersede an earlier approval, even when both refer to the same UID.
    valid = ["review_valid", "review_valid_learn", "review_valid_no_learn",
             *review_feedback.CONTEXTUAL_VALID_CHOICES]
    return ("""COALESCE((
                   SELECT r.choice
                   FROM dokimasia.decision d
                   JOIN dokimasia.decision_review_result r ON r.decision_id = d.id AND r.mailbox = d.mailbox
                   WHERE d.source_id = ({source}) AND d.mailbox = %s AND d.kind = 'mail'
                   ORDER BY r.decided_at DESC, r.decision_id DESC
                   LIMIT 1
               ), '') <> ALL(%s)""", (mailbox, valid))


def _find_flagged_inbound_match(
    cur,
    mailbox: str,
    *,
    candidate_mids: list[str],
    thread_root_mid: str,
    now_utc: datetime,
) -> dict[str, Any] | None:
    """Find a flagged/upgraded inbound email in `mailbox` matching a Sent reply."""
    mb = mailbox.strip().lower()
    mids_lower = [m.strip().lower() for m in candidate_mids if m and m.strip()]
    if not mids_lower:
        return None

    lookback_dt = now_utc - timedelta(days=PHISHING_LOOKBACK_DAYS)
    lookback_epoch = float(lookback_dt.timestamp())

    # Filter each source before LIMIT so an approved reference cannot hide another flag.
    predicate, review_args = _mail_review_filter(cur, mb)
    mail_filter = predicate.format(source="m.uidvalidity || ':' || m.uid")
    clawback_filter = predicate.format(source="m.mail_uidvalidity || ':' || m.mail_uid")
    job_filter = predicate.format(source="j.uidvalidity || ':' || j.uid")

    # 1. Check dokimasia.mail (In-Reply-To or References).
    mail_tbl = _resolve_table(cur, "dokimasia.mail", "mail")
    if mail_tbl is not None:
        cur.execute(
            f"""SELECT uidvalidity, uid, message_id, from_addr, verdict, decision_evidence
                FROM {mail_tbl} AS m
                WHERE lower(btrim(mailbox)) = %s
                  AND first_seen >= %s
                  AND lower(btrim(COALESCE(message_id, ''))) = ANY(%s)
                  AND {mail_filter}
                ORDER BY first_seen DESC
                LIMIT 10""",
            (mb, lookback_epoch, mids_lower, *review_args),
        )
        for row in cur.fetchall():
            uv, uid, mid, f_addr, verd, ev = _row_values(row)
            if _is_flagged_mail_row(verd, ev):
                eff_verdict = str(verd or "").strip().lower()
                if eff_verdict not in _FLAGGED_VERDICTS:
                    ev_dict = _parse_json_dict(ev)
                    eff_verdict = str(ev_dict.get("floor") or "suspicious").strip().lower()
                return {
                    "uidvalidity": int(uv or 0),
                    "uid": int(uid or 0),
                    "message_id": _normalize_mid(mid),
                    "from_addr": str(f_addr or "").strip().lower(),
                    "verdict": eff_verdict or "suspicious",
                    "source": "mail",
                }

    # 2. Check dokimasia.tier3_clawback_outbox (queued / applying / applied).
    if _table_exists(cur, "dokimasia.tier3_clawback_outbox"):
        cur.execute(
            f"""SELECT mail_uidvalidity, mail_uid, message_id, verdict
               FROM dokimasia.tier3_clawback_outbox AS m
               WHERE lower(btrim(mailbox)) = %s
                 AND status IN ('queued', 'applying', 'applied')
                 AND created_at >= %s
                 AND lower(btrim(COALESCE(message_id, ''))) = ANY(%s)
                 AND {clawback_filter}
               ORDER BY created_at DESC
               LIMIT 1""",
            (mb, lookback_dt, mids_lower, *review_args),
        )
        row = cur.fetchone()
        if row:
            uv, uid, mid, verd = _row_values(row)
            return {
                "uidvalidity": int(uv or 0),
                "uid": int(uid or 0),
                "message_id": _normalize_mid(mid),
                "from_addr": "",
                "verdict": str(verd or "phishing").strip().lower(),
                "source": "clawback",
            }

    # 3. Check dokimasia.investigator_outbox (outcome='upgrade', target_level >= 2).
    if _table_exists(cur, "dokimasia.investigator_outbox"):
        cur.execute(
            f"""SELECT uidvalidity, uid, message_id, target_level
               FROM dokimasia.investigator_outbox AS m
               WHERE lower(btrim(mailbox)) = %s
                 AND outcome = 'upgrade'
                 AND target_level >= 2
                 AND created_at >= %s
                 AND lower(btrim(COALESCE(message_id, ''))) = ANY(%s)
                 AND {mail_filter}
               ORDER BY created_at DESC
               LIMIT 1""",
            (mb, lookback_dt, mids_lower, *review_args),
        )
        row = cur.fetchone()
        if row:
            uv, uid, mid, lvl = _row_values(row)
            return {
                "uidvalidity": int(uv or 0),
                "uid": int(uid or 0),
                "message_id": _normalize_mid(mid),
                "from_addr": "",
                "verdict": "phishing" if int(lvl or 2) >= 3 else "suspicious",
                "source": "investigator_outbox",
            }

    # 4. Check dokimasia.investigator_job + investigator_trace (upgrade to suspicious/phishing).
    if (
        _table_exists(cur, "dokimasia.investigator_job")
        and _table_exists(cur, "dokimasia.investigator_trace")
    ):
        cur.execute(
            f"""SELECT j.uidvalidity, j.uid, j.message_id, t.verdict
               FROM dokimasia.investigator_job AS j
               JOIN dokimasia.investigator_trace AS t ON t.job_id = j.job_id
               WHERE lower(btrim(j.mailbox)) = %s
                 AND t.contract_outcome = 'upgrade'
                 AND lower(COALESCE(t.verdict, '')) IN ('suspicious', 'phishing')
                 AND j.created_at >= %s
                 AND lower(btrim(COALESCE(j.message_id, ''))) = ANY(%s)
                 AND {job_filter}
               ORDER BY t.trace_id DESC
               LIMIT 1""",
            (mb, lookback_dt, mids_lower, *review_args),
        )
        row = cur.fetchone()
        if row:
            uv, uid, mid, verd = _row_values(row)
            return {
                "uidvalidity": int(uv or 0),
                "uid": int(uid or 0),
                "message_id": _normalize_mid(mid),
                "from_addr": "",
                "verdict": str(verd or "phishing").strip().lower(),
                "source": "investigator_trace",
            }

    return None


def check_post_reply_on_upgrade(
    store,
    mailbox: str,
    *,
    message_id: str = "",
    thread_root_mid: str = "",
    from_addr: str = "",
    verdict: str = "phishing",
    uidvalidity: int = 0,
    uid: int = 0,
    now: datetime | float | int | None = None,
) -> bool:
    """Retroactive detector: alert if the user previously replied to a newly upgraded phishing mail.

    Checks `dokimasia.sent_watch_events` strictly within the same `mailbox` over the last
    `PHISHING_LOOKBACK_DAYS` days. Matching by `thread_root_mid` requires the Sent event to be
    an actual reply (`in_reply_to <> '' OR cardinality(references_mids) > 0`), preventing false
    positives when the user merely initiated the thread before an external attack arrived.
    """
    db = getattr(store, "db", None)
    mb = (mailbox or "").strip().lower()
    if db is None or not mb:
        return False

    norm_mid = _normalize_mid(message_id)
    mid_low = norm_mid.lower()
    norm_tr = (thread_root_mid or "").strip()
    derived_tr = conversation.thread_root_key([], message_id=norm_mid) if (not norm_tr and norm_mid) else ""
    tr_candidates = [t for t in dict.fromkeys((norm_tr, derived_tr)) if t]

    if not mid_low and not tr_candidates:
        return False

    now_utc = _now_utc(now)
    lookback_dt = now_utc - timedelta(days=PHISHING_LOOKBACK_DAYS)

    try:
        with db.cursor() as cur:
            if not (
                _table_exists(cur, "dokimasia.sent_watch_events")
                and _table_exists(cur, "dokimasia.sent_watch_alerts")
            ):
                return False

            cur.execute(
                """SELECT event_id, thread_root_mid
                   FROM dokimasia.sent_watch_events
                   WHERE mailbox = %s
                     AND sent_at >= %s
                     AND (
                         (%s <> '' AND (
                             lower(in_reply_to) = %s
                             OR EXISTS (
                                 SELECT 1 FROM unnest(references_mids) AS r
                                 WHERE lower(r) = %s
                             )
                         ))
                         OR (
                             cardinality(%s::text[]) > 0
                             AND thread_root_mid = ANY(%s::text[])
                             AND (in_reply_to <> '' OR cardinality(references_mids) > 0)
                         )
                     )
                   ORDER BY sent_at DESC
                   LIMIT 1""",
                (mb, lookback_dt, mid_low, mid_low, mid_low, tr_candidates, tr_candidates),
            )
            match = cur.fetchone()
            if not match:
                return False
            if uidvalidity and uid:
                predicate, review_args = _mail_review_filter(cur, mb)
                if review_args:
                    cur.execute(
                        "SELECT " + predicate.format(source="%s"),
                        (f"{uidvalidity}:{uid}", *review_args),
                    )
                    if not _first_col(cur.fetchone()):
                        return False
            _ev_id, matched_tr = _row_values(match)
            resolved_from = (from_addr or "").strip()
            if not resolved_from and int(uidvalidity or 0) > 0 and int(uid or 0) > 0 and _table_exists(cur, "dokimasia.mail"):
                cur.execute(
                    """SELECT from_addr FROM dokimasia.mail
                       WHERE lower(mailbox) = %s AND uidvalidity = %s AND uid = %s
                       LIMIT 1""",
                    (mb, int(uidvalidity), int(uid)),
                )
                frow = cur.fetchone()
                if frow is not None:
                    resolved_from = str(_first_col(frow) or "").strip()

        final_tr = str(matched_tr or norm_tr or derived_tr or "").strip()
        dedupe_seed = mid_low or final_tr.lower()
        if not dedupe_seed:
            return False
        dedupe_key = f"reply:{dedupe_seed}"
        summary, text = _format_phishing_reply_alert(
            from_addr=resolved_from,
            verdict=verdict or "phishing",
        )
        return _enqueue_urgent_alert(
            db,
            mb,
            alert_kind="replied_to_phishing",
            dedupe_key=dedupe_key,
            summary=summary,
            text=text,
            thread_root_mid=final_tr,
            mail_uidvalidity=int(uidvalidity or 0),
            mail_uid=int(uid or 0),
            now=now_utc,
        )
    except Exception as exc:
        _safe_rollback(db)
        log.warning("sent_watch retroactive upgrade check failed (%s)", type(exc).__name__)
        return False


# --- Detector 2: Outbound ATO Burst Watch ------------------------------------

def evaluate_ato_burst(
    store,
    mailbox: str,
    *,
    now: datetime | float | int | None = None,
) -> dict[str, Any]:
    """Evaluate 1h outbound volume/recipient burst against 7d baseline and novel domains."""
    result: dict[str, Any] = {
        "triggered": False,
        "alerted": False,
        "reason": "",
        "msg_count_1h": 0,
        "total_recipients_1h": 0,
        "novel_domains_1h": 0,
        "baseline_msg_hr": 0.0,
        "baseline_recip_hr": 0.0,
        "dedupe_key": "",
    }
    db = getattr(store, "db", None)
    mb = (mailbox or "").strip().lower()
    if db is None or not mb:
        return result

    now_utc = _now_utc(now)
    window_1h_start = now_utc - timedelta(hours=1)
    window_1h_end = now_utc + timedelta(minutes=10)
    baseline_start = now_utc - timedelta(days=7)
    history_start = now_utc - timedelta(days=RETENTION_DAYS)

    try:
        with db.cursor() as cur:
            if not (
                _table_exists(cur, "dokimasia.sent_watch_events")
                and _table_exists(cur, "dokimasia.sent_watch_alerts")
            ):
                return result

            # 1. Last 1 hour counts
            cur.execute(
                """SELECT COUNT(*)::int AS msg_count,
                          COALESCE(SUM(recipient_count), 0)::int AS total_recips
                   FROM dokimasia.sent_watch_events
                   WHERE mailbox = %s
                     AND sent_at >= %s
                     AND sent_at <= %s""",
                (mb, window_1h_start, window_1h_end),
            )
            c_row = cur.fetchone()
            msg_count_1h, total_recips_1h = _row_values(c_row) if c_row else (0, 0)
            msg_count_1h = int(msg_count_1h or 0)
            total_recips_1h = int(total_recips_1h or 0)

            cur.execute(
                """SELECT DISTINCT lower(btrim(d))
                   FROM dokimasia.sent_watch_events, unnest(recipient_domains) AS d
                   WHERE mailbox = %s
                     AND sent_at >= %s
                     AND sent_at <= %s
                     AND btrim(d) <> ''""",
                (mb, window_1h_start, window_1h_end),
            )
            domains_1h = {str(_first_col(r) or "").strip().lower() for r in cur.fetchall()}
            domains_1h.discard("")

            # 2. Known domains: contact_identity_graph + historical sent_watch_events (>1h ago)
            known_domains: set[str] = set()
            if domains_1h:
                if _table_exists(cur, "dokimasia.contact_identity_graph"):
                    cur.execute(
                        """SELECT DISTINCT lower(btrim(registrable_domain))
                           FROM dokimasia.contact_identity_graph
                           WHERE mailbox = %s
                             AND btrim(registrable_domain) <> ''
                             AND (
                                 in_n >= 1
                                 OR (
                                     out_n >= 1
                                     AND (first_seen IS NULL OR first_seen < %s)
                                 )
                             )""",
                        (mb, window_1h_start),
                    )
                    for r in cur.fetchall():
                        dom = str(_first_col(r) or "").strip().lower()
                        if dom:
                            known_domains.add(dom)

                cur.execute(
                    """SELECT DISTINCT lower(btrim(d))
                       FROM dokimasia.sent_watch_events, unnest(recipient_domains) AS d
                       WHERE mailbox = %s
                         AND sent_at >= %s
                         AND sent_at < %s
                         AND btrim(d) <> ''""",
                    (mb, history_start, window_1h_start),
                )
                for r in cur.fetchall():
                    dom = str(_first_col(r) or "").strip().lower()
                    if dom:
                        known_domains.add(dom)

            novel_domains = sorted(domains_1h - known_domains)
            novel_domains_1h = len(novel_domains)

            # 3. 7-day rolling hourly baseline from [now - 7d, now - 1h)
            cur.execute(
                """SELECT COUNT(*)::int AS base_msgs,
                          COALESCE(SUM(recipient_count), 0)::int AS base_recips
                   FROM dokimasia.sent_watch_events
                   WHERE mailbox = %s
                     AND sent_at >= %s
                     AND sent_at < %s""",
                (mb, baseline_start, window_1h_start),
            )
            b_row = cur.fetchone()
            base_msgs, base_recips = _row_values(b_row) if b_row else (0, 0)
            baseline_msg_hr = float(base_msgs or 0) / float(BASELINE_WINDOW_HOURS)
            baseline_recip_hr = float(base_recips or 0) / float(BASELINE_WINDOW_HOURS)

            if _table_exists(cur, "dokimasia.sent_watch_state"):
                cur.execute(
                    """UPDATE dokimasia.sent_watch_state
                       SET hourly_msg_avg_7d = %s,
                           hourly_recip_avg_7d = %s,
                           updated_at = now()
                       WHERE mailbox = %s""",
                    (baseline_msg_hr, baseline_recip_hr, mb),
                )
        _safe_commit(db)

        result.update(
            msg_count_1h=msg_count_1h,
            total_recipients_1h=total_recips_1h,
            novel_domains_1h=novel_domains_1h,
            baseline_msg_hr=round(baseline_msg_hr, 4),
            baseline_recip_hr=round(baseline_recip_hr, 4),
        )

        msg_threshold = max(float(BURST_MIN_MSGS_1H), BURST_MSG_MULTIPLIER * baseline_msg_hr)
        recip_threshold = max(float(BURST_MIN_RECIPS_1H), BURST_RECIP_MULTIPLIER * baseline_recip_hr)

        msg_burst = (
            msg_count_1h >= msg_threshold
            and novel_domains_1h >= BURST_MIN_NOVEL_DOMAINS_MSG
        )
        recip_burst = (
            total_recips_1h >= recip_threshold
            and novel_domains_1h >= BURST_MIN_NOVEL_DOMAINS_RECIP
        )

        if msg_burst or recip_burst:
            bucket = now_utc.hour // BURST_COOLDOWN_HOURS
            dedupe_key = f"ato-burst:{now_utc.strftime('%Y-%m-%d')}:{bucket}"
            summary, text = _format_ato_burst_alert(
                msg_count_1h=msg_count_1h,
                total_recipients_1h=total_recips_1h,
                novel_domains_1h=novel_domains_1h,
            )
            alerted = _enqueue_urgent_alert(
                db,
                mb,
                alert_kind="outbound_ato_burst",
                dedupe_key=dedupe_key,
                summary=summary,
                text=text,
                now=now_utc,
            )
            reasons: list[str] = []
            if msg_burst:
                reasons.append("msg_burst")
            if recip_burst:
                reasons.append("recip_burst")
            result.update(
                triggered=True,
                alerted=alerted,
                reason="+".join(reasons),
                dedupe_key=dedupe_key,
            )
        return result
    except Exception as exc:
        _safe_rollback(db)
        log.warning("sent_watch ATO burst evaluation failed (%s)", type(exc).__name__)
        return result


# --- Best-effort incremental profile updates ---------------------------------

def _update_outbound_profiles(
    store,
    mailbox: str,
    events: list[dict[str, Any]],
    *,
    now_utc: datetime,
) -> None:
    """Incrementally update contact_identity_graph & thread_state from new Sent events."""
    db = getattr(store, "db", None)
    if db is None or not events:
        return
    mb = mailbox.strip().lower()

    # 1. Incremental contact_identity_graph outbound counters (never mutates display_name_norm).
    try:
        with db.cursor() as cur:
            if _table_exists(cur, "dokimasia.contact_identity_graph"):
                has_origin = conversation._table_has_column(
                    cur, "dokimasia.contact_identity_graph", "relationship_origin"
                )
                for ev in events:
                    sent_at = ev["sent_at"]
                    for addr in ev.get("recipients") or ():
                        reg_dom = _domain_of(addr)
                        if has_origin:
                            cur.execute(
                                """INSERT INTO dokimasia.contact_identity_graph (
                                       mailbox, addr, display_name_norm, registrable_domain,
                                       in_n, out_n, first_seen, last_seen, maturity_tier,
                                       relationship_origin, distinct_threads_n, updated_at
                                   ) VALUES (%s, %s, '', %s, 0, 1, %s, %s, 'fresh_two_way',
                                             'user_initiated', 0, now())
                                   ON CONFLICT (mailbox, addr) DO UPDATE SET
                                       registrable_domain = CASE
                                           WHEN dokimasia.contact_identity_graph.registrable_domain = ''
                                               THEN EXCLUDED.registrable_domain
                                           ELSE dokimasia.contact_identity_graph.registrable_domain
                                       END,
                                       out_n = dokimasia.contact_identity_graph.out_n + 1,
                                       first_seen = LEAST(
                                           COALESCE(dokimasia.contact_identity_graph.first_seen, EXCLUDED.first_seen),
                                           EXCLUDED.first_seen
                                       ),
                                       last_seen = GREATEST(
                                           COALESCE(dokimasia.contact_identity_graph.last_seen, EXCLUDED.last_seen),
                                           EXCLUDED.last_seen
                                       ),
                                       relationship_origin = CASE
                                           WHEN dokimasia.contact_identity_graph.relationship_origin <> 'unknown'
                                               THEN dokimasia.contact_identity_graph.relationship_origin
                                           WHEN COALESCE(dokimasia.contact_identity_graph.in_n, 0) = 0
                                               THEN 'user_initiated'
                                           ELSE dokimasia.contact_identity_graph.relationship_origin
                                       END,
                                       maturity_tier = CASE
                                           WHEN COALESCE(dokimasia.contact_identity_graph.first_seen, EXCLUDED.first_seen)
                                                <= (%s - make_interval(days => %s))
                                            AND (dokimasia.contact_identity_graph.out_n + 1) >= %s
                                            AND (dokimasia.contact_identity_graph.in_n + dokimasia.contact_identity_graph.out_n + 1) >= %s
                                            AND NOT (
                                                dokimasia.contact_identity_graph.relationship_origin = 'cold_inbound'
                                                AND dokimasia.contact_identity_graph.distinct_threads_n < %s
                                            )
                                               THEN 'mature_two_way'
                                           ELSE 'fresh_two_way'
                                       END,
                                       updated_at = now()""",
                                (
                                    mb,
                                    addr,
                                    reg_dom,
                                    sent_at,
                                    sent_at,
                                    now_utc,
                                    conversation.MATURE_TWO_WAY_DAYS,
                                    conversation.MATURE_TWO_WAY_MIN_OUT,
                                    conversation.MATURE_TWO_WAY_MIN_TOTAL,
                                    conversation.MATURE_COLD_INBOUND_MIN_THREADS,
                                ),
                            )
                        else:
                            cur.execute(
                                """INSERT INTO dokimasia.contact_identity_graph (
                                       mailbox, addr, display_name_norm, registrable_domain,
                                       in_n, out_n, first_seen, last_seen, maturity_tier, updated_at
                                   ) VALUES (%s, %s, '', %s, 0, 1, %s, %s, 'fresh_two_way', now())
                                   ON CONFLICT (mailbox, addr) DO UPDATE SET
                                       registrable_domain = CASE
                                           WHEN dokimasia.contact_identity_graph.registrable_domain = ''
                                               THEN EXCLUDED.registrable_domain
                                           ELSE dokimasia.contact_identity_graph.registrable_domain
                                       END,
                                       out_n = dokimasia.contact_identity_graph.out_n + 1,
                                       first_seen = LEAST(
                                           COALESCE(dokimasia.contact_identity_graph.first_seen, EXCLUDED.first_seen),
                                           EXCLUDED.first_seen
                                       ),
                                       last_seen = GREATEST(
                                           COALESCE(dokimasia.contact_identity_graph.last_seen, EXCLUDED.last_seen),
                                           EXCLUDED.last_seen
                                       ),
                                       maturity_tier = CASE
                                           WHEN COALESCE(dokimasia.contact_identity_graph.first_seen, EXCLUDED.first_seen)
                                                <= (%s - make_interval(days => %s))
                                            AND (dokimasia.contact_identity_graph.out_n + 1) >= %s
                                            AND (dokimasia.contact_identity_graph.in_n + dokimasia.contact_identity_graph.out_n + 1) >= %s
                                               THEN 'mature_two_way'
                                           ELSE 'fresh_two_way'
                                       END,
                                       updated_at = now()""",
                                (
                                    mb,
                                    addr,
                                    reg_dom,
                                    sent_at,
                                    sent_at,
                                    now_utc,
                                    conversation.MATURE_TWO_WAY_DAYS,
                                    conversation.MATURE_TWO_WAY_MIN_OUT,
                                    conversation.MATURE_TWO_WAY_MIN_TOTAL,
                                ),
                            )
        _safe_commit(db)
    except Exception as exc:
        _safe_rollback(db)
        log.debug("sent_watch contact_identity_graph update skipped (%s)", type(exc).__name__)

    # 2. Incremental thread_state turns via conversation.record_thread_turn.
    for ev in events:
        try:
            recipients = ev.get("recipients") or []
            primary_part = recipients[0] if recipients else mb
            extra_parts = recipients[1:] if len(recipients) > 1 else []
            is_root = not ev.get("in_reply_to") and not ev.get("references_mids")
            conversation.record_thread_turn(
                store,
                mb,
                message_id=ev.get("message_id") or "",
                refs=ev.get("refs") or [],
                subject_key_text="",
                from_addr=primary_part,
                reply_to_domain="",
                cc_addrs=ev.get("cc_addrs") or [],
                asks_for={},
                initiated_by="user_sent" if is_root else "external",
                user_participated=True,
                extra_participants=extra_parts,
            )
        except Exception as exc:
            log.debug("sent_watch thread_state update skipped (%s)", type(exc).__name__)


# --- Main poll entry point ---------------------------------------------------

def poll_sent(
    store,
    cfg,
    box,
    *,
    now: datetime | float | int | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Poll the mailbox's Sent folder read-only, index new headers, and run Sent Watch detectors."""
    now_utc = _now_utc(now)
    mb = (
        getattr(getattr(cfg, "imap", None), "mailbox", "")
        or getattr(store, "mailbox", "")
        or ""
    ).strip().lower()

    sw_cfg = getattr(cfg, "sent_watch", None) if cfg is not None else None
    if sw_cfg is not None and getattr(sw_cfg, "enabled", True) is False:
        return {"status": "skipped", "reason": "disabled"}

    poll_interval_s = float(
        getattr(sw_cfg, "poll_interval_s", DEFAULT_POLL_INTERVAL_S) or DEFAULT_POLL_INTERVAL_S
    )
    max_per_tick = max(
        1,
        int(getattr(sw_cfg, "max_sent_per_tick", MAX_SENT_PER_TICK) or MAX_SENT_PER_TICK),
    )

    db = getattr(store, "db", None)
    if db is None or not mb:
        return {"status": "skipped", "reason": "no_db"}
    if box is None or getattr(box, "conn", None) is None:
        return {"status": "skipped", "reason": "no_imap"}

    try:
        with db.cursor() as cur:
            if not (
                _table_exists(cur, "dokimasia.sent_watch_state")
                and _table_exists(cur, "dokimasia.sent_watch_events")
                and _table_exists(cur, "dokimasia.sent_watch_alerts")
            ):
                return {"status": "skipped", "reason": "schema_missing"}

            cur.execute(
                """SELECT sent_folder, uidvalidity, last_uid, last_polled_at
                   FROM dokimasia.sent_watch_state
                   WHERE mailbox = %s""",
                (mb,),
            )
            s_row = cur.fetchone()
        state: dict[str, Any] | None = None
        if s_row:
            s_folder, s_uv, s_uid, s_polled = _row_values(s_row)
            state = {
                "sent_folder": str(s_folder or ""),
                "uidvalidity": int(s_uv or 0),
                "last_uid": int(s_uid or 0),
                "last_polled_at": _to_utc_dt(s_polled),
            }

        if (
            not force
            and state is not None
            and state["last_polled_at"] is not None
            and (now_utc - state["last_polled_at"]).total_seconds() < poll_interval_s
        ):
            return {
                "status": "skipped",
                "reason": "poll_interval",
                "sent_folder": state["sent_folder"],
            }

        prev_folder = getattr(box, "selected", None) or "INBOX"
        restore_folder = (
            prev_folder
            if prev_folder and not imap_context.is_forbidden_folder(prev_folder)
            else "INBOX"
        )

        sent_folder = ""
        indexed = 0
        skipped_old = 0
        phishing_alerts = 0
        new_events: list[dict[str, Any]] = []
        uv = 0
        new_last_uid = state["last_uid"] if state else 0

        try:
            cached = state["sent_folder"] if state else ""
            sent_folder = discover_sent_folder(box, cfg, cached_folder=cached)
            if not sent_folder or imap_context.is_forbidden_folder(sent_folder):
                return {"status": "skipped", "reason": "no_sent_folder"}

            try:
                uv = int(box.select(sent_folder, readonly=True) or 0)
            except Exception as exc:
                log.debug("sent_watch readonly select %r failed: %s", sent_folder, exc)
                return {"status": "skipped", "reason": "select_failed", "sent_folder": sent_folder}

            seed_cutoff = now_utc - timedelta(hours=INITIAL_SEED_LOOKBACK_HOURS)
            is_initial_seed = (
                state is None
                or state["sent_folder"] != sent_folder
                or state["uidvalidity"] != uv
                or state["last_uid"] <= 0
            )
            if is_initial_seed:
                all_uids = _search_uids_since(box, 0)
                new_last_uid = all_uids[-1] if all_uids else 0
                if len(all_uids) > MAX_INITIAL_SEED:
                    recent_uids = _search_uids_since_date(box, seed_cutoff)
                    if recent_uids is not None:
                        all_set = set(all_uids)
                        candidates = [u for u in recent_uids if u in all_set]
                    else:
                        candidates = list(all_uids)
                else:
                    candidates = list(all_uids)
                batch_uids = candidates[-MAX_INITIAL_SEED:] if candidates else []
            else:
                new_uids = _search_uids_since(box, state["last_uid"])
                batch_uids = new_uids[:max_per_tick]
                new_last_uid = batch_uids[-1] if batch_uids else state["last_uid"]

            for uid in batch_uids:
                raw_hdrs = _fetch_sent_headers(box, uid)
                if not raw_hdrs:
                    continue
                try:
                    parsed = parse_sent_headers(raw_hdrs, mailbox=mb, now_utc=now_utc)
                except Exception as exc:
                    log.debug("sent_watch header parse failed uid=%s: %s", uid, exc)
                    continue

                if is_initial_seed and (not parsed["has_date"] or parsed["sent_at"] < seed_cutoff):
                    skipped_old += 1
                    continue

                with db.cursor() as cur:
                    cur.execute(
                        """INSERT INTO dokimasia.sent_watch_events (
                               mailbox, uidvalidity, uid, message_id, thread_root_mid,
                               in_reply_to, references_mids, recipient_count,
                               recipient_domains, sent_at
                           ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                           ON CONFLICT (mailbox, uidvalidity, uid) DO NOTHING
                           RETURNING event_id""",
                        (
                            mb,
                            uv,
                            uid,
                            parsed["message_id"],
                            parsed["thread_root_mid"],
                            parsed["in_reply_to"],
                            parsed["references_mids"],
                            parsed["recipient_count"],
                            parsed["recipient_domains"],
                            parsed["sent_at"],
                        ),
                    )
                    ev_row = cur.fetchone()
                    if not ev_row:
                        continue
                    indexed += 1

                    # Detector 1 (Forward path): check if this Sent reply targets a flagged mail.
                    candidate_mids = [
                        m for m in dict.fromkeys((parsed["in_reply_to"], *parsed["references_mids"])) if m
                    ]
                    if candidate_mids or parsed["thread_root_mid"]:
                        flagged = _find_flagged_inbound_match(
                            cur,
                            mb,
                            candidate_mids=candidate_mids,
                            thread_root_mid=parsed["thread_root_mid"],
                            now_utc=now_utc,
                        )
                    else:
                        flagged = None
                    # Never promote a confirmed flagged phisher into contact_identity_graph/thread_state.
                    if flagged is None:
                        new_events.append(parsed)
                _safe_commit(db)

                if flagged is not None:
                    matched_mid = flagged.get("message_id") or ""
                    dedupe_seed = matched_mid.lower() or parsed["thread_root_mid"].lower()
                    if dedupe_seed:
                        summary, text = _format_phishing_reply_alert(
                            from_addr=flagged.get("from_addr") or "",
                            verdict=flagged.get("verdict") or "phishing",
                        )
                        if _enqueue_urgent_alert(
                            db,
                            mb,
                            alert_kind="replied_to_phishing",
                            dedupe_key=f"reply:{dedupe_seed}",
                            summary=summary,
                            text=text,
                            thread_root_mid=parsed["thread_root_mid"],
                            mail_uidvalidity=int(flagged.get("uidvalidity") or 0),
                            mail_uid=int(flagged.get("uid") or 0),
                            now=now_utc,
                        ):
                            phishing_alerts += 1

            # Persist cursor state before burst evaluation so baseline updates hit this row.
            with db.cursor() as cur:
                cur.execute(
                    """INSERT INTO dokimasia.sent_watch_state (
                           mailbox, sent_folder, uidvalidity, last_uid,
                           last_polled_at, updated_at
                       ) VALUES (%s, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox) DO UPDATE SET
                           sent_folder = EXCLUDED.sent_folder,
                           uidvalidity = EXCLUDED.uidvalidity,
                           last_uid = EXCLUDED.last_uid,
                           last_polled_at = EXCLUDED.last_polled_at,
                           updated_at = now()""",
                    (mb, sent_folder, uv, int(new_last_uid), now_utc),
                )
            _safe_commit(db)
        finally:
            try:
                box.select(restore_folder, readonly=False)
            except Exception as exc:
                log.error("sent_watch restore %r failed (%s); closing session for clean reconnect", restore_folder, exc)
                try:
                    close_fn = getattr(box, "close", None)
                    if callable(close_fn):
                        close_fn()
                except Exception:
                    pass

        # Detector 2: Outbound ATO Burst Watch (evaluated BEFORE adding new recipients to contact graph).
        burst = evaluate_ato_burst(store, mb, now=now_utc)

        # Best-effort incremental updates to conversation profiles (NEVER poison on active ATO burst).
        if new_events and not burst.get("triggered"):
            _update_outbound_profiles(store, mb, new_events, now_utc=now_utc)

        # Prune events older than RETENTION_DAYS.
        prune_cutoff = now_utc - timedelta(days=RETENTION_DAYS)
        with db.cursor() as cur:
            cur.execute(
                """DELETE FROM dokimasia.sent_watch_events
                   WHERE mailbox = %s AND sent_at < %s""",
                (mb, prune_cutoff),
            )
            pruned = int(cur.rowcount or 0)
        _safe_commit(db)

        return {
            "status": "ok",
            "sent_folder": sent_folder,
            "uidvalidity": uv,
            "last_uid": int(new_last_uid),
            "indexed": indexed,
            "skipped_old": skipped_old,
            "phishing_alerts": phishing_alerts,
            "ato_burst": burst,
            "pruned": pruned,
        }
    except Exception as exc:
        _safe_rollback(db)
        log.warning("sent_watch poll_sent failed (%s)", type(exc).__name__)
        return {"status": "error", "error": type(exc).__name__}
