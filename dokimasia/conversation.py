"""Phase 1 (WS1A): Per-mailbox conversation, identity-graph, sender-style, and thread-state profiles.

Pure-Python feature extraction plus fail-open PostgreSQL persistence over:
- dokimasia.contact_identity_graph
- dokimasia.sender_style_profile
- dokimasia.thread_state

Safety & privacy invariants:
- Zero raw email body text and zero raw phone numbers are ever stored in PostgreSQL.
- Every query and write is strictly scoped to a single `mailbox`.
- All DB reads/writes fail open when tables are absent or the store has no `.db` attribute.
- Apple Private Email Relay senders (`privaterelay.appleid.com`) are excluded from style
  aggregation so unrelated forwarded third-party senders never poison each other.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import re
from typing import Any, Iterable
import unicodedata
from urllib.parse import urlparse

from . import baseline, features, public_suffix, tone

MAX_ARRAY_ITEMS = 20
MAX_VENDOR_DOMAINS = 200
DORMANT_DAYS = 90
MATURE_TWO_WAY_DAYS = 14
MIN_STYLE_SAMPLES = 3
MIN_FORMALITY_SAMPLES = 4
MIN_LANG_SAMPLES = 3
DOMINANT_LANG_SHARE = 0.75

DISPLAY_TITLES = frozenset({"mr", "mrs", "ms", "dr", "prof", "dhr", "mevr"})

GENERIC_ROLE_WORDS = frozenset({
    "support", "info", "noreply", "no-reply", "billing", "admin", "team",
    "service", "sales", "hello", "contact", "helpdesk", "klantenservice",
    "administratie", "facturatie", "notifications", "alerts", "security",
    "newsletter",
})

ESCALATION_ASKS = (
    "payment",
    "credentials",
    "personal_data",
    "off_channel",
    "paid_service",
    "third_party_referral",
)

_FORMAL_PHRASE_RE = re.compile(
    r"\b(?:geachte|beste\s+heer|beste\s+mevrouw|dear\s+sir|dear\s+madam|"
    r"dear\s+mr\.?|dear\s+mrs\.?|dear\s+ms\.?|dear\s+dr\.?|"
    r"met\s+vriendelijke\s+groet(?:en)?|hoogachtend|"
    r"yours\s+sincerely|yours\s+faithfully)\b",
    re.I,
)
_FORMAL_PRONOUN_RE = re.compile(r"\b(?:u|uw)\b", re.I)

_INFORMAL_PHRASE_RE = re.compile(
    r"\b(?:hoi|hey|groetjes|cheers)\b|(?:^|\n)\s*(?:hi|dag)(?=[\s,!?.:]|$)",
    re.I,
)
_INFORMAL_INLINE_HI_RE = re.compile(r"\bhi\s+[a-z\u00c0-\u00ff]", re.I)
_INFORMAL_PRONOUN_RE = re.compile(r"\b(?:je|jij|jouw)\b", re.I)

_QUOTE_BOUNDARY_RE = re.compile(
    r"^\s*(?:"
    r"on\s+.+\s+wrote:\s*$|"
    r"op\s+.+\s+schreef\s+.+:\s*$|"
    r"-{2,}\s*(?:original\s+message|oorspronkelijk\s+bericht|forwarded\s+message)\s*-{2,}\s*$|"
    r"_{5,}\s*$"
    r")",
    re.I,
)

_URL_RE = re.compile(r"https?://\S+", re.I)
_EMAIL_RE = re.compile(r"\S+@\S+")
_IBAN_LIKE_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b")
_DATETIME_RE = re.compile(
    r"\b(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})"
    r"(?:[T\s]+\d{1,2}:\d{2}(?::\d{2})?)?\b"
)
_PHONE_CAND_RE = re.compile(r"(?<![A-Za-z0-9])(?:\+|00)?\d[\d\s().-]{6,22}\d(?![A-Za-z0-9])")
_DATE_LIKE_RE = re.compile(
    r"^(?:\d{4}[-/.]\d{1,2}[-/.]\d{1,2}|\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4})$"
)
_MIME_TYPE_RE = re.compile(r"\b([a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*)\b", re.I)
_GREETING_WORD_RE = re.compile(r"[a-z\u00c0-\u00ff0-9'-]+", re.I)


def _row_values(row: Any) -> tuple[Any, ...]:
    if isinstance(row, dict):
        return tuple(row.values())
    return tuple(row)


def _reg_domain(value: str) -> str:
    clean = (value or "").strip().lower()
    if not clean:
        return ""
    if "@" in clean:
        clean = clean.rsplit("@", 1)[-1].strip()
    clean = clean.rstrip(".")
    if not clean:
        return ""
    psl = public_suffix.registrable_domain(clean, require_known_suffix=True)
    if psl:
        return psl
    return features.registrable_domain(clean)


def _to_utc_dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
    if isinstance(value, date):
        return datetime(value.year, value.month, value.day, tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        try:
            parsed = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            return None
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    return None


def _merge_bounded(existing: Iterable[str] | None, incoming: Iterable[str] | None,
                   *, limit: int = MAX_ARRAY_ITEMS) -> list[str]:
    out: list[str] = []
    seen: set[str] = set()
    for seq in (existing or (), incoming or ()):
        for raw in seq:
            item = str(raw or "").strip()
            if not item or item in seen:
                continue
            seen.add(item)
            out.append(item)
            if len(out) >= limit:
                return out
    return out


def _safe_rollback(conn) -> None:
    try:
        if not getattr(conn, "autocommit", False):
            conn.rollback()
    except Exception:
        pass


def _safe_commit(conn) -> None:
    if not getattr(conn, "autocommit", False):
        conn.commit()


def normalize_display_name(name: str) -> str:
    """Normalize a sender display name for collision matching; return '' if noisy/generic."""
    if not isinstance(name, str):
        return ""
    raw = name.strip().strip("\"'`\u00ab\u00bb<>()[] \t\r\n")
    if not raw or "@" in raw:
        return ""
    folded = "".join(
        ch for ch in unicodedata.normalize("NFKD", raw)
        if not unicodedata.combining(ch)
    ).lower()
    cleaned = re.sub(r"[^a-z0-9\s-]", " ", folded)
    tokens = [tok.strip("-") for tok in cleaned.split() if tok.strip("-")]
    while tokens and tokens[0] in DISPLAY_TITLES:
        tokens.pop(0)
    norm = " ".join(tokens).strip()
    if len(norm) < 4:
        return ""
    if norm in GENERIC_ROLE_WORDS:
        return ""
    if len(tokens) == 1 and tokens[0] in GENERIC_ROLE_WORDS:
        return ""
    return norm


def compute_maturity_tier(*, in_n: int, out_n: int, first_seen=None,
                          last_seen=None, now=None) -> str:
    """Classify a per-mailbox contact relationship into a discrete maturity tier."""
    in_cnt = int(in_n or 0)
    out_cnt = int(out_n or 0)
    if in_cnt <= 0 and out_cnt <= 0:
        return "cold"
    now_dt = _to_utc_dt(now) or datetime.now(timezone.utc)
    last_dt = _to_utc_dt(last_seen)
    if last_dt is not None and (now_dt - last_dt) > timedelta(days=DORMANT_DAYS):
        return "dormant"
    if out_cnt >= 1:
        first_dt = _to_utc_dt(first_seen)
        if first_dt is not None and (now_dt - first_dt).days >= MATURE_TWO_WAY_DAYS:
            return "mature_two_way"
        return "fresh_two_way"
    return "inbound_only"


def thread_root_key(refs: list[str] | tuple[str, ...], message_id: str = "",
                    subject_key_text: str = "") -> str:
    """Deterministic 32-char SHA-256 thread root identifier from ancestor refs, Message-ID, or subject."""
    clean_refs = [str(r).strip() for r in (refs or ()) if str(r or "").strip()]
    seed = ""
    if clean_refs:
        seed = clean_refs[0]
    else:
        mid = str(message_id or "").strip()
        if mid:
            seed = mid
        else:
            sk = str(subject_key_text or "").strip().lower()
            if sk:
                seed = "subj:" + sk
    if not seed:
        return ""
    return hashlib.sha256(seed.encode("utf-8", "surrogateescape")).hexdigest()[:32]


def _unquoted_lines(body: str) -> list[str]:
    raw_lines = re.sub(r"\r\n?", "\n", body or "").split("\n")
    kept: list[str] = []
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            continue
        if _QUOTE_BOUNDARY_RE.match(stripped):
            break
        if stripped.startswith(">"):
            continue
        kept.append(stripped)
    return kept


def _detect_formality(lines: list[str]) -> str:
    if not lines:
        return "unknown"
    text = "\n".join(lines)
    f_phrases = len(_FORMAL_PHRASE_RE.findall(text))
    f_pronouns = len(_FORMAL_PRONOUN_RE.findall(text))
    i_phrases = len(_INFORMAL_PHRASE_RE.findall(text)) + len(_INFORMAL_INLINE_HI_RE.findall(text))
    i_pronouns = len(_INFORMAL_PRONOUN_RE.findall(text))
    f_score = f_phrases * 2 + f_pronouns
    i_score = i_phrases * 2 + i_pronouns
    if f_score == 0 and i_score == 0:
        return "unknown"
    if f_score > 0 and i_score == 0:
        return "formal"
    if i_score > 0 and f_score == 0:
        return "informal"
    if f_score >= i_score * 2:
        return "formal"
    if i_score >= f_score * 2:
        return "informal"
    return "mixed"


def _extract_greeting_token(lines: list[str]) -> str:
    if not lines:
        return ""
    first = lines[0]
    if _URL_RE.match(first):
        return ""
    words = _GREETING_WORD_RE.findall(first.lower())
    if not words:
        return ""
    return " ".join(words[:3])[:48]


def _extract_sig_phone_hashes(lines: list[str], *, mailbox: str = "") -> list[str]:
    if not lines:
        return []
    mb_norm = (mailbox or "").strip().lower()
    tail = lines[-10:]
    hashes: set[str] = set()
    for line in tail:
        cleaned_line = _DATETIME_RE.sub(
            " ", _IBAN_LIKE_RE.sub(" ", _EMAIL_RE.sub(" ", _URL_RE.sub(" ", line)))
        )
        for match in _PHONE_CAND_RE.finditer(cleaned_line):
            cand = match.group(0).strip()
            if _DATE_LIKE_RE.match(cand):
                continue
            # Collapse European trunk zero notation like '+31 (0)6 ...' -> '+31 6 ...'
            normalized_cand = re.sub(r"^(\+|00)(\d{1,3})\s*\(\s*0\s*\)", r"\1\2", cand)
            if normalized_cand.startswith("00"):
                normalized_cand = "+" + normalized_cand[2:]
            digits = re.sub(r"\D", "", normalized_cand)
            if len(digits) < 8 or len(digits) > 15:
                continue
            norm = "+" + digits
            digest = hashlib.sha256(f"sigphone:{mb_norm}:{norm}".encode("utf-8")).hexdigest()[:16]
            hashes.add(digest)
    return sorted(hashes)


def _extract_link_domains(links: Iterable[dict] | None) -> list[str]:
    doms: set[str] = set()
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
        reg = _reg_domain(host)
        if reg:
            doms.add(reg)
    return sorted(doms)[:MAX_ARRAY_ITEMS]


def _extract_attach_types(msg, attachments: Iterable[str] | None) -> list[str]:
    types: set[str] = set()
    for entry in (attachments or ()):
        for m in _MIME_TYPE_RE.finditer(str(entry or "")):
            types.add(m.group(1).lower())
    if msg is not None and hasattr(msg, "walk"):
        try:
            for part in msg.walk():
                disp = (part.get("Content-Disposition") or "").lower()
                if part.get_filename() or "attachment" in disp:
                    ctype = (part.get_content_type() or "").strip().lower()
                    if ctype and "/" in ctype:
                        types.add(ctype)
        except Exception:
            pass
    return sorted(types)[:MAX_ARRAY_ITEMS]


def _extract_utc_hour(msg) -> int | None:
    if msg is None or not hasattr(msg, "get"):
        return None
    raw = str(msg.get("Date") or "").strip()
    if not raw:
        return None
    try:
        dt = parsedate_to_datetime(raw)
    except (TypeError, ValueError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc)
    return int(dt.hour)


def extract_style_features(
    msg,
    body: str,
    links: list[dict] | None = None,
    attachments: list[str] | None = None,
    *,
    facts: dict | None = None,
    mailbox: str = "",
) -> dict[str, Any]:
    """Extract pure, compact, privacy-preserving style and infrastructure features."""
    lines = _unquoted_lines(body)
    unquoted_text = "\n".join(lines) if lines else (body or "")
    lang = tone.detect_language(unquoted_text)
    if lang is None and unquoted_text != (body or ""):
        lang = tone.detect_language(body or "")
    infra = tone.extract_infra(msg, facts) if msg is not None else {
        "dkim_domain": "", "dkim_selector": "", "relay_domain": ""
    }
    return {
        "lang": lang,
        "formality": _detect_formality(lines),
        "greeting_token": _extract_greeting_token(lines),
        "sig_phone_hashes": _extract_sig_phone_hashes(lines, mailbox=mailbox),
        "link_domains": _extract_link_domains(links),
        "attach_types": _extract_attach_types(msg, attachments),
        "utc_hour": _extract_utc_hour(msg),
        "dkim_domain": infra.get("dkim_domain", ""),
        "dkim_selector": infra.get("dkim_selector", ""),
        "relay_domain": infra.get("relay_domain", ""),
    }


def evaluate_style_drift(
    prior: dict[str, Any] | None,
    feats: dict[str, Any],
    *,
    established: bool,
) -> dict[str, Any]:
    """Pure comparison of current style features against a stored sender_style_profile."""
    known_links = {
        str(d).strip().lower()
        for d in ((prior or {}).get("typical_link_domains") or ())
        if d and str(d).strip()
    }
    sample_n = int((prior or {}).get("sample_n") or 0)
    out: dict[str, Any] = {
        "drifted": False,
        "reasons": [],
        "summary": "",
        "known_link_domains": known_links,
        "sample_n": sample_n,
        "features": feats,
    }
    if not established or not prior or sample_n < MIN_STYLE_SAMPLES:
        return out

    reasons: list[str] = []

    # 1. Dominant language switch (>= 75% and >= 3 samples)
    curr_lang = feats.get("lang") or ""
    lang_counts = prior.get("lang_counts") or {}
    if isinstance(lang_counts, str):
        try:
            lang_counts = json.loads(lang_counts)
        except ValueError:
            lang_counts = {}
    if curr_lang and isinstance(lang_counts, dict) and lang_counts:
        total_lang = sum(int(v or 0) for v in lang_counts.values())
        dom_lang, dom_n = max(
            ((str(k), int(v or 0)) for k, v in lang_counts.items()),
            key=lambda kv: (kv[1], kv[0]),
        )
        if dom_n >= MIN_LANG_SAMPLES and total_lang > 0 and (dom_n / total_lang) >= DOMINANT_LANG_SHARE and curr_lang != dom_lang:
            reasons.append(f"taalverschuiving: eerder {dom_lang} ({dom_n}x), nu {curr_lang}")

    # 2. Dominant formality flip (formal <-> informal, sample_n >= 4, prior not mixed/unknown)
    prior_form = str(prior.get("formality") or "unknown").lower()
    curr_form = str(feats.get("formality") or "unknown").lower()
    if (
        sample_n >= MIN_FORMALITY_SAMPLES
        and prior_form in ("formal", "informal")
        and curr_form in ("formal", "informal")
        and curr_form != prior_form
    ):
        reasons.append(f"toonverschuiving: eerder {prior_form}, nu {curr_form}")

    # 3. Signature phone swap (prior has >= 2 samples & hashed phone, current has hashed phone, disjoint)
    prior_phones = {str(h) for h in (prior.get("sig_phone_hashes") or ()) if h}
    curr_phones = {str(h) for h in (feats.get("sig_phone_hashes") or ()) if h}
    if sample_n >= 2 and prior_phones and curr_phones and prior_phones.isdisjoint(curr_phones):
        reasons.append("gewijzigd telefoonnummer in handtekening")

    # 4. Dual infrastructure shift: BOTH dkim_selector and relay_domain unseen when prior had both
    prior_sels = {str(s).lower() for s in (prior.get("dkim_selectors") or ()) if s}
    prior_relays = {str(r).lower() for r in (prior.get("relay_domains") or ()) if r}
    curr_sel = str(feats.get("dkim_selector") or "").lower()
    curr_relay = str(feats.get("relay_domain") or "").lower()
    if prior_sels and prior_relays and curr_sel and curr_relay:
        if curr_sel not in prior_sels and curr_relay not in prior_relays:
            reasons.append(
                f"onbekende verzendinfrastructuur (DKIM-selector {curr_sel}, relay {curr_relay})"
            )

    if reasons:
        out["drifted"] = True
        out["reasons"] = reasons
        out["summary"] = "; ".join(reasons)
    return out


def lookup_identity_context(
    store,
    mailbox: str,
    *,
    from_addr: str,
    display_name: str,
    registrable_domain: str,
) -> dict[str, Any]:
    """Fail-open lookup of maturity tier, display-name collisions, personal vendor domains, and sender-domain stats."""
    dn_norm = normalize_display_name(display_name)
    empty_domain_stats: dict[str, Any] = {
        "in_n": 0,
        "out_n": 0,
        "in_junk": 0,
        "first_seen": None,
        "established_days": 0.0,
        "has_mature_two_way": False,
    }
    default: dict[str, Any] = {
        "maturity_tier": "cold",
        "display_name_norm": dn_norm,
        "display_name_collisions": [],
        "personal_vendor_domains": (),
        "sender_domain_stats": dict(empty_domain_stats),
    }
    mb = (mailbox or "").strip().lower()
    addr_norm = (from_addr or "").strip().lower()
    reg_dom = _reg_domain(registrable_domain or addr_norm)
    if not mb or store is None or not hasattr(store, "db"):
        return default
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return default

            tier = "cold"
            if addr_norm:
                cur.execute(
                    """SELECT maturity_tier
                    FROM dokimasia.contact_identity_graph
                    WHERE mailbox = %s AND addr = %s""",
                    (mb, addr_norm),
                )
                row = cur.fetchone()
                if row:
                    tier = str(_row_values(row)[0] or "cold")

            collisions: list[dict[str, Any]] = []
            if dn_norm:
                cur.execute(
                    """SELECT addr, registrable_domain, maturity_tier, out_n
                    FROM dokimasia.contact_identity_graph
                    WHERE mailbox = %s
                      AND display_name_norm = %s
                      AND maturity_tier IN ('mature_two_way', 'fresh_two_way')
                      AND out_n >= 1
                      AND addr <> %s
                      AND registrable_domain <> %s
                    ORDER BY out_n DESC, addr ASC
                    LIMIT 20""",
                    (mb, dn_norm, addr_norm, reg_dom),
                )
                for crow in cur.fetchall():
                    c_addr, c_dom, c_tier, c_out = _row_values(crow)
                    collisions.append({
                        "addr": str(c_addr),
                        "registrable_domain": str(c_dom),
                        "maturity_tier": str(c_tier),
                        "out_n": int(c_out or 0),
                    })

            cur.execute(
                """SELECT DISTINCT registrable_domain
                FROM dokimasia.contact_identity_graph
                WHERE mailbox = %s
                  AND registrable_domain <> ''
                  AND registrable_domain <> %s
                  AND (maturity_tier = 'mature_two_way' OR in_n >= 3)
                ORDER BY registrable_domain ASC""",
                (mb, reg_dom),
            )
            vendors: list[str] = []
            for vrow in cur.fetchall():
                dom = str(_row_values(vrow)[0] or "").strip().lower()
                if dom and not baseline.is_shared_sender_domain(dom):
                    vendors.append(dom)
                    if len(vendors) >= MAX_VENDOR_DOMAINS:
                        break

            sender_domain_stats = dict(empty_domain_stats)
            if reg_dom:
                cur.execute(
                    """SELECT COALESCE(SUM(in_n), 0),
                              COALESCE(SUM(out_n), 0),
                              MIN(first_seen),
                              BOOL_OR(maturity_tier = 'mature_two_way')
                    FROM dokimasia.contact_identity_graph
                    WHERE mailbox = %s AND registrable_domain = %s""",
                    (mb, reg_dom),
                )
                srow = cur.fetchone()
                if srow:
                    s_in, s_out, s_first, s_mature = _row_values(srow)
                    est_days = 0.0
                    first_iso = None
                    now_utc = datetime.now(timezone.utc)
                    if isinstance(s_first, datetime):
                        first_dt = s_first if s_first.tzinfo is not None else s_first.replace(tzinfo=timezone.utc)
                        est_days = max(0.0, round((now_utc - first_dt.astimezone(timezone.utc)).total_seconds() / 86400.0, 2))
                        first_iso = first_dt.astimezone(timezone.utc).isoformat()
                    elif isinstance(s_first, str) and s_first.strip():
                        first_iso = s_first.strip()
                        try:
                            parsed_dt = datetime.fromisoformat(first_iso.replace("Z", "+00:00"))
                            if parsed_dt.tzinfo is None:
                                parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
                            est_days = max(0.0, round((now_utc - parsed_dt.astimezone(timezone.utc)).total_seconds() / 86400.0, 2))
                        except ValueError:
                            est_days = 0.0
                    sender_domain_stats.update({
                        "in_n": int(s_in or 0),
                        "out_n": int(s_out or 0),
                        "first_seen": first_iso,
                        "established_days": est_days,
                        "has_mature_two_way": bool(s_mature),
                    })
                cur.execute("SELECT to_regclass('dokimasia.contact') IS NOT NULL")
                if _row_values(cur.fetchone())[0]:
                    cur.execute(
                        """SELECT COALESCE(SUM(in_junk), 0)
                        FROM dokimasia.contact
                        WHERE lower(btrim(mailbox)) = %s
                          AND (lower(dom) = %s OR right(lower(dom), length(%s) + 1) = '.' || %s)""",
                        (mb, reg_dom, reg_dom, reg_dom),
                    )
                    jrow = cur.fetchone()
                    if jrow:
                        sender_domain_stats["in_junk"] = int(_row_values(jrow)[0] or 0)

            return {
                "maturity_tier": tier,
                "display_name_norm": dn_norm,
                "display_name_collisions": collisions,
                "personal_vendor_domains": tuple(vendors),
                "sender_domain_stats": sender_domain_stats,
            }
    except Exception:
        _safe_rollback(store.db)
        return default


def check_and_update_sender_style(
    store,
    mailbox: str,
    addr: str,
    msg,
    body: str,
    *,
    facts: dict | None = None,
    links: list[dict] | None = None,
    attachments: list[str] | None = None,
    established: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Compare message style/infra against dokimasia.sender_style_profile and optionally update it."""
    mb = (mailbox or "").strip().lower()
    addr_norm = (addr or "").strip().lower()
    feats = extract_style_features(msg, body, links or [], attachments or [], facts=facts, mailbox=mb)
    base: dict[str, Any] = {
        "drifted": False,
        "reasons": [],
        "summary": "",
        "known_link_domains": set(),
        "sample_n": 0,
        "features": feats,
    }
    from_dom = str((facts or {}).get("from_domain") or "").strip().lower()
    if (
        not mb
        or not addr_norm
        or features.is_apple_private_relay(addr_norm)
        or features.is_apple_private_relay(from_dom)
        or store is None
        or not hasattr(store, "db")
    ):
        return base

    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.sender_style_profile') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return base

            cur.execute(
                """SELECT primary_lang, lang_counts, formality, greeting_tokens,
                          sig_phone_hashes, typical_link_domains, typical_attach_types,
                          send_hours, dkim_domains, dkim_selectors, relay_domains, sample_n
                FROM dokimasia.sender_style_profile
                WHERE mailbox = %s AND addr = %s""",
                (mb, addr_norm),
            )
            row = cur.fetchone()
            prior: dict[str, Any] | None = None
            if row:
                (
                    p_lang, lang_counts, formality, greetings, phones,
                    link_doms, attach_types, send_hours, dkim_doms,
                    dkim_sels, relay_doms, sample_n,
                ) = _row_values(row)
                if isinstance(lang_counts, str):
                    try:
                        lang_counts = json.loads(lang_counts)
                    except ValueError:
                        lang_counts = {}
                if isinstance(send_hours, str):
                    try:
                        send_hours = json.loads(send_hours)
                    except ValueError:
                        send_hours = {}
                prior = {
                    "primary_lang": str(p_lang or ""),
                    "lang_counts": dict(lang_counts or {}),
                    "formality": str(formality or "unknown"),
                    "greeting_tokens": list(greetings or ()),
                    "sig_phone_hashes": list(phones or ()),
                    "typical_link_domains": list(link_doms or ()),
                    "typical_attach_types": list(attach_types or ()),
                    "send_hours": dict(send_hours or {}),
                    "dkim_domains": list(dkim_doms or ()),
                    "dkim_selectors": list(dkim_sels or ()),
                    "relay_domains": list(relay_doms or ()),
                    "sample_n": int(sample_n or 0),
                }

            result = evaluate_style_drift(prior, feats, established=established)

            if not dry_run:
                new_lang_counts = dict((prior or {}).get("lang_counts") or {})
                if feats.get("lang"):
                    lg = str(feats["lang"])
                    new_lang_counts[lg] = int(new_lang_counts.get(lg) or 0) + 1
                new_primary_lang = (
                    max(new_lang_counts.items(), key=lambda kv: (int(kv[1]), kv[0]))[0]
                    if new_lang_counts else str((prior or {}).get("primary_lang") or "")
                )

                prior_form = str((prior or {}).get("formality") or "unknown")
                curr_form = str(feats.get("formality") or "unknown")
                prior_n = int((prior or {}).get("sample_n") or 0)
                if curr_form == "unknown":
                    new_form = prior_form
                elif prior_form == "unknown":
                    new_form = curr_form
                elif prior_form == curr_form:
                    new_form = prior_form
                elif prior_n >= MIN_FORMALITY_SAMPLES and prior_form in ("formal", "informal") and curr_form in ("formal", "informal"):
                    # Preserve established formality baseline against a single anomalous flip
                    new_form = prior_form
                else:
                    new_form = "mixed"

                new_greetings = _merge_bounded(
                    (prior or {}).get("greeting_tokens"),
                    [feats["greeting_token"]] if feats.get("greeting_token") else [],
                )
                new_phones = _merge_bounded(
                    (prior or {}).get("sig_phone_hashes"),
                    feats.get("sig_phone_hashes"),
                )
                new_links = _merge_bounded(
                    (prior or {}).get("typical_link_domains"),
                    feats.get("link_domains"),
                )
                new_attaches = _merge_bounded(
                    (prior or {}).get("typical_attach_types"),
                    feats.get("attach_types"),
                )
                new_hours = dict((prior or {}).get("send_hours") or {})
                if feats.get("utc_hour") is not None:
                    hk = str(int(feats["utc_hour"]))
                    new_hours[hk] = int(new_hours.get(hk) or 0) + 1
                new_dkim_doms = _merge_bounded(
                    (prior or {}).get("dkim_domains"),
                    [feats["dkim_domain"]] if feats.get("dkim_domain") else [],
                )
                new_dkim_sels = _merge_bounded(
                    (prior or {}).get("dkim_selectors"),
                    [feats["dkim_selector"]] if feats.get("dkim_selector") else [],
                )
                new_relays = _merge_bounded(
                    (prior or {}).get("relay_domains"),
                    [feats["relay_domain"]] if feats.get("relay_domain") else [],
                )
                new_sample_n = prior_n + 1

                cur.execute(
                    """INSERT INTO dokimasia.sender_style_profile
                           (mailbox, addr, primary_lang, lang_counts, formality,
                            greeting_tokens, sig_phone_hashes, typical_link_domains,
                            typical_attach_types, send_hours, dkim_domains,
                            dkim_selectors, relay_domains, sample_n, updated_at)
                       VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox, addr) DO UPDATE SET
                           primary_lang = EXCLUDED.primary_lang,
                           lang_counts = EXCLUDED.lang_counts,
                           formality = EXCLUDED.formality,
                           greeting_tokens = EXCLUDED.greeting_tokens,
                           sig_phone_hashes = EXCLUDED.sig_phone_hashes,
                           typical_link_domains = EXCLUDED.typical_link_domains,
                           typical_attach_types = EXCLUDED.typical_attach_types,
                           send_hours = EXCLUDED.send_hours,
                           dkim_domains = EXCLUDED.dkim_domains,
                           dkim_selectors = EXCLUDED.dkim_selectors,
                           relay_domains = EXCLUDED.relay_domains,
                           sample_n = EXCLUDED.sample_n,
                           updated_at = now()""",
                    (
                        mb, addr_norm, new_primary_lang,
                        json.dumps(new_lang_counts, sort_keys=True),
                        new_form, new_greetings, new_phones, new_links,
                        new_attaches, json.dumps(new_hours, sort_keys=True),
                        new_dkim_doms, new_dkim_sels, new_relays, new_sample_n,
                    ),
                )
                _safe_commit(store.db)

            return result
    except Exception:
        _safe_rollback(store.db)
        return base


def apply_ask_escalation(thread_pivot: dict[str, Any] | None, asks_for: dict | None) -> dict[str, Any] | None:
    """Update an evaluated thread_pivot dict with ask_escalation once Phase-1 asks_for is known."""
    if not isinstance(thread_pivot, dict) or not thread_pivot.get("known_thread"):
        return thread_pivot
    if not isinstance(asks_for, dict):
        return thread_pivot
    prior_asks = {
        str(a).strip().lower() for a in (thread_pivot.get("prior_asks") or ()) if a and str(a).strip()
    }
    new_asks = [
        ask_key for ask_key in ESCALATION_ASKS
        if bool(asks_for.get(ask_key)) and ask_key not in prior_asks
    ]
    if not new_asks:
        return thread_pivot
    reasons = list(thread_pivot.get("reasons") or ())
    esc_reason = f"nieuwe risicovraag in bestaande thread ({', '.join(new_asks)})"
    if esc_reason not in reasons:
        reasons.append(esc_reason)
    return {
        **thread_pivot,
        "ask_escalation": True,
        "new_asks": new_asks,
        "reasons": reasons,
    }


def record_contact_display_name(
    store,
    mailbox: str,
    addr: str,
    display_name: str,
    registrable_domain: str,
) -> None:
    """Fail-open update of normalized display name in contact_identity_graph for safe authenticated mail."""
    mb = (mailbox or "").strip().lower()
    addr_norm = (addr or "").strip().lower()
    disp_norm = normalize_display_name(display_name)
    reg_dom = _reg_domain(registrable_domain or addr_norm)
    if not mb or not addr_norm or not disp_norm or store is None or not hasattr(store, "db"):
        return
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return
            cur.execute(
                """INSERT INTO dokimasia.contact_identity_graph
                       (mailbox, addr, display_name_norm, registrable_domain,
                        in_n, out_n, first_seen, last_seen, maturity_tier, updated_at)
                   VALUES (%s, %s, %s, %s, 1, 0, now(), now(), 'inbound_only', now())
                   ON CONFLICT (mailbox, addr) DO UPDATE SET
                       display_name_norm = CASE
                           WHEN EXCLUDED.display_name_norm <> '' THEN EXCLUDED.display_name_norm
                           ELSE dokimasia.contact_identity_graph.display_name_norm
                       END,
                       registrable_domain = CASE
                           WHEN dokimasia.contact_identity_graph.registrable_domain = '' THEN EXCLUDED.registrable_domain
                           ELSE dokimasia.contact_identity_graph.registrable_domain
                       END,
                       updated_at = now()""",
                (mb, addr_norm, disp_norm, reg_dom),
            )
            _safe_commit(store.db)
    except Exception:
        _safe_rollback(store.db)


def evaluate_thread_pivot(
    store,
    mailbox: str,
    *,
    refs: list[str],
    subject_key_text: str,
    from_addr: str,
    from_domain: str,
    reply_to_domain: str,
    cc_addrs: list[str],
    asks_for: dict | None = None,
    is_reply: bool = False,
    since_days: int = 30,
) -> dict[str, Any]:
    """Detect CC-drop, participant/Reply-To shift, and ask escalation on a known thread.

    Subject-key fallback is strictly gated on `is_reply=True`, a non-generic normalized
    subject (`len >= 8` and at least two words), and a bounded recency window (`since_days`),
    so brand-new unrelated emails sharing common subjects never collide.
    """
    mb = (mailbox or "").strip().lower()
    root_mid = thread_root_key(refs)
    sk = (subject_key_text or "").strip().lower()
    allow_subject_fallback = bool(is_reply and len(sk) >= 8 and len(sk.split()) >= 2)
    default: dict[str, Any] = {
        "known_thread": False,
        "thread_root_mid": root_mid,
        "initiated_by": "unknown",
        "prior_turn_count": 0,
        "cc_drop": False,
        "dropped_cc": [],
        "participant_shift": False,
        "shift_detail": "",
        "ask_escalation": False,
        "new_asks": [],
        "prior_asks": [],
        "reasons": [],
    }
    if not mb or store is None or not hasattr(store, "db"):
        return default
    if not root_mid and not allow_subject_fallback:
        return default

    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return default

            row = None
            if root_mid:
                cur.execute(
                    """SELECT thread_root_mid, initiated_by, participants, cc_addrs,
                              reply_to_domains, last_asks, turn_count
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND thread_root_mid = %s""",
                    (mb, root_mid),
                )
                row = cur.fetchone()
            if row is None and allow_subject_fallback:
                cur.execute(
                    """SELECT thread_root_mid, initiated_by, participants, cc_addrs,
                              reply_to_domains, last_asks, turn_count
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND subject_key = %s
                      AND last_turn_at >= now() - (%s || ' days')::interval
                    ORDER BY last_turn_at DESC
                    LIMIT 1""",
                    (mb, sk, max(1, int(since_days))),
                )
                row = cur.fetchone()

            if not row:
                return default

            (
                found_root, initiated_by, prior_participants_raw, prior_cc_raw,
                prior_rt_raw, prior_asks_raw, prior_turn_count,
            ) = _row_values(row)

            prior_participants = [
                str(p).strip().lower() for p in (prior_participants_raw or ()) if p and str(p).strip()
            ]
            prior_cc = [
                str(c).strip().lower() for c in (prior_cc_raw or ()) if c and str(c).strip()
            ]
            prior_rt_doms = {
                _reg_domain(str(d)) for d in (prior_rt_raw or ()) if d and _reg_domain(str(d))
            }
            prior_part_doms = {
                _reg_domain(p) for p in prior_participants if _reg_domain(p)
            }
            prior_asks = {
                str(a).strip().lower() for a in (prior_asks_raw or ()) if a and str(a).strip()
            }

            curr_from_addr = (from_addr or "").strip().lower()
            curr_from_reg = _reg_domain(from_domain or curr_from_addr)
            curr_rt_reg = _reg_domain(reply_to_domain)
            curr_cc = [
                str(c).strip().lower() for c in (cc_addrs or ()) if c and str(c).strip()
            ]

            reasons: list[str] = []

            # 1. CC-drop: prior CCs non-empty, current CCs empty, external sender
            cc_drop = False
            dropped_cc: list[str] = []
            if prior_cc and not curr_cc and curr_from_addr != mb:
                cc_drop = True
                dropped_cc = list(prior_cc)
                preview = ", ".join(dropped_cc[:3])
                reasons.append(f"CC-deelnemers weggevallen ({preview})")

            # 2. Participant / Reply-To domain shift
            participant_shift = False
            shift_parts: list[str] = []
            if prior_participants:
                if (
                    curr_rt_reg
                    and curr_rt_reg != curr_from_reg
                    and curr_rt_reg not in prior_rt_doms
                    and curr_rt_reg not in prior_part_doms
                ):
                    participant_shift = True
                    shift_parts.append(
                        f"nieuw Reply-To domein {curr_rt_reg} (afzender {curr_from_reg or 'onbekend'})"
                    )
                if curr_from_reg and prior_part_doms and curr_from_reg not in prior_part_doms:
                    participant_shift = True
                    shift_parts.append(f"nieuw afzenderdomein {curr_from_reg} in bestaande thread")
            shift_detail = "; ".join(shift_parts)
            if participant_shift:
                reasons.append(shift_detail)

            # 3. Ask escalation
            new_asks: list[str] = []
            if isinstance(asks_for, dict):
                for ask_key in ESCALATION_ASKS:
                    if bool(asks_for.get(ask_key)) and ask_key not in prior_asks:
                        new_asks.append(ask_key)
            ask_escalation = bool(new_asks)
            if ask_escalation:
                reasons.append(f"nieuwe risicovraag in bestaande thread ({', '.join(new_asks)})")

            return {
                "known_thread": True,
                "thread_root_mid": str(found_root),
                "initiated_by": str(initiated_by or "unknown"),
                "prior_turn_count": int(prior_turn_count or 0),
                "cc_drop": cc_drop,
                "dropped_cc": dropped_cc,
                "participant_shift": participant_shift,
                "shift_detail": shift_detail,
                "ask_escalation": ask_escalation,
                "new_asks": new_asks,
                "prior_asks": sorted(prior_asks),
                "reasons": reasons,
            }
    except Exception:
        _safe_rollback(store.db)
        return default


def record_thread_turn(
    store,
    mailbox: str,
    *,
    message_id: str,
    refs: list[str],
    subject_key_text: str,
    from_addr: str,
    reply_to_domain: str,
    cc_addrs: list[str],
    asks_for: dict | None = None,
    initiated_by: str = "external",
) -> None:
    """Fail-open upsert of a conversation turn into dokimasia.thread_state."""
    mb = (mailbox or "").strip().lower()
    root_mid = thread_root_key(refs, message_id=message_id, subject_key_text=subject_key_text)
    if not mb or not root_mid or store is None or not hasattr(store, "db"):
        return

    init_val = initiated_by if initiated_by in ("user_sent", "external", "unknown") else "external"
    sk = (subject_key_text or "").strip().lower()
    addr_norm = (from_addr or "").strip().lower()
    rt_dom = _reg_domain(reply_to_domain)
    cc_clean = sorted({
        str(c).strip().lower() for c in (cc_addrs or ()) if c and str(c).strip()
    })[:MAX_ARRAY_ITEMS]
    part_in = [p for p in ([addr_norm] + cc_clean) if p]
    rt_in = [rt_dom] if rt_dom else []
    asks_in = (
        [str(k).strip().lower() for k, v in sorted(asks_for.items()) if v and str(k).strip()]
        if isinstance(asks_for, dict) else []
    )

    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return

            cur.execute(
                """SELECT subject_key, initiated_by, participants, cc_addrs,
                          reply_to_domains, last_asks, turn_count
                FROM dokimasia.thread_state
                WHERE mailbox = %s AND thread_root_mid = %s""",
                (mb, root_mid),
            )
            existing = cur.fetchone()
            if existing:
                (
                    ex_sk, ex_init, ex_parts, ex_cc, ex_rt, ex_asks, ex_turns,
                ) = _row_values(existing)
                merged_sk = str(ex_sk or "") or sk
                merged_init = str(ex_init) if ex_init in ("user_sent", "external") else init_val
                merged_parts = _merge_bounded(ex_parts, part_in)
                merged_cc = cc_clean if cc_clean else list(ex_cc or ())
                merged_rt = _merge_bounded(ex_rt, rt_in)
                merged_asks = _merge_bounded(ex_asks, asks_in)
                new_turns = int(ex_turns or 0) + 1
                cur.execute(
                    """UPDATE dokimasia.thread_state
                       SET subject_key = %s,
                           initiated_by = %s,
                           participants = %s,
                           cc_addrs = %s,
                           reply_to_domains = %s,
                           last_asks = %s,
                           turn_count = %s,
                           last_turn_at = now(),
                           updated_at = now()
                       WHERE mailbox = %s AND thread_root_mid = %s""",
                    (
                        merged_sk, merged_init, merged_parts, merged_cc,
                        merged_rt, merged_asks, new_turns, mb, root_mid,
                    ),
                )
            else:
                cur.execute(
                    """INSERT INTO dokimasia.thread_state
                           (mailbox, thread_root_mid, subject_key, initiated_by,
                            participants, cc_addrs, reply_to_domains, last_asks,
                            turn_count, last_turn_at, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, now(), now())""",
                    (
                        mb, root_mid, sk, init_val,
                        _merge_bounded((), part_in),
                        cc_clean,
                        _merge_bounded((), rt_in),
                        _merge_bounded((), asks_in),
                    ),
                )
            _safe_commit(store.db)
    except Exception:
        _safe_rollback(store.db)


def _display_name_from_evidence(ev_raw: Any) -> str:
    if isinstance(ev_raw, dict):
        ev = ev_raw
    elif isinstance(ev_raw, str) and ev_raw.strip().startswith("{"):
        try:
            ev = json.loads(ev_raw)
        except ValueError:
            return ""
    else:
        return ""
    for cand in (
        ev.get("display_name"),
        ev.get("sender_name"),
        (ev.get("facts") or {}).get("display_name") if isinstance(ev.get("facts"), dict) else None,
    ):
        if isinstance(cand, str) and cand.strip():
            return cand.strip()
    return ""


def refresh_contact_identity_graph(conn, *, mailbox: str | None = None) -> dict[str, Any]:
    """Fail-open refresh of dokimasia.contact_identity_graph from contact + safe mail rows."""
    if conn is None:
        return {"status": "tabel_ontbreekt", "updated": 0}
    mb_filter = (mailbox or "").strip().lower() or None
    now = datetime.now(timezone.utc)
    try:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL "
                "AND to_regclass('dokimasia.contact') IS NOT NULL"
            )
            if not _row_values(cur.fetchone())[0]:
                return {"status": "tabel_ontbreekt", "updated": 0}

            mail_meta: dict[tuple[str, str], tuple[str, str]] = {}
            cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL")
            if _row_values(cur.fetchone())[0]:
                cur.execute(
                    """SELECT EXISTS (
                           SELECT 1 FROM pg_catalog.pg_attribute
                           WHERE attrelid = to_regclass('dokimasia.mail')
                             AND attname = 'display_name'
                             AND NOT attisdropped
                       )"""
                )
                has_dn_col = bool(_row_values(cur.fetchone())[0])
                dn_expr = "display_name" if has_dn_col else "NULL::text AS display_name"
                if mb_filter:
                    cur.execute(
                        f"""SELECT DISTINCT ON (lower(btrim(mailbox)), lower(btrim(from_addr)))
                               lower(btrim(mailbox)), lower(btrim(from_addr)),
                               {dn_expr}, from_domain, decision_evidence
                           FROM dokimasia.mail
                           WHERE verdict = 'safe'
                             AND lower(btrim(mailbox)) = %s
                             AND from_addr IS NOT NULL AND btrim(from_addr) <> ''
                           ORDER BY lower(btrim(mailbox)), lower(btrim(from_addr)), first_seen DESC""",
                        (mb_filter,),
                    )
                else:
                    cur.execute(
                        f"""SELECT DISTINCT ON (lower(btrim(mailbox)), lower(btrim(from_addr)))
                               lower(btrim(mailbox)), lower(btrim(from_addr)),
                               {dn_expr}, from_domain, decision_evidence
                           FROM dokimasia.mail
                           WHERE verdict = 'safe'
                             AND mailbox IS NOT NULL AND btrim(mailbox) <> ''
                             AND from_addr IS NOT NULL AND btrim(from_addr) <> ''
                           ORDER BY lower(btrim(mailbox)), lower(btrim(from_addr)), first_seen DESC"""
                    )
                for mrow in cur.fetchall():
                    m_mb, m_addr, m_dn, m_dom, m_ev = _row_values(mrow)
                    raw_dn = str(m_dn or "").strip() or _display_name_from_evidence(m_ev)
                    dn_norm = normalize_display_name(raw_dn)
                    dom_norm = str(m_dom or "").strip().lower()
                    mail_meta[(str(m_mb), str(m_addr))] = (dn_norm, dom_norm)

            if mb_filter:
                cur.execute(
                    """SELECT lower(btrim(mailbox)), lower(btrim(addr)), dom,
                              COALESCE(in_n, 0)::int, COALESCE(out_n, 0)::int,
                              first_seen, last_seen
                       FROM dokimasia.contact
                       WHERE COALESCE(in_junk, 0) = 0
                         AND lower(btrim(mailbox)) = %s
                         AND addr IS NOT NULL AND btrim(addr) <> ''""",
                    (mb_filter,),
                )
            else:
                cur.execute(
                    """SELECT lower(btrim(mailbox)), lower(btrim(addr)), dom,
                              COALESCE(in_n, 0)::int, COALESCE(out_n, 0)::int,
                              first_seen, last_seen
                       FROM dokimasia.contact
                       WHERE COALESCE(in_junk, 0) = 0
                         AND mailbox IS NOT NULL AND btrim(mailbox) <> ''
                         AND addr IS NOT NULL AND btrim(addr) <> ''"""
                )
            contacts = cur.fetchall()

            updated = 0
            seen_mailboxes: set[str] = set()
            for crow in contacts:
                c_mb, c_addr, c_dom, in_n, out_n, first_seen, last_seen = _row_values(crow)
                mb_val = str(c_mb)
                addr_val = str(c_addr)
                if not mb_val or not addr_val:
                    continue
                dn_norm, mail_dom = mail_meta.get((mb_val, addr_val), ("", ""))
                reg_dom = _reg_domain(mail_dom or str(c_dom or "") or addr_val)
                tier = compute_maturity_tier(
                    in_n=int(in_n or 0),
                    out_n=int(out_n or 0),
                    first_seen=first_seen,
                    last_seen=last_seen,
                    now=now,
                )
                cur.execute(
                    """INSERT INTO dokimasia.contact_identity_graph
                           (mailbox, addr, display_name_norm, registrable_domain,
                            in_n, out_n, first_seen, last_seen, maturity_tier, updated_at)
                       VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox, addr) DO UPDATE SET
                           display_name_norm = CASE
                               WHEN EXCLUDED.display_name_norm <> '' THEN EXCLUDED.display_name_norm
                               ELSE dokimasia.contact_identity_graph.display_name_norm
                           END,
                           registrable_domain = CASE
                               WHEN EXCLUDED.registrable_domain <> '' THEN EXCLUDED.registrable_domain
                               ELSE dokimasia.contact_identity_graph.registrable_domain
                           END,
                           in_n = EXCLUDED.in_n,
                           out_n = EXCLUDED.out_n,
                           first_seen = EXCLUDED.first_seen,
                           last_seen = EXCLUDED.last_seen,
                           maturity_tier = EXCLUDED.maturity_tier,
                           updated_at = now()""",
                    (
                        mb_val, addr_val, dn_norm, reg_dom,
                        int(in_n or 0), int(out_n or 0),
                        first_seen, last_seen, tier,
                    ),
                )
                updated += 1
                seen_mailboxes.add(mb_val)

            _safe_commit(conn)
            return {"status": "ok", "updated": updated, "mailboxes": sorted(seen_mailboxes)}
    except Exception:
        _safe_rollback(conn)
        return {"status": "error", "updated": 0}
