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

from . import baseline, features, i18n, public_suffix, tone

MAX_ARRAY_ITEMS = 20
MAX_WEIGHT_ITEMS = 32
DECAY_HALF_LIFE_DAYS = 90.0
MAX_VENDOR_DOMAINS = 200
DORMANT_DAYS = 90
MATURE_TWO_WAY_DAYS = 14
MATURE_TWO_WAY_MIN_OUT = 2
MATURE_TWO_WAY_MIN_TOTAL = 4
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


def _effective_lang(lang: str | None = None) -> str:
    """Resolve active language via i18n when explicitly configured, preserving NL fallback for unconfigured callers."""
    if lang is not None:
        return i18n.normalize_language(lang)
    req_var = getattr(i18n, "_REQUEST_LANG", None)
    req_val = req_var.get() if req_var is not None else None
    if req_val is not None:
        return i18n.normalize_language(req_val)
    from . import instance as _instance
    if _instance.has_explicit_instance():
        return i18n.active_language()
    return "nl"


def _tr(key: str, *, lang: str | None = None, **kwargs: Any) -> str:
    return i18n.t(key, lang=_effective_lang(lang), **kwargs)


def _row_values(row: Any) -> tuple[Any, ...]:
    if isinstance(row, dict):
        return tuple(row.values())
    return tuple(row)


def _json_dict(raw: Any) -> dict[str, Any]:
    if isinstance(raw, dict):
        return dict(raw)
    if isinstance(raw, str) and raw.strip().startswith("{"):
        try:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                return parsed
        except ValueError:
            return {}
    return {}


def _table_has_column(cur, regclass: str, column: str) -> bool:
    cur.execute(
        """SELECT EXISTS (
               SELECT 1 FROM pg_catalog.pg_attribute
               WHERE attrelid = to_regclass(%s)
                 AND attname = %s
                 AND NOT attisdropped
           )""",
        (regclass, column),
    )
    row = cur.fetchone()
    return bool(row and _row_values(row)[0])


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


def decay_weights(
    weights: dict[str, Any] | None,
    elapsed_days: float,
    *,
    half_life_days: float = DECAY_HALF_LIFE_DAYS,
) -> dict[str, float]:
    """Exponentially decay a `{key: weight}` mapping by `0.5 ** (elapsed_days / half_life_days)`."""
    if not isinstance(weights, dict) or not weights:
        return {}
    days = max(0.0, float(elapsed_days or 0.0))
    hl = float(half_life_days or DECAY_HALF_LIFE_DAYS)
    factor = (0.5 ** (days / hl)) if (days > 0.0 and hl > 0.0) else 1.0
    out: dict[str, float] = {}
    for raw_k, raw_v in weights.items():
        key = str(raw_k or "").strip()
        if not key:
            continue
        try:
            val = float(raw_v) * factor
        except (TypeError, ValueError):
            continue
        if val > 1e-6:
            out[key] = round(val, 6)
    return out


def update_decayed_weights(
    existing: dict[str, Any] | None,
    incoming: Iterable[str] | dict[str, float] | None,
    *,
    elapsed_days: float = 0.0,
    boost: float = 1.0,
    limit: int = MAX_WEIGHT_ITEMS,
    half_life_days: float = DECAY_HALF_LIFE_DAYS,
) -> dict[str, float]:
    """Decay existing weights, add boosted incoming items, and retain the top `limit` entries."""
    merged = decay_weights(existing, elapsed_days, half_life_days=half_life_days)
    inc_boost = max(0.0, float(boost))
    if isinstance(incoming, dict):
        for raw_k, raw_v in incoming.items():
            key = str(raw_k or "").strip()
            if not key:
                continue
            try:
                delta = float(raw_v) * inc_boost
            except (TypeError, ValueError):
                continue
            if delta > 0.0:
                merged[key] = round(merged.get(key, 0.0) + delta, 6)
    elif incoming is not None:
        items = [incoming] if isinstance(incoming, str) else list(incoming)
        for raw in items:
            key = str(raw or "").strip()
            if key and inc_boost > 0.0:
                merged[key] = round(merged.get(key, 0.0) + inc_boost, 6)
    cap = max(1, int(limit or MAX_WEIGHT_ITEMS))
    ranked = sorted(merged.items(), key=lambda kv: (-kv[1], kv[0]))[:cap]
    return {k: v for k, v in ranked}


def project_top_keys(weights: dict[str, Any] | None, limit: int = MAX_ARRAY_ITEMS) -> list[str]:
    """Materialize the top `limit` keys from a decayed weight dict for legacy `text[]` columns."""
    if not isinstance(weights, dict) or not weights:
        return []
    pairs: list[tuple[str, float]] = []
    for raw_k, raw_v in weights.items():
        key = str(raw_k or "").strip()
        if not key:
            continue
        try:
            val = float(raw_v)
        except (TypeError, ValueError):
            continue
        if val > 0.0:
            pairs.append((key, val))
    pairs.sort(key=lambda kv: (-kv[1], kv[0]))
    return [k for k, _ in pairs[:max(0, int(limit))]]


def _seed_weights(weights: dict[str, Any] | None, legacy_items: Iterable[str] | None) -> dict[str, float]:
    parsed = _json_dict(weights)
    if parsed:
        out: dict[str, float] = {}
        for k, v in parsed.items():
            key = str(k or "").strip()
            if not key:
                continue
            try:
                vf = float(v)
            except (TypeError, ValueError):
                continue
            if vf > 0.0:
                out[key] = vf
        if out:
            return out
    return {
        str(item).strip(): 1.0
        for item in (legacy_items or ())
        if item and str(item).strip()
    }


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


MATURE_COLD_INBOUND_MIN_THREADS = 2
VALID_RELATIONSHIP_ORIGINS = frozenset({"unknown", "user_initiated", "cold_inbound"})
VALID_PRETEXT_FLAGS = frozenset({"claimed_prior_encounter", "cold_personal_intro"})


def compute_maturity_tier(*, in_n: int, out_n: int, first_seen=None,
                          last_seen=None, now=None,
                          relationship_origin: str = "unknown",
                          distinct_threads_n: int | None = None) -> str:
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
        if (
            out_cnt >= MATURE_TWO_WAY_MIN_OUT
            and (in_cnt + out_cnt) >= MATURE_TWO_WAY_MIN_TOTAL
            and first_dt is not None
            and (now_dt - first_dt).days >= MATURE_TWO_WAY_DAYS
        ):
            origin_norm = str(relationship_origin or "unknown").strip().lower()
            if (
                origin_norm == "cold_inbound"
                and distinct_threads_n is not None
                and int(distinct_threads_n) < MATURE_COLD_INBOUND_MIN_THREADS
            ):
                return "fresh_two_way"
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
        "mailer_family": features.extract_mailer_family(msg),
    }


def evaluate_style_drift(
    prior: dict[str, Any] | None,
    feats: dict[str, Any],
    *,
    established: bool,
    ui_lang: str | None = None,
) -> dict[str, Any]:
    """Pure comparison of current style features against a stored sender_style_profile."""
    known_links = {
        str(d).strip().lower()
        for d in ((prior or {}).get("typical_link_domains") or ())
        if d and str(d).strip()
    }
    for d in _json_dict((prior or {}).get("link_domain_weights")).keys():
        if d and str(d).strip():
            known_links.add(str(d).strip().lower())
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
    lang_counts = _json_dict(prior.get("lang_counts"))
    if curr_lang and lang_counts:
        total_lang = sum(int(v or 0) for v in lang_counts.values())
        dom_lang, dom_n = max(
            ((str(k), int(v or 0)) for k, v in lang_counts.items()),
            key=lambda kv: (kv[1], kv[0]),
        )
        if dom_n >= MIN_LANG_SAMPLES and total_lang > 0 and (dom_n / total_lang) >= DOMINANT_LANG_SHARE and curr_lang != dom_lang:
            reasons.append(_tr("tone.lang_shift", lang=ui_lang, prev=dom_lang, count=dom_n, curr=curr_lang))

    # 2. Dominant formality flip (formal <-> informal, sample_n >= 4, prior not mixed/unknown)
    prior_form = str(prior.get("formality") or "unknown").lower()
    curr_form = str(feats.get("formality") or "unknown").lower()
    if (
        sample_n >= MIN_FORMALITY_SAMPLES
        and prior_form in ("formal", "informal")
        and curr_form in ("formal", "informal")
        and curr_form != prior_form
    ):
        reasons.append(_tr("conv.formality_shift", lang=ui_lang, prev=prior_form, curr=curr_form))

    # 3. Signature phone swap (prior has >= 2 samples & hashed phone, current has hashed phone, disjoint)
    prior_phones = {str(h) for h in (prior.get("sig_phone_hashes") or ()) if h}
    curr_phones = {str(h) for h in (feats.get("sig_phone_hashes") or ()) if h}
    if sample_n >= 2 and prior_phones and curr_phones and prior_phones.isdisjoint(curr_phones):
        reasons.append(_tr("conv.sig_phone_swap", lang=ui_lang))

    # 4. Dual infrastructure shift: BOTH dkim_selector and relay_domain unseen when prior had both
    prior_sels = {str(s).lower() for s in (prior.get("dkim_selectors") or ()) if s}
    prior_sels.update(str(s).lower() for s in _json_dict(prior.get("dkim_selector_weights")).keys() if s)
    prior_relays = {str(r).lower() for r in (prior.get("relay_domains") or ()) if r}
    prior_relays.update(str(r).lower() for r in _json_dict(prior.get("relay_domain_weights")).keys() if r)
    curr_sel = str(feats.get("dkim_selector") or "").lower()
    curr_relay = str(feats.get("relay_domain") or "").lower()
    if prior_sels and prior_relays and curr_sel and curr_relay:
        if curr_sel not in prior_sels and curr_relay not in prior_relays:
            reasons.append(_tr("conv.unknown_infra_sel", lang=ui_lang, sel=curr_sel, relay=curr_relay))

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
        "relationship_origin": "unknown",
        "distinct_threads_n": 0,
        "display_name_norm": dn_norm,
        "sender_display_name_norm": "",
        "sender_in_junk": 0,
        "sender_human_blocked": False,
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
            sender_dn_norm = ""
            rel_origin = "unknown"
            distinct_threads_n = 0
            if addr_norm:
                has_origin = _table_has_column(cur, "dokimasia.contact_identity_graph", "relationship_origin")
                if has_origin:
                    cur.execute(
                        """SELECT maturity_tier, COALESCE(display_name_norm, ''),
                                  COALESCE(relationship_origin, 'unknown'),
                                  COALESCE(distinct_threads_n, 0)
                        FROM dokimasia.contact_identity_graph
                        WHERE mailbox = %s AND addr = %s""",
                        (mb, addr_norm),
                    )
                else:
                    cur.execute(
                        """SELECT maturity_tier, COALESCE(display_name_norm, '')
                        FROM dokimasia.contact_identity_graph
                        WHERE mailbox = %s AND addr = %s""",
                        (mb, addr_norm),
                    )
                row = cur.fetchone()
                if row:
                    rvals = _row_values(row)
                    tier = str(rvals[0] or "cold")
                    if len(rvals) > 1:
                        sender_dn_norm = str(rvals[1] or "").strip().lower()
                    if has_origin and len(rvals) >= 4:
                        cand_origin = str(rvals[2] or "unknown").strip().lower()
                        rel_origin = cand_origin if cand_origin in VALID_RELATIONSHIP_ORIGINS else "unknown"
                        distinct_threads_n = max(0, int(rvals[3] or 0))
                        if (
                            tier == "mature_two_way"
                            and rel_origin == "cold_inbound"
                            and distinct_threads_n < MATURE_COLD_INBOUND_MIN_THREADS
                        ):
                            tier = "fresh_two_way"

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
                if dom and not baseline.is_shared_mailbox_domain(dom):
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
            sender_in_junk = 0
            sender_human_blocked = False
            if reg_dom or addr_norm:
                cur.execute("SELECT to_regclass('dokimasia.contact') IS NOT NULL")
                if _row_values(cur.fetchone())[0]:
                    if reg_dom:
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
                    if addr_norm:
                        cur.execute(
                            """SELECT COALESCE(SUM(in_junk), 0),
                                      COALESCE(BOOL_OR(kind = %s AND kind_source = 'human'), FALSE)
                            FROM dokimasia.contact
                            WHERE lower(btrim(mailbox)) = %s
                              AND lower(btrim(addr)) = %s""",
                            (baseline.HUMAN_BLOCK_KIND, mb, addr_norm),
                        )
                        sjrow = cur.fetchone()
                        if sjrow:
                            sjvals = _row_values(sjrow)
                            sender_in_junk = int(sjvals[0] or 0)
                            if len(sjvals) > 1:
                                sender_human_blocked = bool(sjvals[1])

            return {
                "maturity_tier": tier,
                "relationship_origin": rel_origin,
                "distinct_threads_n": distinct_threads_n,
                "display_name_norm": dn_norm,
                "sender_display_name_norm": sender_dn_norm,
                "sender_in_junk": sender_in_junk,
                "sender_human_blocked": sender_human_blocked,
                "display_name_collisions": collisions,
                "personal_vendor_domains": tuple(vendors),
                "sender_domain_stats": sender_domain_stats,
            }
    except Exception:
        _safe_rollback(store.db)
        return default


def _has_sensitive_ask(asks_for: dict | None) -> bool:
    return bool(isinstance(asks_for, dict) and any(bool(asks_for.get(k)) for k in ESCALATION_ASKS))


def _is_domain_style_eligible(registrable_domain: str) -> bool:
    dom = _reg_domain(registrable_domain)
    if not dom:
        return False
    if features.is_apple_private_relay(registrable_domain) or features.is_apple_private_relay(dom):
        return False
    if dom in features.FREEMAIL or dom in tone.CONSUMER_DOMAINS:
        return False
    if baseline.is_shared_mailbox_domain(dom):
        return False
    return True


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
    asks_for: dict | None = None,
    intent: str = "",
    established: bool = False,
    dry_run: bool = False,
    feats_override: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Compare message style/infra against dokimasia.sender_style_profile and optionally update it."""
    mb = (mailbox or "").strip().lower()
    addr_norm = (addr or "").strip().lower()
    feats = (
        dict(feats_override)
        if isinstance(feats_override, dict)
        else extract_style_features(msg, body, links or [], attachments or [], facts=facts, mailbox=mb)
    )
    base: dict[str, Any] = {
        "drifted": False,
        "reasons": [],
        "summary": "",
        "known_link_domains": set(),
        "sample_n": 0,
        "features": feats,
        "prior_profile": None,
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

            has_v2 = _table_has_column(cur, "dokimasia.sender_style_profile", "last_decay_at")
            if has_v2:
                cur.execute(
                    """SELECT primary_lang, lang_counts, formality, greeting_tokens,
                              sig_phone_hashes, typical_link_domains, typical_attach_types,
                              send_hours, dkim_domains, dkim_selectors, relay_domains, sample_n,
                              ask_counts, intent_counts, mailer_families,
                              link_domain_weights, attach_type_weights,
                              dkim_selector_weights, relay_domain_weights,
                              greeting_weights, last_decay_at, updated_at
                    FROM dokimasia.sender_style_profile
                    WHERE mailbox = %s AND addr = %s""",
                    (mb, addr_norm),
                )
            else:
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
                vals = _row_values(row)
                (
                    p_lang, lang_counts, formality, greetings, phones,
                    link_doms, attach_types, send_hours, dkim_doms,
                    dkim_sels, relay_doms, sample_n,
                ) = vals[:12]
                if has_v2 and len(vals) >= 22:
                    (
                        ask_counts, intent_counts, mailer_families,
                        link_w, attach_w, sel_w, relay_w, greet_w,
                        last_decay_at, updated_at,
                    ) = vals[12:22]
                else:
                    ask_counts = intent_counts = mailer_families = {}
                    link_w = attach_w = sel_w = relay_w = greet_w = {}
                    last_decay_at = updated_at = None
                prior = {
                    "primary_lang": str(p_lang or ""),
                    "lang_counts": _json_dict(lang_counts),
                    "formality": str(formality or "unknown"),
                    "greeting_tokens": list(greetings or ()),
                    "sig_phone_hashes": list(phones or ()),
                    "typical_link_domains": list(link_doms or ()),
                    "typical_attach_types": list(attach_types or ()),
                    "send_hours": _json_dict(send_hours),
                    "dkim_domains": list(dkim_doms or ()),
                    "dkim_selectors": list(dkim_sels or ()),
                    "relay_domains": list(relay_doms or ()),
                    "sample_n": int(sample_n or 0),
                    "ask_counts": _json_dict(ask_counts),
                    "intent_counts": _json_dict(intent_counts),
                    "mailer_families": _json_dict(mailer_families),
                    "link_domain_weights": _json_dict(link_w),
                    "attach_type_weights": _json_dict(attach_w),
                    "dkim_selector_weights": _json_dict(sel_w),
                    "relay_domain_weights": _json_dict(relay_w),
                    "greeting_weights": _json_dict(greet_w),
                    "last_decay_at": last_decay_at,
                    "updated_at": updated_at,
                }

            result = evaluate_style_drift(prior, feats, established=established)
            result["prior_profile"] = prior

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

                ref_dt = _to_utc_dt((prior or {}).get("last_decay_at") or (prior or {}).get("updated_at"))
                elapsed_days = (
                    max(0.0, (datetime.now(timezone.utc) - ref_dt).total_seconds() / 86400.0)
                    if ref_dt is not None else 0.0
                )

                new_greeting_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("greeting_weights"), (prior or {}).get("greeting_tokens")),
                    [feats["greeting_token"]] if feats.get("greeting_token") else [],
                    elapsed_days=elapsed_days,
                )
                new_link_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("link_domain_weights"), (prior or {}).get("typical_link_domains")),
                    feats.get("link_domains") or [],
                    elapsed_days=elapsed_days,
                )
                new_attach_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("attach_type_weights"), (prior or {}).get("typical_attach_types")),
                    feats.get("attach_types") or [],
                    elapsed_days=elapsed_days,
                )
                new_sel_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("dkim_selector_weights"), (prior or {}).get("dkim_selectors")),
                    [feats["dkim_selector"]] if feats.get("dkim_selector") else [],
                    elapsed_days=elapsed_days,
                )
                new_relay_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("relay_domain_weights"), (prior or {}).get("relay_domains")),
                    [feats["relay_domain"]] if feats.get("relay_domain") else [],
                    elapsed_days=elapsed_days,
                )

                new_greetings = project_top_keys(new_greeting_w, limit=MAX_ARRAY_ITEMS)
                new_phones = _merge_bounded(
                    (prior or {}).get("sig_phone_hashes"),
                    feats.get("sig_phone_hashes"),
                )
                new_links = project_top_keys(new_link_w, limit=MAX_ARRAY_ITEMS)
                new_attaches = project_top_keys(new_attach_w, limit=MAX_ARRAY_ITEMS)
                new_hours = dict((prior or {}).get("send_hours") or {})
                if feats.get("utc_hour") is not None:
                    hk = str(int(feats["utc_hour"]))
                    new_hours[hk] = int(new_hours.get(hk) or 0) + 1
                new_dkim_doms = _merge_bounded(
                    (prior or {}).get("dkim_domains"),
                    [feats["dkim_domain"]] if feats.get("dkim_domain") else [],
                )
                new_dkim_sels = project_top_keys(new_sel_w, limit=MAX_ARRAY_ITEMS)
                new_relays = project_top_keys(new_relay_w, limit=MAX_ARRAY_ITEMS)

                new_ask_counts = dict((prior or {}).get("ask_counts") or {})
                if isinstance(asks_for, dict):
                    for ak, av in asks_for.items():
                        if av and str(ak).strip():
                            akey = str(ak).strip().lower()
                            new_ask_counts[akey] = int(new_ask_counts.get(akey) or 0) + 1

                new_intent_counts = dict((prior or {}).get("intent_counts") or {})
                intent_norm = str(intent or "").strip().lower()
                if intent_norm and intent_norm not in ("-", "unknown"):
                    new_intent_counts[intent_norm] = int(new_intent_counts.get(intent_norm) or 0) + 1

                new_mailer_families = dict((prior or {}).get("mailer_families") or {})
                mf = str(feats.get("mailer_family") or "").strip().lower()
                if mf and mf != "unknown":
                    new_mailer_families[mf] = int(new_mailer_families.get(mf) or 0) + 1

                new_sample_n = prior_n + 1

                if has_v2:
                    cur.execute(
                        """INSERT INTO dokimasia.sender_style_profile
                               (mailbox, addr, primary_lang, lang_counts, formality,
                                greeting_tokens, sig_phone_hashes, typical_link_domains,
                                typical_attach_types, send_hours, dkim_domains,
                                dkim_selectors, relay_domains, sample_n,
                                ask_counts, intent_counts, mailer_families,
                                link_domain_weights, attach_type_weights,
                                dkim_selector_weights, relay_domain_weights,
                                greeting_weights, last_decay_at, updated_at)
                           VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s,
                                   %s::jsonb, %s::jsonb, %s::jsonb,
                                   %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, now(), now())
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
                               ask_counts = EXCLUDED.ask_counts,
                               intent_counts = EXCLUDED.intent_counts,
                               mailer_families = EXCLUDED.mailer_families,
                               link_domain_weights = EXCLUDED.link_domain_weights,
                               attach_type_weights = EXCLUDED.attach_type_weights,
                               dkim_selector_weights = EXCLUDED.dkim_selector_weights,
                               relay_domain_weights = EXCLUDED.relay_domain_weights,
                               greeting_weights = EXCLUDED.greeting_weights,
                               last_decay_at = now(),
                               updated_at = now()""",
                        (
                            mb, addr_norm, new_primary_lang,
                            json.dumps(new_lang_counts, sort_keys=True),
                            new_form, new_greetings, new_phones, new_links,
                            new_attaches, json.dumps(new_hours, sort_keys=True),
                            new_dkim_doms, new_dkim_sels, new_relays, new_sample_n,
                            json.dumps(new_ask_counts, sort_keys=True),
                            json.dumps(new_intent_counts, sort_keys=True),
                            json.dumps(new_mailer_families, sort_keys=True),
                            json.dumps(new_link_w, sort_keys=True),
                            json.dumps(new_attach_w, sort_keys=True),
                            json.dumps(new_sel_w, sort_keys=True),
                            json.dumps(new_relay_w, sort_keys=True),
                            json.dumps(new_greeting_w, sort_keys=True),
                        ),
                    )
                else:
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


def check_and_update_domain_style(
    store,
    mailbox: str,
    registrable_domain: str,
    feats: dict[str, Any],
    *,
    asks_for: dict | None = None,
    dmarc_pass: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Read and optionally update dokimasia.domain_style_profile for non-shared DMARC-passing domains."""
    mb = (mailbox or "").strip().lower()
    dom = _reg_domain(registrable_domain)
    base: dict[str, Any] = {
        "eligible": False,
        "updated": False,
        "sample_n": 0,
        "known_link_domains": set(),
        "prior_profile": None,
    }
    if (
        not mb
        or not dom
        or not _is_domain_style_eligible(registrable_domain)
        or store is None
        or not hasattr(store, "db")
    ):
        return base

    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.domain_style_profile') IS NOT NULL")
            reg = cur.fetchone()
            if not reg or not _row_values(reg)[0]:
                return base

            cur.execute(
                """SELECT typical_link_domains, link_domain_weights,
                          typical_attach_types, attach_type_weights,
                          dkim_selectors, dkim_selector_weights,
                          relay_domains, relay_domain_weights,
                          mailer_families, ask_counts, sample_n,
                          last_decay_at, updated_at
                FROM dokimasia.domain_style_profile
                WHERE mailbox = %s AND registrable_domain = %s""",
                (mb, dom),
            )
            row = cur.fetchone()
            prior: dict[str, Any] | None = None
            if row:
                (
                    link_doms, link_w, attach_types, attach_w,
                    dkim_sels, sel_w, relay_doms, relay_w,
                    mailer_families, ask_counts, sample_n,
                    last_decay_at, updated_at,
                ) = _row_values(row)
                prior = {
                    "registrable_domain": dom,
                    "typical_link_domains": list(link_doms or ()),
                    "link_domain_weights": _json_dict(link_w),
                    "typical_attach_types": list(attach_types or ()),
                    "attach_type_weights": _json_dict(attach_w),
                    "dkim_selectors": list(dkim_sels or ()),
                    "dkim_selector_weights": _json_dict(sel_w),
                    "relay_domains": list(relay_doms or ()),
                    "relay_domain_weights": _json_dict(relay_w),
                    "mailer_families": _json_dict(mailer_families),
                    "ask_counts": _json_dict(ask_counts),
                    "sample_n": int(sample_n or 0),
                    "last_decay_at": last_decay_at,
                    "updated_at": updated_at,
                }

            known_links = {
                str(d).strip().lower()
                for d in ((prior or {}).get("typical_link_domains") or ())
                if d and str(d).strip()
            }
            for d in _json_dict((prior or {}).get("link_domain_weights")).keys():
                if d and str(d).strip():
                    known_links.add(str(d).strip().lower())
            prior_n = int((prior or {}).get("sample_n") or 0)
            updated = False

            if dmarc_pass and not dry_run:
                ref_dt = _to_utc_dt((prior or {}).get("last_decay_at") or (prior or {}).get("updated_at"))
                elapsed_days = (
                    max(0.0, (datetime.now(timezone.utc) - ref_dt).total_seconds() / 86400.0)
                    if ref_dt is not None else 0.0
                )
                f = feats if isinstance(feats, dict) else {}
                new_link_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("link_domain_weights"), (prior or {}).get("typical_link_domains")),
                    f.get("link_domains") or [],
                    elapsed_days=elapsed_days,
                )
                new_attach_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("attach_type_weights"), (prior or {}).get("typical_attach_types")),
                    f.get("attach_types") or [],
                    elapsed_days=elapsed_days,
                )
                new_sel_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("dkim_selector_weights"), (prior or {}).get("dkim_selectors")),
                    [f["dkim_selector"]] if f.get("dkim_selector") else [],
                    elapsed_days=elapsed_days,
                )
                new_relay_w = update_decayed_weights(
                    _seed_weights((prior or {}).get("relay_domain_weights"), (prior or {}).get("relay_domains")),
                    [f["relay_domain"]] if f.get("relay_domain") else [],
                    elapsed_days=elapsed_days,
                )
                new_links = project_top_keys(new_link_w, limit=MAX_ARRAY_ITEMS)
                new_attaches = project_top_keys(new_attach_w, limit=MAX_ARRAY_ITEMS)
                new_sels = project_top_keys(new_sel_w, limit=MAX_ARRAY_ITEMS)
                new_relays = project_top_keys(new_relay_w, limit=MAX_ARRAY_ITEMS)

                new_mailer_families = dict((prior or {}).get("mailer_families") or {})
                mf = str(f.get("mailer_family") or "").strip().lower()
                if mf and mf != "unknown":
                    new_mailer_families[mf] = int(new_mailer_families.get(mf) or 0) + 1

                new_ask_counts = dict((prior or {}).get("ask_counts") or {})
                if isinstance(asks_for, dict):
                    for ak, av in asks_for.items():
                        if av and str(ak).strip():
                            akey = str(ak).strip().lower()
                            new_ask_counts[akey] = int(new_ask_counts.get(akey) or 0) + 1

                cur.execute(
                    """INSERT INTO dokimasia.domain_style_profile
                           (mailbox, registrable_domain,
                            typical_link_domains, link_domain_weights,
                            typical_attach_types, attach_type_weights,
                            dkim_selectors, dkim_selector_weights,
                            relay_domains, relay_domain_weights,
                            mailer_families, ask_counts, sample_n,
                            last_decay_at, updated_at)
                       VALUES (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s, %s::jsonb,
                               %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, now(), now())
                       ON CONFLICT (mailbox, registrable_domain) DO UPDATE SET
                           typical_link_domains = EXCLUDED.typical_link_domains,
                           link_domain_weights = EXCLUDED.link_domain_weights,
                           typical_attach_types = EXCLUDED.typical_attach_types,
                           attach_type_weights = EXCLUDED.attach_type_weights,
                           dkim_selectors = EXCLUDED.dkim_selectors,
                           dkim_selector_weights = EXCLUDED.dkim_selector_weights,
                           relay_domains = EXCLUDED.relay_domains,
                           relay_domain_weights = EXCLUDED.relay_domain_weights,
                           mailer_families = EXCLUDED.mailer_families,
                           ask_counts = EXCLUDED.ask_counts,
                           sample_n = EXCLUDED.sample_n,
                           last_decay_at = now(),
                           updated_at = now()""",
                    (
                        mb, dom,
                        new_links, json.dumps(new_link_w, sort_keys=True),
                        new_attaches, json.dumps(new_attach_w, sort_keys=True),
                        new_sels, json.dumps(new_sel_w, sort_keys=True),
                        new_relays, json.dumps(new_relay_w, sort_keys=True),
                        json.dumps(new_mailer_families, sort_keys=True),
                        json.dumps(new_ask_counts, sort_keys=True),
                        prior_n + 1,
                    ),
                )
                _safe_commit(store.db)
                updated = True

            return {
                "eligible": True,
                "updated": updated,
                "sample_n": prior_n,
                "known_link_domains": known_links,
                "prior_profile": prior,
            }
    except Exception:
        _safe_rollback(store.db)
        return base


def evaluate_composite_drift(
    prior_sender: dict[str, Any] | None,
    prior_domain: dict[str, Any] | None,
    feats: dict[str, Any],
    *,
    established: bool = False,
    thread_pivot: dict[str, Any] | None = None,
    trusted_link_hosts: Iterable[str] = (),
    sender_domain: str = "",
    is_bulk: bool = False,
    ui_lang: str | None = None,
) -> dict[str, Any]:
    """Score 6 weak behavioral cues; trigger composite drift only when >= 2 weak cues co-occur."""
    out: dict[str, Any] = {
        "weak_cues": [],
        "weak_count": 0,
        "composite_triggered": False,
        "summary": "",
    }
    if not established or not isinstance(feats, dict):
        return out

    ps = prior_sender if isinstance(prior_sender, dict) else {}
    pd = prior_domain if isinstance(prior_domain, dict) else {}
    s_n = int(ps.get("sample_n") or 0)
    d_n = int(pd.get("sample_n") or 0)
    weak_cues: list[str] = []

    # 1. Unusual send hour (skip bulk; requires >=6 prior observations, <16 active hours, +/-1h empty)
    if not is_bulk and feats.get("utc_hour") is not None:
        send_hours = _json_dict(ps.get("send_hours"))
        hour_counts: dict[int, int] = {}
        for k, v in send_hours.items():
            try:
                hi = int(k) % 24
                vc = int(v or 0)
            except (TypeError, ValueError):
                continue
            if vc > 0:
                hour_counts[hi] = hour_counts.get(hi, 0) + vc
        total_h = sum(hour_counts.values())
        if total_h >= 6 and len(hour_counts) < 16:
            h = int(feats["utc_hour"]) % 24
            if (
                hour_counts.get(h, 0) == 0
                and hour_counts.get((h - 1) % 24, 0) == 0
                and hour_counts.get((h + 1) % 24, 0) == 0
            ):
                weak_cues.append("unusual_send_hour")

    # 2. Mailer family shift against dominant historical mailer family (>=3 samples, >=75% share)
    curr_mf = str(feats.get("mailer_family") or "").strip().lower()
    if curr_mf and curr_mf != "unknown":
        s_mf = {
            str(k).strip().lower(): int(v or 0)
            for k, v in _json_dict(ps.get("mailer_families")).items()
            if str(k or "").strip().lower() not in ("", "unknown") and int(v or 0) > 0
        }
        d_mf = {
            str(k).strip().lower(): int(v or 0)
            for k, v in _json_dict(pd.get("mailer_families")).items()
            if str(k or "").strip().lower() not in ("", "unknown") and int(v or 0) > 0
        }
        mf_base = s_mf if sum(s_mf.values()) >= 3 else (d_mf if sum(d_mf.values()) >= 5 else {})
        if mf_base:
            total_mf = sum(mf_base.values())
            dom_mf, dom_cnt = max(mf_base.items(), key=lambda kv: (kv[1], kv[0]))
            if dom_cnt >= 3 and (dom_cnt / total_mf) >= 0.75 and mf_base.get(curr_mf, 0) == 0:
                weak_cues.append("mailer_family_shift")

    # 3. Greeting shift (skip bulk; requires >=4 sender samples and unfamiliar greeting opener)
    if not is_bulk and s_n >= 4:
        curr_greet = str(feats.get("greeting_token") or "").strip().lower()
        if curr_greet:
            gw = _json_dict(ps.get("greeting_weights"))
            known_greets = {str(g).strip().lower() for g in (ps.get("greeting_tokens") or ()) if g and str(g).strip()}
            known_greets.update(str(k).strip().lower() for k, v in gw.items() if k and float(v or 0.0) > 0.0)
            if known_greets and curr_greet not in known_greets:
                first_word = curr_greet.split()[0]
                known_openers = {g.split()[0] for g in known_greets if g.split()}
                consistent = len(known_greets) <= 5
                if gw:
                    vals = [float(v or 0.0) for v in gw.values() if float(v or 0.0) > 0.0]
                    tot_gw = sum(vals)
                    if tot_gw >= 3.0 and vals and (max(vals) / tot_gw) >= 0.50:
                        consistent = True
                if consistent and first_word not in known_openers:
                    weak_cues.append("greeting_shift")

    # 4. Novel attachment MIME type against sender + domain history
    curr_attaches = {str(a).strip().lower() for a in (feats.get("attach_types") or ()) if a and str(a).strip()}
    if curr_attaches and (s_n >= 3 or d_n >= 3):
        known_attaches = {str(a).strip().lower() for a in (ps.get("typical_attach_types") or ()) if a and str(a).strip()}
        known_attaches.update(str(k).strip().lower() for k, v in _json_dict(ps.get("attach_type_weights")).items() if k and float(v or 0.0) > 0.0)
        known_attaches.update(str(a).strip().lower() for a in (pd.get("typical_attach_types") or ()) if a and str(a).strip())
        known_attaches.update(str(k).strip().lower() for k, v in _json_dict(pd.get("attach_type_weights")).items() if k and float(v or 0.0) > 0.0)
        if (known_attaches and bool(curr_attaches - known_attaches)) or (not known_attaches and s_n >= 5):
            weak_cues.append("novel_attach_type")

    # 5. Novel external link domain (excluding own domain and trusted_link_hosts)
    curr_links = {str(d).strip().lower() for d in (feats.get("link_domains") or ()) if d and str(d).strip()}
    if curr_links and (s_n >= 3 or d_n >= 3):
        own_reg = _reg_domain(sender_domain)
        trusted_set: set[str] = set()
        for h in (trusted_link_hosts or ()):
            hc = str(h or "").strip().lower().rstrip(".")
            if hc:
                trusted_set.add(hc)
                reg_h = _reg_domain(hc)
                if reg_h:
                    trusted_set.add(reg_h)
        ext_links = {
            d for d in curr_links
            if d and d != own_reg and d not in trusted_set and _reg_domain(d) not in trusted_set
        }
        if ext_links:
            known_links = {str(d).strip().lower() for d in (ps.get("typical_link_domains") or ()) if d and str(d).strip()}
            known_links.update(str(k).strip().lower() for k, v in _json_dict(ps.get("link_domain_weights")).items() if k and float(v or 0.0) > 0.0)
            known_links.update(str(d).strip().lower() for d in (pd.get("typical_link_domains") or ()) if d and str(d).strip())
            known_links.update(str(k).strip().lower() for k, v in _json_dict(pd.get("link_domain_weights")).items() if k and float(v or 0.0) > 0.0)
            if any(d not in known_links for d in ext_links):
                weak_cues.append("novel_external_link")

    # 6. Thread channel shift (from evaluate_thread_pivot)
    if isinstance(thread_pivot, dict) and bool(thread_pivot.get("thread_channel_shift")):
        weak_cues.append("thread_channel_shift")

    weak_count = len(weak_cues)
    composite_triggered = weak_count >= 2
    out["weak_cues"] = weak_cues
    out["weak_count"] = weak_count
    out["composite_triggered"] = composite_triggered
    if composite_triggered:
        out["summary"] = _tr("conv.composite_drift", lang=ui_lang, cues=", ".join(weak_cues))
    return out


def apply_human_approval_profile(
    conn,
    mailbox: str,
    addr: str,
    style_snapshot: dict[str, Any],
) -> bool:
    """Reinforce verified style/infra traits after human approval strictly when dmarc_pass is True."""
    if not isinstance(style_snapshot, dict) or style_snapshot.get("dmarc_pass") is not True:
        return False
    mb = (mailbox or "").strip().lower()
    addr_norm = (addr or "").strip().lower()
    from_dom = str(style_snapshot.get("from_domain") or "").strip().lower()
    if (
        conn is None
        or not mb
        or not addr_norm
        or features.is_apple_private_relay(addr_norm)
        or features.is_apple_private_relay(from_dom)
    ):
        return False

    link_domains = [
        _reg_domain(str(d)) or str(d).strip().lower()
        for d in (style_snapshot.get("link_domains") or ())
        if d and str(d).strip()
    ]
    link_domains = [d for d in link_domains if d]
    attach_types = [
        str(a).strip().lower()
        for a in (style_snapshot.get("attach_types") or ())
        if a and str(a).strip()
    ]
    raw_asks = style_snapshot.get("asks") if "asks" in style_snapshot else style_snapshot.get("asks_for")
    ask_keys: list[str] = []
    if isinstance(raw_asks, dict):
        ask_keys = [str(k).strip().lower() for k, v in raw_asks.items() if v and str(k).strip()]
    elif isinstance(raw_asks, (list, tuple, set)):
        ask_keys = [str(k).strip().lower() for k in raw_asks if k and str(k).strip()]
    mailer_family = str(style_snapshot.get("mailer_family") or "").strip().lower()
    if mailer_family == "unknown":
        mailer_family = ""
    dkim_selector = str(style_snapshot.get("dkim_selector") or "").strip().lower()
    relay_domain = str(style_snapshot.get("relay_domain") or "").strip().lower()
    dkim_domain = str(style_snapshot.get("dkim_domain") or "").strip().lower()
    reg_dom = _reg_domain(
        str(style_snapshot.get("registrable_domain") or from_dom or addr_norm)
    )
    boost = 2.0
    updated_any = False

    try:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.sender_style_profile') IS NOT NULL")
            if _row_values(cur.fetchone())[0]:
                has_v2 = _table_has_column(cur, "dokimasia.sender_style_profile", "last_decay_at")
                if has_v2:
                    cur.execute(
                        """SELECT primary_lang, lang_counts, formality, greeting_tokens,
                                  sig_phone_hashes, typical_link_domains, typical_attach_types,
                                  send_hours, dkim_domains, dkim_selectors, relay_domains, sample_n,
                                  ask_counts, intent_counts, mailer_families,
                                  link_domain_weights, attach_type_weights,
                                  dkim_selector_weights, relay_domain_weights,
                                  greeting_weights, last_decay_at, updated_at
                        FROM dokimasia.sender_style_profile
                        WHERE mailbox = %s AND addr = %s""",
                        (mb, addr_norm),
                    )
                else:
                    cur.execute(
                        """SELECT primary_lang, lang_counts, formality, greeting_tokens,
                                  sig_phone_hashes, typical_link_domains, typical_attach_types,
                                  send_hours, dkim_domains, dkim_selectors, relay_domains, sample_n
                        FROM dokimasia.sender_style_profile
                        WHERE mailbox = %s AND addr = %s""",
                        (mb, addr_norm),
                    )
                row = cur.fetchone()
                if row:
                    vals = _row_values(row)
                    (
                        p_lang, lang_counts, formality, greetings, phones,
                        ex_links, ex_attaches, send_hours, ex_dkim_doms,
                        ex_sels, ex_relays, ex_n,
                    ) = vals[:12]
                    if has_v2 and len(vals) >= 22:
                        (
                            ex_asks, ex_intents, ex_mfs,
                            ex_link_w, ex_attach_w, ex_sel_w, ex_relay_w, ex_greet_w,
                            ex_decay_at, ex_upd_at,
                        ) = vals[12:22]
                    else:
                        ex_asks = ex_intents = ex_mfs = {}
                        ex_link_w = ex_attach_w = ex_sel_w = ex_relay_w = ex_greet_w = {}
                        ex_decay_at = ex_upd_at = None
                else:
                    p_lang, lang_counts, formality = "", {}, "unknown"
                    greetings, phones, ex_links, ex_attaches = [], [], [], []
                    send_hours, ex_dkim_doms, ex_sels, ex_relays, ex_n = {}, [], [], [], 0
                    ex_asks = ex_intents = ex_mfs = {}
                    ex_link_w = ex_attach_w = ex_sel_w = ex_relay_w = ex_greet_w = {}
                    ex_decay_at = ex_upd_at = None

                ref_dt = _to_utc_dt(ex_decay_at or ex_upd_at)
                elapsed_days = (
                    max(0.0, (datetime.now(timezone.utc) - ref_dt).total_seconds() / 86400.0)
                    if ref_dt is not None else 0.0
                )
                new_link_w = update_decayed_weights(
                    _seed_weights(ex_link_w, ex_links), link_domains, elapsed_days=elapsed_days, boost=boost
                )
                new_attach_w = update_decayed_weights(
                    _seed_weights(ex_attach_w, ex_attaches), attach_types, elapsed_days=elapsed_days, boost=boost
                )
                new_sel_w = update_decayed_weights(
                    _seed_weights(ex_sel_w, ex_sels),
                    [dkim_selector] if dkim_selector else [],
                    elapsed_days=elapsed_days, boost=boost,
                )
                new_relay_w = update_decayed_weights(
                    _seed_weights(ex_relay_w, ex_relays),
                    [relay_domain] if relay_domain else [],
                    elapsed_days=elapsed_days, boost=boost,
                )
                new_greet_w = decay_weights(_seed_weights(ex_greet_w, greetings), elapsed_days)

                new_links = project_top_keys(new_link_w, limit=MAX_ARRAY_ITEMS)
                new_attaches = project_top_keys(new_attach_w, limit=MAX_ARRAY_ITEMS)
                new_sels = project_top_keys(new_sel_w, limit=MAX_ARRAY_ITEMS)
                new_relays = project_top_keys(new_relay_w, limit=MAX_ARRAY_ITEMS)
                new_dkim_doms = _merge_bounded(ex_dkim_doms, [dkim_domain] if dkim_domain else [])

                new_asks = _json_dict(ex_asks)
                for ak in ask_keys:
                    new_asks[ak] = int(new_asks.get(ak) or 0) + 1
                new_mfs = _json_dict(ex_mfs)
                if mailer_family:
                    new_mfs[mailer_family] = int(new_mfs.get(mailer_family) or 0) + 1

                new_n = int(ex_n or 0) + 1
                if has_v2:
                    cur.execute(
                        """INSERT INTO dokimasia.sender_style_profile
                               (mailbox, addr, primary_lang, lang_counts, formality,
                                greeting_tokens, sig_phone_hashes, typical_link_domains,
                                typical_attach_types, send_hours, dkim_domains,
                                dkim_selectors, relay_domains, sample_n,
                                ask_counts, intent_counts, mailer_families,
                                link_domain_weights, attach_type_weights,
                                dkim_selector_weights, relay_domain_weights,
                                greeting_weights, last_decay_at, updated_at)
                           VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s,
                                   %s::jsonb, %s::jsonb, %s::jsonb,
                                   %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, %s::jsonb, now(), now())
                           ON CONFLICT (mailbox, addr) DO UPDATE SET
                               typical_link_domains = EXCLUDED.typical_link_domains,
                               typical_attach_types = EXCLUDED.typical_attach_types,
                               dkim_domains = EXCLUDED.dkim_domains,
                               dkim_selectors = EXCLUDED.dkim_selectors,
                               relay_domains = EXCLUDED.relay_domains,
                               sample_n = EXCLUDED.sample_n,
                               ask_counts = EXCLUDED.ask_counts,
                               mailer_families = EXCLUDED.mailer_families,
                               link_domain_weights = EXCLUDED.link_domain_weights,
                               attach_type_weights = EXCLUDED.attach_type_weights,
                               dkim_selector_weights = EXCLUDED.dkim_selector_weights,
                               relay_domain_weights = EXCLUDED.relay_domain_weights,
                               greeting_weights = EXCLUDED.greeting_weights,
                               last_decay_at = now(),
                               updated_at = now()""",
                        (
                            mb, addr_norm, str(p_lang or ""),
                            json.dumps(_json_dict(lang_counts), sort_keys=True),
                            str(formality or "unknown"), list(greetings or ()), list(phones or ()),
                            new_links, new_attaches,
                            json.dumps(_json_dict(send_hours), sort_keys=True),
                            new_dkim_doms, new_sels, new_relays, new_n,
                            json.dumps(new_asks, sort_keys=True),
                            json.dumps(_json_dict(ex_intents), sort_keys=True),
                            json.dumps(new_mfs, sort_keys=True),
                            json.dumps(new_link_w, sort_keys=True),
                            json.dumps(new_attach_w, sort_keys=True),
                            json.dumps(new_sel_w, sort_keys=True),
                            json.dumps(new_relay_w, sort_keys=True),
                            json.dumps(new_greet_w, sort_keys=True),
                        ),
                    )
                else:
                    cur.execute(
                        """INSERT INTO dokimasia.sender_style_profile
                               (mailbox, addr, primary_lang, lang_counts, formality,
                                greeting_tokens, sig_phone_hashes, typical_link_domains,
                                typical_attach_types, send_hours, dkim_domains,
                                dkim_selectors, relay_domains, sample_n, updated_at)
                           VALUES (%s, %s, %s, %s::jsonb, %s, %s, %s, %s, %s, %s::jsonb, %s, %s, %s, %s, now())
                           ON CONFLICT (mailbox, addr) DO UPDATE SET
                               typical_link_domains = EXCLUDED.typical_link_domains,
                               typical_attach_types = EXCLUDED.typical_attach_types,
                               dkim_domains = EXCLUDED.dkim_domains,
                               dkim_selectors = EXCLUDED.dkim_selectors,
                               relay_domains = EXCLUDED.relay_domains,
                               sample_n = EXCLUDED.sample_n,
                               updated_at = now()""",
                        (
                            mb, addr_norm, str(p_lang or ""),
                            json.dumps(_json_dict(lang_counts), sort_keys=True),
                            str(formality or "unknown"), list(greetings or ()), list(phones or ()),
                            new_links, new_attaches,
                            json.dumps(_json_dict(send_hours), sort_keys=True),
                            new_dkim_doms, new_sels, new_relays, new_n,
                        ),
                    )
                updated_any = True

            # Also reinforce non-shared domain_style_profile when eligible
            if reg_dom and _is_domain_style_eligible(reg_dom):
                cur.execute("SELECT to_regclass('dokimasia.domain_style_profile') IS NOT NULL")
                if _row_values(cur.fetchone())[0]:
                    cur.execute(
                        """SELECT typical_link_domains, link_domain_weights,
                                  typical_attach_types, attach_type_weights,
                                  dkim_selectors, dkim_selector_weights,
                                  relay_domains, relay_domain_weights,
                                  mailer_families, ask_counts, sample_n,
                                  last_decay_at, updated_at
                        FROM dokimasia.domain_style_profile
                        WHERE mailbox = %s AND registrable_domain = %s""",
                        (mb, reg_dom),
                    )
                    drow = cur.fetchone()
                    if drow:
                        (
                            d_links, d_link_w, d_attaches, d_attach_w,
                            d_sels, d_sel_w, d_relays, d_relay_w,
                            d_mfs, d_asks, d_n, d_decay_at, d_upd_at,
                        ) = _row_values(drow)
                    else:
                        d_links = d_attaches = d_sels = d_relays = []
                        d_link_w = d_attach_w = d_sel_w = d_relay_w = d_mfs = d_asks = {}
                        d_n = 0
                        d_decay_at = d_upd_at = None

                    d_ref_dt = _to_utc_dt(d_decay_at or d_upd_at)
                    d_elapsed = (
                        max(0.0, (datetime.now(timezone.utc) - d_ref_dt).total_seconds() / 86400.0)
                        if d_ref_dt is not None else 0.0
                    )
                    nd_link_w = update_decayed_weights(
                        _seed_weights(d_link_w, d_links), link_domains, elapsed_days=d_elapsed, boost=boost
                    )
                    nd_attach_w = update_decayed_weights(
                        _seed_weights(d_attach_w, d_attaches), attach_types, elapsed_days=d_elapsed, boost=boost
                    )
                    nd_sel_w = update_decayed_weights(
                        _seed_weights(d_sel_w, d_sels),
                        [dkim_selector] if dkim_selector else [],
                        elapsed_days=d_elapsed, boost=boost,
                    )
                    nd_relay_w = update_decayed_weights(
                        _seed_weights(d_relay_w, d_relays),
                        [relay_domain] if relay_domain else [],
                        elapsed_days=d_elapsed, boost=boost,
                    )
                    nd_mfs = _json_dict(d_mfs)
                    if mailer_family:
                        nd_mfs[mailer_family] = int(nd_mfs.get(mailer_family) or 0) + 1
                    nd_asks = _json_dict(d_asks)
                    for ak in ask_keys:
                        nd_asks[ak] = int(nd_asks.get(ak) or 0) + 1

                    cur.execute(
                        """INSERT INTO dokimasia.domain_style_profile
                               (mailbox, registrable_domain,
                                typical_link_domains, link_domain_weights,
                                typical_attach_types, attach_type_weights,
                                dkim_selectors, dkim_selector_weights,
                                relay_domains, relay_domain_weights,
                                mailer_families, ask_counts, sample_n,
                                last_decay_at, updated_at)
                           VALUES (%s, %s, %s, %s::jsonb, %s, %s::jsonb, %s, %s::jsonb,
                                   %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, now(), now())
                           ON CONFLICT (mailbox, registrable_domain) DO UPDATE SET
                               typical_link_domains = EXCLUDED.typical_link_domains,
                               link_domain_weights = EXCLUDED.link_domain_weights,
                               typical_attach_types = EXCLUDED.typical_attach_types,
                               attach_type_weights = EXCLUDED.attach_type_weights,
                               dkim_selectors = EXCLUDED.dkim_selectors,
                               dkim_selector_weights = EXCLUDED.dkim_selector_weights,
                               relay_domains = EXCLUDED.relay_domains,
                               relay_domain_weights = EXCLUDED.relay_domain_weights,
                               mailer_families = EXCLUDED.mailer_families,
                               ask_counts = EXCLUDED.ask_counts,
                               sample_n = EXCLUDED.sample_n,
                               last_decay_at = now(),
                               updated_at = now()""",
                        (
                            mb, reg_dom,
                            project_top_keys(nd_link_w, limit=MAX_ARRAY_ITEMS),
                            json.dumps(nd_link_w, sort_keys=True),
                            project_top_keys(nd_attach_w, limit=MAX_ARRAY_ITEMS),
                            json.dumps(nd_attach_w, sort_keys=True),
                            project_top_keys(nd_sel_w, limit=MAX_ARRAY_ITEMS),
                            json.dumps(nd_sel_w, sort_keys=True),
                            project_top_keys(nd_relay_w, limit=MAX_ARRAY_ITEMS),
                            json.dumps(nd_relay_w, sort_keys=True),
                            json.dumps(nd_mfs, sort_keys=True),
                            json.dumps(nd_asks, sort_keys=True),
                            int(d_n or 0) + 1,
                        ),
                    )
                    updated_any = True

            if updated_any:
                _safe_commit(conn)
            return updated_any
    except Exception:
        _safe_rollback(conn)
        return False


def apply_ask_escalation(
    thread_pivot: dict[str, Any] | None,
    asks_for: dict | None,
    *,
    ui_lang: str | None = None,
) -> dict[str, Any] | None:
    """Update an evaluated thread_pivot dict with ask_escalation, partial_cc_drop, and dormant_revival once asks_for is known."""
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
    has_sens = _has_sensitive_ask(asks_for)

    reasons = list(thread_pivot.get("reasons") or ())
    updated = dict(thread_pivot)
    changed = False

    if new_asks:
        esc_reason = _tr("conv.ask_escalation", lang=ui_lang, asks=", ".join(new_asks))
        if esc_reason not in reasons:
            reasons.append(esc_reason)
        updated["ask_escalation"] = True
        updated["new_asks"] = new_asks
        changed = True

    if has_sens and not updated.get("partial_cc_drop"):
        cand_partial = [
            str(c).strip().lower()
            for c in (updated.get("_candidate_partial_cc") or ())
            if c and str(c).strip()
        ]
        if cand_partial:
            updated["partial_cc_drop"] = True
            updated["partial_dropped_cc"] = cand_partial
            p_reason = _tr("conv.partial_cc_drop", lang=ui_lang, preview=", ".join(cand_partial[:3]))
            if p_reason not in reasons:
                reasons.append(p_reason)
            changed = True

    if has_sens and not updated.get("dormant_revival") and updated.get("_dormant_gap_exceeded"):
        updated["dormant_revival"] = True
        days_int = int(round(float(updated.get("dormant_days") or 0.0)))
        d_reason = _tr("conv.dormant_revival", lang=ui_lang, days=days_int)
        if d_reason not in reasons:
            reasons.append(d_reason)
        changed = True

    if not changed:
        return thread_pivot
    updated["reasons"] = reasons
    return updated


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
    has_external_links: bool = False,
    has_attachments: bool = False,
    now=None,
    ui_lang: str | None = None,
) -> dict[str, Any]:
    """Detect CC-drop, partial CC-drop, dormant revival, channel shift, participant shift, and ask escalation.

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
        "origin_pretext_flags": [],
        "cc_drop": False,
        "dropped_cc": [],
        "partial_cc_drop": False,
        "partial_dropped_cc": [],
        "dormant_revival": False,
        "dormant_days": 0.0,
        "thread_channel_shift": False,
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

            cur.execute(
                """SELECT COALESCE(BOOL_OR(attname = 'had_external_links'), FALSE),
                          COALESCE(BOOL_OR(attname = 'origin_pretext_flags'), FALSE)
                   FROM pg_catalog.pg_attribute
                   WHERE attrelid = to_regclass('dokimasia.thread_state')
                     AND attname IN ('had_external_links', 'origin_pretext_flags')
                     AND NOT attisdropped"""
            )
            col_flags = _row_values(cur.fetchone() or (False, False))
            has_v2 = bool(col_flags[0]) if len(col_flags) >= 1 else False
            has_pretext = bool(col_flags[1]) if len(col_flags) >= 2 else False
            if has_v2 and has_pretext:
                cols_sql = (
                    "thread_root_mid, initiated_by, participants, cc_addrs, "
                    "reply_to_domains, last_asks, turn_count, last_turn_at, "
                    "had_external_links, had_attachments, last_cc_addrs, prior_turn_gap_s, "
                    "origin_pretext_flags"
                )
            elif has_v2:
                cols_sql = (
                    "thread_root_mid, initiated_by, participants, cc_addrs, "
                    "reply_to_domains, last_asks, turn_count, last_turn_at, "
                    "had_external_links, had_attachments, last_cc_addrs, prior_turn_gap_s"
                )
            else:
                cols_sql = (
                    "thread_root_mid, initiated_by, participants, cc_addrs, "
                    "reply_to_domains, last_asks, turn_count, last_turn_at"
                )

            row = None
            if root_mid:
                cur.execute(
                    f"""SELECT {cols_sql}
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND thread_root_mid = %s""",
                    (mb, root_mid),
                )
                row = cur.fetchone()
            if row is None and allow_subject_fallback:
                cur.execute(
                    f"""SELECT {cols_sql}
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

            vals = _row_values(row)
            (
                found_root, initiated_by, prior_participants_raw, prior_cc_raw,
                prior_rt_raw, prior_asks_raw, prior_turn_count, last_turn_at,
            ) = vals[:8]
            if has_v2 and len(vals) >= 12:
                prior_had_links, prior_had_attaches, prior_last_cc_raw, prior_turn_gap_s = vals[8:12]
            else:
                prior_had_links = prior_had_attaches = False
                prior_last_cc_raw = ()
                prior_turn_gap_s = None
            origin_pretext_flags = (
                sorted({
                    str(fl).strip().lower()
                    for fl in (vals[12] or ())
                    if str(fl or "").strip().lower() in VALID_PRETEXT_FLAGS
                })
                if (has_v2 and has_pretext and len(vals) >= 13)
                else []
            )

            prior_participants = [
                str(p).strip().lower() for p in (prior_participants_raw or ()) if p and str(p).strip()
            ]
            prior_cc = [
                str(c).strip().lower() for c in (prior_cc_raw or ()) if c and str(c).strip()
            ]
            prior_last_cc = [
                str(c).strip().lower() for c in (prior_last_cc_raw or ()) if c and str(c).strip()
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
            has_sens = _has_sensitive_ask(asks_for)
            turns_n = int(prior_turn_count or 0)

            reasons: list[str] = []

            # 1. Full CC-drop: prior CCs non-empty, current CCs empty, external sender
            cc_drop = False
            dropped_cc: list[str] = []
            if prior_cc and not curr_cc and curr_from_addr != mb:
                cc_drop = True
                dropped_cc = list(prior_cc)
                preview = ", ".join(dropped_cc[:3])
                reasons.append(_tr("conv.cc_drop", lang=ui_lang, preview=preview))

            # 1b. Partial CC-drop: some prior CCs removed while curr_cc non-empty, paired with sensitive ask
            partial_cc_drop = False
            partial_dropped_cc: list[str] = []
            candidate_partial_cc: list[str] = []
            baseline_cc = prior_last_cc if prior_last_cc else prior_cc
            if baseline_cc and curr_cc and curr_from_addr != mb:
                candidate_partial_cc = sorted(
                    set(baseline_cc) - set(curr_cc) - {curr_from_addr, mb}
                )
                if candidate_partial_cc and has_sens:
                    partial_cc_drop = True
                    partial_dropped_cc = list(candidate_partial_cc)
                    reasons.append(
                        _tr("conv.partial_cc_drop", lang=ui_lang, preview=", ".join(partial_dropped_cc[:3]))
                    )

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
                    unknown_lbl = _tr("verdict.unknown", lang=ui_lang).lower()
                    shift_parts.append(
                        _tr("conv.new_reply_to", lang=ui_lang, rt=curr_rt_reg, sender=curr_from_reg or unknown_lbl)
                    )
                if curr_from_reg and prior_part_doms and curr_from_reg not in prior_part_doms:
                    participant_shift = True
                    shift_parts.append(_tr("conv.new_sender_domain", lang=ui_lang, dom=curr_from_reg))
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
                reasons.append(_tr("conv.ask_escalation", lang=ui_lang, asks=", ".join(new_asks)))

            # 4. Dormant thread revival: gap >= 30d or >= 3 * max(14d, prior_gap_days) + link/attach/sensitive ask
            now_dt = _to_utc_dt(now) or datetime.now(timezone.utc)
            last_dt = _to_utc_dt(last_turn_at)
            gap_days = (
                max(0.0, (now_dt - last_dt).total_seconds() / 86400.0)
                if last_dt is not None else 0.0
            )
            dormant_days = round(gap_days, 1)
            prior_gap_days = (
                max(0.0, float(prior_turn_gap_s) / 86400.0)
                if prior_turn_gap_s is not None else 0.0
            )
            dormant_gap_exceeded = bool(
                gap_days >= 30.0
                or gap_days >= 3.0 * max(14.0, prior_gap_days)
            )
            dormant_revival = bool(
                dormant_gap_exceeded and (has_external_links or has_attachments or has_sens)
            )
            if dormant_revival:
                reasons.append(_tr("conv.dormant_revival", lang=ui_lang, days=int(round(gap_days))))

            # 5. Thread channel shift: >=2 prior turns, previously text-only, now introducing link or attachment
            thread_channel_shift = bool(
                has_v2
                and turns_n >= 2
                and not bool(prior_had_links)
                and not bool(prior_had_attaches)
                and (bool(has_external_links) or bool(has_attachments))
            )

            return {
                "known_thread": True,
                "thread_root_mid": str(found_root),
                "initiated_by": str(initiated_by or "unknown"),
                "prior_turn_count": turns_n,
                "origin_pretext_flags": origin_pretext_flags,
                "cc_drop": cc_drop,
                "dropped_cc": dropped_cc,
                "partial_cc_drop": partial_cc_drop,
                "partial_dropped_cc": partial_dropped_cc,
                "dormant_revival": dormant_revival,
                "dormant_days": dormant_days,
                "thread_channel_shift": thread_channel_shift,
                "participant_shift": participant_shift,
                "shift_detail": shift_detail,
                "ask_escalation": ask_escalation,
                "new_asks": new_asks,
                "prior_asks": sorted(prior_asks),
                "reasons": reasons,
                "_dormant_gap_exceeded": dormant_gap_exceeded,
                "_candidate_partial_cc": candidate_partial_cc,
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
    has_external_links: bool = False,
    has_attachments: bool = False,
    origin_pretext_flags: Iterable[str] | None = None,
    user_participated: bool | None = None,
    extra_participants: Iterable[str] | None = None,
) -> None:
    """Fail-open upsert of a conversation turn into dokimasia.thread_state."""
    mb = (mailbox or "").strip().lower()
    root_mid = thread_root_key(refs, message_id=message_id, subject_key_text=subject_key_text)
    if not mb or not root_mid or store is None or not hasattr(store, "db"):
        return

    init_val = initiated_by if initiated_by in ("user_sent", "external", "unknown") else "external"
    eff_user_part = (
        bool(init_val == "user_sent")
        if user_participated is None
        else bool(user_participated or init_val == "user_sent")
    )
    sk = (subject_key_text or "").strip().lower()
    addr_norm = (from_addr or "").strip().lower()
    rt_dom = _reg_domain(reply_to_domain)
    cc_clean = sorted({
        str(c).strip().lower() for c in (cc_addrs or ()) if c and str(c).strip()
    })[:MAX_ARRAY_ITEMS]
    extra_clean = sorted({
        str(p).strip().lower()
        for p in (extra_participants or ())
        if p and str(p).strip() and "@" in str(p)
    })[:MAX_ARRAY_ITEMS]
    part_in = [p for p in ([addr_norm] + extra_clean + cc_clean) if p]
    rt_in = [rt_dom] if rt_dom else []
    asks_in = (
        [str(k).strip().lower() for k, v in sorted(asks_for.items()) if v and str(k).strip()]
        if isinstance(asks_for, dict) else []
    )
    pretext_in = sorted({
        str(fl).strip().lower()
        for fl in (origin_pretext_flags or ())
        if str(fl or "").strip().lower() in VALID_PRETEXT_FLAGS
    })
    has_ext = bool(has_external_links)
    has_att = bool(has_attachments)

    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
            if not _row_values(cur.fetchone())[0]:
                return

            cur.execute(
                """SELECT COALESCE(BOOL_OR(attname = 'had_external_links'), FALSE),
                          COALESCE(BOOL_OR(attname = 'origin_pretext_flags'), FALSE),
                          COALESCE(BOOL_OR(attname = 'user_participated'), FALSE),
                          COALESCE(BOOL_OR(attname = 'first_turn_at'), FALSE)
                   FROM pg_catalog.pg_attribute
                   WHERE attrelid = to_regclass('dokimasia.thread_state')
                     AND attname IN ('had_external_links', 'origin_pretext_flags',
                                     'user_participated', 'first_turn_at')
                     AND NOT attisdropped"""
            )
            col_flags = _row_values(cur.fetchone() or (False, False, False, False))
            has_v2 = bool(col_flags[0]) if len(col_flags) >= 1 else False
            has_pretext = bool(col_flags[1]) if len(col_flags) >= 2 else False
            has_user_part = bool(col_flags[2]) if len(col_flags) >= 3 else False
            has_first_turn = bool(col_flags[3]) if len(col_flags) >= 4 else False
            if has_v2 and has_user_part:
                cur.execute(
                    """SELECT subject_key, initiated_by, participants, cc_addrs,
                              reply_to_domains, last_asks, turn_count,
                              had_external_links, had_attachments, user_participated
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND thread_root_mid = %s""",
                    (mb, root_mid),
                )
            elif has_v2:
                cur.execute(
                    """SELECT subject_key, initiated_by, participants, cc_addrs,
                              reply_to_domains, last_asks, turn_count,
                              had_external_links, had_attachments
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND thread_root_mid = %s""",
                    (mb, root_mid),
                )
            else:
                cur.execute(
                    """SELECT subject_key, initiated_by, participants, cc_addrs,
                              reply_to_domains, last_asks, turn_count
                    FROM dokimasia.thread_state
                    WHERE mailbox = %s AND thread_root_mid = %s""",
                    (mb, root_mid),
                )
            existing = cur.fetchone()
            is_new_thread = existing is None
            ex_user_part = False
            if existing:
                vals = _row_values(existing)
                (
                    ex_sk, ex_init, ex_parts, ex_cc, ex_rt, ex_asks, ex_turns,
                ) = vals[:7]
                ex_user_part = bool(vals[9]) if (has_v2 and has_user_part and len(vals) >= 10) else False
                merged_sk = str(ex_sk or "") or sk
                merged_init = str(ex_init) if ex_init in ("user_sent", "external") else init_val
                merged_parts = _merge_bounded(ex_parts, part_in)
                merged_cc = cc_clean if cc_clean else list(ex_cc or ())
                merged_rt = _merge_bounded(ex_rt, rt_in)
                merged_asks = _merge_bounded(ex_asks, asks_in)
                new_turns = int(ex_turns or 0) + 1
                merged_user_part = bool(ex_user_part or eff_user_part)
                if has_v2 and has_user_part:
                    ex_had_links = bool(vals[7]) if len(vals) > 7 else False
                    ex_had_att = bool(vals[8]) if len(vals) > 8 else False
                    cur.execute(
                        """UPDATE dokimasia.thread_state
                           SET subject_key = %s,
                               initiated_by = %s,
                               participants = %s,
                               cc_addrs = %s,
                               reply_to_domains = %s,
                               last_asks = %s,
                               turn_count = %s,
                               had_external_links = %s,
                               had_attachments = %s,
                               last_cc_addrs = %s,
                               user_participated = %s,
                               prior_turn_gap_s = GREATEST(0.0, EXTRACT(EPOCH FROM (now() - last_turn_at))),
                               last_turn_at = now(),
                               updated_at = now()
                           WHERE mailbox = %s AND thread_root_mid = %s""",
                        (
                            merged_sk, merged_init, merged_parts, merged_cc,
                            merged_rt, merged_asks, new_turns,
                            ex_had_links or has_ext,
                            ex_had_att or has_att,
                            cc_clean,
                            merged_user_part,
                            mb, root_mid,
                        ),
                    )
                elif has_v2:
                    ex_had_links = bool(vals[7]) if len(vals) > 7 else False
                    ex_had_att = bool(vals[8]) if len(vals) > 8 else False
                    cur.execute(
                        """UPDATE dokimasia.thread_state
                           SET subject_key = %s,
                               initiated_by = %s,
                               participants = %s,
                               cc_addrs = %s,
                               reply_to_domains = %s,
                               last_asks = %s,
                               turn_count = %s,
                               had_external_links = %s,
                               had_attachments = %s,
                               last_cc_addrs = %s,
                               prior_turn_gap_s = GREATEST(0.0, EXTRACT(EPOCH FROM (now() - last_turn_at))),
                               last_turn_at = now(),
                               updated_at = now()
                           WHERE mailbox = %s AND thread_root_mid = %s""",
                        (
                            merged_sk, merged_init, merged_parts, merged_cc,
                            merged_rt, merged_asks, new_turns,
                            ex_had_links or has_ext,
                            ex_had_att or has_att,
                            cc_clean,
                            mb, root_mid,
                        ),
                    )
                else:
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
                if has_v2 and has_pretext and has_user_part and has_first_turn:
                    cur.execute(
                        """INSERT INTO dokimasia.thread_state
                               (mailbox, thread_root_mid, subject_key, initiated_by,
                                participants, cc_addrs, reply_to_domains, last_asks,
                                turn_count, had_external_links, had_attachments,
                                last_cc_addrs, prior_turn_gap_s, origin_pretext_flags,
                                user_participated, first_turn_at, last_turn_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s, NULL, %s,
                                   %s, now(), now(), now())""",
                        (
                            mb, root_mid, sk, init_val,
                            _merge_bounded((), part_in),
                            cc_clean,
                            _merge_bounded((), rt_in),
                            _merge_bounded((), asks_in),
                            has_ext,
                            has_att,
                            cc_clean,
                            pretext_in,
                            eff_user_part,
                        ),
                    )
                elif has_v2 and has_pretext:
                    cur.execute(
                        """INSERT INTO dokimasia.thread_state
                               (mailbox, thread_root_mid, subject_key, initiated_by,
                                participants, cc_addrs, reply_to_domains, last_asks,
                                turn_count, had_external_links, had_attachments,
                                last_cc_addrs, prior_turn_gap_s, origin_pretext_flags,
                                last_turn_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s, NULL, %s, now(), now())""",
                        (
                            mb, root_mid, sk, init_val,
                            _merge_bounded((), part_in),
                            cc_clean,
                            _merge_bounded((), rt_in),
                            _merge_bounded((), asks_in),
                            has_ext,
                            has_att,
                            cc_clean,
                            pretext_in,
                        ),
                    )
                elif has_v2:
                    cur.execute(
                        """INSERT INTO dokimasia.thread_state
                               (mailbox, thread_root_mid, subject_key, initiated_by,
                                participants, cc_addrs, reply_to_domains, last_asks,
                                turn_count, had_external_links, had_attachments,
                                last_cc_addrs, prior_turn_gap_s, last_turn_at, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s, %s, %s, NULL, now(), now())""",
                        (
                            mb, root_mid, sk, init_val,
                            _merge_bounded((), part_in),
                            cc_clean,
                            _merge_bounded((), rt_in),
                            _merge_bounded((), asks_in),
                            has_ext,
                            has_att,
                            cc_clean,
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

            # Only threads where the mailbox owner actually participated may increment
            # distinct_threads_n. Unsolicited inbound threads still record initial
            # relationship_origin='cold_inbound' with distinct_threads_n=0 so an attacker
            # cannot self-graduate to mature_two_way by sending extra ignored emails.
            newly_participated = bool(eff_user_part and (is_new_thread or not ex_user_part))
            if (is_new_thread or newly_participated) and _table_has_column(
                cur, "dokimasia.contact_identity_graph", "relationship_origin"
            ):
                inferred_origin = (
                    "user_initiated" if init_val == "user_sent"
                    else "cold_inbound" if init_val == "external"
                    else "unknown"
                )
                if newly_participated:
                    targets = sorted({
                        p for p in ([addr_norm] + extra_clean)
                        if p and "@" in p and p != mb
                    })
                else:
                    targets = [addr_norm] if (addr_norm and "@" in addr_norm and addr_norm != mb) else []
                thr_inc = 1 if newly_participated else 0
                for target_addr in targets:
                    reg_dom = _reg_domain(target_addr.rsplit("@", 1)[-1])
                    cur.execute(
                        """INSERT INTO dokimasia.contact_identity_graph
                               (mailbox, addr, registrable_domain, in_n, out_n,
                                first_seen, last_seen, maturity_tier,
                                relationship_origin, distinct_threads_n, updated_at)
                           VALUES (%s, %s, %s, %s, %s, now(), now(), %s, %s, %s, now())
                           ON CONFLICT (mailbox, addr) DO UPDATE SET
                               relationship_origin = CASE
                                   WHEN dokimasia.contact_identity_graph.relationship_origin <> 'unknown'
                                   THEN dokimasia.contact_identity_graph.relationship_origin
                                   ELSE EXCLUDED.relationship_origin
                               END,
                               distinct_threads_n = dokimasia.contact_identity_graph.distinct_threads_n + %s,
                               updated_at = now()""",
                        (
                            mb, target_addr, reg_dom,
                            0 if init_val == "user_sent" else 1,
                            1 if init_val == "user_sent" else 0,
                            "fresh_two_way" if init_val == "user_sent" else "inbound_only",
                            inferred_origin,
                            thr_inc,
                            thr_inc,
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

            has_origin_cols = _table_has_column(cur, "dokimasia.contact_identity_graph", "relationship_origin")
            thread_stats: dict[tuple[str, str], tuple[int, str]] = {}
            existing_origins: dict[tuple[str, str], tuple[str, int]] = {}
            if has_origin_cols:
                cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
                if _row_values(cur.fetchone())[0]:
                    has_up = _table_has_column(cur, "dokimasia.thread_state", "user_participated")
                    has_ft = _table_has_column(cur, "dokimasia.thread_state", "first_turn_at")
                    cnt_expr = (
                        "count(DISTINCT ts.thread_root_mid) FILTER (WHERE ts.user_participated)::int"
                        if has_up else "count(DISTINCT ts.thread_root_mid)::int"
                    )
                    ord_expr = (
                        "COALESCE(ts.first_turn_at, ts.last_turn_at)"
                        if has_ft else "ts.last_turn_at"
                    )
                    if mb_filter:
                        cur.execute(
                            f"""SELECT lower(btrim(ts.mailbox)), lower(btrim(p.addr)),
                                       {cnt_expr},
                                       (array_agg(ts.initiated_by ORDER BY {ord_expr} ASC, ts.thread_root_mid ASC))[1]
                                  FROM dokimasia.thread_state ts
                                  CROSS JOIN LATERAL unnest(ts.participants) AS p(addr)
                                 WHERE lower(btrim(ts.mailbox)) = %s
                                   AND p.addr IS NOT NULL AND btrim(p.addr) <> ''
                                 GROUP BY lower(btrim(ts.mailbox)), lower(btrim(p.addr))""",
                            (mb_filter,),
                        )
                    else:
                        cur.execute(
                            f"""SELECT lower(btrim(ts.mailbox)), lower(btrim(p.addr)),
                                       {cnt_expr},
                                       (array_agg(ts.initiated_by ORDER BY {ord_expr} ASC, ts.thread_root_mid ASC))[1]
                                  FROM dokimasia.thread_state ts
                                  CROSS JOIN LATERAL unnest(ts.participants) AS p(addr)
                                 WHERE p.addr IS NOT NULL AND btrim(p.addr) <> ''
                                 GROUP BY lower(btrim(ts.mailbox)), lower(btrim(p.addr))"""
                        )
                    for trow in cur.fetchall():
                        t_mb, t_addr, t_cnt, t_init = _row_values(trow)
                        thread_stats[(str(t_mb), str(t_addr))] = (int(t_cnt or 0), str(t_init or "unknown"))

                if mb_filter:
                    cur.execute(
                        """SELECT mailbox, addr, COALESCE(relationship_origin, 'unknown'),
                                  COALESCE(distinct_threads_n, 0)
                           FROM dokimasia.contact_identity_graph
                           WHERE mailbox = %s""",
                        (mb_filter,),
                    )
                else:
                    cur.execute(
                        """SELECT mailbox, addr, COALESCE(relationship_origin, 'unknown'),
                                  COALESCE(distinct_threads_n, 0)
                           FROM dokimasia.contact_identity_graph"""
                    )
                for erow in cur.fetchall():
                    e_mb, e_addr, e_orig, e_thr = _row_values(erow)
                    existing_origins[(str(e_mb), str(e_addr))] = (str(e_orig or "unknown"), int(e_thr or 0))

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
                if has_origin_cols:
                    prev_origin, prev_thr = existing_origins.get((mb_val, addr_val), ("unknown", 0))
                    ts_cnt, ts_init = thread_stats.get((mb_val, addr_val), (0, "unknown"))
                    eff_threads = max(prev_thr, ts_cnt)
                    if prev_origin in ("user_initiated", "cold_inbound"):
                        eff_origin = prev_origin
                    elif ts_init == "user_sent":
                        eff_origin = "user_initiated"
                    elif ts_init == "external":
                        eff_origin = "cold_inbound"
                    elif int(out_n or 0) > 0 and int(in_n or 0) == 0:
                        eff_origin = "user_initiated"
                    else:
                        eff_origin = "unknown"
                    tier = compute_maturity_tier(
                        in_n=int(in_n or 0),
                        out_n=int(out_n or 0),
                        first_seen=first_seen,
                        last_seen=last_seen,
                        now=now,
                        relationship_origin=eff_origin,
                        distinct_threads_n=eff_threads,
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.contact_identity_graph
                               (mailbox, addr, display_name_norm, registrable_domain,
                                in_n, out_n, first_seen, last_seen, maturity_tier,
                                relationship_origin, distinct_threads_n, updated_at)
                           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, now())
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
                               relationship_origin = CASE
                                   WHEN dokimasia.contact_identity_graph.relationship_origin <> 'unknown'
                                   THEN dokimasia.contact_identity_graph.relationship_origin
                                   ELSE EXCLUDED.relationship_origin
                               END,
                               distinct_threads_n = GREATEST(
                                   dokimasia.contact_identity_graph.distinct_threads_n,
                                   EXCLUDED.distinct_threads_n
                               ),
                               updated_at = now()""",
                        (
                            mb_val, addr_val, dn_norm, reg_dom,
                            int(in_n or 0), int(out_n or 0),
                            first_seen, last_seen, tier,
                            eff_origin, eff_threads,
                        ),
                    )
                else:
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


def record_outbound_contacts(
    store,
    mailbox: str,
    recipients: Iterable[str],
    *,
    sent_at: datetime,
    now_utc: datetime | None = None,
) -> int:
    """Record outbound Sent contacts across the full backfill window without writing display_name_norm."""
    mb = (mailbox or "").strip().lower()
    db = getattr(store, "db", None)
    if not mb or db is None or not hasattr(db, "cursor"):
        return 0
    clean_recips: list[str] = []
    seen_r: set[str] = set()
    for raw in (recipients or ()):
        addr = str(raw or "").strip().lower()
        if not addr or "@" not in addr or addr == mb or addr in seen_r:
            continue
        seen_r.add(addr)
        clean_recips.append(addr)
    if not clean_recips:
        return 0

    sent_dt = (
        sent_at.astimezone(timezone.utc)
        if sent_at.tzinfo is not None
        else sent_at.replace(tzinfo=timezone.utc)
    )
    if now_utc is not None:
        ref_now = (
            now_utc.astimezone(timezone.utc)
            if now_utc.tzinfo is not None
            else now_utc.replace(tzinfo=timezone.utc)
        )
    else:
        ref_now = datetime.now(timezone.utc)

    updated = 0
    try:
        with db.cursor() as cur:
            cur.execute(
                "SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL, "
                "to_regclass('contact_identity_graph') IS NOT NULL"
            )
            tbl_row = cur.fetchone()
            has_qualified, has_unqualified = _row_values(tbl_row)
            if has_qualified:
                table = "dokimasia.contact_identity_graph"
            elif has_unqualified:
                table = "contact_identity_graph"
            else:
                return 0

            has_origin_cols = _table_has_column(cur, table, "relationship_origin")
            tier_init = compute_maturity_tier(
                in_n=0, out_n=1, first_seen=sent_dt, last_seen=sent_dt, now=ref_now,
                relationship_origin="user_initiated", distinct_threads_n=1,
            )
            for addr in clean_recips:
                reg_dom = _reg_domain(addr.rsplit("@", 1)[-1])
                if has_origin_cols:
                    cur.execute(
                        f"""INSERT INTO {table} (
                                mailbox, addr, registrable_domain,
                                in_n, out_n, first_seen, last_seen, maturity_tier,
                                relationship_origin, distinct_threads_n, updated_at
                            ) VALUES (%s, %s, %s, 0, 1, %s, %s, %s, 'user_initiated', 1, now())
                            ON CONFLICT (mailbox, addr) DO UPDATE SET
                                out_n = {table}.out_n + 1,
                                first_seen = CASE
                                    WHEN {table}.first_seen IS NULL THEN EXCLUDED.first_seen
                                    ELSE LEAST({table}.first_seen, EXCLUDED.first_seen)
                                END,
                                last_seen = CASE
                                    WHEN {table}.last_seen IS NULL THEN EXCLUDED.last_seen
                                    ELSE GREATEST({table}.last_seen, EXCLUDED.last_seen)
                                END,
                                registrable_domain = CASE
                                    WHEN EXCLUDED.registrable_domain <> '' AND COALESCE({table}.registrable_domain, '') = ''
                                    THEN EXCLUDED.registrable_domain
                                    ELSE {table}.registrable_domain
                                END,
                                relationship_origin = CASE
                                    WHEN {table}.relationship_origin <> 'unknown' THEN {table}.relationship_origin
                                    WHEN COALESCE({table}.in_n, 0) = 0 THEN 'user_initiated'
                                    ELSE {table}.relationship_origin
                                END,
                                updated_at = now()
                            RETURNING in_n, out_n, first_seen, last_seen, maturity_tier,
                                      relationship_origin, distinct_threads_n""",
                        (mb, addr, reg_dom, sent_dt, sent_dt, tier_init),
                    )
                    r_in, r_out, r_first, r_last, r_tier, r_orig, r_thr = _row_values(cur.fetchone())
                    new_tier = compute_maturity_tier(
                        in_n=int(r_in or 0),
                        out_n=int(r_out or 0),
                        first_seen=r_first,
                        last_seen=r_last,
                        now=ref_now,
                        relationship_origin=str(r_orig or "unknown"),
                        distinct_threads_n=int(r_thr or 0),
                    )
                else:
                    cur.execute(
                        f"""INSERT INTO {table} (
                                mailbox, addr, registrable_domain,
                                in_n, out_n, first_seen, last_seen, maturity_tier, updated_at
                            ) VALUES (%s, %s, %s, 0, 1, %s, %s, %s, now())
                            ON CONFLICT (mailbox, addr) DO UPDATE SET
                                out_n = {table}.out_n + 1,
                                first_seen = CASE
                                    WHEN {table}.first_seen IS NULL THEN EXCLUDED.first_seen
                                    ELSE LEAST({table}.first_seen, EXCLUDED.first_seen)
                                END,
                                last_seen = CASE
                                    WHEN {table}.last_seen IS NULL THEN EXCLUDED.last_seen
                                    ELSE GREATEST({table}.last_seen, EXCLUDED.last_seen)
                                END,
                                registrable_domain = CASE
                                    WHEN EXCLUDED.registrable_domain <> '' AND COALESCE({table}.registrable_domain, '') = ''
                                    THEN EXCLUDED.registrable_domain
                                    ELSE {table}.registrable_domain
                                END,
                                updated_at = now()
                            RETURNING in_n, out_n, first_seen, last_seen, maturity_tier""",
                        (mb, addr, reg_dom, sent_dt, sent_dt, tier_init),
                    )
                    r_in, r_out, r_first, r_last, r_tier = _row_values(cur.fetchone())
                    new_tier = compute_maturity_tier(
                        in_n=int(r_in or 0),
                        out_n=int(r_out or 0),
                        first_seen=r_first,
                        last_seen=r_last,
                        now=ref_now,
                    )
                if new_tier != str(r_tier or ""):
                    cur.execute(
                        f"UPDATE {table} SET maturity_tier = %s WHERE mailbox = %s AND addr = %s",
                        (new_tier, mb, addr),
                    )
                updated += 1
        _safe_commit(db)
        return updated
    except Exception:
        _safe_rollback(db)
        return 0
