"""Rank 1: Semantic Tactic Memory (mailbox-scoped pgvector RAG over confirmed scam & FP tactics).

Stores ONLY PII-stripped behavioral tactic summaries + 1024-d BAAI/bge-m3 embeddings.
Never stores raw mail bodies, email addresses, IBANs, phone numbers, or URLs.
Live lookups are strictly bounded (1.5s wall-clock cap, single-attempt no-redirect HTTP,
per-lane quota) and always fail open so classification never stalls on provider outages.
"""
from __future__ import annotations

from contextlib import closing
from hashlib import sha256
import logging
import os
import re
from threading import BoundedSemaphore
from time import monotonic

import psycopg2

from . import relation_embeddings as emb

log = logging.getLogger(__name__)

RECIPE = "bge-m3:tactic-v1"
LIVE_BUDGET_S = 1.5
DEFAULT_MIN_SIM = 0.62
PUBLIC_MIN_SIM = 0.66
MAX_SUMMARY_CHARS = 400
# (per-hour, per-day) conservative call reservations per lane.
LIMITS = {"live": (30, 300), "learn": (40, 400), "seed": (200, 1000)}
_LANE_LOCK = {"live": 0, "learn": 1, "seed": 2}
_LIVE_GATE = BoundedSemaphore(2)

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_URL_RE = re.compile(r"(?:https?://|www\.)\S+", re.I)
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ \t-]?[A-Z0-9]){10,30}\b")
_PHONE_RE = re.compile(r"(?:(?:\+|00)\d[\d\s().-]{7,18}\d|\b0[1-9]\d[\d\s-]{6,10}\b)")
_TAG_RE = re.compile(r"</?MAIL>", re.I)


def sanitize_tactic_text(text: str, *, max_chars: int = MAX_SUMMARY_CHARS) -> str:
    """Strip direct PII/identifiers and normalize whitespace for safe embedding & storage."""
    clean = str(text or "")
    clean = _TAG_RE.sub(" ", clean)
    clean = _EMAIL_RE.sub("[adres]", clean)
    clean = _URL_RE.sub("[link]", clean)
    clean = _IBAN_RE.sub("[iban]", clean)
    clean = _PHONE_RE.sub("[telefoon]", clean)
    clean = re.sub(r"\s+", " ", clean).strip()
    return clean[:max_chars].strip()


def tactic_digest(clean_text: str) -> str:
    return sha256(f"{RECIPE}:{clean_text}".encode("utf-8")).hexdigest()


_THREAD_PIVOT_LOOKUP_KEYS: tuple[str, ...] = (
    "cc_drop",
    "partial_cc_drop",
    "dormant_revival",
    "participant_shift",
    "ask_escalation",
)


def should_lookup(
    *,
    facts: dict,
    signals: dict,
    personal_score: int,
    own_domain: str = "",
    thread_pivot: dict | None = None,
    composite_drift: dict | None = None,
    first_time_sensitive_ask: bool = False,
) -> bool:
    """Only spend a live RAG query on cold, personal-approach, rule-flagged, or drifting mail."""
    from . import features
    auth = signals.get("auth") or {}
    trusted_bulk = signals.get("trusted_bulk")
    if trusted_bulk is None:
        trusted_bulk = bool(signals.get("bulk") and features.bulk_suppression_authenticated(auth))
    else:
        trusted_bulk = bool(trusted_bulk and features.bulk_suppression_authenticated(auth))
    if trusted_bulk:
        return False
    if auth.get("local_submission") or auth.get("local_mta_injected"):
        return False
    own = (own_domain or "").strip().lower()
    dom = (facts.get("registrable_domain") or "").strip().lower()
    if own and dom and (dom == own or dom.endswith("." + own)):
        return False
    pivot_hit = isinstance(thread_pivot, dict) and any(
        thread_pivot.get(k) for k in _THREAD_PIVOT_LOOKUP_KEYS
    )
    drift_hit = isinstance(composite_drift, dict) and bool(composite_drift.get("composite_triggered"))
    return bool(
        signals.get("first_contact")
        or signals.get("new_sender")
        or personal_score > 0
        or (signals.get("floor") or "safe") != "safe"
        or pivot_hit
        or drift_hit
        or first_time_sensitive_ask
    )


def build_query_text(*, facts: dict, subject: str, body: str, signals: dict, personal_score: int = 0) -> str:
    """Construct a compact, PII-stripped semantic query representing the incoming mail's tactic."""
    parts = []
    sender_kind = "freemail" if facts.get("freemail") else "domein"
    parts.append(f"afzender:{sender_kind}")
    if personal_score > 0:
        parts.append("persoonlijke benadering")
    subj = sanitize_tactic_text(subject, max_chars=100)
    if subj:
        parts.append(f"onderwerp: {subj}")
    hits = [h for h in (signals.get("hits") or ()) if isinstance(h, str)][:3]
    if hits:
        parts.append("signalen: " + "; ".join(sanitize_tactic_text(h, max_chars=80) for h in hits))
    excerpt = sanitize_tactic_text(body, max_chars=260)
    if excerpt:
        parts.append("inhoud: " + excerpt)
    return sanitize_tactic_text(" | ".join(parts), max_chars=MAX_SUMMARY_CHARS)


def resolve_embed_key(explicit_key: str | None = None) -> str:
    if explicit_key is not None:
        return explicit_key.strip()
    for env_name in ("DOKIMASIA_RELATION_LIVE_KEY", "DOKIMASIA_RELATION_CORPUS_KEY", "DEEPINFRA_API_KEY"):
        val = os.environ.get(env_name, "").strip()
        if val:
            return val
    return ""


def _reserve(cur, lane: str, dedupe_key: str | None = None) -> tuple[int | None, str | None]:
    if lane not in LIMITS:
        raise ValueError(f"invalid tactic_memory lane: {lane!r}")
    cur.execute("SELECT pg_try_advisory_xact_lock(824820, %s)", (_LANE_LOCK[lane],))
    if not cur.fetchone()[0]:
        return None, "reservering_bezet"
    cur.execute(
        """WITH t AS (SELECT clock_timestamp() AS n)
        SELECT count(*) FILTER (WHERE reserved_at > t.n - interval '60 minutes'),
               count(*) FILTER (WHERE reserved_at >= date_trunc('day', t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')
        FROM dokimasia.tactic_memory_call CROSS JOIN t
        WHERE lane = %s AND reserved_at >= LEAST(
            t.n - interval '60 minutes',
            date_trunc('day', t.n AT TIME ZONE 'UTC') AT TIME ZONE 'UTC')""",
        (lane,),
    )
    hr_cnt, day_cnt = cur.fetchone()
    hr_lim, day_lim = LIMITS[lane]
    if hr_cnt >= hr_lim or day_cnt >= day_lim:
        return None, "tactic_budget_op"
    cur.execute(
        """INSERT INTO dokimasia.tactic_memory_call(lane, dedupe_key)
        VALUES(%s, %s) ON CONFLICT (dedupe_key) DO NOTHING RETURNING id""",
        (lane, dedupe_key),
    )
    row = cur.fetchone()
    return (int(row[0]), None) if row else (None, "poging_al_gereserveerd")


def _close_booking(cur, booking_id: int | None, status: str, usage: dict) -> None:
    if booking_id is not None:
        cur.execute(
            """UPDATE dokimasia.tactic_memory_call
            SET result = %s, input_tokens = %s
            WHERE id = %s AND result IS NULL""",
            (status, usage.get("input"), booking_id),
        )


def search_vectors(cur, mailbox: str, query_vec: str, *,
                   top_k_scam: int = 2, top_k_fp: int = 1,
                   min_sim: float = DEFAULT_MIN_SIM) -> list[dict]:
    """Mailbox-scoped cosine nearest-neighbor search returning top confirmed scams & false positives."""
    box = (mailbox or "").strip().lower()
    if not box or not query_vec:
        return []
    matches: list[dict] = []
    for label, limit in (("scam", top_k_scam), ("false_positive", top_k_fp)):
        if limit <= 0:
            continue
        cur.execute(
            """SELECT id, label, source_kind, tactic_summary, tags,
                      round((1.0 - (vec <=> %s::vector))::numeric, 4)::float8 AS similarity
            FROM dokimasia.tactic_memory
            WHERE mailbox = %s AND active AND label = %s AND recipe_version = %s
              AND (1.0 - (vec <=> %s::vector)) >= %s
            ORDER BY vec <=> %s::vector, id DESC
            LIMIT %s""",
            (query_vec, box, label, RECIPE, query_vec, float(min_sim), query_vec, int(limit)),
        )
        for row in cur.fetchall():
            vals = (
                (row["id"], row["label"], row["source_kind"], row["tactic_summary"], row["tags"], row["similarity"])
                if isinstance(row, dict) else row
            )
            matches.append({
                "id": int(vals[0]),
                "label": str(vals[1]),
                "source_kind": str(vals[2]),
                "tactic_summary": str(vals[3]),
                "tags": list(vals[4] or ()),
                "similarity": float(vals[5]),
                "public": False,
            })
    matches.sort(key=lambda m: (-m["similarity"], m["id"]))
    return matches


def search_public_vectors(cur, query_vec: str, *,
                          top_k: int = 2, min_sim: float = PUBLIC_MIN_SIM) -> list[dict]:
    """Read-only cosine search over shared curated public scam playbooks (zero mailbox leakage)."""
    if not query_vec or top_k <= 0:
        return []
    cur.execute("SELECT to_regclass('dokimasia.public_tactic_memory') IS NOT NULL")
    if not cur.fetchone()[0]:
        return []
    cur.execute(
        """SELECT id, tactic_key, category, tactic_summary, tags,
                  round((1.0 - (vec <=> %s::vector))::numeric, 4)::float8 AS similarity
        FROM dokimasia.public_tactic_memory
        WHERE active AND recipe_version = %s
          AND (1.0 - (vec <=> %s::vector)) >= %s
        ORDER BY vec <=> %s::vector, id DESC
        LIMIT %s""",
        (query_vec, RECIPE, query_vec, float(min_sim), query_vec, int(top_k)),
    )
    matches: list[dict] = []
    for row in cur.fetchall():
        vals = (
            (row["id"], row["tactic_key"], row["category"], row["tactic_summary"], row["tags"], row["similarity"])
            if isinstance(row, dict) else row
        )
        matches.append({
            "id": int(vals[0]),
            "tactic_key": str(vals[1]),
            "category": str(vals[2]),
            "label": "scam",
            "source_kind": "public_playbook",
            "tactic_summary": str(vals[3]),
            "tags": list(vals[4] or ()),
            "similarity": float(vals[5]),
            "public": True,
        })
    return matches


def upsert_public_tactic(conn, *, tactic_key: str, category: str, lang: str,
                         tactic_summary: str, tags: list[str] | tuple[str, ...] = (),
                         key: str | None = None, vec: str | None = None,
                         transport=emb.request, lane: str = "seed") -> dict:
    """Idempotently store one PII-free curated public scam playbook card."""
    tkey = re.sub(r"[^a-z0-9_-]+", "-", str(tactic_key or "").strip().lower()).strip("-")
    if not tkey:
        raise ValueError("tactic_key required")
    cat = (category or "scam").strip().lower()
    if lang not in ("nl", "en", "de", "fr"):
        raise ValueError(f"invalid lang: {lang!r}")
    clean = sanitize_tactic_text(tactic_summary)
    if len(clean) < 10:
        raise ValueError("tactic_summary too short after sanitization")
    digest = tactic_digest(clean)
    clean_tags = sorted({re.sub(r"[^a-z0-9_-]+", "", str(t).lower())[:32] for t in (tags or ()) if str(t).strip()} - {""})

    with conn, conn.cursor() as cur:
        cur.execute(
            "SELECT id, input_digest, active FROM dokimasia.public_tactic_memory WHERE tactic_key = %s",
            (tkey,),
        )
        existing = cur.fetchone()
        if existing:
            ex_id = existing["id"] if isinstance(existing, dict) else existing[0]
            ex_dig = existing["input_digest"] if isinstance(existing, dict) else existing[1]
            ex_act = existing["active"] if isinstance(existing, dict) else existing[2]
            if ex_dig == digest and ex_act:
                return {"status": "unchanged", "id": int(ex_id), "digest": digest}

    usage: dict = {}
    booking_id: int | None = None
    if vec is None:
        api_key = resolve_embed_key(key)
        if not api_key:
            raise RuntimeError("embedding key unavailable for public_tactic_memory")
        with conn, conn.cursor() as cur:
            booking_id, reason = _reserve(cur, lane)
            if reason:
                raise RuntimeError(reason)
        try:
            vec = emb.embeds([clean], api_key, timeout=15, transport=transport, usage=usage)[0]
        except Exception:
            with conn, conn.cursor() as cur:
                _close_booking(cur, booking_id, "failed", usage)
            raise

    with conn, conn.cursor() as cur:
        _close_booking(cur, booking_id, "ok", usage)
        cur.execute(
            """INSERT INTO dokimasia.public_tactic_memory
                (tactic_key, category, lang, tactic_summary, tags,
                 recipe_version, input_digest, vec, active, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s::vector, true, now())
            ON CONFLICT (tactic_key) DO UPDATE SET
                category = EXCLUDED.category,
                lang = EXCLUDED.lang,
                tactic_summary = EXCLUDED.tactic_summary,
                tags = EXCLUDED.tags,
                recipe_version = EXCLUDED.recipe_version,
                input_digest = EXCLUDED.input_digest,
                vec = EXCLUDED.vec,
                active = true,
                updated_at = now()
            RETURNING id""",
            (tkey, cat, lang, clean, clean_tags, RECIPE, digest, vec),
        )
        row = cur.fetchone()
        tid = int(row["id"] if isinstance(row, dict) else row[0])
    return {"status": "upserted", "id": tid, "digest": digest, "tactic_key": tkey}


def upsert_tactic(conn, *, mailbox: str, label: str, source_kind: str, source_ref: str,
                  tactic_summary: str, tags: list[str] | tuple[str, ...] = (),
                  key: str | None = None, vec: str | None = None,
                  transport=emb.request, lane: str = "learn") -> dict:
    """Idempotently store a PII-stripped tactic card and its 1024-d bge-m3 embedding."""
    box = (mailbox or "").strip().lower()
    if not box:
        raise ValueError("mailbox required")
    if label not in ("scam", "false_positive"):
        raise ValueError(f"invalid tactic label: {label!r}")
    if source_kind not in ("review_feedback", "dossier", "imap_seed", "behavior_promoted"):
        raise ValueError(f"invalid source_kind: {source_kind!r}")
    ref = str(source_ref or "").strip()
    if not ref:
        raise ValueError("source_ref required")
    clean = sanitize_tactic_text(tactic_summary)
    if len(clean) < 10:
        raise ValueError("tactic_summary too short after PII sanitization")
    digest = tactic_digest(clean)
    clean_tags = sorted({re.sub(r"[^a-z0-9_-]+", "", str(t).lower())[:32] for t in (tags or ()) if str(t).strip()} - {""})

    with conn, conn.cursor() as cur:
        cur.execute(
            """SELECT id, input_digest, active FROM dokimasia.tactic_memory
            WHERE mailbox = %s AND source_kind = %s AND source_ref = %s""",
            (box, source_kind, ref),
        )
        existing = cur.fetchone()
        if existing:
            ex_id = existing["id"] if isinstance(existing, dict) else existing[0]
            ex_dig = existing["input_digest"] if isinstance(existing, dict) else existing[1]
            ex_act = existing["active"] if isinstance(existing, dict) else existing[2]
            if ex_dig == digest and ex_act:
                return {"status": "unchanged", "id": int(ex_id), "digest": digest}

    usage: dict = {}
    booking_id: int | None = None
    if vec is None:
        api_key = resolve_embed_key(key)
        if not api_key:
            raise RuntimeError("embedding key unavailable for tactic_memory")
        with conn, conn.cursor() as cur:
            booking_id, reason = _reserve(cur, lane)
            if reason:
                raise RuntimeError(reason)
        try:
            vec = emb.embeds([clean], api_key, timeout=15, transport=transport, usage=usage)[0]
        except Exception:
            with conn, conn.cursor() as cur:
                _close_booking(cur, booking_id, "failed", usage)
            raise

    with conn, conn.cursor() as cur:
        _close_booking(cur, booking_id, "ok", usage)
        cur.execute(
            """INSERT INTO dokimasia.tactic_memory
                (mailbox, label, source_kind, source_ref, tactic_summary, tags,
                 recipe_version, input_digest, vec, active, updated_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s::vector, true, now())
            ON CONFLICT (mailbox, source_kind, source_ref) DO UPDATE SET
                label = EXCLUDED.label,
                tactic_summary = EXCLUDED.tactic_summary,
                tags = EXCLUDED.tags,
                recipe_version = EXCLUDED.recipe_version,
                input_digest = EXCLUDED.input_digest,
                vec = EXCLUDED.vec,
                active = true,
                updated_at = now()
            RETURNING id""",
            (box, label, source_kind, ref, clean, clean_tags, RECIPE, digest, vec),
        )
        row = cur.fetchone()
        tid = int(row["id"] if isinstance(row, dict) else row[0])
    return {"status": "upserted", "id": tid, "digest": digest, "summary": clean}


def lookup_tactics(dsn: str | None, mailbox: str, query_text: str, *,
                   key: str | None = None, transport=emb.request,
                   min_sim: float = DEFAULT_MIN_SIM, budget_s: float = LIVE_BUDGET_S,
                   dedupe_key: str | None = None) -> list[dict]:
    """Bounded live RAG lookup. Always fails open to [] without blocking mail processing."""
    box = (mailbox or "").strip().lower()
    clean = sanitize_tactic_text(query_text)
    api_key = resolve_embed_key(key)
    if not dsn or not box or len(clean) < 10 or not api_key:
        return []
    if not _LIVE_GATE.acquire(blocking=False):
        return []
    deadline = monotonic() + budget_s
    booking_id: int | None = None
    usage: dict = {}
    try:
        with closing(psycopg2.connect(dsn, connect_timeout=1, application_name="dokimasia-tactic-live")) as conn:
            with conn, conn.cursor() as cur:
                cur.execute("SET LOCAL statement_timeout = 800")
                cur.execute("SELECT to_regclass('dokimasia.tactic_memory') IS NOT NULL")
                if not cur.fetchone()[0]:
                    return []
                # Skip provider network call completely when both personal and public libraries are empty.
                cur.execute(
                    "SELECT 1 FROM dokimasia.tactic_memory WHERE mailbox = %s AND active AND recipe_version = %s LIMIT 1",
                    (box, RECIPE),
                )
                has_personal = bool(cur.fetchone())
                has_public = False
                cur.execute("SELECT to_regclass('dokimasia.public_tactic_memory') IS NOT NULL")
                if cur.fetchone()[0]:
                    cur.execute(
                        "SELECT 1 FROM dokimasia.public_tactic_memory WHERE active AND recipe_version = %s LIMIT 1",
                        (RECIPE,),
                    )
                    has_public = bool(cur.fetchone())
                if not has_personal and not has_public:
                    return []
                booking_id, reason = _reserve(cur, "live", dedupe_key=dedupe_key)
                if reason:
                    return []
            remaining = deadline - monotonic() - 0.35
            if remaining <= 0.15:
                with conn, conn.cursor() as cur:
                    _close_booking(cur, booking_id, "timeout", usage)
                return []
            try:
                query_vec = emb.embeds([clean], api_key, timeout=remaining, transport=transport, usage=usage)[0]
            except Exception:
                with conn, conn.cursor() as cur:
                    _close_booking(cur, booking_id, "failed", usage)
                return []
            if monotonic() >= deadline - 0.05:
                with conn, conn.cursor() as cur:
                    _close_booking(cur, booking_id, "timeout", usage)
                return []
            with conn, conn.cursor() as cur:
                ms = max(300, min(800, int((deadline - monotonic()) * 1000)))
                cur.execute("SELECT set_config('statement_timeout', %s, true)", (str(ms),))
                matches = search_vectors(cur, box, query_vec, min_sim=min_sim) if has_personal else []
                if has_public:
                    matches.extend(search_public_vectors(cur, query_vec))
                _close_booking(cur, booking_id, "ok", usage)
            return matches
    except Exception as exc:
        log.warning("tactic memory lookup unavailable (%s); continuing without RAG context", type(exc).__name__)
        return []
    finally:
        _LIVE_GATE.release()


_OFFLINE_TOKEN_RE = re.compile(r"[a-z0-9][a-z0-9_-]{2,31}")
_OFFLINE_STOPWORDS: frozenset[str] = frozenset({
    "the", "and", "for", "with", "from", "that", "this", "your", "have", "are", "was", "not",
    "een", "het", "van", "voor", "met", "dat", "dit", "niet", "zijn", "naar", "over", "maar",
    "der", "die", "das", "und", "mit", "von", "fur", "ein", "eine", "nicht", "mail", "email",
})


def _offline_tokens(text: str) -> set[str]:
    clean = sanitize_tactic_text(text, max_chars=MAX_SUMMARY_CHARS).lower()
    return {
        tok for tok in _OFFLINE_TOKEN_RE.findall(clean)
        if tok not in _OFFLINE_STOPWORDS
    }


def _match_offline_score(
    query_tokens: set[str],
    query_tags: set[str],
    summary: str,
    item_tags: list[str] | tuple[str, ...],
) -> float:
    norm_item_tags = {str(t).strip().lower() for t in (item_tags or ()) if str(t).strip()}
    item_tokens = _offline_tokens(summary) | norm_item_tags
    tag_overlap = len(query_tags & norm_item_tags)
    tok_overlap = len(query_tokens & item_tokens)
    if tag_overlap == 0 and tok_overlap == 0:
        return 0.0
    denom = max(1, len(query_tokens | query_tags))
    score = (2.0 * tag_overlap + 1.0 * tok_overlap) / float(denom + 2)
    return round(min(1.0, score), 4)


def search_offline_tactics(
    conn_or_cur,
    mailbox: str,
    query_text: str,
    *,
    tags: list[str] | tuple[str, ...] = (),
    limit: int = 4,
) -> list[dict]:
    """Strictly offline local-PG + declarative community tactic pack matching (ZERO network calls).

    Safe to run after private mailbox context has been read because it performs no HTTP
    requests and returns only PII-stripped summaries scoped to `mailbox` + curated public packs.
    """
    box = (mailbox or "").strip().lower()
    cap = max(1, min(10, int(limit or 4)))
    q_tokens = _offline_tokens(query_text)
    q_tags = {
        re.sub(r"[^a-z0-9_-]+", "", str(t).strip().lower())[:32]
        for t in (tags or ())
        if str(t).strip()
    } - {""}
    if not q_tokens and not q_tags:
        return []

    candidates: list[dict] = []

    # 1. Local PostgreSQL mailbox-scoped tactic_memory + curated public_tactic_memory (zero HTTP).
    if conn_or_cur is not None:
        cur = None
        close_cur = False
        try:
            if hasattr(conn_or_cur, "cursor"):
                cur = conn_or_cur.cursor()
                close_cur = True
            elif hasattr(conn_or_cur, "execute"):
                cur = conn_or_cur
            if cur is not None:
                if box:
                    cur.execute("SELECT to_regclass('dokimasia.tactic_memory') IS NOT NULL")
                    row = cur.fetchone()
                    has_tm = bool(row[0] if not isinstance(row, dict) else next(iter(row.values()), False))
                    if has_tm:
                        cur.execute(
                            """SELECT id, label, source_kind, tactic_summary, tags
                            FROM dokimasia.tactic_memory
                            WHERE mailbox = %s AND active
                            ORDER BY updated_at DESC, id DESC
                            LIMIT 100""",
                            (box,),
                        )
                        for r in cur.fetchall() or ():
                            vals = (
                                (r["id"], r["label"], r["source_kind"], r["tactic_summary"], r["tags"])
                                if isinstance(r, dict) else r
                            )
                            summary = sanitize_tactic_text(str(vals[3] or ""))
                            item_tags = [str(t) for t in (vals[4] or ()) if str(t).strip()]
                            score = _match_offline_score(q_tokens, q_tags, summary, item_tags)
                            if score > 0.0:
                                candidates.append({
                                    "id": int(vals[0]),
                                    "label": str(vals[1]),
                                    "source_kind": str(vals[2]),
                                    "tactic_summary": summary,
                                    "tags": item_tags[:8],
                                    "similarity": score,
                                    "public": False,
                                    "match_mode": "offline",
                                })
                cur.execute("SELECT to_regclass('dokimasia.public_tactic_memory') IS NOT NULL")
                row = cur.fetchone()
                has_pub = bool(row[0] if not isinstance(row, dict) else next(iter(row.values()), False))
                if has_pub:
                    cur.execute(
                        """SELECT id, tactic_key, category, tactic_summary, tags
                        FROM dokimasia.public_tactic_memory
                        WHERE active
                        ORDER BY updated_at DESC, id DESC
                        LIMIT 100"""
                    )
                    for r in cur.fetchall() or ():
                        vals = (
                            (r["id"], r["tactic_key"], r["category"], r["tactic_summary"], r["tags"])
                            if isinstance(r, dict) else r
                        )
                        summary = sanitize_tactic_text(str(vals[3] or ""))
                        item_tags = [str(t) for t in (vals[4] or ()) if str(t).strip()]
                        score = _match_offline_score(q_tokens, q_tags, summary, item_tags)
                        if score > 0.0:
                            candidates.append({
                                "id": int(vals[0]),
                                "tactic_key": str(vals[1]),
                                "category": str(vals[2]),
                                "label": "scam",
                                "source_kind": "public_playbook",
                                "tactic_summary": summary,
                                "tags": item_tags[:8],
                                "similarity": score,
                                "public": True,
                                "match_mode": "offline",
                            })
        except Exception as exc:
            log.debug("offline tactic DB search unavailable: %s", type(exc).__name__)
        finally:
            if close_cur and cur is not None:
                try:
                    cur.close()
                except Exception:
                    pass

    # 2. Local declarative community tactic pack (always available offline, zero DB/HTTP needed).
    try:
        from . import detection_packs
        for rule in detection_packs.load_tactic_packs(("tactics_community",)):
            desc = sanitize_tactic_text(str(rule.get("description") or ""))
            rule_tags = [
                str(rule.get("id") or ""),
                str(rule.get("category") or ""),
                *(str(a) for a in (rule.get("required_asks") or ())),
            ]
            rule_text = " ".join([
                desc,
                " ".join(str(p) for p in (rule.get("subject_any") or ())[:6]),
                " ".join(str(p) for p in (rule.get("body_any") or ())[:6]),
            ])
            score = _match_offline_score(q_tokens, q_tags, rule_text, rule_tags)
            if score > 0.0:
                candidates.append({
                    "tactic_key": str(rule.get("id") or ""),
                    "category": str(rule.get("category") or "scam"),
                    "label": "scam",
                    "source_kind": "community_pack",
                    "tactic_summary": desc,
                    "tags": [t for t in rule_tags if t][:8],
                    "similarity": score,
                    "public": True,
                    "match_mode": "offline",
                })
    except Exception as exc:
        log.debug("offline community tactic pack lookup unavailable: %s", type(exc).__name__)

    candidates.sort(key=lambda m: (-float(m.get("similarity") or 0.0), bool(m.get("public")), str(m.get("tactic_key") or m.get("id") or "")))
    return candidates[:cap]

