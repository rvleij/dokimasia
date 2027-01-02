"""Rank 6 pure-Python language/tone & sender infrastructure drift + domain-peer context.

Zero external libraries, zero network calls. Tracks per-(mailbox, sender) DKIM/relay
infrastructure and dominant message language in dokimasia.sender_infra, plus compact
domain-peer and mailbox-profile context for the classifier prompt.
"""
from __future__ import annotations

import json
import math
import re
from typing import Any

from . import features, i18n
from .features import is_apple_private_relay

# Pure-Python stopword sets for NL / EN / DE / FR language detection (no external deps).
STOPWORDS: dict[str, frozenset[str]] = {
    "nl": frozenset({
        "de", "het", "een", "van", "en", "op", "voor", "met", "dat", "die", "zijn",
        "niet", "aan", "ook", "als", "maar", "om", "bij", "naar", "dan", "nog",
        "wel", "geen", "deze", "heeft", "hebben", "worden", "kan", "graag", "groet",
        "beste", "geachte", "bedankt", "uw", "jullie", "wij", "ons", "onze",
    }),
    "en": frozenset({
        "the", "and", "for", "that", "with", "you", "this", "from", "have", "your",
        "are", "not", "but", "they", "will", "would", "there", "their", "what",
        "about", "which", "when", "please", "thank", "thanks", "regards", "dear",
        "hello", "our", "been", "were", "should", "could", "into", "more",
    }),
    "de": frozenset({
        "der", "die", "das", "und", "den", "von", "mit", "sich", "des", "auf",
        "für", "ist", "nicht", "ein", "eine", "als", "auch", "noch", "nach",
        "wird", "bei", "einer", "sind", "oder", "aber", "vor", "sehr", "bitte",
        "danke", "grüße", "geehrte", "ihre", "ihren", "wir", "uns", "haben",
    }),
    "fr": frozenset({
        "les", "des", "est", "pour", "dans", "que", "qui", "pas", "sur", "plus",
        "avec", "tout", "vous", "nous", "mais", "comme", "être", "fait", "cette",
        "sont", "votre", "notre", "bonjour", "merci", "cordialement", "madame",
        "monsieur", "bien", "très", "aussi", "sans", "peut", "avoir",
    }),
}

CONSUMER_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.nl",
    "live.com", "live.nl", "msn.com", "icloud.com", "me.com", "mac.com",
    "appleid.com",
    "yahoo.com", "yahoo.nl", "proton.me", "protonmail.com", "gmx.com", "gmx.net",
    "gmx.de", "web.de", "t-online.de", "online.de", "freenet.de", "arcor.de",
    "bluewin.ch",
    "ziggo.nl", "kpnmail.nl", "xs4all.nl", "hetnet.nl", "planet.nl", "upcmail.nl",
    "chello.nl", "home.nl", "casema.nl", "telfort.nl", "caiway.nl", "zeelandnet.nl",
    "orange.fr", "wanadoo.fr", "free.fr", "laposte.net", "sfr.fr", "neuf.fr",
    "bbox.fr", "numericable.fr", "aliceadsl.fr", "voila.fr", "libertysurf.fr",
    "outlook.fr", "live.fr", "hotmail.fr", "yahoo.fr",
})

SENSITIVE_SURPRISE_ASKS: tuple[str, ...] = (
    "credentials",
    "payment",
    "off_channel",
    "paid_service",
)
ALL_SENSITIVE_ASKS: tuple[str, ...] = (
    "credentials",
    "payment",
    "off_channel",
    "paid_service",
    "personal_data",
)
ROUTINE_SUPPORT_ATTACH_TYPES: frozenset[str] = frozenset({
    "image/png",
    "image/jpeg",
    "application/pdf",
    "text/plain",
})

_CATEGORY_TO_INTENT: dict[str, str] = {
    "bill": "invoice",
    "order": "order/delivery",
    "newsletter": "newsletter/marketing",
    "recruiter": "work/recruiting",
    "government": "government/tax",
}

WORD_RE = re.compile(r"[a-zA-ZÀ-ÿ]{2,}")
DKIM_D_RE = re.compile(r"\b(?:header\.)?d=([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
DKIM_S_RE = re.compile(r"\bs=([a-z0-9._-]{1,63})\b", re.I)
RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
MIN_WORDS = 12
MIN_ESTABLISHED_SEEN = 3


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


def _safe_rollback(conn) -> None:
    try:
        if conn is not None and not getattr(conn, "autocommit", False):
            conn.rollback()
    except Exception:
        pass


def _safe_commit(conn) -> None:
    if conn is not None and not getattr(conn, "autocommit", False):
        conn.commit()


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


def _percentile(values: list[float] | list[int], q: float) -> float | None:
    if not values:
        return None
    vals = sorted(float(v) for v in values)
    if len(vals) == 1:
        return round(vals[0], 2)
    idx = max(0.0, min(1.0, float(q))) * (len(vals) - 1)
    lo = int(math.floor(idx))
    hi = int(math.ceil(idx))
    interp = vals[lo] + (vals[hi] - vals[lo]) * (idx - lo)
    return round(interp, 2)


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


def detect_language(text: str) -> str | None:
    """Return 'nl'|'en'|'de'|'fr' when clear stopword evidence exists, else None."""
    words = [w.lower() for w in WORD_RE.findall(text or "")]
    if len(words) < MIN_WORDS:
        return None
    scores = {lang: sum(1 for w in words if w in sw) for lang, sw in STOPWORDS.items()}
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    top_lang, top_score = ranked[0]
    second_score = ranked[1][1]
    if top_score < 3:
        return None
    if second_score > 0 and top_score < second_score * 1.4:
        return None
    return top_lang


def extract_infra(msg, facts: dict | None = None) -> dict[str, str]:
    """Extract normalized DKIM signing domain/selector and external relay domain from headers."""
    dkim_dom = ""
    dkim_sel = ""
    for hdr in msg.get_all("DKIM-Signature") or []:
        s = str(hdr)
        if not dkim_dom:
            m = DKIM_D_RE.search(s)
            if m:
                dkim_dom = m.group(1).lower().strip(".")
        if not dkim_sel:
            ms = DKIM_S_RE.search(s)
            if ms:
                dkim_sel = ms.group(1).lower()[:63]
        if dkim_dom and dkim_sel:
            break
    if not (dkim_dom and dkim_sel):
        for hdr in msg.get_all("Authentication-Results") or []:
            body = features._split_ar_body(str(hdr))
            if not body:
                continue
            for clause in features.parse_ar_clauses(body):
                if clause.method != "dkim":
                    continue
                if not dkim_dom:
                    d_vals = clause.values("header.d")
                    if len(d_vals) == 1:
                        cand = features._extract_ar_domain(d_vals[0], allow_address=False)
                        if (cand and len(cand) <= 253 and "." in cand and ".." not in cand
                                and features._DKIM_DOMAIN_RE.fullmatch(cand)):
                            dkim_dom = cand
                if not dkim_sel:
                    s_vals = clause.values("header.s")
                    if len(s_vals) == 1:
                        cand_s = features._clean_ar_token(s_vals[0]).lower()
                        if cand_s and re.fullmatch(r"[a-z0-9._-]{1,63}", cand_s):
                            dkim_sel = cand_s
                if dkim_dom and dkim_sel:
                    break
            if dkim_dom and dkim_sel:
                break

    relay_dom = ""
    received = msg.get_all("Received") or []
    for hdr in reversed(received):
        m = RECEIVED_FROM_RE.search(str(hdr))
        if m:
            cand = m.group(1).lower().strip(".")
            if not cand.endswith((".local", ".internal", ".localhost")):
                relay_dom = cand
                break
    if not relay_dom and facts:
        relay_dom = str(facts.get("return_path_domain") or "").lower().strip(".")
    return {"dkim_domain": dkim_dom, "dkim_selector": dkim_sel, "relay_domain": relay_dom}


def evaluate_drift(prior: dict[str, Any] | None, *, lang: str | None,
                   dkim_domain: str, relay_domain: str, established: bool,
                   ui_lang: str | None = None) -> dict[str, Any]:
    """Pure comparison of current message infra/language against stored sender history."""
    out: dict[str, Any] = {
        "drifted": False,
        "reasons": [],
        "summary": "",
        "lang": lang,
        "dkim_domain": dkim_domain,
        "relay_domain": relay_domain,
    }
    if not established or not prior:
        return out
    seen_n = int(prior.get("seen_n") or 0)
    if seen_n < MIN_ESTABLISHED_SEEN:
        return out

    reasons: list[str] = []
    # 1. Language shift against a clearly dominant historical language
    lang_counts = _json_dict(prior.get("lang_counts"))
    if lang and lang_counts:
        total_lang = sum(int(v or 0) for v in lang_counts.values())
        dom_lang, dom_n = max(
            ((k, int(v or 0)) for k, v in lang_counts.items()),
            key=lambda kv: kv[1],
        )
        if dom_n >= MIN_ESTABLISHED_SEEN and total_lang > 0 and (dom_n / total_lang) >= 0.75 and lang != dom_lang:
            reasons.append(_tr("tone.lang_shift", lang=ui_lang, prev=dom_lang, count=dom_n, curr=lang))

    # 2. Infrastructure shift: BOTH DKIM domain and relay domain are completely unseen
    prior_dkim = {d.lower() for d in (prior.get("dkim_domains") or ()) if d}
    prior_relay = {d.lower() for d in (prior.get("relay_domains") or ()) if d}
    if prior_dkim and prior_relay and dkim_domain and relay_domain:
        if dkim_domain not in prior_dkim and relay_domain not in prior_relay:
            reasons.append(_tr("tone.unknown_infra", lang=ui_lang, dkim=dkim_domain, relay=relay_domain))

    if reasons:
        out["drifted"] = True
        out["reasons"] = reasons
        out["summary"] = "; ".join(reasons)
    return out


def record_sender_infra(store, mailbox: str, sender: str, msg, body: str, *,
                        facts: dict | None = None,
                        infra_override: dict | None = None,
                        lang_override: str | None = None) -> bool:
    """Post-verdict fail-open write of sender DKIM/relay/language into dokimasia.sender_infra."""
    sender_norm = (sender or "").strip().lower()
    from_dom = str((facts or {}).get("from_domain") or "").strip().lower()
    if is_apple_private_relay(sender_norm) or is_apple_private_relay(from_dom):
        return False
    reg_dom = str((facts or {}).get("registrable_domain") or "").strip().lower()
    if not reg_dom and "@" in sender_norm:
        reg_dom = sender_norm.rsplit("@", 1)[-1].strip(".")
    mb = (mailbox or "").strip().lower()
    if not mb or not reg_dom or store is None or not hasattr(store, "db"):
        return False
    lang = str(lang_override) if lang_override is not None else detect_language(body)
    if isinstance(infra_override, dict):
        infra = {
            "dkim_domain": str(infra_override.get("dkim_domain") or ""),
            "dkim_selector": str(infra_override.get("dkim_selector") or ""),
            "relay_domain": str(infra_override.get("relay_domain") or ""),
        }
    else:
        infra = extract_infra(msg, facts)
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.sender_infra') IS NOT NULL")
            row = cur.fetchone()
            if not row or not _row_values(row)[0]:
                return False
            cur.execute(
                """INSERT INTO dokimasia.sender_infra
                       (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang, n, first_seen, last_seen)
                   VALUES (%s, %s, %s, %s, %s, %s, 1, now(), now())
                   ON CONFLICT (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang)
                   DO UPDATE SET
                       n = dokimasia.sender_infra.n + 1,
                       last_seen = now()""",
                (mb, reg_dom, infra["dkim_domain"], infra["dkim_selector"], infra["relay_domain"], lang or ""),
            )
            _safe_commit(store.db)
        return True
    except Exception:
        _safe_rollback(store.db)
        return False


def check_and_record(store, mailbox: str, sender: str, msg, body: str, *,
                     facts: dict | None = None, established: bool = False,
                     dry_run: bool = False) -> dict[str, Any]:
    """Check infra/language drift against dokimasia.sender_infra and record observation when not dry_run (fail-open)."""
    lang = detect_language(body)
    infra = extract_infra(msg, facts)
    dkim_dom = infra["dkim_domain"]
    relay_dom = infra["relay_domain"]
    base = {
        "drifted": False, "reasons": [], "summary": "",
        "lang": lang, "dkim_domain": dkim_dom, "relay_domain": relay_dom,
    }
    sender_norm = (sender or "").strip().lower()
    from_dom = str((facts or {}).get("from_domain") or "").strip().lower()
    if is_apple_private_relay(sender_norm) or is_apple_private_relay(from_dom):
        # Apple Private Email Relay forwards unrelated third-party senders under appleid.com;
        # aggregating them under one registrable_domain would cause cross-sender language/infra drift.
        return base
    reg_dom = str((facts or {}).get("registrable_domain") or "").strip().lower()
    if not reg_dom and "@" in sender_norm:
        reg_dom = sender_norm.rsplit("@", 1)[-1].strip(".")
    mb = (mailbox or "").strip().lower()
    if not mb or not reg_dom or store is None or not hasattr(store, "db"):
        return base
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.sender_infra') IS NOT NULL")
            row = cur.fetchone()
            if not row or not _row_values(row)[0]:
                return base
            cur.execute(
                """SELECT dkim_d, return_path_dom, primary_lang, n
                FROM dokimasia.sender_infra
                WHERE lower(mailbox) = %s AND registrable_domain = %s""",
                (mb, reg_dom),
            )
            rows = cur.fetchall()
            prior = None
            if rows:
                dkims: list[str] = []
                relays: list[str] = []
                lc: dict[str, int] = {}
                seen_n = 0
                for raw_row in rows:
                    d_d, rp_d, p_l, cnt = _row_values(raw_row)
                    c = int(cnt or 0)
                    seen_n += c
                    if d_d and d_d not in dkims:
                        dkims.append(d_d)
                    if rp_d and rp_d not in relays:
                        relays.append(rp_d)
                    if p_l:
                        lc[p_l] = lc.get(p_l, 0) + c
                prior = {
                    "dkim_domains": dkims,
                    "relay_domains": relays,
                    "lang_counts": lc,
                    "seen_n": seen_n,
                }
            result = evaluate_drift(
                prior, lang=lang, dkim_domain=dkim_dom, relay_domain=relay_dom, established=established
            )
        if not dry_run:
            record_sender_infra(store, mb, sender, msg, body, facts=facts)
        return result
    except Exception:
        _safe_rollback(store.db)
        return base


def domain_peer_line(store, mailbox: str, sender: str, registrable_domain: str, *,
                     is_new_sender: bool, lang: str | None = None) -> str:
    """Return compact prompt context when a new sender shares a non-consumer org domain with known contacts."""
    dom = (registrable_domain or "").strip().lower()
    sender_norm = (sender or "").strip().lower()
    if (not is_new_sender or not dom or dom in CONSUMER_DOMAINS
            or is_apple_private_relay(dom) or is_apple_private_relay(sender_norm)
            or store is None or not hasattr(store, "db")):
        return ""
    try:
        with store.db.cursor() as cur:
            cur.execute(
                """SELECT count(DISTINCT from_addr)::int
                FROM dokimasia.mail
                WHERE lower(mailbox) = lower(%s) AND lower(from_domain) = %s
                  AND lower(from_addr) <> %s AND verdict = 'safe'""",
                (mailbox, dom, sender_norm),
            )
            row = cur.fetchone()
            peers = int((_row_values(row)[0] if row else 0) or 0)
            if peers >= 1:
                return _tr("tone.domain_peer", lang=lang, dom=dom, peers=peers)
    except Exception:
        _safe_rollback(store.db)
    return ""


def derive_mailbox_archetype(
    *,
    total_mails: int,
    cold_rate: float | None,
    two_way_ratio: float | None,
    intent_dist: dict[str, Any] | None,
) -> str:
    """Auto-derive a mailbox behavioral archetype from 90-day measured norms."""
    if int(total_mails or 0) < 30:
        return "low_volume"
    dist = intent_dist if isinstance(intent_dist, dict) else {}
    billing_share = round(
        float(dist.get("invoice") or 0.0) + float(dist.get("payment_request") or 0.0),
        6,
    )
    if billing_share >= 0.45:
        return "transactional_billing"
    if (
        cold_rate is not None
        and float(cold_rate) >= 0.40
        and (two_way_ratio is None or float(two_way_ratio) >= 0.15)
    ):
        return "high_cold_support"
    return "personal_general"


def _extract_mail_intent(ev: dict[str, Any], category: Any) -> str:
    for cand in (
        ev.get("intent"),
        (ev.get("profile_relation") or {}).get("intent") if isinstance(ev.get("profile_relation"), dict) else None,
        (ev.get("campaign_metadata") or {}).get("intent") if isinstance(ev.get("campaign_metadata"), dict) else None,
    ):
        if isinstance(cand, str):
            norm = cand.strip().lower()
            if norm and norm not in ("-", "unknown", "other"):
                return norm
    cat = str(category or "").strip().lower()
    if not cat or cat in ("-", "unknown", "other"):
        return ""
    if cat == "bill":
        mc = ev.get("model_contact") if isinstance(ev.get("model_contact"), dict) else {}
        if str(mc.get("payment_kind") or "").strip().lower() == "manual_payment_request":
            return "payment_request"
        return "invoice"
    return _CATEGORY_TO_INTENT.get(cat, cat)


def refresh_mailbox_profiles(conn, *, window_days: int = 90) -> dict[str, Any]:
    """Derive and upsert rolling 90-day per-mailbox norms into dokimasia.mailbox_profile."""
    win = max(1, int(window_days))
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('dokimasia.mailbox_profile') IS NOT NULL")
        if not _row_values(cur.fetchone())[0]:
            return {"status": "tabel_ontbreekt", "updated": 0, "mailboxes": {}}

        has_v2_cols = _table_has_column(cur, "dokimasia.mailbox_profile", "derived_archetype")

        mailboxes: set[str] = set()
        for tbl, col in (
            ("dokimasia.mailbox", "addr"),
            ("dokimasia.mail", "mailbox"),
            ("dokimasia.msg_copy", "mailbox"),
            ("dokimasia.sender_infra", "mailbox"),
            ("dokimasia.contact_identity_graph", "mailbox"),
            ("dokimasia.thread_state", "mailbox"),
        ):
            cur.execute("SELECT to_regclass(%s) IS NOT NULL", (tbl,))
            if _row_values(cur.fetchone())[0]:
                cur.execute(
                    f"SELECT DISTINCT lower(btrim({col})) FROM {tbl} WHERE {col} IS NOT NULL AND btrim({col}) <> ''"
                )
                mailboxes.update(_row_values(r)[0] for r in cur.fetchall() if _row_values(r)[0])

        cur.execute("SELECT to_regclass('dokimasia.msg_copy') IS NOT NULL AND to_regclass('dokimasia.msg') IS NOT NULL")
        has_msg = bool(_row_values(cur.fetchone())[0])
        cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL")
        has_mail = bool(_row_values(cur.fetchone())[0])
        cur.execute("SELECT to_regclass('dokimasia.sender_infra') IS NOT NULL")
        has_infra = bool(_row_values(cur.fetchone())[0])
        cur.execute("SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL")
        has_idg = bool(_row_values(cur.fetchone())[0])
        cur.execute("SELECT to_regclass('dokimasia.thread_state') IS NOT NULL")
        has_thread = bool(_row_values(cur.fetchone())[0])
        cur.execute("SELECT to_regclass('dokimasia.sender_style_profile') IS NOT NULL")
        has_style = bool(_row_values(cur.fetchone())[0])
        has_style_weights = has_style and _table_has_column(cur, "dokimasia.sender_style_profile", "attach_type_weights")

        summary: dict[str, dict[str, Any]] = {}
        for mb in sorted(mailboxes):
            msg_90d = 0
            if has_msg:
                cur.execute(
                    """SELECT count(DISTINCT mc.mid)::int
                    FROM dokimasia.msg_copy mc
                    JOIN dokimasia.msg m ON m.mid = mc.mid
                    WHERE lower(mc.mailbox) = %s
                      AND m.direction = 'i'
                      AND COALESCE(mc.folder_class, '') NOT IN ('junk', 'trash')
                      AND m.sent_at >= now() - (%s || ' days')::interval""",
                    (mb, win),
                )
                msg_90d = int((_row_values(cur.fetchone())[0] if cur.rowcount != 0 else 0) or 0)

            mail_90d = 0
            cold_n = 0
            freemail_cold_n = 0
            dom_counts: dict[str, int] = {}
            intent_counts: dict[str, int] = {}
            ask_counts: dict[str, int] = {}
            attach_counts: dict[str, float] = {}
            arrivals_15m: dict[int, set[str]] = {}
            arrivals_1h: dict[int, int] = {}

            if has_mail:
                cur.execute(
                    """SELECT decision_evidence, from_domain, from_addr, category, first_seen
                    FROM dokimasia.mail
                    WHERE lower(mailbox) = %s
                      AND status = 'classified'
                      AND first_seen >= EXTRACT(EPOCH FROM (now() - (%s || ' days')::interval))""",
                    (mb, win),
                )
                for raw_row in cur.fetchall():
                    ev_raw, from_dom, from_addr, category, first_seen = _row_values(raw_row)
                    mail_90d += 1
                    ev = _json_dict(ev_raw)
                    hits = ev.get("hits") if isinstance(ev.get("hits"), list) else []
                    pr = ev.get("profile_relation") if isinstance(ev.get("profile_relation"), dict) else {}
                    pr_status = pr.get("status") if pr.get("version") == "profile_relation_v1" else None
                    is_cold_pr = (
                        pr_status == "geen_telling"
                        or (
                            pr_status == "actueel"
                            and isinstance(pr.get("in_n"), int)
                            and isinstance(pr.get("out_n"), int)
                            and pr["in_n"] == 0
                            and pr["out_n"] == 0
                        )
                    )
                    is_cold_row = (
                        is_cold_pr
                        or any(
                            "eerste keer contact" in str(h).lower()
                            or "eerste contact" in str(h).lower()
                            or "first contact" in str(h).lower()
                            for h in hits
                        )
                    )
                    if is_cold_row:
                        cold_n += 1
                        dom_clean = str(from_dom or "").strip().lower()
                        reg_from = features.registrable_domain(dom_clean) if dom_clean else ""
                        if reg_from in features.FREEMAIL or dom_clean in features.FREEMAIL:
                            freemail_cold_n += 1

                    # Intent distribution
                    intent_val = _extract_mail_intent(ev, category)
                    if intent_val:
                        intent_counts[intent_val] = intent_counts.get(intent_val, 0) + 1

                    # Asks distribution
                    mc = ev.get("model_contact") if isinstance(ev.get("model_contact"), dict) else {}
                    asks_map = mc.get("asks_for") if isinstance(mc.get("asks_for"), dict) else (
                        ev.get("asks_for") if isinstance(ev.get("asks_for"), dict) else {}
                    )
                    for ak, av in asks_map.items():
                        if av and str(ak).strip():
                            akey = str(ak).strip().lower()
                            ask_counts[akey] = ask_counts.get(akey, 0) + 1

                    # Attachment MIME types from evidence (if recorded)
                    ev_attaches = ev.get("attach_types")
                    if not isinstance(ev_attaches, list):
                        snap = ev.get("style_snapshot") if isinstance(ev.get("style_snapshot"), dict) else {}
                        ev_attaches = snap.get("attach_types") if isinstance(snap.get("attach_types"), list) else None
                    if not isinstance(ev_attaches, list):
                        sf = ev.get("style_features") if isinstance(ev.get("style_features"), dict) else {}
                        ev_attaches = sf.get("attach_types") if isinstance(sf.get("attach_types"), list) else []
                    for at in ev_attaches:
                        at_norm = str(at or "").strip().lower()
                        if at_norm and "/" in at_norm:
                            attach_counts[at_norm] = attach_counts.get(at_norm, 0.0) + 1.0

                    # Arrival cadence buckets (15m distinct senders, 1h total arrivals)
                    if first_seen is not None:
                        try:
                            ts = float(first_seen)
                            b15 = int(ts // 900)
                            b60 = int(ts // 3600)
                            sender_key = str(from_addr or from_dom or f"anon:{mail_90d}").strip().lower()
                            arrivals_15m.setdefault(b15, set()).add(sender_key)
                            arrivals_1h[b60] = arrivals_1h.get(b60, 0) + 1
                        except (TypeError, ValueError):
                            pass

                    # Collect observed link domains (virustotal + shape_link_hosts)
                    seen_hosts: set[str] = set()
                    for item in (ev.get("virustotal") or ()):
                        if isinstance(item, dict) and isinstance(item.get("host"), str):
                            seen_hosts.add(item["host"].strip().lower())
                    for h in (ev.get("shape_link_hosts") or ()):
                        if isinstance(h, str):
                            seen_hosts.add(h.strip().lower())
                    if not seen_hosts and isinstance(from_dom, str) and from_dom.strip():
                        seen_hosts.add(from_dom.strip().lower())
                    for h in seen_hosts:
                        if h:
                            dom_counts[h] = dom_counts.get(h, 0) + 1

            # Fallback arrival cadence from msg/msg_copy when classified mail rows are absent
            if not arrivals_1h and has_msg and msg_90d > 0:
                cur.execute(
                    """SELECT DISTINCT mc.mid, EXTRACT(EPOCH FROM m.sent_at), lower(COALESCE(m.from_addr, m.from_dom, ''))
                    FROM dokimasia.msg_copy mc
                    JOIN dokimasia.msg m ON m.mid = mc.mid
                    WHERE lower(mc.mailbox) = %s
                      AND m.direction = 'i'
                      AND COALESCE(mc.folder_class, '') NOT IN ('junk', 'trash')
                      AND m.sent_at >= now() - (%s || ' days')::interval""",
                    (mb, win),
                )
                for idx_m, raw_m in enumerate(cur.fetchall(), 1):
                    _mid, ts_val, sender_val = _row_values(raw_m)
                    if ts_val is None:
                        continue
                    try:
                        ts = float(ts_val)
                    except (TypeError, ValueError):
                        continue
                    b15 = int(ts // 900)
                    b60 = int(ts // 3600)
                    s_key = str(sender_val or f"msg:{idx_m}").strip().lower()
                    arrivals_15m.setdefault(b15, set()).add(s_key)
                    arrivals_1h[b60] = arrivals_1h.get(b60, 0) + 1

            # Fallback attachment MIME distribution from sender_style_profile when mail evidence has none
            if not attach_counts and has_style:
                if has_style_weights:
                    cur.execute(
                        """SELECT attach_type_weights, typical_attach_types
                        FROM dokimasia.sender_style_profile
                        WHERE lower(mailbox) = %s
                          AND updated_at >= now() - (%s || ' days')::interval""",
                        (mb, win),
                    )
                    for raw_s in cur.fetchall():
                        w_raw, arr_raw = _row_values(raw_s)
                        w_map = _json_dict(w_raw)
                        if w_map:
                            for k, v in w_map.items():
                                k_norm = str(k or "").strip().lower()
                                try:
                                    vf = float(v)
                                except (TypeError, ValueError):
                                    continue
                                if k_norm and "/" in k_norm and vf > 0:
                                    attach_counts[k_norm] = attach_counts.get(k_norm, 0.0) + vf
                        else:
                            for at in (arr_raw or ()):
                                at_norm = str(at or "").strip().lower()
                                if at_norm and "/" in at_norm:
                                    attach_counts[at_norm] = attach_counts.get(at_norm, 0.0) + 1.0
                else:
                    cur.execute(
                        """SELECT typical_attach_types
                        FROM dokimasia.sender_style_profile
                        WHERE lower(mailbox) = %s
                          AND updated_at >= now() - (%s || ' days')::interval""",
                        (mb, win),
                    )
                    for raw_s in cur.fetchall():
                        arr_raw = _row_values(raw_s)[0]
                        for at in (arr_raw or ()):
                            at_norm = str(at or "").strip().lower()
                            if at_norm and "/" in at_norm:
                                attach_counts[at_norm] = attach_counts.get(at_norm, 0.0) + 1.0

            total_mails = max(msg_90d, mail_90d)
            cold_rate = round(cold_n / mail_90d, 4) if mail_90d > 0 else None
            freemail_cold_rate = round(freemail_cold_n / mail_90d, 4) if mail_90d > 0 else None

            intent_sum = sum(intent_counts.values())
            intent_dist = (
                {
                    k: round(v / intent_sum, 4)
                    for k, v in sorted(intent_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
                }
                if intent_sum > 0 else {}
            )
            ask_rate_by_type = (
                {k: round(v / mail_90d, 4) for k, v in sorted(ask_counts.items())}
                if mail_90d > 0 and ask_counts else {}
            )
            attach_sum = sum(attach_counts.values())
            attach_type_dist = (
                {
                    k: round(v / attach_sum, 4)
                    for k, v in sorted(attach_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:15]
                }
                if attach_sum > 0 else {}
            )

            two_way_ratio: float | None = None
            if has_idg:
                cur.execute(
                    """SELECT count(*)::int,
                              count(*) FILTER (
                                  WHERE maturity_tier IN ('mature_two_way', 'fresh_two_way')
                                     OR (in_n > 0 AND out_n > 0)
                              )::int
                    FROM dokimasia.contact_identity_graph
                    WHERE lower(btrim(mailbox)) = %s
                      AND (in_n > 0 OR out_n > 0)
                      AND (last_seen IS NULL OR last_seen >= now() - (%s || ' days')::interval)""",
                    (mb, win),
                )
                idg_row = cur.fetchone()
                if idg_row:
                    tot_c, tw_c = _row_values(idg_row)
                    if int(tot_c or 0) > 0:
                        two_way_ratio = round(int(tw_c or 0) / int(tot_c), 4)

            user_initiation_rate: float | None = None
            if has_thread:
                cur.execute(
                    """SELECT count(*) FILTER (WHERE initiated_by IN ('user_sent', 'external'))::int,
                              count(*) FILTER (WHERE initiated_by = 'user_sent')::int
                    FROM dokimasia.thread_state
                    WHERE lower(btrim(mailbox)) = %s
                      AND last_turn_at >= now() - (%s || ' days')::interval""",
                    (mb, win),
                )
                th_row = cur.fetchone()
                if th_row:
                    known_t, user_t = _row_values(th_row)
                    if int(known_t or 0) > 0:
                        user_initiation_rate = round(int(user_t or 0) / int(known_t), 4)

            distinct_senders_15m_p95 = _percentile(
                [len(s) for s in arrivals_15m.values()], 0.95
            )
            hourly_arrivals_p95 = _percentile(
                list(arrivals_1h.values()), 0.95
            )

            derived_archetype = derive_mailbox_archetype(
                total_mails=total_mails,
                cold_rate=cold_rate,
                two_way_ratio=two_way_ratio,
                intent_dist=intent_dist,
            )

            lang_totals: dict[str, int] = {}
            if has_infra:
                cur.execute(
                    """SELECT primary_lang, COALESCE(sum(n), 0)::int
                    FROM dokimasia.sender_infra
                    WHERE lower(mailbox) = %s
                      AND primary_lang <> ''
                      AND last_seen >= now() - (%s || ' days')::interval
                    GROUP BY primary_lang""",
                    (mb, win),
                )
                for raw_l in cur.fetchall():
                    lg, cnt = _row_values(raw_l)
                    if lg and int(cnt or 0) > 0:
                        lang_totals[str(lg)] = int(cnt)
            lang_sum = sum(lang_totals.values())
            primary_langs = (
                {k: round(v / lang_sum, 4) for k, v in sorted(lang_totals.items())}
                if lang_sum > 0 else {}
            )
            top_link_domains = [
                d for d, _ in sorted(dom_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
            ]

            if has_v2_cols:
                cur.execute(
                    """INSERT INTO dokimasia.mailbox_profile
                           (mailbox, window_days, total_mails, cold_rate, primary_langs, top_link_domains,
                            freemail_cold_rate, intent_dist, ask_rate_by_type, attach_type_dist,
                            two_way_ratio, user_initiation_rate, distinct_senders_15m_p95,
                            hourly_arrivals_p95, derived_archetype, computed_at)
                       VALUES (%s, %s, %s, %s, %s::jsonb, %s,
                               %s, %s::jsonb, %s::jsonb, %s::jsonb,
                               %s, %s, %s, %s, %s, now())
                       ON CONFLICT (mailbox) DO UPDATE SET
                           window_days = EXCLUDED.window_days,
                           total_mails = EXCLUDED.total_mails,
                           cold_rate = EXCLUDED.cold_rate,
                           primary_langs = EXCLUDED.primary_langs,
                           top_link_domains = EXCLUDED.top_link_domains,
                           freemail_cold_rate = EXCLUDED.freemail_cold_rate,
                           intent_dist = EXCLUDED.intent_dist,
                           ask_rate_by_type = EXCLUDED.ask_rate_by_type,
                           attach_type_dist = EXCLUDED.attach_type_dist,
                           two_way_ratio = EXCLUDED.two_way_ratio,
                           user_initiation_rate = EXCLUDED.user_initiation_rate,
                           distinct_senders_15m_p95 = EXCLUDED.distinct_senders_15m_p95,
                           hourly_arrivals_p95 = EXCLUDED.hourly_arrivals_p95,
                           derived_archetype = EXCLUDED.derived_archetype,
                           computed_at = now()""",
                    (
                        mb, win, total_mails, cold_rate,
                        json.dumps(primary_langs, sort_keys=True),
                        top_link_domains,
                        freemail_cold_rate,
                        json.dumps(intent_dist, sort_keys=True),
                        json.dumps(ask_rate_by_type, sort_keys=True),
                        json.dumps(attach_type_dist, sort_keys=True),
                        two_way_ratio,
                        user_initiation_rate,
                        distinct_senders_15m_p95,
                        hourly_arrivals_p95,
                        derived_archetype,
                    ),
                )
            else:
                cur.execute(
                    """INSERT INTO dokimasia.mailbox_profile
                           (mailbox, window_days, total_mails, cold_rate, primary_langs, top_link_domains, computed_at)
                       VALUES (%s, %s, %s, %s, %s::jsonb, %s, now())
                       ON CONFLICT (mailbox) DO UPDATE SET
                           window_days = EXCLUDED.window_days,
                           total_mails = EXCLUDED.total_mails,
                           cold_rate = EXCLUDED.cold_rate,
                           primary_langs = EXCLUDED.primary_langs,
                           top_link_domains = EXCLUDED.top_link_domains,
                           computed_at = now()""",
                    (mb, win, total_mails, cold_rate, json.dumps(primary_langs, sort_keys=True), top_link_domains),
                )
            summary[mb] = {
                "total_mails": total_mails,
                "cold_rate": cold_rate,
                "freemail_cold_rate": freemail_cold_rate,
                "primary_langs": primary_langs,
                "top_link_domains_n": len(top_link_domains),
                "intent_dist": intent_dist,
                "ask_rate_by_type": ask_rate_by_type,
                "attach_type_dist": attach_type_dist,
                "two_way_ratio": two_way_ratio,
                "user_initiation_rate": user_initiation_rate,
                "distinct_senders_15m_p95": distinct_senders_15m_p95,
                "hourly_arrivals_p95": hourly_arrivals_p95,
                "derived_archetype": derived_archetype,
            }
    _safe_commit(conn)
    return {"status": "ok", "updated": len(summary), "mailboxes": summary}


def load_mailbox_profile(store, mailbox: str) -> dict[str, Any] | None:
    """Load the per-mailbox behavioral profile from dokimasia.mailbox_profile (fail-open, pre-004 safe)."""
    mb = (mailbox or "").strip().lower()
    if not mb or store is None or not hasattr(store, "db"):
        return None
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.mailbox_profile') IS NOT NULL")
            reg = cur.fetchone()
            if not reg or not _row_values(reg)[0]:
                return None
            has_v2 = _table_has_column(cur, "dokimasia.mailbox_profile", "derived_archetype")
            if has_v2:
                cur.execute(
                    """SELECT mailbox, window_days, total_mails, cold_rate, primary_langs, top_link_domains,
                              freemail_cold_rate, intent_dist, ask_rate_by_type, attach_type_dist,
                              two_way_ratio, user_initiation_rate, distinct_senders_15m_p95,
                              hourly_arrivals_p95, derived_archetype, computed_at
                    FROM dokimasia.mailbox_profile
                    WHERE lower(mailbox) = lower(%s)""",
                    (mb,),
                )
                row = cur.fetchone()
                if not row:
                    return None
                (
                    r_mb, r_win, r_total, r_cold, r_langs, r_links,
                    r_fcold, r_intents, r_asks, r_attaches,
                    r_tw, r_uinit, r_p95_15m, r_p95_1h, r_arch, r_comp,
                ) = _row_values(row)
                total = int(r_total or 0)
                cold = float(r_cold) if r_cold is not None else None
                tw = float(r_tw) if r_tw is not None else None
                intents = _json_dict(r_intents)
                arch = str(r_arch or "").strip() or derive_mailbox_archetype(
                    total_mails=total, cold_rate=cold, two_way_ratio=tw, intent_dist=intents
                )
                return {
                    "mailbox": str(r_mb or mb).lower(),
                    "window_days": int(r_win or 90),
                    "total_mails": total,
                    "cold_rate": cold,
                    "primary_langs": _json_dict(r_langs),
                    "top_link_domains": list(r_links or ()),
                    "freemail_cold_rate": float(r_fcold) if r_fcold is not None else None,
                    "intent_dist": intents,
                    "ask_rate_by_type": _json_dict(r_asks),
                    "attach_type_dist": _json_dict(r_attaches),
                    "two_way_ratio": tw,
                    "user_initiation_rate": float(r_uinit) if r_uinit is not None else None,
                    "distinct_senders_15m_p95": float(r_p95_15m) if r_p95_15m is not None else None,
                    "hourly_arrivals_p95": float(r_p95_1h) if r_p95_1h is not None else None,
                    "derived_archetype": arch,
                    "computed_at": r_comp,
                }
            cur.execute(
                """SELECT mailbox, window_days, total_mails, cold_rate, primary_langs, top_link_domains, computed_at
                FROM dokimasia.mailbox_profile
                WHERE lower(mailbox) = lower(%s)""",
                (mb,),
            )
            row = cur.fetchone()
            if not row:
                return None
            r_mb, r_win, r_total, r_cold, r_langs, r_links, r_comp = _row_values(row)
            total = int(r_total or 0)
            cold = float(r_cold) if r_cold is not None else None
            return {
                "mailbox": str(r_mb or mb).lower(),
                "window_days": int(r_win or 90),
                "total_mails": total,
                "cold_rate": cold,
                "primary_langs": _json_dict(r_langs),
                "top_link_domains": list(r_links or ()),
                "freemail_cold_rate": None,
                "intent_dist": {},
                "ask_rate_by_type": {},
                "attach_type_dist": {},
                "two_way_ratio": None,
                "user_initiation_rate": None,
                "distinct_senders_15m_p95": None,
                "hourly_arrivals_p95": None,
                "derived_archetype": derive_mailbox_archetype(
                    total_mails=total, cold_rate=cold, two_way_ratio=None, intent_dist={}
                ),
                "computed_at": r_comp,
            }
    except Exception:
        _safe_rollback(store.db)
        return None


def evaluate_mailbox_surprise(
    profile: dict[str, Any] | None,
    *,
    asks_for: dict[str, Any] | None,
    attach_types: Any = (),
    is_cold: bool = False,
    has_external_links: bool = False,
) -> dict[str, Any]:
    """Compare message asks/channel against the mailbox's 90-day behavioral baseline."""
    if not isinstance(profile, dict):
        return {
            "high_surprise": False,
            "surprise_asks": [],
            "low_surprise_support": False,
            "archetype": "low_volume",
            "reason": "",
        }
    total_mails = int(profile.get("total_mails") or 0)
    intent_dist = _json_dict(profile.get("intent_dist"))
    archetype = str(profile.get("derived_archetype") or "").strip() or derive_mailbox_archetype(
        total_mails=total_mails,
        cold_rate=profile.get("cold_rate"),
        two_way_ratio=profile.get("two_way_ratio"),
        intent_dist=intent_dist,
    )
    asks = asks_for if isinstance(asks_for, dict) else {}
    ask_rates = _json_dict(profile.get("ask_rate_by_type"))

    surprise_asks: list[str] = []
    if total_mails >= 30:
        for k in SENSITIVE_SURPRISE_ASKS:
            if bool(asks.get(k)) and float(ask_rates.get(k) or 0.0) < 0.02:
                surprise_asks.append(k)
    high_surprise = bool(surprise_asks)

    norm_attaches = {
        str(a).strip().lower()
        for a in (attach_types or ())
        if a and str(a).strip()
    }
    any_sensitive_ask = any(bool(asks.get(k)) for k in ALL_SENSITIVE_ASKS)
    low_surprise_support = bool(
        archetype == "high_cold_support"
        and is_cold
        and not has_external_links
        and not any_sensitive_ask
        and norm_attaches.issubset(ROUTINE_SUPPORT_ATTACH_TYPES)
    )

    reason = ""
    if high_surprise:
        reason = f"unusual_ask:{','.join(surprise_asks)}"
    elif low_surprise_support:
        reason = "high_cold_support_routine_inquiry"

    return {
        "high_surprise": high_surprise,
        "surprise_asks": surprise_asks,
        "low_surprise_support": low_surprise_support,
        "archetype": archetype,
        "reason": reason,
    }


def mailbox_profile_line(store, mailbox: str, *, lang: str | None = None) -> str:
    """Return compact 1-line mailbox norm from dokimasia.mailbox_profile when total_mails >= 10 (fail-open)."""
    prof = load_mailbox_profile(store, mailbox)
    if not prof or int(prof.get("total_mails") or 0) < 10:
        return ""
    target_lang = _effective_lang(lang)
    total = int(prof["total_mails"])
    win = int(prof.get("window_days") or 90)
    dist = prof.get("primary_langs") or {}
    cold_rate = prof.get("cold_rate")
    two_way = prof.get("two_way_ratio")
    archetype = str(prof.get("derived_archetype") or "low_volume")
    intents = prof.get("intent_dist") or {}

    bits: list[str] = []
    if isinstance(dist, dict) and dist:
        top = sorted(((k, float(v)) for k, v in dist.items()), key=lambda kv: -kv[1])[:3]
        lang_str = ", ".join(f"{k} {int(round(v * 100))}%" for k, v in top if v >= 0.05)
        if lang_str:
            bits.append(i18n.t("tone.mailbox_langs", lang=target_lang, langs=lang_str))
    if cold_rate is not None:
        bits.append(i18n.t("tone.mailbox_cold", lang=target_lang, pct=int(round(float(cold_rate) * 100))))
    if archetype and archetype != "low_volume":
        meta = i18n.lookup("MAILBOX_ARCHETYPE_META", archetype, lang=target_lang)
        arch_label = meta[0] if isinstance(meta, (tuple, list)) and meta else archetype
        bits.append(i18n.t("tone.mailbox_archetype", lang=target_lang, archetype=arch_label))
    if two_way is not None:
        bits.append(i18n.t("tone.mailbox_two_way", lang=target_lang, pct=int(round(float(two_way) * 100))))
    if isinstance(intents, dict) and intents:
        top_int = sorted(((k, float(v)) for k, v in intents.items()), key=lambda kv: (-kv[1], kv[0]))[:2]
        int_parts = []
        for k, v in top_int:
            if v >= 0.10:
                lbl = i18n.lookup("INTENTS", k, k, lang=target_lang)
                int_parts.append(f"{lbl} {int(round(v * 100))}%")
        if int_parts:
            bits.append(i18n.t("tone.mailbox_top_intents", lang=target_lang, intents=", ".join(int_parts)))
    if not bits:
        return ""
    return i18n.t("tone.mailbox_profile", lang=target_lang, win=win, total=total, bits="; ".join(bits))


if __name__ == "__main__":
    import argparse
    from contextlib import closing
    import psycopg2
    from . import baseline as _baseline

    ap = argparse.ArgumentParser(description="Dokimasia Rank 6 mailbox profile helper.")
    ap.add_argument("--refresh-profiles", action="store_true", help="Recompute dokimasia.mailbox_profile for all mailboxes")
    ap.add_argument("--window-days", type=int, default=90)
    args = ap.parse_args()
    if args.refresh_profiles:
        dsn = _baseline.resolve_dsn()
        if not dsn:
            raise SystemExit("DOKIMASIA_DSN unavailable")
        with closing(psycopg2.connect(dsn, connect_timeout=5, options="-c statement_timeout=15000")) as conn:
            res = refresh_mailbox_profiles(conn, window_days=args.window_days)
        print(json.dumps(res, sort_keys=True))
        raise SystemExit(0 if res.get("status") == "ok" else 2)
