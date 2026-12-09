"""Rank 6 pure-Python language/tone & sender infrastructure drift + domain-peer context.

Zero external libraries, zero network calls. Tracks per-(mailbox, sender) DKIM/relay
infrastructure and dominant message language in dokimasia.sender_infra, plus compact
domain-peer and mailbox-profile context for the classifier prompt.
"""
from __future__ import annotations

import json
import re
from typing import Any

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
    "ziggo.nl", "kpnmail.nl", "xs4all.nl", "hetnet.nl", "planet.nl", "upcmail.nl",
    "chello.nl", "home.nl", "casema.nl", "telfort.nl", "caiway.nl", "zeelandnet.nl",
})

WORD_RE = re.compile(r"[a-zA-ZÀ-ÿ]{2,}")
DKIM_D_RE = re.compile(r"\b(?:header\.)?d=([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
DKIM_S_RE = re.compile(r"\bs=([a-z0-9._-]{1,63})\b", re.I)
RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([a-z0-9.-]+\.[a-z]{2,})\b", re.I)
MIN_WORDS = 12
MIN_ESTABLISHED_SEEN = 3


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
    for hdr in (msg.get_all("DKIM-Signature") or []) + (msg.get_all("Authentication-Results") or []):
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
                   dkim_domain: str, relay_domain: str, established: bool) -> dict[str, Any]:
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
    lang_counts = prior.get("lang_counts") or {}
    if isinstance(lang_counts, str):
        try:
            lang_counts = json.loads(lang_counts)
        except ValueError:
            lang_counts = {}
    if lang and isinstance(lang_counts, dict) and lang_counts:
        total_lang = sum(int(v or 0) for v in lang_counts.values())
        dom_lang, dom_n = max(
            ((k, int(v or 0)) for k, v in lang_counts.items()),
            key=lambda kv: kv[1],
        )
        if dom_n >= MIN_ESTABLISHED_SEEN and total_lang > 0 and (dom_n / total_lang) >= 0.75 and lang != dom_lang:
            reasons.append(f"taalverschuiving: eerder {dom_lang} ({dom_n}x), nu {lang}")

    # 2. Infrastructure shift: BOTH DKIM domain and relay domain are completely unseen
    prior_dkim = {d.lower() for d in (prior.get("dkim_domains") or ()) if d}
    prior_relay = {d.lower() for d in (prior.get("relay_domains") or ()) if d}
    if prior_dkim and prior_relay and dkim_domain and relay_domain:
        if dkim_domain not in prior_dkim and relay_domain not in prior_relay:
            reasons.append(f"onbekende verzendinfrastructuur (DKIM {dkim_domain}, relay {relay_domain})")

    if reasons:
        out["drifted"] = True
        out["reasons"] = reasons
        out["summary"] = "; ".join(reasons)
    return out


def check_and_record(store, mailbox: str, sender: str, msg, body: str, *,
                     facts: dict | None = None, established: bool = False,
                     dry_run: bool = False) -> dict[str, Any]:
    """Check infra/language drift against dokimasia.sender_infra and record observation (fail-open)."""
    lang = detect_language(body)
    infra = extract_infra(msg, facts)
    dkim_dom = infra["dkim_domain"]
    dkim_sel = infra["dkim_selector"]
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
    if not reg_dom or not hasattr(store, "db"):
        return base
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.sender_infra') IS NOT NULL")
            if not cur.fetchone()[0]:
                return base
            cur.execute(
                """SELECT dkim_d, return_path_dom, primary_lang, n
                FROM dokimasia.sender_infra
                WHERE mailbox = %s AND registrable_domain = %s""",
                (mailbox, reg_dom),
            )
            rows = cur.fetchall()
            prior = None
            if rows:
                dkims: list[str] = []
                relays: list[str] = []
                lc: dict[str, int] = {}
                seen_n = 0
                for d_d, rp_d, p_l, cnt in rows:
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
                cur.execute(
                    """INSERT INTO dokimasia.sender_infra
                           (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang, n, first_seen, last_seen)
                       VALUES (%s, %s, %s, %s, %s, %s, 1, now(), now())
                       ON CONFLICT (mailbox, registrable_domain, dkim_d, dkim_s, return_path_dom, primary_lang)
                       DO UPDATE SET
                           n = dokimasia.sender_infra.n + 1,
                           last_seen = now()""",
                    (mailbox, reg_dom, dkim_dom, dkim_sel, relay_dom, lang or ""),
                )
                store.db.commit()
            return result
    except Exception:
        try:
            store.db.rollback()
        except Exception:
            pass
        return base


def domain_peer_line(store, mailbox: str, sender: str, registrable_domain: str, *,
                     is_new_sender: bool) -> str:
    """Return compact prompt context when a new sender shares a non-consumer org domain with known contacts."""
    dom = (registrable_domain or "").strip().lower()
    sender_norm = (sender or "").strip().lower()
    if (not is_new_sender or not dom or dom in CONSUMER_DOMAINS
            or is_apple_private_relay(dom) or is_apple_private_relay(sender_norm)
            or not hasattr(store, "db")):
        return ""
    try:
        with store.db.cursor() as cur:
            cur.execute(
                """SELECT count(DISTINCT from_addr)::int
                FROM dokimasia.mail
                WHERE mailbox = %s AND lower(from_domain) = %s
                  AND lower(from_addr) <> %s AND verdict = 'safe'""",
                (mailbox, dom, sender_norm),
            )
            peers = int((cur.fetchone() or [0])[0] or 0)
            if peers >= 1:
                return (
                    f"Domein-collega (eigen meting): nieuw adres op bekend organisatiedomein {dom} "
                    f"({peers} eerder veilig adres op dit domein) — context, geen vrijspraak.\n"
                )
    except Exception:
        try:
            store.db.rollback()
        except Exception:
            pass
    return ""


def refresh_mailbox_profiles(conn, *, window_days: int = 90) -> dict[str, Any]:
    """Derive and upsert rolling 90-day per-mailbox norms into dokimasia.mailbox_profile."""
    win = max(1, int(window_days))
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('dokimasia.mailbox_profile') IS NOT NULL")
        if not cur.fetchone()[0]:
            return {"status": "tabel_ontbreekt", "updated": 0, "mailboxes": {}}

        mailboxes: set[str] = set()
        for tbl, col in (("dokimasia.mailbox", "addr"), ("dokimasia.mail", "mailbox"),
                         ("dokimasia.msg_copy", "mailbox"), ("dokimasia.sender_infra", "mailbox")):
            cur.execute("SELECT to_regclass(%s) IS NOT NULL", (tbl,))
            if cur.fetchone()[0]:
                cur.execute(f"SELECT DISTINCT lower(btrim({col})) FROM {tbl} WHERE {col} IS NOT NULL AND btrim({col}) <> ''")
                mailboxes.update(r[0] for r in cur.fetchall() if r[0])

        cur.execute("SELECT to_regclass('dokimasia.msg_copy') IS NOT NULL AND to_regclass('dokimasia.msg') IS NOT NULL")
        has_msg = bool(cur.fetchone()[0])
        cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL")
        has_mail = bool(cur.fetchone()[0])
        cur.execute("SELECT to_regclass('dokimasia.sender_infra') IS NOT NULL")
        has_infra = bool(cur.fetchone()[0])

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
                msg_90d = int((cur.fetchone() or [0])[0] or 0)

            mail_90d = 0
            cold_n = 0
            dom_counts: dict[str, int] = {}
            if has_mail:
                cur.execute(
                    """SELECT decision_evidence, from_domain
                    FROM dokimasia.mail
                    WHERE lower(mailbox) = %s
                      AND status = 'classified'
                      AND first_seen >= EXTRACT(EPOCH FROM (now() - (%s || ' days')::interval))""",
                    (mb, win),
                )
                for ev_raw, from_dom in cur.fetchall():
                    mail_90d += 1
                    ev: dict[str, Any] = {}
                    if isinstance(ev_raw, dict):
                        ev = ev_raw
                    elif isinstance(ev_raw, str) and ev_raw.strip().startswith("{"):
                        try:
                            ev = json.loads(ev_raw)
                        except ValueError:
                            ev = {}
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
                    if (
                        is_cold_pr
                        or any("eerste keer contact" in str(h).lower() or "eerste contact" in str(h).lower() for h in hits)
                    ):
                        cold_n += 1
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

            total_mails = max(msg_90d, mail_90d)
            cold_rate = round(cold_n / mail_90d, 4) if mail_90d > 0 else None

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
                for lg, cnt in cur.fetchall():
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
                "primary_langs": primary_langs,
                "top_link_domains_n": len(top_link_domains),
            }
    conn.commit()
    return {"status": "ok", "updated": len(summary), "mailboxes": summary}


def mailbox_profile_line(store, mailbox: str) -> str:
    """Return compact 1-line mailbox norm from dokimasia.mailbox_profile when total_mails >= 10 (fail-open)."""
    if not hasattr(store, "db"):
        return ""
    try:
        with store.db.cursor() as cur:
            cur.execute("SELECT to_regclass('dokimasia.mailbox_profile') IS NOT NULL")
            if not cur.fetchone()[0]:
                return ""
            cur.execute(
                "SELECT primary_langs, total_mails, cold_rate, window_days FROM dokimasia.mailbox_profile WHERE lower(mailbox) = lower(%s)",
                (mailbox,),
            )
            row = cur.fetchone()
            if not row or int(row[1] or 0) < 10:
                return ""
            dist = row[0] or {}
            total = int(row[1])
            cold_rate = float(row[2]) if row[2] is not None else None
            win = int(row[3] or 90)
            bits: list[str] = []
            if isinstance(dist, dict) and dist:
                top = sorted(((k, float(v)) for k, v in dist.items()), key=lambda kv: -kv[1])[:3]
                lang_str = ", ".join(f"{k} {int(round(v * 100))}%" for k, v in top if v >= 0.05)
                if lang_str:
                    bits.append(f"talen {lang_str}")
            if cold_rate is not None:
                bits.append(f"koud contact {int(round(cold_rate * 100))}%")
            if bits:
                return f"Mailbox-profiel (eigen meting, {win}d, N={total}): {'; '.join(bits)} — context, geen vrijspraak.\n"
    except Exception:
        try:
            store.db.rollback()
        except Exception:
            pass
    return ""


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
