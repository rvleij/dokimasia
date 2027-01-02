#!/usr/bin/env python3
"""Operator CLI to seed Rank 1 tactic_memory from Hermes dossiers, reviews, and read-only IMAP.

Privacy & safety contract:
- Never stores raw mail bodies, email addresses, IBANs, phone numbers, or URLs.
- IMAP scans use read-only EXAMINE and BODY.PEEK[] only (never sets \\Seen, never writes flags).
- Strictly refuses Trash (R1).
"""
from __future__ import annotations

import argparse
from contextlib import closing
import datetime as dt
import email
import email.policy
import imaplib
import json
import os
from pathlib import Path
import re
import ssl
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import baseline, config as cfg_mod, features, tactic_memory as tm
from dokimasia.escalation import address_class, subject_class

FORBIDDEN_FOLDERS = {"trash", "deleted", "deleted items", "deleted messages", "prullenbak", "verwijderde items"}
SKIP_DOSSIER_PREFIXES = ("phase0-",)
SKIP_DOSSIER_SUBSTRINGS = ("betaalvloer-test", "betaalvloer-after-feedback")

SCAM_MARKERS = (
    "phantom recruiter", "phantom_recruiter", "scam", "phishing", "cv-mill", "cv mill",
    "oplichting", "fraud", "credential", "paid document", "verdict=scam", "verdict=phishing",
    "verdict=phantom_recruiter", "do_not_reply",
)
FP_MARKERS = (
    "genuine", "false positive", "false_positive", "benign", "legitimate", "legitiem",
    "verdict=safe", "verdict=genuine", "verdict=benign", "bulk_marketing", "vendor marketing",
    "hulpvraag", "action=none",
)


def parse_dossier(path: Path) -> dict | None:
    """Extract a PII-stripped tactic card from a Hermes markdown dossier, or None if non-tactic."""
    name = path.name
    low_name = name.lower()
    if any(low_name.startswith(p) for p in SKIP_DOSSIER_PREFIXES):
        return None
    if any(sub in low_name for sub in SKIP_DOSSIER_SUBSTRINGS):
        return None
    text = path.read_text(encoding="utf-8", errors="replace")
    verdict_m = re.search(r"##\s*Verdict\s*\n+(.*?)(?:\n##\s|\Z)", text, re.S | re.I)
    action_m = re.search(r"##\s*Action\s*\n+(.*?)(?:\n##\s|\Z)", text, re.S | re.I)
    stage_m = re.search(r"##\s*(?:\d+\.\s*)?(?:Stage|Why tier 2|Campaign match)[^\n]*\n+(.*?)(?:\n##\s|\Z)", text, re.S | re.I)
    verdict_block = (verdict_m.group(1) if verdict_m else "").strip()
    action_block = (action_m.group(1) if action_m else "").strip()
    extra_block = (stage_m.group(1) if stage_m else "").strip()
    verdict_lead = re.sub(r"[*_`#]+", " ", verdict_block[:160]).strip().lower()
    action_low = action_block.lower()
    combined = (verdict_block + "\n" + action_block).lower()

    label = None
    if verdict_lead.startswith("bulk spam") or "verdict=bulk_spam" in action_low:
        return None
    if (verdict_lead.startswith(("genuine", "legitiem", "false positive", "false_positive", "benign"))
            or any(m in action_low for m in ("verdict=genuine", "verdict=safe", "verdict=benign"))):
        label = "false_positive"
    elif any(m in combined for m in SCAM_MARKERS):
        label = "scam"
    elif any(m in combined for m in FP_MARKERS):
        label = "false_positive"
    if not label:
        return None

    verdict_clean = re.sub(r"[*_`#]+", " ", verdict_block)
    extra_clean = re.sub(r"[*_`#|]+", " ", extra_block[:240])
    tags = ["dossier", label]
    if "recruiter" in combined or "cv" in combined:
        tags.append("recruiter")
    if "vve" in low_name or "vve" in combined:
        tags.append("vve")
    if "siemens" in low_name or "black-friday" in low_name:
        tags.append("promo")
    # Align scam recruiter dossier cards with live build_query_text() phrasing for strong cosine recall.
    lead = ""
    if label == "scam" and "recruiter" in tags:
        lead = "afzender:freemail | persoonlijke benadering | koude recruiter CV-specialist funnel | "
    raw_summary = f"{lead}{verdict_clean} {extra_clean}".strip()
    summary = tm.sanitize_tactic_text(raw_summary, max_chars=tm.MAX_SUMMARY_CHARS)
    if len(summary) < 10:
        return None
    return {
        "source_kind": "dossier",
        "source_ref": f"dossier_file:{name}",
        "label": label,
        "tactic_summary": summary,
        "tags": sorted(set(tags)),
    }


def _imap_tactic_card(raw_bytes: bytes, *, folder: str, uidvalidity: int, uid: int, label: str) -> dict | None:
    msg = email.message_from_bytes(raw_bytes, policy=email.policy.default)
    # Never seed commercial newsletters / bulk promos from Junk as social-engineering scams.
    if label == "scam" and features.bulk_reason(msg):
        return None
    facts = features.sender_facts(msg)
    subj = str(msg.get("Subject") or "")
    s_cls = subject_class(subj)
    a_cls = address_class(facts.get("from_addr") or "")
    body = features.body_text(msg, max_chars=400)
    # Strip any leftover truncated HTML/CSS tags from partial 16KB IMAP peeks.
    body = re.sub(r"<style\b[^>]*>.*", " ", body, flags=re.I | re.S)
    body = re.sub(r"<[^>]+>", " ", body)
    links = features.extract_links(msg, max_links=5)
    attachments = features.attachments_summary(msg, limit=3)
    sender_kind = "freemail" if facts.get("freemail") else "domein"
    prefix = "Bevestigde spam/scam uit Junk" if label == "scam" else "Legitiem gearchiveerd patroon"
    parts = [f"{prefix} ({sender_kind}, {a_cls})"]
    if s_cls:
        parts.append(f"onderwerpvorm '{s_cls}'")
    if links:
        parts.append(f"{len(links)} link(s)")
    if attachments:
        parts.append("met bijlage")
    excerpt = tm.sanitize_tactic_text(body, max_chars=200)
    if excerpt:
        parts.append("inhoud: " + excerpt)
    summary = tm.sanitize_tactic_text("; ".join(parts), max_chars=tm.MAX_SUMMARY_CHARS)
    if len(summary) < 15:
        return None
    dedupe_key = f"{label}:{facts.get('registrable_domain') or 'unknown'}:{s_cls or a_cls}"
    return {
        "dedupe_key": dedupe_key,
        "source_kind": "imap_seed",
        "source_ref": f"imap:{folder}:{uidvalidity}:{uid}",
        "label": label,
        "tactic_summary": summary,
        "tags": ["imap_seed", folder.lower().replace(" ", "_"), sender_kind],
    }


def scan_imap_for_tactics(cfg, *, folders: list[str], months: int, limit: int,
                          conn=None) -> list[dict]:
    """Read-only EXAMINE + BODY.PEEK scan of Junk/Archive; strictly refuses Trash."""
    for folder in folders:
        if folder.strip().lower() in FORBIDDEN_FOLDERS:
            raise ValueError(f"forbidden folder (R1): {folder}")

    # Load previously flagged message-ids from mail table so Archive seeding prioritizes real FP recoveries.
    flagged_mids: set[str] = set()
    if conn is not None:
        with conn.cursor() as cur:
            cur.execute(
                """SELECT message_id FROM dokimasia.mail
                WHERE mailbox = %s AND status = 'classified'
                  AND verdict IN ('review', 'suspicious', 'phishing')
                  AND message_id IS NOT NULL""",
                (cfg.imap.mailbox,),
            )
            flagged_mids = {r[0] for r in cur.fetchall() if r[0]}

    since_date = (dt.date.today() - dt.timedelta(days=max(1, months) * 30)).strftime("%d-%b-%Y")
    ctx = ssl.create_default_context()
    imap = imaplib.IMAP4_SSL(cfg.imap.host, cfg.imap.port, ssl_context=ctx, timeout=30)
    cards: list[dict] = []
    seen_shapes: set[str] = set()
    try:
        imap.login(cfg.imap.mailbox, cfg.imap.password)
        per_folder_cap = max(1, limit // max(1, len(folders)))
        for folder in folders:
            is_junk = folder.strip().lower() in ("junk", "spam")
            label = "scam" if is_junk else "false_positive"
            typ, _ = imap.select(f'"{folder}"', readonly=True)  # EXAMINE (read-only)
            if typ != "OK":
                continue
            uv_typ, uv_data = imap.response("UIDVALIDITY")
            uidvalidity = int(uv_data[0]) if uv_data and uv_data[0] else 0
            typ, data = imap.uid("SEARCH", None, "SINCE", since_date)
            if typ != "OK" or not data or not data[0]:
                continue
            uids = [int(x) for x in data[0].split() if x.isdigit()]
            # Newest first so recent scams/patterns are prioritized.
            uids.reverse()
            added_here = 0
            for uid in uids[: per_folder_cap * 4]:
                if added_here >= per_folder_cap or len(cards) >= limit:
                    break
                # Read-only peek (never sets \Seen flag); cap at 16KB per mail for fast, safe inspection.
                ftyp, fdata = imap.uid("FETCH", str(uid), "(BODY.PEEK[]<0.16384>)")
                if ftyp != "OK" or not fdata:
                    continue
                raw = next((item[1] for item in fdata if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], (bytes, bytearray))), b"")
                if not raw:
                    continue
                if not is_junk and flagged_mids:
                    # Prefer Archive mails that were previously flagged (FP anchors) or recruiter/bill patterns.
                    msg_head = email.message_from_bytes(raw, policy=email.policy.default)
                    mid = (msg_head.get("Message-ID") or "").strip()
                    if mid not in flagged_mids and added_here >= max(3, per_folder_cap // 3):
                        continue
                card = _imap_tactic_card(bytes(raw), folder=folder, uidvalidity=uidvalidity, uid=uid, label=label)
                if not card or card["dedupe_key"] in seen_shapes:
                    continue
                seen_shapes.add(card["dedupe_key"])
                cards.append(card)
                added_here += 1
    finally:
        try:
            imap.logout()
        except Exception:
            pass
    return cards


TACTICS_DIR = Path(__file__).resolve().parents[1] / "deploy" / "tactics"
PACK_FILES = {
    "global-en": TACTICS_DIR / "global-en.json",
    "nl": TACTICS_DIR / "nl.json",
    "fr": TACTICS_DIR / "fr.json",
}


def default_tactic_packs() -> tuple[str, ...]:
    from dokimasia import instance as _instance
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        packs = ["global-en"]
        if inst.instance.language == "nl" or "nl" in inst.brands.packs:
            packs.append("nl")
        if inst.instance.language == "fr" or "fr" in inst.brands.packs:
            packs.append("fr")
        return tuple(packs)
    return ("global-en", "nl")


def load_public_tactics(*, packs: tuple[str, ...] | list[str] | None = None,
                        path: Path | None = None) -> tuple[list[dict], bytes]:
    """Load PII-free public scam playbooks from regional packs or a single JSON file."""
    if packs:
        items: list[dict] = []
        seen: set[str] = set()
        for raw_name in packs:
            name = raw_name.strip().lower()
            if name not in PACK_FILES:
                raise ValueError(f"unknown tactic pack: {name!r} (valid: {', '.join(sorted(PACK_FILES))})")
            pack_items = json.loads(PACK_FILES[name].read_text(encoding="utf-8"))
            for item in pack_items:
                key = str(item.get("tactic_key") or "")
                if key and key in seen:
                    continue
                if key:
                    seen.add(key)
                items.append(item)
        canonical_bytes = json.dumps(items, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return items, canonical_bytes
    if path is None:
        return load_public_tactics(packs=default_tactic_packs())
    raw_bytes = path.read_bytes()
    return json.loads(raw_bytes.decode("utf-8")), raw_bytes


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--mailbox", default="")
    ap.add_argument("--from-dossiers", type=Path, help="directory of Hermes markdown dossiers")
    ap.add_argument("--from-reviews", action="store_true", help="seed from decision_review_result + escalations")
    ap.add_argument("--sync-public-tactics", type=Path, nargs="?", const=Path("deploy/public-tactics.json"),
                    help="sync curated PII-free public scam playbooks into public_tactic_memory")
    ap.add_argument("--packs", default="",
                    help="comma-separated tactic packs under deploy/tactics/ (e.g. global-en or global-en,nl)")
    ap.add_argument("--from-imap", action="store_true", help="read-only IMAP EXAMINE/BODY.PEEK seed")
    ap.add_argument("--config", type=Path, help="TOML config for IMAP credentials (required with --from-imap)")
    ap.add_argument("--folders", default="Junk,Archive", help="comma-separated folders (Trash strictly forbidden)")
    ap.add_argument("--months", type=int, default=12)
    ap.add_argument("--limit", type=int, default=50)
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args(argv)

    # Resolve embedding key from host .env if not already in env
    embed_key = tm.resolve_embed_key()
    if not embed_key:
        for dotenv_path in (Path(os.environ.get("DOKIMASIA_ENV_FILE", ".env")),):
            if dotenv_path.exists():
                for line in dotenv_path.read_text(errors="replace").splitlines():
                    for k in ("DOKIMASIA_RELATION_CORPUS_KEY", "DEEPINFRA_API_KEY"):
                        if line.startswith(k + "="):
                            embed_key = line.split("=", 1)[1].strip().strip('"')
                            break
                    if embed_key:
                        break
            if embed_key:
                break

    cards: list[dict] = []
    if args.from_dossiers:
        for p in sorted(args.from_dossiers.glob("*.md")):
            card = parse_dossier(p)
            if card:
                cards.append(card)

    dsn = baseline.resolve_dsn()
    if not dsn and not args.dry_run:
        print("seed_tactic_memory: DOKIMASIA_DSN unavailable", file=sys.stderr)
        return 1

    conn = psycopg2.connect(dsn, connect_timeout=5) if dsn else None
    try:
        if args.from_imap:
            if not args.config:
                raise ValueError("--config is required with --from-imap")
            cfg = cfg_mod.load_config(args.config)
            folders = [f.strip() for f in args.folders.split(",") if f.strip()]
            cards.extend(scan_imap_for_tactics(cfg, folders=folders, months=args.months, limit=args.limit, conn=conn))

        if args.dry_run:
            out = {"dry_run": True, "mailbox": args.mailbox, "count": len(cards),
                   "by_label": {"scam": sum(c["label"] == "scam" for c in cards),
                                "false_positive": sum(c["label"] == "false_positive" for c in cards)},
                   "samples": [{"source_ref": c["source_ref"], "label": c["label"],
                                "summary": c["tactic_summary"][:140]} for c in cards[:15]]}
            print(json.dumps(out, indent=2, ensure_ascii=False))
            return 0

        upserted = unchanged = failed = 0
        for card in cards:
            try:
                res = tm.upsert_tactic(
                    conn, mailbox=args.mailbox, label=card["label"],
                    source_kind=card["source_kind"], source_ref=card["source_ref"],
                    tactic_summary=card["tactic_summary"], tags=card.get("tags", ()),
                    key=embed_key, lane="seed",
                )
                if res["status"] == "upserted":
                    upserted += 1
                else:
                    unchanged += 1
            except Exception as exc:
                failed += 1
                print(f"warn {card['source_ref']}: {type(exc).__name__}: {exc}", file=sys.stderr)

        reviews_report = None
        if args.from_reviews:
            import tactic_learn_tick
            reviews_report = tactic_learn_tick.learn_once(conn, key=embed_key, limit=100)

        public_report = None
        selected_packs = [p.strip() for p in args.packs.split(",") if p.strip()]
        if args.sync_public_tactics or selected_packs:
            if selected_packs:
                catalog, raw_bytes = load_public_tactics(packs=selected_packs)
            else:
                catalog, raw_bytes = load_public_tactics(path=args.sync_public_tactics)
            p_up = p_unch = p_fail = 0
            active_keys = []
            for item in catalog:
                try:
                    r = tm.upsert_public_tactic(
                        conn,
                        tactic_key=item["tactic_key"],
                        category=item.get("category", "scam"),
                        lang=item.get("lang", "en"),
                        tactic_summary=item["tactic_summary"],
                        tags=item.get("tags", ()),
                        key=embed_key,
                        lane="seed",
                    )
                    active_keys.append(item["tactic_key"])
                    if r["status"] == "upserted":
                        p_up += 1
                    else:
                        p_unch += 1
                except Exception as exc:
                    p_fail += 1
                    print(f"warn public:{item.get('tactic_key')}: {type(exc).__name__}: {exc}", file=sys.stderr)
            if active_keys and p_fail == 0:
                from hashlib import sha256
                with conn, conn.cursor() as cur:
                    cur.execute(
                        "UPDATE dokimasia.public_tactic_memory SET active = false WHERE active AND NOT (tactic_key = ANY(%s))",
                        (active_keys,),
                    )
                    cur.execute(
                        """INSERT INTO dokimasia.public_feed_sync(feed, synced_at, item_count, sha256, status, detail)
                        VALUES ('public_tactics', now(), %s, %s, 'ok', 'catalog')
                        ON CONFLICT (feed) DO UPDATE SET
                            synced_at = EXCLUDED.synced_at, item_count = EXCLUDED.item_count,
                            sha256 = EXCLUDED.sha256, status = 'ok', detail = 'catalog'""",
                        (len(active_keys), sha256(raw_bytes).hexdigest()),
                    )
            public_report = {"upserted": p_up, "unchanged": p_unch, "failed": p_fail, "total": len(catalog)}

        print(json.dumps({
            "mailbox": args.mailbox, "upserted": upserted, "unchanged": unchanged,
            "failed": failed, "reviews_report": reviews_report, "public_report": public_report,
        }, sort_keys=True))
    finally:
        if conn is not None:
            conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
