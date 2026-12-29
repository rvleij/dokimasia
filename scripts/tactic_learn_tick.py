#!/usr/bin/env python3
"""Fifteen-minute Rank-1 tactic learner, invoked by Ops; fail-open when unconfigured."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import baseline, tactic_memory as tm
from dokimasia.escalation import address_class, subject_class

SCAM_VERDICTS = ("scam", "phishing", "phantom_recruiter", "fraud", "spam", "malicious")
FP_VERDICTS = ("safe", "benign", "genuine", "legitimate", "false_positive", "ham")
MAX_PER_TICK = 8


def _classify_tier3_verdict(verdict_text: str) -> str | None:
    low = (verdict_text or "").strip().lower()
    if not low:
        return None
    if any(tok in low for tok in SCAM_VERDICTS):
        return "scam"
    if any(tok in low for tok in FP_VERDICTS):
        return "false_positive"
    return None


_ARC_PATTERNS: tuple[tuple[str, tuple[str, ...]], ...] = (
    (
        "pretext_to_referral",
        (
            "pretext_thread_pivot", "claimed_prior_encounter", "third_party_referral",
            "documentation specialist", "cv specialist", "resume", "beurs", "trade fair",
            "mutual friend", "ontmoet op",
        ),
    ),
    (
        "cold_inbound_pivot",
        (
            "cold_contact_cross_thread_pivot", "ask_escalation", "cold_inbound",
            "eerste gevoelige verzoek", "first sensitive", "verzoek werd gevoeliger",
        ),
    ),
    (
        "channel_shift_pivot",
        (
            "thread_channel_shift", "off_channel", "whatsapp", "telegram", "signal",
            "plotse link", "link of bijlage",
        ),
    ),
    (
        "dormant_revival_ask",
        (
            "dormant_revival", "stilgevallen gesprek", "inactive conversation",
            "slapend", "ruhende konversation",
        ),
    ),
)


def _derive_arc_tags(*texts: object) -> list[str]:
    """Derive bounded structural multi-turn arc tags from sanitized metadata (zero PII)."""
    haystack = " ".join(
        tm.sanitize_tactic_text(str(t or ""), max_chars=300).lower()
        for t in texts
        if t
    )
    if not haystack:
        return []
    found: list[str] = []
    for tag, needles in _ARC_PATTERNS:
        if any(needle in haystack for needle in needles):
            found.append(tag)
    return found


def _review_summary(row: dict) -> tuple[str, list[str]]:
    cat = (row.get("category") or "other").strip().lower()
    s_cls = subject_class(row.get("subject") or "")
    a_cls = address_class(row.get("from_addr") or "")
    reasons = tm.sanitize_tactic_text(row.get("reasons") or "", max_chars=220)
    choice = row.get("choice") or ""
    arc_tags = _derive_arc_tags(reasons, row.get("subject"))
    lead = "Bevestigde spam/scam-tactiek" if choice == "review_spam" else "Bevestigd vals-positief patroon"
    parts = [f"{lead} ({cat})", f"adrespatroon {a_cls}"]
    if s_cls:
        parts.append(f"onderwerpvorm '{s_cls}'")
    if arc_tags:
        parts.append("gespreksverloop: " + ",".join(arc_tags))
    if reasons:
        parts.append(f"kenmerken: {reasons}")
    tags = [cat, "review_feedback", choice, *arc_tags]
    return tm.sanitize_tactic_text("; ".join(parts)), tags


def _escalation_summary(row: dict, label: str) -> tuple[str, list[str]]:
    cat = (row.get("category") or "other").strip().lower()
    s_cls = subject_class(row.get("subject") or "")
    a_cls = address_class(row.get("from_addr") or "")
    trig = tm.sanitize_tactic_text(row.get("trigger_reasons") or "", max_chars=140)
    m_reasons = tm.sanitize_tactic_text(row.get("model_reasons") or "", max_chars=140)
    arc_tags = _derive_arc_tags(trig, m_reasons, row.get("subject"))
    lead = f"Tier-3 bevestigde scam ({row.get('tier3_verdict')})" if label == "scam" else f"Tier-3 vrijgesproken ({row.get('tier3_verdict')})"
    parts = [f"{lead} ({cat})", f"adrespatroon {a_cls}"]
    if s_cls:
        parts.append(f"onderwerpvorm '{s_cls}'")
    if arc_tags:
        parts.append("gespreksverloop: " + ",".join(arc_tags))
    if trig:
        parts.append(f"triggers: {trig}")
    if m_reasons:
        parts.append(f"signalen: {m_reasons}")
    tags = [cat, "dossier", str(row.get("tier3_verdict") or ""), *arc_tags]
    return tm.sanitize_tactic_text("; ".join(parts)), tags


def _behavior_summary(row: dict, label: str) -> tuple[str, list[str]]:
    cat = (row.get("category") or "other").strip().lower()
    s_cls = subject_class(row.get("subject") or "")
    a_cls = address_class(row.get("from_addr") or "")
    reasons = tm.sanitize_tactic_text(row.get("reasons") or "", max_chars=200)
    arc_tags = _derive_arc_tags(reasons, row.get("subject"))
    lead = (
        "Door gebruikersgedrag bevestigde spam/scam (verplaatst naar Junk)"
        if label == "scam"
        else "Door gebruikersgedrag vrijgesproken patroon (geflagd maar gearchiveerd)"
    )
    parts = [f"{lead} ({cat})", f"adrespatroon {a_cls}"]
    if s_cls:
        parts.append(f"onderwerpvorm '{s_cls}'")
    if arc_tags:
        parts.append("gespreksverloop: " + ",".join(arc_tags))
    if reasons:
        parts.append(f"kenmerken: {reasons}")
    tags = [cat, "behavior_promoted", str(row.get("kind") or ""), *arc_tags]
    return tm.sanitize_tactic_text("; ".join(parts)), tags


def learn_once(conn, *, key: str | None = None, limit: int = MAX_PER_TICK,
               transport=tm.emb.request) -> dict:
    """Distill newly confirmed human reviews and completed Tier-3 dossiers into tactic_memory."""
    api_key = tm.resolve_embed_key(key)
    with conn.cursor() as cur:
        cur.execute("SELECT to_regclass('dokimasia.tactic_memory') IS NOT NULL")
        if not cur.fetchone()[0]:
            return {"status": "table_missing", "learned": 0}
    if not api_key:
        return {"status": "no_embedding_key", "learned": 0}

    learned = 0
    skipped = 0
    errors = 0

    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.decision_review_result') IS NOT NULL AS ok")
        has_reviews = bool(cur.fetchone()["ok"])
        review_rows = []
        if has_reviews:
            cur.execute(
                """SELECT r.decision_id, r.mailbox, r.choice,
                          COALESCE(NULLIF(r.sender, ''), m.from_addr) AS from_addr,
                          m.subject, m.category, m.reasons
                FROM dokimasia.decision_review_result r
                JOIN dokimasia.decision d ON d.id = r.decision_id AND d.mailbox = r.mailbox
                LEFT JOIN dokimasia.mail m ON m.mailbox = r.mailbox
                    AND (m.uidvalidity::text || ':' || m.uid::text) = d.source_id
                WHERE r.choice IN ('review_spam', 'review_valid', 'review_valid_anchor', 'review_valid_link_host', 'review_valid_sister_domain', 'review_valid_learn')
                  AND NOT EXISTS (
                      SELECT 1 FROM dokimasia.tactic_memory t
                      WHERE t.mailbox = r.mailbox AND t.source_kind = 'review_feedback'
                        AND t.source_ref = 'decision:' || r.decision_id::text
                  )
                ORDER BY r.decided_at DESC, r.decision_id DESC
                LIMIT %s""",
                (int(limit),),
            )
            review_rows = list(cur.fetchall())

        cur.execute(
            """SELECT e.id, e.mailbox, e.from_addr, e.subject, e.category,
                      e.model_reasons, e.trigger_reasons, e.tier3_verdict
            FROM dokimasia.escalations e
            WHERE e.status = 'investigated' AND e.tier3_verdict IS NOT NULL
              AND NOT EXISTS (
                  SELECT 1 FROM dokimasia.tactic_memory t
                  WHERE t.mailbox = e.mailbox AND t.source_kind = 'dossier'
                    AND t.source_ref = 'escalation:' || e.id::text
              )
            ORDER BY e.investigated_at DESC NULLS LAST, e.id DESC
            LIMIT %s""",
            (int(limit),),
        )
        esc_rows = list(cur.fetchall())

        cur.execute("SELECT to_regclass('dokimasia.profile_behavior_event') IS NOT NULL AS ok")
        has_behavior = bool(cur.fetchone()["ok"])
        behavior_rows = []
        if has_behavior:
            cur.execute(
                """SELECT
                       EXISTS (
                           SELECT 1 FROM information_schema.columns
                            WHERE table_schema = 'dokimasia'
                              AND table_name = 'profile_behavior_event'
                              AND column_name = 'message_id'
                       ) AS has_unified,
                       EXISTS (
                           SELECT 1 FROM information_schema.columns
                            WHERE table_schema = 'dokimasia'
                              AND table_name = 'profile_behavior_event'
                              AND column_name = 'trust_credited'
                       ) AS has_provenance"""
            )
            col_flags = cur.fetchone()
            has_unified_behavior = bool(col_flags["has_unified"])
            has_prov_behavior = bool(col_flags["has_provenance"])
            if has_unified_behavior:
                unified_archive_guard = (
                    "e.trust_credited AND e.provenance = 'human_likely'"
                    if has_prov_behavior
                    else "e.baseline_applied"
                )
                legacy_archive_guard = (
                    "e.provenance = 'human_likely'"
                    if has_prov_behavior
                    else "true"
                )
                cur.execute(
                    f"""SELECT DISTINCT ON (event_id)
                              event_id, mailbox, kind, from_addr, subject,
                              category, reasons, verdict
                    FROM (
                        SELECT e.event_id, e.mailbox, e.kind, m.from_addr, m.subject,
                               m.category, m.reasons, m.verdict
                        FROM dokimasia.profile_behavior_event e
                        JOIN dokimasia.mail m
                          ON m.mailbox = e.mailbox AND m.message_id = e.message_id
                         AND m.status = 'classified'
                        WHERE e.message_id IS NOT NULL
                          AND (
                              e.kind = 'junk_transition'
                              OR (e.kind = 'archive_kept' AND {unified_archive_guard} AND m.verdict IN ('review', 'suspicious', 'phishing'))
                          )
                        UNION ALL
                        SELECT e.event_id, e.mailbox, e.kind, m.from_addr, m.subject,
                               m.category, m.reasons, m.verdict
                        FROM dokimasia.profile_behavior_event e
                        JOIN dokimasia.profile_behavior_pilot p
                          ON p.mailbox = e.mailbox AND p.active AND p.archive_qualified
                        JOIN dokimasia.profile_delivery_alias a
                          ON a.mailbox = e.mailbox AND a.observation_id = e.observation_id
                         AND a.folder = 'INBOX'
                        JOIN dokimasia.mail m
                          ON m.mailbox = a.mailbox AND m.uidvalidity = a.uidvalidity AND m.uid = a.uid
                         AND m.status = 'classified'
                        WHERE e.message_id IS NULL
                          AND e.observation_id IS NOT NULL AND e.snapshot_id IS NOT NULL
                          AND (
                              e.kind = 'junk_transition'
                              OR (e.kind = 'archive_kept' AND {legacy_archive_guard} AND m.verdict IN ('review', 'suspicious', 'phishing'))
                          )
                    ) sub
                    WHERE COALESCE(lower(sub.category), '') NOT IN ('newsletter', 'notification')
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.tactic_memory t
                          WHERE t.mailbox = sub.mailbox AND t.source_kind = 'behavior_promoted'
                            AND t.source_ref = 'behavior:' || sub.event_id::text
                      )
                    ORDER BY event_id DESC
                    LIMIT %s""",
                    (int(limit),),
                )
            else:
                cur.execute(
                    """SELECT DISTINCT ON (e.event_id)
                              e.event_id, e.mailbox, e.kind, m.from_addr, m.subject,
                              m.category, m.reasons, m.verdict
                    FROM dokimasia.profile_behavior_event e
                    JOIN dokimasia.profile_behavior_pilot p
                      ON p.mailbox = e.mailbox AND p.active AND p.archive_qualified
                    JOIN dokimasia.profile_delivery_alias a
                      ON a.mailbox = e.mailbox AND a.observation_id = e.observation_id
                     AND a.folder = 'INBOX'
                    JOIN dokimasia.mail m
                      ON m.mailbox = a.mailbox AND m.uidvalidity = a.uidvalidity AND m.uid = a.uid
                     AND m.status = 'classified'
                    WHERE e.observation_id IS NOT NULL AND e.snapshot_id IS NOT NULL
                      AND (
                          e.kind = 'junk_transition'
                          OR (e.kind = 'archive_kept' AND m.verdict IN ('review', 'suspicious', 'phishing'))
                      )
                      AND COALESCE(lower(m.category), '') NOT IN ('newsletter', 'notification')
                      AND NOT EXISTS (
                          SELECT 1 FROM dokimasia.tactic_memory t
                          WHERE t.mailbox = e.mailbox AND t.source_kind = 'behavior_promoted'
                            AND t.source_ref = 'behavior:' || e.event_id::text
                      )
                    ORDER BY e.event_id DESC
                    LIMIT %s""",
                    (int(limit),),
                )
            behavior_rows = list(cur.fetchall())

    for row in review_rows:
        if learned >= limit:
            break
        label = "scam" if row["choice"] == "review_spam" else "false_positive"
        summary, tags = _review_summary(row)
        if len(summary) < 10:
            skipped += 1
            continue
        try:
            res = tm.upsert_tactic(
                conn, mailbox=row["mailbox"], label=label, source_kind="review_feedback",
                source_ref=f"decision:{row['decision_id']}", tactic_summary=summary,
                tags=tags, key=api_key, transport=transport,
            )
            if res["status"] == "upserted":
                learned += 1
            else:
                skipped += 1
        except Exception:
            errors += 1

    for row in esc_rows:
        if learned >= limit:
            break
        label = _classify_tier3_verdict(row.get("tier3_verdict") or "")
        if not label:
            skipped += 1
            continue
        summary, tags = _escalation_summary(row, label)
        if len(summary) < 10:
            skipped += 1
            continue
        try:
            res = tm.upsert_tactic(
                conn, mailbox=row["mailbox"], label=label, source_kind="dossier",
                source_ref=f"escalation:{row['id']}", tactic_summary=summary,
                tags=tags, key=api_key, transport=transport,
            )
            if res["status"] == "upserted":
                learned += 1
            else:
                skipped += 1
        except Exception:
            errors += 1

    behavior_learned = 0
    for row in behavior_rows:
        if learned >= limit:
            break
        label = "scam" if row["kind"] == "junk_transition" else "false_positive"
        summary, tags = _behavior_summary(row, label)
        if len(summary) < 10:
            skipped += 1
            continue
        try:
            res = tm.upsert_tactic(
                conn, mailbox=row["mailbox"], label=label, source_kind="behavior_promoted",
                source_ref=f"behavior:{row['event_id']}", tactic_summary=summary,
                tags=tags, key=api_key, transport=transport,
            )
            if res["status"] == "upserted":
                learned += 1
                behavior_learned += 1
            else:
                skipped += 1
        except Exception:
            errors += 1

    return {"status": "ok", "learned": learned, "behavior_learned": behavior_learned,
            "skipped": skipped, "errors": errors}


def _tactic_memory_enabled() -> bool:
    try:
        from dokimasia import instance as _instance
        if _instance.has_explicit_instance():
            return bool(_instance.current_instance().features.tactic_memory)
    except Exception:
        pass
    return True


def main() -> int:
    if not _tactic_memory_enabled():
        print(json.dumps({"status": "disabled", "learned": 0}, sort_keys=True), flush=True)
        return 0
    dsn = baseline.resolve_dsn()
    if not dsn:
        print(json.dumps({"status": "no_dsn", "learned": 0}), flush=True)
        return 0
    try:
        with closing(psycopg2.connect(dsn, connect_timeout=3, options="-c statement_timeout=10000")) as conn:
            report = learn_once(conn)
        print(json.dumps(report, sort_keys=True), flush=True)
    except Exception as exc:
        print(json.dumps({"status": "error", "error": type(exc).__name__}), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
