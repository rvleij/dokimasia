"""Rank 5b: Retroactive Tier-3 clawback outbox drainer (single-writer per mailbox).

Safety invariants:
- Single writer per mailbox: each daemon only drains rows for its own `cfg.imap.mailbox`.
- Default action_mode='move_ai_reviewed':
  * Unread (\\Seen NOT set) and unflagged (\\Flagged NOT set) in INBOX -> red flag +
    verified UID COPY -> readback/COPYUID -> single-UID UID EXPUNGE into AI Reviewed.
  * Already read (\\Seen set) and unflagged -> safe fallback to red flag_only in INBOX.
  * Already \\Flagged or moved out of INBOX -> skipped cleanly (never overwrites human flags).
- NEVER routes to Junk or Trash.
- Any uncertain IMAP outcome halts the item as status='uncertain' and never deletes the source.
"""
from __future__ import annotations

import logging
import re

from psycopg2.extras import RealDictCursor

from . import actions

log = logging.getLogger(__name__)

CLAWBACK_VERDICTS = frozenset({"scam", "phishing", "phantom_recruiter"})
FORBIDDEN_TARGETS = frozenset({"junk", "spam", "trash", "deleted", "deleted items", "prullenbak"})
_FLAGS_RE = re.compile(rb"FLAGS\s+\(([^)]*)\)", re.I)
_MODSEQ_RE = re.compile(rb"MODSEQ\s+\((\d+)\)", re.I)
_MID_RE = re.compile(rb"^Message-ID:\s*(.+)$", re.I | re.M)


def normalize_clawback_verdict(verdict: str | None) -> str | None:
    low = (verdict or "").strip().lower()
    if low in ("scam", "phantom_recruiter"):
        return "scam"
    if low == "phishing":
        return "phishing"
    return None


def enqueue_from_investigated_escalations(store, *, action_mode: str = "move_ai_reviewed",
                                          max_age_days: int = 14) -> int:
    """Idempotently queue recent scam/phishing investigated escalations into tier3_clawback_outbox."""
    db = getattr(store, "db", None)
    mailbox = getattr(store, "mailbox", "") or ""
    if db is None or not getattr(store, "dsn", None) or not mailbox:
        return 0
    if action_mode not in ("flag_only", "move_ai_reviewed"):
        raise ValueError(f"invalid clawback action_mode: {action_mode!r}")
    inserted = 0
    try:
        with db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT to_regclass('dokimasia.tier3_clawback_outbox') IS NOT NULL AS ok")
            if not cur.fetchone()["ok"]:
                return 0
            cur.execute(
                """SELECT e.id AS escalation_id, e.tier3_verdict, m.uidvalidity, m.uid, m.message_id
                FROM dokimasia.escalations e
                JOIN dokimasia.mail m
                  ON m.mailbox = e.mailbox AND m.uidvalidity = e.uidvalidity AND m.uid = e.uid
                WHERE e.mailbox = %s
                  AND e.status = 'investigated'
                  AND lower(COALESCE(e.tier3_verdict, '')) IN ('scam', 'phishing', 'phantom_recruiter')
                  AND m.status = 'classified'
                  AND m.uidvalidity > 0 AND m.uid > 0
                  AND btrim(COALESCE(m.message_id, '')) <> ''
                  AND e.created_at >= extract(epoch from now() - (%s || ' days')::interval)
                  AND NOT EXISTS (
                      SELECT 1 FROM dokimasia.tier3_clawback_outbox c
                      WHERE c.mailbox = e.mailbox
                        AND (c.research_decision_id = -e.id
                             OR (c.mail_uidvalidity = m.uidvalidity AND c.mail_uid = m.uid))
                  )
                ORDER BY e.id DESC
                LIMIT 20""",
                (mailbox, int(max_age_days)),
            )
            rows = list(cur.fetchall())
            for r in rows:
                verdict = normalize_clawback_verdict(r["tier3_verdict"])
                if not verdict:
                    continue
                cur.execute(
                    """INSERT INTO dokimasia.tier3_clawback_outbox
                        (mailbox, research_decision_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    ON CONFLICT (mailbox, research_decision_id) DO NOTHING""",
                    (mailbox, -int(r["escalation_id"]), int(r["uidvalidity"]), int(r["uid"]),
                     r["message_id"].strip(), verdict, action_mode),
                )
                inserted += cur.rowcount
    except Exception as exc:
        log.warning("tier3 clawback enqueue unavailable (%s)", type(exc).__name__)
    return inserted


def _peek_state(box, uid: int) -> dict | None:
    """Read-only inspect FLAGS, optional MODSEQ, and Message-ID header without setting \\Seen."""
    if hasattr(box, "peek_clawback_state"):
        return box.peek_clawback_state(uid)
    conn = getattr(box, "_conn", None)
    if conn is None:
        return None
    status, data = conn.uid("FETCH", str(uid), "(FLAGS MODSEQ BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
    if status != "OK" or not data:
        status, data = conn.uid("FETCH", str(uid), "(FLAGS BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])")
        if status != "OK" or not data:
            return None
    meta = b""
    hdr = b""
    for item in data:
        if isinstance(item, tuple) and len(item) >= 2:
            if isinstance(item[0], (bytes, bytearray)):
                meta += bytes(item[0])
            if isinstance(item[1], (bytes, bytearray)):
                hdr += bytes(item[1])
        elif isinstance(item, (bytes, bytearray)):
            meta += bytes(item)
    if not meta and not hdr:
        return None
    f_m = _FLAGS_RE.search(meta)
    flags = set(f_m.group(1).decode("ascii", errors="ignore").split()) if f_m else set()
    m_m = _MODSEQ_RE.search(meta)
    modseq = int(m_m.group(1)) if m_m else None
    mid_m = _MID_RE.search(hdr)
    mid = mid_m.group(1).decode("utf-8", errors="replace").strip() if mid_m else ""
    return {"flags": flags, "modseq": modseq, "message_id": mid}


def _apply_red_flag(box, uid: int, clawback_id: int, modseq: int | None, *, thunderbird_labels: bool = False) -> bool:
    """Apply Apple Mail red flag + $DokimasiaPhishing + MGClawback<id> keyword under CONDSTORE."""
    tag = f"MGClawback{clawback_id}"
    if hasattr(box, "apply_clawback_flag"):
        return bool(box.apply_clawback_flag(uid, tag=tag, modseq=modseq))
    conn = getattr(box, "_conn", None)
    mg_kw = actions.dokimasia_keyword_for(3, "red")
    tb_part = f" {actions.thunderbird_label_for(3, 'red')}" if thunderbird_labels else ""
    if conn is not None and modseq is not None:
        status, _ = conn.uid(
            "STORE", str(uid), f"(UNCHANGEDSINCE {modseq})", "+FLAGS.SILENT",
            f"(\\Flagged {mg_kw}{tb_part} {tag})",
        )
        if status == "OK":
            return True
    actions.set_flag_colour(box, uid, "red", level=3, thunderbird_labels=thunderbird_labels)
    try:
        box.add_flags(uid, [tag])
    except Exception:
        pass
    return True


def _finish(db, clawback_id: int, status: str, reason: str) -> None:
    with db, db.cursor() as cur:
        cur.execute(
            """UPDATE dokimasia.tier3_clawback_outbox
            SET status = %s, reason = %s, finished_at = clock_timestamp()
            WHERE clawback_id = %s""",
            (status, reason, clawback_id),
        )


def drain(store, cfg, box, *, limit: int = 10) -> list[dict]:
    """Drain queued Tier-3 clawbacks for this daemon's own mailbox only."""
    from . import imap_context
    from .config import DEFAULT_QUARANTINE_FOLDER

    db = getattr(store, "db", None)
    mailbox = cfg.imap.mailbox
    if db is None or not getattr(store, "dsn", None) or cfg.actions.mode == "dark":
        return []
    target_folder = (cfg.folders.review or DEFAULT_QUARANTINE_FOLDER).strip()
    if target_folder.lower() in FORBIDDEN_TARGETS or imap_context.is_forbidden_folder(target_folder, box=box):
        raise ValueError(f"clawback refuses forbidden target folder: {target_folder!r}")

    results: list[dict] = []
    lock_key = f"tier3-clawback:{mailbox}"
    try:
        with db, db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT to_regclass('dokimasia.tier3_clawback_outbox') IS NOT NULL AS ok")
            if not cur.fetchone()["ok"]:
                return []
            cur.execute("SELECT pg_try_advisory_lock(hashtextextended(%s, 0)) AS ok", (lock_key,))
            if not cur.fetchone()["ok"]:
                return []
            cur.execute(
                """SELECT clawback_id, mail_uidvalidity, mail_uid, message_id, verdict, action_mode
                FROM dokimasia.tier3_clawback_outbox
                WHERE mailbox = %s AND status = 'queued'
                ORDER BY clawback_id ASC
                LIMIT %s""",
                (mailbox, int(limit)),
            )
            todo = list(cur.fetchall())
    except Exception as exc:
        log.warning("tier3 clawback drain unavailable (%s)", type(exc).__name__)
        return []

    try:
        if not todo:
            return []
        uv = box.select("INBOX", readonly=False)
        for item in todo:
            cid = int(item["clawback_id"])
            uid = int(item["mail_uid"])
            with db, db.cursor() as cur:
                cur.execute(
                    "UPDATE dokimasia.tier3_clawback_outbox SET status = 'applying' WHERE clawback_id = %s AND status = 'queued'",
                    (cid,),
                )
                if cur.rowcount != 1:
                    continue
            if int(uv) != int(item["mail_uidvalidity"]):
                _finish(db, cid, "skipped", "uidvalidity_changed")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "uidvalidity_changed"})
                continue
            state = _peek_state(box, uid)
            if not state:
                _finish(db, cid, "skipped", "absent_from_inbox")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "absent_from_inbox"})
                continue
            expected_mid = (item["message_id"] or "").strip().lower()
            actual_mid = (state.get("message_id") or "").strip().lower()
            if expected_mid and actual_mid and expected_mid != actual_mid:
                _finish(db, cid, "skipped", "message_id_mismatch")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "message_id_mismatch"})
                continue
            flags_low = {f.lower() for f in (state.get("flags") or ())}
            if "\\flagged" in flags_low:
                _finish(db, cid, "skipped", "already_flagged")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "already_flagged"})
                continue

            try:
                _apply_red_flag(
                    box,
                    uid,
                    cid,
                    state.get("modseq"),
                    thunderbird_labels=bool(getattr(cfg.actions, "thunderbird_labels", False) is True),
                )
            except Exception as exc:
                _finish(db, cid, "uncertain", f"flag_error:{type(exc).__name__}")
                results.append({"clawback_id": cid, "status": "uncertain", "reason": "flag_error"})
                continue

            want_move = (
                item["action_mode"] == "move_ai_reviewed"
                and cfg.actions.mode == "move"
                and "\\seen" not in flags_low
            )
            if want_move:
                try:
                    if box.ensure_folder(target_folder) is False:
                        _finish(db, cid, "uncertain", "folder_create_failed")
                        results.append({"clawback_id": cid, "status": "uncertain", "reason": "folder_create_failed"})
                        continue
                    if hasattr(box, "verify_copy"):
                        copied = box.copy_to(uid, target_folder)
                        verified = bool(copied and box.verify_copy(target_folder, item["message_id"]))
                    else:
                        verified = bool(box.copy_to(uid, target_folder, item["message_id"]))
                    if not verified:
                        _finish(db, cid, "uncertain", "copy_not_verified")
                        results.append({"clawback_id": cid, "status": "uncertain", "reason": "copy_not_verified"})
                        continue
                    box.select("INBOX", readonly=False)
                    box.safe_expunge(uid)
                    _finish(db, cid, "applied", "moved_ai_reviewed")
                    results.append({"clawback_id": cid, "status": "applied", "reason": "moved_ai_reviewed"})
                    try:
                        from . import sent_watch
                        sent_watch.check_post_reply_on_upgrade(
                            store, mailbox,
                            message_id=str(item.get("message_id") or ""),
                            verdict=str(item.get("verdict") or "phishing"),
                            uidvalidity=int(item["mail_uidvalidity"]),
                            uid=uid,
                        )
                    except Exception:
                        pass
                except Exception as exc:
                    _finish(db, cid, "uncertain", f"move_error:{type(exc).__name__}")
                    results.append({"clawback_id": cid, "status": "uncertain", "reason": "move_error"})
            else:
                reason = "flagged_seen_in_inbox" if "\\seen" in flags_low else "flagged_only"
                _finish(db, cid, "applied", reason)
                results.append({"clawback_id": cid, "status": "applied", "reason": reason})
                try:
                    from . import sent_watch
                    sent_watch.check_post_reply_on_upgrade(
                        store, mailbox,
                        message_id=str(item.get("message_id") or ""),
                        verdict=str(item.get("verdict") or "phishing"),
                        uidvalidity=int(item["mail_uidvalidity"]),
                        uid=uid,
                    )
                except Exception:
                    pass
        return results
    finally:
        try:
            with db, db.cursor() as cur:
                cur.execute("SELECT pg_advisory_unlock(hashtextextended(%s, 0))", (lock_key,))
        except Exception:
            pass
