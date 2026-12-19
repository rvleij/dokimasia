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
    conn = getattr(box, "conn", None)
    if conn is None:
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


def _apply_red_flag(
    box,
    uid: int,
    clawback_id: int,
    modseq: int | None,
    *,
    thunderbird_labels: bool = False,
    current_flags=None,
    allow_dokimasia_upgrade: bool = False,
    ledger_owned: bool = False,
    opts=None,
) -> str:
    """Apply \\Flagged + ``Dokimasia-Phishing`` (+ Gmail label) under CONDSTORE when supported.

    #112: per-ID ``MGClawback<id>`` keywords are no longer written; the ``Dokimasia-Phishing``
    state keyword is the ownership proof. Any other Dokimasia state (incl. ``Dokimasia-Checked``)
    is removed so the message carries exactly one state.
    """
    opts = actions._resolve_opts(opts, thunderbird_labels)
    tag = actions.dokimasia_keyword_for(3, "red")
    if hasattr(box, "apply_clawback_flag"):
        return "accepted" if box.apply_clawback_flag(uid, tag=tag, modseq=modseq) else "rejected"
    supports_kw = getattr(box, "supports_custom_keywords", True) is not False
    if not supports_kw and actions.gmail_labels_only(box, opts):
        # Gmail labels-only warnings: label, never star (labels are Dokimasia's own namespace).
        return "labelled" if actions.apply_gmail_state_label(box, uid, 3, opts) else "rejected"
    flag_list = ["\\Flagged"]
    if supports_kw:
        if opts.apple_mail_colours:
            flag_list.extend(actions.FLAG_COLOURS["red"])
        flag_list.append(tag)
        if opts.thunderbird_labels:
            flag_list.append(actions.thunderbird_label_for(3, "red"))
    if supports_kw and current_flags:
        stale_flags = (
            actions.stale_dokimasia_flags(
                current_flags,
                "red",
                level=3,
                thunderbird_labels=opts.thunderbird_labels,
                apple_mail_colours=opts.apple_mail_colours,
            )
            if allow_dokimasia_upgrade
            else actions.stale_state_keywords(current_flags, keep=tag)
        )
    else:
        stale_flags = []
    had_seen = any(str(f).strip().lower() == "\\seen" for f in (current_flags or ()))
    has_conn = getattr(box, "conn", None) is not None or getattr(box, "_conn", None) is not None
    if modseq is not None and hasattr(box, "profile_flag") and has_conn:
        add_res = str(box.profile_flag(uid, modseq, flag_list))
        if add_res != "accepted":
            return add_res
        if stale_flags:
            state2 = _peek_state(box, uid)
            if state2 is None:
                return "modified"
            flags2_low = {str(f).strip().lower() for f in (state2.get("flags") or ())}
            if "\\flagged" not in flags2_low or (not had_seen and "\\seen" in flags2_low):
                return "modified"
            stale_now = [f for f in stale_flags if f.lower() in flags2_low]
            if stale_now:
                modseq2 = state2.get("modseq")
                if modseq2 is not None and hasattr(box, "profile_unflag"):
                    rm_res = str(box.profile_unflag(uid, modseq2, stale_now))
                    if rm_res != "accepted":
                        return rm_res
                elif hasattr(box, "remove_flag"):
                    for old_f in stale_now:
                        try:
                            box.remove_flag(uid, old_f)
                        except Exception:
                            pass
        actions.apply_gmail_state_label(box, uid, 3, opts)
        return "accepted"
    applied, starred, _labelled = actions._set_flag_colour_detail(
        box,
        uid,
        "red",
        level=3,
        allow_dokimasia_upgrade=allow_dokimasia_upgrade,
        ledger_owned=ledger_owned,
        opts=opts,
    )
    if not applied:
        return "modified"
    return "accepted" if starred else "labelled"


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
            raw_flags = list(state.get("flags") or ())
            flags_low = {str(f).strip().lower() for f in raw_flags}
            supports_kw = getattr(box, "supports_custom_keywords", True) is not False
            ledger_owned = False
            if "\\flagged" in flags_low and not supports_kw:
                from . import card_intents
                ledger_owned = card_intents._ledger_proves_dokimasia_flagged(
                    db, mailbox, expected_mid, uid=uid, uidvalidity=int(item["mail_uidvalidity"]),
                )
            owned_flag = (
                "\\flagged" in flags_low
                and actions.can_modify_existing_flag(
                    raw_flags,
                    supports_custom_keywords=supports_kw,
                    ledger_owned=ledger_owned,
                )
            )
            if "\\flagged" in flags_low and not owned_flag:
                _finish(db, cid, "skipped", "already_flagged")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "already_flagged"})
                continue

            try:
                flag_res = _apply_red_flag(
                    box,
                    uid,
                    cid,
                    state.get("modseq"),
                    thunderbird_labels=bool(getattr(cfg.actions, "thunderbird_labels", False) is True),
                    current_flags=raw_flags,
                    allow_dokimasia_upgrade=owned_flag,
                    ledger_owned=ledger_owned,
                    opts=actions.label_opts(cfg),
                )
            except Exception as exc:
                _finish(db, cid, "uncertain", f"flag_error:{type(exc).__name__}")
                results.append({"clawback_id": cid, "status": "uncertain", "reason": "flag_error"})
                continue
            if flag_res == "modified":
                _finish(db, cid, "skipped", "condstore_modified")
                results.append({"clawback_id": cid, "status": "skipped", "reason": "condstore_modified"})
                continue
            if flag_res not in ("accepted", "labelled"):
                _finish(db, cid, "uncertain", "flag_rejected")
                results.append({"clawback_id": cid, "status": "uncertain", "reason": "flag_rejected"})
                continue
            is_flagged = flag_res == "accepted"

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
                    exp = box.safe_expunge(uid)
                    if exp is False:
                        _finish(db, cid, "uncertain", "expunge_unverified")
                        results.append({"clawback_id": cid, "status": "uncertain", "reason": "expunge_unverified"})
                        continue
                    try:
                        with db, db.cursor() as cur:
                            cur.execute("SELECT to_regclass('dokimasia.decision') IS NOT NULL AS ok")
                            row_ok = cur.fetchone()
                            has_dec = row_ok["ok"] if isinstance(row_ok, dict) else (row_ok[0] if row_ok else False)
                            if has_dec:
                                cur.execute(
                                    """UPDATE dokimasia.decision
                                    SET source_folder = %s
                                    WHERE lower(mailbox) = %s
                                      AND kind = 'mail'
                                      AND source_id = %s
                                      AND status = 'open'
                                      AND profile_source_key IS NULL
                                      AND COALESCE(source_folder, 'INBOX') <> %s""",
                                    (target_folder, mailbox.strip().lower(), f"{int(item['mail_uidvalidity'])}:{uid}", target_folder),
                                )
                    except Exception as exc:
                        log.warning("clawback #%s decision source_folder sync failed (%s)", cid, type(exc).__name__)
                    move_reason = "moved_ai_reviewed" if is_flagged else "labelled_moved_ai_reviewed"
                    _finish(db, cid, "applied", move_reason)
                    results.append({"clawback_id": cid, "status": "applied", "reason": move_reason})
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
                if is_flagged:
                    reason = "flagged_seen_in_inbox" if "\\seen" in flags_low else "flagged_only"
                else:
                    reason = "labelled_seen_in_inbox" if "\\seen" in flags_low else "labelled_only"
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
