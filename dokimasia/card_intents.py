"""Apply human junk/hold intents. The daemon is the only mailbox writer.

A card click records the intent (``card_action.applied_at`` stays NULL). This
module runs at the start of each daemon cycle, before new mail is fetched,
and performs the IMAP effect exactly once.

``mode=dark`` governs the daemon's OWN automatic decisions (``apply_decision``
returns without moving). A human click is not an automatic decision: junk and
hold intents are applied here even when the daemon is dark. The page says so.

Idempotent: the row is locked and ``applied_at IS NULL`` is re-checked inside
the transaction before any COPY, and a Message-ID that is no longer in the
source folder is not copied again. Gone messages are marked ``skipped``.
A mailbox that cannot be reached is logged; attempts are not burned, and the
exception does not leave this module — the cycle retries next time.
"""
from __future__ import annotations

import logging
import sqlite3
import time

import psycopg2
import psycopg2.extras

from . import telemetry
from .actions import is_forbidden_folder, is_trash_folder
from .features import registrable_domain

log = logging.getLogger("dokimasia.card_intents")

MAX_ATTEMPTS = 3
_TRASH = frozenset({"trash", "deleted", "deleted items", "deleted messages"})


class _Unreachable(Exception):
    """The mailbox connection is dead. Not an attempt — retry next cycle."""


def apply_pending(
    store,
    box,
    *,
    mailbox: str,
    junk_folder: str = "Junk",
    review_folder: str = "",
    thunderbird_labels: bool = False,
    cfg=None,
    investigator_wake=None,
    enqueue_investigator=None,
) -> dict:
    """Apply this mailbox's pending junk/hold/unflag_restore/deep_investigate intents. Never raises for IMAP.

    ``mailbox`` is the daemon's own address: intents for another mailbox are
    left for that mailbox's daemon (one writer per mailbox). ``dry_run`` is
    the caller's job — this function moves mail.
    """
    out = {"applied": 0, "skipped": 0, "failed": 0, "pending": 0, "reason": ""}
    conn = _conn_of(store)
    if conn is None:
        log.warning("card intents: no store; retry next cycle")
        out["reason"] = "no_store"
        return out
    if not _table_exists(conn):
        log.info("card intents: no card_action table; nothing to apply")
        return out
    if not _reachable(box):
        log.warning("card intents: mailbox unreachable; retry next cycle")
        out["reason"] = "unreachable"
        return out
    try:
        rows = _pending(conn, mailbox)
    except Exception as exc:
        log.warning("card intents unreadable (%s); retry next cycle", type(exc).__name__)
        out["reason"] = "unreadable"
        return out
    out["pending"] = len(rows)
    if not rows:
        log.info("card intents pending=0 mailbox=%s", mailbox)
        return out
    for row in rows:
        try:
            # Legacy clicks can lack a delivery key. Never infer one from mail headers.
            validity, uid = row.get("uidvalidity"), row.get("uid")
            attempt = int(row.get("attempts") or 0) + 1
            with telemetry.run(
                conn, mailbox, validity, uid, kind="card_intent", trigger="human",
                attempt=attempt, enabled=bool(validity and uid), card_link=row.get("card_link"),
            ) as run:
                if attempt == 1 and isinstance(row.get("queue_ms"), int):
                    telemetry.event("queue_wait", "ok", max(0, row["queue_ms"]))
                with telemetry.span("card_intent", intent=row["action"]) as step:
                    outcome = _apply_one(
                        conn,
                        box,
                        row,
                        junk_folder or "Junk",
                        review_folder=review_folder,
                        thunderbird_labels=thunderbird_labels,
                        store=store,
                        cfg=cfg,
                        investigator_wake=investigator_wake,
                        enqueue_investigator=enqueue_investigator,
                    )
                    retry = outcome == "failed" and attempt < MAX_ATTEMPTS
                    step.finish(outcome, intent=row["action"], retry=retry, attempt=attempt)
                run.finish("retry" if retry else outcome)
        except _Unreachable as exc:
            log.warning("card intents: mailbox unreachable (%s); retry next cycle",
                        type(exc.__cause__ or exc).__name__)
            out["reason"] = "unreachable"
            return out
        except Exception as exc:
            log.warning("card intent error (%s); left pending", type(exc).__name__)
            out["failed"] += 1
            continue
        if row.get("action") == "unflag_restore" and outcome in ("applied", "skipped"):
            try:
                _apply_valid_approval_learning(conn, row, outcome=outcome)
            except Exception as exc:
                log.warning("valid approval learning unavailable (%s)", type(exc).__name__)
        out[outcome] = out.get(outcome, 0) + 1
    return out


def _conn_of(store):
    conn = getattr(store, "db", store)
    if isinstance(conn, (psycopg2.extensions.connection, sqlite3.Connection)):
        return conn
    return None


def _is_pg(conn) -> bool:
    return isinstance(conn, psycopg2.extensions.connection)


def _table_exists(conn) -> bool:
    try:
        if _is_pg(conn):
            with conn.cursor() as cur:
                cur.execute("SELECT to_regclass('card_action') IS NOT NULL")
                row = cur.fetchone()
            return bool(row and row[0])
        row = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='card_action'"
        ).fetchone()
        return row is not None
    except Exception:
        return False


def _reachable(box) -> bool:
    if box is None or getattr(box, "conn", None) is None:
        return False
    try:
        typ, _ = box.conn.noop()
        return typ == "OK"
    except Exception:
        return False


def _pending(conn, mailbox: str) -> list[dict]:
    # Optional key lookup also drains pre-010 queues without a schema probe.
    sql_pg = (
        "SELECT nonce, action, mailbox, addr, mid, source_folder, uid, uidvalidity, attempts, "
        "to_jsonb(card_action)->>'card_link' AS card_link, "
        "(EXTRACT(EPOCH FROM (now() - used_at)) * 1000)::bigint AS queue_ms "
        "FROM card_action WHERE mailbox=%s AND action IN ('junk','hold','unflag_restore','deep_investigate') "
        "AND applied_at IS NULL AND result='wacht' AND attempts < %s ORDER BY used_at")
    sql_sq = (
        "SELECT nonce, action, mailbox, addr, mid, source_folder, uid, "
        "uidvalidity, attempts FROM card_action "
        "WHERE mailbox=? AND action IN ('junk','hold','unflag_restore','deep_investigate') "
        "AND applied_at IS NULL AND result='wacht' AND attempts < ? ORDER BY used_at")
    if _is_pg(conn):
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql_pg, (mailbox, MAX_ATTEMPTS))
            return [dict(r) for r in cur.fetchall()]
    conn.row_factory = sqlite3.Row
    return [dict(r) for r in conn.execute(sql_sq, (mailbox, MAX_ATTEMPTS))]


def _apply_one(
    conn,
    box,
    row: dict,
    junk_folder: str,
    *,
    review_folder: str = "",
    thunderbird_labels: bool = False,
    store=None,
    cfg=None,
    investigator_wake=None,
    enqueue_investigator=None,
) -> str:
    pg = _is_pg(conn)
    prev = conn.autocommit if pg else None
    if pg:
        conn.autocommit = False
    else:
        conn.execute("BEGIN IMMEDIATE")
    try:
        locked = _lock(conn, row["nonce"])
        if locked is None:
            _rollback(conn, pg)
            log.info("card intent already applied action=%s", row["action"])
            return "skipped"
        outcome = _effect(
            conn,
            box,
            locked,
            junk_folder,
            review_folder=review_folder,
            thunderbird_labels=thunderbird_labels,
            store=store,
            cfg=cfg,
            investigator_wake=investigator_wake,
            enqueue_investigator=enqueue_investigator,
        )
        if pg:
            conn.commit()
            if "queued_job_id" in locked:
                try:
                    telemetry.bind_job(locked["queued_job_id"])
                except Exception:
                    log.warning("card intent: job telemetry unavailable")
        else:
            conn.execute("COMMIT")
        return outcome
    except _Unreachable:
        _rollback(conn, pg)
        raise
    except Exception:
        _rollback(conn, pg)
        raise
    finally:
        if pg:
            conn.autocommit = prev


def _lock(conn, nonce: str):
    if _is_pg(conn):
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT nonce, action, mailbox, addr, mid, source_folder, uid, "
                "uidvalidity, attempts FROM card_action "
                "WHERE nonce=%s AND applied_at IS NULL AND result='wacht' "
                "FOR UPDATE",
                (nonce,))
            row = cur.fetchone()
        return dict(row) if row else None
    row = conn.execute(
        "SELECT nonce, action, mailbox, addr, mid, source_folder, uid, "
        "uidvalidity, attempts FROM card_action "
        "WHERE nonce=? AND applied_at IS NULL AND result='wacht'",
        (nonce,)).fetchone()
    return dict(row) if row else None


def _effect(
    conn,
    box,
    row: dict,
    junk_folder: str,
    *,
    review_folder: str = "",
    thunderbird_labels: bool = False,
    store=None,
    cfg=None,
    investigator_wake=None,
    enqueue_investigator=None,
) -> str:
    if row["action"] == "unflag_restore":
        return _unflag_restore(
            conn, box, row,
            review_folder=review_folder,
            thunderbird_labels=thunderbird_labels,
            cfg=cfg,
        )
    if row["action"] == "deep_investigate":
        return _deep_investigate(
            conn, box, row,
            store=store, cfg=cfg, investigator_wake=investigator_wake,
            enqueue_investigator=enqueue_investigator,
        )
    source = (row.get("source_folder") or "").strip() or "INBOX"
    raw_junk = (junk_folder if junk_folder is not None else "Junk").strip()
    if raw_junk.lower() == "auto":
        resolver = getattr(box, "resolve_spam_folder", None)
        resolved = resolver("auto") if callable(resolver) else ""
        junk = resolved if isinstance(resolved, str) else ""
        if row["action"] == "junk" and not junk:
            return _fail(conn, row, "spam_folder_unresolved")
    else:
        junk = raw_junk or "Junk"
    if (
        source.lower() in _TRASH
        or (junk and junk.lower() in _TRASH)
        or is_trash_folder(source, box=box)
        or (junk and is_trash_folder(junk, box=box))
    ):
        return _skip(conn, row, "refused_trash")
    try:
        box.select(source, readonly=True)
    except Exception as exc:
        if _unreachable(exc):
            raise _Unreachable() from exc
        return _fail(conn, row, "select_failed")
    if row["action"] == "junk":
        return _junk(conn, box, row, source, junk, review_folder=review_folder)
    if row["action"] == "hold":
        return _hold(conn, box, row, source)
    return _fail(conn, row, "unknown_action")


def _junk(conn, box, row: dict, source: str, junk: str, *, review_folder: str = "") -> str:
    mid = (row.get("mid") or "").strip()
    in_source = _locate(box, row, source)
    if not in_source and source.upper() == "INBOX" and mid:
        candidates: list[str] = []
        seen_low: set[str] = set()
        for cand in (
            (review_folder or "AI Quarantine").strip(),
            "AI Quarantine",
            "AI Reviewed",
        ):
            cand_low = cand.lower()
            if (
                cand
                and cand_low not in seen_low
                and cand_low != source.lower()
                and cand_low != junk.lower()
                and cand_low not in _TRASH
                and cand_low not in {"junk", "spam"}
                and not is_forbidden_folder(cand, box=box)
            ):
                seen_low.add(cand_low)
                candidates.append(cand)
        for cand in candidates:
            try:
                if _select_quiet(box, cand):
                    uids = _search_mid(box, mid)
                    if len(uids) > 1:
                        return _skip(conn, row, "ambiguous")
                    if len(uids) == 1:
                        source = cand
                        in_source = uids
                        break
            except _Unreachable:
                raise
            except Exception:
                continue
    try:
        box.select(junk, readonly=True)
        in_junk = _search_mid(box, mid) if mid else []
    except Exception as exc:
        if _unreachable(exc):
            raise _Unreachable() from exc
        return _fail(conn, row, "junk_select_failed")
    if len(in_source) > 1:
        return _skip(conn, row, "ambiguous")
    if not in_source and in_junk:
        # The move already happened; the row was not stamped. Do not COPY again.
        _block(conn, row)
        _stamp(conn, row, "junked")
        log.info("card intent applied action=junk how=already-in-junk folder=%s", junk)
        return "applied"
    if not in_source:
        return _skip(conn, row, "gone")
    if in_junk:
        box.select(source, readonly=False)
        with telemetry.span("expunge_verify") as step:
            expunged = box.safe_expunge(in_source[0])
            step.finish("ok" if expunged else "uncertain", verified=bool(expunged))
        if not expunged:
            return _fail(conn, row, "expunge_refused")
        _block(conn, row)
        _stamp(conn, row, "junked")
        log.info("card intent applied action=junk how=EXPUNGE-only uid=%s folder=%s",
                 in_source[0], junk)
        return "applied"
    from .card_effects import move_to_junk
    with telemetry.span("mailbox_action", intent="junk") as step:
        effect = move_to_junk(box, message_id=mid, source_folder=source, junk_folder=junk)
        moved = bool(effect.get("moved"))
        status = "applied" if moved else "no_effect"
        if effect.get("reason") in ("copy_unverified", "expunge_refused", "move_failed"):
            status = "uncertain"
        step.finish(status, intent="junk", moved=moved, verified=moved)
    if not effect.get("moved"):
        reason = effect.get("reason") or "move_failed"
        if reason in {"not_found", "refused_trash", "already_there"}:
            return _skip(conn, row, reason)
        return _fail(conn, row, reason)
    _block(conn, row)
    _stamp(conn, row, "junked")
    log.info("card intent applied action=junk how=%s uid=%s folder=%s",
             effect.get("how"), effect.get("uid"), junk)
    return "applied"


def _hold(conn, box, row: dict, source: str) -> str:
    from .card_effects import flag_hold
    mid = (row.get("mid") or "").strip()
    if not mid and not (row.get("uid") and row.get("uidvalidity")):
        return _skip(conn, row, "no_target")
    with telemetry.span("mailbox_action", intent="hold") as step:
        effect = flag_hold(box, message_id=mid, source_folder=source)
        flagged = bool(effect.get("flagged"))
        step.finish("applied" if flagged else "no_effect", intent="hold", flagged=flagged)
    reason = effect.get("reason") or ""
    if reason in {"not_found", "refused_trash"} or (not effect.get("flagged") and reason == "not_found"):
        return _skip(conn, row, "gone" if reason == "not_found" else reason)
    if reason == "ambiguous":
        return _skip(conn, row, "ambiguous")
    if not effect.get("flagged"):
        return _fail(conn, row, reason or "flag_failed")
    _stamp(conn, row, "held")
    log.info("card intent applied action=hold how=FLAG uid=%s folder=%s",
             effect.get("uid"), source)
    return "applied"


_CLAWBACK_FLAGGED_REASONS = frozenset({"moved_ai_reviewed", "flagged_only", "flagged_seen_in_inbox"})


def _investigator_detail_proves_flag(detail: object) -> bool:
    d = str(detail or "").strip()
    if not d:
        return False
    return (
        d.startswith("flagged:")
        or d.startswith("moved:")
        or d.startswith("moved_")
        or d in ("flagged_already_seen", "missing_mid_flagged_only")
    )


def _evidence_proves_flag(raw_ev: object) -> bool:
    import json as _json

    if isinstance(raw_ev, dict):
        ev = raw_ev
    elif isinstance(raw_ev, str) and raw_ev.strip().startswith("{"):
        try:
            parsed = _json.loads(raw_ev)
        except Exception:
            return False
        ev = parsed if isinstance(parsed, dict) else None
    else:
        return False
    if not ev:
        return False
    res = ev.get("result")
    if isinstance(res, dict) and res.get("flagged") is True:
        return True
    inv = ev.get("investigator")
    if isinstance(inv, dict) and inv.get("imap_flagged") is True:
        return True
    return False


def _resolve_pg_optional_table(cur, name: str) -> str | None:
    for cand in (f"dokimasia.{name}", name):
        cur.execute("SELECT to_regclass(%s) IS NOT NULL", (cand,))
        r = cur.fetchone()
        ok = r.get(next(iter(r))) if isinstance(r, dict) else (r[0] if r else False)
        if ok:
            return cand
    return None


def _ledger_proves_dokimasia_flagged(
    conn,
    mailbox: str,
    mid: str,
    *,
    uid: int | None = None,
    uidvalidity: int | None = None,
) -> bool:
    """Return True iff durable ledger proves Dokimasia (not a human) applied ``\\Flagged``.

    Never inspects ``card_action`` ``hold`` rows (which mark ``held`` even when already
    human-starred). Strictly fail-closed on missing tables, missing target IDs, or DB errors.
    """
    mb_low = (mailbox or "").strip().lower()
    mid_low = (mid or "").strip().lower()
    try:
        uid_val = int(uid or 0)
        uv_val = int(uidvalidity or 0)
    except (TypeError, ValueError):
        uid_val, uv_val = 0, 0
    has_uid_identity = uid_val > 0 and uv_val > 0
    if not conn or not mb_low or (not mid_low and not has_uid_identity):
        return False

    try:
        if _is_pg(conn):
            matched = False
            use_savepoint = not bool(getattr(conn, "autocommit", False))
            with conn.cursor() as cur:
                if use_savepoint:
                    cur.execute("SAVEPOINT mg_ledger_flag_chk")
                try:
                    mail_tbl = _resolve_pg_optional_table(cur, "mail")
                    if mail_tbl:
                        if has_uid_identity:
                            cur.execute(
                                f"""SELECT decision_evidence
                                FROM {mail_tbl}
                                WHERE lower(mailbox) = %s
                                  AND uidvalidity = %s AND uid = %s
                                  AND (%s = '' OR lower(btrim(COALESCE(message_id, ''))) IN ('', %s))
                                ORDER BY first_seen DESC
                                LIMIT 5""",
                                (mb_low, uv_val, uid_val, mid_low, mid_low),
                            )
                        else:
                            cur.execute(
                                f"""SELECT decision_evidence
                                FROM {mail_tbl}
                                WHERE lower(mailbox) = %s
                                  AND %s <> '' AND lower(btrim(COALESCE(message_id, ''))) = %s
                                ORDER BY first_seen DESC
                                LIMIT 10""",
                                (mb_low, mid_low, mid_low),
                            )
                        for (raw_ev,) in cur.fetchall() or ():
                            if _evidence_proves_flag(raw_ev):
                                matched = True
                                break

                    if not matched:
                        inv_tbl = _resolve_pg_optional_table(cur, "investigator_outbox")
                        if inv_tbl:
                            if has_uid_identity:
                                cur.execute(
                                    f"""SELECT detail
                                    FROM {inv_tbl}
                                    WHERE lower(mailbox) = %s
                                      AND status = 'applied'
                                      AND uidvalidity = %s AND uid = %s
                                      AND (%s = '' OR lower(btrim(COALESCE(message_id, ''))) IN ('', %s))""",
                                    (mb_low, uv_val, uid_val, mid_low, mid_low),
                                )
                            else:
                                cur.execute(
                                    f"""SELECT detail
                                    FROM {inv_tbl}
                                    WHERE lower(mailbox) = %s
                                      AND status = 'applied'
                                      AND %s <> '' AND lower(btrim(COALESCE(message_id, ''))) = %s""",
                                    (mb_low, mid_low, mid_low),
                                )
                            for (detail,) in cur.fetchall() or ():
                                if _investigator_detail_proves_flag(detail):
                                    matched = True
                                    break

                    if not matched:
                        cb_tbl = _resolve_pg_optional_table(cur, "tier3_clawback_outbox")
                        if cb_tbl:
                            if has_uid_identity:
                                cur.execute(
                                    f"""SELECT reason
                                    FROM {cb_tbl}
                                    WHERE lower(mailbox) = %s
                                      AND status = 'applied'
                                      AND mail_uidvalidity = %s AND mail_uid = %s
                                      AND (%s = '' OR lower(btrim(COALESCE(message_id, ''))) IN ('', %s))""",
                                    (mb_low, uv_val, uid_val, mid_low, mid_low),
                                )
                            else:
                                cur.execute(
                                    f"""SELECT reason
                                    FROM {cb_tbl}
                                    WHERE lower(mailbox) = %s
                                      AND status = 'applied'
                                      AND %s <> '' AND lower(btrim(COALESCE(message_id, ''))) = %s""",
                                    (mb_low, mid_low, mid_low),
                                )
                            for (reason,) in cur.fetchall() or ():
                                if str(reason or "").strip() in _CLAWBACK_FLAGGED_REASONS:
                                    matched = True
                                    break

                    if not matched:
                        pao_tbl = _resolve_pg_optional_table(cur, "profile_action_outbox")
                        par_tbl = _resolve_pg_optional_table(cur, "profile_action_receipt")
                        pds_tbl = _resolve_pg_optional_table(cur, "profile_decision_source")
                        if pao_tbl and par_tbl and pds_tbl:
                            if has_uid_identity:
                                cur.execute(
                                    f"""SELECT r.reason, r.proof
                                    FROM {pao_tbl} o
                                    JOIN {par_tbl} r USING (action_id)
                                    JOIN {pds_tbl} s ON s.mailbox = o.mailbox AND s.source_key = o.source_key
                                    WHERE lower(o.mailbox) = %s
                                      AND o.effective_action = 'flag'
                                      AND o.status = 'succeeded'
                                      AND r.status = 'succeeded'
                                      AND s.uidvalidity = %s AND s.uid = %s""",
                                    (mb_low, uv_val, uid_val),
                                )
                            elif mid_low:
                                cur.execute(
                                    f"""SELECT r.reason, r.proof
                                    FROM {pao_tbl} o
                                    JOIN {par_tbl} r USING (action_id)
                                    JOIN {pds_tbl} s ON s.mailbox = o.mailbox AND s.source_key = o.source_key
                                    JOIN {mail_tbl} m ON m.mailbox = s.mailbox AND m.uidvalidity = s.uidvalidity AND m.uid = s.uid
                                    WHERE lower(o.mailbox) = %s
                                      AND o.effective_action = 'flag'
                                      AND o.status = 'succeeded'
                                      AND r.status = 'succeeded'
                                      AND lower(btrim(COALESCE(m.message_id, ''))) = %s""",
                                    (mb_low, mid_low),
                                )
                            else:
                                cur.execute("SELECT NULL, NULL WHERE false")
                            for reason_val, proof_val in cur.fetchall() or ():
                                if str(reason_val or "").strip() == "flag_verified":
                                    if isinstance(proof_val, dict) and proof_val.get("flagged") is False:
                                        continue
                                    matched = True
                                    break

                    if use_savepoint:
                        cur.execute("RELEASE SAVEPOINT mg_ledger_flag_chk")
                except Exception:
                    if use_savepoint:
                        try:
                            cur.execute("ROLLBACK TO SAVEPOINT mg_ledger_flag_chk")
                            cur.execute("RELEASE SAVEPOINT mg_ledger_flag_chk")
                        except Exception:
                            pass
                    raise
            return matched

        if isinstance(conn, sqlite3.Connection):
            def _sqlite_has(name: str) -> bool:
                return conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                    (name,),
                ).fetchone() is not None

            if _sqlite_has("mail"):
                if has_uid_identity:
                    rows = conn.execute(
                        """SELECT decision_evidence
                        FROM mail
                        WHERE lower(mailbox) = ?
                          AND uidvalidity = ? AND uid = ?
                          AND (? = '' OR lower(trim(COALESCE(message_id, ''))) IN ('', ?))""",
                        (mb_low, uv_val, uid_val, mid_low, mid_low),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """SELECT decision_evidence
                        FROM mail
                        WHERE lower(mailbox) = ?
                          AND ? <> '' AND lower(trim(COALESCE(message_id, ''))) = ?""",
                        (mb_low, mid_low, mid_low),
                    ).fetchall()
                for (raw_ev,) in rows:
                    if _evidence_proves_flag(raw_ev):
                        return True

            if _sqlite_has("investigator_outbox"):
                if has_uid_identity:
                    rows = conn.execute(
                        """SELECT detail
                        FROM investigator_outbox
                        WHERE lower(mailbox) = ?
                          AND status = 'applied'
                          AND uidvalidity = ? AND uid = ?
                          AND (? = '' OR lower(trim(COALESCE(message_id, ''))) IN ('', ?))""",
                        (mb_low, uv_val, uid_val, mid_low, mid_low),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """SELECT detail
                        FROM investigator_outbox
                        WHERE lower(mailbox) = ?
                          AND status = 'applied'
                          AND ? <> '' AND lower(trim(COALESCE(message_id, ''))) = ?""",
                        (mb_low, mid_low, mid_low),
                    ).fetchall()
                for (detail,) in rows:
                    if _investigator_detail_proves_flag(detail):
                        return True

            if _sqlite_has("tier3_clawback_outbox"):
                if has_uid_identity:
                    rows = conn.execute(
                        """SELECT reason
                        FROM tier3_clawback_outbox
                        WHERE lower(mailbox) = ?
                          AND status = 'applied'
                          AND mail_uidvalidity = ? AND mail_uid = ?
                          AND (? = '' OR lower(trim(COALESCE(message_id, ''))) IN ('', ?))""",
                        (mb_low, uv_val, uid_val, mid_low, mid_low),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        """SELECT reason
                        FROM tier3_clawback_outbox
                        WHERE lower(mailbox) = ?
                          AND status = 'applied'
                          AND ? <> '' AND lower(trim(COALESCE(message_id, ''))) = ?""",
                        (mb_low, mid_low, mid_low),
                    ).fetchall()
                for (reason,) in rows:
                    if str(reason or "").strip() in _CLAWBACK_FLAGGED_REASONS:
                        return True
            return False
    except Exception as exc:
        log.debug("ledger flag-ownership lookup failed closed (%s)", type(exc).__name__)
        return False
    return False


def _unflag_restore(
    conn,
    box,
    row: dict,
    *,
    review_folder: str = "",
    thunderbird_labels: bool = False,
    cfg=None,
) -> str:
    """Restore a confirmed-legitimate mail from quarantine to INBOX and clear Dokimasia-owned flags.

    With ``[actions].mark_checked`` (and not ``dark``), the warning is swapped for ``Dokimasia-Checked``.
    """
    from .actions import guarded_restore_and_unflag, label_opts

    opts = label_opts(cfg, thunderbird_labels=bool(thunderbird_labels)) if cfg is not None else None
    mark_after = bool(
        opts is not None and opts.mark_checked
        and getattr(getattr(cfg, "actions", None), "mode", "dark") != "dark"
    )

    mid = (row.get("mid") or "").strip()
    source = (row.get("source_folder") or "").strip() or "INBOX"
    candidates: list[str] = []
    ordered_folders = (
        ((source,) if source.upper() != "INBOX" else ())
        + (
            (review_folder or "AI Quarantine").strip(),
            "AI Quarantine",
            "AI Reviewed",
            "INBOX",
        )
    )
    for folder in ordered_folders:
        if (
            folder
            and folder not in candidates
            and folder.lower() not in _TRASH
            and folder.lower() not in {"junk", "spam"}
            and not is_forbidden_folder(folder, box=box)
        ):
            candidates.append(folder)

    found_folder = ""
    found_uids: list[int] = []
    for folder in candidates:
        try:
            uids = _locate(box, row, folder) if folder == source else (
                _search_mid(box, mid) if mid and _select_quiet(box, folder) else []
            )
        except _Unreachable:
            raise
        except Exception:
            continue
        if len(uids) > 1:
            return _skip(conn, row, "ambiguous")
        if len(uids) == 1:
            found_folder = folder
            found_uids = uids
            break

    if not found_uids:
        return _skip(conn, row, "gone")

    uid = found_uids[0]
    try:
        box.select(found_folder, readonly=False)
    except Exception as exc:
        if _unreachable(exc):
            raise _Unreachable() from exc
        return _fail(conn, row, "select_failed")

    ledger_owned = False
    if getattr(box, "supports_custom_keywords", True) is False:
        in_inbox = (found_folder or "").strip().upper() == "INBOX"
        ledger_owned = _ledger_proves_dokimasia_flagged(
            conn,
            row.get("mailbox") or "",
            mid,
            uid=row.get("uid") if in_inbox else None,
            uidvalidity=row.get("uidvalidity") if in_inbox else None,
        )

    with telemetry.span("mailbox_action", intent="unflag_restore") as step:
        res = guarded_restore_and_unflag(
            box,
            uid,
            mid,
            found_folder,
            thunderbird_labels=thunderbird_labels,
            ledger_owned=ledger_owned,
            opts=opts,
            mark_checked_after_clear=mark_after,
        )
        status = "applied" if res.get("restored") or res.get("unflagged") else "no_effect"
        if res.get("reason") in ("copy_unverified", "expunge_unverified"):
            status = "uncertain"
        step.finish(status, intent="unflag_restore", moved=bool(res.get("restored")))
    if res.get("restored"):
        _stamp(conn, row, "restored_unflagged" if res.get("unflagged") else "restored")
        log.info("card intent applied action=unflag_restore uid=%s from=%s to=INBOX unflagged=%s",
                 uid, found_folder, res.get("unflagged"))
        return "applied"
    if found_folder.upper() == "INBOX" and res.get("unflagged"):
        _stamp(conn, row, "unflagged")
        log.info("card intent applied action=unflag_restore uid=%s folder=%s unflagged=True",
                 uid, found_folder)
        return "applied"
    reason = res.get("reason") or "no_change"
    if reason in {"no_flags", "not_dokimasia_owned", "not_quarantine_folder", "forbidden_source"}:
        return _skip(conn, row, reason)
    return _fail(conn, row, reason)


def _apply_valid_approval_learning(conn, row: dict, *, outcome: str = "applied") -> bool:
    """Closed-loop human review_valid learning inside the daemon's writer role (fail-open).

    Strictly gated on DMARC=pass, zero hard hits, zero review veto, and valid human
    choice (`review_valid` or contextual valid choices). Never grants write privileges
    to `dokimasia_cards`.
    """
    if not _is_pg(conn):
        return False
    import json as _json
    from . import conversation as conv_mod, review_feedback

    mailbox = str(row.get("mailbox") or "").strip().lower()
    addr = str(row.get("addr") or "").strip().lower()
    uid = int(row.get("uid") or 0)
    uv = int(row.get("uidvalidity") or 0)
    mid = str(row.get("mid") or "").strip()
    nonce = str(row.get("nonce") or "").strip()
    if not mailbox:
        return False

    try:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if outcome == "skipped" and nonce:
                cur.execute(
                    "SELECT result, skip_reason FROM dokimasia.card_action WHERE nonce=%s",
                    (nonce,),
                )
                ca = cur.fetchone()
                if not ca or ca.get("result") != "skipped" or ca.get("skip_reason") not in {
                    "no_flags", "gone", "not_dokimasia_owned",
                }:
                    return False

            # If decision_review_result exists and recorded a choice for this mail, verify it is a valid approval.
            if uv > 0 and uid > 0:
                cur.execute(
                    "SELECT to_regclass('dokimasia.decision_review_result') IS NOT NULL AS r_ok, "
                    "to_regclass('dokimasia.decision') IS NOT NULL AS d_ok"
                )
                tbls = cur.fetchone() or {}
                if tbls.get("r_ok") and tbls.get("d_ok"):
                    cur.execute(
                        """SELECT r.choice
                        FROM dokimasia.decision_review_result r
                        JOIN dokimasia.decision d ON d.id = r.decision_id
                        WHERE lower(d.mailbox) = %s AND d.kind = 'mail' AND d.source_id = %s
                        ORDER BY r.decided_at DESC, r.decision_id DESC
                        LIMIT 1""",
                        (mailbox, f"{uv}:{uid}"),
                    )
                    drr = cur.fetchone()
                    if drr:
                        valid_choices = {"review_valid", *review_feedback.CONTEXTUAL_VALID_CHOICES}
                        if str(drr.get("choice") or "") not in valid_choices:
                            return False

            cur.execute("SELECT to_regclass('dokimasia.mail') IS NOT NULL AS ok")
            if not (cur.fetchone() or {}).get("ok"):
                return False

            mail_row = None
            if uv > 0 and uid > 0:
                cur.execute(
                    """SELECT from_addr, decision_evidence
                    FROM dokimasia.mail
                    WHERE lower(mailbox) = %s AND uidvalidity = %s AND uid = %s""",
                    (mailbox, uv, uid),
                )
                mail_row = cur.fetchone()
            if not mail_row and mid:
                cur.execute(
                    """SELECT from_addr, decision_evidence
                    FROM dokimasia.mail
                    WHERE lower(mailbox) = %s AND message_id = %s
                    ORDER BY first_seen DESC LIMIT 1""",
                    (mailbox, mid),
                )
                mail_row = cur.fetchone()
            if not mail_row:
                return False

            if not addr:
                addr = str(mail_row.get("from_addr") or "").strip().lower()
            raw_ev = mail_row.get("decision_evidence")
            ev = _json.loads(raw_ev) if isinstance(raw_ev, str) and raw_ev.strip().startswith("{") else (
                raw_ev if isinstance(raw_ev, dict) else {}
            )
            if not isinstance(ev, dict):
                return False
            if ev.get("hard") or (ev.get("review_profile") or {}).get("veto"):
                return False

            did_any = False
            style_snap = ev.get("style_snapshot")
            if addr and isinstance(style_snap, dict) and style_snap.get("dmarc_pass") is True:
                if conv_mod.apply_human_approval_profile(conn, mailbox, addr, style_snap):
                    did_any = True

            turn_snap = ev.get("thread_turn_snapshot")
            if (
                isinstance(turn_snap, dict)
                and not turn_snap.get("participant_shift")
                and str(turn_snap.get("dmarc") or "").lower() != "fail"
            ):
                conn_proxy = type("_ConnStore", (), {"db": conn})()
                conv_mod.record_thread_turn(
                    conn_proxy,
                    mailbox,
                    message_id=str(turn_snap.get("message_id") or mid),
                    refs=list(turn_snap.get("refs") or ()),
                    subject_key_text=str(turn_snap.get("subject_key_text") or ""),
                    from_addr=str(turn_snap.get("from_addr") or addr),
                    reply_to_domain=str(turn_snap.get("reply_to_domain") or ""),
                    cc_addrs=list(turn_snap.get("cc_addrs") or ()),
                    asks_for=turn_snap.get("asks_for") if isinstance(turn_snap.get("asks_for"), dict) else None,
                    initiated_by=str(turn_snap.get("initiated_by") or "external"),
                    has_external_links=bool(turn_snap.get("has_external_links")),
                    has_attachments=bool(turn_snap.get("has_attachments")),
                    origin_pretext_flags=list(turn_snap.get("origin_pretext_flags") or ()),
                )
                did_any = True

            if did_any:
                log.info("closed-loop valid approval learning applied mailbox=%s addr=%s", mailbox, addr)
            return did_any
    except Exception:
        try:
            if not getattr(conn, "autocommit", False):
                conn.rollback()
        except Exception:
            pass
        return False


def _select_quiet(box, folder: str) -> bool:
    try:
        box.select(folder, readonly=True)
        return True
    except Exception as exc:
        if _unreachable(exc):
            raise _Unreachable() from exc
        return False


def _deep_investigate(
    conn,
    box,
    row: dict,
    *,
    store=None,
    cfg=None,
    investigator_wake=None,
    enqueue_investigator=None,
) -> str:
    """Enqueue an on-demand AI Investigator job requested by a human in the portal."""
    if not _is_pg(conn) or store is None or enqueue_investigator is None:
        return _skip(conn, row, "investigator_unavailable")
    from hashlib import sha256
    from . import actions, features, investigation_evidence as evidence, round_handoff
    from .classify import PAYMENT_KINDS, Verdict
    from .policy import Decision

    mailbox = str(row.get("mailbox") or "").strip().lower()
    uid = int(row.get("uid") or 0)
    uv = int(row.get("uidvalidity") or 0)
    mid = str(row.get("mid") or "").strip()
    source = (row.get("source_folder") or "").strip() or "INBOX"
    forbidden_spam: set[str] = {"junk", "spam", "trash", "deleted", "deleted items", "prullenbak"}
    raw_cfg_spam = str(getattr(getattr(cfg, "folders", None), "spam", "") or "").strip()
    if raw_cfg_spam:
        if raw_cfg_spam.lower() == "auto":
            resolve_fn = getattr(box, "resolve_spam_folder", None) if box is not None else None
            if callable(resolve_fn):
                try:
                    resolved = str(resolve_fn(raw_cfg_spam) or "").strip()
                    if resolved:
                        forbidden_spam.add(resolved.lower())
                except Exception:
                    pass
        else:
            forbidden_spam.add(raw_cfg_spam.lower())
    norm_source = source.strip().strip('"').strip()
    low_source = norm_source.lower()
    norm_forbidden_spam = {
        str(f).strip().strip('"').strip().lower()
        for f in forbidden_spam
        if str(f or "").strip().strip('"').strip()
    }
    source_forbidden = (
        norm_source.upper() != "INBOX"
        and (
            any(
                low_source == f or low_source.startswith(f + "/") or low_source.startswith(f + ".")
                for f in norm_forbidden_spam
            )
            or actions.is_forbidden_folder(norm_source, box=box)
        )
    )
    safe_source_folder = "" if source_forbidden else norm_source

    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("SELECT to_regclass('dokimasia.investigator_job') IS NOT NULL AS ok")
        if not (cur.fetchone() or {}).get("ok"):
            return _skip(conn, row, "investigator_not_installed")
        cur.execute(
            """SELECT from_addr, from_domain, subject, verdict, confidence, category,
                      reasons, decision_evidence
               FROM dokimasia.mail
               WHERE mailbox=%s AND uidvalidity=%s AND uid=%s""",
            (mailbox, uv, uid),
        )
        mail_row = cur.fetchone()
    if not mail_row:
        return _skip(conn, row, "mail_not_found")

    facts = {
        "from_addr": mail_row.get("from_addr") or row.get("addr") or "",
        "registrable_domain": mail_row.get("from_domain") or "",
        "from_domain": mail_row.get("from_domain") or "",
        "subject": mail_row.get("subject") or "",
        "display_name": "",
        "reply_domain": "",
        "freemail": False,
    }
    auth = {}
    links = []
    link_summary = None
    attachments = []
    has_attachments: bool | None = None
    refs = ()
    subj_key = features.subject_key(facts["subject"])
    digest = None
    fetched_msg = None
    if not source_forbidden:
        selected_non_inbox = norm_source.upper() != "INBOX" and box is not None
        try:
            with telemetry.span("refetch") as step:
                found = _locate(box, row, source)
                if found:
                    box.select(source, readonly=True)
                    raw = box.fetch_raw(found[0])
                    msg = features.parse_message(raw)
                    fetched_msg = msg
                    brand_names = getattr(getattr(cfg, "brands", None), "names", ()) if cfg else ()
                    parsed_facts = features.sender_facts(msg, brand_names)
                    parsed_facts["subject"] = str(msg.get("Subject", "") or facts["subject"])
                    facts = parsed_facts
                    auth = evidence.edge_auth(msg, cfg, mailbox)
                    link_limit = evidence.effective_link_limit(
                        getattr(getattr(cfg, "limits", None), "max_links", None)
                    )
                    scan_limit = max(link_limit, features.LINK_SCAN_LIMIT)
                    links = features.extract_links(msg, scan_limit, include_plain=True)
                    ordered_summary_links = features.extract_ordered_content_links(msg, max(scan_limit, 100))
                    brand_reg = getattr(getattr(cfg, "brands", None), "registry", None)
                    link_summary = features.summarize_link_roles(
                        ordered_summary_links or links,
                        from_domain=facts.get("from_domain") or "",
                        ownership_sets=brand_reg,
                    )
                    attachments = features.attachments_summary(msg)
                    has_attachments = features.has_any_attachment(msg)
                    refs = features.thread_refs(msg)
                    subj_key = features.subject_key(facts["subject"])
                    if (len(found) == 1 and mid and str(msg.get("Message-ID") or "").strip() == mid
                            and facts.get("from_addr") == mail_row.get("from_addr")):
                        digest = sha256(raw).hexdigest()
                step.finish("ok" if found else "message_unavailable")
        except _Unreachable:
            raise
        except Exception as exc:
            log.debug("deep_investigate raw peek fallback (%s)", type(exc).__name__)
        finally:
            if selected_non_inbox:
                try:
                    box.select("INBOX", readonly=True)
                except Exception:
                    pass
    else:
        telemetry.event("refetch", "blocked", 0, action_reason="forbidden_source")

    ev = {}
    raw_ev = mail_row.get("decision_evidence")
    if isinstance(raw_ev, str) and raw_ev.strip():
        try:
            import json
            ev = json.loads(raw_ev)
        except Exception:
            ev = {}
    elif isinstance(raw_ev, dict):
        ev = raw_ev

    if not isinstance(ev, dict):
        ev = {}
    meta = ev.get("investigation_evidence")
    meta = meta if isinstance(meta, dict) and meta.get("version") == evidence.VERSION else {}
    model = ev.get("model_contact") if isinstance(ev.get("model_contact"), dict) else {}
    asks = model.get("asks_for") if isinstance(model.get("asks_for"), dict) else {}
    payment = dict(ev["payment"]) if isinstance(ev.get("payment"), dict) else {}
    payment["has_invoice_data"] = meta.get("has_invoice_data") is True
    verdict_name = str(mail_row.get("verdict") or "review").strip().lower()
    fallback = {"safe": 0, "review": 1, "suspicious": 2, "phishing": 3}.get(verdict_name, 1)
    level = ev.get("effective_level")
    level = level if type(level) is int and level in range(4) else fallback
    verdict = Verdict(
        verdict=verdict_name if verdict_name in {"safe", "review", "suspicious", "phishing"} else "review",
        confidence=float(mail_row.get("confidence") or 0.5),
        category=str(mail_row.get("category") or "other"),
        asks_for=asks, payment_kind=model.get("payment_kind") or "none",
        shape_requests_complete=meta.get("shape_requests_complete") is True,
        novelty_only=model.get("novelty_only") is True,
        reasons=[r for r in str(mail_row.get("reasons") or "").splitlines() if r.strip()],
    )
    decision = Decision(
        action=str(ev.get("action") or "flag_only"),
        alert=True,
        kind="high" if level >= 2 else "review",
        level=level,
        reasons=list(verdict.reasons),
    )
    # A legacy, partial or unbound decision may still be investigated and
    # escalated. It cannot supply positive evidence for automatic clearing.
    complete = (
        digest and digest == ev.get("delivery_sha256")
        and evidence.auth_matches(meta.get("auth"), evidence.safe_auth(auth))
        and meta.get("inspection_incomplete") is False
        and meta.get("bill_has_iban") is False
        and type(meta.get("has_invoice_data")) is bool
        and type(meta.get("rspamd_caught")) is bool
        and type(meta.get("learned_spam")) is bool
        and all(type(meta.get(k)) is int and meta[k] >= 0 for k in ("history_hits", "sent_to"))
        and isinstance(meta.get("relation_counts"), dict)
        and type(ev.get("hard")) is bool
        and isinstance(ev.get("hard_hits"), list) and isinstance(ev.get("signal_codes"), list)
        and ev.get("effective_level") == level and ev.get("floor") in {"safe", "review", "suspicious", "phishing"}
        and model.get("payment_kind") in PAYMENT_KINDS
        and verdict.shape_requests_complete and all(type(asks.get(key)) is bool for key in (
            "credentials", "payment", "personal_data", "attachment_open", "off_channel",
            "paid_service", "third_party_referral"))
        and not evidence.payment_incomplete(payment)
    )
    sig = {
        "auth": auth,
        "inspection_incomplete": not complete,
        # Keep adverse evidence for review, but bind permission to move
        # to the original delivery, even when other inspection data is partial.
        "upgrade_evidence_bound": bool(digest and digest == ev.get("delivery_sha256")),
        "trusted_bill": bool(complete and meta.get("trusted_bill") is True
                             and evidence.configured_bill_sender(cfg, facts["from_addr"])),
        "history_hits": meta.get("history_hits") if complete else 0,
        "sent_to": meta.get("sent_to") if complete else 0,
        "rspamd_caught": meta.get("rspamd_caught"),
        "learned_spam": meta.get("learned_spam") or (ev.get("review_feedback") or {}).get("effect") == "learned_spam",
        "floor": str(ev.get("floor") or "safe"),
        "hard": bool(ev.get("hard")),
        "hard_hits": list(ev.get("hard_hits") or ()),
        "hits": list(ev.get("hits") or ()),
        "signal_codes": ev["signal_codes"] if isinstance(ev.get("signal_codes"), list) else [],
    }
    if sig["upgrade_evidence_bound"] and "freemail_reply_to" in sig["signal_codes"]:
        sig["independent_reply_redirect"] = features.independent_reply_redirect(msg)
    fresh_pre = round_handoff.capture_pre_model_snapshot(
        facts=facts,
        signals=sig,
        msg=fetched_msg,
    )
    stored_pre = ev.get("pre_model") if isinstance(ev.get("pre_model"), dict) else None
    if stored_pre is not None:
        pre_model = {
            **fresh_pre,
            "signal_codes": round_handoff.filter_deterministic_signal_codes(stored_pre.get("signal_codes") or ()),
            "hits": round_handoff.filter_deterministic_hits(stored_pre.get("hits") or ()),
            "verified_apple_relay": stored_pre.get("verified_apple_relay") is True,
        }
        if isinstance(stored_pre.get("thread_pivot"), dict):
            pre_model["thread_pivot"] = round_handoff.sanitize_pre_model_thread_pivot(stored_pre["thread_pivot"])
        if isinstance(stored_pre.get("rspamd"), dict):
            pre_model["rspamd"] = round_handoff.compact_rspamd(
                stored_pre["rspamd"], caught=bool(sig.get("rspamd_caught"))
            )
        if isinstance(stored_pre.get("sender_domain_posture"), dict):
            stored_posture = round_handoff.compact_sender_domain_posture(stored_pre["sender_domain_posture"])
            if stored_posture is not None:
                pre_model["sender_domain_posture"] = stored_posture
    else:
        pre_model = fresh_pre
    import inspect as _inspect
    extra_kw: dict = {}
    try:
        params = _inspect.signature(enqueue_investigator).parameters
        has_varkw = any(p.kind == _inspect.Parameter.VAR_KEYWORD for p in params.values())
        options = {
            "source_folder": safe_source_folder,
            "ocr_used": bool(ev.get("ocr_used")),
            "ocr_timed_out": bool(ev.get("ocr_timed_out")),
            "ocr_has_text": meta.get("ocr_has_text") is True,
            "evidence_snapshot": meta if complete else None,
            "delivery_sha256": digest,
            "bill_warning": ev.get("bill_warning_code") or ("invoice_anomaly" if ev.get("bill_warning") else None),
            "rdap_young": "rdap_young" in sig["signal_codes"] or bool((ev.get("investigation") or {}).get("rdap_young")),
            "pub_intel": ev.get("public_intel"),
            "relation": meta.get("relation_counts") if complete else None,
            "brand_verified": bool(complete and meta.get("brand_verified") is True),
            "max_links": evidence.effective_link_limit(
                getattr(getattr(cfg, "limits", None), "max_links", None)
            ),
            "mailbox_profile": getattr(cfg, "mailbox_profile", None),
            "pre_model": pre_model,
            "link_summary": link_summary if isinstance(link_summary, dict) and link_summary.get("total") else None,
            "has_attachments": has_attachments,
        }
        extra_kw = {key: value for key, value in options.items() if has_varkw or key in params}
    except (TypeError, ValueError):
        extra_kw["source_folder"] = safe_source_folder

    with telemetry.span("enqueue") as step:
        job_id = enqueue_investigator(
            store,
            mailbox=mailbox,
            uidvalidity=uv,
            uid=uid,
            message_id=mid,
            gate_reasons=["human_requested"],
            phase1_level=level,
            phase1_verdict=verdict.verdict,
            phase1_confidence=verdict.confidence,
            hold_alert=False,
            facts=facts,
            auth=auth,
            signals_dict=sig,
            verdict=verdict,
            decision=decision,
            links=links,
            attachments=attachments,
            payment=payment,
            refs=refs,
            subject_key_text=subj_key,
            in_transaction=True,
            **extra_kw,
        )
        step.finish("queued" if job_id is not None else "skipped", queued=job_id is not None)
    if job_id is None:
        return _skip(conn, row, "investigator_already_exists")
    _stamp(conn, row, "investigate_queued")
    # Only a committed enqueue can cause a worker run.
    row["queued_job_id"] = job_id
    if investigator_wake is not None:
        try:
            investigator_wake.set()
        except Exception:
            pass
    log.info("card intent applied action=deep_investigate uid=%s job_id=%s", uid, job_id)
    return "applied"


def _locate(box, row: dict, source: str) -> list[int]:
    """UIDs of this message in the currently selected folder, else by uid."""
    mid = (row.get("mid") or "").strip()
    if mid:
        box.select(source, readonly=True)
        return _search_mid(box, mid)
    uid, uv = row.get("uid"), row.get("uidvalidity")
    if not uid or not uv:
        return []
    try:
        got = box.select(source, readonly=True)
    except Exception as exc:
        if _unreachable(exc):
            raise _Unreachable() from exc
        return []
    if int(got or 0) != int(uv):
        return []
    return [int(uid)]


def _search_mid(box, message_id: str) -> list[int]:
    if not message_id:
        return []
    typ, data = box.conn.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
    if typ != "OK" or not data or not data[0]:
        return []
    raw = data[0] if isinstance(data[0], bytes) else str(data[0]).encode()
    return [int(x) for x in raw.split()]


def _stamp(conn, row: dict, result: str) -> None:
    # Guard inside the transaction: a second writer that already stamped this
    # row updates nothing. The COPY already checked the source folder.
    if _is_pg(conn):
        _exec(conn,
              "UPDATE card_action SET applied_at=now(), result=%s "
              "WHERE nonce=%s AND applied_at IS NULL",
              (result, row["nonce"]))
    else:
        _exec(conn,
              "UPDATE card_action SET applied_at=?, result=? "
              "WHERE nonce=? AND applied_at IS NULL",
              (time.time(), result, row["nonce"]))


def _skip(conn, row: dict, reason: str) -> str:
    _exec(conn,
          "UPDATE card_action SET result='skipped', skip_reason=? WHERE nonce=? "
          "AND applied_at IS NULL" if not _is_pg(conn) else
          "UPDATE card_action SET result='skipped', skip_reason=%s WHERE nonce=%s "
          "AND applied_at IS NULL",
          (reason, row["nonce"]))
    telemetry.event("decision", "skipped", 0, action_reason=reason, intent=row["action"])
    log.info("card intent skipped action=%s reason=%s", row["action"], reason)
    return "skipped"


def _fail(conn, row: dict, reason: str) -> str:
    attempts = int(row.get("attempts") or 0) + 1
    _exec(conn,
          "UPDATE card_action SET attempts=? WHERE nonce=? AND applied_at IS NULL"
          if not _is_pg(conn) else
          "UPDATE card_action SET attempts=%s WHERE nonce=%s AND applied_at IS NULL",
          (attempts, row["nonce"]))
    if attempts >= MAX_ATTEMPTS:
        _insert_alert(conn, "card", _failure_text(row, reason, attempts),
                      str(row.get("mailbox") or ""))
    telemetry.event("decision", "failed", 0, action_reason=reason, intent=row["action"], retry=attempts < MAX_ATTEMPTS)
    log.warning("card intent failed action=%s attempt=%s reason=%s",
                row["action"], attempts, reason)
    return "failed"


def _failure_text(row: dict, reason: str, attempts: int) -> str:
    folder = (row.get("source_folder") or "").strip() or "INBOX"
    return (
        f"kaartactie niet uitgevoerd na {attempts} pogingen ({reason})\n"
        f"actie {row.get('action')}\n"
        f"mailbox {row.get('mailbox')}\n"
        f"map {folder}\n"
        f"bericht {row.get('mid') or '-'}\n"
        f"👤 <{row.get('addr') or ''}>\n"
    )


def _block(conn, row: dict) -> None:
    mailbox, addr = row["mailbox"], row["addr"]
    dom = registrable_domain(addr.rpartition("@")[2].lower()) or None
    if _is_pg(conn):
        _exec(conn,
              "UPDATE contact SET kind='geblokkeerd', kind_source='human', "
              "approved_by='card', approved_at=now() WHERE mailbox=%s AND addr=%s",
              (mailbox, addr))
        with conn.cursor() as cur:
            cur.execute("SELECT 1 FROM contact WHERE mailbox=%s AND addr=%s", (mailbox, addr))
            exists = cur.fetchone() is not None
        if not exists:
            _exec(conn,
                  "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
                  "approved_at, first_seen, last_seen) "
                  "VALUES(%s,%s,%s,'geblokkeerd','human','card',now(),now(),now())",
                  (mailbox, addr, dom))
        return
    now = time.time()
    _exec(conn,
          "UPDATE contact SET kind='geblokkeerd', kind_source='human', "
          "approved_by='card', approved_at=? WHERE mailbox=? AND addr=?",
          (now, mailbox, addr))
    if conn.execute("SELECT 1 FROM contact WHERE mailbox=? AND addr=?",
                    (mailbox, addr)).fetchone() is None:
        _exec(conn,
              "INSERT INTO contact(mailbox, addr, dom, kind, kind_source, approved_by, "
              "approved_at, first_seen, last_seen) VALUES(?,?,?,?,?,?,?,?,?)",
              (mailbox, addr, dom, "geblokkeerd", "human", "card", now, now, now))


def _insert_alert(conn, kind: str, text: str, mailbox: str = "") -> None:
    if _is_pg(conn):
        _exec(conn, "INSERT INTO alerts(created_at, kind, text, mailbox) VALUES(%s,%s,%s,%s)",
              (time.time(), kind, text, mailbox or ""))
    else:
        _exec(conn, "INSERT INTO alerts(created_at, kind, text) VALUES(?,?,?)",
              (time.time(), kind, text))


def _exec(conn, sql: str, params: tuple) -> None:
    if _is_pg(conn):
        with conn.cursor() as cur:
            cur.execute(sql, params)
    else:
        conn.execute(sql, params)


def _rollback(conn, pg: bool) -> None:
    try:
        if pg:
            conn.rollback()
        else:
            conn.execute("ROLLBACK")
    except Exception:
        pass


def _unreachable(exc: BaseException) -> bool:
    if isinstance(exc, (OSError, TimeoutError)):
        return True
    name = type(exc).__name__.lower()
    if name in {"abort", "timeout", "timeouterror"}:
        return True
    text = str(exc).lower()
    return any(s in text for s in ("socket", "eof", "timed out", "connection reset",
                                   "broken pipe"))
