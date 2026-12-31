"""Live-first, resumable background INBOX historical catch-up state machine.

Protects newly arriving live mail immediately on first start (`last_uid = max(UIDs)`),
then works newest-first in bounded slices over the initial lookback window (default
30 days / max 500 mails) and any operator-approved older INBOX scope.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import logging
import time

from .features import InspectionLimit
from typing import Any, Callable

from psycopg2.extras import RealDictCursor

log = logging.getLogger(__name__)

SCOPES = ("next_500", "days_90", "days_365", "all_remaining")
ALLOWED_BATCH_SIZES = (10, 25, 50, 100)
ESTIMATED_TOKENS_PER_MAIL = 2200

_ACTIVE_IDLE_SKIP_STATUSES = frozenset({"running", "probe_requested"})
_SHORT_IDLE_STATUSES = frozenset({"awaiting_choice", "paused"})


def _to_utc(dt: datetime | None) -> datetime:
    if dt is None:
        return datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _norm_mailbox(mailbox: str) -> str:
    return (mailbox or "").strip().lower()


def _safe_commit(db) -> None:
    if db is not None and not getattr(db, "autocommit", False):
        db.commit()


def _safe_rollback(db) -> None:
    try:
        if db is not None and not getattr(db, "autocommit", False):
            db.rollback()
    except Exception:
        pass


def _table_available(db) -> bool:
    if db is None or not hasattr(db, "cursor"):
        return False
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('inbox_catchup_state') IS NOT NULL")
            row = cur.fetchone()
            val = next(iter(row.values())) if isinstance(row, dict) else (row[0] if row else False)
            return bool(val)
    except Exception:
        _safe_rollback(db)
        return False


def _existing_mail_uids(db, mailbox: str, uv: int, upper_excl: int) -> set[int]:
    """Return UIDs already recorded in `mail` strictly below `upper_excl`."""
    if db is None or upper_excl <= 1:
        return set()
    try:
        with db.cursor() as cur:
            cur.execute("SELECT to_regclass('mail') IS NOT NULL")
            row = cur.fetchone()
            has_mail = next(iter(row.values())) if isinstance(row, dict) else (row[0] if row else False)
            if not has_mail:
                return set()
            cur.execute(
                """SELECT uid FROM mail
                   WHERE lower(btrim(mailbox)) = %s AND uidvalidity = %s AND uid < %s""",
                (mailbox, int(uv), int(upper_excl)),
            )
            out: set[int] = set()
            for rec in cur.fetchall() or ():
                val = rec["uid"] if isinstance(rec, dict) else rec[0]
                if val is not None:
                    out.add(int(val))
            return out
    except Exception:
        _safe_rollback(db)
        return set()


def _safe_oldest_date(box, uids: list[int]) -> datetime | None:
    if not uids:
        return None
    fn = getattr(box, "fetch_internaldate", None)
    if not callable(fn):
        return None
    try:
        return fn(int(uids[0]))
    except Exception:
        return None


def get_state(store, mailbox: str) -> dict[str, Any] | None:
    mb = _norm_mailbox(mailbox)
    db = getattr(store, "db", None)
    if not mb or not _table_available(db):
        return None
    try:
        with db.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT * FROM inbox_catchup_state WHERE mailbox = %s", (mb,))
            row = cur.fetchone()
            return dict(row) if row else None
    except Exception:
        _safe_rollback(db)
        return None


def _upsert_state(db, params: dict[str, Any]) -> None:
    sql = """
        INSERT INTO inbox_catchup_state (
            mailbox, uidvalidity, anchor_uid, phase, status, target_scope,
            target_min_uid, target_max_count, cursor_uid, batch_size,
            apply_actions, suppress_push, total_inbox_at_start, planned_n,
            processed_run_n, processed_total_n, skipped_total_n,
            remaining_older_n, oldest_remaining_at, prompt_eligible,
            pending_command, pending_scope, pending_batch_size, pending_apply_actions,
            last_error, started_at, completed_at, updated_at
        ) VALUES (
            %(mailbox)s, %(uidvalidity)s, %(anchor_uid)s, %(phase)s, %(status)s, %(target_scope)s,
            %(target_min_uid)s, %(target_max_count)s, %(cursor_uid)s, %(batch_size)s,
            %(apply_actions)s, %(suppress_push)s, %(total_inbox_at_start)s, %(planned_n)s,
            %(processed_run_n)s, %(processed_total_n)s, %(skipped_total_n)s,
            %(remaining_older_n)s, %(oldest_remaining_at)s, %(prompt_eligible)s,
            %(pending_command)s, %(pending_scope)s, %(pending_batch_size)s, %(pending_apply_actions)s,
            %(last_error)s, %(started_at)s, %(completed_at)s, now()
        )
        ON CONFLICT (mailbox) DO UPDATE SET
            uidvalidity = EXCLUDED.uidvalidity,
            anchor_uid = EXCLUDED.anchor_uid,
            phase = EXCLUDED.phase,
            status = EXCLUDED.status,
            target_scope = EXCLUDED.target_scope,
            target_min_uid = EXCLUDED.target_min_uid,
            target_max_count = EXCLUDED.target_max_count,
            cursor_uid = EXCLUDED.cursor_uid,
            batch_size = EXCLUDED.batch_size,
            apply_actions = EXCLUDED.apply_actions,
            suppress_push = EXCLUDED.suppress_push,
            total_inbox_at_start = EXCLUDED.total_inbox_at_start,
            planned_n = EXCLUDED.planned_n,
            processed_run_n = EXCLUDED.processed_run_n,
            processed_total_n = EXCLUDED.processed_total_n,
            skipped_total_n = EXCLUDED.skipped_total_n,
            remaining_older_n = EXCLUDED.remaining_older_n,
            oldest_remaining_at = EXCLUDED.oldest_remaining_at,
            prompt_eligible = EXCLUDED.prompt_eligible,
            pending_command = EXCLUDED.pending_command,
            pending_scope = EXCLUDED.pending_scope,
            pending_batch_size = EXCLUDED.pending_batch_size,
            pending_apply_actions = EXCLUDED.pending_apply_actions,
            last_error = EXCLUDED.last_error,
            started_at = EXCLUDED.started_at,
            completed_at = EXCLUDED.completed_at,
            updated_at = now()
    """
    with db.cursor() as cur:
        cur.execute(sql, params)
    _safe_commit(db)


def ensure_first_start_bootstrap(
    store,
    cfg,
    box,
    *,
    uv: int,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """On fresh start (`last_uid == 0`), anchor live cursor at tip and schedule 30d catch-up."""
    raw_mb = str(getattr(getattr(cfg, "imap", None), "mailbox", "") or getattr(store, "mailbox", ""))
    mb = _norm_mailbox(raw_mb)
    db = getattr(store, "db", None)
    if not mb or db is None or not _table_available(db):
        return None
    if not callable(getattr(store, "last_uid", None)) or int(store.last_uid(raw_mb) or 0) > 0:
        return get_state(store, mb)

    existing = get_state(store, mb)
    if existing is not None:
        if existing.get("pending_command") == "probe":
            return existing
        if int(existing.get("uidvalidity") or 0) == int(uv):
            anchor_existing = int(existing.get("anchor_uid") or 0)
            if anchor_existing > 0:
                store.set_last_uid(raw_mb, anchor_existing)
                return existing
            if str(existing.get("status") or "") == "complete":
                return existing

    now_utc = _to_utc(now)
    limits = getattr(cfg, "limits", None)
    hours = int(getattr(limits, "initial_triage_hours", 720) if limits is not None else 720)
    max_mails = int(getattr(limits, "initial_triage_max_mails", 500) if limits is not None else 500)
    max_cycle = max(1, int(getattr(limits, "max_mails_per_cycle", 25) if limits is not None else 25))
    batch_size = max(1, min(200, int(getattr(limits, "catchup_batch_size", 25) if limits is not None else 25)))

    all_uids = sorted(u for u in box.uids_since(0) if u > 0)
    if not all_uids:
        _upsert_state(
            db,
            {
                "mailbox": mb,
                "uidvalidity": int(uv),
                "anchor_uid": 0,
                "phase": "complete",
                "status": "complete",
                "target_scope": "initial_30d",
                "target_min_uid": 1,
                "target_max_count": 0,
                "cursor_uid": 0,
                "batch_size": batch_size,
                "apply_actions": True,
                "suppress_push": True,
                "total_inbox_at_start": 0,
                "planned_n": 0,
                "processed_run_n": 0,
                "processed_total_n": 0,
                "skipped_total_n": 0,
                "remaining_older_n": 0,
                "oldest_remaining_at": None,
                "prompt_eligible": False,
                "pending_command": None,
                "pending_scope": None,
                "pending_batch_size": None,
                "pending_apply_actions": None,
                "last_error": None,
                "started_at": now_utc,
                "completed_at": now_utc,
            },
        )
        return get_state(store, mb)

    anchor_uid = int(all_uids[-1])
    seen_uids = _existing_mail_uids(db, mb, uv, anchor_uid + 1)

    if hours <= 0:
        selected: list[int] = []
        older = [u for u in all_uids if u not in seen_uids]
    else:
        since_dt = now_utc - timedelta(hours=hours)
        try:
            raw_since = box.uids_since_date(since_dt)
        except Exception as exc:
            if len(all_uids) <= max_cycle:
                log.warning(
                    "catchup bootstrap [%s]: SEARCH SINCE unsupported (%s); falling back to live triage for %d message(s)",
                    mb, type(exc).__name__, len(all_uids),
                )
                return None
            log.warning(
                "catchup bootstrap [%s]: SEARCH SINCE failed (%s); falling back to newest %d of %d message(s)",
                mb, type(exc).__name__, max_mails or len(all_uids), len(all_uids),
            )
            unseen_all = [u for u in all_uids if 0 < u <= anchor_uid and u not in seen_uids]
            selected = (
                unseen_all[-max_mails:]
                if (max_mails > 0 and len(unseen_all) > max_mails)
                else unseen_all
            )
        else:
            since_uids = [
                u for u in raw_since
                if 0 < u <= anchor_uid and u not in seen_uids
            ]
            if max_mails > 0 and len(since_uids) > max_mails:
                selected = since_uids[-max_mails:]
            else:
                selected = since_uids
        cutoff_uid = selected[0] if selected else (anchor_uid + 1)
        older = [u for u in all_uids if u < cutoff_uid and u not in seen_uids]

    oldest_dt = _safe_oldest_date(box, older)
    if selected:
        params = {
            "mailbox": mb,
            "uidvalidity": int(uv),
            "anchor_uid": anchor_uid,
            "phase": "initial_30d",
            "status": "running",
            "target_scope": "initial_30d",
            "target_min_uid": int(selected[0]),
            "target_max_count": len(selected),
            "cursor_uid": int(selected[-1]) + 1,
            "batch_size": batch_size,
            "apply_actions": True,
            "suppress_push": True,
            "total_inbox_at_start": len(all_uids),
            "planned_n": len(selected),
            "processed_run_n": 0,
            "processed_total_n": 0,
            "skipped_total_n": 0,
            "remaining_older_n": len(older),
            "oldest_remaining_at": oldest_dt,
            "prompt_eligible": True,
            "pending_command": None,
            "pending_scope": None,
            "pending_batch_size": None,
            "pending_apply_actions": None,
            "last_error": None,
            "started_at": now_utc,
            "completed_at": None,
        }
    elif older:
        params = {
            "mailbox": mb,
            "uidvalidity": int(uv),
            "anchor_uid": anchor_uid,
            "phase": "older_prompt",
            "status": "awaiting_choice",
            "target_scope": "initial_30d",
            "target_min_uid": 1,
            "target_max_count": 0,
            "cursor_uid": int(older[-1]) + 1,
            "batch_size": batch_size,
            "apply_actions": False,
            "suppress_push": True,
            "total_inbox_at_start": len(all_uids),
            "planned_n": 0,
            "processed_run_n": 0,
            "processed_total_n": 0,
            "skipped_total_n": 0,
            "remaining_older_n": len(older),
            "oldest_remaining_at": oldest_dt,
            "prompt_eligible": True,
            "pending_command": None,
            "pending_scope": None,
            "pending_batch_size": None,
            "pending_apply_actions": None,
            "last_error": None,
            "started_at": None,
            "completed_at": None,
        }
    else:
        params = {
            "mailbox": mb,
            "uidvalidity": int(uv),
            "anchor_uid": anchor_uid,
            "phase": "complete",
            "status": "complete",
            "target_scope": "initial_30d",
            "target_min_uid": 1,
            "target_max_count": 0,
            "cursor_uid": 1,
            "batch_size": batch_size,
            "apply_actions": True,
            "suppress_push": True,
            "total_inbox_at_start": len(all_uids),
            "planned_n": 0,
            "processed_run_n": 0,
            "processed_total_n": 0,
            "skipped_total_n": 0,
            "remaining_older_n": 0,
            "oldest_remaining_at": None,
            "prompt_eligible": True,
            "pending_command": None,
            "pending_scope": None,
            "pending_batch_size": None,
            "pending_apply_actions": None,
            "last_error": None,
            "started_at": now_utc,
            "completed_at": now_utc,
        }
    _upsert_state(db, params)
    store.set_last_uid(raw_mb, anchor_uid)
    log.info(
        "catchup bootstrap [%s]: anchor_uid=%d planned=%d older=%d status=%s",
        mb, anchor_uid, params["planned_n"], params["remaining_older_n"], params["status"],
    )
    return get_state(store, mb)


def process_pending_command(
    store,
    cfg,
    box,
    *,
    uv: int,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Resolve queued operator `probe` or `start` commands against live IMAP UIDs."""
    raw_mb = str(getattr(getattr(cfg, "imap", None), "mailbox", "") or getattr(store, "mailbox", ""))
    mb = _norm_mailbox(raw_mb)
    db = getattr(store, "db", None)
    state = get_state(store, mb)
    if not state or db is None:
        return state
    cmd = state.get("pending_command")
    if not cmd:
        return state

    now_utc = _to_utc(now)
    if cmd == "probe" and state.get("status") == "probe_requested":
        cur_last = int(store.last_uid(raw_mb) or 0) if callable(getattr(store, "last_uid", None)) else 0
        all_uids = sorted(u for u in box.uids_since(0) if u > 0)
        cap_uid = cur_last if cur_last > 0 else (int(all_uids[-1]) if all_uids else 0)
        if cur_last == 0 and cap_uid > 0 and callable(getattr(store, "set_last_uid", None)):
            store.set_last_uid(raw_mb, cap_uid)

        state_uv = int(state.get("uidvalidity") or 0)
        state_cur = int(state.get("cursor_uid") or 0)
        upper_excl = (
            state_cur
            if (state_uv == int(uv) and 0 < state_cur <= cap_uid + 1)
            else (cap_uid + 1)
        )
        seen_uids = _existing_mail_uids(db, mb, uv, upper_excl)
        unprocessed = [u for u in all_uids if u < upper_excl and u not in seen_uids]
        oldest_dt = _safe_oldest_date(box, unprocessed)
        new_cursor = (int(unprocessed[-1]) + 1) if unprocessed else 1
        anchor = max(int(state.get("anchor_uid") or 0), cap_uid)
        total_inbox = max(int(state.get("total_inbox_at_start") or 0), len(all_uids))
        new_status = "awaiting_choice" if unprocessed else "complete"
        new_phase = "older_prompt" if unprocessed else "complete"
        completed_at = None if unprocessed else now_utc
        with db.cursor() as cur:
            cur.execute(
                """UPDATE inbox_catchup_state
                   SET uidvalidity = %s,
                       anchor_uid = %s,
                       cursor_uid = %s,
                       total_inbox_at_start = %s,
                       remaining_older_n = %s,
                       oldest_remaining_at = %s,
                       status = %s,
                       phase = %s,
                       prompt_eligible = true,
                       pending_command = NULL,
                       pending_scope = NULL,
                       pending_batch_size = NULL,
                       pending_apply_actions = NULL,
                       last_error = NULL,
                       completed_at = %s,
                       updated_at = now()
                   WHERE mailbox = %s AND status = 'probe_requested'""",
                (int(uv), anchor, new_cursor, total_inbox, len(unprocessed), oldest_dt, new_status, new_phase, completed_at, mb),
            )
        _safe_commit(db)
        return get_state(store, mb)

    if cmd == "start" and state.get("status") == "running":
        scope = str(state.get("pending_scope") or "next_500")
        if scope not in SCOPES:
            scope = "next_500"
        limits = getattr(cfg, "limits", None)
        default_bs = int(getattr(limits, "catchup_batch_size", 25) if limits is not None else 25)
        batch_size = max(1, min(200, int(state.get("pending_batch_size") or default_bs)))
        apply_actions = bool(state.get("pending_apply_actions"))

        state_uv = int(state.get("uidvalidity") or 0)
        state_cur = int(state.get("cursor_uid") or 0)
        if state_uv != int(uv) or state_cur <= 0:
            cur_last = int(store.last_uid(raw_mb) or 0) if callable(getattr(store, "last_uid", None)) else 0
            all_uids = sorted(u for u in box.uids_since(0) if u > 0)
            cap_uid = cur_last if cur_last > 0 else (int(all_uids[-1]) if all_uids else 0)
            if cur_last == 0 and cap_uid > 0 and callable(getattr(store, "set_last_uid", None)):
                store.set_last_uid(raw_mb, cap_uid)
            upper_excl = cap_uid + 1
            anchor = cap_uid
        else:
            upper_excl = state_cur
            anchor = int(state.get("anchor_uid") or 0)

        below_uids = box.uids_before(upper_excl)
        seen_uids = _existing_mail_uids(db, mb, uv, upper_excl)
        remaining = [u for u in below_uids if u not in seen_uids]

        if scope == "next_500":
            selected = remaining[-500:]
        elif scope == "days_90":
            since_set = set(box.uids_since_date(now_utc - timedelta(days=90)))
            selected = [u for u in remaining if u in since_set]
        elif scope == "days_365":
            since_set = set(box.uids_since_date(now_utc - timedelta(days=365)))
            selected = [u for u in remaining if u in since_set]
        else:
            selected = list(remaining)

        if selected:
            target_min = int(selected[0])
            target_max = len(selected)
            after_selected = [u for u in remaining if u < target_min]
            oldest_after = _safe_oldest_date(box, after_selected)
            new_cursor = int(selected[-1]) + 1
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET uidvalidity = %s,
                           anchor_uid = %s,
                           phase = 'older_manual',
                           status = 'running',
                           target_scope = %s,
                           target_min_uid = %s,
                           target_max_count = %s,
                           cursor_uid = %s,
                           batch_size = %s,
                           apply_actions = %s,
                           suppress_push = true,
                           planned_n = %s,
                           processed_run_n = 0,
                           remaining_older_n = %s,
                           oldest_remaining_at = %s,
                           pending_command = NULL,
                           pending_scope = NULL,
                           pending_batch_size = NULL,
                           pending_apply_actions = NULL,
                           started_at = %s,
                           completed_at = NULL,
                           last_error = NULL,
                           updated_at = now()
                       WHERE mailbox = %s AND status = 'running'""",
                    (
                        int(uv), anchor, scope, target_min, target_max, new_cursor,
                        batch_size, apply_actions, len(selected), len(after_selected),
                        oldest_after, now_utc, mb,
                    ),
                )
            _safe_commit(db)
        elif remaining:
            oldest_rem = _safe_oldest_date(box, remaining)
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET uidvalidity = %s,
                           anchor_uid = %s,
                           phase = 'older_prompt',
                           status = 'awaiting_choice',
                           planned_n = 0,
                           processed_run_n = 0,
                           remaining_older_n = %s,
                           oldest_remaining_at = %s,
                           pending_command = NULL,
                           pending_scope = NULL,
                           pending_batch_size = NULL,
                           pending_apply_actions = NULL,
                           last_error = NULL,
                           updated_at = now()
                       WHERE mailbox = %s AND status = 'running'""",
                    (int(uv), anchor, len(remaining), oldest_rem, mb),
                )
            _safe_commit(db)
        else:
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET uidvalidity = %s,
                           anchor_uid = %s,
                           phase = 'complete',
                           status = 'complete',
                           planned_n = 0,
                           processed_run_n = 0,
                           remaining_older_n = 0,
                           oldest_remaining_at = NULL,
                           pending_command = NULL,
                           pending_scope = NULL,
                           pending_batch_size = NULL,
                           pending_apply_actions = NULL,
                           last_error = NULL,
                           completed_at = %s,
                           updated_at = now()
                       WHERE mailbox = %s AND status = 'running'""",
                    (int(uv), anchor, now_utc, mb),
                )
            _safe_commit(db)
        return get_state(store, mb)

    return state


def run_catchup_slice(
    store,
    cfg,
    box,
    *,
    uv: int,
    judge_uid_fn: Callable[..., Any],
    dry_run: bool = False,
    uid_errors: dict[tuple[int, int], tuple[str, int]] | None = None,
    is_deterministic_fn: Callable[[BaseException], bool] | None = None,
    isolate_uid_fn: Callable[..., Any] | None = None,
    poison_threshold: int = 3,
    backpressure_fn: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    """Process one bounded newest-first slice of historical INBOX catch-up."""
    if dry_run:
        return {"processed": 0, "skipped": 0, "status": "dry_run"}
    raw_mb = str(getattr(getattr(cfg, "imap", None), "mailbox", "") or getattr(store, "mailbox", ""))
    mb = _norm_mailbox(raw_mb)
    db = getattr(store, "db", None)
    state = get_state(store, mb)
    if not state or db is None:
        return {"processed": 0, "skipped": 0, "status": "none"}
    if state.get("status") != "running" or state.get("pending_command"):
        return {"processed": 0, "skipped": 0, "status": str(state.get("status") or "idle")}

    if int(state.get("uidvalidity") or 0) != int(uv):
        with db.cursor() as cur:
            cur.execute(
                """UPDATE inbox_catchup_state
                   SET status = 'error', last_error = 'uidvalidity_changed', updated_at = now()
                   WHERE mailbox = %s AND status = 'running'""",
                (mb,),
            )
        _safe_commit(db)
        return {"processed": 0, "skipped": 0, "status": "error"}

    if backpressure_fn is not None and backpressure_fn():
        return {"processed": 0, "skipped": 0, "status": "backpressure"}

    cursor_uid = int(state.get("cursor_uid") or 0)
    target_min_uid = int(state.get("target_min_uid") or 1)
    batch_size = max(1, min(200, int(state.get("batch_size") or 25)))
    target_max = int(state.get("target_max_count") or 0)
    processed_run = int(state.get("processed_run_n") or 0)
    apply_actions = bool(state.get("apply_actions"))
    suppress_push = bool(state.get("suppress_push", True))

    uids_below = box.uids_before(cursor_uid)
    eligible = sorted((u for u in uids_below if u >= target_min_uid), reverse=True)
    if target_max > 0:
        rem_budget = max(0, target_max - processed_run)
        slice_uids = eligible[: min(batch_size, rem_budget)]
    else:
        slice_uids = eligible[:batch_size]

    processed_slice = 0
    skipped_slice = 0
    cur_cursor = cursor_uid
    backpressured = False

    # Yield between messages so a busy historical batch cannot monopolize intake.
    slice_deadline = time.monotonic() + 15
    for uid in slice_uids:
        if (processed_slice or skipped_slice) and time.monotonic() >= slice_deadline:
            break
        if backpressure_fn is not None and backpressure_fn():
            backpressured = True
            break
        err_key = (int(uv), int(uid))
        if "\\Deleted" in box.current_flags(uid) or not store.is_new(raw_mb, uid, None):
            if uid_errors is not None:
                uid_errors.pop(err_key, None)
            skipped_slice += 1
            cur_cursor = uid
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET cursor_uid = %s,
                           skipped_total_n = skipped_total_n + 1,
                           updated_at = now()
                       WHERE mailbox = %s
                       RETURNING status""",
                    (cur_cursor, mb),
                )
                row_st = cur.fetchone()
            _safe_commit(db)
            now_st = str((row_st["status"] if isinstance(row_st, dict) else row_st[0]) if row_st else "")
            if now_st != "running":
                break
            continue

        try:
            judge_uid_fn(
                uid,
                apply_actions=apply_actions,
                suppress_push=suppress_push,
            )
        except Exception as exc:
            _safe_rollback(db)
            if (
                uid_errors is None
                or isolate_uid_fn is None
                or not callable(is_deterministic_fn)
                or not is_deterministic_fn(exc)
            ):
                raise
            exc_type = type(exc).__name__
            prev = uid_errors.get(err_key)
            attempts = (prev[1] + 1) if (prev and prev[0] == exc_type) else 1
            uid_errors[err_key] = (exc_type, attempts)
            if len(uid_errors) > 128:
                oldest = next((k for k in uid_errors if k != err_key), None)
                if oldest is not None:
                    uid_errors.pop(oldest, None)
            if not isinstance(exc, InspectionLimit) and attempts < max(1, int(poison_threshold)):
                log.warning(
                    "catchup uid=%s failed with %s (%d/%d before isolation)",
                    uid, exc_type, attempts, max(1, int(poison_threshold)),
                )
                raise
            isolate_uid_fn(uid, exc, attempts=attempts, suppress_push=suppress_push)
            uid_errors.pop(err_key, None)
            skipped_slice += 1
            cur_cursor = uid
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET cursor_uid = %s,
                           skipped_total_n = skipped_total_n + 1,
                           last_error = %s,
                           updated_at = now()
                       WHERE mailbox = %s
                       RETURNING status""",
                    (cur_cursor, f"uid:{uid}:{exc_type}"[:120], mb),
                )
                row_st = cur.fetchone()
            _safe_commit(db)
            now_st = str((row_st["status"] if isinstance(row_st, dict) else row_st[0]) if row_st else "")
            if now_st != "running":
                break
            continue
        if uid_errors is not None:
            uid_errors.pop(err_key, None)
        processed_slice += 1
        cur_cursor = uid
        with db.cursor() as cur:
            cur.execute(
                """UPDATE inbox_catchup_state
                   SET cursor_uid = %s,
                       processed_run_n = processed_run_n + 1,
                       processed_total_n = processed_total_n + 1,
                       updated_at = now()
                   WHERE mailbox = %s
                   RETURNING status""",
                (cur_cursor, mb),
            )
            row_st = cur.fetchone()
        _safe_commit(db)
        now_st = str((row_st["status"] if isinstance(row_st, dict) else row_st[0]) if row_st else "")
        if now_st != "running":
            break

    cur_state = get_state(store, mb)
    if not cur_state or cur_state.get("status") != "running":
        return {
            "processed": processed_slice,
            "skipped": skipped_slice,
            "status": str((cur_state or {}).get("status") or "paused"),
        }

    if backpressured:
        return {"processed": processed_slice, "skipped": skipped_slice, "status": "backpressure"}

    new_proc_run = int(cur_state.get("processed_run_n") or 0)
    hit_max = target_max > 0 and new_proc_run >= target_max
    remaining_in_target = [] if hit_max else [u for u in eligible if u < cur_cursor]

    if hit_max or not remaining_in_target:
        below_cursor = box.uids_before(cur_cursor)
        seen_below = _existing_mail_uids(db, mb, uv, cur_cursor)
        remaining_older = [u for u in below_cursor if u not in seen_below]
        if remaining_older:
            oldest_dt = _safe_oldest_date(box, remaining_older)
            with db.cursor() as cur:
                cur.execute(
                    """UPDATE inbox_catchup_state
                       SET status = 'awaiting_choice',
                           phase = 'older_prompt',
                           remaining_older_n = %s,
                           oldest_remaining_at = %s,
                           updated_at = now()
                       WHERE mailbox = %s AND status = 'running'""",
                    (len(remaining_older), oldest_dt, mb),
                )
            _safe_commit(db)
            return {"processed": processed_slice, "skipped": skipped_slice, "status": "awaiting_choice"}
        with db.cursor() as cur:
            cur.execute(
                """UPDATE inbox_catchup_state
                   SET status = 'complete',
                       phase = 'complete',
                       remaining_older_n = 0,
                       oldest_remaining_at = NULL,
                       completed_at = now(),
                       updated_at = now()
                   WHERE mailbox = %s AND status = 'running'""",
                (mb,),
            )
        _safe_commit(db)
        return {"processed": processed_slice, "skipped": skipped_slice, "status": "complete"}

    return {"processed": processed_slice, "skipped": skipped_slice, "status": "running"}


def idle_policy(
    store,
    mailbox: str,
    *,
    default_idle: int,
    has_live_backlog: bool,
    has_inv_work: bool,
    catchup_backpressured: bool = False,
) -> tuple[bool, int]:
    """Return `(skip_idle, idle_seconds)` so catch-up & live bursts never stall for 25m."""
    if has_live_backlog:
        return True, 0
    state = get_state(store, mailbox)
    if state:
        st = str(state.get("status") or "")
        if bool(state.get("pending_command")):
            return True, 0
        if st in _ACTIVE_IDLE_SKIP_STATUSES:
            if catchup_backpressured and st == "running":
                return False, min(int(default_idle), 15)
            return True, 0
        if st in _SHORT_IDLE_STATUSES:
            return False, min(int(default_idle), 15)
    if has_inv_work:
        return False, min(int(default_idle), 15)
    return False, int(default_idle)
