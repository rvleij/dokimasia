"""Per-mailbox read-only IMAP maintenance scheduler (Option B — IMAP-free ops).

Moves hourly incremental baseline harvest (`scripts/baseline_update.py`) and
periodic conversation-profile backfill (`scripts/backfill_conversation_profiles.py`)
out of `ops` into each mailbox worker so `ops` holds zero IMAP credentials and
zero mailbox TOML mounts while preserving strict one-writer-per-mailbox isolation.
"""
from __future__ import annotations

import fcntl
import json
import logging
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Any, Callable

log = logging.getLogger("dokimasia.worker_jobs")

APP = Path(__file__).resolve().parents[1]
BASELINE_INTERVAL_S = 3600
BACKFILL_INTERVAL_S = 900
RETRY_DELAY_S = 60.0
POLL_TICK_S = 5.0


def _state_dir(cfg: Any, state_dir: Path | None = None) -> Path:
    if state_dir is not None:
        return Path(state_dir)
    env_dir = os.environ.get("DOKIMASIA_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir)
    health_path = getattr(getattr(cfg, "db", None), "health_path", "") or ""
    if health_path:
        return Path(health_path).parent
    db_path = getattr(getattr(cfg, "imap", None), "db_path", "") or ""
    if db_path:
        return Path(db_path).parent
    return Path("/state")


def _scheduler_path(base_dir: Path) -> Path:
    return base_dir / "worker-scheduler.json"


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.next")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o644)
    try:
        os.fchmod(fd, 0o644)
    except Exception:
        os.close(fd)
        raise
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(payload, sort_keys=True) + "\n")
    tmp.replace(path)


def _merge_mailbox_state(base_dir: Path, mailbox: str, jobs_state: dict[str, dict[str, Any]]) -> None:
    """Atomically merge this mailbox's job ledger into `<state_dir>/worker-scheduler.json`."""
    base_dir.mkdir(parents=True, exist_ok=True)
    lock_path = base_dir / ".worker-scheduler.lock"
    sched_path = _scheduler_path(base_dir)
    with lock_path.open("a+", encoding="utf-8") as lock_fh:
        fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX)
        try:
            existing: dict[str, Any] = {}
            if sched_path.is_file():
                try:
                    raw = json.loads(sched_path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        existing = raw
                except (OSError, ValueError):
                    existing = {}
            by_mb = existing.get("mailboxes")
            if not isinstance(by_mb, dict):
                by_mb = {}
            by_mb[mailbox] = {
                "updated_at": round(time.time(), 3),
                "jobs": json.loads(json.dumps(jobs_state)),
            }
            # Aggregate top-level `jobs` across all recorded mailboxes so callers/CI
            # inspecting `/state/worker-scheduler.json` get a consistent summary.
            agg_jobs: dict[str, dict[str, Any]] = {}
            all_names: set[str] = set()
            for mb_entry in by_mb.values():
                if isinstance(mb_entry, dict) and isinstance(mb_entry.get("jobs"), dict):
                    all_names.update(mb_entry["jobs"].keys())
            for name in sorted(all_names):
                entries = [
                    mb_entry["jobs"][name]
                    for mb_entry in by_mb.values()
                    if isinstance(mb_entry, dict)
                    and isinstance(mb_entry.get("jobs"), dict)
                    and isinstance(mb_entry["jobs"].get(name), dict)
                ]
                if not entries:
                    continue
                if len(entries) == 1:
                    agg_jobs[name] = dict(entries[0])
                    continue
                running = [e.get("running_since") for e in entries if e.get("running_since")]
                rcs = [e.get("returncode") for e in entries if e.get("returncode") is not None]
                non_zero = [rc for rc in rcs if rc != 0]
                succs = [e.get("success_at") for e in entries if e.get("success_at")]
                fins = [e.get("finished_at") for e in entries if e.get("finished_at")]
                agg_jobs[name] = {
                    "running_since": min(running) if running else None,
                    "returncode": non_zero[0] if non_zero else (0 if len(rcs) == len(entries) else None),
                    "success_at": min(succs) if len(succs) == len(entries) else None,
                    "finished_at": max(fins) if len(fins) == len(entries) else None,
                }
            payload = {
                "heartbeat": round(time.time(), 3),
                "jobs": agg_jobs,
                "mailboxes": by_mb,
            }
            _atomic_write_json(sched_path, payload)
        finally:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_UN)


def _load_mailbox_state(base_dir: Path, mailbox: str) -> dict[str, dict[str, Any]]:
    sched_path = _scheduler_path(base_dir)
    if not sched_path.is_file():
        return {}
    try:
        raw = json.loads(sched_path.read_text(encoding="utf-8"))
        by_mb = raw.get("mailboxes") if isinstance(raw, dict) else None
        if isinstance(by_mb, dict) and isinstance(by_mb.get(mailbox), dict):
            jobs = by_mb[mailbox].get("jobs")
            if isinstance(jobs, dict):
                return {str(k): dict(v) for k, v in jobs.items() if isinstance(v, dict)}
    except (OSError, ValueError):
        pass
    return {}


def maintenance_jobs(mailbox: str) -> dict[str, dict[str, Any]]:
    """Return the per-mailbox IMAP maintenance job definitions."""
    from . import instance as _instance

    auto_backfill = True
    try:
        if _instance.has_explicit_instance():
            auto_backfill = bool(_instance.current_instance().features.auto_profile_backfill)
    except Exception:
        auto_backfill = True

    specs: dict[str, dict[str, Any]] = {
        "baseline": {
            "interval": BASELINE_INTERVAL_S,
            "timeout": 1800,
            "command": [
                sys.executable,
                str(APP / "scripts" / "baseline_update.py"),
                "--quiet",
                "--mailbox",
                mailbox,
                "--no-lane-alert",
            ],
        },
    }
    if auto_backfill:
        specs["profile-backfill"] = {
            "interval": BACKFILL_INTERVAL_S,
            "timeout": 150,
            "command": [
                sys.executable,
                str(APP / "scripts" / "backfill_conversation_profiles.py"),
                "--quiet",
                "--mailbox",
                mailbox,
                "--max-messages",
                "250",
                "--max-seconds",
                "90",
            ],
        }
    return specs


def job_due(name: str, spec: dict[str, Any], state: dict[str, Any], now: float) -> bool:
    if float(state.get("retry_at") or 0) > now:
        return False
    if name == "baseline":
        return state.get("slot") != int(now // BASELINE_INTERVAL_S)
    return (now - float(state.get("success_at") or 0)) >= float(spec["interval"])


def build_child_env(store_dsn: str, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Build child env inheriting only this mailbox worker's scoped credentials (never owner PGPASSWORD)."""
    env = dict(os.environ if base_env is None else base_env)
    for owner_key in ("PGPASSWORD", "POSTGRES_PASSWORD", "DOKIMASIA_PG_DSN"):
        env.pop(owner_key, None)
    if store_dsn:
        env["DOKIMASIA_DSN"] = store_dsn
    return env


def _run_cancellable(
    cmd: list[str],
    *,
    env: dict[str, str],
    timeout: float,
    stop_ev: threading.Event | None,
) -> int:
    proc = subprocess.Popen(
        cmd,
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    deadline = time.monotonic() + float(timeout)
    while True:
        rc = proc.poll()
        if rc is not None:
            return int(rc)
        if stop_ev is not None and stop_ev.is_set():
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            return 143
        if time.monotonic() >= deadline:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)
            raise subprocess.TimeoutExpired(cmd, timeout)
        time.sleep(0.25)


def run_due_once(
    mailbox: str,
    store_dsn: str,
    *,
    state_dir: Path,
    now_fn: Callable[[], float] = time.time,
    run_fn: Callable[..., Any] | None = None,
    env: dict[str, str] | None = None,
    stop_ev: threading.Event | None = None,
) -> dict[str, dict[str, Any]]:
    """Run any due per-mailbox maintenance jobs sequentially and persist scheduler evidence."""
    specs = maintenance_jobs(mailbox)
    state = _load_mailbox_state(state_dir, mailbox)
    child_env = build_child_env(store_dsn, base_env=env)
    changed = False

    for name, spec in specs.items():
        if stop_ev is not None and stop_ev.is_set():
            break
        job_state = dict(state.get(name) or {})
        now = float(now_fn())
        if not job_due(name, spec, job_state, now):
            continue
        job_state["running_since"] = round(now, 3)
        job_state.pop("retry_at", None)
        state[name] = job_state
        _merge_mailbox_state(state_dir, mailbox, state)
        changed = True
        try:
            if run_fn is not None:
                proc = run_fn(
                    spec["command"],
                    env=child_env,
                    timeout=spec["timeout"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                rc = int(getattr(proc, "returncode", 1))
            else:
                rc = _run_cancellable(
                    spec["command"],
                    env=child_env,
                    timeout=spec["timeout"],
                    stop_ev=stop_ev,
                )
        except subprocess.TimeoutExpired:
            rc = 124
            log.warning("worker maintenance job %s timed out for %s", name, mailbox)
        except Exception as exc:
            rc = 1
            log.warning("worker maintenance job %s failed to launch (%s)", name, type(exc).__name__)
        finished = round(float(now_fn()), 3)
        job_state["running_since"] = None
        job_state["returncode"] = rc
        job_state["finished_at"] = finished
        if rc == 0:
            job_state["success_at"] = finished
            if name == "baseline":
                job_state["slot"] = int(finished // BASELINE_INTERVAL_S)
        else:
            job_state["retry_at"] = round(finished + RETRY_DELAY_S, 3)
            log.warning("worker maintenance job %s exited rc=%s for %s", name, rc, mailbox)
        state[name] = job_state
        _merge_mailbox_state(state_dir, mailbox, state)

    if not changed and not _scheduler_path(state_dir).is_file():
        _merge_mailbox_state(state_dir, mailbox, state)
    return state


REVIEW_VERIFY_INTERVAL_S = 300.0
REVIEW_VERIFY_TTL_S = 21600.0
REVIEW_VERIFY_MISSING_TTL_S = 21600.0
REVIEW_VERIFY_MAX_ITEMS = 200


def _operator_integrity_enabled() -> bool:
    try:
        from . import instance as _instance

        if _instance.has_explicit_instance():
            return bool(_instance.current_instance().features.operator_integrity)
    except Exception:
        pass
    return False


def _is_select_folder_error(exc: Exception) -> bool:
    """True for IMAP SELECT folder-unavailable RuntimeErrors (distinct from transport/auth/SEARCH errors)."""
    if not isinstance(exc, RuntimeError):
        return False
    msg = str(exc)
    return msg.startswith("SELECT ") and " failed:" in msg


def _safe_review_verify_error_reason(exc: Exception) -> str:
    """Map an unexpected review-verify exception to a fixed redacted reason code (zero PII/credentials)."""
    import imaplib

    if isinstance(exc, ValueError):
        return "invalid_input"
    if isinstance(exc, TimeoutError):
        return "timeout"
    if isinstance(exc, OSError):
        return "network_error"
    if isinstance(exc, imaplib.IMAP4.abort):
        return "imap_abort"
    if isinstance(exc, imaplib.IMAP4.error):
        return "imap_protocol_error"
    if isinstance(exc, RuntimeError):
        msg = str(exc)
        if msg == "review_verify_no_selectable_folders":
            return "no_selectable_folders"
        if msg.startswith("review location SEARCH failed"):
            return "imap_search_failed"
        if msg.startswith("invalid review location SEARCH"):
            return "imap_search_invalid"
        if msg.startswith("SELECT ") and " failed:" in msg:
            return "imap_select_failed"
        return "runtime_error"
    mod_name = type(exc).__module__ or ""
    if mod_name.startswith("psycopg2"):
        return "db_error"
    return "unexpected_error"


def _verify_review_location_ro(box: Any, message_id: str, *, review_folder: str = "AI Reviewed") -> dict[str, Any]:
    """Read-only EXAMINE check confirming a moved message's location (never alters flags)."""
    from .policy import DEFAULT_QUARANTINE_FOLDER, KNOWN_QUARANTINE_FOLDERS

    if not isinstance(message_id, str) or not message_id.strip():
        raise ValueError("missing Message-ID for review verification")
    primary = review_folder if review_folder in KNOWN_QUARANTINE_FOLDERS else DEFAULT_QUARANTINE_FOLDER
    candidates: list[str] = []
    for folder in (DEFAULT_QUARANTINE_FOLDER, primary, "Junk", "Trash", "INBOX"):
        if folder and folder not in candidates:
            candidates.append(folder)

    selected_any = False
    quarantine_selected = False
    last_select_err: RuntimeError | None = None
    for folder in candidates:
        try:
            box.select(folder, readonly=True)
        except RuntimeError as exc:
            if not _is_select_folder_error(exc):
                raise
            last_select_err = exc
            continue
        selected_any = True
        if folder in KNOWN_QUARANTINE_FOLDERS:
            quarantine_selected = True
        typ, data = box.conn.uid("SEARCH", None, "HEADER", "Message-ID", message_id)
        if typ != "OK" or not data or not isinstance(data[0], bytes):
            raise RuntimeError("review location SEARCH failed in " + folder)
        tokens = data[0].split()
        if any(not token.isdigit() or int(token) < 1 for token in tokens):
            raise RuntimeError("invalid review location SEARCH result in " + folder)
        if tokens:
            return {
                "outcome": "review_verified" if folder in KNOWN_QUARANTINE_FOLDERS else "operator_relocated",
                "folder": folder,
                "found_uids": sorted({int(token) for token in tokens}),
            }
    if not selected_any:
        raise RuntimeError("review_verify_no_selectable_folders") from last_select_err
    result: dict[str, Any] = {"outcome": "moved_message_missing_in_review"}
    if not quarantine_selected:
        result["folder_missing"] = True
    return result


def verify_moved_reviews_once(
    cfg: Any,
    store_dsn: str,
    *,
    now: float | None = None,
    mailbox_factory: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Verify moved messages for this mailbox via read-only IMAP and persist redacted proof in dokimasia.meta.

    Stores strictly redacted outcomes under RLS-scoped key `review_verify:<mailbox>`
    (no Message-IDs, subjects, or bodies) so socketless, IMAP-free `ops` deploy-watch
    can detect `moved_message_missing_in_review` without holding IMAP credentials.
    """
    import psycopg2
    from psycopg2.extras import RealDictCursor
    from .policy import DEFAULT_QUARANTINE_FOLDER

    ts = time.time() if now is None else float(now)
    mailbox = str(getattr(getattr(cfg, "imap", None), "mailbox", "") or "").strip().lower()
    if not mailbox:
        return {"ok": False, "checked": 0, "reason": "missing_mailbox"}
    meta_key = f"review_verify:{mailbox}"
    default_review = (
        str(getattr(getattr(cfg, "folders", None), "review", "") or DEFAULT_QUARANTINE_FOLDER).strip()
        or DEFAULT_QUARANTINE_FOLDER
    )

    existing_items: dict[str, dict[str, Any]] = {}
    moved_rows: list[tuple[dict[str, Any], str, str]] = []
    with psycopg2.connect(store_dsn, connect_timeout=10) as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SET LOCAL statement_timeout=10000")
            cur.execute("SELECT v FROM dokimasia.meta WHERE k=%s", (meta_key,))
            mrow = cur.fetchone()
            if mrow and isinstance(mrow.get("v"), str):
                try:
                    loaded = json.loads(mrow["v"])
                    if isinstance(loaded, dict) and isinstance(loaded.get("items"), dict):
                        existing_items = {
                            str(k): dict(v)
                            for k, v in loaded["items"].items()
                            if isinstance(v, dict)
                        }
                except ValueError:
                    existing_items = {}
            cur.execute(
                """SELECT uid, uidvalidity, message_id, decision_evidence, first_seen
                   FROM dokimasia.mail
                   WHERE lower(mailbox)=%s
                     AND status='classified'
                     AND pg_input_is_valid(decision_evidence, 'jsonb')
                     AND decision_evidence::jsonb #> '{result,moved}' = 'true'::jsonb
                   ORDER BY first_seen DESC
                   LIMIT %s""",
                (mailbox, REVIEW_VERIFY_MAX_ITEMS),
            )
            for row in cur.fetchall():
                try:
                    ev = json.loads(row.get("decision_evidence") or "{}")
                    result = ev.get("result") if isinstance(ev, dict) else None
                except (ValueError, TypeError):
                    continue
                if not isinstance(result, dict) or not result.get("moved"):
                    continue
                mid = str(row.get("message_id") or "").strip()
                if not mid:
                    continue
                target_folder = str(result.get("folder") or default_review).strip() or default_review
                ikey = f"{row.get('uidvalidity')}:{row.get('uid')}"
                moved_rows.append((dict(row), ikey, target_folder))

    to_verify: list[tuple[dict[str, Any], str, str]] = []
    updated_items: dict[str, dict[str, Any]] = {}
    for row, ikey, target_folder in moved_rows:
        cached = existing_items.get(ikey)
        cached_outcome = cached.get("outcome") if isinstance(cached, dict) else None
        cached_age = ts - float((cached or {}).get("verified_at") or 0.0)
        if cached and (
            cached_outcome == "operator_relocated"
            or (cached_outcome == "review_verified" and cached_age < REVIEW_VERIFY_TTL_S)
            or (cached_outcome == "moved_message_missing_in_review" and cached_age < REVIEW_VERIFY_MISSING_TTL_S)
        ):
            updated_items[ikey] = cached
        else:
            to_verify.append((row, ikey, target_folder))

    checked = 0
    if to_verify:
        if mailbox_factory is None:
            from .imap_client import Mailbox

            box = Mailbox(cfg.imap.host, cfg.imap.port, cfg.imap.mailbox, cfg.imap.password)
        else:
            box = mailbox_factory(cfg)
        try:
            box.connect()
            for row, ikey, target_folder in to_verify:
                loc = _verify_review_location_ro(box, row["message_id"], review_folder=target_folder)
                checked += 1
                entry: dict[str, Any] = {
                    "outcome": loc["outcome"],
                    "verified_at": round(ts, 3),
                }
                if loc.get("folder"):
                    entry["folder"] = str(loc["folder"])[:64]
                if loc.get("found_uids"):
                    entry["found_uids"] = [int(u) for u in loc["found_uids"][:10]]
                if loc.get("folder_missing"):
                    entry["folder_missing"] = True
                updated_items[ikey] = entry
        finally:
            box.close()

    # Keep bounded redacted state in dokimasia.meta (only the latest REVIEW_VERIFY_MAX_ITEMS keys).
    trimmed = dict(list(updated_items.items())[:REVIEW_VERIFY_MAX_ITEMS])
    payload = {
        "checked_at": round(ts, 3),
        "items": trimmed,
    }
    encoded = json.dumps(payload, sort_keys=True)
    with psycopg2.connect(store_dsn, connect_timeout=10) as conn:
        with conn.cursor() as cur:
            cur.execute("SET LOCAL statement_timeout=10000")
            cur.execute(
                """INSERT INTO dokimasia.meta(k, v) VALUES (%s, %s)
                   ON CONFLICT (k) DO UPDATE SET v = EXCLUDED.v""",
                (meta_key, encoded),
            )
        conn.commit()
    return {"ok": True, "checked": checked, "tracked": len(trimmed)}


def start_maintenance_worker(
    cfg: Any,
    store_dsn: str | None,
    *,
    state_dir: Path | None = None,
) -> tuple[threading.Event, threading.Thread] | None:
    """Start the background serialized per-mailbox maintenance scheduler thread."""
    if os.environ.get("DOKIMASIA_WORKER_MAINTENANCE", "1").strip() == "0":
        return None
    if not store_dsn:
        return None
    mailbox = str(getattr(getattr(cfg, "imap", None), "mailbox", "") or "").strip().lower()
    if not mailbox:
        return None
    base_dir = _state_dir(cfg, state_dir=state_dir)
    stop_ev = threading.Event()

    def _loop() -> None:
        last_rv = 0.0
        while not stop_ev.is_set():
            try:
                run_due_once(mailbox, store_dsn, state_dir=base_dir, stop_ev=stop_ev)
            except Exception as exc:
                log.warning("worker maintenance loop error (%s)", type(exc).__name__)
            if not stop_ev.is_set() and _operator_integrity_enabled():
                now_ts = time.time()
                if (now_ts - last_rv) >= REVIEW_VERIFY_INTERVAL_S:
                    try:
                        verify_moved_reviews_once(cfg, store_dsn, now=now_ts)
                    except Exception as exc:
                        log.warning(
                            "worker review-verify error (%s: %s)",
                            type(exc).__name__,
                            _safe_review_verify_error_reason(exc),
                        )
                    last_rv = now_ts
            stop_ev.wait(POLL_TICK_S)

    thread = threading.Thread(
        target=_loop,
        name=f"worker-maint-{mailbox}",
        daemon=True,
    )
    thread.start()
    return stop_ev, thread
