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
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    deadline = time.monotonic() + float(timeout)
    try:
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
    finally:
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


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
        while not stop_ev.is_set():
            try:
                run_due_once(mailbox, store_dsn, state_dir=base_dir, stop_ev=stop_ev)
            except Exception as exc:
                log.warning("worker maintenance loop error (%s)", type(exc).__name__)
            stop_ev.wait(POLL_TICK_S)

    thread = threading.Thread(
        target=_loop,
        name=f"worker-maint-{mailbox}",
        daemon=True,
    )
    thread.start()
    return stop_ev, thread
