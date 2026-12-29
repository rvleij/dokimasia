"""Unified Compose-managed administrator controller for Dokimasia (Schema 2).

Security boundary (explicit):
  - `admin` is the SOLE long-lived container holding `/var/run/docker.sock` whenever
    `--profile operator` or `-f deploy/compose.auto-update.yaml` is explicitly enabled.
  - Because Docker socket access is host-root equivalent, `admin` is treated strictly as
    part of the host trust boundary:
      * ZERO inbound ports.
      * ZERO IMAP, LLM, DB, portal, card, or notification secrets in environment.
      * ZERO parsing of untrusted mail, attachments, PostgreSQL rows, or app-writable
        request files.
      * Reads ONLY host-mounted read-only `/config/instance.toml` (and `/config/deployed.json`
        when present in attested mode).
  - Operator monitoring (`--profile operator`, `DOKIMASIA_ADMIN_APPLY_OVERLAY=0`) NEVER
    enables automatic updates or polls registries.
  - Apply mode requires BOTH `DOKIMASIA_ADMIN_APPLY_OVERLAY=1` AND host-mounted
    `[auto_update] enabled = true, mode = "apply"`.
  - Publishes strictly bounded (<= 256 KiB), redacted, read-only JSON snapshots to
    `dokimasia_admin_pub` (`0o644` atomic) stamped with `generated_at`, `ttl_s`, `seq`,
    and `controller_image_id` so socketless `watchdog`, `status`, `ops`, and `portal`
    can observe fleet health and detect stale/stopped controllers (`admin_snapshot_stale`).
"""
from __future__ import annotations

import argparse
import datetime as dt
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time
import tomllib

from . import admin_snapshots as _admin_snapshots
from . import cluster_status as _cluster_status
from . import instance as _instance
from . import service_env as _service_env
from .admin_snapshots import (
    DEFAULT_LEASE_TTL_S,
    DEFAULT_SNAPSHOT_TTL_S,
    MAX_SNAPSHOT_BYTES,
    SNAPSHOT_SCHEMA_VERSION,
    admin_pub_dir,
    is_admin_apply_lease_active,
    read_admin_snapshot,
)

MAX_UPDATE_EVENTS = 100
POST_DEPLOY_FAST_WINDOW_S = 600.0
FAST_TICK_INTERVAL_S = 10.0
STEADY_TICK_INTERVAL_S = 15.0
STALE_UPDATING_TIMEOUT_S = 900.0
HEALTH_MAX_AGE_S = 60.0
INTEGRITY_INTERVAL_S = 180.0
INTEGRITY_SNAPSHOT_TTL_S = 600.0
DEPLOY_WATCH_FAST_INTERVAL_S = 60.0
DEPLOY_WATCH_STEADY_INTERVAL_S = 120.0
DEPLOY_WATCH_SNAPSHOT_TTL_S = 360.0
EXEC_CACHE_TTL_S = 3600.0

_SAFE_SNAPSHOT_RE = _admin_snapshots._SAFE_SNAPSHOT_RE
_SAFE_USER_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_CONTAINER_RE = re.compile(r"^dokimasia-[a-z0-9][a-z0-9_-]{0,63}\Z")
_POLL_RE = re.compile(r"\bINFO dokimasia: ok new=\d+ last_uid=\d+ mode=\w+\s*$")
_DW_LOG_HEADER = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d+ (\w+) ([\w.]+): (.*)$")
_DW_LOG_STAMP = re.compile(r"^\d{4}-\d\d-\d\dT\S+ ")
_DW_LOG_ERROR = re.compile(r"Traceback|ERROR|CRITICAL|cycle failed|Exception")
_DW_COMPLETED_POLL = re.compile(r"ok new=\d+ last_uid=\d+ mode=\w+")
_ERR_REASON_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imap_connection_error", re.compile(r"\b(?:IMAP4\.error|imap.*(?:failed|error|timeout))\b", re.I)),
    ("db_connection_error", re.compile(r"\b(?:OperationalError|InterfaceError|psycopg2.*error)\b")),
    ("unhandled_exception", re.compile(r"Traceback \(most recent call last\):")),
)


def admin_private_dir() -> Path:
    return Path(os.environ.get("DOKIMASIA_ADMIN_PRIVATE_DIR", "/admin-private"))


def admin_backups_dir() -> Path:
    return Path(os.environ.get("DOKIMASIA_ADMIN_BACKUPS_DIR", "/admin-backups"))


def apply_overlay_enabled(environ: dict[str, str] | os._Environ | None = None) -> bool:
    env = os.environ if environ is None else environ
    return str(env.get("DOKIMASIA_ADMIN_APPLY_OVERLAY") or "").strip() == "1"


def operator_integrity_enabled(
    *,
    inst: _instance.InstanceConfig | None = None,
    environ: dict[str, str] | os._Environ | None = None,
) -> bool:
    """True when attested operator integrity/deploy-watch snapshots should be published."""
    env = os.environ if environ is None else environ
    override = str(env.get("DOKIMASIA_ADMIN_OPERATOR_INTEGRITY") or "").strip().lower()
    if override in ("1", "true", "yes"):
        return True
    if override in ("0", "false", "no"):
        return False
    resolved = inst
    if resolved is None and _instance.has_explicit_instance(env=env):
        resolved = _instance.current_instance(env=env)
    return bool(resolved and resolved.features.operator_integrity)


def is_apply_authorized(
    *,
    inst: _instance.InstanceConfig | None = None,
    environ: dict[str, str] | os._Environ | None = None,
) -> bool:
    """True ONLY when BOTH the apply overlay AND host-mounted instance policy authorize apply."""
    if not apply_overlay_enabled(environ):
        return False
    from . import auto_update as _auto_update

    resolved_inst = inst
    if resolved_inst is None and _instance.has_explicit_instance(env=environ):
        resolved_inst = _instance.current_instance(env=environ)
    au = _auto_update.resolve_config(inst=resolved_inst, env=environ)
    return bool(au.enabled and au.mode == "apply")


def publish_snapshot(
    name: str,
    body: dict,
    *,
    pub_dir: Path | None = None,
    seq: int,
    controller_image_id: str = "",
    ttl_s: float = DEFAULT_SNAPSHOT_TTL_S,
    now: float | None = None,
) -> dict:
    """Atomically publish a bounded, UID-10001-readable JSON snapshot to `dokimasia_admin_pub`."""
    if not _SAFE_SNAPSHOT_RE.fullmatch(name or ""):
        raise ValueError(f"invalid admin snapshot name: {name!r}")
    base = pub_dir or admin_pub_dir()
    ts = time.time() if now is None else float(now)
    envelope = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "generated_at": round(ts, 3),
        "ttl_s": float(ttl_s),
        "seq": int(seq),
        "controller_image_id": str(controller_image_id or "")[:71],
        **body,
    }
    encoded = json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8")
    if len(encoded) > MAX_SNAPSHOT_BYTES:
        raise ValueError(f"admin snapshot {name} exceeds {MAX_SNAPSHOT_BYTES} bytes ({len(encoded)})")
    _service_env.write_container_manifest(base / name, envelope)
    return envelope


def append_update_event(
    event: dict,
    *,
    pub_dir: Path | None = None,
    controller_image_id: str = "",
    now: float | None = None,
) -> dict:
    """Append a bounded redacted update event to `dokimasia_admin_pub/update-events.json`."""
    base = pub_dir or admin_pub_dir()
    ts = time.time() if now is None else float(now)
    existing, _stale, _reason = read_admin_snapshot("update-events.json", pub_dir=base, now=ts)
    events = list((existing or {}).get("events") or []) if isinstance(existing, dict) else []
    prev_seq = int((existing or {}).get("seq") or 0) if isinstance(existing, dict) else 0
    next_id = max((int(e.get("event_id") or 0) for e in events if isinstance(e, dict)), default=0) + 1
    entry = {
        "event_id": next_id,
        "ts": round(ts, 3),
        "kind": str(event.get("kind") or event.get("event") or "failed")[:32],
        "channel": str(event.get("channel") or "unknown")[:16],
        "version": str(event.get("version") or "")[:48],
        "sha": str(event.get("sha") or "")[:40],
        "detail": str(event.get("detail") or "")[:160],
        "backup_name": Path(str(event.get("backup_name") or "")).name[:120] if event.get("backup_name") else "",
        "txn_key": str(event.get("txn_key") or f"admin-event:{next_id}")[:120],
    }
    if not any(isinstance(e, dict) and e.get("txn_key") == entry["txn_key"] for e in events):
        events.append(entry)
    events = events[-MAX_UPDATE_EVENTS:]
    publish_snapshot(
        "update-events.json",
        {"events": events},
        pub_dir=base,
        seq=prev_seq + 1,
        controller_image_id=controller_image_id,
        ttl_s=86_400.0,
        now=ts,
    )
    return entry


def _atomic_private_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    try:
        with fh:
            fh.write(json.dumps(payload, sort_keys=True, indent=2) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def consume_update_events(
    *,
    pub_dir: Path | None = None,
    ack_path: Path,
    deliver_fn=None,
    inst: _instance.InstanceConfig | None = None,
    now: float | None = None,
) -> dict:
    """Socketless `ops` consumer for `dokimasia_admin_pub/update-events.json` (:ro).

    Serializes concurrent consumers with an exclusive `flock` on `ack_path.with_suffix('.lock')`,
    enforces operator-only privacy/routing guards (`operator_only=True, message_kind='ops'`),
    and stores ack/retry cursor strictly in `ack_path` (never writing to `admin_pub` or `admin_private`).
    """
    import fcntl
    from . import auto_update as _auto_update
    from . import notify as _notify

    ts = time.time() if now is None else float(now)
    base = pub_dir or admin_pub_dir()
    path = base / "update-events.json"
    if path.is_symlink() or not path.is_file():
        return {"ok": True, "delivered": 0, "pending": 0}
    try:
        with path.open("rb") as fh:
            raw = fh.read(MAX_SNAPSHOT_BYTES + 1)
        if len(raw) > MAX_SNAPSHOT_BYTES:
            return {"ok": False, "delivered": 0, "pending": 0, "error": "events_oversized"}
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, UnicodeDecodeError, ValueError):
        return {"ok": False, "delivered": 0, "pending": 0, "error": "events_unreadable"}

    events = [e for e in (doc.get("events") or []) if isinstance(e, dict)]
    ack_path.parent.mkdir(parents=True, exist_ok=True)
    lock_file = ack_path.with_suffix(".lock")
    lock_flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    lock_fd = os.open(lock_file, lock_flags, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        ack_state: dict = {"acked_keys": [], "retries": {}}
        if ack_path.is_file() and not ack_path.is_symlink():
            try:
                loaded = json.loads(ack_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    ack_state["acked_keys"] = list(loaded.get("acked_keys") or [])[-500:]
                    ack_state["retries"] = dict(loaded.get("retries") or {})
            except (OSError, ValueError):
                pass

        acked = set(ack_state["acked_keys"])
        retries: dict[str, dict] = ack_state["retries"]
        delivered = 0
        pending = 0
        changed = False

        resolved = (
            inst
            if inst is not None
            else (_instance.current_instance() if _instance.has_explicit_instance() else None)
        )
        recipient = ""
        notifier = None
        if deliver_fn is None:
            recipient = _auto_update._operator_recipient(resolved)
            if not recipient or _notify.backend_name(inst=resolved, recipient=recipient) == "none":
                # Zero-operator or notifications=none: acknowledge without retry loop.
                for ev in events:
                    tkey = str(ev.get("txn_key") or "").strip()
                    if tkey and tkey not in acked:
                        acked.add(tkey)
                        ack_state["acked_keys"].append(tkey)
                        retries.pop(tkey, None)
                        changed = True
                if changed:
                    ack_state["acked_keys"] = ack_state["acked_keys"][-500:]
                    ack_state["updated_at"] = round(ts, 3)
                    _atomic_private_json(ack_path, ack_state)
                return {"ok": True, "delivered": 0, "pending": 0}
            if not _notify.notifications_ready(inst=resolved, recipient=recipient):
                unacked_count = sum(
                    1 for ev in events if str(ev.get("txn_key") or "").strip() and str(ev.get("txn_key")) not in acked
                )
                return {"ok": unacked_count == 0, "delivered": 0, "pending": unacked_count}
            notifier = _notify.get_notifier(inst=resolved, recipient=recipient)

        def _default_deliver(ev: dict) -> None:
            portal_link = _auto_update._portal_link()
            text = _auto_update._format_notification(
                str(ev.get("kind") or "failed"),
                channel=str(ev.get("channel") or "unknown"),
                version=str(ev.get("version") or ""),
                sha=str(ev.get("sha") or ""),
                detail=str(ev.get("detail") or ""),
                backup_name=str(ev.get("backup_name") or ""),
                portal_link=portal_link,
            )
            notifier.send(
                recipient,
                text,
                txn_key=str(ev["txn_key"]),
                operator_only=True,
                message_kind="ops",
            )

        sender = deliver_fn or _default_deliver

        for ev in events:
            tkey = str(ev.get("txn_key") or "").strip()
            if not tkey or tkey in acked:
                continue
            rinfo = retries.get(tkey) or {}
            if float(rinfo.get("next_retry_at") or 0) > ts:
                pending += 1
                continue
            try:
                sender(ev)
                acked.add(tkey)
                ack_state["acked_keys"].append(tkey)
                retries.pop(tkey, None)
                delivered += 1
                changed = True
            except _notify.NotifyRoutingError:
                # Non-retryable routing restriction: acknowledge to prevent infinite loop.
                acked.add(tkey)
                ack_state["acked_keys"].append(tkey)
                retries.pop(tkey, None)
                changed = True
            except Exception as exc:
                attempts = int(rinfo.get("attempts") or 0) + 1
                backoff = min(3600.0, 30.0 * (2 ** min(attempts - 1, 6)))
                retries[tkey] = {
                    "attempts": attempts,
                    "next_retry_at": round(ts + backoff, 3),
                    "last_error": type(exc).__name__,
                }
                pending += 1
                changed = True

        if changed:
            ack_state["acked_keys"] = ack_state["acked_keys"][-500:]
            ack_state["updated_at"] = round(ts, 3)
            _atomic_private_json(ack_path, ack_state)

        return {"ok": pending == 0, "delivered": delivered, "pending": pending}
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def _run_docker(args: list[str], *, timeout: int = 15) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, shell=False)
    if proc.returncode != 0:
        raise RuntimeError(f"docker command failed: {args[:2]}")
    return proc.stdout + proc.stderr


def _run_docker_stdout(args: list[str], *, timeout: int = 45) -> str:
    """Run a JSON-returning Docker command and return stdout only (warnings on stderr never break JSON)."""
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, shell=False)
    if proc.returncode != 0:
        raise RuntimeError(f"docker command failed: {args[:2]}")
    return proc.stdout


def _run_docker_logs(args: list[str], *, timeout: int = 30) -> str:
    """Run `docker logs` and join stdout/stderr with a newline so line timestamps stay intact."""
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout, shell=False)
    if proc.returncode != 0:
        raise RuntimeError(f"docker command failed: {args[:2]}")
    return (proc.stdout or "") + "\n" + (proc.stderr or "")


def _self_image_id(run_docker=_run_docker) -> str:
    hn = socket.gethostname().strip()
    for candidate in (hn, "dokimasia-admin"):
        if not candidate:
            continue
        try:
            rows = json.loads(run_docker(["docker", "inspect", candidate]))
            if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                return str(rows[0].get("Image") or "")[:71]
        except Exception:
            continue
    return ""


def _parse_successful_poll(logs: str) -> float | None:
    stamps: list[float] = []
    for line in logs.splitlines():
        if not _POLL_RE.search(line):
            continue
        try:
            tok = line.split()[0]
            if not tok.endswith("Z"):
                continue
            stamps.append(dt.datetime.fromisoformat(tok.replace("Z", "+00:00")).timestamp())
        except (ValueError, IndexError):
            continue
    return max(stamps) if stamps else None


def _extract_error_codes(logs: str) -> list[str]:
    """Return ONLY allowlisted metadata reason codes; never raw log lines or mail content."""
    found: set[str] = set()
    for code, pat in _ERR_REASON_PATTERNS:
        if pat.search(logs):
            found.add(code)
    return sorted(found)


def collect_logs_summary(
    users: tuple[str, ...],
    *,
    run_docker=_run_docker,
    now: float | None = None,
) -> dict[str, dict]:
    """Inspect each mailbox worker container and collect strictly redacted poll/error metadata."""
    ts = time.time() if now is None else float(now)
    out: dict[str, dict] = {}
    for user in users:
        container = f"dokimasia-{user}"
        if not _CONTAINER_RE.fullmatch(container):
            out[user] = {"ok": False, "reasons": ["invalid_container_name"], "poll_at": None}
            continue
        try:
            insp = json.loads(run_docker(["docker", "inspect", container]))
            info = insp[0]
            state = info.get("State") or {}
            running = bool(state.get("Running"))
            health = str((state.get("Health") or {}).get("Status") or "none")
            started_raw = str(state.get("StartedAt") or "")
            started_ts = dt.datetime.fromisoformat(started_raw.replace("Z", "+00:00")).timestamp() if started_raw else 0.0
            logs = run_docker(["docker", "logs", "--timestamps", "--tail", "300", container])
            poll_at = _parse_successful_poll(logs)
            err_codes = _extract_error_codes(logs)
            out[user] = {
                "container": container,
                "container_id": str(info.get("Id") or "")[:64],
                "running": running,
                "health": health,
                "started_at": started_raw,
                "started_ts": round(started_ts, 3),
                "poll_at": round(poll_at, 3) if poll_at is not None else None,
                "log_error_codes": err_codes,
                "checked_at": round(ts, 3),
            }
        except Exception as exc:
            out[user] = {
                "container": container,
                "running": False,
                "health": "unknown",
                "poll_at": None,
                "error_type": type(exc).__name__,
                "checked_at": round(ts, 3),
            }
    return out


def reconcile_interrupted_update(
    *,
    private_dir: Path,
    pub_dir: Path,
    controller_image_id: str = "",
    run_docker=_run_docker,
    now: float | None = None,
) -> dict | None:
    """Reconcile interrupted `recreating_admin` or stale `updating` transactions on boot/tick."""
    ts = time.time() if now is None else float(now)
    # Check whether an updater executor is still running before reconciling.
    try:
        running = run_docker(["docker", "ps", "-q", "--filter", "label=org.dokimasia.role=auto-updater"]).strip()
    except Exception:
        running = ""
    if running:
        return None

    reconciled_tx = None
    tx_path = private_dir / "update-tx.json"
    if tx_path.is_file() and not tx_path.is_symlink():
        try:
            tx = json.loads(tx_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            tx = None
        if isinstance(tx, dict) and tx.get("phase") == "recreating_admin":
            tx["phase"] = "reconciled"
            tx["reconciled_at"] = round(ts, 3)
            tx["controller_image_id"] = controller_image_id
            _atomic_private_json(tx_path, tx)
            reconciled_tx = tx

    # Also clear a stale `status == "updating"` older than STALE_UPDATING_TIMEOUT_S when no updater runs.
    state_file = private_dir / "auto-update.json"
    if state_file.is_file() and not state_file.is_symlink():
        try:
            st = json.loads(state_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            st = None
        if isinstance(st, dict) and st.get("status") == "updating":
            checked = float(st.get("checked_at") or 0.0)
            if reconciled_tx is not None or (checked > 0 and (ts - checked) > STALE_UPDATING_TIMEOUT_S):
                st["status"] = "failed" if reconciled_tx is None else "updated"
                st["last_result"] = (
                    "reconciled interrupted admin recreate"
                    if reconciled_tx is not None
                    else "stale updating state cleared after executor exit"
                )
                st["checked_at"] = round(ts, 3)
                _atomic_private_json(state_file, st)
                if reconciled_tx is None:
                    reconciled_tx = {"phase": "stale_updating_cleared", "checked_at": round(ts, 3)}
    return reconciled_tx


def _active_users(inst: _instance.InstanceConfig | None = None) -> tuple[str, ...]:
    if inst is not None:
        return tuple(inst.mailbox_labels)
    if _instance.has_explicit_instance():
        return tuple(_instance.current_instance().mailbox_labels)
    return ("primary",)


def _deployed_mtime(
    config_dir: Path | None = None,
    *,
    environ: dict[str, str] | os._Environ | None = None,
) -> float | None:
    env = os.environ if environ is None else environ
    cfg_dir = config_dir or Path(str(env.get("DOKIMASIA_CONFIG_DIR") or "/config"))
    try:
        return round(float((cfg_dir / "deployed.json").stat().st_mtime), 3)
    except OSError:
        return None


def _tick_interval(
    now: float,
    *,
    config_dir: Path | None = None,
    environ: dict[str, str] | os._Environ | None = None,
) -> float:
    mtime = _deployed_mtime(config_dir=config_dir, environ=environ)
    if mtime is not None and 0 <= (now - mtime) < POST_DEPLOY_FAST_WINDOW_S:
        return FAST_TICK_INTERVAL_S
    return STEADY_TICK_INTERVAL_S


def _deploy_watch_interval(
    now: float,
    *,
    config_dir: Path | None = None,
    environ: dict[str, str] | os._Environ | None = None,
) -> float:
    mtime = _deployed_mtime(config_dir=config_dir, environ=environ)
    if mtime is not None and 0 <= (now - mtime) < POST_DEPLOY_FAST_WINDOW_S:
        return DEPLOY_WATCH_FAST_INTERVAL_S
    return DEPLOY_WATCH_STEADY_INTERVAL_S


def _deployment_locked(environ: dict[str, str] | os._Environ | None = None) -> bool:
    """Non-blocking shared-lock probe on `watch.lock` when mounted into `admin`."""
    env = os.environ if environ is None else environ
    run_raw = str(env.get("DOKIMASIA_WATCH_RUN") or "").strip()
    if not run_raw:
        return False
    lock_path = Path(run_raw) / "watch.lock"
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(lock_path, flags)
    except OSError:
        return False
    try:
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        os.close(fd)


def _read_private_meta(path: Path) -> dict:
    if path.is_symlink() or not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _snapshot_controller_image_id(path: Path) -> str:
    """Read `controller_image_id` from an existing published snapshot envelope (empty on error)."""
    if path.is_symlink() or not path.is_file():
        return ""
    try:
        if path.stat().st_size > MAX_SNAPSHOT_BYTES:
            return ""
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    if not isinstance(data, dict):
        return ""
    return str(data.get("controller_image_id") or "")[:71]


class _RunDockerTransport:
    """Adapter matching `integrity.Docker.json()` for custom/mocked `run_docker` callers."""

    def __init__(self, run_docker):
        self._run_docker = run_docker

    def json(self, args: list[str]):
        from . import integrity as _integrity

        out = self._run_docker(["docker", *args])
        if args and args[0] == "ps":
            return [line for line in out.splitlines() if line.strip()]
        return _integrity.parse_json(out)


def collect_integrity_report(
    *,
    run_docker=_run_docker,
    source_root: Path | None = None,
    expected_path: Path | None = None,
) -> dict:
    """Collect component deployment integrity report via Docker socket (zero app secrets)."""
    from . import integrity as _integrity

    transport = _integrity.Docker() if run_docker is _run_docker else _RunDockerTransport(run_docker)
    return _integrity.check(
        root=str(source_root) if source_root is not None else None,
        expected=str(expected_path) if expected_path is not None else None,
        transport=transport,
    )


def _parse_docker_ts(stamp: str) -> float | None:
    try:
        return dt.datetime.fromisoformat(stamp.strip().replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def _dw_update_log_cursor(cursor: dict | None, logs: str, *, container_id: str, start_ts: int) -> dict:
    """Incrementally advance per-container deploy-watch log state (zero raw log retention)."""
    if (
        not isinstance(cursor, dict)
        or cursor.get("container_id") != container_id
        or cursor.get("start_ts") != int(start_ts)
    ):
        state: dict = {
            "container_id": container_id,
            "start_ts": int(start_ts),
            "last_ts": "",
            "standalone_error": False,
            "in_cycle_trace": False,
            "pending": 0,
            "recovered": 0,
            "moved_counts": {},
            "last_poll_at": None,
        }
    else:
        state = dict(cursor)
        state["moved_counts"] = dict(cursor.get("moved_counts") or {})

    last_ts = str(state.get("last_ts") or "")
    for line in sorted(logs.splitlines()):
        if not line:
            continue
        m_ts = _DW_LOG_STAMP.match(line)
        ts_str = m_ts.group(0).strip() if m_ts else ""
        if ts_str and last_ts and ts_str <= last_ts:
            continue
        text = line[m_ts.end() :] if m_ts else line
        header = _DW_LOG_HEADER.fullmatch(text)
        if header:
            level, logger, message = header.groups()
            state["in_cycle_trace"] = (
                level == "ERROR" and logger == "dokimasia" and message.startswith("cycle failed: ")
            )
            if state["in_cycle_trace"]:
                state["pending"] += 1
            elif level == "INFO" and logger == "dokimasia" and _DW_COMPLETED_POLL.fullmatch(message):
                state["recovered"] += state["pending"]
                state["pending"] = 0
                if ts_str:
                    pt = _parse_docker_ts(ts_str)
                    if pt is not None and (state["last_poll_at"] is None or pt > state["last_poll_at"]):
                        state["last_poll_at"] = pt
            elif _DW_LOG_ERROR.search(text):
                state["standalone_error"] = True
        elif not state["in_cycle_trace"] and _DW_LOG_ERROR.search(text):
            state["standalone_error"] = True
        if "'moved': True" in line:
            m_uid = re.search(r"uid=(\d+)", line)
            if m_uid:
                uid_k = m_uid[1]
                state["moved_counts"][uid_k] = int(state["moved_counts"].get(uid_k, 0)) + 1
        if ts_str and ts_str > last_ts:
            last_ts = ts_str
    state["last_ts"] = last_ts
    return state


def _dw_cursor_log_failures(cursor: dict) -> tuple[list[dict], list[dict]]:
    failures: list[dict] = []
    notes: list[dict] = []
    if cursor.get("pending") or cursor.get("standalone_error"):
        failures.append({"reason": "daemon_exception"})
    if cursor.get("recovered"):
        notes.append({"reason": "recovered_cycle_failures", "count": int(cursor["recovered"])})
    if any(int(n) > 1 for n in (cursor.get("moved_counts") or {}).values()):
        failures.append({"reason": "duplicate_uid_move"})
    return failures, notes


def _dw_log_since_arg(cursor: dict | None, *, container_id: str, start_ts: int) -> str:
    if (
        isinstance(cursor, dict)
        and cursor.get("container_id") == container_id
        and cursor.get("start_ts") == int(start_ts)
        and cursor.get("last_ts")
    ):
        pt = _parse_docker_ts(str(cursor["last_ts"]))
        if pt is not None:
            return str(max(int(start_ts), int(pt) - 1))
    return str(int(start_ts))


def _dw_approved_hashes(source_root: Path) -> dict[str, str]:
    pkg_dir = source_root / "dokimasia"
    if not (pkg_dir / "actions.py").is_file():
        pkg_dir = Path(__file__).resolve().parent
    return {
        name: hashlib.sha256((pkg_dir / (name + ".py")).read_bytes()).hexdigest()
        for name in ("actions", "policy", "card_intents")
    }


def _dw_runtime_config(user: str, *, run_docker=_run_docker) -> dict:
    if not _SAFE_USER_RE.fullmatch(user or ""):
        raise ValueError("invalid mailbox label")
    code = (
        "import json,pathlib,hashlib; from dokimasia.config import load_config; "
        "import dokimasia.actions as a,dokimasia.policy as p,dokimasia.card_intents as c; "
        f"cfg=load_config('/config/{user}-pg.toml'); "
        "print(json.dumps({'mode':cfg.actions.mode,'spam':cfg.folders.spam,"
        "'review':(cfg.folders.review or 'AI Reviewed'),"
        "'source_hashes':{n:hashlib.sha256(pathlib.Path(m.__file__).read_bytes()).hexdigest() "
        "for n,m in [('actions',a),('policy',p),('card_intents',c)]}}))"
    )
    exec_runner = _run_docker_stdout if run_docker is _run_docker else run_docker
    out = exec_runner(["docker", "exec", f"dokimasia-{user}", "python", "-c", code])
    return json.loads(out)


def _dw_runtime_failures(actual: dict, approved: dict[str, str]) -> list[dict]:
    failures: list[dict] = []
    if actual.get("mode") != "move" or actual.get("spam") != "Junk":
        failures.append({"reason": "unsafe_container_config"})
    if actual.get("source_hashes") != approved:
        failures.append({"reason": "unsafe_container_code"})
    return failures


def _dw_host_toml_meta(user: str, config_dir: Path) -> tuple[bool | None, str]:
    """Inspect non-secret mode/folder keys from host-mounted `:ro` TOML (never reads passwords)."""
    if not _SAFE_USER_RE.fullmatch(user or ""):
        return False, "AI Reviewed"
    path = config_dir / f"{user}-pg.toml"
    if path.is_symlink() or not path.is_file():
        return None, "AI Reviewed"
    try:
        raw = tomllib.loads(path.read_text(encoding="utf-8"))
        mode = str((raw.get("actions") or {}).get("mode") or "")
        folders = raw.get("folders") or {}
        spam = str(folders.get("spam") or "")
        review = str(folders.get("review") or "AI Reviewed").strip() or "AI Reviewed"
        return (mode == "move" and spam == "Junk"), review
    except (OSError, ValueError, TypeError):
        return False, "AI Reviewed"


def _observe_deployed_fleet(
    run_docker=_run_docker,
) -> tuple[dict[str, dict | None], dict[str, dict | None]]:
    from . import deployed as _deployed

    if run_docker is _run_docker:
        by_name = _deployed._inspect_project_containers()
    else:
        ids_raw = run_docker(
            ["docker", "ps", "-aq", "--no-trunc", "--filter", "label=com.docker.compose.project=dokimasia"]
        )
        ids = sorted({line.strip() for line in ids_raw.splitlines() if line.strip()})
        actual = json.loads(run_docker(["docker", "inspect", *ids])) if ids else []
        by_name = {item["Name"].lstrip("/"): item for item in actual if isinstance(item, dict) and item.get("Name")}
    units_actual = {unit: by_name.get(name) for unit, name in _deployed.active_names().items()}
    infra_actual = {unit: by_name.get(name) for unit, name in _deployed.INFRA_CONTAINERS.items()}
    return units_actual, infra_actual


def _observe_deployed_units(run_docker=_run_docker) -> dict[str, dict | None]:
    return _observe_deployed_fleet(run_docker=run_docker)[0]


def collect_deploy_watch_snapshot(
    users: tuple[str, ...],
    *,
    private_dir: Path,
    run_docker=_run_docker,
    config_dir: Path | None = None,
    source_root: Path | None = None,
    now: float | None = None,
    environ: dict[str, str] | os._Environ | None = None,
) -> dict:
    """Collect redacted Docker/config drift & log-cursor facts for socketless `ops` deploy-watch."""
    from . import deployed as _deployed

    ts = time.time() if now is None else float(now)
    env = os.environ if environ is None else environ
    cfg_dir = config_dir or Path(str(env.get("DOKIMASIA_CONFIG_DIR") or _deployed.CONFIG))
    src_root = source_root or Path(str(env.get("DOKIMASIA_WATCH_ROOT") or env.get("DOKIMASIA_HEALTH_SOURCE_ROOT") or _deployed.ROOT))

    cache_path = private_dir / "deploy-watch-cache.json"
    cache = _read_private_meta(cache_path)
    log_cursors = cache.setdefault("log_cursors", {})
    exec_cache = cache.setdefault("exec_cache", {})

    record: dict | None = None
    record_error: str | None = None
    record_meta: dict | None = None
    try:
        record = _deployed.read_record()
        record_meta = {
            "commit": str(record.get("commit") or "")[:64],
            "tag": str(record.get("tag") or "")[:128],
            "image_id": str(record.get("image_id") or "")[:71],
            "at": record.get("at"),
        }
    except FileNotFoundError:
        record_error = "deployed_record_missing"
    except (OSError, ValueError, KeyError, TypeError):
        record_error = "deployed_record_invalid"

    actual, infra_actual = _observe_deployed_fleet(run_docker=run_docker)
    approved = _dw_approved_hashes(src_root)
    approved_digest = hashlib.sha256(json.dumps(approved, sort_keys=True).encode("utf-8")).hexdigest()

    host_toml_hashes: dict[str, str | None] = {}
    skip_mounted_exec: list[str] = []
    for unit, user in _deployed.active_daemons().items():
        item = actual.get(unit)
        if not item:
            continue
        try:
            toml_sha = _deployed.config_proof(unit, item)
        except Exception:
            toml_sha = None
        host_toml_hashes[user] = toml_sha
        ent = exec_cache.get(unit) or {}
        if (
            toml_sha
            and ent.get("container_id") == item.get("Id")
            and ent.get("image_id") == item.get("Image")
            and ent.get("toml_sha") == toml_sha
            and (ts - float(ent.get("mounted_at") or 0.0)) < EXEC_CACHE_TTL_S
        ):
            skip_mounted_exec.append(unit)

    drift: list[dict] = []
    rebooted: list[str] = []
    if record is not None:
        drift = _deployed.differences(
            record, actual, supervisor=True, skip_mounted_exec=skip_mounted_exec,
            infra_actual=infra_actual,
        )
        drift_units = {f.get("unit") for f in drift if isinstance(f, dict)}
        for unit, user in _deployed.active_daemons().items():
            item = actual.get(unit)
            toml_sha = host_toml_hashes.get(user)
            if item and toml_sha and unit not in skip_mounted_exec and unit not in drift_units:
                ent = exec_cache.setdefault(unit, {})
                ent.update(
                    container_id=item.get("Id"),
                    image_id=item.get("Image"),
                    toml_sha=toml_sha,
                    mounted_at=round(ts, 3),
                )
        if hasattr(_deployed, "rebooted_units"):
            rebooted = _deployed.rebooted_units(record, actual)

    mailboxes_out: dict[str, dict] = {}
    for user in users:
        if not _SAFE_USER_RE.fullmatch(user or ""):
            continue
        unit = f"daemon-{user}"
        item = actual.get(unit)
        host_safe, review_folder = _dw_host_toml_meta(user, cfg_dir)
        if not item:
            mailboxes_out[user] = {
                "present": False,
                "running": False,
                "container_id": "",
                "image_id": "",
                "started_at": "",
                "config_safe": bool(host_safe) if host_safe is not None else False,
                "review_folder": review_folder,
                "runtime_failures": [],
                "log_failures": [],
                "log_notes": [],
                "last_poll_at": None,
            }
            continue

        cid = str(item.get("Id") or "")
        img = str(item.get("Image") or "")
        state = item.get("State") or {}
        running = bool(state.get("Running"))
        started_raw = str(state.get("StartedAt") or "")
        start_ts = int(_parse_docker_ts(started_raw) or 0)

        since_arg = _dw_log_since_arg(log_cursors.get(user), container_id=cid, start_ts=start_ts)
        try:
            logs_runner = _run_docker_logs if run_docker is _run_docker else run_docker
            combined = logs_runner(["docker", "logs", "--timestamps", "--since", since_arg, cid])
            cur_state = _dw_update_log_cursor(log_cursors.get(user), combined, container_id=cid, start_ts=start_ts)
            log_cursors[user] = cur_state
            log_failures, log_notes = _dw_cursor_log_failures(cur_state)
            last_poll_at = cur_state.get("last_poll_at")
        except Exception:
            log_failures = [{"reason": "logs_unavailable"}]
            log_notes = []
            last_poll_at = None

        runtime_failures: list[dict] = []
        runtime_safe: bool | None = None
        if running:
            toml_sha = host_toml_hashes.get(user)
            ent = exec_cache.get(unit) or {}
            runtime_cached = (
                bool(toml_sha)
                and ent.get("container_id") == cid
                and ent.get("image_id") == img
                and ent.get("toml_sha") == toml_sha
                and ent.get("approved_digest") == approved_digest
                and ent.get("runtime_ok") is True
                and (ts - float(ent.get("runtime_at") or 0.0)) < EXEC_CACHE_TTL_S
            )
            if runtime_cached:
                runtime_safe = True
                if isinstance(ent.get("review_folder"), str) and ent["review_folder"].strip():
                    review_folder = ent["review_folder"].strip()
            else:
                try:
                    rcfg = _dw_runtime_config(user, run_docker=run_docker)
                    runtime_failures = _dw_runtime_failures(rcfg, approved)
                    runtime_safe = rcfg.get("mode") == "move" and rcfg.get("spam") == "Junk"
                    if isinstance(rcfg.get("review"), str) and rcfg["review"].strip():
                        review_folder = rcfg["review"].strip()
                    if not runtime_failures and toml_sha:
                        ent = exec_cache.setdefault(unit, {})
                        ent.update(
                            container_id=cid,
                            image_id=img,
                            toml_sha=toml_sha,
                            approved_digest=approved_digest,
                            runtime_ok=True,
                            runtime_at=round(ts, 3),
                            review_folder=review_folder,
                        )
                except Exception:
                    runtime_failures = [{"reason": "runtime_probe_failed"}]
                    runtime_safe = False

        if host_safe is not None:
            config_safe = bool(host_safe)
        elif runtime_safe is not None:
            config_safe = bool(runtime_safe)
        else:
            config_safe = False

        mailboxes_out[user] = {
            "present": True,
            "running": running,
            "container_id": cid[:64],
            "image_id": img[:71],
            "started_at": started_raw,
            "config_safe": config_safe,
            "review_folder": review_folder[:64],
            "runtime_failures": runtime_failures,
            "log_failures": log_failures,
            "log_notes": log_notes,
            "last_poll_at": round(float(last_poll_at), 3) if last_poll_at is not None else None,
        }

    _atomic_private_json(cache_path, cache)
    return {
        "record_error": record_error,
        "record_meta": record_meta,
        "deployed_at": _deployed_mtime(config_dir=cfg_dir, environ=env),
        "drift": drift,
        "rebooted_units": rebooted,
        "mailboxes": mailboxes_out,
    }


def run_once(
    *,
    pub_dir: Path | None = None,
    private_dir: Path | None = None,
    inst: _instance.InstanceConfig | None = None,
    seq: int = 1,
    run_docker=_run_docker,
    http_get=None,
    now: float | None = None,
    environ: dict[str, str] | os._Environ | None = None,
    config_dir: Path | None = None,
    source_root: Path | None = None,
    integrity_fn=None,
    deploy_watch_fn=None,
) -> dict:
    """Execute one bounded controller tick and atomically publish all RO snapshots."""
    ts = time.time() if now is None else float(now)
    pub = pub_dir or admin_pub_dir()
    priv = private_dir or admin_private_dir()
    env = os.environ if environ is None else environ
    ctrl_img = _self_image_id(run_docker=run_docker)

    reconciled = reconcile_interrupted_update(
        private_dir=priv,
        pub_dir=pub,
        controller_image_id=ctrl_img,
        run_docker=run_docker,
        now=ts,
    )

    # 1. Fleet snapshot (allowlisted non-secret container metadata only).
    try:
        containers = _cluster_status.collect_docker_stack(run=run_docker)
        docker_ok = True
    except Exception:
        containers = []
        docker_ok = False

    publish_snapshot(
        "admin-fleet.json",
        {"docker_available": docker_ok, "containers": containers},
        pub_dir=pub,
        seq=seq,
        controller_image_id=ctrl_img,
        ttl_s=DEFAULT_SNAPSHOT_TTL_S,
        now=ts,
    )

    # 2. Mailbox worker log/poll summary snapshot (strictly redacted metadata).
    users = _active_users(inst)
    mb_summary = collect_logs_summary(users, run_docker=run_docker, now=ts)
    publish_snapshot(
        "admin-logs-summary.json",
        {"mailboxes": mb_summary},
        pub_dir=pub,
        seq=seq,
        controller_image_id=ctrl_img,
        ttl_s=DEFAULT_SNAPSHOT_TTL_S,
        now=ts,
    )

    # 3. Single-scheduler lease snapshot (monitoring alone NEVER claims apply lease!).
    apply_auth = is_apply_authorized(inst=inst, environ=env)
    lease_mode = "apply" if apply_auth else "monitor"
    publish_snapshot(
        "admin-lease.json",
        {
            "owner": "admin",
            "mode": lease_mode,
            "apply_overlay": apply_overlay_enabled(env),
        },
        pub_dir=pub,
        seq=seq,
        controller_image_id=ctrl_img,
        ttl_s=DEFAULT_LEASE_TTL_S,
        now=ts,
    )

    # 3b & 3c. Attested operator_integrity snapshots (throttled; deferred while watch.lock is held).
    integrity_verdict: str | None = None
    deploy_watch_ok: bool | None = None
    ctrl_img_norm = str(ctrl_img or "")[:71]
    if operator_integrity_enabled(inst=inst, environ=env) and not _deployment_locked(env):
        dep_mtime = _deployed_mtime(config_dir=config_dir, environ=env)

        integ_pub_path = pub / "admin-integrity.json"
        integ_meta_path = priv / "admin-integrity-meta.json"
        integ_meta = _read_private_meta(integ_meta_path)
        integ_last = float(integ_meta.get("at") or 0.0)
        integ_missing = integ_pub_path.is_symlink() or not integ_pub_path.is_file()
        integ_ctrl_changed = bool(ctrl_img_norm) and (
            str(integ_meta.get("controller_image_id") or "") != ctrl_img_norm
            or (not integ_missing and _snapshot_controller_image_id(integ_pub_path) != ctrl_img_norm)
        )
        integ_due = (
            integ_missing
            or integ_ctrl_changed
            or integ_meta.get("deployed_mtime") != dep_mtime
            or ts < integ_last
            or (ts - integ_last) >= INTEGRITY_INTERVAL_S
        )
        if integ_due:
            try:
                if integrity_fn is not None:
                    report = integrity_fn()
                else:
                    report = collect_integrity_report(run_docker=run_docker, source_root=source_root)
            except Exception as exc:
                report = {
                    "version": 1,
                    "generated_at": round(ts, 3),
                    "verdict": "unproven",
                    "units": {
                        "admin": {
                            "container": "dokimasia-admin",
                            "state": "unproven",
                            "components": {},
                            "reasons": [{"code": f"collector_error:{type(exc).__name__}"}],
                        }
                    },
                }
            integrity_verdict = str(report.get("verdict") or "unproven")
            publish_snapshot(
                "admin-integrity.json",
                {"report": report},
                pub_dir=pub,
                seq=seq,
                controller_image_id=ctrl_img,
                ttl_s=INTEGRITY_SNAPSHOT_TTL_S,
                now=ts,
            )
            _atomic_private_json(
                integ_meta_path,
                {
                    "at": round(ts, 3),
                    "deployed_mtime": dep_mtime,
                    "controller_image_id": ctrl_img_norm,
                    "verdict": integrity_verdict,
                },
            )

        dw_pub_path = pub / "admin-deploy-watch.json"
        dw_meta_path = priv / "admin-deploy-watch-meta.json"
        dw_meta = _read_private_meta(dw_meta_path)
        dw_last = float(dw_meta.get("at") or 0.0)
        dw_interval = _deploy_watch_interval(ts, config_dir=config_dir, environ=env)
        dw_missing = dw_pub_path.is_symlink() or not dw_pub_path.is_file()
        dw_ctrl_changed = bool(ctrl_img_norm) and (
            str(dw_meta.get("controller_image_id") or "") != ctrl_img_norm
            or (not dw_missing and _snapshot_controller_image_id(dw_pub_path) != ctrl_img_norm)
        )
        dw_due = (
            dw_missing
            or dw_ctrl_changed
            or dw_meta.get("deployed_mtime") != dep_mtime
            or ts < dw_last
            or (ts - dw_last) >= dw_interval
        )
        if dw_due:
            try:
                if deploy_watch_fn is not None:
                    dw_payload = deploy_watch_fn()
                else:
                    dw_payload = collect_deploy_watch_snapshot(
                        users,
                        private_dir=priv,
                        run_docker=run_docker,
                        config_dir=config_dir,
                        source_root=source_root,
                        now=ts,
                        environ=env,
                    )
            except Exception as exc:
                dw_payload = {
                    "record_error": f"collector_error:{type(exc).__name__}",
                    "record_meta": None,
                    "deployed_at": dep_mtime,
                    "drift": [],
                    "rebooted_units": [],
                    "mailboxes": {},
                }
            mb_map = dw_payload.get("mailboxes") if isinstance(dw_payload.get("mailboxes"), dict) else {}
            mb_healthy = all(
                isinstance(m, dict)
                and m.get("present")
                and m.get("running")
                and m.get("config_safe")
                and not m.get("runtime_failures")
                and not m.get("log_failures")
                for m in mb_map.values()
            )
            deploy_watch_ok = (
                not dw_payload.get("record_error")
                and not dw_payload.get("drift")
                and mb_healthy
            )
            publish_snapshot(
                "admin-deploy-watch.json",
                dw_payload,
                pub_dir=pub,
                seq=seq,
                controller_image_id=ctrl_img,
                ttl_s=DEPLOY_WATCH_SNAPSHOT_TTL_S,
                now=ts,
            )
            _atomic_private_json(
                dw_meta_path,
                {
                    "at": round(ts, 3),
                    "deployed_mtime": dep_mtime,
                    "controller_image_id": ctrl_img_norm,
                    "ok": deploy_watch_ok,
                },
            )

    # 4. In authorized apply mode only, run update check / detached executor scheduling.
    update_summary: dict | None = None
    if apply_auth:
        from . import auto_update as _auto_update

        au = _auto_update.resolve_config(inst=inst, env=env)
        prev_state = _auto_update._read_json_dict(priv / "auto-update.json")
        last_checked = float(prev_state.get("checked_at") or 0.0)
        due_check = (ts - last_checked) >= max(60.0, float(au.check_interval_minutes) * 60.0)
        if due_check:
            try:
                st = _auto_update.check_for_update(cfg=au, now=ts, http_get=http_get)
                if st.get("status") == "update_available":
                    st = _auto_update.spawn_updater(st, au, now=ts)
                elif st.get("status") == "action_required":
                    append_update_event(
                        {
                            "kind": "action_required",
                            "channel": st.get("channel", au.channel),
                            "version": st.get("available_version", ""),
                            "sha": st.get("available_sha", ""),
                            "detail": st.get("last_result", ""),
                            "txn_key": f"auto-update:action_required:{st.get('available_sha', '')}",
                        },
                        pub_dir=pub,
                        controller_image_id=ctrl_img,
                        now=ts,
                    )
                update_summary = st
            except Exception as exc:
                update_summary = {
                    "status": "error",
                    "checked_at": round(ts, 3),
                    "last_result": type(exc).__name__,
                }
        else:
            update_summary = prev_state or {"status": "idle", "checked_at": round(ts, 3)}

        redacted_status = {
            k: update_summary.get(k)
            for k in (
                "enabled",
                "status",
                "channel",
                "mode",
                "deployment_mode",
                "current_version",
                "current_sha",
                "available_version",
                "available_sha",
                "available_requires_compose_schema",
                "host_compose_schema",
                "stepping_stone_active",
                "stepping_stone_tag",
                "checked_at",
                "last_updated_at",
                "last_result",
                "blocked_sha",
                "blocked_reason",
            )
            if k in update_summary
        }
        redacted_status.setdefault("enabled", bool(au.enabled))
        raw_bk = str(update_summary.get("last_backup") or "").strip()
        if raw_bk:
            redacted_status["last_backup"] = Path(raw_bk).name[:120]
        publish_snapshot(
            "admin-update-status.json",
            {"auto_update": redacted_status},
            pub_dir=pub,
            seq=seq,
            controller_image_id=ctrl_img,
            ttl_s=max(DEFAULT_SNAPSHOT_TTL_S, float(au.check_interval_minutes) * 60.0 + 120.0),
            now=ts,
        )

    res = {
        "ok": docker_ok,
        "seq": seq,
        "mode": lease_mode,
        "containers": len(containers),
        "reconciled": bool(reconciled),
        "update_status": (update_summary or {}).get("status"),
    }
    if integrity_verdict is not None:
        res["integrity_verdict"] = integrity_verdict
    if deploy_watch_ok is not None:
        res["deploy_watch_ok"] = deploy_watch_ok
    return res


def healthcheck(*, pub_dir: Path | None = None, now: float | None = None) -> int:
    data, stale, _reason = read_admin_snapshot("admin-fleet.json", pub_dir=pub_dir, now=now)
    if stale or not isinstance(data, dict):
        return 1
    ts = time.time() if now is None else float(now)
    gen = float(data.get("generated_at") or 0.0)
    return 0 if (ts - gen) <= HEALTH_MAX_AGE_S else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Dokimasia Compose-managed privileged admin controller.")
    ap.add_argument("--healthcheck", action="store_true", help="Exit 0 iff admin-fleet.json is fresh")
    ap.add_argument("--once", action="store_true", help="Run a single controller tick and exit")
    args = ap.parse_args(argv)

    if args.healthcheck:
        return healthcheck()

    stop = False

    def _on_stop(_sig, _frame):
        nonlocal stop
        stop = True

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)

    seq = 1
    while True:
        res = run_once(seq=seq)
        print(json.dumps(res, sort_keys=True), flush=True)
        if args.once or stop:
            return 0 if res.get("ok") else 1
        seq += 1
        interval = _tick_interval(time.time())
        deadline = time.monotonic() + interval
        while not stop and time.monotonic() < deadline:
            time.sleep(min(0.5, max(0.0, deadline - time.monotonic())))
        if stop:
            return 0


if __name__ == "__main__":
    raise SystemExit(main())
