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
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import sys
import time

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

_SAFE_SNAPSHOT_RE = _admin_snapshots._SAFE_SNAPSHOT_RE
_CONTAINER_RE = re.compile(r"^dokimasia-[a-z0-9][a-z0-9_-]{0,63}\Z")
_POLL_RE = re.compile(r"\bINFO dokimasia: ok new=\d+ last_uid=\d+ mode=\w+\s*$")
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


def _tick_interval(now: float, *, config_dir: Path | None = None) -> float:
    cfg_dir = config_dir or Path(os.environ.get("DOKIMASIA_CONFIG_DIR", "/config"))
    deployed = cfg_dir / "deployed.json"
    try:
        age = now - deployed.stat().st_mtime
        if 0 <= age < POST_DEPLOY_FAST_WINDOW_S:
            return FAST_TICK_INTERVAL_S
    except OSError:
        pass
    return STEADY_TICK_INTERVAL_S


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

    return {
        "ok": docker_ok,
        "seq": seq,
        "mode": lease_mode,
        "containers": len(containers),
        "reconciled": bool(reconciled),
        "update_status": (update_summary or {}).get("status"),
    }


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
