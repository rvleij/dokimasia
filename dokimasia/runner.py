"""Multi-mailbox subprocess supervisor for Dokimasia.

Spawns one isolated OS subprocess (`python -m dokimasia.main --config <toml>`)
per configured mailbox so single-container open-source deployments keep strict
1-writer-per-mailbox isolation without needing one Docker container per user.

One container per mailbox remains fully supported via direct `dokimasia.main`
invocation or a Compose override.
"""
from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import tomllib
from typing import Callable, Mapping

from . import instance as _instance
from . import service_env

log = logging.getLogger("dokimasia.runner")

DEFAULT_HEALTH_PATH = "/tmp/dokimasia-runner-health.json"
DEFAULT_RESTART_DELAY_S = 5.0
MAX_RESTART_DELAY_S = 60.0
HEALTHY_UPTIME_RESET_S = 60.0
HEARTBEAT_INTERVAL_S = 15.0
SHUTDOWN_GRACE_S = 15.0
MAX_CONSECUTIVE_CYCLE_ERRORS = 3
WORKER_STARTUP_GRACE_S = 300.0


def _resolve_single_config(
    label: str,
    config_file: str,
    *,
    instance_dir: Path | None,
    mailboxes_dir: Path | None,
) -> Path:
    candidates: list[Path] = []
    if config_file:
        raw = Path(os.path.expanduser(config_file))
        if raw.is_absolute():
            candidates.append(raw)
        else:
            if instance_dir is not None:
                candidates.append(instance_dir / raw)
            if mailboxes_dir is not None:
                candidates.append(mailboxes_dir / raw)
            candidates.append(raw)
    else:
        search_dirs = []
        if mailboxes_dir is not None:
            search_dirs.append(mailboxes_dir)
        if instance_dir is not None:
            search_dirs.append(instance_dir / "mailboxes")
            search_dirs.append(instance_dir)
        for base in search_dirs:
            candidates.append(base / f"{label}.toml")
            candidates.append(base / f"{label}-pg.toml")

    for cand in candidates:
        if cand.is_file():
            return cand.resolve()
    searched = ", ".join(str(c) for c in candidates) or "<none>"
    raise FileNotFoundError(
        f"mailbox {label!r} config file not found (searched: {searched})"
    )


def resolve_mailboxes(
    *,
    instance_path: str | Path | None = None,
    mailboxes_dir: str | Path | None = None,
    mailbox_label: str | None = None,
    env: Mapping[str, str] | None = None,
) -> list[tuple[str, Path]]:
    """Resolve `(label, config_path)` pairs from InstanceConfig or a directory of TOMLs.

    When `mailbox_label` (or `DOKIMASIA_MAILBOX_LABEL`) is specified, only that
    single mailbox is resolved so per-mailbox isolated containers never require
    sibling mailbox TOML files to be mounted.

    Fail-closed: raises ValueError or FileNotFoundError when zero mailboxes are
    found, a configured mailbox file is missing, or two mailboxes map to the
    same configuration file.
    """
    environ = os.environ if env is None else env
    only_label = (
        str(mailbox_label).strip().lower()
        if mailbox_label
        else str(environ.get("DOKIMASIA_MAILBOX_LABEL", "")).strip().lower()
    )
    inst_file = (
        Path(os.path.expanduser(str(instance_path))).resolve()
        if instance_path
        else None
    )
    if inst_file is None:
        env_inst = str(environ.get(_instance.INSTANCE_CONFIG_ENV, "")).strip()
        if env_inst:
            inst_file = Path(os.path.expanduser(env_inst)).resolve()

    mb_dir = (
        Path(os.path.expanduser(str(mailboxes_dir))).resolve()
        if mailboxes_dir
        else None
    )
    if mb_dir is None:
        env_dir = str(environ.get("DOKIMASIA_MAILBOXES_DIR", "")).strip()
        if env_dir:
            mb_dir = Path(os.path.expanduser(env_dir)).resolve()

    resolved: list[tuple[str, Path]] = []
    seen_paths: dict[Path, str] = {}
    seen_labels: dict[str, Path] = {}

    if inst_file is not None:
        inst = _instance.load_instance(inst_file)
        inst_dir = inst_file.parent
        labels = sorted(inst.mailboxes)
        if only_label:
            if only_label not in inst.mailboxes:
                raise ValueError(f"configured mailbox label {only_label!r} not found in instance.toml")
            labels = [only_label]
        for label in labels:
            entry = inst.mailboxes[label]
            cfg_path = _resolve_single_config(
                label,
                entry.config,
                instance_dir=inst_dir,
                mailboxes_dir=mb_dir,
            )
            if cfg_path in seen_paths:
                raise ValueError(
                    f"duplicate mailbox config {cfg_path}: shared by {seen_paths[cfg_path]!r} and {label!r}"
                )
            if label in seen_labels:
                raise ValueError(
                    f"duplicate mailbox label {label!r}: {seen_labels[label]} and {cfg_path}"
                )
            seen_paths[cfg_path] = label
            seen_labels[label] = cfg_path
            resolved.append((label, cfg_path))
    else:
        if mb_dir is None or not mb_dir.is_dir():
            raise ValueError(
                f"specify --instance / {_instance.INSTANCE_CONFIG_ENV} or an existing "
                "--mailboxes-dir / DOKIMASIA_MAILBOXES_DIR"
            )
        for path in sorted(mb_dir.glob("*.toml")):
            if not path.is_file() or path.name == "instance.toml":
                continue
            stem = path.stem
            label = stem[:-3] if stem.endswith("-pg") and len(stem) > 3 else stem
            if only_label and label.lower() != only_label:
                continue
            canon = path.resolve()
            if canon in seen_paths:
                continue
            if label in seen_labels:
                raise ValueError(
                    f"duplicate mailbox label {label!r}: {seen_labels[label]} and {canon}"
                )
            seen_paths[canon] = label
            seen_labels[label] = canon
            resolved.append((label, canon))

    if not resolved:
        raise ValueError("no mailbox configuration files found to run")
    return resolved


def _atomic_write_json(path: Path, payload: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, sort_keys=True) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def _pid_alive(pid: int) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except ProcessLookupError:
        return False


def _read_mailbox_health_meta(cfg_path: Path) -> tuple[str, float]:
    """Read `[db].health_path` (or `<imap.db_path>.health`) and poll/idle budget from mailbox TOML."""
    try:
        with cfg_path.open("rb") as fh:
            raw = tomllib.load(fh)
    except (OSError, ValueError):
        return "", 0.0
    if not isinstance(raw, dict):
        return "", 0.0
    db_cfg = raw.get("db") if isinstance(raw.get("db"), dict) else {}
    imap_cfg = raw.get("imap") if isinstance(raw.get("imap"), dict) else {}
    health_path = str(db_cfg.get("health_path", "") or "").strip()
    if not health_path:
        db_path = str(imap_cfg.get("db_path", "") or "").strip()
        if db_path:
            health_path = db_path + ".health"
    if not health_path:
        return "", 0.0
    idle_val = imap_cfg.get("idle", True)
    idle = bool(idle_val) if isinstance(idle_val, bool) else True
    try:
        idle_s = int(imap_cfg.get("idle_seconds", 1500))
    except (TypeError, ValueError):
        idle_s = 1500
    try:
        poll_s = int(imap_cfg.get("poll_seconds", 10))
    except (TypeError, ValueError):
        poll_s = 10
    max_poll_age = float(max(idle_s if idle else poll_s, poll_s, 60)) + 300.0
    return health_path, max_poll_age


def healthcheck(
    health_path: str | Path | None = None,
    *,
    max_age: float = 90.0,
    now: float | None = None,
    check_pid: bool = True,
) -> int:
    """Return 0 when the runner heartbeat is fresh and every mailbox worker is running and healthy."""
    path = Path(
        health_path
        or os.environ.get("DOKIMASIA_RUNNER_HEALTH", "").strip()
        or DEFAULT_HEALTH_PATH
    )
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return 1
    if not isinstance(data, dict):
        return 1
    heartbeat = data.get("heartbeat")
    mailboxes = data.get("mailboxes")
    if not isinstance(heartbeat, (int, float)) or not isinstance(mailboxes, dict) or not mailboxes:
        return 1
    current = time.time() if now is None else float(now)
    if current - float(heartbeat) > max_age or float(heartbeat) > current + 60.0:
        return 1
    for entry in mailboxes.values():
        if not isinstance(entry, dict) or not entry.get("running"):
            return 1
        if check_pid and not _pid_alive(entry.get("pid")):
            return 1
        mb_health_path = str(entry.get("health_path") or "").strip()
        if mb_health_path:
            try:
                mb_data = json.loads(Path(mb_health_path).read_text(encoding="utf-8"))
            except (OSError, ValueError):
                mb_data = None
            started_at = entry.get("started_at")
            has_started = (
                isinstance(started_at, (int, float))
                and not isinstance(started_at, bool)
                and float(started_at) > 0
            )
            past_grace = has_started and (current - float(started_at)) > WORKER_STARTUP_GRACE_S
            if not isinstance(mb_data, dict):
                if past_grace:
                    return 1
                continue
            try:
                consec_err = int(mb_data.get("consecutive_errors") or 0)
            except (TypeError, ValueError):
                consec_err = 0
            last_error_at = mb_data.get("last_error_at")
            stale_prev_err = (
                has_started
                and isinstance(last_error_at, (int, float))
                and not isinstance(last_error_at, bool)
                and 0 < float(last_error_at) < float(started_at)
            )
            if consec_err >= MAX_CONSECUTIVE_CYCLE_ERRORS and not stale_prev_err:
                return 1
            last_poll = mb_data.get("last_poll")
            if isinstance(last_poll, (int, float)) and not isinstance(last_poll, bool):
                if float(last_poll) > current + 60.0:
                    return 1
                max_poll_age = float(entry.get("max_poll_age") or 1800.0)
                if past_grace and (float(last_poll) <= 0 or (current - float(last_poll)) > max_poll_age):
                    return 1
            elif past_grace:
                return 1
    return 0


class Runner:
    """Supervises one `dokimasia.main` subprocess per configured mailbox."""

    def __init__(
        self,
        mailboxes: list[tuple[str, Path]],
        *,
        instance_path: Path | None = None,
        once: bool = False,
        dry_run: bool = False,
        restart_delay: float = DEFAULT_RESTART_DELAY_S,
        max_restart_delay: float = MAX_RESTART_DELAY_S,
        health_path: Path | None = None,
        env: Mapping[str, str] | None = None,
        spawn: Callable[..., subprocess.Popen] = subprocess.Popen,
        clock: Callable[[], float] = time.time,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        if not mailboxes:
            raise ValueError("Runner requires at least one mailbox")
        self.mailboxes = list(mailboxes)
        self.instance_path = instance_path
        self.once = bool(once)
        self.dry_run = bool(dry_run)
        self.restart_delay = max(0.1, float(restart_delay))
        self.max_restart_delay = max(self.restart_delay, float(max_restart_delay))
        self.health_path = health_path or Path(
            os.environ.get("DOKIMASIA_RUNNER_HEALTH", "").strip() or DEFAULT_HEALTH_PATH
        )
        self._base_env = dict(os.environ if env is None else env)
        self._spawn = spawn
        self._clock = clock
        self._sleep = sleep
        self._stop = False
        self._workers: dict[str, dict] = {}
        instance_data = {}
        if instance_path and instance_path.is_file():
            with instance_path.open("rb") as stream:
                instance_data = tomllib.load(stream)
        shared = service_env.references(instance_data.get("web_search", {}))
        # Preserve the legacy DEEPINFRA_API_KEY fallback for tactic_memory.resolve_embed_key()
        # when tactic memory is enabled and no dedicated relation embedding key is set.
        tactic_enabled = bool((instance_data.get("features") or {}).get("tactic_memory", True))
        if (tactic_enabled
                and not str(self._base_env.get("DOKIMASIA_RELATION_LIVE_KEY", "")).strip()
                and not str(self._base_env.get("DOKIMASIA_RELATION_CORPUS_KEY", "")).strip()
                and str(self._base_env.get("DEEPINFRA_API_KEY", "")).strip()):
            shared.add("DEEPINFRA_API_KEY")
        self._mailbox_names = {}
        self._private_names = set(service_env.DEFAULT_MAILBOX_KEYS)
        for label, cfg_path in self.mailboxes:
            if label in self._workers:
                raise ValueError(f"duplicate mailbox label {label!r}")
            mb_health_path, max_poll_age = _read_mailbox_health_meta(cfg_path)
            entry = instance_data.get("mailboxes", {}).get(label, {})
            names = service_env.mailbox_names(cfg_path, entry)
            self._mailbox_names[label] = names | shared
            self._private_names.update(names)
            self._workers[label] = {
                "config": cfg_path,
                "health_path": mb_health_path,
                "max_poll_age": max_poll_age,
                "proc": None,
                "started_at": 0.0,
                "next_start": 0.0,
                "failures": 0,
                "restarts": 0,
                "last_rc": None,
            }

    def child_command(self, cfg_path: Path) -> list[str]:
        cmd = [sys.executable, "-m", "dokimasia.main", "--config", str(cfg_path)]
        if self.once:
            cmd.append("--once")
        if self.dry_run:
            cmd.append("--dry-run")
        return cmd

    def child_env(self, label: str) -> dict[str, str]:
        env = dict(self._base_env)
        for key in self._private_names - self._mailbox_names[label]:
            env.pop(key, None)
        env["DOKIMASIA_USER"] = label
        env["DOKIMASIA_MAILBOX_LABEL"] = label
        if self.instance_path is not None:
            env[_instance.INSTANCE_CONFIG_ENV] = str(self.instance_path)
        resolved = service_env.resolve_role_dsn_from_env("worker", env, include_fallback=False)
        if resolved:
            env["DOKIMASIA_DSN"] = resolved
        elif str(env.get("DOKIMASIA_DSN", "")).strip():
            service_env.assert_non_owner_dsn(env["DOKIMASIA_DSN"], role="worker", env=env)
        for key in (
            "PGUSER",
            "PGPASSWORD",
            "POSTGRES_PASSWORD",
            "DOKIMASIA_WORKER_PGPASSWORD",
            "DOKIMASIA_WORKER_DSN",
            "DOKIMASIA_PG_DSN",
            "DOKIMASIA_BACKUP_PGPASSWORD",
            "DOKIMASIA_BACKUP_DSN",
            "DOKIMASIA_RECOVERY_PGPASSWORD",
            "DOKIMASIA_RECOVERY_DSN",
        ):
            env.pop(key, None)
        return env

    def request_stop(self, *_args) -> None:
        self._stop = True

    def _start_worker(self, label: str, now: float) -> None:
        state = self._workers[label]
        cmd = self.child_command(state["config"])
        env = self.child_env(label)
        proc = self._spawn(cmd, env=env)
        state["proc"] = proc
        state["started_at"] = now
        state["next_start"] = 0.0
        log.info("started mailbox=%s pid=%s", label, getattr(proc, "pid", "?"))

    def _terminate_all(self) -> None:
        alive = []
        for label, state in self._workers.items():
            proc = state["proc"]
            if proc is not None and proc.poll() is None:
                log.info("stopping mailbox=%s pid=%s", label, getattr(proc, "pid", "?"))
                try:
                    proc.terminate()
                except OSError:
                    pass
                alive.append((label, proc))
        deadline = self._clock() + SHUTDOWN_GRACE_S
        while alive and self._clock() < deadline:
            still = []
            for label, proc in alive:
                if proc.poll() is None:
                    still.append((label, proc))
            alive = still
            if alive:
                self._sleep(0.1)
        for label, proc in alive:
            log.warning("killing unresponsive mailbox=%s pid=%s", label, getattr(proc, "pid", "?"))
            try:
                proc.kill()
                proc.wait(timeout=5)
            except Exception:
                pass

    def _write_heartbeat(self, now: float) -> None:
        snapshot = {}
        for label, state in self._workers.items():
            proc = state["proc"]
            running = proc is not None and proc.poll() is None
            entry = {
                "pid": getattr(proc, "pid", None) if running else None,
                "running": running,
                "restarts": state["restarts"],
                "last_rc": state["last_rc"],
                "started_at": state["started_at"],
            }
            if state["health_path"]:
                entry["health_path"] = state["health_path"]
                entry["max_poll_age"] = state["max_poll_age"]
            snapshot[label] = entry
        try:
            _atomic_write_json(self.health_path, {"heartbeat": now, "mailboxes": snapshot})
        except OSError as exc:
            log.warning("unable to write runner health file: %s", type(exc).__name__)

    def run_once(self) -> int:
        now = self._clock()
        for label in self._workers:
            self._start_worker(label, now)
        failed = False
        try:
            for label, state in self._workers.items():
                proc = state["proc"]
                rc = proc.wait()
                state["last_rc"] = rc
                state["proc"] = None
                if rc != 0:
                    log.error("mailbox=%s exited with rc=%s", label, rc)
                    failed = True
        except KeyboardInterrupt:
            self._terminate_all()
            return 130
        return 1 if failed else 0

    def run_forever(self, *, install_signals: bool = True) -> int:
        if install_signals:
            signal.signal(signal.SIGTERM, self.request_stop)
            signal.signal(signal.SIGINT, self.request_stop)
        last_hb = 0.0
        while not self._stop:
            now = self._clock()
            dirty = False
            for label, state in self._workers.items():
                proc = state["proc"]
                if proc is not None:
                    rc = proc.poll()
                    if rc is not None:
                        uptime = max(0.0, now - state["started_at"])
                        state["proc"] = None
                        state["last_rc"] = rc
                        state["restarts"] += 1
                        if uptime >= HEALTHY_UPTIME_RESET_S:
                            state["failures"] = 1
                        else:
                            state["failures"] += 1
                        delay = min(
                            self.restart_delay * (2 ** max(0, state["failures"] - 1)),
                            self.max_restart_delay,
                        )
                        state["next_start"] = now + delay
                        log.warning(
                            "mailbox=%s exited rc=%s uptime=%.1fs; restarting in %.1fs",
                            label, rc, uptime, delay,
                        )
                        dirty = True
                elif now >= state["next_start"]:
                    self._start_worker(label, now)
                    dirty = True
            if dirty or (now - last_hb) >= HEARTBEAT_INTERVAL_S:
                self._write_heartbeat(now)
                last_hb = now
            if not self._stop:
                self._sleep(0.5)
        self._terminate_all()
        self._write_heartbeat(self._clock())
        return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Dokimasia multi-mailbox subprocess runner (1 isolated writer per mailbox)"
    )
    parser.add_argument(
        "--instance",
        default="",
        help=f"path to instance.toml (defaults to {_instance.INSTANCE_CONFIG_ENV})",
    )
    parser.add_argument(
        "--mailboxes-dir",
        default="",
        help="directory containing per-mailbox *.toml configs (defaults to DOKIMASIA_MAILBOXES_DIR)",
    )
    parser.add_argument(
        "--mailbox",
        default="",
        help="run only this single configured mailbox label (defaults to DOKIMASIA_MAILBOX_LABEL)",
    )
    parser.add_argument("--once", action="store_true", help="run one cycle per mailbox and exit")
    parser.add_argument("--dry-run", action="store_true", help="pass --dry-run to every mailbox worker")
    parser.add_argument(
        "--restart-delay",
        type=float,
        default=DEFAULT_RESTART_DELAY_S,
        help="initial restart delay in seconds on worker exit",
    )
    parser.add_argument(
        "--health-file",
        default="",
        help=f"runner heartbeat JSON path (default {DEFAULT_HEALTH_PATH})",
    )
    parser.add_argument(
        "--healthcheck",
        action="store_true",
        help="verify runner heartbeat and worker liveness (exit 0 healthy, 1 unhealthy)",
    )
    args = parser.parse_args(argv)
    if args.healthcheck:
        return healthcheck(args.health_file or None)

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    try:
        mailboxes = resolve_mailboxes(
            instance_path=args.instance or None,
            mailboxes_dir=args.mailboxes_dir or None,
            mailbox_label=args.mailbox or None,
        )
    except (OSError, ValueError) as exc:
        print(f"dokimasia.runner: {exc}", file=sys.stderr)
        return 2

    inst_path = (
        Path(os.path.expanduser(args.instance)).resolve()
        if args.instance
        else (
            Path(os.path.expanduser(os.environ[_instance.INSTANCE_CONFIG_ENV])).resolve()
            if os.environ.get(_instance.INSTANCE_CONFIG_ENV, "").strip()
            else None
        )
    )
    runner = Runner(
        mailboxes,
        instance_path=inst_path,
        once=args.once,
        dry_run=args.dry_run,
        restart_delay=args.restart_delay,
        health_path=Path(args.health_file) if args.health_file else None,
    )
    return runner.run_once() if args.once else runner.run_forever()


if __name__ == "__main__":
    raise SystemExit(main())
