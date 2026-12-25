"""Verified host upgrade helper for transitioning Dokimasia to Compose Schema 2.

Runnable both from a verified Git checkout (`python3 scripts/dokimasia-upgrade-host.py`)
and directly from a digest-pinned image for non-Git installs:

    docker run --rm -v "$PWD:/host-install" -w /host-install \\
      --entrypoint python ghcr.io/rvleij/dokimasia@sha256:<digest> \\
      -m dokimasia.host_upgrade --plan

Guarantees:
  - Preserves custom overrides (`compose.override.yaml`, `compose.isolated.yaml`) and all
    existing `.env` credentials without overwriting them.
  - Generates ONLY missing runtime role passwords / portal secrets with `0600` permissions.
  - Quarantines legacy dumps in a separate private volume or an explicit host directory.
  - Runs `service_env.prepare()` and `service_env.validate_rendered()` before cutover.
  - Uses `--no-deps` on `migrate`, `migrate --verify`, and `migrate --verify-logins`
    whenever PostgreSQL is already running so existing PostgreSQL containers are NEVER
    recreated across differing host/container Docker Compose config hashes, while failing
    safely before application cutover if the database is unavailable.
  - In `--attested-bridge` mode, exits `76` (`custom_edits_hold`) without mutating files
    if local custom edits exist on managed Compose files.
"""
from __future__ import annotations

import argparse
from contextlib import ExitStack
from functools import partial
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import time

from . import deployed
from . import legacy_backups as _backup_job
from . import service_env as _service_env

EXIT_CUSTOM_EDITS_HOLD = 76
COMPOSE_SCHEMA_TARGET = _service_env.COMPOSE_SCHEMA_TARGET
BRIDGE_MIGRATE_RETRY_DELAY_S = 4.0

MANAGED_COMPOSE_FILES = (
    "compose.yaml",
    "deploy/compose.auto-update.yaml",
    "deploy/seccomp-app.json",
    "deploy/env/shared",
    "deploy/env/dokimasia",
    "deploy/env/egress-proxy",
    "deploy/env/worker-common",
    "deploy/env/ops",
    "deploy/env/portal",
    "deploy/env/watchdog",
    "deploy/env/status",
    "deploy/env/migrate",
    "deploy/env/postgres",
)

REQUIRED_ENV_KEY_NAMES = (
    "DOKIMASIA_WORKER_PGPASSWORD",
    "DOKIMASIA_OPS_PGPASSWORD",
    "DOKIMASIA_MONITOR_PGPASSWORD",
    "DOKIMASIA_CARDS_PGPASSWORD",
    "DOKIMASIA_BACKUP_PGPASSWORD",
    "DOKIMASIA_PORTAL_SESSION_SECRET",
    "DOKIMASIA_CARD_SECRET",
    "DOKIMASIA_EGRESS_TOKEN_WORKER",
    "DOKIMASIA_EGRESS_TOKEN_OPS",
    "DOKIMASIA_EGRESS_TOKEN_WATCHDOG",
    "DOKIMASIA_EGRESS_TOKEN_ADMIN",
)


def _default_run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    timeout: int = 300,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )


def _parse_env_keys(env_path: Path) -> set[str]:
    keys: set[str] = set()
    if not env_path.is_file() or env_path.is_symlink():
        return keys
    for line in env_path.read_text(encoding="utf-8").splitlines():
        s = line.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        k = k.strip()
        if k and v.strip():
            keys.add(k)
    return keys


def ensure_missing_env_keys(
    env_path: Path,
    *,
    required_keys: tuple[str, ...] = REQUIRED_ENV_KEY_NAMES,
) -> list[str]:
    """Generate cryptographically random values ONLY for missing env keys without touching existing values."""
    if env_path.is_symlink():
        raise ValueError("env file cannot be a symbolic link")
    existing_keys = _parse_env_keys(env_path)
    missing = [k for k in required_keys if k not in existing_keys]
    if not missing:
        if env_path.is_file() and os.name == "posix":
            os.chmod(env_path, 0o600)
        return []
    existing_text = env_path.read_text(encoding="utf-8") if env_path.is_file() else ""
    lines = [existing_text.rstrip("\n")] if existing_text.strip() else []
    lines.append("# Added by dokimasia.host_upgrade (Compose Schema 2 least-privilege roles)")
    for key in missing:
        lines.append(f"{key}={secrets.token_urlsafe(32)}")
    new_text = "\n".join(lines) + "\n"
    tmp = env_path.with_suffix(env_path.suffix + ".upgrade.tmp")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp, flags, 0o600)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, "w", encoding="utf-8")
    except Exception:
        os.close(fd)
        raise
    try:
        with fh:
            fh.write(new_text)
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(env_path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return missing


def detect_custom_managed_edits(
    install_dir: Path,
    *,
    expected_hashes: dict[str, str] | None = None,
    run_cmd=_default_run_cmd,
) -> list[str]:
    """Return managed files modified locally (protecting custom operator edits in bridge mode)."""
    modified: list[str] = []
    if expected_hashes is not None:
        for rel, want in sorted(expected_hashes.items()):
            p = install_dir / rel
            if not p.is_file():
                modified.append(rel)
                continue
            got = hashlib.sha256(p.read_bytes()).hexdigest()
            if got != want:
                modified.append(rel)
        return modified
    if (install_dir / ".git").exists():
        proc = run_cmd(["git", "status", "--porcelain", "--", *MANAGED_COMPOSE_FILES], cwd=install_dir, timeout=15)
        if proc.returncode != 0:
            return list(MANAGED_COMPOSE_FILES)
        for line in proc.stdout.splitlines():
            if len(line) >= 4:
                modified.append(line[3:].strip())
    return sorted(set(modified))


def inspect_host_layout(
    install_dir: Path,
    *,
    config_dir: Path | None = None,
    env_file: Path | None = None,
    expected_hashes: dict[str, str] | None = None,
    run_cmd=_default_run_cmd,
) -> dict:
    """Return a read-only zero-secret upgrade plan for the host install directory."""
    cfg_dir = config_dir or (install_dir / "config")
    env_path = env_file or (install_dir / ".env")
    existing_keys = _parse_env_keys(env_path)
    missing_env_keys = [k for k in REQUIRED_ENV_KEY_NAMES if k not in existing_keys]
    custom_overrides = [
        name
        for name in ("compose.override.yaml", "compose.override.yml", "compose.isolated.yaml")
        if (install_dir / name).is_file()
    ]
    managed_present = [rel for rel in MANAGED_COMPOSE_FILES if (install_dir / rel).is_file()]
    custom_edits = detect_custom_managed_edits(install_dir, expected_hashes=expected_hashes, run_cmd=run_cmd)
    return {
        "ok": True,
        "target_compose_schema": COMPOSE_SCHEMA_TARGET,
        "install_dir": str(install_dir),
        "config_dir": str(cfg_dir),
        "env_file_exists": env_path.is_file(),
        "missing_env_keys": missing_env_keys,
        "managed_files_present": len(managed_present),
        "custom_overrides_preserved": custom_overrides,
        "custom_managed_edits": custom_edits,
        "attested": (cfg_dir / "deployed.json").is_file(),
    }


def _compose_cmd(
    install_dir: Path,
    *,
    compose_files: list[str] | None = None,
    env_file: Path | None = None,
    profiles: tuple[str, ...] = (),
) -> list[str]:
    cmd = ["docker", "compose", "--project-directory", str(install_dir)]
    files = list(compose_files) if compose_files else ["compose.yaml"]
    if not compose_files and (install_dir / "compose.override.yaml").is_file():
        files.append("compose.override.yaml")
    for cf in files:
        p = Path(cf)
        cmd.extend(["-f", str(p if p.is_absolute() else (install_dir / p))])
    if env_file is not None and env_file.is_file():
        cmd.extend(["--env-file", str(env_file)])
    for prof in profiles:
        cmd.extend(["--profile", prof])
    return cmd


def is_postgres_running(base_cmd: list[str], *, cwd: Path, run_cmd=_default_run_cmd) -> bool:
    """True when an existing PostgreSQL container is already running in this Compose project."""
    proc = run_cmd([*base_cmd, "ps", "--status", "running", "--services"], cwd=cwd, timeout=20)
    if proc.returncode != 0:
        return False
    running = {ln.strip() for ln in proc.stdout.splitlines() if ln.strip()}
    return "postgres" in running


def _quarantine_ops_volume(rendered, image, cwd, run_cmd):
    """Move old dumps without exposing them to a runtime service or the trusted backup volume."""
    migrate = rendered.get("services", {}).get("migrate", {})
    mounts = [v for v in migrate.get("volumes", []) if v.get("target") == "/state-ops"]
    volumes = rendered.get("volumes", {})
    if not mounts and "dokimasia_ops_state" not in volumes:
        return []
    if len(mounts) != 1 or mounts[0].get("type") != "volume":
        raise _backup_job.BackupError("use --legacy-backup-dir for custom ops storage")
    source = (volumes.get(mounts[0]["source"]) or {}).get("name", "")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", source):
        raise _backup_job.BackupError("invalid ops volume")
    destination = source + "_legacy_untrusted"
    if any((v or {}).get("name") == destination for v in volumes.values()):
        raise _backup_job.BackupError("quarantine volume is mounted by this project")
    # Use the verified host implementation even if an older image is cached.
    # Both .19 and .20 have a UID 10001-owned /state for Docker volume copy-up.
    program = Path(_backup_job.__file__).read_text(encoding="utf-8") + """
import json
result = quarantine_legacy_backups(Path('/state-ops/backups'), Path('/state/backups-legacy-untrusted'))
if result['skipped']:
    raise BackupError('unexpected legacy backup entries')
print(json.dumps(result['moved']))
"""
    proc = run_cmd([
        "docker", "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true", "--user", "10001:10001", "--no-healthcheck",
        "--mount", f"type=volume,source={source},target=/state-ops",
        "--mount", f"type=volume,source={destination},target=/state",
        "--entrypoint", "python", image or migrate["image"], "-I", "-c", program,
    ], cwd=cwd, timeout=600)
    if proc.returncode:
        raise _backup_job.BackupError("legacy backup quarantine failed")
    moved = json.loads(proc.stdout)
    if not isinstance(moved, list) or not all(isinstance(item, str) for item in moved):
        raise _backup_job.BackupError("invalid quarantine result")
    return moved


def _stop_shared_writer(base_cmd, cwd, run_cmd):
    # Explicitly activate the disabled service for stop/ps only. A profile
    # change alone leaves a previous deployment's shared writer running.
    cmd = [*base_cmd, "--profile", "shared-disabled"]
    stopped = run_cmd([*cmd, "stop", "dokimasia"], cwd=cwd, timeout=120)
    if stopped.returncode:
        return False
    check = run_cmd([*cmd, "ps", "-q", "--status", "running", "dokimasia"], cwd=cwd, timeout=30)
    return not check.returncode and not check.stdout.strip()


def _effective_compose(root: Path, config: Path) -> tuple[Path, Path]:
    return tuple((root / resolver(root=root, config=config)).resolve()
                 for resolver in (deployed.base_compose_path, deployed.overlay_compose_path))


def restore_attested_predecessor(install_dir: Path, target_sha: str, *, run_cmd=None) -> bool:
    """Undo an updater fast-forward only before deployment and after full predecessor proof.

    Older updaters verify the predecessor *after* merging the target. Supply the
    verifier with the predecessor's tracked Compose files in a private directory
    while retaining the actual Docker fleet, mounted configs and deployment record.
    The calling updater verifies again against the real checkout on return.
    """
    run_cmd = run_cmd or _default_run_cmd
    root = install_dir.resolve()
    if (not deployed.COMMIT.fullmatch(target_sha) or
            Path(os.environ.get("DOKIMASIA_WATCH_ROOT") or "/").resolve() != root):
        return False

    def git(*args):
        proc = run_cmd(["git", "-c", f"safe.directory={root}", *args], cwd=root, timeout=30)
        proc.check_returncode()
        return proc.stdout

    try:
        config = Path(os.environ["DOKIMASIA_CONFIG_DIR"]).resolve()
        record_path = config / "deployed.json"
        record = record_path.read_bytes()
        old = json.loads(record)["commit"]
        if not deployed.COMMIT.fullmatch(old) or old == target_sha:
            return False

        def unchanged():
            return (git("rev-parse", "--abbrev-ref", "HEAD").strip() == "main"
                    and git("rev-parse", "HEAD", "ORIG_HEAD").splitlines() == [target_sha, old]
                    and not git("status", "--porcelain", "--untracked-files=no")
                    and record_path.read_bytes() == record)

        if not unchanged():
            return False
        git("merge-base", "--is-ancestor", old, target_sha)
        with tempfile.TemporaryDirectory(prefix="dokimasia-verify-") as tmp:
            env = {**os.environ, "DOKIMASIA_WATCH_ROOT": tmp, "DOKIMASIA_CONFIG_DIR": str(config)}
            paths = _effective_compose(root, config)
            originals = {path: path.read_bytes() for path in paths}
            for key, path in zip(("DOKIMASIA_COMPOSE_BASE", "DOKIMASIA_COMPOSE_OVERLAY"), paths):
                if not path.is_relative_to(root):
                    env[key] = str(path)
                    continue
                rel = path.relative_to(root)
                proof = Path(tmp) / rel
                proof.parent.mkdir(parents=True, exist_ok=True)
                if git("ls-tree", old, "--", str(rel)):
                    proof.write_text(git("cat-file", "blob", f"{old}:{rel}"), encoding="utf-8")
                elif not git("ls-tree", target_sha, "--", str(rel)):
                    # Preserve the actual site's untracked overlay, never a default.
                    proof.write_bytes(originals[path])
                else:
                    return False
                env[key] = str(proof)
            verify = run_cmd([sys.executable, str(root / "scripts/dokimasia-deploy.py"), "verify"],
                             cwd=root, env=env, timeout=60)
            if (verify.returncode or not unchanged() or paths != _effective_compose(root, config)
                    or any(path.read_bytes() != content for path, content in originals.items())):
                return False
            git("reset", "--keep", old)
            return True
    except (OSError, KeyError, ValueError, TypeError, RuntimeError, subprocess.SubprocessError):
        return False


def run_host_upgrade(
    install_dir: Path,
    *,
    mode: str = "plan",
    config_dir: Path | None = None,
    env_file: Path | None = None,
    compose_files: list[str] | None = None,
    profiles: tuple[str, ...] = (),
    legacy_backup_dir: Path | None = None,
    expected_hashes: dict[str, str] | None = None,
    commit: str = "",
    target_sha: str = "",
    tag: str = "",
    extractor_tag: str = "",
    run_cmd=None,
) -> tuple[int, dict]:
    """Execute `--plan`, `--apply`, or `--attested-bridge` transition to Compose Schema 2.

    Note: `--plan` runs cleanly inside the socketless runtime image; `--apply` and
    `--attested-bridge` invoke `docker compose` / `dokimasia-deploy.py` and therefore
    require host Python (or the attested operator image).
    """
    run_cmd = _default_run_cmd if run_cmd is None else run_cmd
    install_dir = install_dir.resolve()
    if mode == "attested-bridge":
        config_dir = config_dir or Path(os.environ.get("DOKIMASIA_CONFIG_DIR") or "config")
        env_file = env_file or Path(os.environ.get("DOKIMASIA_ENV_FILE") or ".env")
        config_dir, env_file = install_dir / config_dir, install_dir / env_file
    cfg_dir = (config_dir or (install_dir / "config")).resolve()
    env_path = (env_file or (install_dir / ".env")).absolute()
    plan = inspect_host_layout(
        install_dir,
        config_dir=cfg_dir,
        env_file=env_path,
        expected_hashes=expected_hashes,
        run_cmd=run_cmd,
    )
    if mode == "plan":
        return 0, plan

    if mode == "attested-bridge":
        effective_sha = (target_sha or commit).strip()
        deploy_env = {**os.environ, "DOKIMASIA_COMPOSE_SCHEMA": str(COMPOSE_SCHEMA_TARGET),
                      "DOKIMASIA_CONFIG_DIR": str(cfg_dir), "DOKIMASIA_WATCH_ROOT": str(install_dir),
                      "DOKIMASIA_ENV_FILE": str(env_path)}
        try:
            rc, bridge_summary, bridge_env = _prepare_bridge(
                install_dir, cfg_dir, env_path, plan, compose_files, profiles, legacy_backup_dir,
                effective_sha, tag.strip(), deploy_env, run_cmd,
            )
        except (OSError, KeyError, TypeError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            rc, bridge_summary, bridge_env = 1, {
                "ok": False, "code": "attested_preflight_failed",
                "error": f"Attested bridge preflight failed ({type(exc).__name__}).",
            }, None
        if rc:
            if os.environ.get("DOKIMASIA_BRIDGE_MODE") == "1":
                bridge_summary["predecessor_restored"] = restore_attested_predecessor(
                    install_dir, effective_sha, run_cmd=run_cmd)
            return rc, bridge_summary

        # Deployment may change running services. Never use preflight recovery past this point.
        # 4b. Deploy attested tag (+ optional extractor tag), run socketless migrate, verify & integrity check.
        deploy_script = str(install_dir / "scripts" / "dokimasia-deploy.py")
        deploy_cmd = [sys.executable, deploy_script, "deploy", "--tag", tag.strip()]
        if extractor_tag.strip():
            deploy_cmd.extend(["--extractor-tag", extractor_tag.strip()])
        dep_proc = run_cmd(deploy_cmd, cwd=install_dir, env=deploy_env, timeout=900)
        if dep_proc.returncode != 0:
            return 1, {"ok": False, "code": "attested_deploy_failed", "error": f"deploy failed (rc={dep_proc.returncode})"}

        mig_cmd = [sys.executable, deploy_script, "migrate", "--commit", effective_sha]
        mig_proc = run_cmd(mig_cmd, cwd=install_dir, env=bridge_env, timeout=240)
        if mig_proc.returncode not in (0, 75):
            if BRIDGE_MIGRATE_RETRY_DELAY_S > 0:
                time.sleep(BRIDGE_MIGRATE_RETRY_DELAY_S)
            mig_proc = run_cmd(mig_cmd, cwd=install_dir, env=bridge_env, timeout=240)
        if mig_proc.returncode != 0:
            return 1, {"ok": False, "code": "attested_migrate_failed", "error": f"migrate failed (rc={mig_proc.returncode})"}

        ver_proc = run_cmd([sys.executable, deploy_script, "verify"], cwd=install_dir, env=deploy_env, timeout=120)
        if ver_proc.returncode != 0:
            return 1, {"ok": False, "code": "attested_verify_failed", "error": f"verify failed (rc={ver_proc.returncode})"}

        integ_proc = run_cmd(
            [sys.executable, "-m", "dokimasia.integrity", "check", "--dry-run"],
            cwd=install_dir,
            env=deploy_env,
            timeout=120,
        )
        if integ_proc.returncode != 0:
            return 1, {"ok": False, "code": "attested_integrity_failed", "error": f"integrity check failed (rc={integ_proc.returncode})"}

        return 0, {
            "ok": True,
            "mode": mode,
            "target_compose_schema": COMPOSE_SCHEMA_TARGET,
            "target_sha": effective_sha,
            "tag": tag.strip(),
            "extractor_tag": extractor_tag.strip(),
            "backup_name": bridge_summary["backup_name"],
            "added_env_keys": bridge_summary["added_env_keys"],
            "quarantined_legacy_backups": bridge_summary["quarantined_legacy_backups"],
        }

    if config_dir is not None:
        run_cmd = partial(run_cmd, env={**os.environ, "DOKIMASIA_CONFIG_DIR": str(cfg_dir)})
    rc, prep_summary, prep_ctx = _prepare_upgrade(
        install_dir, cfg_dir, env_path, plan, compose_files, profiles, legacy_backup_dir, run_cmd,
    )
    if rc:
        return rc, prep_summary
    base_cmd, services = prep_ctx["base_cmd"], prep_ctx["rendered"]["services"]
    isolated = prep_ctx["isolated"]
    # 4. Run one-shot migrate with `--no-deps` whenever PostgreSQL is already running so
    # existing PostgreSQL is NEVER unnecessarily recreated across differing Compose versions.
    # If PostgreSQL is unavailable/unhealthy during an existing-stack upgrade, migrate fails
    # safely BEFORE application cutover (`up -d`).
    pg_running = is_postgres_running(base_cmd, cwd=install_dir, run_cmd=run_cmd)
    mig_flags = ["run", "--rm", "--no-deps"] if pg_running else ["run", "--rm"]
    mig_env_args = ["-e", f"DOKIMASIA_COMPOSE_SCHEMA={COMPOSE_SCHEMA_TARGET}"]
    effective_commit = (commit or target_sha).strip()
    if effective_commit:
        mig_env_args.extend(["-e", f"DOKIMASIA_MIGRATE_COMMIT={effective_commit}"])

    mig_proc = run_cmd([*base_cmd, *mig_flags, *mig_env_args, "migrate"], cwd=install_dir, timeout=240)
    if mig_proc.returncode != 0:
        return 1, {
            "ok": False,
            "code": "migrate_failed",
            "postgres_existing": pg_running,
            "used_no_deps": pg_running,
            "error": f"migrate failed (rc={mig_proc.returncode}); application cutover aborted",
        }

    # Verify applied migrations and runtime non-owner logins using `--no-deps` on existing PG.
    ver_proc = run_cmd([*base_cmd, "run", "--rm", "--no-deps", "migrate", "--verify"], cwd=install_dir, timeout=60)
    if ver_proc.returncode != 0:
        return 1, {"ok": False, "code": "migrate_verify_failed", "error": "migrate --verify failed"}

    login_proc = run_cmd([*base_cmd, "run", "--rm", "--no-deps", "migrate", "--verify-logins"], cwd=install_dir, timeout=60)
    if login_proc.returncode != 0:
        return 1, {"ok": False, "code": "verify_logins_failed", "error": "migrate --verify-logins failed"}

    if isolated and not _stop_shared_writer(base_cmd, install_dir, run_cmd):
        return 1, {"ok": False, "code": "shared_worker_still_running"}

    # 5. Cut over services to Compose Schema 2 (without touching existing postgres if already up).
    services_to_start = sorted(
        svc for svc in services if svc not in ("migrate", "postgres")
    )
    up_cmd = (
        [*base_cmd, "up", "-d", "--no-deps", *services_to_start]
        if (pg_running and services_to_start)
        else [*base_cmd, "up", "-d"]
    )
    up_proc = run_cmd(up_cmd, cwd=install_dir, timeout=600)
    if up_proc.returncode != 0:
        return 1, {"ok": False, "code": "compose_up_failed", "error": "docker compose up -d failed"}

    return 0, {
        "ok": True,
        "mode": mode,
        "target_compose_schema": COMPOSE_SCHEMA_TARGET,
        "added_env_keys": prep_summary["added_env_keys"],
        "quarantined_legacy_backups": prep_summary["quarantined_legacy_backups"],
        "postgres_existing": pg_running,
        "used_no_deps": pg_running,
        "services_started": services_to_start,
    }


def _prepare_upgrade(install_dir, cfg_dir, env_path, plan, compose_files, profiles,
                     legacy_backup_dir, run_cmd, *, tag="", effective_sha=""):
    bridge = bool(effective_sha)
    # 1. Generate missing least-privilege DB / portal env values without overwriting existing ones.
    added_keys = ensure_missing_env_keys(env_path)

    # 2. Prepare host service env projections & verify rendered Compose config BEFORE cutover.
    if (cfg_dir / "instance.toml").is_file():
        _service_env.prepare(cfg_dir, env_file=env_path)

    base_cmd = _compose_cmd(install_dir, compose_files=compose_files, env_file=env_path, profiles=profiles)
    if bridge:
        base_cmd.extend(["--project-name", "dokimasia"])
    cfg_proc = run_cmd([*base_cmd, "config", "--format", "json"], cwd=install_dir, timeout=60)
    if cfg_proc.returncode != 0:
        return 1, {"ok": False, "code": "compose_config_failed", "error": "docker compose config failed"}, None
    rendered = json.loads(cfg_proc.stdout)
    if bridge:
        try:
            deployed.validate_attested_services(rendered["services"])
        except (KeyError, ValueError):
            return EXIT_CUSTOM_EDITS_HOLD, {
                "ok": False, "code": "attested_services_hold",
                "error": "The effective Compose services do not match the attested fleet and migration schema.",
            }, None
    if (cfg_dir / "instance.toml").is_file():
        _service_env.validate_rendered(cfg_dir, rendered, env_file=env_path)

    services = rendered["services"]
    isolated = any((svc.get("environment") or {}).get("DOKIMASIA_MAILBOX_LABEL")
                   for svc in services.values())
    if not isolated and "compose.isolated.yaml" in plan["custom_overrides_preserved"]:
        return 1, {"ok": False, "code": "isolated_overlay_omitted",
                   "error": "Include -f compose.yaml -f compose.isolated.yaml and your other overrides."}, None
    if isolated:
        verify = services.get("migrate", {}).get("environment", {}).get("DOKIMASIA_VERIFY_MAILBOX_ROLES")
        if verify != "1" or "dokimasia" in services or bridge:
            return 1, {"ok": False, "code": "regenerate_isolated_overlay",
                       "error": "Regenerate the isolation overlay and use the explicit Compose cutover."}, None

    backup_name = ""
    if bridge:
        # Finish read-only checks and backup before quarantine or host file writes.
        try:
            from . import auto_update as _auto_update

            au_cfg = _auto_update.resolve_config()
            cand_mig = _auto_update._highest_migration_in_git(install_dir, effective_sha)
            backup_name, _db_ver = _auto_update.backup_database_if_migrating(
                candidate_max_version=cand_mig,
                target_sha=effective_sha,
                cfg=au_cfg,
                backup_image=tag.strip(),
                rendered=rendered,
                compose_project=rendered.get("name") or "dokimasia",
            )
        except Exception as exc:
            return 1, {
                "ok": False,
                "code": "attested_bridge_backup_failed",
                "error": f"pre-migration backup failed ({type(exc).__name__})",
            }, None

    # 3. Quarantine before any schema change. Custom bind mounts require the host path.
    try:
        if legacy_backup_dir is None:
            quarantined = _quarantine_ops_volume(
                rendered, tag, install_dir, run_cmd)
        else:
            if not legacy_backup_dir.is_dir():
                raise _backup_job.BackupError("legacy directory unavailable")
            q_result = _backup_job.quarantine_legacy_backups(legacy_backup_dir, install_dir / "backups-legacy-untrusted")
            if q_result["skipped"]:
                raise _backup_job.BackupError("unexpected legacy backup entries")
            quarantined = q_result["moved"]
    except (OSError, KeyError, ValueError, _backup_job.BackupError, subprocess.TimeoutExpired):
        return 1, {"ok": False, "code": "legacy_quarantine_failed",
                   "error": "Check the ops volume or supply --legacy-backup-dir for custom storage."}, None

    summary = {
        "backup_name": backup_name,
        "added_env_keys": added_keys,
        "quarantined_legacy_backups": quarantined,
    }
    context = {
        "base_cmd": base_cmd,
        "rendered": rendered,
        "isolated": isolated,
    }
    return 0, summary, context


_BRIDGE_MANIFESTS = (".egress-allowlist.json", ".ops-manifest.json", ".portal-manifest.json")


def _save_bridge_projections(rollback: ExitStack, config: Path, staged: Path, saved: Path) -> None:
    """Keep prior files on their own filesystem until publishing the host .env succeeds.

    prepare() changes modes in place or atomically replaces generated files. Hard
    links preserve the previous inodes, ownership and mount targets for rollback.
    Never overwrite unrelated or concurrently changed files while unwinding.
    """
    def restore_file(path, prior, mode, generated):
        if path.parent.is_symlink() or path.is_symlink() or not path.is_file():
            return
        if prior.exists() and path.samefile(prior):
            if stat.S_IMODE(path.stat().st_mode) != mode:
                path.chmod(mode)
        elif path.read_bytes() == generated:
            if prior.exists():
                os.replace(prior, path)
            else:
                path.unlink()

    def restore_directory(path, mode):
        if path.is_symlink() or not path.is_dir():
            return
        if mode is None:
            if not any(path.iterdir()):
                path.rmdir()
        elif stat.S_IMODE(path.stat().st_mode) != mode:
            path.chmod(mode)

    for directory in (config, config / ".service-env"):
        if directory.is_symlink():
            raise ValueError("unsafe projection directory")
        mode = stat.S_IMODE(directory.stat().st_mode) if directory.exists() else None
        rollback.callback(restore_directory, directory, mode)
    files = [staged / name for name in _BRIDGE_MANIFESTS]
    files.extend((staged / ".service-env").iterdir())
    for i, generated in enumerate(files):
        path = config / generated.relative_to(staged)
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError("unsafe projection file")
        prior = saved / str(i)
        mode = None
        if path.exists():
            mode = stat.S_IMODE(path.stat().st_mode)
            os.link(path, prior, follow_symlinks=False)
        rollback.callback(restore_file, path, prior, mode, generated.read_bytes())


def _prepare_bridge(install_dir, cfg_dir, env_path, plan, compose_files, profiles,
                    legacy_backup_dir, effective_sha, tag, deploy_env, run_cmd):
    if plan["custom_managed_edits"]:
        return EXIT_CUSTOM_EDITS_HOLD, {
            "ok": False, "code": "custom_edits_hold",
            "custom_managed_edits": plan["custom_managed_edits"],
            "error": "Refusing automatic attested bridge because managed Compose files have custom local edits.",
        }, None
    if not effective_sha or not tag:
        return 1, {
            "ok": False, "code": "attested_bridge_missing_args",
            "error": "--attested-bridge requires --target-sha and --tag",
        }, None

    # The installed updater may predate the canonical-path guard. Check the
    # paths the deployed CLI actually uses, including private config fallbacks.
    expected = (install_dir / deployed.BASE, install_dir / deployed.OVERLAY)
    requested = tuple((install_dir / p).resolve() for p in compose_files) if compose_files else expected
    if (requested != expected or _effective_compose(install_dir, cfg_dir) != expected
            or not all(p.is_file() for p in expected)
            or env_path.is_symlink() or profiles):
        return EXIT_CUSTOM_EDITS_HOLD, {
            "ok": False, "code": "attested_layout_hold",
            "error": "Automatic bridging requires the managed base, attachment overlay and .env layout.",
        }, None

    # Keep generated passwords and projections private until the database backup
    # and migration environment checks pass. Never replace a concurrent edit.
    original = env_path.read_bytes() if env_path.exists() else None
    with tempfile.TemporaryDirectory(dir=env_path.parent, prefix=".bridge-") as tmp:
        staged_env = Path(tmp) / ".env"
        if original is not None:
            staged_env.write_bytes(original)
        staged_cfg = Path(tmp) / "config"
        staged_cfg.mkdir()
        if cfg_dir.is_dir():
            for child in cfg_dir.iterdir():
                if child.name not in (".service-env", *_BRIDGE_MANIFESTS):
                    (staged_cfg / child.name).symlink_to(child)
        stage_env = {**deploy_env, "DOKIMASIA_CONFIG_DIR": str(staged_cfg), "DOKIMASIA_ENV_FILE": str(staged_env)}
        rc, summary, context = _prepare_upgrade(
            install_dir, staged_cfg, staged_env, plan, list(expected), profiles, legacy_backup_dir,
            partial(run_cmd, env=stage_env), tag=tag, effective_sha=effective_sha,
        )
        if rc:
            return rc, summary, None
        rendered = context["rendered"]
        migration_env = _service_env.migration_job_environment(deploy_env, rendered)
        def env_changed():
            return env_path.is_symlink() or (env_path.read_bytes() if env_path.exists() else None) != original

        hold = {"ok": False, "code": "custom_edits_hold", "error": "Host .env changed during preflight."}
        if env_changed():
            return EXIT_CUSTOM_EDITS_HOLD, hold, None
        with ExitStack() as cleanup, ExitStack() as rollback:
            if (staged_cfg / ".service-env").is_dir():
                saved = cleanup.enter_context(tempfile.TemporaryDirectory(dir=cfg_dir, prefix=".bridge-save-"))
                _save_bridge_projections(rollback, cfg_dir, staged_cfg, Path(saved))
                _service_env.prepare(cfg_dir, env_file=staged_env)
                _service_env.validate_rendered(cfg_dir, rendered, env_file=staged_env)
            if env_changed():
                return EXIT_CUSTOM_EDITS_HOLD, hold, None
            staged_env.replace(env_path)
            rollback.pop_all()
        return 0, {
            "backup_name": summary["backup_name"],
            "added_env_keys": summary["added_env_keys"],
            "quarantined_legacy_backups": summary["quarantined_legacy_backups"],
        }, migration_env


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Verified Dokimasia Compose Schema 2 host upgrade helper.")
    ap.add_argument("--install-dir", type=Path, default=Path.cwd(), help="Dokimasia host install directory")
    ap.add_argument("--config-dir", type=Path, default=None, help="Config directory (default: <install-dir>/config)")
    ap.add_argument("--env-file", type=Path, default=None, help="Host .env file (default: <install-dir>/.env)")
    ap.add_argument("-f", "--compose-file", action="append", default=None, help="Compose file(s) to include")
    ap.add_argument("--profile", action="append", default=[], help="Compose profile(s) to enable")
    ap.add_argument("--legacy-backup-dir", type=Path, default=None, help="Optional legacy /state-ops/backups path to quarantine")
    ap.add_argument("--commit", default="", help="Optional commit/tag recorded in schema_migration")
    ap.add_argument("--target-sha", default="", help="Target Git commit SHA (passed by attested bridge)")
    ap.add_argument("--tag", default="", help="Pulled attested image tag (passed by attested bridge)")
    ap.add_argument("--extractor-tag", default="", help="Optional pulled attested extractor tag (passed by attested bridge)")
    mode_grp = ap.add_mutually_exclusive_group()
    mode_grp.add_argument("--plan", action="store_true", help="Inspect host layout and print upgrade plan without mutating")
    mode_grp.add_argument("--apply", action="store_true", help="Apply verified host transition to Compose Schema 2")
    mode_grp.add_argument(
        "--attested-bridge",
        action="store_true",
        help="Attested bridge mode (fails closed with exit 76 if managed Compose files have local custom edits)",
    )
    args = ap.parse_args(argv)

    mode = "apply" if args.apply else ("attested-bridge" if args.attested_bridge else "plan")
    rc, result = run_host_upgrade(
        args.install_dir,
        mode=mode,
        config_dir=args.config_dir,
        env_file=args.env_file,
        compose_files=args.compose_file,
        profiles=tuple(args.profile or ()),
        legacy_backup_dir=args.legacy_backup_dir,
        commit=args.commit,
        target_sha=args.target_sha,
        tag=args.tag,
        extractor_tag=args.extractor_tag,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
