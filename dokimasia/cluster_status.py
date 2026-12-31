"""Read-only runtime version, stack container inspection, and portal status helpers.

Security boundaries:
- ``collect_docker_stack`` is called ONLY by ``scripts/dokimasia_status.py`` (which already
  holds read-only Docker socket access in the opt-in operator profile). The portal
  (``dokimasia-cards``) NEVER invokes Docker or accesses ``/var/run/docker.sock``.
- Only non-secret operational metadata is ever extracted (container name, service, state,
  health, exit code, restart count, started_at, image tag, OCI version/revision, attestation
  flag). Environment variables, bind paths, command arguments, and logs are never returned.
- ``fetch_status_service`` enforces a strict SSRF allowlist (loopback or internal
  ``status`` / ``dokimasia-status`` service over plain HTTP, proxies disabled, redirects
  disabled, bounded body).
"""
from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

import dokimasia as _dokimasia
from . import instance as _instance
from . import integrity as _integrity

DOKIMASIA_VERSION = _dokimasia.__version__

ALLOWED_STATUS_HOSTS = frozenset({"127.0.0.1", "::1", "localhost", "status", "dokimasia-status"})
# Prefer 127.0.0.1 first: instant ECONNREFUSED in bridge mode, zero DNS/MagicDNS lookup in host-network mode.
DEFAULT_STATUS_CANDIDATES = ("http://127.0.0.1:8794", "http://status:8794")
MAX_STATUS_RESPONSE_BYTES = 262_144
DEFAULT_STATUS_TIMEOUT_S = 1.5
AUTO_UPDATE_DEGRADED_STATUSES = frozenset({"misconfigured", "failed", "blocked", "action_required"})
_CONTAINER_ID_RE = re.compile(r"^[0-9a-f]{12,64}\Z")
_SERVICE_ORDER = {
    "dokimasia": 10,
    "portal": 30,
    "cards": 30,
    "ops": 40,
    "admin": 45,
    "watchdog": 50,
    "status": 60,
    "attachment-extractor": 70,
    "postgres": 80,
    "migrate": 85,
}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirects disabled", headers, fp)


# Explicitly disable ProxyHandler so HTTP_PROXY/http_proxy in .env can never hijack local status probes.
_NO_REDIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _finite_number(value) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    f = float(value)
    return f if math.isfinite(f) else None


def display_version(version: str | None = None) -> str:
    raw = str(version or DOKIMASIA_VERSION).strip()
    if not raw:
        return "v0.0.0"
    return raw if raw.startswith("v") else f"v{raw}"


def is_completed_oneshot(container: dict) -> bool:
    """True for one-shot init containers (e.g. `migrate`) that exited cleanly with exit code 0."""
    svc = str(container.get("service") or "").strip().lower()
    exit_code = container.get("exit_code")
    return (
        svc == "migrate"
        and not container.get("running")
        and str(container.get("status") or "").strip().lower() == "exited"
        and not isinstance(exit_code, bool)
        and exit_code == 0
    )


def is_container_ok(container: dict) -> bool:
    """True when a stack container is running & healthy (or a cleanly completed one-shot init)."""
    if is_completed_oneshot(container):
        return True
    return bool(container.get("running")) and str(container.get("health") or "none").lower() in ("healthy", "none")


def _read_baked_manifest_sha(path: Path = Path("/app/build-manifest.json")) -> tuple[bool, str]:
    try:
        if not path.is_file():
            return False, ""
        bundle = _integrity.validate_bundle(_integrity.read_json(path))
        return True, _integrity.manifest_sha(bundle)[:12]
    except Exception:
        return False, ""


def runtime_info(*, manifest_path: Path = Path("/app/build-manifest.json")) -> dict:
    """Return safe, non-secret runtime metadata for the current Dokimasia process."""
    attested, msha = _read_baked_manifest_sha(manifest_path)
    rev = str(os.environ.get("DOKIMASIA_BUILD_REVISION") or "").strip()[:12]
    inst_summary = None
    if _instance.has_explicit_instance():
        inst = _instance.current_instance()
        inst_summary = {
            "language": inst.instance.language,
            "timezone": inst.instance.timezone,
            "auth_mode": inst.portal.auth_mode,
            "notify_backend": inst.notifications.backend,
            "mailbox_count": len(inst.mailbox_labels),
            "mailboxes": list(inst.mailbox_labels),
        }
    return {
        "version": DOKIMASIA_VERSION,
        "display_version": display_version(DOKIMASIA_VERSION),
        "python_version": platform.python_version(),
        "attested": attested,
        "manifest_sha": msha,
        "revision": rev,
        "instance": inst_summary,
    }


def read_local_deployment_summary(*, config_dir: Path | None = None) -> dict | None:
    """Read only safe deployment markers from deployed.json if mounted/present."""
    base = config_dir or Path(os.environ.get("DOKIMASIA_CONFIG_DIR", "/config"))
    path = base / "deployed.json"
    try:
        if not path.is_file():
            return None
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return None
        tag = str(raw.get("tag") or "").strip()
        commit = str(raw.get("commit") or "").strip()
        origin = str(raw.get("origin") or "").strip()
        at = _finite_number(raw.get("at"))
        if not tag and not commit:
            return None
        return {
            "tag": tag,
            "commit": commit[:12],
            "at": at,
            "origin": origin,
        }
    except (OSError, ValueError, TypeError):
        return None


def _run_docker(args: list[str], *, timeout: int = 10) -> str:
    proc = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        raise RuntimeError(f"docker command failed: {args[:2]}")
    return proc.stdout


def _container_sort_key(row: dict) -> tuple[int, str]:
    svc = str(row.get("service") or "").lower()
    name = str(row.get("name") or "").lower()
    if svc in _SERVICE_ORDER:
        return (_SERVICE_ORDER[svc], name)
    if name.startswith("dokimasia-"):
        return (20, name)
    return (90, name)


def collect_docker_stack(
    *,
    run=None,
    integrity_report: dict | None = None,
) -> list[dict]:
    """Inspect Dokimasia stack containers via read-only Docker CLI (status container only).

    Extracts strictly allowlisted operational fields; never reads env vars, mounts, or logs.
    """
    runner = run or _run_docker
    fallback_used = False
    raw_ids = runner([
        "docker", "ps", "-a", "--no-trunc",
        "--filter", "label=com.docker.compose.project=dokimasia",
        "--format", "{{.ID}}",
    ])
    ids = [ln.strip() for ln in raw_ids.splitlines() if _CONTAINER_ID_RE.fullmatch(ln.strip())]
    if not ids:
        fallback_used = True
        raw_ids = runner([
            "docker", "ps", "-a", "--no-trunc",
            "--filter", "name=^/dokimasia-",
            "--format", "{{.ID}}",
        ])
        ids = [ln.strip() for ln in raw_ids.splitlines() if _CONTAINER_ID_RE.fullmatch(ln.strip())]
    if not ids:
        return []
    inspected = json.loads(runner(["docker", "inspect", *sorted(set(ids))]))
    integ_by_container: dict[str, str] = {}
    if isinstance(integrity_report, dict):
        for row in (integrity_report.get("units") or {}).values():
            if isinstance(row, dict) and row.get("container") and row.get("state"):
                integ_by_container[str(row["container"])] = str(row["state"])

    containers: list[dict] = []
    for item in inspected:
        if not isinstance(item, dict):
            continue
        name = str(item.get("Name") or "").lstrip("/")
        if fallback_used and not name.startswith("dokimasia-"):
            continue
        cfg = item.get("Config") or {}
        labels = cfg.get("Labels") or {}
        state = item.get("State") or {}
        health = str((state.get("Health") or {}).get("Status") or "none")
        service = str(labels.get("com.docker.compose.service") or "")
        if not service:
            service = name.removeprefix("dokimasia-") if name.startswith("dokimasia-") else name
        raw_img_id = str(item.get("Image") or "")
        short_img_id = raw_img_id[:19] if raw_img_id.startswith("sha256:") else raw_img_id[:12]
        rev = str(labels.get("org.opencontainers.image.revision") or "").strip()[:12]
        ver = str(labels.get("org.opencontainers.image.version") or "").strip()[:48]
        attested = bool(
            labels.get("org.dokimasia.build.manifest_sha")
            or labels.get("org.dokimasia.extractor.source_sha")
        )
        containers.append({
            "name": name,
            "service": service,
            "status": str(state.get("Status") or "unknown"),
            "running": bool(state.get("Running")),
            "exit_code": int(state.get("ExitCode") or 0),
            "health": health,
            "started_at": str(state.get("StartedAt") or ""),
            "restarts": int(item.get("RestartCount") or 0),
            "image": str(cfg.get("Image") or ""),
            "image_id": short_img_id,
            "version": ver,
            "revision": rev,
            "attested": attested,
            "integrity_state": integ_by_container.get(name),
        })
    containers.sort(key=_container_sort_key)
    return containers


def validate_status_url(raw_url: str) -> str:
    """Allow only local/internal HTTP status URLs to prevent SSRF."""
    url = str(raw_url or "").strip().rstrip("/")
    if not url or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in url):
        raise ValueError("invalid status URL")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "http":
        raise ValueError("status URL must use http")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("status URL must not contain credentials")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("status URL must be a bare origin")
    host = (parsed.hostname or "").lower()
    allowed = host in ALLOWED_STATUS_HOSTS
    if not allowed:
        try:
            allowed = ipaddress.ip_address(host).is_loopback
        except ValueError:
            allowed = False
    if not allowed:
        raise ValueError(f"disallowed status host: {host!r}")
    port = 8794 if parsed.port is None else parsed.port
    if not (1 <= port <= 65535):
        raise ValueError("invalid status port")
    host_fmt = f"[{host}]" if ":" in host else host
    return f"http://{host_fmt}:{port}"


def _fetch_json(url: str, *, timeout: float) -> dict | None:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "dokimasia-portal"})
    try:
        with _NO_REDIRECT_OPENER.open(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            raw = resp.read(MAX_STATUS_RESPONSE_BYTES + 1)
            if len(raw) > MAX_STATUS_RESPONSE_BYTES:
                return None
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
    except (OSError, ValueError, urllib.error.URLError):
        return None


def fetch_status_service(
    *,
    status_url: str | None = None,
    timeout: float = DEFAULT_STATUS_TIMEOUT_S,
) -> dict | None:
    """Query the local dokimasia-status service's /cluster endpoint (fail-soft to None)."""
    explicit = status_url if status_url is not None else os.environ.get("DOKIMASIA_STATUS_URL", "")
    explicit = str(explicit or "").strip()
    if explicit:
        try:
            candidates = (validate_status_url(explicit),)
        except ValueError:
            return None
    else:
        candidates = DEFAULT_STATUS_CANDIDATES

    for base in candidates:
        data = _fetch_json(f"{base}/cluster", timeout=timeout)
        if data and isinstance(data.get("containers"), list):
            return data
    return None


def read_local_state_fallback(
    *,
    state_dir: Path | None = None,
    now: float | None = None,
) -> dict:
    """Read safe read-only heartbeat/integrity snapshots from /state, /state-ops, and /state-watchdog."""
    root = state_dir or Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state"))
    ops_override = os.environ.get("DOKIMASIA_OPS_STATE", "").strip() if state_dir is None else ""
    wd_override = os.environ.get("DOKIMASIA_WATCHDOG_STATE", "").strip() if state_dir is None else ""
    ops_root = Path(ops_override) if ops_override else (root / "ops")
    wd_root = Path(wd_override) if wd_override else (root / "watchdog")
    ts = time.time() if now is None else float(now)

    ops_info = None
    sched_path = ops_root / "scheduler.json"
    if not sched_path.is_file():
        sched_path = root / "scheduler.json"
    try:
        if sched_path.is_file():
            raw = json.loads(sched_path.read_text(encoding="utf-8"))
            hb = _finite_number(raw.get("heartbeat"))
            if hb is not None:
                age = max(0.0, ts - hb)
                jobs_list = []
                for name, row in sorted((raw.get("jobs") or {}).items()):
                    if not isinstance(row, dict):
                        continue
                    jobs_list.append({
                        "name": str(name),
                        "returncode": row.get("returncode"),
                        "finished_at": _finite_number(row.get("finished_at")),
                        "success_at": _finite_number(row.get("success_at")),
                        "running": bool(row.get("running_since")),
                    })
                ops_info = {
                    "heartbeat": hb,
                    "age_s": round(age, 1),
                    "ok": age <= 90.0,
                    "jobs": jobs_list,
                }
    except (OSError, ValueError, TypeError):
        ops_info = None

    integrity_info = None
    integ_path = ops_root / "integrity.json"
    if not integ_path.is_file():
        integ_path = root / "integrity.json"
    rep = _integrity.read_effective_report(path=integ_path, now=ts)
    if rep.get("units") or rep.get("verdict") != "unproven":
        integrity_info = {
            "verdict": rep.get("verdict", "unproven"),
            "stale": bool(rep.get("stale", True)),
            "generated_at": _finite_number(rep.get("generated_at")),
            "units": {
                k: {"container": v.get("container"), "state": v.get("state")}
                for k, v in sorted((rep.get("units") or {}).items())
                if isinstance(v, dict)
            },
        }

    watchdog_info = None
    wd_path = wd_root / "state.json"
    try:
        if wd_path.is_file():
            raw = json.loads(wd_path.read_text(encoding="utf-8"))
            checked = _finite_number(raw.get("checked_at"))
            if checked is not None:
                age = max(0.0, ts - checked)
                mboxes = {}
                for lbl, row in sorted((raw.get("mailboxes") or {}).items()):
                    if isinstance(row, dict):
                        mboxes[str(lbl)] = {
                            "ok": bool(row.get("ok")),
                            "health": str(row.get("health") or "unknown"),
                            "poll_at": _finite_number(row.get("poll_at")),
                            "reasons": list(row.get("reasons") or ()),
                        }
                watchdog_info = {
                    "checked_at": checked,
                    "age_s": round(age, 1),
                    "stale": age >= 180.0,
                    "mailboxes": mboxes,
                }
    except (OSError, ValueError, TypeError):
        watchdog_info = None

    return {
        "ops": ops_info,
        "integrity": integrity_info,
        "watchdog": watchdog_info,
        "auto_update": read_auto_update_status(state_dir=state_dir, now=ts),
    }


def read_admin_fleet_snapshot(
    *,
    pub_dir: Path | None = None,
    now: float | None = None,
    integrity_report: dict | None = None,
) -> tuple[list[dict], bool, bool, str | None]:
    """Read socketless fleet metadata from `dokimasia_admin_pub/admin-fleet.json`.

    Returns `(containers, docker_available, stale, reason)`.
    """
    from . import admin_snapshots as _admin_snapshots

    snap, stale, reason = _admin_snapshots.read_admin_snapshot("admin-fleet.json", pub_dir=pub_dir, now=now)
    if stale or not isinstance(snap, dict):
        return [], False, True, reason or "admin_snapshot_stale"
    raw_containers = snap.get("containers")
    if not isinstance(raw_containers, list):
        return [], False, True, "admin_snapshot_malformed"
    integ_by_container: dict[str, str] = {}
    if isinstance(integrity_report, dict):
        for row in (integrity_report.get("units") or {}).values():
            if isinstance(row, dict) and row.get("container") and row.get("state"):
                integ_by_container[str(row["container"])] = str(row["state"])
    containers: list[dict] = []
    for item in raw_containers:
        if not isinstance(item, dict):
            continue
        row = dict(item)
        name = str(row.get("name") or "")
        if name and name in integ_by_container:
            row["integrity_state"] = integ_by_container[name]
        containers.append(row)
    containers.sort(key=_container_sort_key)
    return containers, bool(snap.get("docker_available", True)), False, None


def read_auto_update_status(
    *,
    state_dir: Path | None = None,
    pub_dir: Path | None = None,
    now: float | None = None,
) -> dict | None:
    """Read strictly allowlisted non-secret auto-update status from admin-pub or /state/ops/auto-update.json."""
    raw = None
    if pub_dir is not None or (state_dir is None and os.environ.get("DOKIMASIA_ADMIN_PUB_DIR", "").strip()):
        from . import admin_snapshots as _admin_snapshots

        snap, stale, _reason = _admin_snapshots.read_admin_snapshot(
            "admin-update-status.json",
            pub_dir=pub_dir,
            now=now,
        )
        if not stale and isinstance(snap, dict) and isinstance(snap.get("auto_update"), dict):
            raw = snap["auto_update"]

    if raw is None:
        root = state_dir or Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state"))
        ops_override = os.environ.get("DOKIMASIA_OPS_STATE", "").strip() if state_dir is None else ""
        candidates = (
            [Path(ops_override) / "auto-update.json"]
            if ops_override
            else [root / "ops" / "auto-update.json", root / "auto-update.json"]
        )
        path = next((p for p in candidates if p.is_file()), None)
        if path is None:
            return None
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(loaded, dict):
                return None
            raw = loaded
        except (OSError, ValueError, TypeError):
            return None
    try:
        status = str(raw.get("status") or "").strip()[:32]
        if not status:
            return None
        raw_backup = str(raw.get("last_backup") or "").strip()
        return {
            "enabled": bool(raw.get("enabled")),
            "channel": str(raw.get("channel") or "")[:32],
            "mode": str(raw.get("mode") or "")[:32],
            "deployment_mode": str(raw.get("deployment_mode") or "")[:32],
            "status": status,
            "checked_at": _finite_number(raw.get("checked_at")),
            "current_version": str(raw.get("current_version") or "")[:48],
            "current_sha": str(raw.get("current_sha") or "")[:12],
            "available_version": str(raw.get("available_version") or "")[:48],
            "available_sha": str(raw.get("available_sha") or "")[:12],
            "last_updated_at": _finite_number(raw.get("last_updated_at")),
            "last_result": str(raw.get("last_result") or "")[:160],
            "blocked_sha": str(raw.get("blocked_sha") or "")[:12],
            "blocked_reason": str(raw.get("blocked_reason") or "")[:160],
            "last_backup": Path(raw_backup).name[:120] if raw_backup else "",
        }
    except (OSError, ValueError, TypeError):
        return None


def _safe_query(cur, sql: str, params=()):
    """Execute an optional SELECT inside a SAVEPOINT; return None if missing/denied."""
    from psycopg2.errors import InsufficientPrivilege, UndefinedTable
    cur.execute("SAVEPOINT status_opt")
    try:
        cur.execute(sql, params)
        rows = cur.fetchall()
    except (UndefinedTable, InsufficientPrivilege):
        cur.execute("ROLLBACK TO SAVEPOINT status_opt")
        cur.execute("RELEASE SAVEPOINT status_opt")
        return None
    except Exception:
        cur.execute("ROLLBACK TO SAVEPOINT status_opt")
        cur.execute("RELEASE SAVEPOINT status_opt")
        raise
    cur.execute("RELEASE SAVEPOINT status_opt")
    return rows


def _database_status(conn, allowed_labels) -> tuple[dict, list[dict]]:
    """Probe PostgreSQL connectivity and per-mailbox review activity (least-privilege)."""
    from psycopg2.extras import RealDictCursor

    scope = _instance.scope_addresses(allowed_labels) if allowed_labels else []
    t0 = time.monotonic()
    db_info: dict = {
        "ok": False,
        "latency_ms": None,
        "schema_version": None,
        "schema_applied_at": None,
    }
    mailbox_rows: list[dict] = []
    with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SET TRANSACTION READ ONLY")
        cur.execute("SELECT 1 AS ok")
        cur.fetchone()
        db_info["ok"] = True
        db_info["latency_ms"] = round((time.monotonic() - t0) * 1000.0, 1)

        mrows = _safe_query(
            cur,
            "SELECT max(version)::int AS max_v, max(applied_at) AS applied_at FROM monitor_migration_ledger",
        )
        if not mrows:
            mrows = _safe_query(
                cur,
                "SELECT max(version)::int AS max_v, max(applied_at) AS applied_at FROM schema_migration",
            )
        if mrows and mrows[0].get("max_v") is not None:
            db_info["schema_version"] = int(mrows[0]["max_v"])
            db_info["schema_applied_at"] = mrows[0].get("applied_at")

        stream_by_mb: dict[str, dict] = {}
        if scope:
            scope = list(dict.fromkeys(scope))
            cutoff = int(time.time()) - 86400
            has_light_rows = _safe_query(
                cur, "SELECT to_regclass('portal_mail_stream_light') IS NOT NULL AS ok"
            )
            srows = None
            if has_light_rows and has_light_rows[0].get("ok"):
                srows = _safe_query(
                    cur,
                    """SELECT s.mb AS mailbox,
                              COALESCE(c.count_24h, 0)::int AS count_24h,
                              l.last_seen
                       FROM unnest(%s::text[]) AS s(mb)
                       LEFT JOIN LATERAL (
                           SELECT count(*)::int AS count_24h
                           FROM portal_mail_stream_light ms
                           WHERE ms.mailbox = s.mb AND ms.first_seen >= %s
                       ) c ON true
                       LEFT JOIN LATERAL (
                           SELECT ms.first_seen AS last_seen
                           FROM portal_mail_stream_light ms
                           WHERE ms.mailbox = s.mb
                           ORDER BY ms.first_seen DESC, ms.uid DESC
                           LIMIT 1
                       ) l ON true
                       WHERE c.count_24h > 0 OR l.last_seen IS NOT NULL""",
                    (scope, cutoff),
                )
            if srows is None:
                srows = _safe_query(
                    cur,
                    """SELECT mailbox,
                              count(*) FILTER (WHERE first_seen >= %s)::int AS count_24h,
                              max(first_seen) AS last_seen
                       FROM portal_mail_stream
                       WHERE mailbox = ANY(%s)
                       GROUP BY mailbox""",
                    (cutoff, scope),
                )
            for row in (srows or ()):
                stream_by_mb[str(row["mailbox"])] = {
                    "count_24h": int(row["count_24h"] or 0),
                    "last_seen": _finite_number(row["last_seen"]),
                }

            meta_by_mb: dict[str, str] = {}
            keys = [f"last_uid:{addr}" for addr in scope]
            meta_rows = _safe_query(cur, "SELECT k, v FROM meta WHERE k = ANY(%s)", (keys,))
            for row in (meta_rows or ()):
                k = str(row["k"] or "")
                if k.startswith("last_uid:"):
                    meta_by_mb[k[len("last_uid:"):]] = str(row["v"] or "")

            for lbl in sorted(allowed_labels):
                addrs = _instance.scope_addresses([lbl])
                addr = addrs[0] if addrs else lbl
                st = stream_by_mb.get(addr, {})
                mailbox_rows.append({
                    "label": lbl,
                    "mailbox": addr,
                    "last_uid": meta_by_mb.get(addr),
                    "count_24h": int(st.get("count_24h") or 0),
                    "last_seen": st.get("last_seen"),
                })
    return db_info, mailbox_rows


def _telemetry_health(labels, ops, state_dir):
    """Only read numeric counters from the selected workers' existing health files."""
    try:
        inst = _instance.current_instance()
    except (OSError, RuntimeError, ValueError):
        return {}
    root = (state_dir or Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state"))).resolve()
    drops = []
    manifest_map: dict = {}
    for mf_name in ('.ops-manifest.json', '.portal-manifest.json'):
        for mf in (inst.config_dir / mf_name, Path('/config') / mf_name):
            if mf.is_file():
                try:
                    parsed = json.loads(mf.read_text(encoding='utf-8'))
                    if isinstance(parsed, dict) and isinstance(parsed.get('mailboxes'), dict):
                        manifest_map = parsed['mailboxes']
                        break
                except (OSError, ValueError):
                    pass
        if manifest_map:
            break
    for label in labels:
        try:
            file = str((manifest_map.get(label) or {}).get('health_path') or '').strip()
            if not file:
                config = inst.mailboxes[label].config
                path = inst.resolve_path(config or f'mailboxes/{label}.toml')
                if path.is_file():
                    with path.open('rb') as f:
                        raw = tomllib.load(f)
                    file = raw.get('db', {}).get('health_path')
                    if not file and raw.get('imap', {}).get('db_path'):
                        file = raw['imap']['db_path'] + '.health'
            if not file:
                for cand in (root / f'{label}.db.health', root / f'{label}.health'):
                    if cand.is_file():
                        file = str(cand)
                        break
            if not file:
                continue
            health = Path(file).resolve()
            if health.is_relative_to(root) and health.is_file() and health.stat().st_size <= 65536:
                count = json.loads(health.read_text()).get('telemetry_dropped')
                if type(count) is int and count >= 0:
                    drops.append(count)
        except (AttributeError, KeyError, OSError, TypeError, ValueError):
            continue
    cleanup = next((j.get('success_at') for j in (ops or {}).get('jobs', [])
                    if j.get('name') == 'telemetry-cleanup'), None)
    return dict(enabled=inst.telemetry.enabled, retention_days=inst.telemetry.retention_days,
                dropped=sum(drops) if drops else None, last_cleanup=cleanup)


def build_status_snapshot(
    conn,
    allowed_labels,
    *,
    status_url: str | None = None,
    state_dir: Path | None = None,
    manifest_path: Path = Path("/app/build-manifest.json"),
    config_dir: Path | None = None,
) -> dict:
    """Assemble full Status Dashboard snapshot for operators."""
    runtime = runtime_info(manifest_path=manifest_path)
    db_info, mailbox_rows = _database_status(conn, allowed_labels)
    cluster = fetch_status_service(status_url=status_url)
    local_state = read_local_state_fallback(state_dir=state_dir)
    deployment = (cluster or {}).get("deployment") or read_local_deployment_summary(config_dir=config_dir)

    containers = list((cluster or {}).get("containers") or [])
    integrity = (cluster or {}).get("integrity") or local_state.get("integrity")

    # Merge watchdog/status mailbox health into mailbox_rows
    cluster_mboxes = (cluster or {}).get("mailboxes") or {}
    wd_mboxes = (local_state.get("watchdog") or {}).get("mailboxes") or {}
    for row in mailbox_rows:
        lbl = row["label"]
        cm = cluster_mboxes.get(lbl) if isinstance(cluster_mboxes, dict) else None
        wm = wd_mboxes.get(lbl) if isinstance(wd_mboxes, dict) else None
        if isinstance(cm, dict):
            live = cm.get("live") if isinstance(cm.get("live"), dict) else {}
            row["health_ok"] = bool(cm.get("ok"))
            row["health_detail"] = str(cm.get("detail") or "")
            row["poll_at"] = _finite_number(live.get("poll_at"))
            row["container_health"] = str(live.get("health") or "")
        elif isinstance(wm, dict):
            row["health_ok"] = bool(wm.get("ok"))
            row["health_detail"] = ", ".join(wm.get("reasons") or ())
            row["poll_at"] = _finite_number(wm.get("poll_at"))
            row["container_health"] = str(wm.get("health") or "")
        else:
            row["health_ok"] = None
            row["health_detail"] = ""
            row["poll_at"] = None
            row["container_health"] = ""

    # Summary counters (cleanly exited one-shot init containers like `migrate` count as healthy/ok)
    c_total = len(containers)
    c_running = sum(1 for c in containers if c.get("running"))
    c_healthy = sum(1 for c in containers if is_container_ok(c))
    c_unhealthy = sum(
        1 for c in containers
        if (not is_completed_oneshot(c)) and ((not c.get("running")) or str(c.get("health") or "").lower() == "unhealthy")
    )
    mb_checked = [m for m in mailbox_rows if m.get("health_ok") is not None]
    mb_ok = sum(1 for m in mb_checked if m.get("health_ok"))

    integ_verdict = (integrity or {}).get("verdict") if isinstance(integrity, dict) else None
    integ_stale = bool((integrity or {}).get("stale")) if isinstance(integrity, dict) else False
    auto_update = (cluster or {}).get("auto_update") or local_state.get("auto_update")
    au_status = str(auto_update.get("status") or "").strip().lower() if isinstance(auto_update, dict) else ""

    admin_stale = bool((cluster or {}).get("admin_snapshot_stale"))

    if (
        not db_info.get("ok")
        or admin_stale
        or c_unhealthy > 0
        or (mb_checked and mb_ok < len(mb_checked))
        or integ_verdict in ("drift", "degraded", "unproven", "warning")
        or (integ_verdict is not None and integ_stale)
        or au_status in AUTO_UPDATE_DEGRADED_STATUSES
    ):
        overall = "degraded"
    else:
        overall = "healthy"

    return {
        "checked_at": datetime.now(timezone.utc),
        "overall": overall,
        "runtime": runtime,
        "deployment": deployment,
        "database": db_info,
        "cluster_available": cluster is not None,
        "admin_snapshot_stale": admin_stale,
        "containers": containers,
        "containers_total": c_total,
        "containers_running": c_running,
        "containers_healthy": c_healthy,
        "containers_unhealthy": c_unhealthy,
        "mailboxes": mailbox_rows,
        "mailboxes_checked": len(mb_checked),
        "mailboxes_ok": mb_ok,
        "integrity": integrity,
        "ops": local_state.get("ops"),
        "telemetry": _telemetry_health(allowed_labels, local_state.get("ops"), state_dir),
        "auto_update": auto_update,
    }
