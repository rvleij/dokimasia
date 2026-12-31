"""Opt-in automatic update checker, detached updater launcher, and cutover engine.

Supports both Dokimasia deployment modes without weakening attestation or safety invariants:
  - Attested operator deployments (`deployed.json` present): fetches origin, pulls and
    cryptographically verifies attested images via `scripts/dokimasia-release-train.py`
    before touching `main`, backs up PostgreSQL before SQL migrations, then runs
    `git merge --ff-only` -> `dokimasia-deploy.py deploy|migrate|verify` -> `integrity check`.
  - Standard Docker Compose deployments (with `deploy/compose.auto-update.yaml`): verifies
    channel tag alignment (`latest`/`edge`), pulls & verifies `revision` labels, takes a
    pre-migration PostgreSQL backup, runs `migrate`, recreates app services (`--no-deps`),
    and verifies container health + migration status.

Security boundaries:
  - Registry inspection uses a stdlib HTTPS-only OCI Distribution v2 client with strict
    token-realm allowlisting, SSRF public-IP validation, and bounded responses.
  - `notify_only` mode requires zero Docker socket access.
  - `apply` mode spawns a short-lived detached container (`auto-updater-*`, never
    `dokimasia-*`) from the current trusted `ops` image with zero secrets passed in CLI
    args or env; post-cutover notifications flow via a privacy-checked outbox flushed by `ops`.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import datetime as dt
import fcntl
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import dokimasia as _dokimasia
from . import instance as _instance

APP = Path(__file__).resolve().parents[1]
_SHA40_RE = re.compile(r"^[0-9a-f]{40}\Z")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")
_STABLE_RELEASE_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:\.\d+)?\Z")
_MIGRATION_FILE_RE = re.compile(r"^(\d{3})-[a-z0-9][a-z0-9-]*\.sql\Z")
_CALVER_RE = re.compile(r"^v?(\d+(?:\.\d+)*)\Z")
_AUTH_PARAM_RE = re.compile(r'([a-zA-Z0-9_]+)=("([^"]*)"|([^,\s]+))')
_SAFE_NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}\Z")

MAX_REGISTRY_RESPONSE_BYTES = 1024 * 1024
DEFAULT_HTTP_TIMEOUT_S = 15.0
MAX_BLOB_REDIRECTS = 3
DOCKER_HOST_ARCH = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
}

NON_SECRET_UPDATER_ENV = (
    "DOKIMASIA_INSTANCE_CONFIG",
    "DOKIMASIA_CONFIG_DIR",
    "DOKIMASIA_STATE_DIR",
    "DOKIMASIA_OPS_STATE",
    "DOKIMASIA_ADMIN_PRIVATE_DIR",
    "DOKIMASIA_ADMIN_PUB_DIR",
    "DOKIMASIA_ADMIN_BACKUPS_DIR",
    "DOKIMASIA_ADMIN_APPLY_OVERLAY",
    "DOKIMASIA_WATCH_ROOT",
    "DOKIMASIA_WATCH_RUN",
    "DOKIMASIA_COMPOSE_BASE",
    "DOKIMASIA_COMPOSE_SCHEMA",
    "DOKIMASIA_COMPOSE_OVERLAY",
    "DOKIMASIA_INTEGRITY_EXPECTED_STATE",
    "DOKIMASIA_EXPECTED_STATE",
    "DOKIMASIA_HEALTH_SOURCE_ROOT",
    "DOKIMASIA_DEPLOY_LOCK",
    "DOKIMASIA_RELEASE_HISTORY",
    "DOKIMASIA_ENV_FILE",
    "DOKIMASIA_PORTAL_ENV_FILE",
    "DOKIMASIA_SECRETS_FILE",
    "DOKIMASIA_IMAGE",
    "DOKIMASIA_IMAGE_TAG",
    "DOKIMASIA_OPERATOR_IMAGE",
    "DOKIMASIA_EXTRACTOR_IMAGE",
    "DOKIMASIA_EXTRACTOR_APPARMOR",
    "DOKIMASIA_APP_SECCOMP",
    "DOKIMASIA_ATTACHMENT_EXTRACTION",
    "DOKIMASIA_PORTAL_PORT",
    "DOKIMASIA_PORTAL_BIND",
    "DOKIMASIA_PORTAL_HOST_IP",
    "DOKIMASIA_STATUS_PORT",
    "DOCKER_GID",
    "DOKIMASIA_AUTO_UPDATE",
    "DOKIMASIA_AUTO_UPDATE_CHANNEL",
    "DOKIMASIA_AUTO_UPDATE_MODE",
    "DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES",
    "DOKIMASIA_AUTO_UPDATE_REGISTRY_PREFIX",
    "DOKIMASIA_AUTO_UPDATE_GIT_REMOTE_URL",
    "DOKIMASIA_AUTO_UPDATE_BACKUP_BEFORE_MIGRATION",
    "DOKIMASIA_AUTO_UPDATE_BACKUP_RETAIN",
    "DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS",
    "DOKIMASIA_AUTO_UPDATE_SETTLE_SECONDS",
    "PGDATABASE",
    "PGUSER",
    "TZ",
)

MISCONFIGURED_BASE_BACKOFF_S = 1800.0
MISCONFIGURED_MAX_BACKOFF_S = 21600.0
FAILED_BASE_BACKOFF_S = 900.0
FAILED_MAX_BACKOFF_S = 21600.0

MANIFEST_ACCEPT = ", ".join([
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
])


class AutoUpdateError(RuntimeError):
    """Base error for auto-update operations."""


class RegistryError(AutoUpdateError):
    """Transient or protocol failure talking to the OCI registry."""


class MisconfiguredError(AutoUpdateError):
    """Host mount, git tree, or compose configuration error (does not block candidate SHA)."""


class BackupError(AutoUpdateError):
    """Pre-migration PostgreSQL backup failure (aborts before cutover)."""


class BackupMisconfiguredError(MisconfiguredError, BackupError):
    """Backup credential or role configuration error (treated as misconfigured with backoff)."""


class PermanentUpdateError(AutoUpdateError):
    """Candidate-specific verification, deploy, or rollback failure (trips circuit breaker)."""


def _state_dir() -> Path:
    return Path(os.environ.get("DOKIMASIA_STATE_DIR", "/state"))


def _ops_state_dir() -> Path:
    explicit_ops = os.environ.get("DOKIMASIA_OPS_STATE", "").strip()
    if explicit_ops:
        return Path(explicit_ops)
    admin_priv = os.environ.get("DOKIMASIA_ADMIN_PRIVATE_DIR", "").strip()
    if admin_priv:
        return Path(admin_priv)
    return _state_dir() / "ops"


def _admin_pub_dir() -> Path | None:
    raw = os.environ.get("DOKIMASIA_ADMIN_PUB_DIR", "").strip()
    return Path(raw) if raw else None


def _backups_dir() -> Path:
    explicit = os.environ.get("DOKIMASIA_ADMIN_BACKUPS_DIR", "").strip()
    if explicit:
        return Path(explicit)
    return Path("/admin-backups")


def _config_dir() -> Path:
    return Path(os.environ.get("DOKIMASIA_CONFIG_DIR", "/config"))


def _deploy_run_dir() -> Path:
    explicit = os.environ.get("DOKIMASIA_WATCH_RUN", "").strip()
    if explicit:
        return Path(explicit)
    admin_priv = os.environ.get("DOKIMASIA_ADMIN_PRIVATE_DIR", "").strip()
    if admin_priv and not os.environ.get("DOKIMASIA_OPS_STATE", "").strip():
        return Path(admin_priv) / "deploy"
    return _state_dir() / "deploy"


def _watch_root() -> Path:
    raw = os.environ.get("DOKIMASIA_WATCH_ROOT") or os.environ.get("DOKIMASIA_ROOT") or str(APP)
    return Path(raw)


def state_path() -> Path:
    return _ops_state_dir() / "auto-update.json"


def state_lock_path() -> Path:
    return state_path().with_suffix(".state.lock")


def outbox_path() -> Path:
    return _ops_state_dir() / "auto-update-notify-outbox.json"


def lock_path() -> Path:
    return _ops_state_dir() / "auto-update.lock"


@contextmanager
def _state_lock():
    path = state_lock_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_json(path: Path, data: object) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.{time.monotonic_ns()}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
        except Exception:
            os.close(fd)
            raise
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(json.dumps(data, sort_keys=True, ensure_ascii=False) + "\n")
            out.flush()
            os.fsync(out.fileno())
        tmp.replace(path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def _read_json_dict(path: Path) -> dict:
    try:
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError, TypeError):
        return {}


def _parse_bool_env(raw: str, name: str) -> bool:
    low = raw.strip().lower()
    if low in ("1", "true", "yes", "on"):
        return True
    if low in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"invalid boolean for {name}: {raw!r}")


def _parse_int_env(raw: str, name: str) -> int:
    try:
        return int(raw.strip())
    except ValueError as exc:
        raise ValueError(f"invalid integer for {name}: {raw!r}") from exc


def resolve_config(*, inst: _instance.InstanceConfig | None = None, env=None) -> _instance.AutoUpdateCfg:
    """Resolve AutoUpdateCfg from instance.toml, falling back to env only when [auto_update] is omitted."""
    environ = os.environ if env is None else env
    cfg_inst = inst
    if cfg_inst is None and _instance.has_explicit_instance(env=environ):
        cfg_inst = _instance.current_instance(env=environ)
    if cfg_inst is not None and getattr(cfg_inst, "auto_update_explicit", False):
        return cfg_inst.auto_update

    enabled_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE", "")).strip()
    enabled = _parse_bool_env(enabled_raw, "DOKIMASIA_AUTO_UPDATE") if enabled_raw else False
    channel = str(environ.get("DOKIMASIA_AUTO_UPDATE_CHANNEL", "releases") or "releases")
    mode = str(environ.get("DOKIMASIA_AUTO_UPDATE_MODE", "notify_only") or "notify_only")
    interval_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES", "")).strip()
    interval = _parse_int_env(interval_raw, "DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES") if interval_raw else 60
    prefix = str(environ.get("DOKIMASIA_AUTO_UPDATE_REGISTRY_PREFIX", "ghcr.io/rvleij") or "ghcr.io/rvleij")
    git_url = str(environ.get("DOKIMASIA_AUTO_UPDATE_GIT_REMOTE_URL", "") or "")
    backup_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE_BACKUP_BEFORE_MIGRATION", "")).strip()
    backup_mig = _parse_bool_env(backup_raw, "DOKIMASIA_AUTO_UPDATE_BACKUP_BEFORE_MIGRATION") if backup_raw else True
    retain_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE_BACKUP_RETAIN", "")).strip()
    retain = _parse_int_env(retain_raw, "DOKIMASIA_AUTO_UPDATE_BACKUP_RETAIN") if retain_raw else 5
    settle_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE_SETTLE_SECONDS", "")).strip()
    settle = _parse_int_env(settle_raw, "DOKIMASIA_AUTO_UPDATE_SETTLE_SECONDS") if settle_raw else 120
    timeout_raw = str(environ.get("DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS", "")).strip()
    backup_timeout = (
        _parse_int_env(timeout_raw, "DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS") if timeout_raw else 1200
    )

    return _instance.AutoUpdateCfg(
        enabled=enabled,
        channel=channel,
        mode=mode,
        check_interval_minutes=interval,
        registry_prefix=prefix,
        git_remote_url=git_url,
        backup_before_migration=backup_mig,
        backup_retain=retain,
        settle_seconds=settle,
        backup_timeout_seconds=backup_timeout,
    )


def _host_arch() -> str:
    machine = platform.machine().strip().lower()
    arch = DOCKER_HOST_ARCH.get(machine)
    if not arch:
        raise RegistryError(f"unsupported architecture for multi-arch lookup: {machine!r}")
    return arch


def _parse_ver(raw: str) -> tuple[int, ...] | None:
    m = _CALVER_RE.fullmatch(str(raw or "").strip())
    if not m:
        return None
    return tuple(int(p) for p in m.group(1).split("."))


def _parse_iso_ts(raw: str) -> float | None:
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        parsed = dt.datetime.fromisoformat(text.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.timestamp()
    except ValueError:
        return None


def _run_cmd(cmd: list[str], *, cwd: Path | None = None, timeout: int = 60, check: bool = True, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, timeout=timeout, check=check, env=env)


def _docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    sock = Path("/var/run/docker.sock")
    return sock.exists()


def _split_image_repo(repo_prefix: str, image_name: str) -> tuple[str, str, set[str]]:
    """Split `<prefix>/<image_name>` into `(api_host, repo_path, allowed_auth_hosts)`."""
    full = f"{repo_prefix.rstrip('/')}/{image_name.lstrip('/')}"
    host, path = full.split("/", 1)
    host = host.lower()
    if host == "docker.io":
        return "registry-1.docker.io", path, {"auth.docker.io"}
    return host, path, {host}


def _check_public_ip(hostname: str, port: int) -> None:
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise RegistryError(f"DNS lookup failed for {hostname!r}: {type(exc).__name__}") from exc
    if not infos:
        raise RegistryError(f"no address returned for {hostname!r}")
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        raw_ip = sockaddr[0].split("%", 1)[0]
        ip = ipaddress.ip_address(raw_ip)
        ip = getattr(ip, "ipv4_mapped", None) or ip
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise RegistryError(f"refusing non-public registry address for {hostname!r}")


def validate_registry_url(
    url: str,
    *,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    check_dns: bool = True,
) -> str:
    """Validate HTTPS-only registry/auth endpoint with no credentials and optional host/IP allowlisting."""
    raw_in = str(url or "")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in raw_in):
        raise RegistryError("invalid registry URL")
    raw = raw_in.strip()
    if not raw or any(c.isspace() for c in raw):
        raise RegistryError("invalid registry URL")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise RegistryError("registry URL must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise RegistryError("embedded credentials are forbidden in registry URL")
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError:
        raise RegistryError("invalid port in registry URL") from None
    host_only = parsed.hostname.lower()
    netloc = parsed.netloc.lower()
    if allowed_hosts is not None and host_only not in allowed_hosts and netloc not in allowed_hosts:
        raise RegistryError(f"disallowed registry/auth host: {host_only!r}")
    if check_dns:
        _check_public_ip(host_only, port)
    return raw


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect", headers, fp)


_STRICT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())


def _http_opener_for_env() -> tuple[urllib.request.OpenerDirector, bool]:
    """Registry traffic is HTTPS-only, so HTTP_PROXY alone cannot proxy it."""
    https_proxy = (os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy") or "").strip()
    if https_proxy:
        handler = urllib.request.ProxyHandler({"https": https_proxy})
        return urllib.request.build_opener(handler, _NoRedirectHandler()), True
    return _STRICT_OPENER, False


def _default_http_get(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    allowed_hosts: set[str] | frozenset[str] | None = None,
    allow_blob_redirects: bool = False,
    timeout: float = DEFAULT_HTTP_TIMEOUT_S,
) -> tuple[int, dict[str, str], bytes]:
    opener, using_proxy = _http_opener_for_env()

    def validate_hop(target: str, hosts: set[str] | frozenset[str] | None) -> str:
        checked = validate_registry_url(target, allowed_hosts=hosts, check_dns=False)
        dest = urllib.parse.urlsplit(checked)
        if not using_proxy or urllib.request.proxy_bypass(dest.netloc):
            _check_public_ip(dest.hostname, dest.port or 443)
        return checked

    cur_url = validate_hop(url, allowed_hosts)
    cur_headers = dict(headers or {})
    for hop in range(MAX_BLOB_REDIRECTS + 1):
        req = urllib.request.Request(cur_url, headers=cur_headers, method="GET")
        try:
            with opener.open(req, timeout=timeout) as resp:
                status = int(getattr(resp, "status", None) or resp.getcode())
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                body = resp.read(MAX_REGISTRY_RESPONSE_BYTES + 1)
                if len(body) > MAX_REGISTRY_RESPONSE_BYTES:
                    raise RegistryError("registry response exceeded size limit")
                return status, resp_headers, body
        except urllib.error.HTTPError as exc:
            code = int(exc.code)
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            if allow_blob_redirects and code in (301, 302, 303, 307, 308) and hop < MAX_BLOB_REDIRECTS:
                try:
                    exc.close()
                except Exception:
                    pass
                loc = resp_headers.get("location", "").strip()
                if not loc:
                    raise RegistryError(f"registry redirect ({code}) missing Location") from None
                next_url = urllib.parse.urljoin(cur_url, loc)
                cur_url = validate_hop(next_url, None)
                # Never forward registry Bearer tokens to third-party CDN redirects.
                if urllib.parse.urlsplit(cur_url).netloc.lower() != urllib.parse.urlsplit(url).netloc.lower():
                    cur_headers.pop("Authorization", None)
                continue
            body = b""
            try:
                body = exc.read(8192)
            except Exception:
                pass
            finally:
                try:
                    exc.close()
                except Exception:
                    pass
            return code, resp_headers, body
        except RegistryError:
            raise
        except (http.client.HTTPException, urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RegistryError(f"registry request failed: {type(exc).__name__}") from exc
    raise RegistryError("too many registry redirects")


def _parse_bearer_challenge(header_val: str) -> tuple[str, dict[str, str]] | None:
    text = str(header_val or "").strip()
    if not text.lower().startswith("bearer "):
        return None
    params: dict[str, str] = {}
    for match in _AUTH_PARAM_RE.finditer(text[7:]):
        key = match.group(1).lower()
        val = match.group(3) if match.group(3) is not None else (match.group(4) or "")
        params[key] = val
    realm = params.pop("realm", "")
    if not realm:
        return None
    return realm, params


def _fetch_bearer_token(
    challenge: str,
    *,
    allowed_auth_hosts: set[str],
    http_get,
) -> str:
    parsed_ch = _parse_bearer_challenge(challenge)
    if not parsed_ch:
        raise RegistryError("unsupported registry WWW-Authenticate challenge")
    realm, params = parsed_ch
    # Check the realm before building a request. The transport validates its
    # address according to the actual route, including NO_PROXY exceptions.
    validate_registry_url(realm, allowed_hosts=allowed_auth_hosts, check_dns=False)
    split = urllib.parse.urlsplit(realm)
    q = urllib.parse.parse_qs(split.query, keep_blank_values=True)
    for k in ("service", "scope"):
        if params.get(k):
            q[k] = [params[k]]
    token_url = urllib.parse.urlunsplit((
        split.scheme,
        split.netloc,
        split.path,
        urllib.parse.urlencode(q, doseq=True),
        "",
    ))
    status, _hdrs, body = http_get(
        token_url,
        headers={"Accept": "application/json", "User-Agent": "dokimasia-auto-update"},
        allowed_hosts=allowed_auth_hosts,
        allow_blob_redirects=False,
    )
    if status != 200:
        raise RegistryError(f"registry token endpoint returned HTTP {status}")
    try:
        tok_json = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RegistryError("invalid registry token JSON") from exc
    token = str(tok_json.get("token") or tok_json.get("access_token") or "").strip()
    if not token or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in token):
        raise RegistryError("registry token missing or malformed")
    return token


def _registry_get(
    url: str,
    *,
    headers: dict[str, str],
    allowed_hosts: set[str],
    allowed_auth_hosts: set[str],
    auth_token: str | None = None,
    allow_blob_redirects: bool = False,
    http_get=None,
) -> tuple[dict[str, str], bytes, str | None]:
    getter = http_get or _default_http_get
    req_headers = dict(headers)
    req_headers.setdefault("User-Agent", "dokimasia-auto-update")
    if auth_token:
        req_headers["Authorization"] = f"Bearer {auth_token}"
    status, resp_headers, body = getter(
        url,
        headers=req_headers,
        allowed_hosts=allowed_hosts,
        allow_blob_redirects=allow_blob_redirects,
    )
    if status == 401 and "www-authenticate" in resp_headers:
        new_token = _fetch_bearer_token(
            resp_headers["www-authenticate"],
            allowed_auth_hosts=allowed_auth_hosts,
            http_get=getter,
        )
        req_headers["Authorization"] = f"Bearer {new_token}"
        status, resp_headers, body = getter(
            url,
            headers=req_headers,
            allowed_hosts=allowed_hosts,
            allow_blob_redirects=allow_blob_redirects,
        )
        auth_token = new_token
    if status == 404:
        raise RegistryError(f"registry image or ref not found (HTTP 404)")
    if status != 200:
        raise RegistryError(f"registry returned HTTP {status}")
    return resp_headers, body, auth_token


def _parse_compose_schema(raw: str | None) -> int:
    if raw is None or raw == "":
        return 1
    if not isinstance(raw, str) or not re.fullmatch(r"[1-9][0-9]{0,2}", raw):
        raise RegistryError("invalid required Compose schema")
    return int(raw)


def _current_compose_schema(env=None) -> int:
    try:
        return _parse_compose_schema((os.environ if env is None else env).get("DOKIMASIA_COMPOSE_SCHEMA"))
    except RegistryError:
        return 1


def inspect_remote_image(
    repo_prefix: str,
    image_name: str,
    reference: str,
    *,
    arch: str | None = None,
    cached_meta: dict | None = None,
    http_get=None,
) -> dict:
    """Inspect an OCI/Docker v2 image tag or digest and extract labels + created timestamp."""
    target_arch = arch or _host_arch()
    api_host, repo_path, auth_hosts = _split_image_repo(repo_prefix, image_name)
    allowed_reg_hosts = {api_host}
    manifest_url = f"https://{api_host}/v2/{repo_path}/manifests/{reference}"
    resp_headers, body, token = _registry_get(
        manifest_url,
        headers={"Accept": MANIFEST_ACCEPT},
        allowed_hosts=allowed_reg_hosts,
        allowed_auth_hosts=auth_hosts,
        allow_blob_redirects=False,
        http_get=http_get,
    )
    top_digest = str(resp_headers.get("docker-content-digest") or "").strip().lower()
    if not _DIGEST_RE.fullmatch(top_digest):
        top_digest = "sha256:" + hashlib.sha256(body).hexdigest()

    repo_tag = f"{repo_prefix}/{image_name}:{reference}"
    if (
        isinstance(cached_meta, dict)
        and cached_meta.get("repo_tag") == repo_tag
        and cached_meta.get("digest") == top_digest
        # Older updaters cached the digest without inspecting these labels.
        and type(cached_meta.get("requires_compose_schema")) is int
        and 1 <= cached_meta["requires_compose_schema"] <= 999
        and isinstance(cached_meta.get("min_upgrade_from"), str)
        and isinstance(cached_meta.get("stepping_stone_tag"), str)
        and isinstance(cached_meta.get("rollback_compatible_min_ver"), str)
        and _SHA40_RE.fullmatch(str(cached_meta.get("sha") or ""))
    ):
        return {
            "repo_tag": repo_tag,
            "digest": top_digest,
            "arch_digest": str(cached_meta.get("arch_digest") or top_digest),
            "sha": str(cached_meta["sha"]),
            "version": str(cached_meta.get("version") or ""),
            "manifest_sha": str(cached_meta.get("manifest_sha") or ""),
            "extractor_source_sha": str(cached_meta.get("extractor_source_sha") or ""),
            "created_ts": cached_meta.get("created_ts"),
            "requires_compose_schema": cached_meta["requires_compose_schema"],
            "min_upgrade_from": str(cached_meta.get("min_upgrade_from") or ""),
            "stepping_stone_tag": str(cached_meta.get("stepping_stone_tag") or ""),
            "rollback_compatible_min_ver": str(cached_meta.get("rollback_compatible_min_ver") or ""),
            "cached": True,
        }

    try:
        manifest = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RegistryError("invalid registry manifest JSON") from exc
    if not isinstance(manifest, dict):
        raise RegistryError("unexpected registry manifest format")

    arch_digest = top_digest
    if isinstance(manifest.get("manifests"), list):
        chosen = None
        for entry in manifest["manifests"]:
            if not isinstance(entry, dict):
                continue
            plat = entry.get("platform") or {}
            if plat.get("os") == "linux" and plat.get("architecture") == target_arch:
                chosen = entry
                break
        if chosen is None:
            raise RegistryError(f"no linux/{target_arch} manifest in {repo_tag}")
        child_digest = str(chosen.get("digest") or "").strip().lower()
        if not _DIGEST_RE.fullmatch(child_digest):
            raise RegistryError(f"invalid child manifest digest in {repo_tag}")
        child_url = f"https://{api_host}/v2/{repo_path}/manifests/{child_digest}"
        _ch, child_body, token = _registry_get(
            child_url,
            headers={"Accept": MANIFEST_ACCEPT},
            allowed_hosts=allowed_reg_hosts,
            allowed_auth_hosts=auth_hosts,
            auth_token=token,
            allow_blob_redirects=False,
            http_get=http_get,
        )
        actual_child_digest = "sha256:" + hashlib.sha256(child_body).hexdigest()
        if actual_child_digest != child_digest:
            raise RegistryError(f"child manifest digest mismatch in {repo_tag}")
        arch_digest = child_digest
        try:
            manifest = json.loads(child_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise RegistryError("invalid child manifest JSON") from exc

    cfg_desc = manifest.get("config") or {}
    cfg_digest = str(cfg_desc.get("digest") or "").strip().lower()
    if not _DIGEST_RE.fullmatch(cfg_digest):
        raise RegistryError(f"missing/invalid config digest in {repo_tag}")

    blob_url = f"https://{api_host}/v2/{repo_path}/blobs/{cfg_digest}"
    _bh, blob_body, _tok = _registry_get(
        blob_url,
        headers={"Accept": "application/vnd.oci.image.config.v1+json, application/json"},
        allowed_hosts=allowed_reg_hosts,
        allowed_auth_hosts=auth_hosts,
        auth_token=token,
        allow_blob_redirects=True,
        http_get=http_get,
    )
    actual_cfg_digest = "sha256:" + hashlib.sha256(blob_body).hexdigest()
    if actual_cfg_digest != cfg_digest:
        raise RegistryError(f"image config blob digest mismatch in {repo_tag}")
    try:
        cfg_json = json.loads(blob_body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RegistryError("invalid image config blob JSON") from exc
    if not isinstance(cfg_json, dict):
        raise RegistryError("unexpected image config blob format")

    labels = ((cfg_json.get("config") or {}).get("Labels") or {})
    if not isinstance(labels, dict):
        labels = {}
    rev = str(labels.get("org.opencontainers.image.revision") or "").strip().lower()
    if not _SHA40_RE.fullmatch(rev):
        raise RegistryError(f"missing/invalid revision label in {repo_tag}")
    version = str(labels.get("org.opencontainers.image.version") or "").strip()
    manifest_sha = str(labels.get("org.dokimasia.build.manifest_sha") or "").strip()
    extractor_sha = str(labels.get("org.dokimasia.extractor.source_sha") or "").strip()
    created_ts = _parse_iso_ts(cfg_json.get("created") or "")
    required = labels.get("org.dokimasia.requires_compose_schema", "")
    if required is None:
        raise RegistryError("invalid required Compose schema")
    raw_min_from = str(labels.get("org.dokimasia.min_upgrade_from") or "").strip()
    min_upgrade_from = raw_min_from if (raw_min_from and _CALVER_RE.fullmatch(raw_min_from)) else ""
    raw_step_tag = str(labels.get("org.dokimasia.stepping_stone_tag") or "").strip()
    stepping_stone_tag = raw_step_tag if (raw_step_tag and _SAFE_NAME_RE.fullmatch(raw_step_tag)) else ""
    raw_rb_min = str(labels.get("org.dokimasia.rollback_compatible_min_ver") or "").strip()
    rollback_compatible_min_ver = raw_rb_min if (raw_rb_min and _CALVER_RE.fullmatch(raw_rb_min)) else ""

    return {
        "repo_tag": repo_tag,
        "digest": top_digest,
        "arch_digest": arch_digest,
        "sha": rev,
        "version": version,
        "manifest_sha": manifest_sha,
        "extractor_source_sha": extractor_sha,
        "created_ts": created_ts,
        "requires_compose_schema": _parse_compose_schema(required),
        "min_upgrade_from": min_upgrade_from,
        "stepping_stone_tag": stepping_stone_tag,
        "rollback_compatible_min_ver": rollback_compatible_min_ver,
        "cached": False,
    }


def detect_deployment_mode() -> str:
    return "attested" if (_config_dir() / "deployed.json").is_file() else "compose"


def _inspect_self_container() -> dict | None:
    if not _docker_available():
        return None
    candidates = []
    hn = socket.gethostname().strip()
    if hn:
        candidates.append(hn)
    for fallback_name in ("dokimasia-admin", "dokimasia-ops"):
        if fallback_name not in candidates:
            candidates.append(fallback_name)
    for name in candidates:
        proc = _run_cmd(["docker", "inspect", name], timeout=10, check=False)
        if proc.returncode == 0 and proc.stdout.strip().startswith("["):
            try:
                rows = json.loads(proc.stdout)
                if isinstance(rows, list) and rows and isinstance(rows[0], dict):
                    return rows[0]
            except ValueError:
                pass
    return None


def _current_identity(mode: str, *, state: dict | None = None) -> tuple[str, str]:
    """Return `(current_sha, current_version)` for the live stack."""
    cur_ver = _dokimasia.__version__
    if mode == "attested":
        rec = _read_json_dict(_config_dir() / "deployed.json")
        sha = str(rec.get("commit") or "").strip().lower()
        return (sha if _SHA40_RE.fullmatch(sha) else ""), cur_ver
    self_info = _inspect_self_container()
    if isinstance(self_info, dict):
        labels = (self_info.get("Config") or {}).get("Labels") or {}
        sha = str(labels.get("org.opencontainers.image.revision") or "").strip().lower()
        ver = str(labels.get("org.opencontainers.image.version") or "").strip() or cur_ver
        if _SHA40_RE.fullmatch(sha):
            return sha, ver
    env_sha = str(os.environ.get("DOKIMASIA_BUILD_REVISION") or "").strip().lower()
    if _SHA40_RE.fullmatch(env_sha):
        return env_sha, cur_ver
    return "", cur_ver


def is_extractor_active(*, inst: _instance.InstanceConfig | None = None, deployment_mode: str = "compose") -> bool:
    if inst is not None and inst.features.attachment_extractor:
        return True
    if str(os.environ.get("DOKIMASIA_ATTACHMENT_EXTRACTION", "")).strip() == "1":
        return True
    if _docker_available():
        proc = _run_cmd(
            ["docker", "ps", "-aq", "--filter", "name=^/dokimasia-attachment-extractor$"],
            timeout=10, check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return True
    if deployment_mode == "attested":
        rec = _read_json_dict(_config_dir() / "deployed.json")
        if isinstance(rec.get("units"), dict) and "attachment-extractor" in rec["units"]:
            return True
    return False


def _image_names_for_mode(deployment_mode: str) -> tuple[str, str]:
    if deployment_mode == "attested":
        return "dokimasia-attested", "dokimasia-extractor-attested"
    return "dokimasia", "dokimasia-extractor"


def _blocked_shas(state: dict) -> dict[str, dict]:
    raw = state.get("blocked_shas")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, dict] = {}
    for sha, info in raw.items():
        if _SHA40_RE.fullmatch(str(sha)) and isinstance(info, dict):
            out[str(sha)] = dict(info)
    return out


def _updater_running() -> bool:
    if not _docker_available():
        return False
    try:
        proc = _run_cmd(
            ["docker", "ps", "-q", "--filter", "label=org.dokimasia.role=auto-updater"],
            timeout=10, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0 and bool(proc.stdout.strip())


def _misconfigured_backoff_fields(prev_state: dict, target_sha: str, ts: float) -> dict:
    if prev_state.get("misconfigured_sha") == target_sha:
        try:
            attempts = max(1, int(prev_state.get("misconfigured_attempts") or 0) + 1)
        except (TypeError, ValueError):
            attempts = 1
    else:
        attempts = 1
    backoff_s = min(MISCONFIGURED_MAX_BACKOFF_S, MISCONFIGURED_BASE_BACKOFF_S * (2 ** min(attempts - 1, 5)))
    return {
        "misconfigured_sha": target_sha,
        "misconfigured_attempts": attempts,
        "next_retry_at": round(ts + backoff_s, 3),
    }


def _failed_backoff_fields(prev_state: dict, target_sha: str, ts: float) -> dict:
    if prev_state.get("failed_sha") == target_sha:
        try:
            attempts = max(1, int(prev_state.get("failed_attempts") or 0) + 1)
        except (TypeError, ValueError):
            attempts = 1
    else:
        attempts = 1
    backoff_s = min(FAILED_MAX_BACKOFF_S, FAILED_BASE_BACKOFF_S * (2 ** min(attempts - 1, 5)))
    return {
        "failed_sha": target_sha,
        "failed_attempts": attempts,
        "next_retry_at": round(ts + backoff_s, 3),
    }


def _commit_check_state(
    candidate: dict,
    *,
    prev_updated_at,
    prev_checked_at=None,
    cand_sha: str = "",
    check_blocked: bool = False,
    check_updater: bool = False,
) -> dict:
    updater_active = _updater_running() if check_updater else False
    with _state_lock():
        latest = _read_json_dict(state_path())
        merged = dict(candidate)
        latest_blocked = _blocked_shas(latest)
        merged["blocked_shas"] = latest_blocked
        if latest.get("last_updated_at") is not None:
            merged["last_updated_at"] = latest["last_updated_at"]
        if latest.get("last_backup"):
            merged["last_backup"] = latest["last_backup"]
        if latest.get("last_backup_elapsed_s") is not None:
            merged["last_backup_elapsed_s"] = latest["last_backup_elapsed_s"]
        if latest.get("last_backup_size_bytes") is not None:
            merged["last_backup_size_bytes"] = latest["last_backup_size_bytes"]
        if latest.get("last_notified_sha"):
            merged["last_notified_sha"] = latest["last_notified_sha"]
        if latest.get("last_action_required_sha"):
            merged["last_action_required_sha"] = latest["last_action_required_sha"]

        concurrent_outcome = (
            (latest.get("last_updated_at") != prev_updated_at or latest.get("checked_at") != prev_checked_at)
            and latest.get("status") in ("updated", "blocked", "failed", "misconfigured", "action_required")
        )
        if latest.get("status") == "updating" and updater_active:
            merged["status"] = "updating"
            merged["last_result"] = str(latest.get("last_result") or merged.get("last_result") or "")[:160]
        elif check_blocked and cand_sha and cand_sha in latest_blocked:
            b_info = latest_blocked[cand_sha]
            merged["status"] = "blocked"
            merged["blocked_sha"] = cand_sha
            merged["blocked_reason"] = str(b_info.get("reason") or "previous update failed")[:160]
        elif concurrent_outcome:
            merged["status"] = str(latest["status"])
            merged["last_result"] = str(latest.get("last_result") or merged.get("last_result") or "")[:160]
            if latest.get("current_sha"):
                merged["current_sha"] = latest["current_sha"]
            if latest.get("current_version"):
                merged["current_version"] = latest["current_version"]
            if latest.get("blocked_sha"):
                merged["blocked_sha"] = latest["blocked_sha"]
                merged["blocked_reason"] = str(latest.get("blocked_reason") or "")[:160]
            if latest.get("misconfigured_sha"):
                merged["misconfigured_sha"] = latest["misconfigured_sha"]
                merged["misconfigured_attempts"] = latest.get("misconfigured_attempts", 1)
                merged["next_retry_at"] = latest.get("next_retry_at", 0.0)
            if latest.get("failed_sha"):
                merged["failed_sha"] = latest["failed_sha"]
                merged["failed_attempts"] = latest.get("failed_attempts", 1)
                merged["next_retry_at"] = latest.get("next_retry_at", 0.0)
        if (
            merged.get("status") not in ("up_to_date", "updated", "blocked")
            and cand_sha
            and latest.get("misconfigured_sha") == cand_sha
            and "misconfigured_sha" not in merged
            and "failed_sha" not in merged
        ):
            merged["misconfigured_sha"] = latest["misconfigured_sha"]
            merged["misconfigured_attempts"] = int(latest.get("misconfigured_attempts") or 1)
            if latest.get("next_retry_at") is not None:
                merged["next_retry_at"] = float(latest["next_retry_at"])
        if (
            merged.get("status") not in ("up_to_date", "updated", "blocked")
            and cand_sha
            and latest.get("failed_sha") == cand_sha
            and "failed_sha" not in merged
            and "misconfigured_sha" not in merged
        ):
            merged["failed_sha"] = latest["failed_sha"]
            merged["failed_attempts"] = int(latest.get("failed_attempts") or 1)
            if latest.get("next_retry_at") is not None:
                merged["next_retry_at"] = float(latest["next_retry_at"])
        _atomic_json(state_path(), merged)
        return merged


def check_for_update(
    cfg: _instance.AutoUpdateCfg | None = None,
    *,
    inst: _instance.InstanceConfig | None = None,
    now: float | None = None,
    http_get=None,
) -> dict:
    """Inspect remote registry tags/digests, run consistency gates, and persist status."""
    resolved_inst = inst
    if resolved_inst is None and _instance.has_explicit_instance():
        resolved_inst = _instance.current_instance()
    au = cfg or resolve_config(inst=resolved_inst)
    ts = time.time() if now is None else float(now)
    dep_mode = detect_deployment_mode()
    with _state_lock():
        state = _read_json_dict(state_path())
    prev_updated_at = state.get("last_updated_at")
    prev_checked_at = state.get("checked_at")
    prev_status = str(state.get("status") or "")
    prev_result = str(state.get("last_result") or "")
    current_sha, current_version = _current_identity(dep_mode, state=state)
    blocked = _blocked_shas(state)

    app_img, ext_img = _image_names_for_mode(dep_mode)
    tag = "latest" if au.channel == "releases" else "edge"

    base_state = {
        "version": 1,
        "enabled": au.enabled,
        "channel": au.channel,
        "mode": au.mode,
        "deployment_mode": dep_mode,
        "checked_at": ts,
        "current_version": current_version,
        "current_sha": current_sha,
        "last_updated_at": state.get("last_updated_at"),
        "last_result": state.get("last_result", ""),
        "last_backup": state.get("last_backup", ""),
        "last_notified_sha": state.get("last_notified_sha", ""),
        "blocked_shas": blocked,
        "cached_tag_meta": state.get("cached_tag_meta"),
    }

    if not au.enabled:
        base_state["status"] = "disabled"
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at)

    try:
        cand = inspect_remote_image(
            au.registry_prefix,
            app_img,
            tag,
            cached_meta=state.get("cached_tag_meta"),
            http_get=http_get,
        )
    except RegistryError as exc:
        base_state.update({
            "status": "error",
            "last_result": f"registry check failed: {exc}",
            "available_version": state.get("available_version", ""),
            "available_sha": state.get("available_sha", ""),
        })
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, check_updater=True)

    base_state["cached_tag_meta"] = {
        "repo_tag": cand["repo_tag"],
        "digest": cand["digest"],
        "arch_digest": cand["arch_digest"],
        "sha": cand["sha"],
        "version": cand["version"],
        "manifest_sha": cand["manifest_sha"],
        "extractor_source_sha": cand["extractor_source_sha"],
        "created_ts": cand["created_ts"],
        "requires_compose_schema": cand.get("requires_compose_schema", 1),
        "min_upgrade_from": str(cand.get("min_upgrade_from") or ""),
        "stepping_stone_tag": str(cand.get("stepping_stone_tag") or ""),
        "rollback_compatible_min_ver": str(cand.get("rollback_compatible_min_ver") or ""),
    }
    cand_sha = cand["sha"]
    cand_ver = cand["version"] or current_version
    base_state["available_version"] = cand_ver
    base_state["available_sha"] = cand_sha

    if prev_status == "error" and prev_result.startswith("registry check failed:"):
        base_state["last_result"] = ""

    # Check if already current or if release tag points to an older version (never downgrade).
    up_to_date = False
    if current_sha and cand_sha == current_sha:
        up_to_date = True
    else:
        c_tup = _parse_ver(cand_ver)
        cur_tup = _parse_ver(current_version)
        if au.channel == "releases" and c_tup is not None and cur_tup is not None:
            if c_tup < cur_tup or (not current_sha and c_tup == cur_tup):
                up_to_date = True

    if up_to_date:
        base_state["status"] = "up_to_date"
        if not (
            prev_status in ("updated", "up_to_date")
            and state.get("current_sha") == current_sha
            and prev_result.startswith("updated to ")
        ):
            base_state["last_result"] = ""
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_updater=True)

    # Circuit breaker for permanent failures on this exact SHA.
    if cand_sha in blocked:
        b_info = blocked[cand_sha]
        base_state["status"] = "blocked"
        base_state["blocked_sha"] = cand_sha
        base_state["blocked_reason"] = str(b_info.get("reason") or "previous update failed")[:160]
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    # Backoff gate for repeated misconfigured failures on this exact SHA.
    if (
        prev_status == "misconfigured"
        and state.get("misconfigured_sha") == cand_sha
        and float(state.get("next_retry_at") or 0.0) > ts
    ):
        base_state["status"] = "misconfigured"
        base_state["last_result"] = prev_result[:160]
        base_state["misconfigured_sha"] = cand_sha
        base_state["misconfigured_attempts"] = int(state.get("misconfigured_attempts") or 1)
        base_state["next_retry_at"] = float(state.get("next_retry_at") or 0.0)
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    # Backoff gate for repeated unblocked failures (e.g. BackupError) on this exact SHA.
    if (
        prev_status == "failed"
        and state.get("failed_sha") == cand_sha
        and float(state.get("next_retry_at") or 0.0) > ts
    ):
        base_state["status"] = "failed"
        base_state["last_result"] = prev_result[:160]
        base_state["failed_sha"] = cand_sha
        base_state["failed_attempts"] = int(state.get("failed_attempts") or 1)
        base_state["next_retry_at"] = float(state.get("next_retry_at") or 0.0)
        return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    # Settle window gate (gives multi-arch + extractor workflows time to settle).
    created_ts = cand.get("created_ts")
    if au.settle_seconds > 0 and isinstance(created_ts, (int, float)):
        age = ts - float(created_ts)
        if age < au.settle_seconds:
            base_state["status"] = "waiting_settle"
            return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    # Enforce optional `org.dokimasia.min_upgrade_from` / `org.dokimasia.stepping_stone_tag`
    # baseline prerequisite BEFORE attested sha/extractor checks so stepping-stone targets
    # receive full sha-<step_sha> and extractor verification.
    host_schema = _current_compose_schema()
    min_from = str(cand.get("min_upgrade_from") or "").strip()
    step_tag = str(cand.get("stepping_stone_tag") or "").strip()
    cur_v = _parse_ver(current_version)
    min_v = _parse_ver(min_from) if min_from else None
    stepping_stone_active = False
    if min_v is not None and cur_v is not None and cur_v < min_v:
        # Standard Compose pins :latest/:edge in compose.yaml and cannot pull an arbitrary
        # older tag via apply_compose_update; hold cleanly with action_required (0 SHA block).
        if dep_mode == "attested" and step_tag:
            try:
                step_cand = inspect_remote_image(
                    au.registry_prefix, app_img, step_tag, http_get=http_get
                )
                step_req = int(step_cand.get("requires_compose_schema", 1))
                step_v = _parse_ver(str(step_cand.get("version") or ""))
                if (
                    step_req <= host_schema
                    and step_cand.get("sha")
                    and (step_v is None or step_v > cur_v)
                ):
                    cand = step_cand
                    cand_sha = step_cand["sha"]
                    cand_ver = step_cand.get("version") or step_tag
                    base_state["available_version"] = cand_ver
                    base_state["available_sha"] = cand_sha
                    base_state["stepping_stone_active"] = True
                    base_state["stepping_stone_tag"] = step_tag
                    stepping_stone_active = True
            except RegistryError:
                pass
        if not stepping_stone_active:
            base_state["status"] = "action_required"
            base_state["available_requires_compose_schema"] = int(cand.get("requires_compose_schema", 1))
            base_state["host_compose_schema"] = host_schema
            if step_tag:
                base_state["stepping_stone_tag"] = step_tag
            base_state["last_result"] = f"baseline upgrade to {min_from} required first; see docs/updating.md"
            return _commit_check_state(
                base_state,
                prev_updated_at=prev_updated_at,
                prev_checked_at=prev_checked_at,
                cand_sha=cand_sha,
                check_blocked=True,
                check_updater=True,
            )

    # In attested mode, verify immutable :sha-<sha> tag is published and matches :<tag>'s commit/manifest.
    # (No-cache vYYYY.M.N tag builds on the same commit can yield a newer arch_digest for :sha-<sha>
    # than :edge while keeping the identical git revision and source manifest; release-train verifies
    # all 7 manifests and /app bytes against git archive on pull.)
    if dep_mode == "attested":
        try:
            sha_cand = inspect_remote_image(
                au.registry_prefix, app_img, f"sha-{cand_sha}", http_get=http_get
            )
            manifest_mismatch = bool(
                cand.get("manifest_sha")
                and sha_cand.get("manifest_sha") != cand["manifest_sha"]
            )
            if sha_cand["sha"] != cand_sha or manifest_mismatch:
                base_state["status"] = "waiting_settle"
                return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)
        except RegistryError:
            base_state["status"] = "waiting_settle"
            return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    # Multi-image consistency gate for attachment-extractor.
    ext_active = is_extractor_active(inst=resolved_inst, deployment_mode=dep_mode)
    if ext_active:
        ext_ref = f"sha-{cand_sha}" if dep_mode == "attested" else tag
        try:
            ext_cand = inspect_remote_image(
                au.registry_prefix, ext_img, ext_ref, http_get=http_get
            )
        except RegistryError:
            base_state["status"] = "waiting_extractor"
            return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)
        if ext_cand["sha"] != cand_sha:
            base_state["status"] = "waiting_extractor"
            return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)

    base_state["status"] = "update_available"
    base_state["extractor_active"] = ext_active
    cand_req = int(cand.get("requires_compose_schema", 1))
    base_state.update(available_requires_compose_schema=cand_req, host_compose_schema=host_schema)
    if cand_req > host_schema and (dep_mode == "compose" or au.mode != "apply"):
        base_state["status"] = "action_required"
        base_state["last_result"] = f"host compose upgrade required (schema {host_schema} to {cand_req}); see docs/updating.md"
    return _commit_check_state(base_state, prev_updated_at=prev_updated_at, prev_checked_at=prev_checked_at, cand_sha=cand_sha, check_blocked=True, check_updater=True)


def _portal_link() -> str:
    if _instance.has_explicit_instance():
        url = _instance.current_instance().instance.public_url
        return (url.rstrip("/") + "/?weergave=status") if url else ""
    return ""


def _validate_notification_text(text: str, *, portal_link: str = "") -> str:
    body = str(text or "").strip()
    if not body or len(body) > 800:
        raise ValueError("auto-update notice length out of bounds")
    if "@" in body or any(sym in body for sym in ("€", "$", "£")):
        raise ValueError("auto-update notice failed privacy check")
    if re.search(r"\b(?:EUR|USD|GBP)\b", body) or re.search(r"\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b", body):
        raise ValueError("auto-update notice failed privacy check")
    if re.search(r"\b(?:PGPASSWORD|OPENAI_API_KEY|ANTHROPIC_API_KEY|CARD_SECRET|IMAP_PW)\b", body, flags=re.I):
        raise ValueError("auto-update notice failed secret hygiene check")
    for url in re.findall(r"https?://\S+", body, flags=re.I):
        if not portal_link or url != portal_link:
            raise ValueError("auto-update notice contains unexpected URL")
    non_url = body.replace(portal_link, "") if portal_link else body
    if "/" in non_url or "\\" in non_url or re.search(r"\b[\w.-]+\s*=", non_url):
        raise ValueError("auto-update notice contains a path or assignment")
    return body


def _sanitize_notice_detail(detail: str) -> str:
    """Only fixed local outcomes can be exposed. Commands may contain credentials."""
    if detail.startswith("unexpected updater error (OSError)"):
        return "OSError"
    if "dokimasia_backup" in detail:
        return "PostgreSQL role dokimasia_backup is missing or NOLOGIN"
    if "DOKIMASIA_BACKUP_PGPASSWORD" in detail:
        return "missing DOKIMASIA_BACKUP_PGPASSWORD in migrate service env"
    if detail in (
        "deploy failed; previous containers and main restored",
        "deploy failed mid-cutover",
        "database migrate failed after deploy",
        "post-update verify and integrity check failed",
        "post-update verify failed",
        "post-update integrity check failed",
        "pre-start migrate failed; existing containers untouched",
        "post-update health check failed; previous images restored",
        "post-update health check failed; rollback incomplete",
        "post-migration verification failed; schema migrated so rollback skipped",
    ):
        return detail
    from . import i18n
    return i18n.t("auto_update.reason.status")


def _format_notification(
    event: str,
    *,
    channel: str,
    version: str,
    sha: str,
    detail: str = "",
    backup_name: str = "",
    portal_link: str = "",
) -> str:
    from . import i18n
    if channel not in ("edge", "releases"):
        channel = "unknown"
    if not _SHA40_RE.fullmatch(sha):
        sha = ""
    if len(version) > 48 or not _CALVER_RE.fullmatch(version) or not version.isascii():
        version = ""
    ver_disp = version if not version or version.startswith("v") else f"v{version}"
    ref = f"{ver_disp} ({sha[:7]})" if (ver_disp and sha) else (sha[:7] or ver_disp or "unknown")
    clean_detail = _sanitize_notice_detail(detail)
    clean_backup = Path(backup_name).name if backup_name else ""
    if not re.fullmatch(r"pre-update-[0-9]+(?:T[0-9]{6}Z-v[0-9]+-to-v[0-9]+-[a-f0-9]{7})?\.dump", clean_backup):
        clean_backup = ""
    if event == "action_required":
        # Never interpolate command output, checkout paths or arbitrary image labels.
        reason_key = {
            "external compose layout": "external",
            "missing host upgrade helper": "missing",
            "custom managed files": "custom",
        }.get(detail, "schema")
        reason = i18n.t(f"auto_update.reason.{reason_key}")
        clean_backup = ""
        lines = [i18n.t("auto_update.notify.action_required", ref=ref, reason=reason)]
    elif event == "update_available":
        lines = [i18n.t("auto_update.notify.available", ref=ref, channel=channel)]
    elif event == "updated":
        lines = [i18n.t("auto_update.notify.updated", ref=ref, channel=channel)]
    elif event == "rolled_back":
        lines = [i18n.t("auto_update.notify.rolled_back", ref=ref, reason=clean_detail or "error")]
    elif event == "misconfigured":
        lines = [i18n.t("auto_update.notify.misconfigured", reason=clean_detail or "configuration")]
    else:
        lines = [i18n.t("auto_update.notify.failed", ref=ref, reason=clean_detail or "error")]
    if clean_backup:
        lines.append(i18n.t("auto_update.notify.backup", name=clean_backup))
    if portal_link:
        lines.append(f"Open: {portal_link}")
    text = "\n".join(lines)
    return _validate_notification_text(text, portal_link=portal_link)


def enqueue_notification(
    event: str,
    *,
    channel: str,
    version: str,
    sha: str,
    detail: str = "",
    backup_name: str = "",
    now: float | None = None,
) -> dict:
    ts = time.time() if now is None else float(now)
    portal_link = _portal_link()
    text = _format_notification(
        event,
        channel=channel,
        version=version,
        sha=sha,
        detail=detail,
        backup_name=backup_name,
        portal_link=portal_link,
    )
    day = dt.datetime.fromtimestamp(ts, dt.timezone.utc).date().isoformat()
    if event == "misconfigured":
        digest12 = hashlib.sha256((detail or "misconfigured").encode("utf-8")).hexdigest()[:12]
        txn_key = f"auto-update:misconfigured:{digest12}:{day}"
    elif event == "update_available":
        txn_key = f"auto-update:available:{sha[:12]}"
    elif event == "action_required":
        txn_key = f"auto-update:action_required:{sha}"
    else:
        txn_key = f"auto-update:{event}:{sha[:12]}:{day}"

    outbox = _read_json_dict(outbox_path())
    items = list(outbox.get("items") or []) if isinstance(outbox.get("items"), list) else []
    if not any(isinstance(it, dict) and it.get("txn_key") == txn_key for it in items):
        items.append({
            "event": event,
            "sha": sha,
            "txn_key": txn_key,
            "text": text,
            "portal_link": portal_link,
            "created_at": ts,
        })
    _atomic_json(outbox_path(), {"version": 1, "items": items[-10:]})
    pub = _admin_pub_dir()
    if pub is not None and pub.is_dir() and os.access(pub, os.W_OK):
        try:
            from . import admin_controller as _admin_controller

            _admin_controller.append_update_event(
                {
                    "kind": event,
                    "channel": channel,
                    "version": version,
                    "sha": sha,
                    "detail": detail,
                    "backup_name": backup_name,
                    "txn_key": txn_key,
                },
                pub_dir=pub,
                now=ts,
            )
        except OSError:
            pass
    return items[-1]


def _notify_action_required(state: dict, *, now=None) -> dict:
    sha = state.get("available_sha")
    with _state_lock():
        latest = _read_json_dict(state_path()) or dict(state)
        if (not sha or latest.get("available_sha") != sha or latest.get("status") != "action_required"
                or latest.get("last_action_required_sha") == sha):
            return latest
        enqueue_notification(
            "action_required", channel=latest["channel"], version=latest.get("available_version") or "",
            sha=sha, detail=latest.get("last_result", ""), now=now,
        )
        latest["last_action_required_sha"] = sha
        _atomic_json(state_path(), latest)
        return latest


def _operator_recipient(inst: _instance.InstanceConfig | None) -> str | None:
    if inst is not None:
        ops = inst.operator_labels
        if not ops:
            return None
        return inst.mailboxes[ops[0]].alert_recipient
    if _instance.has_explicit_instance():
        cfg = _instance.current_instance()
        ops = cfg.operator_labels
        if not ops:
            return None
        return cfg.mailboxes[ops[0]].alert_recipient
    return None


def flush_notification_outbox(*, inst: _instance.InstanceConfig | None = None) -> tuple[int, int]:
    """Deliver pending auto-update notices to the operator recipient. Returns `(sent_count, remaining_count)`."""
    path = outbox_path()
    if not path.is_file():
        return 0, 0
    raw = _read_json_dict(path)
    items = list(raw.get("items") or []) if isinstance(raw.get("items"), list) else []
    if not items:
        path.unlink(missing_ok=True)
        return 0, 0

    cfg_inst = inst
    if cfg_inst is None and _instance.has_explicit_instance():
        cfg_inst = _instance.current_instance()
    recipient = _operator_recipient(cfg_inst)
    if not recipient:
        # Never deliver operator-only infra messages without an explicit operator mailbox.
        path.unlink(missing_ok=True)
        return 0, 0

    # The host bridge imports the backup launcher with stdlib Python only.
    from . import notify as _notify

    if _notify.backend_name(inst=cfg_inst, recipient=recipient) == "none":
        path.unlink(missing_ok=True)
        return 0, 0
    if not _notify.notifications_ready(inst=cfg_inst, recipient=recipient):
        return 0, len(items)

    notifier = _notify.get_notifier(inst=cfg_inst, recipient=recipient)
    remaining: list[dict] = []
    sent_count = 0
    for idx, item in enumerate(items):
        if not isinstance(item, dict) or not item.get("text"):
            continue
        try:
            text = _validate_notification_text(str(item["text"]), portal_link=_portal_link())
        except ValueError:
            # Drop malformed/legacy unverified payload rather than retrying forever.
            continue
        txn_key = str(item.get("txn_key") or "").strip() or None
        try:
            notifier.send(
                recipient,
                text,
                txn_key=txn_key,
                operator_only=True,
                message_kind="ops",
            )
            sent_count += 1
        except _notify.NotifyRoutingError:
            continue
        except Exception:
            remaining.extend(items[idx:])
            break

    if remaining:
        _atomic_json(path, {"version": 1, "items": remaining})
    else:
        path.unlink(missing_ok=True)
    return sent_count, len(remaining)


def _discover_postgres_container(compose_project: str = "dokimasia") -> str:
    if not compose_project:
        raise BackupError("missing Compose database project")
    proc = _run_cmd(
        [
            "docker", "ps", "-q",
            "--filter", f"label=com.docker.compose.project={compose_project}",
            "--filter", "label=com.docker.compose.service=postgres",
        ],
        timeout=10, check=False,
    )
    ids = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if proc.returncode or len(ids) != 1:
        raise BackupError("expected exactly one running postgres in the selected Compose project")
    return ids[0]


def _query_db_migration_version(pg_container: str, *, pg_user: str, pg_db: str) -> int:
    has_tbl = _run_cmd(
        [
            "docker", "exec", pg_container, "psql", "-X", "-U", pg_user, "-d", pg_db,
            "-v", "ON_ERROR_STOP=1", "-Atqc",
            "BEGIN READ ONLY; SET LOCAL statement_timeout=5000; "
            "SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL; ROLLBACK;",
        ],
        timeout=15, check=False,
    )
    if has_tbl.returncode != 0:
        raise BackupError("failed to query database migration state")
    if has_tbl.stdout.strip() == "f":
        return 0
    if has_tbl.stdout.strip() != "t":
        raise BackupError("unexpected migration ledger probe output")
    max_proc = _run_cmd(
        [
            "docker", "exec", pg_container, "psql", "-X", "-U", pg_user, "-d", pg_db,
            "-v", "ON_ERROR_STOP=1", "-Atqc",
            "BEGIN READ ONLY; SET LOCAL statement_timeout=5000; "
            "SELECT COALESCE(MAX(version), 0) FROM dokimasia.schema_migration; ROLLBACK;",
        ],
        timeout=15, check=False,
    )
    if max_proc.returncode != 0:
        raise BackupError("failed to read schema_migration max version")
    try:
        return int(max_proc.stdout.strip().splitlines()[-1])
    except (IndexError, ValueError) as exc:
        raise BackupError("unexpected schema_migration version output") from exc


def _highest_migration_in_git(repo_root: Path, ref: str) -> int:
    proc = _run_cmd(
        ["git", "-c", f"safe.directory={repo_root}", "ls-tree", "--name-only", ref, "deploy/sql/"],
        cwd=repo_root, timeout=15, check=False,
    )
    if proc.returncode != 0:
        raise PermanentUpdateError(f"failed to list SQL migrations at {ref}")
    versions = [0]
    for line in proc.stdout.splitlines():
        m = _MIGRATION_FILE_RE.fullmatch(Path(line).name)
        if m:
            versions.append(int(m.group(1)))
    return max(versions)


def _highest_migration_in_image(image_ref: str) -> int:
    code = (
        "import pathlib, re; "
        "p = pathlib.Path('/app/deploy/sql'); "
        "vs = [int(m.group(1)) for e in p.iterdir() if (m := re.fullmatch(r'(\\d{3})-[a-z0-9][a-z0-9-]*\\.sql', e.name))] if p.is_dir() else [0]; "
        "print(max(vs, default=0))"
    )
    proc = _run_cmd(
        [
            "docker", "run", "--rm", "--network", "none", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--user", "10001:10001", "--entrypoint", "python", image_ref, "-c", code,
        ],
        timeout=30, check=False,
    )
    if proc.returncode != 0:
        raise PermanentUpdateError("failed to inspect SQL migrations in candidate image")
    try:
        return int(proc.stdout.strip())
    except ValueError as exc:
        raise PermanentUpdateError("unexpected migration version from candidate image") from exc


def _attested_backup_config() -> dict:
    """Resolve the same per-service credentials as Compose, held in memory only."""
    from . import deployed

    cmd = list(deployed.compose(overlay=(_watch_root() / deployed.overlay_compose_path()).is_file()))
    proc = _run_cmd([*cmd, "config", "--format", "json"], cwd=_watch_root(), timeout=30, check=False)
    if proc.returncode:
        raise BackupError("failed to render attested backup configuration")
    return json.loads(proc.stdout)


def project_migration_credentials(rendered: dict, *, attested: bool) -> tuple[str, str, str]:
    """Bind the owner login, ledger query and dump to the same Compose database.

    Only the attested CLI rewrites operator loopback/socket endpoints. The
    normal Compose migrator consumes the service environment as rendered.
    """
    import psycopg2
    from psycopg2.extensions import parse_dsn

    from .service_env import container_dsn_for_migrate, migration_job_environment

    source = rendered["services"]["migrate"]["environment"]
    if attested:
        # The detached job receives only this explicit DSN, never ambient PG*.
        raw = container_dsn_for_migrate(migration_job_environment({}, rendered).get("DOKIMASIA_DSN", ""))
        defaults = {}
    else:
        from .migrate import resolve_dsn

        direct = any((source.get(k) or "").strip() for k in ("DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"))
        if source.get("PGHOSTADDR") or source.get("PGSERVICE"):
            raise ValueError("ambiguous migration environment")
        if not direct and not all((source.get(k) or "").strip() for k in ("PGHOST", "PGUSER", "PGDATABASE")):
            raise ValueError("missing rendered migration credentials")
        raw = resolve_dsn(env=source, host_side=False)
        defaults = source
    try:
        options = parse_dsn(raw)
    except (psycopg2.Error, ValueError):
        raise ValueError("invalid project migration DSN") from None

    # hostaddr supersedes host. Never infer that a remote IP or service file
    # names the container selected by the Compose project and service labels.
    if ("service" in options or options.get("hostaddr")
            or (options.get("host") or defaults.get("PGHOST") or "").lower() != "postgres"
            or (options.get("port") or defaults.get("PGPORT") or "5432") != "5432"):
        raise ValueError("migration must target the project's postgres service")
    owner = options.get("user") or defaults.get("PGUSER")
    database = options.get("dbname") or defaults.get("PGDATABASE") or owner
    password = options.get("password") or defaults.get("PGPASSWORD")
    if not owner or not database or not password:
        raise ValueError("missing migration owner or credentials")
    # psql treats a database name containing '=' or a URI as connection
    # parameters. Such a value cannot safely be used for the ledger probe.
    if ("=" in database or database.startswith(("postgres://", "postgresql://"))
            or (source.get("PGDATABASE") and source["PGDATABASE"] != database)):
        raise ValueError("migration database differs from project database")
    return owner, database, password


_BACKUP_ROLE_LOGIN_PROBE_SQL = (
    "SELECT COALESCE((SELECT CASE WHEN rolcanlogin THEN 't' ELSE 'f' END "
    "FROM pg_catalog.pg_roles WHERE rolname = 'dokimasia_backup'), 'missing')"
)


def _check_backup_role_login(pg_container: str, *, pg_user: str, pg_db: str) -> None:
    """Verify `dokimasia_backup` exists and has `rolcanlogin = true` (read-only probe)."""
    proc = _run_cmd(
        [
            "docker", "exec", pg_container, "psql", "-X", "-U", pg_user, "-d", pg_db,
            "-v", "ON_ERROR_STOP=1", "-Atqc",
            f"BEGIN READ ONLY; SET LOCAL statement_timeout=5000; {_BACKUP_ROLE_LOGIN_PROBE_SQL}; ROLLBACK;",
        ],
        timeout=15, check=False,
    )
    if proc.returncode != 0:
        raise BackupError("failed to query dokimasia_backup role status")
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    ans = lines[-1] if lines else ""
    if ans == "missing":
        raise BackupMisconfiguredError(
            "pre-migration backup misconfigured: PostgreSQL role dokimasia_backup is missing; "
            "set DOKIMASIA_BACKUP_PGPASSWORD on migrate and re-run migrate (see docs/updating.md)"
        )
    if ans == "f":
        raise BackupMisconfiguredError(
            "pre-migration backup misconfigured: PostgreSQL role dokimasia_backup is NOLOGIN; "
            "set DOKIMASIA_BACKUP_PGPASSWORD on migrate and re-run migrate (see docs/updating.md)"
        )
    if ans != "t":
        raise BackupError("unexpected dokimasia_backup role probe output")


def preflight_backup_readiness(
    *,
    candidate_max_version: int | None,
    cfg: _instance.AutoUpdateCfg,
    compose_project: str = "dokimasia",
    attested: bool = True,
    rendered: dict | None = None,
) -> dict:
    """Fail fast before pulling images if a migration backup requires missing creds or a NOLOGIN role."""
    if not cfg.backup_before_migration:
        return {"ok": True, "skipped": True}
    if rendered is None:
        rendered = _attested_backup_config()
    owner, database, _owner_password = project_migration_credentials(rendered, attested=attested)
    pg_container = _discover_postgres_container(compose_project=compose_project)
    db_ver = _query_db_migration_version(pg_container, pg_user=owner, pg_db=database)
    if candidate_max_version is not None and candidate_max_version <= db_ver:
        return {"ok": True, "migration_needed": False, "db_ver": db_ver}
    if db_ver >= 25:
        source = rendered["services"]["migrate"]["environment"]
        if not str(source.get("DOKIMASIA_BACKUP_PGPASSWORD") or "").strip():
            raise BackupMisconfiguredError(
                "pre-migration backup misconfigured: missing DOKIMASIA_BACKUP_PGPASSWORD "
                "in migrate service env (see docs/updating.md)"
            )
        _check_backup_role_login(pg_container, pg_user=owner, pg_db=database)
    return {"ok": True, "migration_needed": True, "db_ver": db_ver, "role_ready": db_ver >= 25}


def backup_database_if_migrating(
    *,
    candidate_max_version: int,
    target_sha: str,
    cfg: _instance.AutoUpdateCfg,
    compose_project: str = "dokimasia",
    backup_image: str,
    attested: bool = True,
    rendered: dict | None = None,
    stats_out: dict | None = None,
) -> tuple[str, int]:
    """Run a socketless dump job before a schema change, returning its basename and source version."""
    from .service_env import build_pg_uri

    try:
        if rendered is None:
            rendered = _attested_backup_config()
        source = rendered["services"]["migrate"]["environment"]
        owner, database, owner_password = project_migration_credentials(rendered, attested=attested)
        pg_container = _discover_postgres_container(compose_project=compose_project)
        db_ver = _query_db_migration_version(pg_container, pg_user=owner, pg_db=database)
        if candidate_max_version <= db_ver or not cfg.backup_before_migration:
            return "", db_ver

        # The role and its read-all grant first exist after 025. Never retry a
        # failed backup login as owner. The job checks the ledger again before dumping.
        bootstrap = db_ver < 25
        role = owner if bootstrap else "dokimasia_backup"
        key = "PGPASSWORD" if bootstrap else "DOKIMASIA_BACKUP_PGPASSWORD"
        password = owner_password if bootstrap else source.get(key)
        if not password:
            if bootstrap:
                raise BackupError(f"missing {key} for pre-migration backup")
            raise BackupMisconfiguredError(
                f"missing {key} in migrate service env for pre-migration backup (see docs/updating.md)"
            )
        if not bootstrap:
            _check_backup_role_login(pg_container, pg_user=owner, pg_db=database)
        db_net = rendered.get("networks", {}).get("db_worker_net") or {}
        admin_volume = rendered.get("volumes", {}).get("dokimasia_admin_backups") or {}
        network = db_net.get("name") or f"{compose_project}_db_worker_net"
        volume = admin_volume.get("name") or f"{compose_project}_dokimasia_admin_backups"
        if not _SAFE_NAME_RE.fullmatch(volume) or not _SAFE_NAME_RE.fullmatch(network):
            raise BackupError("invalid backup volume or database network")
        dsn = build_pg_uri(
            user=role, password=password, host="postgres", port="5432", dbname=database,
        )
        # Bridge callers provide the verified attested tag. Resolve it once so
        # the job always runs by immutable image ID, without a pull.
        if not _DIGEST_RE.fullmatch(backup_image):
            fmt = '{{.Id}} {{index .Config.Labels "org.opencontainers.image.revision"}}'
            image = _run_cmd(["docker", "image", "inspect", "-f", fmt, backup_image], check=False, timeout=15)
            backup_image, _, revision = image.stdout.strip().partition(" ")
            if image.returncode or not _DIGEST_RE.fullmatch(backup_image) or revision != target_sha:
                raise BackupError("backup image missing or revision changed")
        backup_timeout = int(getattr(cfg, "backup_timeout_seconds", 1200) or 1200)
        cmd = [
            "docker", "run", "--rm", "-i", "--pull", "never", "--read-only",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
            "--user", "10001:10001", "--network", network, "--no-healthcheck",
            "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=64m",
            "--mount", f"type=volume,source={volume},target=/admin-backups",
            "--entrypoint", "python", backup_image, "-m", "dokimasia.backup_job", "create",
            "--backup-dir", "/admin-backups", "--dsn-stdin",
            "--expected-schema-version", str(db_ver),
            "--from-version", str(db_ver), "--to-version", str(candidate_max_version),
            "--target-sha", target_sha, "--retain", str(cfg.backup_retain),
            "--timeout", str(backup_timeout),
        ]
        if bootstrap:
            cmd.append("--bootstrap-readonly")
        # No credentials on argv, Docker inspect, or a persisted env file.
        started = time.monotonic()
        try:
            proc = subprocess.run(cmd, input=dsn, capture_output=True, text=True, timeout=backup_timeout + 30, check=False)
        except subprocess.TimeoutExpired:
            elapsed_s = time.monotonic() - started
            raise BackupError(
                f"pre-migration backup timed out after {elapsed_s:.1f}s (limit {backup_timeout}s)"
            ) from None
        elapsed_s = round(time.monotonic() - started, 1)
        if proc.returncode:
            raise BackupError(f"isolated backup failed (rc={proc.returncode}, elapsed {elapsed_s:.1f}s)")
        result = json.loads(proc.stdout)
        name = result["metadata"]["filename"]
        if (result["ok"] is not True
                or not re.fullmatch(rf"pre-update-[0-9]{{8}}T[0-9]{{6}}Z-v{db_ver}-to-v{candidate_max_version}-{target_sha[:7]}[.]dump", name)
                or result["metadata"]["backup_role"] != role
                or result["metadata"]["schema_version"] != db_ver
                or result["sha256_path"] != f"/admin-backups/{name}.sha256"
                or not re.fullmatch("[a-f0-9]{64}", result["sha256"])):
            raise BackupError("invalid isolated backup result")
        if stats_out is not None:
            stats_out["elapsed_s"] = elapsed_s
            size_bytes = result.get("size_bytes")
            if not isinstance(size_bytes, int) or isinstance(size_bytes, bool):
                size_bytes = (result.get("metadata") or {}).get("size_bytes")
            if isinstance(size_bytes, int) and not isinstance(size_bytes, bool) and size_bytes >= 0:
                stats_out["size_bytes"] = size_bytes
        return name, db_ver
    except BackupMisconfiguredError:
        raise
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        raise BackupError(f"pre-migration backup failed ({type(exc).__name__})") from None


def _validate_host_path(raw: str, field: str) -> str:
    text = str(raw or "").strip()
    if not text or "\x00" in text or "\n" in text or "\r" in text or "," in text:
        raise MisconfiguredError(f"invalid host path for {field}")
    p = Path(text)
    if not p.is_absolute() or ".." in p.parts:
        raise MisconfiguredError(f"unsafe host path for {field}: must be clean absolute path")
    return text


def build_detached_updater_cmd(
    self_info: dict,
    *,
    deployment_mode: str,
    target_sha: str,
    target_version: str,
    channel: str,
    app_ref: str,
    extractor_ref: str = "",
    environ=None,
    now: float | None = None,
) -> tuple[list[str], str, dict[str, str]]:
    """Construct hardened `docker run --detach` command using the current trusted ops image."""
    env = os.environ if environ is None else environ
    image_id = str(self_info.get("Image") or "").strip()
    if not _DIGEST_RE.fullmatch(image_id):
        raise MisconfiguredError("current ops container has invalid image ID")
    if not _SHA40_RE.fullmatch(target_sha):
        raise ValueError("invalid target SHA")

    ts = time.time() if now is None else float(now)
    stamp = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y%m%dT%H%M%S")
    container_name = f"auto-updater-{stamp}-{target_sha[:7]}"
    if container_name.startswith("dokimasia-"):
        raise AssertionError("updater container must never use dokimasia- prefix")

    cfg = self_info.get("Config") or {}
    hcfg = self_info.get("HostConfig") or {}
    labels = cfg.get("Labels") or {}
    compose_project = str(labels.get("com.docker.compose.project") or "dokimasia").strip()
    compose_wd = str(labels.get("com.docker.compose.project.working_dir") or "").strip()
    compose_files = str(labels.get("com.docker.compose.project.config_files") or "").strip()

    if deployment_mode == "compose":
        if not compose_wd or not compose_files:
            raise MisconfiguredError("ops container missing Docker Compose project labels")
        compose_wd = _validate_host_path(compose_wd, "compose working_dir")
        validated_files: list[str] = []
        for raw_cf in compose_files.split(","):
            cf = raw_cf.strip()
            if not cf:
                continue
            p = Path(cf)
            if p.name.startswith("auto-update-rollback-") and p.name.endswith(".json"):
                continue
            if not p.is_absolute():
                cf = str(Path(compose_wd) / p)
            validated_files.append(_validate_host_path(cf, "compose config_file"))
        if not validated_files:
            raise MisconfiguredError("no compose config files found on ops container")
        compose_files = ",".join(validated_files)

    cmd: list[str] = [
        "docker", "run", "--detach", "--rm",
        "--name", container_name,
        "--read-only",
        "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=128m",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges:true",
        "--pids-limit", "128",
        "--memory", "512m",
        "--label", "org.dokimasia.role=auto-updater",
        "--label", f"org.dokimasia.target_sha={target_sha}",
    ]

    user = str(cfg.get("User") or "").strip()
    if user:
        cmd.extend(["--user", user])
    for gid in (hcfg.get("GroupAdd") or []):
        gid_s = str(gid).strip()
        if gid_s:
            cmd.extend(["--group-add", gid_s])

    mounted_targets: set[str] = set()
    for m in (self_info.get("Mounts") or []):
        if not isinstance(m, dict):
            continue
        mtype = m.get("Type")
        dest = str(m.get("Destination") or "").strip()
        rw = bool(m.get("RW"))
        if not dest or dest == "/tmp":
            continue
        dest = _validate_host_path(dest, "mount target")
        if mtype == "volume":
            src = str(m.get("Name") or "").strip()
            if not src or not _SAFE_NAME_RE.fullmatch(src):
                continue
            spec = f"type=volume,source={src},target={dest}"
        elif mtype == "bind":
            src = _validate_host_path(str(m.get("Source") or ""), "mount source")
            spec = f"type=bind,source={src},target={dest}"
        else:
            continue
        if not rw:
            spec += ",readonly"
        cmd.extend(["--mount", spec])
        mounted_targets.add(dest)

    if "/var/run/docker.sock" not in mounted_targets:
        raise MisconfiguredError("ops container does not have /var/run/docker.sock mounted")

    if deployment_mode == "compose":
        wd_path = Path(compose_wd)
        if not any(Path(t) == wd_path or wd_path.is_relative_to(Path(t)) for t in mounted_targets):
            cmd.extend(["--mount", f"type=bind,source={compose_wd},target={compose_wd},readonly"])
            mounted_targets.add(compose_wd)
        for cf in compose_files.split(","):
            cf_path = Path(cf)
            if not any(Path(t) == cf_path or cf_path.is_relative_to(Path(t)) for t in mounted_targets):
                cmd.extend(["--mount", f"type=bind,source={cf},target={cf},readonly"])
                mounted_targets.add(cf)
        # Compose resolves optional per-service lists at the host config path.
        for mount in self_info.get("Mounts") or []:
            if mount.get("Type") != "bind":
                continue
            dest = str(mount.get("Destination") or "")
            if dest == "/config":
                src = _validate_host_path(str(mount["Source"]), "config directory")
            elif dest == "/config/instance.toml":
                src = _validate_host_path(str(Path(str(mount["Source"])).parent), "config directory")
            else:
                continue
            if not any(Path(src).is_relative_to(t) for t in mounted_targets):
                cmd.extend(["--mount", f"type=bind,source={src},target={src},readonly"])
                mounted_targets.add(src)
        for env_key in ("DOKIMASIA_ENV_FILE", "DOKIMASIA_PORTAL_ENV_FILE", "DOKIMASIA_SECRETS_FILE"):
            raw_ef = str(env.get(env_key) or "").strip()
            if not raw_ef:
                continue
            ef_path = Path(raw_ef)
            if not ef_path.is_absolute():
                ef_path = wd_path / ef_path
            ef_str = _validate_host_path(str(ef_path), env_key)
            ef_obj = Path(ef_str)
            if not any(Path(t) == ef_obj or ef_obj.is_relative_to(Path(t)) for t in mounted_targets):
                cmd.extend(["--mount", f"type=bind,source={ef_str},target={ef_str},readonly"])
                mounted_targets.add(ef_str)
    else:
        for env_key in ("DOKIMASIA_ENV_FILE", "DOKIMASIA_SECRETS_FILE"):
            raw_ef = str(env.get(env_key) or "").strip()
            if not raw_ef:
                continue
            ef_path = Path(raw_ef)
            if not ef_path.is_absolute():
                if not compose_wd:
                    raise MisconfiguredError(f"relative {env_key} requires compose working_dir")
                ef_path = Path(compose_wd) / ef_path
            ef_str = _validate_host_path(str(ef_path), env_key)
            ef_obj = Path(ef_str)
            if not any(Path(t) == ef_obj or ef_obj.is_relative_to(Path(t)) for t in mounted_targets):
                cmd.extend(["--mount", f"type=bind,source={ef_str},target={ef_str},readonly"])
                mounted_targets.add(ef_str)

    # Pass ONLY non-secret operational env vars; secrets never appear in docker inspect Env/Cmd.
    for key in NON_SECRET_UPDATER_ENV:
        val = str(env.get(key) or "").strip()
        if key == "DOKIMASIA_COMPOSE_SCHEMA" and val:
            val = str(_current_compose_schema(env))
        if val:
            cmd.extend(["-e", f"{key}={val}"])

    cmd.extend([
        "--entrypoint", "python",
        image_id,
        "-m", "dokimasia.auto_update",
        "--run-detached",
        "--track", deployment_mode,
        "--target-sha", target_sha,
        "--target-version", target_version or "",
        "--channel", channel,
        "--app-ref", app_ref,
    ])
    if extractor_ref:
        cmd.extend(["--extractor-ref", extractor_ref])
    if compose_project:
        cmd.extend(["--compose-project", compose_project])
    if compose_wd:
        cmd.extend(["--compose-working-dir", compose_wd])
    if compose_files:
        cmd.extend(["--compose-files", compose_files])

    meta = {
        "container_name": container_name,
        "compose_project": compose_project,
        "compose_working_dir": compose_wd,
        "compose_files": compose_files,
    }
    return cmd, container_name, meta


def _save_spawn_state(
    check_state: dict,
    *,
    status: str,
    last_result: str | None = None,
    now: float | None = None,
) -> dict:
    ts = time.time() if now is None else float(now)
    with _state_lock():
        latest = _read_json_dict(state_path())
        merged = dict(check_state)
        if latest:
            if (latest.get("status") == "action_required"
                    and latest.get("available_sha") == check_state.get("available_sha")
                    and latest.get("checked_at") != check_state.get("checked_at")):
                return latest
            merged["blocked_shas"] = _blocked_shas(latest)
            if latest.get("last_updated_at") is not None:
                merged["last_updated_at"] = latest["last_updated_at"]
            if latest.get("last_backup"):
                merged["last_backup"] = latest["last_backup"]
            if latest.get("last_backup_elapsed_s") is not None:
                merged["last_backup_elapsed_s"] = latest["last_backup_elapsed_s"]
            if latest.get("last_backup_size_bytes") is not None:
                merged["last_backup_size_bytes"] = latest["last_backup_size_bytes"]
            if latest.get("last_notified_sha"):
                merged["last_notified_sha"] = latest["last_notified_sha"]
            if latest.get("last_action_required_sha"):
                merged["last_action_required_sha"] = latest["last_action_required_sha"]
            if latest.get("blocked_sha"):
                merged["blocked_sha"] = latest["blocked_sha"]
                merged["blocked_reason"] = str(latest.get("blocked_reason") or "")[:160]
            if (
                latest.get("misconfigured_sha")
                and latest.get("misconfigured_sha") == str(merged.get("available_sha") or "").strip().lower()
            ):
                merged["misconfigured_sha"] = latest["misconfigured_sha"]
                merged["misconfigured_attempts"] = int(latest.get("misconfigured_attempts") or 1)
                if latest.get("next_retry_at") is not None:
                    merged["next_retry_at"] = float(latest["next_retry_at"])
            if (
                latest.get("failed_sha")
                and latest.get("failed_sha") == str(merged.get("available_sha") or "").strip().lower()
            ):
                merged["failed_sha"] = latest["failed_sha"]
                merged["failed_attempts"] = int(latest.get("failed_attempts") or 1)
                if latest.get("next_retry_at") is not None:
                    merged["next_retry_at"] = float(latest["next_retry_at"])
        merged["status"] = status
        if last_result is not None:
            merged["last_result"] = last_result[:160]
        target_sha = str(merged.get("available_sha") or "").strip().lower()
        if status == "misconfigured" and _SHA40_RE.fullmatch(target_sha):
            merged.pop("failed_sha", None)
            merged.pop("failed_attempts", None)
            merged.update(_misconfigured_backoff_fields(latest or check_state, target_sha, ts))
        _atomic_json(state_path(), merged)
        return merged


def spawn_updater(
    check_state: dict,
    cfg: _instance.AutoUpdateCfg,
    *,
    now: float | None = None,
) -> dict:
    """Launch a detached ephemeral updater container unless one is already running."""
    ts = time.time() if now is None else float(now)
    dep_mode = str(check_state.get("deployment_mode") or detect_deployment_mode())
    target_sha = str(check_state.get("available_sha") or "").strip().lower()
    target_version = str(check_state.get("available_version") or "").strip()

    if target_sha:
        with _state_lock():
            latest = _read_json_dict(state_path())
        if (
            latest.get("status") == "misconfigured"
            and latest.get("misconfigured_sha") == target_sha
            and float(latest.get("next_retry_at") or 0.0) > ts
        ):
            return latest
        if (
            latest.get("status") == "failed"
            and latest.get("failed_sha") == target_sha
            and float(latest.get("next_retry_at") or 0.0) > ts
        ):
            return latest

    if not _docker_available():
        msg = "apply mode requires /var/run/docker.sock access (see docs/updating.md)"
        state = _save_spawn_state(check_state, status="misconfigured", last_result=msg, now=ts)
        enqueue_notification(
            "misconfigured",
            channel=cfg.channel,
            version=target_version,
            sha=target_sha,
            detail=msg,
            now=ts,
        )
        return state

    try:
        running = _run_cmd(
            ["docker", "ps", "-q", "--filter", "label=org.dokimasia.role=auto-updater"],
            timeout=10, check=False,
        )
    except (subprocess.TimeoutExpired, OSError) as exc:
        msg = f"docker ps failed while checking active updaters: {type(exc).__name__}"
        return _save_spawn_state(check_state, status="error", last_result=msg, now=ts)
    if running.returncode == 0 and running.stdout.strip():
        return _save_spawn_state(check_state, status="updating", now=ts)

    self_info = _inspect_self_container()
    if not self_info:
        msg = "unable to inspect current ops container via Docker socket"
        state = _save_spawn_state(check_state, status="misconfigured", last_result=msg, now=ts)
        enqueue_notification(
            "misconfigured",
            channel=cfg.channel,
            version=target_version,
            sha=target_sha,
            detail=msg,
            now=ts,
        )
        return state

    app_img, ext_img = _image_names_for_mode(dep_mode)
    tag = "latest" if cfg.channel == "releases" else "edge"
    app_ref = f"{cfg.registry_prefix}/{app_img}:{'sha-' + target_sha if dep_mode == 'attested' else tag}"
    ext_ref = ""
    if check_state.get("extractor_active"):
        ext_ref = f"{cfg.registry_prefix}/{ext_img}:{'sha-' + target_sha if dep_mode == 'attested' else tag}"

    try:
        cmd, cname, _meta = build_detached_updater_cmd(
            self_info,
            deployment_mode=dep_mode,
            target_sha=target_sha,
            target_version=target_version,
            channel=cfg.channel,
            app_ref=app_ref,
            extractor_ref=ext_ref,
            now=ts,
        )
    except MisconfiguredError as exc:
        state = _save_spawn_state(check_state, status="misconfigured", last_result=str(exc), now=ts)
        enqueue_notification(
            "misconfigured",
            channel=cfg.channel,
            version=target_version,
            sha=target_sha,
            detail=str(exc),
            now=ts,
        )
        return state

    proc = _run_cmd(cmd, timeout=30, check=False)
    if proc.returncode != 0:
        msg = f"failed to spawn detached updater {cname} (rc={proc.returncode})"
        return _save_spawn_state(check_state, status="error", last_result=msg, now=ts)

    return _save_spawn_state(check_state, status="updating", last_result=f"spawned {cname}", now=ts)


@contextmanager
def _auto_update_lock():
    path = lock_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise AutoUpdateError("another auto-update execution is in progress") from exc
        yield
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _validate_https_git_url(url: str) -> str:
    raw = str(url or "").strip()
    if (
        not raw
        or raw.startswith("-")
        or any(ord(c) < 0x20 or ord(c) == 0x7F or c.isspace() for c in raw)
    ):
        raise MisconfiguredError("invalid git fetch URL")
    parsed = urllib.parse.urlsplit(raw)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise MisconfiguredError("git fetch URL must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise MisconfiguredError("embedded credentials are forbidden in git fetch URL")
    return raw


def _https_fetch_url(repo_root: Path, cfg: _instance.AutoUpdateCfg) -> str:
    if cfg.git_remote_url:
        return _validate_https_git_url(cfg.git_remote_url)
    proc = _run_cmd(
        ["git", "-c", f"safe.directory={repo_root}", "remote", "get-url", "origin"],
        cwd=repo_root, timeout=10, check=False,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        raise MisconfiguredError("git remote 'origin' is not configured")
    raw = proc.stdout.strip()
    if raw.startswith("https://"):
        return _validate_https_git_url(raw)
    m = re.fullmatch(r"git@([^:]+):(.+?)(?:\.git)?", raw)
    if m:
        return _validate_https_git_url(f"https://{m.group(1)}/{m.group(2)}.git")
    m2 = re.fullmatch(r"ssh://(?:[^@]+@)?([^/]+)/(.+?)(?:\.git)?", raw)
    if m2:
        return _validate_https_git_url(f"https://{m2.group(1)}/{m2.group(2)}.git")
    raise MisconfiguredError("unsupported git origin URL scheme; configure auto_update.git_remote_url (https://)")


def _check_watch_lock_free() -> None:
    wlock = _deploy_run_dir() / "watch.lock"
    if not wlock.exists():
        return
    try:
        with wlock.open("r+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(fh, fcntl.LOCK_UN)
    except BlockingIOError as exc:
        raise MisconfiguredError("watch.lock is currently held by another operation") from exc
    except OSError as exc:
        raise MisconfiguredError(f"cannot exclusively lock watch.lock: {exc}") from exc


def _record_outcome(
    *,
    status: str,
    channel: str,
    deployment_mode: str,
    target_sha: str,
    target_version: str,
    last_result: str,
    backup_name: str = "",
    backup_stats: dict | None = None,
    block_sha: bool = False,
    block_reason: str = "",
    clear_blocked: bool = False,
    now: float | None = None,
) -> dict:
    ts = time.time() if now is None else float(now)
    with _state_lock():
        state = _read_json_dict(state_path())
        blocked = {} if clear_blocked else _blocked_shas(state)
        if block_sha and _SHA40_RE.fullmatch(target_sha):
            blocked[target_sha] = {"at": ts, "reason": block_reason[:160]}
            state["blocked_sha"] = target_sha
            state["blocked_reason"] = block_reason[:160]
        elif clear_blocked:
            state.pop("blocked_sha", None)
            state.pop("blocked_reason", None)
        state.update({
            "version": 1,
            "enabled": True,
            "channel": channel,
            "mode": "apply",
            "deployment_mode": deployment_mode,
            "status": status,
            "checked_at": ts,
            "last_result": last_result[:160],
            "blocked_shas": blocked,
        })
        if status == "misconfigured" and _SHA40_RE.fullmatch(target_sha):
            state.pop("failed_sha", None)
            state.pop("failed_attempts", None)
            state.update(_misconfigured_backoff_fields(state, target_sha, ts))
        elif status == "failed" and not block_sha and _SHA40_RE.fullmatch(target_sha):
            state.pop("misconfigured_sha", None)
            state.pop("misconfigured_attempts", None)
            state.update(_failed_backoff_fields(state, target_sha, ts))
        elif status == "updated" or clear_blocked or block_sha:
            state.pop("misconfigured_sha", None)
            state.pop("misconfigured_attempts", None)
            state.pop("failed_sha", None)
            state.pop("failed_attempts", None)
            state.pop("next_retry_at", None)
        if backup_name:
            state["last_backup"] = Path(backup_name).name
        if isinstance(backup_stats, dict):
            if backup_stats.get("elapsed_s") is not None:
                state["last_backup_elapsed_s"] = backup_stats["elapsed_s"]
            if backup_stats.get("size_bytes") is not None:
                state["last_backup_size_bytes"] = backup_stats["size_bytes"]
        if status == "action_required":
            state.update(available_sha=target_sha, available_version=target_version)
            state.pop("blocked_sha", None)
            state.pop("blocked_reason", None)
        if status == "updated":
            state["current_sha"] = target_sha
            state["current_version"] = target_version or state.get("current_version", _dokimasia.__version__)
            state["available_sha"] = target_sha
            state["available_version"] = state["current_version"]
            state["last_updated_at"] = ts
        _atomic_json(state_path(), state)
        return state


def _with_git_safe_directory(env: dict[str, str], repo_root: Path) -> dict[str, str]:
    """Return a copy of `env` trusting `repo_root` via GIT_CONFIG_* without mutating .git/config."""
    out = dict(env)
    target = str(repo_root)
    try:
        count = int(str(out.get("GIT_CONFIG_COUNT") or "0").strip() or "0")
        if count < 0:
            count = 0
    except ValueError:
        count = 0
    for idx in range(count):
        if out.get(f"GIT_CONFIG_KEY_{idx}") == "safe.directory" and out.get(f"GIT_CONFIG_VALUE_{idx}") == target:
            return out
    out["GIT_CONFIG_COUNT"] = str(count + 1)
    out[f"GIT_CONFIG_KEY_{count}"] = "safe.directory"
    out[f"GIT_CONFIG_VALUE_{count}"] = target
    return out


def _check_attested_compose_writable(repo_root: Path, cfg_dir: Path) -> None:
    base_env = str(os.environ.get("DOKIMASIA_COMPOSE_BASE") or "").strip()
    if base_env:
        base_path = Path(base_env)
    elif (cfg_dir / "compose.prod.yaml").is_file():
        base_path = cfg_dir / "compose.prod.yaml"
    else:
        base_path = repo_root / "compose.yaml"

    overlay_env = str(os.environ.get("DOKIMASIA_COMPOSE_OVERLAY") or "").strip()
    if overlay_env:
        overlay_path = Path(overlay_env)
    elif (cfg_dir / "compose.attachments.yaml").is_file():
        overlay_path = cfg_dir / "compose.attachments.yaml"
    else:
        overlay_path = repo_root / "deploy" / "compose.attachments.yaml"

    for decl in (base_path, overlay_path):
        if decl.exists() and (not os.access(decl, os.W_OK) or not os.access(decl.parent, os.W_OK)):
            raise MisconfiguredError(f"Compose declaration path is not writable by updater UID: {decl.name}")


def _check_diff_paths_writable(repo_root: Path, old_main: str, target_sha: str) -> None:
    diff_proc = _run_cmd(
        ["git", "-c", f"safe.directory={repo_root}", "diff", "--name-only", "-z", old_main, target_sha],
        cwd=repo_root, timeout=15, check=False,
    )
    if diff_proc.returncode != 0:
        return
    for rel in diff_proc.stdout.split("\x00"):
        if not rel:
            continue
        rel_p = Path(rel)
        if rel_p.is_absolute() or ".." in rel_p.parts:
            raise PermanentUpdateError(f"unsafe path in git diff: {rel}")
        cand_p = repo_root / rel_p
        if cand_p.exists() and not cand_p.is_symlink() and not cand_p.is_dir():
            if not os.access(cand_p, os.W_OK):
                raise MisconfiguredError(f"working-tree file is not writable: {rel}")
        cur = cand_p.parent
        while not cur.exists() and cur != repo_root:
            cur = cur.parent
        if not cur.is_relative_to(repo_root) or not os.access(cur, os.W_OK):
            raise MisconfiguredError(f"working-tree directory is not writable for {rel}")


def _operator_integrity_enabled(*, cfg_dir: Path, env: dict[str, str] | None = None) -> bool:
    """Match dokimasia.ops semantics: true for legacy setups, else [features].operator_integrity."""
    environ = os.environ if env is None else env
    if _instance.has_explicit_instance(env=environ):
        return bool(_instance.current_instance(env=environ).features.operator_integrity)
    inst_path = cfg_dir / "instance.toml"
    if inst_path.is_file():
        return bool(_instance.load_instance(inst_path).features.operator_integrity)
    return True


def _attested_compose_schema(tag: str, image_id: str) -> int:
    """Bind the schema to the image verified by the release train, even if retagged."""
    fmt = '{{.Id}} {{json (index .Config.Labels "org.dokimasia.requires_compose_schema")}}'
    proc = _run_cmd(["docker", "image", "inspect", "-f", fmt, tag], timeout=15, check=False)
    if proc.returncode != 0:
        raise RegistryError("could not inspect attested image")
    actual_id, _, raw = proc.stdout.partition(" ")
    if actual_id != image_id:
        raise RegistryError("attested image identity changed after verification")
    try:
        label = json.loads(raw)
    except ValueError:
        raise RegistryError("invalid attested image inspection result") from None
    return _parse_compose_schema(label)


def _has_host_bridge(repo_root: Path, target_sha: str, helper: str) -> bool:
    git = ["git", "-c", f"safe.directory={repo_root}"]
    exists = _run_cmd([*git, "cat-file", "-e", f"{target_sha}:{helper}"],
                      cwd=repo_root, timeout=10, check=False)
    if exists.returncode != 0:
        return False
    # cat-file also accepts symlinks. Only run a regular file from the verified tree.
    entry = _run_cmd([*git, "ls-tree", target_sha, "--", helper],
                     cwd=repo_root, timeout=10, check=False)
    return entry.returncode == 0 and entry.stdout.startswith(("100644 blob ", "100755 blob "))


def _restore_verified_main(root: Path, old_main: str, target_sha: str) -> bool:
    """After verification, preserve edits and accept an already restored bridge."""
    def git(*args):
        return _run_cmd(["git", "-c", f"safe.directory={root}", *args], cwd=root,
                        timeout=30, check=True).stdout.strip()

    try:
        if (git("rev-parse", "--abbrev-ref", "HEAD") != "main"
                or git("status", "--porcelain", "--untracked-files=no")):
            return False
        head = git("rev-parse", "HEAD")
        if head == old_main:
            return True
        if head != target_sha:
            return False
        git("reset", "--keep", old_main)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def _wait_for_admin_integrity(
    pub_dir: Path,
    *,
    target_image_id: str,
    min_ts: float,
    timeout_s: float = 90.0,
    poll_s: float = 2.0,
) -> dict | None:
    """Wait for `dokimasia-admin` to publish a fresh `admin-integrity.json` post-cutover."""
    from . import admin_snapshots as _admin_snapshots

    deadline = time.monotonic() + max(0.0, float(timeout_s))
    last_fresh: dict | None = None
    while True:
        snap, stale, _reason = _admin_snapshots.read_admin_snapshot("admin-integrity.json", pub_dir=pub_dir)
        if not stale and isinstance(snap, dict):
            gen_at = float(snap.get("generated_at") or 0.0)
            ctrl_img = str(snap.get("controller_image_id") or "")
            img_ok = (not target_image_id) or (ctrl_img == target_image_id)
            if gen_at >= min_ts and img_ok:
                report = snap.get("report")
                if isinstance(report, dict):
                    last_fresh = report
                    if report.get("verdict") == "ok":
                        return report
        if time.monotonic() >= deadline:
            return last_fresh
        time.sleep(max(0.05, float(poll_s)))


def _is_source_missing_report(stdout: str) -> bool:
    if not stdout.strip().startswith("{"):
        return False
    try:
        data = json.loads(stdout)
    except ValueError:
        return False
    units = data.get("units")
    if not isinstance(units, dict) or not units:
        return False
    saw_source_missing = False
    for row in units.values():
        if not isinstance(row, dict):
            return False
        comps = row.get("components")
        if isinstance(comps, dict) and comps:
            for c in comps.values():
                if not isinstance(c, dict) or c.get("state") == "ok":
                    continue
                codes = {r.get("code") for r in (c.get("reasons") or []) if isinstance(r, dict)}
                if codes != {"source-missing"}:
                    return False
                saw_source_missing = True
        elif row.get("state") != "ok":
            return False
    return saw_source_missing


def _run_local_integrity_check(repo_root: Path, deploy_env: dict[str, str]) -> subprocess.CompletedProcess:
    integ_env = dict(deploy_env)
    prev_pp = integ_env.get("PYTHONPATH", "").strip()
    integ_env["PYTHONPATH"] = f"{repo_root}:{prev_pp}" if prev_pp else str(repo_root)
    return _run_cmd(
        [sys.executable, "-m", "dokimasia.integrity", "check", "--dry-run", "--root", str(repo_root)],
        cwd=repo_root, timeout=60, check=False, env=integ_env,
    )


def _verify_post_update_integrity(
    *,
    repo_root: Path,
    deploy_env: dict[str, str],
    target_image_id: str,
    min_ts: float,
    timeout_s: float = 90.0,
    poll_s: float = 2.0,
) -> bool:
    """Verify post-update integrity via socket-holding `dokimasia-admin` or local updater, never `dokimasia-ops`."""
    adm = _run_cmd(
        ["docker", "inspect", "-f", "{{.State.Running}} {{.Image}}", "dokimasia-admin"],
        timeout=15, check=False,
    )
    running_str, _, running_img = adm.stdout.strip().partition(" ")
    admin_running = adm.returncode == 0 and running_str.lower() == "true"
    if admin_running:
        if target_image_id and running_img != target_image_id:
            return False
        pub_dir = _admin_pub_dir()
        if pub_dir is not None and pub_dir.is_dir():
            fresh = _wait_for_admin_integrity(
                pub_dir,
                target_image_id=target_image_id,
                min_ts=min_ts,
                timeout_s=timeout_s,
                poll_s=poll_s,
            )
            if not fresh or fresh.get("verdict") != "ok":
                return False
        integ_proc = _run_cmd(
            [
                "docker", "exec",
                "-e", f"DOKIMASIA_HEALTH_SOURCE_ROOT={repo_root}",
                "dokimasia-admin", "python3", "-m", "dokimasia.integrity", "check", "--dry-run",
            ],
            timeout=60, check=False,
        )
        # Default compose.yaml does not bind-mount repo_root into dokimasia-admin;
        # fall back to running the candidate check inside the socket-holding detached updater.
        if integ_proc.returncode != 0 and _is_source_missing_report(integ_proc.stdout):
            integ_proc = _run_local_integrity_check(repo_root, deploy_env)
    else:
        integ_proc = _run_local_integrity_check(repo_root, deploy_env)
    if integ_proc.returncode == 0 and integ_proc.stdout.strip().startswith("{"):
        try:
            return json.loads(integ_proc.stdout).get("verdict") == "ok"
        except ValueError:
            return False
    return False


POST_DEPLOY_OPS_SETTLE_WINDOW_S = 600.0


def _is_transient_post_deploy_ops_unhealthy(
    verify_stdout: str,
    cfg_dir: Path,
    *,
    now: float | None = None,
) -> bool:
    """True when `verify` failed solely because `ops` is `not_healthy` right after a fresh deploy."""
    raw = str(verify_stdout or "").strip()
    if not raw.startswith("{"):
        return False
    try:
        payload = json.loads(raw)
    except ValueError:
        return False
    failures = payload.get("failures") if isinstance(payload, dict) else None
    if not isinstance(failures, list) or not failures:
        return False
    if not all(
        isinstance(f, dict) and f.get("unit") == "ops" and f.get("reason") == "not_healthy"
        for f in failures
    ):
        return False
    dep_path = Path(cfg_dir) / "deployed.json"
    if dep_path.is_symlink() or not dep_path.is_file():
        return False
    try:
        dep_mtime = float(dep_path.stat().st_mtime)
    except OSError:
        return False
    ts = time.time() if now is None else float(now)
    return 0.0 <= (ts - dep_mtime) < POST_DEPLOY_OPS_SETTLE_WINDOW_S


def apply_attested_update(
    *,
    target_sha: str,
    target_version: str,
    channel: str,
    app_ref: str,
    extractor_ref: str = "",
    compose_project: str = "dokimasia",
    cfg: _instance.AutoUpdateCfg | None = None,
) -> dict:
    """Execute the full attested release-train cutover inside the detached updater."""
    from . import deployed

    if not _SHA40_RE.fullmatch(target_sha):
        raise MisconfiguredError("attested update requires a full candidate commit")
    au = cfg or resolve_config()
    repo_root = _watch_root().resolve()
    cfg_dir = _config_dir().resolve()
    backup_name = ""
    backup_stats: dict = {}

    def hold(reason: str) -> dict:
        state = _record_outcome(
            status="action_required", channel=channel, deployment_mode="attested",
            target_sha=target_sha, target_version=target_version, last_result=reason, block_sha=False,
        )
        return _notify_action_required(state)

    def updated() -> dict:
        summary = f"updated to {target_version or target_sha[:7]} ({target_sha[:7]})"
        if backup_name and backup_stats.get("elapsed_s") is not None:
            elapsed_s = float(backup_stats["elapsed_s"])
            size_bytes = backup_stats.get("size_bytes")
            if isinstance(size_bytes, int) and size_bytes >= 0:
                summary += f" (backup {size_bytes / (1024 * 1024):.1f} MB in {elapsed_s:.1f}s)"
            else:
                summary += f" (backup in {elapsed_s:.1f}s)"
        res = _record_outcome(
            status="updated",
            channel=channel,
            deployment_mode="attested",
            target_sha=target_sha,
            target_version=target_version,
            last_result=summary,
            backup_name=backup_name,
            backup_stats=backup_stats or None,
            clear_blocked=True,
        )
        enqueue_notification(
            "updated",
            channel=channel,
            version=target_version,
            sha=target_sha,
            backup_name=backup_name,
        )
        return res

    with _auto_update_lock():
        # 1. Preflight writability & clean predecessor checks (never trips SHA breaker).
        if not shutil.which("git"):
            raise MisconfiguredError("git binary missing in updater container")
        if not os.access(repo_root, os.W_OK):
            raise MisconfiguredError("DOKIMASIA_WATCH_ROOT is not writable for attested auto-update")
        if not (repo_root / ".git").exists() or not os.access(repo_root / ".git", os.W_OK):
            raise MisconfiguredError("DOKIMASIA_WATCH_ROOT (.git) is not writable for attested auto-update")
        if not os.access(cfg_dir, os.W_OK):
            raise MisconfiguredError("DOKIMASIA_CONFIG_DIR is not writable for attested auto-update")
        cur_branch = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "rev-parse", "--abbrev-ref", "HEAD"],
            cwd=repo_root, timeout=10, check=False,
        )
        if cur_branch.returncode != 0 or cur_branch.stdout.strip() != "main":
            raise MisconfiguredError("attested auto-update requires canonical checkout on 'main'")
        dirty = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "status", "--porcelain", "--untracked-files=no"],
            cwd=repo_root, timeout=10, check=False,
        )
        if dirty.returncode != 0 or any(ln.strip() for ln in dirty.stdout.splitlines()):
            raise MisconfiguredError("canonical 'main' checkout has uncommitted tracked changes")
        _check_watch_lock_free()

        deploy_env = _with_git_safe_directory(dict(os.environ), repo_root)
        deploy_env["DOKIMASIA_WATCH_ROOT"] = str(repo_root)
        deploy_env["DOKIMASIA_ROOT"] = str(repo_root)
        deploy_env["DOKIMASIA_HEALTH_SOURCE_ROOT"] = str(repo_root)
        deploy_env.setdefault("DOKIMASIA_CONFIG_DIR", str(cfg_dir))

        verify_cmd = [sys.executable, str(APP / "scripts/dokimasia-deploy.py"), "verify"]
        ver_pre = _run_cmd(verify_cmd, cwd=repo_root, timeout=60, check=False, env=deploy_env)
        if ver_pre.returncode != 0:
            if _is_transient_post_deploy_ops_unhealthy(ver_pre.stdout, cfg_dir):
                raise RegistryError("pre-update deployment verify transiently saw ops unhealthy after recent deploy; will retry")
            raise MisconfiguredError("pre-update deployment verify failed; skipping auto-update to preserve rollback/state")

        old_main = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "rev-parse", "main"],
            cwd=repo_root, timeout=10,
        ).stdout.strip().lower()

        # 2. Fetch commits & tags via public HTTPS without mutating .git/config.
        fetch_url = _https_fetch_url(repo_root, au)
        fetch_proc = _run_cmd(
            [
                "git", "-c", f"safe.directory={repo_root}",
                "fetch", "--tags", "--", fetch_url, "refs/heads/main:refs/remotes/origin/main",
            ],
            cwd=repo_root, timeout=120, check=False,
        )
        if fetch_proc.returncode != 0:
            raise RegistryError("git fetch failed")

        # Confirm target commit exists and strictly fast-forwards main.
        cat_proc = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "cat-file", "-e", f"{target_sha}^{{commit}}"],
            cwd=repo_root, timeout=10, check=False,
        )
        if cat_proc.returncode != 0:
            raise RegistryError(f"target commit {target_sha[:12]} not found after git fetch")

        anc_proc = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "merge-base", "--is-ancestor", old_main, target_sha],
            cwd=repo_root, timeout=10, check=False,
        )
        if anc_proc.returncode != 0:
            raise MisconfiguredError(f"refusing non-fast-forward update from {old_main[:7]} to {target_sha[:7]}")

        if channel == "releases":
            tags_proc = _run_cmd(
                ["git", "-c", f"safe.directory={repo_root}", "tag", "--points-at", target_sha],
                cwd=repo_root, timeout=10, check=False,
            )
            tags = [t.strip() for t in tags_proc.stdout.splitlines() if t.strip()]
            if not any(_STABLE_RELEASE_TAG_RE.fullmatch(t) for t in tags):
                raise MisconfiguredError(f"commit {target_sha[:7]} has no stable vYYYY.M.N[.P] git tag")

        _check_diff_paths_writable(repo_root, old_main, target_sha)

        # Preflight backup credentials & dokimasia_backup LOGIN before pulling images (Schema 2+ only;
        # Schema 1 bridge hosts do not yet have a `migrate` service).
        cand_mig = _highest_migration_in_git(repo_root, target_sha)
        rendered = None
        if _current_compose_schema() >= 2:
            rendered = _attested_backup_config()
            preflight_backup_readiness(
                candidate_max_version=cand_mig,
                cfg=au,
                compose_project=compose_project,
                attested=True,
                rendered=rendered,
            )

        # 3. Pull & verify attested app (+ extractor if changed) BEFORE touching main.
        pull_cmd = [
            sys.executable, str(APP / "scripts/dokimasia-release-train.py"),
            "--root", str(repo_root),
            "pull", "--ref", target_sha, "--image-ref", app_ref,
        ]
        pull_proc = _run_cmd(pull_cmd, cwd=repo_root, timeout=600, check=False, env=deploy_env)
        if pull_proc.returncode != 0:
            err = (pull_proc.stderr or pull_proc.stdout or "").strip()
            if "dubious ownership" in err.lower():
                raise MisconfiguredError("git dubious ownership error in attested checkout")
            if "failed to pull attested image" in err:
                raise RegistryError("failed to pull attested image")
            raise PermanentUpdateError("attested pull verification failed")
        try:
            pulled_info = json.loads(pull_proc.stdout.strip().splitlines()[-1])
            pulled_tag = pulled_info["tag"]
            pulled_id = pulled_info["image_id"]
            if (pulled_info["sha"] != target_sha or not deployed.TAG.fullmatch(pulled_tag)
                    or not _DIGEST_RE.fullmatch(pulled_id)):
                raise ValueError
        except (ValueError, TypeError, KeyError, IndexError):
            raise PermanentUpdateError("invalid pulled_and_verified output from release-train") from None

        bridge = _attested_compose_schema(pulled_tag, pulled_id) > _current_compose_schema()
        helper = "scripts/dokimasia-upgrade-host.py"
        if bridge:
            try:
                # Deployment commands run with cwd=repo_root, including relative overrides.
                # Only the canonical Git-managed compose.yaml + deploy/compose.attachments.yaml
                # can be bridged automatically; custom/private Compose files inside repo_root
                # (e.g. config/compose.prod.yaml) must hold cleanly instead of running
                # host_upgrade against default compose.yaml/.env.
                base = (repo_root / deployed.base_compose_path()).resolve()
                overlay = (repo_root / deployed.overlay_compose_path()).resolve()
                managed = (
                    base == (repo_root / deployed.BASE).resolve()
                    and overlay == (repo_root / deployed.OVERLAY).resolve()
                )
            except (OSError, RuntimeError):
                managed = False
            if not managed:
                return hold("external compose layout")
            if not _has_host_bridge(repo_root, target_sha, helper):
                return hold("missing host upgrade helper")
        _check_attested_compose_writable(repo_root, cfg_dir)

        ext_tag = ""
        if extractor_ref:
            ext_needed = True
            live_ext = _run_cmd(
                ["docker", "inspect", "-f", "{{.Image}}", "dokimasia-attachment-extractor"],
                timeout=10, check=False,
            )
            if live_ext.returncode == 0 and live_ext.stdout.strip():
                lbl = _run_cmd(
                    [
                        "docker", "image", "inspect", "-f",
                        '{{index .Config.Labels "org.dokimasia.extractor.source_sha"}}',
                        live_ext.stdout.strip(),
                    ],
                    timeout=10, check=False,
                )
                live_sha = lbl.stdout.strip() if lbl.returncode == 0 else ""
                if live_sha:
                    arch_proc = subprocess.run(
                        ["git", "-c", f"safe.directory={repo_root}", "archive", target_sha],
                        cwd=repo_root, capture_output=True, timeout=30, check=False,
                    )
                    if arch_proc.returncode == 0:
                        with tempfile.TemporaryDirectory(prefix="au-ext-") as td:
                            td_root = Path(td).resolve()
                            with tarfile.open(fileobj=io.BytesIO(arch_proc.stdout)) as tf:
                                for member in tf.getmembers():
                                    if member.type == tarfile.XGLTYPE:
                                        continue
                                    rel = member.name.lstrip("./")
                                    if not rel:
                                        continue
                                    rel_p = Path(rel)
                                    if rel_p.is_absolute() or ".." in rel_p.parts:
                                        raise PermanentUpdateError("unsafe path in candidate archive")
                                    dest = (td_root / rel_p).resolve()
                                    if not dest.is_relative_to(td_root):
                                        raise PermanentUpdateError("archive path escapes temp dir")
                                    if member.isdir():
                                        dest.mkdir(parents=True, exist_ok=True)
                                    elif member.isreg():
                                        dest.parent.mkdir(parents=True, exist_ok=True)
                                        stream = tf.extractfile(member)
                                        dest.write_bytes(stream.read() if stream is not None else b"")
                            sha_proc = subprocess.run(
                                [
                                    sys.executable, "-E", "-c",
                                    "import sys; sys.path.insert(0, sys.argv[1]); "
                                    "from dokimasia.integrity import EXTRACTOR_FILES, file_manifest, manifest_sha; "
                                    "print(manifest_sha(file_manifest(sys.argv[1], EXTRACTOR_FILES)))",
                                    str(td_root),
                                ],
                                cwd=td_root, text=True, capture_output=True, timeout=30, check=False,
                            )
                            cand_ext_sha = sha_proc.stdout.strip() if sha_proc.returncode == 0 else ""
                            if cand_ext_sha and cand_ext_sha == live_sha:
                                ext_needed = False
            if ext_needed:
                ext_cmd = [
                    sys.executable, str(APP / "scripts/dokimasia-release-train.py"),
                    "--root", str(repo_root),
                    "pull-extractor", "--ref", target_sha, "--image-ref", extractor_ref,
                ]
                ext_proc = _run_cmd(ext_cmd, cwd=repo_root, timeout=600, check=False, env=deploy_env)
                if ext_proc.returncode != 0:
                    err = (ext_proc.stderr or ext_proc.stdout or "").strip()
                    if "dubious ownership" in err.lower():
                        raise MisconfiguredError("git dubious ownership error in attested checkout")
                    if "failed to pull attested extractor image" in err:
                        raise RegistryError("failed to pull attested extractor image")
                    raise PermanentUpdateError("extractor verification failed")
                try:
                    ext_info = json.loads(ext_proc.stdout.strip().splitlines()[-1])
                    ext_tag = ext_info["tag"]
                    if not deployed.TAG.fullmatch(ext_tag):
                        raise ValueError
                except (ValueError, TypeError, KeyError, IndexError):
                    raise PermanentUpdateError("invalid extractor_pulled_and_verified output") from None

        # 4. A bridge owns its backup and migration sequence.
        if not bridge:
            from .service_env import migration_job_environment
            if rendered is None:
                rendered = _attested_backup_config()
            migration_env = migration_job_environment(deploy_env, rendered)
            backup_name, _db_ver = backup_database_if_migrating(
                candidate_max_version=cand_mig,
                backup_image=pulled_id,
                rendered=rendered,
                target_sha=target_sha,
                cfg=au,
                compose_project=compose_project,
                stats_out=backup_stats,
            )

        # 5. Uninterrupted main swap + deploy.
        ff_proc = _run_cmd(
            ["git", "-c", f"safe.directory={repo_root}", "merge", "--ff-only", target_sha],
            cwd=repo_root, timeout=30, check=False,
        )
        if ff_proc.returncode != 0:
            raise PermanentUpdateError("git merge --ff-only failed")

        # Post-merge commands MUST execute the candidate checkout's deploy CLI so
        # `build_manifest(d.ROOT)` uses the candidate's own COMPONENTS registry.
        post_deploy_script = repo_root / "scripts/dokimasia-deploy.py"
        post_verify_cmd = [sys.executable, str(post_deploy_script), "verify"]

        if bridge:
            deploy_cmd = [
                sys.executable, str(repo_root / helper), "--attested-bridge",
                "--target-sha", target_sha, "--tag", pulled_tag,
            ]
            cutover_env = {**deploy_env, "DOKIMASIA_BRIDGE_MODE": "1"}
        else:
            deploy_cmd = [sys.executable, str(post_deploy_script), "deploy", "--tag", pulled_tag]
            cutover_env = deploy_env
        if ext_tag:
            deploy_cmd.extend(["--extractor-tag", ext_tag])
        def cutover_rc(cmd, env, timeout):
            try:
                return _run_cmd(cmd, cwd=repo_root, timeout=timeout, check=False, env=env).returncode
            except (OSError, subprocess.TimeoutExpired):
                # Launch and timeout errors must pass the same rollback checks.
                return -1

        cutover_started_at = time.time()
        deploy_rc = cutover_rc(deploy_cmd, cutover_env, 900)
        if deploy_rc != 0:
            rec_after = _read_json_dict(cfg_dir / "deployed.json")
            # Only reset main and report rolled_back when the ENTIRE prior deployment
            # (every container identity/health, mounted configs, and Compose files)
            # still passes pre-cutover verify on old_main.
            if (str(rec_after.get("commit") or "").lower() == old_main
                    and cutover_rc(verify_cmd, deploy_env, 60) == 0):
                if _restore_verified_main(repo_root, old_main, target_sha):
                    if bridge and deploy_rc == 76:
                        return hold("custom managed files")
                    reason = "deploy failed; previous containers and main restored"
                    _record_outcome(
                        status="blocked",
                        channel=channel,
                        deployment_mode="attested",
                        target_sha=target_sha,
                        target_version=target_version,
                        last_result=reason,
                        backup_name=backup_name,
                        block_sha=True,
                        block_reason=reason,
                    )
                    enqueue_notification(
                        "rolled_back",
                        channel=channel,
                        version=target_version,
                        sha=target_sha,
                        detail=reason,
                        backup_name=backup_name,
                    )
                    raise PermanentUpdateError(reason)
            reason = "deploy failed mid-cutover"
            _record_outcome(
                status="failed",
                channel=channel,
                deployment_mode="attested",
                target_sha=target_sha,
                target_version=target_version,
                last_result=reason,
                backup_name=backup_name,
                block_sha=True,
                block_reason=reason,
            )
            enqueue_notification(
                "failed",
                channel=channel,
                version=target_version,
                sha=target_sha,
                detail=reason,
                backup_name=backup_name,
            )
            raise PermanentUpdateError(reason)

        if bridge:
            # The verified candidate owns post-cutover verification and service names.
            return updated()

        # 6. Migrate, verify, and integrity check.
        mig_proc = _run_cmd(
            [sys.executable, str(post_deploy_script), "migrate", "--commit", target_sha],
            cwd=repo_root, timeout=120, check=False, env=migration_env,
        )
        if mig_proc.returncode != 0:
            time.sleep(4)
            mig_proc = _run_cmd(
                [sys.executable, str(post_deploy_script), "migrate", "--commit", target_sha],
                cwd=repo_root, timeout=120, check=False, env=migration_env,
            )
        if mig_proc.returncode != 0:
            reason = "database migrate failed after deploy"
            _record_outcome(
                status="failed",
                channel=channel,
                deployment_mode="attested",
                target_sha=target_sha,
                target_version=target_version,
                last_result=reason,
                backup_name=backup_name,
                block_sha=True,
                block_reason=reason,
            )
            enqueue_notification(
                "failed",
                channel=channel,
                version=target_version,
                sha=target_sha,
                detail=reason,
                backup_name=backup_name,
            )
            raise PermanentUpdateError(reason)

        ver_post = _run_cmd(post_verify_cmd, cwd=repo_root, timeout=60, check=False, env=deploy_env)
        require_integrity = _operator_integrity_enabled(cfg_dir=cfg_dir, env=deploy_env)
        if require_integrity:
            integ_ok = _verify_post_update_integrity(
                repo_root=repo_root,
                deploy_env=deploy_env,
                target_image_id=pulled_id,
                min_ts=cutover_started_at,
            )
        else:
            integ_ok = True

        if ver_post.returncode != 0 or not integ_ok:
            if ver_post.returncode != 0 and not integ_ok:
                reason = "post-update verify and integrity check failed"
            elif ver_post.returncode != 0:
                reason = "post-update verify failed"
            else:
                reason = "post-update integrity check failed"
            _record_outcome(
                status="failed",
                channel=channel,
                deployment_mode="attested",
                target_sha=target_sha,
                target_version=target_version,
                last_result=reason,
                backup_name=backup_name,
                block_sha=True,
                block_reason=reason,
            )
            enqueue_notification(
                "failed",
                channel=channel,
                version=target_version,
                sha=target_sha,
                detail=reason,
                backup_name=backup_name,
            )
            raise PermanentUpdateError(reason)

        return updated()


def _split_image_tag(image_ref: str) -> tuple[str, bool]:
    """Return `(tag_or_empty, is_digest_pinned)` for an image reference."""
    raw = str(image_ref or "").strip()
    if "@" in raw:
        return "", True
    tail = raw.rsplit("/", 1)[-1]
    if ":" in tail:
        return tail.split(":", 1)[1], False
    return "latest", False


def _compose_base_cmd(
    compose_project: str,
    compose_wd: str,
    compose_files: list[str],
    *,
    profiles: tuple[str, ...] = (),
) -> list[str]:
    cmd = ["docker", "compose", "-p", compose_project, "--project-directory", compose_wd]
    for cf in compose_files:
        cmd.extend(["-f", cf])
    for prof in profiles:
        cmd.extend(["--profile", prof])
    return cmd


def _wait_compose_services_healthy(containers: list[str], *, expected_images: dict[str, str], timeout_s: int = 180) -> bool:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        proc = _run_cmd(["docker", "inspect", *containers], timeout=15, check=False)
        if proc.returncode == 0 and proc.stdout.strip().startswith("["):
            try:
                rows = json.loads(proc.stdout)
            except ValueError:
                rows = []
            if len(rows) == len(containers):
                ok = True
                for item in rows:
                    labels = (item.get("Config") or {}).get("Labels") or {}
                    svc = str(labels.get("com.docker.compose.service") or "")
                    st = item.get("State") or {}
                    health = str((st.get("Health") or {}).get("Status") or "none").lower()
                    exp_img = expected_images.get(svc)
                    if (
                        not st.get("Running")
                        or int(item.get("RestartCount") or 0) > 0
                        or health not in ("healthy", "none")
                        or (exp_img and item.get("Image") != exp_img)
                    ):
                        ok = False
                        break
                if ok:
                    return True
        time.sleep(3)
    return False


def _collect_service_cids(compose_project: str, services: set[str] | list[str]) -> list[str]:
    ps_proc = _run_cmd(
        [
            "docker", "ps", "-aq", "--no-trunc",
            "--filter", f"label=com.docker.compose.project={compose_project}",
        ],
        timeout=15, check=False,
    )
    raw_cids = [ln.strip() for ln in ps_proc.stdout.splitlines() if ln.strip()] if ps_proc.returncode == 0 else []
    if not raw_cids:
        return []
    insp_proc = _run_cmd(["docker", "inspect", *raw_cids], timeout=20, check=False)
    if insp_proc.returncode != 0 or not insp_proc.stdout.strip().startswith("["):
        return []
    try:
        rows = json.loads(insp_proc.stdout)
    except ValueError:
        return []
    if not isinstance(rows, list):
        return []
    svc_set = set(services)
    cids: list[str] = []
    for item in rows:
        if not isinstance(item, dict):
            continue
        svc = str(((item.get("Config") or {}).get("Labels") or {}).get("com.docker.compose.service") or "")
        cid = str(item.get("Id") or "").strip()
        if svc in svc_set and cid:
            cids.append(cid)
    return cids


def _infer_compose_env(insp: list[dict], compose_wd: str, base_env=None) -> dict[str, str]:
    """Build non-secret Compose interpolation env without mutating `os.environ`."""
    src = os.environ if base_env is None else base_env
    # Strip empty string placeholders forwarded by `${VAR:-}` so Compose defaults still apply.
    out = {
        str(k): str(v)
        for k, v in src.items()
        if not (str(k).startswith(("DOKIMASIA_", "DOCKER_")) and str(v) == "")
    }
    # Never let container-internal `/config` override Compose `./config` host mount.
    if out.get("DOKIMASIA_CONFIG_DIR") == "/config":
        out.pop("DOKIMASIA_CONFIG_DIR", None)
    by_svc: dict[str, dict] = {}
    for item in insp:
        labels = (item.get("Config") or {}).get("Labels") or {}
        svc = str(labels.get("com.docker.compose.service") or "").strip()
        if svc and svc not in by_svc:
            by_svc[svc] = item

    def _container_env(item: dict) -> dict[str, str]:
        res: dict[str, str] = {}
        for row in (item.get("Config") or {}).get("Env") or []:
            if isinstance(row, str) and "=" in row:
                k, _, v = row.partition("=")
                res[k] = v
        return res

    app = by_svc.get("dokimasia")
    if app:
        aenv = _container_env(app)
        if not out.get("DOKIMASIA_ATTACHMENT_EXTRACTION") and aenv.get("DOKIMASIA_ATTACHMENT_EXTRACTION") == "1":
            out["DOKIMASIA_ATTACHMENT_EXTRACTION"] = "1"
        for k in ("PGDATABASE", "PGUSER"):
            if not out.get(k) and aenv.get(k):
                out[k] = aenv[k]
        app_img = str((app.get("Config") or {}).get("Image") or "").strip()
        app_tag, app_pinned = _split_image_tag(app_img)
        if not app_pinned and app_img:
            if not out.get("DOKIMASIA_IMAGE_TAG") and app_tag == "edge":
                out["DOKIMASIA_IMAGE_TAG"] = "edge"
            repo_part = app_img.rsplit(":", 1)[0] if ":" in app_img.rsplit("/", 1)[-1] else app_img
            if not out.get("DOKIMASIA_IMAGE") and repo_part and repo_part != "ghcr.io/rvleij/dokimasia":
                out["DOKIMASIA_IMAGE"] = app_img

    ops_c = by_svc.get("admin") or by_svc.get("ops")
    if ops_c:
        gids = [str(g).strip() for g in ((ops_c.get("HostConfig") or {}).get("GroupAdd") or []) if str(g).strip()]
        if not out.get("DOCKER_GID") and gids and gids[0].isdigit():
            out["DOCKER_GID"] = gids[0]
        ops_img = str((ops_c.get("Config") or {}).get("Image") or "").strip()
        ops_repo = ops_img.rsplit(":", 1)[0] if ":" in ops_img.rsplit("/", 1)[-1] else ops_img
        if not out.get("DOKIMASIA_OPERATOR_IMAGE") and ops_repo and ops_repo not in ("ghcr.io/rvleij/dokimasia", "ghcr.io/rvleij/dokimasia-attested"):
            out["DOKIMASIA_OPERATOR_IMAGE"] = ops_img

    ext_c = by_svc.get("attachment-extractor")
    if ext_c:
        ext_img = str((ext_c.get("Config") or {}).get("Image") or "").strip()
        ext_repo = ext_img.rsplit(":", 1)[0] if ":" in ext_img.rsplit("/", 1)[-1] else ext_img
        if not out.get("DOKIMASIA_EXTRACTOR_IMAGE") and ext_repo and ext_repo != "ghcr.io/rvleij/dokimasia-extractor":
            out["DOKIMASIA_EXTRACTOR_IMAGE"] = ext_img

    cfg_holder = ops_c or app
    if cfg_holder:
        for m in cfg_holder.get("Mounts") or []:
            if isinstance(m, dict) and m.get("Type") == "bind" and m.get("Destination") == "/config":
                cfg_src = str(m.get("Source") or "").strip()
                default_cfg = str(Path(compose_wd) / "config") if compose_wd else ""
                if cfg_src and cfg_src != default_cfg and not out.get("DOKIMASIA_CONFIG_DIR"):
                    out["DOKIMASIA_CONFIG_DIR"] = cfg_src
                break

    portal_c = by_svc.get("portal") or by_svc.get("cards")
    if portal_c:
        bindings = ((portal_c.get("HostConfig") or {}).get("PortBindings") or {}).get("8793/tcp") or []
        if bindings and isinstance(bindings[0], dict) and not out.get("DOKIMASIA_PORTAL_PORT"):
            hp = str(bindings[0].get("HostPort") or "").strip()
            if hp.isdigit():
                out["DOKIMASIA_PORTAL_PORT"] = hp
        if bindings and isinstance(bindings[0], dict) and not out.get("DOKIMASIA_PORTAL_HOST_IP"):
            address = str(bindings[0].get("HostIp") or "").strip()
            if address:
                out["DOKIMASIA_PORTAL_HOST_IP"] = f"[{address}]" if ":" in address else address
        pcmd = [str(x) for x in ((portal_c.get("Config") or {}).get("Cmd") or [])]
        if not out.get("DOKIMASIA_PORTAL_BIND") and "--bind" in pcmd:
            b_idx = pcmd.index("--bind")
            if b_idx + 1 < len(pcmd) and pcmd[b_idx + 1]:
                out["DOKIMASIA_PORTAL_BIND"] = pcmd[b_idx + 1]

    status_c = by_svc.get("status")
    if status_c:
        bindings = ((status_c.get("HostConfig") or {}).get("PortBindings") or {}).get("8794/tcp") or []
        if bindings and isinstance(bindings[0], dict) and not out.get("DOKIMASIA_STATUS_PORT"):
            hp = str(bindings[0].get("HostPort") or "").strip()
            if hp.isdigit():
                out["DOKIMASIA_STATUS_PORT"] = hp

    return out


def _restore_compose_tags(
    service_image_refs: dict[str, str],
    previous_images: dict[str, str],
    target_services: list[str],
    *,
    pulled_refs: set[str] | None = None,
) -> tuple[bool, bool]:
    """Re-tag uniform local Compose image refs back to previous image IDs.

    Returns `(uniform, all_tagged_ok)`.
    """
    ref_to_prev_ids: dict[str, set[str]] = {}
    for svc in target_services:
        ref = service_image_refs.get(svc, "")
        if not ref or (pulled_refs is not None and ref not in pulled_refs):
            continue
        prev_id = previous_images.get(svc, "")
        ref_to_prev_ids.setdefault(ref, set())
        if prev_id:
            ref_to_prev_ids[ref].add(prev_id)
    if not ref_to_prev_ids:
        return True, True
    uniform = all(len(ids) == 1 for ids in ref_to_prev_ids.values())
    if not uniform:
        return False, False
    all_ok = True
    for ref, ids in ref_to_prev_ids.items():
        prev_id = next(iter(ids))
        t_proc = _run_cmd(["docker", "tag", prev_id, ref], timeout=30, check=False)
        if t_proc.returncode != 0:
            all_ok = False
    return True, all_ok


def apply_compose_update(
    *,
    target_sha: str,
    target_version: str,
    channel: str,
    compose_project: str,
    compose_wd: str,
    compose_files: list[str],
    cfg: _instance.AutoUpdateCfg | None = None,
) -> dict:
    """Execute standard Docker Compose update inside the detached updater."""
    au = cfg or resolve_config()
    expected_tag = "latest" if channel == "releases" else "edge"
    backup_name = ""

    with _auto_update_lock():
        # 1. Inspect existing stack containers in this Compose project.
        ps_proc = _run_cmd(
            [
                "docker", "ps", "-aq", "--no-trunc",
                "--filter", f"label=com.docker.compose.project={compose_project}",
            ],
            timeout=15, check=False,
        )
        cids = [ln.strip() for ln in ps_proc.stdout.splitlines() if ln.strip()]
        if not cids:
            raise MisconfiguredError(f"no existing containers found for Compose project {compose_project!r}")
        insp = json.loads(_run_cmd(["docker", "inspect", *cids], timeout=20).stdout)

        previous_images: dict[str, str] = {}
        active_profiles: set[str] = set()
        for item in insp:
            labels = (item.get("Config") or {}).get("Labels") or {}
            svc = str(labels.get("com.docker.compose.service") or "").strip()
            if not svc or svc in ("postgres", "migrate"):
                continue
            previous_images[svc] = str(item.get("Image") or "")
            if svc == "attachment-extractor":
                active_profiles.add("attachments")
            if svc in ("watchdog", "status"):
                active_profiles.add("operator")

        if not previous_images:
            raise MisconfiguredError("no updatable application services found in Compose project")

        compose_env = _infer_compose_env(insp, compose_wd)
        base_cmd = _compose_base_cmd(
            compose_project, compose_wd, compose_files, profiles=tuple(sorted(active_profiles))
        )

        env_file = compose_env.get("DOKIMASIA_ENV_FILE")
        if env_file:
            base_cmd.extend(["--env-file", str(Path(compose_wd) / env_file)])

        # 2. Parse rendered Compose config in memory only (NEVER log or persist output: contains env_file values).
        cfg_proc = _run_cmd([*base_cmd, "config", "--format", "json"], timeout=30, check=False, env=compose_env)
        if cfg_proc.returncode != 0:
            err = (cfg_proc.stderr or "").lower()
            if "permission denied" in err or "no such file" in err:
                raise MisconfiguredError("Compose env_file or config unreadable by updater UID (see docs/updating.md)")
            raise MisconfiguredError("docker compose config validation failed")
        try:
            rendered = json.loads(cfg_proc.stdout)
            services_cfg = rendered.get("services") or {}
        except ValueError as exc:
            raise MisconfiguredError("unexpected docker compose config JSON") from exc

        # An image pull alone cannot replace an older host-side Compose file.
        for role, forbidden in (
            ("postgres", {"PGPASSWORD", "DOKIMASIA_CARD_SECRET"}),
            ("migrate", {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_IMAP_PW_PRIMARY"}),
            ("portal", {"PGPASSWORD", "POSTGRES_PASSWORD", "DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"}),
        ):
            env = (services_cfg.get(role) or {}).get("environment") or {}
            if any(env.get(name) for name in forbidden):
                raise MisconfiguredError("Update host Compose files and prepare service variables (docs/updating.md)")

        # Standard updater mounts the checkout read-only. Check host preparation
        # before touching images or services. Legacy external layouts have no lists.
        if (Path(compose_wd) / "deploy/env/shared").is_file():
            from .service_env import validate_rendered
            host_config = Path(compose_wd) / (compose_env.get("DOKIMASIA_CONFIG_DIR") or "config")
            try:
                validate_rendered(host_config, rendered)
            except (OSError, ValueError, KeyError, TypeError, AttributeError):
                raise MisconfiguredError("Check host service variable preparation and overrides (docs/updating.md)") from None

        target_services = sorted(svc for svc in previous_images if svc in services_cfg)
        if not target_services:
            raise MisconfiguredError("active Compose services missing from Compose declaration")

        if "migrate" not in services_cfg:
            raise MisconfiguredError("Compose declaration is missing required 'migrate' service")
        try:
            pg_user, pg_db, _ = project_migration_credentials(rendered, attested=False)
        except (ValueError, KeyError, TypeError, AttributeError):
            raise MisconfiguredError("Cannot verify the rendered database target for auto-update") from None
        pull_services = [*target_services, "migrate"]

        service_image_refs: dict[str, str] = {}
        for svc in pull_services:
            img_ref = str((services_cfg.get(svc) or {}).get("image") or "").strip()
            if not img_ref:
                raise MisconfiguredError(f"service {svc!r} has no image declared (local build override cannot auto-pull)")
            tag, digest_pinned = _split_image_tag(img_ref)
            if digest_pinned or tag != expected_tag:
                raise MisconfiguredError(
                    f"service {svc!r} image tag ({tag or 'digest'}) does not match channel {channel!r} (expected :{expected_tag})"
                )
            service_image_refs[svc] = img_ref

        # 3. Pull unique candidate images and verify their revision label == target_sha.
        pulled_ids: dict[str, str] = {}
        pulled_refs: set[str] = set()
        for img_ref in sorted(set(service_image_refs.values())):
            pulled_refs.add(img_ref)
            p_proc = _run_cmd(["docker", "pull", img_ref], timeout=600, check=False)
            if p_proc.returncode != 0:
                _restore_compose_tags(service_image_refs, previous_images, target_services, pulled_refs=pulled_refs)
                raise RegistryError(f"docker pull failed for {img_ref}")
            ins_proc = _run_cmd(["docker", "image", "inspect", img_ref], timeout=15, check=False)
            if ins_proc.returncode != 0:
                _restore_compose_tags(service_image_refs, previous_images, target_services, pulled_refs=pulled_refs)
                raise PermanentUpdateError(f"failed to inspect pulled image {img_ref}")
            try:
                img_data = json.loads(ins_proc.stdout)[0]
                rev = str(((img_data.get("Config") or {}).get("Labels") or {}).get("org.opencontainers.image.revision") or "").strip().lower()
                img_id = str(img_data["Id"])
            except (ValueError, IndexError, KeyError, TypeError) as exc:
                _restore_compose_tags(service_image_refs, previous_images, target_services, pulled_refs=pulled_refs)
                raise PermanentUpdateError(f"unexpected inspect output for pulled image {img_ref}") from exc
            if rev != target_sha:
                _restore_compose_tags(service_image_refs, previous_images, target_services, pulled_refs=pulled_refs)
                raise RegistryError(f"pulled {img_ref} revision {rev[:7] or 'missing'} != target {target_sha[:7]}")
            pulled_ids[img_ref] = img_id

        expected_svc_image_ids = {svc: pulled_ids[service_image_refs[svc]] for svc in target_services}

        # 4. Pre-migration PostgreSQL backup.
        migration_image = pulled_ids[service_image_refs["migrate"]]
        cand_mig = _highest_migration_in_image(migration_image)
        try:
            backup_name, db_ver_before = backup_database_if_migrating(
                candidate_max_version=cand_mig,
                backup_image=migration_image,
                rendered=rendered,
                target_sha=target_sha,
                cfg=au,
                compose_project=compose_project,
                attested=False,
            )
        except BackupError:
            _restore_compose_tags(service_image_refs, previous_images, target_services, pulled_refs=pulled_refs)
            raise

        # 5. Run one-shot migrate (--no-deps so existing postgres is never recreated across
        # differing host/container Compose config hashes), then recreate application services
        # (--no-deps, never touching postgres).
        mig_proc = _run_cmd(
            [*base_cmd, "run", "--rm", "--no-deps", "-e", f"DOKIMASIA_MIGRATE_COMMIT={target_sha}", "migrate"],
            timeout=180, check=False, env=compose_env,
        )
        if mig_proc.returncode != 0:
            pg_container = _discover_postgres_container(compose_project=compose_project)
            db_ver_after = _query_db_migration_version(pg_container, pg_user=pg_user, pg_db=pg_db)
            reason = f"migrate failed (rc={mig_proc.returncode})"
            status = "failed"
            event = "failed"
            if db_ver_after == db_ver_before:
                _restore_compose_tags(service_image_refs, previous_images, target_services)
                reason = "pre-start migrate failed; existing containers untouched"
            _record_outcome(
                status=status,
                channel=channel,
                deployment_mode="compose",
                target_sha=target_sha,
                target_version=target_version,
                last_result=reason,
                backup_name=backup_name,
                block_sha=True,
                block_reason=reason,
            )
            enqueue_notification(
                event,
                channel=channel,
                version=target_version,
                sha=target_sha,
                detail=reason,
                backup_name=backup_name,
            )
            raise PermanentUpdateError(reason)

        # Recreate ordinary services BEFORE `admin` so the controller is replaced LAST,
        # minimizing the interruption window if the detached executor dies mid-recreate.
        app_targets = [svc for svc in target_services if svc != "admin"]
        replace_admin = "admin" in target_services

        if app_targets:
            up_proc = _run_cmd(
                [*base_cmd, "up", "-d", "--no-deps", "--pull", "never", *app_targets],
                timeout=600, check=False, env=compose_env,
            )
            expected_app_ids = {svc: expected_svc_image_ids[svc] for svc in app_targets}
            new_app_cids = _collect_service_cids(compose_project, expected_app_ids)
            healthy_ok = (
                up_proc.returncode == 0
                and len(new_app_cids) == len(app_targets)
                and _wait_compose_services_healthy(new_app_cids, expected_images=expected_app_ids, timeout_s=180)
            )
        else:
            healthy_ok = True

        ver_proc = (
            _run_cmd([*base_cmd, "run", "--rm", "--no-deps", "migrate", "--verify"], timeout=60, check=False, env=compose_env)
            if healthy_ok
            else None
        )
        ver_ok = healthy_ok and (ver_proc is not None and ver_proc.returncode == 0)

        admin_ok = True
        tx_path = _ops_state_dir() / "update-tx.json"
        if ver_ok and replace_admin:
            _atomic_json(
                tx_path,
                {
                    "phase": "recreating_admin",
                    "target_sha": target_sha,
                    "target_version": target_version,
                    "started_at": time.time(),
                },
            )
            adm_up = _run_cmd(
                [*base_cmd, "up", "-d", "--no-deps", "--pull", "never", "admin"],
                timeout=300, check=False, env=compose_env,
            )
            adm_expected = {"admin": expected_svc_image_ids["admin"]}
            adm_cids = _collect_service_cids(compose_project, adm_expected)
            admin_ok = (
                adm_up.returncode == 0
                and len(adm_cids) == 1
                and _wait_compose_services_healthy(adm_cids, expected_images=adm_expected, timeout_s=180)
            )
            if admin_ok:
                _atomic_json(
                    tx_path,
                    {
                        "phase": "completed",
                        "target_sha": target_sha,
                        "target_version": target_version,
                        "completed_at": time.time(),
                    },
                )

        if not ver_ok or not admin_ok:
            pg_container = _discover_postgres_container(compose_project=compose_project)
            db_ver_after = _query_db_migration_version(pg_container, pg_user=pg_user, pg_db=pg_db)
            if db_ver_after == db_ver_before:
                uniform, tag_ok = _restore_compose_tags(service_image_refs, previous_images, target_services)
                if uniform:
                    if tag_ok:
                        rb_proc = _run_cmd(
                            [*base_cmd, "up", "-d", "--no-deps", "--pull", "never", "--force-recreate", *target_services],
                            timeout=600, check=False, env=compose_env,
                        )
                    else:
                        rb_proc = subprocess.CompletedProcess(["docker", "tag"], returncode=1)
                else:
                    rb_override = _deploy_run_dir() / f"auto-update-rollback-{int(time.time())}.json"
                    _atomic_json(
                        rb_override,
                        {"services": {svc: {"image": previous_images[svc]} for svc in target_services if previous_images.get(svc)}},
                    )
                    rb_proc = _run_cmd(
                        [*base_cmd, "-f", str(rb_override), "up", "-d", "--no-deps", "--pull", "never", "--force-recreate", *target_services],
                        timeout=600, check=False, env=compose_env,
                    )
                rb_healthy = False
                if rb_proc.returncode == 0:
                    rb_cids = _collect_service_cids(compose_project, target_services)
                    if len(rb_cids) == len(target_services):
                        rb_healthy = _wait_compose_services_healthy(
                            rb_cids, expected_images=previous_images, timeout_s=120
                        )
                reason = (
                    "post-update health check failed; previous images restored"
                    if rb_healthy
                    else "post-update health check failed; rollback incomplete"
                )
                event = "rolled_back" if rb_healthy else "failed"
            else:
                reason = "post-migration verification failed; schema migrated so rollback skipped"
                event = "failed"
            _record_outcome(
                status="blocked" if event == "rolled_back" else "failed",
                channel=channel,
                deployment_mode="compose",
                target_sha=target_sha,
                target_version=target_version,
                last_result=reason,
                backup_name=backup_name,
                block_sha=True,
                block_reason=reason,
            )
            enqueue_notification(
                event,
                channel=channel,
                version=target_version,
                sha=target_sha,
                detail=reason,
                backup_name=backup_name,
            )
            raise PermanentUpdateError(reason)

        res = _record_outcome(
            status="updated",
            channel=channel,
            deployment_mode="compose",
            target_sha=target_sha,
            target_version=target_version,
            last_result=f"updated to {target_version or target_sha[:7]} ({target_sha[:7]})",
            backup_name=backup_name,
            clear_blocked=True,
        )
        enqueue_notification(
            "updated",
            channel=channel,
            version=target_version,
            sha=target_sha,
            backup_name=backup_name,
        )
        return res


def clear_blocked(*, now: float | None = None) -> dict:
    ts = time.time() if now is None else float(now)
    with _state_lock():
        state = _read_json_dict(state_path())
        state["blocked_shas"] = {}
        state.pop("blocked_sha", None)
        state.pop("blocked_reason", None)
        state.pop("misconfigured_sha", None)
        state.pop("misconfigured_attempts", None)
        state.pop("failed_sha", None)
        state.pop("failed_attempts", None)
        state.pop("next_retry_at", None)
        if state.get("status") in ("blocked", "failed", "misconfigured"):
            state["status"] = "idle"
        state["checked_at"] = ts
        state["last_result"] = "blocked SHAs cleared by operator"
        _atomic_json(state_path(), state)
        return state


def run_tick(*, now: float | None = None, http_get=None) -> tuple[int, dict]:
    """Scheduled `ops` tick: flush pending outbox, check registry, notify or spawn updater."""
    ts = time.time() if now is None else float(now)
    inst = _instance.current_instance() if _instance.has_explicit_instance() else None
    had_outbox = outbox_path().is_file()
    remaining = 0
    if had_outbox:
        try:
            _sent, remaining = flush_notification_outbox(inst=inst)
        except Exception:
            remaining = 1
        if remaining > 0:
            return 1, (_read_json_dict(state_path()) or {"status": "notify_retry"})

    cfg = resolve_config(inst=inst)
    if not cfg.enabled:
        return 0, {"status": "disabled"}

    # Single-scheduler invariant: when `admin` holds an active apply lease, socketless
    # `ops` never duplicates registry checks or spawn attempts; it only delivers redacted
    # update events from `dokimasia_admin_pub/update-events.json` (:ro).
    if os.environ.get("DOKIMASIA_ADMIN_APPLY_OVERLAY", "").strip() != "1":
        pub = _admin_pub_dir()
        if pub is not None:
            from . import admin_controller as _admin_controller

            if _admin_controller.is_admin_apply_lease_active(pub_dir=pub, now=ts):
                ev_res = _admin_controller.consume_update_events(
                    pub_dir=pub,
                    ack_path=_ops_state_dir() / "admin-events-acked.json",
                    inst=inst,
                    now=ts,
                )
                return (0 if ev_res.get("ok") else 1), {
                    "status": "delegated_to_admin",
                    "admin_events": ev_res,
                }

    if had_outbox:
        with _state_lock():
            prev = _read_json_dict(state_path())
        last_chk = prev.get("checked_at")
        if isinstance(last_chk, (int, float)) and 0 <= ts - float(last_chk) < cfg.check_interval_minutes * 60:
            return 0, prev

    state = check_for_update(cfg, inst=inst, now=ts, http_get=http_get)
    st = state.get("status")
    if st == "action_required":
        state = _notify_action_required(state, now=ts)
        _sent, remaining = flush_notification_outbox(inst=inst)
    elif st == "update_available":
        if cfg.mode == "notify_only":
            cand_sha = str(state.get("available_sha") or "")
            if cand_sha and cand_sha != state.get("last_notified_sha"):
                enqueue_notification(
                    "update_available",
                    channel=cfg.channel,
                    version=str(state.get("available_version") or ""),
                    sha=cand_sha,
                    now=ts,
                )
                with _state_lock():
                    latest = _read_json_dict(state_path()) or dict(state)
                    latest["last_notified_sha"] = cand_sha
                    _atomic_json(state_path(), latest)
                    state = latest
            _sent, remaining = flush_notification_outbox(inst=inst)
        elif cfg.mode == "apply":
            state = spawn_updater(state, cfg, now=ts)
            _sent, remaining = flush_notification_outbox(inst=inst)
    elif st == "misconfigured":
        enqueue_notification(
            "misconfigured",
            channel=cfg.channel,
            version=str(state.get("available_version") or ""),
            sha=str(state.get("available_sha") or ""),
            detail=str(state.get("last_result") or ""),
            now=ts,
        )
        _sent, remaining = flush_notification_outbox(inst=inst)

    if remaining > 0:
        return 1, state
    return 0, state


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Dokimasia opt-in auto-update helper.")
    grp = ap.add_mutually_exclusive_group()
    grp.add_argument("--tick", action="store_true", help="Scheduled ops check: flush outbox, check, notify or spawn")
    grp.add_argument("--check", action="store_true", help="Check registry for updates without applying or notifying")
    grp.add_argument("--apply", action="store_true", help="Check and apply update immediately (if enabled/available)")
    grp.add_argument("--status", action="store_true", help="Print persisted auto-update state JSON")
    grp.add_argument("--clear-blocked", action="store_true", help="Clear circuit-breaker blocked SHAs")
    grp.add_argument("--run-detached", action="store_true", help=argparse.SUPPRESS)
    ap.add_argument("--json", action="store_true", help="Always print JSON output")
    ap.add_argument("--track", choices=("attested", "compose"), default="")
    ap.add_argument("--target-sha", default="")
    ap.add_argument("--target-version", default="")
    ap.add_argument("--channel", choices=("releases", "edge"), default="releases")
    ap.add_argument("--app-ref", default="")
    ap.add_argument("--extractor-ref", default="")
    ap.add_argument("--compose-project", default="dokimasia")
    ap.add_argument("--compose-working-dir", default="")
    ap.add_argument("--compose-files", default="")
    args = ap.parse_args(argv)

    if args.status:
        print(json.dumps(_read_json_dict(state_path()), sort_keys=True))
        return 0

    if args.clear_blocked:
        res = clear_blocked()
        print(json.dumps(res, sort_keys=True))
        return 0

    if args.run_detached:
        cfg = resolve_config()
        try:
            if args.track == "attested":
                res = apply_attested_update(
                    target_sha=args.target_sha,
                    target_version=args.target_version,
                    channel=args.channel,
                    app_ref=args.app_ref,
                    extractor_ref=args.extractor_ref,
                    compose_project=args.compose_project,
                    cfg=cfg,
                )
            elif args.track == "compose":
                files = [f for f in args.compose_files.split(",") if f]
                res = apply_compose_update(
                    target_sha=args.target_sha,
                    target_version=args.target_version,
                    channel=args.channel,
                    compose_project=args.compose_project,
                    compose_wd=args.compose_working_dir,
                    compose_files=files,
                    cfg=cfg,
                )
            else:
                raise MisconfiguredError(f"invalid --track: {args.track!r}")
            print(json.dumps(res, sort_keys=True))
            return 0
        except (MisconfiguredError, BackupError, RegistryError) as exc:
            if isinstance(exc, MisconfiguredError):
                status = "misconfigured"
            elif isinstance(exc, BackupError):
                status = "failed"
            else:
                status = "error"
            res = _record_outcome(
                status=status,
                channel=args.channel,
                deployment_mode=args.track or detect_deployment_mode(),
                target_sha=args.target_sha,
                target_version=args.target_version,
                last_result=str(exc),
                block_sha=False,
            )
            if isinstance(exc, (MisconfiguredError, BackupError)):
                enqueue_notification(
                    "misconfigured" if isinstance(exc, MisconfiguredError) else "failed",
                    channel=args.channel,
                    version=args.target_version,
                    sha=args.target_sha,
                    detail=str(exc),
                )
            print(json.dumps(res, sort_keys=True), file=sys.stderr)
            return 1
        except PermanentUpdateError as exc:
            with _state_lock():
                cur_state = _read_json_dict(state_path())
            already_blocked = _SHA40_RE.fullmatch(args.target_sha) and args.target_sha in _blocked_shas(cur_state)
            if _SHA40_RE.fullmatch(args.target_sha) and not already_blocked:
                _record_outcome(
                    status="blocked",
                    channel=args.channel,
                    deployment_mode=args.track or detect_deployment_mode(),
                    target_sha=args.target_sha,
                    target_version=args.target_version,
                    last_result=str(exc),
                    block_sha=True,
                    block_reason=str(exc),
                )
                enqueue_notification(
                    "failed",
                    channel=args.channel,
                    version=args.target_version,
                    sha=args.target_sha,
                    detail=str(exc),
                )
            print(json.dumps({"status": "failed", "detail": str(exc)}, sort_keys=True), file=sys.stderr)
            return 1
        except Exception as exc:
            detail = f"unexpected updater error ({type(exc).__name__})"
            res = _record_outcome(
                status="error",
                channel=args.channel,
                deployment_mode=args.track or detect_deployment_mode(),
                target_sha=args.target_sha,
                target_version=args.target_version,
                last_result=detail,
                block_sha=False,
            )
            try:
                enqueue_notification(
                    "failed",
                    channel=args.channel,
                    version=args.target_version,
                    sha=args.target_sha,
                    detail=detail,
                )
            except Exception:
                pass
            print(json.dumps(res, sort_keys=True), file=sys.stderr)
            return 1

    if args.check:
        cfg = resolve_config()
        res = check_for_update(cfg)
        print(json.dumps(res, sort_keys=True))
        return 0

    if args.apply:
        cfg = resolve_config()
        if not cfg.enabled:
            print(json.dumps({"status": "disabled"}, sort_keys=True))
            return 0
        res = check_for_update(cfg)
        if res.get("status") == "update_available":
            res = spawn_updater(res, cfg)
        print(json.dumps(res, sort_keys=True))
        return 0 if res.get("status") not in ("misconfigured", "error", "failed", "blocked") else 1

    rc, res = run_tick()
    if args.json or (rc != 0 or res.get("status") not in ("up_to_date", "disabled")):
        print(json.dumps({"event": "auto_update_tick", "status": res.get("status"), "version": res.get("available_version", "")}, sort_keys=True))
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
