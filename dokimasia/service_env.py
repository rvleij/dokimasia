"""Prepare Compose variable names or validate rendered configuration without printing secrets."""
from __future__ import annotations

import argparse
from contextlib import ExitStack
import hashlib
import ipaddress
import json
import os
import sys
from pathlib import Path
import re
import stat
import tempfile
import tomllib

from .instance import load_instance

_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DEFAULT_MAILBOX_KEYS = {"OLLAMA_API_KEY", "DEEPINFRA_API_KEY", "OPENAI_API_KEY", "DOKIMASIA_IMAP_PW_PRIMARY"}
_OWNER = {"PGPASSWORD", "POSTGRES_PASSWORD", "DOKIMASIA_DSN", "DOKIMASIA_PG_DSN"}
_CARDS_DB = {"DOKIMASIA_CARDS_PGPASSWORD", "DOKIMASIA_CARDS_DSN"}
_WORKER_DB = {"DOKIMASIA_WORKER_PGPASSWORD", "DOKIMASIA_WORKER_DSN"}
_OPS_DB = {"DOKIMASIA_OPS_PGPASSWORD", "DOKIMASIA_OPS_DSN"}
_MONITOR_DB = {"DOKIMASIA_MONITOR_PGPASSWORD", "DOKIMASIA_MONITOR_DSN"}
_BACKUP_DB = {"DOKIMASIA_BACKUP_PGPASSWORD", "DOKIMASIA_BACKUP_DSN"}
_RECOVERY_DB = {"DOKIMASIA_RECOVERY_PGPASSWORD", "DOKIMASIA_RECOVERY_DSN"}
_ALL_ROLE_DB = _CARDS_DB | _WORKER_DB | _OPS_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB
_RUNTIME_ROLE_NAMES = frozenset({"worker", "ops", "monitor", "backup"})
_FORBIDDEN_OWNER_USERS = frozenset({"dokimasia", "postgres"})


def extract_dsn_user(dsn: str) -> str | None:
    """Extract the PostgreSQL login username from a URI or libpq key=value DSN."""
    raw = (dsn or "").strip()
    if not raw:
        return None
    if "://" in raw:
        from urllib.parse import unquote, urlsplit, parse_qs
        parsed = urlsplit(raw)
        if parsed.username:
            return unquote(parsed.username).strip()
        qs = parse_qs(parsed.query)
        if qs.get("user"):
            return str(qs["user"][0]).strip()
        return None
    import shlex
    try:
        tokens = shlex.split(raw)
    except ValueError:
        tokens = raw.split()
    for tok in tokens:
        if "=" in tok:
            k, v = tok.split("=", 1)
            if k.strip().lower() == "user":
                return v.strip()
    return None


def assert_non_owner_dsn(
    dsn: str,
    *,
    role: str,
    env: dict[str, str] | os._Environ | None = None,
) -> str:
    """Fail closed if a runtime DSN authenticates as the schema owner or postgres superuser."""
    user = extract_dsn_user(dsn)
    forbidden = set(_FORBIDDEN_OWNER_USERS)
    if env is not None:
        for owner_key in ("PGUSER", "POSTGRES_USER"):
            val = str(env.get(owner_key, "")).strip()
            if val:
                forbidden.add(val)
    if not user:
        raise RuntimeError(
            f"custom {role} DSN must specify an explicit non-owner login user"
        )
    if user.lower() in {u.lower() for u in forbidden}:
        raise RuntimeError(
            f"refusing owner/superuser DB login {user!r} for runtime role {role!r}"
        )
    return dsn


def build_pg_uri(*, user: str, password: str, host: str, port: str, dbname: str) -> str:
    """Build a URL-quoted PostgreSQL URI for TCP hosts or Unix socket directories."""
    from urllib.parse import quote
    auth = f"{quote(user, safe='')}:{quote(password, safe='')}" if password else quote(user, safe="")
    if host.startswith("/"):
        return f"postgresql://{auth}@/{quote(dbname, safe='')}?host={quote(host, safe='')}&port={quote(port, safe='')}"
    return f"postgresql://{auth}@{host}:{port}/{quote(dbname, safe='')}"


def resolve_role_dsn_from_env(
    role: str,
    env: dict[str, str] | os._Environ,
    *,
    include_fallback: bool = False,
) -> str | None:
    """Pure-stdlib runtime PostgreSQL DSN resolution for `worker`, `ops`, `monitor`, or `backup`.

    Never silently falls back to owner credentials (`DOKIMASIA_DSN` / `PGPASSWORD`)
    and rejects any custom DSN or role user pointing at the schema owner (`dokimasia` / `postgres`).
    """
    role_key = (role or "").strip().lower()
    if role_key not in _RUNTIME_ROLE_NAMES:
        raise ValueError(f"unsupported runtime DB role {role!r}; expected one of {sorted(_RUNTIME_ROLE_NAMES)}")
    upper = role_key.upper()

    direct = str(env.get(f"DOKIMASIA_{upper}_DSN", "")).strip()
    if direct:
        return assert_non_owner_dsn(direct, role=role_key, env=env)

    role_pw = str(env.get(f"DOKIMASIA_{upper}_PGPASSWORD", "")).strip()
    if role_pw:
        host = str(env.get(f"DOKIMASIA_{upper}_PGHOST", "")).strip() or str(env.get("PGHOST", "")).strip()
        if not host:
            raise RuntimeError(
                f"DOKIMASIA_{upper}_PGPASSWORD is set without DOKIMASIA_{upper}_PGHOST or PGHOST; "
                "refusing silent fallback to owner DB credentials"
            )
        port = (
            str(env.get(f"DOKIMASIA_{upper}_PGPORT", "")).strip()
            or str(env.get("PGPORT", "")).strip()
            or "5432"
        )
        dbname = (
            str(env.get(f"DOKIMASIA_{upper}_PGDATABASE", "")).strip()
            or str(env.get("PGDATABASE", "")).strip()
            or "dokimasia"
        )
        user = str(env.get(f"DOKIMASIA_{upper}_PGUSER", "")).strip() or f"dokimasia_{role_key}"
        uri = build_pg_uri(user=user, password=role_pw, host=host, port=port, dbname=dbname)
        return assert_non_owner_dsn(uri, role=role_key, env=env)

    if not include_fallback:
        return None

    fallback_dsn = str(env.get("DOKIMASIA_DSN", "")).strip()
    if fallback_dsn:
        return fallback_dsn
    pg_keys = ("PGHOST", "PGPORT", "PGDATABASE", "PGUSER", "PGPASSWORD")
    parts = {name: str(env.get(name, "")).strip() for name in pg_keys}
    if all(parts.values()):
        return build_pg_uri(
            user=parts["PGUSER"],
            password=parts["PGPASSWORD"],
            host=parts["PGHOST"],
            port=parts["PGPORT"],
            dbname=parts["PGDATABASE"],
        )
    return None


def references(table: dict) -> set[str]:
    names = set()
    for key, value in table.items():
        if isinstance(value, list):
            for item in value:
                if isinstance(item, dict):
                    names.update(references(item))
        elif isinstance(value, dict):
            names.update(references(value))
        elif key.endswith("_env") and value:
            if not isinstance(value, str) or not _NAME.fullmatch(value):
                raise ValueError(f"invalid environment reference for {key}")
            names.add(value)
    return names


def mailbox_names(path: Path, entry: dict) -> set[str]:
    with path.open("rb") as stream:
        cfg = tomllib.load(stream)
    names = references(cfg) | references(entry)
    if not cfg.get("llm", {}).get("key_env"):
        names.add("OLLAMA_API_KEY")
    return names


def mailbox_path(config: Path, label: str, configured: str) -> Path:
    if configured:
        path = Path(configured)
        if path.is_relative_to("/config"):
            path = path.relative_to("/config")
        return config / path
    for base in (config / "mailboxes", config):
        for name in (f"{label}.toml", f"{label}-pg.toml"):
            if (base / name).is_file():
                return base / name
    raise FileNotFoundError("missing mailbox TOML")


def projections(config: Path) -> dict[str, set[str]]:
    instance = config / "instance.toml"
    inst = load_instance(instance)
    with instance.open("rb") as stream:
        raw = tomllib.load(stream)
    portal = references(raw.get("portal", {}))
    notify = references(raw.get("notifications", {}))
    worker = references(raw.get("web_search", {}))
    # The scheduler still runs baseline, backfill, and configured model jobs until PR 3.4.
    ops = set()
    for label, entry in inst.mailboxes.items():
        path = mailbox_path(config, label, entry.config)
        with path.open("rb") as stream:
            cfg = tomllib.load(stream)
        # `[db].dsn_env = "DOKIMASIA_DSN"` is the child-process lookup name synthesized
        # inside the container by runner/ops from least-privilege role credentials — never
        # project host-level `DOKIMASIA_DSN` into `.service-env/{dokimasia,ops}`.
        cfg_for_host = dict(cfg)
        db_sec = cfg_for_host.get("db")
        if isinstance(db_sec, dict) and db_sec.get("dsn_env") == "DOKIMASIA_DSN":
            db_copy = dict(db_sec)
            db_copy.pop("dsn_env", None)
            cfg_for_host["db"] = db_copy
        worker.update(references(cfg_for_host))
        worker.update(references(raw["mailboxes"][label]))
        for section in ("imap", "db", "llm"):
            ops.update(references(cfg_for_host.get(section, {})))
    if notify & (worker | _OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS):
        raise ValueError("use distinct notification credentials")
    if portal & (_OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS | worker | notify):
        raise ValueError("portal credentials must be distinct from mailbox, notification and owner credentials")
    if (worker | ops) & (_OWNER | _BACKUP_DB | _RECOVERY_DB):
        raise ValueError("runtime services must not reference owner, backup, or recovery credentials")
    return {"dokimasia": worker | notify, "ops": ops | notify,
            "watchdog": notify, "portal": portal}


# Only these shipped, nonsecret hook contents may be made world-readable.
_PUBLIC_INITDB = {
    "01-dokimasia.sql": "9e9b2cfec47519f49ee73cb533c459e22f8ca54fe5ba1cbec59f3d5883fe191c",
    "02-dokimasia-schema.sql": "fbc81379070bd8423be746758662e6f1290ca23391688d6ea85e1c5713f118d5",
}


def _prepare_initdb(root: Path) -> None:
    """Postgres reads bind-mounted SQL as a different UID, even on a 077 checkout."""
    if os.name != "posix":
        return
    with ExitStack() as stack:
        parent = None
        for component in (root, "deploy", "initdb"):
            try:
                parent = os.open(component, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            except FileNotFoundError:
                return  # Standalone configuration, without the Compose checkout.
            stack.callback(os.close, parent)
        for name, digest in _PUBLIC_INITDB.items():
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
            except FileNotFoundError:
                continue
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise ValueError("expected a regular initdb file with one link")
            if info.st_mode & stat.S_IROTH:
                continue
            if hashlib.sha256(os.read(fd, 4096)).hexdigest() == digest and info.st_size < 4096:
                os.fchmod(fd, 0o644)


def write_container_manifest(path: Path, payload: dict) -> None:
    """Atomically write a non-secret container-mounted JSON manifest readable by UID 10001 under any umask."""
    parent = path.parent
    if parent.is_symlink():
        raise ValueError("manifest parent directory cannot be a symbolic link")
    if path.is_symlink():
        raise ValueError("manifest path cannot be a symbolic link")
    parent.mkdir(parents=True, exist_ok=True)
    if os.name == "posix":
        os.chmod(parent, 0o755)
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if path.is_file() and not path.is_symlink() and path.read_text(encoding="utf-8") == text:
        if os.name == "posix":
            os.chmod(path, 0o644)
        return
    tmp_path: str | None = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=parent, delete=False) as tmp:
            tmp_path = tmp.name
            tmp.write(text)
            tmp.flush()
            if os.name == "posix":
                os.fchmod(tmp.fileno(), 0o644)
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def prepare(config: Path) -> None:
    mappings = projections(config)
    _prepare_initdb(config.parent)
    dest = config / ".service-env"
    if dest.is_symlink():
        raise ValueError("service environment directory cannot be a symbolic link")
    dest.mkdir(mode=0o700, exist_ok=True)
    dest.chmod(0o700)
    for service, names in mappings.items():
        text = "".join(name + "\n" for name in sorted(names))
        path = dest / service
        if path.is_symlink():
            raise ValueError(f"service environment file cannot be a symbolic link: {service}")
        if path.is_file() and path.read_text() == text:
            path.chmod(0o600)
            continue
        tmp_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile("w", dir=dest, delete=False) as tmp:
                tmp_path = tmp.name
                tmp.write(text)
                tmp.flush()
                if os.name == "posix":
                    os.fchmod(tmp.fileno(), 0o600)
            os.replace(tmp_path, path)
            tmp_path = None
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass


def validate_rendered(config: Path, rendered: dict) -> None:
    """Check effective Compose configuration in memory. Never log the input."""
    services = rendered["services"]
    if not services:
        raise ValueError("no Compose services")
    mappings = projections(config)
    mailbox = (mappings["dokimasia"] - mappings["watchdog"] - _OWNER) | DEFAULT_MAILBOX_KEYS
    portal = mappings["portal"] | {
        "DOKIMASIA_PORTAL_PW_ADMIN",
        "DOKIMASIA_PORTAL_SUBJECT_ADMIN",
        "DOKIMASIA_PORTAL_SESSION_SECRET",
        "DOKIMASIA_PORTAL_SESSION_SECRET_PREV",
    }
    prohibited = {
        "portal": mailbox | _OWNER | _WORKER_DB | _OPS_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB | mappings["watchdog"],
        "migrate": mailbox | portal | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
        "postgres": mailbox | portal | _ALL_ROLE_DB | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV", "PGPASSWORD", "DOKIMASIA_DSN"},
        "ops": portal | _OWNER | _CARDS_DB | _WORKER_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB,
        "dokimasia": portal | _OWNER | _CARDS_DB | _OPS_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB,
        "watchdog": mailbox | portal | _OWNER | _CARDS_DB | _WORKER_DB | _OPS_DB | _BACKUP_DB | _RECOVERY_DB,
        "status": mailbox | portal | _OWNER | _CARDS_DB | _WORKER_DB | _OPS_DB | _BACKUP_DB | _RECOVERY_DB,
        "egress-proxy": mailbox | portal | _OWNER | _ALL_ROLE_DB | mappings["watchdog"] | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
        "admin": mailbox | portal | _OWNER | _ALL_ROLE_DB | mappings["watchdog"] | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
    }
    _runtime_non_owner_services = {"portal", "ops", "dokimasia", "watchdog", "status", "egress-proxy", "admin"}
    for role, spec in services.items():
        env_map = {k: str(v) for k, v in (spec.get("environment") or {}).items() if v is not None}
        env = set(env_map)
        banned = prohibited.get(role, set())
        if role.startswith("dokimasia-"):
            banned = prohibited["dokimasia"]
        if env & banned:
            raise ValueError(f"{role} receives unrelated or owner credentials")
        if role in _runtime_non_owner_services or role.startswith("dokimasia-"):
            pg_user = env_map.get("PGUSER", "").strip().lower()
            if pg_user in _FORBIDDEN_OWNER_USERS:
                raise ValueError(f"{role} receives owner PGUSER={pg_user!r}")
            for dsn_key, role_tag in (
                ("DOKIMASIA_WORKER_DSN", "worker"),
                ("DOKIMASIA_OPS_DSN", "ops"),
                ("DOKIMASIA_MONITOR_DSN", "monitor"),
                ("DOKIMASIA_CARDS_DSN", "cards"),
            ):
                if env_map.get(dsn_key, "").strip():
                    assert_non_owner_dsn(env_map[dsn_key], role=role_tag, env=env_map)
            for user_key in ("DOKIMASIA_WORKER_PGUSER", "DOKIMASIA_OPS_PGUSER", "DOKIMASIA_MONITOR_PGUSER", "DOKIMASIA_CARDS_PGUSER"):
                uval = env_map.get(user_key, "").strip().lower()
                if uval in _FORBIDDEN_OWNER_USERS:
                    raise ValueError(f"{role} configures owner user in {user_key}")
        if role == "admin" and spec.get("ports"):
            raise ValueError("admin controller must not publish ports")
        if role != "admin":
            for vol in spec.get("volumes") or []:
                if isinstance(vol, dict):
                    src = str(vol.get("source") or "").strip()
                    tgt = str(vol.get("target") or "").strip().rstrip("/")
                else:
                    parts = str(vol).split(":")
                    src = parts[0].strip() if parts else ""
                    tgt = parts[1].strip().rstrip("/") if len(parts) > 1 else ""
                if "docker.sock" in src or "docker.sock" in tgt:
                    raise ValueError(f"{role} must not mount Docker socket")
                if (
                    src in {"dokimasia_admin_private", "dokimasia_admin_backups"}
                    or tgt in {"/admin-private", "/admin-backups"}
                    or tgt.startswith("/admin-private/")
                    or tgt.startswith("/admin-backups/")
                ):
                    raise ValueError(f"{role} must not mount privileged admin volume {src or tgt}")
            if spec.get("group_add"):
                raise ValueError(f"{role} must not configure group_add (Docker socket group reserved for admin)")
        if role == "attachment-extractor":
            if (env - {"DOKIMASIA_OCR_LANGS", "DOKIMASIA_EXTRACTOR_PEER_UIDS"} or spec.get("network_mode") != "none" or not spec.get("read_only")
                    or spec.get("ports") or any(m.get("target") != "/run/dokimasia-extractor"
                                               for m in spec.get("volumes", []))):
                raise ValueError("unexpected extractor access")
        if role == "postgres" and spec.get("ports"):
            raise ValueError("database should remain private")
    inst = load_instance(config / "instance.toml")
    if "dokimasia" in services and not inst.instance.env_file:
        worker_env = services["dokimasia"].get("environment") or {}
        for label, entry in inst.mailboxes.items():
            with mailbox_path(config, label, entry.config).open("rb") as stream:
                cfg = tomllib.load(stream)
            for section, key in (("imap", "password_env"), ("llm", "key_env"), ("investigator_llm", "key_env")):
                name = cfg.get(section, {}).get(key)
                if name and not worker_env.get(name):
                    raise ValueError("a configured mailbox credential is missing")
    if inst.portal.enabled and "portal" in services:
        portal_env = services["portal"].get("environment") or {}
        if not (inst.instance.secrets_file or portal_env.get("DOKIMASIA_SECRETS_FILE")):
            required = mappings["portal"] | {"DOKIMASIA_CARD_SECRET"}
            if any(not portal_env.get(name) for name in required):
                raise ValueError("missing portal signing key or principal reference")
        if not (portal_env.get("DOKIMASIA_CARDS_DSN") or portal_env.get("DOKIMASIA_CARDS_PGPASSWORD")):
            raise ValueError("missing portal database credentials")
    if inst.portal.auth_mode == "local_single_user":
        for port in services.get("portal", {}).get("ports", []):
            if not ipaddress.ip_address(port.get("host_ip") or "0.0.0.0").is_loopback:
                raise ValueError("local_single_user requires loopback")
    for role, names in mappings.items():
        if role not in services:
            continue
        path = config / ".service-env" / role
        if not path.is_file() or path.read_text().splitlines() != sorted(names):
            raise ValueError("stale service variable names")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, default=Path(os.environ.get("DOKIMASIA_CONFIG_DIR") or "config"))
    parser.add_argument("--check", action="store_true", help="validate docker compose config --format json on stdin")
    args = parser.parse_args()
    if args.check:
        try:
            validate_rendered(args.config_dir, json.load(sys.stdin))
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
            parser.error("Preflight failed. Re-run preparation and check credentials, principal mapping, overrides and host IP in docs/updating.md.")
        print("Service environment and Compose access checks passed.")
        return
    try:
        prepare(args.config_dir)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # Never echo a TOML fragment or the contents of a secret file.
        parser.error(f"Cannot prepare service variable names ({type(exc).__name__}). Check instance and mailbox TOML.")
    print("Prepared Compose variable names. No credentials were copied.")


if __name__ == "__main__":
    main()
