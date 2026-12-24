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
_ALL_ROLE_DB = _CARDS_DB | _WORKER_DB | _OPS_DB | _MONITOR_DB
_RUNTIME_ROLE_NAMES = frozenset({"worker", "ops", "monitor"})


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
    include_fallback: bool = True,
) -> str | None:
    """Pure-stdlib runtime PostgreSQL DSN resolution for `worker`, `ops`, or `monitor`."""
    role_key = (role or "").strip().lower()
    if role_key not in _RUNTIME_ROLE_NAMES:
        raise ValueError(f"unsupported runtime DB role {role!r}; expected one of {sorted(_RUNTIME_ROLE_NAMES)}")
    upper = role_key.upper()

    direct = str(env.get(f"DOKIMASIA_{upper}_DSN", "")).strip()
    if direct:
        return direct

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
        return build_pg_uri(user=user, password=role_pw, host=host, port=port, dbname=dbname)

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
    # The scheduler still runs baseline, backfill, and configured model jobs.
    ops = set()
    for label, entry in inst.mailboxes.items():
        path = mailbox_path(config, label, entry.config)
        with path.open("rb") as stream:
            cfg = tomllib.load(stream)
        worker.update(references(cfg))
        worker.update(references(raw["mailboxes"][label]))
        for section in ("imap", "db", "llm"):
            ops.update(references(cfg.get(section, {})))
    if notify & (worker | _OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS):
        raise ValueError("use distinct notification credentials")
    if portal & (_OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS | worker | notify):
        raise ValueError("portal credentials must be distinct from mailbox, notification and owner credentials")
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
        if not path.is_symlink() and path.is_file() and path.read_text() == text:
            path.chmod(0o600)
            continue
        with tempfile.NamedTemporaryFile("w", dir=dest, delete=False) as tmp:
            tmp.write(text)
        os.replace(tmp.name, path)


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
        "portal": mailbox | _OWNER | _WORKER_DB | _OPS_DB | _MONITOR_DB | mappings["watchdog"],
        "migrate": mailbox | portal | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
        "postgres": mailbox | portal | _ALL_ROLE_DB | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV", "PGPASSWORD", "DOKIMASIA_DSN"},
        "ops": portal | _CARDS_DB | _WORKER_DB | _MONITOR_DB,
        "dokimasia": portal | _CARDS_DB | _OPS_DB | _MONITOR_DB,
        "watchdog": mailbox | portal | _CARDS_DB | _WORKER_DB | _OPS_DB,
        "status": mailbox | portal | _CARDS_DB | _WORKER_DB | _OPS_DB,
    }
    for role, spec in services.items():
        env = {k for k, v in (spec.get("environment") or {}).items() if v is not None}
        if env & prohibited.get(role, set()):
            raise ValueError(f"{role} receives unrelated credentials")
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
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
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
