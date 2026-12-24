"""Prepare Compose variable names or validate rendered configuration without printing secrets."""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
from pathlib import Path
import re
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


def prepare(config: Path) -> None:
    mappings = projections(config)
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
            if (env - {"DOKIMASIA_OCR_LANGS"} or spec.get("network_mode") != "none" or not spec.get("read_only")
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
