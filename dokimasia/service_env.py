"""Prepare Compose variable names or validate rendered configuration without printing secrets."""
from __future__ import annotations

import argparse
from collections.abc import Mapping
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

from .instance import (
    DEFAULT_LLM_BASE_URL, DEFAULT_LLM_KEY_ENV, AutoUpdateCfg, NotificationsCfg, inherited_web_search, load_instance,
)

COMPOSE_SCHEMA_TARGET = 2
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DEFAULT_MAILBOX_KEYS = {
    "OLLAMA_API_KEY",
    "DEEPINFRA_API_KEY",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "DOKIMASIA_IMAP_PW_PRIMARY",
}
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


def _is_loopback_pg_host(raw_host: str) -> bool:
    """Return True if a PostgreSQL host/hostaddr points to local loopback, unspecified, or a Unix socket."""
    h = str(raw_host or '').strip()
    if not h or h.startswith('/'):
        return True
    unbracketed = h[1:-1] if (h.startswith('[') and h.endswith(']')) else h
    if unbracketed.rstrip('.').lower() == 'localhost':
        return True
    try:
        ip = ipaddress.ip_address(unbracketed)
        ip = getattr(ip, 'ipv4_mapped', None) or ip
        return bool(ip.is_loopback or ip.is_unspecified)
    except ValueError:
        return False


def _parse_libpq_kv_dsn(raw: str) -> list[tuple[str, str]] | None:
    """Parse a libpq keyword=value DSN respecting spaces around '=' and single-quoted \\' / \\\\ escapes."""
    n = len(raw)
    i = 0
    pairs: list[tuple[str, str]] = []
    while i < n:
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            break
        k_start = i
        while i < n and not raw[i].isspace() and raw[i] != '=':
            i += 1
        key = raw[k_start:i]
        if not key:
            return None
        while i < n and raw[i].isspace():
            i += 1
        if i >= n or raw[i] != '=':
            return None
        i += 1  # consume '='
        while i < n and raw[i].isspace():
            i += 1
        if i >= n:
            pairs.append((key, ''))
            break
        if raw[i] == "'":
            i += 1
            val_chars: list[str] = []
            closed = False
            while i < n:
                ch = raw[i]
                if ch == '\\' and i + 1 < n:
                    val_chars.append(raw[i + 1])
                    i += 2
                    continue
                if ch == "'":
                    i += 1
                    closed = True
                    break
                val_chars.append(ch)
                i += 1
            if not closed:
                return None
            pairs.append((key, ''.join(val_chars)))
        else:
            val_chars = []
            while i < n and not raw[i].isspace():
                ch = raw[i]
                if ch == '\\' and i + 1 < n:
                    val_chars.append(raw[i + 1])
                    i += 2
                    continue
                val_chars.append(ch)
                i += 1
            pairs.append((key, ''.join(val_chars)))
    return pairs


def _format_libpq_value(val: str) -> str:
    """Format a libpq keyword/value string using PostgreSQL single-quote escaping."""
    if not val or any(c.isspace() or c in ("'", '\\') for c in val):
        escaped = val.replace('\\', '\\\\').replace("'", "\\'")
        return f"'{escaped}'"
    return val


def container_dsn_for_migrate(
    dsn: str,
    *,
    pg_host: str = 'postgres',
    pg_port: int = 5432,
) -> str:
    """Translate a single local libpq endpoint for the migration container."""
    from urllib.parse import unquote
    import psycopg2
    from psycopg2.extensions import parse_dsn

    raw = str(dsn or '').strip()
    if not raw or any(c in dsn for c in ('\x00', '\r', '\n')):
        raise ValueError('invalid migration DSN')
    try:
        options = parse_dsn(raw)
    except (psycopg2.Error, ValueError):
        # libpq errors can quote the original DSN, including secrets.
        raise ValueError('invalid migration DSN') from None

    # A service file or failover list cannot be mapped to a single Compose
    # endpoint without potentially migrating the wrong database.
    targets = ('host', 'hostaddr', 'port')
    if 'service' in options or any(',' in options.get(k, '') for k in targets):
        raise ValueError('migration DSN requires a single explicit database target')
    addr = options.get('hostaddr')
    if addr:
        try:
            ipaddress.ip_address(addr)
        except ValueError:
            raise ValueError('invalid migration hostaddr') from None
    # hostaddr selects the network address even if host also names a TLS peer.
    if not _is_loopback_pg_host(addr or options.get('host', '')):
        return raw

    expected = {k: v for k, v in options.items() if k != 'hostaddr'}
    expected.update(host=pg_host, port=str(pg_port))
    if raw.startswith(('postgres://', 'postgresql://')):
        # Preserve libpq URI syntax verbatim for non-target fields. Unlike
        # form encoding, a literal "+" is data and "#" is not a fragment.
        scheme, _, rest = raw.partition('://')
        location, _, query = rest.partition('?')
        authority, slash, path = location.partition('/')
        userinfo, at, _ = authority.rpartition('@')
        host = f'[{pg_host}]' if ':' in pg_host else pg_host
        result = f'{scheme}://{userinfo}{at}{host}:{pg_port}{slash}{path}'
        retained = [part for part in query.split('&')
                    if part and unquote(part.partition('=')[0]) not in targets]
        if retained:
            result += '?' + '&'.join(retained)
    else:
        pairs = _parse_libpq_kv_dsn(raw)
        if pairs is None:
            raise ValueError('invalid migration DSN')
        order = dict.fromkeys([k for k, _ in pairs] + ['host', 'port'])
        result = ' '.join(f'{k}={_format_libpq_value(expected[k])}' for k in order if k in expected)

    try:
        if parse_dsn(result) != expected:
            raise ValueError('migration DSN rewrite changed connection parameters')
    except psycopg2.Error:
        raise ValueError('invalid rewritten migration DSN') from None
    return result


def migration_job_environment(parent: dict, rendered: dict) -> dict:
    """Pass only database credentials to the short-lived migration subprocess."""
    env = dict(parent)
    source = rendered.get("services", {}).get("migrate", {}).get("environment", {})
    # Resolve the selected Compose service first, in migrate.resolve_dsn order.
    # An inherited DSN may describe a different project.
    direct = next((str(source[key]).strip() for key in ("DOKIMASIA_DSN", "DOKIMASIA_PG_DSN")
                   if source.get(key) and str(source[key]).strip()), "")
    if direct:
        env["DOKIMASIA_DSN"] = direct
    elif source.get("PGPASSWORD"):
        host = source.get("PGHOST") or "postgres"
        if ":" in host and not host.startswith(("/", "[")):
            host = f"[{host}]"
        env["DOKIMASIA_DSN"] = build_pg_uri(
            user=source.get("PGUSER") or "dokimasia", password=source["PGPASSWORD"],
            host=host, port=str(source.get("PGPORT") or "5432"),
            dbname=source.get("PGDATABASE") or "dokimasia",
        )
    if direct or source.get("PGPASSWORD"):
        env.pop("DOKIMASIA_PG_DSN", None)
    for role in ("CARDS", "WORKER", "OPS", "MONITOR", "BACKUP", "RECOVERY"):
        key = f"DOKIMASIA_{role}_PGPASSWORD"
        if source.get(key):
            env[key] = source[key]
    return env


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


_RESERVED_CONFIG_FILES = frozenset({"instance.toml", "deployed.json"})


def resolve_custom_pack_file(config: Path, raw: str) -> tuple[Path, str]:
    """Validate and resolve a custom pack file path under `config` for read-only mounting.

    Accepts portable container `/config/...` paths or relative paths under `config`
    (e.g. `custom/brands-custom.toml`). Rejects non-`/config/` absolute host paths,
    Compose/YAML delimiter or control characters (`:`, `$`, CR/LF, NUL), symlinks,
    traversal, internal dot-files, `mailboxes/`, reserved instance files, directories,
    and missing files so Docker never creates a directory for a missing bind mount.
    """
    text = str(raw or "").strip()
    if not text or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise ValueError("custom pack path must be a non-empty string without control characters")
    if ":" in text or "$" in text:
        raise ValueError(
            f"custom pack path contains forbidden Compose/YAML delimiter character (':' or '$'): {raw!r}"
        )
    cfg_root = config.resolve()
    p = Path(os.path.expanduser(text))
    if p.is_absolute():
        container_root = Path("/config")
        if p.is_relative_to(container_root):
            rel = p.relative_to(container_root)
        else:
            raise ValueError(
                f"custom pack path must use '/config/...' or a config-relative path (not a host-absolute path): {raw!r}"
            )
    else:
        rel = p
    if not rel.parts or any(part in ("", ".", "..") for part in rel.parts):
        raise ValueError(f"invalid or traversing custom pack path: {raw!r}")
    top = rel.parts[0]
    if top.startswith(".") or top == "mailboxes" or rel.as_posix() in _RESERVED_CONFIG_FILES:
        raise ValueError(f"custom pack path targets forbidden config location: {raw!r}")
    if any(part.startswith(".") for part in rel.parts):
        raise ValueError(f"custom pack path cannot reference hidden config entries: {raw!r}")
    cur = cfg_root
    for part in rel.parts:
        cur = cur / part
        if cur.is_symlink():
            raise ValueError(f"custom pack path cannot traverse or target a symbolic link: {raw!r}")
    resolved = cur.resolve()
    if not resolved.is_relative_to(cfg_root):
        raise ValueError(f"custom pack path escapes config directory: {raw!r}")
    if cur.is_dir():
        raise ValueError(f"custom pack path must be a regular file, not a directory: {raw!r}")
    if not cur.is_file():
        raise FileNotFoundError(
            f"configured custom pack file not found: {cur} (configured as {raw!r}); "
            "place custom pack files under config/custom/ (e.g. "
            '"/config/custom/brands-custom.toml")'
        )
    container_path = f"/config/{rel.as_posix()}"
    return cur, container_path


def custom_pack_mounts(config: Path, *, validate_schemas: bool = True) -> dict[str, list[tuple[Path, str]]]:
    """Resolve and validate effective custom pack mounts per service.

    Returns a mapping with keys `"dokimasia"`, `"admin"`, and `"dokimasia-<label>"` for
    each active mailbox. Each isolated worker receives only its own effective packs;
    `admin` receives only the instance `[brands].custom_file` required by
    `deployed.instance_config_proof()`.
    """
    from . import brand_domains, detection_packs
    from .instance import InstanceDetectionPacksCfg, parse_detection_packs_table

    inst = load_instance(config / "instance.toml")
    validated_brands: set[tuple[tuple[str, ...], Path]] = set()
    validated_saas: set[tuple[tuple[str, ...], Path]] = set()
    validated_tactic: set[tuple[tuple[str, ...], Path]] = set()
    validated_tax: set[tuple[tuple[str, ...], Path]] = set()

    def _add(target: list[tuple[Path, str]], seen_targets: dict[str, Path], raw: str, kind: str, packs: tuple[str, ...]) -> None:
        if not str(raw or "").strip():
            return
        host_p, container_p = resolve_custom_pack_file(config, raw)
        prev = seen_targets.get(container_p)
        if prev is not None and prev != host_p:
            raise ValueError(f"custom pack mount target collision on {container_p}")
        if validate_schemas:
            cache_key = (tuple(packs), host_p)
            if kind == "brands" and cache_key not in validated_brands:
                brand_domains.load_brand_packs(packs, custom_file=host_p)
                validated_brands.add(cache_key)
            elif kind == "saas" and cache_key not in validated_saas:
                detection_packs.load_saas_packs(packs, custom_file=host_p)
                validated_saas.add(cache_key)
            elif kind == "tactic" and cache_key not in validated_tactic:
                detection_packs.load_tactic_packs(packs, custom_file=host_p)
                validated_tactic.add(cache_key)
            elif kind == "taxonomy" and cache_key not in validated_tax:
                detection_packs.load_taxonomy_packs(packs, custom_file=host_p)
                validated_tax.add(cache_key)
        if prev is None:
            seen_targets[container_p] = host_p
            target.append((host_p, container_p))

    out: dict[str, list[tuple[Path, str]]] = {"dokimasia": [], "admin": []}
    shared_seen: dict[str, Path] = {}
    admin_seen: dict[str, Path] = {}

    if inst.brands.custom_file:
        _add(out["admin"], admin_seen, inst.brands.custom_file, "brands", inst.brands.packs)
        _add(out["dokimasia"], shared_seen, inst.brands.custom_file, "brands", inst.brands.packs)
    idp = inst.detection_packs
    _add(out["dokimasia"], shared_seen, idp.custom_saas_file, "saas", idp.saas_packs)
    _add(out["dokimasia"], shared_seen, idp.custom_tactic_file, "tactic", idp.tactic_packs)
    _add(out["dokimasia"], shared_seen, idp.custom_taxonomy_file, "taxonomy", idp.taxonomy_packs)

    for label, entry in sorted(inst.mailboxes.items()):
        if getattr(entry, "portal_only", False):
            continue
        mb_raw = _load_mailbox_raw_for_host(config, label, entry.config)
        mb_mounts: list[tuple[Path, str]] = []
        mb_seen: dict[str, Path] = {}
        brands_raw = mb_raw.get("brands") or {}
        if brand_domains.mailbox_inherits_instance_brands(brands_raw) and inst.brands.custom_file:
            _add(mb_mounts, mb_seen, inst.brands.custom_file, "brands", inst.brands.packs)
        # Share exact inheritance semantics with config.effective_detection_packs() without
        # importing dokimasia.config into health/status component import closures.
        mb_dp = parse_detection_packs_table(mb_raw.get("detection_packs"))
        if mb_dp == InstanceDetectionPacksCfg():
            saas_packs = idp.saas_packs
            tactic_packs = idp.tactic_packs
            tax_packs = idp.taxonomy_packs
            c_saas = idp.custom_saas_file
            c_tactic = idp.custom_tactic_file
            c_tax = idp.custom_taxonomy_file
        else:
            saas_packs = mb_dp.saas_packs
            tactic_packs = mb_dp.tactic_packs
            tax_packs = mb_dp.taxonomy_packs
            c_saas = mb_dp.custom_saas_file
            c_tactic = mb_dp.custom_tactic_file
            c_tax = mb_dp.custom_taxonomy_file
        for kind, cpath, pnames in (
            ("saas", c_saas, saas_packs),
            ("tactic", c_tactic, tactic_packs),
            ("taxonomy", c_tax, tax_packs),
        ):
            _add(mb_mounts, mb_seen, cpath, kind, pnames)
            _add(out["dokimasia"], shared_seen, cpath, kind, pnames)
        out[f"dokimasia-{label}"] = sorted(mb_mounts, key=lambda item: item[1])

    out["dokimasia"] = sorted(out["dokimasia"], key=lambda item: item[1])
    out["admin"] = sorted(out["admin"], key=lambda item: item[1])
    return out


def _mailbox_slug(label: str) -> str:
    raw = (label or "").strip().lower()
    slug = re.sub(r"[^a-z0-9_]+", "_", raw).strip("_")
    if not slug or not re.match(r"^[a-z]", slug):
        slug = "mb_" + slug
    if slug != raw or len(slug) > 40:
        suffix = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]
        slug = f"{slug[:31]}_{suffix}"
    return slug


def mailbox_db_role(label: str) -> str:
    """Deterministic PostgreSQL login role name for an isolated per-mailbox worker."""
    return f"dokimasia_mb_{_mailbox_slug(label)}"


def mailbox_db_env_key(label: str) -> str:
    """Host .env variable name holding the isolated per-mailbox worker PostgreSQL password."""
    return f"DOKIMASIA_MB_{_mailbox_slug(label).upper()}_PGPASSWORD"


def _load_mailbox_raw_for_host(config: Path, label: str, configured: str) -> dict:
    path = mailbox_path(config, label, configured)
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
    return cfg_for_host


def imap_credential_names(config: Path) -> set[str]:
    """Return every configured IMAP credential env var name across all mailboxes."""
    instance = config / "instance.toml"
    inst = load_instance(instance)
    imap_keys: set[str] = {"DOKIMASIA_IMAP_PW_PRIMARY"}
    for label, entry in inst.mailboxes.items():
        cfg = _load_mailbox_raw_for_host(config, label, entry.config)
        imap_keys.update(references(cfg.get("imap", {})))
    return imap_keys


def mailbox_projections(config: Path, *, env_file: Path | None = None) -> dict[str, set[str]]:
    """Return per-mailbox worker env var projections (`dokimasia-<label>` -> var names)."""
    instance = config / "instance.toml"
    inst = load_instance(instance)
    with instance.open("rb") as stream:
        raw = tomllib.load(stream)
    notify = references(raw.get("notifications", {}))
    web_search = references(raw.get("web_search", {}))
    env = _load_dotenv_lookup(env_file or config.parent / ".env")
    env.update(os.environ)
    per_mb: dict[str, set[str]] = {}
    for label, entry in inst.mailboxes.items():
        cfg_for_host = _load_mailbox_raw_for_host(config, label, entry.config)
        names = set(web_search) | set(notify)
        names.update(references(cfg_for_host))
        if "key_env" not in cfg_for_host.get("llm", {}):
            names.add(DEFAULT_LLM_KEY_ENV)
        # Isolated workers do not inherit deploy/env/dokimasia.
        if (inst.features.tactic_memory and not env.get("DOKIMASIA_RELATION_LIVE_KEY")
                and env.get("DEEPINFRA_API_KEY")):
            names.add("DEEPINFRA_API_KEY")
        if inst.features.virustotal and _vt_allowed(cfg_for_host):
            names.add("VIRUSTOTAL_API_KEY")
        names.update(references(raw["mailboxes"][label]))
        if names & (_OWNER | _BACKUP_DB | _RECOVERY_DB):
            raise ValueError(f"mailbox {label!r} must not reference owner, backup, or recovery credentials")
        per_mb[label] = names
    return per_mb


def projections(config: Path) -> dict[str, set[str]]:
    instance = config / "instance.toml"
    inst = load_instance(instance)
    with instance.open("rb") as stream:
        raw = tomllib.load(stream)
    portal = references(raw.get("portal", {}))
    notify = references(raw.get("notifications", {}))
    worker = references(raw.get("web_search", {}))
    # Option B: ops is IMAP-free (baseline and profile-backfill run in mailbox workers).
    ops: set[str] = set()
    imap_keys: set[str] = set()
    for label, entry in inst.mailboxes.items():
        cfg_for_host = _load_mailbox_raw_for_host(config, label, entry.config)
        worker.update(references(cfg_for_host))
        worker.update(references(raw["mailboxes"][label]))
        imap_keys.update(references(cfg_for_host.get("imap", {})))
        for section in ("db", "llm"):
            ops.update(references(cfg_for_host.get(section, {})))
    if notify & (worker | _OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS):
        raise ValueError("use distinct notification credentials")
    if portal & (_OWNER | _ALL_ROLE_DB | DEFAULT_MAILBOX_KEYS | worker | notify):
        raise ValueError("portal credentials must be distinct from mailbox, notification and owner credentials")
    if (worker | ops) & (_OWNER | _BACKUP_DB | _RECOVERY_DB):
        raise ValueError("runtime services must not reference owner, backup, or recovery credentials")
    if ops & imap_keys:
        raise ValueError("ops credentials must be distinct from mailbox IMAP credentials")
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


def build_nonsecret_manifests(config: Path) -> tuple[dict, dict]:
    """Build non-secret ops & portal metadata manifests (zero passwords/API keys/IMAP hosts)."""
    inst = load_instance(config / "instance.toml")
    ops_mailboxes: dict[str, dict] = {}
    portal_mailboxes: dict[str, dict] = {}
    for label, entry in sorted(inst.mailboxes.items()):
        cfg = _load_mailbox_raw_for_host(config, label, entry.config)
        acts = cfg.get("actions") if isinstance(cfg.get("actions"), dict) else {}
        mode = str(acts.get("mode") or "").strip().lower()
        if mode not in ("dark", "card_only", "flag_only", "move"):
            mode = ""
        db_cfg = cfg.get("db") if isinstance(cfg.get("db"), dict) else {}
        imap_cfg = cfg.get("imap") if isinstance(cfg.get("imap"), dict) else {}
        health_path = str(db_cfg.get("health_path") or "").strip()
        if not health_path and imap_cfg.get("db_path"):
            health_path = str(imap_cfg["db_path"]) + ".health"
        try:
            idle_s = int(imap_cfg.get("idle_seconds", 1500))
        except (TypeError, ValueError):
            idle_s = 1500
        try:
            poll_s = int(imap_cfg.get("poll_seconds", 10))
        except (TypeError, ValueError):
            poll_s = 10
        ops_mailboxes[label] = {
            "address": entry.address,
            "mode": mode,
            "health_path": health_path,
            "idle_seconds": idle_s,
            "poll_seconds": poll_s,
        }
        portal_mailboxes[label] = {
            "address": entry.address,
            "mode": mode,
            "health_path": health_path,
        }
    return (
        {"schema": 1, "mailboxes": ops_mailboxes},
        {"schema": 1, "mailboxes": portal_mailboxes},
    )


_EGRESS_TOKEN_KEYS = {
    "DOKIMASIA_EGRESS_TOKEN_WORKER",
    "DOKIMASIA_EGRESS_TOKEN_OPS",
    "DOKIMASIA_EGRESS_TOKEN_WATCHDOG",
    "DOKIMASIA_EGRESS_TOKEN_ADMIN",
}
_LLM_PROVIDER_DEFAULT_URLS: dict[str, str] = {
    "openai": "https://api.openai.com/v1",
    "deepinfra": "https://api.deepinfra.com/v1/openai",
    "anthropic": "https://api.anthropic.com/v1",
    "gemini": "https://generativelanguage.googleapis.com/v1beta",
    "ollama": "http://127.0.0.1:11434/v1",
}
_FIXED_PUBLIC_HOSTS: frozenset[str] = frozenset({
    "ollama.com",
    "api.openai.com",
    "api.deepinfra.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "api.telegram.org",
    "ntfy.sh",
    "api.search.brave.com",
    "api.tavily.com",
    "www.virustotal.com",
    "crt.sh",
    "data.iana.org",
    "ghcr.io",
    "pkg-containers.githubusercontent.com",
    "registry-1.docker.io",
    "auth.docker.io",
    "production.cloudflare.docker.com",
    "api.github.com",
    "github.com",
    "raw.githubusercontent.com",
    "urlhaus.abuse.ch",
    "openphish.com",
})


def _extract_url_endpoint(raw_url: str) -> tuple[str, int] | None:
    from urllib.parse import urlsplit

    s = str(raw_url or "").strip()
    if not s:
        return None
    if "://" not in s:
        s = "https://" + s
    parsed = urlsplit(s)
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host or any(ch in host for ch in ("\r", "\n", "\x00", " ", "@", "*")):
        return None
    port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    if not (1 <= int(port) <= 65535):
        return None
    return host, int(port)


def _add_egress_entry(
    bucket: dict[tuple[str, int], bool],
    host: str,
    port: int,
    *,
    allow_private: bool | None = None,
) -> None:
    norm = str(host or "").strip().lower().rstrip(".")
    if not norm or not (1 <= int(port) <= 65535):
        return
    eff_priv = (norm not in _FIXED_PUBLIC_HOSTS) if allow_private is None else bool(allow_private)
    key = (norm, int(port))
    bucket[key] = bool(bucket.get(key, False) or eff_priv)


def _load_dotenv_lookup(env_file: Path) -> dict[str, str]:
    """Read simple KEY=VALUE lines from `.env` without modifying process env or logging secrets."""
    out: dict[str, str] = {}
    if not env_file.is_file() or env_file.is_symlink():
        return out
    try:
        for raw_line in env_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip()
            v = v.strip().strip('"').strip("'")
            if k:
                out[k] = v
    except OSError:
        pass
    return out


def _notification_endpoints(
    notify: NotificationsCfg, env_lookup: dict[str, str],
) -> dict[tuple[str, int], bool]:
    """Project only the destination host and port, never a webhook path, token or topic."""
    bucket: dict[tuple[str, int], bool] = {}
    backends = {notify.backend}
    for recipient in notify.recipients.values():
        backends.update(recipient.backends)

    def add_url(value: object) -> None:
        if not isinstance(value, str) or not value.strip().lower().startswith(("http://", "https://")):
            return
        try:
            endpoint = _extract_url_endpoint(value)
        except ValueError:
            raise ValueError("invalid notification endpoint") from None
        if endpoint:
            _add_egress_entry(bucket, *endpoint)

    add_url(notify.matrix.homeserver)
    add_url(env_lookup.get("DOKIMASIA_MATRIX_HOMESERVER"))
    if "telegram" in backends:
        _add_egress_entry(bucket, "api.telegram.org", 443, allow_private=False)
    if "ntfy" in backends:
        add_url(notify.ntfy.get("server", "https://ntfy.sh"))
    recipients = notify.webhook.get("recipients")
    if isinstance(recipients, Mapping):
        for label, entry in recipients.items():
            if not isinstance(entry, Mapping) or "webhook" not in notify.backends_for(label):
                continue
            key = entry.get("url_env")
            add_url(env_lookup.get(key) if isinstance(key, str) and key else entry.get("url"))
    return bucket


def _vt_allowed(cfg: dict) -> bool:
    section = cfg.get("virustotal")
    return not isinstance(section, dict) or section.get("enabled") is not False


def _collect_llm_endpoints(section: object, bucket: dict[tuple[str, int], bool]) -> None:
    if not isinstance(section, dict):
        return
    base_url = str(section.get("base_url") or section.get("url") or "").strip()
    if base_url:
        ep = _extract_url_endpoint(base_url)
        if ep:
            _add_egress_entry(bucket, ep[0], ep[1])
        return
    provider = str(section.get("provider") or "").strip().lower()
    default_url = _LLM_PROVIDER_DEFAULT_URLS.get(provider)
    if default_url:
        ep = _extract_url_endpoint(default_url)
        if ep:
            _add_egress_entry(bucket, ep[0], ep[1])


def build_egress_allowlist(config: Path, *, env_map: dict[str, str] | None = None,
                           env_file: Path | None = None) -> dict:
    """Derive non-secret per-role egress allowlist from `instance.toml` + `mailboxes/*.toml`."""
    inst_path = config / "instance.toml"
    inst = load_instance(inst_path)
    with inst_path.open("rb") as stream:
        raw_inst = tomllib.load(stream)

    if env_map is not None:
        env_lookup = dict(env_map)
    else:
        env_lookup = _load_dotenv_lookup(env_file or config.parent / ".env")
        env_lookup.update(os.environ)

    notify_eps = _notification_endpoints(inst.notifications, env_lookup)
    worker_eps = notify_eps.copy()
    ops_eps = notify_eps.copy()
    watchdog_eps = notify_eps.copy()
    admin_eps: dict[tuple[str, int], bool] = {}
    per_mailbox_eps: dict[str, list[dict[str, object]]] = {}

    # Fixed worker passive-intel endpoints (strictly public)
    _add_egress_entry(worker_eps, "crt.sh", 443, allow_private=False)
    _add_egress_entry(worker_eps, "data.iana.org", 443, allow_private=False)

    # Live relation lookups and scheduled corpus embedding can run independently
    # of tactic memory. The ops labeler has its own OpenAI-compatible base URL.
    features_sec = raw_inst.get("features") or {}
    tactic_memory_enabled = bool(features_sec.get("tactic_memory", True))
    worker_embeddings = tactic_memory_enabled or env_lookup.get("DOKIMASIA_RELATION_LIVE_ENABLED") == "1"
    if worker_embeddings:
        _add_egress_entry(worker_eps, "api.deepinfra.com", 443, allow_private=False)
    if tactic_memory_enabled or env_lookup.get("DOKIMASIA_RELATION_CORPUS_KEY"):
        _add_egress_entry(ops_eps, "api.deepinfra.com", 443, allow_private=False)
    label_endpoint = _extract_url_endpoint(env_lookup.get("DOKIMASIA_RELATION_LABEL_BASE", ""))
    if label_endpoint:
        _add_egress_entry(ops_eps, *label_endpoint)

    # Both feeds in scripts/public_intel_sync.py use this single origin.
    if inst.features.public_intel_feeds:
        _add_egress_entry(ops_eps, "raw.githubusercontent.com", 443, allow_private=False)

    # Match the updater's TOML precedence and env fallback without importing
    # the runtime notification/database dependencies on the Compose host.
    au = inst.auto_update
    if not inst.auto_update_explicit:
        au = AutoUpdateCfg(
            enabled=env_lookup.get("DOKIMASIA_AUTO_UPDATE", "").strip().lower() in {"1", "true", "yes", "on"},
            mode=env_lookup.get("DOKIMASIA_AUTO_UPDATE_MODE") or au.mode,
            registry_prefix=env_lookup.get("DOKIMASIA_AUTO_UPDATE_REGISTRY_PREFIX") or au.registry_prefix,
        )
    oci_hosts = [
        ("ghcr.io", 443),
        ("pkg-containers.githubusercontent.com", 443),
        ("registry-1.docker.io", 443),
        ("auth.docker.io", 443),
        ("production.cloudflare.docker.com", 443),
    ]
    registry = _extract_url_endpoint(au.registry_prefix)
    if au.enabled and registry and registry[0] != "docker.io":
        oci_hosts.append(registry)
    for h, p in oci_hosts:
        _add_egress_entry(admin_eps, h, p, allow_private=False)
        if au.enabled and au.mode == "notify_only":
            _add_egress_entry(ops_eps, h, p, allow_private=False)
    _add_egress_entry(admin_eps, "api.github.com", 443, allow_private=False)
    _add_egress_entry(admin_eps, "github.com", 443, allow_private=False)

    # Per-mailbox IMAP (worker ONLY — NEVER ops!), LLM, investigator_llm, VT, A2A
    for label, entry in sorted(inst.mailboxes.items()):
        cfg = _load_mailbox_raw_for_host(config, label, entry.config)
        mb_bucket = notify_eps.copy()
        _add_egress_entry(mb_bucket, "crt.sh", 443, allow_private=False)
        _add_egress_entry(mb_bucket, "data.iana.org", 443, allow_private=False)
        if worker_embeddings:
            _add_egress_entry(mb_bucket, "api.deepinfra.com", 443, allow_private=False)

        imap_sec = cfg.get("imap")
        if isinstance(imap_sec, dict) and imap_sec.get("host"):
            try:
                imap_port = int(imap_sec.get("port", 993))
            except (TypeError, ValueError):
                imap_port = 993
            _add_egress_entry(worker_eps, str(imap_sec["host"]), imap_port)
            _add_egress_entry(mb_bucket, str(imap_sec["host"]), imap_port)

        # Select the same primary endpoint as config.load_config even without [llm].
        llm_url = cfg.get("llm", {}).get("base_url", DEFAULT_LLM_BASE_URL)
        for bucket in (worker_eps, mb_bucket, ops_eps):
            _collect_llm_endpoints({"base_url": llm_url}, bucket)
            _collect_llm_endpoints(cfg.get("embeddings"), bucket)
        for bucket in (worker_eps, mb_bucket):
            _collect_llm_endpoints(cfg.get("investigator_llm"), bucket)

        ws = cfg.get("web_search") or {}
        provider = str(ws.get("provider", "")).strip().lower()
        inherited = inherited_web_search(inst, provider, ws.get("allow_canonical_domain_fetch", bool(provider)))
        if inherited is not None:
            provider = inherited.provider
        if provider:
            base_url = {"brave": "https://api.search.brave.com", "tavily": "https://api.tavily.com"}.get(
                provider, inherited.base_url if inherited is not None else ws.get("base_url", ""),
            )
            endpoint = _extract_url_endpoint(base_url)
            if endpoint:
                _add_egress_entry(worker_eps, *endpoint)
                _add_egress_entry(mb_bucket, *endpoint)

        # VirusTotal is enabled via VIRUSTOTAL_API_KEY in .env without requiring a [virustotal] TOML table
        if _vt_allowed(cfg):
            _add_egress_entry(worker_eps, "www.virustotal.com", 443, allow_private=False)
            _add_egress_entry(mb_bucket, "www.virustotal.com", 443, allow_private=False)

        if inst.features.a2a_agents:
            # Match config.effective_a2a_agents: mailbox TOML overrides the
            # same named agent under [mailboxes.<label>.a2a] in instance.toml.
            agents = {name: agent.endpoint for name, agent in entry.a2a.items()}
            mailbox_agents = cfg.get("a2a", {})
            if not isinstance(mailbox_agents, dict):
                raise ValueError("[a2a] must contain named agent tables")
            for name, agent in mailbox_agents.items():
                if not isinstance(agent, dict) or not isinstance(agent.get("endpoint"), str):
                    raise ValueError("each named A2A agent requires an endpoint")
                agents[name] = agent["endpoint"]
            for url in agents.values():
                ep = _extract_url_endpoint(url)
                if ep:
                    _add_egress_entry(worker_eps, *ep)
                    _add_egress_entry(mb_bucket, *ep)

        per_mailbox_eps[label] = [
            {"host": h, "port": p, "allow_private": priv}
            for (h, p), priv in sorted(mb_bucket.items())
        ]

    def _serialize(bucket: dict[tuple[str, int], bool]) -> list[dict[str, object]]:
        return [
            {"host": h, "port": p, "allow_private": priv}
            for (h, p), priv in sorted(bucket.items())
        ]

    return {
        "schema_version": 1,
        "roles": {
            "worker": _serialize(worker_eps),
            "ops": _serialize(ops_eps),
            "watchdog": _serialize(watchdog_eps),
            "admin": _serialize(admin_eps),
        },
        "mailboxes": per_mailbox_eps,
    }


def prepare(config: Path, *, env_file: Path | None = None) -> None:
    mappings = projections(config)
    per_mb = mailbox_projections(config, env_file=env_file)
    custom_pack_mounts(config)
    _prepare_initdb(config.parent)
    custom_dir = config / "custom"
    if custom_dir.is_symlink():
        raise ValueError("custom pack directory cannot be a symbolic link")
    custom_dir.mkdir(mode=0o755, exist_ok=True)
    custom_dir.chmod(0o755)
    dest = config / ".service-env"
    if dest.is_symlink():
        raise ValueError("service environment directory cannot be a symbolic link")
    dest.mkdir(mode=0o700, exist_ok=True)
    dest.chmod(0o700)
    all_env_files = dict(mappings)
    for label, names in per_mb.items():
        all_env_files[f"dokimasia-{label}"] = names
    for service, names in all_env_files.items():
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
    ops_manifest, portal_manifest = build_nonsecret_manifests(config)
    write_container_manifest(config / ".ops-manifest.json", ops_manifest)
    write_container_manifest(config / ".portal-manifest.json", portal_manifest)
    egress_allowlist = build_egress_allowlist(config, env_file=env_file)
    write_container_manifest(config / ".egress-allowlist.json", egress_allowlist)


def validate_rendered(config: Path, rendered: dict, *, env_file: Path | None = None) -> None:
    """Check effective Compose configuration in memory. Never log the input."""
    services = rendered["services"]
    if not services:
        raise ValueError("no Compose services")
    mappings = projections(config)
    per_mb = mailbox_projections(config, env_file=env_file)
    all_mb_db_keys = {mailbox_db_env_key(lbl) for lbl in per_mb}
    imap_keys = imap_credential_names(config)
    mailbox = (mappings["dokimasia"] - mappings["watchdog"] - _OWNER) | DEFAULT_MAILBOX_KEYS
    portal = mappings["portal"] | {
        "DOKIMASIA_PORTAL_PW_ADMIN",
        "DOKIMASIA_PORTAL_SUBJECT_ADMIN",
        "DOKIMASIA_PORTAL_SESSION_SECRET",
        "DOKIMASIA_PORTAL_SESSION_SECRET_PREV",
    }
    prohibited = {
        "portal": mailbox | _OWNER | _WORKER_DB | _OPS_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB | all_mb_db_keys | _EGRESS_TOKEN_KEYS | mappings["watchdog"],
        "migrate": mailbox | portal | _EGRESS_TOKEN_KEYS | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
        "postgres": mailbox | portal | _ALL_ROLE_DB | all_mb_db_keys | _EGRESS_TOKEN_KEYS | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV", "PGPASSWORD", "DOKIMASIA_DSN"},
        "ops": imap_keys | portal | _OWNER | _CARDS_DB | _WORKER_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB | all_mb_db_keys | (_EGRESS_TOKEN_KEYS - {"DOKIMASIA_EGRESS_TOKEN_OPS"}),
        "dokimasia": portal | _OWNER | _CARDS_DB | _OPS_DB | _MONITOR_DB | _BACKUP_DB | _RECOVERY_DB | all_mb_db_keys | (_EGRESS_TOKEN_KEYS - {"DOKIMASIA_EGRESS_TOKEN_WORKER"}),
        "watchdog": mailbox | portal | _OWNER | _CARDS_DB | _WORKER_DB | _OPS_DB | _BACKUP_DB | _RECOVERY_DB | all_mb_db_keys | (_EGRESS_TOKEN_KEYS - {"DOKIMASIA_EGRESS_TOKEN_WATCHDOG"}),
        "status": mailbox | portal | _OWNER | _CARDS_DB | _WORKER_DB | _OPS_DB | _BACKUP_DB | _RECOVERY_DB | all_mb_db_keys | _EGRESS_TOKEN_KEYS,
        "egress-proxy": mailbox | portal | _OWNER | _ALL_ROLE_DB | all_mb_db_keys | mappings["watchdog"] | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
        "admin": mailbox | portal | _OWNER | _ALL_ROLE_DB | all_mb_db_keys | mappings["watchdog"] | (_EGRESS_TOKEN_KEYS - {"DOKIMASIA_EGRESS_TOKEN_ADMIN"}) | {"DOKIMASIA_CARD_SECRET", "DOKIMASIA_CARD_SECRET_PREV"},
    }
    _runtime_non_owner_services = {"portal", "ops", "dokimasia", "watchdog", "status", "egress-proxy", "admin"}
    # Managed deployments name each daemon after its mailbox and the portal "cards".
    # Apply the same restrictions even though their Compose names differ.
    managed = "cards" in services and "attachment-extractor" in services
    for service, spec in services.items():
        role = service
        if managed and service == "cards":
            role = "portal"
        elif managed and service in per_mb and service not in prohibited:
            role = f"dokimasia-{service}"
        env_map = {k: str(v) for k, v in (spec.get("environment") or {}).items() if v is not None}
        env = set(env_map)
        banned = set(prohibited.get(role, set()))
        if role.startswith("dokimasia-"):
            mb_label = role[len("dokimasia-"):]
            banned |= (prohibited["dokimasia"] - {mailbox_db_env_key(mb_label)})
            if mb_label in per_mb:
                own_keys = per_mb[mb_label]
                for other_label, other_keys in per_mb.items():
                    if other_label != mb_label:
                        banned |= (other_keys - own_keys)
                        banned.add(mailbox_db_env_key(other_label))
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
        if role == "egress-proxy":
            if spec.get("ports") or not spec.get("read_only"):
                raise ValueError("egress-proxy must be read-only with zero published ports")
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
                if role in {"ops", "portal", "watchdog", "status", "egress-proxy"}:
                    if (
                        "/mailboxes" in tgt
                        or tgt.endswith(".service-env")
                        or "/.service-env" in tgt
                        or tgt == "/config/custom"
                        or tgt.startswith("/config/custom/")
                    ):
                        raise ValueError(f"{role} must not mount mailbox configs, custom packs, or .service-env ({tgt})")
                if role.startswith("dokimasia-"):
                    mb_label = role[len("dokimasia-"):]
                    if mb_label in per_mb:
                        if tgt in {"/config", "/config/mailboxes", "/config/custom"} or "/.service-env" in tgt:
                            raise ValueError(f"{role} must mount only its own mailbox/pack files, not {tgt}")
                        for other_label in per_mb:
                            if other_label != mb_label and (
                                tgt.endswith(f"/{other_label}.toml")
                                or tgt.endswith(f"/{other_label}-pg.toml")
                                or src.endswith(f"/{other_label}.toml")
                                or src.endswith(f"/{other_label}-pg.toml")
                            ):
                                raise ValueError(f"{role} must not mount sibling mailbox config ({other_label})")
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
    for label, names in per_mb.items():
        svc_name = f"dokimasia-{label}"
        if svc_name not in services:
            continue
        path = config / ".service-env" / svc_name
        if not path.is_file() or path.read_text().splitlines() != sorted(names):
            raise ValueError(f"stale per-mailbox service variable names for {svc_name}")
    if "egress-proxy" in services:
        allow_path = config / ".egress-allowlist.json"
        expected_allow = json.dumps(build_egress_allowlist(config, env_file=env_file), indent=2, sort_keys=True) + "\n"
        if not allow_path.is_file() or allow_path.read_text(encoding="utf-8") != expected_allow:
            raise ValueError("stale .egress-allowlist.json; re-run python -m dokimasia.service_env")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config-dir", type=Path, default=Path(os.environ.get("DOKIMASIA_CONFIG_DIR") or "config"))
    parser.add_argument("--env-file", type=Path, help="Compose environment file for endpoint selection")
    parser.add_argument("--check", action="store_true", help="validate docker compose config --format json on stdin")
    args = parser.parse_args()
    if args.check:
        try:
            validate_rendered(args.config_dir, json.load(sys.stdin), env_file=args.env_file)
        except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError):
            parser.error("Preflight failed. Re-run preparation and check credentials, principal mapping, overrides and host IP in docs/updating.md.")
        print("Service environment and Compose access checks passed.")
        return
    try:
        prepare(args.config_dir, env_file=args.env_file)
    except (OSError, ValueError, TypeError, KeyError) as exc:
        # Never echo a TOML fragment or the contents of a secret file.
        parser.error(f"Cannot prepare service variable names ({type(exc).__name__}). Check instance and mailbox TOML.")
    print("Prepared Compose variable names. No credentials were copied.")


if __name__ == "__main__":
    main()
