"""Shared, read-only deployment observations; the CLI owns the record writer."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tomllib

from .integrity import DEFAULT_ROOT, EXTRACTOR_NAME, IMAGE, UNITS, _active_units, read_json

ROOT = Path(os.environ.get('DOKIMASIA_WATCH_ROOT', DEFAULT_ROOT))
RUN = Path(os.environ.get('DOKIMASIA_WATCH_RUN', str(Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state')) / 'deploy')))
CONFIG = Path(os.environ.get('DOKIMASIA_CONFIG_DIR', '/config'))
BASE, OVERLAY = 'compose.yaml', 'deploy/compose.attachments.yaml'
EXTRACTOR = 'attachment-extractor'
NAMES = {unit: spec['container'] for unit, spec in UNITS.items()} | {EXTRACTOR: EXTRACTOR_NAME}
SERVICES = {unit: spec['service'] for unit, spec in UNITS.items()} | {EXTRACTOR: EXTRACTOR}
DAEMONS = {unit: spec['service'] for unit, spec in UNITS.items() if unit.startswith('daemon-')}
TAG = re.compile(r'dokimasia:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\Z')
COMMIT = re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')
INFRA_SERVICES = ('egress-proxy', 'migrate', 'admin')
INFRA_CONTAINERS = {
    'egress-proxy': 'dokimasia-egress-proxy',
    'admin': 'dokimasia-admin',
}
_ADMIN_FORBIDDEN_ENV = frozenset({
    'PGPASSWORD', 'POSTGRES_PASSWORD', 'DOKIMASIA_DSN', 'DOKIMASIA_PG_DSN',
    'DOKIMASIA_WORKER_PGPASSWORD', 'DOKIMASIA_WORKER_DSN',
    'DOKIMASIA_OPS_PGPASSWORD', 'DOKIMASIA_OPS_DSN',
    'DOKIMASIA_MONITOR_PGPASSWORD', 'DOKIMASIA_MONITOR_DSN',
    'DOKIMASIA_CARDS_PGPASSWORD', 'DOKIMASIA_CARDS_DSN',
    'DOKIMASIA_BACKUP_PGPASSWORD', 'DOKIMASIA_BACKUP_DSN',
    'DOKIMASIA_RECOVERY_PGPASSWORD', 'DOKIMASIA_RECOVERY_DSN',
    'DOKIMASIA_CARD_SECRET', 'DOKIMASIA_CARD_SECRET_PREV',
    'DOKIMASIA_PORTAL_SESSION_SECRET', 'DOKIMASIA_PORTAL_SESSION_SECRET_PREV',
    'OPENAI_API_KEY', 'OLLAMA_API_KEY', 'ANTHROPIC_API_KEY',
    'DEEPINFRA_API_KEY', 'VIRUSTOTAL_API_KEY',
    'DOKIMASIA_EGRESS_TOKEN_WORKER', 'DOKIMASIA_EGRESS_TOKEN_OPS',
    'DOKIMASIA_EGRESS_TOKEN_WATCHDOG', 'DOKIMASIA_EGRESS_FETCH_TOKEN',
    'DOKIMASIA_MATRIX_ACCESS_TOKEN', 'DOKIMASIA_TELEGRAM_BOT_TOKEN',
})
_ADMIN_FORBIDDEN_PREFIXES = ('DOKIMASIA_IMAP_PW_', 'DOKIMASIA_PORTAL_PW_', 'DOKIMASIA_MB_')


def active_units() -> dict[str, dict]:
    return _active_units()


def active_names() -> dict[str, str]:
    units = active_units()
    return {unit: spec['container'] for unit, spec in units.items()} | {EXTRACTOR: EXTRACTOR_NAME}


def active_services() -> dict[str, str]:
    units = active_units()
    return {unit: spec['service'] for unit, spec in units.items()} | {EXTRACTOR: EXTRACTOR}


def require_host_schema(value: str | None) -> str:
    """Never infer a completed host transition from the candidate image."""
    from .service_env import COMPOSE_SCHEMA_TARGET
    schema = value.strip() if isinstance(value, str) else ''
    if not re.fullmatch(r'[1-9][0-9]{0,2}', schema) or int(schema) < COMPOSE_SCHEMA_TARGET:
        raise ValueError(f'Host Compose schema {COMPOSE_SCHEMA_TARGET} required. '
                         'Complete the host transition in docs/updating.md before deploying.')
    return schema


def validate_attested_services(services: dict) -> None:
    """The public runner and portal do not constitute an attested mailbox fleet."""
    required = set(active_services().values()) | {'migrate'}
    missing = required.difference(services)
    if missing:
        raise ValueError('incomplete attested Compose layout, missing services: ' + ', '.join(sorted(missing)))
    require_host_schema((services['migrate'].get('environment') or {}).get('DOKIMASIA_COMPOSE_SCHEMA'))
    if 'admin' in services:
        admin_spec = services['admin'] or {}
        if admin_spec.get('ports'):
            raise ValueError('admin service must not publish ports')
        admin_env = admin_spec.get('environment')
        if admin_env is None:
            env_pairs: list[tuple[str, str]] = []
        elif isinstance(admin_env, dict):
            env_pairs = [(str(k), '' if v is None else str(v)) for k, v in admin_env.items()]
        elif isinstance(admin_env, list):
            env_pairs = []
            for entry in admin_env:
                if not isinstance(entry, str):
                    raise ValueError('admin service environment entries must be strings')
                if '=' not in entry:
                    continue
                k, _, v = entry.partition('=')
                env_pairs.append((k.strip(), v))
        else:
            raise ValueError('admin service environment must be a mapping or list')
        forbidden = [
            k for k, v in env_pairs
            if v != '' and (k in _ADMIN_FORBIDDEN_ENV or k.startswith(_ADMIN_FORBIDDEN_PREFIXES))
        ]
        if forbidden:
            raise ValueError('admin service receives forbidden secret environment keys')


def active_daemons() -> dict[str, str]:
    units = active_units()
    return {unit: spec['service'] for unit, spec in units.items() if unit.startswith('daemon-')}

# The two objects are committed together by the baseline schema; a partial or unreadable
# schema must never be interpreted as permission to restore old binaries.
REVIEW_V4_PHASE_SQL = '''
WITH markers AS (
  SELECT to_regclass('dokimasia.profile_manual_gate') IS NOT NULL AS gate,
         EXISTS (SELECT 1 FROM pg_catalog.pg_constraint
                 WHERE conrelid=to_regclass('dokimasia.profile_action_outbox')
                   AND conname='profile_action_variant_check' AND convalidated) AS variant
)
SELECT CASE WHEN gate AND variant THEN 'post-017'
            WHEN NOT gate AND NOT variant THEN 'pre-017'
            ELSE 'unknown' END AS phase FROM markers
'''


def read_rollback_phase(cur) -> str:
    """Return 'pre-017', 'post-017', or 'unknown' from schema_migration when present,
    falling back cleanly to structural markers before a ledger exists."""
    cur.execute(REVIEW_V4_PHASE_SQL)
    row = cur.fetchone()
    structural = (row['phase'] if isinstance(row, dict) else row[0]) if row else 'unknown'
    cur.execute(
        "SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL AS has_ledger, "
        "to_regclass('dokimasia.monitor_migration_ledger') IS NOT NULL AS has_view"
    )
    lrow = cur.fetchone()
    if isinstance(lrow, dict):
        has_ledger = bool(lrow.get('has_ledger'))
        has_view = bool(lrow.get('has_view'))
    elif lrow:
        has_ledger = bool(lrow[0])
        has_view = bool(lrow[1])
    else:
        has_ledger = False
        has_view = False
    if not has_ledger:
        return structural
    source_rel = 'dokimasia.monitor_migration_ledger' if has_view else 'dokimasia.schema_migration'
    cur.execute(f"SELECT COALESCE(MAX(version), 0) AS max_v FROM {source_rel}")
    vrow = cur.fetchone()
    max_v = int(vrow['max_v'] if isinstance(vrow, dict) else vrow[0]) if vrow else 0
    if max_v >= 1 and structural == 'post-017':
        return 'post-017'
    if max_v == 0 and structural == 'pre-017':
        return 'pre-017'
    return 'unknown'


def _compose_key(path: Path) -> str:
    resolved = path.resolve()
    root_resolved = ROOT.resolve()
    if resolved.is_relative_to(root_resolved):
        return resolved.relative_to(root_resolved).as_posix()
    return str(resolved)


def base_compose_path(*, root: Path | None = None, config: Path | None = None) -> Path:
    env = os.environ.get('DOKIMASIA_COMPOSE_BASE', '').strip()
    if env:
        return Path(env)
    ext = (config or CONFIG) / 'compose.prod.yaml'
    if ext.is_file():
        return ext
    return (root or ROOT) / BASE


def overlay_compose_path(*, root: Path | None = None, config: Path | None = None) -> Path:
    env = os.environ.get('DOKIMASIA_COMPOSE_OVERLAY', '').strip()
    if env:
        return Path(env)
    ext = (config or CONFIG) / 'compose.attachments.yaml'
    if ext.is_file():
        return ext
    return (root or ROOT) / OVERLAY


def compose_keys() -> tuple[str, str]:
    return (_compose_key(base_compose_path()), _compose_key(overlay_compose_path()))


def instance_config_path() -> Path | None:
    env = os.environ.get('DOKIMASIA_INSTANCE_CONFIG', '').strip()
    if env:
        p = Path(env)
        if not p.is_file():
            raise ValueError('configured DOKIMASIA_INSTANCE_CONFIG does not exist')
        return p
    cand = CONFIG / 'instance.toml'
    return cand if cand.is_file() else None


def instance_config_proof() -> str | None:
    path = instance_config_path()
    if path is None:
        return None
    from .instance import load_instance
    from .brand_domains import load_brand_packs
    inst = load_instance(path)
    custom = str(inst.resolve_path(inst.brands.custom_file)) if inst.brands.custom_file else ''
    load_brand_packs(inst.brands.packs, custom_file=custom)
    return hashlib.sha256(path.read_bytes()).hexdigest()


def container_instance_proof(unit, item) -> str | None:
    path = instance_config_path()
    if path is None:
        return None
    env_list = item.get('Config', {}).get('Env') or []
    dest = next(
        (e.split('=', 1)[1].strip() for e in env_list if e.startswith('DOKIMASIA_INSTANCE_CONFIG=')),
        '',
    )
    if not dest:
        raise ValueError('missing DOKIMASIA_INSTANCE_CONFIG env on ' + unit)
    resolved_host = path.resolve()
    mounts = [m for m in item.get('Mounts') or [] if m.get('Destination') == dest]
    if len(mounts) != 1 or Path(mounts[0]['Source']).resolve() != resolved_host or mounts[0].get('RW'):
        raise ValueError('unexpected instance.toml mount on ' + unit)
    return instance_config_proof()


def command(*args, timeout=45):
    return subprocess.run(args, cwd=ROOT, text=True, capture_output=True,
                          check=True, timeout=timeout).stdout


def compose(*extra, overlay=True):
    base, over = compose_keys()
    env_file = os.environ.get('DOKIMASIA_ENV_FILE')
    return ('docker', 'compose', *(('--env-file', env_file) if env_file else ()), '-f', base, *(('-f', over) if overlay else ()),
            *extra, '--project-name', 'dokimasia')


def _inspect_project_containers() -> dict[str, dict]:
    ids = set(command('docker', 'ps', '-aq', '--no-trunc', '--filter',
                      'label=com.docker.compose.project=dokimasia').splitlines())
    actual = json.loads(command('docker', 'inspect', *sorted(ids))) if ids else []
    return {item['Name'].lstrip('/'): item for item in actual}


def observe():
    """Missing units stay visible while other units remain inspectable."""
    by_name = _inspect_project_containers()
    return {unit: by_name.get(name) for unit, name in active_names().items()}


def observe_infra() -> dict[str, dict | None]:
    """Observe optional attested infra sidecars (`egress-proxy`, `admin`)."""
    by_name = _inspect_project_containers()
    return {unit: by_name.get(name) for unit, name in INFRA_CONTAINERS.items()}


def identity(item):
    return dict(container_id=item['Id'], image_id=item['Image'], started=item['State']['StartedAt'])


def healthy(item):
    return bool(item and item['State']['Running'] and not item['RestartCount']
                and item['State'].get('Health', {}).get('Status') == 'healthy')


def config_proof(unit, item):
    user = active_daemons()[unit]
    name = user + '-pg.toml'
    path = CONFIG / name
    raw = path.read_bytes()
    cfg = tomllib.loads(raw.decode())
    if cfg['actions']['mode'] not in ('move', 'flag_only', 'card_only') or not str(cfg.get('folders', {}).get('spam', '')).strip():
        raise ValueError('expected active action mode and spam folder')
    mounts = [m for m in item['Mounts'] if m['Destination'] == '/config/' + name]
    if len(mounts) != 1 or Path(mounts[0]['Source']) != path or mounts[0]['RW']:
        raise ValueError('unexpected TOML mount')
    return hashlib.sha256(raw).hexdigest()


def mounted_config_proof(unit, item):
    digest = config_proof(unit, item)
    name = active_daemons()[unit] + '-pg.toml'
    got = command('docker', 'exec', item['Id'], 'sha256sum', '/config/' + name).split()
    if not got or got[0] != digest:
        raise ValueError('mounted TOML bytes differ')
    return digest


def compose_proof():
    pairs = (
        (_compose_key(base_compose_path()), base_compose_path()),
        (_compose_key(overlay_compose_path()), overlay_compose_path()),
    )
    return {key: hashlib.sha256(path.read_bytes()).hexdigest() for key, path in pairs}


def read_record():
    record = read_json(CONFIG / 'deployed.json')
    allowed_compose = (set(compose_keys()), {BASE, OVERLAY})
    if (record['mode'] != 'move' or not IMAGE.fullmatch(record['image_id'])
            or not COMMIT.fullmatch(record['commit']) or not TAG.fullmatch(record['tag'])
            or set(record['units']) != set(active_names()) or set(record['configs']) != set(active_daemons())
            or set(record['compose']) not in allowed_compose
            or any(unit != EXTRACTOR and v['image_id'] != record['image_id']
                   for unit, v in record['units'].items())):
        raise ValueError('invalid deployed.json')
    if 'infra_units' in record:
        infra = record['infra_units']
        if (not isinstance(infra, dict)
                or not set(infra).issubset(INFRA_CONTAINERS)
                or any(not isinstance(v, dict)
                       or v.get('image_id') != record['image_id']
                       or not v.get('container_id')
                       or not v.get('started')
                       for v in infra.values())):
            raise ValueError('invalid deployed.json')
    return record


def differences(record, actual, *, supervisor=False, skip_mounted_exec=(), infra_actual=None):
    failures = []
    skip_set = set(skip_mounted_exec)
    daemons = active_daemons()
    expected_inst = record.get('instance_config')
    for unit, item in actual.items():
        if not item:
            failures.append({'unit': unit, 'reason': 'missing_unit'})
            continue
        ident = identity(item)
        expected_unit = record['units'][unit]
        unit_ok = healthy(item) or (supervisor and unit == 'ops'
                                    and item['State']['Running'] and not item['RestartCount'])
        clean_reboot = (
            ident['container_id'] == expected_unit['container_id']
            and ident['image_id'] == expected_unit['image_id']
            and item['State']['Running'] and not item['RestartCount'] and unit_ok
        )
        for key, value in ident.items():
            expected = expected_unit[key]
            if expected != value:
                if key == 'started' and clean_reboot:
                    continue
                failures.append({'unit': unit, 'reason': key + '_drift', 'expected': expected, 'actual': value})
        # Ops health depends on the supervisor rc; avoid a self-latching loop.
        if not unit_ok:
            failures.append({'unit': unit, 'reason': 'not_healthy'})
        if unit in daemons:
            try:
                inspect_config = (mounted_config_proof
                                  if (item['State']['Running'] and unit not in skip_set)
                                  else config_proof)
                if inspect_config(unit, item) != record['configs'][unit]:
                    failures.append({'unit': unit, 'reason': 'toml_drift'})
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                failures.append({'unit': unit, 'reason': 'unsafe_config'})
        if expected_inst and unit != EXTRACTOR:
            try:
                if container_instance_proof(unit, item) != expected_inst:
                    failures.append({'unit': unit, 'reason': 'instance_config_drift'})
            except (OSError, ValueError, KeyError, subprocess.SubprocessError):
                failures.append({'unit': unit, 'reason': 'unsafe_instance_config'})
    if record.get('infra_units') and infra_actual is not None:
        for unit, expected_unit in record['infra_units'].items():
            item = infra_actual.get(unit)
            if not item:
                failures.append({'unit': unit, 'reason': 'missing_unit'})
                continue
            ident = identity(item)
            unit_ok = healthy(item) or (supervisor and unit == 'admin'
                                        and item['State']['Running'] and not item['RestartCount'])
            clean_reboot = (
                ident['container_id'] == expected_unit['container_id']
                and ident['image_id'] == expected_unit['image_id']
                and item['State']['Running'] and not item['RestartCount'] and unit_ok
            )
            for key, value in ident.items():
                expected = expected_unit[key]
                if expected != value:
                    if key == 'started' and clean_reboot:
                        continue
                    failures.append({'unit': unit, 'reason': key + '_drift', 'expected': expected, 'actual': value})
            if not unit_ok:
                failures.append({'unit': unit, 'reason': 'not_healthy'})
    if expected_inst:
        try:
            if instance_config_proof() != expected_inst:
                failures.append({'unit': 'instance.toml', 'reason': 'instance_config_drift'})
        except (OSError, ValueError, KeyError):
            failures.append({'unit': 'instance.toml', 'reason': 'unsafe_instance_config'})
    actual_compose = compose_proof()
    for path in sorted(set(actual_compose) | set(record['compose'])):
        if record['compose'].get(path) != actual_compose.get(path):
            failures.append({'unit': path, 'reason': 'compose_drift'})
    return failures


def rebooted_units(record, actual):
    """Return sorted unit names whose container_id/image_id match deployed.json but StartedAt moved cleanly."""
    out = []
    for unit, item in actual.items():
        if not item:
            continue
        ident = identity(item)
        expected = record['units'].get(unit) or {}
        if (ident['container_id'] == expected.get('container_id')
                and ident['image_id'] == expected.get('image_id')
                and ident['started'] != expected.get('started')
                and item['State']['Running'] and not item['RestartCount']):
            out.append(unit)
    return sorted(out)


def previous_image(record):
    """Require the fallback and active record to appear in append-only history."""
    previous = record.get('previous_image_id')
    if not previous or not IMAGE.fullmatch(previous) or previous == record['image_id']:
        raise ValueError('no valid previous deployment image')
    found = False
    with (CONFIG / 'deployed-history.jsonl').open() as history:
        for line in history:
            event = json.loads(line)
            if event == {'event': 'record', **record}:
                if found:
                    return previous
                break
            if event.get('event') == 'record' and event.get('image_id') == previous:
                found = True
    raise ValueError('rollback image not confirmed by deployment history')


def previous_commit(record) -> str:
    """Return the commit SHA matching previous_image(record) from deployment history, or ''."""
    previous = record.get('previous_image_id')
    if not previous or not IMAGE.fullmatch(previous) or previous == record.get('image_id'):
        return ''
    found_commit = ''
    try:
        with (CONFIG / 'deployed-history.jsonl').open() as history:
            for line in history:
                event = json.loads(line)
                if event == {'event': 'record', **record}:
                    return found_commit
                if event.get('event') == 'record' and event.get('image_id') == previous:
                    commit = str(event.get('commit') or '')
                    if COMMIT.fullmatch(commit):
                        found_commit = commit
    except (OSError, ValueError, TypeError):
        return ''
    return ''
