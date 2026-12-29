#!/usr/bin/env python3
"""Deploy one attested Dokimasia image, or verify the last successful deployment."""
from __future__ import annotations

import argparse
from datetime import datetime
import fcntl
import io
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia import deployed as d
from dokimasia.service_env import (
    _parse_libpq_kv_dsn as _parse_libpq_kv_dsn,
    container_dsn_for_migrate as _container_dsn_for_migrate,
)
from dokimasia.integrity import (
    EXTRACTOR_FILES, EXTRACTOR_LABEL, IMAGE, PROFILE_MANUAL_MIGRATION,
    REVIEW_V3_MIGRATION, atomic_json, build_manifest, file_manifest, manifest_sha,
)

REVISION = 'org.opencontainers.image.revision'
POLL = re.compile(r'INFO dokimasia: ok new=(\d+) last_uid=(\d+) mode=move(?:\s|$)')
IPV6_BLOCK = b'networks:\n  default:\n    enable_ipv6: true\n    ipam:\n      config:\n        - subnet: 172.24.0.0/16\n        - subnet: fd00:c121:2::/64\n\n'


def labels(bundle, commit):
    return {REVISION: commit, 'org.dokimasia.build.manifest_sha': manifest_sha(bundle),
            **{'org.dokimasia.manifest.' + k: v['sha'] for k, v in bundle['components'].items()}}


def image(tag):
    result = json.loads(d.command('docker', 'image', 'inspect', tag))[0]
    if not IMAGE.fullmatch(result['Id']):
        raise ValueError('invalid local image ID')
    return result


def attest(built, expected):
    actual = built['Config'].get('Labels') or {}
    wrong = [k for k, v in expected.items() if actual.get(k) != v]
    if wrong:
        raise ValueError('image label mismatch: ' + ', '.join(wrong))


def revision():
    return d.command('git', 'rev-parse', 'HEAD').strip()


def _extract_regular_archive(data: bytes, directory: str) -> set[str]:
    """Extract only regular files/directories from a git archive; return skipped non-regular paths."""
    root = Path(directory).resolve()
    non_regular: set[str] = set()
    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
        for member in archive.getmembers():
            if member.type == tarfile.XGLTYPE:
                continue
            rel = member.name.lstrip('./')
            if not rel:
                continue
            parts = Path(rel).parts
            if Path(rel).is_absolute() or '..' in parts:
                raise ValueError('unsafe archive path: ' + rel)
            dest = (root / rel).resolve()
            if not dest.is_relative_to(root):
                raise ValueError('archive path escapes target: ' + rel)
            if member.isdir():
                dest.mkdir(parents=True, exist_ok=True)
            elif member.isreg():
                dest.parent.mkdir(parents=True, exist_ok=True)
                stream = archive.extractfile(member)
                dest.write_bytes(stream.read() if stream is not None else b'')
            else:
                non_regular.add(rel)
    return non_regular


def archive_preflight(commit, *, root=None):
    """Inspect a commit archive before Docker actions; flag non-regular paths in runtime trees."""
    data = subprocess.check_output(['git', 'archive', commit], cwd=root or d.ROOT, timeout=30)
    with tempfile.TemporaryDirectory(prefix='dokimasia-preflight-') as directory:
        non_regular = _extract_regular_archive(data, directory)
    suspect = sorted(p for p in non_regular if p.startswith(('dokimasia/', 'scripts/', 'deploy/')))
    if suspect:
        raise ValueError('non-regular archive path(s) in runtime tree: ' + ', '.join(suspect))
    return non_regular


def manifest_at(commit, *, root=None):
    # Use the reviewed registry of the actual revision, not a dirty checkout
    # or a registry supplied by the image. Skip non-regular members (e.g. archived
    # docs symlinks) unless a manifest-relevant path is non-regular or missing.
    data = subprocess.check_output(['git', 'archive', commit], cwd=root or d.ROOT, timeout=30)
    with tempfile.TemporaryDirectory(prefix='dokimasia-manifest-') as directory:
        non_regular = _extract_regular_archive(data, directory)
        code = (
            'import json, sys; from pathlib import Path; '
            'from dokimasia.integrity import COMPONENTS, build_manifest; '
            'bad_links = set(json.loads(sys.argv[1])); '
            'needed = sorted({f for c in COMPONENTS.values() for f in c["files"]}); '
            'sym = [p for p in needed if p in bad_links]; '
            'missing = [p for p in needed if p not in bad_links and not (Path.cwd() / p).is_file()]; '
            'print(json.dumps({"sym": sym, "missing": missing, '
            '"bundle": None if (sym or missing) else build_manifest(Path.cwd())}))'
        )
        raw = subprocess.check_output(
            [sys.executable, '-E', '-c', code, json.dumps(sorted(non_regular))],
            cwd=directory, timeout=30,
        )
        res = json.loads(raw)
        suspect = sorted(p for p in non_regular if p.startswith(('dokimasia/', 'scripts/', 'deploy/')))
        bad_links = sorted(set(res['sym']) | set(suspect))
        if bad_links:
            raise ValueError('manifest path is a symlink or non-regular file: ' + ', '.join(bad_links))
        if res['missing']:
            raise ValueError('manifest path missing from archive: ' + ', '.join(res['missing']))
        return res['bundle']


def poll(item, *, latest=False):
    tail = ['--tail', '600'] if latest else []
    proc = subprocess.run(['docker', 'logs', '--timestamps', *tail, '--since', item['State']['StartedAt'],
                           item['Id']], text=True, capture_output=True, check=True, timeout=30)
    start = datetime.fromisoformat(item['State']['StartedAt'].replace('Z', '+00:00'))
    for line in sorted((proc.stdout + '\n' + proc.stderr).splitlines(), reverse=latest):
        if match := POLL.search(line):
            stamp = datetime.fromisoformat(line.split()[0].replace('Z', '+00:00'))
            if stamp >= start:
                key = 'last_move_poll' if latest else 'first_move_poll'
                return {key: line.split()[0], 'new': int(match[1]), 'last_uid': int(match[2]), 'mode': 'move'}
    return None


def _service_name(unit):
    services = d.active_services()
    if unit in services:
        return services[unit]
    if unit in d.INFRA_CONTAINERS:
        return unit
    raise KeyError(unit)


def up(images, *, restoring=False, force_recreate=False):
    # /integrity follows Docker's Compose config_files label. Normal cutovers
    # must reference the actual declarations, not an unlinked temporary file.
    declared = compose_images()
    if all(image(declared[u])['Id'] == i for u, i in images.items()):
        args = d.compose()
    elif restoring:
        # Restoration after pre-existing drift can require a mixed image set.
        # Keep this non-secret declaration for /integrity as long as it is in use.
        override = d.RUN / ('deploy-restore-' + str(time.time_ns()) + '.json')
        atomic_json(override, {'services': {_service_name(u): {'image': i} for u, i in images.items()}})
        args = d.compose('-f', str(override))
    else:
        raise ValueError('Compose image tags no longer resolve to the attested IDs')
    cmd = [*args, 'up', '-d', '--no-deps', '--pull', 'never']
    if force_recreate:
        cmd.append('--force-recreate')
    d.command(*cmd, *(_service_name(u) for u in images), timeout=3200)


def _declared_service_images(raw: bytes) -> dict[str, list[str]]:
    found: dict[str, list[str]] = {}
    unit = None
    for line in raw.decode().splitlines():
        if match := re.fullmatch(r'  ([\w-]+):\s*', line):
            unit = match[1]
        elif unit and line.startswith('    image: '):
            found.setdefault(unit, []).append(line.split('image:', 1)[1].strip())
    return found


def patched_compose(raw, current, tag):
    # Only the known declarations can be updated. Refuse structural
    # changes when the simple edit no longer describes the file.
    lines = raw.decode().splitlines(keepends=True)
    unit = None
    changed = set()
    for i, line in enumerate(lines):
        if match := re.match(r'^  ([\w-]+):\s*$', line):
            unit = match[1]
        if unit in current and re.match(r'^    image: ', line):
            if line.strip() != 'image: ' + current[unit] or unit in changed:
                raise ValueError('unexpected Compose image declaration: ' + unit)
            lines[i] = '    image: ' + tag + '\n'
            changed.add(unit)
    if changed != set(current):
        raise ValueError('incomplete Compose application image declarations')
    return ''.join(lines).encode()


def patch_application_images(base, overlay, current, tag, *, infra=None):
    """Update one complete set of literal fleet declarations, preserving the public base.

    Older operator layouts own all app tags in their base. A managed overlay on
    top of the public runner must own the complete attested fleet instead.
    Refuse partial ownership before writing either declaration.
    """
    overlay_decls = _declared_service_images(overlay)
    base_decls = _declared_service_images(base)
    target_is_overlay = any(svc in overlay_decls for svc in current)
    target_decls = overlay_decls if target_is_overlay else base_decls
    other_decls = base_decls if target_is_overlay else overlay_decls

    targets = dict(current)
    other_targets: dict[str, str] = {}
    for svc, expected_img in (infra or {}).items():
        if svc in target_decls:
            vals = target_decls[svc]
            if all('${' in v for v in vals):
                continue
            targets[svc] = expected_img
        elif target_is_overlay:
            other_vals = other_decls.get(svc) or []
            if other_vals and not all('${' in v for v in other_vals):
                raise ValueError('incomplete Compose application image declarations: ' + svc)
        else:
            other_vals = other_decls.get(svc) or []
            if other_vals and not all('${' in v for v in other_vals):
                other_targets[svc] = expected_img

    if target_is_overlay:
        return base, patched_compose(overlay, targets, tag)
    new_base = patched_compose(base, targets, tag)
    new_overlay = patched_compose(overlay, other_targets, tag) if other_targets else overlay
    return new_base, new_overlay


def compose_images():
    services = json.loads(d.command(*d.compose(), 'config', '--format', 'json'))['services']
    d.validate_attested_services(services)
    out = {u: services[s]['image'] for u, s in d.active_services().items()}
    for svc in d.INFRA_SERVICES:
        if svc in services and services[svc].get('image'):
            out[svc] = services[svc]['image']
    return out


def wait_for_infra_unit(unit, expected_image_id, *, timeout_s=180):
    deadline = time.monotonic() + timeout_s
    while True:
        item = d.observe_infra().get(unit)
        if item and d.healthy(item) and item['Image'] == expected_image_id:
            return item
        if time.monotonic() >= deadline:
            raise TimeoutError(f'{unit} did not become healthy on attested image')
        time.sleep(2)


def wait_for_daemons(images):
    deadline = time.monotonic() + 300
    while True:
        fleet = d.observe()
        if all(item and d.healthy(item) and item['Image'] == images[u] and poll(item)
               for u in d.active_daemons() for item in (fleet[u],)):
            return
        if time.monotonic() >= deadline:
            raise TimeoutError('review_v3 portal waits for all four attested move daemons')
        time.sleep(3)


def extractor_source_sha_at(commit, *, root=None):
    """Compute attested EXTRACTOR_SOURCE_SHA from clean git archive of `commit`."""
    data = subprocess.check_output(['git', 'archive', commit], cwd=root or d.ROOT, timeout=30)
    with tempfile.TemporaryDirectory(prefix='dokimasia-ext-manifest-') as directory:
        non_regular = _extract_regular_archive(data, directory)
        bad = sorted(p for p in EXTRACTOR_FILES if p in non_regular)
        if bad:
            raise ValueError('extractor manifest path is non-regular: ' + ', '.join(bad))
        return manifest_sha(file_manifest(directory, EXTRACTOR_FILES))


def proof(actual, images):
    if any(not d.healthy(item) or item['Image'] != images[u] for u, item in actual.items()):
        return None
    extractor = actual[d.EXTRACTOR]
    channel = '/run/dokimasia-extractor'
    shared = [m['Name'] for m in extractor['Mounts'] if m['Destination'] == channel and m['Type'] == 'volume']
    configs, polls = {}, {}
    inst_digest = d.instance_config_proof()
    if inst_digest:
        for u, item in actual.items():
            if u != d.EXTRACTOR and d.container_instance_proof(u, item) != inst_digest:
                raise ValueError('instance.toml mismatch: ' + u)
    for u in d.active_daemons():
        item = actual[u]
        mounted = [m.get('Name') for m in item['Mounts'] if m['Destination'] == channel
                   and m['Type'] == 'volume' and not m['RW']]
        if ('DOKIMASIA_ATTACHMENT_EXTRACTION=1' not in item['Config'].get('Env', [])
                or len(shared) != 1 or shared != mounted):
            raise ValueError('attachment activation mismatch: ' + u)
        configs[u] = d.mounted_config_proof(u, item)
        polls[u] = poll(item)
    if not all(polls.values()):
        return None
    return configs, polls, inst_digest


def observed_record(tag, commit, images, *, wait, origin):
    deadline = time.monotonic() + (300 if wait else 0)
    while True:
        actual = d.observe()
        evidence = proof(actual, images)
        if evidence:
            configs, polls, inst_digest = evidence
            units = {u: d.identity(item) for u, item in actual.items()}
            current = d.observe()
            if all(d.healthy(current[u]) and d.identity(current[u]) == v
                   for u, v in units.items()):
                rec = dict(at=time.time(), tag=tag, commit=commit, image_id=images['ops'], mode='move',
                           units=units, configs=configs, compose=d.compose_proof(), origin=origin)
                if inst_digest:
                    rec['instance_config'] = inst_digest
                return rec, polls
        if time.monotonic() >= deadline:
            raise TimeoutError('all units must be healthy on expected images and each daemon must log a post-start move poll')
        time.sleep(3)


def publish(record, baseline=None):
    # Append+fsync before the atomic active record. Each record identifies its
    # own prior successful distinct image, never an orphaned history entry.
    path = d.CONFIG / 'deployed-history.jsonl'
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    with os.fdopen(fd, 'a') as out:
        for number in (baseline, record):
            if number is not None:
                out.write(json.dumps({'event': 'record', **number}, sort_keys=True) + '\n')
        out.flush()
        os.fsync(out.fileno())
    atomic_json(d.CONFIG / 'deployed.json', record)


def network_delta(original, staged):
    """Network migration is scoped to the reviewed default-bridge change."""
    if original.count(b'\nvolumes:\n') != 1:
        raise ValueError('expected top-level Compose volumes')
    if original.count(IPV6_BLOCK) == 1 and staged == original.replace(IPV6_BLOCK, b'', 1):
        return False
    if b'\nnetworks:' not in original and staged == original.replace(
            b'\nvolumes:\n', b'\n' + IPV6_BLOCK + b'volumes:\n', 1):
        return True
    raise ValueError('staged Compose must change only the reviewed default bridge block')


def bridge_preflight(enable_ipv6):
    ids = d.command('docker', 'network', 'ls', '-q').splitlines()
    if not ids:
        raise ValueError('no Docker networks found')
    networks = json.loads(d.command('docker', 'network', 'inspect', *ids))
    current = next((n for n in networks if n['Name'] == 'dokimasia_default'), None)
    if not current or current['EnableIPv6'] == enable_ipv6:
        raise ValueError('live bridge is not in the expected predecessor state')
    wanted = ipaddress.ip_network('fd00:c121:2::/64')
    for network in networks:
        if network is current:
            continue
        for pool in network['IPAM'].get('Config') or []:
            if enable_ipv6 and pool.get('Subnet') and wanted.overlaps(ipaddress.ip_network(pool['Subnet'])):
                raise ValueError('Dokimasia IPv6 subnet overlaps Docker network ' + network['Name'])


def network_down():
    d.command(*d.compose(), 'down', timeout=3300)
    if 'dokimasia_default' in d.command('docker', 'network', 'ls', '--format', '{{.Name}}').splitlines():
        raise ValueError('previous Dokimasia bridge still exists after Compose down')


def bridge_postconditions(enable_ipv6):
    network = json.loads(d.command('docker', 'network', 'inspect', 'dokimasia_default'))[0]
    wanted = {'172.24.0.0/16'} | ({'fd00:c121:2::/64'} if enable_ipv6 else set())
    if (network['EnableIPv6'] != enable_ipv6 or
            {row['Subnet'] for row in network['IPAM']['Config']} != wanted):
        raise ValueError('default bridge address families or subnets differ')
    for name in tuple(f'dokimasia-{s}' for s in d.active_daemons().values())[:2]:
        d.command('docker', 'exec', name, 'getent', 'hosts', 'dokimasia-postgres')
        if enable_ipv6:
            routes = d.command('docker', 'exec', name, 'python', '-c',
                               "from pathlib import Path; print(Path('/proc/net/ipv6_route').read_text())")
            if not any(cols[0] == '0'*32 and cols[1] == '00' and cols[-1] != 'lo'
                       for cols in (line.split() for line in routes.splitlines()) if len(cols) >= 10):
                raise ValueError('no non-loopback IPv6 default route: ' + name)


REVIEW_V4_PHASE_PROBE_SQL = (
    "SELECT CASE WHEN to_regclass('dokimasia.schema_migration') IS NOT NULL "
    "THEN 't' ELSE 'f' END || '|' || (" + d.REVIEW_V4_PHASE_SQL + ")"
)


def review_v4_phase():
    row = d.command('docker', 'exec', 'dokimasia-postgres', 'psql', '-X', '-U', 'dokimasia',
                    '-d', 'dokimasia', '-v', 'ON_ERROR_STOP=1', '-Atqc',
                    "BEGIN READ ONLY; SET LOCAL statement_timeout=5000; "
                    + REVIEW_V4_PHASE_PROBE_SQL + "; ROLLBACK;", timeout=12).strip()
    parts = row.split('|')
    if len(parts) != 2 or parts[0] not in {'t', 'f'} or parts[1] not in {'pre-017', 'post-017', 'unknown'}:
        raise ValueError('unrecognised 017 schema phase')
    has_ledger, structural = parts[0] == 't', parts[1]
    if not has_ledger:
        return structural
    max_raw = d.command('docker', 'exec', 'dokimasia-postgres', 'psql', '-X', '-U', 'dokimasia',
                        '-d', 'dokimasia', '-v', 'ON_ERROR_STOP=1', '-Atqc',
                        'BEGIN READ ONLY; SET LOCAL statement_timeout=5000; '
                        'SELECT COALESCE(MAX(version), 0) FROM dokimasia.schema_migration; ROLLBACK;',
                        timeout=12).strip()
    max_v = int(max_raw)
    if max_v >= 1 and structural == 'post-017':
        return 'post-017'
    if max_v == 0 and structural == 'pre-017':
        return 'pre-017'
    return 'unknown'


def _expected_migration_names(bundle):
    files = bundle['components']['daemon'].get('files', {})
    names = []
    for rel in sorted(files):
        if rel.startswith('deploy/sql/') and re.fullmatch(r'\d{3}-[a-z0-9][a-z0-9-]*\.sql', Path(rel).name):
            if int(Path(rel).name[:3]) >= 1:
                names.append(Path(rel).name)
    return names


def _expected_migration_hashes(bundle):
    files = bundle['components']['daemon'].get('files', {})
    hashes = {}
    for rel in sorted(files):
        if rel.startswith('deploy/sql/') and re.fullmatch(r'\d{3}-[a-z0-9][a-z0-9-]*\.sql', Path(rel).name):
            if int(Path(rel).name[:3]) >= 1:
                entry = files[rel]
                hashes[Path(rel).name] = entry['sha256'] if isinstance(entry, dict) else str(entry)
    return hashes


MIGRATE_LOCK_TIMEOUT_S = 15.0
MIGRATE_LOCK_POLL_S = 0.25


def _acquire_exclusive_lock(
    lock_fh,
    *,
    timeout_s: float = MIGRATE_LOCK_TIMEOUT_S,
    poll_s: float = MIGRATE_LOCK_POLL_S,
) -> None:
    """Acquire non-blocking exclusive watch.lock with bounded retry to absorb brief ops/watch handoff contention."""
    deadline = time.monotonic() + max(0.0, float(timeout_s))
    while True:
        try:
            fcntl.flock(lock_fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise
            time.sleep(min(max(0.01, float(poll_s)), remaining))


def _stage_job_owner_env(run_dir: Path, tx_id: str, *, pg_host: str = 'postgres') -> Path:
    """Create a job-only 0600 env file containing owner + role passwords for the temporary migration job."""
    compose_schema = d.require_host_schema(os.environ.get('DOKIMASIA_COMPOSE_SCHEMA'))
    from dokimasia.migrate import resolve_dsn
    env_dir = run_dir / 'migrate-env'
    env_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(env_dir, 0o700)
    env_path = env_dir / f'{tx_id}.env'
    dsn = _container_dsn_for_migrate(resolve_dsn(host_side=False), pg_host=pg_host)
    lines = [f'DOKIMASIA_DSN={dsn}', f'DOKIMASIA_COMPOSE_SCHEMA={compose_schema}']
    for key in (
        'DOKIMASIA_CARDS_PGPASSWORD',
        'DOKIMASIA_WORKER_PGPASSWORD',
        'DOKIMASIA_OPS_PGPASSWORD',
        'DOKIMASIA_MONITOR_PGPASSWORD',
        'DOKIMASIA_BACKUP_PGPASSWORD',
        'DOKIMASIA_RECOVERY_PGPASSWORD',
    ):
        val = os.environ.get(key, '').strip()
        if val:
            lines.append(f'{key}={val}')
    if any('\n' in line or '\r' in line for line in lines):
        raise ValueError('invalid migration job environment')
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, 'O_NOFOLLOW', 0)
    fd = os.open(env_path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
        fh = os.fdopen(fd, 'w', encoding='utf-8')
    except Exception:
        os.close(fd)
        raise
    with fh:
        fh.write('\n'.join(lines) + '\n')
    return env_path


def _discover_postgres_target() -> tuple[str, str]:
    """Discover `(db_network, pg_host)` from the live PostgreSQL container across Compose topologies."""
    ids = d.command(
        'docker', 'ps', '-q',
        '--filter', 'label=com.docker.compose.project=dokimasia',
        '--filter', 'label=com.docker.compose.service=postgres',
        timeout=10,
    ).split()
    if len(ids) != 1:
        raise ValueError('expected exactly one running postgres in the selected Compose project')
    inspected = json.loads(d.command('docker', 'inspect', ids[0], timeout=10))
    if not isinstance(inspected, list) or len(inspected) != 1 or not isinstance(inspected[0], dict):
        raise ValueError('cannot verify the selected postgres container')
    info = inspected[0]
    nets = (info.get('NetworkSettings') or {}).get('Networks') or {}
    # Docker often returns the portal network first. Prefer the same worker
    # network used for the pre-migration backup.
    candidates = ([name for name in nets if name.endswith('db_worker_net')]
                  or [name for name in nets if 'worker' in name]
                  or [name for name in nets if 'db' in name]
                  or list(nets))
    if len(candidates) != 1:
        raise ValueError('cannot identify a unique postgres migration network')
    db_net = candidates[0]
    labels = (info.get('Config') or {}).get('Labels') or {}
    service_name = str(labels.get('com.docker.compose.service') or '').strip()
    aliases = [str(a).strip() for a in ((nets.get(db_net) or {}).get('Aliases') or []) if str(a).strip()]
    short_id = str(info.get('Id') or '')[:12]
    container_name = str(info.get('Name') or '').lstrip('/').strip()
    if service_name and (service_name in aliases or not aliases):
        pg_host = service_name
    else:
        named_aliases = [a for a in aliases if a != short_id]
        pg_host = named_aliases[0] if named_aliases else (container_name or service_name or 'postgres')
    return db_net, pg_host


def _db_network_for_postgres() -> str:
    return _discover_postgres_target()[0]


def migrate(commit):
    """Run an isolated, socketless temporary migration job from the verified image_id.

    Single-owner watch.lock handoff (Blocker 3 / P1.1):
      1. Caller acquires watch.lock, revalidates fleet/tag/manifest, stages migrate-tx/<tx_id>.json,
         and creates the detached socketless container `dokimasia-migrate-<tx_id>` with a job-only
         0600 env file (zero Docker socket, --read-only, --cap-drop ALL).
      2. Caller releases watch.lock BEFORE starting `dokimasia-migrate-<tx_id>`.
      3. `dokimasia-migrate-<tx_id>` acquires watch.lock + PG advisory lock, validates baked SQL hashes,
         commits migrations, and persists durable tx state even if the calling client disconnects.
    """
    import secrets
    tx_id = secrets.token_hex(8)
    tx_dir = d.RUN / 'migrate-tx'
    if tx_dir.is_symlink():
        raise ValueError('migrate-tx directory cannot be a symlink')
    tx_dir.mkdir(mode=0o700, exist_ok=True)
    os.chmod(tx_dir, 0o700)
    tx_path = tx_dir / f'{tx_id}.json'
    if tx_path.is_symlink():
        raise ValueError('migration tx file cannot be a symlink')
    container_name = f'dokimasia-migrate-{tx_id}'
    job_env_path = None
    container_created = False
    lock_path = d.RUN / 'watch.lock'
    if lock_path.is_symlink():
        raise ValueError('watch.lock cannot be a symlink')
    if not lock_path.exists():
        lock_path.touch(mode=0o600)

    try:
        with lock_path.open('r+') as lock:
            _acquire_exclusive_lock(lock)
            record = d.read_record()
            if commit != revision() or commit != record['commit'] or d.differences(record, d.observe()):
                raise ValueError('migrate requires the verified fleet and main on the exact requested revision')
            bundle = build_manifest(d.ROOT)
            if bundle != manifest_at(commit):
                raise ValueError('migrate requires an attested source tree matching commit')
            expected_names = _expected_migration_names(bundle)
            if not expected_names:
                raise ValueError('migrate requires at least one attested ordered migration (>= 001)')
            expected_hashes = _expected_migration_hashes(bundle)
            if image(record['tag'])['Id'] != record['image_id']:
                raise ValueError('deployment tag changed')
            attest(image(record['image_id']), labels(bundle, commit))

            tx_payload = {
                'tx_id': tx_id,
                'commit': commit,
                'image_id': record['image_id'],
                'expected_names': expected_names,
                'sql_hashes': expected_hashes,
                'status': 'staged',
            }
            tx_path.write_text(json.dumps(tx_payload, indent=2, sort_keys=True) + '\n', encoding='utf-8')
            os.chmod(tx_path, 0o600)
            db_net, pg_host = _discover_postgres_target()
            job_env_path = _stage_job_owner_env(d.RUN, tx_id, pg_host=pg_host)

            # Ensure non-root container UID matches ownership of 0700/0600 migrate-tx and watch.lock.
            uid, gid = os.getuid(), os.getgid()
            user_args: list[str] = []
            if uid == 0:
                for p in (tx_dir, tx_path, lock_path):
                    os.chown(p, 10001, 10001)
            else:
                user_args = ['--user', f'{uid}:{gid}']

            d.command(
                'docker', 'create',
                '--rm',
                '--name', container_name,
                *user_args,
                '--read-only',
                '--cap-drop', 'ALL',
                '--security-opt', 'no-new-privileges:true',
                '--tmpfs', '/tmp:rw,noexec,nosuid,nodev,size=64m',
                '--network', db_net,
                '--env-file', str(job_env_path),
                '-v', f'{d.RUN}:/run/dokimasia:rw',
                '--entrypoint', 'python',
                record['image_id'],
                '-m', 'dokimasia.migrate',
                '--tx-file', f'/run/dokimasia/migrate-tx/{tx_id}.json',
                '--watch-lock', '/run/dokimasia/watch.lock',
                timeout=30,
            )
            container_created = True
        # watch.lock is released here so the detached socketless container is the sole lock owner.
        result = d.command('docker', 'start', '-a', container_name, timeout=120)
        print(result.strip())
    finally:
        if container_created:
            try:
                # Non-force `docker rm` cleans up any unstarted/exited container (and its env)
                # while never killing an actively running detached migration after client timeout.
                d.command('docker', 'rm', container_name, timeout=15)
            except Exception:
                pass
        if job_env_path is not None and job_env_path.exists():
            try:
                job_env_path.unlink()
            except OSError:
                pass


# Backwards-compatible alias kept for existing runbooks and release notes.
install_017 = migrate


def verify_migrations_in_ops(record, actual):
    """Read-only migration ledger verification using baked /app/deploy/sql under scoped non-owner credentials."""
    target = actual.get('watchdog') or actual.get('ops')
    if not target or not target.get('State', {}).get('Running'):
        return []
    raw = d.command('docker', 'exec', target['Id'], 'python3', '-c',
                    VERIFY_MIGRATIONS_OWNER, timeout=30).strip()
    return json.loads(raw)


# Legacy test-compatible owner migration snippet (keeps watch.lock opened r+ with LOCK_EX|LOCK_NB).
MIGRATE_OWNER = '''
import fcntl, json, sys
from contextlib import closing
from pathlib import Path
import psycopg2
from dokimasia import deployed as d
from dokimasia.baseline import resolve_dsn
from dokimasia.store import SQL_DIR, discover_migrations, migrate_schema, verify_migrations

commit, ops_id = sys.argv[1], sys.argv[2]
expected_names = json.loads(sys.argv[3]) if len(sys.argv) > 3 else None
with (d.RUN / 'watch.lock').open('r+') as lock:
    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    record = d.read_record()
    if (record['commit'] != commit or record['units']['ops']['container_id'] != ops_id
            or d.differences(record, d.observe())):
        raise RuntimeError('verified deployment changed before migrate')
    baked_dir = Path('/app/deploy/sql') if Path('/app/deploy/sql').is_dir() else SQL_DIR
    baked_names = [m['name'] for m in discover_migrations(baked_dir)]
    if expected_names is not None:
        missing = sorted(set(expected_names) - set(baked_names))
        if missing:
            raise RuntimeError('image missing migration file(s): ' + ', '.join(missing))
    with closing(psycopg2.connect(resolve_dsn(), connect_timeout=10,
                                  options='-c statement_timeout=15000')) as conn:
        with conn, conn.cursor() as cur:
            cur.execute('SET TRANSACTION READ ONLY')
            before = d.read_rollback_phase(cur)
            if before not in {'pre-017', 'post-017'}:
                raise RuntimeError('schema phase is uncertain: ' + before)
        summary = migrate_schema(conn, commit=commit, sql_dir=baked_dir)
        with conn, conn.cursor() as cur:
            cur.execute('SET TRANSACTION READ ONLY')
            leftover = verify_migrations(cur, sql_dir=baked_dir)
            if leftover:
                raise RuntimeError('migration verification failed after commit: ' + json.dumps(leftover))
            after = d.read_rollback_phase(cur)
            if after != 'post-017':
                raise RuntimeError('post-017 phase not confirmed: ' + after)
    print(json.dumps({
        '017_before': before, '017_after': after,
        'bootstrapped': summary['bootstrapped'], 'applied': summary['applied'],
        'current_version': summary['current_version'], 'automatic_restore': False,
    }, sort_keys=True))
'''

INSTALL_017_OWNER = MIGRATE_OWNER

VERIFY_MIGRATIONS_OWNER = '''
import json
from contextlib import closing
from pathlib import Path
import psycopg2
from dokimasia.baseline import resolve_role_dsn
from dokimasia.store import SQL_DIR, verify_migrations

baked_dir = Path('/app/deploy/sql') if Path('/app/deploy/sql').is_dir() else SQL_DIR
dsn = resolve_role_dsn('monitor') or resolve_role_dsn('ops')
if not dsn:
    raise RuntimeError('missing scoped monitor/ops DSN for migration verification')
with closing(psycopg2.connect(dsn, connect_timeout=10,
                              options='-c statement_timeout=10000')) as conn:
    with conn, conn.cursor() as cur:
        cur.execute('SET TRANSACTION READ ONLY')
        print(json.dumps(verify_migrations(cur, sql_dir=baked_dir), sort_keys=True))
'''


def daemon_rename_predecessor(record, actual):
    """Resolve retiring daemon containers by attested ID from deployed.json."""
    if any(actual[u] is not None for u in d.active_daemons()):
        raise ValueError('rename requires all four canonical names to be absent')
    ids = {u: record['units'][u]['container_id'] for u in d.active_daemons()}
    if len(set(ids.values())) != len(ids) or any(not re.fullmatch(r'[0-9a-f]{64}', i) for i in ids.values()):
        raise ValueError('invalid predecessor container IDs')
    inspected = {v['Id']: v for v in json.loads(d.command('docker', 'inspect', *ids.values()))}
    names = {}
    for u, service in d.active_daemons().items():
        item = inspected.get(ids[u])
        name = item['Name'].lstrip('/') if item else ''
        lbl = (item['Config'].get('Labels') or {}) if item else {}
        if (not name.startswith(d.active_names()[u] + '-') or not item
                or lbl.get('com.docker.compose.project') != 'dokimasia'
                or lbl.get('com.docker.compose.service') != service
                or d.identity(item) != record['units'][u]):
            raise ValueError('wrong rename predecessor: ' + u)
        names[u] = name
    fleet = actual | {u: inspected[i] for u, i in ids.items()}
    # Compose files on disk already carry the renamed declarations for this cutover;
    # every live unit identity, health, and mounted TOML check must still match.
    drift = [f for f in d.differences(record, fleet) if f['reason'] != 'compose_drift']
    if drift:
        raise ValueError('rename requires an intact, healthy predecessor deployment')
    return fleet, names


def deploy(tag, *, network_compose=None, rename_daemons=False, extractor_tag=None):
    if not d.TAG.fullmatch(tag):
        raise ValueError('expected a local dokimasia:<tag>')
    if extractor_tag is not None and not d.TAG.fullmatch(extractor_tag):
        raise ValueError('expected a local dokimasia:<extractor-tag>')
    commit = revision()
    bundle = build_manifest(d.ROOT)
    if bundle != manifest_at(commit):
        raise ValueError('working-tree manifest differs from HEAD')
    built = image(tag)
    attest(built, labels(bundle, commit))
    # Fail-closed validation of instance.toml + brand packs before touching Compose or containers.
    d.instance_config_proof()
    path = d.base_compose_path()
    ext_path = d.overlay_compose_path()
    if not ext_path.is_file():
        raise ValueError('attested deployment requires the managed attachment overlay. '
                         'Use the standard host helper for public Compose installations.')
    original = path.read_bytes()
    ext_original = ext_path.read_bytes()
    staged = network_compose.read_bytes() if network_compose else original
    ipv6 = network_delta(original, staged) if network_compose else None
    compose = compose_images()
    current_ext_tag = compose.pop(d.EXTRACTOR)
    infra_compose = {svc: compose.pop(svc) for svc in d.INFRA_SERVICES if svc in compose}
    infra_runtime = tuple(u for u in ('egress-proxy', 'admin') if u in infra_compose)
    if extractor_tag is not None:
        ext_built = image(extractor_tag)
        expected_ext_sha = extractor_source_sha_at(commit)
        attest(ext_built, {EXTRACTOR_LABEL: expected_ext_sha})
        ext_image = ext_built['Id']
        ext_candidate = patched_compose(ext_original, {d.EXTRACTOR: current_ext_tag}, extractor_tag)
    else:
        ext_image = image(current_ext_tag)['Id']
        ext_candidate = ext_original
    images = dict.fromkeys(compose, built['Id']) | {d.EXTRACTOR: ext_image}
    candidate, ext_candidate = patch_application_images(
        staged, ext_candidate, {d.active_services()[u]: v for u, v in compose.items()}, tag,
        infra=infra_compose,
    )
    existing = (d.CONFIG / 'deployed.json').exists()
    record = d.read_record() if existing else None
    actual = d.observe()
    infra_actual = d.observe_infra() if infra_runtime else {}
    retiring = {}
    if rename_daemons:
        if network_compose or not record or record['image_id'] == built['Id']:
            raise ValueError('daemon rename requires a distinct release and an attested predecessor')
        actual, retiring = daemon_rename_predecessor(record, actual)
    if any(item is None for item in actual.values()):
        raise ValueError('missing unit: cannot snapshot a restorable deployment')
    if network_compose:
        if not record or d.differences(record, actual, supervisor=True, infra_actual=infra_actual):
            raise ValueError('network migration requires an intact prior deployment record and runtime')
        pg = d.command(*d.compose(), 'ps', '--format', 'json', 'postgres').splitlines()
        if len(pg) != 1 or json.loads(pg[0]).get('Health') != 'healthy':
            raise ValueError('network migration requires healthy PostgreSQL')
        bridge_preflight(ipv6)
    previous = {u: v['Image'] for u, v in actual.items()}
    previous_infra = {u: infra_actual[u]['Image'] for u in infra_runtime if infra_actual.get(u)}
    infra_current = all(
        infra_actual.get(u) and d.healthy(infra_actual[u]) and infra_actual[u]['Image'] == built['Id']
        for u in infra_runtime
    )
    if (not network_compose and extractor_tag is None and record
            and candidate == original and ext_candidate == ext_original
            and record['image_id'] == built['Id']
            and not d.differences(record, actual, infra_actual=infra_actual)
            and infra_current):
        print(json.dumps({'noop': True, 'image_id': built['Id']}))
        return
    # The deploy command cannot silently remove a safety rollback or put a
    # flag_only config back into move. A regular stale-image drift is repairable.
    for u in d.active_daemons():
        d.config_proof(u, actual[u])
    previous_attach = {u: 'DOKIMASIA_ATTACHMENT_EXTRACTION=1' in actual[u]['Config'].get('Env', [])
                       for u in d.active_daemons()}
    if not all(previous_attach.values()):
        raise ValueError('refuse implicit reactivation of attachment extraction')
    baseline = None
    if not record and previous != images:
        tags = set(compose.values())
        if len(tags) != 1 or len({previous[u] for u in compose}) != 1 or previous[d.EXTRACTOR] != ext_image:
            raise ValueError('initial migration requires a uniform, already-deployed baseline')
        old_tag = tags.pop()
        old = image(old_tag)
        old_rev = (old['Config'].get('Labels') or {}).get(REVISION, '')
        if old['Id'] != previous['ops'] or not d.COMMIT.fullmatch(old_rev):
            raise ValueError('initial migration image/revision mismatch')
        d.command('git', 'merge-base', '--is-ancestor', old_rev, commit)
        attest(old, labels(manifest_at(old_rev), old_rev))
        baseline, _ = observed_record(old_tag, old_rev, previous, wait=False, origin='migration: verified live predecessor')
    attempted = False
    targets = set(images) - {d.EXTRACTOR}
    if previous[d.EXTRACTOR] != ext_image or not d.healthy(actual[d.EXTRACTOR]):
        targets.add(d.EXTRACTOR)
    egress_needs_up = (
        'egress-proxy' in infra_runtime
        and (
            previous_infra.get('egress-proxy') != built['Id']
            or not d.healthy(infra_actual.get('egress-proxy'))
            or candidate != original
        )
    )
    admin_needs_up = (
        'admin' in infra_runtime
        and (
            previous_infra.get('admin') != built['Id']
            or not d.healthy(infra_actual.get('admin'))
            or candidate != original
        )
    )
    prior_record = record or baseline
    v3_cutover = False
    if REVIEW_V3_MIGRATION in bundle['components']['daemon'].get('files', {}):
        v3_cutover = (not prior_record or REVIEW_V3_MIGRATION not in
                      manifest_at(prior_record['commit'])['components']['daemon'].get('files', {}))
    if v3_cutover and (network_compose or rename_daemons):
        raise ValueError('deploy the review_v3 contract separately from a fleet migration')
    previous_polls = {}
    for u in retiring:
        before = poll(actual[u], latest=True)
        if before is None:
            raise ValueError('no recent successful predecessor move poll: ' + u)
        previous_polls[u] = before
    try:
        if candidate != original:
            path.write_bytes(candidate)
        if ext_candidate != ext_original:
            ext_path.write_bytes(ext_candidate)
        if network_compose:
            attempted = True
            # Full-project down/up restores DNS aliases. Do not remove volumes.
            network_down()
            d.command(*d.compose(), 'up', '-d', '--pull', 'never', timeout=3300)
            bridge_postconditions(ipv6)
            for u in infra_runtime:
                wait_for_infra_unit(u, built['Id'])
        elif (previous != images or candidate != original or ext_candidate != ext_original
              or retiring or egress_needs_up or admin_needs_up or not proof(actual, images)):
            attempted = True
            if egress_needs_up:
                up({'egress-proxy': built['Id']})
                wait_for_infra_unit('egress-proxy', built['Id'])
            if (previous != images or candidate != original or ext_candidate != ext_original
                    or retiring or not proof(actual, images)):
                if v3_cutover:
                    # The first daemon applies 012 and fences out v2 writes. Do
                    # not expose the v3 portal until every daemon can read v3.
                    up({u: i for u, i in images.items() if u in targets and u != 'cards'})
                    wait_for_daemons(images)
                    up({'cards': images['cards']})
                else:
                    up({u: i for u, i in images.items() if u in targets})
        new, polls = observed_record(tag, commit, images, wait=True,
                                     origin='deploy' if existing or baseline else 'migration: verified live deployment')
        if not network_compose and admin_needs_up:
            attempted = True
            up({'admin': built['Id']})
            wait_for_infra_unit('admin', built['Id'])
        if infra_runtime:
            final_infra = d.observe_infra()
            for u in infra_runtime:
                item = final_infra.get(u)
                if not item or not d.healthy(item) or item['Image'] != built['Id']:
                    raise RuntimeError(f'{u} did not converge on attested image')
            new['infra_units'] = {u: d.identity(final_infra[u]) for u in sorted(infra_runtime)}
        if retiring:
            if any(polls[u]['last_uid'] < previous_polls[u]['last_uid'] for u in retiring):
                raise ValueError('move cursor went backwards during daemon rename')
            all_names = set(d.command('docker', 'ps', '-a', '--format', '{{.Names}}').splitlines())
            if all_names.intersection(retiring.values()):
                raise ValueError('retiring daemon names still exist after recreation')
        if ipv6:
            daemon_unit = next(iter(d.active_daemons()))
            daemon = new['units'][daemon_unit]
            proc = subprocess.run(['docker', 'logs', '--since', daemon['started'], daemon['container_id']],
                                  text=True, capture_output=True, timeout=30, check=True)
            if not re.search(r'^.* INFO dokimasia\.imap_client: imap connected .* transport=IPv6$',
                             proc.stdout + '\n' + proc.stderr, re.MULTILINE):
                raise ValueError('no authenticated IPv6 IMAP session on the new Dokimasia bridge')
        if (revision() != commit or build_manifest(d.ROOT) != bundle or path.read_bytes() != candidate
                or ext_path.read_bytes() != ext_candidate
                or image(tag)['Id'] != built['Id'] or image(compose_images()[d.EXTRACTOR])['Id'] != ext_image):
            raise ValueError('source or Compose changed during cutover')
        parent = prior_record
        if parent:
            fallback = parent['image_id'] if parent['image_id'] != built['Id'] else parent.get('previous_image_id')
            if fallback:
                new['previous_image_id'] = fallback
    except (Exception, KeyboardInterrupt) as failure:
        if attempted:
            try:
                phase = review_v4_phase()
            except (OSError, ValueError, subprocess.SubprocessError):
                phase = 'unknown'
            if phase != 'pre-017':
                raise RuntimeError(f'cutover failed ({phase}); no automatic restore; '
                                   'runtime and Compose retained for operator recovery') from failure
        if attempted and network_compose:
            try:
                if path.read_bytes() != candidate:
                    raise RuntimeError('Compose changed during network migration')
                network_down()
                path.write_bytes(original)
                if ext_path.read_bytes() == ext_candidate and ext_candidate != ext_original:
                    ext_path.write_bytes(ext_original)
                d.command(*d.compose(), 'up', '-d', '--pull', 'never', timeout=3300)
                bridge_postconditions(not ipv6)
                restored = d.observe()
                if any(not restored[u] or restored[u]['Image'] != i
                       or not restored[u]['State']['Running'] for u, i in previous.items()):
                    raise RuntimeError('previous running images did not converge')
            except Exception as exc:
                raise RuntimeError('network cutover failed; restore from the saved declaration and check the fleet') from exc
            raise RuntimeError('network cutover failed; previous bridge and images restored; container identities require re-attestation') from failure
        if path.read_bytes() == candidate and candidate != original:
            path.write_bytes(original)
        if ext_path.read_bytes() == ext_candidate and ext_candidate != ext_original:
            ext_path.write_bytes(ext_original)
        if attempted:
            try:
                if egress_needs_up and 'egress-proxy' in previous_infra:
                    up({'egress-proxy': previous_infra['egress-proxy']}, restoring=True)
                    wait_for_infra_unit('egress-proxy', previous_infra['egress-proxy'])
                up({u: i for u, i in previous.items() if u in targets}, restoring=True)
                if admin_needs_up and 'admin' in previous_infra:
                    up({'admin': previous_infra['admin']}, restoring=True)
                    wait_for_infra_unit('admin', previous_infra['admin'])
                restored = d.observe()
                if any(not restored[u] or restored[u]['Image'] != i
                       or not restored[u]['State']['Running'] for u, i in previous.items()):
                    raise RuntimeError('previous running images did not converge')
                if infra_runtime:
                    restored_infra = d.observe_infra()
                    for u, prev_img in previous_infra.items():
                        item = restored_infra.get(u)
                        if not item or item['Image'] != prev_img or not item['State']['Running']:
                            raise RuntimeError(f'previous {u} image did not converge')
            except Exception as exc:
                raise RuntimeError('cutover failed; previous runtime could not be restored; run verify') from exc
            raise RuntimeError('cutover failed; previous running images restored, no deployment recorded; run verify') from failure
        raise
    publish(new, baseline)
    result = {'image_id': new['image_id'], 'units': new['units'], 'mailboxes': polls}
    if retiring:
        result['rename'] = {u: {'old': retiring[u], 'new': d.active_names()[u], 'old_image_id': previous[u],
                                'before': previous_polls[u]} for u in retiring}
    print(json.dumps(result, sort_keys=True))


def _mounted_instance_matches(unit, item, expected_digest):
    """Return True iff the container's bind-mounted instance.toml bytes match expected_digest."""
    env_list = item.get('Config', {}).get('Env') or []
    dest = next(
        (e.split('=', 1)[1].strip() for e in env_list if e.startswith('DOKIMASIA_INSTANCE_CONFIG=')),
        '',
    )
    if not dest:
        raise ValueError('missing DOKIMASIA_INSTANCE_CONFIG env on ' + unit)
    got = d.command('docker', 'exec', item['Id'], 'sha256sum', dest).split()
    return bool(got) and got[0] == expected_digest


def apply_config(*, restart_daemons=False, restart_all=False, dry_run=False):
    """Fast config-only path: validate TOMLs, selectively recreate affected units, re-attest deployed.json."""
    record = d.read_record()
    actual = d.observe()
    if any(item is None for item in actual.values()):
        raise ValueError('missing unit: run deploy instead of apply-config')
    if d.compose_proof() != record['compose']:
        raise ValueError('compose declaration drifted: run deploy instead of apply-config')
    images = {u: record['units'][u]['image_id'] for u in d.active_names()}
    if image(record['tag'])['Id'] != record['image_id']:
        raise ValueError('deployment tag changed: run deploy instead of apply-config')
    declared = compose_images()
    if any(image(declared[u])['Id'] != images[u] for u in images):
        raise ValueError('compose image mismatch: run deploy instead of apply-config')
    if any(actual[u]['Image'] != images[u] for u in images):
        raise ValueError('running image drift: run deploy instead of apply-config')
    if not d.healthy(actual[d.EXTRACTOR]):
        raise ValueError('attachment-extractor is not healthy: run deploy instead of apply-config')
    if not all('DOKIMASIA_ATTACHMENT_EXTRACTION=1' in (actual[u]['Config'].get('Env') or [])
               for u in d.active_daemons()):
        raise ValueError('refuse implicit reactivation of attachment extraction')

    # Fail-closed validation of instance.toml (+ brand packs) and all mailbox *-pg.toml files.
    inst_digest = d.instance_config_proof()
    expected_inst = record.get('instance_config')
    if expected_inst and not inst_digest:
        raise ValueError('instance.toml missing while attested in deployed.json: run deploy instead of apply-config')
    inst_changed = (inst_digest != expected_inst)
    if inst_digest:
        for u in d.active_units():
            if d.container_instance_proof(u, actual[u]) != inst_digest:
                raise ValueError('instance.toml mount mismatch: ' + u)
    host_configs = {u: d.config_proof(u, actual[u]) for u in d.active_daemons()}
    configs_changed = sorted(u for u in d.active_daemons() if host_configs[u] != record['configs'][u])

    diffs = d.differences(
        record, actual, skip_mounted_exec=tuple(d.active_daemons()),
        infra_actual=d.observe_infra() if record.get('infra_units') else None,
    )
    allowed_drift = {'toml_drift', 'instance_config_drift', 'not_healthy', 'started_drift'}
    unexpected = [f for f in diffs if f['reason'] not in allowed_drift]
    if unexpected:
        reasons = ', '.join(sorted({f"{f['unit']}:{f['reason']}" for f in unexpected}))
        raise ValueError('non-config drift present (' + reasons + '): run deploy instead of apply-config')

    recreate = set(configs_changed)
    for u in d.active_daemons():
        if not d.healthy(actual[u]):
            recreate.add(u)
            continue
        try:
            d.mounted_config_proof(u, actual[u])
        except (OSError, ValueError, subprocess.SubprocessError):
            recreate.add(u)
    for u in d.active_units():
        if not d.healthy(actual[u]):
            recreate.add(u)
            continue
        if inst_digest:
            try:
                if not _mounted_instance_matches(u, actual[u], inst_digest):
                    recreate.add(u)
            except (OSError, ValueError, subprocess.SubprocessError):
                recreate.add(u)
    if restart_daemons:
        recreate.update(d.active_daemons())
    if restart_all:
        recreate.update(d.active_units())

    if not recreate and not inst_changed and not configs_changed and not diffs:
        out = {'noop': True, 'image_id': record['image_id'], 'recreated': []}
        print(json.dumps(out, sort_keys=True))
        return out

    if dry_run:
        out = {
            'dry_run': True,
            'image_id': record['image_id'],
            'instance_config_changed': inst_changed,
            'configs_changed': configs_changed,
            'would_recreate': sorted(recreate),
        }
        print(json.dumps(out, sort_keys=True))
        return out

    if recreate:
        up({u: images[u] for u in sorted(recreate)}, force_recreate=True)
    new, polls = observed_record(record['tag'], record['commit'], images,
                                 wait=bool(recreate), origin='apply-config')
    live_fleet = d.observe()
    if (d.compose_proof() != record['compose']
            or d.instance_config_proof() != inst_digest
            or image(record['tag'])['Id'] != record['image_id']
            or new['configs'] != host_configs
            or any(not live_fleet.get(u) or d.identity(live_fleet[u]) != new['units'][u] for u in d.active_names())
            or any(d.config_proof(u, live_fleet[u]) != host_configs[u] for u in d.active_daemons())):
        raise ValueError('config, runtime identity, or Compose changed during apply-config')
    if inst_digest:
        for u in d.active_units():
            if not _mounted_instance_matches(u, live_fleet[u], inst_digest):
                raise ValueError('mounted instance.toml bytes differ after apply-config: ' + u)
    if record.get('previous_image_id'):
        new['previous_image_id'] = record['previous_image_id']
    if record.get('infra_units'):
        new['infra_units'] = dict(record['infra_units'])
    publish(new)
    result = {
        'applied': True,
        'image_id': new['image_id'],
        'instance_config_changed': inst_changed,
        'configs_changed': configs_changed,
        'recreated': sorted(recreate),
        'units': new['units'],
        'mailboxes': polls,
    }
    print(json.dumps(result, sort_keys=True))
    return result


def _recover_legacy_handoff():
    """Only the old detached updater can request recovery of its own fast-forward.

    An interactive invocation with a missing schema must never move a checkout.
    The recovery helper independently verifies Git ancestry and the live fleet.
    """
    if not os.environ.get('DOKIMASIA_WATCH_ROOT'):
        return
    try:
        args = Path(f'/proc/{os.getppid()}/cmdline').read_bytes().split(b'\0')
        module = args.index(b'-m')
        if args[module + 1:module + 5] != [b'dokimasia.auto_update', b'--run-detached', b'--track', b'attested']:
            return
        target = args[args.index(b'--target-sha') + 1].decode('ascii')
    except (OSError, ValueError, IndexError):
        return
    if d.COMMIT.fullmatch(target):
        from dokimasia.host_upgrade import restore_attested_predecessor
        restore_attested_predecessor(d.ROOT, target)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='verb', required=True)
    deploy_parser = sub.add_parser('deploy')
    deploy_parser.add_argument('--tag', required=True)
    deploy_parser.add_argument('--extractor-tag', default=None,
                               help='attested local dokimasia:<extractor-tag> when extractor sources changed')
    deploy_parser.add_argument('--network-compose', type=Path,
                               help='staged declaration with only the reviewed default bridge change; requires full down/up')
    deploy_parser.add_argument('--rename-daemons', action='store_true',
                               help='one-time cutover from the attested old daemon names')
    cfg_parser = sub.add_parser(
        'apply-config',
        help='validate instance.toml / *-pg.toml, selectively recreate affected containers, and re-attest deployed.json',
    )
    cfg_parser.add_argument('--restart-daemons', action='store_true',
                            help='recreate all mailbox daemons (e.g. after changing [brands] in instance.toml)')
    cfg_parser.add_argument('--restart-all', action='store_true',
                            help='recreate all application containers excluding attachment-extractor (e.g. after changing portal.bind/port or [brands])')
    cfg_parser.add_argument('--dry-run', action='store_true',
                            help='validate config and print which units would be recreated without mutating state')
    migrate_parser = sub.add_parser('migrate', help='owner-only ordered SQL migrations (>= 017)')
    migrate_parser.add_argument('--commit', required=True)
    migration_parser = sub.add_parser('install-017', help='alias for migrate (backwards compatibility)')
    migration_parser.add_argument('--commit', required=True)
    sub.add_parser('verify')
    args = parser.parse_args()
    try:
        if args.verb in ('deploy', 'migrate', 'install-017'):
            try:
                d.require_host_schema(os.environ.get('DOKIMASIA_COMPOSE_SCHEMA'))
            except ValueError as exc:
                print('dokimasia-deploy: ' + str(exc), file=sys.stderr)
                if args.verb == 'deploy':
                    _recover_legacy_handoff()
                return 75
        if args.verb in ('migrate', 'install-017'):
            migrate(args.commit)
            return 0
        shared = args.verb == 'verify' or (args.verb == 'apply-config' and args.dry_run)
        with (d.RUN / 'watch.lock').open('r' if shared else 'r+') as lock:
            fcntl.flock(lock, fcntl.LOCK_SH if shared else fcntl.LOCK_EX)
            if args.verb == 'deploy':
                deploy(args.tag, network_compose=args.network_compose,
                       rename_daemons=args.rename_daemons, extractor_tag=args.extractor_tag)
                return 0
            if args.verb == 'apply-config':
                apply_config(restart_daemons=args.restart_daemons,
                             restart_all=args.restart_all,
                             dry_run=args.dry_run)
                return 0

            record = d.read_record()
            actual = d.observe()
            infra_actual = d.observe_infra()
            failures = d.differences(record, actual, infra_actual=infra_actual)
            if not record.get('infra_units'):
                for u in d.INFRA_CONTAINERS:
                    item = infra_actual.get(u)
                    if item and item.get('State', {}).get('Running') and item.get('Image') != record['image_id']:
                        failures.append({
                            'unit': u,
                            'reason': 'image_id_drift',
                            'expected': record['image_id'],
                            'actual': item.get('Image'),
                        })
            if not failures:
                failures.extend(verify_migrations_in_ops(record, actual))
            print(json.dumps({'failures': failures}, sort_keys=True))
            return int(bool(failures))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
        if isinstance(exc, (subprocess.SubprocessError, OSError)) and not isinstance(exc, TimeoutError):
            detail = type(exc).__name__     # Don't emit Docker/Compose env or TOML secrets.
        else:
            detail = str(exc)
        print('dokimasia-deploy: ' + detail, file=sys.stderr)
        if exc.__cause__ and isinstance(exc.__cause__, (ValueError, TimeoutError)):
            print(str(exc.__cause__), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
