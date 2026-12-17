#!/usr/bin/env python3
"""Explicit operator release route, serialized with deploy-watch and record CLI.

preview writes only stdout. authorize/apply require a saved preview and an
existing journal; all lifecycle calls hold RUN/watch.lock through the first real
successful move poll. No config/latch/watermark/mail mutations occur here.
"""
from __future__ import annotations
import argparse
import hashlib
import fcntl
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import tempfile
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from dokimasia import release_auth as r

ROOT = Path(__file__).resolve().parents[1]
RUN = Path(os.environ.get('DOKIMASIA_WATCH_RUN', str(Path(os.environ.get('DOKIMASIA_STATE_DIR', '/state')) / 'deploy')))

# One explicit activation policy; saved plans bind it and the Compose files.
BASE = 'deploy/compose.yaml'
OVERLAY = 'deploy/compose.attachments.yaml'
POLICY = 'deploy/release-overlays.json'
ENV = 'DOKIMASIA_ATTACHMENT_EXTRACTION'
CHANNEL = '/run/dokimasia-extractor'
USERS = ('primary',)


def selection(root):
    policy = json.loads((Path(root) / POLICY).read_text())
    if set(policy) != {'attachments'} or type(policy['attachments']) is not bool:
        raise ValueError('invalid release overlay policy')
    files = [BASE] + ([OVERLAY] if policy['attachments'] else [])
    return dict(attachments=policy['attachments'], files=files,
                hashes={p: hashlib.sha256((Path(root) / p).read_bytes()).hexdigest()
                        for p in files + [POLICY]})


def validate(value):
    if not isinstance(value, dict) or set(value) != {'attachments', 'files', 'hashes'}:
        raise ValueError('invalid compose selection')
    if type(value['attachments']) is not bool:
        raise ValueError('invalid attachment activation')
    files = [BASE] + ([OVERLAY] if value['attachments'] else [])
    if value['files'] != files or set(value['hashes']) != set(files + [POLICY]):
        raise ValueError('invalid compose files')
    import re
    if any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in value['hashes'].values()):
        raise ValueError('invalid compose hashes')


def compose_args(value):
    validate(value)
    result = ['docker', 'compose']
    for path in value['files']:
        result += ['-f', path]
    return result + ['--project-name', 'dokimasia']


def check_config(cfg, value):
    """All opt-in daemons must share exactly the declared channel/extractor."""
    enabled = value['attachments']
    services = cfg['services']
    if enabled:
        extractor = services.get('attachment-extractor')
        if not extractor:
            raise ValueError('active overlay missing attachment-extractor service')
        if (extractor.get('network_mode') != 'none' or extractor.get('user') != '10001:10001'
                or extractor.get('cap_drop') != ['ALL'] or extractor.get('read_only') is not True
                or extractor.get('pids_limit') != 32 or int(extractor.get('mem_limit', 0)) != 512 * 1024 * 1024
                or extractor.get('logging', {}).get('driver') != 'none'
                or 'no-new-privileges:true' not in extractor.get('security_opt', [])
                or not any(s.startswith('seccomp=') for s in extractor.get('security_opt', []))):
            raise ValueError('extractor isolation mismatch')
        mounts = [v for v in extractor.get('volumes', []) if v.get('target') == CHANNEL]
        if len(mounts) != 1 or mounts[0].get('source') != 'attachment-channel':
            raise ValueError('extractor channel mismatch')
    elif 'attachment-extractor' in services:
        raise ValueError('disabled extraction present in compose set')
    for user in r._active_users():
        service = services[user]
        env = service.get('environment', {})
        mounts = [v for v in service.get('volumes', []) if v.get('target') == CHANNEL]
        if enabled:
            if str(env.get(ENV)) != '1' or len(mounts) != 1 or mounts[0].get('source') != 'attachment-channel' or mounts[0].get('read_only') is not True:
                raise ValueError('active overlay missing daemon env/read-only channel: ' + user)
        elif str(env.get(ENV, '0')) != '0' or mounts:
            raise ValueError('disabled extraction still configured: ' + user)


def runtime(actual, value, extractor=None):
    env = actual.get('Config', {}).get('Env', [])
    mounts = [m for m in actual.get('Mounts', []) if m.get('Destination') == CHANNEL]
    if not value['attachments']:
        if ENV + '=1' in env or mounts:
            raise ValueError('disabled extraction still active')
        return {'attachments': False, 'overlays': []}
    if ENV + '=1' not in env or len(mounts) != 1 or mounts[0].get('RW') is not False or mounts[0].get('Type') != 'volume':
        raise ValueError('attachment runtime env/read-only channel missing')
    if not extractor or not extractor['State'].get('Running') or extractor['State'].get('Health', {}).get('Status') != 'healthy':
        raise ValueError('attachment-extractor not healthy')
    shared = [m for m in extractor.get('Mounts', []) if m.get('Destination') == CHANNEL]
    if len(shared) != 1 or mounts[0].get('Name') != shared[0].get('Name') or not mounts[0].get('Name'):
        raise ValueError('attachment channel not shared with extractor')
    return {'attachments': True, 'overlays': [OVERLAY], 'extractor_id': extractor['Id'],
            'extractor_healthy': True, 'channel_read_only': True}


def command(*args):
    return subprocess.check_output(args, text=True, cwd=ROOT, timeout=120)


def inspect(user):
    return json.loads(command('docker', 'inspect', 'dokimasia-' + user))[0]


def image(plan):
    actual = json.loads(command('docker', 'image', 'inspect', plan['tag']))[0]
    if actual['Id'] != plan['new_image'] or actual['Config']['Labels'].get('org.opencontainers.image.revision') != plan['commit']:
        raise ValueError('built release image/revision mismatch')


def compose_config(value):
    return json.loads(command(*compose_args(value), 'config', '--format', 'json'))


def preflight(plan):
    value = plan.get('compose')
    validate(value)
    if value != selection(ROOT):
        raise ValueError('compose selection changed since preview')
    cfg = compose_config(value)
    check_config(cfg, value)
    if any(cfg['services'][u]['image'] != plan['tag'] for u in r._active_users()):
        raise ValueError('compose release tag mismatch')
    if value['attachments']:
        ext = json.loads(command('docker', 'inspect', 'dokimasia-attachment-extractor'))[0]
        if not ext['State'].get('Running') or ext['State'].get('Health', {}).get('Status') != 'healthy':
            raise ValueError('attachment-extractor not healthy')
    return cfg


def runtime_proof(actual, plan):
    value = plan['compose']
    ext = json.loads(command('docker', 'inspect', 'dokimasia-attachment-extractor'))[0] if value['attachments'] else None
    return runtime(actual, value, ext)


def deploy(user, plan):
    image(plan)
    preflight(plan)
    command(*compose_args(plan['compose']), 'up', '-d', '--no-deps', '--force-recreate', user)


def apply_release(journal, legacy, user, plan):
    # Snapshot a resolved previous compose in memory; never rewrite a config,
    # journal, safety latch or mutable image tag to effect rollback.
    preflight(plan)
    previous = inspect(user)
    enabled = ENV + '=1' in previous.get('Config', {}).get('Env', [])
    if plan['compose']['attachments'] and not enabled:
        raise ValueError('refuse automatic extraction reactivation; explicit activation required')
    old_selection = dict(plan['compose'], attachments=enabled,
                         files=[BASE] + ([OVERLAY] if enabled else []))
    # The old overlay can differ when explicitly switching extraction off/on.
    old_selection['hashes'] = {p: hashlib.sha256((ROOT / p).read_bytes()).hexdigest()
                               for p in old_selection['files'] + [POLICY]}
    old_cfg = compose_config(old_selection)
    check_config(old_cfg, old_selection)
    # Refuse to snapshot a runtime whose feature/mount contract is unknown.
    runtime(previous, old_selection,
            json.loads(command('docker', 'inspect', 'dokimasia-attachment-extractor'))[0] if enabled else None)
    old_cfg['services'][user]['image'] = previous['Image']
    attempted = False
    def cutover(u, p):
        nonlocal attempted
        # Preflight failures must not cause any recreation, even rollback.
        image(p)
        preflight(p)
        attempted = True
        deploy(u, p)
    try:
        return r.apply(journal, legacy, user, inspect, cutover, verify)
    except Exception as failure:
        if not attempted:
            raise
        # Resolved compose has absolute mounts and interpolated env secrets:
        # temporary 0600, unlinked on every exit, never emitted in reports.
        with tempfile.NamedTemporaryFile(mode='w', suffix='.json', prefix='dokimasia-rollback-') as out:
            json.dump(old_cfg, out)
            out.flush()
            command('docker', 'compose', '-f', out.name, '--project-directory', str(ROOT / 'deploy'),
                    '--project-name', 'dokimasia', 'up', '-d', '--no-deps', '--force-recreate', user)
        restored = inspect(user)
        if restored['Image'] != previous['Image']:
            raise RuntimeError('release invalid; rollback image mismatch') from failure
        proof = verify(user, restored, dict(plan, compose=old_selection))
        print(r.canonical({'release_valid': False, 'rollback': 'verified', 'user': user,
                           'compose': plan['compose'], 'proof': proof}), file=sys.stderr)
        raise RuntimeError('release invalid; previous image/features restored') from failure


def verify(user, actual, plan):
    deadline = time.monotonic() + 240
    name = 'dokimasia-' + user
    while time.monotonic() < deadline:
        current = inspect(user)
        if r.identity(current) != r.identity(actual) or current['RestartCount']:
            raise ValueError('container changed or restarted')
        if not current['State']['Running']:
            raise ValueError('daemon stopped')
        logs = subprocess.run(['docker', 'logs', '--since', actual['State']['StartedAt'], name],
                              text=True, capture_output=True, timeout=30, check=True)
        lines = (logs.stdout + logs.stderr).splitlines()
        if any('cycle failed' in s or 'Traceback' in s for s in lines):
            raise ValueError('daemon exception')
        polls = [s for s in lines if 'INFO dokimasia: ok new=' in s and ' mode=move' in s]
        # load_config is configuration evidence only, never substituted for the
        # running process's mode in its own post-start log line.
        if current['State'].get('Health', {}).get('Status') == 'healthy' and polls:
            code = "import json;from dokimasia.config import load_config;c=load_config('/config/" + user + "-pg.toml');print(json.dumps({'mode':c.actions.mode,'spam':c.folders.spam}))"
            cfg = json.loads(command('docker', 'exec', name, 'python', '-c', code))
            if cfg != {'mode': 'move', 'spam': 'Junk'}:
                raise ValueError('unsafe mounted config')
            overlay_proof = runtime_proof(current, plan)
            final = inspect(user)
            if r.identity(final) != r.identity(current) or final['State'].get('Health', {}).get('Status') != 'healthy':
                raise ValueError('container changed during overlay evidence')
            runtime_proof(final, plan)
            return {'compose': plan['compose'], 'overlay_proof': overlay_proof, 'image': current['Image'], 'started': current['State']['StartedAt'],
                    'healthy': True, 'restarts': 0, 'config': cfg, 'runtime_poll': polls[-1]}
        time.sleep(3)
    raise TimeoutError('no healthy real mode=move poll after cutover')


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('action', choices=['preview', 'authorize', 'apply'])
    ap.add_argument('--plan')
    ap.add_argument('--user', choices=r._active_users())
    ap.add_argument('--tag')
    ap.add_argument('--evidence')
    ap.add_argument('--owner', default='dev:t_9111789a')
    ap.add_argument('--task', default=os.environ.get('HERMES_KANBAN_TASK'))
    args = ap.parse_args()
    settings = json.loads((RUN / 'watch-settings.json').read_text())
    journal = RUN / 'release-history.jsonl'
    lock_path = RUN / 'watch.lock'
    if args.action == 'preview':
        built = json.loads(command('docker', 'image', 'inspect', args.tag))[0]
        plan = {'old_image': settings['new_image'], 'new_image': built['Id'],
                'commit': built['Config']['Labels']['org.opencontainers.image.revision'], 'tag': args.tag,
                'identities': {u: r.identity(inspect(u)) for u in r._active_users()},
                'preconditions': {'tests_green': True, 'built_by_task': args.task, 'single_owner': True},
                'evidence': str(Path(args.evidence).resolve(strict=True)), 'owner': args.owner,
                'lock': str(lock_path.resolve()), 'compose': selection(ROOT)}
        preflight(plan)
        # A later release chains from the prior fully consumed authorization.
        state = r.replay(journal, settings['new_image'])
        if len(set(state['expected'].values())) != 1:
            raise ValueError('previous rolling cutover not complete')
        plan['old_image'] = next(iter(state['expected'].values()))
        r.validate_plan(plan)
        print(r.canonical(plan))
        return
    with lock_path.open('r+') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        config = Path(os.environ.get('DOKIMASIA_CONFIG_DIR', '/config'))
        if (config / 'deployed.json').exists():
            ap.error('legacy journal is read-only after migration; use dokimasia-deploy.py')
        if args.action == 'authorize':
            plan = json.loads(Path(args.plan).read_text())
            if Path(plan['lock']).resolve() != lock_path.resolve():
                raise ValueError('wrong deploy lock')
            image(plan)
            preflight(plan)
            result = r.authorize(journal, settings['new_image'], plan, inspect)
        else:
            if not args.user:
                raise ValueError('--user required')
            state = r.replay(journal, settings['new_image'])
            if state['grant'] is None or Path(state['grant']['plan']['lock']).resolve() != lock_path.resolve():
                raise ValueError('missing authorization or wrong lock')
            result = apply_release(journal, settings['new_image'], args.user, state['grant']['plan'])
        print(r.canonical(result))


if __name__ == '__main__':
    main()
