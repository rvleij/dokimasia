"""Append-only supervisor release authorization. Call mutations under watch.lock.

An empty, readable journal preserves the legacy pin. Missing/invalid journals
fail closed. A grant never permits the new image to the supervisor: each mailbox
is switched under the shared lock, verified, then consumed exactly once. After
consumption only the new image is valid, including when the daemon is restarted.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import time

USERS = ('primary',)
IMAGE = re.compile(r'sha256:[0-9a-f]{64}\Z')
SHA = re.compile(r'[0-9a-f]{40}\Z')


def _active_users() -> tuple[str, ...]:
    if os.environ.get('DOKIMASIA_INSTANCE_CONFIG'):
        try:
            from .instance import current_instance
            labels = current_instance().mailbox_labels
            if labels:
                return labels
        except Exception:
            pass
    return USERS


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def identity(container):
    value = {'id': container['Id'], 'image': container['Image'],
             'started': container['State']['StartedAt']}
    if not re.fullmatch(r'[0-9a-f]{64}', value['id']) or not IMAGE.fullmatch(value['image']) or not value['started']:
        raise ValueError('invalid container identity')
    return value


def replay(path, legacy):
    users = _active_users()
    raw = Path(path).read_bytes()  # no exists() fallback; unreadable != empty
    if raw and not raw.endswith(b'\n'):
        raise ValueError('incomplete authorization journal')
    expected = dict.fromkeys(users, legacy)
    grant, consumed, events = None, set(), []
    for line in raw.splitlines():
        event = json.loads(line)
        previous = hashlib.sha256(canonical(events[-1]).encode()).hexdigest() if events else None
        if event.get('seq') != len(events) or event.get('previous') != previous:
            raise ValueError('broken authorization chain')
        if event.get('kind') == 'grant':
            if grant is not None and consumed != set(users):
                raise ValueError('previous grant not exhausted')
            plan = event['plan']
            validate_plan(plan)
            if any(expected[u] != plan['old_image'] for u in users):
                raise ValueError('authorization old image mismatch')
            grant, consumed = event, set()
        elif event.get('kind') == 'consume':
            user = event.get('user')
            if grant is None or event.get('grant') != grant['seq'] or user not in users or user in consumed:
                raise ValueError('unknown or exhausted authorization')
            if event.get('identity', {}).get('image') != grant['plan']['new_image']:
                raise ValueError('consumed wrong image')
            consumed.add(user)
            expected[user] = grant['plan']['new_image']
        else:
            raise ValueError('unknown authorization event')
        events.append(event)
    return {'expected': expected, 'grant': grant, 'consumed': consumed, 'events': events}


def validate_plan(plan):
    users = _active_users()
    fields = {'old_image', 'new_image', 'commit', 'tag', 'identities', 'preconditions', 'evidence', 'owner', 'lock'}
    # Historical grants remain replayable; the operator CLI requires a frozen
    # compose selection for every new authorization/cutover.
    if set(plan) not in (fields, fields | {'compose'}):
        raise ValueError('invalid release plan fields')
    if 'compose' in plan:
        value = plan['compose']
        if (not isinstance(value, dict) or set(value) != {'attachments', 'files', 'hashes'}
                or type(value['attachments']) is not bool):
            raise ValueError('invalid compose selection')
        files = ['deploy/compose.yaml'] + (['deploy/compose.attachments.yaml'] if value['attachments'] else [])
        if (value['files'] != files or not isinstance(value['hashes'], dict)
                or set(value['hashes']) != set(files + ['deploy/release-overlays.json'])
                or any(not isinstance(v, str) or not re.fullmatch('[0-9a-f]{64}', v) for v in value['hashes'].values())):
            raise ValueError('invalid compose files/hashes')
    if not IMAGE.fullmatch(plan['old_image']) or not IMAGE.fullmatch(plan['new_image']) or plan['old_image'] == plan['new_image']:
        raise ValueError('full immutable distinct image IDs required')
    if not SHA.fullmatch(plan['commit']) or not re.fullmatch(r'dokimasia:deploy-\d{8}-[0-9a-f]{7,40}', plan['tag']):
        raise ValueError('release revision/tag required')
    if not plan['tag'].endswith('-' + plan['commit'][:len(plan['tag'].rsplit('-', 1)[1])]):
        raise ValueError('tag revision mismatch')
    preconditions = plan['preconditions']
    if (not isinstance(preconditions, dict)
            or set(preconditions) != {'tests_green', 'built_by_task', 'single_owner'}
            or preconditions['tests_green'] is not True or preconditions['single_owner'] is not True
            or not isinstance(preconditions['built_by_task'], str)
            or not re.fullmatch(r't_[0-9a-f]{8}', preconditions['built_by_task'])):
        raise ValueError('release preconditions required')
    if not plan['owner'] or not Path(plan['lock']).is_absolute() or not Path(plan['evidence']).is_absolute():
        raise ValueError('owner, evidence and shared lock required')
    if set(plan['identities']) != set(users):
        raise ValueError('all mailbox identities required')
    for value in plan['identities'].values():
        if value.get('image') != plan['old_image'] or not re.fullmatch(r'[0-9a-f]{64}', value.get('id', '')) or not value.get('started'):
            raise ValueError('invalid preview identity')


def append(path, event, state):
    event = dict(event, seq=len(state['events']), at=time.time(),
                 previous=hashlib.sha256(canonical(state['events'][-1]).encode()).hexdigest() if state['events'] else None)
    # O_APPEND, no replacement or truncation of history. The existing shared
    # deploy lock serializes journal readers, grants and actual container cutover.
    with Path(path).open('a') as out:
        out.write(canonical(event) + '\n')
        out.flush()
        os.fsync(out.fileno())
    return event


def authorize(path, legacy, plan, inspect):
    users = _active_users()
    validate_plan(plan)
    state = replay(path, legacy)
    if state['grant'] is not None and state['consumed'] != set(users):
        raise ValueError('authorization already pending')
    if not Path(plan['evidence']).is_file():
        raise ValueError('missing release evidence')
    for user in users:
        if identity(inspect(user)) != plan['identities'][user] or state['expected'][user] != plan['old_image']:
            raise ValueError('live-identity-changed')
    append(path, {'kind': 'grant', 'plan': plan}, state)
    return replay(path, legacy)['grant']


def apply(path, legacy, user, inspect, deploy, verify):
    users = _active_users()
    state = replay(path, legacy)
    grant = state['grant']
    if user not in users or grant is None or user in state['consumed']:
        raise ValueError('unknown or exhausted authorization')
    plan = grant['plan']
    if identity(inspect(user)) != plan['identities'][user]:
        raise ValueError('live-identity-changed')
    deploy(user, plan)
    actual = inspect(user)
    if actual['Image'] != plan['new_image'] or identity(actual)['id'] == plan['identities'][user]['id']:
        raise ValueError('cutover image/identity mismatch')
    proof = verify(user, actual, plan)
    # Verify the same healthy instance again after evidence collection.
    final = inspect(user)
    if identity(final) != identity(actual):
        raise ValueError('live-identity-changed')
    if (not final['State'].get('Running') or final.get('RestartCount') != 0
            or final['State'].get('Health', {}).get('Status') != 'healthy'):
        raise ValueError('cutover no longer healthy')
    append(path, {'kind': 'consume', 'grant': grant['seq'], 'user': user,
                  'identity': identity(actual), 'proof': proof}, state)
    return replay(path, legacy)['events'][-1]
