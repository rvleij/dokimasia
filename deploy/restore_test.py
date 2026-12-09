#!/usr/bin/env python3
"""Restore a real archive into an isolated disposable PostgreSQL, never production."""
import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import signal
import subprocess as sp
import time
import uuid


def interrupted(signum, frame):
    raise RuntimeError('restore test interrupted by signal ' + str(signum))


def file_sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()

TABLES = ('mail', 'msg', 'correspondents', 'shape_vec', 'alerts', 'escalations', 'card_action', 'payment_anchors')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('dump', type=Path)
    parser.add_argument('--evidence-dir', type=Path, required=True)
    parser.add_argument('--image', default='pgvector/pgvector:pg17')
    args = parser.parse_args()
    dump = args.dump.resolve(strict=True)
    evidence = args.evidence_dir.resolve()
    evidence.mkdir(parents=True, exist_ok=False)
    os.chmod(evidence, 0o700)
    token = uuid.uuid4().hex
    name = 'mgtest-restore-' + token
    signal.signal(signal.SIGTERM, interrupted)
    signal.signal(signal.SIGALRM, interrupted)
    commands = []
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith(('PG', 'DOKIMASIA'))}

    def run(cmd, *, stdin=None):
        commands.append(shlex.join(cmd) + (' < ' + shlex.quote(str(stdin.name)) if stdin else ''))
        return sp.run(cmd, stdin=stdin, stdout=sp.PIPE, stderr=sp.PIPE,
                      env=clean_env, check=True, timeout=300)

    def record(filename, obj):
        (evidence / filename).write_text(json.dumps(obj, indent=2) + '\n')

    def inventory():
        ids = run(['docker', 'ps', '-aq']).stdout.decode().split()
        data = json.loads(run(['docker', 'inspect', *ids]).stdout) if ids else []
        return {x['Name']: {'Id': x['Id'], 'Image': x['Image'],
                'StartedAt': x['State']['StartedAt'], 'RestartCount': x['RestartCount'],
                'Mounts': sorted(x['Mounts'], key=lambda m: m['Destination']),
                'Status': x['State']['Status']} for x in data if x['Name'].startswith('/dokimasia-')}

    def sql(query):
        return run(['docker', 'exec', name, 'psql', '-X', '-U', 'restore_test',
                    '-d', 'restore_test', '-v', 'ON_ERROR_STOP=1', '-Atc', query]).stdout.decode().strip()

    before = inventory()
    record('production-before.json', before)
    sha_before = file_sha256(dump)
    image = json.loads(run(['docker', 'image', 'inspect', args.image]).stdout)[0]['Id']
    result = {'dump': str(dump), 'bytes': dump.stat().st_size, 'sha256': sha_before,
              'image': image, 'container': name, 'started': dt.datetime.now(dt.timezone.utc).isoformat(),
              'reference': 'COPY rows exported from the original archive snapshot; no independent source count manifest exists',
              'ownership_acl_tested': False}
    attempted = False
    try:
        attempted = True
        run(['docker', 'run', '-d', '--name', name, '--label', 'restore-test-owner=' + token,
             '--network', 'none', '--memory', '2g',
             '--cpus', '2', '--pids-limit', '256',
             '--tmpfs', '/var/lib/postgresql/data:rw,noexec,nosuid,size=2g',
             '--tmpfs', '/var/run/postgresql:rw,noexec,nosuid,size=16m',
             '-e', 'POSTGRES_HOST_AUTH_METHOD=trust', '-e', 'POSTGRES_USER=restore_test',
             '-e', 'POSTGRES_DB=restore_test', image, '-c', 'listen_addresses='])
        for attempt in range(60):
            try:
                sql('SELECT 1')
                break
            except sp.CalledProcessError:
                time.sleep(1)
        else:
            raise RuntimeError('disposable PostgreSQL not ready')
        ins = json.loads(run(['docker', 'inspect', name]).stdout)[0]
        assert ins['HostConfig']['NetworkMode'] == 'none'
        assert not ins['Mounts'] and not ins['HostConfig']['PortBindings']
        record('disposable-inspect.json', ins)
        assert sql('SHOW listen_addresses') == ''
        with dump.open('rb') as source:
            toc = run(['docker', 'exec', '-i', name, 'pg_restore', '--list'], stdin=source).stdout
        (evidence / 'dump.toc').write_bytes(toc)
        # Export COPY data as a stream. Never store or print sensitive row contents.
        # PostgreSQL COPY text escapes embedded LF; one physical line is one row.
        export_cmd = ['docker', 'exec', '-i', name, 'pg_restore', '--data-only', '--no-owner', '--no-acl', '--file=-']
        commands.append(shlex.join(export_cmd) + ' < ' + shlex.quote(str(dump)) + ' # stream COPY counts only')
        expected = {}
        active = None
        with dump.open('rb') as source, (evidence / 'export.stderr').open('wb') as err:
            proc = sp.Popen(export_cmd, stdin=source, stdout=sp.PIPE, stderr=err, env=clean_env)
            signal.alarm(300)
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if active is not None:
                        if line.rstrip(b'\r\n') == b'\\.':
                            active = None
                        else:
                            expected[active] += 1
                    elif line.startswith(b'COPY dokimasia.'):
                        match = re.fullmatch(rb'COPY dokimasia\.([a-z_][a-z_0-9]*) \(.*\) FROM stdin;\r?\n', line)
                        if not match:
                            raise RuntimeError('unsupported COPY header')
                        active = match[1].decode()
                        if active in expected:
                            raise RuntimeError('duplicate COPY header')
                        expected[active] = 0
                assert proc.wait(timeout=300) == 0 and active is None
            finally:
                signal.alarm(0)
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=30)
                if proc.stdout is not None:
                    proc.stdout.close()
        assert set(TABLES) <= expected.keys(), 'requested table absent in dump'
        record('dump-counts.json', expected)
        with dump.open('rb') as source:
            restored = run(['docker', 'exec', '-i', name, 'pg_restore', '--exit-on-error',
                            '--single-transaction', '--no-owner', '--no-acl',
                            '-U', 'restore_test', '-d', 'restore_test'], stdin=source)
        (evidence / 'restore.stdout').write_bytes(restored.stdout)
        (evidence / 'restore.stderr').write_bytes(restored.stderr)
        counts = {t: int(sql('SELECT count(*) FROM dokimasia."' + t + '"')) for t in expected}
        result['counts'] = {t: {'archive': expected[t], 'restored': counts[t]} for t in expected}
        result['counts_match'] = counts == expected
        result['schema_exists'] = sql("SELECT count(*) FROM pg_namespace WHERE nspname='dokimasia'") == '1'
        result['vector_extension'] = sql("SELECT extversion || '|' || nspname FROM pg_extension JOIN pg_namespace ON extnamespace=pg_namespace.oid WHERE extname='vector'")
        result['vector_type'] = sql("SELECT format_type(a.atttypid,a.atttypmod) FROM pg_attribute a JOIN pg_class c ON c.oid=a.attrelid JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='dokimasia' AND c.relname='shape_vec' AND a.attname='vec'")
        assert result['counts_match'] and result['schema_exists']
        assert result['vector_extension'] and result['vector_type'] == 'vector(1024)'
        result['restore_ok'] = True
    except BaseException as exc:
        result['error'] = type(exc).__name__ + ': ' + str(exc)
        if isinstance(exc, sp.CalledProcessError):
            (evidence / 'failure.stderr').write_bytes(exc.stderr or b'')
        raise
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        signal.signal(signal.SIGINT, signal.SIG_IGN)
        if attempted:
            owned = run(['docker', 'ps', '-aq', '--filter', 'name=^/' + name + '$',
                         '--filter', 'label=restore-test-owner=' + token]).stdout.decode().split()
            try:
                if owned:
                    (evidence / 'container.log').write_bytes(run(['docker', 'logs', name]).stdout)
            except Exception as exc:
                result['log_capture_error'] = str(exc)
            finally:
                if owned:
                    run(['docker', 'rm', '-f', '-v', name])
            remaining = run(['docker', 'ps', '-aq', '--filter', 'name=^/' + name + '$']).stdout.strip()
            result['cleanup_verified'] = not remaining
        after = inventory()
        record('production-after.json', after)
        result['production_containers_unchanged'] = before == after
        result['dump_unchanged'] = file_sha256(dump) == sha_before
        result['finished'] = dt.datetime.now(dt.timezone.utc).isoformat()
        record('result.json', result)
        (evidence / 'commands.txt').write_text('\n'.join(commands) + '\n')
    assert result['cleanup_verified'] and result['production_containers_unchanged'] and result['dump_unchanged']
    print(json.dumps(result, indent=2))


if __name__ == '__main__':
    main()
