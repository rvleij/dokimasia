"""Run only campaign tests; forbid network, PG and non-task file access.

Invoke with env -i PATH="$PATH" PYTHONDONTWRITEBYTECODE=1 python3 -B
  tests/run_campaign_offline.py
Optional single argument: frozen source tree (tests still loaded from this tree).
"""
import os
import pathlib
import socket
import sqlite3
import sys
import tempfile
import unittest

WORK = pathlib.Path(__file__).resolve().parents[1]
SOURCE = pathlib.Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else WORK
STATE = WORK / '.offline-campaign-tests'
STATE.mkdir(exist_ok=True)
os.environ.clear()
os.environ.update(HOME=str(STATE), TMPDIR=str(STATE), PYTHONDONTWRITEBYTECODE='1')
tempfile.tempdir = str(STATE)
sys.dont_write_bytecode = True
sys.path.insert(0, str(SOURCE))
import site
READ_ROOTS = (SOURCE, WORK, pathlib.Path(sys.prefix).resolve(), pathlib.Path(sys.base_prefix).resolve(),
              pathlib.Path(site.getusersitepackages()).resolve())


def inside(p, roots):
    return any(p == r or r in p.parents for r in roots)


def audit(event, args):
    if event in ('socket.connect', 'socket.getaddrinfo', 'subprocess.Popen', 'os.system'):
        raise PermissionError('offline test forbids network/processes')
    if event == 'sqlite3.connect':
        p = args[0]
        if p != ':memory:' and not inside(pathlib.Path(p).resolve(), (STATE,)):
            raise PermissionError('offline SQLite target forbidden')
    if event == 'open' and isinstance(args[0], (str, bytes, os.PathLike)):
        p = pathlib.Path(os.fsdecode(args[0])).resolve()
        mode, flags = args[1], args[2]
        writing = (isinstance(mode, str) and any(c in mode for c in 'wax+')) or (flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT))
        if not inside(p, (STATE,) if writing else READ_ROOTS + (STATE,)):
            raise PermissionError('offline file target forbidden: '+str(p))


sys.addaudithook(audit)
# Guard psycopg's C-level connection (not covered by Python socket auditing).
import psycopg2

def deny_pg(*a, **kw):
    raise PermissionError('all PostgreSQL connections forbidden in offline tests')
psycopg2.connect = deny_pg

# Verify every boundary before importing production modules.
for probe in (
        lambda: open('/etc/dokimasia/.env'),
        lambda: open('/srv/dokimasia/dokimasia/main.py'),
        lambda: sqlite3.connect('/srv/dokimasia/live-dokimasia.sqlite'),
        lambda: psycopg2.connect('dbname=production'),
        lambda: socket.create_connection(('127.0.0.1', 9), timeout=.1)):
    try:
        probe()
    except PermissionError:
        pass
    else:
        raise AssertionError('offline isolation probe did not block')
print('Isolation probes: file/profile/live source, SQLite, PG, network blocked', flush=True)
# Load tests from WORK while production imports resolve exclusively from SOURCE.
import importlib.util
spec = importlib.util.spec_from_file_location('campaign_behavior_tests', WORK/'tests/test_campaign_metadata.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
suite = unittest.defaultTestLoader.loadTestsFromModule(module)
assert suite.countTestCases() > 0
result = unittest.TextTestRunner(verbosity=2).run(suite)
sys.exit(0 if result.wasSuccessful() else 1)
