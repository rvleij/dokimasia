"""Subprocess regression for path-launched scheduler health wrapper, no sinks."""
from pathlib import Path
import subprocess
import sys
import unittest


class HealthBootstrapTests(unittest.TestCase):
    def test_absolute_script_launch_bootstraps_own_baked_package(self):
        root = Path(__file__).resolve().parents[1]
        # Emulate Python's path-script sys.path (scripts/, no repository root).
        # Run only definitions; then force resolve_dsn to stop before ANY probes,
        # secrets, DB or alert sinks. The old main imports dokimasia before try.
        code = '''import pathlib,runpy,sys
root=pathlib.Path(sys.argv[1]).resolve()
sys.path=[str(root/'scripts')]+[p for p in sys.path if p and pathlib.Path(p).resolve()!=root]
ns=runpy.run_path(str(root/'scripts/dokimasia-healthcheck-cron.py'),run_name='TEST_DEFINITIONS')
def stop(): raise RuntimeError('TEST-stop-before-any-probe')
ns['main'].__globals__['resolve_dsn']=stop
rc=ns['main']()
assert rc==1
'''
        result = subprocess.run([sys.executable, '-c', code, str(root)], text=True, capture_output=True, cwd=root / 'scripts')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn('ModuleNotFoundError', result.stderr)
        self.assertIn('FAIL wrapper: RuntimeError', result.stdout)
