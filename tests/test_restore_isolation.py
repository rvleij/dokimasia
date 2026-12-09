"""Opt-in real Docker restore safety tests; never connect to production PG."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
ENABLED = os.environ.get('DOKIMASIA_RESTORE_TEST_ROOT')


@unittest.skipUnless(ENABLED, 'requires explicit DOKIMASIA_RESTORE_TEST_ROOT and DOKIMASIA_RESTORE_TEST_DUMP; creates network-none disposable PostgreSQL only')
class RestoreSafety(unittest.TestCase):
    def setUp(self):
        self.base = Path(os.environ['DOKIMASIA_RESTORE_TEST_ROOT']).resolve()
        self.base.mkdir(parents=True, exist_ok=True)
        self.dump = Path(os.environ['DOKIMASIA_RESTORE_TEST_DUMP']).resolve(strict=True)
        self.evidence = self.base / self._testMethodName
        spec = importlib.util.spec_from_file_location('isolated_restore', ROOT / 'deploy/restore_test.py')
        assert spec is not None and spec.loader is not None
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.handlers = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGINT, signal.SIGALRM)}
        self.original_run = subprocess.run

    def tearDown(self):
        for sig, handler in self.handlers.items():
            signal.signal(sig, handler)

    def invoke(self, dump=None, intercept=None):
        args = ['restore_test.py', str(dump or self.dump), '--evidence-dir', str(self.evidence)]
        with patch.object(sys, 'argv', args), contextlib.redirect_stdout(io.StringIO()):
            if intercept:
                with patch.object(self.module.sp, 'run', side_effect=intercept):
                    self.module.main()
            else:
                self.module.main()

    def verified(self):
        result = json.loads((self.evidence / 'result.json').read_text())
        self.assertTrue(result['cleanup_verified'])
        self.assertTrue(result['production_containers_unchanged'])
        self.assertTrue(result['dump_unchanged'])
        return result

    def test_invalid_archive(self):
        bad = self.base / 'invalid.dump'
        bad.write_bytes(b'NOT A POSTGRES ARCHIVE\n')
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke(bad)
        self.assertFalse(self.verified().get('restore_ok', False))

    def test_run_error_after_creation(self):
        def intercept(cmd, **kwargs):
            result = self.original_run(cmd, **kwargs)
            if cmd[:2] == ['docker', 'run']:
                raise subprocess.CalledProcessError(125, cmd, stderr=b'injected client failure AFTER successful creation')
            return result
        with self.assertRaises(subprocess.CalledProcessError):
            self.invoke(intercept=intercept)
        self.assertFalse(self.verified().get('restore_ok', False))

    def test_log_capture_failure_still_removes(self):
        def intercept(cmd, **kwargs):
            if cmd[:2] == ['docker', 'logs']:
                raise subprocess.CalledProcessError(1, cmd, stderr=b'injected log failure')
            return self.original_run(cmd, **kwargs)
        self.invoke(intercept=intercept)
        result = self.verified()
        self.assertTrue(result['restore_ok'])
        self.assertIn('log_capture_error', result)

    def test_sigterm_after_initialization(self):
        args = [sys.executable, str(ROOT / 'deploy/restore_test.py'), str(self.dump), '--evidence-dir', str(self.evidence)]
        with (self.base / 'sigterm.stdout').open('wb') as out, (self.base / 'sigterm.stderr').open('wb') as err:
            proc = subprocess.Popen(args, stdout=out, stderr=err)
            try:
                for _ in range(1000):
                    if (self.evidence / 'disposable-inspect.json').exists():
                        proc.terminate()
                        break
                    self.assertIsNone(proc.poll(), 'restore ended before signal injection')
                    time.sleep(0.02)
                else:
                    self.fail('initialization timed out')
                self.assertNotEqual(proc.wait(timeout=90), 0)
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=90)
        self.assertIn('signal 15', self.verified()['error'])


if __name__ == '__main__':
    unittest.main()
