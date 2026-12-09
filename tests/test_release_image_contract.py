"""Actual-image acceptance, under the deployed nonroot UID (no DB or network)."""
import json
from pathlib import Path
import subprocess
import sys
import unittest


@unittest.skipUnless(Path('/app/build-manifest.json').exists(), 'built image acceptance only')
class BuiltImageTests(unittest.TestCase):
    def test_nonroot_can_attest_every_baked_component(self):
        from dokimasia import integrity as i
        import os
        self.assertNotEqual(os.getuid(), 0, 'image acceptance must use nonroot runtime')
        # Assert mode before read so the old 0600 image fails with a real assertion,
        # not merely an unclassified permissions exception.
        self.assertEqual(Path('/app/build-manifest.json').stat().st_mode & 0o777, 0o444)
        bundle = i.validate_bundle(i.read_json('/app/build-manifest.json'))
        for component, spec in i.COMPONENTS.items():
            with self.subTest(component=component):
                run = subprocess.run([sys.executable, '-c', i.PROBE,
                                      i.canonical({'root': '/app', 'files': spec['files'], 'entrypoints': spec['entrypoints']})],
                                     text=True, capture_output=True, check=True)
                attestation = json.loads(run.stdout)
                self.assertEqual(attestation['errors'], [])
                self.assertEqual(i.manifest_sha(attestation['files']), bundle['components'][component]['sha'])


if __name__ == '__main__':
    unittest.main()
