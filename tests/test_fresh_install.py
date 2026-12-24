"""Negative controls for the real Compose quickstart check."""
import unittest

from tests.verify_fresh_install import JOBS, jobs_complete


class FreshInstallTests(unittest.TestCase):
    def test_healthy_portal_cannot_mask_failed_skipped_or_stale_jobs(self):
        success = dict(success_at=11, finished_at=11, returncode=0)
        jobs = {name: success for name in JOBS}
        self.assertTrue(jobs_complete(jobs, 10))
        self.assertFalse(jobs_complete(jobs, 12))
        for name in JOBS:
            with self.subTest(job=name):
                self.assertFalse(jobs_complete({**jobs, name: {}}, 10))
                self.assertFalse(jobs_complete({**jobs, name: dict(success, running_since=12)}, 10))
                self.assertFalse(jobs_complete({**jobs, name: dict(success, finished_at=12)}, 10))
                with self.assertRaisesRegex(RuntimeError, name + " exited 1"):
                    jobs_complete({name: dict(success, returncode=1)}, 10)
