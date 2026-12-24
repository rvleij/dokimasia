"""Tests for Compose network segmentation, single-writer state volume split, and extractor socket tightening."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dokimasia import attachment_server, init_cli, service_env

ROOT = Path(__file__).resolve().parents[1]


class AttachmentServerSocketHardeningTests(unittest.TestCase):
    def test_allowed_peer_uids_strictly_container_uid_and_never_root(self):
        with mock.patch.dict(os.environ, {}, clear=True):
            with mock.patch.object(os, "getuid", return_value=10001):
                self.assertEqual(attachment_server._allowed_peer_uids(), frozenset({10001}))
            with mock.patch.object(os, "getuid", return_value=0):
                self.assertEqual(attachment_server._allowed_peer_uids(), frozenset({10001}))
            with mock.patch.object(os, "getuid", return_value=1000):
                self.assertEqual(attachment_server._allowed_peer_uids(), frozenset({1000, 10001}))

        with mock.patch.dict(os.environ, {"DOKIMASIA_EXTRACTOR_PEER_UIDS": "0, -1, 10001, 2000, bad"}, clear=True):
            self.assertEqual(attachment_server._allowed_peer_uids(), frozenset({10001, 2000}))

        with mock.patch.dict(os.environ, {"DOKIMASIA_EXTRACTOR_PEER_UIDS": "0"}, clear=True):
            with mock.patch.object(os, "getuid", return_value=10001):
                self.assertEqual(attachment_server._allowed_peer_uids(), frozenset({10001}))

    def test_attachment_server_sets_0o660_not_0o666(self):
        src = (ROOT / "dokimasia/attachment_server.py").read_text(encoding="utf-8")
        self.assertIn("os.chmod(path, 0o660)", src)
        self.assertNotIn("0o666", src)


class ComposeIsolationTests(unittest.TestCase):
    def test_compose_yaml_static_isolation_invariants(self):
        text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        self.assertIn("db_worker_net:", text)
        self.assertIn("db_portal_net:", text)
        self.assertIn("status_net:", text)
        self.assertIn("portal_ingress:", text)
        self.assertIn("worker_egress:", text)
        self.assertIn("dokimasia_worker_state:", text)
        self.assertIn("dokimasia_ops_state:", text)
        self.assertIn("dokimasia_watchdog_state:", text)
        self.assertIn("o: size=1m,uid=10001,gid=10001,mode=0770", text)
        self.assertNotIn("mode=1777", text)

    @unittest.skipUnless(shutil.which("docker"), "docker CLI not available")
    def test_rendered_compose_network_and_volume_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root, portal_host_ip="192.0.2.10")
            env = {
                "PATH": os.environ["PATH"],
                "HOME": str(root),
                "DOKIMASIA_CONFIG_DIR": str(root / "config"),
            }
            proc = subprocess.run(
                [
                    "docker", "compose",
                    "--env-file", str(root / ".env"),
                    "-f", "compose.yaml",
                    "--profile", "attachments",
                    "--profile", "operator",
                    "config", "--format", "json",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
            if proc.returncode != 0:
                self.skipTest(f"docker compose config unavailable: {proc.stderr.strip()}")
            doc = json.loads(proc.stdout)
            service_env.validate_rendered(root / "config", doc)

            nets = doc["networks"]
            for internal_net in ("db_worker_net", "db_portal_net", "status_net"):
                self.assertTrue(nets[internal_net].get("internal"), f"{internal_net} must be internal: true")
            self.assertFalse(nets["portal_ingress"].get("internal"))
            self.assertFalse(nets["worker_egress"].get("internal"))

            services = doc["services"]
            # A socket probe succeeds on initdb's temporary server before TCP is ready.
            probe = services["postgres"]["healthcheck"]["test"]
            self.assertIn("pg_isready -h 127.0.0.1", " ".join(probe))
            self.assertEqual(services["migrate"]["depends_on"]["postgres"]["condition"], "service_healthy")
            # Zero internet egress for postgres, migrate, status
            for svc in ("postgres", "migrate", "status"):
                svc_nets = set(services[svc]["networks"])
                self.assertTrue(svc_nets, f"{svc} must declare explicit networks")
                for n in svc_nets:
                    self.assertTrue(nets[n].get("internal"), f"{svc} must only attach to internal networks (found {n})")

            # Zero shared network between portal and mail-parsing/scheduler services
            portal_nets = set(services["portal"]["networks"])
            self.assertEqual(portal_nets, {"db_portal_net", "status_net", "portal_ingress"})
            for svc in ("dokimasia", "ops", "watchdog", "migrate"):
                self.assertEqual(
                    portal_nets & set(services[svc]["networks"]),
                    set(),
                    f"portal must share zero networks with {svc}",
                )

            # Single-writer state volume isolation
            def vol_map(svc_name: str) -> dict[str, dict]:
                return {m["target"]: m for m in services[svc_name].get("volumes", [])}

            dk_vols = vol_map("dokimasia")
            self.assertEqual(dk_vols["/state"]["source"], "dokimasia_worker_state")
            self.assertFalse(dk_vols["/state"].get("read_only", False))
            self.assertNotIn("/state-ops", dk_vols)
            self.assertNotIn("/state-watchdog", dk_vols)

            ops_vols = vol_map("ops")
            self.assertEqual(ops_vols["/state"]["source"], "dokimasia_worker_state")
            self.assertTrue(ops_vols["/state"].get("read_only"))
            self.assertEqual(ops_vols["/state-ops"]["source"], "dokimasia_ops_state")
            self.assertFalse(ops_vols["/state-ops"].get("read_only", False))
            self.assertNotIn("/state-watchdog", ops_vols)

            for ro_svc in ("portal", "status"):
                ro_vols = vol_map(ro_svc)
                for tgt, expected_src in (
                    ("/state", "dokimasia_worker_state"),
                    ("/state-ops", "dokimasia_ops_state"),
                    ("/state-watchdog", "dokimasia_watchdog_state"),
                ):
                    self.assertEqual(ro_vols[tgt]["source"], expected_src)
                    self.assertTrue(ro_vols[tgt].get("read_only"), f"{ro_svc} must mount {tgt} read-only")

            wd_vols = vol_map("watchdog")
            self.assertTrue(wd_vols["/state"].get("read_only"))
            self.assertTrue(wd_vols["/state-ops"].get("read_only"))
            self.assertEqual(wd_vols["/state-watchdog"]["source"], "dokimasia_watchdog_state")
            self.assertFalse(wd_vols["/state-watchdog"].get("read_only", False))

            # Postgres hardening parity
            pg = services["postgres"]
            self.assertEqual(pg.get("cap_drop"), ["ALL"])
            self.assertEqual(set(pg.get("cap_add", [])), {"CHOWN", "DAC_OVERRIDE", "FOWNER", "SETGID", "SETUID"})
            self.assertEqual(pg.get("pids_limit"), 128)
            self.assertFalse(pg.get("ports"))
            self.assertIn("no-new-privileges:true", pg.get("security_opt", []))


if __name__ == "__main__":
    unittest.main()
