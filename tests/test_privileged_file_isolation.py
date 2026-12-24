"""Synthetic canary tests proving runtime privilege, file, volume, socket, and umask isolation."""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest

from dokimasia import admin_controller as ac
from dokimasia import init_cli
from dokimasia import service_env

ROOT = Path(__file__).resolve().parents[1]
HAS_DOCKER_COMPOSE = shutil.which("docker") is not None


class PrivilegedFileIsolationCanaryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="dokimasia-canary-"))
        init_cli.initialize_workspace(self.tmp)
        self.config = self.tmp / "config"

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(HAS_DOCKER_COMPOSE, "docker CLI not available")
    def test_synthetic_secret_and_volume_canaries_across_all_services(self):
        service_env.prepare(self.config)
        canaries = {
            "PGPASSWORD": "CANARY_OWNER_PG_SECRET",
            "POSTGRES_PASSWORD": "CANARY_OWNER_POSTGRES_SECRET",
            "DOKIMASIA_DSN": "postgresql://dokimasia:CANARY_OWNER_DSN@postgres:5432/dokimasia",
            "DOKIMASIA_WORKER_PGPASSWORD": "CANARY_WORKER_DB_PW",
            "DOKIMASIA_OPS_PGPASSWORD": "CANARY_OPS_DB_PW",
            "DOKIMASIA_MONITOR_PGPASSWORD": "CANARY_MONITOR_DB_PW",
            "DOKIMASIA_CARDS_PGPASSWORD": "CANARY_CARDS_DB_PW",
            "DOKIMASIA_BACKUP_PGPASSWORD": "CANARY_BACKUP_DB_PW",
            "DOKIMASIA_IMAP_PW_PRIMARY": "CANARY_IMAP_PRIMARY_PW",
            "OPENAI_API_KEY": "CANARY_OPENAI_KEY",
            "MATRIX_ACCESS_TOKEN": "CANARY_MATRIX_TOKEN",
            "DOKIMASIA_CARD_SECRET": "CANARY_CARD_SECRET",
            "DOKIMASIA_PORTAL_SESSION_SECRET": "CANARY_PORTAL_SESSION_SECRET",
            "DOKIMASIA_PORTAL_PW_ADMIN": "CANARY_PORTAL_ADMIN_PW",
            "DOKIMASIA_CONFIG_DIR": str(self.config),
        }
        env = dict(os.environ)
        env.update(canaries)
        proc = subprocess.run(
            [
                "docker", "compose",
                "--profile", "operator",
                "--profile", "attachments",
                "-f", "compose.yaml",
                "-f", "deploy/compose.auto-update.yaml",
                "config", "--format", "json",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=True,
            timeout=30,
        )
        rendered = json.loads(proc.stdout)
        service_env.validate_rendered(self.config, rendered)
        svcs = rendered["services"]

        # 1. ZERO owner/backup credentials in ANY long-lived runtime service!
        for svc_name in ("dokimasia", "ops", "portal", "watchdog", "status", "admin", "attachment-extractor"):
            svc_env = json.dumps(svcs[svc_name].get("environment") or {})
            for forbidden_canary in (
                "CANARY_OWNER_PG_SECRET",
                "CANARY_OWNER_POSTGRES_SECRET",
                "CANARY_OWNER_DSN",
                "CANARY_BACKUP_DB_PW",
            ):
                self.assertNotIn(forbidden_canary, svc_env, f"{svc_name} leaked {forbidden_canary}")

        # 2. `admin` holds ZERO mail/LLM/DB/portal/notify secrets!
        admin_env = json.dumps(svcs["admin"].get("environment") or {})
        for k, v in canaries.items():
            if k == "DOKIMASIA_CONFIG_DIR":
                continue
            self.assertNotIn(v, admin_env, f"admin leaked {k}")

        # 3. `portal`, `watchdog`, `status` hold ZERO IMAP/LLM credentials!
        for svc_name in ("portal", "watchdog", "status"):
            svc_env = json.dumps(svcs[svc_name].get("environment") or {})
            self.assertNotIn("CANARY_IMAP_PRIMARY_PW", svc_env, svc_name)
            self.assertNotIn("CANARY_OPENAI_KEY", svc_env, svc_name)

        # 4. ZERO Docker sockets, group_add, admin_private, or admin_backups on ordinary services!
        for svc_name, spec in svcs.items():
            if svc_name == "admin":
                continue
            self.assertFalse(spec.get("group_add"), f"{svc_name} has group_add")
            for v in spec.get("volumes") or []:
                src = str(v.get("source") or "") if isinstance(v, dict) else str(v)
                tgt = str(v.get("target") or "") if isinstance(v, dict) else str(v)
                self.assertNotIn("docker.sock", src)
                self.assertNotIn("docker.sock", tgt)
                self.assertNotIn("dokimasia_admin_private", src)
                self.assertNotIn("dokimasia_admin_backups", src)
                self.assertNotIn("/admin-private", tgt)
                self.assertNotIn("/admin-backups", tgt)

    def test_validate_rendered_rejects_injected_socket_or_admin_volume_on_ordinary_service(self):
        service_env.prepare(self.config)
        base = {
            "services": {
                "ops": {
                    "environment": {"DOKIMASIA_OPS_PGPASSWORD": "pw"},
                    "volumes": [{"type": "bind", "source": "/var/run/docker.sock", "target": "/var/run/docker.sock"}],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "Docker socket"):
            service_env.validate_rendered(self.config, base)

        bad_group = {
            "services": {
                "watchdog": {
                    "environment": {"DOKIMASIA_MONITOR_PGPASSWORD": "pw"},
                    "group_add": ["989"],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "group_add"):
            service_env.validate_rendered(self.config, bad_group)

        bad_vol = {
            "services": {
                "portal": {
                    "environment": {
                        "DOKIMASIA_CARDS_PGPASSWORD": "pw",
                        "DOKIMASIA_CARD_SECRET": "sec",
                        "DOKIMASIA_PORTAL_PW_ADMIN": "pw",
                    },
                    "volumes": [{"type": "volume", "source": "dokimasia_admin_backups", "target": "/admin-backups"}],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "privileged admin volume"):
            service_env.validate_rendered(self.config, bad_vol)

        bad_str_vol = {
            "services": {
                "ops": {
                    "environment": {"DOKIMASIA_OPS_PGPASSWORD": "pw"},
                    "volumes": ["custom_vol:/admin-backups:ro"],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "privileged admin volume"):
            service_env.validate_rendered(self.config, bad_str_vol)

        bad_admin_port = {
            "services": {
                "admin": {
                    "environment": {"DOKIMASIA_COMPOSE_SCHEMA": "2"},
                    "ports": [{"target": 8080, "published": "8080"}],
                }
            }
        }
        with self.assertRaisesRegex(ValueError, "must not publish ports"):
            service_env.validate_rendered(self.config, bad_admin_port)

    def test_non_root_uid_10001_readability_under_umask_022_and_077_and_atomic_replace(self):
        for mask in (0o022, 0o077):
            with self.subTest(umask=oct(mask)):
                prev = os.umask(mask)
                try:
                    pub = self.tmp / f"pub-{mask:o}"
                    ac.publish_snapshot(
                        "admin-fleet.json",
                        {"docker_available": True, "containers": []},
                        pub_dir=pub,
                        seq=1,
                        now=1_750_000_000.0,
                    )
                    # Atomic second replacement under same umask
                    ac.publish_snapshot(
                        "admin-fleet.json",
                        {"docker_available": True, "containers": [{"name": "dokimasia-ops"}]},
                        pub_dir=pub,
                        seq=2,
                        now=1_750_000_010.0,
                    )
                    dir_mode = stat.S_IMODE(os.stat(pub).st_mode)
                    file_mode = stat.S_IMODE(os.stat(pub / "admin-fleet.json").st_mode)
                    self.assertEqual(dir_mode, 0o755)
                    self.assertEqual(file_mode, 0o644)
                finally:
                    os.umask(prev)


if __name__ == "__main__":
    unittest.main()
