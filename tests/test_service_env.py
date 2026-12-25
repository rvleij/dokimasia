"""Exercise the standard Compose entry point with disposable synthetic credentials."""
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from dokimasia import init_cli, runner, service_env

ROOT = Path(__file__).resolve().parents[1]


class ServiceEnvironmentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.config = self.root / "config"
        self.instance = self.config / "instance.toml"
        self.first = self.config / "mailboxes/primary.toml"
        init_cli.initialize_workspace(self.root, portal_host_ip="192.0.2.10")
        self.env = self.root / ".env"

    def assert_proxy_pair(self, env, role, port):
        # Docker client defaults can fill in missing lowercase keys. urllib prefers them.
        for key in ("HTTP_PROXY", "HTTPS_PROXY"):
            self.assertEqual(env[key.lower()], env[key])
            self.assertTrue(env[key].startswith(f"http://{role}:"))
            self.assertTrue(env[key].endswith(f"@egress-proxy:{port}"))
        self.assertEqual(env["no_proxy"], env["NO_PROXY"])
        self.assertIn("egress-proxy", env["no_proxy"].split(","))

    def customize(self):
        second = self.first.with_name("second.toml")
        second.write_text(self.first.read_text().replace("DOKIMASIA_IMAP_PW_PRIMARY", "SECOND_PASSWORD")
                          .replace("OPENAI_API_KEY", "SECOND_CLOUD").replace("you@", "second@"))
        with self.instance.open("a") as out:
            out.write('\n[mailboxes.second]\naddress = "second@example.com"\nconfig = "/config/mailboxes/second.toml"\n')
        with self.env.open("a") as out:
            out.write("\nSECOND_PASSWORD=mail-marker\nSECOND_CLOUD=cloud-marker\nUNRELATED=private-marker\n")
        return second

    def test_managed_daemons_and_cards_enforce_runtime_credential_boundaries(self):
        services = {"primary": {}, "cards": {}, "attachment-extractor": {"network_mode": "none", "read_only": True}}
        for name, key in (("primary", "PGPASSWORD"), ("cards", "DOKIMASIA_WORKER_PGPASSWORD"),
                          ("cards", "DOKIMASIA_IMAP_PW_PRIMARY"), ("primary", "DOKIMASIA_CARDS_DSN")):
            with self.subTest(service=name, key=key):
                service = {"environment": {key: "synthetic"}}
                with self.assertRaisesRegex(ValueError, "unrelated or owner"):
                    service_env.validate_rendered(self.config, {"services": {**services, name: service}})

    def test_wizard_prepares_only_known_public_postgres_hooks(self):
        dest = self.root / "restrictive"
        hooks = dest / "deploy/initdb"
        hooks.mkdir(parents=True)
        for src in (ROOT / "deploy/initdb").glob("*.sql"):
            (hooks / src.name).write_bytes(src.read_bytes())
            (hooks / src.name).chmod(0o600)
        init_cli.initialize_workspace(dest)
        for name in ("01-dokimasia.sql", "02-dokimasia-schema.sql"):
            self.assertEqual((hooks / name).stat().st_mode & 0o777, 0o644)
        self.assertEqual((dest / ".env").stat().st_mode & 0o777, 0o600)

    def test_no_permission_changes_to_custom_or_linked_hooks(self):
        hooks = self.root / "deploy/initdb"
        hooks.mkdir(parents=True)
        hook = hooks / "01-dokimasia.sql"
        hook.write_text("-- private customization")
        hook.chmod(0o600)
        service_env.prepare(self.config)
        self.assertEqual(hook.stat().st_mode & 0o777, 0o600)
        hook.unlink()
        other = self.root / "source"
        other.write_bytes((ROOT / "deploy/initdb" / hook.name).read_bytes())
        other.chmod(0o600)
        hook.symlink_to(other)
        with self.assertRaises((ValueError, OSError)):
            service_env.prepare(self.config)
        self.assertEqual(other.stat().st_mode & 0o777, 0o600)

    def test_existing_config_and_multiple_workers(self):
        second = self.customize()
        original = self.env.read_bytes()
        service_env.prepare(self.config)
        names = self.config / ".service-env/dokimasia"
        stamp = names.stat().st_mtime_ns
        service_env.prepare(self.config)
        self.assertEqual(stamp, names.stat().st_mtime_ns)
        self.assertEqual(self.env.read_bytes(), original)
        self.assertEqual(names.stat().st_mode & 0o777, 0o600)
        self.assertIn("SECOND_CLOUD", names.read_text().splitlines())
        self.assertNotIn("marker", names.read_text())
        env = dict.fromkeys(["SECOND_PASSWORD", "SECOND_CLOUD", "OPENAI_API_KEY",
                             "DOKIMASIA_IMAP_PW_PRIMARY", "DOKIMASIA_CARD_SECRET"], "marker")
        workers = runner.Runner([("primary", self.first), ("second", second)], instance_path=self.instance, env=env)
        for label, own, other in [("primary", "OPENAI_API_KEY", "SECOND_PASSWORD"),
                                  ("second", "SECOND_CLOUD", "DOKIMASIA_IMAP_PW_PRIMARY")]:
            child = workers.child_env(label)
            self.assertIn(own, child)
            self.assertIn("DOKIMASIA_CARD_SECRET", child)
            self.assertNotIn(other, child)

    def test_tactic_memory_deepinfra_fallback_preserved_until_dedicated_key_set(self):
        env_fallback = {
            "OPENAI_API_KEY": "openai-marker",
            "DOKIMASIA_IMAP_PW_PRIMARY": "imap-marker",
            "DEEPINFRA_API_KEY": "deepinfra-embed-marker",
        }
        workers_fb = runner.Runner([("primary", self.first)], instance_path=self.instance, env=env_fallback)
        self.assertEqual(workers_fb.child_env("primary").get("DEEPINFRA_API_KEY"), "deepinfra-embed-marker")

        env_dedicated = dict(env_fallback, DOKIMASIA_RELATION_LIVE_KEY="dedicated-embed-marker")
        workers_ded = runner.Runner([("primary", self.first)], instance_path=self.instance, env=env_dedicated)
        self.assertNotIn("DEEPINFRA_API_KEY", workers_ded.child_env("primary"))
        self.assertEqual(workers_ded.child_env("primary").get("DOKIMASIA_RELATION_LIVE_KEY"), "dedicated-embed-marker")

    def test_reject_ambiguous_names_before_replacing_lists(self):
        path = self.config / ".service-env/portal"
        old = path.read_bytes()
        self.instance.write_text(self.instance.read_text().replace("DOKIMASIA_PORTAL_PW_ADMIN", "PGPASSWORD"))
        with self.assertRaises(ValueError):
            service_env.prepare(self.config)
        self.assertEqual(old, path.read_bytes())

    def test_local_single_user_is_private(self):
        local = self.root / "local"
        init_cli.initialize_workspace(local, auth_mode="local_single_user")
        self.assertIn("DOKIMASIA_PORTAL_BIND=127.0.0.1", (local / ".env").read_text())
        self.assertEqual(len(service_env.load_instance(local / "config/instance.toml").portal.principals), 1)
        with self.assertRaises(ValueError):
            init_cli.initialize_workspace(self.root / "private", auth_mode="local_single_user",
                                          portal_host_ip="192.0.2.10")

    def test_updater_preflight_detects_stale_mapping_and_broad_overrides(self):
        config = {"services": {"dokimasia": {"environment": {
            "DOKIMASIA_IMAP_PW_PRIMARY": "marker", "OPENAI_API_KEY": "marker",
            "SECOND_PASSWORD": "marker", "SECOND_CLOUD": "marker",
        }}, "portal": {"environment": {
            "DOKIMASIA_CARD_SECRET": "marker", "DOKIMASIA_CARDS_PGPASSWORD": "marker",
            "DOKIMASIA_PORTAL_PW_ADMIN": "marker",
        }}}}
        service_env.validate_rendered(self.config, config)
        self.customize()
        with self.assertRaises(ValueError):
            service_env.validate_rendered(self.config, config)
        service_env.prepare(self.config)
        service_env.validate_rendered(self.config, config)
        config["services"]["portal"]["environment"]["SECOND_PASSWORD"] = "marker"
        with self.assertRaises(ValueError):
            service_env.validate_rendered(self.config, config)

    @unittest.skipUnless(os.environ.get("COMPOSE_CLI"), "set COMPOSE_CLI to run Compose config")
    def test_isolated_cutover_config(self):
        from dokimasia import compose_isolation

        self.customize()
        overlay = self.root / "isolated.yaml"
        compose_isolation.generate_isolated_overlay(self.config, output_path=overlay, env_file=self.env,
                                                    write_env=True)
        cmd = shlex.split(os.environ["COMPOSE_CLI"])
        result = subprocess.run([*cmd, "--env-file", str(self.env), "-f", "compose.yaml",
                                 "-f", str(overlay), "config", "--format", "json"], cwd=ROOT, timeout=30,
                                env={"PATH": os.environ["PATH"], "HOME": str(self.root),
                                     "DOKIMASIA_CONFIG_DIR": str(self.config),
                                     "DOKIMASIA_RELATION_LIVE_ENABLED": "1",
                                     "DOKIMASIA_RELATION_LIVE_KEY": "fixture",
                                     "DOKIMASIA_RELATION_LIVE_LIMIT_HOUR": "2"},
                                capture_output=True, check=True)
        doc = json.loads(result.stdout)
        service_env.validate_rendered(self.config, doc)
        services = doc["services"]
        self.assertNotIn("dokimasia", services)
        env = services["migrate"]["environment"]
        self.assertEqual(env["DOKIMASIA_VERIFY_MAILBOX_ROLES"], "1")
        self.assertEqual(env["DOKIMASIA_INSTANCE_CONFIG"], "/config/instance.toml")
        for label in ("primary", "second"):
            pw = env[service_env.mailbox_db_env_key(label)]
            self.assertTrue(pw)
            worker = services["dokimasia-" + label]["environment"]
            self.assert_proxy_pair(worker, "worker", 3128)
            self.assertEqual(worker["DOKIMASIA_WORKER_PGPASSWORD"], pw)
            self.assertEqual(worker["DOKIMASIA_RELATION_LIVE_KEY"], "fixture")
            self.assertEqual(worker["DOKIMASIA_RELATION_LIVE_LIMIT_HOUR"], "2")

    @unittest.skipUnless(os.environ.get("COMPOSE_CLI"), "set COMPOSE_CLI to run Compose config")
    def test_effective_compose_profiles_and_dedicated_portal_file(self):
        self.customize()
        service_env.prepare(self.config)
        for dedicated in (False, True):
            env = {"PATH": os.environ["PATH"], "HOME": str(self.root), "DOKIMASIA_CONFIG_DIR": str(self.config),
                   "DOKIMASIA_OCR_LANGS": "eng+nld", "DOKIMASIA_RELATION_LIVE_ENABLED": "1",
                   "DOKIMASIA_RELATION_LIVE_LIMIT_HOUR": "2", "DOKIMASIA_RELATION_LIVE_LIMIT_DAY": "6"}
            if dedicated:
                portal = self.root / ".env.portal"
                portal.write_text("DOKIMASIA_PORTAL_PW_ADMIN=dedicated-marker\n"
                                  "DOKIMASIA_CARDS_PGPASSWORD=cards-marker\nDOKIMASIA_CARD_SECRET=signing-marker\n")
                env["DOKIMASIA_PORTAL_ENV_FILE"] = str(portal)
            cmd = shlex.split(os.environ["COMPOSE_CLI"])
            result = subprocess.run([*cmd, "--env-file", str(self.env), "-f", "compose.yaml",
                                     "--profile", "attachments", "--profile", "operator",
                                     "config", "--format", "json"], cwd=ROOT, env=env,
                                    capture_output=True, check=True, timeout=30)
            doc = json.loads(result.stdout)
            service_env.validate_rendered(self.config, doc)
            services = doc["services"]
            for role, port in (("worker", 3128), ("ops", 3129), ("watchdog", 3130), ("admin", 3131)):
                service = "dokimasia" if role == "worker" else role
                self.assert_proxy_pair(services[service]["environment"], role, port)
            for key in ("DOKIMASIA_RELATION_LIVE_ENABLED", "DOKIMASIA_RELATION_LIVE_LIMIT_HOUR",
                        "DOKIMASIA_RELATION_LIVE_LIMIT_DAY"):
                self.assertEqual(services["dokimasia"]["environment"][key], env[key])
            for role, spec in services.items():
                values = spec.get("environment", {})
                self.assertNotIn("UNRELATED", values)
                if role == "dokimasia":
                    self.assertTrue(values.get("SECOND_CLOUD") == "cloud-marker")
                    self.assertTrue(values.get("SECOND_PASSWORD") == "mail-marker")
                elif role == "ops":
                    self.assertTrue(values.get("SECOND_CLOUD") == "cloud-marker")
                    self.assertNotIn("SECOND_PASSWORD", values)
                else:
                    self.assertNotIn("SECOND_PASSWORD", values)
                    self.assertNotIn("SECOND_CLOUD", values)
                if role != "portal":
                    self.assertNotIn("DOKIMASIA_PORTAL_PW_ADMIN", values)
            portal = services["portal"]
            self.assertEqual(portal["ports"][0]["host_ip"], "192.0.2.10")
            self.assertEqual(portal["ports"][0]["published"], "8793")
            self.assertTrue(portal["environment"]["DOKIMASIA_CARD_SECRET"])
            self.assertEqual(portal["environment"]["DOKIMASIA_PORTAL_PW_ADMIN"] == "dedicated-marker", dedicated)
            self.assertNotIn("PGPASSWORD", portal["environment"])
            self.assertEqual(services["attachment-extractor"]["environment"], {"DOKIMASIA_OCR_LANGS": "eng+nld"})
            for role in ("postgres", "migrate", "egress-proxy", "ops", "dokimasia", "attachment-extractor"):
                self.assertFalse(services[role].get("ports"))
            expected_nets = {
                "portal": {"db_portal_net", "status_net", "portal_ingress"},
                "ops": {"db_worker_net", "egress_net"},
                "dokimasia": {"db_worker_net", "egress_net"},
                "watchdog": {"db_worker_net", "egress_net"},
                "admin": {"egress_net"},
                "egress-proxy": {"egress_net", "worker_egress"},
            }
            for role in ("portal", "ops", "dokimasia"):
                mounts = {m["target"]: m for m in services[role]["volumes"]}
                self.assertTrue(mounts["/config/instance.toml"]["read_only"])
                self.assertNotIn("/config", mounts)
                if role in ("portal", "ops"):
                    self.assertNotIn("/config/mailboxes", mounts)
                else:
                    self.assertTrue(mounts["/config/mailboxes"]["read_only"])
                self.assertNotIn("/var/run/docker.sock", mounts)
                self.assertEqual(set(services[role]["networks"]), expected_nets[role])
            for role in ("watchdog", "admin", "egress-proxy"):
                self.assertEqual(set(services[role]["networks"]), expected_nets[role])
            for target in ("/state", "/state-ops", "/state-watchdog"):
                self.assertTrue(next(m for m in portal["volumes"] if m["target"] == target)["read_only"])
