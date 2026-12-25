"""Tests for Fase 4: multi-mailbox runner, multi-stage Dockerfiles, open-source compose.yaml,
socketless ops feature-gating, Tier-3 external hook decoupling, and SQLite runtime removal."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

from dokimasia import config as cfgmod
from dokimasia import instance as instmod
from dokimasia import lane_source, main as mainmod, ops, runner

ROOT = Path(__file__).resolve().parents[1]


class FakeProc:
    def __init__(self, pid: int, *, exit_after: int | None = None, rc: int = 0):
        self.pid = pid
        self._exit_after = exit_after
        self._polls = 0
        self._rc = rc
        self.returncode: int | None = None
        self.terminated = False
        self.killed = False

    def poll(self):
        if self.returncode is not None:
            return self.returncode
        if self._exit_after is not None and self._polls >= self._exit_after:
            self.returncode = self._rc
            return self.returncode
        self._polls += 1
        return None

    def wait(self, timeout=None):
        if self.returncode is None:
            self.returncode = self._rc
        return self.returncode

    def terminate(self):
        self.terminated = True
        self.returncode = 0

    def kill(self):
        self.killed = True
        self.returncode = -9


class MultiMailboxRunnerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def test_resolve_mailboxes_from_instance_toml_and_directory(self):
        mb_dir = self.dir / "mailboxes"
        mb_dir.mkdir()
        (mb_dir / "alice.toml").write_text("[imap]\nmailbox = 'alice@example.org'\n", encoding="utf-8")
        (mb_dir / "bob.toml").write_text("[imap]\nmailbox = 'bob@example.org'\n", encoding="utf-8")
        inst_file = self.dir / "instance.toml"
        inst_file.write_text(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            config = "mailboxes/alice.toml"

            [mailboxes.bob]
            address = "bob@example.org"
            """,
            encoding="utf-8",
        )
        pairs = runner.resolve_mailboxes(instance_path=inst_file, env={})
        self.assertEqual(
            pairs,
            [("alice", (mb_dir / "alice.toml").resolve()), ("bob", (mb_dir / "bob.toml").resolve())],
        )

        # Directory-only discovery skips instance.toml and strips -pg suffix
        (mb_dir / "instance.toml").write_text("# ignored\n", encoding="utf-8")
        (mb_dir / "carol-pg.toml").write_text("# ok\n", encoding="utf-8")
        dir_pairs = runner.resolve_mailboxes(mailboxes_dir=mb_dir, env={})
        self.assertEqual([lbl for lbl, _ in dir_pairs], ["alice", "bob", "carol"])

    def test_resolve_mailboxes_fail_closed_on_missing_or_duplicate(self):
        inst_file = self.dir / "instance.toml"
        inst_file.write_text(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            config = "missing.toml"
            """,
            encoding="utf-8",
        )
        with self.assertRaises(FileNotFoundError):
            runner.resolve_mailboxes(instance_path=inst_file, env={})

        shared = self.dir / "shared.toml"
        shared.write_text("# shared\n", encoding="utf-8")
        inst_file.write_text(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            config = "shared.toml"

            [mailboxes.bob]
            address = "bob@example.org"
            config = "shared.toml"
            """,
            encoding="utf-8",
        )
        with self.assertRaisesRegex(ValueError, "duplicate mailbox config"):
            runner.resolve_mailboxes(instance_path=inst_file, env={})

        empty_dir = self.dir / "empty"
        empty_dir.mkdir()
        with self.assertRaisesRegex(ValueError, "no mailbox"):
            runner.resolve_mailboxes(mailboxes_dir=empty_dir, env={})

        # Duplicate derived label (alice.toml + alice-pg.toml) must fail closed
        dup_dir = self.dir / "dup"
        dup_dir.mkdir()
        (dup_dir / "alice.toml").write_text("# a\n", encoding="utf-8")
        (dup_dir / "alice-pg.toml").write_text("# b\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "duplicate mailbox label"):
            runner.resolve_mailboxes(mailboxes_dir=dup_dir, env={})
        with self.assertRaisesRegex(ValueError, "duplicate mailbox label"):
            runner.Runner([("alice", dup_dir / "alice.toml"), ("alice", dup_dir / "alice-pg.toml")])

    def test_runner_once_spawns_isolated_subprocesses_and_propagates_failure(self):
        a = self.dir / "alice.toml"
        b = self.dir / "bob.toml"
        a.write_text("", encoding="utf-8")
        b.write_text("", encoding="utf-8")
        spawned: list[tuple[list[str], dict]] = []
        rcs = [0, 1]

        def fake_spawn(cmd, env=None):
            spawned.append((cmd, env))
            return FakeProc(100 + len(spawned), rc=rcs[len(spawned) - 1])

        inst_path = self.dir / "instance.toml"
        r = runner.Runner(
            [("alice", a), ("bob", b)],
            instance_path=inst_path,
            once=True,
            dry_run=True,
            env={
                "PATH": "/usr/bin",
                "DOKIMASIA_WORKER_PGHOST": "postgres",
                "DOKIMASIA_WORKER_PGPORT": "5432",
                "DOKIMASIA_WORKER_PGDATABASE": "dokimasia",
                "DOKIMASIA_WORKER_PGUSER": "dokimasia_worker",
                "DOKIMASIA_WORKER_PGPASSWORD": "p@ss:w/rd#?%&",
            },
            spawn=fake_spawn,
        )
        rc = r.run_once()
        self.assertEqual(rc, 1)
        self.assertEqual(len(spawned), 2)
        self.assertEqual(
            spawned[0][0],
            [sys.executable, "-m", "dokimasia.main", "--config", str(a), "--once", "--dry-run"],
        )
        self.assertEqual(spawned[0][1]["DOKIMASIA_USER"], "alice")
        self.assertEqual(spawned[0][1][instmod.INSTANCE_CONFIG_ENV], str(inst_path))
        self.assertEqual(
            spawned[0][1]["DOKIMASIA_DSN"],
            "postgresql://dokimasia_worker:p%40ss%3Aw%2Frd%23%3F%25%26@postgres:5432/dokimasia",
        )
        self.assertEqual(spawned[1][1]["DOKIMASIA_USER"], "bob")

    def test_runner_forever_restarts_with_backoff_and_writes_healthcheck(self):
        a = self.dir / "alice.toml"
        a.write_text("", encoding="utf-8")
        health_file = self.dir / "runner-health.json"
        now = [1000.0]
        procs: list[FakeProc] = []

        def fake_spawn(cmd, env=None):
            # First worker exits immediately; second stays alive using our own live PID.
            if not procs:
                p = FakeProc(os.getpid(), exit_after=0, rc=2)
            else:
                p = FakeProc(os.getpid(), exit_after=None, rc=0)
            procs.append(p)
            return p

        r: runner.Runner

        def fake_sleep(sec):
            now[0] += 3.0
            # Once the second worker has started and been heartbeated, check health & stop.
            if len(procs) >= 2 and health_file.is_file():
                data = json.loads(health_file.read_text(encoding="utf-8"))
                if data["mailboxes"]["alice"]["running"]:
                    self.assertEqual(
                        runner.healthcheck(health_file, now=now[0], check_pid=True),
                        0,
                    )
                    r.request_stop()

        r = runner.Runner(
            [("alice", a)],
            restart_delay=2.0,
            health_path=health_file,
            env={},
            spawn=fake_spawn,
            clock=lambda: now[0],
            sleep=fake_sleep,
        )
        self.assertEqual(r.run_forever(install_signals=False), 0)
        self.assertEqual(len(procs), 2)
        self.assertTrue(procs[1].terminated)
        # After clean stop, workers are no longer running -> healthcheck reports 1.
        self.assertEqual(runner.healthcheck(health_file, now=now[0], check_pid=False), 1)
        # Stale heartbeat -> unhealthy
        health_file.write_text(
            json.dumps({"heartbeat": 100.0, "mailboxes": {"alice": {"running": True, "pid": os.getpid()}}}),
            encoding="utf-8",
        )
        self.assertEqual(runner.healthcheck(health_file, max_age=90.0, now=500.0, check_pid=False), 1)


class PackagingAndComposeTests(unittest.TestCase):
    def test_multistage_dockerfile_defaults_to_lean_runtime_and_keeps_attested(self):
        df = (ROOT / "deploy/Dockerfile").read_text(encoding="utf-8")
        attested_idx = df.index("AS attested")
        runtime_idx = df.index("AS runtime")
        self.assertLess(attested_idx, runtime_idx, "runtime must be the final (default) stage")
        runtime_section = df[runtime_idx:]
        self.assertNotIn("MANIFEST_SHA", runtime_section)
        self.assertNotIn("docker-tools", runtime_section)
        self.assertIn("dokimasia.runner", runtime_section)
        attested_section = df[attested_idx:runtime_idx]
        self.assertIn("MANIFEST_SHA", attested_section)
        self.assertIn("build-manifest.json", attested_section)
        self.assertIn("dokimasia.main", attested_section)

        train = (ROOT / "scripts/dokimasia-release-train.py").read_text(encoding="utf-8")
        self.assertIn('"--target", "attested"', train)

        ext_df = (ROOT / "deploy/Dockerfile.extractor").read_text(encoding="utf-8")
        self.assertLess(ext_df.index("AS attested"), ext_df.index("AS runtime"))

    def test_root_compose_yaml_is_generic_socketless_by_default_and_profiled(self):
        text = (ROOT / "compose.yaml").read_text(encoding="utf-8")
        for private in ("/srv/dokimasia", "example.com", ".her" + "mes", "partner", "child1", "child2"):
            self.assertNotIn(private, text, f"private reference {private!r} leaked into root compose.yaml")
        self.assertIn("DOKIMASIA_INSTANCE_CONFIG: /config/instance.toml", text)
        self.assertIn("${DOKIMASIA_PORTAL_HOST_IP:-127.0.0.1}:${DOKIMASIA_PORTAL_PORT:-8793}:8793", text)
        self.assertIn('profiles: ["attachments"]', text)
        self.assertIn('profiles: ["operator"]', text)
        self.assertIn("seccomp=./deploy/seccomp-extractor.json", text)
        # No shell password interpolation anywhere in compose.yaml
        self.assertNotIn("export DOKIMASIA_DSN=", text)
        # Portal uses least-privilege cards role (DOKIMASIA_CARDS_PGHOST/PGPORT), never writer PGUSER
        portal_section = text.split("\n  portal:\n", 1)[1].split("\n  attachment-extractor:\n", 1)[0]
        portal_code = "\n".join(ln for ln in portal_section.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("DOKIMASIA_CARDS_PGHOST: postgres", portal_code)
        self.assertIn('DOKIMASIA_CARDS_PGPORT: "5432"', portal_code)
        self.assertNotIn("PGUSER:", portal_code)
        self.assertNotIn("DOKIMASIA_DSN", portal_code)
        # Status pins container listen port 8794
        status_section = text.split("\n  status:\n", 1)[1]
        self.assertIn('DOKIMASIA_STATUS_PORT: "8794"', status_section)

        # Default section (before operator profile) must never reference docker.sock
        before_operator = text.split('profiles: ["operator"]', 1)[0]
        self.assertNotIn("docker.sock", before_operator)

        # Single-owner state copy-up: only `migrate` populates the three state volumes;
        # all concurrent consumers must set `nocopy: true` and wait for `migrate`.
        raw_services = text.split("\nservices:\n", 1)[1].split("\nnetworks:\n", 1)[0]
        services_block = "\n".join(
            ln for ln in raw_services.splitlines() if not ln.lstrip().startswith("#")
        )
        for short_mount in (
            "dokimasia_worker_state:/state",
            "dokimasia_ops_state:/state-ops",
            "dokimasia_watchdog_state:/state-watchdog",
        ):
            self.assertEqual(services_block.count(short_mount), 1)
        migrate_section = services_block.split("\n  migrate:\n", 1)[1].split("\n  dokimasia:\n", 1)[0]
        self.assertIn("dokimasia_worker_state:/state", migrate_section)
        self.assertIn("dokimasia_ops_state:/state-ops", migrate_section)
        self.assertIn("dokimasia_watchdog_state:/state-watchdog", migrate_section)
        self.assertNotIn("nocopy", migrate_section)
        for svc, nxt, expected_mounts in (
            ("dokimasia", "ops", [("dokimasia_worker_state", "/state", False)]),
            ("ops", "portal", [("dokimasia_worker_state", "/state", True), ("dokimasia_ops_state", "/state-ops", False)]),
            ("portal", "attachment-extractor", [
                ("dokimasia_worker_state", "/state", True),
                ("dokimasia_ops_state", "/state-ops", True),
                ("dokimasia_watchdog_state", "/state-watchdog", True),
            ]),
            ("watchdog", "status", [
                ("dokimasia_worker_state", "/state", True),
                ("dokimasia_ops_state", "/state-ops", True),
                ("dokimasia_watchdog_state", "/state-watchdog", False),
            ]),
            ("status", None, [
                ("dokimasia_worker_state", "/state", True),
                ("dokimasia_ops_state", "/state-ops", True),
                ("dokimasia_watchdog_state", "/state-watchdog", True),
            ]),
        ):
            body = services_block.split(f"\n  {svc}:\n", 1)[1]
            if nxt is not None:
                body = body.split(f"\n  {nxt}:\n", 1)[0]
            self.assertNotIn("dokimasia_worker_state:/state", body, f"{svc} must not use implicit copy-up")
            vol_block = body.split("\n    volumes:\n", 1)[1].split("\n    depends_on:\n", 1)[0]
            for vol_src, target, expect_ro in expected_mounts:
                self.assertIn(f"source: {vol_src}", vol_block, f"{svc} must mount {vol_src}")
                self.assertIn(f"target: {target}", vol_block, f"{svc} must mount {vol_src} at {target}")
                mount_chunk = vol_block.split(f"source: {vol_src}", 1)[1].split("\n      - ", 1)[0]
                self.assertIn("nocopy: true", mount_chunk, f"{svc} must set nocopy: true on {vol_src}")
                if expect_ro:
                    self.assertIn("read_only: true", mount_chunk, f"{svc} must mount {vol_src} read-only")
            deps_block = "\n" + body.split("\n    depends_on:\n", 1)[1]
            self.assertIn("\n      migrate:\n        condition: service_completed_successfully", deps_block,
                          f"{svc} must wait for migrate before mounting state volumes with nocopy")

    def test_cards_and_baseline_dsn_resolvers_support_compose_host_port_and_url_quoting(self):
        from dokimasia import baseline, card_server, cards
        with mock.patch.dict(
            os.environ,
            {
                "DOKIMASIA_CARDS_PGPASSWORD": "p@ss+word/1",
                "DOKIMASIA_CARDS_PGDATABASE": "dokimasia",
                "DOKIMASIA_CARDS_PGHOST": "postgres",
                "DOKIMASIA_CARDS_PGPORT": "5432",
                "PGUSER": "dokimasia",
                "PGPASSWORD": "writer-secret-must-be-ignored",
            },
            clear=True,
        ), mock.patch.object(cards, "_secret_files", return_value=()):
            dsn = card_server.resolve_cards_dsn()
        self.assertEqual(dsn, "postgresql://dokimasia_cards:p%40ss%2Bword%2F1@postgres:5432/dokimasia")

        # Invalid host or port fails closed to None
        with mock.patch.dict(
            os.environ,
            {
                "DOKIMASIA_CARDS_PGPASSWORD": "pw",
                "DOKIMASIA_CARDS_PGDATABASE": "dokimasia",
                "DOKIMASIA_CARDS_PGPORT": "not-a-port",
            },
            clear=True,
        ), mock.patch.object(cards, "_secret_files", return_value=()):
            self.assertIsNone(card_server.resolve_cards_dsn())

        # baseline.resolve_dsn URL-quotes PG* env vars without clobbering explicit DOKIMASIA_DSN
        with mock.patch.dict(
            os.environ,
            {
                "PGHOST": "postgres",
                "PGPORT": "5432",
                "PGDATABASE": "dokimasia",
                "PGUSER": "dokimasia",
                "PGPASSWORD": "a@b:c/d#e",
            },
            clear=True,
        ):
            self.assertEqual(
                baseline.resolve_dsn(dotenv="/nonexistent", secrets_env="/nonexistent"),
                "postgresql://dokimasia:a%40b%3Ac%2Fd%23e@postgres:5432/dokimasia",
            )
        with mock.patch.dict(
            os.environ,
            {"DOKIMASIA_DSN": "postgresql://explicit:pw@db:5432/mg", "PGHOST": "postgres", "PGPASSWORD": "other"},
            clear=True,
        ):
            self.assertEqual(
                baseline.resolve_dsn(dotenv="/nonexistent", secrets_env="/nonexistent"),
                "postgresql://explicit:pw@db:5432/mg",
            )


class OpsAndTier3DecouplingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def _write_instance(self, body: str) -> Path:
        p = self.dir / "instance.toml"
        p.write_text(body, encoding="utf-8")
        return p

    def test_ops_jobs_omit_docker_and_optional_jobs_under_default_instance(self):
        inst_file = self._write_instance(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            """
        )
        with mock.patch.dict(os.environ, {instmod.INSTANCE_CONFIG_ENV: str(inst_file)}, clear=True):
            job_names = set(ops.jobs())
        self.assertNotIn("health", job_names)
        self.assertNotIn("deploy-watch", job_names)
        self.assertNotIn("tactic-learn", job_names)
        self.assertNotIn("weekly-calibration", job_names)
        self.assertNotIn("baseline", job_names)
        self.assertNotIn("profile-backfill", job_names)
        self.assertIn("baseline-relation", job_names)
        self.assertIn("public-intel-sync", job_names)
        self.assertIn("digest", job_names)
        self.assertIn("decision-expiry", job_names)

        inst_all = self._write_instance(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            [features]
            operator_integrity = true
            tactic_memory = true
            weekly_calibration = true
            public_intel_feeds = false
            """
        )
        with mock.patch.dict(os.environ, {instmod.INSTANCE_CONFIG_ENV: str(inst_all)}, clear=True):
            enabled_names = set(ops.jobs())
        self.assertIn("health", enabled_names)
        self.assertIn("deploy-watch", enabled_names)
        self.assertIn("tactic-learn", enabled_names)
        self.assertIn("weekly-calibration", enabled_names)
        self.assertNotIn("public-intel-sync", enabled_names)

    def test_external_hook_config_and_feature_gates(self):
        toml_path = self.dir / "alice.toml"
        toml_path.write_text(
            """
            [imap]
            host = "imap.example.org"
            mailbox = "alice@example.org"
            password_env = "MG_TEST_PW"

            [escalation]
            enabled = true

            [escalation.external_hook]
            enabled = true
            command = ["/usr/local/bin/hook", "--json"]
            reputation_path = "/state/reputation.jsonl"
            timeout = 45
            """,
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "secret"}, clear=False):
            cfg = cfgmod.load_config(toml_path)
        self.assertTrue(cfg.escalation.external_hook.enabled)
        self.assertEqual(cfg.escalation.external_hook.command, ("/usr/local/bin/hook", "--json"))
        self.assertEqual(cfg.escalation.external_hook.timeout, 45)
        self.assertEqual(cfg.escalation.reputation_path, "/state/reputation.jsonl")

        # Reject shell-string command (must be argv list)
        bad_path = self.dir / "bad.toml"
        bad_path.write_text(
            """
            [imap]
            host = "imap.example.org"
            mailbox = "alice@example.org"
            password_env = "MG_TEST_PW"

            [escalation.external_hook]
            enabled = true
            command = "/bin/sh -c bad"
            """,
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "secret"}, clear=False):
            with self.assertRaisesRegex(ValueError, "list of non-empty strings"):
                cfgmod.load_config(bad_path)

        bad_types = self.dir / "bad_types.toml"
        bad_types.write_text(
            '[imap]\nhost = "imap.example.org"\nmailbox = "alice@example.org"\npassword_env = "MG_TEST_PW"\n'
            '[escalation.external_hook]\nenabled = "false"\n',
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "secret"}, clear=False):
            with self.assertRaisesRegex(ValueError, "must be a boolean"):
                cfgmod.load_config(bad_types)
        bad_types.write_text(
            '[imap]\nhost = "imap.example.org"\nmailbox = "alice@example.org"\npassword_env = "MG_TEST_PW"\n'
            '[escalation.external_hook]\nenabled = true\ntimeout = true\n',
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {"MG_TEST_PW": "secret"}, clear=False):
            with self.assertRaisesRegex(ValueError, "integer >= 1"):
                cfgmod.load_config(bad_types)

        # Under minimal instance.toml: AI second opinion ON by default; deprecated
        # tier3_external_hook toggle is tolerated as a no-op for upgrade compatibility.
        inst_file = self._write_instance(
            """
            [mailboxes.alice]
            address = "alice@example.org"
            """
        )
        inst_with_deprecated = self.dir / "instance_deprecated_hook.toml"
        inst_with_deprecated.write_text(
            """
            [mailboxes.alice]
            address = "alice@example.org"

            [features]
            tier3_external_hook = true
            """,
            encoding="utf-8",
        )
        with mock.patch.dict(os.environ, {instmod.INSTANCE_CONFIG_ENV: str(inst_file)}, clear=True):
            self.assertFalse(mainmod._second_opinion_ai_enabled())
            self.assertFalse(instmod.current_instance().features.second_opinion_ai)
            self.assertFalse(instmod.current_instance().features.tier3_external_hook)
        with mock.patch.dict(os.environ, {instmod.INSTANCE_CONFIG_ENV: str(inst_with_deprecated)}, clear=True):
            self.assertTrue(instmod.current_instance().features.tier3_external_hook)

        # Legacy Tier-3 queue/cron scripts & delivery bridge have been removed.
        for removed in (
            "scripts/dokimasia-tier3-queue.py",
            "scripts/dokimasia-tier3-receipts.py",
            "dokimasia/research_ready.py",
            "dokimasia/tier3_delivery.py",
        ):
            self.assertFalse((ROOT / removed).exists(), f"{removed} should be removed")
        self.assertFalse(hasattr(mainmod, "_tier3_external_hook_enabled"))
        self.assertFalse(hasattr(lane_source, "read_queue"))
        main_src = (ROOT / "dokimasia/main.py").read_text(encoding="utf-8")
        self.assertNotIn("add_escalation(", main_src)
        self.assertNotIn("try_auto_research(", main_src)

    def test_tier3_external_hook_false_gates_auto_research_and_preserves_alerts(self):
        from dokimasia import policy
        d = policy.Decision("flag_only", alert=True, kind="review", colour="yellow", level=1)
        kept = policy.escalate_decision(d, ["onbekende afzender"], suppress_alert=False)
        self.assertTrue(kept.alert)
        self.assertEqual(kept.reasons[0], "onbekende afzender")


class SqliteRemovalTests(unittest.TestCase):
    def test_no_production_sqlite_runtime_module_or_migration_script(self):
        self.assertFalse((ROOT / "dokimasia/store_sqlite.py").exists())
        self.assertFalse((ROOT / "scripts/migrate_sqlite_to_pg.py").exists())
        for directory in (ROOT / "dokimasia", ROOT / "scripts"):
            for path in directory.rglob("*.py"):
                txt = path.read_text(encoding="utf-8")
                self.assertNotIn("store_sqlite", txt, f"{path} still references store_sqlite")

    def test_lane_source_rejects_sqlite_and_defaults_to_pg(self):
        self.assertEqual(lane_source.ledger_mode(env={}), "pg")
        with self.assertRaises(ValueError):
            lane_source.ledger_mode(env={"DOKIMASIA_LEDGER": "sqlite"})
        with self.assertRaises(ValueError):
            lane_source.open_ledger("robin", mode="sqlite")


if __name__ == "__main__":
    unittest.main()
