"""Offline unit tests for fast disposable-PG test runner & release-train CLI."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name.removesuffix(".py").replace("-", "_"), ROOT / "scripts" / name)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


pg_runner = _load("test_disposable_pg.py")
train = _load("dokimasia-release-train.py")


class ReleaseToolingTests(unittest.TestCase):
    def test_disposable_pg_refuses_dokimasia_prefix_and_enables_fast_test_flags(self):
        with self.assertRaisesRegex(ValueError, "never start with 'dokimasia'"):
            pg_runner.build_docker_run_cmd("dokimasia-test-pg", Path("/tmp/sock"))

        cmd = pg_runner.build_docker_run_cmd("pg-disposable-123", Path("/tmp/sock"))
        self.assertIn("--network", cmd)
        self.assertEqual(cmd[cmd.index("--network") + 1], "none")
        self.assertIn("fsync=off", cmd)
        self.assertIn("synchronous_commit=off", cmd)
        self.assertIn("full_page_writes=off", cmd)

    def test_disposable_pg_parallel_scheduling_and_serial_role_isolation(self):
        self.assertEqual(pg_runner.default_jobs(1), 1)
        self.assertGreaterEqual(pg_runner.default_jobs(10), 1)
        self.assertTrue(pg_runner.is_serial_target("tests/test_v1_release_bootstrap_pg.py"))
        self.assertTrue(pg_runner.is_serial_target("tests.test_v1_release_bootstrap_pg"))
        self.assertFalse(pg_runner.is_serial_target("tests/test_decisions_pg.py"))
        self.assertEqual(pg_runner.target_to_unittest_name("tests/test_decisions_pg.py"), "tests.test_decisions_pg")
        self.assertEqual(pg_runner.target_to_unittest_name("tests.test_ops.OpsTest"), "tests.test_ops.OpsTest")

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            self.assertEqual(
                pg_runner.target_to_unittest_name(str(root / "tests/test_decisions_pg.py"), root=root),
                "tests.test_decisions_pg",
            )
            (root / "tests/test_tiny.py").write_text("import unittest\n", encoding="utf-8")
            (root / "tests/test_integrity.py").write_text("import unittest\n", encoding="utf-8")
            (root / "tests/test_pg_sample.py").write_text("class A(DecisionFixture): pass\n", encoding="utf-8")
            (root / "tests/test_v1_release_bootstrap_pg.py").write_text("import unittest\n", encoding="utf-8")
            parallel, serial = pg_runner.schedule_targets(
                [
                    "tests/test_tiny.py",
                    "tests/test_v1_release_bootstrap_pg.py",
                    "tests/test_pg_sample.py",
                    "tests/test_integrity.py",
                ],
                root=root,
            )
            self.assertEqual(serial, ["tests/test_v1_release_bootstrap_pg.py"])
            self.assertEqual(parallel[0], "tests/test_integrity.py")
            self.assertEqual(parallel[-1], "tests/test_tiny.py")

    def test_disposable_pg_coverage_markdown_formatter(self):
        report = {
            "files": {
                "dokimasia/low.py": {"summary": {"covered_lines": 1, "num_statements": 4}},
                "dokimasia/high.py": {"summary": {"covered_lines": 9, "num_statements": 10}},
                "scripts/tool.py": {"summary": {"covered_lines": 3, "num_statements": 6}},
                "dokimasia/empty.py": {"summary": {"covered_lines": 0, "num_statements": 0}},
            }
        }
        summary_line, body = pg_runner.format_coverage_markdown(
            report,
            total_tests=120,
            total_skipped=3,
        )
        self.assertIn("65.0%", summary_line)
        self.assertIn("65.0%", body)
        self.assertIn("dokimasia/", body)
        self.assertIn("scripts/", body)
        self.assertIn("71.4%", body)
        self.assertIn("50.0%", body)
        self.assertNotIn("dokimasia/empty.py", body)

        details_marker = "<details>"
        self.assertIn(details_marker, body)
        top_section, all_section = body.split(details_marker, 1)
        self.assertLess(top_section.find("dokimasia/low.py"), top_section.find("dokimasia/high.py"))

        low_pos = all_section.find("dokimasia/low.py")
        tool_pos = all_section.find("scripts/tool.py")
        high_pos = all_section.find("dokimasia/high.py")
        self.assertNotEqual(low_pos, -1)
        self.assertNotEqual(tool_pos, -1)
        self.assertNotEqual(high_pos, -1)
        self.assertLess(low_pos, tool_pos)
        self.assertLess(tool_pos, high_pos)

        empty_line, empty_body = pg_runner.format_coverage_markdown(
            {"files": {"dokimasia/empty.py": {"summary": {"covered_lines": 0, "num_statements": 0}}}}
        )
        self.assertIsInstance(empty_line, str)
        self.assertIsInstance(empty_body, str)
        self.assertTrue(empty_line)
        self.assertTrue(empty_body)

    def test_disposable_pg_normalize_cov_path(self):
        self.assertEqual(
            pg_runner._normalize_cov_path("/home/runner/work/dokimasia/dokimasia/scripts/oss_privacy_audit.py"),
            "scripts/oss_privacy_audit.py",
        )
        self.assertEqual(
            pg_runner._normalize_cov_path("/home/runner/work/dokimasia/dokimasia/dokimasia/policy.py"),
            "dokimasia/policy.py",
        )
        self.assertEqual(
            pg_runner._normalize_cov_path("/home/runner/work/scripts/dokimasia/dokimasia/policy.py"),
            "dokimasia/policy.py",
        )
        self.assertEqual(pg_runner._normalize_cov_path("scripts/tool.py"), "scripts/tool.py")
        self.assertEqual(pg_runner._normalize_cov_path("./dokimasia/policy.py"), "dokimasia/policy.py")
        self.assertEqual(pg_runner._normalize_cov_path(".hidden/foo.py"), ".hidden/foo.py")

    def test_release_train_default_tag_format(self):
        tag = train.default_tag("a6d72b65c5a07649c3e339bdb573c39fe352854e")
        self.assertRegex(tag, r"^dokimasia:deploy-\d{8}-a6d72b6$")

    def test_release_cli_skips_full_pg_suite_by_default_and_supports_run_tests_and_legacy_skip_tests(self):
        seen: list[bool] = []
        with mock.patch.object(train, "cmd_release", side_effect=lambda *a, **kw: seen.append(kw["run_tests"]) or 0):
            self.assertEqual(train.main(["release", "--branch", "origin/main"]), 0)
            self.assertEqual(train.main(["release", "--branch", "origin/main", "--skip-tests"]), 0)
            self.assertEqual(train.main(["release", "--branch", "dokimasia/local", "--run-tests"]), 0)
        self.assertEqual(seen, [False, False, True])

        with self.assertRaises(SystemExit):
            train.main(["release", "--branch", "origin/main", "--run-tests", "--skip-tests"])

    @mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"})
    def test_cmd_release_does_not_run_disposable_pg_by_default_but_still_builds_and_deploys(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            ext_tmp = repo / "ext-tmp"
            ext_tmp.mkdir()
            calls: list[list[str]] = []

            def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls.append(list(cmd))
                if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="a" * 40 + "\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run), \
                 mock.patch.object(train, "compute_archive_manifest") as archive_mock, \
                 mock.patch.object(train, "cmd_build", return_value={"sha": "b" * 40, "tag": "dokimasia:deploy-20261207-bbbbbbb"}) as build_mock, \
                 mock.patch.object(train, "compute_extractor_source_sha", return_value=("c" * 64, ext_tmp)), \
                 mock.patch.object(train, "_live_extractor_state", return_value=(False, "")), \
                 mock.patch.object(train, "cmd_proof", return_value=0), \
                 mock.patch.object(train.time, "sleep"):
                rc = train.cmd_release("origin/main", cwd=repo)

            self.assertEqual(rc, 0)
            archive_mock.assert_not_called()
            build_mock.assert_called_once_with("origin/main", tag=None, cwd=repo)
            self.assertFalse(any("test_disposable_pg.py" in " ".join(c) for c in calls))

    @mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"})
    def test_cmd_release_opt_in_run_tests_and_legacy_skip_tests_false_execute_disposable_pg(self):
        with self.assertRaisesRegex(ValueError, "both run_tests=True and skip_tests=True"):
            train.cmd_release("origin/main", run_tests=True, skip_tests=True)

        for kwargs in ({"run_tests": True}, {"skip_tests": False}):
            with self.subTest(kwargs=kwargs), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                test_tmp = repo / "test-archive"
                test_tmp.mkdir()
                calls: list[list[str]] = []

                def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                    calls.append(list(cmd))
                    if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
                    if cmd[:2] == ["git", "rev-parse"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="a" * 40 + "\n", stderr="")
                    if any("test_disposable_pg.py" in part for part in cmd):
                        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="failed")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(train, "_run", side_effect=fake_run), \
                     mock.patch.object(train, "compute_archive_manifest", return_value=("d" * 64, {}, test_tmp)), \
                     mock.patch.object(train, "cmd_build") as build_mock:
                    with self.assertRaisesRegex(RuntimeError, "disposable-PG test suite failed"):
                        train.cmd_release("dokimasia/local", cwd=repo, **kwargs)

                build_mock.assert_not_called()
                self.assertTrue(any("test_disposable_pg.py" in " ".join(c) for c in calls))

    def test_cmd_pull_verifies_labels_and_tags_locally_or_fails_closed(self):
        import json as _json
        sha = "1" * 40
        img_id = "sha256:" + "9" * 64
        margs = {
            "MANIFEST_SHA": "a" * 64,
            "MANIFEST_DAEMON": "b" * 64,
            "MANIFEST_PLUMBING": "c" * 64,
            "MANIFEST_HEALTH": "d" * 64,
            "MANIFEST_CARDS": "e" * 64,
            "MANIFEST_STATUS": "f" * 64,
            "MANIFEST_WATCHDOG": "0" * 64,
        }
        good_labels = {
            "org.opencontainers.image.revision": sha,
            "org.dokimasia.build.manifest_sha": margs["MANIFEST_SHA"],
            "org.dokimasia.manifest.daemon": margs["MANIFEST_DAEMON"],
            "org.dokimasia.manifest.plumbing": margs["MANIFEST_PLUMBING"],
            "org.dokimasia.manifest.health": margs["MANIFEST_HEALTH"],
            "org.dokimasia.manifest.cards": margs["MANIFEST_CARDS"],
            "org.dokimasia.manifest.status": margs["MANIFEST_STATUS"],
            "org.dokimasia.manifest.watchdog": margs["MANIFEST_WATCHDOG"],
        }
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "arch"
            arch.mkdir()
            extracted = Path(tmp) / "ext"
            extracted.mkdir()
            calls: list[list[str]] = []

            def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls.append(list(cmd))
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                if cmd[:3] == ["docker", "image", "inspect"]:
                    payload = [{"Id": img_id, "Config": {"Labels": good_labels}}]
                    return subprocess.CompletedProcess(cmd, 0, stdout=_json.dumps(payload), stderr="")
                if "readable" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="readable\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run), \
                 mock.patch.object(train, "compute_archive_manifest", return_value=(margs["MANIFEST_SHA"], margs, arch)), \
                 mock.patch.object(train, "_extract_image_app", return_value=extracted) as ext_mock, \
                 mock.patch.object(train, "_verify_extracted_app_contents") as host_verify_mock:
                info = train.cmd_pull("origin/main", tag="dokimasia:deploy-20261209-1111111", cwd=Path(tmp))

            self.assertEqual(info["sha"], sha)
            self.assertEqual(info["image_id"], img_id)
            self.assertEqual(info["tag"], "dokimasia:deploy-20261209-1111111")
            self.assertEqual(info["pulled_from"], f"ghcr.io/rvleij/dokimasia-attested:sha-{sha}")
            ext_mock.assert_called_once_with(img_id)
            host_verify_mock.assert_called_once()
            self.assertIn(["docker", "pull", f"ghcr.io/rvleij/dokimasia-attested:sha-{sha}"], calls)
            # Tag MUST pin immutable img_id, never mutable remote_ref
            self.assertIn(["docker", "tag", img_id, "dokimasia:deploy-20261209-1111111"], calls)
            run_cmds = [c for c in calls if c[:2] == ["docker", "run"]]
            self.assertEqual(len(run_cmds), 2)
            for rc in run_cmds:
                self.assertIn("--read-only", rc)
                self.assertIn("ALL", rc)
                self.assertIn("no-new-privileges:true", rc)
                self.assertIn(img_id, rc)

        # Fail closed when a manifest label mismatches (must never run `docker tag`)
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "arch"
            arch.mkdir()
            calls_bad: list[list[str]] = []
            bad_labels = dict(good_labels, **{"org.dokimasia.manifest.daemon": "x" * 64})

            def fake_run_bad(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls_bad.append(list(cmd))
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                if cmd[:3] == ["docker", "image", "inspect"]:
                    payload = [{"Id": img_id, "Config": {"Labels": bad_labels}}]
                    return subprocess.CompletedProcess(cmd, 0, stdout=_json.dumps(payload), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run_bad), \
                 mock.patch.object(train, "compute_archive_manifest", return_value=(margs["MANIFEST_SHA"], margs, arch)):
                with self.assertRaisesRegex(RuntimeError, "attested app image verification failed"):
                    train.cmd_pull("origin/main", cwd=Path(tmp))
            self.assertFalse(any(c[:2] == ["docker", "tag"] for c in calls_bad))

        # Fail closed on forged labels + tampered /app bytes BEFORE executing any code in pulled container
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "arch"
            arch.mkdir()
            extracted_bad = Path(tmp) / "ext_bad"
            extracted_bad.mkdir()
            calls_forged: list[list[str]] = []

            def fake_run_forged(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls_forged.append(list(cmd))
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                if cmd[:3] == ["docker", "image", "inspect"]:
                    payload = [{"Id": img_id, "Config": {"Labels": good_labels}}]
                    return subprocess.CompletedProcess(cmd, 0, stdout=_json.dumps(payload), stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run_forged), \
                 mock.patch.object(train, "compute_archive_manifest", return_value=(margs["MANIFEST_SHA"], margs, arch)), \
                 mock.patch.object(train, "_extract_image_app", return_value=extracted_bad), \
                 mock.patch.object(train, "_verify_extracted_app_contents", side_effect=RuntimeError("host-side /app content verification failed: component daemon SHA mismatch")):
                with self.assertRaisesRegex(RuntimeError, "host-side /app content verification failed"):
                    train.cmd_pull("origin/main", cwd=Path(tmp))
            self.assertFalse(any(c[:2] == ["docker", "run"] for c in calls_forged))
            self.assertFalse(any(c[:2] == ["docker", "tag"] for c in calls_forged))

    def test_cmd_pull_extractor_verifies_source_sha_revision_and_host_contents(self):
        import json as _json
        sha = "2" * 40
        ext_sha = "3" * 64
        ext_img_id = "sha256:" + "8" * 64
        with tempfile.TemporaryDirectory() as tmp:
            arch = Path(tmp) / "arch"
            arch.mkdir()
            extracted = Path(tmp) / "ext"
            extracted.mkdir()
            calls: list[list[str]] = []

            def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls.append(list(cmd))
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                if cmd[:3] == ["docker", "image", "inspect"]:
                    payload = [{
                        "Id": ext_img_id,
                        "Config": {"Labels": {
                            "org.dokimasia.extractor.source_sha": ext_sha,
                            "org.opencontainers.image.revision": sha,
                        }},
                    }]
                    return subprocess.CompletedProcess(cmd, 0, stdout=_json.dumps(payload), stderr="")
                if "extractor_ok" in " ".join(cmd):
                    return subprocess.CompletedProcess(cmd, 0, stdout="extractor_ok\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run), \
                 mock.patch.object(train, "compute_extractor_source_sha", return_value=(ext_sha, arch)), \
                 mock.patch.object(train, "_extract_image_app", return_value=extracted) as ext_mock, \
                 mock.patch.object(train, "_verify_extracted_extractor_contents") as host_verify_mock:
                info = train.cmd_pull_extractor("origin/main", tag="dokimasia:extractor-20261209-3333333", cwd=Path(tmp))

            self.assertEqual(info["extractor_source_sha"], ext_sha)
            self.assertEqual(info["image_id"], ext_img_id)
            self.assertEqual(info["pulled_from"], f"ghcr.io/rvleij/dokimasia-extractor-attested:sha-{sha}")
            ext_mock.assert_called_once_with(ext_img_id)
            host_verify_mock.assert_called_once()
            self.assertIn(["docker", "tag", ext_img_id, "dokimasia:extractor-20261209-3333333"], calls)

        # Real host-side extractor content check detects 1-byte tampering
        from dokimasia.integrity import EXTRACTOR_FILES, file_manifest, manifest_sha
        real_ext_sha = manifest_sha(file_manifest(ROOT, EXTRACTOR_FILES))
        train._verify_extracted_extractor_contents(ROOT, real_ext_sha, archive_dir=ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            tampered = Path(tmp)
            (tampered / "dokimasia").mkdir()
            for rel in EXTRACTOR_FILES:
                data = (ROOT / rel).read_bytes()
                if rel == "dokimasia/bills.py":
                    data += b"\n# backdoor\n"
                (tampered / rel).write_bytes(data)
            with self.assertRaisesRegex(RuntimeError, "host-side extractor content verification failed"):
                train._verify_extracted_extractor_contents(tampered, real_ext_sha, archive_dir=ROOT)

    def test_verify_extracted_app_contents_accepts_clean_tree_and_fails_closed_on_tampering(self):
        import json as _json
        import os as _os
        import shutil as _shutil
        from dokimasia.integrity import COMPONENTS, build_manifest, manifest_sha

        bundle = build_manifest(ROOT)
        margs = {
            "MANIFEST_SHA": manifest_sha(bundle),
            **{
                f"MANIFEST_{comp.upper()}": bundle["components"][comp]["sha"]
                for comp in ("daemon", "plumbing", "health", "cards", "status", "watchdog")
            },
        }
        all_files = sorted({rel for comp in COMPONENTS.values() for rel in comp["files"]})

        with tempfile.TemporaryDirectory() as tmp:
            extracted = Path(tmp) / "app"
            for rel in all_files:
                dst = extracted / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                _shutil.copyfile(ROOT / rel, dst)

            bm = extracted / "build-manifest.json"
            bm.write_text(_json.dumps(bundle), encoding="utf-8")
            _os.chmod(bm, 0o444)

            # 1. Clean extracted /app tree + 0o444 build-manifest.json passes end-to-end
            train._verify_extracted_app_contents(extracted, margs, archive_dir=ROOT)

            # 2. Per-component SHA mismatch fails closed inside the `for comp` loop
            bad_comp_margs = dict(margs, MANIFEST_DAEMON="0" * 64)
            with self.assertRaisesRegex(RuntimeError, "component daemon SHA mismatch"):
                train._verify_extracted_app_contents(extracted, bad_comp_margs, archive_dir=ROOT)

            # 3. 1-byte tamper of an attested file fails closed
            target = extracted / "dokimasia/actions.py"
            orig_bytes = target.read_bytes()
            try:
                target.write_bytes(orig_bytes + b"\n# tamper\n")
                with self.assertRaisesRegex(RuntimeError, "extracted /app manifest SHA mismatch"):
                    train._verify_extracted_app_contents(extracted, margs, archive_dir=ROOT)
            finally:
                target.write_bytes(orig_bytes)

            # 4. Non-0o444 mode on build-manifest.json fails closed
            _os.chmod(bm, 0o644)
            with self.assertRaisesRegex(RuntimeError, "build-manifest.json mode"):
                train._verify_extracted_app_contents(extracted, margs, archive_dir=ROOT)

            # 5. Stale/mismatched (but structurally valid) baked build-manifest.json fails closed
            tampered_bundle = _json.loads(_json.dumps(bundle))
            tampered_bundle["components"]["daemon"]["files"]["dokimasia/actions.py"] = "f" * 64
            tampered_bundle["components"]["daemon"]["sha"] = manifest_sha(
                tampered_bundle["components"]["daemon"]["files"]
            )
            bm.write_text(_json.dumps(tampered_bundle), encoding="utf-8")
            _os.chmod(bm, 0o444)
            with self.assertRaisesRegex(RuntimeError, "baked build-manifest.json SHA mismatch"):
                train._verify_extracted_app_contents(extracted, margs, archive_dir=ROOT)

            # 6. Symlinked build-manifest.json fails closed
            real_target = Path(tmp) / "real-manifest.json"
            real_target.write_text(_json.dumps(bundle), encoding="utf-8")
            _os.chmod(real_target, 0o444)
            bm.unlink()
            bm.symlink_to(real_target)
            with self.assertRaisesRegex(RuntimeError, "build-manifest.json is not a regular file"):
                train._verify_extracted_app_contents(extracted, margs, archive_dir=ROOT)

    @mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"})
    def test_cmd_release_pull_image_uses_cmd_pull_and_cmd_pull_extractor(self):
        with self.assertRaisesRegex(ValueError, "require --pull-image"):
            train.cmd_release("origin/main", image_ref="ghcr.io/rvleij/dokimasia-attested:latest")

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            ext_tmp = repo / "ext-tmp"
            ext_tmp.mkdir()

            def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                if cmd[:3] == ["git", "rev-parse", "--abbrev-ref"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="a" * 40 + "\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

            with mock.patch.object(train, "_run", side_effect=fake_run), \
                 mock.patch.object(train, "cmd_build") as build_mock, \
                 mock.patch.object(train, "cmd_build_extractor") as build_ext_mock, \
                 mock.patch.object(train, "cmd_pull", return_value={"sha": "b" * 40, "tag": "dokimasia:deploy-20261209-bbbbbbb"}) as pull_mock, \
                 mock.patch.object(train, "cmd_pull_extractor", return_value={"sha": "b" * 40, "tag": "dokimasia:extractor-20261209-ccccccc"}) as pull_ext_mock, \
                 mock.patch.object(train, "compute_extractor_source_sha", return_value=("c" * 64, ext_tmp)), \
                 mock.patch.object(train, "_live_extractor_state", return_value=(True, "d" * 64)), \
                 mock.patch.object(train, "cmd_proof", return_value=0), \
                 mock.patch.object(train.time, "sleep"):
                rc = train.cmd_release("origin/main", pull_image=True, cwd=repo)

            self.assertEqual(rc, 0)
            build_mock.assert_not_called()
            build_ext_mock.assert_not_called()
            pull_mock.assert_called_once()
            pull_ext_mock.assert_called_once()

    def test_cmd_proof_uses_operator_postgres_readonly_and_ops_instance_only(self):
        import io
        import json as _json

        sha = "a" * 40
        msha = "b" * 64
        calls: list[list[str]] = []

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            cfg = Path(tmp) / "cfg"
            arch_tmp = Path(tmp) / "arch"
            root.mkdir()
            cfg.mkdir()
            arch_tmp.mkdir()
            dep_json = cfg / "deployed.json"
            dep_json.write_text(
                _json.dumps({
                    "tag": "dokimasia:deploy-20261229-aaaaaaa",
                    "commit": sha,
                    "previous_image_id": "sha256:" + "1" * 64,
                    "instance_config": "c" * 64,
                }),
                encoding="utf-8",
            )
            (cfg / "primary-pg.toml").write_text('mode = "move"\n', encoding="utf-8")

            def fake_run(cmd, *, cwd=train.ROOT, capture=False, check=True, env=None):
                calls.append(list(cmd))
                if cmd[:2] == ["git", "rev-parse"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                if cmd[:3] == ["docker", "inspect", "-f"]:
                    fmt = cmd[3]
                    if fmt == "{{.Id}}":
                        return subprocess.CompletedProcess(cmd, 0, stdout="sha256:" + "2" * 64 + "\n", stderr="")
                    if "image.revision" in fmt:
                        return subprocess.CompletedProcess(cmd, 0, stdout=sha + "\n", stderr="")
                    if "manifest_sha" in fmt:
                        return subprocess.CompletedProcess(cmd, 0, stdout=msha + "\n", stderr="")
                    if "StartedAt" in fmt:
                        return subprocess.CompletedProcess(cmd, 0, stdout="2026-12-29T12:00:00Z\n", stderr="")
                    if "RestartCount" in fmt:
                        return subprocess.CompletedProcess(cmd, 0, stdout="0\n", stderr="")
                if cmd[:2] == ["docker", "logs"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="INFO dokimasia: ok new=0\n", stderr="")
                if "verify" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout='{"failures": []}\n', stderr="")
                if "dokimasia.integrity" in cmd:
                    return subprocess.CompletedProcess(
                        cmd, 0, stdout=_json.dumps({"verdict": "ok", "units": {"ops": {"state": "ok"}}}), stderr=""
                    )
                if cmd[:3] == ["git", "ls-tree", "--name-only"]:
                    return subprocess.CompletedProcess(cmd, 0, stdout="deploy/sql/034-context-folders.sql\n", stderr="")
                if cmd[:3] == ["docker", "exec", "dokimasia-ops"]:
                    # Must NEVER attempt DB access or query schema_migration inside least-privilege ops (#261)
                    snippet = cmd[-1]
                    self.assertNotIn("psycopg2", snippet)
                    self.assertNotIn("schema_migration", snippet)
                    self.assertNotIn("resolve_dsn", snippet)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=_json.dumps({
                            "explicit_instance": True,
                            "instance_summary": {
                                "language": "nl",
                                "timezone": "Europe/Amsterdam",
                                "auth_mode": "totp",
                                "notify_backend": "matrix",
                                "mailboxes": ["primary"],
                            },
                        }),
                        stderr="",
                    )
                if cmd[:4] == ["docker", "exec", "dokimasia-postgres", "psql"]:
                    sql = cmd[-1]
                    self.assertIn("BEGIN READ ONLY;", sql)
                    self.assertIn("SET LOCAL statement_timeout=", sql)
                    self.assertIn("ROLLBACK;", sql)
                    self.assertIn("dokimasia.schema_migration", sql)
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=_json.dumps({
                            "migrations": [[1, "aaaaaaaaaa"], [34, "bbbbbbbbbb"]],
                            "regclass": {"dokimasia.public_threat_host": "dokimasia.public_threat_host"},
                            "counts": {"portal_mail_stream_verdicts": [["safe", 42]]},
                        }) + "\n",
                        stderr="",
                    )
                raise AssertionError(f"unexpected command: {cmd}")

            buf = io.StringIO()
            with mock.patch.object(train, "DEPLOYED_JSON", dep_json), \
                 mock.patch.object(train, "CONFIG_DIR", cfg), \
                 mock.patch.object(train, "_run", side_effect=fake_run), \
                 mock.patch.object(train, "compute_archive_manifest", return_value=(msha, {}, arch_tmp)), \
                 mock.patch.object(train, "_active_daemons", return_value=("primary",)), \
                 mock.patch("sys.stdout", buf):
                rc = train.cmd_proof(cwd=root)

        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("## Close-Out Proof", out)
        self.assertIn("explicit=`True`", out)
        self.assertIn("highest=`deploy/sql/034-context-folders.sql`", out)
        self.assertIn("applied=`[[1, 'aaaaaaaaaa'], [34, 'bbbbbbbbbb']]`", out)
        self.assertTrue(any(c[:4] == ["docker", "exec", "dokimasia-postgres", "psql"] for c in calls))
        self.assertTrue(any(c[:3] == ["docker", "exec", "dokimasia-ops"] for c in calls))


if __name__ == "__main__":
    unittest.main()
