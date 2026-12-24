"""Fase 6 tests: AGPL-3.0 LICENSE, pyproject.toml, example configs, CI workflow,
and automated open-source privacy/secrets audit.
"""
from __future__ import annotations

import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from dokimasia import config as cfg_mod, instance
import oss_privacy_audit


class PackagingAndExamplesTests(unittest.TestCase):
    def test_license_is_gnu_agpl_v3(self):
        text = (ROOT / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", text)
        self.assertIn("Version 3, 19 November 2007", text)
        self.assertGreater(len(text.splitlines()), 600)

    def test_pyproject_toml_valid_and_agpl(self):
        import dokimasia
        data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        proj = data["project"]
        self.assertEqual(proj["name"], "dokimasia")
        self.assertEqual(proj["version"], dokimasia.__version__)
        self.assertRegex(proj["version"], r"^\d+\.\d+\.\d+(?:\.\d+)?$")
        self.assertEqual(proj["license"]["text"], "AGPL-3.0-or-later")
        self.assertIn("psycopg2-binary>=2.9.13", proj["dependencies"])
        self.assertIn("pymupdf-lite==2.2", proj["optional-dependencies"]["extractor"])
        self.assertIn("dokimasia-runner", proj["scripts"])
        self.assertTrue(data["tool"]["ruff"]["lint"]["select"])
        self.assertTrue(data["tool"]["coverage"]["run"]["source"])

    def test_example_instance_toml_loads_cleanly(self):
        inst = instance.load_instance(ROOT / "config/instance.example.toml")
        self.assertEqual(inst.instance.language, "en")
        self.assertEqual(inst.instance.timezone, "UTC")
        self.assertIn("primary", inst.mailboxes)
        self.assertEqual(inst.portal.auth_mode, "basic_session")
        self.assertEqual(inst.notifications.backend, "none")

    def test_example_mailbox_toml_loads_cleanly(self):
        with mock.patch.dict(os.environ, {"DOKIMASIA_IMAP_PW_PRIMARY": "test-app-password"}):
            cfg = cfg_mod.load_config(ROOT / "config/mailbox.example.toml")
        self.assertEqual(cfg.imap.host, "imap.example.com")
        self.assertEqual(cfg.imap.port, 993)
        self.assertEqual(cfg.imap.password, "test-app-password")
        self.assertEqual(cfg.actions.mode, "dark")
        self.assertEqual(cfg.folders.review, "AI Quarantine")
        self.assertEqual(cfg.db.dsn_env, "DOKIMASIA_DSN")
        self.assertEqual(cfg.db.health_path, "/state/primary.health")

    def test_env_example_and_security_and_ci_present(self):
        env_text = (ROOT / ".env.example").read_text(encoding="utf-8")
        for key in (
            "POSTGRES_PASSWORD=",
            "PGPASSWORD=",
            "DOKIMASIA_CARDS_PGPASSWORD=",
            "DOKIMASIA_CARD_SECRET=",
            "DOKIMASIA_PORTAL_PW_ADMIN=",
            "OPENAI_API_KEY=",
            "DOKIMASIA_IMAP_PW_PRIMARY=",
        ):
            self.assertIn(key, env_text)

        sec_text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
        self.assertIn("BODY.PEEK[]", sec_text)
        self.assertIn("dokimasia_cards", sec_text)

        import re
        ci_text = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("scripts/oss_privacy_audit.py", ci_text)
        self.assertIn("scripts/test_disposable_pg.py", ci_text)
        self.assertIn("target: runtime", ci_text)
        self.assertIn("target: attested", ci_text)
        self.assertIn("push: false", ci_text)
        self.assertIn("actions/cache@", ci_text)
        self.assertIn("tests/test_release_image_contract.py", ci_text)
        ci_code = "\n".join(ln for ln in ci_text.splitlines() if not ln.lstrip().startswith("#"))
        self.assertNotIn("pull_request_target", ci_code)
        self.assertNotIn("paths-ignore", ci_code)
        self.assertEqual(ci_code.count("branches: [main, dev]"), 2)
        self.assertIn("github.base_ref != 'dev'", ci_code)
        self.assertIn("github.ref != 'refs/heads/dev'", ci_code)
        self.assertIn("cp .env.example .env", ci_text)
        self.assertIn("--profile attachments", ci_text)
        self.assertEqual(ci_code.count("trivy-action@"), 3)
        self.assertIn("hadolint-action@", ci_text)
        self.assertIn("astral-sh/ruff-action@", ci_text)
        self.assertIn("requirements/ci.txt", ci_text)
        self.assertIn("--coverage", ci_text)
        self.assertIn("--coverage-markdown", ci_text)
        self.assertIn("limit-severities-for-sarif: true", ci_text)
        self.assertIn("needs.changes.outputs.code == 'true'", ci_text)
        self.assertIn("--no-renames", ci_text)
        self.assertIn('removeprefix("./")', ci_text)
        self.assertNotIn('.lstrip("./")', ci_code)

        rel_text = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        rel_code = "\n".join(ln for ln in rel_text.splitlines() if not ln.lstrip().startswith("#"))
        self.assertIn("branches: [main]", rel_code)
        self.assertNotIn("branches: [main, dev]", rel_code)
        self.assertIn("ubuntu-24.04-arm", rel_text)
        self.assertIn("docker buildx imagetools create", rel_text)
        self.assertIn("push-by-digest=true", rel_text)
        self.assertIn("retention-days: 1", rel_text)
        self.assertIn("pattern: digests-${{ matrix.image.name }}_*", rel_text)
        self.assertIn("dokimasia-attested", rel_text)
        self.assertIn("dokimasia-extractor-attested", rel_text)
        self.assertIn("MANIFEST_SHA=", rel_text)
        self.assertIn("EXTRACTOR_SOURCE_SHA=", rel_text)
        self.assertIn('suffixes+=("sha-${short_sha}" "sha-${GITHUB_SHA}")', rel_text)
        self.assertIn(r'^v([0-9]+)\.([0-9]+)\.([0-9]+)(\.[0-9]+)?(-[0-9A-Za-z.-]+)?$', rel_text)
        self.assertIn("DOCKERHUB_USERNAME", rel_text)
        self.assertIn("DOCKERHUB_TOKEN", rel_text)
        self.assertIn("docker.io/${dh_ns}/${IMAGE_NAME}", rel_text)
        self.assertIn("mirror_ghcr_release", rel_text)
        self.assertIn("mirror-dockerhub:", rel_text)
        self.assertNotIn("setup-qemu-action", rel_code)
        self.assertNotIn("schedule:", rel_code)

        # Every external GitHub Action in ci.yml and release.yml must be pinned to a full 40-hex commit SHA.
        for wf_name, wf_text in (("ci.yml", ci_text), ("release.yml", rel_text)):
            found = 0
            for line in wf_text.splitlines():
                m = re.search(r"^\s*-?\s*uses:\s*([^\s#]+)", line)
                if m:
                    found += 1
                    ref = m.group(1)
                    self.assertRegex(
                        ref,
                        r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)?@[0-9a-f]{40}$",
                        f"{wf_name} action not pinned to 40-char commit SHA: {ref}",
                    )
            self.assertGreater(found, 0, f"expected actions in {wf_name}")

    def test_container_supply_chain_hardening_invariants(self):
        import re
        for df_path in (ROOT / "deploy/Dockerfile", ROOT / "deploy/Dockerfile.extractor"):
            text = df_path.read_text(encoding="utf-8")
            self.assertIn("--require-hashes", text, f"{df_path.name} missing --require-hashes")
            self.assertIn("pip uninstall -y pip", text, f"{df_path.name} must strip pip from runtime")
            for line in text.splitlines():
                m = re.match(r"^\s*FROM\s+(\S+)", line)
                if m and m.group(1) not in ("base", "builder", "docker-tools"):
                    self.assertRegex(
                        m.group(1),
                        r"@sha256:[0-9a-f]{64}$",
                        f"{df_path.name} external base image not pinned by digest: {m.group(1)}",
                    )
        # Runtime Dockerfile compiles psycopg2 from source against system libpq5
        main_df_code = "\n".join(
            ln for ln in (ROOT / "deploy/Dockerfile").read_text(encoding="utf-8").splitlines()
            if not ln.lstrip().startswith("#")
        )
        self.assertIn("libpq5", main_df_code)
        self.assertNotIn("psycopg2-binary", main_df_code)

        # Lockfiles carry SHA-256 hashes
        for lock in (
            ROOT / "requirements/runtime.txt",
            ROOT / "requirements/extractor.txt",
            ROOT / "requirements/ci.txt",
        ):
            ltext = lock.read_text(encoding="utf-8")
            self.assertIn("--hash=sha256:", ltext, f"{lock.name} missing sha256 hashes")

        # Dependabot covers docker, docker-compose, pip, github-actions
        dep_text = (ROOT / ".github/dependabot.yml").read_text(encoding="utf-8")
        for eco in ('"docker"', '"docker-compose"', '"pip"', '"github-actions"'):
            self.assertIn(eco, dep_text)


class PrivacyAuditTests(unittest.TestCase):
    def test_oss_surface_audit_passes_cleanly(self):
        findings = oss_privacy_audit.audit_tree(ROOT, strict_export=False)
        self.assertEqual(findings, [], f"OSS surface findings: {findings}")

    def test_audit_detects_secrets_private_refs_env_files_and_valid_ibans(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".env").write_text("SECRET=1\n", encoding="utf-8")
            (root / "deploy").mkdir()
            (root / "deploy/.env.prod").write_text("SECRET=2\n", encoding="utf-8")
            extra_file = root / "extra_patterns.txt"
            extra_file.write_text(
                "# operator-local custom private patterns\n"
                "private_domain=\\bprivate-ops\\.invalid\\b\n"
                "private_lan_ip=\\b198\\.51\\.100\\.\\d{1,3}\\b\n",
                encoding="utf-8",
            )
            # Build synthetic trigger fixtures dynamically so this test never trips --strict-export itself.
            priv_domain = "private-ops" + ".invalid"
            priv_home = "/ho" + "me/alice"
            secret_dir = "." + "ssh/id_ed25519"
            lan_ip = "198.51." + "100.24"
            real_iban = "NL91" + "ABNA0417164300"
            synth_iban = "NL00TEST" + "0000000001"
            api_key = "sk-" + "proj-" + ("a" * 28)
            scrypt_legacy = "$".join(["scrypt", "16384", "8", "1", "01" * 16, "ab" * 32])
            scrypt_colon = ":".join(["scrypt", "16384", "8", "1", "01" * 16, "ab" * 32])
            (root / "README.md").write_text(
                f"Contact admin@{priv_domain} at {priv_home}/{secret_dir}\n"
                f"User=alice\n"
                f"Proxy {lan_ip}\n"
                f"Pay {real_iban}\n"
                f"Synthetic {synth_iban}\n"
                f"Key {api_key}\n"
                f"Hash {scrypt_legacy}\n"
                f"Hash2 {scrypt_colon}\n",
                encoding="utf-8",
            )
            extra = oss_privacy_audit.load_extra_patterns(extra_file)
            findings = oss_privacy_audit.audit_tree(root, strict_export=False, extra_patterns=extra)
            kinds = {f["kind"] for f in findings}
            self.assertIn("committed_env_file", kinds)
            self.assertEqual(sum(f["kind"] == "committed_env_file" for f in findings), 2)
            self.assertIn("private_domain", kinds)
            self.assertIn("private_home_path", kinds)
            self.assertIn("private_secret_dir", kinds)
            self.assertIn("private_systemd_user", kinds)
            self.assertIn("private_lan_ip", kinds)
            self.assertIn("valid_iban", kinds)
            self.assertIn("openai_key", kinds)
            self.assertIn("real_scrypt_hash", kinds)
            self.assertEqual(sum(f["kind"] == "real_scrypt_hash" for f in findings), 2)
            # Only 1 IBAN finding (synthetic NL00TEST... was skipped)
            self.assertEqual(sum(f["kind"] == "valid_iban" for f in findings), 1)


if __name__ == "__main__":
    unittest.main()
