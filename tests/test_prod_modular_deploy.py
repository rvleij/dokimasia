"""Tests for modular production config inheritance, external Compose & instance attestation,
attested extractor cutovers, and release-train history-switch guardrails."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from dokimasia import config as cfgmod
from dokimasia import deployed as d
from dokimasia import instance as instmod
from dokimasia.integrity import EXTRACTOR_LABEL

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(
        name.removesuffix(".py").replace("-", "_"),
        ROOT / "scripts" / name,
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


deploy_cli = _load_script("dokimasia-deploy.py")
release_train = _load_script("dokimasia-release-train.py")
status_cli = _load_script("dokimasia_status.py")


MINIMAL_INSTANCE_TOML = """
[instance]
name = "TestGuard"
timezone = "Europe/Amsterdam"
language = "nl"
public_url = "https://guard.example.test"

[mailboxes.alpha]
address = "alpha@example.test"
config = "alpha-pg.toml"
role = "operator"

[mailboxes.beta]
address = "beta@example.test"
config = "beta-pg.toml"
alert_recipient = "alpha"

[brands]
packs = ["global"]
custom_file = "brands-custom.toml"
"""


class ConfigBrandPackInheritanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        (self.dir / "brands-custom.toml").write_text(
            '[brands]\n"CustomCorp" = ["customcorp.example"]\n',
            encoding="utf-8",
        )
        self.inst = self.dir / "instance.toml"
        self.inst.write_text(MINIMAL_INSTANCE_TOML, encoding="utf-8")

    def test_load_config_inherits_instance_brands_when_mailbox_omits_brands(self):
        mb = self.dir / "alpha-pg.toml"
        mb.write_text(
            '[imap]\nhost = "imap.example.test"\nmailbox = "alpha@example.test"\n'
            'password_env = "TEST_IMAP_PW"\n',
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {instmod.INSTANCE_CONFIG_ENV: str(self.inst), "TEST_IMAP_PW": "pw"},
            clear=False,
        ):
            cfg = cfgmod.load_config(mb)
        self.assertIn("CustomCorp", cfg.brands.domains)
        self.assertEqual(cfg.brands.domains["CustomCorp"], ("customcorp.example",))
        self.assertIn("Microsoft", cfg.brands.domains)

    def test_load_config_preserves_explicit_mailbox_brands(self):
        mb = self.dir / "alpha-pg.toml"
        mb.write_text(
            '[imap]\nhost = "imap.example.test"\nmailbox = "alpha@example.test"\n'
            'password_env = "TEST_IMAP_PW"\n'
            '[brands]\nnames = ["ING"]\ndomains = ["ing.nl"]\n',
            encoding="utf-8",
        )
        with patch.dict(
            os.environ,
            {instmod.INSTANCE_CONFIG_ENV: str(self.inst), "TEST_IMAP_PW": "pw"},
            clear=False,
        ):
            cfg = cfgmod.load_config(mb)
        self.assertEqual(list(cfg.brands.domains.keys()), ["ING"])
        self.assertNotIn("CustomCorp", cfg.brands.domains)

    def test_status_discovers_mailboxes_from_instance_config(self):
        with patch.dict(os.environ, {instmod.INSTANCE_CONFIG_ENV: str(self.inst)}, clear=False):
            self.assertEqual(status_cli._mailboxes(), ("alpha", "beta"))


class ExternalComposeAndInstanceAttestationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "repo"
        self.cfg_dir = Path(self.tmp.name) / "extcfg"
        self.root.mkdir()
        self.cfg_dir.mkdir()
        (self.root / "deploy").mkdir()
        (self.root / d.BASE).write_text("services:\n  ops:\n    image: dokimasia:old\n", encoding="utf-8")
        (self.root / d.OVERLAY).write_text("services:\n  attachment-extractor:\n    image: dokimasia:ext-old\n", encoding="utf-8")

        self.prod_compose = self.cfg_dir / "compose.prod.yaml"
        self.prod_compose.write_text(
            "services:\n" + "".join(
                f"  {s}:\n    image: dokimasia:deploy-old\n"
                for s in d.active_services().values()
                if s != d.EXTRACTOR
            ),
            encoding="utf-8",
        )
        self.prod_overlay = self.cfg_dir / "compose.attachments.yaml"
        self.prod_overlay.write_text(
            "services:\n  attachment-extractor:\n    image: dokimasia:extractor-old\n",
            encoding="utf-8",
        )
        (self.cfg_dir / "brands-custom.toml").write_text(
            '[brands]\n"CustomCorp" = ["customcorp.example"]\n',
            encoding="utf-8",
        )
        self.inst_file = self.cfg_dir / "instance.toml"
        self.inst_file.write_text(MINIMAL_INSTANCE_TOML, encoding="utf-8")

    def test_external_compose_auto_detected_and_legacy_record_accepted(self):
        with patch.multiple(d, ROOT=self.root, CONFIG=self.cfg_dir, RUN=self.cfg_dir), patch.dict(
            os.environ,
            {"DOKIMASIA_COMPOSE_BASE": "", "DOKIMASIA_COMPOSE_OVERLAY": "", "DOKIMASIA_INSTANCE_CONFIG": ""},
            clear=False,
        ):
            self.assertEqual(d.base_compose_path(), self.prod_compose)
            self.assertEqual(d.overlay_compose_path(), self.prod_overlay)
            self.assertEqual(
                d.compose_keys(),
                (str(self.prod_compose.resolve()), str(self.prod_overlay.resolve())),
            )
            # Predecessor deployed.json using legacy repo compose keys stays readable for cutover
            legacy_rec = {
                "at": 1,
                "commit": "a" * 40,
                "tag": "dokimasia:deploy-old",
                "image_id": "sha256:" + "1" * 64,
                "mode": "move",
                "units": {
                    u: {"container_id": "c" + u, "image_id": "sha256:" + ("2" if u == d.EXTRACTOR else "1") * 64, "started": "2026-01-01T00:00:00Z"}
                    for u in d.active_names()
                },
                "configs": dict.fromkeys(d.active_daemons(), "ok"),
                "compose": {d.BASE: "old1", d.OVERLAY: "old2"},
            }
            (self.cfg_dir / "deployed.json").write_text(json.dumps(legacy_rec), encoding="utf-8")
            loaded = d.read_record()
            self.assertEqual(loaded["tag"], "dokimasia:deploy-old")

    def test_instance_config_proof_validates_mount_and_detects_drift(self):
        expected_sha = hashlib.sha256(self.inst_file.read_bytes()).hexdigest()
        good_item = {
            "Config": {"Env": ["DOKIMASIA_INSTANCE_CONFIG=/config/instance.toml"]},
            "Mounts": [{"Source": str(self.inst_file), "Destination": "/config/instance.toml", "RW": False}],
        }
        rw_item = {
            "Config": {"Env": ["DOKIMASIA_INSTANCE_CONFIG=/config/instance.toml"]},
            "Mounts": [{"Source": str(self.inst_file), "Destination": "/config/instance.toml", "RW": True}],
        }
        missing_env_item = {"Config": {"Env": []}, "Mounts": []}

        with patch.multiple(d, ROOT=self.root, CONFIG=self.cfg_dir, RUN=self.cfg_dir), patch.dict(
            os.environ,
            {"DOKIMASIA_INSTANCE_CONFIG": str(self.inst_file)},
            clear=False,
        ):
            self.assertEqual(d.instance_config_proof(), expected_sha)
            self.assertEqual(d.container_instance_proof("ops", good_item), expected_sha)
            with self.assertRaisesRegex(ValueError, "unexpected instance.toml mount"):
                d.container_instance_proof("ops", rw_item)
            with self.assertRaisesRegex(ValueError, "missing DOKIMASIA_INSTANCE_CONFIG"):
                d.container_instance_proof("ops", missing_env_item)

    def test_deploy_extractor_tag_attests_label_and_patches_overlay(self):
        old_app = "sha256:" + "1" * 64
        new_app = "sha256:" + "2" * 64
        old_ext = "sha256:" + "3" * 64
        new_ext = "sha256:" + "4" * 64
        commit = "b" * 40
        ext_sha = "e" * 64
        bundle = {"components": {"daemon": {"sha": "a" * 64}}}
        inst_sha = hashlib.sha256(self.inst_file.read_bytes()).hexdigest()

        def make_fleet(app_img, ext_img):
            out = {}
            for u in d.active_names():
                is_ext = u == d.EXTRACTOR
                out[u] = {
                    "Id": f"{u}-{app_img[-6:]}",
                    "Image": ext_img if is_ext else app_img,
                    "State": {"StartedAt": "2026-01-01T00:00:00Z", "Running": True, "Health": {"Status": "healthy"}},
                    "Config": {
                        "Env": [] if is_ext else [
                            "DOKIMASIA_ATTACHMENT_EXTRACTION=1",
                            "DOKIMASIA_INSTANCE_CONFIG=/config/instance.toml",
                        ],
                    },
                    "Mounts": [] if is_ext else [
                        {"Source": str(self.inst_file), "Destination": "/config/instance.toml", "RW": False},
                    ],
                    "RestartCount": 0,
                }
            return out

        with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(self.inst_file)}, clear=False):
            self.prod_compose.write_text(
                "services:\n" + "".join(
                    f"  {s}:\n    image: dokimasia:deploy-old\n"
                    for s in d.active_services().values()
                    if s != d.EXTRACTOR
                ),
                encoding="utf-8",
            )
            runtime = make_fleet(old_app, old_ext)
            pre_rec = {
                "at": 100, "tag": "dokimasia:deploy-old", "commit": "a" * 40,
                "image_id": old_app, "mode": "move",
                "units": {k: d.identity(v) for k, v in runtime.items()},
                "configs": dict.fromkeys(d.active_daemons(), "ok"),
                "compose": {d.BASE: "old1", d.OVERLAY: "old2"},
            }
        built_imgs = {
            "dokimasia:deploy-new": {"Id": new_app, "Config": {"Labels": deploy_cli.labels(bundle, commit)}},
            "dokimasia:extractor-old": {"Id": old_ext, "Config": {"Labels": {EXTRACTOR_LABEL: "0" * 64}}},
            "dokimasia:extractor-new": {"Id": new_ext, "Config": {"Labels": {EXTRACTOR_LABEL: ext_sha}}},
            "dokimasia:extractor-bad": {"Id": new_ext, "Config": {"Labels": {EXTRACTOR_LABEL: "f" * 64}}},
        }

        def fake_compose_images():
            ext_line = [ln for ln in self.prod_overlay.read_text().splitlines() if "image:" in ln][0]
            ext_tag = ext_line.split("image:", 1)[1].strip()
            return dict.fromkeys(d.active_units(), "dokimasia:deploy-old") | {d.EXTRACTOR: ext_tag}

        def fake_up(images, *, restoring=False):
            runtime.update({
                u: {**runtime[u], "Image": img, "Id": f"{u}-new"}
                for u, img in images.items()
            })

        def fake_observed(tag, cmt, images, *, wait, origin):
            return (
                dict(
                    at=123, tag=tag, commit=cmt, image_id=images["ops"], mode="move",
                    units={k: d.identity(v) for k, v in runtime.items()},
                    configs=dict.fromkeys(d.active_daemons(), "ok"),
                    compose=d.compose_proof(),
                    instance_config=inst_sha,
                    origin=origin,
                ),
                {},
            )

        (self.cfg_dir / "deployed.json").write_text(json.dumps(pre_rec), encoding="utf-8")
        (self.cfg_dir / "deployed-history.jsonl").write_text(
            json.dumps({"event": "record", **pre_rec}, sort_keys=True) + "\n",
            encoding="utf-8",
        )

        with patch.multiple(d, ROOT=self.root, CONFIG=self.cfg_dir, RUN=self.cfg_dir), patch.dict(
            os.environ,
            {"DOKIMASIA_COMPOSE_BASE": "", "DOKIMASIA_COMPOSE_OVERLAY": "", "DOKIMASIA_INSTANCE_CONFIG": str(self.inst_file)},
            clear=False,
        ), patch.multiple(
            deploy_cli,
            revision=lambda: commit,
            manifest_at=lambda _: bundle,
            build_manifest=lambda _: bundle,
            extractor_source_sha_at=lambda _: ext_sha,
            image=built_imgs.__getitem__,
            compose_images=fake_compose_images,
            observed_record=fake_observed,
            review_v4_phase=lambda: "pre-017",
        ), patch.object(d, "observe", side_effect=lambda: runtime), patch.object(
            d, "config_proof", return_value="ok"
        ), patch.object(
            d, "mounted_config_proof", return_value="ok"
        ), patch.object(
            deploy_cli, "up", side_effect=fake_up
        ) as up_mock:
            # Bad extractor label must fail closed before mutating Compose or containers
            with self.assertRaisesRegex(ValueError, "label mismatch"):
                deploy_cli.deploy("dokimasia:deploy-new", extractor_tag="dokimasia:extractor-bad")
            up_mock.assert_not_called()
            self.assertIn("image: dokimasia:extractor-old", self.prod_overlay.read_text())

            # Attested extractor tag succeeds, updates both compose files, and records instance_config
            deploy_cli.deploy("dokimasia:deploy-new", extractor_tag="dokimasia:extractor-new")
            self.assertIn("image: dokimasia:deploy-new", self.prod_compose.read_text())
            self.assertIn("image: dokimasia:extractor-new", self.prod_overlay.read_text())
            saved = d.read_record()
            self.assertEqual(saved["instance_config"], inst_sha)
            self.assertEqual(saved["previous_image_id"], old_app)
            self.assertEqual(saved["units"][d.EXTRACTOR]["image_id"], new_ext)


class ReleaseTrainModularTests(unittest.TestCase):
    def test_extractor_tag_format_and_source_sha(self):
        import shutil
        tag = release_train.default_extractor_tag("abcdef1234567890" * 4)
        self.assertRegex(tag, r"^dokimasia:extractor-\d{8}-abcdef1$")
        if (ROOT / ".git").exists():
            ext_sha, tmp = release_train.compute_extractor_source_sha("HEAD", cwd=ROOT)
            try:
                self.assertRegex(ext_sha, r"^[0-9a-f]{64}$")
            finally:
                shutil.rmtree(tmp, ignore_errors=True)
        else:
            with tempfile.TemporaryDirectory() as git_tmp:
                repo = Path(git_tmp)
                shutil.copytree(ROOT / "deploy", repo / "deploy", ignore=shutil.ignore_patterns("__pycache__"))
                shutil.copytree(ROOT / "dokimasia", repo / "dokimasia", ignore=shutil.ignore_patterns("__pycache__"))
                git = lambda *args: subprocess.check_output(
                    ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "-c", "commit.gpgsign=false", *args],
                    cwd=repo, text=True, stderr=subprocess.DEVNULL,
                )
                git("init")
                git("add", "-A")
                git("commit", "-m", "export")
                ext_sha, tmp = release_train.compute_extractor_source_sha("HEAD", cwd=repo)
                try:
                    self.assertRegex(ext_sha, r"^[0-9a-f]{64}$")
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)

    def test_release_refuses_diverged_branch_without_allow_history_switch(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git = lambda *args: subprocess.check_output(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", *args],
                cwd=repo, text=True, stderr=subprocess.DEVNULL,
            ).strip()
            git("init", "-b", "main")
            (repo / "a.txt").write_text("a\n", encoding="utf-8")
            git("add", "a.txt")
            git("commit", "-m", "old main")
            git("checkout", "--orphan", "clean")
            (repo / "b.txt").write_text("b\n", encoding="utf-8")
            git("add", "b.txt")
            git("commit", "-m", "clean upstream")
            git("checkout", "main")
            with self.assertRaisesRegex(RuntimeError, "allow-history-switch"):
                release_train.cmd_release("clean", skip_tests=True, cwd=repo)

    def test_clean_untracked_overlap_unlinks_symlink_without_deleting_target(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            git = lambda *args: subprocess.check_output(
                ["git", "-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", *args],
                cwd=repo, text=True, stderr=subprocess.DEVNULL,
            ).strip()
            git("init", "-b", "main")
            (repo / "keep.txt").write_text("keep\n", encoding="utf-8")
            git("add", "keep.txt")
            git("commit", "-m", "base")
            git("checkout", "-b", "cand")
            (repo / "overlap.txt").write_text("tracked\n", encoding="utf-8")
            git("add", "overlap.txt")
            git("commit", "-m", "add overlap")
            cand_sha = git("rev-parse", "HEAD")
            git("checkout", "main")
            os.symlink(repo / "keep.txt", repo / "overlap.txt")
            release_train._clean_untracked_overlap(cand_sha, cwd=repo)
            self.assertFalse((repo / "overlap.txt").exists())
            self.assertFalse((repo / "overlap.txt").is_symlink())
            self.assertTrue((repo / "keep.txt").is_file())

    def test_cli_root_flag_supported_before_and_after_subcommand(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp).resolve()
            seen = []
            with patch.object(release_train, "cmd_release", side_effect=lambda *a, **kw: seen.append(kw["cwd"]) or 0):
                release_train.main(["--root", str(target), "release", "--branch", "foo"])
                release_train.main(["release", "--root", str(target), "--branch", "foo"])
            self.assertEqual(seen, [target, target])


if __name__ == "__main__":
    unittest.main()
