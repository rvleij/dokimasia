"""Tests for v2026.12.22 PR 1: custom pack file mounts, path resolution, and isolation."""
from __future__ import annotations

from email.message import EmailMessage
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from dokimasia import (
    compose_isolation,
    config as cfgmod,
    deployed,
    init_cli,
    instance as instmod,
    service_env,
    signals,
)

ROOT = Path(__file__).resolve().parents[1]


class CustomPackMountsAndResolutionTests(unittest.TestCase):
    def _init_two_mailboxes(self, root: Path) -> Path:
        init_cli.initialize_workspace(root, portal_host_ip="192.0.2.10")
        cfg_dir = root / "config"
        mb2 = cfg_dir / "mailboxes" / "second.toml"
        mb2.write_text(
            '[imap]\n'
            'host = "imap.example.org"\n'
            'mailbox = "second@example.org"\n'
            'password_env = "DOKIMASIA_IMAP_PW_SECOND"\n'
            'authserv_id = "mail.example.org"\n',
            encoding="utf-8",
        )
        with (cfg_dir / "instance.toml").open("a", encoding="utf-8") as fh:
            fh.write(
                '\n[mailboxes.second]\n'
                'address = "second@example.org"\n'
                'config = "/config/mailboxes/second.toml"\n'
            )
        return cfg_dir

    def test_init_and_prepare_create_secret_free_custom_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            self.assertTrue((cfg_dir / "custom").is_dir())
            (cfg_dir / "custom").rmdir()
            service_env.prepare(cfg_dir)
            self.assertTrue((cfg_dir / "custom").is_dir())
            self.assertEqual((cfg_dir / "custom").stat().st_mode & 0o777, 0o755)

    def test_custom_dir_and_legacy_paths_resolve_for_worker_and_admin_proof(self):
        for rel_cfg, rel_host in (
            ("/config/custom/brands-custom.toml", "custom/brands-custom.toml"),
            ("/config/brands-custom.toml", "brands-custom.toml"),
            ("custom/brands-custom.toml", "custom/brands-custom.toml"),
        ):
            with self.subTest(custom_file=rel_cfg), tempfile.TemporaryDirectory() as td:
                root = Path(td)
                cfg_dir = self._init_two_mailboxes(root)
                pack_file = cfg_dir / rel_host
                pack_file.parent.mkdir(parents=True, exist_ok=True)
                pack_file.write_text(
                    '[brands]\n"NordlichtBank" = ["nordlicht-bank.example"]\n',
                    encoding="utf-8",
                )
                inst_path = cfg_dir / "instance.toml"
                inst_text = inst_path.read_text(encoding="utf-8")
                inst_path.write_text(
                    inst_text.replace("[brands]\n", f'[brands]\ncustom_file = "{rel_cfg}"\n', 1),
                    encoding="utf-8",
                )
                # Host-side admin proof works for both /config/custom/... and legacy /config/... paths
                with mock.patch.dict(
                    os.environ,
                    {
                        "DOKIMASIA_INSTANCE_CONFIG": str(inst_path),
                        "DOKIMASIA_IMAP_PW_PRIMARY": "pw1",
                    },
                    clear=False,
                ):
                    proof = deployed.instance_config_proof()
                    self.assertTrue(proof and len(proof) == 64)
                    cfg = cfgmod.load_config(cfg_dir / "mailboxes" / "primary.toml")
                self.assertIn("NordlichtBank", cfg.brands.domains)
                self.assertEqual(cfg.brands.domains["NordlichtBank"], ("nordlicht-bank.example",))

                # Effective custom brand actually affects synthetic detection
                msg = EmailMessage()
                msg["From"] = "NordlichtBank Support <support@evil-phish.org>"
                msg["To"] = "user@example.org"
                msg["Subject"] = "Konto"
                msg["Authentication-Results"] = "mail.example.org; dmarc=pass header.from=evil-phish.org"
                msg.set_content("Hallo")
                sig = signals.rule_signals(
                    msg,
                    authserv="mail.example.org",
                    brands=cfg.brands.names,
                    brand_domains=cfg.brands.domains,
                )
                self.assertIn("brand_mismatch", sig["signal_codes"])

    def test_isolated_workers_mount_only_own_effective_packs_and_no_sibling_leak(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            (cfg_dir / "brands-custom.toml").write_text(
                '[brands]\n"CustomCo" = ["customco.example"]\n', encoding="utf-8"
            )
            (cfg_dir / "custom" / "primary-saas.toml").write_text(
                'pack_version = 1\n'
                'pack_type = "saas_abuse"\n'
                'name = "primary_saas"\n'
                'description = "Primary mailbox SaaS pack"\n\n'
                '[[entries]]\n'
                'domain = "primary-saas.example"\n'
                'category = "file_share"\n'
                'risk_note = "Test"\n',
                encoding="utf-8",
            )
            (cfg_dir / "custom" / "second-saas.toml").write_text(
                'pack_version = 1\n'
                'pack_type = "saas_abuse"\n'
                'name = "second_saas"\n'
                'description = "Second mailbox SaaS pack"\n\n'
                '[[entries]]\n'
                'domain = "second-saas.example"\n'
                'category = "file_share"\n'
                'risk_note = "Test"\n',
                encoding="utf-8",
            )
            inst_path = cfg_dir / "instance.toml"
            inst_path.write_text(
                inst_path.read_text(encoding="utf-8").replace(
                    "[brands]\n", '[brands]\ncustom_file = "/config/brands-custom.toml"\n', 1
                ),
                encoding="utf-8",
            )
            with (cfg_dir / "mailboxes" / "primary.toml").open("a", encoding="utf-8") as fh:
                fh.write('\n[detection_packs]\ncustom_saas_file = "custom/primary-saas.toml"\n')
            with (cfg_dir / "mailboxes" / "second.toml").open("a", encoding="utf-8") as fh:
                fh.write(
                    '\n[brands]\nnames = ["ING"]\ndomains = ["ing.nl"]\n'
                    '\n[detection_packs]\ncustom_saas_file = "/config/custom/second-saas.toml"\n'
                )

            mounts = service_env.custom_pack_mounts(cfg_dir)
            self.assertEqual([cp for _, cp in mounts["admin"]], ["/config/brands-custom.toml"])
            self.assertEqual(
                [cp for _, cp in mounts["dokimasia-primary"]],
                ["/config/brands-custom.toml", "/config/custom/primary-saas.toml"],
            )
            # Additive default: inline [brands] in second.toml inherits instance custom brand packs.
            self.assertEqual(
                [cp for _, cp in mounts["dokimasia-second"]],
                ["/config/brands-custom.toml", "/config/custom/second-saas.toml"],
            )

            yaml_text, _ = compose_isolation.render_isolated_compose(cfg_dir)
            self.assertIn("admin:\n    volumes:\n      - ${DOKIMASIA_CONFIG_DIR:-./config}/brands-custom.toml:/config/brands-custom.toml:ro", yaml_text)
            p_block = yaml_text.split("  dokimasia-primary:")[1].split("  dokimasia-second:")[0]
            s_block = yaml_text.split("  dokimasia-second:")[1].split("\nvolumes:\n")[0]
            self.assertIn("primary-saas.toml:/config/custom/primary-saas.toml:ro", p_block)
            self.assertNotIn("second-saas.toml", p_block)
            self.assertNotIn(":/config/custom:ro", p_block)
            self.assertIn("second-saas.toml:/config/custom/second-saas.toml:ro", s_block)
            self.assertNotIn("primary-saas.toml", s_block)
            self.assertIn("brands-custom.toml:/config/brands-custom.toml:ro", s_block)

            overlay = compose_isolation.render_custom_packs_overlay(cfg_dir)
            self.assertIn("brands-custom.toml:/config/brands-custom.toml:ro", overlay)
            self.assertNotIn("primary-saas.toml", overlay)

            # Explicit replace_instance_packs = true excludes the instance custom brand mount.
            sec_path = cfg_dir / "mailboxes" / "second.toml"
            sec_path.write_text(
                sec_path.read_text(encoding="utf-8").replace(
                    '[brands]\n', '[brands]\nreplace_instance_packs = true\n', 1
                ),
                encoding="utf-8",
            )
            mounts_rep = service_env.custom_pack_mounts(cfg_dir)
            self.assertEqual(
                [cp for _, cp in mounts_rep["dokimasia-second"]],
                ["/config/custom/second-saas.toml"],
            )
            yaml_rep, _ = compose_isolation.render_isolated_compose(cfg_dir)
            s_block_rep = yaml_rep.split("  dokimasia-second:")[1].split("\nvolumes:\n")[0]
            self.assertNotIn("brands-custom.toml", s_block_rep)

    def test_effective_detection_packs_resolves_relative_and_container_paths(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            (cfg_dir / "custom" / "saas.toml").write_text('domains = ["abuse.example"]\n', encoding="utf-8")
            (cfg_dir / "custom" / "tactics.toml").write_text("rules = []\n", encoding="utf-8")
            (cfg_dir / "custom" / "tax.toml").write_text("[intents]\n", encoding="utf-8")
            inst_path = cfg_dir / "instance.toml"
            inst_path.write_text(
                inst_path.read_text(encoding="utf-8")
                + '\n[detection_packs]\n'
                'custom_saas_file = "custom/saas.toml"\n'
                'custom_tactic_file = "/config/custom/tactics.toml"\n'
                'custom_taxonomy_file = "custom/tax.toml"\n',
                encoding="utf-8",
            )
            with mock.patch.dict(
                os.environ,
                {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path), "DOKIMASIA_IMAP_PW_PRIMARY": "pw1"},
                clear=False,
            ):
                cfg = cfgmod.load_config(cfg_dir / "mailboxes" / "primary.toml")
                dp = cfgmod.effective_detection_packs(cfg)
            self.assertEqual(Path(dp.custom_saas_file), (cfg_dir / "custom" / "saas.toml").resolve())
            self.assertEqual(Path(dp.custom_tactic_file), (cfg_dir / "custom" / "tactics.toml").resolve())
            self.assertEqual(Path(dp.custom_taxonomy_file), (cfg_dir / "custom" / "tax.toml").resolve())

    def test_missing_and_forbidden_custom_pack_paths_fail_closed(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            outside = root / "outside.toml"
            outside.write_text('[brands]\n"X" = ["x.example"]\n', encoding="utf-8")
            link = cfg_dir / "custom" / "escape.toml"
            link.symlink_to(outside)

            # Missing file raises FileNotFoundError with actionable guidance (never creates directory)
            with self.assertRaises(FileNotFoundError) as ctx:
                service_env.resolve_custom_pack_file(cfg_dir, "/config/custom/missing.toml")
            self.assertIn("config/custom/", str(ctx.exception))
            self.assertFalse((cfg_dir / "custom" / "missing.toml").exists())

            # Traversal, symlinks, hidden/secret paths, host-absolute paths, delimiters, and directories rejected
            valid_pack = cfg_dir / "custom" / "ok.toml"
            valid_pack.write_text("", encoding="utf-8")
            for bad in (
                "../outside.toml",
                "/etc/passwd",
                str(valid_pack),  # host-absolute path under config/ must be rejected
                "/config/custom/bad:name.toml",
                "/config/custom/bad$var.toml",
                "/config/custom/bad\nline.toml",
                "/config/custom/bad\rline.toml",
                "/config/custom/escape.toml",
                "/config/.service-env/dokimasia",
                "/config/.egress-allowlist.json",
                "/config/mailboxes/primary.toml",
                "/config/instance.toml",
                "/config/custom",
            ):
                with self.subTest(bad_path=bad):
                    with self.assertRaises(ValueError):
                        service_env.resolve_custom_pack_file(cfg_dir, bad)

            inst = service_env.load_instance(cfg_dir / "instance.toml")
            with self.assertRaises(ValueError):
                inst.resolve_config_path("/config/../../etc/passwd")

    def test_mailbox_default_detection_packs_inherits_instance_custom_file(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            (cfg_dir / "custom" / "inst-saas.toml").write_text(
                'pack_version = 1\npack_type = "saas_abuse"\nname = "inst"\ndescription = "inst"\n\n'
                '[[entries]]\ndomain = "inst-saas.example"\n'
                'category = "file_share"\nrisk_note = "test"\n',
                encoding="utf-8",
            )
            inst_path = cfg_dir / "instance.toml"
            inst_path.write_text(
                inst_path.read_text(encoding="utf-8")
                + '\n[detection_packs]\ncustom_saas_file = "/config/custom/inst-saas.toml"\n',
                encoding="utf-8",
            )
            # Mailbox explicitly sets default saas_packs list; runtime effective_detection_packs()
            # treats this as default and inherits instance.toml's custom_saas_file.
            mb_path = cfg_dir / "mailboxes" / "primary.toml"
            mb_path.write_text(
                mb_path.read_text(encoding="utf-8")
                + '\n[detection_packs]\nsaas_packs = ["saas_abuse_global"]\n',
                encoding="utf-8",
            )
            mounts = service_env.custom_pack_mounts(cfg_dir)
            primary_targets = [cp for _, cp in mounts["dokimasia-primary"]]
            self.assertIn("/config/custom/inst-saas.toml", primary_targets)

    def test_validate_rendered_rejects_custom_mount_on_unrelated_services(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            cfg_dir = self._init_two_mailboxes(root)
            for svc in ("ops", "portal", "watchdog", "status", "egress-proxy"):
                rendered = {
                    "services": {
                        svc: {
                            "read_only": True,
                            "environment": {},
                            "volumes": [{"source": str(cfg_dir / "custom"), "target": "/config/custom", "read_only": True}],
                        }
                    }
                }
                with self.subTest(service=svc):
                    with self.assertRaises(ValueError):
                        service_env.validate_rendered(cfg_dir, rendered)


if __name__ == "__main__":
    unittest.main()
