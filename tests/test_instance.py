"""Unit tests for central `dokimasia.instance` (`instance.toml`) configuration."""
from __future__ import annotations

import pathlib
import tempfile
import unittest
from zoneinfo import ZoneInfo

from dokimasia import instance as inst


class InstanceConfigTests(unittest.TestCase):
    def _write_toml(self, content: str) -> pathlib.Path:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = pathlib.Path(tmp.name) / "instance.toml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_minimal_tier0_single_mailbox_quickstart(self):
        path = self._write_toml(
            """
            [mailboxes.primary]
            address = "Alice@Example.ORG"
            config = "mailboxes/primary.toml"
            """
        )
        cfg = inst.load_instance(path)
        self.assertEqual(cfg.instance.name, "Dokimasia")
        self.assertEqual(cfg.instance.timezone, "UTC")
        self.assertEqual(cfg.tzinfo, ZoneInfo("UTC"))
        self.assertEqual(cfg.instance.language, "en")
        self.assertEqual(cfg.mailbox_labels, ("primary",))
        self.assertEqual(cfg.mailbox_addresses, ("alice@example.org",))
        self.assertEqual(cfg.address_for("primary"), "alice@example.org")
        self.assertEqual(cfg.label_for("ALICE@EXAMPLE.ORG"), "primary")
        self.assertEqual(cfg.mailbox_route("primary"), ("alice@example.org", "primary"))
        self.assertEqual(cfg.mailbox_route("alice@example.org"), ("alice@example.org", "primary"))
        self.assertEqual(cfg.mailboxes["primary"].own_domain, "example.org")
        self.assertFalse(cfg.portal.enabled)
        self.assertEqual(cfg.portal.auth_mode, "disabled")
        self.assertEqual(cfg.notifications.backend, "none")
        self.assertEqual(cfg.features.rspamd_headers, "auto")
        self.assertFalse(cfg.features.attachment_extractor)
        self.assertFalse(cfg.features.operator_integrity)
        self.assertEqual(cfg.features.extractor_apparmor, "docker-default")
        self.assertFalse(cfg.extractor_apparmor_explicit)
        self.assertEqual(cfg.brands.packs, ("global",))
        self.assertEqual(
            cfg.resolve_path(cfg.mailboxes["primary"].config),
            (path.parent / "mailboxes/primary.toml").resolve(),
        )

    def test_full_family_multi_domain_and_privacy_boundaries(self):
        path = self._write_toml(
            """
            [instance]
            name = "Home Guard"
            timezone = "Europe/Amsterdam"
            language = "nl"
            public_url = "https://guard.example.com/"
            state_dir = "/var/lib/dokimasia"
            dossier_dir = "/var/lib/dokimasia/dossiers"

            [mailboxes.alice]
            address = "alice@example.com"
            alert_recipient = "alice"
            role = "operator"
            enable_relation_v2 = true
            enable_profile_guard = true

            [mailboxes.bob]
            address = "bob@gmail.com"
            alert_recipient = "bob"
            portal_only = true

            [mailboxes.kid]
            address = "kid@example.com"
            alert_recipient = "alice"

            [portal]
            enabled = true
            bind = "0.0.0.0"
            port = 8793
            auth_mode = "forward_auth"

            [portal.forward_auth]
            issuer = "https://id.example.com"
            provider = "dokimasia-forward-auth"
            uid_header = "Remote-User"
            trusted_proxy_ips = ["10.0.0.5", "198.51.100.0/24"]

            [portal.principals.alice]
            subject_env = "DOKIMASIA_SUBJECT_ALICE"
            mailboxes = ["alice", "kid"]

            [portal.principals.bob]
            subject_env = "DOKIMASIA_SUBJECT_BOB"
            mailboxes = ["bob"]

            [notifications]
            backend = "matrix"
            digest_recipients = ["alice"]
            weekly_calibration_recipients = ["alice"]

            [notifications.matrix]
            homeserver = "https://matrix.example.com/"

            [notifications.matrix.recipients.alice]
            mxid = "@alice:matrix.example.com"
            room_env = "DOKIMASIA_MATRIX_ROOM_ALICE"

            [[notifications.webhook.targets]]
            name = "homeassistant"
            url_env = "HA_WEBHOOK_URL"
            nested = { key = "value" }

            [features]
            rspamd_headers = true
            attachment_extractor = true
            tactic_memory = true
            virustotal = true

            [brands]
            packs = ["global", "nl"]
            custom_file = "brands/custom.toml"
            """
        )
        cfg = inst.load_instance(path)
        self.assertEqual(cfg.instance.public_url, "https://guard.example.com")
        self.assertEqual(cfg.operator_labels, ("alice",))
        self.assertEqual(cfg.routes, {"alice": "alice", "bob": "bob", "kid": "alice"})
        self.assertEqual(cfg.mailbox_route("kid", deliver_to="alice"), ("kid@example.com", "alice"))
        with self.assertRaisesRegex(ValueError, "privacy boundary"):
            cfg.mailbox_route("kid", deliver_to="bob")
        with self.assertRaisesRegex(ValueError, "unknown mailbox route"):
            cfg.mailbox_route("stranger")
        self.assertEqual(cfg.label_for("bob@gmail.com"), "bob")
        self.assertEqual(cfg.principal_mailboxes("alice"), frozenset({"alice", "kid"}))
        self.assertEqual(cfg.principal_mailboxes("bob"), frozenset({"bob"}))
        self.assertEqual(cfg.principal_mailboxes("unknown"), frozenset())
        self.assertEqual(cfg.relation_v2_mailboxes, frozenset({"alice@example.com"}))
        self.assertEqual(cfg.profile_guard_mailboxes, frozenset({"alice@example.com"}))
        self.assertTrue(cfg.mailboxes["bob"].portal_only)
        self.assertEqual(cfg.portal.forward_auth.uid_header, "Remote-User")
        self.assertEqual(cfg.notifications.matrix.homeserver, "https://matrix.example.com")
        self.assertEqual(cfg.brands.packs, ("global", "nl"))
        # Verify deep immutability of open backend tables (nested dicts/lists frozen).
        self.assertIsInstance(cfg.notifications.webhook["targets"], tuple)
        with self.assertRaises(TypeError):
            cfg.notifications.webhook["targets"][0]["nested"]["key"] = "mutated"  # type: ignore[index]

    def test_rejects_inline_secrets_including_arrays_and_suffixed_keys(self):
        for bad_section in (
            '[notifications.matrix]\nhomeserver = "https://m.example"\ntoken = "syt_leak"\n',
            '[notifications.telegram]\nbot_token = "123:abc"\n',
            '[portal]\nsecret = "hardcoded"\n',
            '[mailboxes.a]\naddress = "a@example.org"\npassword = "plain"\n',
            '[notifications.webhook]\nauth_token = "bearer-leak"\n',
            '[notifications.webhook]\nclient_secret = "leak"\n',
            '[notifications.webhook]\nimap_password = "leak"\n',
            '[notifications.webhook]\nvt_api_key = "leak"\n',
            '[notifications.webhook]\ndatabase_dsn = "postgres://x"\n',
            '[[notifications.webhook.targets]]\nurl_env = "OK"\nsecret = "nested-leak"\n',
            '[[notifications.webhook.targets]]\nurl_env = "OK"\nbearer_token = "nested-leak"\n',
        ):
            with self.subTest(bad_section=bad_section):
                path = self._write_toml(
                    '[mailboxes.primary]\naddress = "p@example.org"\n' + bad_section
                )
                with self.assertRaisesRegex(ValueError, "inline secret key"):
                    inst.load_instance(path)

    def test_rejects_strict_types_unknown_keys_bad_urls_and_unauthenticated_exposure(self):
        cases = [
            # Strict booleans (never bool("false") -> True)
            ('[mailboxes.a]\naddress = "a@example.org"\nportal_only = "false"\n', "boolean"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal]\nenabled = "false"\n', "boolean"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nvirustotal = "false"\n', "boolean"),
            # Strict integers and rspamd_headers (never accept bool as int or 0/1 as bool)
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal]\nport = true\n', "integer"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nrspamd_headers = 1\n', "rspamd_headers"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nrspamd_headers = 0\n', "rspamd_headers"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = ""\n', "extractor_apparmor"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = "bad profile"\n', "extractor_apparmor"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = "a/b"\n', "extractor_apparmor"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = "apparmor=unconfined"\n', "extractor_apparmor"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = true\n', "extractor_apparmor"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = 123\n', "extractor_apparmor"),
            # Strict list-of-strings (never iterate character-by-character over scalar str)
            ('[mailboxes.a]\naddress = "a@example.org"\n[notifications]\ndigest_recipients = "alice"\n', "list of strings"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[brands]\npacks = "nl"\n', "list of strings"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal.principals.alice]\nmailboxes = "a"\n', "list of strings"),
            # Unknown keys fail closed (protects against typos like alert_recpient)
            ('[mailboxes.a]\naddress = "a@example.org"\nalert_recpient = "operator"\n', "unknown key"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal]\nauthmode = "forward_auth"\n', "unknown key"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[unknown_root]\nx = 1\n', "unknown key"),
            # Non-table sections raise ValueError (never AttributeError)
            ('portal = "bad"\n[mailboxes.a]\naddress = "a@example.org"\n', "TOML table"),
            ('notifications = 123\n[mailboxes.a]\naddress = "a@example.org"\n', "TOML table"),
            # URL hygiene (missing hostname or embedded credentials)
            ('[instance]\npublic_url = "https://"\n[mailboxes.a]\naddress = "a@example.org"\n', "URL"),
            ('[instance]\npublic_url = "https://user:pass@guard.example.org"\n[mailboxes.a]\naddress = "a@example.org"\n', "credentials"),
            # Portal bind + unauthenticated non-loopback guard
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal]\nenabled = true\nauth_mode = "disabled"\nbind = "0.0.0.0"\n', "non-loopback"),
            ('[mailboxes.a]\naddress = "a@example.org"\n[portal]\nbind = "not-an-ip"\n', "bind"),
            # Core validation
            ('[instance]\ntimezone = "Mars/Olympus"\n[mailboxes.a]\naddress = "a@example.org"\n', "timezone"),
            ('[instance]\nlanguage = "fr"\n[mailboxes.a]\naddress = "a@example.org"\n', "language"),
            ('[instance]\nname = "Empty"\n', "at least one"),
            ('[mailboxes.a]\naddress = "dup@example.org"\n[mailboxes.b]\naddress = "DUP@example.org"\n', "duplicate"),
            ('[mailboxes.a]\naddress = "not-an-email"\n', "invalid email"),
            (
                '[mailboxes.a]\naddress = "a@example.org"\n[portal]\nenabled = true\nauth_mode = "forward_auth"\n',
                "issuer",
            ),
            (
                '[mailboxes.a]\naddress = "a@example.org"\n[portal]\nenabled = true\nauth_mode = "forward_auth"\n'
                '[portal.forward_auth]\nissuer = "https://id.example.org"\n',
                "trusted_proxy_ips",
            ),
            (
                '[mailboxes.a]\naddress = "a@example.org"\n[portal.principals.alice]\nmailboxes = ["missing"]\n',
                "unknown mailbox",
            ),
            (
                '[mailboxes.a]\naddress = "a@example.org"\n[notifications]\nbackend = "matrix"\n',
                "homeserver",
            ),
        ]
        for toml_text, pattern in cases:
            with self.subTest(pattern=pattern, toml=toml_text.strip()):
                path = self._write_toml(toml_text)
                with self.assertRaisesRegex(ValueError, pattern):
                    inst.load_instance(path)

    def test_extractor_apparmor_explicit_options(self):
        for profile in ("unconfined", "dokimasia-extractor"):
            with self.subTest(profile=profile):
                path = self._write_toml(
                    f'[mailboxes.a]\naddress = "a@example.org"\n[features]\nextractor_apparmor = "{profile}"\n'
                )
                cfg = inst.load_instance(path)
                self.assertEqual(cfg.features.extractor_apparmor, profile)
                self.assertTrue(cfg.extractor_apparmor_explicit)

    def test_direct_dataclass_strict_rspamd_and_sequence_guards(self):
        with self.assertRaises(ValueError):
            inst.FeaturesCfg(rspamd_headers=1)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            inst.FeaturesCfg(rspamd_headers=0)  # type: ignore[arg-type]
        for bad_aa in ("", "bad profile", "a/b", "apparmor=unconfined", True, 123):
            with self.subTest(bad_aa=bad_aa), self.assertRaises(ValueError):
                inst.FeaturesCfg(extractor_apparmor=bad_aa)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            inst.InstanceBrandsCfg(packs="nl")  # type: ignore[arg-type]

    def test_current_instance_fails_closed_when_env_set_to_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            inst.current_instance(env={inst.INSTANCE_CONFIG_ENV: "/nonexistent/dokimasia-instance.toml"})

    def test_current_instance_fails_closed_when_env_unset(self):
        with self.assertRaises(RuntimeError):
            inst.current_instance(env={})
        self.assertFalse(inst.has_explicit_instance(env={}))


if __name__ == "__main__":
    unittest.main()
