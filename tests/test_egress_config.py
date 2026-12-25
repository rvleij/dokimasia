"""Regression checks for runtime destinations and the two proxy transports."""
import io
import json
import os
from pathlib import Path
import socket
import tempfile
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.parse import urlsplit

from dokimasia import auto_update, config, egress_proxy, init_cli, service_env, virustotal
from scripts.public_intel_sync import FEEDS


class EgressConfigurationTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        init_cli.initialize_workspace(root, auth_mode="local_single_user")
        self.config = root / "config"
        self.instance = self.config / "instance.toml"
        self.original = self.instance.read_text()

    def policy(self, instance_text, env=None):
        self.instance.write_text(instance_text)
        with mock.patch.dict(os.environ, env or {}, clear=True):
            service_env.prepare(self.config)
        return egress_proxy.load_policy(self.config / ".egress-allowlist.json")

    def test_default_model_and_isolated_credentials(self):
        path = self.config / "mailboxes/primary.toml"
        path.write_text(path.read_text().split("[llm]")[0])
        policy = self.policy(self.original.replace("virustotal = false", "virustotal = true"))
        default = urlsplit(config.LlmCfg().base_url)
        for role in ("worker", "ops"):
            self.assertFalse(policy.lookup(role, default.hostname, 443).allow_private)
        self.assertIsNone(policy.lookup("watchdog", default.hostname, 443))
        self.assertIsNone(policy.lookup("worker", "api.openai.com", 443))
        names = (self.config / ".service-env/dokimasia-primary").read_text().splitlines()
        self.assertIn(config.LlmCfg().key_env, names)
        self.assertIn("VIRUSTOTAL_API_KEY", names)
        self.policy(self.original)
        self.assertNotIn("VIRUSTOTAL_API_KEY", service_env.mailbox_projections(self.config)["primary"])

    def test_arbitrary_model_urls_and_separate_batch_labeler(self):
        path = self.config / "mailboxes/primary.toml"
        path.write_text(path.read_text().replace("https://api.openai.com/v1", "http://inference.lan:8011/v1")
                        + '\n[investigator_llm]\nbase_url = "https://future.example.org:8443/v2"\n'
                        + '[embeddings]\nbase_url = "http://vector.lan:8012/v1"\n')
        policy = self.policy(self.original, {
            "DOKIMASIA_RELATION_LABEL_BASE": "https://label.example.org:9001/private/path",
            "DOKIMASIA_RELATION_LABEL_KEY": "fixture-key",
        })
        expected = {("inference.lan", 8011), ("future.example.org", 8443), ("vector.lan", 8012)}
        manifest = (self.config / ".egress-allowlist.json").read_text()
        mailbox = json.loads(manifest)["mailboxes"]["primary"]
        self.assertTrue(expected <= {(e["host"], e["port"]) for e in mailbox})
        self.assertNotIn("/private/path", manifest)
        self.assertNotIn("fixture-key", manifest)
        for role in egress_proxy.ROLES:
            for endpoint in expected:
                allowed = role == "worker" or (role == "ops" and endpoint[0] != "future.example.org")
                self.assertEqual(policy.lookup(role, *endpoint) is not None, allowed)
                self.assertIsNone(policy.lookup(role, endpoint[0], 443))
            self.assertEqual(bool(policy.lookup(role, "label.example.org", 9001)), role == "ops")
        self.assertTrue(policy.lookup("worker", "inference.lan", 8011).allow_private)
        self.assertIsNone(policy.lookup("worker", "ollama.com", 443))

    def test_isolated_embedding_fallback_uses_selected_environment(self):
        env_file = self.config.parent / "other.env"
        env_file.write_text("DEEPINFRA_API_KEY=fixture\n")
        worker = self.config / ".service-env/dokimasia-primary"
        with mock.patch.dict(os.environ, {}, clear=True):
            service_env.prepare(self.config, env_file=env_file)
            self.assertIn("DEEPINFRA_API_KEY", worker.read_text().splitlines())
            with env_file.open("a") as out:
                out.write("DOKIMASIA_RELATION_LIVE_KEY=dedicated\n")
            service_env.prepare(self.config, env_file=env_file)
            self.assertNotIn("DEEPINFRA_API_KEY", worker.read_text().splitlines())

    def test_embedding_routes_are_independent_of_tactic_memory(self):
        disabled = self.original.replace("tactic_memory = true", "tactic_memory = false")
        for env, enabled_role in (({}, None), ({"DOKIMASIA_RELATION_LIVE_ENABLED": "1"}, "worker"),
                                  ({"DOKIMASIA_RELATION_CORPUS_KEY": "fixture"}, "ops")):
            policy = self.policy(disabled, env)
            for role in egress_proxy.ROLES:
                entry = policy.lookup(role, "api.deepinfra.com", 443)
                self.assertEqual(bool(entry), role == enabled_role)
                if entry:
                    self.assertFalse(entry.allow_private)

    def test_mailbox_search_override_feature_gate_and_inheritance(self):
        enabled = self.original.replace("[features]", "[features]\nweb_verification = true")
        fallback = '\n[web_search]\nprovider = "tavily"\n'
        path = self.config / "mailboxes/primary.toml"
        original = path.read_text()
        for setting, host, port in (
            ('provider = "brave"', "api.search.brave.com", 443),
            ('provider = "searxng"\nbase_url = "http://search.lan:8080"', "search.lan", 8080),
        ):
            path.write_text(original + "\n[web_search]\n" + setting + "\n")
            self.assertIsNone(self.policy(self.original).lookup("worker", host, port))
            for instance in (enabled, enabled + fallback):
                policy = self.policy(instance)
                self.assertIsNone(policy.lookup("worker", "api.tavily.com", 443))
                self.assertEqual(policy.lookup("worker", host, port).allow_private, port == 8080)
                for role in ("admin", "ops", "watchdog"):
                    self.assertIsNone(policy.lookup(role, host, port))
        path.write_text(original)
        self.assertIsNotNone(self.policy(enabled + fallback).lookup("worker", "api.tavily.com", 443))
        path.write_text(original + "\n[web_search]\nallow_canonical_domain_fetch = true\n")
        self.assertIsNone(self.policy(enabled + fallback).lookup("worker", "api.tavily.com", 443))

    def test_scheduled_feed_origins_follow_feature_flag_and_default(self):
        for setting in ("", "public_intel_feeds = true", "public_intel_feeds = false"):
            policy = self.policy(self.original.replace("public_intel_feeds = true", setting))
            for url in FEEDS.values():
                host = urlsplit(url).hostname
                for role in egress_proxy.ROLES:
                    with self.subTest(setting=setting, role=role, host=host):
                        entry = policy.lookup(role, host, 443)
                        if role == "ops" and "false" not in setting:
                            self.assertIs(entry.allow_private, False)
                        else:
                            self.assertIsNone(entry)

    def test_selected_env_file_controls_generation_and_validation(self):
        self.instance.write_text(self.original + """
[notifications.recipients.primary]
backends = ["webhook"]
[notifications.webhook.recipients.primary]
url_env = "PRIMARY_HOOK"
""")
        (self.config.parent / ".env").write_text("PRIMARY_HOOK=https://wrong.example.org/private")
        selected = self.config.parent / "custom.env"
        selected.write_text("PRIMARY_HOOK=https://selected.example.org/private")
        rendered = {"services": {"egress-proxy": {"read_only": True}}}
        with mock.patch.dict(os.environ, {}, clear=True):
            service_env.prepare(self.config, env_file=selected)
            service_env.validate_rendered(self.config, rendered, env_file=selected)
            policy = egress_proxy.load_policy(self.config / ".egress-allowlist.json")
            self.assertIsNotNone(policy.lookup("ops", "selected.example.org", 443))
            self.assertIsNone(policy.lookup("ops", "wrong.example.org", 443))
            with self.assertRaisesRegex(ValueError, "stale"):
                service_env.validate_rendered(self.config, rendered)

    def test_recipient_notifications_keep_webhook_url_and_topic_private(self):
        config = self.original + """
[notifications.recipients.primary]
backends = ["ntfy", "webhook"]
[notifications.ntfy.recipients.primary]
topic = "private-topic"
[notifications.webhook.recipients.primary]
url_env = "PRIMARY_HOOK"
"""
        policy = self.policy(config, {"PRIMARY_HOOK": "https://hooks.example.org:8443/path-secret?token=private"})
        for role in ("ops", "watchdog", "worker"):
            self.assertIs(policy.lookup(role, "ntfy.sh", 443).allow_private, False)
            self.assertIsNotNone(policy.lookup(role, "hooks.example.org", 8443))
            self.assertIsNone(policy.lookup(role, "hooks.example.org", 443))
        self.assertIsNone(policy.lookup("admin", "hooks.example.org", 8443))
        self.assertIsNone(policy.lookup("admin", "ntfy.sh", 443))
        manifest = (self.config / ".egress-allowlist.json").read_text()
        for value in ("path-secret", "token=private", "private-topic", "PRIMARY_HOOK"):
            self.assertNotIn(value, manifest)

        policy = self.policy(config.replace('url_env = "PRIMARY_HOOK"', 'url = "https://hook.example.org/test"')
                             + '\n[notifications.ntfy]\nserver = "http://192.168.10.8:8080"\n')
        self.assertTrue(policy.lookup("watchdog", "192.168.10.8", 8080).allow_private)
        self.assertIsNone(policy.lookup("worker", "ntfy.sh", 443))
        self.assertIsNotNone(policy.lookup("ops", "hook.example.org", 443))

    def test_named_agents_follow_mailbox_precedence_and_feature_gate(self):
        config = self.original + """
[mailboxes.primary.a2a.first]
endpoint = "https://first.example.org/advice"
[mailboxes.primary.a2a.second]
endpoint = "https://old.example.org/advice"
"""
        with (self.config / "mailboxes/primary.toml").open("a") as out:
            out.write('\n[a2a.second]\nendpoint = "https://second.example.org:8443/advice"\n')
        disabled = self.policy(config)
        enabled = self.policy(config.replace("[features]", "[features]\na2a_agents = true"))
        manifest = json.loads((self.config / ".egress-allowlist.json").read_text())
        primary = {(e["host"], e["port"]) for e in manifest["mailboxes"]["primary"]}
        for host, port in (("first.example.org", 443), ("second.example.org", 8443)):
            self.assertIn((host, port), primary)
            self.assertIsNone(disabled.lookup("worker", host, port))
            self.assertIsNotNone(enabled.lookup("worker", host, port))
            for role in ("ops", "admin", "watchdog"):
                self.assertIsNone(enabled.lookup(role, host, port))
        self.assertIsNone(enabled.lookup("worker", "old.example.org", 443))

    def test_registry_prefix_env_fallback_and_explicit_mode(self):
        env = {"DOKIMASIA_AUTO_UPDATE": "yes", "DOKIMASIA_AUTO_UPDATE_REGISTRY_PREFIX": "oci.example.org/team"}
        policy = self.policy(self.original, env)
        self.assertIsNotNone(policy.lookup("ops", "oci.example.org", 443))
        for mode in ("notify_only", "apply"):
            policy = self.policy(self.original + f"""
[auto_update]
enabled = true
mode = "{mode}"
registry_prefix = "registry.example.org:5443/team"
""", env)
            self.assertIsNone(policy.lookup("ops", "oci.example.org", 443))
            for role in egress_proxy.ROLES:
                entry = policy.lookup(role, "registry.example.org", 5443)
                expected = role == "admin" or (role == "ops" and mode == "notify_only")
                self.assertEqual(entry is not None, expected)
                if entry:
                    self.assertFalse(entry.allow_private)


class EgressTransportTests(unittest.TestCase):
    def test_vt_subprocess_gets_only_https_route_and_trust(self):
        for proxy_name in ("https_proxy", "HTTPS_PROXY"):
            route = {proxy_name: "http://worker:fixture@egress-proxy:3128",
                     "SSL_CERT_FILE": "/fixture/ca.pem", "SSL_CERT_DIR": "/fixture/trust"}
            env = dict(route, VIRUSTOTAL_API_KEY="fixture-key", PGPASSWORD="fixture-owner",
                       NO_PROXY="*", HTTP_PROXY="http://unused", DOKIMASIA_IMAP_PW_PRIMARY="fixture-imap")
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(virustotal.subprocess, "run") as run:
                run.return_value.returncode = 0
                run.return_value.stdout = '{"status":"ok"}'
                self.assertEqual(virustotal.fetch("vendor.nl", "fixture-key")["status"], "ok")
            self.assertEqual(run.call_args.kwargs["env"], dict(route, PATH=os.defpath, PYTHONDONTWRITEBYTECODE="1"))
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["key"], "fixture-key")
            self.assertNotIn("fixture-key", str(run.call_args.args))

    def test_broker_chained_connect_pins_ip_and_revalidates_redirect(self):
        public = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        private = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443))
        resolver = mock.Mock(side_effect=[[public], [public, private]])
        upstream = {"host": "upstream.example.org", "port": 3128}
        tls = mock.Mock()
        tls.wrap_socket.return_value.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 302 Found\r\nLocation: https://www.vendor.nl/contact\r\nContent-Length: 0\r\n\r\n"
        )
        with mock.patch.object(egress_proxy, "_open_upstream_connect_tunnel") as tunnel:
            result = egress_proxy.execute_public_get_fetch(
                {"purpose": "sender_website", "url": "https://vendor.nl/", "expected_domain": "vendor.nl"},
                resolver=resolver, upstream_proxy=upstream, ssl_context=tls,
            )
        self.assertEqual(result["reason"], "unsafe_redirect")
        self.assertEqual([call.args[0] for call in resolver.call_args_list], ["vendor.nl", "www.vendor.nl"])
        tunnel.assert_called_once_with(upstream, "93.184.216.34", 443, timeout=mock.ANY)
        tls.wrap_socket.assert_called_once_with(tunnel.return_value, server_hostname="vendor.nl")
        self.assertIn(b"Host: vendor.nl\r\n", tls.wrap_socket.return_value.sendall.call_args.args[0])

    def test_registry_bearer_flow_uses_proxy_without_local_registry_dns(self):
        url = "https://registry.example.org/v2/"
        realm = "https://auth.example.org/token"
        challenge = HTTPError(url, 401, "Auth", {"WWW-Authenticate": f'Bearer realm="{realm}"'}, io.BytesIO())

        def response(body):
            resp = mock.MagicMock()
            resp.__enter__.return_value = resp
            resp.status, resp.headers = 200, {}
            resp.read.return_value = body
            return resp

        with (
            mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://egress-proxy:3129"}, clear=True),
            mock.patch.object(auto_update.socket, "getaddrinfo", side_effect=AssertionError("unexpected DNS")),
            mock.patch.object(auto_update.urllib.request.OpenerDirector, "open",
                              side_effect=[challenge, response(b'{"token":"test"}'), response(b"ok")]) as opened,
        ):
            _, body, token = auto_update._registry_get(
                url, headers={}, allowed_hosts={"registry.example.org"}, allowed_auth_hosts={"auth.example.org"},
            )
        self.assertEqual((body, token), (b"ok", "test"))
        self.assertEqual([call.args[0].full_url for call in opened.call_args_list], [url, realm, url])
        self.assertEqual(opened.call_args.args[0].get_header("Authorization"), "Bearer test")

    def test_registry_direct_or_no_proxy_still_requires_public_dns(self):
        for env in (
            {}, {"HTTP_PROXY": "http://egress-proxy:3129"},
            {"HTTPS_PROXY": "http://egress-proxy:3129", "NO_PROXY": "auth.example.org"},
        ):
            with (
                self.subTest(env=env),
                mock.patch.dict(os.environ, env, clear=True),
                mock.patch.object(auto_update.socket, "getaddrinfo", return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 443)),
                ]),
                mock.patch.object(auto_update.urllib.request.OpenerDirector, "open") as opened,
            ):
                with self.assertRaises(auto_update.RegistryError):
                    auto_update._fetch_bearer_token(
                        'Bearer realm="https://auth.example.org/token"',
                        allowed_auth_hosts={"auth.example.org"}, http_get=auto_update._default_http_get,
                    )
                opened.assert_not_called()
