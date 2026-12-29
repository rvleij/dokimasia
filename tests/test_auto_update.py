"""Unit tests for opt-in auto-update checker, outbox, backup, and updater engines."""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

import dokimasia
from dokimasia import auto_update as au
from dokimasia import instance as inst
from dokimasia import notify

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
DIGEST_IDX = "sha256:" + ("1" * 64)
DIGEST_AMD64 = "sha256:" + ("2" * 64)
DIGEST_ARM64 = "sha256:" + ("3" * 64)
DIGEST_CFG = "sha256:" + ("4" * 64)


def _json_bytes(obj: object) -> bytes:
    return json.dumps(obj, sort_keys=True).encode("utf-8")


def _completed(args, rc=0, stdout="", stderr=""):
    return subprocess.CompletedProcess(args, rc, stdout=stdout, stderr=stderr)


def _fake_registry_http(
    *,
    host: str = "ghcr.io",
    auth_realm: str = "https://ghcr.io/token",
    repos: dict[str, dict[str, dict]] | None = None,
    require_bearer: bool = True,
    multi_arch: bool = True,
    calls: list[str] | None = None,
    tamper_child: bool = False,
    tamper_blob: bool = False,
):
    """Build an in-memory OCI Distribution v2 `http_get` stub with genuine SHA-256 digests."""
    repos = repos or {}
    call_log = calls if calls is not None else []

    def _entry_artifacts(entry: dict) -> tuple[bytes, str, bytes, str]:
        labels = {
            "org.opencontainers.image.revision": entry["sha"],
            "org.opencontainers.image.version": entry.get("version", dokimasia.__version__),
            "org.dokimasia.build.manifest_sha": entry.get("manifest_sha", "m" * 64),
            "org.dokimasia.extractor.source_sha": entry.get("extractor_source_sha", ""),
        }
        if "schema" in entry:
            labels["org.dokimasia.requires_compose_schema"] = entry["schema"]
        blob = {
            "created": entry.get("created", "2026-12-01T00:00:00Z"),
            "config": {"Labels": labels},
        }
        blob_body = _json_bytes(blob)
        cfg_digest = "sha256:" + hashlib.sha256(blob_body).hexdigest()
        man_body = _json_bytes({"schemaVersion": 2, "config": {"digest": cfg_digest}})
        man_digest = "sha256:" + hashlib.sha256(man_body).hexdigest()
        return blob_body, cfg_digest, man_body, man_digest

    def http_get(url, *, headers=None, allowed_hosts=None, allow_blob_redirects=False):
        call_log.append(url)
        headers = headers or {}
        if url.startswith(auth_realm):
            return 200, {"content-type": "application/json"}, _json_bytes({"token": "tok-test-123"})

        # Strip scheme + netloc -> /v2/<repo>/(manifests|blobs)/<ref>
        rest = url.split("://", 1)[1]
        req_host, path = rest.split("/", 1)
        if allowed_hosts and req_host not in allowed_hosts:
            raise au.RegistryError(f"disallowed host {req_host}")

        if require_bearer and headers.get("Authorization") != "Bearer tok-test-123":
            chal = f'Bearer realm="{auth_realm}",service="{req_host}",scope="repository:rvleij/dokimasia:pull"'
            return 401, {"www-authenticate": chal}, b""

        parts = path.split("/")
        # v2 / <repo...> / manifests|blobs / <ref>
        if len(parts) < 4 or parts[0] != "v2":
            return 404, {}, b""
        kind = parts[-2]
        ref = parts[-1]
        repo_path = "/".join(parts[1:-2])
        repo_entries = repos.get(repo_path, {})

        if kind == "manifests":
            spec = repo_entries.get(ref)
            matched_by_digest = False
            if not spec:
                for entry in repo_entries.values():
                    _bb, _cd, _mb, md = _entry_artifacts(entry)
                    if ref in (md, entry.get("arch_digest"), entry.get("digest")):
                        spec = entry
                        matched_by_digest = True
                        break
            if not spec:
                return 404, {}, b""
            _bb, _cd, man_body, man_digest = _entry_artifacts(spec)
            if multi_arch and not matched_by_digest and ref == spec.get("tag", ref):
                idx_body = _json_bytes({
                    "schemaVersion": 2,
                    "manifests": [
                        {
                            "digest": man_digest,
                            "platform": {"os": "linux", "architecture": "amd64"},
                        },
                        {
                            "digest": man_digest,
                            "platform": {"os": "linux", "architecture": "arm64"},
                        },
                    ],
                })
                return 200, {"docker-content-digest": spec.get("digest", "sha256:" + hashlib.sha256(idx_body).hexdigest())}, idx_body
            if tamper_child:
                man_body = man_body + b" "
            return 200, {"docker-content-digest": man_digest}, man_body

        if kind == "blobs":
            for entry in repo_entries.values():
                blob_body, cfg_digest, _mb, _md = _entry_artifacts(entry)
                if cfg_digest == ref or entry.get("cfg_digest") == ref:
                    if not allow_blob_redirects:
                        return 400, {}, b""
                    if tamper_blob:
                        blob_body = blob_body + b" "
                    return 200, {}, blob_body
            return 404, {}, b""

        return 404, {}, b""

    return http_get


class AutoUpdateTestBase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.state_dir = self.root / "state"
        self.ops_dir = self.state_dir / "ops"
        self.cfg_dir = self.root / "config"
        self.watch_root = self.root / "repo"
        self.deploy_run = self.state_dir / "deploy"
        for d in (self.state_dir, self.ops_dir, self.cfg_dir, self.watch_root, self.deploy_run):
            d.mkdir(parents=True, exist_ok=True)
        self.inst_path = self.cfg_dir / "instance.toml"
        self._write_instance(
            """
            [instance]
            name = "Test"
            language = "en"
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"
            """
        )
        self._env_patch = mock.patch.dict(
            os.environ,
            {
                "DOKIMASIA_INSTANCE_CONFIG": str(self.inst_path),
                "DOKIMASIA_STATE_DIR": str(self.state_dir),
                "DOKIMASIA_OPS_STATE": str(self.ops_dir),
                "DOKIMASIA_CONFIG_DIR": str(self.cfg_dir),
                "DOKIMASIA_WATCH_ROOT": str(self.watch_root),
                "DOKIMASIA_WATCH_RUN": str(self.deploy_run),
            },
            clear=False,
        )
        self._env_patch.start()
        self.addCleanup(self._env_patch.stop)

    def _write_instance(self, toml_text: str) -> Path:
        self.inst_path.write_text(toml_text, encoding="utf-8")
        return self.inst_path


class ConfigTests(AutoUpdateTestBase):
    def test_defaults_when_auto_update_omitted(self):
        cfg = inst.load_instance(self.inst_path)
        self.assertFalse(cfg.auto_update_explicit)
        self.assertEqual(cfg.auto_update, inst.AutoUpdateCfg())
        self.assertFalse(cfg.auto_update.enabled)
        self.assertEqual(cfg.auto_update.channel, "releases")
        self.assertEqual(cfg.auto_update.mode, "notify_only")
        self.assertEqual(cfg.auto_update.check_interval_minutes, 60)
        self.assertEqual(cfg.auto_update.registry_prefix, "ghcr.io/rvleij")
        self.assertEqual(cfg.auto_update.git_remote_url, "")
        self.assertTrue(cfg.auto_update.backup_before_migration)
        self.assertEqual(cfg.auto_update.backup_retain, 5)
        self.assertEqual(cfg.auto_update.settle_seconds, 120)

    def test_explicit_auto_update_parsing_and_env_precedence(self):
        base_toml = """
        [mailboxes.op]
        address = "op@example.com"
        role = "operator"
        config = "mailboxes/op.toml"

        [auto_update]
        enabled = false
        channel = "edge"
        mode = "apply"
        check_interval_minutes = 30
        registry_prefix = "docker.io/CustomOrg"
        git_remote_url = "https://github.com/custom/dokimasia.git"
        backup_before_migration = false
        backup_retain = 3
        settle_seconds = 0
        """
        self._write_instance(base_toml)
        cfg = inst.load_instance(self.inst_path)
        self.assertTrue(cfg.auto_update_explicit)
        self.assertFalse(cfg.auto_update.enabled)
        self.assertEqual(cfg.auto_update.channel, "edge")
        self.assertEqual(cfg.auto_update.mode, "apply")
        self.assertEqual(cfg.auto_update.registry_prefix, "docker.io/customorg")

        # Explicit enabled=false MUST win over DOKIMASIA_AUTO_UPDATE=1 in env.
        resolved = au.resolve_config(inst=cfg, env={"DOKIMASIA_AUTO_UPDATE": "1"})
        self.assertFalse(resolved.enabled)

        # When [auto_update] is omitted, resolve_config honors env fallbacks.
        self._write_instance(
            """
            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"
            """
        )
        omitted = inst.load_instance(self.inst_path)
        resolved_env = au.resolve_config(
            inst=omitted,
            env={
                "DOKIMASIA_AUTO_UPDATE": "true",
                "DOKIMASIA_AUTO_UPDATE_CHANNEL": "edge",
                "DOKIMASIA_AUTO_UPDATE_MODE": "apply",
                "DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES": "45",
                "DOKIMASIA_AUTO_UPDATE_REGISTRY_PREFIX": "ghcr.io/rvleij",
                "DOKIMASIA_AUTO_UPDATE_BACKUP_BEFORE_MIGRATION": "false",
                "DOKIMASIA_AUTO_UPDATE_BACKUP_RETAIN": "8",
                "DOKIMASIA_AUTO_UPDATE_SETTLE_SECONDS": "60",
            },
        )
        self.assertTrue(resolved_env.enabled)
        self.assertEqual(resolved_env.channel, "edge")
        self.assertEqual(resolved_env.mode, "apply")
        self.assertEqual(resolved_env.check_interval_minutes, 45)
        self.assertFalse(resolved_env.backup_before_migration)
        self.assertEqual(resolved_env.backup_retain, 8)
        self.assertEqual(resolved_env.settle_seconds, 60)

        with self.assertRaises(ValueError):
            au.resolve_config(inst=omitted, env={"DOKIMASIA_AUTO_UPDATE": "maybe"})
        with self.assertRaises(ValueError):
            au.resolve_config(inst=omitted, env={"DOKIMASIA_AUTO_UPDATE_INTERVAL_MINUTES": "fast"})

    def test_invalid_auto_update_config_values_rejected(self):
        base = '[mailboxes.op]\naddress = "op@example.com"\nconfig = "op.toml"\n\n[auto_update]\n'
        bad_cases = [
            'channel = "nightly"',
            'mode = "yolo"',
            'check_interval_minutes = 5',
            'check_interval_minutes = 2000',
            'check_interval_minutes = true',
            'backup_retain = 0',
            'backup_retain = 99',
            'settle_seconds = -1',
            'settle_seconds = 5000',
            'registry_prefix = "https://ghcr.io/rvleij"',
            'registry_prefix = "user@ghcr.io/rvleij"',
            'registry_prefix = "ghcr.io/../rvleij"',
            'registry_prefix = "ghcr.io:70000/rvleij"',
            'git_remote_url = "http://github.com/rvleij/dokimasia.git"',
            'git_remote_url = "git@github.com:rvleij/dokimasia.git"',
            'unknown_key = true',
            'token = "secret"',
        ]
        for line in bad_cases:
            with self.subTest(case=line):
                p = self._write_instance(base + line + "\n")
                with self.assertRaises(ValueError):
                    inst.load_instance(p)


class RegistryClientTests(AutoUpdateTestBase):
    def test_compose_schema_label_and_cache(self):
        for raw in ("", "1", "2", "999", "abc", "0", "-1", "02", "1000", "2\n", "٢", None, 2):
            with self.subTest(raw=raw):
                getter = _fake_registry_http(repos={"rvleij/dokimasia": {
                    "latest": {"sha": SHA_B, "schema": raw},
                }})
                def inspect(cached=None):
                    return au.inspect_remote_image("ghcr.io/rvleij", "dokimasia", "latest",
                                                   cached_meta=cached, http_get=getter)
                if raw not in ("", "1", "2", "999"):
                    with self.assertRaises(au.RegistryError):
                        inspect()
                    continue
                meta = inspect()
                self.assertEqual(meta["requires_compose_schema"], int(raw or "1"))
                self.assertEqual(inspect(meta)["requires_compose_schema"], int(raw or "1"))
                del meta["requires_compose_schema"]
                refreshed = inspect(meta)
                self.assertFalse(refreshed["cached"])
                self.assertEqual(refreshed["requires_compose_schema"], int(raw or "1"))

    def test_current_schema_is_strict(self):
        self.assertEqual(au._current_compose_schema({}), 1)
        for raw in ("", "0", "002", "2 ", "-2", "1000", "a", "２", "2", "999"):
            want = int(raw) if raw in ("2", "999") else 1
            self.assertEqual(au._current_compose_schema({"DOKIMASIA_COMPOSE_SCHEMA": raw}), want)

    def test_hold_before_pull_once_per_revision(self):
        sender = mock.MagicMock()
        sender.send.return_value = "delivered"
        with (
            mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A, "DOKIMASIA_COMPOSE_SCHEMA": "1"}),
            mock.patch.object(au, "_docker_available", return_value=False),
            mock.patch.object(au, "spawn_updater") as spawn,
            mock.patch.object(au, "_run_cmd") as command,
            mock.patch.object(notify, "backend_name", return_value="ntfy"),
            mock.patch.object(notify, "notifications_ready", return_value=True),
            mock.patch.object(notify, "get_notifier", return_value=sender),
        ):
            for count, (mode, sha) in enumerate((("apply", SHA_B), ("notify_only", SHA_C)), 1):
                cfg = inst.AutoUpdateCfg(enabled=True, mode=mode, settle_seconds=0)
                getter = _fake_registry_http(repos={"rvleij/dokimasia": {
                    "latest": {"sha": sha, "version": "2099.1.1", "schema": "2"},
                }})
                with mock.patch.object(au, "resolve_config", return_value=cfg):
                    for day in (0, 1):
                        rc, state = au.run_tick(now=1800000000 + day * 86400, http_get=getter)
                        self.assertEqual(rc, 0)
                        self.assertEqual(state["status"], "action_required")
                        self.assertEqual(state["available_requires_compose_schema"], 2)
                        self.assertEqual(state["host_compose_schema"], 1)
                        self.assertEqual(state["last_action_required_sha"], sha)
                        self.assertFalse(state["blocked_shas"])
                        self.assertEqual(sender.send.call_count, count)
                        self.assertTrue(sender.send.call_args.kwargs["operator_only"])
                        spawn.assert_not_called()
                        self.assertFalse(any("pull" in a.args[0] or "migrate" in a.args[0]
                                             for a in command.call_args_list))
                    with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}):
                        self.assertEqual(au.check_for_update(cfg, http_get=getter)["status"], "update_available")

    def test_attested_only_delegates_in_apply_mode(self):
        entry = {"sha": SHA_B, "version": "2099.1.1", "schema": "2"}
        getter = _fake_registry_http(repos={"rvleij/dokimasia-attested": {
            "latest": entry, "sha-" + SHA_B: entry,
        }})
        with (
            mock.patch.object(au, "detect_deployment_mode", return_value="attested"),
            mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.1.1")),
            mock.patch.object(au, "_docker_available", return_value=False),
            mock.patch.object(au, "is_extractor_active", return_value=False),
            mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": ""}),
        ):
            for mode, status in (("notify_only", "action_required"), ("apply", "update_available")):
                cfg = inst.AutoUpdateCfg(enabled=True, mode=mode, settle_seconds=0)
                state = au.check_for_update(cfg, http_get=getter)
                self.assertEqual(state["status"], status, state)
                self.assertEqual(state["available_requires_compose_schema"], 2)

    def test_action_required_translations_are_private(self):
        from dokimasia import i18n
        for lang, word in (("en", "one-time"), ("nl", "eenmalige"), ("de", "einmaliges")):
            with i18n.use_language(lang):
                for reason in ("external compose layout", "missing host upgrade helper", "custom managed files",
                               "see docs/updating.md /host/path password=secret https://invalid.example"):
                    text = au._format_notification("action_required", channel="releases", version="/host/path",
                                                   sha=SHA_B, detail=reason, backup_name="secret")
                    self.assertIn(word, text)
                    self.assertNotIn("/", text)
                    self.assertNotIn("secret", text)
                    self.assertEqual(au._validate_notification_text(text), text)

    def test_ghcr_and_docker_hub_bearer_auth_and_multiarch(self):
        repos_ghcr = {
            "rvleij/dokimasia": {
                "latest": {
                    "tag": "latest",
                    "digest": DIGEST_IDX,
                    "amd64_digest": DIGEST_AMD64,
                    "arm64_digest": DIGEST_ARM64,
                    "arch_digest": DIGEST_AMD64,
                    "cfg_digest": DIGEST_CFG,
                    "sha": SHA_A,
                    "version": "2026.5.1",
                    "manifest_sha": "a" * 64,
                    "extractor_source_sha": "e" * 64,
                    "created": "2026-12-01T10:00:00Z",
                }
            }
        }
        calls: list[str] = []
        getter = _fake_registry_http(host="ghcr.io", auth_realm="https://ghcr.io/token", repos=repos_ghcr, calls=calls)
        meta = au.inspect_remote_image("ghcr.io/rvleij", "dokimasia", "latest", arch="amd64", http_get=getter)
        self.assertEqual(meta["sha"], SHA_A)
        self.assertEqual(meta["version"], "2026.5.1")
        self.assertEqual(meta["digest"], DIGEST_IDX)
        self.assertTrue(meta["arch_digest"].startswith("sha256:") and len(meta["arch_digest"]) == 71)
        self.assertEqual(meta["extractor_source_sha"], "e" * 64)
        self.assertEqual(meta["requires_compose_schema"], 1)
        self.assertFalse(meta["cached"])

        # Fast-path digest cache hit skips child manifest & config blob fetch.
        calls.clear()
        cached = au.inspect_remote_image("ghcr.io/rvleij", "dokimasia", "latest", arch="amd64", cached_meta=meta, http_get=getter)
        self.assertTrue(cached["cached"])
        self.assertEqual(cached["sha"], SHA_A)
        self.assertEqual(len(calls), 3)  # 401 + /token + 200 (no child manifest or blob fetch)
        self.assertTrue(all("blobs" not in u for u in calls))

        # Docker Hub splits docker.io -> registry-1.docker.io and auth.docker.io.
        repos_dh = {
            "rvleij/dokimasia": {
                "edge": {
                    "tag": "edge",
                    "digest": DIGEST_IDX,
                    "arm64_digest": DIGEST_ARM64,
                    "arch_digest": DIGEST_ARM64,
                    "cfg_digest": DIGEST_CFG,
                    "sha": SHA_B,
                    "version": "2026.6.0-dev",
                }
            }
        }
        dh_getter = _fake_registry_http(
            host="registry-1.docker.io",
            auth_realm="https://auth.docker.io/token",
            repos=repos_dh,
        )
        dh_meta = au.inspect_remote_image("docker.io/rvleij", "dokimasia", "edge", arch="arm64", http_get=dh_getter)
        self.assertEqual(dh_meta["sha"], SHA_B)
        self.assertTrue(dh_meta["arch_digest"].startswith("sha256:") and len(dh_meta["arch_digest"]) == 71)

    def test_rejects_tampered_child_manifest_and_config_blob_digests(self):
        repos = {
            "rvleij/dokimasia": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "sha": SHA_A, "version": "2026.5.1"},
            }
        }
        with self.assertRaisesRegex(au.RegistryError, "child manifest digest mismatch"):
            au.inspect_remote_image(
                "ghcr.io/rvleij", "dokimasia", "latest", arch="amd64",
                http_get=_fake_registry_http(repos=repos, tamper_child=True),
            )
        with self.assertRaisesRegex(au.RegistryError, "image config blob digest mismatch"):
            au.inspect_remote_image(
                "ghcr.io/rvleij", "dokimasia", "latest", arch="amd64",
                http_get=_fake_registry_http(repos=repos, tamper_blob=True),
            )

    def test_rejects_untrusted_realm_and_ssrf_targets(self):
        # Untrusted auth realm host
        bad_realm = _fake_registry_http(auth_realm="https://evil.example.com/token")
        with self.assertRaises(au.RegistryError):
            au.inspect_remote_image("ghcr.io/rvleij", "dokimasia", "latest", arch="amd64", http_get=bad_realm)

        for bad_url in (
            "http://ghcr.io/v2/",
            "https://user:pass@ghcr.io/v2/",
            "https://ghcr.io/v2/\n",
            "https://evil.example/token",
        ):
            with self.subTest(url=bad_url):
                with self.assertRaises(au.RegistryError):
                    au.validate_registry_url(bad_url, allowed_hosts={"ghcr.io"}, check_dns=False)

        for bad_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1", "::ffff:127.0.0.1"):
            with self.subTest(ip=bad_ip):
                with mock.patch("dokimasia.auto_update.socket.getaddrinfo", return_value=[
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", (bad_ip, 443)),
                ]):
                    with self.assertRaises(au.RegistryError):
                        au.validate_registry_url("https://ghcr.io/v2/", allowed_hosts={"ghcr.io"}, check_dns=True)

    @mock.patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": ""})
    def test_blob_redirect_strips_bearer_cross_host_and_blocks_private_redirect(self):
        seen_headers: list[dict[str, str]] = []

        class _FakeResp:
            status = 200
            headers = {"Content-Type": "application/json"}

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def read(self, n=-1):
                return b'{"ok":true}'

        def fake_open(req, timeout=15.0):
            seen_headers.append(dict(req.header_items()))
            if req.full_url.startswith("https://ghcr.io/"):
                raise urllib.error.HTTPError(
                    req.full_url,
                    307,
                    "Temporary Redirect",
                    {"Location": "https://cdn.githubusercontent.com/blob123"},
                    io.BytesIO(b""),
                )
            return _FakeResp()

        with mock.patch("dokimasia.auto_update.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]), mock.patch.object(au._STRICT_OPENER, "open", side_effect=fake_open):
            st, _hdrs, body = au._default_http_get(
                "https://ghcr.io/v2/rvleij/dokimasia/blobs/sha256:" + "0" * 64,
                headers={"Authorization": "Bearer secret-reg-tok"},
                allowed_hosts={"ghcr.io"},
                allow_blob_redirects=True,
            )
        self.assertEqual(st, 200)
        self.assertEqual(body, b'{"ok":true}')
        self.assertEqual(seen_headers[0].get("Authorization"), "Bearer secret-reg-tok")
        self.assertNotIn("Authorization", seen_headers[1])

        # Redirect to non-HTTPS URL must fail.
        def bad_redirect(req, timeout=15.0):
            raise urllib.error.HTTPError(
                req.full_url, 307, "Redirect", {"Location": "http://cdn.example/blob"}, io.BytesIO(b"")
            )

        with mock.patch("dokimasia.auto_update.socket.getaddrinfo", return_value=[
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]), mock.patch.object(au._STRICT_OPENER, "open", side_effect=bad_redirect):
            with self.assertRaises(au.RegistryError):
                au._default_http_get(
                    "https://ghcr.io/v2/rvleij/dokimasia/blobs/sha256:" + "0" * 64,
                    allowed_hosts={"ghcr.io"},
                    allow_blob_redirects=True,
                )

    def test_strict_opener_disables_proxy_handlers(self):
        import urllib.request
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9999"}):
            default_proxies = [h for h in urllib.request.build_opener().handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertTrue(default_proxies)
            strict_proxies = [h for h in au._STRICT_OPENER.handlers if isinstance(h, urllib.request.ProxyHandler)]
            self.assertTrue(strict_proxies == [] or all(h.proxies == {} for h in strict_proxies))


class CheckForUpdateTests(AutoUpdateTestBase):
    def test_channel_tags_up_to_date_no_downgrade_settle_extractor_and_breaker(self):
        now = 1800000000.0
        import datetime as dt
        iso_old = dt.datetime.fromtimestamp(now - 300, dt.timezone.utc).isoformat().replace("+00:00", "Z")
        iso_fresh = dt.datetime.fromtimestamp(now - 20, dt.timezone.utc).isoformat().replace("+00:00", "Z")

        # 1. Compose up_to_date match via DOKIMASIA_BUILD_REVISION
        getter = _fake_registry_http(repos={
            "rvleij/dokimasia": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_A, "version": "2099.1.0", "created": iso_old},
            }
        })
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="notify_only", settle_seconds=120)
        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st = au.check_for_update(cfg, now=now, http_get=getter)
        self.assertEqual(st["status"], "up_to_date")
        self.assertEqual(st["deployment_mode"], "compose")

        # 2. No-downgrade guard: remote releases version 0.0.1 < live version
        getter_old = _fake_registry_http(repos={
            "rvleij/dokimasia": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "0.0.1", "created": iso_old},
            }
        })
        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_down = au.check_for_update(cfg, now=now, http_get=getter_old)
        self.assertEqual(st_down["status"], "up_to_date")

        # 3. Settle window gate
        getter_fresh = _fake_registry_http(repos={
            "rvleij/dokimasia": {
                "edge": {"tag": "edge", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_fresh},
            }
        })
        edge_cfg = inst.AutoUpdateCfg(enabled=True, channel="edge", mode="apply", settle_seconds=120)
        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_wait = au.check_for_update(edge_cfg, now=now, http_get=getter_fresh)
        self.assertEqual(st_wait["status"], "waiting_settle")

        # 4. Attested mode waits for :sha-<sha> and matching extractor
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": SHA_A, "units": {"attachment-extractor": {}}}), encoding="utf-8")
        # 4a. :sha-<sha> missing -> waiting_settle
        getter_no_sha_tag = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            }
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_att_wait = au.check_for_update(cfg, now=now, http_get=getter_no_sha_tag)
        self.assertEqual(st_att_wait["status"], "waiting_settle")

        # 4b. Extractor active & mismatched SHA -> waiting_extractor
        getter_ext_mismatch = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            },
            "rvleij/dokimasia-extractor-attested": {
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "arch_digest": DIGEST_AMD64, "sha": SHA_A, "version": "2099.1.0", "created": iso_old},
            },
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_ext_wait = au.check_for_update(cfg, now=now, http_get=getter_ext_mismatch)
        self.assertEqual(st_ext_wait["status"], "waiting_extractor")

        # 4c. Matching extractor + :sha-<sha> -> update_available
        getter_ready = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            },
            "rvleij/dokimasia-extractor-attested": {
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            },
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_ready = au.check_for_update(cfg, now=now, http_get=getter_ready)
        self.assertEqual(st_ready["status"], "update_available")
        self.assertTrue(st_ready["extractor_active"])

        # 4d. Rebuilt :sha-<sha> (e.g. vYYYY.M.N no-cache tag build) with different arch_digest/created
        #     but identical commit SHA and manifest_sha must NOT wedge :edge in waiting_settle;
        #     mismatched manifest_sha MUST still wait.
        getter_rebuilt_same_commit = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "edge": {"tag": "edge", "digest": DIGEST_IDX, "sha": SHA_B, "version": "2099.1.0", "manifest_sha": "m" * 64, "created": iso_old},
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": "sha256:" + "8" * 64, "sha": SHA_B, "version": "2099.1.0", "manifest_sha": "m" * 64, "created": "2026-12-01T09:56:00Z"},
            },
            "rvleij/dokimasia-extractor-attested": {
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            },
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_rebuilt = au.check_for_update(edge_cfg, now=now, http_get=getter_rebuilt_same_commit)
        self.assertEqual(st_rebuilt["status"], "update_available")

        getter_manifest_mismatch = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "edge": {"tag": "edge", "digest": DIGEST_IDX, "sha": SHA_B, "version": "2099.1.0", "manifest_sha": "m" * 64, "created": iso_old},
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": "sha256:" + "9" * 64, "sha": SHA_B, "version": "2099.1.0", "manifest_sha": "n" * 64, "created": iso_old},
            },
            "rvleij/dokimasia-extractor-attested": {
                f"sha-{SHA_B}": {"tag": f"sha-{SHA_B}", "digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            },
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_mm = au.check_for_update(edge_cfg, now=now, http_get=getter_manifest_mismatch)
        self.assertEqual(st_mm["status"], "waiting_settle")

        # 5. Circuit breaker blocks SHA_B, then supersedes when SHA_C arrives; clear_blocked clears all
        cur_state = json.loads(au.state_path().read_text(encoding="utf-8"))
        cur_state["blocked_shas"] = {SHA_B: {"at": now, "reason": "health check failed"}}
        au._atomic_json(au.state_path(), cur_state)
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_blocked = au.check_for_update(cfg, now=now, http_get=getter_ready)
        self.assertEqual(st_blocked["status"], "blocked")
        self.assertEqual(st_blocked["blocked_sha"], SHA_B)

        # Newer SHA_C supersedes blocked SHA_B automatically.
        digest_c_idx = "sha256:" + ("8" * 64)
        digest_c_amd64 = "sha256:" + ("9" * 64)
        getter_c = _fake_registry_http(repos={
            "rvleij/dokimasia-attested": {
                "latest": {"tag": "latest", "digest": digest_c_idx, "amd64_digest": digest_c_amd64, "arch_digest": digest_c_amd64, "sha": SHA_C, "version": "2099.2.0", "created": iso_old},
                f"sha-{SHA_C}": {"tag": f"sha-{SHA_C}", "digest": digest_c_amd64, "amd64_digest": digest_c_amd64, "arch_digest": digest_c_amd64, "sha": SHA_C, "version": "2099.2.0", "created": iso_old},
            },
            "rvleij/dokimasia-extractor-attested": {
                f"sha-{SHA_C}": {"tag": f"sha-{SHA_C}", "digest": digest_c_amd64, "amd64_digest": digest_c_amd64, "arch_digest": digest_c_amd64, "sha": SHA_C, "version": "2099.2.0", "created": iso_old},
            },
        })
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_superseded = au.check_for_update(cfg, now=now, http_get=getter_c)
        self.assertEqual(st_superseded["status"], "update_available")
        self.assertEqual(st_superseded["available_sha"], SHA_C)

        cleared = au.clear_blocked(now=now + 5)
        self.assertEqual(cleared["blocked_shas"], {})
        self.assertNotIn("blocked_sha", cleared)

    def test_concurrent_check_preserves_blocked_shas_and_updater_outcome(self):
        import datetime as dt
        now = 1800001000.0
        iso_old = dt.datetime.fromtimestamp(now - 300, dt.timezone.utc).isoformat().replace("+00:00", "Z")
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)

        # 1. Simulate detached updater blocking SHA_B while check_for_update is waiting on registry HTTP.
        base_getter_b = _fake_registry_http(repos={
            "rvleij/dokimasia": {
                "latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old},
            }
        })
        triggered = {"done": False}

        def racy_block_http(url, **kwargs):
            if not triggered["done"]:
                triggered["done"] = True
                au._record_outcome(
                    status="blocked",
                    channel="releases",
                    deployment_mode="compose",
                    target_sha=SHA_B,
                    target_version="2099.1.0",
                    last_result="concurrent fail",
                    block_sha=True,
                    block_reason="concurrent fail",
                    now=now - 1,
                )
            return base_getter_b(url, **kwargs)

        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_racy = au.check_for_update(cfg, now=now, http_get=racy_block_http)
        self.assertEqual(st_racy["status"], "blocked")
        self.assertIn(SHA_B, st_racy["blocked_shas"])
        persisted = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertIn(SHA_B, persisted["blocked_shas"])

        # 2. Simulate detached updater completing cutover to SHA_C mid-check.
        base_getter_c = _fake_registry_http(repos={
            "rvleij/dokimasia": {
                "latest": {"tag": "latest", "digest": "sha256:" + "7" * 64, "amd64_digest": DIGEST_AMD64, "arch_digest": DIGEST_AMD64, "sha": SHA_C, "version": "2099.2.0", "created": iso_old},
            }
        })
        triggered2 = {"done": False}

        def racy_update_http(url, **kwargs):
            if not triggered2["done"]:
                triggered2["done"] = True
                au._record_outcome(
                    status="updated",
                    channel="releases",
                    deployment_mode="compose",
                    target_sha=SHA_C,
                    target_version="2099.2.0",
                    last_result="updated cleanly",
                    clear_blocked=True,
                    now=now + 10,
                )
            return base_getter_c(url, **kwargs)

        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            st_upd = au.check_for_update(cfg, now=now, http_get=racy_update_http)
        self.assertEqual(st_upd["status"], "updated")
        self.assertEqual(st_upd["current_sha"], SHA_C)
        self.assertEqual(st_upd["blocked_shas"], {})


class NotificationAndOutboxTests(AutoUpdateTestBase):
    def test_sanitize_detail_and_operator_only_routing(self):
        dirty = "See https://evil.com/x alice@ex.com €50 USD 100 NL91ABNA0417164300 PGPASSWORD=foo\nline2"
        clean = au._sanitize_notice_detail(dirty)
        self.assertNotIn("https://", clean)
        self.assertNotIn("@", clean)
        self.assertNotIn("€", clean)
        self.assertNotIn("USD", clean)
        self.assertNotIn("NL91ABNA0417164300", clean)
        self.assertNotIn("PGPASSWORD", clean)
        self.assertNotIn("\n", clean)

        # _validate_notification_text permits the configured portal link and rejects unapproved URLs
        txt_ok = au._validate_notification_text(
            "Updated\nOpen: https://portal.example.com/?weergave=status",
            portal_link="https://portal.example.com/?weergave=status",
        )
        self.assertIn("https://portal.example.com/?weergave=status", txt_ok)
        with self.assertRaises(ValueError):
            au._validate_notification_text(
                "Open: https://evil.example.com/",
                portal_link="https://portal.example.com/?weergave=status",
            )

        au.enqueue_notification(
            "rolled_back",
            channel="releases",
            version="2026.5.2",
            sha=SHA_B,
            detail=dirty,
            backup_name="/state/backups/pre-update-1.dump",
            now=1800000000.0,
        )
        self.assertTrue(au.outbox_path().is_file())
        out_data = json.loads(au.outbox_path().read_text(encoding="utf-8"))
        # Basename only in notification text
        self.assertNotIn("/state/backups/", out_data["items"][0]["text"])
        self.assertIn("pre-update-1.dump", out_data["items"][0]["text"])

        fake_notifier = mock.MagicMock()
        fake_notifier.send.return_value = "$ev-1"
        with mock.patch.object(notify, "backend_name", return_value="ntfy"), \
             mock.patch.object(notify, "notifications_ready", return_value=True), \
             mock.patch.object(notify, "get_notifier", return_value=fake_notifier):
            sent, rem = au.flush_notification_outbox()
        self.assertEqual((sent, rem), (1, 0))
        self.assertFalse(au.outbox_path().exists())
        fake_notifier.send.assert_called_once()
        kw = fake_notifier.send.call_args.kwargs
        self.assertTrue(kw["operator_only"])
        self.assertEqual(kw["message_kind"], "ops")

    def test_all_events_exclude_command_arguments_and_arbitrary_metadata(self):
        for event in ("updated", "update_available", "failed", "rolled_back", "misconfigured", "action_required"):
            text = au._format_notification(event, channel="secret", sha="secret", version="/host/secret",
                                           detail="/host/secret PGPASSWORD=secret https://example.invalid",
                                           backup_name="/tmp/secret.dump")
            self.assertNotIn("secret", text)
            self.assertNotIn("/", text)
        for legacy in ("Error in /config/local", "See docs/updating.md", "password=unsafe"):
            with self.assertRaises(ValueError):
                au._validate_notification_text(legacy)

    def test_zero_operator_drops_outbox_never_leaks_to_member(self):
        self._write_instance(
            """
            [mailboxes.member]
            address = "member@example.com"
            role = "member"
            config = "member.toml"
            """
        )
        au.enqueue_notification("update_available", channel="releases", version="2026.5.2", sha=SHA_B, now=1800000000.0)
        with mock.patch.object(notify, "get_notifier") as get_n:
            sent, rem = au.flush_notification_outbox()
        self.assertEqual((sent, rem), (0, 0))
        self.assertFalse(au.outbox_path().exists())
        get_n.assert_not_called()

    def test_run_tick_backoff_on_failure_and_skips_registry_on_outbox_wakeup(self):
        now = 1800000000.0
        self._write_instance(
            """
            [instance]
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "op.toml"

            [auto_update]
            enabled = true
            channel = "releases"
            mode = "notify_only"
            check_interval_minutes = 60
            settle_seconds = 0
            """
        )
        import datetime as dt
        iso_old = dt.datetime.fromtimestamp(now - 300, dt.timezone.utc).isoformat().replace("+00:00", "Z")
        calls: list[str] = []
        getter = _fake_registry_http(
            repos={"rvleij/dokimasia": {"latest": {"tag": "latest", "digest": DIGEST_IDX, "arch_digest": DIGEST_AMD64, "sha": SHA_B, "version": "2099.1.0", "created": iso_old}}},
            calls=calls,
        )
        fake_notifier = mock.MagicMock()
        fake_notifier.send.side_effect = RuntimeError("transient ntfy down")

        with mock.patch.dict(os.environ, {"DOKIMASIA_BUILD_REVISION": SHA_A}), \
             mock.patch("dokimasia.auto_update._docker_available", return_value=False), \
             mock.patch.object(notify, "backend_name", return_value="ntfy"), \
             mock.patch.object(notify, "notifications_ready", return_value=True), \
             mock.patch.object(notify, "get_notifier", return_value=fake_notifier):
            rc, st = au.run_tick(now=now, http_get=getter)

        # Delivery failed -> non-zero rc so ops schedules 60s retry; outbox retained; registry called once
        self.assertEqual(rc, 1)
        self.assertEqual(st["status"], "update_available")
        self.assertTrue(au.outbox_path().is_file())
        self.assertTrue(calls)

        # Next tick 60s later flushes outbox and skips redundant registry hit
        calls.clear()
        fake_notifier.send.side_effect = None
        fake_notifier.send.return_value = "$ev-ok"
        with mock.patch.object(notify, "backend_name", return_value="ntfy"), \
             mock.patch.object(notify, "notifications_ready", return_value=True), \
             mock.patch.object(notify, "get_notifier", return_value=fake_notifier):
            rc2, _st2 = au.run_tick(now=now + 60, http_get=getter)
        self.assertEqual(rc2, 0)
        self.assertEqual(calls, [])
        self.assertFalse(au.outbox_path().exists())


class BackupTests(AutoUpdateTestBase):
    def setUp(self):
        super().setUp()
        self.version = 29
        self.cfg = inst.AutoUpdateCfg(enabled=True, backup_before_migration=True, backup_retain=2)
        self.source = {
            "PGHOST": "postgres", "PGUSER": "owner", "PGDATABASE": "mail_db",
            "PGPASSWORD": "owner-only", "DOKIMASIA_BACKUP_PGPASSWORD": "backup-only",
            "DOKIMASIA_WORKER_PGPASSWORD": "unused-worker",
        }
        self.rendered = {
            "services": {"migrate": {"environment": self.source}},
            "networks": {"db_worker_net": {"name": "project_worker"}},
            "volumes": {"dokimasia_admin_backups": {"name": "private_backups"}},
        }
        self.enterContext(mock.patch.object(au, "_run_cmd", side_effect=self.probe))
        self.job = self.enterContext(mock.patch.object(au.subprocess, "run", side_effect=self.fake_job))

    def probe(self, cmd, **kwargs):
        if cmd[:2] == ["docker", "ps"]:
            return _completed(cmd, stdout="pg-cid-1\n")
        if "to_regclass" in " ".join(cmd):
            return _completed(cmd, stdout="t\n")
        if "MAX(version)" in " ".join(cmd):
            return _completed(cmd, stdout=f"{self.version}\n")
        if "rolcanlogin" in " ".join(cmd):
            return _completed(cmd, stdout=f"{getattr(self, 'backup_role_login', 't')}\n")
        raise AssertionError(cmd)

    def fake_job(self, cmd, **kwargs):
        name = f"pre-update-20261220T000000Z-v{self.version}-to-v30-{SHA_B[:7]}.dump"
        return _completed(cmd, stdout=json.dumps({
            "ok": True, "sha256": "a" * 64, "size_bytes": 123456,
            "sha256_path": f"/admin-backups/{name}.sha256",
            "metadata": {
                "filename": name, "schema_version": self.version, "size_bytes": 123456,
                "backup_role": "owner" if self.version < 25 else "dokimasia_backup",
            },
        }))

    def run_backup(self, candidate=30, stats_out=None):
        return au.backup_database_if_migrating(
            candidate_max_version=candidate, target_sha=SHA_B, cfg=self.cfg,
            backup_image=DIGEST_AMD64, rendered=self.rendered, stats_out=stats_out,
        )

    def test_backup_runs_only_for_new_migrations_in_a_private_socketless_job(self):
        self.assertEqual(self.run_backup(candidate=29), ("", 29))
        self.job.assert_not_called()
        name, ver = self.run_backup()
        self.assertEqual(ver, 29)
        self.assertTrue(name.endswith("-v29-to-v30-bbbbbbb.dump"))
        cmd = self.job.call_args.args[0]
        self.assertEqual(cmd[:4], ["docker", "run", "--rm", "-i"])
        self.assertIn(DIGEST_AMD64, cmd)
        self.assertIn("dokimasia.backup_job", cmd)
        self.assertIn("--dsn-stdin", cmd)
        self.assertNotIn("--bootstrap-readonly", cmd)
        self.assertEqual(cmd[cmd.index("--retain") + 1], "2")
        self.assertEqual(cmd[cmd.index("--timeout") + 1], "1200")
        self.assertEqual(self.job.call_args.kwargs["timeout"], 1230)
        self.assertEqual(cmd[cmd.index("--network") + 1], "project_worker")
        self.assertEqual(cmd.count("--mount"), 1)
        self.assertIn("type=volume,source=private_backups,target=/admin-backups", cmd)
        self.assertNotIn("docker.sock", str(cmd))
        self.assertNotIn("owner-only", str(self.job.call_args))
        self.assertNotIn("unused-worker", str(self.job.call_args))
        self.assertNotIn("backup-only", str(cmd))
        self.assertEqual(self.job.call_args.kwargs["input"], "postgresql://dokimasia_backup:backup-only@postgres:5432/mail_db")

    def test_ledger_and_dump_follow_the_selected_operator_dsn(self):
        self.version = 24
        self.source.clear()
        self.source["DOKIMASIA_PG_DSN"] = "postgresql://owner@localhost:5544/other_db?password=plus+value"
        with mock.patch.object(au, "_query_db_migration_version", return_value=self.version) as probe:
            self.run_backup()
        probe.assert_called_once_with("pg-cid-1", pg_user="owner", pg_db="other_db")
        self.assertEqual(self.job.call_args.kwargs["input"], "postgresql://owner:plus%2Bvalue@postgres:5432/other_db")

    def test_unverified_endpoint_or_database_fails_before_ledger_even_if_backup_skipped(self):
        for dsn in (
            "postgresql://owner:SECRET@postgres/other",
            "postgresql://owner:SECRET@postgres/mail_db?dbname=other",
            "postgresql://owner:SECRET@postgres/mail_db?hostaddr=192.0.2.1",
            "postgresql://owner:SECRET@postgres:5544/mail_db",
            "host=elsewhere user=owner password=SECRET dbname=mail_db",
            "host=postgres,localhost user=owner password=SECRET dbname=mail_db",
            "service=foreign password=SECRET",
            "host=localhost password='SECRET",
        ):
            self.source["DOKIMASIA_DSN"] = dsn
            with self.subTest(dsn=dsn), mock.patch.object(au, "_discover_postgres_container") as discover:
                with self.assertRaises(au.BackupError) as raised:
                    self.run_backup(candidate=29)
                self.assertNotIn("SECRET", str(raised.exception))
                discover.assert_not_called()
        self.job.assert_not_called()

    def test_missing_or_ambiguous_project_postgres_aborts_without_name_fallback(self):
        for stdout in ("", "pg-a\npg-b\n"):
            with mock.patch.object(au, "_run_cmd", return_value=_completed([], stdout=stdout)) as run:
                with self.assertRaises(au.BackupError):
                    self.run_backup()
                run.assert_called_once()
        self.job.assert_not_called()

    def test_only_legacy_schema_permits_read_only_bootstrap(self):
        self.version = 23
        self.run_backup()
        self.assertIn("--bootstrap-readonly", self.job.call_args.args[0])
        self.assertEqual(self.job.call_args.kwargs["input"], "postgresql://owner:owner-only@postgres:5432/mail_db")
        self.version = 25
        self.source.pop("DOKIMASIA_BACKUP_PGPASSWORD")
        with self.assertRaises(au.BackupMisconfiguredError) as ctx:
            self.run_backup()
        self.assertIsInstance(ctx.exception, au.MisconfiguredError)
        self.assertIsInstance(ctx.exception, au.BackupError)
        self.assertIn("DOKIMASIA_BACKUP_PGPASSWORD", str(ctx.exception))
        self.assertNotIn("owner-only", str(ctx.exception))
        self.job.assert_called_once()

    def test_preflight_rejects_missing_password_and_nologin_or_missing_role_without_leaking_secrets(self):
        self.version = 25
        # Code-only update skips backup preflight even without password
        self.source.pop("DOKIMASIA_BACKUP_PGPASSWORD")
        res_skip = au.preflight_backup_readiness(
            candidate_max_version=25, cfg=self.cfg, rendered=self.rendered,
        )
        self.assertTrue(res_skip["ok"])
        self.assertFalse(res_skip["migration_needed"])

        # Migration with missing DOKIMASIA_BACKUP_PGPASSWORD fails as BackupMisconfiguredError
        with self.assertRaises(au.BackupMisconfiguredError) as ctx_pw:
            au.preflight_backup_readiness(
                candidate_max_version=30, cfg=self.cfg, rendered=self.rendered,
            )
        self.assertIn("DOKIMASIA_BACKUP_PGPASSWORD", str(ctx_pw.exception))
        self.assertNotIn("owner-only", str(ctx_pw.exception))

        # Restore password, test NOLOGIN and missing role
        self.source["DOKIMASIA_BACKUP_PGPASSWORD"] = "backup-secret-value"
        for val, expected in (("f", "NOLOGIN"), ("missing", "missing")):
            self.backup_role_login = val
            with self.subTest(rolcanlogin=val):
                with self.assertRaises(au.BackupMisconfiguredError) as ctx_role:
                    au.preflight_backup_readiness(
                        candidate_max_version=30, cfg=self.cfg, rendered=self.rendered,
                    )
                self.assertIn(expected, str(ctx_role.exception))
                self.assertNotIn("backup-secret-value", str(ctx_role.exception))
                self.assertNotIn("owner-only", str(ctx_role.exception))

        # Healthy role passes preflight
        self.backup_role_login = "t"
        res_ok = au.preflight_backup_readiness(
            candidate_max_version=30, cfg=self.cfg, rendered=self.rendered,
        )
        self.assertEqual(res_ok, {"ok": True, "migration_needed": True, "db_ver": 25, "role_ready": True})

    def test_backup_role_login_probe_sql_contract_and_error_mapping(self):
        seen_cmds: list[list[str]] = []

        def capture(stdout: str, rc: int = 0):
            def _runner(cmd, **kwargs):
                seen_cmds.append(list(cmd))
                return _completed(cmd, rc=rc, stdout=stdout)

            return _runner

        with mock.patch.object(au, "_run_cmd", side_effect=capture("t\n")):
            au._check_backup_role_login("pg-cid-1", pg_user="owner", pg_db="mail_db")

        sql = seen_cmds[-1][-1]
        self.assertIn(au._BACKUP_ROLE_LOGIN_PROBE_SQL, sql)
        self.assertNotIn("rolcanlogin::text", sql)
        self.assertIn("CASE WHEN rolcanlogin THEN 't' ELSE 'f' END", sql)

        for val, needle in (("f\n", "NOLOGIN"), ("missing\n", "missing")):
            with self.subTest(stdout=val), mock.patch.object(au, "_run_cmd", side_effect=capture(val)):
                with self.assertRaises(au.BackupMisconfiguredError) as ctx:
                    au._check_backup_role_login("pg-cid-1", pg_user="owner", pg_db="mail_db")
                self.assertIn(needle, str(ctx.exception))

        for val, rc in (("true\n", 0), ("false\n", 0), ("", 0), ("t\n", 1)):
            with self.subTest(stdout=val, rc=rc), mock.patch.object(au, "_run_cmd", side_effect=capture(val, rc=rc)):
                with self.assertRaises(au.BackupError) as ctx:
                    au._check_backup_role_login("pg-cid-1", pg_user="owner", pg_db="mail_db")
                self.assertNotIsInstance(ctx.exception, au.BackupMisconfiguredError)

    def test_configurable_backup_timeout_and_telemetry(self):
        self.cfg = inst.AutoUpdateCfg(
            enabled=True, backup_before_migration=True, backup_retain=2, backup_timeout_seconds=1800,
        )
        stats: dict = {}
        name, ver = self.run_backup(stats_out=stats)
        self.assertEqual(ver, 29)
        self.assertTrue(name.endswith(".dump"))
        cmd = self.job.call_args.args[0]
        self.assertEqual(cmd[cmd.index("--timeout") + 1], "1800")
        self.assertEqual(self.job.call_args.kwargs["timeout"], 1830)
        self.assertEqual(stats.get("size_bytes"), 123456)
        self.assertIn("elapsed_s", stats)

        # Timeout reports elapsed and limit cleanly
        self.job.side_effect = subprocess.TimeoutExpired(cmd, 1800)
        with self.assertRaises(au.BackupError) as raised:
            self.run_backup()
        self.assertIn("limit 1800s", str(raised.exception))
        self.assertIn("timed out", str(raised.exception))

    def test_failed_or_unverified_job_aborts_without_retry_or_leaking_output(self):
        for result in (_completed([], rc=1, stderr="private"), _completed([], stdout='{"ok": true}')):
            self.job.reset_mock()
            self.job.side_effect = None
            self.job.return_value = result
            with self.assertRaises(au.BackupError) as raised:
                self.run_backup()
            self.assertNotIn("private", str(raised.exception))
            self.job.assert_called_once()


class DetachedSpawnerTests(AutoUpdateTestBase):
    def _sample_self_info(self, *, with_sock=True, config_files="/srv/dokimasia/compose.yaml,/state/deploy/auto-update-rollback-123.json"):
        mounts = [
            {"Type": "bind", "Source": "/srv/dokimasia/config", "Destination": "/config", "RW": False},
            {"Type": "volume", "Name": "dokimasia_state", "Destination": "/state", "RW": True},
        ]
        if with_sock:
            mounts.append({"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True})
        return {
            "Image": DIGEST_IDX,
            "Config": {
                "User": "10001:10001",
                "Labels": {
                    "com.docker.compose.project": "dokimasia",
                    "com.docker.compose.project.working_dir": "/srv/dokimasia",
                    "com.docker.compose.project.config_files": config_files,
                },
            },
            "HostConfig": {"GroupAdd": ["989"]},
            "Mounts": mounts,
        }

    def test_build_detached_updater_cmd_hardened_and_zero_secrets(self):
        env_with_secrets = {
            "DOKIMASIA_INSTANCE_CONFIG": "/config/instance.toml",
            "DOKIMASIA_STATE_DIR": "/state",
            "DOCKER_GID": "994",
            "DOKIMASIA_ATTACHMENT_EXTRACTION": "1",
            "DOKIMASIA_EXTRACTOR_APPARMOR": "unconfined",
            "DOKIMASIA_IMAGE_TAG": "edge",
            "DOKIMASIA_PORTAL_ENV_FILE": "/srv/secrets/portal.env",
            "PGPASSWORD": "super-secret-pg-password",
            "OPENAI_API_KEY": "sk-secret",
            "CARD_SECRET": "hex-card-secret",
            "IMAP_PW_OP": "imap-secret",
            "MATRIX_ACCESS_TOKEN": "matrix-secret",
        }
        cmd, cname, meta = au.build_detached_updater_cmd(
            self._sample_self_info(),
            deployment_mode="compose",
            target_sha=SHA_B,
            target_version="2026.5.2",
            channel="releases",
            app_ref="ghcr.io/rvleij/dokimasia:latest",
            environ=env_with_secrets,
            now=1800000000.0,
        )
        self.assertTrue(cname.startswith("auto-updater-"))
        self.assertFalse(cname.startswith("dokimasia-"))
        joined = " ".join(cmd)
        self.assertIn("--read-only", cmd)
        self.assertIn("ALL", cmd)
        self.assertIn("no-new-privileges:true", cmd)
        self.assertIn("org.dokimasia.role=auto-updater", cmd)
        # Non-secret Compose interpolation vars and external env_file mount preserved
        self.assertIn("DOCKER_GID=994", cmd)
        self.assertIn("DOKIMASIA_ATTACHMENT_EXTRACTION=1", cmd)
        self.assertIn("DOKIMASIA_EXTRACTOR_APPARMOR=unconfined", cmd)
        self.assertIn("DOKIMASIA_IMAGE_TAG=edge", cmd)
        self.assertTrue(any("source=/srv/secrets/portal.env,target=/srv/secrets/portal.env,readonly" in arg for arg in cmd))
        # Never leaks any secrets in docker run command/env
        for sec in ("super-secret", "sk-secret", "hex-card-secret", "imap-secret", "matrix-secret", "PGPASSWORD", "OPENAI_API_KEY"):
            self.assertNotIn(sec, joined)
        # Strips stale rollback overrides & binds working_dir/compose_files readonly
        self.assertEqual(meta["compose_files"], "/srv/dokimasia/compose.yaml")
        self.assertTrue(any("source=/srv/dokimasia,target=/srv/dokimasia,readonly" in arg for arg in cmd))

    def test_spawn_updater_missing_socket_and_already_running(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        check_state = {
            "enabled": True, "channel": "releases", "mode": "apply",
            "deployment_mode": "compose", "available_sha": SHA_B, "available_version": "2026.5.2",
            "status": "update_available", "blocked_shas": {},
        }
        with mock.patch("dokimasia.auto_update._docker_available", return_value=False):
            res = au.spawn_updater(check_state, cfg, now=1800000000.0)
        self.assertEqual(res["status"], "misconfigured")
        self.assertEqual(res.get("blocked_shas"), {})
        self.assertGreater(res.get("next_retry_at", 0), 1800000000.0)
        self.assertTrue(au.outbox_path().is_file())
        au.outbox_path().unlink()

        # Within backoff window, spawn_updater refuses to respawn tightly.
        with mock.patch("dokimasia.auto_update._docker_available", return_value=True), \
             mock.patch("dokimasia.auto_update._run_cmd") as mock_ps:
            res_backoff = au.spawn_updater(check_state, cfg, now=1800000060.0)
        self.assertEqual(res_backoff["status"], "misconfigured")
        mock_ps.assert_not_called()

        # After backoff expires, spawn_updater proceeds normally.
        with mock.patch("dokimasia.auto_update._docker_available", return_value=True), \
             mock.patch("dokimasia.auto_update._run_cmd", return_value=_completed([], stdout="updater-cid\n")):
            res2 = au.spawn_updater(check_state, cfg, now=float(res["next_retry_at"]) + 1.0)
        self.assertEqual(res2["status"], "updating")

    def test_updater_running_and_spawn_handle_docker_ps_failures(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        check_state = {
            "enabled": True, "channel": "releases", "mode": "apply",
            "deployment_mode": "compose", "available_sha": SHA_B, "available_version": "2026.5.2",
            "status": "update_available", "blocked_shas": {},
        }
        for exc in (subprocess.TimeoutExpired(["docker", "ps"], 10), OSError("socket down")):
            with mock.patch("dokimasia.auto_update._docker_available", return_value=True), \
                 mock.patch("dokimasia.auto_update._run_cmd", side_effect=exc):
                self.assertFalse(au._updater_running())

        with mock.patch("dokimasia.auto_update._docker_available", return_value=True), \
             mock.patch("dokimasia.auto_update._run_cmd", side_effect=subprocess.TimeoutExpired(["docker", "ps"], 10)) as mock_run, \
             mock.patch("dokimasia.auto_update._inspect_self_container") as mock_inspect:
            res = au.spawn_updater(check_state, cfg, now=1800000000.0)
        self.assertEqual(res["status"], "error")
        self.assertIn("TimeoutExpired", res["last_result"])
        self.assertEqual(mock_run.call_count, 1)
        mock_inspect.assert_not_called()

    def test_check_watch_lock_free_raises_misconfigured_on_oserror(self):
        import errno
        wlock = self.deploy_run / "watch.lock"
        wlock.touch()
        with mock.patch("dokimasia.auto_update.fcntl.flock", side_effect=OSError(errno.EBADF, "Bad file descriptor")):
            with self.assertRaises(au.MisconfiguredError) as ctx:
                au._check_watch_lock_free()
        self.assertIn("cannot exclusively lock watch.lock", str(ctx.exception))


class AttestedUpdateTests(AutoUpdateTestBase):
    def setUp(self):
        super().setUp()
        rendered = {"services": {"migrate": {"environment": {
            "PGPASSWORD": "owner-fixture", "DOKIMASIA_WORKER_PGPASSWORD": "worker-fixture",
            "UNRELATED_SECRET": "not-for-migration",
        }}}}
        self.enterContext(mock.patch.object(au, "_attested_backup_config", return_value=rendered))
        self.enterContext(mock.patch.object(au, "preflight_backup_readiness", return_value={"ok": True}))

    def _init_git_repo(self, *, bridge=False) -> tuple[str, str]:
        git_base = ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com"]
        subprocess.run(["git", "init", "-b", "main"], cwd=self.watch_root, check=True, capture_output=True)
        (self.watch_root / "deploy" / "sql").mkdir(parents=True, exist_ok=True)
        (self.watch_root / "deploy" / "sql" / "001-baseline.sql").write_text("-- 1\n", encoding="utf-8")
        subprocess.run([*git_base, "add", "."], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run([*git_base, "commit", "-m", "v1"], cwd=self.watch_root, check=True, capture_output=True)
        old_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()

        if bridge:
            (self.watch_root / "scripts").mkdir()
            path = self.watch_root / "scripts/dokimasia-upgrade-host.py"
            if bridge == "symlink":
                path.symlink_to(self.cfg_dir / "external.py")
            else:
                path.write_text("# fixture only\n")
        (self.watch_root / "deploy" / "sql" / "002-extra.sql").write_text("-- 2\n", encoding="utf-8")
        subprocess.run([*git_base, "add", "."], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run([*git_base, "commit", "-m", "v2"], cwd=self.watch_root, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()
        subprocess.run(["git", "tag", "v2026.5.2", new_sha], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run(["git", "reset", "--hard", old_sha], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", "git@github.com:rvleij/dokimasia.git"], cwd=self.watch_root, check=True, capture_output=True)
        return old_sha, new_sha

    @staticmethod
    def _pulled(cmd, sha):
        return _completed(cmd, stdout=json.dumps({
            "event": "pulled_and_verified", "tag": f"dokimasia:deploy-20261215-{sha[:7]}",
            "image_id": DIGEST_IDX, "sha": sha,
        }))

    def _bridge_fixture(self, *, helper=True, exit_code=0, verify_old=True,
                        changed_record=False, image_id=DIGEST_IDX, schema="2", extractor=False):
        """Use real Git in the disposable checkout and stub every external operation."""
        from dokimasia import deployed
        old, target = self._init_git_repo(bridge=helper)
        self.old, self.target = old, target
        self.enterContext(mock.patch.object(deployed, "CONFIG", self.cfg_dir))
        self.enterContext(mock.patch.object(deployed, "ROOT", self.watch_root))
        self.enterContext(mock.patch.dict(os.environ, {
            "DOKIMASIA_COMPOSE_BASE": "", "DOKIMASIA_COMPOSE_SCHEMA": "1",
        }))
        record = self.cfg_dir / "deployed.json"
        record.write_text(json.dumps({"commit": old}))
        self.calls = []
        self.tag = f"dokimasia:deploy-20261215-{target[:7]}"
        self.ext_tag = "dokimasia:extractor-20261215-1234567"
        self.backup = self.enterContext(mock.patch.object(au, "backup_database_if_migrating",
                                                         return_value=("", 1)))
        run = au._run_cmd
        self.verifies = 0

        def fake(cmd, **kwargs):
            self.calls.append(cmd)
            if cmd[0] == "git":
                if cmd[3] == "fetch":
                    return _completed(cmd)
                return run(cmd, **kwargs)
            if Path(cmd[1]).name == "dokimasia-release-train.py":
                if "pull-extractor" in cmd:
                    return _completed(cmd, stdout=json.dumps({"tag": self.ext_tag}))
                self.assertIn("pull", cmd)
                return self._pulled(cmd, target)
            if cmd[:3] == ["docker", "image", "inspect"]:
                self.assertEqual(cmd[-1], self.tag)
                self.assertIn("org.dokimasia.requires_compose_schema", cmd[-2])
                return _completed(cmd, stdout=f"{image_id} {json.dumps(schema)}\n")
            if cmd[:2] == ["docker", "inspect"]:
                return _completed(cmd, rc=1)  # no existing extractor
            if Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                self.assertEqual(Path(cmd[1]), au.APP / "scripts/dokimasia-deploy.py")
                self.verifies += 1
                return _completed(cmd, rc=0 if self.verifies == 1 or verify_old else 1)
            if Path(cmd[1]).name == "dokimasia-upgrade-host.py":
                self.assertEqual(self._head(), target)
                self.assertEqual(kwargs["env"]["DOKIMASIA_BRIDGE_MODE"], "1")
                if isinstance(exit_code, Exception):
                    raise exit_code
                if changed_record:
                    record.write_text(json.dumps({"commit": target}))
                return _completed(cmd, rc=exit_code, stderr="fixture-private")
            raise AssertionError(f"unexpected legacy operation {cmd[:3]}")

        self.enterContext(mock.patch.object(au, "_run_cmd", side_effect=fake))
        self.apply_args = dict(
            target_sha=target, target_version="2026.5.2", channel="releases",
            app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{target}",
            extractor_ref=f"ghcr.io/rvleij/dokimasia-extractor:sha-{target}" if extractor else "",
            cfg=inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply"),
        )

    def _head(self):
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()

    def _assert_hold(self, reason):
        result = au.apply_attested_update(**self.apply_args)
        self.assertEqual(self._head(), self.old)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["last_result"], reason)
        self.assertEqual(result["last_action_required_sha"], self.target)
        self.assertNotIn(self.target, result["blocked_shas"])
        self.assertEqual([item["event"] for item in json.loads(au.outbox_path().read_text())["items"]],
                         ["action_required"])
        self.backup.assert_not_called()

    def test_bridge_external_compose_holds_before_merge_and_deduplicates(self):
        self._bridge_fixture()
        base = self.cfg_dir / "compose.prod.yaml"
        base.write_text("# external")
        base.chmod(0o444)
        self._assert_hold("external compose layout")
        self._assert_hold("external compose layout")
        self.assertFalse(any("--ff-only" in cmd for cmd in self.calls))

    def test_bridge_private_compose_inside_repo_holds_before_merge(self):
        self._bridge_fixture()
        from dokimasia import deployed
        in_repo_cfg = self.watch_root / "config"
        in_repo_cfg.mkdir(exist_ok=True)
        (in_repo_cfg / "compose.prod.yaml").write_text("# private prod compose inside repo\n")
        (in_repo_cfg / "deployed.json").write_text(json.dumps({"commit": self.old}))
        # 1. Auto-detected CONFIG/compose.prod.yaml with DOKIMASIA_COMPOSE_BASE unset.
        with mock.patch.object(deployed, "CONFIG", in_repo_cfg), \
             mock.patch.dict(os.environ, {
                 "DOKIMASIA_CONFIG_DIR": str(in_repo_cfg),
                 "DOKIMASIA_COMPOSE_BASE": "",
             }):
            self._assert_hold("external compose layout")
        # 2. Explicit DOKIMASIA_COMPOSE_BASE pointing to private in-repo Compose file.
        with mock.patch.object(deployed, "CONFIG", in_repo_cfg), \
             mock.patch.dict(os.environ, {
                 "DOKIMASIA_CONFIG_DIR": str(in_repo_cfg),
                 "DOKIMASIA_COMPOSE_BASE": str(in_repo_cfg / "compose.prod.yaml"),
             }):
            self._assert_hold("external compose layout")
        self.assertFalse(any("--ff-only" in cmd for cmd in self.calls))
        self.assertFalse((self.watch_root / ".env").exists())

    def test_bridge_missing_candidate_helper_holds_before_merge(self):
        self._bridge_fixture(helper=False)
        self._assert_hold("missing host upgrade helper")
        self.assertFalse(any("--ff-only" in cmd for cmd in self.calls))

    def test_bridge_rejects_candidate_helper_symlink(self):
        self._bridge_fixture(helper="symlink")
        self._assert_hold("missing host upgrade helper")
        self.assertFalse(any("--ff-only" in cmd for cmd in self.calls))

    def test_bridge_resolves_relative_compose_override_outside_repo(self):
        self._bridge_fixture()
        base = self.cfg_dir / "external.yaml"
        base.write_text("# external")
        (self.watch_root / "custom.yaml").symlink_to(base)
        os.environ["DOKIMASIA_COMPOSE_BASE"] = "custom.yaml"
        self._assert_hold("external compose layout")
        self.assertFalse(any("--ff-only" in cmd for cmd in self.calls))

    def test_bridge_delegates_after_fast_forward_without_legacy_cutover(self):
        self._bridge_fixture(extractor=True)
        result = au.apply_attested_update(**self.apply_args)
        self.assertEqual(result["status"], "updated")
        self.assertEqual(self.verifies, 1)
        self.backup.assert_not_called()
        self.assertEqual(self.calls[-1], [
            au.sys.executable, str(self.watch_root / "scripts/dokimasia-upgrade-host.py"),
            "--attested-bridge", "--target-sha", self.target, "--tag", self.tag,
            "--extractor-tag", self.ext_tag,
        ])

    def test_bridge_custom_edits_hold_after_verified_reset(self):
        self._bridge_fixture(exit_code=76)
        self._assert_hold("custom managed files")
        self.assertEqual(self.verifies, 2)
        self.assertIn(["reset", "--keep", self.old], [cmd[3:] for cmd in self.calls])

    def _assert_bridge_failure(self, status, head):
        with self.assertRaises(au.PermanentUpdateError):
            au.apply_attested_update(**self.apply_args)
        self.assertEqual(self._head(), head)
        state = json.loads(au.state_path().read_text())
        self.assertEqual(state["status"], status)
        self.assertIn(self.target, state["blocked_shas"])
        self.assertNotIn("fixture-private", au.state_path().read_text() + au.outbox_path().read_text())

    def test_bridge_preserves_tracked_edits_made_during_cutover(self):
        self._bridge_fixture(exit_code=1)
        tracked = self.watch_root / "deploy/sql/001-baseline.sql"
        run = au._run_cmd

        def concurrent_edit(cmd, **kwargs):
            proc = run(cmd, **kwargs)
            if "--attested-bridge" in cmd:
                tracked.write_text("-- operator edit\n")
            return proc

        with mock.patch.object(au, "_run_cmd", side_effect=concurrent_edit):
            self._assert_bridge_failure("failed", self.target)
        self.assertEqual(tracked.read_text(), "-- operator edit\n")
        self.assertFalse(any("reset" in cmd for cmd in self.calls))

    def test_bridge_timeout_follows_verified_rollback(self):
        self._bridge_fixture(exit_code=subprocess.TimeoutExpired(["/local/fixture-private"], 900))
        self._assert_bridge_failure("blocked", self.old)

    def test_bridge_launch_error_requires_proven_rollback(self):
        self._bridge_fixture(exit_code=OSError("fixture-private"), verify_old=False)
        self._assert_bridge_failure("failed", self.target)

    def test_bridge_failure_rolls_back_and_blocks(self):
        self._bridge_fixture(exit_code=1)
        self._assert_bridge_failure("blocked", self.old)
        self.assertEqual(json.loads(au.outbox_path().read_text())["items"][-1]["event"], "rolled_back")

    def test_bridge_custom_edits_no_reset_after_failed_predecessor_verify(self):
        self._bridge_fixture(exit_code=76, verify_old=False)
        self._assert_bridge_failure("failed", self.target)

    def test_bridge_custom_edits_no_reset_after_changed_record(self):
        self._bridge_fixture(exit_code=76, changed_record=True)
        self._assert_bridge_failure("failed", self.target)

    def test_bridge_rejects_retagged_image_before_merge(self):
        self._bridge_fixture(image_id=DIGEST_CFG)
        with self.assertRaises(au.RegistryError):
            au.apply_attested_update(**self.apply_args)
        self.assertEqual(self._head(), self.old)

    def test_bridge_rejects_malformed_local_schema_before_merge(self):
        self._bridge_fixture(schema=" 2")
        with self.assertRaises(au.RegistryError):
            au.apply_attested_update(**self.apply_args)
        self.assertEqual(self._head(), self.old)

    def test_https_fetch_url_conversion_and_validation(self):
        self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True)
        self.assertEqual(au._https_fetch_url(self.watch_root, cfg), "https://github.com/rvleij/dokimasia.git")
        subprocess.run(["git", "remote", "set-url", "origin", "ssh://git@github.com/rvleij/dokimasia.git"], cwd=self.watch_root, check=True, capture_output=True)
        self.assertEqual(au._https_fetch_url(self.watch_root, cfg), "https://github.com/rvleij/dokimasia.git")
        subprocess.run(["git", "remote", "set-url", "origin", "https://user:pw@github.com/rvleij/dokimasia.git"], cwd=self.watch_root, check=True, capture_output=True)
        with self.assertRaises(au.MisconfiguredError):
            au._https_fetch_url(self.watch_root, cfg)

    def test_attested_preflight_rollback_and_happy_path(self):
        old_sha, new_sha = self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")

        # 1. Dirty repo fails preflight without blocking target SHA.
        (self.watch_root / "deploy" / "sql" / "001-baseline.sql").write_text("-- dirty\n", encoding="utf-8")
        with self.assertRaises(au.MisconfiguredError):
            au.apply_attested_update(
                target_sha=new_sha, target_version="2026.5.2", channel="releases",
                app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
            )
        subprocess.run(["git", "checkout", "--", "."], cwd=self.watch_root, check=True, capture_output=True)

        # 1b. releases channel rejects target commit lacking a stable vYYYY.M.N tag.
        subprocess.run(["git", "tag", "-d", "v2026.5.2"], cwd=self.watch_root, check=True, capture_output=True)
        real_run = au._run_cmd

        def fake_untagged(cmd, **kwargs):
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                raise AssertionError("release-train pull must not run on untagged commit")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_untagged):
            with self.assertRaises(au.MisconfiguredError):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
        subprocess.run(["git", "tag", "v2026.5.2", new_sha], cwd=self.watch_root, check=True, capture_output=True)

        # 2. Deploy failure when deployed.json + ops stay on old_sha -> git reset --keep old_sha + rolled_back
        calls: list[list[str]] = []

        def fake_run_rollback(cmd, **kwargs):
            calls.append(cmd)
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py" and "pull" in cmd:
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "deploy":
                return _completed(cmd, rc=1, stderr="unhealthy")
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, rc=0, stdout=DIGEST_IDX + "\n")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run_rollback), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-b1.dump", 1)):
            with self.assertRaises(au.PermanentUpdateError):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
        head_after_rb = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()
        self.assertEqual(head_after_rb, old_sha)
        st_rb = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_rb["status"], "blocked")
        self.assertIn(new_sha, st_rb["blocked_shas"])
        out_items = json.loads(au.outbox_path().read_text(encoding="utf-8"))["items"]
        self.assertEqual(out_items[-1]["event"], "rolled_back")
        self.assertTrue(any(c[:4] == ["git", "-c", f"safe.directory={self.watch_root}", "fetch"] and "--" in c for c in calls))

        # 3. Happy path with operator_integrity=true executes backup -> merge --ff-only -> deploy -> migrate -> verify -> integrity check
        self._write_instance(
            """
            [instance]
            name = "Test"
            language = "en"
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"

            [features]
            operator_integrity = true
            """
        )
        seq: list[str] = []
        captured_envs: list[dict] = []
        captured_cmds: list[list[str]] = []

        def fake_run_happy(cmd, **kwargs):
            captured_cmds.append(cmd)
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py":
                env = kwargs["env"]
                if cmd[2] == "migrate":
                    self.assertIn("owner-fixture", env["DOKIMASIA_DSN"])
                    self.assertEqual(env["DOKIMASIA_WORKER_PGPASSWORD"], "worker-fixture")
                    self.assertNotIn("UNRELATED_SECRET", env)
                else:
                    self.assertNotIn("owner-fixture", str(env))
                seq.append(f"deploy:{cmd[2]}")
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                seq.append("release-train:pull")
                if isinstance(kwargs.get("env"), dict):
                    captured_envs.append(dict(kwargs["env"]))
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                seq.append("git:fetch")
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "merge":
                seq.append("git:merge")
                return real_run(cmd, **kwargs)
            if cmd[:3] == ["docker", "inspect", "-f"] and cmd[-1] == "dokimasia-admin":
                return _completed(cmd, rc=0, stdout=f"true {DIGEST_IDX}\n")
            if cmd[:2] == ["docker", "exec"] and "dokimasia.integrity" in cmd:
                self.assertIn("dokimasia-admin", cmd)
                self.assertNotIn("dokimasia-ops", cmd)
                self.assertIn("--dry-run", cmd)
                seq.append("integrity:check")
                return _completed(cmd, rc=0, stdout=json.dumps({"verdict": "ok"}))
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run_happy), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-b2.dump", 1)):
            res_ok = au.apply_attested_update(
                target_sha=new_sha, target_version="2026.5.2", channel="releases",
                app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
            )
        self.assertEqual(res_ok["status"], "updated")
        self.assertEqual(res_ok["blocked_shas"], {})
        self.assertEqual(
            seq,
            ["deploy:verify", "git:fetch", "release-train:pull", "git:merge", "deploy:deploy", "deploy:migrate", "deploy:verify", "integrity:check"],
        )
        # Pre-merge verify uses current container's APP deploy CLI; post-merge deploy/migrate/verify
        # MUST execute candidate repo_root's deploy CLI so new COMPONENTS registries match HEAD.
        deploy_cmds = [c for c in captured_cmds if len(c) >= 3 and Path(c[1]).name == "dokimasia-deploy.py"]
        self.assertEqual(len(deploy_cmds), 4)
        self.assertEqual(Path(deploy_cmds[0][1]).resolve(), (au.APP / "scripts/dokimasia-deploy.py").resolve())
        expected_post_cli = (self.watch_root / "scripts/dokimasia-deploy.py").resolve()
        for post_cmd in deploy_cmds[1:]:
            self.assertEqual(Path(post_cmd[1]).resolve(), expected_post_cli)
        self.assertTrue(captured_envs)
        p_env = captured_envs[0]
        resolved_root = str(self.watch_root.resolve())
        self.assertEqual(p_env.get("DOKIMASIA_HEALTH_SOURCE_ROOT"), resolved_root)
        cnt = int(p_env.get("GIT_CONFIG_COUNT", "0"))
        self.assertTrue(
            any(
                p_env.get(f"GIT_CONFIG_KEY_{i}") == "safe.directory"
                and p_env.get(f"GIT_CONFIG_VALUE_{i}") == resolved_root
                for i in range(cnt)
            )
        )
        integ_cmd = next(c for c in captured_cmds if c[:2] == ["docker", "exec"] and "dokimasia.integrity" in c)
        self.assertIn("dokimasia-admin", integ_cmd)
        self.assertNotIn("dokimasia-ops", integ_cmd)
        self.assertIn("--dry-run", integ_cmd)
        self.assertIn(f"DOKIMASIA_HEALTH_SOURCE_ROOT={resolved_root}", integ_cmd)

    def test_attested_update_skips_integrity_when_operator_integrity_false(self):
        old_sha, new_sha = self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        self._write_instance(
            """
            [instance]
            name = "Test"
            language = "en"
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"

            [features]
            operator_integrity = false
            """
        )
        real_run = au._run_cmd
        seq: list[str] = []

        def fake_run(cmd, **kwargs):
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py":
                seq.append(f"deploy:{cmd[2]}")
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                seq.append("release-train:pull")
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                seq.append("git:fetch")
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "merge":
                seq.append("git:merge")
                return real_run(cmd, **kwargs)
            if "dokimasia.integrity" in cmd:
                raise AssertionError("integrity check must not run when operator_integrity = false")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-skip.dump", 1)):
            res = au.apply_attested_update(
                target_sha=new_sha, target_version="2026.5.2", channel="releases",
                app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
            )
        self.assertEqual(res["status"], "updated")
        self.assertEqual(res["blocked_shas"], {})
        self.assertEqual(
            seq,
            ["deploy:verify", "git:fetch", "release-train:pull", "git:merge", "deploy:deploy", "deploy:migrate", "deploy:verify"],
        )

        # Post-update verify failure still fails and blocks SHA even with operator_integrity = false.
        subprocess.run(["git", "reset", "--hard", old_sha], cwd=self.watch_root, check=True, capture_output=True)
        verify_calls = 0

        def fake_verify_fail(cmd, **kwargs):
            nonlocal verify_calls
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                verify_calls += 1
                return _completed(cmd, rc=0 if verify_calls == 1 else 1)
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if "dokimasia.integrity" in cmd:
                raise AssertionError("integrity check must not run when operator_integrity = false")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_verify_fail), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-vfail.dump", 1)):
            with self.assertRaisesRegex(au.PermanentUpdateError, "^post-update verify failed$"):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
        st = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st["status"], "failed")
        self.assertIn(new_sha, st["blocked_shas"])
        self.assertEqual(st["blocked_reason"], "post-update verify failed")

    def test_attested_update_fails_on_unproven_integrity_when_enabled(self):
        old_sha, new_sha = self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        self._write_instance(
            """
            [instance]
            name = "Test"
            language = "en"
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"

            [features]
            operator_integrity = true
            """
        )
        real_run = au._run_cmd

        def fake_integrity_unproven(cmd, **kwargs):
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if cmd[:3] == ["docker", "inspect", "-f"] and cmd[-1] == "dokimasia-admin":
                return _completed(cmd, rc=0, stdout=f"true {DIGEST_IDX}\n")
            if cmd[:2] == ["docker", "exec"] and "dokimasia.integrity" in cmd:
                self.assertIn("dokimasia-admin", cmd)
                self.assertNotIn("dokimasia-ops", cmd)
                self.assertIn("--dry-run", cmd)
                return _completed(cmd, rc=1, stdout=json.dumps({"verdict": "unproven"}))
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_integrity_unproven), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-ifail.dump", 1)):
            with self.assertRaisesRegex(au.PermanentUpdateError, "^post-update integrity check failed$"):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
        st = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st["status"], "failed")
        self.assertIn(new_sha, st["blocked_shas"])
        self.assertEqual(st["blocked_reason"], "post-update integrity check failed")

    def test_unwritable_changed_working_tree_dir_raises_misconfigured_before_pull(self):
        old_sha, new_sha = self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        sql_dir = self.watch_root / "deploy" / "sql"
        os.chmod(sql_dir, 0o555)
        self.addCleanup(lambda: sql_dir.exists() and os.chmod(sql_dir, 0o755))
        real_run = au._run_cmd

        def fake_run(cmd, **kwargs):
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                raise AssertionError("release-train pull must not execute when working-tree target dir is unwritable")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run):
            with self.assertRaises(au.MisconfiguredError):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )

    def test_mid_cutover_deploy_failure_preserves_main_and_reports_failed(self):
        old_sha, new_sha = self._init_git_repo()
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        real_run = au._run_cmd
        verify_count = 0

        def fake_partial_cutover(cmd, **kwargs):
            nonlocal verify_count
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                verify_count += 1
                # Pre-update verify passes (1st call); post-failure verify detects partial cutover drift (2nd call)
                return _completed(cmd, rc=0 if verify_count == 1 else 1, stdout='{"failures": [{"unit": "daemon-primary", "reason": "image_id_drift"}]}')
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py" and "pull" in cmd:
                return self._pulled(cmd, new_sha)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=f'{DIGEST_IDX} ""\n')
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "deploy":
                return _completed(cmd, rc=1, stderr="cutover failed (post-017); no automatic restore")
            return real_run(cmd, **kwargs)

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_partial_cutover), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-p1.dump", 1)):
            with self.assertRaisesRegex(au.PermanentUpdateError, "deploy failed mid-cutover"):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.5.2", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )

        # Must NOT reset main back to old_sha when prior deployment no longer verifies intact.
        head_after = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()
        self.assertEqual(head_after, new_sha)
        st = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st["status"], "failed")
        self.assertIn(new_sha, st["blocked_shas"])
        out_items = json.loads(au.outbox_path().read_text(encoding="utf-8"))["items"]
        self.assertEqual(out_items[-1]["event"], "failed")


class ComposeUpdateTests(AutoUpdateTestBase):
    MIGRATION_ENV = dict(PGHOST="postgres", PGUSER="dokimasia", PGPASSWORD="fixture", PGDATABASE="dokimasia")

    def _compose_config_json(self, tag="latest", *, include_migrate=True):
        svcs = {
            "dokimasia": {"image": f"ghcr.io/rvleij/dokimasia:{tag}"},
            "ops": {"image": f"ghcr.io/rvleij/dokimasia-attested:{tag}"},
        }
        if include_migrate:
            svcs["migrate"] = {"image": f"ghcr.io/rvleij/dokimasia:{tag}", "environment": self.MIGRATION_ENV}
        return json.dumps({"services": svcs})

    def test_legacy_host_environment_blocks_update_before_pull(self):
        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="cid-app\n")
            if cmd[:2] == ["docker", "inspect"]:
                return _completed(cmd, stdout=json.dumps([{
                    "Id": "cid-app", "Image": DIGEST_AMD64,
                    "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}},
                }]))
            if "config" in cmd and "--format" in cmd:
                self.assertIn("--env-file", cmd)
                doc = json.loads(self._compose_config_json())
                doc["services"]["portal"] = {"environment": {"PGPASSWORD": "test-marker"}}
                return _completed(cmd, stdout=json.dumps(doc))
            raise AssertionError("unexpected command after preflight")

        with mock.patch.dict(os.environ, {"DOKIMASIA_ENV_FILE": ".env.custom"}), \
                mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run):
            with self.assertRaisesRegex(au.MisconfiguredError, "Update host Compose"):
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2026.5.2", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"],
                    cfg=inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply"),
                )

    def test_tag_pin_guard_and_missing_migrate(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        for bad_tag, include_migrate in (("v2026.5.0", True), ("edge", True), ("latest", False)):
            with self.subTest(bad_tag=bad_tag, include_migrate=include_migrate):
                def fake_run(cmd, **kwargs):
                    if cmd[:2] == ["docker", "ps"]:
                        return _completed(cmd, stdout="cid-app\ncid-ops\n")
                    if cmd[:2] == ["docker", "inspect"]:
                        return _completed(cmd, stdout=json.dumps([
                            {"Id": "cid-app", "Image": DIGEST_AMD64, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                            {"Id": "cid-ops", "Image": DIGEST_AMD64, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                        ]))
                    if "config" in cmd and "--format" in cmd:
                        return _completed(cmd, stdout=self._compose_config_json(bad_tag, include_migrate=include_migrate))
                    raise AssertionError(cmd)

                with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run):
                    with self.assertRaises(au.MisconfiguredError):
                        au.apply_compose_update(
                            target_sha=SHA_B, target_version="2026.5.2", channel="releases",
                            compose_project="dokimasia", compose_wd="/srv/dokimasia",
                            compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                        )

    def test_revision_mismatch_pre_and_post_migration_rollback_and_cli_breaker(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        prev_app = "sha256:" + "5" * 64
        prev_ops = "sha256:" + "6" * 64
        new_app = "sha256:" + "7" * 64
        new_ops = "sha256:" + "8" * 64

        def base_run(cmd, *, rev_app=SHA_B, up_healthy=True, db_ver_seq=(1, 1), tag_calls=None):
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="cid-app\ncid-ops\n")
            if cmd[:2] == ["docker", "inspect"] and "cid-app" in cmd:
                if base_run.stage == "initial":
                    base_run.stage = "post_up"
                    return _completed(cmd, stdout=json.dumps([
                        {"Id": "cid-app", "Image": prev_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                        {"Id": "cid-ops", "Image": prev_ops, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                    ]))
                return _completed(cmd, stdout=json.dumps([
                    {"Id": "cid-app", "Image": new_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                    {"Id": "cid-ops", "Image": new_ops, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                ]))
            if "config" in cmd and "--format" in cmd:
                return _completed(cmd, stdout=self._compose_config_json("latest"))
            if cmd[:2] == ["docker", "pull"]:
                return _completed(cmd, rc=0)
            if cmd[:3] == ["docker", "image", "inspect"]:
                ref = cmd[3]
                is_ops = "attested" in ref
                img_id = new_ops if is_ops else new_app
                return _completed(cmd, stdout=json.dumps([{"Id": img_id, "Config": {"Labels": {"org.opencontainers.image.revision": rev_app}}}]))
            if "migrate" in cmd and "--verify" not in cmd:
                return _completed(cmd, rc=0)
            if "up" in cmd and "--force-recreate" not in cmd:
                return _completed(cmd, rc=0)
            if cmd[:2] == ["docker", "tag"]:
                if tag_calls is not None:
                    tag_calls.append(cmd)
                return _completed(cmd, rc=0)
            if "up" in cmd and "--force-recreate" in cmd:
                base_run.stage = "rolled_back"
                return _completed(cmd, rc=0)
            raise AssertionError(f"unexpected cmd: {cmd}")

        # Wrap inspect to return previous images once rolled_back stage is reached
        def smart_run(cmd, *, rev_app=SHA_B, tag_calls=None):
            if cmd[:2] == ["docker", "inspect"] and "cid-app" in cmd and base_run.stage == "rolled_back":
                return _completed(cmd, stdout=json.dumps([
                    {"Id": "cid-app", "Image": prev_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                    {"Id": "cid-ops", "Image": prev_ops, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                ]))
            return base_run(cmd, rev_app=rev_app, tag_calls=tag_calls)

        # 1. Pulled revision != target_sha -> RegistryError restores pulled tags & never blocks SHA
        base_run.stage = "initial"
        rev_tag_calls: list[list[str]] = []
        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=lambda c, **kw: smart_run(c, rev_app=SHA_A, tag_calls=rev_tag_calls)):
            with self.assertRaises(au.RegistryError):
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2026.5.2", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )
        self.assertTrue(rev_tag_calls)

        # 2. Pre-migration health failure -> uniform docker tag rollback + post-rollback health check
        base_run.stage = "initial"
        tag_calls: list[list[str]] = []
        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=lambda c, **kw: smart_run(c, tag_calls=tag_calls)), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=2), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-c.dump", 1)), \
             mock.patch("dokimasia.auto_update._wait_compose_services_healthy", side_effect=[False, True]), \
             mock.patch("dokimasia.auto_update._discover_postgres_container", return_value="pg1"), \
             mock.patch("dokimasia.auto_update._query_db_migration_version", return_value=1):
            with self.assertRaises(au.PermanentUpdateError):
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2026.5.2", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )
        self.assertEqual(len(tag_calls), 2)
        self.assertEqual(list(self.deploy_run.glob("auto-update-rollback-*")), [])
        st_pre = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_pre["status"], "blocked")
        self.assertIn(SHA_B, st_pre["blocked_shas"])

        # 2b. Unhealthy restored containers report rollback incomplete (status='failed')
        au.clear_blocked()
        base_run.stage = "initial"
        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=lambda c, **kw: smart_run(c)), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=2), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-c1b.dump", 1)), \
             mock.patch("dokimasia.auto_update._wait_compose_services_healthy", side_effect=[False, False]), \
             mock.patch("dokimasia.auto_update._discover_postgres_container", return_value="pg1"), \
             mock.patch("dokimasia.auto_update._query_db_migration_version", return_value=1):
            with self.assertRaises(au.PermanentUpdateError) as cm_rb:
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2026.5.2", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )
        self.assertIn("rollback incomplete", str(cm_rb.exception))
        st_incomplete = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_incomplete["status"], "failed")

        # 3. Post-migration failure does NOT roll back containers and records failed + blocks SHA
        base_run.stage = "initial"
        post_tag_calls: list[list[str]] = []
        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=lambda c, **kw: smart_run(c, rev_app=SHA_C, tag_calls=post_tag_calls)), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=2), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-c2.dump", 1)), \
             mock.patch("dokimasia.auto_update._wait_compose_services_healthy", return_value=False), \
             mock.patch("dokimasia.auto_update._discover_postgres_container", return_value="pg1"), \
             mock.patch("dokimasia.auto_update._query_db_migration_version", return_value=2):
            with self.assertRaises(au.PermanentUpdateError):
                au.apply_compose_update(
                    target_sha=SHA_C, target_version="2026.5.3", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )
        self.assertEqual(post_tag_calls, [])
        st_post = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_post["status"], "failed")
        self.assertIn(SHA_C, st_post["blocked_shas"])

        # 4. --run-detached never blocks SHA on MisconfiguredError or BackupError, blocks on PermanentUpdateError
        au.clear_blocked()
        err_buf = io.StringIO()
        with mock.patch("dokimasia.auto_update.apply_compose_update", side_effect=au.MisconfiguredError("bad mount")), \
             mock.patch("sys.stderr", err_buf):
            rc = au.main(["--run-detached", "--track", "compose", "--target-sha", SHA_A, "--channel", "releases"])
        self.assertEqual(rc, 1)
        st_misc = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_misc["status"], "misconfigured")
        self.assertEqual(st_misc["blocked_shas"], {})

        err_buf_bk = io.StringIO()
        with mock.patch("dokimasia.auto_update.apply_compose_update", side_effect=au.BackupError("pg_dump failed")), \
             mock.patch("sys.stderr", err_buf_bk):
            rc_bk = au.main(["--run-detached", "--track", "compose", "--target-sha", SHA_A, "--channel", "releases"])
        self.assertEqual(rc_bk, 1)
        st_bk = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_bk["status"], "failed")
        self.assertEqual(st_bk["blocked_shas"], {})
        self.assertEqual(st_bk["failed_sha"], SHA_A)
        self.assertEqual(st_bk["failed_attempts"], 1)
        self.assertGreater(st_bk["next_retry_at"], st_bk["checked_at"])
        self.assertNotIn("misconfigured_sha", st_bk)

        err_buf2 = io.StringIO()
        with mock.patch("dokimasia.auto_update.apply_compose_update", side_effect=au.PermanentUpdateError("boom")), \
             mock.patch("sys.stderr", err_buf2):
            rc2 = au.main(["--run-detached", "--track", "compose", "--target-sha", SHA_A, "--channel", "releases"])
        self.assertEqual(rc2, 1)
        st_perm = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st_perm["status"], "blocked")
        self.assertIn(SHA_A, st_perm["blocked_shas"])
        self.assertNotIn("failed_sha", st_perm)
        self.assertNotIn("next_retry_at", st_perm)

    def test_compose_update_infers_live_container_env_and_restores_tags_on_pre_migrate_fail(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="edge", mode="apply")
        prev_app = "sha256:" + "5" * 64
        prev_ops = "sha256:" + "6" * 64
        prev_ext = "sha256:" + "a" * 64
        new_id = "sha256:" + "7" * 64
        captured_compose_envs: list[dict] = []
        tag_calls: list[list[str]] = []

        live_inspect = [
            {
                "Id": "cid-app",
                "Image": prev_app,
                "Config": {
                    "Image": "ghcr.io/rvleij/dokimasia:edge",
                    "Env": ["DOKIMASIA_ATTACHMENT_EXTRACTION=1", "PGUSER=customuser", "DOKIMASIA_CONFIG_DIR=/config"],
                    "Labels": {"com.docker.compose.service": "dokimasia"},
                },
            },
            {
                "Id": "cid-ops",
                "Image": prev_ops,
                "Config": {
                    "Image": "ghcr.io/rvleij/dokimasia-attested:edge",
                    "Labels": {"com.docker.compose.service": "ops"},
                },
                "HostConfig": {"GroupAdd": ["994"]},
                "Mounts": [{"Type": "bind", "Source": "/srv/dokimasia/config", "Destination": "/config", "RW": False}],
            },
            {
                "Id": "cid-ext",
                "Image": prev_ext,
                "Config": {
                    "Image": "ghcr.io/rvleij/dokimasia-extractor:edge",
                    "Labels": {"com.docker.compose.service": "attachment-extractor"},
                },
            },
            {
                "Id": "cid-portal",
                "Image": prev_app,
                "Config": {
                    "Image": "ghcr.io/rvleij/dokimasia:edge",
                    "Cmd": ["--bind", "127.0.0.1", "--port", "8793"],
                    "Labels": {"com.docker.compose.service": "portal"},
                },
                "HostConfig": {"PortBindings": {"8793/tcp": [{"HostPort": "9873"}]}},
            },
        ]

        def fake_run(cmd, **kwargs):
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="cid-app\ncid-ops\ncid-ext\ncid-portal\n")
            if cmd[:2] == ["docker", "inspect"]:
                return _completed(cmd, stdout=json.dumps(live_inspect))
            if "config" in cmd and "--format" in cmd:
                captured_compose_envs.append(dict(kwargs.get("env") or {}))
                return _completed(cmd, stdout=json.dumps({
                    "services": {
                        "dokimasia": {"image": "ghcr.io/rvleij/dokimasia:edge"},
                        "ops": {"image": "ghcr.io/rvleij/dokimasia-attested:edge"},
                        "attachment-extractor": {"image": "ghcr.io/rvleij/dokimasia-extractor:edge"},
                        "portal": {"image": "ghcr.io/rvleij/dokimasia:edge"},
                        "migrate": {"image": "ghcr.io/rvleij/dokimasia:edge",
                                    "environment": dict(self.MIGRATION_ENV, PGUSER=kwargs["env"]["PGUSER"])},
                    }
                }))
            if cmd[:2] == ["docker", "pull"]:
                return _completed(cmd, rc=0)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=json.dumps([{"Id": new_id, "Config": {"Labels": {"org.opencontainers.image.revision": SHA_B}}}]))
            if "migrate" in cmd:
                captured_compose_envs.append(dict(kwargs.get("env") or {}))
                return _completed(cmd, rc=1, stderr="migrate failed early")
            if cmd[:2] == ["docker", "tag"]:
                tag_calls.append(cmd)
                return _completed(cmd, rc=0)
            raise AssertionError(f"unexpected cmd: {cmd}")

        with mock.patch.dict(os.environ, {"DOKIMASIA_CONFIG_DIR": "/config", "DOKIMASIA_PORTAL_PORT": ""}), \
             mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=2), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-d.dump", 1)) as mock_bk, \
             mock.patch("dokimasia.auto_update._discover_postgres_container", return_value="pg1"), \
             mock.patch("dokimasia.auto_update._query_db_migration_version", return_value=1):
            with self.assertRaises(au.PermanentUpdateError):
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2099.1.0", channel="edge",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )

        self.assertEqual(mock_bk.call_args.kwargs["rendered"]["services"]["migrate"]["environment"]["PGUSER"], "customuser")

        self.assertTrue(len(captured_compose_envs) >= 2)
        cenv = captured_compose_envs[0]
        self.assertEqual(cenv.get("DOKIMASIA_ATTACHMENT_EXTRACTION"), "1")
        self.assertEqual(cenv.get("DOCKER_GID"), "994")
        self.assertEqual(cenv.get("DOKIMASIA_PORTAL_PORT"), "9873")
        self.assertEqual(cenv.get("DOKIMASIA_PORTAL_BIND"), "127.0.0.1")
        self.assertEqual(cenv.get("DOKIMASIA_IMAGE_TAG"), "edge")
        self.assertEqual(cenv.get("PGUSER"), "customuser")
        self.assertNotIn("DOKIMASIA_CONFIG_DIR", cenv)
        # Uniform local image tags restored after pre-start migrate failure
        self.assertEqual(len(tag_calls), 3)

    def test_run_detached_unexpected_exception_records_error_and_notifies(self):
        au.clear_blocked()
        err_buf = io.StringIO()
        with mock.patch("dokimasia.auto_update.apply_attested_update", side_effect=OSError(9, "Bad file descriptor")), \
             mock.patch("sys.stderr", err_buf):
            rc = au.main([
                "--run-detached", "--track", "attested",
                "--target-sha", SHA_A, "--target-version", "2026.12.7", "--channel", "edge",
            ])
        self.assertEqual(rc, 1)
        st = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st["status"], "error")
        self.assertIn("OSError", st["last_result"])
        self.assertEqual(st["blocked_shas"], {})
        payload = json.loads(err_buf.getvalue().strip())
        self.assertEqual(payload["status"], "error")
        self.assertTrue(au.outbox_path().is_file())
        outbox = json.loads(au.outbox_path().read_text(encoding="utf-8"))
        self.assertEqual(len(outbox["items"]), 1)
        self.assertIn("OSError", outbox["items"][0]["text"])
        au.outbox_path().unlink()

        err_buf2 = io.StringIO()
        with mock.patch("dokimasia.auto_update.apply_compose_update", side_effect=RuntimeError("boom")), \
             mock.patch("dokimasia.auto_update.enqueue_notification", side_effect=OSError("notify disk full")), \
             mock.patch("sys.stderr", err_buf2):
            rc2 = au.main([
                "--run-detached", "--track", "compose",
                "--target-sha", SHA_B, "--target-version", "2026.12.7", "--channel", "releases",
            ])
        self.assertEqual(rc2, 1)
        st2 = json.loads(au.state_path().read_text(encoding="utf-8"))
        self.assertEqual(st2["status"], "error")
        self.assertIn("RuntimeError", st2["last_result"])
        self.assertEqual(st2["blocked_shas"], {})
        payload2 = json.loads(err_buf2.getvalue().strip())
        self.assertEqual(payload2["status"], "error")

    def test_four_part_hotfix_release_tag_support(self):
        for valid in ("v2026.12.19", "v2026.12.19.1", "v2026.12.19.12"):
            self.assertIsNotNone(au._STABLE_RELEASE_TAG_RE.fullmatch(valid), valid)
        for invalid in ("v2026.12", "v2026.12.19-rc1", "v2026.12.19.1-rc1", "2026.12.19.1", "v2026.12.19.1.2"):
            self.assertIsNone(au._STABLE_RELEASE_TAG_RE.fullmatch(invalid), invalid)
        self.assertLess(au._parse_ver("2026.12.19"), au._parse_ver("2026.12.19.1"))
        self.assertLess(au._parse_ver("2026.12.19.1"), au._parse_ver("2026.12.19.2"))
        self.assertLess(au._parse_ver("2026.12.19.9"), au._parse_ver("2026.12.20"))

    def test_compose_update_uses_no_deps_for_both_migrate_commands_and_recreates_admin_last(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        prev_app = "sha256:" + "1" * 64
        prev_ops = "sha256:" + "2" * 64
        prev_adm = "sha256:" + "3" * 64
        new_app = "sha256:" + "a" * 64
        new_ops = "sha256:" + "b" * 64
        new_adm = "sha256:" + "c" * 64

        recorded: list[list[str]] = []
        stage = {"n": 0}

        def fake_run(cmd, **kwargs):
            recorded.append(list(cmd))
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="cid-app\ncid-ops\ncid-adm\n")
            if cmd[:2] == ["docker", "inspect"]:
                if stage["n"] == 0:
                    stage["n"] = 1
                    return _completed(cmd, stdout=json.dumps([
                        {"Id": "cid-app", "Image": prev_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                        {"Id": "cid-ops", "Image": prev_ops, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                        {"Id": "cid-adm", "Image": prev_adm, "Config": {"Labels": {"com.docker.compose.service": "admin"}}},
                    ]))
                return _completed(cmd, stdout=json.dumps([
                    {"Id": "cid-app", "Image": new_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                    {"Id": "cid-ops", "Image": new_ops, "Config": {"Labels": {"com.docker.compose.service": "ops"}}},
                    {"Id": "cid-adm", "Image": new_adm, "Config": {"Labels": {"com.docker.compose.service": "admin"}}},
                ]))
            if "config" in cmd and "--format" in cmd:
                return _completed(cmd, stdout=json.dumps({
                    "services": {
                        "dokimasia": {"image": "ghcr.io/rvleij/dokimasia:latest"},
                        "ops": {"image": "ghcr.io/rvleij/dokimasia:latest"},
                        "admin": {"image": "ghcr.io/rvleij/dokimasia-attested:latest"},
                        "migrate": {"image": "ghcr.io/rvleij/dokimasia:latest", "environment": self.MIGRATION_ENV},
                    }
                }))
            if cmd[:2] == ["docker", "pull"]:
                return _completed(cmd, rc=0)
            if cmd[:3] == ["docker", "image", "inspect"]:
                img_id = new_adm if "attested" in cmd[3] else new_app
                return _completed(cmd, stdout=json.dumps([{
                    "Id": img_id,
                    "Config": {"Labels": {"org.opencontainers.image.revision": SHA_B}},
                }]))
            if "run" in cmd and "migrate" in cmd:
                return _completed(cmd, rc=0)
            if "up" in cmd:
                return _completed(cmd, rc=0)
            raise AssertionError(f"unexpected cmd: {cmd}")

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=24), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("pre-update-1.dump", 24)), \
             mock.patch("dokimasia.auto_update._wait_compose_services_healthy", return_value=True):
            res = au.apply_compose_update(
                target_sha=SHA_B, target_version="2026.12.21", channel="releases",
                compose_project="dokimasia", compose_wd="/srv/dokimasia",
                compose_files=["/srv/dokimasia/compose.yaml", "/srv/dokimasia/deploy/compose.auto-update.yaml"],
                cfg=cfg,
            )

        self.assertEqual(res["status"], "updated")
        mig_cmds = [c for c in recorded if "run" in c and "migrate" in c]
        self.assertEqual(len(mig_cmds), 2, mig_cmds)
        mig_apply, mig_verify = mig_cmds[0], mig_cmds[1]
        # Both one-shot migrate commands MUST pass --no-deps so postgres is never recreated.
        self.assertIn("--no-deps", mig_apply)
        self.assertIn(f"DOKIMASIA_MIGRATE_COMMIT={SHA_B}", mig_apply)
        self.assertIn("--no-deps", mig_verify)
        self.assertIn("--verify", mig_verify)

        # Admin MUST be recreated LAST after non-admin services and migrate --verify!
        up_cmds = [c for c in recorded if "up" in c]
        self.assertEqual(len(up_cmds), 2, up_cmds)
        self.assertNotIn("admin", up_cmds[0])
        self.assertEqual(up_cmds[1][-1], "admin")
        self.assertLess(recorded.index(mig_verify), recorded.index(up_cmds[1]))
        tx = json.loads((au._ops_state_dir() / "update-tx.json").read_text(encoding="utf-8"))
        self.assertEqual(tx["phase"], "completed")

    def test_compose_update_unavailable_db_fails_safely_before_app_cutover(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        prev_app = "sha256:" + "1" * 64
        new_app = "sha256:" + "a" * 64
        recorded: list[list[str]] = []

        def fake_run(cmd, **kwargs):
            recorded.append(list(cmd))
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="cid-app\n")
            if cmd[:2] == ["docker", "inspect"]:
                return _completed(cmd, stdout=json.dumps([
                    {"Id": "cid-app", "Image": prev_app, "Config": {"Labels": {"com.docker.compose.service": "dokimasia"}}},
                ]))
            if "config" in cmd and "--format" in cmd:
                return _completed(cmd, stdout=json.dumps({
                    "services": {
                        "dokimasia": {"image": "ghcr.io/rvleij/dokimasia:latest"},
                        "migrate": {"image": "ghcr.io/rvleij/dokimasia:latest", "environment": self.MIGRATION_ENV},
                    }
                }))
            if cmd[:2] == ["docker", "pull"]:
                return _completed(cmd, rc=0)
            if cmd[:3] == ["docker", "image", "inspect"]:
                return _completed(cmd, stdout=json.dumps([{
                    "Id": new_app,
                    "Config": {"Labels": {"org.opencontainers.image.revision": SHA_B}},
                }]))
            if "run" in cmd and "migrate" in cmd:
                self.assertIn("--no-deps", cmd)
                return _completed(cmd, rc=1, stderr="could not connect to server: Connection refused")
            if cmd[:2] == ["docker", "tag"]:
                return _completed(cmd, rc=0)
            raise AssertionError(f"unexpected cmd after DB failure: {cmd}")

        with mock.patch("dokimasia.auto_update._run_cmd", side_effect=fake_run), \
             mock.patch("dokimasia.auto_update._highest_migration_in_image", return_value=24), \
             mock.patch("dokimasia.auto_update.backup_database_if_migrating", return_value=("", 24)), \
             mock.patch("dokimasia.auto_update._discover_postgres_container", return_value="pg1"), \
             mock.patch("dokimasia.auto_update._query_db_migration_version", return_value=24):
            with self.assertRaises(au.PermanentUpdateError):
                au.apply_compose_update(
                    target_sha=SHA_B, target_version="2026.12.21", channel="releases",
                    compose_project="dokimasia", compose_wd="/srv/dokimasia",
                    compose_files=["/srv/dokimasia/compose.yaml"], cfg=cfg,
                )

        # Must NEVER invoke `docker compose up` when migrate failed due to unavailable DB!
        self.assertFalse(any("up" in c for c in recorded), recorded)
        self.assertTrue(any(c[:2] == ["docker", "tag"] for c in recorded))

    def test_min_upgrade_from_and_stepping_stone_tag_selection(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)
        cand_v21 = {
            "repo_tag": "ghcr.io/rvleij/dokimasia:latest",
            "digest": DIGEST_AMD64,
            "arch_digest": DIGEST_AMD64,
            "sha": SHA_C,
            "version": "2026.12.21",
            "manifest_sha": "",
            "extractor_source_sha": "",
            "created_ts": 1_700_000_000.0,
            "requires_compose_schema": 2,
            "min_upgrade_from": "2026.12.20",
            "stepping_stone_tag": "2026.12.20",
            "rollback_compatible_min_ver": "",
            "cached": False,
        }
        step_v20 = dict(
            cand_v21,
            repo_tag="ghcr.io/rvleij/dokimasia:2026.12.20",
            sha=SHA_B,
            version="2026.12.20",
            min_upgrade_from="",
            stepping_stone_tag="",
        )

        # 1. Standard Compose holds cleanly with action_required (0 SHA block) and persists min_upgrade_from in cached_tag_meta.
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch("dokimasia.auto_update._current_identity", return_value=(SHA_A, "2026.12.19.1")), \
             mock.patch("dokimasia.auto_update.detect_deployment_mode", return_value="compose"), \
             mock.patch("dokimasia.auto_update.is_extractor_active", return_value=False), \
             mock.patch("dokimasia.auto_update.inspect_remote_image", return_value=cand_v21):
            st_compose = au.check_for_update(cfg=cfg, now=1_700_000_500.0)
        self.assertEqual(st_compose["status"], "action_required")
        self.assertEqual(st_compose["cached_tag_meta"]["min_upgrade_from"], "2026.12.20")
        self.assertEqual(st_compose["cached_tag_meta"]["stepping_stone_tag"], "2026.12.20")

        # 2. Attested mode inspects stepping-stone tag AND verifies :sha-<step_sha> before returning update_available.
        seen_refs: list[str] = []

        def fake_attested_inspect(prefix, img, ref, **kwargs):
            seen_refs.append(ref)
            if ref in ("2026.12.20", f"sha-{SHA_B}"):
                return step_v20
            return cand_v21

        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch("dokimasia.auto_update._current_identity", return_value=(SHA_A, "2026.12.19.1")), \
             mock.patch("dokimasia.auto_update.detect_deployment_mode", return_value="attested"), \
             mock.patch("dokimasia.auto_update.is_extractor_active", return_value=False), \
             mock.patch("dokimasia.auto_update.inspect_remote_image", side_effect=fake_attested_inspect):
            st_att = au.check_for_update(cfg=cfg, now=1_700_000_600.0)

        self.assertEqual(st_att["status"], "update_available")
        self.assertTrue(st_att["stepping_stone_active"])
        self.assertEqual(st_att["stepping_stone_tag"], "2026.12.20")
        self.assertEqual(st_att["available_sha"], SHA_B)
        self.assertEqual(st_att["available_version"], "2026.12.20")
        self.assertIn(f"sha-{SHA_B}", seen_refs)

    def test_admin_detached_updater_forwards_instance_toml_parent_dir_and_uses_admin_dirs(self):
        with mock.patch.dict(
            os.environ,
            {
                "DOKIMASIA_ADMIN_PRIVATE_DIR": "/admin-private",
                "DOKIMASIA_ADMIN_BACKUPS_DIR": "/admin-backups",
                "DOKIMASIA_OPS_STATE": "",
                "DOKIMASIA_WATCH_RUN": "",
            },
        ):
            self.assertEqual(au._backups_dir(), Path("/admin-backups"))
            self.assertEqual(au._deploy_run_dir(), Path("/admin-private/deploy"))

        self_info = {
            "Image": DIGEST_AMD64,
            "Config": {
                "User": "10001:10001",
                "Labels": {
                    "com.docker.compose.project": "dokimasia",
                    "com.docker.compose.project.working_dir": "/srv/dokimasia",
                    "com.docker.compose.project.config_files": "/srv/dokimasia/compose.yaml,/srv/dokimasia/deploy/compose.auto-update.yaml",
                },
            },
            "HostConfig": {"GroupAdd": ["994"]},
            "Mounts": [
                {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
                {"Type": "bind", "Source": "/etc/dokimasia-cfg/instance.toml", "Destination": "/config/instance.toml", "RW": False},
                {"Type": "volume", "Name": "dokimasia_admin_private", "Destination": "/admin-private", "RW": True},
            ],
        }
        cmd, _cname, _meta = au.build_detached_updater_cmd(
            self_info,
            deployment_mode="compose",
            target_sha=SHA_B,
            target_version="2026.12.21",
            channel="releases",
            app_ref="ghcr.io/rvleij/dokimasia:latest",
            environ={"DOKIMASIA_COMPOSE_SCHEMA": "2"},
        )
        self.assertIn("type=bind,source=/etc/dokimasia-cfg,target=/etc/dokimasia-cfg,readonly", cmd)


class AttestedReliabilityRegressionTests(AutoUpdateTestBase):
    def _init_git_repo(self) -> tuple[str, str]:
        git_base = ["git", "-c", "user.name=Test", "-c", "user.email=test@example.com"]
        subprocess.run(["git", "init", "-b", "main"], cwd=self.watch_root, check=True, capture_output=True)
        (self.watch_root / "deploy" / "sql").mkdir(parents=True, exist_ok=True)
        (self.watch_root / "deploy" / "sql" / "001-baseline.sql").write_text("-- 1\n", encoding="utf-8")
        (self.watch_root / "deploy" / "sql" / "025-roles.sql").write_text("-- 25\n", encoding="utf-8")
        subprocess.run([*git_base, "add", "."], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run([*git_base, "commit", "-m", "v1"], cwd=self.watch_root, check=True, capture_output=True)
        old_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()
        (self.watch_root / "deploy" / "sql" / "032-next.sql").write_text("-- 32\n", encoding="utf-8")
        subprocess.run([*git_base, "add", "."], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run([*git_base, "commit", "-m", "v2"], cwd=self.watch_root, check=True, capture_output=True)
        new_sha = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=self.watch_root, text=True).strip()
        subprocess.run(["git", "tag", "v2026.12.21", new_sha], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run(["git", "reset", "--hard", old_sha], cwd=self.watch_root, check=True, capture_output=True)
        subprocess.run(["git", "remote", "add", "origin", "https://github.com/rvleij/dokimasia.git"], cwd=self.watch_root, check=True, capture_output=True)
        return old_sha, new_sha

    def test_verify_post_update_integrity_waits_for_fresh_admin_snapshot_and_fails_closed_when_stale(self):
        import time

        pub_dir = Path(self._tmp.name) / "admin-pub"
        pub_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        snap_path = pub_dir / "admin-integrity.json"
        # Stale snapshot generated before cutover must fail closed
        snap_path.write_text(json.dumps({
            "schema_version": 1,
            "generated_at": now - 60.0,
            "ttl_s": 600.0,
            "seq": 1,
            "controller_image_id": DIGEST_AMD64,
            "report": {"version": 1, "generated_at": now - 60.0, "verdict": "ok", "units": {}},
        }), encoding="utf-8")

        captured: list[list[str]] = []

        def fake_admin_exec(cmd, **kwargs):
            captured.append(list(cmd))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, stdout=f"true {DIGEST_AMD64}\n")
            if cmd[:2] == ["docker", "exec"]:
                return _completed(cmd, stdout=json.dumps({"verdict": "ok"}))
            raise AssertionError(cmd)

        with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub_dir)}), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_admin_exec):
            ok_stale = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=dict(os.environ),
                target_image_id=DIGEST_AMD64,
                min_ts=now,
                timeout_s=0.05,
                poll_s=0.05,
            )
        self.assertFalse(ok_stale)
        self.assertFalse(any(c[:2] == ["docker", "exec"] for c in captured))

        # Fresh snapshot matching target_image_id proceeds to docker exec dokimasia-admin --dry-run
        snap_path.write_text(json.dumps({
            "schema_version": 1,
            "generated_at": now + 1.0,
            "ttl_s": 600.0,
            "seq": 2,
            "controller_image_id": DIGEST_AMD64,
            "report": {"version": 1, "generated_at": now + 1.0, "verdict": "ok", "units": {}},
        }), encoding="utf-8")
        captured.clear()
        with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub_dir)}), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_admin_exec):
            ok_fresh = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=dict(os.environ),
                target_image_id=DIGEST_AMD64,
                min_ts=now,
                timeout_s=0.1,
                poll_s=0.05,
            )
        self.assertTrue(ok_fresh)
        exec_cmd = next(c for c in captured if c[:2] == ["docker", "exec"])
        self.assertIn("dokimasia-admin", exec_cmd)
        self.assertNotIn("dokimasia-ops", exec_cmd)
        self.assertIn("--dry-run", exec_cmd)

    def test_verify_post_update_integrity_falls_back_to_local_updater_when_admin_absent(self):
        import time

        captured: list[tuple[list[str], dict]] = []

        def fake_no_admin(cmd, **kwargs):
            captured.append((list(cmd), dict(kwargs.get("env") or {})))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, rc=1, stdout="")
            if "dokimasia.integrity" in cmd:
                return _completed(cmd, stdout=json.dumps({"verdict": "ok"}))
            raise AssertionError(cmd)

        with mock.patch.object(au, "_run_cmd", side_effect=fake_no_admin):
            ok = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env={"PYTHONPATH": "/existing/path"},
                target_image_id=DIGEST_AMD64,
                min_ts=time.time(),
            )
        self.assertTrue(ok)
        integ_cmd, integ_env = next((c, e) for c, e in captured if "dokimasia.integrity" in c)
        self.assertNotIn("dokimasia-ops", integ_cmd)
        self.assertIn("--dry-run", integ_cmd)
        self.assertIn("--root", integ_cmd)
        self.assertTrue(integ_env["PYTHONPATH"].startswith(f"{self.watch_root}:"))

    def test_apply_attested_update_preflights_backup_before_pulling_images(self):
        old_sha, new_sha = self._init_git_repo()
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        real_run = au._run_cmd
        rendered = {"services": {"migrate": {"environment": {
            "PGHOST": "postgres", "PGUSER": "owner", "PGDATABASE": "mail_db",
            "PGPASSWORD": "owner-secret-value",
        }}}}

        def fake_run(cmd, **kwargs):
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                raise AssertionError("release-train pull must NOT run when backup preflight fails")
            if cmd[:2] == ["docker", "ps"]:
                return _completed(cmd, stdout="pg-cid-1\n")
            if "to_regclass" in " ".join(cmd):
                return _completed(cmd, stdout="t\n")
            if "MAX(version)" in " ".join(cmd):
                return _completed(cmd, stdout="31\n")
            if "rolcanlogin" in " ".join(cmd):
                return _completed(cmd, stdout="f\n")
            return real_run(cmd, **kwargs)

        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_attested_backup_config", return_value=rendered), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_run):
            with self.assertRaises(au.BackupMisconfiguredError) as ctx_pw:
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.12.21", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
            self.assertIn("DOKIMASIA_BACKUP_PGPASSWORD", str(ctx_pw.exception))
            self.assertNotIn("owner-secret-value", str(ctx_pw.exception))

            rendered["services"]["migrate"]["environment"]["DOKIMASIA_BACKUP_PGPASSWORD"] = "bk-secret-value"
            with self.assertRaises(au.BackupMisconfiguredError) as ctx_role:
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.12.21", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
            self.assertIn("NOLOGIN", str(ctx_role.exception))
            self.assertNotIn("bk-secret-value", str(ctx_role.exception))

    def test_misconfigured_backoff_persists_across_check_and_resets_on_clear_blocked(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)
        cand = {
            "repo_tag": "ghcr.io/rvleij/dokimasia-attested:latest",
            "digest": DIGEST_IDX,
            "arch_digest": DIGEST_AMD64,
            "sha": SHA_B,
            "version": "2026.12.21",
            "manifest_sha": "m" * 64,
            "extractor_source_sha": "",
            "created_ts": 1_700_000_000.0,
            "requires_compose_schema": 2,
        }
        now = 1_700_001_000.0
        st_misc = au._record_outcome(
            status="misconfigured",
            channel="releases",
            deployment_mode="attested",
            target_sha=SHA_B,
            target_version="2026.12.21",
            last_result="pre-migration backup misconfigured: missing DOKIMASIA_BACKUP_PGPASSWORD in migrate service env (see docs/updating.md)",
            now=now,
        )
        self.assertEqual(st_misc["status"], "misconfigured")
        self.assertEqual(st_misc["misconfigured_sha"], SHA_B)
        self.assertEqual(st_misc["misconfigured_attempts"], 1)
        self.assertGreater(st_misc["next_retry_at"], now)

        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.20.1")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st_during = au.check_for_update(cfg=cfg, now=now + 60.0)
            self.assertEqual(st_during["status"], "misconfigured")
            self.assertEqual(st_during["misconfigured_sha"], SHA_B)

            # Once cleared by operator, check_for_update offers update_available immediately
            au.clear_blocked(now=now + 120.0)
            st_after_clear = au.check_for_update(cfg=cfg, now=now + 130.0)
            self.assertEqual(st_after_clear["status"], "update_available")

        # Exponential backoff increases on repeated misconfigured outcome
        st1 = au._record_outcome(
            status="misconfigured", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.21", last_result="missing", now=now,
        )
        st2 = au._record_outcome(
            status="misconfigured", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.21", last_result="missing", now=now + 10.0,
        )
        self.assertEqual(st2["misconfigured_attempts"], 2)
        self.assertGreater(st2["next_retry_at"] - (now + 10.0), st1["next_retry_at"] - now)

    def test_misconfigured_backup_notifications_pass_privacy_validation(self):
        cases = (
            (
                "pre-migration backup misconfigured: missing DOKIMASIA_BACKUP_PGPASSWORD in migrate service env (see docs/updating.md)",
                "missing DOKIMASIA_BACKUP_PGPASSWORD in migrate service env",
                None,
            ),
            (
                "pre-migration backup misconfigured: PostgreSQL role dokimasia_backup is NOLOGIN; set DOKIMASIA_BACKUP_PGPASSWORD on migrate and re-run migrate (see docs/updating.md)",
                "PostgreSQL role dokimasia_backup is missing or NOLOGIN",
                "missing DOKIMASIA_BACKUP_PGPASSWORD",
            ),
            (
                "pre-migration backup misconfigured: PostgreSQL role dokimasia_backup is missing (see docs/updating.md)",
                "PostgreSQL role dokimasia_backup is missing or NOLOGIN",
                "missing DOKIMASIA_BACKUP_PGPASSWORD",
            ),
        )
        for detail, expected, forbidden in cases:
            with self.subTest(expected=expected):
                item = au.enqueue_notification(
                    "misconfigured", channel="releases", version="2026.12.21", sha=SHA_B, detail=detail,
                )
                self.assertIn("auto-update", item["text"].lower())
                self.assertIn(expected, item["text"])
                if forbidden:
                    self.assertNotIn(forbidden, item["text"])

    def test_misconfigured_backoff_escalates_across_check_spawn_and_outcome_cycle(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)
        cand = {
            "repo_tag": "ghcr.io/rvleij/dokimasia-attested:latest",
            "digest": DIGEST_IDX,
            "arch_digest": DIGEST_AMD64,
            "sha": SHA_B,
            "version": "2026.12.21",
            "manifest_sha": "m" * 64,
            "extractor_source_sha": "",
            "created_ts": 1_700_000_000.0,
            "requires_compose_schema": 2,
        }
        now = 1_700_001_000.0
        st1 = au._record_outcome(
            status="misconfigured", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.21", last_result="missing", now=now,
        )
        self.assertEqual(st1["misconfigured_attempts"], 1)
        self.assertEqual(st1["next_retry_at"], now + 1800.0)

        now2 = now + 2000.0
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.20.1")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st_avail = au.check_for_update(cfg=cfg, now=now2)
        self.assertEqual(st_avail["status"], "update_available")
        self.assertEqual(st_avail["misconfigured_sha"], SHA_B)
        self.assertEqual(st_avail["misconfigured_attempts"], 1)

        st_spawn = au._save_spawn_state(st_avail, status="updating", last_result="updating", now=now2 + 1.0)
        self.assertEqual(st_spawn["status"], "updating")
        self.assertEqual(st_spawn["misconfigured_sha"], SHA_B)
        self.assertEqual(st_spawn["misconfigured_attempts"], 1)

        st2 = au._record_outcome(
            status="misconfigured", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.21", last_result="missing", now=now2 + 5.0,
        )
        self.assertEqual(st2["misconfigured_attempts"], 2)
        self.assertEqual(st2["next_retry_at"], (now2 + 5.0) + 3600.0)

    def test_failed_backup_backoff_persists_escalates_and_resets_cleanly(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)
        cand = {
            "repo_tag": "ghcr.io/rvleij/dokimasia-attested:latest",
            "digest": DIGEST_IDX,
            "arch_digest": DIGEST_AMD64,
            "sha": SHA_B,
            "version": "2026.12.24.1",
            "manifest_sha": "m" * 64,
            "extractor_source_sha": "",
            "created_ts": 1_700_000_000.0,
            "requires_compose_schema": 2,
        }
        now = 1_700_001_000.0
        st1 = au._record_outcome(
            status="failed", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.24.1",
            last_result="unexpected dokimasia_backup role probe output",
            block_sha=False, now=now,
        )
        self.assertEqual(st1["status"], "failed")
        self.assertEqual(st1["failed_sha"], SHA_B)
        self.assertEqual(st1["failed_attempts"], 1)
        self.assertEqual(st1["next_retry_at"], now + 900.0)
        self.assertEqual(st1["blocked_shas"], {})

        # Within backoff window, check_for_update stays 'failed' and spawn_updater refuses to respawn.
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.23")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st_during = au.check_for_update(cfg=cfg, now=now + 60.0)
        self.assertEqual(st_during["status"], "failed")
        self.assertEqual(st_during["failed_sha"], SHA_B)
        self.assertEqual(st_during["failed_attempts"], 1)

        check_avail = {
            "enabled": True, "channel": "releases", "mode": "apply",
            "deployment_mode": "attested", "available_sha": SHA_B, "available_version": "2026.12.24.1",
            "status": "update_available", "blocked_shas": {},
        }
        with mock.patch("dokimasia.auto_update._docker_available", return_value=True), \
             mock.patch("dokimasia.auto_update._run_cmd") as mock_ps:
            st_spawn_gated = au.spawn_updater(check_avail, cfg, now=now + 120.0)
        self.assertEqual(st_spawn_gated["status"], "failed")
        mock_ps.assert_not_called()

        # After backoff expires, check -> spawn('updating') -> failed escalates attempts (1 -> 2) and doubles backoff.
        now2 = now + 1000.0
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.23")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st_avail = au.check_for_update(cfg=cfg, now=now2)
        self.assertEqual(st_avail["status"], "update_available")
        self.assertEqual(st_avail["failed_sha"], SHA_B)
        self.assertEqual(st_avail["failed_attempts"], 1)

        st_spawn = au._save_spawn_state(st_avail, status="updating", last_result="updating", now=now2 + 1.0)
        self.assertEqual(st_spawn["status"], "updating")
        self.assertEqual(st_spawn["failed_sha"], SHA_B)
        self.assertEqual(st_spawn["failed_attempts"], 1)

        st2 = au._record_outcome(
            status="failed", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.24.1",
            last_result="pg_dump failed", block_sha=False, now=now2 + 5.0,
        )
        self.assertEqual(st2["failed_attempts"], 2)
        self.assertEqual(st2["next_retry_at"], (now2 + 5.0) + 1800.0)

        # A brand new candidate SHA is not delayed by SHA_B's failed backoff.
        cand_new = dict(cand, sha=SHA_C, version="2026.12.25")
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.23")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand_new):
            st_new = au.check_for_update(cfg=cfg, now=now2 + 60.0)
        self.assertEqual(st_new["status"], "update_available")
        self.assertEqual(st_new["available_sha"], SHA_C)

        # Restore failed backoff on SHA_B, then verify clear_blocked() clears it immediately.
        au._record_outcome(
            status="failed", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.24.1",
            last_result="pg_dump failed", block_sha=False, now=now2 + 70.0,
        )
        st_cleared = au.clear_blocked(now=now2 + 80.0)
        self.assertNotIn("failed_sha", st_cleared)
        self.assertNotIn("failed_attempts", st_cleared)
        self.assertNotIn("next_retry_at", st_cleared)
        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "2"}), \
             mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.23")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "is_extractor_active", return_value=False), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st_after_clear = au.check_for_update(cfg=cfg, now=now2 + 90.0)
        self.assertEqual(st_after_clear["status"], "update_available")

        # Permanent block_sha=True clears transient failed backoff fields.
        au._record_outcome(
            status="failed", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.24.1",
            last_result="pg_dump failed", block_sha=False, now=now2 + 100.0,
        )
        st_blocked = au._record_outcome(
            status="failed", channel="releases", deployment_mode="attested",
            target_sha=SHA_B, target_version="2026.12.24.1",
            last_result="migrate failed", block_sha=True, block_reason="migrate failed", now=now2 + 110.0,
        )
        self.assertIn(SHA_B, st_blocked["blocked_shas"])
        self.assertNotIn("failed_sha", st_blocked)
        self.assertNotIn("failed_attempts", st_blocked)
        self.assertNotIn("next_retry_at", st_blocked)

    def test_apply_attested_update_skips_pre_pull_backup_preflight_on_schema_1(self):
        old_sha, new_sha = self._init_git_repo()
        (self.cfg_dir / "deployed.json").write_text(json.dumps({"commit": old_sha, "image_id": DIGEST_IDX}), encoding="utf-8")
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply")
        real_run = au._run_cmd
        pull_called = False

        def fake_run(cmd, **kwargs):
            nonlocal pull_called
            if len(cmd) >= 3 and Path(cmd[1]).name == "dokimasia-deploy.py" and cmd[2] == "verify":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and cmd[0] == "git" and cmd[3] == "fetch":
                return _completed(cmd, rc=0)
            if len(cmd) >= 4 and Path(cmd[1]).name == "dokimasia-release-train.py":
                pull_called = True
                return _completed(cmd, rc=1, stderr="failed to pull attested image")
            return real_run(cmd, **kwargs)

        with mock.patch.dict(os.environ, {"DOKIMASIA_COMPOSE_SCHEMA": "1"}), \
             mock.patch.object(au, "preflight_backup_readiness", side_effect=AssertionError("must not run on schema 1")) as mock_pf, \
             mock.patch.object(au, "_run_cmd", side_effect=fake_run):
            with self.assertRaises(au.RegistryError):
                au.apply_attested_update(
                    target_sha=new_sha, target_version="2026.12.21", channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{new_sha}", cfg=cfg,
                )
        mock_pf.assert_not_called()
        self.assertTrue(pull_called)

    def test_verify_post_update_integrity_rejects_empty_controller_id_and_wrong_admin_image(self):
        import time

        pub_dir = Path(self._tmp.name) / "admin-pub-hardening"
        pub_dir.mkdir(parents=True, exist_ok=True)
        now = time.time()
        snap_path = pub_dir / "admin-integrity.json"
        snap_path.write_text(json.dumps({
            "schema_version": 1,
            "generated_at": now + 1.0,
            "ttl_s": 600.0,
            "seq": 1,
            "controller_image_id": "",
            "report": {"version": 1, "generated_at": now + 1.0, "verdict": "ok", "units": {}},
        }), encoding="utf-8")

        captured: list[list[str]] = []

        def fake_match_admin(cmd, **kwargs):
            captured.append(list(cmd))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, stdout=f"true {DIGEST_AMD64}\n")
            raise AssertionError(cmd)

        with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub_dir)}), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_match_admin):
            ok_empty_ctrl = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=dict(os.environ),
                target_image_id=DIGEST_AMD64,
                min_ts=now,
                timeout_s=0.05,
                poll_s=0.05,
            )
        self.assertFalse(ok_empty_ctrl)
        self.assertFalse(any(c[:2] == ["docker", "exec"] for c in captured))

        # Running dokimasia-admin with a different image ID must fail immediately without docker exec
        wrong_img = "sha256:" + "9" * 64
        captured.clear()

        def fake_wrong_admin(cmd, **kwargs):
            captured.append(list(cmd))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, stdout=f"true {wrong_img}\n")
            raise AssertionError(cmd)

        with mock.patch.dict(os.environ, {"DOKIMASIA_ADMIN_PUB_DIR": str(pub_dir)}), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_wrong_admin):
            ok_wrong_img = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=dict(os.environ),
                target_image_id=DIGEST_AMD64,
                min_ts=now,
                timeout_s=0.05,
                poll_s=0.05,
            )
        self.assertFalse(ok_wrong_img)
        self.assertFalse(any(c[:2] == ["docker", "exec"] for c in captured))

    def test_verify_post_update_integrity_source_missing_fallback_and_no_fallback_on_drift(self):
        import time

        source_missing_report = json.dumps({
            "verdict": "unproven",
            "units": {
                "ops": {
                    "state": "unproven",
                    "components": {
                        "health": {"state": "unproven", "reasons": [{"code": "source-missing"}]},
                        "plumbing": {"state": "ok", "reasons": [{"code": "current"}]},
                    },
                },
            },
        })
        drift_report = json.dumps({
            "verdict": "drift",
            "units": {
                "ops": {
                    "state": "drift",
                    "components": {
                        "health": {"state": "drift", "reasons": [{"code": "runtime-mismatch"}]},
                    },
                },
            },
        })

        captured: list[list[str]] = []

        def fake_source_missing(cmd, **kwargs):
            captured.append(list(cmd))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, stdout=f"true {DIGEST_AMD64}\n")
            if cmd[:2] == ["docker", "exec"]:
                return _completed(cmd, rc=1, stdout=source_missing_report)
            if "dokimasia.integrity" in cmd:
                return _completed(cmd, rc=0, stdout=json.dumps({"verdict": "ok"}))
            raise AssertionError(cmd)

        env_no_pub = {k: v for k, v in os.environ.items() if k != "DOKIMASIA_ADMIN_PUB_DIR"}
        with mock.patch.dict(os.environ, env_no_pub, clear=True), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_source_missing):
            ok_fb = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=env_no_pub,
                target_image_id=DIGEST_AMD64,
                min_ts=time.time(),
            )
        self.assertTrue(ok_fb)
        self.assertTrue(any(c[:2] == ["docker", "exec"] and "dokimasia-admin" in c for c in captured))
        self.assertTrue(any(c[0] == sys.executable and "--dry-run" in c and "--root" in c for c in captured))

        # Drift / non-source-missing must NOT fall back to local updater
        captured.clear()

        def fake_drift(cmd, **kwargs):
            captured.append(list(cmd))
            if cmd[:3] == ["docker", "inspect", "-f"]:
                return _completed(cmd, stdout=f"true {DIGEST_AMD64}\n")
            if cmd[:2] == ["docker", "exec"]:
                return _completed(cmd, rc=1, stdout=drift_report)
            raise AssertionError(f"must not fall back on drift: {cmd}")

        with mock.patch.dict(os.environ, env_no_pub, clear=True), \
             mock.patch.object(au, "_run_cmd", side_effect=fake_drift):
            ok_drift = au._verify_post_update_integrity(
                repo_root=self.watch_root,
                deploy_env=env_no_pub,
                target_image_id=DIGEST_AMD64,
                min_ts=time.time(),
            )
        self.assertFalse(ok_drift)
        self.assertFalse(any(c[0] == sys.executable for c in captured))

    def test_check_for_update_clears_stale_error_last_result_when_up_to_date(self):
        cfg = inst.AutoUpdateCfg(enabled=True, channel="releases", mode="apply", settle_seconds=0)
        au._atomic_json(au.state_path(), {
            "version": 1,
            "enabled": True,
            "channel": "releases",
            "mode": "apply",
            "deployment_mode": "attested",
            "status": "error",
            "current_sha": SHA_A,
            "current_version": "2026.12.21",
            "last_result": "registry check failed: URLError(<urlopen error connection refused>)",
            "blocked_shas": {},
        })
        cand = {
            "repo_tag": "ghcr.io/rvleij/dokimasia-attested:latest",
            "digest": DIGEST_IDX,
            "arch_digest": DIGEST_AMD64,
            "sha": SHA_A,
            "version": "2026.12.21",
            "manifest_sha": "m" * 64,
            "extractor_source_sha": "",
            "created_ts": 1_700_000_000.0,
            "requires_compose_schema": 2,
        }
        with mock.patch.object(au, "_current_identity", return_value=(SHA_A, "2026.12.21")), \
             mock.patch.object(au, "detect_deployment_mode", return_value="attested"), \
             mock.patch.object(au, "inspect_remote_image", return_value=cand):
            st = au.check_for_update(cfg=cfg, now=1_700_000_500.0)
        self.assertEqual(st["status"], "up_to_date")
        self.assertEqual(st["last_result"], "")

    def test_backup_timeout_config_validation_and_backup_job_cli_flag(self):
        from dokimasia import backup_job

        with mock.patch.dict(os.environ, {"DOKIMASIA_AUTO_UPDATE_BACKUP_TIMEOUT_SECONDS": "2400"}):
            self.assertEqual(au.resolve_config(env=os.environ).backup_timeout_seconds, 2400)
        with self.assertRaises(ValueError):
            inst.AutoUpdateCfg(backup_timeout_seconds=60)
        with self.assertRaises(ValueError):
            inst.AutoUpdateCfg(backup_timeout_seconds=99999)

        self._write_instance(
            """
            [instance]
            name = "Test"
            language = "en"
            public_url = "https://portal.example.com"

            [mailboxes.op]
            address = "op@example.com"
            role = "operator"
            config = "mailboxes/op.toml"

            [auto_update]
            enabled = true
            backup_timeout_seconds = 1800
            """
        )
        loaded = inst.load_instance(self.cfg_dir / "instance.toml")
        self.assertEqual(loaded.auto_update.backup_timeout_seconds, 1800)

        with mock.patch.object(backup_job, "create_backup", return_value={"ok": True}) as mock_create, \
             mock.patch("sys.stdout"):
            rc = backup_job.main([
                "create", "--backup-dir", str(self._tmp.name),
                "--dsn", "postgresql://dokimasia_backup:pw@postgres:5432/dokimasia",
                "--timeout", "1800",
            ])
        self.assertEqual(rc, 0)
        self.assertEqual(mock_create.call_args.kwargs["timeout_s"], 1800)

    def test_attested_detached_updater_mounts_configured_env_file_readonly(self):
        self_info = {
            "Image": DIGEST_AMD64,
            "Config": {
                "User": "10001:10001",
                "Labels": {
                    "com.docker.compose.project": "dokimasia",
                    "com.docker.compose.project.working_dir": "/srv/dokimasia",
                    "com.docker.compose.project.config_files": "/etc/dokimasia-cfg/compose.prod.yaml",
                },
            },
            "HostConfig": {"GroupAdd": ["994"]},
            "Mounts": [
                {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
                {"Type": "bind", "Source": "/etc/dokimasia-cfg", "Destination": "/config", "RW": True},
            ],
        }
        cmd, _cname, _meta = au.build_detached_updater_cmd(
            self_info,
            deployment_mode="attested",
            target_sha=SHA_B,
            target_version="2026.12.21",
            channel="releases",
            app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{SHA_B}",
            environ={
                "DOKIMASIA_COMPOSE_SCHEMA": "2",
                "DOKIMASIA_ENV_FILE": "/srv/secrets/dokimasia.env",
                "DOKIMASIA_SECRETS_FILE": "/srv/secrets/secrets.env",
            },
        )
        self.assertIn("type=bind,source=/srv/secrets/dokimasia.env,target=/srv/secrets/dokimasia.env,readonly", cmd)
        self.assertIn("type=bind,source=/srv/secrets/secrets.env,target=/srv/secrets/secrets.env,readonly", cmd)

        # Relative env/secrets file without compose working_dir must fail as MisconfiguredError
        self_info_no_wd = {
            "Image": DIGEST_AMD64,
            "Config": {
                "User": "10001:10001",
                "Labels": {
                    "com.docker.compose.project": "dokimasia",
                    "com.docker.compose.project.config_files": "/etc/dokimasia-cfg/compose.prod.yaml",
                },
            },
            "HostConfig": {"GroupAdd": ["994"]},
            "Mounts": [
                {"Type": "bind", "Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": True},
                {"Type": "bind", "Source": "/etc/dokimasia-cfg", "Destination": "/config", "RW": True},
            ],
        }
        for env_key in ("DOKIMASIA_ENV_FILE", "DOKIMASIA_SECRETS_FILE"):
            with self.subTest(env_key=env_key), self.assertRaises(au.MisconfiguredError):
                au.build_detached_updater_cmd(
                    self_info_no_wd,
                    deployment_mode="attested",
                    target_sha=SHA_B,
                    target_version="2026.12.21",
                    channel="releases",
                    app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{SHA_B}",
                    environ={
                        "DOKIMASIA_COMPOSE_SCHEMA": "2",
                        env_key: "secrets/relative.env",
                    },
                )

    def test_transient_post_deploy_ops_unhealthy_detection_and_retry_classification(self):
        import time
        now = 1_798_546_474.0
        ops_only = json.dumps({"failures": [{"reason": "not_healthy", "unit": "ops"}]})
        mixed = json.dumps({
            "failures": [
                {"reason": "not_healthy", "unit": "ops"},
                {"reason": "image_id_drift", "unit": "cards"},
            ]
        })
        other_unit = json.dumps({"failures": [{"reason": "not_healthy", "unit": "cards"}]})
        empty_fail = json.dumps({"failures": []})

        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp)
            # Without deployed.json -> never treated as transient
            self.assertFalse(au._is_transient_post_deploy_ops_unhealthy(ops_only, cfg, now=now))

            dep = cfg / "deployed.json"
            dep.write_text('{"at": 1798546350.0}', encoding="utf-8")
            os.utime(dep, (now - 124.0, now - 124.0))

            # Fresh deploy (<600s) + sole ops not_healthy -> transient retry
            self.assertTrue(au._is_transient_post_deploy_ops_unhealthy(ops_only, cfg, now=now))
            # Non-ops, mixed, empty, or invalid output -> never transient
            for raw in (mixed, other_unit, empty_fail, "not json", ""):
                self.assertFalse(au._is_transient_post_deploy_ops_unhealthy(raw, cfg, now=now))

            # Older than 600s settle window -> genuine misconfigured/unhealthy, not transient
            os.utime(dep, (now - 605.0, now - 605.0))
            self.assertFalse(au._is_transient_post_deploy_ops_unhealthy(ops_only, cfg, now=now))

            # End-to-end check inside apply_attested_update(): raises RegistryError (not MisconfiguredError)
            repo = Path(tmp) / "repo"
            (repo / ".git").mkdir(parents=True)
            os.utime(dep, (time.time() - 30.0, time.time() - 30.0))

            def fake_run(cmd, **kwargs):
                if cmd[:1] == ["git"] and "rev-parse" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="main\n", stderr="")
                if cmd[:1] == ["git"] and "status" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                if "verify" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout=ops_only, stderr="")
                raise AssertionError(f"unexpected command: {cmd}")

            with mock.patch.object(au, "_watch_root", return_value=repo), \
                 mock.patch.object(au, "_config_dir", return_value=cfg), \
                 mock.patch.object(au, "_auto_update_lock", return_value=mock.MagicMock(__enter__=lambda s: s, __exit__=lambda *a: False)), \
                 mock.patch.object(au, "_check_watch_lock_free"), \
                 mock.patch.object(au, "_run_cmd", side_effect=fake_run), \
                 mock.patch("shutil.which", return_value="/usr/bin/git"):
                with self.assertRaises(au.RegistryError):
                    au.apply_attested_update(
                        target_sha=SHA_B,
                        target_version="2026.12.24.2",
                        channel="releases",
                        app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{SHA_B}",
                    )
                # Once deployed.json ages past 600s, the exact same verify output raises MisconfiguredError.
                os.utime(dep, (time.time() - 700.0, time.time() - 700.0))
                with self.assertRaises(au.MisconfiguredError):
                    au.apply_attested_update(
                        target_sha=SHA_B,
                        target_version="2026.12.24.2",
                        channel="releases",
                        app_ref=f"ghcr.io/rvleij/dokimasia-attested:sha-{SHA_B}",
                    )


if __name__ == "__main__":
    unittest.main()
