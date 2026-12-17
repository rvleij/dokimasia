"""Phase 2 tests: pluggable notification backends (matrix, ntfy, webhook, telegram, none)."""
from __future__ import annotations

import contextlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
import pathlib
import tempfile
import threading
import unittest
from unittest.mock import patch

from dokimasia import decision_notices, instance, matrix_send, notify, ops, watchdog
from dokimasia.notify import (
    MatrixNotifier,
    NoneNotifier,
    NotifyConfigError,
    NotifyError,
    NotifyRoutingError,
    NtfyNotifier,
    TelegramNotifier,
    WebhookNotifier,
)


class _RecordingServer:
    """Minimal loopback HTTP server capturing requests without external network access."""

    def __init__(self, handler_fn):
        self.requests: list[dict] = []
        requests_log = self.requests

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(length) if length else b""
                rec = {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": body,
                }
                requests_log.append(rec)
                status, resp_headers, resp_body = handler_fn(rec)
                self.send_response(status)
                for hk, hv in resp_headers.items():
                    self.send_header(hk, hv)
                self.end_headers()
                if resp_body:
                    self.wfile.write(resp_body)

            def log_message(self, fmt, *args):
                pass

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        self.base_url = f"http://127.0.0.1:{self._server.server_address[1]}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def close(self):
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=2)


class PluggableNotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.state_dir = self.root / "state"
        self.state_dir.mkdir()
        self.secrets_file = self.root / "secrets.env"
        self.secrets_file.write_text("", encoding="utf-8")

    def _write_instance(self, backend: str, extra_notify_toml: str = "", *, zero_operators: bool = False) -> pathlib.Path:
        role_alice = "member" if zero_operators else "operator"
        path = self.root / f"instance_{backend}_{zero_operators}.toml"
        path.write_text(
            f"""
[instance]
name = "Acme Dokimasia"
timezone = "UTC"
public_url = "https://guard.example.org"
state_dir = "{self.state_dir}"
secrets_file = "{self.secrets_file}"

[mailboxes.alice]
address = "alice@example.org"
alert_recipient = "alice"
role = "{role_alice}"

[mailboxes.bob]
address = "bob@example.org"
alert_recipient = "bob"
role = "member"

[notifications]
backend = "{backend}"
digest_recipients = ["alice"]
weekly_calibration_recipients = ["alice"]
{extra_notify_toml}
""",
            encoding="utf-8",
        )
        return path

    def test_legacy_mode_preserves_matrix_default_and_kill_switch(self):
        missing_env = str(self.root / "no-such.env")
        with patch.dict(os.environ, {"DOKIMASIA_ENV_FILE": missing_env}, clear=True):
            self.assertEqual(notify.backend_name(), "matrix")
            self.assertFalse(notify.notifications_ready())
            self.assertIsInstance(notify.get_notifier(), MatrixNotifier)
        with patch.dict(os.environ, {"DOKIMASIA_ENV_FILE": missing_env, "DOKIMASIA_MATRIX": "on"}, clear=True):
            self.assertTrue(notify.notifications_ready())

        # Explicit matrix backend respects DOKIMASIA_MATRIX=off emergency kill switch.
        inst_path = self._write_instance(
            "matrix",
            """
[notifications.matrix]
homeserver = "https://chat.example.org"
[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example.org"
room_env = "R_ALICE"
[notifications.matrix.recipients.bob]
mxid = "@bob:chat.example.org"
room_env = "R_BOB"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            self.assertTrue(notify.notifications_ready())
        with patch.dict(
            os.environ,
            {instance.INSTANCE_CONFIG_ENV: str(inst_path), "DOKIMASIA_MATRIX": "off"},
            clear=True,
        ):
            self.assertFalse(notify.notifications_ready())

    def test_none_backend_allows_ops_without_matrix_and_redacts_logs(self):
        inst_path = self._write_instance("none")
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            self.assertEqual(notify.backend_name(), "none")
            self.assertTrue(notify.notifications_ready())
            notifier = notify.get_notifier()
            self.assertIsInstance(notifier, NoneNotifier)

            # ops.jobs omits decision-notices-* when backend='none'
            job_names = set(ops.jobs())
            self.assertNotIn("decision-notices-alice", job_names)
            self.assertNotIn("decision-notices-bob", job_names)
            self.assertIn("digest", job_names)

            # NoneNotifier emits only redacted JSON metadata (never raw text)
            secret_marker = "CONFIDENTIAL-BODY-TEXT"
            buf = io.StringIO()
            with contextlib.redirect_stderr(buf):
                receipt = notifier.send("alice", f"[dokimasia ops] {secret_marker}", txn_key="t1", operator_only=True)
            self.assertTrue(receipt.startswith("none:mg-"))
            logged = buf.getvalue()
            self.assertNotIn(secret_marker, logged)
            parsed = json.loads(logged.strip())
            self.assertEqual(parsed["notifier"], "none")
            self.assertEqual(parsed["recipient"], "alice")

            # Operator-only guard is still enforced in none mode
            with self.assertRaises(NotifyRoutingError):
                notifier.send("bob", "[dokimasia health] FAIL")

            # watchdog.deliver works cleanly under backend='none'
            with contextlib.redirect_stderr(io.StringIO()):
                wd_receipt = watchdog.deliver({"key": "wd-1", "text": "Dokimasia stilte-watchdog ROOD: bob"})
            self.assertTrue(wd_receipt["matched"])
            self.assertTrue(wd_receipt["event_id"].startswith("none:mg-"))

    def test_ntfy_backend_delivery_privacy_redirects_and_ops_integration(self):
        mode = {"status": 200}

        def handle(rec):
            if mode["status"] == 302:
                return 302, {"Location": "https://evil.example/steal"}, b""
            return mode["status"], {"Content-Type": "application/json"}, b'{"id":"ntfy123"}'

        srv = _RecordingServer(handle)
        self.addCleanup(srv.close)

        self.secrets_file.write_text(
            "ACME_NTFY_TOKEN=tok-ntfy-secret\n"
            "ACME_NTFY_ALICE=alice-private-topic\n"
            "ACME_NTFY_BOB=bob-private-topic\n",
            encoding="utf-8",
        )
        inst_path = self._write_instance(
            "ntfy",
            f"""
[notifications.ntfy]
server = "{srv.base_url}"
token_env = "ACME_NTFY_TOKEN"
title = "Acme Guard"
priority = "high"

[notifications.ntfy.recipients.alice]
topic_env = "ACME_NTFY_ALICE"

[notifications.ntfy.recipients.bob]
topic_env = "ACME_NTFY_BOB"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            self.assertTrue(notify.notifications_ready())
            notifier = notify.get_notifier()
            self.assertIsInstance(notifier, NtfyNotifier)
            self.assertIn("decision-notices-alice", ops.jobs())
            self.assertIn("decision-notices-bob", ops.jobs())

            # Destination persisted in DB is a non-secret fingerprint, never the raw topic name
            dest_alice = decision_notices._room("alice")
            self.assertTrue(dest_alice.startswith("ntfy:"))
            self.assertNotIn("alice-private-topic", dest_alice)

            # Successful delivery sends headers + deterministic Idempotency-Key
            proof = {}
            eid = notifier.send_to_destination(
                "alice", dest_alice, "Hello Alice", txn_key="batch-1", receipt_hook=proof.update
            )
            self.assertEqual(eid, "ntfy:ntfy123")
            self.assertEqual(proof.get("http_status"), 200)
            req = srv.requests[-1]
            self.assertEqual(req["path"], "/alice-private-topic")
            self.assertEqual(req["headers"]["authorization"], "Bearer tok-ntfy-secret")
            self.assertEqual(req["headers"]["title"], "Acme Guard")
            self.assertEqual(req["headers"]["priority"], "high")
            self.assertTrue(req["headers"]["idempotency-key"].startswith("mg-"))
            self.assertEqual(req["body"], b"Hello Alice")

            # ops.finish_digest works end-to-end through NtfyNotifier
            summary = "📬 **Dokimasia — 2 mails in 24 uur**\nsafe: 2\nOpen: https://guard.example.org/"
            with patch.object(ops, "STATE", self.state_dir), contextlib.redirect_stdout(io.StringIO()):
                day = ops.finish_digest(summary, 1_794_900_000)
            self.assertEqual(day, "2026-11-17")
            self.assertEqual(srv.requests[-1]["path"], "/alice-private-topic")

            # Operator-only guard blocks non-operator Bob
            with self.assertRaises(NotifyRoutingError):
                notifier.send("bob", "[dokimasia health] FAIL")

            # Shared topic between Alice and Bob violates privacy boundary
            with patch.dict(os.environ, {"ACME_NTFY_BOB": "alice-private-topic"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    decision_notices._room("bob")

            # Destination change after commit fails closed
            with patch.dict(os.environ, {"ACME_NTFY_ALICE": "different-topic"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    notifier.verify_destination("alice", dest_alice)

            # Redirects are refused (auth header never leaks cross-host)
            mode["status"] = 302
            with self.assertRaisesRegex(NotifyError, "redirect"):
                notifier.send("alice", "Test redirect")

            # Invalid topic names (path traversal) fail closed
            with patch.dict(os.environ, {"ACME_NTFY_ALICE": "../escape"}, clear=False):
                with self.assertRaises(NotifyConfigError):
                    notifier.resolve_destination("alice")

    def test_webhook_backend_formats_fingerprinting_and_watchdog_integration(self):
        mode = {"status": 204, "body": b"secret-remote-error-detail"}

        def handle(rec):
            return mode["status"], {}, mode["body"]

        srv = _RecordingServer(handle)
        self.addCleanup(srv.close)

        secret_hook_token = "SUPER_SECRET_DISCORD_TOKEN_987654"
        self.secrets_file.write_text(
            f"HOOK_ALICE={srv.base_url}/hooks/alice/{secret_hook_token}\n"
            f"HOOK_BOB={srv.base_url}/hooks/bob/other-secret\n"
            "HOOK_BEARER=webhook-bearer-xyz\n",
            encoding="utf-8",
        )

        for fmt, expected_key in (
            ("dokimasia", "text"),
            ("discord", "content"),
            ("slack", "text"),
            ("gotify", "message"),
        ):
            with self.subTest(payload_format=fmt):
                inst_path = self._write_instance(
                    "webhook",
                    f"""
[notifications.webhook]
payload_format = "{fmt}"
header_name = "X-Hook-Auth"
header_prefix = "Token "
token_env = "HOOK_BEARER"

[notifications.webhook.recipients.alice]
url_env = "HOOK_ALICE"

[notifications.webhook.recipients.bob]
url_env = "HOOK_BOB"
""",
                )
                with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
                    notifier = notify.get_notifier()
                    self.assertIsInstance(notifier, WebhookNotifier)
                    dest = decision_notices._room("alice")
                    # Secret webhook URL token must never appear in destination fingerprint
                    self.assertTrue(dest.startswith("webhook:"))
                    self.assertNotIn(secret_hook_token, dest)

                    receipt = notifier.send("alice", "Alert body", txn_key=f"tx-{fmt}")
                    self.assertTrue(receipt.startswith("webhook:mg-"))
                    req = srv.requests[-1]
                    self.assertEqual(req["headers"]["x-hook-auth"], "Token webhook-bearer-xyz")
                    payload = json.loads(req["body"].decode("utf-8"))
                    self.assertEqual(payload[expected_key], "Alert body")

        # Test watchdog.deliver, shared URL rejection, and error redaction
        inst_path = self._write_instance(
            "webhook",
            """
[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.alice]
url_env = "HOOK_ALICE"

[notifications.webhook.recipients.bob]
url_env = "HOOK_BOB"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            wd = watchdog.deliver({"key": "silence:bob:1", "text": "Dokimasia stilte-watchdog ROOD: bob"})
            self.assertTrue(wd["matched"])
            self.assertEqual(wd["http"], 204)

            # Shared webhook URL fails closed
            with patch.dict(os.environ, {"HOOK_BOB": f"{srv.base_url}/hooks/alice/{secret_hook_token}"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    decision_notices._room("bob")

            # Operator-only refused for Bob
            with self.assertRaises(NotifyRoutingError):
                notify.get_notifier().send("bob", "[dokimasia ops] down")

            # HTTP 500 never leaks webhook token or remote response body
            mode["status"] = 500
            with self.assertRaises(NotifyError) as cm:
                notify.get_notifier().send("alice", "boom")
            self.assertNotIn(secret_hook_token, str(cm.exception))
            self.assertNotIn("secret-remote-error-detail", str(cm.exception))

            # Embedded URL credentials and non-http schemes rejected
            with patch.dict(os.environ, {"HOOK_ALICE": "https://user:pass@hook.example/x"}, clear=False):
                with self.assertRaises(NotifyConfigError):
                    notify.get_notifier().resolve_destination("alice")
            with patch.dict(os.environ, {"HOOK_ALICE": "file:///etc/passwd"}, clear=False):
                with self.assertRaises(NotifyConfigError):
                    notify.get_notifier().resolve_destination("alice")

    def test_telegram_backend_delivery_privacy_and_secret_redaction(self):
        mode = {"status": 200, "ok": True}

        def handle(rec):
            if not mode["ok"]:
                return mode["status"], {"Content-Type": "application/json"}, b'{"ok":false,"description":"bad"}'
            return mode["status"], {"Content-Type": "application/json"}, b'{"ok":true,"result":{"message_id":77}}'

        srv = _RecordingServer(handle)
        self.addCleanup(srv.close)

        bot_token = "123456789:ABCDEFghijklmnopqrstuvwxyz0123456"
        self.secrets_file.write_text(
            f"ACME_TG_BOT_TOKEN={bot_token}\n"
            "ACME_TG_ALICE=111222333\n"
            "ACME_TG_BOB=444555666\n",
            encoding="utf-8",
        )
        inst_path = self._write_instance(
            "telegram",
            f"""
[notifications.telegram]
api_base = "{srv.base_url}"
bot_token_env = "ACME_TG_BOT_TOKEN"

[notifications.telegram.recipients.alice]
chat_id_env = "ACME_TG_ALICE"

[notifications.telegram.recipients.bob]
chat_id_env = "ACME_TG_BOB"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            notifier = notify.get_notifier()
            self.assertIsInstance(notifier, TelegramNotifier)

            dest = decision_notices._room("alice")
            self.assertEqual(dest, "telegram:111222333")
            self.assertNotIn(bot_token, dest)

            receipt = notifier.send("alice", "Dokimasia — Alice: nieuw besluit", txn_key="tg-1")
            self.assertEqual(receipt, "tg:111222333:77")
            req = srv.requests[-1]
            self.assertEqual(req["path"], f"/bot{bot_token}/sendMessage")
            body = json.loads(req["body"].decode("utf-8"))
            self.assertEqual(body["chat_id"], "111222333")
            self.assertTrue(body["disable_web_page_preview"])

            # Shared chat_id fails closed
            with patch.dict(os.environ, {"ACME_TG_BOB": "111222333"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    decision_notices._room("bob")

            # Operator-only refused for Bob
            with self.assertRaises(NotifyRoutingError):
                notifier.send("bob", "[dokimasia health] FAIL")

            # API failure never leaks bot token
            mode["status"] = 401
            mode["ok"] = False
            with self.assertRaises(NotifyError) as cm:
                notifier.send("alice", "fail")
            self.assertNotIn(bot_token, str(cm.exception))

    def test_zero_operators_refuses_operator_only_on_all_backends(self):
        configs = {
            "none": "",
            "ntfy": '[notifications.ntfy]\nserver = "https://ntfy.example"\n[notifications.ntfy.recipients.alice]\ntopic = "t1"\n',
            "webhook": '[notifications.webhook]\n[notifications.webhook.recipients.alice]\nurl = "https://hook.example/a"\n',
            "telegram": '[notifications.telegram]\nbot_token_env = "TG_TOK"\n[notifications.telegram.recipients.alice]\nchat_id = "123"\n',
            "matrix": '[notifications.matrix]\nhomeserver = "https://chat.example"\n[notifications.matrix.recipients.alice]\nmxid = "@a:chat.example"\nroom_env = "R_A"\n',
        }
        for backend, extra in configs.items():
            with self.subTest(backend=backend):
                inst_path = self._write_instance(backend, extra, zero_operators=True)
                with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
                    with self.assertRaises(NotifyRoutingError):
                        notify.get_notifier().send("alice", "infra down", operator_only=True)

    def test_blockers_regression_matrix_custom_kind_http_exception_none_flush_and_telegram_ok_false(self):
        import http.client
        from unittest.mock import MagicMock
        from dokimasia.notify import base as notify_base

        # Blocker #1: MatrixNotifier enforces operator_only=True even when a custom message_kind is passed
        mat_path = self._write_instance(
            "matrix",
            """
[notifications.matrix]
homeserver = "https://chat.example.org"
[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example.org"
room_env = "R_A"
[notifications.matrix.recipients.bob]
mxid = "@bob:chat.example.org"
room_env = "R_B"
""",
        )
        with patch.dict(
            os.environ,
            {instance.INSTANCE_CONFIG_ENV: str(mat_path), "R_A": "!a:chat.example.org", "R_B": "!b:chat.example.org"},
            clear=True,
        ):
            notifier = notify.get_notifier()
            with patch.object(matrix_send, "send_to") as m_send_to:
                with self.assertRaises(NotifyRoutingError):
                    notifier.send("bob", "plain infra alert", operator_only=True, message_kind="custom")
                m_send_to.assert_not_called()
            with patch.object(matrix_send, "send") as m_send:
                with self.assertRaises(NotifyRoutingError):
                    notifier.send_to_destination(
                        "bob", "!b:chat.example.org", "plain infra alert", operator_only=True, message_kind="custom"
                    )
                m_send.assert_not_called()

        # Blocker #3: http.client.HTTPException is caught and redacted (never leaks secret URL/token)
        secret_tok = "123456789:SECRET_TELEGRAM_TOKEN_XYZ012345"
        with patch.object(
            notify_base._OPENER,
            "open",
            side_effect=http.client.BadStatusLine(f"bad /bot{secret_tok}/sendMessage"),
        ):
            with self.assertRaises(NotifyError) as cm:
                notify_base.http_post(f"https://api.telegram.org/bot{secret_tok}/sendMessage", body=b"{}", headers={})
            self.assertNotIn(secret_tok, str(cm.exception))
            self.assertIn("BadStatusLine", str(cm.exception))

        # Control chars and out-of-range ports are rejected in validate_http_url
        with self.assertRaises(NotifyConfigError):
            notify_base.validate_http_url("https://hook.example/\x00evil", "test")
        with self.assertRaises(NotifyConfigError):
            notify_base.validate_http_url("https://hook.example:999999/path", "test")

        # Blocker #4: direct decision_notices.flush() and _send_batch() refuse to mark sent under backend='none'
        none_path = self._write_instance("none")
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(none_path)}, clear=True):
            self.assertIn("decision-expiry", ops.jobs())
            fake_conn = MagicMock()
            res = decision_notices.flush(fake_conn, "alice", 0)
            self.assertTrue(res["disabled"])
            fake_conn.cursor.assert_not_called()
            decision_notices._send_batch(fake_conn, "batch-1", "alice")
            fake_conn.cursor.assert_not_called()

        # Blocker #5: Telegram HTTP 200 with ok=false must NOT trigger receipt_hook (allows retry instead of uncertain)
        tg_mode = {"body": b'{"ok":false,"description":"Bad Request"}'}
        srv = _RecordingServer(lambda rec: (200, {"Content-Type": "application/json"}, tg_mode["body"]))
        self.addCleanup(srv.close)
        self.secrets_file.write_text(
            f"TG_TOK={secret_tok}\nTG_A=0111222\nTG_B=111222\n",
            encoding="utf-8",
        )
        tg_path = self._write_instance(
            "telegram",
            f"""
[notifications.telegram]
api_base = "{srv.base_url}"
bot_token_env = "TG_TOK"
[notifications.telegram.recipients.alice]
chat_id_env = "TG_A"
[notifications.telegram.recipients.bob]
chat_id_env = "TG_B"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(tg_path)}, clear=True):
            tg_notifier = notify.get_notifier()
            # Canonical chat_id ('0111222' == '111222') catches shared destination even on direct send()
            with self.assertRaises(NotifyRoutingError):
                tg_notifier.send("alice", "Hello")

        # Now give Bob a distinct chat_id and verify ok:false vs non-JSON receipt_hook semantics
        self.secrets_file.write_text(
            f"TG_TOK={secret_tok}\nTG_A=111222\nTG_B=333444\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(tg_path)}, clear=True):
            tg_notifier = notify.get_notifier()
            proof = {}
            with self.assertRaises(NotifyError):
                tg_notifier.send("alice", "Hello", receipt_hook=proof.update)
            self.assertEqual(proof, {})  # Definite rejection -> NOT marked uncertain

            tg_mode["body"] = b"not-json"
            proof2 = {}
            with self.assertRaises(NotifyError):
                tg_notifier.send("alice", "Hello", receipt_hook=proof2.update)
            self.assertEqual(proof2.get("http_status"), 200)  # Unreadable 200 -> genuinely uncertain

        # Canonical webhook URL catches case/default-port duplicates on direct send()
        self.secrets_file.write_text(
            "H_A=https://Hook.Example:443/api/hook\nH_B=https://hook.example/api/hook\n",
            encoding="utf-8",
        )
        wh_path = self._write_instance(
            "webhook",
            """
[notifications.webhook]
[notifications.webhook.recipients.alice]
url_env = "H_A"
url = "https://fallback.example/never-used"
[notifications.webhook.recipients.bob]
url_env = "H_B"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(wh_path)}, clear=True):
            with self.assertRaises(NotifyRoutingError):
                notify.get_notifier().send("alice", "dup check")

        # Unset url_env fails closed instead of silently falling back to static url
        self.secrets_file.write_text("H_B=https://hook.example/b\n", encoding="utf-8")
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(wh_path)}, clear=True):
            with self.assertRaises(NotifyConfigError):
                notify.get_notifier().resolve_destination("alice")

    def test_ntfy_basic_auth_and_header_injection_and_matrix_verified_operator_guard(self):
        srv = _RecordingServer(lambda rec: (200, {"Content-Type": "application/json"}, b'{"id":"ok1"}'))
        self.addCleanup(srv.close)
        self.secrets_file.write_text(
            "NTFY_USER=alice\nNTFY_PW=pass123\nNTFY_TOPIC_A=topic-a\nNTFY_TOPIC_B=topic-b\n",
            encoding="utf-8",
        )
        inst_path = self._write_instance(
            "ntfy",
            f"""
[notifications.ntfy]
server = "{srv.base_url}"
user_env = "NTFY_USER"
password_env = "NTFY_PW"

[notifications.ntfy.recipients.alice]
topic_env = "NTFY_TOPIC_A"

[notifications.ntfy.recipients.bob]
topic_env = "NTFY_TOPIC_B"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            notifier = notify.get_notifier()
            eid = notifier.send("alice", "Basic auth works", txn_key="basic-1")
            self.assertEqual(eid, "ntfy:ok1")
            self.assertTrue(srv.requests[-1]["headers"]["authorization"].startswith("Basic "))

        # CRLF injection in ntfy title fails closed
        bad_title_path = self._write_instance(
            "ntfy",
            f"""
[notifications.ntfy]
server = "{srv.base_url}"
title = "Bad\\r\\nX-Injected: 1"

[notifications.ntfy.recipients.alice]
topic_env = "NTFY_TOPIC_A"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(bad_title_path)}, clear=True):
            with self.assertRaises(NotifyConfigError):
                notify.get_notifier().send("alice", "Blocked")

        # MatrixNotifier.send_verified enforces operator_only even for plain text
        mat_path = self._write_instance(
            "matrix",
            """
[notifications.matrix]
homeserver = "https://chat.example.org"
[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example.org"
room_env = "R_A"
[notifications.matrix.recipients.bob]
mxid = "@bob:chat.example.org"
room_env = "R_B"
""",
        )
        with patch.dict(
            os.environ,
            {instance.INSTANCE_CONFIG_ENV: str(mat_path), "R_A": "!a:chat.example.org", "R_B": "!b:chat.example.org"},
            clear=True,
        ):
            with self.assertRaises(NotifyRoutingError):
                notify.get_notifier().send_verified("bob", "plain infrastructure notice", txn_key="m1", operator_only=True)

    def test_decision_notices_flush_pg_over_ntfy_backend(self):
        if not os.environ.get("DOKIMASIA_DSN"):
            self.skipTest("DOKIMASIA_DSN not set")
        import uuid
        import psycopg2
        import psycopg2.extras
        from datetime import datetime, timezone
        from dokimasia import decisions
        from dokimasia.store import Store

        srv = _RecordingServer(lambda rec: (200, {"Content-Type": "application/json"}, b'{"id":"pg-ntfy-1"}'))
        self.addCleanup(srv.close)

        schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
        admin.autocommit = True
        try:
            with admin.cursor() as cur:
                cur.execute(f'CREATE SCHEMA "{schema}"')
        finally:
            admin.close()

        def cleanup_schema():
            c = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            c.autocommit = True
            try:
                with c.cursor() as cur:
                    cur.execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            finally:
                c.close()

        self.addCleanup(cleanup_schema)
        kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
        kw["options"] = f"-c search_path={schema},public"
        dsn = psycopg2.extensions.make_dsn(**kw)

        store = Store(dsn)
        self.addCleanup(store.close)
        # Apply canonical 001-baseline.sql (includes generic mailboxes & decision notices)
        from dokimasia import migrate as _mig
        from dokimasia.store import migrate_schema as _migrate_schema
        with store.db, store.db.cursor() as cur:
            cur.execute("DROP SCHEMA IF EXISTS dokimasia CASCADE")
        _mig.ensure_roles_and_schema(store.db, allow_nologin_cards=True)
        _migrate_schema(store.db, commit="test-notify")
        with store.db, store.db.cursor() as cur:
            cur.execute("SET search_path = dokimasia, public")
            cur.execute("UPDATE decision_rollout SET cutover_at='2020-01-01T00:00:00Z' WHERE singleton")

        self.secrets_file.write_text(
            "ACME_NTFY_ALICE=pg-alice-topic\nACME_NTFY_BOB=pg-bob-topic\n",
            encoding="utf-8",
        )
        inst_path = self._write_instance(
            "ntfy",
            f"""
[notifications.ntfy]
server = "{srv.base_url}"

[notifications.ntfy.recipients.alice]
topic_env = "ACME_NTFY_ALICE"

[notifications.ntfy.recipients.bob]
topic_env = "ACME_NTFY_BOB"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=False):
            store.db.autocommit = False
            with store.db, store.db.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                cur.execute(
                    "INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,from_domain,message_id,subject,verdict,status,first_seen) "
                    "VALUES(%s,1,10,'sender@vendor.example','vendor.example','<m10@vendor.example>','Invoice check','suspicious','classified',1700000000)",
                    ("alice@example.org",),
                )
                ident = decisions.publish_mail_alert(
                    cur,
                    mailbox="alice@example.org",
                    validity=1,
                    uid=10,
                    addr="sender@vendor.example",
                    mid="<m10@vendor.example>",
                    kind="review",
                    text="Invoice check",
                    source_folder="INBOX",
                    sender_name="Vendor",
                )
            self.assertIsNotNone(ident)
            counts = decision_notices.flush(store.db, "alice", datetime(2020, 1, 1, tzinfo=timezone.utc))
            self.assertEqual(counts["backlog"], 0)
            self.assertEqual(counts["failed"], 0)
            self.assertEqual(len(srv.requests), 1)
            self.assertEqual(srv.requests[0]["path"], "/pg-alice-topic")
            self.assertIn("Dokimasia — Alice:", srv.requests[0]["body"].decode("utf-8"))
            self.assertEqual(srv.requests[0]["headers"].get("priority"), "high")
            self.assertIn("/decisions/", srv.requests[0]["headers"].get("click", ""))
            # DB persisted only non-secret ntfy fingerprint in decision_notice_batch.room
            with store.db.cursor() as cur:
                cur.execute("SELECT state, room, event_id FROM decision_notice_batch WHERE recipient='alice'")
                state, room, event_id = cur.fetchone()
            self.assertEqual(state, "sent")
            self.assertTrue(room.startswith("ntfy:"))
            self.assertNotIn("pg-alice-topic", room)
            self.assertEqual(event_id, "ntfy:pg-ntfy-1")

    def test_severity_headers_click_url_per_recipient_multi_backend_and_push_threshold(self):
        srv = _RecordingServer(lambda rec: (200, {"Content-Type": "application/json"}, b'{"id":"ev-9"}'))
        self.addCleanup(srv.close)

        self.secrets_file.write_text(
            "ALICE_TOPIC=alice-sec-topic\n"
            "BOB_TOPIC=bob-sec-topic\n"
            f"ALICE_HOOK={srv.base_url}/hooks/alice\n"
            f"BOB_HOOK={srv.base_url}/hooks/bob\n",
            encoding="utf-8",
        )
        inst_path = self._write_instance(
            "ntfy",
            f"""
[notifications.recipients.alice]
backends = ["ntfy", "webhook"]
push_min_severity = "suspicious"

[notifications.recipients.bob]
backend = "ntfy"
push_min_severity = "review"

[notifications.ntfy]
server = "{srv.base_url}"

[notifications.ntfy.recipients.alice]
topic_env = "ALICE_TOPIC"

[notifications.ntfy.recipients.bob]
topic_env = "BOB_TOPIC"

[notifications.webhook]
payload_format = "dokimasia"

[notifications.webhook.recipients.alice]
url_env = "ALICE_HOOK"

[notifications.webhook.recipients.bob]
url_env = "BOB_HOOK"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            # Severity gating per recipient
            self.assertFalse(notify.should_push("review", "alice"))
            self.assertTrue(notify.should_push("suspicious", "alice"))
            self.assertTrue(notify.should_push("urgent", "alice"))
            self.assertTrue(notify.should_push("review", "bob"))

            # Alice gets MultiNotifier (ntfy + webhook); Bob gets single NtfyNotifier
            alice_n = notify.get_notifier(recipient="alice")
            bob_n = notify.get_notifier(recipient="bob")
            self.assertEqual(alice_n.backend, "multi")
            self.assertEqual(bob_n.backend, "ntfy")

            receipt = alice_n.send(
                "alice",
                "Urgent phishing quarantined",
                txn_key="sev-1",
                severity="urgent",
                click_url="https://dokimasia.example/decisions/42",
            )
            self.assertIn("ntfy:", receipt)
            self.assertIn("webhook:", receipt)
            self.assertEqual(len(srv.requests), 2)

            ntfy_req = next(r for r in srv.requests if r["path"] == "/alice-sec-topic")
            self.assertEqual(ntfy_req["headers"].get("priority"), "urgent")
            self.assertEqual(ntfy_req["headers"].get("tags"), "rotating_light,shield")
            self.assertEqual(ntfy_req["headers"].get("click"), "https://dokimasia.example/decisions/42")

            hook_req = next(r for r in srv.requests if r["path"] == "/hooks/alice")
            payload = json.loads(hook_req["body"].decode("utf-8"))
            self.assertEqual(payload["severity"], "urgent")
            self.assertEqual(payload["url"], "https://dokimasia.example/decisions/42")

            # Shared topic on a sub-backend inside MultiNotifier must still fail closed
            with patch.dict(os.environ, {"BOB_TOPIC": "alice-sec-topic"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    alice_n.resolve_destination("alice")

    def test_mixed_single_backend_household_and_multinotifier_matrix_distinct_room(self):
        srv = _RecordingServer(lambda rec: (200, {"Content-Type": "application/json"}, b'{"id":"ok"}'))
        self.addCleanup(srv.close)
        self.secrets_file.write_text(
            "ALICE_ROOM=!alice:chat.example\n"
            "BOB_ROOM=!bob:chat.example\n"
            "ALICE_TOPIC=alice-t\n"
            "BOB_TOPIC=bob-t\n",
            encoding="utf-8",
        )
        # Mixed single-backend household: alice -> matrix, bob -> ntfy (no bob matrix room, no alice ntfy topic)
        mixed_path = self._write_instance(
            "matrix",
            f"""
[notifications.recipients.alice]
backend = "matrix"

[notifications.recipients.bob]
backend = "ntfy"

[notifications.matrix]
homeserver = "https://chat.example"
[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example"
room_env = "ALICE_ROOM"

[notifications.ntfy]
server = "{srv.base_url}"
[notifications.ntfy.recipients.bob]
topic_env = "BOB_TOPIC"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(mixed_path)}, clear=True):
            self.assertEqual(decision_notices._room("alice"), "!alice:chat.example")
            bob_dest = decision_notices._room("bob")
            self.assertTrue(bob_dest.startswith("ntfy:"))
            with self.assertRaises(matrix_send.MatrixRoutingError):
                decision_notices._room("unknown")

        # MultiNotifier with ["matrix", "ntfy"] MUST catch shared Matrix room and unknown recipient
        multi_mat_path = self._write_instance(
            "matrix",
            f"""
[notifications.recipients.alice]
backends = ["matrix", "ntfy"]

[notifications.recipients.bob]
backend = "matrix"

[notifications.matrix]
homeserver = "https://chat.example"
[notifications.matrix.recipients.alice]
mxid = "@alice:chat.example"
room_env = "ALICE_ROOM"
[notifications.matrix.recipients.bob]
mxid = "@bob:chat.example"
room_env = "BOB_ROOM"

[notifications.ntfy]
server = "{srv.base_url}"
[notifications.ntfy.recipients.alice]
topic_env = "ALICE_TOPIC"
""",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(multi_mat_path)}, clear=True):
            alice_n = notify.get_notifier(recipient="alice")
            self.assertEqual(alice_n.backend, "multi")
            self.assertIn("matrix=!alice:chat.example", alice_n.resolve_destination("alice"))
            with self.assertRaises(NotifyRoutingError):
                alice_n.resolve_destination("mallory")
            # Shared Matrix room across alice & bob must fail closed inside MultiNotifier
            with patch.dict(os.environ, {"BOB_ROOM": "!alice:chat.example"}, clear=False):
                with self.assertRaises(NotifyRoutingError):
                    alice_n.resolve_destination("alice")
            # DOKIMASIA_MATRIX=off filters matrix out of multi-backend get_notifier to match notifications_ready()
            with patch.dict(os.environ, {"DOKIMASIA_MATRIX": "off"}, clear=False):
                self.assertTrue(notify.notifications_ready(recipient="alice"))
                filtered_n = notify.get_notifier(recipient="alice")
                self.assertEqual(filtered_n.backend, "ntfy")


if __name__ == "__main__":
    unittest.main()
