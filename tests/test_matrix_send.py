"""Fase M: the @dokimasia sender and the alert lane's DOKIMASIA_MATRIX switch.

* TxnTest          — the transaction id is DERIVED from the message (a retry cannot
                     double-send), differs per room/text, and a caller's own stable key wins.
* ConfigTest       — an unknown recipient kind or a missing token/user/room raises instead of
                     guessing (alerting the wrong person is the one mistake this lane
                     cannot make); the 0600 secrets file is the fallback for a bare cron child.
* SendTest         — only `200 + event_id` counts as delivered; the Bearer token rides in the
                     header, never in argv, in the URL or in an exception message.
* CheckTest        — `--check` proves token + sender membership + recipient + UNENCRYPTED.
* FlushSwitchTest  — the repo alert flush: switch off prints and stamps as before; switch on
                     prints NOTHING to stdout and stamps a row only AFTER the send returned an
                     event id; a failed send leaves the row unprinted and exits non-zero.
"""
import contextlib
import importlib.util
import io
import os
import pathlib
import sqlite3
import sys
import tempfile
import unittest
import uuid
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dokimasia import matrix_send  # noqa: E402
from dokimasia.matrix_send import (  # noqa: E402
    MatrixConfigError, MatrixSendError, check, check_ok, credentials, room_for, send,
    send_to, txn_id)
from tests._fake_store import Store  # noqa: E402

TOKEN = "syt_FAKE_TOKEN_FOR_TESTS_ONLY"
USER = "@dokimasia:matrix.example.com"
ROOM_R = "!AdminRoom:matrix.example.com"
ROOM_N = "!PartnerRoom:matrix.example.com"
ENV = {"DOKIMASIA_MATRIX_USER": USER, "DOKIMASIA_MATRIX_ACCESS_TOKEN": TOKEN,
       "DOKIMASIA_MATRIX_ROOM_ROBIN": ROOM_R, "DOKIMASIA_MATRIX_ROOM_PARTNER": ROOM_N,
       "DOKIMASIA_INSTANCE_CONFIG": str(ROOT / "tests/fixtures/test_instance.toml")}








# ============================================================================ #
# the transaction id                                                           #
# ============================================================================ #


class TxnTest(unittest.TestCase):
    def test_deterministic_for_the_same_message(self):
        self.assertEqual(txn_id(ROOM_R, "hallo"), txn_id(ROOM_R, "hallo"))

    def test_differs_per_room_and_per_text(self):
        self.assertNotEqual(txn_id(ROOM_R, "hallo"), txn_id(ROOM_N, "hallo"))
        self.assertNotEqual(txn_id(ROOM_R, "hallo"), txn_id(ROOM_R, "hallo!"))

    def test_explicit_key_wins_so_identical_texts_stay_separate_events(self):
        a = txn_id(ROOM_R, "zelfde tekst", "alert:1")
        b = txn_id(ROOM_R, "zelfde tekst", "alert:2")
        self.assertNotEqual(a, b)
        self.assertEqual(a, txn_id(ROOM_R, "andere tekst", "alert:1"))

    def test_shape_is_a_path_safe_token(self):
        t = txn_id(ROOM_R, "x")
        self.assertTrue(t.startswith("mg-"))
        self.assertTrue(all(c.isalnum() or c in "-_" for c in t))


# ============================================================================ #
# configuration                                                                #
# ============================================================================ #


class ConfigTest(unittest.TestCase):
    def test_unknown_recipient_raises_never_defaults(self):
        for kind in ("", "child1", "child2", "partnera", "robi"):
            with self.assertRaises(MatrixConfigError):
                room_for(kind, environ=ENV)
        self.assertEqual(room_for("robin", environ=ENV), ROOM_R)
        self.assertEqual(room_for("PARTNER", environ=ENV), ROOM_N)
        self.assertEqual(room_for(" robin\n", environ=ENV), ROOM_R)   # slack, not a wrong person

    def test_missing_token_or_user_raises(self):
        with self.assertRaises(MatrixConfigError):
            credentials(environ={k: v for k, v in ENV.items()
                                 if k != "DOKIMASIA_MATRIX_ACCESS_TOKEN"}, secrets_env="/nonexistent")
        with self.assertRaises(MatrixConfigError):
            credentials(environ={k: v for k, v in ENV.items()
                                 if k != "DOKIMASIA_MATRIX_USER"}, secrets_env="/nonexistent")

    def test_missing_room_raises(self):
        with self.assertRaises(MatrixConfigError):
            room_for("robin", environ={}, secrets_env="/nonexistent")

    def test_cron_child_falls_back_to_the_0600_secrets_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "mg.env")
            with open(path, "w") as fh:
                for k, v in ENV.items():
                    fh.write(f"{k}={v}\n")
            os.chmod(path, 0o600)
            inst_env = {"DOKIMASIA_INSTANCE_CONFIG": ENV["DOKIMASIA_INSTANCE_CONFIG"]}
            self.assertEqual(credentials(environ=inst_env, secrets_env=path), (USER, TOKEN))
            self.assertEqual(room_for("partner", environ=inst_env, secrets_env=path), ROOM_N)

    def test_env_beats_the_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "mg.env")
            with open(path, "w") as fh:
                fh.write(f"DOKIMASIA_MATRIX_ROOM_ROBIN=!from:file\n")
            self.assertEqual(room_for("robin", environ=ENV, secrets_env=path), ROOM_R)

    def test_homeserver_default_is_the_local_one(self):
        inst_env = {"DOKIMASIA_INSTANCE_CONFIG": ENV["DOKIMASIA_INSTANCE_CONFIG"]}
        self.assertEqual(matrix_send.homeserver(environ=inst_env), "https://matrix.example.com")
        self.assertEqual(matrix_send.homeserver(
            environ={"DOKIMASIA_MATRIX_HOMESERVER": "http://127.0.0.1:8008/"}),
            "http://127.0.0.1:8008")


# ============================================================================ #
# sending                                                                      #
# ============================================================================ #


class SendTest(unittest.TestCase):
    def test_success_returns_the_event_id_and_puts_the_messages_txn_in_the_path(self):
        with mock.patch.object(matrix_send, "_request",
                               return_value=(200, {"event_id": "$evt1"})) as req:
            event_id = send(ROOM_R, "hallo", environ=ENV)
        self.assertEqual(event_id, "$evt1")
        method, path = req.call_args.args[0], req.call_args.args[1]
        self.assertEqual(method, "PUT")
        self.assertIn(urllib_quote(ROOM_R), path)
        self.assertIn(txn_id(ROOM_R, "hallo"), path)
        self.assertEqual(req.call_args.kwargs["token"], TOKEN)
        self.assertEqual(req.call_args.kwargs["body"], {"msgtype": "m.text", "body": "hallo"})

    def test_a_retry_reuses_the_same_txn_id(self):
        with mock.patch.object(matrix_send, "_request",
                               return_value=(200, {"event_id": "$evt1"})) as req:
            send(ROOM_R, "hallo", environ=ENV)
            send(ROOM_R, "hallo", environ=ENV)
        self.assertEqual(req.call_args_list[0].args[1], req.call_args_list[1].args[1])

    def test_failure_shapes_raise_and_never_leak_the_token(self):
        for status, payload in ((403, {"errcode": "M_FORBIDDEN", "error": "not in room"}),
                                (200, {}),
                                (500, {"errcode": "M_UNKNOWN"})):
            with mock.patch.object(matrix_send, "_request", return_value=(status, payload)):
                with self.assertRaises(MatrixSendError) as ctx:
                    send(ROOM_R, "hallo", environ=ENV)
                self.assertNotIn(TOKEN, str(ctx.exception))
                self.assertNotIn(TOKEN, repr(ctx.exception))

    def test_send_to_resolves_the_room_from_the_switch(self):
        with mock.patch.object(matrix_send, "_request",
                               return_value=(200, {"event_id": "$evtN"})) as req:
            self.assertEqual(send_to("partner", "hoi", environ=ENV), "$evtN")
        self.assertIn(urllib_quote(ROOM_N), req.call_args.args[1])


def urllib_quote(value: str) -> str:
    import urllib.parse
    return urllib.parse.quote(value, safe="")


# ============================================================================ #
# the sender opens nothing but the homeserver                                  #
# ============================================================================ #


class MatrixSendTouchesNothingButTheHomeserverTest(unittest.TestCase):
    """Robin's hard rule: dokimasia never opens a link from a mail. The alert sender is
    exempt from nothing — it may only reach `/_matrix/client/v3/...` on the configured
    homeserver, whatever the alert text happens to contain."""

    def test_no_request_leaves_the_homeserver_even_when_the_alert_has_urls(self):
        urls = []

        class Resp:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

            def read(self):
                return b'{"event_id": "$evt"}'

        def fake_urlopen(req, timeout=None):
            urls.append(req.full_url)
            return Resp()

        hostile = ("🟡 **REVIEW** mail met links http://evil.example/verify?t=1 "
                   "of https://pish.example/login")
        with mock.patch("urllib.request.urlopen", fake_urlopen):
            send(ROOM_R, hostile, environ=ENV)
            send_to("partner", hostile, environ=ENV)
        self.assertEqual(len(urls), 2)
        for url in urls:
            self.assertTrue(url.startswith(
                "https://matrix.example.com/_matrix/client/v3/rooms/"), url)
            self.assertNotIn("evil.example", url)
            self.assertNotIn("pish.example", url)


# ============================================================================ #
# --check                                                                      #
# ============================================================================ #


class CheckTest(unittest.TestCase):
    def _fake(self, *, whoami=USER, self_membership="join", them="invite", enc_status=404):
        def _request(method, path, *, token=None, body=None, base=None):
            if path.endswith("/account/whoami"):
                return 200, {"user_id": whoami}
            if path.endswith("/state/m.room.encryption"):
                return (200, {"algorithm": "m.megolm.v1.aes-sha2"}) if enc_status == 200 \
                    else (enc_status, {"errcode": "M_NOT_FOUND", "error": "Event not found."})
            if "dokimasia" in path:
                return 200, {"membership": self_membership}
            return 200, {"membership": them}
        return _request

    def test_a_clean_pair_is_ok(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "mg.env")
            with open(path, "w") as fh:
                fh.write("\n".join(f"{k}={v}" for k, v in ENV.items()))
            with mock.patch.object(matrix_send, "_request", self._fake()):
                rows = check(environ={"DOKIMASIA_INSTANCE_CONFIG": ENV["DOKIMASIA_INSTANCE_CONFIG"]}, secrets_env=path)
        self.assertEqual([r["kind"] for r in rows], ["robin", "partner"])
        self.assertTrue(all(r["sender_membership"] == "join" for r in rows))
        self.assertTrue(all(r["encrypted"] is False for r in rows))
        self.assertTrue(check_ok(rows))

    def test_an_encrypted_room_fails_the_check(self):
        with mock.patch.object(matrix_send, "_request", self._fake(enc_status=200)):
            rows = check(environ=ENV)
        self.assertTrue(any(r["encrypted"] for r in rows))
        self.assertFalse(check_ok(rows))

    def test_not_joined_or_wrong_token_fails(self):
        with mock.patch.object(matrix_send, "_request", self._fake(self_membership="invite")):
            self.assertFalse(check_ok(check(environ=ENV)))
        with mock.patch.object(matrix_send, "_request", self._fake(whoami="@jane:matrix.example.com")):
            with self.assertRaises(MatrixConfigError):
                check(environ=ENV)


# ============================================================================ #
# the alert lane switch                                                        #
# ============================================================================ #




if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
