import socket
import ssl
import threading
import time
import types
import unittest
from unittest import mock

from dokimasia import imap_client


def bare_box(conn=None):
    box = imap_client.Mailbox.__new__(imap_client.Mailbox)
    box.conn = conn or mock.MagicMock()
    box.selected = "INBOX"
    box.timeout = 30
    return box


class FolderTest(unittest.TestCase):
    def test_ensure_folder_creates_and_subscribes_new_folder(self):
        conn = mock.MagicMock()
        conn.create.return_value = ("OK", [b"Create completed"])
        conn.subscribe.return_value = ("OK", [b"Subscribe completed"])
        box = bare_box(conn)
        self.assertTrue(box.ensure_folder("AI Quarantine"))
        conn.create.assert_called_once_with('"AI Quarantine"')
        conn.subscribe.assert_called_once_with('"AI Quarantine"')

    def test_ensure_folder_tolerates_existing(self):
        conn = mock.MagicMock()
        conn.create.return_value = ("NO", [b"[ALREADYEXISTS] Mailbox already exists"])
        box = bare_box(conn)
        self.assertTrue(box.ensure_folder("AI Reviewed"))
        conn.create.assert_called_once_with('"AI Reviewed"')
        conn.subscribe.assert_called_once_with('"AI Reviewed"')
        # Second ensure in same session does not spam SUBSCRIBE.
        self.assertTrue(box.ensure_folder("AI Reviewed"))
        conn.subscribe.assert_called_once_with('"AI Reviewed"')

    def test_ensure_folder_tolerates_duplicate_and_list_fallback(self):
        conn = mock.MagicMock()
        conn.create.return_value = ("NO", [b"Duplicate folder name"])
        self.assertTrue(bare_box(conn).ensure_folder("AI Quarantine"))

        conn2 = mock.MagicMock()
        conn2.create.return_value = ("NO", [b"localized already there"])
        conn2.list.return_value = ("OK", [b'(\\HasNoChildren) "/" "AI Quarantine"'])
        self.assertTrue(bare_box(conn2).ensure_folder("AI Quarantine"))
        conn2.subscribe.assert_called_once_with('"AI Quarantine"')

    def test_ensure_folder_reports_a_real_failure(self):
        conn = mock.MagicMock()
        conn.create.return_value = ("NO", [b"[CANNOT] permission denied"])
        conn.list.return_value = ("OK", [None])
        self.assertFalse(bare_box(conn).ensure_folder("AI Reviewed"))
        self.assertFalse(bare_box(conn).ensure_folder("   "))


class FetchTest(unittest.TestCase):
    def test_peek_is_used_so_unread_state_survives(self):
        conn = mock.MagicMock()
        conn.uid.return_value = ("OK", [(b'1 (BODY[] {5}', b"HELLO")])
        box = bare_box(conn)
        self.assertEqual(box.fetch_raw(12), b"HELLO")
        self.assertIn("BODY.PEEK[]", conn.uid.call_args[0][2])

    def test_current_flags_parses_the_response(self):
        conn = mock.MagicMock()
        conn.uid.return_value = ("OK", [b"1 (FLAGS (\\Seen $MailFlagBit0))"])
        self.assertEqual(bare_box(conn).current_flags(1), [r"\Seen", "$MailFlagBit0"])

    def test_uids_since_filters_the_range_quirk(self):
        conn = mock.MagicMock()
        conn.uid.return_value = ("OK", [b"10 11 12"])
        self.assertEqual(bare_box(conn).uids_since(11), [12])


class ExpungeGuardTest(unittest.TestCase):
    def test_refuses_when_someone_else_queued_a_delete(self):
        conn = mock.MagicMock()
        conn.uid.side_effect = [("OK", [None]),          # STORE +Deleted
                                ("OK", [b"40 41"]),      # SEARCH DELETED -> two messages
                                ("OK", [None])]          # STORE -Deleted (cleanup)
        box = bare_box(conn)
        self.assertFalse(box.safe_expunge(41))
        self.assertFalse(conn.expunge.called)

    def test_expunges_when_it_is_the_only_deleted_message(self):
        conn = mock.MagicMock()
        conn.uid.side_effect = [("OK", [None]), ("OK", [b"41"])]
        conn.expunge.return_value = ("OK", [b"1"])
        self.assertTrue(bare_box(conn).safe_expunge(41))

    def test_uidplus_auto_expunge_on_succeeds_even_if_another_uid_deleted(self):
        conn = mock.MagicMock()
        conn.capabilities = ("IMAP4REV1", "UIDPLUS", "MOVE", "X-GM-EXT-1")
        # Under Gmail Auto-Expunge ON, STORE immediately expunges 41; UID EXPUNGE 41 is a no-op OK;
        # UID SEARCH UID 41 returns empty -> proven gone.
        conn.uid.side_effect = [
            ("OK", [None]),   # STORE +FLAGS (\Deleted)
            ("OK", [None]),   # UID EXPUNGE 41
            ("OK", [b""]),    # UID SEARCH UID 41 -> absent
        ]
        box = bare_box(conn)
        self.assertTrue(box.safe_expunge(41))
        self.assertFalse(conn.expunge.called)
        self.assertEqual(conn.uid.call_args_list[1][0], ("EXPUNGE", "41"))
        self.assertEqual(conn.uid.call_args_list[2][0], ("SEARCH", None, "UID", "41"))

    def test_uidplus_auto_expunge_off_expunges_single_uid_leaving_others_intact(self):
        conn = mock.MagicMock()
        conn.capabilities = ("IMAP4REV1", "UIDPLUS")
        conn.uid.side_effect = [
            ("OK", [None]),   # STORE +FLAGS (\Deleted)
            ("OK", [b""]),    # UID EXPUNGE 41
            ("OK", [b""]),    # UID SEARCH UID 41 -> absent
        ]
        box = bare_box(conn)
        self.assertTrue(box.safe_expunge(41))
        self.assertFalse(conn.expunge.called)

    def test_uidplus_fails_closed_if_uid_still_present_or_verify_fails(self):
        conn = mock.MagicMock()
        conn.capabilities = ("IMAP4REV1", "UIDPLUS")
        conn.uid.side_effect = [
            ("OK", [None]),
            ("OK", [None]),
            ("OK", [b"41"]),  # still in mailbox -> must return False
        ]
        self.assertFalse(bare_box(conn).safe_expunge(41))

        conn2 = mock.MagicMock()
        conn2.capabilities = ("IMAP4REV1", "UIDPLUS")
        conn2.uid.side_effect = [
            ("OK", [None]),
            ("OK", [None]),
            ("NO", [b"search error"]),
        ]
        self.assertFalse(bare_box(conn2).safe_expunge(41))


class _FakeConn:
    """Just enough of imaplib for the IDLE exchange."""

    def __init__(self, lines):
        self.lines = list(lines)
        self.sent = []
        self.timeouts = []
        self.logout_calls = 0
        self.shutdown_calls = 0
        self.tagged_commands = {}
        self.sock = types.SimpleNamespace(settimeout=self.timeouts.append)

    def _new_tag(self):
        tag = b"AAA1"
        self.tagged_commands[tag] = None
        return tag

    def send(self, data):
        self.sent.append(data)

    def readline(self):
        return self.lines.pop(0) if self.lines else b""

    def logout(self):
        self.logout_calls += 1
        self.shutdown()

    def shutdown(self):
        self.shutdown_calls += 1


class IdleTest(unittest.TestCase):
    def test_wakes_on_an_arrival_and_always_sends_done(self):
        conn = _FakeConn([b"+ idling\r\n", b"* 3 EXISTS\r\n", b"AAA1 OK IDLE terminated\r\n"])
        self.assertTrue(bare_box(conn).idle_wait(60))
        self.assertIn(b"IDLE", conn.sent[0])
        self.assertIn(b"DONE", conn.sent[-1])
        self.assertEqual(conn.tagged_commands, {})
        self.assertEqual(conn.timeouts[-1], 30)

    def test_timeout_returns_false_and_still_sends_done(self):
        class TimeoutConn(_FakeConn):
            """1st read = "+ idling", 2nd = socket timeout, 3rd = tagged OK after DONE."""

            def __init__(self):
                super().__init__([])
                self.calls = 0

            def readline(self):
                self.calls += 1
                if self.calls == 1:
                    return b"+ idling\r\n"
                if self.calls == 2:
                    raise TimeoutError("idle timeout")
                return b"AAA1 OK IDLE terminated\r\n"

        conn = TimeoutConn()
        self.assertFalse(bare_box(conn).idle_wait(0.1))
        self.assertIn(b"DONE", conn.sent[-1])
        self.assertEqual(conn.tagged_commands, {})
        self.assertEqual(conn.timeouts[-1], 30)

    def test_drains_extra_untagged_lines_until_tagged_done_ok(self):
        # Dovecot commonly sends "* N EXISTS" and "* M RECENT" back-to-back on arrival.
        conn = _FakeConn([
            b"+ idling\r\n",
            b"* 5 EXISTS\r\n",
            b"* 1 RECENT\r\n",
            b"* 5 FETCH (FLAGS ())\r\n",
            b"AAA1 OK Idle completed.\r\n",
        ])
        box = bare_box(conn)
        self.assertTrue(box.idle_wait(60))
        self.assertEqual(conn.lines, [])
        self.assertIsNotNone(box.conn)
        self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n", b"DONE\r\n"])
        self.assertEqual(conn.tagged_commands, {})

    def test_untagged_before_continuation_wakes_immediately_and_drains_done(self):
        conn = _FakeConn([
            b"* 4 EXISTS\r\n",
            b"+ idling\r\n",
            b"* 1 RECENT\r\n",
            b"AAA1 OK Idle completed.\r\n",
        ])
        box = bare_box(conn)
        self.assertTrue(box.idle_wait(60))
        self.assertEqual(conn.lines, [])
        self.assertIsNotNone(box.conn)
        self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n", b"DONE\r\n"])
        self.assertEqual(conn.tagged_commands, {})

    def test_rejected_idle_does_not_send_done_or_close(self):
        conn = _FakeConn([b"AAA1 NO IDLE disabled\r\n"])
        box = bare_box(conn)
        with self.assertRaises(ConnectionError):
            box.idle_wait(60)
        self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n"])
        self.assertEqual(conn.logout_calls, 0)
        self.assertEqual(conn.shutdown_calls, 0)
        self.assertEqual(conn.tagged_commands, {})

    def test_eof_and_bye_during_idle_restore_timeout_and_shutdown_without_logout(self):
        for payload in (b"", b"* bye shutting down\r\n"):
            conn = _FakeConn([b"+ idling\r\n", payload])
            box = bare_box(conn)
            with self.assertRaises(ConnectionError):
                box.idle_wait(1500)
            self.assertIsNone(box.conn)
            self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n"])
            self.assertEqual(conn.logout_calls, 0)
            self.assertEqual(conn.shutdown_calls, 1)
            self.assertEqual(conn.timeouts[-1], 30)

    def test_missing_or_bad_done_response_resets_via_shutdown_without_logout(self):
        for tail in ([b"* 1 RECENT\r\n"], [b"AAA1 BAD syntax\r\n"], [b"AAA1 NO failed\r\n"]):
            conn = _FakeConn([b"+ idling\r\n", b"* 5 EXISTS\r\n", *tail])
            box = bare_box(conn)
            self.assertTrue(box.idle_wait(60))
            self.assertIsNone(box.conn)
            self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n", b"DONE\r\n"])
            self.assertEqual(conn.logout_calls, 0)
            self.assertEqual(conn.shutdown_calls, 1)
            self.assertEqual(conn.timeouts[-1], 30)

    def test_server_initiated_tagged_ok_skips_extra_done(self):
        conn = _FakeConn([b"+ idling\r\n", b"AAA1 OK Idle timeout\r\n"])
        box = bare_box(conn)
        self.assertTrue(box.idle_wait(60))
        self.assertIsNotNone(box.conn)
        self.assertEqual(conn.sent, [b"AAA1 IDLE\r\n"])
        self.assertEqual(conn.tagged_commands, {})

    def test_timeout_before_continuation_force_closes(self):
        class PrePlusTimeoutConn(_FakeConn):
            def readline(self):
                raise TimeoutError("no + idling")

        conn = PrePlusTimeoutConn([])
        box = bare_box(conn)
        with self.assertRaises(TimeoutError):
            box.idle_wait(60)
        self.assertIsNone(box.conn)
        self.assertEqual(conn.logout_calls, 0)
        self.assertEqual(conn.shutdown_calls, 1)

    def test_close_falls_back_to_shutdown_when_logout_raises(self):
        conn = _FakeConn([])

        def broken_logout():
            conn.logout_calls += 1
            raise OSError("broken pipe")

        conn.logout = broken_logout
        box = bare_box(conn)
        box.close()
        self.assertIsNone(box.conn)
        self.assertEqual(conn.logout_calls, 1)
        self.assertEqual(conn.shutdown_calls, 1)

    def test_select_timeout_does_not_poison_socketio_and_reuses_session(self):
        """Regression for Python 3.13 imaplib: SocketIO raises OSError after readline timeout."""
        client_sock, server_sock = socket.socketpair()
        try:
            class _SocketIOConn:
                def __init__(self, sock):
                    self.sock = sock
                    self.file = sock.makefile("rb")
                    self.tagged_commands = {}
                    self._seq = 0
                    self.shutdown_calls = 0

                def _new_tag(self):
                    self._seq += 1
                    tag = f"AAA{self._seq}".encode()
                    self.tagged_commands[tag] = None
                    return tag

                def send(self, data):
                    self.sock.sendall(data)

                def readline(self):
                    return self.file.readline()

                def shutdown(self):
                    self.shutdown_calls += 1
                    self.file.close()
                    self.sock.close()

            server_seen = []

            def server():
                sf = server_sock.makefile("rb")
                try:
                    for expected_tag in (b"AAA1", b"AAA2"):
                        cmd = sf.readline()
                        server_seen.append(cmd)
                        server_sock.sendall(b"+ idling\r\n")
                        done = sf.readline()
                        server_seen.append(done)
                        server_sock.sendall(expected_tag + b" OK Idle completed.\r\n")
                finally:
                    sf.close()

            t = threading.Thread(target=server, daemon=True)
            t.start()
            conn = _SocketIOConn(client_sock)
            box = bare_box(conn)
            self.assertFalse(box.idle_wait(0.05))
            self.assertIs(box.conn, conn)
            self.assertEqual(conn.shutdown_calls, 0)
            # Second consecutive IDLE timeout proves SocketIO._timeout_occurred was never set.
            self.assertFalse(box.idle_wait(0.05))
            self.assertIs(box.conn, conn)
            self.assertEqual(conn.shutdown_calls, 0)
            self.assertEqual(conn.tagged_commands, {})
            t.join(timeout=2)
            self.assertEqual(server_seen, [
                b"AAA1 IDLE\r\n", b"DONE\r\n",
                b"AAA2 IDLE\r\n", b"DONE\r\n",
            ])
        finally:
            try:
                conn.file.close()
            except Exception:
                pass
            client_sock.close()
            server_sock.close()

    def test_select_wakes_immediately_on_arrival_and_drains_multi_line_response(self):
        client_sock, server_sock = socket.socketpair()
        try:
            class _SocketIOConn:
                def __init__(self, sock):
                    self.sock = sock
                    self.file = sock.makefile("rb")
                    self.tagged_commands = {}

                def _new_tag(self):
                    tag = b"AAA1"
                    self.tagged_commands[tag] = None
                    return tag

                def send(self, data):
                    self.sock.sendall(data)

                def readline(self):
                    return self.file.readline()

                def shutdown(self):
                    self.file.close()
                    self.sock.close()

            def server():
                sf = server_sock.makefile("rb")
                try:
                    assert sf.readline() == b"AAA1 IDLE\r\n"
                    server_sock.sendall(b"+ idling\r\n")
                    time.sleep(0.02)
                    server_sock.sendall(b"* 7 EXISTS\r\n* 1 RECENT\r\n")
                    assert sf.readline() == b"DONE\r\n"
                    server_sock.sendall(b"AAA1 OK Idle completed.\r\n")
                finally:
                    sf.close()

            t = threading.Thread(target=server, daemon=True)
            t.start()
            conn = _SocketIOConn(client_sock)
            box = bare_box(conn)
            started = time.monotonic()
            self.assertTrue(box.idle_wait(5.0))
            self.assertLess(time.monotonic() - started, 2.0)
            self.assertIs(box.conn, conn)
            self.assertEqual(conn.tagged_commands, {})
            t.join(timeout=2)
        finally:
            try:
                conn.file.close()
            except Exception:
                pass
            client_sock.close()
            server_sock.close()

    def test_select_wakes_immediately_on_coalesced_continuation_and_arrival(self):
        """Regression for Python 3.13 BufferedReader coalescing '+ idling' and '* EXISTS'."""
        client_sock, server_sock = socket.socketpair()
        try:
            class _SocketIOConn:
                def __init__(self, sock):
                    self.sock = sock
                    self.file = sock.makefile("rb")
                    self.tagged_commands = {}

                def _new_tag(self):
                    tag = b"AAA1"
                    self.tagged_commands[tag] = None
                    return tag

                def send(self, data):
                    self.sock.sendall(data)

                def readline(self):
                    return self.file.readline()

                def shutdown(self):
                    self.file.close()
                    self.sock.close()

            def server():
                sf = server_sock.makefile("rb")
                try:
                    assert sf.readline() == b"AAA1 IDLE\r\n"
                    # Single sendall coalesces continuation and untagged arrival into BufferedReader.
                    server_sock.sendall(b"+ idling\r\n* 7 EXISTS\r\n")
                    assert sf.readline() == b"DONE\r\n"
                    server_sock.sendall(b"AAA1 OK Idle completed.\r\n")
                finally:
                    sf.close()

            t = threading.Thread(target=server, daemon=True)
            t.start()
            conn = _SocketIOConn(client_sock)
            box = bare_box(conn)
            started = time.monotonic()
            self.assertTrue(box.idle_wait(5.0))
            self.assertLess(time.monotonic() - started, 1.0)
            self.assertIs(box.conn, conn)
            self.assertEqual(conn.tagged_commands, {})
            t.join(timeout=2)
        finally:
            try:
                conn.file.close()
            except Exception:
                pass
            client_sock.close()
            server_sock.close()

    def test_select_readable_followed_by_readline_timeout_force_closes(self):
        client_sock, server_sock = socket.socketpair()
        try:
            class _SocketIOConn:
                def __init__(self, sock):
                    self.sock = sock
                    self.file = sock.makefile("rb")
                    self.tagged_commands = {}
                    self.logout_calls = 0
                    self.shutdown_calls = 0

                def _new_tag(self):
                    tag = b"AAA1"
                    self.tagged_commands[tag] = None
                    return tag

                def send(self, data):
                    self.sock.sendall(data)

                def readline(self):
                    return self.file.readline()

                def logout(self):
                    self.logout_calls += 1

                def shutdown(self):
                    self.shutdown_calls += 1
                    self.file.close()
                    self.sock.close()

            def server():
                sf = server_sock.makefile("rb")
                try:
                    assert sf.readline() == b"AAA1 IDLE\r\n"
                    server_sock.sendall(b"+ idling\r\n")
                    time.sleep(0.02)
                    # Partial line without '\n' makes selector readable, then stalls readline().
                    server_sock.sendall(b"* 7 EX")
                    time.sleep(0.25)
                finally:
                    sf.close()

            t = threading.Thread(target=server, daemon=True)
            t.start()
            conn = _SocketIOConn(client_sock)
            box = bare_box(conn)
            box.timeout = 0.05
            self.assertFalse(box.idle_wait(5.0))
            self.assertIsNone(box.conn)
            self.assertEqual(conn.logout_calls, 0)
            self.assertEqual(conn.shutdown_calls, 1)
            t.join(timeout=2)
        finally:
            try:
                conn.file.close()
            except Exception:
                pass
            client_sock.close()
            server_sock.close()

    def test_ssl_pending_skips_select_and_reads_immediately(self):
        conn = _FakeConn([b"+ idling\r\n", b"* 9 EXISTS\r\n", b"AAA1 OK Idle completed.\r\n"])
        conn.sock = types.SimpleNamespace(
            settimeout=conn.timeouts.append,
            pending=lambda: 12,
            fileno=lambda: 99,
        )
        box = bare_box(conn)
        with mock.patch.object(
            imap_client.selectors, "DefaultSelector",
            side_effect=AssertionError("selector must not be called"),
        ):
            self.assertTrue(box.idle_wait(60))
        self.assertIs(box.conn, conn)

    def test_ssl_peek_want_read_falls_through_to_selector_and_eof_wakes_immediately(self):
        # 1) SSLWantReadError on non-blocking peek -> falls through to selector cleanly.
        conn = _FakeConn([b"+ idling\r\n", b"AAA1 OK Idle completed.\r\n"])
        conn.sock = types.SimpleNamespace(
            settimeout=conn.timeouts.append,
            gettimeout=lambda: 30,
            pending=lambda: 0,
            fileno=lambda: 99,
        )
        conn.file = types.SimpleNamespace(peek=mock.Mock(side_effect=ssl.SSLWantReadError()))
        fake_sel = mock.MagicMock()
        fake_sel.__enter__.return_value = fake_sel
        fake_sel.select.return_value = []
        box = bare_box(conn)
        with mock.patch.object(imap_client.selectors, "DefaultSelector", return_value=fake_sel):
            self.assertFalse(box.idle_wait(60))
        self.assertIs(box.conn, conn)
        self.assertEqual(conn.timeouts[-1], 30)

        # 2) Empty b"" from SSL peek without SSLWantReadError -> TLS close_notify/EOF -> immediate wake.
        conn2 = _FakeConn([b"+ idling\r\n", b""])
        conn2.sock = types.SimpleNamespace(
            settimeout=conn2.timeouts.append,
            gettimeout=lambda: 30,
            pending=lambda: 0,
            fileno=lambda: 99,
        )
        conn2.file = types.SimpleNamespace(peek=mock.Mock(return_value=b""))
        box2 = bare_box(conn2)
        with mock.patch.object(
            imap_client.selectors, "DefaultSelector",
            side_effect=AssertionError("selector must not block on SSL EOF"),
        ):
            with self.assertRaises(ConnectionError):
                box2.idle_wait(60)
        self.assertIsNone(box2.conn)
        self.assertEqual(conn2.shutdown_calls, 1)

    def test_send_idle_error_force_closes(self):
        conn = _FakeConn([])

        def broken_send(_data):
            raise OSError("broken pipe")

        conn.send = broken_send
        box = bare_box(conn)
        with self.assertRaises(OSError):
            box.idle_wait(60)
        self.assertIsNone(box.conn)
        self.assertEqual(conn.logout_calls, 0)
        self.assertEqual(conn.shutdown_calls, 1)


class SpecialUseDiscoveryAndAllMailTest(unittest.TestCase):
    def test_discover_special_use_en_nl_de_uk_literals_and_caching(self):
        # German Gmail with modified UTF-7, IMAP literal tuple, and \Noselect parent
        conn = mock.MagicMock()
        conn.list.return_value = (
            "OK",
            [
                b'(\\HasChildren \\Noselect) "/" "[Gmail]"',
                b'(\\All \\HasNoChildren) "/" "[Gmail]/Alle Nachrichten"',
                b'(\\Drafts \\HasNoChildren) "/" "[Gmail]/Entw&APw-rfe"',
                (b'(\\HasNoChildren \\Sent) "/" {17}', b"[Gmail]/Gesendet"),
                b")",
                b'(\\HasNoChildren \\Junk) "/" "[Gmail]/Spam"',
                b'(\\HasNoChildren \\Trash) "/" "[Gmail]/Papierkorb"',
            ],
        )
        box = bare_box(conn)
        sp = box.discover_special_use()
        self.assertEqual(sp[r"\all"], "[Gmail]/Alle Nachrichten")
        self.assertEqual(sp[r"\drafts"], "[Gmail]/Entw&APw-rfe")
        self.assertEqual(sp[r"\sent"], "[Gmail]/Gesendet")
        self.assertEqual(sp[r"\junk"], "[Gmail]/Spam")
        self.assertEqual(sp[r"\trash"], "[Gmail]/Papierkorb")
        # Subsequent lookups use per-connection cache (no redundant LIST round-trip).
        self.assertEqual(box.resolve_sent_folder(), "[Gmail]/Gesendet")
        self.assertEqual(box.resolve_archive_folder(), ("[Gmail]/Alle Nachrichten", True))
        self.assertEqual(box.resolve_spam_folder("auto"), "[Gmail]/Spam")
        self.assertEqual(box.resolve_spam_folder(""), "")
        conn.list.assert_called_once()

        # Swapping connection or closing invalidates the cache.
        box.close()
        conn_nl = mock.MagicMock()
        conn_nl.list.return_value = (
            "OK",
            [
                b'(\\Sent \\HasNoChildren) "/" "[Google Mail]/Verzonden berichten"',
                b'(\\All \\HasNoChildren) "/" "[Google Mail]/Alle berichten"',
                b'(\\Junk \\HasNoChildren) "/" "[Google Mail]/Spam"',
                b'(\\Trash \\HasNoChildren) "/" "[Google Mail]/Prullenbak"',
            ],
        )
        box.conn = conn_nl
        self.assertEqual(box.resolve_sent_folder(), "[Google Mail]/Verzonden berichten")
        self.assertEqual(box.resolve_archive_folder(), ("[Google Mail]/Alle berichten", True))
        self.assertTrue(box.is_special_use("[Google Mail]/Prullenbak", r"\trash"))

    def test_resolve_archive_prefers_dedicated_archive_over_all_mail_and_spam_auto_fails_closed(self):
        conn = mock.MagicMock()
        conn.list.return_value = (
            "OK",
            [
                b'(\\HasNoChildren) "/" "INBOX"',
                b'(\\Archive \\HasNoChildren) "/" "Archive"',
                b'(\\All \\HasNoChildren) "/" "All Mail"',
            ],
        )
        box = bare_box(conn)
        self.assertEqual(box.resolve_archive_folder(), ("Archive", False))
        # spam = "auto" fails closed to "" (never returns literal "auto") when absent
        self.assertEqual(box.resolve_spam_folder("auto"), "")

    def test_count_from_all_mail_subtracts_exclude_mid_in_python_and_skips_self_sent(self):
        conn = mock.MagicMock()
        conn.capabilities = ("IMAP4REV1", "UIDPLUS", "SPECIAL-USE")
        conn.untagged_responses = {"UIDVALIDITY": [b"1"]}
        conn.list.return_value = (
            "OK",
            [
                b'(\\HasNoChildren) "/" "INBOX"',
                b'(\\All \\HasNoChildren) "/" "[Gmail]/All Mail"',
            ],
        )
        conn.select.return_value = ("OK", [b"10"])

        def fake_uid(cmd, *args):
            if cmd == "SEARCH":
                if "FROM" in args:
                    return "OK", [b"500 501 502"]
                if "HEADER" in args and "Message-ID" in args:
                    # Ensure IMAP NOT is never emitted; exact Message-ID returned for Python subtraction.
                    self.assertNotIn("NOT", args)
                    return "OK", [b"502"]
            return "OK", [b""]

        conn.uid.side_effect = fake_uid
        box = bare_box(conn)
        n = box.count_from(
            "sender@partner.example",
            ("[Gmail]/All Mail",),
            exclude_uid=7,
            exclude_message_id="<cur@partner.example>",
            own_mailbox="alice@gmail.com",
        )
        self.assertEqual(n, 2)
        # Own mailbox in All Mail is skipped cleanly so self-sent does not count as inbound.
        self.assertEqual(
            box.count_from(
                "alice@gmail.com",
                ("[Gmail]/All Mail",),
                exclude_uid=7,
                exclude_message_id="<cur@gmail.com>",
                own_mailbox="alice@gmail.com",
            ),
            0,
        )


if __name__ == "__main__":
    unittest.main()
