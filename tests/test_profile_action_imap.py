"""P1 wire grammar through actual imaplib on an isolated local socket pair."""
import contextlib
from hashlib import sha256
import imaplib
import socket
from threading import Thread
from typing import cast
import unittest
from unittest.mock import patch

from dokimasia.imap_client import Mailbox

RAW = b'Message-ID: <TEST@example.test>\r\n\r\nTEST\r\n'


class Client(imaplib.IMAP4):
    def __init__(self, wire):
        self.wire = wire
        super().__init__('TEST-no-network')

    def _create_socket(self, timeout):
        return self.wire


@contextlib.contextmanager
def fixture(*, copyuid=b'8 17 99', race=False, wrong_uid=False, other_deleted=True,
            capabilities=b'IMAP4rev1 UIDPLUS CONDSTORE',
            permanent=br'\Seen \Flagged \Deleted \*', unsolicited_copyuid=None,
            preauth_capabilities=None, through_mailbox_connect=False,
            target_hits=b'', target_search_ok=True):
    client, server = socket.socketpair()
    client.settimeout(3)
    server.settimeout(3)
    commands, errors = [], []
    flags = {17: {b'\\Seen', b'TestKeyword'}, 21: {b'\\Seen', b'\\Deleted'} if other_deleted else {b'\\Seen'}}
    def serve():
        try:
            with server, server.makefile('rb') as file:
                server.sendall(b'* OK TEST fixture ready\r\n')
                authenticated = False
                for line in file:
                    tag, command = line.rstrip(b'\r\n').split(b' ', 1)
                    commands.append(command)
                    status = b'OK TEST done'
                    if command == b'CAPABILITY':
                        caps = capabilities if authenticated or preauth_capabilities is None else preauth_capabilities
                        server.sendall(b'* CAPABILITY '+caps+b'\r\n')
                    elif command == b'LOGIN TEST "fixture"':
                        authenticated = True
                    elif command in (b'SELECT "INBOX"',b'EXAMINE "INBOX"',b'EXAMINE "AI Reviewed"',
                                     b'SELECT "AI Reviewed"',b'SELECT "Junk"',b'EXAMINE "Junk"'):
                        uv = b'1' if b'INBOX' in command else b'8'
                        server.sendall(b'* OK [UIDVALIDITY '+uv+b'] TEST generation\r\n'
                                       b'* OK [PERMANENTFLAGS ('+permanent+b')] TEST flags\r\n')
                    elif command == b'UID SEARCH HEADER Message-ID "<TEST@example.test>"':
                        if target_search_ok:
                            server.sendall(b'* SEARCH' + (b' ' + target_hits if target_hits else b'') + b'\r\n')
                        else:
                            status = b'NO TEST target search unavailable'
                    elif command == b'UID FETCH 17 (UID FLAGS BODY.PEEK[] MODSEQ)':
                        if 17 in flags:
                            uid = b'21' if wrong_uid else b'17'
                            server.sendall(b'* 1 FETCH (UID '+uid+b' BODY[] {'+str(len(RAW)).encode()+b'}\r\n'+RAW
                                           +b' FLAGS ('+b' '.join(sorted(flags[17]))+b') MODSEQ (42))\r\n')
                    elif command.startswith(b'UID STORE 17 (UNCHANGEDSINCE 42) +FLAGS.SILENT ('):
                        if race:
                            status = b'OK [MODIFIED 17] TEST race'
                            flags[17].update([b'\\Flagged',b'$MailFlagBit0'])
                        else:
                            flags[17].update(command.rsplit(b'(',1)[1][:-1].split())
                    elif command in (b'UID COPY 17 "AI Quarantine"', b'UID COPY 17 "AI Reviewed"', b'UID COPY 17 "Junk"', b'UID COPY 17 "INBOX"'):
                        if unsolicited_copyuid is not None:
                            server.sendall(b'* OK [COPYUID '+unsolicited_copyuid+b'] TEST untagged\r\n')
                        if copyuid is not None:
                            status = b'OK [COPYUID '+copyuid+b'] TEST copy'
                    elif command == b'UID EXPUNGE 17':
                        if b'\\Deleted' in flags[17]:
                            del flags[17]
                            server.sendall(b'* 1 EXPUNGE\r\n')
                    elif command.startswith(b'UID EXPUNGE '):
                        status = b'NO TEST not the expected single UID'
                    elif command == b'LOGOUT':
                        server.sendall(b'* BYE TEST logout\r\n'+tag+b' '+status+b'\r\n')
                        return
                    else:
                        raise AssertionError(f'unexpected IMAP command: {command!r}')
                    server.sendall(tag+b' '+status+b'\r\n')
        except BaseException as exc:
            errors.append(exc)
    thread = Thread(target=serve,daemon=True)
    thread.start()
    box = Mailbox('unused.invalid', 993, 'TEST', 'fixture')
    try:
        if through_mailbox_connect:
            with patch('dokimasia.imap_client.DualStackIMAP4SSL', return_value=Client(client)):
                box.connect()
        else:
            box.conn = Client(client)
            box.conn.login('TEST','fixture')
        yield box, commands, flags
    finally:
        box.close()
        client.close()
        thread.join(4)
        if thread.is_alive():
            raise AssertionError('fixture server failed to stop')
        if errors:
            raise errors[0]


class ProfileWire(unittest.TestCase):
    def test_manual_target_preflight_only_vetoes_duplicates_never_proves_copy(self):
        for folder, generation in [('Junk', 8), ('INBOX', 1)]:
            for hits, clear in [(b'', True), (b'99', False), (b'99 100', False)]:
                with self.subTest(folder=folder, hits=hits), fixture(target_hits=hits) as (box, wire, _):
                    self.assertEqual(box.profile_manual_target(folder, '<TEST@example.test>'), (generation, clear))
                    self.assertEqual(wire[-2:], [f'EXAMINE "{folder}"'.encode(),
                                                 b'UID SEARCH HEADER Message-ID "<TEST@example.test>"'])

    def test_manual_target_preflight_rejects_errors_and_unsafe_inputs(self):
        for options in [dict(target_search_ok=False), dict(target_hits=b'0'),
                        dict(target_hits=b'99:*'), dict(target_hits=b'4294967296')]:
            with self.subTest(options=options), fixture(**options) as (box, wire, _):
                with self.assertRaises(RuntimeError):
                    box.profile_manual_target('Junk', '<TEST@example.test>')
                self.assertFalse(any(cmd.startswith((b'UID COPY', b'UID STORE', b'UID EXPUNGE')) for cmd in wire))
        with fixture() as (box, wire, _):
            baseline = list(wire)
            for folder, mid in [('Trash', '<TEST@example.test>'), ('Junk', ''),
                                ('Junk', '<TEST@example.test>\r\n'), ('Junk', '<"a"@example.test>')]:
                with self.subTest(folder=folder, mid=mid), self.assertRaises(ValueError):
                    box.profile_manual_target(folder, mid)
            self.assertEqual(wire, baseline)
        with fixture(capabilities=b'IMAP4rev1 UIDPLUS') as (box, wire, _):
            baseline = list(wire)
            with self.assertRaises(RuntimeError):
                box.profile_manual_target('INBOX', '<TEST@example.test>')
            self.assertEqual(wire, baseline)

    def test_conditional_add_preserves_seen_and_other_keywords(self):
        with fixture() as (box, commands, flags):
            probe = box.profile_probe('INBOX',1,17,readonly=False)
            self.assertEqual((probe.digest,probe.modseq,probe.writable_flags),(sha256(RAW).hexdigest(),42,True))
            self.assertEqual(box.profile_flag(17,42,[r'\Flagged','$MailFlagBit1','MGAction7']),'accepted')
            self.assertEqual(box.profile_probe('INBOX',1,17,readonly=True).flags,
                             ('$MailFlagBit1','MGAction7','TestKeyword',r'\Flagged',r'\Seen'))
        self.assertIn(b'UID STORE 17 (UNCHANGEDSINCE 42) +FLAGS.SILENT (\\Flagged $MailFlagBit1 MGAction7)',commands)

    def test_condstore_flags_changed_and_uidvalidity_mismatch(self):
        with fixture(race=True) as (box, commands, flags):
            box.profile_probe('INBOX',1,17,readonly=False)
            self.assertEqual(box.profile_flag(17,42,[r'\Flagged','MGAction7']),'modified')
            self.assertEqual(flags[17],{b'\\Seen',b'TestKeyword',b'\\Flagged',b'$MailFlagBit0'})
            with self.assertRaisesRegex(RuntimeError,'UIDVALIDITY'):
                box.profile_probe('INBOX',22,17,readonly=True)
        self.assertEqual(sum(b'FETCH' in command for command in commands),1)

    def test_copyuid_requires_exact_single_mapping(self):
        for response,want in [(b'8 17 99',(8,99)),(None,None),(b'8 18 99',None),(b'8 17 98:99',None),
                              (b'8 17 0',None),(b'4294967296 17 31',None)]:
            with self.subTest(response=response), fixture(copyuid=response) as (box, commands, _):
                box.select('INBOX')
                self.assertEqual(box.profile_copy(17),want)
                self.assertEqual([c for c in commands if b'COPY' in c], [b'UID COPY 17 "AI Quarantine"'])

    def test_manual_copy_refuses_untagged_only_mapping(self):
        with fixture(copyuid=None, unsolicited_copyuid=b'8 17 99') as (box, commands, _):
            box.select('INBOX')
            self.assertIsNone(box.profile_copy(17, destination='Junk'))
            self.assertEqual([c for c in commands if b'COPY' in c], [b'UID COPY 17 "Junk"'])

    def test_mailbox_refreshes_capabilities_after_login(self):
        with fixture(preauth_capabilities=b'IMAP4rev1', through_mailbox_connect=True) as (box, commands, _):
            self.assertEqual(commands[:3], [b'CAPABILITY', b'LOGIN TEST "fixture"', b'CAPABILITY'])
            probe = box.profile_probe('INBOX', 1, 17, readonly=False)
            self.assertIsNotNone(probe)
            self.assertTrue(probe and probe.writable_deleted)
            self.assertEqual(box.profile_copy(17, destination='Junk'), (8, 99))

    def test_uid_expunge_does_not_touch_second_deleted_message(self):
        with fixture() as (box, commands, flags):
            box.select('INBOX')
            self.assertEqual(box.profile_flag(17,42,[r'\Deleted']),'accepted')
            self.assertTrue(box.profile_uid_expunge(17))
            self.assertIsNone(box.profile_probe('INBOX',1,17,readonly=True))
            self.assertEqual(flags,{21:{b'\\Deleted',b'\\Seen'}})
        self.assertEqual([c for c in commands if b'EXPUNGE' in c], [b'UID EXPUNGE 17'])

    def test_uid_expunge_rejects_non_single_uid_and_readonly_selection(self):
        with fixture() as (box, commands, flags):
            box.select('Junk')
            for uid in ('17:21', '17,21', '*', 0, 2**32, True):
                with self.subTest(uid=uid), self.assertRaises(ValueError):
                    box.profile_uid_expunge(cast(int, uid))
            box.select('Junk', readonly=True)
            with self.assertRaisesRegex(RuntimeError, 'writable'):
                box.profile_uid_expunge(21)
        self.assertFalse(any(b'EXPUNGE' in cmd for cmd in commands))
        self.assertIn(b'\\Deleted', flags[21])

    def test_fetch_rejects_wrong_uid(self):
        with fixture(wrong_uid=True) as (box, commands, _):
            with self.assertRaisesRegex(RuntimeError,'mismatched identity'):
                box.profile_probe('INBOX',1,17,readonly=True)
        self.assertFalse(any(b'STORE' in command for command in commands))

    def test_manual_copy_uses_one_uid_and_an_allowed_literal_direction(self):
        for source, dest in [('INBOX', 'Junk'), ('AI Reviewed', 'Junk'), ('Junk', 'INBOX')]:
            for mapping, expected in [(b'8 17 99', (8, 99)), (None, None), (b'8 18 99', None)]:
                with self.subTest(source=source, dest=dest, mapping=mapping), fixture(copyuid=mapping) as (box, wire, _):
                    box.select(source)
                    self.assertEqual(box.profile_copy(17, destination=dest), expected)
                    self.assertEqual([c for c in wire if c.startswith(b'UID ')], [f'UID COPY 17 "{dest}"'.encode()])

    def test_manual_copy_rejects_unsafe_input_without_a_wire_write(self):
        with fixture() as (box, wire, _):
            box.select('INBOX')
            for destination in ('INBOX', 'Trash', 'Junk\r\n'):
                with self.subTest(destination=destination), self.assertRaises(ValueError):
                    box.profile_copy(17, destination=destination)
            for uid in ('17:21', 0, 2**32, True):
                with self.subTest(uid=uid), self.assertRaises(ValueError):
                    box.profile_copy(cast(int, uid), destination='Junk')
            box.select('INBOX', readonly=True)
            with self.assertRaisesRegex(RuntimeError, 'writable CONDSTORE'):
                box.profile_copy(17, destination='Junk')
            self.assertFalse(any(c.startswith(b'UID ') for c in wire))

    def test_manual_copy_needs_both_server_capabilities(self):
        with fixture(capabilities=b'IMAP4rev1 CONDSTORE') as (box, wire, _):
            box.select('INBOX')
            self.assertIsNone(box.profile_copy(17, destination='Junk'))
            self.assertFalse(any(c.startswith(b'UID ') for c in wire))
        with fixture(capabilities=b'IMAP4rev1 UIDPLUS') as (box, wire, _):
            box.select('Junk')
            with self.assertRaisesRegex(RuntimeError, 'writable CONDSTORE'):
                box.profile_copy(17, destination='INBOX')
            self.assertFalse(any(c.startswith(b'UID ') for c in wire))

    def test_permanent_deleted_independent_of_flag_or_keyword_permissions(self):
        for permanent, writable_flags, writable_deleted in [(br'\Seen \Deleted', False, True),
                                                              (br'\Seen \Flagged \*', True, False)]:
            with self.subTest(permanent=permanent), fixture(permanent=permanent) as (box, _, _):
                probe = box.profile_probe('INBOX', 1, 17, readonly=False)
                assert probe is not None
                self.assertEqual((probe.writable_flags, probe.writable_deleted), (writable_flags, writable_deleted))
                readonly = box.profile_probe('INBOX', 1, 17, readonly=True)
                assert readonly is not None
                self.assertFalse(readonly.writable_deleted)
