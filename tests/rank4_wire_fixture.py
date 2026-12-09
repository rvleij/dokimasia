"""Task-local IMAP protocol peer; no server, ports, mail accounts or training."""
from contextlib import contextmanager
import re
import socket
from threading import Thread

from dokimasia.imap_client import Mailbox
from tests.test_profile_action_imap import Client


class Wire:
    def __init__(self, raw):
        self.generation = {'INBOX': 1, 'Junk': 8}
        self.rows = {'INBOX': {11: (raw, {br'\Seen', b'TEST-keyword'}, 1),
                              12: (b'TEST unrelated', {br'\Seen', br'\Deleted'}, 2)}, 'Junk': {}}
        self.next_uid = {'INBOX': 31, 'Junk': 21}
        self.writes = []
        self.lose_copy = False
        self.fail_post_expunge_read = False
        self._deny_examine = None

    def respond(self, command, state, send):
        if command == self._deny_examine:
            self._deny_examine = None
            return b'NO temporary TEST readback unavailable'
        if command == b'CAPABILITY':
            send(b'* CAPABILITY IMAP4rev1 UIDPLUS CONDSTORE\r\n')
        elif command == b'LOGIN TEST "fixture"':
            pass
        elif selection := re.fullmatch(rb'(SELECT|EXAMINE) "(INBOX|Junk)"', command):
            kind, folder = selection.groups()
            state.update(folder=folder.decode(), readonly=kind == b'EXAMINE')
            send(b'* OK [UIDVALIDITY %d] TEST generation\r\n' % self.generation[state['folder']])
            send(br'* OK [PERMANENTFLAGS (\Seen \Flagged \Deleted \*)] TEST flags'+b'\r\n')
        elif command.startswith(b'UID SEARCH HEADER Message-ID '):
            assert state['readonly']
            header = command.rsplit(b' ', 1)[1].strip(b'"')
            ids = [str(uid).encode() for uid,(m,_,_) in self.rows[state['folder']].items()
                   if b'Message-ID: '+header+b'\r\n' in m]
            send(b'* SEARCH'+(b' '+b' '.join(ids) if ids else b'')+b'\r\n')
        elif fetch := re.fullmatch(rb'UID FETCH ([0-9]+) \(UID FLAGS BODY\.PEEK\[\] MODSEQ\)', command):
            uid = int(fetch[1])
            if row := self.rows[state['folder']].get(uid):
                raw, flags, seq = row
                send(b'* 1 FETCH (UID %d BODY[] {%d}\r\n' % (uid,len(raw)) + raw
                     + b' FLAGS ('+b' '.join(sorted(flags))+b') MODSEQ (%d))\r\n' % seq)
        elif copy := re.fullmatch(rb'UID COPY ([0-9]+) "(INBOX|Junk)"', command):
            assert not state['readonly']
            uid, target = int(copy[1]), copy[2].decode()
            raw, flags, _ = self.rows[state['folder']][uid]
            self.writes.append((state['folder'], command))
            new = self.next_uid[target]
            self.next_uid[target] += 1
            self.rows[target][new] = (raw, set(flags), 3)
            if self.lose_copy:
                return None
            return b'OK [COPYUID %d %d %d] TEST copied' % (self.generation[target],uid,new)
        elif store := re.fullmatch(rb'UID STORE ([0-9]+) \(UNCHANGEDSINCE ([0-9]+)\) \+FLAGS\.SILENT \(\\Deleted\)', command):
            assert not state['readonly']
            uid, expected = map(int, store.groups())
            raw, flags, current = self.rows[state['folder']][uid]
            self.writes.append((state['folder'], command))
            if current > expected:
                return b'OK [MODIFIED %d] TEST conflict' % uid
            self.rows[state['folder']][uid] = (raw,flags | {br'\Deleted'},current+1)
        elif delete := re.fullmatch(rb'UID EXPUNGE ([0-9]+)', command):
            assert not state['readonly']
            uid = int(delete[1])
            self.writes.append((state['folder'], command))
            assert br'\Deleted' in self.rows[state['folder']][uid][1]
            del self.rows[state['folder']][uid]
            send(b'* 1 EXPUNGE\r\n')
            if self.fail_post_expunge_read:
                self._deny_examine = b'EXAMINE "Junk"' if state['folder'] == 'INBOX' else b'EXAMINE "INBOX"'
        else:
            raise AssertionError(f'unexpected TEST wire command: {command!r}')
        return b'OK TEST'

    @contextmanager
    def mailbox(self):
        client, server = socket.socketpair()
        client.settimeout(3)
        server.settimeout(3)
        raised = []

        def serve():
            try:
                with server, server.makefile('rb') as lines:
                    send = server.sendall
                    send(b'* OK Rank 4 fixture ready\r\n')
                    state = {}
                    for line in lines:
                        tag, cmd = line.rstrip(b'\r\n').split(b' ', 1)
                        if cmd == b'LOGOUT':
                            send(b'* BYE TEST\r\n'+tag+b' OK TEST\r\n')
                            return
                        status = self.respond(cmd, state, send)
                        if status is None:
                            return
                        send(tag+b' '+status+b'\r\n')
            except BaseException as exc:
                raised.append(exc)

        thread = Thread(target=serve, daemon=True)
        thread.start()
        box = Mailbox('unused.invalid',993,'TEST','fixture')
        try:
            box.conn = Client(client)
            box.conn.login('TEST','fixture')
            yield box
        finally:
            box.close()
            client.close()
            thread.join(4)
            if thread.is_alive():
                raise AssertionError('TEST IMAP peer did not stop')
            if raised:
                raise raised[0]
