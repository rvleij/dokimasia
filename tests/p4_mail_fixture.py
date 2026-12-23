"""Loopback-only SMTP/IMAPS fixture for the four-mailbox P4 acceptance test.

A narrow protocol double, not a mailcow/Dovecot compatibility test. Unknown
commands fail so the daemon cannot make an unobserved mailbox change.
"""
from contextlib import ExitStack, contextmanager
from email import message_from_bytes, policy
from pathlib import Path
import re
import socketserver
import ssl
import subprocess
import tempfile
import threading


@contextmanager
def mail_fixture(recipients):
    inbox = {recipient: {} for recipient in recipients}
    folders = {recipient: {} for recipient in recipients}
    events = []

    class Handler(socketserver.StreamRequestHandler):
        def send(self, line):
            self.wfile.write(line.encode() + b'\r\n')

    class SMTP(Handler):
        def handle(self):
            self.send('220 fixture.test ESMTP')
            recipient = None
            for line in self.rfile:
                cmd = line.rstrip().decode('ascii')
                lower = cmd.lower()
                if lower.startswith(('ehlo ', 'helo ', 'mail from:')):
                    self.send('250 fixture.test')
                elif lower.startswith('rcpt to:'):
                    recipient = cmd.split(':', 1)[1].strip('<>')
                    self.send('250 accepted' if recipient in inbox else '550 fixture recipient only')
                elif lower == 'data' and recipient in inbox:
                    self.send('354 end with dot')
                    data = bytearray()
                    for row in self.rfile:
                        if row == b'.\r\n':
                            break
                        data.extend(row[1:] if row.startswith(b'..') else row)
                    else:
                        return
                    raw = bytes(data)
                    messages = inbox[recipient]
                    uid = max(messages, default=1) + 1
                    msg = message_from_bytes(raw, policy=policy.default)
                    messages[uid] = [raw, set(), str(msg['Message-ID'])]
                    events.append((recipient, 'SMTP', uid))
                    self.send('250 stored')
                elif lower == 'quit':
                    self.send('221 bye')
                    return
                else:
                    self.send('500 unexpected fixture command')

    class IMAP(Handler):
        def handle(self):
            self.send('* OK fixture IMAPS')
            recipient, folder, current = None, None, None
            for line in self.rfile:
                tag, cmd, *rest = line.decode('ascii').rstrip().split(' ', 2)
                arg = rest[0] if rest else ''
                status = 'OK'
                if cmd == 'CAPABILITY':
                    self.send('* CAPABILITY IMAP4rev1')
                elif cmd == 'LOGIN' and arg == arg.split(' ', 1)[0] + ' "fixture"' and arg.split(' ', 1)[0] in inbox:
                    recipient = arg.split(' ', 1)[0]
                elif cmd == 'LOGOUT':
                    self.send('* BYE fixture logout')
                    self.send(f'{tag} OK LOGOUT')
                    return
                elif recipient is None:
                    status = 'NO'
                elif cmd == 'NOOP':
                    pass
                elif cmd == 'CREATE':
                    folders[recipient].setdefault(arg.strip('"'), {})
                elif cmd in ('SELECT', 'EXAMINE'):
                    folder = arg.strip('"')
                    current = inbox[recipient] if folder == 'INBOX' else folders[recipient].get(folder)
                    if current is None:
                        status = 'NO'
                    else:
                        self.send(f'* {len(current)} EXISTS')
                        self.send('* OK [UIDVALIDITY 17] fixture')
                elif cmd == 'UID' and current is not None:
                    sub, _, args = arg.partition(' ')
                    uid_text, _, tail = args.partition(' ')
                    if sub == 'SEARCH':
                        if m := re.fullmatch(r'UID (\d+):\*', args):
                            uids = [uid for uid in current if uid >= int(m[1])]
                        elif args == 'DELETED':
                            uids = [uid for uid, row in current.items() if r'\Deleted' in row[1]]
                        elif args.startswith('HEADER Message-ID '):
                            uids = [uid for uid, row in current.items() if row[2] == args.split(' ', 2)[2].strip('"')]
                        elif args.startswith(('FROM ', 'TO ')):
                            key, addr = args.split(' ', 1)
                            uids = [uid for uid, row in current.items()
                                    if addr.strip('"') in str(message_from_bytes(row[0])[key])]
                        else:
                            self.send(f'{tag} BAD fixture search')
                            continue
                        self.send('* SEARCH' + ''.join(f' {uid}' for uid in sorted(uids)))
                    elif uid_text.isdecimal() and (uid := int(uid_text)) in current:
                        row = current[uid]
                        if sub == 'FETCH' and tail == '(FLAGS)':
                            self.send(f'* 1 FETCH (UID {uid} FLAGS ({" ".join(sorted(row[1]))}))')
                        elif sub == 'FETCH' and tail == '(UID FLAGS BODY.PEEK[])':
                            self.send(
                                f'* 1 FETCH (UID {uid} FLAGS ({" ".join(sorted(row[1]))}) BODY[] {{{len(row[0])}}}'
                            )
                            self.wfile.write(row[0])
                            self.send(')')
                        elif sub == 'FETCH' and re.fullmatch(r'\(BODY\.PEEK\[\](?:<0\.\d+>)?\)', tail):
                            events.append((recipient, 'FETCH', uid))
                            self.send(f'* 1 FETCH (UID {uid} BODY[] {{{len(row[0])}}}')
                            self.wfile.write(row[0])
                            self.send(')')
                        elif sub == 'COPY' and tail.strip('"') in folders[recipient]:
                            dest = folders[recipient][tail.strip('"')]
                            dest[uid] = [row[0], set(row[1]), row[2]]
                            events.append((recipient, 'COPY', uid))
                        elif sub == 'STORE' and (m := re.fullmatch(r'([+-])FLAGS(?:\.SILENT)? \(([^()]+)\)', tail)):
                            for tok in m[2].split():
                                (row[1].add if m[1] == '+' else row[1].discard)(tok)
                        else:
                            status = 'BAD'
                    elif sub == 'FETCH' and uid_text.isdecimal():
                        pass  # RFC 3501: UID FETCH for an expunged/absent UID returns tagged OK with no untagged FETCH
                    else:
                        status = 'BAD'
                elif cmd == 'EXPUNGE' and folder == 'INBOX' and current is not None:
                    for uid in [i for i, row in current.items() if r'\Deleted' in row[1]]:
                        del current[uid]
                        events.append((recipient, 'EXPUNGE', uid))
                        self.send('* 1 EXPUNGE')
                else:
                    status = 'BAD'
                self.send(f'{tag} {status} {cmd}')

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads = True

    with tempfile.TemporaryDirectory(prefix='p4-fixture-') as directory, ExitStack() as stack:
        pem = str(Path(directory) / 'fixture.pem')
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                        '-subj', '/CN=127.0.0.1', '-addext', 'subjectAltName=IP:127.0.0.1',
                        '-keyout', pem, '-out', pem], check=True, capture_output=True)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain(pem)
        smtp = stack.enter_context(Server(('127.0.0.1', 0), SMTP))
        imap = stack.enter_context(Server(('127.0.0.1', 0), IMAP))
        imap.socket = tls.wrap_socket(imap.socket, server_side=True)
        for server in (smtp, imap):
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            stack.callback(thread.join, 5)
            stack.callback(server.shutdown)
        yield smtp.server_address[1], imap.server_address[1], pem, inbox, folders, events
