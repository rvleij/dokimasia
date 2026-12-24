"""Private Compose test network only. Empty inbox, optional flagged Archive item."""
from email.utils import formatdate
import http.server
import json
import os
import socketserver
import ssl
import threading


class Mail(socketserver.StreamRequestHandler):
    def setup(self):
        tls = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        tls.minimum_version = ssl.TLSVersion.TLSv1_2
        tls.load_cert_chain("/fixture/ca.pem", "/fixture/key.pem")
        self.request = tls.wrap_socket(self.request, server_side=True)
        super().setup()

    def send(self, line):
        self.wfile.write(line.encode("ascii") + b"\r\n")

    def handle(self):
        self.send("* OK synthetic IMAP")
        logged_in = False
        populated = False
        for line in self.rfile:
            tag, cmd, *rest = line.decode("ascii").strip().split(" ", 2)
            arg = rest[0] if rest else ""
            if cmd == "CAPABILITY":
                self.send("* CAPABILITY IMAP4rev1 IDLE UIDPLUS SPECIAL-USE")
            elif cmd == "LOGOUT":
                self.send("* BYE")
                self.send(tag + " OK LOGOUT")
                break
            elif cmd == "LOGIN" and arg == 'new@example.invalid "synthetic-imap"':
                logged_in = True
            elif not logged_in:
                self.send(tag + " NO Login required")
                continue
            elif cmd in ("LIST", "LSUB"):
                for name in ("INBOX", "Sent", "Archive", "Junk", "Trash"):
                    flags = "\\HasNoChildren" + ("" if name == "INBOX" else " \\" + name)
                    self.send(f'* {cmd} ({flags}) "/" "{name}"')
            elif cmd in ("SELECT", "EXAMINE"):
                populated = arg.strip('"') == "Archive" and os.environ["POPULATED"] == "1"
                self.send("* FLAGS (\\Seen \\Flagged)")
                self.send(f"* {int(populated)} EXISTS")
                self.send("* 0 RECENT")
                self.send("* OK [UIDVALIDITY 1] Stable")
                self.send(f"* OK [UIDNEXT {1 + int(populated)}] UIDs")
                self.send(tag + (" OK [READ-ONLY] Done" if cmd == "EXAMINE" else " OK [READ-WRITE] Done"))
                continue
            elif cmd == "UID" and arg.startswith("SEARCH "):
                match = populated and arg.startswith(("SEARCH SINCE ", "SEARCH UID "))
                self.send("* SEARCH" + (" 1" if match else ""))
            elif cmd == "UID" and arg.startswith("FETCH ") and "BODY.PEEK[" in arg and populated:
                headers = ("From: sender@example.invalid\r\nTo: new@example.invalid\r\n"
                           f"Date: {formatdate(usegmt=True)}\r\nMessage-ID: <archive-1@example.invalid>\r\n"
                           "Subject: Synthetic archive item\r\n\r\n").encode()
                section = arg.split("BODY.PEEK[", 1)[1].split("]", 1)[0]
                data = headers if section else headers + b"Synthetic fixture.\r\n"
                self.send(f"* 1 FETCH (UID 1 FLAGS (\\Flagged) RFC822.SIZE {len(data)} BODY[{section}] {{{len(data)}}}")
                self.wfile.write(data)
                self.send(")")
            elif cmd == "IDLE":
                print("worker idle", flush=True)
                self.send("+ idling")
                if not self.rfile.readline():
                    return
            elif cmd not in ("NOOP", "CLOSE", "UNSELECT", "CHECK"):
                # Never print command arguments. Any write or non-PEEK fetch fails CI.
                print("unexpected operation", flush=True)
                self.send(tag + " BAD Unsupported")
                continue
            self.send(tag + " OK Done")


class Model(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        content = json.dumps({"verdict": "safe", "confidence": 95, "reason": "Synthetic"})
        data = json.dumps({"choices": [{"message": {"role": "assistant", "content": content}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    model = http.server.ThreadingHTTPServer(("", 8080), Model)
    threading.Thread(target=model.serve_forever, daemon=True).start()
    with socketserver.ThreadingTCPServer(("", 1993), Mail) as server:
        server.serve_forever()
