"""Staging-only synthetic ACL check; no store, sessions, mail or durable writes.

Run as `python -m tests.decision_access_probe CONFIG.json`. Do not deploy
on a production router. TLS material and account bindings are operator-owned.
"""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import ssl

from dokimasia.decision_access import DecisionAccess, ForwardAuthIdentity, Permission


MAILBOXES = ('child1', 'child2', 'partner', 'robin')
PATH = '/__p0/scope'


class ProbeServer(ThreadingHTTPServer):
    tls: ssl.SSLContext

    # Handshake at accept time, bounded to avoid holding the fixture forever.
    def get_request(self):
        sock, addr = super().get_request()
        sock.settimeout(5)
        try:
            return self.tls.wrap_socket(sock, server_side=True), addr
        except OSError:
            sock.close()
            raise


def build_probe(address, tls, identity, acl, expected_origin):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            pass  # never log UID, request path/query or test session

        def _reply(self, status, body=None):
            payload = json.dumps(body, sort_keys=True).encode() if body is not None else b''
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Content-Length', str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def _check(self, permission):
            if self.path != PATH:
                return self._reply(404)
            if permission is Permission.ANSWER_DECISIONS and (
                self.headers.get_all('Origin', []) != [expected_origin]
                or self.headers.get_all('Content-Length', []) not in ([], ['0'])
                or self.headers.get_all('Transfer-Encoding', [])
            ):
                return self._reply(403)
            principal = identity.principal(self.connection, self.headers)
            if principal is None:
                return self._reply(401)
            allowed = [m for m in MAILBOXES if acl.allows(principal, permission, m)]
            if not allowed:
                return self._reply(403)
            self._reply(200, {'allowed': allowed})

        def do_GET(self):
            if self.path == '/healthz':
                self.send_response(200)
                self.send_header('Content-Type', 'text/plain')
                self.send_header('Content-Length', '3')
                self.end_headers()
                self.wfile.write(b'ok\n')
                return
            self._check(Permission.READ_DECISIONS)

        def do_POST(self):
            # Dry-run only: same per-mailbox permission check; no side effect.
            self._check(Permission.ANSWER_DECISIONS)

    server = ProbeServer(address, Handler)
    server.tls = tls
    return server


def tls_server(cert, key, ca):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=ca)
    tls.load_cert_chain(cert, key)
    return tls


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    context = dict(issuer=cfg['issuer'], provider=cfg['provider'])
    identity = ForwardAuthIdentity(proxy_sha256=cfg['proxy_sha256'], **context)
    acl = DecisionAccess(
        principals={
            cfg['robin_subject']: frozenset({'robin', 'child1', 'child2'}),
            cfg['partner_subject']: frozenset({'partner'}),
        },
        **context,
    )
    tls = tls_server(cfg['server_certificate'], cfg['server_key'], cfg['client_ca'])
    with build_probe(('127.0.0.1', cfg.get('port', 18793)), tls, identity, acl,
                     cfg['expected_origin']) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
