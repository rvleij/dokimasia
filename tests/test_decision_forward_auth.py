"""Real Traefik, fixture outpost, mTLS loopback; run in an isolated netns."""
from contextlib import contextmanager
from hashlib import sha256
from http.client import HTTPConnection, HTTPSConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import tempfile
from threading import Thread
import time
import unittest

from dokimasia.decision_access import DecisionAccess, ForwardAuthIdentity
from tests.decision_access_probe import PATH, build_probe, tls_server
from tests.test_decision_access import ISSUER, PROVIDER, ROBIN, PARTNER, UNASSIGNED


@contextmanager
def running(server):
    with server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


@unittest.skipUnless(os.environ.get('DOKIMASIA_TEST_TRAEFIK'), 'isolated Traefik binary not supplied')
class ForwardAuthIntegrationTest(unittest.TestCase):
    def test_real_router_strips_claims_before_acl_and_origin_requires_proxy(self):
        host = 'dokimasia-staging.example.invalid'
        context = dict(issuer=ISSUER, provider=PROVIDER)
        acl = DecisionAccess(
            principals={
                ROBIN: frozenset({'robin', 'child1', 'child2'}),
                PARTNER: frozenset({'partner'}),
            },
            **context,
        )
        template = (Path(__file__).resolve().parents[1] / 'deploy' /
                    'traefik.decision-access.staging.toml').read_text()

        with tempfile.TemporaryDirectory(prefix='mgtest-p0-') as temp:
            root = Path(temp)

            def openssl(*args):
                subprocess.run(['openssl', *args], cwd=root, check=True, capture_output=True)

            openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=p0 fixture CA', '-addext', 'basicConstraints=critical,CA:TRUE',
                    '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
                    '-keyout', 'ca.key', '-out', 'ca.pem')
            for name in ('origin', 'proxy', 'other'):
                openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={name}',
                        '-keyout', f'{name}.key', '-out', f'{name}.csr')
                (root / 'extensions').write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n'
                                                 if name == 'origin' else 'extendedKeyUsage=clientAuth\n')
                openssl('x509', '-req', '-in', f'{name}.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key',
                        '-CAcreateserial', '-days', '1', '-extfile', 'extensions', '-out', f'{name}.pem')
            pin = sha256(ssl.PEM_cert_to_DER_cert((root / 'proxy.pem').read_text())).hexdigest()
            identity = ForwardAuthIdentity(proxy_sha256=pin, **context)
            seen_auth, seen_origin = [], []
            sessions = {'robin': [ROBIN], 'partner': [PARTNER], 'guest': [UNASSIGNED],
                        'missing': [], 'duplicate': [ROBIN, PARTNER], 'joined': [f'{ROBIN},{PARTNER}']}

            class RecordingIdentity:
                def principal(self, connection, headers):
                    seen_origin.append(sorted(k.lower() for k in headers.keys()
                                              if k.lower().startswith('x-authentik-')))
                    return identity.principal(connection, headers)

            class Outpost(BaseHTTPRequestHandler):
                def log_message(self, format, *args):
                    pass

                def do_GET(self):
                    seen_auth.append([k for k in self.headers.keys() if k.lower().startswith('x-authentik-')])
                    key = self.headers.get('Cookie', '').removeprefix('fixture=')
                    self.send_response(200 if key in sessions else 401)
                    for uid in sessions.get(key, []):
                        self.send_header('X-Authentik-Uid', uid)
                    self.send_header('X-Authentik-Name', 'TEST display ignored')
                    self.end_headers()

            tls = tls_server(str(root / 'origin.pem'), str(root / 'origin.key'), str(root / 'ca.pem'))
            probe = build_probe(('127.0.0.1', 0), tls, RecordingIdentity(), acl, f'http://{host}')
            stub = ThreadingHTTPServer(('127.0.0.1', 0), Outpost)
            with running(stub) as auth, running(probe) as origin:
                dynamic = template.replace('https://outpost-staging.example.invalid', f'http://127.0.0.1:{auth}')
                dynamic = dynamic.replace(':18793/', f':{origin}/').replace('/path/to/staging/origin-ca.pem', str(root / 'ca.pem'))
                dynamic = dynamic.replace('/path/to/staging/dedicated-traefik', str(root / 'proxy'))
                (root / 'dynamic.toml').write_text(dynamic)
                with socket.socket() as sock:
                    sock.bind(('127.0.0.1', 0))
                    port = sock.getsockname()[1]
                with (root / 'traefik.log').open('wb') as log:
                    proc = subprocess.Popen([os.environ['DOKIMASIA_TEST_TRAEFIK'],
                                             f'--entrypoints.test.address=127.0.0.1:{port}',
                                             f'--providers.file.filename={root / "dynamic.toml"}',
                                             '--providers.file.watch=false', '--log.level=ERROR'],
                                            stdout=log, stderr=subprocess.STDOUT)
                    try:
                        def request(method, fixture='', headers=()):
                            c = HTTPConnection('127.0.0.1', port, timeout=2)
                            try:
                                c.putrequest(method, PATH, skip_host=True)
                                c.putheader('Host', host)
                                c.putheader('Origin', f'http://{host}')
                                if fixture:
                                    c.putheader('Cookie', f'fixture={fixture}')
                                for name, value in headers:
                                    c.putheader(name, value)
                                c.endheaders()
                                result = c.getresponse()
                                return result.status, result.read()
                            finally:
                                c.close()

                        for _ in range(50):
                            try:
                                if request('GET')[0] == 401:
                                    break
                            except OSError:
                                pass
                            time.sleep(.1)
                        else:
                            self.fail((root / 'traefik.log').read_text())
                        for method in ('GET', 'POST'):
                            forged = [('x-AuThEnTiK-uId', PARTNER), ('X-Authentik-Uid', ROBIN),
                                      ('X-Authentik-Arbitrary-Client-Only', 'TEST'),
                                      ('X-Authentik-Provider', 'forged'), ('X-Authentik-Groups', 'admin')]
                            before = len(seen_origin)
                            self.assertEqual(request(method, headers=forged)[0], 401)
                            self.assertEqual(len(seen_origin), before)
                            for account, allowed in [('robin', ['child1', 'child2', 'robin']),
                                                     ('partner', ['partner']), ('guest', [])]:
                                status, body = request(method, account, forged)
                                self.assertEqual(status, 200 if allowed else 403,
                                                 (method, account, body, (root / 'traefik.log').read_text()))
                                self.assertEqual(json.loads(body)['allowed'] if body else [], allowed)
                                self.assertEqual(seen_origin[-1], ['x-authentik-name', 'x-authentik-uid'])
                            for invalid in ('missing', 'duplicate', 'joined'):
                                self.assertEqual(request(method, invalid, forged), (401, b''))
                        # Reuse the same cookie after invalidation: no cached app-side grant.
                        del sessions['robin']
                        before = len(seen_origin)
                        for method in ('GET', 'POST'):
                            self.assertEqual(request(method, 'robin', forged)[0], 401)
                        self.assertEqual(len(seen_origin), before)
                        self.assertTrue(seen_auth)
                        self.assertFalse(any(seen_auth))
                        # Not even local clients can get application data by dialing the TLS origin.
                        for other_client in (False, True):
                            cctx = ssl.create_default_context(cafile=str(root / 'ca.pem'))
                            if other_client:
                                cctx.load_cert_chain(str(root / 'other.pem'), str(root / 'other.key'))
                            c = HTTPSConnection('127.0.0.1', origin, timeout=3, context=cctx)
                            try:
                                if other_client:
                                    c.request('GET', PATH, headers={'X-Authentik-Uid': ROBIN})
                                    response = c.getresponse()
                                    self.assertEqual((response.status, response.read()), (401, b''))
                                else:
                                    with self.assertRaises(ssl.SSLError):
                                        c.request('GET', PATH, headers={'X-Authentik-Uid': ROBIN})
                                        c.getresponse()
                            finally:
                                c.close()
                    finally:
                        proc.terminate()
                        try:
                            proc.wait(timeout=5)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            proc.wait()
