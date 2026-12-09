"""Exercise the production CardHandler without DB, mail, or real accounts."""
import http.client
import json
import threading
import unittest
from unittest.mock import patch

from dokimasia import card_server
from dokimasia.card_server import CardHTTPServer, P0_SCOPE_PATH
from dokimasia.decision_access import DecisionAccess, ForwardAuthProvider

TEST_ORIGIN = 'https://dokimasia.example.com'
P0_ORIGIN = TEST_ORIGIN


class ScopeTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(card_server, 'P0_ORIGIN', TEST_ORIGIN))
        self.acl = DecisionAccess(
            issuer='https://fixture.invalid',
            provider='test',
            principals={
                'TEST-robin': frozenset({'robin', 'child1', 'child2'}),
                'TEST-partner': frozenset({'partner'}),
            },
        )
        self.idp = ForwardAuthProvider(
            issuer=self.acl.issuer,
            provider=self.acl.provider,
            trusted_proxy_ips=('198.51.100.24',),
            uid_header='X-Authentik-Uid',
        )
        self.server = CardHTTPServer(
            ('127.0.0.1', 0),
            decision_access=self.acl,
            identity_provider=self.idp,
        )
        self.original_accept = self.server.get_request
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.thread.join, 2)
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def request(self, method, peer, headers=(), path=P0_SCOPE_PATH):
        def accept():
            sock, addr = self.original_accept()
            return sock, (peer, addr[1])

        with patch.object(self.server, 'get_request', side_effect=accept):
            conn = http.client.HTTPConnection(*self.server.server_address, timeout=3)
            try:
                conn.putrequest(method, path)
                for key, value in headers:
                    conn.putheader(key, value)
                conn.endheaders()
                reply = conn.getresponse()
                return reply.status, reply.read(), reply.getheader('Cache-Control')
            finally:
                conn.close()

    def test_get_and_post_scope_and_fail_closed(self):
        for method in ('GET', 'POST'):
            for subjects, status, labels in (
                (['TEST-robin'], 200, ['child1', 'child2', 'robin']),
                (['TEST-partner'], 200, ['partner']),
                (['TEST-unbound'], 403, []),
                ([], 401, []),
                (['TEST-robin', 'TEST-partner'], 401, []),
                (['TEST-robin,TEST-partner'], 401, []),
            ):
                headers = [('Origin', TEST_ORIGIN), ('X-Authentik-Groups', 'TEST-admin')]
                headers += [('x-authentik-UID', subject) for subject in subjects]
                with self.subTest(method=method, status=status, subjects=subjects):
                    got, body, cache = self.request(method, '198.51.100.24', headers)
                    self.assertEqual((got, cache), (status, 'no-store'))
                    if status == 200:
                        self.assertEqual(json.loads(body), {'logged_in': True, 'mailboxes': labels})
                    else:
                        self.assertEqual(body, b'')

    def test_only_actual_peer_and_post_origin(self):
        headers = [('X-Authentik-Uid', 'TEST-robin'), ('Origin', TEST_ORIGIN),
                   ('X-Forwarded-For', '198.51.100.24')]
        for method in ('GET', 'POST'):
            self.assertEqual(self.request(method, '127.0.0.1', headers)[:2], (401, b''))
        self.assertEqual(self.request('POST', '198.51.100.24', headers[:1])[:2], (403, b''))
        self.assertEqual(self.request('POST', '198.51.100.24', headers + [headers[1]])[:2], (403, b''))

    def test_legacy_retirement_closes_card_and_review_routes_before_any_lookup(self):
        self.server.retire_legacy = True
        peer = '198.51.100.24'
        for portal_writes in (True, False):
            self.server.decision_writes = portal_writes
            for method in ('GET', 'POST'):
                for route in ('c', 't3', 'review'):
                    self.assertEqual(self.request(method, peer, path=f'/{route}/TEST-opaque?TEST'),
                                     (410, b'', 'no-store'))

    def test_brand_operator_checked_before_token_or_database(self):
        peer = '198.51.100.24'
        path = '/brand/TEST-opaque'
        for method in ('GET', 'POST'):
            for subject, expected in (('TEST-partner', 403), ('TEST-unbound', 403), ('', 401)):
                headers = [('Origin', P0_ORIGIN)]
                if subject:
                    headers += [('X-Authentik-Uid', subject)]
                self.assertEqual(self.request(method, peer, headers, path), (expected, b'', 'no-store'))
        self.assertEqual(self.request('POST', peer, [('X-Authentik-Uid', 'TEST-robin')], path),
                         (403, b'', 'no-store'))
