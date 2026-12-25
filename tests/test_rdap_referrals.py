"""Public lookup continuity without opening arbitrary URLs from a message."""
import base64
import io
import json
import os
from unittest import mock
import socket
import unittest

from dokimasia import egress_proxy as proxy, rdap


class RdapReferralTests(unittest.TestCase):
    def fetch(self, steps, denied=()):
        seen = []

        def dns(host, port, *a, **kw):
            ip = '10.0.0.7' if host in denied else '93.184.216.42'
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, port))]

        def server(ip, host, path, timeout, headers):
            seen.append((ip, host, path, headers['Host']))
            return steps[len(seen)-1]

        result = proxy.execute_public_get_fetch(
            {'purpose': 'rdap', 'url': 'https://rdap.org/domain/vendor.nl'},
            resolver=dns, https_fetch=server)
        self.assertTrue(all(ip == '93.184.216.42' and host == hdr for ip, host, path, hdr in seen))
        return result, seen

    def referral(self, href):
        return 200, {}, json.dumps({
            'objectClassName': 'domain', 'ldhName': 'vendor.nl',
            'links': [{'rel': 'related', 'type': 'application/rdap+json', 'href': href}],
        }).encode()

    def test_bootstrap_hosts_accepted_across_entire_bundled_registry(self):
        table = rdap._load_iana_bootstrap()
        checked = 0
        for suffix, url in table.items():
            domain = 'synthetic-mail.' + suffix
            if not rdap.public_registration(domain):
                continue  # Some PSL wildcard suffixes require another label.
            ok, reason, *_ = proxy._validate_path_b_url(url + '/domain/' + domain, purpose='rdap')
            self.assertTrue(ok, (suffix, reason))
            checked += 1
        self.assertGreater(checked, 1000)

    def test_http_and_typed_registry_referral_chain(self):
        payload = b'{"events":[{"eventAction":"registration","eventDate":"2024-01-01T00:00:00Z"}]}'
        result, seen = self.fetch([
            (302, {'Location': 'https://rdap.sidn.nl/domain/vendor.nl'}, b''),
            (307, {'Location': '/v1/domain/VENDOR.NL/'}, b''),
            self.referral('https://rdap.registrar.net/rdap/domain/vendor.nl'),
            (308, {'location': 'https://edge.example.org/rdap/v2/domain/vendor.nl'}, b''),
            (200, {}, payload)])
        self.assertTrue(result['ok'])
        self.assertEqual(len(seen), 5)
        self.assertEqual(base64.b64decode(result['body_b64']), payload)

    def test_subsequent_hops_are_revalidated(self):
        for target in ('http://rdap.example.com/domain/vendor.nl', 'https://rdap.example.com/domain/other.nl',
                       'https://rdap.example.com:8443/domain/vendor.nl', 'https://rdap.example.com/admin',
                       'https://internal.example.com/domain/vendor.nl', 'https://[bad/domain/vendor.nl',
                       'https://rdap.example.com/domain/vendor.nl?data=anything'):
            with self.subTest(target=target):
                res, seen = self.fetch([(302, {'location': 'https://rdap.sidn.nl/domain/vendor.nl'}, b''),
                                        self.referral(target)], denied={'internal.example.com'})
                self.assertEqual(res['reason'], 'unsafe_redirect')
                self.assertEqual(len(seen), 2)

    def test_missing_registrar_record_is_not_negative_registration_evidence(self):
        result, _ = self.fetch([self.referral('https://rdap.example.net/domain/vendor.nl'), (404, {}, b'')])
        self.assertFalse(result['ok'])
        self.assertNotIn('status', result)

    def test_broker_error_never_becomes_a_negative_registration(self):
        result, _ = self.fetch([self.referral('https://rdap.example.net/domain/vendor.nl'),
                                (404, {}, b'x' * (rdap.MAX_BYTES+1))])
        self.assertEqual(result['reason'], 'referral_unavailable')
        with mock.patch.dict(os.environ, {'DOKIMASIA_EGRESS_FETCH_URL': 'http://proxy.test/fetch'}), \
                mock.patch.object(rdap, 'build_opener') as opener:
            opener.return_value.open.return_value = io.BytesIO(b'{"ok":false,"status":404}')
            self.assertEqual(rdap.fetch_domain_age('vendor.nl')['status'], 'unavailable')

    def test_wrong_object_or_malformed_events_are_not_sender_evidence(self):
        data = {'events': [{'eventAction': 'registration', 'eventDate': '2024-01-01T00:00:00Z'}]}
        for fields in ({'events': True}, {'ldhName': 'other.nl'}, {'objectClassName': 'entity'}):
            with self.subTest(fields=fields):
                raw = json.dumps({**data, **fields}).encode()
                result = rdap.fetch_domain_age('vendor.nl', transport=lambda *args: (200, raw))
                self.assertEqual(result['status'], 'unavailable')

    def test_loop_and_hop_limit(self):
        result, seen = self.fetch([(302, {'location': '/domain/vendor.nl'}, b'')])
        self.assertEqual(result['reason'], 'referral_loop')
        self.assertEqual(len(seen), 1)
        result, seen = self.fetch([(302, {'location': f'/v{i}/domain/vendor.nl'}, b'')
                                   for i in range(rdap.MAX_REFERRALS+1)])
        self.assertEqual(result['reason'], 'too_many_redirects')
        self.assertEqual(len(seen), rdap.MAX_REFERRALS+1)

    def test_proxy_denial_is_visible_and_redacted(self):
        service = proxy.EgressProxyService(
            policy=proxy.EgressPolicy(), role_tokens={r: 'private-test-token' for r in proxy.ROLES},
            bind_host='127.0.0.1', role_ports={r: 0 for r in proxy.ROLES}, dns_port=None)
        service.start()
        self.addCleanup(service.stop)
        with self.assertLogs(proxy.log, level='WARNING') as logs:
            for _ in range(2):
                with socket.create_connection(('127.0.0.1', service.bound_ports['worker']), timeout=2) as sock:
                    sock.sendall(b'CONNECT private-name.example.org:443 HTTP/1.1\r\n'
                                 b'X-Dokimasia-Egress-Token: private-test-token\r\n\r\n')
                    self.assertIn(b'403', sock.recv(256))
        self.assertEqual(len(logs.output), 1)
        self.assertIn('role=worker channel=connect reason=host_not_allowlisted', logs.output[0])
        self.assertNotIn('private-', logs.output[0])
