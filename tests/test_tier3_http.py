"""Loopback HTTP contracts. Core transaction behavior is tested separately."""
import contextlib
import hashlib
import hmac
import http.client
import io
import json
import socket
import threading
import time
import types
import unittest
from unittest.mock import MagicMock, Mock, patch

from dokimasia import card_server as server, cards


class Tier3HTTPTests(unittest.TestCase):
    def setUp(self):
        self.token = 'registered-view-token'
        self.record = dict(ok=True, mailbox='TEST-box', case=42, addr='sender@example.test',
                           subject='<script>subject</script>', exp=2000000000)
        self.connections = []
        self.used = False
        self.verify = Mock(return_value=self.record)
        self.apply = Mock(side_effect=self.answer)
        self.core = types.SimpleNamespace(verify_question=self.verify,
                                          apply_question=self.apply)
        self.real_core = getattr(server, 'tier3_cards', None)
        self.patches = contextlib.ExitStack()
        self.patches.enter_context(patch.object(server, 'tier3_cards', self.core, create=True))
        self.logs = io.StringIO()
        self.patches.enter_context(contextlib.redirect_stdout(self.logs))
        self.http = server.CardHTTPServer(('127.0.0.1', 0), store_factory=self.factory,
                                          ensure_schema=False)
        self.thread = threading.Thread(target=self.http.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.http.shutdown()
        self.http.server_close()
        self.thread.join(3)
        self.patches.close()
        for conn in self.connections:
            conn.close.assert_called_once_with()

    def factory(self):
        conn = Mock()
        self.connections.append(conn)
        return conn

    def answer(self, conn, token, action, **kwargs):
        if self.used:
            return dict(result='already_used', receipt='previous')
        self.used = True
        return dict(result={'trust': 'trusted'}.get(action, action), receipt='<receipt>& TEST')

    def request(self, method='GET', token=None, body=None, headers=None, path=None):
        hdrs = dict(headers or {})
        hdrs.setdefault('Cookie', 'mg_lang=nl')
        conn = http.client.HTTPConnection(*self.http.server_address, timeout=4)
        try:
            conn.request(method, path or '/t3/' + (token or self.token), body=body,
                         headers=hdrs)
            response = conn.getresponse()
            result = response.status, response.read().decode(), dict(response.getheaders())
        finally:
            conn.close()
        for name, value in server.SECURITY_HEADERS:
            self.assertEqual(result[2].get(name), value)
        self.assertNotIn('Traceback', result[1])
        return result

    def post(self, body='action=trust', **kwargs):
        return self.request('POST', body=body,
                            headers={'Content-Type': 'application/x-www-form-urlencoded'}, **kwargs)

    def assert_no_db(self):
        self.assertEqual(self.connections, [])
        self.verify.assert_not_called()
        self.apply.assert_not_called()

    def test_get_registered_three_choices_and_identity_no_write(self):
        status, body, _ = self.request()
        self.assertEqual(status, 200)
        for action, label in [('verdict_spam', 'dit was spam'),
                              ('trust', 'dit is een legitieme e-mail'),
                              ('discuss', 'ik heb vragen, leg iets uit')]:
            self.assertIn('name="action" value="' + action + '"', body)
            self.assertIn('>' + label + '</button>', body)
        self.assertEqual(body.count('<button '), 3)
        self.assertIn('method="post"', body)
        for value in ['42', 'TEST-box', 'sender@example.test', '&lt;script&gt;subject&lt;/script&gt;',
                      time.strftime('%d-%m-%Y %H:%M UTC', time.gmtime(self.record['exp']))]:
            self.assertIn(value, body)
        self.assertNotIn('<script>', body)
        self.verify.assert_called_once_with(self.connections[0], self.token)
        self.apply.assert_not_called()

    def test_each_choice_posts_url_bound_token_and_receipt(self):
        for action in ('trust', 'verdict_spam', 'discuss'):
            self.used = False
            status, body, _ = self.post('action=' + action)
            self.assertEqual(status, 200)
            self.assertIn('&lt;receipt&gt;&amp; TEST', body)
            args, kwargs = self.apply.call_args
            self.assertEqual(args[1:], (self.token, action))
            self.assertEqual(kwargs, {'remote': '127.0.0.1'})

    def test_shared_nonce_rejects_different_second_choice(self):
        self.assertEqual(self.post('action=discuss')[0], 200)
        status, body, _ = self.post('action=trust')
        self.assertEqual(status, 409)
        self.assertIn('Al gebruikt', body)

    def test_expired_and_unknown_get_fail_closed(self):
        for reason, expected in [('expired', 410), ('unregistered', 400), ('bad_mac', 403)]:
            self.verify.return_value = dict(ok=False, reason=reason)
            status, body, _ = self.request()
            self.assertEqual(status, expected)
            self.assertNotIn('<button ', body)
            if reason == 'expired':
                self.assertIn('Verlopen', body)
        self.apply.assert_not_called()

    def test_post_outcomes_fail_closed(self):
        self.apply.side_effect = None
        for outcome, expected in [('expired', 410), ('invalid', 400), ('surprise', 400),
                                  ('already_used', 409)]:
            self.apply.return_value = dict(result=outcome, receipt='')
            self.assertEqual(self.post()[0], expected)

    def test_get_and_post_exceptions_close_and_do_not_leak(self):
        secret = self.token + ' body=private'
        self.verify.side_effect = RuntimeError(secret)
        self.apply.side_effect = RuntimeError(secret)
        for request in (self.request, self.post):
            status, body, _ = request()
            self.assertEqual(status, 500)
            self.assertNotIn(secret, body)
        self.assertNotIn(secret, self.logs.getvalue())

    def test_malformed_forms_rejected_before_database(self):
        for body in ('', 'action=', 'action=hold', 'action=TRUST', 'action=trust&action=trust',
                     'action=trust&token=evil', 'action=trust&mailbox=evil', 'action=trust&',
                     'action=trust;action=discuss', 'action=%zz', 'action=%FF', 'action',
                     'action=trust%00', '=trust', 'x=trust', 'action=trust&nonce=x'):
            with self.subTest(body=body):
                self.assertEqual(self.post(body)[0], 400)
        self.assert_no_db()

    def test_wrong_content_type_and_oversized_body_before_database(self):
        for headers in ({}, {'Content-Type': 'text/plain'},
                        {'Content-Type': 'application/json'},
                        {'Content-Type': 'application/x-www-form-urlencoded; charset=latin1'}):
            self.assertEqual(self.request('POST', body='action=trust', headers=headers)[0], 400)
        self.assertEqual(self.post('action=' + 'x' * 1024)[0], 400)
        self.assert_no_db()

    def raw(self, headers, body=b''):
        with socket.create_connection(self.http.server_address, timeout=4) as sock:
            sock.sendall(b'POST /t3/' + self.token.encode() + b' HTTP/1.0\r\n' + headers + b'\r\n' + body)
            response = http.client.HTTPResponse(sock)
            response.begin()
            return response.status, response.read().decode()

    def test_bad_framing_before_database(self):
        ctype = b'Content-Type: application/x-www-form-urlencoded\r\n'
        for length in (b'', b'-1', b'+12', b'1.5', b'no', b'1025', b'999999999999999999999'):
            headers = ctype + (b'Content-Length: ' + length + b'\r\n' if length else b'')
            self.assertEqual(self.raw(headers)[0], 400)
        self.assertEqual(self.raw(ctype + b'Content-Length: 12\r\nContent-Length: 12\r\n')[0], 400)
        self.assertEqual(self.raw(ctype + b'Transfer-Encoding: chunked\r\n')[0], 400)
        self.assertEqual(self.raw(ctype + ctype + b'Content-Length: 12\r\n')[0], 400)
        self.assert_no_db()

    def test_short_body_read_has_deadline(self):
        start = time.monotonic()
        self.assertEqual(self.raw(b'Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 12\r\n', b'act')[0], 400)
        self.assertLess(time.monotonic() - start, 3.5)
        self.assert_no_db()

    def test_long_tier3_token_has_separate_limit(self):
        token = 'a' * 1500
        self.assertEqual(self.request(token=token)[0], 200)
        self.verify.assert_called_once_with(self.connections[0], token)
        self.assertEqual(self.request(token='a' * 2049)[0], 403)
        self.assertEqual(len(self.connections), 1)

    def test_header_budget_still_applies(self):
        self.assertEqual(self.request(headers={'X-Padding': 'x' * 8100})[0], 400)
        self.assert_no_db()

    def test_head_does_not_verify_or_apply(self):
        self.assertEqual(self.request('HEAD')[0], 404)
        self.assert_no_db()

    def test_query_cannot_select_action(self):
        self.assertEqual(self.request(path='/t3/' + self.token + '?action=trust')[0], 200)
        self.apply.assert_not_called()
        self.assertEqual(self.post('action=discuss', path='/t3/' + self.token + '?action=trust')[0], 200)
        self.assertEqual(self.apply.call_args.args[2], 'discuss')

    def test_c_route_rejects_signed_view_token_without_database(self):
        key = b'TEST-ONLY-secret'
        raw = 'tier3-view-v1|TEST-box|42|sender@example.test|<id>|2000000000|' + 'a' * 32
        body = cards._b64e(raw.encode())
        token = body + '.' + cards._b64e(hmac.new(key, body.encode(), hashlib.sha256).digest())
        with patch.object(cards, 'resolve_secret', return_value=key):
            self.assertNotEqual(self.request(path='/c/' + token)[0], 200)
            self.assertNotEqual(self.request('POST', path='/c/' + token)[0], 200)
        self.assert_no_db()

    def test_old_c_route_remains_two_phase(self):
        payload = dict(ok=True, action='trust', addr='sender@example.test', mailbox='TEST-box', exp=2000000000)
        with patch.object(cards, 'verify', return_value=payload), patch.object(cards, 'apply', return_value='trusted') as apply:
            self.assertEqual(self.request(path='/c/legacy')[0], 200)
            apply.assert_not_called()
            self.assertEqual(self.request('POST', path='/c/legacy')[0], 200)
            apply.assert_called_once()
        self.verify.assert_not_called()
        self.apply.assert_not_called()


    def test_real_core_registered_get_unknown_registry_and_shared_nonce(self):
        self.assertIsNotNone(self.real_core, 'real tier3 HTTP core integration missing')
        key = b'TEST-http-core-secret'
        exp = int(time.time()) + 3600
        nonce = 'b' * 32
        raw = f'tier3-view-v1|TEST-box|42|sender@example.test|<TEST-id>|{exp}|{nonce}'
        encoded = cards._b64e(raw.encode())
        token = encoded + '.' + cards._b64e(hmac.new(key, encoded.encode(), hashlib.sha256).digest())
        registry = {'token': token}
        queries = []
        used = False
        row = dict(id=42, mailbox='TEST-box', from_addr='sender@example.test',
                   message_id='<TEST-id>', status='investigated', subject='TEST subject')

        def factory():
            conn = MagicMock()
            cur = conn.cursor.return_value.__enter__.return_value

            def execute(sql, params=()):
                nonlocal used
                queries.append((sql, params))
                value = None
                if sql.startswith('SELECT * FROM escalations'):
                    value = row.copy()
                elif sql.startswith("SELECT to_regclass('decision')"):
                    value = {'installed': False}
                elif sql.startswith('SELECT v FROM meta') and params[0].startswith('tier3_question:'):
                    value = {'v': json.dumps(registry)} if registry else None
                elif sql == cards._CLAIM_PG:
                    value = None if used else {'nonce': nonce}
                    used = True
                cur.fetchone.return_value = value

            cur.execute.side_effect = execute
            self.connections.append(conn)
            return conn

        with patch.object(server, 'tier3_cards', self.real_core), \
             patch.object(cards, 'resolve_secret', return_value=key), \
             patch.object(self.http, 'store_factory', factory):
            status, body, _ = self.request(token=token)
            self.assertEqual(status, 200)
            self.assertIn('TEST subject', body)
            self.assertTrue(queries)
            self.assertTrue(all(sql.startswith('SELECT') for sql, _ in queries))
            self.assertTrue(any(params == ('tier3_question:TEST-box:42',) for _, params in queries))
            queries.clear()
            registry.clear()
            self.assertEqual(self.request(token=token)[0], 400)
            self.assertTrue(any(sql.startswith('SELECT v FROM meta') for sql, _ in queries))
            self.assertTrue(all(sql.startswith('SELECT') for sql, _ in queries))
            registry['token'] = token
            queries.clear()
            status, body, _ = self.post('action=discuss', token=token)
            self.assertEqual(status, 200)
            self.assertIn('toelichting gevraagd; zaak ongewijzigd', body)
            self.assertEqual(self.post('action=trust', token=token)[0], 409)
            outboxes = [params for sql, params in queries if sql.startswith('INSERT INTO meta')]
            self.assertEqual(len(outboxes), 1)
            self.assertEqual(outboxes[0][0], 'tier3_receipt:' + nonce)
            self.assertFalse(any('INSERT INTO contact' in sql for sql, _ in queries))

    def test_dripping_body_cannot_extend_absolute_deadline(self):
        with socket.create_connection(self.http.server_address, timeout=4) as sock:
            sock.sendall(b'POST /t3/token HTTP/1.0\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 100\r\n\r\n')
            stopped = threading.Event()

            def drip():
                while not stopped.wait(0.2):
                    try:
                        sock.sendall(b'a')
                    except OSError:
                        return

            sender = threading.Thread(target=drip, daemon=True)
            start = time.monotonic()
            sender.start()
            try:
                response = http.client.HTTPResponse(sock)
                response.begin()
                self.assertEqual(response.status, 400)
                response.read()
                self.assertLess(time.monotonic() - start, 3.5)
            finally:
                stopped.set()
                sender.join(1)
        self.assert_no_db()


if __name__ == '__main__':
    unittest.main()
