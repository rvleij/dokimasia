"""DNS rotation, failover and verified TLS with synthetic destinations only."""
import http.server
import io
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock

from dokimasia import egress_proxy as proxy

V4 = "93.184.216.34"
V6 = "2606:2800:220:1:248:1893:25c8:1946"


def answers(*ips):
    return [(socket.AF_INET6 if ":" in ip else socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))
            for ip in ips]


def handler(resolver, *, upstream=None):
    proxy_handler = object.__new__(proxy._RoleProxyHandler)
    proxy_handler.server = SimpleNamespace(resolver=resolver, upstream_proxy=upstream, allow_loopback=False,
                                           warn_failure=mock.Mock())
    proxy_handler.request = mock.Mock()
    return proxy_handler


def fetch(host, resolver, **options):
    return proxy.execute_public_get_fetch(
        {"purpose": "sender_website", "url": f"https://{host}/", "expected_domain": "vendor.nl"},
        resolver=resolver, **options,
    )


class EgressFailoverTests(unittest.TestCase):
    def setUp(self):
        proxy._rotation.cache_clear()

    def test_static_revalidates_all_answers_and_rotates_new_connections(self):
        entry = proxy.AllowEntry("mail.example.test", 993)
        resolver = mock.Mock(side_effect=[
            answers(V6, V6, V4), answers(V6, V6, V4), answers("93.184.216.35"),
            answers(V4, "10.1.1.1"), answers(V4, "::ffff:169.254.169.254"),
        ])
        client = handler(resolver)
        with mock.patch.object(socket, "create_connection") as dial:
            for _ in range(3):
                self.assertEqual(client._open_validated_upstream(entry)[1], 200)
            for _ in range(2):
                self.assertEqual(client._open_validated_upstream(entry), (None, 403, "ip_blocked"))
        self.assertEqual([call.args[0] for call in dial.call_args_list],
                         [(V6, 993), (V4, 993), ("93.184.216.35", 993)])
        self.assertEqual(resolver.call_count, 5)

    def test_static_failover_alternates_families_then_sends_post_once(self):
        entry = proxy.AllowEntry("llm.example.test", 80)
        client = handler(mock.Mock(return_value=answers(V6, "2606:4700:4700::1111", V4, "93.184.216.35")))
        client.server.policy = proxy.EgressPolicy(role_entries={"worker": {(entry.host, entry.port): entry}})
        client.server.role = "worker"
        connected = mock.Mock()
        connected.sendall.side_effect = BrokenPipeError()
        with mock.patch.object(socket, "create_connection", side_effect=[TimeoutError(), connected]) as dial:
            client._handle_plain_http_proxy("POST", "http://llm.example.test/prompt", "HTTP/1.1",
                                            {"content-length": "4"}, b"test")
        self.assertEqual([call.args[0] for call in dial.call_args_list], [(V6, 80), (V4, 80)])
        connected.sendall.assert_called_once()
        self.assertTrue(connected.sendall.call_args.args[0].endswith(b"\r\n\r\ntest"))
        connected.close.assert_called_once()

    def test_split_dns_static_fallback_only_for_unresolved_configured_host(self):
        upstream = {"host": "proxy.example.test", "port": 3128}
        entry = proxy.AllowEntry("mail.example.net", 993, allow_private=True)
        client = handler(mock.Mock(side_effect=[socket.gaierror(), answers("169.254.169.254")]), upstream=upstream)
        with mock.patch.object(proxy, "_open_upstream_connect_tunnel") as dial:
            self.assertEqual(client._open_validated_upstream(entry)[1], 200)
            self.assertEqual(client._open_validated_upstream(entry)[1], 403)
            dial.assert_called_once()
            self.assertEqual(dial.call_args.args, (upstream, entry.host, 993))
            result = fetch("other.vendor.nl", mock.Mock(side_effect=socket.gaierror()), upstream_proxy=upstream)
            self.assertEqual(result["reason"], "dns_failed")
            dial.assert_called_once()

    def test_upstream_connect_uses_next_proxy_address_but_never_bypasses_auth(self):
        upstream = {"host": "proxy.example.test", "port": 3128}
        sock = mock.Mock()
        sock.recv.side_effect = [bytes([byte]) for byte in b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n"]
        with (
            mock.patch.object(socket, "getaddrinfo", return_value=answers(V6, V4, "93.184.216.35")),
            mock.patch.object(socket, "create_connection", side_effect=[OSError(), sock]) as dial,
            self.assertRaises(proxy._ProxyRejected),
        ):
            proxy._open_upstream_connect_tunnel(upstream, V6, 443)
        self.assertEqual([call.args[0] for call in dial.call_args_list], [(V6, 3128), (V4, 3128)])
        self.assertTrue(sock.sendall.call_args.args[0].startswith(f"CONNECT [{V6}]:443 ".encode()))
        sock.close.assert_called_once()

    def test_broker_chained_connect_rotates_only_numeric_pins_and_preserves_sni(self):
        upstream = {"host": "proxy.example.test", "port": 3128}
        tls = mock.Mock()
        tls.wrap_socket.return_value.makefile.return_value = io.BytesIO(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
        )
        with mock.patch.object(proxy, "_open_upstream_connect_tunnel", side_effect=[TimeoutError(), mock.Mock()]) as dial:
            result = fetch("chain.vendor.nl", mock.Mock(return_value=answers(V6, V4)),
                           upstream_proxy=upstream, ssl_context=tls)
        self.assertTrue(result["ok"])
        self.assertEqual([call.args for call in dial.call_args_list], [(upstream, V6, 443), (upstream, V4, 443)])
        self.assertEqual(tls.wrap_socket.call_args.kwargs["server_hostname"], "chain.vendor.nl")

    def test_broker_never_replays_after_sending_or_retries_unverified_identity(self):
        for error in (ssl.SSLCertVerificationError(), BrokenPipeError()):
            with self.subTest(error=type(error).__name__), mock.patch.object(socket, "create_connection") as dial:
                tls = mock.Mock()
                if isinstance(error, ssl.SSLCertVerificationError):
                    tls.wrap_socket.side_effect = error
                else:
                    tls.wrap_socket.return_value.sendall.side_effect = error
                result = fetch("blocked.vendor.nl", mock.Mock(return_value=answers(V6, V4)), ssl_context=tls)
                self.assertEqual(result["reason"], "fetch_error")
                dial.assert_called_once()
                if isinstance(error, ssl.SSLCertVerificationError):
                    dial.return_value.close.assert_called_once()
                else:
                    tls.wrap_socket.return_value.sendall.assert_called_once()
                    tls.wrap_socket.return_value.close.assert_called_once()

    def test_broker_checks_even_addresses_beyond_the_attempt_limit(self):
        ips = [f"93.184.216.{i}" for i in range(1, 21)]
        for blocked in ("fd00::1", "169.254.169.254", "fe80::1", "127.0.0.1", "::ffff:10.0.0.1"):
            transport = mock.Mock()
            result = fetch("mixed.vendor.nl", mock.Mock(return_value=answers(*ips, blocked)), https_fetch=transport)
            self.assertEqual(result["reason"], "private_ip_blocked")
            transport.assert_not_called()
        transport = mock.Mock(side_effect=ConnectionRefusedError())
        result = fetch("mixed.vendor.nl", mock.Mock(return_value=answers(*ips)), https_fetch=transport)
        self.assertEqual(result["reason"], "fetch_error")
        self.assertEqual(transport.call_count, proxy._MAX_CONNECT_ATTEMPTS)

    def test_deadline_is_shared_across_attempts_and_redirects(self):
        now = 0.0
        attempts = []

        def transport(ip, host, path, timeout, headers):
            nonlocal now
            attempts.append((host, ip, timeout))
            if len(attempts) == 1:
                now += timeout
                raise TimeoutError()
            if len(attempts) == 2:
                now += 1
                return 302, {"location": "https://next.vendor.nl/about"}, b""
            now += timeout
            return 200, {}, b"late"

        resolver = mock.Mock(side_effect=[answers(V6, V4), answers(V4)])
        with mock.patch.object(proxy, "time", SimpleNamespace(monotonic=lambda: now)):
            result = fetch("slow.vendor.nl", resolver, https_fetch=transport)
        self.assertEqual(result["reason"], "timeout")
        self.assertEqual([ip for _, ip, _ in attempts], [V6, V4, V4])
        self.assertEqual(now, proxy._FETCH_TIMEOUT_S)
        self.assertLess(attempts[-1][-1], attempts[1][-1])

    def test_stalled_dns_does_not_hold_a_request_open(self):
        stop = threading.Event()

        def resolving(*args):
            stop.wait(3)
            return answers(V4)

        start = time.monotonic()
        try:
            with mock.patch.object(proxy, "_FETCH_TIMEOUT_S", 0.1):
                result = fetch("timeout.vendor.nl", resolving, https_fetch=mock.Mock())
            self.assertEqual(result["reason"], "timeout")
            self.assertLess(time.monotonic() - start, 2)
        finally:
            stop.set()

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl to create a disposable certificate")
    def test_real_verified_tls_after_a_failed_handshake(self):
        requests = []
        names = []

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                requests.append((self.headers["Host"], self.path))
                self.send_response(200)
                self.send_header("Content-Length", "2")
                self.end_headers()
                self.wfile.write(b"ok")

        with tempfile.TemporaryDirectory() as td:
            cert, key = Path(td) / "cert.pem", Path(td) / "key.pem"
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                            "-subj", "/CN=secure.vendor.nl", "-addext", "subjectAltName=DNS:secure.vendor.nl",
                            "-keyout", str(key), "-out", str(cert)], capture_output=True, check=True)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert, key)
            ctx.set_servername_callback(lambda sock, name, ctx: names.append(name))
            client_tls = ssl.create_default_context(cafile=str(cert))
            with http.server.HTTPServer(("127.0.0.1", 0), Endpoint) as server:
                server.socket = ctx.wrap_socket(server.socket, server_side=True)
                thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
                thread.start()
                dial = socket.create_connection
                attempts = []

                def local(address, timeout):
                    # Only the test transport maps public pins to local fixture sockets.
                    attempts.append(address)
                    if address[0] == V6:
                        raw, peer = socket.socketpair()
                        peer.close()
                        return raw
                    return dial(server.server_address, timeout=timeout)

                try:
                    with mock.patch.object(socket, "create_connection", side_effect=local):
                        result = fetch("secure.vendor.nl", mock.Mock(return_value=answers(V6, V4)),
                                       ssl_context=client_tls)
                    self.assertTrue(result["ok"])
                finally:
                    server.shutdown()
                    thread.join(2)
        self.assertEqual(attempts, [(V6, 443), (V4, 443)])
        self.assertEqual(names, ["secure.vendor.nl"])
        self.assertEqual(requests, [("secure.vendor.nl", "/")])
