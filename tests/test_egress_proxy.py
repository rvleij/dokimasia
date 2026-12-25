"""Comprehensive regression tests for PR 3.5 two-path constrained egress-proxy & bounded DNS forwarder."""
from __future__ import annotations

import base64
import http.server
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import tempfile
import threading
import unittest
from unittest import mock
from urllib.error import HTTPError
from urllib.request import ProxyHandler, Request, build_opener

from dokimasia import auto_update, egress_proxy, imap_client, init_cli, passive_intel, rdap, service_env, web_verify


def _basic_auth(user: str, token: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{token}".encode("utf-8")).decode("ascii")


def _raw_connect(proxy_port: int, target: str, auth_header: str = "") -> tuple[int, socket.socket]:
    sock = socket.create_connection(("127.0.0.1", proxy_port), timeout=5.0)
    lines = [f"CONNECT {target} HTTP/1.1", f"Host: {target}"]
    if auth_header:
        lines.append(f"Proxy-Authorization: {auth_header}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii"))
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf.extend(chunk)
    first = buf.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    code = int(first.split(" ")[1]) if len(first.split(" ")) >= 2 and first.split(" ")[1].isdigit() else 0
    return code, sock


def _build_dns_packet(qname: str, qtype: int, *, txid: int = 0x1234, opcode: int = 0, qdcount: int = 1, qclass: int = 1) -> bytes:
    flags = (opcode & 0x0F) << 11 | 0x0100
    hdr = struct.pack("!HHHHHH", txid, flags, qdcount, 0, 0, 0)
    body = bytearray()
    for _ in range(max(1, qdcount)):
        for label in qname.strip(".").split("."):
            if label:
                b = label.encode("ascii")
                body.append(len(b))
                body.extend(b)
        body.append(0)
        body.extend(struct.pack("!HH", qtype, qclass))
    return hdr + bytes(body)


def _build_dns_txt_reply(query: bytes, txt_value: str, *, tc: bool = False) -> bytes:
    txid = struct.unpack("!H", query[:2])[0]
    flags = 0x8180 | (0x0200 if tc else 0)
    # Locate end of question
    pos = 12
    while query[pos] != 0:
        pos += 1 + query[pos]
    q_end = pos + 5
    question = query[12:q_end]
    if tc:
        return struct.pack("!HHHHHH", txid, flags, 1, 0, 0, 0) + question
    tb = txt_value.encode("utf-8")
    rdata = bytes([len(tb)]) + tb
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 16, 1, 60, len(rdata)) + rdata
    return struct.pack("!HHHHHH", txid, flags, 1, 1, 0, 0) + question + answer


class _EchoTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class _EchoHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(3.0)
        try:
            data = self.request.recv(4096)
            if data:
                self.request.sendall(b"ECHO:" + data)
        except OSError:
            pass


class _SimpleHTTPHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_POST(self) -> None:
        cl = int(self.headers.get("Content-Length") or "0")
        body = self.rfile.read(cl) if cl > 0 else b""
        resp = json.dumps({
            "ok": True,
            "path": self.path,
            "len": len(body),
            "host": self.headers.get("Host", ""),
            "has_egress_token": "x-dokimasia-egress-token" in {k.lower() for k in self.headers.keys()},
            "has_secret_hop": "x-secret-hop" in {k.lower() for k in self.headers.keys()},
        }).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(resp)))
        self.end_headers()
        self.wfile.write(resp)


class _UpstreamConnectProxy(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, target_port: int, required_auth: str = "") -> None:
        self.target_port = target_port
        self.required_auth = required_auth
        self.seen_targets: list[str] = []
        super().__init__(addr, _UpstreamConnectHandler)


class _UpstreamConnectHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        srv: _UpstreamConnectProxy = self.server  # type: ignore[assignment]
        self.request.settimeout(5.0)
        req_line, headers, leftover = egress_proxy._read_http_request_head(self.request)
        parts = req_line.split(" ")
        if parts[0].upper() != "CONNECT":
            self.request.sendall(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            return
        if srv.required_auth and headers.get("proxy-authorization") != srv.required_auth:
            self.request.sendall(b"HTTP/1.1 407 Proxy Auth Required\r\nContent-Length: 0\r\n\r\n")
            return
        srv.seen_targets.append(parts[1])
        up = socket.create_connection(("127.0.0.1", srv.target_port), timeout=5.0)
        try:
            self.request.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            if leftover:
                up.sendall(leftover)
            egress_proxy._relay_bidirectional(self.request, up, idle_timeout=5.0)
        finally:
            up.close()


class EgressProxyAndDnsTests(unittest.TestCase):
    def test_allowlist_generation_and_service_env_token_isolation(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(
                root,
                imap_host="mail.lan.local",
                imap_port=1993,
                llm_base_url="http://192.168.1.50:11434/v1",
                auth_mode="local_single_user",
            )
            cfg = root / "config"
            dotenv_text = (root / ".env").read_text(encoding="utf-8")
            for tok_key in (
                "DOKIMASIA_EGRESS_TOKEN_WORKER",
                "DOKIMASIA_EGRESS_TOKEN_OPS",
                "DOKIMASIA_EGRESS_TOKEN_WATCHDOG",
                "DOKIMASIA_EGRESS_TOKEN_ADMIN",
            ):
                self.assertIn(f"{tok_key}=", dotenv_text)

            allow_path = cfg / ".egress-allowlist.json"
            self.assertTrue(allow_path.is_file())
            self.assertEqual(allow_path.stat().st_mode & 0o777, 0o644)
            allow = json.loads(allow_path.read_text(encoding="utf-8"))
            worker_map = {(e["host"], e["port"]): e["allow_private"] for e in allow["roles"]["worker"]}
            ops_map = {(e["host"], e["port"]): e["allow_private"] for e in allow["roles"]["ops"]}
            admin_map = {(e["host"], e["port"]): e["allow_private"] for e in allow["roles"]["admin"]}

            # Worker has LAN IMAP + LAN Ollama (allow_private=True) + fixed public crt.sh (allow_private=False)
            self.assertIs(worker_map[("mail.lan.local", 1993)], True)
            self.assertIs(worker_map[("192.168.1.50", 11434)], True)
            self.assertIs(worker_map[("crt.sh", 443)], False)
            self.assertIs(worker_map[("data.iana.org", 443)], False)
            # Ops has ZERO IMAP and has LAN Ollama (for ops LLM/embedding jobs)
            self.assertNotIn(("mail.lan.local", 1993), ops_map)
            self.assertIn(("192.168.1.50", 11434), ops_map)
            # Admin has OCI registries (strictly public) and ZERO IMAP/Ollama
            self.assertIs(admin_map[("ghcr.io", 443)], False)
            self.assertNotIn(("mail.lan.local", 1993), admin_map)

            # validate_rendered blocks cross-role egress token leaks and egress-proxy secrets/ports
            base_rendered = {
                "services": {
                    "egress-proxy": {
                        "read_only": True,
                        "environment": {
                            "DOKIMASIA_EGRESS_TOKEN_WORKER": "w",
                            "DOKIMASIA_EGRESS_TOKEN_OPS": "o",
                        },
                        "volumes": [],
                    },
                    "ops": {
                        "environment": {"DOKIMASIA_OPS_PGUSER": "dokimasia_ops"},
                        "volumes": [],
                    },
                }
            }
            service_env.validate_rendered(cfg, base_rendered)

            bad_tok = json.loads(json.dumps(base_rendered))
            bad_tok["services"]["ops"]["environment"]["DOKIMASIA_EGRESS_TOKEN_WORKER"] = "leaked"
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg, bad_tok)

            bad_proxy_port = json.loads(json.dumps(base_rendered))
            bad_proxy_port["services"]["egress-proxy"]["ports"] = [{"published": "3128"}]
            with self.assertRaises(ValueError):
                service_env.validate_rendered(cfg, bad_proxy_port)

    def test_path_a_per_client_auth_lan_allowlist_vs_block_and_dns_rebinding(self):
        echo_srv = _EchoTCPServer(("127.0.0.1", 0), _EchoHandler)
        echo_port = echo_srv.server_address[1]
        threading.Thread(target=echo_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (echo_srv.shutdown(), echo_srv.server_close()))

        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SimpleHTTPHandler)
        http_port = http_srv.server_address[1]
        threading.Thread(target=http_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (http_srv.shutdown(), http_srv.server_close()))

        # Policy: worker gets configured LAN IMAP (echo_port) & LAN Ollama (http_port) + fixed public api.openai.com:443
        policy = egress_proxy.EgressPolicy(role_entries={
            "worker": {
                ("lan-imap.local", echo_port): egress_proxy.AllowEntry("lan-imap.local", echo_port, allow_private=True),
                ("lan-ollama.local", http_port): egress_proxy.AllowEntry("lan-ollama.local", http_port, allow_private=True),
                ("api.openai.com", 443): egress_proxy.AllowEntry("api.openai.com", 443, allow_private=False),
                ("meta-trick.local", echo_port): egress_proxy.AllowEntry("meta-trick.local", echo_port, allow_private=True),
            },
            "ops": {
                ("notify.example.org", 443): egress_proxy.AllowEntry("notify.example.org", 443, allow_private=False),
            },
            "watchdog": {},
            "admin": {
                ("ghcr.io", 443): egress_proxy.AllowEntry("ghcr.io", 443, allow_private=False),
            },
        })

        def fake_resolver(host, port, *_args, **_kwargs):
            mapping = {
                "lan-imap.local": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
                "lan-ollama.local": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
                # Simulate DNS rebinding of fixed public host api.openai.com -> private/loopback/IPv6-mapped
                "api.openai.com": [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:127.0.0.1", port))],
                # Cloud metadata IP must ALWAYS be blocked even with allow_private=True
                "meta-trick.local": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", port))],
            }
            if host in mapping:
                return mapping[host]
            raise OSError("nxdomain")

        tokens = {"worker": "tok-worker", "ops": "tok-ops", "watchdog": "tok-wd", "admin": "tok-admin"}
        svc = egress_proxy.EgressProxyService(
            policy=policy,
            role_tokens=tokens,
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            require_auth=True,
            allow_loopback=True,
            resolver=fake_resolver,
            connect_idle_timeout=5.0,
        )
        svc.start()
        self.addCleanup(svc.stop)

        w_port = svc.bound_ports["worker"]
        o_port = svc.bound_ports["ops"]

        # 1. Missing or wrong/cross-role token -> 407
        code, s = _raw_connect(w_port, f"lan-imap.local:{echo_port}")
        s.close()
        self.assertEqual(code, 407)
        code, s = _raw_connect(w_port, f"lan-imap.local:{echo_port}", _basic_auth("ops", "tok-ops"))
        s.close()
        self.assertEqual(code, 407)

        # 2. Unallowlisted host (wildcard CONNECT or Traefik/SSH LAN host) -> 403
        for blocked in ("192.168.1.1:22", "traefik.lan:443", "evil.example.org:443"):
            code, s = _raw_connect(w_port, blocked, _basic_auth("worker", "tok-worker"))
            s.close()
            self.assertEqual(code, 403, f"expected 403 for {blocked}")

        # 3. Ops listener CANNOT connect to worker's IMAP host -> 403
        code, s = _raw_connect(o_port, f"lan-imap.local:{echo_port}", _basic_auth("ops", "tok-ops"))
        s.close()
        self.assertEqual(code, 403)

        # 4. Configured LAN IMAP host succeeds via authenticated CONNECT & relays bytes
        code, s = _raw_connect(w_port, f"lan-imap.local:{echo_port}", _basic_auth("worker", "tok-worker"))
        try:
            self.assertEqual(code, 200)
            s.sendall(b"PING")
            self.assertEqual(s.recv(64), b"ECHO:PING")
        finally:
            s.close()

        # 5. Configured LAN Ollama plain HTTP endpoint works through proxy via urllib ProxyHandler
        proxy_url = f"http://worker:tok-worker@127.0.0.1:{w_port}"
        opener = build_opener(ProxyHandler({"http": proxy_url}))
        req = Request(f"http://lan-ollama.local:{http_port}/v1/chat", data=b'{"m":"x"}', method="POST",
                      headers={"Content-Type": "application/json"})
        with opener.open(req, timeout=5) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["path"], "/v1/chat")
            self.assertEqual(payload["len"], 9)

        # 6. Fixed public host DNS-rebound to ::ffff:127.0.0.1 -> 403
        code, s = _raw_connect(w_port, "api.openai.com:443", _basic_auth("worker", "tok-worker"))
        s.close()
        self.assertEqual(code, 403)

        # 7. Cloud metadata 169.254.169.254 ALWAYS blocked even with allow_private=True -> 403
        code, s = _raw_connect(w_port, f"meta-trick.local:{echo_port}", _basic_auth("worker", "tok-worker"))
        s.close()
        self.assertEqual(code, 403)

        # 8. IMAP CONNECT helper honors DOKIMASIA_IMAP_PROXY
        sock = imap_client._open_imap_via_connect_proxy(proxy_url, "lan-imap.local", echo_port, 5.0)
        try:
            sock.sendall(b"IMAP-HELLO")
            self.assertEqual(sock.recv(64), b"ECHO:IMAP-HELLO")
        finally:
            sock.close()

    def test_upstream_proxy_chaining_and_lan_bypass(self):
        ext_echo = _EchoTCPServer(("127.0.0.1", 0), _EchoHandler)
        ext_port = ext_echo.server_address[1]
        threading.Thread(target=ext_echo.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (ext_echo.shutdown(), ext_echo.server_close()))

        lan_echo = _EchoTCPServer(("127.0.0.1", 0), _EchoHandler)
        lan_port = lan_echo.server_address[1]
        threading.Thread(target=lan_echo.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (lan_echo.shutdown(), lan_echo.server_close()))

        up_proxy = _UpstreamConnectProxy(("127.0.0.1", 0), ext_port, required_auth=_basic_auth("corp", "pass"))
        up_port = up_proxy.server_address[1]
        threading.Thread(target=up_proxy.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (up_proxy.shutdown(), up_proxy.server_close()))

        policy = egress_proxy.EgressPolicy(role_entries={
            "worker": {
                ("api.openai.com", 443): egress_proxy.AllowEntry("api.openai.com", 443, allow_private=False),
                ("lan-ollama.local", lan_port): egress_proxy.AllowEntry("lan-ollama.local", lan_port, allow_private=True),
            },
            "ops": {}, "watchdog": {}, "admin": {},
        })

        def lan_resolver(host, port, *_a, **_kw):
            if host == "lan-ollama.local":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
            raise OSError("unexpected local DNS for external host")

        svc = egress_proxy.EgressProxyService(
            policy=policy,
            role_tokens={"worker": "w-tok", "ops": "o", "watchdog": "wd", "admin": "a"},
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            allow_loopback=True,
            upstream_proxy_url=f"http://corp:pass@127.0.0.1:{up_port}",
            resolver=lan_resolver,
            connect_idle_timeout=5.0,
        )
        svc.start()
        self.addCleanup(svc.stop)

        # External target chains via DOKIMASIA_UPSTREAM_PROXY
        code, s = _raw_connect(svc.bound_ports["worker"], "api.openai.com:443", _basic_auth("worker", "w-tok"))
        try:
            self.assertEqual(code, 200)
            s.sendall(b"EXT")
            self.assertEqual(s.recv(64), b"ECHO:EXT")
        finally:
            s.close()
        self.assertEqual(up_proxy.seen_targets, ["api.openai.com:443"])

        # Configured LAN target bypasses DOKIMASIA_UPSTREAM_PROXY directly!
        code, s = _raw_connect(svc.bound_ports["worker"], f"lan-ollama.local:{lan_port}", _basic_auth("worker", "w-tok"))
        try:
            self.assertEqual(code, 200)
            s.sendall(b"LAN")
            self.assertEqual(s.recv(64), b"ECHO:LAN")
        finally:
            s.close()
        self.assertEqual(up_proxy.seen_targets, ["api.openai.com:443"])

    def test_path_b_get_only_broker_redirects_ipv6_rebinding_rate_limit_and_client_wiring(self):
        # DNS stub with public IPv4/IPv6 + rebinding / ULA / IPv4-mapped traps
        dns_map = {
            "vendor.nl": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
            "www.vendor.nl": [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1:248:1893:25c8:1946", 443))],
            "rebind-ula.nl": [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("fd12:3456:789a::1", 443))],
            "rebind-mapped.nl": [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::ffff:10.0.0.1", 443))],
            "mixed-dns.nl": [
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
                (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.9", 443)),
            ],
            "rdap.org": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443))],
            "rdap.sidn.nl": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.36", 443))],
        }

        def fake_resolver(host, port, *_a, **_kw):
            if host in dns_map:
                return dns_map[host]
            raise OSError("nxdomain")

        def fake_https(pinned_ip, host, path, _timeout, _headers):
            if host == "vendor.nl" and path == "/contact":
                return 302, {"location": "https://www.vendor.nl/over-ons"}, b""
            if host == "www.vendor.nl" and path == "/over-ons":
                return 200, {"content-type": "text/html; charset=utf-8"}, b"<html><body>IBAN XX00TEST0000000001</body></html>"
            if host == "vendor.nl" and path == "/about":
                # Cross-domain redirect must be blocked!
                return 302, {"location": "https://evil-other.org/about"}, b""
            if host == "vendor.nl" and path == "/factuur":
                return 200, {"content-type": "text/plain"}, b"X" * (egress_proxy._MAX_WEBSITE_BYTES + 10)
            if host == "rdap.org" and path == "/domain/vendor.nl":
                return 302, {"location": "https://rdap.sidn.nl/domain/vendor.nl"}, b""
            if host == "rdap.sidn.nl" and path == "/domain/vendor.nl":
                body = json.dumps({"events": [{"eventAction": "registration", "eventDate": "2018-01-01T00:00:00Z"}]}).encode()
                return 200, {"content-type": "application/rdap+json"}, body
            return 404, {}, b""

        svc = egress_proxy.EgressProxyService(
            policy=egress_proxy.EgressPolicy(role_entries={r: {} for r in egress_proxy.ROLES}),
            role_tokens={"worker": "w-secret", "ops": "o-secret", "watchdog": "wd", "admin": "a"},
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            resolver=fake_resolver,
            path_b_https_fetch=fake_https,
            fetch_hourly_limit=10,
        )
        svc.start()
        self.addCleanup(svc.stop)

        w_url = f"http://127.0.0.1:{svc.bound_ports['worker']}/fetch/public-get"
        o_url = f"http://127.0.0.1:{svc.bound_ports['ops']}/fetch/public-get"
        opener = build_opener(ProxyHandler({}))

        def post_broker(url, body, token="w-secret"):
            hdrs = {"Content-Type": "application/json"}
            if token:
                hdrs["X-Dokimasia-Egress-Token"] = token
            req = Request(url, data=json.dumps(body).encode("utf-8"), headers=hdrs, method="POST")
            with opener.open(req, timeout=5) as resp:
                return json.loads(resp.read().decode("utf-8"))

        # 1. Path B rejected on ops listener -> 403
        with self.assertRaises(HTTPError) as ctx:
            post_broker(o_url, {"purpose": "rdap", "url": "https://rdap.org/domain/vendor.nl"}, token="o-secret")
        self.assertEqual(ctx.exception.code, 403)

        # 2. Missing auth on worker Path B -> 407
        with self.assertRaises(HTTPError) as ctx:
            post_broker(w_url, {"purpose": "rdap", "url": "https://rdap.org/domain/vendor.nl"}, token="")
        self.assertEqual(ctx.exception.code, 407)

        # 3. Valid sender_website same-registrable-domain redirect onto public IPv6 succeeds via web_verify.py!
        with mock.patch.dict(os.environ, {
            "DOKIMASIA_EGRESS_FETCH_URL": w_url,
            "DOKIMASIA_EGRESS_FETCH_TOKEN": "w-secret",
            "DOKIMASIA_MAILBOX_LABEL": "primary",
        }):
            page = web_verify.fetch_canonical_domain_page("https://vendor.nl/contact", expected_reg_domain="vendor.nl")
            self.assertTrue(page["ok"], page)
            self.assertIn("XX00TEST0000000001", page["text"])
            self.assertEqual(page["url"], "https://www.vendor.nl/over-ons")

            # Cross-domain redirect blocked
            bad_redir = web_verify.fetch_canonical_domain_page("https://vendor.nl/about", expected_reg_domain="vendor.nl")
            self.assertFalse(bad_redir["ok"])
            self.assertEqual(bad_redir["reason"], "unsafe_redirect")

            # Oversize response blocked
            too_big = web_verify.fetch_canonical_domain_page("https://vendor.nl/factuur", expected_reg_domain="vendor.nl")
            self.assertFalse(too_big["ok"])

            # Valid RDAP 1-hop redirect succeeds via rdap.py!
            rdap_res = rdap.fetch_domain_age("vendor.nl")
            self.assertEqual(rdap_res["status"], "ok")
            self.assertEqual(rdap_res["created_at"], "2018-01-01T00:00:00+00:00")

        # 4. Non-canonical path, query string, IPv6 ULA, IPv4-mapped, and mixed public/private DNS ALL blocked!
        for bad_req, expected_reason in (
            ({"purpose": "sender_website", "url": "https://vendor.nl/admin"}, "non_canonical_path"),
            ({"purpose": "sender_website", "url": "https://vendor.nl/contact?x=1"}, "query_string_forbidden"),
            ({"purpose": "sender_website", "url": "https://127.0.0.1/contact"}, "ip_literal_forbidden"),
            ({"purpose": "sender_website", "url": "https://rebind-ula.nl/contact"}, "private_ip_blocked"),
            ({"purpose": "sender_website", "url": "https://rebind-mapped.nl/contact"}, "private_ip_blocked"),
            ({"purpose": "sender_website", "url": "https://mixed-dns.nl/contact"}, "private_ip_blocked"),
        ):
            r = post_broker(w_url, {**bad_req, "mailbox": "sec-test"})
            self.assertFalse(r["ok"], f"expected failure for {bad_req}")
            self.assertEqual(r["reason"], expected_reason)

        # 5. Per-mailbox rate limit triggers after hourly cap
        rl_limiter = egress_proxy._FetchRateLimiter(hourly_limit=2, daily_limit=10)
        self.assertTrue(rl_limiter.allow("mb-a", now=100.0))
        self.assertTrue(rl_limiter.allow("mb-a", now=101.0))
        self.assertFalse(rl_limiter.allow("mb-a", now=102.0))
        self.assertTrue(rl_limiter.allow("mb-b", now=102.0))

    def test_investigation_uses_forwarder_and_distinguishes_negative_from_unavailable(self):
        from dokimasia import flag_investigation

        seen = []

        def upstream(query, *args, **kwargs):
            ok, _, domain, qtype = egress_proxy.validate_dns_query(query)
            seen.append((ok, domain, qtype))
            rcode = {"absent.nl": 3, "unavailable.nl": 2}.get(domain, 0)
            answer = b""
            if not rcode:
                ip = socket.inet_aton("192.0.2.1")
                if domain == "malformed.nl":
                    ip = ip[:-1]
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, len(ip)) + ip
            return query[:2] + struct.pack("!HHHHH", 0x8180 | rcode, 1, bool(answer), 0, 0) + query[12:] + answer

        fwd = egress_proxy.BoundedDNSForwarder(
            bind_host="127.0.0.1", port=0, upstreams=[("127.0.0.1", 53)],
        )
        fwd.start()
        self.addCleanup(fwd.stop)
        cases = {"vendor.nl": True, "absent.nl": False, "unavailable.nl": None, "malformed.nl": None}
        with (
            mock.patch.dict(os.environ, {"DOKIMASIA_DNS_SERVERS": f"127.0.0.1:{fwd.udp_port}"}),
            mock.patch.object(egress_proxy, "_forward_dns_udp", side_effect=upstream),
            mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("unexpected system lookup")),
        ):
            for domain, expected in cases.items():
                self.assertIs(flag_investigation.dns_address(domain), expected)
            self.assertIsNone(flag_investigation.dns_address("localhost"))
        self.assertEqual(seen, [(True, domain, 1) for domain in cases])

    def test_bounded_dns_forwarder_udp_tcp_tc_fallback_and_refusals(self):
        # Synthetic upstream UDP + TCP DNS server returning TC=1 on UDP for "bigspf.example" and full TXT on TCP
        class _MockUpUDP(socketserver.UDPServer):
            allow_reuse_address = True

        class _MockUpUDPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                ok, _, qname, _ = egress_proxy.validate_dns_query(data)
                if not ok:
                    return
                if qname == "bigspf.example":
                    sock.sendto(_build_dns_txt_reply(data, "", tc=True), self.client_address)
                else:
                    sock.sendto(_build_dns_txt_reply(data, "v=spf1 include:_spf.example -all"), self.client_address)

        class _MockUpTCP(socketserver.TCPServer):
            allow_reuse_address = True

        class _MockUpTCPHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                hdr = self.request.recv(2)
                ln = struct.unpack("!H", hdr)[0]
                q = self.request.recv(ln)
                resp = _build_dns_txt_reply(q, "v=spf1 ip4:198.51.100.0/24 -all")
                self.request.sendall(struct.pack("!H", len(resp)) + resp)

        up_udp = _MockUpUDP(("127.0.0.1", 0), _MockUpUDPHandler)
        up_port = up_udp.server_address[1]
        up_tcp = _MockUpTCP(("127.0.0.1", up_port), _MockUpTCPHandler)
        threading.Thread(target=up_udp.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        threading.Thread(target=up_tcp.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (up_udp.shutdown(), up_udp.server_close(), up_tcp.shutdown(), up_tcp.server_close()))

        fwd = egress_proxy.BoundedDNSForwarder(
            bind_host="127.0.0.1",
            port=0,
            upstreams=[("127.0.0.1", up_port)],
            rate_limit_per_min=20,
        )
        fwd.start()
        self.addCleanup(fwd.stop)

        # 1. Normal TXT query via passive_intel + DOKIMASIA_DNS_SERVERS succeeds
        with mock.patch.dict(os.environ, {"DOKIMASIA_DNS_SERVERS": f"127.0.0.1:{fwd.udp_port}"}):
            recs = passive_intel._udp_dns_query("normal.example", "TXT")
            self.assertEqual(recs, ["v=spf1 include:_spf.example -all"])

            # 2. Truncated UDP response (TC=1) triggers automatic TCP fallback inside forwarder!
            big_recs = passive_intel._udp_dns_query("bigspf.example", "TXT")
            self.assertEqual(big_recs, ["v=spf1 ip4:198.51.100.0/24 -all"])

        # 3. Direct TCP query to forwarder succeeds
        q_tcp = _build_dns_packet("bigspf.example", 16, txid=0x5678)
        r_tcp = egress_proxy._forward_dns_tcp(q_tcp, ("127.0.0.1", fwd.tcp_port))
        self.assertEqual(passive_intel._parse_dns_response(r_tcp, 0x5678, 16), ["v=spf1 ip4:198.51.100.0/24 -all"])

        # 4. Forbidden QTYPEs (ANY=255, AXFR=252, IXFR=251, NULL=10), non-zero OPCODE, QDCOUNT=2 -> REFUSED (RCODE=5)
        for bad_q in (
            _build_dns_packet("x.example", 255),
            _build_dns_packet("x.example", 252),
            _build_dns_packet("x.example", 251),
            _build_dns_packet("x.example", 10),
            _build_dns_packet("x.example", 1, opcode=2),
            _build_dns_packet("x.example", 1, qdcount=2),
            _build_dns_packet("x.example", 1, qclass=3),
            _build_dns_packet(".".join(["a" * 50] * 6), 1),  # >253 chars
        ):
            resp = egress_proxy._forward_dns_udp(bad_q, ("127.0.0.1", fwd.udp_port))
            rcode = struct.unpack("!H", resp[2:4])[0] & 0x0F
            self.assertEqual(rcode, 5, f"expected REFUSED (5), got rcode={rcode}")

        # 5. Rate limit exhaustion returns REFUSED (RCODE=5)
        rl_fwd = egress_proxy.BoundedDNSForwarder(
            bind_host="127.0.0.1", port=0, upstreams=[("127.0.0.1", up_port)], rate_limit_per_min=1,
        )
        ok_q = _build_dns_packet("normal.example", 16, txid=0x2222)
        r1 = rl_fwd.handle_packet(ok_q, "10.0.0.5")
        r2 = rl_fwd.handle_packet(ok_q, "10.0.0.5")
        self.assertEqual(struct.unpack("!H", r1[2:4])[0] & 0x0F, 0)
        self.assertEqual(struct.unpack("!H", r2[2:4])[0] & 0x0F, 5)

    def test_blocker1_loopback_and_6to4_private_rejected_by_default(self):
        # Loopback is rejected by default even when allow_private=True
        self.assertFalse(egress_proxy.is_allowed_ip("127.0.0.1", allow_private=True))
        self.assertFalse(egress_proxy.is_allowed_ip("::1", allow_private=True))
        self.assertFalse(egress_proxy.is_allowed_ip("::ffff:127.0.0.1", allow_private=True))
        self.assertTrue(egress_proxy.is_allowed_ip("127.0.0.1", allow_private=True, allow_loopback=True))
        # 6to4 encoding RFC1918 10.0.0.1 must be rejected for strictly public destinations
        self.assertFalse(egress_proxy.is_allowed_ip("2002:0a00:0001::1", allow_private=False))
        self.assertFalse(egress_proxy.is_strictly_public_ip("2002:0a00:0001::1"))

        policy = egress_proxy.EgressPolicy(role_entries={
            "worker": {("lan-loop.local", 443): egress_proxy.AllowEntry("lan-loop.local", 443, allow_private=True)},
            "ops": {}, "watchdog": {}, "admin": {},
        })
        svc = egress_proxy.EgressProxyService(
            policy=policy,
            role_tokens={"worker": "tok", "ops": "o", "watchdog": "wd", "admin": "a"},
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            resolver=lambda host, port, *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))],
        )
        svc.start()
        self.addCleanup(svc.stop)
        code, s = _raw_connect(svc.bound_ports["worker"], "lan-loop.local:443", _basic_auth("worker", "tok"))
        s.close()
        self.assertEqual(code, 403)

    def test_blocker2_rdap_strict_origin_and_redirect_path_pinning(self):
        dns_map = {
            "rdap.org": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443))],
            "evil-rdap.example.com": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.37", 443))],
            "rdap.sidn.nl": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.36", 443))],
        }

        def fake_https(_ip, host, path, _t, _h):
            if host == "rdap.org" and path == "/domain/cross.nl":
                return 302, {"location": "https://rdap.sidn.nl/domain/other.nl"}, b""
            if host == "rdap.org" and path == "/domain/badpath.nl":
                return 302, {"location": "https://rdap.sidn.nl/admin"}, b""
            return 404, {}, b""

        # Hop 0 must be rdap.org strictly
        res_non_bootstrap = egress_proxy.execute_public_get_fetch(
            {"purpose": "rdap", "url": "https://evil-rdap.example.com/domain/vendor.nl"},
            resolver=lambda h, p, *_a, **_k: dns_map[h],
            https_fetch=fake_https,
        )
        self.assertFalse(res_non_bootstrap["ok"])
        self.assertEqual(res_non_bootstrap["reason"], "rdap_host_not_allowed")

        # Redirect changing requested domain must be rejected
        res_cross_dom = egress_proxy.execute_public_get_fetch(
            {"purpose": "rdap", "url": "https://rdap.org/domain/cross.nl"},
            resolver=lambda h, p, *_a, **_k: dns_map[h],
            https_fetch=fake_https,
        )
        self.assertFalse(res_cross_dom["ok"])
        self.assertEqual(res_cross_dom["reason"], "unsafe_redirect")

        # Redirect to non-/domain/<domain> path must be rejected
        res_bad_path = egress_proxy.execute_public_get_fetch(
            {"purpose": "rdap", "url": "https://rdap.org/domain/badpath.nl"},
            resolver=lambda h, p, *_a, **_k: dns_map[h],
            https_fetch=fake_https,
        )
        self.assertFalse(res_bad_path["ok"])
        self.assertEqual(res_bad_path["reason"], "unsafe_redirect")

    def test_blocker3_plain_http_sanitization_and_smuggling_rejection(self):
        http_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _SimpleHTTPHandler)
        http_port = http_srv.server_address[1]
        threading.Thread(target=http_srv.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (http_srv.shutdown(), http_srv.server_close()))

        policy = egress_proxy.EgressPolicy(role_entries={
            "worker": {("lan-ollama.local", http_port): egress_proxy.AllowEntry("lan-ollama.local", http_port, allow_private=True)},
            "ops": {}, "watchdog": {}, "admin": {},
        })
        svc = egress_proxy.EgressProxyService(
            policy=policy,
            role_tokens={"worker": "w-tok", "ops": "o", "watchdog": "wd", "admin": "a"},
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            allow_loopback=True,
            resolver=lambda h, p, *_a, **_k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", p))],
        )
        svc.start()
        self.addCleanup(svc.stop)
        w_port = svc.bound_ports["worker"]

        # 1. Spoofed Host + X-Dokimasia-Egress-Token + Connection-listed hop header must be canonicalized/stripped
        with socket.create_connection(("127.0.0.1", w_port), timeout=5.0) as s:
            body = b'{"ok":1}'
            raw = (
                f"POST http://lan-ollama.local:{http_port}/v1/chat HTTP/1.1\r\n"
                f"Host: evil-spoof.local:9999\r\n"
                f"Proxy-Authorization: {_basic_auth('worker', 'w-tok')}\r\n"
                f"X-Dokimasia-Egress-Token: secret-leak\r\n"
                f"Connection: close, X-Secret-Hop\r\n"
                f"X-Secret-Hop: must-not-forward\r\n"
                f"Content-Length: {len(body)}\r\n"
                f"\r\n"
            ).encode("ascii") + body
            s.sendall(raw)
            chunks = []
            while True:
                d = s.recv(4096)
                if not d:
                    break
                chunks.append(d)
        raw_resp = b"".join(chunks)
        head, resp_body = raw_resp.split(b"\r\n\r\n", 1)
        self.assertIn(b"200 ", head.split(b"\r\n", 1)[0])
        parsed = json.loads(resp_body.decode("utf-8"))
        self.assertEqual(parsed["host"], f"lan-ollama.local:{http_port}")
        self.assertFalse(parsed["has_egress_token"])
        self.assertFalse(parsed["has_secret_hop"])

        # 2. Duplicate Content-Length smuggling attempt must be rejected with 400
        with socket.create_connection(("127.0.0.1", w_port), timeout=5.0) as s:
            raw_bad = (
                f"POST http://lan-ollama.local:{http_port}/v1/chat HTTP/1.1\r\n"
                f"Host: lan-ollama.local:{http_port}\r\n"
                f"Proxy-Authorization: {_basic_auth('worker', 'w-tok')}\r\n"
                f"Content-Length: 4\r\n"
                f"Content-Length: 8\r\n"
                f"\r\n"
                f"test"
            ).encode("ascii")
            s.sendall(raw_bad)
            first_line = s.recv(1024).split(b"\r\n", 1)[0]
        self.assertIn(b"400 ", first_line)

    def test_blocker4_auto_update_proxy_env_opener(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://admin:tok@egress-proxy:3131"}, clear=False):
            _opener, using_proxy = auto_update._http_opener_for_env()
            self.assertTrue(using_proxy)
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "", "https_proxy": "", "HTTP_PROXY": "", "http_proxy": ""}, clear=False):
            _opener, using_proxy = auto_update._http_opener_for_env()
            self.assertFalse(using_proxy)

    def test_blocker5_allowlist_covers_vt_deepinfra_and_matrix_homeserver(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            init_cli.initialize_workspace(root, auth_mode="local_single_user")
            cfg = root / "config"
            env_map = {"DOKIMASIA_MATRIX_HOMESERVER": "https://matrix.example.org"}
            allow = service_env.build_egress_allowlist(cfg, env_map=env_map)
            worker_hosts = {(e["host"], e["port"]) for e in allow["roles"]["worker"]}
            ops_hosts = {(e["host"], e["port"]) for e in allow["roles"]["ops"]}
            wd_hosts = {(e["host"], e["port"]) for e in allow["roles"]["watchdog"]}
            self.assertIn(("www.virustotal.com", 443), worker_hosts)
            self.assertIn(("api.deepinfra.com", 443), worker_hosts)
            self.assertIn(("api.deepinfra.com", 443), ops_hosts)
            self.assertIn(("matrix.example.org", 443), ops_hosts)
            self.assertIn(("matrix.example.org", 443), wd_hosts)

    def test_blocker6_rate_limiter_known_mailboxes_and_global_cap(self):
        rl = egress_proxy._FetchRateLimiter(
            hourly_limit=2,
            daily_limit=10,
            global_hourly_limit=3,
            global_daily_limit=10,
            known_mailboxes=frozenset({"primary"}),
        )
        # Arbitrary unknown mailbox names collapse into the single "_unknown" bucket
        self.assertTrue(rl.allow("attacker-1", now=100.0))
        self.assertTrue(rl.allow("attacker-2", now=101.0))
        self.assertFalse(rl.allow("attacker-3", now=102.0))
        # Known mailbox still gets 1 slot until global_hourly_limit=3 is reached
        self.assertTrue(rl.allow("primary", now=103.0))
        self.assertFalse(rl.allow("primary", now=104.0))

    def test_dns_forwarder_rejects_mismatched_txid(self):
        class _BadTxidUDP(socketserver.UDPServer):
            allow_reuse_address = True

        class _BadTxidHandler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                data, sock = self.request
                good = _build_dns_txt_reply(data, "v=spf1 -all")
                spoofed = b"\x99\x99" + good[2:]
                sock.sendto(spoofed, self.client_address)

        up = _BadTxidUDP(("127.0.0.1", 0), _BadTxidHandler)
        up_port = up.server_address[1]
        threading.Thread(target=up.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True).start()
        self.addCleanup(lambda: (up.shutdown(), up.server_close()))

        fwd = egress_proxy.BoundedDNSForwarder(bind_host="127.0.0.1", port=0, upstreams=[("127.0.0.1", up_port)])
        q = _build_dns_packet("normal.example", 16, txid=0x1111)
        resp = fwd.handle_packet(q, "10.0.0.9")
        self.assertEqual(struct.unpack("!H", resp[2:4])[0] & 0x0F, 2)  # SERVFAIL

    def test_rdap_broker_direct_404_maps_to_unsupported_tld(self):
        dns_map = {"rdap.org": [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443))]}

        def fake_https(_ip, host, path, _t, _h):
            if host == "rdap.org" and path == "/domain/example.de":
                return 404, {"content-type": "application/json"}, b'{"errorCode":404}'
            return 500, {}, b""

        svc = egress_proxy.EgressProxyService(
            policy=egress_proxy.EgressPolicy(role_entries={r: {} for r in egress_proxy.ROLES}),
            role_tokens={"worker": "w-secret", "ops": "o", "watchdog": "wd", "admin": "a"},
            bind_host="127.0.0.1",
            role_ports={r: 0 for r in egress_proxy.ROLES},
            dns_port=None,
            resolver=lambda h, p, *_a, **_k: dns_map[h],
            path_b_https_fetch=fake_https,
        )
        svc.start()
        self.addCleanup(svc.stop)
        w_url = f"http://127.0.0.1:{svc.bound_ports['worker']}/fetch/public-get"

        with mock.patch.dict(os.environ, {
            "DOKIMASIA_EGRESS_FETCH_URL": w_url,
            "DOKIMASIA_EGRESS_FETCH_TOKEN": "w-secret",
            "DOKIMASIA_MAILBOX_LABEL": "primary",
        }):
            # Simulate fallback to rdap.org (bootstrap=None -> _load_iana_bootstrap returns None)
            with mock.patch.object(rdap, "_load_iana_bootstrap", return_value=None):
                res = rdap.fetch_domain_age("example.de")
        self.assertEqual(res["status"], "unavailable")
        self.assertEqual(res.get("reason"), "unsupported_tld")


if __name__ == "__main__":
    unittest.main()
