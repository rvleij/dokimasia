"""Phase 3 tests: multi-mode portal authentication (forward_auth, tailscale, basic_session, local_single_user, disabled)."""
from __future__ import annotations

from datetime import datetime, timezone
from email.message import Message
import hashlib
import http.client
import json
import os
import pathlib
import ssl
import tempfile
import threading
import unittest
from unittest.mock import MagicMock, patch
import urllib.parse

from dokimasia import card_server, decision_access, decision_csrf, decision_read, instance
from dokimasia.decision_access import (
    DecisionAccess,
    ForwardAuthProvider,
    Permission,
    RateLimitError,
    SessionAuthProvider,
    SingleUserLocalProvider,
    TailscaleProvider,
    hash_password,
    verify_password,
)


def _extract_set_cookie(headers, name: str) -> str:
    for key, val in headers:
        if key.lower() == "set-cookie":
            first = val.split(";", 1)[0]
            ck, _, cv = first.partition("=")
            if ck.strip() == name:
                return cv
    return ""


class PortalAuthTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = pathlib.Path(self.tmp.name)
        self.secrets_file = self.root / "secrets.env"
        self.secrets_file.write_text(
            "DOKIMASIA_CARD_SECRET=0123456789abcdef0123456789abcdef\n",
            encoding="utf-8",
        )

    def _write_instance(self, portal_toml: str, *, public_url: str = "https://guard.example.org") -> pathlib.Path:
        path = self.root / f"inst_{abs(hash((portal_toml, public_url)))}.toml"
        path.write_text(
            f"""
[instance]
name = "Acme Dokimasia"
timezone = "UTC"
public_url = "{public_url}"
secrets_file = "{self.secrets_file}"

[mailboxes.alice]
address = "alice@example.org"
alert_recipient = "alice"
role = "operator"

[mailboxes.bob]
address = "bob@example.org"
alert_recipient = "bob"
role = "member"

{portal_toml}
""",
            encoding="utf-8",
        )
        return path

    def test_scrypt_password_hashing_and_inline_password_hash_rejected(self):
        encoded = hash_password("correct-horse-battery-staple", n=1024)
        self.assertTrue(encoded.startswith("scrypt:1024:8:1:"))
        self.assertNotIn("$", encoded)
        self.assertTrue(verify_password("correct-horse-battery-staple", encoded))
        self.assertFalse(verify_password("wrong-password", encoded))
        self.assertFalse(verify_password("", encoded))
        self.assertFalse(verify_password("x", "plaintext-not-scrypt"))
        self.assertFalse(verify_password("x", "scrypt:999:8:1:00:00"))  # n not power of 2 / out of bounds
        self.assertFalse(verify_password("x", "scrypt$999$8$1$00$00"))  # legacy invalid n

        # Legacy $-delimited hashes continue to verify (zero schema / .env churn)
        legacy = encoded.replace(":", "$")
        self.assertTrue(legacy.startswith("scrypt$1024$8$1$"))
        self.assertTrue(verify_password("correct-horse-battery-staple", legacy))
        self.assertFalse(verify_password("wrong-password", legacy))

        # Mixed delimiters or Compose-truncated segments are rejected fail-closed
        parts = encoded.split(":")
        self.assertFalse(
            verify_password(
                "correct-horse-battery-staple",
                f"scrypt:{parts[1]}${parts[2]}:{parts[3]}:{parts[4]}:{parts[5]}",
            )
        )
        self.assertFalse(
            verify_password(
                "correct-horse-battery-staple",
                f"scrypt${parts[1]}${parts[2]}${parts[3]}${parts[5]}",
            )
        )

        # Inline password_hash is rejected fail-closed in instance.toml
        bad = self._write_instance(
            f"""
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "basic_session"
[portal.principals.alice]
login = "alice"
password_hash = "{encoded}"
mailboxes = ["alice"]
"""
        )
        with self.assertRaisesRegex(ValueError, "inline secret"):
            instance.load_instance(bad)

    def test_tailscale_provider_loopback_case_folding_and_scope(self):
        inst_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "tailscale"

[portal.principals.alice]
login = "Alice@Example.Org"
mailboxes = ["alice"]

[portal.principals.bob]
login = "bob@example.org"
mailboxes = ["bob"]
"""
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            acl = card_server._configured_decision_access()
            provider = card_server._configured_identity_provider(acl)
            self.assertIsInstance(provider, TailscaleProvider)
            self.assertEqual(acl.issuer, "https://tailscale.local")
            self.assertEqual(acl.provider, "dokimasia-tailscale")

            hdr = Message()
            hdr["Tailscale-User-Login"] = "ALICE@example.org"
            # Non-loopback peer is rejected fail-closed
            self.assertIsNone(provider.authenticate(None, ("192.168.1.50", 44321), hdr))
            # Loopback IPv4 & IPv6 succeed and fold login to lowercase
            principal = provider.authenticate(None, ("127.0.0.1", 44321), hdr)
            self.assertIsNotNone(principal)
            self.assertEqual(principal.subject, "alice@example.org")
            self.assertEqual(acl.mailboxes(principal, Permission.ANSWER_DECISIONS), frozenset({"alice"}))
            self.assertFalse(acl.allows(principal, Permission.READ_DECISIONS, "bob"))

            p_v6 = provider.authenticate(None, ("::1", 44321), hdr)
            self.assertIsNotNone(p_v6)

            # Duplicate Tailscale-User-Login header fails closed
            dup = Message()
            dup["Tailscale-User-Login"] = "alice@example.org"
            dup["Tailscale-User-Login"] = "bob@example.org"
            self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 44321), dup))

            # /login does NOT exist in tailscale mode (404)
            srv = card_server.build_server(
                0, bind="127.0.0.1", store_factory=MagicMock(),
                decision_access=acl, decision_writes=True, identity_provider=provider,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            port = srv.server_address[1]

            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("GET", "/login")
            self.assertEqual(conn.getresponse().status, 404)

            conn.request("GET", "/__p0/scope", headers={"Tailscale-User-Login": "alice@example.org"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertEqual(json.loads(resp.read()), {"logged_in": True, "mailboxes": ["alice"]})
            conn.close()

    def test_basic_session_live_http_login_session_csrf_logout_and_rate_limit(self):
        alice_hash = hash_password("alice-secret-pw", n=1024)
        self.secrets_file.write_text(
            "DOKIMASIA_CARD_SECRET=0123456789abcdef0123456789abcdef\n"
            f"ACME_PW_ALICE={alice_hash}\n",
            encoding="utf-8",
        )
        # Plain HTTP LAN configuration (public_url uses http:// -> non-Secure cookie mode)
        inst_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "basic_session"

[portal.basic_session]
session_ttl_seconds = 3600
max_login_attempts = 2
lockout_window_seconds = 300

[portal.principals.alice]
login = "alice"
password_hash_env = "ACME_PW_ALICE"
mailboxes = ["alice"]
""",
            public_url="",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            acl = card_server._configured_decision_access()
            provider = card_server._configured_identity_provider(acl)
            self.assertIsInstance(provider, SessionAuthProvider)
            self.assertFalse(provider.secure)
            self.assertEqual(provider.cookie_name, "dokimasia-session")

            srv = card_server.build_server(
                0, bind="127.0.0.1", store_factory=MagicMock(),
                decision_access=acl, decision_writes=True, identity_provider=provider,
            )
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
            port = srv.server_address[1]
            origin = f"http://127.0.0.1:{port}"

            def req(method, path, body=None, headers=None):
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    c.request(method, path, body=body, headers=headers or {})
                    r = c.getresponse()
                    return r.status, r.getheaders(), r.read().decode("utf-8", "replace")
                finally:
                    c.close()

            # Unauthenticated GET / redirects to /login; /__p0/scope returns 401
            st, hdrs, _ = req("GET", "/")
            self.assertEqual(st, 303)
            self.assertEqual(dict((k.lower(), v) for k, v in hdrs)["location"], "/login")
            self.assertEqual(req("GET", "/__p0/scope")[0], 401)

            # GET /login issues login CSRF cookie and Referrer-Policy: same-origin (never no-referrer)
            st, hdrs, body = req("GET", "/login")
            self.assertEqual(st, 200)
            login_hdrs = {k.lower(): v for k, v in hdrs}
            self.assertEqual(login_hdrs.get("referrer-policy"), "same-origin")
            self.assertNotEqual(login_hdrs.get("referrer-policy"), "no-referrer")
            login_csrf = _extract_set_cookie(hdrs, "dokimasia-login-csrf")
            self.assertTrue(login_csrf)
            self.assertIn(login_csrf, body)

            form_ok = urllib.parse.urlencode({"username": "alice", "password": "alice-secret-pw", "csrf": login_csrf})
            form_hdrs = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin,
                "Cookie": f"dokimasia-login-csrf={login_csrf}",
            }

            # Cross-origin POST /login is rejected (403) with localized heading (en default)
            st, _, err_body = req("POST", "/login", body=form_ok, headers={**form_hdrs, "Origin": "https://evil.example"})
            self.assertEqual(st, 403)
            self.assertIn("Choice rejected", err_body)
            self.assertNotIn("Keuze geweigerd", err_body)

            # Origin: null or missing Origin on POST /login is rejected (403) even with valid login CSRF
            no_origin_hdrs = {k: v for k, v in form_hdrs.items() if k != "Origin"}
            for bad_orig_hdrs in ({**form_hdrs, "Origin": "null"}, no_origin_hdrs):
                st, _, err_body = req("POST", "/login", body=form_ok, headers=bad_orig_hdrs)
                self.assertEqual(st, 403)
                self.assertIn("Choice rejected", err_body)
                self.assertNotIn("Keuze geweigerd", err_body)

            # Missing/bad login CSRF is rejected (403) with localized heading
            st, _, err_body = req("POST", "/login", body=form_ok, headers={**form_hdrs, "Cookie": ""})
            self.assertEqual(st, 403)
            self.assertIn("Choice rejected", err_body)
            self.assertNotIn("Keuze geweigerd", err_body)

            # Missing secret on GET/POST /login returns localized 503 (en, de, nl)
            with patch.object(card_server.cards, "resolve_secret", side_effect=card_server.cards.CardError("missing")):
                for lang, expected in (
                    ("en", "Temporarily unavailable"),
                    ("de", "Vorübergehend nicht verfügbar"),
                    ("nl", "Tijdelijk niet beschikbaar"),
                ):
                    st_g, _, body_g = req("GET", "/login", headers={"Cookie": f"mg_lang={lang}"})
                    st_p, _, body_p = req(
                        "POST",
                        "/login",
                        body=form_ok,
                        headers={**form_hdrs, "Cookie": f"dokimasia-login-csrf={login_csrf}; mg_lang={lang}"},
                    )
                    self.assertEqual(st_g, 503)
                    self.assertEqual(st_p, 503)
                    self.assertIn(expected, body_g)
                    self.assertIn(expected, body_p)

            # Valid login sets session cookie and redirects to /
            st, hdrs, _ = req("POST", "/login", body=form_ok, headers=form_hdrs)
            self.assertEqual(st, 303)
            session_tok = _extract_set_cookie(hdrs, "dokimasia-session")
            self.assertTrue(session_tok)

            # POST /iban-receipts/1 rejects bad origin and bad CSRF (even with Origin: null) with localized pages
            iban_form = urllib.parse.urlencode({"action": "anchor", "csrf": "bad"})
            for lang, title_exp, origin_exp, csrf_exp in (
                ("en", "Choice rejected", "origin of this request is not allowed", "form security check failed"),
                ("de", "Auswahl abgelehnt", "Herkunft dieser Anfrage ist nicht zulässig", "Sicherheitsprüfung des Formulars ist fehlgeschlagen"),
                ("nl", "Keuze geweigerd", "herkomst van dit verzoek is niet toegestaan", "beveiligingscontrole van het formulier is mislukt"),
            ):
                iban_hdrs = {
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Cookie": f"dokimasia-session={session_tok}; mg_lang={lang}",
                }
                st_o, _, body_o = req("POST", "/iban-receipts/1", body=iban_form, headers={**iban_hdrs, "Origin": "https://evil.example"})
                st_c, _, body_c = req("POST", "/iban-receipts/1", body=iban_form, headers={**iban_hdrs, "Origin": origin})
                st_n, _, body_n = req("POST", "/iban-receipts/1", body=iban_form, headers={**iban_hdrs, "Origin": "null"})
                self.assertEqual(st_o, 403)
                self.assertIn(title_exp, body_o)
                self.assertIn(origin_exp, body_o)
                self.assertEqual(st_c, 403)
                self.assertIn(title_exp, body_c)
                self.assertIn(csrf_exp, body_c)
                self.assertEqual(st_n, 403)
                self.assertIn(title_exp, body_n)
                self.assertIn(origin_exp, body_n)

            # Authenticated GET /__p0/scope and GET / succeed with session cookie
            st, _, body = req("GET", "/__p0/scope", headers={"Cookie": f"dokimasia-session={session_tok}"})
            self.assertEqual(st, 200)
            self.assertEqual(json.loads(body), {"logged_in": True, "mailboxes": ["alice"]})

            fake_stats = {
                "now": datetime(2026, 6, 15, 16, 0, tzinfo=timezone.utc),
                "week": 0, "days": None, "activity": {},
            }
            with patch.object(decision_read, "inbox", return_value=([], [], [], fake_stats)):
                st, _, _ = req("GET", "/", headers={"Cookie": f"dokimasia-session={session_tok}"})
            self.assertEqual(st, 200)

            # Tampered session cookie is rejected (401 on scope)
            bad_tok = session_tok[:-1] + ("0" if session_tok[-1] != "0" else "1")
            self.assertEqual(req("GET", "/__p0/scope", headers={"Cookie": f"dokimasia-session={bad_tok}"})[0], 401)

            # POST /logout rejects cross-origin, Origin: null, and missing Origin (403); clears cookie on same-origin (303)
            self.assertEqual(req("POST", "/logout", headers={"Origin": "https://evil.example"})[0], 403)
            self.assertEqual(req("POST", "/logout", headers={"Origin": "null"})[0], 403)
            self.assertEqual(req("POST", "/logout")[0], 403)
            st, hdrs, _ = req("POST", "/logout", headers={"Origin": origin})
            self.assertEqual(st, 303)
            self.assertTrue(any("dokimasia-session=;" in v and "Max-Age=0" in v for k, v in hdrs if k.lower() == "set-cookie"))

            # Rate limiting kicks in after max_login_attempts=2 failures -> 429
            st, hdrs, _ = req("GET", "/login")
            lc = _extract_set_cookie(hdrs, "dokimasia-login-csrf")
            bad_form = urllib.parse.urlencode({"username": "alice", "password": "wrong", "csrf": lc})
            bad_hdrs = {
                "Content-Type": "application/x-www-form-urlencoded",
                "Origin": origin,
                "Cookie": f"dokimasia-login-csrf={lc}",
            }
            self.assertEqual(req("POST", "/login", body=bad_form, headers=bad_hdrs)[0], 401)
            self.assertEqual(req("POST", "/login", body=bad_form, headers=bad_hdrs)[0], 401)
            self.assertEqual(req("POST", "/login", body=bad_form, headers=bad_hdrs)[0], 429)

    def test_local_single_user_loopback_and_proxy_header_refusal(self):
        # Non-loopback bind is forbidden for local_single_user
        bad_bind = self._write_instance(
            """
[portal]
enabled = true
bind = "0.0.0.0"
auth_mode = "local_single_user"
[portal.principals.alice]
login = "alice"
mailboxes = ["alice"]
"""
        )
        with self.assertRaisesRegex(ValueError, "non-loopback"):
            instance.load_instance(bad_bind)

        # Multiple principals are forbidden for local_single_user
        bad_multi = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "local_single_user"
[portal.principals.alice]
login = "alice"
mailboxes = ["alice"]
[portal.principals.bob]
login = "bob"
mailboxes = ["bob"]
"""
        )
        with self.assertRaisesRegex(ValueError, "exactly one"):
            instance.load_instance(bad_multi)

        good = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "local_single_user"
[portal.principals.alice]
login = "alice"
mailboxes = ["alice"]
""",
            public_url="",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(good)}, clear=True):
            acl = card_server._configured_decision_access()
            provider = card_server._configured_identity_provider(acl)
            self.assertIsInstance(provider, SingleUserLocalProvider)

            # Valid loopback Host headers succeed (127.0.0.1, localhost, [::1])
            for good_host in ("127.0.0.1:8793", "localhost:8793", "[::1]:8793", "127.0.0.1"):
                hdr = Message()
                hdr["Host"] = good_host
                p = provider.authenticate(None, ("127.0.0.1", 55555), hdr)
                self.assertIsNotNone(p, msg=good_host)
                self.assertEqual(acl.mailboxes(p, Permission.ANSWER_DECISIONS), frozenset({"alice"}))

            # Blocker #1: DNS rebinding — missing, duplicate, or non-loopback Host headers fail closed
            self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 55555), Message()))
            for bad_host in (
                "rebind.attacker.example:8793",
                "127.0.0.1.attacker.example:8793",
                "localhost.evil.com:8793",
                "192.168.1.50:8793",
                "user@127.0.0.1:8793",
            ):
                hdr = Message()
                hdr["Host"] = bad_host
                self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 55555), hdr), msg=bad_host)

            dup_host = Message()
            dup_host["Host"] = "127.0.0.1:8793"
            dup_host["Host"] = "rebind.attacker.example:8793"
            self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 55555), dup_host))

            # Defense-in-depth: _origin_ok() rejects rebinding Host/Origin under local_single_user
            h_rebind = card_server.CardHandler.__new__(card_server.CardHandler)
            hdr_rebind = Message()
            hdr_rebind["Host"] = "rebind.attacker.example:8793"
            hdr_rebind["Origin"] = "http://rebind.attacker.example:8793"
            h_rebind.headers = hdr_rebind
            self.assertFalse(h_rebind._origin_ok(allow_missing=False))

            hdr_local_ok = Message()
            hdr_local_ok["Host"] = "LocalHost:8793"
            hdr_local_ok["Origin"] = "http://localhost:8793"
            h_rebind.headers = hdr_local_ok
            self.assertTrue(h_rebind._origin_ok(allow_missing=False))

            # Non-loopback peer rejected even with loopback Host
            ok_hdr = Message()
            ok_hdr["Host"] = "127.0.0.1:8793"
            self.assertIsNone(provider.authenticate(None, ("10.0.0.5", 55555), ok_hdr))

            # Any proxy forwarding header on loopback is rejected fail-closed
            for hdr_name in ("X-Forwarded-For", "Forwarded", "X-Real-IP"):
                h = Message()
                h["Host"] = "127.0.0.1:8793"
                h[hdr_name] = "203.0.113.10"
                self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 55555), h))

    def test_password_rotation_invalidates_sessions_and_subject_resolution_is_consistent(self):
        # Rotating scrypt password hash immediately invalidates previously issued session cookies
        pw1 = hash_password("old-pw", n=1024)
        pw2 = hash_password("new-pw", n=1024)
        store = {"PW_A": pw1}
        provider = SessionAuthProvider(
            login_hash_envs={"alice": "PW_A"},
            secret_resolver=lambda: b"k" * 32,
            hash_lookup=lambda k: store.get(k, ""),
            secure=False,
        )
        tok = provider.issue_session("alice", now=1000)
        hdr = Message()
        hdr["Cookie"] = f"dokimasia-session={tok}"
        self.assertIsNotNone(provider.authenticate(None, ("127.0.0.1", 1), hdr, now=1010))

        # Password rotated -> old cookie immediately rejected
        store["PW_A"] = pw2
        self.assertIsNone(provider.authenticate(None, ("127.0.0.1", 1), hdr, now=1010))

        # Empty password rejected cleanly without timing shortcut differences; comma in login rejected
        self.assertIsNone(provider.authenticate_credentials("alice", "", peer_ip="127.0.0.1", now=1020))
        with self.assertRaises(ValueError):
            SessionAuthProvider(
                login_hash_envs={"bad,login": "PW_A"},
                secret_resolver=lambda: b"k" * 32,
                hash_lookup=lambda k: pw2,
            )

        # Tailscale subject_env with mixed case folds to lowercase consistently with TailscaleProvider
        self.secrets_file.write_text(
            "DOKIMASIA_CARD_SECRET=0123456789abcdef0123456789abcdef\n"
            "TS_ALICE=Alice@Example.Org\n"
            "LOCAL_SUB=local-alice-sub\n",
            encoding="utf-8",
        )
        ts_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "tailscale"
[portal.principals.alice]
subject_env = "TS_ALICE"
mailboxes = ["alice"]
"""
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(ts_path)}, clear=True):
            acl = card_server._configured_decision_access()
            ts_prov = card_server._configured_identity_provider(acl)
            ts_hdr = Message()
            ts_hdr["Tailscale-User-Login"] = "ALICE@EXAMPLE.ORG"
            p = ts_prov.authenticate(None, ("127.0.0.1", 1234), ts_hdr)
            self.assertEqual(acl.mailboxes(p, Permission.READ_DECISIONS), frozenset({"alice"}))

        # local_single_user subject_env stored in secrets_file matches ACL binding
        loc_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "local_single_user"
[portal.principals.alice]
subject_env = "LOCAL_SUB"
mailboxes = ["alice"]
""",
            public_url="",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(loc_path)}, clear=True):
            acl = card_server._configured_decision_access()
            loc_prov = card_server._configured_identity_provider(acl)
            loc_hdr = Message()
            loc_hdr["Host"] = "127.0.0.1:8793"
            p = loc_prov.authenticate(None, ("127.0.0.1", 1234), loc_hdr)
            self.assertEqual(acl.mailboxes(p, Permission.ANSWER_DECISIONS), frozenset({"alice"}))

    def test_forward_auth_provider_supports_mtls_cert_pin_and_disabled_mode_fails_closed(self):
        cert_der = b"fake-der-certificate-bytes"
        pin = hashlib.sha256(cert_der).hexdigest()
        inst_path = self._write_instance(
            f"""
[portal]
enabled = true
bind = "0.0.0.0"
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://id.example.org"
provider = "acme-mtls"
uid_header = "Remote-User"
trusted_proxy_ips = ["10.10.0.0/24"]
proxy_cert_sha256 = "{pin}"

[portal.principals.alice]
subject_env = "SUB_ALICE"
mailboxes = ["alice"]
"""
        )
        with patch.dict(
            os.environ,
            {instance.INSTANCE_CONFIG_ENV: str(inst_path), "SUB_ALICE": "uid-alice-mtls"},
            clear=True,
        ):
            acl = card_server._configured_decision_access()
            provider = card_server._configured_identity_provider(acl)
            self.assertIsInstance(provider, ForwardAuthProvider)

            hdr = Message()
            hdr["Remote-User"] = "uid-alice-mtls"

            # Plain socket (no mTLS) fails closed even from trusted proxy IP
            self.assertIsNone(provider.authenticate(object(), ("10.10.0.5", 1234), hdr))

            # Verified mTLS socket + trusted proxy IP succeeds; untrusted IP still fails
            fake_sock = MagicMock(spec=ssl.SSLSocket)
            fake_sock.server_side = True
            fake_sock.context = MagicMock(verify_mode=ssl.CERT_REQUIRED)
            fake_sock.getpeercert.return_value = cert_der
            self.assertIsNone(provider.authenticate(fake_sock, ("198.51.100.24", 1234), hdr))
            principal = provider.authenticate(fake_sock, ("10.10.0.5", 1234), hdr)
            self.assertIsNotNone(principal)
            self.assertEqual(acl.mailboxes(principal, Permission.READ_DECISIONS), frozenset({"alice"}))

        # Disabled portal mode returns None ACL (all portal endpoints 404/403)
        disabled_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "disabled"
"""
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(disabled_path)}, clear=True):
            self.assertIsNone(card_server._configured_decision_access())

    def test_decision_csrf_secure_vs_plain_cookie_modes(self):
        key = b"k" * 32
        principal = decision_access.Principal("https://session.local", "dokimasia-basic-session", "alice")
        tok = decision_csrf.issue(key, principal, now=1000)

        sec_hdr = decision_csrf.cookie_header(tok, secure=True)
        self.assertIn("__Host-dokimasia-csrf=", sec_hdr)
        self.assertIn("Secure;", sec_hdr)

        plain_hdr = decision_csrf.cookie_header(tok, secure=False)
        self.assertIn("dokimasia-csrf=", plain_hdr)
        self.assertNotIn("__Host-", plain_hdr)
        self.assertNotIn("Secure", plain_hdr)

        h = Message()
        h["Cookie"] = f"dokimasia-csrf={tok}"
        self.assertTrue(decision_csrf.valid(key, principal, h, tok, now=1010, secure=False))
        # Secure mode rejects non-__Host cookie
        self.assertFalse(decision_csrf.valid(key, principal, h, tok, now=1010, secure=True))

    def test_normalize_origin_and_active_p0_origin_canonicalization(self):
        cases = (
            ("https://Guard.Example.ORG:443/", "https://guard.example.org"),
            ("http://192.168.1.50:80", "http://192.168.1.50"),
            ("http://192.168.1.50:8793", "http://192.168.1.50:8793"),
            ("https://guard.example.org:8443", "https://guard.example.org:8443"),
            ("http://guard.example.org:443", "http://guard.example.org:443"),
            ("https://guard.example.org:80", "https://guard.example.org:80"),
            ("http://[::1]:80", "http://[::1]"),
            ("http://[2001:DB8::1]:8793", "http://[2001:db8::1]:8793"),
            ("", ""),
            ("ftp://example.org", ""),
            ("http://user:pass@example.org", ""),
            ("http://example.org:0", ""),
            ("http://example.org:99999", ""),
            ("http://example.org:abc", ""),
            ("http://example.org/ bad", ""),
            ("http://example.org\n", ""),
        )
        for raw, expected in cases:
            with self.subTest(raw=raw):
                self.assertEqual(card_server._normalize_origin(raw), expected)

        # public_url canonicalization in _active_p0_origin() and exact Origin comparison in _origin_ok()
        inst_path = self._write_instance(
            """
[portal]
enabled = true
bind = "127.0.0.1"
auth_mode = "basic_session"

[portal.principals.alice]
login = "alice"
password_hash_env = "ACME_PW_ALICE"
mailboxes = ["alice"]
""",
            public_url="https://Guard.Example.ORG:443/",
        )
        self.secrets_file.write_text(
            "DOKIMASIA_CARD_SECRET=0123456789abcdef0123456789abcdef\n"
            f"ACME_PW_ALICE={hash_password('alice-secret-pw', n=1024)}\n",
            encoding="utf-8",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(inst_path)}, clear=True):
            self.assertEqual(card_server._active_p0_origin(), "https://guard.example.org")
            handler = card_server.CardHandler.__new__(card_server.CardHandler)
            hdr_ok = Message()
            hdr_ok["Origin"] = "https://guard.example.org"
            handler.headers = hdr_ok
            self.assertTrue(handler._origin_ok(allow_missing=False))

            hdr_unnorm = Message()
            hdr_unnorm["Origin"] = "https://Guard.Example.ORG:443"
            handler.headers = hdr_unnorm
            self.assertFalse(handler._origin_ok(allow_missing=False))

        # Host-header fallback when public_url is empty under basic_session
        lan_path = self._write_instance(
            """
[portal]
enabled = true
bind = "0.0.0.0"
auth_mode = "basic_session"

[portal.principals.alice]
login = "alice"
password_hash_env = "ACME_PW_ALICE"
mailboxes = ["alice"]
""",
            public_url="",
        )
        with patch.dict(os.environ, {instance.INSTANCE_CONFIG_ENV: str(lan_path)}, clear=True):
            handler = card_server.CardHandler.__new__(card_server.CardHandler)
            for host_val, origin_val, expected_ok in (
                ("LocalHost:80", "http://localhost", True),
                ("[::1]:8793", "http://[::1]:8793", True),
                ("127.0.0.1/evil", "http://127.0.0.1/evil", False),
                ("127.0.0.1/evil", "http://127.0.0.1", False),
                ("127.0.0.1:99999", "http://127.0.0.1:99999", False),
                ("127.0.0.1:99999", "", False),
            ):
                with self.subTest(host=host_val, origin=origin_val):
                    h = Message()
                    h["Host"] = host_val
                    h["Origin"] = origin_val
                    handler.headers = h
                    self.assertEqual(handler._origin_ok(allow_missing=False), expected_ok)


if __name__ == "__main__":
    unittest.main()
