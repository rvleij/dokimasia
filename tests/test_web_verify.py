"""Offline unit tests for Phase 3 WS3A (`dokimasia/web_verify.py`).

Zero live network calls: all DNS resolutions, Search API calls, and pinned HTTPS
connections use deterministic offline stubs/fakes.
"""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone
import json
import socket
from types import SimpleNamespace
import unittest
from unittest import mock

from dokimasia import bills, classify, investigator, policy, web_verify as wv


def _synthetic_iban(country: str = "NL", bban: str = "TEST0000123456") -> str:
    """Generate a valid mod-97 synthetic IBAN dynamically (no hardcoded real IBANs)."""
    rearranged = (bban + country + "00").upper()
    digits = "".join(str(ord(ch) - 55) if ch.isalpha() else ch for ch in rearranged)
    check = 98 - (int(digits) % 97)
    iban = f"{country.upper()}{check:02d}{bban.upper()}"
    assert bills.valid_iban(iban)
    return iban


def _addrinfo(ips: list[str]):
    """Build standard socket.getaddrinfo-shaped tuples for fake resolvers."""
    out = []
    for ip in ips:
        family = socket.AF_INET6 if ":" in ip else socket.AF_INET
        sockaddr = (ip, 443, 0, 0) if family == socket.AF_INET6 else (ip, 443)
        out.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", sockaddr))
    return out


class _FakePgCursor:
    """In-memory fake psycopg2 cursor supporting both tuple rows and RealDictRow-like dicts."""

    def __init__(self, state: dict):
        self.state = state
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def _wrap(self, cols: tuple[str, ...], vals: tuple):
        if self.state.get("dict_rows"):
            return dict(zip(cols, vals))
        return vals

    def execute(self, sql: str, params=()):
        q = " ".join(sql.split())
        self.state["queries"].append((q, params))
        if "to_regclass('dokimasia.web_verify_quota')" in q:
            self._row = self._wrap(("exists",), (self.state["has_quota"],))
        elif "to_regclass('dokimasia.web_verify_cache')" in q:
            self._row = self._wrap(("exists",), (self.state["has_cache"],))
        elif "clock_timestamp() AT TIME ZONE" in q:
            self._row = self._wrap(("day",), (self.state["day"],))
        elif q.startswith("INSERT INTO dokimasia.web_verify_quota"):
            mbox, day, budget = params
            key = (mbox, day)
            cur_val = self.state["quota"].get(key, 0)
            if key not in self.state["quota"]:
                self.state["quota"][key] = 1
                self._row = self._wrap(("calls",), (1,))
            elif cur_val < int(budget):
                self.state["quota"][key] = cur_val + 1
                self._row = self._wrap(("calls",), (cur_val + 1,))
            else:
                self._row = None
        elif q.startswith("SELECT verified, payload, checked_at FROM dokimasia.web_verify_cache"):
            entry = self.state["cache"].get(params[0])
            if entry is None:
                self._row = None
            else:
                self._row = self._wrap(("verified", "payload", "checked_at"), entry)
        elif q.startswith("INSERT INTO dokimasia.web_verify_cache"):
            cache_key, _domain, _iban, verified, _verified_url, payload_json, checked_at = params
            payload = json.loads(payload_json) if isinstance(payload_json, str) else payload_json
            self.state["cache"][cache_key] = (bool(verified), payload, checked_at)
            self._row = None
        else:
            raise AssertionError(f"Unexpected SQL in fake PG cursor: {q}")

    def fetchone(self):
        return self._row


class _FakePgDb:
    def __init__(self, state: dict, *, autocommit: bool = True):
        self.state = state
        self.autocommit = autocommit

    def cursor(self):
        return _FakePgCursor(self.state)

    def commit(self):
        self.state["commits"] = self.state.get("commits", 0) + 1

    def rollback(self):
        self.state["rollbacks"] = self.state.get("rollbacks", 0) + 1


def _make_fake_store(
    *,
    mailbox: str = "alice@example.org",
    has_quota: bool = True,
    has_cache: bool = True,
    dict_rows: bool = False,
    autocommit: bool = True,
    day: date | None = None,
):
    state = {
        "has_quota": has_quota,
        "has_cache": has_cache,
        "dict_rows": dict_rows,
        "day": day or date(2026, 6, 1),
        "quota": {},
        "cache": {},
        "queries": [],
    }
    store = SimpleNamespace(
        db=_FakePgDb(state, autocommit=autocommit),
        dsn="postgresql://fake/test",
        mailbox=mailbox,
    )
    return store, state


class SanitizeSearchQueryTest(unittest.TestCase):
    def test_strips_emails_urls_ibans_and_phones(self):
        iban = _synthetic_iban("NL", "TEST0044556677")
        spaced_iban = bills.format_iban(iban)
        raw = (
            f"  Acme Logistics B.V. 2026 contact alice.smith@example.org "
            f"https://portal.example.org/inv?token=secret123 www.example.org/pay "
            f"{iban} {spaced_iban} +31 6 1234 5678 +31 (0)6 12345678 (020) 555-9876  "
        )
        cleaned = wv.sanitize_search_query(raw)
        self.assertEqual(cleaned, "Acme Logistics B.V. 2026 contact")
        self.assertNotIn("@", cleaned)
        self.assertNotIn("http", cleaned.lower())
        self.assertNotIn("www.", cleaned.lower())
        self.assertNotIn(iban, cleaned)
        self.assertNotIn("1234", cleaned)
        self.assertNotIn("9876", cleaned)

    def test_site_operator_stripped_by_default_and_allowed_explicitly(self):
        iban = _synthetic_iban("DE", "TEST00001122334455")
        q = f"site:example.org IBAN user@example.org {iban}"
        self.assertEqual(wv.sanitize_search_query(q), "IBAN")
        self.assertEqual(wv.sanitize_search_query(q, allow_site_query=True), "site:example.org IBAN")

    def test_caps_length_at_120_and_collapses_whitespace(self):
        long_q = "Acme\t\n" + ("Logistics " * 30)
        cleaned = wv.sanitize_search_query(long_q)
        self.assertLessEqual(len(cleaned), 120)
        self.assertNotIn("\n", cleaned)
        self.assertNotIn("\t", cleaned)

    def test_strips_invisible_chars_embedded_in_iban_and_phone(self):
        iban = _synthetic_iban("NL", "TEST0044556677")
        obf_iban = iban[:4] + "\u200b" + iban[4:8] + "\ufeff" + iban[8:]
        obf_phone = "+31\u00ad61234\u200b5678"
        cleaned = wv.sanitize_search_query(f"Acme Club {obf_iban} {obf_phone}")
        self.assertEqual(cleaned, "Acme Club")
        self.assertNotIn("TEST", cleaned)
        self.assertNotIn("5678", cleaned)


class SearchWebTest(unittest.TestCase):
    def test_disabled_provider_performs_zero_io(self):
        store, state = _make_fake_store()
        called = []

        def transport(*args):
            called.append(args)
            return 200, b"{}"

        res = wv.search_web(store, "alice@example.org", "Acme Corp", cfg={"provider": ""}, transport=transport)
        self.assertEqual(res, {"ok": False, "reason": "disabled", "results": []})
        self.assertEqual(called, [])
        self.assertEqual(state["quota"], {})

    def test_searxng_internal_url_and_result_normalization(self):
        store, state = _make_fake_store(dict_rows=True)
        captured = {}
        long_snippet = "A" * 350
        payload = {
            "results": [
                {
                    "title": f"  Result {i}  ",
                    "url": f"https://sub{i}.example.org/contact",
                    "content": long_snippet if i == 0 else f"Snippet {i}",
                }
                for i in range(7)
            ]
        }

        def transport(method, url, headers, body, timeout):
            captured["method"] = method
            captured["url"] = url
            captured["headers"] = headers
            captured["body"] = body
            captured["timeout"] = timeout
            return 200, json.dumps(payload).encode("utf-8")

        cfg = SimpleNamespace(
            provider="searxng",
            base_url="http://searxng:8080/",
            api_key_env="",
            allow_canonical_domain_fetch=True,
            daily_budget_per_mailbox=10,
            timeout_s=3.5,
        )
        res = wv.search_web(
            store,
            "alice@example.org",
            "Acme Corp bob@example.org +31 6 12345678",
            cfg=cfg,
            transport=transport,
            now=datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc),
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["provider"], "searxng")
        self.assertEqual(res["query"], "Acme Corp")
        self.assertEqual(captured["method"], "GET")
        self.assertEqual(captured["url"], "http://searxng:8080/search?q=Acme+Corp&format=json")
        self.assertIsNone(captured["body"])
        self.assertEqual(captured["timeout"], 3.5)
        self.assertEqual(len(res["results"]), 5)
        self.assertEqual(len(res["results"][0]["snippet"]), 240)
        self.assertEqual(res["results"][0]["domain"], "example.org")
        self.assertEqual(state["quota"][("alice@example.org", date(2026, 6, 1))], 1)

    def test_brave_provider_uses_env_api_key(self):
        store, _ = _make_fake_store()
        captured = {}

        def transport(method, url, headers, body, timeout):
            captured["method"] = method
            captured["url"] = url
            captured["headers"] = headers
            return 200, json.dumps({
                "web": {
                    "results": [
                        {"title": "Example Org", "url": "https://example.org/about", "description": "Official site"}
                    ]
                }
            }).encode("utf-8")

        with mock.patch("dokimasia.web_verify.config._from_env", return_value="brave-test-token") as m_env:
            res = wv.search_web(
                store,
                "alice@example.org",
                "Example Org",
                cfg={"provider": "brave", "api_key_env": "BRAVE_SEARCH_KEY"},
                transport=transport,
            )
        m_env.assert_called_once_with("BRAVE_SEARCH_KEY")
        self.assertTrue(res["ok"])
        self.assertEqual(captured["method"], "GET")
        self.assertEqual(captured["url"], "https://api.search.brave.com/res/v1/web/search?q=Example+Org&count=5")
        self.assertEqual(captured["headers"]["X-Subscription-Token"], "brave-test-token")
        self.assertEqual(res["results"][0]["snippet"], "Official site")

    def test_tavily_provider_posts_json(self):
        store, _ = _make_fake_store()
        captured = {}

        def transport(method, url, headers, body, timeout):
            captured["method"] = method
            captured["url"] = url
            captured["headers"] = headers
            captured["body"] = json.loads(body.decode("utf-8"))
            return 200, json.dumps({
                "results": [
                    {"title": "Contact", "url": "https://example.com/contact", "content": "Billing info"}
                ]
            }).encode("utf-8")

        with mock.patch("dokimasia.web_verify.config._from_env", return_value="tavily-test-token"):
            res = wv.search_web(
                store,
                "alice@example.org",
                "Example Com",
                cfg={"provider": "tavily", "api_key_env": "TAVILY_API_KEY"},
                transport=transport,
            )
        self.assertTrue(res["ok"])
        self.assertEqual(captured["method"], "POST")
        self.assertEqual(captured["url"], "https://api.tavily.com/search")
        self.assertEqual(
            captured["body"],
            {"api_key": "tavily-test-token", "query": "Example Com", "max_results": 5},
        )
        self.assertEqual(res["results"][0]["domain"], "example.com")

    def test_quota_exhaustion_blocks_network_io_for_tuple_and_dict_rows(self):
        for dict_rows in (False, True):
            with self.subTest(dict_rows=dict_rows):
                store, state = _make_fake_store(dict_rows=dict_rows, autocommit=True)
                calls = []

                def transport(method, url, headers, body, timeout):
                    calls.append(url)
                    return 200, b'{"results": []}'

                cfg = {"provider": "searxng", "base_url": "http://searxng:8080", "daily_budget_per_mailbox": 2}
                now_dt = datetime(2026, 6, 1, 12, 0, tzinfo=timezone.utc)
                r1 = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=transport, now=now_dt)
                r2 = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=transport, now=now_dt)
                r3 = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=transport, now=now_dt)
                self.assertTrue(r1["ok"])
                self.assertTrue(r2["ok"])
                self.assertEqual(r3, {"ok": False, "reason": "quota", "results": []})
                self.assertEqual(len(calls), 2)
                self.assertEqual(state["quota"][("alice@example.org", date(2026, 6, 1))], 2)

    def test_network_and_oversized_responses_fail_open(self):
        store, _ = _make_fake_store(has_quota=False)
        cfg = {"provider": "searxng", "base_url": "http://searxng:8080"}

        def raise_timeout(*args):
            raise TimeoutError("timed out")

        r_to = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=raise_timeout)
        self.assertEqual(r_to, {"ok": False, "reason": "timeout", "results": []})

        def raise_oserr(*args):
            raise OSError("connection refused")

        r_net = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=raise_oserr)
        self.assertEqual(r_net, {"ok": False, "reason": "network_error", "results": []})

        def oversized(*args):
            return 200, b"x" * (wv.MAX_SEARCH_BYTES + 1)

        r_big = wv.search_web(store, "alice@example.org", "Acme", cfg=cfg, transport=oversized)
        self.assertEqual(r_big, {"ok": False, "reason": "response_too_large", "results": []})

        # Verify _NoRedirect never follows redirects
        self.assertIsNone(wv._NoRedirect().redirect_request(None, None, 302, "Found", {}, "https://evil.org"))


class FetchCanonicalDomainPageTest(unittest.TestCase):
    def setUp(self):
        self.public_resolver = lambda host, port: _addrinfo(["93.184.216.34"])

    def test_rejects_non_https_query_fragment_userinfo_port_ip_and_foreign_domain(self):
        called = []

        def boom(*args):
            called.append(args)
            raise AssertionError("network must not be called for rejected URLs")

        bad_cases = [
            ("http://example.org/contact", "example.org"),
            ("https://example.org/contact?token=abc", "example.org"),
            ("https://example.org/contact?", "example.org"),
            ("https://example.org/contact#section", "example.org"),
            ("https://user:pass@example.org/contact", "example.org"),
            ("https://example.org:8443/contact", "example.org"),
            ("https://93.184.216.34/contact", "example.org"),
            ("https://[2606:2800:220:1:248:1893:25c8:1946]/contact", "example.org"),
            ("https://other-vendor.org/contact", "example.org"),
            ("https://intranet.local/contact", "intranet.local"),
            ("https://supplier.example/contact", "supplier.example"),
        ]
        for url, exp_dom in bad_cases:
            with self.subTest(url=url, exp_dom=exp_dom):
                res = wv.fetch_canonical_domain_page(
                    url,
                    expected_reg_domain=exp_dom,
                    resolver=boom,
                    https_fetch=boom,
                )
                self.assertFalse(res["ok"])
        self.assertEqual(called, [])

    def test_rejects_private_loopback_link_local_and_ipv4_mapped_dns_answers(self):
        fetched = []

        def boom(*args):
            fetched.append(args)
            raise AssertionError("https_fetch must not be called for non-global IPs")

        bad_ip_lists = [
            ["127.0.0.1"],
            ["10.0.0.1"],
            ["172.16.0.1"],
            ["192.168.1.1"],
            ["169.254.169.254"],
            ["100.64.0.1"],
            ["0.0.0.0"],
            ["::1"],
            ["fe80::1"],
            ["::ffff:127.0.0.1"],
            ["::ffff:10.0.0.1"],
            ["::ffff:169.254.169.254"],
            ["93.184.216.34", "127.0.0.1"],  # mixed answer: EVERY IP must be public!
            [],
        ]
        for ips in bad_ip_lists:
            with self.subTest(ips=ips):
                res = wv.fetch_canonical_domain_page(
                    "https://example.org/contact",
                    expected_reg_domain="example.org",
                    resolver=lambda h, p, _ips=ips: _addrinfo(_ips),
                    https_fetch=boom,
                )
                self.assertFalse(res["ok"])
        self.assertEqual(fetched, [])

    def test_rejects_unsafe_redirects_and_excessive_hops(self):
        # 1. Cross-domain redirect
        def redir_foreign(ip, host, path, timeout):
            return 302, {"Location": "https://attacker.org/contact"}, b""

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=redir_foreign,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "unsafe_redirect")

        # 2. HTTP downgrade redirect
        def redir_http(ip, host, path, timeout):
            return 301, {"Location": "http://example.org/contact"}, b""

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=redir_http,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "unsafe_redirect")

        # 3. Query-bearing redirect
        def redir_query(ip, host, path, timeout):
            return 302, {"Location": "/contact?sid=leak"}, b""

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=redir_query,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "unsafe_redirect")

        # 4. Redirect to same-domain host whose fresh DNS resolves to loopback
        def dns_rebind_on_sub(host, port):
            if host == "internal.example.org":
                return _addrinfo(["127.0.0.1"])
            return _addrinfo(["93.184.216.34"])

        def redir_to_sub(ip, host, path, timeout):
            return 302, {"Location": "https://internal.example.org/contact"}, b""

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=dns_rebind_on_sub,
            https_fetch=redir_to_sub,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "unsafe_redirect")

        # 5. Redirect > MAX_REDIRECT_HOPS (3 hops)
        def redir_loop(ip, host, path, timeout):
            next_idx = 1 if path == "/contact" else int(path.lstrip("/r")) + 1
            return 302, {"Location": f"/r{next_idx}"}, b""

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=redir_loop,
        )
        self.assertFalse(res["ok"])
        self.assertEqual(res["reason"], "too_many_redirects")

    def test_allows_two_safe_redirects_and_strips_script_and_style(self):
        seen_calls = []

        def safe_fetch(ip, host, path, timeout):
            seen_calls.append((ip, host, path))
            if path == "/contact":
                return 301, {"Location": "/over-ons"}, b""
            if path == "/over-ons":
                return 302, {"Location": "https://www.example.org/betalen"}, b""
            html = (
                "<html><head><style>.x{color:red}</style>"
                "<script>var fake = 'SHOULD_NOT_APPEAR';</script></head>"
                "<body><noscript>NOSCRIPT_HIDDEN</noscript>"
                "<h1>Contact&nbsp;Info</h1><p>Visible&nbsp;text here</p></body></html>"
            ).encode("utf-8")
            return 200, {"Content-Type": "text/html; charset=utf-8"}, html

        res = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=safe_fetch,
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["status"], 200)
        self.assertEqual(res["domain"], "example.org")
        self.assertEqual(res["url"], "https://www.example.org/betalen")
        self.assertIn("Contact Info", res["text"])
        self.assertIn("Visible text here", res["text"])
        self.assertNotIn("SHOULD_NOT_APPEAR", res["text"])
        self.assertNotIn("color:red", res["text"])
        self.assertNotIn("NOSCRIPT_HIDDEN", res["text"])
        self.assertEqual(
            seen_calls,
            [
                ("93.184.216.34", "example.org", "/contact"),
                ("93.184.216.34", "example.org", "/over-ons"),
                ("93.184.216.34", "www.example.org", "/betalen"),
            ],
        )

    def test_rejects_non_text_content_type_and_oversized_body(self):
        def pdf_fetch(ip, host, path, timeout):
            return 200, {"Content-Type": "application/pdf"}, b"%PDF-1.4"

        res_pdf = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=pdf_fetch,
        )
        self.assertFalse(res_pdf["ok"])
        self.assertEqual(res_pdf["reason"], "unsupported_content_type")

        def big_fetch(ip, host, path, timeout):
            return 200, {"Content-Type": "text/plain"}, b"A" * (wv.MAX_PAGE_BYTES + 1)

        res_big = wv.fetch_canonical_domain_page(
            "https://example.org/contact",
            expected_reg_domain="example.org",
            resolver=self.public_resolver,
            https_fetch=big_fetch,
        )
        self.assertFalse(res_big["ok"])
        self.assertEqual(res_big["reason"], "page_too_large")

    def test_pinned_https_connection_connects_directly_to_validated_ip(self):
        fake_raw_sock = mock.MagicMock()
        fake_tls_sock = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls_sock

        with mock.patch("dokimasia.web_verify.ssl.create_default_context", return_value=fake_ctx), \
             mock.patch("dokimasia.web_verify.socket.create_connection", return_value=fake_raw_sock) as m_conn:
            conn = wv._PinnedHTTPSConnection("93.184.216.34", "www.example.org", timeout=3.0)
            conn.connect()

        m_conn.assert_called_once_with(("93.184.216.34", 443), 3.0)
        fake_ctx.wrap_socket.assert_called_once_with(fake_raw_sock, server_hostname="www.example.org")
        self.assertIs(conn.sock, fake_tls_sock)


class VerifyIbanOnSenderDomainTest(unittest.TestCase):
    def setUp(self):
        self.iban = _synthetic_iban("NL", "TEST0011223344")
        self.other_iban = _synthetic_iban("NL", "TEST0099887766")
        self.public_resolver = lambda host, port: _addrinfo(["93.184.216.34"])

    def test_gates_refuse_invalid_iban_unauthenticated_sender_private_domain_and_disabled_fetch(self):
        store, _ = _make_fake_store()
        called = []

        def boom(*args, **kwargs):
            called.append(args)
            raise AssertionError("network must not run when gate rejects")

        cfg_on = {"provider": "", "allow_canonical_domain_fetch": True}

        # Gate 1: invalid IBAN checksum
        r1 = wv.verify_iban_on_sender_domain(
            store, "alice@example.org",
            iban="NL00TEST0011223344",
            sender_domain="example.org",
            auth={"dmarc": "pass", "dkim": "pass"},
            cfg=cfg_on, resolver=boom, https_fetch=boom,
        )
        self.assertFalse(r1["verified"])
        self.assertEqual(r1["reason"], "invalid_iban")

        # Gate 2: missing aligned DMARC pass (including unaligned dkim=pass with dmarc=fail or dmarc=none)
        for bad_auth in (
            {"dmarc": "fail", "dkim": "none"},
            {"dmarc": "fail", "dkim": "pass"},
            {"dmarc": "none", "dkim": "pass"},
            {"dkim": "pass"},
        ):
            r2 = wv.verify_iban_on_sender_domain(
                store, "alice@example.org",
                iban=self.iban,
                sender_domain="example.org",
                auth=bad_auth,
                cfg=cfg_on, resolver=boom, https_fetch=boom,
            )
            self.assertFalse(r2["verified"])
            self.assertFalse(r2["auth_dmarc_or_dkim_pass"])
            self.assertEqual(r2["reason"], "auth_not_passed")

        # Gate 3: private / non-PSL sender domain
        for bad_dom in ("intranet.local", "supplier.example"):
            r3 = wv.verify_iban_on_sender_domain(
                store, "alice@example.org",
                iban=self.iban,
                sender_domain=bad_dom,
                auth={"dmarc": "pass"},
                cfg=cfg_on, resolver=boom, https_fetch=boom,
            )
            self.assertFalse(r3["verified"])
            self.assertEqual(r3["reason"], "non_public_domain")

        # Gate 4: canonical fetch disabled
        r4 = wv.verify_iban_on_sender_domain(
            store, "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": False},
            resolver=boom, https_fetch=boom,
        )
        self.assertFalse(r4["verified"])
        self.assertEqual(r4["reason"], "canonical_fetch_disabled")

        self.assertEqual(called, [])

    def test_verifies_space_grouped_iban_and_satisfies_investigator_evidence_contract(self):
        store, state = _make_fake_store(dict_rows=True)
        spaced = bills.format_iban(self.iban)
        html = (
            f"<html><body><h1>Billing</h1>"
            f"<p>Rekeningnummer: {spaced.replace(' ', '&nbsp;')}</p></body></html>"
        ).encode("utf-8")

        def fake_fetch(ip, host, path, timeout):
            if host == "example.org" and path == "/contact":
                return 200, {"Content-Type": "text/html; charset=utf-8"}, html
            return 404, {"Content-Type": "text/html"}, b"Not found"

        now_dt = datetime(2026, 6, 1, 14, 0, tzinfo=timezone.utc)
        proof = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="billing.example.org",
            auth={"dmarc": "pass", "dkim": "none"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 10},
            resolver=self.public_resolver,
            https_fetch=fake_fetch,
            now=now_dt,
        )

        self.assertEqual(
            proof,
            {
                "verified": True,
                "exact_iban_match": True,
                "sender_domain_match": True,
                "auth_dmarc_or_dkim_pass": True,
                "verified_domain": "example.org",
                "verified_url": "https://example.org/contact",
                "iban": self.iban,
                "cached": False,
            },
        )

        # Confirm Phase-2 deterministic investigator evidence contract accepts this exact proof!
        verdict_obj = classify.Verdict(
            verdict="review",
            confidence=0.6,
            category="bill",
            asks_for={"payment": True},
            bill={"iban": self.iban},
        )
        payment = {
            "changed": False,
            "anchor_status": "none",
            "anchors": [],
            "accounts": [{"iban": self.iban, "quoted": False, "source": "received_body"}],
            "unknown_accounts": [self.iban],
            "uncertain": False,
        }
        contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"hard": False, "auth": {"dmarc": "pass", "dkim": "pass"}},
            verdict_obj=verdict_obj,
            payment=payment,
            inv_result={"verdict": "safe", "confidence": 0.92, "evidence_refs": ["iban_check"]},
            iban_website_proof=proof,
        )
        self.assertEqual(contract["outcome"], "iban_verified_clear")
        self.assertEqual(contract["target_level"], 0)
        self.assertEqual(contract["reason"], "iban_website_proof_verified")
        self.assertIn("iban_website_proof:https://example.org/contact", contract["evidence_refs"])

        # Core safety invariant: when an IBAN CHANGES relative to an existing verified
        # payment anchor (payment['changed'] == True), neither doubt-gate holding nor
        # iban_verified_clear lowering is ever permitted, even with a valid website proof.
        changed_payment = {
            "changed": True,
            "anchor_status": "verified",
            "anchors": [self.other_iban],
            "accounts": [{"iban": self.iban, "quoted": False, "source": "received_body"}],
            "unknown_accounts": [self.iban],
            "uncertain": False,
        }
        changed_gate = investigator.evaluate_doubt_gate(
            verdict=verdict_obj,
            signals={"hard": False, "auth": {"dmarc": "pass", "dkim": "pass"}},
            decision=policy.Decision(action="flag_only", level=1),
            payment=changed_payment,
        )
        self.assertTrue(changed_gate["investigate"])
        self.assertFalse(changed_gate["hold_alert"])
        self.assertIn("payment_anchor_changed", changed_gate["reasons"])

        changed_contract = investigator.verify_evidence_contract(
            phase1_level=1,
            phase1_verdict="review",
            signals={"hard": False, "auth": {"dmarc": "pass", "dkim": "pass"}},
            verdict_obj=verdict_obj,
            payment=changed_payment,
            inv_result={"verdict": "safe", "confidence": 0.95, "evidence_refs": ["iban_check"]},
            iban_website_proof=proof,
        )
        self.assertEqual(changed_contract["outcome"], "keep_human")
        self.assertEqual(changed_contract["target_level"], 1)
        self.assertEqual(changed_contract["reason"], "payment_anchor_changed")

        # Second call within 7 days hits PG cache with zero network I/O!
        cached_proof = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="billing.example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 10},
            resolver=lambda *a: (_ for _ in ()).throw(AssertionError("cache hit must not resolve DNS")),
            https_fetch=lambda *a: (_ for _ in ()).throw(AssertionError("cache hit must not fetch")),
            now=now_dt + timedelta(days=3),
        )
        self.assertTrue(cached_proof["verified"])
        self.assertTrue(cached_proof["cached"])
        self.assertEqual(cached_proof["verified_url"], "https://example.org/contact")
        self.assertEqual(state["quota"][("alice@example.org", date(2026, 6, 1))], 1)

    def test_search_assisted_candidates_filter_unsafe_urls_and_respect_max_fetches(self):
        store, _ = _make_fake_store()
        fetched_paths = []
        hyphenated = "-".join(self.iban[i:i + 4] for i in range(0, len(self.iban), 4))

        def search_transport(method, url, headers, body, timeout):
            return 200, json.dumps({
                "results": [
                    {"title": "Foreign", "url": "https://evil.org/iban", "content": "..."},
                    {"title": "HTTP", "url": "http://example.org/betalen", "content": "..."},
                    {"title": "Query", "url": "https://example.org/betalen?ref=1", "content": "..."},
                    {"title": "Good", "url": "https://www.example.org/iban-info", "content": "..."},
                ]
            }).encode("utf-8")

        def fake_fetch(ip, host, path, timeout):
            fetched_paths.append((host, path))
            if host == "www.example.org" and path == "/iban-info":
                return 200, {"Content-Type": "text/plain"}, f"Our IBAN is {hyphenated}".encode("utf-8")
            return 404, {"Content-Type": "text/plain"}, b"nope"

        proof = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass", "dkim": "pass"},
            cfg={
                "provider": "searxng",
                "base_url": "http://searxng:8080",
                "allow_canonical_domain_fetch": True,
                "daily_budget_per_mailbox": 10,
            },
            search_transport=search_transport,
            resolver=self.public_resolver,
            https_fetch=fake_fetch,
        )
        self.assertTrue(proof["verified"])
        self.assertEqual(proof["verified_url"], "https://www.example.org/iban-info")
        self.assertEqual(fetched_paths, [("www.example.org", "/iban-info")])

    def test_negative_cache_and_strict_non_substring_matching(self):
        store, _ = _make_fake_store()
        fetched = []

        def fake_fetch(ip, host, path, timeout):
            fetched.append(path)
            # Page contains a different IBAN and a longer token containing our IBAN as prefix
            body = f"IBAN: {self.other_iban} Ref: {self.iban}99".encode("utf-8")
            return 200, {"Content-Type": "text/plain"}, body

        now_dt = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)
        res1 = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 25},
            resolver=self.public_resolver,
            https_fetch=fake_fetch,
            now=now_dt,
        )
        self.assertFalse(res1["verified"])
        self.assertEqual(res1["reason"], "not_found")
        self.assertEqual(len(fetched), wv.MAX_CANONICAL_FETCHES)

        # Within 24h -> negative cache hit, zero fetches
        res2 = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 25},
            resolver=lambda *a: (_ for _ in ()).throw(AssertionError("neg cache hit must not resolve")),
            https_fetch=lambda *a: (_ for _ in ()).throw(AssertionError("neg cache hit must not fetch")),
            now=now_dt + timedelta(hours=12),
        )
        self.assertFalse(res2["verified"])
        self.assertTrue(res2["cached"])

        # After 24h -> negative cache expires and re-fetches
        fetched.clear()
        res3 = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 25},
            resolver=self.public_resolver,
            https_fetch=fake_fetch,
            now=now_dt + timedelta(hours=25),
        )
        self.assertFalse(res3["verified"])
        self.assertFalse(res3["cached"])
        self.assertEqual(len(fetched), wv.MAX_CANONICAL_FETCHES)

    def test_quota_exhausted_returns_quota_without_poisoning_negative_cache(self):
        store, state = _make_fake_store()
        state["quota"][("alice@example.org", date(2026, 6, 1))] = 5
        now_dt = datetime(2026, 6, 1, 10, 0, tzinfo=timezone.utc)

        res = wv.verify_iban_on_sender_domain(
            store,
            "alice@example.org",
            iban=self.iban,
            sender_domain="example.org",
            auth={"dmarc": "pass"},
            cfg={"provider": "", "allow_canonical_domain_fetch": True, "daily_budget_per_mailbox": 5},
            resolver=lambda *a: (_ for _ in ()).throw(AssertionError("quota exhausted must not resolve")),
            https_fetch=lambda *a: (_ for _ in ()).throw(AssertionError("quota exhausted must not fetch")),
            now=now_dt,
        )
        self.assertFalse(res["verified"])
        self.assertEqual(res["reason"], "quota")
        self.assertEqual(state["cache"], {})


if __name__ == "__main__":
    unittest.main()
