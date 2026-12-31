"""Tests for mobile ergonomics, Add-to-Home-Screen metadata, static icons, and manifest endpoints."""
from __future__ import annotations

import http.client
import json
import struct
import threading
import unittest

from dokimasia import card_server, decision_pages, integrity, portal_assets


def _png_dimensions(raw: bytes) -> tuple[int, int]:
    if len(raw) < 24 or raw[:8] != b"\x89PNG\r\n\x1a\n" or raw[12:16] != b"IHDR":
        raise AssertionError("not a valid PNG payload")
    width, height = struct.unpack(">II", raw[16:24])
    return width, height


class PortalMobileAndPWATests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = card_server.CardHTTPServer(("127.0.0.1", 0), ensure_schema=False)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=5)

    def _req(self, method: str, path: str) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=4)
        try:
            conn.request(method, path)
            res = conn.getresponse()
            body = res.read()
            headers = {k.lower(): v for k, v in res.getheaders()}
            return res.status, headers, body
        finally:
            conn.close()

    def test_static_manifest_and_icons_served_with_security_headers(self):
        expected_pngs = {
            "/icon-192.png": (192, 192),
            "/icon-512.png": (512, 512),
            "/apple-touch-icon.png": (180, 180),
        }
        for path, dims in expected_pngs.items():
            with self.subTest(path=path):
                status, headers, body = self._req("GET", path)
                self.assertEqual(status, 200)
                self.assertEqual(headers.get("content-type"), "image/png")
                self.assertEqual(headers.get("cache-control"), "public, max-age=86400")
                self.assertEqual(headers.get("x-content-type-options"), "nosniff")
                self.assertEqual(headers.get("referrer-policy"), "same-origin")
                self.assertEqual(headers.get("x-robots-tag"), "noindex")
                csp = headers.get("content-security-policy", "")
                self.assertIn("default-src 'none'", csp)
                self.assertIn("img-src 'self'", csp)
                self.assertIn("manifest-src 'self'", csp)
                self.assertIn("form-action 'self'", csp)
                self.assertIn("base-uri 'none'", csp)
                self.assertIn("frame-ancestors 'none'", csp)
                self.assertEqual(_png_dimensions(body), dims)

        st_svg, h_svg, body_svg = self._req("GET", "/icon.svg")
        self.assertEqual(st_svg, 200)
        self.assertEqual(h_svg.get("content-type"), "image/svg+xml; charset=utf-8")
        self.assertEqual(h_svg.get("cache-control"), "public, max-age=86400")
        svg_text = body_svg.decode("utf-8")
        self.assertIn("<svg", svg_text)
        self.assertNotIn("<script", svg_text.lower())

        st_man, h_man, body_man = self._req("GET", "/manifest.webmanifest")
        self.assertEqual(st_man, 200)
        self.assertEqual(h_man.get("content-type"), "application/manifest+json; charset=utf-8")
        self.assertEqual(h_man.get("cache-control"), "public, max-age=86400")
        manifest = json.loads(body_man.decode("utf-8"))
        self.assertEqual(manifest["name"], "Dokimasia")
        self.assertEqual(manifest["short_name"], "Dokimasia")
        self.assertEqual(manifest["start_url"], "/")
        self.assertEqual(manifest["scope"], "/")
        self.assertEqual(manifest["display"], "standalone")
        self.assertTrue(manifest["background_color"].startswith("#"))
        self.assertTrue(manifest["theme_color"].startswith("#"))
        icon_srcs = {entry["src"]: entry for entry in manifest["icons"]}
        self.assertEqual(set(icon_srcs), {"/icon.svg", "/icon-192.png", "/icon-512.png"})
        self.assertIn("maskable", icon_srcs["/icon-192.png"]["purpose"])
        self.assertIn("maskable", icon_srcs["/icon-512.png"]["purpose"])
        # Manifest must never include instance or user email data.
        raw_manifest = body_man.decode("utf-8")
        self.assertNotIn("@", raw_manifest)
        self.assertNotIn("example.", raw_manifest)

    def test_static_routes_reject_query_strings_non_get_and_traversal(self):
        for path in portal_assets.STATIC_ASSETS:
            with self.subTest(query_path=path + "?v=1"):
                st, headers, _ = self._req("GET", path + "?v=1")
                self.assertEqual(st, 404)
                self.assertEqual(headers.get("cache-control"), "no-store")
            with self.subTest(bare_q=path + "?"):
                st, headers, _ = self._req("GET", path + "?")
                self.assertEqual(st, 404)
                self.assertEqual(headers.get("cache-control"), "no-store")
            with self.subTest(post_path=path):
                st, headers, _ = self._req("POST", path)
                self.assertEqual(st, 404)
                self.assertEqual(headers.get("cache-control"), "no-store")
            with self.subTest(head_path=path):
                st, headers, _ = self._req("HEAD", path)
                self.assertEqual(st, 404)
                self.assertEqual(headers.get("cache-control"), "no-store")
            with self.subTest(put_path=path):
                st, _, _ = self._req("PUT", path)
                self.assertEqual(st, 501)

        for bad_path in (
            "/../manifest.webmanifest",
            "/icon.svg/extra",
            "/icon-192.png/..%2fsecrets",
            "/sw.js",
            "/service-worker.js",
        ):
            with self.subTest(bad_path=bad_path):
                st, headers, _ = self._req("GET", bad_path)
                self.assertEqual(st, 404)
                self.assertEqual(headers.get("cache-control"), "no-store")

    def test_dynamic_routes_preserve_no_store_and_strict_csp(self):
        st, headers, _ = self._req("GET", "/healthz")
        self.assertEqual(st, 200)
        self.assertEqual(headers.get("cache-control"), "no-store")
        csp = headers.get("content-security-policy", "")
        self.assertIn("default-src 'none'", csp)
        self.assertIn("manifest-src 'self'", csp)
        self.assertIn("img-src 'self'", csp)
        self.assertNotIn("unsafe-eval", csp)
        self.assertNotIn("script-src", csp)

    def test_head_metadata_present_on_portal_and_login_pages(self):
        portal_html = decision_pages.page("Overview", "<p>Body</p>", wide=True)
        login_html = card_server.CardHandler._login_page(object(), "csrf-tok-123")
        for label, doc in (("portal", portal_html), ("login", login_html)):
            with self.subTest(page=label):
                self.assertEqual(doc.count('name="viewport"'), 1)
                self.assertIn('content="width=device-width, initial-scale=1, viewport-fit=cover"', doc)
                self.assertIn('name="theme-color" media="(prefers-color-scheme: light)"', doc)
                self.assertIn('name="theme-color" media="(prefers-color-scheme: dark)"', doc)
                self.assertIn('name="apple-mobile-web-app-capable" content="yes"', doc)
                self.assertIn('name="apple-mobile-web-app-status-bar-style" content="default"', doc)
                self.assertIn('<link rel="manifest" href="/manifest.webmanifest" crossorigin="use-credentials">', doc)
                self.assertIn('<link rel="icon" type="image/svg+xml" href="/icon.svg">', doc)
                self.assertIn('<link rel="apple-touch-icon" href="/apple-touch-icon.png">', doc)
                self.assertNotIn("serviceWorker", doc)

    def test_mobile_ergonomics_and_performance_css_rules(self):
        css = decision_pages.STYLE
        for snippet in (
            "env(safe-area-inset-top)",
            "env(safe-area-inset-bottom)",
            "env(safe-area-inset-left)",
            "env(safe-area-inset-right)",
            "touch-action:manipulation",
            "@media(pointer:coarse)",
            "min-height:44px",
            "flex-wrap:nowrap;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none",
            "font-size:16px",
            ".table-wrap{overflow-x:auto;-webkit-overflow-scrolling:touch",
            "content-visibility:auto;contain-intrinsic-size:auto 4.5rem",
            "contain-intrinsic-size:auto 160px",
        ):
            with self.subTest(snippet=snippet):
                self.assertIn(snippet, css)
        # No Service Worker references in confirmation JS either.
        self.assertNotIn("serviceWorker", decision_pages.CONFIRM_SCRIPT)

    def test_portal_assets_registered_for_integrity_attestation(self):
        self.assertIn("dokimasia/portal_assets.py", integrity.COMPONENTS["cards"]["files"])
        self.assertIn("dokimasia/portal_assets.py", integrity.COMPONENTS["plumbing"]["files"])


if __name__ == "__main__":
    unittest.main()
