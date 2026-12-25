"""Offline tests for RFC 9224 IANA RDAP bootstrap resolution and bootstrap-404 vs registry-404 semantics."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import unittest
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

from dokimasia import integrity, investigator, passive_intel, rdap, telemetry


class _FakeRdapStore:
    """Minimal PG-like store double to verify quota conservation and stale-cache bypass."""

    def __init__(self, cached_rows: dict | None = None):
        self.dsn = "postgresql://synthetic/test"
        self.mailbox = "alice@example.org"
        self.quota_calls = 0
        self.db_touched = False
        self._cached = dict(cached_rows or {})
        self.db = self

    def __enter__(self):
        self.db_touched = True
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self):
        return _FakeCursor(self)


class _FakeCursor:
    def __init__(self, store: _FakeRdapStore):
        self._store = store
        self._row = None

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql, params=()):
        q = " ".join(str(sql).split())
        if "to_regclass('dokimasia.rdap_cache')" in q:
            self._row = (True,)
        elif q.startswith("SELECT created_at, age_days, status, checked_at FROM dokimasia.rdap_cache"):
            self._row = self._store._cached.get(params[0])
        elif q.startswith("SELECT (clock_timestamp()"):
            self._row = (datetime(2026, 12, 24, tzinfo=timezone.utc).date(),)
        elif q.startswith("SELECT calls FROM dokimasia.rdap_quota"):
            self._row = (self._store.quota_calls,)
        elif q.startswith("UPDATE dokimasia.rdap_quota SET calls = calls + 1"):
            self._store.quota_calls += 1
        elif q.startswith("INSERT INTO dokimasia.rdap_cache"):
            dom, created_at, age_days, status, checked_at = params
            self._store._cached[dom] = (created_at, age_days, status, checked_at)

    def fetchone(self):
        return self._row


class RdapBootstrapAnd404Tests(unittest.TestCase):
    def test_bundled_iana_bootstrap_resolves_authoritative_urls_and_marks_cc_tlds_unsupported(self):
        self.assertIn("dokimasia/rdap_bootstrap_dns.json", integrity.DAEMON)
        for dom, expected_host in (
            ("example.com", "https://rdap.verisign.com/com/v1/domain/example.com"),
            ("example.org", "https://rdap.publicinterestregistry.org/rdap/domain/example.org"),
            ("example.nl", "https://rdap.sidn.nl/domain/example.nl"),
        ):
            url, is_redirector = rdap.resolve_rdap_url(dom)
            self.assertEqual(url, expected_host)
            self.assertFalse(is_redirector)

        # ccTLDs absent from IANA's dns.json must return None (no hardcoded unofficial endpoints).
        for dom in ("example.de", "example.at", "example.ch", "example.li", "example.be"):
            with self.subTest(domain=dom):
                url, is_redirector = rdap.resolve_rdap_url(dom)
                self.assertIsNone(url)
                self.assertFalse(is_redirector)

    def test_unsupported_tlds_short_circuit_without_network_or_quota_and_bypass_stale_not_found(self):
        now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
        boom = MagicMock(side_effect=AssertionError("transport must not be called for unsupported TLDs"))

        for dom in ("example.de", "example.at", "example.ch", "example.be"):
            with self.subTest(domain=dom):
                fetched = rdap.fetch_domain_age(dom, transport=boom, now=now)
                self.assertEqual(fetched["status"], "unavailable")
                self.assertEqual(fetched["reason"], "unsupported_tld")
                self.assertFalse(fetched["young"])
                self.assertEqual(boom.call_count, 0)

                # Even if a stale negative `not_found` row sits in rdap_cache, unsupported TLDs bypass it
                # without touching PG or burning daily RDAP quota.
                stale_store = _FakeRdapStore({dom: (None, None, "not_found", now - timedelta(hours=1))})
                with telemetry.capture() as events:
                    looked = rdap.lookup_domain_age(stale_store, dom, transport=boom, now=now)
                self.assertEqual(looked["status"], "unavailable")
                self.assertEqual(looked["reason"], "unsupported_tld")
                self.assertFalse(looked["cached"])
                self.assertFalse(looked["young"])
                self.assertFalse(stale_store.db_touched)
                self.assertEqual(stale_store.quota_calls, 0)
                self.assertEqual(boom.call_count, 0)
                rdap_events = [e for e in events if e["stage"] == "rdap"]
                self.assertEqual(len(rdap_events), 1)
                self.assertEqual(rdap_events[0]["outcome"], "skipped")

    def test_fallback_rdap_org_distinguishes_bootstrap_404_from_redirected_registry_404(self):
        now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)

        # Case 1: Bootstrap file unavailable -> fallback to rdap.org; rdap.org returns 404 with 0 redirects.
        def opener_bootstrap_404(handler):
            opener = MagicMock()
            opener.open.side_effect = HTTPError(
                url="https://rdap.org/domain/example.de",
                code=404,
                msg="Not Found",
                hdrs={},
                fp=None,
            )
            return opener

        with patch.object(rdap, "_load_iana_bootstrap", return_value=None), \
                patch.object(rdap.virustotal, "public_host", side_effect=lambda u: u.removeprefix("https://")), \
                patch.object(rdap, "build_opener", side_effect=opener_bootstrap_404):
            res = rdap.fetch_domain_age("example.de", now=now)
        self.assertEqual(res["status"], "unavailable")
        self.assertEqual(res["reason"], "unsupported_tld")

        # Case 2: Fallback rdap.org redirects (hops=1) to authoritative registry which returns 404 -> not_found.
        def opener_registry_404(handler):
            opener = MagicMock()

            def _open(req, timeout=2.5):
                handler.hops = 1
                raise HTTPError(
                    url="https://rdap.sidn.nl/domain/missing-example.nl",
                    code=404,
                    msg="Not Found",
                    hdrs={},
                    fp=None,
                )

            opener.open.side_effect = _open
            return opener

        with patch.object(rdap, "_load_iana_bootstrap", return_value=None), \
                patch.object(rdap.virustotal, "public_host", side_effect=lambda u: u.removeprefix("https://")), \
                patch.object(rdap, "build_opener", side_effect=opener_registry_404):
            res_missing = rdap.fetch_domain_age("missing-example.nl", now=now)
        self.assertEqual(res_missing["status"], "not_found")

    def test_direct_authoritative_registry_200_and_404_still_work(self):
        now = datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc)
        seen_urls = []

        def ok_transport(url, timeout):
            seen_urls.append(url)
            body = json.dumps({
                "ldhName": "aged-example.nl",
                "events": [{"eventAction": "registration", "eventDate": "2020-01-01T00:00:00Z"}],
            }).encode()
            return 200, body

        res = rdap.fetch_domain_age("aged-example.nl", transport=ok_transport, now=now)
        self.assertEqual(res["status"], "ok")
        self.assertFalse(res["young"])
        self.assertEqual(seen_urls, ["https://rdap.sidn.nl/domain/aged-example.nl"])

        res_404 = rdap.fetch_domain_age("missing-example.nl", transport=lambda u, t: (404, b""), now=now)
        self.assertEqual(res_404["status"], "not_found")

    def test_investigator_ct_fallback_succeeds_for_de_at_ch_and_prompt_explains_unsupported_tld(self):
        ct_old = {"ct_status": "ok", "ct_age_days": 900, "ct_young": False}
        dns_ok = {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"}

        for dom in ("firma-example.de", "firma-example.at", "firma-example.ch"):
            with self.subTest(domain=dom):
                rdap_res = rdap.fetch_domain_age(dom)
                self.assertEqual(rdap_res["status"], "unavailable")
                self.assertEqual(rdap_res["reason"], "unsupported_tld")
                proof = investigator._valid_aged_domain_proof(
                    dom,
                    {"rdap": rdap_res, "ct": ct_old, "dns": dns_ok, "vt": {}},
                )
                self.assertIsNotNone(proof)
                self.assertEqual(proof["age_source"], "ct")
                self.assertEqual(proof["age_days"], 900)

        # Authoritative registry 404 (not_found) still blocks CT fallback.
        blocked = investigator._valid_aged_domain_proof(
            "missing-example.nl",
            {"rdap": {"status": "not_found"}, "ct": ct_old, "dns": dns_ok, "vt": {}},
        )
        self.assertIsNone(blocked)

        # Passive intel bundle for .de never calls rdap_transport and never reports not_found.
        boom_rdap = MagicMock(side_effect=AssertionError("rdap_transport must not be called for .de"))
        bundle = passive_intel.lookup_domain_bundle(
            None,
            "firma-example.de",
            rdap_transport=boom_rdap,
            dns_query=lambda name, qtype, t: (
                ["10 mx.firma-example.de"] if qtype == "MX"
                else ["v=spf1 -all"] if qtype == "TXT" and not name.startswith("_dmarc")
                else ["v=DMARC1; p=reject"]
            ),
            ct_transport=lambda u, t: (200, json.dumps([{"not_before": "2020-01-01T00:00:00"}]).encode()),
            now=datetime(2026, 12, 24, 12, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(boom_rdap.call_count, 0)
        self.assertEqual(bundle["rdap"]["status"], "unavailable")
        self.assertEqual(bundle["rdap"]["reason"], "unsupported_tld")
        self.assertFalse(bundle["young_domain"])

        prompt = investigator.build_investigator_system_prompt("nonce123")
        self.assertIn("unsupported_tld", prompt)
        self.assertIn("registered_no_age", prompt)

    def test_valid_rdap_base_url_rejects_ports_queries_fragments_and_private_hosts(self):
        self.assertEqual(
            rdap._valid_rdap_base_url("https://rdap.sidn.nl/"),
            "https://rdap.sidn.nl",
        )
        for bad in (
            "http://rdap.sidn.nl/",
            "https://rdap.sidn.nl:8443/",
            "https://rdap.sidn.nl/?foo=1",
            "https://rdap.sidn.nl/#frag",
            "https://user:pass@rdap.sidn.nl/",
            "https://127.0.0.1/",
            "https://internal.local/",
            "https://rdap.example.test/",
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(rdap._valid_rdap_base_url(bad))


if __name__ == "__main__":
    unittest.main()
