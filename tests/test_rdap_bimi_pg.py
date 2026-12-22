"""Disposable-PG tests for SQL migration 014 (RDAP registered_no_age + BIMI cache columns)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import types
import unittest

from dokimasia import integrity, passive_intel, rdap
from dokimasia.store import discover_migrations
from tests.test_decisions_pg import DecisionFixture, SOCKET, db


class Migration014UnitTests(unittest.TestCase):
    def test_migration_014_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs.get(14), "014-rdap-no-age-and-bimi.sql")
        self.assertIn("deploy/sql/014-rdap-no-age-and-bimi.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/014-rdap-no-age-and-bimi.sql", integrity.DAEMON)
        self.assertIn("deploy/sql/014-rdap-no-age-and-bimi.sql", integrity.PORTAL_ASSETS)


@unittest.skipUnless(SOCKET, "requires disposable PostgreSQL socket")
class Migration014PgTests(DecisionFixture):
    def _store(self, conn, mailbox: str = "test@example.org"):
        return types.SimpleNamespace(db=conn, dsn="mock://pg", mailbox=mailbox)

    def test_rdap_registered_no_age_persists_with_7d_ttl_and_not_found_with_24h(self):
        conn = db()
        try:
            store = self._store(conn)
            t0 = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)
            calls = {"n": 0}

            def transport_no_age(url, timeout):
                calls["n"] += 1
                return 200, json.dumps({"ldhName": "gdpr-example.nl", "events": []}).encode()

            r1 = rdap.lookup_domain_age(store, "gdpr-example.nl", transport=transport_no_age, now=t0)
            self.assertEqual(r1["status"], "registered_no_age")
            self.assertFalse(r1["cached"])
            self.assertEqual(calls["n"], 1)

            # 3 days later (>24h, <7d): still cached as registered_no_age.
            r2 = rdap.lookup_domain_age(
                store, "gdpr-example.nl", transport=transport_no_age, now=t0 + timedelta(days=3),
            )
            self.assertEqual(r2["status"], "registered_no_age")
            self.assertTrue(r2["cached"])
            self.assertEqual(calls["n"], 1)

            # HTTP 404 persists as not_found and expires after 24h.
            calls404 = {"n": 0}

            def transport_404(url, timeout):
                calls404["n"] += 1
                return 404, b""

            n1 = rdap.lookup_domain_age(store, "missing-example.nl", transport=transport_404, now=t0)
            self.assertEqual(n1["status"], "not_found")
            n2 = rdap.lookup_domain_age(
                store, "missing-example.nl", transport=transport_404, now=t0 + timedelta(hours=25),
            )
            self.assertFalse(n2["cached"])
            self.assertEqual(calls404["n"], 2)
        finally:
            conn.close()

    def test_passive_domain_cache_persists_bimi_columns(self):
        conn = db()
        try:
            store = self._store(conn)
            t0 = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)

            def dns_q(name: str, qtype: str, timeout: float):
                if qtype == "MX":
                    return ["10 mail.bimi-example.org."]
                if name == "_dmarc.bimi-example.org":
                    return ["v=DMARC1; p=reject"]
                if name == "default._bimi.bimi-example.org":
                    return ["v=BIMI1; l=https://bimi-example.org/logo.svg; a=https://bimi-example.org/cert.pem"]
                return ["v=spf1 -all"]

            res1 = passive_intel.lookup_domain_bundle(
                store,
                "bimi-example.org",
                dns_query=dns_q,
                ct_transport=lambda u, t: (200, json.dumps([{"not_before": "2020-01-01T00:00:00Z"}]).encode()),
                rdap_transport=lambda u, t: (200, json.dumps({"ldhName": "bimi-example.org", "events": []}).encode()),
                now=t0,
            )
            self.assertTrue(res1["dns"]["has_bimi"])
            self.assertTrue(res1["dns"]["bimi_has_vmc"])

            res2 = passive_intel.lookup_domain_bundle(store, "bimi-example.org", now=t0 + timedelta(hours=1))
            self.assertTrue(res2["cached"])
            self.assertTrue(res2["dns"]["has_bimi"])
            self.assertTrue(res2["dns"]["bimi_has_vmc"])
        finally:
            conn.close()


if __name__ == "__main__":
    unittest.main()
