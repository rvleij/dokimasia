"""Wave 3 W3.1: SQL 022, pull-only public threat feeds, and expanded NL brand domains."""
from email.message import EmailMessage
from hashlib import sha256
import unittest

from dokimasia import brand_domains, public_intel, signals
from dokimasia.store import Store, discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture


class Wave3PublicIntelOfflineTests(unittest.TestCase):
    def test_migration_022_discovered(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")

    def test_openphish_parser_excludes_shared_roots_and_ips_but_keeps_exact_subdomains(self):
        sample = "\n".join([
            "https://docs.google.com/forms/d/e/1FAIpQL/viewform",
            "https://sites.google.com/view/phish",
            "https://192.0.2.10/login",
            "https://netflix-clone-nine-beta-20.vercel.app/login",
            "https://djicameradrones.store/pay",
            "https://pages.dev/something",
        ])
        hosts = public_intel.parse_openphish_hosts(sample)
        self.assertEqual(hosts, ["djicameradrones.store", "netflix-clone-nine-beta-20.vercel.app"])
        self.assertTrue(public_intel.is_multi_tenant_host("netflix-clone-nine-beta-20.vercel.app"))
        self.assertFalse(public_intel.is_multi_tenant_host("djicameradrones.store"))

    def test_disposable_parser_and_signal_floors(self):
        doms = public_intel.parse_disposable_domains("# comment\nmailinator.com\n10minutemail.com\ngoogle.com\n")
        self.assertEqual(doms, ["10minutemail.com", "mailinator.com"])

        msg = EmailMessage()
        msg["From"] = "alice@mailinator.com"
        msg["To"] = "robin@example.com"
        msg["Subject"] = "Urgent document"
        msg.set_content("Check https://djicameradrones.store/verify now")

        sig = signals.rule_signals(
            msg,
            brands=tuple(brand_domains.VERIFIED),
            brand_domains=brand_domains.VERIFIED,
            authserv="mail.example.com",
            history_hits=0,
            sent_to=0,
            thread_level=0,
            trusted=(),
            public_intel={
                "disposable_sender": True,
                "disposable_domain": "mailinator.com",
                "openphish_hosts": [{"host": "djicameradrones.store", "multi_tenant": False}],
            },
        )
        self.assertEqual(sig["floor"], "review")
        self.assertFalse(sig["hard"])
        self.assertTrue(any("wegwerp-e-maildomein" in h for h in sig["hits"]))
        self.assertTrue(any("OpenPhish: djicameradrones.store" in h for h in sig["hits"]))

        sig_exact = signals.rule_signals(
            msg,
            brands=tuple(brand_domains.VERIFIED),
            brand_domains=brand_domains.VERIFIED,
            authserv="mail.example.com",
            history_hits=0,
            sent_to=0,
            thread_level=0,
            trusted=(),
            public_intel={
                "disposable_sender": False,
                "exact_url_matches": [
                    {"feed": "openphish_host", "host": "djicameradrones.store", "threat_kind": "phishing"},
                ],
                "openphish_hosts": [{"host": "djicameradrones.store", "multi_tenant": False}],
            },
        )
        self.assertEqual(sig_exact["floor"], "phishing")
        self.assertTrue(sig_exact["hard"])
        self.assertIn("public_intel_url_exact", sig_exact["signal_codes"])
        self.assertTrue(any("OpenPhish: djicameradrones.store" in h for h in sig_exact["hits"]))

    def test_expanded_nl_brands_catch_lookalikes(self):
        pool = brand_domains.flatten(brand_domains.VERIFIED)
        self.assertEqual(signals.lookalike("cjib-boete-betalen.com", pool), "cjib.nl")
        self.assertEqual(signals.lookalike("mijnoverheid-bericht.net", pool), "mijnoverheid.nl")
        self.assertIsNone(signals.lookalike("cjib.nl", pool))

    def test_public_intel_sync_exits_nonzero_when_table_missing_or_all_feeds_fail(self):
        import importlib.util
        from unittest.mock import MagicMock, patch

        spec = importlib.util.spec_from_file_location("public_intel_sync", ROOT / "scripts/public_intel_sync.py")
        sync_mod = importlib.util.module_from_spec(spec)
        assert spec and spec.loader
        spec.loader.exec_module(sync_mod)

        # Missing table -> return code 2 (never silent rc=0)
        fake_conn = MagicMock()
        fake_cur = fake_conn.cursor.return_value.__enter__.return_value
        fake_cur.fetchone.return_value = (False,)
        with patch.object(sync_mod.baseline, "resolve_dsn", return_value="dbname=test"), \
             patch.object(sync_mod.psycopg2, "connect", return_value=fake_conn):
            self.assertEqual(sync_mod.main(), 2)

        # Missing DSN -> return code 1
        with patch.object(sync_mod.baseline, "resolve_dsn", return_value=""):
            self.assertEqual(sync_mod.main(), 1)

        # All feeds failed -> status='failed' and return code 1
        fake_cur.fetchone.return_value = (True,)
        with patch.object(sync_mod.baseline, "resolve_dsn", return_value="dbname=test"), \
             patch.object(sync_mod.psycopg2, "connect", return_value=fake_conn), \
             patch.object(sync_mod, "_fetch_text", side_effect=OSError("offline")):
            self.assertEqual(sync_mod.main(), 1)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave3PublicIntelPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in ("013-profile-observation-evidence.sql", "014-profile-action-outbox.sql",
                         "015-profile-behavior-shadow.sql", "016-relation-baseline-v2.sql"):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-w3-022")

    def setUp(self):
        self.query("TRUNCATE dokimasia.public_threat_host, dokimasia.public_feed_sync RESTART IDENTITY CASCADE")

    def test_sql_022_sync_and_local_lookup(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration ORDER BY version")
            self.assertIn((1,), cur.fetchall())

        public_intel.replace_feed(self.admin, "disposable_email", ["mailinator.com", "yopmail.com"], sha256_hex=sha256(b"d").hexdigest())
        public_intel.replace_feed(self.admin, "openphish_host", ["bad-phish.store", "evil-1.pages.dev"], sha256_hex=sha256(b"o").hexdigest())

        store = Store(self.admin.dsn)
        store.mailbox = "robin@example.com"
        try:
            res = public_intel.check_local(store, "mailinator.com", ["bad-phish.store", "evil-1.pages.dev", "legit.nl"])
            self.assertTrue(res["disposable_sender"])
            self.assertEqual(res["disposable_domain"], "mailinator.com")
            self.assertEqual(
                res["openphish_hosts"],
                [{"host": "bad-phish.store", "multi_tenant": False}, {"host": "evil-1.pages.dev", "multi_tenant": True}],
            )
            # Atomic replace deactivates removed hosts cleanly
            public_intel.replace_feed(self.admin, "openphish_host", ["evil-1.pages.dev"], sha256_hex=sha256(b"o2").hexdigest())
            res2 = public_intel.check_local(store, "legit.nl", ["bad-phish.store", "evil-1.pages.dev"])
            self.assertFalse(res2["disposable_sender"])
            self.assertEqual(res2["openphish_hosts"], [{"host": "evil-1.pages.dev", "multi_tenant": True}])
        finally:
            store.close()


if __name__ == "__main__":
    unittest.main()
