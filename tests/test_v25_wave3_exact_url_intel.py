"""v2026.12.25 Wave 3: Exact URL-hash OpenPhish matching, bare-host demotion, unified host classifier & Migration 035."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from hashlib import sha256
import importlib.util
import json
import unittest
from unittest import mock

import psycopg2

from dokimasia import (
    classify,
    features,
    flag_investigation,
    investigator,
    migrate,
    passive_intel,
    policy,
    portal_pages,
    portal_read,
    public_intel,
    rdap,
    round_handoff,
    service_env,
    signals,
    web_verify,
)
from dokimasia.store import Store, migrate_schema
from tests.test_decisions_pg import ROOT, SOCKET, DecisionFixture, db, test_db_name


def _load_sync_module():
    spec = importlib.util.spec_from_file_location("public_intel_sync", ROOT / "scripts/public_intel_sync.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _mail(from_hdr: str, body: str, *, html: str = "", auth: str = "") -> EmailMessage:
    m = EmailMessage()
    m["From"] = from_hdr
    m["To"] = "reader@mailbox.test"
    m["Subject"] = "Document update"
    m["Date"] = "Tue, 29 Dec 2026 12:00:00 +0000"
    m["Message-ID"] = f"<{sha256((from_hdr + body + html).encode()).hexdigest()[:12]}@sender.test>"
    if auth:
        m["Authentication-Results"] = auth
    m.set_content(body)
    if html:
        m.add_alternative(html, subtype="html")
    return m


class Wave3ExactUrlOfflineTests(unittest.TestCase):
    def test_3_1_url_canonicalizer_contract_norm_v1(self):
        # Lowercase scheme/host, strip trailing dot, strip default ports, default empty path to '/'.
        self.assertEqual(
            public_intel.canonicalize_url_v1("HTTPS://Evil-Phish.TEST.:443"),
            ("https://evil-phish.test/", "evil-phish.test"),
        )
        self.assertEqual(
            public_intel.canonicalize_url_v1("HTTP://Evil-Phish.TEST:80/login?a=1"),
            ("http://evil-phish.test/login?a=1", "evil-phish.test"),
        )
        # Preserve non-default ports, path case, percent-encoding, and query string.
        self.assertEqual(
            public_intel.canonicalize_url_v1("https://bit.ly:8443/AbCdE%2F1?k=Val"),
            ("https://bit.ly:8443/AbCdE%2F1?k=Val", "bit.ly"),
        )
        self.assertNotEqual(
            public_intel.hash_canonical_url("https://bit.ly/AbCdE"),
            public_intel.hash_canonical_url("https://bit.ly/abcde"),
        )
        # Fragment contract: strip per-victim #email lures, preserve #/ SPA hash-routes!
        self.assertEqual(
            public_intel.hash_canonical_url("https://evil-phish.test/login#victim@corp.example"),
            public_intel.hash_canonical_url("https://evil-phish.test/login"),
        )
        self.assertEqual(
            public_intel.canonicalize_url_v1("https://app.pages.dev/#/phish-login"),
            ("https://app.pages.dev/#/phish-login", "app.pages.dev"),
        )
        self.assertNotEqual(
            public_intel.hash_canonical_url("https://app.pages.dev/#/phish-login"),
            public_intel.hash_canonical_url("https://app.pages.dev/#/home"),
        )
        # Userinfo stripped so credential-spoof prefix still matches exact OpenPhish URL.
        self.assertEqual(
            public_intel.hash_canonical_url("https://bank.example@evil-phish.test/login"),
            public_intel.hash_canonical_url("https://evil-phish.test/login"),
        )
        # IPv4, IPv6, and IDNA hosts supported cleanly BEFORE any shared-host/IP exclusions.
        self.assertEqual(
            public_intel.canonicalize_url_v1("http://203.0.113.10:80/webmail"),
            ("http://203.0.113.10/webmail", "203.0.113.10"),
        )
        self.assertEqual(
            public_intel.canonicalize_url_v1("https://[2001:0db8::1]:443/verify"),
            ("https://[2001:db8::1]/verify", "2001:db8::1"),
        )
        self.assertEqual(
            public_intel.canonicalize_url_v1("https://münchen.example/login"),
            ("https://xn--mnchen-3ya.example/login", "xn--mnchen-3ya.example"),
        )
        # Non-HTTP(S) / control-char / IPv6 zone-ID inputs rejected cleanly (including allow_schemeless=True).
        for bad in (
            "mailto:a@b.test",
            "javascript:a@example.com",
            "data:text/html,foo",
            "ftp://files.test/a",
            "https://a.test/\r\nx",
            "http://[fe80::1%ETH0]/a",
            "http://[fe80::1%eth0 ]/a",
            f"http://[fe80::1%{'a' * 300}]/a",
            "",
        ):
            self.assertIsNone(public_intel.canonicalize_url_v1(bad), bad)
            self.assertIsNone(public_intel.canonicalize_url_v1(bad, allow_schemeless=True), bad)
        # Schemeless host:port and bracketed IPv6 still canonicalize cleanly when allow_schemeless=True.
        self.assertEqual(
            public_intel.canonicalize_url_v1("evil-phish.test:8080/login", allow_schemeless=True),
            ("https://evil-phish.test:8080/login", "evil-phish.test"),
        )
        self.assertEqual(
            public_intel.canonicalize_url_v1("[2001:db8::1]/login", allow_schemeless=True),
            ("https://[2001:db8::1]/login", "2001:db8::1"),
        )

    def test_3_2_unified_shared_host_classifier_and_rdap_web_verify_gates(self):
        # Unified classifier catches multi-tenant suffixes, abused SaaS, shorteners, shared roots, freemail.
        for host in (
            "evil.pages.dev",
            "tenant.vercel.app",
            "attacker.blob.core.windows.net",
            "docs.google.com",
            "org.sharepoint.com",
            "phish.notion.site",
            "landing.glitch.me",
            "carrd.co",
            "bio.link",
            "beacons.ai",
            "we.tl",
            "1drv.ms",
            "forms.gle",
            "bit.ly",
            "amzn.to",
            "c.gle",
            "g.co",
            "gmail.com",
            "dropbox.com",
            "docusign.net",
        ):
            with self.subTest(shared_host=host):
                self.assertTrue(features.is_shared_or_multi_tenant_host(host))
        self.assertTrue(features.is_multi_tenant_host("attacker.blob.core.windows.net"))
        self.assertTrue(features.is_bare_host_feed_excluded("blob.core.windows.net"))
        self.assertFalse(features.is_bare_host_feed_excluded("attacker.blob.core.windows.net"))

        # Dedicated SMB and exclusive brands are NOT classified as shared platforms,
        # while paypal.com/apple.com remain excluded from bare-host feeds.
        for dedicated in ("bakery-example.nl", "supplier-corp.de", "paypal.com", "apple.com"):
            self.assertFalse(features.is_shared_or_multi_tenant_host(dedicated))
        self.assertTrue(features.is_bare_host_feed_excluded("paypal.com"))
        self.assertTrue(features.is_bare_host_feed_excluded("apple.com"))
        self.assertTrue(features.is_bare_host_feed_excluded("docs.google.com"))
        self.assertTrue(features.is_bare_host_feed_excluded("pages.dev"))
        # Tenant subdomains still allowed in bare-host table (marked multi_tenant=True).
        self.assertFalse(features.is_bare_host_feed_excluded("evil-123.pages.dev"))

        # RDAP short-circuits shared/abused-SaaS/shortener platforms with ZERO transport calls.
        boom = mock.MagicMock(side_effect=AssertionError("RDAP transport must not be called for shared platforms"))
        for dom in ("carrd.co", "notion.site", "bit.ly", "sharepoint.com", "dropbox.com"):
            res = rdap.fetch_domain_age(dom, transport=boom)
            self.assertEqual(res["status"], "unavailable")
            self.assertEqual(res["reason"], "shared_platform_host")
            lk = rdap.lookup_domain_age(None, dom, transport=boom)
            self.assertEqual(lk["reason"], "shared_platform_host")
            ok_slot, pre = rdap.reserve_live_rdap_slot(None, dom)
            self.assertFalse(ok_slot)
            self.assertEqual(pre["reason"], "shared_platform_host")
        boom.assert_not_called()

        # Passive intel, aged-domain proof, and web_verify all refuse shared/abused-SaaS platforms.
        for dom in ("carrd.co", "dropbox.com", "sharepoint.com", "bit.ly"):
            bundle = passive_intel.lookup_sender_age_posture_r1(None, dom)
            self.assertFalse(bundle["eligible"], dom)
        aged_entry = {
            "rdap": {"status": "ok", "age_days": 3000, "young": False},
            "ct": {"ct_status": "ok", "ct_age_days": 3000, "ct_young": False},
            "dns": {"has_mx": True, "has_spf": True, "has_dmarc": True, "dmarc_policy": "reject"},
            "vt": {},
        }
        for dom in ("carrd.co", "notion.site", "glitch.me", "dropbox.com", "sharepoint.com"):
            self.assertIsNone(investigator._valid_aged_domain_proof(dom, aged_entry))
            self.assertIsNone(investigator._aged_domain_entry({"domain_intel": {dom: aged_entry}}, dom))
        for dom in ("carrd.co", "dropbox.com", "sharepoint.com"):
            wv = web_verify.verify_iban_on_sender_domain(
                None,
                "alice@example.test",
                sender_domain=dom,
                iban="NL91ABNA0417164300",
                auth={"dmarc": "pass"},
                cfg={"allow_canonical_domain_fetch": True},
            )
            self.assertFalse(wv["verified"], dom)
            self.assertEqual(wv["reason"], "non_public_domain", dom)

    def test_3_3_paired_sequences_exact_url_vs_bare_host_demotion_and_fail_closed(self):
        # Parse OpenPhish feed: exact URLs hashed BEFORE shared/IP exclusions; bare hosts exclude roots & IPs.
        sample_feed = "\n".join([
            "https://local-bakery.example/wp-content/uploads/phish.html",
            "https://docs.google.com/forms/d/e/phish123",
            "https://evil-tenant.pages.dev/reset",
            "https://bit.ly/PhishCase",
            "http://203.0.113.10/webmail",
        ])
        bare_hosts, url_hashes = public_intel.parse_openphish_feed(sample_feed)
        self.assertEqual(bare_hosts, ["evil-tenant.pages.dev", "local-bakery.example"])
        self.assertEqual(len(url_hashes), 5)
        hash_by_host = {h for _, h in url_hashes}
        self.assertEqual(
            hash_by_host,
            {"local-bakery.example", "docs.google.com", "evil-tenant.pages.dev", "bit.ly", "203.0.113.10"},
        )

        # Paired sequence A: Compromised SMB domain `local-bakery.example`
        # Turn 1 (benign invoice link on bare host, NOT the phishing URL): Level-1 review (not auto-quarantined).
        m_smb = _mail(
            "Local Bakery <billing@local-bakery.example>",
            "Your invoice: https://local-bakery.example/invoice/2026",
            auth="mx.mailbox.test; dkim=pass header.d=local-bakery.example; dmarc=pass header.from=local-bakery.example",
        )
        pi_bare = {
            "disposable_sender": False,
            "exact_url_matches": [],
            "openphish_hosts": [{"host": "local-bakery.example", "multi_tenant": False}],
        }
        sig_bare = signals.rule_signals(m_smb, authserv="mx.mailbox.test", public_intel=pi_bare)
        self.assertEqual(sig_bare["floor"], "review")
        self.assertFalse(sig_bare["hard"])
        self.assertIn("openphish_host", sig_bare["signal_codes"])
        self.assertNotIn("public_intel_url_exact", sig_bare["signal_codes"])
        self.assertFalse(policy.is_high_confidence_hard(sig_bare))
        plan_bare = policy.plan_action(
            policy.decide(classify.Verdict(verdict="safe", confidence=0.92), sig_bare),
            sig_bare,
            target_folder=policy.DEFAULT_QUARANTINE_FOLDER,
        )
        self.assertEqual(plan_bare.kind, "flag_inbox")
        self.assertEqual(plan_bare.level, 1)

        # Stage-2 on bare openphish_host:
        # - Missing link_history -> KEPT for human review (even with Sent proof!).
        inv_safe = {"verdict": "safe", "confidence": 0.93}
        v_safe = classify.Verdict(verdict="safe", confidence=0.92, category="notification")
        r_no_hist = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_bare,
            verdict_obj=v_safe, payment={}, inv_result=inv_safe,
            pub_intel=pi_bare,
            link_history=[],
            tool_evidence={
                "sent_solicitation_proof": True,
                "tool_outcomes": [{"tool": "get_thread_history", "status": "corroborated"}],
            },
        )
        self.assertEqual(r_no_hist["outcome"], "keep_human")
        self.assertEqual(r_no_hist.get("blocked_reason"), "public_intel_match")

        # - Grounded host-specific link_history + zero asks/vetoes -> CLEARS cleanly!
        r_grounded = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_bare,
            verdict_obj=v_safe, payment={}, inv_result=inv_safe,
            pub_intel=pi_bare,
            link_history=["local-bakery.example"],
            tool_evidence={"tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
        )
        self.assertEqual(r_grounded["outcome"], "soft_clear")

        # - Bare openphish_host MUST NEVER auto-observe a first-time IBAN (even with link_history!).
        r_iban = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_bare,
            verdict_obj=classify.Verdict(verdict="safe", confidence=0.92, category="bill"),
            payment={"accounts": [{"iban": "NL00TEST0123456789", "quoted": False}], "unknown_accounts": ["NL00TEST0123456789"]},
            inv_result={"verdict": "safe", "confidence": 0.95, "iban_context_logical": True},
            pub_intel=pi_bare,
            link_history=["local-bakery.example"],
            relation={"in_n": 10, "out_n": 3, "in_junk": 0},
            tool_evidence={"tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
        )
        self.assertEqual(r_iban["outcome"], "keep_human")

        # Turn 2 (adversarial pivot to exact OpenPhish URL on the SAME SMB domain): Level 3 hard phishing!
        pi_exact = {
            "disposable_sender": False,
            "exact_url_matches": [
                {"feed": "openphish_host", "host": "local-bakery.example", "threat_kind": "phishing", "multi_tenant": False},
            ],
            "openphish_hosts": [{"host": "local-bakery.example", "multi_tenant": False}],
        }
        sig_exact = signals.rule_signals(m_smb, authserv="mx.mailbox.test", public_intel=pi_exact)
        self.assertEqual(sig_exact["floor"], "phishing")
        self.assertTrue(sig_exact["hard"])
        self.assertIn("public_intel_url_exact", sig_exact["signal_codes"])
        self.assertNotIn("openphish_host", sig_exact["signal_codes"])
        self.assertTrue(policy.is_high_confidence_hard(sig_exact))
        plan_exact = policy.plan_action(
            policy.decide(classify.Verdict(verdict="safe", confidence=0.99), sig_exact),
            sig_exact,
            target_folder=policy.DEFAULT_QUARANTINE_FOLDER,
        )
        self.assertEqual(plan_exact.kind, "quarantine_move")
        self.assertEqual(plan_exact.level, 3)

        # Stage-2 NEVER clears exact URL match even with link_history + Sent proof!
        r_exact_blocked = investigator.verify_evidence_contract(
            phase1_level=3, phase1_verdict="phishing", signals=sig_exact,
            verdict_obj=v_safe, payment={}, inv_result=inv_safe,
            pub_intel=pi_exact,
            link_history=["local-bakery.example"],
            tool_evidence={
                "sent_solicitation_proof": True,
                "tool_outcomes": [{"tool": "get_sender_history", "status": "corroborated"}],
            },
        )
        self.assertEqual(r_exact_blocked["outcome"], "keep_human")
        self.assertIn("public_intel_match", r_exact_blocked.get("blocked_reasons") or [])

        # Fail-closed invariant: omitting pub_intel when signal_codes carries openphish_host NEVER clears!
        r_missing_pi = investigator.verify_evidence_contract(
            phase1_level=1, phase1_verdict="review", signals=sig_bare,
            verdict_obj=v_safe, payment={}, inv_result=inv_safe,
            pub_intel=None,
            link_history=["local-bakery.example"],
            tool_evidence={"tool_outcomes": [{"tool": "get_sender_history", "status": "observed"}]},
        )
        self.assertEqual(r_missing_pi["outcome"], "keep_human")
        self.assertIn("public_intel_match", r_missing_pi.get("blocked_reasons") or [])
        fl_missing = flag_investigation.evaluate_lowering(
            report={"first": {"level": 1}}, sig=sig_bare, verdict=v_safe,
            payment={}, pub_intel=None, link_history=["local-bakery.example"],
        )
        self.assertFalse(fl_missing.allowed)
        self.assertEqual(fl_missing.blocked_reason, "public_intel_match")

        # Fail-closed invariant: unparseable exact_url_matches or openphish_hosts co-occurring
        # with soft hits (openphish_hosts / disposable_sender) MUST still fail closed!
        for bad_combo in (
            {
                "exact_url_matches": [{"feed": "unknown_future_feed", "host": "local-bakery.example"}],
                "openphish_hosts": [{"host": "local-bakery.example", "multi_tenant": False}],
            },
            {
                "exact_url_matches": [{"feed": "unknown_future_feed", "host": "local-bakery.example"}],
                "disposable_sender": True,
                "disposable_domain": "temp-mail.test",
            },
            {
                "openphish_hosts": [{"bad_field": "missing_host"}],
                "disposable_sender": True,
                "disposable_domain": "temp-mail.test",
            },
        ):
            cls_bad = public_intel.classify_public_intel(bad_combo)
            self.assertTrue(cls_bad["unclassified_legacy"], bad_combo)
            r_bad = investigator.verify_evidence_contract(
                phase1_level=1, phase1_verdict="review", signals=sig_bare,
                verdict_obj=v_safe, payment={}, inv_result=inv_safe,
                pub_intel=bad_combo,
                link_history=["local-bakery.example"],
                relation={"in_n": 5, "out_n": 2, "in_junk": 0},
                tool_evidence={
                    "sent_solicitation_proof": True,
                    "tool_outcomes": [{"tool": "get_sender_history", "status": "corroborated"}],
                },
            )
            self.assertEqual(r_bad["outcome"], "keep_human", bad_combo)
            self.assertEqual(r_bad["reason"], "public_intel_match", bad_combo)

        # Calibration tag deduplication: exact URL hit on local-bakery.example does NOT double-tag openphish_host.
        tags_exact_only = signals.extract_signal_tags({"public_intel": pi_exact})
        self.assertIn("public_intel_url_exact", tags_exact_only)
        self.assertNotIn("openphish_host", tags_exact_only)
        tags_mixed = signals.extract_signal_tags({
            "public_intel": {
                **pi_exact,
                "openphish_hosts": [
                    {"host": "local-bakery.example", "multi_tenant": False},
                    {"host": "other-bare-host.test", "multi_tenant": False},
                ],
            }
        })
        self.assertIn("public_intel_url_exact", tags_mixed)
        self.assertIn("openphish_host", tags_mixed)

        # Round handoff preserves privacy-safe exact_url_matches (zero raw URLs, zero 64-hex hashes).
        view = round_handoff.build_independent_model_view(
            facts=features.sender_facts(m_smb),
            auth={"dmarc": "pass", "dkim": "pass"},
            signals=sig_exact,
            payment={},
            links=[],
            pub_intel={**pi_exact, "url_hash_coverage": "full"},
        )
        dossier_json = json.dumps(view.dossier)
        self.assertIn("exact_url_matches", view.dossier["public_intel"])
        self.assertTrue(view.dossier["public_intel"]["hard_block"])
        self.assertEqual(view.dossier["public_intel"]["url_hash_coverage"], "full")
        self.assertNotIn("wp-content", dossier_json)
        self.assertNotIn("url_sha256", dossier_json)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Wave3ExactUrlPgTests(DecisionFixture, unittest.TestCase):
    MB = "w3user@example.test"
    MB_PW = "w3user-rls-pw-1"
    OPS_PW = "w3ops-pw-1"
    CARDS_PW = "w3cards-pw-1"
    MON_PW = "w3mon-pw-1"
    BKP_PW = "w3bkp-pw-1"

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        migrate_schema(cls.admin, commit="test-v25-w3")

    def _role_dsn(self, role: str, pw: str) -> str:
        from pathlib import Path
        sock = str(Path(SOCKET).resolve())
        return service_env.build_pg_uri(
            user=role, password=pw, host=sock, port="5432", dbname=test_db_name(),
        )

    def _cleanup(self) -> None:
        with closing(psycopg2.connect(self._admin_dsn(), options="-c search_path=dokimasia,public")) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("DELETE FROM dokimasia.mailbox_role_binding WHERE role_name = 'dokimasia_mb_w3'")
                cur.execute("DELETE FROM dokimasia.public_threat_url_hash")
                cur.execute("DELETE FROM dokimasia.public_threat_host")
                cur.execute("DELETE FROM dokimasia.public_feed_sync WHERE feed IN ('openphish_host', 'disposable_email')")
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = 'dokimasia_mb_w3'")
                if cur.fetchone():
                    cur.execute("DROP ROLE dokimasia_mb_w3")

    def _admin_dsn(self) -> str:
        from pathlib import Path
        sock = str(Path(SOCKET).resolve())
        return f"host={sock} dbname={test_db_name()} user=postgres"

    def test_3_4_migration_035_grants_exact_url_lookup_prune_and_legacy_coverage(self):
        self.addCleanup(self._cleanup)
        # Re-run migration 035 idempotently + provision runtime & bound mailbox roles.
        mig_sql = (ROOT / "deploy/sql/035-public-intel-v2-url-hashes.sql").read_text(encoding="utf-8")
        with closing(psycopg2.connect(self._admin_dsn(), options="-c search_path=dokimasia,public")) as conn:
            migrate.ensure_roles_and_schema(
                conn,
                ops_password=self.OPS_PW,
                cards_password=self.CARDS_PW,
                monitor_password=self.MON_PW,
                backup_password=self.BKP_PW,
            )
            migrate.provision_mailbox_roles(conn, [("w3", self.MB, self.MB_PW)])
            with conn, conn.cursor() as cur:
                cur.execute(mig_sql)

        # 1. Pre-v2 host-only snapshot reports `url_hash_coverage == "host_only_legacy"`.
        with closing(psycopg2.connect(self._role_dsn("dokimasia_ops", self.OPS_PW))) as ops_conn:
            public_intel.replace_feed(
                ops_conn, "openphish_host", ["legacy-smb.test"], sha256_hex=sha256(b"leg").hexdigest(),
            )
        w3_store = Store(self._role_dsn("dokimasia_mb_w3", self.MB_PW))
        w3_store.mailbox = self.MB
        self.addCleanup(w3_store.close)
        r_legacy = public_intel.check_local(
            w3_store, "sender.test", ["legacy-smb.test"], link_urls=["https://legacy-smb.test/a"],
        )
        self.assertEqual(r_legacy["url_hash_coverage"], "host_only_legacy")
        self.assertEqual(r_legacy["exact_url_matches"], [])
        self.assertEqual(r_legacy["openphish_hosts"], [{"host": "legacy-smb.test", "multi_tenant": False}])

        # 2. Full v2 sync runs cleanly under least-privilege `dokimasia_ops` role.
        sync_mod = _load_sync_module()
        feed_text = "\n".join([
            "https://evil-tenant.pages.dev/reset-pass",
            "https://docs.google.com/forms/d/e/1FAIpQLPhishOnly",
            "https://bit.ly/PhishShort",
            "https://app.pages.dev/#/phish-route",
            "http://203.0.113.10/login",
            "https://[2001:db8::1]/signin",
            "https://smb-victim.test/wp-content/phish.html",
            "http://[fe80::1%ETH0]/bad-zone",
            f"http://[fe80::1%{'z' * 300}]/oversized-zone",
            "mailto:user@clean-domain.example",
            "javascript:a@clean-domain.example",
        ])
        disp_text = "mailinator.test\n"

        def _fake_fetch(url: str) -> tuple[str, str]:
            body = disp_text if "disposable" in url else feed_text
            return body, sha256(body.encode()).hexdigest()

        with closing(psycopg2.connect(self._role_dsn("dokimasia_ops", self.OPS_PW))) as ops_conn:
            rep = sync_mod.sync_all(ops_conn, fetcher=_fake_fetch, enabled=True)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["feeds"]["openphish_host"]["url_hash_count"], 7)
        self.assertEqual(rep["feed_health"]["openphish_host"]["url_hash_coverage"], "full")

        # 3. Bound worker (`dokimasia_mb_w3`) reads exact URL matches across shared hosts, shorteners,
        #    SPA hash-routes, IPs, and per-victim `#email` fragments — ZERO false matches on benign siblings!
        r_hits = public_intel.check_local(
            w3_store,
            "sender.test",
            ["docs.google.com", "bit.ly", "evil-tenant.pages.dev", "smb-victim.test"],
            link_urls=[
                "https://docs.google.com/forms/d/e/1FAIpQLPhishOnly#victim@corp.test",
                "https://bit.ly/PhishShort",
                "https://app.pages.dev/#/phish-route",
                "http://203.0.113.10:80/login",
                "https://[2001:0db8::1]:443/signin",
            ],
        )
        self.assertEqual(r_hits["url_hash_coverage"], "full")
        matched_hosts = {e["host"] for e in r_hits["exact_url_matches"]}
        self.assertEqual(
            matched_hosts,
            {"docs.google.com", "bit.ly", "app.pages.dev", "203.0.113.10", "2001:db8::1"},
        )
        # Privacy check: zero raw URLs and zero 64-hex digests in check_local() output!
        serialized = json.dumps(r_hits)
        self.assertNotIn("1FAIpQLPhishOnly", serialized)
        self.assertNotIn("PhishShort", serialized)
        self.assertNotIn("url_sha256", serialized)

        # Benign sibling URLs on the EXACT same shared platforms / shorteners / SPA host -> ZERO matches!
        r_benign = public_intel.check_local(
            w3_store,
            "sender.test",
            ["docs.google.com", "bit.ly", "app.pages.dev", "good-tenant.pages.dev"],
            link_urls=[
                "https://docs.google.com/forms/d/e/LegitSurvey",
                "https://bit.ly/phishshort",  # different case!
                "https://app.pages.dev/#/home",
                "https://good-tenant.pages.dev/docs",
                "http://203.0.113.10/status",
            ],
        )
        self.assertEqual(r_benign["exact_url_matches"], [])
        self.assertEqual(r_benign["openphish_hosts"], [{"host": "app.pages.dev", "multi_tenant": True}])

        # Compromised SMB bare-host match on legit path: openphish_hosts hits, exact_url_matches is empty!
        r_smb = public_intel.check_local(
            w3_store,
            "sender.test",
            ["smb-victim.test"],
            link_urls=["https://smb-victim.test/invoices/2026"],
        )
        self.assertEqual(r_smb["exact_url_matches"], [])
        self.assertEqual(r_smb["openphish_hosts"], [{"host": "smb-victim.test", "multi_tenant": False}])

        # 4. TTL expiry (>72h) and disabled feature flag suppress BOTH exact_url_matches and openphish_hosts.
        future = datetime.now(timezone.utc) + timedelta(hours=80)
        r_exp = public_intel.check_local(
            w3_store, "sender.test", ["smb-victim.test"],
            link_urls=["https://docs.google.com/forms/d/e/1FAIpQLPhishOnly"],
            now=future,
        )
        self.assertEqual(r_exp["exact_url_matches"], [])
        self.assertEqual(r_exp["openphish_hosts"], [])
        self.assertIn("openphish_host", r_exp["stale_feeds"])

        r_dis = public_intel.check_local(
            w3_store, "sender.test", ["smb-victim.test"],
            link_urls=["https://docs.google.com/forms/d/e/1FAIpQLPhishOnly"],
            enabled=False,
        )
        self.assertTrue(r_dis["disabled"])
        self.assertEqual(r_dis["exact_url_matches"], [])
        self.assertEqual(r_dis["openphish_hosts"], [])

        # 5. Inactive URL-hash pruning (>30d) inside replace_feed().
        old_hash = sha256(b"https://old-inactive.test/p").hexdigest()
        recent_hash = sha256(b"https://recent-inactive.test/p").hexdigest()
        with closing(psycopg2.connect(self._admin_dsn())) as adm, adm, adm.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.public_threat_url_hash(
                    feed, norm_version, url_sha256, host, threat_kind, first_seen, last_seen, active
                ) VALUES
                    ('openphish_host', 1, %s, 'old-inactive.test', 'phishing', now() - interval '45 days', now() - interval '35 days', false),
                    ('openphish_host', 1, %s, 'recent-inactive.test', 'phishing', now() - interval '10 days', now() - interval '5 days', false)""",
                (old_hash, recent_hash),
            )
        with closing(psycopg2.connect(self._role_dsn("dokimasia_ops", self.OPS_PW))) as ops_conn:
            res_prune = sync_mod.sync_all(ops_conn, fetcher=_fake_fetch, enabled=True)
        self.assertGreaterEqual(res_prune["feeds"]["openphish_host"]["url_hashes_pruned"], 1)
        with closing(psycopg2.connect(self._admin_dsn())) as adm, adm.cursor() as cur:
            cur.execute(
                "SELECT url_sha256 FROM dokimasia.public_threat_url_hash WHERE url_sha256 = ANY(%s)",
                ([old_hash, recent_hash],),
            )
            remaining = {r[0] for r in cur.fetchall()}
        self.assertNotIn(old_hash, remaining)
        self.assertIn(recent_hash, remaining)

        # 6. Strict least-privilege role boundary verification on `dokimasia.public_threat_url_hash`:
        #    - Worker role: SELECT allowed, INSERT denied.
        with closing(psycopg2.connect(self._role_dsn("dokimasia_mb_w3", self.MB_PW))) as wconn, wconn.cursor() as cur:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                cur.execute(
                    "INSERT INTO dokimasia.public_threat_url_hash(feed, norm_version, url_sha256, host) VALUES ('openphish_host', 1, repeat('a', 64), 'x.test')"
                )
            wconn.rollback()
        #    - Backup role: SELECT allowed, DELETE denied.
        with closing(psycopg2.connect(self._role_dsn("dokimasia_backup", self.BKP_PW))) as bconn, bconn.cursor() as cur:
            cur.execute("SELECT count(*) FROM dokimasia.public_threat_url_hash")
            self.assertGreaterEqual(int(cur.fetchone()[0]), 7)
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM dokimasia.public_threat_url_hash")
            bconn.rollback()
        #    - Portal (`dokimasia_cards`) and `dokimasia_monitor`: ZERO access to `public_threat_url_hash`!
        for denied_role, pw in (("dokimasia_cards", self.CARDS_PW), ("dokimasia_monitor", self.MON_PW)):
            with closing(psycopg2.connect(self._role_dsn(denied_role, pw))) as dconn, dconn.cursor() as cur:
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute("SELECT count(*) FROM dokimasia.public_threat_url_hash")
                dconn.rollback()

        #    - Portal `inspect_feed_health()` / `portal_read` still works cleanly under `dokimasia_cards`
        #      even after a failed sync attempt (verifies has_table_privilege guard!).
        with closing(psycopg2.connect(self._role_dsn("dokimasia_ops", self.OPS_PW))) as ops_conn:
            public_intel.record_sync_failure(ops_conn, "openphish_host", "URLError")
        with closing(psycopg2.connect(self._role_dsn("dokimasia_cards", self.CARDS_PW))) as cards_conn:
            with cards_conn.cursor() as cur:
                health = public_intel.inspect_feed_health(cur, enabled=True)
            self.assertEqual(health["openphish_host"]["state"], "failing_usable")
            self.assertEqual(health["openphish_host"]["url_hash_count"], 7)
            self.assertEqual(health["openphish_host"]["url_hash_coverage"], "full")
            cards_conn.rollback()
            from tests.instance_fixture import FIXTURE_PATH
            with mock.patch.dict("os.environ", {"DOKIMASIA_INSTANCE_CONFIG": str(FIXTURE_PATH)}, clear=False):
                stats = portal_read.statistics_overview(cards_conn, ["robin"])
                by_f = {f["feed"]: f for f in stats["feeds"]}
                self.assertEqual(by_f["openphish_host"]["url_hash_count"], 7)
                self.assertEqual(by_f["openphish_host"]["url_hash_coverage"], "full")
                html = portal_pages.statistics(stats, ["robin"], "")
                self.assertIn("OpenPhish", html)


if __name__ == "__main__":
    unittest.main()
