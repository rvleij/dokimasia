"""PostgreSQL integration tests for Workstreams A1, B, C, and D under least-privilege `dokimasia_cards`.

Covers:
- Migration 003 application & idempotency on top of 001 + 002
- Workstream A1: hard_veto vs profile_missing persistence under profile_answer_policy
- Workstream B: portal_link_host_candidate, portal_approve_link_host, portal_revoke_link_host,
  tampered host/basis, cross-mailbox ACL, unflag_restore, Learning tab, and immediate re-flag on revoke
- Workstream C: portal_sister_domain_candidate, portal_approve_sister_domain, portal_revoke_sister_domain,
  tampered domain/basis, cross-mailbox ACL, operator CLI list/revoke, and immediate re-flag on revoke
- Workstream D: passive_cname_cache PG caching in lookup_cname_chain
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from email.message import EmailMessage
import json
import time
import unittest

import psycopg2

from dokimasia import (
    decision_read,
    decisions,
    i18n,
    passive_intel,
    portal_pages,
    portal_read,
    profile_observation,
    review_feedback,
    signals,
)
from dokimasia.store import Store, migrate_schema, verify_migrations
from scripts import manage_trusted_domains as trust_cli
from tests.test_decisions_pg import ACL, DecisionFixture, PARTNER, ROBIN, SECRET, SOCKET, db, test_db_name


def _sample_profile(*, veto: bool = True, isolated: bool = False) -> dict:
    return {
        "version": review_feedback.VERSION,
        "pattern_key": "b" * 64,
        "isolated": isolated,
        "shape": "newsletter/marketing|a0l1|txt|in",
        "coarse": "v1:a0:l1:r0",
        "reply": "",
        "auth": ["pass", "pass", "pass"],
        "links": [],
        "attachment": False,
        "payment": False,
        "asks": [],
        "model": "safe",
        "category": "newsletter",
        "codes": ["link-text:hard"] if veto else [],
        "veto": veto,
    }


def _newsletter_msg(sender: str, href: str, anchor: str, dmarc: str = "pass") -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "robin@example.com"
    msg["Subject"] = "Update"
    msg["Message-ID"] = "<live-test@example.test>"
    msg["Authentication-Results"] = f"mail.example.com; spf=pass; dkim=pass; dmarc={dmarc}"
    msg.set_content("Text")
    msg.add_alternative(f'<a href="{href}">{anchor}</a>', subtype="html")
    return msg


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class MultiDomainTrustPortalPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        migrate_schema(cls.admin, commit="test-003-first")
        # Idempotency check
        migrate_schema(cls.admin, commit="test-003-second")

    def setUp(self):
        self.query(
            "TRUNCATE decision_audit, decision_review_result, decision, research_ready, alerts, mail, "
            "card_action, contact, meta, escalations, ledger_reputation, ledger_novelty_ok, "
            "payment_anchors, payment_observations, ledger_bills, "
            "trusted_link_hosts, trusted_sister_domains, passive_cname_cache, "
            "profile_scope RESTART IDENTITY CASCADE"
        )
        self.assertEqual(verify_migrations(self.admin.cursor()), [])

    def _seed_mail_decision(
        self,
        *,
        uid: int,
        mailbox: str = "robin@example.com",
        sender: str = "news@mail.acme-news.example",
        mid: str = "<m1@acme-news.example>",
        subject: str = "Weekly update",
        evidence: dict,
    ) -> int:
        from_domain = sender.split("@", 1)[1].lower()
        self.query(
            "INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,from_domain,message_id,subject,"
            "first_seen,status,verdict,category,decision_evidence) "
            "VALUES(%s,17,%s,%s,%s,%s,%s,%s,'classified','safe','newsletter',%s)",
            (mailbox, uid, sender, from_domain, mid, subject, time.time(), json.dumps(evidence)),
        )
        return self.mail(uid=uid, kind="high", mailbox=mailbox, addr=sender, mid=mid)

    def _link_host_evidence(
        self,
        *,
        sender_domain: str = "acme-news.example",
        href_host: str = "clicks.parent-org.example",
        anchor_domain: str | None = None,
        dmarc: str = "pass",
        high_confidence_hard: bool = False,
        signal_codes: list[str] | None = None,
        candidates: list[dict] | None = None,
        review_profile: dict | None = None,
    ) -> dict:
        ev = {
            "version": 1,
            "floor": "suspicious",
            "effective_level": 2,
            "hard": True,
            "high_confidence_hard": high_confidence_hard,
            "hard_hits": [f"linktekst www.{sender_domain} -> {href_host}"],
            "hits": [f"linktekst www.{sender_domain} wijst naar {href_host}"],
            "signal_codes": signal_codes if signal_codes is not None else ["link_text_mismatch"],
            "raises": [{"before": "safe", "floor": "suspicious",
                        "reasons": [f"linktekst www.{sender_domain} wijst naar {href_host}"],
                        "hits": [f"linktekst www.{sender_domain} wijst naar {href_host}"]}],
            "display_risk": {"auth": {"spf": "pass", "dkim": "pass", "dmarc": dmarc}, "spam_score": -1.2},
            "link_host_candidates": candidates if candidates is not None else [{
                "sender_domain": sender_domain,
                "href_host": href_host,
                "anchor_domain": anchor_domain if anchor_domain is not None else sender_domain,
                "href_domain": "parent-org.example",
            }],
            "investigation": {
                "id": "inv-lh", "version": 1, "completed": True,
                "checks": [], "summary": "Hard signal; human decides.", "verdict": "onbeslist",
                "first": {"reasons": [f"linktekst www.{sender_domain} wijst naar {href_host}"]},
            },
        }
        if review_profile is not None:
            ev["review_profile"] = review_profile
        return ev

    def _sister_domain_evidence(
        self,
        *,
        sender_domain: str = "groundnews.email",
        related_domain: str = "ground-news.com",
        dmarc: str = "pass",
        high_confidence_hard: bool = False,
        signal_codes: list[str] | None = None,
        candidates: list[dict] | None = None,
    ) -> dict:
        return {
            "version": 1,
            "floor": "suspicious",
            "effective_level": 2,
            "hard": True,
            "high_confidence_hard": high_confidence_hard,
            "hard_hits": [f"lookalike van bekend contactdomein ({sender_domain} lijkt op {related_domain})"],
            "hits": [f"lookalike van bekend contactdomein ({sender_domain} lijkt op {related_domain})"],
            "signal_codes": signal_codes if signal_codes is not None else ["personal_domain_lookalike"],
            "raises": [{"before": "safe", "floor": "suspicious",
                        "reasons": [f"lookalike van bekend contactdomein ({sender_domain} lijkt op {related_domain})"],
                        "hits": [f"lookalike van bekend contactdomein ({sender_domain} lijkt op {related_domain})"]}],
            "display_risk": {"auth": {"spf": "pass", "dkim": "pass", "dmarc": dmarc}, "spam_score": -0.5},
            "sister_domain_candidates": candidates if candidates is not None else [{
                "sender_domain": sender_domain,
                "related_domain": related_domain,
            }],
            "investigation": {
                "id": "inv-sd", "version": 1, "completed": True,
                "checks": [], "summary": "Hard signal; human decides.", "verdict": "onbeslist",
                "first": {"reasons": [f"lookalike van bekend contactdomein ({sender_domain} lijkt op {related_domain})"]},
            },
        }

    def test_least_privilege_cards_role_cannot_touch_base_tables_directly(self):
        with closing(db("dokimasia_cards")) as conn, conn.cursor() as cur:
            for tbl in ("trusted_link_hosts", "trusted_sister_domains", "passive_cname_cache"):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute(f"SELECT count(*) FROM {tbl}")
                conn.rollback()

    def test_link_host_portal_approve_tamper_acl_learning_and_revoke_restores_flagging(self):
        # A reserved domain under a known public suffix lets the tenant check
        # establish that the mail and www subdomains share one owner.
        ident = self._seed_mail_decision(
            uid=301,
            sender="news@mail.example.org",
            mid="<lh-301@example.org>",
            evidence=self._link_host_evidence(sender_domain="example.org"),
        )
        actor = decisions.actor_for(ROBIN, SECRET)

        with i18n.use_language("en"), closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIsNotNone(d)
        self.assertTrue(d["review_ready"])
        self.assertIn("review_valid_link_host", d["choices"])
        self.assertIn("clicks.parent-org.example", d["choices"]["review_valid_link_host"]["label"])
        self.assertIn("example.org", d["choices"]["review_valid_link_host"]["label"])
        self.assertEqual(d["link_host_candidate"]["href_host"], "clicks.parent-org.example")

        valid_basis = review_feedback.basis(SECRET, d, "review_valid_link_host", actor=actor)

        # 1. Tampered review_basis rejected as stale
        with closing(db("dokimasia_cards")) as conn:
            res_bad_basis = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_link_host",
                review_basis="f" * 64,
            )
        self.assertEqual(res_bad_basis["state"], "stale")
        self.assertEqual(self.query("SELECT count(*) FROM trusted_link_hosts"), [(0,)])

        # 2. Tampered href_host directly to SECURITY DEFINER RPC MUST return false
        with closing(db("dokimasia_cards")) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT portal_approve_link_host(%s,%s,%s,%s,%s)",
                (ident, "robin@example.com", "example.org", "evil.attacker.example", actor),
            )
            self.assertFalse(cur.fetchone()[0])
            conn.commit()
        self.assertEqual(self.query("SELECT count(*) FROM trusted_link_hosts"), [(0,)])

        # 3. Cross-mailbox ACL attempt by PARTNER MUST be denied (None)
        with closing(db("dokimasia_cards")) as conn:
            res_cross = decisions.answer(
                conn, acl=ACL, principal=PARTNER, key=SECRET,
                decision_id=ident, version=1, action="review_valid_link_host",
                review_basis=valid_basis,
            )
        self.assertIsNone(res_cross)
        self.assertEqual(self.query("SELECT count(*) FROM trusted_link_hosts"), [(0,)])

        # 4. Happy path approval by ROBIN
        with closing(db("dokimasia_cards")) as conn:
            res_ok = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_link_host",
                review_basis=valid_basis,
            )
        self.assertEqual(res_ok["state"], "accepted")
        self.assertEqual(res_ok["choice"], "review_valid_link_host")

        rows = self.query(
            "SELECT id, mailbox, sender_domain, href_host, created_by, decision_id, revoked_at "
            "FROM trusted_link_hosts"
        )
        self.assertEqual(len(rows), 1)
        entry_id = rows[0][0]
        self.assertEqual((rows[0][1], rows[0][2], rows[0][3], rows[0][5], rows[0][6]),
                         ("robin@example.com", "example.org", "clicks.parent-org.example", ident, None))
        self.assertTrue(rows[0][4].startswith("portal:"))

        # Audit + unflag_restore enqueued
        self.assertEqual(
            self.query("SELECT choice, result FROM decision_audit WHERE decision_id=%s", (ident,)),
            [("review_valid_link_host", "link_host_approved")],
        )
        self.assertEqual(
            self.query("SELECT count(*) FROM card_action WHERE action='unflag_restore' AND uid=301"),
            [(1,)],
        )

        # Replay of closed decision rejected
        with closing(db("dokimasia_cards")) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT portal_approve_link_host(%s,%s,%s,%s,%s)",
                (ident, "robin@example.com", "example.org", "clicks.parent-org.example", actor),
            )
            self.assertFalse(cur.fetchone()[0])

        # Store loads active trusted link hosts and signals.rule_signals exempts next mail
        store = Store(f"host={SOCKET} dbname={test_db_name()} user=postgres options=-csearch_path=dokimasia,public")
        try:
            store.mailbox = "robin@example.com"
            active_lh = store.trusted_link_hosts()
            self.assertIn(("example.org", "clicks.parent-org.example"), active_lh)
            msg = _newsletter_msg("news@mail.example.org", "https://clicks.parent-org.example/go", "www.example.org")
            sig_ok = signals.rule_signals(msg, trusted_link_hosts=active_lh)
            self.assertEqual(sig_ok["floor"], "safe")
            self.assertFalse(sig_ok["hard"])

            # Learning tab displays approved link host with live Revoke button (ACL-scoped!)
            with i18n.use_language("en"), closing(db("dokimasia_cards")) as conn:
                data_robin = portal_read.learning_overview(conn, ["robin"])
                data_partner = portal_read.learning_overview(conn, ["partner"])
            self.assertEqual(len(data_robin["trusted_link_hosts"]), 1)
            self.assertEqual(data_partner["trusted_link_hosts"], [])
            html = portal_pages.learning(
                data_robin, ["robin"], "",
                writable_mailboxes={"robin@example.com"}, csrf_token="tok123",
            )
            self.assertIn("Approved link hosts", html)
            self.assertIn(f"/trusted-link-hosts/{entry_id}/revoke", html)

            # Cross-mailbox revoke by PARTNER denied (None)
            with closing(db("dokimasia_cards")) as conn:
                self.assertIsNone(decisions.revoke_trusted_domain(
                    conn, acl=ACL, principal=PARTNER, key=SECRET,
                    kind="link_host", entry_id=entry_id, mailbox="robin@example.com",
                ))

            # Portal revoke by ROBIN succeeds and immediately restores hard flagging!
            with closing(db("dokimasia_cards")) as conn:
                rev = decisions.revoke_trusted_domain(
                    conn, acl=ACL, principal=ROBIN, key=SECRET,
                    kind="link_host", entry_id=entry_id, mailbox="robin@example.com",
                )
            self.assertEqual(rev["state"], "revoked")
            self.assertEqual(store.trusted_link_hosts(), frozenset())
            sig_revoked = signals.rule_signals(msg, trusted_link_hosts=store.trusted_link_hosts())
            self.assertEqual(sig_revoked["floor"], "suspicious")
            self.assertTrue(sig_revoked["hard"])
        finally:
            store.close()

    def test_sister_domain_portal_approve_tamper_acl_and_cli_revoke(self):
        ident = self._seed_mail_decision(
            uid=401,
            sender="burstyourbubble@groundnews.email",
            mid="<sd-401@groundnews.email>",
            evidence=self._sister_domain_evidence(),
        )
        actor = decisions.actor_for(ROBIN, SECRET)

        with i18n.use_language("en"), closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIsNotNone(d)
        self.assertIn("review_valid_sister_domain", d["choices"])
        self.assertIn("groundnews.email", d["choices"]["review_valid_sister_domain"]["label"])
        self.assertIn("ground-news.com", d["choices"]["review_valid_sister_domain"]["label"])

        valid_basis = review_feedback.basis(SECRET, d, "review_valid_sister_domain", actor=actor)

        # Tampered related_domain rejected by SECURITY DEFINER RPC
        with closing(db("dokimasia_cards")) as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT portal_approve_sister_domain(%s,%s,%s,%s,%s)",
                (ident, "robin@example.com", "groundnews.email", "ing.nl", actor),
            )
            self.assertFalse(cur.fetchone()[0])
            conn.commit()

        # Cross-mailbox denied
        with closing(db("dokimasia_cards")) as conn:
            self.assertIsNone(decisions.answer(
                conn, acl=ACL, principal=PARTNER, key=SECRET,
                decision_id=ident, version=1, action="review_valid_sister_domain",
                review_basis=valid_basis,
            ))

        # Happy path approval
        with closing(db("dokimasia_cards")) as conn:
            res_ok = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_sister_domain",
                review_basis=valid_basis,
            )
        self.assertEqual(res_ok["state"], "accepted")
        self.assertEqual(res_ok["choice"], "review_valid_sister_domain")
        self.assertEqual(
            self.query("SELECT choice, result FROM decision_audit WHERE decision_id=%s", (ident,)),
            [("review_valid_sister_domain", "sister_domain_approved")],
        )
        self.assertEqual(
            self.query("SELECT count(*) FROM card_action WHERE action='unflag_restore' AND uid=401"),
            [(1,)],
        )

        # CLI list + revoke works and writes decision_audit
        store = Store(f"host={SOCKET} dbname={test_db_name()} user=postgres options=-csearch_path=dokimasia,public")
        try:
            listed = trust_cli.list_entries(store, "robin@example.com", kind="sister-domain")
            self.assertEqual(len(listed["sister_domains"]), 1)
            entry_id = listed["sister_domains"][0]["id"]
            self.assertIn(("groundnews.email", "ground-news.com"), store.trusted_sister_domains())

            rev = trust_cli.revoke_entry(
                store, mailbox="robin@example.com", kind="sister-domain",
                entry_id=entry_id, by="ops-admin",
            )
            self.assertEqual(rev["status"], "revoked")
            self.assertTrue(rev["audit_written"])
            self.assertEqual(store.trusted_sister_domains(), frozenset())
        finally:
            store.close()

    def test_candidate_gates_block_bad_dmarc_high_confidence_hard_and_brand_lookalike(self):
        id_dmarc = self._seed_mail_decision(
            uid=501, mid="<m501@acme-news.example>",
            evidence=self._link_host_evidence(dmarc="fail"),
        )
        id_high = self._seed_mail_decision(
            uid=502, mid="<m502@acme-news.example>",
            evidence=self._link_host_evidence(high_confidence_hard=True),
        )
        id_foreign_anchor = self._seed_mail_decision(
            uid=503, mid="<m503@acme-news.example>",
            evidence=self._link_host_evidence(anchor_domain="ing.nl"),
        )
        id_brand_lk = self._seed_mail_decision(
            uid=504, sender="a@groundnews.email", mid="<m504@groundnews.email>",
            evidence=self._sister_domain_evidence(signal_codes=["personal_domain_lookalike", "lookalike_domain"]),
        )
        with closing(db("dokimasia_cards")) as conn:
            for ident in (id_dmarc, id_high, id_foreign_anchor):
                d = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertNotIn("review_valid_link_host", d["choices"])
            d_blk = decision_read.detail(conn, ACL, ROBIN, id_brand_lk)
            self.assertNotIn("review_valid_sister_domain", d_blk["choices"])

    def test_a1_hard_veto_persists_hard_veto_not_profile_missing_under_profile_policy(self):
        self.query("INSERT INTO mailbox(addr) VALUES('robin@example.com') ON CONFLICT DO NOTHING")
        self.query(
            "INSERT INTO profile_scope(mailbox, cutoff, active) "
            "VALUES('robin@example.com', clock_timestamp() - interval '1 day', true)"
        )
        self.query(
            "INSERT INTO profile_action_policy(mailbox, mode, actor, reason) "
            "VALUES('robin@example.com', 'card_only', 'test-op', 'test')"
        )
        sender = "news@mail.acme-news.example"
        mid_hard = "<a1-601@acme-news.example>"
        ident_hard = self._seed_mail_decision(
            uid=601,
            sender=sender,
            mid=mid_hard,
            evidence=self._link_host_evidence(review_profile=_sample_profile(veto=True, isolated=False)),
        )
        mid_missing = "<a1-602@acme-news.example>"
        ident_missing = self._seed_mail_decision(
            uid=602,
            sender=sender,
            mid=mid_missing,
            evidence=self._link_host_evidence(review_profile=None),
        )
        actor = decisions.actor_for(ROBIN, SECRET)
        with i18n.use_language("en"), closing(db("dokimasia_cards")) as conn:
            d_hard = decision_read.detail(conn, ACL, ROBIN, ident_hard)
            self.assertEqual(d_hard["profile_answer_context"]["evidence_phase"], "verdict_only")
            self.assertEqual(d_hard["choices"]["review_valid"]["outcome"], "not_eligible")
            self.assertEqual(d_hard["choices"]["review_valid"]["reason"], "hard_veto")
            self.assertIn("hard warning signal", d_hard["choices"]["review_valid"]["text"])
            basis_hard = review_feedback.basis(SECRET, d_hard, "review_valid", actor=actor)
            res_hard = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident_hard, version=1, action="review_valid", review_basis=basis_hard,
            )
            self.assertEqual(res_hard["state"], "accepted")

            d_miss = decision_read.detail(conn, ACL, ROBIN, ident_missing)
            self.assertEqual(d_miss["choices"]["review_valid"]["outcome"], "not_eligible")
            self.assertEqual(d_miss["choices"]["review_valid"]["reason"], "profile_missing")
            basis_miss = review_feedback.basis(SECRET, d_miss, "review_valid", actor=actor)
            res_miss = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident_missing, version=1, action="review_valid", review_basis=basis_miss,
            )
            self.assertEqual(res_miss["state"], "accepted")

        self.assertEqual(
            self.query("SELECT outcome, reason FROM decision_review_result WHERE decision_id=%s", (ident_hard,)),
            [("not_eligible", "hard_veto")],
        )
        self.assertEqual(
            self.query("SELECT outcome, reason FROM decision_review_result WHERE decision_id=%s", (ident_missing,)),
            [("not_eligible", "profile_missing")],
        )

    def test_multiple_contextual_choices_render_deterministically_with_distinct_bases(self):
        ev = self._link_host_evidence(sender_domain="groundnews.email", href_host="clicks.ground-news.com")
        ev["signal_codes"] = ["link_text_mismatch", "personal_domain_lookalike"]
        ev["sister_domain_candidates"] = [{"sender_domain": "groundnews.email", "related_domain": "ground-news.com"}]
        ident = self._seed_mail_decision(
            uid=650,
            sender="news@groundnews.email",
            mid="<both-650@groundnews.email>",
            evidence=ev,
        )
        actor = decisions.actor_for(ROBIN, SECRET)
        with i18n.use_language("en"), closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIn("review_valid", d["choices"])
        self.assertIn("review_valid_link_host", d["choices"])
        self.assertIn("review_valid_sister_domain", d["choices"])
        b_lh = review_feedback.basis(SECRET, d, "review_valid_link_host", actor=actor)
        b_sd = review_feedback.basis(SECRET, d, "review_valid_sister_domain", actor=actor)
        self.assertNotEqual(b_lh, b_sd)
        # Choosing sister_domain commits cleanly without inserting a link_host row
        with closing(db("dokimasia_cards")) as conn:
            res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_sister_domain", review_basis=b_sd,
            )
        self.assertEqual(res["state"], "accepted")
        self.assertEqual(self.query("SELECT count(*) FROM trusted_sister_domains"), [(1,)])
        self.assertEqual(self.query("SELECT count(*) FROM trusted_link_hosts"), [(0,)])

    def test_passive_cname_cache_roundtrip_in_pg(self):
        store = Store(f"host={SOCKET} dbname={test_db_name()} user=postgres options=-csearch_path=dokimasia,public")
        try:
            calls: list[str] = []

            def fake_dns(name: str, qt: str):
                calls.append(name)
                return ["eu.spgo.io"] if name == "clicks.nederlandseloterij.nl" else []

            t0 = datetime(2026, 12, 11, 12, 0, tzinfo=timezone.utc)
            first = passive_intel.lookup_cname_chain(
                "clicks.nederlandseloterij.nl", store=store, dns_query=fake_dns, now=t0
            )
            self.assertEqual(first["status"], "ok")
            self.assertTrue(first["esp_tracker"])
            self.assertEqual(first["esp_name"], "SparkPost")
            self.assertGreaterEqual(len(calls), 1)

            calls.clear()
            second = passive_intel.lookup_cname_chain(
                "clicks.nederlandseloterij.nl", store=store, dns_query=fake_dns, now=t0
            )
            self.assertEqual(second, first)
            self.assertEqual(calls, [])
        finally:
            store.close()

    def test_http_learning_tab_revoke_endpoints_enforce_csrf_and_acl(self):
        from http.client import HTTPConnection
        import re
        import threading
        from unittest.mock import patch
        from urllib.parse import urlencode
        from dokimasia import card_server, cards
        from tests.test_decision_http import _ProxyFixture
        from tests.test_decisions_pg import P0_ORIGIN

        # Seed one active link host and one active sister domain for ROBIN
        lh_id = self.query(
            "INSERT INTO trusted_link_hosts(mailbox,sender_domain,href_host,created_by) "
            "VALUES('robin@example.com','acme-news.org','clicks.parent-org.com','portal:test') RETURNING id"
        )[0][0]
        sd_id = self.query(
            "INSERT INTO trusted_sister_domains(mailbox,sender_domain,related_domain,created_by) "
            "VALUES('robin@example.com','groundnews.email','ground-news.com','portal:test') RETURNING id"
        )[0][0]

        with patch.object(card_server, "P0_ORIGIN", P0_ORIGIN), \
                patch.object(cards, "resolve_secret", return_value=SECRET):
            srv = _ProxyFixture(
                ("127.0.0.1", 0), ensure_schema=False, decision_access=ACL,
                decision_writes=True, store_factory=lambda: db("dokimasia_cards"),
            )
            self.addCleanup(srv.server_close)
            t = threading.Thread(target=srv.serve_forever, daemon=True)
            t.start()
            self.addCleanup(t.join, 5)
            self.addCleanup(srv.shutdown)

            def req(path, principal=ROBIN, method="GET", data=None, **hdrs):
                hdrs["X-Authentik-Uid"] = principal.subject
                with closing(HTTPConnection("127.0.0.1", srv.server_port, timeout=5)) as http:
                    http.request(method, path, data, hdrs)
                    r = http.getresponse()
                    return r.status, dict(r.getheaders()), r.read().decode()

            st, hdrs, body = req("/?weergave=leren", ROBIN)
            self.assertEqual(st, 200)
            self.assertIn(f"/trusted-link-hosts/{lh_id}/revoke", body)
            self.assertIn(f"/trusted-sister-domains/{sd_id}/revoke", body)
            cookie = hdrs["Set-Cookie"].split(";")[0]
            m_csrf = re.search(r'name="csrf" value="([^"]+)"', body)
            self.assertIsNotNone(m_csrf)
            csrf = m_csrf.group(1)

            active_origin = card_server._active_p0_origin() or P0_ORIGIN

            # Bad CSRF -> 403
            st_bad, _, _ = req(
                f"/trusted-link-hosts/{lh_id}/revoke", ROBIN, "POST",
                urlencode({"csrf": "bad", "mailbox": "robin@example.com"}),
                **{"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": active_origin},
            )
            self.assertEqual(st_bad, 403)

            # Cross-mailbox revoke by PARTNER (with PARTNER's own valid CSRF) -> 404
            self.query(
                "INSERT INTO trusted_link_hosts(mailbox,sender_domain,href_host,created_by) "
                "VALUES('partner@example.com','partner-news.org','clicks.partner-parent.com','portal:test')"
            )
            _, p_hdrs, p_body = req("/?weergave=leren", PARTNER)
            p_cookie = p_hdrs["Set-Cookie"].split(";")[0]
            p_csrf = re.search(r'name="csrf" value="([^"]+)"', p_body)
            self.assertIsNotNone(p_csrf)
            st_cross, _, _ = req(
                f"/trusted-link-hosts/{lh_id}/revoke", PARTNER, "POST",
                urlencode({"csrf": p_csrf.group(1), "mailbox": "robin@example.com"}),
                **{"Content-Type": "application/x-www-form-urlencoded", "Cookie": p_cookie, "Origin": active_origin},
            )
            self.assertEqual(st_cross, 404)

            # Valid POST by ROBIN revokes link host and redirects 303 -> /?weergave=leren
            st_ok, h_ok, _ = req(
                f"/trusted-link-hosts/{lh_id}/revoke", ROBIN, "POST",
                urlencode({"csrf": csrf, "mailbox": "robin@example.com"}),
                **{"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": active_origin},
            )
            self.assertEqual(st_ok, 303)
            self.assertEqual(h_ok["Location"], "/?weergave=leren")
            self.assertEqual(
                self.query("SELECT count(*) FROM trusted_link_hosts WHERE mailbox='robin@example.com' AND revoked_at IS NULL"),
                [(0,)],
            )
            self.assertEqual(
                self.query("SELECT count(*) FROM trusted_link_hosts WHERE mailbox='partner@example.com' AND revoked_at IS NULL"),
                [(1,)],
            )

            # Valid POST by ROBIN revokes sister domain and redirects 303
            st_ok2, h_ok2, _ = req(
                f"/trusted-sister-domains/{sd_id}/revoke", ROBIN, "POST",
                urlencode({"csrf": csrf, "mailbox": "robin@example.com"}),
                **{"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie, "Origin": active_origin},
            )
            self.assertEqual(st_ok2, 303)
            self.assertEqual(h_ok2["Location"], "/?weergave=leren")
            self.assertEqual(self.query("SELECT count(*) FROM trusted_sister_domains WHERE revoked_at IS NULL"), [(0,)])


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()

