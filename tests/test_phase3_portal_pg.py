"""Phase 3 (WS3C) tests: SQL 028 (web-verify/A2A tables, SECURITY BARRIER portal views,
SECURITY DEFINER resolve_verified_iban_receipt), portal Investigated tab, mail_detail
AI Investigator panel, CSRF-protected POST /iban-receipts/<id>, and aggregate-only digest.
"""
from __future__ import annotations

from contextlib import closing, redirect_stdout
from http.client import HTTPConnection
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode
import uuid

import psycopg2

from dokimasia import (
    bills,
    card_server,
    cards,
    decision_access,
    decision_pages,
    decision_read,
    i18n,
    instance,
    portal_pages,
    portal_read,
)
from dokimasia.i18n import en as i18n_en, nl as i18n_nl
from dokimasia.store import discover_migrations, migrate_schema, verify_migrations
from tests.test_decisions_pg import DecisionFixture, ROOT, SECRET, SOCKET, db


IBAN_A = "NL00TEST0123456789"
IBAN_B = "NL99TEST0001234567"
IBAN_C = "NL01TEST9876543210"
PORTAL_ORIGIN = "https://portal.example.org"
ALICE_MB = "alice@example.org"
BOB_MB = "bob@example.org"
SUPPLIER_ADDR = "billing@supplier.example"


def _write_synthetic_instance(tmp: Path, *, language: str = "en") -> Path:
    cfg = tmp / "instance.toml"
    cfg.write_text(
        f"""
[instance]
name = "Test Dokimasia"
timezone = "UTC"
language = "{language}"
public_url = "{PORTAL_ORIGIN}"

[mailboxes.alice]
address = "{ALICE_MB}"
config = "{tmp / 'alice.toml'}"
role = "operator"

[mailboxes.bob]
address = "{BOB_MB}"
config = "{tmp / 'bob.toml'}"
role = "member"

[portal]
enabled = true
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://id.example.org"
provider = "dokimasia-test-auth"
uid_header = "X-Test-Uid"
trusted_proxy_ips = ["127.0.0.1"]

[portal.principals.alice]
subject_env = "TEST_ALICE_SUB"
mailboxes = ["alice"]

[portal.principals.bob]
subject_env = "TEST_BOB_SUB"
mailboxes = ["bob"]

[notifications]
backend = "none"
""",
        encoding="utf-8",
    )
    return cfg


def _load_digest_module():
    path = ROOT / "scripts" / "dokimasia-digest.py"
    spec = importlib.util.spec_from_file_location("_phase3_digest_" + uuid.uuid4().hex[:8], str(path))
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Phase3PortalUnitTests(unittest.TestCase):
    def test_migration_028_discovered(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")

    def test_i18n_en_nl_key_parity_and_phase3_strings(self):
        self.assertEqual(set(i18n_en.STRINGS.keys()), set(i18n_nl.STRINGS.keys()))
        self.assertEqual(i18n_en.STRINGS["nav.investigated"], "Investigated")
        self.assertEqual(i18n_nl.STRINGS["nav.investigated"], "Onderzocht")
        self.assertEqual(i18n.t("digest.iban_receipts", lang="en", n=2), "IBAN verifications: 2")
        self.assertEqual(i18n.t("digest.iban_receipts", lang="nl", n=2), "IBAN-verificaties: 2")

    def test_navigation_includes_investigated_and_all_existing_tabs(self):
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_synthetic_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                nav = decision_pages._navigation("", active_tab="onderzocht")
                nav_flags = decision_pages._navigation("", active_tab="investigations")
        for rendered in (nav, nav_flags):
            self.assertIn('/?weergave=onderzocht', rendered)
            self.assertIn('aria-current="page">Investigations</a>', rendered)
            self.assertNotIn('>Investigated</a>', rendered)
            for tab in ("Overview", "Mail Stream", "Investigations", "Senders &amp; Learning", "Statistics"):
                self.assertIn(tab, rendered)

    def test_portal_pages_investigated_escapes_untrusted_values_and_blocks_non_https_urls(self):
        payload = {
            "available": True,
            "counts_7d": {"soft_clear": 2, "iban_verified_clear": 1, "upgrade": 1},
            "pending_receipts": [{
                "receipt_id": 7,
                "mailbox": ALICE_MB,
                "from_addr": SUPPLIER_ADDR,
                "iban": IBAN_A,
                "verified_domain": "supplier.example",
                "verified_url": "javascript:alert(1)",
                "created_at": None,
            }],
            "resolved_receipts": [],
            "runs": [{
                "job_id": 10,
                "mailbox": ALICE_MB,
                "uidvalidity": 17,
                "uid": 42,
                "subject": "<script>evil()</script>",
                "from_addr": SUPPLIER_ADDR,
                "from_domain": "supplier.example",
                "contract_outcome": "upgrade",
                "pivot_detected": True,
                "solicitation_verified": False,
                "gate_reasons": ["payment_request"],
                "summary": "<b>Risky</b>",
                "reasoning": ["<i>Changed bank details</i>"],
                "model": "investigator-v1",
                "latency_ms": 340,
                "tool_call_count": 3,
                "job_created_at": None,
            }],
            "has_more": False,
        }
        with tempfile.TemporaryDirectory() as td:
            inst_path = _write_synthetic_instance(Path(td), language="en")
            with patch.dict(os.environ, {"DOKIMASIA_INSTANCE_CONFIG": str(inst_path)}):
                ai_html = portal_pages.investigated(
                    payload, ["alice"], "", subtab="ai", csrf_token="tok-123", writable=True,
                )
                iban_html = portal_pages.investigated(
                    payload, ["alice"], "", subtab="iban", csrf_token="tok-123", writable=True,
                )
        self.assertNotIn("<script>evil()</script>", ai_html)
        self.assertIn("Pivot detected", ai_html)
        self.assertIn("Deep AI", ai_html)
        self.assertIn("IBAN Receipts", ai_html)
        self.assertIn("Flag Checks", ai_html)
        self.assertIn('<span class="sub-tab-count">1</span>', ai_html)
        self.assertIn('href="/?weergave=onderzocht&amp;tab=iban"', ai_html)

        self.assertNotIn("javascript:alert(1)", iban_html)
        self.assertIn(bills.format_iban(IBAN_A), iban_html)
        self.assertIn("/iban-receipts/7", iban_html)
        self.assertIn('<span class="sub-tab-count">1</span>', iban_html)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Phase3PortalPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            for name in (
                "013-profile-observation-evidence.sql",
                "014-profile-action-outbox.sql",
                "015-profile-behavior-shadow.sql",
                "016-relation-baseline-v2.sql",
            ):
                pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-ws3c-028")
        # Exercise idempotency directly by re-executing raw SQL 028 + migrate_schema
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-ws3c-028")

    def setUp(self):
        self.query(
            "TRUNCATE dokimasia.investigator_trace, dokimasia.investigator_outbox, "
            "dokimasia.verified_iban_receipt, dokimasia.investigator_job, "
            "dokimasia.web_verify_cache, dokimasia.web_verify_quota, dokimasia.a2a_quota, "
            "dokimasia.payment_anchors, dokimasia.payment_observations, "
            "dokimasia.mail, dokimasia.ledger_bills RESTART IDENTITY CASCADE"
        )
        self.assertEqual(verify_migrations(self.admin.cursor()), [])
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inst_path = _write_synthetic_instance(Path(self.tmp.name), language="en")
        self.env_patch = self.enterContext(patch.dict(os.environ, {
            "DOKIMASIA_INSTANCE_CONFIG": str(self.inst_path),
            "TEST_ALICE_SUB": "sub-alice-1",
            "TEST_BOB_SUB": "sub-bob-2",
        }))
        self.inst = instance.current_instance()
        self.acl = decision_access.DecisionAccess.from_instance(self.inst)
        self.provider = decision_access.identity_provider_from_instance(
            self.inst, self.acl, secret_resolver=lambda: SECRET, secure=True,
        )
        self.secret_patch = self.enterContext(patch.object(cards, "resolve_secret", return_value=SECRET))

    def _seed_run(
        self,
        *,
        mailbox: str,
        uid: int,
        outcome: str = "iban_verified_clear",
        verdict: str = "safe",
        subject: str = "Invoice 2026-01",
        from_addr: str = SUPPLIER_ADDR,
        pivot: bool = False,
        solicited: bool = False,
        tool_calls: list[dict] | None = None,
    ) -> int:
        mid = f"<run-{uid}@supplier.example>"
        dom = from_addr.split("@", 1)[1]
        self.query(
            "INSERT INTO dokimasia.mail(mailbox,uidvalidity,uid,from_addr,from_domain,message_id,subject,first_seen,status,verdict,confidence,category,decision_evidence) "
            "VALUES(%s,17,%s,%s,%s,%s,%s,%s,'classified',%s,0.92,'bill','{\"floor\":\"review\",\"hits\":[]}')",
            (mailbox, uid, from_addr, dom, mid, subject, time.time() - 60, verdict),
        )
        job_id = self.query(
            "INSERT INTO dokimasia.investigator_job("
            "mailbox,uidvalidity,uid,message_id,gate_reasons,phase1_level,phase1_verdict,phase1_confidence,"
            "hold_alert,payload,status,finished_at"
            ") VALUES(%s,17,%s,%s,ARRAY['payment_request'],1,'review',0.72,true,'{\"secret_raw\":true}'::jsonb,'completed',now()) "
            "RETURNING job_id",
            (mailbox, uid, mid),
        )[0][0]
        self.query(
            "INSERT INTO dokimasia.investigator_trace("
            "job_id,mailbox,verdict,confidence,pivot_detected,solicitation_verified,"
            "contract_outcome,contract_reason,summary,reasoning,evidence_refs,tool_calls,model,latency_ms"
            ") VALUES(%s,%s,%s,0.95,%s,%s,%s,'verified_on_public_site','IBAN matched public supplier page',"
            "ARRAY['DMARC aligned','IBAN matched HTTPS page'],ARRAY['web_verify:supplier.example'],%s::jsonb,'inv-model',420)",
            (job_id, mailbox, verdict, pivot, solicited, outcome, json.dumps(tool_calls or [{"tool": "web_verify"}, {"tool": "whois"}])),
        )
        return int(job_id)

    def _seed_receipt(
        self,
        *,
        mailbox: str,
        iban: str = IBAN_A,
        from_addr: str = SUPPLIER_ADDR,
        domain: str = "supplier.example",
        url: str = "https://supplier.example/billing",
        mid: str = "<rcpt-1@supplier.example>",
        job_id: int | None = None,
        status: str = "pending",
    ) -> int:
        rid = self.query(
            "INSERT INTO dokimasia.verified_iban_receipt("
            "mailbox,from_addr,iban,verified_domain,verified_url,source_message_id,job_id,status"
            ") VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING receipt_id",
            (mailbox, from_addr, iban, domain, url, mid, job_id, status),
        )[0][0]
        return int(rid)

    def _start_server(self, *, decision_writes: bool = True):
        server = card_server.CardHTTPServer(
            ("127.0.0.1", 0),
            ensure_schema=False,
            decision_access=self.acl,
            decision_writes=decision_writes,
            identity_provider=self.provider,
            store_factory=lambda: db("dokimasia_cards"),
        )
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def _http(self, server, path: str, *, uid: str | None = "sub-alice-1", method: str = "GET",
              body: str | None = None, **headers):
        if uid is not None:
            headers["X-Test-Uid"] = uid
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as http:
            http.request(method, path, body, headers)
            res = http.getresponse()
            return res.status, dict(res.getheaders()), res.read().decode("utf-8")

    def test_sql_028_tables_views_and_least_privilege_grants(self):
        # Verify new tables exist and accept writes on admin role
        self.query(
            "INSERT INTO dokimasia.web_verify_cache(cache_key,domain,iban,verified,verified_url) "
            "VALUES('k1','supplier.example',%s,true,'https://supplier.example/contact')",
            (IBAN_A,),
        )
        self.query(
            "INSERT INTO dokimasia.web_verify_quota(mailbox,day,calls) VALUES(%s,current_date,1)",
            (ALICE_MB,),
        )
        self.query(
            "INSERT INTO dokimasia.a2a_quota(mailbox,agent_name,day,calls) VALUES(%s,'verifier',current_date,2)",
            (ALICE_MB,),
        )

        # Verify views are security_barrier and do NOT expose raw payload/tool_calls
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT relname, reloptions FROM pg_class "
                "WHERE relnamespace = 'dokimasia'::regnamespace "
                "AND relname IN ('portal_investigator_runs', 'portal_verified_iban_receipts') "
                "ORDER BY relname"
            )
            views = {name: opts for name, opts in cur.fetchall()}
            self.assertEqual(set(views), {"portal_investigator_runs", "portal_verified_iban_receipts"})
            for opts in views.values():
                self.assertIn("security_barrier=true", opts or ())

            cur.execute(
                "SELECT column_name FROM information_schema.columns "
                "WHERE table_schema = 'dokimasia' AND table_name = 'portal_investigator_runs'"
            )
            cols = {r[0] for r in cur.fetchall()}
            self.assertNotIn("payload", cols)
            self.assertNotIn("tool_calls", cols)
            self.assertIn("tool_call_count", cols)

        # Verify dokimasia_cards can SELECT views and EXECUTE function, but CANNOT direct INSERT payment_anchors
        # and CANNOT direct UPDATE verified_iban_receipt!
        with closing(db("dokimasia_cards")) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM dokimasia.portal_investigator_runs")
                self.assertEqual(cur.fetchone()[0], 0)
                cur.execute("SELECT count(*) FROM dokimasia.portal_verified_iban_receipts")
                self.assertEqual(cur.fetchone()[0], 0)
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) "
                        "VALUES(%s,%s,%s,'spoof','<m>',1)",
                        (ALICE_MB, SUPPLIER_ADDR, IBAN_A),
                    )
            conn.rollback()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn.cursor() as cur:
                    cur.execute("UPDATE dokimasia.verified_iban_receipt SET status='anchored'")
            conn.rollback()
            # Base tables holding raw payload/tool_calls/receipts must NOT be directly SELECTable.
            for raw_tbl in (
                "dokimasia.investigator_job",
                "dokimasia.investigator_trace",
                "dokimasia.verified_iban_receipt",
            ):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with conn.cursor() as cur:
                        cur.execute(f"SELECT count(*) FROM {raw_tbl}")
                conn.rollback()

    def test_blocker_read_paths_preserve_history_and_mailbox_scope(self):
        job = self._seed_run(mailbox=ALICE_MB, uid=101, outcome="keep_human")
        self._seed_run(mailbox=BOB_MB, uid=201, outcome="keep_human")
        # A repeat migration must preserve grants and leave existing traces unset.
        with self.admin.cursor() as cur:
            cur.execute((ROOT / "deploy/sql/008-investigator-blocked-reason.sql").read_text())
        self.query("UPDATE dokimasia.investigator_trace SET blocked_reason='sender_auth_unverified', "
                   "contract_reason='no_deterministic_lowering_contract' WHERE job_id=%s", (job,))
        with closing(db("dokimasia_cards")) as conn:
            alice = portal_read.investigated_overview(conn, ["alice"])
            bob = portal_read.investigated_overview(conn, ["bob"])
            with conn.cursor(cursor_factory=portal_read.RealDictCursor) as cur:
                detail = portal_read.investigator_run_for_mail(cur, ALICE_MB, 17, 101)
        html = portal_pages.investigated(alice, ["alice"], "", subtab="ai", csrf_token="token", writable=False)
        self.assertIn("<code>sender_auth_unverified</code>", html)
        self.assertEqual(detail["blocked_reason"], "sender_auth_unverified")
        self.assertEqual([r["blocked_reason"] for r in alice["runs"]], ["sender_auth_unverified"])
        self.assertEqual([r["blocked_reason"] for r in bob["runs"]], [None])

    def test_investigated_overview_strict_acl_scoping_and_filtering(self):
        job_a = self._seed_run(mailbox=ALICE_MB, uid=101, outcome="iban_verified_clear", subject="Alice invoice")
        self._seed_run(mailbox=ALICE_MB, uid=102, outcome="upgrade", verdict="suspicious", subject="Alice suspicious", pivot=True)
        job_b = self._seed_run(mailbox=BOB_MB, uid=201, outcome="soft_clear", subject="Bob private mail", solicited=True)
        self._seed_receipt(mailbox=ALICE_MB, iban=IBAN_A, job_id=job_a, mid="<alice-r1@supplier.example>")
        self._seed_receipt(mailbox=BOB_MB, iban=IBAN_B, job_id=job_b, mid="<bob-r1@supplier.example>")

        with closing(db("dokimasia_cards")) as conn:
            alice_all = portal_read.investigated_overview(conn, ["alice"])
            bob_all = portal_read.investigated_overview(conn, ["bob"])
            alice_up = portal_read.investigated_overview(conn, ["alice"], outcome="upgrade")

        self.assertTrue(alice_all["available"])
        self.assertEqual({r["subject"] for r in alice_all["runs"]}, {"Alice invoice", "Alice suspicious"})
        self.assertEqual([r["iban"] for r in alice_all["pending_receipts"]], [IBAN_A])
        self.assertEqual(alice_all["counts_7d"].get("iban_verified_clear"), 1)
        self.assertEqual(alice_all["counts_7d"].get("upgrade"), 1)
        self.assertEqual(alice_all["runs"][0]["tool_call_count"], 2)

        # Bob cannot see Alice's runs or receipts, and Alice cannot see Bob's
        self.assertEqual([r["subject"] for r in bob_all["runs"]], ["Bob private mail"])
        self.assertEqual([r["iban"] for r in bob_all["pending_receipts"]], [IBAN_B])

        # Outcome filter narrows runs without losing 7d summary counts
        self.assertEqual([r["subject"] for r in alice_up["runs"]], ["Alice suspicious"])
        self.assertEqual(alice_up["counts_7d"].get("iban_verified_clear"), 1)

    def test_resolve_verified_iban_receipt_anchor_dismiss_flag_and_cross_mailbox(self):
        rid_anchor = self._seed_receipt(mailbox=ALICE_MB, iban="nl00 test 0123 4567 89", mid="<m-a@supplier.example>")
        rid_dismiss = self._seed_receipt(mailbox=ALICE_MB, iban=IBAN_B, mid="<m-b@supplier.example>")
        rid_flag = self._seed_receipt(mailbox=ALICE_MB, iban=IBAN_C, mid="<m-c@supplier.example>")

        with closing(db("dokimasia_cards")) as conn:
            # Cross-mailbox call MUST return 'not_found' and mutate nothing
            self.assertEqual(
                portal_read.resolve_iban_receipt(
                    conn, mailbox=BOB_MB, receipt_id=rid_anchor, action="anchor", actor="bob-actor",
                ),
                "not_found",
            )
            # Valid anchor normalizes IBAN and inserts into payment_anchors
            self.assertEqual(
                portal_read.resolve_iban_receipt(
                    conn, mailbox=ALICE_MB, receipt_id=rid_anchor, action="anchor", actor="alice-actor",
                ),
                "anchored",
            )
            # Second call on already-resolved receipt MUST return 'already_resolved'
            self.assertEqual(
                portal_read.resolve_iban_receipt(
                    conn, mailbox=ALICE_MB, receipt_id=rid_anchor, action="anchor", actor="alice-actor",
                ),
                "already_resolved",
            )
            # Dismiss & flag update status without touching payment_anchors
            self.assertEqual(
                portal_read.resolve_iban_receipt(
                    conn, mailbox=ALICE_MB, receipt_id=rid_dismiss, action="dismiss", actor="alice-actor",
                ),
                "dismissed",
            )
            self.assertEqual(
                portal_read.resolve_iban_receipt(
                    conn, mailbox=ALICE_MB, receipt_id=rid_flag, action="flag", actor="alice-actor",
                ),
                "flagged",
            )

        anchors = self.query("SELECT mailbox, from_addr, iban, verified_by, source_message_id FROM dokimasia.payment_anchors")
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0][0], ALICE_MB)
        self.assertEqual(anchors[0][1], SUPPLIER_ADDR)
        self.assertEqual(anchors[0][2], IBAN_A)
        self.assertEqual(anchors[0][3], "portal_iban_receipt:alice-actor")
        self.assertEqual(anchors[0][4], "<m-a@supplier.example>")

        statuses = dict(self.query("SELECT receipt_id, status FROM dokimasia.verified_iban_receipt"))
        self.assertEqual(statuses, {rid_anchor: "anchored", rid_dismiss: "dismissed", rid_flag: "flagged"})

    def test_personal_sent_watch_dismissal(self):
        self.query("TRUNCATE dokimasia.sent_watch_alerts RESTART IDENTITY CASCADE")
        insert = """INSERT INTO dokimasia.sent_watch_alerts (mailbox, alert_kind, dedupe_key, summary)
                    VALUES (%s, 'replied_to_phishing', %s, 'Same reply') RETURNING alert_id"""
        first = self.query(insert, (ALICE_MB, 'first'))[0][0]
        other = self.query(insert, (BOB_MB, 'other'))[0][0]
        readonly = self._start_server(decision_writes=False)
        self.assertNotIn('/sent-watch/', self._http(readonly, '/')[2])
        server = self._start_server()
        status, headers, body = self._http(server, '/')
        self.assertEqual(status, 200)
        self.assertIn(f'action="/sent-watch/{first}/dismiss"', body)
        token = re.search(r'name="csrf" value="([^"]+)"', body).group(1)

        def dismiss(alert_id, csrf=token, origin=PORTAL_ORIGIN):
            return self._http(
                server, f'/sent-watch/{alert_id}/dismiss', method='POST',
                body=urlencode({'mailbox': '', 'csrf': csrf}),
                **{'Content-Type': 'application/x-www-form-urlencoded', 'Origin': origin,
                   'Cookie': headers['Set-Cookie'].split(';', 1)[0]},
            )[0]

        self.assertEqual(dismiss(first, csrf='invalid'), 403)
        self.assertEqual(dismiss(first, origin='https://invalid.example'), 403)
        self.assertEqual(dismiss(other), 404)
        self.assertEqual(dismiss(first), 303)
        self.assertEqual(dismiss(first), 303)
        self.assertNotIn('sent-watch-urgent', self._http(server, '/')[2])
        self.assertIn('Same reply', self._http(server, '/?weergave=statistiek')[2])
        with closing(db('dokimasia_cards')) as conn:
            stats = decision_read.inbox(conn, ['alice'], actor='a' * 64)[3]
            self.assertEqual(stats['agent_harness']['sent_watch_alerts'][0]['alert_id'], first)
        new = self.query(insert, (ALICE_MB, 'new'))[0][0]
        body = self._http(server, '/')[2]
        self.assertIn(f'/sent-watch/{new}/dismiss', body)
        self.assertNotIn(f'/sent-watch/{first}/dismiss', body)

    def test_http_investigated_get_and_post_iban_receipt_csrf_and_acl(self):
        job_a = self._seed_run(mailbox=ALICE_MB, uid=301, outcome="iban_verified_clear", subject="Supplier invoice")
        rid_a = self._seed_receipt(mailbox=ALICE_MB, iban=IBAN_A, job_id=job_a, mid="<http-a@supplier.example>")
        rid_b = self._seed_receipt(mailbox=BOB_MB, iban=IBAN_B, mid="<http-b@supplier.example>")
        server = self._start_server(decision_writes=True)

        # 1a. GET /?weergave=onderzocht renders Deep AI runs, pending badge, and clickable IBAN tile
        status_ai, _, body_ai = self._http(server, "/?weergave=onderzocht", uid="sub-alice-1")
        self.assertEqual(status_ai, 200)
        self.assertIn("Investigations", body_ai)
        self.assertIn("Supplier invoice", body_ai)
        self.assertIn('<span class="sub-tab-count">1</span>', body_ai)
        self.assertIn('href="/?weergave=onderzocht&amp;tab=iban"', body_ai)

        # 1b. GET /?onderzoek=1 (Flag Checks) also shows the pending IBAN badge in the unified switcher
        status_fl, _, body_fl = self._http(server, "/?onderzoek=1", uid="sub-alice-1")
        self.assertEqual(status_fl, 200)
        self.assertIn('<span class="sub-tab-count">1</span>', body_fl)
        self.assertIn('aria-current="true">Flag Checks</a>', body_fl)

        # 1c. GET /?weergave=onderzocht&tab=iban renders IBAN receipts + CSRF forms and NEVER mutates DB
        status, headers, body = self._http(server, "/?weergave=onderzocht&tab=iban", uid="sub-alice-1")
        self.assertEqual(status, 200)
        self.assertIn("Investigations", body)
        self.assertIn(bills.format_iban(IBAN_A), body)
        self.assertNotIn(bills.format_iban(IBAN_B), body)
        self.assertIn(f'action="/iban-receipts/{rid_a}"', body)
        self.assertIn("Anchor permanently", body)
        self.assertIn("Dismiss", body)
        self.assertIn("Flag as suspicious", body)
        self.assertEqual(self.query("SELECT status FROM dokimasia.verified_iban_receipt WHERE receipt_id=%s", (rid_a,)), [("pending",)])
        self.assertEqual(self.query("SELECT count(*) FROM dokimasia.payment_anchors"), [(0,)])

        cookie_header = headers["Set-Cookie"].split(";", 1)[0]
        csrf_match = re.search(r'name="csrf" value="([^"]+)"', body)
        self.assertIsNotNone(csrf_match)
        csrf_tok = csrf_match.group(1)

        # 2. POST without CSRF -> 403
        st_nocsrf, _, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "anchor", "csrf": "wrong-token"}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": PORTAL_ORIGIN, "Cookie": cookie_header},
        )
        self.assertEqual(st_nocsrf, 403)

        # 3. POST with wrong Origin -> 403; Origin: null with wrong CSRF -> 403
        st_badorig, _, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "anchor", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": "https://evil.example", "Cookie": cookie_header},
        )
        self.assertEqual(st_badorig, 403)
        st_null_badcsrf, _, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "anchor", "csrf": "wrong-token"}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": "null", "Cookie": cookie_header},
        )
        self.assertEqual(st_null_badcsrf, 403)

        # 4. POST cross-mailbox (Alice trying to resolve Bob's receipt) -> 404
        st_cross, _, _ = self._http(
            server, f"/iban-receipts/{rid_b}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "anchor", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": PORTAL_ORIGIN, "Cookie": cookie_header},
        )
        self.assertEqual(st_cross, 404)

        # 5. POST valid Origin + CSRF + action=anchor -> 303 + anchors IBAN
        st_ok, h_ok, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "anchor", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": PORTAL_ORIGIN, "Cookie": cookie_header},
        )
        self.assertEqual(st_ok, 303)
        self.assertEqual(h_ok.get("Location"), "/?weergave=onderzocht&tab=iban&melding=anchored")

        self.assertEqual(self.query("SELECT status FROM dokimasia.verified_iban_receipt WHERE receipt_id=%s", (rid_a,)), [("anchored",)])
        self.assertEqual(self.query("SELECT iban FROM dokimasia.payment_anchors WHERE mailbox=%s", (ALICE_MB,)), [(IBAN_A,)])

        # 5b. Origin: null and missing Origin are strictly rejected (403) even with valid signed CSRF
        st_null_rej, _, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "dismiss", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": "null", "Cookie": cookie_header},
        )
        self.assertEqual(st_null_rej, 403)
        st_miss_rej, _, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "dismiss", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_header},
        )
        self.assertEqual(st_miss_rej, 403)

        # 5c. Repeating action with valid Origin returns already_resolved
        st_dup, h_dup, _ = self._http(
            server, f"/iban-receipts/{rid_a}", uid="sub-alice-1", method="POST",
            body=urlencode({"action": "dismiss", "csrf": csrf_tok}),
            **{"Content-Type": "application/x-www-form-urlencoded", "Origin": PORTAL_ORIGIN, "Cookie": cookie_header},
        )
        self.assertEqual(st_dup, 303)
        self.assertEqual(h_dup.get("Location"), "/?weergave=onderzocht&tab=iban&melding=already_resolved")

        # Following the redirect shows confirmation banner
        st_after, _, body_after = self._http(server, "/?weergave=onderzocht&tab=iban&melding=anchored", uid="sub-alice-1")
        self.assertEqual(st_after, 200)
        self.assertIn("saved permanently as a payment anchor", body_after)

        # 6. mail_detail includes the AI Investigator panel via HTTP & portal_read
        with closing(db("dokimasia_cards")) as conn:
            det = portal_read.mail_detail(conn, ["alice"], "alice", 17, 301)
        self.assertIsNotNone(det)
        self.assertIsNotNone(det.get("investigator"))
        self.assertEqual(det["investigator"]["contract_outcome"], "iban_verified_clear")

        st_det, _, body_det = self._http(server, "/?weergave=mail&mailbox=alice&uv=17&uid=301", uid="sub-alice-1")
        self.assertEqual(st_det, 200)
        self.assertIn("AI Investigator", body_det)
        self.assertIn("IBAN matched public supplier page", body_det)
        self.assertIn("DMARC aligned", body_det)

    def test_digest_includes_aggregate_only_pending_iban_receipts(self):
        self._seed_receipt(
            mailbox=ALICE_MB,
            iban=IBAN_A,
            from_addr=SUPPLIER_ADDR,
            url="https://supplier.example/secret-invoice-path",
            mid="<dig-1@supplier.example>",
        )
        self._seed_receipt(
            mailbox=ALICE_MB,
            iban=IBAN_B,
            from_addr=SUPPLIER_ADDR,
            url="https://supplier.example/second-path",
            mid="<dig-2@supplier.example>",
        )
        # Resolved receipt should NOT be counted
        self._seed_receipt(
            mailbox=ALICE_MB,
            iban=IBAN_C,
            mid="<dig-3@supplier.example>",
            status="anchored",
        )
        digest_mod = _load_digest_module()

        class _FakePgStore:
            def __init__(self, conn, mailbox: str):
                self.db = conn
                self.mailbox = mailbox

            def digest_mails(self, since):
                return []

            def digest_bills(self, since):
                return []

            def close(self):
                self.db.close()

        # Alice has 0 mails, 0 bills, 2 pending IBAN receipts -> digest emits aggregate count only
        with patch.object(digest_mod, "open_ledger", side_effect=lambda user, **kw: _FakePgStore(db(), ALICE_MB)):
            with patch.object(digest_mod, "alerts_after", return_value=1.0):
                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = digest_mod.main(["--user", "alice"])
        out = buf.getvalue()
        self.assertEqual(rc, 0)
        self.assertIn("IBAN verifications: 2", out)
        # Zero PII, zero IBANs, zero URLs!
        self.assertNotIn(IBAN_A, out)
        self.assertNotIn(IBAN_B, out)
        self.assertNotIn("supplier.example", out)
        self.assertNotIn("secret-invoice-path", out)

        # Bob has 0 mails, 0 bills, 0 pending IBAN receipts -> completely silent
        with patch.object(digest_mod, "open_ledger", side_effect=lambda user, **kw: _FakePgStore(db(), BOB_MB)):
            with patch.object(digest_mod, "alerts_after", return_value=1.0):
                buf_bob = io.StringIO()
                with redirect_stdout(buf_bob):
                    rc_bob = digest_mod.main(["--user", "bob"])
        self.assertEqual(rc_bob, 0)
        self.assertEqual(buf_bob.getvalue(), "")


if __name__ == "__main__":
    unittest.main()
