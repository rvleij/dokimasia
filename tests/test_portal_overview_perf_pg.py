"""Unit and disposable-PostgreSQL tests for Migration 036 portal overview performance & UX."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import uuid

from psycopg2.extras import RealDictCursor

from dokimasia import (
    card_server,
    cards,
    cluster_status,
    decision_access,
    decision_pages as dp,
    decision_read,
    diagnostics,
    i18n,
    instance,
    integrity,
    portal_pages,
    portal_read,
    signals,
)
from dokimasia.store import migrate_schema, verify_migrations
from tests.test_decisions_pg import DecisionFixture, ROOT, SECRET, SOCKET, db
from tests.test_phase3_portal_pg import ALICE_MB, BOB_MB, _write_synthetic_instance


class PortalOverviewPerfOfflineTests(unittest.TestCase):
    def test_migration_036_registered_and_css_i18n_present(self):
        mig_path = "deploy/sql/036-portal-overview-performance.sql"
        self.assertIn(mig_path, integrity.PROFILE_ASSETS)
        self.assertTrue((ROOT / mig_path).is_file())
        self.assertIn(".pager-more{", dp.STYLE)
        self.assertIn(".rows li:nth-child(n+11),.rows article:nth-child(n+11){content-visibility:auto;contain-intrinsic-size:auto 4.5rem}", dp.STYLE)

        for lang, expected_showing, expected_more in (
            ("en", "Showing 1–20", "Show more (up to 50)"),
            ("nl", "Toont 1–20", "Meer tonen (tot 50)"),
            ("de", "Zeigt 1–20", "Mehr anzeigen (bis 50)"),
        ):
            with i18n.use_language(lang):
                self.assertEqual(i18n.t("portal.list.showing", start=1, end=20), expected_showing)
                self.assertEqual(i18n.t("portal.list.show_more", n=50), expected_more)

    def test_pager_nav_show_more_progression_and_clean_default_urls(self):
        with i18n.use_language("en"):
            p0 = portal_pages._pager_nav(
                weergave="mailstroom", selected="alice", page_num=0, limit=20, default_limit=20,
                has_more=True, prev_label="← Newer", next_label="Older →", aria_label="Pagination",
            )
            self.assertNotIn("← Newer", p0)
            self.assertIn("toon=50", p0)
            self.assertIn("Show more (up to 50)", p0)
            self.assertIn("pagina=1", p0)
            self.assertNotIn("toon=20", p0)

            p50 = portal_pages._pager_nav(
                weergave="mailstroom", selected="alice", page_num=0, limit=50, default_limit=20,
                has_more=True, prev_label="← Newer", next_label="Older →", aria_label="Pagination",
            )
            self.assertIn("toon=100", p50)
            self.assertIn("Show more (up to 100)", p50)
            self.assertIn("pagina=1&amp;toon=50", p50)

            p100 = portal_pages._pager_nav(
                weergave="mailstroom", selected="alice", page_num=0, limit=100, default_limit=20,
                has_more=True, prev_label="← Newer", next_label="Older →", aria_label="Pagination",
            )
            self.assertNotIn("Show more", p100)
            self.assertIn("pagina=1&amp;toon=100", p100)

            p_page1 = portal_pages._pager_nav(
                weergave="mailstroom", selected="alice", page_num=1, limit=50, default_limit=20,
                has_more=True, prev_label="← Newer", next_label="Older →", aria_label="Pagination",
            )
            self.assertNotIn("Show more", p_page1)
            self.assertIn("pagina=0&amp;toon=50", p_page1)
            self.assertIn("pagina=2&amp;toon=50", p_page1)


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class PortalOverviewPerfPgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        migrate_schema(cls.admin, commit="test-036")
        with cls.admin.cursor() as cur:
            cur.execute((ROOT / "deploy/sql/036-portal-overview-performance.sql").read_text(encoding="utf-8"))
        cls.admin.commit()

    def setUp(self):
        self.query("DELETE FROM dokimasia.investigator_trace")
        self.query("DELETE FROM dokimasia.investigator_job")
        self.query("DELETE FROM dokimasia.analysis_event")
        self.query("DELETE FROM dokimasia.analysis_run")
        self.query("DELETE FROM dokimasia.analysis_message")
        self.query("DELETE FROM dokimasia.contact")
        self.query("DELETE FROM dokimasia.mail")
        self.query(
            "INSERT INTO dokimasia.mailbox(addr) VALUES (%s), (%s) ON CONFLICT DO NOTHING",
            (ALICE_MB, BOB_MB),
        )
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.cfg_path = _write_synthetic_instance(Path(self._tmp.name), language="en")
        self.enterContext(
            patch.dict(
                os.environ,
                {
                    "DOKIMASIA_INSTANCE_CONFIG": str(self.cfg_path),
                    "TEST_ALICE_SUB": "sub-alice-1",
                    "TEST_BOB_SUB": "sub-bob-2",
                },
            )
        )
        self.inst = instance.current_instance()
        self.acl = decision_access.DecisionAccess.from_instance(self.inst)
        self.provider = decision_access.identity_provider_from_instance(
            self.inst, self.acl, secret_resolver=lambda: SECRET, secure=True,
        )
        self.enterContext(patch.object(cards, "resolve_secret", return_value=SECRET))

    def _start_server(self):
        server = card_server.CardHTTPServer(
            ("127.0.0.1", 0),
            ensure_schema=False,
            decision_access=self.acl,
            decision_writes=True,
            identity_provider=self.provider,
            store_factory=lambda: db("dokimasia_cards"),
        )
        self.addCleanup(server.server_close)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(server.shutdown)
        return server

    def _http(self, server, path: str, *, uid: str = "sub-alice-1"):
        with closing(HTTPConnection("127.0.0.1", server.server_port, timeout=5)) as http:
            http.request("GET", path, None, {"X-Test-Uid": uid})
            res = http.getresponse()
            return res.status, dict(res.getheaders()), res.read().decode("utf-8")

    def test_migration_036_idempotent_and_least_privilege_grants(self):
        mig_sql = (ROOT / "deploy/sql/036-portal-overview-performance.sql").read_text(encoding="utf-8")
        with self.admin.cursor() as cur:
            cur.execute(mig_sql)
            self.assertEqual(verify_migrations(cur), [])

            new_views = (
                "dokimasia.portal_mail_stream_light",
                "dokimasia.portal_investigator_outcomes",
                "dokimasia.portal_mail_ocr_events",
                "dokimasia.portal_mail_signals_light",
            )
            for vname in (*new_views, "dokimasia.flag_dashboard"):
                cur.execute("SELECT has_table_privilege('dokimasia_cards', %s, 'SELECT')", (vname,))
                self.assertTrue(cur.fetchone()[0], f"dokimasia_cards missing SELECT on {vname}")

            for raw_tbl in ("dokimasia.investigator_job", "dokimasia.investigator_trace", "dokimasia.analysis_event"):
                cur.execute("SELECT has_table_privilege('dokimasia_cards', %s, 'SELECT')", (raw_tbl,))
                self.assertFalse(cur.fetchone()[0], f"dokimasia_cards must NOT have SELECT on {raw_tbl}")

            for denied_role in ("dokimasia_worker", "dokimasia_ops", "dokimasia_monitor"):
                cur.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (denied_role,))
                if not cur.fetchone():
                    continue
                for vname in new_views:
                    cur.execute("SELECT has_table_privilege(%s, %s, 'SELECT')", (denied_role, vname))
                    self.assertFalse(cur.fetchone()[0], f"{denied_role} must NOT have SELECT on {vname}")

    def test_parity_acl_isolation_and_diagnostics_cte(self):
        now = time.time()
        ev_ocr_clean = json.dumps({"ocr_used": True, "signal_codes": []})
        ev_ocr_link = json.dumps({"ocr_used": True, "signal_codes": ["ocr_link_host"], "ocr_link_hosts": ["evil.example"]})
        ev_ocr_timeout = json.dumps({"ocr_timed_out": True, "attachment_budget_exceeded": True, "signal_codes": []})
        ev_empty_modern = json.dumps({"signal_codes": [], "hits": ["eerste keer deze vorm"]})
        ev_legacy = json.dumps({"hits": ["eerste keer deze vorm"]})
        ev_flag = json.dumps({
            "signal_codes": ["rdap_young"],
            "rdap": {"age_days": 5},
            "investigation": {"summary": "TEST flag", "outcome": "verlaagd", "verdict": "legitiem", "rule": "test_rule", "first": {"reasons": ["r1"]}},
        })
        ev_bob = json.dumps({"ocr_used": True, "signal_codes": ["ocr_lookalike_domain"], "ocr_lookalike_domains": ["bob.example"]})

        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, confidence, category, status, decision_evidence)
                   VALUES
                   (%s, 1, 10, %s, 'a@ok.test', 'ok.test', 'OCR clean', '<10@ok.test>', 'safe', 0.9, 'personal', 'classified', %s),
                   (%s, 1, 11, %s, 'b@evil.test', 'evil.test', 'OCR link', '<11@evil.test>', 'review', 0.7, 'bill', 'classified', %s),
                   (%s, 1, 12, %s, 'c@to.test', 'to.test', 'OCR timeout', '<12@to.test>', 'safe', 0.8, 'personal', 'classified', %s),
                   (%s, 1, 13, %s, 'd@mod.test', 'mod.test', 'Modern empty codes', '<13@mod.test>', 'safe', 0.9, 'personal', 'classified', %s),
                   (%s, 1, 14, %s, 'e@leg.test', 'leg.test', 'Legacy hit', '<14@leg.test>', 'review', 0.6, 'other', 'classified', %s),
                   (%s, 1, 15, %s, 'f@flg.test', 'flg.test', 'Flagged rdap', '<15@flg.test>', 'review', 0.7, 'other', 'classified', %s),
                   (%s, 1, 20, %s, 'bob@other.test', 'other.test', 'Bob private', '<20@other.test>', 'suspicious', 0.9, 'phish', 'classified', %s)""",
                (
                    ALICE_MB, now - 60, ev_ocr_clean,
                    ALICE_MB, now - 50, ev_ocr_link,
                    ALICE_MB, now - 40, ev_ocr_timeout,
                    ALICE_MB, now - 30, ev_empty_modern,
                    ALICE_MB, now - 20, ev_legacy,
                    ALICE_MB, now - 10, ev_flag,
                    BOB_MB, now - 5, ev_bob,
                ),
            )
            # Auto-clear Alice uid 15 (review -> safe via soft_clear)
            cur.execute(
                """INSERT INTO dokimasia.investigator_job
                   (mailbox, uidvalidity, uid, message_id, gate_reasons, phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, created_at, finished_at)
                   VALUES (%s, 1, 15, '<15@flg.test>', ARRAY['rdap_young'], 1, 'review', 0.7, true, 'completed', now(), now())
                   RETURNING job_id""",
                (ALICE_MB,),
            )
            job_id = cur.fetchone()[0]
            cur.execute(
                """INSERT INTO dokimasia.investigator_trace
                   (job_id, mailbox, verdict, confidence, contract_outcome, contract_reason, summary, reasoning, latency_ms, tool_calls)
                   VALUES (%s, %s, 'safe', 0.95, 'soft_clear', 'ok', 'Cleared', ARRAY['Auth ok'], 123, '[{}]'::jsonb)""",
                (job_id, ALICE_MB),
            )
            # Diagnostics analysis events for merged CTE check
            cur.execute(
                "INSERT INTO dokimasia.analysis_message(mailbox, uidvalidity, uid) VALUES (%s, 1, 10) RETURNING id",
                (ALICE_MB,),
            )
            msg_id = cur.fetchone()[0]
            run_id = str(uuid.uuid4())
            cur.execute(
                """INSERT INTO dokimasia.analysis_run(id, message_id, kind, trigger_code, started_at, duration_ms, outcome, version, partial)
                   VALUES (%s, %s, 'initial', 'live', now(), 50, 'safe', 'v1', false)""",
                (run_id, msg_id),
            )
            cur.execute(
                """INSERT INTO dokimasia.analysis_event(run_id, seq, stage, outcome, offset_ms, duration_ms, metrics)
                   VALUES
                   (%s, 1, 'attachment', 'ok', 0, 20, '{"ocr_attempted": true}'::jsonb),
                   (%s, 2, 'attachment', 'unsupported', 20, 5, '{"mime_bucket": "archive"}'::jsonb),
                   (%s, 3, 'attachment', 'unsupported', 25, 5, '{"mime_bucket": "archive"}'::jsonb),
                   (%s, 4, 'attachment', 'unsupported', 27, 5, '{}'::jsonb),
                   (%s, 5, 'ocr_recheck', 'ok', 30, 10, '{"ocr_timed_out": true}'::jsonb)""",
                (run_id, run_id, run_id, run_id, run_id),
            )
        self.admin.commit()

        with closing(db("dokimasia_cards")) as conn:
            # Mail stream parity & ACL
            alice_stream = portal_read.mail_stream(conn, ["alice"])
            self.assertEqual(alice_stream["counts"], {"safe": 4, "review": 2})
            subjects = [r["subject"] for r in alice_stream["rows"]]
            self.assertNotIn("Bob private", subjects)
            row15 = next(r for r in alice_stream["rows"] if r["uid"] == 15)
            self.assertEqual(row15["investigator"]["outcome"], "soft_clear")
            self.assertEqual(row15["investigator"]["verdict"], "safe")

            # Filtered view matches auto-cleared effective verdict
            safe_stream = portal_read.mail_stream(conn, ["alice"], verdict="safe")
            self.assertIn(15, [r["uid"] for r in safe_stream["rows"]])
            self.assertEqual(len(safe_stream["rows"]), 4)

            # Search filter works on portal_mail_stream_light
            search_stream = portal_read.mail_stream(conn, ["alice"], query="OCR link")
            self.assertEqual([r["uid"] for r in search_stream["rows"]], [11])

            # Statistics parity (OCR, signals_all_30d modern empty vs legacy, investigator outcomes, diagnostics CTE)
            st = portal_read.statistics_overview(conn, ["alice"])
            self.assertEqual(
                st["telemetry"]["ocr_30d"],
                {"scanned": 2, "clean": 1, "link_hits": 1, "lookalike_hits": 0, "flagged": 1, "timed_out": 1, "budget_exceeded": 1},
            )
            # Modern empty signal_codes row (uid 13) MUST NOT emit legacy 'nieuwe_vorm'; only uid 14 does.
            self.assertEqual(st["signals_all_30d"].get("nieuwe_vorm"), {"total": 1, "flagged": 1})
            self.assertEqual(st["signals_all_30d"].get("rdap_young"), {"total": 1, "flagged": 1})
            self.assertEqual(st["signals_all_30d"].get("ocr_link_host"), {"total": 1, "flagged": 1})
            self.assertEqual(st["investigator"]["total_7d"], 1)
            self.assertEqual(st["investigator"]["cleared_7d"], 1)
            self.assertEqual(st["investigator"]["avg_latency_ms"], 123)
            self.assertEqual(st["investigator"]["avg_tools"], 1.0)
            self.assertEqual(st["investigator"]["top_gate_reasons_30d"], [{"reason": "rdap_young", "count": 1}])

            # Diagnostics merged attachment CTE (including NULL mime_bucket -> 'other')
            analysis_stats = st["telemetry"]["analysis"]
            self.assertEqual(analysis_stats["attempts"], 1)
            self.assertEqual(analysis_stats["successful"], 1)
            self.assertEqual(analysis_stats["timeouts"], 1)
            self.assertEqual(analysis_stats["rechecks"], 1)
            self.assertEqual(analysis_stats["unsupported"], {"archive": 2, "other": 1})

            # Compare signal extraction parity directly against full portal_mail_stream rows
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    "SELECT verdict, measured FROM portal_mail_stream WHERE mailbox = %s",
                    (ALICE_MB,),
                )
                full_tags = [signals.extract_signal_tags(r["measured"]) for r in cur.fetchall()]
                cur.execute(
                    "SELECT verdict, measured FROM portal_mail_signals_light WHERE mailbox = %s",
                    (ALICE_MB,),
                )
                light_tags = [signals.extract_signal_tags(r["measured"]) for r in cur.fetchall()]
                self.assertEqual(sorted(t for t in full_tags if t), sorted(light_tags))

            # Overview _flag_stats uses flag_dashboard cleanly
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                today = datetime.now(timezone.utc).date()
                days, warns = decision_read._flag_stats(cur, [ALICE_MB], today)
                self.assertEqual(days[-1][1], 1)
                self.assertIn(ALICE_MB, warns)

            # cluster_status._database_status uses portal_mail_stream_light
            _, mb_rows = cluster_status._database_status(conn, ["alice"])
            self.assertEqual(len(mb_rows), 1)
            self.assertEqual(mb_rows[0]["count_24h"], 6)
            self.assertIsNotNone(mb_rows[0]["last_seen"])

            # Verify diagnostics.statistics() directly with explicit call
            with conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                d_st = diagnostics.statistics(cur, [ALICE_MB])
                self.assertEqual(d_st["unsupported"], {"archive": 2, "other": 1})

    def test_large_mailbox_explain_uses_new_indexes(self):
        now = time.time()
        with self.admin.cursor() as cur:
            # 1,600 classified mails across 2 mailboxes, sparse flags (3) and sparse OCR (3).
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, status, decision_evidence)
                   SELECT %s, 1, g, %s - (g * 60), 's' || g || '@ex.test', 'ex.test', 'Msg ' || g, '<a' || g || '@ex.test>',
                          CASE WHEN g %% 20 = 0 THEN 'review' ELSE 'safe' END, 'classified',
                          CASE
                              WHEN g IN (5, 250, 900) THEN '{"signal_codes":["rdap_young"],"investigation":{"summary":"ok","outcome":"verlaagd","verdict":"legitiem","rule":"r1","first":{"reasons":["x"]}}}'
                              WHEN g IN (7, 400, 1100) THEN '{"ocr_used":true,"signal_codes":["ocr_link_host"],"ocr_link_hosts":["x.test"]}'
                              ELSE '{"signal_codes":[]}'
                          END
                   FROM generate_series(1, 1200) g""",
                (ALICE_MB, now),
            )
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, status, decision_evidence)
                   SELECT %s, 1, g, %s - (g * 60), 'b' || g || '@ex.test', 'ex.test', 'Bob ' || g, '<b' || g || '@ex.test>',
                          'safe', 'classified', '{"signal_codes":[]}'
                   FROM generate_series(1, 400) g""",
                (BOB_MB, now),
            )
            cur.execute("ANALYZE dokimasia.mail")
        self.admin.commit()

        with closing(db("dokimasia_cards")) as conn, conn.cursor() as cur:
            cur.execute(
                """EXPLAIN SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen
                   FROM portal_mail_stream_light ms
                   WHERE ms.mailbox = %s
                   ORDER BY ms.first_seen DESC, ms.uid DESC
                   LIMIT 21""",
                (ALICE_MB,),
            )
            plan_stream = "\n".join(r[0] for r in cur.fetchall())
            self.assertIn("mail_mailbox_first_seen_uid_idx", plan_stream)
            self.assertNotIn("Seq Scan on mail", plan_stream)

            cur.execute(
                """EXPLAIN SELECT v.mailbox, v.uidvalidity, v.uid, v.first_seen
                   FROM unnest(%s::text[]) AS s(mb)
                   CROSS JOIN LATERAL (
                       SELECT ms.mailbox, ms.uidvalidity, ms.uid, ms.first_seen
                       FROM portal_mail_stream_light ms
                       WHERE ms.mailbox = s.mb
                       ORDER BY ms.first_seen DESC, ms.uid DESC
                       LIMIT 21
                   ) v
                   ORDER BY v.first_seen DESC, v.uid DESC
                   LIMIT 21 OFFSET 0""",
                ([ALICE_MB, BOB_MB],),
            )
            plan_lateral = "\n".join(r[0] for r in cur.fetchall())
            self.assertIn("mail_mailbox_first_seen_uid_idx", plan_lateral)
            self.assertNotIn("Seq Scan on mail", plan_lateral)

            cur.execute(
                "EXPLAIN SELECT mailbox, uid, rule FROM flag_dashboard WHERE mailbox = ANY(%s) ORDER BY first_seen DESC LIMIT 101",
                ([ALICE_MB],),
            )
            plan_flag = "\n".join(r[0] for r in cur.fetchall())
            self.assertIn("mail_flag_investigation_idx", plan_flag)

            cur.execute(
                "EXPLAIN SELECT count(*) FROM portal_mail_ocr_events WHERE mailbox = ANY(%s) AND first_seen >= %s",
                ([ALICE_MB], now - 30 * 86400),
            )
            plan_ocr = "\n".join(r[0] for r in cur.fetchall())
            self.assertIn("mail_ocr_stats_idx", plan_ocr)

            # Confirm exact counts from sparse indexes
            cur.execute("SELECT count(*) FROM portal_mail_ocr_events WHERE mailbox = ANY(%s)", ([ALICE_MB],))
            self.assertEqual(cur.fetchone()[0], 3)
            cur.execute("SELECT count(*) FROM flag_dashboard WHERE mailbox = ANY(%s)", ([ALICE_MB],))
            self.assertEqual(cur.fetchone()[0], 3)

    def test_http_show_more_limits_and_invalid_toon_404(self):
        now = time.time()
        with self.admin.cursor() as cur:
            cur.execute(
                """INSERT INTO dokimasia.mail
                   (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, subject, message_id, verdict, status, decision_evidence)
                   SELECT %s, 1, g, %s - g, 'm' || g || '@ex.test', 'ex.test', 'Stream item ' || g, '<s' || g || '@ex.test>',
                          'safe', 'classified', '{"signal_codes":[]}'
                   FROM generate_series(1, 105) g""",
                (ALICE_MB, now),
            )
            cur.execute(
                """INSERT INTO dokimasia.contact
                   (mailbox, addr, dom, kind, kind_source, last_seen)
                   SELECT %s, 'c' || g || '@ex.test', 'ex.test', 'persoonlijk', 'auto', %s - make_interval(secs => g)
                   FROM generate_series(1, 105) g""",
                (ALICE_MB, datetime.now(timezone.utc)),
            )
            for g in range(1, 56):
                cur.execute(
                    """INSERT INTO dokimasia.investigator_job
                       (mailbox, uidvalidity, uid, message_id, phase1_level, phase1_verdict, phase1_confidence, hold_alert, status, created_at, finished_at)
                       VALUES (%s, 1, %s, %s, 1, 'review', 0.6, true, 'completed', %s, %s)""",
                    (
                        ALICE_MB, g, f"<s{g}@ex.test>",
                        datetime.now(timezone.utc) - timedelta(seconds=g),
                        datetime.now(timezone.utc) - timedelta(seconds=g),
                    ),
                )
        self.admin.commit()

        server = self._start_server()

        # Mail Stream: default 20 -> toon=50 -> toon=100
        code, _, html20 = self._http(server, "/?weergave=mailstroom")
        self.assertEqual(code, 200)
        self.assertEqual(html20.count('class="flex-link"'), 20)
        self.assertIn("Showing 1–20", html20)
        self.assertIn("Show more (up to 50)", html20)
        self.assertIn("Older →", html20)

        code, _, html50 = self._http(server, "/?weergave=mailstroom&toon=50")
        self.assertEqual(code, 200)
        self.assertEqual(html50.count('class="flex-link"'), 50)
        self.assertIn("Showing 1–50", html50)
        self.assertIn("Show more (up to 100)", html50)

        code, _, html100 = self._http(server, "/?weergave=mailstroom&toon=100")
        self.assertEqual(code, 200)
        self.assertEqual(html100.count('class="flex-link"'), 100)
        self.assertIn("Showing 1–100", html100)
        self.assertNotIn("Show more", html100)
        self.assertIn("Older →", html100)

        # Learning: default 20 -> toon=50
        code, _, l20 = self._http(server, "/?weergave=leren")
        self.assertEqual(code, 200)
        self.assertIn("Showing 1–20", l20)
        self.assertIn("Show more (up to 50)", l20)

        code, _, l50 = self._http(server, "/?weergave=leren&toon=50")
        self.assertEqual(code, 200)
        self.assertIn("Showing 1–50", l50)
        self.assertIn("Show more (up to 100)", l50)

        # Investigated: default 20 -> toon=50 (no more after 55 with toon=100)
        code, _, i20 = self._http(server, "/?weergave=onderzocht")
        self.assertEqual(code, 200)
        self.assertEqual(i20.count('class="flex-link"'), 20)
        self.assertIn("Showing 1–20", i20)
        self.assertIn("Show more (up to 50)", i20)

        code, _, i50 = self._http(server, "/?weergave=onderzocht&toon=50")
        self.assertEqual(code, 200)
        self.assertEqual(i50.count('class="flex-link"'), 50)
        self.assertIn("Showing 1–50", i50)
        self.assertIn("Show more (up to 100)", i50)

        code, _, i100 = self._http(server, "/?weergave=onderzocht&toon=100")
        self.assertEqual(code, 200)
        self.assertEqual(i100.count('class="flex-link"'), 55)
        self.assertIn("Showing 1–55", i100)
        self.assertNotIn("Show more", i100)

        # Invalid toon values (including Unicode digits and leading zeros) & tab=iban&toon=50 return 404
        for bad_url in (
            "/?weergave=mailstroom&toon=999",
            "/?weergave=mailstroom&toon=abc",
            "/?weergave=mailstroom&toon=%C2%B2",
            "/?weergave=mailstroom&toon=%D9%A2%D9%A0",
            "/?weergave=mailstroom&toon=020",
            "/?weergave=leren&toon=10",
            "/?weergave=leren&toon=%C2%B2",
            "/?weergave=onderzocht&toon=0",
            "/?weergave=onderzocht&toon=%D9%A2%D9%A0",
            "/?weergave=onderzocht&tab=iban&toon=50",
        ):
            with self.subTest(bad_url=bad_url):
                code, _, _ = self._http(server, bad_url)
                self.assertEqual(code, 404)


from tests.instance_fixture import module_hooks as _inst_hooks

setUpModule, tearDownModule = _inst_hooks()
