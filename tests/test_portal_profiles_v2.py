"""Unit tests for Wave 2 Behavioral Profiling v2 portal observability & weekly calibration."""
from __future__ import annotations

from datetime import datetime, timezone
import importlib.util
from pathlib import Path
import sys
import time
import unittest

from psycopg2.errors import UndefinedColumn

from dokimasia import i18n, portal_pages, portal_read
from dokimasia.i18n import en as i18n_en

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_weekly_report():
    path = ROOT / "scripts" / "weekly_calibration_report.py"
    spec = importlib.util.spec_from_file_location("weekly_calibration_report", path)
    mod = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(mod)
    return mod


wcr = _load_weekly_report()


class _FakeCursor:
    """Read-only mock cursor simulating pre-004 and post-004 PostgreSQL schemas."""

    def __init__(self, handler):
        self._handler = handler
        self._rows: list[dict] = []
        self.executed: list[tuple[str, tuple]] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def execute(self, sql: str, params=()):
        sql_s = " ".join(str(sql).split())
        self.executed.append((sql_s, tuple(params) if params else ()))
        upper = sql_s.upper()
        if (
            upper.startswith("SAVEPOINT")
            or upper.startswith("RELEASE SAVEPOINT")
            or upper.startswith("ROLLBACK TO SAVEPOINT")
            or upper.startswith("SET TRANSACTION")
        ):
            self._rows = []
            return
        # Enforce strict read-only invariant for portal_read & weekly calibration
        for forbidden in ("INSERT ", "UPDATE ", "DELETE ", "ALTER ", "DROP ", "TRUNCATE "):
            if forbidden in upper:
                raise AssertionError(f"Unexpected write SQL executed: {sql_s}")
        result = self._handler(sql_s, tuple(params) if params else ())
        self._rows = list(result) if result is not None else []

    def fetchall(self):
        return list(self._rows)

    def fetchone(self):
        return self._rows[0] if self._rows else None


class _FakeConn:
    def __init__(self, handler):
        self._handler = handler
        self.cursors: list[_FakeCursor] = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False

    def cursor(self, cursor_factory=None):
        cur = _FakeCursor(self._handler)
        self.cursors.append(cur)
        return cur


class PortalProfilesV2RenderingTests(unittest.TestCase):
    def test_signal_labels_fallback_covers_all_v2_codes(self):
        en_codes = set(i18n_en.STRINGS["SIGNAL_LABELS"].keys())
        self.assertTrue(en_codes.issubset(set(portal_pages.SIGNAL_LABELS.keys())))
        for code in (
            "thread_dormant_revival",
            "thread_partial_cc_drop",
            "thread_channel_shift",
            "composite_behavioral_drift",
            "sender_first_time_sensitive_ask",
            "mailbox_ask_surprise",
            "callback_phishing_candidate",
            "flood_buried_alert_candidate",
            "ocr_lookalike_domain",
            "ocr_link_host",
        ):
            self.assertIn(code, portal_pages.SIGNAL_LABELS)
            self.assertIn(code, wcr.SIGNAL_LABELS)

    def test_learning_renders_archetype_badge_two_way_ratio_and_top3_intents_localized(self):
        data = {
            "summary": {"total": 40, "domains": 12, "trusted": 3, "blocked": 1},
            "profiles": [
                {
                    "mailbox": "robin@example.com",
                    "window_days": 90,
                    "total_mails": 240,
                    "cold_rate": 0.42,
                    "two_way_ratio": 0.64,
                    "derived_archetype": "high_cold_support",
                    "primary_langs": {"nl": 0.7, "en": 0.3},
                    "intent_dist": {
                        "invoice": 0.41,
                        "personal": 0.28,
                        "notification": 0.19,
                        "newsletter/marketing": 0.08,
                        "healthcare": 0.04,
                    },
                    "top_link_domains": ["example.org", "<script>bad()</script>"],
                },
            ],
            "flood_status": [],
            "contacts": [],
            "infra": [],
            "personal_tactics": [],
            "public_tactics": [],
            "payment_anchors": [],
            "trusted_link_hosts": [],
            "trusted_sister_domains": [],
        }

        with i18n.use_language("en"):
            html_en = portal_pages.learning(data, ["robin"], "")
            self.assertIn("Auto-learned profile", html_en)
            self.assertIn("High-cold / support mailbox", html_en)
            self.assertIn("Two-way ratio", html_en)
            self.assertIn("64%", html_en)
            self.assertIn("Top intents", html_en)
            self.assertIn("invoice 41%", html_en)
            self.assertIn("personal 28%", html_en)
            self.assertIn("notification 19%", html_en)
            # Only top 3 intents displayed
            self.assertNotIn("newsletter/marketing 8%", html_en)
            self.assertNotIn("healthcare 4%", html_en)
            # XSS escaped
            self.assertNotIn("<script>bad()</script>", html_en)
            self.assertIn("&lt;script&gt;", html_en)

        with i18n.use_language("nl"):
            html_nl = portal_pages.learning(data, ["robin"], "")
            self.assertIn("Automatisch geleerd profiel", html_nl)
            self.assertIn("Support- / veel-koud-contact mailbox", html_nl)
            self.assertIn("Tweerichtingsratio", html_nl)
            self.assertIn("Hoofdintenties", html_nl)
            self.assertIn("factuur 41%", html_nl)
            self.assertIn("persoonlijk 28%", html_nl)
            self.assertIn("melding/notificatie 19%", html_nl)

        with i18n.use_language("de"):
            html_de = portal_pages.learning(data, ["robin"], "")
            self.assertIn("Support- / Erstkontakt-Postfach", html_de)
            self.assertIn("64%", html_de)

    def test_learning_renders_pre004_legacy_profile_cleanly(self):
        legacy_data = {
            "summary": {"total": 5, "domains": 2, "trusted": 0, "blocked": 0},
            "profiles": [
                {
                    "mailbox": "robin@example.com",
                    "window_days": 90,
                    "total_mails": 15,
                    "cold_rate": 0.2,
                    "primary_langs": {"en": 1.0},
                    "top_link_domains": ["example.org"],
                }
            ],
            "contacts": [],
            "infra": [],
            "personal_tactics": [],
            "public_tactics": [],
            "payment_anchors": [],
            "trusted_link_hosts": [],
            "trusted_sister_domains": [],
        }
        with i18n.use_language("en"):
            html = portal_pages.learning(legacy_data, ["robin"], "")
            self.assertIn("Cold contact:", html)
            self.assertIn("20%", html)
            self.assertNotIn("Auto-learned profile", html)
            self.assertNotIn("Two-way ratio", html)
            self.assertNotIn("Top intents", html)
            self.assertNotIn('id="flood-status-urgent"', html)
            self.assertNotIn('class="panel urgent-banner"', html)

    def test_flood_banner_renders_only_for_active_floods(self):
        active_row = {
            "mailbox": "robin@example.com",
            "active_since": datetime(2026, 12, 12, 10, 0, tzinfo=timezone.utc),
            "is_active": True,
            "peak_distinct_15m": 87,
            "suppressed_count": 19,
        }
        inactive_row = {
            "mailbox": "robin@example.com",
            "is_active": False,
            "peak_distinct_15m": 40,
            "suppressed_count": 5,
        }
        self.assertEqual(portal_pages.flood_banner([]), "")
        self.assertEqual(portal_pages.flood_banner([inactive_row]), "")

        with i18n.use_language("en"):
            banner = portal_pages.flood_banner([inactive_row, active_row])
            self.assertIn('class="panel urgent-banner"', banner)
            self.assertIn('role="alert"', banner)
            self.assertIn("Active email-bombing flood", banner)
            self.assertIn("peak 87 distinct new senders / 15 min", banner)
            self.assertIn("19 low-priority alerts suppressed", banner)
            self.assertNotIn("peak 40", banner)

            learn_html = portal_pages.learning(
                {"summary": {}, "profiles": [], "flood_status": [active_row], "contacts": []},
                ["robin"],
                "",
            )
            self.assertIn('class="panel urgent-banner"', learn_html)
            self.assertIn("peak 87 distinct new senders / 15 min", learn_html)

        with i18n.use_language("nl"):
            banner_nl = portal_pages.flood_banner([active_row])
            self.assertIn("Actieve e-mailvloed", banner_nl)
            self.assertIn("piek 87 unieke nieuwe afzenders / 15 min", banner_nl)
            self.assertIn("19 lage meldingen gedempt", banner_nl)

    def test_measured_evidence_summary_and_mail_detail_render_all_v2_chips(self):
        measured = {
            "display_risk": {"auth": {"spf": "pass", "dkim": "pass", "dmarc": "pass"}, "spam_score": 1.2},
            "signal_codes": [
                "callback_phishing_candidate",
                "composite_behavioral_drift",
                "ocr_link_host",
                "ocr_lookalike_domain",
                "thread_dormant_revival",
                "thread_partial_cc_drop",
                "sender_first_time_sensitive_ask",
                "mailbox_ask_surprise",
            ],
            "callback_phishing": {"matched": True, "cue_hits": ["auto_renewal", "<b>call_now</b>"]},
            "composite_drift": {"drifted": True, "cues": ["mailer_shift", "greeting_shift"]},
            "ocr_link_hosts": ["login-check.evil.test"],
            "ocr_lookalike_domains": ["ing-veilig.evil.test"],
        }
        with i18n.use_language("en"):
            summary_html = portal_pages.measured_evidence_summary(
                {"model_verdict": "suspicious", "evidence": measured},
                include_verdict=False,
                include_gate=False,
            )
            self.assertIn("Callback phishing (TOAD)", summary_html)
            self.assertIn("Linkless callback lure", summary_html)
            self.assertIn("Image / scanned PDF OCR", summary_html)
            self.assertIn("OCR link/text inspected", summary_html)
            self.assertIn("Lookalike domain in image OCR", summary_html)
            self.assertIn("External link in image OCR", summary_html)
            self.assertIn("ing-veilig.evil.test", summary_html)
            self.assertIn("login-check.evil.test", summary_html)
            self.assertIn("Composite drift", summary_html)
            self.assertIn("Multi-signal drift", summary_html)
            self.assertIn("Dormant thread revived", summary_html)
            self.assertIn("Thread Cc partially removed", summary_html)
            self.assertIn("First-time sensitive ask from contact", summary_html)
            self.assertIn("Unusual ask for this mailbox", summary_html)
            # XSS escaped
            self.assertNotIn("<b>call_now</b>", summary_html)
            self.assertIn("&lt;b&gt;call_now&lt;/b&gt;", summary_html)

            # V2-only evidence dict (where base dp._measured_summary returns '') still renders section
            v2_only = portal_pages.measured_evidence_summary(
                {"evidence": {"signal_codes": ["callback_phishing_candidate"]}},
            )
            self.assertIn('class="panel measured"', v2_only)
            self.assertIn("Linkless callback lure", v2_only)

            # Full mail_detail renders v2 quick checks + style_profile ask_counts & mailer_families
            row = {
                "mailbox": "robin@example.com",
                "uidvalidity": 1,
                "uid": 42,
                "first_seen": time.time() - 60,
                "from_addr": "sender@vendor.example",
                "from_domain": "vendor.example",
                "subject": "Urgent invoice update",
                "verdict": "suspicious",
                "confidence": 0.91,
                "category": "phishing",
                "model": "test-model",
                "latency_ms": 120,
                "measured": measured,
                "style_profile": {
                    "primary_lang": "en",
                    "formality": "formal",
                    "typical_attach_types": ["pdf"],
                    "ask_counts": {"payment": 3},
                    "mailer_families": {"microsoft_365": 5},
                    "sample_n": 6,
                },
            }
            detail_html = portal_pages.mail_detail(row, ["robin"], "")
            self.assertIn("Linkless callback lure", detail_html)
            self.assertIn("Dormant thread revived", detail_html)
            self.assertIn("payment (3)", detail_html)
            self.assertIn("microsoft_365", detail_html)

            # Short line in mail_stream surfaces v2 signals too
            short_line = portal_pages._short_measured_line(measured)
            self.assertIn("Linkless callback lure", short_line)


class PortalReadProfilesV2FallbackTests(unittest.TestCase):
    def test_learning_and_overview_read_v2_views_when_present(self):
        def handler(sql: str, params: tuple):
            if "to_regclass(%s)" in sql:
                return [{"ok": params[0] in ("portal_mailbox_profiles", "portal_flood_status")}]
            if "FROM portal_mailbox_profiles" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "window_days": 90,
                    "total_mails": 150,
                    "cold_rate": 0.35,
                    "freemail_cold_rate": 0.12,
                    "primary_langs": {"nl": 0.8},
                    "top_link_domains": ["example.nl"],
                    "intent_dist": {"invoice": 0.5, "personal": 0.3},
                    "ask_rate_by_type": {"payment": 0.2},
                    "attach_type_dist": {"pdf": 0.7},
                    "two_way_ratio": 0.55,
                    "user_initiation_rate": 0.25,
                    "distinct_senders_15m_p95": 4.0,
                    "hourly_arrivals_p95": 12.0,
                    "derived_archetype": "transactional_billing",
                    "computed_at": datetime(2026, 12, 12, tzinfo=timezone.utc),
                }]
            if "FROM portal_flood_status" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "active_since": datetime(2026, 12, 12, 11, 0, tzinfo=timezone.utc),
                    "expires_at": datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc),
                    "is_active": True,
                    "last_alert_at": None,
                    "peak_distinct_15m": 64,
                    "baseline_p95": 4.0,
                    "suppressed_count": 11,
                    "updated_at": datetime(2026, 12, 12, 11, 5, tzinfo=timezone.utc),
                }]
            if "FROM contact WHERE mailbox = ANY(%s)" in sql:
                return [{"total": 0, "trusted": 0, "blocked": 0, "domains": 0}]
            return []

        conn = _FakeConn(handler)
        data = portal_read.learning_overview(conn, ["robin"])
        self.assertEqual(len(data["profiles"]), 1)
        prof = data["profiles"][0]
        self.assertEqual(prof["derived_archetype"], "transactional_billing")
        self.assertEqual(prof["freemail_cold_rate"], 0.12)
        self.assertEqual(prof["two_way_ratio"], 0.55)
        self.assertEqual(prof["user_initiation_rate"], 0.25)
        self.assertEqual(prof["intent_dist"], {"invoice": 0.5, "personal": 0.3})
        self.assertEqual(prof["ask_rate_by_type"], {"payment": 0.2})
        self.assertEqual(prof["attach_type_dist"], {"pdf": 0.7})
        self.assertEqual(prof["distinct_senders_15m_p95"], 4.0)
        self.assertEqual(len(data["flood_status"]), 1)
        self.assertTrue(data["flood_status"][0]["is_active"])
        self.assertEqual(data["flood_status"][0]["peak_distinct_15m"], 64)

        cur = _FakeCursor(handler)
        ov = portal_read.overview_agent_summary(cur, ["robin@example.com"])
        self.assertEqual(len(ov["flood_status"]), 1)
        self.assertEqual(ov["flood_status"][0]["suppressed_count"], 11)

    def test_pre004_fallback_for_profiles_flood_and_mail_detail_style_profile(self):
        def handler(sql: str, params: tuple):
            if "to_regclass(%s)" in sql:
                return [{"ok": False}]
            if "FROM portal_mailbox_profiles" in sql or "FROM portal_flood_status" in sql:
                raise AssertionError("Must not query 004 views when to_regclass is NULL")
            if "FROM mailbox_profile" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "window_days": 90,
                    "total_mails": 42,
                    "cold_rate": 0.1,
                    "primary_langs": {"nl": 1.0},
                    "top_link_domains": ["legacy.nl"],
                    "computed_at": None,
                }]
            if "FROM portal_mail_stream" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "uidvalidity": 1,
                    "uid": 7,
                    "first_seen": 1700000000.0,
                    "from_addr": "alice@vendor.nl",
                    "from_domain": "vendor.nl",
                    "subject": "Legacy test",
                    "verdict": "safe",
                    "confidence": 0.9,
                    "category": "personal",
                    "model": "m",
                    "latency_ms": 50,
                    "decision_id": None,
                    "decision_status": None,
                    "decision_choice": None,
                    "measured": {},
                }]
            if "FROM sender_style_profile" in sql and "WHERE mailbox = %s AND addr = %s" in sql:
                if "ask_counts" in sql:
                    raise UndefinedColumn('column "ask_counts" does not exist')
                return [{
                    "primary_lang": "nl",
                    "formality": "informal",
                    "typical_link_domains": ["vendor.nl"],
                    "typical_attach_types": ["pdf"],
                    "dkim_domains": ["vendor.nl"],
                    "relay_domains": ["mail.vendor.nl"],
                    "sample_n": 4,
                    "updated_at": None,
                }]
            if "FROM contact WHERE mailbox = ANY(%s)" in sql:
                return [{"total": 0, "trusted": 0, "blocked": 0, "domains": 0}]
            return []

        conn = _FakeConn(handler)
        learn = portal_read.learning_overview(conn, ["robin"])
        self.assertEqual(len(learn["profiles"]), 1)
        self.assertEqual(learn["profiles"][0]["total_mails"], 42)
        self.assertNotIn("derived_archetype", learn["profiles"][0])
        self.assertEqual(learn["flood_status"], [])

        cur = _FakeCursor(handler)
        ov = portal_read.overview_agent_summary(cur, ["robin@example.com"])
        self.assertEqual(ov["flood_status"], [])

        det = portal_read.mail_detail(conn, ["robin"], "robin", 1, 7)
        self.assertIsNotNone(det)
        self.assertEqual(det["style_profile"]["primary_lang"], "nl")
        self.assertEqual(det["style_profile"]["sample_n"], 4)
        self.assertNotIn("ask_counts", det["style_profile"])

    def test_mail_detail_returns_v2_style_profile_columns_when_present(self):
        def handler(sql: str, params: tuple):
            if "FROM portal_mail_stream" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "uidvalidity": 1,
                    "uid": 8,
                    "first_seen": 1700000000.0,
                    "from_addr": "alice@vendor.nl",
                    "from_domain": "vendor.nl",
                    "subject": "V2 style test",
                    "verdict": "safe",
                    "confidence": 0.9,
                    "category": "personal",
                    "model": "m",
                    "latency_ms": 50,
                    "decision_id": None,
                    "decision_status": None,
                    "decision_choice": None,
                    "measured": {},
                }]
            if "FROM sender_style_profile" in sql and "ask_counts" in sql:
                return [{
                    "primary_lang": "en",
                    "formality": "formal",
                    "typical_link_domains": ["vendor.nl"],
                    "typical_attach_types": ["pdf"],
                    "dkim_domains": ["vendor.nl"],
                    "relay_domains": ["mail.vendor.nl"],
                    "ask_counts": {"payment": 2},
                    "mailer_families": {"apple_mail": 4},
                    "sample_n": 6,
                    "updated_at": None,
                }]
            return []

        conn = _FakeConn(handler)
        det = portal_read.mail_detail(conn, ["robin"], "robin", 1, 8)
        self.assertIsNotNone(det)
        self.assertEqual(det["style_profile"]["ask_counts"], {"payment": 2})
        self.assertEqual(det["style_profile"]["mailer_families"], {"apple_mail": 4})


class WeeklyCalibrationProfilesV2Tests(unittest.TestCase):
    def test_build_report_aggregates_profiles_v2_and_zero_pii_summary(self):
        def handler(sql: str, params: tuple):
            if "SELECT to_regclass(%s) IS NOT NULL AS ok" in sql:
                return [{"ok": params[0] in ("dokimasia.mailbox_profile", "dokimasia.mailbox_flood_state")}]
            if "FROM pg_attribute" in sql:
                return [{"ok": params == ("dokimasia.mailbox_profile", "derived_archetype")}]
            if "FROM dokimasia.mailbox_profile" in sql:
                return [
                    {"archetype": "high_cold_support", "n": 1},
                    {"archetype": "personal_general", "n": 3},
                ]
            if "FROM dokimasia.mailbox_flood_state" in sql:
                return [{"active_floods": 1, "total_flood_suppressed": 14}]
            return []

        conn = _FakeConn(handler)
        now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc).timestamp()
        rep = wcr.build_report(conn, now=now)
        mp2 = rep["mailbox_profiles_v2"]
        self.assertEqual(
            mp2,
            {
                "archetype_counts": {"high_cold_support": 1, "personal_general": 3},
                "active_floods": 1,
                "total_flood_suppressed": 14,
            },
        )
        # Strictly zero PII in report['mailbox_profiles_v2']
        self.assertNotIn("@", str(mp2))

        # Test EN, NL, DE summaries + defense against poisoned non-allowlisted archetype key
        rep["mailbox_profiles_v2"]["archetype_counts"]["victim@secret.test"] = 99
        for lang, expected in (
            ("en", "Mailbox profiles: high_cold_support 1 · personal_general 3 · active floods 1 (14 suppressed)"),
            ("nl", "Mailboxprofielen: high_cold_support 1 · personal_general 3 · actieve vloeden 1 (14 gedempt)"),
            ("de", "Postfachprofile: high_cold_support 1 · personal_general 3 · aktive Fluten 1 (14 gedämpft)"),
        ):
            with i18n.use_language(lang):
                summary = wcr.format_matrix_summary(rep, lang=lang)
                self.assertIn(expected, summary)
                self.assertNotIn("victim@secret.test", summary)
                self.assertNotIn("@", summary)
                self.assertTrue(wcr.is_privacy_safe_summary(summary), summary)

        # Phone numbers are rejected by privacy validator
        sample_ok = wcr.format_matrix_summary(rep, lang="en")
        self.assertFalse(wcr.is_privacy_safe_summary(sample_ok + "\nCall +31 6 12345678"))

    def test_build_report_fails_open_on_pre004_schema(self):
        def handler(sql: str, params: tuple):
            if "SELECT to_regclass(%s) IS NOT NULL AS ok" in sql:
                return [{"ok": params[0] == "dokimasia.mailbox_profile"}]
            if "FROM pg_attribute" in sql:
                return [{"ok": False}]
            if "FROM dokimasia.mailbox_profile" in sql or "FROM dokimasia.mailbox_flood_state" in sql:
                raise AssertionError("Should not query missing 004 column/table")
            return []

        conn = _FakeConn(handler)
        rep = wcr.build_report(conn, now=datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc).timestamp())
        self.assertEqual(
            rep["mailbox_profiles_v2"],
            {"archetype_counts": {}, "active_floods": 0, "total_flood_suppressed": 0},
        )


class PortalV2ObservabilityTests(unittest.TestCase):
    def test_migration_005_discovered_and_registered_in_integrity(self):
        from dokimasia import integrity, store

        migs = {m["version"]: m["name"] for m in store.discover_migrations()}
        self.assertIn(5, migs)
        self.assertEqual(migs[5], "005-portal-v2-observability.sql")
        self.assertEqual(integrity.PORTAL_V2_MIGRATION, "deploy/sql/005-portal-v2-observability.sql")
        self.assertIn(integrity.PORTAL_V2_MIGRATION, integrity.PROFILE_ASSETS)
        self.assertIn(integrity.PORTAL_V2_MIGRATION, integrity.PORTAL_ASSETS)
        self.assertIn(integrity.PORTAL_V2_MIGRATION, integrity.COMPONENTS["daemon"]["files"])
        self.assertIn(integrity.PORTAL_V2_MIGRATION, integrity.COMPONENTS["cards"]["files"])

    def test_learning_enriched_mailbox_norms_flood_history_domain_styles_and_xss_trilingual(self):
        data = {
            "summary": {"total": 25, "domains": 8, "trusted": 2, "blocked": 1},
            "profiles": [
                {
                    "mailbox": "robin@example.com",
                    "window_days": 90,
                    "total_mails": 320,
                    "cold_rate": 0.44,
                    "freemail_cold_rate": 0.18,
                    "two_way_ratio": 0.61,
                    "user_initiation_rate": 0.27,
                    "distinct_senders_15m_p95": 4.0,
                    "hourly_arrivals_p95": 14.5,
                    "derived_archetype": "high_cold_support",
                    "primary_langs": {"nl": 0.65, "en": 0.35},
                    "intent_dist": {"invoice": 0.45, "personal": 0.30, "notification": 0.25},
                    "ask_rate_by_type": {"payment": 0.22, "credentials": 0.04},
                    "attach_type_dist": {"pdf": 0.78, "<b>exe</b>": 0.02},
                    "top_link_domains": ["billing.example", "<script>alert(1)</script>"],
                }
            ],
            "flood_status": [],
            "flood_history": [
                {
                    "mailbox": "robin@example.com",
                    "is_active": False,
                    "last_alert_at": datetime(2026, 12, 11, 14, 0, tzinfo=timezone.utc),
                    "peak_distinct_15m": 62,
                    "baseline_p95": 4.0,
                    "suppressed_count": 17,
                }
            ],
            "domain_style_profiles": [
                {
                    "mailbox": "robin@example.com",
                    "registrable_domain": "<img src=x>.org",
                    "typical_link_domains": ["portal.vendor.org", "<b>bad</b>.org"],
                    "typical_attach_types": ["pdf", "xlsx"],
                    "dkim_selectors": ["s1", "<sel>"],
                    "relay_domains": ["relay.vendor.org"],
                    "mailer_families": {"microsoft_365": 9},
                    "ask_counts": {"payment": 4},
                    "sample_n": 11,
                }
            ],
            "contacts": [],
            "infra": [],
            "personal_tactics": [],
            "public_tactics": [],
            "payment_anchors": [],
            "trusted_link_hosts": [],
            "trusted_sister_domains": [],
            "conversation_summary": {"available": True, "maturity_counts": {"mature_two_way": 5}, "threads": {"total": 10, "user_sent": 3, "external": 7, "multi_turn": 4}},
            "backfill": [{"mailbox": "robin@example.com", "folder": "INBOX", "status": "complete", "processed_n": 100, "skipped_n": 1, "target_days": 180}],
        }
        for lang, expected in (
            ("en", ("#norms", "#secondary", "User-initiated", "27%", "15m / 1h p95", "4.0 / 14.5", "flood ≥ 25/15m", "Freemail cold contact", "18%", "Recent email-bombing floods", "peak 62 / 15m", "Organization domain style profiles (1)", "11×")),
            ("nl", ("#norms", "#secondary", "Zelf gestart", "27%", "15m / 1u p95", "vloed ≥ 25/15m", "Freemail koud contact", "Recente e-mailvloedincidenten", "piek 62 / 15m", "Organisatiedomein-stijlprofielen (1)")),
            ("de", ("#norms", "#secondary", "Selbst gestartet", "27%", "15m / 1h p95", "Flut ≥ 25/15m", "Freemail-Erstkontakt", "Kürzliche E-Mail-Flutereignisse", "Spitze 62 / 15 Min.", "Organisationsdomain-Stilprofile (1)")),
        ):
            with i18n.use_language(lang):
                html = portal_pages.learning(data, ["robin"], "")
                for tok in expected:
                    self.assertIn(tok, html, f"{lang} missing {tok!r}")
                self.assertNotIn('class="panel urgent-banner"', html)
                self.assertNotIn("<script>alert(1)</script>", html)
                self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)
                self.assertNotIn("<img src=x>.org", html)
                self.assertIn("&lt;img src=x&gt;.org", html)
                self.assertNotIn("<b>bad</b>.org", html)
                self.assertNotIn("<b>exe</b>", html)

    def test_mail_detail_org_domain_fallback_and_flood_metadata_and_xss(self):
        base_row = {
            "mailbox": "robin@example.com",
            "uidvalidity": 1,
            "uid": 99,
            "first_seen": time.time() - 30,
            "from_addr": "newperson@vendor.org",
            "from_domain": "vendor.org",
            "subject": "Notice",
            "verdict": "review",
            "confidence": 0.65,
            "category": "notification",
            "model": "test-model",
            "latency_ms": 90,
            "measured": {
                "mailbox_flood": {
                    "trigger_mode": "<script>corroborated</script>",
                    "distinct_domains_15m": 41,
                    "signup_like_domains_15m": 29,
                    "corroborated": True,
                    "threshold": 25.0,
                },
                "flood_suppressed_push": True,
            },
            "style_profile": {
                "primary_lang": "en",
                "formality": "formal",
                "sample_n": 2,  # sparse (< 3) triggers org fallback
            },
            "domain_style_profile": {
                "mailbox": "robin@example.com",
                "registrable_domain": "vendor.org",
                "typical_link_domains": ["portal.vendor.org", "<b>evil</b>"],
                "typical_attach_types": ["pdf"],
                "mailer_families": {"gmail_web": 8},
                "ask_counts": {"payment": 5},
                "sample_n": 14,
            },
        }
        with i18n.use_language("en"):
            html = portal_pages.mail_detail(base_row, ["robin"], "")
            self.assertIn("Organization domain baseline", html)
            self.assertIn("vendor.org (14 samples)", html)
            self.assertIn("portal.vendor.org", html)
            self.assertIn("gmail_web", html)
            self.assertIn("payment (5)", html)
            self.assertIn("Email-bombing flood context", html)
            self.assertIn("41 distinct domains (29 signup-like)", html)
            self.assertIn("threshold 25", html)
            self.assertIn("Push suppressed during mail flood", html)
            self.assertNotIn("<script>corroborated</script>", html)
            self.assertIn("&lt;script&gt;corroborated&lt;/script&gt;", html)
            self.assertNotIn("<b>evil</b>", html)

            # When per-sender style_profile is mature (sample_n >= 3), org fallback is omitted
            mature_row = dict(base_row, style_profile={"primary_lang": "en", "formality": "formal", "sample_n": 3})
            mature_html = portal_pages.mail_detail(mature_row, ["robin"], "")
            self.assertNotIn("Organization domain baseline", mature_html)

            # Short line in mail_stream surfaces flood_suppressed_push and mailbox_flood
            self.assertIn("flood: push suppressed", portal_pages._short_measured_line(base_row["measured"]))
            self.assertIn(
                "during mail flood",
                portal_pages._short_measured_line({"mailbox_flood": base_row["measured"]["mailbox_flood"]}),
            )

    def test_statistics_renders_ocr_30d_flood_history_jump_nav_and_drawers(self):
        stats_data = {
            "verdicts_7d": {"total": 20, "by_verdict": {"safe": 18, "review": 2}},
            "verdicts_30d": {"total": 80, "by_verdict": {"safe": 75, "review": 5}},
            "decisions_7d": {"total": 2, "scam": 1, "valid": 1, "self": 0},
            "memory": {"personal": 3, "public": 10},
            "rdap": {"cached": 15, "young": 2},
            "clawbacks_30d": {"applied": 1, "skipped": 0, "queued": 0},
            "investigator": {"available": True, "total_7d": 2, "total_30d": 5, "cleared_7d": 1, "upgraded_7d": 1, "rate_7d_pct": 10.0, "by_outcome_30d": {"soft_clear": 3}, "top_gate_reasons_30d": [], "outbox_30d": {}, "iban_receipts": {}},
            "sent_watch": {"status": [], "recent_alerts": [], "totals_30d": {"total": 0, "replied_to_phishing": 0, "outbound_ato_burst": 0}},
            "telemetry": {
                "cache": {"passive_cached": 5, "passive_missing_dmarc": 1, "passive_missing_spf": 0, "passive_ct_young": 1, "web_cached": 2, "web_iban_verified": 1},
                "quotas": {"passive_today": 1, "passive_7d": 4, "web_today": 0, "web_7d": 2, "a2a_today": 0, "a2a_7d": 1},
                "a2a_agents": [],
                "ocr_30d": {"scanned": 12, "clean": 9, "link_hits": 2, "lookalike_hits": 1, "flagged": 3, "timed_out": 0, "budget_exceeded": 0},
            },
            "flood_history": [
                {
                    "mailbox": "robin@example.com",
                    "last_alert_at": datetime(2026, 12, 11, 14, 0, tzinfo=timezone.utc),
                    "peak_distinct_15m": 55,
                    "baseline_p95": 3.5,
                    "suppressed_count": 9,
                }
            ],
            "signals_all_30d": {"ocr_link_host": {"total": 2, "flagged": 2}},
            "signals_30d": {"ocr_link_host": {"total": 1, "scam": 1, "valid": 0}},
            "feeds": [],
            "detection_packs": {"saas_count": 5, "tactic_count": 3},
            "conversation_summary": {"contacts_total": 10, "mature_two_way": 4, "style_active": 3, "maturity_counts": {}},
        }
        for lang, expected in (
            ("en", ("Offline OCR (30d): 12 scanned (9 clean · 2 link hits · 1 lookalike hits)", "Recent email-bombing floods", "Mail &amp; decision flow (last 30 days)", "Operational &amp; signal details", "Signal detections across all mail (30 days) (1)")),
            ("nl", ("Offline OCR (30d): 12 gescand (9 schoon · 2 linktreffers · 1 lookalike-treffers)", "Recente e-mailvloedincidenten", "Mail- en beslissingsstroom (laatste 30 dagen)")),
            ("de", ("Offline-OCR (30T): 12 gescannt (9 unauffällig · 2 Link-Treffer · 1 Lookalike-Treffer)", "Kürzliche E-Mail-Flutereignisse", "Mail- und Entscheidungsfluss (letzte 30 Tage)")),
        ):
            with i18n.use_language(lang):
                html = portal_pages.statistics(stats_data, ["robin"], "")
                for tok in expected:
                    self.assertIn(tok, html)
                self.assertIn('class="jump-nav"', html)
                self.assertIn('class="panel-drawer"', html)

    def test_portal_read_v2_observability_queries_and_fail_open(self):
        def handler_present(sql: str, params: tuple):
            if "to_regclass(%s)" in sql:
                return [{"ok": True}]
            if "FROM portal_domain_style_profiles" in sql and "WHERE mailbox = ANY(%s)" in sql:
                return [{"mailbox": "robin@example.com", "registrable_domain": "org.example", "typical_link_domains": ["org.example"], "typical_attach_types": ["pdf"], "dkim_selectors": ["s1"], "relay_domains": [], "mailer_families": {}, "ask_counts": {}, "sample_n": 7, "updated_at": None}]
            if "FROM portal_domain_style_profiles" in sql and "WHERE mailbox = %s AND registrable_domain = %s" in sql:
                return [{"mailbox": "robin@example.com", "registrable_domain": "org.example", "typical_link_domains": ["org.example"], "typical_attach_types": ["pdf"], "dkim_selectors": ["s1"], "relay_domains": [], "mailer_families": {}, "ask_counts": {}, "sample_n": 7, "updated_at": None}]
            if "FROM portal_flood_status" in sql and "NOT is_active" in sql:
                return [{"mailbox": "robin@example.com", "active_since": None, "expires_at": None, "is_active": False, "last_alert_at": datetime(2026, 12, 11, tzinfo=timezone.utc), "peak_distinct_15m": 44, "baseline_p95": 3.0, "suppressed_count": 8, "updated_at": None}]
            if "FROM portal_mail_ocr_events" in sql:
                return [{"scanned": 10, "clean": 7, "link_hits": 2, "lookalike_hits": 1, "flagged": 3, "timed_out": 0, "budget_exceeded": 0}]
            if "FROM portal_mail_stream" in sql and "ocr_used" in sql:
                self.assertIn("measured->'ocr_used' = 'true'::jsonb", sql)
                self.assertIn("COALESCE(measured->'signal_codes', '[]'::jsonb) ?", sql)
                return [{"scanned": 10, "clean": 7, "link_hits": 2, "lookalike_hits": 1, "flagged": 3, "timed_out": 0, "budget_exceeded": 0}]
            if "FROM portal_mail_stream" in sql and "WHERE mailbox = %s AND uidvalidity = %s AND uid = %s" in sql:
                return [{"mailbox": "robin@example.com", "uidvalidity": 1, "uid": 5, "first_seen": 1700000000.0, "from_addr": "a@org.example", "from_domain": "org.example", "subject": "Org", "verdict": "safe", "confidence": 0.9, "category": "personal", "model": "m", "latency_ms": 10, "decision_id": None, "decision_status": None, "decision_choice": None, "measured": {}}]
            if "FROM contact WHERE mailbox = ANY(%s)" in sql:
                return [{"total": 0, "trusted": 0, "blocked": 0, "domains": 0}]
            return []

        conn = _FakeConn(handler_present)
        learn = portal_read.learning_overview(conn, ["robin"])
        self.assertEqual(len(learn["domain_style_profiles"]), 1)
        self.assertEqual(learn["domain_style_profiles"][0]["registrable_domain"], "org.example")
        self.assertEqual(len(learn["flood_history"]), 1)
        self.assertEqual(learn["flood_history"][0]["peak_distinct_15m"], 44)

        det = portal_read.mail_detail(conn, ["robin"], "robin", 1, 5)
        self.assertIsNotNone(det["domain_style_profile"])
        self.assertEqual(det["domain_style_profile"]["sample_n"], 7)

        st = portal_read.statistics_overview(conn, ["robin"])
        self.assertEqual(st["telemetry"]["ocr_30d"], {"scanned": 10, "clean": 7, "link_hits": 2, "lookalike_hits": 1, "flagged": 3, "timed_out": 0, "budget_exceeded": 0})
        self.assertEqual(len(st["flood_history"]), 1)

        # Fail-open when views don't exist (also covers pre-036 OCR fallback)
        def handler_absent(sql: str, params: tuple):
            if "to_regclass(%s)" in sql:
                return [{"ok": False}]
            if (
                "portal_domain_style_profiles" in sql
                or "portal_flood_status" in sql
                or "portal_mail_ocr_events" in sql
                or "portal_mail_stream_light" in sql
                or "portal_mail_signals_light" in sql
                or "portal_investigator_outcomes" in sql
            ):
                raise AssertionError(f"Must not query absent view: {sql}")
            if "FROM portal_mail_stream" in sql and "ocr_used" in sql:
                self.assertIn("measured->'ocr_used' = 'true'::jsonb", sql)
                self.assertIn("COALESCE(measured->'signal_codes', '[]'::jsonb) ?", sql)
                return [{"scanned": 4, "clean": 3, "link_hits": 1, "lookalike_hits": 0, "flagged": 1, "timed_out": 0, "budget_exceeded": 0}]
            if "FROM contact WHERE mailbox = ANY(%s)" in sql:
                return [{"total": 0, "trusted": 0, "blocked": 0, "domains": 0}]
            return []

        conn_abs = _FakeConn(handler_absent)
        learn_abs = portal_read.learning_overview(conn_abs, ["robin"])
        self.assertEqual(learn_abs["domain_style_profiles"], [])
        self.assertEqual(learn_abs["flood_history"], [])
        st_abs = portal_read.statistics_overview(conn_abs, ["robin"])
        self.assertEqual(st_abs["telemetry"]["ocr_30d"]["scanned"], 4)

    def test_decision_pages_ux_css_dark_mode_trend_svg_alert_tile_and_investigated_drawer(self):
        from dokimasia import decision_pages as dp

        for selector in (".nav-divider", ".jump-nav", ".section-group-head", ".norm-stats", ".norm-stat", "details.card-details", "details.panel-drawer", "details.row-details", ".status-tile.is-alert", ".sub-tabs", ".sub-tab-count", ".hub-controls", ".flag-detail-body"):
            self.assertIn(selector, dp.STYLE)

        with i18n.use_language("en"):
            nav = dp._navigation("", active_tab="overview")
            self.assertIn('Investigations</a><span class="nav-divider" aria-hidden="true"></span><a href="/?weergave=leren"', nav)

            days = [(datetime(2026, 12, d, tzinfo=timezone.utc).date(), 1 if d in (10, 14) else 0) for d in range(1, 15)]
            svg = dp._trend(days)
            for var_tok in ("var(--muted)", "var(--border-strong)", "var(--accent)", "var(--info-fg)"):
                self.assertIn(var_tok, svg)
            for bad_hex in ("#192336", "#43536c", "#164880", "#597b9e"):
                self.assertNotIn(bad_hex, svg)

            stats = {"now": datetime(2026, 12, 14, tzinfo=timezone.utc), "week": 1, "days": days, "activity": {"robin@example.com": {}}}
            inbox_empty = dp.inbox([], [], ["robin"], "", [], stats)
            self.assertNotIn("status-tile is-alert", inbox_empty)
            inbox_pending = dp.inbox([{"id": 1, "mailbox": "robin@example.com", "subject": "Check", "published_at": datetime(2026, 12, 14, tzinfo=timezone.utc)}], [], ["robin"], "", [], stats)
            self.assertIn("status-tile is-alert", inbox_pending)

            inv_html = portal_pages.investigated(
                {
                    "available": True,
                    "counts_7d": {"upgrade": 1},
                    "pending_receipts": [],
                    "resolved_receipts": [],
                    "runs": [{
                        "job_id": 1,
                        "mailbox": "robin@example.com",
                        "uidvalidity": 1,
                        "uid": 42,
                        "subject": "Wire check",
                        "from_addr": "a@b.test",
                        "contract_outcome": "upgrade",
                        "phase1_verdict": "review",
                        "phase1_confidence": 0.6,
                        "verdict": "suspicious",
                        "confidence": 0.9,
                        "summary": "Short summary",
                        "reasoning": ["Reason one", "Reason two"],
                        "evidence_refs": ["ref:1"],
                    }],
                },
                ["robin"],
                "",
            )
            self.assertIn('<details class="row-details">', inv_html)
            self.assertIn("Reasoning &amp; evidence (3)", inv_html)
            self.assertIn("Short summary", inv_html)
            self.assertIn("Reason one", inv_html)
            self.assertIn("ref:1", inv_html)

    def test_subdomain_normalization_and_malformed_style_counts_resilience(self):
        seen_domains: list[tuple[str, str]] = []

        def handler(sql: str, params: tuple):
            if "to_regclass(%s)" in sql:
                return [{"ok": True}]
            if "FROM portal_mail_stream" in sql:
                return [{
                    "mailbox": "robin@example.com",
                    "uidvalidity": 1,
                    "uid": 77,
                    "first_seen": 1700000000.0,
                    "from_addr": "billing@mail.vendor.org",
                    "from_domain": "mail.vendor.org",
                    "subject": "Subdomain invoice",
                    "verdict": "safe",
                    "confidence": 0.9,
                    "category": "bill",
                    "model": "m",
                    "latency_ms": 20,
                    "decision_id": None,
                    "decision_status": None,
                    "decision_choice": None,
                    "measured": {},
                }]
            if "FROM portal_domain_style_profiles" in sql:
                seen_domains.append(params)
                return [{
                    "mailbox": "robin@example.com",
                    "registrable_domain": "vendor.org",
                    "typical_link_domains": ["vendor.org"],
                    "typical_attach_types": ["pdf"],
                    "dkim_selectors": ["s1"],
                    "relay_domains": [],
                    "mailer_families": {"gmail_web": "bad-num", "microsoft_365": 4, "weird": None},
                    "ask_counts": {"payment": "not-a-number", "credentials": 2, "odd": []},
                    "sample_n": 10,
                    "updated_at": None,
                }]
            return []

        conn = _FakeConn(handler)
        det = portal_read.mail_detail(conn, ["robin"], "robin", 1, 77)
        self.assertIsNotNone(det)
        self.assertEqual(seen_domains, [("robin@example.com", "vendor.org")])
        self.assertIsNotNone(det["domain_style_profile"])

        det["style_profile"] = {
            "primary_lang": "en",
            "formality": "formal",
            "sample_n": 1,
            "ask_counts": {"payment": "broken", "credentials": 1},
            "mailer_families": {"esp_bulk": None, "apple_mail": 2},
        }
        with i18n.use_language("en"):
            html = portal_pages.mail_detail(det, ["robin"], "")
        self.assertIn("Organization domain baseline", html)
        self.assertIn("vendor.org (10 samples)", html)
        self.assertIn("microsoft_365", html)
        self.assertIn("credentials (2)", html)
        self.assertIn("apple_mail", html)
        self.assertIn("credentials (1)", html)


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
