"""Unit tests for Behavioral Profiling v2: mailbox profiles, archetype derivation, surprise scoring, and tone i18n."""
from __future__ import annotations

from datetime import datetime, timezone
from email.message import EmailMessage
import json
import time
from typing import Any
import unittest
from unittest import mock

from dokimasia import i18n, tone


def _make_msg(
    *,
    from_addr: str = "colleague@partner.nl",
    body: str = "Beste Robin, wij hebben het voorstel van deze week nog niet op de planning staan, maar kunnen morgen voor ons team verder kijken.",
    dkim_d: str = "partner.nl",
    dkim_s: str = "s1",
    relay: str = "mx.partner.nl",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = "robin@example.com"
    msg["Subject"] = "Overleg"
    msg["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s={dkim_s}; b=sig"
    msg["Received"] = f"from {relay} (mx [198.51.100.10]) by mail.example.com with ESMTPS"
    msg.set_content(body)
    return msg


class _RecordingCursor:
    """Configurable fake DB cursor for unit-testing tone.py SQL paths without a PG socket."""

    def __init__(self, handler):
        self._handler = handler
        self._result_one = None
        self._result_all = []
        self.rowcount = 1
        self.executed: list[tuple[str, Any]] = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        sql_s = str(sql)
        self.executed.append((sql_s, params))
        res = self._handler(sql_s, params)
        if isinstance(res, tuple) and len(res) == 2 and res[0] in ("one", "all"):
            if res[0] == "one":
                self._result_one = res[1]
                self._result_all = [] if res[1] is None else [res[1]]
            else:
                self._result_all = list(res[1])
                self._result_one = self._result_all[0] if self._result_all else None
        else:
            self._result_one = res
            self._result_all = [] if res is None else [res]

    def fetchone(self):
        return self._result_one

    def fetchall(self):
        return list(self._result_all)


class _FakeConn:
    def __init__(self, handler):
        self._handler = handler
        self.committed = 0
        self.rolled_back = 0
        self.cursors: list[_RecordingCursor] = []

    def cursor(self):
        cur = _RecordingCursor(self._handler)
        self.cursors.append(cur)
        return cur

    def commit(self):
        self.committed += 1

    def rollback(self):
        self.rolled_back += 1


class _FakeStore:
    def __init__(self, db):
        self.db = db


class MailboxArchetypeAndSurpriseTests(unittest.TestCase):
    def test_derive_mailbox_archetype_all_four_buckets_and_boundaries(self):
        # < 30 total mails -> always low_volume
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=29, cold_rate=0.9, two_way_ratio=0.5, intent_dist={"invoice": 0.9}
            ),
            "low_volume",
        )
        # invoice + payment_request >= 0.45 -> transactional_billing
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=30, cold_rate=0.8, two_way_ratio=0.4,
                intent_dist={"invoice": 0.30, "payment_request": 0.15, "personal": 0.55},
            ),
            "transactional_billing",
        )
        # Below 0.45 billing, cold_rate >= 0.40 and two_way_ratio >= 0.15 -> high_cold_support
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=50, cold_rate=0.40, two_way_ratio=0.15,
                intent_dist={"invoice": 0.20, "payment_request": 0.24},
            ),
            "high_cold_support",
        )
        # two_way_ratio None still allows high_cold_support when cold_rate >= 0.40
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=40, cold_rate=0.55, two_way_ratio=None, intent_dist={},
            ),
            "high_cold_support",
        )
        # High cold rate but very low two-way ratio (<0.15) -> personal_general (newsletter-heavy inbox, not support)
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=60, cold_rate=0.55, two_way_ratio=0.14, intent_dist={"newsletter/marketing": 0.6},
            ),
            "personal_general",
        )
        # Low cold rate, low billing -> personal_general
        self.assertEqual(
            tone.derive_mailbox_archetype(
                total_mails=120, cold_rate=0.15, two_way_ratio=0.50, intent_dist={"personal": 0.7},
            ),
            "personal_general",
        )

    def test_evaluate_mailbox_surprise_high_surprise_and_low_volume_gate(self):
        self.assertEqual(
            tone.evaluate_mailbox_surprise(None, asks_for={"credentials": True}),
            {
                "high_surprise": False,
                "surprise_asks": [],
                "low_surprise_support": False,
                "archetype": "low_volume",
                "reason": "",
            },
        )
        # Under 30 mails -> never high_surprise
        low_prof = {
            "total_mails": 25,
            "derived_archetype": "low_volume",
            "ask_rate_by_type": {},
        }
        res_low = tone.evaluate_mailbox_surprise(low_prof, asks_for={"credentials": True, "payment": True})
        self.assertFalse(res_low["high_surprise"])
        self.assertEqual(res_low["surprise_asks"], [])

        # Mature personal mailbox where credentials/off_channel never happen (<0.02), payment is common (0.10)
        mature_prof = {
            "total_mails": 100,
            "derived_archetype": "personal_general",
            "ask_rate_by_type": {"payment": 0.10, "credentials": 0.01, "paid_service": 0.02},
        }
        res = tone.evaluate_mailbox_surprise(
            mature_prof,
            asks_for={"credentials": True, "payment": True, "off_channel": True, "paid_service": True},
        )
        self.assertTrue(res["high_surprise"])
        self.assertEqual(res["surprise_asks"], ["credentials", "off_channel"])
        self.assertFalse(res["low_surprise_support"])
        self.assertIn("credentials", res["reason"])

    def test_evaluate_mailbox_surprise_low_surprise_support_guards(self):
        support_prof = {
            "total_mails": 80,
            "cold_rate": 0.60,
            "two_way_ratio": 0.35,
            "derived_archetype": "high_cold_support",
            "ask_rate_by_type": {"payment": 0.05},
        }
        # Routine cold inquiry with screenshot/PDF and no external links or sensitive asks -> low_surprise_support
        ok = tone.evaluate_mailbox_surprise(
            support_prof,
            asks_for={},
            attach_types=["image/png", "application/pdf"],
            is_cold=True,
            has_external_links=False,
        )
        self.assertTrue(ok["low_surprise_support"])
        self.assertFalse(ok["high_surprise"])
        self.assertEqual(ok["archetype"], "high_cold_support")

        # External link present -> NOT low_surprise_support
        with_link = tone.evaluate_mailbox_surprise(
            support_prof, asks_for={}, attach_types=["image/jpeg"], is_cold=True, has_external_links=True,
        )
        self.assertFalse(with_link["low_surprise_support"])

        # Sensitive ask present -> NOT low_surprise_support
        with_ask = tone.evaluate_mailbox_surprise(
            support_prof, asks_for={"personal_data": True}, attach_types=[], is_cold=True, has_external_links=False,
        )
        self.assertFalse(with_ask["low_surprise_support"])

        # Non-routine attachment (e.g. zip/html) -> NOT low_surprise_support
        with_zip = tone.evaluate_mailbox_surprise(
            support_prof, asks_for={}, attach_types=["application/zip"], is_cold=True, has_external_links=False,
        )
        self.assertFalse(with_zip["low_surprise_support"])


class SenderInfraAndLocalizationTests(unittest.TestCase):
    def test_check_and_record_dry_run_skips_write_and_record_sender_infra_writes(self):
        writes = []

        def handler(sql, params):
            if "to_regclass('dokimasia.sender_infra')" in sql:
                return ("one", (True,))
            if "SELECT dkim_d, return_path_dom" in sql:
                return ("all", [("partner.nl", "mx.partner.nl", "nl", 4)])
            if "INSERT INTO dokimasia.sender_infra" in sql:
                writes.append(params)
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)
        store = _FakeStore(conn)
        en_body = "Dear Robin, please urgently review the proposal from our team before the meeting this week."
        msg = _make_msg(from_addr="alice@partner.nl", body=en_body, dkim_d="evil.org", relay="evil-mx.org")

        res_dry = tone.check_and_record(
            store, "robin@example.com", "alice@partner.nl", msg, en_body,
            established=True, dry_run=True,
        )
        self.assertTrue(res_dry["drifted"])
        self.assertEqual(writes, [])
        self.assertEqual(conn.committed, 0)

        # Post-verdict write via record_sender_infra
        ok = tone.record_sender_infra(store, "robin@example.com", "alice@partner.nl", msg, en_body)
        self.assertTrue(ok)
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][0], "robin@example.com")
        self.assertEqual(writes[0][1], "partner.nl")
        self.assertEqual(conn.committed, 1)

        # Apple Private Relay never writes
        self.assertFalse(
            tone.record_sender_infra(
                store, "robin@example.com", "x@privaterelay.appleid.com", msg, en_body,
                facts={"from_domain": "privaterelay.appleid.com"},
            )
        )
        self.assertEqual(len(writes), 1)

    def test_evaluate_drift_domain_peer_and_mailbox_profile_localized_en_nl_de(self):
        prior = {
            "seen_n": 5,
            "lang_counts": {"nl": 5},
            "dkim_domains": ["partner.nl"],
            "relay_domains": ["mx.partner.nl"],
        }
        with i18n.use_language("en"):
            r_en = tone.evaluate_drift(prior, lang="en", dkim_domain="bad.org", relay_domain="bad-mx.org", established=True)
            self.assertIn("language shift", r_en["summary"])
            self.assertIn("unfamiliar sending infrastructure", r_en["summary"])
        with i18n.use_language("de"):
            r_de = tone.evaluate_drift(prior, lang="en", dkim_domain="bad.org", relay_domain="bad-mx.org", established=True)
            self.assertIn("Sprachwechsel", r_de["summary"])
            self.assertIn("unbekannte Versandinfrastruktur", r_de["summary"])
        with i18n.use_language("nl"):
            r_nl = tone.evaluate_drift(prior, lang="en", dkim_domain="bad.org", relay_domain="bad-mx.org", established=True)
            self.assertIn("taalverschuiving", r_nl["summary"])
            self.assertIn("onbekende verzendinfrastructuur", r_nl["summary"])

        # domain_peer_line localization
        peer_conn = _FakeConn(lambda sql, params: ("one", (3,)))
        peer_store = _FakeStore(peer_conn)
        with i18n.use_language("en"):
            p_en = tone.domain_peer_line(peer_store, "robin@example.com", "new@partner.nl", "partner.nl", is_new_sender=True)
            self.assertIn("Domain colleague (measured):", p_en)
            self.assertIn("3 previously safe", p_en)
        with i18n.use_language("de"):
            p_de = tone.domain_peer_line(peer_store, "robin@example.com", "new@partner.nl", "partner.nl", is_new_sender=True)
            self.assertIn("Domain-Kollege (eigene Messung):", p_de)
        with i18n.use_language("nl"):
            p_nl = tone.domain_peer_line(peer_store, "robin@example.com", "new@partner.nl", "partner.nl", is_new_sender=True)
            self.assertIn("Domein-collega (eigen meting):", p_nl)

        # mailbox_profile_line localization with v2 fields
        def prof_handler(sql, params):
            if "to_regclass('dokimasia.mailbox_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "FROM dokimasia.mailbox_profile" in sql:
                return ("one", (
                    "support@example.com", 90, 50, 0.62, {"en": 0.7, "nl": 0.3}, ["example.com"],
                    0.30, {"invoice": 0.25, "personal": 0.50}, {"payment": 0.04}, {"application/pdf": 0.8},
                    0.40, 0.25, 4.0, 8.0, "high_cold_support", datetime.now(timezone.utc),
                ))
            return ("one", None)

        prof_store = _FakeStore(_FakeConn(prof_handler))
        with i18n.use_language("en"):
            line_en = tone.mailbox_profile_line(prof_store, "support@example.com")
            self.assertIn("Mailbox profile (measured, 90d, N=50):", line_en)
            self.assertIn("High-cold / support mailbox", line_en)
            self.assertIn("two-way 40%", line_en)
            self.assertIn("top intents", line_en)
        with i18n.use_language("de"):
            line_de = tone.mailbox_profile_line(prof_store, "support@example.com")
            self.assertIn("Postfach-Profil (eigene Messung, 90T, N=50):", line_de)
            self.assertIn("Zwei-Wege 40%", line_de)
        with i18n.use_language("nl"):
            line_nl = tone.mailbox_profile_line(prof_store, "support@example.com")
            self.assertIn("Mailbox-profiel (eigen meting, 90d, N=50):", line_nl)
            self.assertIn("tweerichting 40%", line_nl)
            self.assertIn("hoofdintenties", line_nl)


class RefreshAndLoadProfileV2Tests(unittest.TestCase):
    def test_load_mailbox_profile_handles_pre_004_schema_gracefully(self):
        def pre004_handler(sql, params):
            if "to_regclass('dokimasia.mailbox_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (False,))
            if "FROM dokimasia.mailbox_profile" in sql:
                return ("one", (
                    "alice@example.com", 90, 45, 0.50, {"nl": 1.0}, ["partner.nl"],
                    datetime.now(timezone.utc),
                ))
            return ("one", None)

        store = _FakeStore(_FakeConn(pre004_handler))
        prof = tone.load_mailbox_profile(store, "alice@example.com")
        self.assertIsNotNone(prof)
        self.assertEqual(prof["total_mails"], 45)
        self.assertEqual(prof["derived_archetype"], "high_cold_support")
        self.assertEqual(prof["intent_dist"], {})
        self.assertIsNone(prof["two_way_ratio"])

    def test_refresh_mailbox_profiles_computes_all_v2_columns(self):
        now = time.time()
        # 40 billing mails across 4 hourly buckets -> transactional_billing
        mail_rows = []
        for i in range(40):
            ts = now - 3600 * (i // 10) - (i % 10) * 60
            is_cold = i < 20
            from_dom = "gmail.com" if i < 10 else "vendor.nl"
            ev = {
                "hits": ["eerste keer contact met afzender"] if is_cold else [],
                "model_contact": {"asks_for": {"payment": True if i < 20 else False, "credentials": i == 0}},
                "attach_types": ["application/pdf"] if i < 30 else ["image/png"],
                "shape_link_hosts": ["pay.vendor.nl"],
            }
            mail_rows.append((json.dumps(ev), from_dom, f"s{i}@{from_dom}", "bill" if i < 25 else "personal", ts))

        upserts = []

        def handler(sql, params):
            if "to_regclass('dokimasia.mailbox_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql and params and params[1] == "derived_archetype":
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "SELECT to_regclass(" in sql:
                return ("one", (True,))
            if "SELECT DISTINCT lower(btrim(" in sql:
                return ("all", [("billing@example.com",)])
            if "SELECT count(DISTINCT mc.mid)::int" in sql:
                return ("one", (15,))
            if "SELECT decision_evidence, from_domain, from_addr, category, first_seen" in sql:
                return ("all", mail_rows)
            if "FROM dokimasia.contact_identity_graph" in sql:
                return ("one", (20, 6))
            if "FROM dokimasia.thread_state" in sql:
                return ("one", (10, 4))
            if "FROM dokimasia.sender_infra" in sql:
                return ("all", [("nl", 30), ("en", 10)])
            if "INSERT INTO dokimasia.mailbox_profile" in sql:
                upserts.append((sql, params))
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)
        rep = tone.refresh_mailbox_profiles(conn, window_days=90)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(rep["updated"], 1)
        mb = rep["mailboxes"]["billing@example.com"]
        self.assertEqual(mb["total_mails"], 40)
        self.assertEqual(mb["cold_rate"], 0.5)
        self.assertEqual(mb["freemail_cold_rate"], 0.25)
        self.assertEqual(mb["intent_dist"]["invoice"], 0.625)
        self.assertEqual(mb["ask_rate_by_type"]["payment"], 0.5)
        self.assertEqual(mb["ask_rate_by_type"]["credentials"], 0.025)
        self.assertEqual(mb["attach_type_dist"]["application/pdf"], 0.75)
        self.assertEqual(mb["two_way_ratio"], 0.3)
        self.assertEqual(mb["user_initiation_rate"], 0.4)
        self.assertGreater(mb["distinct_senders_15m_p95"], 0.0)
        self.assertGreater(mb["hourly_arrivals_p95"], 0.0)
        self.assertEqual(mb["derived_archetype"], "transactional_billing")
        self.assertEqual(len(upserts), 1)
        self.assertIn("derived_archetype", upserts[0][0])

    def test_refresh_mailbox_profiles_pre_004_fallback_uses_legacy_insert(self):
        upserts = []

        def handler(sql, params):
            if "to_regclass('dokimasia.mailbox_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (False,))
            if "SELECT to_regclass(" in sql:
                return ("one", (True,))
            if "SELECT DISTINCT lower(btrim(" in sql:
                return ("all", [("legacy@example.com",)])
            if "SELECT count(DISTINCT mc.mid)::int" in sql:
                return ("one", (5,))
            if "SELECT decision_evidence" in sql:
                return ("all", [])
            if "FROM dokimasia.contact_identity_graph" in sql:
                return ("one", (0, 0))
            if "FROM dokimasia.thread_state" in sql:
                return ("one", (0, 0))
            if "FROM dokimasia.sender_infra" in sql:
                return ("all", [])
            if "FROM dokimasia.sender_style_profile" in sql:
                return ("all", [])
            if "INSERT INTO dokimasia.mailbox_profile" in sql:
                upserts.append((sql, params))
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)
        rep = tone.refresh_mailbox_profiles(conn, window_days=90)
        self.assertEqual(rep["status"], "ok")
        self.assertEqual(len(upserts), 1)
        self.assertNotIn("derived_archetype", upserts[0][0])


if __name__ == "__main__":
    unittest.main()
