"""Unit tests for Wave 2 Worker C: email-bombing flood, TOAD/VEC packs, tactic_memory, and notice safety."""
from __future__ import annotations

from datetime import datetime, timezone
import unittest

from dokimasia import campaign_metadata as cm
from dokimasia import decision_notices as notices
from dokimasia import detection_packs, i18n
from dokimasia import tactic_memory as tm
from tests._fake_store import Store as SqliteStore


NOW = 1800000000.0
MB = "alice@example.org"


class _FakePgCursor:
    def __init__(self, conn: "_FakePgConn"):
        self._conn = conn
        self._result: list[tuple] = []

    def execute(self, sql: str, params=()):
        if self._conn.raise_on_execute:
            raise RuntimeError("simulated database failure")
        norm = " ".join(sql.split())
        self._conn.queries.append((norm, tuple(params or ())))

        if norm == "SELECT to_regclass('dokimasia.mail') IS NOT NULL":
            self._result = [(self._conn.has_mail,)]
            return
        if norm == "SELECT to_regclass('dokimasia.contact_identity_graph') IS NOT NULL":
            self._result = [(self._conn.has_cig,)]
            return
        if norm == "SELECT to_regclass('dokimasia.mailbox_flood_state') IS NOT NULL":
            self._result = [(self._conn.has_flood_state,)]
            return

        if norm.startswith("SELECT COUNT(DISTINCT lower(btrim(m.from_addr)))::int FROM dokimasia.mail m"):
            mb = params[0]
            window_start = float(params[1])
            now_ts = float(params[2])
            exclude_mature = "contact_identity_graph" in norm
            distinct = set()
            for row in self._conn.mail_rows:
                if row["mailbox"] != mb:
                    continue
                if not (window_start <= float(row["first_seen"]) <= now_ts):
                    continue
                addr = (row.get("from_addr") or "").strip().lower()
                if not addr:
                    continue
                if exclude_mature and (mb, addr) in self._conn.mature_contacts:
                    continue
                distinct.add(addr)
            self._result = [(len(distinct),)]
            return

        if norm.startswith("SELECT active_since, expires_at, last_alert_at,"):
            mb = params[0]
            row = self._conn.flood_state.get(mb)
            if row is None:
                self._result = []
            else:
                self._result = [(
                    row["active_since"],
                    row["expires_at"],
                    row["last_alert_at"],
                    row["peak_distinct_15m"],
                    row["baseline_p95"],
                    row["suppressed_count"],
                )]
            return

        if norm.startswith("INSERT INTO dokimasia.mailbox_flood_state"):
            mb, now_dt, expires_dt, alert_dt, count, p95, updated_dt = params
            existing = self._conn.flood_state.get(mb)
            if existing is None:
                self._conn.flood_state[mb] = {
                    "active_since": now_dt,
                    "expires_at": expires_dt,
                    "last_alert_at": alert_dt,
                    "peak_distinct_15m": int(count),
                    "baseline_p95": float(p95),
                    "suppressed_count": 0,
                    "updated_at": updated_dt,
                }
            else:
                still_active = (
                    existing["expires_at"] is not None
                    and existing["expires_at"] > updated_dt
                )
                active_since = (
                    existing["active_since"] or now_dt
                    if still_active
                    else now_dt
                )
                new_expires = (
                    max(existing["expires_at"], expires_dt)
                    if existing["expires_at"] is not None
                    else expires_dt
                )
                new_peak = (
                    max(existing["peak_distinct_15m"], int(count))
                    if still_active
                    else int(count)
                )
                new_suppressed = existing["suppressed_count"] if still_active else 0
                new_alert = alert_dt if alert_dt is not None else existing["last_alert_at"]
                self._conn.flood_state[mb] = {
                    "active_since": active_since,
                    "expires_at": new_expires,
                    "last_alert_at": new_alert,
                    "peak_distinct_15m": new_peak,
                    "baseline_p95": float(p95),
                    "suppressed_count": new_suppressed,
                    "updated_at": updated_dt,
                }
            self._result = []
            return

        if norm.startswith("UPDATE dokimasia.mailbox_flood_state SET suppressed_count = suppressed_count + 1"):
            mb = params[0]
            if mb in self._conn.flood_state:
                self._conn.flood_state[mb]["suppressed_count"] += 1
            self._result = []
            return

        raise AssertionError(f"unexpected SQL in test double: {norm}")

    def fetchone(self):
        return self._result.pop(0) if self._result else None

    def close(self):
        pass


class _FakePgConn:
    def __init__(
        self,
        *,
        has_mail: bool = True,
        has_cig: bool = True,
        has_flood_state: bool = True,
        autocommit: bool = False,
    ):
        self.has_mail = has_mail
        self.has_cig = has_cig
        self.has_flood_state = has_flood_state
        self.autocommit = autocommit
        self.mail_rows: list[dict] = []
        self.mature_contacts: set[tuple[str, str]] = set()
        self.flood_state: dict[str, dict] = {}
        self.queries: list[tuple[str, tuple]] = []
        self.commits = 0
        self.rollbacks = 0
        self.raise_on_execute = False

    def cursor(self):
        return _FakePgCursor(self)

    def commit(self):
        self.commits += 1

    def rollback(self):
        self.rollbacks += 1


class _FakePgStore:
    def __init__(self, conn: _FakePgConn):
        self.db = conn


class EmailBombingFloodTests(unittest.TestCase):
    def _seed_senders(self, conn: _FakePgConn, count: int, *, mailbox: str = MB, ts: float = NOW - 60, prefix: str = "bot"):
        for i in range(count):
            conn.mail_rows.append({
                "mailbox": mailbox,
                "from_addr": f"{prefix}{i}@spam-{i}.example",
                "first_seen": ts,
            })

    def test_flood_constants_match_contract(self):
        self.assertEqual(cm.FLOOD_WINDOW_S, 900)
        self.assertEqual(cm.FLOOD_MIN_DISTINCT, 25)
        self.assertEqual(cm.FLOOD_MULT, 5.0)
        self.assertEqual(cm.FLOOD_DURATION_S, 1800)
        self.assertEqual(cm.FLOOD_ALERT_COOLDOWN_S, 21600)

    def test_threshold_math_and_mature_sender_exclusion(self):
        conn = _FakePgConn()
        store = _FakePgStore(conn)
        # 24 cold senders + 5 mature two-way contacts + 3 out-of-window senders + 5 in another mailbox
        self._seed_senders(conn, 24, ts=NOW - 100, prefix="cold")
        self._seed_senders(conn, 5, ts=NOW - 100, prefix="mature")
        for i in range(5):
            conn.mature_contacts.add((MB, f"mature{i}@spam-{i}.example"))
        self._seed_senders(conn, 3, ts=NOW - cm.FLOOD_WINDOW_S - 1, prefix="old")
        self._seed_senders(conn, 5, mailbox="bob@example.org", ts=NOW - 100, prefix="other")

        # 24 < 25 -> no flood
        r1 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=2.0, now=NOW)
        self.assertFalse(r1["flood_active"])
        self.assertFalse(r1["just_triggered"])
        self.assertFalse(r1["should_alert"])
        self.assertEqual(r1["distinct_new_15m"], 24)
        self.assertEqual(r1["threshold"], 25.0)
        self.assertEqual(r1["alert_text"], "")

        # Higher baseline_p95 raises threshold: max(25, 5 * 8.0) = 40.0
        self._seed_senders(conn, 6, ts=NOW - 50, prefix="extra")
        r2 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=8.0, now=NOW)
        self.assertEqual(r2["distinct_new_15m"], 30)
        self.assertEqual(r2["threshold"], 40.0)
        self.assertFalse(r2["flood_active"])

        # Same 30 senders against low baseline_p95=3.0 (threshold 25.0) triggers flood!
        r3 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=3.0, now=NOW)
        self.assertTrue(r3["flood_active"])
        self.assertTrue(r3["just_triggered"])
        self.assertTrue(r3["should_alert"])
        self.assertEqual(r3["distinct_new_15m"], 30)
        self.assertEqual(r3["threshold"], 25.0)
        self.assertEqual(r3["baseline_p95"], 3.0)
        self.assertIn("30", r3["alert_text"])
        self.assertIn("3.0", r3["alert_text"])
        self.assertEqual(conn.flood_state[MB]["peak_distinct_15m"], 30)

    def test_cooldown_persistence_expiry_reset_and_suppression_counter(self):
        conn = _FakePgConn()
        store = _FakePgStore(conn)
        self._seed_senders(conn, 26, ts=NOW - 30, prefix="wave1")

        # Trigger flood at t = NOW
        r1 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=NOW)
        self.assertTrue(r1["flood_active"])
        self.assertTrue(r1["just_triggered"])
        self.assertTrue(r1["should_alert"])
        first_active_since = conn.flood_state[MB]["active_since"]
        self.assertEqual(first_active_since, datetime.fromtimestamp(NOW, tz=timezone.utc))

        # Increment suppressed counter twice during active flood
        cm.increment_flood_suppressed(store, MB)
        cm.increment_flood_suppressed(store, MB)
        self.assertEqual(conn.flood_state[MB]["suppressed_count"], 2)

        # More senders arrive 60s later: still active, not just_triggered, cooldown suppresses repeat alert
        self._seed_senders(conn, 5, ts=NOW + 10, prefix="wave1b")
        r2 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=NOW + 60)
        self.assertTrue(r2["flood_active"])
        self.assertFalse(r2["just_triggered"])
        self.assertFalse(r2["should_alert"])
        self.assertEqual(r2["alert_text"], "")
        self.assertEqual(r2["suppressed_count"], 2)
        self.assertEqual(conn.flood_state[MB]["peak_distinct_15m"], 31)
        self.assertEqual(conn.flood_state[MB]["active_since"], first_active_since)

        # After 15m window clears (distinct_new_15m drops to 0) but before expires_at (NOW + 60 + 1800):
        # flood remains active via expires_at > now
        t_linger = NOW + 1200
        r3 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=t_linger)
        self.assertEqual(r3["distinct_new_15m"], 0)
        self.assertTrue(r3["flood_active"])
        self.assertFalse(r3["just_triggered"])
        self.assertFalse(r3["should_alert"])
        self.assertEqual(r3["suppressed_count"], 2)

        # After expires_at passes (t = NOW + 2500): flood is inactive
        t_after_expiry = NOW + 2500
        r4 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=t_after_expiry)
        self.assertFalse(r4["flood_active"])
        self.assertFalse(r4["just_triggered"])
        self.assertFalse(r4["should_alert"])
        self.assertEqual(r4["suppressed_count"], 0)

        # Second flood wave after expiry but STILL inside 6h cooldown (NOW + 3000 < NOW + 21600):
        # active_since resets, suppressed_count resets to 0, but should_alert remains False!
        t_wave2 = NOW + 3000
        self._seed_senders(conn, 25, ts=t_wave2 - 10, prefix="wave2")
        r5 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=t_wave2)
        self.assertTrue(r5["flood_active"])
        self.assertTrue(r5["just_triggered"])
        self.assertFalse(r5["should_alert"])
        self.assertEqual(r5["alert_text"], "")
        self.assertEqual(r5["suppressed_count"], 0)
        self.assertEqual(conn.flood_state[MB]["active_since"], datetime.fromtimestamp(t_wave2, tz=timezone.utc))
        self.assertEqual(conn.flood_state[MB]["peak_distinct_15m"], 25)

        # Third flood wave after 6h cooldown expires: should_alert fires again!
        t_wave3 = NOW + cm.FLOOD_ALERT_COOLDOWN_S
        self._seed_senders(conn, 27, ts=t_wave3 - 10, prefix="wave3")
        r6 = cm.evaluate_mailbox_flood(store, MB, baseline_p95=1.5, now=t_wave3)
        self.assertTrue(r6["flood_active"])
        self.assertTrue(r6["just_triggered"])
        self.assertTrue(r6["should_alert"])
        self.assertIn("27", r6["alert_text"])
        self.assertEqual(conn.flood_state[MB]["last_alert_at"], datetime.fromtimestamp(t_wave3, tz=timezone.utc))

    def test_write_false_does_not_persist_or_alert(self):
        conn = _FakePgConn()
        store = _FakePgStore(conn)
        self._seed_senders(conn, 28, ts=NOW - 20)
        res = cm.evaluate_mailbox_flood(store, MB, baseline_p95=0.0, now=NOW, write=False)
        self.assertTrue(res["flood_active"])
        self.assertTrue(res["just_triggered"])
        self.assertFalse(res["should_alert"])
        self.assertEqual(res["alert_text"], "")
        self.assertEqual(conn.flood_state, {})

    def test_localized_urgent_alert_in_en_nl_de(self):
        for lang, expected_token in (
            ("en", "email-bombing flood"),
            ("nl", "e-mailbombing"),
            ("de", "E-Mail-Bombing-Flut"),
        ):
            conn = _FakePgConn()
            self._seed_senders(conn, 25, ts=NOW - 10)
            with i18n.use_language(lang):
                res = cm.evaluate_mailbox_flood(_FakePgStore(conn), MB, baseline_p95=2.4, now=NOW)
            self.assertTrue(res["should_alert"])
            self.assertIn(expected_token, res["alert_text"])
            self.assertIn("25", res["alert_text"])
            self.assertIn("2.4", res["alert_text"])

    def test_fail_open_on_sqlite_missing_tables_and_db_errors(self):
        # SQLite test store fails open cleanly
        sqlite_store = SqliteStore(":memory:")
        try:
            res = cm.evaluate_mailbox_flood(sqlite_store, MB, baseline_p95=2.0, now=NOW)
            self.assertFalse(res["flood_active"])
            self.assertEqual(res["distinct_new_15m"], 0)
            self.assertEqual(res["threshold"], 25.0)
            cm.increment_flood_suppressed(sqlite_store, MB)
        finally:
            sqlite_store.close()

        # None store / empty mailbox
        self.assertFalse(cm.evaluate_mailbox_flood(None, MB, now=NOW)["flood_active"])
        self.assertFalse(cm.evaluate_mailbox_flood(_FakePgStore(_FakePgConn()), "", now=NOW)["flood_active"])
        cm.increment_flood_suppressed(None, MB)

        # Missing contact_identity_graph still counts from dokimasia.mail
        conn_no_cig = _FakePgConn(has_cig=False)
        self._seed_senders(conn_no_cig, 25, ts=NOW - 10)
        r_no_cig = cm.evaluate_mailbox_flood(_FakePgStore(conn_no_cig), MB, now=NOW)
        self.assertTrue(r_no_cig["flood_active"])
        self.assertEqual(r_no_cig["distinct_new_15m"], 25)

        # Missing mailbox_flood_state still evaluates count, does not alert without cooldown state
        conn_no_fs = _FakePgConn(has_flood_state=False)
        self._seed_senders(conn_no_fs, 25, ts=NOW - 10)
        r_no_fs = cm.evaluate_mailbox_flood(_FakePgStore(conn_no_fs), MB, now=NOW)
        self.assertTrue(r_no_fs["flood_active"])
        self.assertFalse(r_no_fs["should_alert"])
        cm.increment_flood_suppressed(_FakePgStore(conn_no_fs), MB)

        # DB exception rolls back and fails open
        conn_err = _FakePgConn()
        conn_err.raise_on_execute = True
        r_err = cm.evaluate_mailbox_flood(_FakePgStore(conn_err), MB, now=NOW)
        self.assertFalse(r_err["flood_active"])
        self.assertEqual(conn_err.rollbacks, 1)
        cm.increment_flood_suppressed(_FakePgStore(conn_err), MB)
        self.assertEqual(conn_err.rollbacks, 2)

        # Non-finite now rejected
        for bad_now in (float("nan"), float("inf"), -float("inf")):
            with self.assertRaisesRegex(ValueError, "finite"):
                cm.evaluate_mailbox_flood(_FakePgStore(_FakePgConn()), MB, now=bad_now)


class TacticMemoryShouldLookupTests(unittest.TestCase):
    def setUp(self):
        self.facts_ext = {"registrable_domain": "vendor.example", "freemail": False}
        self.facts_own = {"registrable_domain": "example.org", "freemail": False}
        self.established_signals = {
            "first_contact": False,
            "new_sender": False,
            "floor": "safe",
            "auth": {},
        }

    def test_established_sender_triggers_on_thread_pivot_drift_and_sensitive_ask(self):
        # Routine established sender skips live lookup
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals=self.established_signals,
                personal_score=0,
                own_domain="example.org",
            )
        )

        # Each thread_pivot trigger enables lookup for established senders
        for key in ("cc_drop", "partial_cc_drop", "dormant_revival", "participant_shift", "ask_escalation"):
            with self.subTest(pivot_key=key):
                self.assertTrue(
                    tm.should_lookup(
                        facts=self.facts_ext,
                        signals=self.established_signals,
                        personal_score=0,
                        own_domain="example.org",
                        thread_pivot={key: True},
                    )
                )

        # Unrelated or falsy thread_pivot keys do not trigger
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals=self.established_signals,
                personal_score=0,
                own_domain="example.org",
                thread_pivot={"cc_drop": False, "other": True},
            )
        )

        # Composite drift trigger
        self.assertTrue(
            tm.should_lookup(
                facts=self.facts_ext,
                signals=self.established_signals,
                personal_score=0,
                own_domain="example.org",
                composite_drift={"composite_triggered": True},
            )
        )
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals=self.established_signals,
                personal_score=0,
                own_domain="example.org",
                composite_drift={"composite_triggered": False},
            )
        )

        # First-time sensitive ask trigger
        self.assertTrue(
            tm.should_lookup(
                facts=self.facts_ext,
                signals=self.established_signals,
                personal_score=0,
                own_domain="example.org",
                first_time_sensitive_ask=True,
            )
        )

    def test_short_circuits_override_new_behavioral_triggers(self):
        kwargs = dict(
            personal_score=0,
            own_domain="example.org",
            thread_pivot={"cc_drop": True, "dormant_revival": True},
            composite_drift={"composite_triggered": True},
            first_time_sensitive_ask=True,
        )
        # bulk
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals={**self.established_signals, "bulk": "list-id"},
                **kwargs,
            )
        )
        # local_submission
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals={**self.established_signals, "auth": {"local_submission": True}},
                **kwargs,
            )
        )
        # local_mta_injected
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_ext,
                signals={**self.established_signals, "auth": {"local_mta_injected": True}},
                **kwargs,
            )
        )
        # own_domain
        self.assertFalse(
            tm.should_lookup(
                facts=self.facts_own,
                signals=self.established_signals,
                **kwargs,
            )
        )


class DecisionNoticeSafeRaiseTests(unittest.TestCase):
    def test_new_localized_behavioral_flood_and_toad_raises_pass_safe_raise(self):
        for lang in ("en", "nl", "de"):
            with i18n.use_language(lang):
                samples = [
                    i18n.t("flood.buried_alert_hit"),
                    i18n.lookup("SIGNAL_LABELS", "callback_phishing_candidate"),
                    i18n.lookup("SIGNAL_LABELS", "flood_buried_alert_candidate"),
                    i18n.lookup("SIGNAL_LABELS", "composite_behavioral_drift"),
                    i18n.lookup("SIGNAL_LABELS", "sender_first_time_sensitive_ask"),
                    i18n.lookup("SIGNAL_LABELS", "thread_dormant_revival"),
                    i18n.lookup("SIGNAL_LABELS", "thread_partial_cc_drop"),
                    i18n.lookup("SIGNAL_LABELS", "thread_channel_shift"),
                    i18n.t("conv.formality_shift", prev="formal", curr="informal"),
                    i18n.t("conv.sig_phone_swap"),
                    i18n.t("conv.cc_drop_generic"),
                    i18n.t("conv.ask_escalation", asks="payment"),
                    i18n.t("conv.composite_drift", cues="tone shift, new channel"),
                    i18n.t("conv.dormant_revival", days=45),
                    i18n.t("tone.lang_shift", prev="nl", count=12, curr="en"),
                ]
                for s in samples:
                    with self.subTest(lang=lang, reason=s):
                        self.assertIsNotNone(notices._safe_raise(s))

    def test_safe_raise_still_blocks_pii_links_amounts_and_arbitrary_numbers(self):
        blocked = [
            "Call +31 6 12345678 immediately",
            "Transfer EUR 500 to NL91ABNA0417164300",
            "Visit https://evil.example/login now",
            "Contact victim@example.org about incident 999",
            "Amount USD 399 charged to account",
            "dormant thread revived after 45d — click https://bad.example",
            "Cc participants dropped (alice@example.org)",
        ]
        for s in blocked:
            with self.subTest(blocked=s):
                self.assertIsNone(notices._safe_raise(s))


class CommunityTacticPackV2Tests(unittest.TestCase):
    def setUp(self):
        self.rules = detection_packs.load_tactic_packs(("tactics_community",))
        self.by_id = {r["id"]: r for r in self.rules}

    def test_new_rules_registered_as_soft_with_expected_gates(self):
        self.assertIn("callback_tech_support_toad_multilang", self.by_id)
        self.assertIn("vec_compromised_vendor_doc_lure", self.by_id)

        toad = self.by_id["callback_tech_support_toad_multilang"]
        self.assertEqual(toad["severity"], "soft")
        self.assertEqual(toad["min_matches"], 2)
        self.assertFalse(toad["requires_external_link"])

        vec = self.by_id["vec_compromised_vendor_doc_lure"]
        self.assertEqual(vec["severity"], "soft")
        self.assertEqual(vec["min_matches"], 2)
        self.assertTrue(vec["requires_external_link"])

    def test_callback_toad_multilang_matches_en_nl_de_without_links(self):
        cases = [
            (
                "en",
                "Renewal invoice — billing confirmation",
                "Your plan was automatically debited. Call our helpdesk or refund department to cancel within 48 hours.",
            ),
            (
                "nl",
                "Abonnement verlengd — factuurbevestiging",
                "Het bedrag wordt afgeschreven. Bel ons direct of neem telefonisch contact op om te annuleren binnen 24 uur.",
            ),
            (
                "de",
                "Automatische Verlängerung — Rechnungsbestätigung",
                "Der Betrag wird automatisch abgebucht. Rufen Sie sofort an über unsere gebührenfreie Hotline, um diese Abbuchung zu stornieren.",
            ),
        ]
        for lang, subject, body in cases:
            with self.subTest(lang=lang):
                hits = detection_packs.evaluate_tactic_rules(
                    self.rules,
                    subject=subject,
                    body=body,
                    has_external_link=False,
                    lang=lang,
                )
                self.assertIn("callback_tech_support_toad_multilang", [h["id"] for h in hits])

        # Single phrase alone does not reach min_matches=2
        single = detection_packs.evaluate_tactic_rules(
            self.rules,
            subject="Helpdesk ticket #42",
            body="Thanks for reaching out, your laptop is ready for pickup.",
            has_external_link=False,
        )
        self.assertNotIn("callback_tech_support_toad_multilang", [h["id"] for h in single])

    def test_vec_compromised_vendor_doc_lure_requires_external_link_and_matches_en_nl_de(self):
        cases = [
            (
                "en",
                "Re: Remittance advice — updated remittance",
                "Please sign in to view the invoice and download the remittance advice.",
            ),
            (
                "nl",
                "Re: Gedeelde factuur — betaaloverzicht",
                "Log in om de factuur te bekijken door inloggen met uw zakelijke e-mail.",
            ),
            (
                "de",
                "Re: Freigegebene Rechnung — Zahlungsavis",
                "Bitte melden Sie sich an um die Rechnung zu prüfen und Zahlungsavis herunterladen.",
            ),
        ]
        for lang, subject, body in cases:
            with self.subTest(lang=lang, has_external_link=False):
                hits_no_link = detection_packs.evaluate_tactic_rules(
                    self.rules,
                    subject=subject,
                    body=body,
                    has_external_link=False,
                    lang=lang,
                )
                self.assertNotIn("vec_compromised_vendor_doc_lure", [h["id"] for h in hits_no_link])

            with self.subTest(lang=lang, has_external_link=True):
                hits_link = detection_packs.evaluate_tactic_rules(
                    self.rules,
                    subject=subject,
                    body=body,
                    has_external_link=True,
                    lang=lang,
                )
                self.assertIn("vec_compromised_vendor_doc_lure", [h["id"] for h in hits_link])


if __name__ == "__main__":
    unittest.main()
