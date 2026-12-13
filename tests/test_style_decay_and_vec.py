"""Unit tests for Behavioral Profiling v2: exponential decay, domain_style_profile, composite drift, human approval, and thread hijack v2."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
import json
import unittest
from unittest import mock

from dokimasia import backfill, conversation as conv, i18n


def _make_msg(
    *,
    from_addr: str = "jan@partner.example",
    body: str = "Geachte heer,\n\nWij sturen u het overzicht voor deze week.\n\nMet vriendelijke groet,\nJan",
    dkim_d: str = "partner.example",
    dkim_s: str = "s1",
    relay: str = "mx.partner.example",
    date_hdr: str = "Mon, 07 Dec 2026 10:00:00 +0000",
    x_mailer: str = "Apple Mail (2.3774)",
    auth_results: str = "",
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = "alice@org.example"
    msg["Subject"] = "Quarterly update"
    msg["Date"] = date_hdr
    msg["Message-ID"] = "<m1@partner.example>"
    if x_mailer:
        msg["X-Mailer"] = x_mailer
    if dkim_d or dkim_s:
        msg["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s={dkim_s}; b=test"
    if relay:
        msg["Received"] = f"from {relay} (mx [198.51.100.10]) by mx.org.example with ESMTPS"
    if auth_results:
        msg["Authentication-Results"] = auth_results
    msg.set_content(body)
    return msg


class _FakeCursor:
    def __init__(self, handler):
        self._handler = handler
        self._one = None
        self._all = []

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=None):
        res = self._handler(str(sql), params)
        if isinstance(res, tuple) and len(res) == 2 and res[0] in ("one", "all"):
            if res[0] == "one":
                self._one = res[1]
                self._all = [] if res[1] is None else [res[1]]
            else:
                self._all = list(res[1])
                self._one = self._all[0] if self._all else None
        else:
            self._one = res
            self._all = [] if res is None else [res]

    def fetchone(self):
        return self._one

    def fetchall(self):
        return list(self._all)


class _FakeConn:
    def __init__(self, handler):
        self._handler = handler
        self.committed = 0
        self.rolled_back = 0

    def cursor(self):
        return _FakeCursor(self._handler)

    def commit(self):
        self.committed += 1

    def rollback(self):
        self.rolled_back += 1


class _FakeStore:
    def __init__(self, db):
        self.db = db


class ExponentialDecayTests(unittest.TestCase):
    def test_decay_weights_half_life_and_pruning(self):
        w = {"a.example": 4.0, "b.example": 1.0}
        d0 = conv.decay_weights(w, 0.0)
        self.assertEqual(d0, {"a.example": 4.0, "b.example": 1.0})

        d90 = conv.decay_weights(w, 90.0)
        self.assertAlmostEqual(d90["a.example"], 2.0, places=5)
        self.assertAlmostEqual(d90["b.example"], 0.5, places=5)

        d180 = conv.decay_weights(w, 180.0)
        self.assertAlmostEqual(d180["a.example"], 1.0, places=5)
        self.assertAlmostEqual(d180["b.example"], 0.25, places=5)

        # Very old negligible weight gets pruned cleanly
        d_old = conv.decay_weights({"tiny.example": 1e-4}, 1800.0)
        self.assertEqual(d_old, {})

    def test_update_decayed_weights_eliminates_20_item_freeze_and_caps_at_32(self):
        # Seed 20 old link domains at weight 1.0
        old_weights = {f"old-{i:02d}.example": 1.0 for i in range(20)}
        # After 180 days, old weights decay to 0.25; a new 21st domain gets weight 1.0
        updated = conv.update_decayed_weights(old_weights, ["new-21.example"], elapsed_days=180.0, boost=1.0)
        self.assertEqual(len(updated), 21)
        self.assertAlmostEqual(updated["new-21.example"], 1.0, places=5)
        self.assertAlmostEqual(updated["old-00.example"], 0.25, places=5)

        # Top-20 projection now puts new-21.example FIRST (no permanent freeze!)
        top20 = conv.project_top_keys(updated, limit=20)
        self.assertEqual(len(top20), 20)
        self.assertEqual(top20[0], "new-21.example")

        # Cap at MAX_WEIGHT_ITEMS = 32
        many = {f"d-{i:02d}.example": float(i + 1) for i in range(40)}
        capped = conv.update_decayed_weights(many, ["brandnew.example"], elapsed_days=0.0, boost=100.0)
        self.assertEqual(len(capped), conv.MAX_WEIGHT_ITEMS)
        self.assertIn("brandnew.example", capped)
        self.assertNotIn("d-00.example", capped)


class StyleFeaturesAndDomainStyleTests(unittest.TestCase):
    def test_extract_style_features_includes_mailer_family(self):
        msg = _make_msg(x_mailer="Apple Mail (2.3774)")
        feats = conv.extract_style_features(msg, "Geachte heer,\n\nGroet", [], [])
        self.assertEqual(feats["mailer_family"], "apple_mail")

        msg_script = _make_msg(x_mailer="PHPMailer 6.9")
        feats_script = conv.extract_style_features(msg_script, "Hello", [], [])
        self.assertEqual(feats_script["mailer_family"], "smtp_script")

    def test_check_and_update_sender_style_writes_v2_columns_and_returns_prior_profile(self):
        writes = []
        old_ts = datetime.now(timezone.utc) - timedelta(days=90)

        def handler(sql, params):
            if "to_regclass('dokimasia.sender_style_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "SELECT primary_lang" in sql:
                return ("one", (
                    "nl", {"nl": 4}, "formal", ["geachte heer"], [], ["old.example"], ["application/pdf"],
                    {"10": 4}, ["partner.example"], ["s1"], ["mx.partner.example"], 4,
                    {"payment": 1}, {"invoice": 2}, {"apple_mail": 4},
                    {"old.example": 2.0}, {"application/pdf": 2.0}, {"s1": 2.0}, {"mx.partner.example": 2.0},
                    {"geachte heer": 2.0}, old_ts, old_ts,
                ))
            if "INSERT INTO dokimasia.sender_style_profile" in sql:
                writes.append((sql, params))
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)
        store = _FakeStore(conn)
        msg = _make_msg(x_mailer="Apple Mail (2.3774)")
        res = conv.check_and_update_sender_style(
            store, "alice@org.example", "jan@partner.example", msg,
            "Geachte heer,\n\nWij sturen u het overzicht van deze week voor ons team.\n\nMet vriendelijke groet,\nJan",
            facts={"from_domain": "partner.example"},
            links=[{"href": "https://portal.newvendor.example/doc"}],
            attachments=["factuur.pdf (application/pdf, 2 kB)"],
            asks_for={"payment": True},
            intent="invoice",
            established=True,
            dry_run=False,
        )
        self.assertIsNotNone(res["prior_profile"])
        self.assertEqual(res["prior_profile"]["sample_n"], 4)
        self.assertEqual(len(writes), 1)
        sql, params = writes[0]
        self.assertIn("link_domain_weights", sql)
        ask_counts = json.loads(params[14])
        intent_counts = json.loads(params[15])
        mailer_families = json.loads(params[16])
        link_w = json.loads(params[17])
        self.assertEqual(ask_counts["payment"], 2)
        self.assertEqual(intent_counts["invoice"], 3)
        self.assertEqual(mailer_families["apple_mail"], 5)
        # old.example decayed ~half from 2.0 to ~1.0, newvendor.example added at 1.0
        self.assertIn("newvendor.example", link_w)
        self.assertLess(link_w["old.example"], 1.1)

    def test_check_and_update_domain_style_skips_shared_and_gates_on_dmarc_pass(self):
        writes = []

        def handler(sql, params):
            if "to_regclass('dokimasia.domain_style_profile')" in sql:
                return ("one", (True,))
            if "SELECT typical_link_domains" in sql:
                return ("one", None)
            if "INSERT INTO dokimasia.domain_style_profile" in sql:
                writes.append(params)
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)
        store = _FakeStore(conn)
        feats = {
            "link_domains": ["docs.partner.example"],
            "attach_types": ["application/pdf"],
            "dkim_selector": "s1",
            "relay_domain": "mx.partner.example",
            "mailer_family": "outlook_web_graph",
        }

        # Freemail, consumer, shared ESP, Apple Private Relay -> always ineligible, zero DB writes
        for blocked in ("gmail.com", "ziggo.nl", "sendgrid.net", "mail.microsoft", "privaterelay.appleid.com"):
            r = conv.check_and_update_domain_style(
                store, "alice@org.example", blocked, feats, dmarc_pass=True, dry_run=False
            )
            self.assertFalse(r["eligible"], f"expected {blocked} to be skipped")
            self.assertFalse(r["updated"])
        self.assertEqual(writes, [])

        # Non-shared org domain with dmarc_pass=False -> eligible read, ZERO writes
        r_no_dmarc = conv.check_and_update_domain_style(
            store, "alice@org.example", "partner.example", feats, dmarc_pass=False, dry_run=False
        )
        self.assertTrue(r_no_dmarc["eligible"])
        self.assertFalse(r_no_dmarc["updated"])
        self.assertEqual(writes, [])

        # Non-shared org domain with dmarc_pass=True and dry_run=True -> ZERO writes
        r_dry = conv.check_and_update_domain_style(
            store, "alice@org.example", "partner.example", feats, dmarc_pass=True, dry_run=True
        )
        self.assertTrue(r_dry["eligible"])
        self.assertFalse(r_dry["updated"])
        self.assertEqual(writes, [])

        # Non-shared org domain with dmarc_pass=True and dry_run=False -> WRITES
        r_ok = conv.check_and_update_domain_style(
            store, "alice@org.example", "partner.example", feats,
            asks_for={"payment": True}, dmarc_pass=True, dry_run=False,
        )
        self.assertTrue(r_ok["eligible"])
        self.assertTrue(r_ok["updated"])
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0][1], "partner.example")


class CompositeDriftTests(unittest.TestCase):
    def _prior_sender(self, **overrides):
        base = {
            "sample_n": 10,
            "send_hours": {"9": 3, "10": 4, "11": 3},
            "mailer_families": {"apple_mail": 8},
            "greeting_tokens": ["geachte heer bakker"],
            "greeting_weights": {"geachte heer bakker": 6.0},
            "typical_attach_types": ["application/pdf"],
            "attach_type_weights": {"application/pdf": 5.0},
            "typical_link_domains": ["docs.partner.example"],
            "link_domain_weights": {"docs.partner.example": 5.0},
        }
        base.update(overrides)
        return base

    def test_single_weak_cue_does_not_trigger_composite_two_or_more_triggers(self):
        prior = self._prior_sender()
        normal_feats = {
            "utc_hour": 10,
            "mailer_family": "apple_mail",
            "greeting_token": "geachte heer bakker",
            "attach_types": ["application/pdf"],
            "link_domains": ["partner.example"],
        }
        r0 = conv.evaluate_composite_drift(prior, None, normal_feats, established=True, sender_domain="partner.example")
        self.assertEqual(r0["weak_count"], 0)
        self.assertFalse(r0["composite_triggered"])
        self.assertEqual(r0["summary"], "")

        # +/- 1 hour tolerance (hour 8 is adjacent to 9) does NOT trigger unusual_send_hour
        r_adj = conv.evaluate_composite_drift(
            prior, None, {**normal_feats, "utc_hour": 8}, established=True, sender_domain="partner.example"
        )
        self.assertEqual(r_adj["weak_cues"], [])

        # Single cue (unusual hour 03:00 UTC) -> weak_count=1, NOT composite_triggered
        r1 = conv.evaluate_composite_drift(
            prior, None, {**normal_feats, "utc_hour": 3}, established=True, sender_domain="partner.example"
        )
        self.assertEqual(r1["weak_cues"], ["unusual_send_hour"])
        self.assertFalse(r1["composite_triggered"])

        # Two weak cues (unusual hour + mailer family shift) -> composite_triggered!
        with i18n.use_language("en"):
            r2 = conv.evaluate_composite_drift(
                prior, None,
                {**normal_feats, "utc_hour": 3, "mailer_family": "smtp_script"},
                established=True, sender_domain="partner.example",
            )
            self.assertEqual(r2["weak_cues"], ["unusual_send_hour", "mailer_family_shift"])
            self.assertTrue(r2["composite_triggered"])
            self.assertIn("multiple weak behavioral anomalies", r2["summary"])

        # All 6 weak cues firing together
        all_six_feats = {
            "utc_hour": 3,
            "mailer_family": "smtp_script",
            "greeting_token": "hey there friend",
            "attach_types": ["application/zip"],
            "link_domains": ["evil-redirect.example"],
        }
        r6 = conv.evaluate_composite_drift(
            prior, None, all_six_feats,
            established=True,
            thread_pivot={"thread_channel_shift": True},
            sender_domain="partner.example",
        )
        self.assertEqual(r6["weak_count"], 6)
        self.assertTrue(r6["composite_triggered"])
        self.assertEqual(
            set(r6["weak_cues"]),
            {
                "unusual_send_hour",
                "mailer_family_shift",
                "greeting_shift",
                "novel_attach_type",
                "novel_external_link",
                "thread_channel_shift",
            },
        )

        # is_bulk suppresses unusual_send_hour and greeting_shift; trusted_link_hosts suppresses novel_external_link
        r_bulk = conv.evaluate_composite_drift(
            prior, None,
            {
                "utc_hour": 3,
                "mailer_family": "apple_mail",
                "greeting_token": "hey friend",
                "attach_types": ["application/pdf"],
                "link_domains": ["cdn.trusted.example"],
            },
            established=True,
            trusted_link_hosts=["cdn.trusted.example"],
            sender_domain="partner.example",
            is_bulk=True,
        )
        self.assertEqual(r_bulk["weak_cues"], [])
        self.assertFalse(r_bulk["composite_triggered"])

        # Unestablished contact never triggers
        r_unest = conv.evaluate_composite_drift(prior, None, all_six_feats, established=False)
        self.assertFalse(r_unest["composite_triggered"])


class HumanApprovalProfileTests(unittest.TestCase):
    def test_apply_human_approval_profile_requires_dmarc_pass_and_reinforces_both_tables(self):
        sender_writes = []
        domain_writes = []

        def handler(sql, params):
            if "to_regclass('dokimasia.sender_style_profile')" in sql:
                return ("one", (True,))
            if "to_regclass('dokimasia.domain_style_profile')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "FROM dokimasia.sender_style_profile" in sql:
                return ("one", None)
            if "FROM dokimasia.domain_style_profile" in sql:
                return ("one", None)
            if "INSERT INTO dokimasia.sender_style_profile" in sql:
                sender_writes.append(params)
                return ("one", None)
            if "INSERT INTO dokimasia.domain_style_profile" in sql:
                domain_writes.append(params)
                return ("one", None)
            return ("one", None)

        conn = _FakeConn(handler)

        # Missing or False dmarc_pass -> strictly rejected with ZERO writes
        self.assertFalse(
            conv.apply_human_approval_profile(
                conn, "alice@org.example", "jan@partner.example",
                {"dmarc_pass": False, "link_domains": ["portal.partner.example"]},
            )
        )
        self.assertFalse(
            conv.apply_human_approval_profile(
                conn, "alice@org.example", "jan@partner.example",
                {"link_domains": ["portal.partner.example"]},
            )
        )
        self.assertEqual(sender_writes, [])
        self.assertEqual(domain_writes, [])

        # Valid dmarc_pass=True on non-shared org domain -> updates BOTH tables
        ok = conv.apply_human_approval_profile(
            conn, "alice@org.example", "jan@partner.example",
            {
                "dmarc_pass": True,
                "registrable_domain": "partner.example",
                "link_domains": ["cdn.vendor.example"],
                "attach_types": ["application/pdf"],
                "asks": ["payment"],
                "mailer_family": "outlook_web_graph",
                "dkim_selector": "sel2",
                "relay_domain": "mx2.partner.example",
            },
        )
        self.assertTrue(ok)
        self.assertEqual(len(sender_writes), 1)
        self.assertEqual(len(domain_writes), 1)
        self.assertIn("vendor.example", json.loads(sender_writes[0][17]))
        self.assertIn("vendor.example", json.loads(domain_writes[0][3]))

        # Valid dmarc_pass=True on freemail -> updates sender_style_profile ONLY, never domain_style_profile
        sender_writes.clear()
        domain_writes.clear()
        ok_free = conv.apply_human_approval_profile(
            conn, "alice@org.example", "friend@gmail.com",
            {"dmarc_pass": True, "registrable_domain": "gmail.com", "link_domains": ["photos.example"]},
        )
        self.assertTrue(ok_free)
        self.assertEqual(len(sender_writes), 1)
        self.assertEqual(len(domain_writes), 0)


class ThreadPivotV2AndBackfillTests(unittest.TestCase):
    def test_dormant_revival_partial_cc_drop_and_channel_shift_with_post_llm_escalation(self):
        now = datetime(2026, 12, 12, 12, 0, tzinfo=timezone.utc)
        old_turn = now - timedelta(days=45)

        def handler(sql, params):
            if "to_regclass('dokimasia.thread_state')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "FROM dokimasia.thread_state" in sql:
                return ("one", (
                    conv.thread_root_key(["<root@partner.example>"]),
                    "external",
                    ["jan@partner.example", "finance@partner.example", "cfo@partner.example"],
                    ["finance@partner.example", "cfo@partner.example"],
                    [],
                    [],
                    2,           # prior_turn_count >= 2
                    old_turn,    # 45 days ago -> dormant!
                    False,       # had_external_links = False (text-only)
                    False,       # had_attachments = False (text-only)
                    ["finance@partner.example", "cfo@partner.example"],  # last_cc_addrs
                    86400.0 * 2, # prior_turn_gap_s = 2 days
                ))
            return ("one", None)

        store = _FakeStore(_FakeConn(handler))

        # Pre-LLM evaluation: plain text (no link/attach/asks yet), cfo@ dropped while finance@ kept
        piv_pre = conv.evaluate_thread_pivot(
            store, "alice@org.example",
            refs=["<root@partner.example>"],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            from_domain="partner.example",
            reply_to_domain="",
            cc_addrs=["finance@partner.example"],
            asks_for=None,
            has_external_links=False,
            has_attachments=False,
            now=now,
        )
        self.assertTrue(piv_pre["known_thread"])
        self.assertAlmostEqual(piv_pre["dormant_days"], 45.0, places=1)
        self.assertFalse(piv_pre["dormant_revival"])
        self.assertFalse(piv_pre["partial_cc_drop"])
        self.assertFalse(piv_pre["thread_channel_shift"])

        # Post-LLM apply_ask_escalation with payment ask flips BOTH partial_cc_drop AND dormant_revival!
        with i18n.use_language("en"):
            piv_post = conv.apply_ask_escalation(piv_pre, {"payment": True})
            self.assertTrue(piv_post["ask_escalation"])
            self.assertTrue(piv_post["partial_cc_drop"])
            self.assertEqual(piv_post["partial_dropped_cc"], ["cfo@partner.example"])
            self.assertTrue(piv_post["dormant_revival"])
            self.assertTrue(any("partially removed" in r for r in piv_post["reasons"]))
            self.assertTrue(any("dormant thread revived after 45d" in r for r in piv_post["reasons"]))

        # Introducing an external link on the text-only >=2-turn thread triggers BOTH dormant_revival and thread_channel_shift
        piv_link = conv.evaluate_thread_pivot(
            store, "alice@org.example",
            refs=["<root@partner.example>"],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            from_domain="partner.example",
            reply_to_domain="",
            cc_addrs=["finance@partner.example", "cfo@partner.example"],
            asks_for={},
            has_external_links=True,
            has_attachments=False,
            now=now,
        )
        self.assertTrue(piv_link["dormant_revival"])
        self.assertTrue(piv_link["thread_channel_shift"])
        self.assertFalse(piv_link["partial_cc_drop"])

    def test_record_thread_turn_persists_v2_channel_fields(self):
        writes = []

        def handler(sql, params):
            if "to_regclass('dokimasia.thread_state')" in sql:
                return ("one", (True,))
            if "pg_catalog.pg_attribute" in sql:
                return ("one", (True,))
            if "SELECT subject_key" in sql:
                return ("one", None)
            if "INSERT INTO dokimasia.thread_state" in sql:
                writes.append((sql, params))
                return ("one", None)
            return ("one", None)

        store = _FakeStore(_FakeConn(handler))
        conv.record_thread_turn(
            store, "alice@org.example",
            message_id="<m1@partner.example>",
            refs=[],
            subject_key_text="project budget",
            from_addr="jan@partner.example",
            reply_to_domain="",
            cc_addrs=["cfo@partner.example"],
            asks_for={},
            has_external_links=True,
            has_attachments=False,
        )
        self.assertEqual(len(writes), 1)
        sql, params = writes[0]
        self.assertIn("had_external_links", sql)
        self.assertIn("last_cc_addrs", sql)
        self.assertTrue(params[8])   # has_ext
        self.assertFalse(params[9])  # has_att
        self.assertEqual(params[10], ["cfo@partner.example"])

    def test_backfill_passes_channel_flags_and_updates_domain_style_for_dmarc_pass(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        cutoff = now - timedelta(days=90)
        msg = _make_msg(
            from_addr="Jan de Vries <jan@partner.example>",
            body="Geachte heer,\n\nBekijk het document op https://docs.external-vendor.example/file\n\nMet vriendelijke groet,\nJan",
            date_hdr=format_datetime(now - timedelta(days=1)),
            auth_results="mx.org.example; spf=pass; dkim=pass; dmarc=pass",
        )
        msg.add_attachment(b"%PDF-1.4\n", maintype="application", subtype="pdf", filename="doc.pdf")
        raw = msg.as_bytes()
        store = mock.MagicMock()
        store.db = None

        with (
            mock.patch.object(backfill.conversation, "record_contact_display_name"),
            mock.patch.object(backfill.conversation, "check_and_update_sender_style", return_value={"features": {"mailer_family": "apple_mail"}}),
            mock.patch.object(backfill.conversation, "check_and_update_domain_style") as m_dom,
            mock.patch.object(backfill.conversation, "record_thread_turn") as m_turn,
        ):
            res = backfill.process_backfill_message(
                store, raw, mailbox="alice@org.example", folder="INBOX", is_sent=False,
                msg_date=None, thread_cutoff=cutoff, authserv_id="mx.org.example",
            )
            self.assertEqual(res["status"], "processed")
            m_dom.assert_called_once()
            self.assertTrue(m_dom.call_args.kwargs["dmarc_pass"])
            m_turn.assert_called_once()
            self.assertTrue(m_turn.call_args.kwargs["has_external_links"])
            self.assertTrue(m_turn.call_args.kwargs["has_attachments"])


if __name__ == "__main__":
    unittest.main()
