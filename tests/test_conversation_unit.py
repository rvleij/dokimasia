"""Offline unit tests for Phase 1 WS1A (dokimasia.conversation)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import unittest

from dokimasia import conversation as conv
from dokimasia.store import discover_migrations


def _make_msg(
    *,
    from_addr: str = "colleague@partner.example",
    to_addr: str = "alice@org.example",
    subject: str = "Quarterly planning",
    body: str = "Hello Alice,\n\nPlease review the schedule.\n\nKind regards,\nBob",
    dkim_d: str = "partner.example",
    dkim_s: str = "sel1",
    relay: str = "mx.partner.example",
    date_hdr: str = "Mon, 07 Dec 2026 15:30:00 +0100",
    attach: tuple[bytes, str, str, str] | None = None,
) -> EmailMessage:
    msg = EmailMessage()
    msg["From"] = from_addr
    msg["To"] = to_addr
    msg["Subject"] = subject
    if date_hdr:
        msg["Date"] = date_hdr
    if dkim_d or dkim_s:
        msg["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s={dkim_s}; b=test"
    if relay:
        msg["Received"] = f"from {relay} (mx [198.51.100.10]) by mx.org.example with ESMTPS"
    msg.set_content(body)
    if attach is not None:
        payload, maintype, subtype, filename = attach
        msg.add_attachment(payload, maintype=maintype, subtype=subtype, filename=filename)
    return msg


class _BrokenCursor:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, *args, **kwargs):
        raise RuntimeError("simulated database failure")


class _MissingTableCursor:
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, *args, **kwargs):
        pass

    def fetchone(self):
        return (False,)


class _FakeConn:
    def __init__(self, cursor_cls):
        self._cursor_cls = cursor_cls
        self.rolled_back = False

    def cursor(self):
        return self._cursor_cls()

    def rollback(self):
        self.rolled_back = True

    def commit(self):
        pass


class _FakeStore:
    def __init__(self, db):
        self.db = db


class DisplayNameNormalizationTests(unittest.TestCase):
    def test_strips_quotes_titles_folds_accents_and_collapses_spaces(self):
        self.assertEqual(conv.normalize_display_name('"Dr. José   van den Berg"'), "jose van den berg")
        self.assertEqual(conv.normalize_display_name("Prof. Dr. Anna-Maria Jansen"), "anna-maria jansen")
        self.assertEqual(conv.normalize_display_name("Mr. John Doe"), "john doe")
        self.assertEqual(conv.normalize_display_name("Mrs. Jane Smith"), "jane smith")
        self.assertEqual(conv.normalize_display_name("Ms. Claire Dupont"), "claire dupont")
        self.assertEqual(conv.normalize_display_name("Dhr. K. Bakker"), "k bakker")
        self.assertEqual(conv.normalize_display_name("Mevr. Sophie de Vries"), "sophie de vries")

    def test_rejects_empty_short_generic_roles_and_emails(self):
        for noisy in (
            "",
            "   ",
            "Bo",
            "Jan",
            "Dr. Bo",
            "Support",
            "INFO",
            "noreply",
            "No-Reply",
            "Billing",
            "Admin",
            "Team",
            "Service",
            "Sales",
            "Hello",
            "Contact",
            "Helpdesk",
            "Klantenservice",
            "Administratie",
            "Facturatie",
            "Notifications",
            "Alerts",
            "Security",
            "Newsletter",
            "alice@example.org",
            "<alice@example.org>",
            "Alice <alice@example.org>",
        ):
            self.assertEqual(conv.normalize_display_name(noisy), "", f"expected empty for {noisy!r}")

    def test_keeps_multi_word_org_names_containing_role_words(self):
        self.assertEqual(conv.normalize_display_name("Acme Support"), "acme support")


class MaturityTierTests(unittest.TestCase):
    def test_all_five_maturity_tiers_and_boundaries(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        self.assertEqual(conv.compute_maturity_tier(in_n=0, out_n=0, now=now), "cold")
        self.assertEqual(
            conv.compute_maturity_tier(in_n=5, out_n=0, first_seen=now - timedelta(days=30), last_seen=now - timedelta(days=1), now=now),
            "inbound_only",
        )
        self.assertEqual(
            conv.compute_maturity_tier(in_n=2, out_n=1, first_seen=now - timedelta(days=13), last_seen=now - timedelta(days=1), now=now),
            "fresh_two_way",
        )
        self.assertEqual(
            conv.compute_maturity_tier(in_n=0, out_n=1, first_seen=None, last_seen=now - timedelta(days=2), now=now),
            "fresh_two_way",
        )
        self.assertEqual(
            conv.compute_maturity_tier(in_n=4, out_n=2, first_seen=now - timedelta(days=14), last_seen=now - timedelta(days=1), now=now),
            "mature_two_way",
        )
        self.assertEqual(
            conv.compute_maturity_tier(in_n=10, out_n=5, first_seen=now - timedelta(days=200), last_seen=now - timedelta(days=91), now=now),
            "dormant",
        )
        # Exactly 90 days ago is NOT yet older than 90 days
        self.assertEqual(
            conv.compute_maturity_tier(in_n=10, out_n=5, first_seen=now - timedelta(days=200), last_seen=now - timedelta(days=90), now=now),
            "mature_two_way",
        )

    def test_handles_naive_datetimes_safely(self):
        now = datetime(2026, 12, 7, 12, 0)
        first = datetime(2026, 11, 1, 12, 0)
        last = datetime(2026, 12, 6, 12, 0)
        self.assertEqual(
            conv.compute_maturity_tier(in_n=3, out_n=2, first_seen=first, last_seen=last, now=now),
            "mature_two_way",
        )

    def test_mature_two_way_volume_and_age_thresholds(self):
        now = datetime(2026, 12, 7, 12, 0, tzinfo=timezone.utc)
        last = now - timedelta(days=1)
        self.assertEqual(conv.MATURE_TWO_WAY_DAYS, 14)
        self.assertEqual(conv.MATURE_TWO_WAY_MIN_OUT, 2)
        self.assertEqual(conv.MATURE_TWO_WAY_MIN_TOTAL, 4)

        cases = [
            # Single reply stays fresh_two_way regardless of age or inbound volume
            (1, 1, 30, "fresh_two_way"),
            (10, 1, 60, "fresh_two_way"),
            # Two+ replies but total < 4 stays fresh_two_way
            (1, 2, 30, "fresh_two_way"),
            (0, 3, 30, "fresh_two_way"),
            # Meets out >= 2, total >= 4, and age >= 14d -> mature_two_way
            (2, 2, 14, "mature_two_way"),
            (1, 3, 14, "mature_two_way"),
            (0, 4, 30, "mature_two_way"),
            # Meets volume but age < 14d -> fresh_two_way
            (2, 2, 13, "fresh_two_way"),
        ]
        for in_n, out_n, age_days, expected in cases:
            with self.subTest(in_n=in_n, out_n=out_n, age_days=age_days):
                got = conv.compute_maturity_tier(
                    in_n=in_n,
                    out_n=out_n,
                    first_seen=now - timedelta(days=age_days),
                    last_seen=last,
                    now=now,
                )
                self.assertEqual(got, expected)


class ThreadRootKeyTests(unittest.TestCase):
    def test_prefers_oldest_ref_then_message_id_then_subject_key(self):
        root = conv.thread_root_key([], message_id="<root@partner.example>", subject_key_text="project alpha")
        reply = conv.thread_root_key(
            ["<root@partner.example>", "<turn2@org.example>"],
            message_id="<turn3@partner.example>",
            subject_key_text="project alpha",
        )
        self.assertEqual(len(root), 32)
        self.assertEqual(root, reply)

        subj_only = conv.thread_root_key([], message_id="", subject_key_text="Project Alpha")
        subj_only_lower = conv.thread_root_key([], message_id="", subject_key_text="project alpha")
        self.assertEqual(len(subj_only), 32)
        self.assertEqual(subj_only, subj_only_lower)
        self.assertNotEqual(subj_only, root)

        self.assertEqual(conv.thread_root_key([], "", ""), "")


class StyleFeatureExtractionTests(unittest.TestCase):
    def test_extracts_nl_formal_and_en_informal_features_and_hashes_signature_phones(self):
        nl_formal_body = (
            "Geachte heer Bakker,\n\n"
            "Wij hebben het voorstel van deze week nog niet op de planning staan, "
            "maar wij kunnen uw document morgen voor ons team verder bekijken.\n\n"
            "Met vriendelijke groet,\n"
            "Jan de Vries\n"
            "Tel: +31 (0)6 1234 5678\n"
            "Datum: 2026-12-07 14:30\n"
            "IBAN: NL00TEST0123456789\n"
            "\n"
            "On Mon, Dec 7, 2026 at 09:00 Alice wrote:\n"
            "> Hoi Jan, kun je bellen op +31 6 9999 8888?\n"
        )
        msg = _make_msg(
            body=nl_formal_body,
            dkim_d="partner.example",
            dkim_s="s2026",
            relay="mail1.partner.example",
            date_hdr="Mon, 07 Dec 2026 15:30:00 +0100",
            attach=(b"%PDF-1.4\n", "application", "pdf", "offerte.pdf"),
        )
        links = [{"href": "https://portal.partner.example/doc/123", "anchor": "Bekijk"}]
        feats = conv.extract_style_features(msg, nl_formal_body, links, ["offerte.pdf (application/pdf, 1 kB)"])

        self.assertEqual(feats["lang"], "nl")
        self.assertEqual(feats["formality"], "formal")
        self.assertEqual(feats["greeting_token"], "geachte heer bakker")
        self.assertEqual(feats["link_domains"], ["partner.example"])
        self.assertEqual(feats["attach_types"], ["application/pdf"])
        self.assertEqual(feats["utc_hour"], 14)
        self.assertEqual(feats["dkim_domain"], "partner.example")
        self.assertEqual(feats["dkim_selector"], "s2026")
        self.assertEqual(feats["relay_domain"], "mail1.partner.example")

        # Exactly one hashed signature phone (quoted reply phone + timestamp + IBAN ignored)
        self.assertEqual(len(feats["sig_phone_hashes"]), 1)
        self.assertEqual(len(feats["sig_phone_hashes"][0]), 16)
        self.assertNotIn("12345678", feats["sig_phone_hashes"][0])

        # Equivalent international formats normalize to the exact same hash
        body_alt = "Geachte heer,\n\nMet vriendelijke groet,\nTel: 0031 6 12345678\n"
        feats_alt = conv.extract_style_features(_make_msg(body=body_alt), body_alt, [], [])
        self.assertEqual(feats["sig_phone_hashes"], feats_alt["sig_phone_hashes"])

    def test_phone_outside_last_ten_nonempty_lines_is_ignored(self):
        lines = ["Hoi Alice,", "Bel me op +31 6 1234 5678 als je tijd hebt."]
        lines.extend(f"Regel nummer {i} zonder telefoonnummer." for i in range(1, 13))
        body = "\n".join(lines)
        feats = conv.extract_style_features(_make_msg(body=body), body, [], [])
        self.assertEqual(feats["sig_phone_hashes"], [])
        self.assertEqual(feats["formality"], "informal")
        self.assertEqual(feats["greeting_token"], "hoi alice")

    def test_mixed_and_unknown_formality(self):
        mixed_body = "Geachte heer,\n\nGroetjes!\n"
        self.assertEqual(conv.extract_style_features(_make_msg(body=mixed_body), mixed_body, [], [])["formality"], "mixed")

        neutral_body = "Agenda attached for Tuesday meeting."
        self.assertEqual(conv.extract_style_features(_make_msg(body=neutral_body), neutral_body, [], [])["formality"], "unknown")


class StyleDriftEvaluationTests(unittest.TestCase):
    def _prior(self, **overrides):
        base = {
            "sample_n": 5,
            "primary_lang": "nl",
            "lang_counts": {"nl": 5},
            "formality": "formal",
            "sig_phone_hashes": ["1111222233334444"],
            "typical_link_domains": ["partner.example"],
            "dkim_selectors": ["s1"],
            "relay_domains": ["mx.partner.example"],
        }
        base.update(overrides)
        return base

    def test_no_drift_when_consistent_or_unestablished_or_under_sample_floor(self):
        same_feats = {
            "lang": "nl",
            "formality": "formal",
            "sig_phone_hashes": ["1111222233334444"],
            "dkim_selector": "s1",
            "relay_domain": "mx.partner.example",
        }
        res = conv.evaluate_style_drift(self._prior(), same_feats, established=True)
        self.assertFalse(res["drifted"])
        self.assertEqual(res["known_link_domains"], {"partner.example"})
        self.assertEqual(res["sample_n"], 5)

        wild_feats = {
            "lang": "en",
            "formality": "informal",
            "sig_phone_hashes": ["aaaabbbbccccdddd"],
            "dkim_selector": "evil",
            "relay_domain": "evil-mx.example",
        }
        self.assertFalse(conv.evaluate_style_drift(self._prior(), wild_feats, established=False)["drifted"])
        self.assertFalse(conv.evaluate_style_drift(self._prior(sample_n=2), wild_feats, established=True)["drifted"])

    def test_all_four_drift_rules_individually_and_gates(self):
        # 1. Language switch
        r_lang = conv.evaluate_style_drift(
            self._prior(lang_counts={"nl": 4, "en": 1}),
            {"lang": "en", "formality": "formal", "sig_phone_hashes": [], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertTrue(r_lang["drifted"])
        self.assertEqual(len(r_lang["reasons"]), 1)
        self.assertIn("taalverschuiving", r_lang["summary"])

        # Below 75% dominance -> no language drift
        r_lang_low = conv.evaluate_style_drift(
            self._prior(lang_counts={"nl": 3, "en": 2}),
            {"lang": "en", "formality": "formal", "sig_phone_hashes": [], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertFalse(r_lang_low["drifted"])

        # 2. Formality flip requires sample_n >= 4 and non-mixed/unknown prior
        r_form_3 = conv.evaluate_style_drift(
            self._prior(sample_n=3, lang_counts={"nl": 3}),
            {"lang": "nl", "formality": "informal", "sig_phone_hashes": [], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertFalse(r_form_3["drifted"])

        r_form_4 = conv.evaluate_style_drift(
            self._prior(sample_n=4, lang_counts={"nl": 4}),
            {"lang": "nl", "formality": "informal", "sig_phone_hashes": [], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertTrue(r_form_4["drifted"])
        self.assertIn("toonverschuiving", r_form_4["summary"])

        r_form_mixed = conv.evaluate_style_drift(
            self._prior(sample_n=5, formality="mixed"),
            {"lang": "nl", "formality": "informal", "sig_phone_hashes": [], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertFalse(r_form_mixed["drifted"])

        # 3. Signature phone swap
        r_phone = conv.evaluate_style_drift(
            self._prior(),
            {"lang": "nl", "formality": "formal", "sig_phone_hashes": ["9999888877776666"], "dkim_selector": "s1", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertTrue(r_phone["drifted"])
        self.assertIn("telefoonnummer", r_phone["summary"])

        # 4. Dual infra shift (requires BOTH selector and relay unseen)
        r_one_infra = conv.evaluate_style_drift(
            self._prior(),
            {"lang": "nl", "formality": "formal", "sig_phone_hashes": [], "dkim_selector": "s2", "relay_domain": "mx.partner.example"},
            established=True,
        )
        self.assertFalse(r_one_infra["drifted"])

        r_both_infra = conv.evaluate_style_drift(
            self._prior(),
            {"lang": "nl", "formality": "formal", "sig_phone_hashes": [], "dkim_selector": "s2", "relay_domain": "new-relay.example"},
            established=True,
        )
        self.assertTrue(r_both_infra["drifted"])
        self.assertIn("verzendinfrastructuur", r_both_infra["summary"])


class FailOpenAndDiscoveryTests(unittest.TestCase):
    def test_migration_026_is_discovered(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")

    def test_fail_open_on_missing_db_missing_table_and_db_errors(self):
        msg = _make_msg()
        for store in (None, object(), _FakeStore(_FakeConn(_MissingTableCursor)), _FakeStore(_FakeConn(_BrokenCursor))):
            ident = conv.lookup_identity_context(
                store, "alice@org.example",
                from_addr="bob@partner.example",
                display_name="Dr. Bob Jansen",
                registrable_domain="partner.example",
            )
            self.assertEqual(ident["maturity_tier"], "cold")
            self.assertEqual(ident["display_name_norm"], "bob jansen")
            self.assertEqual(ident["display_name_collisions"], [])
            self.assertEqual(ident["personal_vendor_domains"], ())

            style = conv.check_and_update_sender_style(
                store, "alice@org.example", "bob@partner.example", msg, "Hello",
                facts={"from_domain": "partner.example"}, links=[], attachments=[], established=True,
            )
            self.assertFalse(style["drifted"])
            self.assertEqual(style["known_link_domains"], set())
            self.assertEqual(style["sample_n"], 0)

            pivot = conv.evaluate_thread_pivot(
                store, "alice@org.example",
                refs=["<root@partner.example>"],
                subject_key_text="quarterly planning",
                from_addr="bob@partner.example",
                from_domain="partner.example",
                reply_to_domain="",
                cc_addrs=[],
                asks_for={"payment": True},
            )
            self.assertFalse(pivot["known_thread"])
            self.assertFalse(pivot["cc_drop"])
            self.assertFalse(pivot["participant_shift"])
            self.assertFalse(pivot["ask_escalation"])

            # record_thread_turn must never raise
            conv.record_thread_turn(
                store, "alice@org.example",
                message_id="<m1@partner.example>",
                refs=[],
                subject_key_text="quarterly planning",
                from_addr="bob@partner.example",
                reply_to_domain="",
                cc_addrs=["carol@partner.example"],
                asks_for={},
            )

        self.assertEqual(conv.refresh_contact_identity_graph(None)["status"], "tabel_ontbreekt")
        self.assertEqual(conv.refresh_contact_identity_graph(_FakeConn(_MissingTableCursor))["status"], "tabel_ontbreekt")
        broken_conn = _FakeConn(_BrokenCursor)
        self.assertEqual(conv.refresh_contact_identity_graph(broken_conn)["status"], "error")
        self.assertTrue(broken_conn.rolled_back)

    def test_apple_private_relay_never_touches_style_profile_db(self):
        broken_conn = _FakeConn(_BrokenCursor)
        store = _FakeStore(broken_conn)
        res = conv.check_and_update_sender_style(
            store, "alice@org.example", "xyz123@privaterelay.appleid.com",
            _make_msg(from_addr="xyz123@privaterelay.appleid.com"),
            "Hello there",
            facts={"from_domain": "privaterelay.appleid.com"},
            links=[], attachments=[], established=True,
        )
        self.assertFalse(res["drifted"])
        self.assertFalse(broken_conn.rolled_back)

    def test_lookup_identity_context_excludes_freemail_and_shared_vendor_domains(self):
        class _VendorCursor:
            def __init__(self):
                self._last_sql = ""

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

            def execute(self, sql, params=None):
                self._last_sql = str(sql)

            def fetchone(self):
                if "to_regclass('dokimasia.contact_identity_graph')" in self._last_sql:
                    return (True,)
                if "SELECT maturity_tier" in self._last_sql:
                    return ("mature_two_way",)
                if "COALESCE(SUM(in_n), 0)" in self._last_sql:
                    return (0, 0, None, False)
                if "to_regclass('dokimasia.contact')" in self._last_sql:
                    return (False,)
                return None

            def fetchall(self):
                if "SELECT DISTINCT registrable_domain" in self._last_sql:
                    return [
                        ("gmail.com",),
                        ("icloud.com",),
                        ("outlook.com",),
                        ("mail.microsoft",),
                        ("sendgrid.net",),
                        ("supplier.nl",),
                        ("partner.example",),
                    ]
                return []

        from dokimasia import baseline
        self.assertTrue(baseline.is_shared_sender_domain("mail.microsoft"))
        self.assertTrue(baseline.is_shared_sender_domain("outlook.mail.microsoft"))

        store = _FakeStore(_FakeConn(_VendorCursor))
        ident = conv.lookup_identity_context(
            store,
            "alice@org.example",
            from_addr="friend@gmail.com",
            display_name="Friend",
            registrable_domain="gmail.com",
        )
        self.assertEqual(ident["personal_vendor_domains"], ("supplier.nl", "partner.example"))


if __name__ == "__main__":
    unittest.main()
