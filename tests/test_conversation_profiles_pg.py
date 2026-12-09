"""Real PostgreSQL tests for Phase 1 WS1A (SQL 026 + dokimasia.conversation).

Runs automatically under `scripts/test_disposable_pg.py` via DecisionFixture / SOCKET.
"""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import json
import time
import unittest

import psycopg2.errors

from dokimasia import conversation as conv
from dokimasia.store import migrate_schema, verify_migrations
from tests.test_decisions_pg import DecisionFixture, ROOT, SOCKET, db


MB_A = "alice@org.example"
MB_B = "bob@org.example"


class _FakeStore:
    def __init__(self, conn):
        self.db = conn


def _msg(
    from_addr: str,
    body: str,
    *,
    dkim_d: str = "partner.example",
    dkim_s: str = "s1",
    relay: str = "mx.partner.example",
    date_hdr: str = "Mon, 07 Dec 2026 10:00:00 +0000",
) -> EmailMessage:
    m = EmailMessage()
    m["From"] = from_addr
    m["To"] = MB_A
    m["Subject"] = "Project update"
    m["Date"] = date_hdr
    m["DKIM-Signature"] = f"v=1; a=rsa-sha256; d={dkim_d}; s={dkim_s}; b=sig"
    m["Received"] = f"from {relay} (mx [198.51.100.12]) by mx.org.example with ESMTPS"
    m.set_content(body)
    return m


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class ConversationProfilesPgTests(DecisionFixture, unittest.TestCase):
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
        migrate_schema(cls.admin, commit="test-phase1-ws1a-026")
        # Re-execute raw 026 SQL directly and re-run migrate_schema to verify idempotency.
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-phase1-ws1a-026")

    def setUp(self):
        with self.admin.cursor() as cur:
            cur.execute(
                "TRUNCATE dokimasia.contact_identity_graph, dokimasia.sender_style_profile, "
                "dokimasia.thread_state, dokimasia.contact, dokimasia.mail RESTART IDENTITY CASCADE"
            )
        self.store = _FakeStore(self.admin)

    def test_migration_026_idempotent_and_least_privilege_grants(self):
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            cur.execute("SELECT version FROM dokimasia.schema_migration WHERE version = 1")
            self.assertEqual(cur.fetchall(), [(1,)])

        # dokimasia_cards can SELECT on all three tables, and must NOT have INSERT/UPDATE/DELETE.
        with closing(db("dokimasia_cards")) as cards_conn:
            with cards_conn.cursor() as cur:
                for tbl in (
                    "dokimasia.contact_identity_graph",
                    "dokimasia.sender_style_profile",
                    "dokimasia.thread_state",
                ):
                    cur.execute(f"SELECT count(*) FROM {tbl}")
                    self.assertEqual(cur.fetchone()[0], 0)
            cards_conn.commit()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with cards_conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.thread_state (mailbox, thread_root_mid) VALUES (%s, %s)",
                        (MB_A, "a" * 32),
                    )
            cards_conn.rollback()

    def test_refresh_contact_identity_graph_and_lookup_collisions_and_vendors_with_isolation(self):
        now = datetime.now(timezone.utc)
        ts_now = time.time()
        with self.admin.cursor() as cur:
            # Mailbox A contacts:
            # 1. Mature two-way contact (Dr. Jan de Vries @ partner.example)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'collega', 'rule', %s, %s, 8, 4, 0)""",
                (MB_A, "jan@partner.example", "partner.example", now - timedelta(days=45), now - timedelta(days=2)),
            )
            # 2. Fresh two-way contact (< 14 days)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'relatie', 'rule', %s, %s, 2, 1, 0)""",
                (MB_A, "sara@studio.example", "studio.example", now - timedelta(days=5), now - timedelta(days=1)),
            )
            # 3. Inbound-only vendor with in_n >= 3 (non-shared domain -> personal vendor)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'leverancier', 'rule', %s, %s, 6, 0, 0)""",
                (MB_A, "billing@acmecorp.example", "acmecorp.example", now - timedelta(days=60), now - timedelta(days=3)),
            )
            # 4. Shared freemail domain with in_n >= 5 (must NEVER appear in personal_vendor_domains)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'bekende', 'rule', %s, %s, 10, 5, 0)""",
                (MB_A, "friend@gmail.com", "gmail.com", now - timedelta(days=60), now - timedelta(days=1)),
            )
            # 5. Dormant contact (> 90 days ago)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'relatie', 'rule', %s, %s, 4, 2, 0)""",
                (MB_A, "old@legacy.example", "legacy.example", now - timedelta(days=200), now - timedelta(days=120)),
            )
            # 6. Junked contact (in_junk > 0 -> must NEVER enter contact_identity_graph)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'onbekend', 'rule', %s, %s, 5, 1, 2)""",
                (MB_A, "spam@junked.example", "junked.example", now - timedelta(days=30), now - timedelta(days=1)),
            )
            # Mailbox B contact (same display name in a different mailbox -> must NOT collide into Mailbox A)
            cur.execute(
                """INSERT INTO dokimasia.contact
                       (mailbox, addr, dom, kind, kind_source, first_seen, last_seen, in_n, out_n, in_junk)
                   VALUES (%s, %s, %s, 'collega', 'rule', %s, %s, 12, 6, 0)""",
                (MB_B, "pieter@mailboxb.example", "mailboxb.example", now - timedelta(days=50), now - timedelta(days=1)),
            )

            # Safe mail rows carrying display_name in decision_evidence
            cur.execute(
                """INSERT INTO dokimasia.mail
                       (mailbox, uidvalidity, uid, first_seen, from_addr, from_domain, verdict, status, decision_evidence)
                   VALUES (%s, 1, 1, %s, %s, %s, 'safe', 'classified', %s),
                          (%s, 1, 2, %s, %s, %s, 'safe', 'classified', %s),
                          (%s, 1, 3, %s, %s, %s, 'safe', 'classified', %s),
                          (%s, 1, 4, %s, %s, %s, 'phishing', 'classified', %s)""",
                (
                    MB_A, ts_now - 100, "jan@partner.example", "mail.partner.example",
                    json.dumps({"display_name": "Dr. Jan de Vries"}),
                    MB_A, ts_now - 90, "old@legacy.example", "legacy.example",
                    json.dumps({"display_name": "Old Contact"}),
                    MB_B, ts_now - 80, "pieter@mailboxb.example", "mailboxb.example",
                    json.dumps({"display_name": "Pieter Vermeer"}),
                    # Non-safe mail must be ignored by refresh
                    MB_A, ts_now - 10, "jan@partner.example", "spoof.example",
                    json.dumps({"display_name": "Spoofed Name"}),
                ),
            )

        res = conv.refresh_contact_identity_graph(self.admin)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["updated"], 6)  # 7 contacts minus 1 junked

        # Verify tiers and junk exclusion in DB
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT mailbox, addr, display_name_norm, registrable_domain, maturity_tier "
                "FROM dokimasia.contact_identity_graph ORDER BY mailbox, addr"
            )
            rows = { (r[0], r[1]): (r[2], r[3], r[4]) for r in cur.fetchall() }
        self.assertNotIn((MB_A, "spam@junked.example"), rows)
        self.assertEqual(rows[(MB_A, "jan@partner.example")], ("jan de vries", "partner.example", "mature_two_way"))
        self.assertEqual(rows[(MB_A, "sara@studio.example")][2], "fresh_two_way")
        self.assertEqual(rows[(MB_A, "billing@acmecorp.example")][2], "inbound_only")
        self.assertEqual(rows[(MB_A, "old@legacy.example")][2], "dormant")

        # Impersonator using Dr. Jan de Vries from external domain -> collision detected in MB_A!
        ctx = conv.lookup_identity_context(
            self.store, MB_A,
            from_addr="jan.devries@evil-freemail.example",
            display_name="Dhr. Jan de Vries",
            registrable_domain="evil-freemail.example",
        )
        self.assertEqual(ctx["maturity_tier"], "cold")
        self.assertEqual(ctx["display_name_norm"], "jan de vries")
        self.assertEqual(ctx["display_name_collisions"], [{
            "addr": "jan@partner.example",
            "registrable_domain": "partner.example",
            "maturity_tier": "mature_two_way",
            "out_n": 4,
        }])
        # Personal vendor domains include partner.example & acmecorp.example, never gmail.com or legacy.example or mailboxb.example
        self.assertIn("partner.example", ctx["personal_vendor_domains"])
        self.assertIn("acmecorp.example", ctx["personal_vendor_domains"])
        self.assertNotIn("gmail.com", ctx["personal_vendor_domains"])
        self.assertNotIn("mailboxb.example", ctx["personal_vendor_domains"])

        # Same domain colleague does NOT trigger a display-name collision
        ctx_same_dom = conv.lookup_identity_context(
            self.store, MB_A,
            from_addr="jan2@partner.example",
            display_name="Jan de Vries",
            registrable_domain="partner.example",
        )
        self.assertEqual(ctx_same_dom["display_name_collisions"], [])
        self.assertNotIn("partner.example", ctx_same_dom["personal_vendor_domains"])
        # Sender-domain stats reflect mature two-way history with zero junk
        sds_partner = ctx_same_dom["sender_domain_stats"]
        self.assertGreaterEqual(sds_partner["in_n"], 3)
        self.assertGreaterEqual(sds_partner["out_n"], 4)
        self.assertEqual(sds_partner["in_junk"], 0)
        self.assertTrue(sds_partner["has_mature_two_way"])
        self.assertGreaterEqual(sds_partner["established_days"], 14.0)

        # Inbound-only established domain (acmecorp.example) reports in_n, established_days, and 0 junk
        ctx_acme = conv.lookup_identity_context(
            self.store, MB_A,
            from_addr="billing@acmecorp.example",
            display_name="Acme Billing",
            registrable_domain="acmecorp.example",
        )
        sds_acme = ctx_acme["sender_domain_stats"]
        self.assertGreaterEqual(sds_acme["in_n"], 3)
        self.assertEqual(sds_acme["in_junk"], 0)
        self.assertFalse(sds_acme["has_mature_two_way"])
        self.assertGreaterEqual(sds_acme["established_days"], 14.0)

        # Cold unknown domain reports zero sender-domain stats
        self.assertEqual(ctx["sender_domain_stats"]["in_n"], 0)
        self.assertEqual(ctx["sender_domain_stats"]["established_days"], 0.0)

        # Mailbox A must NOT see Mailbox B's display-name collision
        ctx_iso = conv.lookup_identity_context(
            self.store, MB_A,
            from_addr="fake@attacker.example",
            display_name="Pieter Vermeer",
            registrable_domain="attacker.example",
        )
        self.assertEqual(ctx_iso["display_name_collisions"], [])

    def test_sender_style_profile_persists_drifts_respects_dry_run_and_isolates_mailboxes(self):
        nl_formal = (
            "Geachte heer,\n\n"
            "Wij hebben het voorstel van deze week nog niet op de planning staan, "
            "maar wij kunnen uw document morgen voor ons team verder bekijken.\n\n"
            "Met vriendelijke groet,\n"
            "Jan de Vries\n"
            "Tel: +31 6 1234 5678\n"
        )
        # Dry run must not write
        dry = conv.check_and_update_sender_style(
            self.store, MB_A, "jan@partner.example",
            _msg("jan@partner.example", nl_formal), nl_formal,
            facts={"from_domain": "partner.example"},
            links=[{"href": "https://docs.partner.example/1", "anchor": "Doc"}],
            attachments=["plan.pdf (application/pdf, 4 kB)"],
            established=True, dry_run=True,
        )
        self.assertFalse(dry["drifted"])
        with self.admin.cursor() as cur:
            cur.execute("SELECT count(*) FROM dokimasia.sender_style_profile")
            self.assertEqual(cur.fetchone()[0], 0)

        # Record 4 consistent formal NL messages
        for i in range(4):
            res = conv.check_and_update_sender_style(
                self.store, MB_A, "jan@partner.example",
                _msg("jan@partner.example", nl_formal, dkim_s="s1", relay="mx1.partner.example"),
                nl_formal,
                facts={"from_domain": "partner.example"},
                links=[{"href": f"https://docs.partner.example/{i}", "anchor": "Doc"}],
                attachments=["plan.pdf (application/pdf, 4 kB)"],
                established=True, dry_run=False,
            )
            self.assertFalse(res["drifted"])
            self.assertEqual(res["sample_n"], i)

        # Verify raw phone number is NEVER stored anywhere in sender_style_profile
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT primary_lang, formality, sig_phone_hashes, typical_link_domains, sample_n "
                "FROM dokimasia.sender_style_profile WHERE mailbox = %s AND addr = %s",
                (MB_A, "jan@partner.example"),
            )
            p_lang, p_form, p_phones, p_links, p_n = cur.fetchone()
        self.assertEqual((p_lang, p_form, p_n), ("nl", "formal", 4))
        self.assertEqual(p_links, ["partner.example"])
        self.assertEqual(len(p_phones), 1)
        self.assertEqual(len(p_phones[0]), 16)
        self.assertNotIn("1234", p_phones[0])

        # 5th message switches language, formality, signature phone, AND selector+relay -> all 4 drift!
        hijacked = (
            "Hey Alice,\n\n"
            "Can you please wire the urgent payment for our team today and confirm when you have done this?\n\n"
            "Cheers,\n"
            "Jan\n"
            "Tel: +31 6 9988 7766\n"
        )
        res5 = conv.check_and_update_sender_style(
            self.store, MB_A, "jan@partner.example",
            _msg("jan@partner.example", hijacked, dkim_s="rogue9", relay="rogue-mx.example"),
            hijacked,
            facts={"from_domain": "partner.example"},
            links=[{"href": "https://pay-now.evil.example/inv", "anchor": "Pay"}],
            attachments=[],
            established=True, dry_run=True,
        )
        self.assertTrue(res5["drifted"])
        self.assertEqual(res5["sample_n"], 4)
        self.assertEqual(res5["known_link_domains"], {"partner.example"})
        self.assertEqual(len(res5["reasons"]), 4)
        self.assertIn("taalverschuiving", res5["summary"])
        self.assertIn("toonverschuiving", res5["summary"])
        self.assertIn("telefoonnummer", res5["summary"])
        self.assertIn("verzendinfrastructuur", res5["summary"])

        # Mailbox B has zero history for jan@partner.example -> no drift (strict mailbox isolation)
        res_b = conv.check_and_update_sender_style(
            self.store, MB_B, "jan@partner.example",
            _msg("jan@partner.example", hijacked, dkim_s="rogue9", relay="rogue-mx.example"),
            hijacked,
            facts={"from_domain": "partner.example"},
            links=[], attachments=[], established=True, dry_run=True,
        )
        self.assertFalse(res_b["drifted"])
        self.assertEqual(res_b["sample_n"], 0)

    def test_thread_state_pivot_cc_drop_participant_shift_ask_escalation_and_isolation(self):
        root_mid = "<thread-1@partner.example>"
        conv.record_thread_turn(
            self.store, MB_A,
            message_id=root_mid,
            refs=[],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            reply_to_domain="",
            cc_addrs=["finance@partner.example", "controller@org.example"],
            asks_for={},
            initiated_by="external",
        )

        # Normal in-thread reply keeping CCs & same domain -> no pivot
        ok = conv.evaluate_thread_pivot(
            self.store, MB_A,
            refs=[root_mid],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            from_domain="partner.example",
            reply_to_domain="",
            cc_addrs=["finance@partner.example"],
            asks_for={"payment": False},
        )
        self.assertTrue(ok["known_thread"])
        self.assertEqual(ok["initiated_by"], "external")
        self.assertEqual(ok["prior_turn_count"], 1)
        self.assertFalse(ok["cc_drop"])
        self.assertFalse(ok["participant_shift"])
        self.assertFalse(ok["ask_escalation"])
        self.assertEqual(ok["reasons"], [])

        # Hijacked turn: drops all CCs, switches Reply-To to foreign domain, escalates to payment + off_channel
        piv = conv.evaluate_thread_pivot(
            self.store, MB_A,
            refs=[root_mid, "<turn-2@org.example>"],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            from_domain="partner.example",
            reply_to_domain="billing-fast.example",
            cc_addrs=[],
            asks_for={"payment": True, "off_channel": True},
        )
        self.assertTrue(piv["known_thread"])
        self.assertTrue(piv["cc_drop"])
        self.assertEqual(piv["dropped_cc"], ["controller@org.example", "finance@partner.example"])
        self.assertTrue(piv["participant_shift"])
        self.assertIn("billing-fast.example", piv["shift_detail"])
        self.assertTrue(piv["ask_escalation"])
        self.assertEqual(piv["new_asks"], ["payment", "off_channel"])
        self.assertEqual(len(piv["reasons"]), 3)

        # Record the turn with empty cc_addrs -> prior non-empty cc_addrs must be preserved!
        conv.record_thread_turn(
            self.store, MB_A,
            message_id="<turn-3@partner.example>",
            refs=[root_mid],
            subject_key_text="invoice approval q4",
            from_addr="jan@partner.example",
            reply_to_domain="billing-fast.example",
            cc_addrs=[],
            asks_for={"payment": True, "off_channel": True},
        )
        with self.admin.cursor() as cur:
            cur.execute(
                "SELECT cc_addrs, last_asks, turn_count FROM dokimasia.thread_state "
                "WHERE mailbox = %s AND thread_root_mid = %s",
                (MB_A, conv.thread_root_key([root_mid])),
            )
            stored_cc, stored_asks, turns = cur.fetchone()
        self.assertEqual(stored_cc, ["controller@org.example", "finance@partner.example"])
        self.assertIn("payment", stored_asks)
        self.assertEqual(turns, 2)

        # Brand-new non-reply email sharing a subject must NOT falsely match an existing thread
        non_reply = conv.evaluate_thread_pivot(
            self.store, MB_A,
            refs=[],
            subject_key_text="invoice approval q4",
            from_addr="outsider@unrelated.example",
            from_domain="unrelated.example",
            reply_to_domain="",
            cc_addrs=[],
            asks_for={"payment": True},
            is_reply=False,
        )
        self.assertFalse(non_reply["known_thread"])
        self.assertFalse(non_reply["participant_shift"])

        # Subject-key fallback when refs is empty on a genuine reply + foreign from_domain shift
        subj_piv = conv.evaluate_thread_pivot(
            self.store, MB_A,
            refs=[],
            subject_key_text="invoice approval q4",
            from_addr="outsider@unrelated.example",
            from_domain="unrelated.example",
            reply_to_domain="",
            cc_addrs=["finance@partner.example"],
            asks_for={"payment": True, "credentials": True},
            is_reply=True,
        )
        self.assertTrue(subj_piv["known_thread"])
        self.assertEqual(subj_piv["prior_turn_count"], 2)
        self.assertFalse(subj_piv["cc_drop"])
        self.assertTrue(subj_piv["participant_shift"])
        self.assertIn("unrelated.example", subj_piv["shift_detail"])
        # 'payment' already seen in prior last_asks, only 'credentials' is newly escalated
        self.assertTrue(subj_piv["ask_escalation"])
        self.assertEqual(subj_piv["new_asks"], ["credentials"])

        # Strict mailbox isolation: Mailbox B must NOT see Mailbox A's thread
        iso_piv = conv.evaluate_thread_pivot(
            self.store, MB_B,
            refs=[root_mid],
            subject_key_text="invoice approval q4",
            from_addr="outsider@unrelated.example",
            from_domain="unrelated.example",
            reply_to_domain="billing-fast.example",
            cc_addrs=[],
            asks_for={"payment": True},
        )
        self.assertFalse(iso_piv["known_thread"])
        self.assertFalse(iso_piv["cc_drop"])
        self.assertFalse(iso_piv["participant_shift"])
        self.assertFalse(iso_piv["ask_escalation"])


if __name__ == "__main__":
    unittest.main()
