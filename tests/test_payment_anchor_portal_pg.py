"""Tests for WS3 (Voorstel 2): SQL 025 payment anchor portal confirmation,
least-privilege dokimasia_cards enforcement, Learning tab anchor overview, and bootstrap CLI.
"""
from __future__ import annotations

from contextlib import closing
import json
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlencode

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import (
    bills,
    card_server,
    cards,
    decision_csrf,
    decision_read,
    decisions,
    integrity,
    portal_pages,
    portal_read,
    review_feedback,
)
from dokimasia.store import Store, discover_migrations, migrate_schema, verify_migrations
from scripts import verify_payment_anchors as anchor_cli
from tests.test_decisions_pg import ACL, DecisionFixture, PARTNER, P0_ORIGIN, ROBIN, ROOT, SECRET, SOCKET, db


IBAN_FLEVO = "NL02ABNA0123456789"
IBAN_OTHER = "NL99INGB0009999999"


class PaymentAnchorUnitTests(unittest.TestCase):
    def test_migration_025_and_cli_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertIn(1, migs)
        self.assertEqual(migs[1], "001-baseline.sql")
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["daemon"]["files"])
        self.assertIn("deploy/sql/001-baseline.sql", integrity.COMPONENTS["cards"]["files"])
        self.assertIn("scripts/verify_payment_anchors.py", integrity.NONRUNTIME)

    def test_migration_007_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs.get(7), "007-attachment-iban-anchor-candidates.sql")
        self.assertIn("deploy/sql/007-attachment-iban-anchor-candidates.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/007-attachment-iban-anchor-candidates.sql", integrity.DAEMON)
        self.assertIn("deploy/sql/007-attachment-iban-anchor-candidates.sql", integrity.PORTAL_ASSETS)

    def test_migration_013_registered_in_integrity(self):
        migs = {m["version"]: m["name"] for m in discover_migrations()}
        self.assertEqual(migs.get(13), "013-aligned-dkim-manual-anchor.sql")
        self.assertIn("deploy/sql/013-aligned-dkim-manual-anchor.sql", integrity.PROFILE_ASSETS)
        self.assertIn("deploy/sql/013-aligned-dkim-manual-anchor.sql", integrity.DAEMON)
        self.assertIn("deploy/sql/013-aligned-dkim-manual-anchor.sql", integrity.PORTAL_ASSETS)

    def test_format_iban_groups_four_characters(self):
        self.assertEqual(bills.format_iban("nl02abna0123456789"), "NL02 ABNA 0123 4567 89")
        self.assertEqual(bills.format_iban("NL02 ABNA 0123 4567 89"), "NL02 ABNA 0123 4567 89")


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class PaymentAnchorPortalPgTests(DecisionFixture, unittest.TestCase):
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
        migrate_schema(cls.admin, commit="test-ws3-025")
        # Exercise idempotency directly
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql
        migrate_schema(cls.admin, commit="test-ws3-025")

    def setUp(self):
        self.query(
            "TRUNCATE decision_audit, decision_review_result, decision, research_ready, alerts, mail, "
            "card_action, contact, meta, escalations, ledger_reputation, ledger_novelty_ok, "
            "payment_anchors, payment_observations, payment_attachment_anchor_candidates, ledger_bills RESTART IDENTITY CASCADE"
        )
        self.assertEqual(verify_migrations(self.admin.cursor()), [])

    def _seed_mail_decision(
        self,
        *,
        uid: int,
        mailbox: str = "robin@example.com",
        sender: str = "ledenadministratie@vliegclub-flevo.nl",
        mid: str = "<flevo-18142@vliegclub-flevo.nl>",
        subject: str = "Beste Robin, de contributie over 2027",
        dmarc: str = "pass",
        dkim: str = "pass",
        dkim_aligned: bool | None = None,
        local_submission: bool | None = None,
        hard: bool = False,
        changed: bool = False,
        uncertain: bool = False,
        obs_ibans: list[tuple[str, str]] | None = None,
        att_ibans: list[tuple[str, str]] | None = None,
    ) -> int:
        auth_snap: dict[str, object] = {"spf": "pass", "dkim": dkim, "dmarc": dmarc}
        if dkim_aligned is not None:
            auth_snap["dkim_aligned"] = dkim_aligned
        if local_submission is not None:
            auth_snap["local_submission"] = local_submission
        ev = {
            "version": 1,
            "floor": "review",
            "effective_level": 1,
            "hard": hard,
            "hard_hits": ["lookalike"] if hard else [],
            "hits": ["vraagt om: betaling"],
            "raises": [{"before": "safe", "floor": "review", "reasons": ["vraagt om: betaling"], "hits": ["vraagt om: betaling"]}],
            "display_risk": {"auth": auth_snap, "spam_score": -1.42},
            "payment": {"changed": changed, "uncertain": uncertain, "anchor_status": "verified" if changed else "missing"},
            "investigation": {
                "id": f"inv-{uid}", "version": 1, "completed": True,
                "checks": [{"source": "lokale betaalcontrole"}],
                "summary": "Niet automatisch verlaagd; jij beslist.",
                "verdict": "onbeslist",
                "first": {"reasons": ["vraagt om: betaling"]},
            },
        }
        self.query(
            "INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,from_domain,message_id,subject,first_seen,status,verdict,category,decision_evidence) "
            "VALUES(%s,17,%s,%s,%s,%s,%s,%s,'classified','safe','bill',%s)",
            (mailbox, uid, sender, sender.split("@", 1)[1], mid, subject, time.time(), json.dumps(ev)),
        )
        for iban, src in (obs_ibans if obs_ibans is not None else [(IBAN_FLEVO, "received_body")]):
            self.query(
                "INSERT INTO payment_observations(mailbox,from_addr,message_id,iban,body,source,anchor_status,observed_at) "
                "VALUES(%s,%s,%s,%s,'body',%s,'missing',%s)",
                (mailbox, sender, mid, iban, src, time.time()),
            )
        for iban, sha256 in (att_ibans or ()):
            self.query(
                "INSERT INTO payment_attachment_anchor_candidates(mailbox,from_addr,message_id,iban,attachment_sha256,observed_at) "
                "VALUES(%s,%s,%s,%s,%s,%s)",
                (mailbox, sender, mid, iban, sha256, time.time()),
            )
        return self.mail(uid=uid, kind="review", mailbox=mailbox, addr=sender, mid=mid)

    def test_portal_offers_and_commits_review_valid_anchor_atomically_and_shows_in_learning(self):
        ident = self._seed_mail_decision(uid=101)
        actor = decisions.actor_for(ROBIN, SECRET)

        # GET detail as dokimasia_cards: review_valid_anchor offered with formatted IBAN
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIsNotNone(d)
        self.assertTrue(d["review_ready"])
        self.assertIn("review_valid_anchor", d["choices"])
        self.assertIn("NL02 ABNA 0123 4567 89", d["choices"]["review_valid_anchor"]["label"])
        self.assertIn("IBAN deviation alert", d["choices"]["review_valid_anchor"]["text"])
        self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)
        # Existing 3 choices still intact (user can choose review_valid without anchoring)
        self.assertIn("review_valid", d["choices"])
        self.assertIn("review_self", d["choices"])

        valid_basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)

        # Tampered review_basis MUST be rejected as stale (no anchor written)
        with closing(db("dokimasia_cards")) as conn:
            bad_res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis="0" * 64,
            )
        self.assertEqual(bad_res["state"], "stale")
        self.assertEqual(self.query("SELECT count(*) FROM payment_anchors"), [(0,)])

        # Cross-mailbox attempt by PARTNER on ROBIN's decision MUST be denied (None)
        with closing(db("dokimasia_cards")) as conn:
            cross_res = decisions.answer(
                conn, acl=ACL, principal=PARTNER, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=valid_basis,
            )
        self.assertIsNone(cross_res)
        self.assertEqual(self.query("SELECT count(*) FROM payment_anchors"), [(0,)])

        # Valid POST by ROBIN commits anchor + review result + audit atomically
        with closing(db("dokimasia_cards")) as conn:
            ok_res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=valid_basis,
            )
        self.assertEqual(ok_res["state"], "accepted")
        self.assertEqual(ok_res["choice"], "review_valid_anchor")

        anchors = self.query("SELECT mailbox, from_addr, iban, verified_by, source_message_id FROM payment_anchors")
        self.assertEqual(len(anchors), 1)
        self.assertEqual(anchors[0][0], "robin@example.com")
        self.assertEqual(anchors[0][1], "ledenadministratie@vliegclub-flevo.nl")
        self.assertEqual(anchors[0][2], IBAN_FLEVO)
        self.assertTrue(anchors[0][3].startswith("portal:"))
        self.assertEqual(anchors[0][4], "<flevo-18142@vliegclub-flevo.nl>")

        audits = self.query("SELECT choice, result FROM decision_audit WHERE decision_id=%s", (ident,))
        self.assertEqual(audits, [("review_valid_anchor", "anchored")])

        # Portal Learning tab displays the active payment anchor (ACL-scoped!)
        with closing(db("dokimasia_cards")) as conn:
            data_robin = portal_read.learning_overview(conn, ["robin"])
            data_partner = portal_read.learning_overview(conn, ["partner"])
        self.assertEqual(len(data_robin["payment_anchors"]), 1)
        self.assertEqual(data_robin["payment_anchors"][0]["iban"], IBAN_FLEVO)
        self.assertEqual(data_partner["payment_anchors"], [])
        html = portal_pages.learning(data_robin, ["robin"], "")
        self.assertIn("Payment anchors (IBAN)", html)
        self.assertIn("Verified", html)
        self.assertIn("NL02 ABNA 0123 4567 89", html)

    def test_candidate_blocked_on_changed_iban_hard_signal_bad_dmarc_multiple_or_attachment_ibans(self):
        # 1. payment.changed=True (BEC IBAN swap) -> NEVER offered!
        id_changed = self._seed_mail_decision(uid=201, mid="<m201@x.test>", changed=True)
        # 2. hard=True -> NEVER offered!
        id_hard = self._seed_mail_decision(uid=202, mid="<m202@x.test>", hard=True)
        # 3. dmarc != 'pass' -> NEVER offered!
        id_dmarc = self._seed_mail_decision(uid=203, mid="<m203@x.test>", dmarc="none")
        # 4. Multiple IBANs -> NEVER offered!
        id_multi = self._seed_mail_decision(
            uid=204, mid="<m204@x.test>",
            obs_ibans=[(IBAN_FLEVO, "received_body"), (IBAN_OTHER, "received_body")],
        )
        # 5. Quoted/uncertain -> NEVER offered!
        id_uncertain = self._seed_mail_decision(uid=205, mid="<m205@x.test>", uncertain=True)

        with closing(db("dokimasia_cards")) as conn:
            for ident in (id_changed, id_hard, id_dmarc, id_multi, id_uncertain):
                d = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertNotIn("review_valid_anchor", d["choices"], f"should not offer anchor for {ident}")
                # Direct SQL call to SECURITY DEFINER function must also return False!
                with conn, conn.cursor() as cur:
                    cur.execute(
                        "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                        (ident, "robin@example.com", IBAN_FLEVO, "actor-test"),
                    )
                    self.assertFalse(cur.fetchone()[0], f"SQL function must reject {ident}")

    def test_dokimasia_cards_cannot_insert_payment_anchors_directly_or_spoof_iban(self):
        ident = self._seed_mail_decision(uid=301, mid="<m301@x.test>")

        # Direct INSERT into payment_anchors as dokimasia_cards MUST fail with InsufficientPrivilege
        with closing(db("dokimasia_cards")) as conn:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at) "
                        "VALUES('robin@example.com','a@b.test',%s,'spoof','<m>',1)",
                        (IBAN_FLEVO,),
                    )
            conn.rollback()

            # Calling portal_verify_payment_anchor with a DIFFERENT IBAN than observed MUST return False
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                    (ident, "robin@example.com", IBAN_OTHER, "actor-test"),
                )
                self.assertFalse(cur.fetchone()[0])

            # Calling with mismatched mailbox MUST return False
            with conn.cursor() as cur:
                cur.execute(
                    "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                    (ident, "partner@example.com", IBAN_FLEVO, "actor-test"),
                )
                self.assertFalse(cur.fetchone()[0])

        self.assertEqual(self.query("SELECT count(*) FROM payment_anchors"), [(0,)])

    def test_bootstrap_cli_list_and_approve_writes_anchor_and_audit(self):
        self._seed_mail_decision(uid=401, mid="<m401@vliegclub-flevo.nl>")
        with closing(db()) as conn:
            store = Store(conn.dsn)
        self.addCleanup(store.close)

        items = anchor_cli.list_unanchored(store, "robin@example.com")
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["from_addr"], "ledenadministratie@vliegclub-flevo.nl")
        self.assertEqual(items[0]["iban"], IBAN_FLEVO)

        # Invalid IBAN rejected
        with self.assertRaises(ValueError):
            anchor_cli.approve_anchor(
                store,
                mailbox="robin@example.com",
                from_addr="ledenadministratie@vliegclub-flevo.nl",
                iban="NL00INVALID0000",
                source_mid="<m401@vliegclub-flevo.nl>",
                by="Robin",
            )

        res = anchor_cli.approve_anchor(
            store,
            mailbox="robin@example.com",
            from_addr="ledenadministratie@vliegclub-flevo.nl",
            iban=IBAN_FLEVO,
            source_mid="<m401@vliegclub-flevo.nl>",
            by="Robin",
        )
        self.assertEqual(res["status"], "approved")
        self.assertTrue(res["audit_written"])
        self.assertEqual(anchor_cli.list_unanchored(store, "robin@example.com"), [])
        audits = self.query("SELECT actor, choice FROM decision_audit WHERE choice='verify_payment_anchor'")
        self.assertEqual(audits, [("cli:Robin", "verify_payment_anchor")])

    def test_research_rows_do_not_crash_anchor_candidate_and_first_party_qr_projects_in_explanation(self):
        # Blocker 2: insert a real kind='research' decision with plain integer source_id='42'
        self.query(
            "INSERT INTO escalations(id,created_at,mailbox,message_id,from_addr,status) "
            "VALUES(42,1,'robin@example.com','<res-42@example.test>','sender@example.test','queued')"
        )
        with closing(db("dokimasia_research_ready")) as rconn:
            decisions.publish_research(
                rconn, mailbox="robin@example.com", case=42, version=1,
                report={"summary": "Test research", "findings": ["Finding"]},
            )
        ident = self._seed_mail_decision(uid=501, mid="<m501@x.ai>", sender="noreply@x.ai", obs_ibans=[])
        # Update decision_evidence with qr_hosts_first_party to verify Warning 1 projection
        raw_ev, = self.query("SELECT decision_evidence FROM mail WHERE mailbox='robin@example.com' AND uid=501")[0]
        ev = json.loads(raw_ev)
        ev["qr_hosts_first_party"] = ["assets.x.ai"]
        self.query(
            "UPDATE mail SET decision_evidence=%s WHERE mailbox='robin@example.com' AND uid=501",
            (json.dumps(ev),),
        )
        with closing(db("dokimasia_cards")) as conn:
            with conn, conn.cursor() as cur:
                # Querying the view directly across all rows MUST NOT raise DataError (22P02)
                cur.execute("SELECT decision_id, iban FROM dokimasia.portal_payment_anchor_candidate")
                self.assertEqual(cur.fetchall(), [])
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIsNotNone(d)
        self.assertEqual(d["evidence"].get("qr_hosts_first_party"), ["assets.x.ai"])

    def test_observe_payment_stores_attachment_iban_only_in_candidate_table(self):
        with closing(db()) as conn:
            store = Store(conn.dsn)
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        sha = "a" * 64
        ev = {
            "mailbox": "robin@example.com",
            "from_addr": "track@shop.example",
            "message_id": "<att-obs@shop.example>",
            "anchor_status": "missing",
            "accounts": [
                {
                    "source": "received_attachment",
                    "iban": "nl02 abna 0123 4567 89",
                    "attachment": {"index": 2, "sha256": sha},
                },
                {
                    "source": "received_attachment",
                    "iban": IBAN_OTHER,
                    "quoted": True,
                    "attachment": {"index": 3, "sha256": sha},
                },
                {
                    "source": "received_attachment",
                    "iban": "INVALID-IBAN",
                    "attachment": {"index": 4, "sha256": "not-hex"},
                },
            ],
        }
        store.observe_payment(ev, "PRIVATE_BODY_TEXT")
        self.assertEqual(self.query("SELECT count(*) FROM payment_observations"), [(0,)])
        rows = self.query(
            "SELECT mailbox, from_addr, message_id, iban, attachment_sha256 "
            "FROM payment_attachment_anchor_candidates"
        )
        self.assertEqual(rows, [("robin@example.com", "track@shop.example", "<att-obs@shop.example>", IBAN_FLEVO, sha)])

    def test_single_attachment_iban_offers_and_commits_review_valid_anchor(self):
        sha = "b" * 64
        ident = self._seed_mail_decision(
            uid=601,
            mid="<att-601@shop.example>",
            sender="tracktrace@shop.example",
            obs_ibans=[],
            att_ibans=[(IBAN_FLEVO, sha)],
        )
        self.assertEqual(self.query("SELECT count(*) FROM payment_observations"), [(0,)])
        actor = decisions.actor_for(ROBIN, SECRET)
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIn("review_valid_anchor", d["choices"])
        self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)
        basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)
        with closing(db("dokimasia_cards")) as conn:
            res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=basis,
            )
        self.assertEqual(res["state"], "accepted")
        self.assertEqual(
            self.query("SELECT mailbox, from_addr, iban, source_message_id FROM payment_anchors"),
            [("robin@example.com", "tracktrace@shop.example", IBAN_FLEVO, "<att-601@shop.example>")],
        )
        self.assertEqual(
            self.query("SELECT choice, result FROM decision_audit WHERE decision_id=%s", (ident,)),
            [("review_valid_anchor", "anchored")],
        )

    def test_same_single_iban_in_body_and_attachment_is_allowed(self):
        ident = self._seed_mail_decision(
            uid=602,
            mid="<both-602@shop.example>",
            sender="billing@shop.example",
            obs_ibans=[(IBAN_FLEVO, "received_body")],
            att_ibans=[(IBAN_FLEVO, "c" * 64)],
        )
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIn("review_valid_anchor", d["choices"])
        self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)

    def test_attachment_anchor_blocked_on_multi_mixed_quoted_or_risky_cases(self):
        sha = "d" * 64
        blocked_ids = [
            self._seed_mail_decision(uid=701, mid="<m701@x.test>", obs_ibans=[], att_ibans=[(IBAN_FLEVO, sha), (IBAN_OTHER, sha)]),
            self._seed_mail_decision(uid=702, mid="<m702@x.test>", obs_ibans=[(IBAN_FLEVO, "received_body")], att_ibans=[(IBAN_OTHER, sha)]),
            self._seed_mail_decision(uid=703, mid="<m703@x.test>", obs_ibans=[(IBAN_FLEVO, "quoted")], att_ibans=[(IBAN_FLEVO, sha)]),
            self._seed_mail_decision(uid=704, mid="<m704@x.test>", obs_ibans=[], att_ibans=[(IBAN_FLEVO, sha)], changed=True),
            self._seed_mail_decision(uid=705, mid="<m705@x.test>", obs_ibans=[], att_ibans=[(IBAN_FLEVO, sha)], hard=True),
            self._seed_mail_decision(uid=706, mid="<m706@x.test>", obs_ibans=[], att_ibans=[(IBAN_FLEVO, sha)], dmarc="none"),
            self._seed_mail_decision(uid=707, mid="<m707@x.test>", obs_ibans=[], att_ibans=[(IBAN_FLEVO, sha)], uncertain=True),
        ]
        with closing(db("dokimasia_cards")) as conn:
            for ident in blocked_ids:
                d = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertNotIn("review_valid_anchor", d["choices"], f"should block {ident}")
                with conn, conn.cursor() as cur:
                    cur.execute(
                        "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                        (ident, "robin@example.com", IBAN_FLEVO, "actor-test"),
                    )
                    self.assertFalse(cur.fetchone()[0], f"SQL function must reject {ident}")

    def test_dokimasia_cards_cannot_access_attachment_candidates_table_directly(self):
        with closing(db("dokimasia_cards")) as conn:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn.cursor() as cur:
                    cur.execute("SELECT * FROM dokimasia.payment_attachment_anchor_candidates")
            conn.rollback()
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn.cursor() as cur:
                    cur.execute(
                        "INSERT INTO dokimasia.payment_attachment_anchor_candidates"
                        "(mailbox,from_addr,message_id,iban,attachment_sha256,observed_at) "
                        "VALUES('robin@example.com','a@b.test', '<m>', %s, '', 1)",
                        (IBAN_FLEVO,),
                    )
            conn.rollback()

    def test_two_pdfs_same_unanchored_iban_offers_and_anchors_via_portal(self):
        with closing(db()) as conn:
            store = Store(conn.dsn)
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        sender = "billing@energy-coop.example"
        mid = "<two-pdfs-same-801@energy-coop.example>"
        pay = bills.payment_deviation(
            [
                {"iban": IBAN_FLEVO, "quoted": False, "source": "received_attachment",
                 "attachment": {"index": 1, "sha256": "1" * 64}},
                {"iban": IBAN_FLEVO, "quoted": False, "source": "received_attachment",
                 "attachment": {"index": 2, "sha256": "2" * 64}},
            ],
            [],
            mailbox="robin@example.com",
            from_addr=sender,
            message_id=mid,
        )
        self.assertFalse(pay["uncertain"])
        self.assertFalse(pay["changed"])
        store.observe_payment(pay, "Annual settlement PDF attached.")

        ident = self._seed_mail_decision(
            uid=801,
            mid=mid,
            sender=sender,
            uncertain=pay["uncertain"],
            changed=pay["changed"],
            obs_ibans=[],
            att_ibans=[],
        )
        actor = decisions.actor_for(ROBIN, SECRET)
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIn("review_valid_anchor", d["choices"])
        self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)
        basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)
        with closing(db("dokimasia_cards")) as conn:
            res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=basis,
            )
        self.assertEqual(res["state"], "accepted")
        self.assertEqual(
            self.query("SELECT mailbox, from_addr, iban, source_message_id FROM payment_anchors"),
            [("robin@example.com", sender, IBAN_FLEVO, mid)],
        )
        self.assertEqual(
            self.query("SELECT choice, result FROM decision_audit WHERE decision_id=%s", (ident,)),
            [("review_valid_anchor", "anchored")],
        )

    def test_body_and_pdf_same_unanchored_iban_offers_and_anchors_via_portal(self):
        with closing(db()) as conn:
            store = Store(conn.dsn)
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        sender = "invoices@utility.example"
        mid = "<body-pdf-same-802@utility.example>"
        pay = bills.payment_deviation(
            [
                {"iban": IBAN_FLEVO, "quoted": False, "source": "received_body"},
                {"iban": IBAN_FLEVO, "quoted": False, "source": "received_attachment",
                 "attachment": {"index": 1, "sha256": "3" * 64}},
            ],
            [],
            mailbox="robin@example.com",
            from_addr=sender,
            message_id=mid,
        )
        self.assertFalse(pay["uncertain"])
        self.assertEqual(pay["source"], "received_mixed")
        store.observe_payment(pay, f"Pay to {IBAN_FLEVO}")

        ident = self._seed_mail_decision(
            uid=802,
            mid=mid,
            sender=sender,
            uncertain=pay["uncertain"],
            changed=pay["changed"],
            obs_ibans=[],
            att_ibans=[],
        )
        actor = decisions.actor_for(ROBIN, SECRET)
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
        self.assertIn("review_valid_anchor", d["choices"])
        self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)
        basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)
        with closing(db("dokimasia_cards")) as conn:
            res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=basis,
            )
        self.assertEqual(res["state"], "accepted")
        self.assertEqual(
            self.query("SELECT mailbox, from_addr, iban FROM payment_anchors"),
            [("robin@example.com", sender, IBAN_FLEVO)],
        )

    def test_two_pdfs_different_ibans_never_offer_anchor_and_reject_sql(self):
        with closing(db()) as conn:
            store = Store(conn.dsn)
        self.addCleanup(store.close)
        store.mailbox = "robin@example.com"
        sender = "billing@energy-coop.example"
        mid = "<two-pdfs-diff-803@energy-coop.example>"
        pay = bills.payment_deviation(
            [
                {"iban": IBAN_FLEVO, "quoted": False, "source": "received_attachment",
                 "attachment": {"index": 1, "sha256": "4" * 64}},
                {"iban": IBAN_OTHER, "quoted": False, "source": "received_attachment",
                 "attachment": {"index": 2, "sha256": "5" * 64}},
            ],
            [],
            mailbox="robin@example.com",
            from_addr=sender,
            message_id=mid,
        )
        self.assertTrue(pay["uncertain"])
        store.observe_payment(pay, "Two conflicting PDFs.")

        ident = self._seed_mail_decision(
            uid=803,
            mid=mid,
            sender=sender,
            uncertain=pay["uncertain"],
            changed=pay["changed"],
            obs_ibans=[],
            att_ibans=[],
        )
        with closing(db("dokimasia_cards")) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ident)
            self.assertNotIn("review_valid_anchor", d["choices"])
            with conn, conn.cursor() as cur:
                cur.execute(
                    "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                    (ident, "robin@example.com", IBAN_FLEVO, "actor-test"),
                )
                self.assertFalse(cur.fetchone()[0])

    def test_migration_013_aligned_dkim_manual_anchor_auth_matrix(self):
        # 1. dmarc=none + dkim=pass + dkim_aligned=True -> offered & succeeds
        id_aligned = self._seed_mail_decision(
            uid=901, mid="<m901@x.test>",
            dmarc="none", dkim="pass", dkim_aligned=True,
        )
        # 2. dmarc=none + dkim=pass + dkim_aligned=False -> rejected
        id_unaligned = self._seed_mail_decision(
            uid=902, mid="<m902@x.test>",
            dmarc="none", dkim="pass", dkim_aligned=False,
        )
        # 3. dmarc=none + dkim=pass + missing dkim_aligned (legacy row) -> rejected
        id_legacy = self._seed_mail_decision(
            uid=903, mid="<m903@x.test>",
            dmarc="none", dkim="pass", dkim_aligned=None,
        )
        # 4. dmarc=fail + dkim=pass + dkim_aligned=True -> rejected
        id_dmarc_fail = self._seed_mail_decision(
            uid=904, mid="<m904@x.test>",
            dmarc="fail", dkim="pass", dkim_aligned=True,
        )
        # 5. dmarc=none + dkim=none + local_submission=True -> offered & succeeds
        id_local = self._seed_mail_decision(
            uid=905, mid="<m905@x.test>",
            dmarc="none", dkim="none", local_submission=True,
        )

        with closing(db("dokimasia_cards")) as conn:
            for ident in (id_unaligned, id_legacy, id_dmarc_fail):
                d = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertNotIn("review_valid_anchor", d["choices"], f"must reject {ident}")
                with conn, conn.cursor() as cur:
                    cur.execute(
                        "SELECT dokimasia.portal_verify_payment_anchor(%s,%s,%s,%s)",
                        (ident, "robin@example.com", IBAN_FLEVO, "actor-test"),
                    )
                    self.assertFalse(cur.fetchone()[0], f"SQL must reject {ident}")

            actor = decisions.actor_for(ROBIN, SECRET)
            for ident in (id_aligned, id_local):
                d = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertIn("review_valid_anchor", d["choices"], f"must offer anchor for {ident}")
                self.assertEqual(d["anchor_candidate"]["iban"], IBAN_FLEVO)
                basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)
                res = decisions.answer(
                    conn, acl=ACL, principal=ROBIN, key=SECRET,
                    decision_id=ident, version=1, action="review_valid_anchor",
                    review_basis=basis,
                )
                self.assertEqual(res["state"], "accepted")
                self.assertEqual(res["choice"], "review_valid_anchor")
                self.query("TRUNCATE payment_anchors")

    def test_sibling_verified_from_portal_card_copy_rls_and_safety(self):
        sib_sender = "onboarding@acme-property.example"
        bill_sender = "billing@acme-property.example"
        # Seed verified anchor on sibling address in ROBIN's mailbox
        self.query(
            "INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at,trust_state) "
            "VALUES(%s,%s,%s,'portal:robin','<onboard@acme-property.example>',%s,'verified')",
            ("robin@example.com", sib_sender, IBAN_FLEVO, time.time() - 3600),
        )
        ident = self._seed_mail_decision(
            uid=950,
            mailbox="robin@example.com",
            sender=bill_sender,
            mid="<bill-950@acme-property.example>",
            dmarc="pass",
            obs_ibans=[(IBAN_FLEVO, "received_body")],
        )
        actor = decisions.actor_for(ROBIN, SECRET)

        # Under dokimasia_cards: anchor_candidate carries sibling_verified_from and renders localized copy
        d = None
        for lang_code, label_snip, text_snip in (
            ("en", f"already verified for {sib_sender}", f"already verified for {sib_sender}"),
            ("nl", f"al geverifieerd voor {sib_sender}", f"al geverifieerd voor {sib_sender}"),
            ("de", f"bereits für {sib_sender} verifiziert", f"bereits für {sib_sender}"),
        ):
            with self.subTest(lang=lang_code), patch("dokimasia.i18n.active_language", return_value=lang_code):
                with closing(db("dokimasia_cards")) as conn:
                    d_lang = decision_read.detail(conn, ACL, ROBIN, ident)
                self.assertIsNotNone(d_lang)
                self.assertEqual(d_lang["anchor_candidate"]["iban"], IBAN_FLEVO)
                self.assertEqual(d_lang["anchor_candidate"].get("sibling_verified_from"), sib_sender)
                choices = d_lang["choices"]
                self.assertIn("review_valid_anchor", choices)
                self.assertIn(label_snip, choices["review_valid_anchor"]["label"])
                self.assertIn(bill_sender, choices["review_valid_anchor"]["label"])
                self.assertIn(text_snip, choices["review_valid_anchor"]["text"])
                if lang_code == "en":
                    d = d_lang
        self.assertIsNotNone(d)

        # Confirming review_valid_anchor commits exact-sender anchor for billing@
        valid_basis = review_feedback.basis(SECRET, d, "review_valid_anchor", actor=actor)
        with closing(db("dokimasia_cards")) as conn:
            res = decisions.answer(
                conn, acl=ACL, principal=ROBIN, key=SECRET,
                decision_id=ident, version=1, action="review_valid_anchor",
                review_basis=valid_basis,
            )
        self.assertEqual(res["state"], "accepted")
        self.assertEqual(
            self.query(
                "SELECT count(*) FROM payment_anchors WHERE mailbox=%s AND from_addr=%s AND iban=%s AND trust_state='verified'",
                ("robin@example.com", bill_sender, IBAN_FLEVO),
            ),
            [(1,)],
        )

        # Mailbox RLS isolation: ROBIN's sibling anchor MUST NEVER leak to PARTNER's card
        ident_partner = self._seed_mail_decision(
            uid=951,
            mailbox="partner@example.com",
            sender="invoices@acme-property.example",
            mid="<bill-951@acme-property.example>",
            dmarc="pass",
            obs_ibans=[(IBAN_FLEVO, "received_body")],
        )
        with closing(db("dokimasia_cards")) as conn:
            d_partner = decision_read.detail(conn, ACL, PARTNER, ident_partner)
        self.assertIsNotNone(d_partner)
        self.assertEqual(d_partner["anchor_candidate"]["iban"], IBAN_FLEVO)
        self.assertNotIn("sibling_verified_from", d_partner["anchor_candidate"])

        # Revoked sibling on same domain MUST suppress sibling_verified_from
        self.query(
            "INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at,trust_state,revoked_at,revoked_by) "
            "VALUES(%s,%s,%s,'portal:robin','<rev@acme-property.example>',%s,'revoked',%s,'portal:robin')",
            ("robin@example.com", "legacy@acme-property.example", IBAN_FLEVO, time.time() - 100, time.time() - 50),
        )
        ident_rev = self._seed_mail_decision(
            uid=952,
            mailbox="robin@example.com",
            sender="ar@acme-property.example",
            mid="<bill-952@acme-property.example>",
            dmarc="pass",
            obs_ibans=[(IBAN_FLEVO, "received_body")],
        )
        with closing(db("dokimasia_cards")) as conn:
            d_rev = decision_read.detail(conn, ACL, ROBIN, ident_rev)
        self.assertIsNotNone(d_rev)
        self.assertNotIn("sibling_verified_from", d_rev["anchor_candidate"])

        # Shared/freemail domain MUST NEVER populate sibling_verified_from
        self.query(
            "INSERT INTO payment_anchors(mailbox,from_addr,iban,verified_by,source_message_id,verified_at,trust_state) "
            "VALUES(%s,%s,%s,'portal:robin','<gm-1@gmail.com>',%s,'verified')",
            ("robin@example.com", "alice@gmail.com", IBAN_OTHER, time.time() - 3600),
        )
        ident_gm = self._seed_mail_decision(
            uid=953,
            mailbox="robin@example.com",
            sender="bob@gmail.com",
            mid="<gm-953@gmail.com>",
            dmarc="pass",
            obs_ibans=[(IBAN_OTHER, "received_body")],
        )
        with closing(db("dokimasia_cards")) as conn:
            d_gm = decision_read.detail(conn, ACL, ROBIN, ident_gm)
        self.assertIsNotNone(d_gm)
        self.assertNotIn("sibling_verified_from", d_gm["anchor_candidate"])


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
