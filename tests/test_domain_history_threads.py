"""Tests for WS2 (Voorstel 5): DMARC-aligned domain relation, stable pilot mail history,
and reply-gated thread inheritance.
"""
from __future__ import annotations

from contextlib import closing
from datetime import date, datetime, timezone
from email.message import EmailMessage
import json
import time
import unittest

from dokimasia import baseline, classify, features
from dokimasia.store import Store
from tests.test_decisions_pg import DecisionFixture, SOCKET, db


class SharedDomainAndPromptUnitTests(unittest.TestCase):
    def test_shared_and_freemail_domains_are_strictly_excluded(self):
        for dom in (
            "gmail.com", "outlook.com", "icloud.com",
            "privaterelay.appleid.com", "appleid.com",
            "asperionmail.nl", "eprov.eu", "sendgrid.net",
            "amazonses.com", "mailchimp.com", "exactonline.nl",
            "mollie.com", "stripe.com", "google.com", "microsoft.com",
        ):
            self.assertTrue(baseline.is_shared_sender_domain(dom), dom)
            self.assertIsNone(baseline.eligible_domain_relation(
                {"dom": dom, "addr_count": 20, "in_n": 100, "out_n": 10, "in_junk": 0},
                auth={"dmarc": "pass"},
                from_dom=dom,
            ), dom)
        self.assertFalse(baseline.is_shared_sender_domain("vliegclub-flevo.nl"))
        self.assertFalse(baseline.is_shared_sender_domain("x.ai"))

    def test_eligible_domain_relation_requires_dmarc_pass_and_zero_junk(self):
        dom_rel = {
            "dom": "vliegclub-flevo.nl", "addr_count": 4,
            "in_n": 65, "out_n": 1, "in_junk": 0, "first_seen": date(2025, 11, 1),
        }
        self.assertEqual(
            baseline.eligible_domain_relation(dom_rel, auth={"dmarc": "pass"}, from_dom="vliegclub-flevo.nl"),
            dom_rel,
        )
        self.assertIsNone(
            baseline.eligible_domain_relation(dom_rel, auth={"dmarc": "none"}, from_dom="vliegclub-flevo.nl")
        )
        self.assertIsNone(
            baseline.eligible_domain_relation(dom_rel, auth={"dmarc": "fail"}, from_dom="vliegclub-flevo.nl")
        )
        junked = dict(dom_rel, in_junk=1)
        self.assertIsNone(
            baseline.eligible_domain_relation(junked, auth={"dmarc": "pass"}, from_dom="vliegclub-flevo.nl")
        )

    def test_relation_block_renders_domain_relation_and_pilot_mail_history_bilingually(self):
        rel_pilot = {
            "counts": {
                "version": "profile_relation_v1", "status": "actueel",
                "in_n": 27, "out_n": 0, "as_of": "2026-12-06T00:00:00+00:00",
            },
            "mail_history": {
                "safe_n": 27, "safe_bills_n": 11,
                "first_seen": date(2026, 1, 15), "rspamd_n": 11, "rspamd_median": 5.4,
            },
        }
        dom_rel = {
            "dom": "vliegclub-flevo.nl", "addr_count": 4,
            "in_n": 65, "out_n": 1, "in_junk": 0, "first_seen": date(2025, 11, 3),
        }
        nl = classify.relation_block(rel_pilot, domain_relation=dom_rel, lang="nl")
        self.assertIn("27x veilig (waarvan 11x factuur) sinds 2026-01", nl)
        self.assertIn("gebruikelijke Rspamd-score rond 5.4", nl)
        self.assertIn("Domeinrelatie (DMARC-aligned vliegclub-flevo.nl): 65 ontvangen / 1 uitgaand over 4 adressen sinds 2025-11 (0x junk; context, geen vrijspraak).", nl)
        self.assertNotIn("Alleen verkeerscontext", nl)

        en = classify.relation_block(rel_pilot, domain_relation=dom_rel, lang="en")
        self.assertIn("27x safe (including 11x invoice) since 2026-01", en)
        self.assertIn("typical Rspamd score around 5.4", en)
        self.assertIn("Domain relation (DMARC-aligned vliegclub-flevo.nl): 65 received / 1 sent across 4 addresses since 2025-11 (0x junk; context, not an acquittal).", en)

    def test_is_reply_message_distinguishes_replies_from_periodic_mails(self):
        periodic = EmailMessage()
        periodic["Subject"] = "Beste Robin, je actuele tegoed bij de vliegclub"
        self.assertFalse(features.is_reply_message(periodic))

        for subj in ("Re: Tegoed", "AW: 367/26", "Antw: Factuur", "Sv: Offerte", "RE[2]: Overleg"):
            m = EmailMessage()
            m["Subject"] = subj
            self.assertTrue(features.is_reply_message(m), subj)

        fwd = EmailMessage()
        fwd["Subject"] = "Fwd: Factuur"
        self.assertFalse(features.is_reply_message(fwd))

        with_irt = EmailMessage()
        with_irt["Subject"] = "Beste Robin, je actuele tegoed bij de vliegclub"
        with_irt["In-Reply-To"] = "<prev@vliegclub-flevo.nl>"
        self.assertTrue(features.is_reply_message(with_irt))


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Voorstel5PgTests(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        with cls.admin.cursor() as cur:
            cur.execute(
                "CREATE OR REPLACE VIEW dokimasia.rel_effective AS "
                "SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, (out_n > 0) AS replied, last_seen "
                "FROM dokimasia.contact"
            )

    def setUp(self):
        super().setUp()
        self.query("TRUNCATE contact, cursor RESTART IDENTITY")
        with closing(db()) as conn:
            self.dsn = conn.dsn
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = "robin@example.com"
        self.store.set_uidvalidity("robin@example.com", 1)
        self.base = baseline.Baseline(self.dsn, schema="dokimasia")
        self.addCleanup(self.base.close)

    def test_lookup_domain_relation_aggregates_per_mailbox_and_blocks_shared_domains(self):
        now = datetime.now(timezone.utc)
        for addr, in_n, out_n, in_junk in (
            ("secretaris@vliegclub-flevo.nl", 34, 1, 0),
            ("backoffice2@vliegclub-flevo.nl", 16, 0, 0),
            ("evenementen@vliegclub-flevo.nl", 13, 0, 0),
            ("ledenadministratie@vliegclub-flevo.nl", 2, 0, 0),
        ):
            self.query(
                "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
                "VALUES(%s,%s,'vliegclub-flevo.nl','organisatie','model',%s,%s,%s,%s,%s)",
                ("robin@example.com", addr, now, now, in_n, out_n, in_junk),
            )
        # Other mailbox contacts must NEVER leak into robin
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('partner@example.com','admin@vliegclub-flevo.nl','vliegclub-flevo.nl','organisatie','model',%s,%s,99,5,0)",
            (now, now),
        )
        # Shared domain rows must NEVER aggregate
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','factuur@asperionmail.nl','asperionmail.nl','organisatie','model',%s,%s,50,0,0)",
            (now, now),
        )

        res = self.base.lookup_domain_relation("robin@example.com", "vliegclub-flevo.nl")
        self.assertIsNotNone(res)
        self.assertEqual(res["addr_count"], 4)
        self.assertEqual(res["in_n"], 65)
        self.assertEqual(res["out_n"], 1)
        self.assertEqual(res["in_junk"], 0)
        self.assertIsNone(self.base.lookup_domain_relation("robin@example.com", "asperionmail.nl"))
        self.assertIsNone(self.base.lookup_domain_relation("robin@example.com", "gmail.com"))

    def test_lookup_current_populates_mail_history_with_rspamd_median_during_pilot(self):
        now_ts = time.time()
        self.query(
            "INSERT INTO cursor(mailbox,folder,uidvalidity,last_uid,updated_at) "
            "VALUES('robin@example.com','INBOX',1,100,now())"
        )
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','noreply@x.ai','x.ai','organisatie','model',now()-interval '300 days',now(),27,0,0)"
        )
        scores = [5.0, 5.2, 5.4, 5.6, 5.8]
        for idx, sc in enumerate(scores, start=10):
            ev = json.dumps({"effective_level": 0, "display_risk": {"spam_score": sc}})
            self.query(
                "INSERT INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,from_domain,"
                "subject,verdict,category,status,decision_evidence) "
                "VALUES('robin@example.com',1,%s,%s,%s,'noreply@x.ai','x.ai','SpaceXSI API Invoice',"
                "'safe','bill','classified',%s)",
                (idx, f"<xai-{idx}@x.ai>", now_ts - 86400 * (30 - idx), ev),
            )
        from unittest.mock import patch as _patch
        with _patch.object(baseline, "relation_pilot", side_effect=lambda mb: (mb or "").strip().lower() == "robin@example.com"):
            rel = self.base.lookup_current("robin@example.com", "noreply@x.ai")
        hist = rel.get("mail_history")
        self.assertIsNotNone(hist)
        self.assertEqual(hist["safe_n"], 5)
        self.assertEqual(hist["safe_bills_n"], 5)
        self.assertAlmostEqual(hist["rspamd_median"], 5.4, places=2)
        block = classify.relation_block(rel)
        self.assertIn("5x safe (including 5x invoice)", block)
        self.assertIn("typical Rspamd score around 5.4", block)

    def test_thread_level_periodic_vliegclub_tegoed_and_human_validated_review(self):
        now_ts = time.time()
        subj = "Beste Robin, je actuele tegoed bij de vliegclub"
        key = features.subject_key(subj)
        # Prior soft review 28 days ago
        self.store.mark_seen(
            "robin@example.com", 101, "<nov@vliegclub-flevo.nl>", status="classified",
            from_addr="backoffice2@vliegclub-flevo.nl", from_domain="vliegclub-flevo.nl",
            subject=subj, verdict="review", confidence=0.7,
        )
        self.query("UPDATE mail SET first_seen=%s WHERE uid=101 AND mailbox='robin@example.com'",
                   (now_ts - 28 * 86400,))

        # New periodic mail (no In-Reply-To, no Re:) -> MUST NOT inherit soft review!
        self.assertEqual(
            self.store.thread_level([], key, "backoffice2@vliegclub-flevo.nl",
                                    exclude_message_id="<dec@vliegclub-flevo.nl>", is_reply=False),
            0,
        )
        # Actual reply (Re: prefix) -> DOES inherit soft review
        self.assertEqual(
            self.store.thread_level([], key, "backoffice2@vliegclub-flevo.nl",
                                    exclude_message_id="<dec@vliegclub-flevo.nl>", is_reply=True),
            1,
        )
        # Actual In-Reply-To -> DOES inherit soft review regardless of is_reply
        self.assertEqual(
            self.store.thread_level(["<nov@vliegclub-flevo.nl>"], key, "backoffice2@vliegclub-flevo.nl",
                                    exclude_message_id="<dec@vliegclub-flevo.nl>", is_reply=False),
            1,
        )

        # Prior suspicious mail with same subject -> STILL inherited even when is_reply=False!
        self.store.mark_seen(
            "robin@example.com", 102, "<bad@evil.example>", status="classified",
            from_addr="spoof@evil.example", from_domain="evil.example",
            subject="Urgent payment", verdict="suspicious", confidence=0.9,
        )
        self.assertEqual(
            self.store.thread_level([], features.subject_key("Urgent payment"), "spoof@evil.example",
                                    exclude_message_id="<bad2@evil.example>", is_reply=False),
            2,
        )

        # Prior soft review explicitly marked review_valid in decision_review_result -> ignored in subject fallback
        self.query(
            "INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(1,'review','TEST','robin@example.com')"
        )
        alert_id = self.query("SELECT max(id) FROM alerts")[0][0]
        self.query(
            "INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result) "
            "VALUES('nonce-rv-1','review_valid','robin@example.com','backoffice2@vliegclub-flevo.nl',"
            "'<nov@vliegclub-flevo.nl>',now(),now(),now(),'review_saved')"
        )
        self.query(
            "INSERT INTO decision(mailbox,kind,source_id,source_version,source_digest,alert_id,"
            "published_at,deadline,status,answered_at,choice,effect_ref) "
            "VALUES('robin@example.com','mail','1:101',1,'d1',%s,now(),now()+interval '7 days',"
            "'answered',now(),'review_valid','nonce-rv-1')",
            (alert_id,),
        )
        dec_id = self.query("SELECT id FROM decision WHERE source_id='1:101'")[0][0]
        self.query(
            "INSERT INTO decision_review_result(decision_id,mailbox,answer_contract,choice,effect_ref,"
            "outcome,reason,label,effect_text) "
            "VALUES(%s,'robin@example.com','review_v3','review_valid','nonce-rv-1','not_eligible','not_isolated',"
            "'Dit is een legitieme mail','ok')",
            (dec_id,),
        )
        self.assertEqual(
            self.store.thread_level([], key, "backoffice2@vliegclub-flevo.nl",
                                    exclude_message_id="<dec2@vliegclub-flevo.nl>", is_reply=True),
            0,
        )


if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
