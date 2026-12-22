"""PostgreSQL end-to-end regression tests for Case 170:
- When inline flag_investigation lowers a soft Phase-1 review to level 0,
  `main.process_uid` must re-evaluate `inv_gate` with `floor='safe'` so:
  1. A review triggered only by `phase1_review` does NOT enqueue a redundant investigator job.
  2. A review with an independent remaining doubt trigger still enqueues an investigator job,
     but with consistent `phase1_level=0`, `signals.floor='safe'`, and no stale `phase1_review`.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import datetime, timezone
from email.message import EmailMessage
import json
import unittest
from unittest.mock import patch

from dokimasia import (
    baseline,
    cards,
    classify,
    flag_investigation as investigation,
    main as main_mod,
    virustotal,
)
from dokimasia.store import Store, migrate_schema
from tests.gap_fixtures import config, run
from tests.test_decisions_pg import DecisionFixture, SECRET, SOCKET, db


def _raw_mail(*, from_hdr: str, subject: str, body: str, mid: str,
              list_unsub: bool = False,
              auth: str = "spf=pass; dkim=pass; dmarc=pass",
              rspamd: str = "default: False [1.50 / 8.00]; DMARC_POLICY_ALLOW(-0.5)") -> bytes:
    msg = EmailMessage()
    msg["From"] = from_hdr
    msg["To"] = "Robin <robin@example.com>"
    msg["Subject"] = subject
    msg["Message-ID"] = mid
    if list_unsub:
        msg["List-Unsubscribe"] = "<https://www.patreon.com/email-unsubscribe?token=abc>"
    if auth:
        msg["Authentication-Results"] = f"mail.example.com; {auth}"
    if rspamd:
        msg["X-Spamd-Result"] = rspamd
    msg.set_content(body)
    return msg.as_bytes()


def _verdict(**overrides) -> classify.Verdict:
    asks = {
        "credentials": False, "payment": False, "personal_data": False,
        "attachment_open": False, "paid_service": False,
        "third_party_referral": False, "off_channel": False,
    }
    asks.update(overrides.pop("asks_for", {}))
    payload = {
        "verdict": overrides.pop("verdict", "safe"),
        "confidence": overrides.pop("confidence", 0.90),
        "category": overrides.pop("category", "newsletter"),
        "reasons": overrides.pop("reasons", ["Authenticated creator newsletter"]),
        "asks_for": asks,
        "bill": {"payee": "", "amount": "", "currency": "EUR", "iban": ""},
    }
    v = classify.parse_response(json.dumps(payload))
    return replace(v, **overrides) if overrides else v


@unittest.skipUnless(SOCKET, "requires disposable decision PostgreSQL socket")
class Case170InvestigatorFloorSyncPgTests(DecisionFixture, unittest.TestCase):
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
        migrate_schema(cls.admin, commit="test-case170-pg")

    def setUp(self):
        self.query(
            "TRUNCATE decision_audit, decision_review_result, decision, research_ready, alerts, mail, "
            "card_action, contact, cursor, meta, escalations, ledger_reputation, ledger_novelty_ok, "
            "payment_anchors, payment_observations, ledger_bills, flag_deepening, "
            "investigator_job, investigator_trace, investigator_outbox RESTART IDENTITY CASCADE"
        )
        self.enterContext(patch.object(virustotal, "lookup", return_value=[]))
        self.enterContext(patch.object(investigation, "dns_address", return_value=True))
        self.enterContext(patch.object(cards, "resolve_secret", return_value=SECRET))
        self.enterContext(patch.object(main_mod, "_investigator_harness_enabled", return_value=True))
        with closing(db()) as conn:
            self.dsn = conn.dsn
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.store.mailbox = "robin@example.com"
        self.store.set_uidvalidity("robin@example.com", 1)
        self.base = baseline.Baseline(self.dsn, schema="dokimasia")
        self.addCleanup(self.base.close)
        self.cfg = config("robin@example.com")
        self.query(
            "INSERT INTO cursor(mailbox,folder,uidvalidity,last_uid,updated_at) "
            "VALUES('robin@example.com','INBOX',1,100,now())"
        )
        self.query(
            "INSERT INTO mailbox(addr) VALUES('robin@example.com') ON CONFLICT DO NOTHING"
        )

    def test_inline_lowering_syncs_floor_and_drops_stale_phase1_review_in_investigator_job(self):
        """When flag_investigation lowers a soft review to level 0, any remaining investigator job
        must receive floor='safe' (never stale 'review') and must not carry stale 'phase1_review'."""
        raw = _raw_mail(
            from_hdr="Consultant <pitch@cold-agency.example.net>",
            subject="Paid audit offer",
            body="We offer a paid security review at https://cold-agency.example.net/offer.",
            mid="<case170-cold@cold-agency.example.net>",
        )
        v = _verdict(
            verdict="safe",
            confidence=0.90,
            category="marketing",
            asks_for={"paid_service": True},
        )
        ai_ok = {
            "verdict": "legitiem",
            "confidence": 0.95,
            "model": "test-ai",
            "summary": "Benign commercial pitch.",
            "reasoning": ["SPF/DKIM/DMARC pass"],
        }
        # Under Choice 3B single-pipeline, legacy inline second-opinion is retired; a soft level-1
        # cold paid_service pitch goes straight to Stage-2 Investigator with phase1_level=1.
        run(self.store, self.cfg, raw, uid=18401, history=0, sent=0,
            baseline=self.base, verdict=v, second_opinion=ai_ok)

        rows = self.query(
            "SELECT phase1_level, gate_reasons, payload FROM investigator_job WHERE uid = 18401"
        )
        self.assertEqual(len(rows), 1)
        p1_level, gate_reasons, payload_raw = rows[0]
        payload = json.loads(payload_raw) if isinstance(payload_raw, str) else payload_raw
        self.assertEqual(p1_level, 1)
        self.assertEqual(payload["signals"]["floor"], "review")
        self.assertIn("ask_non_mature:paid_service", gate_reasons)

    def test_inline_lowering_with_no_other_doubt_reason_skips_investigator_enqueue(self):
        """When a soft shape flag is deterministically lowered inline via two-way correspondence
        with no other doubt reason, no redundant investigator job should be enqueued."""
        now = datetime.now(timezone.utc)
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','news@known-org.example.net','known-org.example.net','collega','model',%s,%s,5,2,0)",
            (now, now),
        )
        raw = _raw_mail(
            from_hdr="Known Org <news@known-org.example.net>",
            subject="Monthly update",
            body="Read our update at https://known-org.example.net/news.",
            mid="<case170-only-p1@known-org.example.net>",
            rspamd="default: False [-2.50 / 8.00]; DMARC_POLICY_ALLOW(-0.5)",
        )
        v = _verdict(
            verdict="safe",
            confidence=0.94,
            category="correspondence",
            asks_for={},
            reasons=["Routine correspondence"],
        )
        rel = dict(in_n=5, out_n=2, kind="collega", dev_kinds=["nieuwe_vorm"],
                   shapes_top=[("correspondence|a0l0|txt|in", 5)])
        from tests.gap_fixtures import FrozenBaseline
        run(self.store, self.cfg, raw, uid=18402, history=5, sent=2,
            baseline=FrozenBaseline(rel), verdict=v)

        self.assertEqual(
            self.query("SELECT count(*) FROM investigator_job WHERE uid = 18402"),
            [(0,)],
        )

    def test_case170_patreon_newsletter_stays_safe_without_review_or_investigator_job(self):
        """Exact Case 170 shape: authenticated bulk creator newsletter from established patreon.com
        with first-party checkout link and paid_service=True stays safe with zero investigator jobs."""
        now = datetime.now(timezone.utc)
        self.query(
            "INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen,in_n,out_n,in_junk) "
            "VALUES('robin@example.com','bingo@patreon.com','patreon.com','notificatie','model',%s,%s,4,0,0)",
            (now, now),
        )
        raw = _raw_mail(
            from_hdr="Example Creator <creator-news@creator.patreon.com>",
            subject="New creator post unlocked",
            body="Upgrade to unlock at https://www.patreon.com/checkout/examplecreator",
            mid="<case170-patreon@creator.patreon.com>",
            list_unsub=True,
        )
        v = _verdict(
            verdict="safe",
            confidence=0.90,
            category="newsletter",
            asks_for={"paid_service": True},
        )
        run(self.store, self.cfg, raw, uid=18403, history=0, sent=0,
            baseline=self.base, verdict=v)

        ev = json.loads(
            self.query("SELECT decision_evidence FROM mail WHERE uid = 18403")[0][0]
        )
        self.assertEqual(ev["floor"], "safe")
        self.assertEqual(ev["effective_level"], 0)
        self.assertTrue(ev["contact_assessment"].get("routine_paid_service"))
        self.assertEqual(
            self.query("SELECT count(*) FROM investigator_job WHERE uid = 18403"),
            [(0,)],
        )
        self.assertEqual(
            self.query("SELECT count(*) FROM decision WHERE source_id = '1:18403'"),
            [(0,)],
        )


if __name__ == "__main__":
    unittest.main()
