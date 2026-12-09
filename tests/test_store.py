"""Tests for the PostgreSQL ledger store (dokimasia.store).

Every test class owns its own schema namespace `t_<uuid>`: setUpClass creates the namespace, and
the Store's connection is opened with `options=-c search_path=<schema>,public`, so the schema the
Store applies idempotently on open — and everything the tests write — stays inside it. Between
tests the namespace is truncated with RESTART IDENTITY, which gives each test a pristine,
sequence-reset ledger: the same guarantees the old suite derived from a fresh on-disk SQLite file.

Requires DOKIMASIA_DSN in the environment and a reachable PostgreSQL. Without the variable the
class raises SkipTest with the reason — loudly, never a silent pass.
"""
import json
import os
import pathlib
import tempfile
import time
import unittest
import uuid

import psycopg2
import psycopg2.extensions

from dokimasia.store import Store

LEDGER_TABLES = ("meta", "mail", "bills", "alerts", "correspondents", "escalations",
                 "reputation", "mailbox", "cursor", "msg", "msg_copy", "contact", "shape_seen",
                 "shape_vec", "shape_vec_pending", "dom", "rel_dev", "own_domain_floor")
LEDGER_TABLES += ("ledger_correspondents", "ledger_own_domain_floor", "ledger_reputation",
                  "payment_anchors", "payment_observations", "ledger_bills")


def scoped_dsn(schema: str) -> str:
    """The DSN with the test schema pinned as the first entry of search_path.

    SET search_path is a per-session thing, and the Store owns its sessions — so the setting must
    ride on the connection itself. libpq's `options` conninfo parameter does that; the `-c` needs
    the space form (`-c search_path=...`), the glued form is accepted but silently ignored.
    """
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"
    return psycopg2.extensions.make_dsn(**kw)


class StoreTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL store needs a DSN "
                                    "(source /etc/dokimasia/secrets/dokimasia.env and export "
                                    "DOKIMASIA_DSN='postgresql://…' to run these)")
        cls.dsn = os.environ["DOKIMASIA_DSN"]
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(cls.dsn)
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()

    @classmethod
    def tearDownClass(cls):
        """Drop this class's own t_<uuid> namespace (Fase A3): a run must leave no t_* debris.

        The pre-existing foreign schemas in `public` (t_idempotence_proof, fasea2_proof, …) are
        never touched — we only drop the schema this setUpClass created, best effort: a teardown
        network hiccup is debris, not a red suite.
        """
        schema = getattr(cls, "schema", None)
        if not schema or not os.environ.get("DOKIMASIA_DSN"):
            return
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass  # best effort, ignore errors — a leftover namespace is noise, not a failure

    def setUp(self):
        self.store = Store(scoped_dsn(self.schema))   # applies schema.sql into the namespace
        self.store.mailbox = "robin@example.com"
        self.store.apply_schema()                      # ... and no-ops on the second application
        cur = self.store.db.cursor()
        cur.execute(f"TRUNCATE {', '.join(LEDGER_TABLES)} RESTART IDENTITY CASCADE")
        cur.close()
        self.tmp = tempfile.TemporaryDirectory()
        self.jsonl = str(pathlib.Path(self.tmp.name) / "reputation.jsonl")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    # --- uid bookkeeping -------------------------------------------------
    def test_uidvalidity_change_resets_ledger(self):
        self.store.set_uidvalidity("INBOX", 111)
        self.assertTrue(self.store.is_new("INBOX", 5, "m1"))
        self.store.mark_seen("INBOX", 5, "m1", status="classified")
        self.assertFalse(self.store.is_new("INBOX", 5, "m1"))
        # Dovecot recreated the mailbox -> every stored UID is meaningless again
        self.store.set_uidvalidity("INBOX", 222)
        self.assertTrue(self.store.is_new("INBOX", 5, "m1"))

    def test_message_id_dedupes_across_uids(self):
        self.store.set_uidvalidity("INBOX", 1)
        self.store.mark_seen("INBOX", 5, "same@id", status="classified")
        self.assertFalse(self.store.is_new("INBOX", 9, "same@id"))

    def test_last_uid_never_goes_backwards(self):
        self.store.set_last_uid("INBOX", 10)
        self.store.set_last_uid("INBOX", 3)
        self.assertEqual(self.store.last_uid("INBOX"), 10)

    def test_bill_iban_change_is_detected(self):
        self.store.add_bill("m1", "Eneco", 14230, "EUR", "2026-11-15", "F1", "NL91ABNA0417164300", from_addr="billing@eneco.test")
        self.assertFalse(self.store.iban_changed("Eneco", "NL91ABNA0417164300", from_addr="billing@eneco.test"))
        self.assertTrue(self.store.iban_changed("Eneco", "NL02RABO0123456789", from_addr="billing@eneco.test"))

    def test_amount_outlier_needs_two_samples_and_a_wide_gap(self):
        for amount in (14000, 14230, 15000):
            self.store.add_bill("m", "Eneco", amount, "EUR", "", "", "", from_addr="billing@eneco.test")
        self.assertTrue(self.store.amount_is_outlier("Eneco", 89000, from_addr="billing@eneco.test"))
        self.assertFalse(self.store.amount_is_outlier("Eneco", 15000, from_addr="billing@eneco.test"))
        self.assertFalse(self.store.amount_is_outlier("Onbekend", 89000, from_addr="billing@eneco.test"))

    def test_correspondent_cache_roundtrip_and_staleness(self):
        self.assertIsNone(self.store.correspondent("x@y.z"))
        self.store.set_correspondent("x@y.z", sent_to=4, heard_from=9)
        self.assertEqual(self.store.correspondent("x@y.z"), {"sent_to": 4, "heard_from": 9})
        self.assertIsNone(self.store.correspondent("x@y.z", max_age_days=0))

    def test_alerts_are_drained_once(self):
        self.store.add_alert("review", "⚠️ test")
        self.assertEqual(len(self.store.pending_alerts()), 1)
        self.store.mark_alerts_printed([1])
        self.assertEqual(self.store.pending_alerts(), [])

    # --- thread memory (port of ThreadLookupTest in tests/test_thread.py) ----------------
    def record(self, uid, message_id, verdict, *, from_addr="contact@example.org",
               subject="VISASQ/COLEMAN | Invitation to Consult", first_seen=None):
        # ThreadLookupTest.setUp did this once per test; the ledger rows are mailbox-scoped,
        # so the tests that seed history need the UIDVALIDITY set first (SQLite's PK allowed a
        # NULL there, PostgreSQL does not — and the daemon always sets it before writing).
        self.store.set_uidvalidity("robin@example.com", 1)
        self.store.mark_seen("robin@example.com", uid, message_id, status="classified",
                             from_addr=from_addr, from_domain="example.org",
                             subject=subject, verdict=verdict, confidence=0.7)
        if first_seen is not None:
            cur = self.store.db.cursor()
            cur.execute("UPDATE mail SET first_seen=%s WHERE message_id=%s",
                        (first_seen, message_id))
            cur.close()

    def test_a_reply_is_recognised_by_its_references(self):
        self.record(1, "<first@example.org>", "review")
        self.assertEqual(self.store.thread_level(["<first@example.org>"], "", ""), 1)

    def test_an_unknown_thread_is_zero(self):
        self.assertEqual(self.store.thread_level(["<never@seen.com>"], "", ""), 0)

    def test_a_safe_ancestor_teachs_nothing(self):
        self.record(2, "<safe@x.com>", "safe", from_addr="other@x.com")
        self.assertEqual(self.store.thread_level(["<safe@x.com>"], "", ""), 0)

    def test_subject_and_sender_match_when_the_headers_are_missing(self):
        from dokimasia import features
        self.record(1, "<first@example.org>", "review")
        key = features.subject_key("RE: RE: VISASQ/COLEMAN | Invitation to Consult")
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=True), 1)
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=False), 0)

    def test_the_same_subject_from_another_sender_does_not_match(self):
        from dokimasia import features
        self.record(1, "<first@example.org>", "review")
        key = features.subject_key("VISASQ/COLEMAN | Invitation to Consult")
        self.assertEqual(self.store.thread_level([], key, "someone@else.com", is_reply=True), 0)

    def test_a_thread_older_than_the_window_is_ignored(self):
        self.record(3, "<old@x.com>", "phishing", first_seen=time.time() - 40 * 86400)
        self.assertEqual(self.store.thread_level(["<old@x.com>"], "", ""), 3,
                         "message-id matches are exact and unconditional")
        from dokimasia import features
        key = features.subject_key("VISASQ/COLEMAN | Invitation to Consult")
        old = time.time() - 40 * 86400
        cur = self.store.db.cursor()
        cur.execute("UPDATE mail SET first_seen=%s WHERE from_addr=%s",
                    (old, "contact@example.org"))
        cur.close()
        self.assertEqual(self.store.thread_level([], key, "contact@example.org", is_reply=True), 0,
                         "the subject fallback is time-bounded; a monthly invoice is not a thread")

    def test_the_strongest_verdict_wins(self):
        self.record(4, "<phish@x.com>", "phishing", from_addr="a@b.com")
        self.record(5, "<soft@x.com>", "review", from_addr="a@b.com")
        self.assertEqual(self.store.thread_level(["<phish@x.com>", "<soft@x.com>"], "", ""), 3)

    def test_a_mail_never_inherits_a_floor_from_itself(self):
        self.record(6, "<again@x.com>", "review", from_addr="again@x.com", subject="Resultaat")
        from dokimasia import features
        self.assertEqual(self.store.thread_level([], features.subject_key("Resultaat"),
                                                 "again@x.com", is_reply=True), 1,
                         "without the exclusion the duplicate matches itself")
        self.assertEqual(self.store.thread_level([], features.subject_key("Resultaat"),
                                                 "again@x.com",
                                                 exclude_message_id="<again@x.com>", is_reply=True), 0)
        self.assertEqual(self.store.thread_level(["<again@x.com>"], "", "",
                                                 exclude_message_id="<again@x.com>"), 0)

    def test_the_exclusion_does_not_blind_the_thread(self):
        self.record(1, "<first@example.org>", "review")
        self.assertTrue(self.store.thread_level(["<first@example.org>"], "", "",
                                                exclude_message_id="<reply@example.org>"))

    # --- dedupe across UIDs (port of JudgedStatusTest in tests/test_thread.py) -----------
    def test_unknown_message_id_is_none(self):
        self.assertIsNone(self.store.judged_status("<never@seen.com>"))
        self.assertIsNone(self.store.judged_status(""))

    def test_a_classified_mail_is_recognised_across_uids(self):
        self.store.set_uidvalidity("robin@example.com", 1)
        self.store.mark_seen("robin@example.com", 21, "<cbr@x.com>", status="classified",
                             verdict="review")
        self.store.mark_seen("robin@example.com", 22, "<cbr@x.com>", status="duplicate",
                             verdict="duplicate")
        self.assertEqual(self.store.judged_status("<cbr@x.com>"), "duplicate")

    def test_a_failed_judgement_is_retried(self):
        self.store.set_uidvalidity("robin@example.com", 1)
        self.store.mark_seen("robin@example.com", 30, "<flaky@x.com>", status="error",
                             error="ClassifierError")
        self.assertIsNone(self.store.judged_status("<flaky@x.com>"),
                          "an error row must not silence the retry")

    # --- tier 3 queue + reputation loop (port of ReputationLoopTest) ----------------------
    def _queue(self, campaign="abc123", message_id="<m1@test>"):
        return self.store.add_escalation(
            mailbox="robin@example.com", uidvalidity=1, uid=5, message_id=message_id,
            from_addr="a@b.c", from_domain="b.c", subject="s", category="recruiter",
            model_verdict="safe", confidence=0.74, model_reasons="r", campaign=campaign,
            campaign_label="roleword+name@gmail.com :: cio", trigger_reasons="t")

    def test_a_workers_verdict_marks_the_escalation_investigated(self):
        self._queue()
        self.assertEqual(len(self.store.pending_escalations()), 1)
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "dossier": "TEST/d.md", "campaign": "abc123", "sender": "a@b.c", "verdict": "scam",
                                 "stage": "1", "action": "do_not_reply",
                                 "dossier": "/d.md", "message_id": "<m1@test>"}) + "\n")
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        self.assertEqual(len(self.store.pending_escalations()), 0)
        rep = self.store.reputation_get("campaign", "abc123")
        self.assertIsNotNone(rep)
        self.assertEqual(rep["verdict"], "scam")
        self.assertEqual(rep["dossier"], "/d.md")
        self.assertIsNotNone(self.store.reputation_get("sender", "a@b.c"))

    def test_ingesting_twice_applies_a_line_once(self):
        self._queue()
        line = json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "dossier": "TEST/d.md", "campaign": "abc123", "sender": "a@b.c", "verdict": "genuine",
                           "dossier": "/d.md"}) + "\n"
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(line)
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 0)

    def test_a_half_written_line_waits_for_the_next_cycle(self):
        """The worker appends while we read; a torn line must not be applied or skipped."""
        self._queue()
        good = json.dumps({"mailbox": "robin@example.com", "message_id": "<m1@test>", "dossier": "TEST/d.md", "campaign": "abc123", "sender": "a@b.c", "verdict": "scam"}) + "\n"
        with open(self.jsonl, "w", encoding="utf-8") as fh:
            fh.write(good + good[:-2])
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 1)
        stage_rep = self.store.reputation_get("campaign", "abc123")
        self.assertIsNotNone(stage_rep)
        self.assertEqual(stage_rep["stage"], "")

        with open(self.jsonl, "a", encoding="utf-8") as fh:
            fh.write('}\n')
        self.assertEqual(self.store.ingest_reputation(self.jsonl), 0,
                         "completed duplicate conclusion cannot complete an incident twice")

    def test_the_rate_limit_counts_the_last_24_hours(self):
        for i in range(3):
            self._queue(campaign=f"c{i}", message_id=f"<m{i}@t>")
        self.assertEqual(self.store.escalations_queued_today(), 3)

    # --- the 2026-11-14 cache migration (port of CountFromTest's drop-once test) ----------
    def test_the_stale_cache_is_dropped_once(self):
        # A pre-fix database: no generation marker, a cache row carrying the self-count.
        first = self.store
        first._exec("INSERT INTO correspondents(addr,sent_to,heard_from,checked_at) VALUES(%s,0,1,%s)", ("old@example.nl", time.time())).close()
        cur = first.db.cursor()
        cur.execute("DELETE FROM meta WHERE k='cache_generation'")
        cur.close()

        second = Store(scoped_dsn(self.schema))
        second.mailbox = "robin@example.com"
        self.assertIsNone(second.correspondent("old@example.nl", max_age_days=30),
                          "a cache filled under the broken count must not survive")
        second.close()

        # A third open must NOT wipe the cache again — that would re-run an IMAP search on
        # every correspondent at every restart.
        third = Store(scoped_dsn(self.schema))
        third.mailbox = "robin@example.com"
        third.set_correspondent("new@example.nl", 0, 0)
        third.close()
        fourth = Store(scoped_dsn(self.schema))
        fourth.mailbox = "robin@example.com"
        self.assertIsNotNone(fourth.correspondent("new@example.nl", max_age_days=30))
        fourth.close()


class AlertMailboxScopeTest(unittest.TestCase):
    """One pg ledger, four mailboxes: an alert must never reach the wrong DM.

    This was live until 2026-11-16: `alerts` had no mailbox column and `pending_alerts`
    returned every unprinted row, so the first flush of the minute delivered every mailbox's
    alerts to whichever DM ran first.
    """

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set")
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
        admin.autocommit = True
        admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        admin.close()

    @classmethod
    def tearDownClass(cls):
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            admin.close()
        except Exception:
            pass

    def setUp(self):
        self.store = Store(scoped_dsn(self.schema))
        cur = self.store.db.cursor()
        cur.execute(f"TRUNCATE {', '.join(LEDGER_TABLES)} RESTART IDENTITY CASCADE")
        cur.close()
        self.store.mailbox = "child1@example.com"

    def tearDown(self):
        self.store.close()

    def test_add_alert_tags_the_store_mailbox(self):
        self.store.add_alert("review", "test-tag")
        row = self.store._one("SELECT mailbox FROM alerts WHERE text=%s", ("test-tag",))
        self.assertEqual(row["mailbox"], "child1@example.com")
        self.store._exec("DELETE FROM alerts WHERE text=%s", ("test-tag",))

    def test_pending_is_scoped_to_one_mailbox(self):
        self.store.add_alert("review", "van-child1")
        self.store.mailbox = "child2@example.com"
        self.store.add_alert("review", "van-child2")
        texts = [r["text"] for r in
                 self.store.pending_alerts(limit=50, mailbox="child1@example.com")]
        self.assertIn("van-child1", texts)
        self.assertNotIn("van-child2", texts)
        self.store.mailbox = "partner@example.com"
        partner = [r["text"] for r in
                   self.store.pending_alerts(limit=50, mailbox="partner@example.com")]
        self.assertNotIn("van-child1", partner)
        self.assertNotIn("van-child2", partner)
        self.store._exec("DELETE FROM alerts WHERE text IN ('van-child1','van-child2')")

    def test_empty_mailbox_keeps_the_old_unscoped_behaviour(self):
        self.store.add_alert("review", "zonder-scope")
        self.assertIn("zonder-scope",
                      [r["text"] for r in self.store.pending_alerts(limit=50, mailbox="")])
        self.store._exec("DELETE FROM alerts WHERE text='zonder-scope'")


if __name__ == "__main__":
    unittest.main()
