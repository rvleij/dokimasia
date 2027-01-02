"""Fase D1: the relation-baseline lookup — semantics, failure modes, one round trip.

The PostgreSQL tests live in their own `t_<uuid>` schema (the store-port pattern) and
skip loudly when DOKIMASIA_DSN is absent. The pure tests (harvest parity, live shape,
failure contract) always run — the daemon must degrade correctly with no database.
"""
import datetime
import json
import logging
import os
import pathlib
import sys
import unittest
import uuid
from unittest import mock

import psycopg2
import psycopg2.extensions

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from dokimasia import baseline as B                      # noqa: E402
from dokimasia import features as F                     # noqa: E402

FIX = pathlib.Path(__file__).parent / "fixtures"


def dsn_with_options(options: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    return psycopg2.extensions.make_dsn(**kw, options=options)


class HarvestParityTest(unittest.TestCase):
    """The daemon-side copies must be the harvest's own, letter for letter."""

    def test_mid_hash_matches_the_harvest(self):
        from baseline_harvest import mid_hash
        for mid in ("<abc@x>", "", "no ascii é", "<VS-2026-114.1833@vliegservice-flevo.nl>"):
            self.assertEqual(B.mid_hash(mid), mid_hash(mid))

    def test_subject_key_matches_the_harvest(self):
        from baseline_harvest import normalise_subject_key
        subjects = ("RE: RE: Factuur - 123", "Betaalverzoek factuur VS-2026-114",
                    "счёт за ноябрь", "", "Ouderlinges 12  nov 2026",
                    "TR: Rép: un deux trois quatre cinq six", "Réf: avis d’imposition")
        for s in subjects:
            self.assertEqual(B.normalise_subject_key(s), normalise_subject_key(s))

    def test_live_shape_is_the_harvests_predicate_set(self):
        """The header predicates must be the harvest's, or shapes stop being comparable."""
        raw = (FIX / "supplier_new_iban.eml").read_bytes()
        msg = F.parse_message(raw)
        shape, intent = B.live_shape(msg, "facturatie@vliegservice-flevo.nl",
                                     "vliegservice-flevo.nl")
        self.assertEqual(intent, "payment_request")
        self.assertEqual(shape, "payment_request|a0l0|txt|in")

    def test_live_shape_is_none_when_no_rule_decides(self):
        import email
        raw = (b"From: A <a@example.org>\nSubject: iets vage zonder signaalwoorden\n"
               b"Content-Type: text/plain\n\nbody\n")
        shape, intent = B.live_shape(email.message_from_bytes(raw), "a@example.org",
                                     "example.org")
        self.assertIsNone(shape)
        self.assertIsNone(intent)

    def test_live_shape_sees_an_attachment_like_the_harvest(self):
        import email
        raw = (b"From: A <a@example.org>\nSubject: Factuur 12\n"
               b"Content-Type: multipart/mixed; boundary=b\n\n--b\n"
               b"Content-Type: text/plain\n\nx\n--b--\n")
        shape, intent = B.live_shape(email.message_from_bytes(raw), "a@example.org",
                                     "example.org")
        self.assertEqual(intent, "invoice")
        self.assertEqual(shape, "invoice|a1l0|att|in")


class FailureContractTest(unittest.TestCase):
    """No DSN, connection error, empty result: None, one log line, never an exception."""

    def setUp(self):
        self.records: list[logging.LogRecord] = []
        handler = logging.Handler()
        handler.emit = lambda record: self.records.append(record)   # type: ignore[method-assign]
        self.logger = B.log
        self.logger.addHandler(handler)
        self.logger.setLevel(logging.WARNING)

    def tearDown(self):
        self.logger.handlers = [h for h in self.logger.handlers
                                if not isinstance(h, logging.Handler) or h is not self]

    def test_no_dsn_returns_none_and_logs_once(self):
        bl = B.Baseline(None)
        self.assertIsNone(bl.lookup("robin@example.com", "x@y.z"))
        self.assertIsNone(bl.lookup("robin@example.com", "x@y.z"))
        self.assertIsNone(bl.lookup("robin@example.com", "other@a.b"))
        self.assertEqual(len(self.records), 1, "the absence is logged ONCE, not per mail")

    def test_connection_error_returns_none_and_logs_once(self):
        bl = B.Baseline("postgresql://nobody@127.0.0.1:1/nonexistent?connect_timeout=2")
        self.assertIsNone(bl.lookup("robin@example.com", "x@y.z"))
        self.assertIsNone(bl.lookup("robin@example.com", "x@y.z"))
        self.assertEqual(len(self.records), 1)

    def test_the_dsn_never_reaches_a_log_record(self):
        secret = "postgresql://user:supersecret@127.0.0.1:1/db?connect_timeout=2"
        bl = B.Baseline(secret)
        self.assertIsNone(bl.lookup("robin@example.com", "x@y.z"))
        self.assertTrue(self.records)
        self.assertNotIn("supersecret", self.records[0].getMessage())


class _SchemaTestCase(unittest.TestCase):
    """One private t_<uuid> schema per class, seeded through the real harvest writer.

    The base class itself carries no tests; the name guard keeps unittest from
    creating (and dropping) a schema for it.
    """

    @classmethod
    def setUpClass(cls):
        if cls.__name__ == "_SchemaTestCase":
            return
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the baseline lookup needs a DSN")
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        cls.dsn = dsn_with_options(f"-c search_path={cls.schema},public")
        # CREATE SCHEMA FIRST, then the writer: schema.sql lands in the FIRST EXISTING
        # schema of the search_path, so a namespace that does not exist yet silently
        # falls back to public (measured: a missing CREATE turned one run into 12 new
        # baseline objects in public — the exact debris this suite must never make).
        kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
        admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
        admin.autocommit = True
        admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        admin.close()
        from baseline_harvest import BaselineWriter
        cls.writer = BaselineWriter(cls.dsn, schema=cls.schema)
        cls.writer.db.commit()

    @classmethod
    def tearDownClass(cls):
        if cls.__name__ == "_SchemaTestCase":
            return
        try:
            cls.writer.db.close()
        finally:
            kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
            admin = psycopg2.connect(psycopg2.extensions.make_dsn(**kw))
            admin.autocommit = True
            admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            admin.close()

    @classmethod
    def _truncate(cls):
        # A failed seed leaves the writer in an aborted transaction; clear it before
        # truncating or every later test inherits the poison (the lesson-21 lock rule,
        # one layer up: a reader that errored must not block the next test).
        cls.writer.db.rollback()
        cur = cls.writer.db.cursor()
        cur.execute(
            f"TRUNCATE {cls.schema}.contact, {cls.schema}.shape_seen, {cls.schema}.rel_dev, "
            f"{cls.schema}.dom, {cls.schema}.shape_vec, {cls.schema}.shape_vec_pending, "
            f"{cls.schema}.msg_copy, {cls.schema}.msg_recip, {cls.schema}.msg, "
            f"{cls.schema}.cursor CASCADE")
        cls.writer.db.commit()

    def setUp(self):
        type(self)._truncate()
        self.bl = B.Baseline(self.dsn, schema=self.schema)

    def tearDown(self):
        self.bl.close()

    def seed_contact(self, addr, *, mailbox="robin@example.com", kind="leverancier",
                     in_n=40, out_n=0, in_junk=0, in_trash=0, reply_rate=None,
                     reply_latency=None, initiations=0, first_seen="2025-11-17",
                     last_seen=None, dom=None):
        cur = self.writer.db.cursor()
        cur.execute(
            f"INSERT INTO {self.schema}.contact (mailbox, addr, dom, kind, kind_source, "
            f"first_seen, last_seen, in_n, out_n, in_junk, in_trash, reply_rate, "
            f"reply_latency_h, initiations) VALUES (%s,%s,%s,%s,'rule:test',%s,%s,%s,%s,%s,"
            f"%s,%s,%s,%s)",
            (mailbox, addr, dom, kind, first_seen, last_seen, in_n, out_n, in_junk,
             in_trash, reply_rate, reply_latency, initiations))
        self.writer.db.commit()

    def seed_shapes(self, addr, shapes, *, mailbox="robin@example.com"):
        cur = self.writer.db.cursor()
        for shape, n in shapes:
            cur.execute(f"INSERT INTO {self.schema}.shape_seen (mailbox, addr, shape, "
                        f"first_at, last_at, n) VALUES (%s,%s,%s,now(),now(),%s)",
                        (mailbox, addr, shape, n))
        self.writer.db.commit()

    def seed_dev(self, addr, kind, at, detail, *, mailbox="robin@example.com"):
        cur = self.writer.db.cursor()
        cur.execute(f"INSERT INTO {self.schema}.rel_dev (mailbox, addr, kind, at, detail) "
                    f"VALUES (%s,%s,%s,%s,%s)", (mailbox, addr, kind, at, detail))
        self.writer.db.commit()

    def seed_vec(self, addr, mid, vec, *, mailbox="robin@example.com"):
        cur = self.writer.db.cursor()
        lit = "[" + ",".join(f"{v:.6f}" for v in vec) + "]"
        cur.execute(f"INSERT INTO {self.schema}.shape_vec (mailbox, addr, mid, vec) "
                    f"VALUES (%s,%s,%s,%s::vector)", (mailbox, addr, mid, lit))
        self.writer.db.commit()

    def seed_mail(self, addr, mid, sent_at, *, mailbox="robin@example.com",
                  folder_class="inbox", intent=None, recipients=()):
        """One message with one copy in `folder_class`, optional recipient rows (outbound)."""
        cur = self.writer.db.cursor()
        cur.execute(
            f"INSERT INTO {self.schema}.msg (mid, sent_at, from_addr, from_dom, intent, "
            f"direction) VALUES (%s,%s,%s,%s,%s,%s)",
            (mid, sent_at, addr, addr.rpartition("@")[2], intent,
             "o" if folder_class in ("sent", "draft") else "i"))
        cur.execute(
            f"INSERT INTO {self.schema}.msg_copy (mailbox, folder, uid, uidvalidity, mid, "
            f"folder_class, direction) VALUES (%s,%s,%s,1,%s,%s,%s)",
            (mailbox, folder_class, abs(hash((mid, folder_class))) % 100000, mid,
             folder_class, "o" if folder_class in ("sent", "draft") else "i"))
        for rcpt in recipients:
            cur.execute(f"INSERT INTO {self.schema}.msg_recip (mailbox, mid, addr, kind) "
                        f"VALUES (%s,%s,%s,'to') ON CONFLICT DO NOTHING", (mailbox, mid, rcpt))
        self.writer.db.commit()


SUPPLIER = "facturatie@vliegservice-flevo.nl"
INVOICE_SHAPE = ("factuur|a1l0|att|in", 38)
TEXT_INVOICE_SHAPE = ("factuur|a0l0|txt|in", 2)


class LookupTest(_SchemaTestCase):
    """The one dict: every key the phases consume, from one statement."""

    def test_returns_every_required_key(self):
        self.seed_contact(SUPPLIER, in_n=40, out_n=0, reply_rate=0.0,
                           dom="vliegservice-flevo.nl")
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "vliegservice-flevo.nl")
        for key in ("kind", "in_n", "out_n", "replied", "reply_rate", "reply_latency_h",
                    "initiations", "first_seen", "last_seen", "days_since", "dormant",
                    "shapes_top", "dev_kinds", "twin"):
            self.assertIn(key, rel)
        self.assertEqual((rel["in_n"], rel["out_n"]), (40, 0))
        self.assertEqual(rel["kind"], "leverancier")
        self.assertFalse(rel["dormant"])
        self.assertEqual(rel["shapes_top"], [])
        self.assertEqual(rel["dev_kinds"], [])

    def test_unknown_sender_is_none(self):
        self.assertIsNone(self.bl.lookup("robin@example.com", "onbekend@nergens.example"))

    def test_replied_follows_rel_effective_not_the_raw_column(self):
        """`replied` is the view's out_n>0 — the folder policy, never a stale column."""
        self.seed_contact(SUPPLIER, in_n=2, out_n=5)
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "")
        self.assertTrue(rel["replied"])

    def test_junk_only_sender_measures_as_a_stranger(self):
        self.seed_contact("spam@junkmail.example", in_n=0, out_n=0, in_junk=40)
        rel = self.bl.lookup("robin@example.com", "spam@junkmail.example", "")
        self.assertEqual((rel["in_n"], rel["out_n"]), (0, 0),
                         "junk copies are behaviour, never a relation")

    def test_dormant_is_measured_in_days(self):
        self.seed_contact(SUPPLIER, in_n=3, last_seen="2026-04-01")
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "")
        self.assertGreater(rel["days_since"], 180)
        self.assertTrue(rel["dormant"])

    def test_shapes_top_three_by_n(self):
        self.seed_contact(SUPPLIER, in_n=40)
        self.seed_shapes(SUPPLIER, [INVOICE_SHAPE, TEXT_INVOICE_SHAPE,
                                    ("melding/notificatie|a0l0|txt|in", 7),
                                    ("persoonlijk|a0l0|txt|rp", 60)])
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "")
        self.assertEqual([s for s, _ in rel["shapes_top"]],
                         ["persoonlijk|a0l0|txt|rp", INVOICE_SHAPE[0],
                          "melding/notificatie|a0l0|txt|in"])

    def test_live_shape_newness_derives_the_deviation(self):
        self.seed_contact(SUPPLIER, in_n=40)
        self.seed_shapes(SUPPLIER, [INVOICE_SHAPE, TEXT_INVOICE_SHAPE])
        new = self.bl.lookup("robin@example.com", SUPPLIER, "",
                             shape="betaalverzoek|a0l0|txt|in", intent="betaalverzoek")
        self.assertEqual(new["dev_kinds"], ["intentie_verschuiving", "nieuwe_vorm"])
        same = self.bl.lookup("robin@example.com", SUPPLIER, "",
                              shape=INVOICE_SHAPE[0], intent="factuur")
        self.assertEqual(same["dev_kinds"], [])

    def test_an_empty_shape_memory_derives_nothing(self):
        """A contact row with zero labelled shapes proves nothing about newness.

        The derivation needs a memory to differ from: with n_shapes = 0 the lookup
        cannot say 'first time this shape' — no shape was ever recorded.
        """
        self.seed_contact(SUPPLIER, in_n=40)
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "",
                             shape="betaalverzoek|a0l0|txt|in", intent="betaalverzoek")
        self.assertEqual(rel["dev_kinds"], [])
        self.assertEqual(rel["n_shapes"], 0)

    def test_mid_filters_the_dev_rows_to_this_message(self):
        self.seed_contact(SUPPLIER, in_n=40)
        self.seed_dev(SUPPLIER, "nieuwe_vorm", "2026-06-01",
                      "mid=abc123 shape=x prev=['y']")
        self.seed_dev(SUPPLIER, "eerste_contact", "2025-11-17", "mid=old shape=")
        with_mid = self.bl.lookup("robin@example.com", SUPPLIER, "", mid="abc123")
        self.assertEqual(with_mid["dev_kinds"], ["nieuwe_vorm"])
        without_mid = self.bl.lookup("robin@example.com", SUPPLIER, "")
        self.assertEqual(without_mid["dev_kinds"], ["eerste_contact", "nieuwe_vorm"])

    def test_a_new_mails_mid_derives_only_live_deviations(self):
        """The daemon's normal case: the mail is not in the baseline yet."""
        self.seed_contact(SUPPLIER, in_n=40)
        self.seed_shapes(SUPPLIER, [INVOICE_SHAPE])
        self.seed_dev(SUPPLIER, "antwoordpatroon_gebroken", "2026-05-01", "mid=zzz pattern=x")
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "",
                             mid=B.mid_hash("<brand-new-mail@x>"),
                             shape="betaalverzoek|a0l0|txt|in", intent="betaalverzoek")
        self.assertEqual(rel["dev_kinds"], ["intentie_verschuiving", "nieuwe_vorm"],
                         "no historical row names a brand-new mid; only the live check speaks")

    def test_twin_only_when_the_mails_own_vector_exists(self):
        self.seed_contact(SUPPLIER, in_n=40)
        unit = [1.0] + [0.0] * 1023
        near = [0.9] + [0.1] + [0.0] * 1022
        self.seed_vec(SUPPLIER, "mid0001", unit)
        self.seed_vec("someone@else.example", "mid0002", near)
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "", mid="mid0001")
        self.assertIsNotNone(rel["twin"])
        self.assertEqual(rel["twin"]["addr"], "someone@else.example")
        self.assertGreater(rel["twin"]["cosine"], 0.99)
        rel2 = self.bl.lookup("robin@example.com", SUPPLIER, "", mid="no-vector-mid")
        self.assertIsNone(rel2["twin"], "no embedding call ever happens inside a lookup")

    def test_the_connection_is_read_only(self):
        self.bl._db = self.bl._connect()
        with self.assertRaises(psycopg2.Error):
            self.bl._db.cursor().execute(
                f"INSERT INTO {self.schema}.contact (mailbox, addr, kind, kind_source) "
                f"VALUES ('x','y','z','w')")

    def test_one_sql_round_trip_per_lookup(self):
        """The lookup is ONE statement: one execute, one connection, nothing else.

        Instrumented via a RealDictCursor subclass: psycopg2's C-level connections
        reject attribute monkey-patching (AttributeError), but the cursor factory is
        resolved from `psycopg2.extras` at call time — the sanctioned subclassing route.
        """
        self.seed_contact(SUPPLIER, in_n=40)
        self.seed_shapes(SUPPLIER, [INVOICE_SHAPE])
        seen: list[str] = []

        class CountingCursor(psycopg2.extras.RealDictCursor):
            def execute(self, *a, **k):
                seen.append(str(a[0]) if a else str(k))
                return super().execute(*a, **k)

        bl = B.Baseline(self.dsn, schema=self.schema)
        with mock.patch.object(B.psycopg2.extras, "RealDictCursor", CountingCursor):
            rel = bl.lookup("robin@example.com", SUPPLIER, "",
                            shape="betaalverzoek|a0l0|txt|in", intent="betaalverzoek",
                            mid=B.mid_hash("<fresh@x>"))
        bl.close()
        self.assertIsNotNone(rel)
        self.assertEqual(len(seen), 1, f"one statement per lookup, saw {len(seen)}: {seen}")
        self.assertNotIn(";", seen[0].strip()[:-1], "a single statement has no inner ';'")

    def test_lookups_survive_a_connection_drop(self):
        self.seed_contact(SUPPLIER, in_n=40)
        self.assertIsNotNone(self.bl.lookup("robin@example.com", SUPPLIER, ""))
        self.bl._db.close()                       # simulate the server going away
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "")   # reconnects and answers
        self.assertIsNotNone(rel)
        self.assertEqual(rel["in_n"], 40)


class RecentMailTest(_SchemaTestCase):
    """Fase D2: the dossier fields — behaviour counters and the newest mail per direction."""

    def test_behaviour_counters_come_off_the_contact_row(self):
        self.seed_contact(SUPPLIER, in_n=40, in_junk=5, in_trash=7, initiations=3)
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "vliegservice-flevo.nl")
        self.assertEqual((rel["in_junk"], rel["in_trash"], rel["initiations"]), (5, 7, 3))

    def test_recent_directions_come_from_the_genuine_copy(self):
        """Junk never dates a relation: a later junk copy must not become `last_in`."""
        self.seed_contact(SUPPLIER, in_n=2, out_n=1)
        self.seed_mail(SUPPLIER, "m-genuine", datetime.datetime(2026, 11, 14, 9, 0),
                       folder_class="archive", intent="factuur")
        self.seed_mail(SUPPLIER, "m-junk", datetime.datetime(2026, 11, 20, 9, 0),
                       folder_class="junk", intent="reclame")
        self.seed_mail("robin@example.com", "m-reply", datetime.datetime(2026, 11, 10, 9, 0),
                       folder_class="sent", intent="persoonlijk", recipients=(SUPPLIER,))
        bl = B.Baseline(self.dsn, schema=self.schema, with_recent=True)
        try:
            rel = bl.lookup("robin@example.com", SUPPLIER, "vliegservice-flevo.nl")
        finally:
            bl.close()
        self.assertEqual(rel["last_in"],
                         {"at": datetime.date(2026, 11, 14), "intent": "factuur"})
        self.assertEqual(rel["last_out"],
                         {"at": datetime.date(2026, 11, 10), "intent": "persoonlijk"})

    def test_the_daemons_default_lookup_carries_no_recent_mail(self):
        """The per-mail path stays the cheap D1 statement: no msg/msg_copy scans, no keys."""
        self.seed_contact(SUPPLIER, in_n=2)
        self.seed_mail(SUPPLIER, "m-genuine", datetime.datetime(2026, 11, 14, 9, 0),
                       folder_class="inbox", intent="factuur")
        rel = self.bl.lookup("robin@example.com", SUPPLIER, "")
        self.assertIsNone(rel["last_in"])
        self.assertIsNone(rel["last_out"])
        self.assertNotIn("msg_copy", B._lookup_sql("dokimasia"))
        self.assertIn("msg_copy", B._lookup_sql("dokimasia", with_recent=True))


class DsnResolutionTest(unittest.TestCase):
    """`resolve_dsn`: where a caller WITHOUT an injected environment finds the database.

    The cron worker is spawned with only the IMAP key in its environment, so the DSN has to
    come from the files the deployment already uses — and must stay silent (no value ever
    printed) while degrading to None when nothing is configured.
    """

    def setUp(self):
        import tempfile
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = pathlib.Path(self.tmp.name)
        self.dotenv = root / "dotenv"
        self.secrets = root / "secrets.env"
        self.dotenv.write_text("DOKIMASIA_ROBIN_KEY=irrelevant\n", encoding="utf-8")
        self.secrets.write_text(
            "DOKIMASIA_ROBIN_KEY=irrelevant\nPGHOST=dokimasia-postgres\nPGPORT=5432\n"
            "PGDATABASE=dokimasia\nPGUSER=dokimasia\n"
            "PGPASSWORD=s3cret pw\n", encoding="utf-8")

    def resolve(self, env=None, secrets=None):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("DOKIMASIA_DSN", None)
            os.environ.update(env or {})
            return B.resolve_dsn(dotenv=str(self.dotenv),
                                 secrets_env=str(secrets or self.secrets))

    def test_the_environment_wins(self):
        dsn = self.resolve({"DOKIMASIA_DSN": "postgresql://env/db"})
        self.assertEqual(dsn, "postgresql://env/db")

    def test_the_dotenv_is_second(self):
        self.dotenv.write_text("DOKIMASIA_DSN=postgresql://dotenv/db\n", encoding="utf-8")
        self.assertEqual(self.resolve(), "postgresql://dotenv/db")

    def test_the_pg_keys_are_assembled_the_documented_way(self):
        dsn = self.resolve()
        self.assertIsNotNone(dsn)
        self.assertTrue(dsn.startswith("postgresql://dokimasia:"), dsn.split("@")[-1])
        self.assertIn("@127.0.0.1:5433/dokimasia", dsn)
        self.assertIn("s3cret%20pw", dsn, "a password with a space must be quoted")

    def test_a_compose_service_name_maps_to_the_published_loopback(self):
        """The PG* file names `dokimasia-postgres:5432`; the host only reaches 127.0.0.1:5433."""
        self.secrets.write_text(
            "PGHOST=dokimasia-postgres\nPGPORT=5432\nPGDATABASE=dokimasia\n"
            "PGUSER=dokimasia\nPGPASSWORD=pw\n", encoding="utf-8")
        self.assertIn("@127.0.0.1:5433/dokimasia", self.resolve())

    def test_an_address_is_taken_as_written(self):
        self.secrets.write_text(
            "PGHOST=10.0.0.5\nPGPORT=6000\nPGDATABASE=dokimasia\nPGUSER=dokimasia\n"
            "PGPASSWORD=pw\n", encoding="utf-8")
        self.assertIn("@10.0.0.5:6000/dokimasia", self.resolve())

    def test_nothing_configured_is_none(self):
        self.dotenv.write_text("", encoding="utf-8")
        self.secrets.write_text("DOKIMASIA_ROBIN_KEY=irrelevant\n", encoding="utf-8")
        self.assertIsNone(self.resolve())

    def test_a_missing_secrets_file_is_none(self):
        self.dotenv.write_text("", encoding="utf-8")
        self.assertIsNone(self.resolve(secrets=self.dotenv.parent / "absent"))

    def test_the_resolved_dsn_is_never_logged(self):
        with self.assertNoLogs("dokimasia.baseline", level="DEBUG"):
            dsn = self.resolve()
        self.assertIn("s3cret", dsn)          # it exists, it is just never logged by resolving


if __name__ == "__main__":
    unittest.main()
