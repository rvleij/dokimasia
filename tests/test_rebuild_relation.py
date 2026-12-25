"""Fase C2 tests: reply stats, shape memory and evidence-backed deviations.

The pure class drives scripts/rebuild_relation.derive_relation() on hand-built event
streams (no DB); the DB-backed class seeds msg/msg_copy/msg_recip/contact directly into a
per-class t_<uuid> schema (suite convention) and runs the real script — including
--dry-run, idempotency, C1-kind preservation and the legacy (addr)-key rekey the live
pre-C2 schema needs.
"""
import contextlib
import datetime as dt
import importlib.util
import io
import os
import pathlib
import unittest
import uuid
from unittest import mock

import psycopg2
import psycopg2.extensions

_HERE = pathlib.Path(__file__).resolve().parent
_RR_PATH = _HERE.parent / "scripts" / "rebuild_relation.py"
_SPEC = importlib.util.spec_from_file_location("rebuild_relation", _RR_PATH)
RR = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(RR)

UTC = dt.timezone.utc


def T(days: float, hours: float = 0.0) -> dt.datetime:
    return dt.datetime(2026, 1, 5, 0, 0, tzinfo=UTC) + dt.timedelta(days=days, hours=hours)


def ev(mailbox, addr, mid, sent_at, shape, intent, thread, folder_class="inbox"):
    return {"mailbox": mailbox, "addr": addr, "mid": mid, "sent_at": sent_at,
            "shape": shape, "intent": intent, "thread": thread, "folder_class": folder_class}


def op(mailbox, addr, mid, thread, sent_at):
    return {"mailbox": mailbox, "addr": addr, "mid": mid, "thread": thread,
            "sent_at": sent_at}


def fm(mailbox, thread, mid, only_outb):
    return {"key": (mailbox, thread), "mailbox": mailbox, "thread": thread,
            "mid": mid, "only_outb": only_outb}


def scoped_dsn(schema: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"      # space form; glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class DerivationTest(unittest.TestCase):
    """The derivation rules, proven on hand-built streams without any database."""

    M1, T1 = "robin@t.example", "partner@t.example"

    def reply_stream(self):
        # tA: inbound -> reply 12h later -> another inbound copy after the reply
        # tB: inbound, no reply
        # tC: owner initiates (outbound c1), contact answers (c2), owner replies (c3)
        # tD: owner outbound only (the contact never appears inbound) -> initiation too
        events = [
            ev(self.M1, self.T1, "a1", T(0, 10), "sh1", "persoonlijk", "tA"),
            ev(self.M1, self.T1, "a3", T(0, 23), "sh1", "persoonlijk", "tA"),
            ev(self.M1, self.T1, "b1", T(2, 9), "sh2", "melding/notificatie", "tB"),
            ev(self.M1, self.T1, "c2", T(90, 12), "sh1", "afspraak", "tC"),
        ]
        outpairs = [
            op(self.M1, self.T1, "a2", "tA", T(0, 22)),
            op(self.M1, self.T1, "c1", "tC", T(90, 10)),
            op(self.M1, self.T1, "c3", "tC", T(90, 14)),
            op(self.M1, self.T1, "d1", "tD", T(100, 10)),
        ]
        firstmids = [
            fm(self.M1, "tA", "a1", False),
            fm(self.M1, "tB", "b1", False),
            fm(self.M1, "tC", "c1", True),      # only a sent/draft copy: owner initiated
            fm(self.M1, "tD", "d1", True),
        ]
        return events, outpairs, firstmids

    def test_reply_rate_latency_and_initiations(self):
        stats, _shapes, _devs = RR.derive_relation(*self.reply_stream())
        s = stats[(self.M1, self.T1)]
        self.assertEqual(s["in_threads"], 3)                    # tA, tB, tC
        self.assertEqual(s["replied"], 2)                       # tA, tC
        self.assertAlmostEqual(s["reply_rate"], 2 / 3)
        self.assertAlmostEqual(s["reply_latency_h"], 7.0)       # median of [12h, 2h]
        self.assertEqual(s["initiations"], 2)                   # tC, tD

    def test_client_duplicated_outbound_mid_never_credits_a_reply(self):
        # the client-duplicate rule (lesson 19c, one rule in two places): mid x1 sits in
        # INBOX (genuine) AND in Sent of the same mailbox; its outpair is suppressed at
        # load time, so it can neither make tE an initiation for T1 nor a reply
        events = [ev(self.M1, self.T1, "a1", T(0, 10), "sh1", "persoonlijk", "tA"),
                  ev(self.M1, "robin@t.example", "x1", T(1, 10), "sh9", "persoonlijk", "tE")]
        outpairs = []                                           # (m1, T1, x1) suppressed
        firstmids = [fm(self.M1, "tA", "a1", False), fm(self.M1, "tE", "x1", False)]
        stats, shapes, devs = RR.derive_relation(events, outpairs, firstmids)
        s = stats[(self.M1, self.T1)]
        self.assertEqual((s["in_threads"], s["replied"]), (1, 0))
        self.assertEqual(s["reply_rate"], 0.0)   # 1 inbound thread, 0 replies
        self.assertEqual(s["initiations"], 0)    # tE's x1 is not an outbound first mid
        self.assertEqual([d["kind"] for d in devs if d["addr"] == self.T1],
                         ["eerste_contact"])     # only the first sighting

    def test_out_only_contact_gets_initiations_but_no_reply_rate(self):
        events = []
        outpairs = [op(self.M1, "verzend@cbr.example", "v1", "tv", T(5, 9)),
                    op(self.M1, "verzend@cbr.example", "v2", "tv", T(6, 9))]
        firstmids = [fm(self.M1, "tv", "v1", True)]
        stats, shape_rows, devs = RR.derive_relation(events, outpairs, firstmids)
        s = stats[(self.M1, "verzend@cbr.example")]
        self.assertEqual(s["in_threads"], 0)
        self.assertIsNone(s.get("reply_rate"), "no inbound threads -> NULL, never 0.0")
        self.assertEqual(s["initiations"], 1)
        self.assertEqual(shape_rows, {})                        # no genuine copy, no memory
        self.assertEqual(devs, [])

    def test_evidence_buckets_cannot_drift_from_the_policy(self):
        # junk/trash never reach the derivation: the module constants must name exactly
        # the rel_effective evidence buckets so derivation and view cannot drift apart
        self.assertEqual(RR.IN_BUCKETS, ("inbox", "archive", "other"))
        self.assertEqual(RR.OUT_CLASSES, ("sent", "draft"))

    def test_eerste_contact_fires_once(self):
        events, outpairs, _fm = self.reply_stream()
        _stats, _shapes, devs = RR.derive_relation(events, outpairs, [])
        erste = [d for d in devs if d["kind"] == "eerste_contact"]
        self.assertEqual(len(erste), 1)
        self.assertEqual(erste[0]["at"], T(0, 10))
        self.assertIn("mid=a1", erste[0]["detail"])
        self.assertIn("prev=geen_eerdere_kopie", erste[0]["detail"])

    def test_nieuwe_vorm_skips_the_first_copy_and_repeats(self):
        events = [
            ev(self.M1, "a@t", "e1", T(0), "sX", "nieuwsbrief/marketing", "w1"),
            ev(self.M1, "a@t", "e2", T(1), "sX", "nieuwsbrief/marketing", "w1"),
            ev(self.M1, "a@t", "e3", T(2), "sY", "nieuwsbrief/marketing", "w1"),
            ev(self.M1, "a@t", "e4", T(3), "sY", "nieuwsbrief/marketing", "w1"),
        ]
        _st, shapes, devs = RR.derive_relation(events, [], [])
        neue = [d for d in devs if d["kind"] == "nieuwe_vorm"]
        # the first copy introduces the baseline (erste_contact covers it); from the
        # second copy on, every never-seen shape fires exactly once, no row for repeats
        self.assertEqual([(d["at"], d["detail"]) for d in neue],
                         [(T(2), "mid=e3 shape=sY prev=['sX']")])
        self.assertEqual(len(shapes), 2)                        # sX, sY
        self.assertEqual(shapes[(self.M1, "a@t", "sY")],
                         {"first_at": T(2), "last_at": T(3), "n": 2})

    def test_slapend_fires_only_over_the_180_day_line(self):
        events = [
            ev(self.M1, "a@t", "e1", T(0), "sX", "persoonlijk", "w1"),
            ev(self.M1, "a@t", "e2", T(180), "sX", "persoonlijk", "w1"),      # exactly 180: no
            ev(self.M1, "a@t", "e3", T(360, 1), "sX", "persoonlijk", "w1"),   # 180d+1h: fire
        ]
        _st, _shapes, devs = RR.derive_relation(events, [], [])
        slapend = [d for d in devs if d["kind"] == "slapend"]
        self.assertEqual(len(slapend), 1)
        self.assertEqual(slapend[0]["at"], T(360, 1))
        self.assertIn("gap_d=180", slapend[0]["detail"])
        self.assertIn("prev_at=" + RR.iso(T(180)), slapend[0]["detail"])

    def test_intentie_verschuiving_fires_once_per_new_intent(self):
        events = [
            ev(self.M1, "a@t", "e1", T(0), "sX", "factuur", "w1"),
            ev(self.M1, "a@t", "e2", T(1), "sX", "factuur", "w1"),
            ev(self.M1, "a@t", "e3", T(2), "sX", "afspraak", "w1"),
            ev(self.M1, "a@t", "e4", T(3), "sX", "afspraak", "w1"),
        ]
        _st, _shapes, devs = RR.derive_relation(events, [], [])
        shift = [d for d in devs if d["kind"] == "intentie_verschuiving"]
        self.assertEqual([(d["at"], d["detail"]) for d in shift],
                         [(T(2), "mid=e3 intent=afspraak prev=['factuur']")])

    def test_antwoordpatroon_gebroken_both_directions(self):
        # T6: three replied threads, then an unanswered one -> one negative break.
        # T7: two unanswered threads, then a reply -> one positive break.
        # T9: replied, unanswered (break), unanswered (no fire), replied (no fire).
        events, outpairs = [], []
        for n, (t_in, out_at) in enumerate(((0, 3), (10, 13), (20, 23))):
            events.append(ev(self.M1, "t6@t", f"t6-{n+1}", T(t_in), "sX",
                             "persoonlijk", f"th{n}"))
            outpairs.append(op(self.M1, "t6@t", f"r-t6-{n+1}", f"th{n}", T(out_at)))
        events.append(ev(self.M1, "t6@t", "t6-4", T(30), "sX", "persoonlijk", "th3"))
        for n, t_in in enumerate((0, 10)):
            events.append(ev(self.M1, "t7@t", f"t7-{n+1}", T(t_in), "sX",
                             "nieuwsbrief/marketing", f"t7th{n}"))
        events.append(ev(self.M1, "t7@t", "t7-3", T(20), "sX", "nieuwsbrief/marketing",
                         "t7th2"))
        outpairs.append(op(self.M1, "t7@t", "r-t7-3", "t7th2", T(24)))
        events.append(ev(self.M1, "t9@t", "t9-1", T(0), "sX", "persoonlijk", "t9th0"))
        outpairs.append(op(self.M1, "t9@t", "r-t9", "t9th0", T(2)))
        events.append(ev(self.M1, "t9@t", "t9-2", T(10), "sX", "persoonlijk", "t9th1"))
        events.append(ev(self.M1, "t9@t", "t9-3", T(20), "sX", "persoonlijk", "t9th2"))
        events.append(ev(self.M1, "t9@t", "t9-4", T(30), "sX", "persoonlijk", "t9th3"))
        outpairs.append(op(self.M1, "t9@t", "r-t9-3", "t9th2", T(22)))
        _st, _shapes, devs = RR.derive_relation(events, outpairs, [])
        broken: dict[str, list] = {}
        for d in devs:
            if d["kind"] == "antwoordpatroon_gebroken":
                broken.setdefault(d["addr"], []).append(d)
        self.assertEqual(len(broken["t6@t"]), 1)
        self.assertGreaterEqual(broken["t6@t"][0]["at"], T(30))
        self.assertIn("altijd_beantwoord->niet_beantwoord", broken["t6@t"][0]["detail"])
        self.assertIn("replied_before=3 unreplied_before=0", broken["t6@t"][0]["detail"])
        self.assertEqual(len(broken["t7@t"]), 1)
        self.assertIn("nooit_beantwoord->beantwoord", broken["t7@t"][0]["detail"])
        self.assertIn("unreplied_before=2", broken["t7@t"][0]["detail"])
        self.assertEqual(len(broken["t9@t"]), 1,
                         "after a break the pattern is mixed: later threads stay silent")
        self.assertIn("replied_before=1", broken["t9@t"][0]["detail"])

    def test_same_instant_same_kind_is_first_wins(self):
        events = [
            ev(self.M1, "a@t", "e1", T(0), "sX", "factuur", "w1"),
            ev(self.M1, "a@t", "e2", T(1), "sY", "factuur", "w1"),
            ev(self.M1, "a@t", "e3", T(1), "sZ", "factuur", "w1"),
        ]
        _st, _shapes, devs = RR.derive_relation(events, [], [])
        neue = [d for d in devs if d["kind"] == "nieuwe_vorm"]
        self.assertEqual([d["detail"] for d in neue], ["mid=e2 shape=sY prev=['sX']"])

    def test_null_sent_at_events_fire_nothing_but_keep_shape_memory(self):
        events = [
            ev(self.M1, "a@t", "e1", T(0), "sX", "factuur", "w1"),
            ev(self.M1, "a@t", "e2", None, "sW", "factuur", "w1"),
            ev(self.M1, "a@t", "e3", T(1), "sW", "factuur", "w1"),
        ]
        _st, shapes, devs = RR.derive_relation(events, [], [])
        # undatable copies sort LAST (NULLS LAST, like every SQL ordering in this store):
        # they fire no deviation of their own, but they DO enter the shape memory — which
        # is why e3 (the first *placed* sighting of sW) still counts as nieuwe_vorm
        self.assertEqual([(d["kind"], d["detail"]) for d in devs],
                         [("eerste_contact", "mid=e1 prev=geen_eerdere_kopie cls=inbox"),
                          ("nieuwe_vorm", "mid=e3 shape=sW prev=['sX']")])
        self.assertEqual(shapes[(self.M1, "a@t", "sW")],
                         {"first_at": T(1), "last_at": T(1), "n": 2})

    def test_mid_distinct_dedup_across_in_bucket_copies(self):
        # the same mid in INBOX and Archive of one mailbox: one sighting, one memory row
        events = [ev(self.M1, "a@t", "e1", T(0), "sX", "factuur", "w1"),
                  ev(self.M1, "a@t", "e1", T(0), "sX", "factuur", "w1",
                     folder_class="archive")]
        _st, shapes, devs = RR.derive_relation(events, [], [fm(self.M1, "w1", "e1", False)])
        self.assertEqual(shapes[(self.M1, "a@t", "sX")]["n"], 1)
        self.assertEqual([d["kind"] for d in devs], ["eerste_contact"])


class RebuildRelationPostgresTest(unittest.TestCase):
    """The real script against a per-class t_<uuid> schema (skips without a DSN)."""

    MAIL = "robin@c2t.example"
    T1 = "partner@c2t.example"

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN")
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
        if not getattr(cls, "schema", None) or not os.environ.get("DOKIMASIA_DSN"):
            return
        try:
            admin = psycopg2.connect(cls.dsn)
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass                                            # debris, not a red suite

    def setUp(self):
        self.writer = None

    def open_writer(self):
        self.writer = RR.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        return self.writer

    def tearDown(self):
        if self.writer is not None:
            self.writer.close()
            self.writer = None

    def run_main(self, *argv) -> str:
        """The script's own entry point against THIS schema: the DSN is handed over by
        env name, patched to the test schema (never the live DSN)."""
        self.writer.db.commit()     # lesson 2 restated: the script opens a SECOND writer
        out = io.StringIO()         # whose ALTERs must not wait on our open tx
        with mock.patch.dict(os.environ, {"DOKIMASIA_DSN": scoped_dsn(self.schema)}):
            with contextlib.redirect_stdout(out):
                code = RR.main(["--schema", self.schema, *argv])
        self.assertEqual(code, 0, out.getvalue())
        return out.getvalue()

    def digest(self) -> str:
        value = RR.table_digest(self.writer, self.schema)
        self.writer.db.commit()     # the digest's SELECT must not hold a read tx open
        return value

    # ----------------- seeding helpers (direct rows; readable fake mids) --------------
    def wipe(self):
        cur = self.writer.db.cursor()
        cur.execute(f'TRUNCATE "{self.schema}"."contact", "{self.schema}"."msg", '
                    f'"{self.schema}"."msg_copy", "{self.schema}"."msg_recip", '
                    f'"{self.schema}"."shape_seen", "{self.schema}"."rel_dev", '
                    f'"{self.schema}"."shape_vec", "{self.schema}"."shape_vec_pending" '
                    "CASCADE")
        cur.close()
        self.writer.db.commit()

    def insert_msg(self, mid, sent_at, from_addr, subj_key, thread, shape, intent):
        cur = self.writer.db.cursor()
        cur.execute(f'INSERT INTO "{self.schema}"."msg" (mid, sent_at, from_addr, from_dom, '
                    "subj_key, thread, has_attach, is_list, intent, shape, direction) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,'i') "
                    "ON CONFLICT (mid) DO NOTHING",
                    (mid, sent_at, from_addr, from_addr.rsplit("@", 1)[-1], subj_key,
                     thread, False, False, intent, shape))
        cur.close()

    def insert_copy(self, mailbox, folder, uid, mid, folder_class):
        cur = self.writer.db.cursor()
        direction = "o" if folder_class in ("sent", "draft") else "i"
        cur.execute(f'INSERT INTO "{self.schema}"."msg_copy" (mailbox, folder, uidvalidity,'
                    " uid, mid, folder_class, direction) VALUES (%s,%s,%s,%s,%s,%s,%s)",
                    (mailbox, folder, 987, uid, mid, folder_class, direction))
        cur.close()

    def insert_recip(self, mid, addr, kind="to"):
        cur = self.writer.db.cursor()
        cur.execute(f'INSERT INTO "{self.schema}"."msg_recip" (mailbox, mid, addr, kind) '
                    "VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",
                    (self.MAIL, mid, addr, kind))
        cur.close()

    def insert_contact(self, mailbox, addr, kind="onbekend", kind_source="harvest",
                       approved_by=None, reply_rate=None, reply_latency_h=None,
                       initiations=0):
        cur = self.writer.db.cursor()
        cur.execute(f'INSERT INTO "{self.schema}"."contact" (mailbox, addr, dom, kind, '
                    "kind_source, approved_by, reply_rate, reply_latency_h, initiations, "
                    "first_seen, last_seen) "
                    "VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                    (mailbox, addr, addr.rsplit("@", 1)[-1], kind, kind_source, approved_by,
                     reply_rate, reply_latency_h, initiations, T(500), T(500)))
        cur.close()

    def rows(self, table, columns="*", where="", args=()):
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT {columns} FROM "{self.schema}"."{table}" {where}', args)
        out = cur.fetchall()
        cur.close()
        self.writer.db.commit()     # end the read tx: another connection's TRUNCATE/DDL
        return out                  # (the script's own writer) must not wait on it

    # ------------- the rich reply-behaviour mailbox, shared by several tests ----------
    def seed_relation(self):
        self.wipe()
        self.insert_contact(self.MAIL, self.T1, kind="familie", kind_source="model",
                            approved_by="robin-approval")
        self.insert_contact(self.MAIL, self.MAIL, kind="collega", kind_source="rule")
        # tA: in -> reply 12h later -> another in; tB: in, no reply; tC: out-initiated,
        # in, out; tD: out only; x1: a client-duplicated (INBOX + Sent) mid, suppressed
        self.insert_msg("a1", T(0, 10), self.T1, "re: gezellig", "tA",
                        "persoonlijk|a0l0|txt|rp", "persoonlijk")
        self.insert_msg("a3", T(0, 23), self.T1, "re: gezellig", "tA",
                        "persoonlijk|a0l0|txt|rp", "persoonlijk")
        self.insert_msg("b1", T(2, 9), self.T1, "re: gezellig", "tB",
                        "persoonlijk|a0l0|txt|rp", "persoonlijk")
        self.insert_msg("c2", T(90, 12), self.T1, "afspraak", "tC",
                        "afspraak|a0l0|txt|rp", "afspraak")
        self.insert_msg("a2", T(0, 22), self.MAIL, "re: gezellig", "tA",
                        "persoonlijk|a0l0|txt|rp", "persoonlijk")
        self.insert_msg("c1", T(90, 10), self.MAIL, "afspraak", "tC",
                        "afspraak|a0l0|txt|rp", "afspraak")
        self.insert_msg("c3", T(90, 14), self.MAIL, "afspraak", "tC",
                        "afspraak|a0l0|txt|rp", "afspraak")
        self.insert_msg("d1", T(100, 10), self.MAIL, "vraag", "tD",
                        "melding/notificatie|a0l0|txt|in", "melding/notificatie")
        self.insert_msg("x1", T(101, 10), self.MAIL, "dubbel", "tE",
                        "persoonlijk|a0l0|txt|in", "persoonlijk")
        for uid, (mid, folder, cls) in enumerate((
                ("a1", "INBOX", "inbox"), ("a3", "INBOX", "inbox"),
                ("b1", "INBOX", "inbox"), ("c2", "INBOX", "inbox"),
                ("a2", "Sent", "sent"), ("c1", "Sent", "sent"),
                ("c3", "Sent", "sent"), ("d1", "Sent", "sent"),
                ("x1", "INBOX", "inbox"), ("x1", "Sent", "sent"))):
            self.insert_copy(self.MAIL, folder, uid, mid, cls)
        for mid in ("a2", "c1", "c3", "d1", "x1"):
            self.insert_recip(mid, self.T1)
        self.writer.db.commit()

    def test_reply_stats_kinds_preserved_client_dup_suppressed(self):
        self.open_writer()
        self.seed_relation()
        self.run_main()
        cur = self.writer.db.cursor()
        cur.execute(f'SELECT reply_rate, reply_latency_h, initiations, kind, kind_source, '
                    f'approved_by FROM "{self.schema}"."contact" WHERE addr = %s',
                    (self.T1,))
        rate, latency, initiations, kind, source, approved_by = cur.fetchone()
        self.assertAlmostEqual(float(rate), 2 / 3, places=6)
        self.assertAlmostEqual(float(latency), 7.0, places=6)   # median of [12h, 2h]
        self.assertEqual(initiations, 2)                        # tC, tD
        # the C1 labels and the approval survive the C2 UPDATE exactly
        self.assertEqual((kind, source, approved_by), ("familie", "model", "robin-approval"))
        cur.execute(f'SELECT reply_rate, reply_latency_h, initiations FROM "{self.schema}"'
                    f'."contact" WHERE addr = %s', (self.MAIL,))
        rate_self, lat_self, inits_self = cur.fetchone()
        # the self contact saw only x1 (an inbound sighting, answered by nobody): rate
        # 0.0 (one thread, zero replies), no latency, no initiations
        self.assertEqual((float(rate_self), lat_self is None, inits_self), (0.0, True, 0))
        cur.close()

    def test_junk_trash_copies_never_enter_shape_memory(self):
        self.open_writer()
        self.wipe()
        self.insert_contact(self.MAIL, "kept@c2t.example")
        self.insert_contact(self.MAIL, "junkonly@c2t.example", reply_rate=0.5,
                            reply_latency_h=3.0, initiations=3)   # stale pre-C2 values
        self.insert_msg("g1", T(0), "kept@c2t.example", "s", "w1", "sX", "factuur")
        self.insert_msg("g2", T(1), "kept@c2t.example", "s", "w1", "sX", "factuur")
        self.insert_msg("j1", T(2), "kept@c2t.example", "s", "w1", "sJunk",
                        "melding/notificatie")
        self.insert_msg("t1c", T(3), "kept@c2t.example", "s", "w1", "sTrash",
                        "melding/notificatie")
        self.insert_msg("jo1", T(5), "junkonly@c2t.example", "s", "w9", "sJ2",
                        "melding/notificatie")
        for uid, (mid, folder, cls) in enumerate((
                ("g1", "INBOX", "inbox"), ("g2", "Archive/2026", "archive"),
                ("j1", "Junk", "junk"), ("t1c", "Trash", "trash"),
                ("jo1", "Junk", "junk"))):
            self.insert_copy(self.MAIL, folder, uid, mid, cls)
        self.run_main()
        self.assertEqual(self.rows("shape_seen", "mailbox, addr, shape, n"),
                         [(self.MAIL, "kept@c2t.example", "sX", 2)])
        # a contact known ONLY via junk/trash keeps NO reply stats, initiations 0 — and a
        # stale pre-C2 value is normalised away (full-derive semantics)
        junkonly = self.rows("contact", "reply_rate, reply_latency_h, initiations",
                             "WHERE addr = %s", ("junkonly@c2t.example",))
        self.assertEqual(junkonly, [(None, None, 0)])

    def test_devs_fire_once_on_their_evidence(self):
        self.open_writer()
        self.seed_relation()
        self.run_main()
        devs = self.rows("rel_dev", "addr, kind, at, detail",
                         f"WHERE mailbox = %s ORDER BY addr, kind, at", (self.MAIL,))
        # T1: erste_contact then the shape/intent changes on c2; the tB thread broke the
        # always-replied pattern; the self contact (via x1) gets only its erste_contact
        partner = [d for d in devs if d[0] == self.T1]
        self.assertEqual([d[1] for d in partner],
                         ["antwoordpatroon_gebroken", "eerste_contact",
                          "intentie_verschuiving", "nieuwe_vorm"])
        self.assertIn("mid=a1", partner[1][3])
        self.assertIn("pattern=altijd_beantwoord->niet_beantwoord", partner[0][3])
        self.assertIn("intent=afspraak", partner[2][3])
        self.assertIn("shape=afspraak", partner[3][3])
        self.assertEqual(len(devs), 5)                # partner's 4 + the self contact's 1
        kinds = {kind for _a, kind, _at, _dt in devs}
        self.assertEqual(kinds, {"antwoordpatroon_gebroken", "eerste_contact",
                                 "intentie_verschuiving", "nieuwe_vorm"})

    def test_dry_run_writes_nothing_and_rolls_back(self):
        self.open_writer()
        self.seed_relation()
        out = self.run_main("--dry-run")
        self.assertIn("dry-run: rolled back, nothing was written", out)
        self.assertEqual(self.rows("shape_seen"), [])
        self.assertEqual(self.rows("rel_dev"), [])
        self.run_main()
        digest_real = self.digest()
        self.assertGreater(len(self.rows("rel_dev")), 0)
        # a second real run from the fresh-schema start keeps the digest stable too
        self.run_main()
        self.assertEqual(self.digest(), digest_real)

    def test_second_run_is_byte_identical(self):
        self.open_writer()
        self.seed_relation()
        self.run_main()
        digest1 = self.digest()
        dev_dump = self.rows("rel_dev", "mailbox, addr, kind, at, detail",
                             "ORDER BY mailbox, addr, kind, at")
        shape_dump = self.rows("shape_seen", "mailbox, addr, shape, first_at, last_at, n",
                               "ORDER BY mailbox, addr, shape")
        contact_dump = self.rows("contact", "addr, reply_rate, reply_latency_h, "
                                             "initiations", "ORDER BY addr")
        self.run_main()
        self.assertEqual(self.digest(), digest1)
        self.assertEqual(self.rows("rel_dev", "mailbox, addr, kind, at, detail",
                                   "ORDER BY mailbox, addr, kind, at"), dev_dump)
        self.assertEqual(self.rows("shape_seen", "mailbox, addr, shape, first_at, "
                                                 "last_at, n",
                                   "ORDER BY mailbox, addr, shape"), shape_dump)
        self.assertEqual(self.rows("contact", "addr, reply_rate, reply_latency_h, "
                                              "initiations", "ORDER BY addr"), contact_dump)

    def test_legacy_addr_key_is_rekeyed_in_place(self):
        # the live pre-C2 shape: legacy PKs on empty tables; the rebuild owns the rekey
        self.open_writer()
        self.seed_relation()
        cur = self.writer.db.cursor()
        for table, legacy_cols in (("shape_seen", "(addr, shape)"),
                                   ("rel_dev", "(addr, kind, at)")):
            cur.execute("SELECT conname FROM pg_constraint WHERE conrelid = "
                        f"'{self.schema}.{table}'::regclass AND contype = 'p'")
            (name,) = cur.fetchone()
            cur.execute(f'ALTER TABLE "{self.schema}".{table} DROP CONSTRAINT {name}')
            cur.execute(f'ALTER TABLE "{self.schema}".{table} ADD CONSTRAINT '
                        f'{self.schema}_{table}_old PRIMARY KEY {legacy_cols}')
        self.writer.db.commit()
        cur.close()
        out = self.run_main()
        self.assertIn("shape_seen: legacy key", out)
        self.assertIn("rel_dev: legacy key", out)
        cur = self.writer.db.cursor()
        for table, want in (("shape_seen", "PRIMARY KEY (mailbox, addr, shape)"),
                            ("rel_dev", "PRIMARY KEY (mailbox, addr, kind, at)")):
            cur.execute("SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE "
                        f"conrelid = '{self.schema}.{table}'::regclass AND contype='p'")
            self.assertEqual(cur.fetchone()[0], want)
        # the rekeyed tables carry the full derivation: nothing lost, PK collision-free
        cur.execute(f'SELECT count(*) FROM "{self.schema}".shape_seen')
        self.assertGreater(int(cur.fetchone()[0]), 0)
        cur.close()

    def test_hnsw_index_exists_after_writer_open(self):
        self.open_writer()
        cur = self.writer.db.cursor()
        cur.execute("SELECT 1 FROM pg_index idx JOIN pg_class ic ON ic.oid = idx.indexrelid "
                    "JOIN pg_am am ON am.oid = ic.relam JOIN pg_class tbl ON "
                    "tbl.oid = idx.indrelid JOIN pg_namespace nsp ON "
                    "nsp.oid = tbl.relnamespace WHERE nsp.nspname = %s AND "
                    "tbl.relname = 'shape_vec' AND am.amname = 'hnsw' LIMIT 1",
                    (self.schema,))
        self.assertIsNotNone(cur.fetchone())
        cur.close()


if __name__ == "__main__":
    unittest.main()
