"""Fase F5a tests: the incremental baseline update (scripts/baseline_update.py).

No sockets anywhere: the update is driven through the same FakeConn surface the harvest
tests use, extended for the two extra SEARCH forms (UID ranges, arbitrary SINCE dates).
CLOCK: every run is handed `today` explicitly — nothing here may read the wall clock.
The DB-backed class at the bottom follows the suite convention (per-class t_<uuid>
schema; skips loudly when DOKIMASIA_DSN is not set).
"""
import datetime as dt
import importlib.util
import io
import contextlib
import os
import pathlib
import sys
import tempfile
import unittest
import uuid
from unittest import mock

import imaplib
import psycopg2
import psycopg2.extensions

_HERE = pathlib.Path(__file__).resolve().parent


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _HERE.parent / "scripts" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


HARVEST = _load("baseline_harvest")
UPDATE = _load("baseline_update")
REBUILD = _load("rebuild_derived")

_spec_th = importlib.util.spec_from_file_location("test_baseline_harvest_fixtures",
                                                  _HERE / "test_baseline_harvest.py")
TH = importlib.util.module_from_spec(_spec_th)
_spec_th.loader.exec_module(TH)

FakeFolder, FakeConn = TH.FakeFolder, TH.FakeConn
msg_47, msg_reply, msg_old, msg_sent, msg_no_mid = (TH.msg_47, TH.msg_reply, TH.msg_old,
                                                    TH.msg_sent, TH.msg_no_mid)
ROBIN = TH.ROBIN
TODAY = dt.date(2026, 11, 16)                       # two days after the baseline snapshot
WINDOW = HARVEST.months_back(12, TODAY)             # 2025-11-16 — every fixture mail is in
UV_INBOX, UV_SENT, UV_JUNK, UV_TRASH = 1741996007, 1741996009, 1741996011, 1741996012


class UpdateConn(FakeConn):
    """FakeConn plus the incremental update's two SEARCH forms: UID ranges (the cursor
    path) and SINCE with an ARBITRARY date (the 7-day floor, unlike the harvest's fixed
    window). Every criterion is recorded; FETCH behaves exactly like the harvest fake
    (including fail_fetch_once)."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.search_criteria = []                   # ("UID" | "SINCE", criterion) pairs

    def uid(self, command, *args):
        if command != "SEARCH":
            return FakeConn.uid(self, command, *args)
        crit = str(args[-1])
        kind = args[1] if len(args) > 1 else None
        self.search_criteria.append((kind, crit))
        assert args[0] is None, args
        if kind == "UID":
            low = int(crit.split(":")[0])
            hits = [u for u in sorted(self.selected.items) if u > low]
        else:                                       # SINCE <date>: the fixture set asserts
            hits = sorted(self.selected.items)      # the date; the fake returns everything
        return ("OK", [b" ".join(str(u).encode() for u in hits)])


class ExplodingConn(UpdateConn):
    """Every FETCH aborts — the run must fail with the cursor untouched."""

    def uid(self, command, *args):
        if command == "FETCH":
            raise imaplib.IMAP4.abort("socket EOF (fixture)")
        return UpdateConn.uid(self, command, *args)


class UpdateSource(HARVEST.ImapSource):
    """ImapSource whose start() hands out fakes: `conn_factory` builds a fresh conn per
    (re)connect, so an aborting first conn is genuinely retried on a new one."""

    def __init__(self, folders, conn_factory=None, window=TODAY):
        super().__init__(host="fake.invalid", port=993, user=ROBIN, password="***")
        self.folders = folders
        self.conn_factory = conn_factory or (lambda: UpdateConn(folders, window=window))
        self.window = window

    def start(self):
        if self.conn is None:
            self.conn = self.conn_factory()


class UpdateWriter(TH.FakeWriter):
    """The harvest fake plus the two methods the incremental update adds."""

    def __init__(self):
        super().__init__()
        self.heartbeats = []

    def heartbeat_cursor(self, mailbox, folder, uidvalidity):
        self.heartbeats.append((mailbox, folder, uidvalidity))
        cur = self.cursors.get((mailbox, folder))
        return cur is not None and cur[0] == uidvalidity

    def cursor_mailboxes(self):
        return sorted({m for (m, _f) in self.cursors})


def update_folders():
    """INBOX 1-3 (47, reply, no-mid), Sent 101, a never-anchored Archive subfolder 401,
    and Junk/Trash folders that must never be enumerated or written."""
    return {
        "INBOX": FakeFolder("INBOX", UV_INBOX, {
            1: (msg_47(), 2048), 2: (msg_reply(), 1024), 3: (msg_no_mid(), 512)}),
        "Sent": FakeFolder("Sent", UV_SENT, {101: (msg_sent(), 900)}),
        "Archive/2026": FakeFolder("Archive/2026", UV_SENT + 1, {401: (msg_47(), 2048)}),
        "Junk": FakeFolder("Junk", UV_JUNK, {201: (msg_47(), 2048)}),
        "Trash": FakeFolder("Trash", UV_TRASH, {301: (msg_old(), 256)}),
    }


def run_folder(src, writer, folder, mailbox=ROBIN, *, cursor=None, pairs=None,
               cap=UPDATE.FOLDER_CAP, floor_days=7, rate=0.0, batch=100, months=12):
    if cursor is not None:
        writer.cursors[(mailbox, folder)] = cursor
    fl = UPDATE.update_folder(src, mailbox, folder, writer,
                              window=HARVEST.months_back(months, TODAY), today=TODAY,
                              months=months, rate=rate, batch_size=batch, folder_cap=cap,
                              floor_days=floor_days, thread_map={}, pairs=pairs,
                              quiet=True)
    return fl


# ===========================================================================
# folder policy
# ===========================================================================
class FolderPolicyTest(unittest.TestCase):
    ENTRIES = [
        ("\\HasNoChildren", "INBOX"),
        ("\\Noselect", "Archive"),                    # unselectable parent
        ("\\HasChildren", "Archive/2026"),
        ("\\HasChildren", "Junk"),
        ("\\HasNoChildren", "Trash"),
        ("\\HasNoChildren", "Deleted Messages"),      # trash class via 'deleted'
        ("\\HasNoChildren", "Spam"),                  # junk class via 'spam'
        ("\\HasNoChildren", "Sent"),
        ("\\HasNoChildren", "VVE"),
        ("\\HasNoChildren", "AI Reviewed"),
    ]

    def test_only_relationship_folders_survive(self):
        self.assertEqual(UPDATE.relationship_folders(self.ENTRIES),
                         ["AI Reviewed", "Archive/2026", "INBOX", "Sent", "VVE"])

    def test_junk_and_trash_are_never_enumerated_or_written(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        folders = UPDATE.relationship_folders(src.list_folders_detailed())
        self.assertNotIn("Junk", folders)
        self.assertNotIn("Trash", folders)
        for folder in folders:
            run_folder(src, writer, folder)
        junk_copies = [k for (k, (_mid, cls)) in writer.copies.items() if cls in ("junk", "trash")]
        self.assertEqual(junk_copies, [])            # nothing was fetched from either


# ===========================================================================
# the incremental cursor logic
# ===========================================================================
class CursorLogicTest(unittest.TestCase):
    def test_uid_path_fetches_only_above_the_cursor(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        fl = run_folder(src, writer, "INBOX", cursor=(UV_INBOX, 1))
        self.assertEqual(fl["candidates"], 2)                 # uids 2, 3 — not 1
        self.assertEqual(fl["copies"], 2)
        self.assertEqual(fl["new_msg"], 2)
        self.assertEqual(writer.cursors[("robin@example.com", "INBOX")], (UV_INBOX, 3))
        self.assertEqual(src.conn.search_criteria, [("UID", "1:*")])   # from the cursor

    def test_second_run_is_empty_and_heartbeats(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        run_folder(src, writer, "INBOX", cursor=(UV_INBOX, 1))
        fl = run_folder(src, writer, "INBOX")
        self.assertEqual((fl["candidates"], fl["fetched"], fl["new_msg"], fl["copies"]),
                         (0, 0, 0, 0))                         # idempotency: nothing new
        self.assertEqual(writer.heartbeats, [(ROBIN, "INBOX", UV_INBOX)])
        self.assertEqual(writer.cursors[("robin@example.com", "INBOX")], (UV_INBOX, 3))

    def test_uidvalidity_change_falls_back_to_the_date_floor(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        floor = HARVEST.imap_date(TODAY - dt.timedelta(days=7))
        fl = run_folder(src, writer, "INBOX", cursor=(UV_INBOX + 999, 2))
        self.assertEqual(fl["candidates"], 3)                 # the SINCE answer, not UIDs
        self.assertIn(("SINCE", floor), src.conn.search_criteria)
        self.assertNotIn(("UID", "2:*"), src.conn.search_criteria)
        self.assertEqual(writer.cursors[("robin@example.com", "INBOX")], (UV_INBOX, 3))
        # the stale uid space was invalidated before the first batch anchored the new one
        self.assertEqual(fl["date_floor"], 1)

    def test_never_anchored_folder_uses_the_date_floor(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        fl = run_folder(src, writer, "Archive/2026")          # no cursor row at all
        self.assertEqual(fl["candidates"], 1)
        self.assertEqual(fl["date_floor"], 1)
        self.assertEqual(writer.cursors[("robin@example.com", "Archive/2026")], (UV_SENT + 1, 401))

    def test_reversed_range_quirk_is_neutralised(self):
        writer = UpdateWriter()
        folders = update_folders()
        folders["INBOX"].items = {1: (msg_47(), 2048)}        # highest uid below the cursor
        src = UpdateSource(folders)
        fl = run_folder(src, writer, "INBOX", cursor=(UV_INBOX, 500))
        self.assertEqual(fl["candidates"], 0)                # the server answered uid 1;
        self.assertEqual(fl["fetched"], 0)                    # the > cursor filter dropped it

    def test_out_of_window_new_uid_is_skipped_but_the_cursor_advances(self):
        writer = UpdateWriter()
        folders = update_folders()
        folders["INBOX"].items[4] = (msg_old(), 256)          # new uid, 2020 Date header
        src = UpdateSource(folders)
        fl = run_folder(src, writer, "INBOX", cursor=(UV_INBOX, 3))
        self.assertEqual(fl["candidates"], 1)                 # uid 4 — the only one above 3
        self.assertEqual(fl["out_window"], 1)
        self.assertEqual(fl["copies"], 0)
        self.assertEqual(writer.cursors[("robin@example.com", "INBOX")], (UV_INBOX, 4))
        self.assertEqual(writer.msg, {})                        # nothing stored

    def test_folder_cap_skips_without_touching_anything(self):
        writer = UpdateWriter()
        src = UpdateSource(update_folders())
        fl = run_folder(src, writer, "INBOX", cursor=(UV_INBOX, 1), cap=1)
        self.assertEqual(fl["cap_hits"], 1)
        self.assertEqual(fl["fetched"], 0)
        self.assertEqual(src.conn.fetch_log, [])               # never fetched
        self.assertEqual(writer.cursors[("robin@example.com", "INBOX")], (UV_INBOX, 1))
        self.assertEqual(writer.msg, {})                      # and wrote nothing


# ===========================================================================
# failure safety: the cursor is unmoved, the alert fires
# ===========================================================================
class FailureSafetyTest(unittest.TestCase):
    def _main(self, argv, writer, alerts):
        patches = [
            mock.patch.object(UPDATE, "resolve_dsn", return_value="postgresql://fake"),
            mock.patch.object(UPDATE, "BaselineWriter",
                              lambda _dsn, schema="dokimasia": writer),
            mock.patch.object(UPDATE, "resolve_imap_key",
                              lambda name: ("***", f"fixture ({name})")),
            mock.patch.object(UPDATE, "ImapSource",
                              lambda host, port, user, password: UpdateSource(
                                  update_folders(),
                                  conn_factory=lambda: ExplodingConn(update_folders()))),
            mock.patch.object(UPDATE, "rebuild_derived_scoped",
                              lambda _w, pairs: {"pairs": len(pairs), "updated": 0,
                                                "inserted": 0, "deleted": 0}),
            mock.patch.object(UPDATE, "pg_ingest_alert",
                              lambda dsn, text, schema="dokimasia": alerts.append(
                                  ("pg", text))),
            mock.patch("time.sleep", lambda _s: None),
        ]
        buf = io.StringIO()
        with contextlib.ExitStack() as stack:
            for p in patches:
                stack.enter_context(p)
            with contextlib.redirect_stdout(buf):
                code = UPDATE.main(argv)
        return code, buf.getvalue()

    def test_fetch_failure_leaves_cursor_unmoved_and_alerts(self):
        writer = UpdateWriter()
        writer.cursors[(ROBIN, "INBOX")] = (UV_INBOX, 1)
        before = dict(writer.cursors)
        alerts = []
        code, out = self._main(["--mailbox", ROBIN, "--quiet"], writer, alerts)
        self.assertEqual(code, 1)
        # the invariant that matters: the cursor never CLAIMS progress beyond durable
        # rows. INBOX (anchored, with real progress) is untouched; the only new row is
        # the Archive folder's 0/0 invalidation — an UN-claim, not progress.
        self.assertEqual(writer.cursors[(ROBIN, "INBOX")], (UV_INBOX, 1))
        for (mailbox, folder), (uv, last_uid) in writer.cursors.items():
            self.assertLessEqual(last_uid, dict(before).get((mailbox, folder), (0, 0))[1],
                                 f"{folder} claims progress beyond durable rows")
        self.assertEqual(len(alerts), 1)                      # PG-only alert sink
        self.assertIn("[dokimasia ingest] FAIL", alerts[0][1])
        self.assertIn("ConnectionError", out)

    def test_missing_key_is_a_failure_not_a_silent_skip(self):
        writer = UpdateWriter()
        alerts = []
        with mock.patch.object(UPDATE, "resolve_dsn", return_value="postgresql://fake"), \
             mock.patch.object(UPDATE, "BaselineWriter",
                               lambda _dsn, schema="dokimasia": writer), \
             mock.patch.object(UPDATE, "resolve_imap_key",
                               side_effect=UPDATE.MissingCredentials(
                                   "skip robin: DOKIMASIA_ROBIN_KEY is not set")), \
             mock.patch.object(UPDATE, "pg_ingest_alert",
                               lambda dsn, text, schema="dokimasia": alerts.append(text)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = UPDATE.main(["--mailbox", ROBIN, "--quiet"])
        self.assertEqual(code, 1)
        self.assertTrue(any("DOKIMASIA_ROBIN_KEY" in a for a in alerts))

    def test_no_dsn_is_exit_2_without_any_imap_or_db_access(self):
        with mock.patch.object(UPDATE, "resolve_dsn", return_value=None), \
             mock.patch.object(UPDATE, "ImapSource",
                               side_effect=AssertionError("must not connect")), \
             mock.patch.object(UPDATE, "BaselineWriter",
                               side_effect=AssertionError("must not open")):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(io.StringIO()):
                code = UPDATE.main(["--quiet"])
        self.assertEqual(code, 2)


# ===========================================================================
# privacy and server-safety: identical contract to the harvest
# ===========================================================================
class PrivacyContractTest(unittest.TestCase):
    def test_fetch_spec_is_the_harvest_constant_and_no_other_fetch_exists(self):
        self.assertEqual(UPDATE.FETCH_ITEMS, HARVEST.FETCH_ITEMS)
        source = pathlib.Path(UPDATE.__file__).read_text(encoding="utf-8")
        self.assertNotIn("BODY[", source)                      # no second fetch literal
        for verb in (".store(", ".expunge(", "readonly=False"):  # no writes, no rw SELECT
            self.assertNotIn(verb, source)


# ===========================================================================
# PostgreSQL-backed (per-class t_<uuid> schema; skipped without DOKIMASIA_DSN)
# ===========================================================================
def scoped_dsn(schema: str) -> str:
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"      # space form; glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class UpdatePostgresTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL-backed class "
                                    "needs a DSN (source /etc/dokimasia/secrets/dokimasia.env and "
                                    "export DOKIMASIA_DSN='postgresql://…' to run it)")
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
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass                                    # best effort: debris, not a red suite

    def setUp(self):
        # one schema per CLASS: reset every baseline table between tests (lesson 2/21b —
        # ONE statement plus CASCADE), or the cursor rows of an earlier test mute the
        # next test's harvest (GREATEST never regresses). The tables only exist after
        # a first writer open applied schema.sql, so open one first.
        self.open().close()
        admin = psycopg2.connect(self.dsn)
        admin.autocommit = True
        try:
            admin.cursor().execute(
                f'TRUNCATE "{self.schema}".msg, "{self.schema}".msg_copy, '
                f'"{self.schema}".msg_recip, "{self.schema}".contact, '
                f'"{self.schema}".cursor, "{self.schema}".mailbox, '
                f'"{self.schema}".dom CASCADE')
        finally:
            admin.close()

    def open(self):
        self.writer = HARVEST.BaselineWriter(scoped_dsn(self.schema), schema=self.schema)
        return self.writer

    def q(self, sql, args=None):
        cur = self.writer.db.cursor()
        cur.execute(sql, args)
        rows = cur.fetchall() if cur.description is not None else []
        cur.close()
        self.writer.db.commit()          # never hold locks against the next statement
        return rows

    def run_update(self, folders):
        """update_mailbox against the fake IMAP: the real ImapSource class is swapped for
        the fixture source (host/port in _args are inert placeholders)."""
        with mock.patch.object(UPDATE, "ImapSource",
                               lambda host, port, user, password: UpdateSource(folders)), \
             mock.patch.object(UPDATE, "resolve_imap_key",
                               lambda name: ("***", "fixture")):
            return UPDATE.update_mailbox(self._args(), ROBIN, self.writer, {}, set(),
                                         quiet=True, today=TODAY)

    def seeded(self):
        """A baseline 'history': the harvest filled INBOX (uids 1-3) and Sent (101);
        the update will then only ever see what is NEWER than the cursor."""
        writer = self.open()
        folders = update_folders()
        HARVEST.harvest_folder(UpdateSource(folders), ROBIN, "INBOX",
                               HARVEST.months_back(12, TODAY), writer, months=12, rate=0,
                               today=TODAY)
        HARVEST.harvest_folder(UpdateSource(folders), ROBIN, "Sent",
                               HARVEST.months_back(12, TODAY), writer, months=12, rate=0,
                               today=TODAY)
        return writer, folders

    def test_incremental_end_to_end_idempotent_and_fresh(self):
        writer, folders = self.seeded()
        try:
            before = {t: self.q(f'SELECT count(*) FROM "{self.schema}"."{t}"')[0][0]
                      for t in ("msg", "msg_copy", "msg_recip", "contact")}
            # three new arrivals: INBOX uid 4, Sent uid 102, and a new Archive subfolder
            folders["INBOX"].items[4] = (
                TH.raw("From: Nieuw <nieuw@kpnmail.example.nl>", "To: robin@example.com",
                       "Subject: Nieuwe afzender", "Date: Sat, 14 Nov 2026 09:00:00 +0100",
                       "Message-ID: <nieuw-1@kpnmail.example.nl>"), 400)
            folders["Sent"].items[102] = (
                TH.raw("From: Robin <robin@example.com>", "To: iemand@anders.example.org",
                       "Subject: Vers gestuurd", "Date: Sun, 15 Nov 2026 12:00:00 +0100",
                       "Message-ID: <nieuw-sent-1@example.com>"), 300)
            run1 = self.run_update(folders)
            self.assertEqual(run1["candidates"], 3)              # INBOX 4, Sent 102,
            self.assertEqual(run1["new_msg"], 2)                  # Archive/2026 floor copy
            self.assertEqual(run1["copies"], 3)
            self.assertEqual(run1["date_floor"], 1)               # Archive/2026, never anchored
            # the new sender is findable as a contact of robin's mailbox, the new
            # recipient earned out_n, and the never-anchored archive copy was stored
            rows = dict(((r[0], r[1]), r[2:])
                        for r in self.q(
                            'SELECT mailbox, addr, in_n, out_n FROM '
                            f'"{self.schema}".contact WHERE addr IN '
                            '(%s, %s)', ("nieuw@kpnmail.example.nl", "iemand@anders.example.org")))
            self.assertEqual(rows[(ROBIN, "nieuw@kpnmail.example.nl")][0], 1)   # in_n
            self.assertEqual(rows[(ROBIN, "iemand@anders.example.org")][1], 1)  # out_n
            self.assertEqual(self.q(
                'SELECT count(*) FROM "' + self.schema + '".msg_copy WHERE folder = '
                "'Archive/2026'")[0][0], 1)
            after = {t: self.q(f'SELECT count(*) FROM "{self.schema}"."{t}"')[0][0]
                     for t in ("msg", "msg_copy", "msg_recip", "contact")}
            self.assertEqual(after["msg"], before["msg"] + 2)
            # second run: idempotent — zero new anywhere, only heartbeats move time
            ts_before = self.q(
                'SELECT max(updated_at) FROM "' + self.schema + '".cursor')[0][0]
            run2 = self.run_update(folders)
            self.assertEqual((run2["candidates"], run2["new_msg"], run2["copies"]), (0, 0, 0))
            self.assertEqual(run2["heartbeat"], 3)                # every anchored folder
            ts_after = self.q(
                'SELECT max(updated_at) FROM "' + self.schema + '".cursor')[0][0]
            self.assertGreater(ts_after, ts_before)              # the F7 heartbeat lives
            self.assertEqual({t: self.q(f'SELECT count(*) FROM "{self.schema}"."{t}"')[0][0]
                              for t in ("msg", "msg_copy", "msg_recip", "contact")}, after)
        finally:
            writer.close()

    def test_pilot_relation_watermark_tracks_real_hourly_count_updates(self):
        from dokimasia import baseline as _baseline
        from dokimasia.baseline import Baseline
        p = mock.patch.object(_baseline, "relation_pilot",
                              side_effect=lambda mb: (mb or "").strip().lower() == ROBIN)
        p.start()
        self.addCleanup(p.stop)
        writer, folders = self.seeded()
        reader = Baseline(self.dsn, schema=self.schema)
        self.addCleanup(reader.close)
        self.addCleanup(writer.close)
        addr = 'info@abn-amro.example.nl'
        read = lambda: reader.lookup_current(ROBIN, addr)['counts']
        before = read()
        self.assertEqual(before['status'], 'actueel')
        folders['INBOX'].items[4] = (
            TH.raw(f'From: TEST <{addr}>', f'To: {ROBIN}', 'Subject: TEST observation',
                   'Date: Sat, 14 Nov 2026 09:00:00 +0100', 'Message-ID: <TEST-in-4@example.test>'), 400)
        folders['Drafts'] = FakeFolder('Drafts', 42, {567: (
            TH.raw(f'From: TEST <{ROBIN}>', f'To: {addr}', 'Subject: TEST unsent concept',
                   'Date: Sun, 15 Nov 2026 09:00:00 +0100', 'Message-ID: <TEST-draft@example.test>'), 300)})
        self.run_update(folders)
        fresh = read()
        self.assertEqual(fresh['in_n'], before['in_n'] + 1)
        self.assertEqual(fresh['out_n'], before['out_n'] + 1)
        self.assertGreater(fresh['as_of'], before['as_of'])
        self.assertGreater(fresh['last_seen'], before['last_seen'])
        self.assertNotIn('replied', fresh)
        self.q(f"UPDATE {self.schema}.cursor SET updated_at=statement_timestamp()-interval '6 days' "
               "WHERE mailbox=%s AND folder='Archive/2026'", (ROBIN,))
        self.assertEqual(read(), fresh)
        # A fresh Draft cursor cannot mask an INBOX that missed two cycles.
        self.q(f"UPDATE {self.schema}.cursor SET updated_at=statement_timestamp()-interval '121 minutes' "
               "WHERE mailbox=%s AND folder='INBOX'", (ROBIN,))
        stale = read()
        self.assertEqual(stale['status'], 'telling_verouderd')
        self.assertIsNotNone(stale['as_of'])
        self.assertNotIn('in_n', stale)
        self.q(f"UPDATE {self.schema}.cursor SET uidvalidity=0 WHERE mailbox=%s AND folder='INBOX'", (ROBIN,))
        self.assertIsNone(read()['as_of'])

    def test_scoped_rebuild_matches_full_and_preserves_the_label_layer(self):
        writer, folders = self.seeded()
        try:
            self.q(f'UPDATE "{self.schema}".contact SET kind = %s, kind_source = %s, '
                   'reply_rate = 0.5 WHERE addr = %s',
                   ("persoonlijk", "model", "info@abn-amro.example.nl"))
            folders["INBOX"].items[4] = (
                TH.raw("From: Nog Een <nog@abn-amro.example.nl>", "To: robin@example.com",
                       "Subject: Tweede factuur", "Date: Sat, 14 Nov 2026 10:00:00 +0100",
                       "Message-ID: <tweede@abn-amro.example.nl>"), 400)
            snap = lambda: {(r[0], r[1]): r[2:] for r in self.q(
                f'SELECT mailbox, addr, in_n, out_n, in_junk, in_trash, first_seen, '
                f'last_seen, dom FROM "{self.schema}".contact WHERE mailbox = %s',
                (ROBIN,))}
            before = snap()
            self.run_update(folders)
            after_scoped = snap()
            row = self.q(f'SELECT kind, kind_source, reply_rate, in_n FROM "{self.schema}"'
                         '.contact WHERE addr = %s', ("info@abn-amro.example.nl",))[0]
            self.assertEqual(row[0], "persoonlijk")     # the label layer survived
            self.assertEqual(row[1], "model")
            self.assertEqual(float(row[2]), 0.5)
            # the new sender became a contact, unclassified, in_n=1 — findable
            newr = self.q(f'SELECT kind, in_n FROM "{self.schema}".contact '
                          'WHERE mailbox = %s AND addr = %s',
                          (ROBIN, "nog@abn-amro.example.nl"))
            self.assertEqual(newr, [("onbekend", 1)])
            # the scoped contract: for every pair in the run's closure — the senders
            # and stored recipients of the written mids (the new <tweede@…> mail and
            # the archive copy of mid 47) — the FULL rebuild must produce exactly the
            # same derived columns. Pairs OUTSIDE the closure are untouched by design.
            closure = {(ROBIN, "info@abn-amro.example.nl"),   # sender of both mids
                       (ROBIN, "robin@example.com")}           # recipient of both mids
            REBUILD.rebuild_derived(writer)
            after_full = snap()
            for pair in closure:
                self.assertIn(pair, after_scoped)
                self.assertEqual(after_full[pair], after_scoped[pair], pair)
            # and partner (a 0/0 harvest-skeleton row outside the closure) kept its
            # old value — untouched, as scoped promises
            self.assertEqual(after_scoped.get((ROBIN, "partner@example.com")),
                             before.get((ROBIN, "partner@example.com")))
        finally:
            writer.close()

    def test_fetch_failure_leaves_the_real_cursor_row_untouched(self):
        writer, folders = self.seeded()
        try:
            folders["INBOX"].items[4] = (          # something to fetch → the FETCH aborts
                TH.raw("From: Nog Een <nog@abn-amro.example.nl>", "To: robin@example.com",
                       "Subject: Mislukt", "Date: Sat, 14 Nov 2026 11:30:00 +0100",
                       "Message-ID: <mislukt@abn-amro.example.nl>"), 400)
            row = self.q(f'SELECT uidvalidity, last_uid, updated_at FROM '
                         f'"{self.schema}".cursor WHERE folder = %s', ("INBOX",))[0]
            src = UpdateSource(folders, conn_factory=lambda: ExplodingConn(folders))
            with mock.patch("time.sleep", lambda _s: None):
                with self.assertRaises(Exception):
                    UPDATE.update_folder(src, ROBIN, "INBOX", writer,
                                         window=WINDOW, today=TODAY, rate=0,
                                         pairs=set(), quiet=True)
            after = self.q(f'SELECT uidvalidity, last_uid, updated_at FROM '
                          f'"{self.schema}".cursor WHERE folder = %s', ("INBOX",))[0]
            self.assertEqual(after[:2], row[:2])                   # nothing advanced
            self.assertEqual(after[2], row[2])                     # not even a heartbeat
        finally:
            writer.close()

    def test_dry_run_counts_and_writes_nothing(self):
        writer, folders = self.seeded()
        try:
            folders["INBOX"].items[4] = (
                TH.raw("From: Nog Een <nog@abn-amro.example.nl>", "To: robin@example.com",
                       "Subject: Droog", "Date: Sat, 14 Nov 2026 11:00:00 +0100",
                       "Message-ID: <droog@abn-amro.example.nl>"), 400)
            before = self.q(f'SELECT max(updated_at) FROM "{self.schema}".cursor')[0][0]
            argv = ["--dry-run", "--schema", self.schema]
            with mock.patch.object(UPDATE, "ImapSource",
                                   lambda host, port, user, password:
                                   UpdateSource(folders)), \
                 mock.patch.object(UPDATE, "resolve_imap_key",
                                   lambda name: ("***", "fixture")), \
                 contextlib.redirect_stdout(io.StringIO()) as out:
                code = UPDATE.main(argv)
            self.assertEqual(code, 0)
            self.assertIn("candidates", out.getvalue())
            self.assertEqual(self.q(
                f'SELECT max(updated_at) FROM "{self.schema}".cursor')[0][0], before)
            self.assertEqual(self.q(
                f'SELECT count(*) FROM "{self.schema}".msg_copy WHERE uid = 4')[0][0], 0)
        finally:
            writer.close()

    @staticmethod
    def _args():
        import argparse
        return argparse.Namespace(imap_host="fake.invalid", imap_port=993,
                                  imap_domain="example.com", rate=0.0, batch_size=100,
                                  months=12, folder_cap=UPDATE.FOLDER_CAP, date_floor_days=7)


if __name__ == "__main__":
    unittest.main()
