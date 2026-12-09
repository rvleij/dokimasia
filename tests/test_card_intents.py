"""Daemon-side application of queued junk/hold intents. No real mailbox."""
from __future__ import annotations

import sqlite3
import unittest

from dokimasia import card_intents


DDL = """
CREATE TABLE card_action (
  nonce text PRIMARY KEY, action text NOT NULL, mailbox text NOT NULL,
  addr text NOT NULL, mid text, minted_at REAL NOT NULL, used_at REAL,
  result text, remote text, applied_at REAL, attempts INTEGER NOT NULL DEFAULT 0,
  source_folder TEXT, uid INTEGER, uidvalidity INTEGER, skip_reason TEXT);
CREATE TABLE contact (
  mailbox TEXT NOT NULL, addr TEXT NOT NULL, dom text,
  kind TEXT NOT NULL DEFAULT 'onbekend', kind_source TEXT NOT NULL DEFAULT 'onbekend',
  approved_by text, approved_at REAL, first_seen REAL, last_seen REAL,
  PRIMARY KEY (mailbox, addr));
CREATE TABLE alerts (
  id integer PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL, printed_at REAL);
"""


class _Conn:
    def __init__(self, box):
        self.box = box
        self.calls = []

    def noop(self):
        if self.box.dead:
            raise OSError("socket closed")
        return "OK", [b""]

    def uid(self, command, *args):
        self.calls.append((command, args))
        self.box.calls.append((command, args))
        folder = self.box.selected
        if command == "SEARCH":
            mid = args[-1]
            uids = self.box.folders.get(folder, {}).get(mid, [])
            raw = b" ".join(str(u).encode() for u in uids)
            return "OK", [raw]
        if command == "COPY":
            uid = int(args[0])
            dest = args[1].strip('"')
            mid = self.box.uid_mid.get((folder, uid))
            if mid:
                self.box.folders.setdefault(dest, {}).setdefault(mid, []).append(uid + 100)
            return "OK", [b"ok"]
        return "OK", [b"ok"]


class _Box:
    def __init__(self):
        self.folders = {"DokimasiaTest": {"<m@x>": [7]}, "Junk": {}}
        self.uid_mid = {("DokimasiaTest", 7): "<m@x>"}
        self.flags = {7: []}
        self.selected = None
        self.calls = []
        self.dead = False
        self.conn = _Conn(self)
        self.uidvalidity = {"DokimasiaTest": 9, "Junk": 3}

    def select(self, folder, readonly=False):
        if folder not in self.folders:
            raise RuntimeError(f"SELECT {folder} failed: NO Mailbox doesn't exist")
        self.selected = folder
        return self.uidvalidity.get(folder, 1)

    def current_flags(self, uid):
        return list(self.flags.get(uid, []))

    def add_flag(self, uid, flag):
        self.flags.setdefault(uid, []).append(flag)
        return True

    def remove_flag(self, uid, flag):
        self.flags[uid] = [f for f in self.flags.get(uid, []) if f != flag]
        return True

    def safe_expunge(self, uid):
        self.calls.append(("safe_expunge", (uid,)))
        folder = self.selected
        if not folder:
            return True
        for mid, uids in list(self.folders.get(folder, {}).items()):
            if uid in uids:
                uids.remove(uid)
                if not uids:
                    del self.folders[folder][mid]
        return True


def _seed(conn, *, action="junk", nonce="n1", mid="<m@x>", folder="DokimasiaTest",
          attempts=0, result="wacht", mailbox="robin@example.com"):
    conn.execute(
        "INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,"
        "result,source_folder,attempts) VALUES(?,?,?,?,?,1,1,?,?,?)",
        (nonce, action, mailbox, "probe@example.nl", mid, result, folder, attempts))


class ApplyPendingTest(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.isolation_level = None
        self.conn.executescript(DDL)
        self.box = _Box()

    def tearDown(self):
        self.conn.close()

    def test_junk_moves_once_and_blocks(self):
        _seed(self.conn)
        out = card_intents.apply_pending(
            self.conn, self.box, mailbox="robin@example.com", junk_folder="Junk")
        self.assertEqual(out["applied"], 1)
        row = self.conn.execute(
            "SELECT result, applied_at FROM card_action").fetchone()
        self.assertEqual(row[0], "junked")
        self.assertIsNotNone(row[1])
        self.assertEqual(tuple(self.conn.execute(
            "SELECT kind, kind_source, approved_by FROM contact").fetchone()),
            ("geblokkeerd", "human", "card"))
        self.assertIn("COPY", [c[0] for c in self.box.calls])
        self.assertNotIn("<m@x>", self.box.folders["DokimasiaTest"])
        self.assertIn("<m@x>", self.box.folders["Junk"])

    def test_a_second_cycle_does_not_copy_again(self):
        _seed(self.conn)
        card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        copies = [c for c in self.box.calls if c[0] == "COPY"]
        self.assertEqual(len(copies), 1)
        again = card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(again["pending"], 0)
        self.assertEqual([c for c in self.box.calls if c[0] == "COPY"], copies)
        # A retry that lost the stamp still must not COPY a second time.
        self.conn.execute(
            "UPDATE card_action SET applied_at=NULL, result='wacht', attempts=0")
        card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(len([c for c in self.box.calls if c[0] == "COPY"]), 1)
        self.assertIsNotNone(self.conn.execute(
            "SELECT applied_at FROM card_action").fetchone()[0])

    def test_gone_message_is_skipped_not_retried(self):
        self.box.folders["DokimasiaTest"] = {}
        _seed(self.conn)
        out = card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(out["skipped"], 1)
        row = self.conn.execute(
            "SELECT result, skip_reason, applied_at FROM card_action").fetchone()
        self.assertEqual(row[0], "skipped")
        self.assertEqual(row[1], "gone")
        self.assertIsNone(row[2])
        again = card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(again["pending"], 0)

    def test_bad_mailbox_name_alerts_after_three_and_stays_pending(self):
        _seed(self.conn, folder="NoSuchMailbox")
        for _ in range(3):
            card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        row = self.conn.execute(
            "SELECT attempts, applied_at, result FROM card_action").fetchone()
        self.assertEqual(row[0], 3)
        self.assertIsNone(row[1])
        self.assertEqual(row[2], "wacht")
        alerts = self.conn.execute(
            "SELECT kind, text FROM alerts").fetchall()
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0][0], "card")
        self.assertIn("NoSuchMailbox", alerts[0][1])
        # a fourth cycle does not write a second alert
        card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(self.conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0], 1)

    def test_unreachable_mailbox_does_not_raise_or_burn_an_attempt(self):
        _seed(self.conn)
        self.box.dead = True
        out = card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(out["reason"], "unreachable")
        self.assertEqual(self.conn.execute(
            "SELECT attempts, applied_at FROM card_action").fetchone(), (0, None))

    def test_hold_flags_in_place(self):
        _seed(self.conn, action="hold", nonce="h1")
        out = card_intents.apply_pending(self.conn, self.box, mailbox="robin@example.com")
        self.assertEqual(out["applied"], 1)
        self.assertIn("\\Flagged", self.box.flags[7])
        self.assertNotIn("COPY", [c[0] for c in self.box.calls])
        self.assertEqual(self.conn.execute(
            "SELECT result FROM card_action").fetchone()[0], "held")

    def test_missing_table_is_not_fatal(self):
        conn = sqlite3.connect(":memory:")
        conn.isolation_level = None
        out = card_intents.apply_pending(conn, self.box, mailbox="robin@example.com")
        self.assertEqual(out["reason"], "")
        conn.close()

    def test_unflag_restore_restores_from_quarantine_and_clears_dokimasia_flags(self):
        self.box.folders["AI Quarantine"] = {"<q@x>": [12]}
        self.box.folders["INBOX"] = {}
        self.box.uid_mid[("AI Quarantine", 12)] = "<q@x>"
        self.box.flags[12] = [r"\Flagged", "$DokimasiaPhishing"]
        self.box.copy_to = lambda uid, dest, mid: (
            self.box.folders.setdefault(dest, {}).setdefault(mid, []).append(uid + 100) or True
        )
        _seed(self.conn, action="unflag_restore", nonce="ur1", mid="<q@x>", folder="INBOX")
        out = card_intents.apply_pending(
            self.conn, self.box, mailbox="robin@example.com", review_folder="AI Quarantine",
        )
        self.assertEqual(out["applied"], 1)
        self.assertIn("<q@x>", self.box.folders["INBOX"])
        self.assertNotIn("<q@x>", self.box.folders["AI Quarantine"])
        self.assertNotIn(r"\Flagged", self.box.flags[12])
        self.assertNotIn("$DokimasiaPhishing", self.box.flags[12])
        self.assertEqual(self.conn.execute(
            "SELECT result FROM card_action WHERE nonce='ur1'").fetchone()[0], "restored_unflagged")

    def test_unflag_restore_never_clears_human_flag_without_dokimasia_keyword(self):
        self.box.folders["INBOX"] = {"<h@x>": [15]}
        self.box.uid_mid[("INBOX", 15)] = "<h@x>"
        self.box.flags[15] = [r"\Flagged"]  # Human flag: no $Dokimasia* keyword
        _seed(self.conn, action="unflag_restore", nonce="ur2", mid="<h@x>", folder="INBOX")
        out = card_intents.apply_pending(
            self.conn, self.box, mailbox="robin@example.com", review_folder="AI Quarantine",
        )
        self.assertEqual(out["skipped"], 1)
        self.assertIn(r"\Flagged", self.box.flags[15])
        row = self.conn.execute(
            "SELECT result, skip_reason FROM card_action WHERE nonce='ur2'").fetchone()
        self.assertEqual(tuple(row), ("skipped", "not_dokimasia_owned"))

    def test_unflag_restore_from_quarantine_retries_when_copy_fails_after_unflag(self):
        self.box.folders["AI Quarantine"] = {"<qfail@x>": [19]}
        self.box.folders["INBOX"] = {}
        self.box.uid_mid[("AI Quarantine", 19)] = "<qfail@x>"
        self.box.flags[19] = [r"\Flagged", "$DokimasiaPhishing"]
        self.box.copy_to = lambda uid, dest, mid: False
        _seed(self.conn, action="unflag_restore", nonce="ur3", mid="<qfail@x>", folder="INBOX")
        out = card_intents.apply_pending(
            self.conn, self.box, mailbox="robin@example.com", review_folder="AI Quarantine",
        )
        self.assertEqual(out["applied"], 0)
        self.assertEqual(out["failed"], 1)
        row = self.conn.execute(
            "SELECT result, applied_at, attempts FROM card_action WHERE nonce='ur3'").fetchone()
        self.assertEqual(row[0], "wacht")
        self.assertIsNone(row[1])
        self.assertEqual(row[2], 1)
        # Subsequent retry once IMAP copy works completes the restore to INBOX.
        self.box.copy_to = lambda uid, dest, mid: (
            self.box.folders.setdefault(dest, {}).setdefault(mid, []).append(uid + 100) or True
        )
        out2 = card_intents.apply_pending(
            self.conn, self.box, mailbox="robin@example.com", review_folder="AI Quarantine",
        )
        self.assertEqual(out2["applied"], 1)
        self.assertIn("<qfail@x>", self.box.folders["INBOX"])
        self.assertEqual(self.conn.execute(
            "SELECT result FROM card_action WHERE nonce='ur3'").fetchone()[0], "restored")
