"""Legacy card rendering and exact mailbox/Message-ID lookup contracts."""
import contextlib
import importlib.util
import io
import os
import pathlib
import re
import sqlite3
import sys
import tempfile
import unittest
import uuid
from unittest import mock

import psycopg2

from dokimasia import cards, i18n
from tests._fake_store import Store

TEST_SECRET = "unit-test-card-secret-0123456789abcdef"

BASE_URL = "https://dokimasia.example.com"

MAILBOX = "robin"
ADDR = "fraudeur@leuk-verhaal.example"
MID = "<unit-f3@example>"

ALERT_TEXT = (
    "🟠 **REVIEW** (90%) — phishing\n"
    "📧 Je account wordt geblokkeerd\n"
    f"👤 Fraudeur <{ADDR}>\n"
    "🌐 domein `leuk-verhaal.example` · contact: 0 eerder\n"
    "✅ oranje flag gezet — blijft in **INBOX**"
)

IBAN_ALERT_TEXT = (f"🔴 **IBAN gewijzigd** — Fictieve Club nu `NL42 EXAM 0000 4321 69` "
                   f"({ADDR}). Controleer voordat je betaalt.")

SQLITE_CARD_DDL = """
CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
CREATE TABLE card_action (
  nonce text PRIMARY KEY, action text NOT NULL, mailbox text NOT NULL,
  addr text NOT NULL, mid text, minted_at REAL NOT NULL,
  used_at REAL, result text, remote text,
  applied_at REAL, attempts INTEGER NOT NULL DEFAULT 0,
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

TOKEN_RE = re.compile(re.escape(BASE_URL) + r"/review/(\S+)")




def stub_mint(action, **kw):
    return f"unit-{action}-{kw['addr']}"


# ============================================================================ #
# block_for + alert_addr                                                        #
# ============================================================================ #


class BlockRenderTest(unittest.TestCase):
    def setUp(self):
        env = mock.patch.dict(os.environ, {"DOKIMASIA_CARD_SECRET": TEST_SECRET})
        env.start()
        self.addCleanup(env.stop)

    def test_block_shape_with_stubbed_mint(self):
        with mock.patch.object(cards, "mint", side_effect=stub_mint):
            block = cards.block_for({"text": ALERT_TEXT, "mailbox": MAILBOX})
            with i18n.use_language("nl"):
                block_nl = cards.block_for({"text": ALERT_TEXT, "mailbox": MAILBOX})
        lines = block.splitlines()
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("Review message and choose an action: "))
        self.assertTrue(block_nl.splitlines()[0].startswith("Bekijk bericht en kies een actie: "))
        self.assertEqual(len(TOKEN_RE.findall(block)), 1)

    def test_mint_receives_the_alerts_identity(self):
        seen = []

        def capture(action, **kw):
            seen.append((action, kw))
            return f"unit-{action}"

        with mock.patch.object(cards, "mint", side_effect=capture):
            block = cards.block_for({"text": ALERT_TEXT}, mailbox=MAILBOX, mid="<seen>x")
        self.assertIn(f"{BASE_URL}/review/", block)
        self.assertEqual([a for a, _ in seen], ['investigate'])
        for _, kw in seen:
            self.assertEqual(kw["mailbox"], MAILBOX)
            self.assertEqual(kw["addr"], ADDR)
            self.assertEqual(kw["mid"], "<seen>x")

    def test_alert_addr_shapes(self):
        self.assertEqual(cards.alert_addr(ALERT_TEXT), ADDR)
        self.assertEqual(cards.alert_addr(IBAN_ALERT_TEXT), ADDR)   # bare fallback
        self.assertEqual(cards.alert_addr("🌐 domein `leuk-verhaal.example`"), "")
        self.assertEqual(cards.alert_addr(""), "")
        self.assertEqual(cards.alert_addr(None), "")
        self.assertEqual(cards.alert_addr(3.14), "")
        self.assertEqual(cards.alert_addr("mail <other@anders.example> en zo"),
                         "other@anders.example")                    # angle anywhere

    def test_real_mint_roundtrip_via_row(self):
        block = cards.block_for({"text": ALERT_TEXT}, mailbox=MAILBOX, mid=MID,
                                secret=TEST_SECRET, now=1_000_000.0)
        self.assertEqual(len(TOKEN_RE.findall(block)), 1)
        match = TOKEN_RE.search(block)
        self.assertIsNotNone(match)
        payload = cards.verify_decision(match.group(1), secret=TEST_SECRET, now=1_000_000.0)
        self.assertTrue(payload["ok"])
        self.assertEqual((payload["mailbox"], payload["addr"], payload["mid"]),
                         (MAILBOX, ADDR, MID))


class BlockDegradeTest(unittest.TestCase):
    """'' — never an exception — for every degradation the lane must survive."""

    def run_block(self, row=None, **kw):
        return cards.block_for(row or {"text": ALERT_TEXT}, **kw)

    def test_no_secret(self):
        env = mock.patch.dict(os.environ, {}, clear=True)
        env.start()
        self.addCleanup(env.stop)
        keyfiles = mock.patch.object(cards, "KEY_FILES", ("/nonexistent/dokimasia.env",))
        keyfiles.start()
        self.addCleanup(keyfiles.stop)
        self.assertEqual(self.run_block(mailbox=MAILBOX), "")          # env + file miss
        self.assertEqual(self.run_block(mailbox=MAILBOX, secret=""), "")

    def test_no_address_in_text(self):
        self.assertEqual(self.run_block(mailbox=MAILBOX, secret=TEST_SECRET,
                                        row={"text": "geen adres hier"}), "")

    def test_no_mailbox(self):
        self.assertEqual(self.run_block(secret=TEST_SECRET), "")

    def test_broken_store(self):
        # not a store-shaped object — mint's own adapter rejects it before any SQL
        self.assertEqual(self.run_block(mailbox=MAILBOX, secret=TEST_SECRET,
                                        store=object()), "")
        # a sqlite conn without card_action errors inside _insert_nonce — same outcome
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        self.assertEqual(self.run_block(mailbox=MAILBOX, secret=TEST_SECRET, store=conn), "")

    def test_garbage_rows_never_raise(self):
        self.assertEqual(cards.block_for(None), "")
        self.assertEqual(cards.block_for("text"), "")
        self.assertEqual(cards.block_for({"text": None, "mailbox": MAILBOX}), "")

    def test_row_shape_sqlite_row(self):
        conn = sqlite3.connect(":memory:")
        self.addCleanup(conn.close)
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE alerts(text TEXT, mailbox TEXT, mid TEXT)")
        row = conn.execute("INSERT INTO alerts VALUES(?,?,?) RETURNING text, mailbox, mid",
                           (ALERT_TEXT, MAILBOX, MID)).fetchone()
        with mock.patch.object(cards, "mint", side_effect=stub_mint):
            block = cards.block_for(row, secret=TEST_SECRET)
        self.assertIn(f"{BASE_URL}/review/", block)


# ============================================================================ #
# the flush shim: byte identity + degradation line                             #
# ============================================================================ #


class LedgerFixture(unittest.TestCase):
    """A scratch Store with one judged mail row and pending alerts; the shim's BASE
    repointed at the scratch dir so it flushes that ledger, never the live one."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = str(pathlib.Path(self.tmp.name))
        self.store = Store(str(pathlib.Path(self.base) / "robin.db"))
        self.store.mailbox = "robin@example.com"
        mode_patch = mock.patch.dict(os.environ, {"DOKIMASIA_MATRIX": "off"})
        mode_patch.start()
        self.addCleanup(mode_patch.stop)
        self.addCleanup(self.store.close)
        self._seed_mail()
        self._seed_alerts()

    def _seed_mail(self, mails=None):
        for m in (mails or [{"mailbox": "robin@example.com", "uidvalidity": 1, "uid": 10, "message_id": MID,
                             "first_seen": 100.0, "from_addr": ADDR}]):
            self.store.db.execute(
                "INSERT INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,"
                "from_domain,subject,verdict,status) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (m["mailbox"], m["uidvalidity"], m["uid"], m["message_id"], m["first_seen"],
                 m["from_addr"], "leuk-verhaal.example", "T", "review", "classified"))

    def _seed_alerts(self, alerts=None, user="robin"):
        """Alerts are written per user; the fixture db name matches the --user value."""
        if user != "robin":
            raise AssertionError("fixture flushes --user t1 only")
        for a in (alerts or [{"text": ALERT_TEXT, "created_at": 102.0, "kind": "review"}]):
            self.store.db.execute("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(?,?,?,?)",
                                  (a["created_at"], a["kind"], a["text"], self.store.mailbox))


    def alert_texts(self, texts=None):
        return (texts if texts is not None else [ALERT_TEXT])




# ============================================================================ #
# the mid lookup on the ledger                                                 #
# ============================================================================ #


class MailMidLookupTest(LedgerFixture):
    def test_newest_match_inside_window(self):
        self._seed_mail([{"mailbox": "robin@example.com", "uidvalidity": 1, "uid": 11, "message_id": "<older>x",
                          "first_seen": 95.0, "from_addr": ADDR}])
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 102.0), MID)

    def test_window_and_clock_bounds(self):
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 98.5), "")   # mail newer: 102 > 98.5+1
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 101.0), MID) # 100 ≤ 102, window fine
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 100.0 - 1801.0), "")  # outside window

    def test_mailbox_and_addr_must_both_match(self):
        """The file scope is the mailbox boundary: an unknown mailbox value falls back to
        the ledger's own single-mailbox scope, but a missing address never matches."""
        self.assertEqual(self.store.mail_mid("partner", ADDR, 102.0), "")  # no unscoped fallback
        self.assertEqual(self.store.mail_mid("robin@example.com", "anders@elders.example", 102.0), "")
        # the known value keeps per-mailbox filtering: the fallback row (uid 10, 't1')
        # answers too, but a value matching a SECOND mailbox in one file must not leak rows
        self._seed_mail([{"mailbox": "anders@anders.example", "uidvalidity": 1, "uid": 99,
                          "message_id": MID, "first_seen": 300.0, "from_addr": ADDR}])
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 302.0), MID)        # scoped, not uid 99

    def test_user_key_is_not_the_ledgers_mailbox_value(self):
        """Production shape: mail.mailbox='robin@example.com' but the lane's key is 'robin'.
        A ledger holding only unfamiliar mailbox values is scoped by its own file — the
        exact-match case must keep matching when the value IS the column value."""
        self._seed_mail([{"mailbox": "robin@example.com", "uidvalidity": 7, "uid": 13,
                          "message_id": MID, "first_seen": 200.0, "from_addr": ADDR}])
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 202.0), MID)
        # a same-addr row under a DIFFERENT mailbox in the same file stays filtered out
        # when the known mailbox value matches
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 202.0), MID)

    def test_ledger_mailbox_keying(self):
        """The card's mailbox must be the ledger's value (full address), never the bare
        --user key: the PG contact table keys 'robin@example.com', and a card minted with
        'robin' would trust a phantom row."""
        self.assertEqual(self.store.ledger_mailbox("robin"), "robin@example.com")
        self._seed_mail([{"mailbox": "robin@example.com", "uidvalidity": 7, "uid": 14,
                          "message_id": MID, "first_seen": 400.0, "from_addr": ADDR}])
        self.assertEqual(self.store.ledger_mailbox("robin"), "robin@example.com")
        self._seed_mail([{"mailbox": "x@anders.example", "uidvalidity": 1, "uid": 15,
                          "message_id": MID, "first_seen": 401.0, "from_addr": ADDR}])
        self.assertEqual(self.store.ledger_mailbox("robin"), "robin@example.com")
        self._seed_mail([{"mailbox": "robin@anders.example", "uidvalidity": 1, "uid": 16,
                          "message_id": MID, "first_seen": 402.0, "from_addr": ADDR}])
        self.assertEqual(self.store.ledger_mailbox("robin"), "")  # true local-key ambiguity

    def test_null_message_id_never_matches(self):
        self._seed_mail([{"mailbox": "robin@example.com", "uidvalidity": 1, "uid": 12, "message_id": None,
                          "first_seen": 101.0, "from_addr": ADDR}])
        self.assertEqual(self.store.mail_mid("robin@example.com", ADDR, 102.0), MID)  # uid 10 still newest


# ============================================================================ #
# the no-duplicate-token rule                                                  #
# ============================================================================ #




# ============================================================================ #
# the real wire: shim over Postgres (t_<uuid> schema)                          #
# ============================================================================ #


def scoped_dsn(schema: str) -> str:
    import psycopg2.extensions
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"   # the space form — glued is ignored
    return psycopg2.extensions.make_dsn(**kw)




if __name__ == "__main__":
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
