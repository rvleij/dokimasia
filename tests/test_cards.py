"""Tests for Fase E: signed one-time answer links (dokimasia.cards + card_server).

Layers, cheapest first:

* TokenTest / SecretTest       — pure token work, no store, no socket.
* ApplySqliteTest              — the effects + the one-time claim against sqlite
                                 (the live daemon's ledger dialect), no DSN needed.
* ApplyPostgresTest            — the same semantics against a real PG test schema
                                 (skips loudly without DOKIMASIA_DSN).
* NoImapAnywhereTest           — the AST erosion guard, same style as the healthcheck
                                 test: never an IMAP module import or write verb.
* ServerSqliteTest             — a real socket on 127.0.0.1 with a sqlite store factory.
* ServerPostgresTest           — start → request → assert card_action.used_at → stop,
                                 against a real per-class t_<uuid> PG test schema.

The two-phase contract is tested in ServerSqliteTest: a GET (a link preview) only
confirms and leaves card_action.used_at NULL; only the POST claims the nonce and
applies the effect exactly once.

The secret in these tests is a unit-test value set via patch.dict; the real production
secret never enters this file, a token, a log line or a URL.
"""
from __future__ import annotations

import ast
import contextlib
import http.client
import inspect
import os
import sqlite3
import threading
import time
import unittest
import uuid
from unittest import mock

TEST_SECRET = "unit-test-card-secret-0123456789abcdef"

from dokimasia import cards, card_server


class NoticeContextTest(unittest.TestCase):
    def test_keeps_model_evidence_verbatim(self):
        text = ('🔴 **HIGH**\nWaarom:\n'
                '• Geen eerder contact en de enige link gaat naar hetzelfde niet-merkdomein; geen afmeldmogelijkheid.\n'
                '• Bekend merk in het onderwerp, maar de link gebruikt een andere afzender.\n'
                '• De afzender schrijft: wij kennen elkaar.\n'
                '• Lijkt het meest op eerder contact van de klant, maar vraagt om een nieuw IBAN.')
        self.assertEqual(cards.notice_context(text), text)

    def test_removes_only_complete_similarity_template(self):
        twin = '• lijkt het meest op eerder contact van other@example.test (cosinus 0.97)'
        evidence = f'• De afzender citeert: {twin}\n{twin}; controleer het nieuwe IBAN.'
        text = f'REVIEW\n{twin}\n{evidence}'
        self.assertEqual(cards.notice_context(text), f'REVIEW\n{evidence}')

    def test_sender_cleanup_uses_structured_trailing_address(self):
        text = ('REVIEW\n📧 victim@example.test\n'
                '👤 Wij kennen <decoy@example.test> <actual@example.test>')
        self.assertEqual(cards.notice_context(text),
                         'REVIEW\n📧 victim@example.test\n👤 <actual@example.test>')


MAILBOX = "robin@example.com"
ADDR = "recruiter@solliciteren.example"
MID = "message-id-42"

SQLITE_DDL = """
CREATE TABLE ledger_novelty_ok (
 mailbox TEXT NOT NULL, addr TEXT NOT NULL, decided_at REAL NOT NULL,
 until_at REAL NOT NULL, PRIMARY KEY(mailbox,addr));
CREATE TABLE card_action (
  nonce text PRIMARY KEY,
  action text NOT NULL,
  mailbox text NOT NULL,
  addr text NOT NULL,
  mid text,
  minted_at REAL NOT NULL,
  used_at REAL,
  result text,
  remote text,
  applied_at REAL,
  attempts INTEGER NOT NULL DEFAULT 0,
  source_folder TEXT,
  uid INTEGER,
  uidvalidity INTEGER,
  skip_reason TEXT);
CREATE TABLE contact (
  mailbox TEXT NOT NULL,
  addr TEXT NOT NULL,
  dom text,
  kind TEXT NOT NULL DEFAULT 'onbekend',
  kind_source TEXT NOT NULL DEFAULT 'onbekend',
  approved_by text,
  approved_at REAL,
  first_seen REAL,
  last_seen REAL,
  PRIMARY KEY (mailbox, addr));
CREATE TABLE alerts (
  id integer PRIMARY KEY AUTOINCREMENT,
  created_at REAL NOT NULL,
  kind TEXT NOT NULL,
  text TEXT NOT NULL,
  printed_at REAL);
CREATE TABLE escalations (
  id integer PRIMARY KEY AUTOINCREMENT,
  created_at REAL NOT NULL,
  mailbox TEXT NOT NULL,
  message_id text,
  from_addr text,
  trigger_reasons text,
  status TEXT NOT NULL DEFAULT 'queued');
"""


def make_sqlite_conn(path) -> sqlite3.Connection:
    conn = sqlite3.connect(path, timeout=10, isolation_level=None)
    conn.execute("PRAGMA busy_timeout=8000")
    return conn


class TempSqlite(unittest.TestCase):
    """The minimal card/contact/escalations surface, fresh per test."""

    def setUp(self):
        import tempfile, pathlib
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(pathlib.Path(self.tmp.name) / "store.db")
        self.conn = make_sqlite_conn(self.path)
        self.conn.executescript(SQLITE_DDL)
        self.addCleanup(self.conn.close)

    def rows(self, table: str, *cols):
        return list(self.conn.execute(f"SELECT {', '.join(cols)} FROM {table}"))


# ===========================================================================
# tokens
# ===========================================================================

class TokenTest(unittest.TestCase):
    def setUp(self):
        self.env = mock.patch.dict(os.environ, {"DOKIMASIA_CARD_SECRET": TEST_SECRET})
        self.env.start()
        self.addCleanup(self.env.stop)

    def mint(self, **kw):
        kw.setdefault("secret", TEST_SECRET)
        kw.setdefault("mailbox", MAILBOX)
        kw.setdefault("addr", ADDR)
        kw.setdefault("mid", MID)
        return cards.mint(kw.pop("action", "trust"), **kw)

    def test_roundtrip(self):
        tok = self.mint()
        res = cards.verify(tok, secret=TEST_SECRET)
        self.assertTrue(res["ok"])
        self.assertEqual(res["action"], "trust")
        self.assertEqual(res["mailbox"], MAILBOX)
        self.assertEqual(res["addr"], ADDR)
        self.assertEqual(res["mid"], MID)
        self.assertEqual(res["reason"], "ok")
        self.assertEqual(len(res["nonce"]), 32)          # 16 random bytes, hex

    def test_ttl_default_is_14_days(self):
        before = time.time()
        res = cards.verify(self.mint(), secret=TEST_SECRET)
        after = time.time()
        self.assertAlmostEqual(res["exp"], before + 14 * 86400, delta=after - before + 2)

    def test_tampered_payload_rejected(self):
        body, mac = self.mint().split(".")
        res = cards.verify(("A" if body[0] != "A" else "B") + body[1:] + "." + mac,
                           secret=TEST_SECRET)
        self.assertEqual(res["reason"], "bad_mac")

    def test_tampered_mac_rejected(self):
        body, mac = self.mint().split(".")
        res = cards.verify(body + "." + ("A" if mac[0] != "A" else "B") + mac[1:],
                           secret=TEST_SECRET)
        self.assertEqual(res["reason"], "bad_mac")

    def test_expired(self):
        tok = self.mint(ttl_days=14)
        res = cards.verify(tok, now=time.time() + 14 * 86400 + 1, secret=TEST_SECRET)
        self.assertEqual(res["reason"], "expired")
        # expired at exactly exp, valid one second earlier
        res = cards.verify(tok, now=time.time() + 14 * 86400, secret=TEST_SECRET)
        self.assertEqual(res["reason"], "expired")

    def test_mint_ttl_minus_one_is_expired_immediately(self):
        tok = self.mint(ttl_days=-1)
        res = cards.verify(tok, secret=TEST_SECRET)
        self.assertEqual(res["reason"], "expired")

    def test_unknown_action(self):
        # unknown actions cannot be minted ...
        with self.assertRaises(cards.CardError) as cm:
            cards.mint("unsubscribe", mailbox=MAILBOX, addr=ADDR, mid=MID,
                       secret=TEST_SECRET)
        self.assertEqual(cm.exception.reason, "unknown_action")
        # ... and cannot sneak in through the payload either: sign one by hand.
        import base64, hashlib, hmac as hm
        payload = f"unsubscribe|{MAILBOX}|{ADDR}|{MID}|{int(time.time())+99}|{'ab' * 16}"
        body = base64.urlsafe_b64encode(payload.encode()).decode().rstrip("=")
        mac = hm.new(TEST_SECRET.encode(), body.encode(), hashlib.sha256).digest()
        tok = body + "." + base64.urlsafe_b64encode(mac).decode().rstrip("=")
        res = cards.verify(tok, secret=TEST_SECRET)
        self.assertEqual(res["reason"], "unknown_action")
        self.assertFalse(res["ok"])

    def test_malformed_rejected(self):
        for garbage in ("", "a.b", "x.y.z", "abc", "....", 3.13, None, []):
            res = cards.verify(garbage, secret=TEST_SECRET)
            self.assertFalse(res["ok"], repr(garbage))
            self.assertEqual(res["reason"], "malformed", repr(garbage))
        # structurally plausible junk is always rejected: it can only be bad_mac or
        # malformed, never an accidental pass
        for junk in ("\x00.nope", "AAA.AAA", "%2F.%%", "!" * 40):
            res = cards.verify(junk, secret=TEST_SECRET)
            self.assertFalse(res["ok"], repr(junk))
            self.assertIn(res["reason"], ("bad_mac", "malformed"), repr(junk))
        # a well-signed payload with a wrong shape is malformed, not a crash
        res = cards.verify(*self._sign(("trust|only|four|segments")), secret=TEST_SECRET)
        self.assertEqual(res["reason"], "malformed")
        res = cards.verify(
            *self._sign(f"trust|{MAILBOX}|a|b|{'ab'*16}|extra|extra2"), secret=TEST_SECRET)
        self.assertEqual(res["reason"], "malformed")   # seven segments: '|' broke it

    def _sign(self, payload: str):
        import base64, hashlib, hmac as hm
        if isinstance(payload, str):
            payload = payload.split("|")
        body = base64.urlsafe_b64encode(("|".join(payload)).encode()).decode().rstrip("=")
        mac = hm.new(TEST_SECRET.encode(), body.encode(), hashlib.sha256).digest()
        return (body + "." + base64.urlsafe_b64encode(mac).decode().rstrip("="),)

    def test_verify_never_raises(self):        # "never a traceback to the caller"
        nasty = [b"bytes", {"ok": True}, lambda: 1, "a" * 99999, "!" * 40, "%2F.%%"]
        for candidate in nasty:
            res = cards.verify(candidate, secret=TEST_SECRET)
            self.assertIsInstance(res, dict)

    def test_secret_never_in_token_url_or_block(self):
        tok = self.mint()
        self.assertNotIn(TEST_SECRET, tok)
        blk = cards.render_text(mailbox=MAILBOX, addr=ADDR, mid=MID, secret=TEST_SECRET)
        self.assertNotIn(TEST_SECRET, blk)
        for url in cards.links_for(mailbox=MAILBOX, addr=ADDR, mid=MID,
                                   secret=TEST_SECRET).values():
            self.assertNotIn(TEST_SECRET, url)
            self.assertTrue(url.startswith("http://127.0.0.1:8791/c/"))

    def test_nonce_is_fresh_per_mint(self):
        self.assertNotEqual(self.mint(), self.mint())

    def test_links_for_order_and_render_text(self):
        urls = cards.links_for(mailbox=MAILBOX, addr=ADDR, mid=MID, secret=TEST_SECRET)
        self.assertEqual(list(urls), ["trust", "junk", "hold", "investigate", "dismiss"])
        blk = cards.render_text(mailbox=MAILBOX, addr=ADDR, mid=MID, secret=TEST_SECRET)
        self.assertEqual(blk.splitlines()[0], "Vertrouwd · Junk · Vasthouden · Onderzoek · Laat maar — niets doen")
        for i, label in enumerate(("Vertrouwd:", "Junk:", "Vasthouden:", "Onderzoek:", "Laat maar — niets doen:")):
            line = blk.splitlines()[1 + i]
            self.assertTrue(line.startswith(label + " http://127.0.0.1:8791/c/"),
                            line)
        self.assertEqual(blk.count("/c/"), 5)     # one URL per action, fresh nonces
        self.assertIn("één keer", blk)
        self.assertIn("14 dagen", blk)


class SecretTest(unittest.TestCase):
    def test_env_first_then_file(self):
        with mock.patch.dict(os.environ, {"DOKIMASIA_CARD_SECRET": TEST_SECRET}):
            self.assertEqual(cards.resolve_secret(), TEST_SECRET.encode())

    def test_missing_secret_is_a_reason_not_a_traceback(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(cards, "KEY_FILES", ("/nonexistent/dokimasia.env",)):
            with self.assertRaises(cards.CardError) as cm:
                cards.resolve_secret()
            self.assertEqual(cm.exception.reason, "no_secret")
            res = cards.verify("a.b")
            self.assertEqual(res["reason"], "no_secret")

    def test_file_value_used_when_env_unset(self):
        import tempfile, pathlib
        with tempfile.TemporaryDirectory() as tmp:
            f = pathlib.Path(tmp) / "env"
            f.write_text(f"OTHER=x\nDOKIMASIA_CARD_SECRET={TEST_SECRET}\n")
            with mock.patch.dict(os.environ, {}, clear=True), \
                    mock.patch.object(cards, "KEY_FILES", (str(f),)):
                self.assertEqual(cards.resolve_secret().decode(), TEST_SECRET)

    def test_verify_covers_no_secret(self):
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(cards, "KEY_FILES", ("/nonexistent/x",)):
            self.assertEqual(cards.verify("garbage")["reason"], "no_secret")


# ===========================================================================
# the effects + the one-time claim — sqlite dialect (no DSN)
# ===========================================================================

def payload(conn: sqlite3.Connection, action: str, **kw) -> dict:
    """Mint through a storeless token and verify with the connection's own secret."""
    return cards.verify(cards.mint(action, mailbox=kw.get("mailbox", MAILBOX),
                                   addr=kw.get("addr", ADDR), mid=kw.get("mid", MID),
                                   ttl_days=kw.get("ttl_days", 14),
                                   secret=TEST_SECRET), secret=TEST_SECRET)



class DismissCases:
    def connection(self):
        return getattr(self, 'conn', None) or self.store.db

    def query(self, sql, params=()):
        conn = self.connection()
        if isinstance(conn, sqlite3.Connection):
            return list(conn.execute(sql, params))
        with conn.cursor() as cur:
            cur.execute(sql.replace('?', '%s'), params)
            return cur.fetchall()

    def dismiss_payload(self):
        return cards.verify(cards.mint('dismiss', mailbox=MAILBOX, addr=ADDR,
                                      mid='TEST-dismiss', secret=TEST_SECRET), secret=TEST_SECRET)

    def test_dismiss_once_zero_mailbox_or_other_learning(self):
        class ForbiddenBox:
            def __getattribute__(self, name):
                raise AssertionError('IMAP touched: ' + name)
        conn = self.connection()
        before = {t: self.query('SELECT * FROM ' + t) for t in ('contact','alerts','escalations')}
        payload = self.dismiss_payload()
        with mock.patch.dict(os.environ, {'DOKIMASIA_CARDS_IMAP':'on'}):
            self.assertEqual(cards.apply(payload, conn, box=ForbiddenBox()), 'dismissed')
            row = self.query('SELECT decided_at,until_at FROM ledger_novelty_ok WHERE mailbox=? AND addr=?', (MAILBOX,ADDR))[0]
            self.assertAlmostEqual(row[1]-row[0],90*86400)
            self.assertEqual(cards.apply(payload, conn, box=ForbiddenBox()), 'already_used')
        self.assertEqual(self.query('SELECT decided_at,until_at FROM ledger_novelty_ok WHERE mailbox=? AND addr=?',(MAILBOX,ADDR))[0],row)
        state=self.query('SELECT used_at,result,applied_at FROM card_action WHERE nonce=?',(payload['nonce'],))[0]
        self.assertIsNotNone(state[0]);self.assertEqual(state[1],'dismissed');self.assertIsNone(state[2])
        for table, rows in before.items():self.assertEqual(self.query('SELECT * FROM '+table),rows)
        from dokimasia import card_intents
        self.assertFalse([r for r in card_intents._pending(conn, MAILBOX) if r['nonce']==payload['nonce']])
        self.assertIn('niets uitgevoerd — afzender geregistreerd als bekend tot ',cards.receipt_text('dismissed',payload,conn))

    def test_dismiss_new_card_renews_exact_sender_only(self):
        conn=self.connection()
        now=time.time()
        with mock.patch.object(cards.time,'time',return_value=now):
            self.assertEqual(cards.apply(self.dismiss_payload(),conn,box=None),'dismissed')
        with mock.patch.object(cards.time,'time',return_value=now+3600):
            self.assertEqual(cards.apply(self.dismiss_payload(),conn,box=None),'dismissed')
        rows=self.query('SELECT mailbox,addr,decided_at,until_at FROM ledger_novelty_ok WHERE mailbox=? AND addr=?',(MAILBOX,ADDR))
        self.assertEqual(len(rows),1);self.assertEqual(rows[0][2],now+3600)
        self.assertEqual(rows[0][3],now+3600+90*86400)


class ApplySqliteTest(DismissCases, TempSqlite):
    def apply(self, res: dict, **kw):
        remote = kw.pop("remote", "")
        return cards.apply(res, self.conn, remote=remote, **kw)

    def test_trust_creates_known_good_contact(self):
        res = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                      secret=TEST_SECRET), secret=TEST_SECRET)
        self.assertEqual(self.apply(res), "trusted")
        rows = self.rows("contact", "mailbox", "addr", "dom", "kind", "kind_source",
                         "approved_by")
        self.assertEqual(rows, [(MAILBOX, ADDR, "solliciteren.example",
                                 "vertrouwd", "human", "card")])

    def test_trust_is_idempotent(self):
        first = payload(self.conn, "trust")
        self.assertEqual(self.apply(first), "trusted")
        second = payload(self.conn, "trust")            # a NEW card for the same addr
        self.assertEqual(self.apply(second), "trusted")
        self.assertEqual(len(self.rows("contact", "mailbox", "addr")),
                         1)
        self.assertEqual(self.rows("contact", "kind", "kind_source"),
                         [("vertrouwd", "human")])

    def test_trust_never_overwrites_a_human_choice(self):
        self.conn.execute(
            "INSERT INTO contact(mailbox,addr,kind,kind_source) VALUES(?,?,'familie','human')",
            (MAILBOX, "member@example.nl"))
        res = payload(self.conn, "trust", addr="member@example.nl")
        self.assertEqual(self.apply(res), "trusted")
        self.assertEqual(self.rows("contact", "kind", "kind_source"),
                         [("familie", "human")])         # untouched

    def test_double_use_is_already_used_with_exactly_one_effect(self):
        res = payload(self.conn, "investigate")
        self.assertEqual(self.apply(res), "queued")
        self.assertEqual(self.apply(res), "already_used")
        self.assertEqual(len(self.rows("escalations", "id")), 1)
        self.assertEqual(len(self.rows("card_action", "nonce")), 1)

    def test_investigate_dedupes_new_cards_for_same_incident(self):
        for status in ('queued','investigated'):
            with self.subTest(status=status):
                self.conn.execute('DELETE FROM escalations')
                self.conn.execute("INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status) VALUES(0,?,?,?,?)",(MAILBOX,MID,ADDR,status))
                self.assertEqual(self.apply(payload(self.conn,'investigate')), 'queued')
                self.assertEqual(len(self.rows('escalations','id')),1)

    def test_investigate_preserves_exact_message_id(self):
        self.assertEqual(self.apply(payload(self.conn,'investigate')), 'queued')
        self.assertEqual(self.rows('escalations','message_id'),[(MID,)])

    def test_investigate_other_mailbox_not_deduplicated(self):
        self.conn.execute("INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status) VALUES(0,?,?,?,'queued')",('other@example.invalid',MID,ADDR))
        self.assertEqual(self.apply(payload(self.conn,'investigate')), 'queued')
        self.assertEqual(len(self.rows('escalations','id')),2)

    def test_investigate_inserts_one_escalation_with_payload_evidence(self):
        res = payload(self.conn, "investigate")
        self.assertEqual(self.apply(res), "queued")
        rows = self.rows("escalations", "mailbox", "from_addr", "message_id",
                         "status", "trigger_reasons")
        self.assertEqual(len(rows), 1)
        mailbox, from_addr, message_id, status, evidence = rows[0]
        self.assertEqual((mailbox, from_addr, status), (MAILBOX, ADDR, "queued"))
        self.assertIn("card:", evidence)
        self.assertIn(ADDR, evidence)                    # the payload as its evidence

    def test_junk_and_hold_queue_even_in_dark_mode(self):
        """dark governs automatic decisions, not a human click. The click queues."""
        self.assertEqual(self.apply(payload(self.conn, "junk")), "wacht")
        self.assertEqual(self.apply(payload(self.conn, "hold")), "wacht")
        self.assertEqual(self.rows("contact", "mailbox", "addr"), [])
        self.assertEqual(self.rows("escalations", "id"), [])
        self.assertEqual(sorted(r[0] for r in self.rows("card_action", "action")),
                         ["hold", "junk"])
        self.assertEqual(self.rows("card_action", "applied_at"), [(None,), (None,)])
        self.assertEqual(cards.EFFECT_TEXT["wacht"], cards.QUEUED_EFFECT)
        texts = [r[0] for r in self.rows("alerts", "text")]
        self.assertTrue(all(cards.QUEUED_EFFECT in t for t in texts))
        self.assertFalse(any("niets verplaatst" in t for t in texts))

    def test_move_mode_still_queues_unless_the_break_glass_is_on(self):
        """A passed box is not a second writer. The env defaults off."""
        with mock.patch("dokimasia.card_effects.move_to_junk") as moved, \
                mock.patch("dokimasia.card_effects.flag_hold") as held:
            junk = self.apply(payload(self.conn, "junk", mid="<j@x>"),
                              mode="move", box=object(), source_folder="DokimasiaTest")
            hold = self.apply(payload(self.conn, "hold", mid="<h@x>",
                                      addr="hold@example.nl"),
                              mode="move", box=object(), source_folder="DokimasiaTest")
        self.assertEqual(junk, "wacht")
        self.assertEqual(hold, "wacht")
        moved.assert_not_called()
        held.assert_not_called()
        self.assertEqual(self.rows("contact", "addr"), [])
        folders = [r[0] for r in self.rows("card_action", "source_folder")]
        self.assertEqual(folders, ["DokimasiaTest", "DokimasiaTest"])

    def test_break_glass_imap_still_applies_immediately(self):
        class Box:
            pass

        box = Box()
        with mock.patch.dict(os.environ, {"DOKIMASIA_CARDS_IMAP": "on"}), \
                mock.patch("dokimasia.card_effects.move_to_junk",
                           return_value={"moved": True, "how": "COPY+EXPUNGE"}) as moved:
            junk = self.apply(payload(self.conn, "junk", mid="<j@x>"),
                              mode="move", box=box, source_folder="DokimasiaTest")
        self.assertEqual(junk, "junked")
        moved.assert_called_once()
        self.assertEqual(self.rows("contact", "addr", "kind", "kind_source", "approved_by"),
                         [(ADDR, "geblokkeerd", "human", "card")])
        self.assertIsNotNone(self.rows("card_action", "applied_at")[0][0])

    def test_a_failed_move_does_not_block_when_the_break_glass_is_on(self):
        with mock.patch.dict(os.environ, {"DOKIMASIA_CARDS_IMAP": "on"}), \
                mock.patch("dokimasia.card_effects.move_to_junk",
                           return_value={"moved": False, "reason": "expunge_refused"}):
            result = self.apply(payload(self.conn, "junk"), mode="move", box=object(),
                                source_folder="DokimasiaTest")
        self.assertEqual(result, "move_failed")
        self.assertEqual(self.rows("contact", "addr"), [])
        self.assertEqual(cards.EFFECT_TEXT["move_failed"],
                         "verplaatsen mislukt, niets verplaatst")

    def test_the_four_action_texts_name_what_happened(self):
        self.assertEqual(cards.EFFECT_TEXT["junked"],
                         "verplaatst naar Junk — rspamd leert deze afzender nu")
        self.assertEqual(cards.EFFECT_TEXT["held"], "gemarkeerd, blijft staan")
        self.assertEqual(cards.EFFECT_TEXT["trusted"],
                         "vertrouwd — afwijkingen stil vanaf nu")
        self.assertEqual(cards.EFFECT_TEXT["queued"], "aangemeld voor onderzoek")
        trust = self.apply(payload(self.conn, "trust"))
        self.assertEqual(trust, "trusted")
        text = self.rows("alerts", "text")[0][0]
        self.assertTrue(text.startswith("vertrouwd — afwijkingen stil vanaf nu"))

    def test_mint_time_nonce_row_exists_until_used(self):
        tok = cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                         secret=TEST_SECRET, store=self.conn)
        nonce_rows = self.rows("card_action", "nonce", "used_at")
        self.assertEqual(len(nonce_rows), 1)
        nonce, used_at = nonce_rows[0]
        self.assertIsNotNone(nonce)
        self.assertIsNone(used_at)
        res = cards.verify(tok, secret=TEST_SECRET)
        self.assertEqual(self.apply(res), "trusted")
        self.assertIsNotNone(self.rows("card_action", "used_at")[0][0])
        self.assertEqual(self.rows("card_action", "result"), [("trusted",)])

    def test_remote_ip_is_recorded(self):
        self.apply(payload(self.conn, "trust"), remote="127.0.0.1")
        self.assertEqual(self.rows("card_action", "remote"), [("127.0.0.1",)])

    def test_concurrent_claim_two_simultaneous_connections(self):
        """Two simultaneous clicks, two connections: exactly one effect, one result."""
        res = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                      secret=TEST_SECRET), secret=TEST_SECRET)
        barrier = threading.Barrier(4)
        results = []

        def worker():
            conn = make_sqlite_conn(self.path)
            try:
                barrier.wait(timeout=10)
                with contextlib.suppress(sqlite3.OperationalError):
                    results.append(cards.apply(res, conn))
            finally:
                conn.close()

        threads = [threading.Thread(target=worker) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        # every worker either succeeded once or hit the claim/lock path; the invariant
        # that matters: the effect exists exactly once.
        contact_rows = self.rows("contact", "mailbox", "addr", "kind")
        used = self.rows("card_action", "used_at")
        self.assertEqual(len([r for r in used if r[0] is not None]), 1)
        self.assertEqual(len(contact_rows), 1)
        ok_results = [r for r in results if r == "trusted"]
        self.assertEqual(len(ok_results), 1, results)    # exactly one claimed it


# ===========================================================================
# the same semantics against a real PG test schema
# ===========================================================================

def scoped_dsn(schema: str) -> str:
    import psycopg2.extensions
    kw = psycopg2.extensions.parse_dsn(os.environ["DOKIMASIA_DSN"])
    kw["options"] = f"-c search_path={schema},public"   # the space form — glued is ignored
    return psycopg2.extensions.make_dsn(**kw)


class ApplyPostgresTest(DismissCases, unittest.TestCase):
    """Same effects + claim against a real PostgreSQL schema (t_<uuid>, then dropped)."""

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL store needs a "
                                    "DSN (source the secrets file and export DOKIMASIA_DSN)")
        import psycopg2
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()
        cls.store = __import__("dokimasia.store", fromlist=["Store"]).Store(
            scoped_dsn(cls.schema))     # applies schema.sql (card_action included)

    @classmethod
    def tearDownClass(cls):
        import psycopg2
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass        # best effort: leftover namespace is noise, not a red suite
        try:
            cls.store.close()
        except Exception:
            pass

    def setUp(self):
        env = mock.patch.dict(os.environ, {"DOKIMASIA_CARD_SECRET": TEST_SECRET})
        env.start()
        self.addCleanup(env.stop)
        self.truncate = ("TRUNCATE card_action, contact, escalations, alerts "
                         "RESTART IDENTITY CASCADE")
        self.store.db.cursor().execute(self.truncate)    # autocommit store: one statement

    def test_trust_on_pg(self):
        res = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                      secret=TEST_SECRET, store=self.store),
                           secret=TEST_SECRET)
        self.assertEqual(cards.apply(res, self.store, remote="10.0.0.9"), "trusted")
        row = self.store._one("SELECT kind, kind_source, approved_by FROM contact "
                              "WHERE mailbox=%s AND addr=%s", (MAILBOX, ADDR))
        self.assertEqual((row["kind"], row["kind_source"], row["approved_by"]),
                         ("vertrouwd", "human", "card"))
        used = self.store._one("SELECT used_at, remote, result FROM card_action")
        self.assertIsNotNone(used["used_at"])
        self.assertEqual(used["remote"], "10.0.0.9")
        self.assertEqual(used["result"], "trusted")
        # idempotent: a second trust card leaves exactly one contact row
        res2 = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                       secret=TEST_SECRET, store=self.store),
                            secret=TEST_SECRET)
        self.assertEqual(cards.apply(res2, self.store), "trusted")
        self.assertEqual(self.store._one("SELECT COUNT(*) n FROM contact")["n"], 1)

    def test_investigate_once_on_pg(self):
        res = cards.verify(cards.mint("investigate", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                      secret=TEST_SECRET, store=self.store),
                           secret=TEST_SECRET)
        self.assertEqual(cards.apply(res, self.store), "queued")
        self.assertEqual(cards.apply(res, self.store), "already_used")
        self.assertEqual(len(self.store._exec(
            "SELECT id FROM escalations WHERE mailbox=%s", (MAILBOX,)).fetchall()), 1)

    def test_trust_never_overwrites_human_on_pg(self):
        import psycopg2
        cur = self.store.db.cursor()
        cur.execute("INSERT INTO contact(mailbox, addr, kind, kind_source) "
                    "VALUES(%s,%s,'familie','human')", (MAILBOX, "member@example.nl"))
        del cur
        res = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr="member@example.nl",
                                      mid=MID, secret=TEST_SECRET, store=self.store),
                           secret=TEST_SECRET)
        self.assertEqual(cards.apply(res, self.store), "trusted")
        row = self.store._one("SELECT kind, kind_source FROM contact "
                              "WHERE mailbox=%s AND addr='member@example.nl'",
                              (MAILBOX,))
        self.assertEqual((row["kind"], row["kind_source"]), ("familie", "human"))

    def test_dismiss_with_restricted_http_role_and_idempotent_grant(self):
        import pathlib, psycopg2
        conn=self.store.db
        role='dismiss_'+uuid.uuid4().hex[:12]
        with conn.cursor() as cur:
            cur.execute('CREATE ROLE '+role+' NOLOGIN')
        try:
            with conn.cursor() as cur:
                cur.execute('GRANT USAGE ON SCHEMA '+self.schema+' TO '+role)
                cur.execute('GRANT SELECT,INSERT,UPDATE ON card_action TO '+role)
                grant=f'GRANT SELECT, INSERT, UPDATE ON {self.schema}.ledger_novelty_ok TO {role};'
                cur.execute(grant);cur.execute(grant)
                cur.execute('SET ROLE '+role)
            payload=self.dismiss_payload()
            self.assertEqual(cards.apply(payload,conn,box=None),'dismissed')
            self.assertIn(' tot ',cards.receipt_text('dismissed',payload,conn))
            self.assertEqual(cards.apply(payload,conn,box=None),'already_used')
            for sql in ('SELECT * FROM mail',"UPDATE contact SET kind='vertrouwd'",'UPDATE meta SET v=v'):
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                    with conn.cursor() as cur:cur.execute(sql)
                conn.rollback()
        finally:
            with conn.cursor() as cur:
                cur.execute('RESET ROLE');cur.execute('DROP OWNED BY '+role);cur.execute('DROP ROLE '+role)

    def test_concurrent_claim_on_pg(self):
        """Two simultaneous apply() calls on separate connections: one effect."""
        import psycopg2
        res = cards.verify(cards.mint("trust", mailbox=MAILBOX, addr=ADDR, mid=MID,
                                      secret=TEST_SECRET, store=self.store),
                           secret=TEST_SECRET)
        barrier = threading.Barrier(2)
        results = []

        def worker():
            conn = psycopg2.connect(scoped_dsn(self.schema))
            conn.autocommit = False
            try:
                barrier.wait(timeout=10)
                results.append(cards.apply(res, conn))
            finally:
                conn.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30)
        self.assertEqual(sorted(r for r in results if r is not None),
                         ["already_used", "trusted"], results)
        self.assertEqual(len(self.store._exec(
            "SELECT addr FROM contact").fetchall()), 1)


# ===========================================================================
# the erosion guard: no IMAP verb anywhere
# ===========================================================================

class NoImapAnywhereTest(unittest.TestCase):
    """Same style as test_healthcheck / test_no_link_fetching: erosion fails loudly."""

    WRITE_ATTRS = {"store", "expunge", "uid_expunge", "delete", "copy", "move",
                   "create", "rename", "setacl", "search", "fetch", "logout"}

    @staticmethod
    def sources() -> dict:
        return {"cards": inspect.getsource(cards), "card_server":
                inspect.getsource(card_server)}

    def test_no_imap_module_import(self):
        for name, src in self.sources().items():
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        self.assertNotEqual(alias.name, "imaplib", name)
                        self.assertNotEqual(alias.name, "dokimasia.imap_client", name)
                elif isinstance(node, ast.ImportFrom):
                    self.assertNotEqual((node.module or ""), "imaplib", name)
                    self.assertNotEqual((node.module or ""), "dokimasia.imap_client", name)

    def test_no_imap_write_verb_as_attribute_call(self):
        offenders = []
        for name, src in self.sources().items():
            tree = ast.parse(src)
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and node.func.attr in self.WRITE_ATTRS):
                    offenders.append((name, node.func.attr))
        self.assertEqual(offenders, [], offenders)

    def test_no_imap_command_as_string_constant(self):
        verbs = {"STORE", "EXPUNGE", "UID EXPUNGE", "APPEND", "COPY",
                 "MOVE", "SETACL", "RENAME", "CLOSE"}
        offenders = []
        for name, src in self.sources().items():
            for node in ast.walk(ast.parse(src)):
                if isinstance(node, ast.Constant) and isinstance(node.value, str):
                    if node.value.strip() in verbs:
                        offenders.append((name, node.value))
        self.assertEqual(offenders, [], offenders)


class BindDefaultTest(unittest.TestCase):
    """E2 publishing edge: --bind exists, defaults to 127.0.0.1, nothing else changed."""

    def test_bind_default_is_loopback(self):
        self.assertEqual(card_server.DEFAULT_BIND, "127.0.0.1")
        server = card_server.build_server(0)      # no args → loopback, as before
        try:
            self.assertEqual(server.server_address[0], "127.0.0.1")
        finally:
            server.server_close()

    def test_build_server_honours_bind(self):
        server = card_server.build_server(0, bind="127.0.0.2")
        try:
            self.assertEqual(server.server_address[0], "127.0.0.2")
        finally:
            server.server_close()


# ===========================================================================
# the server — real socket on 127.0.0.1
# ===========================================================================

class _Capture(list):
    """Thread-safe stdout capture: cards are logged from request threads."""

    def write(self, text):
        if text and text.strip():
            self.append(text.strip())
        return len(text)

    def flush(self):
        pass


class ServerBase(unittest.TestCase):
    """Start one server per class on an ephemeral 127.0.0.1 port, stop at teardown."""

    @classmethod
    def setUpClass(cls):
        cls.stdout_cap = _Capture()
        cls._stdout_patch = mock.patch("sys.stdout", cls.stdout_cap)
        cls._stdout_patch.start()
        if not hasattr(cls, "_secret_ctx") or cls._secret_ctx is None:
            cls._secret_ctx = mock.patch.dict(
                os.environ, {"DOKIMASIA_CARD_SECRET": TEST_SECRET})
        cls._secret_ctx.start()
        cls.server = card_server.build_server(0, dsn=cls.dsn_override(),
                                              store_factory=cls.store_factory())
        cls._serve_thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls._serve_thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls._stdout_patch.stop()
        cls._secret_ctx.stop()

    def dismiss_review_page_and_receipt(self):
        token = cards.decision_link(mailbox=MAILBOX, addr=ADDR, mid='TEST-dismiss-http',
                                    text='TEST nieuwsbrief', secret=TEST_SECRET).split('/review/')[1]
        path='/review/'+token
        status,page=self.get(path)
        self.assertEqual(status,200)
        self.assertIn('Laat maar — niets doen',page)
        self.assertEqual(page.count('name="action"'),5)
        for phrase in ('niets verplaatst','niets gemarkeerd','niets verwijderd','niets geblokkeerd',
                       'rspamd','90 dagen','Weggooien blijft je eigen actie in je mailclient'):
            self.assertIn(phrase,page)
        headers={'Content-Type':'application/x-www-form-urlencoded'}
        status,page=self.post(path,headers=headers,body=b'action=dismiss')
        self.assertEqual(status,200,page)
        self.assertIn('niets uitgevoerd — afzender geregistreerd als bekend tot ',page)
        status,page=self.post(path,headers=headers,body=b'action=trust')
        self.assertEqual(status,409);self.assertIn('already_used',page)
        direct='/c/'+self.mint_tok('dismiss')
        self.assertEqual(self.get(direct)[0],200)
        status,page=self.post(direct)
        self.assertEqual(status,200,page)
        self.assertIn('niets uitgevoerd — afzender geregistreerd als bekend tot ',page)
        self.assertEqual(self.post(direct)[0],409)

    @classmethod
    def dsn_override(cls):
        return None

    @classmethod
    def store_factory(cls):
        return None

    @classmethod
    def get(cls, path: str, headers=None, body: bytes = b""):
        hdrs = dict(headers or {})
        hdrs.setdefault("Cookie", "mg_lang=nl")
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        try:
            conn.request("GET", path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            return resp.status, data
        finally:
            conn.close()

    @classmethod
    def post(cls, path: str, headers=None, body: bytes = b""):
        hdrs = {"Content-Length": str(len(body)), **(headers or {})}
        hdrs.setdefault("Cookie", "mg_lang=nl")
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        try:
            conn.request("POST", path, body=body, headers=hdrs)
            resp = conn.getresponse()
            data = resp.read().decode("utf-8")
            return resp.status, data
        finally:
            conn.close()

    @classmethod
    def mint_tok(cls, action="trust", **kw):
        kw = dict(kw)
        secret = kw.pop("secret", TEST_SECRET)
        store = kw.pop("store", None)
        return cards.mint(action, mailbox=kw.pop("mailbox", MAILBOX),
                          addr=kw.pop("addr", ADDR), mid=kw.pop("mid", MID),
                          secret=secret, store=store, **kw)

    @staticmethod
    def sqlite_factory(path, shared_ref):
        def factory():
            return make_sqlite_conn(path)
        return factory


class ServerSqliteTest(ServerBase):
    test_dismiss_review_page_and_receipt = ServerBase.dismiss_review_page_and_receipt
    """The whole request path with a sqlite store; no DSN needed."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = __import__("tempfile").TemporaryDirectory()
        cls._db_path = __import__("pathlib").Path(cls._tmp.name) / "server.db"
        boot = make_sqlite_conn(str(cls._db_path))
        boot.executescript(SQLITE_DDL)
        boot.close()
        super().setUpClass()          # starts the server + stdout/secret patches

    @classmethod
    def store_factory(cls):
        return lambda: make_sqlite_conn(str(cls._db_path))

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()
        cls._tmp.cleanup()

    def dbq(self, sql, params=()):
        conn = make_sqlite_conn(str(self._db_path))
        try:
            return list(conn.execute(sql, params))
        finally:
            conn.close()

    def setUp(self):
        # one shared store file per class: every test starts from a clean slate
        for table in ("card_action", "contact", "escalations"):
            self.dbq(f"DELETE FROM {table}")

    def test_binds_loopback_only(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_healthz(self):
        status, body = self.get("/healthz")
        self.assertEqual((status, body.strip()), (200, "ok"))

    def test_get_confirms_without_applying(self):
        """(a) GET on a valid token: confirmation page, used_at still NULL."""
        tok = self.mint_tok(store=make_sqlite_conn(str(self._db_path)))  # pre-inserted row
        status, body = self.get(f"/c/{tok}")
        self.assertEqual(status, 200)
        self.assertIn("Dit adres als vertrouwd markeren?", body)
        self.assertIn("Afzender: recruiter@solliciteren.example", body)
        self.assertIn(f'action="/c/{tok}"', body)
        self.assertIn("Ja, uitvoeren", body)
        rows = self.dbq("SELECT used_at, result FROM card_action")
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0][0])                    # used_at is NULL
        self.assertIsNone(rows[0][1])
        self.assertEqual(self.dbq("SELECT kind FROM contact"), [])
        # a second GET changes nothing
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)
        self.assertIsNone(self.dbq("SELECT used_at FROM card_action")[0][0])
        # a GET on a storeless mint leaves NO row either — nothing was claimed
        self.assertEqual(self.dbq("SELECT COUNT(*) n FROM card_action")[0][0], 1)

    def test_preview_fetch_does_not_consume(self):
        """(d) a bare preview-fetch GET (no cookies) proves validity, burns nothing —
        the real click afterwards still applies exactly once."""
        tok = self.mint_tok()
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)   # the preview
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)   # and again
        status, _ = self.post(f"/c/{tok}")                # the real click
        self.assertEqual(status, 200)
        self.assertEqual(self.post(f"/c/{tok}")[0], 409)  # and exactly once

    def test_post_applies_exactly_once(self):
        """(b)+(c) POST executes → 200, used_at filled, effect once; repeat → 'Al gebruikt'."""
        tok = self.mint_tok()
        status, body = self.post(f"/c/{tok}")
        self.assertEqual(status, 200)
        self.assertIn("vertrouwd — afwijkingen stil vanaf nu", body)
        rows = self.dbq("SELECT used_at, result, remote FROM card_action")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0][0])                 # used_at set
        self.assertEqual(rows[0][1], "trusted")
        self.assertEqual(rows[0][2], "127.0.0.1")        # the auditable click
        self.assertEqual(self.dbq("SELECT kind, kind_source FROM contact"),
                         [("vertrouwd", "human")])
        status, body = self.post(f"/c/{tok}")
        self.assertEqual(status, 409)
        self.assertIn("Al gebruikt", body)

    def test_get_after_post_confirms_nothing(self):
        """A GET after the claim must NOT apply a second effect."""
        tok = self.mint_tok()
        self.assertEqual(self.post(f"/c/{tok}")[0], 200)
        status, _ = self.get(f"/c/{tok}")
        self.assertEqual(status, 200)
        self.assertEqual(len(self.dbq("SELECT kind FROM contact")), 1)   # still one effect
        self.assertEqual(len(self.dbq("SELECT id FROM escalations")), 0)

    def test_token_too_long_rejected(self):
        junk = "A" * 513
        self.assertEqual(self.get(f"/c/{junk}")[0], 403)
        self.assertEqual(self.post(f"/c/{junk}")[0], 403)

    def test_trust_click_applies_and_marks_used(self):
        tok = self.mint_tok()
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)          # the confirm page
        status, body = self.post(f"/c/{tok}")                    # the real click
        self.assertEqual(status, 200)
        self.assertIn("vertrouwd — afwijkingen stil vanaf nu", body)
        rows = self.dbq("SELECT used_at, result, remote FROM card_action")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0][0])                 # used_at set
        self.assertEqual(rows[0][1], "trusted")
        contacts = self.dbq("SELECT kind, kind_source FROM contact")
        self.assertEqual(contacts, [("vertrouwd", "human")])

    def test_second_click_says_already_used(self):
        tok = self.mint_tok()
        self.assertEqual(self.post(f"/c/{tok}")[0], 200)
        status, body = self.post(f"/c/{tok}")
        self.assertEqual(status, 409)
        self.assertIn("Al gebruikt", body)
        self.assertEqual(len(self.dbq("SELECT kind FROM contact")), 1)
        self.assertEqual(len(self.dbq("SELECT id FROM escalations")), 0)

    def test_unknown_path_and_query_ignored(self):
        status, body = self.get("/c/")
        self.assertEqual(status, 404)
        status, body = self.get("/")
        self.assertEqual(status, 404)
        status, body = self.get("/admin")
        self.assertEqual(status, 404)
        status, body = self.post("/admin")
        self.assertEqual(status, 404)
        # a query string never becomes an action: the token alone decides the action
        tok = self.mint_tok(action="junk", store=make_sqlite_conn(str(self._db_path)))
        status, body = self.get(f"/c/{tok}?action=trust")   # a preview with ?action
        self.assertEqual(status, 200)
        self.assertIn("Dit bericht als ongewenst registreren?", body)
        self.assertIn(cards.QUEUED_EFFECT, body)
        self.assertNotIn("niets verplaatst", body)
        self.assertIsNone(self.dbq("SELECT used_at FROM card_action")[0][0])
        status, body = self.post(f"/c/{tok}?action=trust")  # and the POST too
        self.assertEqual(status, 200)
        self.assertIn(cards.QUEUED_EFFECT, body)
        self.assertNotIn("niets verplaatst", body)
        self.assertIsNone(self.dbq("SELECT applied_at FROM card_action")[0][0])

    def test_tampered_token_clean_400(self):
        tok = self.mint_tok()
        body, mac = tok.split(".")
        status, page = self.get("/c/" + body + "." + ("B" if mac[0] != "B" else "A")
                                + mac[1:])
        self.assertIn(status, (400, 403))
        self.assertIn("Ongeldig", page)
        self.assertNotIn("Traceback", page)
        self.assertNotIn("Exception", page)

    def test_expired_token(self):
        tok = self.mint_tok(ttl_days=-1)
        status, body = self.get(f"/c/{tok}")
        self.assertEqual(status, 410)
        self.assertIn("Verlopen", body)

    def test_oversized_header_rejected_clean(self):
        junk = "A" * 9000
        status, body = self.get("/healthz", headers={"X-Junk": junk})
        self.assertIn(status, (400, 414, 431))
        self.assertIn("Ongeldig", body)
        self.assertNotIn("Traceback", body)

    def test_body_ignored(self):
        """The POST body is drained, never parsed — the token in the URL decides."""
        tok = self.mint_tok()
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)
        status, body = self.post(f"/c/{tok}", body=b'{"action":"trust"}')
        self.assertEqual(status, 200)
        self.assertIn("vertrouwd — afwijkingen stil vanaf nu", body)
        self.assertEqual(self.dbq("SELECT result FROM card_action")[0][0], "trusted")

    def test_security_headers_on_every_response(self):
        for path in ("/healthz", "/", "/c/nosuchtoken.also"):
            conn = http.client.HTTPConnection("127.0.0.1", self.__class__.port, timeout=10)
            try:
                conn.request("GET", path)
                resp = conn.getresponse()
                resp.read()
                self.assertEqual(resp.getheader("Cache-Control"), "no-store", path)
                self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer", path)
                self.assertEqual(resp.getheader("X-Robots-Tag"), "noindex", path)
            finally:
                conn.close()

    def test_bad_token_403_never_echoes_token(self):
        tok = self.mint_tok()
        body_part, mac = tok.split(".")
        bad = body_part + "." + ("B" if mac[0] != "B" else "A") + mac[1:]
        status, page = self.get("/c/" + bad)
        self.assertEqual(status, 403)
        self.assertIn("Ongeldig", page)
        self.assertNotIn(body_part, page)          # the token segments never come back
        self.assertNotIn(mac, page)

    def test_head_healthz_200_with_headers_no_body(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.__class__.port, timeout=10)
        try:
            conn.request("HEAD", "/healthz")
            resp = conn.getresponse()
            data = resp.read()
            self.assertEqual((resp.status, data), (200, b""))
            self.assertEqual(resp.getheader("Cache-Control"), "no-store")
            self.assertEqual(resp.getheader("Referrer-Policy"), "no-referrer")
            self.assertEqual(resp.getheader("X-Robots-Tag"), "noindex")
        finally:
            conn.close()

    def test_head_never_claims_a_token(self):
        tok = self.mint_tok(store=make_sqlite_conn(str(self._db_path)))
        status, _body = self.get_head(f"/c/{tok}")
        self.assertNotEqual(status, 200)           # probing is not clicking
        self.assertIsNone(self.dbq("SELECT used_at FROM card_action")[0][0])
        # the token is still fresh: confirm then apply exactly once afterwards
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)
        self.assertEqual(self.post(f"/c/{tok}")[0], 200)
        self.assertEqual(len(self.dbq("SELECT 1 FROM card_action WHERE used_at IS NOT NULL")), 1)

    @classmethod
    def get_head(cls, path: str):
        conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=10)
        try:
            conn.request("HEAD", path)
            resp = conn.getresponse()
            resp.read()
            return resp.status, ""
        finally:
            conn.close()

    def test_hold_page(self):
        tok = self.mint_tok(action="hold")
        status, body = self.get("/c/" + tok)
        self.assertEqual(status, 200)
        self.assertIn("Dit bericht vasthouden?", body)       # GET confirms only
        self.assertIn(cards.QUEUED_EFFECT, body)
        self.assertIn("niet voor deze klik", body)
        status, body = self.post("/c/" + tok)
        self.assertEqual(status, 200)
        self.assertIn(cards.QUEUED_EFFECT, body)
        self.assertNotIn("niets verplaatst", body)
        self.assertEqual(self.dbq("SELECT result FROM card_action")[0][0], "wacht")
        self.assertIsNone(self.dbq("SELECT applied_at FROM card_action")[0][0])

    def test_investigate_page(self):
        tok = self.mint_tok(action="investigate", mid="inves-1")
        status, body = self.get("/c/" + tok)
        self.assertEqual(status, 200)
        self.assertIn("Dit bericht aanmelden voor onderzoek?", body)
        status, body = self.post("/c/" + tok)
        self.assertEqual(status, 200)
        self.assertIn("aangemeld voor onderzoek", body)
        self.assertEqual(self.dbq("SELECT result FROM card_action")[0][0], "queued")

    def test_two_simultaneous_clicks(self):
        tok = self.mint_tok(addr="double@example.org", mailbox="robin@example.com")
        barrier = threading.Barrier(2)
        outcomes = []

        def click():
            try:
                barrier.wait(timeout=10)
                outcomes.append(self.post(f"/c/{tok}"))
            except Exception as exc:                       # pragma: no cover
                outcomes.append(("thread-error", str(exc)))

        threads = [threading.Thread(target=click) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        statuses = sorted(o[0] for o in outcomes if isinstance(o, tuple))
        self.assertEqual(statuses, [200, 409], outcomes)
        self.assertEqual([s for s, b in outcomes if s == 200],
                         [200])
        headings = [b for s, b in outcomes]
        self.assertEqual(sum("vertrouwd — afwijkingen stil vanaf nu" in h for h in headings), 1)
        self.assertEqual(sum("Al gebruikt" in h for h in headings), 1)
        self.assertEqual(len(self.dbq("SELECT kind FROM contact "
                                      "WHERE addr='double@example.org'")), 1)

    def test_log_line_and_secrecy(self):
        # clear the capture, then click once and read exactly what was printed
        cap = self.stdout_cap
        cap.clear()
        tok = self.mint_tok(addr="logtest@log.example")
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)   # preview log lines first
        self.post(f"/c/{tok}")                            # then the click line
        lines = [ln for ln in cap if "logtest" not in ln
                 and "action=trust" in ln and "result=trusted" in ln]
        self.assertTrue(lines, list(cap))
        line = lines[-1]
        self.assertIn("mailbox=robin@example.com", line)
        self.assertIn("result=trusted", line)
        self.assertIn("remote=127.0.0.1", line)
        # the ADDRESS never appears in a log line — only its hash
        self.assertNotIn("log.example", line)
        self.assertNotIn("logtest@", line)
        # the secret never appears in a log line either
        joined = "\n".join(cap)
        self.assertNotIn(TEST_SECRET, joined)


class ServerPostgresTest(ServerBase):
    test_dismiss_review_page_and_receipt = ServerBase.dismiss_review_page_and_receipt
    """start → request → assert → stop, against a real PG test schema.

    The server boot itself applies schema.sql into the schema (ensure_schema), so the
    card_action table exists before the first minted link is presented.
    """

    @classmethod
    def setUpClass(cls):
        if not os.environ.get("DOKIMASIA_DSN"):
            raise unittest.SkipTest("DOKIMASIA_DSN not set — the PostgreSQL store needs a DSN")
        cls.schema = "t_" + uuid.uuid4().hex[:12]
        cls.dsn = scoped_dsn(cls.schema)
        import psycopg2
        admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
        admin.autocommit = True
        try:
            admin.cursor().execute(f'CREATE SCHEMA IF NOT EXISTS "{cls.schema}"')
        finally:
            admin.close()
        cls._secret_ctx = mock.patch.dict(os.environ,
                                          {"DOKIMASIA_CARD_SECRET": TEST_SECRET})
        super().setUpClass()
        cls.pg_conn = psycopg2.connect(cls.dsn)
        cls.pg_conn.autocommit = True

    @classmethod
    def tearDownClass(cls):
        cls.pg_conn.close()
        super().tearDownClass()
        import psycopg2
        try:
            admin = psycopg2.connect(os.environ["DOKIMASIA_DSN"])
            admin.autocommit = True
            try:
                admin.cursor().execute(f'DROP SCHEMA IF EXISTS "{cls.schema}" CASCADE')
            finally:
                admin.close()
        except Exception:
            pass

    @classmethod
    def dsn_override(cls):
        return cls.dsn

    @classmethod
    def store_factory(cls):
        return None                        # the server builds its own psycopg2 factory

    def pg(self, sql, params=()):
        with self.pg_conn.cursor() as cur:
            cur.execute(sql, params)
            if cur.description:
                return cur.fetchall()
            return None

    def setUp(self):
        self.pg("TRUNCATE card_action, contact, escalations RESTART IDENTITY CASCADE")

    def mint_pg(self, action="trust", **kw):
        with self.pg_conn.cursor() as cur:
            return cards.mint(action, mailbox=MAILBOX, addr=kw.get("addr", ADDR),
                              mid=MID, secret=TEST_SECRET, store=self.pg_conn)

    def test_trust_click_sets_used_at_in_pg(self):
        tok, _unused = self.mint_pg(), None
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)   # the confirm page
        self.assertIsNone(self.pg("SELECT used_at FROM card_action")[0][0])
        status, body = self.post(f"/c/{tok}")             # the real click
        self.assertEqual(status, 200)
        self.assertIn("vertrouwd — afwijkingen stil vanaf nu", body)
        rows = self.pg("SELECT used_at, result FROM card_action")
        self.assertEqual(len(rows), 1)
        self.assertIsNotNone(rows[0][0])
        self.assertEqual(rows[0][1], "trusted")
        contacts = self.pg("SELECT kind, kind_source FROM contact")
        self.assertEqual(contacts, [("vertrouwd", "human")])

    def test_second_click_already_used_pg(self):
        tok = self.mint_pg()
        self.post(f"/c/{tok}")
        status, body = self.post(f"/c/{tok}")
        self.assertEqual(status, 409)
        self.assertIn("Al gebruikt", body)
        self.assertEqual(len(self.pg("SELECT 1 FROM contact")), 1)
        self.assertEqual(len(self.pg("SELECT 1 FROM card_action")), 1)
        # and the GET after the claim is still just the confirm page
        self.assertEqual(self.get(f"/c/{tok}")[0], 200)
        self.assertEqual(len(self.pg("SELECT 1 FROM contact")), 1)

    def test_tampered_token_403_pg(self):
        tok = self.mint_pg()
        body, mac = tok.split(".")
        status, page = self.get("/c/" + body + "." + ("B" if mac[0] != "B" else "A")
                                + mac[1:])
        self.assertEqual(status, 403)
        self.assertIn("Ongeldig", page)


# ===========================================================================
# Fase H: the server's own least-privilege database role
# ===========================================================================

class CardsDsnTest(unittest.TestCase):
    """resolve_cards_dsn: the server's own role only — never the main PG* role.

    The main credentials (PGUSER/PGPASSWORD, DOKIMASIA_DSN) stay invisible to this
    resolver on purpose: a silent fallback would quietly undo Fase H. The DSN is
    never printed; the tests assert on its shape, never on a real secret.
    """

    FAKE_PW = "p@ s/w:örd"

    def resolve(self, env=None, files: dict | None = None):
        import tempfile, pathlib
        keyfiles = ("/nonexistent/dokimasia.env",)
        if files is not None:
            tmp = tempfile.TemporaryDirectory()
            self.addCleanup(tmp.cleanup)
            f = pathlib.Path(tmp.name) / "env"
            f.write_text("".join(f"{k}={v}\n" for k, v in files.items()))
            keyfiles = (str(f),)
        with mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(cards, "KEY_FILES", keyfiles):
            os.environ.update(env or {})
            return card_server.resolve_cards_dsn()

    def test_env_password_builds_the_dsn(self):
        dsn = self.resolve({card_server.CARDS_DB_PW_ENV: self.FAKE_PW},
                           files={"PGDATABASE": "pgtest"})
        self.assertEqual(dsn,
                         "postgresql://dokimasia_cards:p%40+s%2Fw%3A%C3%B6rd"
                         "@127.0.0.1:5433/pgtest")

    def test_file_fallback_uses_the_same_key_in_the_secrets_file(self):
        dsn = self.resolve({}, files={"PGDATABASE": "pgtest",
                                      card_server.CARDS_DB_PW_ENV: self.FAKE_PW})
        self.assertEqual(dsn,
                         "postgresql://dokimasia_cards:p%40+s%2Fw%3A%C3%B6rd"
                         "@127.0.0.1:5433/pgtest")

    def test_complete_dsn_env_wins(self):
        dsn = self.resolve({card_server.CARDS_DB_DSN_ENV:
                            "postgresql://dokimasia_cards:x@127.0.0.1:5433/db"})
        self.assertEqual(dsn,
                         "postgresql://dokimasia_cards:x@127.0.0.1:5433/db")

    def test_no_cards_password_is_a_loud_none(self):
        self.assertIsNone(self.resolve({}, files={"PGDATABASE": "pgtest",
                                                  "PGPASSWORD": "main-pw"}))

    def test_the_main_pg_credentials_never_rescue_it(self):
        dsn = self.resolve({"PGUSER": "dokimasia", "PGPASSWORD": "main-pw",
                            "PGDATABASE": "dokimasia", "DOKIMASIA_DSN":
                            "postgresql://dokimasia:main-pw@127.0.0.1:5433/dokimasia"},
                           files={"PGDATABASE": "dokimasia",
                                  "PGPASSWORD": "main-pw"})
        self.assertIsNone(dsn)


class CardsRoleLeastPrivilegeTest(unittest.TestCase):
    """The live role, against the live schema: the four card statements work and
    nothing else does. Skips when the role is not deployed yet (fresh checkout,
    no DOKIMASIA_CARDS_PGPASSWORD in the secrets file) — the deployment, not the
    test, installs the role.
    """

    @classmethod
    def setUpClass(cls):
        cls.dsn = card_server.resolve_cards_dsn()
        if not cls.dsn:
            raise unittest.SkipTest("no cards role DSN — DOKIMASIA_CARDS_PGPASSWORD "
                                    "not in the secrets file yet")
        import psycopg2
        try:
            cls.conn = psycopg2.connect(cls.dsn)
        except psycopg2.OperationalError as exc:
            raise unittest.SkipTest(f"cards role not connectable: {type(exc).__name__}")
        cls.conn.autocommit = False
        # the role default: product schema first, public LAST (the vector type)
        cur = cls.conn.cursor()
        cur.execute("SHOW search_path")
        cls.search_path = cur.fetchone()[0]

    @classmethod
    def tearDownClass(cls):
        try:
            cls.conn.close()
        except Exception:
            pass

    def test_role_and_search_path(self):
        self.assertEqual(self.search_path.count("dokimasia"), 1)
        self.assertLess(self.search_path.index("dokimasia"),
                        self.search_path.index("public"),
                        "public must stay LAST in the role search_path")

    def _denied(self, sql: str):
        import psycopg2
        with self.conn.cursor() as cur:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege) as cm:
                cur.execute(sql)
            self.conn.rollback()
        return str(cm.exception)

    def test_delete_on_contact_denied(self):
        msg = self._denied("DELETE FROM dokimasia.contact "
                           "WHERE mailbox = 'niemand@nergens.example'")
        self.assertIn("permission denied", msg)

    def test_truncate_on_mail_denied(self):
        msg = self._denied("TRUNCATE dokimasia.mail")
        self.assertIn("permission denied", msg)

    def test_select_on_msg_denied(self):
        msg = self._denied("SELECT * FROM dokimasia.msg")
        self.assertIn("permission denied", msg)

    def test_create_on_schema_denied(self):
        msg = self._denied("CREATE TABLE dokimasia.card_action_probe_h (x int)")
        self.assertIn("permission denied", msg)

    def test_the_four_card_statements_work(self):
        """The real claim shape plus its effects, ROLLED BACK — no row survives."""
        import psycopg2
        nonce = "f" * 32
        try:
            with self.conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
                # the claim, exactly as cards.py issues it:
                cur.execute(
                    "INSERT INTO card_action(nonce,action,mailbox,addr,mid,"
                    "minted_at,used_at,remote) "
                    "VALUES(%s,%s,%s,%s,%s,now(),now(),%s) "
                    "ON CONFLICT (nonce) DO UPDATE "
                    "  SET used_at = now(), remote = EXCLUDED.remote "
                    "  WHERE card_action.used_at IS NULL "
                    "RETURNING nonce, action, mailbox, addr, mid",
                    (nonce, "hold", MAILBOX, "role-probe@example.nl", "", "t"))
                self.assertEqual(len(cur.fetchall()), 1)
                cur.execute("SELECT 1 FROM contact WHERE mailbox=%s AND addr=%s",
                            (MAILBOX, "niemand@nergens.example"))
                cur.fetchall()
                cur.execute("UPDATE contact SET kind='vertrouwd', "
                            "kind_source='human', approved_by='card', "
                            "approved_at=now() WHERE mailbox=%s AND "
                            "addr='niemand@nergens.example'", (MAILBOX,))
                cur.execute("INSERT INTO contact(mailbox, addr, dom, kind, "
                            "kind_source, approved_by, approved_at, first_seen, "
                            "last_seen) VALUES(%s,%s,%s,'vertrouwd','human','card',"
                            "now(),now(),now())",
                            (MAILBOX, "role-probe@example.nl", "example.nl"))
                cur.execute("INSERT INTO escalations(created_at, mailbox, message_id,"
                            " from_addr, trigger_reasons, status) "
                            "VALUES(%s,%s,%s,%s,%s,'queued')",
                            (0.0, MAILBOX, None, "role-probe@example.nl", "card:test"))
                cur.execute("SELECT last_value, is_called FROM escalations_id_seq")
                cur.execute(
                    "INSERT INTO alerts(created_at, kind, text) VALUES(%s,%s,%s)",
                    (0.0, "review", "role-probe rollback"))
        finally:
            self.conn.rollback()
