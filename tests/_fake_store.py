"""Test-only SQLite Store double for fast local unit tests without PostgreSQL.

Production Dokimasia supports PostgreSQL + pgvector only (`dokimasia.store.Store`).
This module lives exclusively under `tests/`, is never imported by `dokimasia/` or
`scripts/`, and is not included in the runtime Docker image.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import time

from dokimasia.scoped_ledger import SCOPED_SCHEMA, ScopedLedger

SCHEMA = """
CREATE TABLE IF NOT EXISTS ledger_novelty_ok (
 mailbox TEXT NOT NULL, addr TEXT NOT NULL,
 decided_at DOUBLE PRECISION NOT NULL, until_at DOUBLE PRECISION NOT NULL,
 PRIMARY KEY(mailbox,addr));

CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS mail (
  mailbox TEXT NOT NULL, uidvalidity INTEGER NOT NULL, uid INTEGER NOT NULL,
  message_id TEXT, first_seen REAL NOT NULL,
  from_addr TEXT, from_domain TEXT, subject TEXT,
  verdict TEXT, confidence REAL, category TEXT, reasons TEXT,
  model TEXT, tokens_in INTEGER, tokens_out INTEGER, latency_ms INTEGER,
  status TEXT NOT NULL, error TEXT,
  PRIMARY KEY (mailbox, uidvalidity, uid));
CREATE INDEX IF NOT EXISTS mail_msgid ON mail(message_id);
CREATE TABLE IF NOT EXISTS bills (
  id INTEGER PRIMARY KEY AUTOINCREMENT, message_id TEXT, payee TEXT,
  amount_cents INTEGER, currency TEXT, due_date TEXT, invoice_no TEXT,
  iban TEXT, created_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, created_at REAL NOT NULL,
  kind TEXT NOT NULL, text TEXT NOT NULL, printed_at REAL);
CREATE INDEX IF NOT EXISTS alerts_pending ON alerts(printed_at);
CREATE TABLE IF NOT EXISTS correspondents (
  addr TEXT PRIMARY KEY, sent_to INTEGER NOT NULL, heard_from INTEGER NOT NULL,
  checked_at REAL NOT NULL);
CREATE TABLE IF NOT EXISTS escalations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  created_at REAL NOT NULL,
  mailbox TEXT NOT NULL, uidvalidity INTEGER, uid INTEGER,
  message_id TEXT, from_addr TEXT, from_domain TEXT, subject TEXT,
  category TEXT, model_verdict TEXT, confidence REAL, model_reasons TEXT,
  campaign TEXT, campaign_label TEXT, trigger_reasons TEXT,
  status TEXT NOT NULL DEFAULT 'queued',
  dossier TEXT, tier3_verdict TEXT, tier3_action TEXT, investigated_at REAL);
CREATE INDEX IF NOT EXISTS escalations_pending ON escalations(status);
CREATE TABLE IF NOT EXISTS reputation (
  key_type TEXT NOT NULL, key TEXT NOT NULL,
  verdict TEXT, stage TEXT, action TEXT, dossier TEXT, updated_at REAL NOT NULL,
  PRIMARY KEY (key_type, key));
CREATE TABLE IF NOT EXISTS own_domain_floor (
  thread_key TEXT PRIMARY KEY,
  raised_at REAL NOT NULL);
"""


class Store(ScopedLedger):
    def __init__(self, path: str = ":memory:"):
        self.path = path
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=8000")
        self.db.executescript(SCHEMA)
        self.mailbox = ""
        self.db.executescript(SCOPED_SCHEMA)
        for table in ("mail", "escalations"):
            if "decision_evidence" not in {
                r[1] for r in self.db.execute("PRAGMA table_info(" + table + ")")
            }:
                self.db.execute(
                    "ALTER TABLE " + table + " ADD COLUMN decision_evidence TEXT NOT NULL DEFAULT '{}'"
                )
        if "mailbox" not in {r[1] for r in self.db.execute("PRAGMA table_info(alerts)")}:
            self.db.execute("ALTER TABLE alerts ADD COLUMN mailbox TEXT NOT NULL DEFAULT ''")
        self._migrate_cache_generation()
        self._tighten_permissions()

    def _migrate_cache_generation(self) -> None:
        row = self.db.execute("SELECT v FROM meta WHERE k='cache_generation'").fetchone()
        if (row["v"] if row else "") == "2":
            return
        self.db.execute("DELETE FROM correspondents")
        self.db.execute(
            "INSERT INTO meta(k,v) VALUES('cache_generation','2') "
            "ON CONFLICT(k) DO UPDATE SET v=excluded.v"
        )

    def _tighten_permissions(self) -> None:
        if self.path == ":memory:":
            return
        for path in (self.path, self.path + "-wal", self.path + "-shm"):
            if os.path.exists(path):
                with contextlib.suppress(OSError):
                    os.chmod(path, 0o600)

    def uidvalidity(self, mailbox: str) -> int | None:
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (f"uidvalidity:{mailbox}",)).fetchone()
        return int(row["v"]) if row else None

    def set_uidvalidity(self, mailbox: str, value: int) -> None:
        old = self.uidvalidity(mailbox)
        self.db.execute(
            "INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (f"uidvalidity:{mailbox}", str(value)),
        )
        if old is not None and old != value:
            self.db.execute("DELETE FROM mail WHERE mailbox=?", (mailbox,))
            self.db.execute("DELETE FROM meta WHERE k=?", (f"last_uid:{mailbox}",))

    def last_uid(self, mailbox: str) -> int:
        row = self.db.execute("SELECT v FROM meta WHERE k=?", (f"last_uid:{mailbox}",)).fetchone()
        return int(row["v"]) if row else 0

    def set_last_uid(self, mailbox: str, uid: int) -> None:
        if uid <= self.last_uid(mailbox):
            return
        self.db.execute(
            "INSERT INTO meta(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v",
            (f"last_uid:{mailbox}", str(uid)),
        )

    def mark_seen(
        self,
        mailbox: str,
        uid: int,
        message_id: str | None,
        *,
        status: str,
        from_addr: str = "",
        from_domain: str = "",
        subject: str = "",
        verdict: str = "",
        confidence: float = 0.0,
        category: str = "",
        reasons: str = "",
        model: str = "",
        tokens_in: int = 0,
        tokens_out: int = 0,
        latency_ms: int = 0,
        error: str = "",
    ) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO mail(mailbox,uidvalidity,uid,message_id,first_seen,from_addr,"
            "from_domain,subject,verdict,confidence,category,reasons,model,tokens_in,tokens_out,"
            "latency_ms,status,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                mailbox,
                self.uidvalidity(mailbox),
                uid,
                message_id,
                time.time(),
                from_addr,
                from_domain,
                subject,
                verdict,
                confidence,
                category,
                reasons,
                model,
                tokens_in,
                tokens_out,
                latency_ms,
                status,
                error,
            ),
        )

    def add_escalation(
        self,
        *,
        mailbox: str,
        uidvalidity: int | None,
        uid: int,
        message_id: str,
        from_addr: str,
        from_domain: str,
        subject: str,
        category: str,
        model_verdict: str,
        confidence: float,
        model_reasons: str,
        campaign: str,
        campaign_label: str,
        trigger_reasons: str,
    ) -> int:
        cur = self.db.execute(
            "INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,"
            "from_domain,subject,category,model_verdict,confidence,model_reasons,campaign,"
            "campaign_label,trigger_reasons,status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'queued')",
            (
                time.time(),
                mailbox,
                uidvalidity,
                uid,
                message_id,
                from_addr,
                from_domain,
                subject[:200],
                category,
                model_verdict,
                confidence,
                model_reasons,
                campaign,
                campaign_label,
                trigger_reasons,
            ),
        )
        return int(cur.lastrowid or 0)

    def close(self) -> None:
        self.db.close()
