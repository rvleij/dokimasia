"""Startup regressions. For PG coverage use a fresh, disposable socket-only DB.

Set DOKIMASIA_SCHEMA_TEST_DSN to its conninfo (dbname=mg_schema_test). Run
with PostgreSQL error logging enabled and assert no 'deadlock detected' in
that instance's log after the test. No fixture tables are removed here.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import os
from pathlib import Path
import sys
import time
from types import SimpleNamespace
import unittest
from uuid import uuid4
from unittest.mock import MagicMock, call, patch

import psycopg2
from psycopg2.errors import DeadlockDetected, LockNotAvailable, SerializationFailure, SyntaxError
from psycopg2.extensions import TRANSACTION_STATUS_IDLE, make_dsn, parse_dsn

from dokimasia import store


class SchemaRetryTest(unittest.TestCase):
    @contextmanager
    def start(self, injected, failures):
        db = MagicMock()
        cur = db.cursor.return_value.__enter__.return_value
        schema = store.SCHEMA_FILE.read_text(encoding="utf-8")
        attempts = []

        def execute(sql, params=None):
            if sql == schema:
                attempts.append(sql)
                if len(attempts) <= failures:
                    raise injected("injected schema failure")

        cur.execute.side_effect = execute
        with (patch.object(store.psycopg2, "connect", return_value=db) as connect,
              patch.object(store.time, "sleep") as sleep,
              patch.object(store.Store, "_migrate_cache_generation")):
            yield db, cur, attempts, connect, sleep

    def test_retries_transient_ddl_errors(self):
        for error in (LockNotAvailable, DeadlockDetected, SerializationFailure):
            with self.subTest(error=error.__name__), self.start(error, 1) as fixture:
                db, cur, attempts, connect, sleep = fixture
                opened = store.Store("fixture")
                self.assertIs(opened.db, db)
                connect.assert_called_once_with("fixture")
                self.assertTrue(db.autocommit)
                self.assertEqual(len(attempts), 2)
                sleep.assert_called_once_with(0.05)
                self.assertIs(db.__exit__.call_args_list[0].args[0], error)
                self.assertEqual(db.__exit__.call_args_list[1], call(None, None, None))
                timeout = call("SET LOCAL lock_timeout = %s", (store._SCHEMA_DDL_LOCK_TIMEOUT,))
                self.assertEqual(cur.execute.call_args_list, [
                    call("SELECT has_schema_privilege(current_user, current_schema(), 'CREATE')"),
                    call("SELECT pg_advisory_lock(%s, %s)", store._SCHEMA_LOCK),
                    timeout, call(attempts[0]), timeout, call(attempts[0]), call(store.PG_SCOPED_SCHEMA),
                    call("SELECT pg_advisory_unlock(%s, %s)", store._SCHEMA_LOCK),
                ])
                db.close.assert_not_called()

    def test_retries_are_bounded_and_other_errors_are_not_retried(self):
        delays = list(store._SCHEMA_RETRY_DELAYS)
        for error, expected_sleeps in ((LockNotAvailable, delays),
                                      (DeadlockDetected, delays), (SyntaxError, [])):
            with self.subTest(error=error.__name__), self.start(error, 100) as fixture:
                db, cur, attempts, _, sleep = fixture
                with self.assertRaises(error):
                    store.Store("fixture")
                self.assertEqual(len(attempts), len(expected_sleeps) + 1)
                self.assertEqual(sleep.call_args_list, [call(d) for d in expected_sleeps])
                self.assertEqual(cur.execute.call_args,
                                 call("SELECT pg_advisory_unlock(%s, %s)", store._SCHEMA_LOCK))
                db.close.assert_called_once_with()

    def test_pg_scoped_schema_has_no_unguarded_create_index(self):
        import re
        for line in store.PG_SCOPED_SCHEMA.splitlines():
            if re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", line, re.IGNORECASE):
                self.assertIn("to_regclass(format('%I.%I', current_schema(),", line)
        schema_sql = store.SCHEMA_FILE.read_text(encoding="utf-8")
        for line in schema_sql.splitlines():
            if re.search(r"\bCREATE\s+(?:UNIQUE\s+)?INDEX\b", line, re.IGNORECASE):
                self.assertIn("to_regclass(format('%I.%I', current_schema(),", line)


class SchemaStartupPGTest(unittest.TestCase):
    def test_research_reader_during_daemon_and_card_startup(self):
        from dokimasia.card_server import _apply_schema
        from dokimasia.config import Config
        from dokimasia.main import build_store

        dsn, observer, _ = self.fixture("research_startup_test")
        store.Store(dsn).close()  # warm schema
        # Drop decision_evidence so schema.sql exercises the real ALTER TABLE
        # migration path against a concurrent reader holding ACCESS SHARE.
        with observer.cursor() as cur:
            cur.execute("ALTER TABLE escalations DROP COLUMN decision_evidence")
        reader = psycopg2.connect(dsn, application_name="fixture-research")
        self.addCleanup(reader.close)
        reader.set_session(readonly=True)

        def wait_for_block(cur, app, blocker):
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                cur.execute("SELECT pid, pg_blocking_pids(pid) FROM pg_stat_activity "
                            "WHERE datname=current_database() AND application_name=%s", (app,))
                row = cur.fetchone()
                if row and blocker in row[1]:
                    return row[0]
                time.sleep(0.005)
            self.fail(f"{app} never waited on backend {blocker}")

        daemon_dsn = make_dsn(dsn, application_name="fixture-daemon")
        cards_dsn = make_dsn(dsn, application_name="fixture-cards")
        cfg = MagicMock(spec=Config, db=SimpleNamespace(dsn_env="FIXTURE_DAEMON_DSN"),
                        imap=SimpleNamespace(mailbox="fixture"))
        with (patch.dict(os.environ, {"FIXTURE_DAEMON_DSN": daemon_dsn}),
              ThreadPoolExecutor(max_workers=2) as pool,
              reader.cursor() as read, observer.cursor() as observe):
            # Stage the reader between relation locks without relying on sleep or
            # planner order: escalations first, then the real queue join shape.
            read.execute("SELECT id FROM escalations LIMIT 0")
            daemon = pool.submit(build_store, cfg)
            cards = None
            try:
                daemon_pid = wait_for_block(observe, "fixture-daemon", reader.get_backend_pid())
                cards = pool.submit(_apply_schema, cards_dsn)
                wait_for_block(observe, "fixture-cards", daemon_pid)
                read.execute("SELECT e.*, row_to_json(m) FROM escalations e LEFT JOIN LATERAL "
                             "(SELECT subject FROM mail WHERE mailbox=e.mailbox "
                             "AND from_addr=e.from_addr AND message_id=e.message_id "
                             "AND status='classified' ORDER BY first_seen DESC LIMIT 1) m ON TRUE "
                             "WHERE e.status='queued' AND e.created_at > %s ORDER BY e.id", (0,))
                self.assertEqual(read.fetchall(), [])
            finally:
                reader.rollback()
                daemon.result(timeout=20).close()
                if cards is not None:
                    cards.result(timeout=20)

        with observer.cursor() as cur:
            cur.execute("SELECT pg_stat_get_db_deadlocks(oid) FROM pg_database "
                        "WHERE datname=current_database()")
            self.assertEqual(cur.fetchone(), (0,))

    def test_warm_startup_does_not_block_on_concurrent_readers_or_writers(self):
        """Warm daemon restart acquires zero ACCESS EXCLUSIVE or ShareLock on indexed/hot tables."""
        dsn, observer, _ = self.fixture("warm_nonblocking_test")
        store.Store(dsn).close()  # warm schema
        holder = psycopg2.connect(dsn, application_name="fixture-busy-tx")
        self.addCleanup(holder.close)
        with holder.cursor() as cur:
            # Hold ROW EXCLUSIVE on every table touched by ALTER TABLE or CREATE INDEX in schema.sql / SCOPED_SCHEMA.
            for tbl in (
                "mail", "alerts", "escalations", "msg", "msg_recip", "contact",
                "shape_vec", "card_action", "vt_requests", "shared_campaigns",
                "campaign_observations", "ledger_bills",
            ):
                cur.execute(f"LOCK TABLE {tbl} IN ROW EXCLUSIVE MODE")
        # Warm Store() must complete promptly while holder's transaction stays open!
        t0 = time.monotonic()
        opened = store.Store(dsn)
        try:
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 3.0)
            self.assertEqual(opened.db.get_transaction_status(), TRANSACTION_STATUS_IDLE)
        finally:
            opened.close()
            holder.rollback()

    def test_child_schema_creates_all_indexes_even_when_fallback_schema_populated(self):
        """current_schema()-scoped guards create all indexes in a fresh schema even when fallback schema has them."""
        parent_dsn, observer, parent_schema = self.fixture("parent_fallback_test")
        store.Store(parent_dsn).close()  # populate parent_schema with all tables & indexes

        child_schema = f"child_fallback_test_{uuid4().hex}"
        with observer.cursor() as cur:
            cur.execute(f"CREATE SCHEMA {child_schema}")
        params = parse_dsn(os.environ["DOKIMASIA_SCHEMA_TEST_DSN"])
        params["connect_timeout"] = 5
        params["options"] = f"-c statement_timeout=15000 -c search_path={child_schema},{parent_schema},public"
        child_dsn = make_dsn(**params)
        store.Store(child_dsn).close()

        expected_indexes = {
            "mail_msgid", "alerts_pending", "alerts_mailbox", "escalations_pending",
            "msg_from_sent", "msg_thread", "msg_sent", "msg_recip_addr",
            "contact_addr", "shape_vec_hnsw",
            "vt_request_time", "mail_mailbox_mid", "mail_mailbox_sender_time",
            "escalation_mailbox_time", "shared_campaign_window",
            "campaign_observation_ref", "campaign_observation_expiry", "ledger_bills_context",
        }
        with observer.cursor() as cur:
            cur.execute("SELECT indexname FROM pg_indexes WHERE schemaname = %s", (child_schema,))
            created = {row[0] for row in cur.fetchall()}
        missing = expected_indexes - created
        self.assertEqual(missing, set(), f"indexes skipped in child schema due to fallback search_path: {missing}")

    def test_persistent_reader_fails_loudly_and_rolls_back_the_entire_batch(self):
        dsn, observer, _ = self.fixture("busy_startup_test")
        store.Store(dsn).close()
        with observer.cursor() as cur:
            cur.execute("ALTER TABLE escalations DROP COLUMN decision_evidence")
        reader = psycopg2.connect(dsn)
        self.addCleanup(reader.close)
        reader.set_session(readonly=True)
        writer = psycopg2.connect(dsn)
        self.addCleanup(writer.close)
        writer.autocommit = True
        with reader.cursor() as cur:
            cur.execute("SELECT id FROM escalations LIMIT 0")
        with writer.cursor() as cur:
            cur.execute("SET lock_timeout = '8s'")

        schema = store.SCHEMA_FILE.read_text(encoding="utf-8")
        attempts = []

        def apply(cur):
            attempts.append(1)
            cur.execute("CREATE TABLE startup_atomicity_probe (id int)")
            cur.execute(schema)

        try:
            with self.assertRaisesRegex(LockNotAvailable, "lock timeout") as error:
                store.run_schema_startup(writer, apply)
            self.assertEqual(error.exception.pgcode, "55P03")
            self.assertEqual(len(attempts), len(store._SCHEMA_RETRY_DELAYS) + 1)
        finally:
            reader.rollback()

        self.assertEqual(writer.get_transaction_status(), TRANSACTION_STATUS_IDLE)
        with writer.cursor() as cur:
            cur.execute("SHOW lock_timeout")
            self.assertEqual(cur.fetchone(), ("8s",))
            cur.execute("SELECT EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' "
                        "AND pid=pg_backend_pid())")
            self.assertEqual(cur.fetchone(), (False,))
        with observer.cursor() as cur:
            cur.execute("SELECT to_regclass('startup_atomicity_probe')")
            self.assertEqual(cur.fetchone(), (None,))

    def test_four_parallel_stores_on_cold_and_warm_database(self):
        self.check_startup("store_startup_test", [store.Store] * 4, live_sessions=4)

    def test_mixed_entrypoints_on_cold_and_warm_database(self):
        from dokimasia.card_server import _apply_schema

        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
        try:
            from baseline_harvest import BaselineWriter
            from label_messages import LabelWriter
        finally:
            sys.path.pop(0)
        self.check_startup("mixed_startup_test", [_apply_schema, store.Store, BaselineWriter, LabelWriter],
                           live_sessions=3)

    def fixture(self, schema):
        raw = os.environ.get("DOKIMASIA_SCHEMA_TEST_DSN")
        if not raw:
            self.skipTest("requires a dedicated disposable DOKIMASIA_SCHEMA_TEST_DSN")
        params = parse_dsn(raw)
        self.assertEqual(params.get("dbname"), "mg_schema_test")
        self.assertTrue(params.get("host", "").startswith("/") and "," not in params["host"])
        self.assertNotIn("hostaddr", params)
        schema = f"{schema}_{uuid4().hex}"
        params["connect_timeout"] = 5
        params["options"] = f"-c statement_timeout=15000 -c search_path={schema},public"
        dsn = make_dsn(**params)
        observer = psycopg2.connect(dsn)
        self.addCleanup(observer.close)
        observer.autocommit = True
        with observer.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public")
            cur.execute("SELECT to_regnamespace(%s), pg_stat_get_db_deadlocks(oid) "
                        "FROM pg_database WHERE datname = current_database()", (schema,))
            self.assertEqual(cur.fetchone(), (None, 0), "requires a fresh disposable schema")
            cur.execute(f"CREATE SCHEMA {schema}")
        return dsn, observer, schema

    def check_startup(self, schema, entrypoints, *, live_sessions):
        dsn, observer, schema = self.fixture(schema)
        for phase in ("cold", "warm"):
            with self.subTest(phase=phase):
                def boot(entrypoint):
                    opened = entrypoint(make_dsn(dsn, application_name=entrypoint.__name__))
                    if opened is None:  # card-server bootstrap closes its session
                        return
                    try:
                        self.assertEqual(opened.db.get_transaction_status(), TRANSACTION_STATUS_IDLE)
                        with opened.db.cursor() as cur:
                            cur.execute("SELECT pg_backend_pid(), to_regclass('mail'), "
                                        "EXISTS (SELECT FROM pg_locks WHERE locktype='advisory' "
                                        "AND pid=pg_backend_pid())")
                            row = cur.fetchone()
                            assert row is not None
                            return row
                    finally:
                        opened.close()

                with ThreadPoolExecutor(max_workers=4) as pool, observer.cursor() as cur:
                    # Queue all four behind the same lock so a fast machine cannot
                    # accidentally exercise this as four serial opens.
                    cur.execute("SELECT pg_advisory_lock(%s, %s)", store._SCHEMA_LOCK)
                    try:
                        futures = []
                        for entrypoint in entrypoints:
                            # Queue card boot first in the cold mixed start so it
                            # takes the DDL branch, not the existing-table shortcut.
                            futures.append(pool.submit(boot, entrypoint))
                            deadline = time.monotonic() + 2
                            while True:
                                cur.execute("SELECT count(*) FROM pg_locks WHERE locktype='advisory' "
                                            "AND database=(SELECT oid FROM pg_database "
                                            "WHERE datname=current_database()) AND objsubid=2 "
                                            "AND classid=%s AND objid=%s AND NOT granted", store._SCHEMA_LOCK)
                                row = cur.fetchone()
                                assert row is not None
                                waiters, = row
                                if waiters == len(futures) or time.monotonic() >= deadline:
                                    break
                                time.sleep(0.02)
                            self.assertEqual(waiters, len(futures), entrypoint.__name__)
                    finally:
                        cur.execute("SELECT pg_advisory_unlock(%s, %s)", store._SCHEMA_LOCK)
                    rows = [f.result(timeout=30) for f in futures]
                sessions = [row for row in rows if row is not None]
                self.assertEqual(len({row[0] for row in sessions}), live_sessions)
                self.assertEqual([row[1:] for row in sessions], [("mail", False)] * len(sessions))
                with observer.cursor() as cur:
                    cur.execute("SELECT to_regclass('card_action'), to_regclass('ledger_novelty_ok'), "
                                "pg_stat_get_db_deadlocks(oid) FROM pg_database "
                                "WHERE datname = current_database()")
                    self.assertEqual(cur.fetchone(), ("card_action", "ledger_novelty_ok", 0))
                print(f"{schema} {phase}: {len(rows)}/4 starts; no residual advisory locks; deadlocks=0")
