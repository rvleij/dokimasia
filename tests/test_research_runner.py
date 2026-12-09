import contextlib
import importlib.util
import io
import json
import os
import sys
import unittest
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

from dokimasia import decision_notices, matrix_send, research_ready
from tests.test_decisions_pg import DecisionFixture, MB, ROOT, SOCKET, db

spec = importlib.util.spec_from_file_location('queue', ROOT / 'scripts/dokimasia-tier3-queue.py')
assert spec and spec.loader
queue = importlib.util.module_from_spec(spec)
spec.loader.exec_module(queue)


class QueueMode(unittest.TestCase):
    def test_postgres_rejects_the_old_queue_entrypoint_without_reading(self):
        with patch.object(sys, 'argv', ['queue']), patch.object(queue, 'ledger_mode', return_value='pg'), \
             patch.object(queue, 'read_queue') as read, contextlib.redirect_stderr(io.StringIO()) as log:
            self.assertEqual(queue.main(), 2)
            self.assertIn('--local-input', log.getvalue())
            read.assert_not_called()

    def test_queue_floor_empty_and_report_cap(self):
        now = datetime.now(timezone.utc)
        row = dict(id=1, mailbox=MB, from_addr='sender@example.test', from_domain='example.test',
                   research_version=1, message_id='<TEST@example.test>', decision_evidence={'version': 1})
        with patch.object(queue, 'alerts_after', return_value=5), \
             patch.object(queue, 'read_queue', side_effect=[[], [row, dict(row, id=2)]]) as read, \
             patch.object(queue, 'load_config', return_value=SimpleNamespace(imap=SimpleNamespace(mailbox=MB))), \
             patch.object(queue, 'baseline_enabled', return_value=False), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(queue._run_queue('pg', True, now), 0)
            self.assertEqual(queue._run_queue('pg', True, now, report=True), 0)
        empty, data = out.getvalue().splitlines()
        self.assertEqual(empty, 'QUEUE: leeg')
        self.assertEqual(json.loads(data)['case'], 1)
        read.assert_called_with(now.timestamp(), for_portal=True)


@unittest.skipUnless(SOCKET, 'requires disposable PostgreSQL socket')
class ResearchCompletionPg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            for sql in ('002-decision-notice.sql', '003-decision-rollout.sql',
                        '005-decision-research-completion.sql', '008-single-decision-path.sql'):
                pass  # schema already installed by 001-baseline.sql

    @classmethod
    def tearDownClass(cls):
        with cls.admin.cursor() as cur:
            cur.execute('DROP TRIGGER decision_research_completion ON decision')
            cur.execute('DROP TABLE decision_notice_member, decision_notice_batch, decision_rollout')
        super().tearDownClass()

    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(
            sql.replace('TRUNCATE decision_audit', 'TRUNCATE decision_notice_member,decision_notice_batch,decision_audit'), params)
        super().setUp()

    def test_ignores_obsolete_phase_atomically_and_dedupes_notice(self):
        # Fixture-only setup; the pause below uses the real transition lock.
        self.query("UPDATE decision_rollout SET phase='active',cutover_at=now()-interval '1 day'")
        self.query("SELECT * FROM transition_decision_rollout('active','paused')")
        report = {'summary': 'Verdacht', 'findings': ['TEST evidence']}
        payload = dict(mailbox=MB, case=1, version=1, report=report)

        original = research_ready.psycopg2.connect
        def connect(dsn, **kwargs):
            self.assertEqual(dsn, 'isolated-test-only')
            conn = original(host=SOCKET, dbname='decisions_test', user='postgres', **kwargs)
            with conn, conn.cursor() as cur:
                cur.execute('SET ROLE dokimasia_research_ready')
            return conn
        stdin = lambda: SimpleNamespace(buffer=io.BytesIO(json.dumps(payload).encode()))
        with patch.dict(os.environ, {'DOKIMASIA_RESEARCH_READY_DSN': 'isolated-test-only'}), \
             patch.object(research_ready.psycopg2, 'connect', side_effect=connect), \
             contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            for _ in range(2):
                with patch.object(sys, 'stdin', stdin()):
                    self.assertEqual(research_ready.main(), 0)
        self.assertEqual(self.query('SELECT status,dossier,tier3_verdict FROM escalations'),
                         [('investigated', 'Verdacht\nTEST evidence', None)])
        self.assertEqual(self.query('SELECT count(*) FROM research_ready'), [(1,)])
        self.assertEqual(self.query("SELECT count(*) FROM decision WHERE kind='research'"), [(1,)])
        floor = self.query('SELECT cutover_at FROM decision_rollout')[0][0]
        with contextlib.closing(db()) as conn, patch.object(matrix_send, 'room_for', side_effect=lambda r: '!'+r+':test'), \
             patch.object(matrix_send, 'require_private_dm'), patch.object(matrix_send, 'send', return_value='$TEST') as send:
            decision_notices.flush(conn, 'robin', floor)
            decision_notices.flush(conn, 'robin', floor)
        send.assert_called_once()
        self.assertIn('hard risk signal', send.call_args.args[1])
        self.assertEqual(self.query('SELECT count(*) FROM decision_notice_member'), [(1,)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
