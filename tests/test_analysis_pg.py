"""Analysis history and redaction under the portal's restricted PostgreSQL role."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import unittest

from psycopg2.extras import RealDictCursor

from dokimasia import diagnostics, telemetry
from dokimasia.store import migrate_schema, verify_migrations
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import ADDR, MB, MID, SOCKET, DecisionFixture, db


setUpModule, tearDownModule = module_hooks()
OTHER = 'partner@example.com'


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class AnalysisPgTests(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.query('TRUNCATE analysis_message RESTART IDENTITY CASCADE')
        self.reader = self.enterContext(closing(db('dokimasia_cards')))

    def record(self, mailbox=MB, *, validity=17, uid=1, ms=3, **metrics):
        with closing(db()) as conn, conn:
            with telemetry.run(conn, mailbox, validity, uid, kind='initial', trigger='live') as run:
                telemetry.event('fetch', 'ok', ms, **metrics)
                run.finish('safe')
        ident, = self.query(
            'SELECT id FROM analysis_message WHERE mailbox=%s AND uidvalidity=%s AND uid=%s',
            (mailbox, validity, uid),
        )[0]
        return f'M-{ident}'

    def test_portal_access_is_limited_to_read_only_barrier_views(self):
        migrate_schema(self.admin, commit='test-analysis')
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
        with self.reader, self.reader.cursor() as cur:
            for name in ('analysis_message', 'analysis_run', 'analysis_event',
                         'portal_analysis_runs', 'portal_analysis_events', 'portal_analysis_decisions'):
                with self.subTest(relation=name):
                    cur.execute("""
                        SELECT has_any_column_privilege(oid, 'SELECT'),
                               has_any_column_privilege(oid, 'INSERT,UPDATE,REFERENCES'),
                               has_table_privilege(oid, 'DELETE,TRUNCATE,TRIGGER'),
                               relkind='v' AND 'security_barrier=true'=ANY(reloptions)
                        FROM pg_class WHERE oid=%s::regclass
                    """, ('dokimasia.' + name,))
                    view = name.startswith('portal_')
                    self.assertEqual(cur.fetchone(), (view, False, False, view))

    def test_same_uid_and_message_id_are_scoped_by_mailbox_and_uidvalidity(self):
        self.query("""
            INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status)
            VALUES (%s,17,1,%s,%s,1,'classified'), (%s,18,1,%s,%s,1,'classified')
        """, (OTHER, ADDR, MID, MB, ADDR, MID))
        # Deliberately allocate the first message number to a different mailbox
        # than the first decision. A bare number always names a decision.
        other = self.record(OTHER, ms=99)
        rotated = self.record(validity=18, ms=77)
        own = self.record()
        decision = self.mail()
        self.assertEqual(other, f'M-{decision}')
        self.assertEqual(len({other, rotated, own}), 3)
        self.assertEqual(self.record(ms=11), own)
        for ref in (own, str(decision), f'#{decision}'):
            with self.subTest(ref=ref):
                result = diagnostics.lookup(self.reader, ['child1'], ref)
                self.assertEqual(result['ref'], own)
                self.assertEqual(len(result['runs']), 2)
                self.assertCountEqual(
                    [(e['stage'], e['duration_ms']) for r in result['runs'] for e in r['events']],
                    [('fetch', 3), ('fetch', 11)],
                )
                for denied in ([], ['partner']):
                    self.assertIsNone(diagnostics.lookup(self.reader, denied, ref))
        self.assertIsNone(diagnostics.lookup(self.reader, ['child1'], other))
        self.assertEqual(diagnostics.lookup(self.reader, ['partner'], other)['ref'], other)

    def test_public_report_omits_mail_and_local_identifiers(self):
        self.query("UPDATE mail SET uid=8461207, subject='PRIVATE_SUBJECT', error='PRIVATE_ERROR'")
        ref = self.record(uid=8461207, filename='PRIVATE_FILENAME', size_bytes=1234,
                          ocr_chars='PRIVATE_TEXT', kind='PRIVATE_KIND')
        stored, = self.query('SELECT metrics FROM analysis_event')[0]
        self.assertEqual(stored['size_bytes'], 1234)
        self.assertNotIn('PRIVATE_', str(stored))
        # A writer from another version may have persisted fields we cannot publish.
        self.query("""UPDATE analysis_event SET metrics = metrics ||
                      '{"unrecognized": "PRIVATE_METRIC", "kind": "PRIVATE_KIND"}'::jsonb""")
        decision = self.mail(uid=8461207)
        self.query("""
            INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
            SELECT 'PRIVATE_ACTOR',mailbox,kind,source_id,source_version,id,'deep_investigate','PRIVATE_RESULT'
            FROM decision WHERE id=%s
        """, (decision,))
        with self.reader, self.reader.cursor() as cur:
            cur.execute('SELECT choice,result FROM portal_analysis_decisions')
            self.assertEqual(cur.fetchall(), [('deep_investigate', 'other')])
        run_id, = self.query('SELECT id::text FROM analysis_run')[0]
        report = diagnostics.lookup(self.reader, ['child1'], f'#{decision}')['report']
        self.assertIn('## Dokimasia diagnostics', report)
        self.assertIn('fetch', report.lower())
        self.assertIn('deep_investigate', report)
        for marker in ('PRIVATE_', 'child1', 'example.com', 'example.test',
                       ADDR, MID, ref, f'#{decision}', run_id, '8461207'):
            self.assertNotIn(marker.lower(), report.lower())

    def test_expired_history_hidden_before_cleanup_and_recent_attempt_survives(self):
        old = self.record(OTHER, ms=20)
        own = self.record(ms=30)
        self.query("UPDATE analysis_run SET started_at=now()-interval '31 days'")
        self.assertEqual(self.record(ms=40), own)
        self.assertIsNone(diagnostics.lookup(self.reader, ['partner'], old))
        visible = diagnostics.lookup(self.reader, ['child1'], own)
        self.assertEqual(len(visible['runs']), 1)
        self.assertEqual([e['duration_ms'] for e in visible['runs'][0]['events']], [40])
        self.assertEqual(self.query('SELECT count(*) FROM analysis_run'), [(3,)])
        with closing(db()) as conn, conn:
            telemetry.cleanup(conn, 30)
        self.assertEqual(self.query('SELECT duration_ms FROM analysis_event'), [(40,)])
        self.assertEqual(self.query('SELECT count(*) FROM analysis_run'), [(1,)])
        self.assertEqual(self.query('SELECT mailbox FROM analysis_message'), [(MB,)])
        self.assertEqual(diagnostics.lookup(self.reader, ['child1'], own)['ref'], own)

    def test_checkpoint_survives_caller_rollback_without_committing_the_mail_change(self):
        with closing(db()) as conn, self.assertRaisesRegex(RuntimeError, 'PRIVATE_FAILURE'), conn:
            with conn.cursor() as cur:
                cur.execute("UPDATE mail SET subject='PRIVATE_UPDATE'")
            with telemetry.run(conn, MB, 17, 1) as run:
                telemetry.event('fetch', 'ok', 13)
                telemetry.checkpoint()
                self.assertEqual(self.query('SELECT partial, outcome FROM analysis_run'), [(True, 'running')])
                self.assertEqual(self.query('SELECT duration_ms FROM analysis_event'), [(13,)])
                ref, = self.query('SELECT id FROM analysis_message')[0]
                self.assertTrue(diagnostics.lookup(self.reader, ['child1'], f'M-{ref}')['partial'])
                raise RuntimeError('PRIVATE_FAILURE')
        self.assertEqual(self.query('SELECT subject FROM mail'), [(None,)])
        self.assertEqual(self.query('SELECT outcome FROM analysis_run WHERE id=%s', (run.id,)), [('error',)])

    def test_blocked_telemetry_cannot_abort_the_mail_transaction(self):
        def process_mail():
            with closing(db()) as conn, conn:
                with telemetry.run(conn, MB, 17, 1) as run, conn.cursor() as cur:
                    cur.execute("UPDATE mail SET verdict='safe'")
                    telemetry.event('fetch', 'ok', 12)
                    run.finish('safe')

        before = telemetry.dropped()
        # Isolate the writer's cooldown and release the lock even on test timeout.
        with ThreadPoolExecutor(max_workers=1) as worker, closing(db()) as blocker, blocker:
            with blocker.cursor() as cur:
                cur.execute('LOCK TABLE analysis_message IN ACCESS EXCLUSIVE MODE')
            worker.submit(process_mail).result(timeout=5)
        self.assertGreater(telemetry.dropped(), before)
        self.assertEqual(self.query('SELECT verdict FROM mail'), [('safe',)])
        self.assertEqual(self.query('SELECT count(*) FROM analysis_run'), [(0,)])

    def test_busy_history_does_not_break_detail_or_change_caller_timeout(self):
        self.record()
        with closing(db()) as blocker, blocker, self.reader, self.reader.cursor(cursor_factory=RealDictCursor) as cur:
            with blocker.cursor() as lock:
                lock.execute('LOCK TABLE analysis_run IN ACCESS EXCLUSIVE MODE')
            cur.execute("SET LOCAL lock_timeout='3s'")
            self.assertIsNone(diagnostics.history(cur, MB, 17, 1))
            cur.execute("SHOW lock_timeout")
            self.assertEqual(cur.fetchone()['lock_timeout'], '3s')

    def test_auth_warning_counts_live_deliveries_once_per_mailbox(self):
        def count(scope):
            with self.reader, self.reader.cursor(cursor_factory=RealDictCursor) as cur:
                return diagnostics.statistics(cur, scope)['auth_warnings']

        with closing(db()) as conn, conn:
            def observe(n, stamp, trigger='live', requirement='either'):
                with telemetry.run(conn, MB, 17, n, trigger=trigger) as run:
                    telemetry.event('llm', 'ok', 1, auth_stamp=stamp, auth_requirement=requirement)
                    run.finish('safe')

            for uid in range(1, 20):
                observe(uid, 'unmatched' if uid <= 18 else 'matched')
            observe(1, 'unmatched', 'retry')
            observe(21, 'unmatched', 'catchup')
            observe(22, 'absent')
            observe(23, 'matched', requirement='local')
            self.assertEqual(count([MB]), [])
            observe(20, 'matched')
            self.assertEqual(count([OTHER]), [])
            warnings = count([MB])
            self.assertEqual(len(warnings), 1)
            self.assertEqual((warnings[0]['unmatched'], warnings[0]['total']), (18, 20))
            self.assertNotIn(MB, str(warnings))
            observe(24, 'matched')
            self.assertEqual(count([MB]), [])

    def test_ocr_statistics_are_mailbox_scoped(self):
        for mailbox, ms in ((MB, 50), (OTHER, 500)):
            with closing(db()) as conn, conn:
                with telemetry.run(conn, mailbox, 17, 1, kind='initial', trigger='live') as run:
                    telemetry.event('attachment', 'ok', ms, kind='pdf', ocr_attempted=True,
                                    ocr_pages=1, ocr_chars=40, ocr_ms=10, lock_wait_ms=5, exec_ms=38, attachment_no=1)
                    run.finish('safe')
        with closing(db()) as conn, conn:
            with telemetry.run(conn, MB, 17, 1, kind='investigation', trigger='retry', attempt=2) as run:
                telemetry.event('ocr_recheck', 'ok', 120)
                telemetry.event('attachment', 'timeout', 100, kind='pdf', ocr_attempted=True,
                                ocr_fail_reason='render_err', ocr_timed_out=True, attachment_no=1)
                telemetry.event('attachment', 'unsupported', 1, mime_bucket='archive', attachment_no=2)
                run.finish('review')
        with self.reader, self.reader.cursor(cursor_factory=RealDictCursor) as cur:
            stats = diagnostics.statistics(cur, [MB])
        self.assertEqual(stats['attempts'], 2)
        self.assertEqual(stats['successful'], 1)
        self.assertEqual(stats['failures'], 1)
        self.assertEqual(stats['timeouts'], 1)
        self.assertEqual(stats['rechecks'], 1)
        self.assertEqual(stats['retries'], 1)
        self.assertEqual(stats['unsupported'], {'archive': 1})
        self.assertEqual(stats['timings']['attachment'], {'p50': 50, 'p95': 100})
        self.assertEqual(stats['timings']['lock_wait']['p50'], 5)
        self.assertEqual(stats['timings']['sandbox']['p50'], 38)
