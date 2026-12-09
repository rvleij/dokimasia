import json
import importlib.util
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, time, timedelta
from zoneinfo import ZoneInfo
import unittest
from unittest.mock import patch

from psycopg2.extras import Json, RealDictCursor

from dokimasia import decision_notices as notices, decision_read, matrix_send
from tests import test_decision_notices as notice_tests
from tests.test_decisions_pg import LOCAL, ADDR, MB, MID, ROOT, SOCKET, DecisionFixture, db

AMSTERDAM = ZoneInfo('Europe/Amsterdam')
AFTER = notice_tests.AFTER


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class QuietHoursPg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            for migration in ('002-decision-notice.sql', '003-decision-rollout.sql',
                              '006-auto-research.sql', '007-decision-quiet-hours.sql', '009-unified-notices.sql'):
                pass  # schema already installed by 001-baseline.sql

    @classmethod
    def tearDownClass(cls):
        with cls.admin.cursor() as cur:
            cur.execute('DROP TRIGGER decision_schedule_notice ON decision; '
                        'DROP TRIGGER decision_bind_research_advice ON decision; '
                        'DROP TABLE decision_notice_member, decision_notice_batch, decision_notice_hours, decision_rollout')
        super().tearDownClass()

    flush = notice_tests.NoticePg.flush
    publish = notice_tests.NoticePg.publish

    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(
            sql.replace('TRUNCATE decision_audit', 'TRUNCATE decision_notice_member,decision_notice_batch,decision_audit'), params)
        super().setUp()
        # Deterministic reference clock anchored to today so 14-day decision deadlines stay open.
        today = datetime.now(AMSTERDAM).date()
        self.set_reference_now(datetime.combine(today, time(12, 0), AMSTERDAM))
        self.query("UPDATE decision_notice_hours SET enabled=true, starts='00:00', ends='08:00', timezone='Europe/Amsterdam'")
        self.query("UPDATE decision_rollout SET phase='active',cutover_at=%s", (AFTER,))
        from tests.test_decisions_pg import LOCAL
        self.query("UPDATE mail SET subject='Afspraak bevestigd', decision_evidence=%s", (LOCAL,))
        self.query("UPDATE escalations SET subject='Afspraak onderzocht'")
        self.clock(1, 13)
        for name, effect in (('room_for', lambda k: '!'+k+':test'), ('require_private_dm', None)):
            mock = patch.object(matrix_send, name, side_effect=effect)
            mock.start()
            self.addCleanup(mock.stop)

    def set_reference_now(self, local_now):
        self.reference_now = local_now
        self.day = local_now.date() - timedelta(days=1)

    def clock(self, hour, minute=0):
        stamp = datetime.combine(self.day, time(hour, minute), AMSTERDAM)
        with self.admin.cursor() as cur:
            cur.execute('CREATE OR REPLACE FUNCTION dokimasia.decision_notice_clock() RETURNS timestamptz '
                        'LANGUAGE sql VOLATILE AS %s', (cur.mogrify('SELECT %s::timestamptz', (stamp,)).decode(),))
        return stamp

    def extra_mail(self, uid, subject, evidence=None, box=MB):
        self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,decision_evidence) "
                   "VALUES(%s,17,%s,%s,%s,1,'classified',%s,%s)", (box, uid, ADDR, MID, subject, evidence if isinstance(evidence, str) else Json(evidence if evidence is not None else json.loads(LOCAL))))
        return self.mail(uid=uid, mailbox=box)

    def _run_mixed_bundle(self, local_now):
        self.setUp()
        self.set_reference_now(local_now)
        self.clock(1, 13)
        with closing(db()) as conn, conn:
            first = self.publish(conn)
        self.clock(1, 14)
        research = self.ready()
        others = [self.extra_mail(i, subject) for i, subject in enumerate(
            ('Voorstel', 'Nieuwe afspraak', 'Wijziging planning'), 2)]
        with closing(db('dokimasia_cards')) as reader:
            rows, *_ = decision_read.inbox(reader, ['child1'], now=self.reference_now)
        self.assertCountEqual([r['id'] for r in rows], [first, research, *others])
        due = datetime.combine(self.day, time(8), AMSTERDAM)
        answer = next(r for r in rows if r['id'] == research)
        self.assertEqual(answer['published_at'], datetime.combine(self.day, time(1, 14), AMSTERDAM))
        self.assertEqual(answer['deadline'], due + timedelta(hours=72))
        self.assertEqual(next(r for r in rows if r['id'] == first)['deadline'], due + timedelta(days=14))
        with patch.object(matrix_send, 'send', return_value='$TEST-bundle') as send:
            self.assertEqual(self.flush()['backlog'], 0)
            self.clock(7, 59)
            self.flush()
            send.assert_not_called()
            self.clock(8)
            with ThreadPoolExecutor(2) as pool:
                list(pool.map(lambda _: self.flush(), range(2)))
            self.flush()
            send.assert_called_once()
        room, body = send.call_args.args
        self.assertEqual(room, '!robin:test')
        self.assertIn('Dokimasia — Action: overnight summary (5 cases)', body)
        self.assertIn('From: Jane Voorbeeld — Subject: Afspraak bevestigd', body)
        for subject in ('Afspraak onderzocht', 'Voorstel', 'Nieuwe afspraak', 'Wijziging planning'):
            self.assertIn(subject, body)
        self.assertTrue(body.endswith('Open: https://dokimasia.example.com/'))
        self.assertEqual(self.query('SELECT kind,state,event_id,quiet_until FROM decision_notice_batch'),
                         [('night','sent','$TEST-bundle',due)])
        self.assertCountEqual([r[0] for r in self.query('SELECT decision_id FROM decision_notice_member')],
                              [first, research, *others])
        self.assertEqual(self.query('''SELECT count(*), count(*) FILTER
            (WHERE a.printed_at=extract(epoch FROM b.confirmed_at)::float8)
            FROM alerts a JOIN decision d ON d.alert_id=a.id AND d.mailbox=a.mailbox
            JOIN decision_notice_member m ON m.decision_id=d.id
            JOIN decision_notice_batch b ON b.id=m.batch_id'''), [(4, 4)])

    def test_one_durable_mixed_bundle_and_immediate_portal(self):
        today = datetime.now(AMSTERDAM).date()
        for local_now in (
            datetime.combine(today - timedelta(days=1), time(23, 59), AMSTERDAM),
            datetime.combine(today, time(0, 1), AMSTERDAM),
            datetime.combine(today, time(12, 0), AMSTERDAM),
        ):
            with self.subTest(local_now=local_now.isoformat()):
                self._run_mixed_bundle(local_now)

    def test_class_one_hard_hit_and_verified_bec_but_not_model_summary(self):
        research = self.ready(report={'summary':'Verdacht','findings':['TEST model claim']})
        hard = self.extra_mail(2, 'Harde hit', {'hard':True, 'hard_hits':['TEST detector evidence']})
        bec = self.extra_mail(3, 'Betaalafwijking', {'payment':dict(changed=True,anchor_status='verified',uncertain=False)})
        uncertain = self.extra_mail(4, 'Onduidelijke betaling', {'payment':dict(changed=True,anchor_status='verified',uncertain=True)})
        evidence = dict((ident, (urgent, due)) for ident, urgent, due in self.query(
            'SELECT id,notice_urgent,notice_due_at FROM decision'))
        for ident in (hard, bec):
            self.assertEqual(evidence[ident], (True, None))
        for ident in (research, uncertain):
            self.assertFalse(evidence[ident][0]); self.assertIsNotNone(evidence[ident][1])
        with patch.object(matrix_send, 'send', return_value='$TEST-urgent') as send:
            self.flush()
            send.assert_called_once()
        self.assertCountEqual([row[0] for row in self.query('SELECT decision_id FROM decision_notice_member')], [hard,bec])
        self.assertEqual(self.query('SELECT kind,urgent,state,event_id FROM decision_notice_batch'),
                         [('mail',True,'sent','$TEST-urgent')])

    def test_night_retry_same_transaction_even_if_success_response_lost(self):
        self.ready()
        self.clock(8)
        def ambiguous(*args, receipt_hook, **kwargs):
            receipt_hook({'http_status': 200})
            raise matrix_send.MatrixSendError('TEST event missing')
        with patch.object(matrix_send, 'send', side_effect=ambiguous) as send:
            with self.assertLogs(notices.__name__, 'ERROR') as logs:
                self.assertEqual(self.flush()['failed'], 1)
            self.assertIn('retry scheduled', logs.output[0])
            self.flush()
            send.assert_called_once()
            self.query('UPDATE decision_notice_batch SET retry_at=CURRENT_TIMESTAMP')
            send.side_effect = None
            send.return_value = '$TEST-restored'
            self.assertEqual(self.flush()['failed'], 0)
            self.assertEqual(send.call_count, 2)
            first, second = send.call_args_list
            self.assertEqual(first.args, second.args)
            self.assertEqual(first.kwargs['txn_key'], second.kwargs['txn_key'])
        self.assertEqual(self.query('SELECT state,event_id,attempts,confirmed_at IS NOT NULL FROM decision_notice_batch'),
                         [('sent','$TEST-restored',1,True)])

    def test_boundary_dst_cross_midnight_and_other_recipient(self):
        def end(stamp):
            return self.query('SELECT decision_notice_quiet_end(%s)', (stamp,))[0][0]
        for date, offset in (('2026-03-29', '+02'), ('2026-10-25', '+01')):
            start_offset = '+01' if offset == '+02' else '+02'
            self.assertEqual(end(f'{date} 00:00{start_offset}'), datetime.fromisoformat(f'{date}T08:00{offset}:00'))
            self.assertIsNone(end(f'{date} 08:00{offset}'))
        self.query("UPDATE decision_notice_hours SET starts='22:00',ends='06:00'")
        self.assertEqual(end('2026-11-19 22:00+01'), datetime.fromisoformat('2026-11-20T06:00+01:00'))
        self.assertIsNone(end('2026-11-20 06:00+01'))
        self.query("UPDATE decision_notice_hours SET starts='00:00',ends='08:00'")
        other = self.extra_mail(2, 'Andere ontvanger', box='partner@example.com')
        due = datetime.combine(self.day, time(8), AMSTERDAM)
        self.assertEqual(self.query('SELECT notice_due_at FROM decision WHERE id=%s', (other,)), [(due,)])
        hard = self.extra_mail(3, 'Urgent bericht', {'hard': True, 'hard_hits': ['hard TEST']},
                               box='partner@example.com')
        self.assertEqual(self.query('SELECT notice_urgent FROM decision WHERE id=%s', (hard,)), [(True,)])
        with patch.object(matrix_send, 'send', return_value='$TEST-other') as send:
            self.flush('partner')
            send.assert_called_once()
            self.assertEqual(send.call_args.args[0], '!partner:test')
            self.assertIn('Urgent bericht', send.call_args.args[1])
            self.clock(8, 1)
            self.flush('partner')
            self.assertEqual(send.call_count, 2)
            self.assertIn('Andere ontvanger', send.call_args.args[1])

    def test_supervisor_honors_due_and_can_bind_mixed_batch(self):
        spec = importlib.util.spec_from_file_location('test_quiet_watch', ROOT/'scripts/dokimasia-deploy-watch.py')
        watch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(watch)
        ident = self.mail()
        def alerts():
            with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                return watch.read_alerts(cur, 0, [])
        row, = alerts()
        due = float(row['notice_due_epoch'])
        with patch.object(watch, 'batch_event_for', return_value=None):
            self.assertEqual(list(watch.receipt_failures([row], {MB:{}}, {}, due-1)), [])
            self.assertEqual(list(watch.receipt_failures([row], {MB:{}}, {}, due+179)), [])
            self.assertEqual(list(watch.receipt_failures([row], {MB:{}}, {}, due+180))[0]['reason'],
                             'missing_Matrix_GET_receipt')
        self.clock(8)
        with patch.object(matrix_send, 'send', return_value='$TEST-bundle'):
            self.flush()
        sent, = alerts()
        self.assertEqual((sent['decision_id'],sent['batch_state'],sent['batch_event_id']), (ident,'sent','$TEST-bundle'))

    def test_watch_uses_receipt_even_for_stamped_alert_below_boundary(self):
        spec = importlib.util.spec_from_file_location('test_receipt_watch', ROOT/'scripts/dokimasia-deploy-watch.py')
        assert spec is not None and spec.loader is not None
        watch = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(watch)
        self.clock(12)
        prior = self.mail()
        with closing(db()) as conn:
            batch = notices._prepare(conn, 'robin', 'mail', AFTER, urgent=False)
        # A pre-release batch already has its receipt but has never been stamped.
        self.query("UPDATE decision_notice_batch SET state='sent', room='!robin:test', "
                   "event_id='$TEST-prior', confirmed_at=now() WHERE id=%s", (batch,))
        delivered = self.extra_mail(2, 'Afgeleverd')
        already_stamped = self.extra_mail(3, 'Eerder gestempeld')
        self.query('UPDATE alerts SET printed_at=123 WHERE id=(SELECT alert_id FROM decision WHERE id=%s)',
                   (already_stamped,))
        with patch.object(matrix_send, 'send', return_value='$TEST-new') as send:
            self.flush()
            self.flush()
            send.assert_called_once()
        missing = self.extra_mail(4, 'Niet afgeleverd')
        with (patch.object(matrix_send, 'send', side_effect=OSError('TEST unavailable')),
              self.assertLogs(notices.__name__, 'ERROR')):
            self.assertEqual(self.flush()['failed'], 1)
        # A source may be decision-bound without the candidate hint; even if
        # stamped, it must not disappear behind the legacy alert boundary.
        self.query('UPDATE alerts SET decision_candidate=false WHERE id=(SELECT alert_id FROM decision WHERE id=%s)',
                   (delivered,))
        with closing(db()) as conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            rows = {r['decision_id']: r for r in watch.read_alerts(cur, 9999999, [])}
        self.assertEqual(set(rows), {prior, delivered, already_stamped, missing})
        self.assertIsNone(rows[prior]['printed_at'])
        self.assertEqual(rows[delivered]['printed_at'], rows[delivered]['batch_confirmed_at'].timestamp())
        self.assertEqual(rows[already_stamped]['printed_at'], 123)
        self.assertIsNone(rows[missing]['printed_at'])

        def get(method, path, **kwargs):
            self.assertEqual(method, 'GET')
            self.assertIn('/rooms/%21robin%3Atest/event/', path)
            eid = path.split('/')[-1].replace('%24', '$')
            if eid == '$TEST-new' and lost:
                return 404, {}
            self.assertIn(eid, {'$TEST-new', '$TEST-prior'})
            return 200, dict(event_id=eid, room_id='!robin:test', sender='@TEST',
                             type='m.room.message', origin_server_ts=int(now * 1000))

        now = max(float(r['notice_due_epoch'] or r['created_at']) for r in rows.values()) + 181
        with (patch.object(matrix_send, 'credentials', return_value=('@TEST', 'unused')),
              patch.object(matrix_send, '_request', side_effect=get)):
            for lost, red in ((False, [missing]), (True, [delivered, already_stamped, missing])):
                failures = list(watch.receipt_failures(rows.values(), {MB: {}}, {}, now))
                self.assertEqual(failures, [dict(mailbox=MB, alert_id=rows[d]['id'],
                                               reason='missing_Matrix_GET_receipt') for d in red])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
