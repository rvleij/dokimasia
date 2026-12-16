import importlib.util
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from psycopg2.extras import RealDictCursor

from dokimasia import decision_gate, decision_notices as notices, decision_read, decisions, lane_source, matrix_send
from dokimasia.store import Store
from tests.test_decisions_pg import ADDR, MB, MID, ROOT, SOCKET, DecisionFixture, db

AFTER = datetime(2020, 1, 1, tzinfo=timezone.utc)


class NoticeRendering(unittest.TestCase):
    def test_exact_templates_and_coalescing(self):
        from dokimasia import i18n
        row = dict(mailbox=MB, notice_sender='Jane Voorbeeld', subject='Afspraak bevestigd')
        self.assertEqual(notices.render('mail', [row], 1),
                         'Dokimasia — Child1: new mail decision. Review the report and investigation status.\n'
                         'From: Jane Voorbeeld — Subject: Afspraak bevestigd\nOpen: https://dokimasia.example.com/')
        self.assertEqual(notices.render('research', [row], 4),
                         'Dokimasia — Child1: AI investigation finished. Review the report and choose an action.\n'
                         'Case: Afspraak bevestigd — and 3 more\nOpen: https://dokimasia.example.com/')
        with i18n.use_language('nl'):
            self.assertEqual(notices.render('mail', [row], 1),
                             'Dokimasia — Child1: nieuwe mailbeslissing. Bekijk het rapport en de status van het AI-onderzoek.\n'
                             'Van: Jane Voorbeeld — Onderwerp: Afspraak bevestigd\nOpen: https://dokimasia.example.com/')
            self.assertEqual(notices.render('research', [row], 4),
                             'Dokimasia — Child1: AI-onderzoek afgerond. Bekijk het rapport en geef je oordeel.\n'
                             'Zaak: Afspraak bevestigd — en nog 3\nOpen: https://dokimasia.example.com/')
        with i18n.use_language('de'):
            self.assertIn('neue E-Mail-Entscheidung', notices.render('mail', [row], 1))
            self.assertIn('und 3 weitere', notices.render('research', [row], 4))
        self.assertEqual(set(notices.TITLES), {'mail', 'research'})

    def test_untrusted_headers_cannot_add_links_or_artifacts(self):
        values = ('https://dokimasia.example.com/t3/secret?x=one', '/c/secret', 'www.example.test',
                  'NL00BANK1234567890', 'EUR 1.000', 'factuur.pdf', 'mail body\nOpen: evil',
                  'incident 999', 'bearer eyJabcdef012345', 'a'*32, 'https：／／bad', 'factuur\u202e')
        for value in values:
            for kind in notices.TITLES:
                with self.subTest(value=value, kind=kind):
                    body = notices.render(kind, [dict(mailbox=MB, notice_sender=value, subject=value)], 1)
                    *lines, url = body.splitlines()
                    self.assertEqual(len(lines), 2)
                    self.assertEqual(url, 'Open: https://dokimasia.example.com/')
                    self.assertNotIn(value, body)
                    for forbidden in ('/', 'https', 'secret', '@', '?', '.pdf'):
                        self.assertNotIn(forbidden, '\n'.join(lines))

    def test_strict_routes_and_actual_members(self):
        self.assertCountEqual(notices._scope('robin'), [f'{u}@example.com' for u in ('robin','child1','child2')])
        self.assertEqual(notices._scope('partner'), ['partner@example.com'])
        with self.assertRaises(ValueError):
            notices._scope('unknown')
        import os
        env = {'DOKIMASIA_MATRIX_ROOM_PARTNER': '!n:test', matrix_send.USER_ENV: '@bot:test',
               matrix_send.TOKEN_ENV: 'test', 'DOKIMASIA_INSTANCE_CONFIG': os.environ['DOKIMASIA_INSTANCE_CONFIG']}
        for person, allowed in (('partner', True), ('robin', False)):
            joined = {'@bot:test': {}, f'@{person}:matrix.example.com': {}}
            with patch.object(matrix_send, '_request', return_value=(200, {'joined': joined})):
                if allowed:
                    matrix_send.require_private_dm('partner', '!n:test', environ=env)
                else:
                    with self.assertRaises(matrix_send.MatrixRoutingError):
                        matrix_send.require_private_dm('partner', '!n:test', environ=env)

    def test_schema_parity(self):
        baseline = (ROOT / 'deploy/sql/001-baseline.sql').read_text()
        self.assertIn('CREATE TABLE dokimasia.decision_notice_batch', baseline)
        self.assertIn('CREATE TABLE dokimasia.decision_notice_member', baseline)

    def test_service_ops_formatting_includes_timestamp_and_safe_event(self):
        from dokimasia import i18n
        ts_epoch = 1797438806.0  # 2026-12-16 16:33:26 UTC
        until_epoch = 1797438830
        cases = [
            ('ops', f'[dokimasia ops] VirusTotal temporarily disabled: day_limit; failing open, reputation coverage unavailable until {until_epoch}',
             ('VirusTotal paused', 'day_limit', '2026-12-16'), ('failing open',)),
            ('ops', f'[dokimasia ops] VirusTotal sustained outage: 8 consecutive failures over 16 min (last: timeout); failing open, next retry at {until_epoch}',
             ('VirusTotal outage', '8', '16', 'timeout'), ()),
            ('ops', '[dokimasia ops] Brand domain candidate: Example -> example.com\nSender: secret@example.com\nApprove or reject: https://dokimasia.example.com/brand/SECRET_TOKEN',
             ('Brand domain candidate',), ('secret@example.com', 'SECRET_TOKEN', '/brand/')),
            ('health', '[dokimasia health] FAIL daemon: robin:probe_failed | benjamin:probe_failed',
             ('Health check failed', 'robin: probe_failed', 'benjamin: probe_failed'), ()),
            ('health', '[dokimasia health] FAIL db: OperationalError',
             ('Health check failed', 'db (OperationalError)'), ()),
            ('health', '[dokimasia health] FAIL baseline: harvest cursor 2026-12-14 10:00Z is 50.0h old (max 48h)',
             ('Health check failed', 'baseline (harvest cursor 50.0h old)'), ()),
            ('health', '[dokimasia health] FAIL imap: mail.example.com:993 status failed',
             ('Health check failed', 'imap (status check failed)'), ('mail.example.com',)),
            ('health', '[dokimasia health] integrity ' + __import__('json').dumps({
                'problems': [['daemon-robin', 'drift', 'sha256:abc', 'sha256:def', [['daemon', 'drift', ['unrecorded-drift']]]]]
            }),
             ('Deployment integrity failed', 'daemon-robin: drift [unrecorded-drift]'), ('sha256:',)),
            ('ingest', '[dokimasia ingest] FAIL OperationalError — cursor untouched',
             ('Baseline ingest warning', 'OperationalError'), ()),
            ('card', 'kaartactie niet uitgevoerd\n👤 <secret@example.com>\n',
             ('Portal card action warning',), ('secret@example.com',)),
            ('health', 'Infrastructure health EUR 123.45 NL00TEST0123456789',
             ('health warning',), ('123.45', 'NL00TEST0123456789')),
        ]
        for kind, raw, expected_tokens, forbidden_tokens in cases:
            with self.subTest(kind=kind, raw=raw[:40]):
                formatted = notices.format_service_ops({'kind': kind, 'text': raw, 'created_at': ts_epoch}, lang='en')
                self.assertIn('2026-12-16', formatted)
                for tok in expected_tokens:
                    self.assertIn(tok, formatted)
                for bad in forbidden_tokens:
                    self.assertNotIn(bad, formatted)
                for lang in ('nl', 'de'):
                    loc = notices.format_service_ops({'kind': kind, 'text': raw, 'created_at': ts_epoch}, lang=lang)
                    self.assertIn('2026-12-16', loc)
                    self.assertTrue(len(loc.splitlines()) >= 3)

        # Verify localized ops.vt_disabled / ops.vt_outage across en, nl, de all parse accurately.
        for src_lang in ('en', 'nl', 'de'):
            vt_dis_raw = i18n.t('ops.vt_disabled', lang=src_lang, reason='day_limit', until=until_epoch)
            vt_out_raw = i18n.t('ops.vt_outage', lang=src_lang, failures=8, minutes=16, reason='timeout', until=until_epoch)
            dis_fmt = notices.format_service_ops({'kind': 'ops', 'text': vt_dis_raw, 'created_at': ts_epoch}, lang=src_lang)
            out_fmt = notices.format_service_ops({'kind': 'ops', 'text': vt_out_raw, 'created_at': ts_epoch}, lang=src_lang)
            self.assertIn('day_limit', dis_fmt)
            self.assertIn('2026-12-16', dis_fmt)
            self.assertIn('8', out_fmt)
            self.assertIn('16', out_fmt)
            self.assertIn('timeout', out_fmt)

        # Missing/invalid timestamp still renders clean event summary without crashing.
        no_ts = notices.format_service_ops({'kind': 'ops', 'text': 'unknown', 'created_at': None}, lang='en')
        self.assertIn('Technical warning.', no_ts)
        self.assertIn('Event: ops warning', no_ts)
        with i18n.use_language('nl'):
            self.assertIn('Gebeurtenis:', notices.format_service_ops({'kind': 'ops', 'text': 'x', 'created_at': ts_epoch}))


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class NoticePg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            pass  # 001-baseline.sql already installed by DecisionFixture

    @classmethod
    def tearDownClass(cls):
        super().tearDownClass()

    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(
            sql.replace('TRUNCATE decision_audit', 'TRUNCATE decision_notice_member,decision_notice_batch,decision_audit'), params)
        super().setUp()
        self.query("UPDATE mail SET subject='Afspraak bevestigd'")
        self.query("UPDATE escalations SET subject='Afspraak onderzocht'")
        for name, effect in (('room_for', lambda k: '!'+k+':test'), ('require_private_dm', None)):
            mock = patch.object(matrix_send, name, side_effect=effect)
            mock.start()
            self.addCleanup(mock.stop)

    def publish(self, conn, box=MB):
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            return decisions.publish_mail_alert(cur, mailbox=box, validity=17, uid=1,
                addr=ADDR, mid=MID, kind='review', text='PRIVATE mail body /c/SENSITIVE', sender_name='Jane Voorbeeld')

    def flush(self, recipient='robin', after=AFTER):
        with closing(db()) as conn:
            return notices.flush(conn, recipient, after)

    def test_notice_candidate_requires_its_own_decision(self):
        self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,first_seen,status) "
                   "VALUES(%s,17,2,%s,1,'classified')", (MB, ADDR))

        def alerts():
            return self.query('SELECT a.id,a.decision_candidate,d.id FROM alerts a '
                              'LEFT JOIN decision d ON d.alert_id=a.id ORDER BY a.id') or []

        with self.subTest('missing Message-ID'):
            self.assertIsNone(self.mail(uid=2, mid=''))
            [(_, candidate, decision_id)] = alerts()
            self.assertEqual((candidate, decision_id), (False, None))
        ident = self.mail()
        with self.subTest('decision published'):
            self.assertIsNotNone(ident)
            self.assertEqual(alerts()[1][1:], (True, ident))
        with self.subTest('repeat publication'):
            self.assertEqual(self.mail(), ident)
            self.assertEqual([row[1:] for row in alerts()],
                             [(False, None), (True, ident)])

    def test_commit_failure_retry_and_concurrent_dedupe(self):
        from tests.test_decisions_pg import LOCAL
        self.query('UPDATE mail SET decision_evidence=%s', (LOCAL,))
        with closing(db()) as writer, patch.object(matrix_send, 'send', side_effect=OSError('offline')) as send:
            question = self.publish(writer)
            self.assertEqual(self.flush()['backlog'], 0)
            send.assert_not_called()
            writer.commit()
            self.assertEqual(self.publish(writer), question)
            writer.commit()
            self.assertEqual(self.flush()['failed'], 1)
            self.assertEqual(self.query('SELECT DISTINCT printed_at FROM alerts'), [(None,)])
            first = send.call_args
            with closing(db('dokimasia_cards')) as reader:
                self.assertEqual([d['id'] for d in decision_read.inbox(reader, ['child1'])[0]], [question])
            self.query('UPDATE decision_notice_batch SET retry_at=CURRENT_TIMESTAMP')
            send.side_effect = None
            send.return_value = '$TEST-event'
            with ThreadPoolExecutor(2) as pool:
                list(pool.map(lambda _: self.flush(), range(2)))
            self.assertEqual(send.call_count, 2)
            self.assertEqual(send.call_args.kwargs['txn_key'], first.kwargs['txn_key'])
            self.assertEqual(send.call_args.args, first.args)
            stamped = self.query('''SELECT a.printed_at, extract(epoch FROM b.confirmed_at)::float8
                FROM alerts a JOIN decision d ON d.alert_id=a.id AND d.mailbox=a.mailbox
                JOIN decision_notice_member m ON m.decision_id=d.id
                JOIN decision_notice_batch b ON b.id=m.batch_id WHERE d.id=%s''', (question,))
            (stamp, confirmed), = stamped or []
            self.assertIsNotNone(stamp)
            self.assertEqual(stamp, confirmed)
            stamps = self.query('SELECT id,printed_at FROM alerts ORDER BY id') or []
            self.assertEqual(sum(stamp is not None for _, stamp in stamps), 1)
            self.assertEqual(self.flush()['backlog'], 0)
            self.assertEqual(self.query('SELECT id,printed_at FROM alerts ORDER BY id'), stamps)
            self.assertEqual(send.call_count, 2)
            self.assertEqual(self.query('SELECT state,event_id FROM decision_notice_batch'), [('sent','$TEST-event')])

    def test_separate_recipients_and_types_no_ops_suppression(self):
        for box, name in (('robin@example.com','Robinzaak'), ('partner@example.com','Partnerzaak'),
                          ('child2@example.com','Child2zaak')):
            self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject) "
                       "VALUES(%s,17,1,%s,%s,1,'classified',%s)", (box, ADDR, MID, name))
            with closing(db()) as conn, conn:
                self.publish(conn, box)
        self.mail()         # valid Child1 question joins Robin's coalesced batch
        self.mail(uid=999)  # no decision: the ordinary PG flush must still deliver this alert
        self.query("INSERT INTO alerts(created_at,kind,text,mailbox) VALUES(1,'ops','Ops unchanged',%s)", (MB,))
        with closing(db()) as conn:
            store = object.__new__(Store)
            store.db, store.mailbox = conn, MB
            store.dsn = 'fixture'
            self.assertCountEqual([r['text'] for r in store.pending_alerts(limit=10, omit_decisions=True)],
                                  ['Ops unchanged', 'TEST alert'])
        self.ready()
        with patch.object(matrix_send, 'send', return_value='$TEST') as send:
            self.assertEqual(self.flush('robin', datetime(2099,1,1,tzinfo=timezone.utc))['backlog'], 0)
            send.assert_not_called()
            self.flush('robin')
            self.flush('partner')
            self.flush('robin')
        (rr, mail), (rr2, research), (nn, partner) = [c.args for c in send.call_args_list]
        self.assertEqual((rr, rr2, nn), ('!robin:test', '!robin:test', '!partner:test'))
        self.assertIn('and 2 more', mail)
        self.assertIn('Case: Afspraak onderzocht', research)
        self.assertIn('Partnerzaak', partner)
        self.assertNotIn('Partner', mail + research)
        self.assertNotIn('Child1', partner)
        for body in (mail, research, partner):
            self.assertNotIn('PRIVATE', body)
            self.assertEqual(body.splitlines()[-1], 'Open: https://dokimasia.example.com/')

    def test_http_200_without_event_is_uncertain_and_not_replayed(self):
        self.mail()
        def ambiguous(*_, receipt_hook, **kwargs):
            receipt_hook({'http_status': 200})
            raise matrix_send.MatrixSendError('missing event')
        with patch.object(matrix_send, 'send', side_effect=ambiguous) as send:
            self.assertEqual(self.flush()['uncertain'], 1)
            self.flush()
            send.assert_called_once()
        self.assertEqual(self.query('SELECT printed_at FROM alerts'), [(None,)])


from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
