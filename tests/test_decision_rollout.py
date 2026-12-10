"""One database gate exercised by HTTP, alert intake and the real flush code."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from email.message import EmailMessage
import unittest
import threading
from unittest.mock import patch

import psycopg2

from dokimasia import cards, decision_csrf, decision_gate, decision_notices, decisions, matrix_send
from dokimasia.store import Store
from tests import test_decision_http as http
from tests.test_decisions_pg import ACL, ROOT, SECRET, SOCKET, ROBIN, PARTNER, DecisionFixture, db


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class RolloutPg(DecisionFixture, unittest.TestCase):
    request = http.DecisionHTTP.request
    form = http.DecisionHTTP.form
    submit = http.DecisionHTTP.submit

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            for name in ('002-decision-notice.sql', '003-decision-rollout.sql',
                         '007-decision-quiet-hours.sql', '009-unified-notices.sql'):
                pass  # schema already installed by 001-baseline.sql
        cls.install_review()

    @classmethod
    def tearDownClass(cls):
        with cls.admin.cursor() as cur:
            cur.execute('DROP FUNCTION transition_decision_rollout(text,text)')
            cur.execute('DROP TRIGGER decision_schedule_notice ON decision')
            cur.execute('DROP TABLE decision_rollout, decision_notice_member, decision_notice_batch, decision_notice_hours')
        super().tearDownClass()

    def setUp(self):
        original = self.query
        self.query = lambda sql, params=(): original(sql.replace('TRUNCATE decision_audit',
            'TRUNCATE decision_notice_member,decision_notice_batch,decision_audit'), params)
        self.query("UPDATE decision_rollout SET phase='legacy', cutover_at=NULL")
        super().setUp()
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
            decision_writes=True, retire_legacy=True, store_factory=lambda: db('dokimasia_cards'))
        worker = threading.Thread(target=self.server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(worker.join, 5)
        self.addCleanup(self.server.shutdown)

    def transition(self, old, new):
        return self.query('SELECT * FROM transition_decision_rollout(%s,%s)', (old, new))[0]

    def test_lock_drains_and_role_cannot_change_gate(self):
        with closing(db('dokimasia_cards')) as reader, decision_gate.lease(reader) as state:
            self.assertTrue(state.legacy)
            with closing(db('dokimasia_cards')) as conn, self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                with conn, conn.cursor() as cur:
                    cur.execute("SELECT * FROM transition_decision_rollout('legacy','sealed')")
            # A second connection tries the exact production transition, with a short
            # lock deadline so this proves it cannot finish under the existing lease.
            def try_transition():
                with closing(db()) as writer, writer, writer.cursor() as cur:
                    cur.execute("SET LOCAL lock_timeout='100ms'")
                    cur.execute("SELECT * FROM transition_decision_rollout('legacy','sealed')")
            with ThreadPoolExecutor(1) as pool, self.assertRaises(psycopg2.errors.LockNotAvailable):
                pool.submit(try_transition).result(timeout=5)
        self.assertEqual(self.transition('legacy', 'sealed')[0], 'sealed')
        self.assertEqual(self.transition('sealed', 'active')[0], 'active')
        self.assertEqual(self.transition('active', 'paused')[0], 'paused')
        with self.assertRaises(psycopg2.errors.RaiseException):
            self.transition('paused', 'legacy')

    def deliver_through_daemon(self, boxes, *, direct_move=False):
        from dataclasses import replace
        from smtplib import SMTP
        from dokimasia import classify, flag_investigation, main
        from dokimasia.config import DbCfg
        from tests.gap_fixtures import config
        from tests.p4_mail_fixture import mail_fixture

        addresses = [user+'@example.com' for user in boxes]
        with closing(db()) as conn, mail_fixture(addresses) as fixture:
            smtp_port, imap_port, cert, inbox, folders, events = fixture
            # Only the dedicated executor test deliberately bypasses investigation.
            force_direct = patch.object(flag_investigation, 'required', return_value=False) if direct_move else nullcontext()
            with patch.dict('os.environ', {'P4_TEST_DSN': conn.dsn, 'SSL_CERT_FILE': cert}), \
                 force_direct, \
                 patch.object(main, '_profile_guard_live', return_value=False), \
                 patch.object(classify, 'api_key_from_env', return_value='TEST'), \
                 patch.object(classify, 'call', return_value=classify.Verdict(
                     verdict='phishing' if direct_move else 'review', confidence=1, category='other', reasons=['TEST model verdict'])):
                for address in addresses:
                    msg = EmailMessage()
                    msg['From'] = 'Jane Voorbeeld <jane@example.test>'
                    msg['To'] = address
                    msg['Subject'] = 'Rooktest beslisinbox'
                    msg['Message-ID'] = '<p4-smoke-'+address.split('@')[0]+'@example.test>'
                    msg.set_content('Fictieve mail; geen actie nodig.')
                    with SMTP('127.0.0.1', smtp_port, timeout=5) as smtp:
                        self.assertEqual(smtp.send_message(msg), {})
                    cfg = config(address)
                    cfg = replace(cfg, imap=replace(cfg.imap, host='127.0.0.1', port=imap_port,
                                                  password='fixture'), db=DbCfg(dsn_env='P4_TEST_DSN'))
                    self.assertEqual(main.run_once(cfg), 0)
                    self.assertEqual(main.run_once(cfg), 0)
                    observed = [(verb, uid) for who, verb, uid in events if who == address]
                    if direct_move:
                        self.assertEqual(observed, [('SMTP', 2), ('FETCH', 2), ('COPY', 2), ('EXPUNGE', 2)])
                        self.assertEqual(inbox[address], {})
                        self.assertEqual([row[2] for row in folders[address]['AI Quarantine'].values()],
                                         [str(msg['Message-ID'])])
                    else:
                        self.assertEqual(observed, [('SMTP', 2), ('FETCH', 2)])
                        self.assertEqual(set(inbox[address]), {2})
                        self.assertEqual(inbox[address][2][2], str(msg['Message-ID']))
                        self.assertIn(r'\Flagged', inbox[address][2][1])
                        self.assertFalse(folders[address].get('AI Quarantine'))
        rows = self.query("SELECT mailbox,id FROM decision WHERE source_id='17:2' AND kind='mail'")
        assert rows is not None
        return {mailbox.split('@')[0]: ident for mailbox, ident in rows}

    def test_direct_move_executor_copies_before_expunge_and_repoll_is_noop(self):
        self.assertEqual(set(self.deliver_through_daemon(('child1',), direct_move=True)), {'child1'})

    def test_four_fixture_mails_ignore_obsolete_phase_but_respect_floor(self):
        boxes = ('robin', 'child1', 'child2', 'partner')
        def store(user, **_):
            with closing(db()) as conn:
                result = Store(conn.dsn)
            result.mailbox = user+'@example.com'
            return result
        def intake(user, uid, subject):
            mail = EmailMessage()
            mail['From'] = 'Jane Voorbeeld <jane@example.test>'
            mail['To'] = user+'@example.com'
            mail['Subject'] = subject
            mail['Message-ID'] = f'<test-{user}-{uid}@example.test>'
            mail.set_content('Fictieve mail; geen actie nodig.')
            with closing(store(user)) as ledger:
                ledger.set_uidvalidity(ledger.mailbox, 17)
                self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject) "
                           "VALUES(%s,17,%s,%s,%s,1,'classified',%s)",
                           (ledger.mailbox, uid, mail['From'].addresses[0].addr_spec, str(mail['Message-ID']), str(mail['Subject'])))
                return ledger.add_decision_alert('review', 'Fixture', uid=uid,
                    addr=mail['From'].addresses[0].addr_spec, mid=str(mail['Message-ID']),
                    source_folder='AI Reviewed', sender_name=mail['From'].addresses[0].display_name)
        def flush(*users):
            for user in users:
                if user in ('robin', 'partner'):
                    self.assertEqual(decision_notices.main(['--recipient', user]), 0)
        self.assertIsNotNone(intake('robin', 10, 'Historisch bericht'))
        self.transition('legacy', 'sealed')
        phase, floor, _ = self.transition('sealed', 'active')
        self.assertEqual(phase, 'active')
        self.assertEqual(self.transition('active', 'paused')[1], floor)
        self.query("""CREATE OR REPLACE FUNCTION dokimasia.decision_notice_clock() RETURNS timestamptz
                      LANGUAGE sql STABLE AS $$ SELECT TIMESTAMPTZ '2026-11-24 12:00:00+01' $$""")
        ids = self.deliver_through_daemon(boxes)
        self.assertEqual(set(ids), set(boxes))
        self.assertEqual(self.query('SELECT count(*) FROM decision WHERE published_at >= %s', (floor,)), [(4,)])
        for user, ident in ids.items():
            owner, other = (PARTNER, ROBIN) if user == 'partner' else (ROBIN, PARTNER)
            self.assertEqual(self.request(f'/decisions/{ident}', owner)[0], 200)
            self.assertEqual(self.request(f'/decisions/{ident}', other)[0], 404)
            self.assertEqual(self.request(f'/decisions/{ident}', 'TEST-unassigned')[0], 404)
        with closing(store('partner')) as ledger:
            ledger.add_alert('health', 'TEST: health lane still delivers to operator')
        alert, = self.query("SELECT id FROM alerts WHERE kind='health'")[0]
        with (patch.object(decision_notices, 'ledger_mode', return_value='pg'),
              patch.object(decision_notices, 'open_ledger', side_effect=store),
              patch.object(decision_notices, 'matrix_on', return_value=True),
              patch.object(decision_notices, 'alerts_after', return_value=floor.timestamp()),
              patch.object(matrix_send, 'room_for', side_effect=lambda target: '!'+target+':test'),
              patch.object(matrix_send, 'require_private_dm'),
              patch.object(matrix_send, 'send', side_effect=['$robin-test', '$health-test', '$partner-test']) as send):
            flush(*boxes)
            self.assertEqual(send.call_count, 3)
            health, = [call for call in send.call_args_list if call.kwargs['txn_key'] == f'alert:{alert}']
            self.assertEqual(health.args[0], '!robin:test')
            self.assertEqual(self.query('SELECT event_id,state FROM decision_notice_batch WHERE source_alert=%s',
                                        (alert,)), [('$health-test', 'sent')])
            self.assertEqual(self.query('SELECT recipient,count(*) FROM decision_notice_member GROUP BY recipient ORDER BY 1'),
                             [('partner', 1), ('robin', 3)])
            self.assertEqual(self.query('SELECT d.mailbox,m.recipient FROM decision_notice_member m '
                                        'JOIN decision d ON d.id=m.decision_id ORDER BY d.mailbox'),
                             [(user+'@example.com', 'partner' if user == 'partner' else 'robin')
                              for user in sorted(boxes)])
            from dokimasia.decision_notices import render
            for user in boxes:
                rendered = render('mail', [{'mailbox': user+'@example.com', 'subject': 'Rooktest beslisinbox',
                                             'notice_sender': 'Jane Voorbeeld'}], 1)
                self.assertTrue(rendered.startswith(f'Dokimasia — {user.capitalize()}:'))
            self.assertEqual(self.query('SELECT count(*) FROM decision_notice_member m LEFT JOIN decision d ON d.id=m.decision_id WHERE d.id IS NULL'), [(0,)])
            self.assertTrue(all(c.args[1].count('https://dokimasia.example.com/') == 1 for c in send.call_args_list))
            self.assertFalse(any('Historisch' in c.args[1] for c in send.call_args_list))
            flush(*boxes)
            self.assertEqual(send.call_count, 3)
            accepted = ids['child1']
            # Daemon no longer auto-queues legacy escalations; seed a historical row directly
            # to verify backwards-compatible portal rendering & research advice lifecycle.
            self.assertEqual(self.query('SELECT count(*) FROM escalations WHERE auto_decision_id IS NOT NULL'), [(0,)])
            ((case, validity, uid, state),) = self.query('''INSERT INTO escalations(
                    created_at,mailbox,uidvalidity,uid,message_id,from_addr,status,auto_decision_id)
                    SELECT extract(epoch FROM now()),mailbox,uidvalidity,uid,message_id,from_addr,'queued',%s
                    FROM mail WHERE mailbox='child1@example.com' AND uid=2
                    RETURNING id,uidvalidity,uid,status''', (accepted,))
            self.assertEqual((validity, uid, state), (17, 2, 'queued'))
            path = f'/decisions/{accepted}'
            status, _, waiting = self.request(path)
            self.assertEqual(status, 200)
            self.assertIn('AI-onderzoek loopt', waiting)
            self.assertNotIn('data-choice=', waiting)
            self.assertNotIn('<form', self.request(path + '?confirm=review_self')[2])
            csrf = decision_csrf.issue(SECRET, ROBIN)
            stale = dict(action='review_self', version='1', csrf=csrf, review_basis='0'*64)
            stale_cookie = decision_csrf.cookie_header(csrf).split(';', 1)[0]
            self.assertEqual(self.submit(accepted, stale, stale_cookie)[1]['Location'], path + '?unavailable')
            self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
            with closing(db('dokimasia_research_ready')) as conn:
                advice = decisions.publish_research(conn, mailbox='child1@example.com', case=case, version=1,
                    report={'summary':'TEST verdieping rookproef', 'findings':['TEST gebonden bevinding']})
            self.assertEqual(self.request(f'/decisions/{advice}')[1]['Location'], path)
            self.assertEqual(self.query("SELECT id FROM decision WHERE kind='mail' AND published_at >= %s ORDER BY id", (floor,)),
                             [(ident,) for ident in sorted(ids.values())])
            accept_form, accept_cookie, confirmation = self.form(accepted, 'review_self')
            self.assertIn('TEST verdieping rookproef', confirmation)
            self.assertEqual(self.submit(accepted, accept_form, accept_cookie)[1]['Location'], path)
            pending = ids['partner']
            ((case,),) = self.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,status,auto_decision_id)
                           SELECT extract(epoch FROM now()),mailbox,uidvalidity,uid,message_id,from_addr,'queued',%s
                           FROM mail WHERE mailbox='partner@example.com' AND uid=2 RETURNING id''', (pending,))
            with closing(db('dokimasia_research_ready')) as conn:
                decisions.publish_research(conn, mailbox='partner@example.com', case=case, version=1,
                    report={'summary':'TEST verdieping Partner', 'findings':['TEST eigen bevinding']})
            form, cookie, _ = self.form(pending, 'review_self', PARTNER)
            send.side_effect = OSError('isolated Matrix transport unavailable')
            self.assertIsNotNone(intake('robin', 12, 'Onverzonden proef'))
            flush('robin')
            self.assertEqual(send.call_count, 4)
            self.assertEqual(self.query("SELECT count(*) FROM decision_notice_batch WHERE state='pending'"), [(1,)])
            self.query("UPDATE decision_notice_batch SET retry_at=now()-interval '1 second' WHERE state='pending'")
            def snapshot():
                return [self.query(f'SELECT * FROM {table} ORDER BY 1') for table in (
                    'decision', 'decision_audit', 'card_action', 'decision_notice_batch', 'decision_notice_member')]
            saved = snapshot()
            send.side_effect = None
            send.return_value = '$recovered-test'
            flush(*boxes)
            self.assertEqual(send.call_count, 5)
            self.assertEqual(self.submit(pending, form, cookie, principal=PARTNER)[0], 303)
            self.assertEqual(self.request(f'/decisions/{pending}', PARTNER)[0], 200)
            self.assertEqual(self.request(f'/decisions/{accepted}', ROBIN)[0], 200)
            self.assertEqual(self.query('SELECT decision_id,choice,outcome FROM decision_review_result ORDER BY decision_id'),
                             [(ident, 'review_self', 'no_learning') for ident in sorted((pending, accepted))])
            for route in ('c','review','t3'):
                for method in ('GET','POST'):
                    self.assertEqual(self.request(f'/{route}/TEST-retired', method=method)[::2], (410, ''))
            self.assertNotEqual(snapshot(), saved)
            self.assertEqual(self.query("SELECT count(*) FROM decision_notice_batch WHERE state='pending'"), [(0,)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
