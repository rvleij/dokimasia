"""Offline decision-page contract. Only TEST SQLite and loopback HTTP."""
import concurrent.futures
import http.client
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import urlsplit

from dokimasia import cards, card_server, i18n
from tests.test_alert_cards import SQLITE_CARD_DDL, ALERT_TEXT

SECRET = 'TEST-improved-cards-not-production'


class ImprovedCards(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.db = Path(self.directory.name) / 'TEST.sqlite'
        with sqlite3.connect(self.db) as conn:
            conn.executescript(SQLITE_CARD_DDL)
        self.env = patch.dict(os.environ, {'DOKIMASIA_CARD_SECRET': SECRET})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.server = card_server.build_server(0, store_factory=lambda: sqlite3.connect(self.db))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()

    def link(self, text=ALERT_TEXT, registered=False):
        conn = sqlite3.connect(self.db) if registered else None
        try:
            url = cards.decision_link(mailbox='TEST@example.test', addr='sender@example.test',
                                      mid='<TEST-1@example.test>', text=text, store=conn)
            if conn:
                conn.commit()
            return urlsplit(url).path
        finally:
            if conn:
                conn.close()

    def request(self, path, action=None, body=None, method=None):
        client = http.client.HTTPConnection('127.0.0.1', self.server.server_port, timeout=5)
        try:
            data = body if body is not None else ('action=' + action if action else None)
            hdrs = {'Content-Type': 'application/x-www-form-urlencoded'} if data else {}
            hdrs.setdefault('Cookie', 'mg_lang=nl')
            client.request(method or ('POST' if data else 'GET'), path, body=data, headers=hdrs)
            response = client.getresponse()
            return response.status, response.read().decode(), dict(response.getheaders())
        finally:
            client.close()

    def count(self):
        with sqlite3.connect(self.db) as conn:
            return conn.execute('SELECT count(*) FROM card_action').fetchone()[0]

    def test_one_link_and_short_notice(self):
        block = cards.block_for({'text': ALERT_TEXT, 'mailbox': 'TEST@example.test'},
                                mid='<TEST-1@example.test>')
        self.assertEqual(block.count('http'), 1)
        self.assertIn('/review/', block)
        notice = cards.compact_notice(ALERT_TEXT)
        self.assertIn('REVIEW', notice)
        self.assertIn('📧', notice)
        self.assertIn('👤', notice)
        self.assertNotIn('🌐', notice)
        self.assertEqual(cards.compact_notice('IBAN gewijzigd — controleer voor betaling'),
                         'IBAN gewijzigd — controleer voor betaling')

    def test_get_head_query_no_effect(self):
        path = self.link(registered=True)
        for query in ('', '?action=junk'):
            status, body, headers = self.request(path + query)
            self.assertEqual(status, 200)
            self.assertEqual(body.count('<button'), len(cards.ACTIONS))
            self.assertIn('value="dismiss"', body)
            self.assertIn('viewport', body)
            self.assertIn('Waarom vraagt Dokimasia', body)
            self.assertIn('geen algemene domein-whitelist', body)
            self.assertEqual(headers['Cache-Control'], 'no-store')
        self.assertEqual(self.request(path, method='HEAD')[0], 404)
        self.assertEqual(self.count(), 0)

    def test_context_full_and_html_escaped(self):
        text = '<script>TEST</script>' + 'volledig bewijs é ' * 1000
        path = self.link(text, registered=True)
        self.assertLess(len(path), 6144)
        status, body, _ = self.request(path)
        self.assertEqual(status, 200)
        self.assertIn('&lt;script&gt;TEST&lt;/script&gt;', body)
        self.assertNotIn('<script>', body)
        self.assertIn('volledig bewijs é ' * 1000, body)

    def test_bad_expired_and_unknown_context(self):
        path = self.link()
        self.assertNotEqual(self.request(path[:-3] + 'AAA')[0], 200)
        expired = cards.decision_link(mailbox='TEST@example.test', addr='sender@example.test',
                                      mid='<TEST-1@example.test>', now=time.time()-1000, ttl_days=0)
        self.assertEqual(self.request(urlsplit(expired).path)[0], 410)
        path = self.link(registered=True)
        # A separate empty TEST store cannot resolve a registered view.
        other = sqlite3.connect(':memory:')
        other.execute('CREATE TABLE meta(k TEXT,v TEXT)')
        self.addCleanup(other.close)
        res = cards.verify_decision(path.rsplit('/',1)[1], store=other)
        self.assertFalse(res['ok'])
        self.assertEqual(self.count(), 0)

    def test_bad_post_does_not_claim(self):
        path = self.link()
        for body in ('action=bogus', 'action=trust&action=junk', 'action=trust&mailbox=other', 'action=%ZZ'):
            self.assertEqual(self.request(path, body=body)[0], 400)
        self.assertEqual(self.count(), 0)

    def test_single_choice_shared_across_buttons(self):
        path = self.link(registered=True)
        self.assertEqual(self.request(path, 'hold')[0], 200)
        self.assertEqual(self.request(path, 'junk')[0], 409)
        self.assertEqual(self.request(path, 'trust')[0], 409)
        with sqlite3.connect(self.db) as conn:
            row = conn.execute('SELECT action,mailbox,mid,result,applied_at FROM card_action').fetchone()
            self.assertEqual(row, ('hold','TEST@example.test','<TEST-1@example.test>','wacht',None))
            self.assertEqual(conn.execute('SELECT count(*) FROM contact').fetchone()[0], 0)

    def test_simultaneous_choices_one_wins(self):
        path = self.link(registered=True)
        with concurrent.futures.ThreadPoolExecutor(2) as pool:
            results = list(pool.map(lambda action: self.request(path, action)[0], ['hold','junk']))
        self.assertEqual(sorted(results), [200,409])
        self.assertEqual(self.count(), 1)

    def test_investigate_choice_queues_exact_message(self):
        with sqlite3.connect(self.db) as conn:
            conn.execute('CREATE TABLE escalations(id INTEGER PRIMARY KEY, created_at REAL, '
                         'mailbox TEXT,message_id TEXT,from_addr TEXT,trigger_reasons TEXT,status TEXT)')
        path = self.link(registered=True)
        self.assertEqual(self.request(path, 'investigate')[0], 200)
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute('SELECT mailbox,message_id,from_addr,status FROM escalations').fetchall(),
                             [('TEST@example.test','<TEST-1@example.test>','sender@example.test','queued')])
        self.assertEqual(self.request(path, 'junk')[0],409)

    def test_junk_choice_is_only_a_queued_intent(self):
        path = self.link(registered=True)
        code, body, _ = self.request(path, 'junk')
        self.assertEqual(code,200)
        self.assertIn('wachtrij',body)
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute('SELECT action,result,applied_at FROM card_action').fetchone(),
                             ('junk','wacht',None))
        self.assertEqual(self.request(path, 'trust')[0],409)

    def test_collect_compacts_only_after_context_saved(self):
        from contextlib import closing
        from html import escape
        from dokimasia import decision_notices, decisions, matrix_send
        from tests import test_decision_http as http, test_decisions_pg as pg
        marker = '<em>TEST full evidence 🌐 https://detail.example.test/</em>'
        report = {'summary':'Verdacht','findings':[marker]}
        if not pg.SOCKET:
            self.skipTest('requires disposable PG socket')
        fixture = pg.DecisionFixture()
        fixture.setUpClass()
        try:
            fixture.install_review()
            fixture.query("UPDATE decision_rollout SET phase='active',cutover_at=to_timestamp(100)")
            fixture.query('TRUNCATE escalations RESTART IDENTITY CASCADE')
            fixture.query('''INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status)
                            VALUES(120,%s,%s,%s,'queued')''',(pg.MB,pg.RESEARCH_MID,pg.ADDR))
            floor = fixture.query('SELECT cutover_at FROM decision_rollout')[0][0]
            def rows():
                return [fixture.query(f'SELECT to_jsonb(r) FROM {t} r ORDER BY 1')
                        for t in ('decision_audit','card_action','decision_review_result')]
            start = rows()
            with closing(pg.db()) as reader, closing(pg.db('dokimasia_research_ready')) as writer, \
                 patch.object(matrix_send,'room_for',side_effect=lambda r:'!'+r+':test'), \
                 patch.object(matrix_send,'require_private_dm'), \
                 patch.object(matrix_send,'send',return_value='$TEST-report') as send:
                publish_sql = decisions._publish
                def while_uncommitted(*args, **kwargs):
                    publish_sql(*args, **kwargs)
                    decision_notices.flush(reader,'robin',floor)
                    send.assert_not_called()
                    raise RuntimeError('TEST rollback before commit')
                with patch.object(decisions,'_publish',side_effect=while_uncommitted):
                    with self.assertRaisesRegex(RuntimeError,'TEST rollback before commit'):
                        decisions.publish_research(writer,mailbox=pg.MB,case=1,version=1,report=report)
                decision_notices.flush(reader,'robin',floor)
                send.assert_not_called()
                self.assertEqual(fixture.query('SELECT count(*) FROM decision_notice_member'),[(0,)])
                self.assertEqual(fixture.query('SELECT count(*) FROM research_ready'),[(0,)])
                ident = decisions.publish_research(writer,mailbox=pg.MB,case=1,version=1,report=report)
                for _ in range(2):
                    decision_notices.flush(reader,'robin',floor)
                send.assert_called_once()
            ((body,event,version,stored),) = fixture.query('''SELECT b.body,b.event_id,d.source_version,r.report
                 FROM decision_notice_member m JOIN decision_notice_batch b ON b.id=m.batch_id
                 JOIN decision d ON d.id=m.decision_id JOIN research_ready r ON r.mailbox=d.mailbox
                 AND r.escalation_id::text=d.source_id AND r.version=d.source_version WHERE d.id=%s''',(ident,))
            self.assertEqual((body,event,version,stored),(send.call_args.args[1],'$TEST-report',1,report))
            self.assertEqual(body.count('https://dokimasia.example.com/'),1)
            for unwanted in ('🌐','detail.example.test','TEST full evidence','/review/'):
                self.assertNotIn(unwanted,body)
            with http._ProxyFixture(('127.0.0.1',0),ensure_schema=False,decision_access=pg.ACL,
                                    store_factory=lambda:pg.db('dokimasia_cards')) as server:
                thread = threading.Thread(target=server.serve_forever,daemon=True)
                thread.start()
                try:
                    from types import SimpleNamespace
                    client = SimpleNamespace(server=server,assertEqual=self.assertEqual,assertIn=self.assertIn)
                    path = f'/decisions/{ident}'
                    status, _, detail = http.DecisionHTTP.request(client,path,pg.ROBIN)
                    self.assertEqual(status,200)
                    self.assertIn(escape(marker),detail)
                    self.assertNotIn(marker,detail)
                    self.assertEqual(http.DecisionHTTP.request(client,path,pg.PARTNER)[0],404)
                finally:
                    server.shutdown()
                    thread.join(5)
            self.assertEqual(rows(),start)
            self.assertEqual(self.count(),0)
        finally:
            fixture.tearDownClass()

    def test_trust_scoped_and_no_mail_action(self):
        path = self.link(registered=True)
        self.assertEqual(self.request(path,'trust')[0], 200)
        with sqlite3.connect(self.db) as conn:
            self.assertEqual(conn.execute('SELECT mailbox,addr,kind_source FROM contact').fetchall(),
                             [('TEST@example.test','sender@example.test','human')])
        self.assertEqual(self.request(path,'junk')[0],409)

    def test_tier3_page_explains_effects_and_escapes_dossier(self):
        handler = object.__new__(card_server.CardHandler)
        page_en = handler._tier3_page(dict(exp=time.time()+100, case=1,mailbox='TEST',
                    addr='sender@example.test',subject='<img src=x>',dossier='<script>TEST</script>'), 'TEST-token')
        self.assertEqual(page_en.count('<button'), 3)
        self.assertIn('does not queue a move to Junk or train rspamd', page_en)
        self.assertIn('&lt;script&gt;', page_en)
        self.assertNotIn('<script>', page_en)
        self.assertNotIn('<img src=x>', page_en)
        with i18n.use_language('nl'):
            page = handler._tier3_page(dict(exp=time.time()+100, case=1,mailbox='TEST',
                        addr='sender@example.test',subject='<img src=x>',dossier='<script>TEST</script>'), 'TEST-token')
        self.assertEqual(page.count('<button'), 3)
        self.assertIn('traint rspamd niet', page)
        self.assertIn('geen Junk-opdracht', page)
        self.assertIn('geen algemene domein-whitelist', page)
        self.assertIn('&lt;script&gt;', page)
        self.assertNotIn('<script>', page)
        self.assertNotIn('<img src=x>', page)

    def test_dossier_file_confined_and_bounded(self):
        root = Path(self.directory.name)/'dossiers'
        root.mkdir()
        dossier = root/'TEST.md'
        dossier.write_text('# TEST volledige bevindingen')
        outside = Path(self.directory.name)/'outside.md'
        outside.write_text('NEVER SHOW')
        (root/'escape.md').symlink_to(outside)
        with patch.object(card_server,'DOSSIER_ROOT',root):
            self.assertEqual(card_server.dossier_text(str(dossier)), '# TEST volledige bevindingen')
            for path in (outside, root/'escape.md', root/'missing.md'):
                result_en = card_server.dossier_text(str(path))
                self.assertNotIn('NEVER SHOW',result_en)
                self.assertIn('cannot be loaded here yet',result_en)
                with i18n.use_language('nl'):
                    result = card_server.dossier_text(str(path))
                self.assertNotIn('NEVER SHOW',result)
                self.assertIn('niet worden geladen',result)
            dossier.write_text('x'*131073)
            self.assertIn('too large',card_server.dossier_text(str(dossier)))
            with i18n.use_language('nl'):
                self.assertIn('te groot',card_server.dossier_text(str(dossier)))


if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
