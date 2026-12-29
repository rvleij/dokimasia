"""Real PG and HTTP candidate lifecycle. Explicit disposable DSN required."""
import concurrent.futures
import datetime as dt
import http.client
import os
import pathlib
import sys
import threading
import unittest
from unittest.mock import patch
import psycopg2
sys.path.insert(0,str(pathlib.Path(__file__).parent))
import test_mailbox_isolation as isolation
from test_brand_domains import SETS, MAILBOX, CAND, gates, mail
from dokimasia import brand_candidates as C, card_server, signals


class CandidatePG(unittest.TestCase):
    def setUp(self):
        isolation.PgIsolation.setUp(self)
        self.s.mailbox=MAILBOX
        self.role=self.schema+'_cards'
        self.admin.cursor().execute('CREATE ROLE '+self.role+' LOGIN')
        self.admin.cursor().execute('GRANT USAGE ON SCHEMA '+self.schema+' TO '+self.role)
        self.admin.cursor().execute('GRANT SELECT,INSERT ON '+self.schema+'.meta TO '+self.role)
        self.secret=b'TEST ONLY candidate signing key 1234567890'
        self.p=gates()[0]

    def conn(self):
        parsed=psycopg2.extensions.parse_dsn(self.s.dsn)
        parsed['user']=self.role
        return psycopg2.connect(**parsed)

    def tearDown(self):
        isolation.PgIsolation.tearDown(self)
        conn=psycopg2.connect(os.environ['DOKIMASIA_DSN']);conn.autocommit=True
        conn.cursor().execute('DROP ROLE '+self.role);conn.close()

    def pending(self):
        return C.propose(self.s,self.p,secret=self.secret)

    def assert_not_owned(self):
        self.assertNotIn(CAND,C.approved_sets(self.s,SETS)['ABN AMRO'])

    def test_proposal_preview_reject_expiry_forgery_and_replay_never_add(self):
        from dokimasia import matrix_send
        self.assert_not_owned(); p=self.pending();self.assert_not_owned()
        self.assertIsNone(self.pending())
        self.s.mailbox=MAILBOX
        alerts=self.s.pending_alerts();self.assertEqual(len(alerts),1)
        self.assertEqual(alerts[0]['kind'],'ops')
        self.assertIn('DMARC: pass',alerts[0]['text']);self.assertIn('75',alerts[0]['text'])
        self.assertEqual(matrix_send.delivery_target('child1',alerts[0]['text'],alerts[0]),'robin')
        with __import__('contextlib').closing(self.conn()) as conn:
            self.assertIsNotNone(C.view(conn,p['token'],secret=self.secret));conn.rollback()
            self.assert_not_owned()
            self.assertEqual(C.apply(conn,p['token']+'x','approve',secret=self.secret),'invalid')
            self.assertEqual(C.apply(conn,p['token'],'approve',now=p['exp'],secret=self.secret),'invalid')
            self.assertEqual(C.apply(conn,p['token'],'trust',secret=self.secret),'invalid')
            self.assert_not_owned()
            self.assertEqual(C.apply(conn,p['token'],'reject',secret=self.secret),'rejected')
            self.assertEqual(C.apply(conn,p['token'],'approve',secret=self.secret),'already_used')
        self.assert_not_owned()

    def test_explicit_human_post_only_adds_to_bound_brand_and_mailbox_once(self):
        p=self.pending();self.assert_not_owned()
        def approve(_):
            with __import__('contextlib').closing(self.conn()) as conn:
                return C.apply(conn,p['token'],'approve',secret=self.secret)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(approve,range(2)))
        self.assertCountEqual(outcomes,['approved','already_used'])
        updated=C.approved_sets(self.s,SETS)
        self.assertIn(CAND,updated['ABN AMRO']);self.assertNotIn(CAND,updated['DHL'])
        self.assertNotIn(CAND,SETS['ABN AMRO'])
        self.s.mailbox='sibling@example.org';self.assert_not_owned()
        self.s.mailbox=MAILBOX
        self.assertEqual(signals.rule_signals(mail(CAND,'ABN AMRO'),brands=tuple(SETS),brand_domains=updated,history_hits=75)['floor'],'safe')
        hard=signals.rule_signals(mail('dhl-pakket.nl','DHL','fail'),brands=tuple(SETS),brand_domains=updated,history_hits=75)
        self.assertEqual(hard['floor'],'suspicious');self.assertTrue(hard['hard'])

    def test_real_http_get_never_applies_post_restricted_role_once(self):
        from dokimasia.decision_access import DecisionAccess

        class ProxyFixture(card_server.CardHTTPServer):
            def finish_request(self, request, client_address):
                return super().finish_request(request, ('198.51.100.24', client_address[1]))

        p=self.pending()
        acl=DecisionAccess(issuer='https://issuer.test', provider='TEST',
                           principals={'TEST-r': frozenset({'robin', 'child1', 'child2'}),
                                       'TEST-n': frozenset({'partner'})})
        server=ProxyFixture(('127.0.0.1',0),store_factory=self.conn,ensure_schema=False,decision_access=acl)
        headers={'X-Authentik-Uid':'TEST-r','Origin':card_server._active_p0_origin(),
                 'Content-Type':'application/x-www-form-urlencoded'}
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
        try:
            with patch('dokimasia.cards.resolve_secret',return_value=self.secret):
                client=http.client.HTTPConnection('127.0.0.1',server.server_port,timeout=3)
                client.request('GET','/brand/'+p['token'],headers=headers);response=client.getresponse();body=response.read().decode()
                self.assertEqual(response.status,200);self.assertIn('Yes, domain belongs to this brand',body);self.assert_not_owned()
                client.request('POST','/brand/'+p['token'],body='action=approve',headers=headers)
                response=client.getresponse();response.read();self.assertEqual(response.status,200)
                self.assertIn(CAND,C.approved_sets(self.s,SETS)['ABN AMRO'])
                client.request('POST','/brand/'+p['token'],body='action=reject',headers=headers)
                response=client.getresponse();response.read();self.assertEqual(response.status,409);client.close()
        finally:
            server.shutdown();server.server_close();thread.join(timeout=3)

if __name__=='__main__':unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
