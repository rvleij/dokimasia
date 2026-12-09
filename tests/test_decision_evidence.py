import sys,pathlib,unittest,json,os,uuid
sys.path.insert(0,str(pathlib.Path(__file__).parent))
from gap_fixtures import config,invoice,run,Box
from dokimasia import policy,actions,cards
from dokimasia.classify import Verdict
from test_mailbox_isolation import PgIsolation,SqliteIsolation,A
from tests import test_payment_deviation as floors
class RoutingEvidenceCases:
    def test_automatic_phishing_never_copies_to_junk(self):
        v=Verdict(verdict='phishing',confidence=1,category='other',reasons=['TEST'])
        d=policy.decide(v,{'floor':'phishing','hard':True,'hard_hits':['TEST hard']})
        b=Box(invoice());actions.apply_decision(cfg=config(),uid=1,message_id='<test>',decision=d,box=b)
        self.assertEqual(d.level,3);self.assertEqual(d.colour,'red')
        self.assertEqual([c[1] for c in b.calls if c[0]=='COPY'],['AI Quarantine'])
    def test_stale_junk_decision_still_cannot_train(self):
        d=policy.Decision(action='flag_and_move',colour='red',level=3,route='junk')
        b=Box(invoice());actions.apply_decision(cfg=config(),uid=1,message_id='<test>',decision=d,box=b)
        self.assertNotIn(('COPY','Junk','<test>'),b.calls)
    def test_effective_evidence_is_not_model_reasons(self):
        v=Verdict(verdict='review',confidence=1,reasons=['TEST model reason'])
        run(self.s,config(),invoice(),verdict=v)
        if hasattr(self.s,'_rows'):rows=self.s._rows('SELECT * FROM mail WHERE mailbox=?',(A,))
        elif hasattr(self.s,'_exec'):rows=[dict(r) for r in self.s._exec('SELECT * FROM mail')]
        else:rows=[dict(r) for r in self.s.db.execute('SELECT * FROM mail')]
        e=json.loads(rows[0].get('decision_evidence') or '{}')
        self.assertEqual(e.get('effective_level'),1)
        self.assertEqual(e.get('action'),'flag_only')
        self.assertEqual(rows[0]['reasons'],'TEST model reason')
class SqliteDecision(RoutingEvidenceCases,unittest.TestCase):
    setUp=SqliteIsolation.setUp
    tearDown=SqliteIsolation.tearDown
class PgDecision(RoutingEvidenceCases,floors.FloorPortalFixture,unittest.TestCase):
    def test_effective_evidence_is_not_model_reasons(self):
        from contextlib import closing
        from dokimasia import decision_read
        from tests import test_decisions_pg as pg
        v = Verdict(verdict='review', confidence=1, reasons=['TEST model reason'])
        out = run(self.s, config(), invoice(), verdict=v)
        (row,) = self.s._rows('''SELECT m.*,d.id AS card,d.source_id,d.source_folder FROM mail m
               JOIN decision d ON d.mailbox=m.mailbox AND d.source_id='1:1' AND d.kind='mail'
               WHERE m.mailbox=? AND m.uidvalidity=1 AND m.uid=1''', (A,))
        e = json.loads(row['decision_evidence'])
        self.assertEqual((e['effective_level'], e['investigation']['first']['level'], e['action']), (1, 1, 'flag_only'))
        self.assertEqual(row['reasons'], 'TEST model reason')
        self.assertEqual((row['message_id'], row['source_id'], row['source_folder']), ('<invoice@test>', '1:1', 'INBOX'))
        self.assertEqual((out['action'],e['result']['in_place'],e['result']['flagged'],e['result']['moved']),
                         ('flag_only', True, True, False))
        self.assertEqual([c for c in out['imap'] if c[0]=='FLAG'],
                         [('FLAG', 1, f) for f in (*actions.FLAG_COLOURS['yellow'], '$DokimasiaReview', r'\Flagged')])
        self.assertFalse(any(c[0] in ('COPY','GUARDED_EXPUNGE') for c in out['imap']))
        with closing(pg.db('dokimasia_cards')) as conn:
            detail = decision_read.detail(conn, pg.ACL, pg.ROBIN, row['card'])
            self.assertIsNone(decision_read.detail(conn, pg.ACL, pg.PARTNER, row['card']))
        self.assertEqual((detail['source_id'],detail['flag_investigation']['summary']),
                         ('1:1',e['investigation']['summary']))
class CardsGrant(unittest.TestCase):
    setUp=PgIsolation.setUp
    tearDown=PgIsolation.tearDown
    def test_restricted_card_transaction_needs_only_mailbox_insert_grant(self):
        import psycopg2,dokimasia
        self.role='gap_cards_'+uuid.uuid4().hex[:10]
        cur=self.admin.cursor()
        cur.execute('CREATE ROLE '+self.role+' NOLOGIN')
        try:
            cur.execute('GRANT USAGE ON SCHEMA '+self.schema+' TO '+self.role)
            cur.execute('GRANT SELECT,INSERT,UPDATE ON '+self.schema+'.card_action TO '+self.role)
            cur.execute('GRANT INSERT(created_at,kind,text) ON '+self.schema+'.alerts TO '+self.role)
            cur.execute('GRANT USAGE ON SEQUENCE '+self.schema+'.alerts_id_seq TO '+self.role)
            p={'ok':True,'action':'hold','mailbox':A,'addr':'supplier@example.org','mid':'<test>','exp':9999999999,'nonce':'a'*32}
            conn=psycopg2.connect(self.s.dsn);conn.autocommit=True
            try:
                conn.cursor().execute('SET ROLE '+self.role)
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):cards.apply(p,conn)
                conn.rollback()
                cur.execute(f'GRANT INSERT(mailbox) ON {self.schema}.alerts TO {self.role};')
                conn.cursor().execute('SET ROLE '+self.role)
                try:result=cards.apply(p,conn)
                except psycopg2.errors.InsufficientPrivilege:conn.rollback();result='denied'
                self.assertEqual(result,'wacht')
                cur.execute('SELECT mailbox FROM '+self.schema+'.alerts');self.assertEqual(cur.fetchone()[0],A)
                cur.execute('SELECT used_at IS NOT NULL FROM '+self.schema+'.card_action');self.assertTrue(cur.fetchone()[0])
                conn.cursor().execute('SET ROLE '+self.role)
                with self.assertRaises(psycopg2.errors.InsufficientPrivilege):conn.cursor().execute('SELECT * FROM mail')
                conn.rollback()
            finally:conn.close()
        finally:
            cur.execute('DROP OWNED BY '+self.role);cur.execute('DROP ROLE '+self.role)
del SqliteIsolation,PgIsolation
if __name__=='__main__':unittest.main(verbosity=2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
