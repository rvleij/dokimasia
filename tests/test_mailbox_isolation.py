"""Synthetic backend-parity tests; never uses a production DSN."""
import os, pathlib, tempfile, time, unittest, uuid
import psycopg2
from dokimasia.store import Store as PgStore
from tests._fake_store import Store as SqliteStore
A='robin@example.com'; B='child2@example.com'
class ScopedCases:
    def test_novelty_scope_expiry_and_idempotent_migration(self):
        from dokimasia.scoped_ledger import SCOPED_SCHEMA
        addr='sender@ordinary.example'
        self.s.mailbox=A
        self.s._write('INSERT INTO ledger_novelty_ok VALUES(?,?,?,?)',(A,addr,100,200))
        for mb,address,now,expected in [(A,addr,199,True),(A,addr,200,False),
                                         (A,'other@ordinary.example',150,False),(B,addr,150,False)]:
            self.s.mailbox=mb
            self.assertEqual(self.s.novelty_ok(address,now=now),expected)
        for _ in range(2):
            if hasattr(self.s,'dsn'):
                self.s.apply_schema();self.s._exec(SCOPED_SCHEMA).close()
            else:
                from tests._fake_store import SCHEMA
                self.s.db.executescript(SCHEMA);self.s.db.executescript(SCOPED_SCHEMA)
        self.s.mailbox=A
        self.assertTrue(self.s.novelty_ok(addr,now=199))
    def test_same_mid_two_mailboxes_are_judged(self):
        import sys
        sys.path.insert(0,str(pathlib.Path(__file__).parent))
        from gap_fixtures import config,invoice,run
        from dokimasia.classify import Verdict
        v=Verdict(verdict='review',confidence=1,category='bill',reasons=['TEST review'])
        results=[]
        for i,mb in enumerate((A,B),1):
            results.append(run(self.s,config(mb),invoice(mid='<shared@test>'),uid=i,verdict=v))
        self.assertEqual([r['modelcalls'] for r in results],[1,1])
        if hasattr(self.s, 'dsn'):
            import json
            from dokimasia.actions import FLAG_COLOURS
            self.assertEqual([r['action'] for r in results], ['flag_only', 'flag_only'])
            for uid, (mb, result) in enumerate(zip((A, B), results), 1):
                (row,) = self.s._rows('SELECT * FROM mail WHERE mailbox=? AND uidvalidity=1 AND uid=?', (mb,uid))
                ev = json.loads(row['decision_evidence'])
                self.assertEqual((row['message_id'],row['reasons'],ev['effective_level'],ev['investigation']['first']['level']),
                                 ('<shared@test>','TEST review',1,1))
                self.assertTrue(ev['result']['in_place'])
                self.assertFalse(ev['result']['moved'])
                self.assertEqual([c for c in result['imap'] if c[0]=='FLAG'],
                                 [('FLAG',uid,f) for f in (*FLAG_COLOURS['yellow'],'$DokimasiaReview',r'\Flagged')])
                self.assertFalse(any(c[0] in ('COPY','GUARDED_EXPUNGE') for c in result['imap']))
        else:
            self.assertEqual([r['action'] for r in results], ['flag_only', 'flag_only'])
        for mb in (A,B):
            self.s.mailbox=mb;self.assertEqual(len(self.s.digest_mails(0)),1)
    def seed(self,box=A,mid='<same@test>',uid=1):
        self.s.mailbox=box; self.s.set_uidvalidity(box,1)
        self.s.mark_seen(box,uid,mid,status='classified',from_addr='supplier@example.org',subject='Invoice',verdict='review')
    def test_same_mid_is_new_in_second_mailbox(self):
        self.seed(); self.s.mailbox=B; self.s.set_uidvalidity(B,1)
        self.assertTrue(self.s.is_new(B,2,'<same@test>'))
        self.assertIsNone(self.s.judged_status('<same@test>'))
    def test_same_box_still_deduplicates(self):
        self.seed();self.assertFalse(self.s.is_new(A,2,'<same@test>'))
    def test_correspondence_does_not_leak(self):
        self.s.mailbox=A;self.s.set_correspondent('supplier@example.org',9,40)
        self.s.mailbox=B;self.assertIsNone(self.s.correspondent('supplier@example.org'))
    def test_thread_references_and_subject_do_not_leak(self):
        self.seed();self.s.mailbox=B
        self.assertEqual(self.s.thread_level(['<same@test>'],'',''),0)
        from dokimasia.features import subject_key
        self.assertEqual(self.s.thread_level([],subject_key('Invoice'),'supplier@example.org'),0)
    def test_own_domain_window_does_not_leak(self):
        self.s.mailbox=A;self.s.note_own_domain_floor(['thread'])
        self.s.mailbox=B;self.assertFalse(self.s.own_domain_floor_recent(['thread']))
    def test_unknown_mailbox_never_borrows_card_mid(self):
        self.seed();self.assertEqual(self.s.mail_mid('unknown@example.com','supplier@example.org',time.time()),'')
    def test_digest_does_not_leak(self):
        self.seed();self.s.mailbox=B;self.assertEqual(self.s.digest_mails(0),[])
    def test_alert_scope(self):
        self.s.mailbox=A;self.s.add_alert('review','TEST')
        self.s.mailbox=B;self.assertEqual(self.s.pending_alerts(),[])
    def test_quota_does_not_leak(self):
        self.s.mailbox=A
        self.s.add_escalation(mailbox=A,uidvalidity=1,uid=1,message_id='<q@test>',from_addr='x@y.z',from_domain='y.z',subject='s',category='bill',model_verdict='safe',confidence=1,model_reasons='TEST',campaign='c',campaign_label='c',trigger_reasons='TEST')
        self.s.mailbox=B;self.assertEqual(self.s.escalations_queued_today(),0)
class SqliteIsolation(ScopedCases,unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.s=SqliteStore(str(pathlib.Path(self.tmp.name)/'ledger.db'));self.s.mailbox=A
    def tearDown(self):self.s.close();self.tmp.cleanup()
class PgIsolation(ScopedCases,unittest.TestCase):
    def setUp(self):
        dsn=os.environ.get('DOKIMASIA_DSN')
        if not dsn:
            self.skipTest('DOKIMASIA_DSN not set — this backend-parity class needs an explicit '
                          'disposable test DSN (it creates and drops its own gap_<uuid> schema; '
                          'never point it at production)')
        self.schema='gap_'+uuid.uuid4().hex[:12];self.admin=psycopg2.connect(dsn);self.admin.autocommit=True
        self.admin.cursor().execute('CREATE SCHEMA '+self.schema)
        self.s=PgStore(dsn+" options='-c search_path="+self.schema+",public'");self.s.mailbox=A
    def tearDown(self):
        self.s.close();self.admin.cursor().execute('DROP SCHEMA '+self.schema+' CASCADE');self.admin.close()
if __name__=='__main__':unittest.main(verbosity=2)
