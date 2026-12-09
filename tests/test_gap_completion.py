"""Remaining approved acceptance proofs and independent-review regressions."""
import pathlib, sys, tempfile, unittest, json, dataclasses, sqlite3
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gap_fixtures import *
from test_mailbox_isolation import PgIsolation, SqliteIsolation, A, B
from test_feedback_loop import FeedbackCases, DossierCases
from tests.test_payment_deviation import FloorPortalFixture
_load_dossier = DossierCases.load
_dossier_row = DossierCases.row


def hard_invoice(mid='<hard-next@test>'):
    from dokimasia.config import BrandsCfg
    raw = invoice(mid=mid, auth='dmarc=fail; spf=fail; dkim=fail')
    raw = raw.replace(b'Content-Type: text/plain; charset=utf-8', b'Content-Type: text/html; charset=utf-8')
    raw = raw.replace(b'Uw reguliere', b'<a href="https://evil.test">https://abnamro.nl</a> Uw reguliere')
    raw = raw.replace(b'Supplier <', b'ABN AMRO <')
    return dataclasses.replace(config(), brands=BrandsCfg(('ABN AMRO',), ('abnamro.nl',))), raw

class CompletionCases:
    queue = FeedbackCases.queue
    line = FeedbackCases.line
    ingest = FeedbackCases.ingest

    def test_malformed_types_do_not_poison_feedback(self):
        self.queue()
        bad = self.line(); bad['verdict'] = []
        bad2 = self.line(); bad2['action'] = {}
        self.assertEqual(self.ingest([bad, bad2, self.line()]), 1)
        self.assertEqual(self.s.pending_escalations(), [])

    def test_first_contact_is_not_borrowed_from_sibling(self):
        self.s.mailbox = B; self.s.set_correspondent(SENDER, 9, 40)
        r = run(self.s, config(A), invoice(extra='Robin, kunt u antwoorden?'), history=0)
        self.assertEqual(r['modelcalls'], 1)
        self.assertTrue(r['signals']['first_contact'])
        self.assertEqual(r['signals']['floor'], 'safe')
        self.assertEqual(len(self.s.pending_escalations()), 0)

    def test_older_positive_feedback_does_not_suppress_fresh_hard(self):
        self.queue(); self.assertEqual(self.ingest([self.line()]), 1)
        # Sender stays the verified feedback sender; visible link text claims a protected brand.
        cfg, raw = hard_invoice()
        r = run(self.s, cfg, raw, uid=2)
        self.assertTrue(r['signals']['hard'])
        self.assertIn(r['signals']['floor'], ('suspicious', 'phishing'))
        self.assertEqual(len(self.s.pending_escalations()), 1)

    def test_older_positive_feedback_does_not_suppress_raising_dev(self):
        self.queue(); self.assertEqual(self.ingest([self.line()]), 1)
        rel = FrozenBaseline(dict(kind='leverancier', in_n=40, out_n=2, days_since=1,
                                  dormant=False, dev_kinds=['nieuwe_vorm']))
        with patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'):
            r = run(self.s, config(), invoice(mid='<dev-next@test>'), uid=2, baseline=rel)
        self.assertEqual(r['signals']['floor'], 'review')
        self.assertEqual(len(self.s.pending_escalations()), 1)

class SqliteCompletion(CompletionCases, unittest.TestCase):
    setUp = SqliteIsolation.setUp
    tearDown = SqliteIsolation.tearDown

class PgCompletion(CompletionCases, FloorPortalFixture, unittest.TestCase):
    def test_older_positive_feedback_does_not_suppress_fresh_hard(self):
        cfg, raw = hard_invoice('<hard-before-feedback@test>')
        control = run(self.s, cfg, raw, uid=1)
        self.assertTrue(control['signals']['hard'])
        floor = control['signals']['floor']
        self.assertIn(floor, ('suspicious', 'phishing'))
        control_id, control_evidence, _ = self.floor_case(control, 1, '<hard-before-feedback@test>', floor=floor)
        self.queue(); self.assertEqual(self.ingest([self.line()]), 1)
        cfg, raw = hard_invoice()
        result = run(self.s, cfg, raw, uid=2)
        self.assertTrue(result['signals']['hard'])
        self.assertIn(result['signals']['floor'], ('suspicious', 'phishing'))
        ident, evidence, detail = self.floor_case(result, 2, '<hard-next@test>', floor=floor)
        self.assertNotEqual(ident, control_id)
        self.assertTrue(evidence['hard'])
        self.assertTrue(evidence['hard_hits'])
        self.assertEqual(evidence['hard_hits'], control_evidence['hard_hits'])
        self.assertEqual(evidence['floor'], detail['evidence']['floor'])
        self.assertTrue(detail['evidence']['hard'])
        self.assertNotIn('lower_floor', evidence['investigation'])

    def test_older_positive_feedback_does_not_suppress_raising_dev(self):
        self.queue(); self.assertEqual(self.ingest([self.line()]), 1)
        previous = self.s.reputation_get('sender', SENDER)
        rel = FrozenBaseline(dict(kind='leverancier', in_n=40, out_n=2, days_since=1,
                                  dormant=False, dev_kinds=['nieuwe_vorm']))
        with patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'):
            r = run(self.s, config(), invoice(mid='<dev-next@test>'), uid=2, baseline=rel)
        self.assertEqual(r['signals']['floor'], 'review')
        _, evidence, detail = self.floor_case(r, 2, '<dev-next@test>')
        self.assertEqual(evidence['investigation']['outcome'], 'mens')
        self.assertTrue(evidence['investigation']['first']['reasons'])
        self.assertEqual(evidence['raises'], detail['evidence']['raises'])
        self.assertEqual(self.s.reputation_get('sender', SENDER), previous)

    def test_exact_queue_hydration_ignores_duplicate_bookkeeping_and_siblings(self):
        from dokimasia import lane_source
        self.s.set_uidvalidity(A, 1)
        self.s.mark_seen(A, 1, '<incident@test>', status='classified', from_addr=SENDER,
                         subject='original', verdict='safe', confidence=0.87, category='bill', reasons='TEST original')
        self.s.record_decision_evidence(1, dict(floor='review', payment='TEST'))
        self.s.mark_seen(A, 2, '<incident@test>', status='duplicate', from_addr=SENDER,
                         subject='bookkeeping', verdict='duplicate', category='duplicate')
        self.s.set_uidvalidity(B, 1)
        self.s.mark_seen(B, 3, '<incident@test>', status='classified', from_addr=SENDER,
                         subject='sibling', verdict='phishing', category='phishing')
        self.s.mailbox=A
        eid=self.s.add_escalation(mailbox=A,uidvalidity=1,uid=1,message_id='<incident@test>',
            from_addr=SENDER,from_domain=None,subject='',category=None,model_verdict=None,
            confidence=None,model_reasons=None,campaign=None,campaign_label=None,
            trigger_reasons='card:TEST explicit human request')
        self.s._write('UPDATE escalations SET subject=NULL WHERE id=?',(eid,))
        with patch.object(lane_source,'resolve_dsn',return_value=self.s.dsn):
            rows=lane_source.read_queue(0)
        row=next(r for r in rows if r['id']==eid)
        self.assertEqual(row['subject'],'original')
        self.assertEqual(row['model_verdict'],'safe')
        self.assertAlmostEqual(row['confidence'],0.87)
        self.assertEqual(json.loads(row['decision_evidence'])['floor'],'review')
        self.assertEqual(row['trigger_reasons'],'card:TEST explicit human request')

class QueueNegatives(unittest.TestCase):
    def test_mid_only_ambiguous_feedback_never_hides_queued_incidents(self):
        from contextlib import closing
        from dokimasia import decision_read, lane_source
        from dokimasia.store import Store
        from tests import contract_lane_fixture as lane, test_decisions_pg as pg
        m = _load_dossier(self)
        mid = '<incident@test>'
        answer=dict(mailbox=A,sender=SENDER,message_id=mid,verdict='genuine',dossier='TEST/dossier.md',action='review')
        with lane.ledger(self) as fixture:
            dsn = fixture.admin.dsn
            for mb,uid,status,subject in ((A,1,'classified','TEST exact'), (A,2,'classified','TEST other'),
                                          (A,3,'duplicate','TEST bookkeeping'), (B,1,'classified','TEST sibling')):
                fixture.query('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,status,subject,first_seen)
                                  VALUES(%s,17,%s,%s,%s,%s,%s,%s)''', (mb,uid,SENDER,mid,status,subject,uid))
            for mb,validity,uid in ((A,17,1), (A,None,None), (B,17,1)):
                fixture.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,
                    from_addr,status,campaign,trigger_reasons) VALUES(120,%s,%s,%s,%s,%s,'queued','same','TEST binding')''',
                              (mb,validity,uid,mid,SENDER))
            before = fixture.query('SELECT to_jsonb(e) FROM escalations e ORDER BY id')
            with closing(Store(dsn)) as store, tempfile.TemporaryDirectory() as d:
                store.mailbox = A
                path = pathlib.Path(d)/'feedback.jsonl'
                path.write_text(json.dumps(answer)+'\n')
                self.assertEqual(store.ingest_reputation(str(path)), 0)
            self.assertEqual(fixture.query('SELECT to_jsonb(e) FROM escalations e ORDER BY id'), before)
            self.assertEqual(fixture.query('SELECT count(*) FROM ledger_reputation'), [(0,)])
            with patch.object(lane_source, 'resolve_dsn', return_value=dsn):
                rows = lane_source.read_queue(110, for_portal=True)
            self.assertEqual([(r['id'],r['mailbox'],r['uidvalidity'],r['uid'],r['subject']) for r in rows],
                             [(1,A,17,1,'TEST exact'),(2,A,None,None,None),(3,B,17,1,'TEST sibling')])
            with patch.object(m,'load_config',side_effect=lambda path: config(next(
                    mb for mb,expected in m._active_configs().items() if path==expected))), \
                 patch.object(m,'MAX_ITEMS',4), patch.object(m,'_save_message',return_value='TEST.eml'):
                rc, listing = lane.cli(m,dsn)
                self.assertEqual(rc,0)
                self.assertEqual([line for line in listing.splitlines() if line.startswith('QUEUE:')],
                                 [f'QUEUE: 1 escalatie (id {i}, campagne same)' for i in (1,2,3)])
                rc, raw = lane.cli(m,dsn,report=True)
                self.assertEqual(rc,0)
            payload = json.loads(raw)
            self.assertEqual((payload['mailbox'],payload['case'],payload['version']), (A,1,1))
            self.assertEqual(lane.publish(self,dict(payload,version=2)), 1)
            self.assertEqual(fixture.query('SELECT count(*) FROM research_ready'), [(0,)])
            self.assertEqual(lane.publish(self,payload),0)
            ((ident,),) = fixture.query("SELECT id FROM decision WHERE mailbox=%s AND source_id='1'",(A,))
            with closing(pg.db('dokimasia_cards')) as conn:
                detail = decision_read.detail(conn,pg.ACL,pg.ROBIN,ident)
                self.assertEqual((detail['mailbox'],detail['source_id'],detail['source_version']), (A,'1',1))
            self.assertEqual(fixture.query('SELECT id,status FROM escalations ORDER BY id'),
                             [(1,'investigated'),(2,'queued'),(3,'queued')])

    def test_malformed_answer_does_not_abort_queue(self):
        m=_load_dossier(self)
        with tempfile.TemporaryDirectory() as d:
            path=pathlib.Path(d)/'feedback.jsonl'
            path.write_text(json.dumps(dict(mailbox=A,sender=SENDER,message_id='<x>',verdict=[],dossier='TEST'))+'\n')
            self.assertEqual(m._already_answered(str(path),A),[])

class DaemonAndLegacy(unittest.TestCase):
    def test_bounded_run_forever_binds_mailbox_and_ingests_even_dark(self):
        from dokimasia import main
        for mode in ('dark','move'):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as d:
                cfg=config(B,mode)
                cfg=dataclasses.replace(cfg,imap=dataclasses.replace(cfg.imap,db_path=str(pathlib.Path(d)/'ledger.db')))
                callbacks={};seen=[]
                def install(sig,fn):callbacks[sig]=fn
                class DaemonBox(Box):
                    def alive(self):return True
                    def select(self,*a,**kw):return 1
                    def uids_since(self,last):return []
                    def close(self):pass
                from tests._fake_store import Store as FakeStore
                def build(c):
                    s=FakeStore(c.imap.db_path)
                    s.mailbox=c.imap.mailbox
                    def ingest(path):seen.append(s.mailbox);return 0
                    s.ingest_reputation=ingest
                    return s
                with patch.object(main,'build_store',side_effect=build),patch.object(main,'build_baseline',return_value=None),patch.object(main,'Mailbox',return_value=DaemonBox(b'')),patch.object(main,'_apply_human_intents'),patch.object(main.signal,'signal',side_effect=install),patch.object(main.time,'sleep',side_effect=lambda _:callbacks[main.signal.SIGTERM]()):
                    self.assertEqual(main.run_forever(cfg),0)
                self.assertEqual(seen,[B])

    def test_legacy_sqlite_upgrade_preserves_data_without_promoting_trust(self):
        from tests._fake_store import Store, SCHEMA
        with tempfile.TemporaryDirectory() as d:
            p=str(pathlib.Path(d)/'legacy.db')
            db=sqlite3.connect(p);db.executescript(SCHEMA)
            db.execute("INSERT INTO meta VALUES('cache_generation','2')")
            db.execute("INSERT INTO correspondents VALUES(?,9,40,?)",(SENDER,1))
            db.execute("INSERT INTO reputation VALUES('sender',?,'genuine','','','TEST',1)",(SENDER,))
            db.execute("INSERT INTO own_domain_floor VALUES('TEST thread',1)")
            db.execute("INSERT INTO bills(payee,iban,created_at) VALUES('TEST',?,1)",(OLD_IBAN,))
            db.commit();db.close()
            s=Store(p);s.mailbox=A
            try:
                self.assertIsNone(s.correspondent(SENDER))
                self.assertIsNone(s.reputation_get('sender',SENDER))
                self.assertEqual(s.payment_anchors(SENDER),[])
                self.assertFalse(s.own_domain_floor_recent(['TEST thread'],now=2))
                for table in ('correspondents','reputation','own_domain_floor','bills'):
                    self.assertEqual(s.db.execute('SELECT COUNT(*) FROM '+table).fetchone()[0],1)
            finally:s.close()

del PgIsolation, SqliteIsolation, FeedbackCases, DossierCases
if __name__=='__main__':unittest.main(verbosity=2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
