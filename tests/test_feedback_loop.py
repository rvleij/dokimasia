import pathlib,sys,json,tempfile,unittest,dataclasses,importlib.util
from contextlib import closing
from unittest.mock import patch
from dokimasia import decisions, review_feedback
from tests.test_decisions_pg import ACL, ROBIN, SECRET, db
from tests.test_payment_deviation import FloorPortalFixture, PaymentCases
sys.path.insert(0,str(pathlib.Path(__file__).parent))
from gap_fixtures import *
from test_mailbox_isolation import PgIsolation,SqliteIsolation,A,B
class FeedbackCases:
    def queue(self,mailbox=A,mid='<incident@test>',campaign='same'):
        self.s.mailbox=mailbox
        return self.s.add_escalation(mailbox=mailbox,uidvalidity=1,uid=1,message_id=mid,from_addr=SENDER,from_domain='example.org',subject='TEST',category='bill',model_verdict='safe',confidence=1,model_reasons='TEST',campaign=campaign,campaign_label='TEST',trigger_reasons='TEST')
    def line(self,**kw):
        return dict(mailbox=A,sender=SENDER,message_id='<incident@test>',verdict='genuine',dossier='TEST/dossier.md',action='review',**kw)
    def ingest(self,objs):
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'TEST-feedback.jsonl';p.write_text(''.join(json.dumps(o)+'\n' for o in objs))
            return self.s.ingest_reputation(str(p))
    def test_feedback_is_exact_incident_not_campaign_or_sibling(self):
        self.queue();self.queue(A,'<different@test>');self.queue(B);self.s.mailbox=A
        self.assertEqual(self.ingest([self.line()]),1)
        self.assertEqual(len(self.s.pending_escalations()),1)
        self.s.mailbox=B;self.assertEqual(len(self.s.pending_escalations()),1);self.assertIsNone(self.s.reputation_get('sender',SENDER))
    def test_missing_mailbox_and_quasi_approval_are_rejected(self):
        self.queue();bad=self.line();bad.pop('mailbox');quasi=self.line();quasi['action']='approve_payment'
        self.assertEqual(self.ingest([bad,quasi]),0);self.assertEqual(len(self.s.pending_escalations()),1)
    def test_mismatched_sender_and_incident_cannot_teach(self):
        self.queue();bad=self.line();bad['sender']='wrong@example.org'
        self.assertEqual(self.ingest([bad]),0);self.assertIsNone(self.s.reputation_get('sender','wrong@example.org'))
    def test_offsets_are_mailbox_scoped_idempotent_and_partial_line_waits(self):
        self.queue();self.queue(B)
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)/'TEST-shared.jsonl';a=self.line();b=self.line();b['mailbox']=B
            p.write_text(json.dumps(a)+'\n'+json.dumps(b)[:-1])
            self.s.mailbox=A;self.assertEqual(self.s.ingest_reputation(str(p)),1);self.assertEqual(self.s.ingest_reputation(str(p)),0)
            self.s.mailbox=B;self.assertEqual(self.s.ingest_reputation(str(p)),0)
            with p.open('a') as f:f.write('}\n')
            self.assertEqual(self.s.ingest_reputation(str(p)),1);self.assertEqual(self.s.ingest_reputation(str(p)),0)
    def test_feedback_next_mail_preserves_floor(self):
        from test_payment_deviation import PaymentCases
        PaymentCases.anchor(self)
        run(self.s,config(),invoice(NEW_IBAN,mid='<incident@test>'))
        self.assertEqual(self.ingest([self.line()]),1)
        rep=self.s.reputation_get('sender',SENDER);self.assertEqual(rep['dossier'],'TEST/dossier.md')
        r=run(self.s,config(),invoice(NEW_IBAN,mid='<next@test>'),uid=2)
        self.assertEqual(r['signals']['floor'],'review');self.assertEqual(len(self.s.pending_escalations()),1)
        self.assertEqual(r['modelcalls'],1)
class SqliteFeedback(FeedbackCases,unittest.TestCase):
    setUp=SqliteIsolation.setUp
    tearDown=SqliteIsolation.tearDown
class PgFeedback(FeedbackCases, FloorPortalFixture, unittest.TestCase):
    def test_feedback_next_mail_preserves_floor(self):
        PaymentCases.anchor(self)
        anchors = self.s.payment_anchors(SENDER)
        first = run(self.s, config(), invoice(NEW_IBAN, mid='<incident@test>'))
        ident, evidence, detail = self.floor_case(first, 1, '<incident@test>')
        profile_basis = review_feedback.basis(SECRET, detail, 'review_valid', actor=decisions.actor_for(ROBIN, SECRET))
        with closing(db('dokimasia_cards')) as conn:
            result = decisions.answer(conn, acl=ACL, principal=ROBIN, key=SECRET, decision_id=ident,
                                      version=1, action='review_valid', review_basis=profile_basis)
        self.assertEqual(result['status'], 'answered')
        self.assertEqual(result['choice'], 'review_valid')
        self.assertEqual(result['receipt']['result'], 'review_saved')
        receipt_query = '''SELECT r.choice,r.outcome,d.effect_ref,a.result,a.mid,u.actor,u.source_id,u.source_version
                           FROM decision_review_result r JOIN decision d ON d.id=r.decision_id AND d.mailbox=r.mailbox
                           JOIN card_action a ON a.nonce=r.effect_ref AND a.nonce=d.effect_ref AND a.mailbox=d.mailbox
                           JOIN decision_audit u ON u.decision_id=d.id AND u.mailbox=d.mailbox
                           WHERE d.id=%s AND d.mailbox=%s'''
        receipt = self.query(receipt_query, (ident, A))
        self.assertEqual(len(receipt), 1)
        choice, outcome, effect, saved, mid, actor, source, version = receipt[0]
        self.assertTrue(effect)
        self.assertEqual((choice, outcome, saved, mid, actor, source, version),
                         ('review_valid', 'not_eligible', 'review_saved', '<incident@test>',
                          decisions.actor_for(ROBIN, SECRET), '1:1', 1))
        self.assertEqual(self.ingest([self.line()]), 0)
        second = run(self.s, config(), invoice(NEW_IBAN, mid='<next@test>'), uid=2)
        self.assertEqual(second['signals']['floor'], 'review')
        self.assertEqual(second['modelcalls'], 1)
        next_id, next_evidence, _ = self.floor_case(second, 2, '<next@test>')
        self.assertNotEqual(next_id, ident)
        self.assertTrue(next_evidence['payment']['changed'])
        self.assertNotEqual(next_evidence['investigation']['id'], evidence['investigation']['id'])
        self.assertEqual(self.query(receipt_query, (ident, A)), receipt)
        self.assertEqual(self.s.payment_anchors(SENDER), anchors)

    def test_legacy_feedback_keeps_original_dossier_reference(self):
        case = self.queue(mid='<legacy-incident@test>')
        line = self.line(case_id=case)
        line['message_id'] = '<legacy-incident@test>'
        self.assertEqual(self.ingest([line]), 1)
        self.assertEqual(self.ingest([line]), 0)
        self.assertEqual(self.s.reputation_get('sender', SENDER)['dossier'], 'TEST/dossier.md')
class DossierCases(unittest.TestCase):
    def load(self):
        import dokimasia
        p=pathlib.Path(dokimasia.__file__).parent.parent/'scripts/dokimasia-tier3-queue.py'
        spec=importlib.util.spec_from_file_location('gap_queue',p);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m
    def row(self,mb=A):
        return dict(id=1,mailbox=mb,campaign=None,campaign_label=None,from_addr=SENDER,from_domain=None,subject=None,category=None,model_verdict=None,confidence=None,model_reasons=None,trigger_reasons='card:TEST explicit human request',uid=None,message_id='<test>')
    def test_investigate_null_row_formats(self):
        m=self.load()
        with patch.object(m,'_save_message',return_value='TEST.eml'):
            lines=m._dossier_lines(config(),self.row(),with_baseline=False)
        text='\n'.join(lines);self.assertIn('onbekend',text);self.assertIn('card:TEST explicit human request',text)
        self.assertNotIn('None 0.00',text)
    def test_four_mailbox_dossier_context(self):
        from contextlib import closing
        from dokimasia import decision_read
        from tests import contract_lane_fixture as lane, test_decisions_pg as pg
        m = self.load()
        boxes = [u+'@example.com' for u in ('robin','partner','child2','child1')]
        calls = []
        def cfg(path):
            return config(next(mb for mb, expected in m._active_configs().items() if path == expected))
        with lane.ledger(self) as fixture, patch.object(m,'load_config',side_effect=cfg), \
             patch.object(m,'MAX_ITEMS',4), patch.object(m,'_card_lines') as mint, \
             patch.object(m,'_save_message',side_effect=lambda c,*a: calls.append((c.imap.mailbox,*a)) or 'TEST.eml') as save:
            dsn = fixture.admin.dsn
            for i, mb in enumerate(boxes, 1):
                fixture.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,
                               status,subject,campaign,confidence,model_reasons,model_verdict,trigger_reasons)
                               VALUES(120,%s,17,%s,'<test>',%s,'queued',%s,'TEST',1,'TEST','safe',%s)''',
                              (mb, 40+i, SENDER, f'TEST bron {i}',f'TEST marker {i}'))
            rc, listing = lane.cli(m, dsn)
            self.assertEqual(rc, 0)
            self.assertEqual(calls, [(mb,'<test>',40+i,f'TEST-{i}') for i,mb in enumerate(boxes,1)])
            save.reset_mock()
            with patch.object(m,'load_config',return_value=config('wrong@example.test')):
                with self.assertRaisesRegex(ValueError, 'config mailbox mismatch'):
                    lane.cli(m, dsn, report=True)
            self.assertEqual(fixture.query('SELECT count(*) FROM research_ready'), [(0,)])
            for i, mb in enumerate(boxes, 1):
                self.assertIn(f'TEST bron {i}', listing)
                rc, raw = lane.cli(m, dsn, report=True)
                self.assertEqual(rc, 0)
                payload = json.loads(raw)
                self.assertEqual((payload['mailbox'],payload['case'],payload['version']), (mb,i,1))
                self.assertEqual(lane.publish(self, payload), 0)
                ((ident,),) = fixture.query("SELECT id FROM decision WHERE mailbox=%s AND kind='research' AND source_id=%s", (mb,str(i)))
                owner, other = (pg.PARTNER,pg.ROBIN) if mb==boxes[1] else (pg.ROBIN,pg.PARTNER)
                with closing(pg.db('dokimasia_cards')) as conn:
                    detail = decision_read.detail(conn,pg.ACL,owner,ident)
                    self.assertIsNone(decision_read.detail(conn,pg.ACL,other,ident))
                self.assertEqual((detail['mailbox'],detail['source_id'],detail['source_version']), (mb,str(i),1))
                self.assertIn(f'Aanleiding: TEST marker {i}',str(detail))
                for j in set(range(1,5))-{i}:
                    self.assertNotIn(f'TEST marker {j}',str(detail))
            save.assert_not_called()
            mint.assert_not_called()
    def test_unknown_mailbox_fails_before_imap(self):
        m=self.load()
        with patch.object(m,'_save_message') as save:
            with self.assertRaises(ValueError):m._dossier_lines(config(),self.row('unknown@example.org'),with_baseline=False)
            save.assert_not_called()
del PgIsolation,SqliteIsolation
if __name__=='__main__':unittest.main(verbosity=2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
