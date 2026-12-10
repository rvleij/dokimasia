"""Remaining approved acceptance proofs and independent-review regressions."""
import pathlib, sys, tempfile, unittest, json, dataclasses, sqlite3
from unittest.mock import patch
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from gap_fixtures import *
from test_mailbox_isolation import PgIsolation, SqliteIsolation, A, B
from test_feedback_loop import FeedbackCases
from tests.test_payment_deviation import FloorPortalFixture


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
        self.assertEqual(len(self.s.pending_escalations()), 0)

    def test_older_positive_feedback_does_not_suppress_raising_dev(self):
        self.queue(); self.assertEqual(self.ingest([self.line()]), 1)
        rel = FrozenBaseline(dict(kind='leverancier', in_n=40, out_n=2, days_since=1,
                                  dormant=False, dev_kinds=['nieuwe_vorm']))
        with patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'):
            r = run(self.s, config(), invoice(mid='<dev-next@test>'), uid=2, baseline=rel)
        self.assertEqual(r['signals']['floor'], 'review')
        self.assertEqual(len(self.s.pending_escalations()), 0)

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

del PgIsolation, SqliteIsolation, FeedbackCases
if __name__=='__main__':unittest.main(verbosity=2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
