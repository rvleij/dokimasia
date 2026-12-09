"""Real disposable PG + stale SQLite regression; never a production DSN."""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(os.environ.get('FEEDBACK_TEST_ROOT', Path(__file__).resolve().parent))
if 'FEEDBACK_SOURCE' not in os.environ or 'FEEDBACK_SCRIPT' not in os.environ:
    raise unittest.SkipTest('disposable PG integration: set FEEDBACK_SOURCE, FEEDBACK_SCRIPT and FEEDBACK_TEST_ROOT')
def isolation_guard(event, args):
    if event == 'open' and isinstance(args[0], (str, bytes, os.PathLike)):
        path = os.fsdecode(args[0])
        if path.startswith('/etc/dokimasia/'):
            raise AssertionError('production profile file denied')
    if event == 'socket.connect':
        address=args[1]
        if not isinstance(address,str) or not address.startswith(str(ROOT/'socket')):
            raise AssertionError('non-test network denied')
sys.addaudithook(isolation_guard)
try:open('/etc/dokimasia/.env')
except AssertionError:pass
else:raise AssertionError('file guard failed')
SOURCE = Path(os.environ['FEEDBACK_SOURCE'])
sys.path.insert(0, str(SOURCE))
from dokimasia.scoped_ledger import SCOPED_SCHEMA
from dokimasia.feedback import valid_feedback
import psycopg2
import psycopg2.extras
DSN = 'host=' + str(ROOT/'socket') + ' dbname=postgres user=postgres'
os.environ['DOKIMASIA_DSN'] = DSN
os.environ['DOKIMASIA_LEDGER'] = 'pg'
_connect = psycopg2.connect
_sqlite_connect = sqlite3.connect
def guarded_pg(dsn, *a, **kw):
    if dsn != DSN:raise AssertionError('non-test DSN denied')
    return _connect(dsn,*a,**kw)
def guarded_sqlite(path,*a,**kw):
    if str(ROOT) not in str(path):raise AssertionError('non-test SQLite denied')
    return _sqlite_connect(path,*a,**kw)
psycopg2.connect=guarded_pg
sqlite3.connect=guarded_sqlite
for probe in ('dbname=production', 'host=127.0.0.1'):
    try:guarded_pg(probe)
    except AssertionError:pass
    else:raise AssertionError('guard failed')
try:guarded_sqlite('/etc/dokimasia/robin.db')
except AssertionError:pass
else:raise AssertionError('SQLite guard failed')
SCRIPT = Path(os.environ['FEEDBACK_SCRIPT'])
spec = importlib.util.spec_from_file_location('feedback_cli_test', SCRIPT)
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
# Old script's bootstrap must not redirect future imports to production source.
sys.path.insert(0, str(SOURCE))

class FeedbackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db=psycopg2.connect(DSN);cls.db.autocommit=True
        with cls.db.cursor() as c:
            c.execute((SOURCE/'dokimasia/schema.sql').read_text())
            c.execute(SCOPED_SCHEMA)
    @classmethod
    def tearDownClass(cls):cls.db.close()
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(dir=ROOT)
        self.home=Path(self.tmp.name)
        self.rep=self.home/'reputation.jsonl'
        self.cfg=self.home/'robin.toml'
        self.cfg.write_text('[imap]\nmailbox="robin@example.com"\npassword="TEST-not-a-secret"\ndb_path="'+str(self.home/'stale.db')+'"\n[trusted_senders]\naddresses=[]\n[escalation]\nreputation_path="'+str(self.rep)+'"\n')
        cli.CONFIG=self.cfg
        with contextlib.closing(sqlite3.connect(self.home/'stale.db')) as c:
            c.execute('CREATE TABLE escalations(id integer, mailbox text, from_addr text, subject text, message_id text, campaign text, dossier text)')
            c.execute("INSERT INTO escalations VALUES(2,'robin@example.com','old@example.test','TEST old','<2@test>','old','TEST old dossier')")
            c.commit()
        with self.db.cursor() as c:
            c.execute('TRUNCATE escalations,contact,ledger_reputation,meta')
            for i in (1,2,90,91,92,95):
                c.execute("INSERT INTO escalations(id,created_at,mailbox,from_addr,subject,message_id,campaign,status,dossier) VALUES(%s,1,'robin@example.com',%s,'TEST fixture',%s,%s,'queued','TEST dossier')",(i,f'sender{i}@example.test',f'<{i}@test>',f'campaign{i}'))
        self.before=self.rows()
    def tearDown(self):self.tmp.cleanup()
    def rows(self):
        with self.db.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as c:
            c.execute('SELECT * FROM escalations ORDER BY id');return json.loads(json.dumps(c.fetchall(),default=str))
    def call(self,*args):
        out=io.StringIO()
        with patch.object(sys,'argv',[str(SCRIPT),*args]),contextlib.redirect_stdout(out),contextlib.redirect_stderr(out),patch('subprocess.run',side_effect=AssertionError('external command forbidden')):
            try:code=cli.main()
            except SystemExit as e:code=e.code if isinstance(e.code,int) else 1;out.write(str(e))
            except (ValueError,RuntimeError) as e:code=1;out.write(str(e))
        return code,out.getvalue()
    def test_explicit_95_only_and_idempotent(self):
        code,out=self.call('--case','95','--verdict','2')
        self.assertEqual(code,0,out)
        after=self.rows();self.assertEqual(self.before[:-1],after[:-1])
        self.assertEqual(after[-1]['tier3_verdict'],'genuine');self.assertEqual(after[-1]['status'],'investigated')
        with self.db.cursor() as c:
            c.execute('SELECT mailbox,addr,kind,kind_source FROM contact');self.assertEqual(c.fetchall(),[('robin@example.com','sender95@example.test','vertrouwd','human')])
            c.execute('SELECT key_type,key FROM ledger_reputation ORDER BY key_type');self.assertEqual(c.fetchall(),[('campaign','campaign95'),('sender','sender95@example.test')])
        first=self.rep.read_bytes()
        code,out=self.call('--case','95','--verdict','2');self.assertEqual(code,0,out);self.assertIn('al verwerkt om',out)
        self.assertEqual(self.rows(),after);self.assertEqual(self.rep.read_bytes(),first)
        self.assertEqual(json.loads(first)['escalation_id'],95)
        (ROOT/'row-change-test.json').write_text(json.dumps({'before':self.before[-1],'after':after[-1],'unchanged_ids':[r['id'] for r in after[:-1]],'scope':'isolated TEST fixture'},indent=2))
    def test_last_refused(self):
        code,out=self.call('--last','--verdict','2','--dry-run');self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),self.before)
    def test_missing_identity(self):
        code,out=self.call('--verdict','2','--dry-run');self.assertNotEqual(code,0,out)
    def test_unknown(self):
        code,out=self.call('--case','999','--verdict','2');self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),self.before);self.assertFalse(self.rep.exists())
    def test_ambiguous_message(self):
        with self.db.cursor() as c:c.execute("UPDATE escalations SET message_id='<95@test>' WHERE id=2")
        before=self.rows();code,out=self.call('--message-id','<95@test>','--verdict','2')
        self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),before);self.assertFalse(self.rep.exists())
    def test_conflicting_identity(self):
        code,out=self.call('--case','95','--message-id','<2@test>','--verdict','2');self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),self.before)
    def test_message_only(self):
        code,out=self.call('--message-id','<95@test>','--verdict','1');self.assertEqual(code,0,out);self.assertEqual(self.rows()[-1]['tier3_verdict'],'scam')
    def test_dry_run_no_writes(self):
        code,out=self.call('--case','95','--verdict','2','--dry-run');self.assertEqual(code,0,out);self.assertIn('zaak 95',out);self.assertEqual(self.rows(),self.before);self.assertFalse(self.rep.exists())
        (ROOT/'dry-after-test.txt').write_text(out)
    def test_no_restart_implementation(self):
        self.assertNotIn('systemctl',SCRIPT.read_text())
    def test_forbidden_contract(self):
        obj=dict(mailbox='robin@example.com',sender='s@test',dossier='TEST',escalation_id=95,verdict='genuine')
        for flag in ('approved','trusted_by_model','approve_payment'):
            self.assertFalse(valid_feedback(dict(obj,**{flag:True}),obj['mailbox']))
            code,out=self.call('--case','95','--verdict',flag);self.assertNotEqual(code,0,out)
    def test_contract_checks_are_called(self):
        with patch('dokimasia.feedback.valid_feedback',return_value=False) as v:
            code,out=self.call('--case','95','--verdict','2');self.assertNotEqual(code,0,out);self.assertTrue(v.called)
        with patch('dokimasia.feedback.matches_incident',return_value=False) as m:
            code,out=self.call('--case','95','--verdict','2');self.assertNotEqual(code,0,out);self.assertTrue(m.called)
    def test_host_bootstrap_does_not_mistake_config_dir_for_package(self):
        import shutil
        host=self.home/'.config/dokimasia/scripts/feedback.py';host.parent.mkdir(parents=True)
        (self.home/'.config/dokimasia/dokimasia').mkdir()
        shutil.copyfile(SCRIPT,host)
        spec=importlib.util.spec_from_file_location('installed_feedback_test',host)
        m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        self.assertEqual(m._repo,Path('/srv/dokimasia'))
    def test_recover_committed_outbox(self):
        from dokimasia import typed_feedback
        with patch.object(typed_feedback,'publish',side_effect=OSError('TEST append unavailable')):
            code,out=self.call('--case','95','--verdict','2');self.assertNotEqual(code,0,out)
        after=self.rows();self.assertEqual(after[-1]['tier3_verdict'],'genuine');self.assertFalse(self.rep.exists())
        code,out=self.call('--case','95','--verdict','2');self.assertEqual(code,0,out);self.assertIn('al verwerkt om',out)
        self.assertEqual(self.rows(),after);self.assertEqual(len(self.rep.read_text().splitlines()),1)
    def test_reject_changed_answer(self):
        self.assertEqual(self.call('--case','95','--verdict','2')[0],0)
        before=self.rows();rep=self.rep.read_bytes()
        code,out=self.call('--case','95','--verdict','1');self.assertNotEqual(code,0,out)
        self.assertEqual(self.rows(),before);self.assertEqual(self.rep.read_bytes(),rep)
    def test_no_sqlite_fallback(self):
        with patch.dict(os.environ,{'DOKIMASIA_LEDGER':'sqlite'}):
            code,out=self.call('--case','2','--verdict','2');self.assertNotEqual(code,0,out);self.assertIn('bevroren',out)
        self.assertEqual(self.rows(),self.before)
    def test_cross_mailbox_denied(self):
        with self.db.cursor() as c:c.execute("UPDATE escalations SET mailbox='partner@example.com' WHERE id=95")
        before=self.rows();code,out=self.call('--case','95','--verdict','2')
        self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),before)
    def test_protected_contact_rolls_back(self):
        with self.db.cursor() as c:c.execute("INSERT INTO contact(mailbox,addr,kind,kind_source,approved_by) VALUES('robin@example.com','sender95@example.test','geblokkeerd','human','operator')")
        code,out=self.call('--case','95','--verdict','2');self.assertNotEqual(code,0,out);self.assertEqual(self.rows(),self.before);self.assertFalse(self.rep.exists())
        with self.db.cursor() as c:c.execute('SELECT count(*) FROM ledger_reputation');self.assertEqual(c.fetchone()[0],0)
    def test_partial_append_recovery(self):
        from dokimasia.typed_feedback import publish
        payload={'feedback_id':'TEST unique'}
        self.rep.write_bytes(b'{"feedback_id":')
        publish(self.rep,payload);publish(self.rep,payload)
        self.assertEqual(self.rep.read_bytes(),b'{"feedback_id":\n{"feedback_id": "TEST unique"}\n')
    def test_no_implicit_restart_module(self):
        self.assertNotIn('systemctl',(SOURCE/'dokimasia/typed_feedback.py').read_text())
    def test_parallel_same_answer(self):
        from concurrent.futures import ThreadPoolExecutor
        from dokimasia.typed_feedback import apply
        def run():return apply(mailbox='robin@example.com',case=95,choice='2',reputation_path=str(self.rep))
        with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda _:run(),range(2)))
        self.assertEqual(sum(r['already'] is None for r in results),1)
        self.assertEqual(len(self.rep.read_text().splitlines()),1);self.assertEqual(self.rows()[:-1],self.before[:-1])
    def test_discussion(self):
        code,out=self.call('--case','95','--verdict','3');self.assertEqual(code,0,out);self.assertEqual(self.rows()[-1]['tier3_verdict'],'uncertain')
        with self.db.cursor() as c:c.execute('SELECT count(*) FROM contact');self.assertEqual(c.fetchone()[0],0)

if __name__=='__main__':unittest.main(verbosity=2)
