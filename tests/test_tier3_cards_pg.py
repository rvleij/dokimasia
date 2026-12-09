"""Real isolated TEST PG: tier-3 incident authority and atomicity."""
import contextlib, hashlib, hmac, importlib.util, json, os
from pathlib import Path
import socket, sqlite3, sys, threading, unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
if not all(os.environ.get(k) for k in ('FEEDBACK_TEST_ROOT','FEEDBACK_SOURCE','TIER3_TEST_EVIDENCE')):
    raise unittest.SkipTest('tier3 integration requires explicitly owned disposable PG socket/source/evidence')
ROOT=Path(os.environ['FEEDBACK_TEST_ROOT']).resolve()
SOURCE=Path(os.environ['FEEDBACK_SOURCE']).resolve()
EVIDENCE=Path(os.environ['TIER3_TEST_EVIDENCE'])
assert Path(os.environ['HOME']).is_relative_to(ROOT)
assert Path(os.environ['TMPDIR']).is_relative_to(ROOT)
def guard(event,args):
    if event=='open' and isinstance(args[0],(str,bytes,os.PathLike)):
        p=Path(os.fsdecode(args[0])).resolve()
        if p.is_relative_to('/etc/dokimasia') or (p.is_relative_to(ROOT.parent) and not p.is_relative_to(ROOT) and p!=ROOT.parent/'tests/test_typed_feedback_pg.py'):
            raise AssertionError('non-task profile/source denied')
    if event=='socket.connect' and args[1]!=str(ROOT/'socket/.s.PGSQL.5432'):
        raise AssertionError('non-test socket denied')
sys.addaudithook(guard)
sys.path.insert(0,str(SOURCE))
import psycopg2, psycopg2.extras
DSN=f'host={ROOT}/socket dbname=postgres user=postgres'
original_pg=psycopg2.connect
original_sqlite=sqlite3.connect
def pg(dsn=None,*a,**kw):
    if dsn!=DSN or a or kw:raise AssertionError('non-test DSN denied')
    return original_pg(dsn)
def lite(path,*a,**kw):
    if not Path(path).resolve().is_relative_to(ROOT):raise AssertionError('non-test SQLite denied')
    return original_sqlite(path,*a,**kw)
psycopg2.connect=pg;sqlite3.connect=lite
os.environ.update(DOKIMASIA_DSN=DSN,DOKIMASIA_LEDGER='pg')
from dokimasia import cards, feedback, typed_feedback
from dokimasia.scoped_ledger import SCOPED_SCHEMA
HAS_API=importlib.util.find_spec('dokimasia.tier3_cards') is not None
if HAS_API:from dokimasia import tier3_cards as t3
MB='robin@example.com'; NOW=1800000000; SECRET=b'isolated-TEST-key-not-production'
TABLES=('escalations','contact','ledger_reputation','card_action','meta')
class Guards(unittest.TestCase):
    def test_guards_are_exercised(self):
        for p in ('/etc/dokimasia/.env',str(ROOT.parent/'dokimasia/cards.py')):
            with self.assertRaises(AssertionError):open(p)
        for d in ('dbname=production','host=127.0.0.1'):
            with self.assertRaises(AssertionError):pg(d)
        with self.assertRaises(AssertionError):lite('/etc/dokimasia/robin.db')
        with socket.socket() as s:
            with self.assertRaises(AssertionError):s.connect(('127.0.0.1',5432))
        with socket.socket(socket.AF_UNIX) as s:
            with self.assertRaises(AssertionError):s.connect(str(ROOT/'socket/not-postgres'))
@unittest.skipUnless(HAS_API,'prechange has no tier3 API; legacy runtime red below exercises existing API')
class Tier3PG(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db=pg(DSN);cls.db.autocommit=True
        with cls.db.cursor() as c:
            c.execute((SOURCE/'dokimasia/schema.sql').read_text());c.execute(SCOPED_SCHEMA)
    @classmethod
    def tearDownClass(cls):cls.db.close()
    def setUp(self):
        self.stack=contextlib.ExitStack()
        for target in ('imaplib.IMAP4','imaplib.IMAP4_SSL','subprocess.run','subprocess.Popen'):
            self.stack.enter_context(patch(target,side_effect=AssertionError('mailbox/external effect forbidden')))
        self.stack.enter_context(patch.object(typed_feedback,'publish',side_effect=AssertionError('browser must not publish JSONL')))
        with self.db.cursor() as c:
            c.execute('TRUNCATE '+','.join(TABLES))
            for i,mb in ((1,MB),(2,MB),(3,'partner@example.com')):
                c.execute("INSERT INTO escalations(id,created_at,mailbox,from_addr,subject,message_id,campaign,status,dossier) VALUES(%s,1,%s,'sender@example.test','TEST isolated tier3',%s,'TEST campaign','queued','TEST dossier')",(i,mb,f'<TEST-{i}@example.test>'))
        self.conn=pg(DSN)
    def tearDown(self):self.conn.close();self.stack.close()
    def snapshot(self):
        result={}
        with self.db.cursor() as c:
            for table in TABLES:
                c.execute(f'SELECT row_to_json(t)::text FROM {table} t ORDER BY row_to_json(t)::text')
                result[table]=[r[0] for r in c.fetchall()]
        return result
    def mint(self,case=1):return t3.mint_question(self.conn,mailbox=MB,case=case,now=NOW,secret=SECRET)
    def apply(self,token,action='trust',conn=None,now=NOW):return t3.apply_question(conn or self.conn,token,action,now=now,secret=SECRET)
    def test_restricted_http_role_transaction(self):
        with self.db.cursor() as c:
            c.execute("DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='tier3_test_cards') THEN CREATE ROLE tier3_test_cards; END IF; END $$")
            c.execute('GRANT USAGE ON SCHEMA public TO tier3_test_cards')
            c.execute('GRANT SELECT,INSERT,UPDATE ON card_action TO tier3_test_cards')
            c.execute('GRANT SELECT ON contact TO tier3_test_cards')
            c.execute('GRANT INSERT(mailbox,addr,dom,kind,kind_source,approved_by,approved_at,first_seen,last_seen),UPDATE(kind,kind_source,approved_by,approved_at) ON contact TO tier3_test_cards')
            sql=('GRANT SELECT, INSERT ON public.ledger_reputation TO tier3_test_cards; '
                 'GRANT SELECT, UPDATE(status,tier3_verdict,tier3_reason,tier3_at) ON public.escalations TO tier3_test_cards; '
                 'GRANT INSERT(k,v) ON public.meta TO tier3_test_cards; '
                 'GRANT SELECT ON public.meta TO tier3_test_cards;')
            c.execute(sql)
        token=self.mint()['token']
        with self.conn.cursor() as c:c.execute('SET ROLE tier3_test_cards')
        self.conn.commit()
        self.assertEqual(self.apply(token)['result'],'trusted')
        with self.conn.cursor() as c:
            c.execute("SELECT has_table_privilege(current_user,'meta','UPDATE'),has_table_privilege(current_user,'meta','DELETE')")
            self.assertEqual(c.fetchone(),(False,False))
    def test_persistent_single_token_and_72h_expiry(self):
        m=self.mint();self.assertEqual(m['exp'],NOW+72*3600)
        with contextlib.closing(pg(DSN)) as other:
            self.assertEqual(m,t3.mint_question(other,mailbox=MB,case=1,now=NOW+999999,secret=SECRET))
        before=self.snapshot()
        self.conn.set_session(readonly=True)
        self.assertTrue(t3.verify_question(self.conn,m['token'],now=m['exp']-1,secret=SECRET)['ok']);self.conn.rollback()
        self.assertEqual(t3.verify_question(self.conn,m['token'],now=m['exp'],secret=SECRET)['reason'],'expired');self.conn.rollback()
        self.conn.set_session(readonly=False)
        self.assertEqual(self.apply(m['token'],now=m['exp'])['result'],'expired');self.assertEqual(before,self.snapshot())
    def test_signed_unregistered_rejected_without_writes(self):
        token=self.mint()['token'];body=token.split('.')[0];parts=cards._b64d(body).decode().split('|');parts[-1]='a'*32
        body=cards._b64e('|'.join(parts).encode());unknown=body+'.'+cards._b64e(hmac.new(SECRET,body.encode(),hashlib.sha256).digest())
        before=self.snapshot();self.assertEqual(self.apply(unknown)['result'],'invalid');self.assertEqual(before,self.snapshot())
    def test_modified_binding_rejected(self):
        for field,value in (('from_addr','other@example.test'),('message_id','<other@test>'),('mailbox','other@test'),('status','closed')):
            with self.subTest(field=field):
                with self.db.cursor() as c:c.execute("UPDATE escalations SET from_addr='sender@example.test',message_id='<TEST-1@example.test>',mailbox=%s,status='queued' WHERE id=1",(MB,))
                token=self.mint()['token']
                with self.db.cursor() as c:c.execute(f'UPDATE escalations SET {field}=%s WHERE id=1',(value,))
                before=self.snapshot();self.assertEqual(self.apply(token)['result'],'invalid');self.assertEqual(before,self.snapshot())
    def test_trust_exact_case_human_provenance_and_scoped_reputation(self):
        token=self.mint()['token'];before=self.snapshot();self.assertEqual(self.apply(token)['result'],'trusted');after=self.snapshot()
        self.assertEqual(before['escalations'][1:],after['escalations'][1:])
        rows=[json.loads(r) for r in after['escalations']];row=next(r for r in rows if r['id']==1)
        self.assertEqual((row['status'],row['tier3_verdict']),('investigated','genuine'))
        contacts=[json.loads(r) for r in after['contact']];self.assertEqual(len(contacts),1)
        self.assertEqual(tuple(contacts[0][k] for k in ('mailbox','addr','kind','kind_source')),(MB,'sender@example.test','vertrouwd','human'))
        rep=[json.loads(r) for r in after['ledger_reputation']]
        self.assertEqual({(r['mailbox'],r['key_type'],r['key'],r['verdict']) for r in rep},{(MB,'sender','sender@example.test','genuine'),(MB,'campaign','TEST campaign','genuine')})
        (EVIDENCE/'pg_rows_trust.json').write_text(json.dumps({'scope':'isolated TEST','before':before,'after':after},indent=2))
    def test_spam_other_escalations_byte_identical_no_mailbox_intents(self):
        token=self.mint()['token'];before=self.snapshot();self.assertEqual(self.apply(token,'verdict_spam')['result'],'verdict_spam');after=self.snapshot()
        self.assertEqual([r for r in before['escalations'] if json.loads(r)['id']!=1],[r for r in after['escalations'] if json.loads(r)['id']!=1])
        self.assertEqual(before['contact'],after['contact']);row=next(json.loads(r) for r in after['escalations'] if json.loads(r)['id']==1);self.assertEqual(row['tier3_verdict'],'scam')
        self.assertEqual(len(after['card_action']),1);self.assertEqual(json.loads(after['card_action'][0])['action'],'view')
    def test_discuss_all_domain_rows_byte_identical(self):
        token=self.mint()['token'];before=self.snapshot();self.assertEqual(self.apply(token,'discuss')['result'],'discuss');after=self.snapshot()
        for table in ('escalations','contact','ledger_reputation'):self.assertEqual(before[table],after[table])
    def test_duplicate_across_all_choices(self):
        for first in ('trust','verdict_spam','discuss'):
            with self.subTest(first=first):
                self.setUp_duplicate_reset()
                token=self.mint()['token'];self.apply(token,first);before=self.snapshot()
                for second in ('trust','verdict_spam','discuss'):
                    self.assertEqual(self.apply(token,second)['result'],'already_used');self.assertEqual(before,self.snapshot())
    def setUp_duplicate_reset(self):
        with self.db.cursor() as c:
            c.execute('TRUNCATE card_action,meta,contact,ledger_reputation');c.execute("UPDATE escalations SET status='queued' WHERE id=1")
    def test_concurrent_browser_clicks_one_winner(self):
        token=self.mint()['token'];barrier=threading.Barrier(2)
        def run(action):
            with contextlib.closing(pg(DSN)) as c:barrier.wait();return self.apply(token,action,conn=c)['result']
        with ThreadPoolExecutor(2) as p:results=list(p.map(run,('trust','verdict_spam')))
        self.assertEqual(results.count('already_used'),1);self.assertEqual(sum(r in ('trusted','verdict_spam') for r in results),1)
    def test_typed_browser_race_one_authority(self):
        token=self.mint()['token'];barrier=threading.Barrier(2)
        def run(kind):
            barrier.wait()
            if kind=='browser':
                with contextlib.closing(pg(DSN)) as c:return self.apply(token,'trust',conn=c)['result']
            try:
                with patch.object(typed_feedback,'publish',return_value=None):
                    return 'typed' if typed_feedback.apply(mailbox=MB,case=1,choice='1',reputation_path=str(EVIDENCE/'pg_typed.jsonl'))['already'] is None else 'already_used'
            except ValueError:return 'already_used'
        with ThreadPoolExecutor(2) as p:results=list(p.map(run,('typed','browser')))
        self.assertEqual(sum(r in ('trusted','typed') for r in results),1)
        self.assertEqual(results.count('already_used'),1)
        snap=self.snapshot();self.assertEqual(len(snap['ledger_reputation']),2)
    def test_discuss_then_typed_answer_still_one_authority(self):
        token=self.mint()['token'];self.assertEqual(self.apply(token,'discuss')['result'],'discuss')
        before=self.snapshot()
        try:
            with patch.object(typed_feedback,'publish',return_value=None):
                result=typed_feedback.apply(mailbox=MB,case=1,choice='2',reputation_path=str(EVIDENCE/'pg_typed.jsonl'))
        except ValueError:result=None
        after=self.snapshot()
        (EVIDENCE/'pg_rows_discuss_then_typed.json').write_text(json.dumps({'scope':'isolated TEST','before':before,'after':after},indent=2))
        self.assertEqual(before,after,'discuss consumed shared authority; typed feedback must not apply another choice')
    def test_contract_exception_rolls_back_nonce_effects_and_outbox(self):
        for target in ('valid_feedback','matches_incident'):
            token=self.mint()['token'];before=self.snapshot()
            with patch.object(feedback,target,return_value=False),self.assertRaises(ValueError):self.apply(token)
            self.assertEqual(before,self.snapshot())
        original=typed_feedback.apply_effects
        def fail(*a,**kw):original(*a,**kw);raise RuntimeError('TEST failure after effects')
        with patch.object(typed_feedback,'apply_effects',side_effect=fail),self.assertRaises(RuntimeError):self.apply(token)
        self.assertEqual(before,self.snapshot());self.assertEqual(self.apply(token)['result'],'trusted')
    def test_protected_contact_rolls_back_everything(self):
        token=self.mint()['token']
        with self.db.cursor() as c:c.execute("INSERT INTO contact(mailbox,addr,kind,kind_source,approved_by) VALUES(%s,'sender@example.test','geblokkeerd','human','operator')",(MB,))
        before=self.snapshot()
        with self.assertRaises(ValueError):self.apply(token)
        self.assertEqual(before,self.snapshot())
    def test_forbidden_automatic_gates_no_writes(self):
        token=self.mint()['token'];before=self.snapshot()
        for flag in ('approved','approve_payment','trusted_by_model','junk','hold','investigate'):
            self.assertEqual(self.apply(token,flag)['result'],'invalid')
            obj=dict(mailbox=MB,sender='sender@example.test',dossier='TEST',escalation_id=1,verdict='genuine',**{flag:True})
            if flag in ('approved','approve_payment','trusted_by_model'):self.assertFalse(feedback.valid_feedback(obj,MB))
        self.assertEqual(before,self.snapshot())
@unittest.skipIf(HAS_API,'legacy-only runtime red; new API suite above is the green contract')
class PrechangeExistingAPI(unittest.TestCase):
    def test_legacy_trust_does_not_complete_tier3_incident(self):
        db=pg(DSN);db.autocommit=True
        try:
            with db.cursor() as c:
                c.execute((SOURCE/'dokimasia/schema.sql').read_text());c.execute(SCOPED_SCHEMA);c.execute('TRUNCATE '+','.join(TABLES))
                c.execute("INSERT INTO escalations(id,created_at,mailbox,from_addr,subject,message_id,status,dossier) VALUES(1,1,%s,'sender@example.test','TEST','<TEST-1@example.test>','queued','TEST')",(MB,))
            token=cards.mint('trust',mailbox=MB,addr='sender@example.test',mid='<TEST-1@example.test>',now=NOW,secret=SECRET,store=db)
            payload=cards.verify(token,now=NOW,secret=SECRET);self.assertTrue(payload['ok'])
            result=cards.apply(payload,db);self.assertEqual(result,'trusted')
            with db.cursor() as c:
                c.execute('SELECT tier3_verdict FROM escalations WHERE id=1');self.assertEqual(c.fetchone()[0],'genuine','legacy card trust must atomically record the tier3 human verdict')
        finally:db.close()
if __name__=='__main__':unittest.main(verbosity=2)
