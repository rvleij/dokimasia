"""P1 acceptance against an explicitly named disposable-socket test database."""
import hashlib
import io
import json
import os
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from email.message import Message
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from urllib.parse import urlencode

import psycopg2
from psycopg2.extras import RealDictCursor

from dokimasia import cards, decision_csrf, decision_read, decisions, migrate, review_feedback, tier3_cards, typed_feedback
from dokimasia.card_server import CardHandler, CardHTTPServer, P0_ORIGIN
from dokimasia.decision_access import DecisionAccess, Principal
from dokimasia.scoped_ledger import SCOPED_SCHEMA
from dokimasia.store import Store, migrate_schema, run_schema_startup

ROOT = Path(__file__).resolve().parents[1]
SOCKET = os.environ.get('DOKIMASIA_DECISIONS_TEST_SOCKET')
SECRET = b'isolated TEST decision secret'
MB = 'child1@example.com'
ADDR = 'sender@example.test'
MID = '<TEST@example.test>'
RESEARCH_MID = '<TEST-independent-research@example.test>'
ROBIN_SUB = 'TEST-r'
PARTNER_SUB = 'TEST-n'
ACL = DecisionAccess(
    issuer='https://issuer.test',
    provider='TEST',
    principals={
        ROBIN_SUB: frozenset({'robin', 'child1', 'child2'}),
        PARTNER_SUB: frozenset({'partner'}),
    },
)
ROBIN = Principal(ACL.issuer, ACL.provider, ROBIN_SUB)
PARTNER = Principal(ACL.issuer, ACL.provider, PARTNER_SUB)
REPORT = {'summary': 'TEST complete', 'findings': ['TEST finding']}
NO_LEARN = 'review_self'
SPAM = 'review_spam'
LOCAL = json.dumps({'investigation': {'id': 'TEST', 'version': 1, 'checks': ['TEST'],
                                       'summary': 'TEST locally observed', 'verdict': 'onbeslist'}})

_BASELINE_SCHEMA_FP_CACHE: dict[tuple[str, str], str] = {}
_NON_SEED_TABLES_CACHE: dict[tuple[str, str], tuple[str, ...]] = {}


def test_db_name() -> str:
    return (os.environ.get('DOKIMASIA_DECISIONS_TEST_DB') or 'decisions_test').strip() or 'decisions_test'


def offer(ident, action, principal=ROBIN):
    with closing(db('dokimasia_cards')) as conn:
        d = decision_read.detail(conn, ACL, principal, ident) if principal else None
    actor = decisions.actor_for(principal, SECRET) if principal else None
    return review_feedback.basis(SECRET, d, action, actor=actor) if d and action in d.get('choices', {}) else '0'*64


def db(role=None):
    sock = Path(SOCKET).resolve()
    if not sock.is_relative_to(ROOT.parent) or not (sock / '.s.PGSQL.5432').is_socket():
        raise RuntimeError('expected task-owned fixture socket')
    conn = psycopg2.connect(host=str(sock), dbname=test_db_name(), user='postgres', options='-c search_path=dokimasia,public')
    if role:
        assert role in (
            'dokimasia_cards',
            'dokimasia_research_ready',
            'dokimasia_worker',
            'dokimasia_ops',
            'dokimasia_monitor',
            'dokimasia_backup',
            'dokimasia_recovery',
            'dokimasia_mailbox_worker_base',
        )
        with conn, conn.cursor() as cur:
            cur.execute('SET ROLE ' + role)
    return conn


def schema_fingerprint(cur) -> str:
    """Compute a fast structural SHA-256 of the dokimasia schema, security metadata, and migrations.

    Returns '' if the schema or schema_migration table is missing so callers fall back
    to a full DROP SCHEMA + migrate_schema rebuild whenever any test mutates DDL,
    privileges, RLS policies, views, triggers, functions, or role attributes.
    """
    cur.execute(
        "SELECT COALESCE(nspacl::text, '') FROM pg_namespace WHERE nspname = 'dokimasia'"
    )
    ns_row = cur.fetchone()
    if ns_row is None:
        return ''
    cur.execute("SELECT to_regclass('dokimasia.schema_migration') IS NOT NULL")
    if not cur.fetchone()[0]:
        return ''
    parts: dict[str, object] = {'nspacl': ns_row[0]}
    cur.execute(
        "SELECT c.relname, c.relkind, COALESCE(c.relacl::text, ''), "
        "       c.relrowsecurity, c.relforcerowsecurity, "
        "       CASE WHEN c.relkind = 'v' THEN md5(pg_get_viewdef(c.oid)) ELSE '' END "
        "FROM pg_class c "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'dokimasia' ORDER BY 1, 2"
    )
    parts['rels'] = cur.fetchall()
    cur.execute(
        "SELECT c.relname, a.attname, a.atttypid::regtype::text, a.attnotnull, "
        "       COALESCE(a.attacl::text, ''), "
        "       COALESCE(pg_get_expr(ad.adbin, ad.adrelid), '') "
        "FROM pg_attribute a "
        "JOIN pg_class c ON c.oid = a.attrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "LEFT JOIN pg_attrdef ad ON ad.adrelid = a.attrelid AND ad.adnum = a.attnum "
        "WHERE n.nspname = 'dokimasia' AND a.attnum > 0 AND NOT a.attisdropped "
        "ORDER BY 1, 2"
    )
    parts['cols'] = cur.fetchall()
    cur.execute(
        "SELECT c.relname, con.conname, con.contype, con.convalidated, pg_get_constraintdef(con.oid) "
        "FROM pg_constraint con "
        "JOIN pg_class c ON c.oid = con.conrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'dokimasia' ORDER BY 1, 2"
    )
    parts['cons'] = cur.fetchall()
    cur.execute(
        "SELECT c.relname, pol.polname, pol.polcmd, pol.polpermissive, "
        "       COALESCE(pol.polroles::text, ''), "
        "       COALESCE(pg_get_expr(pol.polqual, pol.polrelid), ''), "
        "       COALESCE(pg_get_expr(pol.polwithcheck, pol.polrelid), '') "
        "FROM pg_policy pol "
        "JOIN pg_class c ON c.oid = pol.polrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'dokimasia' ORDER BY 1, 2"
    )
    parts['policies'] = cur.fetchall()
    cur.execute(
        "SELECT c.relname, t.tgname, t.tgenabled "
        "FROM pg_trigger t "
        "JOIN pg_class c ON c.oid = t.tgrelid "
        "JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = 'dokimasia' AND NOT t.tgisinternal ORDER BY 1, 2"
    )
    parts['trigs'] = cur.fetchall()
    cur.execute(
        "SELECT p.proname, pg_get_function_identity_arguments(p.oid), p.prosecdef, "
        "       COALESCE(p.proacl::text, ''), COALESCE(p.proconfig, ARRAY[]::text[]), "
        "       md5(COALESCE(p.prosrc, '')) "
        "FROM pg_proc p "
        "JOIN pg_namespace n ON n.oid = p.pronamespace "
        "WHERE n.nspname = 'dokimasia' ORDER BY 1, 2"
    )
    parts['procs'] = cur.fetchall()
    cur.execute("SELECT version, name, sha256 FROM dokimasia.schema_migration ORDER BY version")
    parts['migs'] = cur.fetchall()
    cur.execute(
        "SELECT rolname, rolcanlogin, rolbypassrls, COALESCE(rolconfig, ARRAY[]::text[]) "
        "FROM pg_roles WHERE rolname IN ("
        "'dokimasia_cards', 'dokimasia_research_ready', 'dokimasia_mailbox_worker_base', "
        "'dokimasia_worker', 'dokimasia_ops', 'dokimasia_monitor', "
        "'dokimasia_backup', 'dokimasia_recovery'"
        ") ORDER BY 1"
    )
    parts['roles'] = cur.fetchall()
    return hashlib.sha256(json.dumps(parts, sort_keys=True, default=str).encode('utf-8')).hexdigest()


def _roles_ready(cur) -> bool:
    expected_roles = (
        'dokimasia_cards',
        'dokimasia_research_ready',
        'dokimasia_mailbox_worker_base',
        'dokimasia_worker',
        'dokimasia_ops',
        'dokimasia_monitor',
        'dokimasia_backup',
        'dokimasia_recovery',
    )
    cur.execute(
        "SELECT rolname, rolcanlogin, COALESCE(rolconfig, ARRAY[]::text[]) "
        "FROM pg_roles WHERE rolname = ANY(%s)",
        (list(expected_roles),),
    )
    rows = {name: (bool(can_login), list(cfg)) for name, can_login, cfg in cur.fetchall()}
    return all(
        role in rows
        and not rows[role][0]
        and any(c.startswith('search_path=') and 'dokimasia' in c for c in rows[role][1])
        for role in expected_roles
    )


def reset_dokimasia_data(cur, *, cache_key: tuple[str, str] | None = None) -> None:
    """Truncate all non-migration tables in dokimasia and restore 001-baseline singleton seed rows."""
    tables = _NON_SEED_TABLES_CACHE.get(cache_key) if cache_key is not None else None
    if not tables:
        cur.execute(
            "SELECT quote_ident(c.relname) "
            "FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'dokimasia' "
            "  AND c.relkind IN ('r', 'p') "
            "  AND c.relname <> 'schema_migration' "
            "ORDER BY c.relname"
        )
        tables = tuple(f'dokimasia.{row[0]}' for row in cur.fetchall())
        if cache_key is not None:
            _NON_SEED_TABLES_CACHE[cache_key] = tables
    if tables:
        cur.execute('TRUNCATE TABLE ' + ', '.join(tables) + ' RESTART IDENTITY CASCADE')
    cur.execute('INSERT INTO dokimasia.decision_notice_hours DEFAULT VALUES ON CONFLICT DO NOTHING')
    cur.execute(
        "INSERT INTO dokimasia.decision_rollout (phase, cutover_at) "
        "VALUES ('active', clock_timestamp()) ON CONFLICT (singleton) DO NOTHING"
    )


class DecisionFixture:
    @classmethod
    def setUpClass(cls):
        cls.admin = db()
        cls.admin.autocommit = True
        cache_key = (str(Path(SOCKET).resolve()), test_db_name())
        expected_fp = _BASELINE_SCHEMA_FP_CACHE.get(cache_key) or os.environ.get('DOKIMASIA_DECISIONS_TEST_SCHEMA_FP', '').strip()
        with cls.admin.cursor() as cur:
            current_fp = schema_fingerprint(cur) if expected_fp else ''
            if expected_fp and current_fp == expected_fp:
                _BASELINE_SCHEMA_FP_CACHE[cache_key] = expected_fp
                reset_dokimasia_data(cur, cache_key=cache_key)
                cur.execute('SET search_path = dokimasia, public')
                return
            cur.execute('DROP SCHEMA IF EXISTS dokimasia CASCADE')
            roles_ok = _roles_ready(cur)
        _NON_SEED_TABLES_CACHE.pop(cache_key, None)
        if roles_ok:
            with cls.admin.cursor() as cur:
                cur.execute('CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA public')
                cur.execute('CREATE SCHEMA IF NOT EXISTS dokimasia')
                cur.execute('SET search_path = dokimasia, public')
        else:
            migrate.ensure_roles_and_schema(cls.admin, allow_nologin_cards=True)
        migrate_schema(cls.admin, commit='test-baseline')
        with cls.admin.cursor() as cur:
            cur.execute('SET search_path = dokimasia, public')
            _BASELINE_SCHEMA_FP_CACHE[cache_key] = schema_fingerprint(cur)

    @classmethod
    def install_review(cls, *, predecessor=False):
        # 001-baseline.sql already installs the full v1.0.0 review & portal schema.
        _ = predecessor

    @classmethod
    def install_review_v3(cls):
        # 001-baseline.sql already includes the review v3/v4 contract.
        pass

    @classmethod
    def tearDownClass(cls):
        cls.admin.close()

    def query(self, sql, params=()):
        with self.admin.cursor() as cur:
            cur.execute(sql, params)
            return cur.fetchall() if cur.description else None

    def setUp(self):
        review = 'decision_review_result,' if self.query("SELECT to_regclass('decision_review_result') IS NOT NULL")[0][0] else ''
        self.query(f'TRUNCATE decision_audit,{review}decision,research_ready,alerts,mail,card_action,contact,meta,escalations,ledger_reputation,ledger_novelty_ok RESTART IDENTITY CASCADE')
        self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status) VALUES(%s,17,1,%s,%s,1,'classified')", (MB, ADDR, MID))
        self.query("INSERT INTO escalations(created_at,mailbox,message_id,from_addr,status) VALUES(1,%s,%s,%s,'queued')", (MB,RESEARCH_MID,ADDR))

    def mail(self, uid=1, kind='review', mailbox=MB, addr=ADDR, mid=MID):
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            return decisions.publish_mail_alert(cur, mailbox=mailbox, validity=17, uid=uid,
                                                kind=kind, text='TEST alert', addr=addr, mid=mid,
                                                source_folder='AI Reviewed')

    def ready(self, version=1, report=REPORT):
        with closing(db('dokimasia_research_ready')) as conn:
            return decisions.publish_research(conn, mailbox=MB, case=1, version=version, report=report)


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class DecisionsPg(DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()

    def setUp(self):
        super().setUp()
        self.query('UPDATE mail SET decision_evidence=%s', (LOCAL,))

    def post(self, ident, action, version=1, principal=ROBIN, origin=P0_ORIGIN,
             csrf_principal=None, peer='198.51.100.24', cookie=True, basis=None):
        handler = object.__new__(CardHandler)
        handler.path = f'/decisions/{ident}/answer'
        # Use the real server type checked by the routing gate. No socket is
        # needed for this in-process handler probe; the HTTP suite binds one.
        handler.server = CardHTTPServer(('127.0.0.1', 0), ensure_schema=False,
                                        decision_writes=True, decision_access=ACL,
                                        store_factory=lambda: db('dokimasia_cards'))
        handler.server.server_close()
        handler.client_address = (peer, 41900)
        handler.connection = SimpleNamespace(gettimeout=lambda: None, settimeout=lambda _: None)
        handler.headers = Message()
        if principal:
            handler.headers['X-Authentik-Uid'] = principal.subject
        if origin:
            handler.headers['Origin'] = origin
        csrf = decision_csrf.issue(SECRET, csrf_principal or principal or ROBIN)
        if cookie:
            handler.headers['Cookie'] = decision_csrf.cookie_header(csrf).split(';')[0]
        body = urlencode(dict(version=version, action=action, csrf=csrf,
                              review_basis=basis if basis is not None else offer(ident, action, principal))).encode()
        handler.headers['Content-Length'] = str(len(body))
        handler.headers['Content-Type'] = 'application/x-www-form-urlencoded'
        handler.rfile = io.BytesIO(body)
        handler._respond = lambda code, text, *_, headers=(): (code, dict(headers).get('Location'))
        return handler.do_POST()

    def legacy(self, action='junk'):
        token = cards.mint(action, mailbox=MB, addr=ADDR, mid=MID, secret=SECRET)
        with closing(db('dokimasia_cards')) as conn:
            return cards.apply(cards.verify(token, secret=SECRET), conn)

    def race(self, first, second):
        barrier = threading.Barrier(2)
        def run(call):
            barrier.wait(5)
            return call()
        with ThreadPoolExecutor(2) as pool:
            futures = [pool.submit(run, f) for f in (first, second)]
            return [f.result(15) for f in futures]

    def test_publication_exact_id_and_no_ops_or_unbound(self):
        self.assertIsNone(self.mail(kind='ops'))
        self.assertIsNone(self.mail(uid=999))
        self.assertIsNone(self.mail(mailbox='partner@example.com'))
        self.assertIsNone(self.mail(addr='other@example.test'))
        self.assertIsNone(self.mail(mid=''))
        first = self.mail()
        self.assertEqual(self.mail(), first)
        self.query('INSERT INTO mail SELECT mailbox,uidvalidity,2,message_id,first_seen,from_addr,from_domain,subject,verdict,confidence,category,reasons,model,tokens_in,tokens_out,latency_ms,status,error FROM mail WHERE uid=1')
        self.assertNotEqual(first, self.mail(uid=2))
        self.assertEqual(self.query('SELECT source_id, extract(epoch FROM deadline-published_at) FROM decision ORDER BY id'),
                         [('17:1', 14*86400), ('17:2', 14*86400)])
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            self.assertEqual(self.post(first, 'junk')[0], 400)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])

    def test_parallel_post_retry_stale_and_receipt(self):
        ident = self.mail()
        key = offer(ident, NO_LEARN)
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            self.assertEqual(self.post(ident, NO_LEARN, version=2, basis=key), (303, f'/decisions/{ident}?unavailable'))
            outcomes = self.race(lambda: self.post(ident, NO_LEARN, basis=key), lambda: self.post(ident, NO_LEARN, basis=key))
            self.assertEqual(outcomes, [(303, f'/decisions/{ident}')]*2)
            self.assertEqual(self.post(ident, SPAM), (303, f'/decisions/{ident}'))
        self.assertEqual(self.query('SELECT action,result,used_at=applied_at FROM card_action'), [(NO_LEARN,'review_saved',True)])
        self.assertEqual(self.query('SELECT count(*) FROM contact'), [(0,)])
        self.assertEqual(self.query('SELECT count(DISTINCT actor),count(*) FROM decision_audit'), [(1,1)])
        self.assertEqual(self.query('SELECT result FROM decision_audit'), [('no_learning',)])
        self.assertEqual(self.query('SELECT answer_contract,choice FROM decision_review_result'), [('review_v4', NO_LEARN)])

    def test_mail_legacy_and_portal_share_claim_in_both_orders_and_race(self):
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            for order in ('legacy-first', 'portal-first', 'parallel'):
                with self.subTest(order=order):
                    self.setUp()
                    ident = self.mail()
                    post = lambda: self.post(ident, NO_LEARN)
                    if order == 'parallel':
                        legacy, portal = self.race(self.legacy, post)
                    elif order == 'legacy-first':
                        legacy, portal = self.legacy(), post()
                    else:
                        portal, legacy = post(), self.legacy()
                    self.assertEqual((legacy, portal), ('unbound', (303, f'/decisions/{ident}')))
                    self.assertEqual(self.query('SELECT action,result FROM card_action'), [(NO_LEARN, 'review_saved')])
                    self.assertEqual(self.query("SELECT count(*) FROM decision WHERE status='answered'"), [(1,)])

    def test_historical_mail_claim_prevents_publication(self):
        # An already consumed, unbound pre-cutover claim, imported as history.
        self.query('ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim')
        try:
            self.query("INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,result) VALUES ('TEST','hold',%s,%s,%s,now(),now(),'wacht')", (MB, ADDR, MID))
        finally:
            self.query('ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim')
        self.assertIsNone(self.mail())
        self.assertEqual(self.legacy('junk'), 'unbound')
        self.assertEqual(self.query('SELECT action,result FROM card_action'), [('hold','wacht')])

    def test_auth_origin_csrf_deadline_and_missing_source(self):
        ident = self.mail()
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            for kwargs, code in (({'principal': None},401), ({'peer':'127.0.0.1'},401),
                                 ({'origin':P0_ORIGIN + '/'},403), ({'cookie':False},403),
                                 ({'csrf_principal':PARTNER},403), ({'principal':PARTNER},404)):
                self.assertEqual(self.post(ident,NO_LEARN,**kwargs)[0],code,kwargs)
            self.assertEqual(self.post(ident+100,NO_LEARN), (404,None))
            self.query('UPDATE mail SET message_id=%s WHERE uid=1', ('<changed@example.test>',))
            self.assertEqual(self.post(ident,NO_LEARN), (303, f'/decisions/{ident}?unavailable'))
            self.query("UPDATE decision SET published_at=now()-interval '15 days',deadline=now()-interval '1 day' WHERE id=%s", (ident,))
            self.assertEqual(self.post(ident,NO_LEARN)[0],303)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])

    def test_research_result_only_72h_and_discuss_versions(self):
        self.assertEqual(self.query('SELECT count(*) FROM decision'), [(0,)])
        with self.assertRaises(ValueError): self.ready(report={'summary':'printed text only'})
        ident = self.ready()
        self.assertEqual(self.ready(), ident)
        self.assertEqual(self.query('SELECT status,tier3_verdict FROM escalations'), [('investigated',None)])
        self.assertEqual(self.query('SELECT extract(epoch FROM deadline-published_at) FROM decision'), [(72*3600,)])
        with self.assertRaises(ValueError): self.ready(report={'summary':'modified','findings':['changed']})
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            self.assertEqual(self.post(ident,NO_LEARN)[0],303)
            self.assertEqual(self.query('SELECT count(*) FROM ledger_reputation'), [(0,)])
            with self.assertRaises(ValueError):
                self.ready(version=2)
            self.assertEqual(self.post(ident,SPAM)[0],303)
        self.assertEqual(self.query('SELECT action,result FROM card_action ORDER BY used_at'), [(NO_LEARN,'review_saved')])
        self.assertEqual(self.query('SELECT count(*) FROM contact'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM alerts'), [(0,)])
        with self.assertRaises(ValueError): self.ready(version=3)

    def test_legacy_tier3_and_typed_cannot_bypass_ready(self):
        with closing(db()) as conn:
            token = tier3_cards.mint_question(conn, mailbox=MB, case=1, secret=SECRET)['token']
        ident = self.ready()
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            self.assertEqual(self.post(ident,NO_LEARN)[0],303)
        with closing(db('dokimasia_cards')) as conn:
            self.assertEqual(tier3_cards.apply_question(conn, token, 'trust', secret=SECRET)['result'], 'already_used')
        with patch.object(typed_feedback.lane_source,'open_feedback_ledger',return_value=db()), \
             patch.object(typed_feedback,'publish',side_effect=AssertionError('no JSONL allowed')):
            with self.assertRaisesRegex(ValueError,'beslisinbox'):
                typed_feedback.apply(mailbox=MB,choice='2',case=1,reputation_path='TEST.jsonl')
        self.assertEqual(self.query('SELECT count(*) FROM card_action WHERE used_at IS NOT NULL'), [(1,)])
        self.assertEqual(self.query('SELECT count(*) FROM ledger_reputation'), [(0,)])

    def test_legacy_research_first_prevents_ready(self):
        self.query("INSERT INTO meta(k,v) VALUES (%s,'{}')", (f'human_feedback:{MB}:1',))
        with self.assertRaisesRegex(ValueError,'legacy human answer'):
            self.ready()

    def test_failure_after_effect_rolls_back_receipt_source_and_audit(self):
        ident = self.ready()
        with patch.object(cards, 'resolve_secret', return_value=SECRET):
            with patch.object(decisions, '_finish', side_effect=RuntimeError('TEST forced rollback')):
                self.assertEqual(self.post(ident, NO_LEARN), (500, None))
            self.assertEqual(self.query('SELECT status,tier3_verdict FROM escalations'), [('investigated', None)])
            self.assertEqual(self.query('SELECT status,effect_ref FROM decision'), [('open', None)])
            self.assertEqual(self.query('SELECT (SELECT count(*) FROM card_action), (SELECT count(*) FROM ledger_reputation), (SELECT count(*) FROM decision_audit), (SELECT count(*) FROM meta)'), [(0,0,0,0)])
            self.assertEqual(self.post(ident, NO_LEARN)[0], 303)

    def test_legacy_jsonl_ingest_does_not_commit_verdict_over_ready_question(self):
        self.ready()
        with closing(db()) as conn, tempfile.TemporaryDirectory() as temp:
            conn.autocommit = True
            store = object.__new__(Store)
            store.db, store.mailbox, store.dsn = conn, MB, 'TEST'
            payload = dict(mailbox=MB, escalation_id=1, message_id=RESEARCH_MID, sender=ADDR,
                           dossier='TEST legacy verdict', verdict='scam', action='review', stage='reviewed')
            file = Path(temp) / 'reputation.jsonl'
            file.write_text(json.dumps(payload) + '\n')
            from dokimasia.feedback import valid_feedback
            self.assertTrue(valid_feedback(payload, MB))
            self.assertEqual(store.ingest_reputation(file), 0)
        self.assertEqual(self.query('SELECT status,tier3_verdict FROM escalations'), [('investigated', None)])
        self.assertEqual(self.query('SELECT count(*) FROM ledger_reputation'), [(0,)])

    def test_roles_do_not_gain_mail_writes_or_runner_verdicts(self):
        self.assertEqual(self.query("SELECT has_table_privilege('dokimasia_cards','mail','UPDATE'), has_table_privilege('dokimasia_cards','meta','UPDATE'), has_table_privilege('dokimasia_research_ready','escalations','UPDATE')"), [(False,False,False)])
        with closing(db('dokimasia_research_ready')) as conn, conn.cursor() as c:
            with self.assertRaises(psycopg2.errors.InsufficientPrivilege):
                c.execute("INSERT INTO decision(mailbox,kind,source_id,source_version,source_digest,alert_id,published_at,deadline) VALUES(%s,'mail','1:2',1,'x',99,now(),now()+interval '1 day')",(MB,))

    def test_init_schema_parity(self):
        initdb_sql = (ROOT / 'deploy/initdb/02-dokimasia-schema.sql').read_text(encoding='utf-8')
        baseline_sql = (ROOT / 'deploy/sql/001-baseline.sql').read_text(encoding='utf-8')
        self.assertIn('CREATE SCHEMA IF NOT EXISTS dokimasia;', initdb_sql)
        self.assertIn('CREATE TABLE dokimasia.decision', baseline_sql)
        self.assertIn('CREATE TABLE dokimasia.schema_migration', baseline_sql)

    def test_schema_fingerprint_tracks_function_body_and_data_reset(self):
        with self.admin.cursor() as cur:
            before = schema_fingerprint(cur)
            self.assertTrue(before)
            reset_dokimasia_data(cur)
            self.assertEqual(schema_fingerprint(cur), before)
            cur.execute("CREATE OR REPLACE FUNCTION dokimasia._fp_probe() RETURNS int LANGUAGE sql AS 'SELECT 1'")
            try:
                fp_added = schema_fingerprint(cur)
                self.assertNotEqual(fp_added, before)
                cur.execute("CREATE OR REPLACE FUNCTION dokimasia._fp_probe() RETURNS int LANGUAGE sql AS 'SELECT 2'")
                self.assertNotEqual(schema_fingerprint(cur), fp_added)
            finally:
                cur.execute("DROP FUNCTION IF EXISTS dokimasia._fp_probe()")
            self.assertEqual(schema_fingerprint(cur), before)

            # Toggling RLS or granting a column-level privilege must also change the fingerprint.
            cur.execute("ALTER TABLE dokimasia.decision DISABLE ROW LEVEL SECURITY")
            try:
                self.assertNotEqual(schema_fingerprint(cur), before)
            finally:
                cur.execute("ALTER TABLE dokimasia.decision ENABLE ROW LEVEL SECURITY")
            self.assertEqual(schema_fingerprint(cur), before)

            cur.execute("GRANT UPDATE (subject) ON dokimasia.mail TO dokimasia_cards")
            try:
                self.assertNotEqual(schema_fingerprint(cur), before)
            finally:
                cur.execute("REVOKE UPDATE (subject) ON dokimasia.mail FROM dokimasia_cards")
            self.assertEqual(schema_fingerprint(cur), before)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
