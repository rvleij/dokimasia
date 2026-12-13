"""Synthetic durable decisions spanning pre-011, review_v2 and review_v3."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from psycopg2.errors import CheckViolation
from psycopg2.extras import Json
from psycopg2.extensions import make_dsn

from dokimasia import cards, decision_csrf, decision_pages, decision_read, decisions, review_feedback
from dokimasia.store import Store
from tests import test_decision_http as http
from tests.test_review_v3_preview import PROFILE
from tests.test_decisions_pg import (ACL, ADDR, DecisionFixture, LOCAL, MB, MID, PARTNER,
    NO_LEARN, ROBIN, ROOT, SECRET, SOCKET, SPAM, db, test_db_name)


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class ContractUpgradePg(DecisionFixture, unittest.TestCase):
    request = http.DecisionHTTP.request
    form = http.DecisionHTTP.form
    submit = http.DecisionHTTP.submit
    add_mail = http.DecisionHTTP.add_mail

    def setUp(self):
        # Back to the predecessor schema for each genuinely staged upgrade.
        from dokimasia import i18n
        super().setUp()
        self.enterContext(i18n.use_language('nl'))
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                    decision_writes=True, retire_legacy=True,
                                    store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def migrate(self):
        self.stage_v2()
        self.install_review_v3()
        self.install_review_v3()

    def test_first_daemon_startup_applies_012_once(self):
        self.stage_v2()
        ident = self.add_mail(MB, uid=2, mid='<TEST-startup@example.test>')
        self.seed_v2(ident, SPAM, 'not_eligible', label='TEST old label')
        snapshot = lambda: self.query('SELECT xmin, to_jsonb(r) FROM decision_review_result r')
        before = snapshot()
        dsn = make_dsn(host=SOCKET, dbname=test_db_name(), user='postgres',
                       options='-c search_path=dokimasia,public')
        def boot(_):
            with closing(Store(dsn)):
                constraints = self.query("SELECT oid FROM pg_constraint WHERE convalidated AND "
                                         "conrelid='decision_review_result'::regclass AND "
                                         "conname='decision_review_result_contract_check'")
                assert constraints is not None and len(constraints) == 1
                return constraints[0][0]
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(len(set(pool.map(boot, range(4)))), 1)
        self.assertEqual(snapshot(), before)
        self.assertIn('<strong>TEST old label</strong>', self.request(f'/decisions/{ident}')[2])

    def stage_v2(self):
        self.install_review(predecessor=True)
        self.addCleanup(self.revert_fixture)

    def revert_fixture(self):
        pass  # 001-baseline.sql permanently installs the v1.0.0 review_v4 contract

    def seed_v2(self, ident, choice, outcome, *, label='TEST'):
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
            try:
                self.record(cur, ident, 'review_v2', choice, outcome, label=label)
                self.finish(cur, ident, choice)
            finally:
                cur.execute('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')

    def history(self, ident, choice, effect, result):
        nonce = f'TEST-history-{ident}'
        self.query('ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim')
        self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
        try:
            if effect:
                self.query('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result)
                              VALUES(%s,%s,%s,%s,%s,now(),now(),now(),%s)''',
                           (nonce, effect, MB, ADDR, f'<TEST-history-{ident}@example.test>', result))
            self.query("UPDATE decision SET status='answered',answered_at=now(),choice=%s,effect_ref=%s WHERE id=%s",
                       (choice, nonce, ident))
        finally:
            self.query('ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim')
            self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        self.query('''INSERT INTO decision_audit(actor,mailbox,decision_id,kind,source_id,source_version,choice,result)
                      SELECT 'TEST-history',mailbox,id,kind,source_id,source_version,choice,%s FROM decision WHERE id=%s''',
                   (result, ident))

    @contextmanager
    def predecessor(self, root):
        # Acceptance runs this inside the network-none test container. Same PG;
        # only the handler interpreter imports the frozen 8ee7fe3 source.
        program = '''
from pathlib import Path
import dokimasia.review_feedback as rf
from unittest.mock import patch
from dokimasia import cards
from tests.test_decision_http import _ProxyFixture
from tests.test_decisions_pg import ACL, SECRET, db
assert Path(rf.__file__).resolve().is_relative_to(Path.cwd())
assert rf.ACTIVE_ANSWER_CONTRACT == 'review_v2'
with patch.object(cards, 'resolve_secret', return_value=SECRET), _ProxyFixture(
    ('127.0.0.1', 0), ensure_schema=False, decision_access=ACL, decision_writes=True,
    retire_legacy=True, store_factory=lambda: db('dokimasia_cards')) as server:
    print(server.server_port, flush=True)
    server.serve_forever()
        '''
        previous = self.server
        with subprocess.Popen([sys.executable, '-c', program], cwd=Path(root).resolve(),
                              stdout=subprocess.PIPE, text=True) as proc:
            try:
                assert proc.stdout is not None
                self.assertTrue(select.select([proc.stdout], [], [], 5)[0], 'predecessor did not start')
                self.server = SimpleNamespace(server_port=int(proc.stdout.readline()))
                yield
            finally:
                self.server = previous
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

    def test_legacy_receipts_immutable_while_open_cases_keep_ids(self):
        cases = [('dismiss','dismiss','dismissed','Laat maar'), ('trust','trust','trusted','Vertrouw afzender'),
                 ('flag_spam','hold','held','Vlag en blokkeer'), ('junk','junk','junked','Naar Junk'),
                 ('flag_unneeded',None,'recorded_without_mailbox_effect','Dit was onterecht')]
        expected = {}
        for uid, (choice, effect, result, label) in enumerate(cases, 2):
            ident = self.add_mail(MB, uid=uid, mid=f'<TEST-history-{uid}@example.test>')
            self.history(ident, choice, effect, result)
            expected[ident] = label
        ident = self.ready()
        self.history(ident, 'verdict_spam', 'verdict_spam', 'verdict_spam')
        expected[ident] = 'Dit is spam'
        actionable = self.add_mail(MB, uid=20, mid='<TEST-open-ready@example.test>')
        waiting = self.add_mail(MB, uid=21, mid='<TEST-open-waiting@example.test>')
        self.query("UPDATE mail SET decision_evidence='{}' WHERE uid=21")
        snapshot = lambda: self.query('''SELECT (SELECT jsonb_agg(to_jsonb(d) ORDER BY id) FROM decision d),
                  (SELECT jsonb_agg(to_jsonb(a) ORDER BY nonce) FROM card_action a),
                  (SELECT jsonb_agg(to_jsonb(a) ORDER BY id) FROM decision_audit a)''')
        before = snapshot()
        self.migrate()
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
        for ident, label in expected.items():
            with self.subTest(ident=ident):
                code, _, html = self.request(f'/decisions/{ident}')
                self.assertEqual(code, 200)
                self.assertIn(f'<strong>{label}</strong>', html)
                self.assertNotIn('data-choice=', html)
                self.assertEqual(self.request(f'/decisions/{ident}', PARTNER)[0], 404)
        self.assertIn('AI-onderzoek niet beschikbaar', self.request(f'/decisions/{waiting}')[2])
        self.assertNotIn('data-choice=', self.request(f'/decisions/{waiting}')[2])
        self.assertNotIn(f'/decisions/{waiting}?from=pending', self.request('/')[2])
        self.assertIn(f'/decisions/{actionable}?from=pending', self.request('/')[2])
        form, cookie, _ = self.form(actionable, NO_LEARN)
        legacy_form = {k: v for k, v in form.items() if k != 'review_basis'}
        self.assertEqual(self.submit(actionable, dict(legacy_form, action='dismiss'), cookie)[0], 400)
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.submit(actionable, form, cookie)[1]['Location'], f'/decisions/{actionable}')
        self.assertEqual(self.query('SELECT decision_id,answer_contract,choice FROM decision_review_result'),
                         [(actionable, 'review_v4', NO_LEARN)])

    def test_v2_receipts_survive_012_and_old_forms_cannot_write(self):
        cases = [('review_valid_no_learn', 'no_learning', 'Dit is een geldige mail, leer niets'),
                 ('review_valid_learn', 'learned', 'Dit is een geldige mail, leer hiervan'),
                 (SPAM, 'not_eligible', 'Dit is spam'), (SPAM, 'learned', 'Dit is spam')]
        ids = [self.add_mail(MB, uid=n, mid=f'<TEST-v2-{n}@example.test>') for n in range(2, 6)]
        pending = self.add_mail(MB, uid=6, mid='<TEST-v2-open@example.test>')
        self.stage_v2()
        for ident, (choice, outcome, label) in zip(ids, cases):
            self.seed_v2(ident, choice, outcome, label=label)
        before_html = [self.request(f'/decisions/{ident}')[2] for ident in ids]
        for html, (_, outcome, label) in zip(before_html, cases):
            self.assertIn(f'<strong>{label}</strong>', html)
            self.assertIn(f'TEST stored v2 {outcome}', html)

        path = f'/decisions/{pending}'
        self.assertNotIn('<form', self.request(path + '?confirm=review_spam')[2])
        with closing(db('dokimasia_cards')) as conn:
            original = decision_read.detail(conn, ACL, ROBIN, pending)
        assert original is not None
        old_effect = dict(label='Dit is spam', outcome='not_eligible',
                          reason='Er is geen volledig, vergelijkbaar patroon vastgelegd.',
                          text='Spam-oordeel opslaan. Geen patroon onthouden: '
                               'Er is geen volledig, vergelijkbaar patroon vastgelegd. ' + review_feedback.NO_MAIL_EFFECT)
        csrf = decision_csrf.issue(SECRET, ROBIN)
        cookie = decision_csrf.cookie_header(csrf).split(';', 1)[0]
        v2 = dict(action=SPAM, version='1', csrf=csrf, review_basis=review_feedback.basis(
            SECRET, {**original, 'answer_contract': 'review_v2', 'choices': {SPAM: old_effect}}, SPAM))
        predecessor = os.environ.get('DOKIMASIA_TEST_REVIEW_V2_SOURCE')
        if predecessor:
            with self.predecessor(predecessor):
                minted, cookie, _ = self.form(pending, SPAM)
                self.assertEqual(minted['review_basis'], v2['review_basis'])
                v2 = minted
        snapshot = lambda: {table: self.query(f'SELECT to_jsonb(t) FROM {table} t ORDER BY to_jsonb(t)::text')
                            for table in ('decision', 'decision_review_result', 'card_action', 'decision_audit')}
        before = snapshot()
        self.assertEqual(self.submit(pending, v2, cookie)[1]['Location'], path + '?unavailable')
        for _ in range(2):
            self.install_review_v3()
            self.assertEqual(snapshot(), before)
            self.assertEqual([self.request(f'/decisions/{ident}')[2] for ident in ids], before_html)
        if predecessor:
            with self.predecessor(predecessor):
                self.assertEqual(self.submit(pending, v2, cookie)[0], 500)
                for ident, (_, _, label) in zip(ids, cases):
                    self.assertIn(f'<strong>{label}</strong>', self.request(f'/decisions/{ident}')[2])
        self.assertEqual(self.submit(pending, v2, cookie)[1]['Location'], path + '?unavailable')
        for action in ('review_valid_no_learn', 'review_valid_learn'):
            status, _, html = self.submit(pending, dict(v2, action=action), cookie)
            self.assertEqual(status, 400)
            self.assertIn(f'href="{path}"', html)
        self.assertEqual(snapshot(), before)
        current, cookie, _ = self.form(pending, 'review_valid')
        self.assertEqual(current['version'], v2['version'])
        self.assertEqual(self.submit(pending, current, cookie)[1]['Location'], path)
        self.assertEqual(self.query('SELECT answer_contract,choice FROM decision_review_result WHERE decision_id=%s',
                                    (pending,)), [('review_v4', 'review_valid')])
        # Receipt lookup/label must not fall back to today's preview when the source vanishes.
        self.query('UPDATE mail SET message_id=NULL WHERE uid=2')
        self.assertIn('<strong>Dit is een geldige mail, leer niets</strong>', self.request(f'/decisions/{ids[0]}')[2])
        with closing(db('dokimasia_cards')) as conn:
            d = decision_read.detail(conn, ACL, ROBIN, ids[0])
        assert d is not None
        d['review_receipt']['answer_contract'] = 'future_unknown'
        unknown = decision_pages.detail(d, may_answer=True)
        self.assertIn('Onbekend antwoordcontract', unknown)
        self.assertNotIn('Oordeel opgeslagen', unknown)
        self.assertNotIn('data-choice=', unknown)

    def test_stored_contract_receipts_without_rejudging(self):
        """Synthetic pre-011 (bd76a4f) and pre-012 (8ee7fe3) stored states, not replayed clicks."""
        from dokimasia import card_intents
        from tests.test_flag_answer_effects import FixtureMailbox

        stamp = '2026-01-03 10:00:00+00'
        variants = (
            ('flag_spam','junk','junked','Naar Junk','Verplaatst naar Junk en afzender geblokkeerd.'),
            ('flag_spam','hold','held','Vlag en blokkeer','De vlag is gezet.'),
            ('junk','junk','junked','Naar Junk','Verplaatst naar Junk en afzender geblokkeerd.'),
            ('flag_real','trust','trusted','Dit is echt','Een beschermd menselijk label blijft staan.'),
            ('flag_unneeded',None,'recorded_without_mailbox_effect','Dit was onterecht','Er is geen mailboxactie uitgevoerd'),
        )
        expected = {}
        blocked = 'legacy-blocked@example.test'
        for uid,(choice, action, result, label, explanation) in enumerate(variants, 30):
            mid = f'<TEST-frozen-{uid}@example.test>'
            mailbox = 'robin@example.com' if choice=='flag_real' else MB
            sender = blocked if action in ('hold','junk') else ADDR
            self.query('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,decision_evidence)
                           VALUES(%s,17,%s,%s,%s,1,'classified',%s)''',(mailbox,uid,sender,mid,LOCAL))
            ident = self.mail(uid=uid,mailbox=mailbox,addr=sender,mid=mid)
            nonce = f'TEST-snapshot-{uid}'
            self.query('ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim')
            self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
            try:
                if action:
                    self.query('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,uidvalidity,uid,source_folder,
                        minted_at,used_at,applied_at,result) VALUES(%s,%s,%s,%s,%s,17,%s,'INBOX',%s,%s,%s,%s)''',
                               (nonce,action,mailbox,sender,mid,uid,stamp,stamp,stamp,result))
                self.query("UPDATE decision SET status='answered',choice=%s,effect_ref=%s,answered_at=%s WHERE id=%s",
                           (choice,nonce,stamp,ident))
            finally:
                self.query('ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim')
                self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
            self.query('''INSERT INTO decision_audit(actor,mailbox,decision_id,kind,source_id,source_version,choice,result)
                           SELECT 'TEST-snapshot',mailbox,id,kind,source_id,source_version,choice,%s FROM decision WHERE id=%s''',
                       ('spam_hold_queued_and_sender_blocked' if action=='hold' else result,ident))
            expected[ident] = (label,explanation)
        for mailbox,sender,kind in ((MB,blocked,'geblokkeerd'),('robin@example.com',ADDR,'vertrouwd')):
            self.query('''INSERT INTO contact(mailbox,addr,dom,kind,kind_source,approved_by,first_seen,last_seen)
                           VALUES(%s,%s,'example.test',%s,'human','card',%s,%s)''',(mailbox,sender,kind,stamp,stamp))
        v2_cases = ((SPAM,'not_eligible','Dit is spam'),(SPAM,'learned','Dit is spam'),
                    ('review_valid_learn','learned','Dit is een geldige mail, leer hiervan'),
                    ('review_valid_no_learn','no_learning','Dit is een geldige mail, leer niets'))
        v2_ids = [self.add_mail(MB,uid=uid,mid=f'<TEST-v2-frozen-{uid}@example.test>') for uid in range(40,44)]
        fresh = self.add_mail(MB,uid=44,mid='<TEST-fresh@example.test>')
        self.stage_v2()
        for ident,(choice,outcome,label) in zip(v2_ids,v2_cases):
            self.seed_v2(ident,choice,outcome,label=label)
            expected[ident] = (label, f'TEST stored v2 {outcome}')

        def snapshot():
            return {t:self.query(f'SELECT to_jsonb(r) FROM {t} r ORDER BY 1') for t in (
                'decision','decision_review_result','card_action','mail','contact','decision_audit',
                'research_ready','alerts','decision_notice_member','decision_notice_batch')}

        def receipts():
            saved = {}
            for ident,(label,text) in expected.items():
                status,_,html = self.request(f'/decisions/{ident}')
                self.assertEqual(status,200)
                outcome = re.search(r'<section class="panel outcome">(.*?)</section>',html,re.S)[1]
                self.assertIn(f'<strong>{label}</strong>',outcome)
                self.assertIn(text,outcome)
                self.assertNotIn('data-choice=',html)
                self.assertEqual(self.request(f'/decisions/{ident}',PARTNER)[0],404)
                saved[ident] = outcome
            return saved

        before, html = snapshot(), receipts()
        for _ in range(2):
            self.install_review_v3()
            self.assertEqual(snapshot(),before)
            self.assertEqual(receipts(),html)
        with closing(db()) as conn:
            conn.autocommit = True
            for mailbox in ('robin@example.com', MB):
                box = FixtureMailbox()
                self.assertEqual(card_intents.apply_pending(conn,box,mailbox=mailbox)['pending'],0)
                self.assertEqual(box.calls,[])
        form,cookie,_ = self.form(fresh,NO_LEARN)
        for ident in (fresh,v2_ids[0]):
            self.assertEqual(self.submit(ident,dict(form,action='review_valid_learn'),cookie)[0],400)
        self.assertEqual(snapshot(),before)
        with closing(db()) as conn, closing(Store(conn.dsn)) as store:
            store.mailbox = MB
            later = '<TEST-later-matching@example.test>'
            rule = store.review_feedback_get(ADDR,PROFILE,later)
            self.assertEqual(review_feedback.relation_to(rule,PROFILE),('review_valid_learn',[]))
            self.assertIsNone(store.review_feedback_get('wrong@example.test',PROFILE,later))
            self.assertIsNone(review_feedback.relation_to(rule,dict(PROFILE,veto=True))[0])
            store.mailbox = 'robin@example.com'
            self.assertIsNone(store.review_feedback_get(ADDR,PROFILE,later))
            store.mailbox = MB
            self.assertEqual(self.submit(fresh,form,cookie)[0],303)
            self.assertEqual(store.review_feedback_get(ADDR,PROFILE,later),rule)
        self.assertEqual(receipts(),html)

    def test_revised_local_report_invalidates_confirmation(self):
        ident = self.add_mail(MB, uid=2, mid='<TEST-revised@example.test>')
        self.migrate()
        old, cookie, _ = self.form(ident, 'review_valid')
        self.query('UPDATE mail SET decision_evidence=%s WHERE uid=2', (LOCAL.replace('locally observed', 'updated'),))
        self.assertEqual(self.submit(ident, old, cookie)[1]['Location'], f'/decisions/{ident}?unavailable')
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        fresh, cookie, body = self.form(ident, 'review_valid')
        self.assertIn('TEST updated', body)
        self.assertNotEqual(fresh['review_basis'], old['review_basis'])
        self.assertEqual(self.submit(ident, fresh, cookie)[0], 303)

    def test_ambiguous_legacy_research_cannot_offer_a_second_answer(self):
        mail = self.mail()
        self.query('UPDATE mail SET decision_evidence=%s WHERE uid=1', (LOCAL,))
        self.query('UPDATE escalations SET message_id=%s WHERE id=1', (MID,))
        related = self.ready()
        self.migrate()
        status, _, html = self.request(f'/decisions/{related}')
        self.assertEqual(status, 200)
        self.assertIn('niet eenduidig', html)
        self.assertNotIn('data-choice=', html)
        inbox = self.request('/')[2]
        self.assertIn(f'/decisions/{mail}?from=pending', inbox)
        self.assertNotIn(f'/decisions/{related}?from=pending', inbox)
        form, cookie, _ = self.form(mail, NO_LEARN)
        self.assertIn('?unavailable', self.submit(related, form, cookie)[1]['Location'])
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])

    @staticmethod
    def record(cur, ident, contract, choice, outcome, *, label='TEST', fields=None):
        nonce = f'TEST-effect-{ident}'
        cur.execute('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result)
                       VALUES (%s,%s,%s,%s,'<TEST@example.test>',now(),now(),now(),'review_saved')''',
                    (nonce, choice, MB, ADDR))
        if fields is None:
            fields = (ADDR, 1, PROFILE['pattern_key'], Json(review_feedback._comparison(PROFILE))) if outcome == 'learned' else (None,)*4
        cur.execute('''INSERT INTO decision_review_result(decision_id,mailbox,answer_contract,choice,effect_ref,
                        outcome,reason,label,effect_text,sender,profile_v,pattern_key,comparison)
                       VALUES (%s,%s,%s,%s,%s,%s,'',%s,%s,%s,%s,%s,%s)''',
                    (ident, MB, contract, choice, nonce, outcome, label, f'TEST stored v2 {outcome}', *fields))

    @staticmethod
    def finish(cur, ident, choice):
        cur.execute("UPDATE decision SET status='answered',answered_at=now(),choice=%s,effect_ref=%s WHERE id=%s",
                    (choice, f'TEST-effect-{ident}', ident))
        cur.execute('''INSERT INTO decision_audit(actor,mailbox,decision_id,kind,source_id,source_version,choice,result)
            SELECT 'TEST-v2',d.mailbox,d.id,d.kind,d.source_id,d.source_version,d.choice,r.outcome
            FROM decision d JOIN decision_review_result r ON r.decision_id=d.id WHERE d.id=%s''', (ident,))

    def test_db_rejects_forbidden_tuples_and_incomplete_patterns(self):
        ident = self.add_mail(MB, uid=2, mid='<TEST-unknown@example.test>')
        self.migrate()
        allowed = {'review_v2': {(SPAM, 'learned'), (SPAM, 'not_eligible'),
                                 ('review_valid_no_learn', 'no_learning'), ('review_valid_learn', 'learned')},
                   'review_v3': {(SPAM, 'learned'), (SPAM, 'not_eligible'), ('review_valid', 'learned'),
                                 ('review_valid', 'not_eligible'), (NO_LEARN, 'no_learning')}}
        for contract in (*allowed, 'future_unknown'):
            for choice in (SPAM, 'review_valid', NO_LEARN, 'review_valid_no_learn', 'review_valid_learn', 'future_choice'):
                for outcome in ('learned', 'not_eligible', 'no_learning', 'future_outcome'):
                    if (choice, outcome) in allowed.get(contract, ()):
                        continue
                    with self.subTest(contract=contract, choice=choice, outcome=outcome):
                        with closing(db('dokimasia_cards')) as conn, self.assertRaises(CheckViolation), conn, conn.cursor() as cur:
                            self.record(cur, ident, contract, choice, outcome)
        comparison = review_feedback._comparison(PROFILE)
        complete = (ADDR, 1, PROFILE['pattern_key'], Json(comparison))
        for fields in [complete[:i] + (None,) + complete[i+1:] for i in range(4)] + [
            (ADDR, 0, complete[2], complete[3]),
            *(complete[:3] + (Json(dict(comparison, veto=veto)),) for veto in (True, None, 'false')),
            complete[:3] + (Json({k: v for k,v in comparison.items() if k != 'veto'}),),
        ]:
            with closing(db('dokimasia_cards')) as conn, self.assertRaises(CheckViolation), conn, conn.cursor() as cur:
                self.record(cur, ident, 'review_v3', SPAM, 'learned', fields=fields)
        with closing(db('dokimasia_cards')) as conn, self.assertRaises(CheckViolation), conn, conn.cursor() as cur:
            self.record(cur, ident, 'review_v3', SPAM, 'not_eligible', fields=complete)
        for record in (None, 'review_v2', 'review_v3'):
            with closing(db('dokimasia_cards')) as conn, self.assertRaises(CheckViolation), conn, conn.cursor() as cur:
                if record:
                    self.record(cur, ident, record, SPAM, 'learned')
                    if record == 'review_v3':
                        cur.execute("UPDATE card_action SET applied_at=NULL WHERE nonce=%s", (f'TEST-effect-{ident}',))
                self.finish(cur, ident, SPAM)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])

    def test_late_advice_races_a_double_post_without_second_answer(self):
        parent = self.add_mail(MB, uid=2, mid='<TEST-advice-race@example.test>')
        self.migrate()
        ((case,),) = self.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,
                from_addr,status,auto_decision_id) SELECT extract(epoch FROM now())-7200,mailbox,uidvalidity,
                uid,message_id,from_addr,'queued',%s FROM mail WHERE uid=2 AND mailbox=%s RETURNING id''', (parent, MB))
        form, cookie, fallback = self.form(parent, NO_LEARN)
        self.assertIn('Verdieping niet beschikbaar', fallback)
        gate = threading.Barrier(3)

        def post():
            gate.wait(5)
            return self.submit(parent, form, cookie)[0]

        def publish():
            gate.wait(5)
            with closing(db('dokimasia_research_ready')) as conn:
                return decisions.publish_research(conn, mailbox=MB, case=case, version=1,
                    report={'summary': 'TEST laat advies', 'findings': ['TEST opgeslagen bewijs']})

        with ThreadPoolExecutor(3) as pool:
            a, b, published = [pool.submit(f) for f in (post, post, publish)]
            self.assertEqual((a.result(12), b.result(12)), (303, 303))
            advice = published.result(12)
        self.assertEqual(self.request(f'/decisions/{advice}')[1]['Location'], f'/decisions/{parent}')
        answers = self.query('SELECT decision_id FROM decision_review_result')
        self.assertIn(answers, ([], [(parent,)]))
        if not answers:
            fresh, cookie, confirmation = self.form(parent, NO_LEARN)
            self.assertIn('TEST laat advies', confirmation)
            self.assertEqual(self.submit(parent, fresh, cookie)[0], 303)
        self.assertEqual(self.query('SELECT decision_id FROM decision_review_result'), [(parent,)])
        self.assertEqual(self.query('SELECT action,result FROM card_action'), [(NO_LEARN, 'review_saved')])
        self.assertEqual(self.query('SELECT status,choice FROM decision ORDER BY id'), [('answered', NO_LEARN), ('withdrawn', None)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
