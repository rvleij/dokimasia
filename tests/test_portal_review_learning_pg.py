"""Synthetic MIME -> real Store -> real restricted HTTP POST -> different Message-ID.

No live PostgreSQL, providers, IMAP or notification transport is configured.
"""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, nullcontext
from dataclasses import replace
from email import policy
from email.parser import BytesParser
import json
import os
import re
import threading
import unittest
from unittest.mock import patch

from psycopg2.extras import Json, RealDictCursor

from dokimasia import cards, decisions, flag_investigation, review_feedback, virustotal
from dokimasia.store import Store
from tests import test_decision_http as http
from tests.test_decisions_pg import ACL, PARTNER, ROBIN, ROOT, SECRET, SOCKET, db
from tests.test_shape_risk import FrozenBaseline, config, message, model, run

BOX = 'robin@example.com'
CHOICES = ('review_spam', 'review_valid', 'review_self')


class ReviewPgFixture(http.DecisionFixture, unittest.TestCase):
    request = http.DecisionHTTP.request
    submit = http.DecisionHTTP.submit

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            # This fixture specifically tests the archived review_v3 non-P2 learning contract
            # (and v2 -> v3 rule replacement) against the squashed v1.0.0 baseline schema.
            cur.execute('''CREATE OR REPLACE FUNCTION dokimasia.require_review_result() RETURNS trigger
                LANGUAGE plpgsql SECURITY DEFINER SET search_path TO 'pg_catalog', 'pg_temp' AS $$
                BEGIN
                    IF NOT EXISTS (
                        SELECT FROM dokimasia.decision_review_result r JOIN dokimasia.card_action c ON c.nonce=r.effect_ref
                        WHERE (r.decision_id,r.mailbox,r.choice,r.effect_ref)=(OLD.id,OLD.mailbox,NEW.choice,NEW.effect_ref)
                          AND r.answer_contract='review_v3' AND c.mailbox=OLD.mailbox AND c.action=NEW.choice
                          AND c.used_at IS NOT NULL AND c.applied_at IS NOT NULL AND c.result='review_saved'
                    ) THEN RAISE check_violation USING MESSAGE='required bound v3 decision receipt missing'; END IF;
                    RETURN NEW;
                END $$''')


    def setUp(self):
        # This fixture covers archived review contracts and the unmodified non-P2 lane.
        from dokimasia import i18n
        self.enterContext(i18n.use_language('nl'))
        self.enterContext(patch('dokimasia.baseline.RELATION_PILOT', 'other-pilot@example.test'))
        self.query('''TRUNCATE decision_review_result,decision_audit,decision,research_ready,alerts,mail,
                      card_action,contact,meta,escalations,ledger_reputation,ledger_novelty_ok,flag_deepening
                      RESTART IDENTITY CASCADE''')
        self.enterContext(patch.object(decisions, 'manual_installed', return_value=False))
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.enterContext(patch.object(virustotal, 'lookup', return_value=[]))
        self.enterContext(patch.object(flag_investigation, 'dns_address', return_value=False))
        with closing(db()) as conn:
            self.store = Store(conn.dsn)
        self.addCleanup(self.store.close)
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
            decision_writes=True, retire_legacy=True, store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)
        cfg = config(BOX)
        self.cfg = replace(cfg, escalation=replace(cfg.escalation, enabled=False))
        self.baseline = FrozenBaseline(dict(in_n=3, out_n=0, kind='nieuwsbrief',
            dev_kinds=['nieuwe_vorm'], shapes_top=[('nieuwsbrief/marketing|a0l0|txt|in', 2)]))

    def incoming(self, uid, *, sender='newsletter@example.org', path='/story', relation=True, edit=None,
                 verdict=None, mailbox=BOX, mode=None):
        raw = message(uid, f'Read https://example.org{path}', sender=sender)
        if edit:
            msg = BytesParser(policy=policy.default).parsebytes(raw)
            edit(msg)
            raw = msg.as_bytes()
        cfg = self.cfg if mailbox == BOX else config(mailbox)
        if mode:
            cfg = replace(cfg, actions=replace(cfg.actions, mode=mode))
        out = run(self.store, cfg, raw, uid=uid, baseline=self.baseline if relation else None,
                  verdict=verdict or model())
        ev, = self.query('SELECT decision_evidence FROM mail WHERE mailbox=%s AND uid=%s', (mailbox, uid))[0]
        return out, json.loads(ev)

    def form(self, ident, action):
        status, headers, body = self.request(f'/decisions/{ident}?confirm={action}')
        self.assertEqual(status, 200)
        data = dict(re.findall(r'type="hidden" name="(\w+)" value="([^"]+)"', body), action=action)
        self.assertEqual(set(data), {'version','csrf','action','review_basis'})
        return data, headers['Set-Cookie'].split(';',1)[0], body

    def source(self, kind):
        if kind == 'mail':
            # External destination carries ordinary review rather than the benign blue fallback.
            self.incoming(1, path='/story', relation=True, edit=lambda m: m.set_content('Read https://example.net/story'))
            return self.query("SELECT id FROM decision WHERE kind='mail'")[0][0], 'external'
        def signed_list(msg):
            msg.replace_header('Authentication-Results', 'mail.example.com; dmarc=pass; dkim=pass header.d=example.org header.b=ABCDeFgh; spf=pass')
            msg['DKIM-Signature'] = 'v=1; d=example.org; s=test; h=from:list-id:subject; b=ABCDeFgh1234567890=='
        _, ev = self.incoming(1, edit=signed_list)
        self.assertTrue(ev['review_profile']['isolated'])
        self.assertEqual(self.query("SELECT id FROM decision WHERE kind='mail'"), [])
        case, = self.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,status)
                           SELECT 1,mailbox,uidvalidity,uid,message_id,from_addr,'queued' FROM mail
                           WHERE mailbox=%s AND uid=1 RETURNING id''', (BOX,))[0]
        with closing(db('dokimasia_research_ready')) as conn:
            ident = decisions.publish_research(conn, mailbox=BOX, case=case, version=1,
                report={'summary': 'TEST lokaal dossier', 'findings': ['Geen externe controle']})
        return ident, 'own'

    def following(self, uid, location, **kwargs):
        if location == 'external' and 'edit' not in kwargs:
            kwargs['edit'] = lambda m: m.set_content('Read https://example.net/story')
        return self.incoming(uid, **kwargs)

    def accept(self, ident, action):
        status, _, page = self.request(f'/decisions/{ident}')
        self.assertEqual(status, 200)
        self.assertLess(page.index('class="panel hero'), page.index('data-choice'))
        self.assertLess(page.index('data-choice'), page.index('Volledig onderzoek &amp; technische details'))
        self.assertEqual(re.findall('data-choice="([^"]+)"',page), list(CHOICES))
        form, cookie, _ = self.form(ident, action)
        code, _, _ = self.submit(ident, form, cookie)
        self.assertEqual(code, 303)
        status, _, receipt = self.request(f'/decisions/{ident}')
        self.assertEqual(status, 200)
        self.assertIn('Keuze opgeslagen' if action == 'review_self' else 'Oordeel opgeslagen', receipt)
        self.assertEqual(self.request(f'/decisions/{ident}', PARTNER)[0], 404)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result WHERE decision_id=%s', (ident,)), [(1,)])
        return form, cookie


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class ReviewPg(ReviewPgFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review_v3()

    def compare(self, kind, choice):
        ident, loc = self.source(kind)
        control, ctrl = self.following(2, loc, relation=choice != 'review_spam')
        # The human POST has no IMAP route, intents, sender edits or research verdict.
        snapshot = self.query('SELECT (SELECT count(*) FROM contact), (SELECT count(*) FROM ledger_reputation), '
             '(SELECT count(*) FROM ledger_novelty_ok), (SELECT count(*) FROM alerts), '
             '(SELECT count(*) FROM escalations WHERE tier3_verdict IS NOT NULL)')
        self.accept(ident, choice)
        self.assertEqual(self.query('SELECT (SELECT count(*) FROM contact), (SELECT count(*) FROM ledger_reputation), '
             '(SELECT count(*) FROM ledger_novelty_ok), (SELECT count(*) FROM alerts), '
             '(SELECT count(*) FROM escalations WHERE tier3_verdict IS NOT NULL)'), snapshot)
        self.assertEqual(self.query("SELECT count(*) FROM card_action WHERE action IN ('junk','hold','trust') OR (action<>'unflag_restore' AND result='wacht')"), [(0,)])
        if kind == 'mail' and choice == 'review_valid':
            self.assertEqual(self.query("SELECT count(*) FROM card_action WHERE action='unflag_restore' AND result='wacht'"), [(1,)])
        with (patch.object(Store, 'review_feedback_get', return_value=None)
              if os.environ.get('DOKIMASIA_REVIEW_NEGATIVE_CONTROL') else nullcontext()):
            got, ev = self.following(3, loc, relation=choice != 'review_spam')
        if choice == 'review_spam':
            self.assertEqual(control['action'], 'none')
            self.assertEqual(got['action'], 'flag_and_move')
            self.assertEqual(ev['review_feedback']['effect'], 'learned_spam')
            self.assertIn(('COPY','AI Quarantine','<shape-3@example.org>'), got['imap'])
            self.assertEqual(ev['result']['folder'], 'AI Quarantine')
        elif choice == 'review_valid':
            self.assertEqual(control['action'], 'flag_only')
            self.assertEqual(got['action'], 'none')
            self.assertFalse(any(c[0] in {'FLAG','REMOVE_FLAG','COPY','GUARDED_EXPUNGE'} for c in got['imap']))
            self.assertEqual(ev['review_feedback']['effect'], 'omit_nieuwe_vorm')
        else:
            self.assertEqual((got['action'], ev['floor'], ev['effective_level']), (control['action'], ctrl['floor'], ctrl['effective_level']))
            self.assertNotIn('review_feedback', ev)
            self.assertEqual(self.query('SELECT sender,profile_v,pattern_key,comparison FROM decision_review_result'), [(None,)*4])

    def test_mail_spam(self): self.compare('mail', 'review_spam')
    def test_mail_self(self): self.compare('mail', 'review_self')
    def test_mail_valid_learn(self): self.compare('mail', 'review_valid')
    def test_research_spam(self): self.compare('research', 'review_spam')
    def test_research_self(self): self.compare('research', 'review_self')
    def test_research_valid_learn(self): self.compare('research', 'review_valid')

    def test_one_new_indicator_at_a_time_keeps_warning(self):
        ident, _ = self.source('research')
        self.accept(ident, 'review_valid')
        cases = (
            ('linkbestemming', lambda m: m.set_content('https://example.org/new'), None),
            ('Reply-To', lambda m: m.__setitem__('Reply-To','other@example.org'), None),
            ('authenticatieverlies', lambda m: m.replace_header('Authentication-Results', 'mail.example.com; dmarc=fail; dkim=pass; spf=pass'), None),
            ('verzoeksignaal', None, model(credentials=True)),
            ('bijlage', lambda m: m.add_attachment(b'TEST', maintype='application', subtype='octet-stream', filename='test.dat'), None),
            ('betaalsignaal', lambda m: m.set_content('https://example.org/story\nNL91ABNA0417164300'), None),
            ('dreigingscode', lambda m: m.__setitem__('X-Spamd-Result', 'default: True [99.0 / 15.0];'), None),
        )
        for uid,(why,edit,verdict) in enumerate(cases,2):
            with self.subTest(why=why):
                out, ev = self.incoming(uid, edit=edit, verdict=verdict)
                self.assertEqual(out['action'], 'flag_only')
                self.assertIn(why, ev.get('review_feedback', {}).get('indicators', []))
                self.assertIn(('FLAG',uid,'\\Flagged'), out['imap'])
                self.assertNotIn('COPY', [op[0] for op in out['imap']])

    def test_protected_contact_invalidates_preview_and_reader(self):
        ident, loc = self.source('mail')
        form,cookie,_ = self.form(ident, 'review_valid')
        self.query('''INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen)
                      VALUES(%s,'newsletter@example.org','example.org','vertrouwd','human',now(),now())''',(BOX,))
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
        _,_,body = self.request(f'/decisions/{ident}')
        self.assertIn('?confirm=review_valid', body)
        self.assertIn('beschermd, handmatig contactlabel', body)
        form,cookie,_ = self.form(ident, 'review_spam')
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT outcome,sender FROM decision_review_result'), [('not_eligible',None)])
        got,ev = self.following(2, loc, relation=False)
        self.assertEqual(got['action'],'none')
        self.assertNotIn('review_feedback',ev)

    def test_db_fails_closed_for_legacy_transition(self):
        from psycopg2.errors import CheckViolation
        ident, _ = self.source('mail')
        with closing(db('dokimasia_cards')) as conn, self.assertRaises(CheckViolation):
            with conn, conn.cursor() as cur:
                cur.execute("UPDATE decision SET status='answered',choice='hold',answered_at=now(),effect_ref='test' WHERE id=%s",(ident,))
        self.assertEqual(self.query('SELECT status,choice FROM decision WHERE id=%s',(ident,)), [('open',None)])

    def test_pending_linked_advice_is_read_only_then_reuses_question(self):
        ident, _ = self.source('mail')
        form,cookie,_ = self.form(ident, 'review_self')
        case, = self.query('''INSERT INTO escalations(created_at,mailbox,uidvalidity,uid,message_id,from_addr,status,auto_decision_id)
                           SELECT extract(epoch FROM now()),mailbox,uidvalidity,uid,message_id,from_addr,'queued',%s
                           FROM mail WHERE mailbox=%s AND uid=1 RETURNING id''', (ident,BOX))[0]
        _,_,body = self.request(f'/decisions/{ident}')
        self.assertIn('AI-onderzoek loopt',body)
        self.assertNotIn('data-choice',body)
        with closing(db('dokimasia_cards')) as conn, conn.cursor() as cur:
            cur.execute('SELECT research_has_review_question(%s,%s)',(BOX,case))
            self.assertEqual(cur.fetchone(),(True,))
        with closing(db('dokimasia_research_ready')) as conn:
            advice = decisions.publish_research(conn, mailbox=BOX, case=case, version=1,
                report={'summary':'TEST verdieping', 'findings':['TEST bevinding']})
        self.assertEqual(self.request(f'/decisions/{advice}')[:2][0],303)
        self.assertEqual(self.request(f'/decisions/{advice}')[1]['Location'],f'/decisions/{ident}')
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
        form,cookie,page = self.form(ident, 'review_self')
        self.assertIn('TEST verdieping',page)
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT status,choice FROM decision ORDER BY id'), [('answered','review_self'),('withdrawn',None)])

    def test_rollback_removes_partial_receipt_and_retry_succeeds(self):
        ident, _ = self.source('mail')
        form,cookie,_ = self.form(ident, 'review_spam')
        with patch.object(decisions, '_audit', side_effect=RuntimeError('TEST rollback after effect')):
            self.assertEqual(self.submit(ident, form, cookie)[0],500)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(0,)])
        self.assertEqual(self.query('SELECT status FROM decision WHERE id=%s',(ident,)), [('open',)])
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT outcome FROM decision_review_result'), [('learned',)])

    def test_stale_version_and_expired_question_cannot_spend(self):
        ident, _ = self.source('mail')
        form,cookie,_ = self.form(ident, 'review_spam')
        self.assertEqual(self.submit(ident, dict(form,version='2'), cookie)[0],303)
        self.query("UPDATE decision SET published_at=now()-interval '2 hours',deadline=now()-interval '1 hour' WHERE id=%s", (ident,))
        self.assertEqual(self.request(f'/decisions/{ident}')[0],410)
        self.assertEqual(self.submit(ident, form, cookie)[0],303)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])

    def test_existing_spam_rule_does_not_override_hard_signal_or_protected_contact(self):
        ident, loc = self.source('mail')
        self.accept(ident, 'review_spam')
        self.query('''INSERT INTO contact(mailbox,addr,dom,kind,kind_source,first_seen,last_seen)
                      VALUES(%s,'newsletter@example.org','example.org','vertrouwd','human',now(),now())''',(BOX,))
        out,_ = self.following(2,loc,relation=False)
        self.assertEqual(out['action'],'none')
        self.query("UPDATE contact SET kind_source='auto' WHERE mailbox=%s", (BOX,))
        def hard(m):
            m.set_content('Read https://example.net/story')
            m.replace_header('Authentication-Results','mail.example.com; dmarc=fail; dkim=pass; spf=pass')
        out,ev = self.following(3,loc,edit=hard)
        self.assertNotIn('COPY',[op[0] for op in out['imap']])
        self.assertNotIn('review_feedback',ev)
        self.assertIn('dmarc=fail (rspamd liet het door)',ev['hits'])

    def test_previously_learned_valid_form_never_borrows_judgment_for_fresh_hard_mail(self):
        from dokimasia.config import BrandsCfg
        ident, location = self.source('research')
        self.cfg = replace(self.cfg, brands=BrandsCfg(('ABN AMRO',), ('abnamro.nl',)))
        def hard(msg):
            msg.replace_header('From','ABN AMRO <newsletter@example.org>')
            msg.set_content('<a href="https://example.net/story">https://abnamro.nl</a>',subtype='html')
            msg.replace_header('Authentication-Results','mail.example.com; dmarc=fail; dkim=fail; spf=fail')
        before, control = self.following(2, location, edit=hard)
        self.assertTrue(control['hard'])
        self.accept(ident,'review_valid')
        self.assertEqual(self.query('SELECT choice,outcome FROM decision_review_result'),[('review_valid','learned')])
        after, fresh = self.following(3, location, edit=hard)
        for key in ('hard','hard_hits','floor','effective_level'):
            self.assertEqual(fresh[key],control[key],key)
        prior = fresh['review_feedback']
        self.assertEqual((prior['decision_id'],prior['effect']),(ident,'new_indicators'))
        self.assertIn('linkbestemming',prior['indicators'])
        self.assertEqual(prior['after']['level'],control['effective_level'])
        self.assertTrue(prior['after']['alert'])
        self.assertEqual((before['action'],after['action']),('flag_only','flag_only'))
        rows = self.query('''SELECT d.id,d.source_id,a.kind FROM decision d JOIN alerts a ON a.id=d.alert_id
                             WHERE d.kind='mail' ORDER BY d.source_id''')
        self.assertEqual([(source,kind) for _,source,kind in rows],[('1:2','high'),('1:3','high')])
        self.assertEqual(len({card for card,_,_ in rows}),2)

    def test_spam_match_is_scoped_and_uses_normal_mailbox_mode(self):
        risky = replace(model(), verdict='suspicious', confidence=.95)
        edit = lambda m: m.set_content('Read https://example.net/story')
        _, initial = self.incoming(1, edit=edit, verdict=risky)
        ((ident,),) = self.query("SELECT id FROM decision WHERE kind='mail'")
        self.assertNotEqual(initial['review_profile']['model'], 'safe')
        self.assertFalse(initial['review_profile']['isolated'])
        self.accept(ident, 'review_spam')
        moved, ev = self.following(2, 'external', relation=False)
        self.assertEqual(ev['review_profile']['model'], 'safe')
        self.assertEqual(ev['review_feedback']['effect'], 'learned_spam')
        self.assertIn(('COPY', 'AI Quarantine', '<shape-2@example.org>'), moved['imap'])
        flagged, ev = self.following(3, 'external', relation=False, mode='flag_only')
        self.assertEqual(ev['review_feedback']['effect'], 'learned_spam')
        self.assertEqual((ev['result']['mode'], ev['result']['flagged'], ev['result']['moved']),
                         ('flag_only', True, False))
        self.assertNotIn('COPY', [op[0] for op in flagged['imap']])

        def ambiguous(msg):
            edit(msg)
            msg['Authentication-Results'] = 'mail.example.com; dmarc=pass; dkim=pass; spf=pass'

        for uid, kwargs in enumerate(({'sender': 'other@example.org'}, {'mailbox': 'child1@example.com'},
                                       {'edit': ambiguous}, {'edit': lambda m: m.set_content('Read https://example.net/new')}), 4):
            with self.subTest(uid=uid):
                out, ev = self.following(uid, 'external', relation=False, **kwargs)
                self.assertNotIn('review_feedback', ev)
                self.assertNotIn('COPY', [op[0] for op in out['imap']])

    def test_ineligible_source_keeps_audited_judgement_but_no_next_mail_effect(self):
        for uid, action, mutation, reason in (
            (1, 'review_spam', dict(veto=True), 'hard_veto'),
            (3, 'review_valid', dict(isolated=False), 'not_isolated'),
            (5, 'review_spam', dict(version=True), 'profile_missing'),
        ):
            sender = f'fixture-{uid}@example.org'
            self.following(uid, 'external', sender=sender)
            ((ident,),) = self.query("SELECT id FROM decision WHERE kind='mail' AND source_id=%s", (f'1:{uid}',))
            stale, cookie, _ = self.form(ident, action)
            self.query('''UPDATE mail SET decision_evidence=jsonb_set(decision_evidence::jsonb,
                         '{review_profile}', (decision_evidence::jsonb->'review_profile') || %s::jsonb)::text
                         WHERE mailbox=%s AND uid=%s''', (Json(mutation), BOX, uid))
            self.assertEqual(self.submit(ident, stale, cookie)[1]['Location'], f'/decisions/{ident}?unavailable')
            self.assertEqual(self.query('SELECT id FROM decision_audit WHERE decision_id=%s', (ident,)), [])
            self.accept(ident, action)
            self.assertEqual(self.query('''SELECT outcome,reason,sender,profile_v,pattern_key,comparison
                                 FROM decision_review_result WHERE decision_id=%s''', (ident,)),
                             [('not_eligible', reason, None, None, None, None)])
            _, ev = self.following(uid+1, 'external', sender=sender, relation=action == 'review_valid')
            self.assertNotIn('review_feedback', ev)

    def test_concurrency_csrf_old_post_and_stale_basis(self):
        ident, _ = self.source('mail')
        form, cookie, _ = self.form(ident, 'review_self')
        self.assertEqual(self.submit(ident, dict(form, action='hold'), cookie)[0], 400)
        self.assertEqual(self.submit(ident, form, '')[0], 403)
        self.assertEqual(self.submit(ident, dict(form, review_basis='f'*64), cookie)[0], 303)
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(0,)])
        with ThreadPoolExecutor(2) as pool:
            self.assertEqual(list(pool.map(lambda _: self.submit(ident, form, cookie)[0], range(2))), [303,303])
        self.assertEqual(self.query('SELECT count(*) FROM decision_review_result'), [(1,)])
        self.assertEqual(self.query("SELECT count(*) FROM decision_audit WHERE choice='review_self'"), [(1,)])
        for path in ('/c/TEST', '/review/TEST', '/t3/TEST'):
            self.assertEqual(self.request(path)[0], 410)
            self.assertEqual(self.request(path, method='POST')[0], 410)


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class ReviewUpgradeLearningPg(ReviewPgFixture):
    def setUp(self):
        # Seed using a Store opened before 012, as a predecessor daemon would.
        # Actual automatic startup migration is tested on persisted v2 rows.
        super().setUp()

    def test_learned_v2_rules_remain_active_and_v3_replaces_both_directions(self):
        old_rules = (
            ('spam@example.org', 'review_spam', 'Dit is spam', 'review_valid', 'learned_spam', 'omit_nieuwe_vorm'),
            ('valid@example.org', 'review_valid_learn', 'Dit is een geldige mail, leer hiervan',
             'review_spam', 'omit_nieuwe_vorm', 'learned_spam'),
        )
        for uid, (sender, choice, label, *_) in enumerate(old_rules, 1):
            _, ev = self.following(uid, 'external', sender=sender)
            p = ev['review_profile']
            ((ident,),) = self.query("SELECT id FROM decision WHERE source_id=%s AND kind='mail'", (f'1:{uid}',))
            nonce = f'TEST-v2-rule-{uid}'
            with closing(db()) as conn, conn, conn.cursor() as cur:
                cur.execute('ALTER TABLE decision DISABLE TRIGGER USER')
                try:
                    cur.execute('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result)
                                   VALUES(%s,%s,%s,%s,%s,now(),now(),now(),'review_saved')''',
                                (nonce, choice, BOX, sender, f'<shape-{uid}@example.org>'))
                    cur.execute('''INSERT INTO decision_review_result(decision_id,mailbox,answer_contract,choice,
                                   effect_ref,outcome,reason,label,effect_text,sender,profile_v,pattern_key,comparison)
                                   VALUES(%s,%s,'review_v2',%s,%s,'learned','',%s,'TEST v2',%s,%s,%s,%s)''',
                                (ident, BOX, choice, nonce, label, sender, p['version'], p['pattern_key'],
                                 Json(review_feedback._comparison(p))))
                    cur.execute("UPDATE decision SET status='answered',choice=%s,answered_at=now(),effect_ref=%s WHERE id=%s",
                                (choice, nonce, ident))
                finally:
                    cur.execute('ALTER TABLE decision ENABLE TRIGGER USER')
        self.install_review_v3()

        def question(uid, sender, *, drop_profile=False):
            # Classifier can already apply an earlier rule, so explicitly publish
            # a fresh operator question if the incoming message didn't raise one.
            self.following(uid, 'external', sender=sender)
            self.query('''UPDATE mail SET decision_evidence=jsonb_set(decision_evidence::jsonb,'{investigation}',
                          '{"completed":true,"summary":"TEST operator report"}'::jsonb)::text
                          WHERE mailbox=%s AND uid=%s''', (BOX, uid))
            if drop_profile:
                self.query("UPDATE mail SET decision_evidence=(decision_evidence::jsonb-'review_profile')::text "
                           "WHERE mailbox=%s AND uid=%s", (BOX, uid))
            with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                return decisions.publish_mail_alert(cur, mailbox=BOX, validity=1, uid=uid, kind='review',
                    text='TEST operator question', addr=sender, mid=f'<shape-{uid}@example.org>', source_folder='INBOX')

        for i, (sender, old_choice, old_label, new_choice, old_effect, new_effect) in enumerate(old_rules):
            with self.subTest(new_choice=new_choice):
                uid = 10 + 10*i
                read = lambda n, effect: self.following(n, 'external', sender=sender, relation=effect == 'omit_nieuwe_vorm')[1]
                self.assertEqual(read(uid, old_effect)['review_feedback']['effect'], old_effect)
                non_learning = question(uid+1, sender, drop_profile=True)
                self.accept(non_learning, 'review_valid' if i == 0 else 'review_self')
                self.assertEqual(read(uid+2, old_effect)['review_feedback']['effect'], old_effect)
                replacing = question(uid+3, sender)
                pending = question(uid+5, sender)
                stale, stale_cookie, _ = self.form(pending, new_choice)
                _, _, confirmation = self.form(replacing, new_choice)
                self.assertIn(f'({old_label})', confirmation)
                self.accept(replacing, new_choice)
                after = read(uid+4, new_effect)
                self.assertEqual(after['review_feedback']['effect'], new_effect)
                self.assertEqual(self.submit(pending, stale, stale_cookie)[1]['Location'], f'/decisions/{pending}?unavailable')
                self.assertEqual(self.query('SELECT id FROM decision_audit WHERE decision_id=%s', (pending,)), [])
                self.assertEqual(self.query("SELECT choice FROM decision_review_result WHERE sender=%s ORDER BY decided_at", (sender,)),
                                 [(old_choice,), (new_choice,)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
