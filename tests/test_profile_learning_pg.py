"""P0 shadow comparison and evidence with a local real restricted HTTP POST."""
from email.message import EmailMessage
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch
import threading
import unittest

from dokimasia import cards, decisions, profile_learning as learning, profile_observation as obs, virustotal
from dokimasia.store import Store, run_schema_startup
from tests import test_decision_http as http
from tests.test_decisions_pg import ACL, SECRET, SOCKET, DecisionFixture, db
from tests.test_profile_observation_pg import BOX, SENT, UV, ProfileFixture, SQL, now
from tests.test_shape_risk import config, message, model, run


@unittest.skipUnless(SOCKET,'requires disposable decision socket')
class LearningPg(ProfileFixture, unittest.TestCase):
    request = http.DecisionHTTP.request
    form = http.DecisionHTTP.form
    submit = http.DecisionHTTP.submit

    def start_portal(self):
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = http._ProxyFixture(('127.0.0.1',0),ensure_schema=False,decision_access=ACL,
            decision_writes=True,retire_legacy=True,store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever,daemon=True)
        thread.start()
        self.addCleanup(thread.join,5)
        self.addCleanup(self.server.shutdown)

    def portal(self, action='review_spam'):
        self.start_portal()
        with closing(db()) as conn, conn, conn.cursor() as cur:
            from psycopg2.extras import RealDictCursor
            s = Store(self.dsn)
            self.addCleanup(s.close)
            cfg = config(BOX)
            s.set_uidvalidity(BOX,UV)
            with patch.object(virustotal,'lookup',return_value=[]):
                run(s,cfg,message(1,'TEST issue'),uid=1,verdict=model())
            self.see(1)
            # Real ordinary ledger row with matching P0 alias; publish a local fixture
            # review report without waiting for a remote research or mail transport.
            cur.execute("""UPDATE mail SET decision_evidence=(decision_evidence::jsonb || %s::jsonb)::text
                           WHERE mailbox=%s AND uid=1""",
                        ('{"investigation":{"id":"TEST-local","version":1,"completed":true,"summary":"TEST local"}}',BOX))
            with conn.cursor(cursor_factory=RealDictCursor) as dcur:
                ident = decisions.publish_mail_alert(dcur,mailbox=BOX,validity=UV,uid=1,kind='review',text='TEST',
                    addr='newsletter@example.org',mid='<shape-1@example.org>',source_folder='INBOX')
        self.assertIsInstance(ident,int)
        if action == 'review_spam':
            from psycopg2.extras import RealDictCursor
            from dokimasia import profile_actions as _pa
            self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
            with closing(db()) as _oc, _oc, _oc.cursor(cursor_factory=RealDictCursor) as _ocur:
                _ocur.execute('''INSERT INTO profile_decision_source(mailbox,observation_id,folder,uidvalidity,uid,snapshot_digest,reason,dossier)
                                 SELECT mailbox,obs.observation_id,'INBOX',%s,1,coalesce(obs.comparison_digest,repeat('a',64)),'ordinary','{"sender_unique":true}'::jsonb
                                 FROM profile_observation obs WHERE mailbox=%s ORDER BY snapshot_id DESC LIMIT 1
                                 ON CONFLICT DO NOTHING RETURNING source_key, snapshot_digest''', (UV, BOX))
                src_row = _ocur.fetchone()
                if src_row:
                    mrow = decisions._mail_source(_ocur, BOX, UV, 1)
                    _ocur.execute('UPDATE decision SET profile_source_key=%s, source_digest=%s WHERE id=%s',
                                  (src_row['source_key'], _pa.source_digest(mrow, src_row['snapshot_digest']), ident))
        data,cookie,_ = self.form(ident,action)
        self.assertEqual(self.submit(ident,data,cookie)[0],303)
        if action == 'review_spam':
            self.query("UPDATE profile_action_outbox SET status='succeeded' WHERE decision_id=%s", (ident,))
            self.query("""INSERT INTO profile_action_receipt(action_id,status,reason,proof)
                          SELECT action_id,'succeeded','TEST_moved',
                                 '{"destination":"Junk","source_state":"absent","target_present":true}'::jsonb
                          FROM profile_action_outbox WHERE decision_id=%s""", (ident,))
        return ident

    def sent(self, num, *, parent='<shape-1@example.org>', to='newsletter@example.org',
             subject='Re: November newsletter', folder='Sent', manual=True, auto=False, namespace=SENT, ref_only=False):
        msg = EmailMessage()
        msg['From'],msg['To'],msg['Subject'] = BOX,to,subject
        if parent:
            msg['References' if ref_only else 'In-Reply-To'] = parent
        if auto:
            msg['Auto-Submitted'] = 'auto-replied'
        msg.set_content('TEST answer')
        raw = msg.as_bytes()
        alias = (folder,42,num)
        receipt = dict(namespace=namespace,id=f'TEST-submit-{num}',alias=alias,at=now(),
                       actor=BOX,mailbox=BOX,manual=manual,copy_digest=obs.digest(raw.hex()))
        self.collector.alias(*alias,reason='sent_provenance_unverified')
        return receipt,raw

    def bind(self, receipt, raw):
        with obs.transaction(self.dsn) as cur:
            return learning.bind_sent(cur,BOX,receipt,raw)

    def project(self):
        with obs.transaction(self.dsn) as cur:
            learning.project_portal(cur,BOX)

    def outcome(self, ident):
        return self.query('SELECT result,reason,evidence_ids,changed_fields,ordinary_action,hypothetical_action '
                          'FROM profile_match_shadow WHERE observation_id=%s ORDER BY snapshot_id DESC LIMIT 1',(ident,))[0]

    def next(self,num,**kwargs):
        self.ingest([self.event(num)])
        return self.see(num,**kwargs)

    def test_real_post_and_bound_sent_conflict_replay_and_rejections(self):
        self.ingest([self.event(1)])
        decision = self.portal()
        for _ in range(2):
            self.project()
        self.assertEqual(self.query('SELECT source_contract,source_ref,verdict,support FROM profile_evidence'),
                         [('review_v4',str(decision),'spam','explicit')])
        one = self.next(2)
        self.assertEqual(self.outcome(one),('would_flag_spam','explicit_spam',[1],[],'none','flag_only'))
        # Sent independently references the original delivery, not a subject or a label.
        sent,raw = self.sent(1)
        for _ in range(2):
            self.assertEqual(self.bind(sent,raw),'sent_reply')
        for i,kw in enumerate((dict(folder='Drafts'),dict(subject='Fwd: TEST'),dict(auto=True),dict(manual=False),
                                dict(to='other@example.org'),dict(ref_only=True),dict(namespace='unqualified')),start=2):
            self.assertNotEqual(self.bind(*self.sent(i,**kw)),'sent_reply')
        self.assertEqual(self.query('SELECT count(*) FROM profile_evidence'),[(2,)])
        self.assertEqual(self.query('SELECT count(DISTINCT observation_id),count(DISTINCT source_at) FROM profile_evidence'),[(1,2)])
        conflict = self.next(3)
        result = self.outcome(conflict)
        self.assertEqual(result[:2],('veto','conflicting_evidence'))
        self.assertEqual(len(result[2]),2)
        veto = self.next(4,sig={'covered':['TEST hard evidence']})
        self.assertEqual(self.outcome(veto)[:2],('veto','hard_or_covered_signal'))
        # An additional confirmed arrival, which ordinary intake treated as a duplicate.
        self.ingest([self.event(24)])
        duplicate = self.collector.alias('INBOX',UV,24)
        self.collector.note(duplicate,'duplicate_unbound',mid=obs.mid_digest('<shape-1@example.org>'))
        self.assertEqual(self.bind(*self.sent(30)),'sent_parent_unbound_or_ambiguous')

    def test_sent_weak_delta_exact_forms_and_as_of(self):
        a = self.next(1)
        b = self.next(2,body='TEST https://example.org/story')
        self.assertEqual(self.outcome(a)[:2],('no_match','no_eligible_reference'))
        self.assertEqual(self.bind(*self.sent(1)),'sent_reply')
        self.assertEqual(self.bind(*self.sent(2,parent='<shape-2@example.org>')),'sent_reply')
        c = self.next(3,isolated=True)
        d = self.next(4,body='TEST https://example.org/story',isolated=True)
        self.assertEqual(self.outcome(c)[1],'positive_reference_no_effect')
        self.assertEqual(self.outcome(d)[1],'positive_reference_no_effect')
        self.assertNotEqual(self.outcome(c)[2],self.outcome(d)[2])
        e = self.next(5,body='TEST https://example.org/new')
        self.assertEqual(self.outcome(e)[:2],('different_from_confirmed','observed_shape_delta'))
        self.assertIn('links',self.outcome(e)[3])
        f = self.next(6,sender='other@example.org')
        self.assertEqual(self.outcome(f)[:2],('no_match','no_eligible_reference'))
        g = self.next(7,stamp=False)
        self.assertEqual(self.outcome(g)[:2],('veto','auth_unproven'))
        model_shift = self.next(10, verdict=replace(model(), verdict='review'))
        self.assertEqual(self.outcome(model_shift)[:2],('no_match','no_eligible_reference'))
        self.query("INSERT INTO profile_evidence_stop(mailbox,evidence_id,effective_at,actor_digest,reason) "
                   "SELECT mailbox,evidence_id,clock_timestamp(),'TEST','fixture_ended' FROM profile_evidence ORDER BY evidence_id LIMIT 1")
        h = self.next(8,protected=True)
        self.assertEqual(self.outcome(h)[:2],('veto','protected_contact'))
        i = self.next(9)
        self.assertEqual(self.outcome(i)[:2],('veto','evidence_or_shape_ended'))
        self.assertEqual(self.outcome(a)[:2],('no_match','no_eligible_reference'))

    def test_real_no_learning_receipt_unchanged_by_repeat_migration(self):
        self.ingest([self.event(1)])
        ident = self.portal('review_self')
        before = self.query('SELECT d::text,r::text FROM decision d JOIN decision_review_result r ON r.decision_id=d.id WHERE d.id=%s',(ident,))
        before_receipt = self.request(f'/decisions/{ident}')[2]
        for _ in range(2):
            run_schema_startup(self.admin,lambda cur: cur.execute(SQL))
            self.project()
        after = self.query('SELECT d::text,r::text FROM decision d JOIN decision_review_result r ON r.decision_id=d.id WHERE d.id=%s',(ident,))
        self.assertEqual(before,after)
        self.assertEqual(before_receipt,self.request(f'/decisions/{ident}')[2])
        self.assertEqual(self.query('SELECT verdict,support FROM profile_evidence'),[('none','no_learning')])
        candidate = self.next(2,isolated=True)
        self.assertEqual(self.outcome(candidate)[:2],('no_match','no_eligible_reference'))
        self.assertEqual(learning._receipt_meaning('review_v3','review_self','no_learning'),('none','no_learning'))

    @unittest.skip("P0 profile_observation/profile_learning runtime hooks in main.process_uid retired in v2026.12.16 unified mode")
    def test_storage_failure_and_shadow_do_not_change_ordinary_effect(self):
        # Compare the same input state, not a campaign that gains another prior
        # observation on each run. New independent context must veto in P0.
        self.enterContext(patch.object(Store,'campaign_metadata',return_value={'prior':0,'cross_mailbox':False}))
        self.enterContext(patch.object(Store,'correspondent_anomalies',return_value={'hits':[],'floor':'safe'}))
        self.ingest([self.event(1)])
        self.portal()
        self.project()
        s = Store(self.dsn)
        self.addCleanup(s.close)
        s.set_uidvalidity(BOX,UV)
        cfg = config(BOX)
        cmd = []
        for uid,state in enumerate(('disabled','shadow','failed'),start=21):
            self.query('UPDATE profile_scope SET active=%s',(state != 'disabled',))
            if state == 'shadow':
                self.ingest([self.event(uid)])
            with patch.object(virustotal,'lookup',return_value=[]), patch.object(s,'review_feedback_get',return_value=None):
                if state == 'failed':
                    with patch.object(obs,'transaction',side_effect=RuntimeError('TEST P0 storage failure')):
                        out = run(s,cfg,message(uid,'TEST issue'),uid=uid,verdict=model(),card_guard=False)
                else:
                    out = run(s,cfg,message(uid,'TEST issue'),uid=uid,verdict=model(),card_guard=False)
            ordinary = self.query('SELECT verdict,category,decision_evidence FROM mail WHERE mailbox=%s AND uid=%s',(BOX,uid))[0]
            cmd.append((out['action'],out['modelcalls'],[(r[0],*r[2:]) for r in out['imap']],ordinary[:2]))
        self.assertEqual(cmd[0],cmd[1])
        self.assertEqual(cmd[0],cmd[2])
        self.assertEqual(self.outcome(self.alias_for(22))[:2],('would_flag_spam','explicit_spam'))

        # Separate ordinary warning controls: the same warning must still create
        # its own card and notice input on all three paths, not merely stay silent.
        warning = replace(model(), verdict='phishing', reasons=['TEST warning'])
        actions = []
        for uid,state in enumerate(('disabled','shadow','failed'),start=31):
            self.query('UPDATE profile_scope SET active=%s',(state != 'disabled',))
            if state == 'shadow':
                self.ingest([self.event(uid)])
            with (patch.object(virustotal,'lookup',return_value=[]),
                  patch.object(s,'review_feedback_get',return_value=None),
                  patch('dokimasia.flag_investigation.dns_address',return_value=False),
                  patch.object(obs,'transaction',side_effect=RuntimeError('TEST outage') if state == 'failed' else None,
                               wraps=obs.transaction)):
                getattr(s, '_profile_collector').retry_at = 0
                out = run(s,cfg,message(uid,'TEST warning'),uid=uid,verdict=warning,card_guard=False)
            audit = self.query('''SELECT d.kind,d.status,a.kind FROM decision d JOIN alerts a ON a.id=d.alert_id
                                   WHERE d.mailbox=%s AND d.source_id=%s''',(BOX,f'{UV}:{uid}'))
            self.assertTrue(audit)
            self.assertEqual(len(audit or ()),1)
            commands = [(r[0], r[1]) if r[0] == 'COPY' else (r[0], *r[2:]) for r in out['imap']]
            self.assertTrue(any(r[0] == 'FLAG' for r in commands))
            actions.append((out['action'],out['modelcalls'],commands,audit))
        self.assertEqual(actions[0],actions[1])
        self.assertEqual(actions[0],actions[2])


@unittest.skipUnless(SOCKET,'requires disposable decision socket')
class HistoricalProfilePg(DecisionFixture, unittest.TestCase):
    start_portal = LearningPg.start_portal
    request = http.DecisionHTTP.request

    def test_pre_p0_v2_receipt_stays_byte_identical_and_is_not_backfilled(self):
        # Start with a persisted historical v2 receipt, not a v2 form submitted to v3.
        self.install_review(predecessor=True)
        from tests import test_decision_contract_upgrade_pg as upgrade
        ident = self.mail()
        action = 'review_valid_no_learn'
        with closing(db()) as conn, conn, conn.cursor() as cur:
            cur.execute('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
            try:
                upgrade.ContractUpgradePg.record(cur, ident, 'review_v2', action, 'no_learning', label='TEST v2 no learning')
                upgrade.ContractUpgradePg.finish(cur, ident, action)
            finally:
                cur.execute('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        self.install_review_v3()
        self.start_portal()
        def snapshot():
            return (self.query('SELECT d::text,r::text,c::text FROM decision d JOIN decision_review_result r '
                               'ON r.decision_id=d.id JOIN card_action c ON c.nonce=r.effect_ref WHERE d.id=%s',(ident,)),
                    self.request(f'/decisions/{ident}')[2])
        before = snapshot()
        self.assertIn('TEST v2 no learning', before[1])
        for _ in range(2):
            run_schema_startup(self.admin,lambda cur: cur.execute(SQL))
        self.assertEqual(snapshot(), before)
        self.assertEqual(self.query('SELECT count(*) FROM profile_evidence'),[(0,)])
        self.assertEqual(learning._receipt_meaning('review_v2',action,'no_learning'),('valid','no_learning'))

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
