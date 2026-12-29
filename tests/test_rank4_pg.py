"""Rank 4 migration and append-only reason projection on disposable PostgreSQL."""
from contextlib import closing
import fcntl
from datetime import timedelta
from hashlib import sha256
import json
import imaplib
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from psycopg2 import errors
from psycopg2.extras import RealDictCursor

from dokimasia import cards, decisions, deployed, profile_actions as actions, profile_learning, profile_observation, review_feedback
from dokimasia.store import Store, install_review_v4, run_schema_startup
from tests.gap_fixtures import config
from tests import test_decision_http as http_fixture
from tests.test_decisions_pg import ACL, ROOT, SECRET, SOCKET, db
from tests.rank4_wire_fixture import Wire
from tests.test_profile_observation_pg import ProfileFixture, BOX, now
from tests.test_review_v3_preview import PROFILE
from tests.test_simple_deploy import cli as deploy_cli

ADDR = 'test-sender@example.invalid'
MID = '<rank4@example.invalid>'
OTHER = 'separate@example.invalid'


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class Rank4Pg(ProfileFixture, unittest.TestCase):
    request = http_fixture.DecisionHTTP.request
    form = http_fixture.DecisionHTTP.form
    submit = http_fixture.DecisionHTTP.submit
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        for _ in range(2):
            install_review_v4(cls.admin)

    def setUp(self):
        from dokimasia import i18n
        self.enterContext(i18n.use_language('nl'))
        self.query('TRUNCATE alerts,decision,mail,card_action,contact,profile_scope RESTART IDENTITY CASCADE')
        self.query('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('INSERT INTO profile_scope(mailbox,cutoff) VALUES(%s,%s)', (BOX, now()-timedelta(days=1)))
        self.query("INSERT INTO contact(mailbox,addr,kind,kind_source,in_n) VALUES(%s,%s,'onbekend','harvest',40)",
                   (OTHER, ADDR))

    def insert(self, uid, original=None):
        if original is None:
            self.query('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status)
                          VALUES(%s,1,%s,%s,%s,1,'classified')''', (BOX, uid, ADDR, MID))
            from contextlib import closing
            from dokimasia.decisions import publish_mail_alert
            from tests.test_decisions_pg import db
            with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
                decision = publish_mail_alert(cur, mailbox=BOX, validity=1, uid=uid, kind='review',
                                              text='TEST', addr=ADDR, mid=MID, source_folder='INBOX')
        else:
            decision = original['decision_id']
        nonce = f'{uid:032x}'
        self.query('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at)
                      VALUES(%s,'review_spam',%s,%s,%s,clock_timestamp())''', (nonce, BOX, ADDR, MID))
        kind, folder = ('restore_inbox', 'Junk') if original else ('spam_to_junk', 'INBOX')
        action = self.query('''INSERT INTO profile_action_outbox(mailbox,decision_id,version,effective_action,reason,
                             manual_folder,manual_uidvalidity,manual_uid,manual_digest,manual_sender,manual_mid,
                             manual_version,manual_effect_ref,original_action_id,manual_cohort)
                       VALUES(%s,%s,'profile_manual_v1',%s,'TEST',%s,1,%s,%s,%s,%s,1,%s,%s,1) RETURNING action_id''',
                       (BOX, decision, kind, folder, uid, 'a'*64, ADDR, MID, nonce,
                        original['action_id'] if original else None))[0][0]
        return dict(action_id=action, mailbox=BOX, manual_sender=ADDR, decision_id=decision,
                    original_action_id=original['action_id'] if original else None)

    def block(self, action):
        with self.admin, self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            actions._manual_block(cur, action)

    def correct(self, action):
        with self.admin, self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            return actions._manual_correct(cur, action)

    def labels(self):
        return self.query('''SELECT mailbox,kind,kind_source,approved_by,in_n FROM contact WHERE addr=%s
                             ORDER BY (mailbox=%s) DESC''', (ADDR, BOX))

    def sequence(self, order):
        a, b = self.insert(11), self.insert(12)
        self.block(a)
        self.block(b)
        ra, rb = self.insert(21, a), self.insert(22, b)
        with self.assertRaises(errors.UniqueViolation):
            self.insert(23, a)
        self.query('UPDATE contact SET in_n=25 WHERE mailbox=%s AND addr=%s', (BOX, ADDR))
        first, second = ((ra, rb) if order == 'AB' else (rb, ra))
        self.assertEqual(self.correct(first), 'other_reason_remains')
        self.assertEqual(self.labels()[0], (BOX, 'geblokkeerd', 'human', 'card', 25))
        self.assertEqual(self.correct(second), 'prior_label_restored')
        self.assertEqual(self.labels(), [(BOX, 'onbekend', 'harvest', None, 25),
                                        (OTHER, 'onbekend', 'harvest', None, 40)])
        self.assertEqual(self.query('SELECT event FROM profile_manual_correction ORDER BY original_action_id'),
                         [('spam_corrected',), ('spam_corrected',)])

    def test_two_reasons_correct_ab(self):
        self.sequence('AB')

    def test_two_reasons_correct_ba(self):
        self.sequence('BA')

    def test_later_label_and_independent_old_block_survive(self):
        self.query("""INSERT INTO contact(mailbox,addr,kind,kind_source,approved_by,in_n)
                    VALUES(%s,%s,'geblokkeerd','human','TEST-other',4)""", (BOX, ADDR))
        a = self.insert(11)
        self.block(a)
        self.assertEqual(self.correct(self.insert(21, a)), 'prior_label_restored')
        self.assertEqual(self.labels()[0], (BOX, 'geblokkeerd', 'human', 'TEST-other', 4))
        b = self.insert(12)
        self.block(b)
        self.query("UPDATE contact SET kind='onbekend',approved_by='TEST-new' WHERE mailbox=%s AND addr=%s",
                   (BOX, ADDR))
        self.assertEqual(self.correct(self.insert(22, b)), 'later_label_retained')
        self.assertEqual(self.labels()[0], (BOX, 'onbekend', 'human', 'TEST-new', 4))

    def http(self):
        self.enterContext(patch.object(cards, 'resolve_secret', return_value=SECRET))
        self.server = http_fixture._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=ACL,
                                    decision_writes=True, retire_legacy=True, store_factory=lambda: db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    def question(self, uid=11, *, mid: str | None=MID, floor='phishing', learn=False):
        context = {'investigation': {'completed': True, 'summary': 'TEST dossier', 'verdict': floor},
                   'hard_hits': [] if learn else ['TEST harde vloer']}
        if learn:
            context['review_profile'] = PROFILE
        evidence = json.dumps(context)
        self.query('''INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status,subject,
                      decision_evidence) VALUES(%s,1,%s,%s,%s,0,'classified','TEST message',%s)''',
                   (BOX, uid, ADDR, mid, evidence))
        ident = self.query('INSERT INTO profile_delivery(mailbox) VALUES(%s) RETURNING observation_id', (BOX,))[0][0]
        self.query("INSERT INTO profile_delivery_alias VALUES(%s,'INBOX',1,%s,%s)", (BOX, uid, ident))
        if learn:
            self.query('''INSERT INTO profile_observation(mailbox,observation_id,quality,reason,sender_digest,mid_digest,
                    recipient_digest,subject_class,comparison_version,comparison_digest,comparison)
                    VALUES(%s,%s,'vergelijkbaar','complete',%s,%s,%s,'test','profile_match_v1',%s,'{}')''',
                    (BOX,ident,profile_observation.address_digest(ADDR),profile_observation.mid_digest(mid),'b'*64,'c'*64))
        raw = f'From: {ADDR}\r\nMessage-ID: {mid or ""}\r\n\r\nTEST fixture {uid}\r\n'.encode()
        digest = sha256(raw).hexdigest()
        with closing(db()) as conn, conn, conn.cursor(cursor_factory=RealDictCursor) as cur:
            question = actions.intake(cur, mailbox=BOX, uv=1, uid=uid, ident=ident, snapshot=digest,
                                      dossier={'hard': floor == 'phishing', 'sender_unique': True},
                                      action='flag_only', colour='red',
                                      weak=False, delta=False, may_flag=False, want_card=True)
        return question, raw

    def test_http_spam_and_restore_with_real_outbox(self):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        ident, raw = self.question()
        path = f'/decisions/{ident}'
        status, _, html = self.request(path)
        self.assertEqual(status, 200)
        self.assertIn(review_feedback.SPAM_MOVE, html)
        self.assertIn('TEST harde vloer', html)
        form, cookie, html = self.form(ident, 'review_spam')
        self.assertIn(review_feedback.SPAM_MOVE, html)
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        self.assertEqual(self.submit(ident, dict(form, review_basis='0'*64), cookie)[1]['Location'], path+'?unavailable')
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        code, headers, _ = self.submit(ident, form, cookie)
        self.assertEqual((code, headers.get('Location')), (303, path))
        self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        self.assertEqual(self.query('SELECT effective_action,status FROM profile_action_outbox'), [('spam_to_junk','pending')])
        self.assertIn('In de wachtrij', self.request(path)[2])
        self.assertEqual(len(self.labels()), 1)
        with closing(db()) as conn:
            dsn = conn.dsn
        cfg = config()
        wire = Wire(raw)
        with wire.mailbox() as box:
            actions.drain(dsn, cfg, box)
        self.assertEqual([cmd.split()[1] for _,cmd in wire.writes], [b'COPY',b'STORE',b'EXPUNGE'])
        self.assertEqual(list(wire.rows['Junk']), [21])
        self.assertEqual(self.labels()[0][:4], (BOX,'geblokkeerd','human','card'))
        self.assertIn('TEST harde vloer', self.request(path)[2])
        restore, csrf, html = self.form(ident, 'restore_inbox')
        self.assertIn(review_feedback.RESTORE_TEXT, html)
        self.assertEqual(self.submit(ident, restore, csrf)[0], 303)
        self.assertEqual(self.submit(ident, restore, csrf)[0], 303)
        with wire.mailbox() as box:
            actions.drain(dsn, cfg, box)
            actions.drain(dsn, cfg, box)
        self.assertEqual([cmd.split()[1] for _,cmd in wire.writes], [b'COPY',b'STORE',b'EXPUNGE']*2)
        self.assertEqual(wire.rows['INBOX'][12][1], {br'\Deleted',br'\Seen'})
        self.assertEqual(sorted(wire.rows['INBOX']), [12,31])
        self.assertFalse(wire.rows['Junk'])
        self.assertEqual(self.query('SELECT effective_action,status FROM profile_action_outbox ORDER BY action_id'),
                         [('spam_to_junk','succeeded'),('restore_inbox','succeeded')])
        self.assertIn('Teruggezet naar INBOX', self.request(path)[2])
        self.assertIn('TEST harde vloer', self.request(path)[2])
        self.assertEqual(self.labels()[0][:4], (BOX,'onbekend','harvest',None))

    def test_lost_copy_ack_fences_writes_across_sessions(self):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        ident, raw = self.question()
        other, _ = self.question(uid=12, mid='<rank4-other@example.invalid>')
        form, cookie, _ = self.form(ident, 'review_spam')
        self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        pending, other_cookie, _ = self.form(other, 'review_spam')
        self.assertEqual(self.submit(other, pending, other_cookie)[0], 303)
        wire = Wire(raw)
        wire.lose_copy = True
        with closing(db()) as conn:
            dsn = conn.dsn
        cfg = config()
        with wire.mailbox() as box, self.assertRaises(imaplib.IMAP4.abort):
            actions.drain(dsn, cfg, box)
        self.assertEqual(self.query('SELECT status FROM profile_action_outbox ORDER BY action_id'), [('applying',),('pending',)])
        for _ in range(2):
            with wire.mailbox() as box:
                actions.drain(dsn, cfg, box)
        self.assertEqual(wire.writes, [('INBOX',b'UID COPY 11 "Junk"')])
        self.assertEqual(sorted(wire.rows['INBOX']), [11,12])
        self.assertEqual(sorted(wire.rows['Junk']), [21])
        self.assertEqual(self.query('SELECT status FROM profile_action_outbox ORDER BY action_id'), [('uncertain',),('pending',)])
        self.assertIn('Uitvoering niet bevestigd', self.request(f'/decisions/{ident}')[2])
        self.assertEqual(len(self.labels()), 1)
        with self.assertRaises(errors.CheckViolation):
            self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'restore_only','TEST','TEST')", (BOX,))

    def _transient_expunge_readback(self, *, restore):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        ident, raw = self.question()
        path = f'/decisions/{ident}'
        with closing(db()) as conn:
            dsn = conn.dsn
        wire = Wire(raw)

        def click(choice):
            form, cookie, _ = self.form(ident, choice)
            self.assertEqual(self.submit(ident, form, cookie)[1]['Location'], path)

        def drain():
            with wire.mailbox() as box:
                actions.drain(dsn, config(), box)

        click('review_spam')
        if restore:
            drain()
            click('restore_inbox')
        wire.fail_post_expunge_read = True
        drain()
        action = self.query("SELECT action_id FROM profile_action_outbox WHERE status='uncertain' AND stage='expunge'")[0][0]
        state = 'SELECT status,reason,proof FROM profile_action_receipt WHERE action_id=%s'
        initial = self.query(state, (action,))
        self.assertEqual(initial[0][:2], ('uncertain','manual_readback_unavailable'))
        self.assertEqual(initial[0][2]['source_state'], 'absent')
        self.assertEqual(initial[0][2]['target_state'], 'unknown')
        view = self.request(path)[2]
        for text in ('Deels uitgevoerd', 'bron-UID was afwezig', 'eerder bewezen',
                     'aanwezigheid van de doelkopie is niet bevestigd', 'Nieuwe handmatige mailboxacties zijn gepauzeerd',
                     'nog niet ingetrokken' if restore else 'geen nieuwe afzenderblokkade', 'TEST harde vloer'):
            self.assertIn(text, view)
        original_label = self.labels()

        # An identical message under another UID is not the COPYUID target.
        target, dest_uid = ('INBOX',31) if restore else ('Junk',21)
        source, src_uid = ('Junk',21) if restore else ('INBOX',11)
        exact = wire.rows[target][dest_uid]
        wire.rows[target][dest_uid] = (b'TEST digest mismatch', *exact[1:])
        wire.rows[target][dest_uid+1] = exact
        drain()
        del wire.rows[target][dest_uid+1]
        wire.rows[target][dest_uid] = exact
        wire.generation[target] += 1
        drain()
        wire.generation[target] -= 1
        wire.rows[source][src_uid] = exact
        drain()
        del wire.rows[source][src_uid]
        self.assertEqual(self.query(state, (action,)), initial)

        # Fail after receipt and block/correction changes; they must roll back together.
        with patch.object(actions, '_event', side_effect=RuntimeError('TEST commit abort')):
            with self.assertRaisesRegex(RuntimeError, 'TEST commit abort'):
                drain()
        self.assertEqual(self.labels(), original_label)
        self.assertEqual(self.query(state, (action,)), initial)
        self.assertEqual(self.query('SELECT count(*) FROM profile_manual_correction'), [(0,)])
        drain()
        drain()
        # Original receipt row remains immutable ('uncertain'), while effective receipt resolves cleanly.
        self.assertEqual(self.query(state, (action,)), initial)
        eff_state = 'SELECT status,reason,proof,reconciled FROM profile_action_receipt_effective WHERE action_id=%s'
        after = self.query(eff_state, (action,))[0]
        self.assertEqual(after[:2], ('succeeded', 'manual_move_verified'))
        self.assertTrue(after[3])
        self.assertEqual({k: after[2][k] for k in ('source_state','target_state','dest_uid','rspamd')},
                         dict(source_state='absent',target_state='present',dest_uid=dest_uid,rspamd='not_measured'))
        self.assertEqual(self.query('SELECT event FROM profile_action_event WHERE action_id=%s AND event IN '
                                    "('manual_readback_unavailable','manual_move_verified') ORDER BY event_id", (action,)),
                         [('manual_readback_unavailable',),('manual_move_verified',)])
        self.assertEqual([cmd.split()[1] for _,cmd in wire.writes], [b'COPY',b'STORE',b'EXPUNGE']*(2 if restore else 1))
        self.assertEqual(sorted(wire.rows['INBOX']), [12,31] if restore else [12])
        self.assertEqual(sorted(wire.rows['Junk']), [] if restore else [21])
        self.assertEqual(wire.rows['INBOX'][12][1], {br'\Deleted',br'\Seen'})
        view = self.request(path)[2]
        self.assertNotIn('Nieuwe handmatige mailboxacties zijn gepauzeerd', view)
        self.assertIn('Teruggezet naar INBOX' if restore else 'Dit was geen spam', view)
        self.assertEqual(self.labels()[0][1], 'onbekend' if restore else 'geblokkeerd')
        self.assertEqual(self.query('SELECT count(*) FROM profile_manual_block_reason'), [(1,)])
        self.assertEqual(self.query('SELECT count(*) FROM profile_manual_correction'), [(int(restore),)])

    def test_forward_recovers_read_only_after_expunge(self):
        self._transient_expunge_readback(restore=False)

    def test_restore_recovers_read_only_after_expunge(self):
        self._transient_expunge_readback(restore=True)

    def test_closed_gate_null_mid_and_legacy_routes(self):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'off','TEST','TEST')", (BOX,))
        ident, _ = self.question()
        self.assertEqual(self.request(f'/decisions/{ident}?confirm=review_spam')[0], 400)
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        missing, _ = self.question(uid=12, mid=None)
        self.assertEqual(self.request(f'/decisions/{missing}?confirm=review_spam')[0], 400)
        form, cookie, _ = self.form(missing, 'review_self')
        self.assertEqual(self.submit(missing, form, cookie)[1]['Location'], f'/decisions/{missing}')
        form, cookie, _ = self.form(ident, 'review_spam')
        for route in ('/c/TEST', '/review/TEST', '/t3/TEST'):
            for method in ('GET','POST'):
                self.assertIn(self.request(route, method=method)[0], (404,410))
        for old in ('flag_spam','junk','verdict_spam','trust','flag_real'):
            self.assertEqual(self.request(f'/decisions/{ident}?confirm={old}')[0], 400)
            self.assertEqual(self.submit(ident, dict(form,action=old), cookie)[0], 400)
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])

    def test_same_effect_for_risk_and_audit_rollback(self):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        for i, floor in enumerate(('spam','onbeslist','phishing','payment'), start=11):
            ident, _ = self.question(uid=i, floor=floor, mid=f'<rank4-{i}@example.invalid>')
            form, cookie, html = self.form(ident, 'review_spam')
            self.assertIn(review_feedback.SPAM_MOVE, html)
            with patch.object(decisions,'_audit',side_effect=RuntimeError('TEST rollback')):
                self.assertEqual(self.submit(ident, form, cookie)[0], 500)
            self.assertEqual(self.query('SELECT status FROM decision WHERE id=%s', (ident,)), [('open',)])
            self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox WHERE decision_id=%s', (ident,)), [(0,)])
            self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        self.assertEqual(self.query("SELECT count(*) FROM profile_action_outbox WHERE effective_action='spam_to_junk'"), [(4,)])
        with self.admin, self.admin.cursor(cursor_factory=RealDictCursor) as cur:
            profile_learning.project_portal(cur, BOX)
        self.assertEqual(self.query('SELECT count(*) FROM profile_evidence'), [(0,)])
        self.assertEqual(len(self.labels()), 1)

    def test_learned_pattern_counts_only_after_verified_move_until_linked_correction(self):
        self.http()
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        ident, raw = self.question(floor='spam', learn=True)
        form, cookie, html = self.form(ident, 'review_spam')
        self.assertIn('slaat Dokimasia dit exacte patroon op', html)
        self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        self.assertEqual(self.query('SELECT outcome FROM decision_review_result'), [('learned',)])
        with closing(db()) as conn:
            dsn = conn.dsn
        wire = Wire(raw)
        with closing(Store(dsn)) as store, wire.mailbox() as box:
            store.mailbox = BOX
            self.assertIsNone(store.review_feedback_get(ADDR, PROFILE, MID))
            actions.drain(dsn, config(), box)
            with self.admin, self.admin.cursor(cursor_factory=RealDictCursor) as cur:
                profile_learning.project_portal(cur, BOX)
            self.assertEqual(self.query('SELECT source_contract,verdict,support FROM profile_evidence'),
                             [('review_v4','spam','explicit')])
            self.assertIsNone(store.review_feedback_get(ADDR, PROFILE, MID))  # human contact protection remains
            self.query("UPDATE contact SET kind='onbekend',kind_source='harvest',approved_by=NULL WHERE mailbox=%s AND addr=%s",
                       (BOX,ADDR))
            self.assertEqual(store.review_feedback_get(ADDR, PROFILE, MID)['decision_id'], ident)
            undo, undo_cookie, _ = self.form(ident, 'restore_inbox')
            self.assertEqual(self.submit(ident, undo, undo_cookie)[0], 303)
            actions.drain(dsn, config(), box)
            self.assertIsNone(store.review_feedback_get(ADDR, PROFILE, MID))
        self.assertEqual(self.query('SELECT source_contract,verdict,support FROM profile_evidence'),
                         [('review_v4','spam','explicit')])  # immutable history, not a positive vote

    def test_manual_gate_terminal_intents(self):
        from dokimasia.card_intents import MAX_ATTEMPTS
        self.assertEqual(MAX_ATTEMPTS, 3)
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))

        def gate_rows():
            return self.query('SELECT mailbox,mode FROM profile_manual_gate_current WHERE mailbox=%s', (BOX,))

        def add_intent(nonce, action='hold', *, result=None, skip_reason=None, attempts=0, applied=False):
            # Seed pre-011 historical hold/junk card_action rows (011 retired new legacy claims).
            with self.admin, self.admin.cursor() as cur:
                cur.execute("SET LOCAL session_replication_role = 'replica'")
                cur.execute('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,
                               result,attempts,skip_reason)
                               VALUES(%s,%s,%s,%s,%s,clock_timestamp(),clock_timestamp(),
                                      CASE WHEN %s THEN clock_timestamp() ELSE NULL END,%s,%s,%s)''',
                            (nonce, action, BOX, ADDR, MID, applied, result, attempts, skip_reason))

        # 1. One skipped row -> gate open
        add_intent('n-skip', 'hold', result='skipped', skip_reason='gone')
        self.assertEqual(gate_rows(), [(BOX, 'spam_restore')])
        self.query('TRUNCATE card_action CASCADE')

        # 2. One wacht row -> gate closed
        add_intent('n-wait', 'hold', result='wacht', attempts=0)
        self.assertEqual(gate_rows(), [])
        self.query('TRUNCATE card_action CASCADE')

        # 3. Applied row -> gate open
        add_intent('n-applied', 'junk', result='junked', applied=True)
        self.assertEqual(gate_rows(), [(BOX, 'spam_restore')])
        self.query('TRUNCATE card_action CASCADE')

        # 4. attempts = MAX_ATTEMPTS -> gate open
        add_intent('n-max', 'hold', result='wacht', attempts=MAX_ATTEMPTS)
        self.assertEqual(gate_rows(), [(BOX, 'spam_restore')])
        self.query('TRUNCATE card_action CASCADE')

        # Fail-closed: unknown future result (and NULL result) still blocks
        for nonce, unknown in (('n-unknown', 'future_state'), ('n-null', None)):
            add_intent(nonce, 'junk', result=unknown, attempts=0)
            self.assertEqual(gate_rows(), [])
            self.query('TRUNCATE card_action CASCADE')

        # 5. Replicate robin@example.com state (5 recorded + 2 skipped/gone) -> gate open, checksum unchanged
        for idx, (action, result, reason) in enumerate((
            ('hold', 'recorded', None), ('hold', 'recorded', None),
            ('hold', 'recorded', None), ('junk', 'recorded', None),
            ('hold', 'recorded', None), ('hold', 'skipped', 'gone'),
            ('hold', 'skipped', 'gone'),
        )):
            add_intent(f'n-robin-{idx}', action, result=result, skip_reason=reason)
        checksum_sql = ("SELECT md5(COALESCE(string_agg(to_jsonb(c)::text, '' ORDER BY nonce), '')) "
                        "FROM dokimasia.card_action c")
        before = self.query(checksum_sql)[0][0]
        install_review_v4(self.admin)  # idempotent re-application of 017+018 leaves ledger untouched
        after = self.query(checksum_sql)[0][0]
        self.assertEqual(before, after)
        self.assertEqual(gate_rows(), [(BOX, 'spam_restore')])


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class Rank4Upgrade(ProfileFixture, unittest.TestCase):
    request = Rank4Pg.request
    submit = Rank4Pg.submit
    form = Rank4Pg.form
    http = Rank4Pg.http
    question = Rank4Pg.question

    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def setUp(self):
        self.query('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('INSERT INTO profile_scope(mailbox,cutoff) VALUES(%s,%s)', (BOX, now()-timedelta(days=1)))

    def test_before_and_after_v4_cutover(self):
        self.http()
        next_id, _ = self.question(uid=13, mid='<rank4-upgrade@example.invalid>')
        self.query("INSERT INTO relation_scope_v2 (mailbox,sent_folder) VALUES (%s,'TEST Sent')", (BOX,))
        relation = self.query('SELECT to_jsonb(s) FROM relation_scope_v2 s')
        constraints = "SELECT oid,pg_get_constraintdef(oid) FROM pg_constraint WHERE conrelid='profile_action_receipt'::regclass ORDER BY oid"
        receipt_constraints = self.query(constraints)
        self.assertEqual(self.query(deployed.REVIEW_V4_PHASE_SQL), [('post-017',)])
        self.assertEqual(self.query(deploy_cli.REVIEW_V4_PHASE_PROBE_SQL), [('t|post-017',)])
        with tempfile.TemporaryDirectory() as directory:
            run = Path(directory)
            lockfile = run / 'watch.lock'
            lockfile.touch()
            record = {'commit': 'test-revision', 'units': {'ops': {'container_id': 'test-id'}}}
            args = ['-c', record['commit'], record['units']['ops']['container_id']]
            with patch.object(deployed, 'RUN', run), patch.object(deployed, 'read_record', return_value=record), \
                 patch.object(deployed, 'observe', return_value={}), patch.object(deployed, 'differences', return_value=[]), \
                 patch.object(sys, 'argv', args), \
                 patch('dokimasia.baseline.resolve_dsn', return_value=self.admin.dsn):
                with lockfile.open('r') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    with self.assertRaises(BlockingIOError):
                        exec(deploy_cli.INSTALL_017_OWNER, {})
                for _ in range(2):
                    exec(deploy_cli.INSTALL_017_OWNER, {})
                    self.assertEqual(self.query(deployed.REVIEW_V4_PHASE_SQL), [('post-017',)])
        self.assertEqual(self.query(deployed.REVIEW_V4_PHASE_SQL), [('post-017',)])
        self.assertEqual(self.query('SELECT to_jsonb(s) FROM relation_scope_v2 s'), relation)
        self.assertEqual(self.query(constraints), receipt_constraints)
        self.assertEqual(self.query('SELECT count(*) FROM profile_manual_gate'), [(0,)])
        self.query("INSERT INTO profile_manual_gate(mailbox,mode,actor,reason) VALUES(%s,'spam_restore','TEST','TEST')", (BOX,))
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])

        for contract in ('review_v3','review_v4'):
            with closing(db('dokimasia_cards')) as conn, self.assertRaises(errors.CheckViolation), conn, conn.cursor() as cur:
                nonce = 'TEST-direct-receipt'
                cur.execute('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,minted_at,used_at,applied_at,result)
                               VALUES(%s,'review_spam',%s,%s,%s,now(),now(),now(),'review_saved')''',
                            (nonce,BOX,ADDR,'<rank4-upgrade@example.invalid>'))
                cur.execute('''INSERT INTO decision_review_result(decision_id,mailbox,answer_contract,choice,effect_ref,
                               outcome,reason,label,effect_text)
                               VALUES(%s,%s,%s,'review_spam',%s,'not_eligible','TEST','TEST','TEST')''',
                            (next_id,BOX,contract,nonce))
                cur.execute('''INSERT INTO profile_answer_context(decision_id, context)
                               VALUES(%s, '{"version":"profile_action_v1"}')''', (next_id,))
                cur.execute("UPDATE decision SET status='answered',choice='review_spam',effect_ref=%s,answered_at=now() WHERE id=%s",
                            (nonce,next_id))
        self.assertEqual(self.query('SELECT count(*) FROM profile_action_outbox'), [(0,)])
        form, cookie, _ = self.form(next_id, 'review_spam')
        self.assertEqual(self.submit(next_id, form, cookie)[1]['Location'], f'/decisions/{next_id}')


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class W1MigrationLedgerPg(ProfileFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()

    def setUp(self):
        self.query('INSERT INTO mailbox(addr) VALUES(%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('INSERT INTO profile_scope(mailbox,cutoff) VALUES(%s,%s) ON CONFLICT (mailbox) DO UPDATE SET cutoff=EXCLUDED.cutoff',
                   (BOX, now()-timedelta(days=1)))

    def test_w1_migration_ledger_bootstrap_verify_and_fence(self):
        import shutil
        from dokimasia.store import discover_migrations, migrate_schema, verify_migrations

        # 1. Migrations 001..029 applied by fixture -> verify is green and phase is post-017.
        expected = discover_migrations()
        self.assertEqual([m['version'] for m in expected], list(range(1, 35)))
        with self.admin.cursor() as cur:
            self.assertEqual(verify_migrations(cur), [])
            self.assertEqual(deployed.read_rollback_phase(cur), 'post-017')
            cur.execute('SELECT version, name, sha256 FROM dokimasia.schema_migration ORDER BY version')
            rows = cur.fetchall()
        self.assertEqual([(r[0], r[1], r[2]) for r in rows],
                         [(m['version'], m['name'], m['sha256']) for m in expected])

        # 2. Apply a synthetic next migration (003), then verify against an older dir missing it -> db_ahead_of_image.
        next_ver = expected[-1]['version'] + 1
        synth_name = f'{next_ver:03d}-synthetic-noop.sql'
        with tempfile.TemporaryDirectory() as td_new, tempfile.TemporaryDirectory() as td_old:
            new_dir, old_dir = Path(td_new), Path(td_old)
            for m in expected:
                shutil.copy2(m['path'], new_dir / m['name'])
                shutil.copy2(m['path'], old_dir / m['name'])
            (new_dir / synth_name).write_text('SELECT 1;\n', encoding='utf-8')
            res_next = migrate_schema(self.admin, commit='a' * 40, sql_dir=new_dir)
            self.assertEqual(res_next['applied'], [next_ver])
            self.assertEqual(res_next['current_version'], next_ver)
            with self.admin.cursor() as cur:
                ahead = verify_migrations(cur, sql_dir=old_dir)
                self.assertTrue(any(f['reason'] == f'pending_migration:{next_ver}' for f in ahead), ahead)
            with self.assertRaisesRegex(RuntimeError, f'pending_migration:{next_ver}'):
                migrate_schema(self.admin, commit='b' * 40, sql_dir=old_dir)

            # 3. Modified applied migration file -> migrate and verify refuse with hash mismatch.
            (new_dir / synth_name).write_text('-- tampered\n', encoding='utf-8')
            with self.admin.cursor() as cur:
                bad = verify_migrations(cur, sql_dir=new_dir)
                self.assertEqual([f['reason'] for f in bad], [f'migration_hash_mismatch:{next_ver}'])
            with self.assertRaisesRegex(RuntimeError, f'migration_hash_mismatch:{next_ver}'):
                migrate_schema(self.admin, commit='c' * 40, sql_dir=new_dir)

        # Clean up synthetic migration row and test non-empty DB without ledger fails closed.
        self.query('DELETE FROM dokimasia.schema_migration WHERE version = %s', (next_ver,))
        self.query('DROP TABLE dokimasia.schema_migration CASCADE')
        with self.assertRaisesRegex(RuntimeError, 'cannot bootstrap 001-baseline.sql'):
            migrate_schema(self.admin, commit='d' * 40)
        with self.admin.cursor() as cur:
            cur.execute('SHOW lock_timeout')
            self.assertEqual(cur.fetchone(), ('0',))  # SET LOCAL lock_timeout never leaks

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
