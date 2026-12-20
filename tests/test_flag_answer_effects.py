"""Portal POST and daemon effects against disposable PG and an isolated IMAP double."""
from contextlib import closing
from copy import deepcopy
from html import escape
import json
import threading
import unittest
from unittest.mock import patch

from tests import test_decision_http as http
from tests import test_decisions_pg as pg
from tests.test_card_intents import _Box, _Conn
from tests import test_decision_contract_upgrade_pg as history
from tests.test_review_v3_preview import PROFILE
from dokimasia import card_intents, decision_read, decisions, review_feedback
from dokimasia.imap_client import Mailbox


class Transport(_Conn):
    def __init__(self, box, deleted):
        super().__init__(box)
        self.deleted = set(deleted)

    def uid(self, command, *args):
        if command == 'SEARCH' and args == (None, 'DELETED'):
            self.box.calls.append(('SEARCH DELETED', tuple(sorted(self.deleted))))
            return 'OK', [b' '.join(str(n).encode() for n in sorted(self.deleted))]
        if command == 'STORE':
            assert self.box.selected == 'INBOX' and args[-1] == r'(\Deleted)'
            self.box.calls.append(('STORE', args))
            if args[1] == '+FLAGS':
                self.deleted.add(int(args[0]))
            elif args[1] == '-FLAGS':
                self.deleted.remove(int(args[0]))
            else:
                raise AssertionError(args)
            return 'OK', [b'']
        return super().uid(command, *args)

    def expunge(self):
        assert self.box.selected == 'INBOX'
        self.box.calls.append(('EXPUNGE', tuple(sorted(self.deleted))))
        inbox = self.box.folders['INBOX']
        for mid, uids in list(inbox.items()):
            remaining = [n for n in uids if n not in self.deleted]
            if remaining:
                inbox[mid] = remaining
            else:
                del inbox[mid]
        self.deleted.clear()
        return 'OK', [b'']


OTHER = '<other@example.test>'
SPAM_BUTTON = 'Vlag en blokkeer'
SPAM_EXPLANATION = ('Je Dokimasia-oordeel traint rspamd niet. '
                    'Rspamd leert alleen als jij de mail zelf naar Junk verplaatst.')


class FixtureMailbox(_Box):
    safe_expunge = Mailbox.safe_expunge

    def __init__(self, deleted=()):
        super().__init__()
        self.folders = {'INBOX': {pg.MID: [1], OTHER: [2]}, 'Junk': {}}
        self.uid_mid = {('INBOX', 1): pg.MID, ('INBOX', 2): OTHER}
        self.flags = {1: [r'\Flagged'], 2: []}
        self.conn = Transport(self, deleted)
        self.selections = []

    def select(self, folder, readonly=False):
        self.selections.append((folder, readonly))
        return super().select(folder, readonly=readonly)


@unittest.skipUnless(pg.SOCKET, 'requires disposable decision PostgreSQL socket')
class FlagAnswerEffects(pg.DecisionFixture, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        with cls.admin.cursor() as cur:
            pass  # schema already installed by 001-baseline.sql

    def setUp(self):
        from dokimasia import i18n
        super().setUp()
        self.enterContext(i18n.use_language('nl'))
        self.enterContext(patch('dokimasia.cards.resolve_secret', return_value=pg.SECRET))
        self.server = http._ProxyFixture(('127.0.0.1', 0), ensure_schema=False, decision_access=pg.ACL,
                                         decision_writes=True, store_factory=lambda: pg.db('dokimasia_cards'))
        self.addCleanup(self.server.server_close)
        thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.server.shutdown)

    request = http.DecisionHTTP.request
    form = http.DecisionHTTP.form
    submit = http.DecisionHTTP.submit
    revert_fixture = history.ContractUpgradePg.revert_fixture

    def upgrade(self):
        self.install_review()

    def case(self, verdict='uncertain', *, investigated=True):
        self.query("UPDATE mail SET verdict=%s,decision_evidence=%s WHERE mailbox=%s", (verdict,
                   '{"floor":"review","investigation":{"summary":"TEST","verdict":"onbeslist"}}' if investigated else '{}', pg.MB))
        ident = self.mail()
        self.query("UPDATE decision SET source_folder='INBOX' WHERE id=%s", (ident,))
        return ident

    def poll(self, box):
        with closing(pg.db()) as conn:
            conn.autocommit = True
            return card_intents.apply_pending(conn, box, mailbox=pg.MB)

    def click(self, ident, action):
        form, cookie, confirmation = self.form(ident, action)
        code, headers, _ = self.submit(ident, form, cookie)
        self.assertEqual((code, headers['Location']), (303, f'/decisions/{ident}'))
        return confirmation, form, cookie

    def block(self):
        return self.query("SELECT mailbox,addr,kind_source,approved_by FROM contact WHERE kind='geblokkeerd'")

    def v3_case(self, verdict='uncertain', *, profile=None, uid=1):
        if not self.query("SELECT to_regclass('decision_review_result')")[0][0]:
            self.upgrade()
        mid = pg.MID if uid == 1 else f'<TEST-v3-{uid}@example.test>'
        if uid != 1:
            self.query("INSERT INTO mail(mailbox,uidvalidity,uid,from_addr,message_id,first_seen,status) VALUES(%s,17,%s,%s,%s,1,'classified')",
                       (pg.MB, uid, pg.ADDR, mid))
        evidence = json.loads(pg.LOCAL)
        if profile is not None:
            evidence['review_profile'] = profile
        self.query('UPDATE mail SET verdict=%s,decision_evidence=%s WHERE mailbox=%s AND uid=%s',
                   (verdict, json.dumps(evidence), pg.MB, uid))
        ident = self.mail(uid=uid, mid=mid)
        self.query("UPDATE decision SET source_folder='INBOX' WHERE id=%s", (ident,))
        return ident

    def snapshot(self):
        return {table: self.query(f'SELECT to_jsonb(t) FROM {table} t ORDER BY to_jsonb(t)::text')
                for table in ('mail', 'decision', 'decision_audit', 'card_action', 'contact', 'alerts',
                              'decision_review_result', 'research_ready')}

    @staticmethod
    def transport_state(box):
        return deepcopy((box.folders, box.flags, box.conn.deleted, box.calls, box.selections))

    def assert_v3_answer(self, ident, action, box, outcome, reason):
        from dokimasia import i18n
        path = f'/decisions/{ident}'
        before = self.snapshot()
        transport = self.transport_state(box)
        self.assertEqual(self.poll(box)['pending'], 0)
        with closing(pg.db('dokimasia_cards')) as conn:
            detail = decision_read.detail(conn, pg.ACL, pg.ROBIN, ident)
        effect = detail['choices'][action]
        self.assertEqual((effect['outcome'], effect['reason']), (outcome, reason))
        expected_tail = (
            i18n.t('review.valid_effect', lang='nl')
            if action == 'review_valid'
            else 'Geen blokkade, geen Junk-verplaatsing en geen rspamd-training.'
        )
        for page in (self.request(path)[2], self.form(ident, action)[2]):
            self.assertIn(escape(effect['text']), page)
            self.assertIn(escape(expected_tail), page)
            self.assertNotIn('Dit is spam — naar Junk', page)
        self.assertEqual(self.snapshot(), before)
        _, form, cookie = self.click(ident, action)
        receipt = self.request(path)[2]
        self.assertIn(escape(effect['text']), receipt)
        self.assertIn(f'<strong>{escape(effect["label"])}</strong>', receipt)
        self.assertEqual(self.query('''SELECT d.status,d.choice,d.mailbox,d.source_id,d.source_version,
            r.answer_contract,r.choice,r.outcome,r.reason,r.label,r.effect_text,
            a.action,a.result,a.applied_at IS NOT NULL,u.choice,u.result,u.mailbox,u.source_id,u.source_version,u.actor
            FROM decision d JOIN decision_review_result r ON r.decision_id=d.id AND r.effect_ref=d.effect_ref
            JOIN card_action a ON a.nonce=d.effect_ref AND a.mailbox=d.mailbox
            JOIN decision_audit u ON u.decision_id=d.id WHERE d.id=%s''', (ident,)),
            [('answered',action,pg.MB,detail['source_id'],detail['source_version'],
              'review_v4',action,outcome,reason,effect['label'],effect['text'],action,'review_saved',True,
              action,outcome,pg.MB,detail['source_id'],detail['source_version'],decisions.actor_for(pg.ROBIN, pg.SECRET))])
        after = self.snapshot()
        for table in ('mail', 'contact', 'alerts', 'research_ready'):
            self.assertEqual(after[table], before[table], table)
        self.assertEqual(len(after['decision_review_result']), len(before['decision_review_result']) + 1)
        self.assertEqual(self.submit(ident, form, cookie)[0], 303)
        if action == 'review_valid':
            # review_valid enqueues a guarded unflag_restore intent; on human-flagged mail without
            # $Dokimasia* ownership keyword, daemon safely skips without touching human flags.
            polled = self.poll(box)
            self.assertEqual(polled['pending'], 1)
            self.assertEqual(polled['skipped'], 1)
            self.assertEqual(box.flags, transport[1])
            self.assertEqual(box.folders, transport[0])
        else:
            self.assertEqual(self.poll(box)['pending'], 0)
            self.assertEqual(self.snapshot(), after)
            self.assertEqual(self.transport_state(box), transport)
        return receipt

    def test_spam_http_holds_and_blocks_without_touching_junk(self):
        ident = self.v3_case()
        box = FixtureMailbox(deleted={2})
        box.folders['Junk'] = {'<already-in-junk@example.test>': [42]}
        box.flags[1] = []
        self.assert_v3_answer(ident, 'review_valid', box, 'not_eligible', 'profile_missing')

    def test_legacy_hold_only_flags_the_target(self):
        self.assert_legacy_hold('uncertain')

    def test_legacy_phishing_hold_only_flags_the_target(self):
        self.assert_legacy_hold('phishing')

    def assert_legacy_hold(self, verdict):
        box = FixtureMailbox(deleted={2})
        box.folders['Junk'] = {'<already-in-junk@example.test>': [42]}
        box.flags[1] = []
        expected_folders = {'INBOX': {pg.MID: [1], OTHER: [2]},
                            'Junk': {'<already-in-junk@example.test>': [42]}}
        self.assertEqual(self.poll(box)['pending'], 0)
        self.assertEqual(box.calls, [])
        ident = self.legacy_intent(choice='flag_spam', action='hold', verdict=verdict)
        self.upgrade()
        queued = self.request(f'/decisions/{ident}')[2]
        blocked_before_poll = self.block()
        self.assertEqual(box.calls, [])
        self.assertEqual(self.poll(box)['applied'], 1)
        self.assertFalse({c[0] for c in box.calls} & {'COPY', 'SEARCH DELETED', 'STORE', 'EXPUNGE'}, box.calls)
        self.assertTrue(box.selections)
        self.assertEqual({folder for folder, _ in box.selections}, {'INBOX'})
        self.assertEqual(box.folders, expected_folders)
        self.assertEqual(box.conn.deleted, {2})
        self.assertIn(r'\Flagged', box.flags[1])
        self.assertEqual(box.flags[2], [])
        self.assertEqual(blocked_before_poll, [(pg.MB, pg.ADDR, 'human', 'card')])
        self.assertIn('In de wachtrij', queued)
        self.assertIn(SPAM_EXPLANATION, queued)
        self.assertEqual(self.query('''SELECT d.status,d.choice,f.choice,a.action,a.result,a.applied_at IS NOT NULL,u.result
            FROM decision d JOIN flag_dashboard f ON f.decision_id=d.id JOIN card_action a ON a.nonce=d.effect_ref
            JOIN decision_audit u ON u.decision_id=d.id'''),
            [('answered', 'flag_spam', 'flag_spam', 'hold', 'held', True, 'spam_hold_queued_and_sender_blocked')])
        self.assertEqual(self.block(), [(pg.MB, pg.ADDR, 'human', 'card')])

        receipt = self.request(f'/decisions/{ident}')[2]
        self.assertIn('De vlag is gezet.', receipt)
        self.assertIn(SPAM_EXPLANATION, receipt)
        self.assertEqual(self.request(f'/decisions/{ident}')[2], receipt)
        self.assertEqual(self.poll(box)['pending'], 0)
        self.assertEqual(self.query('SELECT count(*) FROM card_action'), [(1,)])

    def test_spam_button_and_confirmation_explain_no_training(self):
        for uid, profile, outcome, reason in ((1, None, 'not_eligible', 'profile_missing'),
                                               (2, PROFILE, 'learned', '')):
            with self.subTest(outcome=outcome):
                ident = self.v3_case(profile=profile, uid=uid)
                self.assert_v3_answer(ident, 'review_valid', FixtureMailbox(), outcome, reason)
                row = self.query('''SELECT sender,profile_v,pattern_key,comparison FROM decision_review_result
                                    WHERE decision_id=%s''', (ident,))
                expected = (pg.ADDR, 1, PROFILE['pattern_key'], review_feedback._comparison(PROFILE))
                self.assertEqual(row, [expected if profile else (None,)*4])

    def test_historical_spam_junk_receipt_still_reports_move(self):
        ident = self.legacy_intent(choice='flag_spam', result='junked', applied=True)
        snapshot = lambda: {table: self.query(f'SELECT to_jsonb(t) FROM {table} t ORDER BY to_jsonb(t)::text')
                            for table in ('mail', 'decision', 'decision_audit', 'card_action', 'contact', 'alerts')}
        before = snapshot()
        self.upgrade()
        self.install_review_v3()
        receipt = self.request(f'/decisions/{ident}')[2]
        self.assertIn('<strong>Naar Junk</strong>', receipt)
        self.assertIn('Verplaatst naar Junk en afzender geblokkeerd.', receipt)
        self.assertNotIn(SPAM_EXPLANATION, receipt)
        self.assertNotIn(SPAM_BUTTON, receipt)
        self.assertNotIn('data-choice=', receipt)
        self.assertEqual(self.request(f'/decisions/{ident}', pg.PARTNER)[0], 404)
        box = FixtureMailbox()
        self.assertEqual(self.poll(box)['pending'], 0)
        self.assertEqual(box.calls, [])
        self.assertEqual(snapshot(), before)

    def legacy_intent(self, *, choice='junk', action='junk', result='wacht', applied=False, verdict='uncertain'):
        """Stage historical pre-011 rows, never authorize an old HTTP choice."""
        ident = self.case(verdict, investigated=action == 'hold')
        nonce = f'TEST-committed-legacy-{ident}'
        audit = 'spam_hold_queued_and_sender_blocked' if action == 'hold' else result
        self.query('ALTER TABLE card_action DISABLE TRIGGER card_rejects_legacy_claim')
        self.query('ALTER TABLE decision DISABLE TRIGGER decision_requires_review_result')
        try:
            self.query('''INSERT INTO card_action(nonce,action,mailbox,addr,mid,source_folder,uidvalidity,uid,
                          minted_at,used_at,applied_at,result)
                          VALUES(%s,%s,%s,%s,%s,'INBOX',17,1,now(),now(),CASE WHEN %s THEN now() END,%s)''',
                       (nonce, action, pg.MB, pg.ADDR, pg.MID, applied, result))
            self.query("UPDATE decision SET status='answered',choice=%s,effect_ref=%s,answered_at=now() WHERE id=%s",
                       (choice, nonce, ident))
        finally:
            self.query('ALTER TABLE card_action ENABLE TRIGGER card_rejects_legacy_claim')
            self.query('ALTER TABLE decision ENABLE TRIGGER decision_requires_review_result')
        self.query('''INSERT INTO decision_audit(actor,mailbox,decision_id,kind,source_id,source_version,choice,result)
                      SELECT %s,mailbox,id,kind,source_id,source_version,choice,%s FROM decision WHERE id=%s''',
                   (pg.ROBIN.subject, audit, ident))
        if action == 'hold' or applied:
            self.query('''INSERT INTO contact(mailbox,addr,dom,kind,kind_source,approved_by,first_seen,last_seen)
                          VALUES(%s,%s,'example.test','geblokkeerd','human','card',now(),now())''', (pg.MB, pg.ADDR))
        return ident

    def test_other_deleted_uid_makes_safe_expunge_refuse(self):
        self.legacy_intent()
        self.upgrade()
        box = FixtureMailbox(deleted={2})
        self.assertEqual(self.poll(box)['failed'], 1)
        self.assertIn(('SEARCH DELETED', (1, 2)), box.calls)
        self.assertNotIn('EXPUNGE', [c[0] for c in box.calls])
        self.assertEqual(box.conn.deleted, {2})
        self.assertEqual(box.folders['INBOX'], {pg.MID: [1], OTHER: [2]})
        self.assertEqual(self.block(), [])
        self.assertEqual(box.folders['Junk'], {pg.MID: [101]})
        self.assertEqual(self.query('SELECT result,applied_at FROM card_action'), [('wacht', None)])
        self.assertEqual(self.poll(box)['failed'], 1)
        self.assertEqual(sum(c[0] == 'COPY' for c in box.calls), 1)
        self.assertEqual(box.conn.deleted, {2})
        self.assertEqual(self.block(), [])

    def test_phishing_http_holds_and_blocks_without_junk(self):
        ident = self.v3_case('phishing', profile=dict(PROFILE, veto=True))
        self.assert_v3_answer(ident, 'review_valid', FixtureMailbox(), 'not_eligible', 'hard_veto')
        self.assertEqual(self.query('SELECT verdict FROM mail'), [('phishing',)])

    def test_real_trusts_without_mailbox_intent(self):
        self.assert_v3_answer(self.v3_case(), 'review_valid', FixtureMailbox(), 'not_eligible', 'profile_missing')

    def test_unneeded_only_records_the_judgment(self):
        self.assertIn('Niet gegeven (zelf afhandelen)', self.assert_v3_answer(
            self.v3_case(), pg.NO_LEARN, FixtureMailbox(), 'no_learning', ''))
        self.assertIn('Oordeel opgeslagen', self.assert_v3_answer(
            self.v3_case(uid=2), 'review_valid', FixtureMailbox(), 'not_eligible', 'profile_missing'))

    def test_audit_failure_rolls_back_answer_effect_and_spam_block(self):
        ident = self.v3_case(profile=PROFILE)
        form, cookie, _ = self.form(ident, 'review_valid')
        before = self.snapshot()
        original = decisions._audit
        reached = []

        def fail_after_insert(*args, **kwargs):
            original(*args, **kwargs)
            reached.append(True)
            raise RuntimeError('TEST rollback after audit insert')

        with patch.object(decisions, '_audit', side_effect=fail_after_insert):
            self.assertEqual(self.submit(ident, form, cookie)[0], 500)
        self.assertEqual(reached, [True])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.query('SELECT status,choice,effect_ref FROM decision'), [('open', None, None)])
        self.assertEqual(self.query('SELECT choice FROM flag_dashboard'), [(None,)])
        for table in ('decision_audit', 'card_action', 'contact', 'decision_review_result'):
            self.assertEqual(self.query(f'SELECT count(*) FROM {table}'), [(0,)])
        self.assertEqual(self.poll(FixtureMailbox())['pending'], 0)
        self.assert_v3_answer(ident, 'review_valid', FixtureMailbox(), 'learned', '')

    def test_v3_cannot_authorize_junk_with_or_without_report(self):
        from dokimasia import decision_csrf
        old = self.case(investigated=False)
        ready = self.v3_case(uid=3)
        before = self.snapshot()
        box = FixtureMailbox()
        transport = self.transport_state(box)
        csrf = decision_csrf.issue(pg.SECRET, pg.ROBIN)
        cookie = decision_csrf.cookie_header(csrf).split(';', 1)[0]
        fields = dict(version='1', csrf=csrf, review_basis='0'*64)
        self.assertNotIn('<form', self.request(f'/decisions/{old}?confirm=review_spam')[2])
        self.assertEqual(self.submit(old,dict(fields,action=pg.SPAM),cookie)[1]['Location'],f'/decisions/{old}?unavailable')
        for ident in (old,ready):
            self.assertEqual(self.request(f'/decisions/{ident}?confirm=junk')[0],400)
            self.assertEqual(self.submit(ident,dict(fields,action='junk'),cookie)[0],400)
        self.assertEqual(self.snapshot(),before)
        self.assertEqual(self.poll(box)['pending'],0)
        self.assertEqual(self.transport_state(box),transport)

    def test_uninvestigated_junk_is_unchanged(self):
        ident = self.legacy_intent()
        self.upgrade()
        self.assertEqual(self.query('SELECT choice FROM decision'), [('junk',)])
        self.assertEqual(self.query('SELECT result FROM decision_audit'), [('wacht',)])
        self.assertEqual(self.query('SELECT action,result,applied_at FROM card_action'), [('junk', 'wacht', None)])
        self.assertEqual(self.block(), [])
        box = FixtureMailbox()
        with closing(pg.db()) as conn:
            conn.autocommit = True
            self.assertEqual(card_intents.apply_pending(conn, box, mailbox='partner@example.com')['pending'], 0)
        self.assertEqual(box.calls, [])
        self.assertEqual(self.poll(box)['applied'], 1)
        self.assertEqual(box.folders, {'INBOX': {OTHER: [2]}, 'Junk': {pg.MID: [101]}})
        self.assertEqual(self.block(), [(pg.MB, pg.ADDR, 'human', 'card')])
        self.assertIn('Verplaatst naar Junk en afzender geblokkeerd.', self.request(f'/decisions/{ident}')[2])
        calls = list(box.calls)
        self.assertEqual(self.poll(box)['pending'], 0)
        self.assertEqual(box.calls, calls)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
