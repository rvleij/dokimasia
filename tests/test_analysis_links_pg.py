"""Local causal joins on disposable PostgreSQL, including mixed deployment."""
from contextlib import closing
from dataclasses import replace
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from dokimasia import card_intents, decisions, diagnostics, instance, main, profile_actions, telemetry
from tests import test_rank4_pg as rank4
from tests.gap_fixtures import config
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import ACL, LOCAL, MB, ROBIN, ROOT, SECRET, SOCKET, DecisionFixture, db, offer
from tests.test_profile_observation_pg import BOX, ProfileFixture

setUpModule, tearDownModule = module_hooks()


def answer(ident, choice):
    with closing(db('dokimasia_cards')) as conn:
        return decisions.answer(conn, acl=ACL, principal=ROBIN, key=SECRET, decision_id=ident,
                                version=1, action=choice, review_basis=offer(ident, choice))['state']


class TimelinePrecision(unittest.TestCase):
    def test_human_precedes_card_worker_in_same_millisecond(self):
        from datetime import datetime, timedelta, timezone
        start = datetime.now(timezone.utc)
        for micros in (200, 201):
            rows = [dict(ref=1, run_id=key, started_at=start + timedelta(microseconds=offset),
                         duration_ms=0, kind=kind, trigger_code=kind, outcome='ok',
                         version='1', partial=False, attempt=1)
                    for key, offset, kind in [('worker', micros, 'card_intent'), ('first', 0, 'initial')]]
            human = dict(seq=1, occurred_at=start + timedelta(microseconds=200),
                         choice='review_valid', result='accepted')
            with patch.object(diagnostics, '_query', side_effect=[rows, [], [human], []]):
                runs = diagnostics.history(None, MB, 17, 1)['runs']
            self.assertEqual([r['kind'] for r in runs], ['initial', 'human', 'card_intent'])
            self.assertTrue(all('started' not in r and r['offset_ms'] == 0 for r in runs))


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class AnalysisLinksPg(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.query('TRUNCATE analysis_message, investigator_job RESTART IDENTITY CASCADE')
        self.query('UPDATE mail SET decision_evidence=%s', (LOCAL,))
        self.ident = self.mail()
        self.reader = self.enterContext(closing(db('dokimasia_cards')))

    def deep(self):
        response = decisions.request_deep_investigation(
            self.reader, acl=ACL, principal=ROBIN, key=SECRET, decision_id=self.ident)
        self.assertEqual(response['state'], 'queued')

    def drain(self, enqueue=None):
        box = Mock()
        box.conn.noop.return_value = ('OK', [])
        box.conn.uid.return_value = ('OK', [])
        box.select.return_value = 17
        return card_intents.apply_pending(
            SimpleNamespace(db=self.admin, dsn=self.admin.dsn), box, mailbox=MB, cfg=config(MB),
            enqueue_investigator=enqueue,
        )

    def test_exact_card_requests_and_committed_job_without_exposing_receipts(self):
        with telemetry.run(self.admin, MB, 17, 1):
            pass
        self.deep()
        self.assertEqual(self.drain(main._enqueue_human_investigation)['applied'], 1)
        self.assertEqual(answer(self.ident, 'review_valid'), 'accepted')
        self.assertEqual(self.drain()['skipped'], 1)
        job, = self.query('SELECT job_id FROM investigator_job')[0]
        with self.reader, self.reader.cursor() as cur:
            cur.execute("""SELECT has_table_privilege(oid,'SELECT'),
                                  has_any_column_privilege(oid,'INSERT,UPDATE,REFERENCES'),
                                  has_table_privilege(oid,'DELETE,TRUNCATE,TRIGGER'),
                                  'security_barrier=true'=ANY(reloptions)
                           FROM pg_class WHERE oid='portal_analysis_links'::regclass""")
            self.assertEqual(cur.fetchone(), (True, False, False, True))
            cur.execute("""SELECT d.choice, l.job_id
                           FROM portal_analysis_links l JOIN portal_analysis_decisions d
                             ON (d.mailbox,d.ref,d.seq)=(l.mailbox,l.ref,l.decision_seq)
                           WHERE l.mailbox=%s ORDER BY d.seq""", (MB,))
            self.assertEqual(cur.fetchall(), [('deep_investigate', job), ('review_valid', None)])
            cur.execute('SELECT * FROM portal_analysis_links LIMIT 0')
            self.assertEqual([col.name for col in cur.description],
                             ['ref', 'mailbox', 'run_id', 'job_id', 'decision_seq'])
        analysis = diagnostics.lookup(self.reader, ['child1'], f'#{self.ident}')
        self.assertEqual([(r['kind'], r.get('cause')) for r in analysis['runs']], [
            ('initial', None), ('human', None), ('card_intent', 2), ('human', None), ('card_intent', 4)])
        stored = str(self.query('SELECT * FROM analysis_run')) + str(self.query('SELECT * FROM analysis_event'))
        for nonce, link in self.query('SELECT nonce,card_link FROM card_action'):
            self.assertNotIn(nonce, stored)
            self.assertNotIn(nonce, str(analysis))
            if link:
                self.assertNotIn(link, str(analysis))
        self.query("UPDATE analysis_run SET started_at=now()-interval '31 days'")
        with closing(db()) as conn, conn:
            telemetry.cleanup(conn, 30)
        self.assertEqual(self.query('SELECT * FROM portal_analysis_links'), [])
        self.assertEqual(self.query('SELECT count(*) FROM decision_audit'), [(2,)])

    def test_failed_commit_never_claims_an_enqueue_and_link_outage_does_not_repeat_one(self):
        self.deep()
        self.query("""CREATE FUNCTION reject_test_job() RETURNS trigger LANGUAGE plpgsql
                      AS $$ BEGIN RAISE EXCEPTION 'TEST commit failure'; END $$;
                      CREATE CONSTRAINT TRIGGER reject_test_job AFTER INSERT ON investigator_job
                      DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION reject_test_job()""")
        try:
            with patch.object(telemetry, 'bind_job') as bind:
                self.assertEqual(self.drain(main._enqueue_human_investigation)['failed'], 1)
                bind.assert_not_called()
            self.assertEqual(self.query('SELECT job_id, partial FROM analysis_run'), [(None, True)])
            self.assertEqual(self.query("SELECT outcome,metrics ? 'queued' FROM analysis_event WHERE stage='enqueue'"),
                             [('uncertain', False)])
            self.assertEqual(self.query('SELECT count(*) FROM investigator_job'), [(0,)])
            self.assertEqual(self.query('SELECT result FROM card_action'), [('wacht',)])
        finally:
            self.query('DROP TRIGGER reject_test_job ON investigator_job; DROP FUNCTION reject_test_job()')
        with patch.object(telemetry, 'bind_job', side_effect=RuntimeError('PRIVATE_ERROR')):
            self.assertEqual(self.drain(main._enqueue_human_investigation)['applied'], 1)
        self.assertEqual(self.drain(main._enqueue_human_investigation)['pending'], 0)
        self.assertEqual(self.query('SELECT count(*) FROM investigator_job'), [(1,)])

    def test_never_infer_by_order_or_delivery_key_alone(self):
        self.deep()
        key, = self.query('SELECT card_link FROM card_action')[0]
        # An unrelated request with the very same delivery and choice.
        self.query("""INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
                      SELECT 'OTHER',mailbox,kind,source_id,source_version,decision_id,choice,result
                      FROM decision_audit""")
        for mailbox, uv, uid, link in ((MB, 17, 1, None), (MB, 18, 1, key),
                                       (MB, 17, 2, key), ('partner@example.com', 17, 1, key)):
            with telemetry.run(self.admin, mailbox, uv, uid, kind='card_intent', card_link=link):
                pass
        self.assertEqual(self.query('SELECT decision_seq FROM portal_analysis_links'), [(None,)]*4)
        self.drain()
        self.assertEqual(self.query('SELECT decision_seq FROM portal_analysis_links WHERE decision_seq IS NOT NULL'),
                         [(1,)])

    def test_disabled_keeps_unlinked_business_audit(self):
        inst = instance.current_instance()
        with patch.object(instance, 'current_instance', return_value=replace(
                inst, telemetry=replace(inst.telemetry, enabled=False))):
            self.deep()
            self.assertEqual(self.drain()['skipped'], 1)
        self.assertEqual(self.query('SELECT choice,card_link FROM decision_audit'), [('deep_investigate', None)])
        self.assertEqual(self.query('SELECT card_link FROM card_action'), [(None,)])
        self.assertEqual(self.query('SELECT * FROM analysis_run'), [])

    def test_optional_link_failure_does_not_skip_or_duplicate_the_required_audit(self):
        self.query('ALTER TABLE decision_audit ADD CONSTRAINT test_outage CHECK (card_link IS NULL)')
        try:
            self.deep()
            self.assertEqual(self.query('SELECT choice,card_link FROM decision_audit'), [('deep_investigate', None)])
            self.assertEqual(self.query('SELECT result,card_link FROM card_action'), [('wacht', None)])
        finally:
            self.query('ALTER TABLE decision_audit DROP CONSTRAINT test_outage')

    def test_pre_010_writes_and_drain_still_work_and_migration_is_repeatable(self):
        sql = (ROOT / 'deploy/sql/010-decision-links.sql').read_text()
        self.query('''DROP VIEW portal_analysis_links;
                      ALTER TABLE card_action DROP COLUMN card_link;
                      ALTER TABLE decision_audit DROP COLUMN card_link;
                      ALTER TABLE analysis_run DROP COLUMN card_link, DROP COLUMN profile_action_id''')
        try:
            self.deep()
            self.assertEqual(self.drain()['skipped'], 1)
            self.assertEqual(self.query('SELECT choice FROM decision_audit'), [('deep_investigate',)])
        finally:
            self.query(sql)
        self.query(sql)
        self.assertEqual(self.query('SELECT decision_seq FROM portal_analysis_links'), [(None,)])


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class ProfileLinksPg(ProfileFixture, unittest.TestCase):
    def test_move_and_correction_use_original_delivery_but_distinct_causes(self):
        self.query('TRUNCATE analysis_message RESTART IDENTITY CASCADE')
        self.query("""INSERT INTO profile_manual_gate(mailbox,mode,actor,reason)
                      VALUES(%s,'spam_restore','TEST','TEST')""", (BOX,))
        ident, raw = rank4.Rank4Pg.question(self)
        wire = rank4.Wire(raw)
        for choice in ('review_spam', 'restore_inbox'):
            self.assertEqual(answer(ident, choice), 'accepted')
            with wire.mailbox() as box:
                profile_actions.drain(self.dsn, config(), box)
        self.assertEqual(self.query("""SELECT r.uidvalidity,r.uid,r.outcome,d.choice
                     FROM portal_analysis_links l JOIN portal_analysis_runs r USING(mailbox,ref,run_id)
                     JOIN portal_analysis_decisions d ON (d.mailbox,d.ref,d.seq)=(l.mailbox,l.ref,l.decision_seq)
                     WHERE l.mailbox=%s ORDER BY r.started_at""", (BOX,)),
                         [(1, 11, 'succeeded', 'review_spam'), (1, 11, 'succeeded', 'restore_inbox')])
        self.query("""INSERT INTO decision_audit(actor,mailbox,kind,source_id,source_version,decision_id,choice,result)
                      SELECT 'OTHER',mailbox,kind,source_id,source_version,decision_id,choice,result
                      FROM decision_audit WHERE choice='review_spam'""")
        self.assertEqual(self.query('''SELECT decision_seq IS NULL FROM portal_analysis_links l
                         JOIN analysis_run r ON l.run_id=r.id ORDER BY r.profile_action_id'''),
                         [(True,), (False,)])
