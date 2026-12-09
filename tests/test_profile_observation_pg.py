"""P0 against the decision suite's disposable PG socket. No live server source."""
from contextlib import closing
from datetime import datetime, timedelta, timezone
import importlib.util
import os
from pathlib import Path
import unittest
from unittest.mock import patch

from dokimasia import features, main, profile_learning as learning, profile_observation as obs
from dokimasia.store import Store, run_schema_startup
from tests.test_decisions_pg import DecisionFixture, ROOT, SOCKET, db
from tests.test_shape_risk import config, message, model, run

BOX = obs.PILOT or 'robin@example.com'
UV = 1  # gap_fixtures.run selects this generation
SOURCE = 'TEST-receiver-final'
SENT = 'TEST-authenticated-submission'
SQL = 'SELECT 1'  # 001-baseline.sql already installed by DecisionFixture
RSPEC = importlib.util.spec_from_file_location('profile_report_script', ROOT / 'scripts/dokimasia-profile-report.py')
assert RSPEC and RSPEC.loader
report_module = importlib.util.module_from_spec(RSPEC)
RSPEC.loader.exec_module(report_module)


def now():
    return datetime.now(timezone.utc)


class ProfileFixture(DecisionFixture):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.install_review()
        pass  # 001-baseline.sql already installed by DecisionFixture

    def setUp(self):
        self.query('''TRUNCATE profile_match_shadow,profile_evidence_stop,profile_evidence,profile_reconciliation,
              profile_source_window,profile_observation,profile_delivery_alias,profile_delivery,profile_scope,
              decision_review_result,decision_audit,decision,research_ready,alerts,mail,card_action,contact,meta,
              escalations,ledger_reputation,ledger_novelty_ok,flag_deepening RESTART IDENTITY CASCADE''')
        self.cutoff = now() - timedelta(days=7)
        self.query('INSERT INTO mailbox(addr) VALUES (%s) ON CONFLICT DO NOTHING', (BOX,))
        self.query('INSERT INTO profile_scope(mailbox,cutoff,delivery_namespace,submission_namespace) VALUES (%s,%s,%s,%s)',
                   (BOX,self.cutoff,SOURCE,SENT))
        with closing(db()) as c:
            self.dsn = c.dsn
        self.collector = obs.Collector(self.dsn, BOX)

    def event(self, uid, *, name=None, at=None, aliases=None, disposition='stored', edge=True):
        return dict(id=name or f'TEST-delivery-{uid}', at=at or now(), mailbox=BOX, disposition=disposition,
                    aliases=[('INBOX',UV,uid)] if aliases is None else aliases,
                    edge_auth=['pass']*3 if edge else None)

    def ingest(self, events, *, start=None, end=None, before='TEST-start', after='TEST-end', status='complete'):
        start = start or min(e['at'] for e in events)
        end = end or max(e['at'] for e in events) + timedelta(microseconds=1)
        with obs.transaction(self.dsn) as cur:
            obs.ingest_delivery_window(cur, BOX, SOURCE, start=start, end=end, before=before, after=after, status=status, events=events)
        return start,end

    def alias_for(self, uid, folder='INBOX', uv=UV):
        return self.query('SELECT observation_id FROM profile_delivery_alias WHERE mailbox=%s AND folder=%s AND uidvalidity=%s AND uid=%s',
                          (BOX,folder,uv,uid))[0][0]

    def see(self, uid, *, alias=None, stamp=True, body='TEST issue', sig=None, verdict=None, isolated=False,
            protected=False, sender='newsletter@example.org'):
        alias = alias or ('INBOX',UV,uid)
        m = features.parse_message(message(uid, body, sender=sender))
        if not stamp:
            del m['Authentication-Results']
        with obs.transaction(self.dsn) as cur:
            ident = obs.observe_alias(cur, BOX, alias)
            learning.record_assessment(cur, BOX, ident, msg=m, facts=features.sender_facts(m, ()),
                signals=sig or {}, verdict=verdict or model(), payment={}, attachments=False, vt=[], authserv='mail.example.com',
                max_links=20, ordinary_action='flag_only' if isolated else 'none', isolated=isolated, protected=protected)
        return ident

    def report(self, start, end):
        with obs.transaction(self.dsn, readonly=True) as cur:
            return report_module.report(cur,BOX,start,end)


@unittest.skipUnless(SOCKET, 'requires disposable decision socket')
class ObservationPg(ProfileFixture, unittest.TestCase):
    def test_final_server_events_replay_and_partial_denominator(self):
        start = now() - timedelta(hours=1)
        end = start + timedelta(minutes=30)
        at = start + timedelta(minutes=1)
        events = [
            self.event(1,at=at,aliases=[('INBOX',UV,1),('Archive',13,29)]),  # moved between polls
            self.event(2,at=at,aliases=[('INBOX',UV,2)]),                  # same Message-ID on new delivery
            self.event(3,at=at,aliases=[('Junk',2,3)]),                   # direct Sieve destination
            self.event(4,at=at,aliases=[],disposition='accepted_no_copy'),
            self.event(5,at=at,aliases=[('Projects',2,9)]),               # mailbox proven despite envelope alias
            self.event(6,at=at,aliases=[],disposition='copy'),
            self.event(7,at=at,aliases=[],disposition='outbound'),
            self.event(8,at=at,aliases=[],disposition='append'),
            self.event(9,at=at,aliases=[],disposition='rejected'),
        ]
        self.collector.alias('INBOX',UV,1)  # provisional exact alias can be promoted
        one = self.alias_for(1)
        for _ in range(2):
            self.ingest(events,start=start,end=end)
        self.assertEqual(one,self.alias_for(1, 'INBOX'))
        self.assertEqual(one,self.alias_for(29, 'Archive',13))
        self.assertNotEqual(one,self.alias_for(2))
        self.see(1)
        self.collector.alias('INBOX',UV,2)
        self.collector.note(self.alias_for(2),'duplicate_unbound',mid=obs.mid_digest('<shape-1@example.org>'))
        report = self.report(start,end)
        self.assertEqual(report['status'],'dekking_bewezen')
        self.assertEqual(report['afgeleverd'],5)
        self.assertEqual(report['quality'],dict(vergelijkbaar=1,partieel=1,onbekend=3,niet_geregistreerd=0))
        self.assertEqual(report['reasons']['filtered_passive'],1)
        self.assertEqual(report['reasons']['copy_not_observed'],2)
        self.assertEqual(report['reasons']['duplicate_unbound'],1)
        self.assertNotEqual(self.collector.alias('INBOX',UV+1,1),one)
        with self.assertRaises(ValueError):
            self.ingest(events[:-1],start=start,end=end)
        extended = end + timedelta(minutes=10)
        self.ingest([],start=end,end=extended,before='TEST-end',after='TEST-gap',status='retention_gap')
        gap = self.report(start,extended)
        self.assertIsNone(gap['afgeleverd'])
        self.assertIn('retention_gap',{r['reason'] for r in gap['missing']})
        self.assertEqual(self.report(start, extended + timedelta(minutes=3))['status'],'dekking_onbewezen')

    def test_conflict_does_not_reassign_existing_alias(self):
        self.ingest([self.event(11)])
        first = self.alias_for(11)
        self.ingest([self.event(11,name='TEST-different-delivery')])
        self.assertEqual(self.alias_for(11),first)
        self.assertEqual(self.query("SELECT count(*) FROM profile_delivery WHERE delivery_id IS NOT NULL"),[(2,)])
        self.assertEqual(self.query("SELECT count(*) FROM profile_reconciliation WHERE reason='source_identity_conflict'"),[(2,)])

    def test_intake_registers_before_fetch_and_retains_failure_and_duplicate(self):
        s = Store(self.dsn)
        self.addCleanup(s.close)
        cfg = config(BOX)
        s.set_uidvalidity(BOX,UV)
        class BadFetch:
            def fetch_raw(_, uid):
                self.assertTrue(self.alias_for(uid))
                raise OSError('TEST fixture')
        with self.assertRaises(OSError):
            main.process_uid(cfg,s,BadFetch(),10,dry_run=False)
        with patch.object(features,'parse_message',side_effect=ValueError('TEST parse')):
            class Raw:
                def fetch_raw(_, uid):
                    self.assertTrue(self.alias_for(uid))
                    return b'TEST'
            with self.assertRaises(ValueError):
                main.process_uid(cfg,s,Raw(),11,dry_run=False)
        with patch('dokimasia.virustotal.lookup',return_value=[]):
            run(s,cfg,message(12,'TEST content'),uid=12,verdict=model())
            repeated = run(s,cfg,message(12,'TEST content'),uid=13,verdict=model())
            changed = run(s,cfg,message(12,'TEST changed content'),uid=15,verdict=model())
            with patch('dokimasia.policy.bypass_reason',return_value='TEST bypass'):
                run(s,cfg,message(14,'TEST monitoring'),uid=14,verdict=model())
        self.assertEqual((repeated['modelcalls'], changed['modelcalls']), (0, 1))
        self.assertEqual(len({self.alias_for(uid) for uid in (12, 13, 15)}), 3)
        self.assertEqual(self.query('SELECT uid,status FROM mail WHERE uid IN (12,13,15) ORDER BY uid'),
                         [(12,'classified'), (13,'duplicate'), (15,'classified')])
        self.assertEqual(self.query("""SELECT DISTINCT ON (a.uid) a.uid,s.quality,s.reason FROM profile_observation s
                     JOIN profile_delivery_alias a USING(mailbox,observation_id) ORDER BY a.uid,s.snapshot_id DESC"""),
            [(10,'partieel','fetch_error'),(11,'partieel','parse_error'),(12,'partieel','auth_unproven'),
             (13,'partieel','duplicate_unbound'),(14,'partieel','bypass'),(15,'partieel','auth_unproven')])

    def test_no_scope_no_writes_and_role_denied(self):
        self.assertIsNone(obs.Collector(self.dsn,'partner@example.com').alias('INBOX',UV,1))
        with closing(db('dokimasia_cards')) as c, c.cursor() as cur, self.assertRaisesRegex(Exception,'permission denied'):
            cur.execute('SELECT * FROM profile_evidence')
        self.assertEqual(self.query('SELECT count(*) FROM profile_delivery'),[(0,)])


V3_ASSET = Path(os.environ.get('DOKIMASIA_PROFILE_TEST_012', ROOT / 'deploy/sql/__retired_012__.sql'))


@unittest.skipUnless(SOCKET and V3_ASSET.is_file(), 'requires disposable socket and the separate 012 asset')
class ProfileSchemaOrderPg(DecisionFixture, unittest.TestCase):
    # Run against the exact sibling SQL, not a copy embedded in this feature.
    def setUp(self):
        pass

    def test_011_012_013_both_orders(self):
        v3 = V3_ASSET.read_text()
        for v3_first in (True, False):
            with self.subTest(v3_first=v3_first):
                # New scratch decision schema per ordering; neither order does a 011 downgrade.
                cls = type(self)
                cls.admin.close()
                cls.setUpClass()
                cls.install_review(predecessor=True)
                # In the 013-first case also re-apply while still on 011 only.
                order = (v3,SQL,SQL) if v3_first else (SQL,SQL,v3,SQL)
                for ddl in order:
                    run_schema_startup(cls.admin, lambda cur: cur.execute(ddl))
                self.assertEqual(self.query("""SELECT to_regclass('profile_match_shadow') IS NOT NULL,
                        EXISTS (SELECT FROM pg_constraint WHERE conrelid='decision_review_result'::regclass
                        AND conname='decision_review_result_contract_check')"""),[(True,True)])
                self.assertEqual(self.query("SELECT has_table_privilege('dokimasia_cards','profile_evidence','SELECT')"),[(False,)])

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
