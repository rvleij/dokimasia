"""Contract between the decision sites, bounded PG recorder and public report."""
from contextlib import closing
import json
import unittest
from unittest.mock import patch

from dokimasia import config, decision_history, decision_trace as trace, detection_packs
from dokimasia import diagnostics, telemetry, trace_schema
from tests.instance_fixture import module_hooks
from tests.test_decisions_pg import DecisionFixture, MB, SOCKET, db

setUpModule, tearDownModule = module_hooks()


class TraceTests(unittest.TestCase):
    def test_allowed_content_revisions_and_private_overrides(self):
        for saas, tactics in ((True, True), (True, False), (False, True)):
            revision = trace.pack_revision(detection_packs.load_saas_domains() if saas else (),
                                           detection_packs.load_tactic_packs() if tactics else ())
            self.assertIn(revision, trace_schema.PUBLIC_PACKS)
        with telemetry.capture() as events:
            with patch.object(trace, 'pack_revision', side_effect=AssertionError):
                trace.packs(config.DetectionPacksCfg(custom_saas_file='PRIVATE'), ['PRIVATE'], [])
            trace.model('classifier', 'PRIVATE')
            trace.model('classifier', 'gpt-4o-mini')
            trace.model('classifier', 'gpt-4o-mini-2024-07-18')
        self.assertEqual(events[0]['metrics']['packs'], 'custom')
        self.assertEqual([e['metrics']['model'] for e in events[1:]],
                         ['unknown', 'unknown', 'gpt-4o-mini-2024-07-18'])
        self.assertNotIn('PRIVATE', str(events))

    def test_unknowns_do_not_enter_a_batch_and_private_numbers_stay_local(self):
        with telemetry.capture() as events, telemetry.run(None, MB, 17, 1) as run:
            trace.check('payment_anchor', 'no_match', 'comparison_matched', baseline='matched',
                        confidence=.9311, spam_score=9.9, spam_threshold=8.1, threshold=.8888,
                        comparison='ge', met=True, explanation='PRIVATE', level=True)
            trace.check('PRIVATE', 'no_match', 'comparison_matched')
            trace.check('payment_anchor', 'error', 'PRIVATE')
            trace.check('payment_anchor', 'no_match', 'account_missing', confidence=float('nan'))
        self.assertTrue(run.partial)
        self.assertEqual(len(events), 2)
        self.assertNotIn('PRIVATE', json.dumps(run.events, allow_nan=False))
        fields = events[0]['metrics']
        self.assertNotIn('level', fields)
        self.assertEqual(fields['confidence'], .9311)
        public = trace_schema.public(fields)
        self.assertTrue(public['met'])
        self.assertEqual(public['confidence_band'], 'high')
        self.assertTrue({'confidence', 'threshold', 'spam_score', 'spam_threshold'}.isdisjoint(public))

    def test_batches_do_not_mutate_saved_rows_or_crowd_out_verdict(self):
        with telemetry.capture(), telemetry.run(None, MB, 17, 1) as run:
            for _ in range(10):
                trace.check('payment_anchor', 'no_match', 'comparison_matched')
            self.assertEqual(len(run.events), 1)
            run.saved = 1
            for _ in range(3500):
                trace.check('payment_anchor', 'no_match', 'comparison_matched')
            trace.check('ocr_coverage', 'error', 'inspection_failed')
            trace.transition('assessment', 'rule_floor', level=1)
            telemetry.event('verdict', 'ok', 0, level=1)
        self.assertEqual(len(run.events[0]['metrics']['checks']), 10)
        self.assertLessEqual(len(run.events), 256)
        self.assertTrue(run.partial)
        self.assertEqual([e['stage'] for e in run.events[-3:]], ['check', 'decision_transition', 'verdict'])
        self.assertLess(max(len(json.dumps(e['metrics'])) for e in run.events), 8192)

    def test_alternative_does_not_replace_first_warning_or_effective_floor(self):
        with telemetry.capture() as events:
            trace.transition('rule_floor', 'payment_iban_changed', before=0, after=1)
            trace.transition('rule_floor', 'dmarc_fail', before=1, after=2)
            with trace.evaluation('alternative'):
                trace.transition('rule_floor', 'lookalike_domain', before=0, after=3)
        summary = decision_history.summarize([dict(kind='initial', trace=events)])
        self.assertEqual(summary['first_warning']['reason'], 'payment_iban_changed')
        self.assertEqual(summary['rule_floor']['reason'], 'dmarc_fail')

    def test_revision_changes_use_prior_known_snapshot_for_same_role(self):
        def run(number, role, model):
            return dict(number=number, trace=[dict(stage='decision_context', metrics=dict(role=role, model=model))])
        models = sorted(trace_schema.PUBLIC_MODELS)
        runs = [run(1, 'classifier', models[0]), run(2, 'investigator', models[1]),
                run(3, 'classifier', 'unknown'), run(4, 'classifier', models[1])]
        decision_history.revisions(runs)
        self.assertTrue(all('revision_changes' not in row for row in runs[:-1]))
        self.assertEqual(runs[-1]['revision_changes'], [dict(field='model', previous=1)])

    def test_no_change_marker_links_to_clean_result_without_inventing_a_queue(self):
        def row(n, kind, events):
            return dict(number=n, kind=kind, attempt=None, outcome='ok', trace=events, coverage='recorded')
        dispatch = dict(stage='decision_transition',
                        metrics=dict(name='investigation_dispatch', queued=False, reason='no_change'))
        runs = {1: row(1, 'investigation', [dispatch]), 2: row(2, 'action', []), 3: row(3, 'outbox', [])}
        decision_history.correlate(runs, {}, [dict(run_id=i, job_id=500, decision_seq=None) for i in runs])
        self.assertEqual(runs[2]['cause'], 1)
        self.assertNotIn('cause', runs[3])
        self.assertEqual(runs[3]['coverage'], 'partial')

    def test_only_unique_same_job_parent_can_link_even_when_runs_interleave(self):
        by_run = {
            i: dict(number=i, kind=k, attempt=a, outcome=o, trigger='automatic', coverage='recorded')
            for i, k, a, o in [(1, 'initial', None, 'safe'), (2, 'initial', None, 'review'),
                               (3, 'investigation', 1, 'retry'), (4, 'investigation', 2, 'error'),
                               (5, 'outbox', None, 'applied')]
        }
        by_run[4]['trace'] = [dict(stage='decision_transition',
                                   metrics=dict(name='investigation_dispatch', queued=True))]
        links = [dict(run_id=i, job_id=33 if i != 2 else 77, decision_seq=None) for i in by_run]
        decision_history.correlate(by_run, {}, links)
        self.assertEqual([r.get('cause') for r in by_run.values()], [None, None, 1, 3, 4])
        links[1]['job_id'] = 33
        by_run[3].pop('cause')
        decision_history.correlate(by_run, {}, links)
        self.assertNotIn('cause', by_run[3])
        self.assertEqual(by_run[3]['coverage'], 'partial')


@unittest.skipUnless(SOCKET, 'requires disposable decision PostgreSQL socket')
class HistoricalTracePg(DecisionFixture, unittest.TestCase):
    def setUp(self):
        super().setUp()
        self.query('TRUNCATE analysis_message RESTART IDENTITY CASCADE')
        self.reader = self.enterContext(closing(db('dokimasia_cards')))

    def read(self):
        return diagnostics.lookup(self.reader, ['child1'], 'M-1')

    def test_original_thresholds_revisions_and_result_survive_policy_changes(self):
        with closing(db()) as conn, telemetry.run(conn, MB, 17, 1):
            trace.context(investigator=True, mode='flag_only')
            trace.model('classifier', 'gpt-4o-mini-2024-07-18')
            trace.check('gate_low_confidence', 'no_match', 'comparison_not_met',
                        confidence=.9143, threshold=.838, comparison='lt', met=False)
            telemetry.checkpoint()
            trace.transition('review_selection', 'no_gate_matched', queued=False)
            trace.transition('assessment', 'no_warning', level=0, verdict='safe')
        history = self.read()
        with patch('dokimasia.policy.decide', side_effect=AssertionError), \
                patch('dokimasia.baseline.Baseline.lookup', side_effect=AssertionError), \
                patch('dokimasia.classify.call', side_effect=AssertionError), \
                patch('dokimasia.config.effective_detection_packs', side_effect=AssertionError):
            self.assertEqual(self.read(), history)
        self.assertFalse(history['partial'])
        run = history['runs'][0]
        self.assertEqual([item['seq'] for item in run['trace']], [1, 2, 3, 4, 5])
        self.assertEqual(run['trace'][2]['metrics']['threshold'], .838)
        self.assertIn('gpt-4o-mini-2024-07-18', history['report'])
        self.assertIn('confidence_band=high', history['report'])
        self.assertIn('no_gate_matched', history['report'])
        for value in ('.9143', '.838', 'M-1', 'flag_only', MB):
            self.assertNotIn(value, history['report'])
        self.assertIsNone(diagnostics.lookup(self.reader, ['partner'], 'M-1'))
        self.query("""UPDATE analysis_event SET metrics = '{"checks":[["no_match",{"name":"PRIVATE"}]]}'
                   WHERE stage='check'""")
        damaged = self.read()
        self.assertNotIn('PRIVATE', str(damaged))
        self.assertTrue(damaged['partial'])

    def test_legacy_and_interrupted_history_do_not_claim_checks_were_negative(self):
        with closing(db()) as conn, telemetry.run(conn, MB, 17, 1):
            telemetry.event('trigger', 'ok', 0, gates=[])
        old = self.read()
        self.assertTrue(old['partial'])
        self.assertEqual(old['runs'][0]['coverage'], 'legacy')
        self.assertEqual(old['summary'], {})
        self.assertNotIn('no_gate_matched', old['report'])
        self.query("UPDATE analysis_run SET outcome='running', partial=FALSE")
        self.assertEqual(self.read()['runs'][0]['coverage'], 'partial')
