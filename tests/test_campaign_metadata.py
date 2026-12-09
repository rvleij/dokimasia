"""Offline behavioral contracts. Baseline fails assertions, not new-module imports."""
import concurrent.futures
import contextlib
import io
import json
import pathlib
import tempfile
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from tests._fake_store import Store
from dokimasia import main, config

DAY = 86400
NOW = 1800000000.0
SHAPE = 'v1:a0:l0:r0'


class CampaignTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(pathlib.Path(self.tmp.name)/'test.sqlite')
        self.s = Store(self.path)
        self.s.mailbox = 'child@example.invalid'
        self.s.set_uidvalidity(self.s.mailbox, 1)
        self.uid = 0

    def tearDown(self):
        self.s.close()
        self.tmp.cleanup()

    def method(self, name):
        value = getattr(self.s, name, None)
        self.assertTrue(callable(value), 'production ledger must implement '+name)
        return value

    def campaign(self, mid, now=NOW, domain='example.invalid', shape=SHAPE, write=True):
        return self.method('campaign_metadata')(domain, shape, mid, now=now, write=write)

    def event(self, stamp, mid=None, status='classified', addr='sender@example.invalid'):
        self.uid += 1
        mid = mid or '<test-%d@example.invalid>' % self.uid
        self.s.mark_seen(self.s.mailbox, self.uid, mid, status=status, from_addr=addr)
        self.s._write('UPDATE mail SET first_seen=? WHERE mailbox=? AND uid=?', (stamp, self.s.mailbox, self.uid))

    def anomaly(self, mid='<current@example.invalid>', now=NOW):
        return self.method('correspondent_anomalies')('sender@example.invalid', mid, now=now)

    def seed_prior(self):
        for i in range(14):
            self.event(NOW-(i+2)*DAY)

    def test_two_unknown_approaches_one_ref_independent_judgments_same_tracer(self):
        from tests.gap_fixtures import config as make_cfg, run
        from dokimasia.classify import Verdict
        mid = '<TEST-campaign-shared-tracer@example.invalid>'
        raw = ('From: sender@a.example.co.in\nMessage-ID: '+mid+'\n'
               'Subject: TEST private proposal\n\nHello Robin, can you reply?').encode()
        safe, review = 'robin@example.com', 'child2@example.com'
        results = []
        # Process review first: the safe delivery really encounters an existing tracer.
        for uid, mailbox, level in ((402, review, 'review'), (401, safe, 'safe')):
            result = run(self.s, make_cfg(mailbox), raw, uid=uid, history=0, sent=0,
                         verdict=Verdict(verdict=level, confidence=1, category='personal', reasons=['TEST own model']))
            self.assertEqual(result['modelcalls'], 1)
            results.append(result)
        rows = self.s._rows('SELECT * FROM mail ORDER BY uid')
        self.assertEqual([(r['mailbox'], r['uidvalidity'], r['uid'], r['message_id'], r['verdict']) for r in rows],
                         [(safe, 1, 401, mid, 'safe'), (review, 1, 402, mid, 'review')])
        refs = [json.loads(r['decision_evidence'])['campaign_metadata']['shared_dossier_ref'] for r in rows]
        self.assertEqual(refs[0], refs[1])
        observations = self.s._rows('SELECT mailbox,message_token,ref FROM campaign_observations ORDER BY mailbox')
        self.assertEqual([(o['mailbox'], o['ref']) for o in observations], [(review, refs[0]), (safe, refs[0])])
        shared = self.s._rows('SELECT * FROM shared_campaigns')
        self.assertEqual(len(shared), 1)
        self.assertEqual(set(shared[0]), {'ref', 'sender_domain', 'shape', 'anchored_at'})
        self.assertEqual(shared[0]['ref'], refs[0])
        self.assertEqual([(r['mailbox'], r['message_id'], r['model_verdict'])
                          for r in self.s._rows('SELECT * FROM escalations')], [(review, mid, 'review')])
        with tempfile.TemporaryDirectory() as isolated:
            control = Store(str(pathlib.Path(isolated) / 'isolated.sqlite'))
            try:
                isolated_safe = run(control, make_cfg(safe), raw, uid=401, history=0, sent=0,
                                    verdict=Verdict('safe', 1, 'personal', reasons=['TEST own model']))
                self.assertEqual(control.pending_escalations(), [])
            finally:
                control.close()
        with_campaign = results[1]
        self.assertEqual(with_campaign['action'], isolated_safe['action'])
        self.assertEqual(with_campaign['signals']['floor'], isolated_safe['signals']['floor'])
        self.assertEqual(with_campaign['signals']['hits'], isolated_safe['signals']['hits'] + [
            'metadata campaign also observed in another mailbox (not a trust verdict)'])
        self.assertEqual(with_campaign['signals'].get('raises'), isolated_safe['signals'].get('raises'))
        self.assertEqual(with_campaign['action'], 'none')
        self.assertEqual(self.s._rows('SELECT * FROM ledger_reputation'), [])
        self.s.mailbox = 'robin@example.com'
        self.s.set_correspondent('sender@a.example.co.in', 9, 30)
        self.s.mailbox = 'child2@example.com'
        self.assertEqual(self.s.correspondent('sender@a.example.co.in'), {'sent_to':0,'heard_from':0})

    def test_two_independent_payment_warnings_share_metadata_not_work(self):
        from tests.gap_fixtures import NEW_IBAN, OLD_IBAN, SENDER, config, invoice, run

        expected = [(box, 1, uid, f'<payment-trace-{uid}@test>') for box, uid in (
            ('robin@example.com', 401), ('child2@example.com', 402))]
        for box, validity, uid, mid in expected:
            self.s.mailbox = box
            self.s.verify_payment_anchor(SENDER, OLD_IBAN, verified_by='TEST', source_message_id='<anchor@test>')
            r = run(self.s, config(box), invoice(NEW_IBAN, mid=mid), uid=uid)
            self.assertEqual(r['modelcalls'], 1)
            self.assertEqual(r['signals']['floor'], 'review')
            self.assertTrue(r['signals']['payment']['changed'])
            self.assertEqual(len(self.s.pending_alerts()), 1)
            self.assertEqual([a['iban'] for a in self.s.payment_anchors(SENDER)], [OLD_IBAN])
        rows = self.s._rows('SELECT * FROM escalations ORDER BY uid')
        self.assertEqual([(r['mailbox'], r['uidvalidity'], r['uid'], r['message_id']) for r in rows], expected)
        self.assertEqual(len({r['id'] for r in rows}), 2)
        evidence = [json.loads(r['decision_evidence']) for r in rows]
        self.assertTrue(all(e['payment']['changed'] and e['effective_level'] >= 1 for e in evidence))
        self.assertEqual(len({e['campaign_metadata']['shared_dossier_ref'] for e in evidence}), 1)
        self.assertEqual(self.s._rows('SELECT * FROM ledger_reputation'), [])
        self.assertEqual(len(self.s._rows('SELECT * FROM shared_campaigns')), 1)

    def test_shared_reference_scoped_traces_no_reputation(self):
        first = self.campaign('<child-private@example.invalid>')
        self.assertFalse(first['cross_mailbox'])
        self.s.mailbox = 'parent@example.invalid'
        second = self.campaign('<parent-private@example.invalid>', NOW+1)
        self.assertEqual(first['shared_dossier_ref'], second['shared_dossier_ref'])
        self.assertTrue(second['cross_mailbox'])
        self.assertNotIn('child', json.dumps(second))
        self.assertNotIn('private', json.dumps(second))
        self.assertEqual(self.s._rows('SELECT * FROM ledger_reputation'), [])
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')), 2)

    def test_rolling_observation_immutable_anchor_and_dedupe_survives_restart(self):
        first = self.campaign('<a>')
        self.assertEqual(self.campaign('<b>', NOW+DAY-1)['shared_dossier_ref'], first['shared_dossier_ref'])
        third = self.campaign('<c>', NOW+DAY)
        self.assertEqual(third['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertEqual(third['anchored_at'], NOW)
        self.s.close(); self.s = Store(self.path); self.s.mailbox = 'child@example.invalid'
        self.assertEqual(self.campaign('<a>', NOW+2*DAY-1)['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')), 3)
        # The duplicate at 48h-1 must not extend the final real arrival at 24h.
        self.assertNotEqual(self.campaign('<d>', NOW+2*DAY)['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertEqual(self.s._rows('SELECT anchored_at FROM shared_campaigns WHERE ref=?', (first['shared_dossier_ref'],))[0]['anchored_at'], NOW)

    def test_domain_shape_and_categorical_validation(self):
        first = self.campaign('<a>', domain='a.example.co.uk')
        self.assertEqual(self.campaign('<b>', domain='b.example.co.uk')['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertNotEqual(self.campaign('<c>', shape='v1:a1:l0:r0')['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertNotEqual(self.campaign('<d>', domain='other.invalid')['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertEqual(self.campaign('<e>', shape='subject-content'), {})
        self.assertEqual(self.campaign(''), {})

    def test_read_only_preview_and_expiry_preserve_mail(self):
        self.event(NOW-40*DAY)
        self.assertEqual(self.campaign('<preview>', write=False), {})
        self.assertEqual(self.s._rows('SELECT * FROM shared_campaigns'), [])
        self.campaign('<old>')
        self.campaign('<new>', NOW+32*DAY)
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')), 1)
        self.assertEqual(len(self.s._rows('SELECT * FROM shared_campaigns')), 1)
        self.assertEqual(len(self.s._rows('SELECT * FROM mail')), 1)

    def test_concurrent_writers_share_one_reference_and_dedupe(self):
        self.method('campaign_metadata')
        def run(i):
            s = Store(self.path); s.mailbox = 'test-%d@example.invalid' % (i % 3)
            try:
                return s.campaign_metadata('example.invalid', SHAPE, '<same>', now=NOW, write=True)['shared_dossier_ref']
            finally:
                s.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            refs = list(pool.map(run, range(18)))
        self.assertEqual(len(set(refs)), 1)
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')), 3)

    def test_transaction_rollback_removes_all_shared_state(self):
        self.method('campaign_metadata')
        self.s._write('BEGIN IMMEDIATE')
        self.s.campaign_metadata('example.invalid', SHAPE, '<rollback>', now=NOW, write=True, in_transaction=True)
        self.s._write('ROLLBACK')
        self.assertEqual(self.s._rows('SELECT * FROM shared_campaigns'), [])
        self.assertEqual(self.s._rows('SELECT * FROM campaign_observations'), [])

    def test_hour_burst_review_not_hard(self):
        self.seed_prior()
        for i in range(19): self.event(NOW-60-i)
        a = self.anomaly()
        self.assertEqual(a['counts']['hour'], 20)
        self.assertEqual(a['floor'], 'review')
        self.assertTrue(a['eligible'])
        self.assertNotIn('hard', a)
        self.assertEqual(a['prior_days'], 14)

    def test_threshold_requires_history_and_twenty(self):
        for i in range(19): self.event(NOW-60-i)
        self.assertEqual(self.anomaly()['floor'], 'safe')
        self.seed_prior()
        self.s._write('DELETE FROM mail WHERE uid=?', (19,))
        self.assertEqual(self.anomaly()['counts']['hour'], 19)
        self.assertEqual(self.anomaly()['floor'], 'safe')

    def test_dedupe_status_and_mailbox_sender_boundaries(self):
        self.seed_prior()
        for i in range(50):
            self.event(NOW-60, mid='<duplicate>', status='classified')
            self.event(NOW-60, status=('duplicate','error','skipped')[i % 3])
            self.event(NOW-60, addr='other@example.invalid')
        a = self.anomaly()
        self.assertEqual(a['counts']['hour'], 2)
        self.assertEqual(a['floor'], 'safe')
        self.assertEqual(self.anomaly('<duplicate>')['reason'], 'duplicate_message_id')
        self.s.mailbox = 'sibling@example.invalid'
        self.assertEqual(self.anomaly()['counts']['hour'], 1)

    def test_time_unusual_observation_only(self):
        hour = int(NOW//3600) % 24
        aligned = NOW - (hour+1)*3600
        for i in range(21): self.event(aligned-(i+1)*DAY)
        a = self.anomaly()
        self.assertTrue(a['unusual_utc_hour'])
        self.assertEqual(a['floor'], 'safe')
        self.assertEqual(a['hits'], [])

    def test_day_week_robust_thresholds(self):
        for i in range(28): self.event(NOW-(i+2)*DAY)
        for i in range(55): self.event(NOW-7200-i*1000)
        a = self.anomaly()
        self.assertEqual(a['floor'], 'review')
        self.assertTrue(any('rolling day' in h for h in a['hits']))
        self.assertTrue(any('rolling week' in h for h in a['hits']))

    def cfg(self, escalation=False):
        return config.Config(
            imap=config.ImapCfg('offline.invalid', 993, self.s.mailbox, ''),
            folders=config.FoldersCfg(), delivery=config.DeliveryCfg(), llm=config.LlmCfg(),
            limits=config.LimitsCfg(), actions=config.ActionsCfg(), bills=config.BillsCfg(),
            brands=config.BrandsCfg(), escalation=config.EscalationCfg(enabled=escalation))

    def process(self, uid=900, mid='<process@example.invalid>', dry=False, escalate=False,
                domain='example.invalid'):
        raw = ('From: sender@'+domain+'\r\nTo: child@example.invalid\r\n'
               'Message-ID: '+mid+'\r\nDate: Mon, 1 Jan 2001 00:00:00 +0000\r\n'
               'Subject: unrelated private subject\r\n\r\nHello.').encode()
        box = SimpleNamespace(fetch_raw=lambda uid: raw,
                              count_sent_to=lambda addr: 1, count_from=lambda *a, **kw: 10)
        verdict = main.classify.Verdict(verdict='safe', category='personal', confidence=.99,
                                        reasons=['model says safe'], raw_model='TEST')
        with contextlib.ExitStack() as stack:
            stack.enter_context(patch.object(main.classify, 'api_key_from_env', return_value='TEST'))
            stack.enter_context(patch.object(main.classify, 'call', return_value=verdict))
            applied = stack.enter_context(patch.object(main.actions, 'apply_decision', return_value={'moved': False}))
            stack.enter_context(patch.object(main.time, 'time', return_value=NOW))
            stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            main.process_uid(self.cfg(escalate), self.s, box, uid, dry_run=dry)
        return applied

    def test_real_process_safe_known_cannot_erase_floor_and_queues_own_incident(self):
        self.seed_prior()
        for i in range(19): self.event(NOW-60-i)
        self.s._write('INSERT INTO ledger_reputation(mailbox,key_type,key,verdict,updated_at) VALUES(?,?,?,?,?)',
                      (self.s.mailbox, 'sender', 'sender@example.invalid', 'safe', NOW))
        self.process(escalate=True)
        row = self.s._rows('SELECT * FROM mail WHERE uid=900')[0]
        evidence = json.loads(row['decision_evidence'])
        self.assertEqual(evidence['floor'], 'review')
        self.assertFalse(evidence['hard'])
        self.assertEqual(evidence['action'], 'flag_only')
        self.assertNotEqual(evidence['route'], 'junk')
        queued = self.s.pending_escalations()
        self.assertEqual(len(queued), 1)
        self.assertEqual(queued[0]['mailbox'], self.s.mailbox)
        self.assertEqual(queued[0]['message_id'], '<process@example.invalid>')
        self.assertEqual(json.loads(queued[0]['decision_evidence'])['campaign_metadata'], evidence['campaign_metadata'])
        self.assertIn('correspondent volume', queued[0]['trigger_reasons'])

    def test_real_process_dryrun_and_duplicate_do_not_write_metadata(self):
        self.process(dry=True)
        self.assertEqual(self.s._rows('SELECT * FROM mail'), [])
        # Baseline has mail too; behavioral assertion must be via real processing.
        self.process()
        row = self.s._rows('SELECT * FROM mail WHERE uid=900')[0]
        evidence = json.loads(row['decision_evidence'])
        self.assertIn('campaign_metadata', evidence)
        self.assertIn('correspondent_anomaly', evidence)
        before = self.s._rows('SELECT * FROM campaign_observations')
        self.process(uid=901)
        self.assertEqual(self.s._rows('SELECT * FROM campaign_observations'), before)

    def test_real_process_atomic_failure_rolls_back_mail_and_metadata(self):
        method = self.method('campaign_metadata')
        def fail(*args, **kw):
            value = method(*args, **kw)
            if kw.get('write'):
                raise RuntimeError('TEST injected crash before evidence')
            return value
        with patch.object(self.s, 'campaign_metadata', side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, 'TEST injected'):
                self.process()
        self.assertEqual(self.s._rows('SELECT * FROM mail'), [])
        self.assertEqual(self.s._rows('SELECT * FROM campaign_observations'), [])
        self.assertEqual(self.s._rows('SELECT * FROM shared_campaigns'), [])
        self.process()
        self.assertEqual(len(self.s._rows('SELECT * FROM campaign_observations')), 1)

    def test_pg_dialect_transaction_contract_offline_adapter(self):
        self.method('campaign_metadata')
        from dokimasia.store import Store as PgStore
        pg = PgStore.__new__(PgStore)
        pg.dsn = 'TEST-NOT-A-CONNECTION'; pg.mailbox = self.s.mailbox
        calls = []
        def execute(sql, params=()):
            calls.append((sql, params))
            return self.s.db.execute(sql.replace('%s', '?').replace(' FOR UPDATE', ''), params)
        pg._exec = execute
        meta = pg.campaign_metadata('example.invalid', SHAPE, '<pg-contract>', now=NOW, write=True)
        self.assertTrue(meta['shared_dossier_ref'].startswith('campaign-'))
        self.assertEqual(calls[0][0], 'BEGIN')
        self.assertEqual(calls[-1][0], 'COMMIT')
        self.assertTrue(any('FOR UPDATE' in sql for sql, params in calls))
        self.assertTrue(any('%s' in sql for sql, params in calls))
        self.assertFalse(any('?' in sql for sql, params in calls))
        # This checks production PG helpers/dialect dispatch, NOT real PG locking.

    def test_previous_zero_windows_and_maturity(self):
        for i in range(6): self.event(NOW-(i+8)*DAY)
        for i in range(19): self.event(NOW-60-i)
        self.assertFalse(self.anomaly()['eligible'])
        self.event(NOW-20*DAY)
        self.assertEqual(self.anomaly()['floor'], 'review')
        self.assertAlmostEqual(self.anomaly()['prior_hourly_rate'], 7/(19*24))

    def test_first_classified_arrival_and_future_events_do_not_inflate(self):
        self.event(NOW-40*DAY, mid='<old-copy>')
        self.event(NOW-10, mid='<old-copy>')
        self.event(NOW+10, mid='<future>')
        self.assertEqual(self.anomaly()['counts']['hour'], 1)

    def test_real_process_bypass_has_no_shared_observation(self):
        self.method('campaign_metadata')
        with patch.object(main.policy, 'bypass_reason', return_value='TEST authenticated bypass'):
            self.process()
        self.assertEqual(self.s._rows('SELECT * FROM campaign_observations'), [])
        self.assertEqual(self.s._rows('SELECT status FROM mail')[0]['status'], 'skipped')

    def test_worker_renders_shared_reference_but_keeps_own_incident(self):
        import importlib.util
        script = pathlib.Path(main.__file__).resolve().parents[1]/'scripts/dokimasia-tier3-queue.py'
        spec = importlib.util.spec_from_file_location('campaign_test_queue', script)
        worker = importlib.util.module_from_spec(spec); spec.loader.exec_module(worker)
        ref = 'campaign-'+'a'*32
        row = dict(id=1, uid=900, mailbox=self.s.mailbox, from_addr='sender@example.invalid',
                   message_id='<own-message>', campaign='unchanged-scoped-key',
                   decision_evidence=json.dumps({'campaign_metadata': {'shared_dossier_ref': ref}}))
        with patch.object(worker, 'CONFIGS', {self.s.mailbox: 'TEST-NOT-READ'}), patch.object(worker, '_save_message', return_value='TEST'):
            text = '\n'.join(worker._dossier_lines(self.cfg(), row, with_baseline=False))
        self.assertIn('gedeelde metadata-dossierreferentie: '+ref, text)
        self.assertIn('message-id: <own-message>', text)
        self.assertIn('unchanged-scoped-key', text)
        self.assertIn('mailbox-specifiek', text)

    def test_psl_tenant_boundaries_wildcards_exceptions_and_idna(self):
        cases = [
            ('a.tenant.co.in', 'b.tenant.co.in', 'other.co.in', 'tenant.co.in'),
            ('a.alice.github.io', 'b.alice.github.io', 'bob.github.io', 'alice.github.io'),
            ('a.foo.bar.ck', 'b.foo.bar.ck', 'other.bar.ck', 'foo.bar.ck'),
            ('a.www.ck', 'b.www.ck', 'other.www2.ck', 'www.ck'),
            ('a.foo.bar.kawasaki.jp', 'b.foo.bar.kawasaki.jp', 'other.bar.kawasaki.jp', 'foo.bar.kawasaki.jp'),
            ('a.city.kawasaki.jp', 'b.city.kawasaki.jp', 'other.kawasaki.jp', 'city.kawasaki.jp'),
            ('a.bücher.de', 'b.xn--bcher-kva.de', 'other.de', 'xn--bcher-kva.de'),
            ('a.食狮.公司.cn', 'b.xn--85x722f.xn--55qx5d.cn', 'other.公司.cn', 'xn--85x722f.xn--55qx5d.cn'),
        ]
        for i, (one, same, other, expected) in enumerate(cases):
            with self.subTest(domain=one):
                first = self.campaign('<psl-%d-a>' % i, domain=one)
                self.assertTrue(first, 'valid IDNA sender must produce metadata')
                self.assertEqual(first['sender_domain'], expected)
                self.assertEqual(self.campaign('<psl-%d-b>' % i, domain=same)['shared_dossier_ref'], first['shared_dossier_ref'])
                other_meta = self.campaign('<psl-%d-c>' % i, domain=other)
                self.assertNotEqual(other_meta.get('shared_dossier_ref'), first['shared_dossier_ref'])
        for host in ('co.in', 'github.io', 'bar.ck', 'bar.kawasaki.jp', 'bad..com', '127.0.0.1'):
            with self.subTest(invalid=host):
                self.assertEqual(self.campaign('<invalid-'+host+'>', domain=host), {})
        first = self.campaign('<unknown-a>', domain='a.tenant.unlisted-suffix')
        second = self.campaign('<unknown-b>', domain='b.tenant.unlisted-suffix')
        self.assertEqual(first['sender_domain'], 'a.tenant.unlisted-suffix')
        self.assertNotEqual(first['shared_dossier_ref'], second['shared_dossier_ref'])
        # Never silently map IDNA2008 sharp-s to the separate 'ss' tenant.
        self.assertEqual(self.campaign('<lossy>', domain='faß.de'), {})

    def test_real_process_retains_original_sender_domain_for_psl(self):
        for i, domain in enumerate(('a.alice.github.io', 'b.alice.github.io', 'bob.github.io',
                                    'a.tenant.co.in', 'b.tenant.co.in', 'other.co.in')):
            self.process(uid=1000+i, mid='<raw-%d>' % i, domain=domain)
        rows = self.s._rows('SELECT decision_evidence FROM mail WHERE uid>=1000 ORDER BY uid')
        meta = [json.loads(row['decision_evidence'])['campaign_metadata'] for row in rows]
        for start, expected in ((0, 'alice.github.io'), (3, 'tenant.co.in')):
            self.assertEqual(meta[start]['sender_domain'], expected)
            self.assertEqual(meta[start]['shared_dossier_ref'], meta[start+1]['shared_dossier_ref'])
            self.assertNotEqual(meta[start]['shared_dossier_ref'], meta[start+2]['shared_dossier_ref'])

    def test_latest_observation_preview_and_exact_24h_boundary(self):
        first = self.campaign('<first>')
        # Preview must neither add observations nor slide the window.
        self.assertEqual(self.campaign('<preview>', NOW+DAY-1, write=False)['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertNotEqual(self.campaign('<exact-boundary>', NOW+DAY)['shared_dossier_ref'], first['shared_dossier_ref'])
        self.assertEqual(self.campaign('<newest>', NOW+2*DAY-1)['anchored_at'], NOW+DAY)
        self.assertEqual(self.campaign('<newest-2>', NOW+3*DAY-2)['anchored_at'], NOW+DAY)
        self.assertEqual(self.campaign('<future-preview>', NOW-1, write=False), {})

    def test_partial_high_volume_denominator_and_tenfold_hour_boundary(self):
        # 504 historical arrivals over exactly seven observed baseline days:
        # 3/hour, not the false 0.75/hour produced by dividing by 28 days.
        for day in range(7):
            for n in range(72): self.event(NOW-8*DAY+day*DAY+n*1000)
        for i in range(19): self.event(NOW-10-i)
        a = self.anomaly()
        self.assertEqual(a['prior_days'], 7)
        self.assertEqual(a['daily_windows'], 7)
        self.assertEqual(a['weekly_windows'], 1)
        self.assertEqual(a['prior_hourly_rate'], 3)
        self.assertEqual(a['counts']['hour'], 20)
        self.assertEqual(a['floor'], 'safe')
        for i in range(9): self.event(NOW-100-i)
        self.assertEqual(self.anomaly()['counts']['hour'], 29)
        self.assertEqual(self.anomaly()['floor'], 'safe')
        self.event(NOW-200)
        a = self.anomaly()
        self.assertEqual(a['counts']['hour'], 30)
        self.assertEqual(a['floor'], 'review')
        self.assertTrue(any('rolling hour' in h for h in a['hits']))

    def test_only_complete_observed_daily_and_weekly_windows(self):
        for day in range(8):
            for n in range(30): self.event(NOW-DAY-(7.5-day)*DAY+n*100)
        for i in range(70): self.event(NOW-7200-i*1000)
        a = self.anomaly()
        self.assertEqual(a['prior_days'], 7.5)
        self.assertEqual(a['daily_windows'], 7)
        self.assertEqual(a['weekly_windows'], 1)
        self.assertFalse(any('rolling day' in h or 'rolling week' in h for h in a['hits']))

    def test_baseline_maturity_measured_to_end_and_four_full_weeks(self):
        for i in range(7): self.event(NOW-8*DAY+1+i)
        for i in range(55): self.event(NOW-7200-i*1000)
        self.assertFalse(self.anomaly()['eligible'])  # only 7d-1s to baseline end
        self.event(NOW-8*DAY)
        self.assertTrue(self.anomaly()['eligible'])
        self.assertFalse(any('rolling week' in h for h in self.anomaly()['hits']))
        self.event(NOW-29*DAY+1)
        self.assertEqual(self.anomaly()['weekly_windows'], 3)
        self.assertFalse(any('rolling week' in h for h in self.anomaly()['hits']))
        self.event(NOW-29*DAY)
        a = self.anomaly()
        self.assertEqual(a['prior_days'], 28)
        self.assertEqual(a['weekly_windows'], 4)
        self.assertTrue(any('rolling week' in h for h in a['hits']))

    def test_old_history_establishes_capped_coverage_without_adding_volume(self):
        self.event(NOW-60*DAY)
        for i in range(7): self.event(NOW-(i+2)*DAY)
        a = self.anomaly()
        self.assertTrue(a['eligible'])
        self.assertEqual(a['prior_events'], 7)
        self.assertEqual(a['prior_days'], 28)
        self.assertIn('daily_windows', a)
        self.assertEqual(a['daily_windows'], 28)
        self.assertEqual(a['weekly_windows'], 4)
        self.assertAlmostEqual(a['prior_hourly_rate'], 7/(28*24))

    def test_nonfinite_anomaly_time_is_rejected(self):
        for value in (float('nan'), float('inf'), -float('inf')):
            with self.subTest(now=value), self.assertRaisesRegex(ValueError, 'finite'):
                self.anomaly(now=value)

    def test_psl_assets_attested_for_every_relevant_component(self):
        from dokimasia.integrity import COMPONENTS
        for component in ('daemon', 'cards', 'plumbing'):
            for name in ('dokimasia/public_suffix.py', 'dokimasia/public_suffix_list.dat'):
                self.assertIn(name, COMPONENTS[component]['files'])

    def test_real_process_shared_ref_without_sibling_content(self):
        self.process()
        first = json.loads(self.s._rows('SELECT decision_evidence FROM mail WHERE uid=900')[0]['decision_evidence'])
        self.assertIn('campaign_metadata', first)
        self.s.mailbox = 'sibling@example.invalid'; self.s.set_uidvalidity(self.s.mailbox, 1)
        self.process(mid='<sibling-process>', uid=901)
        second = json.loads(self.s._rows('SELECT decision_evidence FROM mail WHERE uid=901')[0]['decision_evidence'])
        self.assertEqual(first['campaign_metadata']['shared_dossier_ref'], second['campaign_metadata']['shared_dossier_ref'])
        self.assertTrue(second['campaign_metadata']['cross_mailbox'])
        self.assertNotIn('<process@example.invalid>', json.dumps(second))
        self.assertNotIn('child@example.invalid', json.dumps(second))


if __name__ == '__main__':
    unittest.main()
