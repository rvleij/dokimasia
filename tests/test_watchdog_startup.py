"""Offline startup fixtures: no Docker, DB, mail or Matrix transport."""
import datetime as dt
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dokimasia import watchdog as w, healthcheck as h

NOW = 2000

def docker(health='starting', age=27, poll=None, running=True, started=None):
    state = {'Running': running, 'StartedAt': started if started is not None else
             dt.datetime.fromtimestamp(NOW-age, dt.timezone.utc).isoformat()}
    if health is not None:
        state['Health'] = {'Status': health}
    def run(args):
        if args[1] == 'inspect':
            return json.dumps([{'Id': 'OFFLINE', 'State': state}])
        if poll is None:
            return ''
        return dt.datetime.fromtimestamp(poll, dt.timezone.utc).isoformat().replace('+00:00', 'Z')+' INFO dokimasia: ok new=0 last_uid=7 mode=move\n'
    return run

def probe(**kw):
    return w.probe('partner', now=NOW, run=docker(**kw))

class StartupTests(unittest.TestCase):
    def test_fresh_starting_with_poll(self):
        row = probe(poll=1990)
        self.assertTrue(row['ok'], row)
        self.assertEqual(row['health'], 'starting')
        self.assertEqual(row['startup_age_s'], 27)
        self.assertEqual(row['startup_limit_s'], 120)
        self.assertTrue(row['startup_grace'])

    def test_fresh_starting_without_poll_no_alert_through_tick(self):
        rows = {u: probe() for u in w._active_users()}
        samples = {u+'@example.com': {'cursor': '7', 'mail_stamp': [1, 1000]} for u in w._active_users()}
        with tempfile.TemporaryDirectory() as d:
            sent = []
            state = w.tick(Path(d), get_probes=lambda: rows, get_samples=lambda: samples,
                           send=lambda item: (sent.append(item) or {'event_id': 'OFFLINE'}), now=NOW)
            self.assertEqual(sent, [])
            self.assertEqual(state['outbox'], [])
            self.assertTrue(all(r['ok'] for r in state['mailboxes'].values()))

    def test_unhealthy_even_inside_grace_is_red(self):
        row = probe(health='unhealthy')
        self.assertIn('container_not_healthy', row['reasons'])
        self.assertIn('missing_successful_poll', row['reasons'])

    def test_timeout_at_boundary_and_beyond(self):
        for age in (120, 200):
            with self.subTest(age=age):
                row = probe(age=age)
                self.assertIn('container_start_timeout', row['reasons'])
                self.assertIn('missing_successful_poll', row['reasons'])
                self.assertFalse(row['startup_grace'])
        self.assertTrue(probe(age=119.999)['ok'])

    def test_absent_health_explicit(self):
        row = probe(health=None)
        self.assertIn('container_health_missing', row['reasons'])
        self.assertIn('missing_successful_poll', row['reasons'])

    def test_invalid_starttime_fail_closed(self):
        for started in ('', 'invalid', '1970-01-01T00:33:00', '1970-01-01T00:33:21Z', '0001-01-01T00:00:00Z'):
            with self.subTest(started=started):
                self.assertFalse(probe(started=started)['ok'])

    def test_stopped_and_unknown_status_fail_closed(self):
        self.assertIn('container_stopped', probe(running=False)['reasons'])
        self.assertIn('container_not_healthy', probe(health='unknown')['reasons'])

    def test_healthy_missing_poll_grace_bounded(self):
        self.assertTrue(probe(health='healthy')['ok'])
        self.assertIn('missing_successful_poll', probe(health='healthy', age=120)['reasons'])

    def test_stale_and_previous_instance_polls_after_grace(self):
        self.assertIn('stale_successful_poll', probe(health='healthy', age=1000, poll=1800)['reasons'])
        self.assertIn('missing_successful_poll', probe(health='healthy', age=120, poll=1800)['reasons'])
        self.assertTrue(probe(poll=1800)['ok'])

    def test_future_poll_never_muted(self):
        self.assertIn('future_poll', probe(poll=2010)['reasons'])

    def test_ledger_failure_not_muted(self):
        rows = {u: probe() for u in w._active_users()}
        _, assessed = w.assess(rows, {}, {}, NOW, ['ledger_probe_failed'])
        self.assertTrue(all('ledger_probe_failed' in r['reasons'] for r in assessed.values()))

    def test_healthjob_starting_detail_no_fail(self):
        rows = {u: probe() for u in w._active_users()}
        with patch.dict('os.environ', {}, clear=True), patch.object(w, 'probe_all', return_value=rows):
            ok, line = h.check_dry_daemon()
        self.assertTrue(ok, line)
        self.assertIn('starting', line)

    def test_recreate_after_long_idle_does_not_shift_false_alarm_to_silence(self):
        samples = {u+'@example.com': {'cursor': '7', 'mail_stamp': [1, 1000]} for u in w._active_users()}
        previous, _ = w.assess({u: {'reasons': [], 'poll_at': 100} for u in w._active_users()}, samples, {}, 100)
        for age in (27, 120):
            rows = {u: probe(age=age) for u in w._active_users()}
            observation, assessed = w.assess(rows, samples, previous, NOW)
            for u in w._active_users():
                self.assertEqual(observation[u+'@example.com']['cursor_changed_at'], 100)
                self.assertIsNone(observation[u+'@example.com']['poll_at'])
                self.assertEqual('no_mail_and_cursor_stalled' in assessed[u]['reasons'], age == 120)
                self.assertEqual(assessed[u]['ok'], age == 27)

    def test_recovery_during_grace_does_not_claim_a_completed_poll(self):
        rows = {u: probe() for u in w._active_users()}
        state = {'mailboxes': {u: {'ok': False, 'reasons': ['missing_successful_poll']} for u in w._active_users()},
                 'outbox': [], 'sequence': 0}
        w.transitions(state, rows, NOW)
        self.assertTrue(state['outbox'])
        self.assertTrue(all('starting' in item['text'] and 'geslaagde daemonpoll' not in item['text']
                            for item in state['outbox']))

    def test_legacy_starting_detail_during_rolling_upgrade(self):
        self.assertIn('starting', w.startup_detail({'health': 'starting'}))

    def test_http_mailbox_starting_detail(self):
        spec = importlib.util.spec_from_file_location('offline_status', Path(__file__).parents[1]/'scripts/dokimasia_status.py')
        assert spec is not None and spec.loader is not None
        status = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(status)
        row = probe()
        with patch.object(status, 'probe', return_value=row), patch.object(status, 'report', return_value=dict(row, pending_notifications=0)):
            handler = object.__new__(status.Handler)
            handler.path = '/healthz/partner'
            replies = []
            handler._send = lambda code, body: replies.append((code, body))
            handler.do_GET()
        self.assertEqual(replies[0][0], 200)
        self.assertIn('starting', replies[0][1]['detail'])
        self.assertEqual(replies[0][1]['live']['health'], 'starting')

    def test_rampup_suppresses_startup_probe_failures_and_alerts_after_exit(self):
        bad_probes = {u: {'ok': False, 'reasons': ['probe_failed'], 'error_type': 'ValueError', 'poll_at': None}
                      for u in w._active_users()}
        good_probes = {u: probe(poll=1990) for u in w._active_users()}
        samples = {u+'@example.com': {'cursor': '7', 'mail_stamp': [1, 1000]} for u in w._active_users()}
        with tempfile.TemporaryDirectory() as d:
            sent = []
            def send(item):
                sent.append(dict(item))
                return {'event_id': 'OFFLINE'}
            # During rampup=True, transient probe_failed does NOT emit RED alerts.
            st = w.tick(Path(d), get_probes=lambda: bad_probes, get_samples=lambda: samples,
                        send=send, now=NOW, rampup=True)
            self.assertTrue(st.get('rampup'))
            self.assertEqual(sent, [])
            self.assertEqual(st['outbox'], [])

            # Once all daemons become ok, rampup clears immediately with zero alerts.
            st2 = w.tick(Path(d), get_probes=lambda: good_probes, get_samples=lambda: samples,
                         send=send, now=NOW + 10, rampup=True)
            self.assertFalse(st2.get('rampup'))
            self.assertEqual(sent, [])
            self.assertTrue(all(r['ok'] for r in st2['mailboxes'].values()))

            # Outside rampup, persistent probe_failed alerts RED with timestamp & error_type.
            st3 = w.tick(Path(d), get_probes=lambda: bad_probes, get_samples=lambda: samples,
                         send=send, now=NOW + 130, rampup=False, recheck_s=0)
            self.assertEqual(len(sent), len(w._active_users()))
            self.assertTrue(all('probe_failed (ValueError)' in item['text'] for item in sent))
            self.assertTrue(all('1970-01-01' in item['text'] for item in sent))
            self.assertFalse(all(r['ok'] for r in st3['mailboxes'].values()))

    def test_steady_state_recheck_absorbs_transient_container_recreate(self):
        good_probes = {u: probe(poll=1990) for u in w._active_users()}
        transient = dict(good_probes)
        transient['robin'] = {'ok': False, 'reasons': ['probe_failed'], 'error_type': 'RuntimeError', 'poll_at': None}
        samples = {u+'@example.com': {'cursor': '7', 'mail_stamp': [1, 1000]} for u in w._active_users()}
        calls = 0
        def seq_probes():
            nonlocal calls
            calls += 1
            return transient if calls == 1 else good_probes
        with tempfile.TemporaryDirectory() as d, patch.object(w.time, 'sleep') as sleep:
            sent = []
            w.tick(Path(d), get_probes=lambda: good_probes, get_samples=lambda: samples,
                   send=lambda it: (sent.append(it) or {'event_id': 'OK'}), now=NOW)
            st = w.tick(Path(d), get_probes=seq_probes, get_samples=lambda: samples,
                        send=lambda it: (sent.append(it) or {'event_id': 'OK'}), now=NOW + 60, recheck_s=10)
        sleep.assert_called_once_with(10)
        self.assertEqual(calls, 2)
        self.assertEqual(sent, [])
        self.assertTrue(st['mailboxes']['robin']['ok'])

if __name__ == '__main__':
    unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
