"""Offline only: fake Docker, read-only ledger fixtures, in-memory Matrix receipts."""
import datetime as dt
import fcntl
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dokimasia import watchdog as w

NOW = 2000

def probes():
    return {u: {'ok': True, 'reasons': [], 'poll_at': NOW} for u in w._active_users()}

def samples():
    return {u+'@example.com': {'cursor': '7', 'mail_stamp': [1, 1000]} for u in w._active_users()}

def receipt(item):
    return {'event_id': 'OFFLINE-FIXTURE', 'http': 200}

class WatchdogTests(unittest.TestCase):
    def docker(self, running=True, health='healthy', poll=1990, started=1000, error=False):
        def run(args):
            if error: raise TimeoutError()
            if args[1] == 'inspect':
                return json.dumps([{'Id':'TEST-container','State':{'Running':running,
                    'Health':{'Status':health},'StartedAt':dt.datetime.fromtimestamp(started, dt.timezone.utc).isoformat()}}])
            stamp = dt.datetime.fromtimestamp(poll, dt.timezone.utc).isoformat().replace('+00:00','Z')
            return stamp+' INFO dokimasia: ok new=0 last_uid=7 mode=move\n'+dt.datetime.fromtimestamp(NOW,dt.timezone.utc).isoformat().replace('+00:00','Z')+' ERROR cycle failed\n'
        return run

    def test_success_new_zero_all_four(self):
        for u in w._active_users():
            self.assertTrue(w.probe(u, now=NOW, run=self.docker())['ok'])

    def test_each_container_stopped(self):
        for u in w._active_users():
            self.assertIn('container_stopped',w.probe(u,now=NOW,run=self.docker(running=False))['reasons'])

    def test_each_poll_stale_despite_recent_error(self):
        for u in w._active_users():
            self.assertIn('stale_successful_poll',w.probe(u,now=NOW,run=self.docker(poll=1000))['reasons'])

    def test_missing_health_is_red(self):
        self.assertFalse(w.probe('robin',now=NOW,run=self.docker(health='none'))['ok'])

    def test_restart_cannot_reuse_old_poll(self):
        # Outside bounded startup grace, a pre-restart poll remains invalid.
        self.assertIn('missing_successful_poll',w.probe('robin',now=NOW,run=self.docker(started=1880, poll=1870))['reasons'])

    def test_future_poll_is_red(self):
        self.assertIn('future_poll',w.probe('robin',now=NOW,run=self.docker(poll=2010))['reasons'])

    def test_error_logs_are_not_success(self):
        self.assertIsNone(w.successful_poll('2026-11-16T00:00:00Z ERROR cycle failed'))
        self.assertIsNone(w.successful_poll('2026-11-16 00:00:00 INFO dokimasia: ok new=0 last_uid=1 mode=move'))

    def test_probe_timeout_is_red(self):
        self.assertEqual(w.probe('robin',now=NOW,run=self.docker(error=True))['reasons'], ['probe_failed'])

    def test_empty_mailbox_fresh_loop_stays_green(self):
        old, _ = w.assess(probes(), samples(), {}, NOW)
        p=probes()
        for r in p.values(): r['poll_at']=NOW+4000
        _,rows=w.assess(p,samples(),old,NOW+4000)
        self.assertTrue(all(r['ok'] for r in rows.values()))

    def test_missing_cursor_red_immediately(self):
        s=samples(); s['child2@example.com']['cursor']=None
        _,r=w.assess(probes(),s,{},NOW)
        self.assertEqual(r['child2']['reasons'], ['missing_daemon_cursor'])
        self.assertTrue(r['robin']['ok'])

    def test_clock_regression(self):
        old,_=w.assess(probes(), samples(), {}, NOW)
        _,rows=w.assess(probes(),samples(),old,NOW-10)
        self.assertTrue(all('clock_regressed' in r['reasons'] for r in rows.values()))

    def run_tick(self,path, p=None, send=receipt, now=NOW, db=samples):
        return w.tick(path,get_probes=lambda: p if p is not None else probes(),get_samples=db,send=send,now=now)

    def test_dedupe_recovery_and_restart(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); sent=[]
            def send(item): sent.append(dict(item)); return receipt(item)
            self.run_tick(path,send=send)
            p=probes(); p['child1'].update(ok=False,reasons=['stale_successful_poll'])
            for n in range(3): self.run_tick(path,p,send,now=NOW+n)
            self.assertEqual(len(sent),1)
            self.run_tick(path,send=send,now=NOW+3)
            self.assertEqual(len(sent),2)
            self.assertIn('RECOVERY',sent[1]['text'])
            self.assertNotEqual(sent[0]['key'],sent[1]['key'])
            from dokimasia import i18n
            for lang, expected in (('nl', 'HERSTEL'), ('de', 'WIEDERHERGESTELLT')):
                with i18n.use_language(lang):
                    sent_loc = []
                    self.run_tick(Path(tempfile.mkdtemp()), send=lambda it: (sent_loc.append(dict(it)), receipt(it))[1])
                    p_loc = probes(); p_loc['child1'].update(ok=False, reasons=['stale_successful_poll'])
                    p_dir = Path(tempfile.mkdtemp())
                    for n in range(3): self.run_tick(p_dir, p_loc, lambda it: (sent_loc.append(dict(it)), receipt(it))[1], now=NOW+n)
                    self.run_tick(p_dir, send=lambda it: (sent_loc.append(dict(it)), receipt(it))[1], now=NOW+3)
                    self.assertIn(expected, sent_loc[-1]['text'])

    def test_failed_delivery_durable_same_transaction(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); p=probes(); p['partner'].update(ok=False,reasons=['probe_failed'])
            def fail(item): raise TimeoutError()
            first=self.run_tick(path,p,fail)
            self.assertEqual(len(first['outbox']),1)
            key=first['outbox'][0]['key']; seen=[]
            def send(item): seen.append(item['key']); return receipt(item)
            second=self.run_tick(path,p,send,now=NOW+1)
            self.assertEqual(seen,[key]); self.assertEqual(second['outbox'],[])

    def test_corrupt_state_preserved_and_red(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d); (path/'state.json').write_text('{bad')
            state=self.run_tick(path)
            self.assertTrue(all('state_corrupt' in r['reasons'] for r in state['mailboxes'].values()))
            self.assertEqual(len(list(path.glob('corrupt-*.json'))),1)

    def test_ledger_failure_red_not_false_empty(self):
        with tempfile.TemporaryDirectory() as d:
            def fail(): raise TimeoutError()
            state=self.run_tick(Path(d),db=fail)
            self.assertTrue(all('ledger_probe_failed' in r['reasons'] for r in state['mailboxes'].values()))

    def test_parallel_invocation_refused(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            with (path/'lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                with self.assertRaises(BlockingIOError): self.run_tick(path)

    def test_status_fail_closed_when_watchdog_missing_stale_or_corrupt(self):
        with tempfile.TemporaryDirectory() as d:
            path=Path(d)
            self.assertFalse(w.report('robin',path,now=NOW)['ok'])
            self.run_tick(path)
            self.assertTrue(w.report('robin',path,now=NOW)['ok'])
            self.assertFalse(w.report('robin',path,now=NOW+181)['ok'])
            (path/'state.json').write_text('{bad')
            self.assertFalse(w.report('robin',path,now=NOW)['ok'])

    def test_matrix_receipt_failure_not_acknowledged(self):
        from dokimasia import matrix_send as ms
        with patch.object(ms,'room_for',return_value='TEST'), patch.object(ms,'send',return_value='TEST-EVENT'), patch.object(ms,'credentials',return_value=('TEST','TEST')), patch.object(ms,'_request',return_value=(200,{'content':{'body':'wrong'}})):
            with self.assertRaises(RuntimeError): w.deliver({'key':'TEST','text':'expected'})

    def test_healthcheck_covers_each_mailbox(self):
        from dokimasia import healthcheck as h
        with patch.dict('os.environ',{},clear=True):
            for u in w._active_users():
                p=probes(); p[u].update(ok=False,reasons=['stale_successful_poll'])
                with patch.object(w,'probe_all',return_value=p):
                    ok,line=h.check_dry_daemon()
                    self.assertFalse(ok); self.assertIn(u,line)

    def test_command_rejects_non_allowlisted_docker_invocations(self):
        for bad_args in (
            ['sh', '-c', 'id'],
            ['docker', 'rm', '-f', 'dokimasia-robin'],
            ['docker', 'inspect', '--format={{.Id}}'],
            ['docker', 'inspect', 'other-container'],
            ['docker', 'inspect', 'dokimasia-robin;id'],
            ['docker', 'logs', '--timestamps', '--tail', '999', 'dokimasia-robin'],
            ['docker', 'inspect', 'dokimasia-robin', 'extra'],
            ['docker', 'inspect', 123],
        ):
            with self.subTest(bad_args=bad_args):
                with self.assertRaises(ValueError):
                    w.command(bad_args)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
