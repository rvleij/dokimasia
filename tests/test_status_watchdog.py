"""Assertions intentionally executable against the frozen prechange status source."""
import datetime as dt
import importlib.util
import json
from pathlib import Path
import unittest
from unittest.mock import patch

spec=importlib.util.spec_from_file_location('status',Path(__file__).resolve().parents[1]/'scripts/dokimasia_status.py')
s=importlib.util.module_from_spec(spec); spec.loader.exec_module(s)

class StatusRegressionTests(unittest.TestCase):
    def check(self,live,watched,legacy_health='none'):
        stamp=dt.datetime.now(dt.timezone.utc).isoformat().replace('+00:00','Z')
        def legacy_run(cmd):
            return (0,'true '+legacy_health) if cmd[1]=='inspect' else (0,stamp+' ERROR cycle failed')
        with patch.object(s,'_run',side_effect=legacy_run,create=True), patch.object(s,'probe',return_value=live,create=True), patch.object(s,'report',return_value=watched,create=True):
            return s.check_mailbox('robin')

    def test_no_health_is_not_green(self):
        self.assertFalse(self.check({'ok':False,'reasons':['container_not_healthy']},{'ok':True,'reasons':[]})['ok'])

    def test_recent_error_does_not_prove_successful_poll(self):
        self.assertFalse(self.check({'ok':False,'reasons':['stale_successful_poll']},{'ok':True,'reasons':[]},'healthy')['ok'])

    def test_missing_watchdog_is_red(self):
        self.assertFalse(self.check({'ok':True,'reasons':[]},{'ok':False,'reasons':['watchdog_missing_stale_or_corrupt']},'healthy')['ok'])

    def test_http_all_four_and_single_failure(self):
        handler=object.__new__(s.Handler)
        handler.path='/healthz'
        sent=[]; handler._send=lambda code,body: sent.append((code,body))
        def good(name): return {'ok':True,'detail':'TEST-only'}
        with patch.object(s,'check_mailbox',side_effect=good) as check:
            handler.do_GET()
            self.assertEqual(sent[-1][0],200)
            self.assertEqual(set(sent[-1][1]['mailboxes']),set(s._mailboxes()))
            self.assertEqual(check.call_count,4)
        for user in s._mailboxes():
            with patch.object(s,'check_mailbox',side_effect=lambda n: {'ok':n!=user}):
                handler.path='/healthz'; handler.do_GET(); self.assertEqual(sent[-1][0],503)
                handler.path='/healthz/'+user; handler.do_GET(); self.assertEqual(sent[-1][0],503)

    def test_cluster_endpoint_and_version_field(self):
        import dokimasia
        from dokimasia import cluster_status, integrity
        handler = object.__new__(s.Handler)
        sent = []
        handler._send = lambda code, body: sent.append((code, body))
        fake_containers = [{
            'name': 'dokimasia-robin', 'service': 'robin', 'status': 'running',
            'running': True, 'health': 'healthy', 'started_at': '2026-12-09T09:00:00Z',
            'restarts': 0, 'image': 'dokimasia:deploy-20261209-1d50096',
            'image_id': 'sha256:1234567890ab', 'version': dokimasia.__version__,
            'revision': '1d50096bd358', 'attested': True, 'integrity_state': 'ok',
        }]
        with patch.object(s, 'check_mailbox', return_value={'ok': True, 'detail': 'ok', 'live': {}, 'watchdog': {}}), \
             patch.object(cluster_status, 'collect_docker_stack', return_value=fake_containers), \
             patch.object(cluster_status, 'read_local_deployment_summary', return_value={'tag': 'dokimasia:deploy-20261209-1d50096', 'commit': '1d50096bd358', 'at': 1700000000.0, 'origin': 'deploy'}), \
             patch.object(cluster_status, 'read_auto_update_status', return_value={'status': 'up_to_date', 'channel': 'releases', 'mode': 'notify_only'}), \
             patch.object(integrity, 'read_report', return_value={'verdict': 'ok', 'stale': False, 'generated_at': 1700000000.0, 'units': {}}):
            handler.path = '/cluster'
            handler.do_GET()
            code, payload = sent[-1]
            self.assertEqual(code, 200)
            self.assertTrue(payload['ok'])
            self.assertEqual(payload['version'], dokimasia.__version__)
            self.assertEqual(payload['containers'][0]['name'], 'dokimasia-robin')
            self.assertEqual(payload['deployment']['tag'], 'dokimasia:deploy-20261209-1d50096')
            self.assertEqual(payload['auto_update']['status'], 'up_to_date')

            handler.path = '/healthz'
            handler.do_GET()
            self.assertEqual(sent[-1][0], 200)
            self.assertEqual(sent[-1][1]['version'], dokimasia.__version__)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
