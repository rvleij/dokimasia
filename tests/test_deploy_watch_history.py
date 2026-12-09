"""A new release must report legacy proof gaps without rewriting old mail rows."""
import json, tempfile, types, unittest
from pathlib import Path
from unittest.mock import MagicMock,patch
from tests.test_deploy_watch import FALLBACK, fake_deployment, w

def run_tick(row, cutoff):
 import psycopg2
 conn,cur=MagicMock(),MagicMock();conn.__enter__.return_value=conn
 conn.cursor.return_value.__enter__.return_value=cur
 cur.fetchone.side_effect=lambda:{'v':'10','n':1,'last':100,'p4':False,'phase':'pre-017'}
 cur.fetchall.side_effect=[[],[row]]
 cfg=types.SimpleNamespace(actions=types.SimpleNamespace(mode='move'),folders=types.SimpleNamespace(spam='Junk'))
 def command(*args):
  if args[:2]==('docker','inspect'):return json.dumps([{'Image':'TEST','RestartCount':0,'State':{'Running':True}}])
  return ''
 with tempfile.TemporaryDirectory() as directory:
  root=Path(directory)
  (root/'watch-settings.json').write_text(json.dumps({'active':{'robin':100},'new_image':'TEST','alert_boundary':115,'release_started_at':cutoff,'historical_flag_only_gaps':{'robin':[{'uid':17429,'uidvalidity':77,'first_seen':200}]}}))
  with fake_deployment(),patch.object(w,'RUN',root),patch.object(w,'config',return_value=cfg),patch.object(w,'run',side_effect=command),patch.object(w,'last_successful_poll',return_value=100),patch.object(w,'runtime_failures',return_value=[]),patch.object(w,'runtime_config',return_value={}),patch.object(w,'evaluate',return_value=({},[])),patch.object(w,'rollback',return_value={}) as rb,patch.object(psycopg2,'connect',return_value=conn),patch('dokimasia.baseline.resolve_dsn',return_value='TEST'),patch.object(w.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout='',stderr='')),patch('dokimasia.matrix_send.send_to',side_effect=RuntimeError('TEST offline')):
   rc=w.tick()
  return rc,json.loads((root/'watch-latest.json').read_text()),rb

class ReleaseHistoryTests(unittest.TestCase):
 def row(self,seen=200,evidence='{}'):
  return {'uid':17429,'uidvalidity':77,'first_seen':seen,'message_id':'<TEST-legacy>','decision_evidence':evidence}
 def test_pre_release_empty_evidence_visible_not_a_new_release_failure(self):
  row=self.row();rc,result,rb=run_tick(row,300)
  self.assertEqual(result['failures'],[])
  self.assertEqual(rc,0);rb.assert_not_called()
  self.assertEqual(result['mailboxes']['robin']['historical_evidence_gaps'],[{'uid':17429,'uidvalidity':77,'first_seen':200,'reason':'pre_release_missing_decision_evidence'}])
  self.assertEqual(row['decision_evidence'],'{}')
 def test_new_missing_evidence_remains_red(self):
  for stamp in (300,301):
   with self.subTest(stamp=stamp):
    rc,result,rb=run_tick(self.row(stamp),300)
    self.assertEqual(rc,1);rb.assert_not_called()
    self.assertIn('missing_decision_evidence',[f['reason'] for f in result['failures']])
 def test_historical_bad_result_is_not_exempt(self):
  evidence=json.dumps({'result':{'moved':False,'copied':True,'folder':'AI Reviewed'}})
  rc,result,rb=run_tick(self.row(evidence=evidence),300)
  self.assertEqual(rc,1);rb.assert_called_once_with('robin', FALLBACK)
  self.assertIn('copy_move_mismatch',[f['reason'] for f in result['failures']])
 def test_no_release_timestamp_keeps_existing_strict_behavior(self):
  rc,result,rb=run_tick(self.row(),None)
  self.assertEqual(rc,1);rb.assert_not_called()
 def test_unknown_historical_gap_stays_red(self):
  for key,value in (('uid',17431),('uidvalidity',78),('first_seen',201)):
   with self.subTest(key=key):
    row=self.row();row[key]=value
    rc,result,rb=run_tick(row,300)
    self.assertEqual(rc,1);rb.assert_not_called()
 def test_missing_row_time_cannot_be_exempted(self):
  row=self.row();row.pop('first_seen')
  rc,result,rb=run_tick(row,300)
  self.assertEqual(rc,1);rb.assert_not_called()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
