"""Pure supervisor checks; no live config, database, mailbox or Matrix calls."""
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch
spec=importlib.util.spec_from_file_location('deploy_watch',Path(__file__).resolve().parents[1]/'scripts/dokimasia-deploy-watch.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)
FALLBACK = 'sha256:' + '1' * 64
AUTH = 'ERROR dokimasia: cycle failed: [UNAVAILABLE] Temporary authentication failure'
OK = 'INFO dokimasia: ok new=0 last_uid=7 mode=move'


def daemon_logs(*messages):
 return '\n'.join(f'2026-11-20T11:08:{i:02d}.000000001Z '
                  + (f'2026-11-20 11:08:{i:02d},000 ' if ' dokimasia' in msg else '') + msg
                  for i,msg in enumerate(messages))

def fake_deployment(drift=()):
 return patch.multiple(w.deployment, read_record=lambda: {},
   previous_image=lambda _: FALLBACK, differences=lambda *a, **kw: list(drift),
   observe=lambda: dict.fromkeys(w.deployment.active_daemons(), {'Id':'TEST', 'State':{'Running':True}}))

class DeployWatchTests(unittest.TestCase):
 def row(self, copied=True,moved=True,folder='AI Reviewed',mid='<TEST>'):
  import json
  return {'uid':1,'message_id':mid,'decision_evidence':json.dumps({'result':{'copied':copied,'moved':moved,'folder':folder}})}
 def test_verified_move_green(self):self.assertEqual(w.decision_failures([self.row()]),[])
 def test_verified_move_ai_quarantine_green(self):self.assertEqual(w.decision_failures([self.row(folder='AI Quarantine')]),[])
 def test_move_without_copy_red(self):self.assertTrue(w.decision_failures([self.row(False,True)]))
 def test_copy_without_move_red(self):self.assertTrue(w.decision_failures([self.row(True,False)]))
 def test_no_action_green(self):self.assertFalse(w.decision_failures([self.row(False,False)]))
 def test_junk_red(self):self.assertTrue(w.decision_failures([self.row(folder='Junk')]))
 def test_missing_mid_red(self):self.assertTrue(w.decision_failures([self.row(mid='')]))
 def test_missing_evidence_red(self):self.assertTrue(w.decision_failures([{'uid':1,'decision_evidence':'{}'}]))
 def test_duplicate_uid_red(self):self.assertTrue(w.log_failures("uid=1 {'moved': True}\nuid=1 {'moved': True}"))
 def test_distinct_uid_green(self):self.assertFalse(w.log_failures("uid=1 {'moved': True}\nuid=2 {'moved': True}"))
 def test_exception_red(self):self.assertTrue(w.log_failures('Traceback (most recent call last)'))
 def test_log_normal_green(self):self.assertFalse(w.log_failures('poll complete new=0'))
 def test_completed_cycle_recovers_traceback_and_records_note(self):
  notes=[]
  self.assertEqual(w.log_failures(daemon_logs(AUTH, 'Traceback (most recent call last):',
                   '    raise Exception', 'Exception: login refused', OK), notes=notes), [])
  self.assertEqual(notes,[{'reason':'recovered_cycle_failures','count':1}])
 def test_recovery_does_not_clear_other_tripwires(self):
  logs=daemon_logs("INFO dokimasia: uid=7 {'moved': True}", AUTH,
                   'CRITICAL dokimasia.store: audit write failed', OK,
                   "INFO dokimasia: uid=7 {'moved': True}")
  self.assertEqual({f['reason'] for f in w.log_failures(logs)},
                   {'duplicate_uid_move','daemon_exception'})
 def test_bad_rollback_user_no_effects(self):
  with patch.object(w,'run',side_effect=AssertionError('forbidden')):
   with self.assertRaises(ValueError):w.rollback('other')

class PartialLatchTests(unittest.TestCase):
 def test_red_mailbox_does_not_stop_healthy_mailbox_monitoring(self):
  import json,tempfile,sys
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   (root/'RED.json').write_text('{"TEST":"preserved red"}')
   (root/'watch-settings.json').write_text(json.dumps({'active':{'child1':100}}))
   with patch.object(w,'RUN',root),patch.object(sys,'argv',['watch']),patch.object(w,'tick',return_value=0) as tick:
    self.assertEqual(w.main(),0)
    tick.assert_called_once()
   self.assertEqual(json.loads((root/'RED.json').read_text()),{'TEST':'preserved red'})
 def test_fully_red_latch_never_reactivates(self):
  import json,tempfile,sys
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory);(root/'RED.json').write_text('{}');(root/'watch-settings.json').write_text('{"active":{}}')
   with patch.object(w,'RUN',root),patch.object(sys,'argv',['watch']),patch.object(w,'tick') as tick:
    self.assertEqual(w.main(),1);tick.assert_not_called()

class RuntimeConfigTests(unittest.TestCase):
 def test_tick_rejects_old_container_even_when_host_config_safe(self):
  import json, tempfile, types
  import psycopg2
  from unittest.mock import MagicMock
  conn=MagicMock();cur=MagicMock()
  conn.__enter__.return_value=conn
  conn.cursor.return_value.__enter__.return_value=cur
  cur.fetchone.side_effect=lambda: {'v':'10','n':1,'last':100,'p4':False,'phase':'pre-017'}
  cur.fetchall.return_value=[]
  def fake_run(*cmd):
   if cmd[:2]==('docker','inspect'):
    return json.dumps([{'Image':'TEST-approved','RestartCount':0,'State':{'Running':True}}])
   if cmd[:2]==('docker','exec'):
    return json.dumps({'mode':'move','spam':'Junk','source_hashes':{'actions':'OLD-JUNK-CODE'}})
   return ''
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   (root/'watch-settings.json').write_text(json.dumps({'alert_boundary':115,'active':{'robin':100},'new_image':'TEST-approved'}))
   with fake_deployment(), patch.object(w,'RUN',root), patch.object(w,'config',return_value=types.SimpleNamespace(actions=types.SimpleNamespace(mode='move'),folders=types.SimpleNamespace(spam='Junk'))), patch.object(w,'run',side_effect=fake_run), patch.object(w,'rollback',return_value={'TEST':'rollback'}) as rb, patch.object(w,'evaluate',return_value=({},[])), patch.object(psycopg2,'connect',return_value=conn), patch('dokimasia.baseline.resolve_dsn',return_value='TEST-NO-DB'), patch.object(w.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout='',stderr='')), patch('dokimasia.matrix_send.send_to',side_effect=RuntimeError('TEST no network')):
    # No host change or real Docker/SQL/IMAP/Matrix is possible in this fixture.
    w.tick()
    rb.assert_not_called()
   result=json.loads((root/'watch-latest.json').read_text())
   self.assertIn('unsafe_container_code',[f['reason'] for f in result['failures']])

 def test_active_tick_checks_container_not_only_host(self):
  import inspect
  self.assertIn('runtime_failures(runtime_config(user))',inspect.getsource(w.tick))
 def test_probe_reads_container_loader_not_host(self):
  import json
  with patch.object(w,'run',return_value=json.dumps({'mode':'move','spam':'Junk'})) as call:
   self.assertEqual(w.runtime_config('robin'),{'mode':'move','spam':'Junk'})
  argv=call.call_args.args
  self.assertEqual(argv[:4],('docker','exec','dokimasia-robin','python'))
  self.assertIn('/config/robin-pg.toml',argv[-1])
  self.assertIn('load_config',argv[-1])
 def test_probe_bad_mailbox_never_executes(self):
  with patch.object(w,'run',side_effect=AssertionError('forbidden')):
   with self.assertRaises(ValueError):w.runtime_config('other')
 def test_old_runtime_junk_capable_code_red_even_host_fixed(self):
  self.assertEqual(w.runtime_failures({'mode':'move','spam':'Junk','source_hashes':{}}),[{'reason':'unsafe_container_code'}])
 def test_move_junk_name_approved_code_green(self):
  self.assertEqual(w.runtime_failures({'mode':'move','spam':'Junk','source_hashes':w.approved_hashes()}),[])
 def test_flag_only_runtime_red_for_active_phase(self):
  self.assertTrue(w.runtime_failures({'mode':'flag_only','spam':'Junk','source_hashes':w.approved_hashes()}))


def _tick(root, active, failures, rollback=None, module=None, legacy='TEST-approved', actual_image='TEST-approved', drift=(), send=None, logs=('', ''), phase='pre-017'):
 """Drive tick() against mocked DB, containers and transport: no live read or write."""
 import json, types
 import psycopg2
 from unittest.mock import MagicMock
 w_ = module or w
 (root/'watch-settings.json').write_text(json.dumps({'alert_boundary':115,'active':dict(active),
   'new_image':legacy,'historical_human_resolved':[112,135]}))
 conn=MagicMock(); cur=MagicMock()
 conn.__enter__.return_value=conn
 conn.cursor.return_value.__enter__.return_value=cur
 cur.fetchone.side_effect=lambda: {'v':'10','n':1,'last':100,'p4':False,'phase':phase}
 cur.fetchall.return_value=[]
 def fake_run(*cmd):
  if cmd[:2]==('docker','inspect'):
   return json.dumps([{'Image':actual_image,'RestartCount':0,'State':{'Running':True}}])
  if cmd[:2]==('docker','exec'):
   return json.dumps({'mode':'move','spam':'Junk','source_hashes':{'actions':'TEST'}})
  return ''
 rb=rollback or (lambda user, image: {'TEST':'rollback'})
 with fake_deployment(drift),patch.object(w_,'RUN',root),patch.object(w_,'run',side_effect=fake_run),\
      patch.object(w_,'rollback',side_effect=rb) as rb_patch,\
      patch.object(w_,'evaluate',return_value=({},list(failures))),\
      patch.object(w_,'approved_hashes',return_value={'actions':'TEST'}),\
      patch.object(w_,'config',return_value=types.SimpleNamespace(actions=types.SimpleNamespace(mode='move'),folders=types.SimpleNamespace(spam='Junk'))),\
      patch.object(w_,'runtime_config',return_value={'mode':'move','spam':'Junk','source_hashes':{'actions':'TEST'}}),\
      patch.object(psycopg2,'connect',return_value=conn),\
      patch('dokimasia.baseline.resolve_dsn',return_value='TEST-NO-DB'),\
      patch.object(w_.subprocess,'run',return_value=types.SimpleNamespace(returncode=0,stdout=logs[0],stderr=logs[1])),\
      patch('dokimasia.matrix_send.send_to',side_effect=send or RuntimeError('TEST no network')):
  rc=w_.tick()
 return (rc,rb_patch,json.loads((root/'watch-latest.json').read_text()),
         json.loads((root/'watch-settings.json').read_text()),cur)


class CycleGateTests(unittest.TestCase):
 def test_persistent_failure_blocks_until_real_poll_same_container(self):
  import tempfile
  active={'robin':100}
  first, failure, retry, reconnect, success = daemon_logs(
   OK, AUTH, AUTH, 'INFO dokimasia.imap_client: imap connected', OK).splitlines()
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   # Docker separates stdout/stderr; a success must be ordered by time, not stream.
   errors='\n'.join([failure,retry,reconnect])
   rc,rb,latest,settings,_=_tick(root,active,[],logs=(first,errors))
   self.assertEqual(rc,1)
   self.assertEqual(latest['failures'],[{'mailbox':'robin@example.com','reason':'daemon_exception'}])
   self.assertEqual(settings['active'],active)
   rb.assert_not_called()
   rc,rb,latest,settings,_=_tick(root,active,[],logs=(first+'\n'+success,errors))
   self.assertEqual(rc,0)
   self.assertEqual(latest['failures'],[])
   self.assertEqual(latest['mailboxes']['robin']['log_notes'],[{'reason':'recovered_cycle_failures','count':2}])
   self.assertEqual(settings['active'],active)
   rb.assert_not_called()


class AlertOwnershipTests(unittest.TestCase):
 """An alert that names no mailbox may never authorise a rollback."""

 def ownerless_failures(self):
  boxes=('child1@example.com','child2@example.com')
  samples={b:{'cursor':'10','mail_stamp':[1,900],'poll_at':1000} for b in boxes}
  state,_=w.evaluate(samples,[],{},now=1000)
  return w.evaluate(samples,[{'id':135,'mailbox':'','created_at':900,'printed_at':None}],
                    state,now=2000)[1]

 def test_ownerless_aggregate_alert_stays_visible(self):
  self.assertEqual({f['reason'] for f in self.ownerless_failures()},
                   {'unroutable_alert','undelivered_alert'})

 def test_ownerless_alert_yields_no_rollback_target(self):
  targets,unowned=w.rollback_targets(self.ownerless_failures(),{'child1':1,'child2':2})
  self.assertEqual(targets,set())
  self.assertEqual({u['alert_id'] for u in unowned},{135})

 def test_attributable_failure_targets_only_that_mailbox(self):
  targets,unowned=w.rollback_targets([{'mailbox':'child2@example.com','reason':'moved_message_missing_in_review'}],
                                     {'child1':1,'child2':2})
  self.assertEqual((targets,unowned),({'child2'},[]))

 def test_latched_mailbox_is_neither_re_rolled_back_nor_unowned(self):
  targets,unowned=w.rollback_targets([{'mailbox':'robin@example.com','reason':'undelivered_alert'}],{'child2':2})
  self.assertEqual((targets,unowned),(set(),[]))

 def test_unknown_mailbox_cannot_select_another_mailbox(self):
  targets,unowned=w.rollback_targets([{'mailbox':'postmaster@example.net','reason':'unsafe_config'}],{'child1':1})
  self.assertEqual(targets,set())
  self.assertTrue(unowned)

 def test_tick_with_ownerless_alert_calls_no_rollback(self):
  import tempfile
  with tempfile.TemporaryDirectory() as directory:
   rc,rb,latest,settings,_=_tick(Path(directory),{'child1':1,'child2':2},self.ownerless_failures())
  rb.assert_not_called()
  self.assertEqual(rc,1)
  self.assertEqual(settings['active'],{'child1':1,'child2':2})
  self.assertEqual({u['alert_id'] for u in latest['unowned_failures']},{135})
  self.assertEqual(latest['rollback'],{})

 def test_exemptions_are_bound_from_settings_not_hardcoded(self):
  import tempfile
  with tempfile.TemporaryDirectory() as directory:
   _,_,_,_,cur=_tick(Path(directory),{'child2':2},[])
  calls=[c for c in cur.execute.call_args_list if 'dokimasia.alerts' in c.args[0]]
  self.assertEqual(len(calls),1)
  sql,params=calls[0].args
  self.assertNotIn('id<>112',sql)
  self.assertIn('id = ANY',sql)
  self.assertEqual(params,[115,[112,135]])

 def test_exempt_ids_validated(self):
  self.assertEqual(w.exempt_ids({'historical_human_resolved':[135,112,135]}),[112,135])
  self.assertEqual(w.exempt_ids({}),[])
  with self.assertRaises(ValueError):
   w.exempt_ids({'historical_human_resolved':['x']})


class PartialRollbackTests(unittest.TestCase):
 """One mailbox's failed rollback must not hide or abort the others."""

 def test_failed_rollback_keeps_mailbox_active_and_others_continue(self):
  import tempfile
  def rb(user, image):
   self.assertEqual(image,FALLBACK)
   if user=='child1': raise RuntimeError('TEST compose failure')
   return {'TEST':'rolled back'}
  with tempfile.TemporaryDirectory() as directory:
   rc,_,latest,settings,_=_tick(Path(directory),{'child1':1,'child2':2},
     [{'mailbox':'child1@example.com','reason':'moved_message_missing_in_review'},
      {'mailbox':'child2@example.com','reason':'moved_message_missing_in_review'}],rollback=rb)
  self.assertEqual(latest['rollback']['child1'],{'error':'RuntimeError'})
  self.assertEqual(latest['rollback']['child2'],{'TEST':'rolled back'})
  # converged mailbox is latched; the failed one stays supervised so it can retry
  self.assertEqual(settings['active'],{'child1':1})
  self.assertEqual(rc,1)

 def test_probe_crash_never_rewrites_configs(self):
  import json,tempfile,sys
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   (root/'watch-settings.json').write_text(json.dumps({'active':{'child1':1,'child2':2}}))
   with patch.object(w,'RUN',root),patch.object(sys,'argv',['watch']),\
        patch.object(w,'tick',side_effect=RuntimeError('TEST probe')),\
        patch.object(w,'rollback') as rb,\
        patch('dokimasia.matrix_send.send_to',side_effect=RuntimeError('TEST no network')):
    self.assertEqual(w.main(),2)
   rb.assert_not_called()
   self.assertEqual(json.loads((root/'watch-settings.json').read_text())['active'],
                    {'child1':1,'child2':2})
   (red,) = [p for p in root.glob('RED-*.json')]
   evidence=json.loads(red.read_text())
   self.assertEqual(evidence['failures'][0]['reason'],'watch_probe_failed')
   self.assertEqual(evidence['rollback'],{})
   self.assertFalse((root/'watch-latest.json').exists())


class RollbackConfigTests(unittest.TestCase):
 def write_config(self,path,mode):
  path.write_text('[imap]\nhost = "TEST"\npassword_env = "TEST_PW"\n\n'
                  '[actions]\nmode = "%s"\n\n[folders]\nspam = "Junk"\n' % mode)

 def run_rollback(self,root,mode):
  import hashlib,json
  p=root/'child1-pg.toml'
  if not p.exists():
   self.write_config(p,mode)
  def fake_run(*cmd):
   if cmd[:2]==('docker','inspect'):
    return json.dumps([{'Image':FALLBACK,'State':{'Running':True}}])
   if cmd[:2]==('docker','exec'):
    return hashlib.sha256(p.read_bytes()).hexdigest()+'  /config/child1-pg.toml'
   return ''
  with patch.object(w,'RUN',root),patch.object(w,'CONFIG',root),patch.object(w,'run',side_effect=fake_run):
   return w.rollback('child1', FALLBACK),p

 def test_already_safe_config_is_byte_identical_and_not_touched(self):
  import tempfile
  with tempfile.TemporaryDirectory() as directory:
   root=Path(directory)
   p=root/'child1-pg.toml';self.write_config(p,'flag_only')
   before=p.read_bytes();stamp=p.stat().st_mtime_ns
   result,_=self.run_rollback(root,'flag_only')
   self.assertEqual(p.read_bytes(),before)
   self.assertEqual(p.stat().st_mtime_ns,stamp)
  self.assertEqual(result['mode'],'flag_only')

 def test_move_config_is_written_to_flag_only_once(self):
  import tempfile
  with tempfile.TemporaryDirectory() as directory:
   result,p=self.run_rollback(Path(directory),'move')
   self.assertIn('mode = "flag_only"',p.read_text())
   self.assertNotIn('mode = "move"',p.read_text())
  self.assertEqual(result['mode'],'flag_only')


class WatcherAlarmTests(unittest.TestCase):
 """W4: pre-017 emergency stop names exact manual recovery; post-017 holds without false rollback wording."""

 def test_pre_017_alarm_names_unit_target_sha_and_recovery_commands(self):
  import tempfile
  target_sha='188d0c37a3a4e252ddadc6e405a90b5337664221'
  sent=[]
  def fake_send(recipient, text, txn_key=''):
   sent.append((recipient, text, txn_key))
   return '$event-pre017'
  with tempfile.TemporaryDirectory() as directory:
   with patch.object(w.deployment, 'previous_commit', return_value=target_sha), \
        patch('dokimasia.matrix_send.room_for', return_value='!TEST'), \
        patch('dokimasia.matrix_send.credentials', return_value=('TEST', 'TEST')), \
        patch('dokimasia.matrix_send.homeserver', return_value='http://TEST.invalid'), \
        patch('dokimasia.matrix_send._request', side_effect=lambda *a, **kw:
              (200, {'content': {'body': sent[0][1]}})):
    rc,rb,latest,settings,_=_tick(Path(directory),{'child1':100},
      [{'mailbox':'child1@example.com','reason':'copy_move_mismatch'}],
      send=fake_send,phase='pre-017')
  self.assertEqual(rc,1)
  rb.assert_called_once_with('child1',FALLBACK)
  self.assertEqual(len(sent),1)
  text=sent[0][1]
  self.assertIn('child1',text)
  self.assertIn(target_sha,text)
  self.assertIn('bron en attestatie zijn nog niet hersteld',text)
  self.assertIn('git update-ref refs/heads/main '+target_sha,text)
  self.assertIn('python3 scripts/dokimasia-deploy.py verify',text)
  self.assertNotIn('teruggezet',text)

 def test_post_017_alarm_holds_restore_without_rollback_wording(self):
  import tempfile
  sent=[]
  def fake_send(recipient, text, txn_key=''):
   sent.append((recipient, text, txn_key))
   return '$event-post017'
  with tempfile.TemporaryDirectory() as directory:
   with patch('dokimasia.matrix_send.room_for', return_value='!TEST'), \
        patch('dokimasia.matrix_send.credentials', return_value=('TEST', 'TEST')), \
        patch('dokimasia.matrix_send.homeserver', return_value='http://TEST.invalid'), \
        patch('dokimasia.matrix_send._request', side_effect=lambda *a, **kw:
              (200, {'content': {'body': sent[0][1]}})):
    rc,rb,latest,settings,_=_tick(Path(directory),{'child1':100},
      [{'mailbox':'child1@example.com','reason':'copy_move_mismatch'}],
      send=fake_send,phase='post-017')
  self.assertEqual(rc,1)
  rb.assert_not_called()
  self.assertEqual(latest.get('rollback_held'),['child1'])
  self.assertEqual(len(sent),1)
  text=sent[0][1]
  self.assertIn('geen automatische rollback (post-017)',text)
  self.assertIn('child1',text)
  self.assertNotIn('teruggezet',text)
  self.assertNotIn('noodrem uitgevoerd',text)


if __name__=='__main__':unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
