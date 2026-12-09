"""Offline release CLI fixtures: no Docker, mail, config, PG or alert writes."""
import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('overlay_release_cli', ROOT / 'scripts/dokimasia-release.py')
c = importlib.util.module_from_spec(spec)
spec.loader.exec_module(c)
ENV = 'DOKIMASIA_ATTACHMENT_EXTRACTION'
CHANNEL = '/run/dokimasia-extractor'
OVERLAY = 'deploy/compose.attachments.yaml'
USERS = ('robin', 'partner', 'child1', 'child2')


def cfg(enabled=True):
    services = {u: {'image': 'TEST-tag', 'environment': {}, 'volumes': []} for u in USERS}
    if enabled:
        for s in services.values():
            s['environment'][ENV] = '1'
            s['volumes'] = [dict(source='attachment-channel', target=CHANNEL, read_only=True)]
        services['attachment-extractor'] = dict(network_mode='none', user='10001:10001', cap_drop=['ALL'],
            read_only=True, pids_limit=32, mem_limit=536870912, logging={'driver':'none'},
            security_opt=['no-new-privileges:true', 'seccomp=/TEST/seccomp.json'],
            volumes=[dict(source='attachment-channel',target=CHANNEL)])
    return {'services': services}


def actual(enabled=True):
    return {'Id': 'a'*64, 'Image':'sha256:'+'b'*64, 'RestartCount':0,
            'State':{'Running':True,'StartedAt':'TEST-start','Health':{'Status':'healthy'}},
            'Config':{'Env':[ENV+'=1'] if enabled else []},
            'Mounts':[dict(Type='volume', Destination=CHANNEL, Name='TEST-channel', RW=False)] if enabled else []}


class OverlayTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root/'deploy').mkdir()
        for p in ('compose.yaml','compose.attachments.yaml'):
            (self.root/'deploy'/p).write_text('TEST-compose')
        self.policy = self.root/'deploy/release-overlays.json'
        self.policy.write_text('{"attachments":true}')
        self.patchroot = patch.object(c, 'ROOT', self.root)
        self.patchroot.start(); self.addCleanup(self.patchroot.stop)
        self.calls=[]
        self.ext=actual()
        self.render=cfg()
        self.daemon=actual()
        self.commandpatch=patch.object(c,'command',side_effect=self.command)
        self.commandpatch.start();self.addCleanup(self.commandpatch.stop)
        self.imagepatch=patch.object(c,'image')
        self.imagepatch.start();self.addCleanup(self.imagepatch.stop)

    def plan(self):
        # Old source has no policy API: feed it the exact new plan fixture so
        # failures demonstrate lost overlay behavior, not missing attributes.
        value = c.selection(self.root) if hasattr(c,'selection') else {
            'attachments':True,'files':['deploy/compose.yaml',OVERLAY],'hashes':{}}
        return {'tag':'TEST-tag','compose':value}

    def command(self,*args):
        self.calls.append(args)
        if args[:2] == ('docker','inspect'):
            return json.dumps([self.ext])
        if 'config' in args:
            return json.dumps(self.render if OVERLAY in args else cfg(False))
        if args[:2] == ('docker','exec'):
            return '{"mode":"move","spam":"Junk"}'
        return ''

    def test_deploy_preserves_overlay_in_config_and_up(self):
        c.deploy('robin',self.plan())
        calls=[a for a in self.calls if 'config' in a or 'up' in a]
        self.assertEqual(len(calls),2)
        for args in calls:
            self.assertIn(OVERLAY,args)
            self.assertEqual(args[args.index('-f')+1],'deploy/compose.yaml')

    def test_runtime_success_proof_includes_env_mount_and_health(self):
        with patch.object(c,'inspect',return_value=self.daemon), patch.object(c.subprocess,'run') as run:
            run.return_value.stdout='INFO dokimasia: ok new=0 mode=move';run.return_value.stderr=''
            proof=c.verify('robin',self.daemon,self.plan())
        self.assertTrue(proof.get('overlay_proof',{}).get('extractor_healthy'))
        self.assertTrue(proof.get('overlay_proof',{}).get('channel_read_only'))

    def test_active_missing_service_refuses_before_up(self):
        self.render['services'].pop('attachment-extractor')
        with self.assertRaisesRegex(ValueError,'missing attachment-extractor'):
            c.deploy('robin',self.plan())
        self.assertFalse(any('up' in a for a in self.calls))

    def test_explicit_off_omits_overlay_and_reports_off(self):
        self.policy.write_text('{"attachments":false}')
        self.render=cfg(False)
        plan=self.plan()
        c.deploy('robin',plan)
        self.assertFalse(plan['compose']['attachments'])
        self.assertFalse(any(OVERLAY in a for a in self.calls))
        self.assertEqual(c.runtime(actual(False),plan['compose']),{'attachments':False,'overlays':[]})

    def test_bad_runtime_env_rw_mount_health_or_channel_refuses(self):
        for fault in ('env','rw','missing','health','channel'):
            with self.subTest(fault=fault):
                a=actual();ext=actual()
                if fault=='env':a['Config']['Env']=[]
                if fault=='rw':a['Mounts'][0]['RW']=True
                if fault=='missing':a['Mounts']=[]
                if fault=='health':ext['State']['Health']['Status']='unhealthy'
                if fault=='channel':ext['Mounts'][0]['Name']='another-channel'
                with self.assertRaises(ValueError):c.runtime(a,self.plan()['compose'],ext)

    def test_config_missing_env_mount_or_sandbox_refuses(self):
        for fault in ('env','mount','sandbox'):
            with self.subTest(fault=fault):
                self.render=cfg()
                if fault=='env':self.render['services']['child2']['environment']={}
                if fault=='mount':self.render['services']['child1']['volumes'][0]['read_only']=False
                if fault=='sandbox':self.render['services']['attachment-extractor']['network_mode']='host'
                with self.assertRaises(ValueError):c.deploy('robin',self.plan())
        self.assertFalse(any('up' in a for a in self.calls))

    def test_policy_or_compose_drift_refuses(self):
        plan=self.plan()
        (self.root/'deploy/compose.yaml').write_text('changed')
        with self.assertRaisesRegex(ValueError,'changed since preview'):c.deploy('robin',plan)
        self.assertFalse(any('up' in a for a in self.calls))

    def test_legacy_plan_cannot_be_cut_over(self):
        with self.assertRaises(ValueError):c.deploy('robin',{'tag':'TEST-tag'})
        self.assertFalse(any('up' in a for a in self.calls))

    def test_verification_failure_rolls_back_and_never_consumes(self):
        plan=self.plan()
        def apply(journal,legacy,user,inspect,deploy,verify):
            deploy(user,plan)
            raise ValueError('attachment runtime env/read-only channel missing')
        with patch.object(c,'inspect',return_value=actual()), patch.object(c.r,'apply',side_effect=apply), patch.object(c,'verify',return_value={'TEST':'restored'}) as verify:
            with self.assertRaisesRegex(RuntimeError,'previous image/features restored'):
                c.apply_release('TEST-journal','TEST-legacy','robin',plan)
        ups=[a for a in self.calls if 'up' in a]
        self.assertEqual(len(ups),2)
        self.assertIn('--project-directory',ups[-1])
        verify.assert_called_once()

    def test_precondition_failure_never_rolls_back_or_recreates(self):
        self.render=cfg(False)
        with self.assertRaises(ValueError):c.apply_release('TEST','TEST','robin',self.plan())
        self.assertFalse(any('up' in a for a in self.calls))

    def test_rollback_failure_is_loud(self):
        plan=self.plan()
        def apply(journal,legacy,user,inspect,deploy,verify):
            deploy(user,plan)
            raise ValueError('bad postcondition')
        with patch.object(c,'inspect',return_value=actual()),patch.object(c.r,'apply',side_effect=apply),patch.object(c,'verify',side_effect=RuntimeError('rollback unhealthy')):
            with self.assertRaisesRegex(RuntimeError,'rollback unhealthy'):c.apply_release('TEST','TEST','robin',plan)

    def test_safety_disabled_daemon_is_not_automatically_reactivated(self):
        with patch.object(c,'inspect',return_value=actual(False)):
            with self.assertRaisesRegex(ValueError,'reactivation'):
                c.apply_release('TEST','TEST','robin',self.plan())
        self.assertFalse(any('up' in a for a in self.calls))

    def test_real_authorization_postcondition_failure_restores_old_contract(self):
        old=actual();new=actual()
        new['Id']='c'*64;new['Image']='sha256:'+'d'*64;new['Config']['Env']=[]
        current=[old]
        plan=self.plan()
        plan.update(old_image=old['Image'],new_image=new['Image'],commit='e'*40,
            tag='dokimasia:deploy-20261117-eeeeeee',
            identities={u:c.r.identity(old) for u in USERS},
            preconditions={'tests_green':True,'built_by_task':'t_9111789a','single_owner':True},
            evidence=str(self.root/'evidence'),owner='TEST',lock=str(self.root/'watch.lock'))
        Path(plan['evidence']).write_text('TEST')
        for u in USERS:self.render['services'][u]['image']=plan['tag']
        journal=self.root/'journal';journal.touch()
        c.r.authorize(journal,old['Image'],plan,lambda u:old)
        def command(*args):
            result=self.command(*args)
            if 'up' in args:current[0]=old if '--project-directory' in args else new
            return result
        with patch.object(c,'inspect',side_effect=lambda u:copy.deepcopy(current[0])),patch.object(c,'command',side_effect=command),patch.object(c.subprocess,'run') as logs:
            logs.return_value.stdout='INFO dokimasia: ok new=0 mode=move';logs.return_value.stderr=''
            with self.assertRaisesRegex(RuntimeError,'previous image/features restored'):
                c.apply_release(journal,old['Image'],'robin',plan)
        state=c.r.replay(journal,old['Image'])
        self.assertEqual(state['consumed'],set())
        self.assertEqual(state['expected']['robin'],old['Image'])
        self.assertEqual(current[0],old)
        self.assertEqual(sum('up' in args for args in self.calls),2)

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
