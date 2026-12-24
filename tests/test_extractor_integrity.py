"""Optional extractor attestation, without weakening unknown/application guards."""
import copy
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
from dokimasia import integrity as i

ROOT = Path(__file__).resolve().parents[1]

class ExtractorDiscovery(unittest.TestCase):
    def check(self, running, required=False, auxiliary=None):
        class Transport:
            def json(self, args):
                if args[0]=='ps': return running
                raise ValueError('not-running')
        sha='a'*64; image='sha256:'+'b'*64
        evidence={'daemon':{'attested_sha':sha,'baked_sha':sha,'source_sha':sha,'declared_image_id':image,
                            'actual_image_id':image,'attachment_required':required}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(i,'collect_unit',return_value=evidence), \
             patch.object(i,'collect_extractor',create=True,**({'side_effect':ValueError('extractor-not-healthy')} if auxiliary is False else
                        {'return_value':i.verdict('ok','current',container='dokimasia-attachment-extractor',components={})})) as collect:
            result=i.check(ROOT,Path(tmp)/'expected.json',transport=Transport())
        return result,collect.call_count

    def test_running_extractor_is_attested_not_ignored(self):
        result,calls=self.check(['dokimasia-attachment-extractor'])
        self.assertEqual(result['verdict'],'ok')
        self.assertEqual(calls,1)
        self.assertIn('attachment-extractor',result['units'])

    def test_missing_required_extractor_is_red(self):
        result,calls=self.check([],required=True,auxiliary=False)
        self.assertEqual(result['verdict'],'unproven')
        self.assertEqual(calls,1)

    def test_absent_disabled_extractor_is_not_required(self):
        result,calls=self.check([])
        self.assertEqual(result['verdict'],'ok');self.assertEqual(calls,0)

    def test_unknown_container_stays_red(self):
        result,_=self.check(['dokimasia-surprise'])
        self.assertEqual(result['verdict'],'unproven')
        self.assertEqual(result['units']['dokimasia-surprise']['reasons'][0]['code'],'unregistered-unit')

    def test_mgtest_namespace_is_outside_production_discovery(self):
        # Return a superset of Docker's name filter to prove the production
        # prefix check itself excludes disposable infrastructure.
        with patch.dict(i.os.environ, {'DOKIMASIA_INTEGRITY_IGNORE': ''}):
            result,calls=self.check(['mgtest-extractor-run92', 'mgtest-postgres-run92'])
        self.assertEqual(result['verdict'],'ok')
        self.assertEqual(calls,0)
        self.assertFalse(any(name.startswith('mgtest-') for name in result['units']))

    def test_test_sidecar_does_not_hide_unknown_production_unit(self):
        with patch.dict(i.os.environ, {'DOKIMASIA_INTEGRITY_IGNORE': ''}):
            result,_=self.check(['mgtest-extractor-run92', 'dokimasia-new-production'])
        self.assertEqual(result['verdict'],'unproven')
        self.assertEqual(result['units']['dokimasia-new-production']['reasons'][0]['code'],
                         'unregistered-unit')
        self.assertNotIn('mgtest-extractor-run92',result['units'])

    def test_dokimasia_test_name_is_not_an_exemption(self):
        with patch.dict(i.os.environ, {'DOKIMASIA_INTEGRITY_IGNORE': ''}):
            result,_=self.check(['dokimasia-extractor-test-run63'])
        self.assertEqual(result['verdict'],'unproven')
        self.assertEqual(result['units']['dokimasia-extractor-test-run63']['reasons'][0]['code'],
                         'unregistered-unit')

    def test_running_broken_extractor_is_red_even_disabled(self):
        result,calls=self.check(['dokimasia-attachment-extractor'],auxiliary=False)
        self.assertEqual(result['verdict'],'unproven');self.assertEqual(calls,1)

class ExtractorContract(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        (self.root/'decl.json').write_text(json.dumps({'services':{'attachment-extractor':{'image':'TEST:extractor'}}}))
        self.source=i.file_manifest(ROOT,i.EXTRACTOR_FILES)
        self.profile=i.read_json(ROOT/'deploy/seccomp-extractor.json')
        self.info={'Id':'c'*64,'Image':'sha256:'+'d'*64,'RestartCount':0,'State':{'Running':True,'StartedAt':'TEST','Health':{'Status':'healthy'}},
                   'Config':{'User':'10001:10001','Labels':{'com.docker.compose.project.config_files':str(self.root/'decl.json')}},
                   'HostConfig':{'Privileged':False,'CapAdd':None,'CapDrop':['ALL'],'ReadonlyRootfs':True,'Init':True,'NetworkMode':'none',
                                 'PidsLimit':32,'Memory':512*1024*1024,'MemorySwap':512*1024*1024,'NanoCpus':1000000000,
                                 'Tmpfs':{'/tmp':'rw,noexec,nosuid,nodev,size=64m'},'LogConfig':{'Type':'none'},
                                 'SecurityOpt':['no-new-privileges:true','apparmor=docker-default','seccomp='+json.dumps(self.profile)]},
                   'Mounts':[{'Type':'volume','Name':'dokimasia_attachment-channel','Destination':'/run/dokimasia-extractor','RW':True}]}
        self.image={'Id':self.info['Image'],'Config':{'Labels':{i.EXTRACTOR_LABEL:i.manifest_sha(self.source)}}}
        self.probe={'errors':[],'files':self.source}
        self.volume={'Driver':'local','Options':{'type':'tmpfs','device':'tmpfs','o':'size=1m,mode=1777'}}
        outer=self
        class Transport:
            def json(self,args):
                if args[0]=='inspect':return [copy.deepcopy(outer.info)]
                if args[0]=='image':return [copy.deepcopy(outer.image)]
                if args[0]=='exec':return copy.deepcopy(outer.probe)
                if args[0]=='volume':return [copy.deepcopy(outer.volume)]
                raise AssertionError(args)
        self.transport=Transport()

    def collect(self):return i.collect_extractor(ROOT,self.transport)

    def _write_instance(self, extra_features=''):
        inst_path=self.root/'instance.toml'
        inst_path.write_text(
            '[instance]\nname = "Test"\n\n[mailboxes.primary]\naddress = "primary@example.org"\n'
            + (f'\n[features]\n{extra_features}' if extra_features else ''),
            encoding='utf-8',
        )
        return str(inst_path)

    def test_separate_image_attests_without_uniformity_exemption_for_apps(self):
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: ''}):
            row=self.collect()
        self.assertEqual(row['state'],'ok');self.assertTrue(row['evidence']['channel_volatile'])
        self.assertEqual(row['evidence']['apparmor_profile'],'docker-default')
        # Hardened 0770 tmpfs options must also attest cleanly; arbitrary options must fail.
        self.volume={'Driver':'local','Options':{'type':'tmpfs','device':'tmpfs','o':'size=1m,uid=10001,gid=10001,mode=0770'}}
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: ''}):
            row_0770=self.collect()
        self.assertEqual(row_0770['state'],'ok');self.assertTrue(row_0770['evidence']['channel_volatile'])
        self.volume={'Driver':'local','Options':{'type':'tmpfs','device':'tmpfs','o':'size=1m,mode=0777'}}
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: ''}):
            with self.assertRaises(ValueError):
                self.collect()
        self.volume={'Driver':'local','Options':{'type':'tmpfs','device':'tmpfs','o':'size=1m,uid=10001,gid=10001,mode=0770'}}
        app={'image_id':'sha256:'+'e'*64,'state':'ok','components':{'daemon':i.verdict('ok','current')}}
        result={'units':{'a':copy.deepcopy(app),'b':copy.deepcopy(app),'attachment-extractor':row}}
        self.assertEqual(i.enforce_uniformity(result)['units']['a']['state'],'ok')
        result['units']['b']['image_id']='sha256:'+'f'*64
        self.assertEqual(i.enforce_uniformity(result)['units']['a']['state'],'drift')

    def test_each_security_boundary_is_mandatory(self):
        for key,value in [('Privileged',True),('CapAdd',['SYS_ADMIN']),('CapDrop',[]),('ReadonlyRootfs',False),('Init',False),('NetworkMode','host'),('PidsLimit',0),('Memory',0),('MemorySwap',-1),('NanoCpus',0),('Tmpfs',{}),('LogConfig',{'Type':'json-file'}),('SecurityOpt',['seccomp=unconfined'])]:
            with self.subTest(key=key):
                original=self.info['HostConfig'][key];self.info['HostConfig'][key]=value
                with self.assertRaises(ValueError):self.collect()
                self.info['HostConfig'][key]=original

    def test_seccomp_drift_is_red(self):
        self.info['HostConfig']['SecurityOpt'][-1]='seccomp={}'
        with self.assertRaisesRegex(ValueError,'seccomp'):self.collect()

    def test_unconfined_apparmor_fails_closed_by_default(self):
        self.info['HostConfig']['SecurityOpt'][1]='apparmor=unconfined'
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: ''}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

    def test_env_opt_in_apparmor_profiles_and_boundary_locks(self):
        for profile, opt in (
            ('unconfined', 'apparmor=unconfined'),
            ('unconfined', 'apparmor:unconfined'),
            ('dokimasia-extractor', 'apparmor=dokimasia-extractor'),
        ):
            with self.subTest(profile=profile, opt=opt):
                self.info['HostConfig']['SecurityOpt'][1]=opt
                with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: profile}):
                    row=self.collect()
                self.assertEqual(row['state'],'ok')
                self.assertEqual(row['evidence']['apparmor_profile'],profile)

        # Mismatched AppArmor must still fail closed.
        self.info['HostConfig']['SecurityOpt'][1]='apparmor=docker-default'
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

        # Other sandbox boundaries remain strictly enforced even under unconfined.
        self.info['HostConfig']['SecurityOpt']=['apparmor=unconfined','seccomp='+json.dumps(self.profile)]
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

        self.info['HostConfig']['SecurityOpt']=['no-new-privileges:true','apparmor=unconfined','seccomp={}']
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

        self.info['HostConfig']['SecurityOpt']=['no-new-privileges:true','apparmor=unconfined','seccomp='+json.dumps(self.profile),'label=disable']
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

        self.info['HostConfig']['SecurityOpt']=['no-new-privileges:true','apparmor=unconfined','seccomp='+json.dumps(self.profile)]
        self.info['HostConfig']['NetworkMode']='bridge'
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-boundary-mismatch'):self.collect()
        self.info['HostConfig']['NetworkMode']='none'

        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': '', i.EXTRACTOR_APPARMOR_ENV: 'bad profile!'}):
            with self.assertRaisesRegex(ValueError,'extractor-apparmor-policy-invalid'):self.collect()

    def test_instance_toml_apparmor_opt_in_and_precedence_over_env(self):
        for profile in ('unconfined', 'dokimasia-extractor'):
            inst_path=self._write_instance(f'extractor_apparmor = "{profile}"\n')
            self.info['HostConfig']['SecurityOpt'][1]=f'apparmor={profile}'
            with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': inst_path, i.EXTRACTOR_APPARMOR_ENV: ''}):
                row=self.collect()
            self.assertEqual(row['state'],'ok')
            self.assertEqual(row['evidence']['apparmor_profile'],profile)

        # Explicit docker-default in instance.toml cannot be weakened by env var.
        strict_inst=self._write_instance('extractor_apparmor = "docker-default"\n')
        self.info['HostConfig']['SecurityOpt'][1]='apparmor=unconfined'
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': strict_inst, i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            with self.assertRaisesRegex(ValueError,'extractor-seccomp-mismatch'):self.collect()

        # When omitted from instance.toml, env fallback still works.
        omitted_inst=self._write_instance('')
        with patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': omitted_inst, i.EXTRACTOR_APPARMOR_ENV: 'unconfined'}):
            row=self.collect()
        self.assertEqual(row['evidence']['apparmor_profile'],'unconfined')

    def test_raw_host_mount_is_red(self):
        self.info['Mounts'].append({'Type':'bind','Destination':'/secrets'})
        with self.assertRaisesRegex(ValueError,'mount'):self.collect()

    def test_persistent_channel_is_red(self):
        self.volume['Options']={}
        with self.assertRaisesRegex(ValueError,'volatile'):self.collect()

    def test_missing_build_label_is_red(self):
        self.image['Config']['Labels']={}
        with self.assertRaisesRegex(ValueError,'baked-label'):self.collect()

    def test_runtime_or_origin_drift_is_red(self):
        self.probe['errors']=['outside-app-origin']
        with self.assertRaisesRegex(ValueError,'runtime'):self.collect()

    def test_bad_health_and_restart_are_red(self):
        for state in ('starting','unhealthy'):
            self.info['State']['Health']['Status']=state
            with self.assertRaisesRegex(ValueError,'not-healthy'):self.collect()
        self.info['State']['Health']['Status']='healthy';self.info['RestartCount']=1
        with self.assertRaisesRegex(ValueError,'not-healthy'):self.collect()

    def test_source_drift_is_red(self):
        self.probe['files']['dokimasia/bills.py']='0'*64
        with self.assertRaisesRegex(ValueError,'runtime'):self.collect()
