"""Offline integrity acceptance. Never needs Docker, mail or database credentials."""
import ast
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(os.environ.get('INTEGRITY_TEST_ROOT', Path(__file__).resolve().parents[1]))

def wrapper():
    spec = importlib.util.spec_from_file_location('health_wrapper', ROOT/'scripts/dokimasia-healthcheck-cron.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod

class OldBehaviorRegressionTest(unittest.TestCase):
    def test_ops_timestamp_is_not_daemon_evidence(self):
        from dokimasia import healthcheck as hc
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'dokimasia').mkdir()
            (root/'dokimasia/ops.py').write_text('# plumbing only')
            os.utime(root/'dokimasia/ops.py', (2000000000, 2000000000))
            with mock.patch.dict(os.environ, {'DOKIMASIA_HEALTH_SOURCE_ROOT':tmp, 'DOKIMASIA_INTEGRITY_MODE':'component','DOKIMASIA_OPS_STATE':tmp,'DOKIMASIA_EXPECTED_STATE':str(root/'expected.json')}, clear=True), mock.patch.object(hc, '_resolve_db', side_effect=RuntimeError), mock.patch.object(hc, 'check_dry_daemon', return_value=(True,'ok dry')), mock.patch.object(hc,'check_imap',return_value=(True,'ok imap')), mock.patch.object(hc.subprocess, 'run', return_value=mock.Mock(stdout='2020-01-01T00:00:00Z',returncode=0)), contextlib.redirect_stdout(io.StringIO()) as out:
                hc.main([])
            self.assertNotIn('older than ops.py',out.getvalue())

    def test_identical_health_failure_is_not_inserted_twice(self):
        w = wrapper()
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {'DOKIMASIA_OPS_STATE':tmp}, clear=True), mock.patch.object(w,'resolve_dsn',return_value='TEST'), mock.patch.object(w.subprocess,'run',return_value=mock.Mock(returncode=1,stdout='FAIL db: TEST',stderr='')), mock.patch.object(w,'pg_alert') as pg, contextlib.redirect_stdout(io.StringIO()):
            w.main(); w.main()
            self.assertEqual(pg.call_count,1)

class IntegrityTest(unittest.TestCase):
    def setUp(self):
        from dokimasia import integrity
        self.i = integrity
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def evidence(self, **kw):
        h='a'*64
        e=dict(component='daemon', actual_image_id='sha256:'+'1'*64, declared_image_id='sha256:'+'1'*64, attested_sha=h, baked_sha=h, source_sha=h, declared_sha=h, expectation=None)
        e.update(kw)
        return e

    def test_truth_table(self):
        i=self.i; old='b'*64; image='sha256:'+'1'*64
        x=dict(image_id=image,declared_image_id=image,manifest_sha=None,allow_legacy_image=True,reason='TEST rollback')
        cases=[({},'ok','current'), ({'registered':False},'unproven','unregistered-unit'), ({'attested_sha':None},'unproven','evidence-missing'), ({'source_sha':None},'unproven','source-missing'), ({'baked_sha':old},'drift','runtime-mismatch'), ({'declared_image_id':None},'unproven','declaration-missing'), ({'expectation':dict(x,image_id='sha256:'+'2'*64)},'drift','unexpected-image'), ({'expectation':dict(x,declared_image_id='sha256:'+'2'*64)},'drift','declaration-changed'), ({'expectation':dict(x,manifest_sha=old)},'drift','expectation-content-mismatch'), ({'expectation':x},'ok','expected-stale'), ({'expectation':x,'source_sha':old},'degraded','recorded-rollback'), ({'declared_image_id':'sha256:'+'2'*64},'ok','declared-behind'), ({'source_sha':old,'declared_sha':old,'declared_image_id':'sha256:'+'2'*64},'drift','deploy-not-applied'), ({'source_sha':old,'declared_sha':None,'declared_image_id':'sha256:'+'2'*64},'drift','undeclared-image'), ({'source_sha':old},'drift','unrecorded-drift'), ({'component':'plumbing','source_sha':old},'warning','source-ahead'), ({'baked_sha':None},'ok','current'), ({'baked_sha':None,'expectation':x},'ok','expected-stale')]
        for patch,state,reason in cases:
            with self.subTest(reason=reason):
                v=i.classify(self.evidence(**patch));self.assertEqual((v['state'],v['reasons'][0]['code']),(state,reason))
        self.assertEqual(i.exit_code('degraded'),1)

    def test_deterministic_and_missing_manifest(self):
        i=self.i
        self.assertEqual(i.manifest_sha({'b':None,'a':'x'}),i.manifest_sha({'a':'x','b':None}))
        self.assertEqual(i.file_manifest(self.root,['absent'],missing_ok=True),{'absent':None})
        with self.assertRaises(FileNotFoundError):i.file_manifest(self.root,['absent'])
        (self.root/'a').write_text('same'); before=i.file_manifest(self.root,['a']);os.utime(self.root/'a',(1,1));self.assertEqual(before,i.file_manifest(self.root,['a']))
        (self.root/'escape').symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):i.file_manifest(self.root,['escape'])

    def test_ordered_migrations_are_attested(self):
        migrations = {str(path.relative_to(ROOT)) for path in (ROOT / 'deploy/sql').glob('[0-9][0-9][0-9]-*.sql')}
        self.assertTrue(migrations)
        for component in ('daemon', 'plumbing', 'cards'):
            with self.subTest(component=component):
                self.assertEqual(migrations.difference(self.i.COMPONENTS[component]['files']), set())

    def test_component_scope_and_required_closure(self):
        i=self.i
        self.assertNotIn('dokimasia/ops.py',i.COMPONENTS['daemon']['files'])
        self.assertNotIn('dokimasia/integrity.py',i.COMPONENTS['daemon']['files'])
        for name in ['feedback','card_effects']:
            self.assertIn('dokimasia/'+name+'.py',i.COMPONENTS['daemon']['files'])
        self.assertIn('watchdog',i.COMPONENTS)
        self.assertEqual(i.UNITS['watchdog']['container'],'dokimasia-watchdog')
        imports_cache = {}
        for component in i.COMPONENTS:
            for path in i.runtime_closure(ROOT, i.COMPONENTS[component]['entrypoints'], imports_cache=imports_cache):
                self.assertIn(path,i.COMPONENTS[component]['files'],(component,path))
        registered=set().union(*(set(v['files']) for v in i.COMPONENTS.values()))
        all_files={str(p.relative_to(ROOT)) for d in ['dokimasia','scripts'] for p in (ROOT/d).rglob('*.py')}
        self.assertEqual(all_files-registered,set(i.NONRUNTIME))

    def test_build_validation(self):
        i=self.i
        bundle=i.build_manifest(ROOT)
        i.validate_bundle(bundle)
        bundle['components']['daemon']['files'].pop('dokimasia/main.py')
        with self.assertRaises(ValueError):i.validate_bundle(bundle)

    def test_minimal_declarations_fail_closed(self):
        i=self.i;p=self.root/'compose.yaml'
        p.write_text('services:\n  robin:\n    image: dokimasia:versioned\n    env_file:\n      - /NEVER/read/secrets\n')
        self.assertEqual(i.read_declarations([p]),{'robin':'dokimasia:versioned'})
        q=self.root/'override.json';q.write_text(json.dumps({'services':{'robin':{'image':'sha256:'+'1'*64}}}))
        self.assertEqual(i.read_declarations([p,q])['robin'],'sha256:'+'1'*64)
        for text in ['services: {}','services:\n  robin:\n    image: ${SECRET}', 'services:\n  robin:\n    image: *anchor', 'services:\n  robin:\n    image: x\n    image: y']:
            p.write_text(text)
            with self.assertRaises(ValueError):i.read_declarations([p])

    def test_corrupt_expectation(self):
        i=self.i;p=self.root/'expected.json'
        self.assertEqual(i.load_expectation(p),{})
        for raw in ['{','[]','{"version":1,"units":{"unknown":{}}}','{"version":true,"units":{}}']:
            p.write_text(raw)
            with self.assertRaises(ValueError):i.load_expectation(p)

    def test_probe_missing_shadow_and_unregistered(self):
        i=self.i
        (self.root/'dokimasia').mkdir();(self.root/'dokimasia/__init__.py').write_text('')
        (self.root/'dokimasia/main.py').write_text('from . import extra\n')
        (self.root/'dokimasia/extra.py').write_text('')
        payload={'root':str(self.root),'files':['dokimasia/__init__.py','dokimasia/main.py','dokimasia/missing.py'],'entrypoints':['dokimasia/main.py']}
        run=subprocess.run([sys.executable,'-I','-c',i.PROBE,json.dumps(payload)],capture_output=True,text=True,check=True)
        row=json.loads(run.stdout);self.assertEqual(row['files']['dokimasia/missing.py'],None);self.assertIn('unregistered-import',row['errors'])
        (self.root/'dokimasia/extra.py').unlink();(self.root/'dokimasia/extra.py').symlink_to('/etc/passwd')
        row=json.loads(subprocess.run([sys.executable,'-I','-c',i.PROBE,json.dumps(payload)],capture_output=True,text=True,check=True).stdout)
        self.assertTrue(row['errors'])

    def test_check_transport_and_unknown_unit(self):
        i=self.i
        class Docker:
            def json(self,args):
                if args[0]=='ps': return ['dokimasia-surprise']
                raise RuntimeError('TEST unavailable')
        r=i.check(ROOT,self.root/'expected.json',transport=Docker())
        self.assertEqual(r['verdict'],'unproven');self.assertIn('dokimasia-surprise',r['units'])

    def test_report_missing_corrupt_stale(self):
        i=self.i;p=self.root/'integrity.json'
        self.assertTrue(i.read_report(p)['stale'])
        p.write_text('{');self.assertTrue(i.read_report(p)['stale'])
        p.write_text(json.dumps({'generated_at':1,'verdict':'ok','units':{}}));self.assertTrue(i.read_report(p,now=2000)['stale'])

class DedupeTest(unittest.TestCase):
    def setUp(self):
        self.w=wrapper();self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)/'health-alerts.json'
    def report(self,state='degraded',image='TEST'):
        return {'generated_at':123,'verdict':state,'units':{'daemon-primary':{'state':state,'image_id':image,'components':{'daemon':{'state':state,'reasons':[{'code':'recorded-rollback'}]}}}}}
    def test_transition_reminder_warning_and_recovery(self):
        w=self.w;pg=mock.Mock();sq=mock.Mock();sinks={'pg':pg,'sqlite':sq}
        for n in range(10):w.deliver(self.p,self.report(),[],sinks,now=100+n)
        self.assertEqual(pg.call_count,1)
        w.deliver(self.p,self.report(),[],sinks,now=100+86400);self.assertEqual(pg.call_count,2)
        w.deliver(self.p,self.report('warning'),[],sinks,now=90000);self.assertEqual(pg.call_count,2)
        self.assertEqual(json.loads(self.p.read_text())['events'],{})
        w.deliver(self.p,self.report('drift'),[],sinks,now=90001);w.deliver(self.p,self.report('drift'),[],sinks,now=90001+21600);self.assertEqual(pg.call_count,4)
    def test_sink_retry_and_independent_failures(self):
        w=self.w;pg=mock.Mock();sq=mock.Mock(side_effect=RuntimeError);sinks={'pg':pg,'sqlite':sq}
        w.deliver(self.p,self.report(),[],sinks,now=100)
        sq.side_effect=None;w.deliver(self.p,self.report(),[],sinks,now=101)
        self.assertEqual(pg.call_count,1);self.assertEqual(sq.call_count,2)
        w.deliver(self.p,self.report(),['FAIL db: TEST'],sinks,now=102);self.assertEqual(pg.call_count,2)
        w.deliver(self.p,self.report(),[],sinks,now=103)
        w.deliver(self.p,self.report(),['FAIL db: TEST'],sinks,now=104);self.assertEqual(pg.call_count,3)
    def test_changed_images_transition_but_timestamps_do_not(self):
        sinks={'pg':mock.Mock(),'sqlite':mock.Mock()}
        a=self.report();self.w.deliver(self.p,a,[],sinks,now=100)
        a['generated_at']=999999;self.w.deliver(self.p,a,[],sinks,now=101)
        self.assertEqual(sinks['pg'].call_count,1)
        self.w.deliver(self.p,self.report(image='OTHER TEST'),[],sinks,now=102)
        self.assertEqual(sinks['pg'].call_count,2)

    def test_old_fresh_report_cannot_hide_failed_current_write(self):
        from dokimasia import integrity as i
        with mock.patch.dict(os.environ,{'DOKIMASIA_OPS_STATE':str(self.p.parent)},clear=True),mock.patch.object(self.w,'resolve_dsn',return_value='TEST'),mock.patch.object(self.w.subprocess,'run',return_value=mock.Mock(returncode=1,stdout='FAIL integrity: unproven PermissionError',stderr='')),mock.patch.object(i,'read_report',return_value=dict(self.report(),stale=False,generated_at=1)),mock.patch.object(self.w,'pg_alert') as pg,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.w.main(),1)
            self.assertIn('report-missing-or-corrupt',pg.call_args.args[1])

    def test_corrupt_state_is_not_silently_reset(self):
        self.p.write_text('{');sink=mock.Mock()
        with self.assertRaises(ValueError):self.w.deliver(self.p,self.report(),[],{'pg':sink},now=100)
        sink.assert_not_called()

class IsolationTest(unittest.TestCase):
    def test_guards_are_active_before_counting_evidence(self):
        if os.environ.get('DOKIMASIA_TEST_GUARDED')!='1':self.skipTest('run with scratch/sitecustomize.py guard')
        import sqlite3
        import socket
        import psycopg2
        with self.assertRaises(PermissionError):Path('/etc/dokimasia/NEVER-OPEN').read_bytes()
        with self.assertRaises(PermissionError):sqlite3.connect('/etc/dokimasia/NEVER-OPEN.db')
        with self.assertRaises(PermissionError):psycopg2.connect('postgresql://NEVER-OPEN@127.0.0.1:5433/NEVER-OPEN')
        with self.assertRaises(PermissionError):socket.create_connection(('127.0.0.1',5433))
        with self.assertRaises(PermissionError):subprocess.run(['docker','ps'],check=True)

    def test_no_protected_writes_or_network(self):
        from dokimasia import integrity as i
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);protected=['RED.json','watch-settings.json','watermark','robin-pg.toml']
            for name in protected:(p/name).write_bytes(b'PROTECTED TEST')
            with mock.patch('socket.socket',side_effect=AssertionError('network forbidden')), mock.patch.object(i.Docker,'json',side_effect=RuntimeError('Docker forbidden')):
                r=i.check(p,p/'expected.json')
            self.assertEqual(r['verdict'],'unproven')
            for name in protected:self.assertEqual((p/name).read_bytes(),b'PROTECTED TEST')

class ProtocolTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._shared_manifest()

    @classmethod
    def _shared_manifest(cls):
        if getattr(ProtocolTest, '_cached_root', None) != ROOT:
            from dokimasia import integrity as i
            bundle = i.build_manifest(ROOT)
            labels = {'org.dokimasia.build.manifest_sha': i.manifest_sha(bundle),
                      **{'org.dokimasia.manifest.' + c: v['sha'] for c, v in bundle['components'].items()}}
            daemon_files = dict(bundle['components']['daemon']['files'])
            ProtocolTest._cached_root = ROOT
            ProtocolTest._cached_manifest = (bundle, labels, daemon_files)
        return ProtocolTest._cached_manifest

    def setUp(self):
        from dokimasia import integrity as i
        self.i=i
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.p=Path(self.tmp.name)
        self.image='sha256:'+'1'*64
        self.declaration=self.p/'compose.json';self.declaration.write_text(json.dumps({'services':{'primary':{'image':self.image}}}))
        bundle, labels, daemon_files = ProtocolTest._shared_manifest()
        self.bundle=copy.deepcopy(bundle)
        self.labels=dict(labels)
        self.runtime={'files':dict(daemon_files),'origins':{},'errors':[],'bundle':copy.deepcopy(bundle)}
        outer=self
        class Transport:
            def __init__(self):self.calls=[]
            def json(self,args):
                self.calls.append(args)
                if args[0]=='ps':return ['dokimasia-primary']
                if args[0]=='inspect':return [{'Id':'c'*64,'Image':outer.image,'State':{'Running':True,'StartedAt':'TEST-start'},'Config':{'Labels':{'com.docker.compose.project.config_files':str(outer.declaration)}}}]
                if args[:2]==['image','inspect']:return [{'Id':outer.image,'Config':{'Labels':outer.labels}}]
                if args[0]=='exec':return outer.runtime
                raise AssertionError(args)
        self.docker=Transport()
    def result(self):return self.i.check(ROOT,self.p/'expected.json',unit='daemon-primary',transport=self.docker)
    def state(self):return self.result()['units']['daemon-primary']['components']['daemon']
    def test_protocol_current_then_exec_patch_not_cached(self):
        self.assertEqual(self.state()['state'],'ok')
        self.runtime['files']=dict(self.runtime['files'],**{'dokimasia/main.py':'b'*64})
        self.assertEqual(self.state()['reasons'][0]['code'],'runtime-mismatch')
        self.assertEqual(sum(a[0]=='exec' for a in self.docker.calls),2)
        self.assertTrue(all(a[0] in ('inspect','ps','image','exec') for a in self.docker.calls))
        exec_call=next(a for a in self.docker.calls if a[0]=='exec')
        self.assertEqual(exec_call[2:5],['python','-c',self.i.PROBE])
        self.assertNotIn('python -m dokimasia.integrity',' '.join(exec_call))
    def test_legacy_pin_missing_file_is_content_not_exec_error(self):
        self.runtime['bundle']=None;self.labels={}
        self.runtime['files']=dict(self.runtime['files'],**{'dokimasia/scoped_ledger.py':None})
        self.assertEqual(self.state()['reasons'][0]['code'],'unrecorded-drift')
        record=self.record()
        self.i.atomic_json(self.p/'expected.json',{'version':1,'units':{'daemon-primary':record}})
        (self.p/'deployment-expected-history.jsonl').write_text(self.i.canonical({'unit':'daemon-primary','record':record})+'\n')
        v=self.state();self.assertEqual(v['state'],'degraded');self.assertEqual(v['evidence']['missing'],1)
        self.assertTrue(v['evidence']['legacy_limitation'])
    def record(self):
        return {'component':'daemon','container':'dokimasia-primary','image_id':self.image,'declared_image_id':self.image,'manifest_sha':None,'allow_legacy_image':True,'reason':'TEST rollback','evidence':str(self.declaration),'recorded_by':'TEST','recorded_at':'2026-11-16T20:00:00+00:00'}
    def test_historical_dry_expectation_validates_while_live_dry_container_is_unregistered(self):
        legacy=dict(self.record(),container='dokimasia-primary-dry')
        self.i.atomic_json(self.p/'expected.json',{'version':1,'units':{'daemon-primary':legacy}})
        (self.p/'deployment-expected-history.jsonl').write_text(self.i.canonical({'unit':'daemon-primary','record':legacy})+'\n')
        self.assertEqual(self.i.load_expectation(self.p/'expected.json')['daemon-primary']['container'],'dokimasia-primary-dry')
        orig_json=self.docker.json
        self.docker.json=lambda args: ['dokimasia-primary','dokimasia-primary-dry'] if args[0]=='ps' else orig_json(args)
        res=self.result()
        self.assertEqual(res['units']['dokimasia-primary-dry']['reasons'][0]['code'],'unregistered-unit')
    def test_corruption_wrong_component_source_and_declaration(self):
        for mutation in ('bundle','label','record','declaration','origin'):
            with self.subTest(mutation=mutation):
                old_runtime=dict(self.runtime);old_labels=dict(self.labels);old_decl=self.declaration.read_text()
                if mutation=='bundle':self.runtime['bundle']={'version':1,'components':{}}
                if mutation=='label':self.labels['org.dokimasia.build.manifest_sha']='b'*64
                if mutation=='record':
                    x=self.record();x['component']='cards';self.i.atomic_json(self.p/'expected.json',{'version':1,'units':{'daemon-primary':x}})
                if mutation=='declaration':self.declaration.write_text('{')
                if mutation=='origin':self.runtime['errors']=['outside-app-origin']
                self.assertEqual(self.state()['state'],'unproven')
                self.runtime=old_runtime;self.labels=old_labels;self.declaration.write_text(old_decl)
                (self.p/'expected.json').unlink(missing_ok=True)
        with mock.patch.object(self.i,'source_manifest',side_effect=PermissionError):self.assertEqual(self.state()['state'],'unproven')
    def test_active_override_paths_not_just_base(self):
        self.assertEqual(self.i.declaration_paths(ROOT,{'Config':{'Labels':{'com.docker.compose.project.config_files':str(self.declaration)+','+str(self.p/'rollback-robin.json')}}}),[self.declaration,self.p/'rollback-robin.json'])
        with self.assertRaises(ValueError):self.i.declaration_paths(ROOT,{'Config':{'Labels':{}}})
        synth = self.p / 'compose.synthetic.yaml'
        synth.write_text('services:\n  watchdog:\n    image: dokimasia:deploy-20260401-abcdef1\n', encoding='utf-8')
        self.assertRegex(self.i.read_declarations([synth])['watchdog'],r'^dokimasia:deploy-\d{8}-[0-9a-f]+$')
        if (ROOT/'deploy/compose.yaml').is_file():
            self.assertRegex(self.i.read_declarations([ROOT/'deploy/compose.yaml'])['watchdog'],r'^dokimasia:deploy-\d{8}-[0-9a-f]+$')

class ScopeAndClosureTest(unittest.TestCase):
    def test_actual_source_edits_are_scoped_and_timestamps_do_not_matter(self):
        import shutil
        from dokimasia import integrity as i
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)
            for name in ('dokimasia','scripts','deploy/sql','deploy/tactics'):shutil.copytree(ROOT/name,p/name,ignore=shutil.ignore_patterns('__pycache__'))
            shutil.copy2(ROOT/'deploy/public-tactics.json',p/'deploy/public-tactics.json')
            daemon=i.source_manifest('daemon',p);ops=i.source_manifest('plumbing',p)
            with (p/'dokimasia/ops.py').open('a') as f:f.write('\n# TEST only plumbing\n')
            self.assertEqual(daemon,i.source_manifest('daemon',p));self.assertNotEqual(ops,i.source_manifest('plumbing',p))
            for path in (p/'dokimasia').glob('*.py'):os.utime(path,(1,1))
            self.assertEqual(daemon,i.source_manifest('daemon',p))
            with (p/'dokimasia/baseline.py').open('a') as f:f.write('\n# TEST shared\n')
            self.assertNotEqual(daemon,i.source_manifest('daemon',p));self.assertNotEqual(ops,i.source_manifest('plumbing',p))
    def test_real_probe_success_missing_permission_shadow_and_lazy_imports(self):
        import shutil
        from dokimasia import integrity as i
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp);shutil.copytree(ROOT/'dokimasia',p/'dokimasia',ignore=shutil.ignore_patterns('__pycache__'))
            files=i.COMPONENTS['daemon']['files'];payload=json.dumps({'root':tmp,'files':files,'entrypoints':['dokimasia/main.py']})
            def probe(prefix=''):
                run=subprocess.run([sys.executable,'-c',prefix+i.PROBE,payload],cwd=p,capture_output=True,text=True,check=True)
                return json.loads(run.stdout)
            self.assertEqual(probe()['errors'],[])
            (p/'dokimasia/scoped_ledger.py').unlink()
            row=probe();self.assertEqual(row['errors'],[]);self.assertIsNone(row['files']['dokimasia/scoped_ledger.py'])
            prefix="from pathlib import Path\noriginal=Path.read_bytes\ndef denied(self):\n if self.name=='features.py': raise PermissionError('TEST')\n return original(self)\nPath.read_bytes=denied\n"
            self.assertIn('PermissionError',probe(prefix)['errors'])
            # A lazy import in an untaken branch must still be owned.
            with (p/'dokimasia/main.py').open('a') as f:f.write('\ndef unreachable_test():\n from . import EXTRA_TEST\n')
            (p/'dokimasia/EXTRA_TEST.py').write_text('raise AssertionError("must never execute")\n')
            self.assertIn('unregistered-import',probe()['errors'])
            (p/'dokimasia/EXTRA_TEST.py').unlink()
            (p/'dokimasia/features.py').unlink();(p/'dokimasia/features.py').symlink_to(ROOT/'dokimasia/features.py')
            self.assertIn('outside-app-origin',probe()['errors'])

    def test_missing_owner_is_not_hidden_by_generated_registry(self):
        from dokimasia import integrity as i
        bad=dict(i.COMPONENTS['daemon'],files=[p for p in i.COMPONENTS['daemon']['files'] if p!='dokimasia/feedback.py'])
        with mock.patch.dict(i.COMPONENTS,{'daemon':bad}):
            with self.assertRaisesRegex(ValueError,'unregistered-import'):i.source_manifest('daemon',ROOT)

    def assert_scheduler_entrypoint(self, command, root, plumbing):
        self.assertGreaterEqual(len(command), 2, 'missing Python entrypoint')
        self.assertEqual(command[0], sys.executable)
        if command[1] == '-m':
            self.assertGreaterEqual(len(command), 3, 'missing Python module')
            parts = command[2].split('.')
            self.assertTrue(len(parts) > 1 and parts[0] == 'dokimasia'
                            and all(part.isidentifier() for part in parts), 'invalid Dokimasia module')
            entrypoint = Path(*parts).with_suffix('.py')
        else:
            # The scheduler launches with cwd=APP. Keep the full script path;
            # a matching basename elsewhere does not attest the launched file.
            script = root / command[1]
            self.assertTrue(script.is_relative_to(root / 'scripts') and script.suffix == '.py',
                            'expected a Python script under scripts/')
            entrypoint = script.relative_to(root)
        target = root / entrypoint
        self.assertNotIn('..', entrypoint.parts, 'noncanonical script path')
        self.assertTrue(target.resolve().is_relative_to(root), f'{entrypoint} escapes source root')
        self.assertTrue(target.is_file(), f'missing entrypoint: {entrypoint}')
        self.assertIn(entrypoint.as_posix(), plumbing['files'], 'unowned plumbing file')
        self.assertIn(entrypoint.as_posix(), plumbing['entrypoints'], 'undeclared plumbing entrypoint')

    def test_dynamic_import_parity_and_scheduler_entrypoints(self):
        from dokimasia import integrity as i
        from dokimasia import ops
        # Fresh interpreter prevents test imports from contaminating the measured
        # closure. Assert the entire measured set; never intersect with registry.
        code = "from unittest.mock import patch; import sys,json; from pathlib import Path; a=patch('psycopg2.connect',side_effect=AssertionError('DB forbidden')); b=patch('socket.socket.connect',side_effect=AssertionError('network forbidden')); a.start(); b.start(); import dokimasia.main; print(json.dumps([str(Path(m.__file__).relative_to(Path.cwd())) for n,m in sys.modules.items() if n=='dokimasia' or n.startswith('dokimasia.')]))"
        run=subprocess.run([sys.executable,'-c',code],cwd=ROOT,capture_output=True,text=True,check=True)
        self.assertTrue(set(json.loads(run.stdout)) <= set(i.COMPONENTS['daemon']['files']))
        with mock.patch.dict(os.environ, {'DOKIMASIA_INSTANCE_CONFIG': str(ROOT / 'config/instance.example.toml')}):
            jobs = ops.jobs()
        self.assertTrue(jobs, 'no scheduler jobs checked')
        for name, job in jobs.items():
            with self.subTest(job=name):
                self.assert_scheduler_entrypoint(job['command'], ROOT.resolve(), i.COMPONENTS['plumbing'])

    def test_scheduler_entrypoint_validation_fails_closed(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name).resolve()
        root = base / 'app'
        root.mkdir()
        files = ['dokimasia/owned.py', 'scripts/owned.py']
        for folder in ('dokimasia', 'scripts'):
            (root / folder).mkdir()
            for name in ('owned.py', 'manual.py'):
                (root / folder / name).touch()
        outside = base / 'outside.py'
        outside.touch()
        (root / 'scripts/escape.py').symlink_to(outside)
        plumbing = {'files': files, 'entrypoints': []}
        with self.assertRaises(AssertionError):
            self.assert_scheduler_entrypoint(['/bin/sh', 'scripts/owned.py'], root, plumbing)
        for args, reason in [
            ([], 'missing Python entrypoint'),
            (['-m'], 'missing Python module'),
            (['-m', '../dokimasia/decision_notices'], 'invalid Dokimasia module'),
            (['-m', 'dokimasia.missing_scheduler_test'], 'missing entrypoint'),
            (['-m', 'dokimasia.manual'], 'unowned plumbing file'),
            (['-m', 'dokimasia.owned'], 'undeclared plumbing entrypoint'),
            (['-c', 'pass'], 'expected a Python script'),
            (['/elsewhere/owned.py'], 'expected a Python script'),
            (['scripts/../scripts/owned.py'], 'noncanonical script path'),
            (['scripts/escape.py'], 'escapes source root'),
            (['scripts/missing_scheduler_test.py'], 'missing entrypoint'),
            (['scripts/manual.py'], 'unowned plumbing file'),
            (['scripts/owned.py'], 'undeclared plumbing entrypoint'),
        ]:
            with self.subTest(args=args), self.assertRaisesRegex(AssertionError, reason):
                self.assert_scheduler_entrypoint([sys.executable, *args], root, plumbing)

class OperatorCliTest(unittest.TestCase):
    def setUp(self): ProtocolTest.setUp(self)
    def invoke(self,*extra):
        fake=self.p/'bin';fake.mkdir(exist_ok=True)
        fixture=self.p/'fixture.json'
        fixture.write_text(json.dumps({'image':self.image,'labels':self.labels,'declaration':str(self.declaration),'runtime':self.runtime}))
        docker=fake/'docker'
        docker.write_text('#!'+sys.executable+'\nimport sys,json,os\nf=json.load(open(os.environ["TEST_DOCKER_FIXTURE"]))\na=sys.argv[1:]\nif a[0]=="inspect":r=[{"Id":"c"*64,"Image":f["image"],"State":{"Running":True,"StartedAt":"TEST-start"},"Config":{"Labels":{"com.docker.compose.project.config_files":f["declaration"]}}}]\nelif a[:2]==["image","inspect"]:r=[{"Id":f["image"],"Config":{"Labels":f["labels"]}}]\nelif a[0]=="exec":r=f["runtime"]\nelse:raise RuntimeError("TEST forbidden command")\nprint(json.dumps(r))\n')
        docker.chmod(0o700)
        (self.p/'deploy.lock').touch()
        env={'PATH':str(fake)+':'+os.environ.get('PATH',''),'HOME':str(self.p),'TMPDIR':str(self.p),'DOKIMASIA_DEPLOY_LOCK':str(self.p/'deploy.lock'),'PYTHONDONTWRITEBYTECODE':'1','TEST_DOCKER_FIXTURE':str(fixture),'PYTHONPATH':os.environ.get('PYTHONPATH','')}
        return subprocess.run([sys.executable,str(ROOT/'scripts/dokimasia-expected-state.py'),'--expected',str(self.p/'deployment-expected.json'),'--root',str(ROOT),*extra, *(['--expect-image-id',getattr(self,'expected_image',self.image),'--expect-container-id','c'*64] if extra[0] in ('record','correct','observe') else [])],env=env,capture_output=True,text=True)
    def test_real_cli_dry_run_record_supersede_and_history(self):
        command=['record','--unit','daemon-primary','--reason','TEST rollback','--evidence',str(self.declaration),'--recorded-by','TEST']
        r=self.invoke(*command,'--dry-run');self.assertEqual(r.returncode,0,r.stderr)
        self.assertFalse((self.p/'deployment-expected.json').exists());self.assertFalse((self.p/'deployment-expected.lock').exists());self.assertFalse((self.p/'deployment-expected-history.jsonl').exists())
        r=self.invoke(*command);self.assertEqual(r.returncode,0,r.stderr)
        history=self.p/'deployment-expected-history.jsonl';first=history.read_bytes()
        r=self.invoke(*command);self.assertEqual(r.returncode,1);self.assertEqual(history.read_bytes(),first)
        r=self.invoke(*command,'--supersede');self.assertEqual(r.returncode,0,r.stderr);self.assertTrue(history.read_bytes().startswith(first));self.assertEqual(len(history.read_text().splitlines()),2)
        r=self.invoke('show','--unit','daemon-primary');self.assertEqual(r.returncode,0);self.assertEqual(json.loads(r.stdout)['reason'],'TEST rollback')
        # Missing evidence / blank reason refuses without touching audit history.
        command[command.index('TEST rollback')]=' '
        r=self.invoke(*command,'--supersede');self.assertEqual(r.returncode,1)
        command[command.index(' ')]='TEST rollback'
        saved=history.read_bytes();missing=list(command);missing[missing.index(str(self.declaration))]=str(self.p/'MISSING')
        r=self.invoke(*missing,'--supersede');self.assertEqual(r.returncode,1);self.assertEqual(history.read_bytes(),saved)
        history.write_text('{\n');r=self.invoke(*command,'--supersede');self.assertEqual(r.returncode,1)
    def test_cli_preview_A_cutover_B_refuses_without_lock_or_history_creation(self):
        command=['record','--unit','daemon-primary','--reason','TEST rollback','--evidence',str(self.declaration),'--recorded-by','TEST']
        self.expected_image=self.image
        r=self.invoke(*command,'--dry-run');self.assertEqual(r.returncode,0,r.stderr)
        self.image='sha256:'+'2'*64
        before={p.name for p in self.p.iterdir()}
        r=self.invoke(*command);self.assertEqual(r.returncode,1);self.assertIn('live-identity-changed',r.stderr)
        self.assertEqual({p.name for p in self.p.iterdir()},before)
        for name in ('deployment-expected.json','deployment-expected-history.jsonl','deployment-expected.lock'):self.assertFalse((self.p/name).exists())

    def test_real_cli_legacy_needs_explicit_flag(self):
        self.runtime['bundle']=None;self.labels={}
        command=['record','--unit','daemon-primary','--reason','TEST rollback','--evidence',str(self.declaration),'--recorded-by','TEST']
        r=self.invoke(*command,'--dry-run');self.assertEqual(r.returncode,1)
        r=self.invoke(*command,'--dry-run','--allow-legacy-image');self.assertEqual(r.returncode,0,r.stderr)

class HealthAndStatusTest(unittest.TestCase):
    def test_health_gate_all_states_and_legacy(self):
        from dokimasia import integrity as i, healthcheck as hc
        for state in i.STATES:
            with tempfile.TemporaryDirectory() as tmp,mock.patch.dict(os.environ,{'DOKIMASIA_OPS_STATE':tmp},clear=True),mock.patch.object(i,'check',return_value={'verdict':state,'units':{}}):
                passed,line=hc.check_deployment_integrity();self.assertEqual(passed,state in ('ok','warning'));self.assertIn(state,line)
        with mock.patch.dict(os.environ,{'DOKIMASIA_INTEGRITY_MODE':'legacy'},clear=True),mock.patch.object(hc,'check_image_freshness',return_value=(False,'FAIL legacy')) as old:
            self.assertEqual(hc.check_deployment_integrity(),(False,'FAIL legacy'));old.assert_called_once()
    def test_check_dry_run_never_writes_report(self):
        from dokimasia import integrity as i
        with tempfile.TemporaryDirectory() as tmp,mock.patch.dict(os.environ,{'DOKIMASIA_OPS_STATE':tmp},clear=True),mock.patch.object(i,'check',return_value={'verdict':'degraded','units':{}}),mock.patch.object(i,'atomic_json') as writer,contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(i.main(['check','--dry-run','--json']),1)
            writer.assert_not_called();self.assertEqual(list(Path(tmp).iterdir()),[])

    def test_status_always_200_without_server_or_network(self):
        spec=importlib.util.spec_from_file_location('status',ROOT/'scripts/dokimasia_status.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
        for raw in (None,'{',json.dumps({'generated_at':1,'verdict':'ok','units':{}})):
            with tempfile.TemporaryDirectory() as tmp,mock.patch.dict(os.environ,{'DOKIMASIA_OPS_STATE':tmp},clear=True):
                if raw is not None:(Path(tmp)/'integrity.json').write_text(raw)
                handler=object.__new__(m.Handler);handler.path='/integrity';handler._send=mock.Mock();handler.do_GET()
                code,body=handler._send.call_args.args;self.assertEqual(code,200);self.assertTrue(body['stale'])

if __name__=='__main__':unittest.main()
