"""Release integrity races: mocked Docker only, no live state or credentials."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock
from dokimasia import integrity as i

ROOT=Path(os.environ.get('INTEGRITY_TEST_ROOT',Path(__file__).resolve().parents[1]))

class ReleaseIntegrityTest(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.p=Path(self.tmp.name);self.evidence=self.p/'proof';self.evidence.write_text('TEST evidence')
        spec=importlib.util.spec_from_file_location('operator_release',ROOT/'scripts/dokimasia-expected-state.py')
        self.op=importlib.util.module_from_spec(spec);spec.loader.exec_module(self.op)
        self.a='sha256:'+'1'*64;self.b='sha256:'+'2'*64;self.cid='c'*64
        self.live=self.a;self.live_cid=self.cid;self.start='2026-11-17T08:30:00Z';self.cutover_during=False
        outer=self
        class Docker:
            def json(self,args):
                assert args[0]=='inspect',args
                return [{'Id':outer.live_cid,'Image':outer.live,'State':{'Running':True,'StartedAt':outer.start}}]
        self.docker=Docker()
        self.args=argparse.Namespace(cmd='record',expected=str(self.p/'deployment-expected.json'),evidence=str(self.evidence),reason='TEST rollback',recorded_by='TEST',unit='daemon-robin',component=None,root=str(ROOT),supersede=False,allow_legacy_image=False,dry_run=True,expect_image_id=self.a,expect_container_id=self.cid)
        def collect(*args):
            image=self.live
            if self.cutover_during:self.live=self.b
            return {'daemon':dict(component='daemon',actual_image_id=image,declared_image_id=image,attested_sha='a'*64,baked_sha='a'*64,source_sha='a'*64,declared_sha='a'*64)}
        self.patch=mock.patch.object(i,'collect_unit',side_effect=collect);self.patch.start();self.addCleanup(self.patch.stop)
    def call(self):return self.op.record(self.args,self.docker)
    def test_preview_A_cutover_B_apply_refuses_without_audit_write(self):
        self.call();self.live=self.b;self.live_cid='d'*64;self.args.dry_run=False
        with self.assertRaisesRegex(ValueError,'live-identity-changed'):self.call()
        self.assertFalse(Path(self.args.expected).exists());self.assertFalse((self.p/'deployment-expected-history.jsonl').exists())
    def test_same_image_replacement_refuses(self):
        self.call();self.live_cid='d'*64;self.args.dry_run=False
        with self.assertRaisesRegex(ValueError,'live-identity-changed'):self.call()
    def test_cutover_during_attestation_refuses(self):
        self.cutover_during=True;self.args.dry_run=False
        with self.assertRaisesRegex(ValueError,'live-identity-changed'):self.call()
        self.assertFalse((self.p/'deployment-expected-history.jsonl').exists())
    def test_restart_during_attestation_refuses(self):
        original=i.collect_unit.side_effect
        def restart(*args):
            row=original(*args);self.start='2026-11-17T08:31:00Z';return row
        i.collect_unit.side_effect=restart;self.args.dry_run=False
        with self.assertRaisesRegex(ValueError,'live-identity-changed'):self.call()
    def test_correction_and_truth_append_preserve_original_and_do_not_hold(self):
        self.args.dry_run=False;self.call()
        path=Path(self.args.expected);original=path.read_bytes();history=self.p/'deployment-expected-history.jsonl';first=history.read_bytes()
        target=i.manifest_sha(json.loads(original)['units']['daemon-robin'])
        self.args.cmd='correct';self.args.target_sha=target;self.args.reason='TEST administrative correction'
        self.call();self.assertEqual(path.read_bytes(),original);self.assertTrue(history.read_bytes().startswith(first))
        self.assertEqual(i.load_expectation(path),{})
        self.args.cmd='observe';self.args.reason='TEST current truth, no hold';self.call()
        entries=i.audit_history(path,i.validate_expectations(json.loads(original)))[0]
        self.assertEqual(len(entries),3);self.assertFalse(entries[-1]['hold']);self.assertEqual(i.load_expectation(path),{})
        with self.assertRaisesRegex(ValueError,'duplicate'):self.call()
        self.assertEqual(path.read_bytes(),original);self.assertEqual(len(history.read_text().splitlines()),3)
        saved=history.read_bytes();history.unlink()
        with self.assertRaisesRegex(ValueError,'without history'):i.load_expectation(path)
        history.write_bytes(saved+first)
        with self.assertRaisesRegex(ValueError,'replayed corrected'):i.load_expectation(path)
        history.write_bytes(saved)
        self.assertEqual(i.classify(dict(component='daemon',actual_image_id=self.b,declared_image_id=self.b,attested_sha='a'*64,baked_sha='a'*64,source_sha='a'*64))['state'],'ok')
    def test_uniformity_is_red_even_when_each_component_matches(self):
        def collect(unit,*args):
            image=self.a if unit=='daemon-robin' else self.b
            components=i._active_units()[unit]['components']
            return {c:dict(component=c,actual_image_id=image,declared_image_id=image,attested_sha='a'*64,baked_sha='a'*64,source_sha='a'*64,declared_sha='a'*64) for c in components}
        class Docker:
            def json(self,args):return []
        with mock.patch.object(i,'collect_unit',side_effect=collect):r=i.check(ROOT,self.p/'none.json',transport=Docker())
        self.assertEqual(r['verdict'],'drift')
        for row in r['units'].values():
            for v in row['components'].values():self.assertIn({'code':'release-image-mismatch'},v['reasons'])
    def test_uniformity_same_image_stays_green(self):
        class Docker:
            def json(self,args):return []
        def collect(unit,*args):return {c:dict(component=c,actual_image_id=self.a,declared_image_id=self.a,attested_sha='a'*64,baked_sha='a'*64,source_sha='a'*64,declared_sha='a'*64) for c in i._active_units()[unit]['components']}
        with mock.patch.object(i,'collect_unit',side_effect=collect):r=i.check(ROOT,self.p/'none.json',transport=Docker())
        self.assertEqual(r['verdict'],'ok')

if __name__=='__main__':unittest.main()

from tests.instance_fixture import module_hooks as _inst_hooks
setUpModule, tearDownModule = _inst_hooks()
