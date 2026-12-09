"""Offline replay gate; frozen snapshots are external measured inputs, not invented results."""
import importlib.util,json,pathlib,unittest,os
ROOT=pathlib.Path(__file__).resolve().parents[1]
DEFAULT_REPLAY_DIR=ROOT/'tests'/'fixtures'/'replay'
REPLAY_DIR=pathlib.Path(os.environ.get('DOKIMASIA_REPLAY_DIR') or DEFAULT_REPLAY_DIR)
spec=importlib.util.spec_from_file_location('gap_replay',ROOT/'scripts/replay_gap_suite.py')
replay=importlib.util.module_from_spec(spec);spec.loader.exec_module(replay)
class ReplayGate(unittest.TestCase):
    def replay_snapshots(self):
        old_path=REPLAY_DIR/'replay-old.json';new_path=REPLAY_DIR/'replay-new.json'
        missing=[str(p) for p in (old_path,new_path) if not p.is_file()]
        if missing:
            self.skipTest('replay fixture missing: '+', '.join(missing)+
                          ' — set DOKIMASIA_REPLAY_DIR to a directory holding replay-old.json and '
                          'replay-new.json (default: tests/fixtures/replay)')
        return json.loads(old_path.read_text()),json.loads(new_path.read_text())
    def test_gap_replay_zero_lowered(self):
        old,new=self.replay_snapshots()
        result=replay.compare(old,new)
        self.assertEqual(result['lowered'],0)
        self.assertGreater(result['raised'],0)
        for variant in ('absent','frozen-supplier'):
            rows={r['id']:r for r in result['rows']}
            mutant=rows[variant+'/payment-new'];control=rows[variant+'/payment-old']
            self.assertEqual(mutant['old']['floor'],'safe');self.assertEqual(mutant['new']['floor'],'review')
            self.assertEqual(mutant['new']['queue'],1)
            self.assertFalse(control['raised']);self.assertEqual(control['new']['queue'],0)
        self.assertEqual(len({r['id'] for r in new['rows']}),len(new['rows']))
    def test_comparator_rejects_hard_signal_loss_even_without_floor_loss(self):
        old=dict(rows=[dict(id='TEST',input_sha256='same',floor='review',hard=True,hard_hits=['lookalike'],covered=[])])
        new=dict(rows=[dict(id='TEST',input_sha256='same',floor='review',hard=True,hard_hits=[],covered=[])])
        self.assertEqual(replay.compare(old,new)['lowered'],1)
if __name__=='__main__':unittest.main(verbosity=2)
