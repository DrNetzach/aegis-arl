"""G3-33 benchmark correctness checks; all workload data are synthetic.

These fast tests do not count as T3 sample groups, stability hours or native
Windows pairing. Long measurements have their own actual raw logs.
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'scripts'))
from bench_g3_windows_pair import stats as pair_stats


class PairStatistics(unittest.TestCase):
    def test_nearest_rank_without_average_interpolation(self):
        self.assertEqual(pair_stats([10,1,2,9,8]),{
            'count':5,'p50_ns':8,'p95_ns':10,'p99_ns':10,'max_ns':10})
        self.assertEqual(pair_stats([]),{'count':0})


@unittest.skipUnless(sys.platform.startswith('linux'),'Linux stage-matrix harness only; Windows uses the pinned native pairing')
class MatrixControls(unittest.TestCase):
    def modules(self):
        import bench_g3 as b
        import bench_g3_matrix as m
        b.implementation(ROOT)
        return b,m

    def test_failure_receipts_not_counted_as_completed_throughput(self):
        _,m=self.modules()
        rows=[{'kind':'sample','sample_kind':'hot','case':'fixture','valid':True,'status':'incomplete','code':'I_LIMIT','total_ns':100,'rules':0},
              {'kind':'sample','sample_kind':'hot','case':'fixture','valid':True,'status':'completed','code':None,'total_ns':100,'rules':3},
              {'kind':'sample','sample_kind':'hot','case':'fixture','valid':False,'status':'completed','code':None,'total_ns':100,'rules':5},
              {'kind':'sample','sample_kind':'warmup','case':'fixture','valid':True,'status':'completed','total_ns':1000,'rules':100}]
        table,bad=m.summarize(rows); d=table['hot/fixture']
        self.assertEqual((bad,d['attempted'],d['valid'],d['completed'],d['expected_noncompleted']),(1,3,2,1,1))
        self.assertEqual(d['completed_batches_per_second'],1e9/300)
        self.assertEqual(d['completed_rules_per_second'],3e9/300)
        self.assertEqual(m.stats([3,1,4,2]),{'n':4,'p50':2,'p95':4,'p99':4,'max':4})

    def test_measured_valid_and_freeze_identity(self):
        b,m=self.modules()
        with tempfile.TemporaryDirectory(prefix='arl-benchmark-proof-') as d:
            identity,_=m.prepare(ROOT,d,['bench-1'])
            run=m.Batch(d,'bench-1')
            x=run.run(); y=run.run(compile_each=False)
            self.assertTrue(x['valid'],x)
            self.assertTrue(y['valid'],y)
            self.assertEqual(x['logic_sha'],identity['bench-1']['expected_logic_sha'])
            self.assertEqual(x['logic_sha'],y['logic_sha'])
            self.assertEqual((x['status'],x['overall'],x['rules']),('completed','normal',1))
            self.assertIn('source_io_ns',x);self.assertIn('compile_ns',x)
            self.assertNotIn('compile_ns',y);self.assertIn('artifact_io_ns',y)
            self.assertIn('snapshot_io_ns',x);self.assertIn('vm_ns',x)
            self.assertGreater(x['total_ns'],0)
            # Logical receipts may remain identical, but staged bytes must be locked.
            source=Path(d)/'bench-1'/'source-0.arl'
            source.write_bytes(source.read_bytes()+b' ')
            mismatch=run.run()
            self.assertFalse(mismatch['valid'],mismatch)
            self.assertIn('input:source',mismatch['violations'])

    def test_measured_failure_has_only_visited_stages(self):
        _,m=self.modules()
        with tempfile.TemporaryDirectory(prefix='arl-benchmark-fault-') as d:
            m.prepare(ROOT,d,['M4-6','M4-partial','S5-120full'])
            expected={'M4-6':('error','N_ORDER','projection'),'M4-partial':('incomplete','I_PARTIAL','report_serialize'),'S5-120full':('incomplete','I_LIMIT','report_serialize')}
            for name,(status,code,stage) in expected.items():
                x=m.Batch(d,name).run()
                self.assertTrue(x['valid'],x)
                self.assertEqual((x['status'],x['code'],x['stage_last']),(status,code,stage))
                if stage=='projection':
                    self.assertIn('failure_report_build_ns',x);self.assertIn('failure_report_serialize_ns',x)
                    self.assertNotIn('report_build_ns',x);self.assertNotIn('report_serialize_ns',x);self.assertNotIn('vm_ns',x)
                else:
                    # Expected incomplete still yields a structured report, not an exception.
                    self.assertIn('report_build_ns',x);self.assertIn('report_serialize_ns',x);self.assertIn('vm_ns',x)
                    self.assertNotIn('failure_report_build_ns',x)


if __name__=='__main__':unittest.main()
