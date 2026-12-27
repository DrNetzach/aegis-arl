"""P1 G2-fix1: actual VM receipt, exact round, immutable result, one-use commit.

Uses only the frozen minimal synthetic fixture and authorized in-memory copies.
"""
import copy
from dataclasses import replace
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
import json
import unittest

from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import host,report,verifier,vm

FIX=Path(__file__).resolve().parents[1]/"fixtures"/"r3"


def base():
    v=verifier.verify(bytes.fromhex((FIX/"minimal.arlb.hex").read_text()))
    p=json.loads((FIX/"policy.test.json").read_bytes())
    s=json.loads((FIX/"snapshot.json").read_bytes())
    return v,p,s


def bind(v,p,s):
    return host.authorize(v,p).bind_snapshot(s)


class VMReceiptTests(unittest.TestCase):
    def rejected(self,f,*args,**kwargs):
        with self.assertRaises(ArlError) as cm:
            f(*args,**kwargs)
        self.assertEqual((cm.exception.code,cm.exception.phase,cm.exception.path),
                         ("P_DENIED","report","report"))

    def test_original_cross_true_false_claim_and_public_build(self):
        v,p,s=base()
        a=bind(v,p,s)
        x=vm.run(a)
        s["rows"][0]["value"]=False
        b=bind(v,p,s)
        self.assertNotEqual(a.snapshot_id,b.snapshot_id)
        self.assertEqual(a.project_id,b.project_id)
        self.assertEqual(a.artifact_digest,b.artifact_digest)
        self.assertEqual(a.policy_id,b.policy_id)
        self.rejected(vm.claim_report,b,x)
        # Exact public regression from independent 6.3 review.
        r=report.build(b,x)
        self.assertEqual((r["diagnostic"]["code"],r["diagnostic"]["phase"],r["overall"]),
                         ("P_DENIED","report","unknown"))
        self.assertIsNone(r["identity"])
        self.assertEqual((r["rules"],r["evidence"]),([],[]))
        true_report=report.build(a,x)
        self.assertEqual((true_report["status"],true_report["overall"]),("completed","normal"))
        self.assertEqual(true_report["identity"]["snapshot"],a.snapshot_id)
        false_report=report.run_bound(b)
        self.assertEqual((false_report["status"],false_report["overall"]),("completed","abnormal"))
        self.assertEqual(false_report["identity"]["snapshot"],b.snapshot_id)

    def test_same_content_independent_rounds_cannot_swap(self):
        v,p,s=base();a=bind(v,p,s);b=bind(v,p,s)
        self.assertEqual((a.artifact_digest,a.project_id,a.snapshot_id,a.policy_id),
                         (b.artifact_digest,b.project_id,b.snapshot_id,b.policy_id))
        x=vm.run(a);y=vm.run(b)
        self.rejected(vm.claim_report,b,x)
        self.rejected(vm.claim_report,a,y)
        for context,receipt in ((a,x),(b,y)):
            project,commit=vm.claim_report(context,receipt)
            self.assertEqual(project["overall"],"normal")
            self.assertEqual(commit()["work"],"57")
            self.rejected(vm.claim_report,context,receipt)
            self.rejected(commit)

    def test_policy_only_and_snapshot_only_round_mismatch(self):
        v,p,s=base();a=bind(v,p,s);q=copy.deepcopy(p);q["limits"]["work"]="51"
        b=bind(v,q,s)
        self.assertEqual(a.snapshot_id,b.snapshot_id)
        self.assertNotEqual(a.policy_id,b.policy_id)
        x=vm.run(a);y=vm.run(b)
        self.rejected(vm.claim_report,b,x)
        self.rejected(vm.claim_report,a,y)
        normal,commit=vm.claim_report(a,x);self.assertEqual(normal["overall"],"normal")
        self.assertEqual(commit()["work"],"57")
        fail,commit=vm.claim_report(b,y)
        self.assertEqual((fail["diagnostic"]["code"],fail["resources"]["work"]),("I_WORK","50"))
        self.assertEqual(commit()["work"],"50")

    def test_plain_copies_and_dataclass_clones_have_no_authority(self):
        v,p,s=base();a=bind(v,p,s);x=vm.run(a)
        plain=dict(x)
        plain["rules"][0]["tests"][0]["truth"]="F"
        self.rejected(vm.claim_report,a,plain)
        self.rejected(vm.claim_report,a,replace(x))
        clone=copy.copy(x)
        self.assertIsNot(clone,x)
        self.rejected(vm.claim_report,a,clone)
        # Public read access is detached, original immutable receipt untouched.
        x["rules"][0]["tests"][0]["truth"]="F"
        self.assertEqual(x["rules"][0]["tests"][0]["truth"],"T")
        projection,_=vm.claim_report(a,x)
        self.assertEqual(projection["rules"][0]["tests"][0]["truth"],"T")

    def test_exact_commit_guard_no_substitution_and_one_shot(self):
        v,p,s=base();a=bind(v,p,s);b=bind(v,p,s)
        x,guard_a=vm.run_managed(a);y,guard_b=vm.run_managed(b)
        self.rejected(vm.claim_report,a,x,commit=guard_b)
        self.rejected(vm.claim_report,a,x,commit=lambda:None)
        self.rejected(replace(guard_a))
        px,ga=vm.claim_report(a,x,commit=guard_a)
        py,gb=vm.claim_report(b,y,commit=guard_b)
        self.assertIs(ga,guard_a);self.assertIs(gb,guard_b)
        self.assertEqual((px["overall"],py["overall"]),("normal","normal"))
        self.assertEqual(ga()["work"],"57");self.assertEqual(gb()["work"],"57")
        self.rejected(ga);self.rejected(gb)

    def test_commit_before_claim_cannot_publish_later(self):
        v,p,s=base();a=bind(v,p,s);x,c=vm.run_managed(a)
        self.assertEqual(c()["work"],"57")
        self.rejected(vm.claim_report,a,x)

    def test_failure_prefix_is_bound_and_reportable_once(self):
        v,p,s=base();p["limits"]["work"]="52"
        a=bind(v,p,s);x=vm.run(a)
        other=bind(v,p,s)
        self.rejected(vm.claim_report,other,x)
        r=report.build(a,x)
        self.assertEqual((r["status"],r["overall"],r["scope"]),("incomplete","unknown","none"))
        self.assertEqual(r["diagnostic"]["code"],"I_WORK")
        self.assertEqual((r["diagnostic"]["function"],r["diagnostic"]["pc"]),(0,3))
        self.assertEqual(r["rules"][0]["reads"],["flag"])
        self.assertEqual(r["rules"][0]["tests"],[])
        self.assertEqual(r["resources"]["work"],"52")
        r2=report.build(a,x)
        self.assertEqual(r2["diagnostic"]["code"],"P_DENIED")
        self.assertIsNone(r2["identity"])

    def test_bound_consistency_check_does_not_consume_or_authorize_clone(self):
        v,p,s=base();a=bind(v,p,s)
        host.assert_bound(a)
        x=vm.run(a)
        host.assert_bound(a)
        with self.assertRaises(ArlError):host.assert_bound(replace(a))
        vm.claim_report(a,x)

    def test_concurrent_receipt_claim_exactly_one_success(self):
        v,p,s=base();a=bind(v,p,s);x=vm.run(a)
        def attempt():
            try:return vm.claim_report(a,x)[0]["overall"]
            except ArlError as err:return err.code
        with ThreadPoolExecutor(max_workers=2) as ex:
            results=list(ex.map(lambda _:attempt(),range(2)))
        self.assertEqual(sorted(results),["P_DENIED","normal"])

    def test_registered_deadline_is_actual_meter_deadline(self):
        v,p,s=base();p["limits"]["wall_ms"]="10";a=bind(v,p,s)
        observed=[];clock=[0]
        x,c=vm.run_managed(a,clock=lambda:clock[0],on_deadline=observed.append)
        self.assertEqual(observed,[10_000_000])
        self.assertEqual(c.project_started_ns,0)
        self.assertEqual(c.logical_deadline_ns,10_000_000)
        _,commit=vm.claim_report(a,x,commit=c)
        clock[0]=10_000_000
        with self.assertRaises(ArlError) as cm:commit()
        self.assertEqual((cm.exception.code,cm.exception.phase,cm.exception.path),("I_TIME","report","report"))
        self.rejected(commit)

if __name__=="__main__":unittest.main()

