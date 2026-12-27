"""R2/R3 independent hand checks using only frozen synthetic fixtures."""
import json
import unittest
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import report,replay,verifier,host,cli,vm,compiler
R=Path(__file__).resolve().parents[1]/"fixtures"/"r3"
def raw(n):return (R/n).read_bytes()
def obj(n):return json.loads(raw(n))
ART=bytes.fromhex((R/"minimal.arlb.hex").read_text())
def mat():
    return {"artifact":ART,"report":raw("report.expected.json"),"project":raw("project.json"),
            "snapshot":raw("snapshot.json"),"policy":raw("policy.test.json")}
def permit(index,allow=True,expiry="1012"):
    return {"mode":"test","recipient":"local-review","purpose":"offline-replay","index":data.digest(index),
            "expires_ms":expiry,"allow_snapshot":allow}
def bound():return host.authorize(verifier.verify(ART),raw("policy.test.json")).bind_snapshot(raw("snapshot.json"))

class ReportContract(unittest.TestCase):
    def test_frozen_expected_and_actual_exact_logic(self):
        expected=report.validate_report(raw("report.expected.json"))
        b=bound();actual=report.run_bound(b)
        self.assertEqual(replay.logical_projection(actual),replay.logical_projection(expected))
        self.assertEqual(actual["resources"]["work"],"57")
        self.assertEqual(actual["resources"]["memory"],"7511")
        self.assertEqual(data.digest(report.bytes_report(actual)),report.report_id(actual))
        self.assertEqual(report.validate_report(report.bytes_report(actual),bound=b),actual)
        self.assertEqual(actual["mode"],"test")
    def test_R2_contract_rows(self):
        rows=obj("contracts.json")
        for row in rows:
            if row["part"]!="report.expected":continue
            sample=obj("report.expected.json")
            for p,value in row["changes"].items():
                path=p.split("/")[1:];target=sample
                for k in path[:-1]:target=target[int(k) if type(target) is list else k]
                k=path[-1];target[int(k) if type(target) is list else k]=value
            with self.subTest(id=row["id"]),self.assertRaises(report.ReportRejected):report.validate_report(data.canonical(sample))
    def test_locked_outcome_and_evidence(self):
        b=bound()
        base=report.validate_report(raw("report.expected.json"),bound=b)
        mutants=[]
        r=deepcopy(base);r["rules"][0]["reason"]="unreviewed reason";mutants.append(r)
        r=deepcopy(base);r["rules"][0]["tests"][0]["truth"]="F";mutants.append(r)
        r=deepcopy(base);r["evidence"][0]["reason"]="stale";mutants.append(r)
        r=deepcopy(base);r["rules"][0]["refs"]=[];r["rules"][0]["reads"]=[];mutants.append(r)
        r=deepcopy(base);r["resources"]["limits"]["work"]="999999";mutants.append(r)
        for n,r in enumerate(mutants):
            with self.subTest(n=n),self.assertRaises(report.ReportRejected):report.validate_report(data.canonical(r),bound=b)
    def test_report_json_integer_privacy_and_aggregate(self):
        base=obj("report.expected.json")
        for mutation in ("bool_count","unknown_value","budget_escape","signed_hint","bad_clock","duplicate_ref","bad_order","trailing"):
            r=deepcopy(base)
            if mutation=="bool_count":r["evidence"][0]["rows"][0]["seen"]=True
            elif mutation=="unknown_value":r["evidence"][0]["rows"][0]["value"]=False
            elif mutation=="budget_escape":r["resources"]["work"]="18446744073709551616"
            elif mutation=="signed_hint":r["identity"]["manifest"]="sha256:"+"0"*64
            elif mutation=="bad_clock":r["evidence"][0]["rows"][0]["observed_at_ms"]="1011"
            elif mutation=="duplicate_ref":r["evidence"][0]["rows"]*=2
            elif mutation=="bad_order":r["rules"]*=2
            with self.subTest(k=mutation),self.assertRaises(report.ReportRejected):
                report.validate_report(raw("report.expected.json")+b"\n" if mutation=="trailing" else data.canonical(r))
    def test_preflight_missing_denied_and_failure_disclosure(self):
        base=obj("policy.test.json");base["grants"]=[]
        with patch.object(type(host.authorize(verifier.verify(ART),raw("policy.test.json"))),"bind_snapshot",side_effect=AssertionError("before permission")) as f:
            r=cli.evaluate_artifact(ART,base,b"not-json")
        self.assertEqual(f.call_count,0)
        self.assertEqual(r["diagnostic"]["code"],"P_DENIED")
        self.assertIsNone(r["identity"]);self.assertEqual(r["rules"],[]);self.assertEqual(r["evidence"],[])
        self.assertEqual((r["resources"]["work"],r["resources"]["memory"]),("0","0"))
        incomplete=report.failure(ArlError("I_HOST","report","report"),backend="none")
        self.assertEqual(incomplete["status"],"incomplete");self.assertIsNone(incomplete["resources"]["work"])
    def test_commit_revocation_no_success_no_detail(self):
        b=bound();projection=vm.run(b)
        out=report.build(b,projection,commit_check=lambda:"P_REVOKED")
        self.assertEqual(out["diagnostic"]["phase"],"report");self.assertEqual(out["diagnostic"]["code"],"P_REVOKED")
        self.assertIsNone(out["identity"]);self.assertEqual(out["rules"],[]);self.assertEqual(out["evidence"],[])
        self.assertEqual(out["resources"]["work"],"57")
    def test_output_overflow_minimal_and_safe_view(self):
        b=bound();projection=vm.run(b)
        with patch.object(report,"MAX_REPORT",512):out=report.build(b,projection)
        self.assertEqual(out["diagnostic"]["code"],"I_OUTPUT")
        self.assertIsNone(out["identity"]);self.assertEqual(out["rules"],[]);self.assertEqual(out["evidence"],[])
        self.assertEqual(out["resources"]["work"],"57")
        with self.assertRaises(report.ReportRejected):report.validate_report(b" "*(8*1024*1024+1))
        old=obj("report.expected.json");old["rules"][0]["reason"]="`|<script> https://invalid.example/\n```"
        view=report.render_markdown(old)
        self.assertNotIn("<script>",view);self.assertEqual(view.count("```"),2)
        self.assertIn("scope: full",view);self.assertIn("not an enforcement verdict",view)
    def _denied_report(self,r):
        self.assertEqual((r["diagnostic"]["phase"],r["diagnostic"]["code"]),("report","P_DENIED"))
        self.assertEqual((r["overall"],r["scope"]),("unknown","none"))
        self.assertIsNone(r["identity"]);self.assertEqual(r["rules"],[]);self.assertEqual(r["evidence"],[])

    def test_corrupt_vm_receipt_cannot_be_published(self):
        b=bound();result=vm.run(b)
        # Mutating a returned detached nested read or an ordinary copied
        # projection cannot rewrite the real registered result.
        observed=result["rules"];observed[0]["tests"][0]["truth"]="F"
        cooked=dict(result);cooked["rules"]=observed
        self._denied_report(report.build(b,cooked))
        self._denied_report(report.build(b,replace(result)))
        legitimate=report.build(b,result)
        self.assertEqual((legitimate["overall"],legitimate["rules"][0]["tests"][0]["truth"]),("normal","T"))
        self._denied_report(report.build(b,result))

    def test_audit_cross_round_false_bound_cannot_publish_true_result(self):
        a=bound()
        altered=raw("snapshot.json").replace(b'"value":true',b'"value":false')
        b=host.authorize(verifier.verify(ART),raw("policy.test.json")).bind_snapshot(altered)
        self.assertEqual(data.thaw(a.evidence),data.thaw(b.evidence))
        self.assertNotEqual(a.snapshot_id,b.snapshot_id)
        outcome=vm.run(a)
        self._denied_report(report.build(b,outcome))
        # Wrong pairing does not consume either legitimate execution right.
        actual_false=report.run_bound(b);actual_true=report.build(a,outcome)
        self.assertEqual(actual_false["overall"],"abnormal")
        self.assertEqual(actual_true["overall"],"normal")
        self.assertEqual(actual_false["identity"]["snapshot"],data.digest(altered))
        self.assertEqual(actual_true["identity"]["snapshot"],a.snapshot_id)

    def test_same_bytes_different_round_and_commit_cannot_be_spliced(self):
        a,b=bound(),bound()
        self.assertEqual((a.project_id,a.snapshot_id,a.policy_id),(b.project_id,b.snapshot_id,b.policy_id))
        x,cx=vm.run_managed(a);y,cy=vm.run_managed(b)
        self._denied_report(report.build(b,x))
        self._denied_report(report.build(a,x,commit=cy))
        self._denied_report(report.build(a,x,commit=lambda:{}))
        ra=report.build(a,x,commit=cx);rb=report.build(b,y,commit=cy)
        self.assertEqual(ra["overall"],rb["overall"])
        self.assertEqual(ra["overall"],"normal")
        self._denied_report(report.build(a,x))
        self._denied_report(report.build(b,y))

    def test_sealed_failure_prefix_preserves_correct_meter(self):
        v=verifier.verify(ART);p=obj("policy.test.json");p["limits"].update(work="51",memory="7511")
        b=host.authorize(v,p).bind_snapshot(raw("snapshot.json"))
        receipt=vm.run(b);r=report.build(b,receipt)
        self.assertEqual(r["diagnostic"]["code"],"I_WORK")
        self.assertEqual(r["resources"]["work"],"50")
        self.assertEqual(r["resources"]["memory"],"7511")
        self.assertEqual(len(r["rules"]),1)
        self.assertEqual(r["rules"][0]["status"],"incomplete")
        self.assertEqual(r["identity"]["snapshot"],b.snapshot_id)
        self._denied_report(report.build(b,receipt))

    def test_audit_zero_and_below_start_paid_reports_fail(self):
        b=bound();r=report.run_bound(b)
        for w,m in (("0","0"),("44","7511"),("56","7511"),("57","7270"),("57","7510")):
            q=deepcopy(r);q["resources"].update(work=w,memory=m)
            with self.subTest(work=w,memory=m),self.assertRaises(report.ReportRejected):
                report.validate_report(q,bound=b)
        q=deepcopy(r);q["resources"].update(work="0",memory="0")
        with self.assertRaises(report.ReportRejected):report.validate_report(q)
        # Start payment failure remains legal with no entered rules, no work.
        p=obj("policy.test.json");p["limits"].update(work="44",memory="7270")
        x=cli.evaluate_artifact(ART,p,raw("snapshot.json"))
        self.assertEqual(x["diagnostic"]["code"],"I_WORK")
        self.assertEqual((x["resources"]["work"],x["resources"]["memory"]),("0","0"))
        report.validate_report(x)

    def test_audit_required_read_proof_and_valid_short_circuit(self):
        b=bound();r=report.run_bound(b)
        cooked=deepcopy(r);cooked["rules"][0]["reads"]=[]
        with self.assertRaises(report.ReportRejected):report.validate_report(cooked,bound=b)
        # Detached structure cannot prove actual dynamic reads and makes no
        # such claim. With verified code the unconditional READ is provable.
        report.validate_report(cooked)
        with self.assertRaises(report.ReportRejected):report.validate_report(cooked,verified=b.verified)
        for expr,expect in ((b"false and env.flag",[]),(b"env.flag and false",["flag"])):
            p=obj("project.json");src=raw("minimal.arl").replace(b"env.flag result",expr+b" result")
            p["modules"][0]["digest"]=data.digest(src);snap=obj("snapshot.json");snap["project"]=data.digest(data.canonical(p))
            v=verifier.verify(compiler.compile_source(p,{"lab.main":src}))
            ctx=host.authorize(v,obj("policy.test.json")).bind_snapshot(snap)
            out=report.run_bound(ctx);self.assertEqual(out["status"],"completed")
            self.assertEqual(out["rules"][0]["refs"],["flag"])
            self.assertEqual(out["rules"][0]["reads"],expect)
            report.validate_report(out,bound=ctx)
            q=deepcopy(out);q["rules"][0]["reads"]=[]
            if expect:
                with self.assertRaises(report.ReportRejected):report.validate_report(q,bound=ctx)
            else:report.validate_report(q,bound=ctx)

class ReplayContract(unittest.TestCase):
    def test_reference_fixture_comparison_not_mislabelled_replay(self):
        i=raw("replay.json");r=replay.replay(i,mat(),permit(i),"1011")
        self.assertEqual(r["status"],"compared_equivalent")
        self.assertFalse(r["replayed"]);self.assertIsNone(r["first_difference"])
        self.assertEqual(r["new_report"]["as_of_ms"],"1010")
        self.assertEqual(r["new_report_id"],report.report_id(r["new_report"]))
    def test_replay_same_build_and_fixed_time(self):
        m=mat();r=report.run_bound(bound());m["report"]=report.bytes_report(r)
        idx=replay.create_index(m["report"],m["project"],m["artifact"],m["snapshot"],m["policy"])
        i=data.canonical(idx);got=replay.replay(i,m,permit(i,expiry="9999999999999"),"9999999999")
        self.assertEqual(got["status"],"replayed_equivalent");self.assertTrue(got["replayed"])
        self.assertEqual(got["new_report"]["as_of_ms"],"1010");self.assertEqual(got["new_report"]["evidence"],r["evidence"])
        self.assertEqual(got["original_report"],data.digest(m["report"]))
    def test_distinct_replay_permission_and_insufficient_material(self):
        i=raw("replay.json");m=mat()
        for perm in (None,permit(i,expiry="1011"),dict(permit(i),recipient="other")):
            with self.subTest(perm=perm),self.assertRaises(replay.ReplayRejected):replay.replay(i,m,perm,"1011")
        r=replay.replay(i,m,permit(i,allow=False),"1011");self.assertFalse(r["replayed"])
        self.assertEqual(r["missing"],["snapshot_permission"])
        del m["snapshot"]
        r=replay.replay(i,m,permit(i),"1011");self.assertEqual(r["status"],"materials_insufficient")
        self.assertNotIn("new_report",r)
    def test_tamper_and_strict_diff(self):
        i=raw("replay.json");m=mat();m["snapshot"]+=b" "
        with self.assertRaises(replay.ReplayRejected):replay.replay(i,m,permit(i),"1011")
        for key in ("report","artifact","project","policy"):
            m=mat();m[key]+=b" "
            with self.subTest(k=key),self.assertRaises(replay.ReplayRejected):replay.replay(i,m,permit(i),"1011")
        self.assertEqual(replay.first_difference({"done":0},{"done":False}),"/done")
        self.assertEqual(replay.first_difference({"tests":[{"truth":"T"}]},{"tests":[{"truth":"F"}]}),"/tests/0/truth")
    def test_replay_cannot_open_snapshot_before_authorization(self):
        idx=raw("replay.json");m=mat();pol=obj("policy.test.json");pol["grants"]=[]
        # Rebind policy digest only; input old report identity unchanged.
        m["policy"]=data.canonical(pol);x=json.loads(idx);x["policy"]=data.digest(m["policy"]);i=data.canonical(x)
        # File callback here is the fixed, private replay material fetch adapter;
        # record which material slots are touched.
        read=[]
        def fetch(name):read.append(name);return m.get(name)
        with self.assertRaises(ArlError) as e:replay._review(i,permit(i),"1011",fetch)
        self.assertEqual(e.exception.code,"P_DENIED");self.assertNotIn("snapshot",read)
    def test_index_creation_checks_archived_policy_and_bound_metadata(self):
        m=mat()
        denied=obj("policy.test.json");denied["grants"]=[]
        with self.assertRaises(replay.ReplayRejected):
            replay.create_index(m["report"],m["project"],m["artifact"],m["snapshot"],data.canonical(denied))
        # An invalid opaque snapshot cannot even be inspected/hashed before denied policy.
        with self.assertRaises(replay.ReplayRejected):
            replay.create_index(m["report"],m["project"],m["artifact"],object(),data.canonical(denied))
        r=obj("report.expected.json");r["rules"][0]["reads"]=[]
        with self.assertRaises(replay.ReplayRejected):
            replay.create_index(data.canonical(r),m["project"],m["artifact"],m["snapshot"],m["policy"])

    def test_replay_permit_cannot_change_during_material_fetch(self):
        i=raw("replay.json");m=mat();p=permit(i,allow=False);access=[]
        def fetch(name):
            access.append(name)
            p["allow_snapshot"]=True
            return m.get(name)
        out=replay._review(i,p,"1011",fetch)
        self.assertEqual(out["status"],"materials_insufficient")
        self.assertNotIn("snapshot",access)

    def test_detached_self_consistency_is_not_authentication(self):
        # A handcrafted, self-consistent report cannot certify a dynamic
        # result. The new build seal will not manufacture it, while replay
        # independently rejects equivalence to the actual alternate bytes.
        m=mat();a=report.run_bound(bound())
        m["snapshot"]=m["snapshot"].replace(b'"value":true',b'"value":false')
        b=host.authorize(verifier.verify(ART),m["policy"]).bind_snapshot(m["snapshot"])
        actual=report.run_bound(b);forged=deepcopy(a)
        forged["identity"]=actual["identity"]
        forged["resources"]=actual["resources"]
        report.validate_report(forged,bound=b)
        m["report"]=report.bytes_report(forged)
        idx=data.canonical(replay.create_index(m["report"],m["project"],m["artifact"],m["snapshot"],m["policy"]))
        q=replay.replay(idx,m,permit(idx),"1011")
        self.assertEqual(q["status"],"different");self.assertFalse(q["replayed"])
        self.assertEqual(q["new_report"]["overall"],"abnormal")

    def test_historical_or_other_executable_not_claimed(self):
        m=mat();r=report.run_bound(bound());r["backend_version"]="unavailable-build"
        m["report"]=report.bytes_report(r)
        x=replay.create_index(m["report"],m["project"],m["artifact"],m["snapshot"],m["policy"])
        i=data.canonical(x);g=replay.replay(i,m,permit(i),"1011")
        self.assertEqual(g["status"],"not_comparable");self.assertFalse(g["replayed"])
