"""R3 C1/C2/C3/C8/C9 + N4 regression. Synthetic only; no real data."""
from collections.abc import Mapping
from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import unittest
from unittest.mock import patch

from arl6 import data,pipeline,reference
from arl6.errors import ArlError

FIX=Path(__file__).resolve().parents[1]/"fixtures"/"r3"


def rebind(project,snapshot):
    snapshot["project"]=data.digest(data.canonical(project))
    return snapshot


def specimen():
    p=json.loads((FIX/"project.json").read_bytes())
    assert p["semantics"]=="arl/0.6-r3"
    src={"lab.main":(FIX/"minimal.arl").read_bytes()}
    snap=json.loads((FIX/"snapshot.json").read_bytes());assert snap["project"]==data.digest(data.canonical(p))
    return p,src,snap


def policy(p):
    return dict(mode="test",decision_ms="1010",
                limits=dict(p["budget"]),grants=[list(v) for v in sorted(data.requested_grants(p))],
                **({"database":p["database"]} if p["database"] is not None else {}))


class ChangingSources(Mapping):
    def __init__(self,a,b):
        self.values=(a,b)
        self.gets=0
    def __iter__(self): return iter(("lab.main",))
    def __len__(self): return 1
    def __getitem__(self,k):
        if k!="lab.main": raise KeyError(k)
        x=self.values[min(self.gets,1)]
        self.gets+=1
        return x


class UntouchableSnapshot(Mapping):
    def __iter__(self): raise AssertionError("snapshot touched before authorization")
    def __getitem__(self,key): raise AssertionError("snapshot touched before authorization")
    def __len__(self): raise AssertionError("snapshot touched before authorization")


class BindingTests(unittest.TestCase):
    def error(self,code,phase,path,call,*args,**kwargs):
        with self.assertRaises(ArlError) as cm: call(*args,**kwargs)
        e=cm.exception
        self.assertEqual((e.code,e.phase,e.path),(code,phase,path))

    def denied(self,result,code="P_DENIED",path="project",phase="authorize"):
        self.assertEqual(result["status"],"error")
        self.assertEqual(result["overall"],"unknown")
        self.assertEqual(result["scope"],"none")
        self.assertEqual(result["rules"],[])
        self.assertEqual(result["evidence"],[])
        self.assertIsNone(result["as_of_ms"])
        self.assertEqual((result["diagnostic"]["code"],result["diagnostic"]["phase"],result["diagnostic"]["path"]),
                         (code,phase,path))

    def test_c1_no_policy_or_denial_precede_snapshot_processing(self):
        p,src,s=specimen(); deny=policy(p);deny["grants"]=[]
        expired=policy(p);expired["expires_ms"]="1010"
        with patch.object(data,"validate_snapshot",side_effect=AssertionError("validate_snapshot reached")) as guard:
            self.denied(pipeline.evaluate_safe(p,src,s))
            self.denied(pipeline.evaluate_safe(p,src,b"bad json"))
            self.denied(pipeline.evaluate_safe(p,src,UntouchableSnapshot()))
            self.denied(pipeline.evaluate_safe(p,src,b"bad json",policy=deny),path="project/fields")
            self.denied(pipeline.evaluate_safe(p,src,UntouchableSnapshot(),policy=expired))
            guard.assert_not_called()
        self.denied(pipeline.evaluate_safe(p,src,b"bad json",policy=policy(p)),
                    "N_SCHEMA","snapshot","snapshot")

    def test_n4_budget_diagnostic_and_order(self):
        p,src,s=specimen()
        cases=[]
        q=policy(p);del q["limits"]; cases.append((q,"P_BUDGET","project/budget"))
        for key,value in (("work","0"),("memory","00"),("wall_ms","18446744073709551616"),("work",0),("work",1.5),("work",None)):
            q=policy(p);q["limits"][key]=value;cases.append((q,"P_BUDGET","project/budget/"+key))
        q=policy(p);del q["limits"]["memory"];cases.append((q,"P_BUDGET","project/budget"))
        q=policy(p);q["limits"]["spare"]="1";cases.append((q,"P_BUDGET","project/budget"))
        q=policy(p);q["grants"]=[];del q["limits"];cases.append((q,"P_DENIED","project/fields"))
        q=policy(p);q["expires_ms"]="1010";q["limits"]["work"]="0";cases.append((q,"P_DENIED","project"))
        q=policy(p);q["grants"]+=deepcopy(q["grants"]);cases.append((q,"P_DENIED","project/fields"))
        q=policy(p);q["adapter"]="2";del q["limits"];cases.append((q,"M_VERSION","project/adapter"))
        q=policy(p);q["adapter"]="2";q["database"]={"version":"1","digest":"sha256:"+"1"*64};cases.append((q,"M_VERSION","project/adapter"))
        q=policy(p);q["database"]={"version":"bad","digest":"bad"};cases.append((q,"P_DENIED","project/database"))
        q=policy(p);q["grants"][0][5]="0";cases.append((q,"P_DENIED","project/fields"))
        q=policy(p);q["grants"][0][5]="2";cases.append((q,"M_VERSION","project/adapter"))
        for t in ("verdict","list<verdict>","map<verdict,bool>"):
            q=policy(p);q["grants"].append(["env.read","spare",t,"fixture.alpha","fixture.check","1"]);cases.append((q,"P_DENIED","project/fields"))
        q=policy(p);q["limits"]["memory"]="0";q["limits"]["wall_ms"]="0";cases.append((q,"P_BUDGET","project/budget/memory"))
        with patch.object(data,"validate_snapshot",side_effect=AssertionError("validation reached")) as guard:
            for q,code,path in cases:
                with self.subTest(code=code,path=path):
                    self.denied(pipeline.evaluate_safe(p,src,UntouchableSnapshot(),policy=q),code,path)
            guard.assert_not_called()

    def test_n4_bound_limits_and_policy_snapshot(self):
        p,src,s=specimen();q=policy(p)
        q["limits"]["work"]="13";q["limits"]["memory"]="18446744073709551615";q["limits"]["wall_ms"]="1"
        q["grants"].append(["env.read","spare","bool","fixture.alpha","fixture.check","1"])
        q["expires_ms"]="1011"
        auth=data.authorize_test(p,q)
        self.assertEqual(auth["limits"],{"work":"13","memory":p["budget"]["memory"],"wall_ms":"1"})
        self.assertEqual(len(auth["requests"]),1)
        q["limits"]["work"]="1";q["grants"].clear()
        self.assertEqual(auth["limits"]["work"],"13")
        self.assertEqual(len(auth["requests"]),1)
        with self.assertRaises(TypeError): auth["policy"]["limits"]["work"]="2"

    def test_c2_binding_distinct_freshness(self):
        b,src,sb=specimen();a=deepcopy(b);a["fields"][0]["max_age_ms"]="9"
        sa=rebind(a,deepcopy(sb))
        self.assertEqual(pipeline.evaluate(a,src,sa,policy=policy(a))["overall"],"unknown")
        self.assertEqual(pipeline.evaluate(b,src,sb,policy=policy(b))["overall"],"normal")
        checked_a=pipeline.compile_frontend(a,src)
        projection_b=data.validate_snapshot(b,sb)
        self.error("P_DENIED","authorize","project",reference.run,checked_a,projection_b)
        self.error("M_LOCK","snapshot","snapshot/project",pipeline.prepare(a,src,policy(a)).bind_snapshot,sb)
        self.error("M_LOCK","snapshot","snapshot/project",pipeline.prepare(a,src,policy(a)).bind_snapshot,projection_b)
        self.denied(pipeline.evaluate_safe(a,src,sb,policy=policy(a)),"M_LOCK","snapshot/project","snapshot")

    def test_c2_distinct_source_type_and_database_reject_cross(self):
        b,src,sb=specimen()
        for field in ("source","type","database"):
            with self.subTest(field=field):
                a=deepcopy(b);sa=deepcopy(sb);asrc=dict(src)
                if field=="source":
                    a["fields"][0]["sources"]=["fixture.other"]
                    sa["rows"][0]["source"]="fixture.other"
                elif field=="type":
                    a["fields"][0]["type"]="i64"
                    asrc["lab.main"]=src["lab.main"].replace(b"when yes: env.flag ",b"when yes: env.flag == 1 ")
                    a["modules"][0]["digest"]=data.digest(asrc["lab.main"])
                    sa["rows"][0]["value"]="1"
                else:
                    a["database"]={"version":"1","digest":"sha256:"+"1"*64}
                rebind(a,sa)
                self.assertEqual(pipeline.evaluate(a,asrc,sa,policy=policy(a))["overall"],"normal")
                self.error("M_LOCK","snapshot","snapshot/project",pipeline.prepare(a,asrc,policy(a)).bind_snapshot,sb)
                self.error("M_LOCK","snapshot","snapshot/project",pipeline.prepare(a,asrc,policy(a)).bind_snapshot,data.validate_snapshot(b,sb))

    def test_c3_source_mapping_one_read_with_digest_match(self):
        p,src,s=specimen();changed=src["lab.main"].replace(b"when yes: env.flag ",b"when yes: not env.flag ")
        supplied=ChangingSources(src["lab.main"],changed)
        self.assertEqual(pipeline.evaluate(p,supplied,s,policy=policy(p))["overall"],"normal")
        self.assertEqual(supplied.gets,1)
        stable={"lab.main":changed}
        self.denied(pipeline.evaluate_safe(p,stable,s,policy=policy(p)),"M_LOCK","project/modules/0/digest","input")
        p["modules"][0]["digest"]=data.digest(changed);rebind(p,s)
        self.assertEqual(pipeline.evaluate(p,stable,s,policy=policy(p))["overall"],"abnormal")

    def test_compiled_and_bound_inputs_are_frozen_and_cannot_be_mixed(self):
        p,src,s=specimen();q=policy(p)
        checked=pipeline.compile_frontend(p,src)
        self.error("P_DENIED","authorize","project",pipeline.authorize_frontend,dict(checked),q)
        with self.assertRaises(TypeError):checked["project"]["fields"][0]["max_age_ms"]="0"
        with self.assertRaises(TypeError):checked["rules"]["check"]["branches"][0]["test"]["name"]="other"
        ctx=pipeline.authorize_frontend(checked,q)
        q["grants"]=[];p["fields"][0]["max_age_ms"]="0";src["lab.main"]=b"changed"
        bound=ctx.bind_snapshot(s);s["rows"][0]["value"]=False
        self.error("P_DENIED","authorize","project",ctx.bind_snapshot,s)
        # dataclass cloning retains private fields but cannot register a fresh capability.
        self.error("P_DENIED","authorize","project",reference.run,replace(bound))
        self.assertEqual(reference.run(bound)["overall"],"normal")

    def test_c8_total_structure_path(self):
        p,src,s=specimen();s["rows"][0]["total"]=None
        self.denied(pipeline.evaluate_safe(p,src,s,policy=policy(p)),"N_SCHEMA","snapshot/rows/0/total","snapshot")

    def test_c9_no_reuse_no_old_result_mutation(self):
        p,src,s=specimen();bound=pipeline.prepare(p,src,policy(p)).bind_snapshot(s)
        ref=reference.Reference(bound);first=ref.run();copy=deepcopy(first)
        self.error("P_DENIED","authorize","project",ref.run)
        self.error("P_DENIED","authorize","project",reference.run,bound)
        self.assertEqual(first,copy)
        self.assertEqual(len(first["rules"]),1)

if __name__=="__main__": unittest.main()
