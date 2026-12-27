"""Independent G2-24 runtime tests; only locked and synthetic specimens."""
from pathlib import Path
import json
import struct
import unittest
from unittest.mock import patch

from arl6 import data,pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler,host,verifier,vm
from arl6.g2.meter import Meter

FIX=Path(__file__).resolve().parents[1]/"fixtures"/"r3"
OPCODES={0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x10,0x11,0x12,0x13,0x14,0x15,
         0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x20,0x21,0x22,0x23,0x30,0x31,0x32,0x33,0x40,0x41}
BUILTINS={*range(1,12),0x10,0x11,0x12,0x13,0x20,0x21,0x22}

def obj(name):return json.loads((FIX/name).read_bytes())
def rows(name):return list(map(json.loads,(FIX/name).read_text(encoding="utf-8").splitlines()))
def policy(p,work=None,memory=None,wall=None):
    q=dict(mode="test",decision_ms="1010",
           grants=[list(g) for g in sorted(data.requested_grants(p))],limits=dict(p["budget"]))
    if p["database"] is not None: q["database"]=data.thaw(p["database"])
    for key,val in (("work",work),("memory",memory),("wall_ms",wall)):
        if val is not None:q["limits"][key]=str(val)
    return q

def verify_case(name):
    for f in ("binary.jsonl","supplemental-binary.jsonl","added-binary.jsonl"):
        for r in rows(f):
            if r["id"]==name:
                assert r["expect"]=="accept"
                return verifier.verify(bytes.fromhex(r["hex"]))
    raise KeyError(name)

def empty_or_bool_snapshot(p,value=True):
    result=[]
    for i,f in enumerate(p.project["fields"],1):
        assert f["type"]=="bool"
        if value is None: continue
        result.append(dict(ref=f"E{i:04}",key=f["key"],source=f["sources"][0],observed_at_ms="1000",
                           state="observed",value=value,seen=1,total=1))
    return dict(schema="arl.snapshot/2",project=p.project_id,start_ms="999",end_ms="1000",
                as_of_ms="1010",rows=result)

def bound(p,s,**limits):
    return host.authorize(p,policy(p.project,**limits)).bind_snapshot(s)

def start_amounts(program,snapshot):
    A=program.byte_size;S=len(data.canonical(snapshot));R=len(program.rules)
    F=len(program.project["fields"]);E=len(snapshot["rows"])
    return 1+(A+S+31)//32,A+S+4096+1024*R+512*F+256*E

def comp_case(id):
    for group in ("source.jsonl","supplemental-source.jsonl"):
        for r in rows(group):
            if r["id"]==id:
                return verifier.verify(compiler.compile_source(r["project"],pipeline.fixture_sources(r))),r["snapshot"]
    raise KeyError(id)

def projection(report):
    out={k:report[k] for k in ("status","overall","scope","reason","evidence","as_of_ms")}
    out["diagnostic"]=None if not report["diagnostic"] else {k:report["diagnostic"][k] for k in ("code","phase")}
    out["rules"]=[]
    for row in report["rules"]:
        row=dict(row)
        row["coverage"]=[{k:v for k,v in c.items() if k not in ("source_byte","pc")} for c in row["coverage"]]
        out["rules"].append(row)
    return out


class VMTests(unittest.TestCase):
    def setUp(self):
        self.minimal=verifier.verify(bytes.fromhex((FIX/"minimal.arlb.hex").read_text()))
        self.snap=obj("snapshot.json")

    def test_minimal_frozen_expectation(self):
        o=vm.run(bound(self.minimal,self.snap))
        expected=obj("report.expected.json")
        for k in ("status","overall","scope","reason","diagnostic","rules","evidence","as_of_ms"):
            self.assertEqual(o[k],expected[k],k)
        for k in ("work","memory","limits"):
            self.assertEqual(o["resources"][k],expected["resources"][k],k)

    def test_all_nine_frozen_budget_boundaries(self):
        for c in obj("budget.json"):
            with self.subTest(case=c["id"]):
                o=vm.run(bound(self.minimal,self.snap,work=c["work"],memory=c["memory"]))
                actual=dict(code=(o["diagnostic"] or {}).get("code"),overall=o["overall"],
                            spent=o["resources"]["work"],allocated=o["resources"]["memory"],rule_count=len(o["rules"]))
                self.assertEqual(actual,c["expect"])
                if c["id"]=="B5-read":
                    self.assertEqual(o["rules"][0]["reads"],[])
                    self.assertEqual((o["diagnostic"]["function"],o["diagnostic"]["pc"]),(0,0))
                if c["id"]=="B5-return":
                    self.assertEqual(o["rules"][0]["reads"],["flag"])
                    self.assertEqual(o["rules"][0]["tests"],[])
                    self.assertEqual((o["diagnostic"]["function"],o["diagnostic"]["pc"]),(0,3))
                if c["id"]=="B5-merge":
                    self.assertEqual(o["rules"][0]["tests"],[{"label":"yes","truth":"T"}])
                    self.assertEqual(o["rules"][0]["status"],"incomplete")
                if c["id"]=="B5-finish":
                    self.assertEqual(o["rules"][0]["status"],"completed")
                    self.assertEqual(o["overall"],"unknown")

    def test_conflict_anchor_paid_only_on_merge(self):
        a=obj("conflict-budget-anchor.json")
        p=verifier.verify(bytes.fromhex(a["arlb_hex"]))
        for c in a["receipts"]:
            with self.subTest(case=c["id"]):
                o=vm.run(bound(p,a["snapshot"],work=c["work_limit"],memory=c["memory_limit"]))
                for k in ("status","overall","scope"): self.assertEqual(o[k],c[k])
                self.assertEqual(o["diagnostic"]["code"],c["code"])
                self.assertEqual(o["diagnostic"]["phase"],c["phase"])
                self.assertEqual(o["diagnostic"]["path"],"rules/0")
                self.assertEqual(int(o["resources"]["work"]),c["spent"])
                self.assertEqual(int(o["resources"]["memory"]),c["allocated"])
                self.assertEqual([[t["label"],t["truth"]] for t in o["rules"][0]["tests"]],c["completed_tests"])

    def test_short_circuit_frozen_pc_and_fees(self):
        p=verify_case("B4-sc")
        for value,extra,verdict in ((True,13,"normal"),(False,16,"abnormal"),(None,16,"unknown")):
            s=empty_or_bool_snapshot(p,value);w,m=start_amounts(p,s)
            o=vm.run(bound(p,s))
            self.assertEqual(o["overall"],verdict)
            self.assertEqual(int(o["resources"]["work"]),w+extra)
            self.assertEqual(int(o["resources"]["memory"]),m+256)
            self.assertEqual(o["rules"][0]["reads"],["flag"])

    def test_loop_atom_fee_cut_preserves_next_done(self):
        p=verify_case("L-41");s=empty_or_bool_snapshot(p);w,m=start_amounts(p,s)
        full=vm.run(bound(p,s))
        self.assertEqual(full["overall"],"normal")
        self.assertEqual(int(full["resources"]["work"]),w+23)
        self.assertEqual(int(full["resources"]["memory"]),m+616)
        self.assertEqual(full["rules"][0]["coverage"],[dict(function=0,pc=8,mode="full",limit=1,total=1,selected=1,done=1)])
        for credit,want_done,fee,pc in ((15,0,14,18),(16,1,16,23)):
            o=vm.run(bound(p,s,work=w+credit))
            self.assertEqual(o["diagnostic"]["code"],"I_WORK")
            self.assertEqual((o["diagnostic"]["function"],o["diagnostic"]["pc"]),(0,pc))
            self.assertEqual(int(o["resources"]["work"]),w+fee)
            self.assertEqual(o["rules"][0]["coverage"][0]["done"],want_done)
        p=verify_case("L-40");s=empty_or_bool_snapshot(p);w,m=start_amounts(p,s)
        o=vm.run(bound(p,s))
        self.assertEqual(int(o["resources"]["work"]),w+18)
        self.assertEqual(int(o["resources"]["memory"]),m+592)
        self.assertEqual(o["rules"][0]["coverage"][0]["done"],0)
        p=verify_case("L-40-sample");s=empty_or_bool_snapshot(p)
        o=vm.run(bound(p,s));self.assertEqual(o["scope"],"sample")
        self.assertEqual(o["rules"][0]["coverage"][0]["done"],1)

    def test_guard_merge_failure_not_counted_as_skipped(self):
        for id,guard,applicability in (("S4-guard","F","not_applicable"),("S4-undetermined","U","undetermined")):
            p,s=comp_case(id);w,_=start_amounts(p,s)
            # Rule entry 2, guard entry 2, CONST 1, RET 1; merge requires 2.
            o=vm.run(bound(p,s,work=w+7))
            self.assertEqual(o["diagnostic"]["code"],"I_WORK")
            self.assertEqual(int(o["resources"]["work"]),w+6)
            r=o["rules"][0]
            self.assertEqual((r["guard"],r["applicability"],r["status"],r["verdict"],r["tests"]),
                             (guard,applicability,"incomplete","unknown",[]))
            self.assertEqual((o["overall"],o["scope"]),("unknown","none"))

    def test_paid_arithmetic_fault_in_valid_bare_bytecode(self):
        # A local in-memory derivative of the independent L-14 specimen;
        # change the divisor constant from 2 to 0, without changing structure.
        # No fixture mutation; B4 should accept a possible dynamic domain fault.
        p=verify_case("L-14");raw=p.raw
        meta_size,const_size,*_=struct.unpack_from("<5I",raw,12)
        off=32+meta_size
        const=json.loads(raw[off:off+const_size]);self.assertEqual(const[1]["value"],"2")
        const[1]["value"]="0";replacement=data.canonical(const)
        self.assertEqual(len(replacement),const_size)
        p=verifier.verify(raw[:off]+replacement+raw[off+const_size:])
        s=empty_or_bool_snapshot(p);w,m=start_amounts(p,s)
        o=vm.run(bound(p,s,work=w+9))
        self.assertEqual((o["diagnostic"]["code"],o["diagnostic"]["function"],o["diagnostic"]["pc"]),("E_ZERO",0,6))
        self.assertEqual(int(o["resources"]["work"]),w+9)
        self.assertEqual(int(o["resources"]["memory"]),m+224)
        self.assertEqual(o["rules"][0]["tests"],[])
        o=vm.run(bound(p,s,work=w+8))
        self.assertEqual(o["diagnostic"]["code"],"I_WORK")
        self.assertEqual(int(o["resources"]["work"]),w+6)

    def test_frozen_legal_code_actually_executes_all_opcodes(self):
        seen=set();builtins=set();count=0
        original=Meter.instruction
        def capture(self,op,*args,**kwargs):
            result=original(self,op,*args,**kwargs)
            seen.add(op)
            if op==0x31:builtins.add(kwargs["builtin_id"])
            return result
        with patch.object(Meter,"instruction",capture):
            for name in ("binary.jsonl","supplemental-binary.jsonl","added-binary.jsonl"):
                for r in rows(name):
                    if r["expect"]!="accept": continue
                    with self.subTest(case=r["id"]):
                        p=verifier.verify(bytes.fromhex(r["hex"]))
                        o=vm.run(bound(p,empty_or_bool_snapshot(p)))
                        self.assertEqual(o["status"],"completed")
                        self.assertIsNone(o["diagnostic"])
                        count+=1
        self.assertEqual(count,62)
        self.assertEqual(seen,OPCODES)
        self.assertEqual(builtins,BUILTINS)

    def test_reference_differential_all_213_fixed_cases(self):
        total=runtime=0
        for name in ("source.jsonl","multimodule.jsonl","supplemental-source.jsonl",
                     "supplemental-multimodule.jsonl","migration.jsonl"):
            for row in rows(name):
                r=row["new"] if name=="migration.jsonl" else row
                with self.subTest(case=row["id"]):
                    p,s=r["project"],r["snapshot"];src=pipeline.fixture_sources(r);q=policy(p)
                    ref=pipeline.evaluate_safe(p,src,s,policy=q)
                    try:
                        vp=verifier.verify(compiler.compile_source(p,src))
                        o=vm.run(host.authorize(vp,q).bind_snapshot(s));runtime+=1
                    except ArlError as exc:o=pipeline.failure(exc)
                    self.assertEqual(projection(o),projection(ref))
                    for rule in o["rules"]:
                        for coverage in rule["coverage"]:
                            hit=[x for x in vp.instructions[coverage["function"]] if x.pc==coverage["pc"]]
                            self.assertEqual(len(hit),1)
                            self.assertEqual(hit[0].op,0x40)
                    total+=1
        self.assertEqual(total,213)
        self.assertEqual(runtime,132)

    def test_partial_does_not_start_and_context_is_one_use(self):
        p,s=comp_case("M4-partial")
        b=bound(p,s)
        o=vm.run(b)
        self.assertEqual((o["status"],o["diagnostic"]["code"],o["rules"]),("incomplete","I_PARTIAL",[]))
        self.assertEqual(o["resources"]["work"],"0")
        self.assertEqual(o["resources"]["memory"],"0")
        self.assertIsNotNone(o["as_of_ms"])
        with self.assertRaises(ArlError): vm.run(b)
        with self.assertRaises(ArlError): vm.run(p)

    def test_commit_checkpoint_preserves_ledger_and_time(self):
        clock=[0]
        b=bound(self.minimal,self.snap,wall=10)
        o,commit=vm.run_managed(b,clock=lambda:clock[0])
        self.assertEqual(o["overall"],"normal")
        clock[0]=9_000_000
        res=commit()
        self.assertEqual((res["work"],res["memory"],res["wall_ms"]),("57","7511","9"))
        with self.assertRaises(ArlError):commit()
        clock[0]=0
        o,commit=vm.run_managed(bound(self.minimal,self.snap,wall=10),clock=lambda:clock[0])
        clock[0]=10_000_000
        with self.assertRaises(ArlError) as cm:commit()
        self.assertEqual((cm.exception.code,cm.exception.phase,cm.exception.path),("I_TIME","report","report"))

if __name__=="__main__":unittest.main()

