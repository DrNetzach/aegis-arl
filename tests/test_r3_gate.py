"""Executable regressions for the preserved 6.3 independent observations.
No scripts under review-original are executed and no baseline file is modified.
"""
from pathlib import Path
from copy import deepcopy
import json,re,sys,unittest,subprocess,tempfile,hashlib
from unittest.mock import patch
G=Path(__file__).resolve().parents[1]
R=G/"fixtures/r3"
sys.path.insert(0,str(G/"scripts"))
import accept_g1,review_gate
from arl6 import pipeline,data
from arl6.errors import ArlError
def read(name):return json.loads((R/name).read_bytes())
def digest(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def J(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def result(r):
    d=r["diagnostic"]
    return d["phase"]+"/"+d["code"] if d else r["status"]+"/"+r["overall"]
def synth(p,src,s):
    return pipeline.evaluate_safe(p,src,s,policy=accept_g1.synthetic_policy(p))
def bundle(body,expr="f()",imports=(),field=False):
    p,s=read("project.json"),read("snapshot.json")
    if not field:p["fields"]=[];s["rows"]=[]
    p["modules"][0]["imports"]=sorted([{"path":q,"alias":q.split(".")[-1]} for q in imports],key=lambda i:i["alias"])
    src=('arl 0.6; '+''.join('import '+q+'; ' for q in imports)+body+
         ' rule check { when yes: '+expr+' result normal reason "ok"; otherwise result abnormal reason "no"; uncertain result unknown reason "u"; evidence ['+('env.flag' if field else '')+']; }').encode()
    p["modules"][0]["digest"]=digest(src);s["project"]=digest(J(p))
    return p,{p["entry"]:src},s
def minimal():
    p,s=read("project.json"),read("snapshot.json")
    return p,{p["entry"]:(R/"minimal.arl").read_bytes()},s

class R3Gate(unittest.TestCase):
    def test_duplicate_missing_or_empty_discovery_cannot_pass(self):
        class Good(unittest.TestCase):
            def runTest(self): pass
        class Skipped(unittest.TestCase):
            def runTest(self): self.skipTest("intentional controlled gate test")
        class XFail(unittest.TestCase):
            @unittest.expectedFailure
            def runTest(self): self.fail("controlled")
        good=Good()
        for cases,required in [((),set()),((Good(),),{"mandatory.missing"}),
                               ((Skipped(),),set()),((XFail(),),set()),((Good(),Good()),set())]:
            _,blocks=review_gate.unit_gate(unittest.TestSuite(cases),required)
            self.assertTrue(blocks)
        unit,blocks=review_gate.unit_gate(unittest.TestSuite([good]),{good.id()})
        self.assertEqual((unit["passed"],blocks),(1,[]))
    def test_c6_main_exit_code_on_skipped_or_missing_suite(self):
        import contextlib,io
        class Fake(unittest.TestCase):
            def runTest(self): self.skipTest("controlled audit")
        for tests in ([Fake()],[]):
            with patch.object(review_gate,"build_report",return_value={"failures":[]}), \
                 patch.object(unittest.defaultTestLoader,"discover",return_value=unittest.TestSuite(tests)), \
                 contextlib.redirect_stdout(io.StringIO()) as buffer:
                rc=review_gate.main()
            output=json.loads(buffer.getvalue())
            self.assertEqual((rc,output["result"]),(3,"blocked"))
            self.assertTrue(output["blocked"])
    def test_strict_json_types(self):
        for a,b in [(0,False),(1,True),({"a":[0]},{"a":[False]}),([1],(1,)),(0,0.0)]:
            self.assertFalse(accept_g1.strict_equal(a,b))
        self.assertTrue(accept_g1.strict_equal({"a":[0,False]},{"a":[0,False]}))
    def test_frozen_catalog_cannot_drop_case_from_both_inputs(self):
        original=accept_g1.pairs
        changed=[]
        def omit(path):
            r=original(path)
            if path.name=="source.jsonl" and "L3-0" in r:
                changed.append(path);r.pop("L3-0")
            return r
        with patch.object(accept_g1,"pairs",side_effect=omit):
            out=accept_g1.build_report(G/"fixtures")
        self.assertEqual(len(set(changed)),2)
        self.assertTrue(any(x.get("case")=="catalog" and "L3-0" in x["unmatched"] for x in out["failures"]))
    def test_c6_both_controlled_mutations_detected(self):
        real=pipeline.evaluate_safe
        rows=accept_g1.pairs(R/"source.jsonl")
        targets={rows[k]["source"].encode():k for k in ("S4-order2","S5-0full")}
        changed=[]
        def altered(p,src,s,**kw):
            o=real(p,src,s,**kw)
            key=targets.get(src[p["entry"]])
            if key=="S4-order2":
                o["rules"][0]["tests"][0]["truth"]="F";changed.append(key)
            if key=="S5-0full":
                o["rules"][0]["coverage"][0]["done"]=False;changed.append(key)
            return o
        with patch.object(pipeline,"evaluate_safe",side_effect=altered):
            actual=accept_g1.build_report(G/"fixtures")
        self.assertEqual(set(changed),{"S4-order2","S5-0full"})
        self.assertEqual({x["case"] for x in actual["failures"]},{"S4-order2","S5-0full"},actual["failures"])
    def test_gate_authorizes_every_eligible_main_case(self):
        with patch.object(data,"authorize_test",wraps=data.authorize_test) as audit:
            r=accept_g1.build_report(G/"fixtures")
        self.assertEqual(r["failures"],[])
        self.assertEqual(audit.call_count,142)
    def test_original_loop_8_9_300_and_cross_module_depth_precedence(self):
        for n in (8,9,300):
            body="fn f()->bool {"+''.join("for a%d in list[1] limit 1 {"%i for i in range(n))+"}"*n+" return true;}"
            self.assertEqual(result(synth(*bundle(body))),"completed/normal" if n==8 else "static/S_LIMIT")
        row=accept_g1.pairs(R/"supplemental-multimodule.jsonl")["G0-MOD-DIAMOND"]
        p,s=row["project"],row["snapshot"];src=pipeline.fixture_sources(row)
        src["lab.main"]=src["lab.main"].replace(b"a.good() and b.good()",b" and ".join([b"true"]*65))
        src["lib.beta"]+=b"!"
        for m in p["modules"]:m["digest"]=digest(src[m["path"]])
        s["project"]=digest(J(p))
        self.assertEqual(result(synth(p,src,s)),"lex/L_TOKEN")
    def test_loop_cli_structured_error(self):
        p,s,snap=bundle("fn f()->bool {"+''.join("for a%d in list[1] limit 1 {"%i for i in range(300))+"}"*300+" return true;}")
        with tempfile.TemporaryDirectory(prefix="arl6-r3-gate-") as tmp:
            d=Path(tmp);(d/"p.json").write_bytes(J(p));(d/"m.arl").write_bytes(s[p["entry"]])
            pr=subprocess.run([sys.executable,"-B","-m","arl6","check","--project",str(d/"p.json"),
                "--source","lab.main="+str(d/"m.arl")],cwd=G,timeout=10,capture_output=True)
            self.assertEqual(pr.returncode,2,pr.stderr)
            self.assertEqual(result(json.loads(pr.stdout)),"static/S_LIMIT")
    def test_reference_positive_controls(self):
        for k,body,expected in [
          ("SC-HIDDEN","fn f()->bool {return true or (false and 0/0==0);}","static/E_ZERO"),
          ("MAP-FAIL","fn f()->bool {let n=0;let m=map[1:true,1:false,2:1/n==0];return true;}","execute/E_ZERO"),
          ("K3-ENUM","fn f()->bool {let a:verdict=unknown;let b:bool=unknown;return a==unknown and (b or true);}","completed/normal"),
          ("SC-GROUP","fn f()->bool {var k=0;for i in list[1,2] limit 2 {let a=i; for j in set[2,1] limit 1 sample first {k=k*10+a+j;}}return k==23;}","completed/normal"),
          ("FIXED-MIN","fn f()->bool {let v:fixed<9> = -9223372036.854775808;return -v==v;}","execute/E_OVERFLOW")]:
            with self.subTest(case=k):self.assertEqual(result(synth(*bundle(body))),expected)
        r=synth(*bundle("fn f()->bool {var n=0;for a in list[2,1] limit 2 {for b in list[1,0] limit 2 {n=1/(a+b-1);}}return true;}"))
        self.assertEqual(result(r),"execute/E_ZERO")
        self.assertTrue(accept_g1.strict_equal([q["done"] for q in r["rules"][0]["coverage"]],[1,2,1]))
    def test_data_value_order_and_exact_location(self):
        p,src,s=minimal()
        for t in ("set<i64>","map<i64,bool>"):
            for arr in (["2","1"],["1","1"]):
                q,z=deepcopy(p),deepcopy(s);q["fields"][0].update(type=t,cap=3)
                z["project"]=digest(J(q));z["rows"][0].update(seen=2,total=2,value=arr if t.startswith("set") else [[v,True] for v in arr])
                with self.subTest(t=t,arr=arr):
                    with self.assertRaises(ArlError) as caught: data.validate_snapshot(q,z)
                    self.assertEqual((caught.exception.phase,caught.exception.code),("snapshot","N_VALUE"))
        s["rows"][0]["total"]=None
        self.assertEqual(synth(p,src,s)["diagnostic"]["path"],"snapshot/rows/0/total")
    def test_lex_failure_bytes_and_snapshot_boundary(self):
        p,src,s=minimal()
        for suffix,code in ((b"\xff","L_UTF8"),(b"!","L_TOKEN")):
            q=deepcopy(p);b=src["lab.main"]+suffix;q["modules"][0]["digest"]=digest(b)
            d=synth(q,{"lab.main":b},s)["diagnostic"]
            self.assertEqual([d["phase"],d["code"],d["byte"]],["lex",code,len(src["lab.main"])])
        for raw in (b'{"schema":"arl.snapshot/2",'+J(s)[1:],b"\xef\xbb\xbf"+J(s)):
            self.assertEqual(result(synth(p,src,raw)),"snapshot/N_SCHEMA")
    def test_partial_unknown_before_value(self):
        row=accept_g1.pairs(R/"source.jsonl")["M4-partial"]
        p,s=row["project"],row["snapshot"];src=pipeline.fixture_sources(row)
        s["rows"][0]["total"]=None
        self.assertEqual(result(synth(p,src,s)),"snapshot/I_PARTIAL")
        s["rows"][0]["seen"]=p["fields"][0]["cap"]+1
        self.assertEqual(result(synth(p,src,s)),"snapshot/N_VALUE")
