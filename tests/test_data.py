"""Independent synthetic M1/M3/M4 tests. No device/provider or filesystem write."""
import copy
import hashlib
import json
from pathlib import Path
import unittest
from arl6 import data
from arl6.errors import ArlError

FIX=Path(__file__).resolve().parents[1]/"fixtures"
R3=FIX/"r3"

def raw(name): return (R3/name).read_bytes()
def obj(name): return json.loads(raw(name))
def jsonl(name): return [json.loads(x) for x in raw(name).splitlines()]
def h(b): return "sha256:"+hashlib.sha256(b).hexdigest()
def rebind(s,p): s["project"]=h(data.canonical(p));return s
def replace(obj,pointer,value):
    items=pointer.split("/")[1:]; target=obj
    for k in items[:-1]: target=target[int(k)] if type(target) is list else target[k]
    if type(target) is list: target[int(items[-1])]=value
    else: target[items[-1]]=value

class DataAssertions(unittest.TestCase):
    def setUp(self):
        self.project=obj("project.json")
        self.snap=obj("snapshot.json")
        self.sources={self.project["entry"]:raw("minimal.arl")}
        self.policy=obj("policy.test.json")
    def reject(self,code,fun,*a,phase=None,**kw):
        with self.assertRaises(ArlError) as cm:fun(*a,**kw)
        self.assertEqual(cm.exception.code,code)
        if phase:self.assertEqual(cm.exception.phase,phase)
        self.assertNotIn("secret",str(cm.exception.to_dict()))
        return cm.exception
    def row(self,**updates):
        r=copy.deepcopy(self.snap["rows"][0]);r.update(updates);return r
    def test_jcs_positive(self):
        x={"z":[None,False,"\"\\","\n","\x00","\u2028","😀",2147483647],"a":{}}
        b=data.canonical(x); self.assertEqual(b,
           b'{"a":{},"z":[null,false,"\\\"\\\\","\\n","\\u0000","\xe2\x80\xa8","\xf0\x9f\x98\x80",2147483647]}')
        self.assertEqual(data.load_json(b),x)
        def depth(n):return b"["*n+b"null"+b"]"*n
        self.assertIsNotNone(data.load_json(depth(32)))
        self.reject("N_SCHEMA",data.load_json,depth(33))
    def test_jcs_reject(self):
        bad=[b"",b'\xef\xbb\xbf{}',b'{}\n',b' {"a":1}',b'{"b":1,"a":0}',b'{"a":0,"a":1}',
           b'{"a":0,"\\u0061":1}',b'{"a":"\\u0041"}',b'{"a":"\\uD800"}',b'{"a":"\\ud83d\\ude00"}',
           b'{"a":"\xed\xa0\x80"}',b'{"a":"\xc0\x80"}',b'{"a":-1}',b'{"a":-0}',b'{"a":1.0}',
           b'{"a":1e0}',b'{"a":01}',b'{"a":2147483648}',b'{"a":NaN}',b'{"a":Infinity}',
           b'{"\xc3\xa9":0}',b'{"a":0}{}',b'{"a":"x","a":null}']
        for b in bad:
            with self.subTest(b=b): self.reject("N_SCHEMA",data.load_json,b)
        self.reject("N_SCHEMA",data.load_json,b"{}",limit=1)
        self.assertEqual(data.load_json(b"{}",limit=2),{})
        self.reject("N_SCHEMA",data.load_json,b'{"a":true,"x":[[[null]]]}' + b"x")
    def test_project_identity(self):
        p=data.validate_project(raw("project.json"),self.sources)
        self.assertEqual(p,self.project)
        self.assertEqual(data.canonical(p),raw("project.json"))
        p.pop("style"); normalized=data.validate_project(p,self.sources)
        self.assertEqual(normalized,self.project)
        self.assertNotIn("style",p)
        self.reject("M_LOCK",data.validate_project,p,None,embedded=True)
        for k,invalid in [("schema","arl.project/1"),("semantics","arl/0.6-r1"),
                          ("isa",True),("cost",2),("language","0.5"),("library","arl.lib/2")]:
            with self.subTest(k=k):
                p=copy.deepcopy(self.project);p[k]=invalid
                self.reject("M_VERSION",data.validate_project,p,self.sources)
    def test_project_rejections(self):
        for pointer,invalid in [("/extra",0),("/budget/work","18446744073709551616"),("/budget/work","0"),
          ("/budget/memory","01"),("/modules/0/digest","sha256:"+"0"*64),("/lib_digest","sha256:"+"0"*64),
          ("/fields/0/key","xY"),("/fields/0/type","int"),("/fields/0/type","list<verdict>"),
          ("/fields/0/type","list<list<i32>>"),("/fields/0/cap",0),("/fields/0/max_age_ms","18446744073709551616"),
          ("/fields/0/sources",["fixture.alpha","fixture.alpha"])]:
            p=copy.deepcopy(self.project);replace(p,pointer,invalid)
            with self.subTest(pointer=pointer):self.reject("M_LOCK",data.validate_project,p,self.sources)
        p=copy.deepcopy(self.project)
        p["rules"]=[{"id":"z","version":"1"},{"id":"a","version":"1"}]
        self.reject("M_LOCK",data.validate_project,p,self.sources)
        p["rules"]=[{"id":"a","version":"1"},{"id":"a","version":"1"}]
        self.reject("M_LOCK",data.validate_project,p,self.sources)
        p["rules"]=[{"id":"first","version":"1"}]
        self.reject("M_LOCK",data.validate_project,p,self.sources)
        self.reject("S_LIMIT",data.validate_project,self.project,{self.project["entry"]:b"x"*262145})
        self.reject("S_LIMIT",data.validate_project,self.project,{self.project["entry"]:b""})
    def test_dependency_graph(self):
        p=copy.deepcopy(self.project);p["modules"][0]["imports"]=[{"alias":"main","path":"lab.main"}]
        self.reject("M_CYCLE",data.dependency_order,p,phase="link")
        p=copy.deepcopy(self.project);p["modules"][0]["imports"]=[{"alias":"nope","path":"missing.mod"}]
        self.reject("M_LOCK",data.dependency_order,p,phase="link")
        g=next(x for x in jsonl("supplemental-multimodule.jsonl") if x["id"]=="G0-MOD-DIAMOND")
        self.assertEqual(data.dependency_order(g["project"]),("leaf.core","lib.alpha","lib.beta","lab.main"))
    def test_snapshot_projection_and_immutability(self):
        v=data.validate_snapshot(self.project,self.snap)
        self.assertEqual(v["fields"]["flag"]["reason"],"known")
        self.assertEqual(v["fields"]["flag"]["value"],True)
        self.assertEqual(v["snapshot_id"],h(raw("snapshot.json")))
        self.assertTrue("value" not in v["fields"]["flag"]["rows"][0])
        self.assertTrue("key" not in v["fields"]["flag"]["rows"][0])
        with self.assertRaises(TypeError): v["fields"]["flag"]["reason"]="missing"
        self.snap["rows"][0]["value"]=False
        self.assertIs(v["fields"]["flag"]["value"],True)
        self.assertIs(v["snapshot"]["rows"][0]["value"],True)
        self.assertEqual(data.thaw(v["snapshot"])["rows"][0]["value"],True)
    def test_projection_order(self):
        for rows,reason in [([], "missing"),([self.row()],"known"),
          ([self.row(observed_at_ms="999")],"stale"),
          ([self.row(state="unknown",value=None,seen=0,total=None)],"unavailable"),
          ([self.row(),self.row(ref="E0002",value=False,observed_at_ms="999")],"conflict"),
          ([self.row(),self.row(ref="E0002",state="stale",value=None,seen=0,total=None)],"stale"),
          ([self.row(),self.row(ref="E0002",state="unsupported",value=None,seen=0,total=None)],"unavailable"),
          ([self.row(),self.row(ref="E0002")],"known")]:
            with self.subTest(reason=reason):
                s=copy.deepcopy(self.snap);s["rows"]=rows
                self.assertEqual(data.validate_snapshot(self.project,s)["fields"]["flag"]["reason"],reason)
        # Structural/identity/time/ref/field/source/value priority over partial or conflict.
        s=copy.deepcopy(self.snap);s["rows"]=[self.row(ref="E0002",value="bad",source="fixture.wrong"),self.row(ref="E0001",observed_at_ms="1001")]
        self.reject("N_TIME",data.validate_snapshot,self.project,s)
        s["rows"][1]["observed_at_ms"]="1000"
        self.reject("N_ORDER",data.validate_snapshot,self.project,s)
        s["rows"][0]["ref"]="E0001";s["rows"][1]["ref"]="E0002"
        self.reject("N_SOURCE",data.validate_snapshot,self.project,s)
        s["rows"][0]["source"]="fixture.alpha"
        self.reject("N_VALUE",data.validate_snapshot,self.project,s)
    def test_snapshot_partial(self):
        p=copy.deepcopy(self.project)
        p["fields"][0].update(type="list<i32>",cap=4)
        s=rebind(copy.deepcopy(self.snap),p)
        s["rows"]=[self.row(state="partial",value=None,seen=1,total=2)]
        proj=data.validate_snapshot(p,s)
        self.assertTrue(proj["partial"])
        self.assertEqual(proj["fields"]["flag"]["reason"],"partial")
        s["rows"][0].update(total=None,seen=4)
        self.assertTrue(data.validate_snapshot(p,s)["partial"])
        s["rows"].append(self.row(ref="E0002",value=["9"],seen=1,total=2))
        self.reject("N_VALUE",data.validate_snapshot,p,s)
        s["rows"].pop();s["rows"][0].update(total=2,seen=2)
        self.reject("N_VALUE",data.validate_snapshot,p,s)
    def test_value_domains(self):
        for t,value,cap,units in [("i64","-9223372036854775808",None,1),("u64","18446744073709551615",None,1),
          ("i32","2147483647",None,1),("u32","4294967295",None,1),("fixed<9>","-1",None,1),
          ("bytes","ab"*8192,8192,1),("string","😀"*2048,4096,1),("set<i64>",["-1","2","10"],3,3),
          ("map<bytes,bool>",[["00",True],["ff",False]],2,2),("list<bool>",[True,True],2,2)]:
            with self.subTest(t=t): self.assertEqual(data.validate_value(t,value,cap),units)
        for t,value,cap in [("bool",1,None),("i64","-0",None),("i32","2147483648",None),
          ("u64","18446744073709551616",None),("u32","-1",None),("i64","01",None),
          ("bytes","AB",2),("bytes","a",1),("string","a\u202e",4),("string","😀"*2049,4096),
          ("set<i64>",["10","2"],2),("set<i64>",["2","2"],2),("list<i64>",[["2"]],2),
          ("map<i64,bool>",[["1",True],["1",False]],2),("map<i64,bool>",[["2",True],["1",False]],2),
          ("list<bool>",[True,False],1)]:
            with self.subTest(t=t): self.reject("N_VALUE",data.validate_value,t,value,cap)
    def test_synthetic_authorization(self):
        p=self.project;pol=copy.deepcopy(self.policy)
        authorized=data.authorize_test(p,pol)
        self.assertEqual(authorized["requests"],(("env.read","flag","bool","fixture.alpha","fixture.check","1"),))
        pol["grants"].append(["env.read","spare","bool","fixture.alpha","fixture.check","1"])
        self.assertEqual(data.authorize_test(p,pol)["requests"],authorized["requests"])
        for mode in ("current","historical","other"):
            pol["mode"]=mode;self.reject("P_DENIED",data.authorize_test,p,pol)
        pol=copy.deepcopy(self.policy);pol["grants"]=[]
        self.reject("P_DENIED",data.authorize_test,p,pol)
        pol=copy.deepcopy(self.policy);pol["grants"][0][5]="2"
        self.reject("M_VERSION",data.authorize_test,p,pol)
        pol=copy.deepcopy(self.policy);pol["expires_ms"]="1010"
        self.reject("P_DENIED",data.authorize_test,p,pol)
        pol["expires_ms"]="1011";pol["limits"]["work"]="1"
        self.assertEqual(data.authorize_test(p,pol)["limits"]["work"],"1")
    def test_data_contracts(self):
        count=0
        for c in obj("contracts.json"):
            if not c["id"].startswith(("M1-","M3-","M4-")):continue
            x=obj(c["part"]+".json")
            for pointer,value in c["changes"].items():replace(x,pointer,value)
            with self.subTest(case=c["id"]):
                if c["part"]=="policy.test":self.reject(c["expect"],data.authorize_test,self.project,x)
                elif c["part"]=="project":self.reject(c["expect"],data.validate_project,x,self.sources)
                elif c["part"]=="snapshot":self.reject(c["expect"],data.validate_snapshot,self.project,x)
            count+=1
        self.assertEqual(count,8)
    def test_all_source_input_bindings(self):
        count=0;malformed=0
        for file in ("source.jsonl","multimodule.jsonl","supplemental-source.jsonl","supplemental-multimodule.jsonl","migration.jsonl"):
            for container in jsonl(file):
                x=container["new"] if file=="migration.jsonl" else container
                p=x["project"];s=x["snapshot"];src=x.get("sources",{p["entry"]:x.get("source")})
                with self.subTest(case=x["id"]):
                    norm=data.validate_project(p,{k:v.encode("utf-8") for k,v in src.items()},check_graph=False)
                    self.assertEqual(norm,p)
                    self.assertEqual(s["project"],h(data.canonical(p)))
                    self.assertEqual(x["provenance"]["new_project"],h(data.canonical(p)))
                    self.assertEqual(x["provenance"]["new_snapshot"],h(data.canonical(s)))
                    if x["expect"].get("phase")=="snapshot" and x["expect"].get("code") not in (None,"I_PARTIAL"):
                        self.reject(x["expect"]["code"],data.validate_snapshot,p,s);malformed+=1
                    else:
                        proj=data.validate_snapshot(p,s)
                        if x["expect"].get("code")=="I_PARTIAL":self.assertTrue(proj["partial"])
                        if "field_reason" in x["expect"]:
                            self.assertEqual(next(iter(proj["fields"].values()))["reason"],x["expect"]["field_reason"])
                    count+=1
        self.assertEqual(count,213);self.assertEqual(malformed,6)
    def test_frozen_bytecode_delta_and_downstream_identity(self):
        total=0
        for newname,oldpath in (("binary.jsonl",FIX/"r1"/"vectors"/"binary.jsonl"),
               ("supplemental-binary.jsonl",FIX/"g0"/"独立向量"/"合成字节码.jsonl")):
            old={x["id"]:x for x in (json.loads(l) for l in oldpath.read_bytes().splitlines())}
            r2={x["id"]:x for x in map(json.loads,(FIX/"r2"/newname).read_bytes().splitlines())}
            for x in jsonl(newname):
                b=bytes.fromhex(x["hex"]);a=bytes.fromhex(old[x["id"]]["hex"])
                self.assertEqual(len(a),len(b))
                diff=[i for i,(v,w) in enumerate(zip(a,b)) if v!=w]
                self.assertEqual(diff,x["provenance"]["changed_offsets"])
                self.assertEqual(len(diff),2)
                self.assertEqual([a[i] for i in diff],[49,49])
                self.assertEqual([b[i] for i in diff],[50,51])
                prev=bytes.fromhex(r2[x["id"]]["hex"])
                self.assertEqual(len(prev),len(b))
                delta2=[i for i,(v,w) in enumerate(zip(prev,b)) if v!=w]
                self.assertEqual(delta2,x["provenance"]["r2_to_r3_changed_offsets"])
                self.assertEqual(len(delta2),1)
                self.assertEqual((prev[delta2[0]],b[delta2[0]]),(50,51))
                self.assertEqual(x["provenance"]["r2_artifact_sha256"],h(prev))
                self.assertEqual(b[:32],a[:32])
                self.assertEqual(x["sha256"],h(b))
                self.assertNotIn("pending",x["expect"])
                total+=1
        self.assertEqual(total,162)
        added=jsonl("added-binary.jsonl")
        self.assertEqual(len(added),20)
        self.assertEqual(len({x["id"] for x in added}),20)
        for x in added:
            self.assertEqual(x["sha256"],h(bytes.fromhex(x["hex"])))
            if x["expect"]=="accept":self.assertIsNone(x["diagnostic_expect"])
            else:
                self.assertEqual(x["diagnostic_expect"]["code"],x["expect"])
                self.assertEqual(x["diagnostic_expect"]["phase"],"verify")
        replay=obj("replay.json");manifest=obj("manifest.unsigned.json");report=obj("report.expected.json")
        for k,f in (("project","project.json"),("snapshot","snapshot.json"),("report","report.expected.json"),("policy","policy.test.json")):
            self.assertEqual(replay[k],h(raw(f)))
        artifact=bytes.fromhex(raw("minimal.arlb.hex").decode())
        self.assertEqual(len(artifact),1083);self.assertEqual(len(raw("snapshot.json")),300)
        self.assertEqual(replay["artifact"],h(artifact))
        self.assertEqual(manifest["artifact"],{"size":len(artifact),"digest":h(artifact)})
        self.assertEqual(report["identity"]["artifact"],h(artifact))
        self.assertEqual(report["identity"]["project"],replay["project"])
        self.assertEqual(report["identity"]["snapshot"],replay["snapshot"])
        self.assertEqual(report["resources"]["memory"],"7511");self.assertEqual(report["resources"]["work"],"57")
    def test_fixture_manifest(self):
        files={}
        for l in raw("SHA256SUMS.txt").decode().splitlines():
            dig,name=l.split("  ",1);files[name]=dig
        self.assertEqual(set(files),{f.relative_to(R3).as_posix() for f in R3.rglob("*") if f.is_file() and f.name!="SHA256SUMS.txt"})
        for name,dig in files.items():self.assertEqual(hashlib.sha256(raw(name)).hexdigest(),dig)

if __name__=="__main__":unittest.main()
