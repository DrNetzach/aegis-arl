"""Frozen historical Windows backend is required: missing binaries FAIL, not skip."""
import hashlib
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from arl6.compat import (LegacyFrameError, LegacyUnavailable, LegacyControllerError,
                         LegacyFixtureScopeError, legacy_wire, legacy_fixture_wire,
                         migration_audit, split_frame, _BRIDGE)
from arl6._legacy_bridge import FIXTURE_PINS
from arl6.errors import ArlError

G1=Path(__file__).resolve().parents[1]
OLD=G1.parent/"Project-Aegis-V0.5-research"
VECTORS=G1/"fixtures"/"r1"/"vectors"
READ=lambda p: [json.loads(s) for s in p.read_bytes().splitlines() if s]
W=lambda obj:json.dumps(obj,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()
H=lambda b:"sha256:"+hashlib.sha256(b).hexdigest()
FRAME=lambda *xs:struct.pack(">III",*(len(x) for x in xs))+b"".join(xs)
REG=W({"schema":"arl.registry/1","id":"qa/1","fields":{
    "flag":{"type":"bool","sources":["fixture.alpha","fixture.beta"]},
    "size":{"type":"int","min":-2147483648,"max":2147483647,"sources":["fixture.alpha"]},
    "label":{"type":"string","max_len":4,"sources":["fixture.alpha"]}}})
AST={"registry":"lab/1","rules":[{"because":"check","expect":["eq","flag",True],"id":"check","when":["eq","ready",True]}],"schema":"arl.synthetic-policy/2"}

AUDIT_PAIRS={(r["mode"],r["frame"]):r for r in READ(G1/"review-original/dual.jsonl")}

def results(frame, mode):
    out=[legacy_fixture_wire(frame,mode=mode),legacy_wire(frame,mode=mode,backend="rust")]
    if out[0] != out[1]:
        raise AssertionError("old backend wire disagreement")
    prior=AUDIT_PAIRS.get((mode,H(frame)))
    if prior is not None and not (H(out[0])==prior["python"] and H(out[1])==prior["rust"]):
        raise AssertionError("historical response differs from independently audited digest")
    return json.loads(out[0]),out[0]

class LegacyContract(unittest.TestCase):
    def test_c4_44_historical_negative_diagnostics(self):
        cases=json.loads((OLD/"arl5/negative.json").read_bytes())
        self.assertEqual([r["id"] for r in cases], [f"n{i:03}" for i in range(44)])
        for r in cases:
            with self.subTest(case=r["id"]):
                frame=FRAME(REG,bytes.fromhex(r["p"]),bytes.fromhex(r["b"]))
                old,_=results(frame,"--ast5" if r["ast"] else "--text5")
                self.assertEqual((old["error_code"],old["diagnostic"]),(r["code"],r["diagnostic"]))
                self.assertEqual((old["overall"],old["rules"],sum(old["counts"].values())),("unknown",[],0))
                self.assertFalse({"batch_id","registry_id","policy_id"} & set(old))
    def test_c4_game_rendergrid_exact_reference_wire(self):
        for domain,counts in (("game",(1,1,1)),("rendergrid",(2,0,1))):
            d=OLD/"examples"/domain
            x,wire=results(FRAME(*[(d/s).read_bytes() for s in ("registry.json","policy.arl","evidence.json")]),"--text5")
            self.assertEqual(wire.rstrip(b"\n"),(d/"expected.json").read_bytes().strip())
            self.assertEqual(tuple(x["counts"][k] for k in ("baseline_met","review","unknown")),counts)
            self.assertEqual(x["skipped"],1)
    def test_independent_old_frame_ast_ids(self):
        cases=READ(VECTORS/"migration.jsonl")
        self.assertEqual([r["id"] for r in cases],["MIG-TT","MIG-TF","MIG-TU","MIG-FT","MIG-UF"])
        for r in cases:
            with self.subTest(case=r["id"]):
                frame=bytes.fromhex(r["frame5"])
                reg,p,ev=split_frame(frame)
                self.assertEqual(FRAME(reg,p,ev),frame)
                x,wire=results(frame,"--text5")
                self.assertEqual(results(FRAME(reg,W(AST),ev),"--ast5")[1],wire)
                self.assertEqual([x["rules"][0][k] for k in ("applicability","result")]+[x["overall"]],
                    [r["expect5"][k] for k in ("applicability","result","overall")])
                rid=H(W(json.loads(reg)))
                rowmap={row["ref"]:row for row in json.loads(ev)["rows"]}
                self.assertEqual((x["registry_id"],x["policy_id"],x["batch_id"]),
                    (rid,H(W([rid,AST])),H(W([rid,"arl.synthetic-evidence/2",rowmap]))))
    def test_environment_and_mode_isolation(self):
        r=READ(VECTORS/"migration.jsonl")[0]
        f=bytes.fromhex(r["frame5"])
        with patch.dict(os.environ,{"ARL4_EXE":"no-such-exe","ARL5_EXE":"no-such-exe"}):
            self.assertIsNone(results(f,"--text5")[0]["error_code"])
        self.assertIsNotNone(results(f,"--ast5")[0]["error_code"])
        with self.assertRaises(ValueError): legacy_wire(f,mode="--text6",backend="rust")
        with self.assertRaises(ValueError): legacy_wire(f,mode="--text5",backend="custom")
        for broken in (b"x",f[:-1],f+b"x",struct.pack(">III",32769,0,0)+b"x"*32769):
            with self.assertRaises(LegacyFrameError): legacy_wire(broken,mode="--text5",backend="rust")
    def test_old_validation_includes_unrelated_rows(self):
        r=READ(VECTORS/"migration.jsonl")[0]
        reg,p,e=split_frame(bytes.fromhex(r["frame5"]))
        registry=json.loads(reg); registry["fields"]["spare"]={"type":"int","min":0,"max":2,"sources":["fixture.alpha"]}
        reg=W(registry);ev=json.loads(e)
        add={"key":"spare","ref":"E003","source":"fixture.alpha","state":"observed","value":1}
        base,_=results(FRAME(reg,p,e),"--text5")
        ev["rows"].append(add)
        x,one=results(FRAME(reg,p,W(ev)),"--text5")
        self.assertEqual(x["rules"],base["rules"]);self.assertNotEqual(x["batch_id"],base["batch_id"])
        self.assertNotIn("E003",x["evidence"])
        ev["rows"].append(add.copy())
        self.assertEqual(results(FRAME(reg,p,W(ev)),"--text5")[1],one)
        ev["rows"][-1]["value"]=2
        self.assertEqual(results(FRAME(reg,p,W(ev)),"--text5")[0]["error_code"],"ambiguous_ref")
        ev["rows"].pop(); ev["rows"][-1]["source"]="fixture.other"
        f=FRAME(reg,p,W(ev))
        self.assertEqual(results(f,"--text5")[0]["error_code"],"bad_source")
        a=migration_audit(f,mode="--text5",backend="rust")
        self.assertEqual(a["error_code"],"bad_source")
        self.assertNotIn("old_ids",a);self.assertNotIn("rules",a)
    def test_c7_scope_unlisted_frame_blocked_before_execute(self):
        from arl6 import compat
        self.assertEqual(compat.BACKENDS,("rust",))
        self.assertEqual(len(FIXTURE_PINS),70)
        r=READ(VECTORS/"migration.jsonl")[0]
        frozen=bytes.fromhex(r["frame5"])
        reg,p,e=split_frame(frozen)
        custom=FRAME(reg,p+b" ",e)
        # Ordinary, valid and harmless old rule, but not an exact audited fixture.
        self.assertIsNone(json.loads(legacy_wire(custom,mode="--text5",backend="rust"))["error_code"])
        with patch("arl6.compat.subprocess.run") as proc:
            with self.assertRaises(ValueError):
                legacy_wire(frozen,mode="--text5",backend="python")
            with self.assertRaises(ValueError):
                legacy_wire(frozen,mode="--text5",backend="python-fixture")
            with self.assertRaises(ValueError):
                migration_audit(frozen,mode="--text5",backend="python")
            with self.assertRaises(LegacyFixtureScopeError):
                legacy_fixture_wire(custom,mode="--text5")
            proc.assert_not_called()
        # Do NOT rely on caller-side validation: verify the isolated bridge
        # itself rejects both an unlisted valid frame and the old Python name.
        for b,code in (("python-fixture",65),("python",64)):
            proc=subprocess.run([sys.executable,"-I","-B","-S",str(_BRIDGE),"--text5",b],
                                input=custom,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
            self.assertEqual((proc.returncode,proc.stdout),(code,b""))
        # Exercise the public CLI; an unsupported backend must be rejected
        # before attempting to read even a nonexistent caller path.
        for backend in ('python','python-fixture'):
            proc=subprocess.run([sys.executable,'-B','-m','arl6','legacy','--format','text5',
                                 '--backend',backend,'--frame','nonexistent-frame.fixture'],
                                cwd=G1,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)
            self.assertEqual((proc.returncode,proc.stdout),(2,b''))
            self.assertIn(b'invalid choice',proc.stderr)
        self.assertEqual(legacy_fixture_wire(frozen,mode="--text5"),
                         legacy_wire(frozen,mode="--text5",backend="rust"))
    def test_c7_controller_failure_not_a_result_or_fallback(self):
        # Small deterministic failure simulations, no memory pressure/timeouts
        # imposed on the actual machine. Old worker job guard is unchanged.
        r=READ(VECTORS/"migration.jsonl")[0]
        frame=bytes.fromhex(r["frame5"])
        for reply,err in ((SimpleNamespace(returncode=69,stdout=b""),LegacyUnavailable),
                          (SimpleNamespace(returncode=74,stdout=b""),LegacyControllerError),
                          (SimpleNamespace(returncode=0,stdout=b""),LegacyControllerError),
                          (SimpleNamespace(returncode=0,stdout=b"invalid\n"),LegacyControllerError),
                          (SimpleNamespace(returncode=0,stdout=b"x"*(512*1024)+b"\n"),LegacyControllerError)):
            with self.subTest(returncode=reply.returncode,size=len(reply.stdout)):
                with patch("arl6.compat.subprocess.run",return_value=reply) as proc:
                    with self.assertRaises(err):
                        legacy_wire(frame,mode="--text5",backend="rust")
                    proc.assert_called_once()
                    self.assertEqual(proc.call_args.args[0][-2:],["--text5","rust"])
        with patch("arl6.compat.subprocess.run",side_effect=subprocess.TimeoutExpired("bridge",5)) as proc:
            with self.assertRaises(LegacyControllerError):
                legacy_wire(frame,mode="--text5",backend="rust")
            proc.assert_called_once()
    def test_review_oracle_additions_and_archived_digests(self):
        archive={r["id"]:r for r in READ(G1/"review-original/dual.jsonl")}
        reg,p,e=split_frame(bytes.fromhex(READ(VECTORS/"migration.jsonl")[0]["frame5"]))
        for reason,state in [("incomplete","unknown"),("incomplete","stale"),("incomplete","unsupported"),
                             ("incomplete","not_configured"),("conflict","conflict")]:
            ev=json.loads(e)
            next(x for x in ev["rows"] if x["key"]=="flag").update(state=state,value=None,ref="E999")
            f=FRAME(reg,p,W(ev));r=archive["new-"+state]
            old,raw=results(f,"--text5")
            self.assertEqual(H(f),r["frame"]); self.assertEqual(H(raw),r["python"]); self.assertEqual(H(raw),r["rust"])
            self.assertEqual(old["overall"],"unknown")
            self.assertEqual(old["keys"]["flag"]["reason"],reason)
        for n in (1,128):
            z=json.loads((G1/"review-original/rebuilt"/f"bench-{n}.json").read_bytes())["legacy"]
            f=FRAME(W(z["registry"]),z["policy"].encode(),W(z["evidence"]))
            old,raw=results(f,"--text5"); r=archive["bench-"+str(n)]
            self.assertEqual(old["counts"]["baseline_met"],n)
            self.assertEqual(H(f),r["frame"]); self.assertEqual(H(raw),r["python"]);self.assertEqual(H(raw),r["rust"])
    def test_error_interface(self):
        e=ArlError("S_PARSE","parse","source/0",5)
        self.assertEqual(e.to_dict(),{"phase":"parse","code":"S_PARSE","path":"source/0","byte":5,"function":None,"pc":None})
        self.assertEqual(str(e),"S_PARSE")

class NewProjection(unittest.TestCase):
    def test_all_five_actual_r3_against_both_old_backends(self):
        from arl6.pipeline import fixture_sources,evaluate
        from scripts.compat_ledger import migration_test_policy
        oldcases=READ(VECTORS/"migration.jsonl"); newcases=READ(G1/"fixtures/r3/migration.jsonl")
        historic={r["id"]:r for r in oldcases}
        self.assertEqual([r["id"] for r in newcases],list(historic))
        for r in newcases:
            with self.subTest(case=r["id"]):
                self.assertEqual(r["frame5"],historic[r["id"]]["frame5"])
                n=r["new"]; self.assertEqual(n["project"]["semantics"],"arl/0.6-r3")
                new=evaluate(n["project"],fixture_sources(n),n["snapshot"],policy=migration_test_policy())
                frame=bytes.fromhex(r["frame5"]); old_wire=results(frame,"--text5")[1]
                projected=migration_audit(frame,mode="--text5",backend="rust")
                self.assertEqual(projected["reply_digest"],H(old_wire))
                self.assertFalse(projected["full_migration"])
                self.assertEqual(new["status"],"completed")
                self.assertEqual(new["overall"],projected["overall"])
                self.assertEqual(len(new["rules"]),1)
                x,y=projected["rules"][0],new["rules"][0]
                self.assertEqual(x["old_id"],y["id"])
                self.assertEqual(x["old_because"],"check")
                for k in ("applicability","status","verdict"):
                    self.assertEqual(x[k],y[k],k)
                guard,expect=r["id"].split("-")[1]
                self.assertEqual(y["guard"],guard)
                self.assertEqual(y["tests"],[] if guard!="T" else [{"label":"yes","truth":expect}])
                self.assertEqual(set(y["refs"]),set(x["old_when_keys"]+x["old_expect_keys"]))
                evidence={i["key"]:{row["ref"] for row in i["rows"]} for i in new["evidence"]}
                for key, refs in x["old_keys_to_candidate_refs"].items():
                    self.assertEqual(set(refs.values()),evidence[key])
                # Case design uses label yes; verdict-equality isn't a full C3 migration.
                self.assertIn("when yes:",n["source"])
                self.assertNotIn("when pass:",n["source"])

