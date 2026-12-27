"""G2-21 independent verifier conformance and synthetic mutation regressions."""
from collections import Counter
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from time import monotonic_ns
import hashlib
import json
import struct
import unittest

from arl6 import data
from arl6.errors import ArlError
from arl6.g2.verifier import verify,is_verified,VerifiedProgram
from arl6.g2.supervisor import Guard

FIX=Path(__file__).resolve().parents[1]/"fixtures"/"r3"

def j(x):
    return json.dumps(x,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
def read(name):return json.loads((FIX/name).read_bytes())
def rows(name):return [json.loads(x) for x in (FIX/name).read_bytes().splitlines()]
def raw(name):return bytes.fromhex((FIX/name).read_text("ascii"))
def split(b):
    total,*sizes=struct.unpack_from("<6I",b,8)
    assert total==len(b)
    pos=32;parts=[]
    for n in sizes:parts.append(b[pos:pos+n]);pos+=n
    return [json.loads(s) for s in parts[:4]]+[parts[4]]
def assemble(parts,encoded=False):
    zones=parts if encoded else [j(s) for s in parts[:4]]+[parts[4]]
    return struct.pack("<4s4B6I",b"ARLB",1,0,6,1,32+sum(map(len,zones)),*map(len,zones))+b"".join(zones)

def rebuild_code(parts,codes):
    off=0
    for f,code in zip(parts[2],codes):
        f["offset"]=off;f["size"]=len(code);off+=len(code)
    parts[4]=b"".join(codes)
    return assemble(parts)

def frozen_binary(id):
    for name in ("binary.jsonl","supplemental-binary.jsonl","added-binary.jsonl"):
        for x in rows(name):
            if x["id"]==id:return bytes.fromhex(x["hex"])
    raise KeyError(id)

class VerifierTests(unittest.TestCase):
    def reject(self,b,code,path=None,function=None,pc=None,byte=None,check_byte=False):
        with self.assertRaises(ArlError) as err:verify(b)
        d=err.exception.to_dict()
        self.assertEqual(d["phase"],"verify")
        self.assertEqual(d["code"],code)
        if path is not None:self.assertEqual(d["path"],path)
        if function is not None:
            self.assertEqual(d["function"],function);self.assertEqual(d["pc"],pc)
            self.assertIsNone(d["byte"])
        if check_byte:self.assertEqual(d["byte"],byte)
        return d

    def test_frozen_182(self):
        diag={x["id"]:x["diagnostic_expect"] for x in rows("binary-diagnostics.jsonl")}
        count=Counter();ids=set()
        for name in ("binary.jsonl","supplemental-binary.jsonl","added-binary.jsonl"):
            for x in rows(name):
                with self.subTest(case=x["id"]):
                    self.assertNotIn(x["id"],ids);ids.add(x["id"])
                    b=bytes.fromhex(x["hex"])
                    self.assertEqual("sha256:"+hashlib.sha256(b).hexdigest(),x["sha256"])
                    want=x.get("diagnostic_expect",diag.get(x["id"]))
                    if x["expect"]=="accept":
                        self.assertIsNone(want);v=verify(b)
                        self.assertTrue(is_verified(v))
                        self.assertEqual(v.raw,b)
                        self.assertEqual(v.artifact_digest,x["sha256"])
                        self.assertEqual(v.project_id,data.digest(data.canonical(v.project)))
                        count["accept"]+=1
                    else:
                        self.assertIsNotNone(want);self.assertEqual(want["code"],x["expect"])
                        with self.assertRaises(ArlError) as err:verify(b)
                        self.assertEqual(err.exception.to_dict(),want)
                        count["reject"]+=1
        self.assertEqual(count,{"reject":120,"accept":62})

    def test_every_true_minimal_prefix_and_oversize(self):
        b=raw("minimal.arlb.hex")
        for n in range(len(b)):
            with self.subTest(n=n):self.reject(b[:n],"B_FORMAT")
        self.reject(b"\x00"*(8*1024*1024+1),"B_FORMAT")

    def test_canonical_json_not_reencoded_over_malformed(self):
        parts=split(raw("minimal.arlb.hex"));zone=[j(s) for s in parts[:4]]+[parts[4]]
        for invalid in (b'{"project":null,'+zone[0][1:],zone[0]+b"\n",b"\xef\xbb\xbf"+zone[0]):
            s=list(zone);s[0]=invalid
            self.reject(assemble(s,encoded=True),"B_FORMAT","arlb/meta")
    def test_header_versions_and_exact_numeric_type(self):
        b=bytearray(raw("minimal.arlb.hex"));b[7]=2
        self.reject(bytes(b),"V_VERSION","arlb/header/isa",byte=7,check_byte=True)
        parts=split(raw("minimal.arlb.hex"));parts[0]["project"]["semantics"]="arl/0.6-r2"
        self.reject(assemble(parts),"V_VERSION")
        parts=split(raw("minimal.arlb.hex"));parts[2][0]["params"]=False
        self.reject(assemble(parts),"B_FORMAT","arlb/func/0/params")
    def test_untrusted_extra_fields_and_missing_value(self):
        parts=split(raw("minimal.arlb.hex"));parts[2][0]["unsupported"]=1
        self.reject(assemble(parts),"B_FORMAT","arlb/func/0")
        parts=split(raw("minimal.arlb.hex"));del parts[2][0]["size"]
        # No value byte exists for a missing field; don't guess.
        self.reject(assemble(parts),"B_FORMAT","arlb/func/0/size",byte=None,check_byte=True)
    def test_canonical_unused_and_duplicate_constant_pool(self):
        parts=split(raw("minimal.arlb.hex"));parts[1]=[{"type":0,"value":True}]
        self.reject(assemble(parts),"B_FORMAT","arlb/const/0")
        parts=split(frozen_binary("L-01"));parts[1].append(deepcopy(parts[1][0]))
        self.reject(assemble(parts),"B_FORMAT","arlb/const/1")
    def test_canonical_first_use_order_and_type_pool(self):
        parts=split(frozen_binary("L-23-or"));code=bytearray(parts[4])
        # Two known distinct bool constants; every stack type remains valid,
        # but the first reference is now pool1, not pool0.
        self.assertEqual((code[0],code[8]),(1,1))
        code[1]=1;code[9]=0;parts[4]=bytes(code)
        self.reject(assemble(parts),"B_FORMAT","arlb/const/0")
        parts=split(frozen_binary("L-31"));types=parts[0]["types"]
        self.assertEqual(types,["bool","i32","i64"])
        types[1],types[2]=types[2],types[1]
        for v in parts[1]:v["type"]={0:0,1:2,2:1}[v["type"]]
        self.reject(assemble(parts),"B_FORMAT","arlb/meta/types/1")
    def test_whole_program_phase_order_not_first_function_only(self):
        parts=split(frozen_binary("L-32"))
        # Earlier f0 lacks a terminal RET; later f1 invalid opcode is B4.1.
        b=rebuild_code(parts,[b"\x02\x00\x00\x20",b"\xff\x00\x00\x33"])
        self.reject(b,"B_OPCODE","arlb/code",1,0)
        parts=split(frozen_binary("L-32"))
        # Earlier f0 has no value to NOT; later f1 orphan MERGE must win B4.2.
        b=rebuild_code(parts,[b"\x20\x33",b"\x23\x33"])
        self.reject(b,"B_FLOW","arlb/code",1,0)
    def test_dynamic_arithmetic_not_executed_at_verify(self):
        parts=split(frozen_binary("L-14"))
        self.assertEqual(parts[1][1]["value"],"2")
        parts[1][1]["value"]="0"
        # This retains the canonical pool, typing and all control; runtime can
        # produce E_ZERO but B4 must never evaluate it.
        self.assertTrue(is_verified(verify(assemble(parts))))
    def test_uninitialized_declared_slot_and_incorrect_frame_peak(self):
        parts=split(frozen_binary("L-03"))
        parts[2][0]["locals"].append({"type":0,"mode":"let"})
        self.reject(assemble(parts),"B_LOCAL","arlb/func/0/locals/1")
        parts=split(raw("minimal.arlb.hex"));parts[2][0]["maxStack"]=2
        self.reject(assemble(parts),"B_STACK","arlb/func/0/maxStack")
    def test_cross_pass_link_wins_refs_even_when_reference_mismatch(self):
        parts=split(frozen_binary("LINK-07-import"))
        parts[3][0]["fields"]=[]
        self.reject(assemble(parts),"B_LINK","arlb/code",0,0)
    def test_dag_wins_refs_when_both_faults(self):
        parts=split(frozen_binary("CYCLE-32"))
        p=parts[0]["project"];p["fields"]=read("project.json")["fields"]
        self.reject(assemble(parts),"B_CYCLE","arlb/code",0,0)
    def test_reference_wrong_project_graph_and_private(self):
        parts=split(frozen_binary("R3-CALL-cross-private"))
        self.reject(assemble(parts),"B_LINK","arlb/code",1,0)
        parts[2][0]["export"]=True
        self.assertTrue(is_verified(verify(assemble(parts))))
        # Properly exported function still requires its embedded direct import.
        # Project graph must reach every module, so removal is a lock/table fault.
        parts[0]["project"]["modules"][0]["imports"]=[]
        self.reject(assemble(parts),"B_FORMAT")
    def test_immutable_receipt_and_consumable_shape(self):
        v=verify(raw("minimal.arlb.hex"))
        self.assertTrue(is_verified(v))
        self.assertFalse(is_verified(replace(v)))
        self.assertFalse(is_verified(dict(project=v.project)))
        self.assertEqual(v.functions,v.funcs)
        self.assertEqual([i.pc for i in v.instructions[0]],[0,3])
        self.assertEqual(v.instructions[0][0].cost_class,("2","0"))
        with self.assertRaises(TypeError): v.project["language"]="other"
        with self.assertRaises(TypeError): v.rules[0]["branches"][0]["label"]="other"
        with self.assertRaises(TypeError): v.funcs[0]["size"]=99
        with self.assertRaises((AttributeError,TypeError)):v.instructions[0][0].pc=99
        self.reject(bytearray(v.raw),"B_FORMAT")
    def test_supervisor_processing_quota(self):
        b=raw("minimal.arlb.hex")
        guard=Guard(1,monotonic_ns()+2_000_000_000)
        with self.assertRaises(ArlError) as e:verify(b,supervisor=guard)
        self.assertEqual(e.exception.code,"I_HOST")
        guard=Guard(10_000_000,monotonic_ns()+2_000_000_000)
        self.assertTrue(is_verified(verify(b,supervisor=guard)))
        self.assertLess(guard.remaining,10_000_000-len(b))

    def test_no_authorize_snapshot_dispatch(self):
        from unittest.mock import patch
        with patch.object(data,"authorize_test",side_effect=AssertionError("authorization called")) as auth, \
             patch.object(data,"validate_snapshot",side_effect=AssertionError("snapshot read")) as snap:
            self.assertTrue(is_verified(verify(raw("minimal.arlb.hex"))))
            self.reject(frozen_binary("B4-opcode"),"B_OPCODE")
            auth.assert_not_called();snap.assert_not_called()

    def test_source_parentheses_are_not_machine_expression_depth(self):
        from arl6.g2.compiler import compile_source
        # The same CONST/RET shape can arise from distinct source digests.
        body=('arl 0.6;\nrule check { when yes: %s result normal reason "yes"; '
              'otherwise result abnormal reason "no"; uncertain result unknown reason "insufficient"; evidence []; }')
        def source(n):
            s=(body%("(" * n + "true" + ")" * n)).encode()
            p=read("project.json");p["fields"]=[]
            p["modules"][0]["digest"]=data.digest(s)
            return p,{p["entry"]:s}
        p0,s0=source(0);p63,s63=source(63)
        a=compile_source(p0,s0);b=compile_source(p63,s63)
        self.assertNotEqual(a,b)
        self.assertEqual(split(a)[4],split(b)[4])
        self.assertTrue(is_verified(verify(a)));self.assertTrue(is_verified(verify(b)))
        p64,s64=source(64)
        with self.assertRaises(ArlError) as e:compile_source(p64,s64)
        self.assertEqual((e.exception.phase,e.exception.code),("static","S_LIMIT"))
        # Bare bytes with a distinct opaque source lock cannot prove source
        # parentheses. Rebind only the synthetic table; no compiler output claim.
        parts=split(a);parts[0]["project"]=p64
        self.assertTrue(is_verified(verify(assemble(parts))))
        self.reject(frozen_binary("R3-DEPTH-65"),"B_LIMIT","arlb/code",0,66)

    def test_compiler_crosscheck_all_source_inputs(self):
        # Independent input/compiled artifact boundary. No verifier imports
        # compiler; this test intentionally checks both sides as separate stages.
        from arl6.g2.compiler import compile_source
        counts=Counter()
        for name in ("source.jsonl","multimodule.jsonl","supplemental-source.jsonl",
                     "supplemental-multimodule.jsonl","migration.jsonl"):
            for row in rows(name):
                x=row["new"] if name=="migration.jsonl" else row
                p=x["project"];src={k:v.encode() for k,v in x.get("sources",{p["entry"]:x.get("source")}).items()}
                want=x["expect"]
                with self.subTest(case=x["id"]):
                    # Original multimodule negative fixtures assert the source
                    # diagnostic code but omit its phase. Keep this construction
                    # based on the oracle, not on a compiler's reported failure.
                    source_rejection=(want.get("phase") in ("input","lex","parse","link","static") or
                        (want.get("phase") is None and want.get("code") in
                         ("S_NAME","S_STYLE","S_TYPE","M_LOCK","M_CYCLE","M_FIELD")))
                    if source_rejection:
                        with self.assertRaises(ArlError) as e: compile_source(p,src)
                        self.assertEqual(e.exception.code,want["code"])
                        counts["static_reject"]+=1
                    else:
                        b=compile_source(p,src);v=verify(b)
                        self.assertTrue(is_verified(v))
                        self.assertEqual(data.canonical(v.project),j(p))
                        counts["serialized_and_verified"]+=1
        self.assertEqual(counts,{"static_reject":75,"serialized_and_verified":138})
        p=read("project.json")
        b=compile_source(p,{p["entry"]:(FIX/"minimal.arl").read_bytes()})
        self.assertEqual(b,raw("minimal.arlb.hex"))

if __name__=="__main__":unittest.main()

