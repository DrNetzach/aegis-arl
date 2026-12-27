"""Synthetic B1/B2 compiler tests. No VM, authorization or observation inputs."""
from dataclasses import FrozenInstanceError, replace
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import unittest
from unittest.mock import patch

from arl6 import data, pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler, ir
from scripts.g2_compiler_evidence import all_source, measure

ROOT = Path(__file__).resolve().parents[1]
R3 = ROOT / "fixtures" / "r3"


def source(expr="true", declarations="", *, prefix=""):
    p = json.loads((R3 / "project.json").read_bytes())
    p["fields"] = []
    s = (prefix + "arl 0.6;" + declarations +
         'rule check { when x: ' + expr + ' result normal reason "好";'
         ' otherwise result abnormal reason "b"; uncertain result unknown reason "c";'
         ' evidence []; }').encode()
    p["modules"][0]["digest"] = data.digest(s)
    return p, {p["entry"]: s}


def lower(*args, **kwargs):
    return compiler.lower_checked(pipeline.compile_frontend(*source(*args, **kwargs)))


def unpack(raw):
    magic, total, *sizes = struct.unpack_from("<8s6I", raw)
    if magic != b"ARLB\x01\x00\x06\x01" or total != len(raw) or total != 32 + sum(sizes):
        raise ValueError("header")
    start, tables = 32, []
    for size in sizes[:-1]:
        tables.append(data.load_json(raw[start:start + size]))
        start += size
    return (*tables, raw[start:])


class CompilerTests(unittest.TestCase):
    def test_frozen_corpus(self):
        evidence = measure()
        self.assertEqual(evidence["source_counts"],
                         {"compiled": 138, "lex": 10, "parse": 5, "link": 4, "static": 56})
        self.assertEqual(evidence["anchors"]["T1a"]["bytes"], 1083)
        self.assertEqual(evidence["anchors"]["EX02"]["bytes"], 1199)
        self.assertEqual(len(evidence["synthetic_coverage"]["opcodes"]), 29)
        self.assertEqual(len(evidence["synthetic_coverage"]["builtins"]), 18)

    def test_no_execution_or_permission_path_and_sealed_input(self):
        p, src = source("false and true")
        with patch.object(pipeline, "authorize_frontend", side_effect=AssertionError), \
                patch.object(data, "validate_snapshot", side_effect=AssertionError):
            checked = pipeline.compile_frontend(p, src)
            raw = compiler.compile_source(p, src)
            src.clear()
            p.clear()
            self.assertEqual(compiler.compile_checked(checked), raw)
            for obj in (dict(checked), checked._tree, replace(checked), None):
                with self.assertRaises(ArlError) as cm:
                    compiler.compile_checked(obj)
                self.assertEqual(cm.exception.code, "P_DENIED")
            with self.assertRaises(FrozenInstanceError):
                compiler.lower_checked(checked).rules = ()
            with self.assertRaises(TypeError):
                compiler.compile_source({}, {}, object())

    def test_literal_types_and_preserved_operations(self):
        f = """fn f()->bool {
            let a:i32=-2147483648; let b:i64=-9223372036854775808;
            let c:fixed<2> = -0.01; let d=--1; let e=-(1); let g=1+2;
            let h:verdict=unknown; let k:bool=unknown; let v=hex"Ab";
            let w:i32=1; let y=1.20; let z=1.2;
            return (true);
        }"""
        meta, pool, funcs, rules, code = unpack(compiler.compile_source(*source("f()", f)))
        self.assertEqual([(meta["types"][c["type"]], c["value"]) for c in pool], [
            ("i32", "-2147483648"), ("i64", "-9223372036854775808"),
            ("fixed<2>", "-1"), ("i64", "-1"), ("i64", "1"), ("i64", "2"),
            ("verdict", "unknown"), ("bool", None), ("bytes", "ab"), ("i32", "1"),
            ("fixed<2>", "120"), ("fixed<1>", "12"), ("bool", True)])
        self.assertEqual(code[:39], bytes.fromhex(
            "010000030000 010100030100 010200030200 01030010030300"
            "01040010030400 01040001050011"))
        self.assertEqual(code[-8:], bytes.fromhex("010c0033 32000033"))
        self.assertEqual(funcs[0]["maxStack"], 2)
        self.assertEqual(funcs[1]["offset"], funcs[0]["size"])
        self.assertEqual(rules[0]["branches"][0]["test"], 1)

    def test_control_targets_and_static_peaks(self):
        raw = compiler.compile_source(*source("true or false and not false"))
        _, _, fs, _, code = unpack(raw)
        self.assertEqual(code, bytes.fromhex(
            "010000 2216000000 010100 2115000000 010100 20 23 23 33"))
        self.assertEqual(fs[0]["maxStack"], 3)
        f = """fn f(xs:list<int>)->bool {
            for i in xs limit 2 sample first { for j in xs limit 1 {} }
            return true;}"""
        raw = compiler.compile_source(*source("f(list[])", f))
        meta, _, fs, _, code = unpack(raw)
        self.assertEqual(meta["types"], ["bool", "i64", "list<i64>"])
        self.assertEqual(code, bytes.fromhex(
            "020000 40010002000124000000 020000 4002000100001f000000"
            "4110000000 4103000000 01000033 3002000000 32000033"))
        self.assertEqual([s["mode"] for s in fs[0]["locals"]], ["param", "iter", "iter"])
        self.assertEqual([f["maxStack"] for f in fs], [1, 1])

    def test_builtins_costs_and_condition_metadata(self):
        checked = pipeline.compile_frontend(*all_source())
        program = compiler.lower_checked(checked)
        self.assertEqual([f.name for f in program.functions],
                         ["use", "z", "check.applies", "check.yes"])
        ops = [o for f in program.functions for o in ir.instructions(f.body)]
        calls = [o for o in ops if o.opcode == "BUILTIN"]
        ids = [*range(1, 12), *range(16, 20), *range(32, 35)]
        params = {6: (0, 255), 8: (1, 0), 9: (2, 1), 10: (3, 4)}
        self.assertEqual([o.immediates for o in calls],
                         [(i, *params.get(i, (255, 255))) for i in ids])
        self.assertEqual([len(o.in_types) for o in calls], [1]*8+[2]*3+[1]*3+[2]*4)
        self.assertEqual([o.cost_class[1] for o in calls],
                         ["32+P" if i in (17, 18, 19) else "0" for i in ids])
        costs = {o.opcode: o.cost_class[0] for o in ops}
        self.assertEqual(costs, {k: v for keys, v in [
            ("CONST LOAD INIT STORE DROP NEG ADD SUB LT LE GT GE NOT AND_SC OR_SC MERGE RET", "1"),
            ("READ MISS MUL NEXT", "2"), ("DIV REM FOR", "3"), ("EQ NE", "1+p"),
            ("MAKE", "2+p+k"), ("BUILTIN", "3+p+q"), ("CALL", "2+argc")]
            for k in keys.split()})
        meta, constants, funcs, rules, code = unpack(compiler.compile_checked(checked))
        self.assertEqual(code[-9:], bytes.fromhex("0700002033 06000033"))
        self.assertEqual(rules[0]["guard"], 2)
        self.assertEqual(rules[0]["fields"], [0])
        self.assertFalse(any(c["value"] in ("exact", "zero", "half_even") for c in constants))
        self.assertEqual(set(meta), {"project", "types"})
        self.assertEqual(set(funcs[0]), set("module name kind export params locals result maxStack offset size".split()))

    def test_debug_round_trip_and_tampering(self):
        p, src = source("true or false", prefix="// 字\r\n")
        checked = pipeline.compile_frontend(p, src)
        build = compiler.compile_with_debug(checked)
        self.assertIsNone(build.warning)
        self.assertEqual(build.artifact, compiler.compile_checked(checked))
        dbg = data.load_json(build.debug)
        self.assertEqual(dbg["schema"], "arl.debug/1")
        self.assertEqual(dbg["artifact"], data.digest(build.artifact))
        origins, warning = compiler.check_debug(checked, build.artifact, build.debug)
        self.assertIsNone(warning)
        self.assertEqual([o.pc for o in origins], [0, 3, 8, 11, 12])
        self.assertEqual(src[p["entry"]][origins[0].start:origins[0].end], b"true")
        dbg["origins"][0]["start"] += 1
        for bad in (None, build.debug + b" ", data.canonical(dbg), b"{", b"x" * (8*data.MIB+1)):
            mapped, warning = compiler.check_debug(checked, build.artifact, bad)
            self.assertEqual(mapped, ())
            self.assertTrue(warning)
        other = pipeline.compile_frontend(*source("true or false"))
        self.assertEqual(compiler.check_debug(other, build.artifact, build.debug)[0], ())
        self.assertEqual(compiler.check_debug(checked, build.artifact[:-1], build.debug)[0], ())
        self.assertEqual(compiler.compile_checked(checked), build.artifact)

    def test_invalid_ir_fails_before_serialization(self):
        prog = lower("true and false")
        f = prog.functions[0]
        left, logic, ret = f.body
        rhs, = logic.right
        for bad in (
            replace(prog, types=prog.types + ("i64",)),
            replace(prog, constants=prog.constants[::-1] + prog.constants),
            replace(prog, constants=(ir.Constant("bool", 0), prog.constants[1])),
            replace(prog, rules=(replace(prog.rules[0], fields=(0,)),)),
            replace(prog, functions=(replace(f, max_stack=1),)),
            replace(prog, functions=(replace(f, result="i64"),)),
        ):
            with self.assertRaises(ir.IRViolation):
                ir.check_ir(bad)
        for bad in (
            replace(logic, opener=replace(logic.opener, immediates=(0,))),
            replace(logic, right=()),
            replace(logic, right=(replace(rhs, in_types=("bool",), opcode="NOT", immediates=()),)),
            replace(logic, right=(replace(rhs, out_types=("i64",)),)),
            replace(logic, merge=replace(logic.merge, origin=ret.origin)),
            logic.opener,
        ):
            with self.assertRaises(ir.IRViolation):
                ir.check_ir(replace(prog, functions=(replace(f, body=(left,bad,ret)),)))
        checked = pipeline.compile_frontend(*source())
        with patch.object(ir, "check_ir", side_effect=ir.IRViolation("stop")), \
                patch.object(compiler, "_encode", side_effect=AssertionError):
            with self.assertRaises(ir.IRViolation):
                compiler.compile_checked(checked)

    def test_loop_slot_escape_and_call_cycle(self):
        f = """fn f(xs:list<int>, y:int)->int {
            for i in xs limit 2 { let v=i; }
            for i in xs limit 2 { let v=i; }
            return y;}"""
        prog = lower("f(list[0],1)==1", f)
        fn, test = prog.functions
        self.assertEqual([s.mode for s in fn.locals], ["param","param","iter","let","iter","let"])
        for slot in (2, 3, 4, 5):
            load = replace(fn.body[-2], immediates=(slot,))
            with self.assertRaises(ir.IRViolation):
                ir.check_ir(replace(prog, functions=(replace(fn, body=fn.body[:-2]+(load,fn.body[-1])),test)))
        prog = lower("g()", "fn f()->bool{return g();} fn g()->bool{return true;}")
        f, g, test = prog.functions
        call = replace(f.body[0], immediates=(0,))
        with self.assertRaisesRegex(ir.IRViolation, "DAG"):
            ir.check_ir(replace(prog, functions=(replace(f, body=(call,f.body[1])), g, test)))

    def test_function_size_9361_and_9362(self):
        def inputs(n):
            return source("true", "fn g(n:int)->int{return n;} fn f()->bool{"
                          + "g(1);"*n + "return true;}")
        _, _, fs, _, code = unpack(compiler.compile_source(*inputs(9361)))
        self.assertEqual(fs[0]["size"], 65531)
        self.assertEqual(code[:65527], bytes.fromhex("01000032010005")*9361)
        p, src = inputs(9362)
        with self.assertRaises(ArlError) as cm:
            compiler.compile_source(p, src)
        self.assertEqual(cm.exception.to_dict(), dict(phase="static", code="S_LIMIT",
                         path="source/0", byte=src[p["entry"]].index(b"fn f"), function=None, pc=None))

    def test_map_stack_depth_and_signed_errors(self):
        def inputs(n):
            pairs = ",".join(f"{i}:true" for i in range(n))
            return source("true", "fn f()->bool{let x=map["+pairs+"];return true;}")
        _, _, funcs, _, _ = unpack(compiler.compile_source(*inputs(128)))
        self.assertEqual(funcs[0]["maxStack"], 256)
        for args, code in ((inputs(129), "S_LIMIT"), (source("-0==1"), "S_RANGE"),
                           (source("false and 1/0==0"), "E_ZERO"),
                           (source("not "*64+"true"), "S_LIMIT")):
            with self.assertRaises(ArlError) as cm:
                compiler.compile_source(*args)
            self.assertEqual(cm.exception.code, code)
        self.assertEqual(len(lower("not "*63+"true").origins), 65)
        self.assertEqual(len(lower("("*63+"true"+")"*63).origins), 2)

    def test_guard_charges_and_stop(self):
        from time import monotonic_ns
        from arl6.g2.supervisor import Guard
        p, src = all_source()
        checked = pipeline.compile_frontend(p, src)
        reference = compiler.compile_checked(checked)
        deadline = monotonic_ns() + 30_000_000_000
        for fn, args in ((compiler.compile_checked, (checked,)), (compiler.compile_source, (p, src))):
            guard = Guard(1000000, deadline)
            self.assertEqual(fn(*args, guard=guard), reference)
            charged = 1000000 - guard.remaining
            self.assertGreater(charged, len(data.canonical(p)) + len(src[p["entry"]])
                               + len(reference) + 3*checked["encoding"]["instructions"])
            self.assertEqual(fn(*args, guard=Guard(charged, deadline)), reference)
            for limit, until, error in ((charged-1, deadline, "I_HOST"),
                                        (1, deadline, "I_HOST"), (1000000, 0, "I_TIME")):
                with self.assertRaises(ArlError) as cm:
                    fn(*args, guard=Guard(limit, until))
                self.assertEqual(cm.exception.code, error)

    def test_hash_seed_stability(self):
        cmd = [sys.executable, "-B", "-c",
               "from scripts.g2_compiler_evidence import coverage;print(coverage()['artifact'])"]
        digests = [subprocess.check_output(cmd, cwd=ROOT,
                   env=dict(os.environ, PYTHONHASHSEED=seed)) for seed in ("1", "321")]
        self.assertEqual(*digests)


if __name__ == "__main__":
    unittest.main()
