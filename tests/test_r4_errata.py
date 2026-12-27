"""New ARL06-r4 correction vectors only; r3 files remain untouched.

All examples are generic DSL/synthetic local fixture data. Length test
files are ASCII padding and temporary paths, removed by TemporaryDirectory.
"""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from arl6 import data, lexer, pipeline, parser, typecheck
from arl6 import __main__ as g1cli
from arl6.errors import ArlError
from arl6.g2 import cli, compiler, report

ROOT=Path(__file__).resolve().parents[1]
R3=ROOT/"fixtures"/"r3"
CAP=262144
TOTAL=2097152

def obj(name):return json.loads((R3/name).read_bytes())

def fixture_source(declarations="", expression="true"):
    p=obj("project.json");p["fields"]=[]
    s=('arl 0.6; '+declarations+'rule check { when x: '+expression+
       ' result normal reason "ok"; otherwise result abnormal reason "no"; '
       'uncertain result unknown reason "need"; evidence []; }').encode()
    p["modules"][0]["digest"]=data.digest(s)
    return p,{p["entry"]:s}

class R4Errata(unittest.TestCase):
    def error(self,fn,code,phase,path,byte=None):
        with self.assertRaises(ArlError) as caught:fn()
        e=caught.exception
        self.assertEqual((e.code,e.phase,e.path,e.byte),(code,phase,path,byte))
        return e

    def snapshot(self,refs):
        p=obj("project.json");s=obj("snapshot.json")
        template=s["rows"][0]
        s["rows"]=[dict(template,ref=ref) for ref in refs]
        return p,s

    def test_p2_1_snapshot_reference_domain(self):
        for refs in ([],["E0001"],["E9999"],["E0001","E0007","E9999"]):
            with self.subTest(refs=refs): data.validate_snapshot(*self.snapshot(refs))
        for refs,idx in ((["E0000"],0),(["E0002","E0001"],1),(["E0001","E0001"],1)):
            with self.subTest(refs=refs):
                self.error(lambda:data.validate_snapshot(*self.snapshot(refs)),"N_ORDER","snapshot",f"snapshot/rows/{idx}/ref")
        for ref in ("E001","E10000","e0001","E000x","E０００１",123):
            with self.subTest(ref=ref):
                self.error(lambda:data.validate_snapshot(*self.snapshot([ref])),"N_SCHEMA","snapshot","snapshot/rows/0/ref")

    def test_p2_1_composite_priorities(self):
        p,s=self.snapshot(["E0000"])
        s["rows"][0]["observed_at_ms"]="1001"
        self.error(lambda:data.validate_snapshot(p,s),"N_TIME","snapshot","snapshot/rows/0/observed_at_ms")
        s["rows"][0]["ref"]="not_a_ref"
        self.error(lambda:data.validate_snapshot(p,s),"N_SCHEMA","snapshot","snapshot/rows/0/ref")

    def test_p2_1_collection_domains(self):
        for typ,good,bad in [
            ("set<i32>",["0","1"],[["1","0"],["1","1"]]),
            ("map<i32,bool>",[["0",True],["1",False]],[[["1",True],["0",False]],[["1",True],["1",False]]]),
        ]:
            p,s=self.snapshot(["E0001"])
            p["fields"][0].update(type=typ,cap=4)
            s["project"]=data.digest(data.canonical(p))
            s["rows"][0].update(value=good,seen=2,total=2)
            data.validate_snapshot(p,s)
            for value in bad:
                s["rows"][0]["value"]=value
                self.error(lambda:data.validate_snapshot(p,s),"N_VALUE","snapshot","snapshot/rows/0/value/1")

    @staticmethod
    def sizes(lengths):
        # ASCII module order differs from insertion order intentionally.
        return {f"m.a{i:02d}":b" "*n for i,n in reversed(list(enumerate(lengths)))}

    def test_p2_3_api_boundary_and_precedence(self):
        for lengths in ([1],[CAP],[CAP]*8):
            with self.subTest(lengths=lengths):
                src=self.sizes(lengths)
                self.assertEqual(data.snapshot_sources(src),src)
        for lengths,wanted_path in [
            ([0],"source/0"),([CAP+1],"source/0"),
            ([CAP]*8+[1],"source"),
            ([CAP]*8+[CAP+1],"source/8"),
            ([CAP]*8+[1,0],"source"),
            ([0]+[CAP]*9,"source/0"),
        ]:
            for reverse in (False,True):
                with self.subTest(lengths=lengths,reverse=reverse):
                    src=self.sizes(lengths)
                    if reverse:src=dict(reversed(list(src.items())))
                    self.error(lambda:data.snapshot_sources(src),"S_LIMIT","input",wanted_path)
                    self.error(lambda:pipeline.compile_frontend(obj("project.json"),src),"S_LIMIT","input",wanted_path)
                    self.error(lambda:compiler.compile_source(obj("project.json"),src),"S_LIMIT","input",wanted_path)

    def test_p2_3_both_cli_acquisition_paths(self):
        cases=[
            ([CAP]*8,None),([CAP]*8+[1,0],"source"),
            ([CAP]*8+[CAP+1],"source/8"),
            ([0]+[CAP]*9,"source/0"),
        ]
        for lengths,wanted in cases:
            with self.subTest(lengths=lengths),TemporaryDirectory(prefix="arl-r4-length-") as tmp:
                base=Path(tmp);sources={}
                for k,v in self.sizes(lengths).items():
                    fp=base/k;fp.write_bytes(v);sources[k]=str(fp)
                req={"project":str(R3/"project.json"),"sources":sources}
                g1=SimpleNamespace(project=req["project"],source=[k+"="+v for k,v in sources.items()])
                # Positive boundary here concerns only acquisition, not the
                # grammar or project lock of these intentionally padded files.
                if wanted is None:
                    self.assertEqual(sum(map(len,g1cli.read_project(g1)[1].values())),TOTAL)
                    with patch.object(compiler,"compile_source",return_value=b"acquisition only") as c:
                        self.assertEqual(cli._source_compile(req),b"acquisition only")
                        self.assertEqual(sum(map(len,c.call_args.args[1].values())),TOTAL)
                else:
                    self.error(lambda:g1cli.read_project(g1),"S_LIMIT","input",wanted)
                    self.error(lambda:cli._source_compile(req),"S_LIMIT","input",wanted)

    def test_p2_3_public_cli_diagnostics(self):
        with TemporaryDirectory(prefix="arl-r4-cli-") as tmp:
            base=Path(tmp);paths=[]
            # Old G2 frontend had let the empty first source be hidden by
            # cumulative overflow. Actual public CLI paths must agree.
            for key,blob in self.sizes([0]+[CAP]*9).items():
                fp=base/key;fp.write_bytes(blob);paths.extend(["--source",key+"="+str(fp)])
            args=["--project",str(R3/"project.json"),*paths]
            for module,cmd,extra in (("arl6","check",[]),("arl6.g2","compile",["--output",str(base/"output.arlb")])):
                with self.subTest(module=module):
                    result=subprocess.run([sys.executable,"-B","-m",module,cmd,*args,*extra],cwd=ROOT,
                                          env={**os.environ,"PYTHONDONTWRITEBYTECODE":"1"},capture_output=True,timeout=15)
                    self.assertEqual(result.returncode,2,result.stderr.decode(errors="replace"))
                    d=json.loads(result.stdout)["diagnostic"]
                    self.assertEqual((d["code"],d["phase"],d["path"]),("S_LIMIT","input","source/0"))
                    self.assertFalse((base/"output.arlb").exists())

    def test_p2_6_binary_literal_character_classes(self):
        start=b"arl 0.6; "
        for whitespace in ("\t","\r","\n"," "):
            with self.subTest(whitespace=whitespace):
                self.error(lambda:lexer.lex(start+('hex"AA'+whitespace+'00"').encode()),
                           "L_BYTES","lex","source/0",len(start))
        for bad in ('hex"A"','hex"GA"','hex"00'):
            self.error(lambda:lexer.lex(start+bad.encode()),"L_BYTES","lex","source/0",len(start))
        for ch in ("\x00","\x7f","\u200b","\u202e","\ufeff"):
            self.error(lambda:lexer.lex(start+('hex"AA'+ch+'"').encode()),"L_TOKEN","lex","source/0",len(start))
        tokens=lexer.lex(start+b'\t\r\nhex"Aa00"')
        self.assertEqual([t.value for t in tokens if t.kind=="bytes_lit"],["aa00"])
        self.error(lambda:lexer.lex(start+b'hex"AA\t'+chr(0x202e).encode()+b'"'),
                   "L_BYTES","lex","source/0",len(start))
        self.error(lambda:lexer.lex(start+b'hex"AA'+chr(0x202e).encode()+b'\t"'),
                   "L_TOKEN","lex","source/0",len(start))

    def test_p2_7_ambiguous_nodes(self):
        for a,b in (("true","true"),("same()","true"),("true","same()"),("same()","same()")):
            for third in ("","fn another()->bool{return same();}"):
                with self.subTest(a=a,b=b,third=third):
                    p,src=fixture_source("fn same()->bool{return "+a+";}fn same()->bool{return "+b+";}"+third,"same()")
                    offset=next(iter(src.values())).rindex(b"fn same")+3
                    for f in (pipeline.compile_frontend,compiler.compile_source):
                        self.error(lambda:f(p,src),"S_NAME","static","source/0",offset)

    def test_p2_7_independent_cycle(self):
        p,src=fixture_source("fn same()->bool{return same();}fn same()->bool{return true;}"+
                             "fn loop_a()->bool{return loop_b();}fn loop_b()->bool{return loop_a();}")
        offset=next(iter(src.values())).index(b"fn loop_a")
        self.error(lambda:pipeline.compile_frontend(p,src),"M_CYCLE","link","source/0",offset)
        p,src=fixture_source("fn unique()->bool{return unique();}")
        offset=next(iter(src.values())).index(b"fn unique")
        self.error(lambda:pipeline.compile_frontend(p,src),"M_CYCLE","link","source/0",offset)
        pipeline.compile_frontend(*fixture_source("fn unique()->bool{return true;}","unique()"))

    def test_p2_7_same_name_different_modules(self):
        local=('arl 0.6; import lib.tools as t; fn probe()->bool{return true;} '
              'rule check { when x: probe() and t.probe() result normal reason "ok"; '
              'otherwise result abnormal reason "no"; uncertain result unknown reason "need"; evidence []; }')
        remote='arl 0.6; export fn probe()->bool{return true;}'
        p={"entry":"app.main","modules":[
           {"path":"app.main","style":"snake_case","imports":[{"path":"lib.tools","alias":"t"}]},
           {"path":"lib.tools","style":"snake_case","imports":[]}],
           "rules":[{"id":"check","version":"1"}],"fields":[]}
        typecheck.check(p,{"app.main":parser.parse(local.encode()),"lib.tools":parser.parse(remote.encode(),module=1)})

    @staticmethod
    def cross_module_project(exports,*,caller_first=True,cycle=False,expression="t.probe()"):
        caller,callee=("aa.main","zz.tools") if caller_first else ("zz.main","aa.tools")
        imports=[{"path":callee,"alias":"t"}]
        extra="fn loop_a()->bool{return loop_a();} " if cycle else ""
        local=('arl 0.6; import '+callee+' as t; '+extra+
               'rule check { when x: '+expression+' result normal reason "ok"; '
               'otherwise result abnormal reason "no"; uncertain result unknown reason "need"; evidence []; }').encode()
        remote=('arl 0.6; '+''.join(('export ' if flag else '')+'fn probe()->bool{return true;} ' for flag in exports)).encode()
        sources={caller:local,callee:remote}
        p=obj("project.json");p.update(entry=caller,fields=[])
        p["modules"]=[
            {"path":k,"version":"1","style":"snake_case","imports":imports if k==caller else [],
             "digest":data.digest(sources[k])} for k in sorted(sources)]
        return p,sources,caller,callee

    def test_p2_7_cross_module_duplicate_export_order(self):
        for caller_first in (True,False):
            for exports in ((True,False),(False,True),(True,True),(False,False)):
                with self.subTest(caller_first=caller_first,exports=exports):
                    p,src,caller,callee=self.cross_module_project(exports,caller_first=caller_first)
                    module=sorted(src).index(callee);offset=src[callee].rindex(b"fn probe")+3
                    for f in (pipeline.compile_frontend,compiler.compile_source):
                        self.error(lambda:f(p,src),"S_NAME","static",f"source/{module}",offset)
                    # Inspect the generic static AST after rejection: neither
                    # declaration can supply a binding to the ambiguous call.
                    mods={k:parser.parse(src[k],module=i) for i,k in enumerate(sorted(src))}
                    checker=typecheck._C(p,mods);checker.index()
                    self.error(checker.bind,"S_NAME","static",f"source/{module}",offset)
                    expr=checker.mods[caller]["rules"][0]["branches"][0]["test"]
                    self.assertNotIn("target",expr);self.assertNotIn("builtin",expr)

    def test_p2_7_cross_module_independent_link_cycle(self):
        for caller_first in (True,False):
            for exports in ((True,False),(False,True)):
                with self.subTest(caller_first=caller_first,exports=exports):
                    p,src,caller,callee=self.cross_module_project(exports,caller_first=caller_first,cycle=True)
                    where=f"source/{sorted(src).index(caller)}";offset=src[caller].index(b"fn loop_a")
                    for f in (pipeline.compile_frontend,compiler.compile_source):
                        self.error(lambda:f(p,src),"M_CYCLE","link",where,offset)

    def test_p2_7_cross_module_unique_visibility_and_other_errors(self):
        for caller_first in (True,False):
            with self.subTest(caller_first=caller_first):
                p,src,caller,callee=self.cross_module_project((True,),caller_first=caller_first)
                checked=pipeline.compile_frontend(p,src)
                self.assertEqual(checked["rules"]["check"]["branches"][0]["test"]["target"],(callee,"probe"))
                self.assertTrue(compiler.compile_source(p,src))
                p,src,caller,callee=self.cross_module_project((False,),caller_first=caller_first)
                where=f"source/{sorted(src).index(caller)}";offset=src[caller].index(b"t.probe")+2
                for f in (pipeline.compile_frontend,compiler.compile_source):
                    self.error(lambda:f(p,src),"S_NAME","static",where,offset)
        # An independent earlier malformed argument remains a binding error;
        # deferring the parent ambiguous call must not skip its children.
        p,src,caller,callee=self.cross_module_project((False,True),expression="t.probe(missing_arg)")
        offset=src[caller].index(b"missing_arg")
        self.error(lambda:pipeline.compile_frontend(p,src),"S_NAME","static","source/0",offset)

    def reason_report(self,reason):
        r=obj("report.expected.json");r["rules"][0]["reason"]=reason
        return r

    def test_p1_1a_strict_reason_scalar_bounds(self):
        for value in ("x","é"*256,"🫧"*256,"多","a\u00a0","\u3000a","a|<b>"):
            with self.subTest(value=value[:5]):
                r=self.reason_report(value)
                self.assertEqual(report.validate_report(r)["rules"][0]["reason"],value)
        for value in ("","x"*257,"🫧"*257,"\u3000\u00a0","\t","x\n","x\ud800","a\x1f","a\x7f","a\x9f",
                      "a\u061c","a\u200b","a\u200f","a\u2028","a\u202e","a\u2066","a\u2069","a\ufeff"):
            with self.subTest(value=repr(value)[:50]),self.assertRaises(report.ReportRejected):
                report.validate_report(self.reason_report(value))

    def test_p1_1a_preview_is_not_qualification(self):
        r=self.reason_report("`|<script> https://invalid.example/\n```")
        original=deepcopy(r)
        with self.assertRaises(report.ReportRejected):report.validate_report(r)
        view=report.render_markdown(r)
        self.assertEqual(r,original)
        self.assertIn("NON-TRUSTED DIAGNOSTIC PREVIEW",view)
        self.assertIn("报告未通过语义验证",view)
        self.assertIn("reported scope: full",view)
        self.assertNotIn("<script>",view)
        self.assertEqual(view.count("```"),2)
        with self.assertRaises(report.ReportRejected):report.bytes_report(r)
        with self.assertRaises(report.ReportRejected):report.report_id(r)
        invalid_other=deepcopy(r);invalid_other["scope"]="sample"
        with self.assertRaises(report.ReportRejected):report.render_markdown(invalid_other)
        valid=report.render_markdown(self.reason_report("valid"))
        self.assertIn("本体校验通过，来源未核实；未重算完整 M4",valid)
        self.assertNotIn("NON-TRUSTED DIAGNOSTIC PREVIEW",valid)

if __name__=="__main__":unittest.main()

