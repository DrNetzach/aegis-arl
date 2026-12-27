"""Independent G1-13 tests from explicit mathematical/semantic expectations.

These are reference semantics tests, never a bytecode, budget or signature test.
Run with: python -B -m unittest discover -s tests -p test_reference_values.py -v
"""
import itertools
import unittest

from arl6.errors import ArlError
from arl6.values import (Value, binary, builtin, decode_value, encode_value, known,
                         literal, make, payload, truth, unary, unknown)
from arl6.reference import run


def B(v):
    return unknown("bool") if v=="U" else known("bool", v=="T")


class ValueTests(unittest.TestCase):
    def check_error(self,code,f,*args,**kwargs):
        with self.assertRaises(ArlError) as ctx:
            f(*args,**kwargs)
        self.assertEqual(ctx.exception.code,code)

    def test_all_k3_rows(self):
        pairs=list(itertools.product("TFU",repeat=2))
        expected={"and":"TFUFFFUFU","or":"TTT TFU TUU".replace(" ","")}
        for op,expected_values in expected.items():
            for (l,r),want in zip(pairs,expected_values,strict=True):
                self.assertEqual(truth(binary(op,B(l),B(r))),want,(op,l,r))
        self.assertEqual([truth(unary("not",B(v))) for v in "TFU"],list("FTU"))

    def test_verdict_unknown_not_bool_u(self):
        v=known("verdict","unknown")
        self.assertTrue(v.is_known)
        self.assertEqual(truth(binary("==",v,v)),"T")
        self.assertEqual(truth(binary("==",v,unknown("verdict"))),"U")
        self.assertEqual(payload(v),1)
        self.assertEqual(payload(unknown("verdict")),0)

    def test_integer_truncation_and_remainder_sign(self):
        for a,b,q,r in ((-7,3,-2,-1),(7,-3,-2,1),(-7,-3,2,-1),(7,3,2,1)):
            self.assertEqual(binary("/",known("i64",a),known("i64",b)).data,q)
            self.assertEqual(binary("%",known("i64",a),known("i64",b)).data,r)

    def test_integer_extremes(self):
        mn=known("i64",-(1<<63)); mx=known("i64",(1<<63)-1)
        for op in ("/","%"):
            self.check_error("E_OVERFLOW",binary,op,mn,known("i64",-1))
        self.check_error("E_OVERFLOW",unary,"-",mn)
        self.check_error("E_OVERFLOW",binary,"+",mx,known("i64",1))
        self.check_error("E_OVERFLOW",binary,"*",known("u64",(1<<64)-1),known("u64",2))
        self.check_error("E_OVERFLOW",binary,"-",known("u32",0),known("u32",1))
        self.assertEqual(builtin("std.math.to_u64",[known("i64",(1<<63)-1)]).data,(1<<63)-1)
        self.check_error("E_CAST",builtin,"std.math.to_i64",[known("u64",(1<<64)-1)])

    def test_parse_int(self):
        for s,code in (("-0","E_PARSE"),("+1","E_PARSE"),("01","E_PARSE"),
                       (" 1","E_PARSE"),("9"*4096,"E_CAST")):
            self.check_error(code,builtin,"std.math.parse_int",[known("string",s)])
        self.assertEqual(builtin("std.math.parse_int",[known("string","-9223372036854775808")]).data,-(1<<63))

    def test_fixed_sign_and_scale_rounding(self):
        wants={"zero":(2,-2),"floor":(2,-3),"ceil":(3,-2),"half_even":(2,-2)}
        for mode,(pos,neg) in wants.items():
            self.assertEqual(builtin("std.math.rescale",[known("fixed<1>",25)],t=0,m=mode).data,pos)
            self.assertEqual(builtin("std.math.rescale",[known("fixed<1>",-25)],t=0,m=mode).data,neg)
        for n,want in ((35,4),(-35,-4),(24,2),(-26,-3)):
            self.assertEqual(builtin("std.math.rescale",[known("fixed<1>",n)],t=0,m="half_even").data,want)
        self.check_error("E_INEXACT",builtin,"std.math.rescale",[known("fixed<1>",1)],t=0,m="exact")
        self.assertEqual(builtin("std.math.mul",[known("fixed<2>",125),known("fixed<1>",-20)],t=2,m="exact"),known("fixed<2>",-250))
        self.assertEqual(builtin("std.math.div",[known("fixed<0>",-1),known("fixed<0>",3)],t=5,m="floor"),known("fixed<5>",-33334))
        self.assertEqual(builtin("std.math.compare",[known("fixed<1>",12),known("fixed<2>",120)]).data,0)
        self.assertEqual(builtin("std.math.fixed_of",[known("i64",125)],t=2).data,125)

    def test_fixed_full_range_intermediate(self):
        big=known("fixed<9>",(1<<63)-1)
        self.assertEqual(builtin("std.math.div",[big,big],t=9,m="exact").data,10**9)
        self.check_error("E_OVERFLOW",builtin,"std.math.mul",[big,big],t=9,m="zero")
        self.check_error("E_ZERO",builtin,"std.math.div",[unknown("fixed<0>"),known("fixed<0>",0)],t=0,m="exact")

    def test_domain_priority_with_unknown(self):
        self.check_error("E_ZERO",binary,"/",unknown("i64"),known("i64",0))
        self.assertTrue(binary("/",known("i64",7),unknown("i64")).is_unknown)
        for n in (-1,4096):
            self.check_error("E_INDEX",builtin,"std.collections.at",[unknown("list<i64>"),known("i64",n)])
        self.check_error("E_INDEX",builtin,"std.collections.at",[make("list<i64>",[]),unknown("i64")])
        self.check_error("E_KEY",builtin,"std.collections.get",[make("map<i32,i32>",[]),unknown("i32")])
        self.assertTrue(builtin("std.collections.at",[unknown("list<i64>"),known("i64",4095)]).is_unknown)
        self.assertTrue(builtin("std.collections.contains",[make("list<i32>",[]),unknown("i32")]).is_unknown)

    def test_collection_order_duplicates_and_unknown(self):
        vals=[known("i32",n) for n in (3,1,2)]
        self.assertEqual(encode_value(make("set<i32>",vals)),["1","2","3"])
        self.assertEqual(encode_value(make("list<i32>",[vals[0],vals[0]])),["3","3"])
        self.check_error("E_DUP",make,"set<i32>",[unknown("i32"),vals[0],vals[0]])
        self.check_error("E_DUP",make,"map<i32,i32>",[(vals[0],unknown("i32")),(vals[0],vals[1])])
        self.assertTrue(make("set<i32>",[unknown("i32"),vals[0]]).is_unknown)
        self.assertTrue(make("map<i32,i32>",[(vals[0],unknown("i32"))]).is_unknown)
        self.assertEqual(encode_value(make("set<verdict>",[known("verdict",v) for v in ("unknown","normal","abnormal")])),["normal","abnormal","unknown"])

    def test_map_get_order_payload(self):
        d=make("map<string,i64>",[(known("string","z"),known("i64",1)),(known("string","a"),known("i64",2))])
        self.assertEqual(encode_value(d),[["a","2"],["z","1"]])
        self.assertEqual(payload(d),2*(1+8+32))
        self.assertEqual(builtin("std.collections.get",[d,known("string","z")]).data,1)
        self.check_error("E_KEY",builtin,"std.collections.get",[d,known("string","b")])

    def test_text_and_bytes_boundary(self):
        s=known("string","😀"*2048)
        self.assertEqual(payload(s),8192)
        self.assertEqual(builtin("std.text.length",[s]).data,2048)
        b=builtin("std.text.encode",[s])
        self.assertEqual(builtin("std.text.decode",[b]),s)
        self.check_error("E_SIZE",known,"string","😀"*2049)
        self.check_error("E_SIZE",builtin,"std.text.concat",[known("string","a"*4096),known("string","b")])
        self.check_error("E_TEXT",builtin,"std.text.decode",[known("bytes",b"\xff")])
        self.check_error("E_TEXT",builtin,"std.text.decode",[known("bytes",b"\x00")])

    def test_snapshot_canonical_values(self):
        pairs=[("i32","-2147483648"),("u64","18446744073709551615"),("fixed<9>","1"),
               ("bool",False),("bytes","00ab"),("list<string>",["x","x"]),
               ("map<i32,bool>",[["-1",True],["2",False]])]
        for t,r in pairs:
            self.assertEqual(encode_value(decode_value(t,r)),r)
        for t,r in [("i64","-0"),("i32",1),("u32","-1"),("bool","true"),("bytes","AB"),
                    ("set<i32>",["2","1"]),("set<i32>",["1","1"]),("map<i32,bool>",[["1",True],["1",False]])]:
            self.check_error("N_VALUE",decode_value,t,r)


def F(t,v,reason="known"):
    return dict(type=t,value=v,reason=reason)


def setup(source, rules, fields=None, imports=()):
    """Build an independent explicitly authorized synthetic source specimen."""
    from arl6 import data,pipeline
    src=source.encode("utf-8")
    items=[];rows=[]
    for i,(name,item) in enumerate(sorted((fields or {}).items()),1):
        t=item["type"]; root=data.type_parts(t)[0]
        cap=8192 if root=="bytes" else 4096 if root in ("string","list","set","map") else None
        items.append(dict(key=name,type=t,sources=["fixture.alpha"],scope="fixture.check",max_age_ms="10",cap=cap))
        reason=item["reason"];v=item["value"]
        if reason=="missing": continue
        state={"known":"observed","unavailable":"unsupported"}.get(reason,reason)
        n=len(v) if state=="observed" and root in ("list","set","map") else 1 if state=="observed" else 0
        rows.append(dict(ref=f"E{i:04}",key=name,source="fixture.alpha",observed_at_ms="1000",state=state,
                         value=v if state=="observed" else None,seen=n,total=n if state=="observed" else None))
    p=dict(schema="arl.project/2",language="0.6",semantics="arl/0.6-r3",isa=1,cost=1,library="arl.lib/1",
           lib_digest=data.digest(data.canonical(data.LIB_IDS)),entry="lab.main",style="snake_case",
           modules=[dict(path="lab.main",version="1",digest=data.digest(src),style="snake_case",
                         imports=[dict(path=path,alias=alias) for path,alias in sorted(imports,key=lambda x:x[1])])],
           rules=[dict(id=r,version="1") for r in sorted(rules)],fields=items,adapter="1",database=None,
           budget=dict(work="1000000",memory="1048576",wall_ms="30000"))
    snap=dict(schema="arl.snapshot/2",project=data.digest(data.canonical(p)),start_ms="999",end_ms="1000",
              as_of_ms="1010",rows=rows)
    policy=dict(mode="test",decision_ms="1010",grants=[list(g) for g in sorted(data.requested_grants(p))],
                limits=dict(p["budget"]))
    return pipeline.prepare(p,{"lab.main":src},policy).bind_snapshot(snap)


def rule(name,clauses,refs=(),guard=None):
    body=(f"applies {guard}; " if guard is not None else "")+clauses
    return ("rule "+name+" { "+body+' otherwise result abnormal reason "no"; '+
            ' uncertain result unknown reason "uncertain"; evidence ['+
            ",".join("env."+n for n in refs)+"]; }")


def branch(label,expr,verdict="normal"):
    return f'when {label}: {expr} result {verdict} reason "{label}";'


class ReferenceTests(unittest.TestCase):
    def test_short_circuit_keeps_static_refs(self):
        r=rule("sample_rule",branch("yes","true or env.flag"),["flag"])
        out=run(setup("arl 0.6; "+r,["sample_rule"],{"flag":F("bool",None,"missing")}))
        self.assertEqual((out["status"],out["overall"]),("completed","normal"))
        self.assertEqual(out["rules"][0]["refs"],["flag"])
        self.assertEqual(out["rules"][0]["reads"],[])
        self.assertEqual(out["evidence"][0]["reason"],"missing")

    def test_exact_missing_not_other_unavailability(self):
        r=rule("sample_rule",branch("yes","meta.missing(env.flag)"),["flag"])
        source="arl 0.6; import rule.meta; "+r
        for state,want in (("missing","normal"),("known","abnormal"),("unavailable","unknown"),("stale","unknown"),("conflict","unknown")):
            o=run(setup(source,["sample_rule"],{"flag":F("bool",True if state=="known" else None,state)},[("rule.meta","meta")]))
            self.assertEqual(o["overall"],want)
            self.assertEqual(o["rules"][0]["reads"],["flag"])

    def test_all_conditions_evaluated_before_conflict(self):
        r=rule("r",branch("z","unknown")+branch("b","true")+branch("a","true"))
        out=run(setup("arl 0.6; "+r,["r"]))
        self.assertEqual(out["diagnostic"]["code"],"E_CONFLICT")
        self.assertEqual(out["rules"][0]["tests"],[{"label":"a","truth":"T"},{"label":"b","truth":"T"},{"label":"z","truth":"U"}])

    def test_later_rule_fault_preserves_prefix(self):
        a=rule("a",branch("ok","true","abnormal"))
        b=rule("b",branch("z","1 / env.n == 1"),["n"])
        out=run(setup("arl 0.6; "+b+a,["b","a"],{"n":F("i64","0")}))
        self.assertEqual(out["overall"],"unknown")
        self.assertEqual(out["diagnostic"]["code"],"E_ZERO")
        self.assertEqual([(r["id"],r["verdict"]) for r in out["rules"]],[("a","abnormal"),("b","unknown")])

    def test_skipped_or_undetermined_guards(self):
        a=rule("a",branch("ok","env.flag"),["flag"],"false")
        b=rule("b",branch("ok","env.flag"),["flag"],"unknown")
        o=run(setup("arl 0.6; "+a+b,["a","b"],{"flag":F("bool",True)}))
        self.assertEqual([(r["status"],r["verdict"],r["tests"],r["reads"]) for r in o["rules"]],
                         [("skipped",None,[],[]),("completed","unknown",[],[])])
        single=run(setup("arl 0.6; "+a,["a"],{"flag":F("bool",True)}))
        self.assertEqual(single["reason"],"no_applicable_rules")

    def test_partial_prevents_all_execution(self):
        r=rule("r",branch("ok","text.length(env.flag)==0"),["flag"])
        out=run(setup("arl 0.6; import std.text; "+r,["r"],{"flag":F("list<i64>",None,"partial")},[("std.text","text")]))
        self.assertEqual((out["status"],out["diagnostic"]["code"],out["rules"]),("incomplete","I_PARTIAL",[]))

    def test_loop_sample_full_and_unknown(self):
        r=rule("r",branch("ok","f(env.items)"),["items"])
        for sample,raw,reason,expected in [
            (True,["1","2","3"],"known",("completed",None,"sample",3,2,2)),
            (False,["1","2","3"],"known",("incomplete","I_LIMIT","none",3,3,0)),
            (False,None,"missing",("incomplete","I_SOURCE","none",None,0,0)),
            (True,[],"known",("completed",None,"sample",0,0,0))]:
            fn="fn f(v:list<i64>)->bool { for i in v limit 2"+(" sample first" if sample else "")+" {} return true; } "
            o=run(setup("arl 0.6; "+fn+r,["r"],{"items":F("list<i64>",raw,reason)}))
            c=o["rules"][0]["coverage"][0]
            self.assertEqual((o["status"],(o["diagnostic"] or {}).get("code"),o["scope"],c["total"],c["selected"],c["done"]),expected)

    def test_loop_body_fault_counts_only_completed_iterations(self):
        r=rule("r",branch("ok","f(env.items)"),["items"])
        fn="fn f(v:list<i64>)->bool { var acc:i64=0; for i in v limit 4 { acc=1/i; } return true; } "
        o=run(setup("arl 0.6; "+fn+r,["r"],{"items":F("list<i64>",["2","1","0","4"])}))
        c=o["rules"][0]["coverage"][0]
        self.assertEqual((o["status"],o["diagnostic"]["code"],c["total"],c["selected"],c["done"]),
                         ("error","E_ZERO",4,4,2))

    def test_function_receives_unknown_and_still_runs_body(self):
        r=rule("r",branch("ok","f(env.flag)"),["flag"])
        fn="fn f(v:bool)->bool { return v or true; } "
        o=run(setup("arl 0.6; "+fn+r,["r"],{"flag":F("bool",None,"missing")}))
        self.assertEqual(o["overall"],"normal")
        self.assertEqual(o["rules"][0]["reads"],["flag"])

    def test_independent_reference_guard_never_claims_complete(self):
        a=rule("aa",branch("ok","true"));b=rule("bb",branch("ok","true"))
        o=run(setup("arl 0.6; "+a+b,["aa","bb"]),max_steps=3)
        self.assertEqual((o["status"],o["diagnostic"]["code"],o["overall"]),
                         ("incomplete","I_HOST","unknown"))
        self.assertEqual([r["id"] for r in o["rules"]],["aa"])
        self.assertEqual(o["rules"][0]["status"],"completed")


if __name__=="__main__":
    unittest.main()
