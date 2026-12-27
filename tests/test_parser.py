"""Independent G1-11 syntax tests. No evaluator or real observations."""
import json
from pathlib import Path
import unittest

from arl6.errors import ArlError
from arl6.lexer import lex, line_column
from arl6.parser import parse

ROOT = Path(__file__).resolve().parents[1]
R1 = ROOT / "fixtures" / "r1"
G0 = ROOT / "fixtures" / "g0" / "独立向量"
SUPPLEMENT = G0 / "补充源码.jsonl"
MULTI_SUPPLEMENT = G0 / "补充多模块.jsonl"


def rule(expr):
    return ("arl 0.6;\nrule r { when a: " + expr +
            ' result normal reason "yes"; otherwise result abnormal reason "no";'
            ' uncertain result unknown reason "insufficient"; evidence []; }')


class ParserTests(unittest.TestCase):
    def err(self, source, code, phase, offset=None, module=0):
        if isinstance(source,str):
            source=source.encode("utf-8")
        with self.assertRaises(ArlError) as cm:
            parse(source,module=module)
        e=cm.exception
        self.assertEqual((e.phase,e.code,e.path),(phase,code,f"source/{module}"))
        if offset is not None:
            self.assertEqual(e.byte,offset)
        self.assertIsNone(e.function)
        self.assertIsNone(e.pc)

    def test_single_fixture_syntax(self):
        for f in [R1/"vectors"/"source.jsonl",SUPPLEMENT]:
            for line in f.read_text(encoding="utf-8").splitlines():
                x=json.loads(line)
                with self.subTest(id=x["id"]):
                    e=x["expect"]
                    phase=e.get("phase")
                    if phase in ("input","lex","parse"):
                        self.err(x["source"],e["code"],phase)
                    else:
                        a=parse(x["source"].encode(),style=x["project"].get("style","snake_case"))
                        self.assertEqual(a["kind"],"file")
                        self.assertEqual(a["end"],len(x["source"].encode()))

    def test_multimodule_fixture_syntax(self):
        for f in [R1/"vectors"/"multimodule.jsonl",MULTI_SUPPLEMENT]:
            for line in f.read_text(encoding="utf-8").splitlines():
                x=json.loads(line)
                for idx,m in enumerate(x["project"]["modules"]):
                    with self.subTest(id=x["id"],path=m["path"]):
                        source=x["sources"][m["path"]].encode()
                        if f.parent==R1/"vectors" and x["id"].startswith("AG-"):
                            # Preserved r1 fixture defect: first is a reserved keyword.
                            self.err(source,"S_PARSE","parse",source.index(b"rule first")+5,module=idx)
                        else:
                            a=parse(source,style=m["style"],module=idx)
                            self.assertEqual(a["module"],idx)
        for line in (R1/"vectors"/"migration.jsonl").read_text(encoding="utf-8").splitlines():
            x=json.loads(line)["new"]
            with self.subTest(id=x["id"]):
                self.assertEqual(parse(x["source"].encode())["kind"],"file")

    def test_utf8_and_lex_before_parse(self):
        self.err(b'\xef\xbb\xbfarl 0.6;',"L_UTF8","lex",0)
        self.err(b"arl 0.6; //\xf0\x9f","L_UTF8","lex",11,module=9)
        self.err(b"arl 0.6; //\xc0\x80","L_UTF8","lex",11)
        self.err(b"arl 0.6; //\xed\xa0\x80","L_UTF8","lex",11)
        self.err(b"arl 0.6; //\xf4\x90\x80\x80","L_UTF8","lex",11)
        self.err("arl 0.5; !","L_TOKEN","lex",9)
        self.err("arl 0.60;","V_VERSION","parse",4)
        self.err("arl 1;","V_VERSION","parse",4)
        self.err("arl ;","S_PARSE","parse",4)

    def test_positions_and_text(self):
        s='//中文💡\r\narl 0.6;\nfn a()->string { return "x\\\\\\"中文"; }'
        b=s.encode()
        ast=parse(b,module=3)
        f=ast["functions"][0]
        self.assertEqual(f["byte"],b.index(b"fn"))
        rt=f["return_stmt"]["value"]
        self.assertEqual(b[rt["byte"]:rt["end"]].decode(),'"x\\\\\\"中文"')
        self.assertEqual(rt["value"],'x\\"中文')
        self.assertEqual(line_column(b,b.index(b"arl")),(2,1))
        for t in lex(b):
            self.assertEqual(b[t.byte:t.end].decode(),t.raw)
        self.err("//💡\r\narl 0.6; 名","L_TOKEN","lex",len("//💡\r\narl 0.6; ".encode()))
        self.err("arl 0.6; //\u202e","L_TOKEN","lex",11)
        self.err("arl 0.6; /* a /* b */ */","L_COMMENT","lex",14)
        self.err("arl 0.6; /* a","L_COMMENT","lex",9)
        self.err('arl 0.6; fn a()->string { return "\\n"; }',"L_STRING","lex",33)
        self.assertEqual(line_column("💡\tX\r\nY".encode(),5),(1,3))

    def test_tokens_and_no_keyword_literals(self):
        self.err("arl 0.6; fn f()->string { return string; }","S_PARSE","parse")
        self.err('arl 0.6; fn f()->"s" { return "s"; }',"S_PARSE","parse")
        self.err('arl 0.6; fn f()->bytes { return bytes; }',"S_PARSE","parse")
        self.err('arl 0.6; fn f()->bytes { return hex"f"; }',"L_BYTES","lex")
        self.err("arl 0.6; fn f()->int { return 0x1; }","L_NUMBER","lex")
        self.err("arl 0.6; fn f()->int { return 1e2; }","L_NUMBER","lex")
        self.err("arl 0.6; fn f()->int { return 0.; }","L_NUMBER","lex")
        self.err("arl 0.6; fn f()->int { return 01; }","L_NUMBER","lex")
        self.err("arl 0.6; fn f()->bool { return 1 && 1; }","L_TOKEN","lex")
        self.err("arl 0.6; fn f()->bool { return 1 < 2 < 3; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->bool { return 1 == not 2; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->bool { return -not true; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->bool { return +1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { env.x=1; return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { 1+1; return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { return 1; return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { let x:list<int>=list[]; return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f(a:list<list<int>>)->int { return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f(a:int,)->int { return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { f(1,); return 1; }","S_PARSE","parse")
        self.err("arl 0.6; fn f()->int { for x in list[1] limit 1 { return 1; } return 1; }",
                 "S_PARSE","parse")

    def test_limits(self):
        self.err(b"","S_LIMIT","input")
        self.err(b"x"*(262144+1),"S_LIMIT","input")
        self.err("arl 0.6; "+"a"*49,"S_LIMIT","lex",9)
        self.err("arl 0.6; "+"1"*41,"S_LIMIT","lex",9)
        self.err('arl 0.6; hex"'+"a"*(2*8190)+'"', "S_LIMIT","lex",9)
        self.assertEqual(lex('hex"'.encode()+b"a"*(2*8189)+b'"')[0].kind,"bytes_lit")
        self.assertEqual(len(lex(b"+"*65536)),65537)
        self.err(b"+"*65537,"S_LIMIT","lex",65536)
        self.assertEqual(len(lex(b"a"+b" "*262143)),2)
        self.assertEqual(parse(rule("("*64+"true"+")"*64).encode())["kind"],"file")
        self.assertEqual(parse(rule("("*63+"true"+")"*63).encode())["kind"],"file")
        self.assertEqual(parse(rule("-"*5000+"1").encode())["kind"],"file")
        self.assertEqual(parse(rule("+".join(["1"]*130)).encode())["kind"],"file")
        self.assertEqual(parse(rule("(" * 1000 + "true" + ")" * 1000).encode())["kind"],"file")

    def test_ast_precedence_and_statement_shape(self):
        a=parse(rule("not 1 + 2 * 3 == 8 and false or true").encode())
        e=a["rules"][0]["branches"][0]["test"]
        self.assertEqual(e["op"],"or")
        self.assertEqual(e["left"]["op"],"and")
        n=e["left"]["left"]
        self.assertEqual(n["op"],"not")
        self.assertEqual(n["operand"]["op"],"==")
        self.assertEqual(n["operand"]["left"]["op"],"+")
        self.assertEqual(n["operand"]["left"]["right"]["op"],"*")
        s=('arl 0.6; import std.collections as col; export fn f(a:i32)->bool { '
           'var n: int = -1; for i in map[3:"x",4:"y"] limit 2 sample first { '
           'n = n + 1; col.contains(set[1],2); } return (n == 1); }')
        a=parse(s.encode())
        self.assertEqual(a["imports"][0]["path"],"std.collections")
        self.assertEqual(a["imports"][0]["alias"],"col")
        f=a["functions"][0]
        self.assertTrue(f["export"])
        self.assertIs(f,a["declarations"][0])
        self.assertEqual(f["params"][0]["type"]["name"],"i32")
        self.assertEqual(f["body"][0]["value"]["op"],"-")
        loop=f["body"][1]
        self.assertTrue(loop["sample"])
        self.assertEqual(loop["source"]["items"][1]["value"]["value"],"y")
        self.assertEqual(loop["body"][0]["kind"],"assign")
        call=loop["body"][1]
        self.assertEqual((call["kind"],call["name"],call["member"]),("call","col","contains"))
        self.assertEqual(s.encode()[call["expr_end"]:call["end"]], b";")
        self.assertEqual(f["return_stmt"]["value"]["kind"],"group")

    def test_eof_and_comments_not_token_glue(self):
        self.err("arl 0.6; fn f()->bool { return true","S_PARSE","parse",len("arl 0.6; fn f()->bool { return true"))
        self.err("arl 0.6; fn f()->bo/**/ol { return true; }","S_PARSE","parse")
        a=parse('arl 0.6; /*\t\nok\r*/ fn f()->string { return "///* */"; }'.encode())
        self.assertEqual(a["functions"][0]["return_stmt"]["value"]["value"],"///* */")


if __name__ == "__main__":
    unittest.main()

