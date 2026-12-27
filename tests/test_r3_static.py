"""r3 targeted static counterexamples; no adapter, VM, signing or real data."""
import json, unittest
from pathlib import Path
from arl6.errors import ArlError
from arl6.parser import parse
from arl6.data import digest, SEMANTICS
from arl6.pipeline import compile_frontend
from arl6.typecheck import check
from test_typecheck import run, rule

R2=Path(__file__).resolve().parents[1]/'fixtures'/'r2'

def bundle(bodies):
    p=json.loads((R2/'project.json').read_text(encoding='utf-8'))
    p['semantics']=SEMANTICS
    p['entry']='lab.m0';p['rules']=[{'id':'probe','version':'1'}];p['fields']=[]
    p['modules']=[];sources={}
    for i,b in enumerate(bodies):
        imports=[{'path':f'lab.m{i+1}','alias':f'm{i+1}'}] if i+1<len(bodies) else []
        s='arl 0.6; '+''.join('import '+im['path']+'; ' for im in imports)+b
        name=f'lab.m{i}';sources[name]=s.encode()
        p['modules'].append({'path':name,'version':'1','style':'snake_case','imports':imports,
                             'digest':digest(sources[name])})
    p['modules'].sort(key=lambda m:m['path'])
    return p,sources


class R3Static(unittest.TestCase):
    def error(self,code,phase,fn,path=None,byte=None):
        with self.assertRaises(ArlError) as cm: fn()
        e=cm.exception
        self.assertEqual((e.code,e.phase),(code,phase))
        if path is not None: self.assertEqual(e.path,path)
        if byte is not None: self.assertEqual(e.byte,byte)
        self.assertIsNone(e.function);self.assertIsNone(e.pc)
        return e

    def test_loop_8_9_300_and_following_use(self):
        def body(n):
            return 'fn f()->bool {'+''.join(f'for a{i} in list[1] limit 1 {{' for i in range(n))+'}'*n+'return true;}'+rule('f()')
        for n in (8,):
            compile_frontend(*bundle([body(n)]))
        for n in (9,300,3000):
            p,ss=bundle([body(n)])
            starts=[i for i in range(len(ss[p['entry']])) if ss[p['entry']].startswith(b'for a',i)]
            e=self.error('S_LIMIT','static',lambda:compile_frontend(p,ss),'source/0',starts[8])
        # Malformed grammar at the end of a deep valid prefix outranks static depth.
        p,ss=bundle([body(300).replace('return true;','return true')])
        self.error('S_PARSE','parse',lambda:compile_frontend(p,ss))
        compile_frontend(*bundle([body(8)]))

    def test_deep_group_prefix_call_collection_and_errors(self):
        for expr in ('('*63+'true'+')'*63,'not '*63+'true'):
            compile_frontend(*bundle([rule(expr)]))
        for bad in ('('*64+'true'+')'*64,'not '*5000+'true','+'.join(['1']*12000),
                    'f('*8000+'true'+')'*8000,'list['*9000+'1'+']'*9000):
            body=('fn f(x:bool)->bool{return x;}'+rule(bad))
            self.error('S_LIMIT','static',lambda:compile_frontend(*bundle([body])))
        malformed='('*20000+'true'+')'*19999
        self.error('S_PARSE','parse',lambda:compile_frontend(*bundle([rule(malformed)])))
        # Invalid token later in the same file must win over all parse/static work.
        self.error('L_TOKEN','lex',lambda:compile_frontend(*bundle([rule(malformed)+' !'])))

    def test_cross_file_precedence(self):
        d='('*1000+'true'+')'*1000
        self.error('L_TOKEN','lex',lambda:compile_frontend(*bundle([rule(d),'!'])),'source/1')
        self.error('S_PARSE','parse',lambda:compile_frontend(*bundle([rule(d),'fn broken'])),'source/1')
        a='fn f()->bool{return f() and '+d+';}'+rule()
        self.error('M_CYCLE','link',lambda:compile_frontend(*bundle([a])))
        a='fn f()->bool{let b=missing_name;return '+d+';}'+rule()
        self.error('S_NAME','static',lambda:compile_frontend(*bundle([a])))

    def test_frozen_static_order(self):
        cases=[
          ('S_TYPE','fn f()->bool {return -0 == 1 or 1 == true;}'),
          ('S_TYPE','fn f()->bool {let n=1/0;return 1==true;}'),
          ('S_TYPE','fn f()->bool {let n:i32=2147483648;return 1==true;}'),
          ('S_STYLE','fn f()->bool {let badName=missing_name;return true;}'),
          ('S_LIMIT','fn f()->bool {let v=list['+','.join(['1']*257)+'];return 1==true;}'),
          ('S_NAME','fn f()->bool {let v=list['+','.join(['1']*257)+'];return absent;}'),
          ('S_RANGE','fn f()->fixed<10>{return 0.0000000000;}'),
        ]
        for code,b in cases:
            with self.subTest(code=code): self.error(code,'static',lambda:compile_frontend(*bundle([b+rule()])))
        self.error('E_ZERO','static',lambda:compile_frontend(*bundle([rule('true or (false and 0/0==0)')])))
        blank=rule().replace('"ok"','"   "')
        self.error('S_RANGE','static',lambda:compile_frontend(*bundle([blank])))
        self.error('S_TYPE','static',lambda:compile_frontend(*bundle([blank,'fn t()->bool{return 2;}'])))

    def test_exact_size_minimal_and_function_boundary(self):
        p=json.loads((R2/'project.json').read_text(encoding='utf-8'))
        a=parse((R2/'minimal.arl').read_bytes())
        o=check(p,{p['entry']:a})
        # Independent r2 ARLB is same-width r3 semantic marker; do not execute.
        b=bytes.fromhex((R2/'minimal.arlb.hex').read_text())
        self.assertEqual(o['encoding']['bytes'],len(b))
        self.assertEqual(o['encoding']['code_bytes'],int.from_bytes(b[28:32],'little'))
        anchor=json.loads((R2/'conflict-budget-anchor.json').read_text(encoding='utf-8'))
        b=bytes.fromhex(anchor['arlb_hex'])
        meta=json.loads(b[32:32+int.from_bytes(b[12:16],'little')])
        row=next(json.loads(ln) for ln in (R2/'source.jsonl').read_text('utf-8').splitlines()
                 if json.loads(ln)['id']=='S4-TT')
        o=check(meta['project'],{meta['project']['entry']:parse(row['source'].encode())})
        self.assertEqual(o['encoding']['bytes'],1199)
        self.assertEqual(o['encoding']['bytes'],len(b))
        self.assertEqual(o['encoding']['code_bytes'],8)
        def source(n):
            return 'fn g(x:int)->int{return x;} fn f()->bool {'+'g(1);'*n+'return true;}'+rule()
        o=compile_frontend(*bundle([source(9361)]))
        self.assertEqual(o['encoding']['code_bytes'],9361*7+4+4+4)
        p,ss=bundle([source(9362)])
        self.error('S_LIMIT','static',lambda:compile_frontend(p,ss),'source/0',ss[p['entry']].index(b'fn f'))

    def test_guard_code_limit_and_decl_site(self):
        # A balanced boolean AST keeps the depth below 64 without removing
        # any prescribed short-circuit instruction. Each true emits 3 bytes,
        # each and pair emits 6 bytes, and RET emits 1 (9*n - 5 total).
        def balanced(n):
            if n==1: return 'true'
            lo=n//2
            return '('+balanced(lo)+' and '+balanced(n-lo)+')'
        def source(n):
            return rule().replace('when hit:', 'applies '+balanced(n)+'; when hit:')
        o=compile_frontend(*bundle([source(7282)]))
        self.assertEqual(o['encoding']['code_bytes'],7282*9-5+4)
        p,ss=bundle([source(7283)])
        start=ss[p['entry']].index(b'applies')
        self.error('S_LIMIT','static',lambda:compile_frontend(p,ss),'source/0',start)
        parsed=parse(ss[p['entry']])
        self.assertEqual(parsed['rules'][0]['applies_byte'],start)
        self.assertGreater(parsed['rules'][0]['applies']['byte'],start)

    def test_container_slot_limits(self):
        compile_frontend(*bundle([rule('true')+'fn f()->bool{let a=map['+','.join(f'{i}:0' for i in range(128))+'];return true;}']))
        self.error('S_LIMIT','static',lambda:compile_frontend(*bundle([rule('true')+'fn f()->bool{let a=map['+','.join(f'{i}:0' for i in range(129))+'];return true;}'])))
        self.error('S_LIMIT','static',lambda:compile_frontend(*bundle([rule('true')+'fn f()->bool{let a=list['+','.join('1' for i in range(4097))+'];return true;}'])))

    def test_constant_pool_hard_boundary(self):
        # All expressions and per-function widths fit; count unique integer
        # constants plus the true literal. No source fixture or file is written.
        def src(n):
            out=[]
            for i in range(0,n,16384):
                items=range(i,min(i+16384,n))
                chunks=[list(range(j,min(j+256,items.stop))) for j in range(i,items.stop,256)]
                stmts=''.join('let x%d=list[%s];'%(k,','.join(map(str,x))) for k,x in enumerate(chunks))
                out.append(('fn f()->bool{'+stmts+'return true;}')+(rule() if i==0 else ''))
            return bundle(out)
        o=compile_frontend(*src(65534));self.assertEqual(o['encoding']['constants'],65535);del o
        self.error('S_LIMIT','static',lambda:compile_frontend(*src(65535)),'project')

    def test_aggregate_instruction_limit(self):
        # 10 modules, each <65536 tokens and each function <65536 code bytes.
        # Every call statement is CALL + DROP; each normal return adds 2.
        # 131052 calls -> 262104 instructions + 40 + 2 = 262146.
        def src(last):
            ns=[13105]*9+[last]
            bodies=['fn g()->bool{return true;}fn f()->bool {'+'g();'*n+'return true;}'+(rule() if i==0 else '') for i,n in enumerate(ns)]
            return bundle(bodies)
        # Acceptance at the exact limit exercises the preflight directly so
        # freezing another 131k-node execution copy does not inflate test memory.
        p,ss=src(13106)
        o=check(p,{m['path']:parse(ss[m['path']],module=i) for i,m in enumerate(p['modules'])})
        self.assertEqual(o['encoding']['instructions'],262144); del o,ss
        self.error('S_LIMIT','static',lambda:compile_frontend(*src(13107)),'project')


if __name__=='__main__': unittest.main()
