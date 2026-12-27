"""Audit P1-3: host processing steps reach actual source work, success and rejection."""
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from time import monotonic_ns
import unittest
from arl6 import data,frontend_guard,lexer,parser,typecheck,pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler
from arl6.g2.supervisor import Guard
from scripts.g2_compiler_evidence import rows,FRONT
from test_g2_compiler import source

ROOT=Path(__file__).resolve().parents[1]
F=ROOT/'fixtures'/'r3'


def limited(n):return Guard(n,monotonic_ns()+30_000_000_000)


class SeenGuard:
    """A real Guard with an independent receipt of actual step invocation sites."""
    def __init__(self,limit=100_000_000,compare_probe=False):
        self.g=limited(limit);self.limit=limit;self.first={};self.calls=Counter()
        self.compare_probe=compare_probe;self.value_comparisons=0
    @property
    def spent(self):return self.limit-self.g.remaining
    @property
    def remaining(self):return self.g.remaining
    def host_check(self):return self.g.host_check()
    def step(self,count=1,*,phase='verify',path='project'):
        self.first.setdefault((phase,path),self.spent);self.calls[(phase,path)]+=1
        if self.compare_probe and phase=='static':
            f=sys._getframe(1)
            cmp=False
            while f is not None:
                if f.f_code.co_name=='cmp':cmp=True
                if cmp and f.f_code.co_name=='make' and Path(f.f_code.co_filename).name=='values.py' and Path(f.f_code.co_filename).parent.name=='arl6':
                    self.value_comparisons+=1;break
                f=f.f_back
        return self.g.step(count,phase=phase,path=path)


class FrontendGuardTests(unittest.TestCase):
    def caught(self,fn,expected):
        with self.assertRaises(ArlError) as err:fn()
        self.assertEqual(err.exception.code,expected)
        return err.exception

    def reject(self,args,code,*,cmp=False):
        # Independently obtain the unguarded first diagnostic. With enough
        # steps, the guarded path must preserve all fields; exact budget gets
        # the same result, minus one MUST stop while processing the rejection.
        baseline=self.caught(lambda:compiler.compile_source(*args),code)
        trace=SeenGuard(compare_probe=cmp)
        observed=self.caught(lambda:compiler.compile_source(*args,guard=trace),code)
        self.assertEqual(observed.to_dict(),baseline.to_dict())
        self.assertGreater(trace.spent,0)
        exact=self.caught(lambda:compiler.compile_source(*args,guard=limited(trace.spent)),code)
        self.assertEqual(exact.to_dict(),baseline.to_dict())
        smaller=self.caught(lambda:compiler.compile_source(*args,guard=limited(trace.spent-1)),'I_HOST')
        return trace,smaller

    def test_audit_name_failure_cannot_start_at_zero(self):
        p=json.loads((F/'project.json').read_bytes());s=(F/'minimal.arl').read_bytes().replace(b'env.flag result',b'no_such_symbol result')
        p['modules'][0]['digest']=data.digest(s);src={p['entry']:s};pb=data.canonical(p)
        # The old compiler path spent exactly this raw-byte precharge and
        # then reported S_NAME with no steps left to parse/bind.
        old=len(pb)+len(s)+1
        for cap in (old-1,old):self.caught(lambda:compiler.compile_source(pb,src,guard=limited(cap)),'I_HOST')
        trace,stop=self.reject((pb,src),'S_NAME')
        self.assertEqual(stop.phase,'static');self.assertGreater(trace.calls['parse','source/0'],0)
        self.assertGreater(trace.calls['link','project'],0)

    def test_real_cli_original_audit_cutoffs(self):
        p=json.loads((F/'project.json').read_bytes());s=(F/'minimal.arl').read_bytes().replace(b'env.flag result',b'no_such_symbol result')
        p['modules'][0]['digest']=data.digest(s);pb=data.canonical(p)
        # Original 6.3 probe formula including request body and actual file read.
        with tempfile.TemporaryDirectory(prefix='arl-front-guard-') as d:
            folder=Path(d);(folder/'src').write_bytes(s);(folder/'project').write_bytes(pb)
            q={'command':'compile','project':str(folder/'project'),'sources':{p['entry']:str(folder/'src')},'artifact':None}
            cap=len(data.canonical(q))+2*(len(s)+len(pb))+1
            cmd=[sys.executable,'-B','-m','arl6.g2','compile','--project',q['project'],'--source',p['entry']+'='+q['sources'][p['entry']],
                 '--output',str(folder/'out'),'--hard-wall-ms','10000','--hard-steps']
            for n in (cap-1,cap):
                z=subprocess.run(cmd+[str(n)],capture_output=True,check=False,timeout=20,cwd=ROOT)
                result=json.loads(z.stdout)
                self.assertNotEqual(z.returncode,0);self.assertEqual(result['diagnostic']['code'],'I_HOST',(n,result))
                self.assertFalse((folder/'out').exists())

    def test_lex_parse_and_link_failure_steps(self):
        # Complete lexical scan must precede parsing even on invalid source.
        p,src=source('true');k=p['entry'];src[k]+=b' !';p['modules'][0]['digest']=data.digest(src[k])
        t,stop=self.reject((p,src),'L_TOKEN');self.assertEqual(stop.phase,'lex')
        self.assertEqual(t.calls['parse','source/0'],0)
        t,stop=self.reject(source('true and'),'S_PARSE');self.assertEqual(stop.phase,'parse')
        t,stop=self.reject(source('f()','fn f()->bool{return f();}'),'M_CYCLE');self.assertEqual(stop.phase,'link')
        bad=bytearray(data.canonical(source('true')[0]));bad[-1:]=b'!'
        p,src=source('true')
        self.reject((bytes(bad),src),'M_LOCK')

    def test_deep_expression_and_loop_structure_steps(self):
        trace,_=self.reject(source('('*300+'true'+')'*300),'S_LIMIT')
        self.assertGreater(trace.calls['parse','source/0'],1000)
        # The first unpaid parser and link operation must stop there, rather
        # than allowing a later static shape error to steal the result.
        for phase,path in [('parse','source/0'),('link','project')]:
            e=self.caught(lambda:compiler.compile_source(*source('('*300+'true'+')'*300),
                          guard=limited(trace.first[phase,path])),'I_HOST')
            self.assertEqual(e.phase,phase)
        loops='fn f()->bool {'+''.join(f'for a{i} in list[1] limit 1 {{' for i in range(300))+'}'*300+'return true;}'
        self.reject(source('f()',loops),'S_LIMIT')

    def test_static_types_literal_and_closed_fault_steps(self):
        self.reject(source('1 == true'),'S_TYPE')
        self.reject(source('f()','fn f()->bool {let a:i32=2147483648;return true;}'),'S_RANGE')
        self.reject(source('false and 1/0==0'),'E_ZERO')
        # Charge the actual G1 static value comparator, including unknown and
        # duplicate paths, without borrowing G2 library semantics.
        p,src=source('text.length(set["c","a","b","a"])==4')
        k=p['entry'];src[k]=src[k].replace(b'arl 0.6;',b'arl 0.6; import std.text;')
        p['modules'][0]['digest']=data.digest(src[k]);p['modules'][0]['imports']=[{'path':'std.text','alias':'text'}]
        trace,_=self.reject((p,src),'E_DUP',cmp=True)
        self.assertGreater(trace.value_comparisons,0)

    def test_success_exact_minus_one_and_scoped_reset(self):
        p,src=source('f()','fn f()->bool {var n=0; for x in list[1,2,3] limit 3 {n=n+x;} return n==6;}')
        guard=SeenGuard();raw=compiler.compile_source(p,src,guard=guard)
        self.assertEqual(raw,compiler.compile_source(p,src))
        self.assertEqual(raw,compiler.compile_source(p,src,guard=limited(guard.spent)))
        self.caught(lambda:compiler.compile_source(p,src,guard=limited(guard.spent-1)),'I_HOST')
        self.assertFalse(frontend_guard.active()) # no exhausted context leak
        self.assertEqual(raw,compiler.compile_source(p,src))
        self.assertGreater(guard.calls['static','project'],100)

    def test_all_locked_213_sources_and_frozen_artifacts_with_guard(self):
        totals=Counter()
        for group,ident,row in rows():
            with self.subTest(id=ident):
                p=row['project'];src=pipeline.fixture_sources(row);expected=row['expect'];g=limited(100_000_000)
                # Three legacy multimodule expectations specify only code.
                # Use their frozen G0 diagnostics, not the new implementation.
                phase=expected.get('phase') or {'MOD-1':'static','MOD-2':'static','MOD-3':'link'}.get(ident)
                if phase in FRONT:
                    e=self.caught(lambda:compiler.compile_source(p,src,guard=g),expected['code'])
                    self.assertEqual(e.phase,phase);totals[e.phase]+=1
                    base=self.caught(lambda:compiler.compile_source(p,src),expected['code'])
                    self.assertEqual(e.to_dict(),base.to_dict())
                else:
                    b=compiler.compile_source(p,src,guard=g);totals['compiled']+=1
                    self.assertEqual(b,compiler.compile_source(p,src))
                    if ident=='S4-TT':
                        anchor=json.loads((F/'conflict-budget-anchor.json').read_bytes())
                        self.assertEqual(b,bytes.fromhex(anchor['arlb_hex']))
                self.assertLess(g.remaining,100_000_000)
        self.assertEqual(dict(totals),{'compiled':138,'lex':10,'parse':5,'link':4,'static':56})
        b=compiler.compile_source((F/'project.json').read_bytes(),{'lab.main':(F/'minimal.arl').read_bytes()},guard=limited(1_000_000))
        self.assertEqual(b,bytes.fromhex((F/'minimal.arlb.hex').read_text()))


if __name__=='__main__':unittest.main()
