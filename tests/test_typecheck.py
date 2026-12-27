"""Independent static tests. No adapters, install, signing, runtime or snapshots."""
import unittest
from arl6.errors import ArlError
from arl6.parser import parse
from arl6.typecheck import check


def rule(expr='true', refs='', name='probe'):
    return (f'rule {name} {{ when hit: {expr} result normal reason "ok"; '
            f'otherwise result abnormal reason "no"; uncertain result unknown reason "need"; evidence [{refs}]; }}')

def run(text,fields=(),lib=(),rule_name='probe'):
    m='app.main'
    imports=[{'path':l,'alias':l.split('.')[1]} for l in lib]
    source='arl 0.6; '+''.join('import '+l+'; ' for l in lib)+text
    p={'entry':m,'modules':[{'path':m,'imports':sorted(imports,key=lambda k:k['alias']),'style':'snake_case'}],
       'rules':[{'id':rule_name,'version':'1'}], 'fields':[{'key':k,'type':t} for k,t in fields]}
    ast=parse(source.encode())
    out=check(p,{m:ast})
    assert all('inferred' not in n for n in ast['functions'])
    return out,source


class Static(unittest.TestCase):
    def fails(self,code,text,**kw):
        with self.assertRaises(ArlError) as e: run(text,**kw)
        self.assertEqual(code,e.exception.code); return e.exception

    def test_no_cross_declaration_inference(self):
        self.fails('S_TYPE','fn ok(v:i32)->bool { return true; } fn a()->bool { let n=2; return ok(n); }'+rule())

    def test_bidirectional_constraints(self):
        out,_=run('fn val(x:i32)->bool { let xs=list[2, x]; return collections.at(xs,0)==x; }'+rule('val(3)'),lib=['std.collections'])
        f=out['functions']['app.main','val']
        self.assertEqual(f['body'][0]['inferred'],'list<i32>'); self.assertEqual(f['body'][0]['slot'],1)
        self.assertEqual(out['rules']['probe']['branches'][0]['test']['args'][0]['inferred'],'i32')

    def test_unknown_bool_vs_enum(self):
        f=run('fn v()->bool { let a:verdict=unknown; let b:bool=unknown; return b; }'+rule())[0]['functions']['app.main','v']
        self.assertEqual([x['value']['inferred'] for x in f['body']],['verdict','bool'])
        self.fails('S_AMBIGUOUS','fn v()->bool { let a=unknown; return true; }'+rule())

    def test_empty_container_targets(self):
        run('fn f()->i32 { let m:map<string,i32> = map[]; return collections.get(m,"key"); }'+rule(),lib=['std.collections'])
        self.fails('S_AMBIGUOUS','fn f()->bool {let a=list[];return true;}'+rule())
        self.fails('S_TYPE','fn f()->bool {let a=list[list[1]];return true;}'+rule())
        self.fails('S_TYPE',rule('list[1]==list[1]'))

    def test_signed_minimum_and_negative_zero(self):
        run('fn f()->i32{return -2147483648;}'+rule())
        self.fails('S_RANGE','fn f()->i32{return -(2147483648);}'+rule())
        self.fails('S_RANGE','fn f()->u64{return -1;}'+rule())
        self.fails('S_RANGE','fn f()->fixed<2>{return -0.00;}'+rule())
        self.fails('E_OVERFLOW','fn f()->i32{return --2147483648;}'+rule())

    def test_call_graph(self):
        err=self.fails('M_CYCLE','fn f()->bool {return g();} fn g()->bool {return f();}'+rule())
        self.assertEqual(err.phase,'link')

    def test_variable_scope(self):
        self.fails('S_SCOPE','fn f(x:int)->bool {x=1;return true;}'+rule())
        self.fails('S_NAME','fn f(x:int)->bool {let x=0;return true;}'+rule())
        self.fails('S_SCOPE','fn f(x:int)->bool {for x in list[1] limit 1 {} return true;}'+rule())
        self.fails('S_NAME','fn f()->bool {let x=x;return true;}'+rule())
        self.fails('S_SCOPE','fn f()->bool {return env.absent;}'+rule())
        run('fn f()->bool {for x in list[1] limit 1 {} for x in list[1] limit 1 {} return true;}'+rule())

    def test_static_pass_order(self):
        self.fails('S_NAME','fn a()->bool {let v=1==true;return true;} fn b()->bool {return bad;}'+rule())
        self.fails('S_TYPE','fn a()->bool {let v=1/0;return true;} fn b()->bool {return 1;}'+rule())
        self.fails('E_ZERO',rule('false and (1/0==0)'))

    def test_arity_modes_scale(self):
        self.fails('S_TYPE',rule('math.compare(1.0)==0'),lib=['std.math'])
        self.fails('S_RANGE','fn bad()->fixed<10> {return 0.0000000000;}'+rule())
        self.fails('S_TYPE',rule('math.rescale(1.0,0,"other")==0.0'),lib=['std.math'])
        self.fails('S_TYPE',rule('math.rescale(1.0,(1),"exact")==1.0'),lib=['std.math'])

    def test_static_refs(self):
        e=self.fails('M_FIELD',rule('false and env.ready'),fields=[('ready','bool')])
        self.assertEqual(e.phase,'static')
        self.fails('M_FIELD',rule(),fields=[('unused','bool')])
        self.fails('M_FIELD',rule('env.ready','env.ready, env.ready'),fields=[('ready','bool')])
        out,_=run(rule('false and meta.missing(env.ready)','env.ready'),fields=[('ready','bool')],lib=['rule.meta'])
        self.assertEqual(out['rules']['probe']['refs'],['ready'])

    def test_nonclosed_values_do_not_propagate(self):
        run('fn f()->bool {let a=0; return 1/a==1;}'+rule('f()'))
        run('fn f(z:int)->bool {let m=map[1:0,1:0,2:1/z];return true;}'+rule('f(0)'))
        self.fails('E_ZERO','fn f(x:int)->bool {return (x+(1/0))==0;}'+rule('f(0)'))
        self.fails('E_DUP',rule('text.length(set[true,unknown,true])==3'),lib=['std.text'])

    def test_capacity_and_peak(self):
        self.fails('S_LIMIT','fn f()->bool {let a=list['+','.join(['1']*257)+'];return true;}'+rule())
        f=run('fn f()->bool {let a=list['+','.join(['1']*256)+'];return true;}'+rule())[0]['functions']['app.main','f']
        self.assertEqual(f['max_stack'],256)
        self.fails('S_LIMIT','fn f()->bool {let a=map['+','.join('%s:0'%i for i in range(129))+'];return true;}'+rule())

    def test_depth_32_includes_condition(self):
        def line(i,n):
            return 'fn f%d()->bool {return %s;}'%(i,'true' if i==n-1 else 'f%d()'%(i+1))
        run(''.join(line(i,31) for i in range(31))+rule('f0()'))
        self.fails('S_LIMIT',''.join(line(i,32) for i in range(32))+rule('f0()'))

    def test_diagnostic_location(self):
        txt='fn f()->bool {let x=1;let x=2;return true;}'+rule()
        e=self.fails('S_NAME',txt); self.assertEqual(e.path,'source/0')
        self.assertEqual(e.byte,('arl 0.6; '+txt).index('x=2'))


    def test_imports_and_exports(self):
        local='arl 0.6; import lib.tools as t; '+rule('t.isReady()')
        remote='arl 0.6; export fn isReady()->bool{return true;}'
        p={'entry':'app.main','modules':[{'path':'app.main','style':'snake_case','imports':[{'path':'lib.tools','alias':'t'}]},
             {'path':'lib.tools','style':'lower_camel_case','imports':[]}], 'rules':[{'id':'probe','version':'1'}],'fields':[]}
        def build(a,b):
            return check(p,{'app.main':parse(a.encode()),'lib.tools':parse(b.encode(),style='lower_camel_case',module=1)})
        x=build(local,remote)['rules']['probe']['branches'][0]['test']
        self.assertEqual(x['target'],('lib.tools','isReady'))
        with self.assertRaises(ArlError) as e: build(local,remote.replace('export ',''))
        self.assertEqual(e.exception.code,'S_NAME')
        p['modules'][0]['imports'][0]['alias']='tools'
        with self.assertRaises(ArlError) as e: build(local.replace(' as t','').replace('t.isReady','tools.isReady'),remote)
        self.assertEqual((e.exception.phase,e.exception.code),('link','M_LOCK'))

    def test_owned_slot_and_literal_limits(self):
        self.fails('S_LIMIT','fn f()->bool {'+''.join('let a%d=1;'%i for i in range(257))+'return true;}'+rule())
        self.fails('S_LIMIT','fn f()->bool {'+''.join('for a%d in list[1] limit 1 {'%i for i in range(9))+'}'*9+'return true;}'+rule())
        txt='fn f()->u32{return -3;}'+rule()
        e=self.fails('S_RANGE',txt)
        self.assertEqual(e.byte,('arl 0.6; '+txt).index('-3'))

if __name__=='__main__': unittest.main()

