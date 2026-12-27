"""Source-side additions and a non-destructive delta ledger for the archived r1 corpus."""
import json, copy
from fixture_core import SRC,J,H,base,read
rows=[];ledger=[]
def sc(id,expr='true',fn='',maps=(),fields=(),observ=(),guard=None,expect=None,note=''):
    p=copy.deepcopy(base);p['fields']=[]
    for key,ty,cap in fields:
        d=copy.deepcopy(base['fields'][0]);d.update(key=key,type=ty,cap=cap);p['fields'].append(d)
    p['fields'].sort(key=lambda d:d['key'])
    imp=sorted(maps,key=lambda s:s.split('.')[-1]);p['modules'][0]['imports']=[{'path':m,'alias':m.split('.')[1]} for m in imp]
    s='arl 0.6;\n'+''.join('import '+m+';\n' for m in imp)+(fn+'\n' if fn else '')
    s+='rule check { '+('applies '+guard+'; ' if guard else '')+'when yes: '+expr+' result normal reason "yes"; otherwise result abnormal reason "no"; uncertain result unknown reason "insufficient"; evidence ['+','.join('env.'+f['key'] for f in p['fields'])+']; }\n'
    p['modules'][0]['digest']=H(s.encode())
    snap=read('snapshot.json');snap.update(project=H(J(p)),rows=list(observ))
    rows.append({'id':id,'source':s,'project':p,'snapshot':snap,'expect':expect or {'status':'completed','overall':'normal'},'note':note})
def err(phase,code):return {'status':'incomplete' if code.startswith('I_') else 'error','phase':phase,'code':code,'overall':'unknown'}
def done(ov,**kw):return {'status':'completed','overall':ov,**kw}
txt=('std.text',);col=('std.collections',);math=('std.math',)
flag=(('flag','bool',None),);items=(('items','list<i32>',4),);i64=(('i','i64',None),)
sc('G0-S2-LIST-U','text.length(list[env.flag]) == 1',maps=txt,fields=flag,expect=done('unknown',reads=['flag']))
sc('G0-S2-LIST-KNOWN-ENUM','f()','fn f() -> bool { let a:list<verdict> = list[unknown]; return text.length(a) == 1; }',txt)
sc('G0-S2-DUP-U','text.length(set[true,unknown,true]) == 3',maps=txt,expect=err('static','E_DUP'))
sc('G0-S2-DUP-VS-FAULT','f(0)','fn f(n:int) -> bool { let m:map<int,int> = map[1:0,1:0,2:1/n]; return true; }',expect=err('execute','E_ZERO'))
for name,index,result in [('G0-S3-AT-ABI-LIMIT',4096,err('execute','E_INDEX')),('G0-S3-AT-ABI-NEG',-1,err('execute','E_INDEX')),('G0-S3-AT-ABI-LAST',4095,done('unknown'))]:
    sc(name,f'collections.at(env.items,{index}) == 0',maps=col,fields=items,expect=result)
sc('G0-S3-AT-EMPTY','f(env.i)','fn f(i:i64) -> bool { let a:list<i32> = list[]; return collections.at(a,i) == 0; }',col,i64,expect=err('execute','E_INDEX'))
sc('G0-S3-GET-EMPTY','f(env.i)','fn f(k:i64) -> bool { let a:map<int,int> = map[]; return collections.get(a,k) == 0; }',col,i64,expect=err('execute','E_KEY'))
sc('G0-S3-CONTAINS-EMPTY','f(env.i)','fn f(k:i64) -> bool { let a:map<int,int> = map[]; return collections.contains(a,k); }',col,i64,expect=done('unknown'))
for name,mode,out in [('G0-S1-EXACT-FIRST','exact','E_INEXACT'),('G0-S1-RANGE-AFTER-ROUND','zero','E_OVERFLOW')]:
    sc(name,f'math.coefficient(math.div(math.fixed_of(9223372036854775807,0),math.fixed_of(6,0),1,"{mode}")) == 0',maps=math,expect=err('static',out))
sc('G0-S1-SINGLE-ROUND','math.coefficient(math.mul(1.49,1.0,0,"half_even")) == 1',maps=math)
fun='fn all_items(xs:list<i32>) -> bool { for x in xs limit 5 sample first {} return true; }'
row=read('snapshot.json')['rows'][0];row.update(key='items',seen=2,total=2,value=['1','2'])
sc('G0-S5-SAMPLE-ALL','all_items(env.items)',fun,fields=items,observ=[row],expect=done('normal',scope='sample',total=2,selected=2,done=2))
sc('G0-S5-SAMPLE-SKIP','all_items(env.items)',fun,fields=items,observ=[row],guard='false',expect=done('unknown',scope='full',reason='no_applicable_rules',applicability='not_applicable',verdict=None,reads=[]),note='Independently assert first rule status skipped and coverage []; not source.expect fields in T1.')
pr=dict(row,state='partial',value=None,seen=1,total=2)
sc('G0-S5-PARTIAL-GUARD','all_items(env.items)',fun,fields=items,observ=[pr],guard='false',expect={**err('snapshot','I_PARTIAL'),'scope':'none','field_reason':'partial'},note='Independently assert rules=[], retain evidence.')
for n,name in [(48,'G0-L1-NAME-48'),(49,'G0-L1-NAME-LIMIT')]:
    sc(name,'f()','fn f() -> bool { let '+('a'*n)+' = 1; return true; }',expect=err('lex','S_LIMIT') if n==49 else None)
sc('G0-L3-STATIC-FIRST','f()','fn f() -> bool { let a=1/0; let b=1==true; return true; }',expect=err('static','S_TYPE'))
sc('G0-L3-FIXED-SCALE','f()','fn f() -> bool { let a:fixed<10> = 0.0000000000; return true; }',expect=err('static','S_RANGE'),note='Candidate clarification from G0-00; pending formal amendment.')
sc('G0-L3-FIXED-LITERAL','f()','fn f() -> bool { let a = 0.0000000000; return true; }',expect=err('static','S_RANGE'),note='Candidate clarification from G0-00; pending formal amendment.')
for name,expr in [('G0-L2-PREC-MUL','1 + 2 * 3 == 7'),('G0-L2-PREC-LOGIC','true or false and false'),('G0-L2-PREC-NOT','not 1 == 2')]:sc(name,expr)
def change(file,id,patch,why):ledger.append({'original_file':file,'original_id':id,'delta':patch,'reason':why})
change('source','L2-prec',{'add_independent_ids':['G0-L2-PREC-MUL','G0-L2-PREC-LOGIC','G0-L2-PREC-NOT']},'Original ends with or true; retain as a smoke check, not sole evidence of precedence.')
for j,reason in enumerate(['missing','known','known','conflict','stale','unavailable']):change('source','M4-'+str(j),{'expect.field_reason':reason},'Assert M4 projection, not just the verdict.')
change('source','S5-unknown',{'expect.total':None,'expect.selected':0,'expect.done':0},'Assert S5 unknown-source coverage with zero work committed by NEXT.')
for j,z in enumerate([['normal','unknown'],['abnormal','unknown'],['abnormal','normal'],['normal','normal']]):
    change('multimodule','AG-'+str(j),{'expect.verdicts':z},'The aggregate can hide a wrong individual verdict.')
change('contracts','P4-expired',{'changes./expires_ms':'1009','test_context':{'now':'1010','persisted_epoch':None}},'Keep valid non-empty window [950,1009); test only expiry, independent of signature trust.')
change('contracts','P4-down',{'changes':{},'test_context':{'now':'1010','persisted_epoch':'2','candidate_epoch':'1'}},'Original mutation 1 to 1 is a no-op; rollback comes from the per-test state.')
for id in ['MIG-TT','MIG-TF','MIG-TU','MIG-FT','MIG-UF']:
    change('migration',id,{'classification':'verdict-projection-only','original_because':'check','original_label':'yes','C3_label':'pass','needed':'independent reviewed old→new rule, field/ref, and because mapping; explicit per-exit explanations and C2 digest bindings if asserting full C3 transfer'},'Current fixtures support five verdicts, not full migration documentation. No rewrite of historic identifiers.')
for n in (1,128):
    change('bench','bench-'+str(n),{'classification':'synthetic-verdict-benchmark-only','old_because':'flag','current_3_reasons':['flag','flag','flag'],'C3_requires':'separately reviewed distinct three exit explanations if using to prove the full mapping'},'Not performance evidence; not a complete migration mapping.')

for id,expr,fn,guard in [
 ('G0-CTX-WHEN','1 / 0 == 0','',None),
 ('G0-CTX-APPLIES','true','','1 / 0 == 0'),
 ('G0-CTX-SC-DEAD','false and 1 / 0 == 0','',None),
 ('G0-CTX-LET','f()','fn f() -> bool { let n = 1 / 0; return true; }',None),
 ('G0-CTX-RETURN','f()','fn f() -> bool { return 1 / 0 == 0; }',None),
 ('G0-CTX-ARG','f(1 / 0)','fn f(n:i64) -> bool { return true; }',None)]:
    sc(id,expr,fn,guard=guard,expect=err('static','E_ZERO'))
multi=[]
def diamond(id,private=False,cycle=False):
    paths={'lab.main': [('lib.alpha','a'),('lib.beta','b')],'lib.alpha':[('leaf.core','x')],'lib.beta':[('leaf.core','y')],'leaf.core':[('leaf.core','self_ref')] if cycle else []}
    funcs={'lab.main':'rule check { when yes: a.good() and b.good() result normal reason "yes"; otherwise result abnormal reason "no"; uncertain result unknown reason "insufficient"; evidence []; }\n',
        'lib.alpha':'export fn good() -> bool { return x.ok(); }\n','lib.beta':'export fn good() -> bool { return y.ok(); }\n','leaf.core':('' if private else 'export ')+'fn ok() -> bool { return true; }\n'}
    p=copy.deepcopy(base);p['fields']=[];p['modules']=[]
    src={}
    for name in sorted(paths):
        deps=paths[name]
        src[name]='arl 0.6;\n'+''.join('import '+d+' as '+a+';\n' for d,a in deps)+funcs[name]
        p['modules'].append({'path':name,'style':'snake_case','version':'1','digest':H(src[name].encode()),'imports':[{'path':d,'alias':a} for d,a in deps]})
    snap=read('snapshot.json');snap.update(project=H(J(p)),rows=[])
    multi.append({'id':id,'project':p,'snapshot':snap,'sources':src,'expect':err('link','M_CYCLE') if cycle else err('static','S_NAME') if private else done('normal')})
diamond('G0-MOD-DIAMOND');diamond('G0-MOD-DIAMOND-PRIVATE',private=True);diamond('G0-MOD-DIAMOND-CYCLE',cycle=True)

