"""Hand-authored ARLB/1 fixtures (offline, non-executing). All offsets are decimal bytes.
No ARL compiler, decoder/evaluator, signer, host collection or network calls."""
import struct, hashlib, json, copy
from pathlib import Path
HERE=Path(__file__).resolve().parent
SRC=HERE.parent.parent/'0.6-架构审定稿'
J=lambda x:json.dumps(x,ensure_ascii=False,separators=(',',':'),sort_keys=True).encode()
H=lambda b:'sha256:'+hashlib.sha256(b).hexdigest()
def read(n):return json.loads((SRC/'vectors'/n).read_bytes())
base=read('project.json')
# B3 opcode names, operand kinds and immediate lengths. These are fixture metadata, not an ISA implementation.
ops={int(z,16):name for z,name in (x.split(':') for x in '01:CONST 02:LOAD 03:INIT 04:STORE 05:DROP 06:READ 07:MISS 10:NEG 11:ADD 12:SUB 13:MUL 14:DIV 15:REM 18:EQ 19:NE 1A:LT 1B:LE 1C:GT 1D:GE 20:NOT 21:AND_SC 22:OR_SC 23:MERGE 30:MAKE 31:BUILTIN 32:CALL 33:RET 40:FOR 41:NEXT'.split())}
fmts={o:'<H' for o in (1,2,3,4,6,7,0x32)}|{o:'<I' for o in (0x21,0x22,0x41)}|{0x30:'<HH',0x31:'<BBB',0x40:'<HHBI'}
def I(o,*args):return bytes([o])+struct.pack(fmts.get(o,'<'),*args)
def F(name,code,high,slots=(),params=0):return (name,code,high,slots,params)
def T(c,h=1):return F('check.yes',c,h)
ret=I(0x33);c0=I(1,0);c1=I(1,1);eq=I(0x18)
cases=[]; by={}
def add(id,op,axis,types,cs,fs,expect='accept',site=None,mods=(),env=False,refs=None,truth=None,note=''):
    assert id not in by and types==sorted(set(types))
    t=types.index
    pr=copy.deepcopy(base);pr['modules'][0]['imports']=[{'path':s,'alias':s.split('.')[-1]} for s in sorted(mods,key=lambda x:x.split('.')[-1])]
    # Synthetic source lock explicitly opaque as allowed by 08 T1 'binary'; NOT evidence of compilation.
    pr['modules'][0]['digest']=H(b'ARL.G0.OPAQUE-FIXTURE-LOCK.v1')
    if not env:pr['fields']=[]
    if refs is None:refs=[0] if env else []
    fns=[];codes=b''
    for name,code,high,slots,params in fs:
        fns.append(dict(module=0,name=name,kind='test' if name=='check.yes' else 'fn',export=False,params=params,
                        locals=[{'type':t(ty),'mode':mo} for ty,mo in slots],result=t('bool'),maxStack=high,offset=len(codes),size=len(code)))
        codes+=code
    rules=[{'id':'check','guard':None,'branches':[{'label':'yes','test':len(fns)-1,'outcome':{'verdict':'normal','reason':'set'}}],'otherwise':{'verdict':'abnormal','reason':'clear'},'uncertain':{'verdict':'unknown','reason':'unavailable'},'fields':refs}]
    secs=[J({'project':pr,'types':types}),J([{'type':t(ty),'value':v} for ty,v in cs]),J(fns),J(rules),codes]
    blob=struct.pack('<4s4B6I',b'ARLB',1,0,6,1,32+sum(map(len,secs)),*(len(s) for s in secs))+b''.join(secs)
    row=dict(id=id,focus=ops[op],axis=axis,expect=expect,site=list(site) if site is not None else None,hex=blob.hex(),sha256=H(blob),note=note)
    if truth is not None:row['synthetic_branch_truth_if_later_executed']=truth
    cases.append(row);by[id]=(op,types,cs,fs,mods,env,refs);return id
B='bool';N='i64';yes=(B,True);no=(B,False); nn=lambda n:(N,str(n))
def simple(id,op,axis,cs,code,high=1,expect='accept',site=None,extra=(),mods=(),env=False,truth=None,note=''):
    types=sorted({B,*extra,*(a for a,b in cs)})
    return add(id,op,axis,types,cs,[T(code,high)],expect,site,mods,env,truth=truth,note=note)
def L(o):return f'L-{o:02X}'
def single(o,cs,body,high,truth):return simple(L(o),o,'legal',cs,body+ret,high,truth=truth)
single(1,[yes],c0,1,'T')
def private(o,cs,pcode,high,slots,params=0,caller=None,types=None,axis='legal',id=None,expect='accept',site=None):
    types=sorted({B,*(a for a,b in slots),*(a for a,b in cs),*(types or [])})
    caller=caller if caller is not None else I(0x32,0)+ret
    return add(id or L(o),o,axis,types,cs,[F('probe',pcode,high,slots,params),T(caller)],expect,site,truth='T' if expect=='accept' else None)
for o in (2,3):
    private(o,[yes],c0+I(3,0)+I(2,0)+ret,1,[(B,'let')])
private(4,[no,yes],c0+I(3,0)+c1+I(4,0)+I(2,0)+ret,1,[(B,'var')])
add(L(5),5,'legal',[B],[yes],[F('helper',c0+ret,1),F('probe',I(0x32,0)+I(5)+c0+ret,1),T(I(0x32,1)+ret)],truth='T')
simple(L(6),6,'legal',[],I(6,0)+ret,env=True,truth='T',note='Use the known-true flag row; snapshot project lock must match this synthetic project.')
simple(L(7),7,'legal',[],I(7,0)+ret,mods=('rule.meta',),env=True,truth='F',note='Use the known-true flag row; M4 MISS is false for known field.')
single(0x10,[nn(1),nn(-1)],c0+I(0x10)+c1+eq,2,'T')
for o,res in [(0x11,7),(0x12,3),(0x13,10),(0x14,2),(0x15,1)]:
    cs=[nn(5),nn(2)];target=nn(res)
    if target not in cs:cs.append(target)
    single(o,cs,c0+c1+I(o)+I(1,cs.index(target))+eq,2,'T')
for o,truth in [(0x18,'F'),(0x19,'T'),(0x1A,'F'),(0x1B,'F'),(0x1C,'T'),(0x1D,'T')]:single(o,[nn(5),nn(2)],c0+c1+I(o),2,truth)
for o in (0x1B,0x1D):simple('L-equal-'+ops[o],o,'boundary',[nn(5)],c0+c0+I(o)+ret,2,truth='T')
single(0x20,[no],c0+I(0x20),1,'T')
for o,left,right,focus,id in [(0x21,no,yes,0x21,L(0x21)),(0x22,yes,no,0x22,L(0x22)),(0x21,yes,no,0x23,L(0x23)),(0x22,no,yes,0x23,'L-23-or')]:
    simple(id,focus,'legal',[left,right],c0+I(o,12)+c1+I(0x23)+ret,2,truth='T' if o==0x22 else 'F')
# Collection constructor fixture. Loader gets only complete ARLB bytes; these raw op templates are not compiled from source.
def collection(id,form,n=1):
    ct={'list':'list<i64>','set':'set<i64>','map':'map<i64,i64>'}[form];ty=sorted([B,N,ct]);cs=[];code=b''
    def lit(v):
        if nn(v) not in cs:cs.append(nn(v))
        return I(1,cs.index(nn(v)))
    for item in range(n):
        code+=lit(item+2)
        if form=='map':code+=lit(item+10)
    code+=I(0x30,ty.index(ct),n)+I(0x31,0x10,255,255)+lit(n)+eq+ret
    add(id,0x30,'legal',ty,cs,[T(code,max(2,n*(2 if form=='map' else 1)))],mods=('std.text',),truth='T')
for form,n,id in [('list',1,L(0x30)),('set',1,'L-30-set'),('map',1,'L-30-map'),('list',0,'L-30-empty')]:collection(id,form,n)
# Independent hand-inputs / expected scalar values for every M2 id. Constants numbered in first encounter order.
def builtin(id,name,mod,inputs,out,t=255,m=255):
    cs=[];code=b''
    def lit(x):
        if x not in cs:cs.append(x)
        return I(1,cs.index(x))
    ty=sorted({B,*(a for a,b in inputs),out[0]})
    for x in inputs:code+=lit(x)
    code+=I(0x31,id,t,m)+lit(out)+eq+ret
    add(name,0x31,'legal',ty,cs,[T(code,max(2,len(inputs)))],mods=(mod,),truth='T')
for k,t in enumerate(('i32','i64','u32','u64'),1):builtin(k,L(0x31) if k==1 else f'LIB-{k:02X}','std.math',[nn(2)],(t,'2'))
builtin(5,'LIB-05','std.math',[('string','7')],nn(7))
builtin(6,'LIB-06','std.math',[nn(12)],('fixed<1>','12'),1)
builtin(7,'LIB-07','std.math',[('fixed<1>','12')],nn(12))
builtin(8,'LIB-08','std.math',[('fixed<1>','12')],('fixed<2>','120'),2,0)
builtin(9,'LIB-09','std.math',[('fixed<1>','12'),('fixed<1>','20')],('fixed<1>','24'),1,0)
builtin(10,'LIB-0A','std.math',[('fixed<1>','12'),('fixed<1>','20')],('fixed<1>','6'),1,0)
builtin(11,'LIB-0B','std.math',[('fixed<1>','12'),('fixed<2>','120')],('i32','0'))
builtin(0x10,'LIB-10','std.text',[('string','a')],nn(1))
builtin(0x11,'LIB-11','std.text',[('string','a')],('bytes','61'))
builtin(0x12,'LIB-12','std.text',[('bytes','61')],('string','a'))
builtin(0x13,'LIB-13','std.text',[('string','a'),('string','b')],('string','ab'))
for k,ct in [(0x20,'list<i64>'),(0x21,'map<i64,i64>'),(0x22,'set<i64>')]:
    ty=sorted([B,N,ct]);cs=[nn(3)]
    if k==0x20:cs.append(nn(0));code=c0+I(0x30,ty.index(ct),1)+c1+I(0x31,k,255,255)+c0+eq
    elif k==0x21:cs.append(nn(8));code=c0+c1+I(0x30,ty.index(ct),1)+c0+I(0x31,k,255,255)+c1+eq
    else:code=c0+I(0x30,ty.index(ct),1)+c0+I(0x31,k,255,255)
    add(f'LIB-{k:02X}',0x31,'legal',ty,cs,[T(code+ret,2)],mods=('std.collections',),truth='T')
private(0x32,[yes],I(2,0)+ret,1,[(B,'param')],1,c0+I(0x32,0)+ret)
single(0x33,[yes],c0,1,'T')
def loop(id,focus,n,mode):
    ty=[B,N,'list<i64>'];cs=[nn(2),yes] if n else [yes];pre=(c0 if n else b'')+I(0x30,2,n);pc=len(pre)
    code=pre+I(0x40,0,1,mode,pc+15)+I(0x41,pc)+I(1,cs.index(yes))+ret
    add(id,focus,'legal',ty,cs,[F('probe',code,1,[(N,'iter')]),T(I(0x32,0)+ret)],truth='T')
loop(L(0x40),0x40,0,0);loop(L(0x41),0x41,1,0);loop('L-40-sample',0x40,1,1)

