from fixture_core import *

# Static single-fault patches. 'site' is [function index, byte PC] of the targeted site,
# not a promise of a particular wire diagnostic path for table/pair/merge errors.
def mut(baseid,id,axis,code,fi,pc,repl,expect,op=None):
    srcop,ty,cs,fs,mods,env,refs=by[baseid];fs=list(fs)
    (name,old,high,slots,params)=fs[fi];new=repl(old)
    assert old!=new
    fs[fi]=F(name,new,high,slots,params)
    return add(id,op or srcop,axis,ty,cs,fs,expect,(fi,pc),mods,env,refs)
def change(baseid,id,axis,fi,pc,piece,expect,op=None):
    return mut(baseid,id,axis,None,fi,pc,lambda b:b[:pc]+piece+b[pc+len(piece):],expect,op)
locations={1:(0,0),2:(0,6),3:(0,3),4:(0,9),5:(1,3),6:(0,0),7:(0,0),0x10:(0,3),
           0x20:(0,3),0x21:(0,3),0x22:(0,3),0x23:(0,11),0x30:(0,3),0x31:(0,3),0x32:(1,3),0x33:(0,3),0x40:(0,5),0x41:(0,18)}
for o in [0x11,0x12,0x13,0x14,0x15,0x18,0x19,0x1A,0x1B,0x1C,0x1D]:locations[o]=(0,6)
for o,fmt in fmts.items():
    fi,pc=locations[o];n=1+struct.calcsize(fmt)
    mut(L(o),f'CUT-{o:02X}','truncated-immediate',None,fi,pc,lambda b,pc=pc,n=n:b[:pc+n-1],'B_TRUNC')
for o in (1,2,3,4,6,7,0x32):
    fi,pc=locations[o];change(L(o),f'P-{o:02X}','bad-immediate',fi,pc,I(o,65535),'B_OPERAND')
for o in (0x21,0x22):
    change(L(o),f'J-{o:02X}','bad-target',0,3,I(o,9),'B_FLOW')
    # Truncate before merge by swapping merge for an otherwise-decodable expression.
    change(L(o),f'J-unpaired-{o:02X}','unpaired-region',0,11,I(0x20),'B_FLOW',o)
change(L(0x30),'P-30','bad-immediate',0,3,I(0x30,65535,1),'B_OPERAND')
change(L(0x31),'P-31','bad-immediate',0,3,I(0x31,255,255,255),'B_OPERAND')
change(L(0x31),'P-t-31','bad-immediate',0,3,I(0x31,1,0,255),'B_OPERAND')
change('LIB-08','P-mode-31','bad-immediate',0,3,I(0x31,8,2,5),'B_OPERAND')
for name,lim,mode,end,expected in [('limit',0,0,20,'B_OPERAND'),('mode',1,2,20,'B_OPERAND'),('end',1,0,7,'B_FLOW')]:
    change(L(0x40),'P-40-'+name,'bad-target' if name=='end' else 'bad-immediate',0,5,I(0x40,0,lim,mode,end),expected)
change(L(0x41),'J-41','bad-target',0,18,I(0x41,9),'B_FLOW')
simple('J-23',0x23,'unpaired-region',[],I(0x23)+ret,expect='B_FLOW',site=(0,0))
simple('J-33',0x33,'early-return',[yes],c0+ret+ret,expect='B_FLOW',site=(0,3))
# Bad per-instruction stack shape: rejects occur before final B4 canonical-pool checks.
for o in [0x10,0x11,0x12,0x13,0x14,0x15,0x18,0x19,0x1A,0x1B,0x1C,0x1D,0x20]:
    arity=1 if o in (0x10,0x20) else 2
    prefix=c0*(arity-1);cs=[yes] if arity==2 else []
    simple(f'U-{o:02X}',o,'underflow',cs,prefix+I(o)+ret,expect='B_STACK',site=(0,len(prefix)))
    if o in (0x18,0x19):cs=[yes,nn(1)];prefix=c0+c1
    else:cs=[nn(1)] if o==0x20 else [yes];prefix=c0*arity
    simple(f'T-{o:02X}',o,'wrong-type',cs,prefix+I(o)+ret,arity,'B_TYPE',(0,len(prefix)))
for o in (0x21,0x22):
    for mode in ('U','T'):
        bad=mode=='T';lead=c0 if bad else b'';cs=[nn(1),yes] if bad else [yes]
        pc=len(lead);code=lead+I(o,pc+9)+(c1 if bad else c0)+I(0x23)+ret
        simple(f'{mode}-{o:02X}',o,'wrong-type' if bad else 'underflow',cs,code,2,'B_TYPE' if bad else 'B_STACK',(0,pc))
for o in (3,4):
    slots=[(B,'var')];prefix=b'' if o==3 else c0+I(3,0)
    for mode in ('U','T'):
        bad=mode=='T';cs=[yes,nn(1)] if (bad and o==4) else ([nn(1)] if bad else ([yes] if o==4 else []))
        p=prefix+((c1 if o==4 else c0) if bad else b'');pc=len(p)
        private(o,cs,p+I(o,0)+I(2,0)+ret,1,slots,axis='wrong-type' if bad else 'underflow',id=f'{mode}-{o:02X}',expect='B_TYPE' if bad else 'B_STACK',site=(0,pc))
private(2,[yes],I(2,0)+I(3,0)+c0+ret,1,[(B,'let')],axis='inactive-local',id='LOCAL-02',expect='B_LOCAL',site=(0,0))
private(4,[yes],c0+I(3,0)+c0+I(4,0)+c0+ret,1,[(B,'let')],axis='readonly-local',id='LOCAL-04',expect='B_LOCAL',site=(0,9))
# Redundant second definition of a let. Position denotes second INIT, not a promise about validator pass implementation.
private(3,[yes],c0+I(3,0)+c0+I(3,0)+I(2,0)+ret,1,[(B,'let')],axis='duplicate-init',id='LOCAL-03',expect='B_LOCAL',site=(0,9))
# DROP must immediately follow a call. No single-fault well-typed CALL can leave zero results;
# the extra-item case puts an extra operand below the call return, then DROP leaves a nonempty stack.
add('STACK-05',5,'extra-stack',[B],[yes],[F('helper',c0+ret,1),F('probe',c0+I(0x32,0)+I(5)+c0+ret,2),T(I(0x32,1)+ret)],'B_STACK',(1,6))
for o in (0x30,0x31):
    for mode in ('U','T'):
        bad=mode=='T';cs=[yes] if bad else [];lead=c0 if bad else b'';pc=len(lead)
        elem=I(0x30,2,1) if o==0x30 else I(0x31,0x01,255,255)
        types=(N,'list<i64>') if o==0x30 else ('i32',)
        simple(f'{mode}-{o:02X}',o,'wrong-type' if bad else 'underflow',cs,lead+elem+ret,1,'B_TYPE' if bad else 'B_STACK',(0,pc),types,() if o==0x30 else ('std.math',))
for mode in ('U','T'):
    bad=mode=='T';cs=[nn(1)] if bad else [];lead=c0 if bad else b'';pc=len(lead)
    private(0x32,cs,I(2,0)+ret,1,[(B,'param')],1,lead+I(0x32,0)+ret,axis='wrong-type' if bad else 'underflow',id=mode+'-32',expect='B_TYPE' if bad else 'B_STACK',site=(1,pc))
simple('U-33',0x33,'underflow',[],ret,expect='B_STACK',site=(0,0))
simple('T-33',0x33,'wrong-type',[nn(1)],c0+ret,expect='B_TYPE',site=(0,3))
simple('STACK-33',0x33,'extra-stack',[yes],c0+c0+ret,2,'B_STACK',(0,6))
# Include proof-bearing structure operands for region and merge boundaries. Some cases intentionally remain planned.
for mode in ('U','T'):
    bad=mode=='T';lead=c0 if bad else b'';pc=len(lead)
    private(0x40,[yes],lead+I(0x40,0,1,0,pc+15)+I(0x41,pc)+c0+ret,1,[(N,'iter')],axis='wrong-type' if bad else 'underflow',id=mode+'-40',expect='B_TYPE' if bad else 'B_STACK',site=(0,pc))
# Independent cross-region shape: two crossing AND_SC ranges, each of whose end points follows a MERGE.
# offsets 0,3,8,11,16,19,20,21; outer ends at 20 (first MERGE), inner ends at 21.
raw=c0+I(0x21,20)+c0+I(0x21,21)+c0+I(0x23)+I(0x23)+ret
simple('FLOW-cross-SC',0x21,'crossing-regions',[yes],raw,3,'B_FLOW',None,note='First diagnostic pc depends on when B4 pairs a crossing region; expected class only pending G0-01 position rule.')
# B4 control checks for ends and opens; first-pass decoding errors still win over CFG errors.
mut(L(0x22),'ORDER-decode-first','first-error',None,0,8,lambda b:b[:3]+I(0x22,9)+b'\xff'+b[9:],'B_OPCODE')
# Corpus metadata includes no real evidence; all accepted blobs can be driven later after build.

