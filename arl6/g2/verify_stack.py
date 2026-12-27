"""Independent B4.1 instruction decoder, B4.2 structure and B4.3 static machine types.

No IR/compiler/evaluator dependency; inspect every instruction even in hidden arms.
"""
from __future__ import annotations
from dataclasses import dataclass
import struct
from .. import data
from ..errors import ArlError

OPS={int(k,16):v for k,v in (pair.split(":") for pair in
 "01:CONST 02:LOAD 03:INIT 04:STORE 05:DROP 06:READ 07:MISS 10:NEG 11:ADD 12:SUB 13:MUL 14:DIV 15:REM 18:EQ 19:NE 1A:LT 1B:LE 1C:GT 1D:GE 20:NOT 21:AND_SC 22:OR_SC 23:MERGE 30:MAKE 31:BUILTIN 32:CALL 33:RET 40:FOR 41:NEXT".split())}
FMTS={o:"<H" for o in (1,2,3,4,6,7,0x32)}|{o:"<I" for o in (0x21,0x22,0x41)}|{0x30:"<HH",0x31:"<BBB",0x40:"<HHBI"}
MATH=frozenset(range(1,12))
TEXT=frozenset(range(0x10,0x14))
COLLECTIONS=frozenset(range(0x20,0x23))
BUILTINS=MATH|TEXT|COLLECTIONS
INTEGERS=frozenset(("i32","i64","u32","u64"))
BOOL="bool"
SC=(0x21,0x22)
STATEMENTS=(3,4,5,0x40,0x41)
@dataclass(frozen=True,slots=True)
class Instruction:
    pc:int
    op:int
    args:tuple[int,...]
    size:int
    @property
    def name(self):return OPS[self.op]
    @property
    def cost_class(self):
        # Symbolic B3/B5 schedule re-derived from the decoded operation;
        # p, q, k and argc are supplied by the independently metered VM.
        op=self.op
        if op in (6,7,0x13,0x41):work="2"
        elif op in (0x14,0x15,0x40):work="3"
        elif op in (0x18,0x19):work="1+p"
        elif op==0x30:work="2+p+k"
        elif op==0x31:work="3+p+q"
        elif op==0x32:work="2+argc"
        else:work="1"
        memory=("256" if op==0x40 else "frame" if op==0x32 else
                "32+P+16*slots" if op==0x30 else
                "32+P" if op==0x31 and self.args[0] in (0x11,0x12,0x13) else "0")
        return work,memory

def ibad(code,fi,pc):
    raise ArlError(code,"verify","arlb/code",function=fi,pc=pc)

def decode(t):
    """Full decode and immediate checks in function/PC order."""
    out=[];count=0
    for fi,f in enumerate(t.f):
        code=t.code[f["offset"]:f["offset"]+f["size"]]
        p=0;ins=[]
        while p<len(code):
            t.guard.tick(1)
            o=code[p]
            if o not in OPS:ibad("B_OPCODE",fi,p)
            fmt=FMTS.get(o,"<");n=1+struct.calcsize(fmt)
            if p+n>len(code):ibad("B_TRUNC",fi,p)
            a=struct.unpack_from(fmt,code,p+1)
            ok=True
            if o==1:ok=a[0]<len(t.c)
            elif o in (2,3,4):ok=a[0]<len(f["locals"])
            elif o in (6,7):ok=a[0]<len(t.project["fields"])
            elif o==0x30:
                ok=a[0]<len(t.types) and a[1]<=4096
                if ok:ok=data.type_parts(t.types[a[0]])[0] in ("list","set","map")
            elif o==0x31:
                id,target,mode=a
                ok=id in BUILTINS
                if ok:
                    ok=(0<=target<=9 if id in (6,8,9,10) else target==255)
                    ok=ok and (0<=mode<=4 if id in (8,9,10) else mode==255)
            elif o==0x32:ok=a[0]<len(t.f)
            elif o==0x40:ok=a[0]<len(f["locals"]) and 1<=a[1]<=4096 and a[2] in (0,1)
            if not ok:ibad("B_OPERAND",fi,p)
            count+=1
            if count>262144:t.error("arlb/code")
            ins.append(Instruction(p,o,a,n));p+=n
        out.append(tuple(ins))
    return tuple(out)

def structure(t,instructions):
    """B4.2 first invalid target/structural event. All functions scanned first."""
    for fi,(f,body) in enumerate(zip(t.f,instructions)):
        starts={x.pc:x for x in body}
        previous={body[i].pc:body[i-1] for i in range(1,len(body))}
        regions=[];for_count=0
        sc_count=0
        for index,x in enumerate(body):
            t.guard.tick(1)
            op=x.op;pc=x.pc
            if op==0x33 and index!=len(body)-1:ibad("B_FLOW",fi,pc)
            if f["kind"]!="fn" and op in STATEMENTS:ibad("B_FLOW",fi,pc)
            # SC RHS may contain only expression instructions. It may not enter
            # a loop, execute a statement, or return out of the active region.
            if sc_count and (op in STATEMENTS or op==0x33):ibad("B_FLOW",fi,pc)
            if op in SC or op==0x40:
                end=x.args[-1]
                close=previous.get(end)
                want=0x23 if op in SC else 0x41
                if end not in starts or end<=pc+x.size or close is None or close.op!=want:
                    ibad("B_FLOW",fi,pc)
                # SC must contain at least a complete right expression; a FOR
                # may be empty and end immediately after matching NEXT.
                if op in SC and close.pc==pc+x.size:ibad("B_FLOW",fi,pc)
                if regions and end>regions[-1][2].pc:ibad("B_FLOW",fi,pc)
                regions.append((x,end,close))
                if op==0x40:for_count+=1
                else:sc_count+=1
                if len(regions)>72 or for_count>8:ibad("B_FLOW",fi,pc)
            elif op in (0x23,0x41):
                if not regions:ibad("B_FLOW",fi,pc)
                opener,end,close=regions[-1]
                if close.pc!=pc or (op==0x23)!=(opener.op in SC):ibad("B_FLOW",fi,pc)
                if op==0x41:
                    if x.args[0]!=opener.pc:ibad("B_FLOW",fi,pc)
                    for_count-=1
                else:sc_count-=1
                regions.pop()
            elif op==5:
                if not index or body[index-1].op not in (0x31,0x32):ibad("B_FLOW",fi,pc)
        if regions or not body or body[-1].op!=0x33:
            if body:ibad("B_FLOW",fi,body[-1].pc)
            t.error(f"arlb/func/{fi}/size","B_FLOW")

def scalar(ty):return len(data.type_parts(ty))==1
def numeric(ty):return ty in INTEGERS or ty.startswith("fixed<")
def signed(ty):return ty in ("i32","i64") or ty.startswith("fixed<")
def coll(ty):return data.type_parts(ty)[0] in ("list","set","map")

def builtin_arity(id):
    if id in (9,10,11,0x13,0x20,0x21,0x22):return 2
    return 1

def builtin_type(id,t,mode,args):
    """M2 independent stack signatures. Return type or None on mismatch."""
    x=args[0]
    if 1<=id<=4:return ("i32","i64","u32","u64")[id-1] if x in INTEGERS else None
    if id==5:return "i64" if x=="string" else None
    if id==6:return f"fixed<{t}>" if x=="i64" else None
    if id==7:return "i64" if x.startswith("fixed<") else None
    if id==8:return f"fixed<{t}>" if x.startswith("fixed<") else None
    if id in (9,10,11):
        if x.startswith("fixed<") and args[1].startswith("fixed<"):
            return "i32" if id==11 else f"fixed<{t}>"
        return None
    if id==0x10:return "i64" if x in ("string","bytes") or coll(x) else None
    if id==0x11:return "bytes" if x=="string" else None
    if id==0x12:return "string" if x=="bytes" else None
    if id==0x13:return x if x in ("string","bytes") and args[1]==x else None
    parts=data.type_parts(x)
    if id==0x20:return parts[1] if parts[0]=="list" and args[1]=="i64" else None
    if id==0x21:return parts[2] if parts[0]=="map" and args[1]==parts[1] else None
    if id==0x22:return BOOL if parts[0] in ("list","set","map") and args[1]==parts[1] else None
    return None

def analyze_types(t,instructions):
    """B4.3 abstract frame stacks, active lexical locals, normalized depth.

    Return used type set and first depth-overflow locations. Only static shapes
    advance; no value semantics or loops are evaluated.
    """
    used=set()
    def mention(ty):
        t.guard.tick(1+len(ty))
        used.add(ty);used.update(data.type_parts(ty)[1:])
    for field in t.project["fields"]:mention(field["type"])
    for c in t.c:mention(t.types[c["type"]])
    for f in t.f:
        mention(t.types[f["result"]])
        for local in f["locals"]:mention(t.types[local["type"]])
    depth_limits=[]
    for fi,(f,body) in enumerate(zip(t.f,instructions)):
        stack=[];peak=0
        # initialized and lexical live slots, global declaration order retained
        # even when an empty region's exit clears its slots.
        live=set(range(f["params"]));next_slot=f["params"]
        sc=[];loops=[]
        types=[t.types[l["type"]] for l in f["locals"]]
        modes=[l["mode"] for l in f["locals"]]
        overflow=None
        def err(code,x):ibad(code,fi,x.pc)
        def floor():return sc[-1] if sc else 0
        def take(n,x,exact=False):
            if len(stack)-floor()<n or (exact and len(stack)!=n):err("B_STACK",x)
            out=stack[-n:] if n else []
            t.guard.tick(1+sum(1+len(v[0]) for v in out))
            if n:del stack[-n:]
            return out
        def put(ty,depth,x):
            nonlocal peak,overflow
            mention(ty)
            stack.append((ty,depth));peak=max(peak,len(stack))
            if peak>256:err("B_STACK",x)
            if depth>64 and overflow is None:overflow=x.pc
        def define(slot,x,mode):
            nonlocal next_slot
            if slot!=next_slot or slot in live or modes[slot] not in mode:err("B_LOCAL",x)
            live.add(slot);next_slot+=1
        for x in body:
            t.guard.tick(1);op=x.op;a=x.args
            if op==1:put(t.types[t.c[a[0]]["type"]],1,x)
            elif op==2:
                if len(stack)>=256:err("B_STACK",x)
                if a[0] not in live:err("B_LOCAL",x)
                put(types[a[0]],1,x)
            elif op in (3,4):
                v=take(1,x,exact=True)[0]
                if v[0]!=types[a[0]]:err("B_TYPE",x)
                if op==3:define(a[0],x,("let","var"))
                elif a[0] not in live or modes[a[0]]!="var":err("B_LOCAL",x)
            elif op==5:take(1,x,exact=True)
            elif op==6:put(t.project["fields"][a[0]]["type"],1,x)
            elif op==7:put(BOOL,1,x)
            elif op in (0x10,0x20):
                (v,)=take(1,x)
                if (not signed(v[0])) if op==0x10 else (v[0]!=BOOL):err("B_TYPE",x)
                put(v[0],v[1]+1,x)
            elif op in (0x11,0x12,0x13,0x14,0x15,0x18,0x19,0x1a,0x1b,0x1c,0x1d):
                u,v=take(2,x);ty=u[0]
                if ty!=v[0]:err("B_TYPE",x)
                if op in (0x18,0x19):ok=scalar(ty)
                elif op in (0x13,0x14,0x15):ok=ty in INTEGERS
                else:ok=numeric(ty)
                if not ok:err("B_TYPE",x)
                put(BOOL if op>=0x18 else ty,1+max(u[1],v[1]),x)
            elif op in SC:
                # Left expression stays at stack[-1]. It must not be an outer
                # region's protected value; MERGE is the sole legal consumption.
                if len(stack)-floor()<1:err("B_STACK",x)
                if stack[-1][0]!=BOOL:err("B_TYPE",x)
                sc.append(len(stack))
            elif op==0x23:
                incoming=sc.pop()
                if len(stack)!=incoming+1:err("B_STACK",x)
                u,v=take(2,x)
                if u[0]!=BOOL or v[0]!=BOOL:err("B_TYPE",x)
                put(BOOL,1+max(u[1],v[1]),x)
            elif op==0x30:
                ty=t.types[a[0]];parts=data.type_parts(ty);n=a[1]
                count=n*2 if parts[0]=="map" else n
                vals=take(count,x)
                for i,v in enumerate(vals):
                    if v[0]!=parts[1+i%2] if parts[0]=="map" else v[0]!=parts[1]:err("B_TYPE",x)
                put(ty,1+max((v[1] for v in vals),default=0),x)
            elif op==0x31:
                vals=take(builtin_arity(a[0]),x)
                target=builtin_type(*a,[v[0] for v in vals])
                if target is None:err("B_TYPE",x)
                put(target,1+max((v[1] for v in vals),default=0),x)
            elif op==0x32:
                callee=t.f[a[0]]
                vals=take(callee["params"],x)
                expected=[t.types[l["type"]] for l in callee["locals"][:callee["params"]]]
                if [v[0] for v in vals]!=expected:err("B_TYPE",x)
                put(t.types[callee["result"]],1+max((v[1] for v in vals),default=0),x)
            elif op==0x33:
                v=take(1,x,exact=True)[0]
                if v[0]!=t.types[f["result"]]:err("B_TYPE",x)
            elif op==0x40:
                v=take(1,x,exact=True)[0];parts=data.type_parts(v[0])
                if parts[0] not in ("list","set","map") or types[a[0]]!=parts[1]:err("B_TYPE",x)
                t.guard.tick(len(live)+1)
                before=set(live);define(a[0],x,("iter",))
                loops.append(before)
            elif op==0x41:
                if stack:err("B_STACK",x)
                live=loops.pop()
            else:raise AssertionError("decoded opcode not handled")
        if next_slot!=len(types):t.error(f"arlb/func/{fi}/locals/{next_slot}","B_LOCAL")
        if peak!=f["maxStack"]:t.error(f"arlb/func/{fi}/maxStack","B_STACK")
        if overflow is not None:depth_limits.append((fi,overflow))
    return used,depth_limits

