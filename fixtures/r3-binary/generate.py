"""Static N3 fixture authoring; manual diagnoses, no compiler/verifier/VM execution."""
from __future__ import annotations
import copy, hashlib, json, pathlib, struct
from collections import Counter

HERE=pathlib.Path(__file__).resolve().parent
ROOT=HERE.parent
R2=ROOT/"r2"
OPS={int(k,16):v for k,v in (pair.split(":") for pair in
 "01:CONST 02:LOAD 03:INIT 04:STORE 05:DROP 06:READ 07:MISS 10:NEG 11:ADD 12:SUB 13:MUL 14:DIV 15:REM 18:EQ 19:NE 1A:LT 1B:LE 1C:GT 1D:GE 20:NOT 21:AND_SC 22:OR_SC 23:MERGE 30:MAKE 31:BUILTIN 32:CALL 33:RET 40:FOR 41:NEXT".split())}
OPNUM={name:code for code,name in OPS.items()}
FMTS={o:"<H" for o in (1,2,3,4,6,7,0x32)}|{o:"<I" for o in (0x21,0x22,0x41)}|{0x30:"<HH",0x31:"<BBB",0x40:"<HHBI"}
def J(x):return json.dumps(x,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode("utf-8")
def H(b):return "sha256:"+hashlib.sha256(b).hexdigest()
def read(p):return json.loads(p.read_bytes())
def rows(p):return [json.loads(x) for x in p.read_bytes().splitlines()]
def write(name,body):
    with (HERE/name).open("xb") as f:f.write(body)
def write_rows(name,rs):write(name,b"".join(J(r)+b"\n" for r in rs))
def d(code,path="arlb/code",byte=None,fi=None,pc=None):
    return {"phase":"verify","code":code,"path":path,"byte":byte,"function":fi,"pc":pc}
def split(raw):
    total,*sizes=struct.unpack_from("<6I",raw,8); off=32; sections=[]; starts=[]
    for n in sizes:starts.append(off);sections.append(raw[off:off+n]);off+=n
    assert off==total==len(raw) and raw[:4]==b"ARLB"
    m,c,f,r=(json.loads(x) for x in sections[:4]);return m,c,f,r,sections[4],sections,starts
def inspect(raw):
    m,c,fs,r,code,sections,starts=split(raw)
    traces=[]
    for i,f in enumerate(fs):
        b=code[f["offset"]:f["offset"]+f["size"]];p=0;trace=[]
        while p<len(b):
            o=b[p];fmt=FMTS.get(o,"<");size=1+struct.calcsize(fmt)
            if o not in OPS:
                trace.append({"pc":p,"op":f"0x{o:02x}","error":"B_OPCODE","bytes":b[p:p+1].hex()});break
            if p+size>len(b):
                trace.append({"pc":p,"op":OPS[o],"error":"B_TRUNC","bytes":b[p:].hex(),"required_bytes":size});break
            trace.append({"pc":p,"op":OPS[o],"args":list(struct.unpack_from(fmt,b,p+1)),"bytes":b[p:p+size].hex()});p+=size
        traces.append({"function":i,"name":f["name"],"maxStack":f["maxStack"],"locals":f["locals"],"instructions":trace})
    return m,c,fs,r,sections,starts,traces

# Manually located expected operations—not focus_site and not a verifier.
# Format: id:(function,pc,opcode,explicit derivation)
MANUAL={
 "B4-opcode":(0,0,"0xff","Unassigned FF is the first CODE byte."),
 "B4-trunc":(0,0,"READ","READ needs 3 bytes; function contains only 06 00."),
 "B4-index":(0,0,"READ","READ index 1 with exactly one declared field (valid index 0)."),
 "B4-under":(0,0,"NOT","Entry stack empty, NOT needs one bool."),
 "B4-ret":(0,3,"NOT","READ @0 pushes one bool, last instruction NOT @3, no terminal RET."),
 "B4-merge":(0,3,"MERGE","READ @0, no active SC opener before MERGE @3."),
 "B4-type":(0,3,"NEG","READ field0 pushes bool; NEG requires signed integer/fixed."),
 "B4-jump":(0,3,"AND_SC","Declared end=10 is inside READ immediate @8..10; valid boundaries 0,3,8,11,12."),
 "B4-hidden":(0,8,"0xff","OR_SC @3 (end12) cannot hide FF @8; decode entire right arm."),
 "J-21":(0,3,"AND_SC","Declared end9 lies in CONST operand @8..10; opener owns target."),
 "J-22":(0,3,"OR_SC","Declared end9 lies in CONST operand @8..10; opener owns target."),
 "J-unpaired-21":(0,3,"AND_SC","Declared end12; instruction immediately preceding end is NOT@11, not MERGE. Opener is first invalid declared target."),
 "J-unpaired-22":(0,3,"OR_SC","Declared end12; instruction immediately preceding end is NOT@11, not MERGE. Opener is first invalid declared target."),
 "P-40-end":(0,5,"FOR","MAKE @0..4; FOR end7 inside its immediate @5..14."),
 "J-41":(0,18,"NEXT","FOR @8 end23 has NEXT@18 before end; NEXT.open=9 is not the active FOR pc8. End-point slot is correctly a NEXT; wrong backref belongs to NEXT."),
 "J-23":(0,0,"MERGE","Entry MERGE without SC opener."),
 "J-33":(0,3,"RET","CONST@0; RET@3 followed by RET@4, first RET is not the terminal instruction."),
 "LOCAL-02":(0,0,"LOAD","Slot0 let inactive; INIT only follows at @3."),
 "LOCAL-04":(0,9,"STORE","At INIT@3 slot0 let becomes live; STORE at @9 may write only var."),
 "LOCAL-03":(0,9,"INIT","Slot0 defined at INIT@3; second INIT at @9 duplicates definition."),
 "STACK-05":(1,6,"DROP","f1 CONST@0 plus zero-arg CALL@3 gives two bool; DROP pops one leaving one instead of empty statement stack."),
 "FLOW-cross-SC":(0,11,"AND_SC","Outer opener@3 declares end20 (MERGE@19); nested opener@11 declares end21 (MERGE@20). First nested opener crosses active outer end20."),
 "ORDER-decode-first":(0,8,"0xff","OR_SC @3 has bad end9; earlier B4.1 full decode sees FF@8 before B4.2 pairing."),
 "LINK-06-pure":(0,0,"READ","f0 probe is ordinary fn; READ field0 forbidden there; later condition READ permitted."),
 "LINK-07-import":(0,0,"MISS","f0 condition MISS field0 type bool valid, but module has no rule.meta import."),
 "LINK-32-target":(0,0,"CALL","CALL index1 points to condition f1 check.yes, not ordinary function."),
 "CYCLE-32":(0,0,"CALL","DFS f0 first: its edge @0 to f0 is first back edge, closed self loop."),
 "PEND-23-rhs":(0,11,"MERGE","SC structure valid; right arm pushes i64; MERGE requires two bool."),
 "PEND-41-body-stack":(0,21,"NEXT","FOR source single list at @8; body CONST@18 leaves one bool when NEXT expects empty baseline."),
 "PEND-05-adjacency":(0,3,"DROP","Previous opcode is CONST@0, not CALL or BUILTIN; statement adjacency fails.")
}
# For immediate groups, use the single offending operation located by explicit op name.
for k,fi,pc,op,basis in [
 ("P-01",0,0,"CONST","constant index 65535 >= pool length 1"),
 ("P-02",0,6,"LOAD","slot index 65535 >= slot count 1"),
 ("P-03",0,3,"INIT","slot index 65535 >= slot count 1"),
 ("P-04",0,9,"STORE","slot index 65535 >= slot count 1"),
 ("P-06",0,0,"READ","field index 65535 >= field count 1"),
 ("P-07",0,0,"MISS","field index 65535 >= field count 1"),
 ("P-32",1,3,"CALL","function index 65535 >= FUNC length 2"),
 ("P-30",0,3,"MAKE","type index 65535 >= META.types length 3"),
 ("P-31",0,3,"BUILTIN","builtin id 255 not allocated"),
 ("P-t-31",0,3,"BUILTIN","to_i32 id1 has t=0 instead of unused FF"),
 ("P-mode-31",0,3,"BUILTIN","rescale id8 mode5 outside allowed 0..4"),
 ("P-40-limit",0,5,"FOR","limit=0 outside 1..4096"),
 ("P-40-mode",0,5,"FOR","mode=2 outside 0/1")]:
    MANUAL[k]=(fi,pc,op,basis)
# All CUT faults are independently located using raw decoded truncated op and length.
CUTS={f"CUT-{o:02X}":OPS[o] for o in FMTS}
for code in [0x10,0x11,0x12,0x13,0x14,0x15,0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x20]:
    op=OPS[code];unary=code in (0x10,0x20)
    MANUAL[f"U-{code:02X}"]=(0,0 if unary else 3,op,"Entry stack empty, unary requires 1." if unary else "Only CONST bool@0 precedes op; binary requires 2.")
    wrong="i64 instead of bool" if code==0x20 else "bool instead of signed numeric/fixed" if code==0x10 else "bool,i64 not same type" if code in (0x18,0x19) else "bool,bool not numeric operands"
    MANUAL[f"T-{code:02X}"]=(0,3 if unary else 6,op,"CONST operands are "+wrong+".")
for code in (0x21,0x22):
    op=OPS[code]
    MANUAL[f"U-{code:02X}"]=(0,0,op,"SC opener has empty stack, needs a bool left operand.")
    MANUAL[f"T-{code:02X}"]=(0,3,op,"CONST i64@0; SC opener needs bool left operand.")
for k,fi,pc,op,basis in [
 ("U-03",0,0,"INIT","var slot0 definition with empty stack"),
 ("T-03",0,3,"INIT","slot0 bool, CONST i64"),
 ("U-04",0,6,"STORE","INIT@3 consumed last value; STORE@6 empty"),
 ("T-04",0,9,"STORE","slot0 live bool var, CONST i64@6"),
 ("U-30",0,0,"MAKE","target list<i64>, n=1, stack empty"),
 ("T-30",0,3,"MAKE","target list<i64>, n=1, CONST bool"),
 ("U-31",0,0,"BUILTIN","to_i32 requires one integer, empty stack"),
 ("T-31",0,3,"BUILTIN","to_i32 requires integer, supplied bool"),
 ("U-32",1,0,"CALL","callee f0 takes one bool, caller f1 stack empty"),
 ("T-32",1,3,"CALL","callee f0 takes bool, caller f1 pushes i64"),
 ("U-33",0,0,"RET","frame exit empty instead of one bool"),
 ("T-33",0,3,"RET","return declared bool; actual i64"),
 ("STACK-33",0,6,"RET","two bool present at frame exit, must be exactly one"),
 ("U-40",0,0,"FOR","entry empty; FOR requires one collection"),
 ("T-40",0,3,"FOR","entry has bool; FOR requires collection")]:
    MANUAL[k]=(fi,pc,op,basis)

def find_field_byte(section,start,key,encoded):
    pattern=b'"'+key.encode()+b'":'+encoded
    assert section.count(pattern)==1,pattern
    return start+section.index(pattern)+len(pattern)-len(encoded)
def no_exec():
    return {"expected_rule_invocations":0,"expected_authorize_invocations":0,"expected_snapshot_requests":0,"expected_vm_steps":0,"actual":"not_run"}

def existing():
    out=[]
    for group in ("binary","supplemental-binary"):
        for x in rows(R2/(group+".jsonl")):
            if x["expect"]=="accept":continue
            id=x["id"];raw=bytes.fromhex(x["hex"]); code=x["expect"]
            # The archived focus metadata is deliberately never read.
            total,*sizes=struct.unpack_from("<6I",raw,8)
            if id in ("B4-magic","B4-tail","B4-length","B4-section"):
                if id=="B4-magic":
                    assert raw[:4]==b"ZRLB";e=d(code,"arlb/header/magic",0);basis="magic ZRLB differs from ARLB at first header byte."
                elif id in ("B4-tail","B4-length"):
                    assert abs(len(raw)-total)==1;e=d(code,"arlb/header/total",8)
                    basis=f"actual {len(raw)} bytes versus declared total {total}; first total-length inconsistency."
                else:
                    assert sizes[0]==0xffffffff and len(raw)==total;e=d(code,"arlb/header/meta_size",12)
                    basis="META length 4294967295 exceeds available bytes immediately at first section."
                observed={"raw_magic":raw[:4].hex(),"raw_length":len(raw),"declared_total":total,"section_lengths":sizes}
                clause="B4.1 header"
            else:
                m,c,fs,rs,sections,starts,tr=inspect(raw)
                if id=="B4-height":
                    assert fs[0]["maxStack"]==2 and [o["op"] for o in tr[0]["instructions"]]==["READ","RET"]
                    e=d(code,"arlb/func/0/maxStack",find_field_byte(sections[2],starts[2],"maxStack",b"2"))
                    basis="READ@0 raises height to1; RET@3 consumes it. FUNC[0].maxStack=2 mismatches recomputed peak1."
                    clause="B4.3 table"
                elif id=="B4-keys":
                    assert rs[0]["fields"]==[] and tr[0]["instructions"][0]["args"]==[0] and len(m["project"]["fields"])==1
                    e=d(code,"arlb/rule/0/fields",find_field_byte(sections[3],starts[3],"fields",b"[]"))
                    basis="RULE[0] lists no fields; condition f0 READ field0. Per-rule inferred refs={0}; identify RULE field set rather than treating valid READ as bad."
                    clause="B4.4 refs"
                elif id in CUTS:
                    cuts=[(t["function"],i) for t in tr for i in t["instructions"] if i.get("error")=="B_TRUNC"]
                    assert len(cuts)==1 and cuts[0][1]["op"]==CUTS[id]
                    fi,op=cuts[0];e=d(code,fi=fi,pc=op["pc"]);basis=f"{op['op']} requires {op['required_bytes']} total bytes; function ends after {len(bytes.fromhex(op['bytes']))} at {op['pc']}."
                    clause="B4.1 decode"
                else:
                    fi,pc,op,basis=MANUAL[id]
                    found=[o for o in tr[fi]["instructions"] if o["pc"]==pc]
                    assert len(found)==1 and found[0]["op"]==op,(id,found,op)
                    if code=="B_OPCODE": assert found[0]["error"]==code
                    e=d(code,fi=fi,pc=pc)
                    clause={"B_OPCODE":"B4.1 decode","B_TRUNC":"B4.1 decode","B_OPERAND":"B4.1 immediate","B_FLOW":"B4.2 structure",
                        "B_STACK":"B4.3 stack","B_TYPE":"B4.3 type","B_LOCAL":"B4.3 local","B_LINK":"B4.4 link","B_CYCLE":"B4.4 DAG"}[code]
                observed={"types":m["types"],"constants":c,"functions":tr,"declared_rule_fields":[r["fields"] for r in rs]}
            assert e["code"]==code
            if id in ("U-40","PEND-23-rhs","PEND-41-body-stack","PEND-05-adjacency"):
                prior=x["diagnostic_expect"];assert all(e[k]==prior[k] for k in ("code","function","pc","phase"))
            out.append({"id":id,"origin_group":group,"r2_artifact_sha256":H(raw),"diagnostic_expect":e,"clause":clause,
                        "manual_basis":basis,"observed_bytes_and_tables":observed,**no_exec()})
    assert len(out)==107 and len({x["id"] for x in out})==107
    return out

# New fixtures: hand assemble small static synthetic programs without a compiler.
def I(name,*args):
    op=OPNUM[name];return bytes([op])+struct.pack(FMTS.get(op,"<"),*args)
BASE=read(R2/"project.json")
B="bool";N="i64";L="list<i64>"
def F(name,code,peak=1,slots=(),params=0,mod=0,export=False,result=B,kind="fn"):
    return dict(name=name,code=code,peak=peak,slots=slots,params=params,mod=mod,export=export,result=result,kind=kind)
def T(code,peak=1):return F("check.yes",code,peak,kind="test")
def const(i):return I("CONST",i)
ret=I("RET");yes=(B,True);integer=(N,"2")
def pack(case,types,constants,fs,imports=(),fields=False,rule_fields=None,extra_mod=False,rule_mutate=None):
    p=copy.deepcopy(BASE)
    assert p["semantics"]=="arl/0.6-r2" and p["schema"]=="arl.project/2"
    p["semantics"]="arl/0.6-r3"
    p["modules"][0]["digest"]=H(("ARL.r3.opaque.fixture:"+case+":lab.main").encode())
    p["modules"][0]["imports"]=[{"path":k,"alias":k.split(".")[-1]} for k in sorted(imports,key=lambda x:x.split(".")[-1])]
    if extra_mod:
        p["modules"].append({"path":"lib.helper","version":"1","digest":H(("ARL.r3.opaque.fixture:"+case+":lib.helper").encode()),"style":"snake_case","imports":[]})
    if not fields:p["fields"]=[]
    types=sorted(set(types));t=types.index
    table=[];code=b""
    for fn in fs:
        table.append(dict(module=fn["mod"],name=fn["name"],kind=fn["kind"],export=fn["export"],params=fn["params"],
          locals=[{"type":t(ty),"mode":mode} for ty,mode in fn["slots"]],result=t(fn["result"]),maxStack=fn["peak"],offset=len(code),size=len(fn["code"])))
        code+=fn["code"]
    r=[{"id":"check","guard":None,"branches":[{"label":"yes","test":len(fs)-1,"outcome":{"verdict":"normal","reason":"set"}}],
       "otherwise":{"verdict":"abnormal","reason":"clear"},"uncertain":{"verdict":"unknown","reason":"unavailable"},
       "fields":([0] if fields else []) if rule_fields is None else rule_fields}]
    if rule_mutate is not None:rule_mutate(r)
    zones=[J({"project":p,"types":types}),J([{"type":t(ty),"value":v} for ty,v in constants]),J(table),J(r),code]
    return struct.pack("<4s4B6I",b"ARLB",1,0,6,1,32+sum(map(len,zones)),*(len(z) for z in zones))+b"".join(zones)
NEW=[]
def add(id,raw,code=None,fi=None,pc=None,op=None,basis="",truth=None,table=None,coverage=None,focus=None):
    m,c,fs,rs,zones,starts,tr=inspect(raw)
    if table is not None:
        section,key,value,path=table
        e=d(code,path,find_field_byte(zones[section],starts[section],key,value))
    elif code is not None:
        e=d(code,fi=fi,pc=pc)
        assert any(i["pc"]==pc and i["op"]==op for i in tr[fi]["instructions"]),(id,tr,pc,op)
    else:e=None
    row={"id":id,"hex":raw.hex(),"sha256":H(raw),"expect":"accept" if e is None else code,
       "diagnostic_expect":e,"manual_basis":basis,"focus":focus or op,"actual":"not_run",
       "observable_at_verify_only":{"expected_rule_invocations":0,"expected_authorize_invocations":0,"expected_snapshot_requests":0,"expected_vm_steps":0},
       "synthetic_source_lock":"opaque; never claim compiled/source audit",
       "project":H(J(m["project"]))}
    if e:row["expected_rule_invocations"]=0
    if truth is not None:row["synthetic_branch_truth_if_later_executed"]=truth
    if coverage is not None:row["expected_coverage_if_later_executed"]=coverage
    NEW.append(row)
def new_cases():
    # N1 normalized expression depth, not stack height or source parentheses.
    for n in (63,64):
        id=f"R3-DEPTH-{n+1}";code=const(0)+I("NOT")*n+ret;raw=pack(id,[B],[yes],[T(code)])
        add(id,raw,"B_LIMIT" if n==64 else None,0,66,"NOT",
            f"CONST depth1 at pc0; {n} NOTs, each adds1, final depth{n+1}; peak remains1.",
            "F" if n==63 else None,focus="NOT")
    for n in (16,17):
        id=f"R3-PARAMS-{n}";raw=pack(id,[B],[yes],[F("probe",I("LOAD",0)+ret,slots=[(B,"param")]*n,params=n),T(const(0)*n+I("CALL",0)+ret,n)])
        add(id,raw,"B_LIMIT" if n==17 else None,basis=f"f0.params={n} and {n} matching canonical param slots. Test passes exactly {n} bool; peak {n}. L3 maximum16.",truth="T" if n==16 else None,
            table=(2,"params",b"17","arlb/func/0/params") if n==17 else None,focus="CALL")
    # SC right side consumes the protected left then restores type/height: same final
    # type and otherwise valid structure are insufficient.
    id="R3-SC-prefix-consume";raw=pack(id,[B],[yes],[T(const(0)+I("AND_SC",13)+I("NOT")+const(0)+I("MERGE")+ret,2)])
    add(id,raw,"B_STACK",0,8,"NOT","SC@3 protects the entry prefix [bool]; NOT@8 consumes it. Later CONST makes same final height/type but cannot cure the prefix consumption.",focus="AND_SC")
    id="R3-SC-prefix-control";raw=pack(id,[B],[yes,(B,False)],[T(const(0)+const(1)+I("AND_SC",15)+const(0)+I("MERGE")+I("EQ")+ret,3)])
    add(id,raw,basis="At SC@6 protect [T,F]; RHS CONST adds a bool only; MERGE@14 reduces left+rhs, keeps earlier prefix T; EQ@15 compares T against F. Peak on static full path3.",truth="F",focus="AND_SC")
    # Loop exit kills iter and body-local; an empty source is not a proof of body legality.
    mk=I("MAKE",2,0)
    first=mk+I("FOR",0,1,0,26)+const(0)+I("INIT",1)+I("NEXT",5)
    for name,tail,pc,basis in [
      ("R3-LOCAL-after-loop",I("LOAD",1)+ret,26,"At FOR exit@26, body-local slot1 is inactive. LOAD1 after loop cannot rely on a completed iteration."),
      ("R3-LOCAL-iter-after",I("LOAD",0)+const(1)+I("EQ")+ret,26,"At FOR exit@26, iter slot0 inactive. LOAD0 before an otherwise typed comparison.")]:
        slots=[(N,"iter"),(B,"let")]
        raw=pack(name,[B,N,L],[yes,integer] if name.endswith("iter-after") else [yes],[F("probe",first+tail,2 if name.endswith("iter-after") else 1,slots=slots),T(I("CALL",0)+ret)])
        add(name,raw,"B_LOCAL",0,pc,"LOAD",basis,focus="LOAD")
    for legal in (False,True):
        id="R3-LOCAL-sibling-"+("control" if legal else "escape")
        body=const(0) if legal else I("LOAD",1)
        tail=mk+I("FOR",2,1,0,52)+body+I("INIT",3)+I("NEXT",31)+const(0)+ret
        raw=pack(id,[B,N,L],[yes],[F("probe",first+tail,slots=[(N,"iter"),(B,"let"),(N,"iter"),(B,"let")]),T(I("CALL",0)+ret)])
        add(id,raw,None if legal else "B_LOCAL",0,41,"LOAD",("Sibling second loop initializes its own slot using CONST; first loop locals remain inactive." if legal else "First loop body slot1 is dead after exit@26; second loop starts FOR@31; LOAD1@41 in different lexical region is inactive."),
            "T" if legal else None,focus="LOAD")
    id="R3-FOR-empty-bad-opcode";raw=pack(id,[B,N,L],[yes],[F("probe",mk+I("FOR",0,1,0,21)+b"\xff"+I("NEXT",5)+const(0)+ret,slots=[(N,"iter")]),T(I("CALL",0)+ret)])
    add(id,raw,"B_OPCODE",0,15,"0xff","MAKE n0 predicts zero dynamic iterations, but body starts unallocated FF@15 and static decode must cover all bytes.",focus="FOR")
    for legal in (False,True):
        id="R3-FOR-empty-body-"+("control" if legal else "type")
        code=mk+I("FOR",0,1,0,27)+const(0)+I("NOT" if legal else "NEG")+I("INIT",1)+I("NEXT",5)+const(0)+ret
        raw=pack(id,[B,N,L],[yes],[F("probe",code,slots=[(N,"iter"),(B,"let")]),T(I("CALL",0)+ret)])
        add(id,raw,None if legal else "B_TYPE",0,18,"NEG",
            "CONST bool then NOT is well typed in empty body; static body must be verified and skipped dynamically." if legal else "CONST bool@15 in empty body, NEG@18 needs signed/fixed. Static type error despite zero iterations.",
            "T" if legal else None,coverage={"scope":"full","total":0,"selected":0,"done":0} if legal else None,focus="FOR")
    # Same typed stack, missing declaration import vs well-formed imported case.
    for legal in (False,True):
        id="R3-BUILTIN-"+("import-control" if legal else "unimported")
        raw=pack(id,[B,"i32",N],[integer,("i32","2")],[T(const(0)+I("BUILTIN",1,255,255)+const(1)+I("EQ")+ret,2)],imports=["std.math"] if legal else [])
        add(id,raw,None if legal else "B_LINK",0,3,"BUILTIN",
            "to_i32 valid typed integer argument, required std.math import "+("present." if legal else "absent in containing module."),"T" if legal else None,focus="BUILTIN")
    for legal in (False,True):
        id="R3-CALL-cross-"+("export-control" if legal else "private")
        raw=pack(id,[B],[yes],[F("hidden",const(0)+ret,mod=1,export=legal),T(I("CALL",0)+ret)],
                 imports=["lib.helper"],extra_mod=True)
        add(id,raw,None if legal else "B_LINK",1,0,"CALL",
            "f0 belongs to imported module lib.helper; condition in lab.main calls it. Target export="+str(legal).lower()+".",
            "T" if legal else None,focus="CALL")
    id="R3-DAG-two-edge";raw=pack(id,[B],[],[F("alpha",I("CALL",1)+ret),F("beta",I("CALL",0)+ret),T(I("CALL",0)+ret)])
    add(id,raw,"B_CYCLE",1,0,"CALL","DFS starts f0 alpha; f0@0→f1; f1@0→f0 gray is first back edge, independent of caller test.",focus="CALL")
    id="R3-REFS-project-union";raw=pack(id,[B],[yes],[T(const(0)+ret)],fields=True,rule_fields=[])
    add(id,raw,"B_REFS",basis="Project.fields contains flag index0, RULE0.fields=[] equals inferred no reads, but union of all rules [] differs from project field list.",
        table=(0,"fields",J(BASE["fields"]),"arlb/meta/project/fields"),focus="READ")
    # Two complementary crossed-table checks: wrong target function role and an unused
    # test function use no illegal instructions and are detected before authorization.
    id="R3-RULE-target-role";raw=pack(id,[B],[yes],[F("probe",const(0)+ret),T(const(0)+ret)],rule_mutate=lambda r:r[0]["branches"][0].update(test=0))
    add(id,raw,"B_LINK",basis="RULE0.branch0.test index0 is in range yet FUNC0.kind=fn (normal function), not condition test. Also leaves FUNC1 orphan; first RULE role mismatch wins.",
        table=(3,"test",b"0","arlb/rule/0/branches/0/test"),focus="CALL")
    return NEW

if __name__=="__main__":
    old=existing();new=new_cases()
    assert len({x["id"] for x in new})==len(new) and not ({x["id"] for x in old}&{x["id"] for x in new})
    oldmt=rows(R2/"coverage-reference.jsonl")
    # Effective matrix includes stable original names (PEND is historical ID only);
    # attach all relevant new vectors and all existing per-case first-diagnostic pointers.
    by_old={x["id"]:x for x in old}
    for m in oldmt:
        selected=set()
        for key,val in m.items():
            if type(val) is list:
                selected|={v for v in val if type(v) is str}
        m["diagnostic_bindings"]={v:by_old[v]["diagnostic_expect"] for v in sorted(selected&by_old.keys())}
        m["r3_additional"]=[{"id":x["id"],"expect":x["expect"],"diagnostic_expect":x["diagnostic_expect"]} for x in new if x["focus"]==m["name"]]
        m["physical_run"]="not_run";m["semantic_identity"]="arl/0.6-r3"
    assert len(oldmt)==29 and len({m["opcode"] for m in oldmt})==29
    assert all(any(x["id"]==r["id"] for m in oldmt for x in m["r3_additional"]) for r in new)
    write_rows("diagnostics.jsonl",old);write_rows("added.jsonl",new);write_rows("matrix.jsonl",oldmt)
    print("existing negatives",len(old),Counter(r["diagnostic_expect"]["code"] for r in old))
    print("added",len(new),Counter(r["expect"] for r in new),"matrix",len(oldmt),"runtime=not_run")
