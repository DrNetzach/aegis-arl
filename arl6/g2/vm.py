"""G2-24: independent, metered ARLB stack machine.

Only the G2 host's one-use authorized context enters this module. No AST,
G1 reference values, source evaluation, loader callback, filesystem or I/O.
All actual language events go through the B5 Meter before state mutation.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from collections.abc import Mapping
import time
from threading import Lock
from weakref import WeakKeyDictionary, ReferenceType, ref

from ..errors import ArlError
from ..data import thaw, _freeze
from . import library, host
from .meter import Meter
from .verifier import is_verified

# Actual stack operands, not compiler-only t/m.
_ARITY = {**{i:1 for i in range(0x01,0x09)},0x09:2,0x0A:2,0x0B:2,
          0x10:1,0x11:1,0x12:1,0x13:2,0x20:2,0x21:2,0x22:2}
_BINARY={0x11:"+",0x12:"-",0x13:"*",0x14:"/",0x15:"%",
         0x18:"==",0x19:"!=",0x1A:"<",0x1B:"<=",0x1C:">",0x1D:">="}
_UNARY={0x10:"-",0x20:"not"}
_EMPTY=object()


@dataclass(slots=True)
class _Logic:
    op: int
    end: int
    protected: int


@dataclass(slots=True)
class _Loop:
    opener: int
    body: int
    end: int
    slot: int
    source: library.Value
    alive: tuple[bool,...]
    coverage: dict


@dataclass(slots=True)
class _Frame:
    function: int
    locals: list
    pc: int=0
    stack: list=field(default_factory=list)
    logic: list=field(default_factory=list)
    loops: list=field(default_factory=list)


def _execute_error(code, function=None, pc=None, path="arlb/code"):
    return ArlError(code,"execute",path,function=function,pc=pc)


class _Machine:
    def __init__(self,inputs,meter,on_deadline=None):
        self.input=inputs
        self.p=inputs.verified
        self.meter=meter
        self.on_deadline=on_deadline
        if not is_verified(self.p):
            raise ArlError("P_DENIED","authorize","project")
        self.types=self.p.types
        self.funcs=self.p.funcs
        self.rules=self.p.rules
        self.fields=tuple(item["key"] for item in inputs.project["fields"])
        self.versions={row["id"]:row["version"] for row in inputs.project["rules"]}
        self.instructions=None
        self.rows=[]
        self.current=None
        self.reads=set()
        self.constants=None

    def _fail(self,fr,code="E_INTERNAL"):
        raise _execute_error(code,fr.function,fr.pc)

    def _type(self,fr,index):
        if type(index) is not int or not 0<=index<len(self.types): self._fail(fr)
        return self.types[index]

    def _peek(self,fr,count,*,merge=False):
        # A right expression cannot consume any part of the left SC prefix.
        floor=fr.logic[-1].protected if fr.logic and not merge else 0
        if count<0 or len(fr.stack)-count<floor: self._fail(fr)
        return tuple(fr.stack[-count:]) if count else ()

    def _take(self,fr,count):
        self._peek(fr,count)
        if count:
            del fr.stack[-count:]

    def _push(self,fr,v):
        if type(v) is not library.Value or len(fr.stack)>=self.funcs[fr.function]["maxStack"]:
            self._fail(fr)
        fr.stack.append(v)

    def _slot(self,fr,i):
        if type(i) is not int or not 0<=i<len(fr.locals): self._fail(fr)
        return self.funcs[fr.function]["locals"][i]

    def _check_value(self,fr,v,index):
        if type(v) is not library.Value or v.type!=self._type(fr,index):
            self._fail(fr)

    def _buffer(self,fi,params):
        f=self.funcs[fi]
        fr=_Frame(fi,[_EMPTY]*len(f["locals"]))
        if len(params)!=f["params"]:
            self._fail(fr)
        for i,v in enumerate(params):
            slot=f["locals"][i]
            if slot["mode"]!="param": self._fail(fr)
            self._check_value(fr,v,slot["type"])
            fr.locals[i]=v
        return fr

    def _goto(self,fr,target):
        if type(target) is not int or target not in self.instructions[fr.function]:
            self._fail(fr)
        fr.pc=target

    def _value_error(self,fr,e):
        # Value functions report domain failures, without a machine location.
        # The paid instruction is responsible for the exact pc/function.
        if not e.code.startswith(("E_","I_")):
            self._fail(fr)
        raise _execute_error(e.code,fr.function,fr.pc) from None

    def _loop_item(self,fr,state,index):
        source=state.source
        item=source.data[index]
        if source.type.startswith("map<"): item=item[0]
        slot=self._slot(fr,state.slot)
        self._check_value(fr,item,slot["type"])
        fr.locals[state.slot]=item

    def _clear_iteration(self,fr,state):
        # Keep outer, already-active slots (possibly reassigned) intact.
        # Every newly live slot in this lexical region, including iterator,
        # is cleared on both continue and exit.
        for i,was_alive in enumerate(state.alive):
            if not was_alive: fr.locals[i]=_EMPTY

    def _condition(self,rule_index,fi,branch_index=None):
        if type(fi) is not int or not 0<=fi<len(self.funcs):
            raise _execute_error("E_INTERNAL",path=f"rules/{rule_index}")
        f=self.funcs[fi]
        kind="guard" if branch_index is None else "test"
        if f["kind"]!=kind or f["params"]!=0 or f["locals"]:
            raise _execute_error("E_INTERNAL",path=f"rules/{rule_index}")
        self.meter.enter_condition(rule_index,len(f["locals"]),f["maxStack"],branch_index=branch_index)
        frames=[self._buffer(fi,())]
        while frames:
            fr=frames[-1]
            ins=self.instructions[fr.function].get(fr.pc)
            if ins is None: self._fail(fr)
            op,imm=ins.op,ins.args
            current_pc=fr.pc
            after=fr.pc+ins.size
            args=()
            meter_args={}
            # Derive actual operand vectors without altering the frame. The
            # shared prefix is not included in B5 p, q or frame accounting.
            if op in (0x03,0x04,0x05,0x33,0x40) or op in _UNARY or op in (0x21,0x22):
                args=self._peek(fr,1)
            elif op in _BINARY:
                args=self._peek(fr,2)
            elif op==0x23:
                if not fr.logic or fr.logic[-1].protected+1!=len(fr.stack):
                    self._fail(fr)
                args=self._peek(fr,2,merge=True)
            elif op==0x30:
                t=self._type(fr,imm[0]); n=imm[1]; kind=t.split("<",1)[0]
                if kind not in ("list","set","map") or n>4096: self._fail(fr)
                args=self._peek(fr,n*(2 if kind=="map" else 1))
                meter_args={"make_kind":kind,"make_n":n}
            elif op==0x31:
                builtin_id=imm[0]
                if builtin_id not in _ARITY: self._fail(fr)
                args=self._peek(fr,_ARITY[builtin_id])
                meter_args={"builtin_id":builtin_id}
            elif op==0x32:
                callee=imm[0]
                if not 0<=callee<len(self.funcs) or len(frames)>=32: self._fail(fr)
                cf=self.funcs[callee]
                if cf["kind"]!="fn": self._fail(fr)
                args=self._peek(fr,cf["params"])
                meter_args={"callee_locals":len(cf["locals"]),"callee_stack":cf["maxStack"]}
            elif op not in (0x01,0x02,0x06,0x07,0x41):
                self._fail(fr)

            # Fee errors occur before the instruction's own effects, including
            # reads, frames, coverage increments and stack/slot mutations.
            self.meter.instruction(op,args,function=fr.function,pc=current_pc,**meter_args)
            try:
                if op==0x01: # CONST
                    self._push(fr,self.constants[imm[0]])
                elif op==0x02: # LOAD
                    slot=self._slot(fr,imm[0]); v=fr.locals[imm[0]]
                    if v is _EMPTY: self._fail(fr)
                    self._check_value(fr,v,slot["type"])
                    self._push(fr,v)
                elif op in (0x03,0x04): # INIT / STORE
                    slot=self._slot(fr,imm[0]); old=fr.locals[imm[0]]
                    if op==0x03 and (slot["mode"] not in ("let","var") or old is not _EMPTY):
                        self._fail(fr)
                    if op==0x04 and (slot["mode"]!="var" or old is _EMPTY):
                        self._fail(fr)
                    if len(fr.stack)!=1: self._fail(fr)
                    self._check_value(fr,args[0],slot["type"])
                    self._take(fr,1); fr.locals[imm[0]]=args[0]
                elif op==0x05: # DROP
                    if len(fr.stack)!=1: self._fail(fr)
                    self._take(fr,1)
                elif op in (0x06,0x07):
                    if self.funcs[fr.function]["kind"] not in ("guard","test"): self._fail(fr)
                    key=self.fields[imm[0]]
                    if key not in self.current["refs"]: self._fail(fr)
                    self.reads.add(key)
                    v=self.input.read(imm[0]) if op==0x06 else self.input.missing(imm[0])
                    if v.type!=(self.input.project["fields"][imm[0]]["type"] if op==0x06 else "bool"):
                        self._fail(fr)
                    self._push(fr,v)
                elif op in _UNARY:
                    v=library.unary(_UNARY[op],args[0])
                    self._take(fr,1); self._push(fr,v)
                elif op in _BINARY:
                    v=library.binary(_BINARY[op],args[0],args[1])
                    self._take(fr,2); self._push(fr,v)
                elif op in (0x21,0x22):
                    v=library.truth(args[0])
                    if (op==0x21 and v=="F") or (op==0x22 and v=="T"):
                        self._goto(fr,imm[0]); continue
                    if len(fr.logic)>=72: self._fail(fr)
                    fr.logic.append(_Logic(op,imm[0],len(fr.stack)))
                elif op==0x23:
                    region=fr.logic[-1]
                    if region.end!=after: self._fail(fr)
                    if len(fr.logic)>1 and region.protected-1<fr.logic[-2].protected:
                        self._fail(fr)
                    v=library.binary("and" if region.op==0x21 else "or",args[0],args[1])
                    fr.logic.pop()
                    self._take(fr,2);self._push(fr,v)
                elif op==0x30:
                    v=library.make(self._type(fr,imm[0]),args)
                    self._take(fr,len(args)); self._push(fr,v)
                elif op==0x31:
                    v=library.builtin(imm[0],args,t=None if imm[1]==255 else imm[1],
                                      m=None if imm[2]==255 else imm[2])
                    self._take(fr,len(args));self._push(fr,v)
                elif op==0x32:
                    next_frame=self._buffer(imm[0],args)
                    self._take(fr,len(args));self._goto(fr,after)
                    frames.append(next_frame);continue
                elif op==0x33:
                    if len(fr.stack)!=1 or fr.loops or fr.logic or after!=self.funcs[fr.function]["size"]:
                        self._fail(fr)
                    v=args[0]
                    self._check_value(fr,v,self.funcs[fr.function]["result"])
                    frames.pop()
                    if not frames:
                        if v.type!="bool": self._fail(fr)
                        return library.truth(v)
                    self._push(frames[-1],v);continue
                elif op==0x40: # FOR
                    slot,limit,mode,end=imm
                    src=args[0]
                    if len(fr.stack)!=1 or fr.logic or len(fr.loops)>=8: self._fail(fr)
                    if not src.type.startswith(("list<","set<","map<")): self._fail(fr)
                    slot_obj=self._slot(fr,slot)
                    if (slot_obj["mode"]!="iter" or fr.locals[slot] is not _EMPTY or
                            mode not in (0,1) or not 1<=limit<=4096):
                        self._fail(fr)
                    self._take(fr,1)
                    if len(self.current["coverage"])>=65535: self._fail(fr,"I_OUTPUT")
                    total=None if src.is_unknown else len(src.data)
                    selected=0 if total is None else min(limit,total) if mode else total
                    cov={"function":fr.function,"pc":current_pc,"mode":"sample" if mode else "full",
                         "limit":limit,"total":total,"selected":selected,"done":0}
                    # Paid FOR opens a row before detecting U or full-limit failures.
                    self.current["coverage"].append(cov)
                    if total is None: self._fail(fr,"I_SOURCE")
                    if not mode and total>limit: self._fail(fr,"I_LIMIT")
                    if not selected:
                        self._goto(fr,end);continue
                    state=_Loop(current_pc,after,end,slot,src,tuple(v is not _EMPTY for v in fr.locals),cov)
                    fr.loops.append(state);self._loop_item(fr,state,0)
                elif op==0x41: # NEXT
                    if fr.stack or fr.logic or not fr.loops: self._fail(fr)
                    state=fr.loops[-1]
                    if state.opener!=imm[0] or state.end!=after: self._fail(fr)
                    cov=state.coverage
                    if cov["done"]>=cov["selected"]: self._fail(fr)
                    cov["done"]+=1
                    self._clear_iteration(fr,state)
                    if cov["done"]<cov["selected"]:
                        self._loop_item(fr,state,cov["done"])
                        self._goto(fr,state.body);continue
                    fr.loops.pop()
                self._goto(fr,after)
            except ArlError as exc:
                self._value_error(fr,exc)
            except (IndexError,KeyError,ValueError,TypeError,AttributeError,ArithmeticError):
                self._fail(fr)
        raise _execute_error("E_INTERNAL",path=f"rules/{rule_index}")

    def _outcome(self,status,reason=None,diagnostic=None):
        if status=="completed":
            active=[r["verdict"] for r in self.rows if r["status"]!="skipped"]
            overall="abnormal" if "abnormal" in active else "unknown" if "unknown" in active or not active else "normal"
            scope="sample" if any(row["mode"]=="sample" for r in self.rows for row in r["coverage"]) else "full"
            reason=None if active else "no_applicable_rules"
        else:
            overall="unknown";scope="none"
        minimal=reason=="I_OUTPUT"
        return dict(status=status,overall=overall,reason=reason,scope=scope,diagnostic=diagnostic,
                    rules=[] if minimal else self.rows,evidence=[] if minimal else thaw(self.input.evidence),
                    as_of_ms=None if minimal else self.input.as_of_ms,resources=self.meter.resources())

    def evaluate(self):
        if self.input.partial:
            error=ArlError("I_PARTIAL","snapshot","snapshot")
            return self._outcome("incomplete",error.code,error.to_dict())
        try:
            self.meter.start(self.p.byte_size,self.input.snapshot_size,len(self.rules),len(self.fields),self.input.row_count)
            if self.on_deadline is not None:
                self.on_deadline(self.meter.deadline_ns)
            self.instructions=tuple({ins.pc:ins for ins in fn} for fn in self.p.instructions)
            try:
                self.constants=tuple(library.decode_value(self.types[c["type"]],c["value"]) for c in self.p.constants)
            except (ArlError,IndexError,KeyError,ValueError,TypeError):
                raise _execute_error("E_INTERNAL",path="arlb/const") from None
            for i,r in enumerate(self.rules):
                self.current=None;self.reads=set()
                b=len(r["branches"]);f=len(r["fields"])
                self.meter.begin_rule(i,b,f)
                row=dict(id=r["id"],version=self.versions[r["id"]],
                         applicability="applicable" if r["guard"] is None else "undetermined",
                         guard="T" if r["guard"] is None else None,tests=[],coverage=[],
                         refs=[self.fields[k] for k in r["fields"]],reads=[],
                         status="incomplete",verdict="unknown",reason=None)
                self.rows.append(row);self.current=row
                if r["guard"] is not None: row["guard"]=self._condition(i,r["guard"])
                guard=row["guard"]
                row["applicability"]={"T":"applicable","F":"not_applicable","U":"undetermined"}[guard]
                hits=[];has_u=False
                if guard=="T":
                    for j,branch in enumerate(r["branches"]):
                        test=self._condition(i,branch["test"],j)
                        row["tests"].append({"label":branch["label"],"truth":test})
                        if test=="T": hits.append(branch["outcome"])
                        elif test=="U": has_u=True
                # Only a fully evaluated rule reaches merge. E_CONFLICT is
                # itself a paid merge failure, not a free discovered fault.
                self.meter.merge(i,b)
                if guard=="F":
                    row.update(status="skipped",reason="not_applicable",verdict=None)
                elif guard=="U":
                    row.update(status="completed",reason=r["uncertain"]["reason"],verdict="unknown")
                else:
                    if len(hits)>1: raise _execute_error("E_CONFLICT",path=f"rules/{i}")
                    outcome=r["uncertain"] if has_u else hits[0] if hits else r["otherwise"]
                    row.update(status="completed",reason=outcome["reason"],verdict=outcome["verdict"])
                row["reads"]=sorted(self.reads);self.current=None
            self.meter.finish(len(self.rules))
        except ArlError as e:
            status="incomplete" if e.code.startswith("I_") else "error"
            if self.current is not None:
                self.current.update(status=status,verdict="unknown",reason=e.code,reads=sorted(self.reads))
            return self._outcome(status,e.code,e.to_dict())
        return self._outcome("completed")


# In-process ownership of execution results. This authenticates public API
# composition, not arbitrary hostile Python code importing private internals.
_RESULT_SEAL=object()
_RESULT_LOCK=Lock()
_RESULTS=WeakKeyDictionary()


def _report_denied():
    raise ArlError("P_DENIED","report","report")


def _identity(bound):
    return (bound.artifact_digest,bound.project_id,bound.snapshot_id,bound.policy_id)


@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class VMOutcome(Mapping):
    """Read-only outcome capability, not a caller-constructible report.

    Mapping access returns detached ordinary JSON values for diagnostics and
    old tests. Editing such a value cannot change the registered projection;
    converting this Mapping to a dict intentionally discards its authority.
    Only an actual registered instance may be consumed by claim_report.
    """
    _seal: object=field(repr=False)
    _projection: object=field(repr=False)
    _identity: tuple=field(repr=False)
    __hash__=object.__hash__
    __eq__=object.__eq__

    def __post_init__(self):
        if self._seal is not _RESULT_SEAL: _report_denied()

    def __iter__(self):return iter(self._projection)
    def __len__(self):return len(self._projection)
    def __getitem__(self,key):return thaw(self._projection[key])


@dataclass(frozen=True,slots=True,eq=False)
class CommitCheck:
    """A one-use checkpoint owned by the exact VM outcome round."""
    _seal: object=field(repr=False)
    _outcome_ref: object=field(repr=False)
    _identity: tuple=field(repr=False)
    project_started_ns: int|None
    logical_deadline_ns: int|None

    def __post_init__(self):
        if self._seal is not _RESULT_SEAL: _report_denied()

    def __call__(self):
        if self._seal is not _RESULT_SEAL or type(self._outcome_ref) is not ReferenceType:
            _report_denied()
        outcome=self._outcome_ref()
        if type(outcome) is not VMOutcome:
            _report_denied()
        with _RESULT_LOCK:
            r=_RESULTS.get(outcome)
            if (r is None or r.commit is not self or r.committed or
                    self._identity is not r.identity or
                    self.project_started_ns!=r.meter.project_started_ns or
                    self.logical_deadline_ns!=r.meter.deadline_ns):
                _report_denied()
            # Consumed even if the mandatory stop check fails. A pure VM unit
            # test can sample this check without building a report, but cannot
            # then publish the outcome a second time.
            r.committed=True
        r.meter.check("report","report")
        return r.meter.resources()


@dataclass(slots=True)
class _Round:
    bound: object
    projection: object
    identity: tuple
    meter: Meter
    commit: CommitCheck
    claimed: bool=False
    committed: bool=False


def claim_report(bound,outcome,*,commit=None):
    """Atomically consume one genuine same-round VM result for reporting.

    Four content identities are checked, AND the bound object's identity.
    Consequently even two independently authorized rounds of identical bytes
    cannot swap receipts. Invalid pairing does not consume either genuine one.
    """
    if type(outcome) is not VMOutcome or outcome._seal is not _RESULT_SEAL:
        _report_denied()
    with _RESULT_LOCK:
        r=_RESULTS.get(outcome)
        if (r is None or r.claimed or r.committed or r.bound is not bound or
                r.projection is not outcome._projection or r.identity is not outcome._identity or
                (commit is not None and commit is not r.commit)):
            _report_denied()
        try:
            host.assert_bound(bound)
            if _identity(bound)!=r.identity: _report_denied()
        except ArlError:
            _report_denied()
        r.claimed=True
    return thaw(r.projection),r.commit


_DEFAULT_CLOCK=time.monotonic_ns

def run_managed(bound,*,host_check=None,clock=_DEFAULT_CLOCK,on_deadline=None):
    """Execute once and return a registered immutable result plus its guard.

    The trusted controller may receive the actual project deadline as soon
    as start succeeds. This is an internal supervision hook, not an ARL
    callback. A raw projection or arbitrary checkpoint cannot replace the
    registered result in the G2-25 report controller.
    """
    if host._frame_has_callback(bound,host_check is not None or on_deadline is not None or clock is not _DEFAULT_CLOCK):
        _report_denied()
    inp=host.claim(bound)
    meter=Meter(inp.project["budget"],inp.limits,host_check=host_check,clock=clock)
    projection=_freeze(_Machine(inp,meter,on_deadline).evaluate())
    identity=_identity(bound)
    outcome=VMOutcome(_RESULT_SEAL,projection,identity)
    guard=CommitCheck(_RESULT_SEAL,ref(outcome),identity,meter.project_started_ns,meter.deadline_ns)
    with _RESULT_LOCK:
        _RESULTS[outcome]=_Round(bound,projection,identity,meter,guard)
    return outcome,guard


def run(bound,*,host_check=None,clock=_DEFAULT_CLOCK,on_deadline=None):
    """Claim the G2-22 context once; return exact runtime result projection.

    Verification & authorization failures propagate to the report controller.
    Valid partial snapshots produce no start/rule/instruction charges.
    host_check is the metering/supervisory checkpoint, not a data source.
    """
    return run_managed(bound,host_check=host_check,clock=clock,on_deadline=on_deadline)[0]

