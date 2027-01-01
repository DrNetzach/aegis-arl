"""R2 test-mode report protocol; never issues a trusted/current report.

Detached validation checks structure and cross-field invariants, not evidence
authenticity. With a same-round verified/bound context it checks locked static
references, reasons, rule order, evidence metadata and instruction locations.
"""
from functools import lru_cache
from pathlib import Path
import re
import json
from .. import data
from ..errors import ArlError

MAX_REPORT = 8 * 1024 * 1024
SCHEMAS = Path(__file__).resolve().parents[2] / "fixtures" / "r3" / "schemas"
_VERSION = {"language":"0.6","semantics":"arl/0.6-r3","isa":1,"cost":1,"library":"arl.lib/1"}
_PROJECTION = {"status","overall","scope","reason","diagnostic","rules","evidence","as_of_ms","resources"}
_ROOTS = re.compile(r"(project|source|package|arlb|snapshot|rules|report)(/[A-Za-z0-9_]+)*\Z")
_U64 = 2**64-1

class ReportRejected(ValueError):
    """Safe, value-free error for a malformed/dishonest detached report."""


def _require(condition, message):
    if not condition:
        raise ReportRejected(message)


@lru_cache(maxsize=2)
def schema_validator(kind):
    if kind not in ("report","replay"): raise ValueError("schema")
    from jsonschema import Draft202012Validator
    schema=json.loads((SCHEMAS / (kind+".schema.json")).read_bytes())
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def _native_data(obj, kind, limit=MAX_REPORT):
    """Original M1 normalization and public error classification."""
    try:
        if type(obj) is bytes:
            obj=data.load_json(obj,limit=limit,code="E_INTERNAL",phase="report",path="report")
        elif type(obj) is dict:
            data.canonical(obj,limit=limit)
        else:
            raise ReportRejected("object")
    except (ArlError,ValueError,TypeError,RecursionError,UnicodeError) as ex:
        if isinstance(ex,ReportRejected): raise
        raise ReportRejected("protocol bytes") from None
    return obj


def native(obj, kind, limit=MAX_REPORT):
    """Public canonical protocol validation always uses the Python schema."""
    obj=_native_data(obj,kind,limit)
    if not schema_validator(kind).is_valid(obj):
        # Never expose values or raw schema exceptions in a report diagnostic.
        raise ReportRejected(kind+" schema")
    return obj


def equal(a,b): return data.canonical(a)==data.canonical(b)
def _u64(v, *, positive=False, nullable=False):
    if v is None and nullable:return None
    _require(type(v) is str and re.fullmatch(r"0|[1-9][0-9]{0,19}",v),"u64 representation")
    i=int(v);_require((1 if positive else 0)<=i<=_U64,"u64 domain")
    return i


def _ordered(a): return a==sorted(set(a))
_REASON_BLANK=frozenset(chr(i) for i in (0x20,0xa0,0x1680,*range(0x2000,0x200b),0x202f,0x205f,0x3000))

def _reason(s):
    # ARL06-r4 errata: use precisely the L1/L3 scalar domain. M1 rejects
    # non-scalar JSON text; the common string validator rejects forbidden
    # characters, and these lengths are smaller than its general limits.
    # A detached report still cannot prove its origin or recompute M4.
    return (type(s) is str and 1<=len(s)<=256 and data._string_ok(s)
            and any(c not in _REASON_BLANK for c in s))


def _diag(d, verified=None):
    p,code,byte,fn,pc=d["phase"],d["code"],d["byte"],d["function"],d["pc"]
    _require(d["path"] is None or _ROOTS.fullmatch(d["path"]),"diagnostic path")
    _require((fn is None)==(pc is None),"partial instruction position")
    for n in (byte,fn,pc):
        _require(n is None or type(n) is int,"diagnostic type")
    if p=="execute":
        _require(byte is None,"source byte in execute")
    if p not in ("verify","execute"):
        _require(fn is None,"instruction outside VM")
    if verified is not None and fn is not None and p=="execute":
        _require(0<=fn<len(verified.funcs) and any(i.pc==pc for i in verified.instructions[fn]),"instruction position")
    # Explicit phase restrictions for unambiguous codes. M/P/version have multiple R1 uses.
    _require(not code.startswith("L_") or p=="lex","lexer code")
    _require(not code.startswith("B_") or p=="verify","verifier code")
    _require(not code.startswith("N_") or p=="snapshot","snapshot code")


def identity_from(verified, snapshot_id):
    p=verified.project
    return {"publisher":"lab","release":"demo","version":"1","manifest":None,"transport":None,
            "artifact":verified.artifact_digest,"project":data.digest(data.canonical(p)),
            "snapshot":snapshot_id,"database":data.thaw(p["database"]),"adapter":p["adapter"],
            "lib_digest":p["lib_digest"],
            "modules":[{k:m[k] for k in ("path","version","digest")} for m in p["modules"]]}


def _guaranteed_condition_reads(verified, fi):
    """Must-read proof over the acyclic condition control-flow graph.

    Both possible short-circuit successors are considered, even if a more
    advanced value analysis could prove one unreachable. Ordinary functions
    cannot READ/MISS under B4.4. Only completed conditions contribute.
    """
    instructions=verified.instructions[fi]
    masks={}
    _require(verified.funcs[fi]["kind"] in ("guard","test"),"condition role")
    for ins in reversed(instructions):
        op=ins.op;pc=ins.pc
        if op==0x33:
            result=0
        else:
            nxt=pc+ins.size
            _require(nxt in masks,"condition successor")
            result=masks[nxt]
            if op in (0x21,0x22):
                end=ins.args[0]
                _require(end in masks,"short-circuit successor")
                result &= masks[end]
            # FOR/NEXT are forbidden in condition functions by the verifier.
            _require(op not in (0x40,0x41),"condition loop")
            if op in (0x06,0x07):result |= 1<<ins.args[0]
        masks[pc]=result
    _require(0 in masks,"condition entry")
    return masks[0]


def _minimum_paid(report_obj, verified, bound):
    """Independent, monotonic B5 lower bound, not exact dynamic reevaluation.

    Supports detached reports with only conservative size/row minima. Bound
    reports can use the exact artifact and raw snapshot byte dimensions.
    Only completed known events enter the additional lower bound.
    """
    rs=report_obj["rules"];ev=report_obj["evidence"]
    R=len(verified.rules) if verified is not None else len(rs)
    F=len(verified.project["fields"]) if verified is not None else len(ev)
    E=sum(len(x["rows"]) for x in ev)
    A=verified.byte_size if verified is not None else 32
    S=bound.snapshot_size if bound is not None else 0
    work=1+(A+S+31)//32
    memory=A+S+4096+1024*R+512*F+256*E
    for k,row in enumerate(rs):
        if verified is not None:
            desc=verified.rules[k];b=len(desc["branches"]);f=len(desc["fields"])
            complete=[]
            if desc["guard"] is not None and row["guard"] is not None:complete.append(desc["guard"])
            complete.extend(x["test"] for x in desc["branches"][:len(row["tests"])])
        else:
            b=len(row["tests"]);f=len(row["refs"]);complete=[]
        work+=1+b+f
        memory+=128*b+32*f
        for fi in complete:
            frame=verified.funcs[fi]
            # Enter condition plus at least its terminal RET. Every field
            # proven mandatory on every completed path commits at least one
            # READ/MISS (both cost 2); conditional reads are not charged here.
            work+=3+2*_guaranteed_condition_reads(verified,fi).bit_count()
            memory+=64+16*(len(frame["locals"])+frame["maxStack"])
        if row["status"] in ("completed","skipped"):work+=1+b
    if report_obj["status"]=="completed":work+=1+R
    return work,memory


def _evidence_reasons(rows, asof, field):
    """M3/M4 reasons consistent with one key's visible R2 metadata.

    The schema bounds counts. A verified declaration also fixes the sources,
    value domain and expiry threshold. No hidden values are reconstructed.
    """
    if not rows:
        return {"missing"}
    parts=data.type_parts(field["type"]) if field is not None else (None,)
    kind=parts[0]
    container=kind in ("list","set","map")
    cap=field["cap"] if field is not None else 4096
    bool_keys=kind in ("set","map") and parts[1]=="bool"
    sources=set()
    states=set()
    nobs=0
    size=None
    different_sizes=False
    oldest=0
    for row in rows:
        source=row["source"]
        sources.add(source)
        _require(data.SCOPE_RE.fullmatch(source) and len(sources)<=8,"evidence sources")
        if field is not None:
            _require(source in field["sources"],"undeclared evidence source")
        t=_u64(row["observed_at_ms"])
        _require(asof is not None and t<=asof,"evidence clock")
        seen,total,st=row["seen"],row["total"],row["state"]
        _require(type(seen) is int and (total is None or type(total) is int),"evidence count type")
        states.add(st)
        if st=="observed":
            _require(total is not None and seen==total,"observed cardinality")
            if container:
                _require(total<=cap and (not bool_keys or total<=2),"collection cardinality")
            elif field is not None:
                _require(total==1,"scalar cardinality")
            nobs+=1
            different_sizes |= size is not None and size!=total
            size=total
            oldest=max(oldest,asof-t)
        elif st=="partial":
            # No value is supplied. M4 checks declared cap, including unknown totals.
            _require(field is None or container,"partial field type")
            _require(seen<=cap if total is None else seen<total<=cap,"partial cardinality")
        else:
            _require(seen==0 and total is None,"unavailable cardinality")

    # Validate every row before applying precedence, even on a partial stop.
    if "partial" in states:
        return {"partial"}
    if "conflict" in states or different_sizes:
        return {"conflict"}

    # Same size implies the same value only in singleton domains. A full
    # boolean-key map can still have different values at the same keys.
    unique=(size==0 or (kind=="set" and bool_keys and size==2)
            or (kind in ("string","bytes") and cap==0))
    reasons={"conflict"} if nobs>=2 and not unique else set()
    if "stale" in states or (field is not None and oldest>int(field["max_age_ms"])):
        reasons.add("stale")
    else:
        # Without a field, either side of a positive age is attainable.
        if field is None and oldest>0:
            reasons.add("stale")
        reasons.add("known" if states=={"observed"} else "unavailable")
    return reasons


def validate_report(raw, *, verified=None, bound=None):
    return _validate_fields(native(raw,"report"),verified=verified,bound=bound)


def _validate_fields(r, *, verified=None, bound=None):
    # All original cross-field and same-round checks are shared unchanged.
    _require(r["mode"]=="test" and r["trust"]=={"epoch":None,"updated_ms":None,"digest":None,"current":"test"},
             "test trust only")
    _require(r["backend"] in ("none","vm","reference"),"unsupported backend")
    d=r["diagnostic"];done=r["status"]=="completed";rs=r["rules"];ev=r["evidence"];i=r["identity"];res=r["resources"]
    _require(done==(d is None),"diagnostic/completed")
    if bound is not None:
        from .host import assert_bound
        try:assert_bound(bound)
        except ArlError:raise ReportRejected("unregistered bound context") from None
        _require(verified is None or verified is bound.verified,"context mismatch")
        verified=bound.verified
    if verified is not None:
        from .verifier import is_verified
        _require(is_verified(verified),"unverified program context")
    if d:
        _diag(d,verified)
        _require(r["status"]==("incomplete" if d["code"].startswith("I_") else "error"),"status/code")
        _require(r["overall"]=="unknown" and r["scope"]=="none" and r["reason"]==d["code"],"failure aggregate")
    if i is not None:
        _require(i["manifest"] is None and i["transport"] is None,"signed identity unsupported")
        _u64(i["version"],positive=True);_u64(i["adapter"],positive=True)
        if i["database"] is not None:_u64(i["database"]["version"],positive=True)
        _require(_ordered([m["path"] for m in i["modules"]]),"module order")
        for m in i["modules"]:_u64(m["version"],positive=True)
    asof=_u64(r["as_of_ms"],nullable=True)
    _require((i is None)==(asof is None),"identity clock pair")
    if i is None:
        _require(not ev and not rs,"unbound details")
    else:
        _require(r["backend"]!="none","unstarted backend")
    if bound is not None and i is not None:
        _require(equal(i,identity_from(bound.verified,bound.snapshot_id)) and i["project"]==bound.project_id,"identity binding")
        _require(r["as_of_ms"]==bound.as_of_ms and equal(ev,data.thaw(bound.evidence)),"evidence binding")
    if verified is not None and i is not None:
        _require(i["project"]==verified.project_id and i["artifact"]==verified.artifact_digest,"artifact binding")
    limits=res["limits"]; w=_u64(res["work"],nullable=True);m=_u64(res["memory"],nullable=True)
    _u64(res["wall_ms"],nullable=True);_u64(res["peak_bytes"],nullable=True)
    if limits is not None:
        for k in limits:_u64(limits[k],positive=True)
        _require((w is None or w<=int(limits["work"])) and (m is None or m<=int(limits["memory"])),"budget bounds")
    if done:
        _require(i is not None and asof is not None and limits is not None and w is not None and m is not None,"completed resources")
        _require(w>0 and m>0,"completed atomic start")
    if bound is not None and i is not None:_require(equal(limits,bound.limits),"limits binding")
    if d and d["phase"] not in ("execute","report") and d["code"]!="I_PARTIAL":
        # Before the verified snapshot there is no trusted identity, result, or logical spending.
        _require(i is None and not rs and not ev and (w,m)==(0,0),"pre-execution disclosure/accounting")
    if d and d["code"]=="I_PARTIAL":
        _require(d["phase"]=="snapshot" and r["backend"]!="none" and i is not None and not rs and (w,m)==(0,0),"partial preempt")
        _require(any(e["reason"]=="partial" for e in ev),"partial evidence")
    if d and d["code"]=="I_OUTPUT":_require(i is None and not ev and not rs,"overflow minimal")
    keys=[e["key"] for e in ev];_require(_ordered(keys),"evidence order")
    fields=verified.project["fields"] if verified is not None and i is not None else None
    if fields is not None:
        _require(keys==[f["key"] for f in fields],"evidence declaration set")
    refs=set()
    for idx,e in enumerate(ev):
        _require(data._name(e["key"],"snake_case"),"evidence field name")
        rows=e["rows"];rowrefs=[v["ref"] for v in rows]
        _require(_ordered(rowrefs) and all(re.fullmatch(r"E[0-9]{4}",x) and x!="E0000"
                                           and x not in refs for x in rowrefs),"row reference uniqueness")
        refs.update(rowrefs)
        _require(len(refs)<=4096,"evidence row count")
        allowed=_evidence_reasons(rows,asof,fields[idx] if fields is not None else None)
        _require(e["reason"] in allowed,"inconsistent evidence reason")
        if e["reason"]=="partial":
            _require(d is not None and d["code"]=="I_PARTIAL","partial state")
    _require(_ordered([x["id"] for x in rs]),"rule order")
    if verified is not None and i is not None:
        ids=[x["id"] for x in verified.rules]
        _require([x["id"] for x in rs]==ids[:len(rs)] and (not done or len(rs)==len(ids)),"entered rules prefix")
    # S5: selecting the entire source does not turn sample first into full.
    # Only a verified program can attest the FOR operands at the recorded site.
    loops=None
    if verified is not None and any(row["coverage"] for row in rs):
        loops={(fi,ins.pc):(ins.args[1],"sample" if ins.args[2] else "full")
               for fi,code in enumerate(verified.instructions) for ins in code if ins.op==0x40}
    for k,row in enumerate(rs):
        st,g,a,v=row["status"],row["guard"],row["applicability"],row["verdict"]
        _u64(row["version"],positive=True);_require(_reason(row["reason"]),"rule reason")
        _require(a=={None:"undetermined","U":"undetermined","T":"applicable","F":"not_applicable"}[g],"guard applicability")
        if st=="skipped":
            _require(g=="F" and row["reason"]=="not_applicable" and v is None,"skip")
        elif st=="completed":
            _require(g in ("T","U") and (g!="U" or v=="unknown"),"rule completed")
        else:
            _require(not done and k==len(rs)-1 and st==r["status"] and v=="unknown" and row["reason"]==d["code"],"terminal rule")
        _require(_ordered(row["refs"]) and _ordered(row["reads"]) and set(row["reads"])<=set(row["refs"])<=set(keys),"rule refs")
        labs=[x["label"] for x in row["tests"]];_require(_ordered(labs),"test order")
        if g!="T":_require(not labs,"untaken condition set")
        hits=sum(x["truth"]=="T" for x in row["tests"]);unk=any(x["truth"]=="U" for x in row["tests"])
        if st=="completed":
            _require(hits<=1 and (not unk or v=="unknown"),"branch merge")
        if st=="error" and row["reason"]=="E_CONFLICT":
            _require(g=="T" and hits>=2,"conflict branch count")
        if verified is not None and i is not None:
            desc=verified.rules[k];p=verified.project
            _require(row["version"]==p["rules"][k]["version"],"rule version")
            _require(row["refs"]==[p["fields"][idx]["key"] for idx in desc["fields"]],"static rule refs")
            branches=desc["branches"];labels=[b["label"] for b in branches]
            _require(labs==labels[:len(labs)],"branch prefix")
            required=0
            if desc["guard"] is not None and g is not None:
                required |= _guaranteed_condition_reads(verified,desc["guard"])
            for branch in branches[:len(labs)]:
                required |= _guaranteed_condition_reads(verified,branch["test"])
            required_keys={p["fields"][j]["key"] for j in range(len(p["fields"])) if required & (1<<j)}
            _require(required_keys<=set(row["reads"]),"missing guaranteed completed-condition read")
            if desc["guard"] is None: _require(g=="T","absent guard")
            if st=="completed":
                if g=="T":_require(labs==labels,"completed condition set")
                outcome=desc["uncertain"] if g=="U" or unk else branches[next(idx for idx,x in enumerate(row["tests"]) if x["truth"]=="T")]["outcome"] if hits else desc["otherwise"]
                _require((v,row["reason"])==(outcome["verdict"],outcome["reason"]),"locked rule outcome")
            if st=="error" and row["reason"]=="E_CONFLICT":
                _require(labs==labels,"conflict completed branches")
        for c in row["coverage"]:
            for name in ("function","pc","limit","selected","done"):
                _require(type(c[name]) is int,"coverage integer type")
            n=c["total"];_require(n is None or type(n) is int,"coverage total type")
            if loops is not None:
                _require(loops.get((c["function"],c["pc"]))==(c["limit"],c["mode"]),"FOR position or operands")
            wanted=0 if n is None else min(n,c["limit"]) if c["mode"]=="sample" else n
            _require(c["selected"]==wanted and 0<=c["done"]<=wanted,"coverage arithmetic")
            if st in ("completed","skipped"):_require(n is not None and c["done"]==wanted and (c["mode"]=="sample" or n<=c["limit"]),"completed coverage")
    if done:
        _require(all(x["status"] in ("completed","skipped") for x in rs),"task completion")
        active=[x["verdict"] for x in rs if x["status"]!="skipped"]
        result="abnormal" if "abnormal" in active else "normal" if active and all(v=="normal" for v in active) else "unknown"
        scope="sample" if any(c["mode"]=="sample" for x in rs for c in x["coverage"]) else "full"
        _require((r["overall"],r["scope"],r["reason"])==(result,scope,None if active else "no_applicable_rules"),"aggregate")
    if i is not None and (done or rs or (w is not None and w>0) or (m is not None and m>0)):
        minimum_w,minimum_m=_minimum_paid(r,verified,bound)
        _require((w is None or w>=minimum_w) and (m is None or m>=minimum_m),"B5 known-event lower bound")
    return r


def _backend_version():
    # Identify the exact implementation bytes, not the fixture oracle or host machine.
    root=Path(__file__).resolve().parent
    names=("vm.py","library.py","host.py","meter.py","verifier.py","verify_stack.py","verify_tables.py","supervisor.py","report.py","replay.py","_experimental_accel.py")
    files={}
    for name in names:
        p=root/name
        if p.is_file():files[name]=data.digest(p.read_bytes())
    files["../data.py"]=data.digest((root.parent/"data.py").read_bytes())
    return data.digest(data.canonical(files))


def _base(backend="none"):
    return {"schema":"arl.report/2",**_VERSION,"mode":"test","tool":"arl6-g2-test",
            "backend":backend,"backend_version":_backend_version(),
            "trust":{"epoch":None,"updated_ms":None,"digest":None,"current":"test"}}

def failure(exc, *, limits=None, logical=None, wall_ms=None, peak_bytes=None, backend="none"):
    d=exc.to_dict() if isinstance(exc,ArlError) else dict(exc)
    code=d["code"]
    if logical is None:
        logical=(None,None) if d["phase"] in ("execute","report") else ("0","0")
    r={**_base(backend),"identity":None,"as_of_ms":None,
       "rules":[],"evidence":[],"diagnostic":d,"status":"incomplete" if code.startswith("I_") else "error",
       "overall":"unknown","scope":"none","reason":code,"resources":{
           "limits":data.thaw(limits),"work":logical[0],"memory":logical[1],
           "wall_ms":None if wall_ms is None else str(wall_ms),
           "peak_bytes":None if peak_bytes is None else str(peak_bytes)}}
    return validate_report(r)

def build(bound, outcome, *, commit=None, commit_check=None, on_deadline=None):
    return _build(bound,outcome,commit=commit,commit_check=commit_check,on_deadline=on_deadline)


def _validate_owned(r, *, owner, trial, bound=None):
    # Only the private byte trial calls this with a same-round bound and
    # locally built report. Public native()/validate_report() never dispatch.
    if trial is None or type(r) is not dict or r.get("identity") is None:
        return validate_report(r,bound=bound)
    from ._experimental_accel import _owned_schema
    r=_native_data(r,"report")
    if not _owned_schema(trial,r,owner):
        raise ReportRejected("report schema")
    return _validate_fields(r,bound=bound)


def _build(bound, outcome, *, commit=None, commit_check=None, on_deadline=None, trial=None):
    """Consume a genuine same-round result exactly once; never assemble a
    report from a caller-supplied mutable projection.

    A separate commit hook may *deny* publication, but cannot replace the real,
    registered, one-shot finalizer. In-process seals prevent API composition
    mistakes; they do not claim to sandbox arbitrary malicious Python.
    """
    from . import vm,host
    # Reject capability composition with callbacks before claiming a real
    # frame-bound outcome or invoking any callback; public ordinary bounds
    # retain their reviewed callback path and complete canonical checks.
    if host._frame_has_callback(bound,commit_check is not None or on_deadline is not None):
        return failure(ArlError("P_DENIED","report","report"),backend="none")
    if commit_check is not None or on_deadline is not None:
        trial=None
    try:
        out,finish=vm.claim_report(bound,outcome,commit=commit)
    except ArlError as e:
        return failure(e,backend="none")
    except (ValueError,TypeError,KeyError,AttributeError):
        return failure(ArlError("P_DENIED","report","report"),backend="none")
    try:
        _require(type(out) is dict and set(out)==_PROJECTION,"projection fields")
        if on_deadline is not None:
            # The authenticated finalizer supplies the absolute clock. The
            # supervisor hook can only bind/shorten its existing hard cap.
            on_deadline(finish.logical_deadline_ns)
        d=out["diagnostic"];resources=out["resources"]
        minimal=d is not None and d["code"]=="I_OUTPUT"
        r={**_base("vm"),**out,"identity":None if minimal else identity_from(bound.verified,bound.snapshot_id)}
        if minimal:r.update(as_of_ms=None,rules=[],evidence=[])
        # Complete bounded validation before final commit check.
        try:data.canonical(r,limit=MAX_REPORT)
        except ValueError:
            return failure(ArlError("I_OUTPUT","report","report"),backend="vm",limits=resources.get("limits"),
                           logical=(resources.get("work"),resources.get("memory")),
                           wall_ms=resources.get("wall_ms"),peak_bytes=resources.get("peak_bytes"))
        _validate_owned(r,owner=bound,trial=trial,bound=bound)
        if commit_check is not None:
            try:failcode=commit_check()
            except Exception:failcode="I_HOST"
            if failcode is not None:
                _require(failcode in ("P_DENIED","P_TRUST","P_REVOKED","I_TIME","I_HOST"),"commit status")
                return failure(ArlError(failcode,"report","report"),limits=resources.get("limits"),
                               logical=(resources.get("work"),resources.get("memory")),backend="vm")
        final=finish()
        final=data.thaw(final)
        _require(all(equal(final[k],resources[k]) for k in ("limits","work","memory")),"finalizer accounting mismatch")
        r["resources"]=final
        return _validate_owned(r,owner=bound,trial=trial,bound=bound if r["identity"] is not None else None)
    except ArlError as err:
        known=out["resources"]
        return failure(err,limits=known.get("limits"),logical=(known.get("work"),known.get("memory")),backend="vm")
    except (ReportRejected,ValueError,KeyError,TypeError,AttributeError):
        return failure(ArlError("E_INTERNAL","report","report"),backend="vm")


def bytes_report(report):
    return data.canonical(validate_report(report),limit=MAX_REPORT)


def report_id(raw):
    r=validate_report(raw);return data.digest(raw if type(raw) is bytes else bytes_report(r))

def _trial_bound_bytes(bound,trial):
    """Internal byte-only route; no caller callbacks, no externally owned tree."""
    from . import vm
    outcome,finish=vm.run_managed(bound)
    r=_build(bound,outcome,commit=finish,trial=trial)
    # Original bytes_report performs one further detached validation and the
    # ordinary canonical encoder. Retain both at this explicitly owned point.
    return data.canonical(_validate_owned(r,owner=bound,trial=trial),limit=MAX_REPORT)


def run_bound(bound, *, host_check=None, on_deadline=None):
    from . import vm
    outcome,finish=vm.run_managed(bound,host_check=host_check,on_deadline=on_deadline)
    return build(bound,outcome,commit=finish)


def render_markdown(raw):
    """Read-only local view; never use report text in links, HTML or markup."""
    # A display-only legacy preview never returns an accepted report.
    # Retain the old bounded reason/display regression without relaxing the
    # authoritative validator or admitting other invalid report fields.
    preview=False
    try:r=validate_report(raw)
    except ReportRejected:
        r=native(raw,"report")
        bad=[j for j,row in enumerate(r["rules"]) if not _reason(row["reason"])]
        if not bad:raise
        if any(r["rules"][j]["status"]!="completed" or not r["rules"][j]["reason"].strip() for j in bad):raise
        # Check surrounding fields using an isolated, presentation-only
        # copy. Its substituted reasons are never shown, returned or used
        # for acceptance, comparison, report IDs, replay or publication.
        masked=dict(r);masked["rules"]=[dict(row) for row in r["rules"]]
        for j in bad:masked["rules"][j]["reason"]="invalid reason (preview only)"
        validate_report(masked)
        preview=True
    def literal(value):
        # JSON escapes newline/control characters. No fence or angle bracket from data.
        text=json.dumps(value,ensure_ascii=True,sort_keys=True,separators=(",",":"))
        return text.replace("`","\\u0060").replace("<","\\u003c").replace(">","\\u003e").replace("&","\\u0026")
    prefix="reported " if preview else ""
    lines=["mode: test (synthetic, not an enforcement verdict)",
           "status: "+r["status"] if not preview else "reported status: "+r["status"],
           prefix+"overall: "+r["overall"],prefix+"scope: "+r["scope"],
           "reason: "+literal(r["reason"]),"as_of_ms: "+literal(r["as_of_ms"])]
    for row in r["rules"]:
        lines.append("rule "+literal(row["id"])+": "+literal(row["verdict"])+" / "+literal(row["reason"]))
    notice=("\n**NON-TRUSTED DIAGNOSTIC PREVIEW / 仅供阅读：报告未通过语义验证，来源未核实。**\n" if preview
            else "\n**Detached report / 仅供阅读：本体校验通过，来源未核实；未重算完整 M4。**\n")
    rendered="# ARL 0.6-r3 Synthetic report\n"+notice+"\n```text\n"+"\n".join(lines)+"\n```\n"
    _require(len(rendered.encode("utf-8"))<=MAX_REPORT,"view size")
    return rendered
