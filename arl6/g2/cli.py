"""G2 local command controller. Each actual compile/verify/run/replay uses the
Linux bounded worker. No networking, observation collectors, or signing.
"""
import argparse,json,os,sys,tempfile,time
from dataclasses import dataclass,replace
from pathlib import Path
from .. import data
from ..errors import ArlError
from . import report

def _read(name,limit,code,phase,path,guard=None):
    if not isinstance(name,str):raise ArlError(code,phase,path)
    p=Path(name)
    try:
        if not p.is_file():raise OSError
        with p.open("rb") as f:raw=f.read(limit+1)
    except OSError:raise ArlError(code,phase,path) from None
    if len(raw)>limit:raise ArlError(code,phase,path)
    if guard is not None:guard.step(max(1,len(raw)),phase=phase,path=path)
    return raw

def _source_compile(request,guard=None):
    from .compiler import compile_source
    src={}; names=request.get("sources")
    if type(names) is not dict or not names or len(names)>64:raise ArlError("M_LOCK","input","source")
    total=0
    for i,key in enumerate(sorted(names)):
        raw=_read(names[key],262144,"S_LIMIT","input",f"source/{i}",guard)
        # _read enforces the upper bound; reject empty source here before
        # accumulating the total or reading any later module.
        if not raw:raise ArlError("S_LIMIT","input",f"source/{i}")
        total+=len(raw)
        if total>2*data.MIB:raise ArlError("S_LIMIT","input","source")
        src[key]=raw
    rawp=_read(request.get("project"),data.MIB,"M_LOCK","input","project",guard)
    # Compiler uses the G1 sealed frontend/encoding limits. Actual guard is passed
    # where compiler exposes it; the hard parent watchdog remains independent.
    return compile_source(rawp,src,guard=guard)

def _verified(raw,guard=None):
    from .verifier import verify
    return verify(raw,supervisor=guard)

def _logical_check(guard):
    if guard is None:return None
    def step():
        try:guard.step(1,phase="execute",path="report")
        except ArlError as e:return e.code
        return None
    return step

def evaluate_artifact(artifact,policy,snapshot,*,guard=None):
    """Explicit synthetic byte/dict API. No access to snapshot before authorize."""
    from . import host
    session=None
    try:
        v=_verified(artifact,guard)
        session=host.authorize(v,policy)
        bound=session.bind_snapshot(snapshot)
        return report.run_bound(bound,host_check=_logical_check(guard),
                                on_deadline=guard.bind_project_deadline if guard is not None else None)
    except ArlError as exc:
        return report.failure(exc,limits=session.limits if session is not None else None)

def _run_paths(request,guard):
    from . import host
    session=None
    try:
        art=(_read(request.get("artifact"),8*data.MIB,"B_FORMAT","verify","arlb",guard)
             if request.get("artifact") is not None else _source_compile(request,guard))
        v=_verified(art,guard)
        policy=_read(request.get("policy"),data.MIB,"P_DENIED","authorize","project",guard)
        session=host.authorize(v,policy)
        # This is the first filesystem operation concerning snapshot.
        raw=_read(request.get("snapshot"),8*data.MIB,"N_SCHEMA","snapshot","snapshot",guard)
        bound=session.bind_snapshot(raw)
        return report.run_bound(bound,host_check=_logical_check(guard),
                                on_deadline=guard.bind_project_deadline if guard is not None else None)
    except ArlError as exc:
        return report.failure(exc,limits=session.limits if session is not None else None)

def _worker(raw,guard):
    # Internal opaque worker request, not external evidence or permission.
    req=data.load_json(raw,limit=data.MIB,code="P_DENIED",phase="input",path="project")
    cmd=req["command"]
    if cmd=="compile":
        result=_source_compile(req,guard)
        _verified(result,guard)  # independent verify before exposing artifact
        return result
    if cmd=="verify":
        art=_read(req.get("artifact"),8*data.MIB,"B_FORMAT","verify","arlb",guard)
        v=_verified(art,guard)
        return data.canonical({"status":"verified","artifact":v.artifact_digest,"project":v.project_id,"synthetic":True})
    if cmd=="run":
        return report.bytes_report(_run_paths(req,guard))
    if cmd=="replay":
        from . import replay
        try:
            idx=_read(req.get("index"),data.MIB,"P_DENIED","authorize","project",guard)
            permit=_read(req.get("permit"),data.MIB,"P_DENIED","authorize","project",guard)
            result=replay.replay_files(idx,req["materials"],permit,req["decision_ms"],guard=guard,host_check=_logical_check(guard),on_deadline=guard.bind_project_deadline)
        except ArlError as exc:
            if exc.code in ("I_HOST","I_TIME","I_OUTPUT"):raise
            result={"status":"rejected","replayed":False,"reason":"invalid_or_unauthorized_material"}
        except (replay.ReplayRejected,report.ReportRejected):
            result={"status":"rejected","replayed":False,"reason":"invalid_or_unauthorized_material"}
        return data.canonical(result,limit=report.MAX_REPORT)
    raise ArlError("P_DENIED","input","project")

def _validate_run(raw):
    try:report.validate_report(raw);return True
    except report.ReportRejected:raise ArlError("E_INTERNAL","report","report") from None

def _validate_replay(raw):
    try:
        r=data.load_json(raw,code="E_INTERNAL",phase="report",path="report")
        if type(r) is not dict or type(r.get("replayed")) is not bool:raise ValueError
        if r.get("replayed"):
            if r.get("status")!="replayed_equivalent" or r.get("first_difference") is not None:raise ValueError
        if "new_report" in r:
            report.validate_report(r["new_report"])
            if report.report_id(r["new_report"])!=r["new_report_id"]:raise ValueError
    except (ValueError,KeyError,report.ReportRejected):raise ArlError("E_INTERNAL","report","report") from None
    return True

class _Draft:
    """Private staging only; the requested path does not appear until link()."""
    def __init__(self,path,staging_dir=None):
        self.dest=Path(path) if path else None
        self.staging_dir=Path(staging_dir) if staging_dir is not None else (self.dest.parent if self.dest else None)
        self.tmp=None

    def stage(self,raw,guard):
        if self.dest is None:return
        guard.check()
        if os.path.lexists(self.dest):
            raise FileExistsError("non-overwrite publication")
        if self.tmp is None:
            with tempfile.NamedTemporaryFile(prefix=".arl6-",dir=self.staging_dir,delete=False) as f:
                self.tmp=Path(f.name)
        with self.tmp.open("wb") as f:
            guard.step(max(1,len(raw)))
            f.write(raw);f.flush();os.fsync(f.fileno())
        guard.check()
        # Verify the bytes actually staged, not a stale earlier representation.
        with self.tmp.open("rb") as f: actual=f.read(len(raw)+1)
        guard.step(max(1,len(actual)))
        if actual!=raw:raise ArlError("E_INTERNAL","report","report")

    def link(self,guard,state):
        if self.dest is None:return
        guard.check()
        state["file_attempted"]=True
        from .supervisor import FILE_ATTEMPTED,FILE_LINKED
        guard.mark(FILE_ATTEMPTED)
        try:os.link(self.tmp,self.dest)
        except FileExistsError:
            state["file_attempted"]=False
            raise
        state["linked"]=True
        guard.mark(FILE_LINKED)
        guard.check()

    def cleanup(self):
        # Never delete the destination, including an in-doubt committed link.
        if self.tmp is not None:
            try:self.tmp.unlink(missing_ok=True)
            except OSError:pass

def _emit(raw):
    sys.stdout.buffer.write(raw)
    sys.stdout.buffer.flush()

def _receipt(obj):
    try:
        sys.stderr.write(data.canonical(obj).decode("utf-8")+"\n")
        sys.stderr.flush()
    except (OSError,ValueError,UnicodeError):pass

def _validate_final(cmd,raw,guard):
    guard.output(raw)
    if cmd=="run":_validate_run(raw)
    elif cmd=="replay":_validate_replay(raw)
    guard.check()

def _stamp(cmd,obj,wall,peak):
    """Physical observation cutoff is report sealing, not a predicted commit."""
    if cmd=="run":
        obj["resources"]["wall_ms"]=str(wall)
        obj["resources"]["peak_bytes"]=None if peak is None else str(peak)
        return report.bytes_report(obj)
    if cmd=="replay":
        if "new_report" in obj:
            rr=obj["new_report"]
            rr["resources"]["wall_ms"]=str(wall)
            rr["resources"]["peak_bytes"]=None if peak is None else str(peak)
            report.validate_report(rr)
            obj["new_report_id"]=report.report_id(rr)
        return data.canonical(obj,limit=report.MAX_REPORT)
    raise ArlError("E_INTERNAL","report","report")

def _failure_bytes(exc,wall,peak):
    return report.bytes_report(report.failure(exc,wall_ms=wall,peak_bytes=peak))

def _stopped(exc,wall,peak,state,*,emit=None,receipt_sink=None):
    """Independent failure channel. Never erase a possibly visible commit."""
    emit=_emit if emit is None else emit
    receipt_sink=_receipt if receipt_sink is None else receipt_sink
    raw=_failure_bytes(exc,wall,peak)
    uncertain=state.get("file_attempted") or state.get("stdout_started")
    receipt_sink({"status":"commit_in_doubt" if uncertain else "not_committed",
              "reason":exc.code if isinstance(exc,ArlError) else exc["code"],
              "wall_ms":str(wall),"target_may_exist":bool(state.get("file_attempted")),
              "success_receipt":False})
    if state.get("stdout_started"):
        # A pipe/file could already contain a prefix. Appending a second JSON
        # value would corrupt the protocol and falsely suggest an atomic reply.
        receipt_sink({"failure_report":json.loads(raw)})
    else:
        emit(raw)
    return 2

def _finalize(cmd,got,physical,output,*,cancel=None,external_guard=None,emit=None,receipt_sink=None,staging_dir=None):
    from .supervisor import PublicationGuard
    emit=_emit if emit is None else emit
    receipt_sink=_receipt if receipt_sink is None else receipt_sink
    draft=_Draft(output,staging_dir)
    state={"file_attempted":False,"linked":False,"stdout_started":False}
    guard=None
    try:
        guard=PublicationGuard(got,physical,cancel=cancel,external_guard=external_guard)
        with guard.enforce():
            raw=got.payload
            _validate_final(cmd,raw,guard)
            # All expensive preparation and at least one full write/flush/fsync
            # precede the final report observation. Re-sealing, final validation,
            # final fsync and publication remain under the SAME deadline.
            draft.stage(raw,guard)
            sample=guard.wall_ms()
            if cmd=="compile":
                send=data.canonical({"status":"compiled_verified","artifact":data.digest(raw),"bytes":len(raw)})
                guard.output(send); rc=0
            elif cmd=="verify":
                send=raw;rc=0
            else:
                obj=data.load_json(raw,limit=report.MAX_REPORT,code="E_INTERNAL",phase="report",path="report")
                final=_stamp(cmd,obj,sample,guard.peak_bytes())
                _validate_final(cmd,final,guard)
                # Revalidate and durably stage the exact stamped final bytes.
                if final!=raw:draft.stage(final,guard)
                raw=send=final
                rc=(0 if obj["status"]=="completed" else 2) if cmd=="run" else (
                    0 if obj["status"] in ("replayed_equivalent","compared_equivalent") else 2)
            guard.step(max(1,len(raw)))
            publication_hash=data.digest(raw)
            guard.check()
            draft.link(guard,state)
            guard.check()
            state["stdout_started"]=True
            emit(send)
            guard.check()
            published=guard.wall_ms()
            # The actual after-commit measurement is outside the report bytes
            # (which cannot include the duration of serializing themselves).
            receipt={"status":"commit_confirmed","code":rc,"wall_ms":str(published),
                     "report_seal_sample_ms":str(sample),"sha256":publication_hash}
            guard.check()
        receipt_sink(receipt)
        return rc
    except FileExistsError:
        # Kernel link(EEXIST) is non-overwriting; no new destination was linked.
        if guard is not None:
            try:guard.check()
            except ArlError as e:return _stopped(e,guard.wall_ms(),guard.peak_bytes(),state,emit=emit,receipt_sink=receipt_sink)
        emit(data.canonical({"status":"cli_error","reason":"invalid_local_input_or_output"}));return 3
    except ArlError as e:
        return _stopped(e,guard.wall_ms() if guard else got.wall_ms,
                        guard.peak_bytes() if guard else got.peak_bytes,state,emit=emit,receipt_sink=receipt_sink)
    except (MemoryError,OSError,TypeError,KeyError,ValueError,report.ReportRejected):
        # If e.g. link or transport raises after the call was admitted, only
        # uncertainty can be claimed, regardless of whether a target exists.
        code="I_TIME" if guard is not None and time.monotonic_ns()>=guard.deadline_ns else "I_HOST"
        return _stopped(ArlError(code,"report","report"),guard.wall_ms() if guard else got.wall_ms,
                        guard.peak_bytes() if guard else got.peak_bytes,state,emit=emit,receipt_sink=receipt_sink)
    finally:
        draft.cleanup()


@dataclass(frozen=True)
class _WinFinalizer:
    cmd:str
    output:str|None
    prior:object
    physical:object
    staging_dir:str|None

    def __call__(self,raw,outer):
        # Only a trusted child after native Job assignment executes this.
        # Its stdout uses the dedicated duplicated OUTPUT handle. Success
        # receipt is returned privately and emitted ONLY by the parent.
        local=[]
        rc=_finalize(self.cmd,replace(self.prior,payload=raw),self.physical,self.output,
                     external_guard=outer,emit=outer.emit_stdout,receipt_sink=local.append,
                     staging_dir=self.staging_dir)
        return data.canonical({"rc":rc,"receipts":local},limit=4096)

def _finalize_windows(cmd,got,physical,output,*,cancel=None):
    from .supervisor import (run_windows_publication,FILE_ATTEMPTED,FILE_LINKED,
                             STDOUT_ATTEMPTED,STDOUT_FLUSHED)
    # A parent-created same-directory private staging directory is the sole
    # cleanup target; a killed publication child cannot orphan a draft or
    # cause deletion of the requested destination.
    temp=None
    try:
        if time.monotonic_ns()>=got.deadline_ns:
            return _stopped(ArlError("I_TIME","report","report"),got.wall_ms,got.peak_bytes,{})
        if output:
            temp=tempfile.TemporaryDirectory(prefix=".arl6-pub-",dir=Path(output).parent)
        worker=_WinFinalizer(cmd,output,replace(got,payload=b""),physical,temp.name if temp else None)
        result=run_windows_publication(worker,got,physical,cancel=cancel)
        flags=result.publication_flags
        state={"file_attempted":bool(flags&FILE_ATTEMPTED),"linked":bool(flags&FILE_LINKED),
               "stdout_started":bool(flags&STDOUT_ATTEMPTED)}
        elapsed=(max(0,time.monotonic_ns()-got.beginning_ns)+999999)//1000000
        if result.diagnostic is not None:
            return _stopped(result.diagnostic,elapsed,result.peak_bytes,state)
        if result.deadline_ns is None or time.monotonic_ns()>=result.deadline_ns:
            return _stopped(ArlError("I_TIME","report","report"),elapsed,result.peak_bytes,state)
        if cancel is not None and cancel():
            return _stopped(ArlError("I_HOST","report","report"),elapsed,result.peak_bytes,state)
        obj=data.load_json(result.payload,limit=4096,code="E_INTERNAL",phase="report",path="report")
        rc=obj["rc"]; receipts=obj["receipts"]
        if type(rc) is not int or rc not in (0,2,3) or type(receipts) is not list or not flags&STDOUT_FLUSHED:
            return _stopped(ArlError("I_HOST","report","report"),elapsed,result.peak_bytes,state)
        if rc==0 and (output and not flags&FILE_LINKED or not any(rr.get("status")=="commit_confirmed" for rr in receipts)):
            return _stopped(ArlError("I_HOST","report","report"),elapsed,result.peak_bytes,state)
        for rr in receipts:
            if rr.get("status")=="commit_confirmed":
                rr["wall_ms"]=str(elapsed)
                rr["peak_working_set_bytes"]=None if result.peak_bytes is None else str(result.peak_bytes)
                rr["peak_job_commit_bytes"]=None if result.peak_commit_bytes is None else str(result.peak_commit_bytes)
            _receipt(rr)
        if time.monotonic_ns()>=result.deadline_ns:
            # Receipt transport itself cannot turn an already-late syscall
            # into a success return; report in-doubt without a second stdout.
            return _stopped(ArlError("I_TIME","report","report"),elapsed,result.peak_bytes,state)
        return rc
    except (OSError,ValueError,TypeError,KeyError,ArlError):
        code="I_TIME" if time.monotonic_ns()>=got.deadline_ns else "I_HOST"
        return _stopped(ArlError(code,"report","report"),(max(0,time.monotonic_ns()-got.beginning_ns)+999999)//1000000,
                        got.peak_bytes,locals().get("state",{}))
    finally:
        if temp is not None:temp.cleanup()

def _parse_sources(items):
    result={}
    for item in items or []:
        key,eq,path=item.partition("=")
        if not eq or not key or not path or key in result:raise ValueError("source mapping")
        result[key]=path
    return result

def main(argv=None,*,cancel=None):
    beginning=time.monotonic_ns()
    from .supervisor import HostLimits,run_supervised
    p=argparse.ArgumentParser(prog="arl6.g2",description="ARL r3 offline test-only G2")
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("version")
    def hard(q):
        q.add_argument("--hard-wall-ms",type=int,default=30000)
        q.add_argument("--hard-memory-bytes",type=int,default=512*1024*1024)
        q.add_argument("--hard-steps",type=int,default=100_000_000)
    def source(q):
        q.add_argument("--project")
        q.add_argument("--source",action="append",metavar="MODULE=PATH")
    c=sub.add_parser("compile");source(c);c.add_argument("--output",required=True);hard(c)
    v=sub.add_parser("verify");v.add_argument("--artifact",required=True);hard(v)
    r=sub.add_parser("run");source(r);r.add_argument("--artifact");r.add_argument("--policy")
    r.add_argument("--snapshot",required=True);r.add_argument("--output");hard(r)
    x=sub.add_parser("replay");x.add_argument("--index",required=True);x.add_argument("--permit",required=True)
    x.add_argument("--decision-ms",required=True,help="explicit synthetic permit clock, not snapshot time")
    for name in ("project","artifact","report","policy","snapshot","database"):x.add_argument("--"+name,required=name in ("project","artifact","report","policy"))
    x.add_argument("--output");hard(x)
    args=p.parse_args(argv);cmd=args.command
    if cmd=="version":
        _emit(data.canonical({"stage":"G2","semantics":data.SEMANTICS,"mode":"test","signing":False,"real_collection":False,"backend":"vm"}));return 0
    try:
        req={"command":cmd}
        if cmd=="compile" or cmd=="run":
            src=_parse_sources(args.source)
            art=getattr(args,"artifact",None)
            if art is not None and not art:raise ValueError("empty artifact path")
            if (art is not None)==bool(args.project and src):raise ValueError("supply artifact or locked project with source mapping")
            if art is not None and (args.project or src):raise ValueError("ambiguous artifact and source")
            req.update(project=args.project,sources=src,artifact=art)
            if cmd=="run":req.update(policy=args.policy,snapshot=args.snapshot)
        if cmd=="verify":req.update(artifact=args.artifact)
        if cmd=="replay":
            req.update(index=args.index,permit=args.permit,decision_ms=args.decision_ms,
                       materials={k:getattr(args,k) for k in ("project","artifact","report","policy","snapshot","database") if getattr(args,k) is not None})
        physical=HostLimits(args.hard_wall_ms,args.hard_memory_bytes,args.hard_steps)
        v=_validate_run if cmd=="run" else _validate_replay if cmd=="replay" else None
        got=run_supervised(_worker,data.canonical(req,limit=data.MIB),physical,validate=v,
                           cancel=cancel,beginning_ns=beginning)
        if got.diagnostic is not None:
            # The independent failure channel is reserved after a stop; never
            # publish a success artifact or write a new requested report file.
            return _stopped(got.diagnostic,got.wall_ms,got.peak_bytes,{})
        if got.payload is None:raise ValueError("no supervisor output")
        if sys.platform=="win32":
            return _finalize_windows(cmd,got,physical,getattr(args,"output",None),cancel=cancel)
        return _finalize(cmd,got,physical,getattr(args,"output",None),cancel=cancel)
    except (ValueError,OSError,KeyError,TypeError,report.ReportRejected):
        _emit(data.canonical({"status":"cli_error","reason":"invalid_local_input_or_output"}));return 3
