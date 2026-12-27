"""Explicit local inputs only. No scans, writes, network, or automatic legacy routing."""
import argparse
import json
import sys
from pathlib import Path
from .errors import ArlError

def emit(obj):
    sys.stdout.buffer.write(json.dumps(obj, ensure_ascii=True, allow_nan=False, sort_keys=True,
                                       separators=(",",":")).encode("ascii")+b"\n")

def read_file(name, limit):
    p = Path(name)
    if not p.is_file(): raise ValueError("not a regular file")
    with p.open("rb") as f: data = f.read(limit+1)
    if len(data)>limit: raise ValueError("CLI file too large")
    return data

def protocol(name,limit,code,phase,path):
    from .data import load_json
    p=Path(name)
    if not p.is_file(): raise ValueError("not a regular file")
    with p.open("rb") as stream: blob=stream.read(limit+1)
    return load_json(blob,limit=limit,code=code,phase=phase,path=path)

def read_project(a):
    sources={}
    # Parse only the paths explicitly supplied by the operator. No lookup by project module name.
    if len(a.source)>64: raise ValueError("module limit")
    for text in a.source:
        ident,sep,path = text.partition("=")
        if not sep or not ident or not path or ident in sources: raise ValueError("module mapping")
        sources[ident]=path
    files={}
    for i,ident in enumerate(sorted(sources)):
        p=Path(sources[ident])
        if not p.is_file(): raise ValueError("not a regular file")
        with p.open("rb") as stream: raw=stream.read(262145)
        if not 1<=len(raw)<=262144: raise ArlError("S_LIMIT","input","source/"+str(i))
        files[ident]=raw
        if sum(map(len,files.values()))>2*1024*1024: raise ArlError("S_LIMIT","input","source")
    return protocol(a.project,1048576,"M_LOCK","input","project"),files

def main(argv=None):
    p=argparse.ArgumentParser(prog="arl6",description="ARL G1 offline synthetic source reference")
    subs=p.add_subparsers(dest="cmd",required=True)
    subs.add_parser("version",help="show the explicit identities and limits")
    for name in ("project","check","run"):
        q=subs.add_parser(name)
        q.add_argument("--project",required=True,metavar="PROJECT.json")
        q.add_argument("--source",action="append",required=True,metavar="MODULE=PATH")
        if name=="run":
            q.add_argument("--snapshot",required=True,metavar="SNAPSHOT.json")
            q.add_argument("--policy",required=True,metavar="POLICY.test.json")
    q=subs.add_parser("legacy",help="explicit offline historical binary frame; no migration")
    q.add_argument("--format",choices=("text5","ast5"),required=True)
    q.add_argument("--backend",choices=("rust",),help="regulated Windows historical Rust entry",required=True)
    q.add_argument("--frame",required=True)
    q.add_argument("--repeat",action="store_true",help="compare two exact historical responses, no auto repair")
    a=p.parse_args(argv)
    try:
        if a.cmd=="version":
            emit({"stage":"G1","language":"0.6","semantics":"arl/0.6-r3","isa":1,"cost":1,
                  "library":"arl.lib/1","mode":"offline_synthetic","vm":False,"release":False})
            return 0
        if a.cmd=="legacy":
            from .compat import CAPS, LegacyUnavailable, LegacyControllerError, legacy_wire
            try:
                frame=read_file(a.frame,12+sum(CAPS))
                wire=legacy_wire(frame,mode="--"+a.format,backend=a.backend)
                if a.repeat:
                    import hashlib
                    again=legacy_wire(frame,mode="--"+a.format,backend=a.backend)
                    same=wire==again
                    emit({"stage":"historical_repeat","backend":a.backend,"format":a.format,
                          "same_bytes":same,"sha256":hashlib.sha256(wire).hexdigest()})
                    return 0 if same else 2
            except (LegacyUnavailable, LegacyControllerError) as exc:
                emit({"status":"unavailable","stage":"legacy","code":type(exc).__name__});return 3
            sys.stdout.buffer.write(wire)
            return 0
        from . import data,pipeline
        proj,src=read_project(a)
        if a.cmd=="project":
            checked=data.validate_project(proj,src)
            emit(dict(stage="project",status="ok",entry=checked["entry"],modules=len(checked["modules"])))
        elif a.cmd=="check":
            pipeline.compile_frontend(proj,src)
            emit(dict(stage="static",status="ok"))
        else:
            # Frontend rejects a bad source before trying to decode snapshot data.
            from . import reference
            checked=pipeline.compile_frontend(proj,src)
            policy=protocol(a.policy,1048576,"P_DENIED","authorize","project")
            session=pipeline.authorize_frontend(checked,policy)
            snap=protocol(a.snapshot,8*1024*1024,"N_SCHEMA","snapshot","snapshot")
            report=reference.run(session.bind_snapshot(snap))
            emit(report)
            return 0 if report["status"]=="completed" else 2
        return 0
    except ArlError as exc:
        from .pipeline import failure
        emit(failure(exc));return 2
    except (OSError,ValueError) as exc:
        # Operator input errors are not language evidence and do not reveal local filenames.
        emit({"status":"cli_error","code":"LOCAL_INPUT","reason":type(exc).__name__});return 3

if __name__=="__main__": sys.exit(main())
