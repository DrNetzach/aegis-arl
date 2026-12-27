"""R3 content-addressed synthetic offline replay, no original evidence collection.

Archived policy is not itself permission to access the replay bundle. A separate
explicit local test permit binds the exact index hash to a recipient, purpose,
expiry and snapshot permission. This tests the workflow; not a production
identity/authentication service. No URI/file path is constructed from a digest.
"""
from pathlib import Path
from .. import data
from ..errors import ArlError
from . import report

_PROTOCOL = ("language","semantics","isa","cost","library")
_FIELDS = (*_PROTOCOL,"identity","as_of_ms","status","overall","scope","reason","diagnostic","rules","evidence")
_MATERIALS=("report","project","artifact","policy","snapshot")
_LIMITS={"report":8*data.MIB,"project":data.MIB,"artifact":8*data.MIB,"policy":data.MIB,
         "snapshot":8*data.MIB,"database":8*data.MIB}

class ReplayRejected(ValueError):
    pass

def _need(ok,message):
    if not ok:raise ReplayRejected(message)

def _permit(raw,index_bytes,now_ms):
    if type(raw) is bytes:
        try:raw=data.load_json(raw,limit=data.MIB,code="P_DENIED",phase="authorize",path="project")
        except ArlError:raise ReplayRejected("permit bytes") from None
    if type(raw) is dict: raw=raw.copy()
    _need(type(raw) is dict and set(raw)=={"mode","recipient","purpose","index","expires_ms","allow_snapshot"},
          "explicit local test permit required")
    _need(all(type(raw[k]) is str for k in ("mode","recipient","purpose","index","expires_ms")) and
          raw["mode"]=="test" and raw["recipient"]=="local-review" and raw["purpose"]=="offline-replay" and
          type(raw["allow_snapshot"]) is bool and raw["index"]==data.digest(index_bytes),"permit binding")
    try:
        expires=report._u64(raw["expires_ms"]);now=report._u64(now_ms)
    except report.ReportRejected:raise ReplayRejected("permit clock") from None
    _need(now<expires,"permit expired")
    return raw

def validate_index(raw):
    try:
        x=report.native(raw,"replay",data.MIB)
        report._u64(x["as_of_ms"])
        for v in x["limits"].values(): report._u64(v,positive=True)
        _need(x["trust"] is None and x["transport"] is None,"signed history unsupported")
        return x
    except report.ReportRejected:raise ReplayRejected("index schema") from None

def logical_projection(r):
    resources=r["resources"];lim=resources["limits"] or {}
    return {**{name:r[name] for name in _FIELDS},"work":resources["work"],"memory":resources["memory"],
            "work_limit":lim.get("work"),"memory_limit":lim.get("memory")}

def first_difference(a,b,path=""):
    # Strict types (bool != int). Report protocol has only JSON types.
    if type(a) is not type(b):return path or "/"
    if type(a) is dict:
        for key in sorted(set(a)|set(b)):
            at=path+"/"+key
            if key not in a or key not in b:return at
            diff=first_difference(a[key],b[key],at)
            if diff is not None:return diff
        return None
    if type(a) is list:
        for i,(x,y) in enumerate(zip(a,b)):
            diff=first_difference(x,y,path+"/"+str(i))
            if diff is not None:return diff
        return None if len(a)==len(b) else path+"/"+str(min(len(a),len(b)))
    return None if a==b else path or "/"

def create_index(report_bytes, project_bytes, artifact_bytes, snapshot_bytes, policy_bytes):
    """Bind a test report to exact local material after archived authorization.

    No file read, write or transfer, and no grant of replay access. Caller has
    explicitly supplied raw local materials; the snapshot is not even hashed
    before the explicit synthetic policy is accepted. Detached report
    consistency still does not certify its dynamic truth.
    """
    from . import verifier,host
    _need(all(type(v) is bytes for v in (report_bytes,project_bytes,artifact_bytes,policy_bytes)),
          "original canonical material bytes")
    try:
        r=report.validate_report(report_bytes);ident=r["identity"]
        _need(ident is not None and r["resources"]["limits"] is not None,"report lacks replay identity")
        lock={"project":data.digest(project_bytes),"artifact":data.digest(artifact_bytes)}
        _need(all(lock[k]==ident[k] for k in lock),"index creation material mismatch")
        v=verifier.verify(artifact_bytes)
        _need(v.project_id==lock["project"] and data.canonical(v.project)==project_bytes,"index project lock")
        session=host.authorize(v,policy_bytes)
        _need(report.equal(session.limits,r["resources"]["limits"]),"index effective limits")
        # Separate access boundary. The snapshot argument remains untouched on
        # a denied policy/project mismatch.
        _need(type(snapshot_bytes) is bytes,"original snapshot bytes")
        bound=session.bind_snapshot(snapshot_bytes)
        lock["snapshot"]=bound.snapshot_id
        _need(ident["snapshot"]==lock["snapshot"],"index snapshot lock")
        report.validate_report(report_bytes,bound=bound)
        x={"schema":"arl.replay/2",**{k:r[k] for k in _PROTOCOL},**lock,
           "report":data.digest(report_bytes),"policy":data.digest(policy_bytes),"transport":None,"trust":None,
           "as_of_ms":r["as_of_ms"],"limits":r["resources"]["limits"]}
        return validate_index(data.canonical(x))
    except (ArlError,report.ReportRejected):
        raise ReplayRejected("index creation material rejected") from None

def _read_file(path,kind,guard=None):
    # Paths come from explicit CLI args, never from the index/digests.
    cap=_LIMITS[kind];p=Path(path)
    if not p.is_file():raise ReplayRejected("material unavailable: "+kind)
    with p.open("rb") as f: raw=f.read(cap+1)
    if len(raw)>cap:raise ReplayRejected("material limit: "+kind)
    if guard is not None:guard.step(max(1,len(raw)),phase="report",path="report")
    return raw

def _review(index,permit,now_ms,fetch,*,guard=None,host_check=None,on_deadline=None):
    """Trusted internal fetch selects only explicitly supplied material slots."""
    from . import verifier,host
    if type(index) is not bytes:
        raise ReplayRejected("original canonical index bytes required")
    grant=_permit(permit,index,now_ms);idx=validate_index(index)
    def get(name,expected,*,optional=False):
        raw=fetch(name)
        if raw is None and optional:return None
        if raw is None:raise ReplayRejected("missing material: "+name)
        _need(type(raw) is bytes and len(raw)<=_LIMITS[name] and data.digest(raw)==expected,
              "content mismatch: "+name)
        return raw
    oldraw=get("report",idx["report"])
    try:old=report.validate_report(oldraw)
    except report.ReportRejected:raise ReplayRejected("original report rejected") from None
    ident=old["identity"]
    _need(ident is not None and all(ident[x]==idx[x] for x in ("artifact","project","snapshot")),"report/index binding")
    _need(old["as_of_ms"]==idx["as_of_ms"] and report.equal(old["resources"]["limits"],idx["limits"]) and
          all(old[x]==idx[x] for x in _PROTOCOL),"report/index time/version/budget")
    projectraw=get("project",idx["project"]);art=get("artifact",idx["artifact"]);pol=get("policy",idx["policy"])
    v=verifier.verify(art,supervisor=guard)
    _need(v.project_id==idx["project"] and data.canonical(v.project)==projectraw,"artifact project binding")
    session=host.authorize(v,pol)
    _need(report.equal(session.limits,idx["limits"]),"effective replay limits")
    if v.project["database"] is not None:
        # Synthetic VM reads only the fixed snapshot; full replay still requires the locked DB
        # artifact when the descriptor is non-null. Its bytes are never interpreted here.
        db=get("database",v.project["database"]["digest"],optional=True)
        if db is None:return {"status":"materials_insufficient","missing":["database"],"replayed":False}
    if not grant["allow_snapshot"]:
        return {"status":"materials_insufficient","missing":["snapshot_permission"],"replayed":False}
    snap=get("snapshot",idx["snapshot"],optional=True)
    if snap is None:return {"status":"materials_insufficient","missing":["snapshot"],"replayed":False}
    bound=session.bind_snapshot(snap)
    _need(bound.as_of_ms==idx["as_of_ms"] and bound.snapshot_id==idx["snapshot"],"fixed snapshot binding")
    try:report.validate_report(oldraw,bound=bound)
    except report.ReportRejected:raise ReplayRejected("original report/context mismatch") from None
    # A different original executable is not silently claimed to have been replayed.
    reference=old["backend"]=="reference"
    if not reference and (old["backend"]!="vm" or old["backend_version"]!=report._backend_version()):
        return {"status":"not_comparable","reason":"original_backend_unavailable","replayed":False,
                "original_report":idx["report"],"original_backend":old["backend_version"]}
    new=report.run_bound(bound,host_check=host_check,on_deadline=on_deadline)
    difference=first_difference(logical_projection(old),logical_projection(new))
    if any((r.get("diagnostic") or {}).get("code") in ("I_TIME","I_HOST","I_OUTPUT") for r in (old,new)):
        state="not_comparable"
    elif difference is not None:state="different"
    else:state="compared_equivalent" if reference else "replayed_equivalent"
    return {"status":state,"replayed":state=="replayed_equivalent","first_difference":difference,
            "original_report":idx["report"],"new_report_id":report.report_id(new),
            "original_backend":old["backend_version"],"new_backend":new["backend_version"],
            "original_identity":old["identity"],"new_identity":new["identity"],
            "original_limits":old["resources"]["limits"],"new_limits":new["resources"]["limits"],
            "new_report":new}

def replay(index,materials,permit,now_ms,*,guard=None,host_check=None,on_deadline=None):
    """No user-controlled callback is invoked. Each material is an explicit bytes slot."""
    _need(type(materials) is dict and set(materials)<=set(_LIMITS),"material slots")
    frozen=materials.copy()
    return _review(index,permit,now_ms,frozen.get,guard=guard,host_check=host_check,on_deadline=on_deadline)

def replay_files(index,paths,permit,now_ms,*,guard=None,host_check=None,on_deadline=None):
    """File-backed CLI controller; snapshot is opened only after independent policy check."""
    _need(type(paths) is dict and set(paths)<=set(_LIMITS) and all(type(v) is str for v in paths.values()),"explicit material paths")
    frozen=paths.copy()
    return _review(index,permit,now_ms,lambda k:_read_file(frozen[k],k,guard) if k in frozen else None,
                   guard=guard,host_check=host_check,on_deadline=on_deadline)
