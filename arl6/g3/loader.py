"""P5 research controller. Only explicit isolated lab sessions can use it.

This is an in-process trusted-test harness, not an authorization service or
an arbitrary Python sandbox. Test-laboratory envelopes never constitute R2
current/historical production reports. No adapters or live observations.
"""
from dataclasses import dataclass
from threading import RLock
from weakref import WeakKeyDictionary
from .. import data
from ..errors import ArlError
from ..g2 import host, report, replay

_SCHEMA="arl.g3.lab-envelope/1"
_SEAL=object()
_FROZEN_MINIMAL=object()
_ROUTES=("current","historical")
_TRUST_STATUS=("trusted","expired","revoked","withdrawn","unknown","unavailable")

def _deny(phase="authorize"):
    raise ArlError("P_DENIED",phase,"report" if phase=="report" else "project")

def _clock(n):
    if type(n) is not int or not 0<=n<2**64: _deny()
    return n

def _hash(v):
    return type(v) is str and len(v)==71 and v.startswith("sha256:") and all(c in "0123456789abcdef" for c in v[7:])

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class LabPermit:
    _seal:object
    transport_id:str
    policy_id:str
    route:str
    expires_ms:int

class LabAuthority:
    """Explicit fixture-only governance, simulated clock and revocation.

    The owner is the trusted local test driver, which alone issues permissions.
    A permit is a one-use capability in this registry, not an authorization
    encoded in bundle content. There is no real-world credential or device API.
    """
    def __init__(self,now_ms,*,test_lab=False):
        if test_lab is not True:_deny()
        self._lock=RLock();self._now=_clock(now_ms)
        self._permits=WeakKeyDictionary();self._committed=0

    @property
    def now_ms(self):
        with self._lock:return self._now

    @property
    def commits(self):
        with self._lock:return self._committed

    def advance(self,now_ms):
        n=_clock(now_ms)
        with self._lock:
            if n<self._now:raise ArlError("P_TRUST","trust","package")
            self._now=n

    def permit(self,*,transport_id,policy_id,route,expires_ms):
        with self._lock:
            if not _hash(transport_id) or not _hash(policy_id) or route not in _ROUTES or _clock(expires_ms)<=self._now:
                _deny()
            p=LabPermit(_SEAL,transport_id,policy_id,route,expires_ms)
            self._permits[p]=("fresh",(transport_id,policy_id,route,expires_ms))
            return p

    def revoke(self,permit):
        with self._lock:
            if type(permit) is not LabPermit or permit not in self._permits:_deny()
            self._permits[permit]=("revoked",self._permits[permit][1])

    def _check(self,permit,raw,policy,route,*,phase="authorize",start=False):
        if (type(permit) is not LabPermit or permit._seal is not _SEAL or
            self._permits.get(permit)!=("fresh" if start else "active",(permit.transport_id,permit.policy_id,permit.route,permit.expires_ms)) or
            self._now>=permit.expires_ms or permit.route!=route or
            type(raw) is not bytes or type(policy) is not bytes or
            data.digest(raw)!=permit.transport_id or data.digest(policy)!=permit.policy_id):
            _deny(phase)
        if start:self._permits[permit]=("active",self._permits[permit][1])

    def _close(self,permit):
        if type(permit) is LabPermit and self._permits.get(permit,(None,None))[0]=="active":
            self._permits[permit]=("used",self._permits[permit][1])

def _status(s):
    return "trusted" if s=="valid" else s if s in _TRUST_STATUS else "unknown"

def _trust_record(release,current_status,decision,checked=None):
    if release is None:return {"adopted":None,"current":"unknown","checked_ms":None,"checked":None}
    return {"adopted":{"epoch":str(release.trust_epoch),"digest":release.trust_digest,
            "updated_ms":str(release.trust_updated_ms)},"current":_status(current_status),"checked_ms":str(decision),
            "checked":None if checked is None else {"epoch":str(checked.epoch),"digest":checked.digest,"updated_ms":str(checked.updated_ms)}}

def _identity(release,r):
    if r["identity"] is None:return None
    p=release.manifest
    # Bind all signed release identities to the *actual* G2 report artifact.
    i=r["identity"]
    if i["artifact"]!=p["artifact"]["digest"] or i["project"]!=release.verified.project_id:
        raise ArlError("M_LOCK","report","report")
    return {"manifest":release.manifest_id,"transport":release.transport_id,
            "publisher":p["publisher"],"release":p["release"],"version":p["version"],
            "artifact":i["artifact"],"project":i["project"],"snapshot":i["snapshot"],
            "protection":p["protection"],"recipient":p["recipient"]}

def _envelope(route,r,*,release=None,adopted_ms=None,current_status="unknown",decision=None,committed=False,checked=None):
    # adopted_ms is the original archived decision on historical route.
    return {"schema":_SCHEMA,"mode":"test-lab","route":route,"production_approved":False,
            "formal_success":False,"lab_committed":committed,"trust":_trust_record(release,current_status,decision,checked),
            "adopted_decision_ms":None if adopted_ms is None else str(adopted_ms),
            "release_identity":None if release is None else _identity(release,r),"test_report":r}

def failure(route,exc,*,release=None,adopted_ms=None,current_status="unknown",decision=None,known=None,limits=None):
    """A separate, minimal failure channel; never expose successful details."""
    kw={}
    if known is not None:
        kw={"limits":known["limits"],"logical":(known["work"],known["memory"]),
            "wall_ms":known["wall_ms"],"peak_bytes":known["peak_bytes"],"backend":"vm"}
    elif limits is not None:kw={"limits":limits}
    # Normalize only the trust/package-specific roots to the R1 fixed root
    # namespace. No arbitrary exception messages or external keys are exposed.
    if isinstance(exc,dict):exc=ArlError(**exc)
    if isinstance(exc,ArlError):
        path=exc.path
        for root in ("trust","manifest","envelope"):
            if path==root or path.startswith(root+"/"):
                path="package/"+path;break
        exc=ArlError(exc.code,exc.phase,path,exc.byte,exc.function,exc.pc)
    r=report.failure(exc,**kw)
    return _envelope(route,r,release=release,adopted_ms=adopted_ms,current_status=current_status,decision=decision)

def validate_envelope(raw):
    """Structural lab self-consistency, never authentication of a detached result."""
    if type(raw) is bytes:
        raw=data.load_json(raw,limit=report.MAX_REPORT,code="E_INTERNAL",phase="report",path="report")
    def req(ok):
        if not ok:raise ArlError("E_INTERNAL","report","report")
    req(type(raw) is dict and set(raw)=={"schema","mode","route","production_approved","formal_success","lab_committed",
        "trust","adopted_decision_ms","release_identity","test_report"})
    req(raw["schema"]==_SCHEMA and raw["mode"]=="test-lab" and raw["route"] in _ROUTES)
    req(raw["production_approved"] is False and raw["formal_success"] is False and type(raw["lab_committed"]) is bool)
    r=report.validate_report(raw["test_report"])
    t=raw["trust"];i=raw["release_identity"]
    req(type(t) is dict and set(t)=={"adopted","current","checked_ms","checked"} and t["current"] in _TRUST_STATUS)
    def u(n):
        return type(n) is str and n.isascii() and n.isdecimal() and len(n)<=20 and str(int(n))==n and 0<=int(n)<2**64
    req(raw["adopted_decision_ms"] is None or u(raw["adopted_decision_ms"]))
    if t["adopted"] is None:
        req(t["current"]=="unknown" and t["checked_ms"] is None and t["checked"] is None)
    else:
        a=t["adopted"]
        req(type(a) is dict and set(a)=={"epoch","digest","updated_ms"} and u(a["epoch"]) and _hash(a["digest"]) and u(a["updated_ms"]) and u(t["checked_ms"]))
        c=t["checked"]
        if c is not None:req(type(c) is dict and set(c)=={"epoch","digest","updated_ms"} and u(c["epoch"]) and _hash(c["digest"]) and u(c["updated_ms"]))
    req((r["identity"] is None)==(i is None))
    if i is not None:
        req(type(i) is dict and set(i)=={"manifest","transport","publisher","release","version","artifact","project","snapshot","protection","recipient"})
        req(all(_hash(i[k]) for k in ("manifest","transport","artifact","project","snapshot")) and u(i["version"]))
        req(all(i[k]==r["identity"][k] for k in ("artifact","project","snapshot")))
        req(i["protection"] in ("plain","cms1") and (i["recipient"] is None if i["protection"]=="plain" else _hash(i["recipient"])))
        req(all(type(i[k]) is str and 1<=len(i[k])<=128 for k in ("publisher","release")))
        req(t["adopted"] is not None and raw["adopted_decision_ms"] is not None)
    if raw["lab_committed"]:
        req(r["status"]=="completed" and i is not None)
        if raw["route"]=="current":req(t["current"]=="trusted" and t["checked"] is not None)
    else:req(r["status"]!="completed")
    data.canonical(raw,limit=report.MAX_REPORT)
    return raw

def envelope_bytes(obj):
    return data.canonical(validate_envelope(obj),limit=report.MAX_REPORT)

def logical_envelope(obj):
    """Deterministic projection of lab records, including signed identities.

    R3 excludes physical metrics; trust clock is a fixed synthetic decision.
    Every signed input must be fixed before comparing this projection.
    """
    obj=validate_envelope(obj)
    return {**{k:obj[k] for k in obj if k!="test_report"},
            "test_report":replay.logical_projection(obj["test_report"])}

def _logical_check(guard):
    if guard is None:return None
    def step():
        try:guard.step(1,phase="execute",path="report")
        except ArlError as exc:return exc.code
        return None
    return step

def evaluate(raw,policy,snapshot,*,authority=None,permit=None,store=None,route="current",
             mode="plain",archived_art1=None,archive_config=None,archived_now_ms=None,
             historical_authorization=None,recipient_authorization=None,rollback=None,
             guard=None,test_lab=False,before_commit=None,expected_artifact=None):
    """Explicit lab evaluation of already supplied bounded fixture bytes.

    before_commit is a *trusted local test-driver* fault hook, never serialized,
    exposed by CLI, or invoked from data. It simulates authorization/trust
    changes after the VM has completed and before any lab commit. There is no
    real collection. No inspection of snapshot before complete P5/M3 admission.
    """
    if route not in _ROUTES:route="current";return failure(route,ArlError("P_DENIED","authorize","project"))
    if type(authority) is not LabAuthority or test_lab is not True:
        return failure(route,ArlError("P_DENIED","authorize","project"))
    from . import package
    release=None;session=None;r=None;initial=None;admitted=False
    adopted_ms=None
    try:
        # Isolated channel admission is independent from M3 field authorization.
        with authority._lock:
            authority._check(permit,raw,policy,route,start=True);admitted=True
            initial=authority._now
        if route=="current":
            if any(x is not None for x in (archived_art1,archive_config,archived_now_ms,historical_authorization)):_deny()
            release=package.load_release(raw,store,now_ms=initial,mode=mode,test_lab=True,
                        recipient_authorization=recipient_authorization,rollback=rollback,supervisor=guard)
            adopted_ms=initial
        else:
            if rollback is not None or archived_art1 is None or archive_config is None or historical_authorization is None:_deny()
            release=package.load_historical(raw,archived_art1,archive_config,archived_now_ms,
                        historical_authorization,mode=mode,test_lab=True,current_store=store,now_ms=initial,
                        recipient_authorization=recipient_authorization,supervisor=guard)
            adopted_ms=archived_now_ms
        if not package.is_release(release) or release.route!=route:_deny()
        if expected_artifact is not None and release.verified.artifact_digest!=expected_artifact:
            raise ArlError("M_LOCK","input","project")
        # Complete independent B4 is part of package.load* before this host
        # budget/authorization phase. A distinct immutable test policy is used.
        session=host.authorize(release.verified,policy)
        if data.thaw(data.load_json(policy,limit=data.MIB,code="P_DENIED",phase="authorize",path="project"))["decision_ms"]!=str(adopted_ms):
            _deny()
        with authority._lock:
            authority._check(permit,raw,policy,route)
            if route=="current":package.recheck(release,store,now_ms=authority._now,phase="authorize",supervisor=guard)
            else:package.historical_recheck(release,store,authority._now,historical_authorization,phase="authorize",supervisor=guard)
            if snapshot is _FROZEN_MINIMAL:
                # The CLI's single, internal fixture path; not an arbitrary
                # callback/path from untrusted bytes. First open AFTER P5/M3.
                from pathlib import Path
                path=Path(__file__).resolve().parents[2]/"fixtures"/"r3"/"snapshot.json"
                with path.open("rb") as f:snapshot=f.read(8*data.MIB+1)
                if guard is not None:guard.step(max(1,len(snapshot)),phase="snapshot",path="snapshot")
            bound=session.bind_snapshot(snapshot)
        r=report.run_bound(bound,host_check=_logical_check(guard),
                           on_deadline=None if guard is None else guard.bind_project_deadline)
        # Successful and partial/failed VM executions go through the final
        # governance check. A release / authority failure always clears details.
        if before_commit is not None:before_commit()
        with authority._lock:
            authority._check(permit,raw,policy,route,phase="report")
            now=authority._now
            # The callback below is trusted internal code ONLY. The store
            # holds its witness lock across recheck and this atomic lab receipt.
            def commit(view):
                if guard is not None:guard.step(1,phase="report",path="report")
                status="trusted" if route=="current" else _status(view)
                env=_envelope(route,r,release=release,adopted_ms=adopted_ms,current_status=status,
                              decision=now,committed=r["status"]=="completed",checked=view if route=="current" else None)
                try:envelope_bytes(env)
                except ValueError:raise ArlError("I_OUTPUT","report","report") from None
                if guard is not None:guard.step(1,phase="report",path="report")
                if env["lab_committed"]:authority._committed+=1
                return env
            if route=="current":
                return package.commit_checked(release,store,now,commit,phase="report",supervisor=guard)
            return package.commit_historical_checked(release,store,now,historical_authorization,commit,phase="report",supervisor=guard)
    except ArlError as err:
        # Final authorization/trust revocation wins over any prospective
        # success: TR-02. Keep only supervisor-confirmed W/M.
        current="unknown"
        if r is not None and (
            err.code in ("P_DENIED","P_TRUST","P_REVOKED","P_ROLLBACK","P_AUTH","P_DIGEST")
            or err.code.startswith("I_")
            or err.phase not in ("execute","report")
        ):
            err=ArlError(err.code,"report","report")
        if release is not None and store is not None:
            try:current=_status(store.current_status(release.manifest,authority.now_ms,supervisor=guard))
            except (ArlError,ValueError,AttributeError):current="unknown"
        return failure(route,err,release=release,adopted_ms=adopted_ms,current_status=current,
                       decision=authority.now_ms,known=None if r is None else r["resources"],
                       limits=None if session is None else session.limits)
    except (OSError,MemoryError):
        return failure(route,ArlError("I_HOST","report","report"),release=release,adopted_ms=adopted_ms,
                       decision=authority.now_ms,known=None if r is None else r["resources"],
                       limits=None if session is None else session.limits)
    finally:
        if admitted:
            with authority._lock:authority._close(permit)
