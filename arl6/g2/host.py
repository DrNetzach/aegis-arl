"""Three-layer G2 test host, same-round immutable authorization and M4 binding.

No adapters, input paths, callbacks, clocks, process/OS queries, or acquisition
actions are present. The controller must authorize the verified artifact BEFORE
opening/obtaining any explicit offline fixture. VM sees only a one-use capability
derived from that artifact, the authorized test policy and a fixed snapshot.
Python process-private registries protect interface composition, not arbitrary
hostile Python code importing internals or mutating the process.
"""
from dataclasses import dataclass
from threading import Lock
from types import MappingProxyType
from weakref import WeakKeyDictionary

from .. import data, frontend_guard
from ..errors import ArlError
from .library import decode_value,known,unknown

_SEAL=object()
_LOCK=Lock()
_SESSIONS=WeakKeyDictionary()
_BOUNDS=WeakKeyDictionary()
_RUNTIME=WeakKeyDictionary()

def _deny(path="project"):
    raise ArlError("P_DENIED","authorize",path)

def _mismatch():
    raise ArlError("M_LOCK","snapshot","snapshot/project")

def _snapshot_error():
    raise ArlError("N_SCHEMA","snapshot","snapshot")

def _native_identity(verified):
    from .verifier import is_verified
    if not is_verified(verified): _deny()
    # Bind to the exact immutable container and embedded project, not to a
    # similarly shaped hand-built table or caller-supplied replacement project.
    if (type(verified.raw) is not bytes or len(verified.raw)!=verified.byte_size or
            data.digest(verified.raw)!=verified.artifact_digest or
            data.digest(data.canonical(verified.project))!=verified.project_id):
        raise ArlError("M_LOCK","input","project")
    return verified.project_id

def _register(reg,obj,parts):
    with _LOCK: reg[obj]=(parts,False)
    return obj

def _registered(reg,obj,parts,*,consume=False,allow_consumed=False):
    # eq=False on all capability objects => identity-only keys.
    with _LOCK:
        rec=reg.get(obj)
        if (rec is None or (rec[1] and not allow_consumed) or len(parts)!=len(rec[0]) or
                any(a is not b for a,b in zip(parts,rec[0]))):
            _deny()
        if consume: reg[obj]=(rec[0],True)

def _deep_frozen_json(x,depth=0):
    """Exact immutable JSON projection only, not an arbitrary Mapping hook.

    Caller is the private bytes/M1/M4 path whose _freeze makes fresh mapping
    backing dicts and tuples; the original native tree has no external alias.
    The shape check is defense in depth, not authentication of arbitrary
    MappingProxy objects from an untrusted Python caller.
    """
    typ=type(x)
    if x is None or typ in (str,bool,int):return True
    if depth>=32:return False
    if typ is MappingProxyType:
        return all(type(k) is str and _deep_frozen_json(v,depth+1) for k,v in x.items())
    if typ is tuple:
        return all(_deep_frozen_json(v,depth+1) for v in x)
    return False


def _snapshot_frame(projection,raw):
    # Independently confirm the exact frozen tree really serializes to the
    # original M1-validated immutable bytes before it is registered.
    root=projection["snapshot"]
    if (type(raw) is not bytes or type(root) is not MappingProxyType or
            not _deep_frozen_json(root) or data.canonical(root,limit=8*data.MIB)!=raw):
        _mismatch()
    # Tuple and all referenced roots/values are immutable private objects.
    return (projection,root,raw,projection["snapshot_id"])


def _snapshot_frame_digest(bound,projection,raw_digest):
    frame=bound._snapshot_frame
    if frame is None or frontend_guard.active():
        # Guarded/public paths retain the original canonicalization, including
        # its actual work checkpoints and error behavior.
        return data.digest(data.canonical(projection["snapshot"]))
    # _registered(_BOUNDS, ...) already confirmed frame identity and the
    # exact projection/raw/bound ownership tuple on this very round. Never
    # trust only a matching digest, a repeated request, or equal root content.
    if (type(frame) is not tuple or len(frame)!=4 or
            frame[0] is not projection or frame[1] is not projection["snapshot"] or
            frame[2] is not bound._raw or type(frame[3]) is not str or
            frame[3]!=projection["snapshot_id"] or frame[3]!=raw_digest):
        _mismatch()
    return raw_digest


def _same_grants(v,a):
    pid=_native_identity(v)
    if (a["mode"]!="test" or a["project_id"]!=pid or
            a["requests"]!=tuple(sorted(data.requested_grants(v.project))) or
            data.digest(data.canonical(a["policy"]))!=a["policy_id"]):
        _deny()
    return pid

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _Session:
    _seal: object
    _verified: object
    _authorization: object

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()

    @property
    def verified(self): return self._verified
    @property
    def project(self): return self._verified.project
    @property
    def project_id(self): return self._verified.project_id
    @property
    def artifact_digest(self): return self._verified.artifact_digest
    @property
    def artifact_id(self): return self.artifact_digest
    @property
    def policy_id(self): return self._authorization["policy_id"]
    @property
    def limits(self): return self._authorization["limits"]

    def bind_snapshot(self,raw):
        return _Session._bind_snapshot(self,raw)

    def _bind_snapshot_bytes_once(self,raw,*,permit=None):
        # Only the explicit sealed byte trial can register a one-use permit.
        # No private flag, unactivated call, callback or guard can issue frame.
        from ._experimental_accel import CandidateUnavailable
        if type(raw) is not bytes or frontend_guard.active() or permit is None:
            raise CandidateUnavailable("snapshot trial permit unavailable")
        return _Session._bind_snapshot(self,raw,permit=permit)

    def _bind_snapshot(self,raw,*,permit=None):
        if type(self) is not _Session or self._seal is not _SEAL: _deny()
        private_bytes=False
        if permit is not None:
            from ._experimental_accel import _claim_snapshot_permit
            _claim_snapshot_permit(permit,self,raw)
            private_bytes=True
        _registered(_SESSIONS,self,(self._verified,self._authorization),consume=True)
        pid=_same_grants(self._verified,self._authorization)
        if type(raw) in (_BoundContext,_RuntimeInputs) or (
                type(raw) is dict and all(k in raw for k in ("project_id","fields","snapshot"))):
            _mismatch()
        if type(raw) is not bytes:
            if type(raw) is not dict or not data._pure_object(raw): _snapshot_error()
            try: raw=data.canonical(raw,limit=8*data.MIB)
            except (ValueError,TypeError,UnicodeError,RecursionError): _snapshot_error()
        # Shared M4 structure/projection validator (not source value evaluator).
        projection=(data._snapshot_bytes_once(self.project,raw)
                    if private_bytes and not frontend_guard.active()
                    else data.validate_snapshot(self.project,raw))
        if (projection["project_id"]!=pid or projection["snapshot"]["project"]!=pid or
                projection["snapshot_id"]!=data.digest(raw)):
            _mismatch()
        evidence=tuple(data._freeze({"key":k,"reason":f["reason"],"rows":f["rows"]})
                       for k,f in projection["fields"].items())
        # Prepare each known value once after the complete accepted projection.
        # READ/MISS is a paid constant-work immutable-reference access, never
        # a repeated canonical decode/allocation of a potentially large list.
        values=missing_values=()
        if not projection["partial"]:
            prepared=[]; misses=[]
            for desc in self.project["fields"]:
                f=projection["fields"][desc["key"]]
                prepared.append(decode_value(f["type"],f["value"]) if f["reason"]=="known"
                                else unknown(f["type"]))
                misses.append(known("bool",f["reason"]=="missing")
                              if f["reason"] in ("known","missing") else unknown("bool"))
            values=tuple(prepared); missing_values=tuple(misses)
        frame=_snapshot_frame(projection,raw) if private_bytes and not frontend_guard.active() else None
        bound=_BoundContext(_SEAL,self,projection,raw,evidence,values,missing_values,frame)
        return _register(_BOUNDS,bound,(self,projection,raw,evidence,values,missing_values,frame))

def authorize(verified,policy):
    """Authorize a genuinely verified bytecode artifact; never inspect a snapshot."""
    pid=_native_identity(verified)
    if type(policy) is bytes:
        policy=data.load_json(policy,limit=data.MIB,code="P_DENIED",
                              phase="authorize",path="project")
    if type(policy) is not dict: _deny()
    # Don't let a nested Python Mapping/iterable become executable adapter code.
    # Preserve N4 policy diagnostic ordering: an unsupported grant value is
    # denied in the grant phase; an unsupported budget value remains P_BUDGET.
    if not all(type(k) is str for k in policy): _deny()
    copied=policy.copy()
    for key in ("database","grants"):
        if key in copied and not data._pure_object(copied[key]):
            copied[key]=False
    if "limits" in copied:
        raw_limits=copied["limits"]
        if type(raw_limits) is dict and all(type(k) is str for k in raw_limits):
            # Preserve the exact first invalid work/memory/wall field even for
            # an unsupported Python object, without invoking any hooks.
            copied["limits"]={k:(v if type(v) is str else None) for k,v in raw_limits.items()}
        else:
            copied["limits"]=None
    a=data.authorize_test(verified.project,copied)
    if a["project_id"]!=pid: _deny()
    session=_Session(_SEAL,verified,a)
    return _register(_SESSIONS,session,(verified,a))

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _BoundContext:
    _seal: object
    _session: _Session
    _projection: object
    _raw: bytes
    _evidence: tuple
    _values: tuple
    _missing_values: tuple
    _snapshot_frame: object=None

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()

    @property
    def verified(self): return self._session.verified
    @property
    def project(self): return self._session.project
    @property
    def project_id(self): return self._session.project_id
    @property
    def policy_id(self): return self._session.policy_id
    @property
    def artifact_digest(self): return self._session.artifact_digest
    @property
    def artifact_id(self): return self.artifact_digest
    @property
    def limits(self): return self._session.limits
    @property
    def snapshot_id(self): return self._projection["snapshot_id"]
    @property
    def as_of_ms(self): return self._projection["as_of_ms"]
    @property
    def snapshot_size(self): return len(self._raw)
    @property
    def row_count(self): return len(self._projection["snapshot"]["rows"])
    @property
    def partial(self): return self._projection["partial"]
    @property
    def evidence(self): return self._evidence

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _RuntimeInputs:
    _seal: object
    _bound: _BoundContext

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()

    @property
    def verified(self): return self._bound.verified
    @property
    def project(self): return self._bound.project
    @property
    def project_id(self): return self._bound.project_id
    @property
    def artifact_id(self): return self._bound.artifact_id
    @property
    def artifact_digest(self): return self._bound.artifact_digest
    @property
    def policy_id(self): return self._bound.policy_id
    @property
    def limits(self): return self._bound.limits
    @property
    def snapshot_id(self): return self._bound.snapshot_id
    @property
    def snapshot_size(self): return self._bound.snapshot_size
    @property
    def row_count(self): return self._bound.row_count
    @property
    def as_of_ms(self): return self._bound.as_of_ms
    @property
    def evidence(self): return self._bound.evidence
    @property
    def partial(self): return self._bound.partial

    def _field(self,index):
        _registered(_RUNTIME,self,(self._bound,))
        b=self._bound
        _registered(_BOUNDS,b,(b._session,b._projection,b._raw,b._evidence,b._values,b._missing_values,b._snapshot_frame),allow_consumed=True)
        _registered(_SESSIONS,b._session,(b._session._verified,b._session._authorization),allow_consumed=True)
        if self.partial: raise ArlError("I_PARTIAL","snapshot","snapshot")
        if type(index) is not int or not 0<=index<len(self.project["fields"]):
            raise ArlError("E_INTERNAL","execute","report")
        return index

    def read(self,index):
        return self._bound._values[self._field(index)]

    def missing(self,index):
        return self._bound._missing_values[self._field(index)]

def _frame_has_callback(bound,callback_present):
    # An accelerated frame is issued only inside a no-callback byte trial.
    # Reject explicit composition with callback-bearing VM/report entry points.
    # Actual identity validation/consumption still occurs at claim boundaries.
    return (callback_present and type(bound) is _BoundContext and
            bound._snapshot_frame is not None)


def assert_bound(bound):
    """Check the genuine fixed context without consuming its execution right.

    A consumed context is still valid for same-round report consistency.
    This does not prove a report is an authentic execution result.
    """
    if type(bound) is not _BoundContext or bound._seal is not _SEAL: _deny()
    s=bound._session
    _registered(_BOUNDS,bound,(s,bound._projection,bound._raw,bound._evidence,bound._values,bound._missing_values,bound._snapshot_frame),allow_consumed=True)
    _registered(_SESSIONS,s,(s._verified,s._authorization),allow_consumed=True)
    pid=_same_grants(s._verified,s._authorization)
    projection=bound._projection
    if (projection["project_id"]!=pid or projection["snapshot"]["project"]!=pid):
        _mismatch()
    raw_digest=data.digest(bound._raw)
    if (projection["snapshot_id"]!=raw_digest or
            projection["snapshot_id"]!=_snapshot_frame_digest(bound,projection,raw_digest)):
        _mismatch()

def claim(bound):
    """One-use public VM boundary; never accepts raw project or projection."""
    assert_bound(bound)
    s=bound._session
    _registered(_BOUNDS,bound,(s,bound._projection,bound._raw,bound._evidence,bound._values,bound._missing_values,bound._snapshot_frame),consume=True)
    inputs=_RuntimeInputs(_SEAL,bound)
    return _register(_RUNTIME,inputs,(bound,))

