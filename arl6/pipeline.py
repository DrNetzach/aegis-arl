"""Offline frontend wiring. Only a same-round authorized context can run."""
from collections.abc import Mapping
from dataclasses import dataclass,field
from threading import Lock
from types import MappingProxyType
from weakref import WeakSet

from .errors import ArlError

_SEAL=object()
_registry_lock=Lock()
_registry=WeakSet()


def _register(obj):
    with _registry_lock: _registry.add(obj)
    return obj


def _registered(obj):
    with _registry_lock: return obj in _registry


def _deny(path="project"):
    raise ArlError("P_DENIED","authorize",path)


def fixture_sources(row):
    if "sources" in row and "source" in row:
        raise ValueError("fixture specifies both source and sources")
    items = row["sources"] if "sources" in row else {row["project"]["entry"]: row["source"]}
    if not isinstance(items, dict) or not all(isinstance(k,str) and isinstance(v,str) for k,v in items.items()):
        raise ValueError("invalid source mapping")
    return {k:s.encode("utf-8","strict") for k,s in items.items()}


@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _CheckedProgram(Mapping):
    __hash__=object.__hash__
    __eq__=object.__eq__
    _seal: object
    _tree: Mapping
    _sources: Mapping
    project_id: str

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()

    def __getitem__(self,key): return self._tree[key]
    def __iter__(self): return iter(self._tree)
    def __len__(self): return len(self._tree)


def compile_frontend(project,sources,*,guard=None):
    from . import parser,typecheck,data,frontend_guard as _wg
    # Guard is scoped to this same invocation and all concrete source passes.
    with _wg.measuring(guard,"input","project"):
        _wg.tick()
        # Acquire the caller mapping once, before size, digest and parser use.
        src=data.snapshot_sources(sources)
        p=data.validate_project(project,src,check_graph=False)
        modules={m["path"]:parser.parse(src[m["path"]],style=m["style"],module=i,guard=guard)
                 for i,m in enumerate(_wg.items(p["modules"]))}
    with _wg.measuring(guard,"link","project"):
        data.dependency_order(p)
    with _wg.measuring(guard,"static","project"):
        checked=typecheck.check(p,modules,guard=guard)
        locked=data._freeze(checked)
        _wg.tick()
        return _register(_CheckedProgram(_SEAL,locked,MappingProxyType(src),
                               data.digest(data.canonical(locked["project"]))))


def _checked_id(checked):
    from . import data
    if type(checked) is not _CheckedProgram or checked._seal is not _SEAL or not _registered(checked): _deny()
    if data.digest(data.canonical(checked["project"]))!=checked.project_id:
        raise ArlError("M_LOCK","input","project")
    return checked.project_id


@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _AuthorizedSession:
    _seal: object
    _checked: _CheckedProgram
    _authorization: Mapping
    _lock: object=field(default_factory=Lock,repr=False,compare=False)
    _used: bool=field(default=False,init=False,repr=False,compare=False)

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()

    def bind_snapshot(self,raw):
        from . import data
        if not _registered(self): _deny()
        with self._lock:
            if self._used: _deny()
            object.__setattr__(self,"_used",True)
        project_id=_checked_id(self._checked)
        if self._authorization["project_id"]!=project_id: _deny()
        # Do not consume an already-projected/previous-round object as raw input.
        if (type(raw) is _BoundRun or
                (isinstance(raw,Mapping) and {"project_id","fields","snapshot"}<=raw.keys())):
            raise ArlError("M_LOCK","snapshot","snapshot/project")
        projection=data.validate_snapshot(self._checked["project"],raw)
        if projection["project_id"]!=project_id:
            raise ArlError("M_LOCK","snapshot","snapshot/project")
        return _register(_BoundRun(_SEAL,self._checked,self._authorization,projection))


@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class _BoundRun:
    _seal: object
    _checked: _CheckedProgram
    _authorization: Mapping
    _projection: Mapping
    _lock: object=field(default_factory=Lock,repr=False,compare=False)
    _used: bool=field(default=False,init=False,repr=False,compare=False)

    def __post_init__(self):
        if self._seal is not _SEAL: _deny()


def authorize_frontend(checked,policy):
    from . import data
    project_id=_checked_id(checked)
    authorization=data.authorize_test(checked["project"],policy)
    if authorization["project_id"]!=project_id: _deny()
    return _register(_AuthorizedSession(_SEAL,checked,authorization))


def prepare(project,sources,policy):
    return authorize_frontend(compile_frontend(project,sources),policy)


def _claim_bound(bound):
    """Single-use capability for the internal reference evaluator.

    A direct raw snapshot, checked AST, or caller-produced projection is never
    an execution context. These in-process seals defend interface composition;
    they do not claim a sandbox against arbitrary Python code in this process.
    """
    from . import data
    if type(bound) is not _BoundRun or bound._seal is not _SEAL or not _registered(bound): _deny()
    with bound._lock:
        if bound._used: _deny()
        object.__setattr__(bound,"_used",True)
    checked,auth,projection=bound._checked,bound._authorization,bound._projection
    pid=_checked_id(checked)
    if (auth["project_id"]!=pid or auth["mode"]!="test" or
            data.digest(data.canonical(auth["policy"]))!=auth["policy_id"] or
            tuple(sorted(data.requested_grants(checked["project"])))!=auth["requests"]):
        _deny("project/fields")
    if projection["project_id"]!=pid or projection["snapshot"]["project"]!=pid:
        raise ArlError("M_LOCK","snapshot","snapshot/project")
    if data.digest(data.canonical(projection["snapshot"]))!=projection["snapshot_id"]:
        raise ArlError("M_LOCK","snapshot","snapshot")
    return checked,projection


def evaluate(project,sources,snapshot,policy=None):
    from . import reference
    # Source errors are diagnosed first; absent/denied authorization always
    # precedes any access to snapshot payload or projection.
    return reference.run(prepare(project,sources,policy).bind_snapshot(snapshot))


def failure(exc):
    return dict(status="incomplete" if exc.code.startswith("I_") else "error",
                overall="unknown",scope="none",reason=exc.code,diagnostic=exc.to_dict(),
                rules=[],evidence=[],as_of_ms=None)


def evaluate_safe(project,sources,snapshot,policy=None):
    try: return evaluate(project,sources,snapshot,policy)
    except ArlError as exc: return failure(exc)
