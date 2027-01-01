"""Optional sealed-wheel experiment, Linux x86_64 CPython 3.12 only.

The trusted standalone caller activates once before threads in an isolated
interpreter. This cannot attest an already-compromised interpreter, OS,
arbitrary Python monkeypatching, or an untrusted dynamic loader. No ambient
ContextVar, installed distribution, network resolver, callback or external
report object selects the native path. The regular API remains Python.
"""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from collections import Counter
from threading import Lock, current_thread, main_thread, active_count
import importlib.machinery as machinery
import importlib.util as util
import io, json, os, stat, sys, zipfile
try:
    import fcntl
except ImportError:
    fcntl=None
from .. import data, frontend_guard
from ..errors import ArlError
from . import report

class CandidateUnavailable(RuntimeError):
    """Explicit acceleration unavailable; never publish a fabricated result."""

WHEEL_NAME='jsonschema_rs-0.68.0-cp310-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl'
WHEEL_SIZE=8026374
WHEEL_SHA='f8a6707c2496dbfdd15c0f05d22997e65bf9d31f282a699a4e652788fadf0925'
NATIVE='jsonschema_rs/jsonschema_rs.abi3.so'
NATIVE_NAME='_arl6_sealed_rs.jsonschema_rs'
MANIFEST={
'jsonschema_rs/__init__.py':(5145,'543f39a5b8ee6d84add3deec4163910756638e7ccd83d33943d22940adf79d39'),
'jsonschema_rs/__init__.pyi':(38676,'6c737ea7ff8c1722ac87905c3ee486d1367248a8ab571cbd10f21b246e95bd5c'),
'jsonschema_rs/canonical/__init__.py':(3948,'3bf97b825df75616102f90f756972bbcc6820b3487559efc2a77ea35bc4a2191'),
'jsonschema_rs/canonical/__init__.pyi':(16922,'6885994530693bb702df941a22af7caa7f4a88e4944950c511fe07c4a0b6cd71'),
'jsonschema_rs/canonical/json.pyi':(595,'69e4018be922d7859aa8e7910cd78e817d5b394303122e54bc467a9114d58cb7'),
'jsonschema_rs/canonical/schema.pyi':(472,'db052d186eeaec8b4a4979a3e3af4842bc9493c908da0dff05f35d7fa52b9882'),
NATIVE:(19699560,'d38a49842ad533b86fe845083e7aeb97973834a29a6d3a7b644a7987816a1f44'),
'jsonschema_rs/py.typed':(0,'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'),
'jsonschema_rs-0.68.0.dist-info/METADATA':(41252,'484b5625eea02e98e9ccd12a5e0134431579ef901745a1d432683c617f39302a'),
'jsonschema_rs-0.68.0.dist-info/WHEEL':(145,'98959a46bf32476f6b4c0a20725bfe0b596b7622c1a08dc7e89325898570e9bc'),
'jsonschema_rs-0.68.0.dist-info/sboms/jsonschema-py.cyclonedx.json':(258294,'b1734d70c523209808f5e461655c2b27aa9ab10e630e91c44e9bdfb87d75aa69'),
'jsonschema_rs-0.68.0.dist-info/RECORD':(1055,'e1ff7bf0e8413f9e854d9300a4b3f46a221d1659709c1d255630a9c8cbd9b27f'),
}
SCHEMA_PINS=(
('report','839719878ae78b09d6360623a0b4846053dbd339a975712d3fc0729f3c164971'),
('replay','89b5a3d98f0b905959228ea2837994ba34330bd77d991568e5d4a5dd8aa9c567'),
)
PATTERN_COUNTS={
r'^(0|[1-9][0-9]{0,19})$':7,
r'^(E[0-9]{4})$':1,
r'^([1-9][0-9]{0,19})$':14,
r'^([a-z][a-z0-9_]{0,47}(\.[a-z][a-z0-9_]{0,47}){0,3})$':1,
r'^([a-z][a-zA-Z0-9_]{0,47})$':13,
r'^([a-z][a-zA-Z0-9_]{0,47}\.[a-z][a-zA-Z0-9_]{0,47})$':2,
r'^(sha256:[0-9a-f]{64})$':17,
}
TRANSFORM_SHA='84667191cce7669c27ba519871cbdaca2d7060dd2f0de761ed9ee8840cdb37ff'
REPORT_SOURCE_SHA='83282242fe4455fa74ec4fd77f1830b48a037a1c641267eef686d104af29d379'
# Static exact source closure used by the sealed report path. The own module
# is additionally bound to its actual startup bytes and externally manifested.
STATIC_SOURCE_PINS=(
    ('g2/report.py', '83282242fe4455fa74ec4fd77f1830b48a037a1c641267eef686d104af29d379'),
    ('data.py', '1165597bb8734682aaa77166066296e6cae027b2ee553ea5ca309838ddb0b518'),
    ('g2/host.py', 'b97d96b8b5890f8ea56488e76306075ecb55f963e03ecbd4e94dc7d9253faec0'),
    ('g2/vm.py', '4db10dfc9340bfa7f7fb667c62e27bf6597e91b69423bb71ba9beba2009fcd87'),
    ('g2/library.py', '875ae3a9e4b28b4a69093bd3aac060f59ba677d81dd3a02a5094d34fd05d6d1f'),
    ('g2/meter.py', '8102bc59ff5e63906ff14ea0e1393bd5b12a6a07eb57cf6dd8a6fe59323b5427'),
    ('g2/verifier.py', '6328ec02b64f80d167b8d97e0a8f2d4f8ef525836fff72d84b41ba06ce5dd229'),
    ('g2/verify_stack.py', '7978f9044b09f3cae5c2d27023c3c1ea210954d34af7c2578623bfa642dc8627'),
    ('g2/verify_tables.py', 'e7272e28e1f7c8bf82299c7c041eae0b2e9972c63a74f3c044bb549482cd6d08'),
    ('g2/supervisor.py', 'bb69bcc8447e5d9a4349fb1b7bbc2f3e48991844a7bf4d9d2ce6f2dd8e8f249b'),
    ('g2/replay.py', '08cf189761e4d97f3f59e9a09c25a6074ecccdb57bdc5e9ace25e416550be656'),
    ('g2/cli.py', 'ea8e37cbe4e2be5d454dbb4497a491374744f50377842cc8f89e233ae746d963'),
    ('frontend_guard.py', '8700c7c4ce7971b665841af954eebb9cc8217b84fa225b1c2a2ac87d11c3b2a7'),
    ('errors.py', 'd3b2599b0e03d83c36ec6c3fd60fc922c0b5a05793d6bd2d947bc58f91a387eb'),
)
F_ADD=1033; F_GET=1034; SEALED=0x0f # Linux x86_64 UAPI: seal, shrink, grow, write
_LOCK=Lock()
_ATTEMPTED=False
_STATE=None
_PERMIT_LOCK=Lock()
_PERMITS={}

def _need(ok):
    if not ok: raise CandidateUnavailable('sealed backend unavailable')

def _read_regular(path,maximum):
    fd=os.open(path,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        _need(stat.S_ISREG(os.fstat(f.fileno()).st_mode))
        raw=f.read(maximum+1)
    _need(len(raw)<=maximum)
    return raw

def _schemas():
    result=[]
    for kind,digest in SCHEMA_PINS:
        raw=_read_regular(report.SCHEMAS/(kind+'.schema.json'),65536)
        _need(sha256(raw).hexdigest()==digest)
        result.append(raw)
    return tuple(result)

def _source_pins():
    root=Path(report.__file__).resolve().parent.parent
    verified=[]
    for relative,expected in STATIC_SOURCE_PINS:
        path=root/relative
        name='arl6.'+relative[:-3].replace('/','.')
        loaded=sys.modules.get(name)
        if loaded is not None:
            _need(Path(loaded.__file__).resolve(strict=True)==path.resolve(strict=True))
        actual=sha256(_read_regular(path,1024*1024)).hexdigest()
        _need(actual==expected)
        verified.append(actual)
    # Self pin measured at trusted startup; independently distributed source
    # manifest checks actual module bytes before process launch. As before,
    # this does not attest to an already malicious interpreter.
    own=Path(__file__).resolve(strict=True)
    _need(own==root/'g2/_experimental_accel.py')
    own_digest=sha256(_read_regular(own,1024*1024)).hexdigest()
    return (verified[0],own_digest,*verified[1:])

def _transform(raw):
    from jsonschema import Draft202012Validator
    _need(sha256(raw).hexdigest()==SCHEMA_PINS[0][1])
    obj=json.loads(raw)
    _need(obj.get('$schema')=='https://json-schema.org/draft/2020-12/schema')
    Draft202012Validator.check_schema(obj)
    seen=Counter()
    def walk(x):
        if type(x) is dict:
            for k,v in x.items():
                # The exact pinned schema contains no refs, dynamic refs,
                # patternProperties, or externally resolvable references.
                _need(k not in ('$ref','$dynamicRef','$recursiveRef','patternProperties'))
                if k=='pattern':
                    _need(v in PATTERN_COUNTS)
                    seen[v]+=1
                    x[k]=v[:-1]+r'(?:\n)?\z'
                else: walk(v)
        elif type(x) is list:
            for v in x:walk(v)
    walk(obj)
    _need(seen==PATTERN_COUNTS)
    transformed=json.dumps(obj,sort_keys=True,separators=(',',':')).encode()
    _need(sha256(transformed).hexdigest()==TRANSFORM_SHA)
    return transformed

def _fd_identity(fd):
    st=os.fstat(fd)
    return (st.st_dev,st.st_ino,st.st_size)

def _write_all(fd,raw):
    view=memoryview(raw)
    while view:
        written=os.write(fd,view)
        _need(written>0)
        view=view[written:]

def _load_member(wheel,fd):
    # Only read a pinned wheel, not a mutable installed package. No extraction
    # path, Python wrapper, distribution metadata import, or installer executes.
    blob=_read_regular(wheel,WHEEL_SIZE)
    _need(len(blob)==WHEEL_SIZE and sha256(blob).hexdigest()==WHEEL_SHA)
    with zipfile.ZipFile(io.BytesIO(blob),'r') as z:
        _need(len(z.infolist())==len(MANIFEST) and set(z.namelist())==set(MANIFEST))
        for item in z.infolist():
            size,digest=MANIFEST[item.filename]
            _need(item.file_size==size and not item.is_dir())
            h=sha256();n=0
            with z.open(item) as f:
                while block:=f.read(262144):
                    h.update(block);n+=len(block);_need(n<=size)
                    if item.filename==NATIVE: _write_all(fd,block)
            _need(n==size and h.hexdigest()==digest)
        meta=z.read('jsonschema_rs-0.68.0.dist-info/METADATA').splitlines()
        _need(meta[1:3]==[b'Name: jsonschema_rs',b'Version: 0.68.0'])
    fcntl.fcntl(fd,F_ADD,SEALED)
    _need(fcntl.fcntl(fd,F_GET)&SEALED==SEALED)
    h=sha256();offset=0
    while block:=os.pread(fd,262144,offset):
        h.update(block);offset+=len(block)
    _need((offset,h.hexdigest())==MANIFEST[NATIVE])

def _mapped(fd):
    dev,ino,_=_fd_identity(fd)
    key=(f'{os.major(dev):02x}:{os.minor(dev):02x}'.encode(),str(ino).encode())
    with open('/proc/self/maps','rb') as f:
        return any(row[1]==b'r-xp' and tuple(row[3:5])==key
                   for row in (line.split() for line in f) if len(row)>=5)

def _module_from_sealed_fd(fd):
    origin='/proc/self/fd/'+str(fd)
    loader=machinery.ExtensionFileLoader(NATIVE_NAME,origin)
    spec=util.spec_from_file_location(NATIVE_NAME,origin,loader=loader)
    _need(spec is not None and spec.origin==origin and spec.loader is loader)
    mod=util.module_from_spec(spec)
    loader.exec_module(mod)
    _need(mod.__file__==origin==mod.__spec__.origin and mod.__loader__ is loader and _mapped(fd))
    return mod

@dataclass(frozen=True,slots=True)
class _Activation:
    token:object
    pid:int
    fd:int
    inode:tuple
    module:object
    engine:object
    schemas:tuple
    transformed:bytes
    source_pins:tuple
    path_snapshot:tuple
    lock:object

def _foreign_package():
    return any(name=='jsonschema_rs' or name.startswith(('jsonschema_rs.', '_arl6_sealed_rs.'))
               for name in sys.modules)

def _verify_state(state,token):
    _need(type(state) is _Activation and state is _STATE and token is state.token)
    _need(os.getpid()==state.pid and not frontend_guard.active())
    _need(tuple(sys.path)==state.path_snapshot and not _foreign_package())
    _need(_fd_identity(state.fd)==state.inode and fcntl.fcntl(state.fd,F_GET)&SEALED==SEALED)
    _need(state.module.__file__==state.module.__spec__.origin=='/proc/self/fd/'+str(state.fd))
    _need(type(state.engine) is state.module.Draft202012Validator)

def _check_boundary(state,token):
    try:
        _verify_state(state,token)
        _need(_schemas()==state.schemas and _source_pins()==state.source_pins)
    except Exception: raise CandidateUnavailable('sealed backend identity unavailable') from None

def activate(wheel_path):
    """Return opaque activation token for this trusted, isolated process only.
    Any attempted startup failure requires a new process, not a fallback.
    """
    global _STATE,_ATTEMPTED
    if frontend_guard.active(): raise CandidateUnavailable('active work guard')
    with _LOCK:
        if _ATTEMPTED:raise CandidateUnavailable('activation already attempted')
        _ATTEMPTED=True
    fd=None
    try:
        _need(fcntl is not None and sys.platform=='linux' and os.uname().machine=='x86_64')
        _need(sys.implementation.name=='cpython' and sys.version_info[:2]==(3,12))
        _need(sys.flags.isolated and sys.flags.dont_write_bytecode)
        _need(current_thread() is main_thread() and active_count()==1)
        _need(type(wheel_path) is str)
        wheel=Path(wheel_path)
        _need(wheel.name==WHEEL_NAME and wheel.is_absolute() and wheel.resolve(strict=True)==wheel)
        _need(not _foreign_package() and machinery.PathFinder.find_spec('jsonschema_rs') is None)
        source_pins=_source_pins();schemas=_schemas()
        transformed=_transform(schemas[0])
        fd=os.memfd_create('arl-rs-sealed-6p2',os.MFD_CLOEXEC|os.MFD_ALLOW_SEALING)
        _load_member(wheel,fd)
        mod=_module_from_sealed_fd(fd)
        engine=mod.Draft202012Validator(json.loads(transformed),offline=True,validate_formats=False)
        _need(engine.is_valid({}) is False and _schemas()==schemas and _source_pins()==source_pins)
        state=_Activation(object(),os.getpid(),fd,_fd_identity(fd),mod,engine,
                          schemas,transformed,source_pins,tuple(sys.path),Lock())
        _STATE=state
        _verify_state(state,state.token)
        return state.token
    except Exception:
        _STATE=None
        if fd is not None:
            try:os.close(fd)
            except OSError:pass
        raise CandidateUnavailable('sealed backend activation failed') from None

@dataclass(slots=True)
class _Trial:
    token:object
    owner:object
    native_calls:int=0

def _exact_tree(x):
    typ=type(x)
    if x is None or typ in (bool,int,str):return True
    if typ is list:return all(_exact_tree(v) for v in x)
    if typ is dict:return all(type(k) is str and _exact_tree(v) for k,v in x.items())
    return False

def _owned_schema(trial,obj,owner):
    # Explicit local call-site, not ambient task/thread state. No external
    # data can opt into Rust through native(), validate_report(), or replay().
    try:
        state=_STATE
        _need(type(trial) is _Trial and owner is trial.owner and type(obj) is dict)
        _verify_state(state,trial.token)
        if not _exact_tree(obj):
            # Preserve original interpretation of unusual Python shapes.
            return report.schema_validator('report').is_valid(obj)
        with state.lock:
            accepted=state.engine.is_valid(obj)
        _need(type(accepted) is bool)
        trial.native_calls+=1
        return accepted
    except Exception:
        raise CandidateUnavailable('sealed native schema validation unavailable') from None

def _claim_snapshot_permit(permit,session,raw):
    """Consume an explicit same-active-process permit exactly once.

    Only the real sealed entry below creates a permit, after verified
    artifact and registered authorization. There is no independent issuer,
    ambient flag or ContextVar. Authorization/VM capability consumption
    remains separate and mandatory inside host._bind_snapshot.
    """
    try:
        _need(type(permit) is object and type(raw) is bytes and not frontend_guard.active())
        with _PERMIT_LOCK:
            rec=_PERMITS.get(permit)
        _need(rec is not None)
        state,token,owner,source,pid=rec
        _need(owner is session and source is raw and pid==os.getpid())
        # Recheck all actual source/schema pins and registration activation
        # at consumption, after authorization and before any snapshot parse.
        _check_boundary(state,token)
        with _PERMIT_LOCK:
            _need(_PERMITS.get(permit) is rec)
            del _PERMITS[permit]
    except Exception:
        raise CandidateUnavailable('snapshot trial permit unavailable') from None


def evaluate_artifact_bytes_trial(artifact,policy,snapshot,*,backend='python',activation=None):
    """Private synthetic trial. The public/default byte APIs stay Python.
    No callbacks or external report inputs. Active guard routes to Python
    immediately, before any accelerator I/O or activation identity check.
    """
    from . import cli,host
    if not all(type(x) is bytes for x in (artifact,policy,snapshot)):
        raise TypeError('exact input bytes required')
    if backend not in ('python','rs-compat'):
        raise ValueError('unsupported experimental backend')
    if backend=='python' or frontend_guard.active():
        result=report.bytes_report(cli.evaluate_artifact(artifact,policy,snapshot))
        return result,{'requested':backend,'mode':'python','native_schema_calls':0,
                       'active_guard_fallback':bool(backend=='rs-compat' and frontend_guard.active())}
    state=_STATE
    _check_boundary(state,activation)
    session=None;trial=None;permit=None
    try:
        verified=cli._verified(artifact)
        session=host.authorize(verified,policy)
        _verify_state(state,activation)
        _need(type(session) is host._Session and session._seal is host._SEAL)
        host._registered(host._SESSIONS,session,(session._verified,session._authorization))
        # In-line issuance only, after real authorization; do not inspect or
        # parse snapshot here. The exact bytes identity is part of the permit.
        permit=object()
        with _PERMIT_LOCK:
            _PERMITS[permit]=(state,activation,session,snapshot,os.getpid())
        bound=session._bind_snapshot_bytes_once(snapshot,permit=permit)
        trial=_Trial(activation,bound)
        raw=report._trial_bound_bytes(bound,trial)
    except ArlError as exc:
        raw=report.bytes_report(report.failure(exc,limits=session.limits if session is not None else None))
    finally:
        if permit is not None:
            with _PERMIT_LOCK:
                _PERMITS.pop(permit,None)
    _check_boundary(state,activation)
    return raw,{'requested':backend,'mode':'rs-compat',
                'native_schema_calls':trial.native_calls if trial is not None else 0,
                'wheel_sha256':WHEEL_SHA,'native_sha256':MANIFEST[NATIVE][1],
                'schema_sha256':SCHEMA_PINS[0][1],'transformed_sha256':TRANSFORM_SHA,
                'source_sha256':list(state.source_pins),'source_files':[STATIC_SOURCE_PINS[0][0],'g2/_experimental_accel.py',*(x[0] for x in STATIC_SOURCE_PINS[1:])],'report_sha256':sha256(raw).hexdigest(),
                'scope':'synthetic Linux isolated-process experiment'}

# Private explicit prepare v1 trial; only static B4 is moved. The regular
# raw entry, live dynamic authorization, one-use snapshot permit and reports
# are untouched. Trusted isolated main-thread process only.
from weakref import WeakKeyDictionary as _PreparedWeakDict
_PREP_SEAL=object()
_PREP_LOCK=Lock()
_PREPARED=_PreparedWeakDict()
_PREP_MAX=16

class _PreparedHandle:
    __slots__=('__weakref__',)
    def __new__(cls,seal=None):
        _need(cls is _PreparedHandle and seal is _PREP_SEAL)
        return super().__new__(cls)
    def __copy__(self):
        raise CandidateUnavailable('prepared capability is not copyable')
    def __deepcopy__(self,memo):
        raise CandidateUnavailable('prepared capability is not copyable')
    def __reduce_ex__(self,protocol):
        raise CandidateUnavailable('prepared capability is not serializable')

def _prepared_thread():
    _need(current_thread() is main_thread() and active_count()==1 and not frontend_guard.active())

def _prepared_parts(v):
    # Top-level immutable roots and registered identity. Their complete deep
    # contents originate from real verify(), never from caller projections.
    # Frozen Instruction and fresh mapping proxies have no caller aliases.
    return (v.raw,v.artifact,v.project,v.project_id,v.types,v.constants,
            v.funcs,v.rules,v.instructions,v.section_lengths)

def prepare_artifact_trial(artifact,*,activation=None):
    """Static B4 once. No policy, evidence, authorization or output accepted."""
    from . import cli,verifier,host
    if type(artifact) is not bytes:raise TypeError('exact artifact bytes required')
    _prepared_thread()
    state=_STATE
    _check_boundary(state,activation)
    with _PREP_LOCK:
        _need(len(_PREPARED)<_PREP_MAX)
    # This may raise the original verifier ArlError; no handle or success
    # is issued when static validation fails.
    v=cli._verified(artifact)
    _need(verifier.is_verified(v) and v.raw is artifact)
    host._native_identity(v)
    _check_boundary(state,activation)
    h=_PreparedHandle(_PREP_SEAL)
    with _PREP_LOCK:
        _need(len(_PREPARED)<_PREP_MAX)
        _PREPARED[h]=(state,activation,os.getpid(),v,_prepared_parts(v))
    return h,{'mode':'prepared-static-v1','artifact_sha256':v.artifact_digest,
              'project_sha256':v.project_id,'artifact_size':len(artifact),
              'source_sha256':list(state.source_pins),'static_verify_calls':1,
              'scope':'synthetic Linux isolated-process experiment'}

def _prepared_get(handle,activation,state):
    from . import verifier
    _prepared_thread()
    _need(type(handle) is _PreparedHandle)
    with _PREP_LOCK:
        rec=_PREPARED.get(handle)
    _need(rec is not None)
    owner,token,pid,v,parts=rec
    _need(owner is state and token is activation and pid==os.getpid() and verifier.is_verified(v))
    _need(all(a is b for a,b in zip(parts,_prepared_parts(v))))
    return v

def close_prepared_trial(handle,*,activation=None):
    _prepared_thread()
    state=_STATE
    _check_boundary(state,activation)
    _prepared_get(handle,activation,state)
    with _PREP_LOCK:
        _need(_PREPARED.pop(handle,None) is not None)

def evaluate_prepared_bytes_trial(handle,policy,snapshot,*,current_artifact,activation=None):
    """Explicit immutable prepared capability; every request is a NEW G2 round.
    No guard/callback/serialization fallback, no policy/evidence/result caching.
    """
    from . import host
    if not all(type(x) is bytes for x in (current_artifact,policy,snapshot)):
        raise TypeError('exact current artifact, policy and snapshot bytes required')
    _prepared_thread()
    state=_STATE
    _check_boundary(state,activation)
    verified=_prepared_get(handle,activation,state)
    # Caller must present its current immutable artifact bytes; a new file
    # version must be prepared again, never silently execute a stale plan.
    _need(current_artifact==verified.raw)
    session=None;trial=None;permit=None
    try:
        # Same A2 request sequence after static verification. Host authorization
        # still checks registered verified/raw/project identities, each time.
        session=host.authorize(verified,policy)
        _verify_state(state,activation)
        _need(type(session) is host._Session and session._seal is host._SEAL)
        host._registered(host._SESSIONS,session,(session._verified,session._authorization))
        permit=object()
        with _PERMIT_LOCK:
            _PERMITS[permit]=(state,activation,session,snapshot,os.getpid())
        bound=session._bind_snapshot_bytes_once(snapshot,permit=permit)
        trial=_Trial(activation,bound)
        raw=report._trial_bound_bytes(bound,trial)
    except ArlError as exc:
        raw=report.bytes_report(report.failure(exc,limits=session.limits if session is not None else None))
    finally:
        if permit is not None:
            with _PERMIT_LOCK:
                _PERMITS.pop(permit,None)
    _check_boundary(state,activation)
    _need(_prepared_get(handle,activation,state) is verified)
    return raw,{'requested':'prepared-static-v1','mode':'rs-compat',
                'native_schema_calls':trial.native_calls if trial is not None else 0,
                'static_verify_calls':0,'artifact_sha256':verified.artifact_digest,
                'project_sha256':verified.project_id,
                'wheel_sha256':WHEEL_SHA,'native_sha256':MANIFEST[NATIVE][1],
                'schema_sha256':SCHEMA_PINS[0][1],'transformed_sha256':TRANSFORM_SHA,
                'source_sha256':list(state.source_pins),'source_files':[STATIC_SOURCE_PINS[0][0],'g2/_experimental_accel.py',*(x[0] for x in STATIC_SOURCE_PINS[1:])],'report_sha256':sha256(raw).hexdigest(),
                'scope':'synthetic Linux isolated-process experiment'}
