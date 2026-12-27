"""Strict P1/P2/P5 test-lab release framing and capability binding.

Only authenticated synthetic lab releases. Signature, decryption and a sealed
independent B4 success are distinct from M3 authorization and execution. No
fallback, archive extraction, live collection, implicit trust or production.
"""
from dataclasses import dataclass
from threading import RLock
from weakref import WeakKeyDictionary
from .. import data
from ..errors import ArlError
from ..g2 import verifier
from . import trust
from .trust_store import TrustStore

SIG_SIZE=trust.SIG_SIZE
MAX_FRAME=trust.MAX_FRAME
MAX_MANIFEST=2*trust.MIB
MAX_ARTIFACT=8*trust.MIB
RELEASE_CTX=b"ARL.release.1"
ENVELOPE_CTX=b"ARL.envelope.1"

def _fail(code="P_FORMAT",path="package",phase="package"):
    trust.fail(code,phase,path)

def _enabled(test_lab):
    if test_lab is not True:_fail("P_DENIED",phase="authorize")

def _size(n,cap):
    if type(n) is not int or not 0<n<=cap:_fail()
    return n.to_bytes(4,"little")

def _hashid(k):
    if not trust._digest(k):_fail()
    return bytes.fromhex(k[7:])

def _signed(msg,key,ctx):
    from . import crypto
    sig=crypto.sign(key,msg,ctx)
    if type(sig) is not bytes or len(sig)!=SIG_SIZE:_fail("P_SIGNATURE")
    if len(msg)+len(sig)>MAX_FRAME:_fail()
    return msg+sig

def _inner(manifest,artifact,signing_key):
    raw=manifest if type(manifest) is bytes else data.canonical(manifest,limit=MAX_MANIFEST)
    if type(artifact) is not bytes:_fail()
    kid=signing_key.kid
    if type(kid) is not bytes or len(kid)!=32:_fail()
    msg=b"ARP1"+kid+_size(len(raw),MAX_MANIFEST)+raw+_size(len(artifact),MAX_ARTIFACT)+artifact
    return _signed(msg,signing_key,RELEASE_CTX)

def create_plain(manifest,artifact,signing_key,*,test_lab=False):
    """Real test-only signatures, deliberately permits negative fixtures."""
    _enabled(test_lab);return _inner(manifest,artifact,signing_key)

def sign_envelope(cms_der,recipient32,signing_key,*,test_lab=False):
    _enabled(test_lab)
    if type(cms_der) is not bytes or type(recipient32) is not bytes or len(recipient32)!=32:_fail()
    kid=signing_key.kid
    if type(kid) is not bytes or len(kid)!=32:_fail()
    return _signed(b"ARE1"+kid+recipient32+_size(len(cms_der),MAX_FRAME)+cms_der,signing_key,ENVELOPE_CTX)

def create_private(manifest,artifact,signing_key,recipient_public,*,test_lab=False):
    _enabled(test_lab)
    if type(recipient_public) is not bytes or len(recipient_public)!=1184:_fail("P_AUTH")
    recipient=_hashid(data.digest(recipient_public))
    inner=_inner(manifest,artifact,signing_key)
    from . import cms
    der=cms.protect(recipient_public,inner,recipient,test_lab=True)
    return sign_envelope(der,recipient,signing_key,test_lab=True)

def _frame(raw,magic,minlen):
    if type(raw) is not bytes or not minlen<=len(raw)<=MAX_FRAME or raw[:4]!=magic:_fail()

def _sized(raw,at,end,cap):
    if not 0<=at<=end-4:_fail()
    n=int.from_bytes(raw[at:at+4],"little");at+=4
    if not 0<n<=cap or n>end-at:_fail()
    return raw[at:at+n],at+n

def _verify_sig(view,kid,raw,ctx,now_ms,*,supervisor=None):
    k=trust.key_for(view,kid,"sign",now_ms)
    trust.tick(supervisor,len(raw),phase="package",path="package")
    from . import crypto
    try:ok=crypto.verify(bytes.fromhex(k["public"]),raw[-SIG_SIZE:],raw[:-SIG_SIZE],ctx)
    except ArlError as e:
        if e.code.startswith("I_"):raise
        _fail("P_AUTH") # unavailable mature backend, no downgrade
    trust.tick(supervisor,phase="package",path="package")
    if ok is not True:_fail("P_SIGNATURE")

def validate_manifest(raw,artifact=None,*,supervisor=None):
    """Strict P1 structure and optional exact artifact digest binding.

    This function alone provides no signature or trust authority (P1 fixtures).
    """
    trust.tick(supervisor,len(raw) if type(raw) is bytes else 1,phase="package",path="manifest")
    from ..frontend_guard import measuring
    with measuring(supervisor if hasattr(supervisor,"step") else None,"package","package/manifest"):
        m=data.load_json(raw,limit=MAX_MANIFEST,code="P_FORMAT",phase="package",path="package/manifest")
    required={"schema","publisher","release","version","signer","issued_ms","expires_ms","signature","protection","recipient","project","artifact"}
    if type(m) is not dict or set(m)!=required:_fail(path="manifest")
    if m["schema"]!="arl.manifest/2":_fail("V_VERSION","manifest/schema")
    if not trust._identifier(m["publisher"]) or not trust._identifier(m["release"]):_fail(path="manifest")
    if m["signature"]!="ML-DSA-65" or not trust._digest(m["signer"]):_fail(path="manifest")
    params=dict(code="P_FORMAT",phase="package",path="manifest")
    trust.uint(m["version"],positive=True,**params)
    issued=trust.uint(m["issued_ms"],**params)
    expires=trust.uint(m["expires_ms"],positive=True,**params)
    if issued>=expires:_fail(path="manifest")
    if (m["protection"]=="plain" and m["recipient"] is not None
        or m["protection"]=="cms1" and not trust._digest(m["recipient"])
        or m["protection"] not in ("plain","cms1")):_fail(path="manifest/protection")
    a=m["artifact"]
    if type(a) is not dict or set(a)!={"size","digest"} or type(a["size"]) is not int or not 0<a["size"]<=MAX_ARTIFACT or not trust._digest(a["digest"]):_fail(path="manifest/artifact")
    try:
        with measuring(supervisor if hasattr(supervisor,"step") else None,"package","package/manifest"):
            project=data.validate_project(m["project"],None,embedded=True)
    except ArlError as e:
        if e.code.startswith("I_"):raise
        _fail("V_VERSION" if e.code=="M_VERSION" else "M_LOCK","manifest/project")
    if data.canonical(project)!=data.canonical(m["project"]):_fail("M_LOCK","manifest/project")
    if artifact is not None:check_artifact(m,artifact,supervisor=supervisor)
    return m

def check_artifact(m,artifact,*,supervisor=None):
    if type(artifact) is not bytes:_fail("P_DIGEST","manifest/artifact")
    trust.tick(supervisor,len(artifact),phase="package",path="manifest/artifact")
    if len(artifact)!=m["artifact"]["size"] or data.digest(artifact)!=m["artifact"]["digest"]:
        _fail("P_DIGEST","manifest/artifact")

@dataclass(frozen=True,slots=True,eq=False)
class RecipientAuthorization:
    """Explicit synthetic controller grant for this transport, local key, use."""
    subject:str
    key:object
    transport_id:str
    expires_ms:int
    purpose:str="load-release"

@dataclass(frozen=True,slots=True,eq=False)
class HistoricalAuthorization:
    transport_id:str
    trust_digest:str
    archived_now_ms:int
    expires_ms:int
    purpose:str="historical-review"

def _recipient(auth,recipient,transport,view,trust_now,access_now,*,historical=False,phase="package",issued_ms=None):
    purpose="historical-review" if historical else "load-release"
    if (type(auth) is not RecipientAuthorization or auth.transport_id!=transport or auth.purpose!=purpose
        or type(auth.expires_ms) is not int or not access_now<auth.expires_ms<=trust.MAX_U64
        or not trust._identifier(auth.subject)):
        _fail("P_AUTH","package/recipient",phase)
    try:kid=auth.key.kid;public=auth.key.public_key
    except (AttributeError,ValueError,TypeError):
        _fail("P_AUTH","package/recipient",phase)
    if type(kid) is not bytes or type(public) is not bytes or len(public)!=1184 or kid!=_hashid(recipient) or data.digest(public)!=recipient:
        _fail("P_AUTH","package/recipient",phase)
    trusted=trust.key_for(view,recipient,"kem",trust_now,subject=auth.subject,issued_ms=issued_ms,private=True,phase=phase)
    if bytes.fromhex(trusted["public"])!=public:_fail("P_AUTH","package/recipient",phase)
    return auth.key

def _parse_inner(raw,view,now_ms,*,expected_signer=None,expected_recipient=None,supervisor=None):
    _frame(raw,b"ARP1",44+SIG_SIZE+2)
    end=len(raw)-SIG_SIZE;signer="sha256:"+raw[4:36].hex()
    mraw,pos=_sized(raw,36,end,MAX_MANIFEST)
    artifact,pos=_sized(raw,pos,end,MAX_ARTIFACT)
    if pos!=end:_fail()
    if expected_signer is not None and signer!=expected_signer:_fail("P_AUTH")
    _verify_sig(view,signer,raw,RELEASE_CTX,now_ms,supervisor=supervisor)
    m=validate_manifest(mraw,supervisor=supervisor)
    if m["signer"]!=signer:_fail("P_SIGNATURE","manifest/signer")
    if expected_recipient is None:
        if m["protection"]!="plain" or m["recipient"] is not None:_fail("P_FORMAT","manifest/protection")
    elif m["protection"]!="cms1" or m["recipient"]!=expected_recipient:
        _fail("P_AUTH","manifest/recipient")
    return m,mraw,artifact

def _unpack(raw,view,now_ms,mode,recipient_authorization,*,historical=False,access_now=None,supervisor=None):
    if mode=="plain":
        if recipient_authorization is not None:_fail("P_FORMAT")
        return _parse_inner(raw,view,now_ms,supervisor=supervisor)
    if mode!="cms1":_fail()
    _frame(raw,b"ARE1",72+SIG_SIZE+1)
    end=len(raw)-SIG_SIZE;signer="sha256:"+raw[4:36].hex();recipient="sha256:"+raw[36:68].hex()
    der,pos=_sized(raw,68,end,MAX_FRAME)
    if pos!=end:_fail()
    # Do not even attempt recipient authorization or CMS processing before
    # signature verification of the complete raw envelope.
    _verify_sig(view,signer,raw,ENVELOPE_CTX,now_ms,supervisor=supervisor)
    transport=data.digest(raw);n=now_ms if access_now is None else access_now
    key=_recipient(recipient_authorization,recipient,transport,view,now_ms,n,historical=historical)
    from . import cms
    try:
        trust.tick(supervisor,len(der),phase="package",path="package")
        cms.validate_profile(der,_hashid(recipient))
        inner=cms.unprotect(key,der,_hashid(recipient),test_lab=True)
    except ArlError as e:
        if e.code.startswith("I_"):raise
        _fail("P_AUTH")
    except (ValueError,TypeError):
        _fail("P_AUTH")
    if type(inner) is not bytes:_fail("P_AUTH")
    result=_parse_inner(inner,view,now_ms,expected_signer=signer,expected_recipient=recipient,supervisor=supervisor)
    _recipient(recipient_authorization,recipient,transport,view,now_ms,n,historical=historical,issued_ms=int(result[0]["issued_ms"]))
    return result

class _VerifyGuard:
    def __init__(self,outer):self.outer=outer
    def step(self,count=1,*,phase="verify",path="arlb"):
        trust.tick(self.outer,count,phase=phase,path=path)

def _verify_artifact(artifact,m,supervisor):
    check_artifact(m,artifact,supervisor=supervisor)
    v=verifier.verify(artifact,supervisor=None if supervisor is None else _VerifyGuard(supervisor))
    if data.canonical(v.project)!=data.canonical(m["project"]):_fail("M_LOCK","manifest/project")
    return v

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class VerifiedRelease:
    verified:object
    manifest:object
    manifest_id:str
    transport_id:str
    trust_digest:str
    trust_epoch:str
    trust_updated_ms:str
    route:str
    current_status:str
    @property
    def publisher(self):return self.manifest["publisher"]
    @property
    def release(self):return self.manifest["release"]
    @property
    def version(self):return self.manifest["version"]
    @property
    def recipient(self):return self.manifest["recipient"]
    @property
    def protection(self):return self.manifest["protection"]
    @property
    def project_id(self):return self.verified.project_id
    @property
    def artifact_digest(self):return self.verified.artifact_digest

@dataclass
class _Receipt:
    manifest:object
    verified:object
    raw_id:str
    view:object
    store:object
    recipient_auth:object
    rollback_from:int|None
    historical_auth:object
    rollback:object=None
    committed:bool=False

_receipts=WeakKeyDictionary()
_guard=RLock()

def _register(v,m,mraw,raw,view,store,auth,rollback_from,historical_auth,status,rollback=None):
    mm=data._freeze(m)
    h=VerifiedRelease(v,mm,data.digest(mraw),data.digest(raw),view.digest,view.epoch,view.updated_ms,
                      "historical" if historical_auth is not None else "current",status)
    with _guard:_receipts[h]=_Receipt(mm,v,h.transport_id,view,store,auth,rollback_from,historical_auth,rollback)
    return h

def _receipt(h,phase):
    if type(h) is not VerifiedRelease:_fail("P_DENIED",phase=phase)
    with _guard:r=_receipts.get(h)
    if (r is None or h.manifest is not r.manifest or h.verified is not r.verified or h.transport_id!=r.raw_id
        or h.manifest_id!=data.digest(data.canonical(r.manifest)) or h.trust_digest!=r.view.digest
        or h.trust_epoch!=r.view.epoch or h.trust_updated_ms!=r.view.updated_ms
        or h.route!=("historical" if r.historical_auth is not None else "current")
        or not verifier.is_verified(h.verified)):_fail("P_DENIED",phase=phase)
    return r

def is_release(h):
    try:_receipt(h,"authorize");return True
    except ArlError:return False

def load_release(raw,store,now_ms,*,mode="plain",test_lab=False,recipient_authorization=None,rollback=None,supervisor=None):
    _enabled(test_lab)
    if type(store) is not TrustStore:_fail("P_DENIED",phase="authorize")
    # Keep the selected snapshot, pre-flight policy and final version claim in
    # one serialized test-lab transaction. Invalid B4 never updates ledger.
    with store.transaction_lock:
        view=store.view(now_ms,supervisor=supervisor)
        m,mraw,artifact=_unpack(raw,view,now_ms,mode,recipient_authorization,supervisor=supervisor)
        trust.check_release(view,m,now_ms)
        store._preflight_candidate(view,m,now_ms,rollback=rollback,supervisor=supervisor)
        v=_verify_artifact(artifact,m,supervisor)
        latest,from_v=store._claim_release(view,m,now_ms,rollback=rollback,supervisor=supervisor)
        return _register(v,m,mraw,raw,latest,store,recipient_authorization,from_v,None,"trusted",rollback if from_v is not None else None)

def _as_phase(e,phase):
    if e.code.startswith("I_"):
        if phase=="report":raise ArlError(e.code,"report","report") from None
        raise e
    raise ArlError(e.code,phase,e.path,e.byte,e.function,e.pc) from None

def recheck(handle,store,now_ms,*,phase="report",supervisor=None):
    r=_receipt(handle,phase)
    if handle.route!="current" or store is not r.store or r.committed:_fail("P_DENIED",phase=phase)
    with store.transaction_lock:
        try:
            v=store.view(now_ms,supervisor=supervisor)
            if r.rollback is not None and now_ms>=r.rollback.expires_ms:_fail("P_ROLLBACK","manifest",phase)
            if handle.protection=="cms1":
                _recipient(r.recipient_auth,handle.recipient,handle.transport_id,v,now_ms,now_ms,
                           phase=phase,issued_ms=int(handle.manifest["issued_ms"]))
            return store._check_claim(handle.manifest,now_ms,rollback_from=r.rollback_from,supervisor=supervisor)
        except ArlError as e:_as_phase(e,phase)

def commit_checked(handle,store,now_ms,action,*,phase="report",supervisor=None):
    """Trusted in-process test controller callback, never an untrusted loader.

    The final trust check and single publication action share the witness lock.
    Controller separately holds/rechecks the M3 permission. Action must not
    perform unbounded I/O; external commit receipt still independently needed.
    """
    r=_receipt(handle,phase)
    if store is not r.store or handle.route!="current":_fail("P_DENIED",phase=phase)
    with store.transaction_lock:
        v=recheck(handle,store,now_ms,phase=phase,supervisor=supervisor)
        with _guard:
            if r.committed:_fail("P_DENIED",phase=phase)
            r.committed=True
        return action(v)

def _history_grant(auth,transport,view,archive_now,now,*,phase="authorize"):
    if (type(auth) is not HistoricalAuthorization or auth.purpose!="historical-review"
        or auth.transport_id!=transport or auth.trust_digest!=view.digest
        or type(auth.archived_now_ms) is not int or auth.archived_now_ms!=archive_now
        or type(auth.expires_ms) is not int or not archive_now<=now<auth.expires_ms<=trust.MAX_U64):
        _fail("P_DENIED",phase=phase)

def load_historical(raw,archive_art1,config,archived_now_ms,authorization,*,mode="plain",test_lab=False,current_store=None,
                    now_ms,recipient_authorization=None,supervisor=None):
    _enabled(test_lab);trust.lab(config)
    # Explicit archived root/config, original trust, original time; no current
    # acceptance ledger and no capability to access live evidence.
    if type(raw) is not bytes or not 0<len(raw)<=MAX_FRAME:_fail()
    if type(authorization) is not HistoricalAuthorization:_fail("P_DENIED",phase="authorize")
    now=trust.clock(now_ms);archive_now=trust.clock(archived_now_ms)
    view=trust.parse_art1(archive_art1,config,archive_now,supervisor=supervisor)
    _history_grant(authorization,data.digest(raw),view,archive_now,now)
    m,mraw,artifact=_unpack(raw,view,archive_now,mode,recipient_authorization,historical=True,access_now=now,supervisor=supervisor)
    trust.check_release(view,m,archive_now)
    v=_verify_artifact(artifact,m,supervisor)
    status=current_store.current_status(m,now,supervisor=supervisor) if type(current_store) is TrustStore else "unknown"
    return _register(v,m,mraw,raw,view,current_store,recipient_authorization,None,authorization,status)

def historical_recheck(handle,current_store,now_ms,authorization,*,phase="report",supervisor=None):
    r=_receipt(handle,phase)
    if handle.route!="historical" or r.historical_auth is not authorization or r.store is not current_store or r.committed:
        _fail("P_DENIED",phase=phase)
    try:
        now=trust.clock(now_ms)
        _history_grant(authorization,handle.transport_id,r.view,authorization.archived_now_ms,now,phase=phase)
        if handle.protection=="cms1":
            _recipient(r.recipient_auth,handle.recipient,handle.transport_id,r.view,authorization.archived_now_ms,now,
                       historical=True,phase=phase,issued_ms=int(handle.manifest["issued_ms"]))
        return current_store.current_status(handle.manifest,now,supervisor=supervisor) if type(current_store) is TrustStore else "unknown"
    except ArlError as e:_as_phase(e,phase)

def commit_historical_checked(handle,current_store,now_ms,authorization,action,*,phase="report",supervisor=None):
    r=_receipt(handle,phase)
    if r.store is not current_store:_fail("P_DENIED",phase=phase)
    from contextlib import nullcontext
    with current_store.transaction_lock if type(current_store) is TrustStore else nullcontext():
        status=historical_recheck(handle,current_store,now_ms,authorization,phase=phase,supervisor=supervisor)
        with _guard:
            if r.committed:_fail("P_DENIED",phase=phase)
            r.committed=True
        return action(status)
