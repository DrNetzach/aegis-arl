"""P4 signed trust snapshots. Only explicitly enabled, isolated test-lab use.

Root and namespaces are externally supplied configuration, never packet data.
No key generation, filesystem access or production trust installation here.
"""
from dataclasses import dataclass
from threading import RLock
from weakref import WeakKeyDictionary
from .. import data
from ..errors import ArlError

MIB=1024*1024
MAX_FRAME=12*MIB
MAX_BODY=2*MIB
SIG_SIZE=3309
TRUST_CTX=b"ARL.trust.1"
MAX_U64=(1<<64)-1

def _diag_path(path):
    return "package/"+path if path.split("/")[0] in ("trust","manifest") else path

def fail(code="P_TRUST",phase="trust",path="trust"):
    raise ArlError(code,phase,_diag_path(path))

def uint(v, *,positive=False,code="P_TRUST",phase="trust",path="trust"):
    if type(v) is not str or not data.UNSIGNED_RE.fullmatch(v):
        fail(code,phase,path)
    n=int(v)
    if n>MAX_U64 or positive and n==0:fail(code,phase,path)
    return n

def clock(v):
    if type(v) is not int or not 0<=v<=MAX_U64:fail()
    return v

def _identifier(s):
    return type(s) is str and data.IDENT_RE.fullmatch(s) is not None
def _digest(s):
    return type(s) is str and data.HASH_RE.fullmatch(s) is not None
def _obj(x,keys):
    if type(x) is not dict or set(x)!=set(keys):fail()
def _list(x):
    if type(x) is not list or len(x)>4096:fail()
def _ascending(values):
    if any(a>=b for a,b in zip(values,values[1:])):fail()

def tick(supervisor,n=1,*,phase="trust",path="trust"):
    if supervisor is None:return
    if hasattr(supervisor,"step"):supervisor.step(max(1,n),phase=phase,path=_diag_path(path))
    else:supervisor.checkpoint(max(1,n))

@dataclass(frozen=True, slots=True)
class TrustConfig:
    root_public:bytes
    publishers:frozenset[str]
    max_offline_age_ms:int
    max_key_lifetime_ms:int
    test_lab:bool=False
    recipients:frozenset[str]=frozenset()
    def __post_init__(self):
        if (type(self.root_public) is not bytes or len(self.root_public)!=1952
            or type(self.publishers) is not frozenset or not self.publishers
            or not all(_identifier(s) for s in self.publishers)
            or type(self.recipients) is not frozenset
            or not all(_identifier(s) for s in self.recipients)
            or type(self.max_offline_age_ms) is not int or not 0<self.max_offline_age_ms<=MAX_U64
            or type(self.max_key_lifetime_ms) is not int or not 0<self.max_key_lifetime_ms<=MAX_U64
            or type(self.test_lab) is not bool):fail()
    @property
    def root_id(self):return data.digest(self.root_public)
    @property
    def identity(self):
        return data.digest(data.canonical({"root":self.root_id,"publishers":sorted(self.publishers),
            "recipients":sorted(self.recipients),"max_offline_age_ms":str(self.max_offline_age_ms),
            "max_key_lifetime_ms":str(self.max_key_lifetime_ms),"test_lab":self.test_lab}))

def lab(config):
    if type(config) is not TrustConfig or config.test_lab is not True:fail("P_DENIED")

def validate_body(raw:bytes,config:TrustConfig,now_ms=None,*,supervisor=None):
    """Strict decoded schema plus P4 structural/identity/expiry checks."""
    lab(config);tick(supervisor,len(raw) if type(raw) is bytes else 1)
    from ..frontend_guard import measuring
    with measuring(supervisor if hasattr(supervisor,"step") else None,"trust","package/trust"):
        t=data.load_json(raw,limit=MAX_BODY,code="P_TRUST",phase="trust",path="package/trust")
    _obj(t,("schema","root","epoch","updated_ms","expires_ms","keys","revoked","withdrawn","floors"))
    if t["schema"]!="arl.trust/2" or t["root"]!=config.root_id:fail()
    uint(t["epoch"],positive=True)
    up=uint(t["updated_ms"]);end=uint(t["expires_ms"],positive=True)
    if up>=end:fail()
    for name in ("keys","revoked","withdrawn","floors"):_list(t[name])
    keyids=[]
    for k in t["keys"]:
        tick(supervisor)
        _obj(k,("kid","subject","use","public","from_ms","until_ms"))
        if not _digest(k["kid"]) or not _identifier(k["subject"]):fail()
        use=k["use"]
        if type(use) is not str or use not in ("sign","kem"):fail()
        if k["subject"] not in (config.publishers if use=="sign" else config.recipients):fail()
        pk=k["public"];size=1952 if use=="sign" else 1184
        if type(pk) is not str or len(pk)!=2*size or any(ch not in "0123456789abcdef" for ch in pk):fail()
        if data.digest(bytes.fromhex(pk))!=k["kid"] or k["kid"]==config.root_id:fail()
        start=uint(k["from_ms"]);stop=uint(k["until_ms"],positive=True)
        if start>=stop or stop-start>config.max_key_lifetime_ms:fail()
        keyids.append(k["kid"])
    _ascending(keyids)
    if not all(_digest(x) for x in t["revoked"]):fail()
    _ascending(t["revoked"])
    if config.root_id in t["revoked"]:fail() # root migration requires external reinstall
    for section,number in (("withdrawn","version"),("floors","minimum")):
        seen=set();encoded=[]
        for row in t[section]:
            tick(supervisor)
            _obj(row,("publisher","release",number))
            if not _identifier(row["publisher"]) or row["publisher"] not in config.publishers or not _identifier(row["release"]):fail()
            n=uint(row[number],positive=True)
            ident=(row["publisher"],row["release"],n) if section=="withdrawn" else (row["publisher"],row["release"])
            if ident in seen:fail()
            seen.add(ident);encoded.append(data.canonical(row))
        _ascending(encoded)
    if now_ms is not None:check_time(t,config,now_ms)
    return t

def check_time(body,config,now_ms,*,phase="trust"):
    n=clock(now_ms)
    up=int(body["updated_ms"]);until=int(body["expires_ms"])
    if not up<=n<until or n-up>config.max_offline_age_ms:fail(phase=phase)
    return n

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class TrustView:
    body:object
    digest:str
    transport_id:str
    root_id:str
    observed_ms:int|None
    config_id:str
    raw:bytes
    @property
    def epoch(self):return self.body["epoch"]
    @property
    def updated_ms(self):return self.body["updated_ms"]

_seal=WeakKeyDictionary()
_lock=RLock()
def is_view(v):
    if type(v) is not TrustView:return False
    with _lock:
        return _seal.get(v)==(v.digest,v.transport_id,v.config_id,id(v.body))

def parse_art1(raw:bytes,config:TrustConfig,now_ms=None,*,supervisor=None)->TrustView:
    lab(config)
    if type(raw) is not bytes or not 40+SIG_SIZE<len(raw)<=MAX_FRAME or raw[:4]!=b"ART1":
        fail("P_FORMAT")
    if raw[4:36]!=bytes.fromhex(config.root_id[7:]):fail()
    size=int.from_bytes(raw[36:40],"little")
    if size<=0 or size>MAX_BODY or size!=len(raw)-40-SIG_SIZE:fail("P_FORMAT")
    signed=raw[:-SIG_SIZE]
    tick(supervisor,len(raw))
    from . import crypto
    try:ok=crypto.verify(config.root_public,raw[-SIG_SIZE:],signed,TRUST_CTX)
    except ArlError as e:
        if e.code.startswith("I_"):raise
        fail()
    if ok is not True:fail()
    body=validate_body(raw[40:40+size],config,now_ms,supervisor=supervisor)
    v=TrustView(data._freeze(body),data.digest(raw[40:40+size]),data.digest(raw),
                config.root_id,now_ms,config.identity,raw)
    with _lock:_seal[v]=(v.digest,v.transport_id,v.config_id,id(v.body))
    return v

def create_art1(body,root_key,*,test_lab=False):
    """Test-only actual signature of exact ART1 body; no self-installation."""
    if test_lab is not True:fail("P_DENIED")
    from . import crypto
    raw=body if type(body) is bytes else data.canonical(body,limit=MAX_BODY)
    if not 0<len(raw)<=MAX_BODY:fail("P_FORMAT")
    kid=root_key.kid
    if type(kid) is not bytes or len(kid)!=32:fail()
    msg=b"ART1"+kid+len(raw).to_bytes(4,"little")+raw
    sig=crypto.sign(root_key,msg,TRUST_CTX)
    if type(sig) is not bytes or len(sig)!=SIG_SIZE:fail()
    return msg+sig

def withdrawn(body):
    return {(r["publisher"],r["release"],int(r["version"])) for r in body["withdrawn"]}
def floors(body):
    return {(r["publisher"],r["release"]):int(r["minimum"]) for r in body["floors"]}

def check_update(old,new):
    """Full snapshots; do not lose permanent constraints or lower epoch."""
    a,b=int(old.epoch),int(new.epoch)
    if b<a or b==a and old.digest!=new.digest:fail()
    if b==a:return False
    x,y=old.body,new.body
    if int(y["updated_ms"])<int(x["updated_ms"]):fail()
    if not set(x["revoked"])<=set(y["revoked"]) or not withdrawn(x)<=withdrawn(y):fail()
    f=floors(y)
    if any(f.get(k,1)<v for k,v in floors(x).items()):fail()
    return True

def key_for(view,kid,use,now_ms,*,subject=None,issued_ms=None,phase="package",private=False):
    if not is_view(view):fail(phase=phase,path="trust")
    if kid in view.body["revoked"]:fail("P_REVOKED",phase,"trust")
    k=next((r for r in view.body["keys"] if r["kid"]==kid and r["use"]==use),None)
    if k is None or subject is not None and k["subject"]!=subject:
        fail("P_AUTH" if private else "P_TRUST",phase,"trust")
    a,b=int(k["from_ms"]),int(k["until_ms"])
    if not a<=now_ms<b or issued_ms is not None and not a<=issued_ms<b:
        fail("P_AUTH" if private else "P_TRUST",phase,"trust")
    return k

def check_release(view,manifest,now_ms,*,phase="package"):
    pub,rel=manifest["publisher"],manifest["release"]
    ver=int(manifest["version"]);issued=int(manifest["issued_ms"]);expires=int(manifest["expires_ms"])
    if not issued<=now_ms<expires:fail(phase=phase,path="manifest")
    key_for(view,manifest["signer"],"sign",now_ms,subject=pub,issued_ms=issued,phase=phase)
    if manifest["protection"]=="cms1":
        key_for(view,manifest["recipient"],"kem",now_ms,issued_ms=issued,phase=phase,private=True)
    if (pub,rel,ver) in withdrawn(view.body):fail("P_REVOKED",phase,"manifest")
    if ver<floors(view.body).get((pub,rel),1):fail("P_ROLLBACK",phase,"manifest")
