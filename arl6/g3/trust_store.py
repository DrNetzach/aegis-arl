"""Atomic test-lab trust state with a separately held monotonic witness.

This is an explicit simulation of an independently durable witness, *not*
a production anti-rollback medium. Reopening a file requires the same witness.
An absent/mismatched witness never bootstraps trust from the file.
"""
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from weakref import WeakKeyDictionary
import os
import secrets
import tempfile
from .. import data
from . import trust

MAX_STATE=16*trust.MIB
MAX_LEDGER=4096

class LabWitness:
    """Separate monotonic installation state; retain across simulated restarts.

    Not serialized alongside the state file. Its pending journal binds only
    exact old/new byte digests and monotonically increasing revision. A real
    protected, power-fail-safe medium, installation/recovery and ACLs are
    necessary for production and are deliberately not provided.
    """
    def __init__(self):
        self._lock=RLock()
        self._binding=None
        self._committed=None
        self._pending=None
        self._seen_time=0
        self._permits=WeakKeyDictionary()
    def _check(self,binding):
        if self._binding!=binding:trust.fail()
    def _observe(self,now,accepted=0):
        # Simulated external monotonic clock, including already observed expiry.
        n=trust.clock(now)
        if n<max(self._seen_time,accepted):trust.fail()
        self._seen_time=n
    def _prepare(self,old,new):
        if self._pending is not None or self._committed!=old:trust.fail()
        if new[0]!=(0 if old is None else old[0]+1):trust.fail()
        self._pending=(old,new)
    def _finish(self,new):
        if self._pending is None or self._pending[1]!=new:trust.fail()
        self._committed=new;self._pending=None
    def _recover(self,actual):
        if self._pending is None:
            if actual!=self._committed:trust.fail()
            return
        old,new=self._pending
        if actual==new:self._finish(new)
        elif actual==old:self._pending=None
        else:trust.fail()

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class RollbackPermit:
    publisher:str
    release:str
    from_version:int
    to_version:int
    content_lock:str
    purpose:str
    expires_ms:int
    grant_id:str

def content_lock(manifest):
    return data.digest(data.canonical([manifest["project"],manifest["artifact"]]))

def _line(m):return (m["publisher"],m["release"])
def _version(m):return int(m["version"])

def _ledger_find(state,m):
    line=_line(m);ver=_version(m)
    rows=[r for r in state["locks"] if (r["publisher"],r["release"])==line]
    same=next((r for r in rows if int(r["version"])==ver),None)
    highest=max((int(r["version"]) for r in rows),default=0)
    value=content_lock(m)
    if same is not None and same["content"]!=value:trust.fail("M_LOCK","package","manifest")
    return highest,same,value

def _durable_directory(path):
    # Linux test-lab; Windows requires a platform-specific durability review.
    if os.name=="nt":return # lab function only; physical directory durability unverified
    fd=os.open(path,os.O_RDONLY|getattr(os,"O_DIRECTORY",0))
    try:os.fsync(fd)
    finally:os.close(fd)

def _atomic_replace(path,raw):
    tmp=None
    try:
        fd,tmp=tempfile.mkstemp(prefix=".arl-trust-lab-",dir=path.parent)
        with os.fdopen(fd,"wb") as out:
            out.write(raw);out.flush();os.fsync(out.fileno())
        os.replace(tmp,path)
        tmp=None
        _durable_directory(path.parent)
    finally:
        if tmp is not None:
            try:os.unlink(tmp)
            except FileNotFoundError:pass

class TrustStore:
    """All persistent acceptance and publication guards share one witness lock.

    Use create only for externally authorized initial installation, open only
    for an existing installation. No automatic creation/recovery from a package.
    """
    def __init__(self,path,config,witness):
        trust.lab(config)
        if type(witness) is not LabWitness:trust.fail()
        self.path=Path(path).absolute();self.config=config;self.witness=witness
        if not self.path.parent.is_dir() or self.path.is_symlink():trust.fail()
        self._binding=(str(self.path),config.identity)
    @classmethod
    def create(cls,path,config,witness):
        s=cls(path,config,witness)
        with witness._lock:
            if s.path.exists() or witness._binding is not None:trust.fail()
            witness._binding=s._binding
            state={"schema":"arl.lab-trust-state/1","config":config.identity,
                   "revision":"0","highest_time":"0","frame":None,"locks":[],"consumed":[]}
            s._write(state,initial=True)
        return s
    @classmethod
    def open(cls,path,config,witness):
        s=cls(path,config,witness)
        with witness._lock:s._read()
        return s
    @property
    def transaction_lock(self):return self.witness._lock
    def _actual(self,supervisor=None):
        try:
            if self.path.is_symlink() or not self.path.is_file():trust.fail()
            with self.path.open("rb") as f:raw=f.read(MAX_STATE+1)
        except OSError:trust.fail()
        if len(raw)>MAX_STATE:trust.fail()
        trust.tick(supervisor,len(raw),path="trust/store")
        from ..frontend_guard import measuring
        with measuring(supervisor if hasattr(supervisor,"step") else None,"trust","package/trust/store"):
            state=data.load_json(raw,limit=MAX_STATE,code="P_TRUST",phase="trust",path="package/trust/store")
        trust._obj(state,("schema","config","revision","highest_time","frame","locks","consumed"))
        if state["schema"]!="arl.lab-trust-state/1" or state["config"]!=self.config.identity:trust.fail()
        rev=trust.uint(state["revision"]);trust.uint(state["highest_time"])
        frame=state["frame"]
        if frame is not None and (type(frame) is not str or len(frame)>2*trust.MAX_FRAME or
             len(frame)%2 or any(c not in "0123456789abcdef" for c in frame)):trust.fail()
        for name in ("locks","consumed"):
            if type(state[name]) is not list or len(state[name])>MAX_LEDGER:trust.fail()
        prev=None
        for row in state["locks"]:
            trust._obj(row,("publisher","release","version","content"))
            if not trust._identifier(row["publisher"]) or row["publisher"] not in self.config.publishers or not trust._identifier(row["release"]) or not trust._digest(row["content"]):trust.fail()
            k=(row["publisher"],row["release"],trust.uint(row["version"],positive=True))
            if prev is not None and k<=prev:trust.fail()
            prev=k
        if not all(trust._digest(x) for x in state["consumed"]):trust.fail()
        trust._ascending(state["consumed"])
        return state,(rev,data.digest(raw))
    def _read(self,supervisor=None):
        w=self.witness;w._check(self._binding)
        state,actual=self._actual(supervisor)
        # Validate exact old/new durable bytes before resolving an uncertain
        # journal; arbitrary bytes, deleted files and stale versions fail.
        if w._pending is not None:
            old,new=w._pending
            if actual not in (old,new):trust.fail()
            try:
                # Windows CRT flush requires a writable file descriptor.
                # r+b opens the existing file without creation or truncation;
                # no bytes are written here. Recovery still requires fsync.
                with self.path.open("r+b") as f:os.fsync(f.fileno())
                _durable_directory(self.path.parent)
            except OSError:trust.fail()
        w._recover(actual)
        return state

    def _read_only(self,supervisor=None):
        """Inspect only a confirmed current installation, without recovery.

        Historical/status annotations must never resolve a pending witness
        journal (even if exact new bytes are already visible), sync storage,
        or move a clock or watermark. An explicit current open/view/accept
        operation is the only recovery path.
        Caller holds transaction_lock.
        """
        w=self.witness;w._check(self._binding)
        if w._pending is not None:trust.fail()
        state,actual=self._actual(supervisor)
        if w._committed is None or actual!=w._committed:trust.fail()
        return state

    def _write(self,state,*,initial=False,supervisor=None):
        w=self.witness;w._check(self._binding)
        old=w._committed
        if w._pending is not None:trust.fail()
        if not initial:
            if old is None:trust.fail()
            state["revision"]=str(old[0]+1)
        try:raw=data.canonical(state,limit=MAX_STATE)
        except (ValueError,TypeError):trust.fail()
        trust.tick(supervisor,len(raw),path="trust/store")
        new=(int(state["revision"]),data.digest(raw))
        w._prepare(old,new)
        try:_atomic_replace(self.path,raw)
        except OSError:
            # If replacement did not happen, the old authenticated file is
            # preserved. If possibly visible, leave journal pending for explicit
            # recovery; do not report success or throw away prior watermark.
            try:
                _,actual=self._actual()
                if actual==old:w._recover(actual)
            except ArlErrorOrOS:
                pass
            trust.fail()
        w._finish(new)
        trust.tick(supervisor,path="trust/store")
    def _view(self,state,now_ms=None,*,supervisor=None):
        if now_ms is not None:self.witness._observe(now_ms,int(state["highest_time"]))
        if state["frame"] is None:trust.fail()
        return trust.parse_art1(bytes.fromhex(state["frame"]),self.config,now_ms,supervisor=supervisor)
    def view(self,now_ms,*,supervisor=None):
        with self.transaction_lock:return self._view(self._read(supervisor),now_ms,supervisor=supervisor)
    def accept(self,frame,now_ms,*,supervisor=None):
        with self.transaction_lock:
            s=self._read(supervisor)
            self.witness._observe(now_ms,int(s["highest_time"]))
            new=trust.parse_art1(frame,self.config,now_ms,supervisor=supervisor)
            if s["frame"] is None:changed=True
            else:changed=trust.check_update(self._view(s,supervisor=supervisor),new)
            if changed:s["frame"]=frame.hex()
            if changed or int(s["highest_time"])!=now_ms:
                s["highest_time"]=str(now_ms);self._write(s,supervisor=supervisor)
            return self._view(s,now_ms,supervisor=supervisor)
    def issue_test_rollback(self,*,publisher,release,from_version,to_version,content,
                            purpose,expires_ms,authority):
        """Explicit lab administrator grant, not derived from signer or package.

        The external witness is the test-only administrative capability. Never
        expose it or this method through an untrusted file/CLI input.
        """
        if authority is not self.witness:trust.fail("P_DENIED","authorize","trust")
        if (publisher not in self.config.publishers or not trust._identifier(release)
            or type(from_version) is not int or type(to_version) is not int
            or not 0<to_version<from_version<=trust.MAX_U64
            or not trust._digest(content) or purpose!="single-release-rollback"
            or type(expires_ms) is not int or not 0<expires_ms<=trust.MAX_U64):
            trust.fail("P_DENIED","authorize","trust")
        with self.transaction_lock:
            p=RollbackPermit(publisher,release,from_version,to_version,content,purpose,expires_ms,
                             data.digest(secrets.token_bytes(32)))
            self.witness._permits[p]=(self._binding,p.grant_id,p.content_lock)
            return p
    def _assess(self,s,view,manifest,now_ms,rollback,supervisor):
        latest=self._view(s,now_ms,supervisor=supervisor)
        if not trust.is_view(view) or latest.digest!=view.digest or latest.config_id!=view.config_id:trust.fail()
        trust.check_release(latest,manifest,now_ms)
        highest,same,value=_ledger_find(s,manifest);ver=_version(manifest)
        if ver<highest:
            p=rollback
            if (type(p) is not RollbackPermit
                or self.witness._permits.get(p)!=(self._binding,p.grant_id,p.content_lock)
                or p.grant_id in s["consumed"] or (p.publisher,p.release)!=_line(manifest)
                or p.from_version!=highest or p.to_version!=ver
                or p.content_lock!=value or now_ms>=p.expires_ms):
                trust.fail("P_ROLLBACK","package","manifest")
            if len(s["consumed"])>=MAX_LEDGER:trust.fail()
        if same is None and len(s["locks"])>=MAX_LEDGER:trust.fail()
        return latest,highest,same,value

    def _preflight_candidate(self,view,manifest,now_ms,*,rollback=None,supervisor=None):
        # P5 rejects version/lock issues before independent B4, but never
        # consumes the grant or changes ledger until B4 succeeds.
        with self.transaction_lock:
            self._assess(self._read(supervisor),view,manifest,now_ms,rollback,supervisor)

    def _claim_release(self,view,manifest,now_ms,*,rollback=None,supervisor=None):
        """Linearization point after signature, digest and independent B4."""
        with self.transaction_lock:
            s=self._read(supervisor)
            latest,highest,same,value=self._assess(s,view,manifest,now_ms,rollback,supervisor)
            rollback_from=None
            if _version(manifest)<highest:
                s["consumed"].append(rollback.grant_id);s["consumed"].sort()
                rollback_from=highest
            changed=rollback_from is not None
            if same is None:
                if len(s["locks"])>=MAX_LEDGER:trust.fail()
                s["locks"].append({"publisher":manifest["publisher"],"release":manifest["release"],
                                   "version":manifest["version"],"content":value})
                s["locks"].sort(key=lambda r:(r["publisher"],r["release"],int(r["version"])))
                changed=True
            if changed or s["highest_time"]!=str(now_ms):
                s["highest_time"]=str(now_ms);self._write(s,supervisor=supervisor)
            return latest,rollback_from
    def _check_claim(self,manifest,now_ms,*,rollback_from=None,supervisor=None):
        """Revalidate current generation/key/time, persisted exact version lock."""
        with self.transaction_lock:
            s=self._read(supervisor);latest=self._view(s,now_ms,supervisor=supervisor)
            trust.check_release(latest,manifest,now_ms)
            highest,same,_=_ledger_find(s,manifest)
            if same is None:trust.fail()
            if _version(manifest)<highest and highest!=rollback_from:
                trust.fail("P_ROLLBACK","package","manifest")
            if s["highest_time"]!=str(now_ms):
                s["highest_time"]=str(now_ms);self._write(s,supervisor=supervisor)
            return latest
    def current_status(self,manifest,now_ms,*,supervisor=None):
        """Read-only historical annotation, never acceptance or watermarks."""
        try:
            with self.transaction_lock:
                s=self._read_only(supervisor);v=self._view(s,supervisor=supervisor)
                if trust.clock(now_ms)<max(int(s["highest_time"]),self.witness._seen_time):return "unknown"
                if (manifest["publisher"],manifest["release"],int(manifest["version"])) in trust.withdrawn(v.body):return "withdrawn"
                if manifest["signer"] in v.body["revoked"] or manifest["recipient"] in v.body["revoked"]:return "revoked"
                updated=int(v.body["updated_ms"]);expires=int(v.body["expires_ms"])
                if now_ms<updated:return "unknown"
                if now_ms>=expires or now_ms-updated>self.config.max_offline_age_ms:return "expired"
                if now_ms<int(manifest["issued_ms"]):return "unknown"
                if now_ms>=int(manifest["expires_ms"]):return "expired"
                for kid in (manifest["signer"],manifest["recipient"]):
                    if kid is None:continue
                    item=next((x for x in v.body["keys"] if x["kid"]==kid),None)
                    if item is None:return "unknown"
                    if now_ms>=int(item["until_ms"]):return "expired"
                trust.check_release(v,manifest,now_ms)
                return "trusted"
        except trust.ArlError as e:
            if e.code.startswith("I_"):raise
            if e.code=="P_REVOKED":return "revoked"
            if e.code=="P_TRUST":return "unknown"
            return "unknown"

# Narrow exceptions allowed for post-write file inspection.
ArlErrorOrOS=(trust.ArlError,OSError)
