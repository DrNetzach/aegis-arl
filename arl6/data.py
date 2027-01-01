"""ARL 0.6-r3 synthetic, read-only protocol input contract (M1, M3, M4).

This module handles no external acquisition, filesystem access, or trusted publishing.
Source syntax/static binding belongs to compiler; embedded source digests are claims,
never marked verified without matching sources.
"""
from __future__ import annotations
from collections.abc import Mapping
# project locking uses one canonical snapshot
from hashlib import sha256
from types import MappingProxyType
import json
import re
from .errors import ArlError
from . import frontend_guard as _wg

SEMANTICS = "arl/0.6-r3"
LANGUAGE = "0.6"
ISA = COST = 1
LIBRARY = "arl.lib/1"
PROJECT = "arl.project/2"
SNAPSHOT = "arl.snapshot/2"
REPORT = "arl.report/2"
MANIFEST = "arl.manifest/2"
TRUST = "arl.trust/2"
REPLAY = "arl.replay/2"
MIB = 1024 * 1024
U64_MAX = 2**64 - 1
LIB_IDS = ("01 std.math.to_i32","02 std.math.to_i64","03 std.math.to_u32",
    "04 std.math.to_u64","05 std.math.parse_int","06 std.math.fixed_of",
    "07 std.math.coefficient","08 std.math.rescale","09 std.math.mul",
    "0a std.math.div","0b std.math.compare","10 std.text.length",
    "11 std.text.encode","12 std.text.decode","13 std.text.concat",
    "20 std.collections.at","21 std.collections.get","22 std.collections.contains",
    "MISS rule.meta.missing","READ env","RESULT rule")
LIB_MODULES = frozenset(("std.math","std.text","std.collections","rule.meta"))
RESERVED = frozenset("arl import as export fn return let var for in limit sample first rule applies when result otherwise uncertain reason evidence true false unknown normal abnormal and or not bool verdict int i32 i64 u32 u64 fixed string bytes list set map hex env std".split())
STYLES = {"snake_case":r"[a-z][a-z0-9]*(_[a-z0-9]+)*",
          "lower_camel_case":r"[a-z][a-zA-Z0-9]*"}
SCALAR = r"(?:bool|verdict|i32|i64|u32|u64|fixed<[0-9]>|string|bytes)"
TYPE_RE = re.compile(rf"(?:{SCALAR}|(?:list|set)<{SCALAR}>|map<{SCALAR},{SCALAR}>)")
HASH_RE = re.compile(r"sha256:[0-9a-f]{64}")
IDENT_RE = re.compile(r"[a-z][a-zA-Z0-9_]{0,47}")
PATH_RE = re.compile(r"[a-z][a-zA-Z0-9_]{0,47}\.[a-z][a-zA-Z0-9_]{0,47}")
SCOPE_RE = re.compile(r"[a-z][a-z0-9_]{0,47}(?:\.[a-z][a-z0-9_]{0,47}){0,3}")
SIGNED_RE = re.compile(r"0|[1-9][0-9]{0,19}|-[1-9][0-9]{0,18}")
UNSIGNED_RE = re.compile(r"0|[1-9][0-9]{0,19}")
LIMITS = {"i32":(-2**31,2**31-1),"i64":(-2**63,2**63-1),
          "u32":(0,2**32-1),"u64":(0,U64_MAX)}
STATES = frozenset(("observed","unknown","unsupported","not_configured","stale","conflict","partial"))

def digest(data:bytes) -> str:
    _wg.tick(len(data))
    return "sha256:" + sha256(data).hexdigest()

def _fail(code, phase, path, byte=None):
    _wg.tick()
    raise ArlError(code=code,phase=phase,path=path,byte=byte)

def _obj(obj, keys, p, fail):
    _wg.tick()
    if type(obj) is not dict:
        fail(p)
    # Unknown keys are deliberately not copied to a diagnostic.
    if any(_wg.touched(k) not in keys for k in _wg.items(obj)):
        fail(p)
    for k in _wg.ordered(k for k in keys if k not in obj):
        fail(p+"/"+k)

def _isstr(x, regex):
    _wg.touched(x); _wg.tick()
    return type(x) is str and bool(re.fullmatch(regex,x))

def _str(x, regex, p, fail):
    if not _isstr(x,regex): fail(p)

def _arr(x, lo, hi, p, fail):
    _wg.tick()
    if type(x) is not list or not lo<=len(x)<=hi: fail(p)

def _num(x, lo, hi, p, fail):
    _wg.tick()
    if type(x) is not int or not lo<=x<=hi: fail(p)

def _uint(x, p, fail, positive=False):
    if not _isstr(x,UNSIGNED_RE): fail(p)
    n=int(x)
    if n>U64_MAX or (positive and n==0): fail(p)
    return n

def _asc(seq, p, fail):
    for i in range(1,len(seq)):
        _wg.tick(_wg.width(seq[i-1])+_wg.width(seq[i]))
        if seq[i-1]>=seq[i]: fail(p+"/"+str(i))

def _json_storable(x, depth=0):
    _wg.tick()
    # Support immutable tuple/mapping projections when serializing an already validated object.
    if x is None or type(x) is bool: return x
    if type(x) is int:
        if not 0<=x<=2147483647: raise ValueError("JSON integer domain")
        return x
    if type(x) is str:
        _wg.touched(x)
        x.encode("utf-8","strict")
        return x
    if depth>=32: raise ValueError("container depth >32")
    if isinstance(x,Mapping):
        result={}
        for k,v in _wg.items(x.items()):
            _wg.touched(k)
            if type(k) is not str or not k.isascii(): raise ValueError("non-ASCII object key")
            result[k]=_json_storable(v,depth+1)
        return {k:result[k] for k in _wg.ordered(result)} if _wg.active() else result
    if type(x) in (tuple,list):
        return [_json_storable(v,depth+1) for v in _wg.items(x)]
    raise ValueError("not a supported JSON value")

def canonical(obj, *, limit=None) -> bytes:
    """Serialize M1's integer-only, ASCII-key subset of JCS."""
    value=_json_storable(obj)
    raw=json.dumps(value,ensure_ascii=False,sort_keys=not _wg.active(),separators=(",",":"),allow_nan=False).encode("utf-8")
    _wg.tick(len(raw))
    if limit is not None and len(raw)>limit: raise ValueError("JSON byte limit")
    return raw

def _scan_depth(data, fail):
    quoted=False; escape=False; depth=0
    for i,b in enumerate(_wg.items(data)):
        if quoted:
            if escape: escape=False
            elif b==92: escape=True
            elif b==34: quoted=False
        elif b==34: quoted=True
        elif b in (91,123):
            depth+=1
            if depth>32: fail(i)
        elif b in (93,125): depth-=1

def load_json(data:bytes, *, limit=8*MIB, require_canonical=True,
              code="N_SCHEMA", phase="snapshot", path="snapshot"):
    """Reject invalid or noncanonical native protocol bytes, before semantic field use.

    require_canonical=False is only for explicitly non-protocol fixture envelopes and
    schema files; all numeric, Unicode, duplicate key, byte and depth limits remain.
    """
    _wg.tick()
    fail=lambda b=None: _fail(code,phase,path,b)
    if type(data) is not bytes or not data or (limit is not None and len(data)>limit): fail()
    if data.startswith(b"\xef\xbb\xbf"): fail(0)
    _scan_depth(data,fail)
    def pairs(kv):
        out={}
        for k,v in _wg.items(kv):
            _wg.touched(k)
            if k in out or not k.isascii(): raise ValueError("duplicate or non-ASCII key")
            out[k]=v
        return out
    def integer(s):
        _wg.touched(s)
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}",s): raise ValueError("JSON integer lexeme")
        n=int(s)
        if n>2147483647: raise ValueError("JSON integer domain")
        return n
    def no_number(s):
        _wg.touched(s); raise ValueError("non-integer JSON number")
    try:
        _wg.tick(len(data))
        txt=data.decode("utf-8","strict")
        _wg.tick(len(data))
        obj=json.loads(txt,object_pairs_hook=pairs,parse_int=integer,
                       parse_float=no_number,parse_constant=no_number)
        encoded=canonical(obj,limit=limit)
    except UnicodeDecodeError as e: fail(e.start)
    except json.JSONDecodeError as e: fail(len(txt[:e.pos].encode("utf-8")))
    except (ValueError,TypeError,UnicodeEncodeError,RecursionError): fail()
    if require_canonical: _wg.tick(len(data)+len(encoded))
    if require_canonical and data != encoded:
        i=next((i for i,(a,b) in enumerate(_wg.items(zip(data,encoded))) if a!=b), min(len(data),len(encoded)))
        fail(i)
    return obj

def _name(s,style):
    return _isstr(s,IDENT_RE) and s not in RESERVED and bool(re.fullmatch(STYLES[style],s))

def type_parts(t):
    if not _isstr(t,TYPE_RE): raise ValueError("noncanonical ARL type")
    if t.startswith("list<"): return ("list",t[5:-1])
    if t.startswith("set<"): return ("set",t[4:-1])
    if t.startswith("map<"): return ("map",*t[4:-1].split(","))
    return (t,)

def _project_err(p): _fail("M_LOCK","input",p)

def snapshot_sources(sources) -> dict[str,bytes]:
    """Acquire bounded immutable source bytes once from a caller mapping."""
    _wg.tick()
    if not isinstance(sources,Mapping): _project_err("project/modules")
    copied={}
    try:
        for i,pair in enumerate(_wg.items(sources.items())):
            if i>=64: _project_err("project/modules")
            name,raw=pair
            _wg.touched(name)
            if type(name) is not str or type(raw) is not bytes or name in copied:
                _project_err("project/modules")
            copied[name]=raw
    except (TypeError,ValueError,KeyError,RuntimeError):
        _project_err("project/modules")
    total=0
    for i,(name,raw) in enumerate(_wg.ordered(copied.items(),key=lambda pair: pair[0])):
        _wg.tick()
        if not 1<=len(raw)<=262144: _fail("S_LIMIT","input","source/"+str(i))
        total+=len(raw)
        # ARL06-r4 errata: fail at the first cumulative overflow; later
        # per-file violations cannot supersede that earlier input error.
        if total>2*MIB: _fail("S_LIMIT","input","source")
    return copied


def validate_project(project, sources:Mapping[str,bytes] | None, *, embedded=False,
                     check_graph=True) -> dict:
    """Return normalized project dict without silently reordering any lock.

    For compiler entry validate source sizes and digests first. Declaration-import,
    explicit alias across styles, actual rule/field unions need the parsed AST.
    Use embedded=True only for structural verification; sources may be None then.
    """
    _wg.tick()
    fail=_project_err; p="project"
    if sources is not None:
        sources=snapshot_sources(sources)
    elif not embedded: fail(p+"/modules")
    if type(project) is bytes:
        project=load_json(project,limit=MIB,code="M_LOCK",phase="input",path=p)
    else:
        try:
            if type(project) is not dict: fail(p)
            project=load_json(canonical(project,limit=MIB),limit=MIB,
                              code="M_LOCK",phase="input",path=p)
        except (ValueError,TypeError,UnicodeError,RecursionError): fail(p)
    if not embedded:
        project.setdefault("style","snake_case")
    keys=("schema","language","semantics","isa","cost","library","style","entry",
          "rules","budget","database","adapter","modules","lib_digest","fields")
    _obj(project,keys,p,fail)
    if any(type(project[k]) is not type(v) or project[k]!=v for k,v in
           (("schema",PROJECT),("language",LANGUAGE),("semantics",SEMANTICS),
            ("isa",ISA),("cost",COST),("library",LIBRARY))):
        _fail("M_VERSION","input",p)
    style=project["style"]
    if type(style) is not str or style not in STYLES: fail(p+"/style")
    _str(project["entry"],PATH_RE,p+"/entry",fail)
    _uint(project["adapter"],p+"/adapter",fail,True)
    _obj(project["budget"],("work","memory","wall_ms"),p+"/budget",fail)
    for k in ("work","memory","wall_ms"): _uint(project["budget"][k],p+"/budget/"+k,fail,True)
    if (db:=project["database"]) is not None:
        _obj(db,("version","digest"),p+"/database",fail)
        _uint(db["version"],p+"/database/version",fail,True)
        _str(db["digest"],HASH_RE,p+"/database/digest",fail)
    if project["lib_digest"]!=digest(canonical(LIB_IDS)): fail(p+"/lib_digest")
    rules=project["rules"]; _arr(rules,1,128,p+"/rules",fail)
    for i,r in enumerate(_wg.items(rules)):
        path=p+"/rules/"+str(i); _obj(r,("id","version"),path,fail)
        if not _name(r["id"],style): fail(path+"/id")
        _uint(r["version"],path+"/version",fail,True)
    _asc([r["id"] for r in rules],p+"/rules",fail)
    mods=project["modules"]; _arr(mods,1,64,p+"/modules",fail)
    bypath={}; packages={}
    for i,m in enumerate(_wg.items(mods)):
        path=p+"/modules/"+str(i); _obj(m,("path","version","digest","style","imports"),path,fail)
        _str(m["path"],PATH_RE,path+"/path",fail)
        ms=m["style"]
        if type(ms) is not str or ms not in STYLES: fail(path+"/style")
        pk,mn=m["path"].split(".")
        if not _name(pk,ms) or not _name(mn,ms): fail(path+"/path")
        if packages.setdefault(pk,ms)!=ms: fail(path+"/style")
        _uint(m["version"],path+"/version",fail,True)
        _str(m["digest"],HASH_RE,path+"/digest",fail)
        if sources is not None and (m["path"] not in sources or digest(sources[m["path"]])!=m["digest"]):
            fail(path+"/digest")
        if m["path"] in bypath: fail(path+"/path")
        bypath[m["path"]]=m
        imports=m["imports"]; _arr(imports,0,68,path+"/imports",fail)
        seen=set()
        for j,item in enumerate(_wg.items(imports)):
            ip=path+"/imports/"+str(j); _obj(item,("path","alias"),ip,fail)
            _str(item["path"],PATH_RE,ip+"/path",fail)
            if not _name(item["alias"],ms): fail(ip+"/alias")
            if item["path"] in seen: fail(ip+"/path")
            seen.add(item["path"])
        _asc([item["alias"] for item in imports],path+"/imports",fail)
    _asc(list(bypath),p+"/modules",fail)
    _wg.tick(len(bypath)+(len(sources) if sources is not None else 0))
    if sources is not None and set(sources)!=set(bypath): fail(p+"/modules")
    root=project["entry"]
    if root not in bypath or bypath[root]["style"]!=style: fail(p+"/entry")
    if check_graph: dependency_order(project)
    fields=project["fields"]; _arr(fields,0,256,p+"/fields",fail)
    for i,f in enumerate(_wg.items(fields)):
        fp=p+"/fields/"+str(i)
        _obj(f,("key","type","sources","scope","max_age_ms","cap"),fp,fail)
        if not _name(f["key"],"snake_case"): fail(fp+"/key")
        if not _isstr(f["type"],TYPE_RE) or "verdict" in f["type"]: fail(fp+"/type")
        src=f["sources"]; _arr(src,1,8,fp+"/sources",fail)
        for j,s in enumerate(_wg.items(src)): _str(s,SCOPE_RE,fp+"/sources/"+str(j),fail)
        _asc(src,fp+"/sources",fail)
        _str(f["scope"],SCOPE_RE,fp+"/scope",fail)
        _uint(f["max_age_ms"],fp+"/max_age_ms",fail)
        typ=type_parts(f["type"])[0]
        if typ in ("list","set","map","string","bytes"):
            _num(f["cap"],0,8192 if typ=="bytes" else 4096,fp+"/cap",fail)
        elif f["cap"] is not None: fail(fp+"/cap")
    _asc([f["key"] for f in fields],p+"/fields",fail)
    try: canonical(project,limit=MIB)
    except ValueError: fail(p)
    return project

def dependency_order(project) -> tuple[str,...]:
    """Locked module dependency graph, deterministic minimum-ready path order."""
    _wg.tick()
    mods={m["path"]:m for m in _wg.items(project["modules"])}
    deps={}
    for i,m in enumerate(_wg.items(project["modules"])):
        d=set()
        for j,imp in enumerate(_wg.items(m["imports"])):
            name=imp["path"]
            if name in LIB_MODULES: continue
            if name not in mods: _fail("M_LOCK","link",f"project/modules/{i}/imports/{j}/path")
            d.add(name)
        deps[m["path"]]=d
    todo={k:set(_wg.items(v)) for k,v in _wg.items(deps.items())}; order=[]
    while todo:
        ready=_wg.ordered(k for k,v in _wg.items(todo.items()) if not v)
        if not ready: _fail("M_CYCLE","link","project/modules")
        k=ready[0]; order.append(k); del todo[k]
        for v in _wg.items(todo.values()): v.discard(k)
    reachable=set()
    def visit(k):
        _wg.tick()
        if k not in reachable:
            reachable.add(k)
            for dep in _wg.items(deps[k]): visit(dep)
    visit(project["entry"])
    if reachable!=set(mods): _fail("M_LOCK","link","project/modules")
    return tuple(order)

def _freeze(x):
    _wg.tick()
    if type(x) is dict: return MappingProxyType({_wg.touched(k):_freeze(v) for k,v in _wg.items(x.items())})
    if type(x) in (list,tuple): return tuple(_freeze(v) for v in _wg.items(x))
    return x

def thaw(x):
    """Explicitly detach an immutable projection as ordinary JSON data."""
    if isinstance(x,Mapping): return {k:thaw(v) for k,v in x.items()}
    if type(x) in (list,tuple): return [thaw(v) for v in x]
    return x

def _string_ok(s):
    if type(s) is not str or len(s)>4096: return False
    try:
        if len(s.encode("utf-8","strict"))>8192: return False
    except UnicodeError: return False
    for c in map(ord,s):
        if c<0x20 or 0x7f<=c<=0x9f or c in (0x61c,0xfeff) or 0x200b<=c<=0x200f or 0x2028<=c<=0x202e or 0x2066<=c<=0x2069: return False
    return True

def _scalar(t,x,p,fail):
    if t=="bool":
        if type(x) is not bool: fail(p)
        return x
    if t=="verdict":
        if type(x) is not str or x not in ("normal","abnormal","unknown"): fail(p)
        return ("normal","abnormal","unknown").index(x)
    if t in LIMITS or t.startswith("fixed<"):
        if not _isstr(x,SIGNED_RE): fail(p)
        n=int(x); lo,hi=LIMITS.get(t,LIMITS["i64"])
        if not lo<=n<=hi: fail(p)
        return n
    if t=="string":
        if not _string_ok(x): fail(p)
        return x
    if t=="bytes":
        if type(x) is not str or len(x)>16384 or not re.fullmatch(r"(?:[0-9a-f]{2})*",x): fail(p)
        return bytes.fromhex(x)
    fail(p)

def validate_value(t,x,cap=None,p="snapshot/value",fail=None):
    """Validate one encoded ARL value. Return its logical size (coverage units)."""
    fail=fail or (lambda path:_fail("N_VALUE","snapshot",path))
    parts=type_parts(t); kind=parts[0]
    if kind not in ("list","set","map"):
        result=_scalar(kind,x,p,fail)
        if cap is not None and kind in ("string","bytes") and len(result)>cap: fail(p)
        return 1
    _arr(x,0,4096 if cap is None else cap,p,fail)
    order=[]
    for i,item in enumerate(x):
        ip=p+"/"+str(i)
        if kind=="map":
            _arr(item,2,2,ip,fail)
            order.append(_scalar(parts[1],item[0],ip+"/0",fail))
            _scalar(parts[2],item[1],ip+"/1",fail)
        else: order.append(_scalar(parts[1],item,ip,fail))
    if kind!="list": _asc(order,p,fail)
    return len(x)

def _pure_object(x, *, depth=0):
    """For raw Python fixture objects, do not invoke arbitrary Mapping hooks.

    Bytes are preferred at external boundaries. Python dict/list are only
    convenience inputs for offline fixtures. Cycles are bounded by depth.
    """
    if x is None or type(x) in (str,int,bool): return True
    if depth>=32: return False
    if type(x) is list:
        return all(_pure_object(y,depth=depth+1) for y in x)
    if type(x) is dict:
        return all(type(k) is str and _pure_object(y,depth=depth+1) for k,y in x.items())
    return False

def validate_snapshot(project, snapshot):
    """Validate complete snapshot then return immutable M4 projection.

    Result fields[key] contains type/reason/value/rows. Raw encoded value available
    only for known fields; use thaw(value) before passing it to an ordinary JSON/VM
    decoder. rows omit key and value. partial=True is a distinct pre-VM outcome,
    not a rejected snapshot: caller emits snapshot/I_PARTIAL retaining evidence.
    """
    p="snapshot"; schema=lambda q:_fail("N_SCHEMA","snapshot",q)
    if type(snapshot) is bytes: snapshot=load_json(snapshot,limit=8*MIB)
    elif type(snapshot) is not dict or not _pure_object(snapshot): schema(p)
    try:
        raw=canonical(snapshot,limit=8*MIB)
        snap=load_json(raw)
    except (ValueError,TypeError,UnicodeError,RecursionError): schema(p)
    return _snapshot_projection(project,snap,raw)


def _snapshot_bytes_once(project,raw):
    """Private byte-only trial path. Full M1 is the original load_json.

    M1 accepts only exact immutable bytes and proves byte-for-byte equality
    with its canonical encoding. Its newly constructed native JSON tree is
    not exposed to any caller. Re-parsing those identical bytes only creates
    another equivalent tree. All original M4 checks follow unchanged.
    """
    if type(raw) is not bytes or _wg.active():
        return validate_snapshot(project,raw)
    snap=load_json(raw,limit=8*MIB)
    return _snapshot_projection(project,snap,raw)


def _snapshot_projection(project,snap,raw):
    p="snapshot"; schema=lambda q:_fail("N_SCHEMA","snapshot",q)
    fail_time=lambda q:_fail("N_TIME","snapshot",q)
    fail_order=lambda q:_fail("N_ORDER","snapshot",q)
    fail_val=lambda q:_fail("N_VALUE","snapshot",q)
    _obj(snap,("schema","project","start_ms","end_ms","as_of_ms","rows"),p,schema)
    if snap["schema"]!=SNAPSHOT: schema(p+"/schema")
    _str(snap["project"],HASH_RE,p+"/project",schema)
    rows=snap["rows"]; _arr(rows,0,4096,p+"/rows",schema)
    times={}
    for k in ("start_ms","end_ms","as_of_ms"):
        _str(snap[k],UNSIGNED_RE,p+"/"+k,schema)
    for i,row in enumerate(rows):
        rp=p+"/rows/"+str(i)
        _obj(row,("ref","key","source","observed_at_ms","state","value","seen","total"),rp,schema)
        _str(row["ref"],r"E[0-9]{4}",rp+"/ref",schema)
        _str(row["key"],IDENT_RE,rp+"/key",schema)
        _str(row["source"],SCOPE_RE,rp+"/source",schema)
        _str(row["observed_at_ms"],UNSIGNED_RE,rp+"/observed_at_ms",schema)
        if type(row["state"]) is not str or row["state"] not in STATES: schema(rp+"/state")
        _num(row["seen"],0,4096,rp+"/seen",schema)
        if row["total"] is not None: _num(row["total"],0,4096,rp+"/total",schema)
        v=row["value"]
        if row["state"]=="observed":
            if type(v) not in (bool,str,list): schema(rp+"/value")
            if row["total"] is None: schema(rp+"/total")
            if type(v) is str and len(v)>16384: schema(rp+"/value")
            if type(v) is list:
                _arr(v,0,4096,rp+"/value",schema)
                for j,item in enumerate(v):
                    vp=rp+"/value/"+str(j)
                    seq=item if type(item) is list else [item]
                    if type(item) is list and len(item)!=2: schema(vp)
                    if any(type(a) not in (bool,str) or (type(a) is str and len(a)>16384) for a in seq): schema(vp)
        elif v is not None: schema(rp+"/value")
    project_id=digest(canonical(project))
    if snap["project"]!=project_id: _fail("M_LOCK","snapshot",p+"/project")
    for k in ("start_ms","end_ms","as_of_ms"): times[k]=_uint(snap[k],p+"/"+k,fail_time)
    if times["start_ms"]>times["end_ms"]: fail_time(p+"/end_ms")
    if times["end_ms"]>times["as_of_ms"]: fail_time(p+"/as_of_ms")
    for i,row in enumerate(rows):
        rp=p+"/rows/"+str(i)+"/observed_at_ms"; t=_uint(row["observed_at_ms"],rp,fail_time)
        if not times["start_ms"]<=t<=times["end_ms"]: fail_time(rp)
    prior="E0000"
    for i,row in enumerate(rows):
        if prior>=row["ref"]: fail_order(p+"/rows/"+str(i)+"/ref")
        prior=row["ref"]
    fields={f["key"]:f for f in project["fields"]}
    groups={k:[] for k in fields}
    for i,row in enumerate(rows):
        if row["key"] not in fields: schema(p+"/rows/"+str(i)+"/key")
    for i,row in enumerate(rows):
        if row["source"] not in fields[row["key"]]["sources"]:
            _fail("N_SOURCE","snapshot",p+"/rows/"+str(i)+"/source")
    for i,row in enumerate(rows):
        f=fields[row["key"]]; typ=f["type"]; cap=f["cap"]; rp=p+"/rows/"+str(i)
        v,state,seen,total=(row[k] for k in ("value","state","seen","total"))
        if state=="observed":
            n=validate_value(typ,v,cap,rp+"/value",fail_val)
            if seen!=n: fail_val(rp+"/seen")
            if total!=n: fail_val(rp+"/total")
        elif state=="partial":
            if type_parts(typ)[0] not in ("list","set","map"): fail_val(rp+"/state")
            if total is None:
                if not 0<=seen<=cap: fail_val(rp+"/seen")
            elif not 0<=seen<total<=cap: fail_val(rp+"/total")
        else:
            if seen!=0: fail_val(rp+"/seen")
            if total is not None: fail_val(rp+"/total")
        groups[row["key"]].append(row)
    partial=any(row["state"]=="partial" for row in rows)
    projected={}
    for k,f in fields.items():
        rs=groups[k]; obs=[row for row in rs if row["state"]=="observed"]
        distinct={canonical(row["value"]) for row in obs}
        states={row["state"] for row in rs}
        if not rs: reason="missing"
        elif "partial" in states: reason="partial"
        elif "conflict" in states or len(distinct)>1: reason="conflict"
        elif "stale" in states or any(times["as_of_ms"]-int(row["observed_at_ms"])>int(f["max_age_ms"]) for row in obs): reason="stale"
        elif states!={"observed"}: reason="unavailable"
        else: reason="known"
        projected[k]={"type":f["type"],"reason":reason,"value":obs[0]["value"] if reason=="known" else None,
                      "rows":[{rk:rv for rk,rv in row.items() if rk not in ("key","value")} for row in rs]}
    return _freeze({"snapshot":snap,"project_id":project_id,"snapshot_id":digest(raw),
                    "as_of_ms":snap["as_of_ms"],"fields":projected,"partial":partial})

def requested_grants(project) -> frozenset[tuple[str,...]]:
    return frozenset(("env.read",f["key"],f["type"],source,f["scope"],project["adapter"])
                     for f in project["fields"] for source in f["sources"])

def authorize_test(project, policy):
    """Validate explicit synthetic policy, then freeze all decisions and identity.

    No source/evidence access is granted on malformed input. This is a test
    contract, not trusted host authorization.
    """
    fail=lambda p:_fail("P_DENIED","authorize",p)
    budget=lambda p:_fail("P_BUDGET","authorize",p)
    if type(policy) is bytes:
        policy=load_json(policy,limit=MIB,code="P_DENIED",phase="authorize",path="project")
    if type(policy) is not dict: fail("project")
    # Shallow capture the root, independently snapshot limits to preserve
    # P_BUDGET diagnostics, and round-trip the rest before using any decision.
    supplied=policy.copy()
    limits=supplied.pop("limits",None)
    if type(limits) is dict: limits=limits.copy()
    if type(supplied.get("mode")) is not str or supplied.get("mode")!="test": fail("project")
    if set(supplied)-{"mode","decision_ms","grants","database","expires_ms","adapter"}: fail("project")
    if "decision_ms" not in supplied: fail("project")
    now=_uint(supplied["decision_ms"],"project",fail)
    if "expires_ms" in supplied and not now<_uint(supplied["expires_ms"],"project",fail): fail("project")
    if "adapter" in supplied:
        _uint(supplied["adapter"],"project/adapter",fail,True)
        if supplied["adapter"]!=project["adapter"]: _fail("M_VERSION","authorize","project/adapter")
    db=supplied.get("database")
    if db is not None:
        if type(db) is not dict: fail("project/database")
        db=db.copy()
        db_fail=lambda _:fail("project/database")
        _obj(db,("version","digest"),"project/database",db_fail)
        _uint(db["version"],"project/database/version",db_fail,True)
        _str(db["digest"],HASH_RE,"project/database/digest",db_fail)
        supplied["database"]=db
    if db!=project["database"]: fail("project/database")
    if "grants" not in supplied: fail("project/fields")
    grants=supplied["grants"]
    _arr(grants,0,2048,"project/fields",fail)
    if not _pure_object(grants): fail("project/fields")
    try:
        grants=load_json(canonical(grants,limit=MIB),limit=MIB,
                         code="P_DENIED",phase="authorize",path="project/fields")
    except (ValueError,TypeError,UnicodeError,RecursionError): fail("project/fields")
    supplied["grants"]=grants
    parsed=set()
    for g in grants:
        if type(g) is not list or len(g)!=6 or any(type(x) is not str for x in g): fail("project/fields")
        if g[0]!="env.read" or not _name(g[1],"snake_case") or not _isstr(g[2],TYPE_RE) or "verdict" in g[2] or not _isstr(g[3],SCOPE_RE) or not _isstr(g[4],SCOPE_RE):
            fail("project/fields")
        _uint(g[5],"project/fields",fail,True)
        key=tuple(g)
        if key in parsed: fail("project/fields")
        parsed.add(key)
    requested=requested_grants(project)
    if not requested<=parsed:
        if any(any(a[:5]==r[:5] and a[5]!=r[5] for a in parsed) for r in requested-parsed):
            _fail("M_VERSION","authorize","project/adapter")
        fail("project/fields")
    if type(limits) is not dict or set(limits)!={"work","memory","wall_ms"}:
        budget("project/budget")
    effective={}
    for k in ("work","memory","wall_ms"):
        n=_uint(limits[k],"project/budget/"+k,budget,True)
        effective[k]=str(min(n,int(project["budget"][k])))
    supplied["limits"]=limits
    try: identity=digest(canonical(supplied,limit=MIB))
    except (ValueError,TypeError,UnicodeError,RecursionError): fail("project")
    return _freeze({"requests":tuple(sorted(requested)), "limits":effective, "mode":"test",
                    "decision_ms":supplied["decision_ms"],"project_id":digest(canonical(project)),
                    "policy_id":identity,"policy":supplied})
