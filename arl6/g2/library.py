"""Independent ARL-0.6-r3 VM value algebra.

No imports from source evaluator, G1 values, parser, adapter, clocks or host.
All operations are closed over immutable validated ARL values. VM assigns the
instruction diagnostic position and charges B5 fees before calling a primitive.
"""
from dataclasses import dataclass
from typing import Any
import re
from ..errors import ArlError

_INT = {"i32":(-2**31,2**31-1),"u32":(0,2**32-1),
        "i64":(-2**63,2**63-1),"u64":(0,2**64-1)}
_FIXED = {"fixed<%d>"%s for s in range(10)}
_ENUMS = ("normal","abnormal","unknown")
_SCALAR = set(_INT)|_FIXED|{"bool","verdict","string","bytes"}
_CAP = 4096
_NUMERIC = set(_INT)|_FIXED
_MODES = ("exact","zero","floor","ceil","half_even")
_BUILTINS = {
    0x01:"std.math.to_i32",0x02:"std.math.to_i64",0x03:"std.math.to_u32",
    0x04:"std.math.to_u64",0x05:"std.math.parse_int",0x06:"std.math.fixed_of",
    0x07:"std.math.coefficient",0x08:"std.math.rescale",0x09:"std.math.mul",
    0x0a:"std.math.div",0x0b:"std.math.compare",0x10:"std.text.length",
    0x11:"std.text.encode",0x12:"std.text.decode",0x13:"std.text.concat",
    0x20:"std.collections.at",0x21:"std.collections.get",0x22:"std.collections.contains",
}
_BY_NAME = {v:k for k,v in _BUILTINS.items()}

def _err(code):
    raise ArlError(code,"execute","report")

def _require(condition):
    if not condition:
        _err("E_INTERNAL")

def _type(t):
    _require(type(t) is str)
    if t=="int": t="i64"
    if t in _SCALAR: return (t,)
    outer,sep,rest=t.partition("<")
    _require(bool(sep) and rest.endswith(">") and outer in ("list","set","map"))
    args=tuple(rest[:-1].split(","))
    _require(len(args)==(2 if outer=="map" else 1) and all(a in _SCALAR for a in args))
    return (outer,*args)

def _canonical(t):
    p=_type(t)
    return p[0] if len(p)==1 else f"{p[0]}<{','.join(p[1:])}>"

def _text_allowed(s):
    if type(s) is not str: return False
    for cp in map(ord,s):
        if (cp<=0x1f or 0x7f<=cp<=0x9f or cp==0x061c or
            0x200b<=cp<=0x200f or 0x2028<=cp<=0x202e or
            0x2066<=cp<=0x2069 or 0xd800<=cp<=0xdfff or cp==0xfeff):
            return False
    return True

def _text_fits(s):
    return len(s)<=4096 and len(s.encode("utf-8","strict"))<=8192

def _bounds(t):
    return _INT.get(t,_INT["i64"])

def _scalar_valid(t,d):
    if t in _NUMERIC:
        lo,hi=_bounds(t); return type(d) is int and lo<=d<=hi
    if t=="bool": return type(d) is bool
    if t=="verdict": return type(d) is str and d in _ENUMS
    if t=="bytes": return type(d) is bytes and len(d)<=8192
    if t=="string": return _text_allowed(d) and _text_fits(d)
    return False

@dataclass(frozen=True,slots=True)
class Value:
    type: str
    data: Any = None

    def __post_init__(self):
        t=_canonical(self.type)
        object.__setattr__(self,"type",t)
        if self.data is None: return
        p=_type(t)
        if len(p)==1:
            _require(_scalar_valid(t,self.data))
            return
        _require(type(self.data) is tuple and len(self.data)<=_CAP)
        previous=None
        for item in self.data:
            if p[0]=="map":
                _require(type(item) is tuple and len(item)==2)
                k,v=item
                _require(type(v) is Value and v.type==p[2] and v.known)
            else: k=item
            _require(type(k) is Value and k.type==p[1] and k.known)
            if p[0]!="list":
                key=scalar_order(k)
                _require(previous is None or previous<key)
                previous=key

    @property
    def known(self): return self.data is not None

    @property
    def is_unknown(self): return self.data is None

def known(t,d):
    _require(d is not None)
    return Value(t,d)

def unknown(t):
    return Value(t)

def scalar_order(v):
    _require(type(v) is Value and v.known and v.type in _SCALAR)
    if v.type=="verdict": return _ENUMS.index(v.data)
    return v.data

def _num_result(t,n,code="E_OVERFLOW"):
    lo,hi=_bounds(t)
    if not lo<=n<=hi: _err(code)
    return known(t,n)

def truth(v):
    _require(type(v) is Value and v.type=="bool")
    return "U" if not v.known else ("T" if v.data else "F")

def _truth(s):
    return unknown("bool") if s=="U" else known("bool",s=="T")

_BINARY_NAMES={"ADD":"+","SUB":"-","MUL":"*","DIV":"/","REM":"%","EQ":"==","NE":"!=",
               "LT":"<","LE":"<=","GT":">","GE":">=","AND_SC":"and","OR_SC":"or",
               "AND":"and","OR":"or"}

def unary(op,x):
    _require(type(x) is Value and type(op) is str)
    if op in ("not","NOT"):
        return _truth({"F":"T","T":"F","U":"U"}[truth(x)])
    _require(op in ("NEG","neg","-") and (x.type in ("i32","i64") or x.type in _FIXED))
    return _num_result(x.type,-x.data) if x.known else unknown(x.type)

def _quotient(a,b):
    """Signed truncate-toward-zero; never Python's negative floor division."""
    q=abs(a)//abs(b)
    return -q if (a<0)!=(b<0) else q

def binary(op,a,b):
    _require(type(a) is Value and type(b) is Value and type(op) is str and a.type==b.type)
    op=_BINARY_NAMES.get(op.upper(),op)
    t=a.type
    if op in ("and","or"):
        l,r=truth(a),truth(b)
        if op=="and":
            return _truth("F" if "F" in (l,r) else ("T" if l==r=="T" else "U"))
        return _truth("T" if "T" in (l,r) else ("F" if l==r=="F" else "U"))
    compare=op in ("==","!=","<","<=",">",">=")
    _require((compare and t in (_SCALAR if op in ("==","!=") else _NUMERIC)) or
             (not compare and (t in _INT and op in ("+","-","*","/","%") or
              t in _FIXED and op in ("+","-"))))
    if op in ("/","%") and b.known and b.data==0: _err("E_ZERO")
    out="bool" if compare else t
    if not (a.known and b.known): return unknown(out)
    x,y=a.data,b.data
    if compare:
        if op=="==": v=x==y
        elif op=="!=": v=x!=y
        elif op=="<": v=x<y
        elif op=="<=": v=x<=y
        elif op==">": v=x>y
        else: v=x>=y
        return known("bool",v)
    if op=="+": n=x+y
    elif op=="-": n=x-y
    elif op=="*": n=x*y
    else:
        q=_quotient(x,y)
        # The quotient must be representable even for remainder-only calls.
        _num_result(t,q)
        n=q if op=="/" else x-q*y
    return _num_result(t,n)

def make(t,args):
    """MAKE receives flattened stack order: map key,value,key,value,..."""
    p=_type(t)
    _require(len(p)>1)
    vals=tuple(args)
    if p[0]=="map":
        _require(len(vals)%2==0)
        items=tuple((vals[i],vals[i+1]) for i in range(0,len(vals),2))
        _require(all(type(k) is Value and type(v) is Value and k.type==p[1] and v.type==p[2] for k,v in items))
    else:
        items=vals
        _require(all(type(x) is Value and x.type==p[1] for x in items))
    if len(items)>_CAP: _err("E_SIZE")
    if p[0]!="list":
        # Sort only known elements/keys; no U ever becomes a default key.
        key_of=(lambda item:item[0]) if p[0]=="map" else (lambda item:item)
        ordered=sorted((scalar_order(key_of(item)),i) for i,item in enumerate(items)
                       if key_of(item).known)
        if any(ordered[i][0]==ordered[i-1][0] for i in range(1,len(ordered))):
            _err("E_DUP")
        if any(not x.known for x in vals): return unknown(t)
        items=tuple(items[i] for _,i in ordered)
    elif any(not x.known for x in vals):
        return unknown(t)
    return known(t,items)

def _scale(t):
    _require(t in _FIXED)
    return int(t[6:-1])

def _parseint(s):
    if re.fullmatch(r"(?:0|-?[1-9][0-9]*)",s,flags=re.ASCII) is None:
        _err("E_PARSE")
    # Reject a mathematically out-of-range magnitude without huge conversion.
    if len(s.lstrip("-"))>19: _err("E_CAST")
    return _num_result("i64",int(s),"E_CAST")

def _round(n,d,m):
    # Inputs bounded by i64 and scales 0..9: exact intermediates <=192 bits.
    _require(d!=0 and abs(n).bit_length()<=191 and abs(d).bit_length()<=191)
    if d<0: n,d=-n,-d
    q,r=divmod(abs(n),d)
    neg=n<0
    if m=="exact" and r: _err("E_INEXACT")
    if (m=="floor" and neg and r) or (m=="ceil" and not neg and r) or (
        m=="half_even" and (2*r>d or (2*r==d and q%2))):
        q+=1
    return -q if neg else q

def _builtin_id(i):
    if type(i) is tuple and len(i)==2 and all(type(z) is str for z in i):
        i=".".join(i)
    if type(i) is str: i=_BY_NAME.get(i)
    _require(type(i) is int and i in _BUILTINS)
    return i

def builtin(i,args,*,t=None,m=None):
    i=_builtin_id(i); xs=tuple(args)
    _require(all(type(x) is Value for x in xs))
    # FF is the instruction encoding for unused immediates.
    if t==255: t=None
    if m==255: m=None
    use_t=i in (6,8,9,10); use_m=i in (8,9,10)
    _require((type(t) is int and 0<=t<=9) if use_t else t is None)
    if use_m:
        if type(m) is int:
            _require(0<=m<5); m=_MODES[m]
        _require(type(m) is str and m in _MODES)
    else: _require(m is None)
    n=2 if i in (9,10,11,0x13,0x20,0x21,0x22) else 1
    _require(len(xs)==n)
    a=xs[0]; b=xs[1] if n==2 else None
    at=a.type; bt=b.type if b is not None else None
    ap=_type(at)
    if i in (1,2,3,4):
        _require(at in _INT); out=("i32","i64","u32","u64")[i-1]
    elif i==5: _require(at=="string"); out="i64"
    elif i==6: _require(at=="i64"); out=f"fixed<{t}>"
    elif i==7: _require(at in _FIXED); out="i64"
    elif i in (8,9,10):
        _require(at in _FIXED and (i==8 or bt in _FIXED)); out=f"fixed<{t}>"
    elif i==11: _require(at in _FIXED and bt in _FIXED); out="i32"
    elif i==0x10: _require(at in ("string","bytes") or len(ap)>1); out="i64"
    elif i==0x11: _require(at=="string"); out="bytes"
    elif i==0x12: _require(at=="bytes"); out="string"
    elif i==0x13: _require(at==bt and at in ("string","bytes")); out=at
    elif i==0x20: _require(ap[0]=="list" and bt=="i64"); out=ap[1]
    elif i==0x21: _require(ap[0]=="map" and bt==ap[1]); out=ap[2]
    else: _require(len(ap)>1 and bt==ap[1]); out="bool"
    # Only the specifically frozen r2 anticipatable domain faults precede U.
    if i==10 and b.known and b.data==0: _err("E_ZERO")
    if i==0x20 and ((b.known and not 0<=b.data<4096) or (a.known and not a.data)):
        _err("E_INDEX")
    if i==0x21 and a.known and not a.data: _err("E_KEY")
    if any(not x.known for x in xs): return unknown(out)
    x=a.data; y=b.data if b is not None else None
    if i in (1,2,3,4): return _num_result(out,x,"E_CAST")
    if i==5: return _parseint(x)
    if i in (6,7): return known(out,x)
    if i in (8,9,10):
        s=_scale(at)
        if i==8: p,d=x*10**t,10**s
        else:
            u=_scale(bt)
            if i==9: p,d=x*y*10**t,10**(s+u)
            else: p,d=x*10**(u+t),y*10**s
        return _num_result(out,_round(p,d,m))
    if i==11:
        lhs=x*10**_scale(bt); rhs=y*10**_scale(at)
        return known(out,(lhs>rhs)-(lhs<rhs))
    if i==0x10: return known(out,len(x))
    if i==0x11: return known(out,x.encode("utf-8","strict"))
    if i==0x12:
        try: z=x.decode("utf-8","strict")
        except UnicodeError: _err("E_TEXT")
        if not _text_allowed(z): _err("E_TEXT")
        if not _text_fits(z): _err("E_SIZE")
        return known(out,z)
    if i==0x13:
        z=x+y
        if (at=="bytes" and len(z)>8192) or (at=="string" and not _text_fits(z)):
            _err("E_SIZE")
        return known(out,z)
    if i==0x20:
        if y>=len(x): _err("E_INDEX")
        return x[y]
    if i==0x21:
        for key,val in x:
            if key.data==y: return val
        _err("E_KEY")
    members=(k for k,v in x) if ap[0]=="map" else x
    return known("bool",any(item.data==y for item in members))

def payload(v):
    _require(type(v) is Value)
    if not v.known: return 0
    t=v.type; d=v.data
    if t in ("bool","verdict"): return 1
    if t in ("i32","u32"): return 4
    if t in ("i64","u64") or t in _FIXED: return 8
    if t=="string": return len(d.encode("utf-8","strict"))
    if t=="bytes": return len(d)
    if _type(t)[0]=="map": return sum(32+payload(k)+payload(x) for k,x in d)
    return sum(16+payload(x) for x in d)

def encode_value(v):
    _require(type(v) is Value)
    if not v.known: return None
    p=_type(v.type); a=v.data
    if p[0]=="map": return [[encode_value(k),encode_value(x)] for k,x in a]
    if len(p)>1: return [encode_value(x) for x in a]
    if v.type in _NUMERIC: return str(a)
    if v.type=="bytes": return a.hex()
    return a

def decode_value(t,raw):
    """Decode verified CONST or fully validated M4 known value; no normalization."""
    p=_type(t); t=_canonical(t)
    if raw is None:
        _require(t=="bool")
        return unknown(t)
    if len(p)>1:
        _require(type(raw) in (tuple,list) and len(raw)<=_CAP)
        if p[0]=="map":
            _require(all(type(row) in (tuple,list) and len(row)==2 for row in raw))
            data=tuple((decode_value(p[1],k),decode_value(p[2],v)) for k,v in raw)
        else: data=tuple(decode_value(p[1],x) for x in raw)
        # Snapshot encodings must already be canonical order, unique, and known.
        return known(t,data)
    if t in _NUMERIC:
        _require(type(raw) is str and len(raw)<=20 and
                 re.fullmatch(r"0|[1-9][0-9]*|-[1-9][0-9]*",raw,flags=re.ASCII) is not None)
        raw=int(raw)
    elif t=="bytes":
        _require(type(raw) is str and len(raw)<=16384 and re.fullmatch(r"(?:[0-9a-f]{2})*",raw) is not None)
        raw=bytes.fromhex(raw)
    return known(t,raw)

