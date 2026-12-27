"""Independent ARL 0.6-r2 mathematical value model (no VM or host operations)."""
from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import re
from typing import Any, Iterable

from .errors import ArlError
from . import frontend_guard as _wg

_RANGES = {"i32": (-(1 << 31), (1 << 31) - 1),
           "u32": (0, (1 << 32) - 1),
           "i64": (-(1 << 63), (1 << 63) - 1),
           "u64": (0, (1 << 64) - 1)}
_SCALAR = set(_RANGES) | {"bool", "verdict", "string", "bytes"}
_MODES = ("exact", "zero", "floor", "ceil", "half_even")
_VERDICTS = ("normal", "abnormal", "unknown")
_NUMBER = re.compile(r"(?:0|-?[1-9][0-9]*)\Z", re.ASCII)
_HEX = re.compile(r"(?:[0-9a-f]{2})*\Z", re.ASCII)


def _error(code: str) -> None:
    _wg.tick()
    raise ArlError(code, "execute", None)


@lru_cache(maxsize=1024)
def canonical_type(name: str) -> str:
    if name == "int":
        return "i64"
    if name in _SCALAR or re.fullmatch(r"fixed<[0-9]>", name):
        return name
    c = re.fullmatch(r"(list|set|map)<(.+)>", name)
    if c:
        head, inner = c.groups()
        parts = inner.split(",")
        if len(parts) == (2 if head == "map" else 1):
            ps = [canonical_type(x) for x in parts]
            if not any(x.startswith(("list<", "set<", "map<")) for x in ps):
                return head + "<" + ",".join(ps) + ">"
    raise ValueError("invalid ARL type")


@lru_cache(maxsize=1024)
def type_parts(name: str) -> tuple[str, ...]:
    name = canonical_type(name)
    if name.startswith(("list<", "set<", "map<")):
        h, tail = name.split("<", 1)
        return (h, *tail[:-1].split(","))
    return (name,)


def is_composite(name: str) -> bool:
    return len(type_parts(name)) > 1


def scalar_string(s: str) -> bool:
    for ch in _wg.items(s):
        n = ord(ch)
        if (n < 32 or 127 <= n <= 159 or n == 0x061C or
                0x200B <= n <= 0x200F or 0x2028 <= n <= 0x202E or
                0x2066 <= n <= 0x2069 or 0xD800 <= n <= 0xDFFF or n == 0xFEFF):
            return False
    return True


@dataclass(frozen=True, slots=True)
class Value:
    type: str
    data: Any

    @property
    def is_known(self) -> bool:
        return self.data is not None

    @property
    def is_unknown(self) -> bool:
        return self.data is None


def unknown(type_: str) -> Value:
    return Value(canonical_type(type_), None)


def _range(type_: str) -> tuple[int, int]:
    return _RANGES["i64"] if type_.startswith("fixed<") else _RANGES[type_]


def _bounded(type_: str, n: int, code: str = "E_OVERFLOW") -> Value:
    _wg.tick()
    lo, hi = _range(type_)
    if n < lo or n > hi:
        _error(code)
    return Value(type_, n)


def known(type_: str, data: Any) -> Value:
    _wg.tick(); _wg.touched(type_); _wg.touched(data)
    type_ = canonical_type(type_)
    if type_ in _RANGES or type_.startswith("fixed<"):
        if type(data) is not int:
            raise ValueError("integer coefficient required")
        return _bounded(type_, data)
    if type_ == "bool":
        if type(data) is not bool:
            raise ValueError("bool required")
    elif type_ == "verdict":
        if data not in _VERDICTS:
            raise ValueError("verdict required")
    elif type_ == "string":
        if type(data) is not str or not scalar_string(data):
            _error("E_TEXT")
        if len(data) > 4096 or len(data.encode("utf-8")) > 8192:
            _error("E_SIZE")
    elif type_ == "bytes":
        if type(data) is not bytes:
            raise ValueError("bytes required")
        if len(data) > 8192:
            _error("E_SIZE")
    else:
        return make(type_, data)
    return Value(type_, data)


def truth(v: Value) -> str:
    if v.type != "bool":
        raise ValueError("truth requires bool")
    return "U" if v.is_unknown else "T" if v.data else "F"


def _truth_value(v: str) -> Value:
    return unknown("bool") if v == "U" else known("bool", v == "T")


def unary(op: str, x: Value) -> Value:
    _wg.tick()
    if op == "not":
        return _truth_value({"T": "F", "F": "T", "U": "U"}[truth(x)])
    if op == "-" and (x.type in {"i32", "i64"} or x.type.startswith("fixed<")):
        return x if x.is_unknown else _bounded(x.type, -x.data)
    raise ValueError("invalid typed unary operation")


def _trunc_div(a: int, b: int) -> int:
    return (-1 if (a < 0) != (b < 0) else 1) * (abs(a) // abs(b))


def binary(op: str, a: Value, b: Value) -> Value:
    _wg.tick()
    if a.type != b.type:
        raise ValueError("typed operands must have identical types")
    t = a.type
    if op in {"and", "or"}:
        x, y = truth(a), truth(b)
        if op == "and":
            return _truth_value("F" if "F" in (x, y) else "U" if "U" in (x,y) else "T")
        return _truth_value("T" if "T" in (x,y) else "U" if "U" in (x,y) else "F")
    numeric = t in _RANGES or t.startswith("fixed<")
    if op in {"/", "%"} and b.is_known and b.data == 0:
        _error("E_ZERO")
    if op in {"==", "!="}:
        if is_composite(t):
            raise ValueError("no collection equality operator")
        if a.is_unknown or b.is_unknown:
            return unknown("bool")
        _wg.touched(a.data); _wg.touched(b.data)
        return known("bool", (a.data == b.data) == (op == "=="))
    if op in {"<", "<=", ">", ">="} and numeric:
        if a.is_unknown or b.is_unknown:
            return unknown("bool")
        x,y = a.data,b.data
        return known("bool", {"<": x<y, "<=": x<=y, ">": x>y, ">=": x>=y}[op])
    if not numeric or op not in {"+", "-", "*", "/", "%"} or (op in {"*", "/", "%"} and t not in _RANGES):
        raise ValueError("invalid typed binary operation")
    if a.is_unknown or b.is_unknown:
        return unknown(t)
    x,y=a.data,b.data
    if op == "+":
        n = x+y
    elif op == "-":
        n = x-y
    elif op == "*":
        n = x*y
    else:
        q = _trunc_div(x,y)
        _bounded(t, q)  # MIN % -1 also rejects an unrepresentable quotient.
        n = q if op == "/" else x-q*y
    return _bounded(t, n)


def scalar_order(v: Value) -> Any:
    _wg.tick()
    if v.is_unknown or is_composite(v.type):
        raise ValueError("ordering requires known scalar")
    if v.type == "verdict":
        return _VERDICTS.index(v.data)
    return v.data


def make(type_: str, args: Iterable[Any]) -> Value:
    _wg.tick(); _wg.touched(type_)
    type_ = canonical_type(type_)
    ts = type_parts(type_)
    h = ts[0]
    if h not in ("list", "set", "map"):
        raise ValueError("MAKE requires collection type")
    items = tuple(_wg.items(args))
    if len(items) > 4096:
        _error("E_SIZE")
    if h == "map":
        items = tuple(tuple(_wg.items(p)) for p in _wg.items(items))
        if any(len(p) != 2 or tuple(x.type for x in _wg.items(p)) != ts[1:] for p in _wg.items(items)):
            raise ValueError("map pair type")
        keys = [x for x,_ in _wg.items(items) if x.is_known]
        flat = [x for p in _wg.items(items) for x in _wg.items(p)]
    else:
        if any(x.type != ts[1] for x in _wg.items(items)):
            raise ValueError("collection item type")
        keys = [x for x in _wg.items(items) if x.is_known]
        flat = items
    if h in {"set", "map"}:
        # Sort known keys, then compare adjacent values; no reliance on input-controlled hashing.
        s = _wg.ordered(scalar_order(x) for x in _wg.items(keys))
        for i in range(1,len(s)):
            _wg.tick(); _wg.touched(s[i-1]); _wg.touched(s[i])
            if s[i-1]==s[i]: _error("E_DUP")
    if any(v.is_unknown for v in _wg.items(flat)):
        return unknown(type_)
    if h == "map":
        items = tuple(_wg.ordered(items,key=lambda pair: scalar_order(pair[0])))
    elif h == "set":
        items = tuple(_wg.ordered(items,key=scalar_order))
    return Value(type_, items)


def _decimal_integer(text: str, err_code: str, range_code: str, signed=True) -> int:
    _wg.touched(text); _wg.tick()
    if not _NUMBER.fullmatch(text) or (not signed and text.startswith("-")):
        _error(err_code)
    # A possible 64-bit input needs at most 20 decimal digits; prevent Python's
    # implementation-specific limit on huge decimal conversions from surfacing.
    if len(text.lstrip("-")) > 20:
        _error(range_code)
    return int(text)


def literal(node: dict, type_: str) -> Value:
    """Typed literal. The caller has already performed static unification."""
    t = canonical_type(type_)
    k = node["literal"]
    v = node["value"]; _wg.tick(); _wg.touched(v)
    if k in {"nat", "decimal"}:
        s = str(v).replace(".", "")
        sign = s.startswith("-")
        digits = s.lstrip("-").lstrip("0") or "0"
        if len(digits) > 20:
            _error("E_OVERFLOW")
        return _bounded(t, (-1 if sign else 1) * int(digits))
    if k == "bytes":
        return known(t, bytes.fromhex(v))
    if k == "verdict" and v == "unknown" and t == "bool":
        return unknown(t)
    return known(t, v)


def _round_fraction(n: int, d: int, mode: str) -> int:
    _wg.tick()
    if d == 0:
        _error("E_ZERO")
    if d < 0:
        n, d = -n, -d
    sign = -1 if n < 0 else 1
    q, r = divmod(abs(n),d)
    if mode == "exact":
        if r:
            _error("E_INEXACT")
    elif mode == "floor":
        if sign < 0 and r:
            q += 1
    elif mode == "ceil":
        if sign > 0 and r:
            q += 1
    elif mode == "half_even":
        if 2*r>d or (2*r==d and q&1):
            q += 1
    elif mode != "zero":
        raise ValueError("invalid rounding mode")
    return sign*q


def _scale(t: str) -> int:
    if not t.startswith("fixed<"):
        raise ValueError("fixed scale required")
    return int(t[6:-1])


def builtin(name: str | tuple[str, str], args: Iterable[Value], t=None, m=None) -> Value:
    """Call a statically checked pure library member. No host or field access."""
    name = ".".join(name) if isinstance(name,tuple) else name
    if isinstance(m,int):
        m = _MODES[m]
    _wg.tick(); _wg.touched(name)
    a = tuple(_wg.items(args))
    x = a[0]
    u = any(v.is_unknown for v in _wg.items(a))
    if name.startswith("std.math.to_"):
        out = canonical_type(name.rsplit("_",1)[1])
        return unknown(out) if u else _bounded(out,x.data,"E_CAST")
    if name == "std.math.parse_int":
        return unknown("i64") if u else _bounded("i64",_decimal_integer(x.data,"E_PARSE","E_CAST"),"E_CAST")
    if name == "std.math.fixed_of":
        out = canonical_type(f"fixed<{t}>")
        return unknown(out) if u else _bounded(out,x.data)
    if name == "std.math.coefficient":
        return unknown("i64") if u else known("i64",x.data)
    if name in {"std.math.rescale","std.math.mul","std.math.div"}:
        out = canonical_type(f"fixed<{t}>")
        if name.endswith(".div") and a[1].is_known and a[1].data == 0:
            _error("E_ZERO")
        if u:
            return unknown(out)
        s = _scale(x.type)
        if name.endswith(".rescale"):
            n,d = x.data*10**t,10**s
        else:
            y = a[1]; ys = _scale(y.type)
            if name.endswith(".mul"):
                n,d = x.data*y.data*10**t,10**(s+ys)
            else:
                n,d = x.data*10**(ys+t),y.data*10**s
        return _bounded(out,_round_fraction(n,d,m))
    if name == "std.math.compare":
        if u:
            return unknown("i32")
        y=a[1]
        l,r=x.data*10**_scale(y.type),y.data*10**_scale(x.type)
        return known("i32",(l>r)-(l<r))
    if name == "std.text.length":
        return unknown("i64") if u else known("i64",len(x.data))
    if name == "std.text.encode":
        if not u: _wg.touched(x.data)
        return unknown("bytes") if u else known("bytes",x.data.encode("utf-8"))
    if name == "std.text.decode":
        if u:
            return unknown("string")
        try:
            _wg.touched(x.data)
            s = x.data.decode("utf-8","strict")
        except UnicodeError:
            _error("E_TEXT")
        return known("string",s)
    if name == "std.text.concat":
        if not u: _wg.touched(x.data); _wg.touched(a[1].data)
        return unknown(x.type) if u else known(x.type,x.data + a[1].data)
    if name in {"std.collections.at","std.collections.get","std.collections.contains"}:
        ts = type_parts(x.type)
        y=a[1]
        if name.endswith(".at"):
            if ((y.is_known and (y.data < 0 or y.data >= 4096)) or
                    (x.is_known and len(x.data) == 0)):
                _error("E_INDEX")
            if u:
                return unknown(ts[1])
            if y.data >= len(x.data):
                _error("E_INDEX")
            return x.data[y.data]
        if name.endswith(".get"):
            if x.is_known and len(x.data)==0:
                _error("E_KEY")
            if u:
                return unknown(ts[2])
            for k,v in _wg.items(x.data):
                _wg.touched(k.data); _wg.touched(y.data)
                if k==y:
                    return v
            _error("E_KEY")
        if u:
            return unknown("bool")
        entries = (k for k,_ in _wg.items(x.data)) if ts[0]=="map" else x.data
        for k in _wg.items(entries):
            _wg.touched(k.data); _wg.touched(y.data)
            if k==y: return known("bool",True)
        return known("bool",False)
    raise ValueError("unknown pure builtin")


def payload(v: Value) -> int:
    if v.is_unknown:
        return 0
    t=v.type
    if t in {"bool","verdict"}:
        return 1
    if t in {"i32","u32"}:
        return 4
    if t in {"i64","u64"} or t.startswith("fixed<"):
        return 8
    if t=="string":
        return len(v.data.encode("utf-8"))
    if t=="bytes":
        return len(v.data)
    if t.startswith("map<"):
        return sum(payload(k)+payload(w)+32 for k,w in v.data)
    return sum(payload(k)+16 for k in v.data)


def encode_value(v: Value) -> Any:
    _wg.tick(); _wg.touched(v.data)
    if v.is_unknown:
        return None
    t=v.type
    if t in _RANGES or t.startswith("fixed<"):
        return str(v.data)
    if t=="bytes":
        return v.data.hex()
    if t.startswith("map<"):
        return [[encode_value(k),encode_value(w)] for k,w in v.data]
    if t.startswith(("list<","set<")):
        return [encode_value(k) for k in v.data]
    return v.data


def decode_value(type_: str, raw: Any) -> Value:
    """Decode an observed M4 raw value; require exact canonical ordering and domain."""
    t=canonical_type(type_)
    try:
        if raw is None:
            raise ValueError("observed value may not be null")
        if t in _RANGES or t.startswith("fixed<"):
            if type(raw) is not str:
                raise ValueError("decimal string required")
            return _bounded(t,_decimal_integer(raw,"E_PARSE","E_CAST",not t.startswith("u")))
        if t=="bytes":
            if type(raw) is not str or _HEX.fullmatch(raw) is None or len(raw)>16384:
                raise ValueError("canonical hex required")
            return known(t,bytes.fromhex(raw))
        if t in {"bool","string","verdict"}:
            return known(t,raw)
        h,*parts=type_parts(t)
        if not isinstance(raw,(list,tuple)) or len(raw)>4096:
            raise ValueError("array required")
        if h=="map":
            if any(not isinstance(row,(list,tuple)) or len(row)!=2 for row in raw):
                raise ValueError("map pair required")
            items=tuple((decode_value(parts[0],k),decode_value(parts[1],v)) for k,v in raw)
        else:
            items=tuple(decode_value(parts[0],x) for x in raw)
        v=make(t,items)
        if v.data!=items:
            raise ValueError("noncanonical collection order")
        return v
    except (ValueError,TypeError,ArlError) as exc:
        if isinstance(exc,ArlError) and exc.code in ("I_HOST","I_TIME"):
            raise
        raise ArlError("N_VALUE","snapshot",None) from None
