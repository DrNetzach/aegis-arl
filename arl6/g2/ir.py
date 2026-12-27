"""B1 compiler IR and its local proof pass. No ARLB reader or execution path."""
from __future__ import annotations

from collections import deque
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from functools import cmp_to_key
from struct import Struct
from types import MappingProxyType

from .. import data, values, frontend_guard as _wg
from ..errors import ArlError


# B3 width includes the opcode. The cost class is derived, never serialized.
_ISA = {
    "CONST": (0x01, "H", "1"), "LOAD": (0x02, "H", "1"),
    "INIT": (0x03, "H", "1"), "STORE": (0x04, "H", "1"),
    "DROP": (0x05, "", "1"), "READ": (0x06, "H", "2"),
    "MISS": (0x07, "H", "2"), "NEG": (0x10, "", "1"),
    "ADD": (0x11, "", "1"), "SUB": (0x12, "", "1"),
    "MUL": (0x13, "", "2"), "DIV": (0x14, "", "3"),
    "REM": (0x15, "", "3"), "EQ": (0x18, "", "1+p"),
    "NE": (0x19, "", "1+p"), "LT": (0x1A, "", "1"),
    "LE": (0x1B, "", "1"), "GT": (0x1C, "", "1"),
    "GE": (0x1D, "", "1"), "NOT": (0x20, "", "1"),
    "AND_SC": (0x21, "I", "1"), "OR_SC": (0x22, "I", "1"),
    "MERGE": (0x23, "", "1"), "MAKE": (0x30, "HH", "2+p+k"),
    "BUILTIN": (0x31, "BBB", "3+p+q"), "CALL": (0x32, "H", "2+argc"),
    "RET": (0x33, "", "1"), "FOR": (0x40, "HHBI", "3"),
    "NEXT": (0x41, "I", "2"),
}
OPCODES = MappingProxyType({k: v[0] for k, v in _wg.items(_ISA.items())})
LAYOUT = MappingProxyType({k: Struct("<B" + v[1]) for k, v in _wg.items(_ISA.items())})
BUILTINS = MappingProxyType({
    tuple(entry.split()[1].rsplit(".", 1)): int(entry.split()[0], 16)
    for entry in _wg.items(data.LIB_IDS[:18])
})
_MODULE = {i: module for (module, name), i in _wg.items(BUILTINS.items())}
_INT = frozenset(("i32", "i64", "u32", "u64"))
_FIX = frozenset("fixed<%d>" % i for i in _wg.items(range(10)))
_NUM = _INT | _FIX
_BLANK = frozenset(chr(i) for i in _wg.items((
    32, 160, 0x1680, *range(0x2000, 0x200b), 0x202f, 0x205f, 0x3000)))


@dataclass(frozen=True, slots=True)
class Origin:
    function: int
    pc: int
    module: int
    start: int
    end: int


@dataclass(frozen=True, slots=True)
class Op:
    opcode: str
    immediates: tuple[int, ...]
    in_types: tuple[str, ...]
    out_types: tuple[str, ...]
    origin: Origin

    @property
    def cost_class(self) -> tuple[str, str]:
        """B5 work and additional arena bytes, with runtime parameters symbolic."""
        memory = "0"
        if self.opcode == "CALL":
            memory = "frame"
        elif self.opcode == "FOR":
            memory = "256"
        elif self.opcode == "MAKE":
            memory = "32+P+16*slots"
        elif self.opcode == "BUILTIN" and self.immediates[0] in (0x11, 0x12, 0x13):
            memory = "32+P"
        return _ISA[self.opcode][2], memory


@dataclass(frozen=True, slots=True)
class Logic:
    opener: Op
    right: Body
    merge: Op


@dataclass(frozen=True, slots=True)
class Each:
    opener: Op
    body: Body
    next_op: Op


Body = tuple[Op | Logic | Each, ...]


def instructions(body: Body) -> Iterator[Op]:
    for item in body:
        _wg.tick()
        if isinstance(item, Logic):
            yield item.opener
            yield from instructions(item.right)
            yield item.merge
        elif isinstance(item, Each):
            yield item.opener
            yield from instructions(item.body)
            yield item.next_op
        else:
            yield item


@dataclass(frozen=True, slots=True)
class Constant:
    type: str
    value: str | bool | None


@dataclass(frozen=True, slots=True)
class Slot:
    type: str
    mode: str


@dataclass(frozen=True, slots=True)
class Function:
    module: int
    name: str
    kind: str
    export: bool
    params: int
    locals: tuple[Slot, ...]
    result: str
    max_stack: int
    body: Body
    size: int


@dataclass(frozen=True, slots=True)
class Outcome:
    verdict: str
    reason: str


@dataclass(frozen=True, slots=True)
class Branch:
    label: str
    test: int
    outcome: Outcome


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    guard: int | None
    branches: tuple[Branch, ...]
    otherwise: Outcome
    uncertain: Outcome
    fields: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class Program:
    project: Mapping
    types: tuple[str, ...]
    constants: tuple[Constant, ...]
    functions: tuple[Function, ...]
    rules: tuple[Rule, ...]
    source_lengths: tuple[int, ...]

    @property
    def origins(self) -> tuple[Origin, ...]:
        return tuple(op.origin for f in _wg.items(self.functions) for op in _wg.items(instructions(f.body)))


class IRViolation(ValueError):
    """A compiler invariant failed. Never a diagnostic about an external ARLB."""


def _step(guard, count=1):
    if guard is not None:
        stop = guard.host_check()
        if stop:
            raise ArlError(stop, "static", "project")
        guard.step(count, phase="static", path="project")


def _sort(seq, guard, key=None):
    """Charge the actual ordering work, including both compared key widths."""
    with _wg.measuring(guard,"static","project"):
        return _wg.ordered(seq,key=key)


def _require(ok, what):
    if not ok:
        raise IRViolation(what)


def _index(x, size):
    _require(type(x) is int and 0 <= x < size, "index")
    return x


def _builtin(args, imm, imports):
    """Reconstruct runtime arity, type constraints and result from M2."""
    i, t, m = imm
    _require(i in _MODULE and _MODULE[i] in imports, "builtin import")
    _require((t <= 9 if i in (6, 8, 9, 10) else t == 255)
             and (m <= 4 if i in (8, 9, 10) else m == 255), "builtin mode")
    arity = 2 if i in (9, 10, 11, 0x13, 0x20, 0x21, 0x22) else 1
    _require(len(args) == arity, "builtin arity")
    a = args[0]
    if i <= 4:
        _require(a in _INT, "integer conversion")
        return ("i32", "i64", "u32", "u64")[i - 1]
    if i in (5, 6, 0x11, 0x12):
        src, result = {5: ("string", "i64"), 6: ("i64", f"fixed<{t}>"),
                       0x11: ("string", "bytes"), 0x12: ("bytes", "string")}[i]
        _require(a == src, "builtin argument")
        return result
    if i <= 11:
        _require(all(x in _FIX for x in _wg.items(args)), "fixed argument")
        return "i64" if i == 7 else "i32" if i == 11 else f"fixed<{t}>"
    h, *parts = data.type_parts(a)
    if i == 0x10:
        _require(parts or a in ("string", "bytes"), "length")
        return "i64"
    if i == 0x13:
        _require(a in ("string", "bytes") and args[1] == a, "concat")
        return a
    if i == 0x20:
        _require(h == "list" and args[1] == "i64", "at")
        return parts[0]
    _require(parts and args[1] == parts[0], "key")
    if i == 0x21:
        _require(h == "map", "get")
        return parts[1]
    return "bool"


def _operator(op, args):
    if op == "NOT":
        _require(args == ("bool",), "NOT")
        return "bool"
    if op == "NEG":
        _require(len(args) == 1 and args[0] in _NUM and not args[0].startswith("u"), "NEG")
        return args[0]
    _require(len(args) == 2 and args[0] == args[1], "binary signature")
    a = args[0]
    if op in ("EQ", "NE"):
        _require(len(data.type_parts(a)) == 1, "scalar equality")
        return "bool"
    _require(a in (_INT if op in ("MUL", "DIV", "REM") else _NUM), "numeric operator")
    return "bool" if op in ("LT", "LE", "GT", "GE") else a


class _Frame:
    """Prove an entire structured function, even for never-taken regions."""

    def __init__(self, proof, index):
        self.proof = proof
        self.p = proof.program
        self.index = index
        self.f = self.p.functions[index]
        lock = self.p.project["modules"][self.f.module]
        self.imports = {i["path"] for i in _wg.items(lock["imports"])}
        self.live = set(range(self.f.params))
        self.next_slot = self.f.params
        self.pc = self.peak = 0
        self.stack = []  # (type, lowered expression depth)
        self.refs = proof.refs[index]

    def visit(self, op):
        _step(self.proof.guard, 1 + len(op.in_types))
        _require(type(op) is Op and op.opcode in _ISA, "instruction")
        name, imm, site = op.opcode, op.immediates, op.origin
        fmt = _ISA[name][1]
        _require(type(imm) is tuple and len(imm) == len(fmt), "operand count")
        for x, kind in zip(imm, fmt):
            _wg.tick()
            _index(x, 1 << {"B": 8, "H": 16, "I": 32}[kind])
        _require(type(site) is Origin and
                 all(type(n) is int for n in _wg.items((site.function, site.pc, site.module, site.start, site.end)))
                 and (site.function, site.pc, site.module) == (self.index, self.pc, self.f.module)
                 and 0 <= site.start < site.end <= self.p.source_lengths[site.module], "origin")
        self.pc += LAYOUT[name].size
        self.proof.count += 1
        _require(self.pc <= 65535 and self.proof.count <= 262144, "instruction limits")

    def apply(self, op, args, result, floor=0, *, preserve=False):
        _require(op.in_types == args and op.out_types == (() if result is None else (result,)),
                 "IR signature")
        base = len(self.stack) - len(args)
        _require(base >= floor, "protected prefix")
        actual = self.stack[base:]
        _require(tuple(t for t, depth in _wg.items(actual)) == args, "stack type")
        if preserve:
            return  # SC does not add a node until MERGE.
        del self.stack[base:]
        if result is not None:
            depth = 1 + max((d for t, d in _wg.items(actual)), default=0)
            _require(depth <= 64 and base < 256, "expression limit")
            self.stack.append((result, depth))
            self.proof.used[result] = None
            self.peak = max(self.peak, len(self.stack))

    def define(self, i, modes):
        slot = self.f.locals[_index(i, len(self.f.locals))]
        _require(i == self.next_slot and slot.mode in modes, "slot declaration")
        self.next_slot += 1
        self.live.add(i)
        return slot.type

    def expression(self, op, floor):
        name, imm = op.opcode, op.immediates
        args = ()
        if name == "CONST":
            i = _index(imm[0], len(self.p.constants))
            _require(i <= self.proof.pool, "constant order")
            if i == self.proof.pool:
                self.proof.pool += 1
            result = self.p.constants[i].type
        elif name == "LOAD":
            _require(imm[0] in self.live, "dead slot")
            result = self.f.locals[imm[0]].type
        elif name in ("READ", "MISS"):
            _require(self.f.kind != "fn" and (name == "READ" or "rule.meta" in self.imports),
                     "field access")
            fields = self.p.project["fields"]
            self.refs.add(_index(imm[0], len(fields)))
            result = "bool" if name == "MISS" else fields[imm[0]]["type"]
        elif name == "CALL":
            i = _index(imm[0], len(self.p.functions))
            target = self.p.functions[i]
            module = self.p.project["modules"][target.module]["path"]
            _require(target.kind == "fn" and (self.f.module == target.module or
                     (target.export and module in self.imports)), "call visibility")
            self.proof.edges[self.index].add(i)
            args = tuple(s.type for s in _wg.items(target.locals[:target.params]))
            result = target.result
        elif name == "MAKE":
            result = self.p.types[_index(imm[0], len(self.p.types))]
            parts = data.type_parts(result)[1:]
            _require(parts and imm[1] <= 4096 and len(parts) * imm[1] <= 256, "MAKE")
            args = parts * imm[1]
        else:
            args = op.in_types
            result = (_builtin(args, imm, self.imports) if name == "BUILTIN"
                      else _operator(name, args))
        self.apply(op, args, result, floor)

    def block(self, body, loops=0, regions=0, floor=None):
        _require(type(body) is tuple and loops <= 8 and regions <= 72, "control limit")
        prev = None
        for j, item in enumerate(body):
            _wg.tick()
            if type(item) is Logic:
                a, b = item.opener, item.merge
                self.visit(a)
                _require(a.opcode in ("AND_SC", "OR_SC") and item.right, "SC")
                self.apply(a, ("bool",), "bool", floor or 0, preserve=True)
                protected = len(self.stack)
                self.block(item.right, loops, regions + 1, protected)
                self.visit(b)
                _require(b.opcode == "MERGE" and len(self.stack) == protected + 1
                         and a.immediates == (self.pc,), "MERGE")
                self.apply(b, ("bool", "bool"), "bool", floor or 0)
                prev = "MERGE"
                continue
            if type(item) is Each:
                a, b = item.opener, item.next_op
                self.visit(a)
                _require(a.opcode == "FOR" and self.f.kind == "fn"
                         and floor is None and len(self.stack) == 1, "FOR")
                slot, bound, mode, end = a.immediates
                src = self.stack[0][0]
                parts = data.type_parts(src)[1:]
                outer = self.live.copy()
                _require(1 <= bound <= 4096 and mode <= 1 and parts
                         and self.define(slot, ("iter",)) == parts[0], "iteration")
                self.apply(a, (src,), None)
                self.block(item.body, loops + 1, regions + 1)
                self.visit(b)
                _require(b.opcode == "NEXT" and not self.stack and end == self.pc
                         and b.immediates == (a.origin.pc,), "NEXT")
                self.apply(b, (), None)
                self.live = outer
                prev = "NEXT"
                continue
            self.visit(item)
            name = item.opcode
            _require(name not in ("AND_SC", "OR_SC", "MERGE", "FOR", "NEXT"), "bare control")
            if name == "RET":
                _require(regions == 0 and j == len(body) - 1, "early RET")
                self.apply(item, (self.f.result,), None)
                _require(not self.stack, "return height")
            elif name in ("INIT", "STORE", "DROP"):
                _require(floor is None and self.f.kind == "fn" and len(self.stack) == 1,
                         "statement")
                if name == "DROP":
                    _require(prev in ("CALL", "BUILTIN"), "DROP adjacency")
                    arg = self.stack[-1][0]
                elif name == "INIT":
                    arg = self.define(item.immediates[0], ("let", "var"))
                else:
                    i = item.immediates[0]
                    _require(i in self.live and self.f.locals[i].mode == "var", "STORE")
                    arg = self.f.locals[i].type
                self.apply(item, (arg,), None)
            else:
                self.expression(item, floor or 0)
            prev = name
        if regions == 0:
            _require(prev == "RET" and self.next_slot == len(self.f.locals)
                     and self.peak == self.f.max_stack and self.pc == self.f.size, "frame summary")


def _outcome(o):
    _require(type(o) is Outcome and o.verdict in ("normal", "abnormal", "unknown")
             and type(o.reason) is str and 1 <= len(o.reason) <= 256
             and values.scalar_string(o.reason) and not _BLANK.issuperset(o.reason), "outcome")


class _Proof:
    def __init__(self, p, guard):
        self.guard = guard
        self.program = p
        self.used = dict.fromkeys(f["type"] for f in _wg.items(p.project["fields"]))
        self.refs = [set() for f in _wg.items(p.functions)]
        self.edges = [set() for f in _wg.items(p.functions)]
        self.pool = self.count = 0

    def tables(self):
        p = self.program
        modules = p.project["modules"]
        _require(len(p.source_lengths) == len(modules)
                 and all(type(x) is int and 1 <= x <= 262144 for x in _wg.items(p.source_lengths))
                 and sum(p.source_lengths) <= 2 * data.MIB, "sources")
        _require(1 <= len(p.types) <= 1024 and len(p.constants) <= 65535
                 and 1 <= len(p.functions) <= 5248, "table count")
        for t in p.types:
            _wg.tick()
            data.type_parts(t)
        seen = set()
        for c in p.constants:
            _wg.tick()
            _require(type(c) is Constant and len(data.type_parts(c.type)) == 1, "scalar")
            if c.value is None:
                _require(c.type == "bool", "unknown")
            else:
                v = values.decode_value(c.type, c.value)
                _require(values.encode_value(v) == c.value, "constant domain")
            key = (c.type, data.canonical(c.value))
            _step(self.guard, len(c.type) + len(key[1]))
            _require(key not in seen, "duplicate constant")
            seen.add(key)
        normal = []
        names = [{i["alias"] for i in _wg.items(m["imports"])} for m in _wg.items(modules)]
        for f in p.functions:
            _wg.tick()
            _step(self.guard, 1 + len(f.locals))
            _require(type(f) is Function and type(f.export) is bool
                     and type(f.params) is int and 0 <= f.params <= min(16, len(f.locals))
                     and len(f.locals) <= 256 and type(f.max_stack) is int
                     and type(f.size) is int, "function")
            module = modules[_index(f.module, len(modules))]
            if f.kind == "fn":
                _require(data._name(f.name, module["style"]) and f.name not in names[f.module],
                         "function name")
                names[f.module].add(f.name)
                normal.append((f.module, f.name))
            else:
                _require(f.kind in ("guard", "test") and not f.export and not f.locals
                         and f.result == "bool" and module["path"] == p.project["entry"], "condition")
            self.used[f.result] = None
            for i, s in enumerate(f.locals):
                _wg.tick()
                _require(type(s) is Slot and (s.mode == "param" if i < f.params
                         else s.mode in ("let", "var", "iter")), "slot mode")
                self.used[s.type] = None
        _require(len(normal) <= 1024 and normal == _sort(normal, self.guard)
                 and all(f.kind == "fn" for f in _wg.items(p.functions[:len(normal)])), "fn order")
        self.condition_start = len(normal)
        entry = next(i for i, m in _wg.items(enumerate(modules)) if m["path"] == p.project["entry"])
        _require(not names[entry].intersection(r.id for r in _wg.items(p.rules)), "rule name")

    def rules(self):
        p = self.program
        _require(tuple(r.id for r in _wg.items(p.rules)) == tuple(x["id"] for x in _wg.items(p.project["rules"])),
                 "rule order")
        index = self.condition_start
        all_refs = set()
        for r in p.rules:
            _wg.tick()
            labels = tuple(b.label for b in _wg.items(r.branches))
            _require(1 <= len(labels) <= 32 and labels == tuple(_sort(dict.fromkeys(labels), self.guard))
                     and all(data._name(x, p.project["style"]) for x in _wg.items(labels)), "labels")
            _outcome(r.otherwise)
            _outcome(r.uncertain)
            _require(r.uncertain.verdict == "unknown", "uncertain")
            refs = set()
            entries = [] if r.guard is None else [(r.guard, "guard", "applies")]
            for b in r.branches:
                _wg.tick()
                _outcome(b.outcome)
                entries.append((b.test, "test", b.label))
            for i, kind, suffix in entries:
                _wg.tick()
                f = p.functions[_index(i, len(p.functions))]
                _require(i == index and f.kind == kind and f.name == r.id + "." + suffix,
                         "condition order")
                refs.update(self.refs[i])
                index += 1
            _require(all(type(x) is int for x in _wg.items(r.fields))
                     and r.fields == tuple(_sort(refs, self.guard)), "rule refs")
            all_refs.update(refs)
        _require(index == len(p.functions) and all_refs == set(range(len(p.project["fields"]))),
                 "rule coverage")

    def dag(self):
        parents = [[] for _ in _wg.items(self.edges)]
        counts = [len(e) for e in _wg.items(self.edges)]
        for i, calls in enumerate(self.edges):
            _wg.tick()
            for child in calls:
                _wg.tick()
                parents[child].append(i)
        ready = deque(i for i, n in _wg.items(enumerate(counts)) if not n)
        depths = [1] * len(counts)
        while ready:
            _wg.tick()
            i = ready.popleft()
            for parent in parents[i]:
                _wg.tick()
                _step(self.guard)
                depths[parent] = max(depths[parent], depths[i] + 1)
                counts[parent] -= 1
                if not counts[parent]:
                    ready.append(parent)
        _require(not any(counts) and max(depths) <= 32, "call DAG")

    def run(self):
        self.tables()
        for i in range(len(self.program.functions)):
            _wg.tick()
            _Frame(self, i).block(self.program.functions[i].body)
        self.rules()
        self.dag()
        for t in tuple(self.used):
            _wg.tick()
            self.used.update(dict.fromkeys(data.type_parts(t)[1:]))
        _require(self.program.types == tuple(_sort(self.used, self.guard))
                 and self.pool == len(self.program.constants), "unused or missing entries")


def check_ir(program: Program, *, guard=None) -> None:
    """Check a compiler-owned B1 tree independently of the source traversal."""
    try:
        with _wg.measuring(guard,"static","project"):
            _wg.tick()
            _require(type(program) is Program, "program")
            data.validate_project(data.canonical(program.project), None, embedded=True)
            _Proof(program, guard).run()
    except IRViolation:
        raise
    except ArlError as e:
        if e.code.startswith("I_"):
            raise
        raise IRViolation("invalid compiler IR") from None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError):
        raise IRViolation("invalid compiler IR") from None
