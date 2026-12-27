"""Deterministic ARL 0.6-r3 B1 lowering and B2 encoding, in memory only."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
from struct import Struct

from .. import data, pipeline, values, frontend_guard as _wg
from ..errors import ArlError
from . import ir

_HEADER = Struct("<4s4B6I")
_BINARY = {"+": "ADD", "-": "SUB", "*": "MUL", "/": "DIV", "%": "REM",
           "==": "EQ", "!=": "NE", "<": "LT", "<=": "LE", ">": "GT", ">=": "GE"}
_ROUND = {"exact": 0, "zero": 1, "floor": 2, "ceil": 3, "half_even": 4, None: 255}
_MAX_BYTES = 8 * data.MIB


def _children(node):
    kind = node["kind"]
    if kind == "binary":
        yield node["left"]
        yield node["right"]
    elif kind == "unary":
        yield node["operand"]
    elif kind == "group":
        yield node["value"]
    elif kind == "collection":
        for item in node["items"]:
            _wg.tick()
            if node["name"] == "map":
                yield item["key"]
                yield item["value"]
            else:
                yield item
    elif kind == "call":
        # t/m are encoding operands only. The field under missing is visited
        # for its type, but the emitter handles MISS before emitting children.
        yield from node["args"][:node.get("runtime_arity")]


def _statements(body):
    for s in body:
        _wg.tick()
        yield s
        if s["kind"] == "loop":
            yield from _statements(s["body"])


def _types(checked, guard):
    # Preserve first occurrence for the metered canonical sort.
    used = dict.fromkeys(x["type"] for x in _wg.items(checked["project"]["fields"]))
    roots = []
    for f in checked["functions"].values():
        _wg.tick()
        used[f["inferred"]] = None
        used.update(dict.fromkeys(x["inferred"] for x in _wg.items(f["params"])))
        for s in _statements(f["body"]):
            _wg.tick()
            used[s["inferred"]] = None
            roots.append(s if s["kind"] == "call" else
                         s["source"] if s["kind"] == "loop" else s["value"])
        roots.append(f["return_stmt"]["value"])
    for r in checked["rules"].values():
        _wg.tick()
        if r["applies"] is not None:
            roots.append(r["applies"])
        roots.extend(b["test"] for b in _wg.items(r["branches"]))
    while roots:
        _wg.tick()
        ir._step(guard)
        node = roots.pop()
        used[node["inferred"]] = None
        roots.extend(_children(node))
    for t in tuple(used):
        _wg.tick()
        used.update(dict.fromkeys(data.type_parts(t)[1:]))
    return tuple(ir._sort(used, guard))


def _outcome(o):
    return ir.Outcome(o["verdict"], o["reason"])


class _Builder:
    def __init__(self, checked, guard):
        self.guard = guard
        self.checked = checked
        self.project = checked["project"]
        self.modules = {m["path"]: i for i, m in _wg.items(enumerate(self.project["modules"]))}
        self.fields = {f["key"]: i for i, f in _wg.items(enumerate(self.project["fields"]))}
        self.targets = {k: i for i, k in _wg.items(enumerate(ir._sort(checked["functions"], guard)))}
        self.types = _types(checked, guard)
        self.type_id = {t: i for i, t in _wg.items(enumerate(self.types))}
        self.pool = {}
        self.constants = []
        self.functions = []

    def constant(self, n):
        t = n["inferred"]
        if n.get("signed_literal"):
            n = dict(n["operand"], value="-" + n["operand"]["value"])
        raw = values.encode_value(values.literal(n, t))
        key = t, data.canonical(raw)
        ir._step(self.guard, len(t) + len(key[1]))
        if key not in self.pool:
            self.pool[key] = len(self.constants)
            self.constants.append(ir.Constant(t, raw))
        return self.pool[key]

    def condition(self, name, kind, expr):
        index = len(self.functions)
        frame = _Emitter(self, self.modules[self.project["entry"]])
        body = list(frame.expr(expr))
        body.append(frame.op("RET", expr, ("bool",)))
        frame.finish(name, kind, body, "bool")
        return index

    def rule(self, name, r):
        guard = None
        if r["applies"] is not None:
            guard = self.condition(name + ".applies", "guard", r["applies"])
        branches = []
        for b in ir._sort(r["branches"], self.guard, key=lambda b: b["label"]):
            _wg.tick()
            test = self.condition(name + "." + b["label"], "test", b["test"])
            branches.append(ir.Branch(b["label"], test, _outcome(b["outcome"])))
        return ir.Rule(name, guard, tuple(branches), _outcome(r["otherwise"]),
                       _outcome(r["uncertain"]), tuple(self.fields[k] for k in _wg.items(r["refs"])))

    def build(self):
        for path, name in self.targets:
            _wg.tick()
            f = self.checked["functions"][path, name]
            frame = _Emitter(self, self.modules[path])
            for p in f["params"]:
                _wg.tick()
                frame.declare(p, "param")
            body = list(frame.statements(f["body"]))
            ret = f["return_stmt"]
            body.extend(frame.expr(ret["value"]))
            body.append(frame.op("RET", ret, (f["inferred"],)))
            if frame.peak != f["max_stack"] or len(frame.slots) != f["slots"]:
                raise ir.IRViolation("frontend frame disagreement")
            frame.finish(name, "fn", body, f["inferred"], f["export"], len(f["params"]))
        rules = tuple(self.rule(k, self.checked["rules"][k]) for k in _wg.items(ir._sort(self.checked["rules"], self.guard)))
        lengths = tuple(len(self.checked._sources[path]) for path in _wg.items(self.modules))
        return ir.Program(self.project, self.types, tuple(self.constants), tuple(self.functions),
                          rules, lengths)


class _Emitter:
    """One pass over a bounded checked function. PC counts bytes, not nodes."""

    def __init__(self, builder, module):
        self.builder = builder
        self.index = len(builder.functions)
        self.module = module
        self.slots = []
        self.pc = self.height = self.peak = 0

    def declare(self, s, mode):
        ir._step(self.builder.guard)
        if s["slot"] != len(self.slots):
            raise ir.IRViolation("slot order")
        self.slots.append(ir.Slot(s["inferred"], mode))

    def op(self, name, node, args=(), result=None, imm=()):
        end = node.get("expr_end", node["end"]) if name in ("CALL", "BUILTIN") else node["end"]
        origin = ir.Origin(self.index, self.pc, self.module, node["byte"], end)
        ir._step(self.builder.guard, 1 + ir.LAYOUT[name].size)
        self.pc += ir.LAYOUT[name].size
        out = () if result is None else (result,)
        self.height += len(out) - len(args)
        self.peak = max(self.peak, self.height)
        return ir.Op(name, imm, args, out, origin)

    def expr(self, n):
        kind, t = n["kind"], n["inferred"]
        if kind == "literal" or n.get("signed_literal"):
            yield self.op("CONST", n, result=t, imm=(self.builder.constant(n),))
            return
        if kind == "name":
            yield self.op("LOAD", n, result=t, imm=(n["slot"],))
            return
        if kind == "field" or n.get("builtin") == ("rule.meta", "missing"):
            field = n if kind == "field" else n["args"][0]
            yield self.op("READ" if kind == "field" else "MISS", n, result=t,
                          imm=(self.builder.fields[field["name"]],))
            return
        if kind == "group":
            yield from self.expr(n["value"])
            return
        if kind == "binary" and n["op"] in ("and", "or"):
            yield from self.expr(n["left"])
            name = "AND_SC" if n["op"] == "and" else "OR_SC"
            opener = self.op(name, n, ("bool",), "bool")
            right = tuple(self.expr(n["right"]))
            merge = self.op("MERGE", n, ("bool", "bool"), t)
            yield ir.Logic(replace(opener, immediates=(self.pc,)), right, merge)
            return
        args = []
        for child in _children(n):
            _wg.tick()
            yield from self.expr(child)
            args.append(child["inferred"])
        imm = ()
        if kind == "unary":
            name = {"-": "NEG", "not": "NOT"}[n["op"]]
        elif kind == "binary":
            name = _BINARY[n["op"]]
        elif kind == "collection":
            name, imm = "MAKE", (self.builder.type_id[t], len(n["items"]))
        elif kind == "call" and "builtin" in n:
            name = "BUILTIN"
            scale = n["call_t"]
            imm = (ir.BUILTINS[n["builtin"]], 255 if scale is None else scale, _ROUND[n["call_m"]])
        elif kind == "call":
            name, imm = "CALL", (self.builder.targets[n["target"]],)
        else:
            raise ir.IRViolation("unknown expression")
        yield self.op(name, n, tuple(args), t, imm)

    def statements(self, body):
        for s in body:
            _wg.tick()
            kind = s["kind"]
            if kind == "loop":
                yield from self.expr(s["source"])
                self.declare(s, "iter")
                opener = self.op("FOR", s, (s["source"]["inferred"],))
                inner = tuple(self.statements(s["body"]))
                close = self.op("NEXT", s, imm=(opener.origin.pc,))
                imm = (s["slot"], s["limit"], int(s["sample"]), self.pc)
                yield ir.Each(replace(opener, immediates=imm), inner, close)
            elif kind == "call":
                yield from self.expr(s)
                yield self.op("DROP", s, (s["inferred"],))
            else:
                yield from self.expr(s["value"])
                if kind in ("let", "var"):
                    self.declare(s, kind)
                yield self.op("STORE" if kind == "assign" else "INIT", s,
                              (s["inferred"],), imm=(s["slot"],))

    def finish(self, name, kind, body, result, export=False, params=0):
        self.builder.functions.append(ir.Function(
            self.module, name, kind, export, params, tuple(self.slots), result,
            self.peak, tuple(body), self.pc))


def _charge_tree(checked, guard):
    # Visit the actual frozen DAG. G1 keeps aliases for declarations, so count
    # a node once and each reference at its parent, without expanding aliases.
    seen = set()
    todo = [checked["modules"]]
    while todo:
        _wg.tick()
        node = todo.pop()
        if id(node) in seen:
            continue
        if isinstance(node, Mapping):
            children = node.values()
        elif type(node) is tuple:
            children = node
        else:
            continue
        seen.add(id(node))
        ir._step(guard, 1 + len(node))
        todo.extend(children)


def lower_checked(checked, *, guard=None) -> ir.Program:
    """Lower a sealed G1 result and prove the resulting typed IR."""
    with _wg.measuring(guard,"static","project"):
        _wg.tick()
        pipeline._checked_id(checked)
        if guard is not None:
            _charge_tree(checked, guard)
        program = _Builder(checked, guard).build()
        ir.check_ir(program, guard=guard)
        return program


def _wire_outcome(o):
    return dict(verdict=o.verdict, reason=o.reason)


def _wire_rule(r):
    branches = [dict(label=b.label, test=b.test, outcome=_wire_outcome(b.outcome))
                for b in _wg.items(r.branches)]
    return dict(id=r.id, guard=r.guard, branches=branches, otherwise=_wire_outcome(r.otherwise),
                uncertain=_wire_outcome(r.uncertain), fields=r.fields)


def _encode(program, expected, guard=None):
    """Only called after check_ir. The G1 size prediction never supplies bytes."""
    ids = {t: i for i, t in _wg.items(enumerate(program.types))}
    constants = [dict(type=ids[c.type], value=c.value) for c in _wg.items(program.constants)]
    functions, code, count = [], bytearray(), 0
    for f in program.functions:
        _wg.tick()
        start = len(code)
        for op in ir.instructions(f.body):
            _wg.tick()
            ir._step(guard)
            if len(code) - start != op.origin.pc:
                raise ir.IRViolation("pc disagreement")
            code.extend(ir.LAYOUT[op.opcode].pack(ir.OPCODES[op.opcode], *op.immediates))
            count += 1
        size = len(code) - start
        if size != f.size or not 1 <= size <= 65535 or count > 262144:
            raise ir.IRViolation("code size")
        functions.append(dict(module=f.module, name=f.name, kind=f.kind, export=f.export,
                              params=f.params, result=ids[f.result], maxStack=f.max_stack,
                              locals=[dict(type=ids[s.type], mode=s.mode) for s in _wg.items(f.locals)],
                              offset=start, size=size))
    sections = (data.canonical(dict(project=program.project, types=program.types)),
                data.canonical(constants), data.canonical(functions),
                data.canonical([_wire_rule(r) for r in _wg.items(program.rules)]), code)
    sizes = tuple(map(len, sections))
    total = _HEADER.size + sum(sizes)
    summary = dict(bytes=total, code_bytes=len(code), instructions=count, types=len(ids),
                   constants=len(constants), functions=len(functions))
    if total > _MAX_BYTES or summary != expected:
        raise ir.IRViolation("frontend encoding disagreement")
    ir._step(guard, total)
    header = _HEADER.pack(b"ARLB", 1, 0, 6, 1, total, *sizes)
    return b"".join((header, *sections))


def _compile(checked, guard):
    program = lower_checked(checked, guard=guard)
    raw = _encode(program, checked["encoding"], guard)
    ir._step(guard)
    return raw


def compile_checked(checked, *, guard=None) -> bytes:
    """Compile only an immutable object issued by pipeline.compile_frontend."""
    try:
        with _wg.measuring(guard,"static","project"):
            _wg.tick()
            pipeline._checked_id(checked)
            return _compile(checked, guard)
    except MemoryError:
        raise ArlError("I_HOST", "static", "project") from None


def compile_source(project, sources, *, guard=None) -> bytes:
    """Compile locked source with the same guard through parsing and proof."""
    try:
        # Frontend itself captures and accounts the immutable input, validation,
        # parsing, binding, static passes and frozen result. No precheck outside
        # the guard scope followed by unmonitored source evaluation.
        checked = pipeline.compile_frontend(project,sources,guard=guard)
        with _wg.measuring(guard,"static","project"):
            _wg.tick()
            return _compile(checked, guard)
    except MemoryError:
        raise ArlError("I_HOST", "static", "project") from None


@dataclass(frozen=True, slots=True)
class DebugBuild:
    artifact: bytes
    debug: bytes | None
    warning: str | None


def _debug_bytes(program, artifact):
    # Stream bounded JCS records in canonical key order without first making
    # a second, potentially much larger, list of origin dictionaries.
    out = bytearray(b'{"artifact":' + data.canonical(data.digest(artifact)) + b',"origins":[')
    suffix = b'],"schema":"arl.debug/1"}'
    first = True
    for f in program.functions:
        _wg.tick()
        for op in ir.instructions(f.body):
            _wg.tick()
            o = op.origin
            if not first:
                out.append(44)
            first = False
            out.extend(data.canonical(dict(function=o.function, pc=o.pc, module=o.module,
                                           start=o.start, end=o.end)))
            if len(out) + len(suffix) > _MAX_BYTES:
                return None
    out.extend(suffix)
    return bytes(out)


def compile_with_debug(checked) -> DebugBuild:
    """Build ARLB and optional ARLD. An oversized map is omitted in full."""
    program = lower_checked(checked)
    raw = _encode(program, checked["encoding"])
    debug = _debug_bytes(program, raw)
    return DebugBuild(raw, debug, "debug-too-large" if debug is None else None)


def check_debug(checked, artifact, debug) -> tuple[tuple[ir.Origin, ...], str | None]:
    """Return trusted origins or a separate warning, never a report diagnostic."""
    if debug is None:
        return (), "debug-missing"
    if (type(debug) is not bytes or type(artifact) is not bytes or
            len(debug) > _MAX_BYTES or len(artifact) > _MAX_BYTES):
        return (), "debug-invalid"
    pipeline._checked_id(checked)
    for lock in checked["project"]["modules"]:
        _wg.tick()
        if data.digest(checked._sources[lock["path"]]) != lock["digest"]:
            return (), "debug-source-mismatch"
    program = lower_checked(checked)
    if artifact != _encode(program, checked["encoding"]) or debug != _debug_bytes(program, artifact):
        return (), "debug-mismatch"
    return program.origins, None
