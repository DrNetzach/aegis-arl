"""ARL 0.6-r3 syntax tree parser.

Grammar only: bindings, style, type constraints, constant faults, and static
project checks are separate. Every AST node has original byte/end positions.
"""
from .errors import ArlError
from . import frontend_guard as _wg
from .lexer import lex, Token

MAX_DEPTH = 64
SCALARS = frozenset(("bool","verdict","int","i32","i64","u32","u64",
                     "fixed","string","bytes"))
CONTAINERS = frozenset(("list","set","map"))
REL = frozenset(("==","!=","<","<=",">",">="))
PRECEDENCE = {"or":1, "and":2, **{x:4 for x in REL},
              "+":5, "-":5, "*":6, "/":6, "%":6}
LITERAL_KINDS = frozenset(("nat","decimal","str_lit","bytes_lit"))
VERDICTS = frozenset(("normal","abnormal","unknown"))


def node(kind, start, end, **kwargs):
    _wg.tick(1+len(kwargs))
    return dict(kind=kind, byte=start, end=end, **kwargs)


def parse(source: bytes, *, style: str = "snake_case", module: int = 0, guard=None) -> dict:
    """Return a fresh syntax tree; raise shared ArlError on input/lex/parse
    failure. Static depth/shape limits are checked by the project binder.
    """
    tokens=lex(source,module=module,guard=guard)
    with _wg.measuring(guard,"parse",f"source/{module}"):
        _wg.tick()
        return _Parser(tokens,module,style).file()


class _Parser:
    def __init__(self, tokens: list[Token], module: int, style: str):
        self.tokens = tokens
        self.module = module
        self.style = style
        self.path = f"source/{module}"
        self.index = 0

    @property
    def cur(self):
        _wg.tick()
        return self.tokens[self.index]

    def take(self, kind=None):
        t = self.cur
        _wg.tick(1+t.end-t.byte)
        if kind is not None and t.kind != kind:
            self.fail()
        if t.kind != "EOF":
            self.index += 1
        return t

    def accept(self, kind):
        if self.cur.kind == kind:
            return self.take()
        return None

    def fail(self, code="S_PARSE", pos=None, phase="parse"):
        _wg.tick()
        raise ArlError(code, phase, self.path, self.cur.byte if pos is None else pos)

    def expression_node(self, kind, start, end, children=(), **kwargs):
        return node(kind,start,end,**kwargs)

    def trampoline(self, initial):
        # The lexer's finite token/byte limits bound the number of generators.
        # Syntax is completely consumed even with overdeep static structures.
        # Never recurse on the native Python stack or raise a static error here.
        stack=[initial]; value=None
        while stack:
            _wg.tick()
            try:
                child=stack[-1].send(value)
            except StopIteration as done:
                value=done.value; stack.pop()
            else:
                stack.append(child); value=None
        return value

    def file(self):
        a = self.take("arl")
        version = self.cur
        if version.kind not in ("nat","decimal"):
            self.fail()
        if version.raw != "0.6":
            self.fail("V_VERSION")
        self.take()
        self.take(";")
        imports = []
        while self.cur.kind == "import":
            imports.append(self.import_decl())
        functions = []
        rules = []
        declarations = []
        while self.cur.kind != "EOF":
            if self.cur.kind in ("export", "fn"):
                d = self.function()
                functions.append(d)
            elif self.cur.kind == "rule":
                d = self.rule()
                rules.append(d)
            else:
                self.fail()
            declarations.append(d)
        end = self.take("EOF").end
        return node("file", a.byte, end, imports=imports, functions=functions,
                    rules=rules, declarations=declarations, module=self.module,
                    style=self.style, version=version.raw)

    def import_decl(self):
        a = self.take("import")
        if self.cur.kind not in ("std","rule","word"):
            self.fail()
        first = self.take()
        self.take(".")
        second = self.take("word")
        explicit = bool(self.accept("as"))
        alias = self.take("word") if explicit else second
        end = self.take(";").end
        return node("import", a.byte, end, path=first.raw+"."+second.raw,
                    path_byte=first.byte, alias=alias.raw,
                    alias_byte=alias.byte, explicit_alias=explicit)

    def type(self, scalar_only=False):
        a = self.cur
        if a.kind not in SCALARS and (scalar_only or a.kind not in CONTAINERS):
            self.fail()
        self.take()
        args = []
        scale = scale_byte = None
        end = a.end
        if a.kind == "fixed":
            self.take("<")
            t = self.take("nat")
            scale, scale_byte = int(t.raw), t.byte
            end = self.take(">").end
        elif a.kind in CONTAINERS:
            self.take("<")
            args.append(self.type(scalar_only=True))
            if a.kind == "map":
                self.take(",")
                args.append(self.type(scalar_only=True))
            end = self.take(">").end
        return node("type", a.byte, end, name=a.raw, scale=scale,
                    scale_byte=scale_byte, args=args)

    def function(self):
        a = self.cur
        exported = bool(self.accept("export"))
        self.take("fn")
        name = self.take("word")
        self.take("(")
        params = []
        if self.cur.kind != ")":
            while True:
                n = self.take("word")
                self.take(":")
                t = self.type()
                params.append(node("param", n.byte, t["end"], name=n.raw,
                                   name_byte=n.byte, type=t))
                if not self.accept(","):
                    break
        self.take(")")
        self.take("->")
        t = self.type()
        self.take("{")
        # Iterative block stack avoids unbounded host recursion for invalid
        # deeply nested loop bodies. Static loop depth is a later check.
        body = []
        target = body
        stack = []
        while True:
            k = self.cur.kind
            if k == "return" and not stack:
                r = self.take()
                v = self.expr()
                end = self.take(";").end
                ret = node("return", r.byte, end, value=v)
                break
            if k == "}" and stack:
                loop, outer = stack.pop()
                loop["end"] = self.take().end
                target = outer
            elif k == "for":
                # Append before descending so declaration order remains source order.
                loop = self.loop_header()
                target.append(loop)
                stack.append((loop,target))
                target = loop["body"]
            else:
                target.append(self.statement())
        end = self.take("}").end
        return node("function", a.byte, end, name=name.raw, name_byte=name.byte,
                    export=exported, params=params, result=t, body=body,
                    return_stmt=ret)

    def loop_header(self):
        a = self.take("for")
        name = self.take("word")
        self.take("in")
        src = self.expr()
        self.take("limit")
        bound = self.take("nat")
        sample = bool(self.accept("sample"))
        if sample:
            self.take("first")
        end = self.take("{").end
        return node("loop", a.byte, end, name=name.raw, name_byte=name.byte,
                    source=src, limit=int(bound.raw), limit_byte=bound.byte,
                    sample=sample, body=[])

    def statement(self):
        a = self.cur
        if a.kind in ("let","var"):
            self.take()
            n = self.take("word")
            t = self.type() if self.accept(":") else None
            self.take("=")
            v = self.expr()
            end = self.take(";").end
            return node(a.kind, a.byte, end, name=n.raw, name_byte=n.byte,
                        type=t, value=v)
        n = self.take("word")
        if self.accept("="):
            v = self.expr()
            end = self.take(";").end
            return node("assign", a.byte, end, name=n.raw, name_byte=n.byte,
                        value=v)
        if self.cur.kind in (".","("):
            v = self.trampoline(self.call(n))
            end = self.take(";").end
            v["expr_end"] = v["end"]
            v["end"] = end
            return v
        self.fail()

    def rule(self):
        a = self.take("rule")
        name = self.take("word")
        self.take("{")
        applies = None
        applies_token = self.accept("applies")
        if applies_token:
            applies = self.expr()
            self.take(";")
        branches = []
        if self.cur.kind != "when":
            self.fail()
        while self.cur.kind == "when":
            b = self.take()
            label = self.take("word")
            self.take(":")
            condition = self.expr()
            out = self.outcome()
            branches.append(node("branch", b.byte, out["end"],
                                 label=label.raw, label_byte=label.byte,
                                 test=condition, outcome=out))
        self.take("otherwise")
        other = self.outcome()
        self.take("uncertain")
        uncertain = self.outcome(uncertain=True)
        self.take("evidence")
        self.take("[")
        evidence = []
        if self.cur.kind != "]":
            while True:
                evidence.append(self.field(track=False))
                if not self.accept(","):
                    break
        self.take("]")
        self.take(";")
        end = self.take("}").end
        return node("rule", a.byte, end, name=name.raw, name_byte=name.byte,
                    applies=applies, applies_byte=applies_token.byte if applies_token else None,
                    branches=branches, otherwise=other,
                    uncertain=uncertain, evidence=evidence)

    def outcome(self, uncertain=False):
        a = self.take("result")
        v = self.cur
        if v.kind not in VERDICTS or uncertain and v.kind != "unknown":
            self.fail()
        self.take()
        self.take("reason")
        why = self.take("str_lit")
        end = self.take(";").end
        return node("outcome", a.byte, end, verdict=v.raw, verdict_byte=v.byte,
                    reason=why.value, reason_byte=why.byte)

    def expr(self):
        return self.trampoline(self.pratt())

    def pratt(self, minimum=1):
        a = self.cur
        if a.kind == "-" or a.kind == "not":
            p = 7 if a.kind == "-" else 3
            if p < minimum:
                self.fail()
            self.take()
            operand = yield self.pratt(p)
            left = self.expression_node("unary", a.byte, operand["end"], (operand,),
                                        op=a.raw, operand=operand, op_byte=a.byte)
        else:
            left = yield self.primary()
        compared = False
        while True:
            p = PRECEDENCE.get(self.cur.kind, 0)
            if p < minimum:
                break
            op = self.cur
            if op.kind in REL:
                if compared:
                    self.fail()
                compared = True
            self.take()
            right = yield self.pratt(p+1)
            left = self.expression_node("binary", left["byte"],right["end"],
                                        (left,right), op=op.raw, left=left,
                                        right=right, op_byte=op.byte)
        return left

    def primary(self):
        a = self.cur
        if a.kind in LITERAL_KINDS or a.kind in VERDICTS or a.kind in ("true","false"):
            self.take()
            literal = {"str_lit":"string","bytes_lit":"bytes"}.get(a.kind,a.kind)
            val = a.value
            if a.kind in VERDICTS:
                literal = "verdict"
            elif a.kind in ("true","false"):
                literal = "bool"
                val = a.kind == "true"
            return self.expression_node("literal",a.byte,a.end,literal=literal,
                                        value=val,raw=a.raw)
        if a.kind == "env":
            return self.field()
        if a.kind == "word":
            self.take()
            if self.cur.kind in (".","("):
                return (yield self.call(a))
            return self.expression_node("name",a.byte,a.end,name=a.raw)
        if a.kind in CONTAINERS:
            return (yield self.collection())
        if self.accept("("):
            val = yield self.pratt()
            end = self.take(")").end
            return self.expression_node("group",a.byte,end,(val,),value=val)
        self.fail()

    def field(self, track=True):
        a = self.take("env")
        self.take(".")
        key = self.take("word")
        make = self.expression_node if track else node
        return make("field",a.byte,key.end,name=key.raw,name_byte=key.byte)

    def arguments(self, end_kind):
        args = []
        if self.cur.kind != end_kind:
            while True:
                args.append((yield self.pratt()))
                if not self.accept(","):
                    break
        return args

    def call(self, name):
        member = self.take("word") if self.accept(".") else None
        self.take("(")
        args = yield self.arguments(")")
        end = self.take(")").end
        return self.expression_node("call",name.byte,end,args,
                                    name=name.raw,name_byte=name.byte,
                                    member=member.raw if member else None,
                                    member_byte=member.byte if member else None,args=args)

    def collection(self):
        a = self.take()
        self.take("[")
        children = []
        items = []
        if a.kind == "map":
            if self.cur.kind != "]":
                while True:
                    key = yield self.pratt()
                    self.take(":")
                    val = yield self.pratt()
                    items.append(node("pair",key["byte"],val["end"],key=key,value=val))
                    children.extend((key,val))
                    if not self.accept(","):
                        break
        else:
            items = yield self.arguments("]")
            children = items
        end = self.take("]").end
        return self.expression_node("collection",a.byte,end,children,
                                    name=a.raw,items=items)
