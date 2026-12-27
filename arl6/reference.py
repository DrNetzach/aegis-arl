"""Pure AST reference interpreter; deliberately independent of bytecode/VM.

Input is a same-round sealed synthetic context, authorized before snapshot access.
Output is a semantic projection, not a formal arl.report/2 document, and
does not claim ISA pc locations or B5 W/M. The independent step guard
protects this implementation; it is not the ARL logical cost meter.
"""
from __future__ import annotations

from typing import Any

from .errors import ArlError
from .values import (Value, binary, builtin, decode_value, known, literal,
                     make, truth, type_parts, unary, unknown)


class _Evaluator:
    def __init__(self, bound, snapshot=None, *, max_steps: int = 1_000_000):
        from .pipeline import _claim_bound
        if snapshot is not None:
            raise ArlError("P_DENIED","authorize","project")
        if type(max_steps) is not int or max_steps < 1:
            raise ValueError("reference step bound must be positive")
        checked,snapshot=_claim_bound(bound)
        from threading import Lock
        self._run_lock=Lock()
        self._ran=False
        self.checked=checked
        self.project=checked["project"]
        self.snapshot=snapshot
        self.max_steps=max_steps
        self.steps=0
        self.field_values={}
        self.evidence=[]
        self.rows=[]
        self.current=None
        self.current_path=None
        self.reads=set()
        self.function_ids={key:i for i,key in enumerate(sorted(checked["functions"]))}
        self.conditions={}
        j=len(self.function_ids)
        for name,r in sorted(checked["rules"].items()):
            if r["applies"] is not None:
                self.conditions[name,"applies"]=j
                j+=1
            for branch in sorted(r["branches"],key=lambda b:b["label"]):
                self.conditions[name,branch["label"]]=j
                j+=1
        for name, item in sorted(snapshot["fields"].items()):
            t=item["type"]
            reason=item["reason"]
            self.evidence.append({"key":name,"reason":reason,
                                  "rows":[dict(row) for row in item["rows"]]})
            self.field_values[name]=(decode_value(t,item["value"]) if reason=="known" else unknown(t))

    def _fail(self, code: str):
        raise ArlError(code,"execute",self.current_path)

    def _step(self):
        if self.steps>=self.max_steps:
            self._fail("I_HOST")
        self.steps+=1

    @staticmethod
    def _drive(g):
        """Explicit evaluator stack avoids reliance on Python recursion-limit settings."""
        stack=[g]
        reply=None
        while stack:
            top=stack[-1]
            try:
                child=top.send(reply)
            except StopIteration as done:
                stack.pop()
                reply=done.value
            else:
                stack.append(child)
                reply=None
        return reply

    @staticmethod
    def _lookup(scopes: list[dict], name: str) -> Value:
        for s in reversed(scopes):
            if name in s:
                return s[name]
        raise ValueError("checked name is absent")

    @staticmethod
    def _assign(scopes: list[dict], name: str, val: Value) -> None:
        for s in reversed(scopes):
            if name in s:
                s[name]=val
                return
        raise ValueError("checked assignment target absent")

    def _expr(self, node, scopes, function):
        self._step()
        k=node["kind"]
        if k=="group":
            return (yield self._expr(node["value"],scopes,function))
        if k=="literal":
            return literal(node,node["inferred"])
        if k=="name":
            return self._lookup(scopes,node["name"])
        if k=="field":
            n=node["name"]
            self.reads.add(n)
            return self.field_values[n]
        if k=="unary":
            if node.get("signed_literal"):
                part=dict(node["operand"])
                part["value"]="-"+str(part["value"])
                return literal(part,node["inferred"])
            x=yield self._expr(node["operand"],scopes,function)
            return unary(node["op"],x)
        if k=="binary":
            l=yield self._expr(node["left"],scopes,function)
            op=node["op"]
            if (op=="and" and truth(l)=="F") or (op=="or" and truth(l)=="T"):
                return l
            r=yield self._expr(node["right"],scopes,function)
            return binary(op,l,r)
        if k=="collection":
            items=[]
            for item in node["items"]:
                if node["name"]=="map":
                    a=yield self._expr(item["key"],scopes,function)
                    b=yield self._expr(item["value"],scopes,function)
                    items.append((a,b))
                else:
                    items.append((yield self._expr(item,scopes,function)))
            return make(node["inferred"],items)
        if k=="call":
            args=[]
            built=node.get("builtin")
            if built:
                name=".".join(built) if not isinstance(built,str) else built
                if name=="rule.meta.missing":
                    n=node["args"][0]["name"]
                    self.reads.add(n)
                    reason=self.snapshot["fields"][n]["reason"]
                    return (known("bool",reason=="missing") if reason in {"missing","known"}
                            else unknown("bool"))
                # Extra compile-time parameters do not themselves execute.
                n=len(node["args"])
                if name=="std.math.fixed_of":
                    n=1
                elif name=="std.math.rescale":
                    n=1
                elif name in {"std.math.mul","std.math.div"}:
                    n=2
                for arg in node["args"][:n]:
                    args.append((yield self._expr(arg,scopes,function)))
                return builtin(name,args,node.get("call_t"),node.get("call_m"))
            for arg in node["args"]:
                args.append((yield self._expr(arg,scopes,function)))
            return (yield self._function(tuple(node["target"]),args))
        raise ValueError("unexpected checked expression: "+k)

    def _function(self,key,args):
        self._step()
        fn=self.checked["functions"][key]
        scopes=[{p["name"]:a for p,a in zip(fn["params"],args,strict=True)}]
        index=self.function_ids[key]
        yield self._block(fn["body"],scopes,index)
        return (yield self._expr(fn["return_stmt"]["value"],scopes,index))

    def _block(self, body, scopes, function):
        for stmt in body:
            self._step()
            k=stmt["kind"]
            if k in {"let","var"}:
                v=yield self._expr(stmt["value"],scopes,function)
                scopes[-1][stmt["name"]]=v
            elif k=="assign":
                v=yield self._expr(stmt["value"],scopes,function)
                self._assign(scopes,stmt["name"],v)
            elif k=="call":
                yield self._expr(stmt,scopes,function)
            elif k=="loop":
                src=yield self._expr(stmt["source"],scopes,function)
                coverage=self.current["coverage"]
                if len(coverage)>=65535:
                    self._fail("I_OUTPUT")
                n=len(src.data) if src.is_known else None
                limit=stmt["limit"]
                selected=0 if n is None else min(n,limit) if stmt["sample"] else n
                row={"function":function, "pc":None, "source_byte":stmt["byte"],
                     "mode":"sample" if stmt["sample"] else "full",
                     "limit":limit,"total":n,"selected":selected,"done":0}
                coverage.append(row)
                if n is None:
                    self._fail("I_SOURCE")
                if not stmt["sample"] and n>limit:
                    self._fail("I_LIMIT")
                for item in src.data[:selected]:
                    self._step()
                    if type_parts(src.type)[0]=="map":
                        item=item[0]
                    scopes.append({stmt["name"]:item})
                    yield self._block(stmt["body"],scopes,function)
                    scopes.pop()
                    self._step()
                    row["done"]+=1
            else:
                raise ValueError("unexpected checked statement: "+k)

    @staticmethod
    def _diag(error: ArlError, fallback=None):
        # Bytecode function/pc do not exist for a source reference interpreter.
        return {"code":error.code,"phase":error.phase,
                "path":error.path if error.path is not None else fallback,
                "byte":None,"function":None,"pc":None}

    def _projection(self,status,reason,diagnostic=None):
        if status=="completed":
            active=[r["verdict"] for r in self.rows if r["status"]!="skipped"]
            overall=("abnormal" if "abnormal" in active else
                     "unknown" if "unknown" in active or not active else "normal")
            scope="sample" if any(c["mode"]=="sample" for r in self.rows for c in r["coverage"]) else "full"
            reason=None if active else "no_applicable_rules"
        else:
            overall="unknown"
            scope="none"
        minimal=reason=="I_OUTPUT"
        return {"status":status,"overall":overall,"reason":reason,"scope":scope,
                "diagnostic":diagnostic,"rules":[] if minimal else self.rows,
                "evidence":[] if minimal else self.evidence,
                "as_of_ms":None if minimal else self.snapshot["as_of_ms"]}

    def run(self):
        with self._run_lock:
            if self._ran:
                raise ArlError("P_DENIED","authorize","project")
            self._ran=True
        if self.snapshot.get("partial"):
            return self._projection("incomplete","I_PARTIAL",{
                "phase":"snapshot","code":"I_PARTIAL","path":"snapshot",
                "byte":None,"function":None,"pc":None})
        versions={p["id"]:p["version"] for p in self.project["rules"]}
        try:
            for index,(name,r) in enumerate(sorted(self.checked["rules"].items())):
                self.current_path=f"rules/{index}"
                self.current=None
                self._step()
                self.reads=set()
                row={"id":name,"version":versions[name],
                     "applicability":"applicable" if r["applies"] is None else "undetermined",
                     "guard":"T" if r["applies"] is None else None,
                     "tests":[],"coverage":[],"refs":sorted({p["name"] for p in r["evidence"]}),
                     "reads":[],"status":"incomplete","verdict":"unknown","reason":None}
                self.rows.append(row)
                self.current=row
                if r["applies"] is not None:
                    self.current_path=f"rules/{index}/guard"
                    row["guard"]=truth(self._drive(self._expr(r["applies"],[{}],self.conditions[name,"applies"])))
                guard=row["guard"]
                row["applicability"]={"T":"applicable","F":"not_applicable","U":"undetermined"}[guard]
                if guard=="F":
                    self.current_path=f"rules/{index}"
                    self._step()
                    row.update(status="skipped",verdict=None,reason="not_applicable")
                elif guard=="U":
                    self.current_path=f"rules/{index}"
                    self._step()
                    row.update(status="completed",verdict="unknown",reason=r["uncertain"]["reason"])
                else:
                    hits=[]
                    has_unknown=False
                    for bidx,b in enumerate(sorted(r["branches"],key=lambda a:a["label"])):
                        self.current_path=f"rules/{index}/branches/{bidx}"
                        v=truth(self._drive(self._expr(b["test"],[{}],self.conditions[name,b["label"]])))
                        row["tests"].append({"label":b["label"],"truth":v})
                        if v=="T":
                            hits.append(b["outcome"])
                        elif v=="U":
                            has_unknown=True
                    self.current_path=f"rules/{index}"
                    self._step()
                    if len(hits)>1:
                        self._fail("E_CONFLICT")
                    outcome=r["uncertain"] if has_unknown else hits[0] if hits else r["otherwise"]
                    row.update(status="completed",verdict=outcome["verdict"],reason=outcome["reason"])
                row["reads"]=sorted(self.reads)
                self.current=None
            self.current_path="report"
            self._step()
        except ArlError as error:
            status="incomplete" if error.code.startswith("I_") else "error"
            if self.current is not None:
                self.current.update(status=status,verdict="unknown",reason=error.code,reads=sorted(self.reads))
            return self._projection(status,error.code,self._diag(error,self.current_path))
        return self._projection("completed",None)


class Reference:
    """One sealed reference run. Execution state does not escape this wrapper."""
    __slots__=("_bound","_max_steps","_lock","_ran")
    def __init__(self,bound,snapshot=None,*,max_steps=1_000_000):
        from .pipeline import _BoundRun,_registered
        from threading import Lock
        if (snapshot is not None or type(bound) is not _BoundRun or not _registered(bound)):
            raise ArlError("P_DENIED","authorize","project")
        if type(max_steps) is not int or max_steps<1:
            raise ValueError("reference step bound must be positive")
        object.__setattr__(self,"_bound",bound)
        object.__setattr__(self,"_max_steps",max_steps)
        object.__setattr__(self,"_lock",Lock())
        object.__setattr__(self,"_ran",False)

    def __setattr__(self,key,value):
        raise AttributeError("reference input is immutable")

    def run(self):
        with self._lock:
            if self._ran:
                raise ArlError("P_DENIED","authorize","project")
            object.__setattr__(self,"_ran",True)
        return _Evaluator(self._bound,max_steps=self._max_steps).run()


def run(bound, validated_snapshot=None, *, max_steps: int=1_000_000) -> dict:
    return Reference(bound,validated_snapshot,max_steps=max_steps).run()
