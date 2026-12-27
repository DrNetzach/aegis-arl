"""G2-21: independently validate complete ARL 0.6-r3 ARLB bytes.

No source compilation, VM, snapshot, authorization or signing. Verification is
proof of this byte sequence's static machine shape, not proof of source fidelity
or a production trust decision.
"""
from __future__ import annotations
from dataclasses import dataclass
from collections.abc import Mapping
from functools import cmp_to_key
from threading import Lock
from time import monotonic
from weakref import WeakSet
from .. import data
from ..errors import ArlError
from .verify_tables import TableSet,bad
from .verify_stack import Instruction,decode,structure,analyze_types,ibad,MATH,TEXT,COLLECTIONS

class _Guard:
    """Conservative operation/read limit and monotonic deadline, not hard RSS.

    Caller can provide the G2 host supervisor. A process memory ceiling and
    wall-clock enforcement across blocking host calls remain host responsibilities.
    """
    __slots__=("remaining","deadline","supervisor")
    def __init__(self,supervisor):
        self.remaining=64_000_000
        self.deadline=monotonic()+30
        self.supervisor=supervisor
    def tick(self,count=1):
        self.remaining-=count
        if self.remaining<0 or monotonic()>=self.deadline:
            bad("I_HOST","arlb")
        if self.supervisor is not None:
            # A compatible external supervisor is responsible for checking host
            # limits and cancellation; it may throw an ArlError to stop.
            self.supervisor.step(count,path="arlb",phase="verify")

def _links(t,ins):
    """B4.4 subpass1: RULE references/roles, orphan FUNC, code link."""
    used=set();expected_conditions=[]
    p=t.project;mods=p["modules"]
    if len(t.r)!=len(p["rules"]):t.error("arlb/rule","B_LINK")
    def condition(idx,rid,label,kind,path):
        f=t.f[idx]
        if (idx in used or f["kind"]!=kind or f["name"]!=rid+"."+label or
                f["module"]!=t.entry):t.error(path,"B_LINK")
        used.add(idx);expected_conditions.append(idx)
    for i,r in enumerate(t.r):
        t.guard.tick(1);root=f"arlb/rule/{i}"
        if r["id"]!=p["rules"][i]["id"]:t.error(root+"/id","B_LINK")
        if r["guard"]is not None:condition(r["guard"],r["id"],"applies","guard",root+"/guard")
        for j,b in enumerate(r["branches"]):
            condition(b["test"],r["id"],b["label"],"test",root+f"/branches/{j}/test")
    for i,f in enumerate(t.f):
        t.guard.tick(1)
        if f["kind"]!="fn" and i not in used:t.error(f"arlb/func/{i}/kind","B_LINK")
    imports=[{im["path"] for im in m["imports"]} for m in mods]
    names=[{im["alias"] for im in m["imports"]} for m in mods]
    for i,r in enumerate(t.r):
        if r["id"] in names[t.entry]:t.error(f"arlb/rule/{i}/id","B_LINK")
        names[t.entry].add(r["id"])
    for i,f in enumerate(t.f):
        if f["kind"]=="fn":
            k=f["module"];n=f["name"]
            if n in names[k]:t.error(f"arlb/func/{i}/name","B_LINK")
            names[k].add(n)
    graph=[]
    reads=[]
    for fi,(f,body) in enumerate(zip(t.f,ins)):
        edges=[];refs=set();mid=f["module"];imp=imports[mid]
        for x in body:
            t.guard.tick(1);o=x.op;a=x.args
            if o in (6,7):
                if f["kind"]=="fn" or (o==7 and "rule.meta" not in imp):ibad("B_LINK",fi,x.pc)
                refs.add(a[0])
            if o==0x31:
                bid=a[0]
                lib="std.math" if bid in MATH else "std.text" if bid in TEXT else "std.collections"
                if lib not in imp:ibad("B_LINK",fi,x.pc)
            if o==0x32:
                target=a[0];g=t.f[target];other=g["module"]
                if g["kind"]!="fn" or (other!=mid and (not g["export"] or mods[other]["path"] not in imp)):
                    ibad("B_LINK",fi,x.pc)
                edges.append((x.pc,target))
        graph.append(edges);reads.append(refs)
    return graph,reads,expected_conditions

def _dag(t,graph):
    """B4.4 subpass2: nonrecursive, ordered DFS; first back edge is diagnostic."""
    color=[0]*len(graph);depths=[0]*len(graph)
    for root in range(len(graph)):
        if color[root]:continue
        color[root]=1;stack=[(root,0)]
        while stack:
            t.guard.tick(1)
            i,n=stack[-1]
            if n==len(graph[i]):
                t.guard.tick(1+len(graph[i]))
                depths[i]=1+max((depths[target] for _,target in graph[i]),default=0)
                color[i]=2;stack.pop();continue
            pc,target=graph[i][n];stack[-1]=(i,n+1)
            if color[target]==1:ibad("B_CYCLE",i,pc)
            if not color[target]:
                color[target]=1;stack.append((target,0))
    return depths

def _refs(t,reads):
    allfields=set()
    for i,r in enumerate(t.r):
        t.guard.tick(1);refs=set()
        if r["guard"]is not None:refs.update(reads[r["guard"]])
        for b in r["branches"]:
            t.guard.tick(1);refs.update(reads[b["test"]])
        if sorted(refs)!=r["fields"]:t.error(f"arlb/rule/{i}/fields","B_REFS")
        allfields.update(refs)
    if allfields!=set(range(len(t.project["fields"]))):t.error("arlb/meta/project/fields","B_REFS")

def _limits(t,graph,depths,depth_limits):
    ordinary=0
    for i,f in enumerate(t.f):
        t.guard.tick(1)
        if f["kind"]=="fn":
            ordinary+=1
            if ordinary>1024:t.error("arlb/func","B_LIMIT")
    for i,f in enumerate(t.f):
        if f["params"]>16:t.error(f"arlb/func/{i}/params","B_LIMIT")
        if len(f["locals"])>256:t.error(f"arlb/func/{i}/locals","B_LIMIT")
    for fi,edges in enumerate(graph):
        if depths[fi]>32:
            # First edge by PC which establishes a path exceeding 32 frames.
            for pc,target in edges:
                if depths[target]>=32:ibad("B_LIMIT",fi,pc)
            t.error(f"arlb/func/{fi}","B_LIMIT")
    if depth_limits:
        fi,pc=depth_limits[0];ibad("B_LIMIT",fi,pc)

def _canonical_tables(t,ins,types,condition_ids):
    # First-use numbering of scalar constants, by actual function order and PC.
    # Compute canonical key bytes once per table entry regardless of number of
    # references. B4.4 now knows complete stack/link correctness.
    keys=[]
    for c in t.c:
        value=data.canonical(c["value"]);t.guard.tick(len(value)+1)
        keys.append((c["type"],value))
    # Assign equal keys the same integer group via guarded ordered comparisons,
    # rather than relying on adversarial-value hash collisions for this pool.
    def cmp(i,j):
        a,b=keys[i],keys[j]
        t.guard.tick(1+2*min(len(a[1]),len(b[1])))
        return (a>b)-(a<b)
    groups=[0]*len(keys);group_count=0;prior=None
    for i in sorted(range(len(keys)),key=cmp_to_key(cmp)):
        if prior is None or cmp(prior,i)!=0:group_count+=1
        groups[i]=group_count-1;prior=i
    first=[];seen=[False]*group_count
    for body in ins:
        for x in body:
            t.guard.tick(1)
            if x.op!=1:continue
            slot=x.args[0];group=groups[slot]
            if not seen[group]:seen[group]=True;first.append(slot)
    for n,slot in enumerate(first):
        if cmp(n,slot)!=0:t.error("arlb/const/"+str(n))
    if len(first)!=len(keys):t.error("arlb/const/"+str(len(first)))
    # ABI type names are short and bounded; charge string comparisons too.
    def compare_type(a,b):
        t.guard.tick(1+2*min(len(a),len(b)))
        return (a>b)-(a<b)
    expected=sorted(types,key=cmp_to_key(compare_type))
    if t.types!=expected:
        n=next((i for i,(a,b) in enumerate(zip(t.types,expected)) if a!=b),min(len(t.types),len(expected)))
        t.error("arlb/meta/types/"+str(n) if n<len(t.types) else "arlb/meta/types")
    def compare_func(i,j):
        a,b=t.f[i],t.f[j]
        t.guard.tick(1+2*min(len(a["name"]),len(b["name"])))
        x=(a["module"],a["name"]); y=(b["module"],b["name"])
        return (x>y)-(x<y)
    ordinary=sorted((i for i,f in enumerate(t.f) if f["kind"]=="fn"),key=cmp_to_key(compare_func))
    order=ordinary+condition_ids
    if order!=list(range(len(t.f))):
        n=next(i for i,v in enumerate(order) if i!=v)
        t.error(f"arlb/func/{n}/name")

@dataclass(frozen=True,slots=True,weakref_slot=True,eq=False)
class VerifiedProgram:
    """Immutable successful verifier receipt. Constructor alone is not authority."""
    raw:bytes
    artifact:str
    project:Mapping
    project_id:str
    types:tuple[str,...]
    constants:tuple[Mapping,...]
    funcs:tuple[Mapping,...]
    rules:tuple[Mapping,...]
    instructions:tuple[tuple[Instruction,...],...]
    section_lengths:tuple[int,...]
    @property
    def artifact_digest(self):return self.artifact
    @property
    def byte_size(self):return len(self.raw)
    @property
    def functions(self):return self.funcs

_verified=WeakSet()
_lock=Lock()
def is_verified(program)->bool:
    # Normal API misuse (new dataclass, clone or raw object) cannot be confused
    # with a verified result. This is not an arbitrary hostile Python sandbox.
    if type(program)is not VerifiedProgram:return False
    with _lock:return program in _verified

def verify(raw:bytes,*,supervisor=None)->VerifiedProgram:
    """Verify in fixed B4 phase order; no rules or host hooks execute."""
    try:
        guard=_Guard(supervisor)
        t=TableSet(raw,guard)
        ins=decode(t)
        structure(t,ins)
        used,depth_limits=analyze_types(t,ins)
        graph,reads,condition_ids=_links(t,ins)
        depths=_dag(t,graph)
        _refs(t,reads)
        _limits(t,graph,depths,depth_limits)
        _canonical_tables(t,ins,used,condition_ids)
        guard.tick(len(raw))
        v=VerifiedProgram(raw,data.digest(raw),data._freeze(t.project),data.digest(data.canonical(t.project)),
              tuple(t.types),data._freeze(t.c),data._freeze(t.f),data._freeze(t.r),ins,t.sizes)
        with _lock:_verified.add(v)
        return v
    except (MemoryError,RecursionError):
        bad("I_HOST","arlb")

