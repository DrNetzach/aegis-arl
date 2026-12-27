"""ARL 0.6-r3 source binder, exact type constraints and closed-expression check.

Only consumes a validated project and in-memory parser AST. No device or file access.
"""
from collections import defaultdict, deque
import re

from .errors import ArlError
from . import frontend_guard as _wg

INT = frozenset(('i32', 'i64', 'u32', 'u64'))
FIX = frozenset('fixed<%d>' % i for i in _wg.items(range(10)))
NUM = INT | FIX
SCALAR = NUM | {'bool', 'verdict', 'string', 'bytes'}
CONTAINER = frozenset(('list', 'set', 'map'))
ALL = SCALAR | CONTAINER
STYLE = {'snake_case': re.compile(r'[a-z][a-z0-9]*(?:_[a-z0-9]+)*\Z', re.ASCII),
         'lower_camel_case': re.compile(r'[a-z][a-zA-Z0-9]*\Z', re.ASCII)}
LIB = {
    'std.math': set('to_i32 to_i64 to_u32 to_u64 parse_int fixed_of coefficient rescale mul div compare'.split()),
    'std.text': {'length', 'encode', 'decode', 'concat'},
    'std.collections': {'at', 'get', 'contains'},
    'rule.meta': {'missing'},
}
ROUND = {'exact','zero','floor','ceil','half_even'}
BLANK = set(chr(i) for i in _wg.items([0x20,0xa0,0x1680,*range(0x2000,0x200b),0x202f,0x205f,0x3000]))


def _iter_expr(n):
    """Children in evaluation/source order; map keys precede their values."""
    _wg.tick()
    k = n['kind']
    if k == 'unary': yield n['operand']
    elif k == 'binary':
        yield n['left']; yield n['right']
    elif k == 'group': yield n['value']
    elif k == 'call': yield from n['args']
    elif k == 'collection':
        for item in n['items']:
            _wg.tick()
            if n['name']=='map':
                yield item['key']; yield item['value']
            else: yield item


def _walk(n):
    _wg.tick()
    todo=[n]
    while todo:
        _wg.tick()
        a=todo.pop()
        yield a
        todo.extend(reversed(list(_iter_expr(a))))


def _clone_tree(root):
    # AST consists of plain dict/list/scalars. Shared declaration objects
    # are preserved; malformed depth cannot escape as RecursionError.
    _wg.tick()
    out={}; memo={id(root):out}; todo=[(root,out)]
    while todo:
        _wg.tick()
        old,new=todo.pop()
        entries=old.items() if isinstance(old,dict) else enumerate(old)
        for key,value in entries:
            _wg.tick()
            if isinstance(value,(list,dict)):
                dest=memo.get(id(value))
                if dest is None:
                    dest={} if isinstance(value,dict) else []
                    memo[id(value)]=dest; todo.append((value,dest))
            else: dest=value
            if isinstance(new,dict): new[key]=dest
            else: new.append(dest)
    return out


def _stmts(seq):
    _wg.tick()
    todo=list(reversed(seq))
    while todo:
        _wg.tick()
        s=todo.pop()
        yield s
        if s['kind']=='loop': todo.extend(reversed(s['body']))


def _roots(decl):
    _wg.tick()
    if decl['kind']=='rule':
        if decl['applies'] is not None: yield decl['applies']
        for b in decl['branches']: 
            _wg.tick()
            yield b['test']
    else:
        for s in _stmts(decl['body']):
            _wg.tick()
            yield s if s['kind']=='call' else s['source'] if s['kind']=='loop' else s['value']
        yield decl['return_stmt']['value']


def _decls(mod):
    _wg.tick()
    return mod['declarations'] if 'declarations' in mod else _wg.ordered(mod['functions']+mod['rules'],key=lambda n:n['byte'])


class _C:
    def __init__(self,p,modules):
        _wg.tick()
        self.p=p; self.mods=_clone_tree(modules); self.idx={p:i for i,p in _wg.items(enumerate(_wg.ordered(self.mods)))}
        self.locks={m['path']:m for m in _wg.items(p['modules'])}; self.fn={}; self.rules={}
        self.ambiguous_fn=set()
        self.alias={}; self.top={}; self.fields={f['key']:f['type'] for f in _wg.items(p['fields'])}
        self.entry=p['entry']; self.ref_union=set(); self.fixed=set(FIX)
        self.file=None; self.scopes=[]; self.visible={}

    def err(self,code,node=None,phase='static',offset=None):
        _wg.tick()
        site='source/%d'%self.idx[self.file] if self.file in self.idx else 'project'
        raise ArlError(code,phase,site,offset if offset is not None else (node.get('byte') if node else None))

    def style(self,name,node,offset=None):
        _wg.tick(); _wg.touched(name)
        if not STYLE[self.locks[self.file]['style']].fullmatch(name):
            self.err('S_STYLE',node,offset=offset)

    def index(self):
        _wg.tick()
        if set(self.mods)!=set(self.locks) or self.entry not in self.mods: self.err('M_LOCK',phase='link')
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p; m=self.mods[p]; lock=self.locks[p]
            if m.get('style',lock['style'])!=lock['style']: self.err('M_LOCK',m,'link')
            als=self.alias[p]={}; top=self.top[p]={}
            for imp in m['imports']:
                _wg.tick()
                q,a=imp['path'],imp['alias']
                if q not in LIB and q not in self.mods: self.err('M_LOCK',imp,'link')
                if q in self.mods and self.locks[q]['style']!=lock['style'] and not imp['explicit_alias']:
                    self.err('M_LOCK',imp,'link')
                als[a]=q; top.setdefault(a,imp)
            got=_wg.ordered([(i['alias'],i['path']) for i in _wg.items(m['imports'])])
            want=[(i['alias'],i['path']) for i in _wg.items(lock['imports'])]
            if got!=want: self.err('M_LOCK',m,'link')
            for d in _decls(m):
                _wg.tick()
                n=d['name']; top.setdefault(n,d)
                if d['kind']=='rule':
                    if p!=self.entry: self.err('M_LOCK',d,'link')
                    self.rules.setdefault(n,d)
                else:
                    k=(p,n)
                    if k in self.fn:self.ambiguous_fn.add(k)
                    self.fn.setdefault(k,d)
        self.file=self.entry
        if set(self.rules)!={r['id'] for r in _wg.items(self.p['rules'])}: self.err('M_LOCK',phase='link')
        self.graph_checks()

    def target(self,p,n):
        _wg.tick()
        if n.get('member') is None:
            k=(p,n['name']); return k if k in self.fn else None
        q=self.alias[p].get(n['name']); k=(q,n['member'])
        if q in LIB and n['member'] in LIB[q]: return k
        # A known ambiguous function name is not a resolved export. Return
        # its qualified key only so link can exclude it and static binding
        # can defer the diagnostic to the duplicate declaration.
        if k in self.ambiguous_fn: return k
        if k in self.fn and self.fn[k]['export']: return k
        return None

    def graph_checks(self):
        # Iterative DAG processing; a long chain cannot consume the Python stack.
        _wg.tick()
        deps={p:{v for v in _wg.items(als.values()) if v in self.mods} for p,als in _wg.items(self.alias.items())}
        def order(graph,where):
            _wg.tick()
            rev=defaultdict(list); remain={k:len(v) for k,v in _wg.items(graph.items())}
            for k,ds in graph.items():
                _wg.tick()
                for d in ds: 
                    _wg.tick()
                    rev[d].append(k)
            q=deque(k for k in _wg.items(graph) if not remain[k]); result=[]
            while q:
                _wg.tick()
                k=q.popleft(); result.append(k)
                for v in rev[k]:
                    _wg.tick()
                    remain[v]-=1
                    if not remain[v]: q.append(v)
            if len(result)!=len(graph):
                k=next(k for k in _wg.items(graph) if remain[k]); self.file,node=where(k)
                self.err('M_CYCLE',node,'link')
            return result
        order(deps,lambda k:(k,self.mods[k]))
        seen=set(); todo=[self.entry]
        while todo:
            _wg.tick()
            p=todo.pop()
            if p not in seen: seen.add(p); todo.extend(deps[p])
        if seen!=set(self.mods): self.file=self.entry; self.err('M_LOCK',phase='link')
        def calls(p,d):
            _wg.tick()
            return {k for expr in _wg.items(_roots(d)) for n in _wg.items(_walk(expr)) if n['kind']=='call'
                    for k in _wg.items([self.target(p,n)]) if k in self.fn and k not in self.ambiguous_fn}
        # No arbitrary duplicate declaration wins in the link-time graph.
        # Keep the name table for the existing, mandatory static bind pass;
        # only unambiguous function nodes and targets participate in cycles.
        g={k:calls(k[0],f) for k,f in _wg.items(self.fn.items()) if k not in self.ambiguous_fn}
        topo=order(g,lambda k:(k[0],self.fn[k]))
        heights={}
        for k in topo:
            _wg.tick()
            heights[k]=1+max((heights[j] for j in _wg.items(g[k])),default=0)
        self.heights=heights
        self.rule_heights={n:1+max((heights[j] for j in _wg.items(calls(self.entry,d))),default=0) for n,d in _wg.items(self.rules.items())}

    def checkname(self,n,name,offset):
        _wg.tick()
        self.style(name,n,offset)
        if name in self.scopes[-1]: self.err('S_NAME',n,offset=offset)
        if name in self.visible or name in self.top[self.file]:
            self.err('S_SCOPE',n,offset=offset)

    def addname(self,n,name,mode):
        _wg.tick()
        slot=self.nextslot; self.nextslot+=1
        n['slot']=slot; self.scopes[-1][name]=(slot,mode); self.visible[name]=(slot,mode)

    def lookup(self,n):
        _wg.tick()
        name=n['name']; self.style(name,n,n.get('name_byte'))
        if name in self.visible: return self.visible[name]
        self.err('S_NAME',n)

    def bind_expr(self,root,in_fn,refs):
        _wg.tick()
        for n in _walk(root):
            _wg.tick()
            k=n['kind']
            if k=='name': n['slot']=self.lookup(n)[0]
            elif k=='field':
                if in_fn: self.err('S_SCOPE',n)
                if n['name'] not in self.fields: self.err('M_FIELD',n)
                refs.add(n['name'])
            elif k=='call':
                self.style(n['name'],n,n.get('name_byte')); t=self.target(self.file,n)
                if t is None: self.err('S_NAME',n,offset=n.get('member_byte') or n.get('name_byte'))
                # Do not pick a duplicate declaration or attach any call
                # binding. _walk still visits its arguments independently;
                # the mandatory bind pass rejects the duplicate declaration.
                if t in self.ambiguous_fn: continue
                n['builtin' if t[0] in LIB else 'target']=t
                if t==('rule.meta','missing') and in_fn: self.err('S_SCOPE',n)

    def bind_body(self,seq):
        _wg.tick()
        todo=[iter(seq)]
        while todo:
            _wg.tick()
            try: n=next(todo[-1])
            except StopIteration:
                todo.pop()
                if todo:
                    for name in self.scopes.pop(): 
                        _wg.tick()
                        del self.visible[name]
                continue
            k=n['kind']; bind=lambda e:self.bind_expr(e,True,set())
            if k in ('let','var'):
                self.checkname(n,n['name'],n['name_byte'])
                bind(n['value']); self.addname(n,n['name'],k)
            elif k=='assign':
                slot,mode=self.lookup(n)
                if mode!='var': self.err('S_SCOPE',n)
                n['slot']=slot; bind(n['value'])
            elif k=='call': bind(n)
            elif k=='loop':
                self.scopes.append({})
                self.checkname(n,n['name'],n['name_byte'])
                bind(n['source']); self.addname(n,n['name'],'iter')
                todo.append(iter(n['body']))

    def bind(self):
        _wg.tick()
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p; m=self.mods[p]; seen=set()
            for imp in m['imports']:
                _wg.tick()
                a=imp['alias']; self.style(a,imp,imp.get('alias_byte'))
                if a in seen: self.err('S_NAME',imp,offset=imp.get('alias_byte'))
                seen.add(a)
            for d in _decls(m):
                _wg.tick()
                name=d['name']; self.style(name,d,d.get('name_byte'))
                if name in seen: self.err('S_NAME',d,offset=d['name_byte'])
                seen.add(name)
                if d['kind']!='rule':
                    self.scopes=[{}]; self.visible={}; self.nextslot=0
                    for par in d['params']:
                        _wg.tick()
                        self.checkname(par,par['name'],par['name_byte']); self.addname(par,par['name'],'param')
                    self.bind_body(d['body']); self.bind_expr(d['return_stmt']['value'],True,set())
                    d['slots']=self.nextslot
                else:
                    self.scopes=[{}]; self.visible={}; refs=set(); labels=set()
                    if d['applies'] is not None: self.bind_expr(d['applies'],False,refs)
                    for b in d['branches']:
                        _wg.tick()
                        self.style(b['label'],b,b.get('label_byte'))
                        if b['label'] in labels: self.err('S_NAME',b,offset=b['label_byte'])
                        labels.add(b['label']); self.bind_expr(b['test'],False,refs)
                    ev=set()
                    for f in d['evidence']:
                        _wg.tick()
                        if f['name'] in ev or f['name'] not in refs: self.err('M_FIELD',f)
                        ev.add(f['name'])
                    if ev!=refs: self.err('M_FIELD',d)
                    self.ref_union.update(refs); d['refs']=_wg.ordered(f['name'] for f in d['evidence'])
        if set(self.fields)!=self.ref_union:
            raise ArlError('M_FIELD','static','project/fields')

    def reason(self,out):
        _wg.tick()
        s=out['reason']; _wg.touched(s)
        if not 1<=len(s)<=256 or all(c in BLANK for c in _wg.items(s)): self.err('S_RANGE',out,offset=out.get('reason_byte'))


    def spelling(self,n,verify=False):
        _wg.tick()
        h=n['name']
        if h=='int': return 'i64'
        if h=='fixed':
            if verify and not 0<=n['scale']<=9: self.err('S_RANGE',n,offset=n.get('scale_byte'))
            return 'fixed<%d>'%n['scale']
        if h in CONTAINER: return h+'<'+','.join(self.spelling(a,verify) for a in _wg.items(n['args']))+'>'
        return h

    def typed(self):
        _wg.tick()
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p
            for d in _decls(self.mods[p]):
                _wg.tick()
                self.slot_types={}
                if d['kind']=='rule':
                    for x in _roots(d): 
                        _wg.tick()
                        self.solve(x,'bool')
                else:
                    for par in d['params']:
                        _wg.tick()
                        typ=self.spelling(par['type']); par['inferred']=typ; self.slot_types[par['slot']]=typ
                    out=self.spelling(d['result'])
                    self.type_body(d['body'])
                    self.solve(d['return_stmt']['value'],out)
                    d['inferred']=out

    def type_body(self,seq):
        _wg.tick()
        for n in seq:
            _wg.tick()
            k=n['kind']
            if k in ('let','var'):
                t=self.spelling(n['type']) if n.get('type') is not None else None
                n['inferred']=self.slot_types[n['slot']]=self.solve(n['value'],t)
            elif k=='assign':
                n['inferred']=self.solve(n['value'],self.slot_types[n['slot']])
            elif k=='call': self.solve(n)
            else:
                h=self.solve(n['source'],need_container=True)
                typ=h[h.index('<')+1:-1].split(',')[0]
                n['inferred']=self.slot_types[n['slot']]=typ
                self.type_body(n['body'])

    def solve(self,n,expected=None,need_container=False):
        _wg.tick()
        ctx=_Infer(self)
        v=ctx.build(n)
        if expected is not None: ctx.eq(v,ctx.concrete(expected),n)
        if need_container: ctx.eq(v,_Var(CONTAINER),n)
        # Resolve only after the whole expression has constraints. A declaration
        # then commits a concrete type; later statements cannot back-propagate.
        for e,t in ctx.nodes: 
            _wg.tick()
            e['inferred']=ctx.resolve(t,e)
        return n['inferred']

    def validate_literal(self,n,negative=False,span=None):
        _wg.tick()
        k=n['kind']
        if n.get('signed_literal'):
            self.validate_literal(n['operand'],True,n); return
        if k=='call' and n.get('call_t') is not None and n['call_t']>9:
            # Runtime arguments occur first in source order.
            for c in n['args'][:n['runtime_arity']]: 
                _wg.tick()
                self.validate_literal(c)
            self.err('S_RANGE',n['args'][n['runtime_arity']])
        for c in _iter_expr(n): 
            _wg.tick()
            self.validate_literal(c)
        if k!='literal': return
        kind,x,t=n['literal'],n['value'],n['inferred']; _wg.touched(x)
        if kind in ('decimal','nat'):
            if kind=='decimal' and len(x.split('.')[1])>9: self.err('S_RANGE',span or n)
            v=int(x.replace('.',''))
            if negative:
                if v==0 or t.startswith('u'): self.err('S_RANGE',span or n)
                v=-v
            bits=32 if t in ('u32','i32') else 64
            lo,hi=(0,(1<<bits)-1) if t.startswith('u') else (-(1<<(bits-1)),(1<<(bits-1))-1)
            if not lo<=v<=hi: self.err('S_RANGE',span or n)
        elif kind=='string' and (len(x)>4096 or len(x.encode('utf-8'))>8192): self.err('S_RANGE',n)
        elif kind=='bytes' and len(x)>16384: self.err('S_RANGE',n)

    def closed(self,n):
        _wg.tick()
        from . import values as V
        k=n['kind']; t=n['inferred']
        try:
            if n.get('signed_literal'):
                lit=n['operand']; return V.literal(dict(lit,value='-'+lit['value']),t)
            if k=='literal': return V.literal(n,t)
            # Always visit closed children, even under a nonclosed parent or an
            # untaken K3 branch. Do not infer values through bindings/functions.
            a=[self.closed(c) for c in _wg.items(_iter_expr(n))]
            if k in ('name','field') or any(x is None for x in _wg.items(a)): return None
            if k=='group': return a[0]
            if k=='unary': return V.unary(n['op'],a[0])
            if k=='binary': return V.binary(n['op'],*a)
            if k=='collection':
                return V.make(t,list(zip(a[::2],a[1::2])) if n['name']=='map' else a)
            if k=='call' and 'builtin' in n and n['builtin'][0]!='rule.meta':
                return V.builtin(n['builtin'],a[:n['runtime_arity']],t=n.get('call_t'),m=n.get('call_m'))
            return None
        except ArlError as e:
            if e.phase=='static' or e.code in ('I_HOST','I_TIME'): raise
            self.err(e.code,n)

    def shape(self):
        _wg.tick()
        self.file=self.entry
        if not 1<=len(self.rules)<=128 or len(self.fn)>1024 or len(self.mods)>64: self.err('S_LIMIT')
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p
            for d in _decls(self.mods[p]):
                _wg.tick()
                if d['kind']=='rule':
                    if self.rule_heights[d['name']]>32 or not 1<=len(d['branches'])<=32: self.err('S_LIMIT',d)
                    d['max_stack']=max(self.peaks(e) or 1 for e in _wg.items(_roots(d)))
                else:
                    if len(d['params'])>16 or self.heights[p,d['name']]>32: self.err('S_LIMIT',d)
                    peak=1
                    stack=[(iter(d['body']),0)]
                    while stack:
                        _wg.tick()
                        it,depth=stack[-1]
                        try: n=next(it)
                        except StopIteration: stack.pop(); continue
                        if n['kind'] in ('let','var','loop') and n['slot']>=256:
                            self.err('S_LIMIT',n,offset=n.get('name_byte'))
                        if n['kind']=='loop':
                            if depth>=8: self.err('S_LIMIT',n)
                            e=n['source']; stack.append((iter(n['body']),depth+1))
                        else: e=n if n['kind']=='call' else n['value']
                        peak=max(peak,self.peaks(e) or 1)
                        if n['kind']=='loop' and not 1<=n['limit']<=4096:
                            self.err('S_LIMIT',n,offset=n['limit_byte'])
                    d['max_stack']=max(peak,self.peaks(d['return_stmt']['value']) or 1)

    def peaks(self,n):
        # Iterative postorder check computes actual AST depth, even if arity
        # is invalid. Where a call cannot be encoded do not guess its peak.
        _wg.tick()
        todo=[(n,False)]; result={}
        while todo:
            _wg.tick()
            a,done=todo.pop(); children=list(_iter_expr(a)); k=a['kind']
            if not done:
                todo.append((a,True));todo.extend((c,False) for c in _wg.items(reversed(children)));continue
            depths=[result[id(c)][0] for c in _wg.items(children)]
            dep=1+max(depths,default=0)
            if dep>64 or k=='collection' and len(a['items'])>4096: self.err('S_LIMIT',a)
            complete=True
            if k=='call':
                if 'builtin' in a:
                    member=a['builtin'][1]; arity=_arity(member)
                    if len(children)!=arity: complete=False
                    elif member=='missing':
                        if children[0]['kind']!='field': complete=False
                        children=[]
                    else: children=children[:_runtime(member,arity)]
                elif len(children)!=len(self.fn[a['target']]['params']): complete=False
            # Retain the proven prefix even when a nested suffix has no
            # encodable shape. Only a complete child leaves a result slot.
            peak=1 if complete and not children else 0
            for i,c in enumerate(children):
                _wg.tick()
                if not complete: continue
                _,cp,complete=result[id(c)]
                peak=max(peak,i+cp)
                if peak>256: self.err('S_LIMIT',a)
            result[id(a)]=(dep,peak,complete)
        _,peak,complete=result[id(n)]
        return peak if complete else None

    def annotations(self,d):
        _wg.tick()
        if d['kind']!='rule':
            for p in d['params']: 
                _wg.tick()
                yield p['type']
            yield d['result']
            for s in _stmts(d['body']):
                _wg.tick()
                if s['kind'] in ('let','var') and s['type'] is not None: yield s['type']

    def collect_scales(self):
        # Fixed types with out-of-ABI scales exist only in static equations;
        # range is a later pass. Keep bound by the finite AST.
        _wg.tick()
        def typ(n):
            _wg.tick()
            if n['name']=='fixed': self.fixed.add('fixed<%d>'%n['scale'])
            for c in n['args']: 
                _wg.tick()
                typ(c)
        for m in self.mods.values():
            _wg.tick()
            for d in _decls(m):
                _wg.tick()
                for t in self.annotations(d): 
                    _wg.tick()
                    typ(t)
                for root in _roots(d):
                    _wg.tick()
                    for x in _walk(root):
                        _wg.tick()
                        if x['kind']=='literal' and x['literal']=='decimal':
                            self.fixed.add('fixed<%d>'%len(x['value'].split('.')[1]))
                        elif x['kind']=='call' and x.get('builtin',('',None))[1] in ('fixed_of','rescale','mul','div'):
                            j=_runtime(x['builtin'][1],_arity(x['builtin'][1]))
                            if len(x['args'])>j:
                                t=x['args'][j]
                                if t['kind']=='literal' and t['literal']=='nat': self.fixed.add('fixed<%d>'%int(t['value']))

        self.fixed=frozenset(self.fixed); self.numeric=INT|self.fixed; self.scalar=self.numeric|{'bool','verdict','string','bytes'}

    def domain(self):
        _wg.tick()
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p
            for d in _decls(self.mods[p]):
                # Type annotations and expression roots interleave by source.
                _wg.tick()
                entries=[(t['byte'],True,t) for t in _wg.items(self.annotations(d))]
                entries += [(e['byte'],False,e) for e in _wg.items(_roots(d))]
                if d['kind']=='rule':
                    entries.extend((o['byte'],None,o) for o in
                                   _wg.items([b['outcome'] for b in _wg.items(d['branches'])]+[d['otherwise'],d['uncertain']]))
                for _,typ,n in _wg.ordered(entries,key=lambda x:x[0]):
                    _wg.tick()
                    if typ is None: self.reason(n)
                    elif typ: self.spelling(n,True)
                    else: self.validate_literal(n)

    def encoding_limits(self):
        """Count the unique prescribed B1 lowering, without emitting instructions.

        Uses exact B2 JSON record sizes and CODE width totals, including decimal
        indices and table offsets. No compiler, bytecode or verifier is exposed.
        """
        _wg.tick()
        from . import values as V
        from .data import canonical as J
        # N2 requires all individual function capacity faults in source order,
        # before the canonical-order aggregate calculation. Reuse the same
        # measurement routine with collection of record data disabled.
        types={}; constants=[]; const_keys=set()
        funcs=[]; rules=[]; total_bytes=total_inst=0
        def agg():
            _wg.tick()
            raise ArlError('S_LIMIT','static','project')
        collect=False
        def typ(t):
            _wg.tick()
            if not collect: return
            parts=V.type_parts(t)
            types[t]=None
            if parts[0] in CONTAINER:
                for c in parts[1:]: 
                    _wg.tick()
                    types[c]=None
            if len(types)>1024: agg()
        def constant(n):
            _wg.tick()
            if not collect: return
            v=(V.literal(dict(n['operand'],value='-'+n['operand']['value']),n['inferred'])
               if n.get('signed_literal') else V.literal(n,n['inferred']))
            val=V.encode_value(v); typ(v.type)
            key=(v.type,J(val))
            if key not in const_keys:
                const_keys.add(key); constants.append({'type':v.type,'value':val})
                if len(constants)>65535: agg()
        def expr(n):
            _wg.tick()
            typ(n['inferred']); k=n['kind']
            if k=='literal' or n.get('signed_literal'):
                constant(n); return 3,1
            if k in ('name','field'): return 3,1
            if k=='call' and n.get('builtin')==('rule.meta','missing'):
                typ(n['args'][0]['inferred']); return 3,1
            children=list(_iter_expr(n))
            if k=='call' and 'builtin' in n: children=children[:n['runtime_arity']]
            w,i=0,0
            for c in children:
                _wg.tick()
                cw,ci=expr(c); w+=cw; i+=ci
            if k=='group': return w,i
            if k=='unary': return w+1,i+1
            if k=='binary':
                return (w+6,i+2) if n['op'] in ('and','or') else (w+1,i+1)
            if k=='collection': return w+5,i+1
            if k=='call': return w+(4 if 'builtin' in n else 3),i+1
            raise ValueError('unexpected checked expression kind')
        def body(seq,slots):
            _wg.tick()
            w=i=0
            for st in seq:
                _wg.tick()
                k=st['kind']
                if k=='loop':
                    typ(st['inferred']); slots.append({'type':st['inferred'],'mode':'iter'})
                    sw,si=expr(st['source']); w+=sw+15; i+=si+2
                    sw,si=body(st['body'],slots); w+=sw; i+=si
                elif k=='call':
                    sw,si=expr(st); w+=sw+1; i+=si+1
                else:
                    if k in ('let','var'):
                        typ(st['inferred']); slots.append({'type':st['inferred'],'mode':k})
                    sw,si=expr(st['value']); w+=sw+3; i+=si+1
            return w,i
        def add(module,name,kind,export,params,slots,result,peak,w,i,site):
            _wg.tick()
            nonlocal total_bytes,total_inst
            # RET counts regardless of the final expression.
            w+=1; i+=1
            if w>65535: self.err('S_LIMIT',site)
            ix=len(funcs); typ(result)
            funcs.append({'module':self.idx[module],'name':name,'kind':kind,
                          'export':export,'params':params,'locals':slots,'result':result,
                          'maxStack':peak,'offset':total_bytes,'size':w})
            total_bytes+=w; total_inst+=i
            if len(funcs)>5248 or total_inst>262144 or total_bytes+32>8*1024*1024: agg()
            return ix
        for module in _wg.ordered(self.mods):
            _wg.tick()
            self.file=module
            for d in _decls(self.mods[module]):
                _wg.tick()
                if d['kind']=='function':
                    w,_=body(d['body'],[])
                    rw,_=expr(d['return_stmt']['value'])
                    if w+rw+1>65535: self.err('S_LIMIT',d)
                else:
                    for e in _roots(d):
                        _wg.tick()
                        w,_=expr(e)
                        if w+1>65535:
                            site=next((b for b in _wg.items(d['branches']) if b['test'] is e),e)
                            self.err('S_LIMIT',site,offset=d.get('applies_byte') if d['applies'] is e else None)
        collect=True
        for f in self.fields.values(): 
            _wg.tick()
            typ(f)
        # Ordinary functions and RULE condition functions in mandated index order.
        for module,name in _wg.ordered(self.fn):
            _wg.tick()
            self.file=module; d=self.fn[module,name]
            slots=[{'type':p['inferred'],'mode':'param'} for p in _wg.items(d['params'])]
            for x in slots: 
                _wg.tick()
                typ(x['type'])
            w,i=body(d['body'],slots)
            rw,ri=expr(d['return_stmt']['value'])
            add(module,name,'fn',d['export'],len(d['params']),slots,d['inferred'],d['max_stack'],w+rw,i+ri,d)
        self.file=self.entry
        fields={name:i for i,name in _wg.items(enumerate(_wg.ordered(self.fields)))}
        def outcome(n): 
            _wg.tick()
            return {'verdict':n['verdict'],'reason':n['reason']}
        for name in _wg.ordered(self.rules):
            _wg.tick()
            d=self.rules[name]; guard=None; bs=[]
            if d['applies'] is not None:
                e=d['applies']; w,i=expr(e)
                guard=add(self.entry,name+'.applies','guard',False,0,[],'bool',self.peaks(e),w,i,dict(e,byte=d.get('applies_byte',e['byte'])))
            for b in _wg.ordered(d['branches'],key=lambda b:b['label']):
                _wg.tick()
                e=b['test'];w,i=expr(e)
                ix=add(self.entry,name+'.'+b['label'],'test',False,0,[],'bool',self.peaks(e),w,i,b)
                bs.append({'label':b['label'],'test':ix,'outcome':outcome(b['outcome'])})
            rules.append({'id':name,'guard':guard,'branches':bs,'otherwise':outcome(d['otherwise']),
                          'uncertain':outcome(d['uncertain']),'fields':[fields[x] for x in _wg.items(d['refs'])]})
        ts=_wg.ordered(types); indices={t:i for i,t in _wg.items(enumerate(ts))}
        for c in constants: 
            _wg.tick()
            c['type']=indices[c['type']]
        for f in funcs:
            _wg.tick()
            f['result']=indices[f['result']]
            for s in f['locals']: 
                _wg.tick()
                s['type']=indices[s['type']]
        sz=32+total_bytes+sum(len(J(x)) for x in
           _wg.items(({'project':self.p,'types':ts},constants,funcs,rules)))
        if sz>8*1024*1024: agg()
        self.encoding_summary={'bytes':sz,'code_bytes':total_bytes,'instructions':total_inst,
                               'types':len(types),'constants':len(constants),'functions':len(funcs)}

    def run(self):
        _wg.tick()
        with _wg.measuring(phase="link",path="project"):
            self.index()
        self.bind(); self.shape(); self.collect_scales(); self.typed(); self.domain()
        for p in _wg.ordered(self.mods):
            _wg.tick()
            self.file=p
            for d in _decls(self.mods[p]):
                _wg.tick()
                for e in _roots(d): 
                    _wg.tick()
                    self.closed(e)
        self.encoding_limits()
        return {'project':self.p,'modules':self.mods,'functions':self.fn,'rules':self.rules,'encoding':self.encoding_summary}


def _arity(m):
    _wg.tick()
    return {'fixed_of':2,'rescale':3,'mul':4,'div':4,'compare':2,'concat':2,'at':2,'get':2,'contains':2}.get(m,1)


def _runtime(m,arity):
    _wg.tick()
    return arity-({'fixed_of':1,'rescale':2,'mul':2,'div':2}.get(m,0))


class _Var:
    """Union-find type variable, with lazily allocated scalar element positions."""
    __slots__=('parent','domain','args','nat')
    def __init__(self,domain=ALL,nat=False):
        _wg.tick()
        self.parent=self
        _wg.tick(1 if isinstance(domain,str) else len(domain))
        self.domain=frozenset([domain]) if isinstance(domain,str) else frozenset(domain)
        self.args={}; self.nat=nat

    def root(self):
        _wg.tick()
        while self.parent is not self:
            _wg.tick()
            self.parent=self.parent.parent; self=self.parent
        return self

    def arg(self,i,scalar=SCALAR):
        _wg.tick()
        x=self.root()
        if i not in x.args: x.args[i]=_Var(scalar)
        return x.args[i]


class _Infer:
    def __init__(self,checker):
        _wg.tick()
        self.c=checker; self.nodes=[]; self.fix=checker.fixed; self.num=checker.numeric; self.scalar=checker.scalar

    def eq(self,a,b,n):
        _wg.tick()
        a,b=a.root(),b.root()
        if a is b: return a
        if a.domain is b.domain: common=a.domain
        elif _wg.active():
            smaller,larger=(a.domain,b.domain) if len(a.domain)<=len(b.domain) else (b.domain,a.domain)
            # No ordering is needed for intersection. Charge every member
            # and its full width, without a hash-order-dependent sort.
            common=frozenset(x for x in _wg.items(smaller) if _wg.touched(x) in larger)
        else: common=a.domain & b.domain
        if not common: self.c.err('S_TYPE',n)
        a.domain=common; b.parent=a; a.nat|=b.nat
        for i,ch in b.args.items():
            _wg.tick()
            if i in a.args: self.eq(a.args[i],ch,n)
            else: a.args[i]=ch
        return a

    def concrete(self,t):
        _wg.tick()
        h=t.split('<',1)[0]
        if h not in CONTAINER: return _Var(t)
        v=_Var(h)
        for i,sub in enumerate(t[len(h)+1:-1].split(',')): 
            _wg.tick()
            v.args[i]=_Var(sub)
        return v

    def resolve(self,v,n):
        _wg.tick()
        v=v.root()
        if len(v.domain)==1: h=next(iter(v.domain))
        elif v.nat and (_wg.tick(len(v.domain)) is None) and v.domain<=INT and 'i64' in v.domain: h='i64'
        else: self.c.err('S_AMBIGUOUS',n)
        if h in CONTAINER:
            return h+'<'+','.join(self.resolve(v.arg(i,self.scalar),n) for i in _wg.items(range(2 if h=='map' else 1)))+'>'
        return h

    def build(self,n):
        _wg.tick()
        k=n['kind']
        if k=='literal':
            kind,x=n['literal'],n['value']
            if kind=='nat': t=_Var(INT,True)
            elif kind=='decimal':
                s=len(x.split('.')[1])
                t=_Var('fixed<%d>'%s)
            elif kind=='verdict' and x=='unknown': t=_Var({'bool','verdict'})
            else: t=_Var(kind)
        elif k=='name': t=self.concrete(self.c.slot_types[n['slot']])
        elif k=='field': t=self.concrete(self.c.fields[n['name']])
        elif k=='group': t=self.build(n['value'])
        elif k=='collection':
            h=n['name']; t=_Var(h)
            for i,e in enumerate(_iter_expr(n)):
                _wg.tick()
                self.eq(t.arg(i%2 if h=='map' else 0,self.scalar),self.build(e),e)
        elif k=='unary':
            a=n['operand']; op=n['op']; t=self.build(a)
            if op=='not': self.eq(t,_Var('bool'),n)
            elif a['kind']=='literal' and a['literal'] in ('nat','decimal'):
                n['signed_literal']=True
            else: self.eq(t,_Var(self.fix|{'i32','i64'}),n)
        elif k=='binary':
            a,b=self.build(n['left']),self.build(n['right'])
            self.eq(a,b,n); op=n['op']
            if op in ('and','or'): d={'bool'}
            elif op in ('==','!='): d=self.scalar
            elif op in ('+','-','<','<=','>=','>'): d=self.num
            else: d=INT
            self.eq(a,_Var(d),n)
            t=_Var('bool') if op in ('==','!=','<','<=','>=','>') else a
        elif k=='call':
            if 'target' in n:
                fn=self.c.fn[n['target']]; ps=fn['params']
                if len(ps)!=len(n['args']): self.c.err('S_TYPE',n)
                for p,x in zip(ps,n['args']):
                    _wg.tick()
                    self.eq(self.build(x),self.concrete(self.c.spelling(p['type'],False)),x)
                t=self.concrete(self.c.spelling(fn['result'],False))
            else: t=self.builtin(n)
        else: raise ValueError('parser expression required')
        self.nodes.append((n,t)); return t

    def builtin(self,n):
        _wg.tick()
        ns,m=n['builtin']; args=n['args']
        arity=_arity(m)
        if len(args)!=arity: self.c.err('S_TYPE',n)
        runtime=_runtime(m,arity)
        n['runtime_arity']=runtime; n['call_m']=None; scale=n['call_t']=None
        vs=[self.build(x) for x in _wg.items(args[:runtime])]
        def req(i,domain): 
            _wg.tick()
            self.eq(vs[i],_Var(domain),args[i])
        if runtime!=arity:
            x=args[runtime]
            if x['kind']!='literal' or x['literal']!='nat': self.c.err('S_TYPE',x)
            scale=int(x['value'])
            n['call_t']=scale; self.nodes.append((x,_Var('i64')))
            if runtime+1<arity:
                x=args[-1]
                if x['kind']!='literal' or x['literal']!='string' or x['value'] not in ROUND:
                    self.c.err('S_TYPE',x)
                n['call_m']=x['value']; self.nodes.append((x,_Var('string')))
        if ns=='std.math':
            if m.startswith('to_'): req(0,INT); return _Var(m[3:])
            if m=='parse_int': req(0,'string'); return _Var('i64')
            if m=='fixed_of': req(0,'i64')
            else:
                req(0,self.fix)
                if m in ('mul','div','compare'): req(1,self.fix)
            if m=='coefficient': return _Var('i64')
            if m=='compare': return _Var('i32')
            return _Var('fixed<%d>'%scale)
        if ns=='std.text':
            if m=='length': req(0,CONTAINER|{'string','bytes'}); return _Var('i64')
            if m=='encode': req(0,'string'); return _Var('bytes')
            if m=='decode': req(0,'bytes'); return _Var('string')
            req(0,{'bytes','string'}); return self.eq(vs[0],vs[1],n)
        if ns=='std.collections':
            if m=='at': req(0,'list'); req(1,'i64'); return vs[0].arg(0,self.scalar)
            req(0,'map' if m=='get' else CONTAINER)
            self.eq(vs[0].arg(0,self.scalar),vs[1],args[1])
            if m=='get': return vs[0].arg(1,self.scalar)
            return _Var('bool')
        if args[0]['kind']!='field': self.c.err('S_TYPE',args[0])
        return _Var('bool')


def check(project: dict, modules: dict, *, guard=None) -> dict:
    """Link and check an already data.validate_project-validated source project.

    AST objects supplied by caller remain unmodified; annotations live on the
    returned copy. A diagnostic aborts the whole project without partial output.
    """
    _wg.tick()
    with _wg.measuring(guard,"static","project"):
        _wg.tick()
        return _C(project, modules).run()

