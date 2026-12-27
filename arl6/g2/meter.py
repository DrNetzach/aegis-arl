"""G2-23 exact logical accounting; no VM, host input or observation access.

Meter instances are per task. Values are the checked G2 runtime's immutable
value objects; this module re-derives P/q from their data, not G1's arithmetic.
"""
from collections.abc import Mapping
from types import MappingProxyType
from time import monotonic_ns
from ..errors import ArlError

U64 = (1 << 64) - 1
_KEYS = ('work', 'memory', 'wall_ms')


def _uint(n, *, positive=False):
    if type(n) is str:
        if (not n or len(n)>20 or not n.isascii() or not n.isdecimal()
                or len(n)>1 and n[0]=='0'):
            raise ValueError('integer representation')
        n=int(n)
    if type(n) is not int or not (1 if positive else 0)<=n<=U64:
        raise ValueError('integer range')
    return n


def effective_limits(project_limits, host_limits):
    """Positive u64 limits; absent/invalid configuration is P_BUDGET."""
    try:
        if any(not isinstance(x,Mapping) or set(x)!=set(_KEYS)
               for x in (project_limits,host_limits)):
            raise ValueError('limits')
        return {k:str(min(_uint(project_limits[k],positive=True),
                          _uint(host_limits[k],positive=True))) for k in _KEYS}
    except (TypeError, ValueError, KeyError, OverflowError):
        raise ArlError('P_BUDGET','authorize','project/budget') from None


def ceil32(n):
    return n//32 + int(n%32!=0)


def saturated_add(a,b,limit):
    """Min(mathematical a+b, W+1), without u64 wraparound."""
    if type(a) is not int or type(b) is not int or min(a,b)<0: raise ValueError('nonnegative operands')
    cap=_uint(limit)+1  # mathematical integer, up to 2**64 (explicit 65th bit)
    return cap if a>=cap or b>=cap-a else a+b


def saturated_mul(a,b,limit):
    """Min(mathematical a*b, W+1), honoring zero even after saturation."""
    if type(a) is not int or type(b) is not int or min(a,b)<0: raise ValueError('nonnegative operands')
    cap=_uint(limit)+1
    if a==0 or b==0: return 0
    return cap if a>cap//b else a*b


def payload(v):
    """Independent B5 P(value), with flat container entries each adding 16."""
    if v.is_unknown: return 0
    t=v.type
    if t in ('bool','verdict'): return 1
    if t in ('i32','u32'): return 4
    if t in ('i64','u64') or t.startswith('fixed<'): return 8
    if t=='string': return len(v.data.encode('utf-8'))
    if t=='bytes': return len(v.data)
    if t.startswith('map<'):
        return sum(payload(k)+payload(x)+32 for k,x in v.data)
    if t.startswith(('list<','set<')):
        return sum(payload(x)+16 for x in v.data)
    raise ValueError('invalid value type')


def item_count(v):
    return len(v.data) if not v.is_unknown and v.type.startswith(('list<','set<','map<')) else 0


def frame_bytes(locals_count, max_stack):
    if (type(locals_count) is not int or type(max_stack) is not int or
        not 0<=locals_count<=256 or not 1<=max_stack<=256):
        raise ValueError('verified frame shape required')
    return 64+16*(locals_count+max_stack)


_SINGLE = frozenset((0x01,0x02,0x03,0x04,0x05,0x10,0x11,0x12,
                     0x1A,0x1B,0x1C,0x1D,0x20,0x21,0x22,0x23,0x33))
_DOUBLE = frozenset((0x06,0x07,0x13,0x41))
_TRIPLE = frozenset((0x14,0x15))


def instruction_cost(op,args=(),*,builtin_id=None,make_kind=None,make_n=None,
                     callee_locals=None,callee_stack=None):
    """Return W,M for one verified instruction BEFORE domain evaluation.

    For MAKE, args are the flattened scalar stack slice. For builtin and CALL,
    args are runtime parameters only (no t/m or shared prefix).
    """
    if type(op) is not int: raise ValueError('verified opcode required')
    if op in _SINGLE: return 1,0
    if op in _DOUBLE: return 2,0
    if op in _TRIPLE: return 3,0
    if op==0x40: return 3,256
    if op==0x32:
        n=len(args)
        if n>16: raise ValueError('verified call arity required')
        return 2+n,frame_bytes(callee_locals,callee_stack)
    pbytes=sum(payload(v) for v in args)
    p=ceil32(pbytes)
    if op in (0x18,0x19): return 1+p,0
    if op==0x30:
        if (make_kind not in ('list','set','map') or type(make_n) is not int
            or not 0<=make_n<=4096 or len(args)!=make_n*(2 if make_kind=='map' else 1)):
            raise ValueError('verified MAKE shape required')
        k=make_n if make_kind=='list' else make_n*make_n.bit_length()
        return 2+p+k,32+pbytes+16*len(args)
    if op==0x31:
        if type(builtin_id) is not int or builtin_id not in (*range(1,12),*range(16,20),*range(32,35)):
            raise ValueError('verified BUILTIN id required')
        return 3+p+sum(item_count(v) for v in args), (32+pbytes if builtin_id in (0x11,0x12,0x13) else 0)
    raise ValueError('unassigned opcode')


class Meter:
    """Atomic W/M ledger and project wall clock.

    host_check() is optional internal supervisory hook. It returns None for
    continue or I_HOST/I_TIME; invalid/failed checks fail closed as I_HOST.
    No computed logical event is committed until both balances suffice.
    """
    def __init__(self,project_limits,host_limits,*,host_check=None,clock=monotonic_ns):
        self.limits=MappingProxyType(effective_limits(project_limits,host_limits))
        self._w=int(self.limits['work']);self._m=int(self.limits['memory'])
        self._wall_ns=int(self.limits['wall_ms'])*1_000_000
        self._spent=0;self._allocated=0
        self._host=host_check;self._clock=clock;self._born=clock();self._started=None

    @property
    def spent(self): return self._spent
    @property
    def allocated(self): return self._allocated
    @property
    def project_started_ns(self): return self._started
    @property
    def deadline_ns(self):
        return None if self._started is None else self._started+self._wall_ns

    def _stop(self,path,phase,function,pc):
        if self._host is not None:
            try: code=self._host()
            except ArlError as ex: code=ex.code
            except Exception: code='I_HOST'
            if code is not None:
                if code not in ('I_HOST','I_TIME'): code='I_HOST'
                raise ArlError(code,phase,path,function=function,pc=pc)
        if self._started is not None and self._clock()-self._started>=self._wall_ns:
            raise ArlError('I_TIME',phase,path,function=function,pc=pc)

    def check(self,point='report',phase='report', *, function=None,pc=None):
        self._stop(point,phase,function,pc)

    def charge(self,work,memory,path='rules',*,function=None,pc=None,phase='execute'):
        self._stop(path,phase,function,pc)
        if type(work) is not int or type(memory) is not int or work<1 or memory<0:
            raise ArlError('E_INTERNAL',phase,path,function=function,pc=pc)
        # Compare to remaining balances before adding. W wins ties over M.
        if work>self._w-self._spent:
            raise ArlError('I_WORK',phase,path,function=function,pc=pc)
        if memory>self._m-self._allocated:
            raise ArlError('I_MEMORY',phase,path,function=function,pc=pc)
        self._spent+=work;self._allocated+=memory

    def start(self,A,S,R,F,E):
        if self._started is not None: raise ArlError('E_INTERNAL','execute','rules')
        if any(type(x) is not int or x<0 for x in (A,S,R,F,E)):
            raise ArlError('E_INTERNAL','execute','rules')
        self._started=self._clock()
        try:
            self.charge(1+ceil32(A+S),A+S+4096+1024*R+512*F+256*E)
        except BaseException:
            self._started=None
            raise

    def begin_rule(self,rule_index,b,f):
        self.charge(1+b+f,128*b+32*f,f'rules/{rule_index}')

    def enter_condition(self,rule_index,locals_count,max_stack,branch_index=None):
        path=f'rules/{rule_index}'+('/guard' if branch_index is None else f'/branches/{branch_index}')
        self.charge(2,frame_bytes(locals_count,max_stack),path)

    def instruction(self,op,args=(),*,function,pc,builtin_id=None,make_kind=None,make_n=None,
                    callee_locals=None,callee_stack=None):
        self._stop('arlb/code','execute',function,pc)
        try:
            w,m=instruction_cost(op,tuple(args),builtin_id=builtin_id,make_kind=make_kind,
                                 make_n=make_n,callee_locals=callee_locals,callee_stack=callee_stack)
        except (ValueError,TypeError,AttributeError,OverflowError,UnicodeError):
            raise ArlError('E_INTERNAL','execute','arlb/code',function=function,pc=pc) from None
        self.charge(w,m,'arlb/code',function=function,pc=pc)

    def merge(self,rule_index,b):
        self.charge(1+b,0,f'rules/{rule_index}')

    def finish(self,R):
        self.charge(1+R,0)

    def resources(self):
        ns=max(0,self._clock()-self._born)
        return {'limits':dict(self.limits),'work':str(self.spent),'memory':str(self.allocated),
                'wall_ms':str((ns+999_999)//1_000_000),'peak_bytes':None}


def worst_instruction_bound(verified, work_limit):
    """Conservative static *instruction count* preview, never an admission test.

    Verified finite call DAG and loop regions are counted once per function,
    not expanded. SC includes its right expression and MERGE; all guard/test
    functions count even if applicability or conflicts will skip execution.
    Saturated result W+1 is an explicit over-bound marker, not a u64 value,
    and does not imply the actual dynamic input will exhaust budget.
    """
    from collections import deque
    from .verifier import is_verified
    limit=_uint(work_limit,positive=True)
    if not is_verified(verified):
        raise ArlError('P_DENIED','authorize','project')
    functions=verified.instructions
    deps=[{i.args[0] for i in fn if i.op==0x32} for fn in functions]
    users=[[] for _ in functions]
    remaining=[len(x) for x in deps]
    for i,ds in enumerate(deps):
        for j in ds: users[j].append(i)
    queue=deque(i for i,n in enumerate(remaining) if n==0)
    costs={}
    while queue:
        i=queue.popleft();acc=[0];loops=[]
        for ins in functions[i]:
            op=ins.op
            if op==0x40:
                acc[-1]=saturated_add(acc[-1],1,limit)
                loops.append(ins.args[1]);acc.append(0)
                continue
            step=1 if op!=0x32 else saturated_add(1,costs[ins.args[0]],limit)
            acc[-1]=saturated_add(acc[-1],step,limit)
            if op==0x41:
                total=saturated_mul(acc.pop(),loops.pop(),limit)
                acc[-1]=saturated_add(acc[-1],total,limit)
        if len(acc)!=1 or loops: raise ArlError('E_INTERNAL','verify','arlb/code')
        costs[i]=acc[0]
        for j in users[i]:
            remaining[j]-=1
            if not remaining[j]:queue.append(j)
    if len(costs)!=len(functions):raise ArlError('E_INTERNAL','verify','arlb/code')
    total=0
    for rule in verified.rules:
        guard=rule['guard']
        if guard is not None:total=saturated_add(total,costs[guard],limit)
        for b in rule['branches']:total=saturated_add(total,costs[b['test']],limit)
    return total
