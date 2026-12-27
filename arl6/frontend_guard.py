"""Cooperative source-front-end host steps (not logical W/M).

The ContextVar is scoped by the trusted compiler/pipeline entry. Helpers inherit
only that call's guard; no process-global mutation and no guard retained in AST.
"""
from contextvars import ContextVar
from contextlib import contextmanager
from functools import cmp_to_key

_CURRENT=ContextVar('arl_frontend_guard',default=(None,'static','project'))

@contextmanager
def measuring(guard=None,phase='static',path='project'):
    prior=_CURRENT.get()
    token=_CURRENT.set((prior[0] if guard is None else guard,phase,path))
    try: yield
    finally: _CURRENT.reset(token)


def active(): return _CURRENT.get()[0] is not None


def tick(count=1):
    guard,phase,path=_CURRENT.get()
    if guard is not None: guard.step(max(1,count),phase=phase,path=path)


def width(value):
    # Charge conservative byte/element comparisons over actual visited values;
    # no formula guessed from the theoretical sort complexity.
    if type(value) is str: return max(1,len(value.encode('utf-8','surrogatepass')))
    if type(value) is bytes: return max(1,len(value))
    if type(value) in (tuple,list): return 1+sum(width(v) for v in value)
    return 1


def touched(value):
    if active(): tick(width(value))
    return value


def items(seq):
    """Pay each collection element as it is actually visited."""
    if not active(): yield from seq; return
    for x in seq:
        tick(); yield x


def ordered(seq,*,key=None):
    """Stable sorting with actual comparator checkpoints, each complete key
    paid conservatively. Key is evaluated exactly once per element as sorted().
    """
    if not active(): return sorted(seq,key=key)
    decorated=[]
    for x in seq:
        tick(); decorated.append((x,x if key is None else key(x)))
    def cmp(a,b):
        tick(width(a[1])+width(b[1]))
        if a[1] < b[1]: return -1
        tick(width(a[1])+width(b[1]))
        return 1 if b[1] < a[1] else 0
    decorated.sort(key=cmp_to_key(cmp))
    return [x for x,_ in items(decorated)]
