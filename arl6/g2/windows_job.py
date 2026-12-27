"""Win64 Job Object boundary for the trusted synthetic ARL worker.

Only invoked on win32. No service/device queries, arbitrary process selection,
process injection or privilege escalation. Handles refer to this process or its
own newly spawned worker; the Job handle is never inheritable/duplicated.
"""
import ctypes as C
from ctypes import wintypes as W
import msvcrt
import os
import sys

if sys.platform!="win32" or C.sizeof(C.c_void_p)!=8:
    raise ImportError("Win64 Job Object runtime required")

SIZE_T=C.c_size_t
PROCESS_MEMORY_LIMIT=0x100
JOB_MEMORY_LIMIT=0x200
ACTIVE_PROCESS_LIMIT=0x8
KILL_ON_CLOSE=0x2000
FLAGS=PROCESS_MEMORY_LIMIT|JOB_MEMORY_LIMIT|ACTIVE_PROCESS_LIMIT|KILL_ON_CLOSE
EXTENDED_LIMIT_INFORMATION=9
DUPLICATE_SAME_ACCESS=2

class BasicLimit(C.Structure):
    _fields_=[("PerProcessUserTimeLimit",C.c_longlong),("PerJobUserTimeLimit",C.c_longlong),
              ("LimitFlags",W.DWORD),("MinimumWorkingSetSize",SIZE_T),("MaximumWorkingSetSize",SIZE_T),
              ("ActiveProcessLimit",W.DWORD),("Affinity",SIZE_T),("PriorityClass",W.DWORD),("SchedulingClass",W.DWORD)]

class IoCounters(C.Structure):
    _fields_=[(x,C.c_ulonglong) for x in ("ReadOperationCount","WriteOperationCount","OtherOperationCount",
                                         "ReadTransferCount","WriteTransferCount","OtherTransferCount")]

class ExtendedLimit(C.Structure):
    _fields_=[("BasicLimitInformation",BasicLimit),("IoInfo",IoCounters),
              ("ProcessMemoryLimit",SIZE_T),("JobMemoryLimit",SIZE_T),
              ("PeakProcessMemoryUsed",SIZE_T),("PeakJobMemoryUsed",SIZE_T)]

class MemoryCounters(C.Structure):
    _fields_=[("cb",W.DWORD),("PageFaultCount",W.DWORD)]+[(x,SIZE_T) for x in (
              "PeakWorkingSetSize","WorkingSetSize","QuotaPeakPagedPoolUsage","QuotaPagedPoolUsage",
              "QuotaPeakNonPagedPoolUsage","QuotaNonPagedPoolUsage","PagefileUsage","PeakPagefileUsage","PrivateUsage")]

def _api(dll,name,restype,argtypes):
    f=getattr(dll,name);f.restype=restype;f.argtypes=argtypes;return f

K=C.WinDLL("kernel32",use_last_error=True)
P=C.WinDLL("psapi",use_last_error=True)
CreateJob=_api(K,"CreateJobObjectW",W.HANDLE,[C.c_void_p,W.LPCWSTR])
SetInfo=_api(K,"SetInformationJobObject",W.BOOL,[W.HANDLE,C.c_int,C.c_void_p,W.DWORD])
QueryInfo=_api(K,"QueryInformationJobObject",W.BOOL,[W.HANDLE,C.c_int,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)])
Assign=_api(K,"AssignProcessToJobObject",W.BOOL,[W.HANDLE,W.HANDLE])
InJob=_api(K,"IsProcessInJob",W.BOOL,[W.HANDLE,W.HANDLE,C.POINTER(W.BOOL)])
Terminate=_api(K,"TerminateJobObject",W.BOOL,[W.HANDLE,W.UINT])
Close=_api(K,"CloseHandle",W.BOOL,[W.HANDLE])
Current=_api(K,"GetCurrentProcess",W.HANDLE,[])
Dup=_api(K,"DuplicateHandle",W.BOOL,[W.HANDLE,W.HANDLE,W.HANDLE,C.POINTER(W.HANDLE),W.DWORD,W.BOOL,W.DWORD])
Metrics=_api(P,"GetProcessMemoryInfo",W.BOOL,[W.HANDLE,C.POINTER(MemoryCounters),W.DWORD])

def _must(ok):
    if not ok: raise C.WinError(C.get_last_error())

def _in_job(process,job=None):
    b=W.BOOL()
    _must(InJob(process,job,C.byref(b)))
    return bool(b.value)

def current_in_job():
    return _in_job(Current())

def metrics(process=None):
    """Actual peak resident working set, process commit peak (not RSS)."""
    m=MemoryCounters();m.cb=C.sizeof(m)
    _must(Metrics(process if process is not None else Current(),C.byref(m),m.cb))
    return int(m.PeakWorkingSetSize),int(m.PeakPagefileUsage)

class Job:
    def __init__(self,cap):
        if type(cap) is not int or not 0<cap<(1<<63):
            raise ValueError("invalid memory commitment limit")
        # NULL security descriptor => a non-inheritable unnamed handle.
        self.handle=CreateJob(None,None)
        _must(self.handle)
        self.cap=cap
        try:
            li=ExtendedLimit()
            li.BasicLimitInformation.LimitFlags=FLAGS
            li.BasicLimitInformation.ActiveProcessLimit=1
            li.ProcessMemoryLimit=cap;li.JobMemoryLimit=cap
            _must(SetInfo(self.handle,EXTENDED_LIMIT_INFORMATION,C.byref(li),C.sizeof(li)))
            q=self.info()
            if (q.BasicLimitInformation.LimitFlags&FLAGS)!=FLAGS or q.BasicLimitInformation.ActiveProcessLimit!=1 or (
                q.ProcessMemoryLimit!=cap or q.JobMemoryLimit!=cap):
                raise OSError("Job did not retain the exact confinement configuration")
        except BaseException:
            self.close();raise

    def info(self):
        info=ExtendedLimit()
        _must(QueryInfo(self.handle,EXTENDED_LIMIT_INFORMATION,C.byref(info),C.sizeof(info),None))
        return info

    def assign(self,process):
        """Assign only the just spawned child handle; exact Job membership."""
        _must(Assign(self.handle,process))
        if not _in_job(process,self.handle): raise OSError("child not in configured Job")
        q=self.info()
        if (q.BasicLimitInformation.LimitFlags&FLAGS)!=FLAGS: raise OSError("Job limit changed")
        # Assignment is after the trusted interpreter bootstrap; if the
        # preexisting commitment already exceeds the configured budget, never
        # release work into a merely prospective limit.
        if max(q.PeakProcessMemoryUsed,q.PeakJobMemoryUsed)>self.cap:
            raise OSError("bootstrap commitment exceeded the Job limit")

    def peak_commit(self):
        q=self.info()
        return int(q.PeakJobMemoryUsed)

    def terminate(self):
        if self.handle:_must(Terminate(self.handle,1))

    def close(self):
        h=self.handle;self.handle=None
        if h:_must(Close(h)) # KILL_ON_JOB_CLOSE, no duplicated handle in worker

def duplicate_stdout_to(process):
    """Transfer only the controller's existing stdout to its trusted publisher."""
    h=msvcrt.get_osfhandle(sys.stdout.fileno())
    if h in (-1,0): raise OSError("stdout handle unavailable")
    remote=W.HANDLE()
    _must(Dup(Current(),W.HANDLE(h),process,C.byref(remote),0,False,DUPLICATE_SAME_ACCESS))
    if not remote.value:raise OSError("duplicate stdout unavailable")
    return int(remote.value)

def emit_handle(handle,raw):
    """Write exactly once to the transferred handle; external Job watchdog owns stops."""
    if type(handle) is not int or handle<=0:raise OSError("invalid transfer handle")
    fd=None
    try:
        fd=msvcrt.open_osfhandle(handle,os.O_WRONLY|os.O_BINARY)
        view=memoryview(raw)
        n=0
        while n<len(view):
            written=os.write(fd,view[n:n+65536])
            if written<=0:raise OSError("short stdout write")
            n+=written
    finally:
        if fd is None:Close(W.HANDLE(handle))
        else:os.close(fd)

