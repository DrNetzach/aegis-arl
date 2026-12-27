"""G2-23/G3-32 native host regulator: bounded, single-process synthetic workers.

Only trusted local callable modules are accepted; this is not a sandbox for
arbitrary Python. No devices, subprocess execution by a worker, or networking.
Actual watchdog time, Linux RLIMIT_AS, and Windows Job commit limits are separate from logical B5 costs.
"""
from dataclasses import dataclass
from contextlib import contextmanager
from pathlib import Path
from time import monotonic_ns
import json
import multiprocessing as mp
import os
import re
import struct
import signal
import sys
import tempfile
from ..errors import ArlError

_MIB=1024*1024
_MAX_IO=8*_MIB
_MAX_ERROR=4096
FILE_ATTEMPTED=1
FILE_LINKED=2
STDOUT_ATTEMPTED=4
STDOUT_FLUSHED=8
_WINDOWS_JOB_ACTIVE=False
_HEADER=struct.Struct('>4sBQQQ') # magic, status, payload length, peak, remaining processing steps
_MAGIC=b'ARL2'
_PHASES={'input','lex','parse','link','static','verify','authorize','snapshot','execute','report','package','trust'}
_DIAG_KEYS={'code','phase','path','byte','function','pc'}

@dataclass(frozen=True,slots=True)
class HostLimits:
    wall_ms:int
    memory_bytes:int
    steps:int
    max_output_bytes:int=_MAX_IO
    max_input_bytes:int=32*_MIB

    def __post_init__(self):
        bounds=((self.wall_ms,3_600_000),(self.memory_bytes,(1<<63)-1),
                (self.steps,(1<<64)-1),(self.max_output_bytes,_MAX_IO),
                (self.max_input_bytes,32*_MIB))
        if any(type(n) is not int or not 1<=n<=m for n,m in bounds):
            raise ValueError('positive bounded trusted host configuration required')


@dataclass(frozen=True,slots=True)
class Supervised:
    payload:bytes|None
    diagnostic:dict|None
    wall_ms:int
    peak_bytes:int|None
    beginning_ns:int|None=None
    hard_deadline_ns:int|None=None
    project_deadline_ns:int|None=None
    remaining_steps:int|None=None
    peak_commit_bytes:int|None=None
    publication_flags:int=0

    @property
    def deadline_ns(self):
        if self.project_deadline_ns is None:return self.hard_deadline_ns
        if self.hard_deadline_ns is None:return self.project_deadline_ns
        return min(self.hard_deadline_ns,self.project_deadline_ns)

    def failure_resources(self, limits=None, *, preflight=False):
        """No unconfirmed logical prefix is reported after an external stop."""
        return {'limits':None if limits is None else dict(limits),
                'work':'0' if preflight else None,'memory':'0' if preflight else None,
                'wall_ms':str(self.wall_ms),
                'peak_bytes':None if self.peak_bytes is None else str(self.peak_bytes)}


def _diag(code,path='report',phase='report'):
    return ArlError(code,phase,path).to_dict()


def _peak():
    try:
        if sys.platform=="win32":
            from .windows_job import metrics
            return metrics()[0]
        import resource
        # Linux getrusage reports KiB; other platforms are not supported here.
        n=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return n*1024 if n>0 else 0
    except (ImportError,OSError,ValueError): return 0


def _proc_peak(pid):
    try:
        # Single trusted process. This read is only of our owned worker's metric,
        # not arbitrary host processes or external observation sources.
        with open('/proc/%d/status'%pid,'rb') as f:
            for line in f:
                if line.startswith(b'VmHWM:'):
                    return int(line.split()[1])*1024
    except (OSError,ValueError,IndexError): pass
    return 0


class Guard:
    """Cooperative processing-step quota inside the externally bounded worker.

    Consumers must call step for each examined byte/node/slot/edge/instruction
    (may batch known exact counts). Externally enforced wall and AS never rely
    on these checkpoints. Steps are NOT report work units.
    """
    def __init__(self,steps,deadline_ns,project_deadline_slot=None,publication_slot=None,stdout_handle=0):
        self._remaining=steps; self._deadline=deadline_ns
        self._project_deadline=None; self._project_slot=project_deadline_slot
        self._publication_slot=publication_slot;self._stdout_handle=stdout_handle

    def mark_publication(self,flag):
        if self._publication_slot is None or flag not in (FILE_ATTEMPTED,FILE_LINKED,STDOUT_ATTEMPTED,STDOUT_FLUSHED):
            raise ArlError('I_HOST','report','report')
        self._publication_slot.value|=flag

    def emit_stdout(self,raw):
        if not _WINDOWS_JOB_ACTIVE or not self._stdout_handle or type(raw) is not bytes:
            raise ArlError('I_HOST','report','report')
        if self.host_check():raise ArlError('I_TIME','report','report')
        from .windows_job import emit_handle
        self.step(max(1,len(raw)),phase='report',path='report')
        h=self._stdout_handle;self._stdout_handle=0
        self.mark_publication(STDOUT_ATTEMPTED)
        emit_handle(h,raw)
        self.mark_publication(STDOUT_FLUSHED)
        if self.host_check():raise ArlError('I_TIME','report','report')

    def bind_project_deadline(self,absolute_ns):
        """Trusted meter's actual project-start deadline; can only tighten."""
        if absolute_ns is None:return
        if type(absolute_ns) is not int or absolute_ns<=0:
            raise ArlError('I_HOST','report','report')
        # The meter keeps the full u64 millisecond budget. Narrow only
        # the earlier physical/project stop after comparing wide integers.
        absolute_ns=min(absolute_ns,self._deadline)
        if not 0<absolute_ns<(1<<64):
            raise ArlError('I_HOST','report','report')
        self._project_deadline=absolute_ns if self._project_deadline is None else min(self._project_deadline,absolute_ns)
        # On Linux monotonic_ns is shared across the worker and parent. A
        # naturally aligned unsigned 64-bit shared slot carries only this
        # trusted deadline (not input/evidence/authorization or a report).
        if self._project_slot is not None:self._project_slot.value=self._project_deadline
        if self.host_check():raise ArlError('I_TIME','report','report')

    @property
    def remaining(self): return self._remaining

    def host_check(self):
        return 'I_TIME' if monotonic_ns()>=min(self._deadline,self._project_deadline if self._project_deadline is not None else self._deadline) else None

    def step(self,count=1,*,path='project',phase='verify'):
        if self.host_check() is not None:
            raise ArlError('I_TIME',phase,path)
        if type(count) is not int or count<1 or count>self._remaining:
            raise ArlError('I_HOST',phase,path)
        self._remaining-=count


def _valid_diagnostic(d):
    return (type(d) is dict and set(d)==_DIAG_KEYS
            and type(d['code']) is str and bool(re.fullmatch('[A-Z]_[A-Z0-9_]{1,39}',d['code']))
            and type(d['phase']) is str and d['phase'] in _PHASES
            and type(d['path']) is str and len(d['path'])<=256
            and bool(re.fullmatch('(project|source|package|arlb|snapshot|rules|report)(/[A-Za-z0-9_.]+)*',d['path']))
            and all(d[k] is None or (type(d[k]) is int and 0<=d[k]<(1<<64))
                    for k in ('byte','function','pc')))


def _write_child(root,status,raw,remaining=0):
    target=Path(root)/'complete'; draft=Path(root)/'pending'
    with draft.open('xb') as f:
        f.write(_HEADER.pack(_MAGIC,status,len(raw),_peak(),remaining)); f.write(raw); f.flush(); os.fsync(f.fileno())
    os.replace(draft,target)  # no visible partial success


def _encode_diagnostic(d):
    if not _valid_diagnostic(d): d=_diag('I_HOST')
    return json.dumps(d,separators=(',',':'),ensure_ascii=True,sort_keys=True).encode('ascii')


def _child(worker,request,limits,deadline,project_deadline_slot,root,validate,gate=None,publication_slot=None,stdout_slot=None):
    """No worker/request processing until the native confinement is installed."""
    global _WINDOWS_JOB_ACTIVE
    try:
        if sys.platform=="win32":
            from .windows_job import current_in_job
            # The trusted Python spawn bootstrap can import and unpickle only
            # the fixed worker and inert bytes. It cannot call worker until
            # parent confirms exact native Job membership and opens this gate.
            if gate is None or not gate.wait(timeout=max(0,(deadline-monotonic_ns())/1e9)):
                raise ArlError('I_HOST','report','report')
            if not current_in_job():raise ArlError('I_HOST','report','report')
            _WINDOWS_JOB_ACTIVE=True
        else:
            import resource
            inherited_soft,inherited_hard=resource.getrlimit(resource.RLIMIT_AS)
            # Never increase an inherited OS hard or soft limit.
            hard=limits.memory_bytes
            for prev in (inherited_soft,inherited_hard):
                if prev!=resource.RLIM_INFINITY: hard=min(hard,prev)
            resource.setrlimit(resource.RLIMIT_AS,(hard,hard))
        g=Guard(limits.steps,deadline,project_deadline_slot,publication_slot,
                stdout_slot.value if stdout_slot is not None else 0)
        if project_deadline_slot.value:g.bind_project_deadline(project_deadline_slot.value)
        # Start from immutable bounded request; charge at least the ingress bytes.
        g.step(max(1,len(request)),path='project',phase='input')
        raw=worker(request,g)
        if g.host_check(): raise ArlError('I_TIME','report','report')
        if type(raw) is not bytes: raise ArlError('I_HOST','report','report')
        if len(raw)>limits.max_output_bytes: raise ArlError('I_OUTPUT','report','report')
        if validate is not None:
            answer=validate(raw)
            if answer is not None and answer is not True:
                raise ArlError('I_OUTPUT','report','report')
        # An actual output-byte scan/validation is accounted cooperatively by
        # the worker. Also pay the bytes marshaled for independent publication.
        g.step(max(1,len(raw)),phase='report',path='report')
        _write_child(root,0,raw,g.remaining)
    except ArlError as e:
        try: _write_child(root,1,_encode_diagnostic(e.to_dict()))
        except BaseException: pass # parent has its own minimal failure channel
    except BaseException:
        try: _write_child(root,1,_encode_diagnostic(_diag('I_HOST')))
        except BaseException: pass


def run_supervised(worker,request:bytes,limits:HostLimits,*,cancel=None,validate=None,beginning_ns=None,prior=None,publish_stdout=False):
    """Execute one trusted offline worker in a new Linux/Win64 confined process.

    worker(request:bytes, guard:Guard) -> report bytes. Optional validate(payload)
    is an optional spawnable trusted publication check, run in the same
    constrained child before writing. It returns None/True or raises ArlError. The supervisor itself does not
    confer authorization or publish an unchecked report to an external service.
    If isolation or final validation cannot be established, fail closed.
    """
    now=monotonic_ns()
    valid_prior=(prior is None or isinstance(prior,Supervised) and prior.diagnostic is None and
                 type(prior.payload) is bytes and prior.payload==request and type(prior.remaining_steps) is int and
                 prior.remaining_steps>0 and type(prior.beginning_ns) is int and
                 type(prior.hard_deadline_ns) is int and prior.deadline_ns is not None)
    if prior is not None and valid_prior:
        beginning_ns=prior.beginning_ns
    valid_beginning=beginning_ns is None or type(beginning_ns) is int and 0<=beginning_ns<=now
    beginning=now if beginning_ns is None or not valid_beginning else beginning_ns
    peak=0;deadline=None;project_deadline=prior.project_deadline_ns if prior is not None and valid_prior else None
    remaining=None;project_slot=None;publication_slot=None;job=None
    commit_peak=prior.peak_commit_bytes if prior is not None and valid_prior else None
    if prior is not None and valid_prior:peak=prior.peak_bytes or 0
    def read_project_deadline():
        nonlocal project_deadline
        if project_slot is not None:
            candidate=project_slot.value
            if candidate:
                project_deadline=candidate if project_deadline is None else min(project_deadline,candidate)
        return project_deadline
    def effective_deadline():
        project=read_project_deadline()
        return deadline if project is None else min(deadline,project)
    def result(payload=None,diagnostic=None):
        ns=max(0,monotonic_ns()-beginning)
        nonlocal commit_peak
        if job is not None:
            try:commit_peak=max(commit_peak or 0,job.peak_commit()) or None
            except OSError:pass
        return Supervised(payload,diagnostic,(ns+999999)//1000000,peak or None,
                          beginning,deadline,read_project_deadline(),remaining,commit_peak,
                          publication_slot.value if publication_slot is not None else 0)
    if type(limits) is not HostLimits:
        return result(diagnostic=_diag('P_BUDGET','project/budget','authorize'))
    if not valid_prior or not valid_beginning or sys.platform not in ('linux','win32') or (publish_stdout and (sys.platform!='win32' or prior is None)) or not callable(worker) or type(request) is not bytes or len(request)>limits.max_input_bytes:
        return result(diagnostic=_diag('I_HOST'))
    deadline=beginning+limits.wall_ms*1_000_000
    if prior is not None:
        deadline=min(deadline,prior.hard_deadline_ns)
        # For publication, the second child returns only a small internal
        # control receipt. Actual output cap is still checked by its publisher.
        limits=HostLimits(limits.wall_ms,limits.memory_bytes,min(limits.steps,prior.remaining_steps),
                          max_output_bytes=max(limits.max_output_bytes,4096),max_input_bytes=limits.max_input_bytes)
    def stop():
        if cancel is not None:
            try:
                if cancel(): return 'I_HOST'
            except BaseException: return 'I_HOST'
        if monotonic_ns()>=effective_deadline(): return 'I_TIME'
        return None
    code=stop()
    if code: return result(diagnostic=_diag(code))
    proc=None
    try:
        # Only delete the private directory this invocation itself created.
        with tempfile.TemporaryDirectory(prefix='arl-g2-worker-') as root:
            ctx=mp.get_context('spawn')
            project_slot=ctx.RawValue('Q',project_deadline or 0)
            gate=stdout_slot=None
            if sys.platform=='win32':
                from .windows_job import Job,metrics,duplicate_stdout_to
                gate=ctx.Event()
                job=Job(limits.memory_bytes)
                if publish_stdout:
                    publication_slot=ctx.RawValue('B',0)
                    stdout_slot=ctx.RawValue('Q',0)
            proc=ctx.Process(target=_child,args=(worker,request,limits,deadline,project_slot,root,validate,
                                                   gate,publication_slot,stdout_slot),daemon=True)
            try:
                proc.start()
                if job is not None:
                    # multiprocessing sentinel is the actual own child process
                    # HANDLE on Windows. Confirm native confinement BEFORE
                    # releasing immutable request processing.
                    job.assign(int(proc.sentinel))
                    if publish_stdout:stdout_slot.value=duplicate_stdout_to(int(proc.sentinel))
                    code=stop()
                    if code:
                        job.terminate();proc.join();return result(diagnostic=_diag(code))
                    gate.set()
                while proc.is_alive():
                    if job is not None:
                        try:peak=max(peak,metrics(int(proc.sentinel))[0])
                        except OSError:pass
                    else:peak=max(peak,_proc_peak(proc.pid))
                    code=stop()
                    if code:
                        if job is not None:job.terminate()
                        else:proc.kill()
                        proc.join();return result(diagnostic=_diag(code))
                    # Bound the blocking poll by the remaining total wall time.
                    proc.join(timeout=min(0.01,max(0,(effective_deadline()-monotonic_ns())/1e9)))
                proc.join()
                code=stop()
                if code: return result(diagnostic=_diag(code))
                if proc.exitcode!=0: return result(diagnostic=_diag('I_HOST'))
                path=Path(root)/'complete'
                with path.open('rb') as f:
                    head=f.read(_HEADER.size)
                    magic,status,size,child_peak,remaining=_HEADER.unpack(head)
                    if magic!=_MAGIC or status not in (0,1) or remaining>limits.steps: return result(diagnostic=_diag('I_HOST'))
                    peak=max(peak,child_peak)
                    cap=limits.max_output_bytes if status==0 else _MAX_ERROR
                    if size>cap:
                        return result(diagnostic=_diag('I_OUTPUT' if status==0 else 'I_HOST'))
                    raw=f.read(size+1)
                    if len(raw)!=size: return result(diagnostic=_diag('I_HOST'))
                code=stop()
                if code: return result(diagnostic=_diag(code))
                if status==1:
                    d=json.loads(raw)
                    return result(diagnostic=d if _valid_diagnostic(d) else _diag('I_HOST'))
                code=stop()
                if code: return result(diagnostic=_diag(code))
                return result(payload=raw)
            finally:
                try:
                    if proc.pid is not None and proc.is_alive():
                        if job is not None:
                            try:job.terminate()
                            except OSError:pass
                        # A failed initial assignment may leave the bootstrap
                        # outside the Job; kill only this owned process too.
                        if proc.is_alive():
                            try:proc.kill()
                            except OSError:pass
                        proc.join()
                    if proc.pid is not None:proc.close()
                finally:
                    if job is not None:
                        try:commit_peak=max(commit_peak or 0,job.peak_commit()) or None
                        except OSError:pass
                        job.close();job=None
    except (OSError,ValueError,TypeError,EOFError,struct.error,RuntimeError,AttributeError,ImportError):
        return result(diagnostic=_diag('I_TIME' if deadline is not None and monotonic_ns()>=effective_deadline() else 'I_HOST'))


def run_windows_publication(worker,prior,limits,*,cancel=None):
    """Second Win64 Job keeps same deadlines, steps and bounded stdout.

    Worker is a trusted, spawn-pickleable internal publisher. Its private
    control result returns only after its owned target/duplicated stdout
    publication and verification. Never directly send the control bytes to
    stdout. On hard stop publication_flags report possible visibility.
    """
    return run_supervised(worker,prior.payload,limits,cancel=cancel,prior=prior,publish_stdout=True)

@dataclass(frozen=True)
class _StdoutPublisher:
    validate:object
    output_limit:int

    def __call__(self,raw,guard):
        if len(raw)>self.output_limit:raise ArlError('I_OUTPUT','report','report')
        if self.validate is not None:
            checked=self.validate(raw)
            if checked is not None and checked is not True:raise ArlError('I_OUTPUT','report','report')
        guard.emit_stdout(raw)
        return b'{"published":true}'

def publish_windows_stdout(got,limits,*,validate=None,cancel=None):
    """G3 stdout-only entry: actual duplicate-handle output under second Job."""
    return run_windows_publication(_StdoutPublisher(validate,limits.max_output_bytes),got,limits,cancel=cancel)


class PublicationGuard:
    """Continue the same trusted worker watchdog through parent publication.

    Linux SIGALRM interruptible parent work (JSON, writes, fsync) uses the
    already-established absolute monotonic deadline, never a fresh timeout.
    File publication is not an arbitrary-filesystem timed transaction: after an
    atomic link starts, a late/ambiguous return is in-doubt, never a success.
    Only the caller decides the final visible publication point and records it.
    """
    def __init__(self,supervised,limits,*,cancel=None,external_guard=None):
        if (supervised.diagnostic is not None or supervised.payload is None or
            supervised.beginning_ns is None or supervised.deadline_ns is None or
            supervised.remaining_steps is None):
            raise ArlError('I_HOST','report','report')
        self.beginning_ns=supervised.beginning_ns
        self.deadline_ns=supervised.deadline_ns
        self.remaining=supervised.remaining_steps
        self.max_output=limits.max_output_bytes
        self.memory_limit=limits.memory_bytes
        self.cancel=cancel
        self.child_peak=supervised.peak_bytes or 0
        self.external_guard=external_guard

    def mark(self,flag):
        if self.external_guard is not None:self.external_guard.mark_publication(flag)

    def wall_ms(self):
        return (max(0,monotonic_ns()-self.beginning_ns)+999999)//1000000

    def peak_bytes(self):
        return max(self.child_peak,_peak()) or None

    def check(self):
        if self.external_guard is not None and self.external_guard.host_check():
            raise ArlError('I_TIME','report','report')
        if self.cancel is not None:
            try: stopped=self.cancel()
            except BaseException: stopped=True
            if stopped:raise ArlError('I_HOST','report','report')
        if monotonic_ns()>=self.deadline_ns:
            raise ArlError('I_TIME','report','report')

    def step(self,count=1):
        self.check()
        if type(count) is not int or count<1 or count>self.remaining:
            raise ArlError('I_HOST','report','report')
        self.remaining-=count
        if self.external_guard is not None:self.external_guard.step(count,phase='report',path='report')

    def output(self,raw):
        self.check()
        if type(raw) is not bytes or len(raw)>self.max_output:
            raise ArlError('I_OUTPUT','report','report')
        self.step(max(1,len(raw)))
        return raw

    @contextmanager
    def enforce(self):
        """Fail closed if a signal wall guard or soft memory bound is unavailable.

        The main-thread CLI reserves this timer for the entire private
        preparation, validation and commit. It never overrides an active alarm.
        An external forced stop or a kernel-uninterruptible syscall cannot be
        made atomic by Python: no successful return after a deadline is allowed.
        """
        if sys.platform=='win32':
            # Native hard memory + wall enforcement lives in the enclosing
            # publication Job and its external parent watchdog, not SIGALRM.
            if not _WINDOWS_JOB_ACTIVE or self.external_guard is None:
                raise ArlError('I_HOST','report','report')
            self.check()
            yield self
            self.check()
            return
        if sys.platform!='linux':raise ArlError('I_HOST','report','report')
        self.check()
        import resource
        old_timer=signal.getitimer(signal.ITIMER_REAL)
        if old_timer!=(0.0,0.0):raise ArlError('I_HOST','report','report')
        old_handler=signal.getsignal(signal.SIGALRM)
        old_limits=resource.getrlimit(resource.RLIMIT_AS)
        soft,hard=old_limits
        cap=self.memory_limit
        for prev in old_limits:
            if prev!=resource.RLIM_INFINITY:cap=min(cap,prev)
        installed=False;bounded=False
        def alarm(_sig,_frame):
            self.check()
            # ITIMER_REAL may wake just before the monotonic due instant.
            # Re-arm that rare early one-shot instead of losing the guard.
            if self.cancel is None:
                signal.setitimer(signal.ITIMER_REAL,max(0.000001,(self.deadline_ns-monotonic_ns())/1e9))
        try:
            signal.signal(signal.SIGALRM,alarm);installed=True
            resource.setrlimit(resource.RLIMIT_AS,(cap,hard));bounded=True
            self.check()
            wait=max(0.000001,(self.deadline_ns-monotonic_ns())/1e9)
            if self.cancel is None:
                signal.setitimer(signal.ITIMER_REAL,wait)
            else:
                poll=min(wait,0.02)
                signal.setitimer(signal.ITIMER_REAL,poll,poll)
            yield self
            self.check()
        except (MemoryError,ValueError,OSError,RuntimeError) as e:
            # IOError from the actual output path (e.g. existing target) must
            # be adjudicated by the caller, not misclassified as heap/time.
            if installed and bounded and isinstance(e,OSError):raise
            raise ArlError('I_TIME' if monotonic_ns()>=self.deadline_ns else 'I_HOST','report','report') from None
        finally:
            if installed:
                signal.setitimer(signal.ITIMER_REAL,0)
                signal.signal(signal.SIGALRM,old_handler)
            if bounded:resource.setrlimit(resource.RLIMIT_AS,old_limits)
