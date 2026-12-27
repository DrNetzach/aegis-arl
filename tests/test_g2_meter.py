"""G2-23 deterministic budgets and small supervised synthetic failure probes."""
import json
from pathlib import Path
import time
import sys
import unittest
from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import library as L
from arl6.g2.meter import (Meter,U64,ceil32,payload,item_count,frame_bytes,
                           effective_limits,instruction_cost,saturated_add,saturated_mul,worst_instruction_bound)
from arl6.g2.supervisor import HostLimits,run_supervised

R=Path(__file__).resolve().parents[1]/'fixtures'/'r3'

def read_json(name):return json.loads((R/name).read_text(encoding='utf-8'))
def raw_minimal(): return bytes.fromhex((R/'minimal.arlb.hex').read_text(encoding='ascii'))
def limits(w=1000000,m=1048576,t=30000):return {'work':str(w),'memory':str(m),'wall_ms':str(t)}
def policy(project, *, w=1000000,m=1048576,t=30000):
    return {'mode':'test','decision_ms':'1010','grants':[list(g) for g in sorted(data.requested_grants(project))],
            'database':project['database'],'limits':limits(w,m,t)}

def execute(raw,snap,pol,host_check=None):
    from arl6.g2.verifier import verify
    from arl6.g2.host import authorize
    from arl6.g2.vm import run
    return run(authorize(verify(raw),pol).bind_snapshot(snap),host_check=host_check)

def _worker(request,guard):
    job=json.loads(request)
    # The only non-VM work below is tiny deterministic fault injection. The
    # oversized allocation cannot fit inside the enforced isolated AS ceiling.
    if job['mode']=='memory':
        if sys.platform=="win32":
            # The configured 96 MiB Job cannot commit a whole additional cap
            # on top of its interpreter. Test native charge without touching
            # a large array. Unexpected success is freed and fails the test.
            import ctypes as C
            from ctypes import wintypes as W
            k=C.WinDLL("kernel32",use_last_error=True)
            a=k.VirtualAlloc;a.restype=C.c_void_p;a.argtypes=[C.c_void_p,C.c_size_t,W.DWORD,W.DWORD]
            f=k.VirtualFree;f.restype=W.BOOL;f.argtypes=[C.c_void_p,C.c_size_t,W.DWORD]
            ptr=a(None,96*1024*1024,0x3000,0x04)
            if ptr:
                f(ptr,0,0x8000);return b"unexpected commitment"
            raise MemoryError("restricted Job commitment")
        a=bytearray(128*1024*1024)
        return b'no memory fault' if a else b''
    if job['mode']=='wait':
        time.sleep(2)
        return b'waited'
    if job['mode']=='output': return b'x'*4097
    if job['mode']=='steps':
        guard.step(guard.remaining+1)
        return b'unreachable'
    from arl6.g2.verifier import verify
    from arl6.g2.host import authorize
    from arl6.g2 import report
    verified=verify(bytes.fromhex(job['raw']),supervisor=guard)
    bound=authorize(verified,job['policy']).bind_snapshot(job['snapshot'])
    def runtime_guard():
        guard.step(1,path='arlb/code',phase='execute')
    out=report.run_bound(bound,host_check=runtime_guard,on_deadline=guard.bind_project_deadline)
    return report.bytes_report(out)

def _validate_timeout(_raw):
    time.sleep(2)

def _fake_worker(_request,_guard): return b'{}'

def _validate_reject(_raw): return False


class MeterUnit(unittest.TestCase):
    def code(self,want,fn,path=None,func=None,pc=None):
        with self.assertRaises(ArlError) as cm:fn()
        e=cm.exception;self.assertEqual(e.code,want)
        if path is not None:self.assertEqual(e.path,path)
        if func is not None:self.assertEqual(e.function,func)
        if pc is not None:self.assertEqual(e.pc,pc)
        return e

    def test_positive_min_and_u64(self):
        self.assertEqual(effective_limits(limits(20,40,3),limits(30,35,10)),limits(20,35,3))
        for bad in (None,{},limits(0),limits(U64+1),dict(limits(),work=True),dict(limits(),work='01')):
            self.code('P_BUDGET',lambda:Meter(limits(),bad))
        m=Meter(limits(U64,U64),limits(U64,U64))
        m.charge(U64,U64);self.assertEqual((m.spent,m.allocated),(U64,U64))
        self.code('I_WORK',lambda:m.charge(1,1))
        self.assertEqual(saturated_add(U64,1,U64),1<<64)
        self.assertEqual(saturated_mul(U64,2,U64),1<<64)
        self.assertEqual(saturated_mul(1<<64,0,U64),0)
        self.assertEqual(saturated_add(4,5,9),9)
        self.assertEqual(saturated_mul(4,3,10),11)

    def test_atomic_stop_and_no_partial_debit(self):
        stage=[None];m=Meter(limits(2,2),limits(2,2),host_check=lambda:stage[0])
        m.charge(1,1)
        stage[0]='I_HOST';self.code('I_HOST',lambda:m.charge(2,2))
        stage[0]=None;self.code('I_WORK',lambda:m.charge(2,2))
        self.code('I_MEMORY',lambda:m.charge(1,2))
        self.assertEqual((m.spent,m.allocated),(1,1))
        m.charge(1,1);self.assertEqual((m.spent,m.allocated),(2,2))
        self.code('I_WORK',lambda:m.charge(1,0))
        # Exact expiry, with zero prior counters on failed first event.
        ns=[0]; t=Meter(limits(t=1),limits(t=1),clock=lambda:ns[0]);t.start(0,0,0,0,0)
        ns[0]=999999;t.check();ns[0]=1000000
        e=self.code('I_TIME',t.check,'report');self.assertEqual(e.phase,'report')
        self.assertEqual(t.resources()['wall_ms'],'1')

    def test_all_instruction_costs(self):
        # Independently listed B3 fixed W; frame, MAKE, BUILTIN and EQ/NE have
        # data-dependent terms covered directly below.
        ones=(1,2,3,4,5,0x10,0x11,0x12,0x1a,0x1b,0x1c,0x1d,0x20,0x21,0x22,0x23,0x33)
        twos=(6,7,0x13,0x41);threes=(0x14,0x15)
        covered=set()
        for ops,w in [(ones,1),(twos,2),(threes,3)]:
            for op in ops:self.assertEqual(instruction_cost(op),(w,0));covered.add(op)
        self.assertEqual(instruction_cost(0x40),(3,256));covered.add(0x40)
        a=L.known('string','中'*11);b=L.unknown('string')
        self.assertEqual(payload(a),33);self.assertEqual(payload(b),0)
        for op in (0x18,0x19):self.assertEqual(instruction_cost(op,[a,b]),(3,0));covered.add(op)
        values=[L.known('i64',1),L.known('i64',2),L.unknown('i64')]
        for kind,W in [('list',6),('set',9)]:
            self.assertEqual(instruction_cost(0x30,values,make_kind=kind,make_n=3),(W,96))
        self.assertEqual(instruction_cost(0x30,[],make_kind='map',make_n=0),(2,32))
        self.assertEqual(instruction_cost(0x30,values[:2],make_kind='map',make_n=1),(4,80));covered.add(0x30)
        m=L.make('map<i64,i64>',values[:2])
        self.assertEqual(payload(m),48);self.assertEqual(item_count(m),1)
        self.assertEqual(instruction_cost(0x31,[m,values[0]],builtin_id=0x21),(6,0))
        self.assertEqual(instruction_cost(0x31,[a],builtin_id=0x11),(5,65))
        self.assertEqual(instruction_cost(0x31,[a,b],builtin_id=0x13),(5,65))
        self.assertEqual(instruction_cost(0x31,[L.unknown('list<i32>')],builtin_id=0x10),(3,0));covered.add(0x31)
        self.assertEqual(instruction_cost(0x32,values,callee_locals=4,callee_stack=3),(5,176));covered.add(0x32)
        self.assertEqual(len(covered),29)
        # Each allocated event is charged before a failing operation; no refunds.
        meter=Meter(limits(20,500),limits(20,500));meter.instruction(0x14,values[:2],function=3,pc=17)
        self.assertEqual((meter.spent,meter.allocated),(3,0))
        self.code('I_MEMORY',lambda:meter.instruction(0x32,values,callee_locals=256,callee_stack=256,function=3,pc=18),'arlb/code',3,18)
        self.assertEqual((meter.spent,meter.allocated),(3,0))


class HostFaults(unittest.TestCase):
    def test_small_hard_stops_and_recovery(self):
        # Targets are independent. A common 800ms cutoff was reproduced as
        # I_TIME before the output-limit probe, not a failure of I_OUTPUT.
        # Preserve 800ms for true timeout/cancel and every non-time target
        # unchanged (96MiB AS, 4096-byte cap, 1M steps); only give non-time
        # probes/recovery an independent finite 6000ms wall allowance.
        timer=HostLimits(800,96*1024*1024,1_000_000,max_output_bytes=4096)
        other=HostLimits(6000,96*1024*1024,1_000_000,max_output_bytes=4096)
        def fault(job,code,host=other,cancel=None,validate=None):
            r=run_supervised(_worker,json.dumps({'mode':job}).encode(),host,cancel=cancel,validate=validate)
            context=(job,code,r.diagnostic,r.wall_ms,r.peak_bytes)
            self.assertIsNone(r.payload,context);self.assertIsNotNone(r.diagnostic,context)
            self.assertEqual(r.diagnostic['code'],code,context)
            self.assertIsNone(r.failure_resources()['work']);self.assertIsNone(r.failure_resources()['memory'])
        fault('memory','I_HOST');fault('wait','I_TIME',host=timer);fault('output','I_OUTPUT');fault('steps','I_HOST')
        now=time.monotonic();fault('wait','I_HOST',host=timer,cancel=lambda:time.monotonic()-now>=0.15)
        for v,h,code in [(_validate_timeout,timer,'I_TIME'),(_validate_reject,other,'I_OUTPUT')]:
            r=run_supervised(_fake_worker,b'x',h,validate=v)
            self.assertIsNone(r.payload);self.assertIsNotNone(r.diagnostic,(v.__name__,r.wall_ms))
            self.assertEqual(r.diagnostic['code'],code,(v.__name__,r.diagnostic,r.wall_ms,r.peak_bytes))
        ok=run_supervised(_fake_worker,b'x',other)
        self.assertEqual(ok.payload,b'{}',(ok.diagnostic,ok.wall_ms,ok.peak_bytes));self.assertIsNone(ok.diagnostic)
        self.assertGreater(ok.peak_bytes or 0,0)


class VMAnchors(unittest.TestCase):
    def assert_budget(self,raw,snapshot,project,row):
        e=row['expect'];out=execute(raw,snapshot,policy(project,w=row['work'],m=row.get('memory','1048576')))
        got={'allocated':out['resources']['memory'],'spent':out['resources']['work'],
             'code':out['diagnostic']['code'] if out['diagnostic'] else None,
             'overall':out['overall'],'rule_count':len(out['rules'])}
        self.assertEqual(got,e,row.get('id'))

    def test_worst_instruction_saturation_real_dag(self):
        from arl6.g2.compiler import compile_source
        from arl6.g2.verifier import verify
        p=read_json('project.json');p['fields']=[]
        src=('arl 0.6; fn heavy()->bool {'+''.join('for a%d in list[1] limit 4096 {'%i for i in range(8))+
             '}'*8+'return true;} rule check { when yes: heavy() result normal reason "ok"; '
             'otherwise result abnormal reason "no"; uncertain result unknown reason "maybe"; evidence []; }').encode()
        p['modules'][0]['digest']=data.digest(src)
        raw=compile_source(p,{p['entry']:src});checked=verify(raw)
        self.assertEqual(worst_instruction_bound(checked,U64),1<<64)
        self.assertEqual(worst_instruction_bound(checked,1000),1001)
        self.assertEqual(worst_instruction_bound(verify(raw_minimal()),1000),2)

    def test_nine_frozen_budget_rows(self):
        raw=raw_minimal();project=read_json('project.json');snap=read_json('snapshot.json')
        self.assertEqual((len(raw),len(data.canonical(snap))),(1083,300))
        rows=read_json('budget.json');self.assertEqual(len(rows),9)
        for row in rows:self.assert_budget(raw,snap,project,row)

    def test_conflict_four_cutoffs(self):
        x=read_json('conflict-budget-anchor.json');raw=bytes.fromhex(x['arlb_hex']);snap=x['snapshot']
        meta=json.loads(raw[32:32+int.from_bytes(raw[12:16],'little')]);project=meta['project']
        self.assertEqual((len(raw),len(data.canonical(snap))),(1199,172))
        # Independent B3/B5 arithmetic: 44 start, 3 rule, twice (2 frame+1 CONST+1 RET)=8;
        # both true branches → merge cost3 then conflict, never charge summary.
        for w,spent,code in [(55,55,'I_WORK'),(57,55,'I_WORK'),(58,58,'E_CONFLICT'),(59,58,'E_CONFLICT')]:
            self.assert_budget(raw,snap,project,{'id':str(w),'work':str(w),'expect':{
                'allocated':'6907','spent':str(spent),'code':code,'overall':'unknown','rule_count':1}})

    def test_f04_every_next(self):
        from arl6.g2.compiler import compile_source
        row=next(json.loads(line) for line in (R/'source.jsonl').read_text(encoding='utf-8').splitlines()
                 if json.loads(line)['id']=='S5-100full')
        p=row['project'];snap=row['snapshot'];raw=compile_source(p,{p['entry']:row['source'].encode('utf-8')})
        # Per independent source lowering: begin=1+ceil((A+S)/32);
        # rule3 + predicate entry2 + READ2 + CALL3 + CONST1/INIT1 + LOAD1/FOR3
        # + body(LOAD/CONST/ADD/STORE=4) before first NEXT; next event costs2.
        start=1+ceil32(len(raw)+len(data.canonical(snap)))
        for j in range(1,101):
            w=start+20+6*(j-1);out=execute(raw,snap,policy(p,w=w))
            e=out['diagnostic'];self.assertEqual((e['code'],e['function'],e['pc']),('I_WORK',0,29),j)
            self.assertEqual((out['resources']['work'],out['rules'][0]['coverage'][0]['done']),(str(w),j-1),j)
            self.assertEqual(out['overall'],'unknown')
        out=execute(raw,snap,policy(p));self.assertEqual(out['overall'],'normal')
        self.assertEqual(out['rules'][0]['coverage'][0]['done'],100)

    def test_f05_invalid_then_actual_minimal_after_failures(self):
        p=read_json('project.json');snap=read_json('snapshot.json');raw=raw_minimal()
        # Faults keep the original deliberately tight 1200 ms watchdog.
        # Recovery verifies logical/report correctness, not a sub-1.2-second
        # performance guarantee (fresh spawn and schema imports may be delayed
        # by the other full-gate tests). Use the same physical AS, input/output,
        # step and project budgets with a separate finite recovery deadline.
        host=HostLimits(1200,96*1024*1024,1_000_000,max_output_bytes=4096)
        recovery=HostLimits(6000,96*1024*1024,1_000_000,max_output_bytes=4096)
        def vm_job(r):return data.canonical({'mode':'vm','raw':r.hex(),'snapshot':snap,'policy':policy(p)})
        bad=run_supervised(_worker,vm_job(raw[:-1]),recovery)
        self.assertIsNotNone(bad.diagnostic,('malformed artifact',bad.wall_ms))
        self.assertEqual(bad.diagnostic['code'],'B_FORMAT',(bad.diagnostic,bad.wall_ms,bad.peak_bytes));self.assertIsNone(bad.payload)
        for mode,code,cancelled in [('memory','I_HOST',False),('wait','I_TIME',False),('wait','I_HOST',True),('output','I_OUTPUT',False)]:
            now=time.monotonic()
            cancel=(lambda:time.monotonic()-now>=0.15) if cancelled else None
            stop=run_supervised(_worker,data.canonical({'mode':mode}),host,cancel=cancel)
            self.assertIsNotNone(stop.diagnostic,(mode,code,stop.wall_ms))
            self.assertEqual(stop.diagnostic['code'],code,(mode,stop.diagnostic,stop.wall_ms,stop.peak_bytes));self.assertIsNone(stop.payload)
            ok=run_supervised(_worker,vm_job(raw),recovery)
            self.assertIsNone(ok.diagnostic,(mode,ok.diagnostic,ok.wall_ms,ok.peak_bytes));out=json.loads(ok.payload)
            self.assertEqual((out['overall'],out['resources']['work'],out['resources']['memory']),('normal','57','7511'))


if __name__=='__main__':unittest.main()
