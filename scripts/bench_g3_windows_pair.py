#!/usr/bin/env python3
"""Short same-machine Windows T3 calibration (real pinned old Rust required).

No speedup ratio: old whole supervised frame includes native process/bridge;
new candidate stage measurements are in one Python process with the same
synthetic input. Windows physical supervision of G2/G3 is a separate gate.
"""
import argparse, ctypes, hashlib, json, os, platform, struct, sys, time
from pathlib import Path
from math import ceil
from time import perf_counter_ns as ns

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))


def wire(o):return json.dumps(o,sort_keys=True,ensure_ascii=False,separators=(',',':'),allow_nan=False).encode('utf-8')
def h(b):return 'sha256:'+hashlib.sha256(b).hexdigest()
def stats(v):
    s=sorted(v)
    return {'count':len(s),'p50_ns':s[ceil(.50*len(s))-1],'p95_ns':s[ceil(.95*len(s))-1],'p99_ns':s[ceil(.99*len(s))-1],'max_ns':s[-1]} if s else {'count':0}


def affinity():
    k=ctypes.WinDLL('kernel32',use_last_error=True);k.GetCurrentProcess.restype=ctypes.c_void_p
    p=k.GetCurrentProcess();m=ctypes.c_size_t();system=ctypes.c_size_t()
    k.GetProcessAffinityMask.argtypes=[ctypes.c_void_p,ctypes.POINTER(ctypes.c_size_t),ctypes.POINTER(ctypes.c_size_t)]
    k.SetProcessAffinityMask.argtypes=[ctypes.c_void_p,ctypes.c_size_t]
    if not k.GetProcessAffinityMask(p,ctypes.byref(m),ctypes.byref(system)):return {'set':False,'error':'get affinity failed'}
    old=m.value;bit=old & -old
    if not bit or not k.SetProcessAffinityMask(p,bit):return {'set':False,'original':old,'error':'set affinity failed'}
    if not k.GetProcessAffinityMask(p,ctypes.byref(m),ctypes.byref(system)) or m.value!=bit:return {'set':False,'original':old,'error':'verify affinity failed'}
    return {'set':True,'original':old,'selected':bit,'system':system.value}


def working_set():
    # Only the current trusted benchmark process: not the old native child.
    class PMC(ctypes.Structure):
        _fields_=[('cb',ctypes.c_ulong),('PageFaultCount',ctypes.c_ulong)]+[(s,ctypes.c_size_t) for s in ('PeakWorkingSetSize','WorkingSetSize','QuotaPeakPagedPoolUsage','QuotaPagedPoolUsage','QuotaPeakNonPagedPoolUsage','QuotaNonPagedPoolUsage','PagefileUsage','PeakPagefileUsage')]
    x=PMC();x.cb=ctypes.sizeof(x);k=ctypes.WinDLL('kernel32');k.GetCurrentProcess.restype=ctypes.c_void_p
    ps=ctypes.WinDLL('psapi');ps.GetProcessMemoryInfo.argtypes=[ctypes.c_void_p,ctypes.POINTER(PMC),ctypes.c_ulong]
    if not ps.GetProcessMemoryInfo(k.GetCurrentProcess(),ctypes.byref(x),x.cb):return None
    return {'working_set_bytes':x.WorkingSetSize,'peak_working_set_bytes':x.PeakWorkingSetSize,'process_commit_bytes':x.PagefileUsage}


def candidate(row):
    from arl6 import data
    from arl6.g2 import compiler,verifier,host,vm,report
    c=row['candidate'];p=c['project'];src={p['entry']:c['source'].encode()};snap=data.canonical(c['snapshot'])
    policy={'mode':'test','decision_ms':'1010','database':p['database'],'grants':[list(x) for x in sorted(data.requested_grants(p))],'limits':dict(p['budget'])}
    m={};start=ns()
    def timed(k,f):
        t=ns();v=f();m[k]=ns()-t;return v
    raw=timed('compile_ns',lambda:compiler.compile_source(data.canonical(p),src));checked=timed('verify_ns',lambda:verifier.verify(raw))
    auth=timed('authorize_ns',lambda:host.authorize(checked,policy));bound=timed('projection_ns',lambda:auth.bind_snapshot(snap))
    out,commit=timed('vm_ns',lambda:vm.run_managed(bound));r=timed('report_build_ns',lambda:report.build(bound,out,commit=commit));b=timed('report_serialize_ns',lambda:report.bytes_report(r));m['total_ns']=ns()-start
    report.validate_report(b)
    n=row['expect']['normal'];ids=[z['id'] for z in p['rules']]
    valid=(r['overall']=='normal' and r['status']=='completed' and len(r['rules'])==n and [z['id'] for z in r['rules']]==ids
           and all(z['verdict']=='normal' and z['status']=='completed' and z['refs']==['flag'] and z['reads']==['flag'] and z['tests']==[{'label':'yes','truth':'T'}] for z in r['rules'])
           and len(r['evidence'])==1 and r['evidence'][0]['reason']=='known' and r['evidence'][0]['key']=='flag' and [x['ref'] for x in r['evidence'][0]['rows']]==['E0001'] and r['as_of_ms']=='1010')
    logic={k:v for k,v in r.items() if k!='resources'};logic['resources']={k:r['resources'][k] for k in ('limits','work','memory')}
    return dict(m,valid=valid,logic_sha=h(wire(logic)),artifact_sha=h(raw),artifact_bytes=len(raw),report_bytes=len(b),
                work=r['resources']['work'],memory=r['resources']['memory'],rules=len(r['rules']),current_process=working_set())


def main():
    p=argparse.ArgumentParser();p.add_argument('--output',required=True);p.add_argument('--pairs',type=int,default=5);a=p.parse_args()
    if not 1<=a.pairs<=10:raise SystemExit('bounded pair count required')
    if sys.platform!='win32':raise SystemExit('Windows pinned native runtime only; no fallback')
    from arl6.compat import legacy_wire
    from arl6._legacy_bridge import EXE,EXE_PIN
    if not EXE.is_file() or hashlib.sha256(EXE.read_bytes()).hexdigest()!=EXE_PIN:raise SystemExit('pinned native old exe missing/changed')
    refs={x['id']:x for x in (json.loads(l) for l in (ROOT/'review-original'/'dual.jsonl').read_bytes().splitlines()) if x['id'] in ('bench-1','bench-128')}
    lock=affinity();result={'classification':'same-machine short functional/time calibration, not full T3 and no speedup ratio; old whole native supervised frame vs new in-process staged compile/run',
        'platform':platform.platform(),'processor':os.environ.get('PROCESSOR_IDENTIFIER'),'python':sys.version,'optimization':sys.flags.optimize,
        'affinity':lock,'power_mode':None,'concurrency':1,'old_native_EXE_sha256':EXE_PIN,'new_impl_file_sha256':{str(f.relative_to(ROOT)):h(f.read_bytes()) for f in sorted((ROOT/'arl6').rglob('*.py'))},
        'requested_pairs_per_group':a.pairs,'warmup_pairs_per_group':1,'formal_T3_pass':False,'old_native_child_peak_available':False,'groups':{}}
    bad=0
    for name in ('bench-1','bench-128'):
        d=json.loads((ROOT/'fixtures/r3'/f'{name}.json').read_bytes());old=d['legacy'];raws=[wire(old['registry']),old['policy'].encode(),wire(old['evidence'])];frame=struct.pack('>III',*(len(x) for x in raws))+b''.join(raws)
        frozen=refs[name];group={'frame_sha':h(frame),'expected_old_wire_sha':frozen['rust'],'samples':[],'warmup':[]};result['groups'][name]=group
        base=None
        for i in range(a.pairs+1):
            pair={'pair':i,'old':None,'candidate':None};order=('old','candidate') if i%2==0 else ('candidate','old')
            for side in order:
                try:
                    if side=='old':
                        t=ns();reply=legacy_wire(frame,mode='--text5',backend='rust');elapsed=ns()-t;o=json.loads(reply)
                        pair[side]={'whole_supervised_frame_ns':elapsed,'valid':h(frame)==frozen['frame'] and h(reply)==frozen['rust'] and o['error_code'] is None and o['counts']['baseline_met']==d['expect']['baseline_met'] and o['skipped']==d['expect']['skipped'],'report_sha':h(reply),'report_bytes':len(reply),'frame_bytes':len(frame),'native_backend':'rust-pinned-windows'}
                    else:
                        x=candidate(d)
                        if base is None:base=x['logic_sha']
                        if x['logic_sha']!=base:x['valid']=False
                        pair[side]=x
                except Exception as e:pair[side]={'valid':False,'exception_class':type(e).__name__}
            if not pair['old']['valid'] or not pair['candidate']['valid']:bad+=1
            group['warmup' if i==0 else 'samples'].append(pair)
        for side,timing in [('old','whole_supervised_frame_ns'),('candidate','total_ns')]:
            group[side+'_stats']=stats([x[side][timing] for x in group['samples'] if timing in x[side]])
    result['invalid_pairs']=bad;result['completed_pairs']=2*a.pairs;result['current_process_memory']=working_set();result['comparison_speedup_ratio']=None
    Path(a.output).write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n',encoding='utf-8')
    print(json.dumps({'invalid_pairs':bad,'groups':{k:{'old':v['old_stats'],'candidate':v['candidate_stats']} for k,v in result['groups'].items()},'affinity':lock},ensure_ascii=False))
    return 2 if bad or not lock['set'] else 0

if __name__=='__main__':raise SystemExit(main())
