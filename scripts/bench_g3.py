#!/usr/bin/env python3
"""T3 synthetic stage-local benchmark. Explicit kernel affinity and bounded cases.

Never calls an observation adapter or signs with production keys. An explicit
implementation root differentiates a frozen G2 candidate from final G3.
"""
from __future__ import annotations
import argparse, hashlib, json, os, platform, resource, statistics, sys, time
from pathlib import Path
from collections import Counter
from math import ceil
from time import perf_counter_ns as ns

HERE=Path(__file__).resolve().parents[1]
MIB=1024*1024


def J(obj):return json.dumps(obj,ensure_ascii=False,sort_keys=True,separators=(',',':')).encode('utf-8')
def H(raw):return 'sha256:'+hashlib.sha256(raw).hexdigest()
def read(path):return json.loads(path.read_bytes())
def monotonic():return time.monotonic_ns()

def implementation(root):
    root=Path(root).resolve()
    if not (root/'arl6'/'g2'/'compiler.py').is_file():raise ValueError('ARL implementation root required')
    sys.path.insert(0,str(root))
    import arl6
    if not Path(arl6.__file__).resolve().is_relative_to(root):raise RuntimeError('loaded implementation mismatch')
    return root


def manifest(root,package='arl6'):
    # Hash actual immutable source implementation and effective fixture files.
    root=Path(root)
    paths=sorted(p for p in (root/package).rglob('*.py') if p.is_file())
    fixtures=[root/'fixtures/r3'/n for n in ('bench-1.json','bench-128.json','source.jsonl','project.json','minimal.arl','minimal.arlb.hex','snapshot.json','policy.test.json')]
    paths+=fixtures
    records={str(p.relative_to(root)):H(p.read_bytes()) for p in paths}
    return {'digest':H(J(records)),'files':records}


def metrics():
    d={}; status=Path('/proc/self/status')
    if status.is_file():
        for l in status.read_text().splitlines():
            if l.startswith(('VmRSS:','VmHWM:','VmSize:','VmData:','Threads:')):
                k,val=l.split(':',1);parts=val.split();d[k]=int(parts[0])*(1024 if parts[-1]=='kB' else 1)
    d['ru_maxrss_bytes']=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss*1024
    d['fds']=len(list(Path('/proc/self/fd').iterdir()))
    return d


def telemetry(cpu):
    fields={}
    try:
        for line in Path('/proc/stat').read_text().splitlines():
            if line.startswith('cpu'+str(cpu)+' '):fields['cpu_ticks']=list(map(int,line.split()[1:]));break
        fields['loadavg']=list(os.getloadavg())
        # Process CPU time and system committed memory are measurements, not W/M.
        fields['self_cpu_ns']=time.process_time_ns()
        for l in Path('/proc/meminfo').read_text().splitlines():
            if l.startswith(('MemAvailable:','Committed_AS:','CommitLimit:')):
                k,v=l.split(':',1);fields[k+'_bytes']=int(v.split()[0])*1024
    except OSError: pass
    return fields


def env_info(cpu):
    cpuinfo=Path('/proc/cpuinfo').read_text().splitlines()
    name=next((x.split(':',1)[1].strip() for x in cpuinfo if x.startswith('model name')),None)
    freq=Path('/sys/devices/system/cpu/cpu%d/cpufreq/scaling_governor'%cpu)
    ram=next(int(x.split()[1])*1024 for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemTotal:'))
    return {'platform':platform.platform(),'uname':list(os.uname()),'python':sys.version,'cpu_model':name,
            'affinity':sorted(os.sched_getaffinity(0)),'target_cpu':cpu,'logical_ram_bytes':ram,
            'governor':freq.read_text().strip() if freq.is_file() else None,
            'hashseed':os.environ.get('PYTHONHASHSEED'),'page_size':os.sysconf('SC_PAGE_SIZE'),
            'optimization':sys.flags.optimize,'performance_scope':'process-local; no exclusive host guarantee; per-core load sampled',
            'filesystem':os.statvfs(HERE).f_bsize,'cpu_count':os.cpu_count()}


def pin(cpu,memory_mib=256):
    before=sorted(os.sched_getaffinity(0))
    if cpu not in before:raise RuntimeError('chosen CPU unavailable')
    os.sched_setaffinity(0,{cpu})
    soft,hard=resource.getrlimit(resource.RLIMIT_AS)
    cap=memory_mib*MIB
    for x in (soft,hard):
        if x!=resource.RLIM_INFINITY:cap=min(cap,x)
    resource.setrlimit(resource.RLIMIT_AS,(cap,cap))
    return {'affinity_before':before,'memory_address_space_bytes':cap,'cpu':cpu}


class JsonLines:
    def __init__(self,path):
        self.path=Path(path);self.file=self.path.open('x',encoding='utf-8')
    def add(self,row,flush=True):
        self.file.write(J(row).decode()+'\n')
        if flush:self.file.flush()
    def close(self):self.file.close()


def atom(path,obj):
    path=Path(path);tmp=path.with_name(path.name+'.pending')
    with tmp.open('x',encoding='utf-8') as f:f.write(json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2)+'\n');f.flush();os.fsync(f.fileno())
    os.replace(tmp,path)


class Workload:
    def __init__(self,root,name):
        from arl6 import data
        self.name=name;self.fixture_root=root/'fixtures/r3'
        if name in ('bench-1','bench-128'):
            d=read(self.fixture_root/(name+'.json'));r=d['candidate'];self.expected=d['expect']
            self.expect={'status':'completed','overall':'normal'}
        elif name=='minimal':
            r={'project':read(self.fixture_root/'project.json'),'snapshot':read(self.fixture_root/'snapshot.json'),
               'source':(self.fixture_root/'minimal.arl').read_text(encoding='utf-8')};self.expected={'normal':1};self.expect={'status':'completed','overall':'normal'}
        else:
            r=next(json.loads(l) for l in (self.fixture_root/'source.jsonl').read_bytes().splitlines() if json.loads(l)['id']==name)
            self.expected=None;self.expect=r['expect']
        self.project=r['project'];self.snapshot=r['snapshot'];self.source=r.get('sources') or {self.project['entry']:r['source']}
        self.src={p:t.encode('utf-8') for p,t in self.source.items()}
        self.pb=data.canonical(self.project);self.sb=data.canonical(self.snapshot)
        self.policy={'mode':'test','decision_ms':'1010','database':self.project['database'],
                     'grants':[list(g) for g in sorted(data.requested_grants(self.project))],
                     'limits':dict(self.project['budget'])}
        self.policy_bytes=data.canonical(self.policy)
        self.input_identity={'project':H(self.pb),'snapshot':H(self.sb),'source':{p:H(t) for p,t in self.src.items()},'policy':H(self.policy_bytes)}
        self.artifact=None;self.expected_logic=None;self.setup_ns=None

    def setup(self):
        from arl6.g2.compiler import compile_source
        t=ns();self.artifact=compile_source(self.pb,self.src);self.setup_ns=ns()-t
        return self.artifact

    def one(self,*,compile_each=False):
        """Time actual stages; validation of result occurs after stamps."""
        from arl6.g2 import verifier,host,vm,report,compiler
        from arl6.errors import ArlError
        from arl6 import data
        t0=ns(); stages={};a=self.artifact;bound=None;out=None;blob=None
        try:
            if compile_each:
                t=ns();a=compiler.compile_source(self.pb,self.src);stages['compile_ns']=ns()-t
            if a is None:raise RuntimeError('workload setup required')
            # Fixed bytes already resident; no fake I/O or acquisition metric.
            t=ns();v=verifier.verify(a);stages['verify_ns']=ns()-t
            t=ns();auth=host.authorize(v,self.policy);stages['authorize_ns']=ns()-t
            t=ns();bound=auth.bind_snapshot(self.sb);stages['projection_ns']=ns()-t
            t=ns();outcome,finish=vm.run_managed(bound);stages['vm_ns']=ns()-t
            t=ns();out=report.build(bound,outcome,commit=finish);stages['report_build_ns']=ns()-t
            t=ns();blob=report.bytes_report(out);stages['report_serialize_ns']=ns()-t
        except ArlError as e:
            # Record failed fixture phases without pretending an unrun stage cost.
            t=ns();out=report.failure(e);blob=report.bytes_report(out);stages['failure_report_ns']=ns()-t
        total=ns()-t0
        # Correctness check outside timing, using independently declared expectations.
        report.validate_report(blob)
        validity=self.validate(out)
        logic={k:v for k,v in out.items() if k!='resources'}
        logic['resources']={k:out['resources'][k] for k in ('work','memory','limits')}
        fingerprint=H(J(logic));
        if self.expected_logic is None:self.expected_logic=fingerprint
        elif self.expected_logic!=fingerprint:validity.append('logic-fingerprint-drift')
        if self.artifact is not None and a!=self.artifact:validity.append('artifact-drift')
        return {'case':self.name,'total_ns':total,**stages,'valid':not validity,'violations':validity,
                'overall':out['overall'],'status':out['status'],'code':None if out['diagnostic'] is None else out['diagnostic']['code'],
                'work':out['resources']['work'],'memory':out['resources']['memory'],'rules':len(out['rules']),
                'artifact_bytes':len(a) if a else None,'report_bytes':len(blob),'logic_sha':fingerprint,
                'snapshot_bytes':len(self.sb),'source_bytes':sum(map(len,self.src.values()))}

    def validate(self,r):
        problems=[];e=self.expect
        for k in ('status','overall','scope'):
            if k in e and r.get(k)!=e[k]:problems.append(k)
        code=None if r['diagnostic'] is None else r['diagnostic']['code']
        if e.get('code')!=code:problems.append('diagnostic.code')
        if self.expected is not None:
            n=self.expected['normal'];rules=r['rules']
            if len(rules)!=n or any(x['status']!='completed' or x['verdict']!='normal' or x['reads']!=['flag'] or x['refs']!=['flag'] for x in rules):problems.append('verdict/read/static-evidence')
            if [x['key'] for x in r['evidence']]!=['flag'] or [x['reason'] for x in r['evidence']]!=['known']:problems.append('evidence')
        for k in ('done','selected','total'):
            if k in e:
                actual=[cov[k] for v in r['rules'] for cov in v['coverage']]
                if actual!=[e[k]]:problems.append('coverage.'+k)
        return problems


def run_soak(args):
    root=implementation(args.impl_root);env=pin(args.cpu,args.memory_mib);man=manifest(root)
    cases=[Workload(root,'bench-1'),Workload(root,'bench-128')]
    for c in cases:c.setup()
    begin=monotonic();started=time.time_ns();log=JsonLines(args.output)
    log.add({'kind':'header','stage':args.stage,'implementation':str(root.name),'manifest':man,'environment':env_info(args.cpu),'regulator':env,
             'requested_seconds':args.seconds,'interval_ms':args.interval_ms,'begin_monotonic_ns':begin,'begin_utc_epoch_ns':started,
             'cases':{c.name:dict(identity=c.input_identity,setup_compile_ns=c.setup_ns,artifact=H(c.artifact)) for c in cases},'metrics':metrics(),'telemetry':telemetry(args.cpu)})
    i=0;valid=0;faults=0;first_fail=None
    interval=args.interval_ms*1_000_000
    try:
        while monotonic()-begin<args.seconds*1_000_000_000:
            c=cases[1] if i%100==99 else cases[0]
            t=monotonic();rec=c.one();rec.update(kind='sample',index=i+1,elapsed_ns=t-begin)
            if rec['valid']:valid+=1
            else:
                faults+=1
                if first_fail is None:first_fail=rec
            i+=1;log.add(rec)
            if i%100==0:log.add({'kind':'checkpoint','index':i,'elapsed_ns':monotonic()-begin,'valid':valid,'faults':faults,'metrics':metrics(),'telemetry':telemetry(args.cpu)})
            until=begin+i*interval
            time.sleep(max(0,min((until-monotonic())/1e9,(begin+args.seconds*1e9-monotonic())/1e9)))
        # A final independently frozen minimal sample, as T3 requires.
        minimum=Workload(root,'minimal');minimum.setup();last=minimum.one()
        changed=manifest(root)['digest']!=man['digest']
        elapsed=monotonic()-begin
        summary={'kind':'summary','stage':args.stage,'elapsed_ns':elapsed,'completed_batches':i,'valid_batches':valid,'invalid_batches':faults,'first_invalid':first_fail,
                 'minimum_recheck':last,'manifest_unchanged':not changed,'metrics':metrics(),'telemetry':telemetry(args.cpu),
                 'eligible_duration':elapsed>=args.seconds*1_000_000_000,'one_hour_evidence':elapsed>=3600*1_000_000_000,
                 'correct_completed':faults==0 and last['valid'] and not changed,
                 'formal_performance_pass':False}
        log.add(summary);atom(str(args.output)+'.summary.json',summary)
        print(json.dumps(summary,ensure_ascii=False),flush=True)
        return 0 if summary['correct_completed'] and summary['eligible_duration'] else 2
    finally:log.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('mode',choices=['soak']);p.add_argument('--impl-root',required=True);p.add_argument('--stage',required=True)
    p.add_argument('--cpu',type=int,required=True);p.add_argument('--memory-mib',type=int,default=256);p.add_argument('--output',required=True)
    p.add_argument('--seconds',type=int,default=3600);p.add_argument('--interval-ms',type=int,default=1000)
    a=p.parse_args()
    if not 1<=a.seconds<=7200 or not 1<=a.interval_ms<=60000:raise SystemExit('bounded duration/interval required')
    return run_soak(a)

if __name__=='__main__':raise SystemExit(main())
