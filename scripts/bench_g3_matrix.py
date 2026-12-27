#!/usr/bin/env python3
"""T3 interleaved cold/hot and 10000-batch calibrated Linux measurements.

Each case uses exact synthetic project/source/policy/snapshot bytes derived from
frozen fixtures. There is no collection, cryptography or signing in this G2
stage. The caller supplies a frozen implementation root; never substitute a
working tree whose identity changes during a run.
"""
from __future__ import annotations
import argparse, json, os, resource, subprocess, sys, tempfile, time
from collections import Counter, defaultdict
from pathlib import Path
from math import ceil
from time import perf_counter_ns as ns

from bench_g3 import (J,H,read,metrics,telemetry,env_info,pin,implementation,manifest,
                      JsonLines,atom,Workload,monotonic)

CASES=('bench-1','bench-128','S5-120full','S5-120sample','S1-round1','M4-6','M4-partial')


def digest_logic(out):
    logic={k:v for k,v in out.items() if k!='resources'}
    logic['resources']={k:out['resources'][k] for k in ('work','memory','limits')}
    return H(J(logic))


def prepare(root,folder,cases):
    desc={}
    t0=ns()
    for name in cases:
        w=Workload(root,name);asset=w.setup();base=Path(folder)/name;base.mkdir()
        (base/'project.json').write_bytes(w.pb);(base/'snapshot.json').write_bytes(w.sb)
        (base/'policy.json').write_bytes(w.policy_bytes)
        for i,(p,b) in enumerate(sorted(w.src.items())):(base/f'source-{i}.arl').write_bytes(b)
        (base/'artifact.arlb').write_bytes(asset)
        baseline=w.one()
        if not baseline['valid']:raise RuntimeError('frozen case failed independent expectation: '+name+':'+str(baseline['violations']))
        d={'name':name,'module_paths':sorted(w.src),'project':w.project,'expect':w.expect,
           'normal_count':w.expected,'input_identity':w.input_identity,'artifact_sha':H(asset),'artifact_bytes':len(asset),
           'setup_compile_ns':w.setup_ns,'expected_logic_sha':baseline['logic_sha'],
           'collect_items':sum(len(r['value']) for r in w.snapshot['rows'] if isinstance(r.get('value'),list))}
        desc[name]=d
        (base/'descriptor.json').write_bytes(J(d))
    return desc,ns()-t0


class Batch:
    def __init__(self,folder,name):
        self.folder=Path(folder)/name; self.name=name;self.d=read(self.folder/'descriptor.json')

    def run(self,compile_each=True):
        from arl6 import data
        from arl6.errors import ArlError
        from arl6.g2 import compiler,verifier,host,vm,report
        marks={};start=ns();b=None;r=None;stage=None;artifact=None;bound=None;src={};pb=None;sb=None;pol=None
        def timed(key,fn):
            t=ns()
            try:return fn()
            finally:marks[key]=ns()-t
        try:
            if compile_each:
                # Exact project and source bytes were staged from immutable fixtures.
                stage='source_io'
                pb,src=timed('source_io_ns',lambda:((self.folder/'project.json').read_bytes(),{p:(self.folder/f'source-{i}.arl').read_bytes() for i,p in enumerate(self.d['module_paths'])}))
                stage='compile';artifact=timed('compile_ns',lambda:compiler.compile_source(pb,src))
            else:
                stage='artifact_io';artifact=timed('artifact_io_ns',lambda:(self.folder/'artifact.arlb').read_bytes())
            stage='verify';v=timed('verify_ns',lambda:verifier.verify(artifact))
            stage='policy_io';pol=timed('policy_io_ns',lambda:(self.folder/'policy.json').read_bytes())
            stage='authorize';auth=timed('authorize_ns',lambda:host.authorize(v,pol))
            # First timed read of authorized synthetic snapshot; no pre-authorization read.
            stage='snapshot_io';sb=timed('snapshot_io_ns',lambda:(self.folder/'snapshot.json').read_bytes())
            stage='projection';bound=timed('projection_ns',lambda:auth.bind_snapshot(sb))
            stage='vm';outcome,finish=timed('vm_ns',lambda:vm.run_managed(bound))
            stage='report_build';r=timed('report_build_ns',lambda:report.build(bound,outcome,commit=finish))
            stage='report_serialize';b=timed('report_serialize_ns',lambda:report.bytes_report(r))
        except ArlError as e:
            r=timed('failure_report_build_ns',lambda:report.failure(e))
            b=timed('failure_report_serialize_ns',lambda:report.bytes_report(r))
        elapsed=ns()-start
        # T3 post-timing comparison; never charge comparison as actual stage cost.
        reasons=[]
        try:report.validate_report(b)
        except Exception as e:reasons.append('invalid-report:'+type(e).__name__)
        try:
            fp=digest_logic(r)
            baseline_sha=self.d['expected_logic_sha']
            if fp!=baseline_sha:reasons.append('logical-receipt-mismatch')
            expect=self.d['expect'];code=None if r['diagnostic'] is None else r['diagnostic']['code']
            for k in ('status','overall','scope'):
                if k in expect and r.get(k)!=expect[k]:reasons.append(k)
            if code!=expect.get('code'):reasons.append('diagnostic.code')
            if expect.get('phase') is not None and expect['phase']!=(None if r['diagnostic'] is None else r['diagnostic']['phase']):reasons.append('diagnostic.phase')
            for k in ('done','selected','total'):
                if k in expect and [c[k] for rn in r['rules'] for c in rn['coverage']]!=[expect[k]]:reasons.append('coverage.'+k)
            n=self.d['normal_count']
            if n is not None:
                got=r['rules'];ids=[rr['id'] for rr in self.d['project']['rules']]
                if len(got)!=n['normal'] or [rr['id'] for rr in got]!=ids:reasons.append('rule order/count')
                if any(rr['status']!='completed' or rr['verdict']!='normal' or rr['refs']!=['flag'] or rr['reads']!=['flag'] or rr['tests']!=[{'label':'yes','truth':'T'}] for rr in got):reasons.append('static evidence, read, tests, verdict')
                if len(r['evidence'])!=1 or r['evidence'][0]['key']!='flag' or r['evidence'][0]['reason']!='known' or [z['ref'] for z in r['evidence'][0]['rows']]!=['E0001'] or any('value' in z for z in r['evidence'][0]['rows']):reasons.append('evidence mapping')
                if r['as_of_ms']!='1010' or r['scope']!='full':reasons.append('fixed time/scope')
            if artifact is not None and H(artifact)!=self.d['artifact_sha']:reasons.append('artifact hash')
            for a,k in ((pb,'project'),(sb,'snapshot'),(pol,'policy')):
                if a is not None and H(a)!=self.d['input_identity'][k]:reasons.append('input:'+k)
            if src and {p:H(raw) for p,raw in src.items()}!=self.d['input_identity']['source']:reasons.append('input:source')
        except Exception as e:reasons.append('projection-error:'+type(e).__name__);fp=None;code='invalid'
        return {'case':self.name,'total_ns':elapsed,**marks,'compile_each':compile_each,'status':r.get('status'),'overall':r.get('overall'),
                'code':code,'valid':not reasons,'violations':reasons,'logic_sha':fp,'stage_last':stage,
                'work':r['resources']['work'],'memory':r['resources']['memory'],'rules':len(r['rules']),'report_bytes':len(b),
                'artifact_bytes':len(artifact) if artifact else None,'source_bytes':sum(len(x) for x in src.values()) if src else None,
                'snapshot_bytes':len(sb) if sb is not None else None,'collection_items':self.d['collect_items']}


def line(x):print(J(x).decode('utf-8'),flush=True)


def worker(args):
    root=implementation(args.impl_root);env=pin(args.cpu,args.memory_mib)
    # Worker steps are measured in one process; explicit watchdog of its manager.
    batches={n:Batch(args.stage_dir,n) for n in args.cases}
    line({'kind':'worker-start','worker':args.worker,'environment':env_info(args.cpu),'regulator':env,
          'proc_metrics':metrics(),'telemetry':telemetry(args.cpu)})
    bad=0;number=0
    def sample(case,kind,i,ce):
        nonlocal bad,number
        try:out=batches[case].run(compile_each=ce)
        except Exception as e:
            out={'case':case,'valid':False,'violations':[type(e).__name__],'status':'exception','total_ns':None}
        if not out['valid']:bad+=1
        number+=1;line(dict(out,kind='sample',sample_kind=kind,worker=args.worker,ordinal=i,number=number))
    if args.worker_mode=='cold':sample(args.cases[0],'cold',args.count,True)
    elif args.worker_mode=='hot':
        for phase,n in [('warmup',args.warmup),('hot',args.count)]:
            for i in range(n):
                offset=(i+args.worker)%len(args.cases);order=args.cases[offset:]+args.cases[:offset]
                for case in order:sample(case,phase,i+1,True)
    elif args.worker_mode=='batches':
        start=monotonic()
        for i in range(args.count):
            sample(args.cases[i%len(args.cases)],'batch',i+1,False)
            if (i+1)%100==0:line({'kind':'checkpoint','number':i+1,'elapsed_ns':monotonic()-start,'worker':args.worker,'metrics':metrics(),'telemetry':telemetry(args.cpu)})
    line({'kind':'worker-end','worker':args.worker,'samples':number,'invalid':bad,'metrics':metrics(),'telemetry':telemetry(args.cpu)})
    return 2 if bad else 0


def quantile(values,rate):
    s=sorted(values)
    return s[max(0,ceil(rate*len(s))-1)] if s else None


def stats(vals):
    return {'n':len(vals),'p50':quantile(vals,.5),'p95':quantile(vals,.95),'p99':quantile(vals,.99),'max':max(vals) if vals else None}


def summarize(records):
    table={};fatal=0
    for x in records:
        if x.get('kind')!='sample' or x.get('sample_kind')=='warmup':continue
        key=x['sample_kind']+'/'+x['case'];table.setdefault(key,[]).append(x)
        if not x.get('valid'):fatal+=1
    result={}
    for k,rows in sorted(table.items()):
        stages=sorted({p for r in rows for p in r if p.endswith('_ns')})
        vals={p:[r[p] for r in rows if isinstance(r.get(p),int)] for p in stages}
        dur='cold_process_ns' if k.startswith('cold/') else 'total_ns';total=sum(vals.get(dur,[]));complete=[r for r in rows if r.get('valid') and r.get('status')=='completed']
        result[k]={'attempted':len(rows),'valid':sum(r['valid'] for r in rows),'invalid':sum(not r['valid'] for r in rows),
                   'completed':len(complete),'expected_noncompleted':sum(r.get('valid') and r.get('status')!='completed' for r in rows),
                   'statuses':dict(Counter(str(r.get('status'))+'/'+str(r.get('code')) for r in rows)),
                   'stage_ns':{p:stats(v) for p,v in vals.items()},'completed_batches_per_second':(len(complete)*1e9/total if total else None),
                   'completed_rules_per_second':(sum(r['rules'] for r in complete)*1e9/total if total else None),
                   'logical_work':sorted({str(r.get('work')) for r in rows}),'logical_memory':sorted({str(r.get('memory')) for r in rows}),
                   'report_bytes':stats([r['report_bytes'] for r in rows if 'report_bytes'in r]),'artifact_bytes':sorted({r['artifact_bytes'] for r in rows if r.get('artifact_bytes') is not None})}
    return result,fatal


def manager(args):
    root=implementation(args.impl_root);env=pin(args.cpu,max(args.memory_mib,384));initial=manifest(root)
    path=Path(args.output);log=JsonLines(path);records=[];worker_ends=[];child_failures=[];begin=monotonic()
    args.cases=tuple(args.cases)
    def write(row):log.add(row);records.append(row)
    try:
        with tempfile.TemporaryDirectory(prefix='arl-t3-') as folder:
            desc,prep_ns=prepare(root,folder,args.cases)
            write({'kind':'header','stage':args.stage,'implementation':root.name,'manifest':initial,'environment':env_info(args.cpu),'regulator':env,
                   'worker_regulator_AS_bytes':args.memory_mib*1024*1024,'cases':desc,'prep_ns':prep_ns,'cold_per_group':args.cold,
                   'hot_processes':args.hot_processes,'warmup_per_group_per_process':args.warmup,'formal_hot_per_group_per_process':args.hot_count,
                   'batches_in_one_worker':args.batches,'fresh_worker_timeout_seconds':args.worker_timeout,
                   'file_cache_state':'OS page cache not flushed (only process cold), staged input files repeatedly read; no claim of storage coldness','metrics':metrics(),'telemetry':telemetry(args.cpu)})
            def launch(mode,cases,index,count,warmup=0):
                cmd=[sys.executable,'-B',__file__,'--worker-mode',mode,'--impl-root',str(root),'--stage-dir',folder,'--cpu',str(args.cpu),
                     '--memory-mib',str(args.memory_mib),'--worker',str(index),'--count',str(count),'--warmup',str(warmup),'--cases',*cases]
                t=ns();proc=subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8',env={**os.environ,'PYTHONHASHSEED':'0'},cwd=Path(__file__).resolve().parents[1]);reply=[]
                # No heavy background processes from worker. Timeout governs the small bounded host worker itself;
                # runtime guards still independently present in every VM invocation.
                try:
                    text,err=proc.communicate(timeout=args.worker_timeout)
                except subprocess.TimeoutExpired:
                    proc.kill();text,err=proc.communicate();child_failures.append({'mode':mode,'worker':index,'cases':list(cases),'reason':'manager_timeout'})
                elapsed=ns()-t
                for raw in text.splitlines():
                    try:r=json.loads(raw)
                    except ValueError:
                        child_failures.append({'mode':mode,'worker':index,'reason':'invalid_worker_record'});continue
                    if mode=='cold' and r['kind']=='sample':r['cold_process_ns']=elapsed
                    write(r);reply.append(r)
                    if r.get('kind')=='worker-end':worker_ends.append(r)
                if proc.returncode!=0:child_failures.append({'mode':mode,'worker':index,'cases':list(cases),'reason':'returncode','code':proc.returncode,'stderr_sha':H(err.encode())})
                wanted=1 if mode=='cold' else count if mode=='batches' else (count+warmup)*len(cases)
                got=sum(x.get('kind')=='sample' for x in reply)
                write({'kind':'worker-outer','mode':mode,'worker':index,'elapsed_ns':elapsed,'expected_samples':wanted,'observed_samples':got,'telemetry':telemetry(args.cpu)})
                if got!=wanted:child_failures.append({'mode':mode,'worker':index,'reason':'missing_samples','expected':wanted,'observed':got})
            # Rotate group order across repetitions; one child at a time.
            for i in range(args.cold):
                for case in args.cases[i%len(args.cases):]+args.cases[:i%len(args.cases)]:launch('cold',[case],i,i+1)
            for i in range(args.hot_processes):launch('hot',list(args.cases),i,args.hot_count,args.warmup)
            if args.batches:launch('batches',['bench-1'] if 'bench-1' in args.cases else [args.cases[0]],0,args.batches)
            stats_table,fatal=summarize(records);changed=manifest(root)['digest']!=initial['digest']
            summary={'kind':'summary','stage':args.stage,'elapsed_ns':monotonic()-begin,'table':stats_table,'invalid_samples_excluding_warmup':fatal,
                     'all_invalid_samples':sum(r.get('kind')=='sample' and not r['valid'] for r in records),
                     'process_failures':child_failures,'worker_peak_rss':[{k:r[k] for k in ('worker','metrics','samples','invalid')} for r in worker_ends],
                     'manifest_unchanged':not changed,'raw_sample_count':sum(r.get('kind')=='sample' for r in records),'formal_performance_pass':False,
                     'criteria_frozen':False,'max_actual_RSS_bytes':max((r['metrics']['ru_maxrss_bytes'] for r in worker_ends),default=None)}
            write(summary);atom(str(path)+'.summary.json',summary)
            print(json.dumps({k:summary[k] for k in ['stage','elapsed_ns','invalid_samples_excluding_warmup','all_invalid_samples','process_failures','manifest_unchanged','raw_sample_count','max_actual_RSS_bytes']},ensure_ascii=False),flush=True)
            return 0 if not child_failures and not summary['all_invalid_samples'] and not changed else 2
    finally:log.close()


def main():
    p=argparse.ArgumentParser();p.add_argument('--impl-root',required=True);p.add_argument('--stage',default='frozen-g2-fix1');p.add_argument('--cpu',type=int,required=True)
    p.add_argument('--memory-mib',type=int,default=256);p.add_argument('--cases',nargs='+',default=list(CASES));p.add_argument('--output')
    p.add_argument('--cold',type=int,default=30);p.add_argument('--hot-processes',type=int,default=5);p.add_argument('--warmup',type=int,default=10);p.add_argument('--hot-count',type=int,default=200);p.add_argument('--batches',type=int,default=10000)
    p.add_argument('--worker-timeout',type=int,default=1800);p.add_argument('--stage-dir');p.add_argument('--worker-mode',choices=['cold','hot','batches']);p.add_argument('--worker',type=int,default=0);p.add_argument('--count',type=int,default=1)
    a=p.parse_args();return worker(a) if a.worker_mode else manager(a)

if __name__=='__main__':raise SystemExit(main())
