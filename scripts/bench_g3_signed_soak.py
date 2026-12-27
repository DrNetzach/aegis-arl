#!/usr/bin/env python3
"""One-process, fixed signed-package G3 stability laboratory: actual test route.

Use only an explicitly frozen in-process provider/implementation. New keys and
authority are restricted to this synthetic lab; synthetic decision time is
fixed for deterministic logical comparisons. This is not actual device trust,
production approval or a formal external process-tree/physical speed gate.
"""
from __future__ import annotations

import argparse
import json
import os
import tempfile
import time
from pathlib import Path
from time import perf_counter_ns as ns

from bench_g3 import (H,J,read,manifest,implementation,pin,JsonLines,metrics,
                      telemetry,env_info,atom,Workload,monotonic)
from bench_g3_matrix import digest_logic,stats


def extended_manifest(root):
    originals=manifest(root)
    extra={str(p.relative_to(root)):H(p.read_bytes()) for p in sorted((root/'arl6/g3/cms_support').glob('*')) if p.is_file()}
    # Also lock the exact synthetic trust/manifest templates.
    for n in ('manifest.unsigned.json','trust.empty.json'):
        p=root/'fixtures/r3'/n;extra[str(p.relative_to(root))]=H(p.read_bytes())
    files={**originals['files'],**extra}
    return {'files':files,'digest':H(J(files))}


def main():
    p=argparse.ArgumentParser()
    p.add_argument('--impl-root',required=True);p.add_argument('--stage',required=True)
    p.add_argument('--cpu',type=int,required=True);p.add_argument('--seconds',type=int,default=3600)
    p.add_argument('--interval-ms',type=int,default=1000);p.add_argument('--output',required=True)
    p.add_argument('--private',action='store_true')
    a=p.parse_args()
    if not 1<=a.seconds<=3600 or not 100<=a.interval_ms<=60000:raise SystemExit('bounded laboratory run')
    root=implementation(a.impl_root)
    mode=os.environ.get('ARL_G3_BACKEND')
    if mode not in ('native','oqs') or (a.private and mode!='native'):
        raise SystemExit('in-process pinned provider required, native for CMS; no fallback')
    regulator=pin(a.cpu,384)
    from arl6 import data
    from arl6.g2.supervisor import Guard
    from arl6.g3 import crypto,cms,package,trust,trust_store,loader
    man=extended_manifest(root);keys=[];log=JsonLines(a.output);fixtures=root/'fixtures/r3'
    lock_name={'native':'ARL_G3_NATIVE_SHA256','oqs':'ARL_G3_OQS_SHA256'}[mode]
    if not crypto.backend_available():log.add({'kind':'blocked','reason':'pinned provider unavailable'});log.close();return 2
    try:
        rootkey=crypto.generate_test_signing_key();keys.append(rootkey)
        signer=crypto.generate_test_signing_key();keys.append(signer)
        recipient=None
        if a.private:
            recipient=cms.generate_test_recipient_key();keys.append(recipient)
        config=trust.TrustConfig(root_public=rootkey.public_key,publishers=frozenset({'lab'}),
              max_offline_age_ms=1200,max_key_lifetime_ms=5000,test_lab=True,
              recipients=frozenset({'lab_recipient'}) if recipient else frozenset())
        body=read(fixtures/'trust.empty.json');body['root']=data.digest(rootkey.public_key)
        body['keys']=[{'kid':data.digest(signer.public_key),'subject':'lab','use':'sign','public':signer.public_key.hex(),'from_ms':'800','until_ms':'3000'}]
        if recipient:
            body['keys'].append({'kid':data.digest(recipient.public_key),'subject':'lab_recipient','use':'kem','public':recipient.public_key.hex(),'from_ms':'800','until_ms':'3000'})
        body['keys'].sort(key=lambda k:k['kid'])
        frame=trust.create_art1(body,rootkey,test_lab=True)
        with tempfile.TemporaryDirectory(prefix='arl-g3-fixed-signed-soak-') as temp:
            state=Path(temp)/'trust.json';store=trust_store.TrustStore.create(state,config,trust_store.LabWitness())
            store.accept(frame,now_ms=1010);authority=loader.LabAuthority(1010,test_lab=True)
            cases={}
            def prepare(name,protection):
                w=Workload(root,name);asset=w.setup();base=w.one()
                if not base['valid']:raise ValueError('invalid unsigned baseline')
                m=read(fixtures/'manifest.unsigned.json')
                m.update(project=w.project,artifact={'size':len(asset),'digest':data.digest(asset)},
                         signer=data.digest(signer.public_key),release=name.replace('-','')+protection,
                         protection=protection,recipient=None if protection=='plain' else data.digest(recipient.public_key))
                raw=package.create_plain(m,asset,signer,test_lab=True) if protection=='plain' else package.create_private(m,asset,signer,recipient.public_key,test_lab=True)
                auth=None if protection=='plain' else package.RecipientAuthorization('lab_recipient',recipient,data.digest(raw),2800)
                cases[(name,protection)]=(w,asset,base,raw,auth)
            for n in ('bench-1','bench-128','minimal'):
                prepare(n,'plain')
                if recipient:prepare(n,'cms1')
            logical={};counts={};times={};invalid=0;first_invalid=None
            def run(name,protection):
                w,asset,base,raw,auth=cases[(name,protection)]
                # Per-request cooperative guard and true project deadline. Process
                # RLIMIT_AS is external; runner may apply an outer 70min watchdog.
                guard=Guard(100_000_000,monotonic()+30_000_000_000)
                t=ns()
                permit=authority.permit(transport_id=data.digest(raw),policy_id=data.digest(w.policy_bytes),route='current',expires_ms=2800)
                issued=ns()
                obj=loader.evaluate(raw,w.policy_bytes,w.sb,authority=authority,permit=permit,store=store,route='current',
                    mode=protection,test_lab=True,guard=guard,recipient_authorization=auth,expected_artifact=data.digest(asset))
                returned=ns()
                b=loader.envelope_bytes(obj);end=ns()
                actual=loader.validate_envelope(b);r=actual['test_report'];fingerprint=H(J(loader.logical_envelope(actual)))
                previous=logical.setdefault((name,protection),fingerprint)
                k=name+'/'+protection
                valid=(actual['lab_committed'] is True and actual['formal_success'] is False and actual['production_approved'] is False
                       and r['status']=='completed' and r['overall']=='normal' and r['resources']['work']==base['work']
                       and r['resources']['memory']==base['memory'] and digest_logic(r)==base['logic_sha'] and fingerprint==previous
                       and actual['release_identity']['transport']==data.digest(raw) and actual['release_identity']['artifact']==data.digest(asset)
                       and actual['release_identity']['snapshot']==H(w.sb) and len(r['rules'])==len(w.project['rules']))
                # Public evidence: actual bytes/lock digests, no secret handles.
                return {'case':name,'mode':protection,'valid':valid,'overall':r['overall'],'status':r['status'],
                        'code':None if r['diagnostic'] is None else r['diagnostic']['code'],'total_ns':end-t,
                        'permit_ns':issued-t,'evaluation_ns':returned-issued,'envelope_serialize_ns':end-returned,
                        'logical_sha':fingerprint,'report_bytes':len(b),'package_bytes':len(raw),
                        'work':r['resources']['work'],'memory':r['resources']['memory'],'rules':len(r['rules']),
                        'guard_consumed':100_000_000-guard.remaining,'authority_commits':authority.commits}
            # Prime the exact package locks and prove all selected fixed cases first;
            # initial trust writes are not erased and are included as setup evidence.
            warm=[]
            for n,protection in cases:
                out=run(n,protection);warm.append(out)
            if any(not x['valid'] for x in warm):
                log.add({'kind':'blocked','reason':'signed input initial verification failed','warmup':warm})
                return 2
            begin=monotonic();start_epoch=time.time_ns();initial_state=H(state.read_bytes())
            log.add({'kind':'header','stage':a.stage,'manifest':man,'environment':env_info(a.cpu),'regulator':regulator,
                      'provider':mode,'provider_sha256':os.environ.get(lock_name),'private_included':a.private,
                      'requested_seconds':a.seconds,'interval_ms':a.interval_ms,'begin_monotonic_ns':begin,'begin_utc_epoch_ns':start_epoch,
                      'synthetic_as_of_ms':1010,'classification':'fixed synthetic lab-only, in-process guarded evaluate + measured process AS; no production and no per-request independent OS supervisor',
                      'fixed_cases':{n+'/'+k:{'artifact':H(asset),'transport':H(raw),'snapshot':H(w.sb),'policy':H(w.policy_bytes),'logical':base['logic_sha']}
                                     for (n,k),(w,asset,base,raw,_) in cases.items()},
                      'warmup':warm,'initial_state_sha':initial_state,'metrics':metrics(),'telemetry':telemetry(a.cpu)})
            i=0
            while monotonic()-begin<a.seconds*1_000_000_000:
                name='bench-128' if i%100==99 else 'bench-1'
                protection='cms1' if recipient and i%2==1 else 'plain'
                # Ensure rare bench-128 tests cover both modes when enabled.
                if recipient and name=='bench-128':protection='plain' if i%200==99 else 'cms1'
                t=monotonic();r=run(name,protection);i+=1
                r.update(kind='sample',index=i,elapsed_ns=t-begin)
                k=name+'/'+protection;g=counts.setdefault(k,{'attempted':0,'valid':0,'invalid':0,'completed_rules':0})
                g['attempted']+=1;g['valid']+=int(r['valid']);g['invalid']+=int(not r['valid'])
                if r['valid']:g['completed_rules']+=r['rules']
                else:
                    invalid+=1
                    if first_invalid is None:first_invalid=r
                times.setdefault(k,[]).append(r['total_ns'])
                log.add(r)
                if i%100==0:log.add({'kind':'checkpoint','index':i,'elapsed_ns':monotonic()-begin,'metrics':metrics(),'telemetry':telemetry(a.cpu),'invalid':invalid,'trust_state_sha':H(state.read_bytes())})
                deadline=begin+a.seconds*1_000_000_000
                time.sleep(max(0,min((begin+i*a.interval_ms*1_000_000-monotonic())/1e9,(deadline-monotonic())/1e9)))
            minimal=[run('minimal','plain')]
            if recipient:minimal.append(run('minimal','cms1'))
            for k,v in times.items():
                g=counts[k];g['total_ns_stats']=stats(v);denom=sum(v)
                g['valid_batches_per_second']=g['valid']*1e9/denom if denom else None
                g['valid_rules_per_second']=g['completed_rules']*1e9/denom if denom else None
            elapsed=monotonic()-begin;unchanged=extended_manifest(root)['digest']==man['digest']
            summary={'kind':'summary','stage':a.stage,'elapsed_ns':elapsed,'attempted_batches':i,'invalid_batches':invalid,
                     'valid_batches':i-invalid,'first_invalid':first_invalid,'minimum_recheck':minimal,
                     'one_hour_evidence':elapsed>=3600*1_000_000_000,'eligible_duration':elapsed>=a.seconds*1_000_000_000,
                     'groups':counts,'authority_commits':authority.commits,'trust_state_unchanged':H(state.read_bytes())==initial_state,
                     'manifest_unchanged':unchanged,'metrics':metrics(),'telemetry':telemetry(a.cpu),'formal_performance_pass':False}
            log.add(summary);atom(str(a.output)+'.summary.json',summary)
            print(json.dumps({k:summary[k] for k in ('stage','elapsed_ns','attempted_batches','invalid_batches','manifest_unchanged','one_hour_evidence','trust_state_unchanged')},ensure_ascii=False))
            return 0 if not invalid and all(x['valid'] for x in minimal) and summary['eligible_duration'] and summary['trust_state_unchanged'] and unchanged else 2
    except Exception as e:
        log.add({'kind':'blocked','exception_class':type(e).__name__,'code':getattr(e,'code',None),'phase':getattr(e,'phase',None),'metrics':metrics()})
        return 2
    finally:
        for k in reversed(keys):k.destroy()
        log.close()


if __name__=='__main__':raise SystemExit(main())
