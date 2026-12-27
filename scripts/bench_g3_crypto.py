#!/usr/bin/env python3
"""Short G3 *test-lab only* signing/verification/CMS/package calibration.

No formal trust enrollment, key persistence, production approval, collectors, or
network access. Run after the chosen G3 implementation and backend are frozen.
Use separate output for each locked backend. Primitive native-provider and
full test-lab endpoint costs are distinct; no timing subtraction.
"""
from __future__ import annotations
import argparse,json,os,sys,tempfile
from pathlib import Path
from time import perf_counter_ns as ns
from bench_g3 import J,H,read,pin,metrics,telemetry,env_info,manifest,implementation,JsonLines,atom,Workload
from bench_g3_matrix import stats,digest_logic
from bench_g3_signed_soak import extended_manifest


def main():
    p=argparse.ArgumentParser();p.add_argument('--impl-root',required=True);p.add_argument('--output',required=True);p.add_argument('--cpu',type=int,required=True)
    p.add_argument('--iterations',type=int,default=10);p.add_argument('--warmup',type=int,default=2);p.add_argument('--private',action='store_true')
    p.add_argument('--cases',nargs='+',default=['bench-1','bench-128']);p.add_argument('--stage',required=True)
    a=p.parse_args()
    if not 1<=a.iterations<=50 or not 0<=a.warmup<=10:raise SystemExit('bounded short calibration required')
    root_dir=implementation(a.impl_root);host=pin(a.cpu,256);begin=ns();man=extended_manifest(root_dir)
    from arl6 import data
    from arl6.g3 import crypto,cms,trust,trust_store,package,loader
    backend=os.environ.get('ARL_G3_BACKEND','openssl');keys=[];rows=[];log=JsonLines(a.output);failed=0
    # Public lock digests only; never serialize private key material or handles.
    locks={k:os.environ.get(k) for k in ('ARL_G3_OPENSSL_SHA256','ARL_G3_OQS_SHA256','ARL_G3_NATIVE_SHA256') if os.environ.get(k)}
    log.add({'kind':'header','stage':a.stage,'implementation':root_dir.name,'manifest':man,'environment':env_info(a.cpu),'regulator':host,
             'provider_backend':backend,'provider_lock_sha256':locks,'private_cms_requested':a.private,'warmup':a.warmup,'iterations_short':a.iterations,
             'mode':'isolated synthetic test-lab; no formal release; direct pinned provider calls not whole host supervisor evidence','telemetry':telemetry(a.cpu),'metrics':metrics()})
    def timed(stage,fn,times):
        t=ns()
        try:return fn()
        finally:times[stage+'_ns']=ns()-t
    def emit(row):rows.append(row);log.add(row)
    try:
        times={};ok=timed('backend_capability_probe',crypto.backend_available,times)
        if not ok:raise RuntimeError('locked provider unavailable')
        root=timed('generate_ephemeral_root_signing_key',crypto.generate_test_signing_key,times);keys.append(root)
        signer=timed('generate_ephemeral_release_signing_key',crypto.generate_test_signing_key,times);keys.append(signer)
        recipient=None
        if a.private:
            if not cms.lab_available():raise RuntimeError('CMS test provider unavailable')
            recipient=timed('generate_ephemeral_recipient_key',cms.generate_test_recipient_key,times);keys.append(recipient)
        f=root_dir/'fixtures/r3';body=read(f/'trust.empty.json');config=trust.TrustConfig(root_public=root.public_key,publishers=frozenset({'lab'}),
                 max_offline_age_ms=1200,max_key_lifetime_ms=5000,test_lab=True,recipients=frozenset({'lab'}) if recipient else frozenset())
        body['root']=data.digest(root.public_key)
        body['keys']=[{'kid':data.digest(signer.public_key),'subject':'lab','use':'sign','public':signer.public_key.hex(),'from_ms':'800','until_ms':'3000'}]
        if recipient:body['keys'].append({'kid':data.digest(recipient.public_key),'subject':'lab','use':'kem','public':recipient.public_key.hex(),'from_ms':'800','until_ms':'3000'})
        body['keys'].sort(key=lambda k:k['kid'])
        frame=timed('create_art1',lambda:trust.create_art1(body,root,test_lab=True),times)
        view=timed('parse_signed_art1',lambda:trust.parse_art1(frame,config,1010),times)
        log.add({'kind':'key_trust_setup','times':times,'art1_bytes':len(frame),'art1_sha':H(frame),'trust_body_sha':view.digest,'metrics':metrics()})
        with tempfile.TemporaryDirectory(prefix='arl-g3-bench-lab-') as tmp:
            store=trust_store.TrustStore.create(Path(tmp)/'state.json',config,trust_store.LabWitness())
            t=ns();store.accept(frame,now_ms=1010);log.add({'kind':'trust_store_setup','accept_ns':ns()-t})
            authority=loader.LabAuthority(1010,test_lab=True)
            prepped=[]
            for cn in a.cases:
                w=Workload(root_dir,cn);asset=w.setup();baseline=w.one()
                if not baseline['valid']:raise RuntimeError('baseline case invalid')
                m=read(f/'manifest.unsigned.json');m.update(project=w.project,artifact={'size':len(asset),'digest':data.digest(asset)},signer=data.digest(signer.public_key),release=cn.replace('-','')+'plain')
                m['protection']='plain';m['recipient']=None
                raw=package.create_plain(m,asset,signer,test_lab=True)
                params=[('plain',m,raw,None)]
                if recipient:
                    pm=dict(m,release=cn.replace('-','')+'private',protection='cms1',recipient=data.digest(recipient.public_key))
                    pr=package.create_private(pm,asset,signer,recipient.public_key,test_lab=True)
                    grant=package.RecipientAuthorization('lab',recipient,data.digest(pr),2800)
                    params.append(('cms1',pm,pr,grant))
                prepped.append((cn,w,asset,baseline,raw,params))
                log.add({'kind':'case_setup','case':cn,'project_sha':H(w.pb),'snapshot_sha':H(w.sb),'artifact_sha':H(asset),'artifact_bytes':len(asset),
                         'setup_compile_ns':w.setup_ns,'baseline_work':baseline['work'],'baseline_memory':baseline['memory'],'package_shapes':[
                             {'mode':mode,'manifest_sha':H(data.canonical(m0)),'package_sha':H(raw0),'package_bytes':len(raw0)} for mode,m0,raw0,_ in params]})
            logical={}
            for phase,n in [('warmup',a.warmup),('short',a.iterations)]:
                for i in range(n):
                    for cn,w,asset,base,inner,params in prepped[i%len(prepped):]+prepped[:i%len(prepped)]:
                        primitive={};message=inner[:-trust.SIG_SIZE];fixed_sig=inner[-trust.SIG_SIZE:]
                        sig=timed('mldsa65_sign',lambda:crypto.sign(signer,message,package.RELEASE_CTX),primitive)
                        verification=timed('mldsa65_verify',lambda:crypto.verify(signer.public_key,fixed_sig,message,package.RELEASE_CTX),primitive)
                        _view=timed('art1_parse_verify',lambda:trust.parse_art1(frame,config,1010),primitive)
                        valid=(verification and crypto.verify(signer.public_key,sig,message,package.RELEASE_CTX) and _view.digest==view.digest)
                        emit({'kind':'sample','case':cn,'phase':phase,'ordinal':i+1,'mode':'primitive_sign_verify','valid':bool(valid),**primitive,'signature_bytes':len(sig),'message_bytes':len(message)})
                        failed+=not valid
                        if recipient:
                            cm={};payload=inner
                            der=timed('cms_protect',lambda:cms.protect(recipient.public_key,payload,recipient.kid,test_lab=True),cm)
                            clear=timed('cms_auth_unprotect',lambda:cms.unprotect(recipient,der,recipient.kid,test_lab=True),cm)
                            cv=clear==payload
                            emit({'kind':'sample','case':cn,'phase':phase,'ordinal':i+1,'mode':'primitive_cms','valid':cv,**cm,'plain_bytes':len(payload),'cms_der_bytes':len(der),'cms_digest':H(der)})
                            failed+=not cv
                        for mode,m,raw,grant in (params if i%2==0 else list(reversed(params))):
                            mt={}
                            # Fresh randomized signatures/protection are measured, then
                            # a real load must accept exact fixed manifest/artifact.
                            created=timed('package_create',lambda:package.create_plain(m,asset,signer,test_lab=True) if mode=='plain' else package.create_private(m,asset,signer,recipient.public_key,test_lab=True),mt)
                            fresh_grant=None if mode=='plain' else package.RecipientAuthorization('lab',recipient,data.digest(created),2800)
                            fresh=package.load_release(created,store,1010,mode=mode,test_lab=True,recipient_authorization=fresh_grant)
                            v=timed('package_load_verify_auth_and_b4',lambda:package.load_release(raw,store,1010,mode=mode,test_lab=True,recipient_authorization=grant),mt)
                            permit=timed('single_use_lab_permit',lambda:authority.permit(transport_id=data.digest(raw),policy_id=data.digest(w.policy_bytes),route='current',expires_ms=2800),mt)
                            env=timed('end_to_end_lab_evaluate',lambda:loader.evaluate(raw,w.policy_bytes,w.sb,authority=authority,permit=permit,store=store,route='current',mode=mode,test_lab=True,recipient_authorization=grant,expected_artifact=data.digest(asset)),mt)
                            rb=timed('lab_envelope_serialize',lambda:loader.envelope_bytes(env),mt)
                            actual=loader.validate_envelope(rb);report=actual['test_report'];fp=H(J(loader.logical_envelope(actual)))
                            prev=logical.setdefault((cn,mode),fp)
                            valid=(package.is_release(v) and v.verified.raw==asset and fresh.verified.raw==asset and actual['lab_committed'] is True and actual['formal_success'] is False and actual['production_approved'] is False and report['overall']=='normal' and report['status']=='completed' and report['resources']['work']==base['work'] and report['resources']['memory']==base['memory'] and len(report['rules'])==len(w.project['rules']) and digest_logic(report)==base['logic_sha'] and fp==prev)
                            emit({'kind':'sample','case':cn,'phase':phase,'ordinal':i+1,'mode':mode,'valid':bool(valid),**mt,'package_bytes':len(raw),'new_random_package_bytes':len(created),'package_sha':H(raw),'new_random_package_sha':H(created),'report_bytes':len(rb),'logical_sha':fp,'work':report['resources']['work'],'memory':report['resources']['memory'],'rules':len(report['rules'])})
                            failed+=not valid
                    log.add({'kind':'checkpoint','phase':phase,'ordinal':i+1,'metrics':metrics(),'telemetry':telemetry(a.cpu),'invalid':failed})
        grouped={}
        for r in rows:
            if r['phase']!='short':continue
            k=r['case']+'/'+r['mode'];g=grouped.setdefault(k,{'samples':0,'invalid':0,'stages':{}});g['samples']+=1;g['invalid']+=not r['valid']
            for stage,v in r.items():
                if stage.endswith('_ns'):g['stages'].setdefault(stage,[]).append(v)
        for g in grouped.values():g['stages']={k:stats(v) for k,v in g['stages'].items()}
        summary={'kind':'summary','stage':a.stage,'provider':backend,'elapsed_ns':ns()-begin,'short_calibration':True,'formal_performance_pass':False,'invalid_samples':failed,'groups':grouped,'metrics':metrics(),'manifest_unchanged':extended_manifest(root_dir)['digest']==man['digest']}
        log.add(summary);atom(str(a.output)+'.summary.json',summary);print(json.dumps({'stage':a.stage,'invalid_samples':failed,'elapsed_ns':summary['elapsed_ns'],'manifest_unchanged':summary['manifest_unchanged'],'samples':len(rows)}),flush=True)
        return 0 if not failed and summary['manifest_unchanged'] else 2
    except Exception as e:
        log.add({'kind':'blocked','exception_class':type(e).__name__,'code':getattr(e,'code',None),'phase':getattr(e,'phase',None),'metrics':metrics()})
        return 2
    finally:
        for k in reversed(keys):k.destroy()
        log.close()

if __name__=='__main__':raise SystemExit(main())
