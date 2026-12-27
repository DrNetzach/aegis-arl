"""G3 offline audit gate. T2 is an independently restarted exact-case matrix.

Each determinism run reuses a *fixed public signed bundle*; random test
signatures, private recipient keys and real-time/physical faults are not
compared byte-for-byte. Missing profiles or cases never grant full-platform
acceptance. Previous G1/G2 scripts and oracle files remain intact.
"""
from pathlib import Path
from copy import deepcopy
from datetime import datetime,timezone
from unittest.mock import patch
from contextlib import ExitStack
import argparse, hashlib, json, locale, os, platform, sys, time, uuid, tempfile, struct, unittest, ast

HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE));sys.path.insert(0,str(HERE/"scripts"))
from arl6 import data,pipeline
from arl6.errors import ArlError
from arl6.g2 import replay,report,verifier,compiler,host,meter
from arl6.g3 import cli,loader,crypto,trust,trust_store,package
import accept_g2 as g2
import accept_g1 as g1
import review_gate

R=HERE/"fixtures"/"r3"
T2_SIGNED=frozenset(("G3-T2-public-current","G3-T2-public-historical","G3-T2-public-signature","G3-T2-public-truncated","G3-T2-trust-signature"))
REQUIRED_G2_IDS=(set().union(*g1.REQUIRED_IDS.values(),*g2.BINARY_IDS.values(),g2.BUDGET_IDS,g2.MERGE_IDS,g1.REQUIRED_RECIPES,
                    g1.REQUIRED_CONTRACT_IDS-g2.DEFERRED_CONTRACTS)|{"T1a-minimal","R3-T1a-reference-comparison"})
T2_F09=frozenset("F09-authorize F09-expire F09-withdraw F09-historical F09-epoch F09-historical-expire".split())
T2_P=frozenset("P1-missing P1-wrong P4-expired P4-down F07-revoked F08-signed-opcode".split())
_JSON_VARIANTS=("empty","truncated","oversize","duplicate","depth33")
T2_F10=frozenset("F10-"+kind+"-"+variant for kind in ("manifest","snapshot","report") for variant in _JSON_VARIANTS)|frozenset("F10-source-"+x for x in ("empty","truncated","oversize","lf-equivalent"))
T2_IDS=REQUIRED_G2_IDS|T2_SIGNED|T2_F09|T2_P|T2_F10
assert len(REQUIRED_G2_IDS)==432 and len(T2_IDS)==468

def read(name):return json.loads((R/name).read_bytes())
def J(o):return data.canonical(o)
def digest(o):return data.digest(J(o))
def need(x,msg):
    if not x:raise AssertionError(msg)
def emit(path,obj):
    # No accidental overwriting of prior failed runs.
    raw=json.dumps(obj,ensure_ascii=False,sort_keys=True,indent=2).encode("utf-8")
    if path:
        with Path(path).open("xb") as f:f.write(raw)
    else:sys.stdout.buffer.write(raw);sys.stdout.buffer.flush()

def inputs():
    rows={}
    for name in (*g1.REQUIRED_IDS,*g2.BINARY_IDS,"host-recipes.jsonl"):
        rows.update(g1.pairs(R/name))
    for name in ("budget.json","contracts.json"):
        rows.update((x["id"],x) for x in read(name))
    rows.update((x["id"],x) for x in read("conflict-budget-anchor.json")["receipts"])
    minimal={n:data.digest((R/n).read_bytes()) for n in ("project.json","snapshot.json","minimal.arl","minimal.arlb.hex","policy.test.json","report.expected.json","replay.json")}
    rows["T1a-minimal"]={"input":minimal,"expect":read("report.expected.json")}
    rows["R3-T1a-reference-comparison"]={"input":minimal,"expect":{"compared":True}}
    return rows

_EVIDENCE_REVISION="T2-evidence-r2"
_EXTRA_OBSERVATIONS=frozenset("EX02-conflict-merge EX04-embedded-missing EX05-u64-upper M1-lock M1-loop R2-forge R2-incomplete R2-private R2-read R2-skip R2-test R3-tamper".split())
_R2_REJECTIONS=frozenset(x for x in _EXTRA_OBSERVATIONS if x.startswith("R2-"))

def wire_observation(raw):
    # Inputs are frozen synthetic in-memory fixture values, not live paths or
    # a reader/collector. The call runs first; the observer hashes the supplied
    # bytes/object after it returns or rejects. A rejected malformed object
    # cannot be re-described as canonically encoded.
    if type(raw) is bytes:b=raw;kind="exact-bytes"
    else:
        try:b=J(raw);kind="supplied-JCS-object"
        except (ValueError,TypeError,ArlError):
            b=json.dumps(raw,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
            kind="synthetic-noncanonical-object"
    return {"kind":kind,"sha256":data.digest(b),"length":len(b)}

def source_observation(project,sources):
    return {"project":wire_observation(project),
            "sources":{k:wire_observation(v) for k,v in sorted(sources.items())}}

def input_group(calls):
    return {"schema":"arl.g3.t2-input/1","scope":"ordered actual calls; per-slot byte or supplied-object hashes, oracle excluded",
            "calls":calls}

def _actual_present(value):
    if type(value) is not dict or not value:return False
    # G2 rows preserve old detail/trace structure; both empty is precisely
    # the previously identified evidence gap, never a pass.
    if set(value)=={"detail","trace"}:return bool(value["detail"]) or bool(value["trace"])
    return True

def trace_accept():
    """Passive actual-call observations from unchanged G2 assertions.

    No second evaluator invocation, artificial diagnostic, expected-value
    substitution, or modification to language/crypto/VM. All inputs in this
    runner are fixed synthetic in-memory fixtures and are hashed after calls;
    physical, nondeterministic report timing is outside logical T2 projection.
    """
    invectors=inputs();traces={};call_inputs={};active=[None];anchor_compile=[]
    original_check=g2.Ledger.check;original_src=g2.src_result;original_snap=g2.snap_result
    original_compiler=compiler.compile_source;original_verify=verifier.verify
    original_report=report.validate_report;original_replay=replay.replay
    original_meter=meter.saturated_add;original_reference=pipeline.evaluate_safe
    def record(kind,value):
        if active[0] is not None:traces[active[0]].append({"kind":kind,"actual":value})
    def observed_call(kind,values):
        if active[0] is not None:call_inputs[active[0]].append({"kind":kind,"input":values})
    def exception(e):
        # ReportRejected/ReplayRejected have safe semantic rejection labels,
        # not a six-field ARL diagnostic. Do not manufacture one.
        return ({"outcome":"rejected","exception":"ArlError","diagnostic":e.to_dict()}
                if isinstance(e,ArlError) else
                {"outcome":"rejected","exception":type(e).__name__,"reason":str(e),"diagnostic":None})
    def source(row):
        result,artifact=original_src(row)
        record("source",{"artifact":None if artifact is None else data.digest(artifact),"logical":replay.logical_projection(result)})
        return result,artifact
    def snap(a,p,s):
        result=original_snap(a,p,s)
        observed_call("snapshot-evaluation",{"artifact":wire_observation(a),"policy":wire_observation(p),"snapshot":wire_observation(s)})
        record("vm",{"artifact":data.digest(a),"logical":replay.logical_projection(result)})
        return result
    def compile_source(project,sources,*args,**kwargs):
        k=active[0];value=None
        try:
            result=original_compiler(project,sources,*args,**kwargs)
            value={"outcome":"compiled","artifact":wire_observation(result)};return result
        except ArlError as e:
            value=exception(e);raise
        finally:
            if k is not None:
                observed_call("compiler",source_observation(project,sources))
                if k in ("M1-lock","M1-loop"):record("compiler-return",value)
            elif value is not None:
                # G2 T1a compiler run is before Ledger.check. Capture the
                # actual pre-case invocation only, bind it to its anchor.
                anchor_compile.append({"input":{"kind":"compiler","input":source_observation(project,sources)},"actual":value})
    def verify(raw,*args,**kwargs):
        k=active[0];value=None
        try:
            result=original_verify(raw,*args,**kwargs)
            value={"outcome":"accepted","artifact":result.artifact_digest,"project":result.project_id};return result
        except ArlError as e:
            value=exception(e);raise
        finally:
            if k is not None:
                observed_call("verifier",{"artifact":wire_observation(raw)})
                if k=="EX04-embedded-missing":record("verifier-return",value)
    def validate_report(raw,*args,**kwargs):
        k=active[0];value=None
        try:
            result=original_report(raw,*args,**kwargs);value={"outcome":"accepted"};return result
        except report.ReportRejected as e:
            value=exception(e);raise
        finally:
            if k in _R2_REJECTIONS:
                observed_call("detached-report-validation",{"report":wire_observation(raw)})
                record("report-validator-return",value)
    def replay_call(index,materials,permit,now_ms,*args,**kwargs):
        k=active[0];value=None
        try:
            result=original_replay(index,materials,permit,now_ms,*args,**kwargs)
            value=deepcopy({x:v for x,v in result.items() if x not in ("new_report","new_report_id")})
            if "new_report" in result:
                value["new_logical_report"]=replay.logical_projection(result["new_report"])
                value["projection_scope"]="actual replay logical result; physical clock and physical report-byte digest not compared"
            return result
        except (replay.ReplayRejected,report.ReportRejected,ArlError) as e:
            value=exception(e);raise
        finally:
            if k in ("R3-tamper","R3-T1a-reference-comparison"):
                observed_call("offline-replay",{"index":wire_observation(index),"materials":{x:wire_observation(y) for x,y in sorted(materials.items())},
                               "permit":wire_observation(permit),"now_ms":now_ms})
                record("replay-return",value)
    def saturated_add(a,b,limit):
        result=original_meter(a,b,limit)
        if active[0]=="EX05-u64-upper":
            observed_call("wide-integer-saturation",{"a":str(a),"b":str(b),"limit":str(limit)})
            record("saturation-return",{"value_decimal":str(result),"python_type":type(result).__name__})
        return result
    def reference(project,sources,snapshot,policy=None):
        result=original_reference(project,sources,snapshot,policy=policy)
        if active[0] is not None:
            observed_call("independent-reference",{"source_binding":source_observation(project,sources),
                         "snapshot":wire_observation(snapshot),"policy":wire_observation(policy)})
            record("reference",g2.cross_projection(result))
        return result
    def check(self,key,group,fn):
        active[0]=key;traces[key]=[];call_inputs[key]=[]
        try:
            result=original_check(self,key,group,fn)
            if key=="T1a-minimal":
                need(len(anchor_compile)==1,"actual anchor compile observation")
                item=anchor_compile[0]
                call_inputs[key].insert(0,item["input"])
                traces[key].insert(0,{"kind":"anchor-compiler-return","actual":item["actual"]})
            if key=="EX02-conflict-merge":
                # This original row is an aggregation assertion, not a fifth
                # execution. Link the four previously executed actual
                # aggregate receipts and actual input group hashes.
                receipts=[]
                for cid in sorted(g2.MERGE_IDS):
                    rec=self.cases[cid]
                    receipts.append({"case_id":cid,"status":rec["status"],"actual_receipt":deepcopy(rec.get("detail",{})),
                                     "actual_trace_sha256":digest(traces[cid]),"actual_input_sha256":digest(input_group(call_inputs[cid]))})
                observed_call("merge-receipt-association",{"receipts":[{"case_id":r["case_id"],"input_sha256":r["actual_input_sha256"]} for r in receipts]})
                record("merge-receipt-association",receipts)
            return result
        finally:active[0]=None
    with ExitStack() as stack:
        for target,name,replacement in ((g2.Ledger,"check",check),(g2,"src_result",source),(g2,"snap_result",snap),
            (compiler,"compile_source",compile_source),(verifier,"verify",verify),(report,"validate_report",validate_report),
            (replay,"replay",replay_call),(meter,"saturated_add",saturated_add),(pipeline,"evaluate_safe",reference)):
            stack.enter_context(patch.object(target,name,replacement))
        result=g2.run_accept(HERE/"fixtures")
    need(set(result["observed"])==REQUIRED_G2_IDS,"fixed G2 ID set")
    need({x["id"] for x in result["deferred"]}==g2.DEFERRED_CONTRACTS,"G3 contract handoff not silently counted")
    out={}
    for k,v in result["observed"].items():
        original=invectors[k];expect=original.get("expect",original.get("diagnostic_expect",original.get("action",original)))
        if "new" in original:expect=original["new"]["expect"]
        actual={"detail":v.get("detail",{}),"trace":traces[k]}
        supplied=input_group(call_inputs[k])
        need(_actual_present(actual) and bool(call_inputs[k]),"missing actual result/input observation: "+k)
        out[k]={"case_id":k,"group":v["group"],"vector_sha256":digest(original),"input_sha256":digest(supplied),
                "input":supplied,"expected":expect,"actual":actual,
                "first_difference":None if v["status"]=="passed" else next((x["detail"] for x in result["failures"] if x["id"]==k),"failure"),
                "status":v["status"]}
    need(all(traces[k] for k in _EXTRA_OBSERVATIONS),"12 receipt-gap IDs must have actual observations")
    return out,result

def _flip(raw):return raw[:-1]+bytes([raw[-1]^1])

def _json_variant(raw,schema,limit):
    return {"empty":b"","truncated":raw[:-1],"oversize":b"x"*(limit+1),
            "duplicate":raw.replace(b"{",b'{"schema":"'+schema.encode("ascii")+b'",',1),
            "depth33":b"["*33+b"null"+b"]"*33}

def make_t2_bundle():
    """Generate a public-only fixed signed vector set once. No private export."""
    keys=[]
    try:
        root=crypto.generate_test_signing_key();keys.append(root)
        signer=crypto.generate_test_signing_key();keys.append(signer)
        body=read("trust.empty.json");body["root"]=data.digest(root.public_key)
        body["keys"]=[{"kid":data.digest(signer.public_key),"subject":"lab","use":"sign",
                      "public":signer.public_key.hex(),"from_ms":"800","until_ms":"3000"}]
        manifest=read("manifest.unsigned.json");manifest["signer"]=data.digest(signer.public_key)
        art,_,_=cli.synthetic_assets()
        def sign(m,a):
            m=m if type(m) is bytes else J(m)
            z=b"ARP1"+signer.kid+struct.pack("<I",len(m))+m+struct.pack("<I",len(a))+a
            return z+crypto.sign(signer,z,b"ARL.release.1")
        base_tr=trust.create_art1(body,root,test_lab=True)
        wire=sign(manifest,art)
        releases={}
        m=deepcopy(manifest);m["protection"]="cms1";releases["P1-missing"]=sign(m,art).hex()
        m=deepcopy(manifest);m["artifact"]["size"]=1;releases["P1-wrong"]=sign(m,art).hex()
        bad=bytes.fromhex(g1.pairs(R/"binary.jsonl")["B4-opcode"]["hex"]);m=deepcopy(manifest)
        m["artifact"]={"size":len(bad),"digest":data.digest(bad)};releases["F08-signed-opcode"]=sign(m,bad).hex()
        for n,b in _json_variant(J(manifest),"arl.manifest/2",2*data.MIB).items():
            releases["F10-manifest-"+n]=sign(b,art).hex()
        frames={}
        for key,changes in (("P4-expired",{"expires_ms":"1009"}),("epoch2",{"epoch":"2","updated_ms":"1010"}),
                            ("F07-revoked",{"epoch":"2","updated_ms":"1010","revoked":[manifest["signer"]]}),
                            ("withdrawn",{"epoch":"2","updated_ms":"1010","withdrawn":[{"publisher":"lab","release":"demo","version":"1"}]})):
            b=deepcopy(body);b.update(changes);frames[key]=trust.create_art1(b,root,test_lab=True).hex()
        return J({"schema":"arl.g3.t2-fixture/1","base":{"schema":cli.BUNDLE_SCHEMA,"root_public":root.public_key.hex(),
                    "trust":base_tr.hex(),"release":wire.hex()},"releases":releases,"trust_updates":frames})
    finally:
        for key in reversed(keys):key.destroy()

def signed_observations(bundle):
    original=data.load_json(bundle,limit=8*data.MIB,code="P_FORMAT",phase="package",path="package")
    need(set(original)=={"schema","base","releases","trust_updates"} and original["schema"]=="arl.g3.t2-fixture/1","fixed signed catalog")
    base=original["base"];raw=J(base)
    expected={"current":{"committed":True,"code":None},"historical":{"committed":True,"code":None},
              "signature":{"committed":False,"code":"P_SIGNATURE"},
              "truncated":{"committed":False,"code":"P_FORMAT"},
              "trust-signature":{"committed":False,"code":"P_TRUST"}}
    variants={"current":(raw,"current"),"historical":(raw,"historical")}
    for suffix,key,mut in (("signature","release",_flip),("truncated","release",lambda b:b[:-1]),("trust-signature","trust",_flip)):
        m=deepcopy(base);m[key]=mut(bytes.fromhex(m[key])).hex();variants[suffix]=(J(m),"current")
    keys={"current":"G3-T2-public-current","historical":"G3-T2-public-historical",
          "signature":"G3-T2-public-signature","truncated":"G3-T2-public-truncated","trust-signature":"G3-T2-trust-signature"}
    results={}
    def record(k,group,raw,exp,actual,ok):
        need(k not in results,"duplicate T2 group")
        results[k]={"case_id":k,"group":group,"vector_sha256":data.digest(bundle),
                    "input_sha256":data.digest(raw),"expected":exp,"actual":actual,
                    "first_difference":None if ok else "fixed G3 expectation", "status":"passed" if ok else "failed"}
    def record_lab(k,raw,r,code,phase=None,paid=None,status=None,committed=False,route="current",watermark_unchanged=None):
        rr=r["test_report"];diag=rr["diagnostic"]
        exp={"committed":committed,"code":code,"phase":phase,"logical_cost":paid,"trust_current":status,"route":route,
             "watermark_unchanged":watermark_unchanged}
        actual=loader.logical_envelope(r)
        got=(diag["code"] if diag else None)
        ok=(r["lab_committed"] is committed and got==code and (phase is None or diag["phase"]==phase)
            and r["formal_success"] is False and r["production_approved"] is False and r["route"]==route
            and (paid is None or [rr["resources"]["work"],rr["resources"]["memory"]]==paid)
            and (status is None or r["trust"]["current"]==status))
        if committed:ok=ok and g1.strict_equal(replay.logical_projection(rr),replay.logical_projection(read("report.expected.json")))
        else:ok=ok and rr["identity"] is None and rr["rules"]==[] and rr["evidence"]==[] and r["release_identity"] is None
        if watermark_unchanged is not None:
            # The caller computes actual no-mutation proof by exact state bytes.
            actual["watermark_unchanged"]=watermark_unchanged
            ok=ok and watermark_unchanged is True
        record(k,"signed-public-lab",raw,exp,actual,ok)
    for suffix,(raw,route) in variants.items():
        r=cli.run_public_bundle(raw,test_lab=True,route=route)
        record_lab(keys[suffix],raw,r,expected[suffix]["code"],committed=expected[suffix]["committed"],route=route)
    releases={k:bytes.fromhex(v) for k,v in original["releases"].items()}
    updates={k:bytes.fromhex(v) for k,v in original["trust_updates"].items()}
    fixed_wire=bytes.fromhex(base["release"]);fixed_tr=bytes.fromhex(base["trust"])
    need(set(releases)=={"P1-missing","P1-wrong","F08-signed-opcode"}|{"F10-manifest-"+n for n in _JSON_VARIANTS},"signed release variants")
    need(set(updates)=={"P4-expired","epoch2","F07-revoked","withdrawn"},"signed trust variants")
    cfg=trust.TrustConfig(root_public=bytes.fromhex(base["root_public"]),publishers=frozenset({"lab"}),
                          max_offline_age_ms=1200,max_key_lifetime_ms=5000,test_lab=True)
    art,policy,snapshot=cli.synthetic_assets()
    def new_store(root,frame=fixed_tr):
        s=trust_store.TrustStore.create(Path(root)/"state.json",cfg,trust_store.LabWitness())
        if frame is not None:s.accept(frame,now_ms=1010)
        return s
    def perform(s,wire=fixed_wire,*,authority=None,route="current",before=None,archive=None):
        a=authority or loader.LabAuthority(1010,test_lab=True)
        permit=a.permit(transport_id=data.digest(wire),policy_id=data.digest(policy),route=route,expires_ms=2800)
        k={} if archive is None else dict(archived_art1=fixed_tr,archive_config=cfg,archived_now_ms=1010,historical_authorization=archive)
        return loader.evaluate(wire,policy,snapshot,authority=a,permit=permit,store=s,route=route,test_lab=True,
                               before_commit=None if before is None else lambda:before(a,permit,s),**k)
    for k,wire in releases.items():
        code="P_DIGEST" if k=="P1-wrong" else "B_OPCODE" if k=="F08-signed-opcode" else "P_FORMAT"
        with tempfile.TemporaryDirectory(prefix="arl-g3-t2-") as tmp:
            r=perform(new_store(tmp),wire)
        record_lab(k,wire,r,code,phase="verify" if code=="B_OPCODE" else "package",paid=["0","0"])
    with tempfile.TemporaryDirectory(prefix="arl-g3-t2-") as tmp:
        s=new_store(tmp,updates["F07-revoked"]);r=perform(s)
        record_lab("F07-revoked",updates["F07-revoked"]+fixed_wire,r,"P_REVOKED",paid=["0","0"])
    for k,first,second in (("P4-expired",None,updates["P4-expired"]),("P4-down",updates["epoch2"],fixed_tr)):
        with tempfile.TemporaryDirectory(prefix="arl-g3-t2-") as tmp:
            s=new_store(tmp,first)
            diag=None
            try:s.accept(second,now_ms=1010)
            except ArlError as e:diag=e.to_dict()
            record(k,"signed-trust-contract", (first or b"")+second,{"code":"P_TRUST"},diag,diag is not None and diag["code"]=="P_TRUST")
    for k,hook,code,status in (
            ("F09-authorize",lambda a,p,s:a.revoke(p),"P_DENIED","trusted"),
            ("F09-expire",lambda a,p,s:a.advance(2000),"P_TRUST","expired"),
            ("F09-withdraw",lambda a,p,s:s.accept(updates["withdrawn"],now_ms=1010),"P_REVOKED","withdrawn"),
            ("F09-epoch",lambda a,p,s:s.accept(updates["epoch2"],now_ms=1010),None,"trusted")):
        with tempfile.TemporaryDirectory(prefix="arl-g3-t2-") as tmp:
            r=perform(new_store(tmp),before=hook)
        record_lab(k,fixed_wire+fixed_tr+(updates["withdrawn"] if k=="F09-withdraw" else updates["epoch2"] if k=="F09-epoch" else k.encode()),
                   r,code,phase=None if code is None else "report",paid=["57","7511"],status=status,committed=code is None)
    view=trust.parse_art1(fixed_tr,cfg,1010)
    for k,expire in (("F09-historical",False),("F09-historical-expire",True)):
        auth=package.HistoricalAuthorization(data.digest(fixed_wire),view.digest,1010,1011 if expire else 2800)
        with tempfile.TemporaryDirectory(prefix="arl-g3-t2-") as tmp:
            s=new_store(tmp,updates["withdrawn"]);before=s.path.read_bytes()
            r=perform(s,route="historical",archive=auth,before=(lambda a,p,s:a.advance(1011)) if expire else None)
            unchanged=s.path.read_bytes()==before
        record_lab(k,fixed_wire+updates["withdrawn"]+k.encode(),r,"P_DENIED" if expire else None,
                   phase="report" if expire else None,paid=["57","7511"],status="withdrawn",committed=not expire,
                   route="historical",watermark_unchanged=unchanged)
    v=verifier.verify(art)
    for kind,base_raw,schema in (("snapshot",snapshot,"arl.snapshot/2"),("report",(R/"report.expected.json").read_bytes(),"arl.report/2")):
        for n,b in _json_variant(base_raw,schema,8*data.MIB).items():
            code=None;actual=None
            try:
                if kind=="snapshot":host.authorize(v,policy).bind_snapshot(b)
                else:report.validate_report(b)
            except ArlError as e:code=e.code;actual=e.to_dict()
            except report.ReportRejected:code="reject";actual={"rejected":True}
            expect="N_SCHEMA" if kind=="snapshot" else "reject"
            record("F10-"+kind+"-"+n,"F10-structure",b,expect,actual,code==expect)
    src=(R/"minimal.arl").read_bytes();p=read("project.json")
    for n,b,expect in (("empty",b"","S_LIMIT"),("truncated",src[:-2],"S_PARSE"),("oversize",b"a"*(262144+1),"S_LIMIT"),("lf-equivalent",src[:-1],None)):
        q=deepcopy(p);q["modules"][0]["digest"]=data.digest(b)
        diag=None;actual=None
        try:
            compiled=compiler.compile_source(q,{p["entry"]:b});vv=verifier.verify(compiled)
            ss=read("snapshot.json");ss["project"]=vv.project_id
            result=report.run_bound(host.authorize(vv,policy).bind_snapshot(ss))
            actual={"artifact":data.digest(compiled),"logic":replay.logical_projection(result)}
        except ArlError as e:diag=e.code;actual=e.to_dict()
        ok=diag==expect and actual is not None
        if expect is None and ok:
            expected=read("report.expected.json")
            ok=all(g1.strict_equal(actual["logic"][k],expected[k]) for k in ("status","overall","scope","reason","rules","evidence","as_of_ms")) and (actual["logic"]["work"],actual["logic"]["memory"])==("57","7511")
        record("F10-source-"+n,"F10-source",b,expect,actual,ok)
    return results

def profile(zone,lang):
    """Prove real locale / timezone settings; do not count env labels alone."""
    if zone not in ("UTC","Asia/Shanghai") or lang not in ("en","zh"):raise ValueError("profile")
    if sys.platform=="win32":
        names=("English_United States.1252","en-US") if lang=="en" else ("Chinese_China.936","zh-CN")
    elif sys.platform=="linux":
        names=("en_US.UTF-8","en_US.utf8") if lang=="en" else ("zh_CN.UTF-8","zh_CN.utf8")
        os.environ["TZ"]=zone
        time.tzset()
    else:raise RuntimeError("unsupported platform")
    actual=None
    for name in names:
        try:actual=locale.setlocale(locale.LC_ALL,name);break
        except locale.Error:pass
    need(actual is not None,"requested real locale unavailable")
    # Actual local timezone from system runtime, including fixed UTC instant.
    instant=datetime(2026,12,27,12,tzinfo=timezone.utc).astimezone()
    offset=int(instant.utcoffset().total_seconds())
    need(offset==(0 if zone=="UTC" else 8*3600),"requested timezone not in effect")
    active=locale.setlocale(locale.LC_CTYPE)
    need(active==actual or active in names,"locale category mismatch")
    return {"zone":zone,"language":lang,"locale":actual,"ctype":active,"encoding":locale.getencoding(),
            "timezone_offset_seconds":offset,"timezone_names":list(time.tzname)}

def build_id():
    # Hash all executable Python, without platform-specific file newline conversion.
    files={}
    for p in sorted((HERE/"arl6").rglob("*")):
        if p.is_file() and p.suffix in (".py",".c",".h",".java",".json"):files[p.relative_to(HERE).as_posix()]=data.digest(p.read_bytes())
    for p in sorted((HERE/"scripts").glob("*.py")):files[p.relative_to(HERE).as_posix()]=data.digest(p.read_bytes())
    return digest(files)

def cpu_metadata():
    result={"processor":platform.processor() or None,"machine":platform.machine(),
            "reported_logical_cpus":os.cpu_count(),"model_names":[],"affinity":None}
    if sys.platform=="linux":
        # Kernel's actual CPU model names, not guessed from architecture.
        try:
            with open("/proc/cpuinfo","r",encoding="utf-8",errors="replace") as handle:
                names={line.split(":",1)[1].strip() for line in handle if line.split(":",1)[0].strip() in ("model name","Hardware") and ":" in line}
            result["model_names"]=sorted(x for x in names if x)
        except OSError:pass
        try:result["affinity"]={"source":"os.sched_getaffinity","allowed_logical_cpu_ids":sorted(os.sched_getaffinity(0))}
        except (OSError,AttributeError):pass
    elif sys.platform=="win32":
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") as key:
                name=winreg.QueryValueEx(key,"ProcessorNameString")[0]
                if type(name) is str and name.strip():result["model_names"]=[name.strip()]
        except (OSError,ImportError):pass
        try:
            import ctypes as C
            from ctypes import wintypes as W
            k=C.WinDLL("kernel32",use_last_error=True)
            get=k.GetCurrentProcess;get.argtypes=[];get.restype=W.HANDLE
            fn=k.GetProcessAffinityMask;fn.argtypes=[W.HANDLE,C.POINTER(C.c_size_t),C.POINTER(C.c_size_t)];fn.restype=W.BOOL
            process=C.c_size_t();system=C.c_size_t()
            if fn(get(),C.byref(process),C.byref(system)) and process.value:
                result["affinity"]={"source":"Win32 GetProcessAffinityMask","scope":"reported process processor-group mask",
                    "process_mask_hex":hex(process.value),"system_mask_hex":hex(system.value),
                    "allowed_group_relative_cpu_ids":[i for i in range(C.sizeof(C.c_size_t)*8) if (process.value>>i)&1]}
        except (OSError,AttributeError,ImportError):pass
    need(bool(result["model_names"] or result["processor"]),"actual CPU model unavailable")
    need(result["affinity"] is not None,"actual process affinity unavailable")
    return result

def metadata():
    import importlib.metadata
    deps={}
    for n in ("jsonschema","attrs","referencing","rpds-py"):
        try:deps[n]=importlib.metadata.version(n)
        except importlib.metadata.PackageNotFoundError:deps[n]=None
    return {"platform":platform.system(),"os":platform.platform(),"machine":platform.machine(),
            "cpu":cpu_metadata(),"python":platform.python_version(),"deps":deps,
            "crypto_backend":os.environ.get("ARL_G3_BACKEND"),"crypto_locks":{k:os.environ.get(k) for k in ("ARL_G3_NATIVE_SHA256","ARL_G3_OQS_SHA256","ARL_G3_OPENSSL_SHA256")},"build":build_id(),
            "pid":os.getpid(),"run_id":str(uuid.uuid4()),"utc_started":datetime.now(timezone.utc).isoformat()}

def determinism(bundle,zone,lang,repeat):
    m=metadata();m["profile"]=profile(zone,lang);m["repeat"]=repeat
    need(repeat in (1,2,3),"fixed repeat")
    need(crypto.backend_available(),"pinned mature lab crypto unavailable")
    cases,prior=trace_accept()
    signed=signed_observations(bundle);need(set(signed)==T2_SIGNED|T2_F09|T2_P|T2_F10,"signed and structural T2 catalog")
    cases.update(signed);need(set(cases)==T2_IDS,"T2 catalog")
    need(all(_actual_present(x["actual"]) for x in cases.values()),"actual evidence absent")
    total={s:sum(x["status"]==s for x in cases.values()) for s in ("passed","failed","blocked","skipped","not_run")}
    return {"schema":"arl.g3.t2-run/1","evidence_revision":_EVIDENCE_REVISION,"result":"pass" if total["passed"]==len(T2_IDS) else "fail",
            "count":total,"meta":m,"bundle_sha256":data.digest(bundle),
            "fixture_manifest":data.digest((R/"SHA256SUMS.txt").read_bytes()),"provenance":prior["provenance"],
            "crypto_scope":"fixed signed public laboratory direct route; supervised CLI checked separately",
            "cases":cases,"not_claimed":["private cross-platform deterministic secret-bearing fixture unavailable",
                "physical fault/timing results excluded from byte equality","not a formal release approval"]}

def compare(paths,*,one_platform=None):
    required_platforms=(one_platform,) if one_platform else ("Linux","Windows")
    required={(p,z,l,n) for p in required_platforms for z in ("UTC","Asia/Shanghai") for l in ("en","zh") for n in (1,2,3)}
    runs={};block=[];diff=[];baseline=None;run_ids=set()
    for path in paths:
        x=json.loads(Path(path).read_bytes())
        try:
            m=x["meta"];p=m["profile"];key=(m["platform"],p["zone"],p["language"],m["repeat"])
            need(x["schema"]=="arl.g3.t2-run/1" and x["evidence_revision"]==_EVIDENCE_REVISION and x["result"]=="pass","run not passed/current evidence revision")
            need(key in required and key not in runs and m["run_id"] not in run_ids,"unexpected or repeated run")
            need(set(x["cases"])==T2_IDS and x["count"]=={"passed":len(T2_IDS),"failed":0,"blocked":0,"skipped":0,"not_run":0} and all(v["status"]=="passed" and v["case_id"]==cid and v["first_difference"] is None for cid,v in x["cases"].items()),"missing/failed case")
            need(p["timezone_offset_seconds"]==(0 if p["zone"]=="UTC" else 28800) and bool(p["locale"]),"locale/TZ observation")
            need(type(m["cpu"]) is dict and bool(m["cpu"].get("model_names") or m["cpu"].get("processor")) and m["cpu"].get("affinity") is not None,"CPU/affinity observation missing")
            for cid,row in x["cases"].items():
                need(_actual_present(row["actual"]),"actual result evidence missing: "+cid)
                if cid in REQUIRED_G2_IDS:
                    inp=row.get("input")
                    need(type(inp) is dict and inp.get("schema")=="arl.g3.t2-input/1" and bool(inp.get("calls")) and row["input_sha256"]==digest(inp)
                         and row["input_sha256"]!=row["vector_sha256"],"actual input evidence missing/mismatched: "+cid)

            run_ids.add(m["run_id"]);runs[key]=x
            if baseline is None:baseline=x
            else:
                for name in ("bundle_sha256","fixture_manifest","provenance"):
                    if not g1.strict_equal(baseline[name],x[name]):diff.append({"run":key,"pointer":"/"+name})
                if baseline["meta"]["build"]!=m["build"]:diff.append({"run":key,"pointer":"/meta/build"})
                for cid in sorted(T2_IDS):
                    d=replay.first_difference(baseline["cases"][cid],x["cases"][cid])
                    if d is not None:diff.append({"run":key,"case":cid,"pointer":d})
        except (KeyError,TypeError,AssertionError,ValueError) as exc:block.append({"file":str(path),"reason":str(exc)[:120]})
    if set(runs)!=required:block.append({"missing":[list(k) for k in sorted(required-set(runs))]})
    return {"result":"blocked" if block else "fail" if diff else "pass","scope":"one-platform-only" if one_platform else "T2-platform-matrix",
            "platforms":list(required_platforms),"required_runs":len(required),"observed_runs":len(runs),
            "cases_per_run":len(T2_IDS),"passed_case_observations":sum(x["count"]["passed"] for x in runs.values()),
            "blocked":block,"differences":diff,"baseline":None if baseline is None else baseline["meta"],
            "run_files":[{"path":str(f),"sha256":data.digest(Path(f).read_bytes())} for f in paths],
            "formal_release":False}

def mutation_probe():
    rows=g1.pairs(R/"source.jsonl")
    records={}
    def changed(case,tag,mutate):
        r,a=g2.src_result(rows[case]);before=replay.logical_projection(r);after=deepcopy(before)
        mutate(after)
        pointer=replay.first_difference(before,after)
        need(pointer is not None and not g1.strict_equal(before,after),tag+" controlled mutation not detected")
        records[tag]={"case":case,"pointer":pointer,"detected":True,"mutation_scope":"actual result projection"}
    changed("S3-TandU","U-as-F",lambda x:x["rules"][0]["tests"][0].update(truth="F"))
    def loss(x):need(bool(x["rules"][0]["refs"]),"short circuit ref control");x["rules"][0]["refs"]=[]
    changed("M4-short","short-circuit-refs",loss)
    def stop(x):need(len(x["rules"][0]["tests"])>=2,"first true control");x["rules"][0]["tests"]=x["rules"][0]["tests"][:1]
    changed("S4-order2","first-true-stops",stop)
    changed("S1-round0","wrong-rounding-result",lambda x:x.update(overall="abnormal"))
    changed("S1-i64-high","overflow-wraps",lambda x:x.update(diagnostic=None,overall="normal",status="completed"))
    art,_,_=cli.synthetic_assets()
    # Corrupt byte order at header total. The expected independent B4-positive
    # anchor is accepted; the controlled wrong encoding is NOT accepted.
    verifier.verify(art);wrong=art[:8]+art[8:12][::-1]+art[12:]
    try:verifier.verify(wrong)
    except ArlError as e:need(e.code=="B_FORMAT","byte order code");records["wrong-byte-order"]={"case":"T1a-minimal","detected":True,"diagnostic":e.to_dict(),"mutation_scope":"actual bytecode"}
    else:raise AssertionError("byte-order mutation accepted")
    r=read("report.expected.json");x=deepcopy(r);x["resources"]["work"]="55"
    try:report.validate_report(x,verified=verifier.verify(art))
    except report.ReportRejected:records["merge-fee-omitted"]={"case":"T1a-minimal","detected":True,"mutation_scope":"report lower-bound validator"}
    else:
        # The detached lower bound can be conservative; exact frozen receipt
        # must still detect a logically false sum even if structurally possible.
        need(not g1.strict_equal(replay.logical_projection(x),replay.logical_projection(r)),"merge cost oracle")
        records["merge-fee-omitted"]={"case":"T1a-minimal","detected":True,"mutation_scope":"frozen exact budget oracle"}
    x=deepcopy(r);x["rules"][0]["tests"][0]["truth"]=1
    try:report.validate_report(x)
    except report.ReportRejected:records["truth-to-integer"]={"case":"T1a-minimal","detected":True,"mutation_scope":"actual report validator"}
    else:raise AssertionError("truth type mutation accepted")
    changed("S5-0full","zero-done-as-bool",lambda x:x["rules"][0]["coverage"][0].update(done=False))
    need(len(records)==9,"mutation catalog");return records

REQUIRED_G3_TESTS=frozenset("""
test_g3_benchmark.PairStatistics.test_nearest_rank_without_average_interpolation
test_g3_benchmark.MatrixControls.test_failure_receipts_not_counted_as_completed_throughput
test_g3_benchmark.MatrixControls.test_measured_valid_and_freeze_identity
test_g3_benchmark.MatrixControls.test_measured_failure_has_only_visited_stages
test_g3_cms.CMSClosed.test_disabled_and_unavailable
test_g3_cms.CMSConfigured.test_actual_cms_and_default_closed
test_g3_cms.CMSConfigured.test_wrong_key_with_matched_rid_condemned_by_auth
test_g3_cms.CMSConfigured.test_exact_der_rejections_before_crypto
test_g3_cms.CMSConfigured.test_native_no_subprocess
test_g3_cms.CMSIndependent.test_native_bc_bidirectional
test_g3_crypto.CryptoClosed.test_missing_or_unknown_backend_fails_closed
test_g3_crypto.CryptoClosed.test_structural_refusal_without_library
test_g3_crypto.CryptoConfigured.test_all_three_contexts_real_sign_verify_and_negatives
test_g3_crypto.CryptoConfigured.test_destroy_and_context_guard
test_g3_crypto.CryptoConfigured.test_dependency_digest_refusal
test_g3_crypto.CryptoConfigured.test_no_child_process_native
test_g3_crypto.CryptoIndependent.test_independent_native_oqs_all_contexts
test_g3_crypto.CryptoIndependent.test_independent_bc_native_context
test_g3_integration.LabIntegration.test_real_public_and_single_use_lab_only
test_g3_integration.LabIntegration.test_f07_release_signature_and_truncation_pre_execution
test_g3_integration.LabIntegration.test_f07_revoked_and_bad_root_signature_low_epoch
test_g3_integration.LabIntegration.test_f08_signed_bad_digest_and_opcode
test_g3_integration.LabIntegration.test_four_deferred_contracts_signed_and_trust_state
test_g3_integration.LabIntegration.test_p5_authorize_before_snapshot
test_g3_integration.LabIntegration.test_p5_cli_snapshot_open_only_after_permission
test_g3_integration.LabIntegration.test_f09_valid_epoch_change_is_rechecked
test_g3_integration.LabIntegration.test_f09_revoked_authorization_precommit
test_g3_integration.LabIntegration.test_f09_expired_trust_precommit
test_g3_integration.LabIntegration.test_f09_withdrawal_precommit_then_historical
test_g3_integration.LabIntegration.test_p5_version_race_no_success
test_g3_integration.LabIntegration.test_f10_manifest_exact_invalid_bytes
test_g3_integration.LabIntegration.test_f10_historical_permission_expiry_no_current_mutation
test_g3_integration.FrozenJSONSourceBounds.test_f10_snapshot_and_report_structural_variants
test_g3_integration.FrozenJSONSourceBounds.test_f10_source_empty_truncated_oversize_and_valid_lf
test_g3_integration.FrozenJSONSourceBounds.test_lab_envelope_structural_cannot_claim_production
test_g3_integration.NativeCLI.test_supervised_public_and_historical_cli
test_g3_integration.NativeCLI.test_supervised_private_native_cli
test_g3_integration.NativeCLI.test_cli_production_and_missing_explicit_lab_denied
test_g3_integration.NativeCLI.test_cli_hard_stop_and_recovery
test_g3_package.PackageLab.test_plain_real_signature_and_independent_b4
test_g3_package.PackageLab.test_unsigned_contracts_strict_shape_and_signed_wrong_digest
test_g3_package.PackageLab.test_truncation_and_signature_before_validation
test_g3_package.PackageLab.test_valid_signature_illegal_bytecode_and_project_mismatch
test_g3_package.PackageLab.test_signer_subject_and_issued_validity
test_g3_package.PackageLab.test_private_outer_signature_and_authorization_first
test_g3_package.PackageLab.test_valid_outer_wrong_recipient_and_bad_gcm_and_inner_signature
test_g3_package.PackageLab.test_version_lock_and_single_bound_rollback
test_g3_package.PackageLab.test_invalid_b4_does_not_consume_rollback
test_g3_package.PackageLab.test_commit_revoked_withdrawn_and_expired
test_g3_package.PackageLab.test_cross11_historical_never_recovers_pending_replacement
test_g3_package.PackageLab.test_final_trust_epoch_clock_and_status
test_g3_trust.TrustLab.test_real_art1_and_noncanonical_signed_body
test_g3_trust.TrustLab.test_art1_malformed_signature_and_unsigned_placeholders
test_g3_trust.TrustLab.test_schema_binding_and_order
test_g3_trust.TrustLab.test_epoch_idempotence_time_and_offline_boundaries
test_g3_trust.TrustLab.test_permanent_revocations_withdrawals_and_floors
test_g3_trust.TrustLab.test_witness_missing_different_config_tampering_and_lost_state
test_g3_trust.TrustLab.test_atomic_failure_and_pending_crash_recovery
test_g3_trust.TrustLab.test_pending_recovery_writable_nondestructive_sync_and_failure
test_g3_windows_supervisor.WindowsNative.test_real_job_caps_and_two_distinct_native_metrics
test_g3_windows_supervisor.WindowsNative.test_failed_assignment_never_releases_gate
test_g3_windows_supervisor.WindowsNative.test_native_commit_limit_denies_without_touching_large_pages
test_g3_windows_supervisor.WindowsNative.test_active_process_limit_prevents_tiny_child_task
test_g3_windows_supervisor.WindowsNative.test_real_kill_on_last_job_handle_close
test_g3_windows_supervisor.WindowsNative.test_wall_cancel_steps_output_and_recovery
test_g3_windows_supervisor.WindowsNative.test_windows_publication_real_cli_and_actual_metrics
test_g3_windows_supervisor.WindowsNative.test_slow_first_and_final_fsync_and_late_link_under_job
""".split())

def _unit_ids(prefix):
    found=set()
    for f in (HERE/"tests").glob(prefix):
        for c in ast.parse(f.read_bytes()).body:
            if isinstance(c,ast.ClassDef):
                found.update(f.stem+"."+c.name+"."+v.name for v in c.body if isinstance(v,ast.FunctionDef) and v.name.startswith("test_"))
    return found

def _run_ids(ids):
    sys.path.insert(0,str(HERE/"tests"))
    loader_=unittest.defaultTestLoader
    suite=loader_.loadTestsFromNames(sorted(ids))
    # Completed strict test IDs and actual failure details, no skip promotion.
    real_factory=review_gate.make_result;receipts=[]
    def observe(*a,**kw):
        result=real_factory(*a,**kw);receipts.append(result);return result
    with patch.object(review_gate,"make_result",side_effect=observe):
        r,blocks=review_gate.unit_gate(suite,ids)
    r["failure_details"]=[]
    if receipts:
        for category,entries in (("failure",receipts[0].failures),("error",receipts[0].errors)):
            for test,detail in entries:r["failure_details"].append({"id":test.id(),"kind":category,"detail":detail[-4096:]})
    r["blocks"]=blocks
    r["required"]=len(ids)
    return r

# Public static selection replaces the archived private measurement receipt.
# A digest binds every ID and its group, not just the partition cardinalities.
_G1_GROUP_MANIFEST="arl6/g3/g1-test-groups.v1.json"
_G1_GROUP_SCHEMA="arl.test-group/1"
_G1_GROUP_SHA="sha256:ca330698bf7af4751e04a3c591f8953bd1e2bd4fd79144bfdd112f2cf6ec8191"


def _decode_g1_groups(raw):
    # This is a static engineering catalog, not an ARL protocol object:
    # trailing LF is permitted, but duplicate keys and other ambiguous JSON
    # are rejected by the bounded, strict loader.
    doc=data.load_json(raw,limit=16384,require_canonical=False)
    need(type(doc) is dict and set(doc)=={"schema","portable","requires_legacy_windows_backend"}
         and doc["schema"]==_G1_GROUP_SCHEMA,"G1 group catalog schema")
    def group(name,count):
        ids=doc[name]
        need(type(ids) is list and len(ids)==count and all(type(x) is str for x in ids)
             and ids==sorted(set(ids)),"G1 group catalog list: "+name)
        return set(ids)
    portable=group("portable",101)
    historical=group("requires_legacy_windows_backend",9)
    need(not(portable&historical) and portable|historical==review_gate.REQUIRED_TEST_IDS,"G1 partition")
    return portable,historical


def _g1_groups():
    path=HERE/_G1_GROUP_MANIFEST
    # Bound reads even if a local distribution is incomplete or malformed.
    with path.open("rb") as f:
        raw=f.read(16385)
    need(data.digest(raw)==_G1_GROUP_SHA,"G1 group catalog digest")
    portable,historical=_decode_g1_groups(raw)
    # Explicitly excluded methods must still exist as source tests; they
    # cannot be removed and silently presented as an unchanged catalog.
    need(portable|historical<=review_gate.expected_on_disk(HERE/"tests"),"G1 group catalog source coverage")
    return portable,historical


def suite(*,direct_only=False):
    """One platform's non-repeated functional/physical gate. T2 separate."""
    need(platform.system() in ("Linux","Windows"),"supported platform")
    win=platform.system()=="Windows"
    need(_unit_ids("test_g3_*.py")==REQUIRED_G3_TESTS,"fixed G3 method catalog changed")
    need(_unit_ids("test_g2_*.py")==g2.REQUIRED_G2_TESTS,"fixed G2 method catalog changed")
    # Same frozen 101/9 partition; the source distribution contains the ID
    # catalog, not historical run results. Historical Windows Rust remains
    # separately validated with the exact legacy backend, never substituted.
    g1ids,g1not=_g1_groups()
    # G2 Linux parent-local signal/fsync injection cannot stand in for Win64
    # two-Job tests; eight real Windows-native tests are the replacement scope.
    exclude_g2={x for x in g2.REQUIRED_G2_TESTS if x.startswith("test_g2_publication.") and not x.endswith(".test_project_deadline_shared_with_parent")} if win else set()
    g2ids=g2.REQUIRED_G2_TESTS-exclude_g2
    exclude_g3=({x for x in REQUIRED_G3_TESTS if x.startswith("test_g3_benchmark.MatrixControls.")} if win else
                {x for x in REQUIRED_G3_TESTS if x.startswith("test_g3_windows_supervisor.")})
    unrun_other_peer=set()
    if win and not os.environ.get("ARL_G3_OQS"):
        # This optional third-peer independent cross check is executed on Linux;
        # no Windows pass is attributed. Native/BC proof remains mandatory.
        unrun_other_peer={"test_g3_crypto.CryptoIndependent.test_independent_native_oqs_all_contexts"}
    blocked_native=set()
    if direct_only:
        # G3 crypto may be directly exercised with pinned BC in an isolated
        # laboratory; do not count this as native P5 supervised execution.
        blocked_native={x for x in REQUIRED_G3_TESTS if x.startswith("test_g3_integration.NativeCLI.") and not x.endswith(".test_cli_production_and_missing_explicit_lab_denied")}
        blocked_native|={"test_g3_crypto.CryptoConfigured.test_no_child_process_native",
                         "test_g3_cms.CMSConfigured.test_native_no_subprocess",
                         "test_g3_cms.CMSIndependent.test_native_bc_bidirectional",
                         "test_g3_crypto.CryptoIndependent.test_independent_bc_native_context"}
        if "test_g3_crypto.CryptoIndependent.test_independent_native_oqs_all_contexts" not in unrun_other_peer:
            blocked_native.add("test_g3_crypto.CryptoIndependent.test_independent_native_oqs_all_contexts")
    gids=REQUIRED_G3_TESTS-exclude_g3-unrun_other_peer-blocked_native
    need(crypto.backend_available(),"pinned lab crypto unavailable")
    # Only one serial suite runner: physical deadlines have no concurrent
    # fault injectors or competing gate subprocesses.
    # Run G3 first so failures in the newly added route surface promptly.
    gu=_run_ids(gids)
    # Re-execute originals; no reliance on archived results.
    g2fixed=g2.run_accept(HERE/"fixtures")
    need(set(g2fixed["observed"])==REQUIRED_G2_IDS,"G2 fixed original cases")
    g2unit=_run_ids(g2ids)
    g1unit=_run_ids(g1ids)
    mutants=mutation_probe()
    contract_id="test_g3_integration.LabIntegration.test_four_deferred_contracts_signed_and_trust_state"
    bad=set(gu["failed"])|{x["test"] for x in gu["skipped"]}|set(gu["expected_failures"])
    good=contract_id in gu["ids"] and contract_id not in bad
    contract_evidence={x:{"status":"passed" if good else "blocked","method":contract_id} for x in sorted(g2.DEFERRED_CONTRACTS)}
    failed=bool(g2fixed["failures"] or any(x["failed"] or x["unexpected_successes"] for x in (gu,g2unit,g1unit)))
    blocked=bool(blocked_native or not good or any(x["blocks"] for x in (gu,g2unit,g1unit)))
    return {"schema":"arl.g3.platform-gate/1","result":"blocked" if blocked else "fail" if failed else "pass",
            "scope":"platform-applicable isolated lab only","meta":metadata(),"formal_release":False,
            "g1_unit":g1unit,"g1_historical_not_run":sorted(g1not),
            "g1_selection":{"schema":_G1_GROUP_SCHEMA,"sha256":_G1_GROUP_SHA,
                            "portable_methods":len(g1ids),"legacy_not_run":len(g1not)},
            "g2_unit":g2unit,"g2_fixed":g2fixed,"g2_linux_specific_not_run":sorted(exclude_g2),
            "g3_unit":gu,"g3_other_platform_not_run":sorted(exclude_g3),"g3_other_peer_not_run":sorted(unrun_other_peer),
            "g3_supervised_blocked":sorted(blocked_native),"four_p_contracts":contract_evidence,
            "mutation_probes":mutants,
            "not_claimed":["T2 platform matrix (separate receipt)","T3 performance or production governance",
                           "historical Rust runtime when not installed","private cross-platform secret-bearing fixture identity"]}

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    sp=p.add_subparsers(dest="command",required=True)
    m=sp.add_parser("make-bundle");m.add_argument("--out",required=True)
    d=sp.add_parser("determinism");d.add_argument("--bundle",required=True);d.add_argument("--zone",required=True,choices=("UTC","Asia/Shanghai"))
    d.add_argument("--language",required=True,choices=("en","zh"));d.add_argument("--repeat",required=True,type=int);d.add_argument("--out",required=True)
    c=sp.add_parser("compare");c.add_argument("files",nargs="+");c.add_argument("--one-platform",choices=("Linux","Windows"));c.add_argument("--out")
    u=sp.add_parser("mutations");u.add_argument("--out")
    v=sp.add_parser("suite");v.add_argument("--out",required=True);v.add_argument("--direct-only",action="store_true")
    args=p.parse_args(argv)
    out=getattr(args,"out",None)
    if not __debug__:emit(out,{"result":"blocked","reason":"optimized interpreter"});return 3
    try:
        if args.command=="make-bundle":
            with Path(out).open("xb") as f:f.write(make_t2_bundle())
            return 0
        if args.command=="determinism":
            x=determinism(Path(args.bundle).read_bytes(),args.zone,args.language,args.repeat)
        elif args.command=="compare":x=compare(args.files,one_platform=args.one_platform)
        elif args.command=="mutations":x={"result":"pass","mutations":mutation_probe()}
        elif args.command=="suite":x=suite(direct_only=args.direct_only)
        else:raise AssertionError("unknown command")
    except Exception as exc:
        x={"result":"blocked","reason":type(exc).__name__,"detail":str(exc)[:200]}
        if args.command=="determinism":x["requested"]={"platform":platform.system(),"zone":args.zone,"language":args.language,"repeat":args.repeat}
    emit(out,x)
    return 0 if x["result"]=="pass" else 3 if x["result"]=="blocked" else 1
if __name__=="__main__":raise SystemExit(main())
