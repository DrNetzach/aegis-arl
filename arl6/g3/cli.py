"""Local isolated public-release laboratory entry point; no production trust.

The only CLI execution input is the frozen minimal synthetic fixture. A public
bundle carries signed byte strings and *test* root public key, never authority
or a real private key. A separate explicit --test-lab opt-in is mandatory.
"""
import argparse
import os
import re
from pathlib import Path
import sys
import tempfile
import time
from .. import data
from ..errors import ArlError
from ..g2 import report
from . import loader

ROOT=Path(__file__).resolve().parents[2]
FIX=ROOT/"fixtures"/"r3"
BUNDLE_SCHEMA="arl.g3.public-fixture/1"
MAX_BUNDLE=2*data.MIB

def _fixture(name):
    # Only frozen test fixtures. No paths are interpreted from bundle fields.
    return (FIX/name).read_bytes()

def synthetic_assets():
    art=bytes.fromhex(_fixture("minimal.arlb.hex").decode("ascii"))
    return art,_fixture("policy.test.json"),_fixture("snapshot.json")

def make_public_bundle():
    """Ephemeral random lab keys; return only public signed materials."""
    from . import crypto,trust,package
    root=signer=None
    try:
        root=crypto.generate_test_signing_key();signer=crypto.generate_test_signing_key()
        body=data.load_json(_fixture("trust.empty.json"))
        body["root"]=data.digest(root.public_key)
        body["keys"]=[{"kid":data.digest(signer.public_key),"subject":"lab","use":"sign",
                       "public":signer.public_key.hex(),"from_ms":"800","until_ms":"3000"}]
        manifest=data.load_json(_fixture("manifest.unsigned.json"))
        manifest["signer"]=data.digest(signer.public_key)
        art=bytes.fromhex(_fixture("minimal.arlb.hex").decode("ascii"))
        wire=package.create_plain(manifest,art,signer,test_lab=True)
        tr=trust.create_art1(body,root,test_lab=True)
        return data.canonical({"schema":BUNDLE_SCHEMA,"root_public":root.public_key.hex(),
                               "trust":tr.hex(),"release":wire.hex()},limit=MAX_BUNDLE)
    finally:
        if signer is not None:signer.destroy()
        if root is not None:root.destroy()

def _decode_bundle(raw,guard=None):
    if guard is not None:guard.step(max(1,len(raw)),phase="package",path="package")
    obj=data.load_json(raw,limit=MAX_BUNDLE,code="P_FORMAT",phase="package",path="package")
    if type(obj) is not dict or set(obj)!={"schema","root_public","trust","release"} or obj["schema"]!=BUNDLE_SCHEMA:
        raise ArlError("P_FORMAT","package","package")
    out=[]
    for key,maxlen in (("root_public",1952),("trust",MAX_BUNDLE//2),("release",MAX_BUNDLE//2)):
        v=obj[key]
        if type(v) is not str or not 0<len(v)<=2*maxlen or len(v)%2 or any(x not in "0123456789abcdef" for x in v):
            raise ArlError("P_FORMAT","package","package")
        out.append(bytes.fromhex(v))
    if len(out[0])!=1952:raise ArlError("P_TRUST","trust","package/trust")
    return tuple(out)

def run_public_bundle(raw,*,test_lab=False,guard=None,route="current"):
    """Research-only fixed T1a public signed material run."""
    if test_lab is not True:return loader.failure("current",ArlError("P_DENIED","authorize","project"))
    from . import trust,trust_store,package
    try:
        pk,tr,wire=_decode_bundle(raw,guard)
        cfg=trust.TrustConfig(root_public=pk,publishers=frozenset({"lab"}),max_offline_age_ms=1200,
                              max_key_lifetime_ms=5000,test_lab=True)
        art=bytes.fromhex(_fixture("minimal.arlb.hex").decode("ascii"));policy=_fixture("policy.test.json")
        with tempfile.TemporaryDirectory(prefix="arl6-g3-lab-") as tmp:
            witness=trust_store.LabWitness()
            store=trust_store.TrustStore.create(Path(tmp)/"trust.json",cfg,witness)
            store.accept(tr,now_ms=1010,supervisor=guard)
            authority=loader.LabAuthority(1010,test_lab=True)
            permit=authority.permit(transport_id=data.digest(wire),policy_id=data.digest(policy),route=route,expires_ms=2000)
            historical={}
            if route=="historical":
                view=store.view(1010,supervisor=guard)
                auth=package.HistoricalAuthorization(data.digest(wire),view.digest,1010,2000)
                historical=dict(archived_art1=tr,archive_config=cfg,archived_now_ms=1010,historical_authorization=auth)
            env=loader.evaluate(wire,policy,loader._FROZEN_MINIMAL,authority=authority,permit=permit,store=store,route=route,
                                test_lab=True,guard=guard,expected_artifact=data.digest(art),**historical)
            return loader.validate_envelope(env)
    except ArlError as e:return loader.failure(route,e)
    except (OSError,ValueError,TypeError,AttributeError,KeyError):return loader.failure(route,ArlError("I_HOST","report","report"))

def run_private_minimal(*,test_lab=False,guard=None):
    """Generate and consume one genuine P3 synthetic recipient release.

    Private keys never enter the persistent bundle or result. Native mature
    libraries only for actual supervised caller; direct trusted test driver may
    use another explicitly pinned interoperability backend.
    """
    if test_lab is not True:return loader.failure("current",ArlError("P_DENIED","authorize","project"))
    from . import crypto,cms,trust,trust_store,package
    keys=[]
    try:
        if not cms.lab_available():raise ArlError("P_AUTH","package","package")
        root=crypto.generate_test_signing_key();keys.append(root)
        signer=crypto.generate_test_signing_key();keys.append(signer)
        recipient=cms.generate_test_recipient_key();keys.append(recipient)
        cfg=trust.TrustConfig(root_public=root.public_key,publishers=frozenset({"lab"}),
                              max_offline_age_ms=1200,max_key_lifetime_ms=5000,test_lab=True,
                              recipients=frozenset({"lab_recipient"}))
        body=data.load_json(_fixture("trust.empty.json"));body["root"]=data.digest(root.public_key)
        body["keys"]=sorted([
            {"kid":data.digest(signer.public_key),"subject":"lab","use":"sign","public":signer.public_key.hex(),"from_ms":"800","until_ms":"3000"},
            {"kid":data.digest(recipient.public_key),"subject":"lab_recipient","use":"kem","public":recipient.public_key.hex(),"from_ms":"800","until_ms":"3000"}],key=lambda x:x["kid"])
        manifest=data.load_json(_fixture("manifest.unsigned.json"))
        manifest.update(signer=data.digest(signer.public_key),protection="cms1",recipient=data.digest(recipient.public_key))
        art=bytes.fromhex(_fixture("minimal.arlb.hex").decode("ascii"));policy=_fixture("policy.test.json")
        tr=trust.create_art1(body,root,test_lab=True)
        wire=package.create_private(manifest,art,signer,recipient.public_key,test_lab=True)
        if guard is not None:guard.step(max(1,len(wire)+len(tr)),phase="package",path="package")
        with tempfile.TemporaryDirectory(prefix="arl6-g3-lab-") as tmp:
            store=trust_store.TrustStore.create(Path(tmp)/"trust.json",cfg,trust_store.LabWitness())
            store.accept(tr,now_ms=1010,supervisor=guard)
            authority=loader.LabAuthority(1010,test_lab=True)
            permit=authority.permit(transport_id=data.digest(wire),policy_id=data.digest(policy),route="current",expires_ms=2000)
            recipient_auth=package.RecipientAuthorization("lab_recipient",recipient,data.digest(wire),2000)
            r=loader.evaluate(wire,policy,loader._FROZEN_MINIMAL,authority=authority,permit=permit,store=store,
                              test_lab=True,guard=guard,expected_artifact=data.digest(art),mode="cms1",
                              recipient_authorization=recipient_auth)
            return loader.validate_envelope(r)
    except ArlError as e:return loader.failure("current",e)
    except (OSError,ValueError,TypeError,KeyError,AttributeError):return loader.failure("current",ArlError("I_HOST","report","report"))
    finally:
        for key in reversed(keys):key.destroy()

def _worker(raw,g):
    # Full G3 supervised run MUST use in-process crypto. External providers
    # may only be exercised by explicitly direct lab verification tests.
    from . import crypto
    mode=os.environ.get("ARL_G3_BACKEND")
    if mode not in ("oqs","native") or not crypto.backend_available():
        raise ArlError("I_HOST","package","package")
    req=data.load_json(raw,limit=MAX_BUNDLE,code="P_DENIED",phase="input",path="project")
    if req=={"command":"private-minimal"}:
        if mode!="native":raise ArlError("P_AUTH","package","package")
        return loader.envelope_bytes(run_private_minimal(test_lab=True,guard=g))
    if type(req) is not dict or set(req)!={"bundle","route"} or type(req["bundle"]) is not str:
        raise ArlError("P_DENIED","authorize","project")
    b=Path(req["bundle"])
    try:
        if not b.is_file():raise OSError
        with b.open("rb") as f: material=f.read(MAX_BUNDLE+1)
    except OSError:raise ArlError("P_FORMAT","package","package") from None
    if len(material)>MAX_BUNDLE:raise ArlError("P_FORMAT","package","package")
    g.step(max(1,len(material)),phase="package",path="package")
    return loader.envelope_bytes(run_public_bundle(material,test_lab=True,guard=g,route=req["route"]))

def _validate(raw):
    loader.validate_envelope(raw);return True

def _emit(raw,stream=None):
    out=sys.stdout.buffer if stream is None else stream
    out.write(raw);out.flush()

def _failure(exc,route="current",*,stream=None):
    obj=loader.failure(route,exc);_emit(loader.envelope_bytes(obj),stream);return 2

def main(argv=None):
    p=argparse.ArgumentParser(prog="arl6.g3",description="G3 isolated test-lab only; production is permanently disabled")
    sub=p.add_subparsers(dest="command",required=True)
    sub.add_parser("version")
    # The signing command is explicit and emits only public synthetic bytes.
    g=sub.add_parser("generate-public-bundle");g.add_argument("--test-lab",action="store_true")
    run=sub.add_parser("run-public-bundle");run.add_argument("--test-lab",action="store_true")
    run.add_argument("--bundle",required=True)
    run.add_argument("--route",choices=("current","historical"),default="current")
    private=sub.add_parser("run-private-minimal");private.add_argument("--test-lab",action="store_true")
    for q in (run,private):
        q.add_argument("--hard-wall-ms",type=int,default=30000)
        q.add_argument("--hard-memory-bytes",type=int,default=512*data.MIB)
        q.add_argument("--hard-steps",type=int,default=100_000_000)
    # No production arguments are parsed into grants.
    sub.add_parser("production")
    args=p.parse_args(argv)
    if args.command=="version":
        _emit(data.canonical({"stage":"G3","semantics":data.SEMANTICS,"mode":"test-lab",
                              "production":False,"real_collection":False,"signed_research":True}));return 0
    if not getattr(args,"test_lab",False):
        return _failure(ArlError("P_DENIED","authorize","project"),getattr(args,"route","current"))
    if args.command=="generate-public-bundle":
        try:_emit(make_public_bundle());return 0
        except (ArlError,OSError,ValueError):return _failure(ArlError("P_AUTH","package","package"))
    from ..g2 import supervisor
    beginning=time.monotonic_ns()
    route=getattr(args,"route","current")
    try:
        limits=supervisor.HostLimits(args.hard_wall_ms,args.hard_memory_bytes,args.hard_steps)
        request=data.canonical({"command":"private-minimal"} if args.command=="run-private-minimal" else {"bundle":str(args.bundle),"route":route})
        # Only run if a real bounded crypto+VM process-tree path is provided.
        # No fallback to direct/unsupervised execution for the user-facing CLI.
        got=supervisor.run_supervised(_worker,request,limits,validate=_validate,beginning_ns=beginning)
        if got.diagnostic is not None:return _failure(got.diagnostic,route)
        if got.payload is None:return _failure(ArlError("I_HOST","report","report"),route)
        # Worker already schema-validated canonical bytes. Read only a bounded
        # fixed top-level prefix for prospective business exit code; never
        # parse/rewrite the entire envelope outside the final supervisor.
        match=re.match(rb'\{"adopted_decision_ms":(?:"[0-9]{1,20}"|null),"formal_success":false,"lab_committed":(true|false),',got.payload[:128])
        if match is None:return _failure(ArlError("E_INTERNAL","report","report"),route)
        status=match.group(1)==b"true"
        # Outer physical observations belong to the separate transport receipt;
        # retain unmodified R2 bytes, signed identity and one-use lab commit.
        def confirmed(wall,peak,commit_peak=None):
            receipt={"status":"lab_transport_confirmed","success_receipt":bool(status),
                     "production_approved":False,"sha256":data.digest(got.payload),
                     "wall_ms":str(wall),"peak_bytes":None if peak is None else str(peak)}
            if sys.platform=="win32":
                receipt["peak_working_set_bytes"]=None if peak is None else str(peak)
                receipt["peak_job_commit_bytes"]=None if commit_peak is None else str(commit_peak)
            _emit(data.canonical(receipt)+b"\n",sys.stderr.buffer)
        def stopped(exc,attempted):
            if not attempted:return _failure(exc,route)
            failure=loader.failure(route,exc)
            _emit(data.canonical({"status":"commit_in_doubt","success_receipt":False,
                                  "production_approved":False,"failure":failure})+b"\n",sys.stderr.buffer)
            return 2
        if sys.platform=="win32":
            published=supervisor.publish_windows_stdout(got,limits,validate=_validate)
            attempted=bool(published.publication_flags & supervisor.STDOUT_ATTEMPTED)
            if published.diagnostic is not None:return stopped(published.diagnostic,attempted)
            if not (published.publication_flags & supervisor.STDOUT_FLUSHED):
                return stopped(ArlError("I_HOST","report","report"),attempted)
            if time.monotonic_ns()>=got.deadline_ns:return stopped(ArlError("I_TIME","report","report"),True)
            peak=max(got.peak_bytes or 0,published.peak_bytes or 0) or None
            commit_peak=max(got.peak_commit_bytes or 0,published.peak_commit_bytes or 0) or None
            confirmed(published.wall_ms,peak,commit_peak)
        else:
            guard=supervisor.PublicationGuard(got,limits);attempted=False
            try:
                with guard.enforce():
                    guard.output(got.payload);_validate(got.payload)
                    guard.step(max(1,len(got.payload)));guard.check()
                    attempted=True;_emit(got.payload);guard.check()
                    wall=guard.wall_ms();peak=guard.peak_bytes();guard.check()
            except ArlError as e:return stopped(e,attempted)
            confirmed(wall,peak)
        return 0 if status else 2
    except (ArlError,ValueError,OSError,TypeError,AttributeError,KeyError):
        return _failure(ArlError("I_HOST","report","report"),route)
