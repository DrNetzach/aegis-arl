"""Real signed synthetic P5 integration and independent F07-F10 cases."""
from pathlib import Path
from copy import deepcopy
import struct
import os
import json
import sys
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import host,report,replay,vm,compiler,verifier
from arl6.g3 import cli,loader,crypto,trust,trust_store,package

R=Path(__file__).resolve().parents[1]/"fixtures"/"r3"
def frozen(name):return (R/name).read_bytes()
def obj(name):return data.load_json(frozen(name))
def sign_exact(manifest,artifact,signer):
    """Independent P2 byte construction; deliberately permits bad contents."""
    m=manifest if isinstance(manifest,bytes) else data.canonical(manifest)
    frame=b"ARP1"+signer.kid+struct.pack("<I",len(m))+m+struct.pack("<I",len(artifact))+artifact
    return frame+crypto.sign(signer,frame,b"ARL.release.1")

class LabIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not crypto.backend_available():raise RuntimeError("locked lab crypto dependency unavailable")
        cls.root=crypto.generate_test_signing_key()
        cls.signer=crypto.generate_test_signing_key()
        cls.art,cls.policy,cls.snapshot=cli.synthetic_assets()
        cls.config=trust.TrustConfig(root_public=cls.root.public_key,publishers=frozenset({"lab"}),
                    max_offline_age_ms=1200,max_key_lifetime_ms=5000,test_lab=True)
        cls.body=obj("trust.empty.json");cls.body["root"]=data.digest(cls.root.public_key)
        cls.body["keys"]=[{"kid":data.digest(cls.signer.public_key),"subject":"lab","use":"sign",
                           "public":cls.signer.public_key.hex(),"from_ms":"800","until_ms":"3000"}]
        cls.manifest=obj("manifest.unsigned.json");cls.manifest["signer"]=data.digest(cls.signer.public_key)
        cls.frame=trust.create_art1(cls.body,cls.root,test_lab=True)
        cls.wire=sign_exact(cls.manifest,cls.art,cls.signer)
    @classmethod
    def tearDownClass(cls):
        for name in ("root","signer"):
            k=getattr(cls,name,None)
            if k is not None:k.destroy()

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix="arl-g3-accept-")
        self.addCleanup(self.temp.cleanup)
        self.path=Path(self.temp.name)/"state.json"
        self.witness=trust_store.LabWitness()
        self.store=trust_store.TrustStore.create(self.path,self.config,self.witness)
        self.store.accept(self.frame,now_ms=1010)
        self.authority=loader.LabAuthority(1010,test_lab=True)

    def permit(self,raw=None,policy=None,route="current"):
        return self.authority.permit(transport_id=data.digest(self.wire if raw is None else raw),
                 policy_id=data.digest(self.policy if policy is None else policy),route=route,expires_ms=2800)

    def run_lab(self,raw=None,policy=None,snapshot=None,route="current",permit=None,**kw):
        raw=self.wire if raw is None else raw
        policy=self.policy if policy is None else policy
        # In negative preauthorization cases pass deliberately invalid bytes.
        snapshot=self.snapshot if snapshot is None else snapshot
        permit=self.permit(raw,policy,route) if permit is None else permit
        return loader.validate_envelope(loader.evaluate(raw,policy,snapshot,authority=self.authority,
                    permit=permit,store=self.store,route=route,test_lab=True,**kw))

    def assert_fail(self,r,code,phase=None,*,paid=None):
        self.assertIs(r["lab_committed"],False)
        self.assertIs(r["formal_success"],False);self.assertIs(r["production_approved"],False)
        self.assertIsNone(r["release_identity"])
        t=r["test_report"];self.assertEqual(t["overall"],"unknown");self.assertEqual(t["scope"],"none")
        self.assertEqual(t["diagnostic"]["code"],code)
        if phase:self.assertEqual(t["diagnostic"]["phase"],phase)
        self.assertIsNone(t["identity"]);self.assertIsNone(t["as_of_ms"])
        self.assertEqual(t["rules"],[]);self.assertEqual(t["evidence"],[])
        if paid is not None:self.assertEqual((t["resources"]["work"],t["resources"]["memory"]),paid)
        self.assertEqual(self.authority.commits,0)

    def update(self,**changes):
        b=deepcopy(self.body);b.update(epoch="2",updated_ms="1010",**changes)
        f=trust.create_art1(b,self.root,test_lab=True)
        self.store.accept(f,now_ms=1010)
        return f

    def test_real_public_and_single_use_lab_only(self):
        perm=self.permit()
        r=self.run_lab(permit=perm)
        self.assertTrue(r["lab_committed"]);self.assertEqual(self.authority.commits,1)
        self.assertEqual(r["mode"],"test-lab");self.assertIs(r["formal_success"],False)
        self.assertEqual(r["route"],"current");self.assertEqual(r["trust"]["current"],"trusted")
        self.assertEqual(r["release_identity"]["manifest"],data.digest(data.canonical(self.manifest)))
        self.assertEqual(r["release_identity"]["transport"],data.digest(self.wire))
        self.assertEqual(r["release_identity"]["artifact"],data.digest(self.art))
        self.assertEqual(r["test_report"]["mode"],"test")
        self.assertEqual(data.canonical(replay.logical_projection(r["test_report"])),
                         data.canonical(replay.logical_projection(obj("report.expected.json"))))
        reused=self.run_lab(permit=perm)
        self.assertEqual(reused["test_report"]["reason"],"P_DENIED")
        self.assertFalse(reused["lab_committed"]);self.assertEqual(self.authority.commits,1)

    def test_f07_release_signature_and_truncation_pre_execution(self):
        for label,wire,code in (("signature",self.wire[:-1]+bytes([self.wire[-1]^1]),"P_SIGNATURE"),
                                ("trunc",self.wire[:-1],"P_FORMAT")):
            with self.subTest(label=label):
                with patch.object(host,"authorize",side_effect=AssertionError("authorization before package")) as a,patch.object(vm,"run_managed",side_effect=AssertionError("VM before package")) as v:
                    r=self.run_lab(raw=wire,snapshot=b"not inspected")
                self.assert_fail(r,code,paid=("0","0"));self.assertEqual((a.call_count,v.call_count),(0,0))

    def test_f07_revoked_and_bad_root_signature_low_epoch(self):
        wrong=self.frame[:-1]+bytes([self.frame[-1]^1])
        with self.assertRaises(ArlError) as err:self.store.accept(wrong,now_ms=1010)
        self.assertEqual(err.exception.code,"P_TRUST")
        self.update(revoked=[self.manifest["signer"]])
        r=self.run_lab(snapshot=b"not inspected")
        self.assert_fail(r,"P_REVOKED",paid=("0","0"))
        with self.assertRaises(ArlError) as err:self.store.accept(self.frame,now_ms=1010)
        self.assertEqual(err.exception.code,"P_TRUST")

    def test_f08_signed_bad_digest_and_opcode(self):
        bad=deepcopy(self.manifest);bad["artifact"]["size"]=1
        erroneous=sign_exact(bad,self.art,self.signer)
        with patch.object(host,"authorize",side_effect=AssertionError("premature authorize")) as a:
            self.assert_fail(self.run_lab(raw=erroneous,snapshot=b"not inspected"),"P_DIGEST",paid=("0","0"))
        self.assertEqual(a.call_count,0)
        # B4-opcode is independent frozen vector, not produced by current compiler.
        y=next(data.load_json(line,require_canonical=False) for line in frozen("binary.jsonl").splitlines()
               if b'"B4-opcode"' in line)
        art=bytes.fromhex(y["hex"]);bad=deepcopy(self.manifest)
        bad["artifact"]={"size":len(art),"digest":data.digest(art)}
        wire=sign_exact(bad,art,self.signer)
        with patch.object(host,"authorize",side_effect=AssertionError("premature authorize")) as a:
            self.assert_fail(self.run_lab(raw=wire,snapshot=b"not inspected"),"B_OPCODE","verify",paid=("0","0"))
        self.assertEqual(a.call_count,0)

    def test_four_deferred_contracts_signed_and_trust_state(self):
        rows={x["id"]:x for x in obj("contracts.json")}
        self.assertEqual(set(rows)&{"P1-missing","P1-wrong","P4-expired","P4-down"},
                         {"P1-missing","P1-wrong","P4-expired","P4-down"})
        m=deepcopy(self.manifest);m["protection"]=rows["P1-missing"]["changes"]["/protection"]
        r=self.run_lab(raw=sign_exact(m,self.art,self.signer),snapshot=b"not inspected")
        self.assertFalse(r["lab_committed"]);self.assertIsNone(r["release_identity"])
        self.assertIn(r["test_report"]["diagnostic"]["code"],("P_FORMAT","P_AUTH"))
        m=deepcopy(self.manifest);m["artifact"]["size"]=rows["P1-wrong"]["changes"]["/artifact/size"]
        self.assert_fail(self.run_lab(raw=sign_exact(m,self.art,self.signer)),"P_DIGEST",paid=("0","0"))
        expired=deepcopy(self.body);expired["expires_ms"]=rows["P4-expired"]["changes"]["/expires_ms"]
        frame=trust.create_art1(expired,self.root,test_lab=True)
        # Empty high-water state for expiry, not an idempotence/rollback collision.
        w=trust_store.LabWitness();s=trust_store.TrustStore.create(Path(self.temp.name)/"expired.json",self.config,w)
        with self.assertRaises(ArlError) as err:s.accept(frame,now_ms=1010)
        self.assertEqual(err.exception.code,"P_TRUST")
        self.update()
        with self.assertRaises(ArlError) as err:self.store.accept(self.frame,now_ms=1010)
        self.assertEqual(err.exception.code,"P_TRUST")

    def test_p5_authorize_before_snapshot(self):
        q=obj("policy.test.json");q["grants"]=[];p=data.canonical(q)
        self.assert_fail(self.run_lab(policy=p,snapshot=b"not inspected"),"P_DENIED","authorize",paid=("0","0"))
        forged=loader.LabPermit(object(),data.digest(self.wire),data.digest(self.policy),"current",2800)
        self.assert_fail(self.run_lab(permit=forged,snapshot=b"not inspected"),"P_DENIED","authorize",paid=("0","0"))
        # No signed lab result via the G2 unsigned entrance; no production
        # approval via the laboratory either.
        self.assert_fail(loader.evaluate(self.wire,self.policy,b"not inspected"),"P_DENIED","authorize",paid=("0","0"))

    def test_p5_cli_snapshot_open_only_after_permission(self):
        q=obj("policy.test.json");q["grants"]=[];policy=data.canonical(q)
        real=Path.open
        opened=[]
        def trace(path,*a,**kw):
            if path.name=="snapshot.json":
                opened.append(str(path))
                raise AssertionError("snapshot file opened before authorization")
            return real(path,*a,**kw)
        with patch.object(Path,"open",trace):
            r=self.run_lab(policy=policy,snapshot=loader._FROZEN_MINIMAL)
        self.assert_fail(r,"P_DENIED","authorize",paid=("0","0"))
        self.assertEqual(opened,[])

    def test_f09_valid_epoch_change_is_rechecked(self):
        r=self.run_lab(before_commit=lambda:self.update())
        self.assertTrue(r["lab_committed"]);self.assertEqual(self.authority.commits,1)
        self.assertEqual(r["trust"]["adopted"]["epoch"],"1")
        self.assertEqual(r["trust"]["checked"]["epoch"],"2")
        self.assertNotEqual(r["trust"]["adopted"]["digest"],r["trust"]["checked"]["digest"])
        self.assertEqual(r["trust"]["current"],"trusted")

    def test_f09_revoked_authorization_precommit(self):
        permit=self.permit()
        r=self.run_lab(permit=permit,before_commit=lambda:self.authority.revoke(permit))
        self.assert_fail(r,"P_DENIED","report",paid=("57","7511"))

    def test_f09_expired_trust_precommit(self):
        r=self.run_lab(before_commit=lambda:self.authority.advance(2000))
        self.assert_fail(r,"P_TRUST","report",paid=("57","7511"))
        self.assertEqual(r["trust"]["current"],"expired")

    def test_f09_withdrawal_precommit_then_historical(self):
        r=self.run_lab(before_commit=lambda:self.update(withdrawn=[{"publisher":"lab","release":"demo","version":"1"}]))
        self.assert_fail(r,"P_REVOKED","report",paid=("57","7511"))
        self.assertEqual(r["trust"]["current"],"withdrawn")
        view=trust.parse_art1(self.frame,self.config,1010)
        archive_authorization=package.HistoricalAuthorization(data.digest(self.wire),view.digest,1010,2800)
        before=self.path.read_bytes()
        h=self.run_lab(route="historical",archived_art1=self.frame,archive_config=self.config,
                       archived_now_ms=1010,historical_authorization=archive_authorization)
        self.assertTrue(h["lab_committed"]);self.assertFalse(h["formal_success"]);self.assertEqual(h["route"],"historical")
        self.assertEqual(h["trust"]["current"],"withdrawn")
        self.assertEqual(h["adopted_decision_ms"],"1010");self.assertEqual(h["trust"]["adopted"]["epoch"],"1")
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual((h["test_report"]["resources"]["work"],h["test_report"]["resources"]["memory"]),("57","7511"))

    def test_p5_version_race_no_success(self):
        m=deepcopy(self.manifest);m["version"]="2";wire=sign_exact(m,self.art,self.signer)
        def update():
            package.load_release(wire,self.store,now_ms=1010,mode="plain",test_lab=True)
        r=self.run_lab(before_commit=update)
        self.assert_fail(r,"P_ROLLBACK","report",paid=("57","7511"))

    def test_f10_manifest_exact_invalid_bytes(self):
        m=data.canonical(self.manifest)
        variants=[b"",m[:-1],b"x"*(2*data.MIB+1),m.replace(b'{',b'{"schema":"arl.manifest/2",',1),
                  b"["*33+b"null"+b"]"*33]
        for n,raw in enumerate(variants):
            with self.subTest(n=n):
                wire=sign_exact(raw,self.art,self.signer)
                r=self.run_lab(raw=wire,snapshot=b"not inspected")
                self.assertFalse(r["lab_committed"]);self.assertIsNone(r["release_identity"])
                self.assertIsNone(r["test_report"]["identity"]);self.assertEqual(r["test_report"]["rules"],[])
                self.assertIn(r["test_report"]["diagnostic"]["code"],("P_FORMAT","P_DIGEST"))

    def test_f10_historical_permission_expiry_no_current_mutation(self):
        v=trust.parse_art1(self.frame,self.config,1010)
        auth=package.HistoricalAuthorization(data.digest(self.wire),v.digest,1010,1011)
        old=self.path.read_bytes()
        r=self.run_lab(route="historical",archived_art1=self.frame,archive_config=self.config,
                       archived_now_ms=1010,historical_authorization=auth,before_commit=lambda:self.authority.advance(1011))
        self.assert_fail(r,"P_DENIED","report",paid=("57","7511"))
        self.assertEqual(self.path.read_bytes(),old)

class FrozenJSONSourceBounds(unittest.TestCase):
    def test_f10_snapshot_and_report_structural_variants(self):
        a,p,s=cli.synthetic_assets()
        dup=s.replace(b'{',b'{"schema":"arl.snapshot/2",',1)
        variants=[b"",s[:-1],b"x"*(8*data.MIB+1),dup,b"["*33+b"null"+b"]"*33]
        v=verifier.verify(a)
        for raw in variants:
            with self.assertRaises(ArlError) as err:host.authorize(v,p).bind_snapshot(raw)
            self.assertEqual(err.exception.code,"N_SCHEMA")
        r=frozen("report.expected.json")
        dup=r.replace(b'{',b'{"schema":"arl.report/2",',1)
        for raw in [b"",r[:-1],b"x"*(8*data.MIB+1),dup,b"["*33+b"null"+b"]"*33]:
            with self.assertRaises(report.ReportRejected):report.validate_report(raw)

    def test_f10_source_empty_truncated_oversize_and_valid_lf(self):
        src=frozen("minimal.arl");p=obj("project.json")
        def compile_raw(raw):
            q=deepcopy(p);q["modules"][0]["digest"]=data.digest(raw)
            return compiler.compile_source(q,{q["entry"]:raw})
        expected=(("S_LIMIT",b""),("S_PARSE",src[:-2]),("S_LIMIT",b"a"*(262144+1)))
        for code,raw in expected:
            with self.assertRaises(ArlError) as err:compile_raw(raw)
            self.assertEqual(err.exception.code,code)
        # Source is not JSON: duplicate/depth-33 JSON variations do not apply.
        # LF removal is legal source, only source/project identity changes.
        c=compile_raw(src[:-1]);v=verifier.verify(c)
        q=obj("snapshot.json");q["project"]=v.project_id
        got=report.run_bound(host.authorize(v,obj("policy.test.json")).bind_snapshot(q))
        prior=obj("report.expected.json")
        for k in ("status","overall","scope","reason","rules","evidence","as_of_ms"):
            self.assertEqual(data.canonical(got[k]),data.canonical(prior[k]),k)
        self.assertEqual((got["resources"]["work"],got["resources"]["memory"]),("57","7511"))

    def test_lab_envelope_structural_cannot_claim_production(self):
        r=loader.failure("current",ArlError("P_DENIED","authorize","project"))
        self.assertFalse(r["formal_success"]);self.assertFalse(r["production_approved"])
        for key,value in (("mode","current"),("formal_success",True),("production_approved",True),("lab_committed",True)):
            x=deepcopy(r);x[key]=value
            with self.assertRaises(ArlError):loader.validate_envelope(x)

class NativeCLI(unittest.TestCase):
    """No fallback: test against the same real CLI with in-process backend."""
    def cli(self,*args):
        p=subprocess.run([sys.executable,"-B","-m","arl6.g3",*map(str,args)],
                         cwd=R.parents[1],capture_output=True,timeout=35)
        return p.returncode,loader.validate_envelope(p.stdout),p.stderr
    def fixture(self):
        tmp=tempfile.TemporaryDirectory(prefix="arl-g3-cli-")
        self.addCleanup(tmp.cleanup)
        p=Path(tmp.name)/"public.json";p.write_bytes(cli.make_public_bundle());return p
    def success(self,rc,r,err):
        self.assertEqual(rc,0,r)
        self.assertTrue(r["lab_committed"]);self.assertFalse(r["formal_success"])
        logical=r["test_report"];self.assertIsNone(logical["diagnostic"])
        self.assertEqual((logical["resources"]["work"],logical["resources"]["memory"]),("57","7511"))
        self.assertGreater(int(logical["resources"]["wall_ms"]),0)
        receipt=json.loads(err)
        self.assertEqual(receipt["status"],"lab_transport_confirmed")
        self.assertTrue(receipt["success_receipt"]);self.assertFalse(receipt["production_approved"])
        self.assertEqual(receipt["sha256"],data.digest(loader.envelope_bytes(r)))
        self.assertGreater(int(receipt["peak_bytes"]),0)
        self.assertGreater(int(receipt["wall_ms"]),0)
    def test_supervised_public_and_historical_cli(self):
        p=self.fixture()
        for route in ("current","historical"):
            rc,r,err=self.cli("run-public-bundle","--test-lab","--bundle",p,"--route",route)
            self.success(rc,r,err);self.assertEqual(r["route"],route)
            self.assertEqual(r["release_identity"]["protection"],"plain")
    def test_supervised_private_native_cli(self):
        # OQS-only test profile is explicitly not this test; a full Linux
        # native gate must exercise real P3 without a subprocess fallback.
        self.assertEqual(os.environ.get("ARL_G3_BACKEND"),"native")
        rc,r,err=self.cli("run-private-minimal","--test-lab")
        self.success(rc,r,err);self.assertEqual(r["release_identity"]["protection"],"cms1")
        self.assertEqual(len(r["release_identity"]["recipient"]),71)
        self.assertEqual(r["test_report"]["trust"]["current"],"test")
    def test_cli_production_and_missing_explicit_lab_denied(self):
        rc,r,_=self.cli("production")
        self.assertEqual(rc,2);self.assertEqual(r["test_report"]["reason"],"P_DENIED")
        rc,r,_=self.cli("run-public-bundle","--bundle","not-a-real-file")
        self.assertEqual(rc,2);self.assertEqual(r["test_report"]["reason"],"P_DENIED")
        self.assertFalse(r["lab_committed"]);self.assertIsNone(r["release_identity"])
    def test_cli_hard_stop_and_recovery(self):
        p=self.fixture()
        rc,r,_=self.cli("run-public-bundle","--test-lab","--bundle",p,"--hard-wall-ms",1)
        self.assertEqual(rc,2);self.assertEqual(r["test_report"]["reason"],"I_TIME")
        self.assertFalse(r["lab_committed"]);self.assertIsNone(r["release_identity"])
        rc,r,err=self.cli("run-public-bundle","--test-lab","--bundle",p)
        self.success(rc,r,err)

if __name__=="__main__":unittest.main()
