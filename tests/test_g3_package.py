"""Real signed P1/P2/P5/F07-09 test-only package defects; no live inputs."""
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import unittest
from arl6 import data
from arl6.errors import ArlError
from arl6.g2 import compiler,verifier
from arl6.g3 import crypto,cms,trust,trust_store,package
from test_g3_trust import body,keyrow

F=Path(__file__).resolve().parents[1]/"fixtures/r3"
ART=bytes.fromhex((F/"minimal.arlb.hex").read_text())

class PackageLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=crypto.generate_test_signing_key();cls.addClassCleanup(cls.root.destroy)
        cls.signer=crypto.generate_test_signing_key();cls.addClassCleanup(cls.signer.destroy)
        cls.other=crypto.generate_test_signing_key();cls.addClassCleanup(cls.other.destroy)
        cls.cfg=trust.TrustConfig(cls.root.public_key,frozenset({"lab","other"}),500,4000,True,frozenset({"recipient"}))
    def setUp(self):
        d=TemporaryDirectory(prefix="arl-g3-package-");self.addCleanup(d.cleanup)
        self.state=Path(d.name)/"state";self.w=trust_store.LabWitness()
        self.store=trust_store.TrustStore.create(self.state,self.cfg,self.w)
        self.t=body(self.cfg,[keyrow(self.signer,"lab"),keyrow(self.other,"other")])
        self.tframe=trust.create_art1(self.t,self.root,test_lab=True)
        self.view=self.store.accept(self.tframe,1010)
        self.m=json.loads((F/"manifest.unsigned.json").read_bytes());self.m["signer"]=data.digest(self.signer.public_key)
    def reject(self,code,fn,phase=None):
        with self.assertRaises(ArlError) as x:fn()
        self.assertEqual(x.exception.code,code,x.exception.to_dict())
        if phase:self.assertEqual(x.exception.phase,phase)
        return x.exception
    def make(self,m=None,art=ART,key=None):
        return package.create_plain(self.m if m is None else m,art,self.signer if key is None else key,test_lab=True)
    def load(self,raw,now=1010,**kw):return package.load_release(raw,self.store,now,test_lab=True,**kw)
    def update(self,now=1011,**kw):
        t=deepcopy(self.t);t.update(epoch="2",updated_ms=str(now),**kw)
        return self.store.accept(trust.create_art1(t,self.root,test_lab=True),now)
    def private(self):
        # Missing CMS backend is an explicit test failure, never silent skip.
        k=cms.generate_test_recipient_key();self.addCleanup(k.destroy)
        t=self.update(keys=sorted(self.t["keys"]+[keyrow(k,"recipient","kem")],key=lambda x:x["kid"]))
        m=deepcopy(self.m);m.update(protection="cms1",recipient=data.digest(k.public_key))
        raw=package.create_private(m,ART,self.signer,k.public_key,test_lab=True)
        auth=package.RecipientAuthorization("recipient",k,data.digest(raw),1700)
        return raw,auth,m,k
    def test_plain_real_signature_and_independent_b4(self):
        raw=self.make();n=int.from_bytes(raw[36:40],"little")
        self.assertEqual(raw[:4],b"ARP1");self.assertEqual(raw[4:36],self.signer.kid)
        self.assertEqual(raw[40:40+n],data.canonical(self.m))
        self.assertEqual(int.from_bytes(raw[40+n:44+n],"little"),len(ART))
        self.assertEqual(raw[44+n:-3309],ART)
        self.assertTrue(crypto.verify(self.signer.public_key,raw[-3309:],raw[:-3309],b"ARL.release.1"))
        h=self.load(raw);self.assertTrue(package.is_release(h));self.assertFalse(package.is_release(replace(h)))
        self.assertTrue(verifier.is_verified(h.verified));self.assertEqual(h.verified.raw,ART)
        self.assertEqual(h.trust_digest,self.view.digest);self.assertEqual(h.manifest_id,data.digest(data.canonical(self.m)))
        calls=[];self.assertEqual(package.commit_checked(h,self.store,1011,lambda v:calls.append(v.epoch) or "ok"),"ok")
        self.assertEqual(calls,["1"])
        self.reject("P_DENIED",lambda:package.commit_checked(h,self.store,1011,lambda _:self.fail("double commit")))
        self.reject("P_DENIED",lambda:package.load_release(raw,self.store,1011))
        self.reject("P_DENIED",lambda:package.create_plain(self.m,ART,self.signer))
    def test_unsigned_contracts_strict_shape_and_signed_wrong_digest(self):
        raw=(F/"manifest.unsigned.json").read_bytes()
        package.validate_manifest(raw,ART)
        for c in json.loads((F/"contracts.json").read_bytes()):
            if c["part"]!="manifest.unsigned":continue
            m=json.loads(raw)
            for path,v in c["changes"].items():
                bits=path.split("/")[1:];at=m
                for b in bits[:-1]:at=at[b]
                at[bits[-1]]=v
            with self.subTest(id=c["id"]):
                self.reject("P_FORMAT" if c["expect"]=="reject" else c["expect"],
                            lambda m=m:package.validate_manifest(data.canonical(m),ART))
        m=deepcopy(self.m);m["artifact"]["digest"]="sha256:"+"0"*64
        self.reject("P_DIGEST",lambda:self.load(self.make(m)))
        self.reject("P_FORMAT",lambda:self.load(self.make(data.canonical(self.m)+b" ")))
        m=deepcopy(self.m);m["version"]="18446744073709551616"
        self.reject("P_FORMAT",lambda:self.load(self.make(m)))
        self.assertEqual(json.loads(self.state.read_bytes())["locks"],[])
    def test_truncation_and_signature_before_validation(self):
        raw=self.make()
        with patch("arl6.g2.verifier.verify",side_effect=AssertionError("B4 reached")):
            for bad in (raw[:-1],raw+b"x",b"ARP2"+raw[4:],raw[:36]+(2**31).to_bytes(4,"little")+raw[40:]):
                self.reject("P_FORMAT",lambda bad=bad:self.load(bad))
            changed=raw[:-1]+bytes([raw[-1]^1])
            self.reject("P_SIGNATURE",lambda:self.load(changed))
            m=bytearray(raw);m[55]^=1
            self.reject("P_SIGNATURE",lambda:self.load(bytes(m)))
            self.reject("P_FORMAT",lambda:self.load(raw,mode="cms1"))
    def test_valid_signature_illegal_bytecode_and_project_mismatch(self):
        bad=ART[:-1]+b"\xff";m=deepcopy(self.m)
        m["artifact"]={"size":len(bad),"digest":data.digest(bad)}
        e=self.reject("B_OPCODE",lambda:self.load(self.make(m,bad)),"verify")
        self.assertEqual((e.function,e.pc),(0,3))
        m=deepcopy(self.m);m["project"]["budget"]["work"]="1001"
        self.reject("M_LOCK",lambda:self.load(self.make(m)))
        self.assertEqual(json.loads(self.state.read_bytes())["locks"],[])
    def test_signer_subject_and_issued_validity(self):
        m=deepcopy(self.m);m["publisher"]="other"
        self.reject("P_TRUST",lambda:self.load(self.make(m)))
        m=deepcopy(self.m);m["signer"]=data.digest(self.other.public_key)
        self.reject("P_TRUST",lambda:self.load(self.make(m,key=self.other)))
        m=deepcopy(self.m);m["signer"]=data.digest(self.root.public_key)
        self.reject("P_TRUST",lambda:self.load(self.make(m,key=self.root)))
        for i,e in (("1","2000"),("1100","2000"),("900","1010")):
            m=deepcopy(self.m);m.update(issued_ms=i,expires_ms=e)
            self.reject("P_TRUST",lambda m=m:self.load(self.make(m)))
    def test_private_outer_signature_and_authorization_first(self):
        raw,auth,m,k=self.private()
        self.assertEqual(raw[:4],b"ARE1");self.assertEqual(raw[4:36],self.signer.kid);self.assertEqual(raw[36:68],k.kid)
        n=int.from_bytes(raw[68:72],"little");self.assertEqual(len(raw),72+n+3309)
        self.assertTrue(crypto.verify(self.signer.public_key,raw[-3309:],raw[:-3309],b"ARL.envelope.1"))
        with patch("arl6.g3.cms.validate_profile",side_effect=AssertionError("CMS before outer/recipient auth")),patch("arl6.g3.cms.unprotect",side_effect=AssertionError("CMS before auth")):
            self.reject("P_SIGNATURE",lambda:self.load(raw[:-1]+bytes([raw[-1]^1]),1011,mode="cms1",recipient_authorization=auth))
            self.reject("P_FORMAT",lambda:self.load(raw[:-1],1011,mode="cms1",recipient_authorization=auth))
            self.reject("P_AUTH",lambda:self.load(raw,1011,mode="cms1"))
            self.reject("P_AUTH",lambda:self.load(raw,1011,mode="cms1",recipient_authorization=replace(auth,subject="other")))
            self.reject("P_AUTH",lambda:self.load(raw,1011,mode="cms1",recipient_authorization=replace(auth,expires_ms=1011)))
            self.reject("P_AUTH",lambda:self.load(raw,1011,mode="cms1",recipient_authorization=replace(auth,transport_id="sha256:"+"0"*64)))
        h=self.load(raw,1011,mode="cms1",recipient_authorization=auth)
        self.assertTrue(package.is_release(h));self.assertEqual(h.recipient,m["recipient"]);self.assertEqual(h.protection,"cms1")
        self.assertEqual(h.verified.raw,ART)
        # One content lock accepts distinct authorized transport recipients;
        # stripping inner cannot be loaded through public route.
        self.load(self.make(),1011)
        inner=package._inner(m,ART,self.signer)
        self.reject("P_FORMAT",lambda:self.load(inner,1011))
        self.reject("P_FORMAT",lambda:self.load(raw,1011))
        # F07 private revoked outer signer, actual new signed ART1 epoch,
        # must stop before CMS or any recipient operation.
        t=data.thaw(self.store.view(1011).body)
        t.update(epoch="3",updated_ms="1012",revoked=[m["signer"]])
        self.store.accept(trust.create_art1(t,self.root,test_lab=True),1012)
        with patch("arl6.g3.cms.validate_profile",side_effect=AssertionError("CMS after revoked signer")) as profile, \
             patch("arl6.g3.cms.unprotect",side_effect=AssertionError("decrypt after revoked signer")) as decrypt:
            self.reject("P_REVOKED",lambda:self.load(raw,1012,mode="cms1",recipient_authorization=auth))
            self.assertEqual((profile.call_count,decrypt.call_count),(0,0))
    def test_valid_outer_wrong_recipient_and_bad_gcm_and_inner_signature(self):
        raw,auth,m,k=self.private();der=raw[72:-3309]
        wrong=bytes([k.kid[0]^1])+k.kid[1:]
        env=package.sign_envelope(der,wrong,self.signer,test_lab=True)
        self.reject("P_AUTH",lambda:self.load(env,1011,mode="cms1",recipient_authorization=replace(auth,transport_id=data.digest(env))))
        bad=der[:-1]+bytes([der[-1]^1]);cms.validate_profile(bad,k.kid)
        env=package.sign_envelope(bad,k.kid,self.signer,test_lab=True)
        self.reject("P_AUTH",lambda:self.load(env,1011,mode="cms1",recipient_authorization=replace(auth,transport_id=data.digest(env))))
        inner=package._inner(m,ART,self.signer);inner=inner[:-1]+bytes([inner[-1]^1])
        env=package.sign_envelope(cms.protect(k.public_key,inner,k.kid,test_lab=True),k.kid,self.signer,test_lab=True)
        self.reject("P_SIGNATURE",lambda:self.load(env,1011,mode="cms1",recipient_authorization=replace(auth,transport_id=data.digest(env))))
        inner=package._inner(m,ART,self.other)
        env=package.sign_envelope(cms.protect(k.public_key,inner,k.kid,test_lab=True),k.kid,self.signer,test_lab=True)
        self.reject("P_AUTH",lambda:self.load(env,1011,mode="cms1",recipient_authorization=replace(auth,transport_id=data.digest(env))))
        self.assertEqual(json.loads(self.state.read_bytes())["locks"],[])
    def test_version_lock_and_single_bound_rollback(self):
        v2=deepcopy(self.m);v2["version"]="2";raw2=self.make(v2)
        self.load(raw2)
        raw1=self.make()
        self.reject("P_ROLLBACK",lambda:self.load(raw1))
        def permit(content,expiry=1050,authority=self.w):
            return self.store.issue_test_rollback(publisher="lab",release="demo",from_version=2,to_version=1,
                 content=content,purpose="single-release-rollback",expires_ms=expiry,authority=authority)
        self.reject("P_DENIED",lambda:permit(trust_store.content_lock(self.m),authority=self.signer))
        wrong=permit("sha256:"+"0"*64)
        self.reject("P_ROLLBACK",lambda:self.load(raw1,rollback=wrong))
        grant=permit(trust_store.content_lock(self.m))
        self.reject("P_ROLLBACK",lambda:self.load(raw1,rollback=replace(grant)))
        h=self.load(raw1,rollback=grant)
        self.reject("P_ROLLBACK",lambda:self.load(raw1,rollback=grant))
        self.assertEqual(package.recheck(h,self.store,1011).epoch,"1")
        s=json.loads(self.state.read_bytes())
        self.assertEqual([r["version"] for r in s["locks"]],["1","2"]);self.assertEqual(s["consumed"],[grant.grant_id])
        self.load(raw2,1012)
        # Valid different artifact/project not merely a bad digest. Same named
        # version is locked to original project and artifact.
        project=deepcopy(v2["project"]);src=(F/"minimal.arl").read_bytes().replace(b"env.flag result",b"not env.flag result")
        project["modules"][0]["digest"]=data.digest(src);alt=compiler.compile_source(project,{project["entry"]:src})
        conflict=deepcopy(v2);conflict.update(project=project,artifact={"size":len(alt),"digest":data.digest(alt)})
        self.reject("M_LOCK",lambda:self.load(self.make(conflict,alt),1012))
        self.reject("P_ROLLBACK",lambda:package.recheck(h,self.store,1050))
        self.reject("P_TRUST",lambda:self.load(raw2,1012))
    def test_invalid_b4_does_not_consume_rollback(self):
        v2=deepcopy(self.m);v2["version"]="2";self.load(self.make(v2))
        bad=ART[:-1]+b"\xff";m=deepcopy(self.m);m["artifact"]={"size":len(bad),"digest":data.digest(bad)}
        grant=self.store.issue_test_rollback(publisher="lab",release="demo",from_version=2,to_version=1,
                content=trust_store.content_lock(m),purpose="single-release-rollback",expires_ms=1100,authority=self.w)
        state=self.state.read_bytes()
        self.reject("B_OPCODE",lambda:self.load(self.make(m,bad),rollback=grant))
        self.assertEqual(self.state.read_bytes(),state)
        self.assertEqual(json.loads(state)["consumed"],[])
    def test_commit_revoked_withdrawn_and_expired(self):
        raw=self.make();h=self.load(raw)
        self.update(withdrawn=[{"publisher":"lab","release":"demo","version":"1"}])
        self.reject("P_REVOKED",lambda:package.commit_checked(h,self.store,1011,lambda _:self.fail("withdrawn published")),"report")
        self.reject("P_REVOKED",lambda:self.load(raw,1011))
        # History independently verifies using original archived trust; no
        # write to current state and explicit current withdrawal annotation.
        before=self.state.read_bytes()
        grant=package.HistoricalAuthorization(data.digest(raw),self.view.digest,1010,1500)
        historic=package.load_historical(raw,self.tframe,self.cfg,1010,grant,test_lab=True,current_store=self.store,now_ms=1011)
        self.assertEqual((historic.route,historic.current_status),("historical","withdrawn"))
        self.reject("P_DENIED",lambda:package.recheck(historic,self.store,1011))
        self.reject("P_DENIED",lambda:package.historical_recheck(historic,self.store,1011,replace(grant)))
        self.assertEqual(package.commit_historical_checked(historic,self.store,1011,grant,lambda status:status),"withdrawn")
        self.assertEqual(self.state.read_bytes(),before)
        self.reject("P_DENIED",lambda:package.load_historical(raw,self.tframe,self.cfg,1010,grant,test_lab=True,current_store=self.store,now_ms=1500))
    def test_cross11_historical_never_recovers_pending_replacement(self):
        raw=self.make();old=self.state.read_bytes();confirmed=self.w._committed
        withdrawal={"publisher":"lab","release":"demo","version":"1"}
        t=deepcopy(self.t);t.update(epoch="2",updated_ms="1011",withdrawn=[withdrawal])
        candidate=trust.create_art1(t,self.root,test_lab=True)
        # The real atomic replace publishes epoch2 bytes, but interruption
        # occurs before directory acknowledgement and witness confirmation.
        with patch("arl6.g3.trust_store._durable_directory",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.store.accept(candidate,1011)
        pending_file=self.state.read_bytes();pending=self.w._pending;seen=self.w._seen_time
        self.assertNotEqual(pending_file,old)
        self.assertEqual(json.loads(pending_file)["revision"],str(confirmed[0]+1))
        self.assertEqual(self.w._committed,confirmed);self.assertIsNotNone(pending)
        grant=package.HistoricalAuthorization(data.digest(raw),self.view.digest,1010,1500)
        # Every historical annotation path must remain read-only even when
        # recovery would be possible. Neither durable fsync nor witness
        # recovery nor current clock acceptance can happen.
        with patch.object(self.w,"_recover",side_effect=AssertionError("historical recovery")) as recovery, \
             patch("arl6.g3.trust_store._durable_directory",side_effect=AssertionError("historical fsync")) as sync, \
             patch("arl6.g3.trust_store.os.fsync",side_effect=AssertionError("historical fsync")) as fsync:
            historical=package.load_historical(raw,self.tframe,self.cfg,1010,grant,test_lab=True,
                                                current_store=self.store,now_ms=1012)
            self.assertEqual((historical.route,historical.current_status),("historical","unknown"))
            self.assertEqual(package.historical_recheck(historical,self.store,1012,grant),"unknown")
            self.assertEqual(package.commit_historical_checked(historical,self.store,1012,grant,lambda status:status),"unknown")
            self.assertEqual(self.store.current_status(self.m,1012),"unknown")
            self.assertEqual((recovery.call_count,sync.call_count,fsync.call_count),(0,0,0))
        self.assertEqual((self.w._committed,self.w._pending,self.w._seen_time),(confirmed,pending,seen))
        self.assertEqual(self.state.read_bytes(),pending_file)
        # Explicit current recovery can verify exact pending bytes, sync, and
        # finalize the witness. Subsequent history gets the actual withdrawal.
        reopened=trust_store.TrustStore.open(self.state,self.cfg,self.w)
        self.assertEqual(self.w._committed,pending[1]);self.assertIsNone(self.w._pending)
        self.assertEqual(reopened.view(1012).epoch,"2")
        confirmed_now=self.w._committed;seen_now=self.w._seen_time
        with patch.object(self.w,"_recover",side_effect=AssertionError("confirmed status recovery")):
            historic2=package.load_historical(raw,self.tframe,self.cfg,1010,grant,test_lab=True,
                                             current_store=reopened,now_ms=1012)
            self.assertEqual(historic2.current_status,"withdrawn")
            self.assertEqual(package.historical_recheck(historic2,reopened,1012,grant),"withdrawn")
        self.assertEqual((self.w._committed,self.w._pending,self.w._seen_time),(confirmed_now,None,seen_now))
        self.assertEqual(self.state.read_bytes(),pending_file)

    def test_final_trust_epoch_clock_and_status(self):
        raw=self.make();h=self.load(raw)
        v=self.update();self.assertEqual(package.recheck(h,self.store,1011).digest,v.digest)
        self.reject("P_TRUST",lambda:package.recheck(h,self.store,1010),"report")
        self.assertEqual(self.store.current_status(self.m,1600),"expired") # read-only annotation
        t=deepcopy(self.t);t.update(epoch="3",updated_ms="1100",revoked=[self.m["signer"]])
        self.store.accept(trust.create_art1(t,self.root,test_lab=True),1100)
        self.reject("P_REVOKED",lambda:package.recheck(h,self.store,1100),"report")
        self.assertEqual(self.store.current_status(self.m,1100),"revoked")
        self.reject("P_TRUST",lambda:package.commit_checked(h,self.store,1601,lambda _:self.fail("expired published")),"report")
        self.reject("P_TRUST",lambda:self.load(raw,1100))
