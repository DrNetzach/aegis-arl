"""G3 P4/F07 fixed-scope real test signatures and persistence faults."""
from copy import deepcopy
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import errno
from unittest.mock import patch
from dataclasses import replace
from arl6 import data
from arl6.errors import ArlError
from arl6.g3 import crypto, trust, trust_store

def keyrow(key,subject,use="sign",start=10,end=3000):
    return {"kid":data.digest(key.public_key),"subject":subject,"use":use,
            "public":key.public_key.hex(),"from_ms":str(start),"until_ms":str(end)}

def body(config,keys,*,epoch=1,updated=900,expires=2000):
    return {"schema":"arl.trust/2","root":config.root_id,"epoch":str(epoch),
            "updated_ms":str(updated),"expires_ms":str(expires),"keys":sorted(keys,key=lambda x:x["kid"]),
            "revoked":[],"withdrawn":[],"floors":[]}

def ordered(t,key):
    t[key]=sorted(t[key],key=data.canonical)
    return t

class TrustLab(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root=crypto.generate_test_signing_key()
        cls.addClassCleanup(cls.root.destroy)
        cls.signer=crypto.generate_test_signing_key()
        cls.addClassCleanup(cls.signer.destroy)
        cls.other=crypto.generate_test_signing_key()
        cls.addClassCleanup(cls.other.destroy)
        cls.cfg=trust.TrustConfig(cls.root.public_key,frozenset({"lab","other"}),500,4000,True)
        cls.key=keyrow(cls.signer,"lab")
        cls.t=body(cls.cfg,[cls.key])
    def setUp(self):
        d=TemporaryDirectory(prefix="arl-g3-trust-")
        self.addCleanup(d.cleanup);self.path=Path(d.name)/"state"
        self.w=trust_store.LabWitness()
        self.store=trust_store.TrustStore.create(self.path,self.cfg,self.w)
    def sign(self,t=None,key=None):
        return trust.create_art1(self.t if t is None else t,self.root if key is None else key,test_lab=True)
    def reject(self,code,fn):
        with self.assertRaises(ArlError) as x:fn()
        self.assertEqual(x.exception.code,code,x.exception.to_dict())
        self.assertTrue(x.exception.path.startswith("package"),x.exception.to_dict())
        return x.exception
    def update(self,**changes):
        t=deepcopy(self.t);t.update(changes);return t
    def test_real_art1_and_noncanonical_signed_body(self):
        frame=self.sign();n=int.from_bytes(frame[36:40],"little")
        self.assertEqual(frame[:4],b"ART1")
        self.assertEqual(frame[4:36],self.root.kid)
        self.assertEqual(frame[40:40+n],data.canonical(self.t))
        self.assertEqual(len(frame),40+n+3309)
        self.assertTrue(crypto.verify(self.root.public_key,frame[-3309:],frame[:-3309],b"ARL.trust.1"))
        v=trust.parse_art1(frame,self.cfg,1010)
        self.assertTrue(trust.is_view(v));self.assertFalse(trust.is_view(replace(v)))
        self.assertEqual(v.digest,data.digest(data.canonical(self.t)));self.assertEqual(v.transport_id,data.digest(frame))
        self.reject("P_TRUST",lambda:trust.parse_art1(self.sign(data.canonical(self.t)+b" "),self.cfg,1010))
        self.reject("P_TRUST",lambda:trust.parse_art1(self.sign(key=self.other),self.cfg,1010))
        self.reject("P_DENIED",lambda:trust.create_art1(self.t,self.root))
        self.reject("P_DENIED",lambda:trust.parse_art1(frame,replace(self.cfg,test_lab=False),1010))
    def test_art1_malformed_signature_and_unsigned_placeholders(self):
        raw=self.sign()
        for x in (raw[:-1],raw+b"x",b"ART2"+raw[4:],raw[:36]+(0).to_bytes(4,"little")+raw[40:],
                  raw[:36]+(2**31).to_bytes(4,"little")+raw[40:]):
            self.reject("P_FORMAT",lambda x=x:trust.parse_art1(x,self.cfg,1010))
        self.reject("P_TRUST",lambda:trust.parse_art1(raw[:-1]+bytes([raw[-1]^1]),self.cfg,1010))
        empty=(Path(__file__).resolve().parents[1]/"fixtures/r3/trust.empty.json").read_bytes()
        self.reject("P_TRUST",lambda:trust.validate_body(empty,self.cfg,1010))
    def test_schema_binding_and_order(self):
        mutations=[]
        for field,value in (("epoch","01"),("expires_ms","0"),("epoch","18446744073709551616"),("epoch",True),
                            ("revoked",["sha256:"+"0"*64]*2),("root",data.digest(self.other.public_key))):
            mutations.append(self.update(**{field:value}))
        for field,value in (("kid",data.digest(self.other.public_key)),("subject","unknown"),("use","kem"),
                            ("public","AA"),("until_ms","10"),("until_ms","999999999")):
            k=deepcopy(self.key);k[field]=value;mutations.append(self.update(keys=[k]))
        mutations.append(self.update(keys=[self.key,self.key]))
        mutations.append(self.update(keys=[keyrow(self.root,"lab")]))
        rows=sorted([self.key,keyrow(self.other,"other")],key=lambda x:x["kid"],reverse=True)
        mutations.append(self.update(keys=rows))
        wd={"publisher":"lab","release":"demo","version":"1"};fl={"publisher":"lab","release":"demo","minimum":"2"}
        mutations.append(self.update(withdrawn=[wd,wd]))
        mutations.append(ordered(self.update(floors=[fl,dict(fl,minimum="3")]),"floors"))
        mutations.append(self.update(revoked=[self.cfg.root_id]))
        for i,t in enumerate(mutations):
            with self.subTest(i=i):self.reject("P_TRUST",lambda t=t:trust.parse_art1(self.sign(t),self.cfg,1010))
    def test_epoch_idempotence_time_and_offline_boundaries(self):
        self.reject("P_TRUST",lambda:self.store.view(1010))
        old=self.sign();v=self.store.accept(old,1010)
        b=self.path.read_bytes()
        same=self.store.accept(self.sign(),1010)
        self.assertEqual(same.digest,v.digest);self.assertEqual(same.raw,old);self.assertEqual(self.path.read_bytes(),b)
        self.reject("P_TRUST",lambda:self.store.accept(self.sign(self.update(expires_ms="1999")),1010))
        new=self.sign(self.update(epoch="2",updated_ms="1100",expires_ms="2200"))
        self.reject("P_TRUST",lambda:self.store.accept(new,1099))
        self.store.accept(new,1100)
        self.reject("P_TRUST",lambda:self.store.accept(old,1101))
        self.reject("P_TRUST",lambda:self.store.view(1099))
        self.assertEqual(self.store.view(1600).epoch,"2")
        self.reject("P_TRUST",lambda:self.store.view(1601))
        self.reject("P_TRUST",lambda:self.store.view(1500))
        self.reject("P_TRUST",lambda:trust.parse_art1(self.sign(self.update(expires_ms="1009")),self.cfg,1010))
    def test_permanent_revocations_withdrawals_and_floors(self):
        withdrawn={"publisher":"lab","release":"demo","version":"1"}
        floor={"publisher":"lab","release":"demo","minimum":"2"}
        base=self.update(revoked=[self.key["kid"]],withdrawn=[withdrawn],floors=[floor]);self.store.accept(self.sign(base),1010)
        mark=self.path.read_bytes()
        for changes in ({"revoked":[]},{"withdrawn":[]},{"floors":[]},{"floors":[dict(floor,minimum="1")]}):
            t=deepcopy(base);t.update(epoch="2",updated_ms="1011",**changes)
            self.reject("P_TRUST",lambda t=t:self.store.accept(self.sign(t),1011))
            self.assertEqual(self.path.read_bytes(),mark)
        t=deepcopy(base);t.update(epoch="2",updated_ms="1011",floors=[dict(floor,minimum="3")])
        self.store.accept(self.sign(t),1011)
        self.reject("P_REVOKED",lambda:trust.key_for(self.store.view(1011),self.key["kid"],"sign",1011))
    def test_witness_missing_different_config_tampering_and_lost_state(self):
        self.store.accept(self.sign(),1010);old=self.path.read_bytes()
        self.store.accept(self.sign(self.update(epoch="2",updated_ms="1011")),1011)
        new=self.path.read_bytes()
        reopened=trust_store.TrustStore.open(self.path,self.cfg,self.w)
        self.assertEqual(reopened.view(1011).epoch,"2")
        self.reject("P_TRUST",lambda:trust_store.TrustStore.open(self.path,self.cfg,trust_store.LabWitness()))
        self.reject("P_TRUST",lambda:trust_store.TrustStore.open(self.path,replace(self.cfg,max_offline_age_ms=501),self.w))
        self.path.write_bytes(old)
        self.reject("P_TRUST",lambda:trust_store.TrustStore.open(self.path,self.cfg,self.w))
        self.path.write_bytes(new+b" ")
        self.reject("P_TRUST",lambda:self.store.view(1011))
        self.path.write_bytes(new);self.path.unlink()
        self.reject("P_TRUST",lambda:self.store.view(1011))
        self.reject("P_TRUST",lambda:trust_store.TrustStore.create(self.path,self.cfg,self.w))
    def test_atomic_failure_and_pending_crash_recovery(self):
        self.store.accept(self.sign(),1010);old=self.path.read_bytes()
        new=self.sign(self.update(epoch="2",updated_ms="1011"))
        with patch("arl6.g3.trust_store.os.replace",side_effect=OSError("synthetic pre-replace")):
            self.reject("P_TRUST",lambda:self.store.accept(new,1011))
        self.assertEqual(self.path.read_bytes(),old)
        self.assertEqual(self.store.view(1011).epoch,"1")
        # Simulate a process/power interruption after actual atomic replacement
        # and before directory acknowledgement. External witness persists.
        with patch("arl6.g3.trust_store._durable_directory",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):self.store.accept(new,1011)
        uncertain=self.path.read_bytes();self.assertNotEqual(uncertain,old)
        self.assertIsNotNone(self.w._pending)
        reopened=trust_store.TrustStore.open(self.path,self.cfg,self.w)
        self.assertIsNone(self.w._pending);self.assertEqual(reopened.view(1011).epoch,"2")
        self.path.write_bytes(old)
        self.reject("P_TRUST",lambda:reopened.view(1011))
        self.path.write_bytes(uncertain)
        self.assertEqual(reopened.view(1011).epoch,"2")
        self.assertEqual(list(self.path.parent.glob(".arl-trust-lab-*")),[])

    def test_pending_recovery_writable_nondestructive_sync_and_failure(self):
        """The explicit recovery fd is open for flush, never truncates.

        Windows CRT flush requires a writable existing-file descriptor. The
        assertion below acts as that ordinary descriptor requirement on POSIX,
        then exercises real fsync and its normal successful recovery.
        """
        self.store.accept(self.sign(),1010)
        old=self.path.read_bytes();confirmed=self.w._committed
        candidate=self.sign(self.update(epoch="2",updated_ms="1011"))
        with patch("arl6.g3.trust_store._durable_directory",side_effect=KeyboardInterrupt):
            with self.assertRaises(KeyboardInterrupt):
                self.store.accept(candidate,1011)
        uncertain=self.path.read_bytes();pending=self.w._pending
        self.assertNotEqual(uncertain,old)
        self.assertIsNotNone(pending)
        self.assertEqual(self.w._committed,confirmed)
        real_open=Path.open;real_fsync=trust_store.os.fsync
        state_opens=[]
        def observe_open(path, mode="r", *args, **kwargs):
            f=real_open(path,mode,*args,**kwargs)
            if path==self.path:
                state_opens.append((mode,f.writable(),f.fileno()))
            return f
        def sync_failure(fd):
            # The injected ordinary fsync failure must occur on an actual
            # write-capable existing-file fd, rather than silently pass.
            self.assertEqual(state_opens[-1],("r+b",True,fd))
            raise OSError(errno.EBADF,"synthetic fsync failure")
        with patch.object(Path,"open",observe_open), \
             patch("arl6.g3.trust_store.os.fsync",side_effect=sync_failure) as fault:
            self.reject("P_TRUST",lambda:trust_store.TrustStore.open(self.path,self.cfg,self.w))
        self.assertEqual(fault.call_count,1)
        self.assertEqual([x[:2] for x in state_opens],[("rb",False),("r+b",True)])
        self.assertEqual((self.w._committed,self.w._pending),(confirmed,pending))
        self.assertEqual(self.path.read_bytes(),uncertain)
        state_opens.clear()
        with patch.object(Path,"open",observe_open), \
             patch("arl6.g3.trust_store.os.fsync",wraps=real_fsync) as sync:
            reopened=trust_store.TrustStore.open(self.path,self.cfg,self.w)
        self.assertEqual([x[:2] for x in state_opens],[("rb",False),("r+b",True)])
        self.assertGreaterEqual(sync.call_count,1)
        self.assertEqual(sync.call_args_list[0].args,(state_opens[-1][2],))
        self.assertIsNone(self.w._pending)
        self.assertEqual(self.w._committed,pending[1])
        self.assertEqual(reopened.view(1011).epoch,"2")
        self.assertEqual(self.path.read_bytes(),uncertain)
