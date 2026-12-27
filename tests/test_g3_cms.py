"""Synthetic CMS P3 grammar/crypto profile and dual-implementation checks."""
import os
import unittest
from unittest.mock import patch

from arl6.errors import ArlError
from arl6.g3 import cms
from arl6.g3.cms import (generate_test_recipient_key, destroy_test_recipient_key,
                         protect, unprotect, validate_profile, lab_available)


# Independent tiny DER mutation helper, ONLY to build structurally adversarial
# test envelopes from library output. Never encrypts/wraps/derives/signs data.
def tlv(tag, content):
    n=len(content)
    l=bytes([n]) if n<128 else (lambda b: bytes([0x80|len(b)])+b)(n.to_bytes((n.bit_length()+7)//8,"big"))
    return bytes([tag])+l+content

def parts(data):
    at=0; result=[]
    while at<len(data):
        tag=data[at]; n=data[at+1]; at+=2
        if n>=128:
            count=n&127; n=int.from_bytes(data[at:at+count],"big"); at+=count
        result.append((tag,data[at:at+n])); at+=n
    if at!=len(data): raise AssertionError("bad test fixture")
    return result

def pack(items): return b"".join(tlv(tag,body) for tag,body in items)

def mutate(der,*,a=None,kem=None,e=None,params=None):
    top=parts(parts(der)[0][1]); body=parts(parts(top[1][1])[0][1])
    ri=parts(body[1][1]); ori=parts(ri[0][1]); k=parts(ori[1][1])
    ci=parts(body[2][1]); alg=parts(ci[1][1]); par=parts(alg[1][1])
    if params: par=params(par)
    alg[1]=(0x30,pack(par)); ci[1]=(0x30,pack(alg))
    if e: ci=e(ci)
    if kem: k=kem(k)
    ori[1]=(0x30,pack(k)); ri[0]=(0xa4,pack(ori));body[1]=(0x31,pack(ri))
    body[2]=(0x30,pack(ci))
    if a: body=a(body)
    top[1]=(0xa0,tlv(0x30,pack(body)));return tlv(0x30,pack(top))

def replace(xs,i,value):
    result=list(xs); result[i]=value; return result

def configured(mode):
    keys={"native":("ARL_G3_NATIVE","ARL_G3_NATIVE_SHA256"),
          "openssl":("ARL_G3_OPENSSL","ARL_G3_OPENSSL_SHA256"),
          "bc":("ARL_G3_BC_JAVA","ARL_G3_BC_JARS")}
    return mode in keys and all(os.environ.get(k) for k in keys[mode])


class CMSBase(unittest.TestCase):
    def rejected(self,fn,*args,**kwargs):
        with self.assertRaises(ArlError) as cm:fn(*args,**kwargs)
        self.assertEqual(cm.exception.to_dict(), {
            "phase":"package","code":"P_AUTH","path":"package","byte":None,
            "function":None,"pc":None})


class CMSClosed(CMSBase):
    def test_disabled_and_unavailable(self):
        self.rejected(protect,b"x"*1184,b"synthetic",b"x"*32)
        self.rejected(unprotect,object(),b"synthetic",b"x"*32)
        self.rejected(protect,b"x"*1184,b"synthetic",b"x"*32,test_lab=1)
        self.rejected(validate_profile,b"\x30\x80\0\0",b"x"*32)
        with patch.dict(os.environ,{"ARL_G3_BACKEND":"unavailable-fake"}):
            self.assertFalse(lab_available())
            self.rejected(generate_test_recipient_key)


class CMSConfigured(CMSBase):
    @classmethod
    def setUpClass(cls):
        mode=os.environ.get("ARL_G3_BACKEND") or "openssl"
        if mode=="oqs":
            if lab_available(): raise AssertionError("primitive-only backend cannot claim CMS")
            raise unittest.SkipTest("independent primitive-only backend intentionally does not support CMS")
        if not configured(mode):
            if os.environ.get("ARL_G3_BACKEND"): raise AssertionError("explicit CMS backend missing lock")
            raise unittest.SkipTest("explicitly locked CMS lab backend absent")
        if not lab_available():raise AssertionError("configured CMS unavailable")

    def test_actual_cms_and_default_closed(self):
        msg=b"ARL synthetic test payload\0exact bytes"
        with generate_test_recipient_key() as k:
            d=protect(k.public_key,msg,k.kid,test_lab=True)
            self.assertIsNone(validate_profile(d,k.kid))
            self.assertEqual(unprotect(k,d,k.kid,test_lab=True),msg)
            d2=protect(k.public_key,msg,k.kid,test_lab=True)
            self.assertNotEqual(d,d2)
            self.assertEqual(unprotect(k,d2,k.kid,test_lab=True),msg)
            self.rejected(protect,k.public_key,msg,k.kid)
            self.rejected(unprotect,k,d,k.kid)
            self.rejected(protect,k.public_key,msg,k.kid,test_lab=1)
            self.rejected(protect,k.public_key[:-1],msg,k.kid,test_lab=True)
            self.rejected(protect,k.public_key,msg,b"x"*32,test_lab=True)
            self.rejected(unprotect,k,d,k.kid[:-1],test_lab=True)
            self.rejected(unprotect,k,d[:-1]+bytes([d[-1]^1]),k.kid,test_lab=True)
            c=protect(k.public_key,b"",k.kid,test_lab=True)
            self.assertEqual(unprotect(k,c,k.kid,test_lab=True),b"")
        self.rejected(unprotect,k,d,k.kid,test_lab=True)

    def test_wrong_key_with_matched_rid_condemned_by_auth(self):
        with generate_test_recipient_key() as chosen, generate_test_recipient_key() as other:
            d=protect(other.public_key,b"synthetic confidential",other.kid,test_lab=True)
            self.rejected(unprotect,chosen,d,other.kid,test_lab=True)
            # Mutating to the requested SKI preserves P3 profile while the CMS
            # EM of the other key remains authenticated-encryption incompatible.
            wrong=mutate(d,kem=lambda xs:replace(xs,1,(0x80,chosen.kid)))
            self.assertIsNone(validate_profile(wrong,chosen.kid))
            self.rejected(unprotect,chosen,wrong,chosen.kid,test_lab=True)

    def test_exact_der_rejections_before_crypto(self):
        with generate_test_recipient_key() as k:
            d=protect(k.public_key,b"synthetic",k.kid,test_lab=True)
            data = parts(d)[0][1]
            cases={
                "tail": d+b"\0",
                "truncated": d[:-1],
                "nonminimal_length": b"\x30\x83\0"+len(data).to_bytes(2,"big")+data,
                "indefinite":b"\x30\x80"+data+b"\0\0",
                "version":mutate(d,a=lambda xs:replace(xs,0,(0x02,b"\x01"))),
                "nonminimal_integer":mutate(d,a=lambda xs:replace(xs,0,(0x02,b"\0\0"))),
                "originator":mutate(d,a=lambda xs: xs[:1]+[(0xa0,b"")]+xs[1:]),
                "two_recipients":mutate(d,a=lambda xs:replace(xs,1,(0x31,xs[1][1]*2))),
                "wrong_rid":mutate(d,kem=lambda xs:replace(xs,1,(0x80,b"x"*32))),
                "kem_oid":mutate(d,kem=lambda xs:replace(xs,2,(0x30,tlv(6,bytes.fromhex("608648016503040403"))))),
                "kem_param_null":mutate(d,kem=lambda xs:replace(xs,2,(0x30,xs[2][1]+b"\x05\x00"))),
                "short_kemct":mutate(d,kem=lambda xs:replace(xs,3,(4,xs[3][1][:-1]))),
                "wrong_kdf":mutate(d,kem=lambda xs:replace(xs,4,(0x30,tlv(6,bytes.fromhex("2a864886f70d010910031d"))))),
                "keklen":mutate(d,kem=lambda xs:replace(xs,5,(2,b"\x10"))),
                "ukm":mutate(d,kem=lambda xs:xs[:6]+[(0xa0,tlv(4,b"x"))]+xs[6:]),
                "wrong_wrap":mutate(d,kem=lambda xs:replace(xs,6,(0x30,tlv(6,bytes.fromhex("608648016503040105"))))),
                "short_wrapped_key":mutate(d,kem=lambda xs:replace(xs,7,(4,xs[7][1][:-1]))),
                "wrong_content":mutate(d,e=lambda xs:replace(xs,0,(6,bytes.fromhex("2a864886f70d010702")))),
                "detached":mutate(d,e=lambda xs:xs[:-1]),
                "short_nonce":mutate(d,params=lambda xs:replace(xs,0,(4,xs[0][1][:-1]))),
                "tag12":mutate(d,params=lambda xs:replace(xs,1,(2,b"\x0c"))),
                "default_tag":mutate(d,params=lambda xs:xs[:1]),
                "authattrs":mutate(d,a=lambda xs:xs[:-1]+[(0xa1,b"")]+xs[-1:]),
                "unauthattrs":mutate(d,a=lambda xs:xs+[(0xa2,b"")]),
                "short_mac":mutate(d,a=lambda xs:replace(xs,3,(4,xs[3][1][:-1]))),
            }
            with patch("arl6.g3.cms._backend",side_effect=AssertionError("not permitted before profile")):
                for label, invalid in cases.items():
                    with self.subTest(label=label):
                        self.rejected(validate_profile,invalid,k.kid)
                        self.rejected(unprotect,k,invalid,k.kid,test_lab=True)

    def test_native_no_subprocess(self):
        if (os.environ.get("ARL_G3_BACKEND") or "openssl")!="native":
            self.skipTest("only native supports child-free CMS")
        with patch("arl6.g3.crypto.subprocess.run",side_effect=AssertionError("unexpected child")):
            with generate_test_recipient_key() as k:
                d=protect(k.public_key,b"bounded lab only",k.kid,test_lab=True)
                self.assertEqual(unprotect(k,d,k.kid,test_lab=True),b"bounded lab only")


class CMSIndependent(CMSBase):
    def test_native_bc_bidirectional(self):
        if not (configured("native") and configured("bc")):
            self.skipTest("BC and native independent peers not both locked")
        msg=b"Independent CMS sample\0exact bytes"
        for producer, consumer in (("native","bc"),("bc","native")):
            with patch.dict(os.environ,{"ARL_G3_BACKEND":producer}):
                self.assertTrue(lab_available())
                with generate_test_recipient_key() as k:
                    der=protect(k.public_key,msg,k.kid,test_lab=True)
                    with patch.dict(os.environ,{"ARL_G3_BACKEND":consumer}):
                        self.assertTrue(lab_available())
                        self.assertIsNone(validate_profile(der,k.kid))
                        self.assertEqual(unprotect(k,der,k.kid,test_lab=True),msg)
                        self.rejected(unprotect,k,der[:-1]+bytes([der[-1]^1]),k.kid,test_lab=True)


if __name__=="__main__":
    unittest.main()
