"""Synthetic tests for locked, mature G3 crypto backends. No key files."""
import hashlib
import os
import pickle
import unittest
from unittest.mock import patch

from arl6.errors import ArlError
from arl6.g3.crypto import (CONTEXTS, SIGNATURE_SIZE, SIGNING_KEY_SIZE,
    generate_test_signing_key, destroy_test_key, sign, verify, backend_available)


def configured(mode):
    names = {
        "native": ("ARL_G3_NATIVE", "ARL_G3_NATIVE_SHA256"),
        "openssl": ("ARL_G3_OPENSSL", "ARL_G3_OPENSSL_SHA256"),
        "bc": ("ARL_G3_BC_JAVA", "ARL_G3_BC_JARS"),
        "oqs": ("ARL_G3_OQS", "ARL_G3_OQS_SHA256"),
    }
    return mode in names and all(os.environ.get(n) for n in names[mode])


class CryptoClosed(unittest.TestCase):
    def test_missing_or_unknown_backend_fails_closed(self):
        with patch.dict(os.environ, {"ARL_G3_BACKEND": "unavailable-fake"}):
            self.assertFalse(backend_available())
            with self.assertRaises(ArlError) as cm:
                generate_test_signing_key()
            self.assertEqual(cm.exception.code, "P_AUTH")
            with self.assertRaises(ArlError) as cm:
                verify(b"x"*1952,b"x"*3309,b"synthetic",b"ARL.release.1")
            self.assertEqual(cm.exception.code, "P_AUTH")

    def test_structural_refusal_without_library(self):
        with patch.dict(os.environ, {"ARL_G3_BACKEND": "unavailable-fake"}):
            self.assertFalse(verify(b"",b"",b"",b"ARL.release.1"))
            self.assertFalse(verify(b"x"*1952,b"x"*3309,b"",b"ARL.release.1\0"))
            self.assertFalse(verify(b"x"*1952,b"x"*3309,b"","ARL.release.1"))


class CryptoConfigured(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        mode = os.environ.get("ARL_G3_BACKEND") or "openssl"
        if not configured(mode):
            if os.environ.get("ARL_G3_BACKEND"):  # CI requested lock, don't count skip as pass.
                raise AssertionError("explicit backend missing required lock")
            raise unittest.SkipTest("no explicitly locked crypto research backend")
        if not backend_available():
            raise AssertionError("configured backend unavailable")

    def test_all_three_contexts_real_sign_verify_and_negatives(self):
        msg = b"ARL G3 synthetic original bytes\0not an external digest"
        with generate_test_signing_key() as key, generate_test_signing_key() as wrong:
            self.assertEqual(len(key.public_key), SIGNING_KEY_SIZE)
            self.assertEqual(key.kid, hashlib.sha256(key.public_key).digest())
            for ctx in sorted(CONTEXTS):
                with self.subTest(ctx=ctx):
                    sig = sign(key,msg,ctx)
                    self.assertEqual(len(sig),SIGNATURE_SIZE)
                    self.assertTrue(verify(key.public_key,sig,msg,ctx))
                    self.assertFalse(verify(key.public_key,sig,msg+b"!",ctx))
                    self.assertFalse(verify(wrong.public_key,sig,msg,ctx))
                    self.assertFalse(verify(key.public_key,sig,msg,next(c for c in CONTEXTS if c!=ctx)))
                    self.assertFalse(verify(key.public_key,sig[:-1]+bytes([sig[-1]^1]),msg,ctx))
                    self.assertFalse(verify(key.public_key,sig[:-1],msg,ctx))
                    self.assertFalse(verify(key.public_key[:-1],sig,msg,ctx))
                    self.assertFalse(verify(key.public_key,sig,msg,b""))
                    self.assertFalse(verify(key.public_key,sig,hashlib.sha256(msg).digest(),ctx))

    def test_destroy_and_context_guard(self):
        key = generate_test_signing_key()
        self.assertNotIn(key.kid.hex(),repr(key))
        with self.assertRaises(TypeError):
            pickle.dumps(key)
        with self.assertRaises(ArlError):
            sign(key,b"synthetic",b"ARL.release.1\0")
        destroy_test_key(key)
        destroy_test_key(key)  # idempotent
        with self.assertRaises(ArlError) as cm:
            sign(key,b"synthetic",b"ARL.release.1")
        self.assertEqual(cm.exception.code,"P_AUTH")
        with self.assertRaises(ArlError):
            sign(object(),b"synthetic",b"ARL.release.1")

    def test_dependency_digest_refusal(self):
        mode = os.environ.get("ARL_G3_BACKEND") or "openssl"
        if mode == "bc":
            field = "ARL_G3_BC_JARS"
            bad = os.path.abspath("nonexistent-bc-locked-dir")
        else:
            field = {"native":"ARL_G3_NATIVE_SHA256","openssl":"ARL_G3_OPENSSL_SHA256",
                     "oqs":"ARL_G3_OQS_SHA256"}[mode]
            bad = "0"*64
        with patch.dict(os.environ,{field:bad}):
            self.assertFalse(backend_available())
            with self.assertRaises(ArlError):
                generate_test_signing_key()
        self.assertTrue(backend_available())

    def test_no_child_process_native(self):
        mode = os.environ.get("ARL_G3_BACKEND") or "openssl"
        if mode not in ("native","oqs"):
            self.skipTest("child-free assertion only applies to in-process backend")
        with patch("arl6.g3.crypto.subprocess.run",side_effect=AssertionError("unexpected child")):
            with generate_test_signing_key() as key:
                sig=sign(key,b"bounded synthetic",b"ARL.release.1")
                self.assertTrue(verify(key.public_key,sig,b"bounded synthetic",b"ARL.release.1"))


class CryptoIndependent(unittest.TestCase):
    def test_independent_native_oqs_all_contexts(self):
        if not (configured("native") and configured("oqs")):
            self.skipTest("independent second implementation not configured")
        message = b"native/liboqs synthetic interoperability\0"
        for signer, verifier in (("native","oqs"),("oqs","native")):
            with patch.dict(os.environ,{"ARL_G3_BACKEND":signer}):
                self.assertTrue(backend_available())
                with generate_test_signing_key() as key:
                    for ctx in sorted(CONTEXTS):
                        sig=sign(key,message,ctx)
                        with self.subTest(signer=signer, ctx=ctx), patch.dict(os.environ,{"ARL_G3_BACKEND":verifier}):
                            self.assertTrue(backend_available())
                            self.assertTrue(verify(key.public_key,sig,message,ctx))
                            self.assertFalse(verify(key.public_key,sig,message+b"!",ctx))
                            self.assertFalse(verify(key.public_key,sig,message,next(x for x in CONTEXTS if x!=ctx)))

    def test_independent_bc_native_context(self):
        if not (configured("native") and configured("bc")):
            self.skipTest("BC independent second implementation not configured")
        msg=b"BC/native synthetic signed bytes\0"; ctx=b"ARL.release.1"
        for signer,verifier in (("native","bc"),("bc","native")):
            with patch.dict(os.environ,{"ARL_G3_BACKEND":signer}):
                self.assertTrue(backend_available())
                with generate_test_signing_key() as key:
                    sig=sign(key,msg,ctx)
                    with patch.dict(os.environ,{"ARL_G3_BACKEND":verifier}):
                        self.assertTrue(verify(key.public_key,sig,msg,ctx))
                        self.assertFalse(verify(key.public_key,sig,msg,b"ARL.trust.1"))


if __name__ == "__main__":
    unittest.main()
