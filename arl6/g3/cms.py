"""Strict ARL P3 cms1 profile precheck, mature CMS library encryption/decryption.

The byte reader is NOT a general ASN.1 parser, key wrapping or cryptographic
implementation. It accepts only the exact fixed, bounded P3 DER grammar before
the mature library sees a CMS envelope. No version or algorithm fallback.
Business private issuance remains disabled; test_lab=True is synthetic only.
"""
from __future__ import annotations

import hmac

from ..errors import ArlError
from .crypto import (MAX_BYTES, RECIPIENT_KEY_SIZE, TestKey, _auth, _backend,
                     _bounded_message, _bytes, _generate, _kid, _use,
                     backend_available, destroy_test_key)

# Content octets of the exact RFC AlgorithmIdentifier and CMS type OIDs.
_AUTH = bytes.fromhex("2a864886f70d0109100117")
_DATA = bytes.fromhex("2a864886f70d010701")
_ORI = bytes.fromhex("2a864886f70d0109100d03")
_KEM = bytes.fromhex("608648016503040402")
_KDF = bytes.fromhex("2a864886f70d010910031c")
_WRAP = bytes.fromhex("60864801650304012d")
_GCM = bytes.fromhex("60864801650304012e")


class _DER:
    """Read one expected DER TLV; no recursion into arbitrary data, max depth 32."""

    __slots__ = ("data", "pos", "depth")

    def __init__(self, data, depth=0):
        if depth > 32:
            raise _auth()
        self.data = memoryview(data)
        self.pos = 0
        self.depth = depth

    def take(self, tag):
        buf = self.data
        pos = self.pos
        if len(buf) - pos < 2 or buf[pos] != tag:
            raise _auth()
        b = buf[pos + 1]
        pos += 2
        if b < 0x80:
            size = b
        else:
            count = b & 0x7f
            # No indefinite, excess or leading-zero length encodings.
            if not 1 <= count <= 3 or count > len(buf) - pos or buf[pos] == 0:
                raise _auth()
            size = int.from_bytes(buf[pos:pos + count], "big")
            pos += count
            if size < 128 or size > MAX_BYTES:
                raise _auth()
        if size > len(buf) - pos:
            raise _auth()
        end = pos + size
        value = buf[pos:end]
        self.pos = end
        return value

    def child(self, tag):
        return _DER(self.take(tag), self.depth + 1)

    def equal(self, tag, value):
        got = self.take(tag)
        if not hmac.compare_digest(got, value):
            raise _auth()

    def width(self, tag, n):
        if len(self.take(tag)) != n:
            raise _auth()

    def done(self):
        if self.pos != len(self.data):
            raise _auth()


def _algorithm(parent, oid):
    alg = parent.child(0x30)
    alg.equal(0x06, oid)
    alg.done()  # AlgorithmIdentifier parameters strictly absent.


def _inspect(der, recipient):
    # One precise DER grammar; all containers exact length and exhausted.
    if not _bytes(der) or not 0 < len(der) <= MAX_BYTES or not _bytes(recipient, 32):
        raise _auth()

    root = _DER(der)
    ci = root.child(0x30)
    root.done()
    ci.equal(0x06, _AUTH)
    explicit = ci.child(0xa0)
    ci.done()
    a = explicit.child(0x30)
    explicit.done()
    a.equal(0x02, b"\0")  # Version 0, minimal DER integer.

    ri = a.child(0x31)  # exactly 1 SET OF recipient; otherRecipientInfo [4].
    ori = ri.child(0xa4)
    ri.done()
    ori.equal(0x06, _ORI)
    kem = ori.child(0x30)
    ori.done()
    kem.equal(0x02, b"\0")
    kem.equal(0x80, recipient)  # subjectKeyIdentifier [0] IMPLICIT OCTET STRING.
    _algorithm(kem, _KEM)
    kem.width(0x04, 1088)
    _algorithm(kem, _KDF)
    kem.equal(0x02, b"\x20")  # kekLength=32; no ukm.
    _algorithm(kem, _WRAP)
    kem.width(0x04, 40)
    kem.done()

    e = a.child(0x30)
    e.equal(0x06, _DATA)
    alg = e.child(0x30)
    alg.equal(0x06, _GCM)
    params = alg.child(0x30)
    alg.done()
    params.width(0x04, 12)
    params.equal(0x02, b"\x10")  # explicit tag length 16, not DEFAULT.
    params.done()
    ctlen = len(e.take(0x80))  # encryptedContent [0] implicit primitive; required.
    e.done()
    a.width(0x04, 16)  # mac; no authAttrs/unauthAttrs/originatorInfo.
    a.done()
    return ctlen


def validate_profile(der, recipient32):
    """Reject every non-P3 structure with the same P_AUTH diagnostic."""
    _inspect(der, recipient32)


def generate_test_recipient_key():
    return _generate("ML-KEM-768")


def destroy_test_recipient_key(handle):
    destroy_test_key(handle)


def lab_available():
    """Positive only for an explicitly locked known lab backend."""
    try:
        return _backend().name in ("openssl", "bc", "native") and backend_available()
    except ArlError:
        return False


def protect(raw_pk, plaintext, recipient32, *, test_lab=False):
    if test_lab is not True or not _bytes(raw_pk, RECIPIENT_KEY_SIZE) or not _bytes(recipient32, 32):
        raise _auth()
    _bounded_message(plaintext)
    if not hmac.compare_digest(_kid(raw_pk), recipient32):
        raise _auth()
    der = _backend().protect(raw_pk, plaintext, recipient32)
    if _inspect(der, recipient32) != len(plaintext):
        raise _auth()
    return der


def unprotect(handle, der, recipient32, *, test_lab=False):
    if (test_lab is not True or type(handle) is not TestKey or handle.algorithm != "ML-KEM-768"
            or not _bytes(recipient32, 32) or not hmac.compare_digest(handle.kid, recipient32)):
        raise _auth()
    expected_len = _inspect(der, recipient32)
    # Backend buffers the result (no callbacks/streaming to caller), only returns
    # after successful mature CMS authenticated decryption. No failure bytes
    # or provider error details cross this boundary.
    result = _use(handle, "ML-KEM-768",
                  lambda private: _backend().unprotect(handle, private, der, recipient32))
    if not _bytes(result, expected_len):
        raise _auth()
    return result
