"""G3 research-only mature crypto backend, with explicit executable/dependency locks.

No production key import/export or automatic backend fallback. Private test key bytes
are in process memory and passed using anonymous Linux fds or to a Java child via
an isolated pipe. Python/provider internal copies are not a zeroization guarantee.
"""
from __future__ import annotations

import hashlib
import ctypes
import atexit
import os
import re
import stat
import struct
import subprocess
import threading
from contextlib import ExitStack
from pathlib import Path

from ..errors import ArlError

MAX_BYTES = 12 * 1024 * 1024
SIGNATURE_SIZE = 3309
SIGNING_KEY_SIZE = 1952
RECIPIENT_KEY_SIZE = 1184
CONTEXTS = frozenset((b"ARL.release.1", b"ARL.envelope.1", b"ARL.trust.1"))
# RFC 9881 / RFC 9935 SubjectPublicKeyInfo exact encoding: AlgorithmIdentifier
# OID with absent parameters + raw public BIT STRING (zero unused bits).
# Fixed-size encoding only; key validation is performed by the mature backend.
_SPKI = {
    "ML-DSA-65": (SIGNING_KEY_SIZE, bytes.fromhex("308207b2300b0609608648016503040312038207a100")),
    "ML-KEM-768": (RECIPIENT_KEY_SIZE, bytes.fromhex("308204b2300b0609608648016503040402038204a100")),
}
BC_HASHES = {
    "bcprov-jdk18on-1.87.jar": "12d2d3dd82a9ec15e92ec7c7943ee64f6097c6dc12c07e984f1693b77565b9aa",
    "bcpkix-jdk18on-1.87.jar": "a44be2660d72ed88673372b8cc2d53a25a5aaf27122fb803ed93f07147536aa1",
    "bcutil-jdk18on-1.87.jar": "af46dd381553fdc466cd0c18f8bf2144c7dbcb7337eee3e16cab15e96613ddf0",
}
_BC_SOURCE = Path(__file__).with_name("cms_support") / "ArlCryptoLab.java"
_HANDLE_TOKEN = object()


def _auth():
    return ArlError("P_AUTH", "package", "package")


def _bytes(value, size=None):
    return type(value) is bytes and (size is None or len(value) == size)


def _spki(algorithm, raw):
    n, prefix = _SPKI[algorithm]
    if not _bytes(raw, n):
        raise _auth()
    return prefix + raw


def _raw(algorithm, der):
    n, prefix = _SPKI[algorithm]
    if not _bytes(der) or len(der) != len(prefix) + n or not der.startswith(prefix):
        raise _auth()
    return der[len(prefix):]


def _kid(raw):
    return hashlib.sha256(raw).digest()


def _bounded_message(message):
    if not _bytes(message) or len(message) > MAX_BYTES:
        raise _auth()


def _clean(x):
    if type(x) is bytearray:
        x[:] = b"\0" * len(x)


def _path_env(name):
    value = os.environ.get(name)
    if not value:
        raise _auth()
    p = Path(value)
    if not p.is_absolute():
        raise _auth()
    return p


def _digest_file(stream):
    h = hashlib.sha256()
    while block := stream.read(1 << 20):
        h.update(block)
    return h.hexdigest()


def _clean_env():
    # No inherited provider, config, classpath, or JVM startup-injection settings.
    result = {"LANG": "C", "LC_ALL": "C", "OPENSSL_CONF": os.devnull}
    if os.name == "nt":
        for key in ("SystemRoot", "WINDIR", "TEMP", "TMP", "SystemDrive"):
            if key in os.environ:
                result[key] = os.environ[key]
    else:
        result["PATH"] = "/usr/bin:/bin"
    return result


def _process(argv, *, stdin=b"", fds=(), maxout=MAX_BYTES + 16384):
    try:
        opts = {"pass_fds": tuple(fds)} if os.name == "posix" else {}
        proc = subprocess.run(argv, input=stdin, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, timeout=90, close_fds=True,
                              env=_clean_env(), **opts)
        # An explicitly locked local executable is still a study dependency,
        # not an untrusted-input process sandbox. Normal inputs and output bound.
        if len(proc.stdout) > maxout:
            raise _auth()
        return proc.returncode, proc.stdout
    except (OSError, ValueError, subprocess.SubprocessError, MemoryError):
        raise _auth() from None


class _OpenSSL:
    name = "openssl"

    def __init__(self):
        self.path = _path_env("ARL_G3_OPENSSL")
        self.expected = os.environ.get("ARL_G3_OPENSSL_SHA256", "")
        if (not hasattr(os, "memfd_create") or not Path("/proc/self/fd").is_dir()
                or not re.fullmatch(r"[0-9a-f]{64}", self.expected)):
            raise _auth()
        code, raw = self.run(("version",), maxout=1024)
        if code != 0 or re.fullmatch(rb"OpenSSL 4\.1\.1 [^\r\n]+ \(Library: OpenSSL 4\.1\.1 [^\r\n]+\)\r?\n", raw) is None:
            raise _auth()

    def run(self, argv, *, files=(), stdin=b"", maxout=MAX_BYTES+16384):
        """Pin executable inode and hash; inputs at anonymous file descriptors."""
        with ExitStack() as stack:
            try:
                fd = os.open(self.path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
                stack.callback(os.close, fd)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    raise _auth()
                with os.fdopen(os.dup(fd), "rb") as src:
                    if _digest_file(src) != self.expected:
                        raise _auth()
                file_fds = []
                for data in files:
                    m = os.memfd_create("arl-g3-lab", os.MFD_CLOEXEC)
                    stack.callback(os.close, m)
                    buf = memoryview(data)
                    off = 0
                    while off < len(buf):
                        n = os.write(m, buf[off:])
                        if n <= 0:
                            raise _auth()
                        off += n
                    os.lseek(m, 0, os.SEEK_SET)
                    file_fds.append(m)
                args = [f"/proc/self/fd/{fd}"]
                args.extend(f"/proc/self/fd/{file_fds[a]}" if type(a) is int else a
                            for a in argv)
                return _process(args, stdin=stdin, fds=(fd, *file_fds), maxout=maxout)
            except (OSError, ValueError, IndexError, AttributeError, TypeError, MemoryError):
                raise _auth() from None

    def must(self, argv, **kwargs):
        code, out = self.run(argv, **kwargs)
        if code != 0:
            raise _auth()
        return out

    def generate(self, algorithm):
        private = bytearray(self.must(("genpkey", "-algorithm", algorithm, "-outform", "DER"), maxout=16384))
        try:
            spki = self.must(("pkey", "-in", 0, "-inform", "DER", "-pubout", "-outform", "DER"),
                             files=(private,), maxout=16384)
            return private, _raw(algorithm, spki)
        except BaseException:
            _clean(private)
            raise

    def sign(self, private, message, ctx):
        return self.must(("pkeyutl", "-sign", "-rawin", "-inkey", 0, "-keyform", "DER",
                          "-in", 1, "-pkeyopt", "context-string:" + ctx.decode("ascii")),
                         files=(private, message), maxout=SIGNATURE_SIZE)

    def verify(self, raw_pk, sig, message, ctx):
        code, out = self.run(("pkeyutl", "-verify", "-rawin", "-pubin", "-inkey", 0,
                              "-keyform", "DER", "-sigfile", 1, "-in", 2,
                              "-pkeyopt", "context-string:" + ctx.decode("ascii")),
                             files=(_spki("ML-DSA-65", raw_pk), sig, message), maxout=1024)
        if code not in (0, 1):
            raise _auth()
        return code == 0 and out.strip() == b"Signature Verified Successfully"

    def cert(self, raw_pk, recipient):
        # Ephemeral certificate is merely a transport for the authenticated raw
        # public key and exact SKI. This signature is NOT a trust credential.
        ca = bytearray(self.must(("genpkey", "-algorithm", "ED25519", "-outform", "DER"), maxout=1024))
        config = (b"[ext]\nsubjectKeyIdentifier=" + recipient.hex().encode("ascii")
                  + b"\nkeyUsage=critical,keyEncipherment\n")
        try:
            return self.must(("x509", "-new", "-force_pubkey", 0, "-signkey", 1, "-keyform", "DER",
                              "-subj", "/CN=ARL synthetic lab transport only", "-days", "1",
                              "-set_serial", "1", "-extfile", 2, "-extensions", "ext",
                              "-outform", "DER"),
                             files=(_spki("ML-KEM-768", raw_pk), ca, config), maxout=16384)
        finally:
            _clean(ca)

    def protect(self, raw_pk, message, recipient):
        cert = self.cert(raw_pk, recipient)
        return self.must(("cms", "-encrypt", "-binary", "-outform", "DER", "-aes-256-gcm",
                          "-keyid", "-aes256-wrap", "-recip", 0,
                          "-recip_kdf", "1.2.840.113549.1.9.16.3.28"),
                         files=(cert,), stdin=message, maxout=MAX_BYTES)

    def unprotect(self, key, private, der, recipient):
        cert = self.cert(key.public_key, recipient)
        return self.must(("cms", "-decrypt", "-binary", "-inform", "DER", "-recip", 0,
                          "-inkey", 1, "-keyform", "DER"),
                         files=(cert, private), stdin=der, maxout=MAX_BYTES)


def _frame(parts):
    if any(type(x) not in (bytes, bytearray) or len(x) > MAX_BYTES for x in parts):
        raise _auth()
    # Bounded IPC only, NOT a cryptographic wire format.
    return b"".join(struct.pack(">I", len(x)) + bytes(x) for x in parts)


def _unframe(raw, count):
    fields = []
    pos = 0
    for _ in range(count):
        if len(raw) - pos < 4:
            raise _auth()
        n = int.from_bytes(raw[pos:pos+4], "big")
        pos += 4
        if n > MAX_BYTES or n > len(raw) - pos:
            raise _auth()
        fields.append(raw[pos:pos+n])
        pos += n
    if pos != len(raw):
        raise _auth()
    return fields


class _BC:
    name = "bc"

    def __init__(self):
        self.java = _path_env("ARL_G3_BC_JAVA")
        directory = _path_env("ARL_G3_BC_JARS")
        self.jars = tuple(directory / name for name in BC_HASHES)
        if not self.java.is_file() or not _BC_SOURCE.is_file():
            raise _auth()
        self._check_hashes()
        code, out = self.run("version", (), count=1, maxout=1024)
        if code != 0 or out != [b"BC/1.87"]:
            raise _auth()

    def _check_hashes(self):
        try:
            for path, expected in zip(self.jars, BC_HASHES.values()):
                with path.open("rb") as handle:
                    if _digest_file(handle) != expected:
                        raise _auth()
        except (OSError, ValueError):
            raise _auth() from None

    def run(self, op, parts, *, count, maxout=MAX_BYTES+16384):
        self._check_hashes()
        argv = [str(self.java), "-cp", os.pathsep.join(map(str, self.jars)), str(_BC_SOURCE), op]
        code, raw = _process(argv, stdin=_frame(parts), maxout=maxout)
        return code, _unframe(raw, count) if code == 0 else None

    def must(self, op, parts, *, count=1, maxout=MAX_BYTES+16384):
        code, result = self.run(op, parts, count=count, maxout=maxout)
        if code != 0:
            raise _auth()
        return result

    def generate(self, algorithm):
        secret, der = self.must("gen", (algorithm.encode("ascii"),), count=2, maxout=16384)
        private = bytearray(secret)
        try:
            return private, _raw(algorithm, der)
        except BaseException:
            _clean(private)
            raise

    def sign(self, private, message, ctx):
        return self.must("sign", (private, message, ctx), maxout=SIGNATURE_SIZE+4)[0]

    def verify(self, raw_pk, sig, message, ctx):
        code, result = self.run("verify", (_spki("ML-DSA-65", raw_pk), sig, message, ctx),
                                count=1, maxout=5)
        if code != 0:
            raise _auth()
        if result not in ([b"\0"], [b"\1"]):
            raise _auth()
        return result == [b"\1"]

    def protect(self, raw_pk, message, recipient):
        return self.must("protect", (_spki("ML-KEM-768", raw_pk), message, recipient),
                         maxout=MAX_BYTES+4)[0]

    def unprotect(self, key, private, der, recipient):
        return self.must("unprotect", (private, der, recipient), maxout=MAX_BYTES+4)[0]


# Test-only in-process independent implementation. Use the public algorithm-
# specific liboqs API (no manually interpreted C struct or crypto operation).
# The pinned 0.17.0 header fixes ML-DSA65 sizes 1952/4032/3309.
_native_locks = []
_loaded_native = {}


def _pin_shared(path, expected, name):
    """Load a digest-locked research DLL/SO, with an open file lock for its life.

    Linux opens the exact inode via /proc/self/fd. Windows candidate opens the
    configured file without write/delete sharing, uses the handle-resolved path
    and a restricted DLL search mode. Windows still requires CI/runtime proof.
    """
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise _auth()
    config = (str(path), expected)
    if name in _loaded_native:
        old, lib = _loaded_native[name]
        if old != config:
            raise _auth()  # Do not silently reload a different crypto library.
        return lib
    fd = None
    try:
        if os.name == "nt":
            import msvcrt
            from ctypes import wintypes
            k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True, winmode=0x800)
            create = k32.CreateFileW
            create.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                               ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
                               wintypes.HANDLE]
            create.restype = wintypes.HANDLE
            # GENERIC_READ, FILE_SHARE_READ only; OPEN_EXISTING.
            handle = create(str(path), 0x80000000, 0x1, None, 3, 0x80, None)
            if handle in (None, ctypes.c_void_p(-1).value):
                raise _auth()
            try:
                final = k32.GetFinalPathNameByHandleW
                final.argtypes = [wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
                final.restype = wintypes.DWORD
                final_name = ctypes.create_unicode_buffer(32768)
                n = final(handle, final_name, len(final_name), 0)
                if n == 0 or n >= len(final_name):
                    raise _auth()
                load_path = final_name.value
                fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
            except BaseException:
                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                k32.CloseHandle.restype = wintypes.BOOL
                k32.CloseHandle(handle)
                raise
        else:
            if not Path("/proc/self/fd").is_dir():
                raise _auth()
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW)
            load_path = f"/proc/self/fd/{fd}"
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise _auth()
        with os.fdopen(os.dup(fd), "rb") as f:
            if _digest_file(f) != expected:
                raise _auth()
        os.lseek(fd, 0, os.SEEK_SET)
        if os.name == "nt":
            # LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32.
            lib = ctypes.CDLL(load_path, winmode=0x100 | 0x800)
        else:
            lib = ctypes.CDLL(load_path, mode=os.RTLD_LOCAL | os.RTLD_NOW)
        _native_locks.append((fd, lib))
        _loaded_native[name] = (config, lib)
        fd = None
        return lib
    except (OSError, ValueError, AttributeError, TypeError):
        raise _auth() from None
    finally:
        if fd is not None:
            os.close(fd)


class _OQS:
    name = "oqs"
    _SK = 4032

    def __init__(self):
        path = _path_env("ARL_G3_OQS")
        expected = os.environ.get("ARL_G3_OQS_SHA256", "")
        try:
            lib = _pin_shared(path, expected, self.name)
            version = lib.OQS_version
            version.argtypes = []
            version.restype = ctypes.c_char_p
            supports = lib.OQS_SIG_supports_ctx_str
            supports.argtypes = [ctypes.c_char_p]
            supports.restype = ctypes.c_bool
            if version() != b"0.17.0" or not supports(b"ML-DSA-65"):
                raise _auth()
            init = lib.OQS_init
            init.argtypes = []
            init.restype = None
            destroy = lib.OQS_destroy
            destroy.argtypes = []
            destroy.restype = None
            # _backend caches instances; also guard OQS initialization across
            # configuration toggles so the same loaded process has one teardown.
            if not getattr(lib, "_arl_initialized", False):
                init()
                lib._arl_initialized = True
                atexit.register(destroy)
            self.lib = lib
            ptr, size, data = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p
            self.keypair = lib.OQS_SIG_ml_dsa_65_keypair
            self.keypair.argtypes = [ptr, ptr]
            self.keypair.restype = ctypes.c_int
            self.sign_api = lib.OQS_SIG_ml_dsa_65_sign_with_ctx_str
            self.sign_api.argtypes = [ptr, ctypes.POINTER(size), data, size, data, size, ptr]
            self.sign_api.restype = ctypes.c_int
            self.verify_api = lib.OQS_SIG_ml_dsa_65_verify_with_ctx_str
            self.verify_api.argtypes = [data, size, data, size, data, size, data]
            self.verify_api.restype = ctypes.c_int
            self.path = path
            self.expected = expected
        except (OSError, ValueError, AttributeError, TypeError):
            raise _auth() from None
    def _check_hashes(self):
        # Keep the authorized library on disk stable as well as the loaded inode.
        try:
            with self.path.open("rb") as f:
                if _digest_file(f) != self.expected:
                    raise _auth()
        except (OSError, ValueError):
            raise _auth() from None

    def generate(self, algorithm):
        self._check_hashes()
        if algorithm != "ML-DSA-65":
            raise _auth()
        secret = bytearray(self._SK)
        sec = (ctypes.c_ubyte * self._SK).from_buffer(secret)
        raw = (ctypes.c_ubyte * SIGNING_KEY_SIZE)()
        if self.keypair(raw, sec) != 0:
            _clean(secret)
            raise _auth()
        return secret, bytes(raw)

    def sign(self, private, message, ctx):
        self._check_hashes()
        if type(private) is not bytearray or len(private) != self._SK:
            raise _auth()
        sec = (ctypes.c_ubyte * self._SK).from_buffer(private)
        sig = (ctypes.c_ubyte * SIGNATURE_SIZE)()
        n = ctypes.c_size_t(SIGNATURE_SIZE)
        if (self.sign_api(sig, ctypes.byref(n), message, len(message), ctx, len(ctx), sec) != 0
                or n.value != SIGNATURE_SIZE):
            raise _auth()
        return bytes(sig)

    def verify(self, raw_pk, sig, message, ctx):
        self._check_hashes()
        return self.verify_api(message, len(message), sig, len(sig), ctx, len(ctx), raw_pk) == 0

    def protect(self, *_):
        raise _auth()

    def unprotect(self, *_):
        raise _auth()


class _Native:
    """In-process standard OpenSSL 4.1.1 EVP/CMS thin C shim."""
    name = "native"

    def __init__(self):
        self.path = _path_env("ARL_G3_NATIVE")
        self.expected = os.environ.get("ARL_G3_NATIVE_SHA256", "")
        try:
            lib = _pin_shared(self.path, self.expected, self.name)
            ptr, size, data, ref = ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.POINTER(ctypes.c_size_t)
            version = lib.arl_lab_version
            version.argtypes = []
            version.restype = data
            if not (version() or b"").startswith(b"OpenSSL 4.1.1 "):
                raise _auth()
            self.gen = lib.arl_lab_generate
            self.gen.argtypes = [ctypes.c_int, ptr, size, ref, ptr, size]
            self.gen.restype = ctypes.c_int
            self.sign_api = lib.arl_lab_sign
            self.sign_api.argtypes = [ptr, size, data, size, data, size, ptr, size]
            self.sign_api.restype = ctypes.c_int
            self.verify_api = lib.arl_lab_verify
            self.verify_api.argtypes = [data, size, data, size, data, size, data, size]
            self.verify_api.restype = ctypes.c_int
            self.protect_api = lib.arl_lab_protect
            self.protect_api.argtypes = [data, size, data, size, data, ptr, size, ref]
            self.protect_api.restype = ctypes.c_int
            self.unprotect_api = lib.arl_lab_unprotect
            self.unprotect_api.argtypes = [ptr, size, data, size, data, ptr, size, ref]
            self.unprotect_api.restype = ctypes.c_int
        except (OSError, ValueError, AttributeError, TypeError):
            raise _auth() from None

    def _check_hashes(self):
        try:
            with self.path.open("rb") as f:
                if _digest_file(f) != self.expected:
                    raise _auth()
        except (OSError, ValueError):
            raise _auth() from None

    def generate(self, algorithm):
        self._check_hashes()
        if algorithm not in _SPKI:
            raise _auth()
        alg = 1 if algorithm == "ML-DSA-65" else 2
        raw = (ctypes.c_ubyte * _SPKI[algorithm][0])()
        secret = bytearray(16384)
        sec = (ctypes.c_ubyte * len(secret)).from_buffer(secret)
        n = ctypes.c_size_t(0)
        try:
            if (self.gen(alg, sec, len(sec), ctypes.byref(n), raw, len(raw)) != 1
                    or not 0 < n.value <= len(secret)):
                raise _auth()
            return bytearray(memoryview(secret)[:n.value]), bytes(raw)
        finally:
            _clean(secret)

    def sign(self, private, message, ctx):
        self._check_hashes()
        sec = (ctypes.c_ubyte * len(private)).from_buffer(private)
        sig = (ctypes.c_ubyte * SIGNATURE_SIZE)()
        if self.sign_api(sec, len(sec), message, len(message), ctx, len(ctx), sig, len(sig)) != 1:
            raise _auth()
        return bytes(sig)

    def verify(self, raw_pk, sig, message, ctx):
        self._check_hashes()
        return self.verify_api(raw_pk, len(raw_pk), sig, len(sig), message, len(message), ctx, len(ctx)) == 1

    def protect(self, raw_pk, message, recipient):
        self._check_hashes()
        cap = min(MAX_BYTES, len(message) + 4096)
        out = (ctypes.c_ubyte * cap)()
        n = ctypes.c_size_t(0)
        if (self.protect_api(raw_pk, len(raw_pk), message, len(message), recipient,
                             out, cap, ctypes.byref(n)) != 1 or not 0 < n.value <= cap):
            raise _auth()
        return bytes(memoryview(out).cast("B")[:n.value])

    def unprotect(self, key, private, der, recipient):
        self._check_hashes()
        cap = len(der)
        buf = bytearray(cap)
        out = (ctypes.c_ubyte * cap).from_buffer(buf)
        sec = (ctypes.c_ubyte * len(private)).from_buffer(private)
        n = ctypes.c_size_t(0)
        try:
            if (self.unprotect_api(sec, len(sec), der, len(der), recipient,
                                   out, cap, ctypes.byref(n)) != 1 or n.value > cap):
                raise _auth()
            return bytes(memoryview(buf)[:n.value])
        finally:
            _clean(buf)


@atexit.register
def _release_native_locks():
    for descriptor, _lib in reversed(_native_locks):
        os.close(descriptor)
    _native_locks.clear()


# Cache is keyed ONLY on explicit configuration. Each actual operation rechecks
# executable/JAR hashes; switching environment is a deliberate test-lab action.
_backend_lock = threading.RLock()
_cached = {}


def _backend():
    mode = os.environ.get("ARL_G3_BACKEND") or "openssl"
    options = {
        "openssl": (_OpenSSL, "ARL_G3_OPENSSL", "ARL_G3_OPENSSL_SHA256"),
        "bc": (_BC, "ARL_G3_BC_JAVA", "ARL_G3_BC_JARS"),
        "oqs": (_OQS, "ARL_G3_OQS", "ARL_G3_OQS_SHA256"),
        "native": (_Native, "ARL_G3_NATIVE", "ARL_G3_NATIVE_SHA256"),
    }
    if mode not in options:
        raise _auth()
    cls, *names = options[mode]
    config = tuple(os.environ.get(name) for name in names)
    with _backend_lock:
        old = _cached.get(mode)
        if old is not None and old[0] == config:
            return old[1]
        candidate = cls()
        _cached[mode] = (config, candidate)
        return candidate


def backend_available():
    """True only after an explicit lab dependency version/hash probe."""
    try:
        backend = _backend()
        # Revalidate lock even if prior capability probe used same env.
        if backend.name == "openssl":
            code, raw = backend.run(("version",), maxout=1024)
            return code == 0 and raw.startswith(b"OpenSSL 4.1.1 ")
        backend._check_hashes()
        return True
    except ArlError:
        return False


class TestKey:
    __slots__ = ("_algorithm", "_public_key", "_kid", "_private", "_lock", "_origin")
    __test__ = False

    def __init__(self, token, algorithm, private, raw, origin):
        if token is not _HANDLE_TOKEN or type(private) is not bytearray:
            raise _auth()
        self._algorithm = algorithm
        self._origin = origin
        self._public_key = raw
        self._kid = _kid(raw)
        self._private = private
        self._lock = threading.RLock()

    @property
    def public_key(self):
        return self._public_key

    @property
    def kid(self):
        return self._kid

    @property
    def algorithm(self):
        return self._algorithm

    def __repr__(self):
        return "<ARL synthetic test key; secret not exported>"

    def __reduce__(self):
        raise TypeError("test key is not serializable")

    def destroy(self):
        with self._lock:
            _clean(self._private)
            self._private = None

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.destroy()


def _generate(algorithm):
    backend = _backend()
    secret, raw = backend.generate(algorithm)
    try:
        return TestKey(_HANDLE_TOKEN, algorithm, secret, raw, backend.name)
    except BaseException:
        _clean(secret)
        raise


def _use(handle, algorithm, operation):
    if type(handle) is not TestKey or handle.algorithm != algorithm:
        raise _auth()
    with handle._lock:
        if handle._private is None:
            raise _auth()
        current = _backend().name
        if (handle._origin == "oqs") != (current == "oqs"):
            raise _auth()
        return operation(handle._private)


def generate_test_signing_key():
    return _generate("ML-DSA-65")


def destroy_test_key(handle):
    if type(handle) is not TestKey:
        raise _auth()
    handle.destroy()


def sign(handle, message, ctx):
    _bounded_message(message)
    if not _bytes(ctx) or ctx not in CONTEXTS:
        raise _auth()
    sig = _use(handle, "ML-DSA-65", lambda private: _backend().sign(private, message, ctx))
    if not _bytes(sig, SIGNATURE_SIZE):
        raise _auth()
    return sig


def verify(raw_pk, sig, message, ctx):
    if (not _bytes(raw_pk, SIGNING_KEY_SIZE) or not _bytes(sig, SIGNATURE_SIZE)
            or not _bytes(ctx) or ctx not in CONTEXTS
            or not _bytes(message) or len(message) > MAX_BYTES):
        return False
    return _backend().verify(raw_pk, sig, message, ctx)
