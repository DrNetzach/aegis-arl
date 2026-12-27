"""Explicit, offline, isolated ARL 0.5 interface and H(C3) *audit projection*.

This module never guesses the language version, accepts a backend executable
path, converts a rule, or evaluates supplied Python. Unknown diagnostics and
transport errors are not verdicts. Only one complete historic frame per call.
The supervised compatibility API is native Windows Rust only. Python is a
separate digest-pinned synthetic oracle, not a compatibility runtime.
"""
import hashlib
import json
from pathlib import Path
from ._legacy_bridge import is_frozen_fixture
import struct
import subprocess
import sys

CAPS = (32768, 65536, 262144)
_MAX_RESPONSE = 512 * 1024
_BRIDGE = Path(__file__).resolve().with_name("_legacy_bridge.py")
MODES = ("--text5", "--ast5")
BACKENDS = ("rust",)

class LegacyUnavailable(RuntimeError):
    """Frozen historical dependency unavailable or changed."""
class LegacyFrameError(ValueError):
    """Malformed framing, distinct from a language result."""
class LegacyFixtureScopeError(ValueError):
    """Not in the pre-approved synthetic comparison corpus."""
class LegacyControllerError(RuntimeError):
    """No valid historical response. Never means unknown/normal."""

def split_frame(frame):
    if type(frame) is not bytes or not (12 <= len(frame) <= 12 + sum(CAPS)):
        raise LegacyFrameError("invalid arl.frame/2")
    sizes = struct.unpack_from(">III", frame)
    if any(n > c for n, c in zip(sizes, CAPS)) or 12 + sum(sizes) != len(frame):
        raise LegacyFrameError("invalid arl.frame/2")
    a, b, _ = sizes
    return frame[12:12+a], frame[12+a:12+a+b], frame[12+a+b:]

def _choice(mode, backend):
    if mode not in MODES or backend not in BACKENDS:
        raise ValueError("choose --text5 or --ast5 and supervised rust explicitly")

def legacy_wire(frame, *, mode, backend):
    """Supervised native ARL 0.5 wire endpoint (3 s, 32 MiB, 512 KiB worker).

    Rust is the only runtime selection; no automatic fallback to Python.
    On unsupported hosts or mismatched frozen dependencies, fail closed.
    """
    _choice(mode, backend)
    split_frame(frame)
    return _invoke(frame, mode, backend)

def legacy_fixture_wire(frame, *, mode):
    """Python oracle: exact pinned synthetic tests only. NOT a supervised runtime.

    No CLI, stream, live input, arbitrary file, or caller-defined fixture entry.
    Isolation and 5-second bridge timeout are not the 32 MiB Job/3 s native
    worker proof. Use only to compare functional results with the Rust backend.
    """
    if mode not in MODES:
        raise LegacyFixtureScopeError("invalid fixture mode")
    split_frame(frame)
    if not is_frozen_fixture(mode, frame):
        raise LegacyFixtureScopeError("not a pinned synthetic fixture")
    return _invoke(frame, mode, "python-fixture")

def _invoke(frame, mode, backend):
    try:
        p = subprocess.run([sys.executable, "-I", "-B", "-S", str(_BRIDGE), mode, backend],
                           input=frame, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           timeout=5)
    except (OSError, subprocess.TimeoutExpired) as err:
        raise LegacyControllerError("bridge did not complete") from err
    if p.returncode == 65:
        raise LegacyFixtureScopeError("not a pinned synthetic fixture")
    if p.returncode == 69:
        raise LegacyUnavailable("pinned historical backend is absent or changed")
    if p.returncode or not p.stdout.endswith(b"\n") or len(p.stdout) > _MAX_RESPONSE:
        raise LegacyControllerError("historical worker returned no bounded record")
    try:
        record = json.loads(p.stdout.decode("utf-8", "strict"))
        if (not isinstance(record,dict) or record.get("schema")!="arl.synthetic-result/2" or
                "error_code" not in record or
                json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=False,
                           allow_nan=False).encode("utf-8")+b"\n" != p.stdout):
            raise ValueError("invalid legacy wire")
    except (UnicodeError, ValueError, TypeError, RecursionError) as err:
        raise LegacyControllerError("historical worker returned invalid wire") from err
    return p.stdout

def migration_audit(frame, *, mode, backend):
    """Project a validated old result for manual review, never a migrated policy.

    byte digests locate the original separate retained inputs. Old registry,
    policy and batch IDs come directly from its result, not the byte digests.
    Passing fixture comparisons do not authorize collection or formal use.
    """
    inputs = split_frame(frame)
    reply = legacy_wire(frame, mode=mode, backend=backend)
    old = json.loads(reply)
    h = lambda b: "sha256:" + hashlib.sha256(b).hexdigest()
    audit = {"kind":"synthetic-review-only", "full_migration":False, "mode":mode,
             "backend":backend, "runtime_scope":"supervised-windows-native", "input_digests":dict(zip(("registry","policy","evidence"), map(h, inputs))),
             "frame_digest":h(frame), "reply_digest":h(reply),
             "error_code":old["error_code"], "diagnostic":old["diagnostic"]}
    if old["error_code"] is not None:
        return audit
    verdict = {None:None, "baseline_met":"normal", "review":"abnormal", "unknown":"unknown"}
    audit.update(old_ids={k:old[k] for k in ("registry_id","policy_id","batch_id")},
                 overall=verdict[old["overall"]], reason=old["reason"], rules=[])
    for rule in old["rules"]:
        a = rule["applicability"]
        keys = sorted(set(rule["when_keys"]) | set(rule["expect_keys"]))
        rmap = {k: {ref:"E0"+ref[1:] for ref in old["keys"][k]["refs"]} for k in keys}
        audit["rules"].append({"old_id":rule["id"], "old_because":rule["because"],
            "old_when_keys":rule["when_keys"], "old_expect_keys":rule["expect_keys"],
            "applicability":a,"status":"skipped" if a=="not_applicable" else "completed",
            "verdict":verdict[rule["result"]], "old_keys_to_candidate_refs":rmap})
    return audit
