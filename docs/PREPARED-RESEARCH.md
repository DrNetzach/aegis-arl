# ARL 0.6 — Prepared execution research preview (2027-01-02)

> **Experimental, explicit opt-in; not a default backend, stable release, production signer, or certified cryptographic product.** The ordinary commands remain the supported developer-preview path.

## What changes

This branch contains a bounded research implementation for a trusted, isolated **Linux x86-64 CPython 3.12** process. An explicit prepared artifact capability performs static ARLB verification (B4) once, and reuses only that verified immutable artifact. Each evaluation requires the caller's current exact artifact bytes. It still creates a fresh G2 authorization/session, revalidates evidence and source identity, accounts for work and memory, consumes a one-use snapshot permit, runs the VM, validates the structured report, and commits a real result once. Changed bytes require a new preparation. There is no automatic file watcher, cached authorization or cached verdict.

It is **not** the G3 signed/trust-aware execution route. It does not replace signature checks, time/epoch/revocation state, recipient checks or publication constraints. No production private keys, user records, binaries, third-party wheel, or real equipment observations are included. The Linux sealed accelerator is not supported on Windows or ARM; normal/raw developer-preview paths remain the cross-platform scope. Do not infer cross-platform acceleration from native Windows conformance.

## Reproduce the opt-in experiment

Use the existing locked CPython 3.12 dependencies, normal non-optimized interpreter, and an isolated x86-64 Linux process. Obtain the exact **uninstalled** optional [jsonschema_rs 0.68.0 wheel](https://pypi.org/project/jsonschema-rs/0.68.0/) from its upstream distribution; do not install it into the experiment's Python import path. Its filename is:

`jsonschema_rs-0.68.0-cp310-abi3-manylinux2014_x86_64.manylinux_2_17_x86_64.whl`

Expected SHA-256: `f8a6707c2496dbfdd15c0f05d22997e65bf9d31f282a699a4e652788fadf0925`. The activation code independently checks the exact wheel, all listed members, sealed native image, schema and source identities before use. A mismatch refuses to activate; do not weaken or bypass the check. Wheel is upstream MIT; independent upstream and transitive rights remain unaffected. No binary is vendored.

Example for already authorized **synthetic** input bytes; save a local test script at the source root and run it with `python -I -B experiment.py`. The example uses placeholders for your test fixture paths. The caller is responsible for safe, bounded, trusted file acquisition. API names are experimental and may change.

```python
import sys
from pathlib import Path
root = Path(__file__).resolve().parent
sys.path.insert(0, str(root))
from arl6.g2 import _experimental_accel as experiment

# These are already acquired trusted synthetic bytes.
artifact = (root / "project.arlb").read_bytes()
policy = (root / "policy.json").read_bytes()
snapshot = (root / "snapshot.json").read_bytes()
wheel = (root / experiment.WHEEL_NAME).resolve(strict=True)

activation = experiment.activate(str(wheel))
handle, prepared_receipt = experiment.prepare_artifact_trial(
    artifact, activation=activation
)
try:
    result, execution_receipt = experiment.evaluate_prepared_bytes_trial(
        handle, policy, snapshot,
        current_artifact=artifact, activation=activation
    )
    print(result.decode("utf-8"))
finally:
    experiment.close_prepared_trial(handle, activation=activation)
```

The process must be initialized in isolation on the main thread, before other threads. Active guards, callbacks, forged/cross-process/foreign/closed capabilities, incompatible source files and invalid artifact/current artifact are not supported. A permit must be tied to an actual fresh authorization. The cap of 16 simultaneous live prepared objects is a count bound, not a physical memory cap. This model is not a sandbox for arbitrary malicious code in the same interpreter or a compromised OS.

## Actual measurement and scope

The final comparison used 108 independent processes, 2,592 hot repeated calls plus 36 single calls, fixed synthetic cases, same workload per row, and checked the normalized semantic output on every call. Median actual raw native byte-interface milliseconds:

| Rules / evidence rows | Original ARL | Prior optimization A2 | Prepared research |
|---|---:|---:|---:|
| 1 / 3 | 13.292 | 14.892 | 12.275 |
| 8 / 120 | 104.597 | 52.277 | 37.848 |
| 32 / 3 | 100.814 | 49.253 | 26.586 |

Prepared hot execution is not free: 32-rule prepare took 22.29–49.45 ms in the final comparison. Actual prep/close-amortized median for repeated 32-rule workloads improved from 54.110 to 28.473 ms; single-call measurements (two samples) were slower with prep. One independent earlier 32-rule run showed worse P95 despite lower median. No universal speed or tail-latency guarantee. RSS includes per-engine process scope, and ARL still did not beat Python/CEL/Rego in the shared lighter semantic-receipt benchmark. Those alternatives do not provide all of the same resource-accounting, verifier and one-use publication guarantees, so the comparison is not a safety-equivalent general-language ranking.

The report-encoding and VM specialization attempts were **not** included: no stable net gain. Older measurements are not silently carried over to this source identity.

## Verification and limitations

Exact executable build: `sha256:eb7c2dc0491de1d053467e43132aed941f7394efb68bf2f19472819f1075f768`.

Independent prepared-specific review: 285 actual raw/prepared cases plus 3 static rejects, 44 safety checks and 45 source-drift rejects, with actual per-request authorization/VM/receipt/schema counts retained. Linux and Windows performed full applicable ordinary lab gate and used the same synthetic signed vector in a 24-process timezone/language matrix, 11,232 observations, zero differences. The G3 lab uses mature pinned native ML-DSA-65 and ML-KEM-768 / authenticated CMS implementations; Windows tests native + Bouncy Castle; the independent OQS peer test is Linux-only. The old historical Rust runtime and platform-inapplicable tests are explicitly not counted as passed. See [the exact aggregate receipt](PREPARED-VALIDATION.json).

The ordinary G3 developer-preview path remains distinct; this does **not** certify the prepared G2 path for G3, guarantee complete production security, or authorize formal production signatures. No release of this research branch changes the main branch or prior stable configuration.

---

## 中文摘要

这是面向可信 Linux 常驻进程的 G2 **显式实验**，提前验一次不可变字节码，而每次请求的授权、证据检查、计量、结果验收和一次性提交全部保留。新工件必须重新准备；不自动监控文件、不缓存权限；禁止将此实验当成生产签发或跨平台加速。Windows 普通路径已实际验收，但没有 Linux sealed 加速功能。重复复杂规则有收益，单次/小规模可能反而慢；本轮报告与计算内核微优化没有合入。当前后量子密码仍是严格实验室实现，生产密钥治理、正式可信签发尚未开放。
