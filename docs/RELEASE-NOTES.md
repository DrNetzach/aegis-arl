# ARL 0.6 — developer preview release notes

**Proposed prerelease label, not a stable or production designation.** The release status metadata and final verified SHA-256 identify the actual candidate; a previous build's evidence does not qualify a new build automatically.

## What the preview presents
- Offline, bounded declarative language for explicit synthetic snapshots, with static type/identity checks, three-way rule outcomes and explicit evidence references.
- Independent source reference path, deterministic compiler, bytecode verifier, runtime and structured reports.
- Stronger finite-context report validation: evidence reason, type, count, limits and available age/coverage constrain possible interpretations. A standalone report establishes only visible consistency; attaching a declared or concrete snapshot context narrows the permitted interpretation. It does not attest truth or authenticity.
- Retained independent regression fixtures, exact version dependencies, reproducible source archive manifest and documented CLI.
- A separate G3 lab interface with production signing closed. External native crypto and historical Rust dependencies remain outside the distribution.

## 源码和测试
The development candidate **32d6832b** completed the historical independent source, platform and Docker engineering checks summarized in [PERFORMANCE.md](PERFORMANCE.md). It did not support complete public standalone G3 reproduction because one legacy grouping input was tied to a private archived report. The standalone G3 test-selection migration now uses a versioned static method-ID catalog (101 portable and nine separately applicable historical methods), not a private archived run report. The previous archive is not redistributed. See [MIGRATION.md](../MIGRATION.md) for the exact new identity and standalone test procedure; optional lab dependencies remain independently acquired and verified. Current accepted tests must refer to the final build identity, not the older measurements. A separate research-evidence companion preserves the experimental and iteration history without private host paths or raw sensitive records.

## Current integrated-source validation / 当前集成源码验收

Build **74622a7f**, `sha256:74622a7f910232b589b68da7350ab43449036c4342cca799a6240fc8d3698514`, has an actual clean Linux suite result: G1 portable 101/101, G2 114/114 unit + 432/432 frozen, G3 applicable 59/59, 4/4 P checks, nine mutation probes, new selection regressions 5/5. Nine historical methods require a separate backend and were **not run**. One new Linux UTC/en T2 process matched all 468 cases. This is not a fresh 24-process T2 matrix or a new one-hour performance measurement. Windows archive smoke is a separate acceptance item; the package metadata records the tests known for the exact candidate at preparation.

## Boundaries and next work
The preview does not imply real device or DMA/cheat recognition, automatic verdict enforcement, production trust root or release-signing readiness. It is not yet a formal stable release. The owner selected MITNC-1.1 for project-owned materials, a source-available custom license rather than OSI open source; third-party rights remain separate. See [LICENSE](../LICENSE), [license scope](../LICENSE-SCOPE.md) and [third-party notices](../THIRD-PARTY-NOTICES.md). Public support arrangements and actual publication are separate owner decisions.

Release metadata should list actual verified build ID, independently published artifact SHA-256, applicable passed checks, exclusions and blockers. Never use a source-archive digest as proof of actual execution, publisher authenticity or a signature.
