# Public preview: G3 standalone test selection (revision 1)

This is a **test-catalog and attribution-only migration** from the frozen ARL 0.6-r3 implementation.
It does not change the language, wire schema, VM, trust checks, authorization, or
production posture. The old implementation and all of its measurements retain
their actual predecessor build identity.

- Predecessor build:
  `sha256:32d6832b1fa902011f84fdebbfa146b213a3f27c902551204239f09fd7c6d539`
- Current build (new runner, static catalog, and C test-adapter attribution comment):
  `sha256:74622a7f910232b589b68da7350ab43449036c4342cca799a6240fc8d3698514`
- Versioned static resource: `arl6/g3/g1-test-groups.v1.json`, schema
  `arl.test-group/1`, SHA-256
  `ca330698bf7af4751e04a3c591f8953bd1e2bd4fd79144bfdd112f2cf6ec8191`.

## What changed

The prior G3 runner read an archived machine-specific regression report merely
to recover the fixed G1 platform selection. No execution result from that
historical report was needed to execute the selected G1 tests. The selection
is now a small static versioned ID catalog. It contains exactly 101 portable
methods and exactly 9 methods that require the original historical Windows
backend; it contains no measurements, private environment information,
timestamps, credentials, or result flags.

The 101 and 9 method lists were independently compared with the predecessor's
exact pinned selection and the existing immutable 110-ID `review_gate.py`
catalog. They match by literal ID and group, not simply count. The predecessor
measurement receipt is not included or needed in a public checkout. Future
catalog changes must be separately reviewed and re-pinned; a malformed,
missing, changed, duplicate, overlapping or incomplete catalog is blocked.

The additional C test-adapter change adds upstream attribution text only;
no functional source bytes below that added comment are changed. Upstream
license text is preserved under `LICENSES/OpenSSL-Apache-2.0.txt`. No upstream
library binary is distributed by this source fixture.

The unchanged G3 `suite` entry point validates source coverage for all 110
declared method IDs, and runs the selected portable 101, reporting the other
nine explicitly in `g1_historical_not_run`. The nine are **not passes**.
Claiming historical migration compatibility requires the exact separate
historical backend and fixtures on the required platform, not a Python
fallback or the static catalog. G3 Linux-only and native Windows-specific
methods retain their original platform applicability.

## Reproducing the source laboratory

1. Prepare the documented, pinned *test-lab* dependencies for the target
   platform as described in `docs/G3-31-crypto-cms.md`.
   The source package does not bundle those native libraries or jars; missing
   dependencies fail or block the affected validation. Verify upstream
   provenance, versions and independent binary digests before selecting them.
2. From the root of an otherwise clean checkout, run:

```sh
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tests:scripts python -B -m unittest -v test_public_g3_selection
python -B scripts/accept_g3.py suite --out platform-gate.json
```

The runner uses a fresh output file and reports the static group manifest
identity in `g1_selection`; it never promotes an excluded test to success.
`suite` does not itself perform the cross-platform repeated T2 matrix or
long-run performance acceptance. For those, follow `docs/G3-34-gate.md`
with the current runner and current-build receipts. A changed build does not
inherit previous test results.

For a local deterministic test using the separately distributed public
synthetic fixture, run:

```sh
python -B scripts/accept_g3.py determinism --bundle fixtures/public-lab/g3-t2-public-bundle.json --zone UTC --language en --repeat 1 --out t2-utc-en-1.json
```

That optional fixed public fixture has SHA-256
`1428fb5f7233c7b15b13815c5917537737e450f14f1a07e777f9b8f6633abf53`;
it is input material rather than a test receipt. It is a project-generated
synthetic offline conformance fixture: fixed public test keys and signatures
over synthetic manifests and bytecode; no private export, customer information,
production key, or production trust anchor. Its redistribution is subject to
the owner-approved project license; no third-party data source was used. Do not substitute a newly
generated fixture when comparing to the fixed historical public-lab projection.
A full T2 result requires both operating systems, two actual locale languages,
two actual timezone offsets, and three independent runs per profile.
The private fixed-recipient test matrix and physical timing equality are
outside that public deterministic comparison.

This preview supports offline synthetic development and review only.
It does not assert production signatures or keys, current/historical
production authorization, outcomes for real device/player data, or a
formal release approval.
