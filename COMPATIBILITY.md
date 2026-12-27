# Compatibility and verification scope / 兼容边界

| Layer / Surface | Current intent |
|---|---|
| Source identity | `arl 0.6;`. Exact bytes and project locks must match. `snake_case` and `lower_camel_case` are separate naming conventions, not host-language parsers. |
| Wire identity | `arl/0.6-r3`, versioned /2 project, snapshot, report, manifest, trust and replay structures; ARLB container/ISA/cost version 1 and `arl.lib/1`. r4 is an errata document, not a new wire version. |
| Ordinary G1/G2 | CPython 3.12 plus the verified platform-specific dependency set. Independent historical Windows and Linux smoke exists; supported platform claims do not extend to every OS, architecture, driver stack or newly installed dependency environment. |
| Replaying V0.5 | Separate explicitly requested historical Rust backend, not bundled, never an automatic fallback or guaranteed public reproduction. |
| G3 | Isolated synthetic lab paths and optional native crypto dependencies. Production authorization/signing is disabled. Complete reproduction requires the exact program, explicit normative/locked inputs and actual run evidence for the same candidate. |
| Performance | See [historical measurements](docs/PERFORMANCE.md) for the specific measured 32d6832b candidate. Later builds have to report their own executed tests and environment. |
| Scope | Rule language only. No live collection, arbitrary OS/network access by rules, kernel integration, detection signature database, or automated sanctions. |

The specific Windows x86-64 CPython 3.12 file `requirements-windows-cp312-x64.lock.txt` contains verified upstream wheel SHA-256 pins and was exercised in a clean environment. For other targets, generic runtime version pins are not hash-locked dependency distributions. Prepare target-compatible wheels from authorized upstream sources, verify them, and install offline in a fresh virtual environment. No upstream dependency binaries, interpreter, old historical binary backend or original private host logs are bundled.

The current package contains selectively archived synthetic oracles under `fixtures/` and `review-original/`. Their original labels and expected outcomes are retained. They are test inputs, not a new execution pass for the release. Some historical documents refer to materials that are no longer packaged; the current CLI and applicable tests are the supported route. Distinguish optional external dependency unavailability, fixture groups requiring specific platforms and genuine test failure.
