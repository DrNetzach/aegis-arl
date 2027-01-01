# Third-party notices and provenance

This source-only preview contains ARL code, project specifications, test tooling and synthetic examples. This file describes the scope of the source package; **it is not a project license** and does not relicense any third-party material.

## Attribution retained in the code

The project's optional C test adapter, `arl6/g3/cms_support/ArlOpenSSLLab.c`, follows the public CMS recipient configuration in [OpenSSL 4.1.1, apps/cms.c](https://github.com/openssl/openssl/blob/openssl-4.1.1/apps/cms.c). Copyright 2008–2026 The OpenSSL Project Authors. That upstream work is Apache-2.0. The ARL test adapter adapts a short configuration sequence for an in-memory FFI; it is **not** an upstream OpenSSL file, distribution, product, or endorsement. See [the unmodified license from the 4.1.1 source archive](LICENSES/OpenSSL-Apache-2.0.txt). The OpenSSL library, binaries, headers and upstream source tree are **not** included. This attribution for a referenced API sequence is deliberately conservative; it is not a claim that the whole adapter was copied.

## External runtime dependencies, not vendored

CPython 3.12 is a separate runtime, not included. The G1/G2 Python environment locks the following versions. The upstream project licenses continue to apply to separately installed distributions. Links point to the exact release metadata on PyPI.

| Distribution | Release | Declared license |
| --- | --- | --- |
| attrs | [26.1.0](https://pypi.org/project/attrs/26.1.0/) | MIT |
| jsonschema | [4.26.0](https://pypi.org/project/jsonschema/4.26.0/) | MIT |
| jsonschema-specifications | [2025.9.1](https://pypi.org/project/jsonschema-specifications/2025.9.1/) | MIT |
| referencing | [0.37.0](https://pypi.org/project/referencing/0.37.0/) | MIT |
| rpds-py | [2026.6.3](https://pypi.org/project/rpds-py/2026.6.3/) | MIT |
| typing-extensions / typing_extensions | [4.16.0](https://pypi.org/project/typing-extensions/4.16.0/) | PSF-2.0 |

No Python interpreter, installed package tree, wheel or compiled extension is shipped in this source preview. A separately distributed binary or offline dependency kit is a **different package**: keep the notices and license files inside each actual wheel, account for transitive/embedded components and bundled runtimes, and audit that artifact independently. A source-release notice is not sufficient for that use.

## Optional external laboratory tooling, not vendored

- [OpenSSL](https://openssl-library.org/source/) 4.1.1 (Apache-2.0) is the external native/CLI test dependency. Include the upstream applicable notices and Apache license when redistributing linked upstream code. The local build recipes are ARL glue; downloading or building upstream software is a separate action.
- [Bouncy Castle Java](https://www.bouncycastle.org/about/license/) 1.87: `bcprov-jdk18on`, `bcpkix-jdk18on`, `bcutil-jdk18on`. The upstream APIs use an MIT-style license; each release JAR contains its own META-INF/LICENSE.md. The ARL Java adapter uses public APIs. The JARs and JDK are not included; retain and review all notices for any future JAR or JDK distribution.
- [liboqs](https://github.com/open-quantum-safe/liboqs/blob/main/LICENSE.txt) is a separate optional laboratory comparison backend. The earlier comparison referenced version 0.17. Its root license is generally MIT; some modules have separate terms. No vendor source, implementation archive or shared object is included. Do not assume a single license covers every built configuration.
- Native compilers/SDKs, Perl, build systems, a JDK, and platform libraries are tools or external runtime prerequisites, not distributed here. A Windows historical Rust executable, private test reports, production keys/certificates, raw platform logs, third-party datasets, game/customer/telemetry records, and Python wheels are not release assets. Neither the older private review pipeline nor inactive crypto backends are implied to be installed.

## Schemas, synthetic fixtures and standards

The project schemas describe project formats. Their JSON Schema draft 2020-12 meta-schema URI identifies an external standard; the project schemas are not redistributions of the upstream meta-schema catalog. The catalog used by runtime validation is supplied by the separately installed jsonschema-specifications distribution. Standards identifiers/links (e.g. [JSON Schema](https://json-schema.org/draft/2020-12), [RFC Editor](https://www.rfc-editor.org/) and [NIST](https://csrc.nist.gov/)) identify referenced formats, not bundled standard documents or upstream certifications.

The included r1/G0/r2/r3 synthetic examples and comparator records are project conformance inputs, not third-party security feeds or observations of real equipment or players. Historical project-relative names and hashes in the archived specifications are provenance references, not files necessarily present in the preview.

The fixed public T2 vector (when shipped) is project-generated test material. Two test public keys, signatures, and deliberately synthetic messages are public by design. No private key export, real trust anchor, user evidence or production release authority is included. Publication and reuse rights for project-created files depend on the license actually chosen by the project owner; this notice alone grants none.

Optional prepared-execution research uses separately acquired [jsonschema_rs](https://github.com/Stranger6667/jsonschema) 0.68.0 (MIT wheel metadata; retain separate transitive notices), subject to the exact wheel/member/SBOM locks in the experimental loader. The wheel, compiled native component, and upstream SBOM are not vendored or relicensed by ARL. See [research notes](docs/PREPARED-RESEARCH.md).
