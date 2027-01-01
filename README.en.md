# ARL — Aegis Rule Language

> **Research preview branch (2027-01-02):** Explicit Linux G2 prepared experiment. Historical measurements and receipts below are not inherited by this build. See [research scope](docs/PREPARED-RESEARCH.md) and [validation aggregate](docs/PREPARED-VALIDATION.json) for the current build.


**A deterministic, auditable language for offline rule evaluation.**  
[简体中文](README.md) · [Quickstart](docs/QUICKSTART.en.md) · [Language tour](docs/LANGUAGE.md) · [Measurements](docs/PERFORMANCE.md)

> ARL 0.6 developer preview. Intended for language development, verification and research, not a production or formal stable release. Project-owned materials use MITNC-1.1, a source-available license rather than OSI open source; upstream third-party rights are preserved.

ARL makes evaluation explicit: **write → check → authorize inputs → execute → report**. A rule consumes a caller-supplied project, policy and snapshot rather than discovering information about the outside world. Missing, unavailable or contradictory observations are first-class conditions, not silent passes.

```arl
arl 0.6;
rule check {
    when yes: env.flag result normal reason "set";
    otherwise result abnormal reason "clear";
    uncertain result unknown reason "unavailable";
    evidence [env.flag];
}
```

This is the included, synthetic Boolean fixture. `normal` means that the authorized inputs satisfy this particular rule. `abnormal` is a reason to review, not evidence of misconduct. `unknown` means that a sufficient conclusion cannot be reached.

## Where should I start?

- **Learn the basics.** Extract the [bilingual study pack](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Tools-0.2.0-Preview-Beginner-Study-Pack.zip) and follow the English guide. Open the HTML file in `editor/` and load a file from `examples/`. The examples show expected results without running any code.
- **Write offline.** Open [Editor Lab](https://github.com/DrNetzach/aegis-arl/releases/download/tools-v0.2.0-preview/ARL-Editor-Lab-tools-v0.2.0-preview.html) in a browser and export your draft as an `.arl` file. For VS Code, install the [syntax extension](https://github.com/DrNetzach/aegis-arl/releases/download/syntax-v0.1.0-preview/arl-syntax-0.1.0.vsix). These tools work without Python and provide editing support only.
- **Run a rule.** Get Studio IDE for [Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Windows-x64.zip) or [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/studio-ide-v0.1.0-preview.2/ARL-Studio-IDE-0.1.0-preview.2-Linux-x64.zip). Install CPython 3.12 x64 with venv and ensurepip, then extract the entire ZIP. On Windows, choose a short writable path such as `C:\ARL`. The full path to the IDE’s inner `kit` directory must be at most 100 characters. Double-click `Learn.cmd`. On Linux, run `sh Learn.sh`. The five lessons are in Chinese. Try lesson 1. In lesson 2, change the retry count from 2 to 5 and run the rule again. Five exceeds the limit of three and triggers a review. Save your project before exiting.
- **Use the terminal.** Download [ARL CLI 0.1.0-preview.2](https://github.com/DrNetzach/aegis-arl/releases/tag/cli-v0.1.0-preview.2) ([Windows x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Windows-x64.zip) / [Linux x64](https://github.com/DrNetzach/aegis-arl/releases/download/cli-v0.1.0-preview.2/ARL-CLI-0.1.0-preview.2-Linux-x64.zip)). Follow the [CLI quickstart](docs/ECOSYSTEM.md#cli-start) for offline installation and run `arl learn`. The CLI is versioned separately and uses the frozen ARL 0.6 engine.
- **Compile, verify or integrate.** Download the [0.6 language preview](https://github.com/DrNetzach/aegis-arl/releases/download/v0.6.0-preview/ARL-0.6-Developer-Preview-74622a7f-MITNC-1.1.zip) and run the bundled example using the [English quickstart](https://github.com/DrNetzach/aegis-arl/blob/v0.6.0-preview/docs/QUICKSTART.en.md).

Tools have their own version numbers. See [platform requirements, Studio and compatibility](docs/ECOSYSTEM.md).

## Design goals

- **Separate rules from collection.** Declared fields, sources, value types, age and policy grants define what the rule may consume. The language does not inspect systems, games or networks itself.
- **Verify before execution.** A typed frontend produces ARL Bytecode (ARLB). An independent verifier checks executable structure and types before the bounded VM consumes authorized evidence.
- **Account for limits.** Logical work and semantic memory budgets are distinct from physical wall time and RSS. Types, control flow, loop bounds and interruption behavior are explicit.
- **Report reviewable results.** Structured diagnostics, evidence references and coverage distinguish a check from an observation's real-world authenticity.

## Get started

Use CPython 3.12 and the verified, platform-compatible runtime dependency set specified in the [quickstart](docs/QUICKSTART.en.md). Run from the source root containing both `arl6/` and `fixtures/`, using normal Python mode:

```shell
python -B -m arl6 version
python -B -m arl6.g2 version
python -B -m arl6 check --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl
python -B -m arl6 run --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
python -B -m arl6.g2 compile --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --output ../arl-demo.arlb
python -B -m arl6.g2 verify --artifact ../arl-demo.arlb
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
```

Choose a new output path. Do not use `python -O`, copy the Python package without its fixture schemas, or normalize byte-locked source line endings. The included normal example yields `status: completed, overall: normal`; its frozen bytecode is 1,083 bytes. Logical `work=57, memory=7511` are not physical time or process memory.

## Architecture

| Layer | Responsibility |
|---|---|
| G0 | Specification, frozen fixtures, expected diagnostics and binary oracles |
| G1 | Lexer, parser, static checks and source reference evaluator: `python -m arl6` |
| G2 | Compiler, independent bytecode verifier, VM, reports and bounded replay: `python -m arl6.g2` |
| G3 (experimental) | Trust/package and platform supervision research; explicit lab scope, not production issuance |
| G4 | Independent acceptance and measurement against identified builds/environments |

Identity: source header `arl 0.6;`, wire semantics `arl/0.6-r3`, container/ISA/cost version 1, library `arl.lib/1`. The r4 errata document proposes clarifications; it does **not** introduce a new wire identity. ARLB is data for the VM, not a native executable or general-purpose system language.

## Measured, not promised

A recorded measurement of candidate **32d6832b** completed 3,600/3,600 scheduled evaluations over one hour, with no semantic errors, missed slots or deadline overruns. Single-rule VM p95 was 0.294 ms; 128-rule full-path p95 was 169.537 ms; peak process RSS was 38.34 MiB. A separate stream of 10,000 evaluations of the precompiled minimal workload measured 153.67 batches/s. See the full [historical measurement report](docs/PERFORMANCE.md) for the build identity, workload, resource limits and other results. These are measurements of that candidate on one Docker environment, not universal performance guarantees or automatic evidence for later builds.

Ordinary G1/G2 entrypoints were exercised on specified Windows and Linux Python setups. Optional native and historical Rust backends and lab crypto dependencies are not bundled. Production signing, real device collection, anti-cheat client integration, detection signatures and enforcement are outside this scope. G3 public reproduction requires independently available locked inputs and actual evidence for the same candidate; script presence is not a pass.

- [Quickstart](docs/QUICKSTART.en.md) and [language tour](docs/LANGUAGE.md)
- [Compatibility and verification scope](COMPATIBILITY.md)
- [Release notes](docs/RELEASE-NOTES.md)
- [Security and reporting guidance](SECURITY.md)
- [G3 laboratory migration and reproduction](MIGRATION.md)
- [Third-party notices](THIRD-PARTY-NOTICES.md)
- A separate research-evidence release asset documents experiment/iteration history, recorded failures, retained evidence and omission rationale by build.
- [MIT + No Capture License 1.1](LICENSE) · [Scope and third-party rights](LICENSE-SCOPE.md)

License identifier: LicenseRef-MITNC-1.1. The license is not ordinary MIT, and No Capture does not mean a blanket prohibition on commercial use. Read the license terms and scope. External contributions remain closed until the owner settles publication and security-contact arrangements.

## A Note from the Creator

I've put a great deal of thought and effort into ARL.

I'm not doing this just to be different, nor do I want to reinvent the wheel for its own sake. The idea behind this project was quite simple: I wanted to create a language specifically for environment monitoring. And the cheats in *Delta Force* that made my blood boil gave me all the more reason to turn that idea into reality.

I've now implemented the core language, compiler, and runtime. The companion anti-cheat software is still in development. I hope that one day ARL will be a sharp weapon against the cheats that undermine fair play. If any official game development teams come across this project, I'd love the opportunity to talk and work with them. Of course, that may be nothing more than a little pipe dream of mine for now (laughs).

I hope ARL makes it easier for developers to build more excellent anti-cheat tools. But its potential uses are not confined to anti-cheat.

As a declarative, domain-specific language compiled to bytecode, ARL is built around deterministic decisions based on structured evidence, with strict limits on execution resources. With the appropriate runtime environments and data interfaces, this rule system could find applications across a much wider range of software and hardware environments.

We've completed the Windows and Linux adaptations and corresponding tests. Looking ahead, I'd also like to explore portable USB deployment, microcontrollers, and embedded devices, so environment detection can become a truly lightweight, standalone, and modular capability.

Finally, when you're using or studying ARL, I hope you'll remember where this language came from: a player who was driven to frustration by cheats, but who still believes that fair competition is worth defending.

## Special Thanks

Thank you to the friend who provided technical support for this project, to my partner, and to the AI team that accompanied me through discussions, development, testing, and repeatedly starting over.

ARL couldn't have grown from a sudden idea into what it is today without your help.

Thank you so much.

## 2027-01-02: Prepared execution research branch

Explicit trusted Linux G2 experiment only. Ordinary Linux and Windows laboratory conformance and 11,232 cross-platform observations passed; no Windows acceleration or production signing is claimed. See [details, reproducer and limitations](docs/PREPARED-RESEARCH.md) and [aggregate validation](docs/PREPARED-VALIDATION.json).
