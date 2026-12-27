# ARL 0.6 offline quickstart

[README](../README.en.md) · [简体中文](QUICKSTART.md)

## 1. Prepare the environment

Use CPython 3.12. Recorded setups used Linux 3.12.16 and Windows 3.12.10. Check the source ZIP against an independent authenticated SHA-256 from the authorized distributor; extract it to its own directory. Keep the original file bytes, including line endings, intact.

G2 schema validation needs the six pinned distribution versions listed in `requirements-runtime.txt`. The interpreter, dependency wheels and optional native components are not bundled. Use a fresh virtual environment.

- Bash: `python3.12 -m venv ../arl-demo-venv`, then `source ../arl-demo-venv/bin/activate`.
- PowerShell: `py -3.12 -m venv ..\arl-demo-venv`. To avoid adjusting execution policy, replace `python` in subsequent commands with `..\arl-demo-venv\Scripts\python.exe`; activation is optional.

Once you have a trusted, independently hash-verified and target-compatible local wheelhouse, replace `WHEELHOUSE` with its actual path:

```shell
python -m pip install --no-index --find-links WHEELHOUSE -r requirements-runtime.txt
python -m pip check
python -B -m arl6 version
python -B -m arl6.g2 version
```

For **Windows x86-64 with CPython 3.12**, the included `requirements-windows-cp312-x64.lock.txt` pins the six verified official wheel hashes. It is not a Linux or ARM lock. With those six official compatible wheel files in the approved local wheelhouse, the checked Windows-specific procedure is:

```powershell
..\arl-demo-venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check install --no-index --no-deps --no-compile --no-cache-dir --require-hashes --find-links WHEELHOUSE -r requirements-windows-cp312-x64.lock.txt
..\arl-demo-venv\Scripts\python.exe -m pip --isolated --disable-pip-version-check check
```

A clean Windows x64 CPython 3.12.10 virtual environment actually installed all six dependencies offline, verified 133 installed file hashes and passed pip check. No interpreter or wheels are bundled in this source release.

Version pins are not a wheel-hash provenance lock. Don't reuse a Linux native wheel on Windows. If you do not have matching dependencies, obtain and verify them first; do not assume the offline installation can fetch them. This does not claim that all clean operating-system dependency installs were tested.

## 2. Check source and run the reference evaluator

From the source root containing `arl6/` and `fixtures/`:

```shell
python -B -m arl6 check --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl
python -B -m arl6 run --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
```

These are the included synthetic project, source, test policy and snapshot. Expect `status=ok` and then `status=completed, overall=normal`.

## 3. Compile, verify, run

Choose a fresh output path outside the source tree:

```shell
python -B -m arl6.g2 compile --project fixtures/r3/project.json --source lab.main=fixtures/r3/minimal.arl --output ../arl-demo.arlb
python -B -m arl6.g2 verify --artifact ../arl-demo.arlb
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot fixtures/r3/snapshot.json --policy fixtures/r3/policy.test.json
python -B -c "from pathlib import Path; import hashlib; b=Path('../arl-demo.arlb').read_bytes(); expected=bytes.fromhex(Path('fixtures/r3/minimal.arlb.hex').read_text()); print(len(b),hashlib.sha256(b).hexdigest(),'fixture match:',b==expected)"
```

The recorded normal output is a 1,083-byte ARLB image with hash `72c0e0032419310bafeac4663a8142508113ee40449e7080f9f200282dabc247`, followed by a completed normal result. It matches the frozen fixture. Logical work and memory counters are separate from physical wall time and process RSS.

## 4. Learn by changing synthetic observations

Keep the bundled bytes unchanged. The following command creates two new canonical JSON snapshots outside the tree (`xb` refuses overwrites). It sets a fictitious flag to false, and then to an unavailable observation.

```shell
python -B -c "from pathlib import Path;import json;s=json.loads(Path('fixtures/r3/snapshot.json').read_bytes());s['rows'][0]['value']=False;Path('../arl-demo-false.json').open('xb').write(json.dumps(s,sort_keys=True,separators=(',',':')).encode('ascii'));s['rows'][0].update(state='unknown',value=None,seen=0,total=None);Path('../arl-demo-unknown.json').open('xb').write(json.dumps(s,sort_keys=True,separators=(',',':')).encode('ascii'))"
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot ../arl-demo-false.json --policy fixtures/r3/policy.test.json
python -B -m arl6.g2 run --artifact ../arl-demo.arlb --snapshot ../arl-demo-unknown.json --policy fixtures/r3/policy.test.json
```

These commands were exercised offline on the locked 32d6832b source: normal, abnormal and unknown are all **completed** evaluations of this synthetic rule. The verdict is not an accusation, and exit status alone does not summarize the result. Read the report, including diagnostics, evidence references and coverage.

## 5. Reproduce the distribution bytes

The UTF-8 `SHA256SUMS.txt` manifest records 64 lowercase hex digits, two spaces and one relative filename per row, excluding the manifest itself. `REPACK.py` checks every listed file and refuses unsafe paths and existing outputs. It ignores unlisted local caches, Git metadata and test results.

```shell
python -B REPACK.py ../arl-source-repacked.zip
```

Compare the resulting ZIP SHA-256 with the independently provided digest for that exact distribution. This is integrity evidence, not publisher authentication or a production digital signature.

Troubleshooting: `M_LOCK` usually calls for checking the byte-bound project/source identities; `P_DENIED` calls for checking the explicit test policy; `N_...` describes snapshot validation; `I_...` represents incomplete or limit-related conditions. Never weaken validation just to get a passing result. Do not use Python optimization mode or real personal/device data in these examples.
