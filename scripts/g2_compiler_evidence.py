"""Print reproducible, synthetic G2-20 compiler observations as a single JSON object.

Run from the checkout as python -B -m scripts.g2_compiler_evidence.
No snapshots are supplied to the compiler and no execution model is invoked.
"""
from collections import Counter
import json
from pathlib import Path
from struct import unpack_from

from arl6 import data, pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler, ir

ROOT = Path(__file__).resolve().parents[1]
R3 = ROOT / "fixtures" / "r3"
GROUPS = {"source": 165, "multimodule": 10, "supplemental-source": 30,
          "supplemental-multimodule": 3, "migration": 5}
FRONT = ("lex", "parse", "static", "link", "input")

# One source containing every B3 operation and M2 numeric builtin. Calls in
# the unused function must survive, including discarded results and constants.
ALL_SOURCE = """arl 0.6;
import std.math as m;
import std.collections as c;
import std.text as t;
import rule.meta as meta;
fn z(n:i64)->bool {
    m.to_i32(n); m.to_i64(n); m.to_u32(n); m.to_u64(n); m.parse_int("7");
    let a=m.fixed_of(n,0);
    m.coefficient(a); m.rescale(a,1,"exact"); m.mul(a,2.00,2,"zero");
    m.div(a,3.00,3,"half_even"); m.compare(a,1.0);
    t.length("字"); t.encode("ab"); t.decode(hex"4A"); t.concat("a","b");
    c.at(list[n],0); c.get(map[1:n],1); c.contains(set[n],1);
    var x=-n+n-1*2/3%4;
    for k in list[1,2] limit 1 sample first { x=x+k; }
    return (x!=n and x>0) or (n<0 and n<=x) or (n>=0 and not x==n);
}
fn use()->bool { return z(1); }
rule check {
    applies not meta.missing(env.flag);
    when yes: env.flag result normal reason "好";
    otherwise result abnormal reason "no";
    uncertain result unknown reason "na";
    evidence [env.flag];
}"""


def all_source():
    p = json.loads((R3 / "project.json").read_bytes())
    raw = ALL_SOURCE.encode()
    p["modules"][0].update(digest=data.digest(raw), imports=[
        dict(alias=k, path=v) for k, v in (("c", "std.collections"), ("m", "std.math"),
                                          ("meta", "rule.meta"), ("t", "std.text"))])
    return p, {p["entry"]: raw}


def require(condition, detail):
    if not condition:
        raise ValueError(detail)


def rows():
    for name, size in GROUPS.items():
        group = (R3 / (name + ".jsonl")).read_bytes().splitlines()
        require(len(group) == size, name)
        for line in group:
            case = json.loads(line)
            yield name, case["id"], case.get("new", case)


def coverage():
    p, src = all_source()
    raw = compiler.compile_source(p, src)
    tree = compiler.lower_checked(pipeline.compile_frontend(p, src))
    start = len(raw) - unpack_from("<I", raw, 28)[0]
    opcodes, builtins = set(), set()
    for f in tree.functions:
        for op in ir.instructions(f.body):
            at = start + op.origin.pc
            opcodes.add(raw[at])
            if raw[at] == 0x31:
                builtins.add(raw[at + 1])
        start += f.size
    require(start == len(raw), "code coverage")
    require(opcodes == set(bytes.fromhex("0102030405060710111213141518191a1b1c1d20212223303132334041")),
            "opcode coverage")
    require(builtins == set(bytes.fromhex("0102030405060708090a0b10111213202122")), "builtin coverage")
    return dict(source=data.digest(ALL_SOURCE.encode()), artifact=data.digest(raw),
                opcodes=[f"{x:02x}" for x in sorted(opcodes)],
                builtins=[f"{x:02x}" for x in sorted(builtins)])


def measure():
    frozen = {}
    for line in (R3 / "SHA256SUMS.txt").read_text(encoding="utf8").splitlines():
        sha, name = line.split(maxsplit=1)
        if name in [k + ".jsonl" for k in GROUPS] + [
                "minimal.arl", "minimal.arlb.hex", "project.json",
                "conflict-budget-anchor.json", "bench-1.json", "bench-128.json"]:
            frozen[name] = data.digest((R3 / name).read_bytes())
            require(frozen[name] == "sha256:" + sha, name)
    require(len(frozen) == len(GROUPS) + 6, "fixture index")
    prior_path = ROOT / "review-original" / "cases.jsonl"
    prior = {r["id"]: r["actual"].get("diagnostic")
             for r in map(json.loads, prior_path.read_bytes().splitlines())}
    minimal = compiler.compile_source((R3 / "project.json").read_bytes(),
                                      {"lab.main": (R3 / "minimal.arl").read_bytes()})
    require(minimal == bytes.fromhex((R3 / "minimal.arlb.hex").read_text()), "T1a")
    anchors = {"T1a": dict(bytes=len(minimal), digest=data.digest(minimal), byte_equal=True)}
    results, counts = {}, Counter()
    for name, key, r in rows():
        require(key not in results and key in prior, key)
        src = pipeline.fixture_sources(r)
        expected = r["expect"]
        baseline = prior[key]
        reject = baseline is not None and baseline["phase"] in FRONT
        if expected.get("phase") is not None:
            require(reject == (expected["phase"] in FRONT), key)
        try:
            raw = compiler.compile_source(r["project"], src)
        except ArlError as e:
            require(reject and e.to_dict() == baseline and e.code == expected["code"]
                    and e.phase == expected.get("phase", e.phase), (key, e.to_dict()))
            results[key] = dict(group=name, diagnostic=e.to_dict())
            counts[e.phase] += 1
            continue
        require(not reject, key)
        checked = pipeline.compile_frontend(r["project"], dict(reversed(list(src.items()))))
        require(raw == compiler.compile_checked(checked), key)
        results[key] = dict(group=name, digest=data.digest(raw), **checked["encoding"])
        counts["compiled"] += 1
        if key == "S4-TT":
            anchor = json.loads((R3 / "conflict-budget-anchor.json").read_bytes())
            require(raw == bytes.fromhex(anchor["arlb_hex"])
                    and data.digest(raw) == anchor["arlb_sha256"]
                    and list(unpack_from("<5I", raw, 12)) == anchor["sections"], "EX02")
            anchors["EX02"] = dict(bytes=len(raw), digest=data.digest(raw), byte_equal=True)
    require(len(anchors) == 2 and len(results) == sum(GROUPS.values()), "catalog")
    benches = {}
    for n in (1, 128):
        row = json.loads((R3 / f"bench-{n}.json").read_bytes())["candidate"]
        raw = compiler.compile_source(row["project"], pipeline.fixture_sources(row))
        benches[str(n)] = dict(bytes=len(raw), digest=data.digest(raw))
    return dict(stage="G2-20", semantics=data.SEMANTICS, scope="synthetic compiler only",
                inputs=frozen, diagnostic_regression=data.digest(prior_path.read_bytes()),
                anchors=anchors, synthetic_coverage=coverage(), groups=GROUPS,
                source_counts=dict(counts), sources=results, benchmark_compilation=benches)


if __name__ == "__main__":
    print(json.dumps(measure(), ensure_ascii=True, sort_keys=True, separators=(",", ":")))
