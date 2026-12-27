"""Offline deterministic archived r1 + G0 + explicit r3 review -> fresh synthetic fixtures.

NEVER signs, invokes VM/compiler, reads devices or rewrites source archives.
Takes archived r1 and G0 directories and an absent destination directory. Audit
file contains raw old/new identities. The binary rematerializer parses only an
independently assembled META and proves header + code + other zones unchanged.
"""
from __future__ import annotations
import argparse, copy, hashlib, json, pathlib, re, tempfile

VERSIONS={"arl/0.6-r1":"arl/0.6-r2",**{f"arl.{k}/1":f"arl.{k}/2" for k in
          ("project","snapshot","report","manifest","trust","replay")}}
AG_IDS={"AG-0","AG-1","AG-2","AG-3","AG-prefix","AG-skip"}
INDEP="独立向量"

def j(x):
    return json.dumps(x,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
def h(x):
    return "sha256:"+hashlib.sha256(x).hexdigest()
def read(p): return json.loads(p.read_bytes())
def rows(p): return [json.loads(line) for line in p.read_bytes().splitlines()]
def ver(d,key,old):
    assert d[key]==old,(key,d[key],old)
    d[key]=VERSIONS[old]
def getmeta(raw):
    meta,consumed=json.JSONDecoder().raw_decode(raw[32:].decode("utf-8","surrogateescape"))
    old=j(meta)
    assert raw[32:32+len(old)]==old and set(meta)=={"project","types"}
    return meta,old

def rebind(project,sources=None):
    old=copy.deepcopy(project); p=copy.deepcopy(project)
    ver(p,"schema","arl.project/1");ver(p,"semantics","arl/0.6-r1")
    if sources is not None:
        assert set(sources)=={m["path"] for m in p["modules"]}
        for m in p["modules"]: m["digest"]=h(sources[m["path"]].encode("utf-8"))
    return p,h(j(old)),h(j(p))

def snapshot(old, old_id, new_id):
    s=copy.deepcopy(old); ver(s,"schema","arl.snapshot/1")
    assert s["project"]==old_id
    s["project"]=new_id;return s

def write(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("xb") as f: f.write(data)
def write_rows(path,objects):
    write(path,b"".join(j(x)+b"\n" for x in objects))

def migrate_binary(raw):
    """Read exact canonical META; independently retain all invalid bytes.

    Only the schema and semantic identity change by one ASCII digit apiece. Header and all
    following bytes remain byte-equal; deliberate bad length is never repaired.
    """
    meta,old=getmeta(raw)
    newp,oldid,newid=rebind(meta["project"])
    new=j({"project":newp,"types":meta["types"]})
    assert len(old)==len(new)
    diff=[32+i for i,(a,b) in enumerate(zip(old,new)) if a!=b]
    assert len(diff)==2
    for i in diff: assert raw[i]==ord("1") and new[i-32] in (ord("2"),ord("3"))
    assert sorted(new[i-32] for i in diff) == [ord("2"),ord(VERSIONS["arl/0.6-r1"][-1])]
    rebuilt=raw[:32]+new+raw[32+len(old):]
    # Validate the new project and the invariant without requiring the old bad header.
    rebuilt_meta,rebuilt_len=json.JSONDecoder().raw_decode(rebuilt[32:].decode("utf-8","surrogateescape"))
    assert len(rebuilt)==len(raw) and rebuilt_meta["project"]==newp
    assert rebuilt[:32]==raw[:32] and rebuilt[32+len(old):]==raw[32+len(old):]
    return rebuilt,{"old_sha256":h(raw),"new_sha256":h(rebuilt),"old_project":oldid,
                   "new_project":newid,"changed_offsets":diff,"byte_count":len(raw),
                   "meta_size":len(old),"header_and_rest_byte_equal":True}

def _materialize(r1,g0,out,revision,binary_overlay,r2_ref,normative):
    global VERSIONS
    VERSIONS["arl/0.6-r1"]="arl/0.6-"+revision
    current=revision=="r3"
    if out.exists(): raise FileExistsError(out)
    overlay={}
    old_binaries={}
    if current:
        overlay_files=[binary_overlay/n for n in ("diagnostics.jsonl","added.jsonl","matrix.jsonl")]
        assert all(x.is_file() for x in overlay_files), "Missing independently authored r3 oracle"
        overlay={x["id"]:x for x in rows(overlay_files[0])}
        assert len(overlay)==107 and len(rows(overlay_files[0]))==107
        for group in ("binary","supplemental-binary"):
            for x in rows(r2_ref/(group+".jsonl")):
                assert x["id"] not in old_binaries
                old_binaries[x["id"]]=(group,x)
        assert len(old_binaries)==162
        assert normative.is_file()
    out.mkdir(parents=True)
    v=r1/"vectors"; s=r1/"schemas"; independent=g0/INDEP
    patches={ (x["original_file"],x["original_id"]):x for x in rows(independent/"既有夹具勘误.jsonl") }
    adjud=read(independent/"r2-首码裁定.json")
    rulings={x["id"]:x for x in adjud["adjudications"]}
    files=[]; cases=[]
    def original(p):
        if p.is_relative_to(r1): archive,rel="r1",p.relative_to(r1)
        elif p.is_relative_to(g0): archive,rel="g0",p.relative_to(g0)
        elif current and p.is_relative_to(binary_overlay): archive,rel="r3-binary",p.relative_to(binary_overlay)
        elif current and p.is_relative_to(r2_ref): archive,rel="r2",p.relative_to(r2_ref)
        elif current and p==normative: archive,rel="r3-normative",pathlib.Path("docs")/p.name
        else: raise ValueError("unidentified provenance origin")
        return {"path":str(rel),"archive":archive,"sha256":h(p.read_bytes())}
    def put(name,b,orig):
        path=out/name;write(path,b)
        files.append({"path":name,"sha256":h(b),"origins":[original(p) for p in orig]})
    def put_rows(name,rs,orig): put(name,b"".join(j(x)+b"\n" for x in rs),orig)
    def source_row(row,kind,origin):
        n=copy.deepcopy(row); oldp=row["project"]; source_map=row.get("sources")
        old_sources=source_map if source_map is not None else {oldp["entry"]:row["source"]}
        assert set(old_sources)=={m["path"] for m in oldp["modules"]}
        for m in oldp["modules"]: assert m["digest"]==h(old_sources[m["path"]].encode("utf-8"))
        srcs=copy.deepcopy(old_sources)
        applied=[]
        if row["id"] in AG_IDS:
            text=srcs[oldp["entry"]]
            text,nsub=re.subn(r"\brule first\b","rule first_rule",text)
            assert nsub==1
            srcs[oldp["entry"]]=text
            for rule in n["project"]["rules"]:
                if rule["id"]=="first": rule["id"]="first_rule"
            n["expect"]["order"]=["first_rule" if id=="first" else id for id in n["expect"]["order"]]
            applied.append("G1-L1-AG: reserved first replaced by first_rule in source, lock and order; r1 original retained.")
        p,_,newid=rebind(n["project"],srcs)
        oldid=h(j(oldp)); new_snap=snapshot(row["snapshot"],oldid,newid)
        n["project"]=p; n["snapshot"]=new_snap
        if source_map is not None:n["sources"]=srcs
        else:n["source"]=srcs[oldp["entry"]]
        patch=patches.get((kind,row["id"]))
        if patch:
            for key,val in patch["delta"].items():
                if key.startswith("expect."): n["expect"][key[7:]]=val
            applied.append("G0 erratum: "+patch["reason"])
        n["actual"]="not_run"
        prov={"archive":origin,"old_case_sha256":h(j(row)),"old_project":oldid,
              "new_project":newid,"old_snapshot":h(j(row["snapshot"])),"new_snapshot":h(j(new_snap)),
              "changes":applied}
        n["provenance"]=prov
        cases.append({"id":row["id"],"kind":kind,**prov,"new_case_sha256":h(j(n))})
        return n
    def fix_schema(d):
        if isinstance(d,dict):
            for k,val in d.items():
                if k=="const" and isinstance(val,str) and val in VERSIONS:d[k]=VERSIONS[val]
                else:fix_schema(val)
        elif isinstance(d,list):
            for x in d:fix_schema(x)
    for f in sorted(s.glob("*.schema.json")):
        schema=read(f);fix_schema(schema)
        assert schema["title"].startswith("ARL 0.6-r1 ")
        schema["title"]="ARL 0.6-"+revision+" "+schema["title"][len("ARL 0.6-r1 "):]
        put("schemas/"+f.name,(json.dumps(schema,ensure_ascii=False,indent=2)+"\n").encode(),[f])
    for file,kind,origin in [(v/"source.jsonl","source","r1/vectors/source.jsonl"),
      (v/"multimodule.jsonl","multimodule","r1/vectors/multimodule.jsonl"),
      (independent/"补充源码.jsonl","source","g0/"+INDEP+"/补充源码.jsonl"),
      (independent/"补充多模块.jsonl","multimodule","g0/"+INDEP+"/补充多模块.jsonl")]:
        name=kind+".jsonl" if file.parent==v else "supplemental-"+kind+".jsonl"
        put_rows(name,[source_row(x,kind,origin) for x in rows(file)],[file,independent/"既有夹具勘误.jsonl"])
    migration=[]
    for row in rows(v/"migration.jsonl"):
        n=copy.deepcopy(row)
        n["new"]=source_row(row["new"],"migration","r1/vectors/migration.jsonl")
        assert n["frame5"]==row["frame5"]
        n["classification"]="verdict-projection-only; full C3 requires separate reviewed mapping"
        n["legacy_frame_sha256"]=h(bytes.fromhex(row["frame5"]));n["actual"]="not_run"
        migration.append(n)
    put_rows("migration.jsonl",migration,[v/"migration.jsonl",independent/"既有夹具勘误.jsonl"])
    for fname in ("bench-1.json","bench-128.json"):
        b=read(v/fname); c=b["candidate"]; oldp=c["project"]
        p,oldid,newid=rebind(oldp,{oldp["entry"]:c["source"]})
        c["project"]=p;c["snapshot"]=snapshot(c["snapshot"],oldid,newid)
        b["classification"]="synthetic-verdict-benchmark-only; not a C3 transfer or actual performance result"
        b["actual"]="not_run"; put(fname,j(b),[v/fname,independent/"既有夹具勘误.jsonl"])
    for file,kind in [(v/"binary.jsonl","binary"),(independent/"合成字节码.jsonl","supplemental-binary")]:
        output=[]
        for row in rows(file):
            n=copy.deepcopy(row);raw=bytes.fromhex(row["hex"])
            if "sha256" in row: assert row["sha256"]==h(raw)
            rebuilt,receipt=migrate_binary(raw)
            n["hex"]=rebuilt.hex();n["sha256"]=h(rebuilt);n["actual"]="not_run"
            if row["id"] in rulings:
                a=rulings[row["id"]]
                assert a["r1_synthetic_arlb_sha256"]==h(raw)
                n["expect"]=a["approved_expected"]["code"]
                n["diagnostic_expect"]=a["approved_expected"]
                n["oracle_kind"]="approved-pre-execution-expectation"
                receipt["adjudication"]=a["explanation"]
            if current:
                prior_group,prior=old_binaries[row["id"]]
                previous=bytes.fromhex(prior["hex"])
                assert prior_group==kind and prior["sha256"]==h(previous)
                d3=[i for i,(b2,b3) in enumerate(zip(previous,rebuilt)) if b2!=b3]
                assert len(previous)==len(rebuilt) and len(d3)==1
                changed=d3[0]
                assert previous[changed]==ord("2") and rebuilt[changed]==ord("3")
                assert changed in receipt["changed_offsets"]
                receipt["r2_artifact_sha256"]=h(previous)
                receipt["r2_to_r3_changed_offsets"]=d3
                if n["expect"]!="accept":
                    o=overlay.pop(n["id"])
                    assert o["origin_group"]==kind and o["r2_artifact_sha256"]==h(previous)
                    diag=o["diagnostic_expect"]
                    assert set(diag)=={"phase","code","path","byte","function","pc"}
                    assert diag["phase"]=="verify" and o["actual"]=="not_run"
                    receipt["historical_expected_code"]=n["expect"]
                    n["expect"]=diag["code"]
                    n["diagnostic_expect"]=diag
                    for field in ("expected_rule_invocations","expected_authorize_invocations","expected_snapshot_requests","expected_vm_steps"):
                        assert type(o[field]) is int and o[field]==0
                        n[field]=o[field]
                    n["oracle_kind"]="r3-independent-complete-diagnostic"
                    receipt["diagnostic_oracle_sha256"]=h(j(o))
                else:
                    n["diagnostic_expect"]=None
            n["provenance"]=receipt
            output.append(n);cases.append({"id":n["id"],"kind":kind,**receipt})
        origins=[file,independent/"r2-首码裁定.json"]
        if current: origins.extend([binary_overlay/"diagnostics.jsonl",r2_ref/(kind+".jsonl"),normative])
        put_rows(kind+".jsonl",output,origins)
    if current:
        assert not overlay
        # This independently authored corpus is already in r3 and is never
        # rewritten. Its authored expected positions are not derived from code.
        extra=rows(binary_overlay/"added.jsonl")
        assert len(extra)==20 and len({x["id"] for x in extra})==20
        for x in extra:
            raw=bytes.fromhex(x["hex"]);assert h(raw)==x["sha256"]
            m,_=getmeta(raw)
            assert m["project"]["semantics"]=="arl/0.6-r3" and m["project"]["schema"]=="arl.project/2"
            assert x["actual"]=="not_run"
            diag=x["diagnostic_expect"]
            if x["expect"]=="accept":assert diag is None
            else:
                assert set(diag)=={"phase","code","path","byte","function","pc"}
                assert diag["phase"]=="verify" and diag["code"]==x["expect"]
            assert all(type(k) is int and k==0 for k in x["observable_at_verify_only"].values())
            cases.append({"id":x["id"],"kind":"added-binary","archive":"r3-binary",
                          "new_sha256":h(raw),"oracle_sha256":h(j(x))})
        put("added-binary.jsonl",(binary_overlay/"added.jsonl").read_bytes(),[binary_overlay/"added.jsonl",normative])
        put("binary-diagnostics.jsonl",(binary_overlay/"diagnostics.jsonl").read_bytes(),[binary_overlay/"diagnostics.jsonl",normative])
    minimal=(v/"minimal.arl").read_bytes(); oldp=read(v/"project.json")
    p,oldid,newid=rebind(oldp,{oldp["entry"]:minimal.decode("utf-8")})
    assert p["modules"][0]["digest"]==oldp["modules"][0]["digest"]
    old_snap=read(v/"snapshot.json"); snap=snapshot(old_snap,oldid,newid)
    oldraw=bytes.fromhex((v/"minimal.arlb.hex").read_text("ascii"))
    raw,receipt=migrate_binary(oldraw);assert getmeta(raw)[0]["project"]==p
    put("minimal.arl",minimal,[v/"minimal.arl"])
    put("project.json",j(p),[v/"project.json",v/"minimal.arl"])
    put("snapshot.json",j(snap),[v/"snapshot.json",v/"project.json"])
    put("minimal.arlb.hex",(raw.hex()+"\n").encode(),[v/"minimal.arlb.hex",v/"project.json"])
    assert len(raw)==1083 and len(j(snap))==300
    artifact=h(raw); snapshot_id=h(j(snap))
    report=read(v/"report.expected.json")
    ver(report,"schema","arl.report/1");ver(report,"semantics","arl/0.6-r1")
    report["identity"].update(project=newid,artifact=artifact,snapshot=snapshot_id)
    report["backend_version"]="oracle-"+revision;report["tool"]="spec-fixture-"+revision
    assert report["resources"]["work"]=="57" and report["resources"]["memory"]=="7511"
    put("report.expected.json",j(report),[v/"report.expected.json",v/"snapshot.json",v/"minimal.arlb.hex"])
    policy=(v/"policy.test.json").read_bytes();put("policy.test.json",policy,[v/"policy.test.json"])
    replay=read(v/"replay.json");ver(replay,"schema","arl.replay/1");ver(replay,"semantics","arl/0.6-r1")
    replay.update(project=newid,snapshot=snapshot_id,artifact=artifact,report=h(j(report)),policy=h(policy))
    put("replay.json",j(replay),[v/"replay.json",v/"report.expected.json",v/"policy.test.json"])
    manifest=read(v/"manifest.unsigned.json");ver(manifest,"schema","arl.manifest/1")
    manifest["project"]=p; manifest["artifact"]={"size":len(raw),"digest":artifact}
    put("manifest.unsigned.json",j(manifest),[v/"manifest.unsigned.json",v/"minimal.arlb.hex"])
    trust=read(v/"trust.empty.json");ver(trust,"schema","arl.trust/1")
    put("trust.empty.json",j(trust),[v/"trust.empty.json"])
    put("library.json",(r1/"library.json").read_bytes(),[r1/"library.json"])
    budget=read(v/"budget.json")
    put("budget.json",j(budget),[v/"budget.json",v/"minimal.arlb.hex",v/"snapshot.json"])
    contracts=read(v/"contracts.json")
    for x in contracts:
        patch=patches.get(("contracts",x["id"]))
        if not patch:continue
        delta=patch["delta"]
        if "changes" in delta:x["changes"]=delta["changes"]
        for k,val in delta.items():
            if k.startswith("changes."):x["changes"][k[8:]]=val
        x["test_context"]=delta.get("test_context")
        x["g0_erratum"]=patch["reason"]
    put("contracts.json",j(contracts),[v/"contracts.json",independent/"既有夹具勘误.jsonl"])
    a=copy.deepcopy(adjud["conflict_budget_anchor"])
    rb,rc=migrate_binary(bytes.fromhex(a["arlb_hex"]))
    a["arlb_hex"]=rb.hex();a["arlb_sha256"]=h(rb);a["provenance"]=rc
    a["kind"]=revision+" synthetic independent bytecode; unchanged byte lengths; no runtime result"
    conflict_row=next(x for x in rows(out/"source.jsonl") if x["id"]=="S4-TT")
    assert getmeta(rb)[0]["project"]==conflict_row["project"]
    a["snapshot"]=conflict_row["snapshot"];assert len(j(a["snapshot"]))==172
    a["snapshot_sha256"]=h(j(a["snapshot"]))
    anchor_origins=[independent/"r2-首码裁定.json",v/"source.jsonl"]
    if current:
        archived=next(x for x in rows(v/"source.jsonl") if x["id"]=="S4-TT")
        prior=next(x for x in rows(r2_ref/"source.jsonl") if x["id"]=="S4-TT")
        assert a.pop("source_row_jcs_sha256")==h(j(archived))
        a["archived_source_row"]={"archive":"r1","path":"vectors/source.jsonl","id":"S4-TT","sha256":h(j(archived))}
        a["prior_effective_source_row"]={"archive":"r2","path":"source.jsonl","id":"S4-TT","sha256":h(j(prior))}
        a["effective_source_row"]={"archive":"r3","path":"source.jsonl","id":"S4-TT","sha256":h(j(conflict_row))}
        a["supersedes"]="historical EX02 blocked_fixture and ambiguous row digest; current anchor is present; execution remains not_run"
        assert h(j(conflict_row["snapshot"]))==a["snapshot_sha256"]
        assert len(rb)==1199 and a["work_before_merge"]==55 and a["memory_before_merge"]==6907
        anchor_origins.extend([r2_ref/"source.jsonl",normative])
    put("conflict-budget-anchor.json",j(a),anchor_origins)
    if current:
        recipes=rows(independent/"宿主补充用例.jsonl")
        for x in recipes:
            if x["id"]=="EX02-conflict-merge":
                x.update(base="conflict-budget-anchor.json",actual="not_run",
                         action="Run each independent receipt A02-merge-55/57/58/59 with exact frozen ARLB and snapshot.",
                         expect="W55,57: I_WORK at spent55; W58,59: E_CONFLICT at spent58; M6907; no summary; exact receipts in anchor")
            elif x["id"]=="EX03-order":
                x["expect"]="input M_LOCK: noncanonical project rules order; no silently sorting or evaluation"
            x["semantics"]="arl/0.6-r3"
        put_rows("host-recipes.jsonl",recipes,[independent/"宿主补充用例.jsonl",independent/"r2-首码裁定.json",normative])
        matrix=rows(binary_overlay/"matrix.jsonl")
        assert len(matrix)==29 and len({x["opcode"] for x in matrix})==29
        validids={x["id"] for x in cases if x["kind"] in ("binary","supplemental-binary","added-binary")}
        for x in matrix:
            assert set(x["diagnostic_bindings"])<=validids
            assert x["semantic_identity"]=="arl/0.6-r3"
            assert x["physical_run"]=="not_run"
        put("coverage-reference.jsonl",(binary_overlay/"matrix.jsonl").read_bytes(),[binary_overlay/"matrix.jsonl",normative])
    else:
        put("host-recipes.jsonl",(independent/"宿主补充用例.jsonl").read_bytes(),[independent/"宿主补充用例.jsonl"])
        put("coverage-reference.jsonl",(independent/"逐码覆盖矩阵.jsonl").read_bytes(),[independent/"逐码覆盖矩阵.jsonl"])
    names=[c["id"] for c in cases if c["kind"] not in ("migration",)]
    assert len(names)==len(set(names))
    provenance={"schema":"fixture-derivation/1","semantics":"arl/0.6-"+revision,"status":"materialized; conformance not_run",
        "identity_changes":{"schema":VERSIONS,"source_header":"unchanged arl 0.6;","isa":1,"cost":1,"library":"arl.lib/1"},
        "cases":cases,"files":files,"minimal":receipt,
        "minimal_budget":{"artifact_bytes":1083,"snapshot_bytes":300,"work":57,"logical_memory":7511},
        "pending":{"formal_publishing":"G3 disabled: signer/root placeholders only; no signature or keys",
            "bytecode_runtime":"G2 independent verify and VM not run",
            "migration":"5 old frame inputs retained; verdict-only, full C3 remains separate",
            "benchmarks":"not actual performance",
            "host_recipes":"synthetic fixtures; not actual adapter/host safety"},
        "g0_adjudication":h((independent/"r2-首码裁定.json").read_bytes())}
    if current:
        provenance["effective_normative"]=original(normative)
        provenance["r3_binary_oracles"]={x.name:h(x.read_bytes()) for x in overlay_files}
        provenance["r3_counts"]={"source_cases":213,"historical_binary":162,"added_binary":20,
                               "binary_accept":62,"binary_reject_complete_position":120}
        assert len(cases)==395
    write(out/"provenance.json",(json.dumps(provenance,ensure_ascii=False,indent=2)+"\n").encode())
    result={f.relative_to(out).as_posix():h(f.read_bytes()) for f in sorted(out.rglob("*")) if f.is_file()}
    write(out/"SHA256SUMS.txt","".join(f"{dig[7:]}  {name}\n" for name,dig in sorted(result.items())).encode())
    return len(cases),len(files),len(result)

def materialize(r1,g0,out,revision="r3",binary_overlay=None,r2_ref=None,normative=None):
    """Publish absent destination only; isolated temporary stage auto-cleans on failure."""
    r1=pathlib.Path(r1).resolve();g0=pathlib.Path(g0).resolve();out=pathlib.Path(out).resolve()
    if revision not in {"r2","r3"}:raise ValueError("unknown output revision")
    if out.exists():raise FileExistsError(out)
    root=g0.parent
    binary_overlay=pathlib.Path(binary_overlay or root/"r3-binary").resolve()
    r2_ref=pathlib.Path(r2_ref or root/"r2").resolve()
    normative=pathlib.Path(normative or root.parent/"docs"/"G0-r3-有效规范.md").resolve()
    if revision=="r2":
        return _materialize(r1,g0,out,revision,binary_overlay,r2_ref,normative)
    # No in-place writes. Temp files only under the caller-selected destination
    # parent. Failed construction removes only this exclusively created stage.
    out.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".r3-stage-",dir=out.parent) as stage:
        src=pathlib.Path(stage)/"bundle"
        result=_materialize(r1,g0,src,revision,binary_overlay,r2_ref,normative)
        if out.exists():raise FileExistsError(out)
        src.rename(out)
    return result

if __name__=="__main__":
    ap=argparse.ArgumentParser()
    ap.add_argument("r1",type=pathlib.Path);ap.add_argument("g0",type=pathlib.Path);ap.add_argument("destination",type=pathlib.Path)
    ap.add_argument("--revision",choices=("r2","r3"),default="r3")
    ap.add_argument("--binary-overlay",type=pathlib.Path)
    ap.add_argument("--r2-reference",type=pathlib.Path)
    ap.add_argument("--normative",type=pathlib.Path)
    a=ap.parse_args()
    print(materialize(a.r1,a.g0,a.destination,a.revision,a.binary_overlay,a.r2_reference,a.normative))
