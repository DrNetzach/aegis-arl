"""Emit five evaluated, synthetic migration receipts to stdout. No on-disk writes."""
import copy
import hashlib
import json
from pathlib import Path
import sys

G1=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(G1))
from arl6.compat import legacy_wire, legacy_fixture_wire, migration_audit, split_frame
from arl6._legacy_bridge import FIXTURE_PINS
from arl6.data import canonical, digest
from arl6.pipeline import evaluate, fixture_sources

OLD=G1.parent/"Project-Aegis-V0.5-research"
SOURCE = '''arl 0.6;

rule check {
    applies env.ready == true;
    when pass: env.flag == true result normal reason "flag meets the synthetic baseline";
    otherwise result abnormal reason "flag differs from the synthetic baseline; review";
    uncertain result unknown reason "not enough observed synthetic evidence";
    evidence [env.flag,env.ready];
}'''
TRUTHS={"MIG-TT":("T","T","normal"),"MIG-TF":("T","F","abnormal"),
        "MIG-TU":("T","U","unknown"),"MIG-FT":("F",None,None),
        "MIG-UF":("U",None,"unknown")}

def migration_test_policy():
    # Reviewed fixed synthetic lab/1 fixture, not auto-generated grants.
    return {"decision_ms":"1010","mode":"test",
            "grants":[["env.read","flag","bool","fixture.alpha","fixture.check","1"],
                      ["env.read","ready","bool","fixture.alpha","fixture.check","1"]],
            "limits":{"memory":"1048576","wall_ms":"30000","work":"1000000"}}

def must(v, msg):
    if not v:
        raise ValueError(msg)

def manifest():
    inventory={}
    for p in OLD.rglob("*"):
        if p.is_file():
            inventory[p.relative_to(OLD).as_posix()]=[p.stat().st_mtime_ns,digest(p.read_bytes())]
    return inventory

def review(candidate, audit, label, guard, body):
    project,snapshot=candidate["project"],candidate["snapshot"]
    policy=migration_test_policy()
    got=evaluate(project,fixture_sources(candidate),snapshot,policy=policy)
    must(got["status"]=="completed" and got["diagnostic"] is None,"new frontend rejected fixture")
    oldrow,=audit["rules"]
    row,=got["rules"]
    for name in ("applicability","status","verdict"):
        must(oldrow[name]==row[name],name)
    must(row["guard"]==guard and row["id"]==oldrow["old_id"],"guard or rule id")
    must(row["tests"]==([] if body is None else [{"label":label,"truth":body}]),"old/new expect truth")
    must(got["overall"]==audit["overall"] and got["reason"]==audit["reason"],"aggregate")
    own={i["key"]:sorted(j["ref"] for j in i["rows"]) for i in got["evidence"]}
    refs=oldrow["old_keys_to_candidate_refs"]
    must(set(row["refs"])==set(refs) and own=={k:sorted(v.values()) for k,v in refs.items()},"evidence mapping")
    return {"project_digest":digest(canonical(project)), "snapshot_digest":digest(canonical(snapshot)),
            "policy_digest":digest(canonical(policy)),
            "source_digest":digest(candidate["source"].encode()),"verdict":row["verdict"],
            "status":row["status"],"guard":row["guard"],"tests":row["tests"],"rule_reason":row["reason"],
            "overall":got["overall"],"reason":got["reason"],"scope":got["scope"],"evidence_refs":own}

def build():
    before=manifest()
    old_digest=digest(canonical(sorted([k,v[1]] for k,v in before.items())))
    # Last G1 recorded the entire original V0.5 tree, independent of the
    # current run; compare with that receipt in addition to before/after.
    prior="sha256:3b073c3d412529590a96c0f90bb441e000cc3a9e1ea1c6c8499056619c2818ec"
    must(old_digest==prior,"historical V0.5 tree diverged from the previous G1 receipt")
    fixed=[json.loads(s) for s in (G1/"fixtures/r3/migration.jsonl").read_bytes().splitlines() if s]
    must([r["id"] for r in fixed]==list(TRUTHS),"unexpected migration corpus")
    entries=[]
    for r in fixed:
        frame=bytes.fromhex(r["frame5"])
        a=migration_audit(frame,mode="--text5",backend="rust")
        native=legacy_wire(frame,mode="--text5",backend="rust")
        oracle=legacy_fixture_wire(frame,mode="--text5")
        must(native==oracle,"synthetic oracle disagrees with native wire")
        must(digest(native)==a["reply_digest"] and a["error_code"] is None,"native/reference disagreement")
        orig=r["new"]; oreg,op,ob=split_frame(frame)
        schema=json.loads(oreg)
        must(schema=={"fields":{k:{"sources":["fixture.alpha"],"type":"bool"} for k in ("flag","ready")},
                     "id":"lab/1","schema":"arl.registry/1"},"fixture outside reviewed two-bool domain")
        must(a["rules"][0]["old_because"]=="check","historic explanation changed")
        guard,body,verdict=TRUTHS[r["id"]]
        baseline=review(orig,a,"yes",guard,body)
        must(baseline["verdict"]==verdict,"fixture table mismatch")
        # Separate manually specified example, not a rewriting service and not a
        # relabel of the frozen G0/G1 'yes' fixture. Each modified artifact
        # receives a new hash and the snapshot binds to its new project.
        new=copy.deepcopy(orig)
        new["source"]=SOURCE
        new["project"]["modules"][0]["digest"]=digest(SOURCE.encode())
        new["snapshot"]["project"]=digest(canonical(new["project"]))
        oldrows=json.loads(ob)["rows"]
        newrows=new["snapshot"]["rows"]
        identity=lambda row:tuple(row[k] for k in ("key","source","state","value"))
        must({("E0"+q["ref"][1:],identity(q)) for q in oldrows}==
             {(q["ref"],identity(q)) for q in newrows},"state/source/value lost")
        witness=review(new,a,"pass",guard,body)
        must(witness["project_digest"]!=baseline["project_digest"],"two project IDs were not separated")
        entries.append({"id":r["id"],"historical":a,"old_rust_wire_digest":digest(native),"fixture_python_wire_digest":digest(oracle),
                        "existing_verdict_only":baseline,"separate_c3_synthetic_witness":witness})
    after=manifest()
    must(before==after,"historic tree changed during audit")
    return {"schema":"g1.compat.synth-review/2","old_tree_unchanged":True,
        "historical_file_count":len(before),
        "old_tree_digest":old_digest,"previous_g1_old_tree_digest":prior,
        "fixture_oracle_pins":len(FIXTURE_PINS),
        "legacy_runtime":"supervised-rust-only", "python_oracle_scope":"allowlisted synthetic functional comparison, not resource equivalent",
        "new_semantics":"arl/0.6-r3","source":"hand authored for lab/1; no automated source conversion",
        "field_map":{"flag":"flag","ready":"ready"},"rule_map":{"check":"check"},
        "grant_scope":"test fixtures only; fixture.alpha, fixture.check; no real evidence or production authorization",
        "time_basis":"synthetic only: start_ms=999, end_ms=1000, as_of_ms=1010; not inferred from old evidence",
        "unresolved_for_real_migration":["actual observation times","coverage basis","freshness review","source authorization","reviewed reason text","independent release"],
        "entries":entries}

if __name__=="__main__":
    print(json.dumps(build(),sort_keys=True,ensure_ascii=True,indent=2))

