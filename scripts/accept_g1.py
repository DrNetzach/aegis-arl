"""Phase-scoped, read-only acceptance. Independent original oracles; never executes fixture code."""
import argparse
from collections import Counter
import json
import re
from pathlib import Path
import sys
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
from arl6 import pipeline
from arl6.errors import ArlError

# Fixed IDs from archived 6.3 review. Changing both fixture files cannot remove tests.
REQUIRED_IDS={
    "source.jsonl": frozenset("""L3-0 L3-1 L3-2 L3-3 L3-4 L3-5 L3-6 L3-7 L3-8 L3-9 L3-10 L3-11 L3-12 L3-13 L3-14 L3-15 L3-16 L3-17 L3-18 L3-19 L3-20 L3-21 L3-22 L1-0 L1-1 L1-2 L1-camel L1-mixed L3-rec L3-indirect S1-i32-min S1-i32-max S1-i32-high S1-i32-low S1-i32-add S1-i64-min S1-i64-max S1-i64-high S1-i64-low S1-i64-add S1-u32-min S1-u32-max S1-u32-high S1-u32-low S1-u32-add S1-u64-min S1-u64-max S1-u64-high S1-u64-low S1-u64-add S1-c0 S1-c1 S1-c2 S1-c3 S1-c4 S1-c5 S1-c6 S1-c7 S1-c8 S1-c9 S1-c10 S1-c11 S1-c12 S1-c13 S1-c14 S1-c15 S1-c16 S1-round0 S1-round1 S1-round2 S1-round3 S1-round4 S1-round5 S1-round6 S1-round7 S1-round8 S2-0 S2-1 S2-2 S2-3 S2-4 S2-5 S2-6 S2-7 S2-8 S2-9 S2-10 S3-TandT S3-TandF S3-TandU S3-FandT S3-FandF S3-FandU S3-UandT S3-UandF S3-UandU S3-TorT S3-TorF S3-TorU S3-ForT S3-ForF S3-ForU S3-UorT S3-UorF S3-UorU S3-notT S3-notF S3-notU S3-sc0 S3-sc1 S3-sc2 S3-sc3 S4-TT S4-TF S4-TU S4-FT S4-FF S4-FU S4-UT S4-UF S4-UU S4-conflict S4-guard S4-undetermined S4-error S5-map S5-set S5-lis S5-100full S5-120full S5-120sample S5-0full M4-0 M4-1 M4-2 M4-3 M4-4 M4-5 M4-6 M4-7 M4-8 M4-9 M4-hidden M4-short M4-partial M4-cap M4-missing0 M4-missing1 M4-missing2 S4-order1 S4-order2 M3-refs S5-unknown S5-limit0 S5-bound S5-mid S3-typed S3-strict S3-div M4-conflict S2-cap S2-stack S1-mode L3-mut L2-prec""".split()),
    "multimodule.jsonl": frozenset("""AG-0 AG-1 AG-2 AG-3 AG-prefix AG-skip MOD-0 MOD-1 MOD-2 MOD-3""".split()),
    "migration.jsonl": frozenset("""MIG-TT MIG-TF MIG-TU MIG-FT MIG-UF""".split()),
    "supplemental-source.jsonl": frozenset("""G0-S2-LIST-U G0-S2-LIST-KNOWN-ENUM G0-S2-DUP-U G0-S2-DUP-VS-FAULT G0-S3-AT-ABI-LIMIT G0-S3-AT-ABI-NEG G0-S3-AT-ABI-LAST G0-S3-AT-EMPTY G0-S3-GET-EMPTY G0-S3-CONTAINS-EMPTY G0-S1-EXACT-FIRST G0-S1-RANGE-AFTER-ROUND G0-S1-SINGLE-ROUND G0-S5-SAMPLE-ALL G0-S5-SAMPLE-SKIP G0-S5-PARTIAL-GUARD G0-L1-NAME-48 G0-L1-NAME-LIMIT G0-L3-STATIC-FIRST G0-L3-FIXED-SCALE G0-L3-FIXED-LITERAL G0-L2-PREC-MUL G0-L2-PREC-LOGIC G0-L2-PREC-NOT G0-CTX-WHEN G0-CTX-APPLIES G0-CTX-SC-DEAD G0-CTX-LET G0-CTX-RETURN G0-CTX-ARG""".split()),
    "supplemental-multimodule.jsonl": frozenset("""G0-MOD-DIAMOND G0-MOD-DIAMOND-PRIVATE G0-MOD-DIAMOND-CYCLE""".split()),
}
REQUIRED_CONTRACT_IDS=frozenset("M3-deny M3-scope M1-lock M1-loop M4-time M4-row M4-project M4-extra R2-forge R2-skip R2-incomplete R2-read R2-test R2-private R3-tamper P1-missing P1-wrong P4-expired P4-down".split())
REQUIRED_RECIPES=frozenset("EX01-extra-grant EX01-separate-verify EX02-conflict-merge EX03-order EX04-source-default EX04-embedded-missing EX05-u64-upper".split())
# 6.3 used explicit grants for each accepted frontend; independently form the same
# synthetic policy from declared fields. This helper lives only in the acceptance harness.
def synthetic_policy(project):
    return {"mode":"test","database":project["database"],"decision_ms":"1010",
            "limits":dict(project["budget"]),
            "grants":[["env.read",f["key"],f["type"],s,f["scope"],project["adapter"]]
                      for f in project["fields"] for s in f["sources"]]}

def require(ok,msg):
    if not ok: raise ValueError(msg)

def strict_equal(a,b):
    if type(a) is not type(b): return False
    if type(a) is dict: return set(a)==set(b) and all(strict_equal(a[k],b[k]) for k in a)
    if type(a) is list: return len(a)==len(b) and all(strict_equal(x,y) for x,y in zip(a,b))
    if a is None or type(a) in (bool,str,int): return a==b
    return False

def exact(obj,names,label):
    require(type(obj) is dict and set(obj)==set(names.split()),label+" shape")
def uint(x,bound=2147483647):
    return type(x) is int and 0<=x<=bound
def string_list(x):
    return type(x) is list and all(type(v) is str for v in x) and x==sorted(set(x))
def invariant(key,row,sources,report,prior):
    # Structural checks include fields that did not appear in the sparse original expectation.
    # The archived 6.3 observation is a secondary regression anchor, not a proof of every position.
    names="status overall scope reason diagnostic rules evidence as_of_ms"
    exact(report,names,"projection")
    status=report["status"];overall=report["overall"];d=report["diagnostic"]
    rules=report["rules"];ev=report["evidence"];asof=report["as_of_ms"]
    require(status in ("completed","error","incomplete") and type(status) is str, "status")
    require(type(overall) is str and overall in ("normal","abnormal","unknown"),"overall")
    require(type(rules) is list and type(ev) is list,"output lists")
    require((status=="completed")==(d is None),"diagnostic/completion")
    if d is not None:
        exact(d,"phase code path byte function pc","diagnostic")
        require(prior.get("diagnostic") is not None and strict_equal(d["phase"],prior["diagnostic"]["phase"]) and strict_equal(d["code"],prior["diagnostic"]["code"]),"independent diagnostic phase/code")
        phase=d["phase"];code=d["code"];path=d["path"];byte=d["byte"]
        require(phase in ("input","lex","parse","link","static","authorize","snapshot","execute","verify","trust","package","report"),"phase")
        require(type(code) is str and code and (status=="incomplete")==code.startswith("I_"),"code/status")
        require(type(path) is str and re.fullmatch(r"(project|source|snapshot|rules|report|package|arlb)(/[A-Za-z0-9_]+)*",path),"diagnostic path")
        require(d["pc"] is None and d["function"] is None,"G1 no instruction positions")
        if byte is not None:
            require(uint(byte),"diagnostic byte type")
            if path.startswith("source/"):
                idx=int(path.split("/")[1]);mods=sorted(sources)
                require(idx<len(mods) and byte<=len(sources[mods[idx]]),"source byte bounds")
            else: require(phase in ("input","snapshot","authorize"),"non-source byte")
        require(report["scope"]=="none" and report["reason"]==code and overall=="unknown","failure aggregate")
        if phase!="execute" and code!="I_PARTIAL":
            require(not rules and not ev and asof is None,"pre-execution failure must suppress evidence")
        if code=="I_PARTIAL":
            require(not rules and any(e.get("reason")=="partial" for e in ev),"partial must not execute rules")
    else:
        require(report["scope"] in ("full","sample"),"complete scope")
    if d is None or d["phase"]=="execute" or d["code"]=="I_PARTIAL":
        require(strict_equal(asof,row["snapshot"]["as_of_ms"]),"as-of")
        keys=[f["key"] for f in row["project"]["fields"]]
        require([e.get("key") for e in ev]==keys,"evidence key order/coverage")
        for e in ev:
            exact(e,"key reason rows","evidence")
            require(e["reason"] in ("known","conflict","stale","unavailable","missing","partial"),"field reason")
            expected_rows=[{k:v for k,v in entry.items() if k not in ("value","key")} for entry in row["snapshot"]["rows"] if entry["key"]==e["key"]]
            require(strict_equal(e["rows"],expected_rows),"evidence rows/order/disclosure/types")
        require([r["id"] for r in rules]==[r["id"] for r in row["project"]["rules"]][:len(rules)],"entered rule prefix")
        if d is None:
            require(len(rules)==len(row["project"]["rules"]),"complete rule count")
        for i,r in enumerate(rules):
            exact(r,"id version applicability guard tests coverage refs reads status verdict reason","rule")
            require(r["version"]==row["project"]["rules"][i]["version"],"rule version")
            # In this frozen corpus every declared field is a static ref for every rule.
            require(strict_equal(r["refs"],keys) and string_list(r["refs"]) and string_list(r["reads"]) and set(r["reads"])<=set(keys),"references")
            require(r["guard"] in ("T","F","U",None),"guard")
            require(type(r["tests"]) is list and type(r["coverage"]) is list,"tests/coverage")
            require(r["applicability"] in ("applicable","not_applicable","undetermined",None),"applicability")
            require(r["status"] in ("completed","skipped","error","incomplete"),"rule state")
            if r["status"] in ("error","incomplete"):
                require(d is not None and i==len(rules)-1 and r["status"]==status and r["reason"]==d["code"] and r["verdict"]=="unknown","terminal prefix")
            if r["status"]=="skipped":
                require(r["guard"]=="F" and r["applicability"]=="not_applicable" and r["verdict"] is None and r["reason"]=="not_applicable","skip contract")
            if r["status"]=="completed":
                require(r["guard"] in ("T","U") and r["verdict"] in ("normal","abnormal","unknown") and type(r["reason"]) is str,"rule completion")
            if r["guard"]!="T":
                require(not r["tests"] and not r["coverage"],"guard cannot evaluate branches")
            labels=[]
            for b in r["tests"]:
                exact(b,"label truth","branch")
                require(type(b["label"]) is str and b["truth"] in ("T","F","U"),"branch value")
                labels.append(b["label"])
            require(labels==sorted(set(labels)),"branch label order")
            for c in r["coverage"]:
                exact(c,"function pc source_byte limit mode total selected done","coverage")
                require(uint(c["function"]) and c["pc"] is None and uint(c["source_byte"]) and c["source_byte"]<=max(map(len,sources.values())),"coverage position")
                require(c["mode"] in ("full","sample") and uint(c["limit"],4096) and c["limit"]>0,"coverage mode/limit")
                require((c["total"] is None or uint(c["total"],4096)) and uint(c["selected"],4096) and uint(c["done"],4096),"coverage integer types")
                selected=0 if c["total"] is None else min(c["total"],c["limit"]) if c["mode"]=="sample" else c["total"]
                require(c["selected"]==selected and c["done"]<=selected,"coverage bounds")
                if r["status"]=="completed":require(c["done"]==selected,"complete coverage")
        if d is None:
            require(all(r["status"] in ("skipped","completed") for r in rules),"completed states")
            active=[r["verdict"] for r in rules if r["status"]!="skipped"]
            aggregate="abnormal" if "abnormal" in active else "normal" if active and all(v=="normal" for v in active) else "unknown"
            require(overall==aggregate,"recomputed aggregate")
            require(report["reason"]==(None if active else "no_applicable_rules"),"aggregate reason")
            require(report["scope"]==("sample" if any(c["mode"]=="sample" for r in rules for c in r["coverage"]) else "full"),"recomputed scope")
    # Stronger independent branch table: do not infer it from the tested implementation.
    if key in ("S4-order1","S4-order2"):
        require(strict_equal(rules[0]["tests"],[{"label":"alt","truth":"T"},{"label":"yes","truth":"F"}]),"S4 independent order truth")
    if len(key)==5 and key.startswith("S4-") and set(key[-2:])<={"T","F","U"}:
        require(strict_equal(rules[0]["tests"],[{"label":"alt","truth":key[-1]},{"label":"yes","truth":key[-2]}]),"S4 independent K3 table")
    if key.startswith("MIG-"):
        require(rules[0]["guard"]==key[-2] and strict_equal(rules[0]["tests"],([{"label":"yes","truth":key[-1]}] if key[-2]=="T" else [])),"migration truth")
    # Freeze all non-diagnostic fields from the preserved independent review. This is
    # a regression comparison, NOT an independently re-derived source-position oracle.
    for n in names.split():
        if n!="diagnostic": require(strict_equal(report[n],prior[n]),"6.3 observed baseline field: "+n)

def pairs(path):
    with path.open(encoding="utf-8-sig") as stream:
        items={}
        for line in stream:
            row=json.loads(line)
            if row["id"] in items: raise ValueError("duplicate fixture ID in "+path.name)
            items[row["id"]]=row
        return items

def projection(report, keys):
    # Observations are read from the result, never substituted from the expected record.
    res={}
    diag=report.get("diagnostic") or {}
    rules=report["rules"];r=rules[0] if rules else {}
    cov=(r.get("coverage") or [{}])[0]; e=(report["evidence"] or [{}])[0]
    for k in keys:
        if k in ("status","overall","scope","reason"): res[k]=report[k]
        elif k in ("code","phase"): res[k]=diag.get(k)
        elif k in ("order","verdicts"): res[k]=[row["id" if k=="order" else "verdict"] for row in rules]
        elif k=="field_reason": res[k]=e["reason"]
        elif k in ("total","selected","done"): res[k]=cov[k]
        elif k in ("reads","refs","applicability","verdict"): res[k]=r[k]
        else: raise ValueError("unimplemented oracle key: "+k)
    return res

def contract_checks(old,rr,locate):
    import copy
    from arl6 import data
    # G1 directly supports 2 policy, 2 project and 4 snapshot contracts; no fake trust/binary evaluator.
    templates={k:json.loads((rr/(k+".json")).read_bytes()) for k in ("policy.test","project","snapshot")}
    src={templates["project"]["entry"]:(rr/"minimal.arl").read_bytes()}
    rows=json.loads(locate(old,"contracts.json").read_bytes())
    keys=[r["id"] for r in rows];require(len(keys)==len(REQUIRED_CONTRACT_IDS) and set(keys)==REQUIRED_CONTRACT_IDS,"contract catalog drift")
    recipes_file=pairs(rr/"host-recipes.jsonl");require(set(recipes_file)==REQUIRED_RECIPES,"host-recipe catalog drift")
    done=[]; withheld=[]; fails=[]
    for case in rows:
        k,part=case["id"],case["part"]
        if part not in templates: withheld.append(k);continue
        mutated=copy.deepcopy(templates[part])
        for ptr,value in case["changes"].items():
            parts=ptr[1:].split("/");v=mutated
            for s in parts[:-1]: v=v[int(s) if isinstance(v,list) else s]
            v[int(parts[-1]) if isinstance(v,list) else parts[-1]]=value
        try:
            if part=="project": data.validate_project(mutated,src)
            elif part=="snapshot": data.validate_snapshot(templates["project"],mutated)
            elif part=="policy.test": data.authorize_test(templates["project"],mutated)
            got=None
        except ArlError as exc: got=exc.code
        if not strict_equal(got,case["expect"]): fails.append({"group":"G1-contract","case":k,"expected":case["expect"],"got":got})
        else: done.append(k)
    # G0 recipes are prose, not executable commands. Implement each scoped assertion explicitly.
    recipes=[];deferred={}
    def recipe(key,predicate):
        try:
            if predicate(): recipes.append(key)
            else: fails.append({"group":"G0-recipe","case":key,"error":"unexpected result"})
        except Exception as exc: fails.append({"group":"G0-recipe","case":key,"error":type(exc).__name__})
    def surplus():
        policy=copy.deepcopy(templates["policy.test"])
        policy["grants"].append(["env.read","spare","bool","fixture.alpha","fixture.check","1"])
        decision=data.authorize_test(templates["project"],policy)
        return set(map(tuple,decision["requests"]))=={("env.read","flag","bool","fixture.alpha","fixture.check","1")}
    def rule_order():
        row=copy.deepcopy(pairs(rr/"multimodule.jsonl")["AG-0"])
        row["project"]["rules"].reverse()
        row["snapshot"]["project"]=data.digest(data.canonical(row["project"]))
        r=pipeline.evaluate_safe(row["project"],pipeline.fixture_sources(row),row["snapshot"],policy=synthetic_policy(row["project"]))
        return r["diagnostic"]["phase"]=="input" and r["diagnostic"]["code"]=="M_LOCK" and not r["rules"]
    def source_default():
        row=copy.deepcopy(pairs(rr/"source.jsonl")["M4-1"])
        original=data.canonical(row["project"])
        del row["project"]["style"];src=pipeline.fixture_sources(row)
        normalized=data.validate_project(row["project"],src)
        r=pipeline.evaluate_safe(row["project"],src,row["snapshot"],policy=synthetic_policy(row["project"]))
        return data.canonical(normalized)==original and (r["status"],r["overall"])==("completed","normal")
    recipe("EX01-extra-grant",surplus)
    recipe("EX03-order",rule_order)
    recipe("EX04-source-default",source_default)
    deferred.update({"EX01-separate-verify":"authorization checked above; independent B4 not run",
                     "EX02-conflict-merge":"no G2 meter/VM",
                     "EX04-embedded-missing":"G1 schema may reject a missing style; G2 META decoder not run",
                     "EX05-u64-upper":"G2 abstract meter not implemented"})
    return {"passed":done,"not_run":withheld,"G0_recipe_passed":recipes,"G0_recipe_deferred":deferred},fails

def build_report(base):
    rr=base/"r3"; old=base/"r1"; g=base/"g0"
    # Resolve exact filenames beneath the requested read-only fixture root.
    def locate(d,n):
        if (d/n).is_file(): return d/n
        matches=list(d.rglob(n))
        if len(matches)!=1: raise ValueError("missing or ambiguous fixture: "+n)
        return matches[0]
    corrections={}
    for line in locate(g,"既有夹具勘误.jsonl").read_text(encoding="utf-8-sig").splitlines():
        row=json.loads(line)
        patches={k[7:]:v for k,v in row['delta'].items() if k.startswith('expect.')}
        if patches: corrections[row['original_id']]=patches
    groups=[("main-source",old,"source.jsonl","source.jsonl",165),
            ("multi",old,"multimodule.jsonl","multimodule.jsonl",10),
            ("G0-source",g,"补充源码.jsonl","supplemental-source.jsonl",30),
            ("G0-multi",g,"补充多模块.jsonl","supplemental-multimodule.jsonl",3),
            ("G1-migration-new-side",old,"migration.jsonl","migration.jsonl",5)]
    review=pairs(HERE/"review-original"/"cases.jsonl")
    summary={}; failures=[]; phases=Counter(); observed={}
    for label,od,on,rn,count in groups:
        prev=pairs(locate(od,on)); current=pairs(locate(rr,rn));fixed=REQUIRED_IDS[rn];sets=(set(prev)^fixed) | (set(current)^fixed)
        totals=Counter()
        if sets or len(prev)!=count or len(current)!=count:
            failures.append({"group":label,"case":"catalog","error":"ID discrepancy",
                             "expected_count":count,"r1_count":len(prev),"r2_count":len(current),
                             "unmatched":sorted(sets)})
        for key in sorted(prev.keys() & current.keys() & fixed):
            original=prev[key];row=current[key]
            if label=="G1-migration-new-side": original=original["new"];row=row["new"]
            expect=dict(original["expect"]);expect.update(corrections.get(key,{}))
            try:
                if (row["project"]["schema"],row["project"]["semantics"],row["snapshot"]["schema"])!=(
                    "arl.project/2","arl/0.6-r3","arl.snapshot/2"): raise ValueError("r3 input not bound")
                if key in {"AG-0","AG-1","AG-2","AG-3","AG-prefix","AG-skip"}:
                    # Disclosed G1-10 correction: "first" is reserved. Keep the oracle independent.
                    expect["order"]=["first_rule" if n=="first" else n for n in expect["order"]]
                src=pipeline.fixture_sources(row)
                # Verify the source bytes are the same as the correspondingly identified original.
                origsrc=pipeline.fixture_sources(original)
                if key in {"AG-0","AG-1","AG-2","AG-3","AG-prefix","AG-skip"}:
                    origsrc={n:s.replace(b"rule first {",b"rule first_rule {") for n,s in origsrc.items()}
                if src!=origsrc: raise ValueError("undeclared source delta")
                report=pipeline.evaluate_safe(row["project"],src,row["snapshot"],policy=synthetic_policy(row["project"]))
                observed[key]=report
                invariant(key,row,src,report,review[key]["actual"])
                actual=projection(report,expect)
                phases[(report["diagnostic"] or {}).get("phase","completed")]+=1
                if not strict_equal(actual,expect):
                    failures.append({"group":label,"case":key,"diff":{k:{"expected":v,"got":actual[k]}
                                     for k,v in expect.items() if not strict_equal(actual[k],v)}})
                    totals["failed"]+=1
                else: totals["passed"]+=1
            except Exception as ex:
                totals["failed"]+=1
                failures.append({"group":label,"case":key,"error":type(ex).__name__,
                                 "location":getattr(ex.__traceback__,"tb_lineno",None),"note":str(ex)[:160]})
        summary[label]=dict(totals)
    if ("S4-order1" in observed and "S4-order2" in observed and not strict_equal(observed["S4-order1"],observed["S4-order2"]) and not any(x.get("case") in ("S4-order1","S4-order2") for x in failures)):
        failures.append({"group":"main-source","case":"S4-order2","error":"independent source-order pair differs"})
    contracts,contract_fail=contract_checks(old,rr,locate);failures+=contract_fail
    return {"stage":"G1: offline source/reference, not runtime or release","contracts":contracts,
            "groups":summary,"phase_counts":dict(sorted(phases.items())),"failures":failures,
            "separate_validation":["V0.5 compatibility (normative C4; r3 audit repair C7): bounded Rust historical backend, SHA-pinned Python fixture comparisons, migration ledger",
                                   "project/schema/rebinding: see data tests and r3 provenance"],
            "not_run_here":["G2 executable bytecode/VM, 182 current binary vectors (17 original +145 supplement +20 r3 additions)",
                            "G2 meter/budget-9; actual host timing and memory limits",
                            "remaining 11 contract cases: G2 report/replay / G3 release or trust not run here",
                            "G3/G4 release, production data, signing, client deployment"]}

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--fixtures",type=Path,default=HERE/"fixtures")
    a=p.parse_args()
    try: result=build_report(a.fixtures)
    except (OSError,ValueError,KeyError) as ex:
        print(json.dumps({"status":"blocked","type":type(ex).__name__,"detail":str(ex)[:240]},ensure_ascii=True))
        return 3
    print(json.dumps(result,sort_keys=True,ensure_ascii=True,indent=2))
    return 1 if result["failures"] else 0

if __name__=="__main__":sys.exit(main())
