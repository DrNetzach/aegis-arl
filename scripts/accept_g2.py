"""R3 G2 independent acceptance. Read-only; no package signing or real observations.
Fixed case IDs; source references & frozen independent oracles, B4 diagnostics,
B5 budget receipts, R2/R3 negative mutations, synthetic authorization recipes.
"""
from pathlib import Path
from copy import deepcopy
import json,sys,struct,platform
from collections import Counter
from unittest.mock import patch
HERE=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(HERE))
sys.path.insert(0,str(HERE/"scripts"))
from arl6 import data,pipeline
from arl6.errors import ArlError
from arl6.g2 import compiler,verifier,host,cli,report,replay,meter
from accept_g1 import REQUIRED_IDS,REQUIRED_CONTRACT_IDS,REQUIRED_RECIPES,pairs,synthetic_policy,strict_equal,projection,build_report as g1_accept
from review_gate import provenance_gate

BINARY_IDS={
    "binary.jsonl":frozenset("""B4-positive B4-magic B4-tail B4-length B4-section B4-opcode B4-trunc B4-index B4-height B4-under B4-ret B4-merge B4-type B4-keys B4-jump B4-hidden B4-sc""".split()),
    "supplemental-binary.jsonl":frozenset("""L-01 L-02 L-03 L-04 L-05 L-06 L-07 L-10 L-11 L-12 L-13 L-14 L-15 L-18 L-19 L-1A L-1B L-1C L-1D L-equal-LE L-equal-GE L-20 L-21 L-22 L-23 L-23-or L-30 L-30-set L-30-map L-30-empty L-31 LIB-02 LIB-03 LIB-04 LIB-05 LIB-06 LIB-07 LIB-08 LIB-09 LIB-0A LIB-0B LIB-10 LIB-11 LIB-12 LIB-13 LIB-20 LIB-21 LIB-22 L-32 L-33 L-40 L-41 L-40-sample CUT-01 CUT-02 CUT-03 CUT-04 CUT-06 CUT-07 CUT-32 CUT-21 CUT-22 CUT-41 CUT-30 CUT-31 CUT-40 P-01 P-02 P-03 P-04 P-06 P-07 P-32 J-21 J-unpaired-21 J-22 J-unpaired-22 P-30 P-31 P-t-31 P-mode-31 P-40-limit P-40-mode P-40-end J-41 J-23 J-33 U-10 T-10 U-11 T-11 U-12 T-12 U-13 T-13 U-14 T-14 U-15 T-15 U-18 T-18 U-19 T-19 U-1A T-1A U-1B T-1B U-1C T-1C U-1D T-1D U-20 T-20 U-21 T-21 U-22 T-22 U-03 T-03 U-04 T-04 LOCAL-02 LOCAL-04 LOCAL-03 STACK-05 U-30 T-30 U-31 T-31 U-32 T-32 U-33 T-33 STACK-33 U-40 T-40 FLOW-cross-SC ORDER-decode-first LINK-06-pure LINK-07-import LINK-32-target CYCLE-32 PEND-23-rhs PEND-41-body-stack PEND-05-adjacency""".split()),
    "added-binary.jsonl":frozenset("""R3-DEPTH-64 R3-DEPTH-65 R3-PARAMS-16 R3-PARAMS-17 R3-SC-prefix-consume R3-SC-prefix-control R3-LOCAL-after-loop R3-LOCAL-iter-after R3-LOCAL-sibling-escape R3-LOCAL-sibling-control R3-FOR-empty-bad-opcode R3-FOR-empty-body-type R3-FOR-empty-body-control R3-BUILTIN-unimported R3-BUILTIN-import-control R3-CALL-cross-private R3-CALL-cross-export-control R3-DAG-two-edge R3-REFS-project-union R3-RULE-target-role""".split()),
}
BUDGET_IDS=frozenset("B5-exact B5-before B5-mem0 B5-entry B5-read B5-return B5-merge B5-finish B5-both".split())
MERGE_IDS=frozenset("A02-merge-55 A02-merge-57 A02-merge-58 A02-merge-59".split())
DEFERRED_CONTRACTS=frozenset("P1-missing P1-wrong P4-expired P4-down".split())
CROSS_FIELDS=("status","overall","scope","reason","rules","evidence","as_of_ms")

def require(ok,where):
    if not ok: raise AssertionError(where)
def read(base,n):return json.loads((base/n).read_bytes())
def receipt(code,r):
    require(r["diagnostic"] is not None and r["diagnostic"]["code"]==code,"diagnostic")
def test_policy(p):
    return synthetic_policy(p)
def snap_result(art,policy,snapshot):
    return cli.evaluate_artifact(art,policy,snapshot)
def src_result(row):
    p=row["project"];src=pipeline.fixture_sources(row);pol=test_policy(p)
    try:
        art=compiler.compile_source(p,src)
        return snap_result(art,pol,row["snapshot"]),art
    except ArlError as e:return report.failure(e),None
def cross_projection(r):
    o={k:deepcopy(r[k]) for k in CROSS_FIELDS}
    for rule in o["rules"]:
        for c in rule["coverage"]:
            # Independent verifier checks actual VM function, FOR pc. The AST
            # backend reports source_byte instead; all other coverage fields
            # and the function index are required to match.
            c.pop("source_byte",None);c.pop("pc",None)
    d=r["diagnostic"]
    if d is None:o["diagnostic"]=None
    elif d["phase"]=="execute":o["diagnostic"]={k:d[k] for k in ("phase","code")}
    else:o["diagnostic"]=d
    return o

class Ledger:
    def __init__(self): self.cases={};self.failures=[];self.deferred=[];self.phases=Counter()
    def check(self,key,group,fn):
        if key in self.cases:raise ValueError("duplicate result ID: "+key)
        try:
            actual=fn()
            self.cases[key]={"group":group,"status":"passed","detail":actual or {}}
        except Exception as ex:
            self.cases[key]={"group":group,"status":"failed"}
            self.failures.append({"group":group,"id":key,"type":type(ex).__name__,"detail":str(ex)[:180]})
    def summary(self):
        groups={}
        for c in self.cases.values():
            g=groups.setdefault(c["group"],Counter());g[c["status"]]+=1
        return {"result":"fail" if self.failures else "pass","groups":{k:dict(v) for k,v in groups.items()},
                "failures":self.failures,"phase_counts":dict(self.phases),"deferred":self.deferred,
                "observed":self.cases}

def run_accept(fixtures):
    base=fixtures/"r3"
    led=Ledger()
    provenance=provenance_gate(fixtures)
    # Also rerun the independent G1 test gate for immutable r1/G0 oracles.
    g1=g1_accept(fixtures)
    require(not g1["failures"],"independent G1 fixture oracle failure")
    # 213 source/multimodule/new migration-side cases -- independently compiled
    # to bytecode then verified/authorized/executed.
    all_rows={}
    for name,ids in REQUIRED_IDS.items():
        rows=pairs(base/name);require(set(rows)==ids,"source catalog "+name)
        for k,row in rows.items():
            x=row.get("new",row);all_rows[k]=x
            def case(x=x,k=k):
                got,art=src_result(x)
                report.validate_report(got)
                desired=x["expect"];actual=projection(got,desired)
                require(strict_equal(actual,desired),"source oracle: "+str([key for key in desired if not strict_equal(actual[key],desired[key])]))
                p=x["project"];ss=pipeline.fixture_sources(x)
                ref=pipeline.evaluate_safe(p,ss,x["snapshot"],policy=test_policy(p))
                lhs,rhs=cross_projection(ref),cross_projection(got)
                require(strict_equal(lhs,rhs),"cross backend at "+str([key for key in lhs if not strict_equal(lhs[key],rhs[key])]))
                d=got["diagnostic"];led.phases[d["phase"] if d else "completed"]+=1
                return {"code":d["code"] if d else None,"phase":d["phase"] if d else None,
                        "artifact":None if art is None else data.digest(art)}
            led.check(k,"source-reference-differential",case)
    require(set(all_rows)==set().union(*REQUIRED_IDS.values()),"source total set")
    # Bare binary tests are verification-only (their opaque fixture source
    # locks don't authorize a full runtime). Independent N3 diagnostics.
    rejects=pairs(base/"binary-diagnostics.jsonl")
    require(len(rejects)==107,"historical diagnostic catalog")
    historic_rejects=set()
    for name,ids in BINARY_IDS.items():
        rows=pairs(base/name);require(set(rows)==ids,"binary catalog "+name)
        for k,x in rows.items():
            def case(k=k,x=x,name=name):
                raw=bytes.fromhex(x["hex"]);require(data.digest(raw)==x["sha256"],"artifact hash")
                desired=x["diagnostic_expect"]
                if name!="added-binary.jsonl" and desired is not None:
                    historic_rejects.add(k)
                    require(strict_equal(rejects[k]["diagnostic_expect"],desired),"frozen full diagnostic")
                # Zero host authorization, snapshot binds or VM calls in verifier.
                from arl6.g2 import vm
                with patch.object(host,"authorize",side_effect=AssertionError("verifier attempted authorization")) as auth, patch.object(vm,"run",side_effect=AssertionError("verifier attempted execution")) as execute, patch.object(vm,"run_managed",side_effect=AssertionError("verifier attempted managed execution")) as managed:
                    try:
                        v=verifier.verify(raw);actual=None
                        require(v.artifact_digest==x["sha256"],"verified artifact identity")
                    except ArlError as e:actual=e.to_dict()
                    require(auth.call_count==execute.call_count==managed.call_count==0,"verifier isolation")
                require(strict_equal(actual,desired),"full binary diagnostic")
                require((desired is None)==(x["expect"]=="accept"),"binary oracle category")
                return {"expected":"accept" if desired is None else "reject","diagnostic":actual,"verify_only":True}
            led.check(k,"binary-verify-only",case)
    require(set(rejects)==historic_rejects,"107 original reject IDs")
    # Actual minimal compiler bytes, independent T1a.
    p=read(base,"project.json");s=read(base,"snapshot.json");pol=read(base,"policy.test.json")
    ss={p["entry"]:(base/"minimal.arl").read_bytes()}
    frozen=bytes.fromhex((base/"minimal.arlb.hex").read_text());compiled=compiler.compile_source(p,ss)
    def minimal():
        require(compiled==frozen,"T1a exact artifact bytes")
        actual=snap_result(frozen,pol,s);expected=read(base,"report.expected.json")
        require(report.equal(replay.logical_projection(actual),replay.logical_projection(expected)),"T1a exact logical report")
        return {"artifact":data.digest(frozen),"work":actual["resources"]["work"],"memory":actual["resources"]["memory"]}
    led.check("T1a-minimal","anchor",minimal)
    budgets=read(base,"budget.json");require({x["id"] for x in budgets}==BUDGET_IDS and len(budgets)==9,"budget catalog")
    for item in budgets:
        def check(item=item):
            q=deepcopy(pol);q["limits"].update(work=item["work"],memory=item["memory"])
            r=snap_result(frozen,q,s);expect=item["expect"]
            d=r["diagnostic"];rs=r["resources"]
            actual={"allocated":rs["memory"],"code":d["code"] if d else None,"overall":r["overall"],"rule_count":len(r["rules"]),"spent":rs["work"]}
            require(strict_equal(actual,expect),"budget receipt")
            return {"actual":actual}
        led.check(item["id"],"B5-budget",check)

    # 19 contract IDs, 4 G3 deferred; no forged historical trust/manifest validation.
    contracts=read(base,"contracts.json");require({x["id"] for x in contracts}==REQUIRED_CONTRACT_IDS and len(contracts)==19,"contract catalog")
    mat={kind:(base/n).read_bytes() for kind,n in [("report","report.expected.json"),("project","project.json"),
                                                 ("snapshot","snapshot.json"),("policy","policy.test.json")]}
    mat["artifact"]=frozen
    idx=(base/"replay.json").read_bytes()
    def permit(b,allow=True):return {"mode":"test","recipient":"local-review","purpose":"offline-replay","index":data.digest(b),"expires_ms":"1012","allow_snapshot":allow}
    for c in contracts:
        k=c["id"]
        if k in DEFERRED_CONTRACTS:
            led.deferred.append({"id":k,"stage":"G3","reason":"formal package/trust authority not implemented"});continue
        def contract(c=c):
            part=c["part"];obj=deepcopy(read(base,part+".json"))
            for ptr,value in c["changes"].items():
                keys=ptr[1:].split("/");target=obj
                for key in keys[:-1]:target=target[int(key) if isinstance(target,list) else key]
                key=keys[-1];target[int(key) if isinstance(target,list) else key]=value
            if part=="project":
                error=None
                try:compiler.compile_source(obj,ss)
                except ArlError as exc:error=exc.code
                require(error==c["expect"],"project contract")
            elif part in ("policy.test","snapshot"):
                result=snap_result(frozen,obj if part=="policy.test" else pol,obj if part=="snapshot" else s)
                receipt(c["expect"],result)
                require(not result["rules"] and not result["evidence"] and result["identity"] is None,"reject disclosure")
            elif part=="report.expected":
                failed=False
                try:report.validate_report(data.canonical(obj))
                except report.ReportRejected:failed=True
                require(failed,"reject forged report")
            elif part=="replay":
                b=data.canonical(obj);failed=False
                try:replay.replay(b,mat,permit(b),"1011")
                except (replay.ReplayRejected,report.ReportRejected,ArlError):failed=True
                require(failed,"tampered index")
            else:raise ValueError("unexpected contract")
        led.check(k,"contracts-G1-G2",contract)
    led.check("R3-T1a-reference-comparison","replay",lambda:
        {"compared":True} if replay.replay(idx,mat,permit(idx),"1011")["status"]=="compared_equivalent" else
        (_ for _ in ()).throw(AssertionError("replay comparison")))
    # Seven G0 r3 host recipes. EX02 records all four frozen receipts separately.
    recipes=pairs(base/"host-recipes.jsonl")
    require(set(recipes)==REQUIRED_RECIPES,"host recipe catalog")
    def extra():
        q=deepcopy(pol);q["grants"].append(["env.read","spare","bool","fixture.alpha","fixture.check","1"])
        v=verifier.verify(frozen);r=snap_result(frozen,q,s);require(r["status"]=="completed","extra grant")
        require([e["key"] for e in r["evidence"]]==["flag"] and r["rules"][0]["reads"]==["flag"],"no extra evidence")
    def separate():
        v=verifier.verify(frozen);q=deepcopy(pol);q["grants"]=[]
        with patch.object(type(host.authorize(v,pol)),"bind_snapshot",side_effect=AssertionError("before authorization")) as bind:
            r=snap_result(frozen,q,b"not json")
            receipt("P_DENIED",r);require(bind.call_count==0 and not r["rules"],"pre-snapshot rejection")
    anchor=read(base,"conflict-budget-anchor.json");receipts=anchor["receipts"]
    require({x["id"] for x in receipts}==MERGE_IDS and len(receipts)==4,"merge receipt catalog")
    ar=bytes.fromhex(anchor["arlb_hex"]);av=verifier.verify(ar)
    require(data.digest(ar)==anchor["arlb_sha256"],"merge artifact")
    def merge_one(x):
        q=test_policy(av.project);q["limits"].update(work=str(x["work_limit"]),memory=str(x["memory_limit"]))
        r=snap_result(ar,q,anchor["snapshot"]);d=r["diagnostic"];rs=r["resources"]
        actual={"code":d["code"],"phase":d["phase"],"status":r["status"],"overall":r["overall"],"scope":r["scope"],
                "spent":int(rs["work"]),"allocated":int(rs["memory"]),
                "completed_tests":[[v["label"],v["truth"]] for v in r["rules"][0]["tests"]]}
        require(strict_equal(actual,{k:x[k] for k in actual}),"merge exact receipt")
        return actual
    for x in receipts:led.check(x["id"],"B5-merge-receipts",lambda x=x:merge_one(x))
    def order():
        x=deepcopy(all_rows["AG-0"]);p=x["project"];p["rules"].reverse()
        x["snapshot"]["project"]=data.digest(data.canonical(p))
        r,_=src_result(x);receipt("M_LOCK",r);require(r["diagnostic"]["phase"]=="input","order")
    def default():
        x=deepcopy(all_rows["M4-1"]);pid=data.digest(data.canonical(x["project"]));del x["project"]["style"]
        r,art=src_result(x);require(r["overall"]=="normal" and r["identity"]["project"]==pid,"default")
    def embedded():
        sizes=list(struct.unpack_from("<5I",frozen,12));m=json.loads(frozen[32:32+sizes[0]])
        del m["project"]["style"];meta=data.canonical(m);sizes2=[len(meta),*sizes[1:]]
        art=frozen[:8]+struct.pack("<6I",32+sum(sizes2),*sizes2)+meta+frozen[32+sizes[0]:]
        d=None
        try:verifier.verify(art)
        except ArlError as e:d=e.to_dict()
        require(d is not None and d["code"]=="B_FORMAT","embedded style")
    def upper():require(meter.saturated_add(2**64-1,1,2**64-1)==2**64,"65-bit saturation")
    for name,fn in (("EX01-extra-grant",extra),("EX01-separate-verify",separate),
                    ("EX02-conflict-merge",lambda:require(all(led.cases[x]["status"]=="passed" for x in MERGE_IDS),"merge receipts")),
                    ("EX03-order",order),("EX04-source-default",default),("EX04-embedded-missing",embedded),("EX05-u64-upper",upper)):
        led.check(name,"host-recipes",fn)
    out=led.summary()
    out["provenance"]=provenance
    out["not_claimed"]=["G3 signed trust/package, current/historical formal reports", "Windows/Linux production parity, real devices, AOT", "All valid bare binary fixtures were verified, not executed with fabricated snapshots"]
    out["machine"]=platform.system();out["python"]=platform.python_version()
    return out

REQUIRED_G2_TESTS=frozenset("""
test_g2_compiler.CompilerTests.test_frozen_corpus
test_g2_compiler.CompilerTests.test_no_execution_or_permission_path_and_sealed_input
test_g2_compiler.CompilerTests.test_literal_types_and_preserved_operations
test_g2_compiler.CompilerTests.test_control_targets_and_static_peaks
test_g2_compiler.CompilerTests.test_builtins_costs_and_condition_metadata
test_g2_compiler.CompilerTests.test_debug_round_trip_and_tampering
test_g2_compiler.CompilerTests.test_invalid_ir_fails_before_serialization
test_g2_compiler.CompilerTests.test_loop_slot_escape_and_call_cycle
test_g2_compiler.CompilerTests.test_function_size_9361_and_9362
test_g2_compiler.CompilerTests.test_map_stack_depth_and_signed_errors
test_g2_compiler.CompilerTests.test_guard_charges_and_stop
test_g2_compiler.CompilerTests.test_hash_seed_stability
test_g2_end_to_end.CLI_EndToEnd.test_full_compile_verify_run_replay
test_g2_end_to_end.CLI_EndToEnd.test_real_cli_denied_before_missing_snapshot
test_g2_end_to_end.CLI_EndToEnd.test_physical_supervision_failure_and_recovery
test_g2_end_to_end.CLI_EndToEnd.test_compile_guard_budget_stop_no_output
test_g2_frontend_guard.FrontendGuardTests.test_audit_name_failure_cannot_start_at_zero
test_g2_frontend_guard.FrontendGuardTests.test_real_cli_original_audit_cutoffs
test_g2_frontend_guard.FrontendGuardTests.test_lex_parse_and_link_failure_steps
test_g2_frontend_guard.FrontendGuardTests.test_deep_expression_and_loop_structure_steps
test_g2_frontend_guard.FrontendGuardTests.test_static_types_literal_and_closed_fault_steps
test_g2_frontend_guard.FrontendGuardTests.test_success_exact_minus_one_and_scoped_reset
test_g2_frontend_guard.FrontendGuardTests.test_all_locked_213_sources_and_frozen_artifacts_with_guard
test_g2_host.HostTests.test_verified_identity_and_canonical_input_only
test_g2_host.HostTests.test_n4_precheck_order_and_no_snapshot_access
test_g2_host.HostTests.test_freeze_policy_snapshot_and_same_round_once
test_g2_host.HostTests.test_cannot_forge_splice_or_rebind
test_g2_host.HostTests.test_missing_stale_conflict_unavailable_and_precise_reads
test_g2_host.HostTests.test_partial_preserved_and_invalid_record_wins
test_g2_library.LibraryTests.test_integer_four_domains_fraction_oracle
test_g2_library.LibraryTests.test_fixed_all_scale_combinations_exact_oracle
test_g2_library.LibraryTests.test_k3_and_unknown_fault_priority
test_g2_library.LibraryTests.test_all_18_builtin_ids_known_and_unknown_output_types
test_g2_library.LibraryTests.test_containers_order_duplicate_unknown_priority_and_indices
test_g2_library.LibraryTests.test_text_sizes_strict_decode_and_payload
test_g2_library.LibraryTests.test_wire_strictness_immutability
test_g2_meter.MeterUnit.test_positive_min_and_u64
test_g2_meter.MeterUnit.test_atomic_stop_and_no_partial_debit
test_g2_meter.MeterUnit.test_all_instruction_costs
test_g2_meter.HostFaults.test_small_hard_stops_and_recovery
test_g2_meter.VMAnchors.test_worst_instruction_saturation_real_dag
test_g2_meter.VMAnchors.test_nine_frozen_budget_rows
test_g2_meter.VMAnchors.test_conflict_four_cutoffs
test_g2_meter.VMAnchors.test_f04_every_next
test_g2_meter.VMAnchors.test_f05_invalid_then_actual_minimal_after_failures
test_g2_publication.PublishFailures.test_project_deadline_shared_with_parent
test_g2_publication.PublishFailures.test_real_original_audit_fsync_slow_no_success
test_g2_publication.PublishFailures.test_explicit_parent_slow_fsync_interrupt
test_g2_publication.PublishFailures.test_final_second_fsync_still_under_same_deadline
test_g2_publication.PublishFailures.test_late_atomic_link_is_in_doubt_never_deleted
test_g2_publication.PublishFailures.test_cancel_after_stage_before_link
test_g2_publication.PublishFailures.test_output_upper_limit_existing_target_and_normal_receipt
test_g2_publication.PublishFailures.test_actual_final_report_bytes_validated_after_physical_rewrite
test_g2_report.ReportContract.test_frozen_expected_and_actual_exact_logic
test_g2_report.ReportContract.test_R2_contract_rows
test_g2_report.ReportContract.test_locked_outcome_and_evidence
test_g2_report.ReportContract.test_report_json_integer_privacy_and_aggregate
test_g2_report.ReportContract.test_preflight_missing_denied_and_failure_disclosure
test_g2_report.ReportContract.test_commit_revocation_no_success_no_detail
test_g2_report.ReportContract.test_output_overflow_minimal_and_safe_view
test_g2_report.ReportContract.test_corrupt_vm_receipt_cannot_be_published
test_g2_report.ReportContract.test_audit_cross_round_false_bound_cannot_publish_true_result
test_g2_report.ReportContract.test_same_bytes_different_round_and_commit_cannot_be_spliced
test_g2_report.ReportContract.test_sealed_failure_prefix_preserves_correct_meter
test_g2_report.ReportContract.test_audit_zero_and_below_start_paid_reports_fail
test_g2_report.ReportContract.test_audit_required_read_proof_and_valid_short_circuit
test_g2_report.ReplayContract.test_reference_fixture_comparison_not_mislabelled_replay
test_g2_report.ReplayContract.test_replay_same_build_and_fixed_time
test_g2_report.ReplayContract.test_distinct_replay_permission_and_insufficient_material
test_g2_report.ReplayContract.test_tamper_and_strict_diff
test_g2_report.ReplayContract.test_replay_cannot_open_snapshot_before_authorization
test_g2_report.ReplayContract.test_index_creation_checks_archived_policy_and_bound_metadata
test_g2_report.ReplayContract.test_replay_permit_cannot_change_during_material_fetch
test_g2_report.ReplayContract.test_detached_self_consistency_is_not_authentication
test_g2_report.ReplayContract.test_historical_or_other_executable_not_claimed
test_g2_verifier.VerifierTests.test_frozen_182
test_g2_verifier.VerifierTests.test_every_true_minimal_prefix_and_oversize
test_g2_verifier.VerifierTests.test_canonical_json_not_reencoded_over_malformed
test_g2_verifier.VerifierTests.test_header_versions_and_exact_numeric_type
test_g2_verifier.VerifierTests.test_untrusted_extra_fields_and_missing_value
test_g2_verifier.VerifierTests.test_canonical_unused_and_duplicate_constant_pool
test_g2_verifier.VerifierTests.test_canonical_first_use_order_and_type_pool
test_g2_verifier.VerifierTests.test_whole_program_phase_order_not_first_function_only
test_g2_verifier.VerifierTests.test_dynamic_arithmetic_not_executed_at_verify
test_g2_verifier.VerifierTests.test_uninitialized_declared_slot_and_incorrect_frame_peak
test_g2_verifier.VerifierTests.test_cross_pass_link_wins_refs_even_when_reference_mismatch
test_g2_verifier.VerifierTests.test_dag_wins_refs_when_both_faults
test_g2_verifier.VerifierTests.test_reference_wrong_project_graph_and_private
test_g2_verifier.VerifierTests.test_immutable_receipt_and_consumable_shape
test_g2_verifier.VerifierTests.test_supervisor_processing_quota
test_g2_verifier.VerifierTests.test_no_authorize_snapshot_dispatch
test_g2_verifier.VerifierTests.test_source_parentheses_are_not_machine_expression_depth
test_g2_verifier.VerifierTests.test_compiler_crosscheck_all_source_inputs
test_g2_vm.VMTests.test_minimal_frozen_expectation
test_g2_vm.VMTests.test_all_nine_frozen_budget_boundaries
test_g2_vm.VMTests.test_conflict_anchor_paid_only_on_merge
test_g2_vm.VMTests.test_short_circuit_frozen_pc_and_fees
test_g2_vm.VMTests.test_loop_atom_fee_cut_preserves_next_done
test_g2_vm.VMTests.test_guard_merge_failure_not_counted_as_skipped
test_g2_vm.VMTests.test_paid_arithmetic_fault_in_valid_bare_bytecode
test_g2_vm.VMTests.test_frozen_legal_code_actually_executes_all_opcodes
test_g2_vm.VMTests.test_reference_differential_all_213_fixed_cases
test_g2_vm.VMTests.test_partial_does_not_start_and_context_is_one_use
test_g2_vm.VMTests.test_commit_checkpoint_preserves_ledger_and_time
test_g2_vm_receipt.VMReceiptTests.test_original_cross_true_false_claim_and_public_build
test_g2_vm_receipt.VMReceiptTests.test_same_content_independent_rounds_cannot_swap
test_g2_vm_receipt.VMReceiptTests.test_policy_only_and_snapshot_only_round_mismatch
test_g2_vm_receipt.VMReceiptTests.test_plain_copies_and_dataclass_clones_have_no_authority
test_g2_vm_receipt.VMReceiptTests.test_exact_commit_guard_no_substitution_and_one_shot
test_g2_vm_receipt.VMReceiptTests.test_commit_before_claim_cannot_publish_later
test_g2_vm_receipt.VMReceiptTests.test_failure_prefix_is_bound_and_reportable_once
test_g2_vm_receipt.VMReceiptTests.test_bound_consistency_check_does_not_consume_or_authorize_clone
test_g2_vm_receipt.VMReceiptTests.test_concurrent_receipt_claim_exactly_one_success
test_g2_vm_receipt.VMReceiptTests.test_registered_deadline_is_actual_meter_deadline
""".split())
REQUIRED_G2_TEST_MODULES=frozenset(["test_g2_compiler", "test_g2_end_to_end", "test_g2_frontend_guard", "test_g2_host", "test_g2_library", "test_g2_meter", "test_g2_publication", "test_g2_report", "test_g2_verifier", "test_g2_vm", "test_g2_vm_receipt"])

def unit_accept():
    import review_gate
    import unittest
    # Exact locked G2 IDs plus all top-level test method IDs in discovered G2 files.
    # Prior Windows-only G1 compatibility is not reinterpreted as a Linux pass.
    import ast
    testdir=HERE/"tests"
    methods=set()
    modules={p.stem for p in testdir.glob("test_g2_*.py")}
    for path in testdir.glob("test_g2_*.py"):
        for cls in ast.parse(path.read_bytes()).body:
            if isinstance(cls,ast.ClassDef):
                methods.update(path.stem+"."+cls.name+"."+f.name for f in cls.body
                               if isinstance(f,ast.FunctionDef) and f.name.startswith("test"))
    # Preserve the actual unittest failure context without changing the proven
    # discovery/execution/skip gate. The wrapper creates the SAME Counted
    # unittest result and keeps a reference purely for observation.
    real_factory=review_gate.make_result
    observations=[]
    def observe(*a,**kw):
        result=real_factory(*a,**kw);observations.append(result);return result
    with patch.object(review_gate,"make_result",side_effect=observe):
        unit,blocks=review_gate.unit_gate(unittest.defaultTestLoader.discover(str(testdir),pattern="test_g2_*.py"), REQUIRED_G2_TESTS|methods)
    unit["failure_details"]=[]
    if observations:
        actual=observations[0]
        for kind,group in (("failure",actual.failures),("error",actual.errors)):
            for test,detail in group:
                unit["failure_details"].append({"id":test.id(),"kind":kind,"detail":detail[-4096:]})
    if not REQUIRED_G2_TEST_MODULES<=modules:blocks.append({"missing_modules":sorted(REQUIRED_G2_TEST_MODULES-modules)})
    return unit,blocks

def main():
    if not __debug__:
        print(json.dumps({"result":"blocked","reason":"optimized interpreter"}));return 3
    try:x=run_accept(HERE/"fixtures")
    except Exception as e:
        print(json.dumps({"result":"blocked","type":type(e).__name__,"detail":str(e)[:180]}));return 3
    unit,blocks=unit_accept()
    x["unittest"]=unit;x["blocked"]=blocks
    x["revision"]="G2-r3-fix1"
    x["audit_scope"]="6.3 audited binding/deadline/step and report invariant regressions; not G3 authorization"
    if blocks:x["result"]="blocked"
    elif unit["failed"] or unit["unexpected_successes"]:x["result"]="fail"
    print(json.dumps(x,sort_keys=True,ensure_ascii=True,indent=2))
    return 3 if x["result"]=="blocked" else 0 if x["result"]=="pass" else 1
if __name__=="__main__":raise SystemExit(main())
