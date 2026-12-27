"""R3 acceptance gate. Missing, skipped, empty or expected-failure tests never pass."""
import io,json,platform,sys,unittest,ast
from collections import Counter
from datetime import datetime,timezone
from accept_g1 import build_report,HERE

# The original modules and R3 regressions are mandatory even if discovery finds other tests.
REQUIRED_MODULES={"test_compat","test_compat_stream","test_data","test_end_to_end","test_parser","test_r3_binding","test_r3_gate","test_r3_static","test_reference_values","test_typecheck"}
# Frozen on final r3 merge; tests cannot disappear from discovery or disk.
REQUIRED_TEST_IDS=frozenset("""
test_compat.LegacyContract.test_c4_44_historical_negative_diagnostics
test_compat.LegacyContract.test_c4_game_rendergrid_exact_reference_wire
test_compat.LegacyContract.test_independent_old_frame_ast_ids
test_compat.LegacyContract.test_environment_and_mode_isolation
test_compat.LegacyContract.test_old_validation_includes_unrelated_rows
test_compat.LegacyContract.test_c7_scope_unlisted_frame_blocked_before_execute
test_compat.LegacyContract.test_c7_controller_failure_not_a_result_or_fallback
test_compat.LegacyContract.test_review_oracle_additions_and_archived_digests
test_compat.LegacyContract.test_error_interface
test_compat.NewProjection.test_all_five_actual_r3_against_both_old_backends
test_compat_stream.BoundedStream.test_arity_and_empty_stream
test_compat_stream.BoundedStream.test_semantic_error_is_recoverable_but_bad_header_ends_stream
test_compat_stream.BoundedStream.test_component_limits_are_diagnosed_before_body_reads
test_compat_stream.BoundedStream.test_output_io_error
test_data.DataAssertions.test_jcs_positive
test_data.DataAssertions.test_jcs_reject
test_data.DataAssertions.test_project_identity
test_data.DataAssertions.test_project_rejections
test_data.DataAssertions.test_dependency_graph
test_data.DataAssertions.test_snapshot_projection_and_immutability
test_data.DataAssertions.test_projection_order
test_data.DataAssertions.test_snapshot_partial
test_data.DataAssertions.test_value_domains
test_data.DataAssertions.test_synthetic_authorization
test_data.DataAssertions.test_data_contracts
test_data.DataAssertions.test_all_source_input_bindings
test_data.DataAssertions.test_frozen_bytecode_delta_and_downstream_identity
test_data.DataAssertions.test_fixture_manifest
test_end_to_end.EndToEnd.test_version
test_end_to_end.EndToEnd.test_minimal
test_end_to_end.EndToEnd.test_old_project_is_not_current
test_end_to_end.EndToEnd.test_refuses_noncanonical_and_ungranted_before_eval
test_end_to_end.EndToEnd.test_source_tamper_and_duplicate_mapping
test_end_to_end.EndToEnd.test_missing_policy_or_implicit_legacy_refused
test_parser.ParserTests.test_single_fixture_syntax
test_parser.ParserTests.test_multimodule_fixture_syntax
test_parser.ParserTests.test_utf8_and_lex_before_parse
test_parser.ParserTests.test_positions_and_text
test_parser.ParserTests.test_tokens_and_no_keyword_literals
test_parser.ParserTests.test_limits
test_parser.ParserTests.test_ast_precedence_and_statement_shape
test_parser.ParserTests.test_eof_and_comments_not_token_glue
test_r3_binding.BindingTests.test_c1_no_policy_or_denial_precede_snapshot_processing
test_r3_binding.BindingTests.test_n4_budget_diagnostic_and_order
test_r3_binding.BindingTests.test_n4_bound_limits_and_policy_snapshot
test_r3_binding.BindingTests.test_c2_binding_distinct_freshness
test_r3_binding.BindingTests.test_c2_distinct_source_type_and_database_reject_cross
test_r3_binding.BindingTests.test_c3_source_mapping_one_read_with_digest_match
test_r3_binding.BindingTests.test_compiled_and_bound_inputs_are_frozen_and_cannot_be_mixed
test_r3_binding.BindingTests.test_c8_total_structure_path
test_r3_binding.BindingTests.test_c9_no_reuse_no_old_result_mutation
test_r3_gate.R3Gate.test_duplicate_missing_or_empty_discovery_cannot_pass
test_r3_gate.R3Gate.test_c6_main_exit_code_on_skipped_or_missing_suite
test_r3_gate.R3Gate.test_strict_json_types
test_r3_gate.R3Gate.test_frozen_catalog_cannot_drop_case_from_both_inputs
test_r3_gate.R3Gate.test_c6_both_controlled_mutations_detected
test_r3_gate.R3Gate.test_gate_authorizes_every_eligible_main_case
test_r3_gate.R3Gate.test_original_loop_8_9_300_and_cross_module_depth_precedence
test_r3_gate.R3Gate.test_loop_cli_structured_error
test_r3_gate.R3Gate.test_reference_positive_controls
test_r3_gate.R3Gate.test_data_value_order_and_exact_location
test_r3_gate.R3Gate.test_lex_failure_bytes_and_snapshot_boundary
test_r3_gate.R3Gate.test_partial_unknown_before_value
test_r3_static.R3Static.test_loop_8_9_300_and_following_use
test_r3_static.R3Static.test_deep_group_prefix_call_collection_and_errors
test_r3_static.R3Static.test_cross_file_precedence
test_r3_static.R3Static.test_frozen_static_order
test_r3_static.R3Static.test_exact_size_minimal_and_function_boundary
test_r3_static.R3Static.test_guard_code_limit_and_decl_site
test_r3_static.R3Static.test_container_slot_limits
test_r3_static.R3Static.test_constant_pool_hard_boundary
test_r3_static.R3Static.test_aggregate_instruction_limit
test_reference_values.ValueTests.test_all_k3_rows
test_reference_values.ValueTests.test_verdict_unknown_not_bool_u
test_reference_values.ValueTests.test_integer_truncation_and_remainder_sign
test_reference_values.ValueTests.test_integer_extremes
test_reference_values.ValueTests.test_parse_int
test_reference_values.ValueTests.test_fixed_sign_and_scale_rounding
test_reference_values.ValueTests.test_fixed_full_range_intermediate
test_reference_values.ValueTests.test_domain_priority_with_unknown
test_reference_values.ValueTests.test_collection_order_duplicates_and_unknown
test_reference_values.ValueTests.test_map_get_order_payload
test_reference_values.ValueTests.test_text_and_bytes_boundary
test_reference_values.ValueTests.test_snapshot_canonical_values
test_reference_values.ReferenceTests.test_short_circuit_keeps_static_refs
test_reference_values.ReferenceTests.test_exact_missing_not_other_unavailability
test_reference_values.ReferenceTests.test_all_conditions_evaluated_before_conflict
test_reference_values.ReferenceTests.test_later_rule_fault_preserves_prefix
test_reference_values.ReferenceTests.test_skipped_or_undetermined_guards
test_reference_values.ReferenceTests.test_partial_prevents_all_execution
test_reference_values.ReferenceTests.test_loop_sample_full_and_unknown
test_reference_values.ReferenceTests.test_loop_body_fault_counts_only_completed_iterations
test_reference_values.ReferenceTests.test_function_receives_unknown_and_still_runs_body
test_reference_values.ReferenceTests.test_independent_reference_guard_never_claims_complete
test_typecheck.Static.test_no_cross_declaration_inference
test_typecheck.Static.test_bidirectional_constraints
test_typecheck.Static.test_unknown_bool_vs_enum
test_typecheck.Static.test_empty_container_targets
test_typecheck.Static.test_signed_minimum_and_negative_zero
test_typecheck.Static.test_call_graph
test_typecheck.Static.test_variable_scope
test_typecheck.Static.test_static_pass_order
test_typecheck.Static.test_arity_modes_scale
test_typecheck.Static.test_static_refs
test_typecheck.Static.test_nonclosed_values_do_not_propagate
test_typecheck.Static.test_capacity_and_peak
test_typecheck.Static.test_depth_32_includes_condition
test_typecheck.Static.test_diagnostic_location
test_typecheck.Static.test_imports_and_exports
test_typecheck.Static.test_owned_slot_and_literal_limits
""".split())

class Counted(unittest.TextTestResult):
    def startTest(self,test):
        super().startTest(test)
        self.suites[test.__class__.__module__]+=1
        self.ids.append(test.id())

def make_result(*args,**kwargs):
    val=Counted(*args,**kwargs); val.suites=Counter(); val.ids=[];return val

def flatten(suite):
    for element in suite:
        if isinstance(element,unittest.TestSuite): yield from flatten(element)
        else: yield element.id()

def expected_on_disk(testroot):
    # Detect discovery omissions even for newly added tests. Static inspection only.
    expected=set()
    for path in testroot.glob("test*.py"):
        t=ast.parse(path.read_bytes())
        for c in t.body:
            if isinstance(c,ast.ClassDef):
                for f in c.body:
                    if isinstance(f,ast.FunctionDef) and f.name.startswith("test"):
                        expected.add(path.stem+"."+c.name+"."+f.name)
    return expected

def unit_gate(suite,expected):
    raw=io.StringIO()
    found=list(flatten(suite)); found_set=set(found)
    blocks=[]
    if not found:blocks.append("empty discovery")
    if len(found)!=len(found_set):blocks.append("duplicate test ids")
    missing=sorted(set(expected)-found_set)
    if missing:blocks.append({"not_discovered":missing})
    unit=unittest.TextTestRunner(stream=raw,verbosity=1,resultclass=make_result).run(suite)
    unit_fail=[a.id() for a,_ in unit.failures]+[a.id() for a,_ in unit.errors]
    unit_skips=[{"test":a.id(),"reason":s} for a,s in unit.skipped]
    ef=[a.id() for a,_ in unit.expectedFailures];up=[a.id() for a in unit.unexpectedSuccesses]
    if unit_skips:blocks.append("skipped tests")
    if ef:blocks.append("expected failures")
    if up:blocks.append("unexpected successes")
    missed=sorted(found_set-set(unit.ids))
    if missed or len(unit.ids)!=len(found):blocks.append({"not_run":missed})
    if not unit.testsRun:blocks.append("zero executed")
    # unittest counts method invocations, but failures/skips can be subtests.
    # Deduplicate to their containing method before giving pass counts.
    def baseid(identifier):
        return identifier.split(" (",1)[0]
    bad_methods={baseid(x) for x in unit_fail+ef+up+[s["test"] for s in unit_skips]}
    unit_ok=len(set(unit.ids)-bad_methods)
    return ({"run":unit.testsRun,"passed":unit_ok,"failed":unit_fail,"skipped":unit_skips,
             "expected_failures":ef,"unexpected_successes":up,"failed_method_count":len(set(unit.ids)&bad_methods),
             "cases_by_test_module":dict(sorted(unit.suites.items())),"ids":sorted(set(unit.ids))},
            blocks)

def provenance_gate(base):
    """Independent source-provenance + manifest check; no binary execution."""
    import hashlib
    r=base/"r3"
    def H(value): return "sha256:"+hashlib.sha256(value).hexdigest()
    def J(value): return json.dumps(value,ensure_ascii=False,sort_keys=True,separators=(",",":"),allow_nan=False).encode("utf-8")
    manifest={}
    for line in (r/"SHA256SUMS.txt").read_text(encoding="utf-8").splitlines():
        hexhash,name=line.split("  ",1)
        if name in manifest:raise ValueError("duplicate manifest entry")
        if name not in {x.relative_to(r).as_posix() for x in r.rglob("*") if x.is_file()}:
            raise ValueError("manifest path missing")
        manifest[name]=hexhash.lower()
    actual={x.relative_to(r).as_posix() for x in r.rglob("*") if x.is_file() and x.name!="SHA256SUMS.txt"}
    if set(manifest)!=actual or not all(H((r/n).read_bytes())[7:]==h for n,h in manifest.items()):
        raise ValueError("r3 manifest mismatch")
    from accept_g1 import REQUIRED_IDS,pairs
    cur={}
    for name in REQUIRED_IDS:cur.update(pairs(r/name))
    p=json.loads((r/"provenance.json").read_bytes())
    before={};seen=set();fields=0
    for entry in p["cases"]:
        k=entry["id"]
        if k not in cur: continue
        if k in seen: raise ValueError("duplicate source provenance")
        seen.add(k)
        oldpath=entry["archive"]
        # Only known archived source catalogs (paths selected by the program).
        known={"r1/vectors/source.jsonl","r1/vectors/multimodule.jsonl","r1/vectors/migration.jsonl",
               "g0/独立向量/补充源码.jsonl","g0/独立向量/补充多模块.jsonl"}
        if oldpath not in known:raise ValueError("unknown prior source catalog")
        if oldpath not in before:before[oldpath]=pairs(base/oldpath)
        a,b=before[oldpath][k],cur[k]
        if "new" in a:
            if a["frame5"]!=b["frame5"] or a["expect5"]!=b["expect5"]:
                raise ValueError("historical migration frame changed")
            a,b=a["new"],b["new"]
        expect=dict(old_case_sha256=H(J(a)),new_case_sha256=H(J(b)),old_project=H(J(a["project"])),
                    new_project=H(J(b["project"])),old_snapshot=H(J(a["snapshot"])),new_snapshot=H(J(b["snapshot"])))
        for key,value in expect.items():
            fields+=1
            if entry[key]!=value:raise ValueError("source provenance mismatch "+k+"/"+key)
    fixed=set().union(*REQUIRED_IDS.values())
    if seen!=fixed:raise ValueError("source provenance missing ID")
    return {"manifest_files":len(manifest),"source_cases":len(seen),"source_binding_digests":fields,
            "binary_scope":"manifest digest only, not validated or executed here"}

def main():
    if not __debug__:
        print(json.dumps({"result":"blocked","blocked":["Python optimization disables test assertions"]}));return 3
    testroot=HERE/"tests"
    missing=sorted(m for m in REQUIRED_MODULES if not (testroot/(m+".py")).is_file())
    case_observation=None; fixture_error=None; provenance=None
    try:
        provenance=provenance_gate(HERE/"fixtures")
        case_observation=build_report(HERE/"fixtures")
    except Exception as e: fixture_error={"stage":"fixture-catalog","type":type(e).__name__,"detail":str(e)[:120]}
    suite=unittest.defaultTestLoader.discover(str(testroot),pattern="test*.py")
    unit,unit_blocks=unit_gate(suite,REQUIRED_TEST_IDS|expected_on_disk(testroot))
    fixtures=case_observation or {}
    blocks=(["missing module: "+m for m in missing]+([fixture_error] if fixture_error else [])+unit_blocks)
    fail=bool(unit["failed"] or fixtures.get("failures"))
    result={"stage":"G1-r3 only","result":"blocked" if blocks else ("fail" if fail else "pass"),
            "machine":platform.system(),"python":platform.python_version(),
            "observed_utc":datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "blocked":blocks,"unittest":unit,"acceptance":fixtures,"provenance":provenance,
            "scope":{"passed_means":"Only frozen projections and assertions actually executed on this machine.",
                     "excluded":"No G2 interpreter, bytecode validator or budget proof; no G3 trust or real signing; no G4 release or device detection."}}
    print(json.dumps(result,ensure_ascii=True,sort_keys=True,indent=2))
    return 3 if blocks else (1 if fail else 0)
if __name__=="__main__":sys.exit(main())
