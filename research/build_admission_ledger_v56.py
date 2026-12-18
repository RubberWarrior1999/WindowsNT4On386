"""Evidence inventory and admission decisions, never a proof/test replay."""
from v56_common import *

INPUTS=[
('AddLargeStatistic','native-contracts/AddLargeStatistic-independent-oracle.json','cases',512),
('Three FLAGS/PFN component pairs','FLAGS-PIT/independent-byte-qualification.json','states',1536),
('Six arithmetic FLAGS component','FLAGS-six/contract.json','independent_states',512),
('NTDLL Leave normal','NTDLL/RtlLeave-independent-byte-oracle.json','cases',512),
('NTDLL Enter free/recursive','NTDLL/RtlEnter-independent-byte-oracle-r2.json','cases',512),
('Five scalar workers','scalar-workers/independent-byte-oracle.json','cases',1280),
('Resident PrepareWrite fast','PrepareWrite/fast-independent-byte-oracle.json','cases',256),
('Five full scalar normal compositions','scalar-composition/independent-byte-oracle.json','cases',1280),
('Compare64 exact pointer aliases','Compare64-alias/independent-byte-oracle.json','cases',512),
('Try first fragment EXCLUDES actual ESP=EBP','NTDLL-Try/worker-independent-byte-oracle.json','cases',256),
('Try actual unified trap/scratch','NTDLL-Try/worker-independent-byte-oracle-r2.json','cases',256),
('Common return until before IRETD','common-return/independent-byte-oracle.json','cases',256),
('PrepareWrite guard classification','PrepareWrite-guard/independent-byte-oracle.json','cases',680),
('Context LEA window pair','context-LEA/independent-byte-oracle.json','cases',512),
('Context LEA PIT wrappers','LEA-context-PIT/byte-qualification-link.json','wrapper_pair_cases',64),
('Reference complete private fast service','private-fast-service/independent-byte-oracle.json','cases',512),
('K32 private fast bridge suffix','private-fast-service/K32-suffix-independent-byte-oracle.json','cases',512),
('Staged private fast PFN complete normal','fast-PFN/independent-byte-oracle.json','cases',512),
('Private PFN rejected paired inputs','fast-PFN/rejection-pair-summary.json','paired_cases',256),
('PFN PIT component','fast-PFN/component-qualification.json','cases',256),
('Public native fallback prefix paired inputs','fast-PFN/public-fallback-preservation.json','paired_byte_cases',128),
('Compact LEA complete helper fast','context-LEA/full-fast-independent-byte-oracle.json','cases',256),
('Three actual K32 XADD workers','XADD/actual-worker-independent-byte-oracle.json','cases',768)]


def main():
    inputs=[]
    for name,path,key,count in INPUTS:
        assert read(OUT/path)[key]==count,(path,key)
        inputs.append(dict(name=name,path=path,sha256=sha(OUT/path),count_field=key,logical_input_cases=count))
    assert sum(r['logical_input_cases']for r in inputs)==12136
    def evidence(paths):return[dict(path=p,sha256=sha(OUT/p))for p in paths]
    variants=[
        dict(name='CPU cache',decision='NOT_ADMITTED_UNCONDITIONALLY',component_cycles_saved=60.0007,cold_penalty_cycles=33.9985,
             constraints=['watchpoint0to1','writer_alias_publication_lifetime','necessary_versioned_debug_and_fault_consumers','integrated_measurement'],parent_evidence='performance-v55/admission-ledger-r2.json'),
        dict(name='AddLarge argument reload removal',decision='NOT_ADMITTED_UNCONDITIONALLY',component_cycles_saved=3.9981,potential_code_bytes=3,
             constraints=['watchpoint2to1','argument_intervention_negative','necessary_debug_fault_consumers','layout_and_integration'],evidence=evidence(['existing-candidates/AddLarge-argument-intervention.json'])),
        dict(name='PFN AND16 same CMP',decision='REJECTED_COMPONENT_BENEFIT_ABSTRACT_NMI_SCOPE_RETAINED_NOT_NATIVE_NT4_TEST',component_cycles_saved=-2.001116,potential_code_bytes=1,
             evidence=evidence(['PFN-word/normal-contract.json','PFN-word/NMI-residual-counterexample.json','native-NMI/ALCANCE-Y-CORRECCION-ES.md','FLAGS-PIT-r2/compact-summary.json'])),
        dict(name='Five arithmetic FLAGS LAHF SAHF',decision='COMPONENT_BENEFIT_ONLY_NOT_ADMITTED',component_cycles_saved=2.999628,potential_code_bytes=0,
             constraints=['AH_live','OF_not_restored','IF_control_not_restored','stack_residual_fault_debug_NMI','no_active_eligible_site_frequency'],evidence=evidence(['FLAGS-PIT-r2/compact-summary.json','FLAGS/native-save-window-contracts.json'])),
        dict(name='PUSHF POPF16',decision='REJECTED_COMPONENT_BENEFIT',component_cycles_saved=-4.002232,potential_code_bytes=-2,
             constraints=['residual_stack_and_full_FLAGS_scope'],evidence=evidence(['FLAGS-PIT-r2/compact-summary.json'])),
        dict(name='Six arithmetic FLAGS LAHF SETO ADD SAHF',decision='REJECTED_COMPONENT_BENEFIT',component_cycles_saved=-2.999628,potential_code_bytes=-5,
             constraints=['AX_scratch_and_control_flags','residual_stack_fault_debug_NMI'],evidence=evidence(['FLAGS-six/contract.json','FLAGS-PIT-r2/compact-summary.json'])),
        dict(name='Context base LEA reuse',decision='REJECTED_TIMING_GATE_NO_DETECTABLE_CYCLE_GAIN',component_cycles_saved=0.0,potential_code_bytes=3,
             constraints=['EDI_intervention_negative','fetch_interior_layout_consumers','MM_call_paths_outside_fast_domain'],
             evidence=evidence(['context-LEA/full-helper-manifest.json','context-LEA/full-fast-normal-contract.json','context-LEA/full-fast-independent-byte-oracle.json','native-math-PIT-r2/compact-summary.json'])),
        dict(name='Private fast CAS PFN mask removal',decision='COMPONENT_BENEFIT_NOT_ADMITTED_ARCHITECTURAL_OBLIGATIONS_OPEN',component_cycles_saved=2.005208,
             high_valid_stratum_component_cycles_about=4,potential_code_bytes=6,staged_only=True,
             constraints=['abstract_same_stack_NMI_negative_not_selected_NT4_route','native_NMI_taskgate_context_and_required_consumers_unclosed','physical_translation_alias_and_lifetime','fetch_fault_debug_and_layout','whole_service_and_integrated_measurement'],
             evidence=evidence(['fast-PFN/candidate-manifest.json','fast-PFN/full-normal-contract.json','fast-PFN/rejection-pair-summary.json','fast-PFN/data-trace-normal.json','fast-PFN/data-trace-rejection.json','fast-PFN/public-fallback-preservation.json','fast-PFN/NMI-residual-counterexample.json','native-NMI/taskgate-source-binding.json','native-NMI/ALCANCE-Y-CORRECCION-ES.md','native-math-PIT-r2/compact-summary.json']))]
    normal=[('AddLargeStatistic','native-contracts/AddLargeStatistic-UP-normal.json'),('NTDLL Leave','NTDLL/RtlLeave-fast-recursive-r2-regions.json'),
        ('NTDLL Enter','NTDLL/RtlEnter-free-recursive-normal.json'),('Resident PrepareWrite','PrepareWrite/fast-normal-contract-r5.json'),
        ('Selected scalar composition','scalar-composition/normal-summary.json'),('Compare64 pointer alias partitions','Compare64-alias/summary.json'),
        ('Try actual worker','NTDLL-Try/worker-normal-contract-r2.json'),('Common return before IRETD','common-return/normal-contract.json'),
        ('PrepareWrite guard policy','PrepareWrite-guard/policy-contract.json'),('Reference private service','private-fast-service/full-normal-contract.json'),
        ('Private K32 suffix','private-fast-service/K32-suffix-contract.json'),('Actual K32 XADD workers','XADD/actual-worker-normal-contract.json'),
        ('Positive MDL request/header capacity composition','MDL/positive-capacity-composition.json')]
    parent=read(ROOT/'performance-v55/admission-ledger-r2.json')
    emit(sys.argv[1]if len(sys.argv)>1 else'admission-ledger.json',dict(updated_UTC=utcnow(),status='RESEARCH_EVIDENCE_CURRENT_NOT_GLOBAL_ARCHITECTURAL_CERTIFICATE',
        parent_ledger_sha256=sha(ROOT/'performance-v55/admission-ledger-r2.json'),parent_original_normal_families_reused=parent['normal_original_function_families'],
        parent_1504_oracle_cases_reused=True,normal_domain_evidence=[dict(name=n,**evidence([p])[0])for n,p in normal],
        new_offline_logical_input_inventory=inputs,new_offline_logical_input_total=12136,
        counts_span_fragments_guards_components_and_functions_not_global_system_cases=True,
        artificial_capture_fixture_cases_separate=5,adversarial_paired_cases_separate=2,
        native_CPU_fault_cases_separate=10,new_PIT_samples=2304,parent_PIT_samples_reused=1152,
        private_Windows_API_capture_cases=80,Try_explicit_calls=96,CAS_direct_explicit_calls=1024,
        direct_CAS_frequency=evidence(['CAS-window-direct-frequency-summary.json']),
        XADD_dispatch_binding=evidence(['XADD/dispatch-source-binding-r2.json']),
        variants=variants,parent_rejections_unchanged=[v['name']for v in parent['variants']if v['decision'].startswith('DO_NOT_BUILD')],
        eligible_binary_optimization_set=[],new_admitted=0,new_integrated=0,actual_code_bytes_recovered=0,integrated_speedup_measured=False,new_ISOs=0,
        all_unclosed_selection_variables_zero=True,no_cross_cohort_cost_sum_or_invented_coefficients=True,
        scope_documents=evidence(['MEMORY-MODEL-SCOPE-ES-r2.md','PRINCIPIOS-ARQUITECTONICOS-ES-r2.md','MDL/OWNERSHIP-AND-COMPOSITION-ES.md','native-NMI/ALCANCE-Y-CORRECCION-ES.md']),
        scope_revisions=evidence(['scope-document-revisions.json']),
        native_NMI_binding=evidence(['native-NMI/taskgate-source-binding.json']),
        selected_exception_frontiers=evidence(['exception-frontiers/source-binding.json']),
        unchanged_profile_contract=evidence(['profile-contract-continuity.json']),
        staged_representation_obligations=evidence(['staged-representation-obligations.json']),
        paint_diagnostic_state='NOT_STARTED_RESOURCE_WINDOW_CLOSED',
        original_paint_global_failure_retained=evidence(['paint-negative-static-scope.json']),
        abstract_same_stack_NMI_negative_not_actual_NT4_delivery_or_recovery_certificate=True,
        Performance_R53_and_Strict_unchanged=True,no_blanket_claim_all_bounded_versioned_domains_impossible=True,
        formal_replay_exception_preserved='PrepareWrite/attempt-history.json:15 accepted formal queries accidentally replayed once',
        no_accepted_CPU_PIT_Windows_replay=True))
    print('Admission ledger:12136 scoped offline inputs;2304 new PIT samples; eligible set empty; no integration',flush=True)


if __name__=='__main__':main()
