"""Classify retained failures without relaxing or rewriting the original oracle."""
from v58_common import *
import build_rva_profiler_v32 as builder

def main():
    path=OUT/'ENTER-semantics/primitive386-r1-analysis.json';r=read(path);plan=read(OUT/'ENTER-semantics/predeclared.json');rows=[]
    for c in r['rows']:
        spec=plan['cases'][c['id']];raw=c['raw_record'];expected=int(c['expected_final_flags'],16)
        rows.append(dict(id=c['id'],version=c['version'],family=c['family'],original_all_checks_pass=c['passed'],
            failed_original_checks=[k for k,v in c['checks'].items()if not v],
            final_FLAGS=raw[24],expected_FLAGS=expected,FLAGS_xor=raw[24]^expected,
            RF_only_final_FLAGS_difference=(raw[24]^expected)==0x10000,
            fault_PC=raw[5],predeclared_fault_PC=spec['expected_first_fault_PC'],fault_ESP=raw[7],fault_EBP=raw[8],fault_FLAGS=raw[9],
            completed_GPR_frame_and_selectors_match=all(c['checks'][k]for k in ['GPRs','saved_frame','selectors','completion_PC'])))
    observed=r['rows'][5];assert observed['observed_fault_PC']==0x14204 and observed['expected_fault_PC']==0x14200
    assert all(x['RF_only_final_FLAGS_difference']for x in rows[4:])and all(x['original_all_checks_pass']for x in rows[:4])
    current_sources=[]
    for name in ['386.c','x86_ops_stack.h','x86seg_2386.c','x86seg.c']:
        p=builder.SOURCE/'src/cpu'/name;put(OUT/'ENTER-semantics/source-observations'/name,p.read_bytes());current_sources.append(dict(path=str(p),sha256=sha(p)))
    historical=ROOT/'performance-v46/RF-analysis.json'
    emit('ENTER-semantics/primitive386-r1-failure-classification.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_analysis_sha256=sha(path),plan_sha256=sha(OUT/'ENTER-semantics/predeclared.json'),rows=rows,
        complete_cases=8,original_full_pass_count=4,flat_and_valid_expand_down_cases_pass=True,
        expanded_down_allocation_check='ENTER executed the allocation and faulted at its followingPUSH(14204), not at ENTER(14200) as predeclared from Intel386 stack-limit semantics.',
        RF='All four repaired-fault cases retainRF in the final INT80 frame after intervening successful ordinary instructions, in both original and ENTER versions.',
        all8_completed_GP_frames_match_but_not_unconditional_architecture_certificate=True,
        RF_failure_not_reclassified_as_permitted_debug_step_count_difference=True,
        historical_RF_limitation_reference=dict(path=str(historical.relative_to(ROOT)),sha256=sha(historical),scope='EarlierAm386 exec386_2386 RF limitation, different executable; not silently transferred as this newfault certificate.'),
        current_source_observations=current_sources,source_tree_is_actual_profiler_builder_tree=True,
        later_source_text_not_assumed_exact_compiled_input_of_sealed_executable=True,
        unchanged_references_and_normal_flat_PIT_not_invalidated_solely_by_offdomain_gap=True,
        no_old_results_criteria_or_CPU_executable_modified=True,no_replay=True,no_general_ENTER_SS_or_RF_recovery_admission=True,
        primary_sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_08.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/s12_03.htm']))
    print('Retained ENTER result classified:4/8fullpass,sharedRF fault limitation,oneENTERallocation-check gap; no criteria relaxed',flush=True)

if __name__=='__main__':main()
