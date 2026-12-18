from v51_common import *

def main():
    timing=read(OUT/'AddRef-controlled-timing.json')
    life=read(OUT/'SHELL-real-lifecycle-analysis.json')
    faults=read(OUT/'AddRef-exception386-r2-exception-analysis.json')
    guard=next(p for p in faults['pairs']if p['test']=='guard-retry')
    assert guard['normal_return_and_count_match']
    assert {'EAX','ESP','access_kind'}<=set(guard['raw_context_differences'])
    emit('AddRef-admission-decision.json',dict(
        decision='REJECT_UNCONDITIONAL_SEVEN_BYTE_REWRITE',
        scope='SHELL32 AddRef RVA 0x2904 replacement of the push/call window by MOV ECX,ESI; LOCK ADD [ECX],1',
        timing_evidence_sha256=sha(OUT/'AddRef-controlled-timing.json'),
        real_lifecycle_evidence_sha256=sha(OUT/'SHELL-real-lifecycle-analysis.json'),
        raw_exception_evidence_sha256=sha(OUT/'AddRef-exception386-r2-exception-analysis.json'),
        normal_owned_reference_and_large_timing_results_retained=True,
        actual_386_guard_retry_counterexample=guard,
        counterexample_is_controlled_memory_fixture_not_real_SHELL_heap_object=True,
        rejection_reason='Unconditional rewrite lacks raw synchronous exception-context equivalence; actual guard retry exposes different EAX, ESP and access classification',
        changed_TF_instruction_sequences_are_not_this_rejection_reason=True,
        existing_Performance_profile_did_not_admit_arbitrary_SEH_context_changes=True,
        restricted_real_heap_domain='PENDING: prove guard/fault exclusion through all allocation generations, paging, protection and observers, or supply equivalent recovery without altering general SEH/debug',
        no_fault_exclusion_inferred_from_finite_RW_heap_observations=True,
        completed_exception_cases=faults['completed_cases'],exception_suite_complete=False,
        original_readonly_case_terminated_diagnostic=True,
        original_exit_status='0xC000001D',
        original_failure_is_not_a_native_patch_failure=True,
        missing_noaccess_pair_not_filled=True,
        system_optimization_integrated=False,bytes_certified_for_system_patch=0,
        next_priority='Independent arithmetic GDI function, DirectDraw/IME, original Street Chaves; do not keep repeating this known counterexample'))
    print('AddRef: reject unconditional seven-byte rewrite; normal lifetime and large model saving remain valid separate results',flush=True)

if __name__=='__main__':main()
