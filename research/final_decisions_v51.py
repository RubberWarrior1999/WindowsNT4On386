from v51_common import *

def main():
    gdi=read(OUT/'GDI-admission-decision.json');add=read(OUT/'AddRef-admission-decision.json')
    imm=read(OUT/'installed-IMM-provider-analysis.json')
    for row in imm['exports']:
        ops=row['instructions'];assert ops[0]['bytes']=='6a78'and ops[1].get('import')=='KERNEL32.dll!SetLastError'and ops[2]['bytes']=='33c0'and ops[3]['asm'].startswith('ret')
    emit('COMCTL-installed-provider-decision.json',dict(
        decision='Current installed IMM provider cannot supply a nonzero context through its normal exports',
        provider_sha256=imm['binary_sha256'],checked_exports=len(imm['exports']),
        ImmGetContext_and_ImmCreateContext_always_return_zero_after_SetLastError120=True,
        function_bodies_have_no_conditional_branch=True,
        this_is_current_image_specific_not_all_NT4_editions=True,
        target_COMCTL_global_unreachability_not_proved=True,
        no_IME_install_or_branch_forcing_performed=True))
    emit('admission-matrix.json',dict(
        AddRef=dict(decision=add['decision'],system_admitted=False,
            actual_guard_counterexample_scope='controlled memory fixture, not a real SHELL heap object',
            real_heap_fault_exclusion_still_unproved=True),
        GDI=dict(decision=gdi['decision'],local_normal_relation_proved=True,observed_API_faults_debugger_passed=True,
            system_admitted=False,open=gdi['unresolved']+[
                'No universal fetch/page-protection or mapping-epoch recovery certificate',
                'Functional debugger evidence is within the qualified emulated model, not physical-hardware conformity']),
        selected_native_consumers=dict(count=3,existing_catalog=17,normal_relations_proved=3,
            decisions=['PENDING_OBJECT_LIFETIME_AND_RECOVERY']*3,system_admitted=0),
        COMCTL=dict(decision='PENDING_CURRENT_PROVIDER_LIMITATION',cold_target_entries=0),
        DDRAW=dict(decision='FUNCTIONAL_WORKLOAD_PASSED_TARGET_REACHED',blits=216,cold_target_entries=12,system_admitted=False),
        StreetChaves=dict(decision='ORIGINAL_PROCESS_PREREQUISITE_DIALOG_OBSERVED_GAMEPLAY_NOT_CONFIRMED',
            original_files_verified=355,observed_dialog='Necessary since DirectX 6.',
            missing_specific_API_or_interface_not_identified_by_dialog_alone=True,
            native_486_result_not_transferred_to_386=True,
            prelogon_primary_desktop_capture_limitation=True,
            prepared_386_launch_only_not_run=True,
            prepared_followup_reason='Resolve the existing prerequisite/desktop block before another CPU-only attempt; no new media or gate bypass'),
        RF=dict(decision='LOCAL_HISTORICAL_SCOPE_RETAINED',new_global_RF_certificate=False,
            v49_package_validation_is_reproduction_not_architectural_conformity=True,
            v49_RF_discrepancies_preserved=True),
        system_optimizer_changes_integrated=0,new_definitive_ISOs=0,
        patched_system_hour_shutdown_reboot_persistence_campaign=False,
        all_negative_and_incomplete_evidence_retained=True))
    print('Final decisions recorded: zero system admissions; scoped GDI proofs/tests and new DD coverage retained',flush=True)

if __name__=='__main__':main()
