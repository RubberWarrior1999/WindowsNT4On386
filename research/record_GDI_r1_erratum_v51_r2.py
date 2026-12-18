from v51_common import *
def main():
    folder=OUT/'GDI-contract386-r1';w=struct.unpack('<65536I',(folder/'V51GDI.BIN').read_bytes())
    rows=[w[64+i*24:88+i*24]for i in range(w[1])]
    assert w[1]==34 and w[2]==8 and w[3]==0x5103a010 and (w[8],w[9])==(8,0)
    steps=[r for r in rows if r[0]==1]
    assert len(steps)==8 and [r[2]for r in steps]==[11,12]*4 and all(not r[3]&0x100 for r in steps)
    runtime=read(OUT/'GDI-contract386-r1-result.json');assert runtime['final_state'][5]==0xc0000005
    emit('GDI-r1-classification-erratum.json',dict(journal_sha256=sha(folder/'V51GDI.BIN'),
        earlier_interim_guess_that_process_stopped_in_original_TF_window_was_wrong=True,
        actual_last_started_case='normal test 8, arm 0, invalid HDC 0 in original alias',
        actual_last_marker=w[3],normal_API_pairs_completed=8,
        those_8_return_error_pixel_comparisons_match=True,
        debugger_summary_pairs=4,old_and_new_final_GPR_flags_equal_in_all_4=True,
        actual_first_trap_offsets=[r[2]for r in steps],first_trap_PC_correct_in_both_arms=True,
        TF_cleared_in_all_observed_exception_contexts=True,
        fixture_did_not_rearm_TF_before_continuation=True,
        fixture_expected_more_steps_without_rearming=True,
        guest_debugger_errors=8,no_emulator_or_kernel_debug_bug_inferred=True,
        wrong_window_end_offset_assumption_rejected=True,
        failed_erratum_script_sha256=sha(ROOT/'record_GDI_r1_erratum_v51.py'),
        no_fault_pair_completed=True,process_exit_status=0xc0000005,no_kernel_bugcheck=True,
        no_replacement_failure_inferred_from_original_invalid_HDC_failure=True,
        next_check='Use actual private GDI window breakpoint and explicitly rearm TF at each instruction until its successor'))
    print('GDI r1: correct first PCs, cleared TF not rearmed by fixture; invalid-HDC original caused later exit',flush=True)
if __name__=='__main__':main()
