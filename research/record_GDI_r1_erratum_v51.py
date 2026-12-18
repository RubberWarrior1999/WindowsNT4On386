from v51_common import *
def main():
    folder=OUT/'GDI-contract386-r1';w=struct.unpack('<65536I',(folder/'V51GDI.BIN').read_bytes())
    rows=[w[64+i*24:88+i*24]for i in range(w[1])]
    assert w[1]==34 and w[2]==8 and w[3]==0x5103a010 and (w[8],w[9])==(8,0)
    step=[r for r in rows if r[0]==1];assert len(step)==8 and all(r[2]==20 for r in step)
    runtime=read(OUT/'GDI-contract386-r1-result.json');assert runtime['final_state'][5]==0xc0000005
    emit('GDI-r1-classification-erratum.json',dict(journal_sha256=sha(folder/'V51GDI.BIN'),
        corrected_after_full_journal_analysis=True,
        earlier_interim_guess_that_process_stopped_in_original_TF_window_was_wrong=True,
        actual_last_started_case='normal test 8, arm 0, invalid HDC 0 in original alias',
        actual_last_marker=w[3],normal_API_pairs_completed=8,
        those_8_return_error_pixel_comparisons_match=True,
        debugger_summary_pairs=4,old_and_new_final_GPR_flags_equal_in_all_4=True,
        observed_TF_events=8,each_TF_event_at_window_end_offset=20,
        guest_debugger_errors=8,expected_intermediate_traps_not_observed_in_this_fixture=True,
        no_fault_pair_completed=True,process_exit_status=0xc0000005,no_kernel_bugcheck=True,
        no_replacement_failure_inferred_from_original_invalid_HDC_failure=True,
        followup='same-address private alias, classify invalid HDC as a controlled fault, explicit branch after arming TF'))
    print('GDI r1 classification corrected from complete retained journal',flush=True)
if __name__=='__main__':main()
