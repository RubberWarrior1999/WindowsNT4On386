"""Close the censored cohort honestly before any reuse of the single working disks."""
from v55_common import *
from inspect_installed_boot import FAT16

def main():
    name='selected-route-steady386-r1';folder=OUT/name;runtime=folder/'reports/run/result.json';r=read(runtime)
    assert r['v51_diagnostic_exited_without_completion']and r['V43'][1:6]==[5559,0,0,258,259]
    assert all(int(v,16)==0 for v in r['bugcheck'])
    parent_source=ROOT/'superopt-v43/workload-lab-r5/workload43.c';assert 'WaitForSingleObject(pi.hProcess,240000)'in parent_source.read_text()
    fs=FAT16(WORK/'disk-cas-lab.img')
    try:actual=hashlib.sha256(fs.content('/WINNT/SYSTEM32/NT4PERF.DLL')).hexdigest()
    finally:fs.close()
    expected=sha(ROOT/'superopt-v43/workload-lab-r5/NT4PERF.DLL');assert actual==expected
    emit(name+'-result.json',dict(folder=str(folder),journal=None,journal_sha256=None,
        requested_journal='V55BL.BIN',journal_missing=True,CPU=r['effective_cpu_model'],CPU_requested='am386-dx40',
        diagnostic_exe_sha256=sha(OUT/'steady-route-lab-r1/U43LAB.EXE'),
        observer_sha256=sha(OUT/'aggregate-observer-r2/86Box.exe'),final_state=r['V43'][:40],bugcheck=r['bugcheck'],
        diagnostic_completed=False,system_candidate_integrated=False,
        status='CENSORED_BY_EXISTING_GUEST_PARENT_WATCHDOG',
        runtime_result_sha256=sha(runtime),guest_RAM_sha256=sha(folder/'reports/run/guest-ram.bin'),
        existing_parent_DLL_sha256=actual,parent_source_sha256=sha(parent_source),
        watchdog_guest_ms=240000,parent_wait_return=258,parent_exit_query=259,
        no_Windows_or_Interlocked_failure_inferred=True,no_foreign_process_mutations=True))
    agg=read(folder/'route-aggregates.json');assert agg['overflow']==agg['negative_body']==0
    targets={t['id']:t for t in read(OUT/'active-route-targets-r8.json')['targets']};selected=[]
    for row in agg['buckets']:
        t=targets[row['target']]
        selected.append(dict(**row,module=t['module'],RVA=t['RVA'],labels=t['labels']))
    emit(name+'-censored-analysis.json',dict(status='CENSORED_NOT_A_TEN_MINUTE_PASS',
        result_sha256=sha(OUT/(name+'-result.json')),aggregate_sha256=sha(folder/'route-aggregates.json'),
        phase_event_trace_sha256=sha(folder/'phase-and-init-events.jsonl'),rows=selected,
        phase9_endpoint_and_complete_journal_missing=True,phase10_stimulus_not_reached=True,
        last_aggregate_flush_is_a_prefix_not_complete_experiment=True,
        complete_frequency_rate_or_new_fast_path_call_balance_not_claimed=True,
        all_negative_and_partial_data_preserved=True,
        recovery='Keep the240s watchdog; predeclare120s interval plus15s settling, save partial journal at start and complete journal at end',
        existing_parent_guard_not_disabled_or_extended=True))
    print('Censored cohort closed: parent DLL exact-match,240s watchdog; no journal or ten-minute success claimed; partial counts preserved',flush=True)

if __name__=='__main__':main()
