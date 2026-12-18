from v51_common import *
def main():
    prior=OUT/'AddRef-exception386-r1/reports/run/result.json';failure=read(prior)
    assert failure.get('started')and 'No unique guest RAM allocation'in failure.get('error','')
    emit('AddRef-exception386-r1-startup-negative.json',dict(result=failure,result_sha256=sha(prior),
        Windows_execution_not_certified=True,exception_samples_obtained=0,
        disks_retained=True,classified_as_host_startup_or_RAM_identification_failure=True,
        independent_diskless_ROM_control=sha(OUT/'startup-ROM-control-r1-analysis.json'),
        next_attempt_new_evidence='Bounded readiness retries and actual argv, CPU/memory-map and owned private-window diagnostics'))
    source=(ROOT/'run_guest_v51_r8.py').read_text().replace('from setup_capture_v51_r3 import setup','from setup_capture_v51_r4 import setup')
    put(ROOT/'run_guest_v51_r9.py',source.encode())
    emit('launcher-r9.json',dict(parent_sha256=sha(ROOT/'run_guest_v51_r8.py'),runner_sha256=sha(ROOT/'run_guest_v51_r9.py'),
        functional_capture_source_sha256=sha(ROOT/'setup_capture_v51_r4.py'),
        guest_or_emulator_instruction_semantics_changed=False,source_RAM_region_criterion_not_broadened=True,
        independent_ROM_control_passed=True,failed_first_capture_not_a_guest_recovery_test=True))
    print('Functional startup binding prepared; no guest instruction changes',flush=True)
if __name__=='__main__':main()
