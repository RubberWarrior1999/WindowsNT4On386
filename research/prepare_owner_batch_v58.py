from v58_common import *

def main():
    original=ROOT/'run_native_contract_batch_v58.py';source=original.read_text()
    source=source.replace('native-contract-batch-resource-wait.json','native-owner-contract-batch-resource-wait.json')
    source=source.replace('MDL-identity','MDL-owner').replace('identity_diag_ROM_v58.py','identity_owner_ROM_v58.py').replace('analyze_identity_calibration_v58.py','analyze_owner_calibration_v58.py')
    anchor="""    mark('COMPLETED'if qualified else'STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',identity_observer_qualified=qualified)
    print('Native contract batch closed; no system candidate automatically admitted',qualified,flush=True)"""
    assert source.count(anchor)==1
    source=source.replace(anchor,"""    if not qualified:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',owner_observer_qualified=False);return
    name='MDL-owner386-r1';assert not(OUT/name).exists()
    if not wait_resource(name):return
    mark('RUNNING',name,owner_observer_qualified=True)
    code=command(['run_guest_owner_v58.py','--name',name,'--lab','MDL-owner-lab-r1','--journal','V57MDL.BIN','--seconds','900','--display','s3','--vm-from',str(WORK),
        '--observer','owner58','--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--phase-targets',str(OUT/'MDL-owner/targets.txt'),'--watch-diagnostic'],name+'-run.txt')
    result=OUT/(name+'-result.json')
    if not result.exists()and(OUT/name).exists()and not LOCK.exists():emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_functional_completion_claim=True))
    if result.exists():
        mark('SEALING_CLOSED_WORK',name,run_exit_code=code)
        c=command(['checkpoint_private_v58.py',name,str(WORK)],name+'-delta.txt')
        if c:mark('STOPPED_CHECKPOINT_REVIEW',name,exit_code=c);return
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',name,exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT',name)
    c=command(['analyze_MDL_owner_v58.py',name],name+'-analysis.txt')
    if c:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=c);return
    passed=read(OUT/(name+'-analysis.json'))['functional_workload_pass']and read(OUT/(name+'-identity-coverage.json'))['passed']
    mark('COMPLETED'if passed else'STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',name,owner_observer_qualified=True)
    print('Native contracts and separate-owner observation batch closed; no system candidate automatically admitted',passed,flush=True)""")
    path=ROOT/'run_native_owner_contract_batch_v58.py';compile(source,str(path),'exec');put(path,source.encode())
    emit('native-contract-execution-queue.json',dict(time_UTC=utcnow(),next_coordinator=str(path.relative_to(ROOT)),next_coordinator_sha256=sha(path),
        prior_unexecuted_batch_source_preserved_sha256=sha(original),old_batch_not_to_be_launched=True,
        prerequisites=['Current ENTER semantic coordinator closed','Flat primitive checks and CPU qualification pass','No active coordinator/sharedlock/emulator'],
        jobs=['ENTER20 candidate-only NT4 TF','Own-stack native argument AV original/ENTER20/zero23','Owner/legacy native gates17','Owner observer32call neutrality twin','New MDL owner observation64rounds'],
        native_latest_start_UTC=read(OUT/'session.json')['latest_native_start_UTC'],
        all_OS_jobs_seal_closed_disk_delta_before_next=True,no_automatic_replay_on_failure=True,
        no_new_coordinator_started_by_preparer=True))
    print('Next batch versioned and prepared only:ENTER TF,argument AV,owner native qualification,then separate-owner observation',flush=True)

if __name__=='__main__':main()
