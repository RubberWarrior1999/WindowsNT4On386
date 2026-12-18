from v58_common import *

def main():
    original=ROOT/'run_native_owner_contract_batch_v58.py';source=original.read_text()
    source=source.replace('native-owner-contract-batch-resource-wait.json','native-taskgate-owner-batch-resource-wait.json')
    anchor="    assert read(OUT/'MDL-owner/host-qualification.json')['passed']";assert source.count(anchor)==1
    insertion="""    folder='taskgate-prefix/cpl0-r1'
    if not wait_resource(folder):return
    mark('RUNNING',folder)
    code=command(['taskgate_prefix_ROM_v58.py','run','cpl0-r1'],'taskgate-prefix-native-run.txt')
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT',folder)
    code=command(['analyze_taskgate_prefix_v58.py','cpl0-r1'],'taskgate-prefix-native-analysis.txt')
    if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',folder,exit_code=code);return
    if not read(OUT/'taskgate-prefix/cpl0-r1-analysis.json')['passed']:
        mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',folder);return
    mark('COMPLETED_JOB',folder)
"""
    source=source.replace(anchor,insertion+anchor);path=ROOT/'run_native_taskgate_owner_batch_v58.py';compile(source,str(path),'exec');put(path,source.encode())
    previous=OUT/'native-contract-execution-queue.json';plan=read(previous);emit('native-contract-execution-queue-v2-preserved.json',plan)
    plan.update(time_UTC=utcnow(),next_coordinator=str(path.relative_to(ROOT)),next_coordinator_sha256=sha(path),
        prior_unexecuted_batch_source_preserved_sha256=sha(original),
        jobs=['ENTER20 candidate-only NT4 TF','Own-stack NT4 argument AV original/ENTER20/zero23','CPL0 nonempty taskgate consumer and task-return24cases','Owner/legacy native gates17','Owner observer32call neutrality twin','New MDL owner observation64rounds'],
        taskgate_component_not_actual_NT4_NMI_cert=True)
    mutable('native-contract-execution-queue.json',plan)
    print('Latest native queue prepared only, now includes24case CPL0 task-gate recovery; no new worker launched',flush=True)

if __name__=='__main__':main()
