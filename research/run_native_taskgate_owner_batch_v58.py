"""Prepared next coordinator; run only after ENTER primitive coordinator is closed."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess

def main():
    assert resumption_verified();prior=read(OUT/'ENTER-semantics-resource-wait.json');assert prior['state']=='COMPLETED'
    primitive=read(OUT/'ENTER-semantics/primitive386-r1-analysis.json')
    assert primitive['completed']and primitive['CPU_expected_386DX40']and all(r['passed']for r in primitive['rows'][:4])
    status='native-taskgate-owner-batch-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*resource-wait*.json'):
        assert read(p).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder=folder,
        latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def wait_resource(folder):
        previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_REMAINING_RESOURCE_WINDOW_CLOSED',folder);return False
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return False
            active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active,transient_unknown=unknown)
            if not active:return True
            if active!=previous:print('Next native contract waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as stream:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT)
    jobs=[dict(name='ENTER-TF386-r1',lab='ENTER-TF-NT4-lab-r1',journal='V58ENT.BIN',analyzer='analyze_ENTER_TF_NT4_v58.py'),
          dict(name='prefix-argument-AV386-r1',lab='prefix-argument-AV-lab-r2',journal='V58EAV.BIN',analyzer='analyze_prefix_argument_AV_v58.py')]
    for job in jobs:
        name=job['name'];assert not(OUT/name).exists()
        if not wait_resource(name):return
        mark('RUNNING',name,job=job)
        code=command(['run_guest_v58.py','--name',name,'--lab',job['lab'],'--journal',job['journal'],'--seconds','900','--display','s3','--vm-from',str(WORK),
            '--observer','v55','--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--phase-targets',str(OUT/'prefix-argument-AV/targets.txt')if name.startswith('prefix-argument')else str(ROOT/'performance-v56/stock-init-event-targets.txt'),'--watch-diagnostic'],name+'-run.txt')
        result=OUT/(name+'-result.json')
        if not result.exists()and(OUT/name).exists()and not LOCK.exists():
            emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_measurement_or_functional_completion_claim=True))
        if result.exists():
            mark('SEALING_CLOSED_WORK',name,run_exit_code=code)
            c=command(['checkpoint_private_v58.py',name,str(WORK)],name+'-delta.txt')
            if c:mark('STOPPED_CHECKPOINT_REVIEW',name,exit_code=c);return
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',name,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',name)
        c=command([job['analyzer'],name],name+'-analysis.txt')
        if c:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=c);return
        analysis=read(OUT/(name+'-analysis.json'))
        if not analysis['passed']:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',name,analysis_sha256=sha(OUT/(name+'-analysis.json')));return
        mark('COMPLETED_JOB',name,analysis_sha256=sha(OUT/(name+'-analysis.json')))
        print('Native NT4 contract closed and disk delta verified:',name,flush=True)
    folder='taskgate-prefix/cpl0-r1'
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
    assert read(OUT/'MDL-owner/host-qualification.json')['passed']
    for kind in ['gates','twin']:
        folder='MDL-owner/calibration/'+kind+'/r1'
        if not wait_resource(folder):return
        mark('RUNNING',folder)
        code=command(['identity_owner_ROM_v58.py','run',kind,'r1'],'identity-'+kind+'-native-run.txt')
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
        mark('COMPLETED_JOB',folder)
    mark('ANALYZING_CLOSED_COHORT')
    code=command(['analyze_owner_calibration_v58.py','r1','r1'],'identity-native-analysis.txt')
    if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code);return
    qualified=read(OUT/'MDL-owner/native-qualification.json')['passed']
    if not qualified:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',owner_observer_qualified=False);return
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
    print('Native contracts and separate-owner observation batch closed; no system candidate automatically admitted',passed,flush=True)

if __name__=='__main__':main()
