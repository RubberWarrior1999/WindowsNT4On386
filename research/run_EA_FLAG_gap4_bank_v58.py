"""One diskless new-candidate coordinator, independent of failed kernel TF harness."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess


def main():
    prior=read(OUT/'post-owner-r2-optimization-resource-wait.json');assert prior['state']=='STOPPED_RUNTIME_REVIEW_NO_REPLAY'
    assert not psutil.pid_exists(prior['PID'])or abs(psutil.Process(prior['PID']).create_time()-prior['process_birth'])>.1
    for p in OUT.glob('*resource-wait*.json'):
        assert read(p).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    accepted=read(OUT/'atomic-EA-PIT/qualification/r1-analysis.json');assert accepted['qualification_pass']
    original=read(OUT/'atomic-EA-PIT/qualification/predeclared.json')['body_hashes'][0]
    new=read(OUT/'atomic-EA-FLAG-gap4-PIT/qualification/predeclared.json');assert new['body_hashes'][0]==original
    assert new['expected_records']==4 and all(r['variant']==1 for r in new['rows'])
    emit('atomic-EA-FLAG-gap4-PIT/reference-functional-controls-reused.json',dict(time_UTC=utcnow(),reference_analysis_sha256=sha(OUT/'atomic-EA-PIT/qualification/r1-analysis.json'),
        exact_original_unit_sha256=original,prior_original_four_seed_controls_passed=True,reference_functional_cases_not_replayed=True,
        new_timing_controls_required_for_new_combined_candidate=True,independent_of_TF_harness_failure=True))
    status='EA-FLAG-gap4-resource-wait.json';assert not(OUT/status).exists();birth=psutil.Process().create_time()
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC'])
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as f:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=f,stderr=subprocess.STDOUT)
    for kind in ['qualification','measurement']:
        folder='atomic-EA-FLAG-gap4-PIT/'+kind+'/r1';assert not(OUT/folder).exists();previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',folder);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return
            active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active,transient_unknown=unknown)
            if not active:break
            if active!=previous:print('Combined new XADD bank waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',folder)
        code=command(['EA_FLAG_gap4_PIT_v58.py','run',kind,'r1'],'EA-FLAG-gap4-'+kind+'-run.txt')
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',folder)
        code=command(['analyze_EA_FLAG_gap4_PIT_v58.py',kind,'r1'],'EA-FLAG-gap4-'+kind+'-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',folder,exit_code=code);return
        analysis=read(OUT/'atomic-EA-FLAG-gap4-PIT'/kind/'r1-analysis.json')
        if kind=='qualification':assert analysis['qualification_pass']
        else:
            positive=all(c['whole_service_fixture_saving_gate_passed']for c in analysis['cells'])
            emit('atomic-EA-FLAG-gap4-PIT/measured-gate-outcome.json',dict(time_UTC=utcnow(),positive=positive,
                analysis_sha256=sha(OUT/'atomic-EA-FLAG-gap4-PIT/measurement/r1-analysis.json'),not_sum_of_independent_gains=True,no_automatic_admission=True))
            mark('COMPLETED',folder,positive_timing=positive);print('EA+FLAGS gap4 original87/candidate87 timing gate',positive,flush=True)


if __name__=='__main__':main()
