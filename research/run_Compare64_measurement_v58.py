"""One diskless new-candidate coordinator, independent of failed kernel TF harness."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess


def main():
    for p in OUT.glob('*resource-wait*.json'):
        assert read(p).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    plan=read(OUT/'Compare64-PIT/qualification/predeclared.json');assert plan['expected_records']==12
    status='Compare64-r2-resource-wait.json';assert not(OUT/status).exists();birth=psutil.Process().create_time()
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC'])
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as f:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=f,stderr=subprocess.STDOUT)
    assert read(OUT/'Compare64-PIT/qualification/r1-analysis.json')['qualification_pass']
    for kind in ['measurement']:
        folder='Compare64-PIT/'+kind+'/r1';assert not(OUT/folder).exists();previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',folder);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return
            active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active,transient_unknown=unknown)
            if not active:break
            if active!=previous:print('Compare64 bank waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',folder)
        code=command(['Compare64_PIT_v58.py','run',kind,'r1'],'Compare64-'+kind+'-run.txt')
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',folder)
        code=command(['analyze_Compare64_PIT_v58.py',kind,'r1'],'Compare64-'+kind+'-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',folder,exit_code=code);return
        analysis=read(OUT/'Compare64-PIT'/kind/'r1-analysis.json')
        if kind=='qualification':assert analysis['qualification_pass']
        else:
            positive=all(c['whole_service_fixture_saving_gate_passed']for c in analysis['cells'])
            emit('Compare64-PIT/measured-gate-outcome.json',dict(time_UTC=utcnow(),positive=positive,
                analysis_sha256=sha(OUT/'Compare64-PIT/measurement/r1-analysis.json'),not_sum_of_independent_gains=True,no_automatic_admission=True))
            mark('COMPLETED',folder,positive_timing=positive);print('Compare64 original50/candidate47 timing gate',positive,flush=True)


if __name__=='__main__':main()
