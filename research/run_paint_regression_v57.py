"""One sequential coordinator for the unexecuted r3; no automatic replay."""
from v57_common import *
import psutil,subprocess,time


def main():
    plan=read(OUT/'paint-regression-execution-plan.json');assert read(OUT/'paint-startup-resource-wait.json')['state']=='COMPLETED'
    name='paint-regression386-r1';status='paint-regression-resource-wait.json';assert not(OUT/status).exists()
    assert not(OUT/name).exists();birth=psutil.Process().create_time();latest=datetime.fromisoformat(plan['latest_start_UTC'])
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=name,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    previous=None
    while True:
        if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED');return
        if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW_REQUIRED');return
        active=[]
        for p in psutil.process_iter(['pid','name']):
            try:
                if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
            except(psutil.NoSuchProcess,psutil.AccessDenied):pass
        mark('WAITING_RESOURCE'if active else'STARTING',emulators=active)
        if not active:break
        if active!=previous:print('Paint priority waits; foreign emulators untouched:',active,flush=True);previous=active
        time.sleep(30)
    args=['run_guest_v57.py','--name',name,'--lab',plan['lab'],'--journal',plan['journal'],'--seconds','900',
        '--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets',plan['aggregate_targets'],
        '--phase-targets',plan['phase_targets'],'--watch-diagnostic']
    mark('RUNNING');print('Starting targeted corrected paint and private-DIB regression in fresh v57 cohort',flush=True)
    with(OUT/'paint-regression-run.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if not(OUT/(name+'-result.json')).exists():
        runtime=OUT/name/'reports/run/result.json'
        if(OUT/name).exists()and not LOCK.exists():
            emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,
                runtime_result_sha256=sha(runtime)if runtime.exists()else None,
                CPU_or_functional_completion_not_claimed=True,preparation_or_partial_state_preserved=True))
    if(OUT/(name+'-result.json')).exists():
        mark('SEALING_CLOSED_WORK',run_exit_code=code)
        with(OUT/'paint-regression-delta.txt').open('x',encoding='utf-8')as log:c=subprocess.call([sys.executable,'-B','checkpoint_private_v57.py',name,str(WORK)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if c:mark('STOPPED_CHECKPOINT_REVIEW_REQUIRED',exit_code=c,run_exit_code=code);return
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_AUTOMATIC_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'paint-regression-analysis.txt').open('x',encoding='utf-8')as log:c=subprocess.call([sys.executable,'-B','analyze_paint_regression_v57.py',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if c:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=c);return
    mark('COMPLETED');print('Startup control completed, delta sealed and diagnostic analyzed; no automatic next VM',flush=True)


if __name__=='__main__':main()
