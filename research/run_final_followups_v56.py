"""Single sequential continuation after Try completed: new PIT, direct windows, paint diagnostic."""
from v56_common import *
import psutil,time,subprocess

def main():
    assert read(OUT/'Try-assist386-r1-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'Try-assist386-r1-analysis.json')['functional_pass']
    status='final-followups-resource-wait.json';assert not(OUT/status).exists();birth=psutil.Process().create_time()
    close=datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC']);delta=__import__('datetime').timedelta
    jobs=[dict(name='native-math-PIT386-r1',folder='native-math-PIT-r2/native-math-PIT386-r1',latest=close-delta(minutes=5),
        run=['native_math_PIT_r2_v56.py','run','native-math-PIT386-r1'],analyze=['analyze_native_math_PIT_r2_v56.py','native-math-PIT386-r1']),
        dict(name='CAS-window386-r1',folder='CAS-window386-r1',latest=close-delta(minutes=20),lab='CAS-window-lab-r1',journal='V56CAS.BIN',analyze=['analyze_CAS_window_profile_v56.py','CAS-window386-r1']),
        dict(name='paint-diagnostic386-r1',folder='paint-diagnostic386-r1',latest=close-delta(minutes=20),lab='paint-diagnostic-lab-r3',journal='V56PNT.BIN',analyze=['analyze_paint_diagnostic_v56.py','paint-diagnostic386-r1'])]
    completed=[]
    def mark(state,job,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,job=job['name'],active_folder=job['folder'],
        latest_start_UTC=job['latest'].isoformat(),completed_jobs=completed,foreign_processes_modified=False,**extra))
    def execute(args,logname):
        with(OUT/logname).open('x',encoding='utf-8')as log:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    for index,job in enumerate(jobs):
        assert not(OUT/job['folder']).exists();previous=None
        while True:
            if datetime.now(timezone.utc)>=job['latest']:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',job,remaining_jobs=[j['name']for j in jobs[index:]]);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_APPEARED',job);return
            active=[]
            for p in psutil.process_iter(['pid','name']):
                try:
                    if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
                except(psutil.NoSuchProcess,psutil.AccessDenied):pass
            mark('WAITING_RESOURCE'if active else'STARTING',job,emulators=active)
            if not active:break
            if active!=previous:print('New final job waits:',job['name'],active,'; foreign processes unchanged',flush=True);previous=active
            time.sleep(20)
        mark('RUNNING',job);print('Starting new',job['name'],flush=True)
        if 'run'in job:args=job['run']
        else:
            code=execute(['verify_integrity_v56.py',job['name']+'-pre-integrity.json'],job['name']+'-pre-integrity-log.txt')
            if code:mark('STOPPED_INTEGRITY_REVIEW_REQUIRED',job,exit_code=code);return
            args=['run_guest_r2_v56.py','--name',job['name'],'--lab',job['lab'],'--journal',job['journal'],'--seconds','900','--display','s3','--vm-from',str(WORK),
                '--observer','v55','--aggregate-targets','CAS-window-targets.txt','--phase-targets','stock-init-event-targets.txt','--watch-diagnostic']
        code=execute(args,job['name']+'-coordinator-run.txt')
        if code:mark('STOPPED_WITH_EVIDENCE_NO_AUTOMATIC_RETRY',job,exit_code=code);return
        if 'lab'in job:
            code=execute(['checkpoint_private_v56.py',job['name'],str(WORK)],job['name']+'-coordinator-checkpoint.txt')
            if code:mark('STOPPED_CHECKPOINT_REQUIRED',job,exit_code=code);return
        code=execute(job['analyze'],job['name']+'-coordinator-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',job,exit_code=code);return
        if job['name']=='CAS-window386-r1'and not read(OUT/(job['name']+'-analysis.json'))['functional_pass']:
            mark('STOPPED_FUNCTIONAL_REVIEW_REQUIRED',job);return
        completed.append(job['name']);mark('JOB_COMPLETE',job);print('New job closed and analyzed:',job['name'],flush=True)
    mark('COMPLETED',jobs[-1]);print('All final followups closed; no further automatic jobs',flush=True)

if __name__=='__main__':main()
