"""One current-session coordinator, two new independent jobs, no foreign process changes."""
from v56_common import *
import psutil,time,subprocess

def main():
    status='cpu-followups-resource-wait.json';assert not(OUT/status).exists()
    assert read(OUT/'native-fault-frontiers386-r1-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'sync-profile/raw-capture-byte-qualification-r2.json')['snapshot_captures_actual_changed_callee_values_not_harness_seeds']
    assert read(OUT/'FLAGS-PIT-r2/byte-qualification-link.json')['passed']
    birth=psutil.Process().create_time();close=datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])
    jobs=[dict(name='FLAGS-PIT386-r1',folder='FLAGS-PIT-r2/FLAGS-PIT386-r1',latest=close-__import__('datetime').timedelta(minutes=5),
        args=['flags_pit_r2_v56.py','run','FLAGS-PIT386-r1'],analyze=['analyze_FLAGS_PIT_r2_v56.py','FLAGS-PIT386-r1']),
        dict(name='sync-desktop386-r2',folder='sync-desktop386-r2',latest=close-__import__('datetime').timedelta(minutes=20),
        args=['run_guest_r2_v56.py','--name','sync-desktop386-r2','--lab','sync-desktop-lab-r2','--journal','V56S2.BIN','--seconds','900',
            '--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets','sync-profile-targets.txt','--phase-targets','stock-init-event-targets.txt','--watch-diagnostic'],
        analyze=['analyze_sync_profile_r2_v56.py','sync-desktop386-r2'])]
    completed=[]
    def mark(state,job,**extra):
        mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,job=job['name'],active_folder=job['folder'],
            latest_start_UTC=job['latest'].isoformat(),completed_jobs=completed,foreign_processes_modified=False,**extra))
    def execute(args,log):
        with log.open('x',encoding='utf-8')as output:
            child=subprocess.Popen([sys.executable,'-B']+args,cwd=ROOT,stdout=output,stderr=subprocess.STDOUT)
            return child.wait()
    for job in jobs:
        assert not(OUT/job['folder']).exists(),job['folder'];previous=None
        while True:
            if datetime.now(timezone.utc)>=job['latest']:
                mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',job);print('New job start window closed:',job['name'],flush=True);return
            if LOCK.exists():mark('STOPPED_OWN_COORDINATOR_APPEARED',job);return
            active=[]
            for p in psutil.process_iter(['pid','name']):
                try:
                    if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
                except(psutil.NoSuchProcess,psutil.AccessDenied):pass
            mark('WAITING_RESOURCE'if active else'STARTING',job,emulators=active)
            if not active:break
            if active!=previous:print('Queued',job['name'],'resource busy:',active,'; no foreign process changes',flush=True);previous=active
            time.sleep(20)
        mark('RUNNING',job);print('Starting',job['name'],'under unchanged new-session deadline',flush=True)
        code=execute(job['args'],OUT/(job['name']+'-coordinator-run.txt'))
        if code:
            mark('STOPPED_WITH_EVIDENCE_NO_AUTOMATIC_RETRY',job,exit_code=code);print('Job stopped; evidence retained:',job['name'],code,flush=True);return
        if job['name'].startswith('sync-'):
            code=execute(['checkpoint_private_v56.py',job['name'],str(WORK)],OUT/(job['name']+'-coordinator-checkpoint.txt'))
            if code:mark('STOPPED_CHECKPOINT_REQUIRED',job,exit_code=code);return
        code=execute(job['analyze'],OUT/(job['name']+'-coordinator-analysis.txt'))
        if code:mark('STOPPED_ANALYSIS_REQUIRED_NO_REPLAY',job,exit_code=code);return
        completed.append(job['name']);mark('JOB_COMPLETE',job);print('Job completed and analyzed:',job['name'],flush=True)
    mark('COMPLETED',jobs[-1]);print('All queued independent jobs closed; no further jobs scheduled',flush=True)

if __name__=='__main__':main()
