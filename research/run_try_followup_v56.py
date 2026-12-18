"""Only new coordinator after the original two-job coordinator completed."""
from v56_common import *
import psutil,time,subprocess

def main():
    assert read(OUT/'cpu-followups-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'Try-profile-predeclared-r2.json')['no_retrospective_change_to_full_profile_result_or_integration_gates']
    status='Try-assist386-r1-resource-wait.json';assert not(OUT/status).exists();assert not(OUT/'Try-assist386-r1').exists()
    birth=psutil.Process().create_time();latest=datetime.fromisoformat(read(OUT/'Try-profile-predeclared-r2.json')['latest_OS_start_UTC'])
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder='Try-assist386-r1',latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    previous=None
    while True:
        if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED');return
        if LOCK.exists():mark('STOPPED_SHARED_LOCK_APPEARED');return
        active=[]
        for p in psutil.process_iter(['pid','name']):
            try:
                if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
            except(psutil.NoSuchProcess,psutil.AccessDenied):pass
        mark('WAITING_RESOURCE'if active else'STARTING',emulators=active)
        if not active:break
        if active!=previous:print('New Try followup waits on resource:',active,'; no foreign process changes',flush=True);previous=active
        time.sleep(20)
    def execute(args,label):
        with(OUT/('Try-assist386-r1-coordinator-'+label+'.txt')).open('x',encoding='utf-8')as log:
            return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('RUNNING')
    code=execute(['run_guest_r2_v56.py','--name','Try-assist386-r1','--lab','Try-assist-lab-r1','--journal','V56TRY.BIN','--seconds','900',
        '--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets','Try-profile-targets.txt','--phase-targets','stock-init-event-targets.txt','--watch-diagnostic'],'run')
    if code:mark('STOPPED_WITH_EVIDENCE_NO_AUTOMATIC_RETRY',exit_code=code);return
    code=execute(['checkpoint_private_v56.py','Try-assist386-r1',str(WORK)],'checkpoint')
    if code:mark('STOPPED_CHECKPOINT_REQUIRED',exit_code=code);return
    code=execute(['analyze_try_profile_r2_v56.py','Try-assist386-r1'],'analysis')
    if code:mark('STOPPED_ANALYSIS_REQUIRED_NO_REPLAY',exit_code=code);return
    mark('COMPLETED');print('New Try route followup closed, reconstructed and analyzed; original desktop negative retained',flush=True)

if __name__=='__main__':main()
