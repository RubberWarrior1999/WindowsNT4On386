"""Sequential coordinator, only after the paint coordinator has completed."""
from v57_common import *
import subprocess,psutil,time

def main():
    assert read(OUT/'paint-regression-resource-wait.json')['state']=='COMPLETED'
    status='native-followups-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait.json'):
        assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat(read(OUT/'paint-regression-execution-plan.json')['latest_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder='native-followups',latest_start_UTC=latest.isoformat(),**extra))
    jobs=[('full-service-qualification',['full_service_PIT_v57.py','run','qualification','r1'],['analyze_full_service_PIT_v57.py','qualification','r1']),
        ('full-service-measurement',['full_service_PIT_v57.py','run','measurement','r1'],['analyze_full_service_PIT_v57.py','measurement','r1']),
        ('AddLarge-DB',['AddLarge_DB_ROM_v57.py','run','r1'],['analyze_AddLarge_DB_v57.py','r1'])]
    for label,command,analysis in jobs:
        if label=='full-service-measurement':
            q=OUT/'full-service-PIT/qualification/r1-analysis.json'
            if not q.exists()or not read(q)['qualification_pass']:
                emit('native-followups/'+label+'-not-started.json',dict(time_UTC=utcnow(),reason='New paged fixture native qualification not accepted; full timing not attempted'));continue
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',job=label);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',job=label);return
            active=[]
            for p in psutil.process_iter(['pid','name']):
                try:
                    if(p.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
                except(psutil.AccessDenied,psutil.NoSuchProcess):pass
            mark('WAITING_RESOURCE'if active else'STARTING',job=label,emulators=active)
            if not active:break
            time.sleep(30)
        mark('RUNNING',job=label);print('New native followup starts',label,flush=True)
        with(OUT/'native-followups'/(label+'-run.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B']+command,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if LOCK.exists():mark('STOPPED_LOCK_AFTER_RUN_REVIEW',job=label,exit_code=code);return
        if not code:
            mark('ANALYZING_CLOSED_COHORT',job=label)
            with(OUT/'native-followups'/(label+'-analysis.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B']+analysis,cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if code:emit('native-followups/'+label+'-incomplete.json',dict(time_UTC=utcnow(),exit_code=code,no_automatic_replay=True,next_independent_job_retained=True))
        print('New native followup closed',label,'code',code,flush=True)
    mark('COMPLETED');print('Sequential new native followups finished; no automatic next VM',flush=True)

if __name__=='__main__':
    (OUT/'native-followups').mkdir(exist_ok=True);main()
