"""One new sequential coordinator; accepted PFN/DB cohorts never replayed."""
from v57_common import *
import subprocess,psutil,time


def publish(name,value):
    for attempt in range(6):
        try:mutable(name,value);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))

def main():
    assert read(OUT/'MDL-generation-resource-wait.json')['state'] not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']
    status='enter20-PIT-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait*.json'):
        assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00');birth=psutil.Process().create_time()
    def mark(state,kind,**extra):publish(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder='context-enter20-PIT/'+kind+'/r1',job=kind,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    for kind in ['qualification','measurement']:
        if kind=='measurement':
            q=OUT/'context-enter20-PIT/qualification/r1-analysis.json'
            if not q.exists()or not read(q)['qualification_pass']:mark('NOT_STARTED_QUALIFICATION_NOT_ACCEPTED',kind);return
            result=read(q);max8=max(x['model_cycles']for x in result['clock_checks']);projected=max8/8*2048
            emit('context-enter20-PIT/projected-wrap-resource-gate.json',dict(time_UTC=utcnow(),projected2048cycles=projected,
                full_PIT_turn_cycles=65536*40000000/1193182,resource_start_gate=projected<.9*65536*40000000/1193182,
                not_a_timing_admission_gate=True))
            if projected>=.9*65536*40000000/1193182:mark('NOT_STARTED_PROJECTED_WRAP_GUARD',kind);return
        previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',kind);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',kind);return
            active=[]
            for p in psutil.process_iter(['pid','name']):
                try:
                    if(p.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
                except(psutil.AccessDenied,psutil.NoSuchProcess):pass
            mark('WAITING_RESOURCE'if active else'STARTING',kind,emulators=active)
            if not active:break
            if previous!=active:print('Zero20 waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',kind);print('Zero20 new full-helper native job starts',kind,flush=True)
        with(OUT/'context-enter20-PIT'/(kind+'-run.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','enter20_full_PIT_v57.py','run',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if LOCK.exists():mark('STOPPED_LOCK_AFTER_RUN_REVIEW',kind,exit_code=code);return
        if not code:
            mark('ANALYZING_CLOSED_COHORT',kind)
            with(OUT/'context-enter20-PIT'/(kind+'-analysis.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_enter20_full_PIT_v57.py',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if code:mark('STOPPED_RUN_OR_ANALYSIS_REVIEW_NO_REPLAY',kind,exit_code=code);return
        print('Zero20 full-helper job closed',kind,flush=True)
    mark('COMPLETED','measurement');print('Zero20 qualified full-helper timing completed; no automatic next VM',flush=True)

if __name__=='__main__':main()
