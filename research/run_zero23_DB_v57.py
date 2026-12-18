from v57_common import *
import psutil,subprocess,time

def main():
    status='zero23-DB-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat(read(OUT/'paint-regression-execution-plan.json')['latest_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder='context-zero23-DB/r1',latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    previous=None
    while True:
        if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED');return
        if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW');return
        active=[]
        for p in psutil.process_iter(['pid','name']):
            try:
                if(p.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
            except(psutil.AccessDenied,psutil.NoSuchProcess):pass
        mark('WAITING_RESOURCE'if active else'STARTING',emulators=active)
        if not active:break
        if active!=previous:print('Zero20DB waits; foreign emulators untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING')
    with(OUT/'context-zero23-DB/run.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','zero23_DB_ROM_v57.py','run','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if LOCK.exists():mark('STOPPED_LOCK_REVIEW',exit_code=code);return
    if not code:
        mark('ANALYZING_CLOSED_COHORT')
        with(OUT/'context-zero23-DB/analysis.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_zero23_DB_v57.py','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_REVIEW_NO_REPLAY',exit_code=code);print('Zero20DB coordinator closed, code',code,flush=True)

if __name__=='__main__':main()
