from v57_common import *
import psutil,subprocess,time

def main():
    status='context-calibration-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat(read(OUT/'paint-regression-execution-plan.json')['latest_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,kind,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder='context-observer-calibration/'+kind+'/r1',job=kind,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    for kind in ['nonflat','twin']:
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
            if active!=previous:print('Context calibration waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',kind);print('New context observer calibration starts',kind,flush=True)
        with(OUT/'context-observer-calibration'/(kind+'-run.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','context_observer_calibration_v57.py','run',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if LOCK.exists():mark('STOPPED_LOCK_REVIEW',kind,exit_code=code);return
        if code:mark('STOPPED_RUN_REVIEW_NO_REPLAY',kind,exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT','twin')
    with(OUT/'context-observer-calibration/analysis.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_context_observer_calibration_v57.py'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY','twin',exit_code=code);print('Context observer native calibration coordinator closed',code,flush=True)

if __name__=='__main__':main()
