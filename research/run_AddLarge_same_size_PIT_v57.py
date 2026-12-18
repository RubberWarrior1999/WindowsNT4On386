from v57_common import *
import psutil,subprocess,time


def publish(name,value):
    for attempt in range(6):
        try:mutable(name,value);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))


def main():
    assert read(OUT/'AddLarge-pop-DB-resource-wait.json')['state'] not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],'Collect and review previous own NT4 cohort first'
    assert read(OUT/'AddLarge-pop/byte-results.json')['passed']
    status='AddLarge-same-size-PIT-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait*.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00');birth=psutil.Process().create_time()
    def mark(state,kind,**extra):publish(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder='AddLarge-same-size-PIT/'+kind+'/r1',job=kind,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    for kind in ['qualification','measurement']:
        if kind=='measurement':assert read(OUT/'AddLarge-same-size-PIT/qualification/r1-analysis.json')['qualification_pass']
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
            if active!=previous:print('AddLarge new POP fixture waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',kind);print('New AddLarge POP whole-function fixture starts',kind,flush=True)
        with(OUT/'AddLarge-same-size-PIT'/(kind+'-run.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','AddLarge_same_size_PIT_v57.py','run',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if LOCK.exists():mark('STOPPED_LOCK_REVIEW',kind,exit_code=code);return
        if code:mark('STOPPED_RUN_REVIEW_NO_REPLAY',kind,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',kind)
        with(OUT/'AddLarge-same-size-PIT'/(kind+'-analysis.txt')).open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_AddLarge_same_size_PIT_v57.py',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',kind,exit_code=code);return
    mark('COMPLETED','measurement');print('New AddLarge POP qualification and384measurement rows closed and analyzed; no next VM',flush=True)


if __name__=='__main__':main()
