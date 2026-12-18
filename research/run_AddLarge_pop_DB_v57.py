from v57_common import *
import psutil,subprocess,time


def main():
    status='AddLarge-pop-DB-resource-wait.json';assert not(OUT/status).exists()
    binding=read(OUT/'AddLarge-pop-DB/execution-binding.json')
    assert binding['new_builder_sha256']==sha(ROOT/'AddLarge_pop_DB_ROM_v57.py')
    assert binding['plan_sha256']==sha(OUT/'AddLarge-pop-DB/predeclared.json')
    for p in OUT.glob('*-resource-wait.json'):
        assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    birth=psutil.Process().create_time();latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00')
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder='AddLarge-pop-DB/r1',latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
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
        if active!=previous:print('Candidate-only POP datawatch waits; foreign emulators untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING')
    with(OUT/'AddLarge-pop-DB/run.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','AddLarge_pop_DB_ROM_v57.py','run','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if code:mark('STOPPED_RUN_REVIEW_NO_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'AddLarge-pop-DB/analysis.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','analyze_AddLarge_pop_DB_v57.py','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code)


if __name__=='__main__':main()
