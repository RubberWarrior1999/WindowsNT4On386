from v57_common import *
import psutil,subprocess,time

def main():
    assert read(OUT/'AddLarge-pop-PIT-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'AddLarge-pop-PIT/measurement/r1-analysis.json')['passed_integrity']
    assert sha(OUT/'MDL-generation-lab-r1/U43LAB.EXE')==read(OUT/'MDL-generation-predeclared.json')['exe_sha256']
    parser=read(OUT/'MDL/generation-parser-qualification.json');assert parser['passed']and parser['analyzer_sha256']==sha(ROOT/'analyze_MDL_generation_v57.py')
    status='MDL-generation-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    name='MDL-generation386-r1';latest=datetime.fromisoformat(read(OUT/'MDL-generation-execution-plan.json')['latest_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder=name,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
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
        if active!=previous:print('NT4 per-object MDL generation study waits; foreign emulators untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING');print('New NT4 per-object MDL trace starts; no candidate loaded',flush=True)
    with(OUT/'MDL-generation-run.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','run_guest_v57.py','--name',name,'--lab','MDL-generation-lab-r1','--journal','V57MDL.BIN','--seconds','900','--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--phase-targets',str(OUT/'MDL/generation-targets.txt'),'--watch-diagnostic'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if not(OUT/(name+'-result.json')).exists()and(OUT/name).exists()and not LOCK.exists():emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_measurement_completion_claim=True))
    if(OUT/(name+'-result.json')).exists():
        mark('SEALING_CLOSED_WORK',run_exit_code=code)
        with(OUT/'MDL-generation-delta.txt').open('x',encoding='utf-8')as log:c=subprocess.call([sys.executable,'-B','checkpoint_private_v57.py',name,str(WORK)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if c:mark('STOPPED_CHECKPOINT_REVIEW',exit_code=c);return
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'MDL-generation-analysis.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_MDL_generation_v57.py',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code);print('NT4 per-object MDL generation study closed, delta sealed, analysis code',code,flush=True)

if __name__=='__main__':main()
