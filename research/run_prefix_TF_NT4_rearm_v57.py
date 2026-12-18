from v57_common import *
import psutil,subprocess,time

def main():
    assert read(OUT/'context-profile-resource-wait.json')['state']=='COMPLETED' and read(OUT/'context-profile386-r1-analysis.json')['functional_workload_pass']
    assert sha(OUT/'prefix-TF-NT4-lab-r3/U43LAB.EXE')==read(OUT/'prefix-TF-NT4-rearm-predeclared.json')['exe_sha256']
    assert read(OUT/'prefix-TF-resource-wait.json')['state']=='COMPLETED'
    assert not read(OUT/'prefix-TF386-r1-analysis.json')['passed']
    status='prefix-TF-rearm-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    name='prefix-TF386-r2';latest=datetime.fromisoformat(read(OUT/'prefix-TF-execution-plan.json')['latest_start_UTC']);birth=psutil.Process().create_time()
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
        if active!=previous:print('NT4 own TF-prefix waits; foreign emulators untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING');print('New NT4 own CPL3 TF-prefix bank starts; no kernel candidate loaded',flush=True)
    with(OUT/'prefix-TF-rearm-run.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','run_guest_v57.py','--name',name,'--lab','prefix-TF-NT4-lab-r3','--journal','V57TF3.BIN','--seconds','900','--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--phase-targets',str(ROOT/'performance-v56/stock-init-event-targets.txt'),'--watch-diagnostic'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if not(OUT/(name+'-result.json')).exists()and(OUT/name).exists()and not LOCK.exists():emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_measurement_completion_claim=True))
    if(OUT/(name+'-result.json')).exists():
        mark('SEALING_CLOSED_WORK',run_exit_code=code)
        with(OUT/'prefix-TF-rearm-delta.txt').open('x',encoding='utf-8')as log:c=subprocess.call([sys.executable,'-B','checkpoint_private_v57.py',name,str(WORK)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if c:mark('STOPPED_CHECKPOINT_REVIEW',exit_code=c);return
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'prefix-TF-rearm-analysis.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_prefix_TF_NT4_rearm_v57.py',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code);print('NT4 own CPL3 TF-prefix bank closed, delta sealed, analysis code',code,flush=True)

if __name__=='__main__':main()
