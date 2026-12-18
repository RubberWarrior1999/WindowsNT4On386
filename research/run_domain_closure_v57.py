from v57_common import *
import psutil,subprocess,time


def main():
    status='context-domain-closure-resource-wait.json';assert not(OUT/status).exists()
    for p in OUT.glob('*-resource-wait*.json'):assert read(p)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],p
    latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00');birth=psutil.Process().create_time()
    def mark(state,folder,**extra):
        value=dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra)
        for attempt in range(6):
            try:mutable(status,value);return
            except PermissionError:
                if attempt==5:raise
                time.sleep(.1*(attempt+1))
    def idle(folder):
        previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',folder);return False
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return False
            active=[]
            for process in psutil.process_iter(['pid','name']):
                try:
                    if(process.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=process.pid,name=process.info['name']))
                except(psutil.AccessDenied,psutil.NoSuchProcess):pass
            mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active)
            if not active:return True
            if previous!=active:print('Domain closure waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(15)
    for kind in ['nonflat','twin']:
        folder='context-domain-calibration/'+kind+'/r1'
        if not idle(folder):return
        mark('RUNNING',folder)
        with(OUT/'context-domain-calibration'/(kind+'-run.txt')).open('x',encoding='utf-8')as log:
            code=subprocess.call([sys.executable,'-B','domain_observer_calibration_v57.py','run',kind,'r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if code:mark('STOPPED_CALIBRATION_REVIEW_NO_REPLAY',folder,exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT','context-domain-calibration')
    with(OUT/'context-domain-calibration/analysis.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','analyze_domain_observer_calibration_v57.py'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if code or not read(OUT/'context-domain-calibration/qualification.json')['passed']:mark('STOPPED_QUALIFICATION_REVIEW_NO_NT4','context-domain-calibration',exit_code=code);return
    name='context-domain-profile386-r1'
    if not idle(name):return
    mark('RUNNING',name)
    with(OUT/'context-domain-profile-run.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','run_guest_domain_context_v57.py','--name',name,'--lab','context-profile-lab-r1','--journal','V57CTX.BIN','--seconds','900','--display','s3','--vm-from',str(WORK),'--phase-targets',str(ROOT/'performance-v56/stock-init-event-targets.txt'),'--watch-diagnostic'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if(OUT/(name+'-result.json')).exists():
        mark('SEALING_CLOSED_WORK',name)
        with(OUT/'context-domain-profile-delta.txt').open('x',encoding='utf-8')as log:sealed=subprocess.call([sys.executable,'-B','checkpoint_private_v57.py',name,str(WORK)],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
        if sealed:mark('STOPPED_CHECKPOINT_REVIEW',name,exit_code=sealed);return
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',name,exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT',name)
    with(OUT/'context-domain-profile-analysis.txt').open('x',encoding='utf-8')as log:code=subprocess.call([sys.executable,'-B','analyze_domain_context_profile_v57.py',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=code)
    print('New domain observer/profile sequential closure ended',code,flush=True)


if __name__=='__main__':main()
