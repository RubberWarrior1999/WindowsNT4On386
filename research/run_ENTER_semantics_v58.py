"""One fresh v58 resource coordinator; immutable v57 runners remain unused."""
from v58_common import *
from vm_preflight_v58 import inventory
import subprocess,psutil

def main():
    assert resumption_verified();status='ENTER-semantics-resource-wait.json';name='primitive386-r1'
    assert not(OUT/status).exists()
    for p in OUT.glob('*resource-wait*.json'):
        assert read(p).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC']);birth=psutil.Process().create_time()
    def mark(state,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder='ENTER-semantics/'+name,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    previous=None
    while True:
        if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED');return
        if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW');return
        active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',emulators=active,transient_unknown=unknown)
        if not active:break
        if active!=previous:print('ENTER contract waits; foreign emulators untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING')
    with(OUT/'ENTER-semantics-run.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','ENTER_semantics_ROM_v58.py','run',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'ENTER-semantics-analysis.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','analyze_ENTER_semantics_v58.py',name],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code)
    print('ENTER semantic cohort sealed; analyze result before any recovery',code,flush=True)

if __name__=='__main__':main()
