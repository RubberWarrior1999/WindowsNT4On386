"""New BP/TF callback-qualified drivers; no accepted normal or PIT replay."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess


def main():
    prior=read(OUT/'EA-FLAG-resource-wait.json');assert prior['state']=='COMPLETED'
    assert not psutil.pid_exists(prior['PID'])or abs(psutil.Process(prior['PID']).create_time()-prior['process_birth'])>.1
    for path in OUT.glob('*resource-wait*.json'):
        assert read(path).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],path
    q=read(OUT/'kernel-prefix-probe-async-r1/compiled-callback-qualification.json');assert q['passed']
    assert q['normal6_reused_sha256']==sha(OUT/'kernel-prefix-mode0386-r2-analysis.json')
    plan=read(OUT/'kernel-prefix-probe-async-r1/predeclared.json');status='kernel-prefix-async-resource-wait.json'
    assert not(OUT/status).exists();birth=psutil.Process().create_time();latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC'])
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as f:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=f,stderr=subprocess.STDOUT)
    for mode,name in [(2,'kernel-prefix-BP-async386-r1'),(1,'kernel-prefix-TF-async386-r1')]:
        spec=next(r for r in plan['records']if r['mode']==mode);assert not(OUT/name).exists()
        assert sha(ROOT/spec['driver'])==spec['driver_sha256'];previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED',name);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',name);return
            active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',name,emulators=active,transient_unknown=unknown)
            if not active:break
            if active!=previous:print('Callback-qualified NT4 probe waits; foreign emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',name,mode=mode)
        code=command(['run_guest_v58.py','--name',name,'--lab',spec['loader_lab'],'--files',spec['guest_files'],
            '--journal',spec['journal'],'--seconds','900','--display','s3','--vm-from',str(WORK),'--observer','v55',
            '--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--watch-diagnostic'],name+'-run.txt')
        result=OUT/(name+'-result.json')
        if not result.exists()and(OUT/name).exists()and not LOCK.exists():emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_functional_completion_claim=True))
        if result.exists():
            mark('SEALING_CLOSED_WORK',name,run_exit_code=code)
            c=command(['checkpoint_private_v58.py',name,str(WORK)],name+'-delta.txt')
            if c:mark('STOPPED_CHECKPOINT_REVIEW',name,exit_code=c);return
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',name,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',name)
        code=command(['analyze_kernel_prefix_async_v58.py',name,str(mode)],name+'-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=code);return
        if not read(OUT/(name+'-analysis.json'))['passed']:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',name);return
        mark('COMPLETED_JOB',name);print('Actual NT4 callback-qualified CPL0 component closed',mode,flush=True)
    mark('COMPLETED');print('Native BP/TF own-version functional continuation closed; no automatic system admission',flush=True)


if __name__=='__main__':main()
