"""Run only after the current coordinator exits; never duplicate its work."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess


def main():
    prior=read(OUT/'native-taskgate-owner-batch-resource-wait.json');assert prior['state']=='COMPLETED'
    assert not psutil.pid_exists(prior['PID'])or abs(psutil.Process(prior['PID']).create_time()-prior['process_birth'])>.1
    for path in OUT.glob('*resource-wait*.json'):
        assert read(path).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],path
    status='CPL0-prefix-probe-resource-wait.json';assert not(OUT/status).exists();birth=psutil.Process().create_time()
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC'])
    plan=read(OUT/'kernel-prefix-probe-r3/predeclared.json')
    staging={r['mode']:r['guest_files']for r in read(OUT/'kernel-prefix-probe-r3/guest-file-path-correction.json')['rows']}
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as stream:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT)
    for spec in plan['records']:
        mode=spec['mode'];name='kernel-prefix-mode'+str(mode)+'386-r1';assert not(OUT/name).exists()
        if mode:assert read(OUT/'kernel-prefix-mode0386-r1-analysis.json')['passed']
        previous=None
        while True:
            if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_REMAINING_RESOURCE_WINDOW_CLOSED',name);return
            if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',name);return
            active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',name,emulators=active,transient_unknown=unknown)
            if not active:break
            if active!=previous:print('CPL0 own probe waits; other emulators untouched',active,flush=True);previous=active
            time.sleep(30)
        mark('RUNNING',name,mode=mode)
        code=command(['run_guest_v58.py','--name',name,'--lab',spec['loader_lab'],'--files',staging[mode],
            '--journal',spec['journal'],'--seconds','900','--display','s3','--vm-from',str(WORK),'--observer','v55',
            '--aggregate-targets',str(ROOT/'performance-v56/CAS-window-targets.txt'),'--watch-diagnostic'],name+'-run.txt')
        result=OUT/(name+'-result.json')
        if not result.exists()and(OUT/name).exists()and not LOCK.exists():
            emit(name+'-result.json',dict(failed_or_incomplete_runtime=True,exit_code=code,no_functional_completion_claim=True))
        if result.exists():
            mark('SEALING_CLOSED_WORK',name,run_exit_code=code)
            c=command(['checkpoint_private_v58.py',name,str(WORK)],name+'-delta.txt')
            if c:mark('STOPPED_CHECKPOINT_REVIEW',name,exit_code=c);return
        if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',name,exit_code=code);return
        mark('ANALYZING_CLOSED_COHORT',name)
        code=command(['analyze_kernel_prefix_probe_v58.py',name,str(mode)],name+'-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=code);return
        if not read(OUT/(name+'-analysis.json'))['passed']:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',name);return
        mark('COMPLETED_JOB',name);print('Owned CPL0 NT4 prefix component closed',mode,flush=True)
    mark('COMPLETED');print('CPL0 functional prefix bank closed; no automatic binary admission',flush=True)


if __name__=='__main__':main()
