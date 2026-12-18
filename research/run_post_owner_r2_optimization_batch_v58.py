"""Prepared mixed queue, one coordinator only after prior MDL batch is closed."""
from v58_common import *
from vm_preflight_v58 import inventory
import psutil,subprocess


def main():
    prior=read(OUT/'post-owner-optimization-resource-wait.json');assert prior['state']=='STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY';assert read(OUT/'kernel-prefix-probe-r3/loader-r1-path-failure-review.json')['no_prefix_case_accepted_or_replayed']
    assert not psutil.pid_exists(prior['PID'])or abs(psutil.Process(prior['PID']).create_time()-prior['process_birth'])>.1
    for path in OUT.glob('*resource-wait*.json'):
        assert read(path).get('state')not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],path
    status='post-owner-r2-optimization-resource-wait.json';assert not(OUT/status).exists();birth=psutil.Process().create_time()
    latest=datetime.fromisoformat(read(OUT/'session.json')['latest_native_start_UTC'])
    plan=read(OUT/'kernel-prefix-probe-r3/loader-r2-predeclared.json')
    staging={r['mode']:r['guest_files']for r in read(OUT/'kernel-prefix-probe-r3/guest-file-path-correction.json')['rows']}
    def mark(state,folder=None,**extra):mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder=folder,latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    def command(args,log):
        with(OUT/log).open('x',encoding='utf-8')as stream:return subprocess.call([sys.executable,'-B']+args,cwd=ROOT,stdout=stream,stderr=subprocess.STDOUT)
    for spec in plan['records']:
        mode=spec['mode'];name='kernel-prefix-mode'+str(mode)+'386-r2';assert not(OUT/name).exists()
        if mode:assert read(OUT/'kernel-prefix-mode0386-r2-analysis.json')['passed']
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
        code=command(['analyze_kernel_prefix_probe_r2_v58.py',name,str(mode)],name+'-analysis.txt')
        if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',name,exit_code=code);return
        if not read(OUT/(name+'-analysis.json'))['passed']:mark('STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY',name);return
        mark('COMPLETED_JOB',name);print('Owned CPL0 NT4 prefix component closed',mode,flush=True)
        if mode==0:
            binding=read(OUT/'atomic-EA-PIT/preexecution-binding.json')
            for row in binding['files']:assert sha(ROOT/row['path'])==row['sha256']
            for row in binding['plans']:assert sha(ROOT/row['path'])==row['sha256']
            for kind in ['qualification','measurement']:
                folder='atomic-EA-PIT/'+kind+'/r1';assert not(OUT/folder).exists()
                previous=None
                while True:
                    if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_REMAINING_RESOURCE_WINDOW_CLOSED',folder);return
                    if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return
                    active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active,transient_unknown=unknown)
                    if not active:break
                    if active!=previous:print('New XADD EA bank waits; other emulators untouched',active,flush=True);previous=active
                    time.sleep(30)
                mark('RUNNING',folder)
                code=command(['atomic_EA_PIT_v58.py','run',kind,'r1'],'atomic-EA-'+kind+'-native-run.txt')
                if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
                mark('ANALYZING_CLOSED_COHORT',folder)
                code=command(['analyze_atomic_EA_PIT_v58.py',kind,'r1'],'atomic-EA-'+kind+'-native-analysis.txt')
                if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',folder,exit_code=code);return
                analysis=read(OUT/'atomic-EA-PIT'/kind/'r1-analysis.json')
                if kind=='qualification':assert analysis['qualification_pass']
                else:
                    positive=all(c['whole_service_fixture_saving_gate_passed']for c in analysis['cells'])
                    emit('atomic-EA-PIT/measured-gate-outcome.json',dict(time_UTC=utcnow(),positive=positive,
                        measured_analysis_sha256=sha(OUT/'atomic-EA-PIT'/kind/'r1-analysis.json'),
                        new_candidate_only_no_accepted_replay=True,no_automatic_admission=True))
                    print('New active XADD EA timing gate',positive,flush=True)
                mark('COMPLETED_JOB',folder)
    mark('COMPLETED');print('CPL0 functional prefix bank closed; no automatic binary admission',flush=True)


if __name__=='__main__':main()
