"""One Windows VM at a time: independent, already compiled functional tests."""
from v51_common import *
import subprocess,time

def main():
    lock=OUT/'active-vm.lock'
    queue=[
        dict(name='GDI-contract386-r1',lab='GDI-contract-lab-r2',journal='V51GDI.BIN',observer='v49',extra=['--files','GDI-alias-files.json','--watch-diagnostic']),
        dict(name='DD-IME386-r1',lab='DD-IME-lab-r1',journal='V51DD.BIN',observer='v50',extra=['--trace','--profile-targets','combined-profile-targets.txt','--watch-diagnostic']),
        dict(name='StreetChaves386-r1',lab='StreetChaves-lab-r3',journal='V51APP.BIN',observer='v50',extra=['--files','StreetChaves-cab-files.json','--trace','--profile-targets','combined-profile-targets.txt','--watch-diagnostic']),
    ]
    for task in queue:
        task['diagnostic_sha256']=sha(OUT/task['lab']/'U43LAB.EXE')
        task['command']=[sys.executable,str(ROOT/'run_guest_v51_r9.py'),'--name',task['name'],'--lab',task['lab'],'--journal',task['journal'],'--display','s3','--observer',task['observer'],'--seconds','900',*task['extra']]
    emit('functional-queue-r1-predeclared.json',dict(tasks=queue,source_sha256=sha(Path(__file__)),
        one_VM_at_a_time=True,system_candidate_integrated=False,each_task_storage_preflight=True,
        failed_task_does_not_certify_or_cancel_independent_tasks=True))
    print('Prepared independent functional queue; waiting for the owned AddRef exception VM to finish',flush=True)
    deadline=time.monotonic()+2700
    while lock.exists():
        assert time.monotonic()<deadline,'Previous owned VM did not finish within bounded wait'
        time.sleep(2)
    for task in queue:
        assert not lock.exists(),'Another VM became active'
        assert sha(OUT/task['lab']/'U43LAB.EXE')==task['diagnostic_sha256']
        print('Starting',task['name'],time.strftime('%Y-%m-%dT%H:%M:%S%z'),flush=True)
        with (OUT/(task['name']+'-launch-console.txt')).open('xb')as log:
            result=subprocess.run(task['command'],stdout=log,stderr=subprocess.STDOUT,cwd=ROOT)
        emit(task['name']+'-queue-status.json',dict(returncode=result.returncode,
            command=task['command'],diagnostic_sha256=task['diagnostic_sha256'],
            launch_log_sha256=sha(OUT/(task['name']+'-launch-console.txt')),
            failed_launch_or_test_is_not_pass=result.returncode!=0))
        print('Finished',task['name'],'exit',result.returncode,time.strftime('%Y-%m-%dT%H:%M:%S%z'),flush=True)
    print('Independent queue finished; results require journal and visual review',flush=True)

if __name__=='__main__':main()
