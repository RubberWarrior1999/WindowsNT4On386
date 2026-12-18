from v51_common import *
import subprocess,time

def main():
    command=[sys.executable,str(ROOT/'run_guest_v51_r9.py'),'--name','GDI-contract386-r2',
        '--lab','GDI-contract-lab-r4','--journal','V51GDI.BIN','--display','s3','--observer','v49',
        '--files','GDI-alias-files.json','--watch-diagnostic','--seconds','900']
    digest=sha(OUT/'GDI-contract-lab-r4/U43LAB.EXE')
    emit('GDI-followup-r2-predeclared.json',dict(command=command,diagnostic_sha256=digest,
        waits_for_Street_Chaves_cohort_to_stop=True,one_Windows_VM_at_a_time=True,
        canonical_GDI_not_modified=True,same_address_component_fixture=True))
    print('GDI follow-up prepared; waiting for Street Chaves to finish',flush=True)
    deadline=time.monotonic()+3600
    while not(OUT/'StreetChaves386-r1-queue-status.json').exists():
        assert time.monotonic()<deadline,'Bounded queue wait exceeded'
        time.sleep(2)
    assert not(OUT/'active-vm.lock').exists()
    assert sha(OUT/'GDI-contract-lab-r4/U43LAB.EXE')==digest
    with (OUT/'GDI-contract386-r2-launch-console.txt').open('xb')as log:
        result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,cwd=ROOT)
    emit('GDI-contract386-r2-queue-status.json',dict(command=command,returncode=result.returncode,
        launch_log_sha256=sha(OUT/'GDI-contract386-r2-launch-console.txt'),diagnostic_sha256=digest))
    print('GDI same-address follow-up finished; exit',result.returncode,'journal needs review',flush=True)

if __name__=='__main__':main()
