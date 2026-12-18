from v48_common import *
import run_timing_v48 as prior,inspect
def main(cpu,rep):
    code=inspect.getsource(prior.run).replace("OUT/'timing-lab-r2'","OUT/'recovery-lab-r2'").replace('timing-{cpu}-{rep}-console','recovery-{cpu}-{rep}-console')
    code=code.replace('-v48-','-v48recovery-').replace('performance-v48-','performance-v48recovery-')
    scope=dict(prior.__dict__,extract=extract);exec(code,scope);scope['run'](cpu,rep)
def extract(cpu,rep):
    from inspect_installed_boot import FAT16
    folder=OUT/'windows'/f'{cpu}-performance-v48recovery-B{rep}';matches=[]
    for name in ['boot-cd-classic.img','disk-cas-lab.img']:
        disk=folder/'vm'/name;fs=FAT16(disk)
        try:
            if '/V48RECOV.BIN'in fs.files:matches.append((disk,fs.content('/V48RECOV.BIN')))
        finally:fs.close()
    assert len(matches)==1;disk,raw=matches[0];put(folder/'V48RECOV.BIN',raw);r=read(folder/'windows-result.json')
    emit(f'recovery-result-{cpu}-{rep}.json',dict(folder=str(folder),journal_sha256=sha(folder/'V48RECOV.BIN'),journal_disk=str(disk),CPU=r['effective_cpu_model'],qualified=r['CPU_qualified'],state=r['V43'][:16]))
    print('Recovery experiment completed',cpu,rep,flush=True)
if __name__=='__main__':main(sys.argv[1],sys.argv[2])
