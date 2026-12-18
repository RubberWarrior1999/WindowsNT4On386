from v48_common import *
import runtime_component_v44 as previous,inspect,contextlib
def run(cpu,rep):
    previous.OUT=OUT;previous.LAB=OUT/'timing-lab-r3'
    code=inspect.getsource(previous.configure_calls).replace("OUT/'consumer-catalog.json'","REF/'consumer-catalog.json'").replace("OUT/'consumer-images'","REF/'consumer-images'")
    scope=dict(previous.__dict__,OUT=OUT,REF=REF);exec(code,scope);previous.configure_calls=scope['configure_calls']
    code=inspect.getsource(previous.prepare).replace('-v44-','-v48priority-');scope=dict(previous.__dict__,OUT=OUT,emit=emit);exec(code,scope);previous.prepare=scope['prepare']
    code=inspect.getsource(previous.run)
    for name in ['calibration-results-r2.json','reader-qualification-r2.json','target-reader-qualification-r2.json']:code=code.replace("OUT/'"+name+"'","REF/'"+name+"'")
    code=code.replace("OUT/'observer-r2/86Box.exe'","REF/'observer-r2/86Box.exe'").replace('performance-v44-','performance-v48priority-').replace("'900'","'1800'")
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit)
    with (OUT/f'priority-{cpu}-{rep}-console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):exec(code,scope);scope['run'](cpu,rep)
    extract(cpu,rep)
def extract(cpu,rep):
    from inspect_installed_boot import FAT16
    folder=OUT/'windows'/f'{cpu}-performance-v48priority-B{rep}';matches=[]
    for name in ['boot-cd-classic.img','disk-cas-lab.img']:
        disk=folder/'vm'/name
        fs=FAT16(disk)
        try:
            if '/V48TIME.BIN'in fs.files:matches.append((disk,fs.content('/V48TIME.BIN')))
        finally:fs.close()
    assert len(matches)==1;disk,raw=matches[0];put(folder/'V48TIME.BIN',raw);r=read(folder/'windows-result.json')
    emit(f'priority-result-{cpu}-{rep}.json',dict(folder=str(folder),journal_disk=str(disk),journal_sha256=sha(folder/'V48TIME.BIN'),CPU=r['effective_cpu_model'],qualified=r['CPU_qualified'],state=r['V43'][:16]))
    print('v48 comparison finished',cpu,rep,flush=True)
if __name__=='__main__':extract(sys.argv[2],sys.argv[3])if sys.argv[1]=='--extract'else run(sys.argv[1],sys.argv[2])
