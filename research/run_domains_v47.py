"""Run a new isolated NT4 cohort; save verbose legacy output to its own log."""
from v47_common import *
import inspect,contextlib
import runtime_component_v44 as previous

def run(cpu,rep):
    previous.OUT=OUT;previous.LAB=OUT/'domain-lab-r3'
    code=inspect.getsource(previous.configure_calls).replace("OUT/'consumer-catalog.json'","REF/'consumer-catalog.json'").replace("OUT/'consumer-images'","REF/'consumer-images'")
    scope=dict(previous.__dict__,OUT=OUT,REF=REF);exec(code,scope);previous.configure_calls=scope['configure_calls']
    code=inspect.getsource(previous.prepare).replace('-v44-','-v47-');scope=dict(previous.__dict__,OUT=OUT,emit=emit);exec(code,scope);previous.prepare=scope['prepare']
    code=inspect.getsource(previous.run)
    for n in ['calibration-results-r2.json','reader-qualification-r2.json','target-reader-qualification-r2.json']:
        code=code.replace("OUT/'"+n+"'","REF/'"+n+"'")
    code=code.replace("OUT/'observer-r2/86Box.exe'","REF/'observer-r2/86Box.exe'").replace('performance-v44-','performance-v47-').replace("'900'","'1800'")
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit)
    with (OUT/f'run-{cpu}-{rep}-console.txt').open('x',encoding='utf-8') as log,contextlib.redirect_stdout(log):
        exec(code,scope);scope['run'](cpu,rep)
    extract(cpu,rep)

def extract(cpu,rep):
    folder=OUT/'windows'/f'{cpu}-performance-v47-B{rep}'
    from inspect_installed_boot import FAT16
    matches=[]
    for name in ['boot-cd-classic.img','disk-cas-lab.img']:
        disk=folder/'vm'/name
        if not disk.exists():continue
        fs=FAT16(disk)
        try:
            if '/V47DATA.BIN'in fs.files:matches.append((disk,fs.content('/V47DATA.BIN')))
        finally:fs.close()
    assert len(matches)==1,('journal must identify exactly one private guest FAT volume',len(matches))
    disk,blob=matches[0]
    put(folder/'V47DATA.BIN',blob);words=list(struct.unpack('<32768I',blob));r=read(folder/'windows-result.json')
    emit('domain-result-'+cpu+'-'+rep+'.json',dict(folder=str(folder),journal_source_disk=str(disk),journal_sha256=sha(folder/'V47DATA.BIN'),header=words[:64],CPU=r['effective_cpu_model'],CPU_qualified=r['CPU_qualified'],marker=r['V43'][2],guest_issues=r['V43'][11]))
    print('V47 domain suite completed',cpu,'header',words[:10],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='--extract':extract(sys.argv[2],sys.argv[3])
    else:run(sys.argv[1],sys.argv[2])
