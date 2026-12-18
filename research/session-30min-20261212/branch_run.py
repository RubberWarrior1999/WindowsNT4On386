"""Serial diskless runner. Stop on the first rejected cohort and retain its evidence."""
from lab import *
from idle import inventory
import subprocess
assert read(OUT/'coordinator.json')['state']=='COMPLETED'
assert sha(ROOT/'performance-v50/observer-r1/86Box.exe')==read(OUT/'protocol.json')['exe']
stem=OUT/'win32k-redirect-PIT'
def mark(state,kind):
    mutable('branch-status.json',dict(pid=os.getpid(),time_UTC=utcnow(),state=state,kind=kind))
    print(utcnow(),state,kind,flush=True)
with (stem/'owner.json').open('x') as f:json.dump(dict(pid=os.getpid(),time_UTC=utcnow()),f)
try:
    for kind in ['qualification','measurement']:
        require_work_window('redirect-'+kind,260,native=True)
        assert not LOCK.exists() and not inventory()[0]
        if kind=='measurement':assert read(stem/'qualification/r1-analysis.json')['qualification_pass']
        folder=stem/kind
        plan=read(folder/'predeclared.json')
        assert plan['expected_records']==(48 if kind=='qualification' else 1152)
        bios=folder/'template/roms/machines/asus386/ASUS_ISA-386C_BIOS.bin'
        assert sha(bios)==plan['ROM_sha256'] and (folder/'payload.bin').read_bytes() in bios.read_bytes()
        for script,args,state in [('branch_bank.py',['run',kind,'r1'],'RUNNING'),('branch_analyze.py',[kind,'r1'],'ANALYZING')]:
            mark(state,kind)
            with (folder/(state+'.log')).open('x') as f:
                subprocess.run([sys.executable,'-B',str(OUT/script),*args],cwd=ROOT,check=True,stdout=f,stderr=subprocess.STDOUT)
        assert read(folder/'r1-analysis.json')['passed_integrity'] and not LOCK.exists()
    mark('COMPLETED',kind)
except BaseException:
    mark('REVIEW_NO_REPLAY',kind);raise
