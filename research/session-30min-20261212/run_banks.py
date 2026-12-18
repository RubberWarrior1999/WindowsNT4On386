"""One serial coordinator for the two new diskless S30 variants only."""
from lab import *
from idle import inventory
import subprocess,psutil
def main():
    plan=read(OUT/'protocol.json')
    assert len(plan['plans'])==4
    assert not LOCK.exists()
    assert sha(ROOT/'performance-v50/observer-r1/86Box.exe')==plan['exe']
    for p,h in plan['plans'].items():assert sha(OUT/p)==h
    birth=psutil.Process().create_time()
    exclusive=OUT/'coordinator.json'
    with exclusive.open('x') as f:json.dump(dict(state='STARTING',pid=os.getpid(),time_UTC=utcnow(),birth=birth),f)
    def mark(state,**kw):
        mutable(exclusive.name,dict(state=state,pid=os.getpid(),time_UTC=utcnow(),birth=birth,**kw))
        print(utcnow(),state,kw,flush=True)
    try:
        for variant in ['gap19','gap5']:
            for kind in ['qualification','measurement']:
                require_work_window(variant+'-'+kind,250,native=True)
                stem='atomic-EA-FLAG-'+variant+'-PIT/'
                folder=OUT/stem/kind
                if kind=='measurement':assert read(OUT/stem/'qualification/r1-analysis.json')['qualification_pass']
                assert not LOCK.exists() and not (folder/'r1').exists()
                active,unknown=inventory()
                if active:mark('RESOURCE_BUSY',active=active);return
                assert sha(folder/'template/roms/machines/asus386/ASUS_ISA-386C_BIOS.bin')==read(folder/'predeclared.json')['ROM_sha256']
                for script,args,state in [(variant+'.py',['run',kind,'r1'],'RUNNING'),('analyze_'+variant+'.py',[kind,'r1'],'ANALYZING')]:
                    mark(state,variant=variant,kind=kind)
                    with (folder/(state+'.log')).open('x') as f:
                        subprocess.run([sys.executable,'-B',str(OUT/script),*args],cwd=ROOT,check=True,stdout=f,stderr=subprocess.STDOUT)
                result=read(folder/'r1-analysis.json')
                assert result['passed_integrity'] and not LOCK.exists()
                if kind=='measurement':mark('MEASURED',variant=variant,medians=[r['median_saving_cycles'] for r in result['cells']])
        mark('COMPLETED')
    except BaseException as exc:
        mark('REVIEW_NO_REPLAY',detail=repr(exc));raise
if __name__=='__main__':main()
