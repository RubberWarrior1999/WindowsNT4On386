from v49_common import *
import runtime_component_v44 as prior,inspect,contextlib
from RF_matrix_v45 import setup
def main(mode):
    assert mode in ['on','off'];cpu='am386-dx40';rep='2';prior.OUT=OUT;prior.LAB=OUT/'timing-lab-r2'
    code=inspect.getsource(prior.configure_calls).replace("OUT/'consumer-catalog.json'","REF/'consumer-catalog.json'").replace("OUT/'consumer-images'","REF/'consumer-images'")
    scope=dict(prior.__dict__,OUT=OUT,REF=REF);exec(code,scope);prior.configure_calls=scope['configure_calls']
    code=inspect.getsource(prior.prepare).replace('-v44-','-v49timing'+mode+'-');scope=dict(prior.__dict__,OUT=OUT,emit=emit);exec(code,scope);folder=scope['prepare'](cpu,rep)
    vm=folder/'vm';(folder/'reports').mkdir()
    if not (vm/'roms').exists():
        import shutil
        shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms',vm/'roms')
    trace=folder/'ledger.jsonl'
    for k in ['NT4_PROFILE_V32_CFG','NT4_UD43_OUTPUT','NT4_UD43_PHASE','NT4_V48_TARGETS','NT4_V48_PRETRACE','NT4_V49_TARGETS']:os.environ.pop(k,None)
    if mode=='on':os.environ['NT4_V49_TRACE']=str(trace)
    else:os.environ.pop('NT4_V49_TRACE',None)
    from runtime_atomic_v43 import summary
    launch=setup(OUT/'observer-r2/86Box.exe',folder,vm);sys.argv=[sys.argv[0],'run','1800']
    with (folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=30,post_logon_seconds=1800,stop_when=lambda r:r.get('V43',[0]*3)[2]in[0x43b0d00d,0x43b0bad0],cpu_label='v49 timing '+mode)
    r=read(folder/'reports/run/result.json');assert r['effective_cpu_model']['hz']==40000000 and r['V43'][2]==0x43b0d00d
    from inspect_installed_boot import FAT16
    matches=[]
    for name in ['boot-cd-classic.img','disk-cas-lab.img']:
        fs=FAT16(vm/name)
        try:
            if '/V49TIME.BIN'in fs.files:matches.append((name,fs.content('/V49TIME.BIN')))
        finally:fs.close()
    assert len(matches)==1;disk,raw=matches[0];put(folder/'V49TIME.BIN',raw)
    emit('timing-'+mode+'-result.json',dict(folder=str(folder),disk=disk,journal_sha256=sha(folder/'V49TIME.BIN'),CPU=r['effective_cpu_model'],state=r['V43'][:32],trace=str(trace),trace_sha256=sha(trace)if trace.exists()else None,source_exe_sha256=sha(OUT/'timing-lab-r2/U43LAB.EXE')))
    print('v49 factorial timing',mode,'completed',flush=True)
if __name__=='__main__':main(sys.argv[1])
