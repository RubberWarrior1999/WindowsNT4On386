from v49_common import *
from RF_matrix_v45 import setup
import shutil,contextlib
def main(mode):
    folder=OUT/('observe-'+mode+'-r1');vm=folder/'vm';assert not vm.exists();source=PREV/'RF-extended-base/am386-dx40'if mode.startswith('unit')else ROOT/'performance-v45/stability/vm'
    shutil.copytree(source,vm)
    if not (vm/'roms').exists():shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms',vm/'roms')
    (folder/'reports').mkdir();trace=folder/'events.jsonl';cfg=folder/'targets.txt';put(cfg,b'10000 4 5 2 32 66b81000\n'if mode.startswith('unit')else(OUT/'consumer-targets.txt').read_bytes())
    for k in ['NT4_PROFILE_V32_CFG','NT4_UD43_OUTPUT','NT4_UD43_PHASE','NT4_V48_TARGETS','NT4_V48_PRETRACE']:os.environ.pop(k,None)
    os.environ['NT4_V49_TARGETS']=str(cfg)
    if mode!='unit-off':os.environ['NT4_V49_TRACE']=str(trace)
    else:os.environ.pop('NT4_V49_TRACE',None)
    if mode.startswith('unit'):
        def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records=[list(struct.unpack_from('<16I',data,0x81000+n*64))for n in range(17)])
        seconds=120;stop=lambda r:r['marker']=='0x4800f00d'
    else:
        assert read(OUT/'observe-unit-on-result.json')['passed']and read(OUT/'observe-unit-off-result.json')['passed']
        from runtime_atomic_v43 import summary
        seconds=420;stop=None
    exe=OUT/'observer-r2/86Box.exe';launch=setup(exe,folder,vm);sys.argv=[sys.argv[0],'run',str(seconds)]
    with (folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10 if mode.startswith('unit')else 30,post_logon_seconds=seconds,stop_when=stop,cpu_label='v49 '+mode)
    raw=read(folder/'reports/run/result.json');assert raw.get('effective_cpu_model',{}).get('hz')==40000000
    events=[json.loads(l)for l in trace.read_text().splitlines()]if trace.exists()else[]
    if mode=='unit-on':assert len(events)==1 and events[0]['pc']==0x10000 and events[0]['before'][2]==0x308 and events[0]['sequential']==1 and events[0]['fault']==0 and events[0]['delta']>=events[0]['body']
    if mode=='unit-off':assert not events and raw['records']==read(OUT/'observe-unit-on-result.json')['records']
    emit('observe-'+mode+'-result.json',dict(passed=True,records=raw.get('records'),events=len(events),trace=str(trace),trace_sha256=sha(trace)if trace.exists()else None,CPU=raw['effective_cpu_model'],guest_writes_by_observer=False))
    print('v49 observer',mode,'PASS',len(events),flush=True)
if __name__=='__main__':main(sys.argv[1])
