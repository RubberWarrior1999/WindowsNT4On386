from v48_common import *
import shutil,contextlib
from RF_matrix_v45 import setup
def main(mode):
    exe=OUT/'pretrace-r2/86Box.exe';folder=OUT/('pretrace-'+mode);vm=folder/'vm';assert not vm.exists()
    source=OUT/'RF-extended-base/am386-dx40'if mode=='unit'else ROOT/'performance-v45/stability/vm'
    shutil.copytree(source,vm);(folder/'reports').mkdir();trace=folder/'events.jsonl'
    cfg=folder/'targets.txt';put(cfg,b'10000 2 32 1 4 66b81000\n'if mode=='unit'else(OUT/'pretrace-targets.txt').read_bytes())
    os.environ['NT4_V48_TARGETS']=str(cfg);os.environ['NT4_V48_PRETRACE']=str(trace)
    for k in ['NT4_PROFILE_V32_CFG','NT4_UD43_OUTPUT','NT4_UD43_PHASE']:os.environ.pop(k,None)
    if mode=='unit':
        def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]),reset_EDX=struct.unpack_from('<I',data,0x80038)[0])
        seconds=120;stop=lambda r:r['marker']=='0x4800f00d'
    else:
        import runtime_atomic_v43 as runtime
        summary=runtime.summary;seconds=420;stop=None
    launch=setup(exe,folder,vm);sys.argv=[sys.argv[0],'run',str(seconds)]
    with (folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=30,post_logon_seconds=seconds,stop_when=stop,cpu_label='v48 pre-dispatch '+mode)
    events=[]
    if trace.exists():
        for line in trace.read_text().splitlines():
            try:events.append(json.loads(line))
            except json.JSONDecodeError:break
    if mode=='unit':assert len(events)==1 and events[0]['pc']==0x10000 and events[0]['value']==0x308 and events[0]['readable']==1
    emit('pretrace-'+mode+'-result.json',dict(events=len(events),trace=str(trace),trace_sha256=sha(trace)if trace.exists()else None,
        qualification_passed=mode=='unit',full_lifetime_or_whole_interval_frequency_certified=False,guest_modified=False))
    print('Operand observer',mode,len(events),'events',flush=True)
if __name__=='__main__':main(sys.argv[1])
