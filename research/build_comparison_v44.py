"""Build the shared i386 workload; no Windows 95 measurements are implied."""
from v44_common import *
import build_session_v44 as base,inspect

def main():
    contract=OUT/'comparison-readiness.json'
    if contract.exists():
        value=read(contract);assert sha(value['executable'])==value['sha256'] and sha(ROOT/'comparison_win32_v44.c')==value['source_sha256'];return
    source=inspect.getsource(base.main).replace("'session-lab-r4'","'comparison-common-r1'")
    source=source.replace("[('U43LAB.EXE',[]),('DESK44.EXE',['-DDESKTOP44'])]","[('N44CMP.EXE',[])]").replace("ROOT/'session_probe_v44.c'","ROOT/'comparison_win32_v44.c'")
    source=source.split("    for name in ['NT4PERF.DLL'")[0]
    scope=dict(base.__dict__);exec(compile(source,'<common Win32 benchmark compiler>','exec'),scope);scope['main']()
    emit('comparison-readiness.json',dict(executable=str(OUT/'comparison-common-r1/N44CMP.EXE'),sha256=sha(OUT/'comparison-common-r1/N44CMP.EXE'),source_sha256=sha(ROOT/'comparison_win32_v44.c'),NT4_contract='built, not executed',Windows95_media_available=False,Windows95_executed=False,comparative_performance_measured=False,workloads=['16 MiB byte-copy loops per block','1024 integer insertion sort','offscreen monochrome GDI drawing and text','1 MiB flushed file writes and verified reads'],blocks=4,QPC_frequency_recorded=True,NT4_boot_or_global_speedup_measured=False))

if __name__=='__main__':main()
