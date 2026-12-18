"""Unexecuted instrumentation refinement; retain the r1 source/plan/build."""
from v58_common import *
from build_guest_v58 import build

def main():
    original=ROOT/'prefix_argument_AV_NT4_v58.c';source=original.read_text();anchor=' DWORD old=0;if(!VirtualProtect((void*)FaultPage58'
    assert source.count(anchor)==1
    source=source.replace(anchor,' for(DWORD k=0;k<32;k++)J[h+192+k]=((DWORD*)(Source58-168))[k];\n'+anchor)
    path=ROOT/'prefix_argument_AV_NT4_snapshot_v58.c';put(path,source.encode());b=build(path,OUT/'prefix-argument-AV-lab-r2')
    previous=OUT/'prefix-argument-AV/predeclared.json';plan=read(previous);plan.update(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        prior_unexecuted_plan_sha256=sha(previous),prior_unexecuted_source_sha256=sha(original),
        refinement='Capture own synthetic128B context at handler entry, before changing the owned argument-page permission; r1 was never executed.',
        fault_context_snapshot_fields=[192,223],no_normal_or_fault_cases_replayed=True)
    emit('prefix-argument-AV/predeclared-r2.json',plan)
    print('Argument AV bank r2 captures transient context before repair; unexecuted r1 retained',flush=True)

if __name__=='__main__':main()
