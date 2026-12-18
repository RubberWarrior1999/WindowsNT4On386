"""New all-data-alias normal comparison; not a segment/fault/debug certificate."""
from v58_common import *
from formal_guard_v58 import prove
import symbolic_physical_alias_general_v58 as e
import z3

class Body:
    actual_base=0
    def __init__(self,raw):self.raw=raw
    def get_data(self,pc,n):return self.raw[pc-0x3e3ec:pc-0x3e3ec+n]

def main():
    folder=OUT/'Compare64-regalloc';plan=read(folder/'predeclared.json');state=e.State('CompareReg58_Common')
    e.FEASIBILITY_TAG='CompareReg58'
    paths=[]
    for name in ['original.bin','candidate47.bin']:
        result,decoded=e.execute(Body((folder/name).read_bytes()),0x3e3ec,state,max_steps=40);paths.append(result)
    assert len(paths[0])==len(paths[1])==3;rows=[]
    for i,left in enumerate(paths[0]):
        for j,right in enumerate(paths[1]):
            domain=z3.And(e.valid_flags(state),left.condition,right.condition)
            violation=z3.Or(*[left.r[r]!=right.r[r]for r in e.REGS],left.flags!=right.flags,left.memory!=right.memory,left.return_pc!=right.return_pc)
            record=prove('CompareReg58-normal-path-'+str(i)+'-'+str(j),domain,violation,timeout_ms=15000);rows.append(record)
    feasible=[r for r in rows if r['entry_domain']['status']=='sat'];unknown=[r for r in rows if 'UNKNOWN'in r['status']]
    emit('Compare64-regalloc/normal-alias-equivalence.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),engine_sha256=sha(ROOT/'symbolic_physical_alias_general_v58.py'),
        manifest_sha256=sha(folder/'predeclared.json'),proofs=rows,feasible_pairs=len(feasible),unknown=len(unknown),
        all_feasible_proved=bool(feasible)and all(r['accepted']for r in feasible)and not unknown,
        all8GPR_FLAGS_entire_data_memory_return_PC_checked=True,arbitrary_noninjective_physical_page_mapping=True,
        scope='Successful normal CPL0 flat valid equal SS/DS ordinary stable RAM accesses; immutable code separate from data, no faults/MMIO/intervention. PUSHFD/POPFD abstract flags semantics must be qualified natively.',
        changed_EBP_default_segment_not_silently_ignored=True,
        no_actual_CPU_timing_fault_IRQ_KD_NMI_or_system_admission_certificate=True))
    print('Compare64 register allocation:',len(feasible),'feasible',sum(r['accepted']for r in feasible),'proved',len(unknown),'UNKNOWN',flush=True)

if __name__=='__main__':main()
