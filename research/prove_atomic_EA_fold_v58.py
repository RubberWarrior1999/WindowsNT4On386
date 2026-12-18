"""Actual full selected prefix proof; all aliases, then first helper SUB kills flags."""
from v58_common import *
from formal_guard_audit_v58 import prove
import symbolic_physical_alias_general_v58 as e
import z3


class Prefix:
    actual_base=0x80100000
    def __init__(self,raw):self.raw=raw
    def get_data(self,pc,n):return self.raw[pc-0xf731d:pc-0xf731d+n]


def main():
    folder=OUT/'atomic-EA-fold';plan=read(folder/'predeclared.json');common=e.State('AtomicEA58_entry');e.FEASIBILITY_TAG='AtomicEA58'
    states=[]
    for name in ['original-selected-XADD87.bin','candidate-selected-XADD87.bin']:
        result,decoded=e.execute(Prefix((folder/name).read_bytes()),0xf731d,common,max_steps=30)
        assert len(result)==1 and result[0].external_call_boundary==0xf7343 and result[0].external_call_target==0xf2c40
        states.append(result[0])
    left,right=states
    nonarith=prove('AtomicEA58-full-prefix-allGPR-memory-and-nonarithmeticFLAGS',e.valid_flags(common),
        z3.Or(*[left.r[r]!=right.r[r]for r in e.REGS],left.memory!=right.memory,(left.flags^right.flags)&e.bv(~0x8d5)!=0),timeout_ms=15000)
    # Same logical read/write sequence, including CALLnext spill, full PUSHAD,
    # each source read and all four argument pushes. PCs may differ inside R.
    assert len(left.events)==len(right.events)
    differences=[]
    for a,b in zip(left.events,right.events):
        assert a['kind']==b['kind']and a['width']==b['width']
        differences.extend([a['address']!=b['address'],a['value']!=b['value']])
    ordered=prove('AtomicEA58-ordered-memory-address-width-kind-value',e.valid_flags(common),z3.Or(*differences),timeout_ms=15000)
    for state in states:
        state.push(e.bv(0x801f7348))  # Actual unchanged CALL return value.
        state.push(state.r['ebp']);state.r['ebp']=state.r['esp']
        state.r['esp']=state.arithmetic(state.r['esp'],e.bv(160),'sub')
    composed=prove('AtomicEA58-first-helper-SUB-full-state-and-FLAGS',e.valid_flags(common),
        z3.Or(*[left.r[r]!=right.r[r]for r in e.REGS],left.memory!=right.memory,left.flags!=right.flags),timeout_ms=15000)
    assert all(p['accepted']for p in [nonarith,ordered,composed])
    emit('atomic-EA-fold/normal-compositional-contract.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        protocol_sha256=sha(folder/'predeclared.json'),engine_sha256=sha(ROOT/'symbolic_physical_alias_general_v58.py'),
        passed=True,proofs=[nonarith,ordered,composed],ordered_data_accesses=len(left.events)-2,
        all8GPR_definedFLAGS_full_memory_same_at_first_helper_SUB=True,
        arbitrary_noninjective_physical_page_mapping=True,original_PIC_CALLnext_and_helper_return_spills_equal=True,
        memory_operand_default_SS_not_changed_to_DS=True,whole_helper_and_commit_suffix_unchanged=True,
        source_FLAGS_snapshot_is_the_original_and_not_replaced_by_live_temporary_FLAGS=True,
        differences_inside_changed_window_are_documented_not_exact_debug_trace_requirements=True,
        limits='Successful own-stack ordinary RAM instruction semantics. No hardware fault delivery, NMI, new timing, API or final image admission follows from these queries.',
        no_CPU_OS_or_accepted_query_replay=True,no_admission=True))
    print('Active XADD EA fold:3new nonvacuous proofs,full normal state after native helper SUB,ordered memory trace and all physical aliases',flush=True)


if __name__=='__main__':main()
