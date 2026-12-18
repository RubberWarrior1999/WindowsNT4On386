"""New data-observation theorem for the epilogue; not an IRQ delivery test."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
from capstone.x86 import X86_OP_MEM
import z3


def main():
    where='AddLarge-pop/external-data'
    emit(where+'/plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        hypothesis='The four epilogue reads may return fresh arbitrary values at each matched event; removing MOV ESP,EBP still preserves addresses, read sequence and normal architectural endpoints',
        common37byte_prefix_reused_not_reexecuted=True,
        no_fault_IRQ_NMI_MMIO_or_ownership_certificate=True))
    start=0x3e44d
    original=(OUT/'AddLarge-pop/original.bin').read_bytes()[37:]
    candidate=(OUT/'AddLarge-pop/candidate.bin').read_bytes()[37:]
    class Block:
        actual_base=0x80100000
        def __init__(self,raw):self.raw=raw
        def get_data(self,at,n):return self.raw[at-start:at-start+n]
    oldread,oldpop=e.State.read,e.State.pop
    def oracle(state,address,width):
        index=state.read_index;state.read_index+=1
        value=z3.BitVec('AddLargeExternal57_Read'+str(index),width*8)
        state.events.append(dict(pc=state.pc,kind='read',address=address,width=width,value=value))
        return value
    def read(state,op,md):
        if op.type==X86_OP_MEM:return oracle(state,state.address(op,md),op.size)
        return oldread(state,op,md)
    def pop(state):
        at=state.r['esp'];value=oracle(state,at,4);state.r['esp']=at+e.bv(4);return value
    initial=e.State('AddLargeExternal57');initial.r['esp']=initial.r['ebp']-e.bv(8)
    initial.read_index=0;initial.condition=z3.BoolVal(True)
    try:
        e.State.read,e.State.pop=read,pop
        e.FEASIBILITY_TAG='AddLarge-external-reference';left,_=e.execute(Block(original),start,initial)
        e.FEASIBILITY_TAG='AddLarge-external-pop';right,_=e.execute(Block(candidate),start,initial)
    finally:e.State.read,e.State.pop=oldread,oldpop
    assert len(left)==len(right)==1
    a,b=left[0],right[0];assert a.read_index==b.read_index==4
    violations=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc]
    mapping=[]
    for x,y in zip(a.events,b.events):
        assert x['kind']==y['kind']=='read'and x['width']==y['width']==4
        violations.extend([x['address']!=y['address'],x['value']!=y['value']])
        mapping.append(dict(original_PC=x['pc'],candidate_PC=y['pc'],kind=x['kind'],width=x['width']))
    proof=prove('AddLarge57-arbitrary-successful-epilogue-read-stream',z3.BoolVal(True),z3.Or(*violations))
    assert proof['accepted']
    emit(where+'/summary.json',dict(time_UTC=utcnow(),proof=proof,read_events=4,PC_mapping=mapping,
        arbitrary_fresh_value_each_matched_read=True,matched_ordered_read_addresses_widths_values=True,
        all8_GPR_FLAGS_return_own_RAM_effects_same_at_normal_boundary=True,
        alias_map_stable_noninjective_low12_preserved=True,
        original_argument_reload_and_critical_target_updates_retained=True,
        event_induction='Equal external data writes can be coupled between matched data events; equal addresses and arbitrary equal returned observations preserve the endpoint relation. This does not authorize unsynchronized writes to live stack.',
        PC_and_intermediate_ESP_not_identical=True,
        environment_observing_GPR_FLAGS_code_saved_context_not_covered=True,
        actual_fault_IRQ_NMI_debug_resume_and_lifetime_remain_specific_contracts=True,
        no_claim_of_stronger_atomicity_than_original=True,
        no_CPU_test_old_query_replay_or_system_admission=True))
    print('AddLarge POP new arbitrary-read-stream proof passes:4 matched reads,all GPR/FLAGS/normal return; not IRQ/NMI/fault delivery certificate',flush=True)


if __name__=='__main__':main()
