"""Exact local restart frontiers; native NT4 dispatch remains a separate obligation."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
from capstone.x86 import X86_OP_MEM
import z3


def main():
    where='AddLarge-pop/fault-frontiers';start=0x3e44d
    emit(where+'/plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        hypothesis='Classify the exact architectural state before each potentially faulting epilogue data read, rather than requiring identical intermediate ESP or assuming native recovery',
        not_an_injected_fault_or_OS_dispatch_test=True))
    class Block:
        actual_base=0x80100000
        def __init__(self,raw):self.raw=raw
        def get_data(self,at,n):return self.raw[at-start:at-start+n]
    oldread,oldpop=e.State.read,e.State.pop
    snapshots=[]
    def capture(state,address,width):
        n=state.read_index;state.read_index+=1
        snapshots.append(dict(state=state.fork(),address=address,width=width,index=n,PC=state.pc))
        value=z3.BitVec('AddLargeFault57_ObservedRead'+str(n),width*8)
        state.events.append(dict(pc=state.pc,kind='read',address=address,width=width,value=value))
        return value
    def read(state,op,md):
        if op.type==X86_OP_MEM:return capture(state,state.address(op,md),op.size)
        return oldread(state,op,md)
    def pop(state):
        at=state.r['esp'];v=capture(state,at,4);state.r['esp']=at+e.bv(4);return v
    initial=e.State('AddLargeFault57');initial.r['esp']=initial.r['ebp']-e.bv(8)
    initial.read_index=0;initial.condition=z3.BoolVal(True);observed=[]
    try:
        e.State.read,e.State.pop=read,pop
        for n,filename in enumerate(['original.bin','candidate.bin']):
            snapshots=[];raw=(OUT/'AddLarge-pop'/filename).read_bytes()[37:]
            e.FEASIBILITY_TAG='AddLarge-fault-classification-'+str(n)
            e.execute(Block(raw),start,initial);assert len(snapshots)==4;observed.append(snapshots)
    finally:e.State.read,e.State.pop=oldread,oldpop
    rows=[]
    for index,(x,y)in enumerate(zip(*observed)):
        a,b=x['state'],y['state'];delta=4 if index==1 else 0
        violations=[a.r[k]!=b.r[k]for k in e.REGS if k!='esp']
        violations += [a.flags!=b.flags,a.memory!=b.memory,x['address']!=y['address'],b.r['esp']!=a.r['esp']+e.bv(delta)]
        proof=prove('AddLarge57-read-fault-frontier-'+str(index),z3.BoolVal(True),z3.Or(*violations));assert proof['accepted']
        rows.append(dict(read_index=index,original_PC=x['PC'],candidate_PC=y['PC'],candidate_ESP_minus_original=delta,
            same_other7_GPR_FLAGS_memory_read_address=True,width=4,proof=proof))
    x,y=observed[0][1]['state'],observed[1][1]['state']
    negative=prove('AddLarge57-second-read-unmapped-ESP-identity-negative',z3.BoolVal(True),x.r['esp']!=y.r['esp'])
    assert negative['status']=='COUNTEREXAMPLE'
    shared=ROOT.parent/'86box-eisa-master-local/source/src/cpu'
    files=[shared/'x86_ops_stack.h',shared/'386_ops.h']
    emit(where+'/summary.json',dict(time_UTC=utcnow(),frontiers=rows,unmapped_second_read_ESP_identity_counterexample=negative,
        exact_difference='Only second read starts with candidate ESP=reference ESP+4; first value is already in EAX. Other seven GPR, FLAGS, own RAM and all four read addresses agree at every matched frontier.',
        fault_if_read_rejected='Architectural fault resumes the faulting instruction of its own version; it must not be treated as a post-read data trap.',
        selected_model_source_review=[dict(path=str(p),sha256=sha(p))for p in files],
        source_review='POP_L checks SS extent, then performs read; on abort it returns before ESP increment. POP_L_OP assigns destination only if cpu_state.abrt is clear.',
        source_text_review_not_new_runtime_binary_or_hardware_delivery_qualification=True,
        manual_sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/POP.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_01.htm'],
        all_suffix_code_same_present_4KiB_page_under_fixed_instruction_mapping=True,
        actual_NT4_fault_frame_consumers_stack_expansion_unwind_and_resume_not_certified=True,
        no_second_read_difference_reclassified_as_corruption_or_universal_rejection=True,
        existing_live_stack_IRQ_lemmas_reused_not_replayed=True,
        no_new_representation_R_dead_stack_or_TSS_bytes_authorized=True,
        no_CPU_test_previous_query_replay_or_admission=True))
    print('Four new fault-frontier relations pass; second-read ESP differs by4, other state/read addresses match. Native NT4 fault recovery still open.',flush=True)


if __name__=='__main__':main()
