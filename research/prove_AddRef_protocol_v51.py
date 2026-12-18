"""Nonvacuous COM ownership composition and a source-bound exceptional-state witness."""
from v51_common import *
import formal_guard_v50 as guard
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
def main():
    guard.OUT=OUT
    holders=z3.Ints('caller worker_B worker_C worker_D other_holders')
    count=z3.Int('count');generation=z3.Int('generation');live=z3.Bool('live')
    invariant=z3.And(generation>0,live,*[r>=0 for r in holders],count==sum(holders),count>0,count<0xffffffff)
    caller=holders[0];add_pre=z3.And(invariant,caller>=1,count<0xfffffffe)
    add=guard.prove('IShellFolder-owned-AddRef-composition',add_pre,
        z3.Or(count+1!=sum([caller+1]+list(holders[1:])),count+1<=0))
    release_pre=z3.And(invariant,caller>=1)
    release=guard.prove('IShellFolder-owned-Release-composition',release_pre,
        z3.Or(count-1!=sum([caller-1]+list(holders[1:])),count-1<0,
              z3.And(count-1==0,z3.Or(*[r>0 for r in holders[1:]]))))
    no_stale=guard.prove('IShellFolder-zero-generation-no-valid-holder',
        z3.And(generation>0,*[r>=0 for r in holders],count==sum(holders),count==0),caller>=1)
    base,stack_low,stack_high,heap_low,heap_high=z3.Ints('object_base stack_reservation_low stack_reservation_high heap_region_low heap_region_high')
    separate=z3.And(0x1000<=base,base+0x38<0x80000000,heap_low<=base,base+0x38<=heap_high,
        0<=stack_low,stack_low<stack_high,stack_high<=0x80000000,
        z3.Or(heap_high<=stack_low,stack_high<=heap_low),base%4==0)
    stack=guard.prove('IShellFolder-owned-heap-full-stack-disjoint',separate,
        z3.Or(z3.And(stack_low<=base+12,base+12<stack_high),z3.And(stack_low<=base+15,base+15<stack_high)))
    assert all(p['accepted']for p in[add,release,no_stale,stack])
    api=REF/'sources/kernel32.dll';image=pe(api.read_bytes());entry=next(e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'InterlockedIncrement')
    md=Cs(CS_ARCH_X86,CS_MODE_32);instructions=[]
    for i in md.disasm(image.get_data(entry,48),entry):
        instructions.append(dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
        if i.mnemonic.startswith('ret'):break
    assert [i['asm'].split()[0]for i in instructions]==['mov','mov','nop','xadd','inc','ret']
    assert instructions[1]['asm']=='mov eax, 1'and instructions[3]['asm'].startswith('xadd ')
    # Compare the source architectural operand-fault checkpoints. EIP is
    # deliberately omitted: the witness already differs in EAX and stack.
    eax,esp,ptr=z3.BitVecs('caller_EAX caller_ESP owned_counter_pointer',32)
    fault_pre=z3.And(eax!=1,z3.UGE(esp,0x20000),z3.ULT(esp,0x7fff0000),z3.UGE(ptr,0x1000),z3.ULT(ptr,0x70000000),(ptr&3)==0)
    fault=guard.prove('AddRef-seven-byte-raw-operand-fault-context',fault_pre,
        z3.Or(z3.BitVecVal(1,32)!=eax,esp-12!=esp-4))
    assert fault['status']=='COUNTEREXAMPLE'
    emit('AddRef-ownership-and-exception-obligations.json',dict(
        decision='Ownership relations compose for valid COM holders; the seven-byte direct form does not preserve the source raw operand-fault checkpoint',
        ownership_lemmas=[add,release,no_stale,stack],
        real_constructor_shape_bound_by=sha(ROOT/'performance-v49/consumer-static-contracts.json'),
        source_API=str(api),source_API_sha256=sha(api),decoded_API=instructions,
        source_is_retained_UP_compatibility_image_with_NOP_XADD=True,
        vendor_LOCK_prefix_not_assumed=True,
        exceptional_counterexample=fault,
        old_pre_RMW_EAX=1,new_pre_RMW_EAX='incoming caller EAX',
        old_pre_RMW_ESP='consumer entry ESP - 12',new_pre_RMW_ESP='consumer entry ESP - 4',
        EIP_difference_not_needed_for_counterexample=True,
        counterexample_is_source_architectural_checkpoint_not_a_live_NT4_SEH_replay=True,
        UD386_handler_operand_fault_projection_requires_separate_binding=True,
        valid_heap_may_be_pageable=True,VirtualLock_fixture_not_generalized=True,
        no_automatic_rejection_for_allowed_Performance_TF_sequence_changes=True,
        source_callers_or_memory_model_must_exclude_relevant_visible_faults_or_a_specific_recovery_design_is_needed=True,
        system_admission=False))
    print('Ownership composition: 4 SAT-domain lemmas passed; seven-byte raw operand-fault EAX/ESP witness retained',flush=True)
if __name__=='__main__':main()
