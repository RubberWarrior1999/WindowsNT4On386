"""NT4-specific observed reuse checks and explicit ownership premises."""
from formal_guard_v50 import *
from collections import defaultdict


def main():
    lifecycle=read(PREV/'consumer-lifetime-analysis.json');groups=defaultdict(list)
    for obj in lifecycle['objects']:groups[(tuple(obj['process']),obj['base'])].append(obj)
    reuse=[]
    for (process,base),objects in groups.items():
        objects.sort(key=lambda r:r['allocated_at'])
        for before,after in zip(objects,objects[1:]):
            assert before['freed'] and before['freed_at']<after['allocated_at']
            assert after['generation']==before['generation']+1
            reuse.append(dict(process=list(process),base=base,old_generation=before['generation'],
                 new_generation=after['generation'],free_event=before['freed_at'],allocation_event=after['allocated_at'],
                 physical_before=before['physical'],physical_after=after['physical']))
    assert len(reuse)==87
    base,sp,stack_low,stack_high,index=z3.BitVecs('NT4_object NT4_SP NT4_stack_reservation_low NT4_stack_base NT4_byte_index',32)
    valid=z3.And((base&3)==0,z3.UGE(base,0x10000),z3.ULE(base,0x7fff0000))
    inside=prove('NT4-SHELL-owned-0x38-byte-field',valid,
          z3.Or(z3.ULT(base+12,base),z3.UGE(base+15,base+0x38),((base+12)&3)!=0))
    assert inside['accepted']
    stack=z3.And(valid,z3.UGE(stack_low,0x10000),z3.ULE(stack_high,0x7fff0000),
          z3.ULT(stack_low,stack_high),z3.UGE(sp,stack_low+16),z3.ULT(sp,stack_high),
          z3.Or(z3.ULE(base+0x38,stack_low),z3.UGE(base,stack_high)),z3.ULT(index,12))
    disjoint=prove('NT4-SHELL-vs-full-stack-reservation',stack,
          z3.And(z3.UGE(sp-12+index,base),z3.ULT(sp-12+index,base+0x38)))
    assert disjoint['accepted']
    generation,owned_generation=z3.Ints('current_slot_generation owned_reference_generation')
    same_pointer_not_owner=prove('NT4-SHELL-same-address-after-reuse',
          z3.And(valid,generation>=1,owned_generation>=1,generation==owned_generation+1),
          generation!=owned_generation)
    assert same_pointer_not_owner['status']=='COUNTEREXAMPLE'
    # Fresh allocation and alignment do not establish nonalias with the stack.
    missing_stack_premise=prove('NT4-SHELL-missing-stack-ownership-premise',
          z3.And(valid,sp==base+16),base+12==sp-4)
    assert missing_stack_premise['status']=='COUNTEREXAMPLE'
    emit('AddRef-ownership-composition.json',dict(passed=True,source_lifecycle_sha256=sha(PREV/'consumer-lifetime-analysis.json'),
         NT4_constructor_source_sha256=read(PREV/'consumer-static-contracts.json')['rows'][0]['image_sha256'],
         observed_reuse_transitions=reuse,observed_reuses_verified=87,
         object_field_proof=inside,conditional_stack_disjointness=disjoint,
         address_reuse_counterexample=same_pointer_not_owner,missing_stack_premise_counterexample=missing_stack_premise,
         no_Windows2000_offsets_or_certificates_imported=True,
         actual_allocator_vs_complete_reserved_stack_premise_proved_for_all_callers=False,
         physical_alias_and_mapping_lifetime_closed=False,all_external_reference_owners_accounted=False,
         full_SHELL32_consumer_admission=False,
         scope='Observed old-free/new-allocation ordering and conditional NT4 0x38-byte object geometry; no universal ownership inference from a pointer or alignment.'))
    print('NT4 AddRef ownership:',len(reuse),'ordered reuse transitions; two nonvacuous geometry lemmas; two missing-premise counterexamples')


if __name__=='__main__':main()
