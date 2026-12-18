"""New ordered-access and segment-domain obligations, separate from endpoint proof."""
from v58_common import *
from formal_guard_v58 import prove
from prove_Compare64_regalloc_v58 import Body
import symbolic_physical_alias_general_v58 as e
import z3

def main():
    folder=OUT/'Compare64-regalloc';reference=read(folder/'normal-alias-equivalence.json');assert reference['all_feasible_proved']
    state=e.State('CompareAccess58_Common');e.FEASIBILITY_TAG='CompareAccess58';paths=[]
    for name in ['original.bin','candidate47.bin']:paths.append(e.execute(Body((folder/name).read_bytes()),0x3e3ec,state,max_steps=40)[0])
    indices=[tuple(int(x)for x in p['name'].split('-')[-2:])for p in reference['proofs']if p['entry_domain']['status']=='sat'];rows=[];events=[]
    for i,j in indices:
        a,b=paths[0][i],paths[1][j];assert len(a.events)==len(b.events)
        violations=[]
        for left,right in zip(a.events,b.events):
            assert left['kind']==right['kind']and left['width']==right['width']
            violations.extend([left['address']!=right['address'],left['value']!=right['value']])
        proof=prove('CompareAccess58-ordered-data-path-'+str(i)+'-'+str(j),z3.And(e.valid_flags(state),a.condition,b.condition),z3.Or(*violations),timeout_ms=15000)
        rows.append(proof);events.append(dict(original_path=i,candidate_path=j,data_events=len(a.events),
            PC_mapping=[dict(original=left['pc'],candidate=right['pc'],kind=left['kind'],width=left['width'])for left,right in zip(a.events,b.events)]))
    assert all(r['accepted']for r in rows)
    # Explicit omitted-domain negative: SS and DS select different ordinary RAM.
    target=z3.BitVec('CompareSeg58_target',32);ssbase=z3.BitVec('CompareSeg58_SS_base',32);dsbase=z3.BitVec('CompareSeg58_DS_base',32)
    memory=z3.Array('CompareSeg58_memory',z3.BitVecSort(32),z3.BitVecSort(32));comparand=z3.BitVec('CompareSeg58_expected',32)
    counterexample=prove('CompareSeg58-unconditional-SS-to-DS-replacement-negative',
        z3.And(ssbase==0x100000,dsbase==0x200000,target==0x4000,z3.Select(memory,ssbase+target)==comparand,z3.Select(memory,dsbase+target)!=comparand),
        (z3.Select(memory,ssbase+target)==comparand)!=(z3.Select(memory,dsbase+target)==comparand))
    assert counterexample['status']=='COUNTEREXAMPLE'
    emit('Compare64-regalloc/ordered-access-and-segment-scope.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),new_access_proofs=rows,ordered_events=events,
        prior_normal_equivalence_sha256=sha(folder/'normal-alias-equivalence.json'),segment_counterexample=counterexample,
        same_ordered_virtual_addresses_widths_values_and_access_kinds_under_equal_flat_SS_DS=True,
        physical_aliases_unrestricted_with_immutable_separate_code=True,
        unchanged_PUSHFD_CLI_order_and_no_interrupt_reenable_before_same_logical_POPFD=True,
        no_instruction_or_data_access_removed_from_critical_section=True,
        target_default_segment_change_requires_deployment_domain=True,not_transparent_under_arbitrary_nonflat_SS_DS=True,
        no_measured_cycle_gain_no_actual_fault_debug_NMI_or_system_admission_certificate=True))
    print('Compare64 ordered accesses3new proofs pass; nonflat SS/DS unconditional replacement counterexample retained',flush=True)

if __name__=='__main__':main()
