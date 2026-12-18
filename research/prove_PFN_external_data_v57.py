"""Strengthen to arbitrary matched successful data-read observations, not IRQ regs."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
from capstone.x86 import X86_OP_MEM
import z3


def main():
    where='PFN-same-size/external-data';plan=OUT/where/'plan.json'
    if not plan.exists():emit(where+'/plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        new_hypothesis='Every matched data read receives an arbitrary new value; identical ordered access histories under data-only environment interference, with stable address translation and fixed instruction source',
        does_not_model_environment_observing_transient_GPR_FLAGS_or_code=True,no_native_IRQ_NMI_fault_MMIO_or_MP_atomicity_claim=True,
        old_frozen_RAM_queries_not_replayed=True))
    else:assert read(plan)['source_sha256']==sha(Path(__file__))
    original=(OUT/'PFN-same-size/original.bin').read_bytes();candidate=(OUT/'PFN-same-size/candidate.bin').read_bytes();start=0xfa080
    class Block:
        actual_base=0x80100000
        def __init__(self,raw):self.raw=raw
        def get_data(self,at,n):return self.raw[at-start:at-start+n]
    oldread,oldpop=e.State.read,e.State.pop
    def oracle(state,address,width):
        n=state.read_index;state.read_index+=1;value=z3.BitVec('PFNExternal57_Read'+str(n)+'_Bits'+str(width*8),width*8)
        state.events.append(dict(pc=state.pc,kind='read',address=address,width=width,value=value));return value
    def read(state,op,md):
        if op.type==X86_OP_MEM:return oracle(state,state.address(op,md),op.size)
        return oldread(state,op,md)
    def pop(state):
        a=state.r['esp'];value=oracle(state,a,4);state.r['esp']=a+e.bv(4);return value
    initial=e.State('PFNExternal57');initial.read_index=0;initial.condition=z3.BoolVal(True)
    try:
        e.State.read,e.State.pop=read,pop;e.FEASIBILITY_TAG='PFN-external-reference';left,_=e.execute(Block(original),0xfa17e,initial)
        e.FEASIBILITY_TAG='PFN-external-same-size';right,_=e.execute(Block(candidate),0xfa184,initial)
    finally:e.State.read,e.State.pop=oldread,oldpop
    assert len(left)==len(right)==5;rows=[]
    for i,a in enumerate(left):
        for j,b in enumerate(right):
            name='PFN57-external-data-path-'+str(i)+'-'+str(j);out=OUT/where/(str(i)+'-'+str(j)+'.json')
            if out.exists():
                record=read(out)
                for part in ['entry_domain','violation']:
                    if part in record['proof']:assert sha(record['proof'][part]['path'])==record['proof'][part]['sha256']
                rows.append(record);continue
            violations=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc,
                bool(getattr(a,'fallback_frontier',None))!=bool(getattr(b,'fallback_frontier',None)),a.read_index!=b.read_index,len(a.events)!=len(b.events)]
            structural=True
            for x,y in zip(a.events,b.events):
                if(x['kind'],x['width'],x['pc'])!=(y['kind'],y['width'],y['pc']):structural=False;violations.append(True);continue
                violations.extend([x['address']!=y['address'],x['value']!=y['value']])
            proof=prove(name,z3.And(a.condition,b.condition),z3.Or(*violations),timeout_ms=15000)
            record=dict(reference_path=i,candidate_path=j,reference_events=len(a.events),candidate_events=len(b.events),structural_event_PC_kind_width_match=structural,proof=proof)
            emit(where+'/'+str(i)+'-'+str(j)+'.json',record);rows.append(record)
            assert proof['accepted']or proof['status']=='REJECTED_UNSAT_DOMAIN',(i,j,proof['status'])
    proven=[r for r in rows if r['proof']['accepted']];infeasible=[r for r in rows if r['proof']['status']=='REJECTED_UNSAT_DOMAIN'];assert len(proven)==5 and len(infeasible)==20
    emit(where+'/summary.json',dict(time_UTC=utcnow(),new_path_pairs=len(rows),proven_feasible_pairs=5,infeasible_pairs=20,records=rows,
        all8_GPR_FLAGS_return_and_own_memory_effects_checked=True,all_ordered_data_events_PC_address_kind_width_value_equal=True,
        arbitrary_per_read_observations_overapproximate_data_writers_between_matched_memory_events=True,
        stable_noninjective_physical_data_page_map_low12_preserved=True,
        event_induction='From equal data RAM, couple the same external data writes between matched data events. Equal read addresses receive equal values; equal write addresses/values preserve equality. Arbitrary read symbols establish register/control and access-history equality for every such observation stream.',
        environment_cannot_observe_or_edit_transient_GPR_FLAGS_or_change_instruction_source_translation_or_permissions_in_this_theorem=True,
        IRQ_NMI_handlers_capture_GPR_and_are_not_covered_by_data_only_environment_corollary=True,
        no_claim_of_native_fault_delivery_MMIO_restart_lifetime_or_stronger_atomicity_than_original=True,
        original_CLI_region_and_UP_guard_still_required_for_real_supported_atomicity=True,
        old_frozen_RAM_queries_not_replayed=True,no_new_CPU_test_system_patch_or_admission=True))
    print('Same-size PFN arbitrary matched data observations:5feasible trace proofs,20infeasible; same event PCs/addresses/values and full endpoints. Actual IRQ/NMI/register observers remain separate.',flush=True)


if __name__=='__main__':main()
