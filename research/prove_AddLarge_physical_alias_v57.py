"""New domain for existing candidate: all data addresses and physical aliases.

One explicit redundant read is projected out, never called trace-identical.
"""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
import z3

def main():
    old=read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json')
    raw=[bytes.fromhex(old[k])for k in ['original_bytes','candidate_bytes']];start=0x3e428;removed=0x3e444
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());assert image.get_data(start,len(raw[0]))==raw[0]
    class Block:
        actual_base=image.OPTIONAL_HEADER.ImageBase
        def __init__(self,version):self.version=version
        def get_data(self,at,n):return raw[self.version][at-start:at-start+n]
    state=e.State('AddLargePhysical57');state.condition=z3.BoolVal(True)
    emit('AddLarge-physical-alias/plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        candidate_parent_sha256=sha(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json'),
        new_property='All initial GPR/FLAGS/RAM and stable arbitrary noninjective physical data page aliases; remove prior disjoint stack/target assumptions',
        fixed_instruction_bytes_separate_from_data=True,explicit_one_read_projection_not_full_trace_equality=True,
        no_actual_fault_debug_or_lifetime_admission=True,no_old_proof_or_PIT_replay=True))
    e.FEASIBILITY_TAG='AddLarge-general-reference';left,_=e.execute(Block(0),start,state)
    e.FEASIBILITY_TAG='AddLarge-general-candidate';right,_=e.execute(Block(1),start,state)
    assert len(left)==len(right)==1;a=left[0];b=right[0]
    removed_events=[v for v in a.events if v['pc']==removed];assert len(removed_events)==1 and removed_events[0]['kind']=='read'
    remaining=[v for v in a.events if v['pc']!=removed];assert len(remaining)==len(b.events)
    bad=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc]
    for x,y in zip(remaining,b.events):
        assert x['kind']==y['kind']and x['width']==y['width']and(x['pc']if x['pc']<removed else x['pc']-3)==y['pc']
        bad.extend([x['address']!=y['address'],x['value']!=y['value']])
    result=prove('AddLarge57-arbitrary-physical-alias-normal',z3.And(a.condition,b.condition),z3.Or(*bad),timeout_ms=30000)
    emit('AddLarge-physical-alias/relation.json',dict(time_UTC=utcnow(),proof=result,
        original_events=len(a.events),candidate_events=len(b.events),one_read_removed=True,
        all_GPR_FLAGS_extensional_physical_byte_RAM_return_and_projected_trace_checked=True,
        input_ranges_alignment_and_linear_data_disjointness_not_assumed=True,
        no_actual_access_validity_POPFD_instruction_fetch_pagewalk_fault_debug_NMI_DMA_MMIO_or_lifetime_certificate=True,
        v56_abstract_argument_edit_negative_preserved=True,no_unconditional_substitution_or_system_admission=True))
    print('AddLarge arbitrary physical data alias relation:',result['status'],'events',len(a.events),len(b.events),'one redundant read projection',flush=True)

if __name__=='__main__':main()
