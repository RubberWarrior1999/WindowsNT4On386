"""New epilogue-only alternative: retain both argument reads and exact data events."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    original=bytes.fromhex(read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json')['original_bytes'])
    start=0x3e428;cut=0x3e44d;prefix=original[:cut-start];suffix=bytes.fromhex('8b45f88b55fc89ec5dc21000');replacement=bytes.fromhex('585a5dc21000')
    assert len(original)==49 and original==prefix+suffix and len(prefix)==37
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());assert image.get_data(start,49)==original
    candidate=prefix+replacement;assert len(candidate)==43
    put(OUT/'AddLarge-pop/original.bin',original);put(OUT/'AddLarge-pop/candidate.bin',candidate)
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    emit('AddLarge-pop/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_bytes=original.hex(),candidate_bytes=candidate.hex(),original_size49=True,candidate_size43=True,
        original_sha256=sha(OUT/'AddLarge-pop/original.bin'),candidate_sha256=sha(OUT/'AddLarge-pop/candidate.bin'),
        original_RVA=start,common_prefix_bytes=37,both_argument_pointer_reads_retained=True,
        old_stack_local_stores_and_flags_slot_addresses_retained=True,epilogue='POP EAX; POP EDX; POP EBP; RET16 replaces MOV EAX,[EBP-8]; MOV EDX,[EBP-4]; MOV ESP,EBP; POP EBP; RET16',
        body_reduction_bytes=6,actual_PE_bytes_reclaimed=0,code_not_loaded=True,
        instructions=[dict(offset=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(candidate,0)],
        new_hypothesis='Remove final MOV ESP,EBP using sequential POPs, while retaining the redundant argument reload implicated by prior debugger intervention',
        intermediate_SP_and_debug_fault_recovery_must_be_closed=True,no_old_accepted_campaign_replayed=True,no_admission=True))
    class Block:
        actual_base=image.OPTIONAL_HEADER.ImageBase
        def __init__(self,raw):self.raw=raw
        def get_data(self,at,n):return self.raw[at-cut:at-cut+n]
    state=e.State('AddLargePopSuffix57');state.r['esp']=state.r['ebp']-e.bv(8)
    outputs=[]
    for n,raw in enumerate([suffix,replacement]):
        e.FEASIBILITY_TAG='AddLarge-pop-suffix-'+str(n);paths,decoded=e.execute(Block(raw),cut,state);assert len(paths)==1;outputs.append(paths[0])
    a,b=outputs;assert len(a.events)==len(b.events)==4
    violations=[a.r[k]!=b.r[k]for k in e.REGS]+[a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc]
    trace=[]
    for x,y in zip(a.events,b.events):
        assert x['kind']==y['kind']=='read'and x['width']==y['width']==4
        violations.extend([x['address']!=y['address'],x['value']!=y['value']]);trace.append(dict(original_PC=x['pc'],candidate_PC=y['pc'],kind='read',width=4))
    proof=prove('AddLarge57-pop-epilogue-arbitrary-physical-alias',z3.BoolVal(True),z3.Or(*violations));assert proof['accepted']
    emit('AddLarge-pop/compositional-normal-relation.json',dict(time_UTC=utcnow(),proof=proof,
        common_prefix_bytes37_exact=True,common_prefix_includes_all_target_writes_and_POPFD=True,
        established_prefix_invariant='At suffix entry ESP=EBP-8 modulo32, regardless of successful target/stack data aliases; EBP and ESP registers not overwritten by data stores',
        suffix_all8_GPR_FLAGS_full_extensional_physical_RAM_return_and_identical_ordered4_reads=True,
        stable_arbitrary_noninjective_physical_data_page_aliases=True,no_alignment_or_linear_data_disjointness_assumed=True,
        physical_low12_offsets_preserved=True,PC_event_mapping=trace,
        no_read_or_write_event_removed=True,read_events_are_not_instruction_fetches=True,
        intermediate_ESP_differs_after_first_two_POPs=True,normal_boundary_before_RET_identical=True,
        fixed_instruction_source_separate_from_data=True,
        no_actual_pagewalk_segment_fault_TF_datawatch_NMI_DMA_MMIO_or_ownership_certificate=True,
        previous_argument_edit_counterexample_not_replayed_or_erased=True,no_system_patch_or_admission=True))
    print('New AddLarge epilogue43B: nonvacuous alias suffix proof passes,4ordered reads identical;37B prefix unchanged; no timing or admission claim',flush=True)


if __name__=='__main__':main()
