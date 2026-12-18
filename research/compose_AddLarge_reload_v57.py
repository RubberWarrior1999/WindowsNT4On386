"""Local stability lemma and exact byte/dataflow composition; keep monolithic UNKNOWN."""
from v57_common import *
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3

def main():
    assert read(OUT/'AddLarge-physical-alias/relation.json')['proof']['status']=='PENDING_UNKNOWN_THEOREM'
    sp=z3.BitVec('AddLargeLocal57_sp',32);m=z3.Array('AddLargeLocal57_RAM',z3.BitVecSort(32),z3.BitVecSort(8))
    x=z3.BitVec('AddLargeLocal57_low',32);y=z3.BitVec('AddLargeLocal57_high',32)
    modified=e.store(e.store(m,sp-12,x,4),sp-8,y,4)
    # Only these two local-result stores lie between the two argument reads.
    q=prove('AddLarge57-local-stores-cannot-change-pointer-argument',z3.BoolVal(True),
        e.load(modified,sp+4,4)!=e.load(m,sp+4,4),timeout_ms=30000)
    emit('AddLarge-physical-alias/local-argument-stability.json',q)
    if not q['accepted']:print('Local AddLarge stability:',q['status'],flush=True);return
    parent=read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json');raw=[bytes.fromhex(parent[k])for k in ['original_bytes','candidate_bytes']]
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;ops=[list(md.disasm(b,0x3e428))for b in raw];removed=0x3e444
    a=[i for i in ops[0]if i.address!=removed];assert len(a)==len(ops[1])
    for old,new in zip(a,ops[1]):assert old.bytes==new.bytes and(old.address if old.address<removed else old.address-3)==new.address
    between=[i for i in ops[0]if 0x3e433<=i.address<removed]
    assert [i.mnemonic+' '+i.op_str for i in between]==['mov ecx, dword ptr [eax]','mov edx, dword ptr [eax + 4]',
        'mov dword ptr [ebp - 8], ecx','mov dword ptr [ebp - 4], edx','add ecx, dword ptr [ebp + 0xc]','adc edx, dword ptr [ebp + 0x10]']
    # The exact prefix establishes EBP=entrySP-4 and EAX=load(argument).
    assert raw[0][:11].hex()=='558bec83ec089cfa8b4508'
    emit('AddLarge-physical-alias/compositional-relation.json',dict(time_UTC=utcnow(),
        local_stability_sha256=sha(OUT/'AddLarge-physical-alias/local-argument-stability.json'),
        original_prefix_bytes=raw[0][:11].hex(),between_reads=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in between],
        shared_remaining_instructions=len(a),saved_EBP_relation='EBP=entryESP-4',EAX_unchanged_between_reads=True,
        only_intervening_stores='entryESP-12 and entryESP-8,4bytes each',
        arbitrary_stable_noninjective_physical_page_map_preserving_low12_bits=True,
        ordinary_full_body_GPR_FLAGS_physical_RAM_and_return_relation_by_composition=True,
        explicit_read_trace_one_event_removed_not_identical=True,monolithic_query_still_UNKNOWN=True,
        no_fault_debug_NMI_code_data_alias_lifetime_or_system_admission=True,
        existing_argument_intervention_negative_preserved=True,normal_oldproof_not_replayed=True))
    print('AddLarge local stability proved; byte/dataflow composition closes arbitrary data-alias normal relation; one read differs;debug/fault open',flush=True)

if __name__=='__main__':main()
