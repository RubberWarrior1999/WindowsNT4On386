"""Same-size alternative:23 zeros, two shorter LEAs, unchanged entire suffix."""
from v57_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from formal_guard_v57 import prove
import z3

def main():
    raw=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();start=0xf2c40;a=0xf2c59;b=0xf2c71
    source='lea edi,[esp+28];xor eax,eax;mov ecx,21;rep stosd;lea edi,[edi+36];stosd;stosd;mov esi,[ebp+12];lea edi,[edi-128];'
    replacement=assemble(source,a);assert len(replacement)==b-a==24
    candidate=raw[:a-start]+replacement+raw[b-start:];assert len(candidate)==len(raw)==529
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());assert p.get_data(a,24)==raw[a-start:b-start]
    assert candidate[b-start:]==raw[b-start:]and candidate[:a-start]==raw[:a-start]
    assert sum(i.size for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(candidate,start))==529
    put(OUT/'context-zero23/candidate-helper.bin',candidate);put(OUT/'context-zero23/replacement.asm',source.encode())
    skipped=list(range(0x54,0x78,4));assert len(skipped)==9
    emit('context-zero23/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_sha256=hashlib.sha256(raw).hexdigest(),candidate_sha256=hashlib.sha256(candidate).hexdigest(),original_size=529,candidate_size=529,code_growth_bytes=0,actual_PE_bytes_recovered=0,
        helper_entry_RVA=start,replacement_RVA=a,replacement_end_RVA=b,original_window=raw[a-start:b-start].hex(),replacement=replacement.hex(),window_bytes=24,
        zero_dwords_original=32,zero_dwords_candidate=23,skipped_offsets=skipped,
        compact_initial_LEA='ESP=EBP-172 after saved registers and CALL-next/POP; ESP+28=EBP-144',
        compact_reset_LEA='After21REP stores,LEA+36,and2STOSD,EDI=local+128; LEA EDI,[EDI-128] returns local',
        all_bytes_addresses_from_first_copy_F2C71_through_RET_unchanged=True,
        original_disk_late_hook_RVA_and_bytes_unchanged=True,original_export_names_not_overlapped=True,
        no_branch_or_external_call_or_return_PC_reencoding_required=True,
        derived_from_zero20_positive_timing_hypothesis_but_new_binary_and_domain_validation_required=True,
        growth_and_layout_barriers_of_zero20_avoided_without_placing_new_section=True,
        shared_source_frame_domain_and_debug_fault_NMI_lifetime_obligations_retained=True,
        native_zero20_debug_certificate_not_transferred=True,no_system_PE_ISO_patch_or_admission=True))
    s=z3.BitVec('Zero23_frame57',32);sp=s-172
    q=prove('Zero23-57-initial-LEA-ESP-vs-EBP',z3.BoolVal(True),sp+28!=s-144);assert q['accepted'];emit('context-zero23/initial-LEA-relation.json',q)
    parent=read(OUT/'context-zero20/domain-and-overwrite-composition.json');assert parent['final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation']
    for proof in parent['proofs']:
        assert proof['accepted']
        for k in ['entry_domain','violation']:
            if k in proof:assert sha(Path(proof[k]['path']))==proof[k]['sha256']
    emit('context-zero23/domain-and-overwrite-composition.json',dict(time_UTC=utcnow(),
        initial_LEA_relation_sha256=sha(OUT/'context-zero23/initial-LEA-relation.json'),
        reused_stable_physical_stack_separation_and_store_laws_sha256=sha(OUT/'context-zero20/domain-and-overwrite-composition.json'),
        six_mathematical_premises_hash_verified_not_solved_again=True,
        new_binary_binding='Exactly24byte window; retained zero ranges0..83 and120..127; omitted9dwords54..74 are subset of previously bound12copy destinations; source copy and suffix actual bytes unchanged',
        new_zero_store_count=23,final_zeroing_EAX0_ECX0_EDI_local_plus128=True,
        final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation=True,
        saved_context_relation='helperSP+20 for attested owned-frame callers',
        no_actual_init_fault_debug_NMI_or_universal_helper_certificate=True,no_admission=True))
    # Version the two independent paired-byte banks with new input seeds and new hash.
    s=(ROOT/'qualify_context_zero20_v57.py').read_text().replace('context-zero20','context-zero23').replace('0x57c02057','0x57c02357').replace('delta!=12','delta!=9').replace('must_be12','must_be9').replace('removed_zero_stores_per_positive_call=12','removed_zero_stores_per_positive_call=9')
    put(ROOT/'qualify_context_zero23_v57.py',s.encode())
    s=(ROOT/'qualify_zero20_scalar_entries_v57.py').read_text().replace('context-zero20','context-zero23').replace('0x57c020e5','0x57c023e5').replace("counts[1]['total']!=12","counts[1]['total']!=9").replace('removed_zero_writes=12','removed_zero_writes=9').replace('12fewer','9fewer')
    put(ROOT/'qualify_zero23_scalar_entries_v57.py',s.encode())
    print('Zero23 same-size candidate staged:24B window,9fewer zero stores,529Bbody, entire suffix/late hook/export name positions preserved; no timing or admission',flush=True)

if __name__=='__main__':main()
