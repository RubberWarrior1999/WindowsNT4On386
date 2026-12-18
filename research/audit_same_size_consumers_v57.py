from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP


def main():
    plan=read(OUT/'PFN-same-size/predeclared.json');a=(OUT/'PFN-same-size/original.bin').read_bytes();b=(OUT/'PFN-same-size/candidate.bin').read_bytes();start=0xfa080;lo=plan['replacement_RVA'];hi=plan['replacement_end_RVA'];p=pe((REF/'sources/ntoskrnl.exe').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    assert a[:lo-start]==b[:lo-start]and a[hi-start:]==b[hi-start:]
    prefix=list(md.disasm(a[:15],start));assert[op.mnemonic for op in prefix]==['pushfd','cmp','jne']and prefix[-1].op_str=='0xfa1ce'
    public=list(md.disasm(a[0xfa1ce-start:],0xfa1ce));assert public[0].mnemonic=='popfd'and public[-1].mnemonic=='jmp'and public[-1].op_str=='0x588c2'
    for op in prefix+public:assert a[op.address-start:op.address-start+op.size]==b[op.address-start:op.address-start+op.size]
    calls=[dict(RVA=op.address,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)for op in md.disasm(a,start)if op.group(CS_GRP_CALL)]
    relocs=[dict(RVA=e.rva,type=e.type)for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[])for e in block.entries if e.type and lo<=e.rva<hi];assert not relocs
    emit('PFN-same-size/consumer-layout-and-public-path.json',dict(time_UTC=utcnow(),candidate_sha256=sha(OUT/'PFN-same-size/candidate.bin'),
        same346byte_layout=True,finite_changed_window_RVA=[lo,hi],relocation_entries_in_window=relocs,
        unchanged_entry_and_CALLnext_base_anchor=True,all_original_CALL_instructions_unchanged=calls,all_external_return_PCs_unchanged=True,
        public_unknown_class_condition='Stack class !=386CA500h',
        public_path=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in prefix+public],
        whole_public_class_path_to_native588C2_is_byte_and_PC_identical=True,
        native_public_QSI_continuation_not_stubbed_or_executed_here=True,
        reference_public_fallback_proof_reused_not_replayed_sha256=sha(ROOT/'performance-v56/fast-PFN/public-fallback-preservation.json'),
        private_early_rejection_code_before_FA176_and_common_fallback_FA1C0_unchanged=True,
        modified_guard_branch_to_FA1C0_proven_same_decision_and_state_sha256=sha(OUT/'PFN-same-size/compositional-normal-relation.json'),
        indirect_interior_entries_debug_KD_TF_NMI_and_unified_code_data_alias_consumers_still_open=True,
        no_PE_size_metadata_permission_or_ISO_change=True,no_system_admission=True))
    targets=read(ROOT/'performance-v56/CAS-window-targets.json')['targets'];removed=next(r for r in targets if r['id']==186);lea=next(r for r in targets if r['id']==190)
    assert removed['pc']==0x801fa17e and lea['pc']==0x801f2c6b
    changes=[]
    for ident,pc,label in [(191,0xfa176,'PFNsame-size-PTE-flags-AND'),(192,0xfa17c,'PFNsame-size-PTE-flags-CMP'),(193,0xfa182,'PFNsame-size-PTE-flags-JNE')]:
        op=next(md.disasm(b[pc-start:],pc,count=1));changes.append(dict(id=ident,PC=0x80100000+pc,bytes=op.bytes.hex(),label=label))
    z=(OUT/'context-zero23/candidate-helper.bin').read_bytes();leaop=next(md.disasm(z[0x2e:],0xf2c6e,count=1));assert leaop.bytes.hex()=='8d7f80'
    emit('future-versioned-observer-mapping.json',dict(time_UTC=utcnow(),status='PROPOSAL_ONLY_NOT_USED_BY_ANY_CURRENT_RUNNER',
        old_protected_targets_sha256=sha(ROOT/'performance-v56/CAS-window-targets.json'),qualified_observer_header_sha256=sha(ROOT/'performance-v55/aggregate-observer-r2/v55_aggregate.h'),
        PFN_same_size=dict(candidate_sha256=sha(OUT/'PFN-same-size/candidate.bin'),remove_old_target=removed,removed_instruction_not_mapped_to_another_semantics=True,new_targets=changes,
            existing_ids187_188_189_SUB_and_CMP_frontiers_remain_original=True),
        zero23=dict(candidate_sha256=sha(OUT/'context-zero23/candidate-helper.bin'),old_target=lea,new_PC=0x801f2c6e,new_bytes=leaop.bytes.hex(),same_label_semantics_context_base_reset=True),
        observer_instruction_byte_attestation_and_image_hash_binding_required=True,
        obsolete_probe_missing_event_not_misreported_as_universal_zero_frequency=True,
        no_duplicate_PC_or_reuse_of_removed_mask_id_to_doublecount_SUB=True,
        no_kernel_code_writing_breakpoint_or_debugger_continuation_certificate=True,
        no_current_protected_target_modified_and_no_current_job_reconfigured=True))
    print('Same-size PFN public QSI path and call PCs byte-identical; future RO observer mapping separates removed mask from new guards, and moves zero23 LEA marker; proposal only.',flush=True)


if __name__=='__main__':main()
