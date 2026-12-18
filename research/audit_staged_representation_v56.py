"""Finite byte/layout obligations of two already staged fragments.

No PE image is created and no code is loaded. A finite representation set never
licenses changed stack/object data or unverified necessary consumers.
"""
from v56_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM


def audit(name,manifest_path,original_path,candidate_path,start,cut,removed):
    manifest=read(OUT/manifest_path);old=(OUT/original_path).read_bytes();new=(OUT/candidate_path).read_bytes()
    mapping={r['original_RVA']:r['candidate_RVA']for r in manifest['PC_mapping']}
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    oldops=list(md.disasm(old,start));newops={i.address:i for i in md.disasm(new,start)}
    edges=[]
    for op in oldops:
        if op.address not in mapping:assert name=='fast-PFN'and op.address==cut;continue
        n=newops[mapping[op.address]]
        if op.address==cut and name=='context-LEA':assert op.mnemonic==n.mnemonic=='lea';continue
        assert op.mnemonic==n.mnemonic and op.size==n.size
        if not(op.group(CS_GRP_CALL)or op.group(CS_GRP_JUMP)):assert op.bytes==n.bytes;continue
        assert op.operands[0].type==n.operands[0].type==X86_OP_IMM
        target=op.operands[0].imm;expected=mapping.get(target,target)
        if name=='fast-PFN'and target==cut:expected=cut
        assert n.operands[0].imm==expected
        edges.append(dict(old_RVA=op.address,new_RVA=n.address,old_target=target,new_target=expected,
            external_target_unchanged=not(start<=target<start+len(old))))
    # This is a hypothetical same-span comparison, not a PE or installed patch.
    # Preserve old tail bytes rather than silently assuming they are recovered.
    same_span=new+old[len(new):];changed=[i for i,(a,b)in enumerate(zip(old,same_span))if a!=b]
    assert len(old)-len(new)==removed and changed
    old_pages=sorted({a&~4095 for a in range(start,start+len(old))})
    new_pages=sorted({a&~4095 for a in range(start,start+len(new))})
    assert old_pages==new_pages and len(old_pages)==1
    return dict(name=name,manifest_path=manifest_path,manifest_sha256=sha(OUT/manifest_path),
        original_bytes=len(old),compact_fragment_bytes=len(new),potential_fragment_reduction=removed,
        hypothetical_same_span_bytes=len(same_span),hypothetical_same_span_sha256=hashlib.sha256(same_span).hexdigest(),
        changed_RVAs=[start+i for i in changed],unchanged_tail_not_reclaimed_bytes=removed,
        old_new_instruction_fetch_page_set=old_pages,
        no_new_code_fetch_page_under_stable_resident_translation=True,
        does_not_certify_instruction_fetch_fault_contexts_or_segment_limits=True,
        all_mapped_control_edges_verified=edges,interior_entries_deleted_instruction_breakpoints_and_readers_not_excluded=True,
        no_PE_section_file_RAM_or_page_bytes_actually_recovered=True,no_PE_or_ISO_created_no_VM_code_loaded=True,
        no_stack_residue_or_object_bytes_added_to_representation_set=True)


def main():
    rows=[audit('fast-PFN','fast-PFN/candidate-manifest.json','fast-PFN/original-service.bin','fast-PFN/candidate-service.bin',0xfa080,0xfa17e,6),
          audit('context-LEA','context-LEA/full-helper-manifest.json','context-LEA/resident-helper-original.bin','context-LEA/staged-helper-compact.bin',0xf2c40,0xf2c6b,3)]
    emit('staged-representation-obligations.json',dict(candidates=rows,profile_continuity_sha256=sha(OUT/'profile-contract-continuity.json'),
        public_QSI_continuation_relation_sha256=sha(OUT/'fast-PFN/public-fallback-preservation.json'),
        normal_private_CALL_anchor_values_preserved=True,
        necessary_consumer_inventory=['native_QSI_entry_and_public_fallback','internal_relative_branches_and_CALL_next_anchor',
            'trap_exception_recovery_and_unwinding','TF_hardware_software_breakpoints_and_debugger_edits',
            'code_copy_generated_code_or_interior_entry_consumers','integrity_or_version_inspection','uncharacterized_readers'],
        first_two_have_bounded_static_or_normal_evidence_others_not_closed=True,
        direct_transfer_inventory_not_proof_of_absence_of_other_consumers=True,
        no_candidate_admission_no_system_integration=True))
    print('Two staged layouts audited:all mapped edges, finite changed bytes, same single code page; tail bytes not reclaimed; necessary consumers still open',flush=True)


if __name__=='__main__':main()
