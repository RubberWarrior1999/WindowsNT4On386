"""Same-size layout and selected activation consumers; no PE output or admission."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM


def main():
    path=REF/'sources/ntoskrnl.exe';p=pe(path.read_bytes());plan=read(OUT/'context-zero23/predeclared.json');lo=plan['replacement_RVA'];hi=plan['replacement_end_RVA'];base=p.OPTIONAL_HEADER.ImageBase
    original=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();candidate=(OUT/'context-zero23/candidate-helper.bin').read_bytes();start=plan['helper_entry_RVA'];assert len(original)==len(candidate)==529
    assert original[:lo-start]==candidate[:lo-start]and original[hi-start:]==candidate[hi-start:]
    raw=p.get_data(lo,hi-lo);assert raw.hex()==plan['original_window'];disk_hook=p.get_data(0xf2e48,5);assert disk_hook.hex()=='e903900000'
    relocations=[dict(RVA=e.rva,type=e.type)for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[])for e in block.entries if max(lo,e.rva)<min(hi,e.rva+(4 if e.type==3 else 2))and e.type]
    names=[]
    for s in p.DIRECTORY_ENTRY_EXPORT.symbols:
        if not s.name:continue
        a=p.get_rva_from_offset(s.name_offset)
        if max(lo,a)<min(hi,a+len(s.name)+1):names.append(dict(name=s.name.decode(),RVA=a))
    assert not relocations and not names
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;interior=[];common_calls=[]
    for i in md.disasm(original,start):
        if(i.group(CS_GRP_JUMP)or i.group(CS_GRP_CALL))and i.operands[0].type==X86_OP_IMM:
            if lo<=i.operands[0].imm<hi:interior.append(dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str))
            if i.group(CS_GRP_CALL)and i.address>=hi:common_calls.append(dict(RVA=i.address,return_RVA=i.address+i.size,target_RVA=i.operands[0].imm,bytes=i.bytes.hex()))
    assert not interior
    mapped=p.get_memory_mapped_image();relative=[];literal=[]
    for at in range(len(mapped)-4):
        if mapped[at]in [0xe8,0xe9]:
            target=(at+5+int.from_bytes(mapped[at+1:at+5],'little',signed=True))&0xffffffff
            if lo<=target<hi:relative.append(dict(RVA=at,opcode=mapped[at],target_RVA=target,unanchored_raw_candidate=True))
        value=int.from_bytes(mapped[at:at+4],'little')
        if lo<=value<hi or base+lo<=value<base+hi:literal.append(dict(RVA=at,value=value))
    late=read(ROOT/'boolean-v25/full/ntoskrnl.exe.json')['late'];assert late['hook_rva']==0xf2e48
    observed=read(OUT/'context-profile386-r1-caller-resolution.json');assert observed['all_current_observed_callers_classified']
    section=next(s for s in p.sections if s.VirtualAddress<=lo< s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))
    emit('context-zero23/layout-consumer-composition.json',dict(time_UTC=utcnow(),kernel_sha256=sha(path),candidate_helper_sha256=sha(OUT/'context-zero23/candidate-helper.bin'),
        proposed_finite_representation_window_RVA=[lo,hi],proposed_raw_file_offset=p.get_offset_from_rva(lo),window_bytes=hi-lo,
        additional_PE_checksum_field_if_deployed=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),no_modified_PE_constructed_or_written=True,
        original_disk_late_hook_retained=disk_hook.hex(),late_hook_RVA=late['hook_rva'],late_manifest_sha256=sha(ROOT/'boolean-v25/full/ntoskrnl.exe.json'),activation_condition=late['activation'],
        same_prefix_before_window_same_entire_suffix_after_window=True,same_function_size529=True,
        external_CALL_and_return_PC_bytes_unchanged=common_calls,relative_base_CALL_POP_anchor_before_window_unchanged=True,
        prologue_EBP_frame_local_size_and_saved_register_slots_unchanged=True,epilogue_and_return_cleanup_unchanged=True,
        base_relocation_overlap=relocations,export_name_overlap=names,decoded_intrafunction_branches_into_window=interior,
        raw_E8_E9_candidates_into_window=relative,raw_absolute_RVA_VA_literals_into_window=literal,
        raw_scans_are_not_exhaustive_instruction_or_indirect_entry_proofs=True,
        section=dict(name=section.Name.decode(errors='replace').rstrip('\0'),characteristics=section.Characteristics,VirtualSize=section.Misc_VirtualSize,RawSize=section.SizeOfRawData),
        no_section_header_relocation_permission_image_size_or_code_page_growth_required_for_this_window=True,
        actual_PE_bytes_reclaimed=0,resident_RAM_reclaimed_bytes=0,
        observed_domain_entries=201497,observed_required_properties_all8191=True,observed_hidden_segment_and_frame_binding_sha256=sha(OUT/'context-profile386-r1-caller-resolution.json'),
        conditional_synchronous_contract_sha256=sha(OUT/'context-zero23/synchronous-initialization-contract.json'),
        relative_continuation='AtF2CBD full state/data agree under the saved-stack domain; unchanged continuation includes original guards, native MM and raising calls with same real return PCs. This does not assert native callees cannot fail.',
        remaining_consumers=['Actual NT4 CPL0 KD/TF/watchpoint/exception recovery and NMI taskgate/HAL continuity','Uncharacterized interior/indirect/code-copy consumers in a deployment domain','Loader and version-integrity effects of an eventual changed image','Private deployment and OS regressions only after bounded admission'],
        user_does_not_require_identical_debug_instruction_counts=True,debugger_continuation_not_silently_assumed=True,
        no_system_patch_or_integration_or_admission=True))
    print('Zero23 same-size consumer layout:',len(relocations),'relocations',len(names),'export names',len(interior),'owned branch entries;',len(relative),'raw E8/E9',len(literal),'literals. Hook and external returnPCs unchanged; no PE written',flush=True)


if __name__=='__main__':main()
