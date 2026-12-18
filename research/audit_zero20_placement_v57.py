"""Concrete placement barriers and a non-executed relocation plan; no PE writes."""
from v57_common import *
import math

def main():
    path=REF/'sources/ntoskrnl.exe';p=pe(path.read_bytes());plan=read(OUT/'context-zero20/predeclared.json');start=plan['helper_entry_RVA'];old_end=start+plan['original_size'];new_end=start+plan['candidate_size'];overlaps=[]
    for symbol in p.DIRECTORY_ENTRY_EXPORT.symbols:
        if not symbol.name:continue
        a=p.get_rva_from_offset(symbol.name_offset);b=a+len(symbol.name)+1
        if max(a,start)<min(b,new_end):overlaps.append(dict(name=symbol.name.decode(),name_RVA=a,name_end=b,overlap_begin=max(a,start),overlap_end=min(b,new_end),overlap_bytes=min(b,new_end)-max(a,start)))
    assert any(x['name']=='I386StaticCpuCompatible'and x['overlap_bytes']==11 for x in overlaps)
    late=read(ROOT/'boolean-v25/full/ntoskrnl.exe.json')['late'];hook=late['hook_rva'];assert hook==0xf2e48
    memory=next(s for s in p.sections if s.Name.startswith(b'.386fix'));reloc=next(s for s in p.sections if s.Name.startswith(b'.reloc'))
    assert memory.VirtualAddress+memory.Misc_VirtualSize==reloc.VirtualAddress and memory.PointerToRawData+memory.SizeOfRawData==reloc.PointerToRawData
    candidate=(OUT/'context-zero20/candidate-helper.bin').read_bytes();shift=(len(candidate)+p.OPTIONAL_HEADER.FileAlignment-1)//p.OPTIONAL_HEADER.FileAlignment*p.OPTIONAL_HEADER.FileAlignment
    assert shift==576;header_end=max(s.get_file_offset()+40 for s in p.sections);first_raw=min(s.PointerToRawData for s in p.sections if s.PointerToRawData)
    tail=p.get_data(memory.VirtualAddress,memory.Misc_VirtualSize);trailing=len(tail)-max(i for i,x in enumerate(tail)if x)-1
    new_dir=reloc.VirtualAddress+shift;new_size=p.OPTIONAL_HEADER.SizeOfImage+shift
    eaxptr=next(s for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'I386StaticPrepareWrite');eat=p.DIRECTORY_ENTRY_EXPORT.struct.AddressOfFunctions+(eaxptr.ordinal-p.DIRECTORY_ENTRY_EXPORT.struct.Base)*4
    assert eat==0xf3e8c
    emit('context-zero20/layout-and-activation-barriers.json',dict(time_UTC=utcnow(),kernel_sha256=sha(path),
        old_body_end=old_end,new_body_end=new_end,export_name_collisions=overlaps,
        in_place_copy_of_resident_candidate_invalid=True,
        current_disk_epilogue_hook_RVA=hook,current_disk_hook_bytes=p.get_data(hook,5).hex(),
        late_activation_manifest_sha256=sha(ROOT/'boolean-v25/full/ntoskrnl.exe.json'),
        original_late_activation_condition=late['activation'],
        resident_candidate_omits_existing_disk_activation_hook=True,
        original_logical_epilogue_if_grown_in_place=hook+11,
        current_preparewrite_export_address_entry_RVA=eat,export_entry_is_literal_reference_not_an_instruction=True,
        no_additional_section_header_room=first_raw-header_end,existing_section_tail_zero_bytes=trailing,
        trailing_zero_presence_not_proof_of_free_space=True,
        studied_private_copy_plan=dict(status='NONEXECUTED_LAYOUT_PLAN_NOT_ADMISSION',
            preserve_canonical_helper_and_export_names=True,new_copy_RVA=reloc.VirtualAddress,new_copy_bytes=540,
            move_existing_relocation_section_forward_bytes=shift,new_relocation_directory_RVA=new_dir,
            new_SizeOfImage=new_size,file_growth_bytes=shift,
            rounded_4K_image_page_count_delta=math.ceil(new_size/4096)-math.ceil(p.OPTIONAL_HEADER.SizeOfImage/4096),
            zero_page_count_delta_not_resident_RAM_cost_certificate=True,
            keep_existing_section_characteristics=True,no_permissions_relaxed=True,
            preserve_relocation_targets_and_rebase_records_but_update_directory_and_section_offsets_required=True,
            new_copy_CALL_next_base_anchor_and_all_relative_branches_calls_must_be_reencoded=True,
            possible_bounded_selection='Only selected scalar callsites redirected after original successful v25 activation; original public helper/export and other callers retained',
            installer_patch_table_count_pages_order_publication_rollback_and_checksums_require_separate_proof=True,
            code_data_readers_loader_integrity_debug_fault_unwind_NMI_and_external_MM_consumers_remain_open=True),
        no_modified_PE_executable_or_ISO_written=True,no_new_admission=True))
    print('Zero20 in-place blocked:11bytes of CPU-helper export name; live late-hook;0header slack;49tailzeros notfree.576B relocation-shift plan recorded only.',flush=True)

if __name__=='__main__':main()
