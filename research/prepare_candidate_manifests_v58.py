"""Exact PE blueprints computed in memory; no candidate kernel image is written."""
from v58_common import *

def imports(image):return[(d.dll.decode(),[(x.name.decode()if x.name else x.ordinal,x.address)for x in d.imports])for d in image.DIRECTORY_ENTRY_IMPORT]
def exports(image):return[(e.name.decode()if e.name else None,e.ordinal,e.address)for e in image.DIRECTORY_ENTRY_EXPORT.symbols]
def relocs(image):return[(x.type,x.rva)for block in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[])for x in block.entries]

def main():
    assert resumption_verified();source=REF/'sources/ntoskrnl.exe';raw=source.read_bytes();image=pe(raw);stock=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    assert 'I386StaticPrepareWrite'not in [x[0]for x in exports(stock)]
    checksum_offset=image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');helper=0xf2c40
    for name in ['zero23','enter20']:
        candidate=PARENT/('context-'+name+'/candidate-helper.bin');plan=read(PARENT/('context-'+name+'/predeclared.json'));staged=candidate.read_bytes()
        assert len(staged)==529 and sha(candidate)==plan['candidate_sha256']
        spans=[(0xf2c59,0xf2c71)]if name=='zero23'else[(0xf2c40,0xf2c4d),(0xf2c59,0xf2c71)]
        patched=bytearray(raw);ranges=[];allowed=set(range(checksum_offset,checksum_offset+4))
        for lo,hi in spans:
            off=image.get_offset_from_rva(lo);length=hi-lo;assert image.get_offset_from_rva(hi-1)==off+length-1
            before=raw[off:off+length];after=staged[lo-helper:hi-helper];patched[off:off+length]=after;allowed.update(range(off,off+length))
            ranges.append(dict(kind='instructions',RVA=lo,end_RVA=hi,file_offset=off,bytes=length,reference=before.hex(),alternative=after.hex()))
            assert not any(kind and lo<=rva<hi for kind,rva in relocs(image))
        calculated=pe(bytes(patched)).generate_checksum();struct.pack_into('<I',patched,checksum_offset,calculated)
        new=pe(bytes(patched));changed=[i for i,(a,b)in enumerate(zip(raw,patched))if a!=b];assert set(changed)<=allowed
        assert len(raw)==len(patched)and imports(new)==imports(image)and exports(new)==exports(image)and relocs(new)==relocs(image)
        assert new.OPTIONAL_HEADER.SizeOfImage==image.OPTIONAL_HEADER.SizeOfImage
        assert new.generate_checksum()==new.OPTIONAL_HEADER.CheckSum==calculated
        disk=new.get_data(helper,529);reference_disk=image.get_data(helper,529)
        assert disk[0x208:0x20d]==reference_disk[0x208:0x20d]==bytes.fromhex('e903900000')
        steady=bytearray(disk);steady[0x208:0x20d]=bytes.fromhex('5f5e5b89ec');assert bytes(steady)==staged
        ranges.append(dict(kind='PE_checksum',file_offset=checksum_offset,bytes=4,reference=raw[checksum_offset:checksum_offset+4].hex(),alternative=bytes(patched[checksum_offset:checksum_offset+4]).hex()))
        emit('candidate-manifests/'+name+'-PE-blueprint.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),profile='Performance-R53',state='NOT_ADMITTED_BLUEPRINT_ONLY',
            reference_path=str(source.relative_to(ROOT)),reference_sha256=sha(source),hypothetical_PE_sha256=hashlib.sha256(patched).hexdigest(),
            code_manifest_sha256=sha(PARENT/('context-'+name+'/predeclared.json')),steady_helper_sha256=sha(candidate),
            file_bytes=len(raw),R=ranges,actual_changed_file_offsets=changed,actual_changed_bytes=len(changed),
            difference_only_declared_instruction_spans_and_standard_PE_checksum=True,
            imports_exports_relocations_section_layout_and_image_size_unchanged=True,
            original_late_activation_hook_bytes_RVA_and_steady_restoration_unchanged=True,
            hypothetical_steady_helper_exactly_matches_accepted_candidate_bytes=True,
            stored_original_PE_checksum=image.OPTIONAL_HEADER.CheckSum,calculated_original_PE_checksum=image.generate_checksum(),new_PE_checksum=calculated,
            private_helper_export_absent_from_original_Microsoft_stock_kernel=True,
            code_growth_bytes=0,guest_image_growth_bytes=0,actual_PE_bytes_reclaimed=0,mutually_exclusive_group='PrepareWrite-initialization',
            semantic_boundaries=[dict(RVA=helper,meaning='Same legal entry data'),dict(RVA=0xf2cbd,meaning='Same GPR/definedFLAGS/full128B synthetic context, owned source/spills and unchanged suffix')],
            supported_domain_requires_actual_caller_contract_ownership_and_necessary_consumer_closure=True,
            native_fault_TF_breakpoint_recovery_API_stability_shutdown_reboot_and_persistence_gates_not_closed_by_this_manifest=True,
            candidate_PE_not_written_or_loaded=True,WORK_and_all_protected_images_unchanged=True,no_automatic_admission_or_ISO=True))
        print(name,'in-memory PE blueprint:',len(changed),'changed bytes incl checksum; no candidate PE written',flush=True)

if __name__=='__main__':main()
