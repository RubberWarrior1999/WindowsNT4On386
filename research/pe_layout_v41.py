"""Typed trailing-page compaction. Hypotheses are never free-space certificates.

Only a final relocation section may change virtual address. Arbitrary code/data
section motion needs a different complete reference translator and is rejected.
All edits operate on raw bytes, avoiding pefile import-thunk serialization.
"""
from v41_common import *

def compact(raw,original,start,end,move_reloc):
    p=pefile.PE(data=raw);amount=end-start;alignment=p.OPTIONAL_HEADER.SectionAlignment
    assert amount>0 and start%4096==end%4096==0 and alignment<=4096
    section=next(s for s in p.sections if s.VirtualAddress<=start<s.VirtualAddress+s.SizeOfRawData)
    rel=p.sections[-1]
    assert section==p.sections[-2] and rel.Name.rstrip(b'\0')==b'.reloc'
    assert section.VirtualAddress+section.SizeOfRawData==end==rel.VirtualAddress
    assert start>section.VirtualAddress and p.OPTIONAL_HEADER.AddressOfEntryPoint<start
    cut=section.PointerToRawData+start-section.VirtualAddress;cut_end=cut+amount
    assert cut_end==rel.PointerToRawData and amount%p.OPTIONAL_HEADER.FileAlignment==0
    rels=relocations(p);assert not any(start<=r<rel.VirtualAddress+rel.SizeOfRawData for r,t in rels),'relocation slot in removed/moved region'
    for r,t in rels:
        assert t==3
        value=struct.unpack('<I',p.get_data(r,4))[0]-p.OPTIONAL_HEADER.ImageBase
        assert not start<=value<rel.VirtualAddress+rel.SizeOfRawData,'fixup references removed/moved region'
    for index,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY):
        if index in [4,5] or not d.Size:continue
        assert d.VirtualAddress+d.Size<=start or d.VirtualAddress>=end+rel.SizeOfRawData,('directory overlaps cut/move',index)
    contract={r['section']:r for r in coff_contract(raw,original)};b=bytearray(raw);changes=[]
    def field(obj,name,value):
        at=obj.get_field_absolute_offset(name);old=struct.unpack_from('<I',b,at)[0]
        if old!=value:struct.pack_into('<I',b,at,value);changes.append(dict(offset=at,field=name,old=old,new=value))
    def shift(x):
        assert not cut<=x<cut_end,('file pointer into removed page',hex(x))
        return x-amount if x>=cut_end else x
    field(section,'SizeOfRawData',section.SizeOfRawData-amount)
    field(section,'Misc_VirtualSize',min(section.Misc_VirtualSize,start-section.VirtualAddress))
    for s in p.sections:
        if s.PointerToRawData:field(s,'PointerToRawData',shift(s.PointerToRawData))
        if s.PointerToRelocations:
            assert s.PointerToRelocations+s.NumberOfRelocations*10<=len(raw)
            assert not (s.PointerToRelocations<cut_end and cut<s.PointerToRelocations+s.NumberOfRelocations*10)
            field(s,'PointerToRelocations',shift(s.PointerToRelocations))
        if s.PointerToLinenumbers:
            c=contract[s.Name.rstrip(b'\0').decode()]
            if c['classification']=='INHERITED_EXTERNAL_OR_STALE_SPLIT_DEBUG_DESCRIPTOR':continue
            assert s.PointerToLinenumbers+s.NumberOfLinenumbers*6<=len(raw),'unresolved COFF line table'
            assert not (s.PointerToLinenumbers<cut_end and cut<s.PointerToLinenumbers+s.NumberOfLinenumbers*6)
            field(s,'PointerToLinenumbers',shift(s.PointerToLinenumbers))
    if p.FILE_HEADER.PointerToSymbolTable:raise AssertionError('COFF symbol/string relocation requires a typed parser')
    security=p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    assert not security.Size,'signed image requires an explicit signature policy'
    for d in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
        z=d.struct
        if z.PointerToRawData:
            assert not (z.PointerToRawData<cut_end and cut<z.PointerToRawData+z.SizeOfData)
            field(z,'PointerToRawData',shift(z.PointerToRawData))
        assert not start<=z.AddressOfRawData<end,'live debug RVA in removed page'
        if move_reloc and z.AddressOfRawData>=end:field(z,'AddressOfRawData',z.AddressOfRawData-amount)
    if move_reloc:
        field(rel,'VirtualAddress',rel.VirtualAddress-amount)
        field(p.OPTIONAL_HEADER.DATA_DIRECTORY[5],'VirtualAddress',p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress-amount)
        field(p.OPTIONAL_HEADER,'SizeOfImage',p.OPTIONAL_HEADER.SizeOfImage-amount)
    interim=pefile.PE(data=b)
    for name,flag in [('SizeOfCode',0x20),('SizeOfInitializedData',0x40)]:field(p.OPTIONAL_HEADER,name,sum(s.SizeOfRawData for s in interim.sections if s.Characteristics&flag))
    data=checksum(bytes(b[:cut]+b[cut_end:]));q=pefile.PE(data=data)
    assert len(data)==len(raw)-amount and q.verify_checksum() and relocations(q)==rels
    before_debug=debug_payloads(raw);after_debug=debug_payloads(data)
    assert [(d['type'],d['size'],d['sha256'],d['misc_path']) for d in before_debug]==[(d['type'],d['size'],d['sha256'],d['misc_path']) for d in after_debug]
    assert raw[p.get_overlay_data_start_offset():]==data[q.get_overlay_data_start_offset():]
    maps=[]
    for delta in DELTAS:
        before=mapped(raw,delta);after=mapped(data,delta)
        expected=bytearray(before[:start])
        # Header and typed DEBUG_DIRECTORY file pointers may legitimately differ.
        for c in changes:
            at=p.get_rva_from_offset(c['offset']);expected[at:at+4]=after[at:at+4]
        at=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');expected[at:at+4]=after[at:at+4]
        assert bytes(expected)==after[:start],'surviving mapped bytes differ outside typed fields'
        oldrel=before[rel.VirtualAddress:rel.VirtualAddress+rel.SizeOfRawData]
        assert oldrel==after[q.sections[-1].VirtualAddress:q.sections[-1].VirtualAddress+q.sections[-1].SizeOfRawData]
        maps.append(dict(delta=delta,sha256=core.sha(after),surviving_bytes_preserved=True))
    return data,dict(changes=changes,COFF_policy=list(contract.values()),maps=maps,physical_file_reduction=amount,section_image_backed_capacity_reduction=amount,SizeOfImage_reduction=amount if move_reloc else 0,actual_residency_reduction=None,debug_payloads_preserved=True,external_DBG_rebased_or_validated=False,certified_reusable_bytes=0,reference_closure_complete=False,production_eligible=False)
