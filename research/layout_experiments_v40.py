"""Conditional PE layout experiments, never a certificate to reclaim selector bytes."""
from selector_performance_v40 import *

def main():
    path=OUT/'profiles/am386-dx40/user32-performance.candidate.bin';raw=path.read_bytes();p=pefile.PE(data=raw)
    fix=next(s for s in p.sections if s.Name.rstrip(b'\0')==b'.386fix');rel=next(s for s in p.sections if s.Name.rstrip(b'\0')==b'.reloc')
    assert fix.VirtualAddress+fix.SizeOfRawData==rel.VirtualAddress==0x50000
    cut_start=fix.PointerToRawData+fix.SizeOfRawData-4096;cut_end=cut_start+4096;assert cut_end==rel.PointerToRawData
    assert p.OPTIONAL_HEADER.AddressOfEntryPoint<0x4f000
    rels=relocations(p);assert not any(0x4f000<=a<0x53000 for a,t in rels)
    assert all(n in [4,5] or not d.Size or not (d.VirtualAddress<0x50000 and 0x4f000<d.VirtualAddress+d.Size) for n,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY))
    rows=[]
    for compact_va in [False,True]:
        b=bytearray(raw);changes=[]
        def field(obj,name,value,kind):
            off=obj.get_field_absolute_offset(name);old=struct.unpack_from('<I',b,off)[0];struct.pack_into('<I',b,off,value);changes.append(dict(offset=off,field=name,before=old,after=value,kind=kind))
        def shifted(value):
            assert not cut_start<=value<cut_end,('live raw pointer into removed page',hex(value),hex(cut_start),hex(cut_end));return value-4096 if value>=cut_end else value
        field(fix,'Misc_VirtualSize',fix.Misc_VirtualSize-4096,'section extent')
        field(fix,'SizeOfRawData',fix.SizeOfRawData-4096,'section extent')
        for s in p.sections:
            for key in ['PointerToRawData','PointerToRelocations','PointerToLinenumbers']:
                v=getattr(s,key)
                if v and key=='PointerToLinenumbers' and cut_start<=v<cut_end:
                    assert s.NumberOfLinenumbers==0,('active COFF line table blocks removal',v,s.NumberOfLinenumbers)
                    field(s,key,0,'clear stale COFF line pointer with zero line count; external readers still uncertified')
                elif v:field(s,key,shifted(v),'raw pointer')
        if p.FILE_HEADER.PointerToSymbolTable:field(p.FILE_HEADER,'PointerToSymbolTable',shifted(p.FILE_HEADER.PointerToSymbolTable),'COFF symbols')
        security=p.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if security.VirtualAddress:field(security,'VirtualAddress',shifted(security.VirtualAddress),'certificate file offset')
        debug_ranges=[]
        for e in getattr(p,'DIRECTORY_ENTRY_DEBUG',[]):
            z=e.struct;debug_ranges.append((p.get_rva_from_offset(z.get_file_offset()),z.sizeof()))
            if z.PointerToRawData:field(z,'PointerToRawData',shifted(z.PointerToRawData),'debug raw pointer')
            if z.AddressOfRawData>=0x50000 and compact_va:field(z,'AddressOfRawData',z.AddressOfRawData-4096,'debug data RVA')
            assert not 0x4f000<=z.AddressOfRawData<0x50000
        if compact_va:
            field(rel,'VirtualAddress',rel.VirtualAddress-4096,'reloc virtual move')
            field(p.OPTIONAL_HEADER.DATA_DIRECTORY[5],'VirtualAddress',p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress-4096,'reloc directory RVA')
            field(p.OPTIONAL_HEADER,'SizeOfImage',p.OPTIONAL_HEADER.SizeOfImage-4096,'reserved image extent')
        # Aggregate fields describe raw section sizes, not residency or commitment.
        q0=pefile.PE(data=bytes(b))
        for key,flag in [('SizeOfCode',0x20),('SizeOfInitializedData',0x40)]:field(p.OPTIONAL_HEADER,key,sum(s.SizeOfRawData for s in q0.sections if s.Characteristics&flag),'section-size aggregate')
        field(p.OPTIONAL_HEADER,'CheckSum',0,'checksum')
        b=b[:cut_start]+b[cut_end:];q=pefile.PE(data=bytes(b));q.OPTIONAL_HEADER.CheckSum=q.generate_checksum();data=q.write();q=pefile.PE(data=data)
        assert len(data)==len(raw)-4096 and relocations(q)==rels
        assert data[q.get_overlay_data_start_offset():]==raw[p.get_overlay_data_start_offset():]
        assert q.OPTIONAL_HEADER.AddressOfEntryPoint==p.OPTIONAL_HEADER.AddressOfEntryPoint
        # Compare every surviving section byte, allowing only typed debug metadata.
        for old,new in zip(p.sections,q.sections):
            a=bytearray(old.get_data());v=bytearray(new.get_data())
            if old.Name==fix.Name:a=a[:-4096]
            for at,size in debug_ranges:
                if old.VirtualAddress<=at<old.VirtualAddress+len(a):
                    off=at-old.VirtualAddress;a[off:off+size]=v[off:off+size]
            assert a==v,old.Name
        bases=[]
        for delta in DELTAS:
            before=mapped(raw,delta);after=mapped(data,delta)
            for at,t in rels:assert before[at:at+4]==after[at:at+4]
            for site in json.loads((ROOT/'superopt-v39/entry-inventory.json').read_text())['rows']:
                at=site['rva'];assert before[at:at+site.get('length',3)]==after[at:at+site.get('length',3)]
            assert before[0x222fc:0x22307]==after[0x222fc:0x22307]
            for n in [0,1,2,12]:
                d=p.OPTIONAL_HEADER.DATA_DIRECTORY[n];assert before[d.VirtualAddress:d.VirtualAddress+d.Size]==after[d.VirtualAddress:d.VirtualAddress+d.Size]
            bases.append(dict(delta=delta,mapped_sha256=core.sha(after),all_fixup_values_preserved=True,exports_imports_resources_IAT_preserved=True))
        name='compact-file-and-virtual' if compact_va else 'compact-file-keep-virtual-gap';dest=OUT/'layout-experiments'/(name+'.candidate.bin');put(dest,data)
        rows.append(dict(name=name,path=str(dest),sha256=core.sha(data),source_sha256=core.sha(raw),file_bytes_before=len(raw),file_bytes_after=len(data),physical_file_bytes_saved=4096,SizeOfImage_before=p.OPTIONAL_HEADER.SizeOfImage,SizeOfImage_after=q.OPTIONAL_HEADER.SizeOfImage,section_backed_virtual_bytes_removed=4096,actual_resident_or_committed_bytes_saved=None,virtual_hole_kept=not compact_va,changes=changes,base_mappings=bases,selector_bytes_conditionally_removed=680,certified_bytes=0,reference_closure_complete=False,Windows_loader_validated=False,production_eligible=False))
    atomic_json(OUT/'layout-experiments/result.json',dict(rows=rows,offline_structural_checks_passed=True,not_an_authorization_to_reuse_or_install=True,reference='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format'))
    print('Two offline layout variants; fourteen base mappings; no free-space certificate',flush=True)

if __name__=='__main__':
    try:main()
    except AssertionError as error:
        f=OUT/'profiles/am386-dx40/user32-performance.candidate.bin';p=pefile.PE(data=f.read_bytes())
        line_tables=[dict(section=s.Name.rstrip(b'\0').decode(),pointer=s.PointerToLinenumbers,count=s.NumberOfLinenumbers,claimed_bytes=s.NumberOfLinenumbers*6,claimed_end=s.PointerToLinenumbers+s.NumberOfLinenumbers*6,range_inside_file=s.PointerToLinenumbers+s.NumberOfLinenumbers*6<=len(f.read_bytes())) for s in p.sections if s.PointerToLinenumbers or s.NumberOfLinenumbers]
        atomic_json(OUT/'layout-experiments/result-blocked.json',dict(status='BLOCKED_UNRESOLVED_DEBUG_METADATA',reason=str(error),source_sha256=core.sha(f.read_bytes()),COFF_characteristics=p.FILE_HEADER.Characteristics,COFF_line_numbers_stripped=bool(p.FILE_HEADER.Characteristics&4),COFF_debug_stripped=bool(p.FILE_HEADER.Characteristics&512),line_tables=line_tables,debug_directory=[e.struct.dump_dict() for e in getattr(p,'DIRECTORY_ENTRY_DEBUG',[])],conditional_models=[dict(name='raw compaction only',file_delta=-4096,section_backed_virtual_delta=-4096,SizeOfImage_delta=0),dict(name='raw compaction plus relocation-section RVA move',file_delta=-4096,section_backed_virtual_delta=-4096,SizeOfImage_delta=-4096)],model_deltas_not_certified_savings=True,payloads_emitted=False,certified_bytes=0,active_files_changed=False,required_followup='Resolve historical split-debug / COFF line metadata and external consumers before dropping or moving its advertised storage; do not clear descriptors just to pass the layout test.'))
        print('PE layout experiment BLOCKED:',error,flush=True)
