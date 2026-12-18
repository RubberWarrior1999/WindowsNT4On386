"""PE debug-directory facts only; no inference that debugger consumers are absent."""
from v57_common import *


def main():
    path=REF/'sources/ntoskrnl.exe';raw=path.read_bytes();image=pe(raw)
    stock_path=ROOT/'performance-v55/original-sources/ntoskrnl.exe';stock=pe(stock_path.read_bytes())
    rows=[]
    for entry in getattr(image,'DIRECTORY_ENTRY_DEBUG',[]):
        item=entry.struct;payload=raw[item.PointerToRawData:item.PointerToRawData+item.SizeOfData]
        assert len(payload)==item.SizeOfData
        row=dict(type=item.Type,bytes=item.SizeOfData,RVA=item.AddressOfRawData,file_offset=item.PointerToRawData,payload_sha256=hashlib.sha256(payload).hexdigest())
        if item.Type==4 and len(payload)>=12:
            datatype,length,unicode=struct.unpack_from('<3I',payload)
            row.update(MISC_data_type=datatype,MISC_declared_length=length,MISC_Unicode=unicode,
                MISC_text=(payload[12:].decode('utf-16le',errors='replace')if unicode else payload[12:].decode('ascii',errors='replace')).split('\0')[0])
        rows.append(row)
    helper=0xf2c40
    section=next(s for s in image.sections if s.VirtualAddress<=helper<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData))
    emit('context-enter20/PE-debug-metadata-consumer-scope.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        kernel_sha256=sha(path),stock_kernel_sha256=sha(stock_path),PE_characteristics=image.FILE_HEADER.Characteristics,
        IMAGE_FILE_DEBUG_STRIPPED_set=bool(image.FILE_HEADER.Characteristics&0x200),debug_directory=rows,
        embedded_FPO_type3_directory_count=sum(r['type']==3 for r in rows),
        helper_section=dict(name=section.Name.rstrip(b'\0').decode(),RVA=section.VirtualAddress,virtual_size=section.Misc_VirtualSize),
        stock_image_SizeOfImage=stock.OPTIONAL_HEADER.SizeOfImage,helper_RVA=helper,
        helper_outside_stock_image=helper>=stock.OPTIONAL_HEADER.SizeOfImage,
        no_embedded_FPO_does_not_exclude_external_DBG_symbols_stackwalkers_or_instruction_decoders=True,
        necessary_consumer='ENTER20 changes first13bytes; any prologue-based unwind or breakpoint consumer must handle its own representation. Zero23 preserves this prologue. EBP chain agreement after normal prologue is narrower than asynchronous unwind compatibility.',
        no_external_symbol_file_assumed_complete_present_or_compatible=True,
        no_newer_DbgHelp_API_or_kernel_structure_used_to_certify_NT4=True,
        format_background_only='https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-fpo_data',
        no_CPU_guest_solver_or_accepted_test_replay=True,no_admission=True))
    print('Helper metadata scope recorded:PE debug stripped,',sum(r['type']==3 for r in rows),'embedded FPO directories; external/debug/unwind consumers remain explicit.',flush=True)


if __name__=='__main__':main()
