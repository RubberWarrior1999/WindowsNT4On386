"""Correct a metadata reader without rewriting any sealed v57 artifact."""
from v58_common import *

def main():
    path=REF/'sources/ntoskrnl.exe';raw=path.read_bytes();image=pe(raw)
    old_path=PARENT/'context-enter20/PE-debug-metadata-consumer-scope.json';old=read(old_path);rows=[]
    for entry in getattr(image,'DIRECTORY_ENTRY_DEBUG',[]):
        s=entry.struct;payload=raw[s.PointerToRawData:s.PointerToRawData+s.SizeOfData]
        row=dict(type=s.Type,bytes=s.SizeOfData,payload_sha256=hashlib.sha256(payload).hexdigest())
        if s.Type==4 and len(payload)>=12:
            datatype,length,unicode=struct.unpack_from('<IIB',payload)
            assert 12<=length<=len(payload)and unicode in [0,1]
            data=payload[12:length];text=data.decode('utf-16le'if unicode else'ascii',errors='strict').split('\0')[0]
            row.update(MISC_data_type=datatype,MISC_declared_length=length,MISC_Unicode_BYTE=unicode,
                MISC_reserved_bytes=payload[9:12].hex(),MISC_text=text)
        rows.append(row)
    assert sha(path)==old['kernel_sha256']and [x['payload_sha256']for x in rows]==[x['payload_sha256']for x in old['debug_directory']]
    emit('context-enter20/PE-debug-metadata-reader-correction.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        sealed_parent_path=str(old_path.relative_to(ROOT)),sealed_parent_sha256=sha(old_path),kernel_sha256=sha(path),debug_directory=rows,
        correction='Unicode occupies one BYTE at+8, followed by three reserved bytes; v57 incorrectly interpreted the four bytes as a DWORD.',
        changed_conclusion='MISC filename is ASCII, not Unicode; payload and directory facts remain unchanged.',
        unchanged_scope={k:old[k]for k in ['embedded_FPO_type3_directory_count','helper_outside_stock_image','stock_image_SizeOfImage','helper_RVA','necessary_consumer']},
        no_external_DBG_presence_or_unwind_compatibility_inferred=True,no_admission=True,
        format_source='https://chromium.googlesource.com/external/msysgit/msysgit/+/chromium-1.9.0/mingw/include/winnt.h'))
    print('MISC reader corrected from exact unchanged payload:',rows,flush=True)

if __name__=='__main__':main()
