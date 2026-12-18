"""Read-only diagnosis of the installed NT4 WINSRV hard error after kernel v5."""
from pathlib import Path
import sys,struct,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT),str(ROOT.parent/'xp486-cpuid/tools/python')]
import analyze_bsod71 as mem
import kernel_stage1 as core
import pefile
out=ROOT/'reports/winsrv-analysis'
capture=ROOT/'reports/kernel-v5-winsrv-stop'
mem.b=(capture/'guest-ram.bin').read_bytes()
cr3=0x1061000;process=0xff0beba0;frame=0xfc88bf04
assert mem.read(process+0x1dc,16).split(b'\0')[0]==b'csrss.exe'
assert mem.v32(process+0x18)==cr3
assert mem.read(0x7ffe0030,18,cr3).decode('utf-16le')=='D:\\WINNT\0'
exception=struct.unpack_from('<5I',mem.b,0x1070a3c)
assert exception==(0xc000001d,0,0,0x77f05143,0)
assert mem.read(0x21fa3c,20,cr3)==struct.pack('<5I',*exception)
saved_edi=mem.v32(frame+0x54)
assert saved_edi==0xc000001d
csrsrv_data=(out/'csrsrv.dll').read_bytes();csrsrv=pefile.PE(data=csrsrv_data)
imports={e.address:e.name for d in csrsrv.DIRECTORY_ENTRY_IMPORT for e in d.imports}
assert imports[0x5ff96078]==b'LdrLoadDll'
assert imports[0x5ff9605c]==b'NtRaiseHardError'
assert csrsrv.get_data(0x5014,6)==bytes.fromhex('ff257860f95f')
assert csrsrv.get_data(0x1673,11)==bytes.fromhex('e89c3900008bf885ff7d31')
assert csrsrv.get_data(0x16a4,11)==bytes.fromhex('68350100c0ff155c60f95f')
assert mem.v32(0x21fea4,cr3)==0x5ff916af
def string(at):
 length,maximum,ptr=struct.unpack('<HHI',mem.read(at,8,cr3))
 assert length<=maximum
 return mem.read(ptr,length,cr3).decode('utf-16le')
assert string(0x21fee4)=='winsrv'
assert string(0x21fecc)=='Default Load Path'
kernel=pefile.PE(str(ROOT/'kernel-386-v5/ntoskrnl.exe'))
bugexport=next(e.address+0x80100000 for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KiBugCheckData')
bugcheck=struct.unpack('<5I',mem.read(bugexport,20))
assert bugcheck[0]==0xc0000135
data=(out/'kernel32.dll').read_bytes();p=pefile.PE(data=data)
assert p.OPTIONAL_HEADER.ImageBase==0x77f00000
assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
function=next(e for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'InterlockedExchange')
assert function.address==0x5138 and p.get_data(0x5142,4)==bytes.fromhex('900fb111')
items,rejected=core.collect(p)
assert not rejected and len(items)==5
variants=[]
for name in ['kernel32-cd.cab','kernel32-up.cab']:
 b=(out/'expanded'/name).read_bytes();pe=pefile.PE(data=b)
 ops,bad=core.collect(pe);assert not bad and len(ops)==5
 variants.append({'file':name,'sha256':hashlib.sha256(b).hexdigest(),'matches_installed':b==data,'atomic_sites':[{'rva':hex(x['rva']),'bytes':x['bytes'],'instruction':x['asm']} for x in ops]})
assert any(x['matches_installed'] for x in variants)
audit=json.loads((out/'dependency-audit.json').read_text())
assert not audit['missing_files'] and not audit['missing_imports']
assert all(x['checksum_valid'] for x in audit['files'])
report={
 'ram_sha256':hashlib.sha256(mem.b).hexdigest(),
 'stable_two_reads':json.loads((capture/'capture.json').read_text())['stable_two_reads'],
 'displayed_error':'C0000135 Unable To Locate DLL winsrv',
 'process':'csrss.exe','process_address':hex(process),'process_cr3':hex(cr3),
 'system_root':'D:\\WINNT','all_static_dependencies_present':True,
 'all_imports_resolved':True,'all_dependency_checksums_valid':True,
 'actual_loader_status':'0xC000001D STATUS_ILLEGAL_INSTRUCTION',
 'saved_user_edi':hex(saved_edi),'trap_frame_address':hex(frame),
 'exception_record_physical':'0x1070a3c','exception_record_virtual':'0x21fa3c',
 'exception_record':[hex(v) for v in exception],
 'fault_address':'0x77F05143','fault_module':'KERNEL32.DLL',
 'fault_function':'InterlockedExchange','function_offset':'0xB',
 'fault_bytes':'0fb111','fault_instruction':'cmpxchg dword ptr [ecx],edx',
 'installed_kernel32_sha256':hashlib.sha256(data).hexdigest(),
 'loader_call':'CSRSRV 5FF91673 calls LdrLoadDll and stores status in EDI at 5FF91678',
 'generic_error_call':'For any negative loader status, CSRSRV 5FF916A4 supplies hardcoded C0000135 to NtRaiseHardError; original status remains in saved EDI.',
 'hard_error_arguments':['winsrv','Default Load Path'],
 'kernel32_cd_variants':variants,
 'conclusion':'WINSRV is present. CSRSS cannot load its dependency graph because an unsupported CMPXCHG in KERNEL32.InterlockedExchange raises C000001D. CSRSRV replaces that loader status with a generic C0000135 hard-error message. The v5 exact-site user shim covers NTDLL only, not KERNEL32.',
 'next_patch':'Add five KERNEL32 interlocked sites, including CD and installed uniprocessor variants, to the controlled user-mode emulation. Preserve exact instruction bytes, single-CPU atomicity, saved flags/registers, user page permissions and native COW/page-fault retries.',
 'limits':['KERNEL32 was unloaded after the failed LdrLoadDll, so its code page is no longer mapped at the final stop; the fault address is preserved in the exception record and resolves to CMPXCHG in the verified installed image.','No VM, disk or ISO changes were made during this diagnosis.','Resolving this error does not establish that the remaining GUI components are 386-compatible.']}
(ROOT/'reports/winsrv-failure-diagnosis.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
