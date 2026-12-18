"""Diagnose the installed NT's STOP 71 using saved guest RAM; no VM writes."""
from pathlib import Path
import hashlib,json,struct,sys
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
import analyze_bsod71 as mem
import kernel_stage1 as core
import pefile
folder=ROOT/'reports/installed-nt-stop71'
mem.b=(folder/'guest-ram.bin').read_bytes()
process=0xff0c5a00
assert mem.read(process+0x1dc,16).split(b'\0')[0]==b'smss.exe'
status=mem.v32(process+0x68);cr3=mem.v32(process+0x18)
assert status==0xc000001d and cr3==0xb16000
oldpath=ROOT/'nt4alive-original/ntdll.dll'
newpath=ROOT/'reports/installed-boot/disk.img-ntdll.dll'
old=oldpath.read_bytes();new=newpath.read_bytes()
p=pefile.PE(data=new)
fault=0x77f67717;rva=fault-p.OPTIONAL_HEADER.ImageBase
opcode=mem.read(fault,4,cr3)
assert opcode==bytes.fromhex('0fb15104')
assert mem.read(fault&~4095,4096,cr3)==p.get_data(rva&~4095,4096)
assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
exception=struct.unpack_from('<5I',mem.b,0xb06e58)
trap=struct.unpack_from('<5I',mem.b,0xb06f6c)
assert exception==(status,0,0,fault,0)
assert trap==(fault,0x1b,0x246,0x21feb4,0x23)
changes=[(i,a,b) for i,(a,b) in enumerate(zip(old,new)) if a!=b]
checksumoff=p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
lockchanges=[i for i,a,b in changes if (a,b)==(0xf0,0x90)]
assert len(changes)==9 and len(lockchanges)==7
assert all((a,b)==(0xf0,0x90) or checksumoff<=i<checksumoff+4 for i,a,b in changes)
original_items,_=core.collect(pefile.PE(data=old))
installed_items,rejected=core.collect(p)
assert not rejected and len(original_items)==len(installed_items)==7
assert rva not in [x['rva'] for x in original_items]
assert rva in [x['rva'] for x in installed_items]
kernelpath=ROOT/'reports/installed-boot/disk.img-ntoskrnl.exe'
kernelbytes=kernelpath.read_bytes()
manifest=json.loads((ROOT/'kernel-386-v4/ntoskrnl.exe.manifest.json').read_text())
assert hashlib.sha256(kernelbytes).hexdigest()==manifest['output_sha256']
k=pefile.PE(data=kernelbytes)
exports={x.name.decode():0x80100000+x.address for x in k.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
bugcheck=struct.unpack('<5I',mem.read(exports['KiBugCheckData'],20))
assert bugcheck==(0x71,0,0,0,0)
assert k.get_data(0x950fe,3)==bytes.fromhex('8b4868'), 'ExitStatus field proof'
assert k.get_data(0xc905a,7)==bytes.fromhex('6a71e8fdd3f4ff')
assert mem.v32(0xfc813d6c)==0x801c9061
function=next(e for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'RtlTryEnterCriticalSection')
report={
 'ram_sha256':hashlib.sha256(mem.b).hexdigest(),
 'capture_stable_two_reads':json.loads((folder/'capture.json').read_text())['stable_two_reads'],
 'stop':'0x00000071 SESSION5_INITIALIZATION_FAILED','parameters':['0x0']*4,
 'process':'smss.exe','process_address':hex(process),'process_cr3':hex(cr3),
 'exit_status':hex(status),'exit_status_name':'STATUS_ILLEGAL_INSTRUCTION',
 'exception_physical_address':'0xb06e58','exception_record':[hex(x) for x in exception],
 'trap_physical_address':'0xb06f6c','trap_eip_cs_eflags_esp_ss':[hex(x) for x in trap],
 'fault_address':hex(fault),'fault_instruction':'cmpxchg dword ptr [ecx+4],edx',
 'fault_bytes':opcode.hex(),'fault_function':'RtlTryEnterCriticalSection',
 'fault_function_offset':hex(rva-function.address),
 'installed_ntdll_sha256':hashlib.sha256(new).hexdigest(),
 'original_ntdll_sha256':hashlib.sha256(old).hexdigest(),
 'installed_ntdll_checksum_valid':True,'runtime_code_page_matches_installed_file':True,
 'ntdll_difference':{'changed_bytes':9,'lock_to_nop_count':7,'other_changes':'PE checksum only'},
 'kernel_v4_preserved':True,'original_user_sites':[hex(x['rva']) for x in original_items],
 'installed_user_sites':[hex(x['rva']) for x in installed_items],
 'missing_installed_sites':[hex(x['rva']) for x in installed_items if x['rva'] not in [i['rva'] for i in original_items]],
 'startup_wait_bugcheck_return':'0x801c9061',
 'conclusion':'The installed uniprocessor NTDLL has seven LOCK prefixes replaced by NOP and a recomputed valid checksum. Two CMPXCHG fault addresses shift by one byte. The v4 shim only recognizes the original locked forms, so SMSS fails with C000001D at 77F67717, then phase1 calls KeBugCheck(71).',
 'repair_strategy':'Add the two exact installed-Ntdll non-LOCK CMPXCHG variants (RVA 768E and 7717) to both kernel shims while retaining original locked variants, byte checks, single-CPU restriction, saved registers/flags and native COW/page-fault handling. Test original CD and installed forms separately.',
 'limits':['This is a confirmed diagnosis of this stop, not a successful second-phase installation.','Installed disks and the running guest were not modified during this diagnosis.']}
(ROOT/'reports/installed-stop71-diagnosis.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
