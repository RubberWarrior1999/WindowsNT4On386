"""Read-only diagnosis of the captured NT4 STOP 71 on the Am386."""
from pathlib import Path
import sys,struct,re,json,hashlib
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
b=(ROOT/'reports/kernel-v2c-result/guest-ram.bin').read_bytes()
p=pefile.PE(str(ROOT/'nt4alive-original/ntkrnlmp.exe'))
ex={s.name.decode():s.address+0x80100000 for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
cs=Cs(CS_ARCH_X86,CS_MODE_32)
def u32(at):return struct.unpack_from('<I',b,at)[0]
def phys(va,cr3=0x30000):
 d=u32(cr3+(va>>22)*4)
 if not d&1:raise ValueError(f'PDE absent {va:08x}')
 t=u32((d&0xfffff000)+((va>>12)&1023)*4)
 if not t&1:raise ValueError(f'PTE absent {va:08x}')
 return (t&0xfffff000)+(va&4095)
def read(va,n,cr3=0x30000):
 out=b''
 while n:
  size=min(n,4096-(va&4095));at=phys(va,cr3)
  out+=b[at:at+size];n-=size;va+=size
 return out
def v32(va,cr3=0x30000):return struct.unpack('<I',read(va,4,cr3))[0]
def dis(va,n):
 return '\n'.join(f'{i.address:08x} {i.mnemonic} {i.op_str}' for i in cs.disasm(read(va,n),va))
if __name__=='__main__':
 system=v32(ex['PsInitialSystemProcess'])
 process_handle=v32(0xfc813f4c-0xd0)
 table=v32(system+0x104);entries=v32(table+0xc)
 entry=entries+(process_handle>>2)*8
 process=(v32(entry)&~7)+0x18
 name=read(process+0x1dc,16).split(b'\0')[0].decode()
 exit_status=v32(process+0x68)
 process_cr3=v32(process+0x18)
 exception=struct.unpack('<5I',read(0xfc877e58,20))
 trap=struct.unpack('<5I',read(0xfc877f6c,20))
 ntdll_path=ROOT/'nt4alive-original/ntdll.dll'
 ntdll=pefile.PE(str(ntdll_path))
 fault=trap[0];rva=fault-ntdll.OPTIONAL_HEADER.ImageBase
 opcode=read(fault,5,process_cr3)
 page=read(fault&~4095,4096,process_cr3)
 original_page=ntdll.get_data(rva&~4095,4096)
 assert name=='SMSS.EXE' and exit_status==0xc000001e
 assert exception==(exit_status,0,0,fault,0)
 assert trap==(0x77f67716,0x1b,0x246,0x21feb4,0x23)
 assert opcode==bytes.fromhex('f00fb15104') and page==original_page
 assert ex['ZwWaitForSingleObject']==0x8011cc28
 assert ex['KeBugCheck']==0x801174a8
 assert read(0x801cd035,7)==bytes.fromhex('6a71e86ca4f4ff')
 instruction=next(cs.disasm(opcode,fault))
 function=next(s for s in ntdll.DIRECTORY_ENTRY_EXPORT.symbols if s.name==b'RtlTryEnterCriticalSection')
 report={
  'input_ram_sha256':hashlib.sha256(b).hexdigest(),
  'ntdll_sha256':hashlib.sha256(ntdll_path.read_bytes()).hexdigest(),
  'system_cr3':'0x30000','system_process':hex(system),
  'process_handle':hex(process_handle),'handle_table':hex(table),
  'handle_entry':hex(entry),'process':hex(process),'process_name':name,
  'process_cr3':hex(process_cr3),'exit_status':hex(exit_status),
  'exit_status_name':'STATUS_INVALID_LOCK_SEQUENCE',
  'exit_status_field_proof':dis(0x80198f0f,18),
  'exception_record_address':'0xfc877e58',
  'exception_record':[hex(v) for v in exception],
  'trap_frame_address':'0xfc877f04',
  'trap_eip_cs_eflags_esp_ss':[hex(v) for v in trap],
  'fault_address':hex(fault),'fault_physical':hex(phys(fault,process_cr3)),
  'fault_function':function.name.decode(),
  'fault_function_offset':hex(rva-function.address),
  'fault_bytes':opcode.hex(),
  'fault_instruction':instruction.mnemonic+' '+instruction.op_str,
  'fault_page_matches_original_ntdll':True,
  'startup_wait_and_bugcheck':dis(0x801cd012,49),
  'wait_timeout_seconds':5,
  'kernel_ud_status_selection':'The original #UD handler detects prefix F0 in user-mode instructions and selects C000001E at 80143C4F; it uses C000001D otherwise.',
  'conclusion':'SMSS.EXE exits on unsupported LOCK CMPXCHG in NTDLL.RtlTryEnterCriticalSection. The phase-1 initialization wait observes the terminated process and calls KeBugCheck(71) without an exit-status argument. The existing kernel-only compatibility shim deliberately does not handle user-mode instructions.',
  'next_strategy':'Extend controlled #UD emulation to exact-image user-mode NTDLL operations, with user-address validation, page-fault handling, register/flag restoration and preserved atomicity; or patch NTDLL atomic routines with equivalent 386-safe implementations. Removing LOCK alone cannot make CMPXCHG supported.',
  'limits':['This diagnoses the current STOP 71; it does not establish that no further 486-only instructions remain in other binaries.','The analysis reads a saved guest RAM capture and does not modify the running VM, ISO or disk.']}
 (ROOT/'reports/bsod-71-diagnosis.json').write_text(json.dumps(report,indent=2),encoding='utf-8')
 print(json.dumps(report,indent=2))
