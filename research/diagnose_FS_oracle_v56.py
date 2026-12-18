from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_INVALID,UcError
from unicorn import x86_const as U
p=pe((REF/'sources/ntdll.dll').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
for a,n in[(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095),(0x90000000,4096),(0xa0000000,8192),(0x91000000,4096),(0x50000,4096)]:u.mem_map(a,n)
u.mem_write(base,p.get_memory_mapped_image());teb=0xa0001000
u.mem_write(0x50008,struct.pack('<HHBBBB',0xfff,teb&65535,(teb>>16)&255,0x92,0x40,(teb>>24)&255));u.reg_write(U.UC_X86_REG_GDTR,(0,0x50000,0xfff,0));u.reg_write(U.UC_X86_REG_FS,8)
u.mem_write(0x90000800,struct.pack('<II',0x91000000,0xa0000000));u.mem_write(teb+0x18,struct.pack('<I',teb));u.mem_write(teb+0x24,struct.pack('<I',0x100))
u.mem_write(0xa0000004,struct.pack('<III',0,1,0x100));u.mem_write(0xa0000014,struct.pack('<I',0));u.reg_write(U.UC_X86_REG_ESP,0x90000800);u.reg_write(U.UC_X86_REG_EFLAGS,2)
reads=[];invalid=[]
u.hook_add(UC_HOOK_MEM_READ,lambda uc,t,a,n,v,d:reads.append(dict(PC=uc.reg_read(U.UC_X86_REG_EIP),address=a,width=n)))
def fail(uc,t,a,n,v,d):invalid.append(dict(PC=uc.reg_read(U.UC_X86_REG_EIP),address=a,width=n,type=t));return False
u.hook_add(UC_HOOK_MEM_INVALID,fail)
error=None
try:u.emu_start(base+0x7600,0x91000000,count=50)
except UcError as e:error=str(e)
record=dict(error=error,reads=reads,invalid=invalid,regs={k:u.reg_read(getattr(U,'UC_X86_REG_'+k))for k in['EIP','ESP','EAX','ECX','EDX','CS','DS','SS','FS']},
    purpose='Diagnose private oracle segment setup; no source function or OS patch',source_driver_sha256=sha(ROOT/'qualify_ntdll_enter_v56.py'))
emit('NTDLL/FS-oracle-first-diagnosis.json',record);print(record)
