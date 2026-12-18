"""Bound and execute the actual PF routing predicate in private RAM. No delivery."""
from session import *
from v59_common import pe,REF
from audit_runtime_interlocked_v55 import Resident
from capstone import *
from unicorn import *
from unicorn.x86_const import *
import struct,itertools
def main():
 guard(100)
 im=pe((REF/'sources/ntoskrnl.exe').read_bytes())
 cap=Resident.__new__(Resident)
 folder=ROOT/'performance-v58/atomic-kernel-TF386-r1/reports/run'
 meta=read(folder/'result.json');raw=(folder/'guest-ram.bin').read_bytes()
 assert sha(folder/'guest-ram.bin')==meta['ram_sha256'];cap.data=raw
 base=0x80100000;data=bytes(im.get_memory_mapped_image());md=Cs(CS_ARCH_X86,CS_MODE_32)
 spans=[(0x4208c,0x4233f),(0x3f844,0x3f8f0),(0xf2b6d,0xf2b90)]
 bound=[]
 for lo,hi in spans:
  b=data[lo:hi];assert cap.read(base+lo,len(b))==b
  bound.append(dict(start=hex(lo),end=hex(hi),sha=hashlib.sha256(b).hexdigest(),instructions=[[hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str]for i in md.disasm(b,lo)]))
 globals=[0x8014b8ac,0x80150460,0x801508f0,0x8014fc94]
 resident={hex(a):struct.unpack('<I',cap.read(a,4))[0]for a in globals}
 rows=[]
 for iff,vm,special1,special2 in itertools.product([0,512],[0,0x20000],[0,1],[0,1]):
  z=Uc(UC_ARCH_X86,UC_MODE_32)
  z.mem_map(base,(len(data)+4095)&~4095);z.mem_write(base,data)
  z.mem_map(0x30000000,8192);bp=0x30000800;z.reg_write(UC_X86_REG_EBP,bp)
  z.reg_write(UC_X86_REG_ESP,bp);z.reg_write(UC_X86_REG_EDI,0x400000)
  z.reg_write(UC_X86_REG_EFLAGS,514)
  z.mem_write(bp+0x70,struct.pack('<I',2|iff|vm))
  for a,v in [(0x8014b8ac,0),(0x80150460,special1),(0x801508f0,special2)]:z.mem_write(a,struct.pack('<I',v))
  stop=[]
  def hook(u,pc,size,opaque):
   if pc in [base+0x4212a,base+0x422eb]:
    stop.append(pc-base);u.emu_stop()
  z.hook_add(UC_HOOK_CODE,hook);z.emu_start(base+0x4211d,base+0x4233f,count=50)
  assert len(stop)==1
  expected=0x4212a if iff or special1 or special2 else 0x422eb
  assert stop[0]==expected
  rows.append(dict(saved_IF=iff,vm=vm,special=[special1,special2],route=hex(stop[0]),eax=hex(z.reg_read(UC_X86_REG_EAX))))
 write('pagefault.json',dict(time=now().isoformat(),kernel=sha(REF/'sources/ntoskrnl.exe'),ram=meta['ram_sha256'],bound=bound,resident=resident,model=rows,scope='Actual predicate bytes at 4211D. 422EB leads to 165EE bugcheck call after argument preparation. IF0 ordinary mode with both special flags zero does not call MM. No real fault injection, no full dispatcher certificate.'))
 print(resident,len(rows))
 checkpoint('pf-route','W1 page fault IF0 predicate bound to current resident bytes. Ordinary IF0 faults route toward bugcheck if special flags zero. Read pagefault.json before assuming recoverability.')
if __name__=='__main__':main()

