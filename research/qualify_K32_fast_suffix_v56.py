from v56_common import *
from qualify_scalar_workers_v56 import arithmetic
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random

def main():
    proof=read(OUT/'private-fast-service/K32-suffix-contract.json');assert proof['normal']['accepted']
    p=pe((REF/'sources/kernel32.dll').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image());u.mem_map(0x50000,4096);u.mem_map(0x60000,4096)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x565c13f);borrow=0
    for n in range(512):
        frame=0x50800;state={k:rng.getrandbits(32)for k in names};old=rng.getrandbits(32);cmp=old if n%2 else old^1;desired=rng.getrandbits(32);ptr=0x400000+4*n
        state.update(esp=frame-4,ebp=frame,eax=old);savedbp=rng.getrandbits(32);saveddi=rng.getrandbits(32);flags=2|(rng.getrandbits(12)&0xed4)
        u.mem_write(0x50000,b'\xa5'*4096)
        for off,value in[(-4,saveddi),(0,savedbp),(4,rng.getrandbits(32)),(8,0x60000),(12,ptr),(16,desired),(20,cmp)]:u.mem_write(frame+off,struct.pack('<I',value))
        before=bytes(u.mem_read(0x50000,4096))
        for k,reg in regs.items():u.reg_write(reg,state[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(base+0x5c13f,0x60000,count=30)
        expected=dict(state,ecx=ptr,edx=desired,ebp=savedbp,edi=saveddi,esp=frame+24);expectedflags=(flags&~0x8d5)|arithmetic(cmp,old,True)
        assert all(u.reg_read(regs[k])==expected[k]for k in names)and u.reg_read(U.UC_X86_REG_EFLAGS)==expectedflags
        assert bytes(u.mem_read(0x50000,4096))==before;borrow+=bool(expectedflags&1)
    emit('private-fast-service/K32-suffix-independent-byte-oracle.json',dict(cases=512,seed=0x565c13f,public_CF1_after_kernel_handled_CF0_cases=borrow,
        contract_sha256=sha(OUT/'private-fast-service/K32-suffix-contract.json'),all_GPR_FLAGS_return_and_private_stack_checked=True,
        no_preceding_syscall_or_fallback_or_fault_debug_lifetime_certificate=True,no_system_admission=True))
    print('K32 fast suffix:512 byte states passed;',borrow,'restore public CF1 from comparison despite handled CF0 at entry',flush=True)

if __name__=='__main__':main()
