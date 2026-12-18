"""Materially new domain: actual ESP=EBP and one trap/scratch page."""
from v56_common import *
from qualify_scalar_workers_v56 import arithmetic
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random

def main():
    contract=read(OUT/'NTDLL-Try/worker-normal-contract-r2.json');assert contract['actual_ESP_equals_EBP']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    page=0x90000000;frame=page+0x800;target=0x00400000
    for a in[page,target]:u.mem_map(a,4096)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names}
    rng=random.Random(0x56a55a58);events=[];counts=dict(success=0,failure=0,target_reads=0,target_writes=0)
    def hook(uc,access,address,size,value,user):
        if address==target:events.append((access,size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    for n in range(256):
        state={k:rng.getrandbits(32)for k in names};state.update(esp=frame,ebp=frame,edi=target)
        old=[0,1,0x7fffffff,0x80000000,0xffffffff][n%5]if n<128 else rng.getrandbits(32);cmp=old if n%2 else old^1;desired=rng.getrandbits(32)
        live=2|(rng.getrandbits(12)&0x8d5);saved=rng.getrandbits(32);pc=0x77f67716
        u.mem_write(page,b'\xa5'*4096);write(target,old)
        for off,value in[(0x44,cmp),(0x3c,desired),(0x68,pc),(0x70,saved)]:write(frame+off,value)
        expected_page=bytearray(u.mem_read(page,4096))
        for k,reg in regs.items():u.reg_write(reg,state[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,live);events.clear();u.emu_start(base+0xeaaa1,base+0x3f844,count=80)
        assert u.reg_read(U.UC_X86_REG_EIP)==base+0x3f844
        flags=arithmetic(cmp,old,True);success=cmp==old;expected=dict(state);expected.update(eax=old,ecx=flags,edx=desired if success else state['edx'])
        assert all(u.reg_read(regs[k])==expected[k]for k in names)
        assert u.reg_read(U.UC_X86_REG_EFLAGS)==((live&~0x8d5)|arithmetic(pc,5))
        assert bytes(u.mem_read(target,4))==struct.pack('<I',desired if success else old)
        for off,value in[(0x44,old),(0x68,pc+5),(0x70,(saved&~0x8d5)|flags),(-4,(live&~0x8d5)|flags)]:struct.pack_into('<I',expected_page,0x800+off,value)
        assert bytes(u.mem_read(page,4096))==bytes(expected_page),(n,'unified trap and scratch page')
        writes=sum(access==UC_MEM_WRITE for access,size in events);reads=len(events)-writes
        assert writes==(1 if success else 0)and reads==(1 if success else 2)
        counts['success'if success else'failure']+=1;counts['target_reads']+=reads;counts['target_writes']+=writes
    emit('NTDLL-Try/worker-independent-byte-oracle-r2.json',dict(cases=256,seed=0x56a55a58,counts=counts,
        contract_sha256=sha(OUT/'NTDLL-Try/worker-normal-contract-r2.json'),actual_ESP_equals_EBP=True,IF0_DF0=True,
        all_GPR_defined_FLAGS_target_and_unified_trap_scratch_page=True,
        old_disjoint_domain_results_preserved_not_claimed_actual_entry=True,
        saved_user_flags_image_outside_arithmetic_mask_preserved=True,
        no_common_return_IRET_fault_debug_MP_or_lifetime_certificate=True,no_system_admission=True))
    print('Try386 actual ESP=EBP domain:256 new byte cases passed, unified trap/scratch page, saved flag images and target events',flush=True)

if __name__=='__main__':main()
