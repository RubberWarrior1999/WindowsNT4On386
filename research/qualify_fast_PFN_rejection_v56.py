from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random

def exercise(variant):
    proof=read(OUT/('fast-PFN/rejection-'+variant+'-contract.json'));assert len(proof['paths'])==1
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    if variant=='candidate':u.mem_write(base+0xfa080,(OUT/'fast-PFN/candidate-service.bin').read_bytes())
    stack=0x90000000;frame=0xa0000000;thread=0xb0000000;pcr=0xffdff000;stop=0x91000000;data=0x00400000
    for a in[stack,frame,thread,pcr,stop]:u.mem_map(a,4096)
    u.mem_map(data,0x10000);u.mem_map(0xc0000000,0x400000);gdt=0x50000;u.mem_map(gdt,4096)
    desc=struct.pack('<HHBBBB',0xfff,pcr&65535,(pcr>>16)&255,0x93,0x40,(pcr>>24)&255);u.mem_write(gdt+8,desc)
    u.mem_write(gdt+16,bytes.fromhex('ffff00000093cf00'));u.mem_write(gdt+24,bytes.fromhex('ffff0000009bcf00'));u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0))
    for seg,selector in [('CS',24),('SS',16),('DS',16),('ES',16),('FS',8)]:u.reg_write(getattr(U,'UC_X86_REG_'+seg),selector)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56fa082);events=[];target=[0]
    def hook(uc,access,address,size,value,user):
        events.append((access,address,size,bool(uc.reg_read(U.UC_X86_REG_EFLAGS)&0x200)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    counts=dict(input_comparand_equal=0,input_comparand_unequal=0,target_reads=0,target_writes=0)
    for n in range(256):
        ptr=data+(n%16)*4096+rng.randrange(4093);pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc)
        pde=(rng.getrandbits(32)&~0x87)|7;pte=[0xa0000,0xff000,0x2000000,0xfffff000][n%4]|7|(rng.getrandbits(12)&~7)
        old=[0,1,0x7fffffff,0x80000000,0xffffffff][n%5]if n<128 else rng.getrandbits(32);cmp=old if n%2 else old^1;desired=rng.getrandbits(32)
        state={k:rng.getrandbits(32)for k in names};sp=stack+0x800;state.update(esp=sp,ebp=frame);entryflags=2|(rng.getrandbits(12)&0xed5);userflags=rng.getrandbits(32)&~0x20000
        u.mem_write(stack,b'\xa5'*4096);u.mem_write(frame,b'\x96'*4096);u.mem_write(thread,b'\x69'*4096);u.mem_write(pcr,b'\x3c'*4096)
        for a,value in[(ptr,old),(pdea,pde),(ptea,pte),(frame+0x6c,0x1b),(frame+0x70,userflags),(thread+0x128,frame),(pcr+0x124,thread),(base+0x50c10,0x7fff0000),
            (sp,stop),(sp+4,0x386ca500),(sp+8,ptr),(sp+12,desired),(sp+16,cmp)]:write(a,value)
        u.mem_write(thread+0x137,b'\x01');u.mem_write(pcr+0x24,b'\0');u.mem_write(base+0x4b440,b'\x01');u.mem_write(base+0xf9c90,b'\x01')
        before_stack=bytearray(u.mem_read(stack,4096));before_frame=bytearray(u.mem_read(frame,4096));before_thread=bytes(u.mem_read(thread,4096));before_pcr=bytes(u.mem_read(pcr,4096))
        for k,reg in regs.items():u.reg_write(reg,state[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,entryflags);events.clear();u.emu_start(base+0xfa080,base+0xf9f60,count=140)
        assert u.reg_read(U.UC_X86_REG_EIP)==base+0xf9f60
        expected=dict(state);assert all(u.reg_read(regs[k])==expected[k]for k in names)and u.reg_read(U.UC_X86_REG_EFLAGS)==entryflags
        success=cmp==old;assert bytes(u.mem_read(ptr,4))==struct.pack('<I',old)
        for off,value in[(-4,entryflags),(-8,state['eax']),(-12,state['ecx']),(-16,state['edx']),(-20,state['ebx']),(-24,base+0xfa0d1)]:struct.pack_into('<I',before_stack,0x800+off,value)
        assert bytes(u.mem_read(stack,4096))==bytes(before_stack)and bytes(u.mem_read(frame,4096))==bytes(before_frame)
        assert bytes(u.mem_read(thread,4096))==before_thread and bytes(u.mem_read(pcr,4096))==before_pcr
        target_events=[e for e in events if e[1]==ptr];assert not target_events
        assert all(stack<=a<stack+4096 for access,a,size,IF in events if access==UC_MEM_WRITE)
        counts['input_comparand_equal'if success else'input_comparand_unequal']+=1;counts['target_reads']+=0;counts['target_writes']+=0
    emit('fast-PFN/rejection-'+variant+'-byte-oracle.json',dict(cases=256,seed=0x56fa082,counts=counts,contract_sha256=sha(OUT/('fast-PFN/rejection-'+variant+'-contract.json')),
        full_prefix_to_native_fallback_not_executed=True,all_GPR_entry_kernel_FLAGS_whole_stack_trap_thread_PCR_and_target=True,
        aligned_and_unaligned_same_page_targets_exercised=True,no_atomic_target_work_before_fallback=True,
        no_target_access_observed=True,entry_kernel_FLAGS_and_saved_user_CF_channel_separate=True,
        paging_off_fixture_not_actual_syscall_fault_debug_MP_or_lifetime_certificate=True,no_system_admission=True))
    print('Rejected-PFN prefix',variant,':256 byte states passed to native fallback; all GPR/FLAGS/frame/target preserved',flush=True)

if __name__=='__main__':
    exercise('reference');exercise('candidate')
    emit('fast-PFN/rejection-pair-summary.json',dict(paired_cases=256,code_invocations=512,
        reference_sha256=sha(OUT/'fast-PFN/rejection-reference-byte-oracle.json'),candidate_sha256=sha(OUT/'fast-PFN/rejection-candidate-byte-oracle.json'),
        new_rejected_domain_not_replay_of_accepted_valid_PFN_states=True,native_fallback_not_stubbed_or_executed=True))
