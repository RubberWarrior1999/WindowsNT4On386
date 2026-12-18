from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ
from unicorn import x86_const as U
import random

def main():
    source=REF/'sources/ntdll.dll';p=pe(source.read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;data=0xa0000000;teb=0xa0001000;stop=0x91000000;gdt=0x50000
    for at in[stack,data,teb,stop,gdt]:u.mem_map(at,0x1000)
    descriptor=struct.pack('<HHBBBB',0xfff,teb&65535,(teb>>16)&255,0x92,0x40,(teb>>24)&255)
    u.mem_write(gdt+8,descriptor)
    u.mem_write(gdt+16,bytes.fromhex('ffff00000092cf00'))
    u.mem_write(gdt+24,bytes.fromhex('ffff0000009acf00'))
    u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0))
    u.reg_write(U.UC_X86_REG_CS,24);u.reg_write(U.UC_X86_REG_SS,16);u.reg_write(U.UC_X86_REG_DS,16);u.reg_write(U.UC_X86_REG_ES,16);u.reg_write(U.UC_X86_REG_FS,8)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs=[getattr(U,'UC_X86_REG_'+k.upper())for k in names];rng=random.Random(0x567600);reads=[]
    def hook(uc,access,address,size,value,user):reads.append((address,size))
    u.hook_add(UC_HOOK_MEM_READ,hook)
    counts={'free':0,'recursive':0}
    for n in range(512):
        tid=0x100+n
        if n%2:lock=0xffffffff;rec=0;owner=0;counts['free']+=1
        else:
            rec=[1,2,0x7ffffffe][(n//2)%3]if n<128 else rng.randrange(1,0x7fffffff)
            lock=rng.randrange(rec-1,0x7fffffff);owner=tid;counts['recursive']+=1
        before=bytearray(rng.randbytes(24));struct.pack_into('<III',before,4,lock,rec,owner);struct.pack_into('<I',before,0x14,0)
        t=bytearray(rng.randbytes(0x100));struct.pack_into('<I',t,0x18,teb);struct.pack_into('<I',t,0x24,tid)
        init={k:rng.getrandbits(32)for k in names};sp=stack+0x800;init['esp']=sp
        u.mem_write(stack,b'\xa5'*4096);u.mem_write(sp,struct.pack('<II',stop,data));u.mem_write(data,bytes(before));u.mem_write(teb,bytes(t));reads.clear()
        for k,r in zip(names,regs):u.reg_write(r,init[k])
        flags=2|(rng.getrandbits(12)&0xed5);u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(base+0x7600,stop,count=50)
        assert u.reg_read(U.UC_X86_REG_EIP)==stop
        assert reads[0]==(teb+0x18,4),'Effective FS translation must be independently observed'
        expected=dict(init);expected.update(eax=0,ecx=teb,edx=data,esp=sp+8)
        assert all(u.reg_read(r)==expected[k]for k,r in zip(names,regs))
        ef=(flags&~0x8d5)|0x44;assert(u.reg_read(U.UC_X86_REG_EFLAGS)^ef)&0xffffffef==0
        struct.pack_into('<III',before,4,(lock+1)&0xffffffff,1 if lock==0xffffffff else rec+1,tid)
        assert bytes(u.mem_read(data,24))==bytes(before)and bytes(u.mem_read(teb,0x100))==bytes(t)
        expected_stack=bytearray(b'\xa5'*4096);struct.pack_into('<II',expected_stack,0x800,stop,data)
        assert bytes(u.mem_read(stack,4096))==bytes(expected_stack)
    emit('NTDLL/RtlEnter-independent-byte-oracle-r2.json',dict(cases=512,seed=0x567600,source_sha256=sha(source),paths=counts,
        FS_descriptor_loaded_and_first_read_effective_address_verified=True,flat_CS_DS_SS_ES_explicit_32bit_descriptors=True,fixture_CPL0_not_a_user_mode_fault_certificate=True,all_eight_GPR_defined_flags_object_TEB_and_stack=True,
        AF_undefined_not_constrained=True,source_LOCK_retained=True,spin_and_contended_paths_not_tested=True,
        not_a_physical_386_fault_debug_or_concurrency_certificate=True,no_system_admission=True))
    print('RtlEnter independent oracle:512 states; FS descriptor/effective read verified; free and recursive GPR/FLAGS/object/TEB/stack passed')

if __name__=='__main__':main()
