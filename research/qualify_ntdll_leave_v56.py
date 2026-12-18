from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random

def main():
    source=REF/'sources/ntdll.dll';p=pe(source.read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;data=0xa0000000;stop=0x91000000
    for at in[stack,data,stop]:u.mem_map(at,0x1000)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs=[getattr(U,'UC_X86_REG_'+k.upper())for k in names];rng=random.Random(0x5676d0)
    counts={'recursive':0,'final_uncontended':0}
    for n in range(512):
        if n%2:rec=1;lock=0;counts['final_uncontended']+=1
        else:
            rec=[2,3,0x7fffffff][(n//2)%3]if n<128 else rng.randrange(2,0x80000000)
            lock=rng.randrange(rec-1,0x80000000);counts['recursive']+=1
        owner=0x100+n;header=bytearray(rng.randbytes(24));struct.pack_into('<III',header,4,lock,rec,owner)
        init={k:rng.getrandbits(32)for k in names};sp=stack+0x800;init['esp']=sp
        u.mem_write(stack,b'\xa5'*4096);u.mem_write(sp,struct.pack('<II',stop,data));u.mem_write(data,bytes(header))
        for k,r in zip(names,regs):u.reg_write(r,init[k])
        flags=2|(rng.getrandbits(12)&0xed5);u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(base+0x76d0,stop,count=40)
        assert u.reg_read(U.UC_X86_REG_EIP)==stop
        expected=dict(init);expected.update(eax=0,edx=data,esp=sp+8)
        assert all(u.reg_read(r)==expected[k]for k,r in zip(names,regs))
        newlock=(lock-1)&0xffffffff
        ef=(flags&~0x8d5)|(4 if(newlock&255).bit_count()%2==0 else 0)|(16 if(lock&15)==0 else 0)|(64 if newlock==0 else 0)|(128 if newlock>>31 else 0)|(2048 if lock==0x80000000 else 0)
        assert u.reg_read(U.UC_X86_REG_EFLAGS)==ef
        struct.pack_into('<III',header,4,newlock,rec-1,0 if rec==1 else owner)
        assert bytes(u.mem_read(data,24))==bytes(header)
        expected_stack=bytearray(b'\xa5'*4096);struct.pack_into('<II',expected_stack,0x800,stop,data)
        assert bytes(u.mem_read(stack,4096))==bytes(expected_stack)
    emit('NTDLL/RtlLeave-independent-byte-oracle.json',dict(cases=512,seed=0x5676d0,source_sha256=sha(source),paths=counts,
        all_eight_GPR_all_defined_flags_object_and_stack=True,source_LOCK_instructions_unmodified=True,
        not_a_CPU_386_concurrency_lifetime_fault_or_debug_certificate=True,contended_wake_path_not_tested=True,no_system_admission=True))
    print('RtlLeave independent oracle:512 states, two paths, allGPR/FLAGS/object/stack; original locks retained')

if __name__=='__main__':main()
