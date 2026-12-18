"""Actual worker/common epilogue with valid already-accessed segment fixtures.

Stops before IRET. Descriptor validity here does not certify all NT4 descriptor
states or fault/debug/APC paths.
"""
from v56_common import *
from qualify_scalar_workers_v56 import arithmetic
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random

def descriptor(base,limit,access,flags):return struct.pack('<HHBBBB',limit&0xffff,base&0xffff,(base>>16)&255,access,((limit>>16)&15)|flags,(base>>24)&255)

def main():
    contract=read(OUT/'common-return/normal-contract.json');assert contract['normal']['accepted']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;frame=stack+0x800;thread=0xa0000000;target=0x00400000;pcr=0xffdff000;gdt=0x50000;teb=0x70000000
    for a in[stack,thread,target,pcr,gdt,teb]:u.mem_map(a,4096)
    table=bytearray(64)
    for index,desc in[(1,descriptor(0,0xfffff,0x9b,0xc0)),(2,descriptor(0,0xfffff,0x93,0xc0)),(3,descriptor(0,0xfffff,0xfb,0xc0)),
        (4,descriptor(0,0xfffff,0xf3,0xc0)),(6,descriptor(pcr,0xfff,0x93,0x40)),(7,descriptor(teb,0xfff,0xf3,0x40))]:table[index*8:index*8+8]=desc
    u.mem_write(gdt,bytes(table));u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,63,0))
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56c0ee17)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    rows=[]
    for n in range(256):
        combined=n>=128;kernel={k:rng.getrandbits(32)for k in names};kernel.update(esp=frame,ebp=frame,edi=target)
        saved={k:rng.getrandbits(32)for k in ['eax','ecx','edx','ebx','ebp','esi','edi']};old=rng.getrandbits(32)
        if combined:saved.update(eax=old if n%2 else old^1,edx=0,ecx=target-4)
        initialflags=2|(rng.getrandbits(12)&0x8d5);userflags=(rng.getrandbits(32)&~0x20000)|0x10000;oldseh=rng.getrandbits(32)
        u.mem_write(stack,b'\xa5'*4096);u.mem_write(thread,b'\x96'*4096);u.mem_write(pcr,b'\x69'*4096)
        u.mem_write(thread+0x4a,b'\0');write(pcr+0x124,thread);write(pcr+0x50,rng.getrandbits(32)&~15);write(target,old)
        for off,name in[(0x44,'eax'),(0x40,'ecx'),(0x3c,'edx'),(0x54,'edi'),(0x58,'esi'),(0x5c,'ebx'),(0x60,'ebp')]:write(frame+off,saved[name])
        pc=0x77f67716 if combined else 0x77f6771b
        for off,value in[(0x30,0),(0x34,0x23),(0x38,0x23),(0x50,0x3b),(0x4c,oldseh),(0x68,pc),(0x6c,0x1b),(0x70,userflags),(0x74,0x60000800),(0x78,0x23)]:write(frame+off,value)
        expected_stack=bytearray(u.mem_read(stack,4096));expected_thread=bytearray(u.mem_read(thread,4096));expected_pcr=bytearray(u.mem_read(pcr,4096));expected_thread[0x2e]=0;struct.pack_into('<I',expected_pcr,0,oldseh)
        for seg,value in [('CS',8),('SS',0x10),('DS',0x23),('ES',0x23),('FS',0x30),('GS',0)]:u.reg_write(getattr(U,'UC_X86_REG_'+seg),value)
        for name,reg in regs.items():u.reg_write(reg,kernel[name])
        u.reg_write(U.UC_X86_REG_EFLAGS,initialflags)
        start=0xeaaa1 if combined else 0x3f844;u.emu_start(base+start,base+0x3f8ed,count=160)
        assert u.reg_read(U.UC_X86_REG_EIP)==base+0x3f8ed
        expected=dict(saved,esp=frame+0x68)
        if combined:
            capture=arithmetic(saved['eax'],old,True);expected['eax']=old
            for off,value in[(0x44,old),(0x68,pc+5),(0x70,(userflags&~0x8d5)|capture),(-4,(initialflags&~0x8d5)|capture)]:struct.pack_into('<I',expected_stack,0x800+off,value)
            assert bytes(u.mem_read(target,4))==struct.pack('<I',0 if saved['eax']==old else old)
        else:assert bytes(u.mem_read(target,4))==struct.pack('<I',old)
        assert all(u.reg_read(regs[k])==expected[k]for k in names),(n,'restored GPR')
        assert u.reg_read(U.UC_X86_REG_EFLAGS)==((initialflags&~0x8d5)|arithmetic(frame+0x64,4))
        for seg,value in [('CS',8),('SS',0x10),('DS',0x23),('ES',0x23),('FS',0x3b),('GS',0)]:assert u.reg_read(getattr(U,'UC_X86_REG_'+seg))==value,(n,seg)
        assert bytes(u.mem_read(stack,4096))==bytes(expected_stack)and bytes(u.mem_read(thread,4096))==bytes(expected_thread)and bytes(u.mem_read(pcr,4096))==bytes(expected_pcr),(n,'memory effects')
        assert bytes(u.mem_read(gdt,64))==bytes(table),'All descriptors started accessed; no hidden GDT write is silently ignored'
        rows.append(dict(case=n,worker_and_return=combined))
    emit('common-return/independent-byte-oracle.json',dict(cases=256,seed=0x56c0ee17,rows=rows,
        standalone_return_cases=128,actual_Try_worker_plus_return_cases=128,contract_sha256=sha(OUT/'common-return/normal-contract.json'),
        all_GPR_segment_selectors_whole_stack_thread_PCR_and_GDT_checked=True,valid_already_accessed_descriptors_and_flat32_CS_SS_explicit=True,
        real_user_IRET_transition_not_executed=True,APC_debug_descriptor_fault_MP_and_lifetime_not_certified=True,no_system_admission=True))
    print('Common return:128 standalone +128 actual Try worker/epilogue byte cases passed to IRETD; GPR/selectors/whole stack/thread/PCR/GDT checked',flush=True)

if __name__=='__main__':main()
