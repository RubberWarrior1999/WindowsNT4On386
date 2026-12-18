"""Independent byte oracle for resident same-page fast return; paging disabled.

Tests the helper, its private residual frame, and declared metadata, not NT faults.
"""
from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random

def main():
    contract=read(OUT/'context-LEA/full-fast-normal-contract.json');assert contract['theorem']['accepted']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    body=next(r for r in read(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')['full_selected_body_bindings']if r['name']=='PrepareWrite')
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    u.mem_write(base+body['RVA'],(OUT/'context-LEA/staged-helper-compact.bin').read_bytes())
    stack=0x90000000;ctx=0xa0000000;stop=0x91000000
    for a in[stack,ctx,stop]:u.mem_map(a,4096)
    u.mem_map(0xc0000000,0x400000)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names}
    rng=random.Random(0x56c07f11);events=[];current_target=[0]
    def hook(uc,access,address,size,value,user):events.append((access,address,size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    rows=[]
    for n in range(256):
        kernel=n>=128;count=1+n%4;offset=rng.randrange(0,4097-count);page=(0x80400000 if kernel else 0x00400000)+(n%16)*4096;ptr=page+offset
        pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc)
        pf=[0,0x1000,0x9f000,0x100000,0x1fff000][n%5]
        pde=(rng.getrandbits(32)&~0x87)|3|(0 if kernel else 4)
        pte=pf|(rng.getrandbits(12)&~7)|3|(0 if kernel else 4)
        u.mem_write(stack,b'\xa5'*4096);u.mem_write(ctx,b'\x96'*4096)
        context=[rng.getrandbits(32)for _ in range(9)]
        for i,value in enumerate(context):write(ctx+4*i,value)
        write(pdea,pde);write(ptea,pte);write(base+0x50c10,0x7fff0000)
        sp=stack+0x800;state={k:rng.getrandbits(32)for k in names};state['esp']=sp;flags=2|(rng.getrandbits(12)&0xcd5)
        original_pc=rng.getrandbits(32)
        for off,value in[(0,stop),(4,ptr),(8,ctx),(12,original_pc),(16,count)]:write(sp+off,value)
        before=bytearray(u.mem_read(stack,4096));before_ctx=bytes(u.mem_read(ctx,4096))
        for k,reg in regs.items():u.reg_write(reg,state[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,flags);events.clear();u.emu_start(base+0xf2c40,stop,count=300)
        assert u.reg_read(U.UC_X86_REG_EIP)==stop,(n,'did not return')
        expected=dict(state);expected.update(eax=page,edx=page,ecx=pte,esp=sp+20)
        assert all(u.reg_read(regs[k])==expected[k]for k in names),(n,'registers')
        assert u.reg_read(U.UC_X86_REG_EFLAGS)==((flags&~(0x8d5|0x400))|0x44),(n,'FLAGS')
        temp=0x800-148;before[temp:temp+128]=bytes(128)
        def exp(at,value):struct.pack_into('<I',before,at,value&0xffffffff)
        for dst,src in[(0x44,7),(0x40,6),(0x3c,5),(0x5c,4),(0x60,2),(0x58,1),(0x54,0),(0x70,8)]:exp(temp+dst,context[src])
        for dst,value in[(0x68,original_pc),(0x6c,8),(0x64,3),(0x74,context[3]+4)]:exp(temp+dst,value)
        for off,value in[(-4,state['ebp']),(-168,state['ebx']),(-172,state['esi']),(-176,state['edi']),(-180,base+0xf2c52),(-160,ptr),(-156,ptr+count-1),(-152,0)]:exp(0x800+off,value)
        assert bytes(u.mem_read(stack,4096))==bytes(before),(n,'whole private stack')
        assert bytes(u.mem_read(ctx,4096))==before_ctx
        assert bytes(u.mem_read(pdea,4))==struct.pack('<I',pde)and bytes(u.mem_read(ptea,4))==struct.pack('<I',pte)
        assert not any(address<=ptr<address+size for access,address,size in events),'Fast validation should not itself read target bytes'
        assert not any(access==UC_MEM_WRITE and not stack<=address<stack+4096 for access,address,size in events)
        rows.append(dict(case=n,kernel=kernel,width=count,offset=offset,DF_entry=bool(flags&0x400),events=len(events),PDE_reads=sum(a==pdea for _,a,_ in events),PTE_reads=sum(a==ptea for _,a,_ in events)))
    emit('context-LEA/full-fast-independent-byte-oracle.json',dict(cases=256,seed=0x56c07f11,rows=rows,
        contract_sha256=sha(OUT/'context-LEA/full-fast-normal-contract.json'),staged_body_sha256=sha(OUT/'context-LEA/staged-helper-compact.bin'),
        full_GPR_defined_FLAGS_return_private_stack_context_and_page_metadata_checked=True,
        both_user_and_kernel_normal_paths=True,entry_DF0_and_DF1_exercised=True,
        paging_off_CPU_fixture_not_actual_access_validation_or_fault_certificate=True,no_system_admission=True))
    print('Staged compact-LEA complete helper:256 independent byte cases passed, whole private stack and context, both permission branches and entry DF values',flush=True)

if __name__=='__main__':main()
