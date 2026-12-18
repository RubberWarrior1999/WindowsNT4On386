"""New full selected-entry byte tests, including real PrepareWrite fast body.

Not a replay of the post-helper worker bank and not a paging/fault certificate.
"""
from v56_common import *
from qualify_scalar_workers_v56 import arithmetic
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random

def main():
    proof=read(OUT/'scalar-composition/normal-summary.json');assert len(proof['contracts'])==5
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    routes=read(ROOT/'performance-v55/resident-scalar-Interlocked-selection.json')['routes']
    helper=next(r for r in read(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')['full_selected_body_bindings']if r['name']=='PrepareWrite')
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    u.mem_write(base+helper['RVA'],bytes.fromhex(helper['resident_bytes']))
    for route in routes:
        for start,data in [(route['resident_jump']['RVA'],bytes.fromhex(route['resident_jump']['bytes'])),(route['helper_prefix_RVA'],bytes.fromhex(route['helper_resident_jump']))]:u.mem_write(base+start,data)
    stack=0x90000000;stop=0x91000000
    for a in[stack,stop]:u.mem_map(a,4096)
    for a in[0x00400000,0x80400000]:u.mem_map(a,0x10000)
    u.mem_map(0xc0000000,0x400000)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56c04f05)
    events=[];data_address=[0]
    def hook(uc,access,address,size,value,user):
        events.append((access,address,size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    rows=[]
    for route in routes:
        name=route['export'];counts=dict(cases=256,target_reads=0,target_writes=0,CAS_success=0,CAS_failure=0)
        for n in range(256):
            kernel=n>=128;page=(0x80400000 if kernel else 0x00400000)+(n%16)*4096;ptr=page+4*rng.randrange(1024)
            pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc)
            pde=(rng.getrandbits(32)&~0x87)|3|(0 if kernel else 4);pte=[0,0x1000,0x9f000,0x100000,0x1fff000][n%5]|3|(0 if kernel else 4)
            sp=stack+0x800;frame=sp-36;caller={k:rng.getrandbits(32)for k in names};caller.update(esp=sp,ecx=ptr)
            old=[0,1,0x7fffffff,0x80000000,0xffffffff,0xfffffffe][n%6]if n<128 else rng.getrandbits(32)
            flags=2|(rng.getrandbits(12)&0xed5);comparand=old if n%2 else old^1
            u.mem_write(stack,b'\xa5'*4096);write(ptr,old);write(pdea,pde);write(ptea,pte);write(base+0x50c10,0x7fff0000)
            write(sp,stop);write(sp+4,comparand);before=bytearray(u.mem_read(stack,4096))
            for k,reg in regs.items():u.reg_write(reg,caller[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);events.clear();u.emu_start(base+route['export_RVA'],stop,count=600)
            assert u.reg_read(U.UC_X86_REG_EIP)==stop,(name,n,'return')
            body=dict(caller)
            if name=='InterlockedIncrement':body['eax']=1
            elif name=='InterlockedDecrement':body['eax']=0xffffffff
            elif name=='InterlockedCompareExchange':body['eax']=comparand
            elif name=='InterlockedExchange':body['eax']=old
            if name in ['InterlockedIncrement','InterlockedDecrement']:
                new=(old+body['eax'])&0xffffffff;capture=arithmetic(old,body['eax']);final=capture if name.endswith('Increment')else arithmetic(old,1,True)^1
            elif name=='InterlockedExchangeAdd':new=(old+caller['edx'])&0xffffffff;capture=final=arithmetic(old,caller['edx'])
            elif name=='InterlockedCompareExchange':new=caller['edx']if comparand==old else old;capture=final=arithmetic(comparand,old,True)
            else:new=caller['edx'];capture=final=0x44
            expected=dict(caller);expected.update(eax=new if name in ['InterlockedIncrement','InterlockedDecrement']else old,esp=sp+(8 if name=='InterlockedCompareExchange'else 4))
            if name=='InterlockedExchangeAdd':expected['edx']=old
            assert all(u.reg_read(regs[k])==expected[k]for k in names),(name,n,'GPR')
            assert u.reg_read(U.UC_X86_REG_EFLAGS)==((flags&~0x8d5)|final),(name,n,'FLAGS')
            assert bytes(u.mem_read(ptr,4))==struct.pack('<I',new)
            def exp(address,value):struct.pack_into('<I',before,address-stack,value&0xffffffff)
            context=[body['edi'],body['esi'],body['ebp'],sp-4,body['ebx'],body['edx'],body['ecx'],body['eax'],flags]
            for i,value in enumerate(context):exp(frame+4*i,value)
            instruction=base+route['resident_jump']['RVA'];callee_sp=frame-20;temp=callee_sp-148
            for off,value in[(-4,4),(-8,instruction),(-12,frame),(-16,ptr),(-20,base+route['selected_compatible_body']+0x2b)]:exp(frame+off,value)
            for i in range(32):exp(temp+4*i,0)
            for dst,src in[(0x44,7),(0x40,6),(0x3c,5),(0x5c,4),(0x60,2),(0x58,1),(0x54,0),(0x70,8)]:exp(temp+dst,context[src])
            for dst,value in[(0x68,instruction),(0x6c,8),(0x64,3),(0x74,context[3]+4)]:exp(temp+dst,value)
            for off,value in[(-4,frame),(-168,base),(-172,caller['esi']),(-176,ptr),(-180,base+0xf2c52),(-160,ptr),(-156,ptr+3),(-152,0)]:exp(callee_sp+off,value)
            exp(frame+(20 if name=='InterlockedExchangeAdd'else 28),old);exp(frame+32,(flags&~0x8d5)|capture)
            helper_flags=(flags&~(0x8d5|0x600))|0x44
            exp(frame-4,(helper_flags&~0x8d5)|capture)
            assert bytes(u.mem_read(stack,4096))==bytes(before),(name,n,'complete private stack')
            assert bytes(u.mem_read(pdea,4))==struct.pack('<I',pde)and bytes(u.mem_read(ptea,4))==struct.pack('<I',pte)
            target_events=[(access,a,size)for access,a,size in events if a==ptr]
            writes=sum(access==UC_MEM_WRITE for access,a,size in target_events);reads=len(target_events)-writes
            if name=='InterlockedCompareExchange':
                success=comparand==old;assert writes==(1 if success else 0)and reads==(1 if success else 2)
                counts['CAS_success'if success else'CAS_failure']+=1
            elif name=='InterlockedExchange':assert reads==2 and writes==1
            else:assert reads==writes==1
            assert not any(access==UC_MEM_WRITE and not(stack<=a<stack+4096 or a==ptr)for access,a,size in events)
            counts['target_reads']+=reads;counts['target_writes']+=writes
        rows.append(dict(name=name,**counts))
    emit('scalar-composition/independent-byte-oracle.json',dict(cases=1280,seed=0x56c04f05,rows=rows,
        proof_sha256=sha(OUT/'scalar-composition/normal-summary.json'),actual_resident_helper_executed_not_stubbed=True,
        export_entry_through_return_with_full_private_stack=True,both_user_and_kernel_permissions_and_entry_IF_DF_exercised=True,
        paging_off_fixture_not_fault_or_debug_or_atomicity_certificate=True,no_system_admission=True))
    print('Full selected scalar entry + actual resident helper + return:1280 new byte cases passed, whole private stack, Exchange two target reads and CAS branch events verified',flush=True)

if __name__=='__main__':main()
