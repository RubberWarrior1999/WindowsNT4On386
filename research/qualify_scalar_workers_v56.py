from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random

def arithmetic(a,b,sub=False):
    result=((a-b)if sub else(a+b))&0xffffffff;sa=a if a<0x80000000 else a-0x100000000;sb=b if b<0x80000000 else b-0x100000000
    signed=sa-sb if sub else sa+sb
    return(int(a<b)if sub else int(a+b>0xffffffff))|(4 if(result&255).bit_count()%2==0 else 0)|(16 if((a&15)<(b&15)if sub else(a&15)+(b&15)>15)else 0)|(64 if result==0 else 0)|(128 if result>>31 else 0)|(2048 if not-0x80000000<=signed<=0x7fffffff else 0)

def main():
    summary=read(OUT/'scalar-workers/source-and-normal-summary.json');p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;data=0xa0000000;stop=0x91000000
    for a in[stack,data,stop]:u.mem_map(a,4096)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56ca110);events=[];rows=[]
    def hook(uc,access,address,size,value,user):
        if data<=address<data+4:events.append(dict(access=access,address=address,width=size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    for binding in summary['bindings']:
        name=binding['name'];counts={'target_reads':0,'target_writes':0,'CAS_success':0,'CAS_failure':0}
        for n in range(256):
            frame=stack+0x800;caller={k:rng.getrandbits(32)for k in names};caller.update(ecx=data,esp=frame+36)
            old=[0,1,0x7fffffff,0x80000000,0xffffffff,0xfffffffe][n%6]if n<128 else rng.getrandbits(32)
            if name=='InterlockedIncrement':caller['eax']=1
            if name=='InterlockedDecrement':caller['eax']=0xffffffff
            if name=='InterlockedCompareExchange':caller['eax']=old if n%2 else old^1
            contextflags=2|(rng.getrandbits(12)&0xed5);liveflags=2|(rng.getrandbits(12)&0x8d5)
            u.mem_write(stack,b'\xa5'*4096);u.mem_write(data,struct.pack('<I',old))
            def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
            slots={'edi':0,'esi':4,'ebp':8,'ebx':16,'edx':20,'ecx':24,'eax':28}
            for k,off in slots.items():write(frame+off,caller[k])
            write(frame+12,frame+32);write(frame+32,contextflags);write(frame+36,stop)
            if name=='InterlockedCompareExchange':write(frame+40,caller['eax'])
            before=bytearray(u.mem_read(stack,4096));live={k:rng.getrandbits(32)for k in names};live.update(esp=frame,ebp=frame,edi=data)
            for k,reg in regs.items():u.reg_write(reg,live[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,liveflags);events.clear();u.emu_start(base+binding['post_PrepareWrite_RVA'],stop,count=120)
            assert u.reg_read(U.UC_X86_REG_EIP)==stop,(name,n)
            if name in['InterlockedIncrement','InterlockedDecrement']:
                delta=caller['eax'];new=(old+delta)&0xffffffff;capture=arithmetic(old,delta);final=capture if name.endswith('Increment')else arithmetic(old,1,True)^1
            elif name=='InterlockedExchangeAdd':new=(old+caller['edx'])&0xffffffff;capture=final=arithmetic(old,caller['edx'])
            elif name=='InterlockedCompareExchange':new=caller['edx']if caller['eax']==old else old;capture=final=arithmetic(caller['eax'],old,True)
            else:new=caller['edx'];capture=final=0x44
            expected=dict(caller);expected.update(eax=new if name in['InterlockedIncrement','InterlockedDecrement']else old,esp=frame+(44 if name=='InterlockedCompareExchange'else 40))
            if name=='InterlockedExchangeAdd':expected['edx']=old
            assert all(u.reg_read(regs[k])==expected[k]for k in names),(name,n)
            assert u.reg_read(U.UC_X86_REG_EFLAGS)==((contextflags&~0x8d5)|final)
            assert bytes(u.mem_read(data,4))==struct.pack('<I',new)
            struct.pack_into('<I',before,0x800+(20 if name=='InterlockedExchangeAdd'else 28),old)
            struct.pack_into('<I',before,0x820,(contextflags&~0x8d5)|capture);struct.pack_into('<I',before,0x7fc,(liveflags&~0x8d5)|capture)
            assert bytes(u.mem_read(stack,4096))==bytes(before),(name,n,'private flags/stack mismatch')
            writes=sum(e['access']==UC_MEM_WRITE for e in events);reads=len(events)-writes
            if name=='InterlockedCompareExchange':
                success=caller['eax']==old;assert writes==(1 if success else 0);assert reads==(1 if success else 2)
                counts['CAS_success'if success else'CAS_failure']+=1
            else:assert writes==reads==1
            counts['target_reads']+=reads;counts['target_writes']+=writes
        rows.append(dict(name=name,cases=256,counts=counts,all_GPR_defined_FLAGS_target_and_full_private_stack=True))
    emit('scalar-workers/independent-byte-oracle.json',dict(cases=1280,seed=0x56ca110,rows=rows,
        source_sha256=sha(REF/'sources/ntoskrnl.exe'),source_binding_sha256=sha(OUT/'scalar-workers/source-and-normal-summary.json'),
        source_POPAD_skips_saved_ESP_verified=True,entry_control_flags_distinct_from_live_helper_flags=True,
        kernel_CAS_failure_target_write_absent_and_two_reads_observed=True,
        post_PrepareWrite_only_not_a_full_memory_guard_or_fault_or_MP_certificate=True,no_system_admission=True))
    print('Five selected scalar workers:1280 byte-oracle states passed; allGPR/FLAGS/target/private-stack; kernel CAS failure two reads,no target write')

if __name__=='__main__':main()
