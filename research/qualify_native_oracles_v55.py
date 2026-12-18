"""Independent whole-byte execution/oracle checks. Unicorn is not NT4/386 hardware."""
from v55_common import *
import random
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UcError
from unicorn import x86_const as U

NAMES=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
REG={name:getattr(U,'UC_X86_REG_'+name.upper()) for name in NAMES}
MASK32=0xffffffff
def arithmetic(a,b,subtract=False):
    result=(a-b if subtract else a+b)&MASK32
    signed=lambda n:n if n<2**31 else n-2**32
    wide=signed(a)-signed(b) if subtract else signed(a)+signed(b)
    carry=a<b if subtract else a+b>MASK32
    af=(a&15)<(b&15) if subtract else (a&15)+(b&15)>15
    return int(carry)|(4 if (result&255).bit_count()%2==0 else 0)|(16 if af else 0)|(64 if not result else 0)|(result&0x80000000 and 128 or 0)|(2048 if not -(2**31)<=wide<2**31 else 0)
def u32(v):return struct.pack('<I',v&MASK32)
def u64(v):return struct.pack('<Q',v&((1<<64)-1))

def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    uc=Uc(UC_ARCH_X86,UC_MODE_32);uc.mem_map(base,(image.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
    uc.mem_write(base,image.get_memory_mapped_image())
    stack=0x90000000;data=0xa0000000;stop=0x91000000
    uc.mem_map(stack,0x10000);uc.mem_map(data,0x10000);uc.mem_map(stop,0x1000);uc.mem_write(stop,b'\x90')
    rng=random.Random(0x55000061);rows=[];cases=0
    functions=[('MmSizeOfMdl',0x1fd52),('Exfi386Increment',0x3e38c),('Exfi386Decrement',0x3e398),
        ('ExAddLargeInteger',0x3e428),('SListPush-UP',0x3e37c),('SListPop-UP',0x3e368),('CompareExchange64-UP',0x3e3ec)]
    for name,rva in functions:
        checked=0
        for case in range(160):
            uc.mem_write(stack,bytes(0x10000));uc.mem_write(data,bytes(0x10000))
            initial={r:rng.getrandbits(32) for r in NAMES};sp=stack+0x8000+(case%16)*16;initial['esp']=sp
            entry_flags=2|(rng.getrandbits(12)&0xed5);uc.mem_write(sp,u32(stop));expected=dict(initial)
            expected_flags=entry_flags;flags_mask=0xffffffff;memory_checks=[]
            old=rng.getrandbits(32);old64=rng.getrandbits(64);desired=rng.getrandbits(64)
            if name=='MmSizeOfMdl':
                va=rng.getrandbits(32);length=([1,4095,4096,4097,0x7fffffff][case] if case<5 else rng.randrange(1,0x80000000))
                uc.mem_write(sp+4,u32(va)+u32(length));pages=((va&4095)+length+4095)//4096
                temporary=(va&4095)+((length-1)&4095);shifted=(temporary//4096)*4
                expected.update(eax=28+4*pages,ecx=(length-1)&4095,edx=((length-1)//4096)*4,esp=sp+12)
                expected_flags=(entry_flags&~0x8d5)|((temporary>>9)&1)|(4 if shifted.bit_count()%2==0 else 0)|(64 if shifted==0 else 0)
                flags_mask=0xfffff7ef
            elif name in ['Exfi386Increment','Exfi386Decrement']:
                initial['ecx']=data;uc.mem_write(data,u32(old));new=(old+(1 if name.endswith('Increment') else -1))&MASK32
                encoded=0x8000 if new&0x80000000 else 0x4000 if new==0 else 0
                expected=dict(initial);expected.update(eax=encoded,esp=sp+4)
                expected_flags=(entry_flags&~0x8d5)|4|(64 if encoded==0 else 0);flags_mask=0xffffffef
                memory_checks=[(data,u32(new))]
            elif name=='ExAddLargeInteger':
                uc.mem_write(data,u64(old64));uc.mem_write(sp+4,u32(data)+u64(desired)+u32(data+0x300))
                new=(old64+desired)&((1<<64)-1)
                expected.update(eax=old64&MASK32,edx=old64>>32,ecx=new&MASK32,esp=sp+20)
                expected_flags=(entry_flags&~0x8d5)|arithmetic(sp-4,8,True);memory_checks=[(data,u64(new))]
            elif name=='SListPush-UP':
                head=data;node=data+0x100;oldnext=data+0x200 if case&1 else 0;counter=rng.randrange(0,1000)
                initial.update(ecx=head,edx=node);uc.mem_write(head,u32(oldnext)+u32(counter));uc.mem_write(sp+4,u32(data+0x300))
                expected=dict(initial);expected.update(esp=sp+8)
                memory_checks=[(node,u32(oldnext)),(head,u32(node)+u32(counter+1))]
            elif name=='SListPop-UP':
                head=data;node=data+0x100 if case&1 else 0;nxt=data+0x200 if case%3 else 0;counter=rng.randrange(1,1000) if node else 0
                initial['ecx']=head;uc.mem_write(head,u32(node)+u32(counter))
                if node:uc.mem_write(node,u32(nxt))
                expected=dict(initial);expected.update(eax=node,esp=sp+4)
                memory_checks=[(head,u32(nxt if node else 0)+u32(counter-1 if node else counter))]
            else:
                desiredptr=data+0x100;comparandptr=data+0x200;comparand=old64 if case%3==0 else old64^1 if case%3==1 else old64^(1<<32)
                initial.update(ecx=data,edx=desiredptr)
                uc.mem_write(data,u64(old64));uc.mem_write(desiredptr,u64(desired));uc.mem_write(comparandptr,u64(comparand))
                uc.mem_write(sp+4,u32(comparandptr)+u32(data+0x300))
                expected=dict(initial);expected.update(eax=old64&MASK32,edx=old64>>32,ecx=desired>>32,esp=sp+12)
                memory_checks=[(data,u64(desired if old64==comparand else old64))]
            for r,value in initial.items():uc.reg_write(REG[r],value)
            uc.reg_write(U.UC_X86_REG_EFLAGS,entry_flags)
            try:uc.emu_start(base+rva,stop,count=300)
            except UcError as e:
                emit('native-oracle-failure.json',dict(function=name,case=case,error=str(e),initial=initial,flags=entry_flags));raise
            got={r:uc.reg_read(REG[r]) for r in NAMES};got_flags=uc.reg_read(U.UC_X86_REG_EFLAGS)
            mismatch={r:dict(expected=expected[r],got=got[r]) for r in NAMES if got[r]!=expected[r]}
            if mismatch or (got_flags&flags_mask)!=(expected_flags&flags_mask) or any(bytes(uc.mem_read(a,len(want)))!=want for a,want in memory_checks):
                emit('native-oracle-failure.json',dict(function=name,case=case,initial=initial,flags=entry_flags,
                    mismatch=mismatch,expected_flags=expected_flags,got_flags=got_flags,mask=flags_mask))
                raise AssertionError((name,case,mismatch,hex(got_flags),hex(expected_flags)))
            checked+=1;cases+=1
        rows.append(dict(function=name,RVA=rva,cases=checked,all_eight_GPRs=True,defined_endpoint_flags=True,memory_oracle=True))
    emit('native-oracle-qualification.json',dict(passed=True,cases=cases,rows=rows,seed=0x55000061,
        source_sha256=sha(source),oracle_source_sha256=sha(ROOT/'qualify_native_oracles_v55.py'),
        engine='Unicorn 2.1.4 independent whole-byte execution',
        actual_386_kernel_or_NT4_fault_execution_not_claimed=True,
        no_instruction_replacement_or_system_integration=True))
    print('Independent native-byte oracles passed:',cases,'states, eight GPRs and defined flags; not an NT4 integration certificate',flush=True)

if __name__=='__main__':main()
