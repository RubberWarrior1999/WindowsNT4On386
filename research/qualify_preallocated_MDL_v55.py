"""Independent concrete oracle for the composed preallocated initializer, actual VA call stack."""
from v55_common import *
import random
import unicorn as uc
from unicorn.x86_const import *

REGS=[UC_X86_REG_EAX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_EBX,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_ESI,UC_X86_REG_EDI]

def flags16(a,b,entry):
    total=a+b;r=total&65535;sa=a if a<32768 else a-65536;sb=b if b<32768 else b-65536
    values={0:total>65535,2:(r&255).bit_count()%2==0,4:(a&15)+(b&15)>15,6:r==0,7:bool(r&32768),11:not(-32768<=sa+sb<=32767)}
    f=entry&~0x8d5
    for bit,value in values.items():f|=int(value)<<bit
    return f

def main():
    contract=read(OUT/'MDL/MmCreateMdl-preallocated-contract-r2-VA.json');source=REF/'sources/ntoskrnl.exe';assert contract['source_sha256']==sha(source)
    image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase;assert base==0x80100000
    engine=uc.Uc(uc.UC_ARCH_X86,uc.UC_MODE_32);mapped=image.get_memory_mapped_image();engine.mem_map(base,(len(mapped)+4095)&~4095);engine.mem_write(base,mapped)
    engine.mem_map(0x2000,4096);engine.mem_write(0x2000,b'\xf4');engine.mem_map(0x200000,0x10000);engine.mem_map(0x90000000,0x10000)
    rng=random.Random(551280);cases=[];sp=0x90008000
    lengths=[0,1,2,4,4095,4096,4097,0x3ff8000,0x7fffffff,0x80000000,0xfffff001,0xffffffff]
    for i in range(384):
        n=lengths[i%len(lengths)]if i<192 else rng.getrandbits(32)
        va=rng.getrandbits(32)if i%4 else rng.getrandbits(20)<<12
        buf=0x200000+((i*124)&0xff80);buf&=~3
        header=bytearray(rng.randbytes(28));stack=bytearray(rng.randbytes(96));initial=[rng.getrandbits(32)for _ in REGS];initial[4]=sp
        entryflags=(rng.getrandbits(12)&0xed5)|2
        stack[64:80]=struct.pack('<4I',0x2000,buf,va,n)
        engine.mem_write(buf,bytes(header));engine.mem_write(sp-64,bytes(stack))
        for register,value in zip(REGS,initial):engine.reg_write(register,value)
        engine.reg_write(UC_X86_REG_EFLAGS,entryflags)
        engine.emu_start(base+0x1fd80,0x2000,timeout=100000,count=1000)
        assert engine.reg_read(UC_X86_REG_EIP)==0x2000
        expected=list(initial);expected[0]=buf;expected[1]=va&4095;expected[2]=va&0xfffff000;expected[4]=sp+16
        actual=[engine.reg_read(register)for register in REGS];assert actual==expected,(i,'registers',actual,expected)
        off=va&4095;pages=(off+n+4095)//4096
        struct.pack_into('<IHH',header,0,0,(28+4*pages)&65535,0)
        struct.pack_into('<III',header,16,va&0xfffff000,n,off)
        assert engine.mem_read(buf,28)==header,(i,'header')
        values=[initial[3],initial[6],initial[7],initial[5],n,va,base+0x1fd92,n]
        for k,value in enumerate(values,1):struct.pack_into('<I',stack,64-k*4,value)
        actualstack=bytes(engine.mem_read(sp-64,96));assert actualstack==stack,(i,'stack')
        minus=(n-1)&0xffffffff;a=((minus&4095)+off)>>12;b=(minus>>12)&65535
        expectedflags=flags16(a,b,entryflags);actualflags=engine.reg_read(UC_X86_REG_EFLAGS)
        assert actualflags==expectedflags,(i,'flags',hex(actualflags),hex(expectedflags))
        cases.append(dict(id=i,Length=n,VA=va,preallocated_storage=buf,SizeWORD=(28+pages*4)&65535,
            returned_storage=actual[0],flags=actualflags,physical_call_return_slot=struct.unpack_from('<I',actualstack,64-28)[0]))
    assert all(c['physical_call_return_slot']==0x8011fd92 for c in cases)
    emit('MDL/MmCreateMdl-preallocated-independent-oracle.json',dict(passed=True,cases=cases,count=len(cases),
        engine='Unicorn '+uc.__version__,actual_kernel_ImageBase=base,source_sha256=sha(source),
        contract_sha256=sha(OUT/'MDL/MmCreateMdl-preallocated-contract-r2-VA.json'),
        all_eight_GPR_all_defined_final_flags_header_and_stack_residual_verified=True,
        zero_high_and_random_ULONG_lengths_included=True,untouched_header_bytes_verified=True,
        old_relative_return_slot_prediction_rejected=dict(old=0x1fd92,observed=0x8011fd92),
        normal_oracle_not_NT4_CPU_fault_debug_or_lifetime_certificate=True))
    print('Independent MmCreateMdl oracle passed:',len(cases),'states, all GPR/flags/header/stack; actual VA return slot confirmed',flush=True)

if __name__=='__main__':main()
