"""Independent whole-function control/call/stack and data-fault comparisons."""
from superopt_v34 import *
from unicorn import Uc,UcError,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_INVALID,UC_PROT_READ,UC_PROT_WRITE,UC_PROT_EXEC
from unicorn import x86_const as ux
import struct,random,itertools
LAB=DEST/'polytext-placement';meta=json.loads((LAB/'placement.json').read_text());data=(LAB/'GDI32.DLL').read_bytes();pe=pefile.PE(data=data);BASE=pe.OPTIONAL_HEADER.ImageBase
REG={r:getattr(ux,'UC_X86_REG_'+r.upper()) for r in GPRS};ARITY={0xd815:1,0x1589f:4,0x8db4:1,0x1e637:4,0x17a6a:1,0x172d2:1,0x2a464:4}
def execute_variant(entry,case,values):
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(BASE,(pe.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(BASE,pe.get_memory_mapped_image())
    for section in pe.sections:
        flags=(UC_PROT_READ if section.Characteristics&0x40000000 else 0)|(UC_PROT_WRITE if section.Characteristics&0x80000000 else 0)|(UC_PROT_EXEC if section.Characteristics&0x20000000 else 0)
        u.mem_protect(BASE+section.VirtualAddress,(max(section.Misc_VirtualSize,section.SizeOfRawData)+4095)&~4095,flags)
    u.mem_map(0x40000,0x50000,UC_PROT_READ|UC_PROT_WRITE);u.mem_map(0x95000,4096,UC_PROT_READ|UC_PROT_EXEC)
    n,hdc,attrs,flags,string_null,bad_pointer=case;poly=0xdead0000 if bad_pointer else 0x50000
    for r,v in values.items():u.reg_write(REG[r],v)
    u.reg_write(ux.UC_X86_REG_ESP,0x8f000);u.reg_write(ux.UC_X86_REG_EFLAGS,0xcd7);u.mem_write(0x8f000,struct.pack('<4I',0x95000,hdc,poly,n&0xffffffff))
    u.mem_write(0x60000,struct.pack('<3I',0,flags,attrs))
    for j in range(max(0,min(n,32))):u.mem_write(0x50000+40*j,struct.pack('<10I',0,0,1,0 if string_null else 0x70000,0,0,0,128,128,0))
    calls=[];faults=[]
    def code(uc,pc,size,user):
        rva=pc-BASE
        if rva not in ARITY:return
        sp=uc.reg_read(ux.UC_X86_REG_ESP);words=struct.unpack('<'+'I'*(ARITY[rva]+1),uc.mem_read(sp,4*(ARITY[rva]+1)));calls.append(dict(target=rva,args=list(words[1:]),GPR=[uc.reg_read(REG[r]) for r in GPRS],flags=uc.reg_read(ux.UC_X86_REG_EFLAGS)&0xcd5))
        result=(0 if attrs==99 else 0x60000) if rva==0x8db4 else 1
        if rva==0x17a6a:uc.mem_write(0x60004,struct.pack('<I',flags&~0x20))
        uc.reg_write(ux.UC_X86_REG_EAX,result);uc.reg_write(ux.UC_X86_REG_ESP,sp+4*(ARITY[rva]+1));uc.reg_write(ux.UC_X86_REG_EIP,words[0])
    def invalid(uc,access,address,size,value,user):faults.append(dict(access=access,address=address,size=size));return False
    u.hook_add(UC_HOOK_CODE,code);u.hook_add(UC_HOOK_MEM_INVALID,invalid)
    error=None
    try:u.emu_start(BASE+entry,0x95000,count=3000)
    except UcError as e:error=str(e)
    pc=u.reg_read(ux.UC_X86_REG_EIP)-BASE
    for v in meta['variants']:
        reverse={new:int(old,16) for old,new in v['mapping'].items()}
        if pc in reverse:pc=reverse[pc];break
    return dict(GPR=[u.reg_read(REG[r]) for r in GPRS],flags=u.reg_read(ux.UC_X86_REG_EFLAGS),calls=calls,faults=faults,error=error,normalized_fault_pc=pc if error else None)
def main():
    rng=random.Random(0x34f17);cases=list(itertools.product([0,-1,1,2,8],[0x10001,0x660001,0x00000001],[0,2,99],[0,0x20,0x100,0x10000],[False,True],[False]))
    cases += [(1,0x10001,0,0,False,True),(8,1,0,0,False,True)];count=0;faults=0
    for case in cases:
        values={r:rng.getrandbits(32) for r in GPRS};original=execute_variant(0x16d05,case,values)
        # Call return addresses are internal code locations and intentionally
        # differ. Other complete GPRs at calls are compared except ESP contents.
        for v in meta['variants']:
            actual=execute_variant(v['entry_rva'],case,values);assert original==actual,(case,v['name'],original,actual);count+=1;faults+=bool(actual['faults'])
    (LAB/'tests.json').write_text(json.dumps(dict(passed=True,whole_function_comparisons=count,data_fault_context_comparisons=faults,original_and_three_copies=True,external_call_arguments_and_GPR_flags_equal=True,stack_and_return_convention_equal=True,
        memory_read_failures_compared=True,new_code_pages_RX_checked=True,internal_fault_EIPs_mapped_through_ledger=True,limits='Independent Unicorn tests with deterministic callees. Real GDI drawing and Windows instruction-page residency are validated separately in the experimental workload. No original function or API entry is replaced.'),indent=2)+'\n');print('Poly placement independent comparisons PASS',count,'fault cases',faults,flush=True)
if __name__=='__main__':main()
