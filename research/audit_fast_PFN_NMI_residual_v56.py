"""New interrupted-boundary counterexample, not native NMI delivery.

Models an empty same-CPL NMI/IRET effect on private stack bytes, then executes
the remainder of both actual service byte sequences. No Windows image changed.
"""
from v56_common import *
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import z3

def exercise(candidate):
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    if candidate:u.mem_write(base+0xfa080,(OUT/'fast-PFN/candidate-service.bin').read_bytes())
    stack=0x90000000;sp=stack+0x800;frame=0xa0000000;thread=0xb0000000;pcr=0xffdff000;target=0x400000;stop=0x91000000;gdt=0x50000
    for a in[stack,frame,thread,pcr,target,stop,gdt]:u.mem_map(a,4096)
    u.mem_map(0xc0000000,0x400000)
    u.mem_write(gdt+8,struct.pack('<HHBBBB',0xfff,pcr&65535,(pcr>>16)&255,0x93,0x40,(pcr>>24)&255))
    u.mem_write(gdt+16,bytes.fromhex('ffff00000093cf00'));u.mem_write(gdt+24,bytes.fromhex('ffff0000009bcf00'));u.reg_write(U.UC_X86_REG_GDTR,(0,gdt,0xfff,0))
    for seg,selector in [('CS',24),('SS',16),('DS',16),('ES',16),('FS',8)]:u.reg_write(getattr(U,'UC_X86_REG_'+seg),selector)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    old=0x12345678;desired=0xabcdef00;entryflags=0x202;userflags=0x10203
    for a,value in[(sp,stop),(sp+4,0x386ca500),(sp+8,target),(sp+12,desired),(sp+16,old),(target,old),(frame+0x6c,0x1b),(frame+0x70,userflags),
        (thread+0x128,frame),(pcr+0x124,thread),(base+0x50c10,0x7fff0000),(0xc0300000+(target>>22)*4,7),(0xc0000000+((target>>10)&0x3ffffc),0x100007)]:write(a,value)
    u.mem_write(thread+0x137,b'\x01');u.mem_write(pcr+0x24,b'\0');u.mem_write(base+0x4b440,b'\x01');u.mem_write(base+0xf9c90,b'\x01')
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names}
    initial=dict(eax=0x11223344,ecx=0x22334455,edx=0x33445566,ebx=0x44556677,esp=sp,ebp=frame,esi=0x66778899,edi=0x778899aa)
    for k,r in regs.items():u.reg_write(r,initial[k])
    u.reg_write(U.UC_X86_REG_EFLAGS,entryflags)
    mapping={r['original_RVA']:r['candidate_RVA']for r in read(OUT/'fast-PFN/candidate-manifest.json')['PC_mapping']}
    point=base+(mapping[0xfa1a0]if candidate else 0xfa1a0);u.emu_start(base+0xfa080,point,count=130)
    assert u.reg_read(U.UC_X86_REG_EIP)==point;worker_sp=u.reg_read(U.UC_X86_REG_ESP);assert worker_sp==sp-20
    flags=u.reg_read(U.UC_X86_REG_EFLAGS);edx=u.reg_read(U.UC_X86_REG_EDX)
    # Explicit abstract frame effect, no claim that Unicorn delivered an NMI.
    for address,value in[(worker_sp-4,flags),(worker_sp-8,u.reg_read(U.UC_X86_REG_CS)),(worker_sp-12,point)]:write(address,value)
    u.emu_start(point,stop,count=40);expected=dict(initial,eax=old,esp=sp+20)
    assert all(u.reg_read(regs[k])==expected[k]for k in names)and u.reg_read(U.UC_X86_REG_EFLAGS)==entryflags
    assert struct.unpack('<I',u.mem_read(target,4))[0]==desired and struct.unpack('<I',u.mem_read(frame+0x70,4))[0]==userflags&~1
    return dict(before_target_EDX=edx,before_target_FLAGS=flags,point=point,NMI_flags_residual_address=worker_sp-4,
        NMI_flags_residual=struct.unpack('<I',u.mem_read(worker_sp-4,4))[0],returned_GPR=expected,returned_kernel_FLAGS=entryflags,target=desired,saved_user_FLAGS=userflags&~1)

def main():
    pte=z3.BitVec('FastPFNNMI_PTE',32);pfn=pte&z3.BitVecVal(0xfffff000,32)
    valid=z3.And((pte&7)==7,z3.ULT(pfn,0x2000000),z3.Or(z3.ULT(pfn,0xa0000),z3.UGE(pfn,0x100000)))
    high=z3.UGE(pfn,0x100000);old=z3.If(high,pfn-0x100000,pfn);new=z3.If(high,pte-0x100000,pte)
    projection=prove('FastPFN-intermediate-EDX-projection',valid,old!=(new&z3.BitVecVal(0xfffff000,32)))
    emit('fast-PFN/intermediate-EDX-projection.json',projection);assert projection['accepted']
    threshold=z3.If(high,z3.BitVecVal(0x1f00000,32),z3.BitVecVal(0xa0000,32))
    a=arithmetic(old,threshold,True)|2;b=arithmetic(new,threshold,True)|2
    negative=prove('FastPFN-NMI-saved-flags-residual-negative',z3.And(valid,pte==0x100007),a!=b)
    emit('fast-PFN/NMI-residual-math.json',negative);assert negative['status']=='COUNTEREXAMPLE'
    reference=exercise(False);candidate=exercise(True)
    assert reference['before_target_EDX']==0 and candidate['before_target_EDX']==7
    assert reference['NMI_flags_residual']^candidate['NMI_flags_residual']==4
    assert all(reference[k]==candidate[k]for k in ['returned_GPR','returned_kernel_FLAGS','target','saved_user_FLAGS'])
    emit('fast-PFN/NMI-residual-counterexample.json',dict(mathematical_negative=negative,intermediate_projection=projection,reference=reference,candidate=candidate,
        abstract_interrupted_pair_cases=1,actual_NMI_CPU_delivery_or_Windows_handler_not_tested=True,
        saved_flag_word_difference_PF_not_just_a_PC_mapping_difference=True,local_CALL_anchor_residual_overwritten_by_NMI_frame=True,
        service_return_GPR_FLAGS_target_and_user_flags_equal_but_private_residual_differs=True,
        subsequent_syscall_continuation_and_memory_lifetime_not_closed=True,
        necessary_debug_fault_NMI_consumer_continuity_pending=True,
        not_a_claim_all_bounded_Performance_R53_domains_are_impossible=True,
        no_unconditional_admission_or_system_integration=True))
    print('Staged PFN candidate: new abstract NMI pair leaves PF residual87h vs83h at service return despite equal ordinary outputs; hardware NMI/Windows recovery not certified',flush=True)

if __name__=='__main__':main()
