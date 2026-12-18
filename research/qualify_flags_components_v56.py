"""Independent byte execution before new PIT experiments; explicit stack/OF negatives."""
from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as U
import random

def main():
    plan=read(OUT/'FLAGS-PIT/predeclared.json');functions={r['address']:bytes.fromhex(r['bytes'])for r in plan['functions']}
    rng=random.Random(0x56f1);names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs=[getattr(U,'UC_X86_REG_'+n.upper())for n in names]
    rows=[]
    for case in range(3):
        differences=0;OFdifferences=0;event_examples=[]
        for n in range(512):
            init={k:rng.getrandbits(32)for k in names};init['esp']=0x30800;init['ecx']=[0,0x1f9067,0x2000067,0xa0067,0xfffff067][n%5]if n<128 else rng.getrandbits(32)
            init['edx']=[0,1,0x7fffffff,0xffffffff][n%4]if n<128 else rng.getrandbits(32)
            flags=2|(rng.getrandbits(12)&0xed5);out=[]
            for variant in[0,1]:
                u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x10000,0x10000);u.mem_map(0x30000,0x1000);u.mem_map(0x40000,0x1000)
                for at,b in functions.items():u.mem_write(at,b)
                u.mem_write(0x30000,b'\xa5'*4096);u.mem_write(init['esp'],struct.pack('<I',0x40000))
                for k,r in zip(names,regs):u.reg_write(r,init[k])
                u.reg_write(U.UC_X86_REG_EFLAGS,flags);events=[]
                def hook(uc,access,address,size,value,user):events.append(dict(access=access,address=address,width=size))
                u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook);u.emu_start(0x14000+case*0x400+variant*0x200,0x40000,count=20)
                assert u.reg_read(U.UC_X86_REG_EIP)==0x40000
                out.append(dict(GPR=[u.reg_read(r)for r in regs],flags=u.reg_read(U.UC_X86_REG_EFLAGS),stack=bytes(u.mem_read(0x307f0,32)),events=events))
            a,b=out;assert a['GPR']==b['GPR'];mask=0xffffffff if case!=1 else 0xfffff7ff
            assert(a['flags']&mask)==(b['flags']&mask)
            differences+=a['stack']!=b['stack'];OFdifferences+=bool((a['flags']^b['flags'])&0x800)
            if n==0:event_examples=[a['events'],b['events']]
        if case==0:assert differences==0 and OFdifferences==0
        else:assert differences>0
        if case==1:assert OFdifferences>0
        rows.append(dict(case=case,name=plan['case_names'][case],states=512,all_GPR_equal=True,
            flags_mask=hex(mask),stack_residual_differences=differences,OF_differences=OFdifferences,memory_event_examples=event_examples))
    emit('FLAGS-PIT/independent-byte-qualification.json',dict(time_UTC=utcnow(),plan_sha256=sha(OUT/'FLAGS-PIT/predeclared.json'),states=1536,rows=rows,
        seed=0x56f1,normal_byte_execution_not_CPU_model_or_fault_certificate=True,
        pair0_full_normal_relation_retained=True,pair1_only_five_low_and_control_flags_equal_OF_excluded=True,
        pair1_and_pair2_stack_residual_equivalence_rejected=True,no_system_candidate_admitted=True))
    print('New component byte qualification:',sum(r['states']for r in rows),'states; PFN full normal passed; FLAGS stack/OF negatives retained')

if __name__=='__main__':main()
