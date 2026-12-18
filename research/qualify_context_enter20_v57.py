"""New paired-byte hypothesis; publish per-family results before next stage."""
from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_WRITE
from unicorn import x86_const as U
import random

BASE=0x80100000;STACK=0x90000000;CTX=0xa0000000;STOP=0x91000000
REGS=['eax','ecx','edx','ebx','esp','ebp','esi','edi']

def main():
    plan=read(OUT/'context-enter20/predeclared.json');p=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(OUT/'context-enter20/candidate-helper.bin').read_bytes()]
    assert [hashlib.sha256(b).hexdigest()for b in bodies]==[plan['original_sha256'],plan['candidate_sha256']]
    machines=[];writes=[]
    def hook(u,access,a,size,value,user):writes.append((a,size,value&((1<<(size*8))-1)))
    for b in bodies:
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(BASE,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(BASE,p.get_memory_mapped_image());u.mem_write(BASE+0xf2c40,b)
        for a in [STACK,CTX,STOP]:u.mem_map(a,4096)
        u.mem_map(0xc0000000,0x400000);u.hook_add(UC_HOOK_MEM_WRITE,hook);machines.append(u)
    seed=0x57ce2057
    emit('context-enter20/byte-plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),seed=seed,
        families=['separate_saved_context','actual_scalar_stack_relation'],new_cases_per_family=128,new_adversarial_overlap_cases=1,
        all_GPR_FLAGS_full_private_stack_context_and_page_metadata=True,removed_zero_stores_must_be12=True,
        new_hypothesis_not_replay_of_old_accepted_cases=True,no_actual_paging_exception_debug_or_NMI_certificate=True))
    outputs=[]
    for family in ['separate_saved_context','actual_scalar_stack_relation','adversarial_context_overlap']:
        rows=[]
        for n in range(1 if family.startswith('adversarial')else 128):
            rng=random.Random(seed+n+{'separate_saved_context':0,'actual_scalar_stack_relation':10000,'adversarial_context_overlap':20000}[family])
            kernel=bool(n&1);count=1+(n//2)%4;page=(0x80400000 if kernel else 0x00400000)+(n%16)*4096;ptr=page+rng.randrange(4097-count)
            pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc);pde=(rng.getrandbits(32)&~0x87)|3|(0 if kernel else 4)
            pte=[0,0x1000,0x9f000,0x100000,0x1fff000][n%5]|3|(0 if kernel else 4)|(rng.getrandbits(12)&~7)
            sp=STACK+0x800;local=sp-148;ctx=CTX if family=='separate_saved_context'else sp+20 if family=='actual_scalar_stack_relation'else local+0x3c
            context=[rng.getrandbits(32)for _ in range(9)];instruction=rng.getrandbits(32);state={k:rng.getrandbits(32)for k in REGS};state['esp']=sp
            flags=2|(rng.getrandbits(12)&0xed5)
            if family=='actual_scalar_stack_relation':flags&=~0x200
            observed=[];allwrites=[]
            for version,u in enumerate(machines):
                u.mem_write(STACK,b'\xa5'*4096);u.mem_write(CTX,b'\x96'*4096)
                for a,v in [(pdea,pde),(ptea,pte),(BASE+0x50c10,0x7fff0000)]+[(ctx+4*i,x)for i,x in enumerate(context)]+[(sp,STOP),(sp+4,ptr),(sp+8,ctx),(sp+12,instruction),(sp+16,count)]:u.mem_write(a,struct.pack('<I',v))
                for k,v in state.items():u.reg_write(getattr(U,'UC_X86_REG_'+k.upper()),v)
                u.reg_write(U.UC_X86_REG_EFLAGS,flags);writes.clear();u.emu_start(BASE+0xf2c40,STOP,count=400)
                out=dict(regs={k:u.reg_read(getattr(U,'UC_X86_REG_'+k.upper()))for k in REGS},flags=u.reg_read(U.UC_X86_REG_EFLAGS),pc=u.reg_read(U.UC_X86_REG_EIP),
                    stack=bytes(u.mem_read(STACK,4096)),context=bytes(u.mem_read(CTX,4096)),PDE=bytes(u.mem_read(pdea,4)),PTE=bytes(u.mem_read(ptea,4)))
                assert out['pc']==STOP and all(STACK<=a<a+size<=STACK+4096 for a,size,v in writes)
                observed.append(out);allwrites.append(list(writes))
            equal=observed[0]==observed[1];delta=len(allwrites[0])-len(allwrites[1])
            if family.startswith('adversarial'):
                assert not equal
                differences=[dict(stack_offset=i,reference=a,candidate=b)for i,(a,b)in enumerate(zip(observed[0]['stack'],observed[1]['stack']))if a!=b]
                row=dict(case=n,source_context=hex(ctx),local_context=hex(local),same_registers=observed[0]['regs']==observed[1]['regs'],same_FLAGS=observed[0]['flags']==observed[1]['flags'],stack_differences=differences,
                    initial_source_context=[hex(x)for x in context],unconditional_substitution_rejected=True)
            else:
                if not equal or delta!=12:
                    emit('context-enter20/first-unexpected-byte-failure.json',dict(family=family,case=n,equal=equal,write_delta=delta,completed_in_family=len(rows)));raise AssertionError((family,n,equal,delta))
                row=dict(case=n,user=not kernel,width=count,offset=ptr-page,source_context=hex(ctx),entry_DF=bool(flags&0x400),entry_IF=bool(flags&0x200),reference_writes=len(allwrites[0]),candidate_writes=len(allwrites[1]),removed_zero_stores=delta,
                    complete_state_memory_equal=True)
            rows.append(row)
        emit('context-enter20/bytes-'+family+'.json',dict(time_UTC=utcnow(),family=family,cases=len(rows),rows=rows,source_plan_sha256=sha(OUT/'context-enter20/byte-plan.json')))
        outputs.append(dict(family=family,cases=len(rows),result_sha256=sha(OUT/('context-enter20/bytes-'+family+'.json'))))
        print('Zero20 paired byte family',family,len(rows),'completed and flushed',flush=True)
    emit('context-enter20/byte-summary.json',dict(time_UTC=utcnow(),families=outputs,new_positive_paired_cases=256,new_overlap_negative=1,
        full_normal_GPR_FLAGS_return_private_stack_context_metadata_equal_in_two_positive_domains=True,
        actual_selected_scalar_context_pointer_relation_exercised=True,removed_zero_stores_per_positive_call=12,
        adversarial_source_alias_negative_preserved=True,no_actual_paging_fault_debug_NMI_or_lifetime_certificate=True,
        no_system_patch_admission_or_timing_claim=True))

if __name__=='__main__':main()
