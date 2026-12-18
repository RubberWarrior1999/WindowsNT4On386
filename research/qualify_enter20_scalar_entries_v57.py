"""New paired selected scalar-entry experiment with staged zero20 helper."""
from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_WRITE
from unicorn import x86_const as U
import random

def main():
    assert read(OUT/'context-enter20/byte-summary.json')['new_positive_paired_cases']==256
    assert read(OUT/'context-enter20/domain-and-overwrite-composition.json')['final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;routes=read(ROOT/'performance-v55/resident-scalar-Interlocked-selection.json')['routes']
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(OUT/'context-enter20/candidate-helper.bin').read_bytes()]
    stack=0x90000000;stop=0x91000000;regs=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];machines=[];writes=[]
    def hook(u,access,a,size,value,user):writes.append((a,size))
    for helper in bodies:
        u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image());u.mem_write(base+0xf2c40,helper)
        for route in routes:
            for at,b in [(route['resident_jump']['RVA'],bytes.fromhex(route['resident_jump']['bytes'])),(route['helper_prefix_RVA'],bytes.fromhex(route['helper_resident_jump']))]:u.mem_write(base+at,b)
        for a in [stack,stop]:u.mem_map(a,4096)
        for a in [0x400000,0x80400000]:u.mem_map(a,0x10000)
        u.mem_map(0xc0000000,0x400000);u.hook_add(UC_HOOK_MEM_WRITE,hook);machines.append(u)
    seed=0x57ce20e5;receipts=[]
    emit('context-enter20/scalar-byte-plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),seed=seed,cases_per_route=64,total_paired_cases=320,
        routes=[r['export']for r in routes],new_candidate_and_inputs_no_old_campaign_replay=True,
        actual_export_dispatch_selected_body_and_real_helper_toRET=True,
        checks='Full GPR/FLAGS/whole private stack, target,page metadata, one target commit or CAS mismatch no commit,12fewer zero writes',
        software_successful_samepage_fixture_no_actual_CPU_paging_fault_or_debug_admission=True))
    for index,route in enumerate(routes):
        name=route['export'];rows=[]
        for n in range(64):
            rng=random.Random(seed+1000*index+n);kernel=bool(n&1);page=(0x80400000 if kernel else 0x400000)+(n%16)*4096;ptr=page+4*rng.randrange(1024)
            pdea=0xc0300000+(ptr>>22)*4;ptea=0xc0000000+((ptr>>10)&0x3ffffc);pde=(rng.getrandbits(32)&~0x87)|3|(0 if kernel else 4)
            pte=[0,0x1000,0x9f000,0x100000,0x1fff000][n%5]|3|(0 if kernel else 4);old=rng.getrandbits(32);cmp=old if n&2 else old^1
            state={k:rng.getrandbits(32)for k in regs};state.update(esp=stack+0x800,ecx=ptr);flags=2|(rng.getrandbits(12)&0xed5);observed=[];counts=[]
            for u in machines:
                u.mem_write(stack,b'\xa5'*4096)
                for a,v in [(ptr,old),(pdea,pde),(ptea,pte),(base+0x50c10,0x7fff0000),(state['esp'],stop),(state['esp']+4,cmp)]:u.mem_write(a,struct.pack('<I',v))
                for k,v in state.items():u.reg_write(getattr(U,'UC_X86_REG_'+k.upper()),v)
                u.reg_write(U.UC_X86_REG_EFLAGS,flags);writes.clear();u.emu_start(base+route['export_RVA'],stop,count=600)
                assert u.reg_read(U.UC_X86_REG_EIP)==stop
                result=dict(regs={k:u.reg_read(getattr(U,'UC_X86_REG_'+k.upper()))for k in regs},flags=u.reg_read(U.UC_X86_REG_EFLAGS),
                    stack=bytes(u.mem_read(stack,4096)),target=struct.unpack('<I',u.mem_read(ptr,4))[0],PDE=bytes(u.mem_read(pdea,4)),PTE=bytes(u.mem_read(ptea,4)))
                assert all(stack<=a<a+size<=stack+4096 or a==ptr for a,size in writes)
                observed.append(result);counts.append(dict(total=len(writes),target=sum(a==ptr for a,size in writes)))
            same=observed[0]==observed[1]
            expected=(old+1)&0xffffffff if name=='InterlockedIncrement'else(old-1)&0xffffffff if name=='InterlockedDecrement'else(old+state['edx'])&0xffffffff if name=='InterlockedExchangeAdd'else(state['edx']if cmp==old else old)if name=='InterlockedCompareExchange'else state['edx']
            expected_writes=0 if name=='InterlockedCompareExchange'and cmp!=old else 1
            if not same or observed[0]['target']!=expected or counts[0]['total']-counts[1]['total']!=12 or counts[0]['target']!=expected_writes or counts[1]['target']!=expected_writes:
                emit('context-enter20/scalar-first-failure.json',dict(route=name,case=n,state=state,flags=flags,same=same,expected=expected,observed_target=[x['target']for x in observed],counts=counts,completed_in_route=len(rows)));raise AssertionError((name,n))
            rows.append(dict(case=n,user=not kernel,entry_IF=bool(flags&0x200),entry_DF=bool(flags&0x400),target=hex(ptr),matched=cmp==old,target_writes=expected_writes,removed_zero_writes=12,complete_outputs_private_stack_equal=True))
        emit('context-enter20/scalar-'+name+'.json',dict(time_UTC=utcnow(),route=name,cases=len(rows),rows=rows,protocol_sha256=sha(OUT/'context-enter20/scalar-byte-plan.json')))
        receipts.append(dict(route=name,cases=len(rows),result_sha256=sha(OUT/('context-enter20/scalar-'+name+'.json'))));print('Zero20 complete selected kernel scalar route',name,len(rows),'new pairs passed and flushed',flush=True)
    emit('context-enter20/scalar-byte-summary.json',dict(time_UTC=utcnow(),paired_inputs=320,code_invocations=640,routes=receipts,
        full_selected_export_toRET_including_actual_helper_no_success_stub=True,complete_GPR_FLAGS_private_stack_target_metadata_equal=True,
        no_actual_pagewalk_permission_fault_exception_debug_NMI_or_lifetime_certificate=True,no_OS_patch_admission_or_speedup_claim=True))

if __name__=='__main__':main()
