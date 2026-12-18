"""Independent bytes with shared host-backed pages: PFN tail data aliases.

Models ordinary physical RAM aliases using Unicorn mem_map_ptr; not x86 hardware
pagewalks, permissions, code/data aliasing, faults or Windows object ownership.
"""
from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_PROT_ALL,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import ctypes,random

FAMILIES=['independent_control','target_saved_EDX','target_saved_ECX','target_saved_EAX_skipped',
          'target_saved_user_FLAGS','stack_trap_page_alias','target_comparand_argument','target_return_PC','target_kernel_FLAGS']


def main():
    proof=read(OUT/'physical-alias-window/summary.json');assert proof['relational_tail_property_closed_in_model']
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;candidate=(ROOT/'performance-v56/fast-PFN/candidate-service.bin').read_bytes()
    mapping={r['original_RVA']:r['candidate_RVA']for r in read(ROOT/'performance-v56/fast-PFN/candidate-manifest.json')['PC_mapping']}
    page=4096;stackbase=0x90000000;trapbase=0xa0000000;userbase=0x400000;sp=stackbase+0x800;frame=trapbase+0x800;stop=0x91000000
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={r:getattr(U,'UC_X86_REG_'+r.upper())for r in names}
    seed=0x57a11a57;rows=[];counts={name:dict(cases=0,valid=0,rejected=0,match=0,mismatch=0)for name in FAMILIES}
    emit('physical-alias-window/oracle-plan.json',dict(source_sha256=sha(Path(__file__)),families=FAMILIES,cases_per_family=64,total_paired_inputs=576,seed=seed,
        shared_host_backing_pages=True,independent_expected_physical_store_order_and_register_pop_spec=True,
        no_old_accepted_byte_campaign_replay=True,no_pagewalk_or_Windows_recovery_or_lifetime_claim=True))
    for family_index,family in enumerate(FAMILIES):
        owners=[ctypes.create_string_buffer(page*2)for _ in range(3)]
        pointers=[(ctypes.addressof(o)+page-1)&~(page-1)for o in owners]
        page_roles={stackbase:0,trapbase:1,userbase:2}
        offset=0x500
        if family.startswith('target_saved_')and family!='target_saved_user_FLAGS':
            offset={'target_saved_EDX':0x804,'target_saved_ECX':0x808,'target_saved_EAX_skipped':0x80c}[family];page_roles[userbase]=0
        elif family=='target_saved_user_FLAGS':offset=0x870;page_roles[userbase]=1
        elif family=='stack_trap_page_alias':page_roles[trapbase]=0
        elif family=='target_comparand_argument':offset=0x824;page_roles[userbase]=0
        elif family=='target_return_PC':offset=0x814;page_roles[userbase]=0
        elif family=='target_kernel_FLAGS':offset=0x810;page_roles[userbase]=0
        ptr=userbase+offset;machines=[];events=[]
        def hook_code(uc,address,size,user):
            if address in[stop,stop+16,base+0xf9f60]:uc.emu_stop()
        def hook_memory(uc,access,address,size,value,user):
            val=value&((1<<(size*8))-1)if access==UC_MEM_WRITE else int.from_bytes(uc.mem_read(address,size),'little')
            events.append(dict(pc=uc.reg_read(U.UC_X86_REG_EIP)-base,kind='write'if access==UC_MEM_WRITE else'read',address=address,width=size,value=val))
        for version in[0,1]:
            uc=Uc(UC_ARCH_X86,UC_MODE_32);uc.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);uc.mem_write(base,p.get_memory_mapped_image())
            if version:uc.mem_write(base+0xfa080,candidate)
            for linear,role in page_roles.items():uc.mem_map_ptr(linear,page,UC_PROT_ALL,pointers[role])
            uc.mem_map(stop,page);uc.hook_add(UC_HOOK_CODE,hook_code);uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook_memory);machines.append(uc)
        for n in range(64):
            number=family_index*64+n;rng=random.Random(seed+number)
            initial=[bytearray(rng.randbytes(page))for _ in range(3)]
            def access(memory,address,width,value=None):
                if value is None:return sum(memory[page_roles[(address+i)&~4095]][(address+i)&4095]<<(i*8)for i in range(width))
                for i in range(width):memory[page_roles[(address+i)&~4095]][(address+i)&4095]=(value>>(i*8))&255
            put32=lambda a,v:access(initial,a,4,v&0xffffffff)
            kernel_flags=2|(rng.getrandbits(12)&0xed5);wanted_old=rng.getrandbits(32);desired=rng.getrandbits(32)
            if family=='target_return_PC':wanted_old=stop;desired=stop+16
            if family=='target_kernel_FLAGS':wanted_old=kernel_flags;desired=2|(rng.getrandbits(12)&0xed5)
            for off,value in[(0,rng.getrandbits(32)),(4,rng.getrandbits(32)),(8,rng.getrandbits(32)),(12,rng.getrandbits(32)),(16,kernel_flags),(20,stop),(24,0x386ca500),(28,ptr),(32,desired),(36,wanted_old)]:put32(sp+off,value)
            put32(frame+0x70,rng.getrandbits(32));put32(ptr,wanted_old)
            observed_old=access(initial,ptr,4);put32(sp+36,observed_old if n%2 else observed_old^1)
            old=access(initial,ptr,4);cmp=access(initial,sp+36,4);desired=access(initial,sp+32,4)
            raw_pte=[0x9f007,0x100007,0xa0007,0x2000007][n%4];pfn=raw_pte&0xfffff000;valid=pfn<0xa0000 or 0x100000<=pfn<0x2000000
            expected=[bytearray(x)for x in initial]
            if valid:
                access(expected,ptr,4,desired if old==cmp else old)
                access(expected,frame+0x70,4,access(expected,frame+0x70,4)&~1)
            state={r:rng.getrandbits(32)for r in names};state.update(esp=sp,ebp=frame,ecx=ptr,edx=raw_pte)
            live=2|(rng.getrandbits(12)&0x8d5)
            expected_regs=dict(state,eax=old if valid else access(expected,sp+12,4),
                ebx=access(expected,sp,4),edx=access(expected,sp+4,4),ecx=access(expected,sp+8,4),esp=sp+(40 if valid else 20))
            expected_flags=access(expected,sp+16,4);expected_pc=access(expected,sp+20,4)if valid else base+0xf9f60
            outputs=[];traces=[]
            for version,uc in enumerate(machines):
                for role in range(3):ctypes.memmove(pointers[role],bytes(initial[role]),page)
                for r,reg in regs.items():uc.reg_write(reg,state[r])
                uc.reg_write(U.UC_X86_REG_EFLAGS,live);events.clear();uc.emu_start(base+0xfa17e,0xffffffff,count=80)
                result={r:uc.reg_read(reg)for r,reg in regs.items()};flags=uc.reg_read(U.UC_X86_REG_EFLAGS);pc=uc.reg_read(U.UC_X86_REG_EIP)
                memory=[ctypes.string_at(address,page)for address in pointers]
                try:
                    assert result==expected_regs,(number,family,version,'GPR',result,expected_regs)
                    assert flags==expected_flags and pc==expected_pc,(number,family,version,'FLAGS/PC',flags,expected_flags,hex(pc),hex(expected_pc))
                    assert memory==[bytes(x)for x in expected],(number,family,version,'physical RAM')
                except AssertionError as error:
                    emit('physical-alias-window/oracle-first-failure.json',dict(case=number,family=family,version=version,error=str(error),completed_inputs=len(rows),prior_passes_not_a_full_campaign_pass=True));raise
                outputs.append((result,flags,pc));traces.append(list(events))
            assert outputs[0]==outputs[1]
            assert len(traces[0])==len(traces[1])
            for a,b in zip(traces[0],traces[1]):
                assert mapping[a['pc']]==b['pc']
                assert all(a[k]==b[k]for k in['kind','address','width','value'])
            counts[family]['cases']+=1;counts[family]['valid'if valid else'rejected']+=1;counts[family]['match'if old==cmp else'mismatch']+=1
            rows.append(dict(case=number,family=family,raw_PTE=hex(raw_pte),valid=valid,matched=old==cmp,explicit_events=len(traces[0]),end_PC=hex(expected_pc)))
    emit('physical-alias-window/independent-byte-oracle.json',dict(cases=len(rows),code_invocations=len(rows)*2,seed=seed,families=counts,rows=rows,
        shared_physical_pages_checked_not_just_equal_values_in_separate_VAs=True,
        independent_physical_data_write_order_GPR_stack_pop_FLAGS_return_spec=True,
        full_physical_pages_and_mapped_linear_access_trace_values_checked=True,
        accepted_v56_campaigns_not_replayed=True,
        formal_property_sha256=sha(OUT/'physical-alias-window/summary.json'),
        CPU_pagewalk_debug_NMI_permissions_MMIO_lifetime_or_Windows_certificate=False,
        no_system_patch_or_new_admission=True))
    print('PFN tail physical alias byte oracle:',len(rows),'new paired inputs passed;9families, shared pages, independent full-RAM/pop/FLAGS/return spec',flush=True)


if __name__=='__main__':main()
