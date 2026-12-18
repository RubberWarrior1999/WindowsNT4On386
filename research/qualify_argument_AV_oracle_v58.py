"""Independent byte-level fault frontier prediction, before any NT4 execution."""
from v58_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UcError,UC_PROT_NONE
from unicorn import x86_const as U

def main():
    plan=read(OUT/'prefix-argument-AV/predeclared-r2.json');base=0x62000000;region=0x500000;sp=region+0x5ff8;source=sp+20;rows=[]
    for n,seed in enumerate(plan['seeds']):
        for spec in plan['units']:
            u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,4096);u.mem_map(region,32768);u.mem_write(base,bytes.fromhex(spec['bytes']))
            u.mem_write(region,b'\xa5'*32768);u.mem_write(sp,struct.pack('<5I',0x63000000,0x400000,source,0x12345678,4));u.mem_write(source,struct.pack('<9I',*([seed]*8+[0x202])))
            initial=dict(eax=seed,ecx=0x22334455,edx=0x33445566,ebx=0x44556677,esp=sp,ebp=0x55667788,esi=0x66778899,edi=0x778899aa)
            for r,v in initial.items():u.reg_write(getattr(U,'UC_X86_REG_'+r.upper()),v)
            u.reg_write(U.UC_X86_REG_EFLAGS,0x202);u.mem_protect(region+0x6000,4096,UC_PROT_NONE)
            try:u.emu_start(base,base+134,count=160);raise AssertionError('Protected argument did not fault')
            except UcError as err:failure=str(err)
            regs={r:u.reg_read(getattr(U,'UC_X86_REG_'+r.upper()))for r in initial};pc=u.reg_read(U.UC_X86_REG_EIP);flags=u.reg_read(U.UC_X86_REG_EFLAGS)
            assert pc==base+spec['argument_load_offset']and regs['esp']==sp-176 and regs['ebp']==sp-4
            context=list(struct.unpack('<32I',bytes(u.mem_read(source-168,128))))
            rows.append(dict(seed=seed,version=spec['version'],expected_fault_PC=pc,expected_fault_GPRs=regs,expected_fault_FLAGS=flags,
                FLAGS_defined_comparison_mask=0xfd5&~0x10,AF_after_XOR_is_undefined_not_required_equal=True,
                expected_transient_context=context,relative_region=region,relative_SP=sp,relative_source=source,
                byte_engine_fault=failure,normalized_memory_scope='Owned context bytes only; source page intentionally inaccessible'))
    assert all(r['expected_transient_context']==[0]*32 for r in rows if r['version']==0)
    assert all(r['expected_transient_context']==[0xa5a5a5a5]*32 for r in rows if r['version']==1)
    emit('prefix-argument-AV/fault-frontier-oracle.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),plan_sha256=sha(OUT/'prefix-argument-AV/predeclared-r2.json'),rows=rows,
        expected_PC_GPR_and_context_differences_predeclared_not_posthoc_waived=True,
        only_fault_frontier_prediction_not_an_NT4_handler_or_386_silicon_certificate=True,
        native_OS_CONTEXT_RF_recorded_separately_not_silently_equated_to_preinstruction_flags=True,
        no_new_PIT_or_accepted_native_case_replay=True))
    print('Argument AV fault predictions6new cases; original zeros32,ENTER context stillA5,zero23partial; native repair must validate each version',flush=True)

if __name__=='__main__':main()
