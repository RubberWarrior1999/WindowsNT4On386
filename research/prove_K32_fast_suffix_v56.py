from v56_common import *
import symbolic_scalar_prefix_v56 as e
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from formal_guard_v56 import prove
import z3

def main():
    s=e.State('K32FastSuffix');frame=s.r['ebp'];s.r['esp']=frame-4;s.memory=Regions([('frame',frame,-4,0x18)])
    ptr=z3.BitVec('K32Suffix_target',32);desired=z3.BitVec('K32Suffix_desired',32);cmp=z3.BitVec('K32Suffix_comparand',32)
    for a,value in[(frame+0xc,ptr),(frame+0x10,desired),(frame+0x14,cmp)]:s.memory=region_store(s.memory,a,value,4)
    pre=z3.And(e.valid_flags(s),(s.flags&1)==0,z3.UGE(frame,0x10000),z3.ULE(frame,0xfffe0000),(frame&3)==0)
    s.condition=pre;before_load,before_store=e.load,e.store
    try:e.load,e.store=region_load,region_store;paths,decoded=e.execute(pe((REF/'sources/kernel32.dll').read_bytes()),0x5c13f,s)
    finally:e.load,e.store=before_load,before_store
    assert len(paths)==1 and not hasattr(paths[0],'external_call_boundary');out=paths[0]
    expected=dict(s.r,ecx=ptr,edx=desired,edi=region_load(s.memory,frame-4,4),ebp=region_load(s.memory,frame,4),esp=frame+0x18)
    flags=(s.flags&e.bv(~0x8d5))|arithmetic(cmp,s.r['eax'],True)
    bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=flags,out.return_pc!=region_load(s.memory,frame+8,4),*[out.memory.cells[k]!=s.memory.cells[k]for k in s.memory.cells])
    q=prove('K32-fast-CAS-suffix-normal',pre,bad);emit('private-fast-service/K32-suffix-theorem.json',q);assert q['accepted']
    emit('private-fast-service/K32-suffix-contract.json',dict(normal=q,source_sha256=sha(REF/'sources/kernel32.dll'),source_binding_sha256=sha(OUT/'private-fast-service/source-binding.json'),
        start_RVA=0x5c13f,handled_CF0_required=True,arithmetic_FLAGS_reconstructed_from_comparand_minus_returned_old=True,
        CF0_from_kernel_means_handled_not_CAS_comparison_success=True,
        full_GPR_defined_FLAGS_return_and_unchanged_private_frame=True,caller_EDI_EBP_restored_and_ECX_target_EDX_desired=True,
        old_initial_PUSHFD_word_discarded_by_LEA_not_restored=True,
        preceding_syscall_and_cold_or_fallback_branches_not_stubbed_or_certified=True,no_system_admission=True))
    print('K32 fast CAS suffix: full GPR/FLAGS/stack/RET12 closed; kernelCF handshake separated from public CMP flags',flush=True)

if __name__=='__main__':main()
