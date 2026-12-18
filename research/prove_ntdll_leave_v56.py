from v56_common import *
from symbolic_ntdll_v56 import *
from formal_guard_v56 import prove
from prove_native_contracts_v55 import oracle_arithmetic_flags

def main():
    image=pe((REF/'sources/ntdll.dll').read_bytes());s=State('RTLleave');sp=s.r['esp']
    ptr=z3.BitVec('RTLleave_object',32);rec=z3.BitVec('RTLleave_recursion',32);lock=z3.BitVec('RTLleave_lockcount',32);owner=z3.BitVec('RTLleave_owner',32)
    s.memory=store(store(store(store(s.memory,sp+4,ptr,4),ptr+4,lock,4),ptr+8,rec,4),ptr+12,owner,4)
    pre=z3.And(valid_flags(s),z3.UGE(sp,bv(0x80010000)),z3.ULE(sp,bv(0xffff0000)),(sp&3)==0,
        z3.UGE(ptr,bv(0x10000)),z3.ULE(ptr,bv(0xfffe0000)),(ptr&3)==0,disjoint(ptr,24,sp-64,128),
        z3.UGE(rec,bv(1)),z3.ULE(rec,bv(0x7fffffff)),z3.UGE(lock,rec-1),z3.ULE(lock,bv(0x7fffffff)),
        owner!=0,z3.Or(z3.UGT(rec,bv(1)),lock==0))
    paths,decoded=execute(image,0x76d0,s);proofs=[];boundary=[]
    expected=dict(s.r);expected.update(eax=bv(0),edx=ptr,esp=sp+8)
    mem=store(store(s.memory,ptr+4,lock-1,4),ptr+8,rec-1,4)
    mem=z3.If(rec==1,store(mem,ptr+12,bv(0),4),mem)
    flags=(s.flags&bv(~0x8d5))|(oracle_arithmetic_flags(lock,bv(1),True)&bv(~1))
    for n,out in enumerate(paths):
        if hasattr(out,'external_call_boundary'):
            result=prove('RtlLeave-wake-boundary-unreachable',pre,out.condition);assert result['accepted'];boundary.append(result);continue
        result=prove('RtlLeave-fast-recursive-normal-'+str(n),z3.And(pre,out.condition),
            z3.Or(*[out.r[k]!=expected[k]for k in REGS],out.flags!=flags,out.memory!=mem,out.return_pc!=load(s.memory,sp,4)),timeout_ms=30000)
        assert result['accepted'];proofs.append(result)
    assert len(proofs)==2 and len(boundary)==1
    emit('NTDLL/RtlLeave-fast-recursive-normal.json',dict(source_sha256=sha(REF/'sources/ntdll.dll'),decoder_sha256=sha(ROOT/'symbolic_ntdll_v56.py'),
        source_RVA=0x76d0,paths=proofs,excluded_wake_boundary=boundary,domain=str(pre),
        both_final_and_recursive_paths_decrement_lockcount=True,final_flags_from_last_LOCK_DEC_with_CF_zero=True,
        owner_cleared_only_when_recursion_reaches_zero=True,all_GPR_flags_memory_return_equal_to_source_contract=True,
        instructions=[dict(RVA=pc,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for pc,i in sorted(decoded.items())],
        LOCK_not_removed_and_global_atomicity_not_inferred_from_byte_array_model=True,
        waiters_wake_path_external_call_unclosed=True,caller_ownership_lifetime_and_fault_debug_contracts_unclosed=True,new_system_admission=False))
    print('RtlLeave: two normal source paths closed; wake boundary excluded by proof; both paths decrement LockCount; FLAGS from final locked DEC')

if __name__=='__main__':main()
