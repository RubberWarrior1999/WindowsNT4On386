"""Compose NT4 positive-length allocation request with stored MDL size.

An allocator request is not proof of actual capacity, residency or ownership.
No old accepted query replay and no guest execution.
"""
from v56_common import *
from formal_guard_v56 import prove
import z3


def main():
    L=z3.BitVec('MdlCapacity_Length',32);off=z3.BitVec('MdlCapacity_offset',32)
    q=z3.LShR(off+L+4095,12)
    request=z3.If(z3.ULE(q,23),z3.BitVecVal(120,32),q*4+28)
    lm=L-1
    stored_full=(z3.LShR(lm,12)+z3.LShR((lm&4095)+off,12))*4+32
    domain=z3.And(z3.UGE(L,1),z3.ULE(L,0x7fffffff),z3.ULE(off,4095),z3.ULE(q,16376))
    mismatch=z3.Or(stored_full!=q*4+28,z3.ULT(request,stored_full),z3.UGT(stored_full,65535),
        z3.ZeroExt(16,z3.Extract(15,0,stored_full))!=stored_full,z3.ULT(request-28,q*4))
    positive=prove('MDL-positive-allocation-request-header-capacity-composition',domain,mismatch)
    assert positive['accepted']
    # Material negative: extending fixed lookaside capacity beyond its native
    # 23-page branch loses PFN storage. This is a model, never a proposed patch.
    negative=prove('MDL-constant120-outside-lookaside-negative',z3.And(domain,z3.UGT(q,23)),z3.ULT(z3.BitVecVal(120,32),stored_full))
    assert negative['status']=='COUNTEREXAMPLE'
    emit('MDL/positive-capacity-composition.json',dict(source_binding_sha256=sha(ROOT/'performance-v55/MDL/active-allocation-lifetime-contracts.json'),
        native_request_sites={'lookaside_size_RVA':0x116f0,'large_request_RVA':0x116da,'stored_header_size_RVA':0x117a2},
        positive_length_domain=positive,constant120_outside_original_branch_negative=negative,
        same_NT4_equations_and_unsigned_widths=True,zero_Length_excluded_and_parent_result_preserved=True,
        actual_allocator_capacity_residency_ownership_generation_and_lifetime_not_proved=True,
        indirect_lookaside_callbacks_must_satisfy_own_allocator_contract=True,
        no_native_query_replay_no_guest_test_no_patch_or_admission=True))
    print('NT4 positive MDL request/header composition proved; >23-page fixed120 negative retained; actual allocation/ownership remains conditional',flush=True)


if __name__=='__main__':main()
