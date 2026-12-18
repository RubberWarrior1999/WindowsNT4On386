"""Aligned-boundary membership law for actual hot validation routes, not permission-check removal."""
from v55_common import *
import z3
from formal_guard_v55 import prove
from prove_native_contracts_v55 import oracle_arithmetic_flags

def main():
    x=z3.BitVec('actual_PTE_word',32);mask=z3.BitVecVal(0xfffff000,32);pfn=x&mask
    def bv(n):return z3.BitVecVal(n,32)
    def native_allowed(v):return z3.And(z3.ULT(v,bv(0x2000000)),z3.Or(z3.ULT(v,bv(0xa0000)),z3.UGE(v,bv(0x100000))))
    def fast_allowed(v):return z3.Or(z3.ULT(v-bv(0x100000),bv(0x1f00000)),z3.ULT(v,bv(0xa0000)))
    proofs=[]
    for name,violation in[
        ('PrepareWrite-PFN-aligned-range-membership',native_allowed(pfn)!=native_allowed(x)),
        ('CAS-fast-PFN-aligned-range-membership',fast_allowed(pfn)!=fast_allowed(x)),
        ('NT4-two-PFN-range-predicates',native_allowed(pfn)!=fast_allowed(pfn))]:
        r=prove(name,z3.BoolVal(True),violation,timeout_ms=10000);assert r['accepted'];emit('memory-range/'+name+'.json',r);proofs.append(r)
    # Same decision does not imply identical flags at a rejection frontier.
    original=oracle_arithmetic_flags(pfn,bv(0x2000000),True);unmasked=oracle_arithmetic_flags(x,bv(0x2000000),True)
    pre=z3.And((x&bv(7))==7,z3.UGE(pfn,bv(0x2000000)))
    negative=prove('PFN-unmasked-rejection-flags-negative',pre,original!=unmasked,timeout_ms=10000)
    assert negative['status']=='COUNTEREXAMPLE';emit('memory-range/PFN-unmasked-rejection-flags-negative.json',negative)
    # A changed non-page-aligned limit invalidates the mathematical premise.
    wrong=prove('PFN-nonaligned-boundary-negative',z3.BoolVal(True),z3.ULT(pfn,bv(0x2000001))!=z3.ULT(x,bv(0x2000001)),timeout_ms=10000)
    assert wrong['status']=='COUNTEREXAMPLE';emit('memory-range/PFN-nonaligned-boundary-negative.json',wrong)
    flow=read(OUT/'resident-PrepareWrite-CFG-closure-r2.json')['steady_state_CFG'];instructions=flow['instructions']
    masks=[r for r in instructions if r['asm']=='and eax, 0xfffff000'];assert masks
    bound=read(OUT/'actual-private-CAS-fast-selection.json')
    fastmask=next(r for r in bound['instructions']if r['asm']=='and edx, 0xfffff000')
    emit('memory-range/aligned-PFN-opportunity-contract.json',dict(
        kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),actual_prepare_write_mask_instructions=masks,actual_fast_CAS_mask_instruction=fastmask,
        range_membership_proofs=proofs,all_32bit_PTE_values=True,
        proof_premise='4KiB PFN mask and page-aligned existing NT4 physical RAM/VGA boundaries; all permission and presence checks remain unchanged',
        negative_rejection_flags=negative,negative_nonaligned_threshold=wrong,
        PFN_mask_potentially_redundant_for_branch_membership_only=True,
        full_GPR_flags_exception_debug_and_liveness_not_closed=True,
        old_guard_rejection_frontier_flags_may_differ=True,
        exception_handler_may_or_may_not_expose_these_flags_requires_composition=True,
        guarded_original_rejection_path_and_temporary_register_relation_would_be_required=True,
        no_kernel_variant_or_candidate_bytes_emitted=True,no_validation_or_guard_removed=True,
        no_assumption_that_PTE_presence_proves_allocation_lifetime=True,
        no_admission_or_integrated_saving=True))
    print('PFN range membership: three universal32-bit proofs; rejection FLAGS and nonaligned threshold counterexamples preserved; no patch emitted',flush=True)

if __name__=='__main__':main()
