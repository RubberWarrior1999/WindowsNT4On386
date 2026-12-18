"""New early-load/CALL spill obligations; sealed zero-store proofs are referenced."""
from v58_common import *
from formal_guard_v58 import prove
import z3

def main():
    old=PARENT/'context-zero23/stronger-stack-domain.json';prior=read(old)
    for row in prior['proofs']:
        assert row['accepted']
        for part in ['entry_domain','violation']:assert sha(Path(row[part]['path']))==row[part]['sha256']
    sp=z3.BitVec('EnterEarly58_SP',32);i=z3.BitVec('EnterEarly58_I',32);j=z3.BitVec('EnterEarly58_J',32)
    domain=z3.And(z3.UGE(sp,180),z3.ULE(sp,0xffffffc8),sp&3==0)
    ss=prove('EnterEarly58-flat32-allocation-and-save-address-bounds',domain,
        z3.Or(z3.UGT(sp-164,sp),z3.UGT(sp-180,sp),z3.UGT(sp+55,z3.BitVecVal(0xffffffff,32)),(sp-164)&3!=0))
    pfn=z3.Array('EnterEarly58_PFN',z3.BitVecSort(20),z3.BitVecSort(20))
    def physical(va):return z3.Concat(z3.Select(pfn,z3.Extract(31,12,va)),z3.Extract(11,0,va))
    arg=sp+8+i;spill=sp-180+j
    separate=prove('EnterEarly58-early-argument-vs-CALLnext-spill-physical-separation',z3.And(z3.ULT(i,4),z3.ULT(j,4)),physical(arg)==physical(spill))
    m=z3.Array('EnterEarly58_RAM',z3.BitVecSort(32),z3.BitVecSort(8));value=z3.BitVec('EnterEarly58_returnPC',32)
    changed=m
    for k in range(4):changed=z3.Store(changed,physical(sp-180+k),z3.Extract(8*k+7,8*k,value))
    commute=prove('EnterEarly58-CALLnext-spill-does-not-change-earlier-argument-read',z3.ULT(i,4),
        z3.Select(changed,physical(arg))!=z3.Select(m,physical(arg)))
    rows=[ss,separate,commute];assert all(r['accepted']for r in rows)
    emit('context-enter20/early-argument-CALL-spill-composition.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),proofs=rows,
        reused_context_argument_physical_separation_sha256=sha(old),old_proofs_verified_by_hash_not_solved_again=True,
        theorem='Under stable page translations and owned ordinary stack memory, moving the argument DWORD read before CALLnext and context initialization preserves its value. No physical page injectivity assumption is needed: low12 offsets separate bytes.',
        allocation_scope='Full32bit writable SS and DWORD-aligned entrySP in[180,0xffffffc8] ensure the ENTER160,0 allocation and subsequent saves/CALL have no SS limit/wrap fault.',
        argument_address='SS:(entrySP-4)+12 = entrySP+8; value is the source pointer, not a dereference through that source',
        reuse_scope='Prior context/argument commutation; this new query covers the CALLnext spill now ordered after the argument load.',
        stable_owned_memory_and_translation_are_explicit_preconditions=True,
        page_presence_not_derived_from_arithmetic=True,no_current_profile_extrapolated_to_unobserved_callers=True,
        no_unconditional_exception_order_or_KD_NMI_lifetime_certificate=True,no_admission=True))
    print('ENTER early argument:3new nonvacuous proofs; old context commutation reused; stable ownership/paging still explicit',flush=True)

if __name__=='__main__':main()
