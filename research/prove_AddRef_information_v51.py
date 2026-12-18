"""A limited information-loss result, not a universal claim about all 386 algorithms."""
from v51_common import *
import formal_guard_v50 as guard
import z3
def flags(x):
    r=x+1;parity=z3.Extract(0,0,r)==1
    for bit in range(1,8):parity=z3.Xor(parity,z3.Extract(bit,bit,r)==1)
    return [z3.ULT(r,x),z3.Not(parity),z3.Extract(4,4,x^1^r)==1,r==0,z3.Extract(31,31,r)==1,z3.Extract(31,31,~(x^1)&(x^r))==1]
def main():
    guard.OUT=OUT;x,y,later=z3.BitVecs('history_A_initial_count history_B_initial_count common_later_count',32)
    fx,fy=flags(x),flags(y);pre=z3.And(z3.UGE(x,2),z3.ULE(x,5),z3.UGE(y,2),z3.ULE(y,5),x!=y,
        z3.UGE(later,x+1),z3.UGE(later,y+1),z3.ULE(later,9),*[a==b for a,b in zip(fx,fy)])
    witness=guard.prove('AddRef-later-reload-erases-own-atomic-return',pre,x+1!=y+1)
    assert witness['status']=='COUNTEREXAMPLE'
    observed_flags=sum(z3.If(f,z3.BitVecVal(1<<n,32),z3.BitVecVal(0,32))for n,f in enumerate(fx))
    decoder=z3.Function('reconstruct_return_from_remaining_flags_and_later_word',z3.BitVecSort(32),z3.BitVecSort(32),z3.BitVecSort(32))
    result=decoder(observed_flags,later)
    impossible=guard.prove('AddRef-flags-and-later-word-cannot-recover-both-atomic-returns',pre,z3.And(result==x+1,result==y+1))
    assert impossible['accepted']
    emit('AddRef-return-information-loss.json',dict(same_observations_different_required_result=witness,
        impossibility_for_this_projection=impossible,
        domain='Two live owned-reference histories, counts 2..5; other valid holders add references to a common later count <=9',
        no_free_or_overflow_needed=True,
        result_scope='Flags from LOCK ADD plus a later shared-memory reload cannot reconstruct the original per-operation return in both histories',
        original_consumer_normal_return_reload_still_must_be_preserved=True,
        why_relevant='A fault at the following reload exposes the original API EAX result before that reload; a simple helper that reloads current count has lost that information',
        visible_SEH_or_real_386_UD_fault_projection_not_proven_by_this_math=True,
        all_possible_386_algorithms_or_kernel_assistance_not_ruled_out=True,
        no_change_to_general_SEH_or_debug=True,system_integration=False))
    print('Selected return-value projection loses information; SAT histories and nonvacuous impossibility proof retained',flush=True)
if __name__=='__main__':main()
