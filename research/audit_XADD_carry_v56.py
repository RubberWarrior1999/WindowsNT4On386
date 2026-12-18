from v56_common import *
from formal_guard_v56 import prove
import z3

def main():
    image=pe((REF/'sources/kernel32.dll').read_bytes());baseline=pe((ROOT/'kernel-386-v16/user-source/kernel32.dll').read_bytes())
    x=z3.BitVec('K32_counter_before',32);wide=z3.ZeroExt(1,x)+z3.BitVecVal(0xffffffff,33)
    add_carry=z3.Extract(32,32,wide)==1;sub_borrow=z3.ULT(x,z3.BitVecVal(1,32))
    identity=prove('K32-Decrement-CF-is-complement-of-SUB-borrow',z3.BoolVal(True),add_carry!=z3.Not(sub_borrow));assert identity['accepted']
    reject=prove('K32-Decrement-naive-SUB-CF-negative',z3.BoolVal(True),add_carry!=sub_borrow);assert reject['status']=='COUNTEREXAMPLE'
    specs=[('InterlockedIncrement',0x5110,17,0x511a,0x511d),('InterlockedDecrement',0x5124,17,0x512e,0x5131),('InterlockedExchangeAdd',0x5160,15,0x5169,None)]
    rows=[]
    for name,at,n,xadd,consumer in specs:
        raw=image.get_data(at,n);assert raw==baseline.get_data(at,n)
        assert image.get_data(xadd,3)==bytes.fromhex('0fc101')
        rows.append(dict(name=name,RVA=at,bytes=raw.hex(),normalized_baseline_equal=True,XADD_RVA=xadd,next_consumer_RVA=consumer,
            carry_consumer='Final INC/DEC preserves CF from XADD'if consumer else'RET leaves all arithmetic flags from XADD',
            XADD_requires_existing_386_assistance=True,normal_original_ISA_contract_not_a_certificate_of_assistant=True))
    emit('XADD/kernel32-carry-contract.json',dict(source_sha256=sha(REF/'sources/kernel32.dll'),
        normalized_baseline_sha256=sha(ROOT/'kernel-386-v16/user-source/kernel32.dll'),functions=rows,
        universal_carry_identity=identity,naive_SUB_counterexample=reject,
        decrement_final_CF='OldValue !=0; the complement of borrow for OldValue-1',
        increment_final_CF='OldValue==0xffffffff',
        no_claim_that_source_XADD_runs_natively_on_386=True,
        actual_UD_fault_context_lifetime_debug_and_MP_paths_still_need_composition=True,
        ISA_sources=['https://www.felixcloutier.com/x86/xadd','https://www.scs.stanford.edu/05au-cs240c/lab/i386/DEC.htm'],
        no_new_binary_variant_or_system_admission=True))
    print('KERNEL32 XADD carry: source-bound universal complement law; naive SUB flags rejected for every counter value')

if __name__=='__main__':main()
