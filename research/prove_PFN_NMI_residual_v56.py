from v56_common import *
from formal_guard_v56 import prove
import z3

def main():
    pte=z3.BitVec('PFN_NMI_PTE',32);entry=z3.BitVec('PFN_NMI_entry_flags',32);af=z3.BitVec('PFN_NMI_common_undefined_AF',1)
    value=pte&z3.BitVecVal(0xfffff000,32)
    # Result is a multiple of4096, so low-byte parity is even for both widths.
    common=(entry&z3.BitVecVal(~0x8d5&0xffffffff,32))|z3.BitVecVal(4,32)|(z3.ZeroExt(31,af)<<4)
    old=common|z3.If(value==0,z3.BitVecVal(0x40,32),z3.BitVecVal(0,32))|z3.If(z3.Extract(31,31,value)==1,z3.BitVecVal(0x80,32),z3.BitVecVal(0,32))
    new=common|z3.If(z3.Extract(15,0,value)==0,z3.BitVecVal(0x40,32),z3.BitVecVal(0,32))|z3.If(z3.Extract(15,15,value)==1,z3.BitVecVal(0x80,32),z3.BitVecVal(0,32))
    pre=z3.And((entry&0x200)==0,(entry&0x100)==0,(pte&7)==7,z3.ULT(value,z3.BitVecVal(0x2000000,32)),
        z3.Or(z3.ULT(value,z3.BitVecVal(0xa0000,32)),z3.UGE(value,z3.BitVecVal(0x100000,32))))
    result=prove('PFN-word-mask-NMI-retired-stack-flags-negative',pre,old!=new)
    emit('PFN-word/NMI-residual-counterexample.json',dict(relation=result,
        source_normal_block_contract_sha256=sha(OUT/'PFN-word/normal-contract.json'),
        model='Same-size word-mask+NOP version, same next-CMP PC. One same-privilege NMI interrupt gate pushes current EFLAGS; a frame-preserving handler IRETs; next CMP equalizes live FLAGS but leaves different retired stack EFLAGS.',
        saved_flags_reference=str(old),saved_flags_word_version=str(new),undefined_AF_shared_so_not_cause_of_counterexample=True,
        GPRs_same_and_CLI_does_not_mask_NMI=True,frame_PC_and_CS_kept_equal_in_this_model=True,
        no_claim_of_execution_of_a_physical_NMI_or_all_actual_NT4_handlers=True,
        decision='UNCONDITIONAL_INTERRUPTION_AND_RESIDUAL_MEMORY_EQUIVALENCE_REJECTED',
        specific_versioned_handler_consumers_still_require_composition=True,new_system_admission=False))
    assert result['status']=='COUNTEREXAMPLE'
    print('PFN word-mask: normal postCMP equality does not imply NMI residual-stack equality; witness avoids AF undefinedness and PC differences')

if __name__=='__main__':main()
