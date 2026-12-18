"""Bind the range theorem to the PTE-derived mask, not another identical-looking page-loop mask."""
from v55_common import *
import z3
from formal_guard_v55 import prove

def main():
    old=read(OUT/'memory-range/aligned-PFN-opportunity-contract.json')
    instructions=read(OUT/'resident-PrepareWrite-CFG-closure-r2.json')['steady_state_CFG']['instructions']
    classified=[]
    for index,row in enumerate(instructions):
        if row['asm']!='and eax, 0xfffff000':continue
        predecessor=instructions[index-1]
        role='PTE-derived physical range value'if predecessor['asm']=='mov eax, ecx'else'virtual-address page-loop base'
        classified.append(dict(instruction=row,predecessor=predecessor,role=role))
    pfn=[r for r in classified if r['role']=='PTE-derived physical range value'];page=[r for r in classified if r['role']=='virtual-address page-loop base']
    assert len(pfn)==len(page)==1
    start=z3.BitVec('page_loop_operand_start',32);width=z3.BitVec('page_loop_operand_width',32);mask=z3.BitVecVal(0xfffff000,32)
    end=start+width-1;pre=z3.And(z3.UGE(start,z3.BitVecVal(0x10000,32)),z3.ULE(start,z3.BitVecVal(0x7ffffff0,32)),
        z3.UGE(width,z3.BitVecVal(1,32)),z3.ULE(width,z3.BitVecVal(4,32)),(start&~mask)!=0,(start&mask)==(end&mask))
    negative=prove('Page-loop-mask-is-not-PFN-redundancy',pre,((start&mask)==(end&mask))!=(start==(end&mask)),timeout_ms=10000)
    assert negative['status']=='COUNTEREXAMPLE';emit('memory-range/page-loop-mask-negative.json',negative)
    emit('memory-range/aligned-PFN-opportunity-contract-r2.json',dict(old,
        predecessor_record_sha256=sha(OUT/'memory-range/aligned-PFN-opportunity-contract.json'),
        actual_prepare_write_mask_instructions=[r['instruction']for r in pfn],
        other_identical_encoding_classification=page,
        static_opcode_pattern_alone_does_not_bind_a_range_proof=True,
        wrong_page_loop_removal_negative=negative,
        page_loop_mask_must_remain='It establishes same-page termination; removing it can keep revisiting the last page for valid unaligned operands. No such bytes were emitted or tested.',
        no_PTE_permissions_or_page_loop_checks_removed=True))
    print('Range-proof site refined: one PTE mask only; identical virtual-page mask is required, with termination counterexample preserved',flush=True)

if __name__=='__main__':main()
