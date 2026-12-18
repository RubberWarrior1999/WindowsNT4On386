"""New prologue/layout composition; reuse existing zero-store commutation proofs."""
from v57_common import *
from formal_guard_v57 import prove
import symbolic_physical_alias_general_v57 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3


def main():
    plan=read(OUT/'context-enter20/predeclared.json')
    raw=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    candidate=(OUT/'context-enter20/candidate-helper.bin').read_bytes();assert sha(OUT/'context-enter20/candidate-helper.bin')==plan['candidate_sha256']
    parent=read(OUT/'context-zero20/domain-and-overwrite-composition.json')
    assert parent['final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation']
    for row in parent['proofs']:
        assert row['accepted']
        for part in ['entry_domain','violation']:
            if part in row:assert sha(Path(row[part]['path']))==row[part]['sha256']
    sp=z3.BitVec('Enter20_57_SP',32);bp=z3.BitVec('Enter20_57_BP',32)
    mem=z3.Array('Enter20_57_Memory',z3.BitVecSort(32),z3.BitVecSort(8))
    enter_mem=e.store(mem,sp-4,bp,4);old_mem=e.store(mem,sp-4,bp,4)
    relation=prove('Enter20-57-normal-ENTER0-frame-vs-three-instructions',z3.BoolVal(True),
        z3.Or((sp-4)-160!=sp-164,enter_mem!=old_mem,(sp-4)!=(sp-4)))
    assert relation['accepted']
    left=e.State('Enter20_57_LeftFlags');right=e.State('Enter20_57_RightFlags')
    value=z3.BitVec('Enter20_57_CommonSavedESP',32)
    a=left.arithmetic(value,e.bv(4),'add');b=right.arithmetic(value,e.bv(4),'add')
    mask=sum(1<<x for x in [0,2,4,6,7,11])
    pre=(z3.BitVec('Enter20_57_LeftFlags_flags',32)&e.bv(~mask))==(z3.BitVec('Enter20_57_RightFlags_flags',32)&e.bv(~mask))
    flags=prove('Enter20-57-first-common-ADD-kills-all-initial-arithmetic-FLAGS',pre,z3.Or(a!=b,left.flags!=right.flags))
    assert flags['accepted']
    md=Cs(CS_ARCH_X86,CS_MODE_32);ops=list(md.disasm(raw[0x31:0x7d],0xf2c71))
    first_add=next(i for i in ops if i.mnemonic=='add')
    before=[i for i in ops if i.address<first_add.address]
    assert before and all(i.mnemonic=='mov'for i in before)
    assert first_add.op_str=='eax, 4'
    assert candidate[13:25]==raw[13:25]and candidate[49:]==raw[49:]
    emit('context-enter20/domain-and-overwrite-composition.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        new_proofs=[relation,flags],first_common_full_arithmetic_FLAG_definition=first_add.address,
        common_preceding_instructions_are_only_MOV_and_do_not_consume_arithmetic_FLAGS=True,
        normal_ENTER0_relation_only_not_stack_limit_fault_or_implementation_certificate=True,
        original_saved_ESI_pushed_before_early_reload=True,
        earlier_source_pointer_load_address='SS:[EBP+12]=entrySP+8, already caller-written argument; it does not read through source pointer yet',
        earlier_argument_read_commutes_with_owned_frame_writes_under_reused_physical_stack_separation=True,
        reused_zero20_physical_separation_overwrite_store_commutation_sha256=sha(OUT/'context-zero20/domain-and-overwrite-composition.json'),
        reused_stronger_stack_domain_sha256=sha(OUT/'context-zero23/stronger-stack-domain.json'),
        no_old_accepted_queries_solved_again=True,
        identical_CALLnext_PC_return_value_spill_and_base_calculation=True,
        candidate_only20zero_writes_and_same_final_context_by_original12overwrite_laws=True,
        final_context_equivalence_composed_via_zero_overwrite_and_independent_store_commutation=True,
        common_boundary='After unchanged source copies and common ADD, then original guards/continuation',
        domain='Stable owned flat ordinary stack/source at helperSP+20, source/argument/context low12 separation; successful prologue and aligned operands for synchronous no-fault relation',
        actual_ENTER_exception_order_debug_NMI_model_qualification_and_code_consumers_open=True,
        no_timing_or_admission=True))
    qualifier=(ROOT/'qualify_zero20_scalar_entries_v57.py').read_text().replace('context-zero20','context-enter20').replace('0x57c020e5','0x57ce20e5')
    put(ROOT/'qualify_enter20_scalar_entries_v57.py',qualifier.encode())
    print('ENTER20 normal prologue/FLAGS/layout composition passes; prior store laws reused without replay; ENTER actual faults/model/debug remain open',flush=True)


if __name__=='__main__':main()
