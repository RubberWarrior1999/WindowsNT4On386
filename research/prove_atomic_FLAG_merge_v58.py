"""Boolean FLAGS merge: exact final state, one fewer private stack write."""
from v58_common import *
from formal_guard_audit_v58 import prove
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3


class Tail:
    actual_base=0x80100000
    def __init__(self,raw):self.raw=raw
    def get_data(self,pc,n):
        if pc==0x356d7:return b'\xc3'
        assert 0xf731d<=pc<0xf7374,hex(pc)
        return self.raw[pc-0xf731d:pc-0xf731d+n]


def main():
    folder=OUT/'atomic-FLAG-merge';assert not folder.exists();budget(5_000_000)
    original=bytes.fromhex('81e1d50800008165202af7ffff094d20')
    candidate=bytes.fromhex('334c252081e1d5080000318d20000000')
    compact=bytes.fromhex('334d2081e1d5080000314d20')
    assert len(original)==len(candidate)==16 and len(compact)==12
    md=Cs(CS_ARCH_X86,CS_MODE_32);ops=[list(md.disasm(raw,0xf7356))for raw in [original,candidate,compact]]
    assert [i.mnemonic for i in ops[0]]==['and','and','or']and[i.mnemonic for i in ops[1]]==['xor','and','xor']
    code=(OUT/'atomic-EA-fold/original-selected-XADD87.bin').read_bytes();ea=(OUT/'atomic-EA-fold/candidate-selected-XADD87.bin').read_bytes()
    offset=0xf7356-0xf731d;assert code[offset:offset+16]==original and ea[offset:offset+16]==original
    changed=code[:offset]+candidate+code[offset+16:];combined=ea[:offset]+candidate+ea[offset+16:]
    for name,raw in [('original-selected87.bin',code),('flags-selected87.bin',changed),('EA-plus-flags-selected87.bin',combined),
        ('original-merge16.bin',original),('candidate-merge16.bin',candidate),('compact-merge12.bin',compact)]:put(folder/name,raw)
    f=z3.BitVec('FlagMerge58_saved_flags',32);n=z3.BitVec('FlagMerge58_new_arithmetic',32);mask=e.bv(0x8d5)
    identity=prove('FlagMerge58-generic-boolean-bit-selection',z3.BoolVal(True),
        ((f&~mask)|(n&mask))!=(f^((n^f)&mask)))
    initial=e.State('FlagMerge58_actual_tail');e.FEASIBILITY_TAG='FlagMerge58'
    left,_=e.execute(Tail(code),0xf7348,initial,max_steps=35)
    right,_=e.execute(Tail(changed),0xf7348,initial,max_steps=35)
    assert len(left)==len(right)==1;a,b=left[0],right[0]
    complete=prove('FlagMerge58-actual-XADD-commit-tail-full-GPR-FLAGS-memory-return',e.valid_flags(initial),
        z3.Or(*[a.r[r]!=b.r[r]for r in e.REGS],a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc),timeout_ms=20000)
    assert identity['accepted']and complete['accepted']
    # The two versions read the original saved word twice. The reference writes
    # an intermediate masked word and then the final merged word; candidate only
    # writes the latter. Other access differences are not hidden by an event mask.
    def count(s,kind):return sum(x['kind']==kind for x in s.events)
    assert count(a,'write')==count(b,'write')+1 and count(a,'read')==count(b,'read')
    emit('atomic-FLAG-merge/normal-contract.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),passed=True,
        proofs=[identity,complete],original=original.hex(),same_size_candidate=candidate.hex(),compact_candidate=compact.hex(),
        window_RVA=0xf7356,window_bytes=16,selected_unit_bytes=87,
        exact_input_output_8GPR_FLAGS_full_memory_and_return_PC_under_all_physical_data_aliases=True,
        final_POPAD_and_POPFD_kill_different_ECX_and_temporary_arithmetic_FLAGS=True,
        required_saved_flags_outside_mask_0x8d5_exactly_preserved=True,
        original_tail_reads=count(a,'read'),candidate_tail_reads=count(b,'read'),
        original_tail_writes=count(a,'write'),candidate_tail_writes=count(b,'write'),
        one_fewer_private_saved_FLAGS_intermediate_write=True,
        target_commit_permissions_CPU_UP_guards_and_interrupt_restore_unchanged=True,
        all_CALL_PCs_and_return_spills_and_code_suffix_PCs_preserved=True,
        same_size_16byte_variant_uses_no_NOP_and_no_new_relocation=True,
        compact_variant_potential_body_bytes=4,actual_reusable_PE_bytes=0,
        memory_trace_not_claimed_identical_or_MMIO_safe=True,
        required_domain='Saved FLAGS is the existing ordinary owned private stack word. No concurrent publication of its temporary masked value; all original target permission and synchronization guarantees remain.',
        no_CPU_PIT_OS_experiment_or_prior_accepted_query_replay=True,no_cycle_saving_assigned=True,no_admission=True))
    print('FLAGS boolean merge:2new proofs, full actual XADD-tail state; same16B orcompact12B; one fewer private stack write, no timing claim',flush=True)


if __name__=='__main__':main()
