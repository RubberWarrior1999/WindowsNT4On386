"""Full immediate encodings absorb the removed register mask without NOPs."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM
import symbolic_physical_alias_general_v57 as e
from formal_guard_v57 import prove
import z3


def main():
    old=(ROOT/'performance-v56/fast-PFN/original-service.bin').read_bytes();compact=(ROOT/'performance-v56/fast-PFN/candidate-service.bin').read_bytes();start=0xfa080;lo=0xfa176;hi=0xfa184
    window=bytes.fromhex('83e00783f807754281e200f0ffff');replacement=bytes.fromhex('81e00700000081f807000000753c');assert len(window)==len(replacement)==14 and old[lo-start:hi-start]==window and len(old)==346 and len(compact)==340
    candidate=old[:lo-start]+replacement+old[hi-start:];put(OUT/'PFN-same-size/original.bin',old);put(OUT/'PFN-same-size/candidate.bin',candidate)
    emit('PFN-same-size/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),original_sha256=sha(OUT/'PFN-same-size/original.bin'),candidate_sha256=sha(OUT/'PFN-same-size/candidate.bin'),
        original_size346=True,candidate_size346=True,replacement_RVA=lo,replacement_end_RVA=hi,window_original=window.hex(),window_candidate=replacement.hex(),
        hypothesis='Expand two sign-extended imm8 register guard operations to equivalent full imm32 encodings; remove redundant PFN AND; preserve all code addresses from SUB through end',
        no_NOP_or_new_memory_access_or_extra_executed_operation=True,six_encoding_bytes_tradeoff_versus_compact340_not_actual_PE_recovery=True,
        measured_saving_not_yet_assumed=True,actual_PE_bytes_reclaimed=0,no_PE_written_or_system_variant_loaded=True))
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;initial=e.State('PFNLongGuard57');outputs=[];instructions=[]
    for raw in [window[:8],replacement]:
        ops=list(md.disasm(raw,lo));assert len(ops)==3 and[op.mnemonic for op in ops]==['and','cmp','jne'];s=initial.fork()
        for op in ops:
            s.pc=op.address
            if op.mnemonic=='and':
                val=s.read(op.operands[0],md)&e.fit(s.read(op.operands[1],md),32);s.write(op.operands[0],val,md)
                s.set_flags(dict(CF=z3.BoolVal(False),OF=z3.BoolVal(False),AF=s.undef('AF'),ZF=val==0,SF=z3.Extract(31,31,val)==1,PF=e.parity(val)))
            elif op.mnemonic=='cmp':s.arithmetic(s.read(op.operands[0],md),s.read(op.operands[1],md),'cmp')
            else:assert op.operands[0].imm==0xfa1c0
        outputs.append(s);instructions.append([dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops])
    a,b=outputs;proof=prove('PFN57-long-immediate-guard-GPR-allFLAGS-and-branch',z3.BoolVal(True),z3.Or(*[a.r[k]!=b.r[k]for k in e.REGS],a.flags!=b.flags,a.memory!=b.memory,a.bit('ZF')!=b.bit('ZF')));assert proof['accepted']
    compact_tail=list(md.disasm(compact[0xfa17e-start:],0xfa17e));new_tail=list(md.disasm(candidate[hi-start:],hi));assert len(compact_tail)==len(new_tail);mapping=[]
    for before,after in zip(compact_tail,new_tail):
        assert before.address+6==after.address and before.mnemonic==after.mnemonic
        if before.group(CS_GRP_JUMP)or before.group(CS_GRP_CALL):
            assert before.operands[0].type==after.operands[0].type==X86_OP_IMM;target=before.operands[0].imm;expected=target+6 if 0xfa17e<=target<start+340 else target;assert after.operands[0].imm==expected
        else:assert before.op_str==after.op_str
        mapping.append(dict(compact_RVA=before.address,same_size_RVA=after.address,asm=after.mnemonic+' '+after.op_str))
    reused=read(OUT/'physical-alias-full/compositional-normal-relation.json');assert reused['entry_to_boundary_relational_property_in_successful_RAM_model']
    emit('PFN-same-size/compositional-normal-relation.json',dict(time_UTC=utcnow(),guard_proof=proof,guard_instructions=instructions,
        initial_state_any_GPR_FLAGS_and_stable_arbitrary_physical_data_aliases=True,
        common_prefix_before_FA176_exact=True,guard_failure_arrives_original_FA1C0_with_same_state=True,
        accepted_guard_original_before_AND_FA17E_corresponds_candidate_before_SUB_FA184=True,
        all_original_suffix_bytes_from_FA184_and_all_later_PC_addresses_unchanged=True,
        compact_candidate_tail_instruction_isomorphism=mapping,compact_candidate_sha256=hashlib.sha256(compact).hexdigest(),
        reused_full_normal_composition_sha256=sha(OUT/'physical-alias-full/compositional-normal-relation.json'),
        reused_general_tail_proofs_sha256=sha(OUT/'physical-alias-general/summary.json'),
        old_solver_queries_not_replayed=True,all_GPR_FLAGS_extensional_RAM_return_and_successful_data_trace_relation_composed=True,
        relative_CODE_source_model_not_unified_code_data_alias_cert=True,
        instruction_fetch_timing_and_actual_CPU_paging_debug_NMI_consumers_need_new_evidence=True,
        no_system_integration_or_admission=True))
    print('Same-size PFN346B candidate:14Bwindow, noNOP, original suffix and PCs intact; new full-immediate guard proof and old tail composition bind. Timing pending.',flush=True)


if __name__=='__main__':main()
