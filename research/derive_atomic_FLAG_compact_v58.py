"""Compact the proven FLAGS merge; transfer instruction semantics without solver replay."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM


def main():
    folder=OUT/'atomic-FLAG-merge';proof_path=folder/'normal-contract.json';proof=read(proof_path);assert proof['passed']
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[]
    for source_name,output_name in [('flags-selected87.bin','flags-compact-selected83.bin'),('EA-plus-flags-selected87.bin','EA-plus-flags-compact-selected83.bin')]:
        source=(folder/source_name).read_bytes();at=0xf7356-0xf731d
        assert source[at:at+16].hex()==proof['same_size_candidate']
        compact=bytearray(source[:at]+bytes.fromhex(proof['compact_candidate'])+source[at+16:]);assert len(compact)==83
        assert compact[-5]==0xe9
        destination=0x356d7;new_jmp=0xf731d+len(compact)-5
        struct.pack_into('<i',compact,len(compact)-4,destination-new_jmp-5)
        output=bytes(compact);before=list(md.disasm(source,0xf731d));after=list(md.disasm(output,0xf731d))
        assert len(before)==len(after)and sum(i.size for i in before)==87 and sum(i.size for i in after)==83
        old_index={i.address:n for n,i in enumerate(before)};new_index={i.address:n for n,i in enumerate(after)}
        signatures=[];calls=[]
        for a,b in zip(before,after):
            assert a.mnemonic==b.mnemonic
            if(a.group(CS_GRP_JUMP)or a.group(CS_GRP_CALL))and a.operands[0].type==X86_OP_IMM:
                ta=a.operands[0].imm;tb=b.operands[0].imm
                sa=('internal',old_index[ta])if ta in old_index else('external',ta)
                sb=('internal',new_index[tb])if tb in new_index else('external',tb)
                assert sa==sb
                if a.group(CS_GRP_CALL):
                    assert a.address==b.address and a.address+a.size==b.address+b.size
                    calls.append(dict(RVA=a.address,return_RVA=a.address+a.size,target=sa))
                signatures.append(dict(old_RVA=a.address,new_RVA=b.address,instruction=a.mnemonic,target=sa))
            else:
                assert a.op_str==b.op_str
                signatures.append(dict(old_RVA=a.address,new_RVA=b.address,instruction=a.mnemonic+' '+a.op_str))
        assert len(calls)==2 and calls[-1]['return_RVA']==0xf7348
        path=folder/output_name;put(path,output)
        rows.append(dict(source=source_name,source_sha256=sha(folder/source_name),candidate=output_name,candidate_sha256=sha(path),
            original_unit_bytes=87,compact_unit_bytes=83,instruction_bisimulation=signatures,calls_and_return_spills_preserved=calls,
            original_continuation_target_RVA=destination,final_JMP_displacement_relinked=True))
    emit('atomic-FLAG-merge/compact83-semantic-transfer.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),rows=rows,
        accepted_normal_proof_sha256=sha(proof_path),solver_queries_replayed=0,
        transfer='Exact decoded same operands, defaultSS memory addressing and control-flow graph up to explicit PC mapping. Both CALLs and return spill values remain at their original PCs; no CALL after the shortened merge. Earlier generic Boolean and full-tail proofs apply by instruction semantics.',
        four_body_bytes_saved_no_new_memory_write=True,actual_reusable_PE_bytes=0,
        native_CPU_head_JZ_target_and_any_typed_metadata_must_be_relinked_in_a_future_full_PE=True,
        selected_compatible_unit_only_not_a_full_CPU_dispatch_or_system_admission_certificate=True,
        no_arbitrary_dead_stack_range_added_to_R=True,no_CPU_OS_or_SMT_query_replay=True,no_PE_written_or_admitted=True))
    print('FLAGS compact83:decoded CFG/operands identical to proven87, both CALL PCs/spills retained;4bodybytes saved;zero SMT replay',flush=True)


if __name__=='__main__':main()
