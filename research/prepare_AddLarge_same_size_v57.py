"""Layout alternative, conditional on measuring the compact POP epilogue first."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    original=(OUT/'AddLarge-pop/original.bin').read_bytes();compact=(OUT/'AddLarge-pop/candidate.bin').read_bytes();old=bytes.fromhex('894df88955fc');new=bytes.fromhex('898df8ffffff8995fcffffff');assert len(original)==49 and len(compact)==43 and compact.count(old)==1
    candidate=compact.replace(old,new);assert len(candidate)==49 and candidate[:16]==original[:16]
    md=Cs(CS_ARCH_X86,CS_MODE_32);a=list(md.disasm(compact,0x3e428));b=list(md.disasm(candidate,0x3e428));reference=list(md.disasm(original,0x3e428));assert len(a)==len(b)and b[-1].address==reference[-1].address==0x3e456
    mapping=[]
    for x,y in zip(a,b):
        assert x.mnemonic==y.mnemonic and x.op_str==y.op_str
        assert x.mnemonic not in ['call','jmp']and not x.mnemonic.startswith('j')
        mapping.append(dict(compact_RVA=x.address,same_size_RVA=y.address,asm=y.mnemonic+' '+y.op_str,compact_bytes=x.bytes.hex(),same_size_bytes=y.bytes.hex()))
    put(OUT/'AddLarge-same-size/candidate.bin',candidate)
    emit('AddLarge-same-size/compositional-manifest.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),original_sha256=sha(OUT/'AddLarge-pop/original.bin'),compact43_sha256=sha(OUT/'AddLarge-pop/candidate.bin'),same_size49_sha256=sha(OUT/'AddLarge-same-size/candidate.bin'),
        original_size=49,compact_size=43,same_size=49,
        encoding_change='Two unchanged MOV[EBP-8],ECX and MOV[EBP-4],EDX stores use disp32 encodings instead of disp8. The6encoding bytes balance the6bytes removed by the POP epilogue.',
        no_NOP_extra_instruction_or_memory_operation=True,standard_386_MOV_and_POP_encodings_only=True,
        original_first16bytes_including_EBP_prologue_flags_save_CLI_and_first_two_target_reads_unchanged=True,
        original_RET16_address3E456_and_cleanup_unchanged=True,adjacent_private_MP_entry3E45C_not_overlapped=True,
        both_argument_pointer_reads_retained=True,ordered_data_addresses_values_widths_and_full_normal_memory_same_by_stream_isomorphism=True,
        internal_CODE_PC_mapping=mapping,relative_branches_CALLs_or_PC_materialization_in_this_function_absent=True,
        reused_original_to_compact_relation_sha256=sha(OUT/'AddLarge-pop/compositional-normal-relation.json'),
        reused128new_compact_cases_sha256=sha(OUT/'AddLarge-pop/byte-results.json'),reused16IF1_compact_cases_sha256=sha(OUT/'AddLarge-pop/IF1-byte-results.json'),
        old_queries_and_byte_campaigns_not_replayed=True,
        measured_timing_saving_unknown_and_cannot_be_inferred_from_compact_variant=True,
        native_test_priority='Only consider a new comparison after compact43 qualification/measurement is reviewed and positive; do not add another coordinator now',
        changed_instruction_fetch_layout_requires_own_measurement=True,code_consumers_and_real_debug_NMI_fault_lifetime_still_open=True,
        actual_PE_or_resident_RAM_bytes_reclaimed=0,no_PE_written_or_candidate_loaded_or_admitted=True))
    print('Conditional AddLarge49B layout alternative:two disp32 stores absorb6bytes, noNOP/extra operation, original prologue and RET address retained. No new solver/byte/CPU campaign; timing pending compact43 first.',flush=True)


if __name__=='__main__':main()
