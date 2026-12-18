"""Fresh current active XADD address-generation hypothesis; preserve CALL PC."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    folder=OUT/'atomic-EA-fold';assert not folder.exists();budget(5_000_000)
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());start=0xf731d;end=0xf7374
    original=image.get_data(start,end-start);offset=0xf732e-start
    old=bytes.fromhex('bf000000008b451801c78d83d45603006a04')
    new=bytes.fromhex('8bbc25180000008d83d45603006804000000')
    compact=bytes.fromhex('8b7d188d83d45603006a04')
    assert len(old)==len(new)==18 and len(compact)==11 and original[offset:offset+18]==old
    candidate=original[:offset]+new+original[offset+18:];assert len(candidate)==len(original)==87
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    ops=[list(md.disasm(raw,0xf732e))for raw in [old,new,compact]]
    assert [i.mnemonic for i in ops[1]]==['mov','lea','push']
    assert ops[1][0].op_str=='edi, dword ptr [ebp + 0x18]'
    assert ops[1][1].bytes==ops[0][-2].bytes and ops[1][2].op_str=='4'
    assert original[0xf7343-start:]==candidate[0xf7343-start:]
    put(folder/'original-selected-XADD87.bin',original);put(folder/'candidate-selected-XADD87.bin',candidate)
    put(folder/'original-EA18.bin',old);put(folder/'candidate-EA18.bin',new);put(folder/'compact-EA11.bin',compact)
    emit('atomic-EA-fold/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        canonical_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),original_site_RVA=0x356d4,selected_prefix_RVA=start,
        selected_unit_end_RVA=end,selected_unit_bytes=87,changed_window_RVA=0xf732e,changed_window_bytes=18,
        original_window=old.hex(),same_size_window=new.hex(),compact_window=compact.hex(),
        original_unit_sha256=sha(folder/'original-selected-XADD87.bin'),candidate_unit_sha256=sha(folder/'candidate-selected-XADD87.bin'),
        instructions=[[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in group]for group in ops],
        new_hypothesis='Remove zero initialization and redundant ADD in effective-address construction. One MOV loads the same caller-saved ECX directly into EDI; LEA overwrites EAX before it is consumed. Use explicit SIB+disp32 MOV and imm32 PUSH to preserve the18byte window and every subsequent PC, without NOP.',
        memory_read_SS_segment_address_and_width_unchanged=True,all_required_nonarithmetic_FLAGS_unchanged=True,
        arithmetic_FLAGS_liveness='Incoming sourceFLAGS already saved by PUSHFD. Live ADD flags differ inside prefix, but first helper SUBESP160 redefines all six before consumption; must prove composition, not assume globally dead.',
        helper_CALL_RVA=0xf7343,helper_target_RVA=0xf2c40,helper_return_RVA=0xf7348,
        all_helper_and_caller_return_spill_PC_values_preserved=True,CPU_selection_and_native486_branch_unchanged=True,
        existing_CPU_UP_memory_permission_and_exception_preflight_retained=True,
        source_frequency_cohort='context-domain-profile386-r1 only',observed_site_entries=42414,
        compact_window_only_potential_body_saving=7,same_size_body_saving=0,actual_reusable_PE_bytes=0,
        no_native_PIT_or_OS_experiment_started=True,no_cycle_saving_assigned=True,
        compact_relayout_and_changed_return_PC_residuals_require_separate_analysis=True,
        no_protected_image_written_or_candidate_admitted=True))
    print('Fresh active XADD EA fold:5instructions to3 in18bytes; compact11byte alternative saves7bodybytes; CALL/returns fixed; no timing claim',flush=True)


if __name__=='__main__':main()
