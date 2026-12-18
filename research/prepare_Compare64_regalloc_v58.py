"""New active-path encoding hypothesis, with explicit DS/SS obligation."""
from v58_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    folder=OUT/'Compare64-regalloc';assert not folder.exists();budget(6_000_000)
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());old=image.get_data(0x3e3ec,50)
    asm='''push ebx;push ebp;mov ebx,ecx;mov ebp,[edx];mov ecx,[edx+4];mov edx,[esp+12];mov eax,[edx];mov edx,[edx+4];
    pushfd;cli;cmp eax,[ebx];jne mismatch;cmp edx,[ebx+4];jne mismatch;mov [ebx],ebp;mov [ebx+4],ecx;
    done:popfd;pop ebp;pop ebx;ret 8;
    mismatch:mov eax,[ebx];mov edx,[ebx+4];jmp done;'''
    candidate=assemble(asm,0x3e3ec);assert len(candidate)==47
    put(folder/'original.bin',old);put(folder/'candidate47.bin',candidate);put(folder/'source.asm',asm.encode())
    md=Cs(CS_ARCH_X86,CS_MODE_32);ops=[[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(b,0x3e3ec)]for b in [old,candidate]]
    assert next(r['RVA']for r in ops[0]if r['asm']=='pushfd ')==next(r['RVA']for r in ops[1]if r['asm']=='pushfd ')
    assert next(r['RVA']for r in ops[0]if r['asm']=='cli ')==next(r['RVA']for r in ops[1]if r['asm']=='cli ')
    emit('Compare64-regalloc/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),original_sha256=sha(folder/'original.bin'),candidate_sha256=sha(folder/'candidate47.bin'),
        original_bytes=50,candidate_bytes=47,actual_PE_bytes_reclaimed=0,instructions=ops,
        hypothesis='Allocate target pointer to EBX and replacement low DWORD to EBP. Remove3zero-displacement bytes,2on observed success path, without adding instructions or data accesses.',
        prior_active_cohort_success_entries=65356,prior_active_cohort_mismatch_entries=0,
        active_frequency_scope='Sealed v55 selected steady cohort only; not a frequency estimate for a future load.',
        PUSHFD_CLI_PC_unchanged=True,CLI_to_POPFD_logical_instruction_sequence_same=True,
        segment_obligation='Original [EBP] target references use SS; new[EBX] use DS. Conditional candidate requires independently justified equal flat valid SS/DS domains. Existing helper-entry segment profile is not automatically transferred.',
        unknown_cycle_benefit=True,no_PIT_campaign_repeated=True,no_faster_or_admitted_claim=True,
        stack_and_register_representation_recovery_still_required=True,not_old_SList_scratch_or_compare_mismatch_only_hypothesis=True))
    engine=(ROOT/'symbolic_physical_alias_general_v57.py').read_text().replace('from v57_common import *','from v58_common import *')
    put(ROOT/'symbolic_physical_alias_general_v58.py',engine.encode())
    print('New Compare64 active-path candidate50to47 prepared;3encoding bytes smaller,DS/SS and speed unqualified',flush=True)

if __name__=='__main__':main()
