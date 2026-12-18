"""Materially new same-size hypothesis: ENTER plus moved dead setup, no NOP."""
from v57_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    raw=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    entry=0xf2c40;call=0xf2c4d;a=0xf2c59;b=0xf2c71
    first=assemble('enter 160,0;push ebx;push esi;push edi;cld;xor eax,eax;mov esi,[ebp+12];',entry)
    window=assemble('lea edi,[esp+28];mov ecx,eax;mov cl,15;rep stosd;lea edi,[edi+12];stosd;stosd;stosd;lea edi,[edi+36];stosd;stosd;lea edi,[edi-128];',a)
    assert len(first)==13 and len(window)==24
    candidate=first+raw[13:a-entry]+window+raw[b-entry:]
    assert len(candidate)==len(raw)==529
    assert candidate[call-entry:a-entry]==raw[call-entry:a-entry]
    assert candidate[b-entry:]==raw[b-entry:]
    assert sum(i.size for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(candidate,entry))==529
    put(OUT/'context-enter20/candidate-helper.bin',candidate)
    emit('context-enter20/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_sha256=hashlib.sha256(raw).hexdigest(),candidate_sha256=hashlib.sha256(candidate).hexdigest(),
        original_size=529,candidate_size=529,code_growth_bytes=0,actual_PE_bytes_recovered=0,
        first13_reference=raw[:13].hex(),first13_candidate=first.hex(),replacement_RVA=a,replacement=window.hex(),
        code_difference_ranges=[[entry,call],[a,b]],
        original_CALLnext_return_PC_and_stack_residue_retained=True,
        all_bytes_from_first_copy_F2C71_through_RET_unchanged=True,
        all_external_CALL_and_return_PCs_and_late_activation_hook_unchanged=True,
        zero_dwords_original=32,zero_dwords_candidate=20,
        skipped_offsets=[60,64,68]+list(range(84,120,4)),
        moved_operations='XOR EAX,EAX and MOV ESI,[EBP+12] move into5bytes freed by ENTER in first13bytes; savedESI push remains before reload',
        extra_register_operation='MOV ECX,EAX;MOV CL,15 replaces5byte immediate, with EAX0 established before unchanged CALLnext/POP/SUB EBX',
        flags_liveness='Initial arithmetic FLAGS differ until common copy/ADD/CMP; must prove dead-before-common-definition, not assume prologue FLAGS preserved',
        normal_domain='Owned ordinary stable flat32 stack/source; argument read cannot alias local zero stores under source=helperSP+20 relation',
        primary_source='https://www.scs.stanford.edu/05au-cs240c/lab/i386/ENTER.htm',
        new_risks=['ENTER stack-limit/fault semantics and model implementation need qualification','Earlier argument read changes its exceptional/debug observation frontier','First13byte helper signature changes: old context observer must not be used unchanged','CPL0/KD/NMI consumers still open'],
        not_a_replay_of_zero20_zero23_or_compact_LEA_candidate=True,
        nominal_manual_cost_not_measurement='ENTER10 vs PUSH+MOV+SUB nominal6 adds4cycles; extra MOV nominal2. Only an unmeasured hypothesis that12removed zeros can cover cost.',
        no_performance_benefit_claim_no_guest_kernel_patch_or_admission=True))
    qualifier=(ROOT/'qualify_context_zero20_v57.py').read_text()
    qualifier=qualifier.replace('context-zero20','context-enter20').replace('0x57c02057','0x57ce2057')
    put(ROOT/'qualify_context_enter20_v57.py',qualifier.encode())
    print('New ENTER20 same529bytes staged:12fewer zero stores; original CALLnext residue and entire suffix retained. New normal byte qualification only; no timing/admission.',flush=True)


if __name__=='__main__':main()
