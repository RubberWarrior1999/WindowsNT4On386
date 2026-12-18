"""New active-route idea screened analytically before spending native resources."""
from v58_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());original=image.get_data(0x3e368,17)
    candidate=assemble('pushfd;cli;xchg eax,ecx;mov ecx,[eax];jecxz empty;push dword ptr [ecx];pop dword ptr [eax];dec dword ptr [eax+4];empty:xchg eax,ecx;popfd;ret;',0x3e368)
    assert len(candidate)==len(original)==17;md=Cs(CS_ARCH_X86,CS_MODE_32)
    put(OUT/'SList-JECXZ/original.bin',original);put(OUT/'SList-JECXZ/candidate17.bin',candidate)
    emit('SList-JECXZ/analytic-screen.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),original_bytes=original.hex(),candidate_bytes=candidate.hex(),
        instructions=[[dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex())for i in md.disasm(b,0x3e368)]for b in [original,candidate]],
        hypothesis='Test node directly in ECX with JECXZ; exchange EAX/ECX around the body to restore public registers.',
        original_bytes17=True,candidate_bytes17=True,actual_PE_bytes_reclaimed=0,
        nominal386_cycle_change={'added_two_XCHG_reg_reg':6,'removed_OR_reg_reg':-2,'JECXZ_vs_JZ_same_taken_direction':2,'net_delta_both_directions':6},
        analytic_cycle_model_not_PIT_measurement=True,no_native_or_functional_equivalence_campaign_run=True,
        status='SCREENED_NO_SIZE_GAIN_AND_NOMINALLY_SLOWER',
        reason='Does not improve byte count, adds two register exchanges, and JECXZ costs two more nominal clocks than JZ. Preserve the idea/result; no timing campaign warranted without a materially new hypothesis.',
        sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/XCHG.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/Jcc.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/OR.htm'],
        unrelated_old_SList_scratch_negative_not_replayed=True,no_candidate_admitted=True))
    print('SList new JECXZ idea screened:17to17bytes,nominal+6cycles; no native campaign allocated',flush=True)

if __name__=='__main__':main()
