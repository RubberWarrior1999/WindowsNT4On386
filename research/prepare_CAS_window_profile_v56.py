from v56_common import *
from build_guest_v56 import build
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    b=build(ROOT/'CAS_window_profile_v56.c',OUT/'CAS-window-lab-r1');emit('CAS-window-build.json',b)
    targets=list(read(OUT/'Try-profile-targets.json')['targets']);p=pe((REF/'sources/ntoskrnl.exe').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    for at,label in[(0xfa17e,'Private-fast-PFN-mask-window'),(0xfa184,'Private-fast-PFN-subtraction'),(0xfa18a,'Private-fast-PFN-high-range-CMP'),(0xfa198,'Private-fast-PFN-low-range-CMP'),(0xf2c6b,'PrepareWrite-context-second-LEA-window')]:
        assert not any(t['module']=='ntoskrnl.exe'and t['RVA']==at for t in targets);op=next(md.disasm(p.get_data(at,15),at,count=1))
        targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=at,pc=p.OPTIONAL_HEADER.ImageBase+at,bytes=op.bytes.hex(),labels=[label],
            kind='Direct original active window attempt probe; no candidate loaded',first_instruction=op.mnemonic+' '+op.op_str))
    assert len(targets)<=256
    emit('CAS-window-targets.json',dict(targets=targets,target_count=len(targets),parent_sha256=sha(OUT/'Try-profile-targets.json')))
    put(OUT/'CAS-window-targets.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    protocol=dict(source_sha256=sha(ROOT/'CAS_window_profile_v56.c'),exe_sha256=b['exe_sha256'],journal='V56CAS.BIN',journal_bytes=4096,
        phases={'27':'512 own-counter successful compares','28':'512 own-counter mismatches'},warmup_outside_phases=1,explicit_profiled_calls=1024,
        purpose='Direct frequency of two source-bound math windows, separate from function entries/commits; new instrumentation and targeted workload, not old A/A CAS timing replay',
        reference_kernel_only_no_candidate_or_new_ISO=True,source_window_attempts_not_per_call_retirement_or_universal_workload_frequency=True,
        source_byte_mismatches_separate_from_positive_hits=True,shared_VM_lock_and_latest_verified_delta_required=True,
        after_previous_coordinator_terminal_and_review=True,latest_OS_start_UTC='2026-12-10T16:00:35+00:00',no_new_coordinator_started=True)
    emit('CAS-window-predeclared.json',protocol)
    prior=read(OUT/'sync-profile-binding-r2.json');emit('CAS-window-binding.json',dict(protocol_sha256=sha(OUT/'CAS-window-predeclared.json'),
        targets_sha256=sha(OUT/'CAS-window-targets.json'),observer_sha256=prior['observer_sha256'],qualification_reused=True))
    print('Direct math-window profile prepared:',len(targets),'targets,1024 new owned CAS calls; reference kernel, no VM launched',flush=True)

if __name__=='__main__':main()
