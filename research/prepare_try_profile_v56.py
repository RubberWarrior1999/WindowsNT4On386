from v56_common import *
from build_guest_v56 import build
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    record=build(ROOT/'try_assist_profile_v56.c',OUT/'Try-assist-lab-r1');emit('Try-assist-build.json',record)
    source=read(OUT/'sync-profile-targets.json');targets=list(source['targets']);md=Cs(CS_ARCH_X86,CS_MODE_32)
    images={name:pe((REF/'sources'/name).read_bytes())for name in ['ntoskrnl.exe','ntdll.dll']}
    sites=[('ntoskrnl.exe',0xea981,'Try-user-code-and-write-guard-entry'),('ntoskrnl.exe',0xeaaa1,'Try-assistant-worker-entry'),
        ('ntoskrnl.exe',0xeaaa5,'Try-assistant-compare'),('ntoskrnl.exe',0xeaaab,'Try-assistant-success-arm'),
        ('ntoskrnl.exe',0xeaab2,'Try-assistant-failure-reload'),('ntoskrnl.exe',0xeaac7,'Try-assistant-saved-EIP-advance'),
        ('ntoskrnl.exe',0xeaacb,'Try-assistant-common-return-transfer'),('ntoskrnl.exe',0xf2703,'generic-UD-original-fallback'),
        ('ntdll.dll',0x7708,'RtlTryEnter-export-entry'),('ntdll.dll',0x771b,'RtlTryEnter-post-CMP-branch'),
        ('ntdll.dll',0x7732,'RtlTryEnter-free-return'),('ntdll.dll',0x7742,'RtlTryEnter-other-owner-return'),
        ('ntdll.dll',0x7751,'RtlTryEnter-recursive-return')]
    for module,at,label in sites:
        found=next((t for t in targets if t['module']==module and t['RVA']==at),None)
        if found:continue
        p=images[module];op=next(md.disasm(p.get_data(at,15),at,count=1))
        targets.append(dict(id=len(targets)+1,module=module,RVA=at,pc=p.OPTIONAL_HEADER.ImageBase+at,bytes=op.bytes.hex(),
            labels=[label],kind='New active-Try route frontier; frequency must be measured',first_instruction=op.mnemonic+' '+op.op_str))
    assert len(targets)<=256
    emit('Try-profile-targets.json',dict(targets=targets,target_count=len(targets),parent_sha256=sha(OUT/'sync-profile-targets.json'),
        source_binding_sha256=sha(OUT/'NTDLL-Try/selected-assistance-source-binding-r2.json'),no_existing_queued_plan_changed=True))
    put(OUT/'Try-profile-targets.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('Try-profile-predeclared.json',dict(source_sha256=sha(ROOT/'try_assist_profile_v56.c'),exe_sha256=record['exe_sha256'],
        journal='V56TRY.BIN',journal_bytes=8192,phase=24,fresh_critical_sections=32,explicit_Try_calls=96,
        expected_paths=dict(free=32,recursive=32,other_thread_owner=32),all_worker_joins_and_post_release_state_required=True,
        own_objects_and_threads_only=True,no_new_system_binary_or_game_test=True,
        justification='Prior cohort84 active CMPXCHG attempts did not measure exact Try assistant guards/arms/commits; distinguish available from selected route',
        counters='Phase-wide source-attested attempts/abrt/completion fields, not per-call retirement or universal frequency; background calls remain possible',
        run_only_after_original_two_job_coordinator_terminal_and_r2_OS_functional_success=True,
        shared_WORK_latest_delta_must_verify=True,one_VM_shared_lock_unchanged=True,
        no_new_coordinator_started=True,latest_OS_start_UTC='2026-12-10T16:00:35+00:00',no_timing_AB_or_old_accepted_campaign_replay=True))
    print('Try followup prepared:',len(targets),'targets;32 owned CS,96 explicit Try calls; no queued job modified, no VM launched',flush=True)

if __name__=='__main__':main()
