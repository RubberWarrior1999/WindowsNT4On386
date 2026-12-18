from v56_common import *
import importlib
s=(ROOT/'build_guest_v55.py').read_text().replace('from v55_common import *','from v56_common import *');put(ROOT/'build_guest_v56.py',s.encode())
build=importlib.import_module('build_guest_v56').build
record=build(ROOT/'sync_desktop_v56.c',OUT/'sync-desktop-lab-r1');emit('sync-desktop-build.json',record)
prior=read(ROOT/'performance-v55/active-route-targets-r8.json');targets=prior['targets'];image=pe((REF/'sources/ntdll.dll').read_bytes())
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
sites=[(0xcf3d,'RtlpWaitForCriticalSection-entry'),(0xd0e0,'RtlpUnWaitCriticalSection-entry'),
 (0xcddc,'Critical-event-create-wrapper'),(0xccf8,'Critical-event-create-core'),(0xcd2c,'Critical-event-ZwCreateEvent-call'),
 (0xcd56,'Critical-event-create-failure-XADD'),(0xcd80,'Critical-event-delay-failure-XADD'),
 (0xcdc4,'Critical-event-publication-CMPXCHG'),(0xcdc8,'Critical-event-CAS-result-TEST'),(0xcdcf,'Critical-event-loser-ZwClose-call'),
 (0xd0f6,'Critical-event-ZwSetEvent-call'),(0xd100,'Critical-event-wake-RaiseStatus-call')]
for at,label in sites:
    assert not any(t['module']=='ntdll.dll'and t['RVA']==at for t in targets)
    i=next(md.disasm(image.get_data(at,15),at,count=1))
    targets.append(dict(id=len(targets)+1,module='ntdll.dll',RVA=at,pc=image.OPTIONAL_HEADER.ImageBase+at,bytes=i.bytes.hex(),labels=[label],kind='source-bound synchronization frontier; frequency not inferred',first_instruction=i.mnemonic+' '+i.op_str))
assert len(targets)<=256
emit('sync-profile-targets.json',dict(targets=targets,target_count=len(targets),parent_sha256=sha(ROOT/'performance-v55/active-route-targets-r8.json'),
    counter_semantics_unchanged=True,no_abrt_not_retirement=True,new_sites_dynamic_frequency_pending=True))
put(OUT/'sync-profile-targets.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
emit('sync-profile-predeclared.json',dict(source_sha256=sha(ROOT/'sync_desktop_v56.c'),exe_sha256=record['exe_sha256'],
    journal='V56SYNC.BIN',phases={'20':'16 fresh owned CS objects, forced contention and recursive calls','21':'4 threads x64 CS-protected increments','22':'Own ordinary Win32 window painting and timer','99':'flush'},
    expected_fresh_objects_completed=16,expected_thread_increments=256,all_per_thread_joins_required=True,
    parent_watchdog_unchanged_ms=240000,not_a_timing_AB_experiment=True,
    reused_original_API_and_assistant_only=True,no_new_system_binary_variant=True,
    counts_do_not_imply_linearizability_ownership_lifetime_or_per_call_pairing=True,
    targeted_profile_justification='Missing dynamic frequency and slow-path/event-publication closure for source-bound active NTDLL synchronization; original desktop/timer scope',
    no_games_no_DDRAW_precision_campaign=True,only_owned_objects_threads_and_window=True))
print('Sync/desktop profile prepared:',len(targets),'targets;16 fresh critical sections,4 threads, own window/timer; no system replacement')
