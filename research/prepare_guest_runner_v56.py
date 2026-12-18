from v56_common import *
put(ROOT/'storage_v56.py',(ROOT/'storage_v55.py').read_text().replace('from v55_common import *','from v56_common import *').encode())
s=(ROOT/'run_guest_v55_r4.py').read_text().replace('from v55_common import *','from v56_common import *').replace('from vm_preflight_v55 import require_idle','from vm_preflight_v56 import require_idle').replace('from storage_v55 import','from storage_v56 import')
s=s.replace("    require_idle('NT4-'+args.name)","    assert experiment_window_open(), 'v56 closing window reached'\n    require_idle('NT4-'+args.name)")
s=s.replace("exe = OUT/'aggregate-observer-r2/86Box.exe'", "exe = ROOT/'performance-v55/aggregate-observer-r2/86Box.exe'")
s=s.replace("        result['v50_storage_free_bytes']=free", "        result['v56_close_requested']=datetime.now(timezone.utc)>=datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(seconds=60)\n        result['v50_storage_free_bytes']=free")
s=s.replace("stop_when=lambda r:r.get('v50_storage_stop',False)","stop_when=lambda r:r.get('v56_close_requested',False) or r.get('v50_storage_stop',False)")
s=s.replace("incomplete=bool(result.get('v51_diagnostic_exited_without_completion'))", "incomplete=bool(result.get('v51_diagnostic_exited_without_completion') or (result.get('v56_close_requested') and result['V43'][2] not in[0x43b0d00d,0x43b0bad0]))")
marker="    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)"
replacement="""    pending=read(OUT/'native-fault-frontiers386-r1-resource-wait.json')
    assert pending['state']not in['WAITING_RESOURCE','STARTING','RUNNING'], 'Do not compete with the queued native fault control'
    assert datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(minutes=20), 'Too late to start a new OS cohort'
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)"""
assert s.count(marker)==1;s=s.replace(marker,replacement)
put(ROOT/'run_guest_v56.py',s.encode())
for name in['aggregate-ROM-r2-qualification.json','aggregate-host-qualification-r2.json','stock-init-event-targets.txt']:
    put(OUT/name,(ROOT/'performance-v55'/name).read_bytes())
# Close only a completed v56 run; same stream/CRC checks, new evidence directory and budget.
s=(ROOT/'checkpoint_private_v55.py').read_text().replace('from v55_common import *','from v56_common import *').replace('from storage_v55 import','from storage_v56 import')
s=s.replace("assert not(OUT/'active-vm.lock').exists() and vm.resolve()==WORK.resolve()","assert not LOCK.exists() and not(OUT/'active-vm.lock').exists() and vm.resolve()==WORK.resolve()")
put(ROOT/'checkpoint_private_v56.py',s.encode())
emit('sync-profile-runner-lineage.json',dict(parent_runner_sha256=sha(ROOT/'run_guest_v55_r4.py'),new_runner_sha256=sha(ROOT/'run_guest_v56.py'),
    unchanged_observer_exe_sha256=sha(ROOT/'performance-v55/aggregate-observer-r2/86Box.exe'),
    parent_qualifications_reused_not_replayed=True,new_session_budget_and_close_guard=True,shared_lock_before_preparation=True,
    no_old_deadlines_modified=True,one_working_disk_set=True,no_old_restorer_used=True,
    intended_command="python -B run_guest_v56.py --name sync-desktop386-r1 --lab sync-desktop-lab-r1 --journal V56SYNC.BIN --seconds 900 --display s3 --vm-from C:\\Users\\user\\Downloads\\nt4-386-audit\\performance-v53\\DDRAW-debug386-r1\\vm --observer v55 --aggregate-targets sync-profile-targets.txt --phase-targets stock-init-event-targets.txt --watch-diagnostic"))
print('New OS runner versioned with shared lock, v56 budget, original observer qualification and closing-window guard; not launched')
