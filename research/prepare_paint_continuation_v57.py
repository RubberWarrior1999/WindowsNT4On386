"""Versioned v57 execution of the never-run paint r3, preserving its payload."""
from v57_common import *


def main():
    old=ROOT/'performance-v56'
    for name in['aggregate-ROM-r2-qualification.json','aggregate-host-qualification-r2.json','paint-diagnostic-build-r3.json']:
        put(OUT/name,(old/name).read_bytes())
    source=ROOT/'run_guest_r2_v56.py';s=source.read_text()
    s=s.replace('from v56_common import *','from v57_common import *').replace('from vm_preflight_v56 import require_idle','from vm_preflight_v57 import require_idle').replace('from storage_v56 import','from storage_v57 import')
    s=s.replace("'v56 closing window reached'","'v57 closing window reached'").replace('v56_close_requested','v57_close_requested')
    s=s.replace("    pending=read(OUT/'native-fault-frontiers386-r1-resource-wait.json')\n    assert pending['state']not in['WAITING_RESOURCE','STARTING','RUNNING'], 'Do not compete with the queued native fault control'", "    assert read(OUT/'parent-resumption.json')['WORK_equals_verified_delta'], 'Verify exact v56 parent before preparation'")
    s=s.replace("ROOT/'performance-v55/selected-route-steady386-r2-compact-checkpoint.json'","ROOT/'performance-v56/CAS-window386-r1-compact-checkpoint.json'")
    put(ROOT/'run_guest_v57.py',s.encode())
    for src,dst in[('vm_preflight_v56.py','vm_preflight_v57.py'),('storage_v56.py','storage_v57.py'),('checkpoint_private_v56.py','checkpoint_private_v57.py')]:
        text=(ROOT/src).read_text().replace('from v56_common import *','from v57_common import *').replace('from storage_v56 import','from storage_v57 import')
        put(ROOT/dst,text.encode())
    a=(ROOT/'analyze_paint_diagnostic_v56.py').read_text().replace('from v56_common import *','from v57_common import *').replace("sha(OUT/'paint-diagnostic-predeclared-r3.json')","sha(OUT/'paint-r3-continuation-plan.json')")
    put(ROOT/'analyze_paint_diagnostic_v57.py',a.encode())
    parentplan=old/'paint-diagnostic-predeclared-r3.json';build=read(old/'paint-diagnostic-build-r3.json');lab=old/'paint-diagnostic-lab-r3'
    assert sha(lab/'U43LAB.EXE')==build['exe_sha256'];assert sha(ROOT/'paint_diagnostic_r3_v56.c')==build['source_sha256']
    emit('paint-r3-continuation-plan.json',dict(time_UTC=utcnow(),parent_plan_sha256=sha(parentplan),
        parent_state='NOT_STARTED_RESOURCE_WINDOW_CLOSED',payload_source_sha256=build['source_sha256'],payload_exe_sha256=build['exe_sha256'],
        unchanged_old_r3_payload=True,unchanged_old_acceptance_meaning=True,previous_global_failure_preserved=True,
        new_runner_path='run_guest_v57.py',new_runner_sha256=sha(ROOT/'run_guest_v57.py'),
        prior_runner_sha256=sha(source),prior_runner_deadlines_not_modified=True,
        lab=str(lab),journal='V56PNT.BIN',phases=[25,26],windows=2,
        aggregate_targets=str(old/'CAS-window-targets.txt'),aggregate_targets_sha256=sha(old/'CAS-window-targets.txt'),
        phase_targets=str(old/'stock-init-event-targets.txt'),
        latest_start_UTC=(datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(minutes=20)).isoformat(),
        not_a_timing_AB_run=True,own_windows_only=True,no_candidate_loaded=True))
    print('V57 paint continuation prepared:exact r3 executable; new runner/deadline only, old files untouched',flush=True)


if __name__=='__main__':main()
