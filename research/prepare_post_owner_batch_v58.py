"""One future coordinator: functionality, new active-path timing, then recovery."""
from v58_common import *


def main():
    parent=ROOT/'run_CPL0_prefix_probe_batch_v58.py';source=parent.read_text()
    assert source.count("status='CPL0-prefix-probe-resource-wait.json'")==1
    source=source.replace("status='CPL0-prefix-probe-resource-wait.json'","status='post-owner-optimization-resource-wait.json'")
    source=source.replace('"""Run only after the current coordinator exits; never duplicate its work."""',
        '"""Prepared mixed queue, one coordinator only after prior MDL batch is closed."""')
    anchor="        mark('COMPLETED_JOB',name);print('Owned CPL0 NT4 prefix component closed',mode,flush=True)\n"
    assert source.count(anchor)==1
    extension='''        if mode==0:
            binding=read(OUT/'atomic-EA-PIT/preexecution-binding.json')
            for row in binding['files']:assert sha(ROOT/row['path'])==row['sha256']
            for row in binding['plans']:assert sha(ROOT/row['path'])==row['sha256']
            for kind in ['qualification','measurement']:
                folder='atomic-EA-PIT/'+kind+'/r1';assert not(OUT/folder).exists()
                previous=None
                while True:
                    if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_REMAINING_RESOURCE_WINDOW_CLOSED',folder);return
                    if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW',folder);return
                    active,unknown=inventory();mark('WAITING_RESOURCE'if active else'STARTING',folder,emulators=active,transient_unknown=unknown)
                    if not active:break
                    if active!=previous:print('New XADD EA bank waits; other emulators untouched',active,flush=True);previous=active
                    time.sleep(30)
                mark('RUNNING',folder)
                code=command(['atomic_EA_PIT_v58.py','run',kind,'r1'],'atomic-EA-'+kind+'-native-run.txt')
                if code:mark('STOPPED_RUNTIME_REVIEW_NO_REPLAY',folder,exit_code=code);return
                mark('ANALYZING_CLOSED_COHORT',folder)
                code=command(['analyze_atomic_EA_PIT_v58.py',kind,'r1'],'atomic-EA-'+kind+'-native-analysis.txt')
                if code:mark('STOPPED_ANALYSIS_REVIEW_NO_REPLAY',folder,exit_code=code);return
                analysis=read(OUT/'atomic-EA-PIT'/kind/'r1-analysis.json')
                if kind=='qualification':assert analysis['qualification_pass']
                else:
                    positive=all(c['whole_service_fixture_saving_gate_passed']for c in analysis['cells'])
                    emit('atomic-EA-PIT/measured-gate-outcome.json',dict(time_UTC=utcnow(),positive=positive,
                        measured_analysis_sha256=sha(OUT/'atomic-EA-PIT'/kind/'r1-analysis.json'),
                        new_candidate_only_no_accepted_replay=True,no_automatic_admission=True))
                    print('New active XADD EA timing gate',positive,flush=True)
                mark('COMPLETED_JOB',folder)
'''
    source=source.replace(anchor,anchor+extension)
    path=ROOT/'run_post_owner_optimization_batch_v58.py';put(path,source.encode())
    emit('post-owner-optimization-execution-queue.json',dict(time_UTC=utcnow(),preparer_sha256=sha(Path(__file__)),
        coordinator=str(path.relative_to(ROOT)),coordinator_sha256=sha(path),
        prior_required_status='native-taskgate-owner-batch-resource-wait.json COMPLETED and PID exited',
        prepared_old_CPL0_only_coordinator_not_to_be_launched=True,
        jobs=['Actual NT4 owned CPL0 prefix normal6','New whole selected XADD EA qualification8','New XADD EA PIT384',
            'Actual NT4 owned CPL0 TF6 with own version traces','Actual NT4 owned CPL0 breakpoint6'],
        fixed_deadline_UTC=read(OUT/'session.json')['deadline_UTC'],new_coordinator_not_started=True,
        priority='Functional normal and measured active-path benefit before further recovery cases; no exact Microsoft debug-step identity required.',
        no_protected_image_or_ISO_change=True,no_automatic_replay_or_admission=True))
    print('Future one-coordinator mixed queue prepared; current coordinator untouched, no VM started',flush=True)


if __name__=='__main__':main()
