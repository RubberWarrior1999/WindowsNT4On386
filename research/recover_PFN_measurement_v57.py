"""Resume only the unstarted measurement after a host status-file rename failure."""
from v57_common import *
import psutil,subprocess,time


def main():
    status='PFN-same-size-measurement-resource-wait-r2.json';assert not(OUT/status).exists()
    oldpath=OUT/'PFN-same-size-PIT-resource-wait.json';old=read(oldpath)
    assert old['state']=='ANALYZING_CLOSED_COHORT'and old['job']=='qualification'
    if psutil.pid_exists(old['PID']):
        assert psutil.Process(old['PID']).create_time()!=old['process_birth'],'Original coordinator still active'
    assert read(OUT/'PFN-same-size-PIT/qualification/r1-analysis.json')['qualification_pass']
    assert not(OUT/'PFN-same-size-PIT/measurement/r1').exists()
    assert not(OUT/'PFN-same-size-PIT/measurement-run.txt').exists()and not LOCK.exists()
    put(OUT/'PFN-same-size-PIT/host-failure-stale-status.json',oldpath.read_bytes())
    pending=oldpath.with_name(oldpath.name+'.tmp')
    attempted=read(pending)if pending.exists()else None
    if pending.exists():put(OUT/'PFN-same-size-PIT/host-failure-attempted-status.json',pending.read_bytes())
    emit('PFN-same-size-status-publication-failure.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        observed_error='WinError5 during atomic replace of own coordinator status file after successful qualification',
        stale_status=old,attempted_status=attempted,original_process_confirmed_gone=True,
        original_coordinator_source_sha256=sha(ROOT/'run_PFN_same_size_PIT_v57.py'),
        qualification_analysis_sha256=sha(OUT/'PFN-same-size-PIT/qualification/r1-analysis.json'),
        qualification_not_replayed=True,measurement_folder_and_log_confirmed_absent=True,
        cause_not_confirmed='Transient sharing/rename denial possible; no specific reader identified',
        no_security_approval_rejection_or_permission_bypass=True))
    def publish(name,value):
        for attempt in range(6):
            try:mutable(name,value);return
            except PermissionError:
                if attempt==5:raise
                time.sleep(.1*(attempt+1))
    publish(oldpath.name,dict(**{k:v for k,v in old.items()if k not in ['state','time_UTC']},
        state='STOPPED_HOST_STATUS_PUBLICATION_MEASUREMENT_NOT_STARTED',time_UTC=utcnow(),failure_record='PFN-same-size-status-publication-failure.json'))
    for path in OUT.glob('*-resource-wait*.json'):
        assert read(path)['state']not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT'],path
    latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00');birth=psutil.Process().create_time()
    def mark(state,**extra):publish(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,
        active_folder='PFN-same-size-PIT/measurement/r1',job='measurement',latest_start_UTC=latest.isoformat(),foreign_processes_modified=False,**extra))
    previous=None
    while True:
        if datetime.now(timezone.utc)>=latest:mark('NOT_STARTED_RESOURCE_WINDOW_CLOSED');return
        if LOCK.exists():mark('STOPPED_SHARED_LOCK_REVIEW');return
        active=[]
        for process in psutil.process_iter(['pid','name']):
            try:
                if(process.info.get('name')or'').lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=process.pid,name=process.info['name']))
            except(psutil.AccessDenied,psutil.NoSuchProcess):pass
        mark('WAITING_RESOURCE'if active else'STARTING',emulators=active)
        if not active:break
        if active!=previous:print('Only unstarted PFN measurement waits; accepted qualification not replayed; foreign processes untouched',active,flush=True);previous=active
        time.sleep(30)
    mark('RUNNING')
    with(OUT/'PFN-same-size-PIT/measurement-run.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','PFN_same_size_PIT_v57.py','run','measurement','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    if code:mark('STOPPED_RUN_REVIEW_NO_REPLAY',exit_code=code);return
    mark('ANALYZING_CLOSED_COHORT')
    with(OUT/'PFN-same-size-PIT/measurement-analysis.txt').open('x',encoding='utf-8')as log:
        code=subprocess.call([sys.executable,'-B','analyze_PFN_same_size_PIT_v57.py','measurement','r1'],cwd=ROOT,stdout=log,stderr=subprocess.STDOUT)
    mark('COMPLETED'if not code else'STOPPED_ANALYSIS_REVIEW_NO_REPLAY',exit_code=code)
    print('PFN measurement-only recovery closed; qualification reused by hash; analysis code',code,flush=True)


if __name__=='__main__':main()
