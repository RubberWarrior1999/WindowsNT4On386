"""One current-session resource waiter, no service/automation and no foreign-process mutations."""
from v55_common import *
import psutil,time,runpy

def main():
    job='selected-route-steady386-r1';status_name=job+'-resource-wait.json';events=OUT/(job+'-resource-events.jsonl')
    current=OUT/status_name
    if current.exists():
        old=read(current)
        assert old['state']not in['COMPLETED','STARTING','RUNNING'],old
        try:
            p=psutil.Process(old['PID']);alive=p.is_running()and p.create_time()==old['process_birth']
        except psutil.NoSuchProcess:alive=False
        assert not alive,'The same resource waiter is still active; never duplicate it'
    assert not(OUT/job).exists()and not LOCK.exists(),'Fresh unstarted cohort and no own coordinator required'
    birth=psutil.Process().create_time();deadline=datetime.fromisoformat(read(OUT/'session.json')['deadline_UTC'])
    last_start=deadline-__import__('datetime').timedelta(minutes=25);previous=None;last_write=0
    def event(state,emulators):
        record=dict(time_UTC=utcnow(),state=state,emulators=emulators,PID=os.getpid(),process_birth=birth,
            deadline_UTC=deadline.isoformat(),latest_start_UTC=last_start.isoformat(),foreign_processes_modified=False)
        with events.open('a',encoding='utf-8')as stream:stream.write(json.dumps(record)+'\n')
        mutable(status_name,record);return record
    while True:
        if datetime.now(timezone.utc)>=last_start:
            event('NOT_STARTED_RESOURCE_WINDOW_EXPIRED',[]);print('Resource start window expired; no emulator started',flush=True);return
        if LOCK.exists():
            event('NOT_STARTED_OWN_COORDINATOR_APPEARED',[]);print('Own coordinator appeared; no duplicate job started',flush=True);return
        active=[]
        for p in psutil.process_iter(['pid','name']):
            try:
                if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:
                    active.append(dict(PID=p.info['pid'],name=p.info['name']))
            except(psutil.NoSuchProcess,psutil.AccessDenied):continue
        key=tuple((p['PID'],p['name'])for p in active)
        if not active:break
        if key!=previous or time.monotonic()-last_write>=60:
            event('WAITING_RESOURCE',active);last_write=time.monotonic()
            if key!=previous:print('Current-session waiter: emulator busy',active,'; no lock or disk preparation',flush=True)
            previous=key
        time.sleep(10)
    event('STARTING',[])
    source=(ROOT/'run_guest_v55_r3.py').read_text()
    marker='            launch(vm_dir=vm, summary_fn=guarded_summary, first_capture_seconds=30,'
    assert source.count(marker)==1
    source=source.replace(marker,"            require_idle('pre-launch-'+args.name)\n"+marker)
    runner=ROOT/'run_guest_v55_r4.py';put(runner,source.encode())
    sys.argv=[str(runner),'--name',job,'--lab','steady-route-lab-r1','--journal','V55BL.BIN','--seconds','1200',
        '--display','s3','--vm-from',str(WORK),'--observer','v55','--aggregate-targets','active-route-targets-r8.txt',
        '--phase-targets','stock-init-event-targets.txt','--watch-diagnostic']
    print('Resource free: starting the single queued measurement, original deadline unchanged',flush=True)
    try:
        event('RUNNING',[]);runpy.run_path(str(runner),run_name='__main__')
    except BaseException as error:
        event('STOPPED_WITH_EVIDENCE_NO_AUTOMATIC_RETRY',[]);print('Queued measurement stopped:',repr(error),flush=True);raise
    else:event('COMPLETED',[])

if __name__=='__main__':main()
