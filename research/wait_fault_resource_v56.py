from v56_common import *
import psutil,time
from native_fault_rom_v56 import run
name='native-fault-frontiers386-r1';status=name+'-resource-wait.json'
assert not(OUT/status).exists()and not(OUT/name).exists()
birth=psutil.Process().create_time();last_start=datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(minutes=10)
previous=None
while True:
    active=[]
    for p in psutil.process_iter(['pid','name']):
        try:
            if(p.info.get('name')or'').lower()in['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:active.append(dict(PID=p.pid,name=p.info['name']))
        except(psutil.NoSuchProcess,psutil.AccessDenied):pass
    state='WAITING_RESOURCE'if active else'STARTING'
    if datetime.now(timezone.utc)>=last_start or LOCK.exists():state='NOT_STARTED_RESOURCE_WINDOW_CLOSED'
    mutable(status,dict(state=state,time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,emulators=active,latest_start_UTC=last_start.isoformat(),foreign_processes_modified=False))
    if state=='NOT_STARTED_RESOURCE_WINDOW_CLOSED':print(state,flush=True);break
    if not active:
        mutable(status,dict(state='RUNNING',time_UTC=utcnow(),PID=os.getpid(),process_birth=birth))
        try:run(name)
        except BaseException as error:
            mutable(status,dict(state='STOPPED_WITH_EVIDENCE_NO_RETRY',time_UTC=utcnow(),PID=os.getpid(),error=repr(error)));raise
        mutable(status,dict(state='COMPLETED',time_UTC=utcnow(),PID=os.getpid(),process_birth=birth));break
    if previous!=active:print('Waiting; continuing offline work; foreign emulators unchanged:',active,flush=True);previous=active
    time.sleep(20)
