"""Single bounded current-session waiter for the diskless exception obligation."""
from v55_common import *
import psutil,time
from native_fault_rom_v55 import run

job='native-fault-frontiers386-r1'
status=job+'-resource-wait.json'
assert not (OUT/status).exists() and not (OUT/job).exists()
birth=psutil.Process().create_time()
last_start=datetime.fromisoformat('2026-12-10T07:05:00+00:00')
previous=None
while True:
    active=[]
    for p in psutil.process_iter(['pid','name']):
        try:
            if (p.info.get('name')or'').lower() in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:
                active.append(dict(PID=p.pid,name=p.info['name']))
        except(psutil.NoSuchProcess,psutil.AccessDenied):pass
    if datetime.now(timezone.utc)>=last_start or LOCK.exists():
        mutable(status,dict(state='NOT_STARTED_RESOURCE_WINDOW_CLOSED',time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,emulators=active))
        print('Resource window closed; no emulator started',flush=True);break
    if not active:
        mutable(status,dict(state='RUNNING',time_UTC=utcnow(),PID=os.getpid(),process_birth=birth))
        try:run(job)
        except BaseException as error:
            mutable(status,dict(state='STOPPED_WITH_EVIDENCE_NO_RETRY',time_UTC=utcnow(),PID=os.getpid(),error=repr(error)));raise
        mutable(status,dict(state='COMPLETED',time_UTC=utcnow(),PID=os.getpid()));break
    mutable(status,dict(state='WAITING_RESOURCE',time_UTC=utcnow(),PID=os.getpid(),process_birth=birth,emulators=active,latest_start_UTC=last_start.isoformat()))
    if active!=previous:print('Waiting without changing foreign emulator:',active,flush=True);previous=active
    time.sleep(10)
