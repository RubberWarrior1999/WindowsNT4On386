"""Host-visible read-only preflight, used only by the authorized emulator launcher."""
from v57_common import *
import psutil

def require_idle(label):
    rows=[];unknown=[]
    for p in psutil.process_iter(['pid','name']):
        try:
            name=p.info.get('name')
            if name and name.lower() in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:
                rows.append(dict(PID=p.info['pid'],name=name))
        except (psutil.AccessDenied,psutil.NoSuchProcess) as e:unknown.append(dict(PID=p.pid,error=type(e).__name__))
    now=utcnow();tag=now.replace(':','').replace('+','_').replace('.','-')
    emit('preflights/'+label+'-'+tag+'.json',dict(time_UTC=now,emulators=rows,transient_unknown=unknown,
        no_process_mutations=True,emulator_idle_observed=not rows,
        sandbox_inventory_not_assumed_host_visible=True))
    assert not rows,('An emulator is already active; continue offline, do not stop it',rows)

