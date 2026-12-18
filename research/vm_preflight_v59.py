"""Read-only host inventory, with v58-only receipts."""
from v59_common import *
import psutil

def inventory():
    rows=[];unknown=[]
    for p in psutil.process_iter(['pid','name']):
        try:
            name=p.info.get('name')
            if name and name.lower()in ['86box.exe','qemu-system-i386.exe','qemu-system-x86_64.exe']:
                rows.append(dict(PID=p.info['pid'],name=name))
        except(psutil.AccessDenied,psutil.NoSuchProcess)as e:unknown.append(dict(PID=p.pid,error=type(e).__name__))
    return rows,unknown

def require_idle(label):
    rows,unknown=inventory();now=utcnow();tag=now.replace(':','').replace('+','_').replace('.','-')
    emit('preflights/'+label+'-'+tag+'.json',dict(time_UTC=now,emulators=rows,transient_unknown=unknown,
        no_process_mutations=True,emulator_idle_observed=not rows,sandbox_inventory_not_assumed_host_visible=True))
    assert not rows,('Emulator occupied; continue offline without process mutations',rows)
