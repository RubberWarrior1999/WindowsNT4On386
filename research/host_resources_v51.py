"""Aggregate host load only; no inspection of other projects' processes."""
from v51_common import *
import ctypes as C,time,shutil

class Memory(C.Structure):
    _fields_=[('length',C.c_ulong),('load',C.c_ulong)]+[(n,C.c_ulonglong)for n in ['total_phys','available_phys','total_page','available_page','total_virtual','available_virtual','extended']]

def times():
    values=[C.c_ulonglong()for _ in range(3)]
    assert C.windll.kernel32.GetSystemTimes(*[C.byref(x)for x in values])
    return [v.value for v in values]

def main():
    memory=Memory();memory.length=C.sizeof(memory);assert C.windll.kernel32.GlobalMemoryStatusEx(C.byref(memory))
    a=times();time.sleep(1);b=times();d=[y-x for x,y in zip(a,b)];total=d[1]+d[2]
    result=dict(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        host_physical_RAM=memory.total_phys,host_available_RAM=memory.available_phys,
        aggregate_memory_load_percent=memory.load,host_available_commit=memory.available_page,
        aggregate_CPU_busy_fraction=1-d[0]/total if total else None,
        CPU_interval_seconds=1,logical_CPU_count=os.cpu_count(),global_SSD_free=shutil.disk_usage(ROOT).free,
        other_projects_processes_not_enumerated=True,one_Windows_VM_policy=True)
    emit('host-resources-'+sys.argv[1]+'.json',result);print(json.dumps(result),flush=True)

if __name__=='__main__':main()
