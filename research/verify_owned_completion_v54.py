"""Query only the four owned emulator PIDs; no inventory or process mutation."""
from v54_common import *
import ctypes as C

def main():
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[C.c_ulong,C.c_int,C.c_ulong];kernel.OpenProcess.restype=C.c_void_p
    kernel.GetExitCodeProcess.argtypes=[C.c_void_p,C.POINTER(C.c_ulong)]
    kernel.CloseHandle.argtypes=[C.c_void_p]
    rows=[]
    for name in ['native-contract-profile386-r1','native-caller-binding386-r1','api-one-site386-r1','api-second-site386-r1']:
        pid=read(OUT/name/'reports/run/result.json')['pid']
        handle=kernel.OpenProcess(0x1000,False,pid)
        if not handle:
            error=C.get_last_error()
            rows.append(dict(cohort=name,PID=pid,query_error=error,exited_or_PID_absent=error==87))
        else:
            code=C.c_ulong()
            try:
                success=bool(kernel.GetExitCodeProcess(handle,C.byref(code)))
                rows.append(dict(cohort=name,PID=pid,query_succeeded=success,exit_code=code.value,
                    exited_or_PID_absent=success and code.value!=259))
            finally:kernel.CloseHandle(handle)
    emit('owned-completion-verification.json',dict(passed=all(r['exited_or_PID_absent'] for r in rows),
        owned_PIDs_only=True,process_mutation=False,rows=rows,
        earlier_CIM_inventory_unavailable=True,CIM_inventory_not_retried=True,
        method='Read-only OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) for known diagnostic-owned PIDs'))
    print('Owned emulator completion:',all(r['exited_or_PID_absent'] for r in rows),flush=True)

if __name__=='__main__':main()
