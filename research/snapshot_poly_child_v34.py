"""Read only this harness's verified emulator executable and save guest RAM."""
from superopt_v34 import *
import probe_private_guest_v14 as probe
import ctypes as C,os,re
from ctypes import wintypes as W
import run_poly_workload_v34 as run
def main():
    console=(DEST/'poly-directed-run-console.txt').read_text();pid=int(re.search(r'Private invisible 86Box process (\d+)',console)[1]);handle=probe.k.OpenProcess(0x1410,False,pid);assert handle
    try:
        q=probe.k.QueryFullProcessImageNameW;q.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)];q.restype=W.BOOL;name=C.create_unicode_buffer(4096);length=W.DWORD(4096);assert q(handle,0,name,C.byref(length))
        assert Path(name.value).resolve()==(DEST/'poly-profiler/86Box.exe').resolve(),'Read access is restricted to the recorded private emulator child'
        size=32<<20;regions=[r for r in probe.regions(handle) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096];assert len(regions)==1
        start=regions[0].BaseAddress;data=b''.join(probe.read(handle,start+at,min(1<<20,size-at)) for at in range(0,size,1<<20))
    finally:probe.k.CloseHandle(handle)
    folder=DEST/'workload-runtime/reports/v34-poly-directed-386-run1';(folder/'manual-diagnostic-ram.bin').write_bytes(data);os.environ['NT4_ACTIVE_WORKLOAD_META']=str(DEST/'workload-lab/r6/workload.json');result=run.summary(data)
    result.update(invisible=True,private_desktop_never_activated=True,manual_read_only_capture=True,verified_child_PID=pid,capture_reason='Read exactly the touched state fields; an unused trailing BSS page is demand-zero and must not be required as present.')
    (folder/'manual-diagnostic-result.json').write_text(json.dumps(result,indent=2)+'\n');print(result.get('expanded_workload'),result.get('poly_capture_pending'),len(result.get('poly_cases',[])),flush=True)
if __name__=='__main__':main()
